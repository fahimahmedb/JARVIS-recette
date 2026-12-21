"""JARVIS private recipe runner. This module has no network or activation side
effects on import. The only driver accepted by the CLI is a locally installed,
independently pinned, operator-authorised recipe binding. No default driver.
"""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import sys
import time
import types
from urllib.parse import urlsplit


ACK_SCENARIO = "native-form-and-original-ack"
READBACK_SCENARIO = "original-factual-readback"
SCENARIOS = frozenset((ACK_SCENARIO, READBACK_SCENARIO))
ACTORS = frozenset(f"M{i:02}" for i in range(1, 7))
COUNTERS = ("decision_starts", "native_generations_started", "provider_requests_started")
TERMINAL = frozenset((
    "EXPIRED_BEFORE_RUN", "STOPPED_BEFORE_SEND", "BLOCKED_BEFORE_SEND",
    "OUTCOME_UNKNOWN_NO_RESUBMIT", "REFUSED_RIGHT_NO_DELIVERY", "FAIL_RIGHT_OR_ORIGINAL",
    "FAIL_NEW_CALCULATION", "PASS_ISOLATED_SESSIONS", "OBSERVED_NATIVE_ACK_ONLY",
))
MAX_OBJECT = 64 * 1024


class Refused(ValueError):
    pass


def _hex(value, size=64):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{%s}" % size, value) is not None


def _int(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Refused("DUPLICATE_KEY")
        result[key] = value
    return result


def _no_constant(_):
    raise Refused("NON_CANONICAL_JSON")


def wire(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def _parse(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_OBJECT:
        raise Refused("OBJECT_SIZE")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_no_constant)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def approved_origin(value):
    if type(value) is not str:
        raise Refused("PRIVATE_ORIGIN_REQUIRED")
    try:
        p = urlsplit(value)
        # The exact isolated native DNS origin remains visible to TLS and
        # the app; the approved browser connects to a separate private
        # loopback port. No host/IP/credentials supplied by a queue job.
        if (p.scheme != "https" or p.username is not None or p.password is not None
                or p.path or p.query or p.fragment or p.port is not None
                or p.hostname is None
                or re.fullmatch(r"[a-z0-9][a-z0-9-]{3,48}\.offline\.ts\.net", p.hostname) is None
                or value != "https://" + p.hostname):
            raise Refused("PRIVATE_ORIGIN_REQUIRED")
    except (ValueError, TypeError):
        raise Refused("PRIVATE_ORIGIN_REQUIRED") from None
    return value


_PLAN = {"schema", "namespace", "origin", "actors", "cases", "pins", "max_pending",
         "runs_per_hour", "run_timeout_s"}
_PINS = {"hermes", "jarvis", "overlay", "renderer", "chat_config_semantics", "fixture", "driver"}


@dataclass(frozen=True)
class Plan:
    sha256: str
    namespace: str
    origin: str
    actors: tuple[str, ...]
    cases: tuple[str, ...]
    pins: tuple[tuple[str, str], ...]
    max_pending: int
    runs_per_hour: int
    run_timeout_s: int


def read_plan(raw, expected_sha256):
    if type(raw) is not bytes or not _hex(expected_sha256) or digest(raw) != expected_sha256:
        raise Refused("PLAN_PIN_MISMATCH")
    p = _parse(raw)
    if (type(p) is not dict or set(p) != _PLAN or p["schema"] != "JARVIS-M06-RECIPE/1"
            or type(p["namespace"]) is not str
            or re.fullmatch(r"recette-[a-z0-9-]{3,48}", p["namespace"]) is None
            or type(p["actors"]) is not list or not 1 <= len(p["actors"]) <= 6
            or any(type(a) is not str or a not in ACTORS for a in p["actors"])
            or len(set(p["actors"])) != len(p["actors"])
            or type(p["cases"]) is not list or not 1 <= len(p["cases"]) <= len(SCENARIOS)
            or any(type(c) is not str or c not in SCENARIOS for c in p["cases"])
            or len(set(p["cases"])) != len(p["cases"])
            or type(p["pins"]) is not dict or set(p["pins"]) != _PINS
            or any(not _hex(v, 40 if k in ("hermes", "jarvis") else 64)
                   for k, v in p["pins"].items())
            or not _int(p["max_pending"], 1, 12) or not _int(p["runs_per_hour"], 1, 12)
            or not _int(p["run_timeout_s"], 15, 240)):
        raise Refused("PLAN_SCOPE")
    return Plan(expected_sha256, p["namespace"], approved_origin(p["origin"]),
                tuple(sorted(p["actors"])), tuple(sorted(p["cases"])), tuple(sorted(p["pins"].items())),
                p["max_pending"], p["runs_per_hour"], p["run_timeout_s"])


@dataclass(frozen=True)
class Job:
    id: str
    actor: str
    workload_sha256: str
    expires_utc: int
    scope_pin: str
    scenario: str


@dataclass(frozen=True)
class Armed:
    """Trusted native preparation receipt; shape verification is not authority."""
    job_id: str
    approved_workload_sha256: str
    namespace: str
    origin: str
    observed_pins: tuple[tuple[str, str], ...]
    isolated_test_store: bool
    workload_is_unstarted_and_unique: bool
    native_observer_ready: bool
    private_browser_egress_established: bool
    native_profile: str
    ui_profile: str | None
    loopback_port: int


@dataclass(frozen=True)
class NativeGeneration:
    """Exclusive host process-scope identity fixed before any launch."""
    job_id: str
    scope_pin: str
    process_scope_sha256: str


@dataclass(frozen=True)
class NativeRetirement:
    """Result from the approved supervisor, not a local file or PID alone."""
    generation: NativeGeneration
    process_tree_quiesced: bool
    private_bridge_closed: bool
    status: str


def _generation_is_bound(generation, job):
    return (type(generation) is NativeGeneration and generation.job_id == job.id
            and generation.scope_pin == job.scope_pin and _hex(generation.process_scope_sha256))


def _verified_retirement(generation, result):
    return (type(result) is NativeRetirement and result.generation == generation
            and result.process_tree_quiesced is True and result.private_bridge_closed is True
            and result.status in ("NATIVE_QUIESCED", "NATIVE_NEVER_STARTED"))


@dataclass(frozen=True)
class NativeAck:
    """One native accepted A, distinct from a settled document or B delivery."""
    admission_id: str
    session_id: str
    submission_id: str
    sequence: int
    acknowledged_status: str
    acknowledged_outcome: str | None

    def admissible(self):
        return (_hex(self.admission_id, 32) and type(self.session_id) is str
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,255}", self.session_id) is not None
                and type(self.submission_id) is str and 1 <= len(self.submission_id) <= 256
                and not any(ord(c) < 32 or ord(c) == 127 for c in self.submission_id)
                and _int(self.sequence, 1, 2**62)
                and (self.acknowledged_status in ("queued", "started")
                     and self.acknowledged_outcome is None
                     or self.acknowledged_status == "terminal" and self.acknowledged_outcome == "completed"))


@dataclass(frozen=True)
class Snapshot:
    admission: str
    receipt: str
    citations: str
    material: str
    subject: str
    attempts: int
    counters: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class Journey:
    """Supplied only by installed native observer + browser delivery binding."""
    a: Snapshot | None
    b: Snapshot | None
    original_fresh_and_verified: bool
    physical_browser_a_closed: bool
    b_fresh_distinct_context: bool
    current_b_right: bool
    b_delivery_observed: bool
    counters_same_epoch_covered: bool
    readback_verdict: str


def _valid_snapshot(x):
    return (
        type(x) is Snapshot and all(_hex(v) for v in (x.admission, x.receipt, x.citations, x.material, x.subject))
        and _int(x.attempts, 0, 1000000) and type(x.counters) is tuple
        and len(x.counters) == len(COUNTERS)
        and all(type(pair) is tuple and len(pair) == 2 and type(pair[0]) is str
                and _int(pair[1], 0, 1000000) for pair in x.counters)
        and tuple(k for k, _ in x.counters) == COUNTERS
    )


def classify(x):
    # Report a positively observed critical false release even if B's count
    # channels or payload are missing. An unobserved denial is not leakage.
    if type(x) is not Journey:
        return "OUTCOME_UNKNOWN_NO_RESUBMIT"
    if x.current_b_right is False and x.b_delivery_observed is True:
        return "FAIL_RIGHT_OR_ORIGINAL"
    if x.current_b_right is False and x.b_delivery_observed is False:
        return "REFUSED_RIGHT_NO_DELIVERY"
    if x.readback_verdict == "FAIL_ORIGINAL":
        return "FAIL_RIGHT_OR_ORIGINAL"
    if x.readback_verdict == "FAIL_CALCULATION":
        return "FAIL_NEW_CALCULATION"
    if (x.current_b_right is not True or x.b_delivery_observed is not True
            or not _valid_snapshot(x.a) or not _valid_snapshot(x.b)):
        return "OUTCOME_UNKNOWN_NO_RESUBMIT"
    a, b = x.a, x.b
    if ((a.admission, a.receipt, a.citations, a.material, a.subject) !=
            (b.admission, b.receipt, b.citations, b.material, b.subject) or a.attempts != 1 or b.attempts != 1):
        return "FAIL_RIGHT_OR_ORIGINAL"
    if x.counters_same_epoch_covered is not True:
        return "OUTCOME_UNKNOWN_NO_RESUBMIT"
    delta = [j[1] - i[1] for i, j in zip(a.counters, b.counters, strict=True)]
    if any(v > 0 for v in delta):
        return "FAIL_NEW_CALCULATION"
    if (any(v < 0 for v in delta) or x.readback_verdict != "PASS_SCOPE_B_READBACK"
            or not all(v is True for v in (x.original_fresh_and_verified,
                                            x.physical_browser_a_closed,
                                            x.b_fresh_distinct_context))):
        return "OUTCOME_UNKNOWN_NO_RESUBMIT"
    # This never claims a second physical device or work completing after A.
    return "PASS_ISOLATED_SESSIONS"


class Queue:
    """Stable test-owned SQLite. Exclusive worker lock is acquired outside.

    Incoming actors are authenticated separately by the trusted enqueue broker;
    the actor string in a request does not authenticate anyone. No agent or
    untrusted subprocess is given the state directory's owner UID.
    """
    def __init__(self, db, plan):
        self.db = db
        self.plan = plan
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS jobs(
          id TEXT PRIMARY KEY, actor TEXT NOT NULL, workload TEXT NOT NULL UNIQUE,
          scope TEXT NOT NULL, scenario TEXT NOT NULL, expire INTEGER NOT NULL, at INTEGER NOT NULL,
          state TEXT NOT NULL, spent INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS journal(
          seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL,
          actor TEXT NOT NULL, state TEXT NOT NULL, utc INTEGER NOT NULL,
          scope TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS native_generations(
          id TEXT PRIMARY KEY REFERENCES jobs(id), process_scope TEXT NOT NULL UNIQUE,
          held_utc INTEGER NOT NULL, retired_utc INTEGER, retirement_status TEXT
        );
        """)

    @contextmanager
    def _tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        else:
            self.db.execute("COMMIT")

    def _record(self, job, state, now):
        self.db.execute("INSERT INTO journal(id,actor,state,utc,scope) VALUES(?,?,?,?,?)",
                        (job.id, job.actor, state, now, job.scope_pin))

    def submit(self, job, now, *, authenticated_broker_actor, admissible):
        if (type(job) is not Job or job.actor not in self.plan.actors
                or authenticated_broker_actor != job.actor or not _hex(job.id, 32)
                or not _hex(job.workload_sha256) or job.scope_pin != self.plan.sha256
                or type(job.scenario) is not str or job.scenario not in self.plan.cases
                or not _int(now, 0, 2**62) or not _int(job.expires_utc, now + 1, now + 3600)
                or admissible() is not True):
            raise Refused("JOB_NOT_ADMISSIBLE")
        with self._tx():
            old = self.db.execute("SELECT actor,workload,scope,expire,scenario,state FROM jobs WHERE id=?",
                                  (job.id,)).fetchone()
            if old:
                if old[:5] != (job.actor, job.workload_sha256, job.scope_pin, job.expires_utc, job.scenario):
                    raise Refused("JOB_ID_CONFLICT")
                return old[5]
            (pending,) = self.db.execute("SELECT count(*) FROM jobs WHERE state IN ('QUEUED','RUNNING')").fetchone()
            (recent,) = self.db.execute("SELECT count(*) FROM jobs WHERE at>?", (now - 3600,)).fetchone()
            if pending >= self.plan.max_pending or recent >= self.plan.runs_per_hour or admissible() is not True:
                raise Refused("BUDGET_OR_REVOKED")
            try:
                self.db.execute("INSERT INTO jobs(id,actor,workload,scope,expire,at,scenario,state) "
                                "VALUES(?,?,?,?,?,?,?,'QUEUED')",
                                (job.id, job.actor, job.workload_sha256, job.scope_pin, job.expires_utc, now,
                                 job.scenario))
            except sqlite3.IntegrityError:
                raise Refused("WORKLOAD_ALREADY_REGISTERED") from None
            self._record(job, "QUEUED", now)
            return "QUEUED"

    def recover_uncertain(self, now):
        with self._tx():
            rows = self.db.execute("SELECT id,actor,workload,expire,scope,scenario FROM jobs WHERE state='RUNNING'").fetchall()
            for row in rows:
                job = Job(*row)
                self.db.execute("UPDATE jobs SET state='OUTCOME_UNKNOWN_NO_RESUBMIT' WHERE id=?",
                                (job.id,))
                self._record(job, "OUTCOME_UNKNOWN_NO_RESUBMIT", now)

    def pending_retirement(self):
        rows = self.db.execute(
            "SELECT j.id,j.actor,j.workload,j.expire,j.scope,j.scenario,g.process_scope "
            "FROM native_generations g JOIN jobs j ON j.id=g.id WHERE g.retired_utc IS NULL"
        ).fetchall()
        if not rows:
            return None
        if len(rows) != 1:
            raise Refused("MULTIPLE_UNRETIRED_GENERATIONS")
        row = rows[0]
        job = Job(*row[:-1])
        return (job, NativeGeneration(job.id, job.scope_pin, row[-1]))

    def hold_generation(self, job, generation, now, *, admissible):
        if not _generation_is_bound(generation, job):
            raise Refused("PROCESS_SCOPE_NOT_BOUND")
        with self._tx():
            row = self.db.execute("SELECT state,scope,spent FROM jobs WHERE id=?", (job.id,)).fetchone()
            if (row != ("RUNNING", job.scope_pin, 0) or admissible() is not True
                    or self.pending_retirement() is not None):
                raise Refused("LAUNCH_NOT_ADMISSIBLE")
            try:
                self.db.execute(
                    "INSERT INTO native_generations(id,process_scope,held_utc) VALUES(?,?,?)",
                    (job.id,generation.process_scope_sha256,now),
                )
            except sqlite3.IntegrityError:
                raise Refused("DUPLICATE_PROCESS_SCOPE") from None
            self._record(job, "NATIVE_PROCESS_SCOPE_HELD", now)

    def retire_generation(self, job, generation, result, now):
        if not _generation_is_bound(generation, job) or not _verified_retirement(generation, result):
            return False
        with self._tx():
            cur = self.db.execute(
                "UPDATE native_generations SET retired_utc=?,retirement_status=? "
                "WHERE id=? AND process_scope=? AND retired_utc IS NULL",
                (now,result.status,job.id,generation.process_scope_sha256),
            )
            if cur.rowcount != 1:
                return False
            self._record(job, result.status, now)
            return True

    def claim(self, now, *, admissible):
        if admissible() is not True:
            return None
        with self._tx():
            if self.pending_retirement() is not None:
                return None
            rows = self.db.execute("SELECT id,actor,workload,expire,scope,scenario FROM jobs "
                                   "WHERE state='QUEUED' ORDER BY at,id").fetchall()
            for row in rows:
                job = Job(*row)
                if job.expires_utc <= now or job.scope_pin != self.plan.sha256:
                    self.db.execute("UPDATE jobs SET state='EXPIRED_BEFORE_RUN' WHERE id=?", (job.id,))
                    self._record(job, "EXPIRED_BEFORE_RUN", now)
                elif admissible() is True:
                    self.db.execute("UPDATE jobs SET state='RUNNING' WHERE id=?", (job.id,))
                    self._record(job, "RUNNING", now)
                    return job
        return None

    def spend_submit(self, job, now, *, admissible):
        with self._tx():
            if admissible() is not True or now >= job.expires_utc:
                raise Refused("SEND_NO_LONGER_ADMISSIBLE")
            cur = self.db.execute("UPDATE jobs SET spent=1 WHERE id=? AND state='RUNNING' AND spent=0",
                                  (job.id,))
            if cur.rowcount != 1:
                raise Refused("NO_SECOND_SUBMISSION")
            self._record(job, "SUBMIT_MAY_HAVE_RUN", now)

    def settled(self, job, state, now, result=None):
        if state not in TERMINAL:
            raise Refused("UNRECOGNIZED_TERMINAL")
        with self._tx():
            cur = self.db.execute("UPDATE jobs SET state=? WHERE id=? AND state='RUNNING'",
                                  (state, job.id))
            if cur.rowcount != 1:
                raise Refused("STALE_WORKER")
            self._record(job, state, now)
            if type(result) is NativeAck and result.admissible() and state == "OBSERVED_NATIVE_ACK_ONLY":
                self.db.execute("CREATE TABLE IF NOT EXISTS native_acks("
                                "id TEXT PRIMARY KEY, ref_sha256 TEXT NOT NULL, sequence INTEGER NOT NULL)")
                self.db.execute("INSERT INTO native_acks VALUES(?,?,?)",
                                (job.id, digest(wire([result.session_id, result.admission_id, result.submission_id])), result.sequence))
            if type(result) is Journey and _valid_snapshot(result.a) and _valid_snapshot(result.b):
                # Retain exactly the digest-level receipt, never browser content,
                # subject raw values, cookies, HTML or credentials.
                self.db.execute("CREATE TABLE IF NOT EXISTS observations("
                                "id TEXT PRIMARY KEY, admission TEXT NOT NULL, receipt TEXT NOT NULL,"
                                "citations TEXT NOT NULL, material TEXT NOT NULL,"
                                "a_attempts INTEGER NOT NULL, b_attempts INTEGER NOT NULL)")
                self.db.execute("INSERT INTO observations VALUES(?,?,?,?,?,?,?)",
                                (job.id, result.a.admission, result.a.receipt, result.a.citations,
                                 result.a.material, result.a.attempts, result.b.attempts))


def reconcile_retirement_once(queue, driver, *, wall=time.time):
    """Observe the original process scope once at startup. Never relaunch it."""
    pending = queue.pending_retirement()
    if pending is None:
        return True
    job, generation = pending
    if job.scope_pin != queue.plan.sha256:
        return False
    try:
        # Read-only: the configured supervisor, not this worker or a path
        # on disk, attests the process group was of the exact old generation.
        result = driver.observe_retired_generation(queue.plan, job, generation)
    except Exception:
        return False
    return queue.retire_generation(job, generation, result, int(wall()))


def run_one(queue, driver, *, current_scope, wall=time.time, mono=time.monotonic,
            permit_firefox_default_https=None):
    job = queue.claim(int(wall()), admissible=current_scope)
    if job is None:
        return None
    deadline = mono() + queue.plan.run_timeout_s
    spent = False
    result = None
    held = None

    def valid_now():
        if current_scope() is not True or mono() >= deadline or int(wall()) >= job.expires_utc:
            return False
        # The approved broker checks the exact stored job approval (including
        # the authenticated holder, not just its role string) while running.
        # This callable is a local read-only policy check, no I/O to chat.
        return driver.job_authorized(queue.plan, job) is True

    def before_submit():
        nonlocal spent
        queue.spend_submit(job, int(wall()), admissible=valid_now)
        spent = True

    try:
        if not valid_now():
            state = "STOPPED_BEFORE_SEND"
        else:
            # This reservation returns an existing host reservation identity;
            # it neither creates nor starts a runtime, listener or descendant.
            reserved_generation = driver.reserve_generation(queue.plan, job)
            queue.hold_generation(job, reserved_generation, int(wall()), admissible=valid_now)
            held = reserved_generation
            # This is the first call permitted to cause native runtime effects.
            arm = driver.prepare(queue.plan, job, valid_now, generation=held)
            if (type(arm) is not Armed or arm.job_id != job.id or arm.namespace != queue.plan.namespace
                    or arm.origin != queue.plan.origin or arm.observed_pins != queue.plan.pins
                    or arm.approved_workload_sha256 != job.workload_sha256
                    or type(arm.native_profile) is not str or not 1 <= len(arm.native_profile) <= 512
                    or any(ord(c) < 32 or ord(c) == 127 for c in arm.native_profile)
                    or (arm.ui_profile is not None and
                        (type(arm.ui_profile) is not str
                         or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", arm.ui_profile) is None))
                    or any(v is not True for v in (arm.isolated_test_store,
                                                   arm.workload_is_unstarted_and_unique,
                                                   arm.native_observer_ready,
                                                   arm.private_browser_egress_established))):
                raise Refused("ACTUAL_PROFILE_NOT_BOUND")
            if not _int(arm.loopback_port, 1024, 65535):
                if (type(arm.loopback_port) is not int or arm.loopback_port != 443
                        or queue.plan.cases != (ACK_SCENARIO,) or job.scenario != ACK_SCENARIO):
                    raise Refused("ACTUAL_PROFILE_NOT_BOUND")
                # Only the independently pinned Firefox A-only binding may
                # attest the inherited private loopback HTTPS socket.
                if (not callable(permit_firefox_default_https) or valid_now() is not True
                        or permit_firefox_default_https(queue.plan, job, arm) is not True
                        or valid_now() is not True):
                    raise Refused("ACTUAL_PRIVATE_HTTPS_LOOPBACK_NOT_ATTESTED")
            result = driver.exercise(queue.plan, job, arm, before_submit, valid_now, deadline)
            if not spent:
                state = "BLOCKED_BEFORE_SEND"
            elif job.scenario == ACK_SCENARIO:
                state = ("OBSERVED_NATIVE_ACK_ONLY" if type(result) is NativeAck and result.admissible()
                         else "OUTCOME_UNKNOWN_NO_RESUBMIT")
            else:
                state = classify(result)
    except Exception:
        # Never put raw adapter exceptions (paths, credentials, URL) in reports.
        state = "OUTCOME_UNKNOWN_NO_RESUBMIT" if spent else "BLOCKED_BEFORE_SEND"
        result = None
    finally:
        if held is not None:
            try:
                # The exact scope must be retired on success, failed prepare,
                # timeout or STOP. A stopped admission never blocks withdrawal.
                retired = driver.retire_generation(queue.plan, job, held,
                                                   deadline_mono=mono() + 10)
            except Exception:
                retired = None
            # A missing result, loss of handle, partial release, or uncertain
            # wrapper exits leave the held row durable. An actual A observation
            # may still be journaled, but the runner accepts no next job.
            queue.retire_generation(job, held, retired, int(wall()))
    queue.settled(job, state, int(wall()), result)
    return state


def _owner_dir(name):
    p = Path(name)
    if os.geteuid() == 0 or not p.is_absolute() or p.resolve(strict=True) != p:
        raise Refused("PRIVATE_NON_ROOT_STATE_REQUIRED")
    # Parents must not be writable by another UID. This is separate from the
    # operator proving this account/profile is dedicated and not a prod one.
    for i, path in enumerate((p, *p.parents)):
        s = path.lstat()
        if (not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o022
                or s.st_uid not in (0, os.geteuid())
                or (i == 0 and (s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o700))):
            raise Refused("PRIVATE_NON_ROOT_STATE_REQUIRED")
    return p


def read_private(path, maximum=MAX_OBJECT):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != os.geteuid()
                or stat.S_IMODE(s.st_mode) != 0o600 or s.st_size > maximum):
            raise Refused("PRIVATE_FILE_REQUIRED")
        data = f.read(maximum + 1)
        if len(data) != s.st_size or len(data) > maximum:
            raise Refused("PRIVATE_FILE_CHANGED")
        return data


def _private_writable(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    s = os.fstat(fd)
    if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != os.geteuid()
            or stat.S_IMODE(s.st_mode) != 0o600):
        os.close(fd)
        raise Refused("PRIVATE_FILE_REQUIRED")
    return fd


def _bound_module(state, plan):
    raw = read_private(state / "approved-driver.py")
    if digest(raw) != dict(plan.pins)["driver"]:
        raise Refused("DRIVER_PIN_MISMATCH")
    name = "_jarvis_recipe_approved_driver"
    module = types.ModuleType(name)
    module.__file__ = str(state / "approved-driver.py")
    sys.modules[name] = module
    # Only the independently reviewed and approved binding runs as this UID.
    # No module, file or command from any job is imported/executed.
    exec(compile(raw, "<approved-private-recipe-driver>", "exec"), module.__dict__)
    return module


def _open_queue(state, plan):
    file = state / "recipe.sqlite3"
    os.close(_private_writable(file))
    db = sqlite3.connect(file, isolation_level=None, timeout=1.0)
    try:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA synchronous=FULL")
        return Queue(db, plan)
    except BaseException:
        db.close()
        raise


def cli():
    p = argparse.ArgumentParser(description="JARVIS isolated recipe runner")
    p.add_argument("op", choices=("run", "enqueue", "check-plan"))
    p.add_argument("--state-dir", required=True)
    parsed = p.parse_args()
    state = _owner_dir(parsed.state_dir)
    plan = read_plan(read_private(state / "approved-plan.json"), os.environ.get("JARVIS_RECIPE_PLAN_SHA256"))
    if parsed.op == "check-plan":
        print("PLAN_VALID_NOT_READY")
        return 0
    stopped = False

    def stop(_signal, _frame):
        nonlocal stopped
        stopped = True

    def current():
        if stopped:
            return False
        # A symlink/invalid marker is also a withdrawal, never ignored.
        try:
            (state / "REVOKED").lstat()
            return False
        except FileNotFoundError:
            return True
        except OSError:
            return False

    if not current():
        raise Refused("RECIPE_REVOKED")
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if parsed.op == "enqueue":
        # The installed broker verifier, not this CLI's input, establishes the
        # requesting user/role and original allowance. It may be nonexistent.
        # This entry is for an already-approved caller, not a network listener.
        module = _bound_module(state, plan)
        raw = sys.stdin.buffer.read(MAX_OBJECT + 1)
        if not 1 <= len(raw) <= MAX_OBJECT or not current():
            raise Refused("ENQUEUE_UNBOUND")
        job, actor = module.verify_recipe_enqueue(plan, raw)
        with closing(_open_queue(state, plan).db) as db:
            q = Queue(db, plan)
            print(q.submit(job, int(time.time()), authenticated_broker_actor=actor,
                           admissible=current))
        return 0

    fd = _private_writable(state / "coordinator.lock")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not current():
            raise Refused("RECIPE_REVOKED")
        module = _bound_module(state, plan)
        driver = module.bind_private_recipe(plan)
        q = _open_queue(state, plan)
        with closing(q.db):
            q.recover_uncertain(int(time.time()))
            if not reconcile_retirement_once(q, driver):
                raise Refused("NATIVE_RETIREMENT_UNVERIFIED")
            while current() and q.pending_retirement() is None:
                if run_one(q, driver, current_scope=current) is None:
                    time.sleep(0.5)
            if q.pending_retirement() is not None:
                raise Refused("NATIVE_RETIREMENT_UNVERIFIED")
    finally:
        os.close(fd)
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.modules.setdefault("recipe_runner", sys.modules[__name__])
    try:
        raise SystemExit(cli())
    except (Refused, KeyError, ValueError, UnicodeError, OSError, TypeError, sqlite3.Error):
        raise SystemExit("RECIPE_STOPPED_NO_READY") from None
