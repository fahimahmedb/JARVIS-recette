"""An ephemeral broker for one owner-approved GitHub VM, never an external service."""
from contextlib import closing
from dataclasses import dataclass, field
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from recipe_approval import BrokerGrant, verify_grant, _DOMAIN, _SCHEMA
from recipe_launch_plan import derive_recipe_workload
from recipe_operator_binding import BrokerReceipt, bind_operator_recipe
from recipe_runner import (ACK_SCENARIO, Job, Plan, Refused, _hex, _int, _open_queue,
                           _owner_dir, _parse, _private_writable, digest, read_plan, wire)

_KIND="JARVIS-M06-ISOLATED-FIREFOX-A-GITHUB-JOB/1"
_FIELD={"schema","repository","dispatch","run_id","attempt","approved_commit","purpose","state",
        "scope_sha256","asset_sha256","origin","expires_utc","pins"}
_EPHEMERAL="workflow_dispatch"
_PURPOSE="j1-firefox-a-once"
_PIN_FIELDS={"hermes","jarvis","overlay","renderer","chat_config_semantics","fixture","driver"}


def _trusted_spec_bytes(path):
    p=Path(path)
    if os.geteuid()==0 or not p.is_absolute() or p.resolve(strict=True)!=p:
        raise Refused("EXACT_ROOT_OWNER_JOB_SPEC_REQUIRED")
    for d in p.parents:
        q=d.lstat()
        if (not stat.S_ISDIR(q.st_mode) or q.st_uid!=0 or q.st_mode&0o022 or os.access(d,os.W_OK)):
            raise Refused("EXACT_ROOT_OWNER_JOB_SPEC_REQUIRED")
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),"rb") as f:
        sb=os.fstat(f.fileno())
        if (not stat.S_ISREG(sb.st_mode) or sb.st_uid!=0 or sb.st_nlink!=1
                or stat.S_IMODE(sb.st_mode)!=0o444 or not 1<=sb.st_size<=8192 or os.access(p,os.W_OK)):
            raise Refused("EXACT_ROOT_OWNER_JOB_SPEC_REQUIRED")
        raw=f.read(8193)
        after=p.lstat()
        ident=lambda s:(s.st_dev,s.st_ino,s.st_mtime_ns,s.st_ctime_ns,s.st_size)
        if ident(sb)!=ident(after) or len(raw)!=sb.st_size:
            raise Refused("APPROVED_JOB_SPEC_CHANGED")
        return raw


@dataclass(frozen=True)
class PreparedScope:
    state: Path
    run_id: int
    plan: Plan
    plan_wire: bytes=field(repr=False)
    job: Job
    fixture_projection: bytes=field(repr=False)
    host_scope_sha256: str
    still_current: object=field(repr=False)


def prepare_scope(path,expected_dispatch_sha256,*,expected_asset_sha256, accepted_environment,
                  fixture_projection, approved_source_pins, deadline_mono, wall=time.time, mono=time.monotonic):
    """Called under the isolated non-admin unit; its GitHub bootstrap pins spec.

    accepted_environment validates the real systemd socket/namespace and same
    isolated operator installation. It is not a field chosen by a job.
    """
    raw=_trusted_spec_bytes(path)
    if (not _hex(expected_dispatch_sha256) or digest(raw)!=expected_dispatch_sha256
            or not callable(accepted_environment) or not callable(wall) or not callable(mono)
            or type(deadline_mono) not in (int,float) or not 30<deadline_mono-mono()<240):
        raise Refused("APPROVED_DISPATCH_NOT_CURRENT")
    row=_parse(raw)
    if (type(row) is not dict or set(row)!=_FIELD or raw!=wire(row)
            or row["schema"]!=_KIND or row["repository"]!="fahimahmedb/JARVIS-recette"
            or row["dispatch"]!=_EPHEMERAL or row["purpose"]!=_PURPOSE
            or not _int(row["run_id"],1,2**63-1) or not _int(row["attempt"],1,1)
            or not _hex(row["approved_commit"],40) or not _hex(row["scope_sha256"])
            or not _hex(expected_asset_sha256) or row["asset_sha256"]!=expected_asset_sha256
            or type(row["origin"]) is not str
            or not re.fullmatch(r"https://j1-[a-f0-9]{12}\.offline\.ts\.net",row["origin"])
            or type(approved_source_pins) is not dict or set(approved_source_pins)!=_PIN_FIELDS
            or row["pins"]!=approved_source_pins
            or type(fixture_projection) is not bytes
            or digest(fixture_projection)!=approved_source_pins["fixture"]
            or not _int(row["expires_utc"],int(wall())+30,int(wall())+900)):
        raise Refused("APPROVED_DISPATCH_NOT_CURRENT")
    state=_owner_dir(row["state"])
    marker=state/"REVOKED"
    # The same immutable launch and ordinary local policy must continue to
    # permit this one synthetic job. EOF/failure/unknown is a refusal.
    def current():
        try:
            if (int(wall())>=row["expires_utc"] or mono()>=deadline_mono
                    or _trusted_spec_bytes(path)!=raw):
                return False
            try:
                marker.lstat()
                return False
            except FileNotFoundError:
                pass
            return accepted_environment(row["scope_sha256"],row["origin"]) is True
        except (OSError,ValueError,TypeError):
            return False

    if current() is not True:
        raise Refused("APPROVED_DISPATCH_NOT_CURRENT")
    unique=digest(b"jarvis-firefox-a-dispatch\x00"+raw)
    now=int(wall())
    maxrun=min(240,row["expires_utc"]-now-1,int(deadline_mono-mono())-1)
    if maxrun<30:
        raise Refused("APPROVED_DISPATCH_WINDOW_TOO_SHORT")
    wire_plan=wire({"schema":"JARVIS-M06-RECIPE/1","namespace":"recette-"+unique[:24],
                    "origin":row["origin"],"actors":["M06"],"cases":[ACK_SCENARIO],
                    "pins":approved_source_pins,"max_pending":1,"runs_per_hour":1,
                    "run_timeout_s":maxrun})
    plan=read_plan(wire_plan,digest(wire_plan))
    job_id=unique[:32]
    request=derive_recipe_workload(plan,job_id,fixture_projection)[1]
    job=Job(job_id,"M06",request,now+maxrun,plan.sha256,ACK_SCENARIO)
    return PreparedScope(state,row["run_id"],plan,wire_plan,job,fixture_projection,row["scope_sha256"],current)


def bind_and_enqueue_once(prepared, *, native_observer, test_login, approved_firefox_a_factory,
                          wall=time.time, mono=time.monotonic):
    """Sign one scoped ephemeral command; maintain original in memory only."""
    if type(prepared) is not PreparedScope or prepared.still_current() is not True:
        raise Refused("APPROVED_DISPATCH_NOT_CURRENT")
    s=prepared.state
    fd=_private_writable(s/"coordinator.lock")
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        db_path=s/"recipe.sqlite3"
        if os.path.lexists(db_path):
            raise Refused("NO_RESUBMIT_PREVIOUS_ATTEMPT")
        plan,job=prepared.plan,prepared.job
        # The ephemeral broker is distinct from app/document owners. No later
        # work, ambient service account or new scope can use this signing key.
        key=Ed25519PrivateKey.generate()
        public=key.public_key().public_bytes_raw()
        issued=int(wall())
        subject=digest(wire([_KIND,prepared.run_id,prepared.host_scope_sha256,job.id]))
        body={"schema":_SCHEMA,"namespace":plan.namespace,"scope_sha256":plan.sha256,
              "job_id":job.id,"actor":job.actor,"subject_sha256":subject,
              "workload_sha256":job.workload_sha256,"scenario":job.scenario,"issued_utc":issued,
              "expires_utc":job.expires_utc,"grant_revision":1}
        payload=_DOMAIN+wire(body)
        envelope=wire({"grant":body,"signature":key.sign(payload).hex()})
        del key
        original=BrokerReceipt(digest(payload),envelope)

        def current_grant(verified):
            return (type(verified) is BrokerGrant and verified.job==job
                    and verified.subject_sha256==subject and verified.grant_revision==1
                    and verified.signed_body_sha256==original.permit_body_sha256
                    and prepared.still_current() is True)

        def original_grant_for_job(j):
            return original if type(j) is Job and j==job and prepared.still_current() is True else None

        binding=bind_operator_recipe(plan,broker_public_key=public,expected_broker_sha256=digest(public),
                 fixture_projection=prepared.fixture_projection,current_grant=current_grant,
                 original_grant_for_job=original_grant_for_job,native_observer=native_observer,
                 test_login=test_login,approved_firefox_a_factory=approved_firefox_a_factory,wall=wall,mono=mono)
        verified_job,actor=binding.verify_recipe_enqueue(plan,envelope)
        if verified_job!=job or actor!=job.actor or prepared.still_current() is not True:
            raise Refused("APPROVED_ONLY_JOB_REQUIRED")
        with os.fdopen(os.open(s/"approved-plan.json",
                os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600),"wb") as saved:
            saved.write(prepared.plan_wire)
            saved.flush()
            os.fsync(saved.fileno())
        q=_open_queue(s,plan)
        with closing(q.db):
            if q.submit(job,int(wall()),authenticated_broker_actor=actor,
                        admissible=prepared.still_current)!="QUEUED":
                raise Refused("APPROVED_ONLY_JOB_REQUIRED")
        return binding
    finally:
        os.close(fd)
