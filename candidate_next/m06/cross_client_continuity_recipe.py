"""M06/Recette DEV candidate B87 · cross-client continuity recipe (fixture only).

Independent fixture recipe: an authorized complete mission with attached
evidence and an Atelier status is stored once as frozen canonical bytes in a
temporary canonical authority fixture (SQLite, never the runtime). Two
distinct client processes read it back across a process restart and a rights
change. The exact same mission content (receipt B == receipt A) must return,
with no recomposition from any source, a revoked grant must leak nothing, and
an unknown/pending Atelier status must stay unknown.

The verification oracle (``verify``) re-reads the stored bytes on a fresh
read-only connection and compares digests against a pre-declared reference.
It is new and independent of the read path; no native test is replayed.

Scope: DEV_CANDIDATE_ONLY. No listener, no network, no model, no device or
physical-iPhone claim, no production path, no nested provider, no new
permission, no external effect, additional cost 0 USD. Authority is explicit
per client grant; the controller here admits only model-free zero-budget
reads — nothing is implicit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

SCOPE = "DEV_CANDIDATE_ONLY"
MODEL = "NONE_FIXTURE_ONLY"
DEVICE_CLAIM = "NONE_FIXTURE_ONLY_NO_IPHONE_CLAIM"
EXTRA_COST_USD = 0
EXTERNAL_CALLS = 0
SCHEMA_VERSION = 1

# Source rows this candidate addresses (no authority is conferred by them).
SOURCES = ["PRODUCT:F02", "PRODUCT:F16", "PRODUCT:F20", "PRODUCT:F21",
           "PRODUCT:F23", "INT:INT03", "INT:INT04"]

# Scoped dependency receipts reused as local input only, without replay.
# Their source modules are absent from this repository, so integration stays
# UNKNOWN until the consumer performs its own verification.
DEPENDENCIES = {
    "B36-R07-CROSS-ROLE-ACK": {
        "receipt_sha256": "87db97259a3861a9113963b25ae5de0f02b4fa751072022c3e9fd6140be428c6",
        "state": "DONE_LOCAL_NOT_LIVE_NOT_QUALIFIED",
        "integration": "UNKNOWN_SOURCE_ABSENT_IN_TARGET_REPO",
        "do_not_replay": True,
    },
    "B75-R08-LAB-EVIDENCE-READBACK": {
        "source_sha256": "edebb9572e7844329645cbebb339fa55206cb09fc1d75974b87d72357ed2c6dc",
        "state": "LOCAL_INPUT_ONLY_NOT_PRODUCT_Q",
        "integration": "UNKNOWN_SOURCE_ABSENT_IN_TARGET_REPO",
        "do_not_replay": True,
    },
}

IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SHA256 = re.compile(r"[a-f0-9]{64}")
MISSION_STATES = ("AUTHORIZED", "PENDING_UNKNOWN", "WITHDRAWN")

RC_OK = 0
RC_NOT_AVAILABLE = 3
RC_REFUSED = 4
RC_ORACLE_MISMATCH = 5


class RecipeError(Exception):
    def __init__(self, status: str, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_payload(record: dict) -> bytes:
    """Canonical frozen bytes of the complete mission record."""
    return canonical(record).encode("utf-8")


def _ident(value: Any, label: str) -> str:
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        raise RecipeError("REFUSED", "BAD_" + label)
    return value


def connect(db: Path) -> sqlite3.Connection:
    if not Path(db).exists():
        raise RecipeError("REFUSED", "AUTHORITY_MISSING")
    conn = sqlite3.connect(str(db), timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    if conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
        conn.close()
        raise RecipeError("REFUSED", "SCHEMA_VERSION")
    return conn


def connect_ro(db: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{Path(db)}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def create(db: Path) -> None:
    """Create the temporary canonical authority fixture; never overwrite."""
    path = Path(db)
    if path.exists():
        raise RecipeError("REFUSED", "AUTHORITY_EXISTS")
    conn = sqlite3.connect(str(path))
    try:
        with conn:
            conn.executescript(
                "PRAGMA journal_mode = DELETE;"
                "PRAGMA synchronous = FULL;"
                "PRAGMA foreign_keys = ON;"
                "PRAGMA user_version = %d;" % SCHEMA_VERSION
                + """
                CREATE TABLE missions(
                  request_id TEXT PRIMARY KEY,
                  payload BLOB NOT NULL,
                  pinned_sha TEXT NOT NULL,
                  atelier_status TEXT NOT NULL,
                  state TEXT NOT NULL CHECK(state IN ('AUTHORIZED','PENDING_UNKNOWN','WITHDRAWN')),
                  rights_revision INTEGER NOT NULL CHECK(rights_revision >= 1)
                );
                CREATE TABLE grants(
                  client_id TEXT NOT NULL,
                  request_id TEXT NOT NULL,
                  revision INTEGER NOT NULL CHECK(revision >= 1),
                  grant_usd_micro INTEGER NOT NULL DEFAULT 0 CHECK(grant_usd_micro >= 0),
                  state TEXT NOT NULL CHECK(state IN ('ACTIVE','REVOKED')),
                  PRIMARY KEY(client_id, request_id)
                );
                CREATE TABLE observations(
                  n INTEGER PRIMARY KEY AUTOINCREMENT,
                  request_id TEXT NOT NULL,
                  client_id TEXT NOT NULL,
                  response_sha TEXT NOT NULL
                );
                """
            )
    finally:
        conn.close()


def seed(db: Path, manifest: dict) -> dict:
    """Freeze one complete mission record plus its explicit grants."""
    for key in ("request_id", "atelier_status", "mission", "evidence",
                "mission_state", "grants"):
        if key not in manifest:
            raise RecipeError("REFUSED", "MANIFEST_MISSING_" + key.upper())
    request_id = _ident(manifest["request_id"], "REQUEST")
    state = manifest["mission_state"]
    if state not in MISSION_STATES:
        raise RecipeError("REFUSED", "BAD_MISSION_STATE")
    if not isinstance(manifest["atelier_status"], str) or not manifest["atelier_status"]:
        raise RecipeError("REFUSED", "BAD_ATELIER_STATUS")
    record = {"kind": "mission", "request_id": request_id,
              "mission": manifest["mission"], "evidence": manifest["evidence"],
              "atelier_status": manifest["atelier_status"]}
    payload = build_payload(record)          # pre-declared canonical bytes
    pinned = digest(payload)                  # pre-declared oracle reference
    conn = connect(db)
    try:
        with conn:
            try:
                conn.execute(
                    "INSERT INTO missions(request_id,payload,pinned_sha,"
                    "atelier_status,state,rights_revision) VALUES(?,?,?,?,?,1)",
                    (request_id, payload, pinned, manifest["atelier_status"], state))
                for grant in manifest["grants"]:
                    conn.execute(
                        "INSERT INTO grants(client_id,request_id,revision,"
                        "grant_usd_micro,state) VALUES(?,?,1,?,'ACTIVE')",
                        (_ident(grant["client_id"], "CLIENT"), request_id,
                         int(grant.get("grant_usd_micro", 0))))
            except sqlite3.IntegrityError:
                raise RecipeError("REFUSED", "DUPLICATE_SEED")
    finally:
        conn.close()
    return {"status": "SEEDED", "request_id": request_id, "payload_sha": pinned}


def _refusal(reason: str) -> dict:
    # No payload, evidence or Atelier content keys are ever present here.
    return {"status": "NOT_AVAILABLE", "reason": reason, "scope": SCOPE,
            "model": MODEL, "device_claim": DEVICE_CLAIM,
            "external_calls": EXTERNAL_CALLS, "additional_cost_usd": EXTRA_COST_USD}


def read(db: Path, client_id: str, request_id: str) -> dict:
    """Return the stored mission bytes verbatim to an explicitly granted client."""
    client_id = _ident(client_id, "CLIENT")
    request_id = _ident(request_id, "REQUEST")
    conn = connect(db)
    try:
        mission = conn.execute("SELECT * FROM missions WHERE request_id = ?",
                               (request_id,)).fetchone()
        if mission is None:
            return _refusal("MISSING_REQUEST")            # unknown stays unknown
        grant = conn.execute("SELECT * FROM grants WHERE client_id = ? AND request_id = ?",
                             (client_id, request_id)).fetchone()
        if grant is None:
            return _refusal("REFUSED_NO_GRANT")           # no implicit authority
        if grant["state"] != "ACTIVE":
            return _refusal("REFUSED_REVOKED")
        if grant["grant_usd_micro"] != 0:
            return _refusal("REFUSED_BUDGET")             # only admitted budget
        if mission["state"] == "WITHDRAWN":
            return _refusal("REFUSED_WITHDRAWN")
        if grant["revision"] != mission["rights_revision"]:
            return _refusal("REFUSED_RIGHTS_STALE")
        payload = bytes(mission["payload"])
        if digest(payload) != mission["pinned_sha"]:
            return {"status": "REFUSED", "reason": "REFUSED_EVIDENCE_DRIFT",
                    "request_id": request_id, "scope": SCOPE}
        response = {"status": "READBACK_OK", "request_id": request_id,
                    "client_id": client_id, "scope": SCOPE, "model": MODEL,
                    "device_claim": DEVICE_CLAIM, "external_calls": EXTERNAL_CALLS,
                    "additional_cost_usd": EXTRA_COST_USD,
                    "rights_revision": mission["rights_revision"],
                    "mission_state": mission["state"],
                    "atelier_status": mission["atelier_status"],
                    "payload_sha": mission["pinned_sha"],
                    "payload_hex": payload.hex()}
        with conn:
            conn.execute("INSERT INTO observations(request_id,client_id,response_sha)"
                         " VALUES(?,?,?)",
                         (request_id, client_id, digest(canonical(response).encode())))
        return response
    finally:
        conn.close()


def verify(db: Path, request_id: str, expected_sha: str) -> dict:
    """Independent oracle: fresh read-only re-read versus pre-declared digest."""
    request_id = _ident(request_id, "REQUEST")
    if not isinstance(expected_sha, str) or not SHA256.fullmatch(expected_sha):
        raise RecipeError("REFUSED", "BAD_EXPECTED_SHA")
    conn = connect_ro(db)
    try:
        row = conn.execute("SELECT * FROM missions WHERE request_id = ?",
                           (request_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return {"verdict": "MISSING", "request_id": request_id}
    stored = digest(bytes(row["payload"]))
    verdict = "MATCH" if stored == expected_sha == row["pinned_sha"] else "MISMATCH"
    return {"verdict": verdict, "request_id": request_id, "expected_sha": expected_sha,
            "stored_sha": stored, "pinned_sha": row["pinned_sha"],
            "atelier_status": row["atelier_status"], "mission_state": row["state"]}


def revoke(db: Path, client_id: str, request_id: str) -> int:
    conn = connect(db)
    try:
        with conn:
            cur = conn.execute(
                "UPDATE grants SET state = 'REVOKED' WHERE client_id = ? AND "
                "request_id = ? AND state = 'ACTIVE'",
                (_ident(client_id, "CLIENT"), _ident(request_id, "REQUEST")))
            return cur.rowcount
    finally:
        conn.close()


def rotate_rights(db: Path, request_id: str) -> dict:
    """Rights change: existing grants become stale, new grants re-admitted."""
    conn = connect(db)
    try:
        with conn:
            cur = conn.execute(
                "UPDATE missions SET rights_revision = rights_revision + 1 "
                "WHERE request_id = ?", (_ident(request_id, "REQUEST"),))
            if cur.rowcount != 1:
                raise RecipeError("REFUSED", "REQUEST_MISSING")
            revision = conn.execute("SELECT rights_revision FROM missions WHERE request_id = ?",
                                    (_ident(request_id, "REQUEST"),)).fetchone()[0]
        return {"status": "ROTATED", "request_id": request_id, "rights_revision": revision}
    finally:
        conn.close()


def grant(db: Path, client_id: str, request_id: str, revision: int,
          grant_usd_micro: int = 0) -> int:
    conn = connect(db)
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO grants(client_id,request_id,revision,grant_usd_micro,state)"
                " VALUES(?,?,?,?, 'ACTIVE')",
                (_ident(client_id, "CLIENT"), _ident(request_id, "REQUEST"),
                 int(revision), int(grant_usd_micro)))
            return cur.rowcount
    except sqlite3.IntegrityError:
        raise RecipeError("REFUSED", "GRANT_EXISTS")
    finally:
        conn.close()


def _print(value: dict) -> int:
    print(canonical(value))
    return RC_OK


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(prog="cross_client_continuity_recipe")
    sub = parser.add_subparsers(dest="cmd", required=True)
    create_p = sub.add_parser("create"); create_p.add_argument("--db", required=True)
    seed_p = sub.add_parser("seed")
    seed_p.add_argument("--db", required=True); seed_p.add_argument("--manifest", required=True)
    read_p = sub.add_parser("read")
    read_p.add_argument("--db", required=True); read_p.add_argument("--client", required=True)
    read_p.add_argument("--request", required=True)
    verify_p = sub.add_parser("verify")
    verify_p.add_argument("--db", required=True); verify_p.add_argument("--request", required=True)
    verify_p.add_argument("--expected-sha", required=True)
    revoke_p = sub.add_parser("revoke")
    revoke_p.add_argument("--db", required=True); revoke_p.add_argument("--client", required=True)
    revoke_p.add_argument("--request", required=True)
    rotate_p = sub.add_parser("rotate-rights"); rotate_p.add_argument("--db", required=True)
    rotate_p.add_argument("--request", required=True)
    grant_p = sub.add_parser("grant")
    grant_p.add_argument("--db", required=True); grant_p.add_argument("--client", required=True)
    grant_p.add_argument("--request", required=True); grant_p.add_argument("--revision", required=True, type=int)
    grant_p.add_argument("--grant-usd-micro", default=0, type=int)
    args = parser.parse_args(argv)
    db = Path(args.db)
    try:
        if args.cmd == "create":
            create(db); return _print({"status": "CREATED", "scope": SCOPE})
        if args.cmd == "seed":
            return _print(seed(db, json.loads(Path(args.manifest).read_text("utf-8"))))
        if args.cmd == "read":
            response = read(db, args.client, args.request)
            _print(response)
            return {"READBACK_OK": RC_OK, "NOT_AVAILABLE": RC_NOT_AVAILABLE,
                    "REFUSED": RC_REFUSED}[response["status"]]
        if args.cmd == "verify":
            verdict = verify(db, args.request, args.expected_sha)
            _print(verdict)
            return RC_OK if verdict["verdict"] == "MATCH" else RC_ORACLE_MISMATCH
        if args.cmd == "revoke":
            updated = revoke(db, args.client, args.request)
            if updated != 1:
                _print({"status": "REFUSED", "reason": "GRANT_NOT_ACTIVE"})
                return RC_REFUSED
            return _print({"status": "REVOKED", "client_id": args.client, "request_id": args.request})
        if args.cmd == "rotate-rights":
            return _print(rotate_rights(db, args.request))
        if args.cmd == "grant":
            grant(db, args.client, args.request, args.revision, args.grant_usd_micro)
            return _print({"status": "GRANTED", "client_id": args.client,
                           "request_id": args.request, "revision": args.revision})
    except RecipeError as exc:
        print(canonical({"status": exc.status, "reason": exc.reason}))
        return RC_REFUSED
    raise RecipeError("REFUSED", "BAD_COMMAND")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
