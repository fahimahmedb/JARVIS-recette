"""M06/Recette DEV candidate B87 · tests for the cross-client continuity recipe.

Independent fixture oracle. Every client read runs in its own OS process
(process restart boundary) against a temporary canonical authority fixture.
No listener, no network, no model, no device claim, no production path, no
native test replayed. Nominal and negative expectations use exact rc, exact
observation counts and exact digests.
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import cross_client_continuity_recipe as rc

MODULE = Path(__file__).resolve().with_name("cross_client_continuity_recipe.py")
MARKER = "ATELIER-EVIDENCE-MARKER-87"


class RecipeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="b87-m06-")
        self.base = Path(self.temp.name)
        self.db = self.base / "authority.sqlite"
        self.record = {"kind": "mission", "request_id": "req-87a",
                       "mission": {"objective": "cross-client continuity",
                                   "steps": ["F02", "F16"]},
                       "evidence": [{"kind": "fixture-evidence", "text": MARKER}],
                       "atelier_status": "VERIFIED"}
        self.expected_payload = rc.build_payload(self.record)
        self.expected_sha = rc.digest(self.expected_payload)

    def tearDown(self):
        self.temp.cleanup()

    # -- helpers --------------------------------------------------------
    def run_cli(self, *args):
        proc = subprocess.run([sys.executable, str(MODULE), *map(str, args)],
                              capture_output=True, text=True, timeout=30)
        proc.body = json.loads(proc.stdout) if proc.stdout.strip() else None
        return proc

    def create(self):
        proc = self.run_cli("create", "--db", self.db)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def manifest(self, **over):
        data = {"request_id": "req-87a", "mission_state": "AUTHORIZED",
                "mission": self.record["mission"], "evidence": self.record["evidence"],
                "atelier_status": "VERIFIED", "grants": [{"client_id": "client-a"},
                                                         {"client_id": "client-b"}]}
        data.update(over)
        path = self.base / ("manifest-%d.json" % len(list(self.base.glob("manifest-*"))))
        path.write_text(json.dumps(data), "utf-8")
        return path

    def seed(self, **over):
        return self.run_cli("seed", "--db", self.db, "--manifest", self.manifest(**over))

    def read(self, client, request="req-87a"):
        return self.run_cli("read", "--db", self.db, "--client", client, "--request", request)

    def contents(self, response):
        """Receipt bytes = mission content fields, reader identity excluded."""
        return json.dumps({k: v for k, v in sorted(response.items())
                           if k != "client_id"}, sort_keys=True)

    def observations(self):
        with sqlite3.connect(self.db) as conn:
            return conn.execute("SELECT request_id,client_id,response_sha FROM observations"
                                " ORDER BY n").fetchall()

    # -- nominal --------------------------------------------------------
    def test_01_nominal_cross_client_exact_same_receipt(self):
        self.create()
        seeded = self.seed()
        self.assertEqual(seeded.returncode, 0, seeded.stderr)
        self.assertEqual(seeded.body["payload_sha"], self.expected_sha)
        a, b = self.read("client-a"), self.read("client-b")
        self.assertEqual((a.returncode, b.returncode), (0, 0))
        for proc in (a, b):
            self.assertEqual(proc.body["status"], "READBACK_OK")
            self.assertEqual(bytes.fromhex(proc.body["payload_hex"]), self.expected_payload)
            self.assertEqual(proc.body["atelier_status"], "VERIFIED")
        self.assertEqual(self.contents(a.body), self.contents(b.body))
        oracle = self.run_cli("verify", "--db", self.db, "--request", "req-87a",
                              "--expected-sha", self.expected_sha)
        self.assertEqual(oracle.returncode, 0)
        self.assertEqual(oracle.body["verdict"], "MATCH")

    def test_02_same_receipt_across_process_restart(self):
        self.create()
        self.seed()          # submit process exits here
        first = self.read("client-a")   # every read is a fresh process
        second = self.read("client-a")  # restart between submit and re-read
        self.assertEqual((first.returncode, second.returncode), (0, 0))
        self.assertEqual(first.stdout, second.stdout)  # byte-identical receipt
        self.assertEqual(self.contents(second.body), self.contents(first.body))

    def test_03_no_recomposition_after_source_drift(self):
        self.create()
        path = self.manifest()
        self.run_cli("seed", "--db", self.db, "--manifest", path)
        first = self.read("client-b")
        self.assertEqual(first.returncode, 0)
        path.write_text(json.dumps({"drifted": True}), "utf-8")
        (self.base / "source-drift.txt").write_bytes(b"mutated fixture source\n")
        again = self.read("client-b")
        self.assertEqual(again.returncode, 0)
        self.assertEqual(again.body["payload_hex"], first.body["payload_hex"])
        self.assertEqual(again.stdout, first.stdout)  # no recomposition anywhere
        self.assertEqual(bytes.fromhex(again.body["payload_hex"]), self.expected_payload)

    # -- rights change ---------------------------------------------------
    def test_04_receipt_identical_after_rights_rotation(self):
        self.create()
        self.seed()
        a = self.read("client-a")
        self.assertEqual(a.returncode, 0)
        rotated = self.run_cli("rotate-rights", "--db", self.db, "--request", "req-87a")
        self.assertEqual(rotated.returncode, 0)
        self.assertEqual(rotated.body["rights_revision"], 2)
        stale = self.read("client-a")
        self.assertEqual(stale.returncode, rc.RC_NOT_AVAILABLE)
        self.assertEqual(stale.body["reason"], "REFUSED_RIGHTS_STALE")
        self.assertNotIn("payload_hex", stale.body)
        self.assertEqual(self.run_cli("grant", "--db", self.db, "--client", "client-d",
                                      "--request", "req-87a", "--revision", 2).returncode, 0)
        d = self.read("client-d")
        self.assertEqual(d.returncode, 0)
        self.assertEqual(d.body["payload_hex"], a.body["payload_hex"])  # exact same receipt
        self.assertEqual(d.body["rights_revision"], 2)

    # -- revoke without leakage -------------------------------------------
    def test_05_revoke_no_leakage_and_no_new_observation(self):
        self.create()
        self.seed()
        self.read("client-a")
        self.read("client-b")
        before = self.observations()
        self.assertEqual(len(before), 2)
        revoked = self.run_cli("revoke", "--db", self.db, "--client", "client-a",
                               "--request", "req-87a")
        self.assertEqual(revoked.returncode, 0)
        leak = self.read("client-a")
        self.assertEqual(leak.returncode, rc.RC_NOT_AVAILABLE)
        self.assertEqual(leak.body["status"], "NOT_AVAILABLE")
        self.assertEqual(leak.body["reason"], "REFUSED_REVOKED")
        for forbidden in (MARKER, "payload_hex", self.expected_sha, "VERIFIED"):
            self.assertNotIn(forbidden, leak.stdout)
        self.assertEqual(self.observations(), before)  # revoked read stored nothing
        b = self.read("client-b")                      # other client unaffected
        self.assertEqual(b.returncode, 0)

    def test_06_withdrawn_mission_leaks_nothing(self):
        self.create()
        self.seed(request_id="req-87w", mission_state="WITHDRAWN",
                  grants=[{"client_id": "client-a"}])
        withdrawn = self.run_cli("read", "--db", self.db, "--client", "client-a",
                                 "--request", "req-87w")
        self.assertEqual(withdrawn.returncode, rc.RC_NOT_AVAILABLE)
        self.assertEqual(withdrawn.body["reason"], "REFUSED_WITHDRAWN")
        self.assertNotIn(MARKER, withdrawn.stdout)
        self.assertNotIn("payload_hex", withdrawn.stdout)
        self.assertEqual(self.observations(), [])

    # -- unknown stays unknown --------------------------------------------
    def test_07_unknown_pending_stays_unknown(self):
        self.create()
        self.seed(mission_state="PENDING_UNKNOWN", atelier_status="UNKNOWN")
        pending_sha = rc.digest(rc.build_payload({**self.record, "atelier_status": "UNKNOWN"}))
        first, second = self.read("client-a"), self.read("client-a")
        self.assertEqual((first.returncode, second.returncode), (0, 0))
        for body in (first.body, second.body):
            self.assertEqual(body["atelier_status"], "UNKNOWN")
            self.assertEqual(body["mission_state"], "PENDING_UNKNOWN")
        self.assertEqual(first.stdout, second.stdout)  # never promoted on re-read
        for fabricated in ("VERIFIED", "DONE_VERIFIED", "PASS"):
            self.assertNotIn(fabricated, first.stdout)
        oracle = self.run_cli("verify", "--db", self.db, "--request", "req-87a",
                              "--expected-sha", pending_sha)
        self.assertEqual(oracle.returncode, 0)
        self.assertEqual(oracle.body["verdict"], "MATCH")
        self.assertEqual(oracle.body["mission_state"], "PENDING_UNKNOWN")
        self.assertEqual(oracle.body["atelier_status"], "UNKNOWN")

    # -- no implicit authority --------------------------------------------
    def test_08_no_grant_is_not_implicit_authority(self):
        self.create()
        self.seed(grants=[{"client_id": "client-a"}])
        stranger = self.read("client-z")
        self.assertEqual(stranger.returncode, rc.RC_NOT_AVAILABLE)
        self.assertEqual(stranger.body["reason"], "REFUSED_NO_GRANT")
        self.assertNotIn(MARKER, stranger.stdout)
        self.assertEqual(self.observations(), [])

    def test_09_missing_request_stays_unknown(self):
        self.create()
        self.seed()
        ghost = self.read("client-a", request="req-ghost")
        self.assertEqual(ghost.returncode, rc.RC_NOT_AVAILABLE)
        self.assertEqual(ghost.body["reason"], "MISSING_REQUEST")
        self.assertNotEqual(ghost.body.get("status"), "READBACK_OK")
        oracle = self.run_cli("verify", "--db", self.db, "--request", "req-ghost",
                              "--expected-sha", self.expected_sha)
        self.assertEqual(oracle.returncode, rc.RC_ORACLE_MISMATCH)
        self.assertEqual(oracle.body["verdict"], "MISSING")

    # -- integrity and budget fail closed -----------------------------------
    def test_10_evidence_drift_fail_closed(self):
        self.create()
        self.seed()
        good = self.read("client-a")
        self.assertEqual(good.returncode, 0)
        with sqlite3.connect(self.db) as conn, conn:
            conn.execute("UPDATE missions SET payload = ? WHERE request_id = ?",
                         (b"{}", "req-87a"))
        drifted = self.read("client-a")
        self.assertEqual(drifted.returncode, rc.RC_REFUSED)
        self.assertEqual(drifted.body["reason"], "REFUSED_EVIDENCE_DRIFT")
        self.assertNotIn("payload_hex", drifted.stdout)
        self.assertNotIn(MARKER, drifted.stdout)
        oracle = self.run_cli("verify", "--db", self.db, "--request", "req-87a",
                              "--expected-sha", self.expected_sha)
        self.assertEqual(oracle.returncode, rc.RC_ORACLE_MISMATCH)
        self.assertEqual(oracle.body["verdict"], "MISMATCH")

    def test_11_only_admitted_budget_reads(self):
        self.create()
        self.seed(grants=[{"client_id": "client-a", "grant_usd_micro": 10000}])
        paid = self.read("client-a")
        self.assertEqual(paid.returncode, rc.RC_NOT_AVAILABLE)
        self.assertEqual(paid.body["reason"], "REFUSED_BUDGET")
        self.assertNotIn("payload_hex", paid.stdout)
        self.assertEqual(self.observations(), [])

    # -- scope constants: no model, no device claim, no replay --------------
    def test_12_no_model_no_device_claim_and_isolation(self):
        self.assertEqual(rc.SCOPE, "DEV_CANDIDATE_ONLY")
        self.assertEqual(rc.MODEL, "NONE_FIXTURE_ONLY")
        self.assertEqual(rc.DEVICE_CLAIM, "NONE_FIXTURE_ONLY_NO_IPHONE_CLAIM")
        self.assertEqual(rc.EXTRA_COST_USD, 0)
        self.assertEqual(rc.EXTERNAL_CALLS, 0)
        source = MODULE.read_text("utf-8")
        for banned in ("import jarvis", "import socket", "import http",
                       "import urllib"):
            self.assertNotIn(banned, source)
        self.assertTrue(rc.DEVICE_CLAIM.endswith("NO_IPHONE_CLAIM"))
        self.create()
        self.seed()
        body = self.read("client-a").body
        self.assertEqual(body["model"], "NONE_FIXTURE_ONLY")
        self.assertEqual(body["external_calls"], 0)
        self.assertEqual(body["additional_cost_usd"], 0)

    def test_13_dependency_receipts_local_only_integration_unknown(self):
        self.assertEqual(rc.SOURCES, ["PRODUCT:F02", "PRODUCT:F16", "PRODUCT:F20",
                                      "PRODUCT:F21", "PRODUCT:F23", "INT:INT03", "INT:INT04"])
        self.assertEqual(sorted(rc.DEPENDENCIES),
                         ["B36-R07-CROSS-ROLE-ACK", "B75-R08-LAB-EVIDENCE-READBACK"])
        self.assertEqual({rc.DEPENDENCIES["B36-R07-CROSS-ROLE-ACK"]["state"],
                          rc.DEPENDENCIES["B75-R08-LAB-EVIDENCE-READBACK"]["state"]},
                         {"DONE_LOCAL_NOT_LIVE_NOT_QUALIFIED", "LOCAL_INPUT_ONLY_NOT_PRODUCT_Q"})
        for entry in rc.DEPENDENCIES.values():
            self.assertTrue(entry["do_not_replay"])
            self.assertEqual(entry["integration"], "UNKNOWN_SOURCE_ABSENT_IN_TARGET_REPO")

    # -- observation ledger is exact and content-bound -----------------------
    def test_14_observations_exact_count_and_digest_bound(self):
        self.create()
        self.seed(grants=[{"client_id": "client-a"}, {"client_id": "client-b"}])
        a, b = self.read("client-a"), self.read("client-b")
        self.run_cli("revoke", "--db", self.db, "--client", "client-a", "--request", "req-87a")
        self.read("client-a")                    # revoked: must not add rows
        self.read("client-c", request="req-87a") # never granted: must not add rows
        rows = self.observations()
        self.assertEqual([r[1] for r in rows], ["client-a", "client-b"])
        self.assertEqual(rows[0][2], rc.digest(rc.canonical(a.body).encode()))
        self.assertEqual(rows[1][2], rc.digest(rc.canonical(b.body).encode()))

    def test_15_seed_validation_and_duplicate_refused(self):
        self.create()
        self.assertEqual(self.seed(request_id="../evil").returncode, rc.RC_REFUSED)
        self.seed()
        duplicate = self.seed()
        self.assertEqual(duplicate.returncode, rc.RC_REFUSED)
        self.assertEqual(duplicate.body["reason"], "DUPLICATE_SEED")
        bad = self.base / "bad.json"
        bad.write_text(json.dumps({"request_id": "req-incomplete"}), "utf-8")
        self.assertEqual(self.run_cli("seed", "--db", self.db, "--manifest", bad).returncode,
                         rc.RC_REFUSED)
        self.assertEqual(len(self.observations()), 0)
        again = self.read("client-a")            # original seed still intact
        self.assertEqual(again.returncode, 0)
        self.assertEqual(again.body["payload_sha"], self.expected_sha)


if __name__ == "__main__":
    unittest.main()
