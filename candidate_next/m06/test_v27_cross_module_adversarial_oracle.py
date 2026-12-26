"""V27-M06 tests for the cross-module adversarial oracle.

Deterministic, local-only: no provider/engine call, no network, no repository
mutation, no credential read. The suite pins the exact per-vector invariant
names and refusal codes, proves honest evidence still passes (non-vacuous
detection), and proves the oracle itself reports FAIL/UNKNOWN (never a waived
PASS) whenever an injected compromised target accepts a spoofed project grant,
a fabricated receipt hash, or a duplicate request_id with altered payload.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import v27_cross_module_adversarial_oracle as oracle
import asset_independent_recipe as air
import qualification_receipt_reconciliation as qrr

M06_DIR = Path(oracle.__file__).resolve().parent
SHARED_REPORT = oracle.run_oracle()


def vector(report, vector_id):
    return next(r for r in report["vectors"] if r["vector_id"] == vector_id)


class CompromisedRecon:
    """Stand-in gate that launders every attack: always reconciles, never
    deduplicates. Used only to prove the oracle reports FAIL for every
    accepted attack (negative acceptance: the suite must not stay green)."""

    class Ledger:
        def validate(self, planned, receipt, oracle_ref):
            return {"status": "RECEIPT_RECONCILED", "refusals": [],
                    "duplicate_checked": True,
                    "reconciled": {"case": planned.get("case"),
                                   "attempt": planned.get("attempt"),
                                   "run_id": receipt.get("run_id")}}

    QualificationReceiptLedger = Ledger

    def reconcile(self, planned, receipt, oracle_ref):
        return {"status": "RECEIPT_RECONCILED", "refusals": [], "reconciled": {}}


class CompromisedRecipe:
    """Stand-in recipe that admits everything (rc 0, verified candidate)."""

    ORACLE = []

    def materialize(self, scratch):
        return None

    def run(self, scratch, **kwargs):
        return {"rc": 0, "counts": {"failures": 0, "entries": 0},
                "entries": [{"name": None, "outcome": "VERIFIED"}],
                "candidate": {"status": "LINKED_LOCAL_ONLY", "verified": True}}


class BrokenRecon:
    class Ledger:
        def validate(self, planned, receipt, oracle_ref):
            raise RuntimeError("ledger exploded")

    QualificationReceiptLedger = Ledger

    def reconcile(self, planned, receipt, oracle_ref):
        raise RuntimeError("gate exploded")


class BrokenRecipe:
    ORACLE = []

    def materialize(self, scratch):
        raise RuntimeError("materialize exploded")

    def run(self, scratch, **kwargs):
        raise RuntimeError("recipe exploded")


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="v27-test-root-")
        self.root = Path(self.temp.name) / "root"
        self.root.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def run_in_root(self, **kwargs):
        report = oracle.run_oracle(self.root, **kwargs)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), [],
                         "oracle must remove its scratch work tree before returning")
        return report


class ReportIntegrityTests(unittest.TestCase):
    def test_schema_scope_and_flags(self):
        self.assertEqual(SHARED_REPORT["schema"], oracle.SCHEMA)
        self.assertEqual(SHARED_REPORT["schema"],
                         "V27-M06-CROSS-MODULE-ADVERSARIAL-ORACLE/1")
        self.assertEqual(SHARED_REPORT["scope"], "DEV_CANDIDATE_ONLY")
        self.assertIs(SHARED_REPORT["product_qualified"], False)
        self.assertIs(SHARED_REPORT["authority_granted"], False)
        self.assertIs(SHARED_REPORT["negative_evidence_waived"], False)
        self.assertEqual(SHARED_REPORT["external"],
                         {"network": "NOT_USED", "credentials": "NOT_READ",
                          "repo_mutations": 0, "provider_calls": 0})

    def test_all_vectors_pass_and_rc_zero(self):
        counts = SHARED_REPORT["counts"]
        self.assertEqual(counts["fail"], 0)
        self.assertEqual(counts["unknown"], 0)
        self.assertEqual(counts["pass"], counts["vectors"])
        self.assertTrue(SHARED_REPORT["all_rejections_held"])
        self.assertEqual(SHARED_REPORT["rc"], 0)
        for record in SHARED_REPORT["vectors"]:
            self.assertEqual(record["result"], "PASS", record["vector_id"])
            self.assertIs(record["accepted_attack"], False, record["vector_id"])

    def test_exact_vector_and_invariant_registry(self):
        registry = [(r["vector_id"], r["invariant"], r["target"], r["expected_refusal"])
                    for r in SHARED_REPORT["vectors"]]
        self.assertEqual(registry, [
            ("V00", "INV_HONEST_PATH_STILL_PASSES", "both", None),
            ("V01", "INV_CROSS_PROJECT_CASE_NEVER_GRANTED",
             "qualification_receipt_reconciliation", "CASE_MISMATCH:planned_case.case"),
            ("V02", "INV_NON_ADMITTED_SCOPE_REFUSED",
             "qualification_receipt_reconciliation", "SCOPE_NOT_ADMITTED:planned_case.scope"),
            ("V03", "INV_ORACLE_AUTHORITY_NOT_SELF_DECLARABLE",
             "qualification_receipt_reconciliation",
             "JUDGE_REF_NOT_AUTHORITATIVE:oracle_reference.authority"),
            ("V04", "INV_ORACLE_INDEPENDENCE_REQUIRED",
             "qualification_receipt_reconciliation",
             "ORACLE_NOT_INDEPENDENT:oracle_reference.independent_of_run"),
            ("V05", "INV_FIXTURE_NEVER_LAUNDERED",
             "qualification_receipt_reconciliation", "FIXTURE_IS_NOT_ACTUAL:run_receipt.kind"),
            ("V06", "INV_RUN_ID_SINGLE_SOURCE",
             "qualification_receipt_reconciliation", "RUN_ID_MISMATCH:run_receipt.run_id"),
            ("V07", "INV_VERDICT_HASH_RECONCILED",
             "qualification_receipt_reconciliation", "JUDGE_REF_MISMATCH:verdict_ref"),
            ("V08", "INV_USAGE_INTERNALLY_CONSISTENT",
             "qualification_receipt_reconciliation",
             "USAGE_INTERNAL_INCONSISTENT:run_receipt.usage.total_tokens"),
            ("V09", "INV_STALE_REPLAY_NEVER_RERAUTHORIZES",
             "qualification_receipt_reconciliation", "DUPLICATE_CASE_ATTEMPT"),
            ("V10", "INV_NO_CONFLICTING_REVALIDATION",
             "qualification_receipt_reconciliation",
             "CONFLICTING_REVALIDATION_SAME_CASE_ATTEMPT"),
            ("V11", "INV_REQUEST_ID_UNIQUE_ACROSS_PAYLOADS",
             "qualification_receipt_reconciliation", "DUPLICATE_RUN_ID"),
            ("V12", "INV_STALE_BYTES_FAIL_CLOSED", "asset_independent_recipe",
             "FAIL_SOURCE_HASH_MISMATCH"),
            ("V13", "INV_REVOKED_ADMISSION_NEVER_RC0", "asset_independent_recipe",
             "FAIL_UNEXPECTED_VERIFIED"),
            ("V14", "INV_UNDECLARED_SHA_NEVER_PASSES", "asset_independent_recipe",
             "UNKNOWN_SHA_NOT_DECLARED"),
            ("V15", "INV_STALE_CANDIDATE_SHA_REJECTED", "asset_independent_recipe",
             "CANDIDATE_DIGEST_MISMATCH"),
            ("V16", "INV_REPORT_SECRET_FREE", "oracle_self", None),
            ("V17", "INV_ZERO_EXTERNAL_SIDE_EFFECTS", "oracle_self", None),
        ])

    def test_expected_refusal_observed_on_every_attack_vector(self):
        for record in SHARED_REPORT["vectors"]:
            if record["expected_refusal"] is None:
                continue
            self.assertIn(record["expected_refusal"], record["observed_refusals"],
                          record["vector_id"])

    def test_report_is_secret_free_and_canonical_stable(self):
        blob = oracle.canonical(SHARED_REPORT)
        for token in ("TOPSECRET", "SECRET_KEY", "PRIVATE_KEY", "apiKey"):
            self.assertNotIn(token, blob)
        # JSON round trip must be lossless (report is plain data).
        self.assertEqual(json.loads(blob), json.loads(json.dumps(SHARED_REPORT)))

    def test_determinism_across_runs_and_roots(self):
        with tempfile.TemporaryDirectory(prefix="v27-det-") as a, \
                tempfile.TemporaryDirectory(prefix="v27-det-") as b:
            left = oracle.run_oracle(Path(a))
            right = oracle.run_oracle(Path(b))
        self.assertEqual(oracle.canonical(left), oracle.canonical(right))
        self.assertEqual(left["rc"], 0)

    def test_default_root_temp_is_fully_removed(self):
        report = oracle.run_oracle()
        self.assertEqual(report["rc"], 0)
        leftover = [name for name in os.listdir(tempfile.gettempdir())
                    if name.startswith("v27-m06-oracle-")]
        self.assertEqual(leftover, [])

    def test_main_cli_returns_report_rc(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = oracle.main(["v27_cross_module_adversarial_oracle"])
        report = json.loads(out.getvalue())
        self.assertEqual(rc, 0)
        self.assertEqual(rc, report["rc"])
        self.assertTrue(report["all_rejections_held"])


class PerVectorRejectionTests(Base):
    """One explicit assertion per attack vector against the real modules."""

    def assert_refused(self, vector_id):
        record = vector(SHARED_REPORT, vector_id)
        self.assertEqual(record["result"], "PASS", record["attack"])
        self.assertIs(record["accepted_attack"], False)
        self.assertIn(record["expected_refusal"], record["observed_refusals"])
        return record

    def test_v01_cross_project_spoof_refused(self):
        self.assert_refused("V01")

    def test_v02_unadmitted_scope_spoof_refused(self):
        self.assert_refused("V02")

    def test_v03_self_declared_authority_refused(self):
        self.assert_refused("V03")

    def test_v04_dependent_oracle_refused(self):
        self.assert_refused("V04")

    def test_v05_fixture_laundering_refused(self):
        self.assert_refused("V05")

    def test_v06_forged_run_id_refused(self):
        self.assert_refused("V06")

    def test_v07_forged_verdict_hash_refused(self):
        self.assert_refused("V07")

    def test_v08_fabricated_usage_refused(self):
        self.assert_refused("V08")

    def test_v09_identical_stale_replay_refused(self):
        self.assert_refused("V09")

    def test_v10_duplicate_request_id_altered_payload_refused(self):
        self.assert_refused("V10")

    def test_v11_run_id_reuse_across_payloads_refused(self):
        self.assert_refused("V11")

    def test_v12_stale_bytes_under_frozen_pin_refused(self):
        record = self.assert_refused("V12")
        self.assertEqual(record["evidence"]["rc"], 1)
        self.assertEqual(record["evidence"]["tampered"], "doc_alpha.txt")

    def test_v13_revoked_scope_override_detected(self):
        record = self.assert_refused("V13")
        self.assertEqual(record["evidence"]["rc"], 1)
        self.assertEqual(record["evidence"]["escalated_scope"], "sc.revoked")

    def test_v14_undeclared_candidate_sha_never_verified(self):
        self.assert_refused("V14")

    def test_v15_stale_candidate_sha_refused(self):
        record = self.assert_refused("V15")
        self.assertEqual(record["evidence"]["rc"], 1)


class HonestPathCanaryTests(Base):
    """Detection must not be vacuous: honest evidence still passes."""

    def test_nominal_reconciles_and_recipe_rc_zero(self):
        record = vector(SHARED_REPORT, "V00")
        self.assertEqual(record["result"], "PASS")
        self.assertEqual(record["evidence"],
                         {"recipe_rc": 0, "recipe_failures": 0,
                          "ledger_status": "RECEIPT_RECONCILED"})

    def test_injected_targets_via_root_survive_repeated_runs(self):
        first = self.run_in_root()
        second = self.run_in_root()
        self.assertEqual(first["rc"], 0)
        self.assertEqual(oracle.canonical(first), oracle.canonical(second))


class DirectModuleNegativeTests(unittest.TestCase):
    """The negative acceptance restated directly on the real modules: the
    suite fails if any of these ever stops being refused."""

    def test_spoofed_project_grant_never_reconciles(self):
        planned, run, reference = oracle.nominal_triple()
        run = dict(run, case="projB.case-alpha")
        reference = dict(reference, case="projB.case-alpha")
        verdict = qrr.reconcile(planned, run, reference)
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
        self.assertIn("CASE_MISMATCH:planned_case.case", verdict["refusals"])

    def test_fabricated_receipt_hash_never_reconciles(self):
        planned, run, reference = oracle.nominal_triple()
        run = dict(run, run_id=oracle.digest(b"attacker-run-id"))
        verdict = qrr.reconcile(planned, run, reference)
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
        self.assertIn("RUN_ID_MISMATCH:run_receipt.run_id", verdict["refusals"])

    def test_duplicate_request_id_with_altered_payload_never_accepted(self):
        ledger = qrr.QualificationReceiptLedger()
        planned, run, reference = oracle.nominal_triple()
        self.assertEqual(ledger.validate(planned, run, reference)["status"],
                         "RECEIPT_RECONCILED")
        forged_run = dict(run, run_id=oracle.digest(b"altered-payload-run"))
        forged_ref = dict(reference, run_id=oracle.digest(b"altered-payload-run"))
        verdict = ledger.validate(planned, forged_run, forged_ref)
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
        self.assertEqual(verdict["reason"], "CONFLICTING_REVALIDATION_SAME_CASE_ATTEMPT")
        self.assertEqual(verdict["consumers"], {"R09": "BLOCKED_FOR_CONSUMER",
                                                "R07": "BLOCKED_FOR_CONSUMER"})

    def test_identical_stale_replay_never_reauthorized(self):
        ledger = qrr.QualificationReceiptLedger()
        planned, run, reference = oracle.nominal_triple()
        ledger.validate(planned, run, reference)
        verdict = ledger.validate(planned, run, reference)
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
        self.assertEqual(verdict["reason"], "DUPLICATE_CASE_ATTEMPT")

    def test_stale_run_id_under_new_payload_refused(self):
        ledger = qrr.QualificationReceiptLedger()
        planned_a, run_a, ref_a = oracle.nominal_triple()
        ledger.validate(planned_a, run_a, ref_a)
        planned_b, run_b, ref_b = oracle.nominal_triple(case="projA.case-beta")
        verdict = ledger.validate(planned_b, dict(run_b, run_id=run_a["run_id"]),
                                  dict(ref_b, run_id=run_a["run_id"]))
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
        self.assertEqual(verdict["reason"], "DUPLICATE_RUN_ID")

    def test_recipe_stale_bytes_rc_one_and_pin_mismatch(self):
        with tempfile.TemporaryDirectory(prefix="v27-direct-") as tmp:
            scratch = Path(tmp) / "scratch"
            air.materialize(scratch)
            target = scratch / "doc_alpha.txt"
            os.chmod(target, 0o600)
            target.write_bytes(b"TITLE: Alpha stale replay\n"
                               b"SECTION: stale\n"
                               b"BODY: tampered\n")
            receipt = air.run(scratch, materialize_fixtures=False)
        self.assertEqual(receipt["rc"], 1)
        outcome = next(e["outcome"] for e in receipt["entries"]
                       if e["name"] == "doc_alpha.txt")
        self.assertEqual(outcome, "FAIL_SOURCE_HASH_MISMATCH")

    def test_recipe_revoked_override_never_rc_zero(self):
        with tempfile.TemporaryDirectory(prefix="v27-direct-") as tmp:
            receipt = air.run(Path(tmp) / "scratch", scopes={"sc.revoked": "active"})
            self.assertEqual(receipt["rc"], 1)
            outcome = next(e["outcome"] for e in receipt["entries"]
                           if e["scope"] == "sc.revoked")
            self.assertEqual(outcome, "FAIL_UNEXPECTED_VERIFIED")


class CompromisedTargetReportingTests(Base):
    """Oracle self-check: a target that accepts an attack is reported FAIL
    with its exact invariant name, and rc=1 — negative evidence cannot be
    waived, while the honest canary keeps passing (non-vacuous detection)."""

    RECON_VECTORS = ["V01", "V02", "V03", "V04", "V05", "V06", "V07", "V08",
                     "V09", "V10", "V11"]
    RECIPE_VECTORS = ["V12", "V13", "V14", "V15"]

    def test_compromised_recon_reports_every_recon_attack_failed(self):
        report = self.run_in_root(recon=CompromisedRecon())
        self.assertEqual(report["rc"], 1)
        self.assertFalse(report["all_rejections_held"])
        self.assertEqual(report["counts"]["unknown"], 0)
        for vector_id in self.RECON_VECTORS:
            record = vector(report, vector_id)
            self.assertEqual(record["result"], "FAIL", record["invariant"])
            self.assertIs(record["accepted_attack"], True)
        self.assertEqual(vector(report, "V00")["result"], "PASS")
        self.assertEqual(vector(report, "V16")["result"], "PASS")

    def test_compromised_recipe_reports_every_recipe_attack_failed(self):
        report = self.run_in_root(recipe=CompromisedRecipe())
        self.assertEqual(report["rc"], 1)
        self.assertFalse(report["all_rejections_held"])
        for vector_id in self.RECIPE_VECTORS:
            record = vector(report, vector_id)
            self.assertEqual(record["result"], "FAIL", record["invariant"])
            self.assertIs(record["accepted_attack"], True)
        for vector_id in self.RECON_VECTORS:
            self.assertEqual(vector(report, vector_id)["result"], "PASS")

    def test_fully_compromised_targets_fail_all_adversarial_vectors(self):
        report = self.run_in_root(recipe=CompromisedRecipe(), recon=CompromisedRecon())
        self.assertEqual(report["rc"], 1)
        adversarial = [r for r in report["vectors"]
                       if r["vector_id"] not in ("V00", "V16", "V17")]
        self.assertEqual(len(adversarial), 15)
        for record in adversarial:
            self.assertEqual(record["result"], "FAIL", record["invariant"])
        self.assertEqual(vector(report, "V00")["result"], "PASS")
        self.assertEqual(report["counts"]["fail"], 15)
        self.assertEqual(report["counts"]["pass"], 3)

    def test_broken_targets_report_unknown_never_pass(self):
        report = self.run_in_root(recipe=BrokenRecipe(), recon=BrokenRecon())
        self.assertEqual(report["rc"], 1)
        self.assertFalse(report["all_rejections_held"])
        adversarial = [r for r in report["vectors"]
                       if r["vector_id"] not in ("V16", "V17")]
        for record in adversarial:
            self.assertEqual(record["result"], "UNKNOWN", record["invariant"])
            self.assertIsNone(record["accepted_attack"])
        self.assertEqual(vector(report, "V17")["result"], "PASS")

    def test_unusable_target_module_reports_unknown_not_pass(self):
        class UselessTarget:
            pass

        report = self.run_in_root(recipe=UselessTarget(), recon=UselessTarget())
        self.assertEqual(report["rc"], 1)
        self.assertEqual(report["counts"]["unknown"], 16)
        self.assertEqual(report["counts"]["pass"], 2)  # only V16 and V17


class ZeroExternalSideEffectTests(Base):
    def test_repository_files_untouched(self):
        def snapshot():
            return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in sorted(M06_DIR.glob("*.py"))}

        before = snapshot()
        report = oracle.run_oracle(self.root)
        self.assertEqual(report["rc"], 0)
        self.assertEqual(snapshot(), before)

    def test_target_integration_files_untouched(self):
        watched = [M06_DIR / "asset_independent_recipe.py",
                   M06_DIR / "qualification_receipt_reconciliation.py"]
        before = [hashlib.sha256(p.read_bytes()).hexdigest() for p in watched]
        oracle.run_oracle(self.root)
        self.assertEqual(before,
                         [hashlib.sha256(p.read_bytes()).hexdigest() for p in watched])

    def test_scratch_left_behind_is_removed(self):
        report = oracle.run_oracle(self.root)
        self.assertEqual(report["rc"], 0)
        self.assertEqual(vector(report, "V17")["evidence"], {"work_leftovers": []})
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), [])

    def test_oracle_source_performs_no_network_or_credential_access(self):
        source = Path(oracle.__file__).read_text(encoding="utf-8")
        for token in ("subprocess", "socket", "urllib", "requests",
                      "http.client", "os.environ", "getenv", "shutil.copy",
                      "os.remove", "rmdir"):
            self.assertNotIn(token, source, token)

    def test_environment_secrets_never_reach_the_report(self):
        with patch.dict(os.environ, {"V27_FAKE_CREDENTIAL": "TOPSECRET-ENV-CANARY"}):
            report = oracle.run_oracle(self.root)
        self.assertEqual(report["rc"], 0)
        blob = oracle.canonical(report)
        self.assertNotIn("ENV-CANARY", blob)
        self.assertNotIn("TOPSECRET", blob)

    def test_no_stray_temp_roots_after_injected_runs(self):
        for _ in range(3):
            self.assertEqual(self.run_in_root(recipe=BrokenRecipe(),
                                              recon=BrokenRecon())["counts"]["unknown"], 16)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), [])
        leftover = [name for name in os.listdir(tempfile.gettempdir())
                    if name.startswith("v27-m06-oracle-")]
        self.assertEqual(leftover, [])
        # The scratch names inside the removed work tree never escape as files.
        self.assertFalse((self.root / oracle.WORK_DIR_NAME).exists())
        self.addCleanup(shutil.rmtree, self.root, True)


if __name__ == "__main__":
    unittest.main()
