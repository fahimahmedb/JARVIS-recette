#!/usr/bin/env python3
"""Tests for the M06 qualification receipt reconciliation gate.

All evidence in this file is a synthetic bounded fixture: it exercises the
reconciliation logic only. No actual model run, provider call, grading or M06
corpus replay happens here, and none is claimed. Nominal plus negative paths
are covered; every refusal class required by the lot acceptance is asserted.
"""
from __future__ import annotations

import copy
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import qualification_receipt_reconciliation as gate

CASE = "B93-M06-QUALIFICATION-RECEIPT-RECONCILIATION"
MODEL = "glm-5.3"
RUN_ID = "ab0145c9" * 8
VERDICT_REF = "cd77290f" * 8
MODULE_SOURCE = (HERE / "qualification_receipt_reconciliation.py").read_text(encoding="utf-8")

# Verbatim value subsets of the scoped prior receipts supplied with this lot
# (controller/evidence/B93.../receipt.json deps, base f828e52d). Reused here
# only as refusal inputs: neither is an actual model-run receipt.
B75_LAB_EVIDENCE_READBACK = {
    "component": "B75",
    "status": "NO_REAL_QUALIFICATION",
    "scope": "FIXTURE_ONLY",
    "new_attempts": 0,
    "external_calls": 0,
    "external_cost_usd": 0,
    "qualification": False,
}
B72_MODALITY_CONSUMER = {
    "schema": "B72-CORRECTED-CONSUMER-DEV/1",
    "status": "CORRECTED_DEV_INTEGRATED",
    "provider_calls": 0,
    "product_qualified": False,
    "new_target_tests_pass": 1,
    "new_target_tests_total": 1,
}


def planned(**overrides):
    record = {
        "kind": "PLANNED_CASE",
        "case": CASE,
        "attempt": 1,
        "provider_model": MODEL,
        "terminal_condition": "COMPLETED_VERIFIED",
        "usage_envelope": {"prompt_tokens_max": 4096, "completion_tokens_max": 1024, "cost_usd_max": 0.0},
        "judge_ref": {"judge_id": "JUDGE-PREREG-M06"},
        "scope": "DEV_CANDIDATE_ONLY",
    }
    record.update(overrides)
    return record


def receipt(**overrides):
    record = {
        "kind": "ACTUAL_MODEL_RUN",
        "run_id": RUN_ID,
        "case": CASE,
        "attempt": 1,
        "provider_model": MODEL,
        "terminal_condition": "COMPLETED_VERIFIED",
        "usage": {"prompt_tokens": 312, "completion_tokens": 145, "total_tokens": 457, "cost_usd": 0.0},
        "judge_ref": {"judge_id": "JUDGE-PREREG-M06", "verdict_ref": VERDICT_REF, "verdict": "PASS"},
        "scope": "DEV_CANDIDATE_ONLY",
    }
    record.update(overrides)
    return record


def oracle(**overrides):
    record = {
        "kind": "INDEPENDENT_ORACLE",
        "authority": "AUTHORITATIVE",
        "independent_of_run": True,
        "run_id": RUN_ID,
        "case": CASE,
        "attempt": 1,
        "provider_model": MODEL,
        "terminal_condition": "COMPLETED_VERIFIED",
        "usage": {"prompt_tokens": 312, "completion_tokens": 145, "total_tokens": 457, "cost_usd": 0.0},
        "judge_ref": {"judge_id": "JUDGE-PREREG-M06", "verdict_ref": VERDICT_REF, "verdict": "PASS"},
        "scope": "DEV_CANDIDATE_ONLY",
    }
    record.update(overrides)
    return record


def deep(record, outer, **inner):
    """Return a copy of record with fields of a nested dict overridden."""
    clone = copy.deepcopy(record)
    for key, value in inner.items():
        clone[outer][key] = value
    return clone


def without(record, key):
    clone = copy.deepcopy(record)
    clone.pop(key, None)
    return clone


def reconcile(planned_case, run_receipt, oracle_reference):
    return gate.reconcile(planned_case, run_receipt, oracle_reference)


class NominalTests(unittest.TestCase):
    def test_nominal_exact_reconciliation(self):
        verdict = reconcile(planned(), receipt(), oracle())
        self.assertEqual(verdict["status"], "RECEIPT_RECONCILED")
        self.assertEqual(verdict["reason"], "ALL_EXACT_REQUIREMENTS_RECONCILED")
        self.assertEqual(verdict["refusals"], [])
        self.assertEqual(verdict["judge_verdict"], "PASS")
        self.assertEqual(verdict["consumers"], {"R09": "READY_FOR_CONSUMER", "R07": "READY_FOR_CONSUMER"})
        self.assertEqual(verdict["reconciled"]["case"], CASE)
        self.assertEqual(verdict["reconciled"]["attempt"], 1)
        self.assertEqual(verdict["reconciled"]["provider_model"], MODEL)
        self.assertEqual(verdict["reconciled"]["run_id"], RUN_ID)
        self.assertEqual(verdict["reconciled"]["terminal_condition"], "COMPLETED_VERIFIED")
        self.assertEqual(verdict["reconciled"]["scope"], "DEV_CANDIDATE_ONLY")
        self.assertEqual(verdict["reconciled"]["usage"]["total_tokens"], 457)
        # Gate invariants on every verdict, nominal included.
        self.assertTrue(verdict["fixture_is_never_actual"])
        self.assertEqual(verdict["provider_calls"], 0)
        self.assertEqual(verdict["actual_grading"], "NOT_PERFORMED")
        self.assertEqual(verdict["m06_corpus_replay"], "NOT_PERFORMED")
        self.assertFalse(verdict["product_qualified"])
        self.assertFalse(verdict["authority_granted"])
        self.assertEqual(verdict["integration"], "UNKNOWN")
        self.assertEqual(verdict["schema"], "M06-QUALIFICATION-RECEIPT-RECONCILIATION/1")

    def test_judge_fail_still_reconciles_without_grading(self):
        # The gate reconciles the evidence chain; a FAIL judge verdict is a
        # complete record too. The gate never grades and never claims anything.
        judge_fail = {"judge_id": "JUDGE-PREREG-M06", "verdict_ref": VERDICT_REF, "verdict": "FAIL"}
        verdict = reconcile(planned(), receipt(judge_ref=dict(judge_fail)),
                            oracle(judge_ref=dict(judge_fail)))
        self.assertEqual(verdict["status"], "RECEIPT_RECONCILED")
        self.assertEqual(verdict["judge_verdict"], "FAIL")
        self.assertFalse(verdict["product_qualified"])

    def test_stateless_reconcile_is_repeatable(self):
        first = reconcile(planned(), receipt(), oracle())
        second = reconcile(planned(), receipt(), oracle())
        self.assertEqual(first, second)
        self.assertFalse(first["duplicate_checked"])

    def test_verdict_is_plain_json(self):
        verdict = reconcile(planned(), receipt(), oracle())
        self.assertIsInstance(json.dumps(verdict, sort_keys=True), str)


class MissingEvidenceTests(unittest.TestCase):
    def test_missing_whole_components(self):
        for triple in ((None, receipt(), oracle()), (planned(), None, oracle()),
                       (planned(), receipt(), None), (None, None, None)):
            verdict = reconcile(*triple)
            self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
            self.assertTrue(all(r.startswith("MISSING_EVIDENCE:") for r in verdict["refusals"]),
                            verdict["refusals"])
            self.assertEqual(verdict["consumers"]["R09"], "BLOCKED_FOR_CONSUMER")
            self.assertEqual(verdict["consumers"]["R07"], "BLOCKED_FOR_CONSUMER")

    def test_non_dict_components_are_unusable_evidence(self):
        for bad in ("receipt text", 42, [receipt()], receipt, True):
            verdict = reconcile(planned(), bad, oracle())
            self.assertEqual(verdict["reason"], "MISSING_EVIDENCE:run_receipt")

    def test_missing_required_fields(self):
        cases = {
            "MISSING_EVIDENCE:planned_case.case": (without(planned(), "case"), receipt(), oracle()),
            "MISSING_EVIDENCE:planned_case.attempt": (without(planned(), "attempt"), receipt(), oracle()),
            "MISSING_EVIDENCE:planned_case.provider_model": (without(planned(), "provider_model"), receipt(), oracle()),
            "MISSING_EVIDENCE:planned_case.usage_envelope": (without(planned(), "usage_envelope"), receipt(), oracle()),
            "MISSING_EVIDENCE:planned_case.judge_ref": (without(planned(), "judge_ref"), receipt(), oracle()),
            "MISSING_EVIDENCE:planned_case.scope": (without(planned(), "scope"), receipt(), oracle()),
            "MISSING_EVIDENCE:run_receipt.run_id": (planned(), without(receipt(), "run_id"), oracle()),
            "MISSING_EVIDENCE:run_receipt.usage": (planned(), without(receipt(), "usage"), oracle()),
            "MISSING_EVIDENCE:run_receipt.judge_ref": (planned(), without(receipt(), "judge_ref"), oracle()),
            "MISSING_EVIDENCE:run_receipt.kind": (planned(), without(receipt(), "kind"), oracle()),
            "MISSING_EVIDENCE:oracle_reference.usage": (planned(), receipt(), without(oracle(), "usage")),
            "MISSING_EVIDENCE:oracle_reference.authority": (planned(), receipt(), without(oracle(), "authority")),
            "MISSING_EVIDENCE:oracle_reference.independent_of_run": (planned(), receipt(), without(oracle(), "independent_of_run")),
        }
        for expected, triple in cases.items():
            verdict = reconcile(*triple)
            self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED", expected)
            self.assertIn(expected, verdict["refusals"], (expected, verdict["refusals"]))
            self.assertIsNone(verdict["reconciled"])

    def test_missing_envelope_field(self):
        envelope = {"prompt_tokens_max": 4096, "completion_tokens_max": 1024}
        verdict = reconcile(planned(usage_envelope=envelope), receipt(), oracle())
        self.assertIn("MISSING_EVIDENCE:planned_case.usage_envelope.cost_usd_max", verdict["refusals"])

    def test_missing_judge_verdict_ref(self):
        partial = {"judge_id": "JUDGE-PREREG-M06", "verdict": "PASS"}
        verdict = reconcile(planned(), receipt(judge_ref=dict(partial)), oracle())
        self.assertIn("MISSING_EVIDENCE:run_receipt.judge_ref.verdict_ref", verdict["refusals"])


class FixtureNeverActualTests(unittest.TestCase):
    def test_fixture_kind_receipt_refused(self):
        for kind in ("FIXTURE", "FIXTURE_MODEL_RUN", "SYNTHETIC_RUN", "PLANNED_CASE"):
            verdict = reconcile(planned(), receipt(kind=kind), oracle())
            self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED", kind)
            self.assertEqual(verdict["reason"], "FIXTURE_IS_NOT_ACTUAL:run_receipt.kind", kind)
            self.assertTrue(verdict["fixture_is_never_actual"])

    def test_fixture_kind_oracle_refused(self):
        for kind in ("FIXTURE_ONLY", "FIXTURE", "LAB_EVIDENCE"):
            verdict = reconcile(planned(), receipt(), oracle(kind=kind))
            self.assertEqual(verdict["reason"], "FIXTURE_IS_NOT_ACTUAL:oracle_reference.kind", kind)

    def test_contradictory_kind_alias_refused(self):
        # Relabelling one alias while another still declares a fixture fails closed.
        laundered = receipt(evidence_kind="FIXTURE")
        verdict = reconcile(planned(), laundered, oracle())
        self.assertEqual(verdict["reason"], "FIXTURE_IS_NOT_ACTUAL:run_receipt.kind")
        laundered = receipt(evidence_kind="FIXTURE_ONLY")
        verdict = reconcile(planned(), laundered, oracle())
        self.assertEqual(verdict["reason"], "FIXTURE_IS_NOT_ACTUAL:run_receipt.kind")

    def test_alias_only_declaration_accepted_when_exact(self):
        aliased = without(receipt(), "kind")
        aliased["evidence_kind"] = "ACTUAL_MODEL_RUN"
        verdict = reconcile(planned(), aliased, oracle())
        self.assertEqual(verdict["status"], "RECEIPT_RECONCILED")

    def test_fixture_scope_cannot_launder_prior_receipt(self):
        # B75-style relabelling: a prior fixture-only receipt presented as an
        # actual run. Its own declared scope refuses it.
        relabelled = dict(B75_LAB_EVIDENCE_READBACK)
        relabelled.update({"kind": "ACTUAL_MODEL_RUN", "case": CASE, "attempt": 1,
                           "provider_model": MODEL, "terminal_condition": "COMPLETED_VERIFIED",
                           "run_id": RUN_ID, "usage": dict(receipt()["usage"]),
                           "judge_ref": dict(receipt()["judge_ref"])})
        verdict = reconcile(planned(), relabelled, oracle())
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
        self.assertIn("SCOPE_NOT_ADMITTED:run_receipt.scope", verdict["refusals"])

    def test_reuse_prior_scoped_receipts_refused(self):
        # Prior lot receipts are dev/fixture artefacts with no model-run
        # identity: they must never reconcile as an actual model run.
        for prior in (B75_LAB_EVIDENCE_READBACK, B72_MODALITY_CONSUMER):
            verdict = reconcile(planned(), prior, oracle())
            self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED", prior)
            self.assertIn("MISSING_EVIDENCE:run_receipt.case", verdict["refusals"])
            self.assertIn("MISSING_EVIDENCE:run_receipt.usage", verdict["refusals"])
            self.assertIn("MISSING_EVIDENCE:run_receipt.judge_ref", verdict["refusals"])
            self.assertIsNone(verdict["reconciled"])


class ModelFallbackTests(unittest.TestCase):
    def test_planned_model_mismatch_is_unexpected_fallback(self):
        verdict = reconcile(planned(), receipt(provider_model="qwen3.8-flash-next:free"), oracle())
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
        self.assertIn("UNEXPECTED_MODEL_FALLBACK:run_receipt.provider_model", verdict["refusals"])

    def test_explicit_fallback_declaration_refused_even_with_matching_model(self):
        for field, value in (("fallback_to", "mimo-v2.6-pro"), ("fallback_from", MODEL),
                             ("fallback_used", True)):
            run = receipt()
            run[field] = value
            verdict = reconcile(planned(), run, oracle())
            self.assertEqual(verdict["reason"], f"UNEXPECTED_MODEL_FALLBACK:run_receipt.{field}", field)

    def test_declared_no_fallback_is_not_a_refusal(self):
        run = receipt()
        run["fallback_used"] = False
        verdict = reconcile(planned(), run, oracle())
        self.assertEqual(verdict["status"], "RECEIPT_RECONCILED")

    def test_unknown_fallback_declaration_refused_as_unknown(self):
        run = receipt()
        run["fallback_to"] = "UNKNOWN"
        verdict = reconcile(planned(), run, oracle())
        self.assertEqual(verdict["reason"], "UNKNOWN_EVIDENCE:run_receipt.fallback_to")

    def test_oracle_observing_other_model_refused(self):
        verdict = reconcile(planned(), receipt(), oracle(provider_model="kimi-k3.1-pro"))
        self.assertIn("MODEL_OBSERVATION_MISMATCH:oracle_reference.provider_model", verdict["refusals"])
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")


class DuplicateTests(unittest.TestCase):
    def test_duplicate_case_attempt_refused(self):
        ledger = gate.QualificationReceiptLedger()
        first = ledger.validate(planned(), receipt(), oracle())
        self.assertEqual(first["status"], "RECEIPT_RECONCILED")
        self.assertTrue(first["duplicate_checked"])
        again = ledger.validate(planned(), receipt(), oracle())
        self.assertEqual(again["status"], "RECONCILIATION_REFUSED")
        self.assertEqual(again["reason"], "DUPLICATE_CASE_ATTEMPT")
        self.assertEqual(again["refusals"], ["DUPLICATE_CASE_ATTEMPT"])
        self.assertIsNone(again["reconciled"])
        self.assertTrue(again["duplicate_checked"])
        self.assertEqual(ledger.validated(), ((CASE, 1, RUN_ID),))

    def test_conflicting_revalidation_same_pair_refused(self):
        ledger = gate.QualificationReceiptLedger()
        ledger.validate(planned(), receipt(), oracle())
        other_run = "ef0145c9" * 8
        conflicting = ledger.validate(planned(), receipt(run_id=other_run), oracle(run_id=other_run))
        self.assertEqual(conflicting["reason"], "CONFLICTING_REVALIDATION_SAME_CASE_ATTEMPT")

    def test_run_id_reuse_across_pairs_refused(self):
        ledger = gate.QualificationReceiptLedger()
        ledger.validate(planned(), receipt(), oracle())
        verdict = ledger.validate(planned(case="B93-OTHER-CASE", attempt=2),
                                  receipt(case="B93-OTHER-CASE", attempt=2),
                                  oracle(case="B93-OTHER-CASE", attempt=2))
        self.assertEqual(verdict["reason"], "DUPLICATE_RUN_ID")

    def test_new_attempt_is_not_a_duplicate(self):
        ledger = gate.QualificationReceiptLedger()
        ledger.validate(planned(), receipt(), oracle())
        fresh_run = "10" * 32
        retry = ledger.validate(planned(attempt=2), receipt(attempt=2, run_id=fresh_run),
                                oracle(attempt=2, run_id=fresh_run))
        self.assertEqual(retry["status"], "RECEIPT_RECONCILED")
        self.assertEqual(ledger.validated(), ((CASE, 1, RUN_ID), (CASE, 2, fresh_run)))

    def test_refused_evidence_does_not_poison_the_pair(self):
        ledger = gate.QualificationReceiptLedger()
        refused = ledger.validate(planned(), receipt(terminal_condition="RUNNING"), oracle())
        self.assertEqual(refused["status"], "RECONCILIATION_REFUSED")
        corrected = ledger.validate(planned(), receipt(), oracle())
        self.assertEqual(corrected["status"], "RECEIPT_RECONCILED")
        self.assertEqual(ledger.validated(), ((CASE, 1, RUN_ID),))


class UnknownEvidenceTests(unittest.TestCase):
    def test_unknown_receipt_components_refused(self):
        cases = {
            "UNKNOWN_EVIDENCE:run_receipt.provider_model": receipt(provider_model="UNKNOWN"),
            "UNKNOWN_EVIDENCE:run_receipt.terminal_condition": receipt(terminal_condition="UNKNOWN"),
            "UNKNOWN_EVIDENCE:run_receipt.scope": receipt(scope="UNKNOWN"),
            "UNKNOWN_EVIDENCE:run_receipt.usage.prompt_tokens": deep(receipt(), "usage", prompt_tokens="UNKNOWN"),
            "UNKNOWN_EVIDENCE:run_receipt.judge_ref.verdict": deep(receipt(), "judge_ref", verdict="UNKNOWN"),
        }
        for expected, run in cases.items():
            verdict = reconcile(planned(), run, oracle())
            self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED", expected)
            self.assertIn(expected, verdict["refusals"], (expected, verdict["refusals"]))

    def test_unknown_oracle_components_refused(self):
        cases = {
            "UNKNOWN_EVIDENCE:oracle_reference.authority": oracle(authority="UNKNOWN"),
            "UNKNOWN_EVIDENCE:oracle_reference.independent_of_run": oracle(independent_of_run="UNKNOWN"),
            "UNKNOWN_EVIDENCE:oracle_reference.run_id": oracle(run_id="UNKNOWN"),
        }
        for expected, observer in cases.items():
            verdict = reconcile(planned(), receipt(), observer)
            self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED", expected)
            self.assertIn(expected, verdict["refusals"], (expected, verdict["refusals"]))


class TerminalConditionTests(unittest.TestCase):
    def test_non_terminal_conditions_refused(self):
        for condition in ("RUNNING", "INTERRUPTED", "PENDING", "COMPLETED_UNVERIFIED", "finished"):
            verdict = reconcile(planned(), receipt(terminal_condition=condition), oracle())
            self.assertEqual(verdict["reason"],
                             "NON_TERMINAL_CONDITION:run_receipt.terminal_condition", condition)
            self.assertIsNone(verdict["reconciled"])

    def test_terminal_condition_mismatch_refused(self):
        verdict = reconcile(planned(), receipt(terminal_condition="STOPPED_BY_WATCHDOG"),
                            oracle(terminal_condition="STOPPED_BY_WATCHDOG"))
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")
        self.assertIn("TERMINAL_CONDITION_MISMATCH:run_receipt.terminal_condition", verdict["refusals"])

    def test_oracle_condition_disagreement_refused(self):
        verdict = reconcile(planned(), receipt(), oracle(terminal_condition="REFUSED_NO_ADMISSION"))
        self.assertIn("TERMINAL_CONDITION_MISMATCH:oracle_reference.terminal_condition",
                      verdict["refusals"])

    def test_admitted_terminal_conditions_reconcile(self):
        for condition in ("COMPLETED_VERIFIED", "COMPLETED_JUDGE_FAIL",
                          "STOPPED_BY_WATCHDOG", "REFUSED_NO_ADMISSION"):
            verdict = reconcile(planned(terminal_condition=condition),
                                receipt(terminal_condition=condition),
                                oracle(terminal_condition=condition))
            self.assertEqual(verdict["status"], "RECEIPT_RECONCILED", condition)


class UsageTests(unittest.TestCase):
    def test_usage_not_reconciled_with_oracle(self):
        divergent = deep(oracle(), "usage", prompt_tokens=313, total_tokens=458)
        verdict = reconcile(planned(), receipt(), divergent)
        self.assertIn("USAGE_NOT_RECONCILED:run_receipt.usage", verdict["refusals"])
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")

    def test_usage_internal_inconsistency_refused(self):
        run = deep(receipt(), "usage", total_tokens=458)
        observer = deep(oracle(), "usage", total_tokens=458)
        verdict = reconcile(planned(), run, observer)
        self.assertIn("USAGE_INTERNAL_INCONSISTENT:run_receipt.usage.total_tokens", verdict["refusals"])
        self.assertIn("USAGE_INTERNAL_INCONSISTENT:oracle_reference.usage.total_tokens", verdict["refusals"])

    def test_usage_envelope_exceeded(self):
        heavy = deep(receipt(), "usage", prompt_tokens=4097, total_tokens=4242)
        observer = deep(oracle(), "usage", prompt_tokens=4097, total_tokens=4242)
        self.assertIn("USAGE_ENVELOPE_EXCEEDED:run_receipt.usage",
                      reconcile(planned(), heavy, observer)["refusals"])
        long = deep(receipt(), "usage", completion_tokens=1025, total_tokens=1337)
        watcher = deep(oracle(), "usage", completion_tokens=1025, total_tokens=1337)
        self.assertIn("USAGE_ENVELOPE_EXCEEDED:run_receipt.usage",
                      reconcile(planned(), long, watcher)["refusals"])
        paid = deep(receipt(), "usage", cost_usd=0.01)
        watching = deep(oracle(), "usage", cost_usd=0.01)
        self.assertIn("USAGE_ENVELOPE_EXCEEDED:run_receipt.usage",
                      reconcile(planned(), paid, watching)["refusals"])

    def test_usage_at_envelope_bound_reconciles(self):
        run = deep(receipt(), "usage", prompt_tokens=4096, completion_tokens=1024, total_tokens=5120)
        observer = deep(oracle(), "usage", prompt_tokens=4096, completion_tokens=1024, total_tokens=5120)
        self.assertEqual(reconcile(planned(), run, observer)["status"], "RECEIPT_RECONCILED")

    def test_negative_or_malformed_usage_refused(self):
        for field in ("prompt_tokens", "completion_tokens", "total_tokens"):
            run = deep(receipt(), "usage", **{field: -1})
            observer = deep(oracle(), "usage", **{field: -1})
            verdict = reconcile(planned(), run, observer)
            self.assertIn(f"MISSING_EVIDENCE:run_receipt.usage.{field}", verdict["refusals"])
        run = deep(receipt(), "usage", cost_usd=-0.5)
        observer = deep(oracle(), "usage", cost_usd=-0.5)
        verdict = reconcile(planned(), run, observer)
        self.assertIn("MISSING_EVIDENCE:run_receipt.usage.cost_usd", verdict["refusals"])


class JudgeRefTests(unittest.TestCase):
    def test_judge_identity_mismatch_refused(self):
        run = deep(receipt(), "judge_ref", judge_id="OTHER-JUDGE")
        self.assertIn("JUDGE_REF_MISMATCH:judge_id", reconcile(planned(), run, oracle())["refusals"])

    def test_verdict_ref_mismatch_refused(self):
        run = deep(receipt(), "judge_ref", verdict_ref="ff" * 32)
        self.assertIn("JUDGE_REF_MISMATCH:verdict_ref", reconcile(planned(), run, oracle())["refusals"])

    def test_verdict_value_mismatch_refused(self):
        run = deep(receipt(), "judge_ref", verdict="FAIL")
        self.assertIn("JUDGE_REF_MISMATCH:verdict", reconcile(planned(), run, oracle())["refusals"])

    def test_non_terminal_judge_verdict_refused(self):
        run = deep(receipt(), "judge_ref", verdict="MAYBE")
        observer = deep(oracle(), "judge_ref", verdict="MAYBE")
        verdict = reconcile(planned(), run, observer)
        self.assertIn("JUDGE_VERDICT_NOT_TERMINAL:run_receipt.judge_ref.verdict", verdict["refusals"])

    def test_malformed_verdict_ref_refused(self):
        run = deep(receipt(), "judge_ref", verdict_ref="not-a-sha")
        observer = deep(oracle(), "judge_ref", verdict_ref="not-a-sha")
        verdict = reconcile(planned(), run, observer)
        self.assertIn("MISSING_EVIDENCE:run_receipt.judge_ref.verdict_ref", verdict["refusals"])

    def test_non_authoritative_judge_refused(self):
        for authority in ("SELF_REPORTED", "UNVERIFIED", "FIXTURE"):
            verdict = reconcile(planned(), receipt(), oracle(authority=authority))
            self.assertIn("JUDGE_REF_NOT_AUTHORITATIVE:oracle_reference.authority",
                          verdict["refusals"], authority)

    def test_self_reported_oracle_refused(self):
        verdict = reconcile(planned(), receipt(), oracle(independent_of_run=False))
        self.assertEqual(verdict["reason"], "ORACLE_NOT_INDEPENDENT:oracle_reference.independent_of_run")
        self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")

    def test_planned_judge_needs_only_identity(self):
        minimal = {"judge_id": "JUDGE-PREREG-M06"}
        self.assertEqual(reconcile(planned(judge_ref=dict(minimal)), receipt(), oracle())["status"],
                         "RECEIPT_RECONCILED")


class ScopeTests(unittest.TestCase):
    def test_prohibited_scope_refused(self):
        for scope in ("PRODUCTION", "NATIVE_QUALIFICATION", "LEGACY_REPLAY", "FIXTURE_ONLY"):
            verdict = reconcile(planned(), receipt(scope=scope), oracle(scope=scope))
            self.assertIn("SCOPE_NOT_ADMITTED:run_receipt.scope", verdict["refusals"], scope)
            self.assertEqual(verdict["status"], "RECONCILIATION_REFUSED")

    def test_scope_mismatch_refused(self):
        verdict = reconcile(planned(), receipt(scope="INTEGRATION_CANDIDATE"), oracle())
        self.assertIn("SCOPE_MISMATCH:run_receipt.scope", verdict["refusals"])
        self.assertIn("SCOPE_NOT_ADMITTED:run_receipt.scope", verdict["refusals"])
        # The oracle kept an admitted scope: only the diverging component is refused.
        self.assertNotIn("SCOPE_NOT_ADMITTED:oracle_reference.scope", verdict["refusals"])


class IdentityTests(unittest.TestCase):
    def test_case_mismatch_refused(self):
        self.assertIn("CASE_MISMATCH:planned_case.case",
                      reconcile(planned(), receipt(case="OTHER-CASE"), oracle())["refusals"])

    def test_attempt_mismatch_refused(self):
        self.assertIn("ATTEMPT_MISMATCH:planned_case.attempt",
                      reconcile(planned(), receipt(attempt=2), oracle())["refusals"])

    def test_run_id_mismatch_refused(self):
        self.assertIn("RUN_ID_MISMATCH:run_receipt.run_id",
                      reconcile(planned(), receipt(), oracle(run_id="99" * 32))["refusals"])

    def test_bool_attempt_is_not_an_attempt(self):
        self.assertIn("MISSING_EVIDENCE:run_receipt.attempt",
                      reconcile(planned(), receipt(attempt=True), oracle())["refusals"])


class BoundaryTests(unittest.TestCase):
    """The gate itself must stay inside its operational boundaries."""

    def test_no_provider_call_or_network(self):
        with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
            nominal = reconcile(planned(), receipt(), oracle())
            refused = reconcile(planned(), receipt(kind="FIXTURE"), oracle())
            ledger = gate.QualificationReceiptLedger()
            ledger.validate(planned(), receipt(), oracle())
        self.assertEqual(nominal["status"], "RECEIPT_RECONCILED")
        self.assertEqual(refused["status"], "RECONCILIATION_REFUSED")
        self.assertEqual(nominal["provider_calls"], 0)
        self.assertEqual(refused["provider_calls"], 0)
        for banned in ("import socket", "urllib", "http.client", "requests", "subprocess"):
            self.assertNotIn(banned, MODULE_SOURCE)

    def test_no_file_io_in_module(self):
        self.assertNotIn("open(", MODULE_SOURCE)
        self.assertNotIn("import os", MODULE_SOURCE)
        self.assertNotIn("Path(", MODULE_SOURCE)

    def test_no_grading_of_model_answers(self):
        # Differing model answer text cannot change a reconciliation verdict:
        # the gate never grades content, only the evidence chain.
        verdict_a = reconcile(planned(), receipt(answer_text="The planned case ran to completion."), oracle())
        verdict_b = reconcile(planned(), receipt(answer_text="A completely different, even wrong answer."), oracle())
        self.assertEqual(verdict_a["status"], verdict_b["status"])
        self.assertEqual(verdict_a["reconciled"], verdict_b["reconciled"])
        self.assertEqual(verdict_a["actual_grading"], "NOT_PERFORMED")

    def test_no_m06_corpus_read_or_replay(self):
        with tempfile.TemporaryDirectory(prefix="m06-decoy-corpus-") as tmp:
            decoy = Path(tmp) / "m06_corpus_case_001.json"
            decoy.write_text(json.dumps({"case": CASE, "verdict": "PASS", "leak": True}),
                             encoding="utf-8")
            before = reconcile(planned(), receipt(), oracle())
        after = reconcile(planned(), receipt(), oracle())
        self.assertEqual(before, after)
        self.assertEqual(before["m06_corpus_replay"], "NOT_PERFORMED")
        self.assertFalse(decoy.exists())


class DeterminismTests(unittest.TestCase):
    def test_component_refusals_collected_in_deterministic_order(self):
        run = receipt(kind="FIXTURE", terminal_condition="UNKNOWN")
        verdict = reconcile(planned(), run, oracle())
        self.assertEqual(verdict["reason"], "FIXTURE_IS_NOT_ACTUAL:run_receipt.kind")
        self.assertIn("UNKNOWN_EVIDENCE:run_receipt.terminal_condition", verdict["refusals"])
        self.assertEqual(verdict["refusals"][0], "FIXTURE_IS_NOT_ACTUAL:run_receipt.kind")

    def test_cross_refusals_collected_with_stable_primary(self):
        run = receipt(provider_model="mimo-v2.6-pro", scope="PRODUCTION")
        observer = oracle(provider_model="mimo-v2.6-pro", scope="PRODUCTION")
        verdict = reconcile(planned(), run, observer)
        self.assertEqual(verdict["reason"], "UNEXPECTED_MODEL_FALLBACK:run_receipt.provider_model")
        self.assertIn("SCOPE_NOT_ADMITTED:run_receipt.scope", verdict["refusals"])
        self.assertIn("SCOPE_NOT_ADMITTED:oracle_reference.scope", verdict["refusals"])


if __name__ == "__main__":
    unittest.main()
