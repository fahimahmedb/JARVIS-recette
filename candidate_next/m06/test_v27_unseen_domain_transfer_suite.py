"""Tests for the V27-M06 unseen-domain transfer oracle (I7/R8).

Covers nominal claimable transfer, per-family floors and INSUFFICIENT_SAMPLE,
the I7 non-regression invariant (a family regression vetoes even a positive
global mean), the R8 claim gates (margin + exact sign-test clarity per critical
family), digest stability, and every integrity rejection: train/test overlap,
missing baseline receipts, malformed records and invalid configuration.
"""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import v27_unseen_domain_transfer_suite as suite


def nominal_request(**overrides):
    """Two improved critical families (alpha, beta), five cases each."""
    cases = []
    for i in range(5):
        cases.append({"case_id": f"alpha-{i}", "family": "alpha", "baseline": 0.2, "evolved": 0.5 + 0.1 * i})
    for i in range(5):
        cases.append({"case_id": f"beta-{i}", "family": "beta", "baseline": 0.3, "evolved": 0.5})
    request = {
        "corpus_revision": "heldout-2026-12-26-a1",
        "judgment_provenance": {"origin": "SYNTHETIC", "grader": "synthetic-grader-v1"},
        "train_case_ids": ["train-1", "train-2"],
        "critical_families": ["alpha", "beta"],
        "baseline": {
            "system": "skill-baseline-v1",
            "receipt": {"receipt_id": "rcpt-base-1", "issuer": "m06-eval", "run_sha": "a" * 40},
            "cases": [{"case_id": c["case_id"], "family": c["family"], "score": c["baseline"]} for c in cases],
        },
        "evolved": {
            "system": "skill-evolved-v2",
            "cases": [{"case_id": c["case_id"], "family": c["family"], "score": c["evolved"]} for c in cases],
        },
    }
    request.update(overrides)
    return request


def with_family(request, family, pairs, critical=True, evolve_baseline=None):
    """Append cases of one family (list of (baseline_score, evolved_score))."""
    request = copy.deepcopy(request)
    for i, (b, e) in enumerate(pairs):
        case_id = f"{family}-{i}"
        request["baseline"]["cases"].append({"case_id": case_id, "family": family, "score": b})
        request["evolved"]["cases"].append({"case_id": case_id, "family": family, "score": e})
    if critical and family not in request["critical_families"]:
        request["critical_families"].append(family)
    return request


class TestNominalTransfer(unittest.TestCase):
    def test_claimable_improvement(self):
        report = suite.evaluate_unseen_domain_transfer(nominal_request())
        self.assertEqual(report["status"], "EVALUATED")
        self.assertEqual(report["verdict"], suite.VERDICT_IMPROVED)
        self.assertTrue(report["claimable"])
        self.assertEqual(report["scope"], "LOCAL_CANDIDATE_ONLY; NO_PRODUCT_QUALIFICATION_CLAIM")
        self.assertEqual(report["gates"]["reasons"], [])
        self.assertNotIn("WITHHELD_NO_CRITICAL_FAMILIES_DECLARED", report["withheld"])

    def test_per_family_statistics_exact(self):
        report = suite.evaluate_unseen_domain_transfer(nominal_request())
        alpha = report["families"]["alpha"]
        self.assertEqual(alpha["status"], "EVALUATED")
        self.assertEqual(alpha["cases"], 5)
        self.assertEqual(alpha["floor"], 5)
        self.assertEqual(alpha["baseline_mean"], 0.2)
        self.assertEqual(alpha["evolved_mean"], 0.7)
        self.assertEqual(alpha["mean_delta"], 0.5)
        self.assertEqual((alpha["wins"], alpha["losses"], alpha["ties"]), (5, 0, 0))
        self.assertEqual(alpha["p_value"], 0.03125)
        self.assertEqual(alpha["verdict"], suite.FAMILY_IMPROVED)

    def test_global_summary_informational_only(self):
        report = suite.evaluate_unseen_domain_transfer(nominal_request())
        summary = report["global_summary"]
        self.assertEqual(summary["cases"], 10)
        self.assertEqual(summary["baseline_mean"], 0.25)
        self.assertEqual(summary["evolved_mean"], 0.6)
        self.assertEqual(summary["mean_delta"], 0.35)
        self.assertIn("never compensates", summary["note"])

    def test_checks_record_receipts_and_disjointness(self):
        report = suite.evaluate_unseen_domain_transfer(nominal_request())
        checks = report["checks"]
        self.assertTrue(checks["train_test_case_ids_disjoint"])
        self.assertEqual(checks["train_test_overlap_ids"], [])
        self.assertEqual(checks["train_case_ids"], 2)
        self.assertEqual(checks["paired_cases"], 10)
        self.assertEqual(checks["baseline_receipt"]["receipt_id"], "rcpt-base-1")
        self.assertIsNone(checks["evolved_receipt"])

    def test_digest_stable_deterministic_and_content_bound(self):
        first = suite.evaluate_unseen_domain_transfer(nominal_request())
        second = suite.evaluate_unseen_domain_transfer(nominal_request())
        self.assertEqual(first, second)
        self.assertEqual(first["report_digest"], suite.canonical_report_digest(first))
        mutated = nominal_request()
        mutated["evolved"]["cases"][0]["score"] = 0.51
        changed = suite.evaluate_unseen_domain_transfer(mutated)
        self.assertNotEqual(changed["report_digest"], first["report_digest"])

    def test_evolved_case_order_does_not_change_measurement(self):
        shuffled = nominal_request()
        shuffled["evolved"]["cases"] = list(reversed(shuffled["evolved"]["cases"]))
        report = suite.evaluate_unseen_domain_transfer(shuffled)
        reference = suite.evaluate_unseen_domain_transfer(nominal_request())
        self.assertEqual(report["families"], reference["families"])
        self.assertEqual(report["verdict"], reference["verdict"])

    def test_empty_train_ids_and_boundary_scores_allowed(self):
        request = nominal_request()
        request["train_case_ids"] = []
        request["baseline"]["cases"][0]["score"] = 0.0
        request["evolved"]["cases"][0]["score"] = 1.0
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["checks"]["train_case_ids"], 0)
        self.assertEqual(report["verdict"], suite.VERDICT_IMPROVED)


class TestFloorsAndInsufficientSample(unittest.TestCase):
    def test_family_exactly_at_floor_is_evaluated(self):
        request = nominal_request()
        request = with_family(request, "edge", [(0.2, 0.8)] * 5, critical=True)
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["families"]["edge"]["status"], "EVALUATED")

    def test_family_below_floor_emits_insufficient_sample(self):
        request = nominal_request()
        request = with_family(request, "tiny", [(0.2, 0.8)] * 4, critical=False)
        report = suite.evaluate_unseen_domain_transfer(request)
        tiny = report["families"]["tiny"]
        self.assertEqual(tiny["status"], suite.STATUS_INSUFFICIENT_SAMPLE)
        self.assertEqual(tiny["insufficient_reason"], suite.INSUFFICIENT_BELOW_FLOOR)
        self.assertIsNone(tiny["mean_delta"])
        self.assertIsNone(tiny["p_value"])
        self.assertIn("WITHHELD_INSUFFICIENT_SAMPLE:tiny", report["withheld"])
        # A below-floor non-critical family never blocks claims on other families.
        self.assertTrue(report["claimable"])

    def test_critical_family_below_floor_blocks_claim(self):
        request = nominal_request()
        request = with_family(request, "ghost", [(0.2, 0.8)] * 2, critical=True)
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["verdict"], suite.VERDICT_CRITICAL_INSUFFICIENT_SAMPLE)
        self.assertFalse(report["claimable"])
        self.assertIn("CRITICAL_INSUFFICIENT_SAMPLE:ghost", report["gates"]["reasons"])

    def test_critical_family_with_no_held_out_cases(self):
        request = nominal_request(critical_families=["alpha", "beta", "phantom"])
        report = suite.evaluate_unseen_domain_transfer(request)
        phantom = report["families"]["phantom"]
        self.assertEqual(phantom["cases"], 0)
        self.assertEqual(phantom["insufficient_reason"], suite.INSUFFICIENT_NO_CASES)
        self.assertEqual(report["verdict"], suite.VERDICT_CRITICAL_INSUFFICIENT_SAMPLE)
        self.assertFalse(report["claimable"])

    def test_per_family_floor_override(self):
        request = nominal_request(family_floors={"beta": 6})
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["families"]["beta"]["floor"], 6)
        self.assertEqual(report["families"]["beta"]["status"], suite.STATUS_INSUFFICIENT_SAMPLE)
        self.assertEqual(report["families"]["alpha"]["status"], "EVALUATED")
        self.assertEqual(report["verdict"], suite.VERDICT_CRITICAL_INSUFFICIENT_SAMPLE)

    def test_override_applies_to_below_floor_noncritical(self):
        request = nominal_request()
        request = with_family(request, "small", [(0.2, 0.8)] * 3, critical=False)
        request["family_floors"] = {"small": 2}
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["families"]["small"]["status"], "EVALUATED")


class TestSignTestClarity(unittest.TestCase):
    def test_exact_p_values(self):
        self.assertEqual(suite.exact_sign_test_p_value(0, 0), 1.0)
        self.assertEqual(suite.exact_sign_test_p_value(1, 0), 0.5)
        self.assertEqual(suite.exact_sign_test_p_value(4, 0), 0.0625)
        self.assertEqual(suite.exact_sign_test_p_value(5, 0), 0.03125)
        self.assertEqual(suite.exact_sign_test_p_value(2, 1), 0.5)
        self.assertEqual(suite.exact_sign_test_p_value(1, 1), 0.75)

    def test_positive_delta_without_clarity_is_not_established(self):
        request = nominal_request()
        request = with_family(request, "weak", [(0.2, 0.6), (0.2, 0.2), (0.2, 0.2),
                                                (0.2, 0.2), (0.2, 0.2)], critical=True)
        report = suite.evaluate_unseen_domain_transfer(request)
        weak = report["families"]["weak"]
        self.assertGreater(weak["mean_delta"], 0.0)
        self.assertEqual(weak["p_value"], 0.5)
        self.assertEqual(weak["verdict"], suite.FAMILY_NEUTRAL_NOT_ESTABLISHED)
        self.assertEqual(report["verdict"], suite.VERDICT_GAINS_NOT_ESTABLISHED)
        self.assertFalse(report["claimable"])
        self.assertIn("CRITICAL_GAIN_NOT_ESTABLISHED:weak", report["gates"]["reasons"])

    def test_significant_but_below_margin_is_not_established(self):
        request = nominal_request(min_family_gain=0.55)
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["families"]["alpha"]["verdict"],
                         suite.FAMILY_NEUTRAL_NOT_ESTABLISHED)
        self.assertEqual(report["verdict"], suite.VERDICT_GAINS_NOT_ESTABLISHED)
        self.assertFalse(report["claimable"])

    def test_gain_exactly_at_margin_is_established(self):
        request = nominal_request(min_family_gain=0.5)
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["families"]["alpha"]["mean_delta"], 0.5)
        self.assertEqual(report["families"]["alpha"]["verdict"], suite.FAMILY_IMPROVED)
        # beta gains only 0.2 < 0.5: critical gate must fail on beta.
        self.assertEqual(report["families"]["beta"]["verdict"],
                         suite.FAMILY_NEUTRAL_NOT_ESTABLISHED)
        self.assertEqual(report["verdict"], suite.VERDICT_GAINS_NOT_ESTABLISHED)

    def test_ties_excluded_from_sign_test(self):
        request = nominal_request()
        request = with_family(request, "tie", [(0.2, 0.8), (0.2, 0.8), (0.2, 0.8),
                                               (0.3, 0.3), (0.4, 0.4)], critical=True)
        report = suite.evaluate_unseen_domain_transfer(request)
        tie = report["families"]["tie"]
        self.assertEqual((tie["wins"], tie["losses"], tie["ties"]), (3, 0, 2))
        self.assertEqual(tie["p_value"], 0.125)  # P[X>=3], n=3 -> 1/8

    def test_exact_ties_neutral(self):
        request = nominal_request()
        request = with_family(request, "flat", [(0.5, 0.5)] * 5, critical=True)
        report = suite.evaluate_unseen_domain_transfer(request)
        flat = report["families"]["flat"]
        self.assertEqual(flat["mean_delta"], 0.0)
        self.assertEqual(flat["p_value"], 1.0)
        self.assertEqual(flat["verdict"], suite.FAMILY_NEUTRAL_NOT_ESTABLISHED)
        self.assertFalse(report["claimable"])

    def test_stricter_alpha_raises_bar(self):
        request = nominal_request(significance_alpha=0.01)
        report = suite.evaluate_unseen_domain_transfer(request)
        # p=0.03125 > 0.01: no family qualifies as improved anymore.
        self.assertEqual(report["verdict"], suite.VERDICT_GAINS_NOT_ESTABLISHED)
        self.assertFalse(report["claimable"])


class TestNonRegressionI7(unittest.TestCase):
    def test_regression_hidden_behind_higher_global_mean_is_rejected(self):
        request = nominal_request(critical_families=["alpha"], family_floors={"down": 3})
        request["baseline"]["cases"] = [c for c in request["baseline"]["cases"]
                                        if not c["case_id"].startswith("beta")]
        request["evolved"]["cases"] = [c for c in request["evolved"]["cases"]
                                       if not c["case_id"].startswith("beta")]
        request = with_family(request, "down", [(0.9, 0.8), (0.9, 0.8), (0.9, 0.8)],
                              critical=True)
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertGreater(report["global_summary"]["mean_delta"], 0.0)
        self.assertEqual(report["families"]["down"]["verdict"], suite.FAMILY_REGRESSED)
        self.assertEqual(report["verdict"], suite.VERDICT_NON_REGRESSION_FAILED)
        self.assertFalse(report["claimable"])
        self.assertIn("NON_REGRESSION_FAILED:down", report["gates"]["reasons"])
        self.assertEqual(report["gates"]["regressed_families"], ["down"])

    def test_noncritical_regression_also_vetoes(self):
        request = nominal_request()
        request = with_family(request, "quiet", [(0.8, 0.6), (0.8, 0.6), (0.8, 0.6),
                                                 (0.8, 0.6), (0.8, 0.6)], critical=False)
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["verdict"], suite.VERDICT_NON_REGRESSION_FAILED)
        self.assertFalse(report["claimable"])

    def test_regression_veto_beats_insufficient_sample_priority(self):
        request = nominal_request(critical_families=["alpha", "beta", "vanish"])
        request = with_family(request, "slip", [(0.8, 0.7)] * 5, critical=False)
        report = suite.evaluate_unseen_domain_transfer(request)
        # vanish is insufficient AND slip regressed: I7 veto takes priority.
        self.assertEqual(report["verdict"], suite.VERDICT_NON_REGRESSION_FAILED)
        self.assertIn("CRITICAL_INSUFFICIENT_SAMPLE:vanish", report["gates"]["reasons"])

    def test_no_critical_families_never_claims(self):
        request = nominal_request(critical_families=[])
        report = suite.evaluate_unseen_domain_transfer(request)
        self.assertEqual(report["verdict"], suite.VERDICT_GAINS_NOT_ESTABLISHED)
        self.assertFalse(report["claimable"])
        self.assertIn("WITHHELD_NO_CRITICAL_FAMILIES_DECLARED", report["withheld"])


class TestIntegrityRejections(unittest.TestCase):
    def assert_rejected(self, request, fragment):
        with self.assertRaises(suite.InvalidTransferEvaluation) as ctx:
            suite.evaluate_unseen_domain_transfer(request)
        self.assertIn(fragment, str(ctx.exception))

    def test_train_test_overlap_rejected(self):
        request = nominal_request()
        request["train_case_ids"] = ["train-1", "alpha-2"]
        self.assert_rejected(request, "forbidden:train_test_overlap:alpha-2")

    def test_missing_baseline_receipt_rejected(self):
        request = nominal_request()
        del request["baseline"]["receipt"]
        self.assert_rejected(request, "missing:baseline.receipt")

    def test_partial_baseline_receipt_rejected(self):
        request = nominal_request()
        del request["baseline"]["receipt"]["run_sha"]
        self.assert_rejected(request, "invalid:baseline.receipt")

    def test_non_synthetic_provenance_rejected(self):
        request = nominal_request()
        request["judgment_provenance"] = {"origin": "PRODUCTION", "grader": "x"}
        self.assert_rejected(request, "forbidden:actual_user_data")

    def test_case_set_mismatch_rejected(self):
        request = nominal_request()
        request["evolved"]["cases"] = request["evolved"]["cases"][:-1]
        self.assert_rejected(request, "mismatch:case_sets")

    def test_duplicate_case_id_rejected(self):
        request = nominal_request()
        request["baseline"]["cases"].append(dict(request["baseline"]["cases"][0]))
        self.assert_rejected(request, "duplicate:baseline.case_id:alpha-0")

    def test_family_conflict_between_systems_rejected(self):
        request = nominal_request()
        for case in request["evolved"]["cases"]:
            if case["case_id"] == "beta-1":
                case["family"] = "other"
        self.assert_rejected(request, "conflict:family:beta-1")

    def test_identical_system_ids_rejected(self):
        request = nominal_request()
        request["evolved"]["system"] = "skill-baseline-v1"
        self.assert_rejected(request, "conflict:system")

    def test_unknown_and_missing_request_keys_rejected(self):
        self.assert_rejected(nominal_request(extra_key=1), "unknown:request.extra_key")
        request = nominal_request()
        del request["train_case_ids"]
        self.assert_rejected(request, "missing:request.train_case_ids")

    def test_invalid_scores_rejected(self):
        for bad in (-0.1, 1.1, float("nan"), float("inf"), True, "0.5", None):
            request = nominal_request()
            request["baseline"]["cases"][0]["score"] = bad
            self.assert_rejected(request, "invalid:baseline.case.score")

    def test_invalid_case_record_keys_rejected(self):
        request = nominal_request()
        request["evolved"]["cases"][0]["note"] = "sneak"
        self.assert_rejected(request, "invalid:evolved.case")

    def test_invalid_identifiers_rejected(self):
        request = nominal_request()
        request["corpus_revision"] = ""
        self.assert_rejected(request, "invalid:corpus_revision")
        request = nominal_request()
        request["baseline"]["cases"][0]["case_id"] = "_nope"
        self.assert_rejected(request, "invalid:baseline.case.case_id")
        request = nominal_request()
        request["baseline"]["cases"][0]["family"] = 7
        self.assert_rejected(request, "invalid:baseline.case.family")

    def test_invalid_configuration_rejected(self):
        for key, bad in (
            ("min_family_cases", 0),
            ("min_family_cases", True),
            ("min_family_gain", -0.01),
            ("min_family_gain", 1.5),
            ("significance_alpha", 0),
            ("significance_alpha", 1),
            ("significance_alpha", 1.2),
        ):
            self.assert_rejected(nominal_request(**{key: bad}), f"invalid:{key}")

    def test_family_floors_validation(self):
        self.assert_rejected(nominal_request(family_floors={"nope": 3}),
                             "unknown:family_floors.nope")
        self.assert_rejected(nominal_request(family_floors={"beta": 0}),
                             "invalid:family_floors.beta")
        self.assert_rejected(nominal_request(family_floors=["beta"]),
                             "invalid:family_floors")

    def test_critical_families_validation(self):
        self.assert_rejected(nominal_request(critical_families="alpha"),
                             "invalid:critical_families")
        self.assert_rejected(nominal_request(critical_families=["alpha", "alpha"]),
                             "duplicate:critical_family:alpha")

    def test_duplicate_train_ids_and_bad_shapes_rejected(self):
        self.assert_rejected(nominal_request(train_case_ids=["t1", "t1"]),
                             "duplicate:train_case_id:t1")
        self.assert_rejected(nominal_request(train_case_ids="t1"),
                             "invalid:train_case_ids")
        self.assert_rejected(nominal_request(baseline="nope"), "invalid:baseline")
        request = nominal_request()
        request["baseline"]["cases"] = []
        self.assert_rejected(request, "invalid:baseline.cases")
        self.assert_rejected({}, "missing:request.baseline")

    def test_unknown_system_key_rejected(self):
        request = nominal_request()
        request["evolved"]["notes"] = "ignore"
        self.assert_rejected(request, "unknown:evolved keys")


if __name__ == "__main__":
    unittest.main()
