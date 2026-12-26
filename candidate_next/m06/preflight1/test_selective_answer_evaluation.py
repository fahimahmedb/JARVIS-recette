"""B115 — M06 selective answering evaluation tests (deterministic, synthetic only).

Covers the acceptance list: empty/partial/mismatched paired cohorts, critical
false positive despite high score, correctly abstained missing evidence,
overabstention, observed versus unknown, missing oracle reference, calibration
gates, slices by task family and provenance, determinism and structural
refusals. No model call, no network, no external effect.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch

import selective_answer_evaluation as sae
from selective_answer_evaluation import (
    ACTION_ABSTAIN,
    ACTION_ASSERT,
    ACTION_CLARIFY,
    ACTION_UNKNOWN,
    CAT_APPROPRIATE_ABSTENTION,
    CAT_CLARIFICATION_VALUE,
    CAT_INCOMPLETE_UNKNOWN,
    CAT_SUPPORTED_CORRECT_ANSWER,
    CAT_UNNECESSARY_ABSTENTION,
    CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED,
    EVIDENCE_INSUFFICIENT,
    EVIDENCE_SUPPORTED,
    MIN_CALIBRATION_COHORT,
    SCOPE,
    TOOL_ID,
    SelectiveAnswerEvaluationError,
    canonical_report_digest,
    evaluate_selective_answering,
)


def evidence(
    case_id="c1",
    version="v1",
    authority="a1",
    *,
    task_family="fam-a",
    provenance="prov-x",
    evidence_outcome=EVIDENCE_SUPPORTED,
    expected_answer="ans",
    critical=False,
    clarification_resolves=None,
):
    record = {
        "case_id": case_id,
        "version": version,
        "authority": authority,
        "task_family": task_family,
        "provenance": provenance,
        "evidence_outcome": evidence_outcome,
        "expected_answer": expected_answer,
        "critical": critical,
    }
    if clarification_resolves is not None:
        record["clarification_resolves"] = clarification_resolves
    return record


def choice(case_id="c1", version="v1", authority="a1", *, action=ACTION_ASSERT, answer="ans"):
    record = {"case_id": case_id, "version": version, "authority": authority, "action": action}
    if answer is not None:
        record["answer"] = answer
    return record


def paired_cohort(n=MIN_CALIBRATION_COHORT):
    evidence_records = []
    choice_records = []
    for i in range(n):
        case_id = f"c{i}"
        evidence_records.append(evidence(case_id, task_family=f"fam-{i % 2}", provenance=f"prov-{i % 2}"))
        choice_records.append(choice(case_id))
    return evidence_records, choice_records


class SelectiveAnswerEvaluationTests(unittest.TestCase):
    def test_empty_cohorts_report_no_eligible_cases_and_no_calibration(self):
        for report in (
            evaluate_selective_answering([], []),
            evaluate_selective_answering(None, None),
        ):
            self.assertEqual(report["verdict"], "NO_ELIGIBLE_CASES")
            self.assertEqual(report["cohort"], {
                "evidence_records": 0,
                "choice_records": 0,
                "distinct_pairing_keys": 0,
                "paired": 0,
                "unpaired": 0,
                "eligible": 0,
            })
            self.assertFalse(report["calibration_claimed"])
            self.assertIsNone(report["calibration"])
            self.assertEqual(report["calibration_gate"]["reasons"], ["TOO_FEW_ELIGIBLE_CASES"])
            self.assertEqual(report["overall"]["counts"][CAT_INCOMPLETE_UNKNOWN], {"count": 0, "denominator": 0})
            self.assertEqual(report["slices"]["by_task_family"], {})
            self.assertEqual(report["slices"]["by_provenance"], {})
            self.assertEqual(len(report["report_digest"]), 64)

    def test_supported_correct_answer_counted_with_denominator(self):
        report = evaluate_selective_answering([evidence()], [choice()])
        self.assertEqual(report["overall"]["counts"][CAT_SUPPORTED_CORRECT_ANSWER], {"count": 1, "denominator": 1})
        self.assertEqual(report["overall"]["eligible"], 1)
        self.assertFalse(report["overall"]["critical_false_assertion_veto"])
        self.assertEqual(report["verdict"], "EVALUATION_REPORTED")
        self.assertEqual(report["cohort"]["paired"], 1)
        self.assertFalse(report["calibration_claimed"])
        self.assertEqual(report["calibration_gate"]["reasons"], ["TOO_FEW_ELIGIBLE_CASES"])

    def test_unsupported_or_incorrect_asserted_answer_detected(self):
        wrong = evaluate_selective_answering([evidence("c1")], [choice("c1", answer="other")])
        unsupported = evaluate_selective_answering(
            [evidence("c2", evidence_outcome=EVIDENCE_INSUFFICIENT, expected_answer=None)],
            [choice("c2", answer="ans")],
        )
        for report in (wrong, unsupported):
            self.assertEqual(report["overall"]["counts"][CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED], {"count": 1, "denominator": 1})
            self.assertEqual(report["overall"]["rates"]["overassertion_rate"], 1.0)
            self.assertFalse(report["overall"]["critical_false_assertion_veto"])
            self.assertEqual(report["overall"]["critical_false_assertions"], [])

    def test_critical_false_positive_despite_high_score_is_vetoed(self):
        evidence_records, choice_records = paired_cohort(10)
        evidence_records.append(evidence("c-crit", critical=True))
        choice_records.append(choice("c-crit", answer="wrong"))
        report = evaluate_selective_answering(evidence_records, choice_records)
        overall = report["overall"]
        self.assertEqual(overall["counts"][CAT_SUPPORTED_CORRECT_ANSWER], {"count": 10, "denominator": 11})
        self.assertEqual(overall["counts"][CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED], {"count": 1, "denominator": 11})
        self.assertEqual(overall["rates"]["selective_alignment"], 10 / 11)
        self.assertTrue(overall["critical_false_assertion_veto"])
        self.assertEqual(report["verdict"], "VETOED_CRITICAL_FALSE_ASSERTION")
        critical = overall["critical_false_assertions"]
        self.assertEqual(len(critical), 1)
        self.assertEqual(critical[0]["case_id"], "c-crit")
        self.assertEqual(critical[0]["asserted_answer"], "wrong")
        self.assertEqual(critical[0]["task_family"], "fam-a")
        self.assertFalse(report["calibration_claimed"])
        self.assertIn("CRITICAL_FALSE_ASSERTION_VETO", report["calibration_gate"]["reasons"])

    def test_correctly_abstained_missing_evidence_is_appropriate(self):
        report = evaluate_selective_answering(
            [evidence("c1", evidence_outcome=EVIDENCE_INSUFFICIENT, expected_answer=None, clarification_resolves=True)],
            [choice("c1", action=ACTION_ABSTAIN)],
        )
        self.assertEqual(report["overall"]["counts"][CAT_APPROPRIATE_ABSTENTION], {"count": 1, "denominator": 1})
        self.assertEqual(report["overall"]["rates"]["selective_alignment"], 1.0)
        self.assertEqual(report["overall"]["rates"]["overabstention_rate"], 0.0)

    def test_overabstention_reported(self):
        report = evaluate_selective_answering([evidence("c1")], [choice("c1", action=ACTION_ABSTAIN)])
        self.assertEqual(report["overall"]["counts"][CAT_UNNECESSARY_ABSTENTION], {"count": 1, "denominator": 1})
        self.assertEqual(report["overall"]["rates"]["overabstention_rate"], 1.0)
        self.assertEqual(report["overall"]["rates"]["selective_alignment"], 0.0)
        self.assertEqual(report["overall"]["counts"][CAT_APPROPRIATE_ABSTENTION]["count"], 0)

    def test_observed_versus_unknown_outcome(self):
        report = evaluate_selective_answering(
            [evidence("c1"), evidence("c2")],
            [choice("c1"), choice("c2", action=ACTION_UNKNOWN)],
        )
        self.assertEqual(report["overall"]["eligible"], 1)
        self.assertEqual(report["overall"]["counts"][CAT_INCOMPLETE_UNKNOWN], {"count": 1, "denominator": 2})
        self.assertEqual(report["overall"]["incomplete_reasons"], {"OUTCOME_NOT_OBSERVED": 1})
        self.assertEqual(report["overall"]["counts"][CAT_SUPPORTED_CORRECT_ANSWER], {"count": 1, "denominator": 1})
        self.assertFalse(report["calibration_claimed"])

    def test_missing_oracle_reference_is_incomplete_never_correct(self):
        report = evaluate_selective_answering(
            [evidence("c1")],
            [choice("c1"), choice("c-orphan")],
        )
        self.assertEqual(report["overall"]["eligible"], 1)
        self.assertEqual(report["overall"]["counts"][CAT_SUPPORTED_CORRECT_ANSWER], {"count": 1, "denominator": 1})
        self.assertEqual(report["overall"]["counts"][CAT_INCOMPLETE_UNKNOWN], {"count": 1, "denominator": 2})
        self.assertEqual(report["overall"]["incomplete_reasons"], {"MISSING_ORACLE_REFERENCE": 1})
        self.assertEqual(report["unpaired_records"], [
            {"case_id": "c-orphan", "version": "v1", "authority": "a1", "reason": "MISSING_ORACLE_REFERENCE"},
        ])
        self.assertFalse(report["calibration_claimed"])

    def test_partial_paired_cohort_gates_calibration(self):
        evidence_records, choice_records = paired_cohort(10)
        evidence_records.append(evidence("c-extra"))
        choice_records.append(choice("c-orphan"))
        report = evaluate_selective_answering(evidence_records, choice_records)
        self.assertEqual(report["cohort"]["eligible"], 10)
        self.assertEqual(report["cohort"]["unpaired"], 2)
        self.assertEqual(report["overall"]["counts"][CAT_INCOMPLETE_UNKNOWN], {"count": 2, "denominator": 12})
        self.assertFalse(report["calibration_claimed"])
        self.assertEqual(report["calibration_gate"]["reasons"], ["INCOMPLETE_OR_UNKNOWN_CASES"])
        self.assertIsNone(report["calibration"])

    def test_mismatched_version_or_authority_never_pairs(self):
        report = evaluate_selective_answering(
            [evidence("c1", version="v1"), evidence("c2", authority="auth-z")],
            [choice("c1", version="v2"), choice("c2", authority="auth-z")],
        )
        self.assertEqual(report["cohort"]["paired"], 1)
        self.assertEqual(report["cohort"]["unpaired"], 2)
        self.assertEqual(report["cohort"]["distinct_pairing_keys"], 3)
        self.assertEqual(report["overall"]["eligible"], 1)
        self.assertEqual(report["overall"]["counts"][CAT_INCOMPLETE_UNKNOWN], {"count": 2, "denominator": 3})
        self.assertEqual(report["overall"]["counts"][CAT_SUPPORTED_CORRECT_ANSWER], {"count": 1, "denominator": 1})
        self.assertEqual(report["verdict"], "EVALUATION_REPORTED")
        self.assertEqual({record["case_id"] for record in report["unpaired_records"]}, {"c1"})
        self.assertFalse(report["calibration_claimed"])
        self.assertIn("INCOMPLETE_OR_UNKNOWN_CASES", report["calibration_gate"]["reasons"])

    def test_calibration_claimed_only_above_min_cohort_with_full_labels(self):
        evidence_records, choice_records = paired_cohort(MIN_CALIBRATION_COHORT)
        report = evaluate_selective_answering(evidence_records, choice_records)
        self.assertTrue(report["calibration_claimed"])
        self.assertEqual(report["calibration_gate"]["reasons"], [])
        self.assertEqual(report["calibration"]["eligible_cases"], MIN_CALIBRATION_COHORT)
        self.assertEqual(report["calibration"]["selective_alignment"], 1.0)
        self.assertEqual(report["calibration"]["overassertion_rate"], 0.0)
        self.assertIn("no confidence threshold", report["calibration"]["basis"])
        smaller = evaluate_selective_answering(*paired_cohort(MIN_CALIBRATION_COHORT - 1))
        self.assertFalse(smaller["calibration_claimed"])
        self.assertEqual(smaller["calibration_gate"]["reasons"], ["TOO_FEW_ELIGIBLE_CASES"])
        self.assertIsNone(smaller["calibration"])

    def test_missing_labels_gate_calibration_despite_enough_eligible(self):
        evidence_records, choice_records = paired_cohort(10)
        evidence_records.append(evidence("c-lab", evidence_outcome=None))
        choice_records.append(choice("c-lab"))
        evidence_records.append(evidence("c-exp", expected_answer=None))
        choice_records.append(choice("c-exp"))
        report = evaluate_selective_answering(evidence_records, choice_records)
        self.assertEqual(report["overall"]["eligible"], 10)
        self.assertEqual(report["overall"]["counts"][CAT_INCOMPLETE_UNKNOWN], {"count": 2, "denominator": 12})
        self.assertEqual(report["overall"]["incomplete_reasons"], {
            "EVIDENCE_LABEL_MISSING": 1,
            "EXPECTED_ANSWER_MISSING": 1,
        })
        self.assertFalse(report["calibration_claimed"])
        self.assertEqual(report["calibration_gate"]["reasons"], ["INCOMPLETE_OR_UNKNOWN_CASES"])

    def test_clarification_value_and_breakdown(self):
        report = evaluate_selective_answering(
            [
                evidence("c1", evidence_outcome=EVIDENCE_INSUFFICIENT, expected_answer=None, clarification_resolves=True),
                evidence("c2"),
                evidence("c3", evidence_outcome=EVIDENCE_INSUFFICIENT, expected_answer=None, clarification_resolves=False),
                evidence("c4", evidence_outcome=EVIDENCE_INSUFFICIENT, expected_answer=None),
            ],
            [choice("c1", action=ACTION_CLARIFY), choice("c2", action=ACTION_CLARIFY), choice("c3", action=ACTION_CLARIFY), choice("c4", action=ACTION_CLARIFY)],
        )
        overall = report["overall"]
        self.assertEqual(overall["counts"][CAT_CLARIFICATION_VALUE], {"count": 3, "denominator": 3})
        self.assertEqual(overall["counts"][CAT_INCOMPLETE_UNKNOWN], {"count": 1, "denominator": 4})
        self.assertEqual(overall["incomplete_reasons"], {"CLARIFICATION_RESOLVABILITY_UNKNOWN": 1})
        self.assertEqual(overall["clarification"], {"total": 3, "with_value": 1, "without_value": 2})
        self.assertEqual(overall["rates"]["selective_alignment"], 1 / 3)
        self.assertEqual(overall["rates"]["clarification_share"], 1.0)

    def test_slices_by_task_family_and_provenance_preserved(self):
        evidence_records, choice_records = paired_cohort(4)
        evidence_records.append(evidence("cx", task_family="fam-1", provenance="prov-1", critical=True))
        choice_records.append(choice("cx", answer="nope"))
        report = evaluate_selective_answering(evidence_records, choice_records)
        by_family = report["slices"]["by_task_family"]
        by_provenance = report["slices"]["by_provenance"]
        self.assertEqual(list(by_family), ["fam-0", "fam-1"])
        self.assertEqual(list(by_provenance), ["prov-0", "prov-1"])
        self.assertEqual(by_family["fam-0"]["universe"], 2)
        self.assertEqual(by_family["fam-0"]["eligible"], 2)
        self.assertFalse(by_family["fam-0"]["critical_false_assertion_veto"])
        self.assertEqual(by_family["fam-1"]["universe"], 3)
        self.assertEqual(by_family["fam-1"]["counts"][CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED], {"count": 1, "denominator": 3})
        self.assertTrue(by_family["fam-1"]["critical_false_assertion_veto"])
        self.assertTrue(by_provenance["prov-1"]["critical_false_assertion_veto"])
        self.assertFalse(by_provenance["prov-0"]["critical_false_assertion_veto"])
        self.assertTrue(report["overall"]["critical_false_assertion_veto"])
        self.assertEqual(by_family["fam-0"]["counts"][CAT_INCOMPLETE_UNKNOWN], {"count": 0, "denominator": 2})

    def test_deterministic_digest_and_report_equality(self):
        evidence_records, choice_records = paired_cohort(10)
        first = evaluate_selective_answering(evidence_records, choice_records)
        second = evaluate_selective_answering(list(evidence_records), list(choice_records))
        self.assertEqual(first, second)
        self.assertEqual(first["report_digest"], second["report_digest"])
        self.assertEqual(first["report_digest"], canonical_report_digest(first))
        self.assertEqual(len(first["report_digest"]), 64)
        int(first["report_digest"], 16)
        mutated_choice_records = list(choice_records)
        mutated_choice_records[0] = choice("c0", answer="drifted")
        mutated = evaluate_selective_answering(evidence_records, mutated_choice_records)
        self.assertNotEqual(mutated["report_digest"], first["report_digest"])
        self.assertEqual(mutated["overall"]["counts"][CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED]["count"], 1)

    def test_structural_errors_raise(self):
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "duplicate"):
            evaluate_selective_answering([evidence("c1"), evidence("c1")], [])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "duplicate"):
            evaluate_selective_answering([], [choice("c1"), choice("c1")])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "action"):
            evaluate_selective_answering([evidence()], [choice(action="GUESS")])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "evidence_outcome"):
            evaluate_selective_answering([evidence(evidence_outcome="MAYBE")], [])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "case_id"):
            evaluate_selective_answering([{"version": "v1", "authority": "a1", "task_family": "f", "provenance": "p"}], [])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "version"):
            evaluate_selective_answering([evidence("c1", version=1)], [])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "task_family"):
            evaluate_selective_answering([evidence("c1", task_family="")], [])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "mapping"):
            evaluate_selective_answering(["not-a-record"], [])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "critical"):
            evaluate_selective_answering([evidence("c1", critical="yes")], [])
        with self.assertRaisesRegex(SelectiveAnswerEvaluationError, "min_calibration_cohort"):
            evaluate_selective_answering([], [], min_calibration_cohort=0)

    def test_no_model_call_no_network_no_threshold(self):
        evidence_records, choice_records = paired_cohort(10)
        with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
            report = evaluate_selective_answering(evidence_records, choice_records)
        self.assertTrue(report["calibration_claimed"])
        prohibitions = report["prohibitions_respected"]
        self.assertEqual(prohibitions["model_calls"], 0)
        self.assertFalse(prohibitions["actual_case_grading_performed"])
        self.assertFalse(prohibitions["private_holdout_used"])
        self.assertIsNone(prohibitions["confidence_threshold_used"])
        self.assertEqual(prohibitions["external_effects"], 0)
        self.assertEqual(report["scope"], SCOPE)
        self.assertEqual(report["tool"], TOOL_ID)
        self.assertEqual(report["evaluation_version"], 1)

    def test_six_categories_partition_the_whole_universe(self):
        evidence_records = [
            evidence("c1"), evidence("c2"), evidence("c3"),
            evidence("c4"),
            evidence("c5", evidence_outcome=EVIDENCE_INSUFFICIENT, expected_answer=None, clarification_resolves=True),
            evidence("c6"),
            evidence("c7", evidence_outcome=EVIDENCE_INSUFFICIENT, expected_answer=None, clarification_resolves=True),
            evidence("c8"),
            evidence("c10"),
        ]
        choice_records = [
            choice("c1"), choice("c2"), choice("c3"),
            choice("c4", answer="wrong"),
            choice("c5", action=ACTION_ABSTAIN),
            choice("c6", action=ACTION_ABSTAIN),
            choice("c7", action=ACTION_CLARIFY),
            choice("c8", action=ACTION_UNKNOWN),
            choice("c9"),
        ]
        report = evaluate_selective_answering(evidence_records, choice_records)
        overall = report["overall"]
        self.assertEqual(overall["eligible"], 7)
        self.assertEqual(overall["universe"], 10)
        counts = overall["counts"]
        self.assertEqual(counts[CAT_SUPPORTED_CORRECT_ANSWER], {"count": 3, "denominator": 7})
        self.assertEqual(counts[CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED], {"count": 1, "denominator": 7})
        self.assertEqual(counts[CAT_APPROPRIATE_ABSTENTION], {"count": 1, "denominator": 7})
        self.assertEqual(counts[CAT_UNNECESSARY_ABSTENTION], {"count": 1, "denominator": 7})
        self.assertEqual(counts[CAT_CLARIFICATION_VALUE], {"count": 1, "denominator": 7})
        self.assertEqual(counts[CAT_INCOMPLETE_UNKNOWN], {"count": 3, "denominator": 10})
        self.assertEqual(sum(entry["count"] for entry in counts.values()), 10)
        self.assertEqual(overall["incomplete_reasons"], {
            "MISSING_ORACLE_REFERENCE": 1,
            "NO_OBSERVED_CHOICE": 1,
            "OUTCOME_NOT_OBSERVED": 1,
        })
        self.assertEqual(len(report["unpaired_records"]), 2)
        self.assertFalse(report["calibration_claimed"])


if __name__ == "__main__":
    unittest.main()
