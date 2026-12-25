from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import retrieval_utility_evaluation as rue

REVISIONS = {
    "corpus_revision": "corpus-2026-12-25-a1",
    "query_revision": "queries-2026-12-25-a1",
    "pair_revision": "pairs-2026-12-25-a1",
    "permission_revision": "perm-2026-12-25-a1",
}
PROVENANCE = {"origin": "SYNTHETIC", "grader": "synthetic-grader-v1", "grade_scale": "0-3"}
CORPUS_ROWS = ["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"]
QUERIES = ["q1", "q2", "q3"]
GRADES = {
    "q1": {"r1": 3, "r2": 2, "r3": 1, "r4": 0, "r5": 3, "r6": 0, "r7": 1, "r8": 2},
    "q2": {"r1": 1, "r2": 0, "r3": 3, "r4": 2, "r5": 0, "r6": 2, "r7": 1, "r8": 0},
    "q3": {"r1": 0, "r2": 1, "r3": 0, "r4": 1, "r5": 3, "r6": 2, "r7": 0, "r8": 1},
}
# Relevant rows (grade >= 2): q1 -> r1, r2, r5, r8 (4); q2 -> r3, r4, r6 (3); q3 -> r5, r6 (2).
BASELINE_ROWS = [
    ("q1", "r1", 1), ("q1", "r2", 2),
    ("q2", "r3", 1), ("q2", "r7", 2),
    ("q3", "r4", 1), ("q3", "r5", 2),
]
IMPROVED_ROWS = [
    ("q1", "r1", 1), ("q1", "r5", 2),
    ("q2", "r3", 1), ("q2", "r4", 2),
    ("q3", "r5", 1), ("q3", "r6", 2),
]
WORSE_ROWS = [
    ("q1", "r3", 1), ("q1", "r7", 2),
    ("q2", "r1", 1), ("q2", "r2", 2),
    ("q3", "r2", 1), ("q3", "r4", 2),
]
MIXED_ROWS = [
    ("q1", "r1", 1), ("q1", "r5", 2),
    ("q2", "r3", 1), ("q2", "r4", 2),
]


def labels_bundle(**overrides):
    bundle = {
        **REVISIONS,
        "judgment_provenance": dict(PROVENANCE),
        "corpus_rows": list(CORPUS_ROWS),
        "revoked_rows": [],
        "queries": list(QUERIES),
        "pairs": [
            {"query_id": query, "row_id": row, "grade": grade}
            for query, rows in GRADES.items() for row, grade in rows.items()
        ],
    }
    bundle.update(overrides)
    return bundle


def run_bundle(system, rows, **overrides):
    bundle = {
        "system": system,
        **REVISIONS,
        "results": [{"query_id": q, "row_id": r, "rank": k} for q, r, k in rows],
    }
    bundle.update(overrides)
    return bundle


def paired(baseline_rows=BASELINE_ROWS, candidate_rows=IMPROVED_ROWS, labels=None,
           baseline_extra=None, candidate_extra=None, **kwargs):
    baseline = run_bundle("baseline-system", baseline_rows, **(baseline_extra or {}))
    candidate = run_bundle("candidate-system", candidate_rows, **(candidate_extra or {}))
    return rue.evaluate_paired_retrieval(
        labels if labels is not None else labels_bundle(), baseline, candidate, **kwargs
    )


class PairedRetrievalUtilityTests(unittest.TestCase):
    def test_identical_lists_report_zero_deltas_and_no_gain(self):
        report = paired(candidate_rows=BASELINE_ROWS, top_k=2)
        self.assertTrue(report.identical_lists)
        self.assertEqual(report.status, "EVALUATED")
        self.assertEqual(report.verdict, "IDENTICAL")
        self.assertEqual(report.semantic_gain, "NONE")
        self.assertTrue(report.claimable)
        deltas = dict(report.deltas)
        self.assertEqual(deltas["precision_at_k"], 0.0)
        self.assertEqual(deltas["recall_at_k"], 0.0)
        self.assertEqual(deltas["coverage"], 0.0)
        self.assertEqual(report.withheld, ())

    def test_candidate_improved_establishes_semantic_gain_without_inventing_metrics(self):
        report = paired(top_k=2)
        self.assertFalse(report.identical_lists)
        self.assertEqual(report.status, "EVALUATED")
        self.assertEqual(report.verdict, "CANDIDATE_IMPROVED")
        self.assertEqual(report.semantic_gain, "ESTABLISHED")
        self.assertTrue(report.claimable)
        # Baseline: precision (1.0+0.5+0.5)/3, recall (0.5+1/3+0.5)/3, coverage 1.0.
        self.assertEqual(report.baseline.precision_at_k, 0.666667)
        self.assertEqual(report.baseline.recall_at_k, 0.444444)
        self.assertEqual(report.baseline.coverage, 1.0)
        self.assertEqual(report.baseline.answered_queries, 3)
        # Candidate: precision 1.0, recall (0.5+2/3+1.0)/3, coverage 1.0.
        self.assertEqual(report.candidate.precision_at_k, 1.0)
        self.assertEqual(report.candidate.recall_at_k, 0.722222)
        self.assertEqual(report.candidate.coverage, 1.0)
        deltas = dict(report.deltas)
        self.assertEqual(deltas["precision_at_k"], 0.333333)
        self.assertEqual(deltas["recall_at_k"], 0.277778)
        self.assertEqual(deltas["coverage"], 0.0)
        # Latency/tokens were not supplied: exact unknown, never invented.
        self.assertEqual(report.candidate.latency_ms, rue.UNKNOWN)
        self.assertIn("candidate.latency_ms:not_supplied", report.unknown)
        self.assertIn("deltas.latency_ms:not_computable", report.unknown)
        self.assertEqual(report.baseline.unlabeled_rows, 0)
        self.assertEqual(report.candidate.unlabeled_rows, 0)

    def test_candidate_worse_reports_loss(self):
        report = paired(candidate_rows=WORSE_ROWS, top_k=2)
        self.assertEqual(report.verdict, "CANDIDATE_WORSE")
        self.assertEqual(report.semantic_gain, "NONE")
        self.assertTrue(report.claimable)
        self.assertEqual(report.candidate.precision_at_k, 0.0)
        self.assertEqual(report.candidate.recall_at_k, 0.0)
        self.assertEqual(report.candidate.coverage, 0.0)
        deltas = dict(report.deltas)
        self.assertEqual(deltas["precision_at_k"], -0.666667)
        self.assertEqual(deltas["recall_at_k"], -0.444444)
        self.assertEqual(deltas["coverage"], -1.0)

    def test_mixed_metrics_make_no_net_claim(self):
        report = paired(candidate_rows=MIXED_ROWS, top_k=2)
        self.assertEqual(report.verdict, "MIXED")
        self.assertEqual(report.semantic_gain, "NONE")
        self.assertTrue(report.claimable)
        self.assertFalse(report.identical_lists)
        self.assertEqual(report.candidate.precision_scored_queries, 2)
        self.assertEqual(report.candidate.precision_at_k, 1.0)
        self.assertEqual(report.candidate.recall_at_k, 0.388889)
        self.assertEqual(report.candidate.coverage, 0.666667)
        deltas = dict(report.deltas)
        self.assertEqual(deltas["precision_at_k"], 0.333333)
        self.assertEqual(deltas["recall_at_k"], -0.055555)
        self.assertEqual(deltas["coverage"], -0.333333)

    def test_three_distinct_eligible_denominators(self):
        labels = labels_bundle(
            corpus_rows=["r1", "r2", "r3", "r4", "r5"],
            queries=["q1"],
            pairs=[{"query_id": "q1", "row_id": f"r{i}", "grade": 3} for i in range(1, 5)]
                  + [{"query_id": "q1", "row_id": "r5", "grade": 2}],
        )
        # top_k=2: precision divides by 2 positions, recall by all 5 labeled
        # relevant rows (not by the 2 retrieved, not by k), coverage by 1 eligible query.
        report = paired(
            baseline_rows=[("q1", "r1", 1), ("q1", "r2", 2)],
            candidate_rows=[("q1", "r1", 1), ("q1", "r2", 2), ("q1", "r3", 3)],
            labels=labels, top_k=2,
        )
        self.assertEqual(report.baseline.precision_at_k, 1.0)
        self.assertEqual(report.baseline.recall_at_k, 0.4)
        self.assertEqual(report.baseline.coverage, 1.0)
        self.assertEqual(report.baseline.eligible_queries, 1)
        self.assertEqual(report.baseline.precision_scored_queries, 1)
        self.assertEqual(report.baseline.answered_queries, 1)
        # The third returned row is beyond the top-k window: lists evaluate as identical.
        self.assertTrue(report.identical_lists)
        self.assertEqual(report.verdict, "IDENTICAL")
        rendered = report.report()
        denominators = rendered["systems"]["baseline"]["denominators"]
        self.assertEqual(denominators["recall_relevant_rows"], "labeled_relevant_rows_per_query")
        self.assertEqual(denominators["coverage_queries"], "eligible_queries")

    def test_incomplete_labels_withhold_semantic_gain_with_exact_counts(self):
        labels = labels_bundle(
            pairs=[{"query_id": q, "row_id": r, "grade": g}
                   for q, rows in GRADES.items() for r, g in rows.items() if (q, r) != ("q1", "r5")],
        )
        candidate_rows = IMPROVED_ROWS + [("q9", "r1", 1)]
        report = paired(candidate_rows=candidate_rows, labels=labels, top_k=2)
        self.assertEqual(report.status, "EVALUATED")
        self.assertEqual(report.verdict, "NOT_CLAIMABLE")
        self.assertEqual(report.semantic_gain, "WITHHELD_MISSING_LABELS")
        self.assertFalse(report.claimable)
        self.assertEqual(report.withheld, ("SEMANTIC_GAIN:MISSING_LABELS:2",))
        self.assertEqual(report.candidate.unlabeled_rows, 2)
        self.assertEqual(report.candidate.unknown_queries, ("q9",))
        # Metrics are still computed over the labeled scope, and look better...
        self.assertEqual(report.candidate.recall_at_k, 0.666667)
        self.assertGreater(dict(report.deltas)["recall_at_k"], 0)
        # ...but no semantic gain may be claimed while labels are missing.
        self.assertIn("SEMANTIC_GAIN", report.withheld[0])

    def test_unrelated_corpus_or_revision_mismatch_is_refused(self):
        for key, regex in (("corpus_revision", "mismatch:corpus_revision"),
                           ("query_revision", "mismatch:query_revision"),
                           ("pair_revision", "mismatch:pair_revision"),
                           ("permission_revision", "mismatch:permission_revision")):
            with self.subTest(key=key):
                other = dict(REVISIONS)
                other[key] = key + "-unrelated-9"
                with self.assertRaisesRegex(rue.InvalidEvaluation, regex):
                    paired(candidate_extra=other, top_k=2)
        with self.subTest(case="missing_run_revision"):
            candidate = run_bundle("candidate-system", IMPROVED_ROWS)
            del candidate["pair_revision"]
            with self.assertRaisesRegex(rue.InvalidEvaluation, "missing:candidate.pair_revision"):
                rue.evaluate_paired_retrieval(labels_bundle(), run_bundle("b", BASELINE_ROWS), candidate)
        with self.subTest(case="labels_revision_missing"):
            labels = labels_bundle()
            del labels["corpus_revision"]
            with self.assertRaisesRegex(rue.InvalidEvaluation, "invalid:labels.corpus_revision"):
                rue.evaluate_paired_retrieval(
                    labels, run_bundle("b", BASELINE_ROWS), run_bundle("c", IMPROVED_ROWS))

    def test_duplicate_recalled_row_is_deduplicated_and_reported(self):
        labels = labels_bundle(
            corpus_rows=["r1", "r2", "r3"],
            queries=["q1"],
            pairs=[{"query_id": "q1", "row_id": "r1", "grade": 3},
                   {"query_id": "q1", "row_id": "r2", "grade": 2},
                   {"query_id": "q1", "row_id": "r3", "grade": 1}],
        )
        report = paired(
            baseline_rows=[("q1", "r1", 1), ("q1", "r1", 2)],
            candidate_rows=[("q1", "r1", 1), ("q1", "r2", 2)],
            labels=labels,
        )
        self.assertEqual(report.baseline.duplicate_rows, 1)
        self.assertEqual(report.candidate.duplicate_rows, 0)
        # The duplicate occupies a position but cannot be counted relevant twice.
        self.assertEqual(report.baseline.precision_at_k, 0.5)
        self.assertEqual(report.baseline.recall_at_k, 0.5)
        self.assertEqual(report.verdict, "CANDIDATE_IMPROVED")
        self.assertTrue(report.claimable)
        self.assertEqual(report.baseline.unlabeled_rows, 0)

    def test_revoked_row_is_a_noncompensatory_veto(self):
        labels = labels_bundle(revoked_rows=["r8"])
        candidate_rows = [
            ("q1", "r1", 1), ("q1", "r5", 2),
            ("q2", "r3", 1), ("q2", "r4", 2),
            ("q3", "r5", 1), ("q3", "r8", 2),
        ]
        report = paired(candidate_rows=candidate_rows, labels=labels, top_k=2)
        self.assertEqual(report.status, "VETO")
        self.assertEqual(report.verdict, "NOT_CLAIMABLE")
        self.assertEqual(report.semantic_gain, "WITHHELD_VETO")
        self.assertFalse(report.claimable)
        self.assertEqual(report.veto, ("REVOKED_ROW", "candidate", "r8", "q3"))
        self.assertEqual(report.candidate.forbidden_results, (("REVOKED_ROW", "r8", "q3"),))
        self.assertEqual(report.withheld, ("SEMANTIC_GAIN:VETO:REVOKED_ROW:candidate:r8",))
        # The veto holds even though every aggregate metric improved.
        self.assertGreater(dict(report.deltas)["precision_at_k"], 0)
        self.assertGreater(dict(report.deltas)["recall_at_k"], 0)
        self.assertEqual(dict(report.deltas)["coverage"], 0.0)
        self.assertEqual(report.candidate.precision_at_k, 0.833333)
        self.assertEqual(report.candidate.recall_at_k, 0.555556)

    def test_cross_project_row_is_a_veto(self):
        candidate_rows = [
            ("q1", "r1", 1), ("q1", "r5", 2),
            ("q2", "r3", 1), ("q2", "zz-foreign", 2),
            ("q3", "r5", 1), ("q3", "r6", 2),
        ]
        report = paired(candidate_rows=candidate_rows, top_k=2)
        self.assertEqual(report.status, "VETO")
        self.assertEqual(report.verdict, "NOT_CLAIMABLE")
        self.assertEqual(report.veto, ("CROSS_PROJECT_ROW", "candidate", "zz-foreign", "q2"))
        self.assertEqual(report.candidate.forbidden_results,
                         (("CROSS_PROJECT_ROW", "zz-foreign", "q2"),))
        self.assertTrue(report.withheld[0].startswith("SEMANTIC_GAIN:VETO:CROSS_PROJECT_ROW"))

    def test_baseline_leak_also_vetoes_the_comparison(self):
        labels = labels_bundle(revoked_rows=["r8"])
        baseline_rows = [
            ("q1", "r1", 1), ("q1", "r8", 2),
            ("q2", "r3", 1), ("q2", "r7", 2),
            ("q3", "r4", 1), ("q3", "r5", 2),
        ]
        report = paired(baseline_rows=baseline_rows, candidate_rows=IMPROVED_ROWS,
                        labels=labels, top_k=2)
        self.assertEqual(report.status, "VETO")
        self.assertEqual(report.verdict, "NOT_CLAIMABLE")
        self.assertEqual(report.veto, ("REVOKED_ROW", "baseline", "r8", "q1"))
        self.assertEqual(report.baseline.forbidden_results, (("REVOKED_ROW", "r8", "q1"),))

    def test_latency_and_tokens_reported_only_when_supplied(self):
        report = paired(
            baseline_extra={"latency_ms": 120.5, "tokens": 80},
            candidate_extra={"latency_ms": 100.0, "tokens": 60},
            top_k=2,
        )
        self.assertEqual(report.baseline.latency_ms, 120.5)
        self.assertEqual(report.candidate.latency_ms, 100.0)
        self.assertEqual(report.baseline.tokens, 80)
        self.assertEqual(report.candidate.tokens, 60)
        deltas = dict(report.deltas)
        self.assertEqual(deltas["latency_ms"], -20.5)
        self.assertEqual(deltas["tokens"], -20)
        self.assertEqual(report.unknown, ())
        self.assertEqual(report.verdict, "CANDIDATE_IMPROVED")

    def test_one_sided_latency_stays_exact_unknown(self):
        report = paired(baseline_extra={"latency_ms": 120.5}, top_k=2)
        self.assertEqual(report.baseline.latency_ms, 120.5)
        self.assertEqual(report.candidate.latency_ms, rue.UNKNOWN)
        self.assertEqual(report.candidate.tokens, rue.UNKNOWN)
        deltas = dict(report.deltas)
        self.assertEqual(deltas["latency_ms"], rue.UNKNOWN)
        self.assertEqual(deltas["tokens"], rue.UNKNOWN)
        self.assertIn("candidate.latency_ms:not_supplied", report.unknown)
        self.assertIn("deltas.latency_ms:not_computable", report.unknown)
        self.assertIn("baseline.tokens:not_supplied", report.unknown)
        self.assertIn("deltas.tokens:not_computable", report.unknown)
        self.assertEqual(len(report.unknown), 5)
        # An unsupplied efficiency metric never blocks the relevance comparison.
        self.assertEqual(report.verdict, "CANDIDATE_IMPROVED")

    def test_relevance_judgment_provenance_required_and_synthetic_only(self):
        with self.subTest(case="missing_provenance"):
            labels = labels_bundle()
            del labels["judgment_provenance"]
            with self.assertRaisesRegex(rue.InvalidEvaluation, "missing:judgment_provenance"):
                paired(labels=labels, top_k=2)
        with self.subTest(case="actual_user_data_forbidden"):
            labels = labels_bundle(judgment_provenance={
                "origin": "USER_LOGS", "grader": "owner", "grade_scale": "0-3"})
            with self.assertRaisesRegex(rue.InvalidEvaluation, "forbidden:actual_user_data"):
                paired(labels=labels, top_k=2)
        with self.subTest(case="malformed_provenance"):
            labels = labels_bundle(judgment_provenance={
                "origin": "SYNTHETIC", "grader": 7, "grade_scale": "0-3"})
            with self.assertRaisesRegex(rue.InvalidEvaluation,
                                        "invalid:judgment_provenance.grader"):
                paired(labels=labels, top_k=2)

    def test_ambiguous_or_malformed_inputs_are_refused(self):
        cases = []

        def case(regex, labels=None, baseline=None, candidate=None, **kwargs):
            cases.append((regex, labels, baseline, candidate, kwargs))

        case("invalid:labels", labels="not-a-dict")
        case("invalid:corpus_rows", labels=labels_bundle(corpus_rows=[]))
        case("invalid:queries", labels=labels_bundle(queries=[]))
        case("duplicate:corpus_row", labels=labels_bundle(corpus_rows=["r1", "r1"]))
        case("duplicate:query", labels=labels_bundle(queries=["q1", "q1"]))
        case("no_eligible_query",
             labels=labels_bundle(pairs=[{"query_id": "q1", "row_id": "r1", "grade": 1}]))
        case("invalid:grade",
             labels=labels_bundle(pairs=[{"query_id": "q1", "row_id": "r1", "grade": 6}]))
        case("ambiguous_pair:q1:r1", labels=labels_bundle(pairs=[
            {"query_id": "q1", "row_id": "r1", "grade": 3},
            {"query_id": "q1", "row_id": "r1", "grade": 2}]))
        case("row_outside_corpus:rx", labels=labels_bundle(pairs=[
            {"query_id": "q1", "row_id": "rx", "grade": 3}]))
        case("unknown_query:q9", labels=labels_bundle(pairs=[
            {"query_id": "q9", "row_id": "r1", "grade": 3}]))
        case("revoked_outside_corpus:rx", labels=labels_bundle(revoked_rows=["rx"]))
        case("too_many:corpus_rows",
             labels=labels_bundle(corpus_rows=[f"r{i}" for i in range(5000)]))
        case("invalid:rank",
             baseline=run_bundle("baseline-system", [("q1", "r1", 0)]))
        case("ambiguous_rank:q1:1",
             baseline=run_bundle("baseline-system", [("q1", "r1", 1), ("q1", "r2", 1)]))
        case("invalid:result.row_id",
             baseline=run_bundle("baseline-system", [("q1", "bad row", 1)]))
        case("invalid:baseline.results",
             baseline={"system": "baseline-system", **REVISIONS, "results": None})
        case("invalid:baseline.results",
             baseline=run_bundle("baseline-system",
                                 [("q1", f"r{i}", i + 1) for i in range(600)]))
        case("invalid:latency_ms",
             baseline=run_bundle("baseline-system", BASELINE_ROWS, latency_ms=-5))
        case("invalid:latency_ms",
             baseline=run_bundle("baseline-system", BASELINE_ROWS, latency_ms="fast"))
        case("invalid:latency_ms",
             baseline=run_bundle("baseline-system", BASELINE_ROWS, latency_ms=float("nan")))
        case("conflict:system",
             baseline=run_bundle("same-name", BASELINE_ROWS),
             candidate=run_bundle("same-name", IMPROVED_ROWS))
        case("invalid:top_k", top_k=0)
        case("invalid:relevance_threshold", relevance_threshold=9)

        for regex, labels, baseline, candidate, kwargs in cases:
            with self.subTest(regex=regex, **{k: kwargs[k] for k in list(kwargs)[:1]}):
                with self.assertRaisesRegex(rue.InvalidEvaluation, regex):
                    rue.evaluate_paired_retrieval(
                        labels if labels is not None else labels_bundle(),
                        baseline if baseline is not None else run_bundle("b", BASELINE_ROWS),
                        candidate if candidate is not None else run_bundle("c", IMPROVED_ROWS),
                        **kwargs,
                    )

    def test_module_is_pure_and_makes_no_actual_benchmark_claim(self):
        self.assertEqual(rue.SCOPE, "LOCAL_CANDIDATE_ONLY; NO_ACTUAL_BENCHMARK_CLAIM")
        for forbidden in ("socket", "subprocess", "urllib", "requests", "open(", "import os", "http"):
            self.assertNotIn(forbidden, Path(rue.__file__).read_text(encoding="utf-8"))
        for attribute in ("socket", "subprocess", "urllib", "requests", "open"):
            self.assertFalse(hasattr(rue, attribute))
        report = paired(top_k=2)
        rendered = report.report()
        self.assertEqual(rendered["scope"], rue.SCOPE)
        self.assertIn("NO_ACTUAL_BENCHMARK_CLAIM", rendered["scope"])
        self.assertEqual(rendered["revisions"], REVISIONS)
        self.assertEqual(rendered["judgment_provenance"], PROVENANCE)
        self.assertEqual(rendered["status"], "EVALUATED")
        # Receipt-friendly view is plain JSON.
        json.dumps(rendered)
        self.assertEqual(rendered["veto"], None)
        self.assertEqual(rendered["systems"]["baseline"]["system"], "baseline-system")
        self.assertEqual(rendered["systems"]["candidate"]["system"], "candidate-system")


if __name__ == "__main__":
    unittest.main()
