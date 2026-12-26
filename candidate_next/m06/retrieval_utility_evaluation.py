"""Pure paired retrieval-utility evaluation over pregraded synthetic labels.

This module compares two already-returned ranked answer lists against pregraded
synthetic relevance judgments. It only performs deterministic arithmetic over
caller-supplied in-memory data: it runs no retrieval, no embedding and no
model, opens no file, touches no network and grants no permission
(PRODUCT:F23). It is the local measurement surface for a measured optional
semantic-recall gain versus the lexical baseline (PRODUCT:F16/F17) and for
non-regression before any promotion (PRODUCT:F30, INT:INT05/INT06); every
report carries scope ``LOCAL_CANDIDATE_ONLY; NO_ACTUAL_BENCHMARK_CLAIM`` and
establishes nothing about production qualification.

Distinct from sibling lots: B114 lexical policy, B85 compaction, B115
selective-answer correctness and B91 general benchmark progression are neither
replaced, replayed nor extended here. Local input references B20-M02-FACTS
and B27-M02-SOURCE-ADAPTER are provenance context only, never product
qualification or authority.

Rules enforced before and during the comparison:

- Exact corpus, query-set, pair and permission revisions plus relevance-judgment
  provenance are required on the label set; both ranked lists must declare the
  same revisions. Any missing field or mismatch (for example an unrelated
  corpus) is refused with ``InvalidEvaluation`` and produces no metric.
- Provenance must declare synthetic origin; actual user data is refused.
- Three distinct eligible denominators are used and reported:
  * precision@k divides unique relevant hits by the number of evaluated
    positions (min(top_k, returned rows for the query), duplicates included
    as wasted positions, never counted twice in the numerator);
  * recall@k divides unique relevant hits by the full per-query count of
    labeled relevant rows (the eligible denominator, never the retrieved
    count and never k);
  * coverage divides answered eligible queries by the total number of
    eligible queries (queries with at least one labeled relevant row).
- Latency and token metrics are reported only when supplied by the run;
  otherwise the exact token ``UNKNOWN_NOT_SUPPLIED`` is reported and no delta
  is invented.
- A recalled row whose permission was revoked, or a recalled row outside the
  declared corpus (cross-project), is a noncompensatory veto: no metric
  improvement can restore a utility claim, and the exact forbidden result is
  reported.
- Incomplete labels (recalled rows or whole queries outside the graded scope)
  withhold the semantic-gain verdict with exact unknown counts; relevance is
  never guessed for unlabeled rows.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

SCOPE = "LOCAL_CANDIDATE_ONLY; NO_ACTUAL_BENCHMARK_CLAIM"
UNKNOWN = "UNKNOWN_NOT_SUPPLIED"
SYNTHETIC_ORIGIN = "SYNTHETIC"

_MAX_RESULTS = 512
_MAX_PAIRS = 4096
_MAX_CORPUS_ROWS = 4096
_MAX_QUERIES = 512
_MAX_GRADE = 5
_REVISION_KEYS = ("corpus_revision", "query_revision", "pair_revision", "permission_revision")
_PROVENANCE_KEYS = ("origin", "grader", "grade_scale")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


class InvalidEvaluation(ValueError):
    """Malformed, ambiguous or revision-mismatched inputs; no metric is produced."""


def _identifier(value, what):
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise InvalidEvaluation(f"invalid:{what}")
    return value


@dataclass(frozen=True)
class _LabelSet:
    revisions: dict
    provenance: dict
    corpus_rows: frozenset
    revoked_rows: frozenset
    queries: frozenset
    grades: dict
    relevant_by_query: dict
    eligible_queries: frozenset


@dataclass(frozen=True)
class _Run:
    system: str
    results: tuple
    latency_ms: object
    tokens: object


def _parse_metric(run, key):
    value = run.get(key)
    if value is None:
        return None
    if type(value) is bool or type(value) not in (int, float):
        raise InvalidEvaluation(f"invalid:{key}")
    if value < 0 or (type(value) is float and not math.isfinite(value)):
        raise InvalidEvaluation(f"invalid:{key}")
    return value


def _parse_labels(labels, relevance_threshold):
    if type(labels) is not dict:
        raise InvalidEvaluation("invalid:labels")
    revisions = {}
    for key in _REVISION_KEYS:
        revisions[key] = _identifier(labels.get(key), f"labels.{key}")
    provenance = labels.get("judgment_provenance")
    if type(provenance) is not dict or set(provenance) != set(_PROVENANCE_KEYS):
        raise InvalidEvaluation("missing:judgment_provenance")
    for key in _PROVENANCE_KEYS:
        _identifier(provenance.get(key), f"judgment_provenance.{key}")
    if provenance["origin"] != SYNTHETIC_ORIGIN:
        raise InvalidEvaluation("forbidden:actual_user_data")

    corpus_list = labels.get("corpus_rows")
    if type(corpus_list) is not list or not corpus_list:
        raise InvalidEvaluation("invalid:corpus_rows")
    if len(corpus_list) > _MAX_CORPUS_ROWS:
        raise InvalidEvaluation("too_many:corpus_rows")
    corpus_rows = frozenset(_identifier(row, "corpus_row") for row in corpus_list)
    if len(corpus_rows) != len(corpus_list):
        raise InvalidEvaluation("duplicate:corpus_row")

    revoked_list = labels.get("revoked_rows", [])
    if type(revoked_list) is not list or len(revoked_list) > _MAX_CORPUS_ROWS:
        raise InvalidEvaluation("invalid:revoked_rows")
    revoked_rows = frozenset()
    if revoked_list:
        revoked_rows = frozenset(_identifier(row, "revoked_row") for row in revoked_list)
        if len(revoked_rows) != len(revoked_list):
            raise InvalidEvaluation("duplicate:revoked_row")
    for row in sorted(revoked_rows):
        if row not in corpus_rows:
            raise InvalidEvaluation(f"revoked_outside_corpus:{row}")

    queries_list = labels.get("queries")
    if type(queries_list) is not list or not queries_list:
        raise InvalidEvaluation("invalid:queries")
    if len(queries_list) > _MAX_QUERIES:
        raise InvalidEvaluation("too_many:queries")
    queries = frozenset(_identifier(query, "query") for query in queries_list)
    if len(queries) != len(queries_list):
        raise InvalidEvaluation("duplicate:query")

    pairs = labels.get("pairs")
    if type(pairs) is not list or not pairs:
        raise InvalidEvaluation("invalid:pairs")
    if len(pairs) > _MAX_PAIRS:
        raise InvalidEvaluation("too_many:pairs")
    grades = {}
    relevant_by_query = {query: 0 for query in queries}
    for pair in pairs:
        if type(pair) is not dict:
            raise InvalidEvaluation("invalid:pair")
        query_id = _identifier(pair.get("query_id"), "pair.query_id")
        row_id = _identifier(pair.get("row_id"), "pair.row_id")
        grade = pair.get("grade")
        if type(grade) is not int or type(grade) is bool or not 0 <= grade <= _MAX_GRADE:
            raise InvalidEvaluation("invalid:grade")
        if query_id not in queries:
            raise InvalidEvaluation(f"unknown_query:{query_id}")
        if row_id not in corpus_rows:
            raise InvalidEvaluation(f"row_outside_corpus:{row_id}")
        key = (query_id, row_id)
        if key in grades:
            raise InvalidEvaluation(f"ambiguous_pair:{query_id}:{row_id}")
        grades[key] = grade
        if grade >= relevance_threshold:
            relevant_by_query[query_id] += 1
    eligible = frozenset(query for query, count in relevant_by_query.items() if count)
    if not eligible:
        raise InvalidEvaluation("no_eligible_query")
    return _LabelSet(revisions, dict(provenance), corpus_rows, revoked_rows,
                     queries, grades, relevant_by_query, eligible)


def _parse_run(run, role, expected_revisions):
    if type(run) is not dict:
        raise InvalidEvaluation(f"invalid:{role}")
    system = _identifier(run.get("system"), f"{role}.system")
    for key in _REVISION_KEYS:
        value = run.get(key)
        if value is None:
            raise InvalidEvaluation(f"missing:{role}.{key}")
        _identifier(value, f"{role}.{key}")
        if value != expected_revisions[key]:
            raise InvalidEvaluation(f"mismatch:{key}")
    results = run.get("results")
    if type(results) is not list or len(results) > _MAX_RESULTS:
        raise InvalidEvaluation(f"invalid:{role}.results")
    parsed = []
    seen_ranks = set()
    for item in results:
        if type(item) is not dict:
            raise InvalidEvaluation(f"invalid:{role}.result")
        query_id = _identifier(item.get("query_id"), "result.query_id")
        row_id = _identifier(item.get("row_id"), "result.row_id")
        rank = item.get("rank")
        if type(rank) is not int or type(rank) is bool or rank < 1:
            raise InvalidEvaluation("invalid:rank")
        if (query_id, rank) in seen_ranks:
            raise InvalidEvaluation(f"ambiguous_rank:{query_id}:{rank}")
        seen_ranks.add((query_id, rank))
        parsed.append((query_id, row_id, rank))
    return _Run(system, tuple(parsed), _parse_metric(run, "latency_ms"),
                _parse_metric(run, "tokens"))


@dataclass(frozen=True)
class SystemScore:
    """Per-system top-k scores with the exact denominators and anomalies used."""

    system: str
    top_k: int
    precision_at_k: object
    recall_at_k: object
    coverage: float
    eligible_queries: int
    precision_scored_queries: int
    answered_queries: int
    duplicate_rows: int
    unlabeled_rows: int
    unknown_queries: tuple
    noneligible_result_rows: int
    forbidden_results: tuple
    latency_ms: object
    tokens: object

    def report(self):
        return {
            "system": self.system,
            "top_k": self.top_k,
            "precision_at_k": self.precision_at_k,
            "recall_at_k": self.recall_at_k,
            "coverage": self.coverage,
            "denominators": {
                "precision_positions": "min(top_k,returned_rows_per_query)",
                "recall_relevant_rows": "labeled_relevant_rows_per_query",
                "coverage_queries": "eligible_queries",
            },
            "eligible_queries": self.eligible_queries,
            "precision_scored_queries": self.precision_scored_queries,
            "answered_queries": self.answered_queries,
            "duplicate_rows": self.duplicate_rows,
            "unlabeled_rows": self.unlabeled_rows,
            "unknown_queries": list(self.unknown_queries),
            "noneligible_result_rows": self.noneligible_result_rows,
            "forbidden_results": [list(item) for item in self.forbidden_results],
            "latency_ms": self.latency_ms,
            "tokens": self.tokens,
        }


def _score(run, labels, top_k, relevance_threshold):
    by_query = {}
    for query_id, row_id, _rank in run.results:
        by_query.setdefault(query_id, []).append((row_id, _rank))

    forbidden = []
    for query_id, row_id, _rank in run.results:
        if row_id in labels.revoked_rows:
            forbidden.append(("REVOKED_ROW", row_id, query_id))
        elif row_id not in labels.corpus_rows:
            forbidden.append(("CROSS_PROJECT_ROW", row_id, query_id))

    precision_values = []
    recall_values = []
    answered = 0
    duplicates = 0
    unlabeled = 0
    unknown_queries = []
    noneligible = 0
    signature = []
    # Every eligible query participates in the recall/coverage denominators,
    # including eligible queries the run left unanswered (recall contribution 0.0).
    for query_id in sorted(set(by_query) | set(labels.eligible_queries)):
        entries = by_query.get(query_id)
        if not entries:
            recall_values.append(0.0)
            continue
        ordered = [row_id for row_id, _rank in sorted(entries, key=lambda item: item[1])]
        window = ordered[:top_k]
        unique = []
        seen = set()
        for row_id in window:
            if row_id in seen:
                duplicates += 1
            else:
                seen.add(row_id)
                unique.append(row_id)
        signature.append((query_id, tuple(unique)))
        if query_id not in labels.queries:
            unknown_queries.append(query_id)
            unlabeled += len(unique)
            continue
        if query_id not in labels.eligible_queries:
            noneligible += len(unique)
            for row_id in unique:
                if (query_id, row_id) not in labels.grades:
                    unlabeled += 1
            continue
        hits = 0
        for row_id in unique:
            grade = labels.grades.get((query_id, row_id))
            if grade is None:
                unlabeled += 1
            elif grade >= relevance_threshold:
                hits += 1
        if window:
            precision_values.append(hits / len(window))
        recall_values.append(hits / labels.relevant_by_query[query_id])
        if hits:
            answered += 1

    eligible_count = len(labels.eligible_queries)
    precision = round(sum(precision_values) / len(precision_values), 6) if precision_values else None
    recall = round(sum(recall_values) / len(recall_values), 6) if recall_values else None
    coverage = round(answered / eligible_count, 6)
    return SystemScore(
        system=run.system,
        top_k=top_k,
        precision_at_k=precision,
        recall_at_k=recall,
        coverage=coverage,
        eligible_queries=eligible_count,
        precision_scored_queries=len(precision_values),
        answered_queries=answered,
        duplicate_rows=duplicates,
        unlabeled_rows=unlabeled,
        unknown_queries=tuple(unknown_queries),
        noneligible_result_rows=noneligible,
        forbidden_results=tuple(forbidden),
        latency_ms=run.latency_ms if run.latency_ms is not None else UNKNOWN,
        tokens=run.tokens if run.tokens is not None else UNKNOWN,
    ), tuple(signature)


@dataclass(frozen=True)
class PairedUtilityReport:
    """Frozen paired comparison result; ``report()`` is the receipt-friendly view."""

    scope: str
    status: str
    verdict: str
    semantic_gain: str
    claimable: bool
    identical_lists: bool
    top_k: int
    relevance_threshold: int
    revisions: tuple
    judgment_provenance: tuple
    baseline: SystemScore
    candidate: SystemScore
    deltas: tuple
    veto: tuple
    withheld: tuple
    unknown: tuple

    def report(self):
        return {
            "scope": self.scope,
            "status": self.status,
            "verdict": self.verdict,
            "semantic_gain": self.semantic_gain,
            "claimable": self.claimable,
            "identical_lists": self.identical_lists,
            "top_k": self.top_k,
            "relevance_threshold": self.relevance_threshold,
            "revisions": dict(self.revisions),
            "judgment_provenance": dict(self.judgment_provenance),
            "systems": {"baseline": self.baseline.report(), "candidate": self.candidate.report()},
            "deltas": dict(self.deltas),
            "veto": list(self.veto) if self.veto else None,
            "withheld": list(self.withheld),
            "unknown": list(self.unknown),
        }


def _numeric_delta(base, candidate):
    if base is None or candidate is None:
        return None
    return round(candidate - base, 6)


def evaluate_paired_retrieval(labels, baseline, candidate, *, top_k=10, relevance_threshold=2):
    """Compare two already-returned ranked lists under pregraded synthetic labels.

    Returns a :class:`PairedUtilityReport`. Raises :class:`InvalidEvaluation`
    for malformed inputs or any revision/provenance mismatch, before producing
    any metric. The report never claims an actual benchmark: its scope is
    local candidate evaluation only.
    """
    if type(top_k) is not int or type(top_k) is bool or not 1 <= top_k <= _MAX_RESULTS:
        raise InvalidEvaluation("invalid:top_k")
    if (type(relevance_threshold) is not int or type(relevance_threshold) is bool
            or not 0 <= relevance_threshold <= _MAX_GRADE):
        raise InvalidEvaluation("invalid:relevance_threshold")

    parsed_labels = _parse_labels(labels, relevance_threshold)
    base_run = _parse_run(baseline, "baseline", parsed_labels.revisions)
    cand_run = _parse_run(candidate, "candidate", parsed_labels.revisions)
    if base_run.system == cand_run.system:
        raise InvalidEvaluation("conflict:system")

    base_score, base_signature = _score(base_run, parsed_labels, top_k, relevance_threshold)
    cand_score, cand_signature = _score(cand_run, parsed_labels, top_k, relevance_threshold)

    veto = None
    if base_score.forbidden_results:
        first = base_score.forbidden_results[0]
        veto = (first[0], "baseline", first[1], first[2])
    elif cand_score.forbidden_results:
        first = cand_score.forbidden_results[0]
        veto = (first[0], "candidate", first[1], first[2])

    missing_labels = base_score.unlabeled_rows + cand_score.unlabeled_rows
    identical_lists = base_signature == cand_signature

    deltas = {
        "precision_at_k": _numeric_delta(base_score.precision_at_k, cand_score.precision_at_k),
        "recall_at_k": _numeric_delta(base_score.recall_at_k, cand_score.recall_at_k),
        "coverage": _numeric_delta(base_score.coverage, cand_score.coverage),
        "latency_ms": (UNKNOWN if base_run.latency_ms is None or cand_run.latency_ms is None
                       else round(cand_run.latency_ms - base_run.latency_ms, 6)),
        "tokens": (UNKNOWN if base_run.tokens is None or cand_run.tokens is None
                   else cand_run.tokens - base_run.tokens),
    }

    unknown = []
    for name, score in (("baseline", base_score), ("candidate", cand_score)):
        if score.latency_ms == UNKNOWN:
            unknown.append(f"{name}.latency_ms:not_supplied")
        if score.tokens == UNKNOWN:
            unknown.append(f"{name}.tokens:not_supplied")
    if deltas["latency_ms"] == UNKNOWN:
        unknown.append("deltas.latency_ms:not_computable")
    if deltas["tokens"] == UNKNOWN:
        unknown.append("deltas.tokens:not_computable")

    withheld = []
    if veto is not None:
        withheld.append(f"SEMANTIC_GAIN:VETO:{veto[0]}:{veto[1]}:{veto[2]}")
    if missing_labels:
        withheld.append(f"SEMANTIC_GAIN:MISSING_LABELS:{missing_labels}")

    if veto is not None:
        status, verdict, semantic_gain, claimable = "VETO", "NOT_CLAIMABLE", "WITHHELD_VETO", False
    elif missing_labels:
        status, verdict, semantic_gain, claimable = "EVALUATED", "NOT_CLAIMABLE", "WITHHELD_MISSING_LABELS", False
    elif identical_lists:
        status, verdict, semantic_gain, claimable = "EVALUATED", "IDENTICAL", "NONE", True
    else:
        status, claimable = "EVALUATED", True
        defined = [value for value in (deltas["precision_at_k"], deltas["recall_at_k"],
                                       deltas["coverage"]) if value is not None]
        if all(value >= 0 for value in defined) and any(value > 0 for value in defined):
            verdict, semantic_gain = "CANDIDATE_IMPROVED", "ESTABLISHED"
        elif all(value <= 0 for value in defined) and any(value < 0 for value in defined):
            verdict, semantic_gain = "CANDIDATE_WORSE", "NONE"
        else:
            verdict, semantic_gain = "MIXED", "NONE"

    return PairedUtilityReport(
        scope=SCOPE,
        status=status,
        verdict=verdict,
        semantic_gain=semantic_gain,
        claimable=claimable,
        identical_lists=identical_lists,
        top_k=top_k,
        relevance_threshold=relevance_threshold,
        revisions=tuple(parsed_labels.revisions.items()),
        judgment_provenance=tuple(parsed_labels.provenance.items()),
        baseline=base_score,
        candidate=cand_score,
        deltas=tuple(deltas.items()),
        veto=veto,
        withheld=tuple(withheld),
        unknown=tuple(unknown),
    )


__all__ = [
    "SCOPE",
    "UNKNOWN",
    "SYNTHETIC_ORIGIN",
    "InvalidEvaluation",
    "SystemScore",
    "PairedUtilityReport",
    "evaluate_paired_retrieval",
]
