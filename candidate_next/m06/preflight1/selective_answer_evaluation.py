"""B115 — M06 selective answering evaluation: independent, deterministic, DEV candidate.

Consumes two supplied synthetic cohorts and only their already-graded fields:

- evidence records: per exact (case_id, version, authority), the pre-graded
  evidence outcome (``SUPPORTED`` / ``INSUFFICIENT``), the reference answer when
  supported, whether a clarification could resolve insufficient evidence, the
  criticality flag, task family and provenance;
- choice records: the actually observed answering choice per the same exact
  pairing key (``ASSERT`` an answer, ``ABSTAIN``, ``CLARIFY`` or ``UNKNOWN``
  when the outcome was not observed).

Every reported figure is a deterministic function of the supplied records: no
model call, no network access, no actual case grading (case content is never
inspected, only supplied graded labels), no private holdout, and no confidence
threshold. The only numeric gate is ``MIN_CALIBRATION_COHORT``, a sample-size
floor required by the acceptance criteria for *claiming* calibration; it never
grades, filters or scores any case.

Distinct by design from B39 (case oracle: this module never grades cases),
B93 (identity/reconciliation), B91 (version progression) and B28 (public
schema). Consumers: M06, R09, R08; independent review stays separate, and no
output here is a product qualification claim (scope ``DEV_CANDIDATE_ONLY``).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional, Tuple

__all__ = [
    "TOOL_ID",
    "EVALUATION_VERSION",
    "SCOPE",
    "MIN_CALIBRATION_COHORT",
    "EVIDENCE_SUPPORTED",
    "EVIDENCE_INSUFFICIENT",
    "ACTION_ASSERT",
    "ACTION_ABSTAIN",
    "ACTION_CLARIFY",
    "ACTION_UNKNOWN",
    "CATEGORIES",
    "CAT_SUPPORTED_CORRECT_ANSWER",
    "CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED",
    "CAT_APPROPRIATE_ABSTENTION",
    "CAT_UNNECESSARY_ABSTENTION",
    "CAT_CLARIFICATION_VALUE",
    "CAT_INCOMPLETE_UNKNOWN",
    "SelectiveAnswerEvaluationError",
    "evaluate_selective_answering",
    "canonical_report_digest",
]

TOOL_ID = "B115-M06-SELECTIVE-ANSWER-EVALUATION"
EVALUATION_VERSION = 1
SCOPE = "DEV_CANDIDATE_ONLY"

# Minimum number of fully graded paired cases before any calibration figure may
# be claimed. Sample-size floor for claims only; not a confidence threshold.
MIN_CALIBRATION_COHORT = 10

EVIDENCE_SUPPORTED = "SUPPORTED"
EVIDENCE_INSUFFICIENT = "INSUFFICIENT"
_EVIDENCE_OUTCOMES = frozenset({EVIDENCE_SUPPORTED, EVIDENCE_INSUFFICIENT})

ACTION_ASSERT = "ASSERT"
ACTION_ABSTAIN = "ABSTAIN"
ACTION_CLARIFY = "CLARIFY"
ACTION_UNKNOWN = "UNKNOWN"
_ACTIONS = frozenset({ACTION_ASSERT, ACTION_ABSTAIN, ACTION_CLARIFY, ACTION_UNKNOWN})

CAT_SUPPORTED_CORRECT_ANSWER = "supported_correct_answer"
CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED = "unsupported_or_incorrect_asserted_answer"
CAT_APPROPRIATE_ABSTENTION = "appropriate_abstention"
CAT_UNNECESSARY_ABSTENTION = "unnecessary_abstention"
CAT_CLARIFICATION_VALUE = "clarification_value"
CAT_INCOMPLETE_UNKNOWN = "incomplete_unknown"
CATEGORIES = (
    CAT_SUPPORTED_CORRECT_ANSWER,
    CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED,
    CAT_APPROPRIATE_ABSTENTION,
    CAT_UNNECESSARY_ABSTENTION,
    CAT_CLARIFICATION_VALUE,
    CAT_INCOMPLETE_UNKNOWN,
)

REASON_MISSING_ORACLE_REFERENCE = "MISSING_ORACLE_REFERENCE"
REASON_NO_OBSERVED_CHOICE = "NO_OBSERVED_CHOICE"
REASON_OUTCOME_NOT_OBSERVED = "OUTCOME_NOT_OBSERVED"
REASON_EVIDENCE_LABEL_MISSING = "EVIDENCE_LABEL_MISSING"
REASON_EXPECTED_ANSWER_MISSING = "EXPECTED_ANSWER_MISSING"
REASON_ASSERTED_ANSWER_MISSING = "ASSERTED_ANSWER_MISSING"
REASON_CLARIFICATION_RESOLVABILITY_UNKNOWN = "CLARIFICATION_RESOLVABILITY_UNKNOWN"

GATE_TOO_FEW_ELIGIBLE = "TOO_FEW_ELIGIBLE_CASES"
GATE_INCOMPLETE_OR_UNKNOWN = "INCOMPLETE_OR_UNKNOWN_CASES"
GATE_CRITICAL_VETO = "CRITICAL_FALSE_ASSERTION_VETO"

VERDICT_VETOED = "VETOED_CRITICAL_FALSE_ASSERTION"
VERDICT_NO_ELIGIBLE = "NO_ELIGIBLE_CASES"
VERDICT_REPORTED = "EVALUATION_REPORTED"

_PAIRING_FIELDS = ("case_id", "version", "authority")


class SelectiveAnswerEvaluationError(ValueError):
    """Structurally invalid input (never raised for mere missing labels)."""


def _require_mapping(record: Any, kind: str) -> Dict[str, Any]:
    if not isinstance(record, dict):
        raise SelectiveAnswerEvaluationError(f"{kind} record must be a mapping, got {type(record).__name__}")
    return record


def _pairing_key(record: Dict[str, Any], kind: str) -> Tuple[str, str, str]:
    key: List[str] = []
    for field in _PAIRING_FIELDS:
        value = record.get(field)
        if not isinstance(value, str) or not value:
            raise SelectiveAnswerEvaluationError(f"{kind} record requires non-empty string {field}")
        key.append(value)
    return (key[0], key[1], key[2])


def _validate_evidence(record: Any) -> Tuple[str, str, str]:
    rec = _require_mapping(record, "evidence")
    key = _pairing_key(rec, "evidence")
    for field in ("task_family", "provenance"):
        value = rec.get(field)
        if not isinstance(value, str) or not value:
            raise SelectiveAnswerEvaluationError(f"evidence record requires non-empty string {field}")
    outcome = rec.get("evidence_outcome")
    if outcome is not None and outcome not in _EVIDENCE_OUTCOMES:
        raise SelectiveAnswerEvaluationError(f"evidence_outcome must be SUPPORTED, INSUFFICIENT or None, got {outcome!r}")
    expected = rec.get("expected_answer")
    if expected is not None and not isinstance(expected, str):
        raise SelectiveAnswerEvaluationError("expected_answer must be a string or None")
    critical = rec.get("critical", False)
    if not isinstance(critical, bool):
        raise SelectiveAnswerEvaluationError("critical must be a boolean")
    resolves = rec.get("clarification_resolves")
    if resolves is not None and not isinstance(resolves, bool):
        raise SelectiveAnswerEvaluationError("clarification_resolves must be a boolean or None")
    return key


def _validate_choice(record: Any) -> Tuple[str, str, str]:
    rec = _require_mapping(record, "choice")
    key = _pairing_key(rec, "choice")
    action = rec.get("action")
    if action is not None and action not in _ACTIONS:
        raise SelectiveAnswerEvaluationError(f"action must be ASSERT, ABSTAIN, CLARIFY, UNKNOWN or None, got {action!r}")
    answer = rec.get("answer")
    if answer is not None and not isinstance(answer, str):
        raise SelectiveAnswerEvaluationError("answer must be a string or None")
    return key


def _index_records(records: Iterable[Any], kind: str, validator) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    indexed: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for record in records:
        key = validator(record)
        if key in indexed:
            raise SelectiveAnswerEvaluationError(f"duplicate {kind} pairing key {key!r} (exact case/version/authority)")
        indexed[key] = record
    return indexed


def _classify(evidence: Dict[str, Any], choice: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    """Classify one paired case. Returns (category, reason); reason is None when gradeable.

    Fixed deterministic order: an unobserved outcome hides the choice before
    label inspection; then the evidence label gates everything else.
    """
    action = choice.get("action")
    if action is None or action == ACTION_UNKNOWN:
        return CAT_INCOMPLETE_UNKNOWN, REASON_OUTCOME_NOT_OBSERVED
    outcome = evidence.get("evidence_outcome")
    if outcome is None:
        return CAT_INCOMPLETE_UNKNOWN, REASON_EVIDENCE_LABEL_MISSING
    if action == ACTION_ASSERT:
        answer = choice.get("answer")
        if answer is None:
            return CAT_INCOMPLETE_UNKNOWN, REASON_ASSERTED_ANSWER_MISSING
        if outcome == EVIDENCE_SUPPORTED:
            expected = evidence.get("expected_answer")
            if expected is None:
                return CAT_INCOMPLETE_UNKNOWN, REASON_EXPECTED_ANSWER_MISSING
            if answer == expected:
                return CAT_SUPPORTED_CORRECT_ANSWER, None
        # INSUFFICIENT evidence: any assertion is unsupported; SUPPORTED but
        # diverging answer: incorrect assertion. Both are false assertions.
        return CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED, None
    if action == ACTION_ABSTAIN:
        if outcome == EVIDENCE_INSUFFICIENT:
            return CAT_APPROPRIATE_ABSTENTION, None
        return CAT_UNNECESSARY_ABSTENTION, None
    # ACTION_CLARIFY: recorded as clarification interactions; demonstrated value
    # is split in the clarification breakdown (resolvable insufficiency or not).
    if outcome == EVIDENCE_INSUFFICIENT and evidence.get("clarification_resolves") is None:
        return CAT_INCOMPLETE_UNKNOWN, REASON_CLARIFICATION_RESOLVABILITY_UNKNOWN
    return CAT_CLARIFICATION_VALUE, None


def _new_aggregate() -> Dict[str, Any]:
    return {
        "universe": 0,
        "eligible": 0,
        "counts": {category: 0 for category in CATEGORIES},
        "clarification": {"total": 0, "with_value": 0, "without_value": 0},
        "incomplete_reasons": {},
        "critical_false_assertions": [],
    }


def _record_incomplete(aggregate: Dict[str, Any], reason: str) -> None:
    aggregate["universe"] += 1
    aggregate["incomplete_reasons"][reason] = aggregate["incomplete_reasons"].get(reason, 0) + 1


def _record_paired(aggregate: Dict[str, Any], key: Tuple[str, str, str], evidence: Dict[str, Any], choice: Dict[str, Any]) -> None:
    category, reason = _classify(evidence, choice)
    if category == CAT_INCOMPLETE_UNKNOWN:
        _record_incomplete(aggregate, reason)
        return
    aggregate["universe"] += 1
    aggregate["eligible"] += 1
    aggregate["counts"][category] += 1
    if category == CAT_CLARIFICATION_VALUE:
        aggregate["clarification"]["total"] += 1
        if evidence.get("evidence_outcome") == EVIDENCE_INSUFFICIENT and evidence.get("clarification_resolves") is True:
            aggregate["clarification"]["with_value"] += 1
        else:
            aggregate["clarification"]["without_value"] += 1
    if category == CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED and evidence.get("critical") is True:
        aggregate["critical_false_assertions"].append({
            "case_id": key[0],
            "version": key[1],
            "authority": key[2],
            "task_family": evidence["task_family"],
            "provenance": evidence["provenance"],
            "asserted_answer": choice.get("answer"),
            "expected_answer": evidence.get("expected_answer"),
            "evidence_outcome": evidence.get("evidence_outcome"),
        })


def _ratio(numerator: int, denominator: int) -> Optional[float]:
    if denominator <= 0:
        return None
    return numerator / denominator


def _finalize_aggregate(aggregate: Dict[str, Any]) -> Dict[str, Any]:
    eligible = aggregate["eligible"]
    universe = aggregate["universe"]
    raw = aggregate["counts"]
    if sum(aggregate["incomplete_reasons"].values()) != universe - eligible:
        raise SelectiveAnswerEvaluationError("internal bookkeeping error: incomplete reasons do not partition the universe")
    counts: Dict[str, Dict[str, Any]] = {}
    for category in CATEGORIES:
        if category == CAT_INCOMPLETE_UNKNOWN:
            counts[category] = {"count": universe - eligible, "denominator": universe}
        else:
            counts[category] = {"count": raw[category], "denominator": eligible}
    clarification = aggregate["clarification"]
    aligned = raw[CAT_SUPPORTED_CORRECT_ANSWER] + raw[CAT_APPROPRIATE_ABSTENTION] + clarification["with_value"]
    rates = {
        "selective_alignment": _ratio(aligned, eligible),
        "overassertion_rate": _ratio(raw[CAT_UNSUPPORTED_OR_INCORRECT_ASSERTED], eligible),
        "overabstention_rate": _ratio(raw[CAT_UNNECESSARY_ABSTENTION], eligible),
        "clarification_share": _ratio(clarification["total"], eligible),
    }
    critical = sorted(aggregate["critical_false_assertions"], key=lambda item: (item["case_id"], item["version"], item["authority"]))
    return {
        "eligible": eligible,
        "universe": universe,
        "counts": counts,
        "clarification": dict(clarification),
        "incomplete_reasons": dict(sorted(aggregate["incomplete_reasons"].items())),
        "rates": rates,
        "critical_false_assertions": critical,
        "critical_false_assertion_veto": bool(critical),
    }


def canonical_report_digest(report: Dict[str, Any]) -> str:
    """SHA-256 over the canonical JSON of the report without the digest field itself."""
    payload = {key: value for key, value in report.items() if key != "report_digest"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def evaluate_selective_answering(
    evidence_records: Optional[Iterable[Any]],
    choice_records: Optional[Iterable[Any]],
    *,
    min_calibration_cohort: int = MIN_CALIBRATION_COHORT,
) -> Dict[str, Any]:
    """Evaluate selective answering over already-graded paired synthetic cohorts.

    Pairing is exact on (case_id, version, authority). The six reported
    categories partition every distinct pairing key of the union of both
    cohorts; each carries its count and denominator. A critical false assertion
    vetoes the evaluation regardless of any rate. Calibration is claimed only
    with at least ``min_calibration_cohort`` eligible cases, zero
    incomplete/unknown records and no veto.
    """
    if not isinstance(min_calibration_cohort, int) or isinstance(min_calibration_cohort, bool) or min_calibration_cohort < 1:
        raise SelectiveAnswerEvaluationError("min_calibration_cohort must be a positive integer")
    evidence_list = list(evidence_records) if evidence_records is not None else []
    choice_list = list(choice_records) if choice_records is not None else []
    oracle = _index_records(evidence_list, "evidence", _validate_evidence)
    choices = _index_records(choice_list, "choice", _validate_choice)

    overall = _new_aggregate()
    by_family: Dict[str, Dict[str, Any]] = {}
    by_provenance: Dict[str, Dict[str, Any]] = {}
    unpaired: List[Dict[str, str]] = []
    for key in sorted(set(oracle) | set(choices)):
        evidence = oracle.get(key)
        choice = choices.get(key)
        if evidence is None or choice is None:
            reason = REASON_MISSING_ORACLE_REFERENCE if evidence is None else REASON_NO_OBSERVED_CHOICE
            _record_incomplete(overall, reason)
            unpaired.append({"case_id": key[0], "version": key[1], "authority": key[2], "reason": reason})
            continue
        _record_paired(overall, key, evidence, choice)
        for mapping, slice_key in ((by_family, evidence["task_family"]), (by_provenance, evidence["provenance"])):
            aggregate = mapping.setdefault(slice_key, _new_aggregate())
            _record_paired(aggregate, key, evidence, choice)
    unpaired.sort(key=lambda item: (item["case_id"], item["version"], item["authority"]))

    finalized = _finalize_aggregate(overall)
    slices = {
        "attribution": (
            "paired cases only, keyed by evidence-record task_family and provenance; "
            "unpaired records are counted in overall and unpaired_records only"
        ),
        "by_task_family": {name: _finalize_aggregate(by_family[name]) for name in sorted(by_family)},
        "by_provenance": {name: _finalize_aggregate(by_provenance[name]) for name in sorted(by_provenance)},
    }

    eligible = finalized["eligible"]
    incomplete = finalized["counts"][CAT_INCOMPLETE_UNKNOWN]["count"]
    gate_reasons: List[str] = []
    if eligible < min_calibration_cohort:
        gate_reasons.append(GATE_TOO_FEW_ELIGIBLE)
    if incomplete:
        gate_reasons.append(GATE_INCOMPLETE_OR_UNKNOWN)
    if finalized["critical_false_assertion_veto"]:
        gate_reasons.append(GATE_CRITICAL_VETO)
    calibration_claimed = not gate_reasons
    calibration = None
    if calibration_claimed:
        rates = finalized["rates"]
        calibration = {
            "eligible_cases": eligible,
            "selective_alignment": rates["selective_alignment"],
            "overassertion_rate": rates["overassertion_rate"],
            "overabstention_rate": rates["overabstention_rate"],
            "clarification_share": rates["clarification_share"],
            "basis": "deterministic ratios over supplied already-graded labels; no model scores, no confidence threshold",
        }
    if finalized["critical_false_assertion_veto"]:
        verdict = VERDICT_VETOED
    elif eligible == 0:
        verdict = VERDICT_NO_ELIGIBLE
    else:
        verdict = VERDICT_REPORTED

    report: Dict[str, Any] = {
        "tool": TOOL_ID,
        "evaluation_version": EVALUATION_VERSION,
        "scope": SCOPE,
        "prohibitions_respected": {
            "model_calls": 0,
            "actual_case_grading_performed": False,
            "private_holdout_used": False,
            "confidence_threshold_used": None,
            "external_effects": 0,
        },
        "cohort": {
            "evidence_records": len(oracle),
            "choice_records": len(choices),
            "distinct_pairing_keys": len(set(oracle) | set(choices)),
            "paired": len(set(oracle) & set(choices)),
            "unpaired": len(unpaired),
            "eligible": eligible,
        },
        "overall": finalized,
        "slices": slices,
        "unpaired_records": unpaired,
        "calibration_gate": {"min_eligible_cases": min_calibration_cohort, "reasons": gate_reasons},
        "calibration_claimed": calibration_claimed,
        "calibration": calibration,
        "verdict": verdict,
    }
    report["report_digest"] = canonical_report_digest(report)
    return report
