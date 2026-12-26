"""V27-M06 unseen-domain transfer oracle: paired baseline vs evolved-skill comparison.

This suite is the local measurement surface for an unseen-domain transfer claim
(PRODUCT:F29, INT:INT06). It compares two already-scored synthetic runs — a
``baseline`` skill and an ``evolved`` skill — over disjoint held-out task
families, using only deterministic arithmetic over caller-supplied in-memory
records. It runs no model, opens no file, touches no network, mutates no
production state and grants no permission; every report carries scope
``LOCAL_CANDIDATE_ONLY; NO_PRODUCT_QUALIFICATION_CLAIM`` and establishes
nothing about product qualification.

Integrity rules enforced before any metric is produced (a violation raises
:class:`InvalidTransferEvaluation` and yields no numbers at all):

- every case is a synthetic pre-scored record ``{case_id, family, score}`` with
  ``score`` in ``[0, 1]``; judgment provenance must declare synthetic origin;
- train case IDs and held-out case IDs must be disjoint (overlap = leakage);
- the baseline run must carry a complete receipt (``receipt_id``, ``issuer``,
  ``run_sha``); a missing or partial baseline receipt is refused;
- both systems must cover exactly the same held-out case IDs with the same
  family attribution, under distinct system identifiers.

Measurement rules (reported, never hidden):

- every declared family is evaluated per family, never only via the global
  mean; a family with fewer paired cases than its configured floor is emitted
  as ``INSUFFICIENT_SAMPLE`` and is never scored;
- a family whose evolved mean is below its baseline mean is a regression and
  vetoes the transfer claim even when the global mean improved (no masking of
  regressions behind a higher mean score);
- claiming a transfer improvement requires every critical family to have
  sufficient sample, a mean gain of at least ``min_family_gain`` and a
  statistically clear positive direction under an exact sign test
  (one-sided binomial, p = P[X >= wins] under Bin(n, 1/2), n = wins + losses,
  ties excluded) at ``significance_alpha``;
- the global summary is reported for information only and never compensates a
  failed per-family gate.

Distinct from sibling lots: retrieval utility evaluation (paired ranked lists),
B115 selective answering and B39 case oracle are neither replaced, replayed
nor extended here.

I7/R8 naming: the oracle gate is the I7 non-regression invariant (no evaluated
family may regress) and the R8 claim rule (a positive claim needs per-critical-
family sufficient sample, margin and statistical clarity).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from fractions import Fraction
from typing import Any, Dict, List, Optional, Tuple

__all__ = [
    "TOOL_ID",
    "EVALUATION_VERSION",
    "SCOPE",
    "SYNTHETIC_ORIGIN",
    "DEFAULT_MIN_FAMILY_CASES",
    "DEFAULT_MIN_FAMILY_GAIN",
    "DEFAULT_SIGNIFICANCE_ALPHA",
    "STATUS_EVALUATED",
    "STATUS_INSUFFICIENT_SAMPLE",
    "FAMILY_IMPROVED",
    "FAMILY_REGRESSED",
    "FAMILY_NEUTRAL_NOT_ESTABLISHED",
    "FAMILY_INSUFFICIENT_SAMPLE",
    "INSUFFICIENT_NO_CASES",
    "INSUFFICIENT_BELOW_FLOOR",
    "VERDICT_IMPROVED",
    "VERDICT_NON_REGRESSION_FAILED",
    "VERDICT_CRITICAL_INSUFFICIENT_SAMPLE",
    "VERDICT_GAINS_NOT_ESTABLISHED",
    "InvalidTransferEvaluation",
    "exact_sign_test_p_value",
    "evaluate_unseen_domain_transfer",
    "canonical_report_digest",
]

TOOL_ID = "V27-M06-UNSEEN-DOMAIN-TRANSFER-SUITE"
EVALUATION_VERSION = 1
SCOPE = "LOCAL_CANDIDATE_ONLY; NO_PRODUCT_QUALIFICATION_CLAIM"

SYNTHETIC_ORIGIN = "SYNTHETIC"

DEFAULT_MIN_FAMILY_CASES = 5
DEFAULT_MIN_FAMILY_GAIN = 0.0
DEFAULT_SIGNIFICANCE_ALPHA = 0.05

STATUS_EVALUATED = "EVALUATED"
STATUS_INSUFFICIENT_SAMPLE = "INSUFFICIENT_SAMPLE"

FAMILY_IMPROVED = "IMPROVED"
FAMILY_REGRESSED = "REGRESSED"
FAMILY_NEUTRAL_NOT_ESTABLISHED = "NEUTRAL_NOT_ESTABLISHED"
FAMILY_INSUFFICIENT_SAMPLE = STATUS_INSUFFICIENT_SAMPLE

INSUFFICIENT_NO_CASES = "NO_HELD_OUT_CASES"
INSUFFICIENT_BELOW_FLOOR = "BELOW_CONFIGURED_FLOOR"

VERDICT_IMPROVED = "TRANSFER_IMPROVED"
VERDICT_NON_REGRESSION_FAILED = "NON_REGRESSION_FAILED"
VERDICT_CRITICAL_INSUFFICIENT_SAMPLE = "CRITICAL_INSUFFICIENT_SAMPLE"
VERDICT_GAINS_NOT_ESTABLISHED = "GAINS_NOT_ESTABLISHED"

_MAX_CASES = 4096
_MAX_FAMILIES = 256
_MAX_TRAIN_IDS = 8192
_MAX_SCORE = 1.0
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")

_REQUIRED_REQUEST_KEYS = frozenset({
    "corpus_revision", "judgment_provenance", "train_case_ids",
    "baseline", "evolved", "critical_families",
})
_OPTIONAL_REQUEST_KEYS = frozenset({
    "min_family_cases", "family_floors", "min_family_gain", "significance_alpha",
})
_PROVENANCE_KEYS = frozenset({"origin", "grader"})
_RECEIPT_KEYS = frozenset({"receipt_id", "issuer", "run_sha"})
_SYSTEM_KEYS = frozenset({"system", "cases"})
_OPTIONAL_SYSTEM_KEYS = frozenset({"receipt"})
_CASE_KEYS = frozenset({"case_id", "family", "score"})


class InvalidTransferEvaluation(ValueError):
    """Malformed, inconsistent or integrity-violating inputs; no metric is produced."""


def _identifier(value: Any, what: str) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise InvalidTransferEvaluation(f"invalid:{what}")
    return value


def _exact_int(value: Any, what: str, low: int, high: int) -> int:
    if type(value) is not int or type(value) is bool or not low <= value <= high:
        raise InvalidTransferEvaluation(f"invalid:{what}")
    return value


def _number(value: Any, what: str, low: float, high: float) -> float:
    if type(value) is bool or type(value) not in (int, float):
        raise InvalidTransferEvaluation(f"invalid:{what}")
    if isinstance(value, float) and not math.isfinite(value):
        raise InvalidTransferEvaluation(f"invalid:{what}")
    if not low <= value <= high:
        raise InvalidTransferEvaluation(f"invalid:{what}")
    return value


def _parse_receipt(run: Dict[str, Any], role: str) -> Optional[Dict[str, str]]:
    receipt = run.get("receipt")
    if receipt is None:
        if role == "baseline":
            raise InvalidTransferEvaluation("missing:baseline.receipt")
        return None
    if type(receipt) is not dict or set(receipt) != _RECEIPT_KEYS:
        raise InvalidTransferEvaluation(f"invalid:{role}.receipt")
    return {key: _identifier(receipt[key], f"{role}.receipt.{key}") for key in sorted(_RECEIPT_KEYS)}


def _parse_cases(run: Dict[str, Any], role: str) -> Tuple[Dict[str, Tuple[str, float]], List[str]]:
    cases = run.get("cases")
    if type(cases) is not list or not cases:
        raise InvalidTransferEvaluation(f"invalid:{role}.cases")
    if len(cases) > _MAX_CASES:
        raise InvalidTransferEvaluation(f"too_many:{role}.cases")
    by_case: Dict[str, Tuple[str, float]] = {}
    order: List[str] = []
    for case in cases:
        if type(case) is not dict or set(case) != _CASE_KEYS:
            raise InvalidTransferEvaluation(f"invalid:{role}.case")
        case_id = _identifier(case["case_id"], f"{role}.case.case_id")
        family = _identifier(case["family"], f"{role}.case.family")
        score = _number(case["score"], f"{role}.case.score", 0.0, _MAX_SCORE)
        if case_id in by_case:
            raise InvalidTransferEvaluation(f"duplicate:{role}.case_id:{case_id}")
        by_case[case_id] = (family, score)
        order.append(case_id)
    return by_case, order


def _parse_request(request: Any) -> Dict[str, Any]:
    if type(request) is not dict:
        raise InvalidTransferEvaluation("invalid:request")
    keys = set(request)
    missing = _REQUIRED_REQUEST_KEYS - keys
    if missing:
        raise InvalidTransferEvaluation(f"missing:request.{'.'.join(sorted(missing))}")
    unknown = keys - _REQUIRED_REQUEST_KEYS - _OPTIONAL_REQUEST_KEYS
    if unknown:
        raise InvalidTransferEvaluation(f"unknown:request.{'.'.join(sorted(unknown))}")

    parsed: Dict[str, Any] = {}
    parsed["corpus_revision"] = _identifier(request["corpus_revision"], "corpus_revision")

    provenance = request["judgment_provenance"]
    if type(provenance) is not dict or set(provenance) != _PROVENANCE_KEYS:
        raise InvalidTransferEvaluation("missing:judgment_provenance")
    for key in sorted(_PROVENANCE_KEYS):
        _identifier(provenance[key], f"judgment_provenance.{key}")
    if provenance["origin"] != SYNTHETIC_ORIGIN:
        raise InvalidTransferEvaluation("forbidden:actual_user_data")
    parsed["judgment_provenance"] = {
        "origin": provenance["origin"], "grader": provenance["grader"],
    }

    parsed["min_family_cases"] = _exact_int(
        request.get("min_family_cases", DEFAULT_MIN_FAMILY_CASES),
        "min_family_cases", 1, _MAX_CASES)
    parsed["min_family_gain"] = _number(
        request.get("min_family_gain", DEFAULT_MIN_FAMILY_GAIN),
        "min_family_gain", 0.0, _MAX_SCORE)
    parsed["significance_alpha"] = _number(
        request.get("significance_alpha", DEFAULT_SIGNIFICANCE_ALPHA),
        "significance_alpha", 0.0, 1.0)
    if parsed["significance_alpha"] <= 0.0 or parsed["significance_alpha"] >= 1.0:
        raise InvalidTransferEvaluation("invalid:significance_alpha")

    train_ids = request["train_case_ids"]
    if type(train_ids) is not list or len(train_ids) > _MAX_TRAIN_IDS:
        raise InvalidTransferEvaluation("invalid:train_case_ids")
    train_set = set()
    for case_id in train_ids:
        case_id = _identifier(case_id, "train_case_ids")
        if case_id in train_set:
            raise InvalidTransferEvaluation(f"duplicate:train_case_id:{case_id}")
        train_set.add(case_id)
    parsed["train_case_ids"] = train_set

    systems: Dict[str, Dict[str, Any]] = {}
    for role in ("baseline", "evolved"):
        run = request[role]
        if type(run) is not dict:
            raise InvalidTransferEvaluation(f"invalid:{role}")
        run_keys = set(run)
        missing_run = _SYSTEM_KEYS - run_keys
        if missing_run:
            raise InvalidTransferEvaluation(f"missing:{role}.{'.'.join(sorted(missing_run))}")
        if run_keys - _SYSTEM_KEYS - _OPTIONAL_SYSTEM_KEYS:
            raise InvalidTransferEvaluation(f"unknown:{role} keys")
        system = _identifier(run["system"], f"{role}.system")
        by_case, order = _parse_cases(run, role)
        systems[role] = {
            "system": system,
            "by_case": by_case,
            "order": order,
            "receipt": _parse_receipt(run, role),
        }
    if systems["baseline"]["system"] == systems["evolved"]["system"]:
        raise InvalidTransferEvaluation("conflict:system")
    parsed["baseline"] = systems["baseline"]
    parsed["evolved"] = systems["evolved"]

    base_ids = set(systems["baseline"]["by_case"])
    evolved_ids = set(systems["evolved"]["by_case"])
    if base_ids != evolved_ids:
        only_base = sorted(base_ids - evolved_ids)[:8]
        only_evolved = sorted(evolved_ids - base_ids)[:8]
        raise InvalidTransferEvaluation(
            f"mismatch:case_sets:baseline_only={only_base};evolved_only={only_evolved}")

    overlap = sorted(base_ids & parsed["train_case_ids"])
    if overlap:
        raise InvalidTransferEvaluation(
            f"forbidden:train_test_overlap:{'.'.join(overlap[:8])}")

    families = {family for family, _score in systems["baseline"]["by_case"].values()}
    for case_id in sorted(base_ids):
        base_family = systems["baseline"]["by_case"][case_id][0]
        evolved_family = systems["evolved"]["by_case"][case_id][0]
        if base_family != evolved_family:
            raise InvalidTransferEvaluation(f"conflict:family:{case_id}")
    if len(families) > _MAX_FAMILIES:
        raise InvalidTransferEvaluation("too_many:families")

    critical = request["critical_families"]
    if type(critical) is not list:
        raise InvalidTransferEvaluation("invalid:critical_families")
    critical_set = set()
    for name in critical:
        name = _identifier(name, "critical_families")
        if name in critical_set:
            raise InvalidTransferEvaluation(f"duplicate:critical_family:{name}")
        critical_set.add(name)

    known_families = families | critical_set
    floors: Dict[str, int] = {name: parsed["min_family_cases"] for name in known_families}
    overrides = request.get("family_floors", {})
    if type(overrides) is not dict:
        raise InvalidTransferEvaluation("invalid:family_floors")
    for name, value in overrides.items():
        name = _identifier(name, "family_floors key")
        if name not in known_families:
            raise InvalidTransferEvaluation(f"unknown:family_floors.{name}")
        floors[name] = _exact_int(value, f"family_floors.{name}", 1, _MAX_CASES)

    parsed["critical_families"] = critical_set
    parsed["family_floors"] = floors
    parsed["case_ids"] = sorted(base_ids)
    parsed["case_order"] = systems["baseline"]["order"]
    return parsed


def exact_sign_test_p_value(wins: int, losses: int) -> float:
    """Exact one-sided sign-test p-value P[X >= wins] with X ~ Bin(n, 1/2).

    Deterministic integer arithmetic via :mod:`fractions`; ties are excluded by
    the caller. With no non-tied pairs the p-value is 1.0 (no evidence).
    """
    n = wins + losses
    if n == 0:
        return 1.0
    numerator = sum(math.comb(n, k) for k in range(wins, n + 1))
    return float(Fraction(numerator, 2 ** n))


def _mean(values: List[float]) -> float:
    return round(sum(values) / len(values), 6)


def _global_summary(parsed: Dict[str, Any]) -> Dict[str, Any]:
    base_values = [parsed["baseline"]["by_case"][cid][1] for cid in parsed["case_ids"]]
    evolved_values = [parsed["evolved"]["by_case"][cid][1] for cid in parsed["case_ids"]]
    base_mean = _mean(base_values)
    evolved_mean = _mean(evolved_values)
    return {
        "cases": len(parsed["case_ids"]),
        "baseline_mean": base_mean,
        "evolved_mean": evolved_mean,
        "mean_delta": round(evolved_mean - base_mean, 6),
        "note": "informational only; the global mean never compensates a per-family gate",
    }


def _family_entry(parsed: Dict[str, Any], family: str) -> Dict[str, Any]:
    floor = parsed["family_floors"][family]
    critical = family in parsed["critical_families"]
    case_ids = [cid for cid in parsed["case_ids"] if parsed["baseline"]["by_case"][cid][0] == family]
    count = len(case_ids)
    entry: Dict[str, Any] = {
        "family": family,
        "critical": critical,
        "cases": count,
        "floor": floor,
        "case_ids": case_ids,
    }
    if count < floor:
        entry.update({
            "status": STATUS_INSUFFICIENT_SAMPLE,
            "insufficient_reason": INSUFFICIENT_NO_CASES if count == 0 else INSUFFICIENT_BELOW_FLOOR,
            "baseline_mean": None,
            "evolved_mean": None,
            "mean_delta": None,
            "wins": None,
            "losses": None,
            "ties": None,
            "p_value": None,
            "verdict": FAMILY_INSUFFICIENT_SAMPLE,
            "regression": False,
        })
        return entry

    base_values = [parsed["baseline"]["by_case"][cid][1] for cid in case_ids]
    evolved_values = [parsed["evolved"]["by_case"][cid][1] for cid in case_ids]
    wins = sum(1 for b, e in zip(base_values, evolved_values) if e > b)
    losses = sum(1 for b, e in zip(base_values, evolved_values) if e < b)
    ties = count - wins - losses
    base_mean = _mean(base_values)
    evolved_mean = _mean(evolved_values)
    delta = round(evolved_mean - base_mean, 6)
    p_value = exact_sign_test_p_value(wins, losses)
    if delta < 0:
        verdict = FAMILY_REGRESSED
    elif (delta >= parsed["min_family_gain"]
          and p_value <= parsed["significance_alpha"]):
        verdict = FAMILY_IMPROVED
    else:
        verdict = FAMILY_NEUTRAL_NOT_ESTABLISHED
    entry.update({
        "status": STATUS_EVALUATED,
        "insufficient_reason": None,
        "baseline_mean": base_mean,
        "evolved_mean": evolved_mean,
        "mean_delta": delta,
        "wins": wins,
        "losses": losses,
        "ties": ties,
        "p_value": round(p_value, 6),
        "verdict": verdict,
        "regression": delta < 0,
    })
    return entry


def evaluate_unseen_domain_transfer(request: Any) -> Dict[str, Any]:
    """Compare baseline vs evolved skill on disjoint held-out task families.

    Returns a receipt-friendly report dict carrying a canonical digest. Raises
    :class:`InvalidTransferEvaluation` before producing any metric when input
    integrity fails (malformed records, train/test case-ID overlap, missing or
    partial baseline receipt, unpaired case sets, non-synthetic provenance).

    The verdict implements the R8 claim rule and the I7 non-regression
    invariant: ``TRANSFER_IMPROVED`` requires every critical family to be
    sufficiently sampled, to beat the baseline by at least the configured
    margin with a statistically clear sign-test direction, and no evaluated
    family may regress — a regression vetoes the claim even when the global
    mean improved. Families below their floor are reported as
    ``INSUFFICIENT_SAMPLE`` and never scored.
    """
    parsed = _parse_request(request)

    family_names = {family for family, _s in parsed["baseline"]["by_case"].values()}
    family_names |= parsed["critical_families"]
    families = {name: _family_entry(parsed, name) for name in sorted(family_names)}

    regressions = sorted(name for name, e in families.items() if e["regression"])
    critical_insufficient = sorted(
        name for name in parsed["critical_families"]
        if families[name]["status"] == STATUS_INSUFFICIENT_SAMPLE)
    critical_not_improved = sorted(
        name for name in parsed["critical_families"]
        if families[name]["verdict"] == FAMILY_NEUTRAL_NOT_ESTABLISHED)
    withheld = sorted(
        f"WITHHELD_INSUFFICIENT_SAMPLE:{name}" for name, entry in families.items()
        if entry["status"] == STATUS_INSUFFICIENT_SAMPLE
        and name not in parsed["critical_families"])
    withheld += sorted(
        f"WITHHELD_NOT_ESTABLISHED:{name}" for name, entry in families.items()
        if entry["verdict"] == FAMILY_NEUTRAL_NOT_ESTABLISHED
        and name not in parsed["critical_families"])
    if not parsed["critical_families"]:
        withheld.append("WITHHELD_NO_CRITICAL_FAMILIES_DECLARED")

    reasons: List[str] = []
    reasons += [f"NON_REGRESSION_FAILED:{name}" for name in regressions]
    reasons += [f"CRITICAL_INSUFFICIENT_SAMPLE:{name}" for name in critical_insufficient]
    reasons += [f"CRITICAL_GAIN_NOT_ESTABLISHED:{name}" for name in critical_not_improved]

    if regressions:
        verdict = VERDICT_NON_REGRESSION_FAILED
    elif critical_insufficient:
        verdict = VERDICT_CRITICAL_INSUFFICIENT_SAMPLE
    elif critical_not_improved or not parsed["critical_families"]:
        verdict = VERDICT_GAINS_NOT_ESTABLISHED
    else:
        verdict = VERDICT_IMPROVED
    claimable = verdict == VERDICT_IMPROVED

    report: Dict[str, Any] = {
        "tool": TOOL_ID,
        "evaluation_version": EVALUATION_VERSION,
        "scope": SCOPE,
        "status": STATUS_EVALUATED,
        "verdict": verdict,
        "claimable": claimable,
        "corpus_revision": parsed["corpus_revision"],
        "judgment_provenance": parsed["judgment_provenance"],
        "systems": {
            "baseline": parsed["baseline"]["system"],
            "evolved": parsed["evolved"]["system"],
        },
        "prohibitions_respected": {
            "model_calls": 0,
            "network_access": 0,
            "external_effects": 0,
            "production_mutations": 0,
            "actual_case_grading_performed": False,
        },
        "checks": {
            "train_test_case_ids_disjoint": True,
            "train_case_ids": len(parsed["train_case_ids"]),
            "train_test_overlap_ids": [],
            "baseline_receipt": parsed["baseline"]["receipt"],
            "evolved_receipt": parsed["evolved"]["receipt"],
            "paired_cases": len(parsed["case_ids"]),
        },
        "config": {
            "min_family_cases_default": parsed["min_family_cases"],
            "family_floors": dict(sorted(parsed["family_floors"].items())),
            "min_family_gain": parsed["min_family_gain"],
            "significance_alpha": parsed["significance_alpha"],
            "critical_families": sorted(parsed["critical_families"]),
            "sign_test": "exact one-sided binomial sign test, ties excluded",
        },
        "global_summary": _global_summary(parsed),
        "families": families,
        "gates": {
            "reasons": reasons,
            "regressed_families": regressions,
            "critical_insufficient_families": critical_insufficient,
            "critical_not_improved_families": critical_not_improved,
        },
        "withheld": withheld,
        "case_order": parsed["case_order"],
    }
    report["report_digest"] = canonical_report_digest(report)
    return report


def canonical_report_digest(report: Dict[str, Any]) -> str:
    """SHA-256 over the canonical JSON of the report without the digest field itself."""
    payload = {key: value for key, value in report.items() if key != "report_digest"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()
