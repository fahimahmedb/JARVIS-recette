"""M06 qualification receipt reconciliation gate. Closed evidence check, no I/O.

The caller supplies three already-collected evidence records: a pre-registered
planned case, an actual model-run receipt and an independent oracle reference.
This module reconciles them exactly: case, attempt, provider model, terminal
condition, usage (receipt vs oracle vs planned envelope), authoritative judge
reference and scope. A fixture-marked record is never accepted as an actual
model run. Missing evidence, an unexpected model fallback, a duplicate
(case, attempt) validation and any UNKNOWN component are refused.

Boundaries (deliberate, not omissions): the module performs no provider call
and no network access, never grades a model answer (it only reconciles the
supplied judge reference), never reads or replays an M06 corpus, and grants
no authority, admission or product qualification. The controller owns
admission and budget; consumers R09/R07 own the integration verdict, which
this gate therefore always reports as UNKNOWN.
"""
from __future__ import annotations

import re

_SCHEMA = "M06-QUALIFICATION-RECEIPT-RECONCILIATION/1"

# Exact closed sets, frozen before any observation of the supplied evidence.
PLANNED_KIND = "PLANNED_CASE"
ACTUAL_RUN_KIND = "ACTUAL_MODEL_RUN"
ORACLE_KIND = "INDEPENDENT_ORACLE"
ORACLE_AUTHORITY = "AUTHORITATIVE"
TERMINAL_CONDITIONS = frozenset({
    "COMPLETED_VERIFIED", "COMPLETED_JUDGE_FAIL", "STOPPED_BY_WATCHDOG", "REFUSED_NO_ADMISSION",
})
JUDGE_VERDICTS = frozenset({"PASS", "FAIL"})
# Prohibited scopes (production, native activation, ...) are not admitted here;
# the controller may extend this set only through its own admission.
ADMITTED_SCOPES = frozenset({"DEV_CANDIDATE_ONLY"})

CONSUMERS = ("R09", "R07")

_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_FALLBACK_FIELDS = ("fallback_used", "fallback_from", "fallback_to")
_KIND_KEYS = ("kind", "evidence_kind")

MISSING = "MISSING_EVIDENCE"
UNKNOWN = "UNKNOWN_EVIDENCE"
FIXTURE = "FIXTURE_IS_NOT_ACTUAL"

_RECONCILED = "RECEIPT_RECONCILED"
_REFUSED = "RECONCILIATION_REFUSED"


def _is_identifier(value):
    return type(value) is str and _IDENTIFIER.fullmatch(value) is not None


def _is_sha256(value):
    return type(value) is str and _SHA256.fullmatch(value) is not None


def _is_non_negative_int(value):
    return type(value) is int and value >= 0


def _is_number(value):
    return type(value) in (int, float) and value >= 0


def _is_positive_int(value):
    return type(value) is int and value >= 1


def _scalar(record, path, key, predicate):
    """Return (value, refusal). An explicit 'UNKNOWN' is its own refusal class."""
    value = record.get(key)
    if value is None:
        return None, f"{MISSING}:{path}.{key}"
    if value == "UNKNOWN":
        return None, f"{UNKNOWN}:{path}.{key}"
    if predicate is not None and not predicate(value):
        return None, f"{MISSING}:{path}.{key}"
    return value, None


def _mapping(record, path, key):
    value = record.get(key)
    if value is None:
        return None, f"{MISSING}:{path}.{key}"
    if type(value) is not dict:
        return None, f"{MISSING}:{path}.{key}"
    return value, None


def _kind(record, name, expected_kind, refusal_code):
    """Every declared kind alias must match exactly; never guess a kind.

    A record that still declares a fixture label under one alias while another
    alias claims the expected kind fails closed instead of being laundered.
    """
    declared = [record[key] for key in _KIND_KEYS if record.get(key) is not None]
    if not declared:
        return None, f"{MISSING}:{name}.kind"
    for value in declared:
        if value == "UNKNOWN":
            return None, f"{UNKNOWN}:{name}.kind"
        if type(value) is not str or value != expected_kind:
            # Anything else declared instead of the exact expected kind —
            # notably a fixture, synthetic or planned label — can never stand
            # for this record.
            return None, f"{refusal_code}:{name}.kind"
    return expected_kind, None


def _terminal_condition(record, name):
    value = record.get("terminal_condition")
    if value is None:
        return None, f"{MISSING}:{name}.terminal_condition"
    if value == "UNKNOWN":
        return None, f"{UNKNOWN}:{name}.terminal_condition"
    if type(value) is not str:
        return None, f"{MISSING}:{name}.terminal_condition"
    if value not in TERMINAL_CONDITIONS:
        return None, f"NON_TERMINAL_CONDITION:{name}.terminal_condition"
    return value, None


def _parse_usage(record, path):
    usage, refusal = _mapping(record, path, "usage")
    if refusal:
        return None, [refusal]
    refusals = []
    parsed = {}
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        value, bad = _scalar(usage, f"{path}.usage", key, _is_non_negative_int)
        if bad:
            refusals.append(bad)
        else:
            parsed[key] = value
    value, bad = _scalar(usage, f"{path}.usage", "cost_usd", _is_number)
    if bad:
        refusals.append(bad)
    else:
        parsed["cost_usd"] = value
    if not refusals and parsed["total_tokens"] != parsed["prompt_tokens"] + parsed["completion_tokens"]:
        refusals.append(f"USAGE_INTERNAL_INCONSISTENT:{path}.usage.total_tokens")
    return parsed, refusals


def _parse_judge(record, path, with_verdict):
    judge, refusal = _mapping(record, path, "judge_ref")
    if refusal:
        return None, [refusal]
    refusals = []
    parsed = {}
    value, bad = _scalar(judge, f"{path}.judge_ref", "judge_id", _is_identifier)
    if bad:
        refusals.append(bad)
    else:
        parsed["judge_id"] = value
    if with_verdict:
        value, bad = _scalar(judge, f"{path}.judge_ref", "verdict_ref", _is_sha256)
        if bad:
            refusals.append(bad)
        else:
            parsed["verdict_ref"] = value
        value, bad = _scalar(judge, f"{path}.judge_ref", "verdict", None)
        if bad:
            refusals.append(bad)
        elif value not in JUDGE_VERDICTS:
            refusals.append(f"JUDGE_VERDICT_NOT_TERMINAL:{path}.judge_ref.verdict")
        else:
            parsed["verdict"] = value
    return parsed, refusals


def _parse_component(record, name, *, expected_kind, refusal_code, with_verdict,
                     with_usage, with_envelope, with_run_id):
    """Normalize one supplied component, or collect every refusal it raises."""
    if type(record) is not dict:
        return None, [f"{MISSING}:{name}"]
    refusals = []
    parsed = {}
    value, bad = _kind(record, name, expected_kind, refusal_code)
    if bad:
        refusals.append(bad)
    for key, predicate in (("case", _is_identifier), ("attempt", _is_positive_int),
                           ("provider_model", _is_identifier), ("scope", None)):
        value, bad = _scalar(record, name, key, predicate)
        if bad:
            refusals.append(bad)
        else:
            parsed[key] = value
    value, bad = _terminal_condition(record, name)
    if bad:
        refusals.append(bad)
    else:
        parsed["terminal_condition"] = value
    if with_run_id:
        value, bad = _scalar(record, name, "run_id", _is_sha256)
        if bad:
            refusals.append(bad)
        else:
            parsed["run_id"] = value
    if with_usage:
        usage, bad = _parse_usage(record, name)
        if bad:
            refusals.extend(bad)
        else:
            parsed["usage"] = usage
    if with_envelope:
        envelope, bad = _mapping(record, name, "usage_envelope")
        if bad:
            refusals.append(bad)
        else:
            for key in ("prompt_tokens_max", "completion_tokens_max", "cost_usd_max"):
                predicate = _is_number if key == "cost_usd_max" else _is_non_negative_int
                value, problem = _scalar(envelope, f"{name}.usage_envelope", key, predicate)
                if problem:
                    refusals.append(problem)
                else:
                    parsed[key] = value
    judge, bad = _parse_judge(record, name, with_verdict)
    if bad:
        refusals.extend(bad)
    else:
        parsed["judge"] = judge
    if refusals:
        return None, refusals
    return parsed, []


def _fallback_refusal(run_receipt):
    """An explicitly declared fallback is refused even if the model string matches."""
    if type(run_receipt) is not dict:
        return []
    for field in _FALLBACK_FIELDS:
        if field not in run_receipt:
            continue
        value = run_receipt[field]
        if value == "UNKNOWN":
            return [f"{UNKNOWN}:run_receipt.{field}"]
        if value is None or value is False or value == "":
            continue
        return [f"UNEXPECTED_MODEL_FALLBACK:run_receipt.{field}"]
    return []


def _cross_checks(planned, receipt, oracle):
    refusals = []
    for component in (receipt, oracle):
        if (planned["case"], planned["attempt"]) != (component["case"], component["attempt"]):
            if planned["case"] != component["case"]:
                refusals.append("CASE_MISMATCH:planned_case.case")
            if planned["attempt"] != component["attempt"]:
                refusals.append("ATTEMPT_MISMATCH:planned_case.attempt")
    if receipt["run_id"] != oracle["run_id"]:
        refusals.append("RUN_ID_MISMATCH:run_receipt.run_id")
    if planned["provider_model"] != receipt["provider_model"]:
        refusals.append("UNEXPECTED_MODEL_FALLBACK:run_receipt.provider_model")
    if planned["provider_model"] != oracle["provider_model"] or receipt["provider_model"] != oracle["provider_model"]:
        refusals.append("MODEL_OBSERVATION_MISMATCH:oracle_reference.provider_model")
    if planned["terminal_condition"] != receipt["terminal_condition"]:
        refusals.append("TERMINAL_CONDITION_MISMATCH:run_receipt.terminal_condition")
    if receipt["terminal_condition"] != oracle["terminal_condition"]:
        refusals.append("TERMINAL_CONDITION_MISMATCH:oracle_reference.terminal_condition")
    if receipt["scope"] != oracle["scope"] or planned["scope"] != receipt["scope"]:
        refusals.append("SCOPE_MISMATCH:run_receipt.scope")
    for component, scope in (("planned_case", planned["scope"]), ("run_receipt", receipt["scope"]),
                             ("oracle_reference", oracle["scope"])):
        if scope not in ADMITTED_SCOPES:
            refusals.append(f"SCOPE_NOT_ADMITTED:{component}.scope")
    if receipt["usage"] != oracle["usage"]:
        refusals.append("USAGE_NOT_RECONCILED:run_receipt.usage")
    if (receipt["usage"]["prompt_tokens"] > planned["prompt_tokens_max"]
            or receipt["usage"]["completion_tokens"] > planned["completion_tokens_max"]
            or receipt["usage"]["cost_usd"] > planned["cost_usd_max"]):
        refusals.append("USAGE_ENVELOPE_EXCEEDED:run_receipt.usage")
    if len({planned["judge"]["judge_id"], receipt["judge"]["judge_id"],
            oracle["judge"]["judge_id"]}) != 1:
        refusals.append("JUDGE_REF_MISMATCH:judge_id")
    if receipt["judge"]["verdict_ref"] != oracle["judge"]["verdict_ref"]:
        refusals.append("JUDGE_REF_MISMATCH:verdict_ref")
    if receipt["judge"]["verdict"] != oracle["judge"]["verdict"]:
        refusals.append("JUDGE_REF_MISMATCH:verdict")
    return refusals


def _verdict(refusals, reconciled, duplicate_checked):
    refusals = list(dict.fromkeys(refusals))
    blocked = bool(refusals)
    return {
        "schema": _SCHEMA,
        "status": _REFUSED if blocked else _RECONCILED,
        "reason": refusals[0] if blocked else "ALL_EXACT_REQUIREMENTS_RECONCILED",
        "refusals": refusals,
        "reconciled": None if blocked else reconciled,
        "judge_verdict": None if blocked else reconciled["judge"]["verdict"],
        "consumers": {consumer: ("BLOCKED_FOR_CONSUMER" if blocked else "READY_FOR_CONSUMER")
                      for consumer in CONSUMERS},
        "duplicate_checked": duplicate_checked,
        "fixture_is_never_actual": True,
        "provider_calls": 0,
        "actual_grading": "NOT_PERFORMED",
        "m06_corpus_replay": "NOT_PERFORMED",
        "product_qualified": False,
        "authority_granted": False,
        # The integration verdict belongs to the consumers, never to this gate.
        "integration": "UNKNOWN",
    }


def reconcile(planned_case, run_receipt, oracle_reference):
    """Reconcile the three supplied records. Stateless: duplicates are ledger scope.

    Returns a plain verdict dict, never raises on evidence content and never
    consults anything outside the supplied arguments.
    """
    parsed_planned, planned_refusals = _parse_component(
        planned_case, "planned_case", expected_kind=PLANNED_KIND, refusal_code=MISSING,
        with_verdict=False, with_usage=False, with_envelope=True, with_run_id=False)
    parsed_receipt, receipt_refusals = _parse_component(
        run_receipt, "run_receipt", expected_kind=ACTUAL_RUN_KIND, refusal_code=FIXTURE,
        with_verdict=True, with_usage=True, with_envelope=False, with_run_id=True)
    parsed_oracle, oracle_refusals = _parse_component(
        oracle_reference, "oracle_reference", expected_kind=ORACLE_KIND, refusal_code=FIXTURE,
        with_verdict=True, with_usage=True, with_envelope=False, with_run_id=True)
    refusals = planned_refusals + receipt_refusals + oracle_refusals + _fallback_refusal(run_receipt)
    if parsed_oracle is not None:
        authority = oracle_reference.get("authority")
        if authority is None:
            refusals.append(f"{MISSING}:oracle_reference.authority")
        elif authority == "UNKNOWN":
            refusals.append(f"{UNKNOWN}:oracle_reference.authority")
        elif type(authority) is not str or authority != ORACLE_AUTHORITY:
            refusals.append(f"JUDGE_REF_NOT_AUTHORITATIVE:oracle_reference.authority")
        else:
            parsed_oracle["authority"] = authority
        value, bad = _scalar(oracle_reference, "oracle_reference", "independent_of_run",
                             lambda v: type(v) is bool)
        if bad:
            refusals.append(bad)
        elif value is not True:
            refusals.append("ORACLE_NOT_INDEPENDENT:oracle_reference.independent_of_run")
        else:
            parsed_oracle["independent_of_run"] = True
    if not refusals:
        refusals.extend(_cross_checks(parsed_planned, parsed_receipt, parsed_oracle))
    if refusals:
        return _verdict(refusals, None, duplicate_checked=False)
    return _verdict([], {
        "case": parsed_planned["case"], "attempt": parsed_planned["attempt"],
        "run_id": parsed_receipt["run_id"], "provider_model": parsed_planned["provider_model"],
        "terminal_condition": parsed_planned["terminal_condition"], "scope": parsed_planned["scope"],
        "usage": parsed_receipt["usage"], "judge": parsed_oracle["judge"],
    }, duplicate_checked=False)


class QualificationReceiptLedger:
    """Duplicate-safe reconciliation surface for the consumers R09/R07.

    Records only successful reconciliations: an already validated (case,
    attempt) pair, or a run_id reused across distinct pairs, is refused as a
    duplicate so a receipt can never be integrated twice. Refused evidence is
    not recorded, so a corrected resubmission of the same pair stays admissible.
    """

    def __init__(self):
        self._attempts = {}
        self._runs = {}

    def validate(self, planned_case, run_receipt, oracle_reference):
        verdict = reconcile(planned_case, run_receipt, oracle_reference)
        if verdict["status"] != _RECONCILED:
            return verdict
        reconciled = verdict["reconciled"]
        key = (reconciled["case"], reconciled["attempt"])
        run_id = reconciled["run_id"]
        if key in self._attempts and self._attempts[key] == run_id:
            return self._duplicate(verdict, "DUPLICATE_CASE_ATTEMPT")
        if key in self._attempts:
            return self._duplicate(verdict, "CONFLICTING_REVALIDATION_SAME_CASE_ATTEMPT")
        if run_id in self._runs:
            return self._duplicate(verdict, "DUPLICATE_RUN_ID")
        self._attempts[key] = run_id
        self._runs[run_id] = key
        verdict["duplicate_checked"] = True
        return verdict

    @staticmethod
    def _duplicate(verdict, code):
        blocked = dict(verdict)
        blocked.update({
            "status": _REFUSED, "reason": code, "refusals": [code], "reconciled": None,
            "judge_verdict": None, "duplicate_checked": True,
            "consumers": {consumer: "BLOCKED_FOR_CONSUMER" for consumer in CONSUMERS},
        })
        return blocked

    def validated(self):
        """Snapshot of validated (case, attempt, run_id) triples, for receipts."""
        return tuple(sorted((*key, run_id) for key, run_id in self._attempts.items()))
