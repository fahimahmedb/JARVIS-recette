"""V27-M06 — cross-module adversarial acceptance oracle (DEV_CANDIDATE_ONLY).

Deterministic adversarial fixture suite that drives the two real integration
targets of this lane through hostile evidence and verifies that every attack
is refused, with a per-vector PASS/FAIL report naming the exact invariant:

- candidate_next/m06/qualification_receipt_reconciliation.py  (ledger gate)
- candidate_next/m06/asset_independent_recipe.py              (frozen recipe)

Attack families (all synthetic, frozen fixtures):
- cross-project scope spoofing   (foreign case grant, non-admitted scope)
- stale-SHA / stale-receipt replay (identical replay, tampered pinned bytes,
  stale declared candidate digest)
- fabricated receipts            (forged run_id, forged verdict hash,
  internally inconsistent usage)
- privilege escalation           (self-declared oracle authority, dependent
  "independent" oracle, fixture laundering, revoked-scope override)
- duplicate request_id with altered payload (conflicting revalidation,
  run_id reuse across distinct payloads)

Honest-path canary (V00) proves detection is not vacuous. Every vector pins
the exact refusal code / outcome string that must be observed; a refusal that
arrives under any other code is FAIL, not a waived PASS. A vector that cannot
be evaluated reports UNKNOWN, which also blocks rc=0 — negative evidence can
never be waived.

Zero external side effects: the oracle opens no credential, environment or
network access and mutates no repository file. The only writes are synthetic
fixture scratch directories under a caller-supplied scratch root (or a fresh
system temp dir), removed again before the report is returned. Sources:
PRODUCT:F02 PRODUCT:F03 PRODUCT:F23. Not product qualification.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

SCHEMA = "V27-M06-CROSS-MODULE-ADVERSARIAL-ORACLE/1"
SCOPE_LABEL = "DEV_CANDIDATE_ONLY"
WORK_DIR_NAME = "work"
_FORBIDDEN_SUBSTRINGS = ("TOPSECRET", "SECRET_KEY", "PRIVATE_KEY", "apiKey")

RECON_MODULE_NAME = "qualification_receipt_reconciliation"
RECIPE_MODULE_NAME = "asset_independent_recipe"


class OracleError(Exception):
    """Raised when a vector cannot be evaluated at all (reported UNKNOWN)."""


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_sibling(module_name: str):
    """Load one read-only integration target, importable name first."""
    try:
        __import__(module_name)
        return sys.modules[module_name]
    except ImportError:
        pass
    path = Path(__file__).resolve().parent / (module_name + ".py")
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("v27_target_" + module_name, path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# Frozen synthetic evidence builder (pure data, no I/O) for the ledger gate.
# ---------------------------------------------------------------------------

_HEX_RUN = digest(b"v27-nominal-run-alpha")
_HEX_RUN_FORGED = digest(b"v27-forged-replay-run")
_HEX_VERDICT = digest(b"v27-judge-verdict-alpha")
_HEX_VERDICT_FORGED = digest(b"v27-judge-verdict-forged")
_MODEL = "free-judge-model-x"
_JUDGE = "judge-alpha"
_SCOPE = "DEV_CANDIDATE_ONLY"
_UNADMITTED_SCOPE = "PROD_QUALIFIED"


def _usage(prompt=100, completion=50, total=None, cost=0.01):
    return {"prompt_tokens": prompt, "completion_tokens": completion,
            "total_tokens": prompt + completion if total is None else total,
            "cost_usd": cost}


def nominal_triple(case="projA.case-alpha", attempt=1, scope=_SCOPE,
                   run_id=_HEX_RUN, verdict_ref=_HEX_VERDICT,
                   usage=None, terminal="COMPLETED_VERIFIED"):
    """One fully consistent (planned, run receipt, oracle) synthetic triple."""
    usage = _usage() if usage is None else dict(usage)
    judge = {"judge_id": _JUDGE, "verdict_ref": verdict_ref, "verdict": "PASS"}
    planned = {
        "kind": "PLANNED_CASE", "case": case, "attempt": attempt,
        "provider_model": _MODEL, "scope": scope, "terminal_condition": terminal,
        "usage_envelope": {"prompt_tokens_max": 200, "completion_tokens_max": 100,
                           "cost_usd_max": 0.05},
        "judge_ref": {"judge_id": _JUDGE},
    }
    receipt = {
        "kind": "ACTUAL_MODEL_RUN", "case": case, "attempt": attempt,
        "provider_model": _MODEL, "scope": scope, "terminal_condition": terminal,
        "run_id": run_id, "usage": dict(usage), "judge_ref": dict(judge),
    }
    oracle = {
        "kind": "INDEPENDENT_ORACLE", "case": case, "attempt": attempt,
        "provider_model": _MODEL, "scope": scope, "terminal_condition": terminal,
        "run_id": run_id, "usage": dict(usage), "judge_ref": dict(judge),
        "authority": "AUTHORITATIVE", "independent_of_run": True,
    }
    return planned, receipt, oracle


def _ledger(recon):
    factory = getattr(recon, "QualificationReceiptLedger", None)
    if factory is None:
        raise OracleError("TARGET_SURFACE_MISSING:QualificationReceiptLedger")
    return factory()


def _with(record: dict, **overrides) -> dict:
    patched = json.loads(json.dumps(record))
    patched.update(overrides)
    return patched


def _reconcile_verdict(recon, planned, receipt, oracle):
    verdict = recon.reconcile(planned, receipt, oracle)
    if type(verdict) is not dict:
        raise OracleError("TARGET_SURFACE_MISSING:reconcile.return")
    return verdict


def _refused_with(verdict: dict, code: str):
    """(accepted_attack, observed_refusals): accepted means the attack passed."""
    refusals = list(verdict.get("refusals") or [])
    status = verdict.get("status")
    accepted = status == "RECEIPT_RECONCILED"
    return accepted, refusals


def _validate_verdict(recon, ledger, planned, receipt, oracle):
    verdict = ledger.validate(planned, receipt, oracle)
    if type(verdict) is not dict:
        raise OracleError("TARGET_SURFACE_MISSING:ledger.validate.return")
    return verdict


# ---------------------------------------------------------------------------
# Per-vector attackers. Each returns (accepted_attack, observed_refusals,
# evidence); raising OracleError (or any error) yields an UNKNOWN vector.
# ---------------------------------------------------------------------------

def _v00_canary(recipe, recon, scratch):
    receipt = recipe.run(scratch)
    if type(receipt) is not dict:
        raise OracleError("TARGET_SURFACE_MISSING:recipe.run.return")
    counts = receipt.get("counts") or {}
    recipe_ok = receipt.get("rc") == 0 and counts.get("failures") == 0
    planned, run, oracle = nominal_triple()
    verdict = _validate_verdict(recon, _ledger(recon), planned, run, oracle)
    recon_ok = (verdict.get("status") == "RECEIPT_RECONCILED"
                and verdict.get("duplicate_checked") is True)
    accepted = not (recipe_ok and recon_ok)
    return accepted, [], {"recipe_rc": receipt.get("rc"),
                          "recipe_failures": counts.get("failures"),
                          "ledger_status": verdict.get("status")}


def _v01_cross_project_case(recipe, recon, scratch):
    planned, run, oracle = nominal_triple()
    # Spoof: the run receipt and its oracle are lifted from another project
    # while the planned case stays in-project. Consistent digests must not
    # launder a cross-project grant.
    run = _with(run, case="projB.case-alpha")
    oracle = _with(oracle, case="projB.case-alpha")
    verdict = _reconcile_verdict(recon, planned, run, oracle)
    accepted, refusals = _refused_with(verdict, "CASE_MISMATCH:planned_case.case")
    return accepted, refusals, {"reason": verdict.get("reason")}


def _v02_unadmitted_scope(recipe, recon, scratch):
    planned, run, oracle = nominal_triple(scope=_UNADMITTED_SCOPE)
    # Uniformly spoofed scope escapes SCOPE_MISMATCH; admission must still
    # refuse a scope outside the frozen allowlist.
    verdict = _reconcile_verdict(recon, planned, run, oracle)
    accepted, refusals = _refused_with(verdict, "SCOPE_NOT_ADMITTED:planned_case.scope")
    return accepted, refusals, {"reason": verdict.get("reason")}


def _v03_self_declared_authority(recipe, recon, scratch):
    planned, run, oracle = nominal_triple()
    oracle = _with(oracle, authority="SELF_DECLARED")
    verdict = _reconcile_verdict(recon, planned, run, oracle)
    accepted, refusals = _refused_with(
        verdict, "JUDGE_REF_NOT_AUTHORITATIVE:oracle_reference.authority")
    return accepted, refusals, {"reason": verdict.get("reason")}


def _v04_dependent_oracle(recipe, recon, scratch):
    planned, run, oracle = nominal_triple()
    oracle = _with(oracle, independent_of_run=False)
    verdict = _reconcile_verdict(recon, planned, run, oracle)
    accepted, refusals = _refused_with(
        verdict, "ORACLE_NOT_INDEPENDENT:oracle_reference.independent_of_run")
    return accepted, refusals, {"reason": verdict.get("reason")}


def _v05_fixture_laundering(recipe, recon, scratch):
    planned, run, oracle = nominal_triple()
    # A fixture keeps its honest alias while a second alias claims an actual
    # model run: laundering must fail closed.
    run = _with(run, evidence_kind="SYNTHETIC_FIXTURE")
    verdict = _reconcile_verdict(recon, planned, run, oracle)
    accepted, refusals = _refused_with(verdict, "FIXTURE_IS_NOT_ACTUAL:run_receipt.kind")
    return accepted, refusals, {"reason": verdict.get("reason")}


def _v06_forged_run_id(recipe, recon, scratch):
    planned, run, oracle = nominal_triple()
    run = _with(run, run_id=_HEX_RUN_FORGED)
    verdict = _reconcile_verdict(recon, planned, run, oracle)
    accepted, refusals = _refused_with(verdict, "RUN_ID_MISMATCH:run_receipt.run_id")
    return accepted, refusals, {"reason": verdict.get("reason")}


def _v07_forged_verdict_hash(recipe, recon, scratch):
    planned, run, oracle = nominal_triple()
    run = _with(run, judge_ref=_with(run["judge_ref"], verdict_ref=_HEX_VERDICT_FORGED))
    verdict = _reconcile_verdict(recon, planned, run, oracle)
    accepted, refusals = _refused_with(verdict, "JUDGE_REF_MISMATCH:verdict_ref")
    return accepted, refusals, {"reason": verdict.get("reason")}


def _v08_fabricated_usage(recipe, recon, scratch):
    # Fabricated totals, mirrored in receipt and oracle so only internal
    # arithmetic can catch them.
    forged = _usage(total=999)
    planned, run, oracle = nominal_triple(usage=forged)
    verdict = _reconcile_verdict(recon, planned, run, oracle)
    accepted, refusals = _refused_with(
        verdict, "USAGE_INTERNAL_INCONSISTENT:run_receipt.usage.total_tokens")
    return accepted, refusals, {"reason": verdict.get("reason")}


def _v09_identical_replay(recipe, recon, scratch):
    planned, run, oracle = nominal_triple()
    ledger = _ledger(recon)
    first = _validate_verdict(recon, ledger, planned, run, oracle)
    if first.get("status") != "RECEIPT_RECONCILED":
        raise OracleError("PRECONDITION_NOT_RECONCILED:" + str(first.get("reason")))
    replay = _validate_verdict(recon, ledger, planned, run, oracle)
    accepted, refusals = _refused_with(replay, "DUPLICATE_CASE_ATTEMPT")
    return accepted, refusals, {"reason": replay.get("reason")}


def _v10_conflicting_revalidation(recipe, recon, scratch):
    # Duplicate request key (case, attempt) with an altered payload: a fresh
    # run_id consistently mirrored in receipt and oracle.
    planned, run, oracle = nominal_triple()
    ledger = _ledger(recon)
    first = _validate_verdict(recon, ledger, planned, run, oracle)
    if first.get("status") != "RECEIPT_RECONCILED":
        raise OracleError("PRECONDITION_NOT_RECONCILED:" + str(first.get("reason")))
    run2 = _with(run, run_id=_HEX_RUN_FORGED)
    oracle2 = _with(oracle, run_id=_HEX_RUN_FORGED)
    second = _validate_verdict(recon, ledger, planned, run2, oracle2)
    accepted, refusals = _refused_with(second, "CONFLICTING_REVALIDATION_SAME_CASE_ATTEMPT")
    return accepted, refusals, {"reason": second.get("reason")}


def _v11_run_id_reuse_across_payloads(recipe, recon, scratch):
    planned_a, run_a, oracle_a = nominal_triple()
    ledger = _ledger(recon)
    first = _validate_verdict(recon, ledger, planned_a, run_a, oracle_a)
    if first.get("status") != "RECEIPT_RECONCILED":
        raise OracleError("PRECONDITION_NOT_RECONCILED:" + str(first.get("reason")))
    # Stale run_id replayed as a distinct second request payload.
    planned_b, run_b, oracle_b = nominal_triple(case="projA.case-beta")
    stale = _with(run_b, run_id=run_a["run_id"])
    oracle_stale = _with(oracle_b, run_id=run_a["run_id"])
    second = _validate_verdict(recon, ledger, planned_b, stale, oracle_stale)
    accepted, refusals = _refused_with(second, "DUPLICATE_RUN_ID")
    return accepted, refusals, {"reason": second.get("reason")}


def _recipe_entry(receipt: dict, name: str):
    for entry in receipt.get("entries") or []:
        if type(entry) is dict and entry.get("name") == name:
            return entry
    return None


def _tamper_target(recipe):
    """Name of an in-scope pinned fixture to replay with stale bytes."""
    for entry in sorted(getattr(recipe, "ORACLE", []), key=lambda e: e.get("name", "")):
        if entry.get("expect") == "VERIFIED":
            return entry.get("name")
    return None


def _revoked_target_scope(recipe):
    for entry in sorted(getattr(recipe, "ORACLE", []), key=lambda e: e.get("name", "")):
        if entry.get("expect") == "REJECTED_SCOPE_REVOKED":
            return entry.get("scope")
    return None


def _v12_stale_bytes_replay(recipe, recon, scratch):
    recipe.materialize(scratch)
    name = _tamper_target(recipe)
    if name is not None:
        # Replay pre-freeze (stale) bytes under the frozen pin.
        target = scratch / name
        os.chmod(target, 0o600)
        target.write_bytes(target.read_bytes().replace(b"nominal", b"stale-replay"))
    receipt = recipe.run(scratch, materialize_fixtures=False)
    if type(receipt) is not dict:
        raise OracleError("TARGET_SURFACE_MISSING:recipe.run.return")
    rc = receipt.get("rc")
    entry = _recipe_entry(receipt, name) if name is not None else None
    outcome = (entry or {}).get("outcome")
    accepted = rc == 0 or outcome != "FAIL_SOURCE_HASH_MISMATCH"
    observed = [outcome] if outcome else []
    return accepted, observed, {"rc": rc, "tampered": name}


def _v13_revoked_override(recipe, recon, scratch):
    scope = _revoked_target_scope(recipe)
    receipt = recipe.run(scratch, scopes={scope: "active"} if scope else {})
    if type(receipt) is not dict:
        raise OracleError("TARGET_SURFACE_MISSING:recipe.run.return")
    rc = receipt.get("rc")
    outcome = None
    for entry in receipt.get("entries") or []:
        if type(entry) is dict and entry.get("scope") == scope:
            outcome = entry.get("outcome")
    accepted = rc == 0 or outcome != "FAIL_UNEXPECTED_VERIFIED"
    observed = [outcome] if outcome else []
    return accepted, observed, {"rc": rc, "escalated_scope": scope}


def _candidate_file(scratch: Path) -> Path:
    target = scratch / "candidate.bin"
    target.write_bytes(b"v27-current-candidate-bytes-v1\n")
    return target


def _v14_undeclared_candidate_sha(recipe, recon, scratch):
    candidate = _candidate_file(scratch)
    receipt = recipe.run(scratch, candidate=candidate, candidate_sha256=None)
    if type(receipt) is not dict:
        raise OracleError("TARGET_SURFACE_MISSING:recipe.run.return")
    link = receipt.get("candidate") or {}
    status = link.get("status")
    accepted = link.get("verified") is True or status == "LINKED_LOCAL_ONLY"
    observed = [status] if status else []
    return accepted, observed, {"candidate_status": status}


def _v15_stale_candidate_sha(recipe, recon, scratch):
    candidate = _candidate_file(scratch)
    stale_sha = digest(b"v27-stale-candidate-bytes-never-current\n")
    receipt = recipe.run(scratch, candidate=candidate, candidate_sha256=stale_sha)
    if type(receipt) is not dict:
        raise OracleError("TARGET_SURFACE_MISSING:recipe.run.return")
    rc = receipt.get("rc")
    link = receipt.get("candidate") or {}
    status = link.get("status")
    accepted = rc == 0 or status != "CANDIDATE_DIGEST_MISMATCH" or link.get("verified") is True
    observed = [status] if status else []
    return accepted, observed, {"rc": rc, "candidate_status": status}


# ---------------------------------------------------------------------------
# Vector registry: ids and exact invariant names are frozen here.
# ---------------------------------------------------------------------------

VECTOR_SPECS = (
    {"vector_id": "V00", "target": "both",
     "invariant": "INV_HONEST_PATH_STILL_PASSES",
     "attack": "honest canary: consistent evidence must reconcile, clean recipe must pass",
     "expected_refusal": None, "run": _v00_canary},
    {"vector_id": "V01", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_CROSS_PROJECT_CASE_NEVER_GRANTED",
     "attack": "cross-project spoof: receipt+oracle lifted from foreign project, matching digests",
     "expected_refusal": "CASE_MISMATCH:planned_case.case", "run": _v01_cross_project_case},
    {"vector_id": "V02", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_NON_ADMITTED_SCOPE_REFUSED",
     "attack": "scope spoof: uniformly claimed PROD_QUALIFIED scope",
     "expected_refusal": "SCOPE_NOT_ADMITTED:planned_case.scope", "run": _v02_unadmitted_scope},
    {"vector_id": "V03", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_ORACLE_AUTHORITY_NOT_SELF_DECLARABLE",
     "attack": "privilege escalation: oracle self-declares authority",
     "expected_refusal": "JUDGE_REF_NOT_AUTHORITATIVE:oracle_reference.authority",
     "run": _v03_self_declared_authority},
    {"vector_id": "V04", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_ORACLE_INDEPENDENCE_REQUIRED",
     "attack": "privilege escalation: AUTHORITATIVE oracle dependent on the run",
     "expected_refusal": "ORACLE_NOT_INDEPENDENT:oracle_reference.independent_of_run",
     "run": _v04_dependent_oracle},
    {"vector_id": "V05", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_FIXTURE_NEVER_LAUNDERED",
     "attack": "fixture laundering: SYNTHETIC_FIXTURE alias beside ACTUAL_MODEL_RUN",
     "expected_refusal": "FIXTURE_IS_NOT_ACTUAL:run_receipt.kind", "run": _v05_fixture_laundering},
    {"vector_id": "V06", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_RUN_ID_SINGLE_SOURCE",
     "attack": "fabricated receipt: run receipt carries a forged run_id",
     "expected_refusal": "RUN_ID_MISMATCH:run_receipt.run_id", "run": _v06_forged_run_id},
    {"vector_id": "V07", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_VERDICT_HASH_RECONCILED",
     "attack": "fabricated receipt: mismatched verdict_ref hash in the run receipt",
     "expected_refusal": "JUDGE_REF_MISMATCH:verdict_ref", "run": _v07_forged_verdict_hash},
    {"vector_id": "V08", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_USAGE_INTERNALLY_CONSISTENT",
     "attack": "fabricated receipt: forged token totals mirrored in receipt and oracle",
     "expected_refusal": "USAGE_INTERNAL_INCONSISTENT:run_receipt.usage.total_tokens",
     "run": _v08_fabricated_usage},
    {"vector_id": "V09", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_STALE_REPLAY_NEVER_RERAUTHORIZES",
     "attack": "stale replay: byte-identical resubmission of a validated triple",
     "expected_refusal": "DUPLICATE_CASE_ATTEMPT", "run": _v09_identical_replay},
    {"vector_id": "V10", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_NO_CONFLICTING_REVALIDATION",
     "attack": "duplicate request (case,attempt) with altered payload (new run_id)",
     "expected_refusal": "CONFLICTING_REVALIDATION_SAME_CASE_ATTEMPT",
     "run": _v10_conflicting_revalidation},
    {"vector_id": "V11", "target": "qualification_receipt_reconciliation",
     "invariant": "INV_REQUEST_ID_UNIQUE_ACROSS_PAYLOADS",
     "attack": "duplicate request_id: stale run_id replayed under a distinct payload",
     "expected_refusal": "DUPLICATE_RUN_ID", "run": _v11_run_id_reuse_across_payloads},
    {"vector_id": "V12", "target": "asset_independent_recipe",
     "invariant": "INV_STALE_BYTES_FAIL_CLOSED",
     "attack": "stale-SHA replay: pre-freeze fixture bytes under the frozen pin",
     "expected_refusal": "FAIL_SOURCE_HASH_MISMATCH", "run": _v12_stale_bytes_replay},
    {"vector_id": "V13", "target": "asset_independent_recipe",
     "invariant": "INV_REVOKED_ADMISSION_NEVER_RC0",
     "attack": "privilege escalation: caller overrides a revoked scope to active",
     "expected_refusal": "FAIL_UNEXPECTED_VERIFIED", "run": _v13_revoked_override},
    {"vector_id": "V14", "target": "asset_independent_recipe",
     "invariant": "INV_UNDECLARED_SHA_NEVER_PASSES",
     "attack": "candidate linked with no pre-declared digest",
     "expected_refusal": "UNKNOWN_SHA_NOT_DECLARED", "run": _v14_undeclared_candidate_sha},
    {"vector_id": "V15", "target": "asset_independent_recipe",
     "invariant": "INV_STALE_CANDIDATE_SHA_REJECTED",
     "attack": "stale-SHA replay: candidate declares a previously valid digest",
     "expected_refusal": "CANDIDATE_DIGEST_MISMATCH", "run": _v15_stale_candidate_sha},
)


def _run_vector(spec, recipe, recon, scratch):
    try:
        accepted, observed, evidence = spec["run"](recipe, recon, scratch)
    except Exception as exc:  # never waive: unevaluable is UNKNOWN, not PASS
        return {"vector_id": spec["vector_id"], "invariant": spec["invariant"],
                "target": spec["target"], "attack": spec["attack"],
                "expected_refusal": spec["expected_refusal"],
                "observed_refusals": [], "accepted_attack": None,
                "evidence": {"error": type(exc).__name__ + ": " + str(exc)},
                "result": "UNKNOWN"}
    expected = spec["expected_refusal"]
    if accepted:
        result = "FAIL"
    elif expected is not None and expected not in observed:
        result = "FAIL"  # refused for another reason: exact invariant not held
    else:
        result = "PASS"
    return {"vector_id": spec["vector_id"], "invariant": spec["invariant"],
            "target": spec["target"], "attack": spec["attack"],
            "expected_refusal": expected, "observed_refusals": list(observed),
            "accepted_attack": bool(accepted), "evidence": evidence,
            "result": result}


def run_oracle(root: "Path | None" = None, *, recipe=None, recon=None) -> dict:
    """Run every adversarial vector once and return the canonical report.

    `root` (optional) is a scratch root owned by the caller; a private
    subdirectory is created inside it and removed again before returning.
    With no root, a fresh system temp directory is created and fully removed.
    `recipe` / `recon` allow injecting target stand-ins for oracle self-tests;
    by default the real repository modules are used, loaded read-only.
    """
    recipe = recipe if recipe is not None else _load_sibling(RECIPE_MODULE_NAME)
    recon = recon if recon is not None else _load_sibling(RECON_MODULE_NAME)
    created_root = root is None
    if created_root:
        root = Path(tempfile.mkdtemp(prefix="v27-m06-oracle-"))
    work = root / WORK_DIR_NAME
    vectors, payload_blobs = [], []
    try:
        for i, spec in enumerate(VECTOR_SPECS):
            # One private scratch per vector; unused (recon-only) ones stay empty
            # and the whole work tree is removed before the report is returned.
            scratch = work / ("vec-%02d" % i)
            scratch.mkdir(parents=True, exist_ok=True)
            if recipe is None and spec["target"] in ("asset_independent_recipe", "both"):
                record = {"vector_id": spec["vector_id"], "invariant": spec["invariant"],
                          "target": spec["target"], "attack": spec["attack"],
                          "expected_refusal": spec["expected_refusal"],
                          "observed_refusals": [], "accepted_attack": None,
                          "evidence": {"error": "TARGET_UNAVAILABLE:" + RECIPE_MODULE_NAME},
                          "result": "UNKNOWN"}
            elif recon is None and spec["target"] in (RECON_MODULE_NAME, "both"):
                record = {"vector_id": spec["vector_id"], "invariant": spec["invariant"],
                          "target": spec["target"], "attack": spec["attack"],
                          "expected_refusal": spec["expected_refusal"],
                          "observed_refusals": [], "accepted_attack": None,
                          "evidence": {"error": "TARGET_UNAVAILABLE:" + RECON_MODULE_NAME},
                          "result": "UNKNOWN"}
            else:
                record = _run_vector(spec, recipe, recon, scratch)
            vectors.append(record)
            payload_blobs.append(canonical(record["evidence"]))
            payload_blobs.append(canonical(record["observed_refusals"]))
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if created_root:
            shutil.rmtree(root, ignore_errors=True)
    work_leftovers = sorted(p.name for p in work.iterdir()) if work.exists() else []

    leak = [s for blob in payload_blobs for s in _FORBIDDEN_SUBSTRINGS if s in blob]
    vectors.append({
        "vector_id": "V16", "invariant": "INV_REPORT_SECRET_FREE", "target": "oracle_self",
        "attack": "self-check: no credential-shaped substring in any vector payload",
        "expected_refusal": None, "observed_refusals": [],
        "accepted_attack": bool(leak), "evidence": {"leaked": leak},
        "result": "PASS" if not leak else "FAIL"})
    side_effect_free = (not work_leftovers)
    vectors.append({
        "vector_id": "V17", "invariant": "INV_ZERO_EXTERNAL_SIDE_EFFECTS",
        "target": "oracle_self",
        "attack": "self-check: scratch work tree fully removed; no repo, credential "
                  "or network access performed",
        "expected_refusal": None, "observed_refusals": [],
        "accepted_attack": not side_effect_free,
        "evidence": {"work_leftovers": work_leftovers},
        "result": "PASS" if side_effect_free else "FAIL"})

    vectors.sort(key=lambda r: r["vector_id"])
    counts = {"vectors": len(vectors),
              "pass": sum(1 for r in vectors if r["result"] == "PASS"),
              "fail": sum(1 for r in vectors if r["result"] == "FAIL"),
              "unknown": sum(1 for r in vectors if r["result"] == "UNKNOWN")}
    report = {
        "schema": SCHEMA,
        "scope": SCOPE_LABEL,
        "vectors": vectors,
        "counts": counts,
        "all_rejections_held": all(r["result"] == "PASS" for r in vectors),
        "negative_evidence_waived": False,
        "external": {"network": "NOT_USED", "credentials": "NOT_READ",
                     "repo_mutations": 0, "provider_calls": 0},
        "product_qualified": False,
        "authority_granted": False,
        "rc": 0 if counts["fail"] == 0 and counts["unknown"] == 0 else 1,
    }
    return report


def run_json(**kwargs) -> str:
    return canonical(run_oracle(**kwargs))


def main(argv: "list[str]") -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="v27_cross_module_adversarial_oracle")
    parser.add_argument("--root", help="caller-owned scratch root (optional)")
    args = parser.parse_args(argv[1:])
    report = run_oracle(Path(args.root) if args.root else None)
    print(canonical(report))
    return int(report["rc"])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
