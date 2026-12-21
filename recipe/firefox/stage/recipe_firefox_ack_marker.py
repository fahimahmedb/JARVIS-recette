"""Correlate the trusted, local Firefox recipe marker to the original native ACK."""
from dataclasses import dataclass, field
import json

from recipe_native_observation import confirm_factual_native_ack
from recipe_runner import ACK_SCENARIO, Armed, Job, NativeAck, Plan, _int


@dataclass(frozen=True)
class FirefoxRecipeMarkerObservation:
    # Private in-memory report from the already admitted WebDriver observer.
    # No value enters logs, URLs, telemetry, browser storage or a new request.
    marker_json: str = field(repr=False)
    browser_origin: str
    isolated_browser_context: bool
    absent_before_reserved_submit: bool
    one_reserved_compose_action: bool
    physically_closed_same_context: bool


_FIELDS = {
    "v", "admission_id", "session_id", "submission_id", "sequence", "status",
    "outcome", "instance_id", "authority_epoch", "native_profile_id",
}


def _unique_pairs(rows):
    out={}
    for k,v in rows:
        if k in out:
            raise ValueError("ambiguous receipt observation")
        out[k]=v
    return out


def _constant(_):
    raise ValueError("nonfinite receipt observation")


def confirm_firefox_recipe_ack(plan, job, armed, *, observation,
                               approved_instance_id, approved_authority_epoch,
                               observe_exact_firefox_scope, native_readonly,
                               route, host_scope_current):
    """Call only after A is closed; read the exact native admission once.

    observe_exact_firefox_scope is an independent per-job verifier of the
    installed recipe-only renderer pin, actual selected window and trusted
    WebDriver observation (first marker in A, reserved action and A closed).
    The expected server instance/epoch are from its existing owner-scope
    observation, not from DOM. This source neither opens a browser nor issues
    a GET or retries an uncertain send. A strongly linked fact here proves
    original native A accepted plus observed browser ACK, not B or raw-frame
    counts; one business attempt is independently verified at the document.
    """
    if (type(plan) is not Plan or type(job) is not Job or job.scenario!=ACK_SCENARIO
            or ACK_SCENARIO not in plan.cases or job.scope_pin!=plan.sha256
            or type(armed) is not Armed or armed.origin!=plan.origin or armed.job_id!=job.id
            or type(observation) is not FirefoxRecipeMarkerObservation
            or observation.browser_origin!=plan.origin or type(observation.marker_json) is not str
            or not 1<=len(observation.marker_json)<=8192
            or not all(v is True for v in (observation.isolated_browser_context,
                observation.absent_before_reserved_submit,observation.one_reserved_compose_action,
                observation.physically_closed_same_context))
            or type(approved_instance_id) is not str or not 1<=len(approved_instance_id)<=256
            or not _int(approved_authority_epoch,1,2**53-1) or not callable(observe_exact_firefox_scope)):
        return None
    try:
        witness=json.loads(observation.marker_json,object_pairs_hook=_unique_pairs,parse_constant=_constant)
        if (type(witness) is not dict or witness.keys()!=_FIELDS or type(witness["v"]) is not int
                or witness["v"]!=1 or witness["instance_id"]!=approved_instance_id
                or type(witness["authority_epoch"]) is not int
                or witness["authority_epoch"]!=approved_authority_epoch
                or witness["native_profile_id"]!=armed.native_profile
                or not _int(witness["sequence"],1,2**53-1)):
            return None
        ack=NativeAck(witness["admission_id"],witness["session_id"],witness["submission_id"],
                      witness["sequence"],witness["status"],witness["outcome"])
        if (not ack.admissible() or observe_exact_firefox_scope(
                plan,job,armed,observation,approved_instance_id,approved_authority_epoch) is not True):
            return None
        verified=confirm_factual_native_ack(plan,job,armed,browser_ack=ack,
            native_readonly=native_readonly,route=route,host_scope_current=host_scope_current)
        return ack if verified is True else None
    except (AttributeError,KeyError,TypeError,ValueError,RuntimeError,OSError):
        return None


def confirm_firefox_recipe_ack_through_owner(plan, job, armed, *, observation,
                                             observe_exact_closed_firefox_scope,
                                             verify_approved_owner_once):
    """Corroborate through the same existing child, not by sharing native objects.

    The private child compares instance/epoch from its live authority, exact
    profile/origin/request and one original SQLite admission row. They are never
    asserted correct from browser data. The parent must independently prove
    the exact same Firefox action/closure and authorized child relationship.
    """
    if (type(plan) is not Plan or plan.cases!=(ACK_SCENARIO,) or type(job) is not Job
            or job.scenario!=ACK_SCENARIO or job.scope_pin!=plan.sha256
            or type(armed) is not Armed or armed.origin!=plan.origin or armed.job_id!=job.id
            or armed.approved_workload_sha256!=job.workload_sha256
            or type(observation) is not FirefoxRecipeMarkerObservation
            or observation.browser_origin!=plan.origin or type(observation.marker_json) is not str
            or not 1<=len(observation.marker_json)<=8192
            or not all(v is True for v in (observation.isolated_browser_context,
                observation.absent_before_reserved_submit,observation.one_reserved_compose_action,
                observation.physically_closed_same_context))
            or not callable(observe_exact_closed_firefox_scope)
            or not callable(verify_approved_owner_once)):
        return None
    try:
        witness=json.loads(observation.marker_json,object_pairs_hook=_unique_pairs,parse_constant=_constant)
        if (type(witness) is not dict or witness.keys()!=_FIELDS or type(witness["v"]) is not int
                or witness["v"]!=1 or witness["native_profile_id"]!=armed.native_profile
                or type(witness["instance_id"]) is not str or not 1<=len(witness["instance_id"])<=256
                or not _int(witness["authority_epoch"],1,2**53-1) or not _int(witness["sequence"],1,2**53-1)):
            return None
        ack=NativeAck(witness["admission_id"],witness["session_id"],witness["submission_id"],
                      witness["sequence"],witness["status"],witness["outcome"])
        if (not ack.admissible() or observe_exact_closed_firefox_scope(plan,job,armed,observation) is not True):
            return None
        joined=verify_approved_owner_once(plan,job,armed,witness)
        return ack if joined is True else None
    except (AttributeError,KeyError,TypeError,ValueError,RuntimeError,OSError):
        return None
