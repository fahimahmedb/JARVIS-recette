"""Recipe-only normalization of an admitted host's native handoff and ACK.

A protected/private file and a syntactic signature never establish authority.
The operator-installed binding supplies existing proof of identity, exact
profile/Store ownership, factual fixture and live gates. No profile, process,
Store, key, readback wire, deployment or new endpoint is created here.
"""
from collections.abc import Mapping

from recipe_runner import ACK_SCENARIO, Armed, Job, NativeAck, Plan, _hex, _int, _parse, digest, read_private


_KEYS = {
    "schema", "state", "job_id", "approved_workload_sha256", "namespace", "origin",
    "native_profile", "ui_profile", "loopback_port", "observed_pins", "isolated_test_store",
    "workload_is_unstarted_and_unique", "native_observer_ready",
    "private_browser_egress_established",
}


def read_armed_handoff(path, plan, job, *, independently_observed_sha256, host_provenance_current):
    """Read only one exact existing 0600 per-job handoff. Never interpret a UDS
    window-ready/native-only observation as approval to open a browser."""
    return _read_armed(path,plan,job,independently_observed_sha256=independently_observed_sha256,
                      host_provenance_current=host_provenance_current,firefox_default_https=False)


def read_firefox_armed_handoff(path, plan, job, *, independently_observed_sha256, host_provenance_current):
    """The separately installed Firefox host must attest its real lease/443 socket."""
    if type(plan) is not Plan or plan.cases!=(ACK_SCENARIO,) or type(job) is not Job or job.scenario!=ACK_SCENARIO:
        return None
    return _read_armed(path,plan,job,independently_observed_sha256=independently_observed_sha256,
                      host_provenance_current=host_provenance_current,firefox_default_https=True)


def _read_armed(path, plan, job, *, independently_observed_sha256, host_provenance_current,
                 firefox_default_https):
    if (type(plan) is not Plan or type(job) is not Job or job.scope_pin != plan.sha256
            or not _hex(independently_observed_sha256) or not callable(host_provenance_current)):
        return None
    try:
        raw = read_private(path)
        if digest(raw) != independently_observed_sha256:
            return None
        row = _parse(raw)
        if (type(row) is not dict or set(row) != _KEYS
                or row["schema"] != ("JARVIS-M06-RECIPE-FIREFOX-HANDOFF/1" if firefox_default_https
                                      else "JARVIS-M06-RECIPE-HANDOFF/1")
                or row["state"] != "NATIVE_READY"
                or row["job_id"] != job.id or row["approved_workload_sha256"] != job.workload_sha256
                or row["namespace"] != plan.namespace or row["origin"] != plan.origin
                or type(row["observed_pins"]) is not dict or row["observed_pins"] != dict(plan.pins)
                or not (_int(row["loopback_port"],443,443) if firefox_default_https
                        else _int(row["loopback_port"],1024,65535))
                or host_provenance_current(plan, job, row, independently_observed_sha256) is not True):
            return None
        return Armed(
            row["job_id"], row["approved_workload_sha256"], row["namespace"], row["origin"],
            tuple(sorted(row["observed_pins"].items())), row["isolated_test_store"],
            row["workload_is_unstarted_and_unique"], row["native_observer_ready"],
            row["private_browser_egress_established"], row["native_profile"], row["ui_profile"],
            row["loopback_port"],
        )
    except (OSError, ValueError, UnicodeError, KeyError, TypeError, RecursionError):
        return None


def confirm_factual_native_ack(plan, job, armed, *, browser_ack,
                               native_readonly, route, host_scope_current):
    """Corroborate the already observed browser ACK on the exact native row.

    An installed, authorized observer supplies the original, profile-scoped
    read-only repository. The native scope check and independent workload
    must match before and after the lookup. No new submission or wait for
    documentary DONE. Do not mount this as an endpoint or use it for C1/oracle.
    """
    if (type(plan) is not Plan or type(job) is not Job or type(armed) is not Armed
            or type(browser_ack) is not NativeAck or not browser_ack.admissible()
            or armed.job_id != job.id or armed.origin != plan.origin
            or job.scope_pin != plan.sha256 or armed.approved_workload_sha256 != job.workload_sha256
            or not callable(host_scope_current)):
        return False

    # Import the already pinned native binding only at the actual admitted
    # observation in an installed profile; never start Hermes for evidence.
    from jarvis.core import Refusal as JarvisRefusal
    from jarvis.native_chat_binding import NativeJarvisRoute, _binding
    from persistence.core.errors import AuthorityRefusal

    try:
        if (type(route) is not NativeJarvisRoute or route.intent_for_browser is not None
                or route.archive_origin != plan.origin
                or route.controller.request_sha256 != job.workload_sha256
                or host_scope_current(plan, job, armed, route, native_readonly) is not True):
            return False
        row = native_readonly.get(admission_id=browser_ack.admission_id)
        if (row is None or row.admission_id != browser_ack.admission_id
                or row.target_session_id != browser_ack.session_id or row.seq != browser_ack.sequence
                or row.request_id != browser_ack.submission_id
                or row.status not in ("queued", "started", "terminal")
                or not isinstance(row.payload, Mapping)
                or row.payload.get("jarvis_archive_origin_v1") != plan.origin):
            return False
        original = _binding(row, route.scope, route.controller,
                            session_id=browser_ack.session_id,
                            admission_id=browser_ack.admission_id)
        return (original.document_request_sha256 == job.workload_sha256
                and host_scope_current(plan, job, armed, route, native_readonly) is True)
    except (AttributeError, AuthorityRefusal, JarvisRefusal, ValueError, RuntimeError,
            TypeError, OSError, KeyError):
        return False
