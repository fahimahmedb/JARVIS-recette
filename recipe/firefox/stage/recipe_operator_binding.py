"""Compose the runner with the approved host's native observer and broker.

No ambient settings, service discovery, endpoints, key generation, shell or
activation. The approved-driver.py installed by the recipe operator exports
these two bound callables only after a real host supplies the exact ports.
"""
from dataclasses import dataclass
import time

from recipe_approval import verify_enqueued_job, verify_grant
from recipe_browser import NativeBrowserDriver
from recipe_launch_plan import derive_recipe_workload
from recipe_runner import ACK_SCENARIO, Job, Plan, Refused, _hex, digest


@dataclass(frozen=True)
class BrokerReceipt:
    """Original verified grant returned by the host's read-only ledger."""
    permit_body_sha256: str
    signed_permit: bytes


@dataclass(frozen=True)
class ApprovedBinding:
    verify_recipe_enqueue: object
    bind_private_recipe: object


class _NativePort:
    """Adapter intentionally names only the exact existing native operations."""

    def __init__(self, source, check_current):
        self._native = source
        self.job_authorized = check_current

    def approved_process_scope(self, plan, job):
        return self._native.approved_process_scope(plan, job)

    def arm(self, plan, job, *, surface, generation, still_allowed):
        return self._native.arm(plan, job, surface=surface, generation=generation,
                                still_allowed=still_allowed)

    def retire_process_scope(self, plan, job, generation, *, deadline_mono):
        return self._native.retire_process_scope(plan, job, generation, deadline_mono=deadline_mono)

    def observe_retired_process_scope(self, plan, job, generation):
        return self._native.observe_retired_process_scope(plan, job, generation)

    def confirm_native_ack(self, plan, job, arm, *, browser_ack, deadline):
        return self._native.confirm_native_ack(plan, job, arm, browser_ack=browser_ack, deadline=deadline)

    def observe_original_settled(self, plan, job, arm, *, browser_ack, deadline):
        return self._native.observe_original_settled(plan, job, arm, browser_ack=browser_ack, deadline=deadline)

    def observe_b_delivery(self, plan, job, arm, target, snapshot_a, *, a_closed, status,
                           captured_exact_view, deadline):
        return self._native.observe_b_delivery(
            plan, job, arm, target, snapshot_a, a_closed=a_closed, status=status,
            captured_exact_view=captured_exact_view, deadline=deadline,
        )


def bind_operator_recipe(p, *, broker_public_key, expected_broker_sha256, fixture_projection,
                         current_grant, original_grant_for_job, native_observer, test_login,
                         chromium_executable=None, approved_firefox_a_factory=None,
                         wall=time.time, mono=time.monotonic):
    """Compose the real independently installed providers; don't start them.

    original_grant_for_job is a read of the operator-owned admission ledger
    pinned before enqueue: it returns original signed permit plus its body pin
    for the exact job. The runner never materializes a replacement permit.
    current_grant checks the verified holder/binding/revision against live
    policy (including withdrawal); it must do no remote or chat action.
    """
    if (type(p) is not Plan or not _hex(expected_broker_sha256)
            or type(broker_public_key) is not bytes or len(broker_public_key) != 32
            or digest(broker_public_key) != expected_broker_sha256
            or type(fixture_projection) is not bytes or dict(p.pins).get("fixture") != digest(fixture_projection)
            or not all(callable(v) for v in (current_grant,original_grant_for_job,test_login,wall,mono))
            or not all(callable(getattr(native_observer,k,None)) for k in (
                "approved_process_scope","arm","retire_process_scope",
                "observe_retired_process_scope",
            )) or (approved_firefox_a_factory is None
                   and not callable(getattr(native_observer,"confirm_native_ack",None)))):
        raise Refused("AUTHORIZED_TEST_HOST_BINDING_NOT_INSTALLED")

    if (approved_firefox_a_factory is not None and
            (not callable(approved_firefox_a_factory) or p.cases!=(ACK_SCENARIO,)
             or chromium_executable is not None)):
        raise Refused("FIREFOX_A_ONLY_OWNER_SCOPE_REQUIRED")

    def options():
        return dict(starts_utc=int(wall()), public_key=broker_public_key,
                    expected_public_sha256=expected_broker_sha256, grant_is_current=current_grant)

    def get_original(job):
        if type(job) is not Job or job.scope_pin != p.sha256:
            return None
        found = original_grant_for_job(job)
        if (type(found) is not BrokerReceipt or not _hex(found.permit_body_sha256)
                or type(found.signed_permit) is not bytes or not 1 <= len(found.signed_permit) <= 8192):
            return None
        return found

    def check_current(plan, job):
        if plan != p:
            return False
        rec = get_original(job)
        return rec is not None and verify_enqueued_job(plan,job,rec.signed_permit,
            original_grant_sha256=rec.permit_body_sha256, **options())

    def accept(plan, raw):
        if plan != p:
            raise Refused("JOB_PLAN_CHANGED")
        candidate = verify_grant(plan,raw,**options())
        if candidate is None:
            raise Refused("JOB_GRANT_NOT_CURRENT")
        job = candidate.job
        rec = get_original(job)
        if (rec is None or rec.signed_permit != raw
                or rec.permit_body_sha256 != candidate.signed_body_sha256
                or derive_recipe_workload(plan,job.id,fixture_projection)[1] != job.workload_sha256):
            raise Refused("JOB_OR_WORKLOAD_NOT_PREAPPROVED")
        return job, job.actor

    def bound(plan):
        if plan != p:
            raise Refused("JOB_PLAN_CHANGED")
        port = _NativePort(native_observer, check_current)
        if approved_firefox_a_factory is not None:
            from recipe_firefox_a_job import FirefoxAOnlyDriver
            driver = approved_firefox_a_factory(native_observer=port, test_login=test_login, time_source=mono)
            if type(driver) is not FirefoxAOnlyDriver:
                raise Refused("APPROVED_FIREFOX_RECIPE_DRIVER_REQUIRED")
            return driver
        return NativeBrowserDriver(native_observer=port,
                                   test_login=test_login, time_source=mono,
                                   approved_chromium_executable=chromium_executable)

    return ApprovedBinding(accept,bound)
