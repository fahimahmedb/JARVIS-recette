"""One scope for gates and true Firefox A-only. No platform fallback or mock."""
from dataclasses import dataclass, field

from recipe_runner import (
    ACK_SCENARIO, Armed, Job, NativeAck, NativeGeneration, Plan, Refused,
    _generation_is_bound,
)

_SURFACE = "dist-webapp-750c"


@dataclass(frozen=True)
class FirefoxProcessLease:
    # Must be issued/observed by the actual private operator. This DTO is not
    # a proof of sandbox, linkage, entitlement to start or permission to launch.
    generation: NativeGeneration
    transport: object = field(repr=False)


class FirefoxAOnlyDriver:
    def __init__(self, *, native_observer, test_login, time_source,
                 start_attestable_firefox, verify_same_firefox_scope,
                 attest_armed_firefox_loopback, form_and_confirm_once):
        if not all(callable(co) for co in (
                test_login,time_source,start_attestable_firefox,verify_same_firefox_scope,
                attest_armed_firefox_loopback,form_and_confirm_once)):
            raise Refused("REAL_FIREFOX_RECIPE_PORTS_NOT_INSTALLED")
        self.native=native_observer
        self.login=test_login
        self.now=time_source
        self.start=start_attestable_firefox
        self.physical=verify_same_firefox_scope
        self.form_and_confirm=form_and_confirm_once
        self.attest_armed_firefox_loopback=attest_armed_firefox_loopback
        self.held=None
        self.armed=None

    def job_authorized(self, plan, job):
        return (type(plan) is Plan and plan.cases==(ACK_SCENARIO,)
                and type(job) is Job and job.scenario==ACK_SCENARIO
                and job.scope_pin==plan.sha256
                and self.native.job_authorized(plan,job) is True)

    def reserve_generation(self, plan, job):
        if not self.job_authorized(plan,job) or self.held is not None:
            raise Refused("FIREFOX_RECIPE_JOB_SCOPE_NOT_FREE")
        return self.native.approved_process_scope(plan,job)

    def prepare(self, plan, job, still_allowed, *, generation):
        if not _generation_is_bound(generation,job) or still_allowed() is not True:
            raise Refused("FIREFOX_RECIPE_GENERATION_NOT_CURRENT")
        # Host reservation already held by the durable queue before entry.
        # This starts ONE Firefox in the admitted process scope, checks its
        # empty renderer and cgroup there, then keeps that very same context.
        lease=self.start(plan,job,generation,still_allowed=still_allowed)
        if (type(lease) is not FirefoxProcessLease or lease.generation!=generation
                or still_allowed() is not True
                or self.physical(plan,job,lease,phase="BEFORE_APP") is not True):
            raise Refused("FIREFOX_KERNEL_SCOPE_NOT_PROVED")
        self.held=lease
        # No JARVIS native start before actual process/sandbox/lo/TLS
        # prerequisite or absent toolchain gates. No fake handoff here.
        arm=self.native.arm(plan,job,surface=_SURFACE,generation=generation,
                            still_allowed=still_allowed)
        if (type(arm) is not Armed or type(arm.loopback_port) is not int
                or arm.loopback_port!=443 or arm.job_id!=job.id or arm.origin!=plan.origin):
            raise Refused("EXACT_FIREFOX_PRIVATE_HTTPS_ARM_REQUIRED")
        self.armed=arm
        return arm

    def permit_exact_firefox_loopback_443(self,plan,job,arm):
        # The approved observer attests the exact physical bound socket of
        # this job and generation, not a row, asserted bool or port value.
        lease=self.held
        return (type(lease) is FirefoxProcessLease and _generation_is_bound(lease.generation,job)
                and type(arm) is Armed and arm is self.armed and arm.job_id==job.id
                and arm.origin==plan.origin and type(arm.loopback_port) is int
                and arm.loopback_port==443 and self.job_authorized(plan,job)
                and self.attest_armed_firefox_loopback(plan,job,lease,arm) is True)

    def exercise(self, plan, job, arm, before_submit, still_allowed, deadline):
        lease=self.held
        if (type(lease) is not FirefoxProcessLease or type(arm) is not Armed
                or not _generation_is_bound(lease.generation,job)
                or self.now()>=deadline or still_allowed() is not True
                or self.permit_exact_firefox_loopback_443(plan,job,arm) is not True
                or self.physical(plan,job,lease,phase="BEFORE_FIRST_FORM_ACTION") is not True):
            return None
        reserved=False
        def reserve_exact_once():
            nonlocal reserved
            if (reserved or self.now()>=deadline or still_allowed() is not True
                    or self.permit_exact_firefox_loopback_443(plan,job,arm) is not True
                    or self.physical(plan,job,lease,phase="BEFORE_FIRST_FORM_ACTION") is not True):
                raise Refused("FIREFOX_FIRST_FORM_ACTION_NOT_ADMITTED")
            before_submit()
            reserved=True
        # Adapter must catch uncertainty without another form action or GET.
        # It reads only the strict recipe marker and closes the same A.
        ack=self.form_and_confirm(plan,job,arm,lease,test_login=self.login,
                                  before_submit=reserve_exact_once,still_allowed=still_allowed,
                                  deadline=deadline)
        if not reserved or self.now()>=deadline or still_allowed() is not True:
            return None
        return ack if type(ack) is NativeAck and ack.admissible() else None

    def retire_generation(self, plan, job, generation, *, deadline_mono):
        # The trusted owner must actually join Gecko/GeckoDriver, native
        # owner and private bridge in the same scope, even on failed prepare.
        # A None/uncertain result remains durably fail-closed in run_one().
        result=self.native.retire_process_scope(plan,job,generation,deadline_mono=deadline_mono)
        self.held=None
        self.armed=None
        return result

    def observe_retired_generation(self, plan, job, generation):
        return self.native.observe_retired_process_scope(plan,job,generation)
