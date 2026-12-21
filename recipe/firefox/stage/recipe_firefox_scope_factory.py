"""Bind the one prepared Firefox owner session to M05's exact A form driver."""
from recipe_firefox_a_job import FirefoxAOnlyDriver, FirefoxProcessLease
from recipe_firefox_browser import FirefoxNativeAckDriver, FirefoxOwnerSession
from recipe_runner import NativeAck, Refused


def make_firefox_a_job_factory(*, start_attestable_firefox, verify_same_firefox_scope,
                              attest_armed_firefox_loopback, confirm_existing_firefox_ack):
    """Return bind_operator_recipe's explicitly installed A-only factory.

    start_attestable_firefox produces FirefoxProcessLease with transport set
    to one FirefoxOwnerSession. It has already observed that exact Firefox,
    GeckoDriver and renderer in the same authorized private scope before
    opening the app. No function here launches another Firefox, installs TLS,
    makes an authorization, starts JARVIS, or brokers an admission.
    attest_armed_firefox_loopback(plan, job, lease, arm) consumes the exact
    relay and namespace captured by native.arm. It must attest the inherited
    systemd-loopback-443 listener, dedicated nonfallback TLS scope and exact
    generation; it issues no request and never trusts a port value alone.
    confirm_existing_firefox_ack uses the existing real closed-A/native
    observer (one Store read, not a document read or another GET).
    """
    if not all(callable(co) for co in (start_attestable_firefox,verify_same_firefox_scope,
                                      attest_armed_firefox_loopback,confirm_existing_firefox_ack)):
        raise Refused("REAL_FIREFOX_RECIPE_PORTS_NOT_INSTALLED")

    def factory(*, native_observer, test_login, time_source):
        def form_and_confirm_once(plan,job,arm,lease,*,test_login,before_submit,
                                  still_allowed,deadline):
            if (type(lease) is not FirefoxProcessLease or type(lease.transport) is not FirefoxOwnerSession):
                raise Refused("EXACT_FIREFOX_OWNER_SESSION_REQUIRED")
            borrowed=confirmed=False
            def take_same(p,j,a,*,deadline):
                nonlocal borrowed
                if (borrowed or (p,j,a)!=(plan,job,arm) or time_source()>=deadline
                        or still_allowed() is not True
                        or verify_same_firefox_scope(p,j,lease,phase="BEFORE_FIRST_FORM_ACTION") is not True):
                    raise Refused("FIREFOX_OWNER_SESSION_CHANGED")
                borrowed=True
                return lease.transport
            def confirm_once(p,j,a,*,observation,deadline):
                nonlocal confirmed
                if (not borrowed or confirmed or (p,j,a)!=(plan,job,arm)
                        or time_source()>=deadline or still_allowed() is not True):
                    return None
                confirmed=True
                # M05 calls only after actual same-A closure. The independent
                # host verifies that fact again as part of the one-shot source
                # receipt, without starting anything or repeating a read.
                ack=confirm_existing_firefox_ack(p,j,a,lease,observation=observation,deadline=deadline)
                return ack if type(ack) is NativeAck and ack.admissible() else None
            browser=FirefoxNativeAckDriver(native_observer=native_observer,test_login=test_login,
                                           time_source=time_source,open_isolated_firefox=take_same,
                                           confirm_closed_ack=confirm_once)
            return browser.exercise(plan,job,arm,before_submit,still_allowed,deadline)
        return FirefoxAOnlyDriver(
            native_observer=native_observer,test_login=test_login,time_source=time_source,
            start_attestable_firefox=start_attestable_firefox,
            verify_same_firefox_scope=verify_same_firefox_scope,
            attest_armed_firefox_loopback=attest_armed_firefox_loopback,
            form_and_confirm_once=form_and_confirm_once)
    return factory
