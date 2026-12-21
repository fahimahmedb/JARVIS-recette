"""JARVIS J1 A-only, via stock Firefox and an already owner-bound WebDriver.

No launch on import, fallback browser, BiDi/CDP, host mapping, TLS change, JS
injection, manual chat RPC, reconstruction GET, log, or B journey. The installed
recipe owner supplies the exact current GeckoDriver using the existing broker.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import time

from recipe_browser import NativeBrowserDriver, TestLogin, _FIXED_PROMPT, _current_origin, _small_field
from recipe_firefox_ack_marker import FirefoxRecipeMarkerObservation
from recipe_runner import ACK_SCENARIO, Armed, Job, NativeAck, Plan, Refused


_CSS = "css selector"
_LOGIN = 'form.provider-form[data-provider="basic"]'
_ROOT = '[data-slot="composer-root"]'
_EDITOR = '[data-slot="composer-rich-input"][role="textbox"][contenteditable="true"]'
_SUBMIT = 'button[type="submit"]'
_MARKER = "#jarvis-recipe-browser-ack-marker-v1"
_ATTR = "data-native-ack"


@dataclass(frozen=True)
class FirefoxOwnerSession:
    """One existing isolated, clean J1 recipe browser under the owner's guard.

    driver is an already admitted Classic Selenium WebDriver bound to the exact
    Firefox/GeckoDriver process lease. It must not retry commands on ambiguity.
    scope_current is local, independent, and true only while the same namespace,
    renderer/profile, process generation, TLS/egress and WebDriver are bound.
    close_and_verify terminates this browser context (not the native Store) and
    attests its physical closure, otherwise false. Both calls are owner-bound
    and deadline-limited; they do not get secrets, the DOM marker or the URL.
    """
    driver: object = field(repr=False)
    scope_current: object = field(repr=False)
    close_and_verify: object = field(repr=False)


class FirefoxNativeAckDriver(NativeBrowserDriver):
    def __init__(self, *, native_observer, test_login, time_source,
                 open_isolated_firefox, confirm_closed_ack):
        if not all(callable(cb) for cb in (test_login, time_source,
                                          open_isolated_firefox, confirm_closed_ack)):
            raise Refused("FIREFOX_RECIPE_BINDING_REQUIRED")
        super().__init__(native_observer=native_observer, test_login=test_login,
                         time_source=time_source)
        self.open_isolated_firefox = open_isolated_firefox
        self.confirm_closed_ack = confirm_closed_ack

    def prepare(self, plan, job, still_allowed, *, generation):
        if job.scenario != ACK_SCENARIO:
            return None
        return super().prepare(plan, job, still_allowed, generation=generation)

    def exercise(self, plan, job, arm, before_submit, still_allowed, deadline):
        """One native login, one reserved form click, close, then one native join.

        open_isolated_firefox receives no credentials and returns the same
        FirefoxOwnerSession produced by the pre-app admission, never a new
        browser. The already-installed host holds a bounded WebDriver command
        transport. confirm_closed_ack wraps confirm_firefox_recipe_ack with the
        independent instance/epoch and a read-only native AdmissionRecord.
        Return only that confirmed NativeAck; None/exception is run_one's
        OUTCOME_UNKNOWN_NO_RESUBMIT if and only if the reservation was spent.
        """
        from selenium.common.exceptions import StaleElementReferenceException

        if (type(plan) is not Plan or type(job) is not Job or job.scenario != ACK_SCENARIO
                or ACK_SCENARIO not in plan.cases or job.scope_pin != plan.sha256
                or type(arm) is not Armed or arm.job_id != job.id or arm.origin != plan.origin
                or arm.namespace != plan.namespace or arm.observed_pins != plan.pins
                or arm.approved_workload_sha256 != job.workload_sha256
                or not all(v is True for v in (arm.isolated_test_store,
                                                arm.workload_is_unstarted_and_unique,
                                                arm.native_observer_ready,
                                                arm.private_browser_egress_established))
                or self.clock() >= deadline or still_allowed() is not True):
            raise Refused("FIREFOX_A_ONLY_PROFILE_NOT_READY")
        lease = self.open_isolated_firefox(plan, job, arm, deadline=deadline)
        if (type(lease) is not FirefoxOwnerSession or not callable(lease.close_and_verify)
                or not callable(lease.scope_current)):
            raise Refused("FIREFOX_OWNER_SESSION_REQUIRED")
        origin = plan.origin
        web = lease.driver
        active_handle = None
        marker_json = None
        closed = False

        def live():
            if (self.clock() >= deadline or still_allowed() is not True
                    or lease.scope_current() is not True):
                raise Refused("FIREFOX_RECIPE_SCOPE_ENDED")

        def same_origin_window():
            live()
            if (web.window_handles != [active_handle] or web.current_window_handle != active_handle
                    or not _current_origin(web.current_url, origin)):
                raise Refused("FIREFOX_RECIPE_WINDOW_OR_ORIGIN_CHANGED")

        def until(read):
            # Poll DOM only. Never repeat a login, click, submit or route load.
            while True:
                same_origin_window()
                try:
                    value = read()
                except StaleElementReferenceException:
                    value = None
                if value is not None:
                    return value
                time.sleep(min(0.10, max(0.0, deadline - self.clock())))

        def one(parent, selector, *, enabled=False):
            nodes = tuple(node for node in parent.find_elements(_CSS, selector)
                          if node.is_displayed()
                          and (not enabled or (node.is_enabled()
                               and node.get_dom_attribute("aria-disabled") != "true")))
            if len(nodes) > 1:
                raise Refused("FIREFOX_RECIPE_CONTROL_AMBIGUOUS")
            return nodes[0] if nodes else None

        def composer_controls(*, ready):
            root = one(web, _ROOT)
            if root is None:
                return None
            editor = one(root, _EDITOR, enabled=True)
            if editor is None:
                return None
            if not ready:
                return (editor, None)
            send = one(root, _SUBMIT, enabled=True)
            if send is None:
                return None
            payload = editor.get_property("innerText")
            if type(payload) is not str or payload.strip(" \t\r\n") != _FIXED_PROMPT:
                raise Refused("FIREFOX_RECIPE_COMPOSER_TEXT_CHANGED")
            return (editor, send)

        def marker_absent():
            if web.find_elements(_CSS, _MARKER):
                raise Refused("FIREFOX_ACK_MARKER_ALREADY_PRESENT")

        def read_original_marker():
            found = web.find_elements(_CSS, _MARKER)
            if len(found) > 1:
                raise Refused("FIREFOX_ACK_MARKERS_AMBIGUOUS")
            if not found:
                return None
            payload = found[0].get_dom_attribute(_ATTR)
            if type(payload) is not str or not 1 <= len(payload) <= 8192:
                raise Refused("FIREFOX_ACK_MARKER_INVALID")
            return payload

        try:
            live()
            caps = web.capabilities
            # Selenium Firefox may request this capability as true by default.
            # A matching browser name alone is not proof of confinement or TLS.
            if (type(caps) is not dict or caps.get("browserName") != "firefox"
                    or caps.get("acceptInsecureCerts") is not False):
                raise Refused("FIREFOX_STOCK_VERIFIED_TLS_REQUIRED")
            active_handle = web.current_window_handle
            if web.window_handles != [active_handle] or web.current_url != "about:blank":
                raise Refused("FIREFOX_FRESH_SINGLE_CONTEXT_REQUIRED")
            web.implicitly_wait(0)
            web.set_page_load_timeout(max(0.05, min(10.0, deadline - self.clock())))
            live()
            web.get(origin + "/")
            same_origin_window()
            marker_absent()
            form = until(lambda: one(web, _LOGIN))
            user = one(form, 'input[name="username"]', enabled=True)
            passwd = one(form, 'input[name="password"][type="password"]', enabled=True)
            login_button = one(form, _SUBMIT, enabled=True)
            if any(node is None for node in (user, passwd, login_button)):
                raise Refused("FIREFOX_NATIVE_BASIC_FORM_REQUIRED")

            # The provider must supply dedicated disposable credentials, not
            # a personal login. Treat both fields as sensitive and emit none.
            login = self.credentials(plan, job)
            if (type(login) is not TestLogin or login.namespace != plan.namespace
                    or not _small_field(login.username, 1, 128)
                    or not _small_field(login.password, 1, 512)):
                raise Refused("FIREFOX_TEST_CREDENTIAL_REQUIRED")
            same_origin_window()
            user.send_keys(login.username)
            passwd.send_keys(login.password)
            del login
            same_origin_window()
            login_button.click()
            until(lambda: True if one(web, _LOGIN) is None else None)

            editor, _ = until(lambda: composer_controls(ready=False))
            same_origin_window()
            editor.click()
            if web.switch_to.active_element.id != editor.id:
                raise Refused("FIREFOX_NATIVE_COMPOSER_NOT_FOCUSED")
            existing = editor.get_property("innerText")
            if type(existing) is not str or existing.strip(" \t\r\n"):
                raise Refused("FIREFOX_NATIVE_COMPOSER_NOT_EMPTY")
            editor.send_keys(_FIXED_PROMPT)
            _, send = until(lambda: composer_controls(ready=True))
            same_origin_window()
            marker_absent()
            before_submit()  # Persist before any side effect; never undo on ambiguity.
            same_origin_window()
            marker_absent()
            send.click()  # Exactly one explicit native chat send gesture.
            marker_json = until(read_original_marker)
        finally:
            # Close A immediately, not logout and not after waiting for DONE.
            # Dedicated bounded owner cleanup may run even after right withdrawal.
            # Closing the browser must not retire the backend needed for the join.
            try:
                closed = lease.close_and_verify(deadline=self.clock() + 5.0) is True
            except Exception:
                closed = False

        if not closed or marker_json is None or self.clock() >= deadline or still_allowed() is not True:
            return None
        obs = FirefoxRecipeMarkerObservation(
            marker_json=marker_json, browser_origin=origin, isolated_browser_context=True,
            absent_before_reserved_submit=True, one_reserved_compose_action=True,
            physically_closed_same_context=True,
        )
        ack = self.confirm_closed_ack(plan, job, arm, observation=obs, deadline=deadline)
        return ack if type(ack) is NativeAck and ack.admissible() else None
