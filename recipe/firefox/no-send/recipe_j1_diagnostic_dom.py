"""Read-only DOM witness for a real, already authenticated J1 Firefox page.

This module never opens a browser, navigates, focuses/fills a control, clicks,
sends an application RPC or prepares/spends a submission. The operator owns
the exact browser, native renderer/socket, authorization and any Basic login.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
import re
import time
from urllib.parse import urlsplit


CAPABILITY = "jarvis-documentary-chat-v1"
RENDERER_OUTPUT_SHA256 = "7a4e8abd2a0f3f2225485ac880356d8a07afdb5c53c95c63f40174ad5073fa05"
_ORIGIN = re.compile(r"https://j1-[a-f0-9]{12}[.]offline[.]ts[.]net")
_SCOPE_SHA = re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True)
class J1DescribeObservation:
    """Trusted, read-only host observation of an actual response already sent.

    This is not a request recorder or source/fixture declaration. The caller
    joins the current authentic native socket's completed normal describe
    response to the exact authenticated browser and live private generation.
    No token, cookie, message or raw frame belongs here.
    """
    scope_sha256: str = field(repr=False)
    origin: str = field(repr=False)
    webdriver_session_id: str = field(repr=False)
    browser_window_handle: str = field(repr=False)
    native_profile: str = field(repr=False)
    instance_id: str = field(repr=False)
    authority_epoch: int
    capabilities: tuple[str, ...] = field(repr=False)


@dataclass(frozen=True)
class J1DomDiagnostic:
    status: str
    native_composer_visible_editable_uncovered: bool
    documentary_reply_same_authenticated_browser_observed: bool
    renderer_output_sha256: str = RENDERER_OUTPUT_SHA256
    observer_action: str = "READ_DOM_ONLY"


# This returns four booleans about existing browser state. It reads no text
# values/prompt/credentials; empty is computed in the page and stays boolean.
# It calls no app function, focus/scroll/setter, event, fetch or WebSocket.
_READ_COMPOSER = r"""
const rootSelector = '[data-slot="composer-root"]';
const editSelector = '[data-slot="composer-rich-input"][role="textbox"][contenteditable="true"]';

function painted(element) {
  if (!element || !element.isConnected) return false;
  const rect = element.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return false;
  for (let item = element; item; item = item.parentElement) {
    const style = window.getComputedStyle(item);
    if (style.display === 'none' || style.visibility !== 'visible' ||
        Number(style.opacity) === 0 || item.hasAttribute('inert') ||
        item.getAttribute('aria-hidden') === 'true') return false;
  }
  return true;
}

if (window.top !== window || document.visibilityState !== 'visible') return null;
const login = [...document.querySelectorAll('form.provider-form[data-provider="basic"]')].some(painted);
const roots = [...document.querySelectorAll(rootSelector)].filter(painted);
if (login || roots.length !== 1) return null;
const editors = [...roots[0].querySelectorAll(editSelector)].filter(painted);
if (editors.length !== 1) return null;
const edit = editors[0];
const rect = edit.getBoundingClientRect();
const left = Math.max(0, rect.left);
const right = Math.min(window.innerWidth, rect.right);
const top = Math.max(0, rect.top);
const bottom = Math.min(window.innerHeight, rect.bottom);
if (right - left < 2 || bottom - top < 2) return null;
const hit = document.elementFromPoint((left + right) / 2, (top + bottom) / 2);
const blocker = [...document.querySelectorAll('dialog[open], [role="dialog"][aria-modal="true"]')]
  .some(dialog => painted(dialog) && !dialog.contains(edit));
const readOnlyOrDisabled = edit.closest('[aria-disabled="true"], [aria-readonly="true"], [disabled], [readonly]');
return {
  visible: true,
  editable: edit.isContentEditable && !readOnlyOrDisabled,
  uncovered: Boolean(hit && (hit === edit || edit.contains(hit))) && !blocker,
  empty: !(edit.textContent || '').replace(/[\s\u200B\uFEFF]/gu, '')
};
"""


def _exact_origin(url, origin):
    if type(url) is not str:
        return False
    try:
        shown = urlsplit(url)
        return (shown.scheme == "https" and origin == "https://" + shown.netloc
                and shown.username is None and shown.password is None)
    except ValueError:
        return False


def _described(witness, *, scope_sha256, origin, session_id, window_handle, profile):
    return (
        type(witness) is J1DescribeObservation
        and (witness.scope_sha256, witness.origin, witness.webdriver_session_id,
             witness.browser_window_handle, witness.native_profile)
            == (scope_sha256, origin, session_id, window_handle, profile)
        and type(witness.instance_id) is str and 1 <= len(witness.instance_id) <= 256
        and type(witness.authority_epoch) is int and 1 <= witness.authority_epoch < 2**53
        and type(witness.capabilities) is tuple and 1 <= len(witness.capabilities) <= 64
        and all(type(value) is str for value in witness.capabilities)
        and CAPABILITY in witness.capabilities
        and "jarvis-c1-documentary-chat-v1" not in witness.capabilities
    )


def observe_authenticated_j1_dom(driver, *, origin, expected_original_window_handle,
                                 expected_scope_sha256, expected_native_profile, scope_current,
                                 describe_observation, deadline_mono, time_source=time.monotonic):
    """Observe the selected same-origin main page without any UI/browser action.

    scope_current must verify runtime identity, authentication, installed
    renderer pin RENDERER_OUTPUT_SHA256, and ownership of the exact scoped
    Firefox transport (read-only host proof). describe_observation must read
    only a response already observed by that host; it never sends a request.
    Merely seeing an editor or no onboarding dialog proves no capability.
    None indicates the real page/approved scope was unavailable or changed.
    """
    if (type(origin) is not str or _ORIGIN.fullmatch(origin) is None
            or type(expected_scope_sha256) is not str or _SCOPE_SHA.fullmatch(expected_scope_sha256) is None
            or type(expected_original_window_handle) is not str or not expected_original_window_handle
            or type(expected_native_profile) is not str or not expected_native_profile.startswith("/")
            or type(deadline_mono) not in (int, float) or not math.isfinite(deadline_mono)
            or not all(callable(co) for co in (scope_current, describe_observation, time_source))):
        return None

    try:
        session_id = driver.session_id
        caps = driver.capabilities
        if (type(session_id) is not str or not session_id or type(caps) is not dict
                or caps.get("browserName") != "firefox" or caps.get("acceptInsecureCerts") is not False):
            return None

        def still_in_the_same_page():
            return (scope_current() is True and driver.session_id == session_id
                    and driver.window_handles == [expected_original_window_handle]
                    and driver.current_window_handle == expected_original_window_handle
                    and _exact_origin(driver.current_url, origin))

        started = False
        dom = described = False
        while time_source() < deadline_mono:
            if not still_in_the_same_page():
                return None
            started = True
            raw = driver.execute_script(_READ_COMPOSER)
            dom = (type(raw) is dict and raw.keys() == {"visible", "editable", "uncovered", "empty"}
                   and all(value is True for value in raw.values()))
            described = _described(describe_observation(), scope_sha256=expected_scope_sha256,
                                   origin=origin, session_id=session_id,
                                   window_handle=expected_original_window_handle, profile=expected_native_profile)
            if dom and described:
                return (J1DomDiagnostic("J1_DOCUMENTARY_COMPOSER_OBSERVED_NO_SUBMIT", True, True)
                        if still_in_the_same_page() and time_source() < deadline_mono else None)
            remaining = deadline_mono - time_source()
            if remaining > 0:
                time.sleep(min(0.10, remaining))

        if not started or scope_current() is not True:
            return None
        status = ("J1_COMPOSER_OBSERVED_DESCRIBE_UNPROVEN_NO_SUBMIT" if dom
                  else "J1_DESCRIBE_OBSERVED_COMPOSER_UNPROVEN_NO_SUBMIT" if described
                  else "J1_COMPOSER_AND_DESCRIBE_UNPROVEN_NO_SUBMIT")
        return J1DomDiagnostic(status, dom, described)
    except Exception:
        # Do not log Selenium transport, browser data or errors that may
        # contain driver/session information. Failure never becomes proof.
        return None
