"""Recipe-only Selenium Classic supplier for one pre-attested Geo endpoint.

Nothing starts on import or composition. The installed owner supplies the exact
already supervised GeckoDriver and prepared NSS profile. No host discovery,
Selenium Manager, proxy, app network probe, process launch for geckodriver,
trust material creation, or external access is implemented here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import logging
import math
import os
from pathlib import Path
import re
import stat

from recipe_firefox_a_job import FirefoxProcessLease
from recipe_firefox_browser import FirefoxOwnerSession
from recipe_runner import ACK_SCENARIO, Job, NativeGeneration, Plan, Refused, _generation_is_bound


@dataclass(frozen=True)
class AttestedGeckoService:
    """Adapters to the independent prequalified owner of exactly this job.

    service_current verifies the already-bound local port + real Gecko PID,
    explicit Marionette port, net namespace, sandbox/log policy and the in-place
    NSS profile. browser_current re-verifies the actual live Firefox process
    and that the observed Selenium session uses it, not just the capability
    fields. close_browser_and_service(deadline=...) physically closes and joins
    both processes for this lease, but leaves native JARVIS alive for ACK join.
    """
    generation: NativeGeneration
    webdriver_port: int
    marionette_port: int
    firefox_binary: str
    firefox_profile: str
    service_current: object = field(repr=False)
    browser_current: object = field(repr=False)
    close_browser_and_service: object = field(repr=False)


_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_COMMAND = re.compile(r"/session(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}(?:/[A-Za-z0-9_.-]+)*)?")
_PORT = range(1024, 65536)


def _paths(owned):
    if (type(owned.firefox_binary) is not str or type(owned.firefox_profile) is not str
            or not owned.firefox_binary.startswith("/") or not owned.firefox_profile.startswith("/")
            or any(ord(c)<32 or ord(c)==127 for c in owned.firefox_binary + owned.firefox_profile)):
        return False
    binary, profile = Path(owned.firefox_binary), Path(owned.firefox_profile)
    bs, ps = binary.stat(), profile.stat()
    return (binary.resolve(strict=True) == binary and profile.resolve(strict=True) == profile
            and stat.S_ISREG(bs.st_mode) and not bs.st_mode & (stat.S_ISUID | stat.S_ISGID)
            and os.access(binary, os.X_OK) and stat.S_ISDIR(ps.st_mode)
            and ps.st_uid == os.getuid() and stat.S_IMODE(ps.st_mode) == 0o700)


class _OneHopClassic:
    """Limit the pinned Selenium PoolManager, including its legacy 30x path."""
    def __init__(self, base, inner, allowed, remaining, timeouts):
        self.base = base
        self.inner = inner
        self.allowed = allowed
        self.remaining = remaining
        self.timeouts = timeouts
        self.created_may_have_run = False
        self.closed = False

    def request(self, method, url, *, body=None, headers=None, timeout=None):
        path = url.removeprefix(self.base)
        if (self.closed or method not in ("GET", "POST", "DELETE")
                or not url.startswith(self.base) or _COMMAND.fullmatch(path) is None
                or self.allowed() is not True):
            raise Refused("GECKO_CLASSIC_COMMAND_OUTSIDE_CURRENT_LEASE")
        left = self.remaining()
        if not math.isfinite(left) or left <= 0:
            raise Refused("GECKO_CLASSIC_DEADLINE")
        if path == "/session":
            if method != "POST" or self.created_may_have_run:
                raise Refused("GECKO_NEW_SESSION_ALREADY_SPENT")
            self.created_may_have_run = True
        limit = min(8.0, left)
        reply = self.inner.request(
            method, url, body=body, headers=headers, redirect=False, retries=False,
            timeout=self.timeouts(total=limit, connect=min(2.0, limit), read=limit),
        )
        # Selenium 4.55.0 RemoteConnection._request also follows 300–303
        # itself after urllib3. Never hand a redirect back to that branch.
        if 300 <= reply.status < 400:
            reply.close()
            raise Refused("GECKO_CLASSIC_REDIRECT_REFUSED")
        return reply

    def clear(self):
        self.closed = True
        self.inner.clear()


def make_attestable_firefox_starter(*, existing_gecko_for, time_source):
    """Return M06's start_attestable_firefox port; no effects during binding.

    existing_gecko_for(plan,job,generation,*,still_allowed) is the owner-supplied
    lookup for an already privately launched and physically witnessed service,
    with explicit --marionette-port when using an NSS profile in-place. Its
    dedicated process reservation precedes this one WebDriver NewSession.
    All operator-facing errors below are fixed labels, not raw Gecko replies.
    """
    if not callable(existing_gecko_for) or not callable(time_source):
        raise Refused("ATTESTED_GECKO_PROVIDER_NOT_INSTALLED")

    def start_attestable_firefox(plan, job, generation, *, still_allowed):
        if (os.geteuid() == 0 or type(plan) is not Plan or plan.cases != (ACK_SCENARIO,)
                or type(job) is not Job or job.scenario != ACK_SCENARIO
                or job.scope_pin != plan.sha256 or not _generation_is_bound(generation, job)
                or not callable(still_allowed) or still_allowed() is not True):
            raise Refused("FIREFOX_RECIPE_START_SCOPE_REFUSED")
        from importlib.metadata import version
        from selenium import webdriver
        from selenium.webdriver.common.proxy import Proxy
        from selenium.webdriver.firefox.options import Options
        from selenium.webdriver.remote.client_config import ClientConfig
        from selenium.webdriver.remote.file_detector import UselessFileDetector
        from selenium.webdriver.remote.remote_connection import RemoteConnection
        from urllib3.util import Timeout

        if version("selenium") != "4.55.0":
            raise Refused("SELENIUM_CLASSIC_VERSION_NOT_ADMITTED")
        # The exact Selenium version could log raw WebDriver bodies at DEBUG.
        # Fail before a credential can be entered rather than alter global logs.
        for name in ("selenium.webdriver.remote.remote_connection", "urllib3.connectionpool"):
            if logging.getLogger(name).isEnabledFor(logging.DEBUG):
                raise Refused("GECKO_CLASSIC_VERBOSE_TRANSPORT_REFUSED")
        owned = existing_gecko_for(plan, job, generation, still_allowed=still_allowed)
        if (type(owned) is not AttestedGeckoService or owned.generation != generation
                or not all(callable(v) for v in (owned.service_current, owned.browser_current,
                                                  owned.close_browser_and_service))):
            raise Refused("GECKO_PRIVATE_SERVICE_NOT_ATTESTED")

        connection = None
        fenced = None
        closed = False
        delivered = False
        observed = None
        end = time_source() + plan.run_timeout_s

        def current():
            return (not closed and time_source() < end and still_allowed() is True
                    and owned.service_current() is True
                    and (observed is None or owned.browser_current(*observed) is True))

        def close_and_verify(*, deadline):
            nonlocal closed
            closed = True
            try:
                # The actual independent owner, not DELETE response or a JS
                # window handle, establishes a physical close of this A.
                return owned.close_browser_and_service(deadline=deadline) is True
            finally:
                if connection is not None:
                    connection.close()

        try:
            if (not all(type(p) is int and p in _PORT
                        for p in (owned.webdriver_port, owned.marionette_port))
                    or owned.webdriver_port == owned.marionette_port
                    or not _paths(owned) or current() is not True):
                raise Refused("GECKO_SERVICE_PROFILE_NOT_ADMITTED")
            address = f"http://127.0.0.1:{owned.webdriver_port}"
            direct = Proxy({"proxyType": "direct"})
            config = ClientConfig(
                remote_server_addr=address, timeout=8.0, keep_alive=True,
                proxy=direct, ignore_certificates=False,
                init_args_for_pool_manager={"init_args_for_pool_manager": {"retries": False}},
            )
            connection = RemoteConnection(client_config=config)
            fenced = _OneHopClassic(address, connection._conn, current,
                                     lambda: end-time_source(), Timeout)
            connection._conn = fenced
            options = Options()
            options.binary_location = owned.firefox_binary
            options.accept_insecure_certs = False
            options.proxy = direct
            options.enable_bidi = False
            options.log.level = "warn"
            options.set_preference("security.enterprise_roots.enabled", False)
            options.set_preference("security.certerrors.mitm.auto_enable_enterprise_roots", False)
            options.add_argument("-headless")
            options.add_argument("--profile")
            options.add_argument(owned.firefox_profile)
            # Remote over the PRE-existing Gecko supervisor, not Firefox(),
            # which may start a second service and run Selenium Manager.
            driver = webdriver.Remote(command_executor=connection, options=options,
                                      file_detector=UselessFileDetector())
            caps = driver.capabilities
            session_id = driver.session_id
            if (type(caps) is not dict or caps.get("browserName") != "firefox"
                    or caps.get("acceptInsecureCerts") is not False
                    or caps.get("moz:headless") is not True or caps.get("webSocketUrl") is not None
                    or caps.get("moz:profile") != owned.firefox_profile
                    or type(caps.get("moz:processID")) is not int or caps["moz:processID"] <= 1
                    or type(session_id) is not str or _TOKEN.fullmatch(session_id) is None):
                raise Refused("ACTUAL_FIREFOX_CLASSIC_SESSION_MISMATCH")
            observed = (session_id, caps["moz:processID"], owned.firefox_profile)
            if (current() is not True or driver.window_handles != [driver.current_window_handle]
                    or driver.current_url != "about:blank" or current() is not True):
                raise Refused("FIREFOX_FRESH_SINGLE_CONTEXT_NOT_ATTESTED")
            delivered = True
            return FirefoxProcessLease(generation, FirefoxOwnerSession(driver, current, close_and_verify))
        except Exception:
            raise Refused("FIREFOX_CLASSIC_SESSION_NOT_ATTESTED") from None
        finally:
            if not delivered:
                try:
                    close_and_verify(deadline=time_source()+5.0)
                except Exception:
                    # run_one retains uncertain retirement; do not retry.
                    pass

    return start_attestable_firefox
