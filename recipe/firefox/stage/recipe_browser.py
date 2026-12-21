"""Bound browser driver for the native dist-webapp, not Hermes' PTY dashboard.

The installed profile supplies a trusted, read-only native observer and test
credentials. No default, socket listener, authentication bypass, Chrome remote
debug port, external HTTP session or fake JARVIS result is provided here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import re
from urllib.parse import parse_qsl, urljoin, urlsplit

from recipe_runner import ACK_SCENARIO, Armed, Journey, NativeAck, Refused, Snapshot


_NATIVE_PROFILE = "dist-webapp-750c"
_FRAGMENT = re.compile(r"/#/([A-Za-z0-9][A-Za-z0-9_-]{0,255})(?:\?profile=[A-Za-z0-9][A-Za-z0-9._-]{0,63})?")
_ARCHIVE = re.compile(r"/api/jarvis/private/original/([A-Za-z0-9][A-Za-z0-9_-]{0,255})/([a-f0-9]{32})")
_FIXED_PROMPT = "Pour git.source, retrouve les résultats de tests consignés dans ce dossier synthétique, avec les références correspondantes, sans recommander d’action."


@dataclass(frozen=True)
class TestLogin:
    namespace: str
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class NativeAccepted:
    admission_id: str = field(repr=False)
    session_id: str = field(repr=False)
    conversation_href: str = field(repr=False)
    archive_href: str = field(repr=False)


@dataclass(frozen=True)
class VisibleContract:
    # Exact expected *visible* text from the installed renderer / observed A.
    # Fingerprints of actual citations still come from the separate observer.
    receipt_label: str = field(repr=False)
    citation_labels: tuple[str, ...] = field(repr=False)


def _small_field(value, lo, hi):
    return type(value) is str and lo <= len(value) <= hi and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def _sourced_target(value):
    if type(value) is not NativeAccepted or any(type(v) is not str for v in (
            value.admission_id, value.session_id, value.conversation_href, value.archive_href)):
        return False
    c = _FRAGMENT.fullmatch(value.conversation_href)
    a = _ARCHIVE.fullmatch(value.archive_href)
    return bool(c and a and c[1] == value.session_id and a.groups() == (
        value.session_id, value.admission_id))


def _current_origin(url, origin):
    try:
        shown = urlsplit(url)
        expected = urlsplit(origin)
        return bool(shown.scheme == expected.scheme and shown.netloc == expected.netloc
                    and shown.username is None and shown.password is None)
    except (ValueError, TypeError):
        return False



def _approved_native_ws(url, origin, profile):
    try:
        shown = urlsplit(url)
        expected = urlsplit(origin)
        fields = parse_qsl(shown.query, strict_parsing=True, errors="strict", keep_blank_values=True)
        expected_queries = ({"native_dial": "browser"},)
        if profile is not None:
            expected_queries += ({"native_dial": "browser", "profile": profile},)
        return (shown.scheme == "wss" and shown.netloc == expected.netloc
                and shown.path == "/api/ws" and not shown.fragment
                and len(dict(fields)) == len(fields) and dict(fields) in expected_queries)
    except (ValueError, TypeError):
        return False


def _rpc(data):
    # Transient parsing only. No raw frame is retained/printed. Ignore opaque
    # traffic, authenticator messages, tokens, playbook and other RPC payloads.
    if type(data) is not str or len(data) > 32768:
        return None
    try:
        msg = json.loads(data)
        return msg if type(msg) is dict and msg.get("jsonrpc") == "2.0" else None
    except (ValueError, TypeError, RecursionError):
        return None


class BrowserAObserver:
    """One real browser transport, no injected socket proxy and no mock ACK."""
    def __init__(self, origin, profile, ui_profile):
        self.origin, self.profile = origin, profile
        self.ui_profile = ui_profile
        self.sockets = []
        self.pending = {}
        self.descriptions = set()
        self.mode_identity = None
        self.create_request = None
        self.created_session = None
        self.enqueued = False
        self.unknown = False

    def add(self, socket):
        if not _approved_native_ws(socket.url, self.origin, self.ui_profile):
            self.unknown = True
            return
        self.sockets.append(socket)
        socket.on("framesent", lambda data: self._sent(socket, data))
        socket.on("framereceived", lambda data: self._bootstrap_reply(socket, data))

    @staticmethod
    def _key(socket, msg):
        req_id = msg.get("id")
        # A bool is not a JSON-RPC integer identity.
        if (type(req_id) is int and 0 <= req_id < 2**53
                or _small_field(req_id, 1, 100)):
            return id(socket), type(req_id), req_id
        return None

    def _sent(self, socket, data):
        msg = _rpc(data)
        if msg is None:
            return
        method = msg.get("method")
        p = msg.get("params")
        key = self._key(socket, msg)
        if method == "runtime.describe" and p == {} and key is not None:
            if len(self.descriptions) < 16:
                self.descriptions.add(key)
            return
        if method == "session.create":
            # This occurs lazily after the single real compose action. The
            # driver never issues a second create gesture or client RPC.
            if (self.unknown or not self.enqueued or self.mode_identity is None
                    or self.create_request is not None or key is None or type(p) is not dict
                    or set(p) != {"request_id", "source"} or p.get("source") != "gui"
                    or not _small_field(p.get("request_id"), 1, 256)):
                self.unknown = True
                return
            self.create_request = key
            return
        if method != "prompt.submit":
            return
        if (self.unknown or not self.enqueued or self.pending or key is None or type(p) is not dict
                or set(p) - {"session_id", "submission_id", "text", "profile"}
                or ("profile" in p and (self.ui_profile is None or p["profile"] != self.ui_profile))
                or p.get("text") != _FIXED_PROMPT
                or self.created_session is None or p.get("session_id") != self.created_session
                or not _small_field(p.get("submission_id"), 1, 256)):
            self.unknown = True
            return
        self.pending[key] = (p["session_id"], p["submission_id"])

    def _bootstrap_reply(self, socket, data):
        msg = _rpc(data)
        if self.unknown or msg is None:
            return
        key = self._key(socket, msg)
        result = msg.get("result")
        if key in self.descriptions:
            self.descriptions.remove(key)
            # Other reads do not attest the documentary mode. A valid marker
            # is scoped to the same native profile, owner epoch and WebSocket.
            if "error" in msg or type(result) is not dict:
                return
            caps, epoch = result.get("capabilities"), result.get("authority_epoch")
            instance = result.get("instance_id")
            if (type(caps) is not list or "jarvis-documentary-chat-v1" not in caps
                    or result.get("profile_id") != self.profile or not _small_field(instance, 1, 256)
                    or type(epoch) is not int or not 1 <= epoch < 2**53):
                return
            lease = (id(socket), instance, epoch)
            if self.mode_identity is None:
                self.mode_identity = lease
            elif self.mode_identity != lease:
                self.unknown = True
            return
        if key is not None and key == self.create_request:
            if ("error" in msg or type(result) is not dict or self.mode_identity is None
                    or self.mode_identity[0] != id(socket)
                    or type(result.get("authority_epoch")) is not int
                    or result["authority_epoch"] != self.mode_identity[2]
                    or not _small_field(result.get("session_id"), 1, 256)
                    or result.get("stored_session_id") != result["session_id"]):
                self.unknown = True
                return
            info = result.get("info")
            if (type(info) is not dict or info.get("source") != "gui" or info.get("model", False) is not None
                    or info.get("profile_id") != self.profile
                    or (self.ui_profile is not None and info.get("profile_name") != self.ui_profile)):
                self.unknown = True
                return
            self.created_session = result["session_id"]

    def received(self, socket, data):
        if self.unknown:
            return None
        msg = _rpc(data)
        if msg is None:
            return None
        wanted = self.pending.get(self._key(socket, msg))
        if wanted is None or "error" in msg:
            return None
        result = msg.get("result")
        if (type(result) is not dict or result.get("voice_stopped") or result.get("forwarded")
                or self.mode_identity is None or self.mode_identity[0] != id(socket)
                or type(result.get("authority_epoch")) is not int
                or result.get("authority_epoch") != self.mode_identity[2]):
            return None
        ref = result.get("ref")
        session, submission = wanted
        if type(ref) is not dict or ref.get("session_id") != session or ref.get("profile_id") != self.profile:
            return None
        ack = NativeAck(result.get("admission_id"), session, submission, result.get("sequence"),
                        result.get("status"), result.get("outcome"))
        return ack if ack.admissible() else None


class NativeBrowserDriver:
    def __init__(self, *, native_observer, test_login, time_source,
                 approved_chromium_executable=None):
        # Constructor does not open a browser, a Store, or a credential.
        # The host installs the observer/broker out of band and checks its
        # exact release + role. No Python path or URL comes from a queue job.
        self.observer = native_observer
        self.credentials = test_login
        self.clock = time_source
        self.executable = approved_chromium_executable

    def job_authorized(self, plan, job):
        return self.observer.job_authorized(plan, job)

    def reserve_generation(self, plan, job):
        return self.observer.approved_process_scope(plan, job)

    def prepare(self, plan, job, still_allowed, *, generation):
        if not still_allowed():
            return None
        # It is a hard failure if the server doesn't have a persistent recipe
        # scope / approved disposable fixture for this fresh workload. Never
        # recycle the production J1 profile/Store or bypass its one-shot guard.
        return self.observer.arm(plan, job, surface=_NATIVE_PROFILE,
                                 generation=generation, still_allowed=still_allowed)

    def retire_generation(self, plan, job, generation, *, deadline_mono):
        return self.observer.retire_process_scope(plan, job, generation, deadline_mono=deadline_mono)

    def observe_retired_generation(self, plan, job, generation):
        return self.observer.observe_retired_process_scope(plan, job, generation)

    def exercise(self, plan, job, arm, before_submit, still_allowed, deadline):
        from playwright.sync_api import sync_playwright

        if type(arm) is not Armed or not still_allowed():
            raise Refused("PROFILE_NOT_READY")
        origin = plan.origin
        a_witness = BrowserAObserver(origin, arm.native_profile, arm.ui_profile)

        def limit():
            left = deadline - self.clock()
            if left <= 0 or not still_allowed():
                raise Refused("RECIPE_STOPPED")
            return min(10000, max(1, math.ceil(left * 1000)))

        def new_context(browser):
            # Browser restrictions are defense in depth, not an OS sandbox
            # or substitute for host egress/dedicated profile policy. No
            # overrides to TLS verification or emulation of a trusted id.
            ctx = browser.new_context(accept_downloads=False, ignore_https_errors=False,
                                      service_workers="block")
            ctx.route("**/*", lambda route: route.continue_()
                      if _current_origin(route.request.url, origin) and still_allowed()
                      else route.abort())
            # No Playwright socket proxy. Egress isolation is a prerequisite
            # attested by the host; passive socket metadata isn't a firewall.
            return ctx

        def sign_in(context, capture=None):
            login = self.credentials(plan, job)
            if (type(login) is not TestLogin or login.namespace != plan.namespace
                    or not _small_field(login.username, 1, 128)
                    or not _small_field(login.password, 1, 512)):
                raise Refused("TEST_CREDENTIAL_REQUIRED")
            page = context.new_page()
            if capture is not None:
                page.on("websocket", capture.add)
            page.goto(origin + "/", wait_until="domcontentloaded", timeout=limit())
            if not _current_origin(page.url, origin):
                raise Refused("PRIVATE_ORIGIN_DRIFT")
            form = page.locator('form.provider-form[data-provider="basic"]')
            if form.count() != 1 or not form.is_visible():
                raise Refused("NATIVE_BASIC_FORM_REQUIRED")
            form.locator('input[name="username"]').fill(login.username, timeout=limit())
            form.locator('input[name="password"]').fill(login.password, timeout=limit())
            auth = origin + "/auth/password-login"
            with page.expect_response(lambda response: response.url == auth
                                      and response.request.method == "POST", timeout=limit()) as res:
                form.locator('button[type="submit"]').click(timeout=limit())
            if res.value.status != 200:
                raise Refused("TEST_BASIC_REFUSED")
            form.wait_for(state="hidden", timeout=limit())
            if not _current_origin(page.url, origin):
                raise Refused("PRIVATE_ORIGIN_DRIFT")
            return page

        def visible_release(page, because, original):
            if (type(because) is not VisibleContract
                    or not _small_field(because.receipt_label, 1, 200)
                    or type(because.citation_labels) is not tuple
                    or not 1 <= len(because.citation_labels) <= 24
                    or any(not _small_field(t, 1, 600) for t in because.citation_labels)):
                return False
            # Reuse the exact stage-73 M05 renderer's three stable sections.
            # Don't evaluate the document's text as code or hash a screenshot.
            result = page.locator('section[aria-label="Résultat archivé"]')
            rec = page.locator('section[aria-label="Reçu d’origine"]')
            refs = page.locator('nav[aria-label="Citations de la demande d’origine"]')
            if any(section.count() != 1 or not section.is_visible() for section in (result, rec, refs)):
                return False
            heading = result.get_by_role("heading", name="Tests consignés pour git.source", exact=True)
            label = rec.get_by_text(because.receipt_label, exact=True)
            full = rec.locator("details")
            if (heading.count() != 1 or not heading.is_visible()
                    or label.count() != 1 or not label.is_visible() or full.count() != 1
                    or original.receipt not in (full.text_content(timeout=limit()) or "")):
                return False
            anchors = refs.locator('a[href^="#jarvis-reference-"]')
            if anchors.count() != len(because.citation_labels):
                return False
            for locator, expected in zip(anchors.all(), because.citation_labels, strict=True):
                if not locator.is_visible() or locator.inner_text(timeout=limit()).strip() != expected:
                    return False
            return True

        with sync_playwright() as pw:
            dns = urlsplit(origin).hostname
            mapping = f"MAP {dns} 127.0.0.1:{arm.loopback_port}, MAP * ~NOTFOUND"
            # Preserve the isolated app Host/SNI and real certificate checks.
            # The separately attested host namespace (not this flag) enforces
            # no egress. This is a private process mapping only, not a DNS edit.
            flags = {"headless": True, "chromium_sandbox": True,
                     "args": ["--no-proxy-server", "--disable-background-networking",
                              "--host-resolver-rules=" + mapping], "timeout": limit()}
            if self.executable is not None:
                flags["executable_path"] = self.executable
            browser = pw.chromium.launch(**flags)
            try:
                a = new_context(browser)
                try:
                    page_a = sign_in(a, a_witness)
                    frame = page_a.locator('[data-slot="composer-root"]:visible')
                    composer = frame.locator('[data-slot="composer-rich-input"][role="textbox"][contenteditable="true"]')
                    composer.wait_for(state="visible", timeout=limit())
                    if (frame.count() != 1 or composer.count() != 1
                            or len(a_witness.sockets) != 1 or a_witness.unknown):
                        raise Refused("NATIVE_WEBAPP_COMPOSER_OR_SOCKET_REQUIRED")
                    # An ordinary focus gesture proves the real composer is actionable,
                    # not merely visible underneath the provider's old modal.
                    composer.click(timeout=limit())
                    composer.fill(_FIXED_PROMPT, timeout=limit())
                    # The stock empty composer can show a voice action instead of
                    # Send. Wait for the real, payload-enabled form button only now.
                    submit = frame.locator('button[type="submit"]:visible:enabled')
                    submit.wait_for(state="visible", timeout=limit())
                    if (submit.count() != 1 or len(a_witness.sockets) != 1 or a_witness.unknown
                            or a_witness.mode_identity is None
                            or a_witness.mode_identity[0] != id(a_witness.sockets[0])):
                        raise Refused("NATIVE_WEBAPP_SUBMIT_OR_SOCKET_REQUIRED")
                    socket = a_witness.sockets[0]
                    send_timeout = limit()
                    with socket.expect_event("framereceived",
                                             lambda data: a_witness.received(socket, data) is not None,
                                             timeout=send_timeout) as response:
                        before_submit()  # durable reservation, never a proof of an effect.
                        a_witness.enqueued = True
                        submit.click(timeout=send_timeout)  # exactly one native send gesture
                    browser_ack = a_witness.received(socket, response.value)
                    if type(browser_ack) is not NativeAck or not browser_ack.admissible():
                        raise Refused("BROWSER_NATIVE_ACK_NOT_VERIFIED")
                    if len(a_witness.pending) != 1 or len(a_witness.sockets) != 1 or a_witness.unknown:
                        raise Refused("BROWSER_NATIVE_ACK_AMBIGUOUS")
                finally:
                    # Close immediately at the observed acknowledgment, not
                    # after a second probe or document settlement.
                    a.close()
                a_closed = page_a.is_closed()
                if not a_closed or len(a_witness.pending) != 1 or a_witness.unknown:
                    raise Refused("A_CONTEXT_CLOSE_UNVERIFIED")
                if self.observer.confirm_native_ack(plan, job, arm, browser_ack=browser_ack,
                                                    deadline=deadline) is not True:
                    raise Refused("ORIGINAL_NATIVE_ACK_NOT_VERIFIED")
                if job.scenario == ACK_SCENARIO:
                    return browser_ack  # A-only milestone, not a document result or J1.
                # No wait before close to manufacture a causal signal.
                # This distinct observer only reads the original settlement.
                accepted, snapshot_a, expected_display = self.observer.observe_original_settled(
                    plan, job, arm, browser_ack=browser_ack, deadline=deadline)
                if (not _sourced_target(accepted) or accepted.admission_id != browser_ack.admission_id
                        or accepted.session_id != browser_ack.session_id or type(snapshot_a) is not Snapshot):
                    raise Refused("ORIGINAL_STORE_RESULT_NOT_VERIFIED")

                b = new_context(browser)
                try:
                    page_b = sign_in(b)  # before following A's hash route
                    page_b.goto(origin + accepted.conversation_href, timeout=limit(),
                                wait_until="domcontentloaded")
                    if not _current_origin(page_b.url, origin):
                        raise Refused("PRIVATE_ORIGIN_DRIFT")
                    link = page_b.get_by_role("link", name="Ouvrir cette demande", exact=True)
                    link.first.wait_for(state="visible", timeout=limit())
                    expected = origin + accepted.archive_href
                    exact = [x for x in link.all() if urljoin(origin + "/", x.get_attribute("href") or "") == expected]
                    if len(exact) != 1:
                        raise Refused("NOT_THE_ORIGINAL_LINK")
                    target = exact[0].get_attribute("target")
                    status = None
                    with b.expect_event("response", lambda r: r.url == expected and r.request.method == "GET",
                                        timeout=limit()) as read:
                        if target == "_blank":
                            with page_b.expect_popup(timeout=limit()) as popup:
                                exact[0].click(timeout=limit())
                            viewer = popup.value
                        elif target is None or target in ("", "_self"):
                            exact[0].click(timeout=limit())
                            viewer = page_b
                        else:
                            raise Refused("UNEXPECTED_LINK_TARGET")
                    status = read.value.status
                    viewer.wait_for_url(expected, timeout=limit())
                    dom_seen = status == 200 and visible_release(viewer, expected_display, snapshot_a)
                    # Current B right + fresh auth attempt, physical delivery,
                    # original binding and admission-scoped counters come from
                    # the admitted same-request observer, never HTTP 200 alone.
                    result = self.observer.observe_b_delivery(
                        plan, job, arm, accepted, snapshot_a, a_closed=a_closed,
                        status=status, captured_exact_view=dom_seen, deadline=deadline)
                    if (type(result) is not Journey
                            or (result.b_delivery_observed is True and not dom_seen
                                and result.current_b_right is not False)):
                        raise Refused("B_OBSERVATION_UNBOUND")
                    # An independently linked no-right delivery is an adverse
                    # fact, not a physical-view PASS and never hidden by DOM.
                    return result
                finally:
                    b.close()
            finally:
                browser.close()
