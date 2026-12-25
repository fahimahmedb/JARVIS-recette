"""Synthetic offline voice-mode checks for the Firefox recipe perimeter.

The stock composer can show a voice action while empty and the native gateway
can answer a prompt with ``voice_stopped`` instead of an admission ACK. These
tests exercise the existing recipe guards without launching a browser, opening
a socket, touching credentials or sending anything.
"""
from __future__ import annotations

import ast
import inspect
import json
from pathlib import Path
import sys
import textwrap
import unittest


STAGE = Path(__file__).resolve().parents[1] / "recipe" / "firefox" / "stage"
if str(STAGE) not in sys.path:
    sys.path.insert(0, str(STAGE))

import recipe_browser  # noqa: E402
import recipe_runner  # noqa: E402


ORIGIN = "https://app.offline.ts.net"
PROFILE = "dist-webapp-750c"
UI_PROFILE = "ui-profile"
SESSION = "session-voice-1"
SUBMISSION = "submission-voice-1"
ADMISSION = "a" * 32


def rpc_frame(req_id, result=None, *, method=None, params=None, error=None):
    msg = {"jsonrpc": "2.0", "id": req_id}
    if method is not None:
        msg["method"] = method
        msg["params"] = params
    if error is not None:
        msg["error"] = error
    if result is not None:
        msg["result"] = result
    return json.dumps(msg)


class VoiceModeObserverTests(unittest.TestCase):
    def setUp(self):
        self.sock = object()
        self.observer = recipe_browser.BrowserAObserver(ORIGIN, PROFILE, UI_PROFILE)
        self.observer.enqueued = True
        self._describe()
        self._create()
        self._submit()

    def _describe(self):
        obs, sock = self.observer, self.sock
        obs._sent(sock, rpc_frame(1, method="runtime.describe", params={}))
        obs._bootstrap_reply(sock, rpc_frame(1, result={
            "capabilities": ["jarvis-documentary-chat-v1"],
            "authority_epoch": 7,
            "instance_id": "instance-1",
            "profile_id": PROFILE,
        }))

    def _create(self):
        obs, sock = self.observer, self.sock
        obs._sent(sock, rpc_frame(2, method="session.create", params={
            "request_id": "request-1",
            "source": "gui",
        }))
        obs._bootstrap_reply(sock, rpc_frame(2, result={
            "authority_epoch": 7,
            "session_id": SESSION,
            "stored_session_id": SESSION,
            "info": {
                "source": "gui",
                "model": None,
                "profile_id": PROFILE,
                "profile_name": UI_PROFILE,
            },
        }))

    def _submit(self):
        self.observer._sent(self.sock, rpc_frame(3, method="prompt.submit", params={
            "session_id": SESSION,
            "submission_id": SUBMISSION,
            "text": recipe_browser._FIXED_PROMPT,
        }))

    def _ack_result(self, **extra):
        result = {
            "authority_epoch": 7,
            "admission_id": ADMISSION,
            "sequence": 1,
            "status": "queued",
            "outcome": None,
            "ref": {"session_id": SESSION, "profile_id": PROFILE},
        }
        result.update(extra)
        return result

    def test_voice_stopped_result_is_never_admitted_as_native_ack(self):
        frame = rpc_frame(3, result=self._ack_result(voice_stopped=True))
        self.assertIsNone(self.observer.received(self.sock, frame))
        self.assertEqual(len(self.observer.pending), 1)
        self.assertFalse(self.observer.unknown)

    def test_forwarded_result_is_never_admitted_as_native_ack(self):
        frame = rpc_frame(3, result=self._ack_result(forwarded=True))
        self.assertIsNone(self.observer.received(self.sock, frame))
        self.assertEqual(len(self.observer.pending), 1)
        self.assertFalse(self.observer.unknown)

    def test_plain_native_ack_remains_admissible_without_voice_flags(self):
        frame = rpc_frame(3, result=self._ack_result())
        ack = self.observer.received(self.sock, frame)
        self.assertIs(type(ack), recipe_runner.NativeAck)
        self.assertTrue(ack.admissible())
        self.assertEqual(ack.admission_id, ADMISSION)
        self.assertEqual(ack.session_id, SESSION)
        self.assertEqual(ack.submission_id, SUBMISSION)

    def test_voice_action_is_not_a_submit_selector_in_driver_source(self):
        source = textwrap.dedent(inspect.getsource(
            recipe_browser.NativeBrowserDriver.exercise))
        tree = ast.parse(source)
        strings = [
            node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
        self.assertIn('button[type="submit"]:visible:enabled', strings)
        self.assertFalse(any(
            token in value.lower()
            for value in strings
            for token in ("voice", "micro", "speech", "audio")
        ))
        self.assertEqual(source.count("submit.click("), 1)
        self.assertLess(
            source.index("composer.fill(_FIXED_PROMPT"),
            source.index("submit = frame.locator"),
        )
        self.assertLess(
            source.index("submit = frame.locator"),
            source.index("submit.click("),
        )

    def test_fixed_prompt_is_stable_documentary_only_text(self):
        prompt = recipe_browser._FIXED_PROMPT
        self.assertIn("git.source", prompt)
        self.assertIn("sans recommander d’action", prompt)
        self.assertFalse(any(ord(c) < 32 or ord(c) == 127 for c in prompt))


class VoiceModeTransportBoundaryTests(unittest.TestCase):
    def test_only_exact_native_ws_queries_are_approved(self):
        self.assertTrue(recipe_browser._approved_native_ws(
            "wss://app.offline.ts.net/api/ws?native_dial=browser", ORIGIN, None))
        self.assertTrue(recipe_browser._approved_native_ws(
            "wss://app.offline.ts.net/api/ws?native_dial=browser&profile=ui-profile",
            ORIGIN, UI_PROFILE))
        rejected = (
            "ws://app.offline.ts.net/api/ws?native_dial=browser",
            "wss://other.offline.ts.net/api/ws?native_dial=browser",
            "wss://app.offline.ts.net/api/ws?native_dial=browser&voice=1",
            "wss://app.offline.ts.net/api/ws?native_dial=browser&native_dial=browser",
            "wss://app.offline.ts.net/api/ws?native_dial=",
            "wss://app.offline.ts.net/api/ws?native_dial=browser#voice",
            "wss://app.offline.ts.net/api/voice?native_dial=browser",
        )
        for url in rejected:
            with self.subTest(url=url):
                self.assertFalse(recipe_browser._approved_native_ws(url, ORIGIN, None))

    def test_other_origins_or_credentials_are_not_current_origin(self):
        self.assertTrue(recipe_browser._current_origin(ORIGIN + "/#/chat", ORIGIN))
        rejected = (
            "https://other.offline.ts.net/#/chat",
            "http://app.offline.ts.net/#/chat",
            "https://user@app.offline.ts.net/#/chat",
            "https://user:pass@app.offline.ts.net/#/chat",
            "not-a-url",
            None,
        )
        for url in rejected:
            with self.subTest(url=url):
                self.assertFalse(recipe_browser._current_origin(url, ORIGIN))

    def test_rpc_parser_ignores_binary_oversized_and_non_rpc_frames(self):
        self.assertEqual(recipe_browser._rpc('{"jsonrpc":"2.0","id":1}'),
                         {"jsonrpc": "2.0", "id": 1})
        for value in (
            b'{"jsonrpc":"2.0"}',
            "not-json",
            "[]",
            '{"jsonrpc":"1.0"}',
            '{"jsonrpc":"2.0","x":"' + "a" * 32768 + '"}',
            None,
        ):
            with self.subTest(value_type=type(value).__name__):
                self.assertIsNone(recipe_browser._rpc(value))

    def test_small_field_rejects_control_characters_and_non_strings(self):
        self.assertTrue(recipe_browser._small_field("abc", 3, 3))
        for value in ("", "a\nb", "a\x7fb", 3, True, None):
            with self.subTest(value=value):
                self.assertFalse(recipe_browser._small_field(value, 1, 10))

    def test_sourced_native_target_requires_matching_session_and_admission(self):
        accepted = recipe_browser.NativeAccepted(
            admission_id=ADMISSION,
            session_id=SESSION,
            conversation_href=f"/#/{SESSION}?profile={UI_PROFILE}",
            archive_href=f"/api/jarvis/private/original/{SESSION}/{ADMISSION}",
        )
        self.assertTrue(recipe_browser._sourced_target(accepted))
        for wrong in (
            recipe_browser.NativeAccepted(
                admission_id="b" * 32,
                session_id=SESSION,
                conversation_href=f"/#/{SESSION}",
                archive_href=f"/api/jarvis/private/original/{SESSION}/{ADMISSION}",
            ),
            recipe_browser.NativeAccepted(
                admission_id=ADMISSION,
                session_id=SESSION,
                conversation_href=f"/#/{SESSION}",
                archive_href=f"/api/jarvis/private/original/other/{ADMISSION}",
            ),
            recipe_browser.NativeAccepted(
                admission_id=ADMISSION,
                session_id=SESSION,
                conversation_href=f"/#/{SESSION}",
                archive_href=f"/api/jarvis/private/original/{SESSION}/{ADMISSION}/extra",
            ),
        ):
            with self.subTest(wrong=wrong):
                self.assertFalse(recipe_browser._sourced_target(wrong))


class NativeAckAndPlanGrammarTests(unittest.TestCase):
    def test_native_ack_grammar_accepts_only_queued_or_completed_terminal(self):
        queued = recipe_runner.NativeAck(ADMISSION, SESSION, SUBMISSION, 1, "queued", None)
        done = recipe_runner.NativeAck(ADMISSION, SESSION, SUBMISSION, 2, "terminal", "completed")
        self.assertTrue(queued.admissible())
        self.assertTrue(done.admissible())
        for bad in (
            recipe_runner.NativeAck(ADMISSION, SESSION, SUBMISSION, 0, "queued", None),
            recipe_runner.NativeAck(ADMISSION, SESSION, SUBMISSION, 1, "terminal", "failed"),
            recipe_runner.NativeAck("A" * 32, SESSION, SUBMISSION, 1, "queued", None),
            recipe_runner.NativeAck(ADMISSION, "bad/session", SUBMISSION, 1, "queued", None),
            recipe_runner.NativeAck(ADMISSION, SESSION, "bad\nid", 1, "queued", None),
            recipe_runner.NativeAck(ADMISSION, SESSION, SUBMISSION, True, "queued", None),
        ):
            with self.subTest(bad=bad):
                self.assertFalse(bad.admissible())

    def test_plan_reader_rejects_tampered_pin_and_accepts_exact_plan(self):
        plan = {
            "schema": "JARVIS-M06-RECIPE/1",
            "namespace": "recette-voice",
            "origin": "https://recette.offline.ts.net",
            "actors": ["M06"],
            "cases": [recipe_runner.ACK_SCENARIO],
            "pins": {
                "hermes": "1" * 40,
                "jarvis": "2" * 40,
                "overlay": "3" * 64,
                "renderer": "4" * 64,
                "chat_config_semantics": "5" * 64,
                "fixture": "6" * 64,
                "driver": "7" * 64,
            },
            "max_pending": 1,
            "runs_per_hour": 1,
            "run_timeout_s": 90,
        }
        raw = recipe_runner.wire(plan)
        parsed = recipe_runner.read_plan(raw, recipe_runner.digest(raw))
        self.assertEqual(parsed.namespace, "recette-voice")
        self.assertEqual(parsed.actors, ("M06",))
        self.assertEqual(parsed.cases, (recipe_runner.ACK_SCENARIO,))
        with self.assertRaises(recipe_runner.Refused):
            recipe_runner.read_plan(raw, "0" * 64)
        tampered = json.loads(raw)
        tampered["max_pending"] = 13
        bad = recipe_runner.wire(tampered)
        with self.assertRaises(recipe_runner.Refused):
            recipe_runner.read_plan(bad, recipe_runner.digest(bad))


if __name__ == "__main__":
    unittest.main()
