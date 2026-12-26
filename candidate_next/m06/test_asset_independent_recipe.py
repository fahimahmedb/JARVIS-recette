"""B82-M06 negative/nominal tests for the asset-independent fixture recipe.

Deterministic, local-only: no engine/model/provider call, no network, no
historical replay of dependency tests. Exact rc, counts, log bytes and source
SHAs are pinned from the frozen candidate base.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import asset_independent_recipe as air

MODULE_PATH = Path(air.__file__).resolve()
MODULE_SHA256 = "724cebcbf4fa0e8488103409599879adddd628707fb3f1d96f5e57915dc805bd"
NOMINAL_RECEIPT_SHA256 = "c884aa68a075f3c60ed6465dc8f091d2fd0240f3de731bc93cc2a6535fb0090a"
NOMINAL_RECEIPT_BYTES = 1252
NOMINAL_RECEIPT_LOG = (
    '{"candidate":{"status":"UNKNOWN_MISSING_CANDIDATE","verified":false},'
    '"counts":{"entries":4,"failures":0,"rejected_expected":2,"verified":2},'
    '"dependency":{"id":"B72-R07-MODALITY-CONSUMER","integration":"UNKNOWN_SOURCE_ABSENT_LOCAL",'
    '"receipt_sha256":"4e3ee82c611c3e65bc71150d36972a18905d7c20796dff51290a87c6cde5709b",'
    '"replay":"NOT_REPLAYED","scope":"LOCAL_INPUT_ONLY_NOT_PRODUCT_Q",'
    '"source_sha256":"2c125c0ca5435e28a4e24e66f260ef44ec68ad8248f7fcf9bc7d9d85b0d40284"},'
    '"entries":[{"modality":"media.video","name":"clip_video.meta",'
    '"outcome":"REJECTED_UNSUPPORTED_MODALITY","scope":"sc.media"},'
    '{"extraction":"PARTIAL","fields":["section","title"],"modality":"document.text",'
    '"name":"doc_alpha.txt","outcome":"VERIFIED","scope":"sc.doc"},'
    '{"modality":"document.text","name":"doc_beta.txt","outcome":"REJECTED_SCOPE_REVOKED",'
    '"scope":"sc.revoked"},{"extraction":"PARTIAL",'
    '"fields":["caption","height","orientation","width"],"modality":"media.metadata",'
    '"name":"media_photo.meta.json","outcome":"VERIFIED","scope":"sc.media"}],'
    '"network":"NOT_USED","product_qualified":false,"provider_calls":0,"rc":0,'
    '"recipe_source_sha256":"' + MODULE_SHA256 + '","schema":"B82-M06-ASSET-INDEPENDENT-RECIPE/1",'
    '"scope":"DEV_CANDIDATE_ONLY"}'
)


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="b82-m06-")
        self.base = Path(self.temp.name)
        self.scratch = self.base / "scratch"

    def tearDown(self):
        self.temp.cleanup()

    def blob(self, **kwargs) -> str:
        return air.run_json(scratch=self.scratch, **kwargs)

    def outcome(self, receipt: dict, name: str) -> str:
        return next(e["outcome"] for e in receipt["entries"] if e["name"] == name)

    def overwrite(self, name: str, data: bytes):
        if not self.scratch.is_dir():
            air.materialize(self.scratch)
        target = self.scratch / name
        os.chmod(target, 0o644)
        target.write_bytes(data)


class RecipeTests(Base):
    def test_source_sha_pin(self):
        self.assertEqual(hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest(), MODULE_SHA256)

    def test_nominal_exact_receipt_log_rc_counts(self):
        log = self.blob()
        self.assertEqual(log, NOMINAL_RECEIPT_LOG)
        self.assertEqual(len(log.encode()), NOMINAL_RECEIPT_BYTES)
        self.assertEqual(hashlib.sha256(log.encode()).hexdigest(), NOMINAL_RECEIPT_SHA256)
        receipt = json.loads(log)
        self.assertEqual(receipt["rc"], 0)
        self.assertEqual(receipt["counts"],
                         {"entries": 4, "verified": 2, "rejected_expected": 2, "failures": 0})
        self.assertEqual(receipt["provider_calls"], 0)
        self.assertFalse(receipt["product_qualified"])

    def test_determinism_across_scratch_roots(self):
        first = self.blob()
        second = air.run_json(scratch=self.base / "other")
        self.assertEqual(first, second)

    def test_no_network_used(self):
        with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
            self.assertEqual(json.loads(self.blob())["rc"], 0)

    def test_frozen_source_drift_same_line_count_refused(self):
        self.overwrite("doc_alpha.txt", b"TITLE: Alpha synthetic report\n"
                                       b"SECTION: Scope linkage nominal!\n"
                                       b"BODY: TOPSECRET-ALPHA-DO-NOT-LEAK\n")
        receipt = json.loads(self.blob(materialize_fixtures=False))
        self.assertEqual(self.outcome(receipt, "doc_alpha.txt"), "FAIL_SOURCE_HASH_MISMATCH")
        self.assertEqual(receipt["rc"], 1)
        self.assertEqual(receipt["counts"],
                         {"entries": 4, "verified": 1, "rejected_expected": 2, "failures": 1})

    def test_oracle_content_mismatch_refused(self):
        # Drift that keeps the pinned digest impossible without changing bytes:
        # instead make the extraction disagree by pointing the scratch at a
        # swapped same-size fixture is not possible; assert the direct guard.
        entry = dict(next(e for e in air.ORACLE if e["name"] == "doc_alpha.txt"))
        entry["expected"] = {"section": "tampered", "title": "Alpha synthetic report"}
        with patch.object(air, "ORACLE", [entry]):
            receipt = json.loads(self.blob())
        self.assertEqual(self.outcome(receipt, "doc_alpha.txt"),
                         "FAIL_EXPECTED_RESULT_MISMATCH")
        self.assertEqual(receipt["rc"], 1)

    def test_revoked_scope_bytes_never_read_and_absent(self):
        log = self.blob()
        for sentinel in ("TOPSECRET-ALPHA-DO-NOT-LEAK", "TOPSECRET-BETA-DO-NOT-LEAK",
                         "TOPSECRET-MEDIA-DO-NOT-LEAK"):
            self.assertNotIn(sentinel, log)
        # Revoked content is never read: replacing it with unreadable garbage changes nothing.
        self.overwrite("doc_beta.txt", b"\x00\x01garbage")
        self.assertEqual(log, self.blob(materialize_fixtures=False))

    def test_revoked_scope_flip_is_unexpected_verified(self):
        receipt = json.loads(self.blob(scopes={"sc.revoked": "active"}))
        self.assertEqual(self.outcome(receipt, "doc_beta.txt"), "FAIL_UNEXPECTED_VERIFIED")
        self.assertEqual(receipt["rc"], 1)
        self.assertEqual(receipt["counts"]["failures"], 1)

    def test_unsupported_modality_never_read(self):
        log = self.blob()
        self.overwrite("clip_video.meta", b"\x00binary-garbage-not-video")
        self.assertEqual(log, self.blob(materialize_fixtures=False))

    def test_partial_extraction_allowlist(self):
        receipt = json.loads(self.blob())
        alpha = next(e for e in receipt["entries"] if e["name"] == "doc_alpha.txt")
        media = next(e for e in receipt["entries"] if e["name"] == "media_photo.meta.json")
        self.assertEqual(alpha["extraction"], "PARTIAL")
        self.assertEqual(alpha["fields"], ["section", "title"])
        self.assertEqual(media["fields"], ["caption", "height", "orientation", "width"])
        self.assertNotIn("BODY", log_fields(receipt))
        self.assertNotIn("private_note", log_fields(receipt))

    def test_symlink_source_refused_without_hang(self):
        air.materialize(self.scratch)
        target = self.scratch / "doc_alpha.txt"
        os.chmod(target, 0o644)
        outside = self.base / "outside.txt"
        outside.write_bytes(air.FIXTURE_BYTES["doc_alpha.txt"])
        os.remove(target)
        target.symlink_to(outside)
        receipt = json.loads(self.blob(materialize_fixtures=False))
        self.assertEqual(self.outcome(receipt, "doc_alpha.txt"), "FAIL_SOURCE_UNAVAILABLE")
        self.assertEqual(receipt["rc"], 1)

    def test_missing_candidate_is_unknown_not_failure(self):
        receipt = json.loads(self.blob(candidate=self.base / "absent_consumer.py"))
        self.assertEqual(receipt["candidate"]["status"], "UNKNOWN_MISSING_CANDIDATE")
        self.assertFalse(receipt["candidate"]["verified"])
        self.assertEqual(receipt["rc"], 0)

    def test_candidate_requires_declared_digest_then_links_local_only(self):
        candidate = self.base / "synthetic_consumer.py"
        candidate.write_bytes(b"X = 1  # synthetic local consumer stub\n")
        sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
        undeclared = json.loads(self.blob(candidate=candidate))
        self.assertEqual(undeclared["candidate"]["status"], "UNKNOWN_SHA_NOT_DECLARED")
        self.assertEqual(undeclared["rc"], 0)
        linked = json.loads(self.blob(candidate=candidate, candidate_sha256=sha,
                                      materialize_fixtures=False))
        self.assertEqual(linked["candidate"]["status"], "LINKED_LOCAL_ONLY")
        self.assertTrue(linked["candidate"]["verified"])
        self.assertNotIn("matches_dependency_pin", linked["candidate"])
        self.assertEqual(linked["rc"], 0)

    def test_candidate_digest_mismatch_is_failure(self):
        candidate = self.base / "synthetic_consumer.py"
        candidate.write_bytes(b"X = 2\n")
        receipt = json.loads(self.blob(candidate=candidate, candidate_sha256="0" * 64))
        self.assertEqual(receipt["candidate"]["status"], "CANDIDATE_DIGEST_MISMATCH")
        self.assertEqual(receipt["rc"], 1)
        self.assertEqual(receipt["counts"]["failures"], 1)

    def test_dependency_receipt_reused_without_replay(self):
        receipt = json.loads(self.blob())
        self.assertEqual(receipt["dependency"]["integration"], "UNKNOWN_SOURCE_ABSENT_LOCAL")
        self.assertEqual(receipt["dependency"]["replay"], "NOT_REPLAYED")
        self.assertEqual(
            receipt["dependency"]["receipt_sha256"],
            "4e3ee82c611c3e65bc71150d36972a18905d7c20796dff51290a87c6cde5709b")

    def test_cli_exact_rc(self):
        code = ("import sys; sys.path.insert(0, %r);"
                "sys.exit(__import__('asset_independent_recipe').main(sys.argv))" % str(MODULE_PATH.parent))
        ok = subprocess.run([sys.executable, "-c", code, "--scratch", str(self.scratch)],
                            capture_output=True, text=True, timeout=30)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["counts"]["failures"], 0)
        empty = subprocess.run(
            [sys.executable, "-c", code, "--scratch", str(self.base / "fresh"), "--validate-only"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(empty.returncode, 1)
        failed = json.loads(empty.stdout)
        self.assertEqual(failed["counts"],
                         {"entries": 4, "verified": 0, "rejected_expected": 2, "failures": 2})

    def test_materialize_never_overwrites(self):
        air.materialize(self.scratch)
        with self.assertRaises(FileExistsError):
            air.materialize(self.scratch)


def log_fields(receipt: dict) -> str:
    return json.dumps([e.get("fields") for e in receipt["entries"]])


if __name__ == "__main__":
    unittest.main()
