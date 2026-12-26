"""B197 test-first acceptance suite: standalone long-context measurement checker.

Contract under test (DEV_CANDIDATE_ONLY, consumer M06):
- actual token counts only from an exact pinned tokenizer identity/version/hash plus a
  verified measurement record over the supplied fixture bytes; otherwise bytes/words/chars
  only and tokens UNKNOWN;
- reject mismatched tokenizer/source/order/rights, byte-derived fake-32k claims,
  incomplete metadata, unknown or stale entries;
- require a controlled middle/edge pair per pair_id and non-compensatory current rights;
- forbid hidden-oracle or expected-label content and any model execution;
- never emit product qualification: B196 acceptance is a separate later step, no actual
  32k quality claim, no E16 or legacy replay.

Fixtures are synthetic local inputs only.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch

import long_context_measurement_acceptance as lcma


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


RIGHTS_ID = "synthetic-local-only"
RIGHTS_GENERATION = lcma.CURRENT_RIGHTS[RIGHTS_ID]["generation"]
GRANTED = {"measurement_use": True, "public_report": True, "model_execution": False}
TOKENIZER_ID = "synth-wordtok"

MID_TEXT = "mid word " * 300
EDGE_TEXT = "edge word longer " * 1500
MID_BYTES = MID_TEXT.encode("utf-8")
EDGE_BYTES = EDGE_TEXT.encode("utf-8")
# Chosen so tokens != bytes and tokens * 4 != bytes for each fixture.
MID_TOKENS = 600
EDGE_TOKENS = 7000


def current_tokenizer_pin() -> dict:
    pin = lcma.PINNED_TOKENIZERS[TOKENIZER_ID]
    return {"id": TOKENIZER_ID, "version": pin["version"], "sha256": pin["sha256"],
            "generation": pin["generation"]}


def make_entry(entry_id: str, role: str, index: int, pair_id: str, name: str,
               data: bytes, tokens: int) -> dict:
    text = data.decode("utf-8")
    tokenizer = current_tokenizer_pin()
    input_sha = sha256_hex(data)
    measurement = {"input_sha256": input_sha, "tokens": tokens,
                   "generation": tokenizer["generation"]}
    measurement["record_sha256"] = lcma.measurement_record_sha256(
        input_sha, tokens, tokenizer["generation"], tokenizer)
    return {
        "entry_id": entry_id,
        "pair": {"pair_id": pair_id, "pair_generation": 1, "role": role, "index": index},
        "fixture": {"name": name, "source_sha256": input_sha, "bytes": len(data),
                    "words": len(text.split()), "chars": len(text)},
        "token_claim": {"derivation": "pinned_tokenizer_measurement", "tokens": tokens,
                        "tokenizer": tokenizer, "measurement": measurement},
        "rights": {"rights_id": RIGHTS_ID, "generation": RIGHTS_GENERATION,
                   "granted": dict(GRANTED)},
    }


def make_fixtures() -> dict:
    return {"lc-mid.txt": MID_BYTES, "lc-edge.txt": EDGE_BYTES}


def base_manifest() -> dict:
    return {
        "schema": lcma.MANIFEST_SCHEMA,
        "manifest_id": "manifest-synth-1",
        "entries": [
            make_entry("e-mid", "mid", 0, "pair-1", "lc-mid.txt", MID_BYTES, MID_TOKENS),
            make_entry("e-edge", "edge", 1, "pair-1", "lc-edge.txt", EDGE_BYTES, EDGE_TOKENS),
        ],
    }


class CheckerCase(unittest.TestCase):
    def setUp(self):
        self.manifest = base_manifest()

    def check(self, manifest, fixtures=None, **kwargs):
        return lcma.verify_manifest(manifest, make_fixtures() if fixtures is None else fixtures, **kwargs)

    def mutated(self, mutator):
        manifest = copy.deepcopy(self.manifest)
        fixtures = make_fixtures()
        mutator(manifest, fixtures)
        return manifest, fixtures

    def entry(self, manifest, which="mid"):
        return next(e for e in manifest["entries"] if e["entry_id"] == f"e-{which}")

    def assert_rejected(self, manifest, fixtures=None, reason=None):
        result = self.check(manifest, fixtures)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn(reason, result["reasons"])
        self.assertEqual(result["pairs"], [])
        self.assertFalse(result["qualified"])
        self.assertEqual(result["scope"], "DEV_CANDIDATE_ONLY")
        return result


class HappyPathTests(CheckerCase):
    def test_controlled_pair_passes_with_verified_tokens(self):
        result = self.check(self.manifest)
        self.assertTrue(result["ok"], result["reasons"])
        self.assertEqual(result["status"], "CANDIDATE_CHECK_PASS")
        self.assertEqual(result["reasons"], [])
        self.assertEqual(len(result["pairs"]), 1)
        pair = result["pairs"][0]
        self.assertEqual(pair["pair_id"], "pair-1")
        self.assertEqual(pair["pair_generation"], 1)
        self.assertEqual([e["role"] for e in pair["entries"]], ["mid", "edge"])
        mid, edge = pair["entries"]
        self.assertEqual(mid["token_status"], "VERIFIED_MEASURED")
        self.assertEqual(mid["tokens"], MID_TOKENS)
        self.assertEqual(edge["token_status"], "VERIFIED_MEASURED")
        self.assertEqual(edge["tokens"], EDGE_TOKENS)

    def test_bytes_words_chars_are_independently_recomputed(self):
        result = self.check(self.manifest)
        mid = result["pairs"][0]["entries"][0]
        self.assertEqual(mid["bytes"], len(MID_BYTES))
        self.assertEqual(mid["words"], len(MID_TEXT.split()))
        self.assertEqual(mid["chars"], len(MID_TEXT))
        self.assertEqual(mid["fixture"], "lc-mid.txt")

    def test_second_pair_also_accepted(self):
        def add_pair2(manifest, fixtures):
            fixtures["lc2-mid.txt"] = MID_BYTES
            fixtures["lc2-edge.txt"] = EDGE_BYTES
            manifest["entries"].append(make_entry("e2-mid", "mid", 0, "pair-2", "lc2-mid.txt", MID_BYTES, 601))
            manifest["entries"].append(make_entry("e2-edge", "edge", 1, "pair-2", "lc2-edge.txt", EDGE_BYTES, 7001))

        manifest, fixtures = self.mutated(add_pair2)
        result = self.check(manifest, fixtures)
        self.assertTrue(result["ok"], result["reasons"])
        self.assertEqual([p["pair_id"] for p in result["pairs"]], ["pair-1", "pair-2"])
        self.assertTrue(all(p["entries"][0]["role"] == "mid" and p["entries"][1]["role"] == "edge"
                            for p in result["pairs"]))

    def test_tokens_unknown_when_honestly_declared(self):
        def honest(manifest, fixtures):
            claim = self.entry(manifest, "edge")["token_claim"]
            claim["derivation"] = "unknown"
            claim["tokens"] = None
            claim["tokenizer"] = None
            claim["measurement"] = None

        manifest, fixtures = self.mutated(honest)
        result = self.check(manifest, fixtures)
        self.assertTrue(result["ok"], result["reasons"])
        mid, edge = result["pairs"][0]["entries"]
        self.assertEqual(mid["token_status"], "VERIFIED_MEASURED")
        self.assertEqual(edge["token_status"], "UNKNOWN")
        self.assertIsNone(edge["tokens"])
        # Bytes/words/chars are still measured for the unknown-token entry.
        self.assertEqual(edge["bytes"], len(EDGE_BYTES))
        self.assertEqual(edge["words"], len(EDGE_TEXT.split()))
        self.assertEqual(edge["chars"], len(EDGE_TEXT))


class TokenProvenanceTests(CheckerCase):
    def mutate_entry(self, fn):
        def apply(manifest, fixtures):
            fn(self.entry(manifest, "mid"))
        return self.mutated(apply)

    def test_unknown_tokenizer_id_rejected(self):
        def wrong(entry):
            entry["token_claim"]["tokenizer"]["id"] = "not-pinned-anywhere"
        self.assert_rejected(*self.mutate_entry(wrong), reason="TOKENIZER_UNKNOWN")

    def test_tokenizer_version_mismatch_rejected(self):
        def wrong(entry):
            entry["token_claim"]["tokenizer"]["version"] = "9.9.9"
        self.assert_rejected(*self.mutate_entry(wrong), reason="TOKENIZER_PIN_MISMATCH")

    def test_tokenizer_hash_mismatch_rejected(self):
        def wrong(entry):
            entry["token_claim"]["tokenizer"]["sha256"] = "0" * 64
        self.assert_rejected(*self.mutate_entry(wrong), reason="TOKENIZER_PIN_MISMATCH")

    def test_stale_tokenizer_generation_rejected(self):
        def stale(entry):
            pin = lcma.PINNED_TOKENIZERS[TOKENIZER_ID]
            entry["token_claim"]["tokenizer"]["generation"] = pin["generation"] - 1
            # keep the record internally valid so only staleness can reject
            claim = entry["token_claim"]
            claim["measurement"]["generation"] = pin["generation"] - 1
            claim["measurement"]["record_sha256"] = lcma.measurement_record_sha256(
                claim["measurement"]["input_sha256"], claim["measurement"]["tokens"],
                pin["generation"] - 1, claim["tokenizer"])
        self.assert_rejected(*self.mutate_entry(stale), reason="TOKENIZER_STALE")

    def test_stale_measurement_generation_rejected(self):
        def stale(entry):
            pin = lcma.PINNED_TOKENIZERS[TOKENIZER_ID]
            entry["token_claim"]["measurement"]["generation"] = pin["generation"] - 1
        self.assert_rejected(*self.mutate_entry(stale), reason="MEASUREMENT_STALE")

    def test_tampered_measurement_record_rejected(self):
        def tamper(entry):
            entry["token_claim"]["measurement"]["record_sha256"] = "1" * 64
        self.assert_rejected(*self.mutate_entry(tamper), reason="MEASUREMENT_RECORD_INVALID")

    def test_measurement_over_other_input_rejected(self):
        def rewire(entry):
            claim = entry["token_claim"]
            claim["measurement"]["input_sha256"] = sha256_hex(b"some other bytes")
        self.assert_rejected(*self.mutate_entry(rewire), reason="MEASUREMENT_INPUT_MISMATCH")

    def test_claimed_count_diverging_from_measurement_rejected(self):
        def drift(entry):
            entry["token_claim"]["tokens"] = MID_TOKENS + 1
        self.assert_rejected(*self.mutate_entry(drift), reason="TOKEN_COUNT_MISMATCH")

    def test_measurement_silently_edited_rejected(self):
        def edit(entry):
            entry["token_claim"]["measurement"]["tokens"] = MID_TOKENS + 1
        self.assert_rejected(*self.mutate_entry(edit), reason="MEASUREMENT_RECORD_INVALID")

    def test_fake32k_tokens_equal_to_bytes_rejected(self):
        fake = b"z" * 32768
        def swap(manifest, fixtures):
            fixtures["lc-fake.txt"] = fake
            edge = self.entry(manifest, "edge")
            text = fake.decode("utf-8")
            input_sha = sha256_hex(fake)
            tokenizer = current_tokenizer_pin()
            measurement = {"input_sha256": input_sha, "tokens": 32768, "generation": tokenizer["generation"]}
            measurement["record_sha256"] = lcma.measurement_record_sha256(
                input_sha, 32768, tokenizer["generation"], tokenizer)
            edge["fixture"] = {"name": "lc-fake.txt", "source_sha256": input_sha,
                               "bytes": len(fake), "words": len(text.split()), "chars": len(text)}
            edge["token_claim"] = {"derivation": "pinned_tokenizer_measurement",
                                   "tokens": 32768, "tokenizer": tokenizer, "measurement": measurement}
        self.assert_rejected(*self.mutated(swap), reason="FAKE_32K_FROM_BYTES")

    def test_fake32k_bytes_over_four_rejected(self):
        fake = b"q" * 131072
        def swap(manifest, fixtures):
            fixtures["lc-fake.txt"] = fake
            edge = self.entry(manifest, "edge")
            input_sha = sha256_hex(fake)
            tokenizer = current_tokenizer_pin()
            measurement = {"input_sha256": input_sha, "tokens": 32768, "generation": tokenizer["generation"]}
            measurement["record_sha256"] = lcma.measurement_record_sha256(
                input_sha, 32768, tokenizer["generation"], tokenizer)
            edge["fixture"] = {"name": "lc-fake.txt", "source_sha256": input_sha,
                               "bytes": len(fake), "words": 1, "chars": len(fake)}
            edge["token_claim"] = {"derivation": "pinned_tokenizer_measurement",
                                   "tokens": 32768, "tokenizer": tokenizer, "measurement": measurement}
        self.assert_rejected(*self.mutated(swap), reason="FAKE_32K_FROM_BYTES")

    def test_numeric_tokens_without_provenance_rejected(self):
        def smuggle(manifest, fixtures):
            claim = self.entry(manifest, "edge")["token_claim"]
            claim["derivation"] = "unknown"
            # numeric count kept although no measurement record is declared
            claim["tokenizer"] = None
            claim["measurement"] = None
        self.assert_rejected(*self.mutated(smuggle), reason="TOKENS_WITHOUT_PROVENANCE")

    def test_injected_empty_registry_rejects_token_count(self):
        result = self.check(self.manifest, tokenizers={})
        self.assertIn("TOKENIZER_UNKNOWN", result["reasons"])


class SourceOrderRightsTests(CheckerCase):
    def test_provided_bytes_differing_from_source_hash_rejected(self):
        fixtures = make_fixtures()
        fixtures["lc-mid.txt"] = MID_BYTES + b"x"
        self.assert_rejected(copy.deepcopy(self.manifest), fixtures, "SOURCE_MISMATCH")

    def test_declared_source_hash_altered_rejected(self):
        def alter(manifest, fixtures):
            self.entry(manifest, "mid")["fixture"]["source_sha256"] = "a" * 64
        self.assert_rejected(*self.mutated(alter), reason="SOURCE_MISMATCH")

    def test_missing_fixture_input_rejected(self):
        fixtures = make_fixtures()
        del fixtures["lc-edge.txt"]
        self.assert_rejected(copy.deepcopy(self.manifest), fixtures, "SOURCE_UNAVAILABLE")

    def test_lie_in_word_count_rejected(self):
        def lie(manifest, fixtures):
            self.entry(manifest, "mid")["fixture"]["words"] += 5
        self.assert_rejected(*self.mutated(lie), reason="METADATA_MISMATCH")

    def test_missing_pair_member_rejected(self):
        def drop(manifest, fixtures):
            manifest["entries"] = [e for e in manifest["entries"] if e["entry_id"] != "e-edge"]
        self.assert_rejected(*self.mutated(drop), reason="PAIR_INCOMPLETE")

    def test_split_pair_ids_rejected(self):
        def split(manifest, fixtures):
            self.entry(manifest, "edge")["pair"]["pair_id"] = "pair-orphan"
        self.assert_rejected(*self.mutated(split), reason="PAIR_INCOMPLETE")

    def test_two_middles_rejected(self):
        def recast(manifest, fixtures):
            self.entry(manifest, "edge")["pair"]["role"] = "mid"
        manifest, fixtures = self.mutated(recast)
        result = self.assert_rejected(manifest, fixtures, "PAIR_ROLE_CONFLICT")
        self.assertIn("PAIR_INCOMPLETE", result["reasons"])

    def test_edge_before_middle_rejected(self):
        def invert(manifest, fixtures):
            self.entry(manifest, "mid")["pair"]["index"] = 5
        self.assert_rejected(*self.mutated(invert), reason="PAIR_ORDER_MISMATCH")

    def test_equal_indices_rejected(self):
        def equal(manifest, fixtures):
            self.entry(manifest, "mid")["pair"]["index"] = 1
        self.assert_rejected(*self.mutated(equal), reason="PAIR_ORDER_MISMATCH")

    def test_pair_generation_split_uncontrolled_rejected(self):
        def drift(manifest, fixtures):
            self.entry(manifest, "edge")["pair"]["pair_generation"] = 2
        self.assert_rejected(*self.mutated(drift), reason="PAIR_UNCONTROLLED")

    def test_duplicate_entry_ids_rejected(self):
        def dup(manifest, fixtures):
            self.entry(manifest, "edge")["entry_id"] = "e-mid"
        self.assert_rejected(*self.mutated(dup), reason="DUPLICATE_ENTRY")

    def test_unknown_rights_id_rejected(self):
        def unknown(manifest, fixtures):
            self.entry(manifest, "mid")["rights"]["rights_id"] = "unknown-rights"
        self.assert_rejected(*self.mutated(unknown), reason="RIGHTS_UNKNOWN")

    def test_stale_rights_generation_rejected(self):
        def stale(manifest, fixtures):
            self.entry(manifest, "mid")["rights"]["generation"] = RIGHTS_GENERATION - 1
        self.assert_rejected(*self.mutated(stale), reason="RIGHTS_STALE")

    def test_rights_are_noncompensatory(self):
        # Two of three current rights hold; the surplus valid rights must not
        # compensate the single missing/false right.
        def partial(manifest, fixtures):
            self.entry(manifest, "mid")["rights"]["granted"] = {
                "measurement_use": False, "public_report": True, "model_execution": False}
        self.assert_rejected(*self.mutated(partial), reason="RIGHTS_MISMATCH")

    def test_overclaimed_execution_right_rejected(self):
        def over(manifest, fixtures):
            self.entry(manifest, "mid")["rights"]["granted"] = {
                "measurement_use": True, "public_report": True, "model_execution": True}
        self.assert_rejected(*self.mutated(over), reason="RIGHTS_OVERCLAIM")

    def test_missing_granted_field_rejected(self):
        def drop(manifest, fixtures):
            del self.entry(manifest, "mid")["rights"]["granted"]["public_report"]
        self.assert_rejected(*self.mutated(drop), reason="RIGHTS_MISMATCH")

    def test_extra_granted_field_rejected(self):
        def add(manifest, fixtures):
            self.entry(manifest, "mid")["rights"]["granted"]["bonus"] = True
        self.assert_rejected(*self.mutated(add), reason="RIGHTS_MISMATCH")

    def test_injected_empty_rights_registry_rejects(self):
        result = self.check(self.manifest, rights={})
        self.assertIn("RIGHTS_UNKNOWN", result["reasons"])


class MetadataCompletenessTests(CheckerCase):
    def test_unknown_schema_rejected(self):
        def wrong(manifest, fixtures):
            manifest["schema"] = "jarvis.m06.longctx.public_manifest/99"
        self.assert_rejected(*self.mutated(wrong), reason="UNKNOWN_SCHEMA")

    def test_missing_manifest_id_rejected(self):
        def drop(manifest, fixtures):
            del manifest["manifest_id"]
        self.assert_rejected(*self.mutated(drop), reason="INCOMPLETE_METADATA")

    def test_empty_entries_rejected(self):
        def clear(manifest, fixtures):
            manifest["entries"] = []
        self.assert_rejected(*self.mutated(clear), reason="PAIR_INCOMPLETE")

    def test_missing_fixture_block_rejected(self):
        def drop(manifest, fixtures):
            del self.entry(manifest, "mid")["fixture"]["bytes"]
        self.assert_rejected(*self.mutated(drop), reason="INCOMPLETE_METADATA")

    def test_missing_rights_block_rejected(self):
        def drop(manifest, fixtures):
            del self.entry(manifest, "mid")["rights"]
        self.assert_rejected(*self.mutated(drop), reason="INCOMPLETE_METADATA")

    def test_missing_derivation_rejected(self):
        def drop(manifest, fixtures):
            del self.entry(manifest, "mid")["token_claim"]["derivation"]
        self.assert_rejected(*self.mutated(drop), reason="INCOMPLETE_METADATA")

    def test_measured_claim_without_tokenizer_rejected(self):
        def drop(manifest, fixtures):
            self.entry(manifest, "mid")["token_claim"]["tokenizer"] = None
        self.assert_rejected(*self.mutated(drop), reason="INCOMPLETE_METADATA")

    def test_measured_claim_without_measurement_rejected(self):
        def drop(manifest, fixtures):
            self.entry(manifest, "mid")["token_claim"]["measurement"] = None
        self.assert_rejected(*self.mutated(drop), reason="INCOMPLETE_METADATA")


class NoHiddenOracleTests(CheckerCase):
    def test_expected_label_key_rejected(self):
        def smuggle(manifest, fixtures):
            self.entry(manifest, "mid")["expected_tokens"] = 600
        self.assert_rejected(*self.mutated(smuggle), reason="FORBIDDEN_KEY")

    def test_oracle_reference_key_rejected(self):
        def smuggle(manifest, fixtures):
            manifest["oracle_sha256"] = "0" * 64
        self.assert_rejected(*self.mutated(smuggle), reason="FORBIDDEN_KEY")

    def test_self_declared_verdict_rejected(self):
        def smuggle(manifest, fixtures):
            self.entry(manifest, "mid")["verdict"] = "PASS"
        self.assert_rejected(*self.mutated(smuggle), reason="FORBIDDEN_KEY")

    def test_result_carries_no_expected_or_oracle_labels(self):
        result = self.check(self.manifest)
        blob = lcma.canonical_json(result).lower()
        for part in ("expected", "oracle", "hidden", "ground_truth", "gold", "verdict"):
            self.assertNotIn(part, blob)


class NoModelExecutionTests(CheckerCase):
    def test_verification_needs_no_network(self):
        with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
            result = self.check(self.manifest)
        self.assertTrue(result["ok"], result["reasons"])

    def test_module_is_pure_deterministic_stdlib(self):
        source = Path(lcma.__file__).read_text(encoding="utf-8")
        self.assertIsNone(re.search(
            r"\b(?:import|from)\s+(?:socket|subprocess|urllib|http|ftplib|smtplib|random|time|datetime|requests)\b",
            source))
        for forbidden in ("eval(", "exec(", "__import__", "open("):
            self.assertNotIn(forbidden, source)


class VerdictShapeTests(CheckerCase):
    def test_result_is_deterministic_and_order_independent(self):
        first = self.check(self.manifest)
        manifest = copy.deepcopy(self.manifest)
        manifest["entries"].reverse()
        second = self.check(manifest)
        self.assertEqual(lcma.canonical_json(first), lcma.canonical_json(second))
        body = {key: value for key, value in second.items() if key != "result_sha256"}
        self.assertEqual(sha256_hex(lcma.canonical_json(body).encode("ascii")),
                         second["result_sha256"])
        self.assertEqual(first["result_sha256"], second["result_sha256"])

    def test_result_json_serializable(self):
        json.dumps(self.check(self.manifest))

    def test_no_product_qualification_or_replay_claims(self):
        result = self.check(self.manifest)
        self.assertFalse(result["qualified"])
        self.assertEqual(result["scope"], "DEV_CANDIDATE_ONLY")
        self.assertEqual(result["e16_replay"], "NOT_EXECUTED")
        self.assertEqual(result["model_execution"], "NOT_PERFORMED")
        self.assertEqual(result["quality_claim"], "NONE")
        self.assertEqual(result["product_acceptance"],
                         "B196_NOT_IN_SCOPE_SEPARATE_ACCEPTANCE_REQUIRED")

    def test_rejected_result_withholds_measurements(self):
        manifest, fixtures = self.mutated(
            lambda m, f: m["entries"][1]["pair"].__setitem__("role", "mid"))
        result = self.check(manifest, fixtures)
        self.assertFalse(result["ok"])
        self.assertEqual(result["pairs"], [])
        self.assertTrue(result["reasons"])
        self.assertEqual(result["reasons"], sorted(set(result["reasons"])))


if __name__ == "__main__":
    unittest.main()
