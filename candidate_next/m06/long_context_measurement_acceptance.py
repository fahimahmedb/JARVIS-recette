#!/usr/bin/env python3
"""Standalone deterministic checker for M06 long-context public measurement manifests.

B197 DEV candidate consumed later by M06. It independently re-measures a supplied
generated descriptor (the public manifest) against local synthetic fixture bytes:

- bytes, words and chars are always recomputed here, never trusted from the manifest;
- an actual token count is reported only when the descriptor pins the exact tokenizer
  identity/version/hash held in the current pinned registry AND carries a measurement
  record that is internally consistent, current, and taken over the verified input
  digest of the supplied bytes. Otherwise tokens are UNKNOWN, never estimated;
- a token count equal to the byte length or to a quarter of it is a byte-derived
  fake-32k pattern and is rejected, not reported;
- every entry must belong to a controlled middle/edge pair (one of each role, strictly
  ordered indices, one pair generation per pair_id);
- rights are non-compensatory: each required current right is checked individually and
  must match the current registry exactly, so surplus valid rights never offset a
  missing, false or overclaimed one;
- manifests containing hidden-oracle or expected-label keys are refused;
- unknown schema, tokenizer, rights, or any stale generation is refused.

This checker performs no model execution, no network access, no randomness, no clock
read and no E16 or legacy replay. Its output is a deterministic candidate check only:
qualified is always False, no 32k context quality is claimed, and actual B196 product
acceptance is a separate later step owned by the consumer.

Measurement definitions (deterministic): bytes = len(data); text = data decoded UTF-8
strictly; chars = len(text); words = len(text.split()).
"""
from __future__ import annotations

import hashlib
import json

__all__ = [
    "MANIFEST_SCHEMA",
    "CHECKER",
    "SCOPE",
    "PINNED_TOKENIZERS",
    "CURRENT_RIGHTS",
    "canonical_json",
    "sha256_hex",
    "measurement_record_sha256",
    "verify_manifest",
]

MANIFEST_SCHEMA = "jarvis.m06.longctx.public_manifest/1"
CHECKER = "m06-longctx-public-manifest-candidate-v1"
SCOPE = "DEV_CANDIDATE_ONLY"

DERIVATIONS = ("pinned_tokenizer_measurement", "unknown")
ROLES = ("mid", "edge")
# Every right is evaluated individually against the current registry.
REQUIRED_RIGHTS = ("measurement_use", "model_execution", "public_report")
FORBIDDEN_KEY_PARTS = ("answer", "expected", "gold", "ground_truth", "hidden",
                       "label", "oracle", "private", "secret", "verdict")

_HEX_DIGITS = frozenset("0123456789abcdef")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


# Exact pins for the standalone checker. A production pin would be supplied by the
# consumer's pinned registry; the shape and checks are identical.
PINNED_TOKENIZERS = {
    "synth-wordtok": {
        "version": "0.3.1",
        "sha256": sha256_hex(b"synth-wordtok|0.3.1|pinned"),
        "generation": 3,
    },
}

CURRENT_RIGHTS = {
    "synthetic-local-only": {
        "generation": 2,
        "granted": {"measurement_use": True, "public_report": True,
                    "model_execution": False},
    },
}


def measurement_record_sha256(input_sha256: str, tokens: int, generation: int,
                              tokenizer: dict) -> str:
    """Canonical digest binding a measurement to input, count, generation and pin."""
    core = {
        "generation": generation,
        "input_sha256": input_sha256,
        "tokens": tokens,
        "tokenizer_id": tokenizer["id"],
        "tokenizer_sha256": tokenizer["sha256"],
        "tokenizer_version": tokenizer["version"],
    }
    return sha256_hex(canonical_json(core).encode("ascii"))


def _is_int(value) -> bool:
    return type(value) is int


def _is_count(value) -> bool:
    return _is_int(value) and value >= 0


def _is_str(value) -> bool:
    return isinstance(value, str) and value != ""


def _is_hex64(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and _HEX_DIGITS.issuperset(value)


def _is_map(value) -> bool:
    return isinstance(value, dict)


def _scan_forbidden(node, reasons: set) -> None:
    if _is_map(node):
        for key, value in node.items():
            if isinstance(key, str):
                lowered = key.lower()
                if any(part in lowered for part in FORBIDDEN_KEY_PARTS):
                    reasons.add("FORBIDDEN_KEY")
            _scan_forbidden(value, reasons)
    elif isinstance(node, list):
        for item in node:
            _scan_forbidden(item, reasons)


def _entry_shape_ok(entry, reasons: set) -> bool:
    if not _is_map(entry):
        reasons.add("INCOMPLETE_METADATA")
        return False
    ok = _is_str(entry.get("entry_id"))
    pair = entry.get("pair")
    ok = _is_map(pair) and _is_str(pair.get("pair_id")) and _is_int(pair.get("pair_generation")) \
        and pair.get("role") in ROLES and _is_int(pair.get("index")) and ok
    fixture = entry.get("fixture")
    ok = _is_map(fixture) and _is_str(fixture.get("name")) and _is_hex64(fixture.get("source_sha256")) \
        and all(_is_count(fixture.get(field)) for field in ("bytes", "words", "chars")) and ok
    claim = entry.get("token_claim")
    ok = _is_map(claim) and claim.get("derivation") in DERIVATIONS and ok
    if _is_map(claim) and claim.get("derivation") in DERIVATIONS:
        if claim["derivation"] == "pinned_tokenizer_measurement":
            tokenizer = claim.get("tokenizer")
            measurement = claim.get("measurement")
            ok = _is_count(claim.get("tokens")) and claim["tokens"] >= 1 and ok
            ok = _is_map(tokenizer) and _is_str(tokenizer.get("id")) and _is_str(tokenizer.get("version")) \
                and _is_hex64(tokenizer.get("sha256")) and _is_int(tokenizer.get("generation")) and ok
            ok = _is_map(measurement) and _is_hex64(measurement.get("input_sha256")) \
                and _is_count(measurement.get("tokens")) and measurement["tokens"] >= 1 \
                and _is_int(measurement.get("generation")) \
                and _is_hex64(measurement.get("record_sha256")) and ok
        else:
            tokens = claim.get("tokens")
            ok = ("tokens" in claim and "tokenizer" in claim and "measurement" in claim) and ok
            ok = (tokens is None or _is_count(tokens)) and ok
            ok = (claim.get("tokenizer") is None or _is_map(claim.get("tokenizer"))) and ok
            ok = (claim.get("measurement") is None or _is_map(claim.get("measurement"))) and ok
    rights = entry.get("rights")
    ok = _is_map(rights) and _is_str(rights.get("rights_id")) and _is_int(rights.get("generation")) \
        and _is_map(rights.get("granted")) and ok
    if not ok:
        reasons.add("INCOMPLETE_METADATA")
    return ok


def _verify_fixture(fixture: dict, fixtures, reasons: set):
    data = fixtures.get(fixture["name"]) if _is_map(fixtures) else None
    if not isinstance(data, bytes):
        reasons.add("SOURCE_UNAVAILABLE")
        return None
    digest = sha256_hex(data)
    if digest != fixture["source_sha256"]:
        reasons.add("SOURCE_MISMATCH")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        reasons.add("SOURCE_NOT_TEXT")
        return None
    measured = {"bytes": len(data), "words": len(text.split()), "chars": len(text)}
    for field in ("bytes", "words", "chars"):
        if measured[field] != fixture[field]:
            reasons.add("METADATA_MISMATCH")
    return {"digest": digest, "measured": measured}


def _verify_rights(rights: dict, registry, reasons: set) -> None:
    current = registry.get(rights["rights_id"]) if _is_map(registry) else None
    if not _is_map(current):
        reasons.add("RIGHTS_UNKNOWN")
        return
    if rights["generation"] != current["generation"]:
        reasons.add("RIGHTS_STALE")
    granted = rights["granted"]
    wanted = current["granted"]
    # Non-compensatory: each declared right stands or falls on its own value.
    for key, value in granted.items():
        if key not in wanted:
            reasons.add("RIGHTS_MISMATCH")
        elif value is True and wanted[key] is False:
            reasons.add("RIGHTS_OVERCLAIM")
    for key, value in wanted.items():
        if key not in granted or granted[key] != value:
            reasons.add("RIGHTS_MISMATCH")


def _verify_token_claim(claim: dict, fixture_result, tokenizers, reasons: set):
    derivation = claim["derivation"]
    if derivation == "unknown":
        if claim.get("tokens") is not None or claim.get("tokenizer") is not None \
                or claim.get("measurement") is not None:
            reasons.add("TOKENS_WITHOUT_PROVENANCE")
        return {"tokens": None, "token_status": "UNKNOWN"}
    tokenizer = claim["tokenizer"]
    measurement = claim["measurement"]
    pin = tokenizers.get(tokenizer["id"]) if _is_map(tokenizers) else None
    if not _is_map(pin):
        reasons.add("TOKENIZER_UNKNOWN")
        return None
    if tokenizer["version"] != pin["version"] or tokenizer["sha256"] != pin["sha256"]:
        reasons.add("TOKENIZER_PIN_MISMATCH")
    if tokenizer["generation"] != pin["generation"]:
        reasons.add("TOKENIZER_STALE")
    if measurement["generation"] != pin["generation"]:
        reasons.add("MEASUREMENT_STALE")
    if measurement["record_sha256"] != measurement_record_sha256(
            measurement["input_sha256"], measurement["tokens"],
            measurement["generation"], tokenizer):
        reasons.add("MEASUREMENT_RECORD_INVALID")
    if measurement["input_sha256"] != fixture_result["digest"]:
        reasons.add("MEASUREMENT_INPUT_MISMATCH")
    tokens = claim["tokens"]
    if tokens != measurement["tokens"]:
        reasons.add("TOKEN_COUNT_MISMATCH")
    # A count that is just the byte length (or bytes/4) is not tokenization.
    byte_length = fixture_result["measured"]["bytes"]
    if tokens == byte_length or tokens * 4 == byte_length:
        reasons.add("FAKE_32K_FROM_BYTES")
    return {"tokens": tokens, "token_status": "VERIFIED_MEASURED"}


def _verify_pairs(metas, reasons: set) -> list:
    if not metas:
        reasons.add("PAIR_INCOMPLETE")
        return []
    if len({meta["entry_id"] for meta in metas}) != len(metas):
        reasons.add("DUPLICATE_ENTRY")
    by_pair: dict = {}
    for meta in metas:
        by_pair.setdefault(meta["pair_id"], []).append(meta)
    pairs = []
    for pair_id in sorted(by_pair):
        group = by_pair[pair_id]
        middles = [item for item in group if item["role"] == "mid"]
        edges = [item for item in group if item["role"] == "edge"]
        if len(middles) > 1 or len(edges) > 1:
            reasons.add("PAIR_ROLE_CONFLICT")
        if len(group) != 2 or len(middles) != 1 or len(edges) != 1:
            reasons.add("PAIR_INCOMPLETE")
        generations = sorted({item["pair_generation"] for item in group})
        if len(generations) != 1:
            reasons.add("PAIR_UNCONTROLLED")
        if len(middles) == 1 and len(edges) == 1 and not middles[0]["index"] < edges[0]["index"]:
            reasons.add("PAIR_ORDER_MISMATCH")
        pairs.append({
            "entries": sorted(
                ({key: item[key] for key in
                  ("bytes", "chars", "entry_id", "fixture", "index", "role",
                   "token_status", "tokens", "words")} for item in group),
                key=lambda item: (item["index"], item["entry_id"])),
            "pair_generation": generations[0],
            "pair_id": pair_id,
        })
    return pairs


def verify_manifest(manifest, fixtures, *, tokenizers=None, rights=None) -> dict:
    """Check one public measurement manifest against supplied fixture bytes.

    `fixtures` maps fixture name to the actual bytes offered alongside the manifest.
    Registries default to the module pins and may be injected for isolation tests.
    Returns a deterministic verdict dict; it is a candidate check, never a product,
    quality or runtime qualification.
    """
    tokenizers = PINNED_TOKENIZERS if tokenizers is None else tokenizers
    rights = CURRENT_RIGHTS if rights is None else rights
    reasons: set = set()
    metas = []
    if not _is_map(manifest):
        reasons.add("UNKNOWN_SCHEMA")
    else:
        _scan_forbidden(manifest, reasons)
        if manifest.get("schema") != MANIFEST_SCHEMA:
            reasons.add("UNKNOWN_SCHEMA")
        if not _is_str(manifest.get("manifest_id")):
            reasons.add("INCOMPLETE_METADATA")
        entries = manifest.get("entries")
        if not isinstance(entries, list):
            reasons.add("INCOMPLETE_METADATA")
            entries = []
        for entry in entries:
            if not _entry_shape_ok(entry, reasons):
                continue
            fixture_result = _verify_fixture(entry["fixture"], fixtures, reasons)
            _verify_rights(entry["rights"], rights, reasons)
            if fixture_result is None:
                continue
            token_result = _verify_token_claim(entry["token_claim"], fixture_result,
                                               tokenizers, reasons)
            if token_result is None:
                continue
            metas.append({
                "bytes": fixture_result["measured"]["bytes"],
                "chars": fixture_result["measured"]["chars"],
                "words": fixture_result["measured"]["words"],
                "entry_id": entry["entry_id"],
                "fixture": entry["fixture"]["name"],
                "index": entry["pair"]["index"],
                "pair_generation": entry["pair"]["pair_generation"],
                "pair_id": entry["pair"]["pair_id"],
                "role": entry["pair"]["role"],
                "token_status": token_result["token_status"],
                "tokens": token_result["tokens"],
            })
    pairs = _verify_pairs(metas, reasons)
    ok = not reasons
    result = {
        "checker": CHECKER,
        "e16_replay": "NOT_EXECUTED",
        "model_execution": "NOT_PERFORMED",
        "ok": ok,
        "pairs": pairs if ok else [],
        "product_acceptance": "B196_NOT_IN_SCOPE_SEPARATE_ACCEPTANCE_REQUIRED",
        "quality_claim": "NONE",
        "qualified": False,
        "reasons": sorted(reasons),
        "scope": SCOPE,
        "status": "CANDIDATE_CHECK_PASS" if ok else "REJECTED",
    }
    result["result_sha256"] = sha256_hex(canonical_json(result).encode("ascii"))
    return result
