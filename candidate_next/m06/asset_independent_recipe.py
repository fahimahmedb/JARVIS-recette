"""B82-M06 — asset-independent deterministic fixture recipe (DEV_CANDIDATE_ONLY).

Independent recipe for synthetic documents and media metadata with a frozen
oracle source linkage: every fixture's bytes and its pre-declared extraction
result are pinned below. No engine, model, provider or network call is ever
made; no external asset or executable candidate is required to run the recipe.

Outcomes per entry:
- VERIFIED                        source digest matches pin and extraction equals the frozen oracle
- REJECTED_SCOPE_REVOKED          entry scope is revoked; bytes are never read or emitted
- REJECTED_UNSUPPORTED_MODALITY   modality outside the frozen allowlist; bytes are never read
- FAIL_*                          drift or tampering against the frozen oracle (rc 1)

Missing executable candidate => candidate.status UNKNOWN_* (never a fake
PASS/FAIL). Scoped dependency receipts are reused as pins only, never replayed.

Sources SFD: PRODUCT:F09 F10 F11 F15 F23, INT:INT02 INT03.
Consumer: M04 / M02 / R07. Not product qualification.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SCHEMA = "B82-M06-ASSET-INDEPENDENT-RECIPE/1"
SCOPE_LABEL = "DEV_CANDIDATE_ONLY"
MAX_BYTES = 1024 * 1024
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
SUPPORTED_MODALITIES = frozenset({"document.text", "media.metadata"})

# Frozen dependency receipt (B72 R07 modality consumer), recorded without replay.
DEPENDENCY_ID = "B72-R07-MODALITY-CONSUMER"
DEPENDENCY_PINS = {
    "receipt_sha256": "4e3ee82c611c3e65bc71150d36972a18905d7c20796dff51290a87c6cde5709b",
    "source_sha256": "2c125c0ca5435e28a4e24e66f260ef44ec68ad8248f7fcf9bc7d9d85b0d40284",
    "consumer_file": "candidate_next/r07/mission_tool_consumer_dev.py",
    "consumer_sha256": "3ee2726feb6c44ce5feea668b205c7d9ba05dcadc79fc0b706e0f616a61ccad1",
    "scope": "LOCAL_INPUT_ONLY_NOT_PRODUCT_Q",
    "replay": "NOT_REPLAYED",
}

# Synthetic fixture bytes, frozen. A/B are fictitious projects, never real repos.
FIXTURE_BYTES = {
    "doc_alpha.txt": (
        b"TITLE: Alpha synthetic report\n"
        b"SECTION: Scope linkage nominal\n"
        b"BODY: TOPSECRET-ALPHA-DO-NOT-LEAK\n"
    ),
    "doc_beta.txt": (
        b"TITLE: Beta synthetic report\n"
        b"SECTION: Revoked scope fixture\n"
        b"BODY: TOPSECRET-BETA-DO-NOT-LEAK\n"
    ),
    "media_photo.meta.json": (
        b'{"caption":"synthetic landscape","orientation":"landscape",'
        b'"private_note":"TOPSECRET-MEDIA-DO-NOT-LEAK","width":640,"height":480}\n'
    ),
    "clip_video.meta": (
        b'{"caption":"synthetic clip","kind":"video"}\n'
    ),
}

# Frozen oracle: source digests and pre-declared partial extractions.
ORACLE = [
    {
        "name": "doc_alpha.txt",
        "modality": "document.text",
        "scope": "sc.doc",
        "source_sha256": "5e20606d92307eeb072b9e72ed30c18ea93bcf5cc7471bafbdba22320d5ee934",
        "expect": "VERIFIED",
        # Partial extraction (F09/F10): only in-scope fields are projected.
        "fields": ["section", "title"],
        "expected": {"section": "Scope linkage nominal", "title": "Alpha synthetic report"},
    },
    {
        "name": "media_photo.meta.json",
        "modality": "media.metadata",
        "scope": "sc.media",
        "source_sha256": "0456615f075d9da1595abcdb8e41806a0b0cf5f5c974bdaaa8d873a273649bc4",
        "expect": "VERIFIED",
        "fields": ["caption", "height", "orientation", "width"],
        "expected": {"caption": "synthetic landscape", "height": 480,
                     "orientation": "landscape", "width": 640},
    },
    {
        "name": "clip_video.meta",
        "modality": "media.video",
        "scope": "sc.media",
        "source_sha256": "8f639071fc4fbd7ebf18d054ef0908eaf7da0ba62d7ad3f7554f2e6c23995607",
        "expect": "REJECTED_UNSUPPORTED_MODALITY",
    },
    {
        "name": "doc_beta.txt",
        "modality": "document.text",
        "scope": "sc.revoked",
        "source_sha256": "9853c804e0e63899049927ed130ed06936da1a52793db78908116e2e73cc1ff4",
        "expect": "REJECTED_SCOPE_REVOKED",
    },
]
DEFAULT_SCOPES = {"sc.doc": "active", "sc.media": "active", "sc.revoked": "revoked"}

_SENTINELS = ("TOPSECRET-ALPHA-DO-NOT-LEAK", "TOPSECRET-BETA-DO-NOT-LEAK",
              "TOPSECRET-MEDIA-DO-NOT-LEAK")


class Refusal(RuntimeError):
    """Raised for invalid admission (never for an expected negative outcome)."""


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def recipe_source_sha256() -> str:
    return digest(Path(__file__).resolve().read_bytes())


def materialize(scratch: Path) -> None:
    """Write the frozen fixture bytes into a fresh scratch root, never overwriting."""
    if not SAFE_NAME.match(scratch.name):
        raise Refusal("BAD_SCRATCH_NAME")
    scratch.mkdir(parents=True, exist_ok=True)
    for name in sorted(FIXTURE_BYTES):
        if not SAFE_NAME.match(name):
            raise Refusal("BAD_FIXTURE_NAME")
        target = scratch / name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        try:
            os.write(fd, FIXTURE_BYTES[name])
        finally:
            os.close(fd)


def _read_regular(path: Path) -> bytes:
    """Read one regular file read-only without following symlinks or devices."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise Refusal("SOURCE_UNAVAILABLE") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise Refusal("SOURCE_UNAVAILABLE")
        data = os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise Refusal("SOURCE_UNAVAILABLE")
    return data


def _extract_document(data: bytes, fields: list[str]) -> dict:
    parsed = {}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("MALFORMED_SOURCE") from None
    for line in text.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            parsed[key.strip().lower()] = value.strip()
    if any(field not in parsed for field in fields):
        raise Refusal("MALFORMED_SOURCE")
    return {field: parsed[field] for field in fields}


def _extract_media_metadata(data: bytes, fields: list[str]) -> dict:
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise Refusal("MALFORMED_SOURCE") from None
    if not isinstance(parsed, dict) or any(field not in parsed for field in fields):
        raise Refusal("MALFORMED_SOURCE")
    projection = {field: parsed[field] for field in fields}
    if any(isinstance(v, (dict, list)) for v in projection.values()):
        raise Refusal("MALFORMED_SOURCE")
    return projection


def _project(entry: dict, data: bytes) -> dict:
    fields = sorted(entry["fields"])
    if entry["modality"] == "document.text":
        return _extract_document(data, fields)
    return _extract_media_metadata(data, fields)


def _dependency_status(repo_root: Path) -> dict:
    consumer = repo_root / DEPENDENCY_PINS["consumer_file"]
    status = {"id": DEPENDENCY_ID, "receipt_sha256": DEPENDENCY_PINS["receipt_sha256"],
              "source_sha256": DEPENDENCY_PINS["source_sha256"],
              "replay": DEPENDENCY_PINS["replay"],
              "scope": DEPENDENCY_PINS["scope"]}
    if not consumer.is_file():
        status["integration"] = "UNKNOWN_SOURCE_ABSENT_LOCAL"
        return status
    try:
        sha = digest(_read_regular(consumer))
    except Refusal:
        status["integration"] = "UNKNOWN_SOURCE_UNREADABLE"
        return status
    if sha == DEPENDENCY_PINS["consumer_sha256"]:
        status["integration"] = "PIN_MATCH_NOT_REPLAYED_INTEGRATION_UNVERIFIED"
    else:
        status["integration"] = "PIN_MISMATCH_INTEGRATION_UNKNOWN"
    status["observed_sha256"] = sha
    return status


def _candidate_status(candidate: "Path | None", declared_sha256: "str | None") -> dict:
    if candidate is None:
        return {"status": "UNKNOWN_MISSING_CANDIDATE", "verified": False}
    if not SAFE_NAME.match(candidate.name):
        raise Refusal("BAD_CANDIDATE_NAME")
    if not candidate.is_file():
        return {"status": "UNKNOWN_MISSING_CANDIDATE", "verified": False}
    sha = digest(_read_regular(candidate))
    link = {"name": candidate.name, "observed_sha256": sha}
    if sha == DEPENDENCY_PINS["consumer_sha256"]:
        link["matches_dependency_pin"] = True
    if declared_sha256 is None:
        # Frozen-oracle rule: never accept a candidate without a pre-declared digest.
        link.update(status="UNKNOWN_SHA_NOT_DECLARED", verified=False)
    elif declared_sha256 != sha:
        link.update(status="CANDIDATE_DIGEST_MISMATCH", verified=False)
    else:
        link.update(status="LINKED_LOCAL_ONLY", verified=True)
    return link


def run(scratch: Path, *, candidate: "Path | None" = None,
        candidate_sha256: "str | None" = None, scopes: "dict | None" = None,
        materialize_fixtures: bool = True) -> dict:
    """Execute the recipe once and return the canonical receipt dict (rc inside)."""
    active = dict(DEFAULT_SCOPES)
    if scopes is not None:
        active.update(scopes)
    if materialize_fixtures:
        materialize(scratch)
    repo_root = Path(__file__).resolve().parent.parent.parent

    entries = []
    counts = {"entries": 0, "verified": 0, "rejected_expected": 0, "failures": 0}
    for entry in sorted(ORACLE, key=lambda e: e["name"]):
        counts["entries"] += 1
        outcome: str
        if active.get(entry["scope"]) != "active":
            outcome = "REJECTED_SCOPE_REVOKED"
        elif entry["modality"] not in SUPPORTED_MODALITIES:
            outcome = "REJECTED_UNSUPPORTED_MODALITY"
        else:
            try:
                data = _read_regular(scratch / entry["name"])
                if digest(data) != entry["source_sha256"]:
                    outcome = "FAIL_SOURCE_HASH_MISMATCH"
                elif entry["expect"] != "VERIFIED":
                    # Rejection-expected entries carry no oracle: readable content
                    # here is itself the admission violation.
                    outcome = "VERIFIED"
                elif canonical(_project(entry, data)) != canonical(entry["expected"]):
                    outcome = "FAIL_EXPECTED_RESULT_MISMATCH"
                else:
                    outcome = "VERIFIED"
            except Refusal as exc:
                outcome = "FAIL_" + str(exc)
        if outcome != entry["expect"]:
            if not outcome.startswith("FAIL_"):
                outcome = "FAIL_UNEXPECTED_" + outcome
        if outcome == "VERIFIED":
            counts["verified"] += 1
        elif outcome in ("REJECTED_SCOPE_REVOKED", "REJECTED_UNSUPPORTED_MODALITY"):
            counts["rejected_expected"] += 1
        elif outcome.startswith("FAIL_"):
            counts["failures"] += 1
        record = {"name": entry["name"], "modality": entry["modality"],
                  "scope": entry["scope"], "outcome": outcome}
        if outcome == "VERIFIED":
            record["fields"] = sorted(entry["fields"])
            record["extraction"] = "PARTIAL"
        entries.append(record)

    candidate_link = _candidate_status(candidate, candidate_sha256)
    if candidate_link["status"] == "CANDIDATE_DIGEST_MISMATCH":
        counts["failures"] += 1
    receipt = {
        "schema": SCHEMA,
        "scope": SCOPE_LABEL,
        "product_qualified": False,
        "provider_calls": 0,
        "network": "NOT_USED",
        "entries": entries,
        "counts": counts,
        "candidate": candidate_link,
        "dependency": _dependency_status(repo_root),
        "recipe_source_sha256": recipe_source_sha256(),
        "rc": 0 if counts["failures"] == 0 else 1,
    }
    blob = canonical(receipt)
    for sentinel in _SENTINELS:
        if sentinel in blob:
            raise Refusal("SENTINEL_LEAK")
    return receipt


def run_json(**kwargs) -> str:
    return canonical(run(**kwargs))


def main(argv: "list[str]") -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="asset_independent_recipe")
    parser.add_argument("--scratch", required=True)
    parser.add_argument("--candidate")
    parser.add_argument("--candidate-sha256")
    parser.add_argument("--validate-only", action="store_true",
                        help="run against an existing scratch without materializing")
    args = parser.parse_args(argv[1:])
    receipt = run(Path(args.scratch),
                  candidate=Path(args.candidate) if args.candidate else None,
                  candidate_sha256=args.candidate_sha256,
                  materialize_fixtures=not args.validate_only)
    print(canonical(receipt))
    return int(receipt["rc"])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
