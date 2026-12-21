"""Verify the installed recipe broker's bounded, holder-specific job grants.

This module has no signer, listener, second host identity or default trust
root. The service operator supplies an already-established test broker and
its independently pinned public key. An enqueue grant is not a Hermes login,
an Oracle privilege, a path, an AI instruction, or a read right in B.
"""
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from recipe_runner import ACTORS, Job, Plan, _hex, _int, _parse, digest, wire

_SCHEMA = "JARVIS-M06-ISOLATED-RECIPE-JOB-GRANT/1"
_DOMAIN = _SCHEMA.encode("ascii") + b"\x00"
_GRANT = {
    "schema", "namespace", "scope_sha256", "job_id", "actor", "subject_sha256",
    "workload_sha256", "scenario", "issued_utc", "expires_utc", "grant_revision",
}
_MAX_TTL = 3600


@dataclass(frozen=True)
class BrokerGrant:
    job: Job
    subject_sha256: str
    grant_revision: int
    signed_body_sha256: str


def verify_grant(plan, raw, *, starts_utc, public_key, expected_public_sha256, grant_is_current):
    """Parse and verify the exact allowed command payload, or return None.

    grant_is_current is the operator's local authority check for the exact
    signed holder/job/revision. Local role names in unsigned inputs or private
    directories are never used as evidence. Consumers do not log the input.
    """
    if (type(plan) is not Plan or not _int(starts_utc, 0, 2**62 - _MAX_TTL)
            or type(raw) is not bytes or not 1 <= len(raw) <= 8192
            or type(public_key) is not bytes or len(public_key) != 32
            or not _hex(expected_public_sha256) or digest(public_key) != expected_public_sha256
            or not callable(grant_is_current)):
        return None
    try:
        box = _parse(raw)
        if (type(box) is not dict or set(box) != {"grant", "signature"}
                or raw != wire(box) or not _hex(box["signature"], 128)):
            return None
        g = box["grant"]
        if (type(g) is not dict or set(g) != _GRANT or g["schema"] != _SCHEMA
                or g["scope_sha256"] != plan.sha256 or g["namespace"] != plan.namespace
                or not _hex(g["job_id"], 32) or type(g["actor"]) is not str
                or g["actor"] not in ACTORS or g["actor"] not in plan.actors
                or not _hex(g["subject_sha256"]) or not _hex(g["workload_sha256"])
                or type(g["scenario"]) is not str or g["scenario"] not in plan.cases
                or not _int(g["issued_utc"], max(0, starts_utc - _MAX_TTL), starts_utc)
                or not _int(g["expires_utc"], starts_utc + 1, g["issued_utc"] + _MAX_TTL)
                or not _int(g["grant_revision"], 1, 2**62)):
            return None
        payload = _DOMAIN + wire(g)
        Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(box["signature"]), payload)
        verified = BrokerGrant(
            Job(g["job_id"],g["actor"],g["workload_sha256"],g["expires_utc"],plan.sha256,g["scenario"]),
            g["subject_sha256"], g["grant_revision"], digest(payload),
        )
        return verified if grant_is_current(verified) is True else None
    except (InvalidSignature, ValueError, TypeError, RecursionError, UnicodeError, KeyError, OSError):
        return None


def verify_enqueued_job(plan, stored_job, raw, *, original_grant_sha256, **installed_authority):
    """Can be called again before launch/click from the exact stored token.

    The external verified broker must pin the originally granted body and
    holder for this job; the same role string or a replacement token alone
    does not establish that the original holder is still authorized.
    """
    if type(stored_job) is not Job or not _hex(original_grant_sha256):
        return False
    current = verify_grant(plan, raw, **installed_authority)
    return (current is not None and current.job == stored_job
            and current.signed_body_sha256 == original_grant_sha256)
