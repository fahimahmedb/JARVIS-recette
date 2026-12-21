"""Compose the M01 /2 launcher plan from the exact approved L06 template.

No filesystem, process, account, key generation, signing, or remote effect.
The real provisioner installs these bytes only in an authorized private
job, after independently verifying the executable and test-only trust pins.
"""
import re

from recipe_runner import Job, Plan, Refused, _hex, _int, _parse, digest, wire

_J1_PROJECTION = "849475104a7a4d6dbcca6f2c0defe27b4ac0a0269eb8efcff1589c9ee20e2f8a"
_REQUIRED = {"schema", "scopeOnly", "basis", "project", "request", "request_sha256", "sizes"}


def derive_recipe_workload(plan, job_id, fixture_projection):
    """The broker and worker both derive the same synthetic request digest."""
    from jarvis.authorized_documents import build_request
    from jarvis.core import canonical

    if (type(plan) is not Plan or not _hex(job_id, 32) or type(fixture_projection) is not bytes
            or dict(plan.pins).get("fixture") != digest(fixture_projection)):
        raise Refused("FIXTURE_PROJECTION_NOT_PINNED")
    p = _parse(fixture_projection)
    if (type(p) is not dict or set(p) != _REQUIRED
            or p["schema"] != "JARVIS-M03-J1-EXACT-APPROVED-L06-INPUTS/1"
            or p["project"] != "jarvis-j1-factual" or p["request_sha256"] != _J1_PROJECTION
            or type(p["basis"]) is not dict or p["basis"].get("commit") != dict(plan.pins).get("jarvis")
            or p["basis"].get("mode") != "contradiction"
            or digest(canonical(p["request"]).encode("utf-8")) != _J1_PROJECTION):
        raise Refused("FIXTURE_PROJECTION_NOT_EXACT")
    r = p["request"]
    if (type(r) is not dict or set(r) != {"repository","commit","owner","recipient","files","task_id"}
            or r["repository"] != "fixture/l06-advice" or r["owner"] != "fixture-owner"
            or r["recipient"] != "fixture-recipient" or type(r["files"]) is not list or len(r["files"]) != 7):
        raise Refused("FIXTURE_PROJECTION_NOT_EXACT")
    project = "recette-" + job_id
    fresh = build_request(project=project, owner=r["owner"], recipient=r["recipient"],
                          repository=r["repository"], commit=r["commit"], files=r["files"])
    current = digest(canonical(fresh).encode("utf-8"))
    if current == _J1_PROJECTION or fresh["task_id"] == r["task_id"]:
        raise Refused("FIXTURE_WORKLOAD_NOT_NEW")
    return project, current


def compose_launch_plan(plan, job, fixture_projection, *, test_basic_subject, python_executable_sha256,
                        tls_leaf_sha256, documentary_public_sha256, not_after_utc, now_utc):
    if (type(plan) is not Plan or type(job) is not Job or job.scope_pin != plan.sha256
            or job.actor not in plan.actors or job.scenario not in plan.cases
            or re.fullmatch(r"https://j1-[a-f0-9]{12}\.offline\.ts\.net", plan.origin) is None
            or type(test_basic_subject) is not str
            or re.fullmatch(r"recette-[a-z0-9-]{3,48}", test_basic_subject) is None
            or not _hex(python_executable_sha256) or not _hex(tls_leaf_sha256)
            or type(documentary_public_sha256) is not dict
            or set(documentary_public_sha256) != {"owner","recipient"}
            or not all(_hex(v) for v in documentary_public_sha256.values())
            or documentary_public_sha256["owner"] == documentary_public_sha256["recipient"]
            or not _int(now_utc, 0, 2**62) or not _int(job.expires_utc, now_utc + 15, 2**62)
            or not _int(not_after_utc, now_utc + 15,
                        min(job.expires_utc, now_utc + plan.run_timeout_s, now_utc + 240))):
        raise Refused("TEST_JOB_LAUNCH_SCOPE")
    project, expected = derive_recipe_workload(plan, job.id, fixture_projection)
    if job.workload_sha256 != expected:
        # The broker's grant pins one workload; user/worker may not substitute.
        raise Refused("APPROVED_WORKLOAD_NOT_EXACT_PROJECTION")
    return wire({
        "schema":"JARVIS-M01-NATIVE-DEV-RECIPE/2",
        "namespace":plan.namespace,"job_id":job.id,"origin":plan.origin,
        "test_basic_subject":test_basic_subject,"approved_workload_sha256":job.workload_sha256,
        "fixture_request_sha256":expected,"documentary_mode":"recipe-isolated-l06","documentary_project":project,
        "python_executable_sha256":python_executable_sha256,"tls_leaf_sha256":tls_leaf_sha256,
        "documentary_public_sha256":documentary_public_sha256,"not_after_utc":not_after_utc,
    })
