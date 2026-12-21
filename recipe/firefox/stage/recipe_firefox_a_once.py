"""Run one preapproved factual Firefox A-only job; no queue loop or retry."""
import argparse
from contextlib import closing
import fcntl
import json
import os
import signal
import sqlite3

from recipe_firefox_a_job import FirefoxAOnlyDriver
from recipe_runner import (
    ACK_SCENARIO, Queue, Refused, _bound_module, _hex, _open_queue, _owner_dir,
    _private_writable, read_plan, read_private, run_one,
)


class OneExpectedJob:
    def __init__(self, driver, expected_id):
        self.target = driver
        self.id = expected_id

    def job_authorized(self, plan, job):
        return job.id == self.id and self.target.job_authorized(plan, job) is True

    def __getattr__(self, name):
        return getattr(self.target, name)


def run_exact_job(state_dir, expected_plan_sha256, expected_job_id, *, current_scope):
    return _run_exact(state_dir,expected_plan_sha256,expected_job_id,current_scope=current_scope)


def run_prepared_broker_once(prepared,binding):
    """Use the verified one-VM issuer pinned by root as a process-local object."""
    from recipe_ephemeral_broker import PreparedScope
    from recipe_operator_binding import ApprovedBinding
    if type(prepared) is not PreparedScope or type(binding) is not ApprovedBinding:
        return "BLOCKED_BEFORE_SEND"
    return _run_exact(prepared.state,prepared.plan.sha256,prepared.job.id,
                      current_scope=prepared.still_current,inline_binding=binding)


def _run_exact(state_dir, expected_plan_sha256, expected_job_id, *, current_scope, inline_binding=None):
    """The actual operator has staged the signed plan and sole queued job.

    No builder starts network or provides authority. Current scope is called
    by the existing queue/broker throughout the one bounded run. Only result
    class, not IDs, tracebacks, URLs or browser receipts, leaves this process.
    """
    state=_owner_dir(state_dir)
    plan=read_plan(read_private(state/"approved-plan.json"),expected_plan_sha256)
    if plan.cases!=(ACK_SCENARIO,) or not _hex(expected_job_id,32) or not callable(current_scope):
        return "BLOCKED_BEFORE_SEND"
    fd=_private_writable(state/"coordinator.lock")
    try:
        fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        db_path=state/"recipe.sqlite3"
        if not db_path.is_file() or current_scope() is not True:
            return "BLOCKED_BEFORE_SEND"
        with closing(_open_queue(state,plan).db) as db:
            q=Queue(db,plan)
            rows=db.execute("SELECT id,scope,state,spent,scenario FROM jobs LIMIT 2").fetchall()
            if (rows!=[(expected_job_id,plan.sha256,"QUEUED",0,ACK_SCENARIO)]
                    or db.execute("SELECT 1 FROM native_generations LIMIT 1").fetchone() is not None
                    or current_scope() is not True):
                return "BLOCKED_BEFORE_SEND"
            module=_bound_module(state,plan) if inline_binding is None else inline_binding
            candidate=module.bind_private_recipe(plan)
            if type(candidate) is not FirefoxAOnlyDriver:
                return "BLOCKED_BEFORE_SEND"
            outcome=run_one(q,OneExpectedJob(candidate,expected_job_id),current_scope=current_scope,
                            permit_firefox_default_https=candidate.permit_exact_firefox_loopback_443)
            if outcome!="OBSERVED_NATIVE_ACK_ONLY":
                return ("OUTCOME_UNKNOWN_NO_RESUBMIT" if outcome=="OUTCOME_UNKNOWN_NO_RESUBMIT"
                        else "BLOCKED_BEFORE_SEND")
            ack=db.execute("SELECT ref_sha256,sequence FROM native_acks WHERE id=?",
                           (expected_job_id,)).fetchone()
            status=db.execute("SELECT spent,scope FROM jobs WHERE id=?", (expected_job_id,)).fetchone()
            retired=db.execute("SELECT retired_utc,retirement_status FROM native_generations WHERE id=?",
                               (expected_job_id,)).fetchone()
            if (type(ack) is not tuple or len(ack)!=2 or not _hex(ack[0])
                    or type(ack[1]) is not int or ack[1]<1 or status!=(1,plan.sha256)):
                return "OUTCOME_UNKNOWN_NO_RESUBMIT"
            if (retired is None or type(retired[0]) is not int or retired[1]!="NATIVE_QUIESCED"
                    or q.pending_retirement() is not None):
                return "ACK_OBSERVED_RETIREMENT_UNVERIFIED_NO_RESUBMIT"
            return "FIREFOX_NATIVE_A_ONLY_ACK_AND_RETIREMENT_VERIFIED"
    finally:
        os.close(fd)


def main():
    arg=argparse.ArgumentParser()
    arg.add_argument("--state-dir",required=True)
    arg.add_argument("--expected-plan-sha256",required=True)
    arg.add_argument("--expected-job-id",required=True)
    opts=arg.parse_args()
    state=_owner_dir(opts.state_dir)
    stopped=False
    def stop(_signal,_frame):
        nonlocal stopped
        stopped=True
    for sig in (signal.SIGINT,signal.SIGTERM):
        signal.signal(sig,stop)
    def current():
        if stopped:
            return False
        try:
            (state/"REVOKED").lstat()
            return False
        except FileNotFoundError:
            return True
        except OSError:
            return False
    result=run_exact_job(state,opts.expected_plan_sha256,opts.expected_job_id,current_scope=current)
    print(json.dumps({"state":result,"scope":"ONE_FACTUAL_FIREFOX_A_ONLY_NO_B"},sort_keys=True))
    return 0 if result=="FIREFOX_NATIVE_A_ONLY_ACK_AND_RETIREMENT_VERIFIED" else 2


if __name__=="__main__":
    os.umask(0o077)
    try:
        raise SystemExit(main())
    except (Refused,ValueError,TypeError,KeyError,OSError,sqlite3.Error):
        raise SystemExit("FIREFOX_RECIPE_STOPPED_WITHOUT_READY_PROOF") from None
