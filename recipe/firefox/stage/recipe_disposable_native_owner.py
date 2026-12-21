"""Native child supervisor for the admitted one-shot Firefox VM."""
import os
from pathlib import Path
import re
import signal
import subprocess
import time

from j1_recipe_common import PACKAGE_SHA
from j1_recipe_firefox_ack_link import open_parent_link
from j1_recipe_firefox_native_loopback import attest_systemd_loopback443, open_native_loopback
from recipe_firefox_ack_marker import confirm_firefox_recipe_ack_through_owner
from recipe_native_observation import read_firefox_armed_handoff
from recipe_runner import NativeGeneration, NativeRetirement, Refused, _hex, _parse, digest, read_private, wire


_STATUS={"schema","state","job_id","namespace","origin","approved_workload_sha256",
         "native_profile","ui_profile","window_ready_sha256","package_sha256"}


class DisposableNativeOwner:
    """The same real systemd scope owns one child, one bridge and one browser."""
    def __init__(self, *, prepared, job_dir, runtime, native_python, launcher, native_plan_sha256,
                 network_scope, activation, python_lib_dir, prove_browser_preflight, prove_closed_browser,
                 physically_retire_browser, mono=time.monotonic):
        data=(job_dir,runtime,native_python,launcher,python_lib_dir)
        if (os.geteuid()==0 or not all(isinstance(p,Path) and p.is_absolute() for p in data)
                or job_dir!=prepared.state/prepared.job.id or not _hex(native_plan_sha256)
                or python_lib_dir!=launcher.parent/"python-lib-only"
                or os.environ.get("LD_LIBRARY_PATH")!=str(python_lib_dir)
                or not all(callable(co) for co in (prove_browser_preflight,prove_closed_browser,
                                                  physically_retire_browser,mono))):
            raise Refused("EXACT_RECIPE_NATIVE_OWNER_REQUIRED")
        self.p=prepared
        self.jobdir=job_dir
        self.runtime=runtime
        self.python=native_python
        self.launcher=launcher
        self.py_lib=python_lib_dir
        self.launch_pin=native_plan_sha256
        self.net=network_scope
        self.activation=activation
        self.preflight=prove_browser_preflight
        self.closed=prove_closed_browser
        self.retire_browser=physically_retire_browser
        self.mono=mono
        self.generation=NativeGeneration(prepared.job.id,prepared.plan.sha256,prepared.host_scope_sha256)
        self.attempted=False
        self.proc=None
        self.relay=None
        self.link=None
        self.attested_arm=None
        self.corpus_prepared=False
        self.retirement=None

    def _right(self,plan,job):
        return plan==self.p.plan and job==self.p.job and self.p.still_current() is True

    def _command(self,verb):
        return [str(self.python),"-IB",str(self.launcher),verb,"--runtime",str(self.runtime),
                "--job",str(self.jobdir),"--expected-plan-sha256",self.launch_pin]

    def _proc(self,verb, *, pass_fds=(), tail=()):
        # No shell, token, inherited FD, proxy or stderr log. Host controller
        # adds no privilege to the children already in the dedicated unit.
        return subprocess.Popen(self._command(verb)+list(tail),stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,pass_fds=pass_fds,
            env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HOME":str(self.jobdir/"oshome"),
                 "LD_LIBRARY_PATH":str(self.py_lib)},
            cwd=self.jobdir)

    def prepare_corpus_once(self):
        if self.corpus_prepared or self.attempted or not self._right(self.p.plan,self.p.job):
            raise Refused("NO_CORPUS_REPREPARE")
        self.corpus_prepared=True
        proc=self._proc("prepare-corpus")
        try:
            if proc.wait(timeout=45)!=0:
                raise Refused("EXACT_NATIVE_CORPUS_REFUSED")
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGTERM)
            # Do not authorize a retry if termination fails to join.
            proc.wait(timeout=5)
            raise Refused("EXACT_NATIVE_CORPUS_TIMEOUT") from None

    def approved_process_scope(self,plan,job):
        if not self.corpus_prepared or self.attempted or not self._right(plan,job):
            raise Refused("NO_NATIVE_PROCESS_SCOPE")
        return self.generation

    def arm(self,plan,job,*,surface,generation,still_allowed):
        if (self.attempted or not self.corpus_prepared or generation!=self.generation
                or surface!="dist-webapp-750c" or not self._right(plan,job)
                or still_allowed() is not True or self.preflight(plan,job,generation) is not True):
            raise Refused("EXACT_FIREFOX_PRECONDITION_REQUIRED")
        self.attempted=True
        deadline=self.mono()+min(plan.run_timeout_s,max(0,job.expires_utc-int(time.time())))
        self.link=open_parent_link()
        fds=self.link.child_fds()
        try:
            self.proc=self._proc("launch",pass_fds=fds,
                tail=("--firefox-recipe-ack-fds",str(fds[0]),str(fds[1])))
        finally:
            self.link.close_child_copy_after_spawn()
        path=self.jobdir/"native-status.json"
        while not os.path.lexists(path):
            if (self.proc.poll() is not None or self.mono()>=deadline
                    or still_allowed() is not True or not self._right(plan,job)):
                raise Refused("NATIVE_CHILD_NEVER_READY")
            time.sleep(.025)
        raw=read_private(path)
        v=_parse(raw)
        if (type(v) is not dict or set(v)!=_STATUS or v["schema"]!="JARVIS-M01-NATIVE-ONLY/1"
                or v["state"]!="NATIVE_UDS_READY_ONLY" or v["package_sha256"]!=PACKAGE_SHA
                or (v["job_id"],v["namespace"],v["origin"],v["approved_workload_sha256"])!=
                    (job.id,plan.namespace,plan.origin,job.workload_sha256)
                or v["native_profile"]!=str(self.jobdir/"profile")
                or type(v["ui_profile"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",v["ui_profile"])
                or not _hex(v["window_ready_sha256"]) or self.proc.poll() is not None
                or self.preflight(plan,job,generation) is not True or still_allowed() is not True):
            raise Refused("EXACT_NATIVE_READY_RECEIPT_REQUIRED")
        current=lambda: (self._right(plan,job) and self.proc is not None and self.proc.poll() is None)
        self.relay=open_native_loopback(job_dir=self.jobdir,job_id=job.id,origin=plan.origin,
            workload_sha256=job.workload_sha256,expected_native_sha256=digest(raw),
            native_child=self.proc,network_scope=self.net,host_scope_current=current,
            deadline_mono=deadline,systemd_default_https=self.activation)
        w={"schema":"JARVIS-M06-RECIPE-FIREFOX-HANDOFF/1","state":"NATIVE_READY",
           "job_id":job.id,"approved_workload_sha256":job.workload_sha256,
           "namespace":plan.namespace,"origin":plan.origin,"observed_pins":dict(plan.pins),
           "native_profile":v["native_profile"],"ui_profile":v["ui_profile"],"loopback_port":self.relay.port,
           "isolated_test_store":True,"workload_is_unstarted_and_unique":True,
           "native_observer_ready":self.link is not None,"private_browser_egress_established":True}
        pinned=wire(w)
        handoff=self.jobdir/"approved-native-handoff.json"
        with os.fdopen(os.open(handoff,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,0o600),"wb") as file:
            file.write(pinned)
            file.flush()
            os.fsync(file.fileno())
        def check(p,j,row,sha):
            return (p==plan and j==job and row==w and sha==digest(pinned) and current()
                    and self.preflight(plan,job,generation) is True
                    and attest_systemd_loopback443(self.relay,network_scope=self.net,origin=plan.origin))
        self.attested_arm=read_firefox_armed_handoff(handoff,plan,job,
                                  independently_observed_sha256=digest(pinned),host_provenance_current=check)
        if self.attested_arm is None:
            raise Refused("ACTUAL_FIREFOX_ARM_NOT_ADMISSIBLE")
        return self.attested_arm

    def attest_armed_firefox_loopback(self,plan,job,lease,arm):
        return (arm is self.attested_arm and lease.generation==self.generation and self._right(plan,job)
                and self.relay is not None and self.preflight(plan,job,self.generation) is True
                and attest_systemd_loopback443(self.relay,network_scope=self.net,origin=plan.origin))

    def confirm_closed_a(self,plan,job,arm,lease,*,observation,deadline):
        if (arm is not self.attested_arm or lease.generation!=self.generation
                or self.link is None or self.proc is None or self.proc.poll() is not None):
            return None
        def closed():
            return self.closed(plan,job,lease) is True
        def verify(p,j,a,row):
            return self.link.verify_after_browser_close(row,deadline=deadline,
                      scope_current=lambda:self._right(p,j) and self.proc.poll() is None,
                      browser_generation_closed=closed)
        return confirm_firefox_recipe_ack_through_owner(plan,job,arm,observation=observation,
                    observe_exact_closed_firefox_scope=lambda *_:closed(),verify_approved_owner_once=verify)

    def retire_process_scope(self,plan,job,generation,*,deadline_mono):
        if (plan!=self.p.plan or job!=self.p.job or generation!=self.generation):
            return None
        if self.retirement is not None:
            return self.retirement
        if self.link is not None:
            self.link.close()
        try:
            browser_retired=self.retire_browser(plan,job,generation,deadline_mono=deadline_mono) is True
        except (OSError,ValueError,TypeError,RuntimeError):
            browser_retired=False
        try:
            bridge_retired=self.relay is None or self.relay.close() is True
        except (OSError,ValueError,TypeError,RuntimeError):
            bridge_retired=False
        finally:
            self.activation.close()
        proc=self.proc
        if proc is None:
            if browser_retired and bridge_retired:
                self.retirement=NativeRetirement(generation,True,True,"NATIVE_NEVER_STARTED")
            return self.retirement
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
        try:
            returned=proc.wait(timeout=max(0,deadline_mono-self.mono()))
            readback=_parse(read_private(self.jobdir/"native-exit.json"))
        except (OSError,ValueError,TypeError,subprocess.TimeoutExpired):
            return None
        expected={"schema":"JARVIS-M01-NATIVE-ONLY/1","state":"NATIVE_QUIESCED","job_id":job.id}
        if (returned==0 and readback==expected and browser_retired and bridge_retired
                and not os.path.lexists(self.jobdir/"uds"/"bridge")):
            # This attests the app process, browser generation and adopted
            # copy. PID1 .socket + control/scope purge are separately attested
            # by the systemd operator before a final workflow PASS is exposed.
            self.retirement=NativeRetirement(generation,True,True,"NATIVE_QUIESCED")
        return self.retirement

    def observe_retired_process_scope(self,plan,job,generation):
        return (self.retirement if plan==self.p.plan and job==self.p.job
                and generation==self.generation else None)
