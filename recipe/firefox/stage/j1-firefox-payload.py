"""Entrypoint for the one root-supervised, non-admin Firefox recipe unit."""
import argparse
import os
from pathlib import Path
import re
import signal
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from j1_recipe_common import (BOOT_SHA, HERMES_REF, JARVIS_REF, OVERLAY_SHA, PACKAGE_SHA, RENDERER_SHA,
                              need, openssl_owner, read_file, write_once, digest)
from j1_recipe_firefox_native_loopback import (AdmittedNetworkNamespace, _net_is_local, take_systemd_loopback443)
from j1_recipe_firefox_materialize import materialize
from recipe_disposable_native_owner import DisposableNativeOwner
from recipe_ephemeral_broker import _trusted_spec_bytes, bind_and_enqueue_once, prepare_scope
from recipe_firefox_a_once import run_prepared_broker_once
from recipe_firefox_scope_factory import make_firefox_a_job_factory
from recipe_firefox_selenium_starter import make_attestable_firefox_starter
from recipe_launch_plan import compose_launch_plan
from recipe_runner import _hex, _parse, wire

_FX_CONFIG={"schema","chat_config_semantics_sha256","boot_sha256","python_elf_sha256",
            "firefox_path","firefox_sha256","geckodriver_path","geckodriver_sha256",
            "certutil_sha256","webdriver_port","marionette_port"}
_PASS="FIREFOX_NATIVE_A_ONLY_ACK_AND_RETIREMENT_VERIFIED"


def _env_ns(key):
    v=os.environ.get(key,"")
    need(re.fullmatch(r"[1-9][0-9]{0,20}:[1-9][0-9]{0,20}",v) is not None,"FIREFOX_PRIVATE_NETNS_REQUIRED")
    return tuple(int(q) for q in v.split(":"))


def _metadata_pipe(layout,approved_hash):
    raw=_trusted_spec_bytes(layout)
    need(_hex(approved_hash) and digest(raw)==approved_hash
         and os.environ.get("JARVIS_RECIPE_APPROVED_JOB_SHA256")==approved_hash,
         "FIREFOX_APPROVED_JOB_PIN_REQUIRED")
    return raw


def _unit_envelope():
    need(os.geteuid()!=0 and os.uname().sysname=="Linux" and os.uname().machine=="aarch64",
         "FIREFOX_NONADMIN_ARM64_REQUIRED")
    report=dict(l.split(":",1) for l in Path("/proc/self/status").read_text("ascii").splitlines() if ":" in l)
    need(report.get("NoNewPrivs","").strip()=="1"
         and all(report.get(k,"").strip()=="0000000000000000"
                 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")),
         "FIREFOX_PHYSICAL_UNIT_PRIVILEGE_NOT_BOUNDED")
    return AdmittedNetworkNamespace(_env_ns("JARVIS_NETNS_ISOLATED"),_env_ns("JARVIS_NETNS_HOST"))


def _tools(stage,spec,pins):
    raw=_trusted_spec_bytes(stage/"payload-config.json")
    c=_parse(raw)
    need(type(c) is dict and set(c)==_FX_CONFIG and c["schema"]=="JARVIS-M06-ISOLATED-FIREFOX-A-PAYLOAD-CONFIG/1"
         and digest(raw)==pins["driver"] and c["boot_sha256"]==BOOT_SHA
         and c["chat_config_semantics_sha256"]==pins["chat_config_semantics"]
         and c["firefox_path"]=="/usr/lib/firefox/firefox"
         and c["geckodriver_path"]=="os-tools/geckodriver"
         and c["geckodriver_sha256"]=="aed949129c68c12ff52db53eab4a260bc865b63080c050342fb8dc6dd6e684ee"
         and all(_hex(c[k]) for k in ("python_elf_sha256","firefox_sha256","geckodriver_sha256","certutil_sha256"))
         and all(type(c[k]) is int and 1024<=c[k]<=65535 for k in ("webdriver_port","marionette_port"))
         and c["webdriver_port"]!=c["marionette_port"], "FIREFOX_PAYLOAD_CONFIG_NOT_APPROVED")
    return c


def start_once():
    arg=argparse.ArgumentParser()
    arg.add_argument("--approved-job",required=True,type=Path)
    arg.add_argument("--approved-job-sha256",required=True)
    opts=arg.parse_args()
    stage=Path(os.environ["JARVIS_RECIPE_CODE_DIR"])
    state=Path(os.environ["JARVIS_RECIPE_STATE_DIR"])
    need(opts.approved_job.parent==stage and Path(__file__).resolve()==stage/"j1-firefox-payload.py",
         "FIREFOX_EXACT_STAGE_REQUIRED")
    raw=_metadata_pipe(opts.approved_job,opts.approved_job_sha256)
    spec=_parse(raw)
    need(type(spec) is dict and spec.get("state")==str(state)
         and spec.get("origin")==os.environ["JARVIS_HTTPS_ORIGIN"]
         and type(spec.get("run_id")) is int and str(spec["run_id"])==os.environ["JARVIS_RECIPE_GITHUB_RUN_ID"]
         and spec.get("attempt")==1 and os.environ.get("JARVIS_RECIPE_GITHUB_RUN_ATTEMPT")=="1",
         "FIREFOX_DISPATCH_NOT_APPROVED")
    pins=spec.get("pins")
    need(type(pins) is dict and pins.get("hermes")==HERMES_REF and pins.get("jarvis")==JARVIS_REF
         and pins.get("renderer")==RENDERER_SHA and pins.get("overlay")==OVERLAY_SHA,
         "FIREFOX_EXACT_RUNTIME_PINS_REQUIRED")
    c=_tools(stage,spec,pins)
    asset_pin=os.environ.get("JARVIS_RECIPE_APPROVED_ASSET_SHA256","")
    py_lib=stage/"python-lib-only"
    need(_hex(asset_pin) and spec.get("asset_sha256")==asset_pin
         and os.environ.get("LD_LIBRARY_PATH")==str(py_lib),
         "FIREFOX_APPROVED_STAGE_AND_PYTHON_MAPPING_REQUIRED")
    net=_unit_envelope()
    stamp=os.environ.get("JARVIS_RECIPE_DEADLINE_MONOTONIC_NS","")
    need(re.fullmatch(r"[1-9][0-9]{0,20}",stamp) is not None,"FIREFOX_PHYSICAL_DEADLINE_REQUIRED")
    deadline_ns=int(stamp)
    need(30_000_000_000<deadline_ns-time.monotonic_ns()<=240_000_000_000,
         "FIREFOX_PHYSICAL_DEADLINE_REQUIRED")
    stopped=False
    def stop(_signal,_frame):
        nonlocal stopped
        stopped=True
    for sig in (signal.SIGINT,signal.SIGTERM):
        signal.signal(sig,stop)
    def host_current(scope_sha,origin):
        return (not stopped and scope_sha==spec["scope_sha256"] and origin==spec["origin"]
                and _net_is_local(net) and time.time()<spec["expires_utc"]
                and time.monotonic_ns()<deadline_ns-10_000_000_000)

    need(host_current(spec["scope_sha256"],spec["origin"]),"FIREFOX_APPROVED_PHYSICAL_SCOPE_REQUIRED")
    activation=take_systemd_loopback443(network_scope=net,origin=spec["origin"])
    owner=None
    identity=None
    try:
        # Sole copy/read of already approved application bytes. All executable
        # staging is offline in the new unit; the selected roots remain RO.
        openssl_owner()
        runtime=state/"runtime"
        materialize(stage/"base-runtime",stage/"JARVIS-J1-firefox-ack-renderer-dev.tar.gz",
                    stage/"jarvis-m06-firefox-native-projected-overlay.json",runtime)
        # Register only these verified source trees for the existing native
        # identity preparer, leaving the sealed operator modules first.
        sys.path[1:1]=[str(runtime/"sources"/"hermes"),str(runtime/"sources"/"jarvis")]
        fixture=read_file(stage/"approved-l06-input-pins.json",24_000,private=False)
        prepared=prepare_scope(opts.approved_job,opts.approved_job_sha256,expected_asset_sha256=asset_pin,
                     accepted_environment=host_current,fixture_projection=fixture,approved_source_pins=pins,
                     deadline_mono=deadline_ns/1_000_000_000-10)
        plan,job=prepared.plan,prepared.job
        job_dir=state/job.id
        job_dir.mkdir(mode=0o700)
        for part in ("profile","uds","oshome","durable"):
            (job_dir/part).mkdir(mode=0o700)
        from recipe_j1_test_identity import prepare_private_j1_identity
        from recipe_firefox_gecko_owner import GeckoFamilyOwner
        now=int(time.time())
        native_not_after=min(job.expires_utc-1,now+plan.run_timeout_s-1)
        def identity_scope(p,j,path):
            return p==plan and j==job and path==job_dir and prepared.still_current() is True
        identity=prepare_private_j1_identity(plan,job,job_dir,still_authorized=identity_scope,
                 not_after_utc=native_not_after,expected_python_sha256=c["python_elf_sha256"],
                 expected_certutil_sha256=c["certutil_sha256"])
        launch=compose_launch_plan(plan,job,fixture,**identity.launch_kwargs(),now_utc=int(time.time()))
        write_once(job_dir/"native-launch-plan.json",launch)
        family=GeckoFamilyOwner(state_dir=state,
               firefox_binary=Path(c["firefox_path"]),firefox_binary_sha256=c["firefox_sha256"],
               gecko_binary=stage/c["geckodriver_path"],gecko_binary_sha256=c["geckodriver_sha256"],
               firefox_profile=identity.firefox_profile,webdriver_port=c["webdriver_port"],
               marionette_port=c["marionette_port"],isolated_net=os.environ["JARVIS_NETNS_ISOLATED"],
               host_net=os.environ["JARVIS_NETNS_HOST"],
               time_source=time.monotonic)
        owner=DisposableNativeOwner(prepared=prepared,job_dir=job_dir,runtime=runtime,
                native_python=stage/"native-venv"/"bin"/"python",launcher=stage/"j1_recipe_launch.py",
                native_plan_sha256=digest(launch),python_lib_dir=py_lib,network_scope=net,activation=activation,
                prove_browser_preflight=family.preflight_current,
                prove_closed_browser=family.closed_current,physically_retire_browser=family.retire)
        start=make_attestable_firefox_starter(existing_gecko_for=family.existing_gecko_for,time_source=time.monotonic)
        def same_firefox_scope(p,j,lease,*,phase):
            from recipe_firefox_a_job import FirefoxProcessLease
            return (phase in ("BEFORE_APP","BEFORE_FIRST_FORM_ACTION")
                    and type(lease) is FirefoxProcessLease and p==plan and j==job
                    and lease.generation==owner.generation and prepared.still_current() is True
                    and family.preflight_current(p,j,owner.generation) is True
                    and lease.transport.scope_current() is True)
        factory=make_firefox_a_job_factory(start_attestable_firefox=start,
              verify_same_firefox_scope=same_firefox_scope,
              attest_armed_firefox_loopback=owner.attest_armed_firefox_loopback,
              confirm_existing_firefox_ack=owner.confirm_closed_a)
        owner.prepare_corpus_once()
        def one_test_login(p,j):
            if (not identity_scope(p,j,job_dir)
                    or family.preflight_current(p,j,owner.generation) is not True):
                return None
            # Broker deserialization preserves equality, not identity. The
            # one-shot identity capability is bound to the captured originals.
            return identity.test_login(plan,job)
        binder=bind_and_enqueue_once(prepared,native_observer=owner,test_login=one_test_login,
                                     approved_firefox_a_factory=factory)
        status=run_prepared_broker_once(prepared,binder)
        need(status==_PASS,"FIREFOX_A_AND_QUIESCENCE_NOT_PROVEN")
        need(identity.close(independently_quiesced=lambda p,j,path:
            p==plan and j==job and path==job_dir and owner.retirement is not None
            and owner.retirement.process_tree_quiesced is True and owner.retirement.private_bridge_closed is True
            and owner.retirement.status=="NATIVE_QUIESCED"),"FIREFOX_TEST_SECRETS_RETIREMENT_UNPROVEN")
        write_once(state/"firefox-a-only-receipt.json",wire({"state":status,
                   "scope":"ONE_FACTUAL_FIREFOX_A_ONLY_NO_B"}))
        return 0
    finally:
        if identity is not None:
            identity.retire_login()
        activation.close()


if __name__=="__main__":
    os.umask(0o077)
    try:
        raise SystemExit(start_once())
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,ImportError):
        raise SystemExit("FIREFOX_A_ONLY_STOPPED_WITHOUT_READY_PROOF") from None
