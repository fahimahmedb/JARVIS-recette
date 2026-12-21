"""Start the sealed factual Webapp in an explicitly prepared Linux DEV job only."""
from pathlib import Path
import argparse, asyncio, ctypes, datetime as dt, errno, hashlib, inspect, json, logging, os
import re, resource, signal, socket, ssl, stat, sys, time, traceback
sys.path.insert(0,str(Path(__file__).resolve().parent))
from j1_recipe_common import (Refuse, need, canonical, digest, strictly_json, canonical_dir, read_file, write_once,
                              inventory, tree_pin, runtime_versions, openssl_owner, PACKAGE_SHA, OVERLAY_SHA,
                              RENDERER_SHA, VITE_OUTPUT_SHA, INDEX_SHA, BOOT_SHA, WORKLOAD_SHA,
                              HERMES_REF, JARVIS_REF, INSTALLED_TREES, check_private_key_shape)

_REQ={"schema","namespace","job_id","origin","test_basic_subject","approved_workload_sha256",
      "fixture_request_sha256","python_executable_sha256","tls_leaf_sha256","documentary_public_sha256",
      "not_after_utc"}
PROJECT="jarvis-j1-factual"
AUDIENCE="jarvis-j1-private"
OWNER="fixture-owner"
RECIPIENT="fixture-recipient"
HEX=lambda s:type(s) is str and re.fullmatch(r"[a-f0-9]{64}",s) is not None
_RECIPE_MODE="recipe-isolated-l06"
_RECIPE_KEYS=_REQ|{"documentary_mode","documentary_project"}
_JOB_ID=re.compile(r"[a-f0-9]{32,64}")
# Reviewed L06 INPUTS only: exact M03 contradiction commit and ordered descriptors.
# No staged result, authority, changed repository, additional file, or user input.
_L06_REPOSITORY="fixture/l06-advice"
_L06_COMMIT="58410c055e0432d40f6f85b081948800067c124e"
_L06_FILES=(
    ("MANDAT.md", "1e0d98b7e470a7913527a55b3fcb9448a62c85f8", "9018b92cfa604400130bd8da9f1dc6817a6fac3ef48b904ef85fd504f81ba6c0", ("qualification", "outils",)),
    ("ROADMAP.md", "0ff4965183afc2ca2d2cb5211e5497af3f2d1856", "8b8d2fe711f61a34eee9264a8778330fd576a2fe6acafc92b84b63a02476d0c5", ("L06", "qualification",)),
    ("ETAT.md", "f42bc3a3cb4d5f1493bafd4fe24a5100fa568b5f", "0812d7d36abc2deb6234c98e2d43e2f06f8dd37e6ed5e46d6fd527e2f40935cf", ("L06", "qualification",)),
    ("docs/oracle/reuse/CAPABILITES.md", "2e5ec8892da794bb149b22618406407683284c1a", "bcd7924283dc8c6ac9d2f010728556a7840151d7b861c7b3f1ff6525410ad849", ("qualification", "outils",)),
    ("docs/lot-06/03_SFD.md", "14f1996b77b5bad8718eb6a8fd0a5026b6ca10cc", "64c010cfe43466b8252b3d8cc7acc06330c3f52c23d225f632b40fd212440401", ("L06A", "L06B", "ToolBroker", "task.verify",)),
    ("evidence/lot-06/DELIVERY.md", "3be0ac63ba01e705a18cd8172add369105d9a5b4", "ca57db1c6a25e5fa7865e25ea4f27c9bc603bc99601a0c3fa15df3a8dd20d3a4", ("L06A", "L06B", "qualification L11",)),
    ("evidence/lot-06/tests-focused.log", "28452f5be3f28dc07ae9c6f82a270748905bab8f", "a984391b181fbb4abac7001e4cc21bc22b662eb8696d551a0d6e25092199b193", ("test_grants_and_schema", "test_syntax_does_not_execute", "Ran 5 tests", "OK",)),
)


def recipe_project(job_id):
    need(type(job_id) is str and _JOB_ID.fullmatch(job_id) is not None,"NATIVE_RECIPE_JOB_SCOPE")
    return "recette-"+job_id


def _check_documentary_request(spec):
    """Check the separately approved request before touching the job's corpus or keys."""
    if spec["schema"]=="JARVIS-M01-NATIVE-DEV-RECIPE/1":
        return PROJECT,WORKLOAD_SHA
    from jarvis.authorized_documents import build_request
    from jarvis.core import canonical as canonical_request

    def request_sha(project):
        files=[dict(path=path,blob_oid=oid,sha256=sha,terms=list(terms))
               for path,oid,sha,terms in _L06_FILES]
        request=build_request(project=project,owner=OWNER,recipient=RECIPIENT,
                              repository=_L06_REPOSITORY,commit=_L06_COMMIT,files=files)
        return digest(canonical_request(request).encode("utf-8"))

    need(request_sha(PROJECT)==WORKLOAD_SHA,"NATIVE_RECIPE_BASE_FIXTURE_PIN_MISMATCH")
    project=recipe_project(spec["job_id"])
    requested=spec["fixture_request_sha256"]
    need(spec["documentary_project"]==project and request_sha(project)==requested,
         "NATIVE_RECIPE_APPROVED_DOCUMENT_PIN_MISMATCH")
    return project,requested


def deny_ip_sockets():
    # Kernel-level boundary inherited by all subprocesses. No internet socket,
    # including in a library or optional startup hook, can be opened.
    lib=ctypes.CDLL("libseccomp.so.2",use_errno=True)
    lib.seccomp_init.argtypes=[ctypes.c_uint32];lib.seccomp_init.restype=ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p];lib.seccomp_syscall_resolve_name.restype=ctypes.c_int
    lib.seccomp_load.argtypes=[ctypes.c_void_p];lib.seccomp_load.restype=ctypes.c_int
    lib.seccomp_release.argtypes=[ctypes.c_void_p]
    class Arg(ctypes.Structure):
        _fields_=[("arg",ctypes.c_uint),("op",ctypes.c_int),("a",ctypes.c_uint64),("b",ctypes.c_uint64)]
    lib.seccomp_rule_add_array.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint,ctypes.POINTER(Arg)]
    lib.seccomp_rule_add_array.restype=ctypes.c_int
    guard=lib.seccomp_init(0x7fff0000)
    if not guard:
        raise RuntimeError("SECCOMP_UNAVAILABLE")
    try:
        # Comparison opcode 1 is SCMP_CMP_NE; argument zero is socket family.
        non_unix=Arg(0,1,int(socket.AF_UNIX),0)
        if lib.seccomp_rule_add_array(guard,0x50000|errno.EPERM,lib.seccomp_syscall_resolve_name(b"socket"),1,ctypes.byref(non_unix))!=0:
            raise RuntimeError("SECCOMP_RULE_UNAVAILABLE")
        if lib.seccomp_load(guard)!=0:
            raise RuntimeError("SECCOMP_LOAD_UNAVAILABLE")
    finally:
        lib.seccomp_release(guard)
    try:
        probe=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    except PermissionError:
        pass
    else:
        probe.close()
        raise RuntimeError("SECCOMP_NOT_EFFECTIVE")


def verified_runtime(root):
    root=canonical_dir(root,own=True)
    raw=read_file(root/"native-runtime-staged.json",16000)
    p=strictly_json(raw)
    need(p.get("schema")=="JARVIS-M01-NATIVE-RUNTIME-STAGED/1" and p.get("state")=="STAGED_DISABLED"
         and p.get("package_sha256")==PACKAGE_SHA and p.get("overlay_sha256")==OVERLAY_SHA
         and p.get("renderer_manifest_sha256")==RENDERER_SHA and p.get("vite_output_sha256")==VITE_OUTPUT_SHA
         and p.get("index_sha256")==INDEX_SHA and p.get("bootstrap_sha256")==BOOT_SHA
         and p.get("hermes_ref")==HERMES_REF and p.get("jarvis_ref")==JARVIS_REF
         and p.get("source_trees")==INSTALLED_TREES,
         "STAGED_RUNTIME_RECEIPT_MISMATCH")
    sources={x:root/"sources"/x for x in ("hermes","jarvis")}
    for area,source in sources.items():
        need(tree_pin(inventory(source))==p["source_trees"][area],"INSTALLED_SOURCE_PIN_MISMATCH:"+area)
    need(digest(read_file(sources["hermes"]/"jarvis_platform/factual_bootstrap.py",100000))==BOOT_SHA,
         "BOOTSTRAP_PIN_MISMATCH")
    dist=canonical_dir(root/"dist-webapp",own=True)
    manifest=strictly_json(read_file(root/"DOCUMENTARY-RENDERER-MANIFEST.json",300000))
    need(type(manifest) is dict and len(manifest)==1218 and digest(canonical(manifest))==RENDERER_SHA,
         "RENDERER_MANIFEST_MISMATCH")
    rows=inventory(dist,max_items=1300,max_bytes=60000000)
    need({k:{"size":v[0],"sha256":v[1]} for k,v in rows.items()}==manifest
         and rows["index.html"][1]==INDEX_SHA,"RENDERER_BYTES_MISMATCH")
    return sources,dist,manifest,p

def read_spec(job,pin):
    raw=read_file(job/"native-launch-plan.json",12000)
    need(HEX(pin) and digest(raw)==pin,"NATIVE_PLAN_PIN_MISMATCH")
    d=strictly_json(raw)
    need(type(d) is dict and (
             (d.get("schema")=="JARVIS-M01-NATIVE-DEV-RECIPE/1" and set(d)==_REQ)
             or (d.get("schema")=="JARVIS-M01-NATIVE-DEV-RECIPE/2" and set(d)==_RECIPE_KEYS))
         and type(d["namespace"]) is str and re.fullmatch(r"recette-[a-z0-9-]{3,48}",d["namespace"])
         and type(d["job_id"]) is str and _JOB_ID.fullmatch(d["job_id"])
         and type(d["origin"]) is str and re.fullmatch(r"https://j1-[a-f0-9]{12}\.offline\.ts\.net",d["origin"])
         and type(d["test_basic_subject"]) is str and re.fullmatch(r"recette-[a-z0-9-]{3,48}",d["test_basic_subject"])
         and all(HEX(d[k]) for k in ("approved_workload_sha256","fixture_request_sha256","python_executable_sha256","tls_leaf_sha256"))
         and type(d["not_after_utc"]) is int,
         "NATIVE_TEST_PLAN_SCOPE")
    if d["schema"]=="JARVIS-M01-NATIVE-DEV-RECIPE/1":
        need(d["fixture_request_sha256"]==WORKLOAD_SHA,"NATIVE_TEST_PLAN_SCOPE")
    else:
        need(d["documentary_mode"]==_RECIPE_MODE and d["documentary_project"]==recipe_project(d["job_id"]),
             "NATIVE_RECIPE_JOB_SCOPE")
    pins=d["documentary_public_sha256"]
    need(type(pins) is dict and set(pins)=={"owner","recipient"} and all(HEX(v) for v in pins.values())
         and pins["owner"]!=pins["recipient"],"DOCUMENTARY_PUBLIC_PINS_REQUIRED")
    return d

def lock_env(job,sources,dist):
    home=canonical_dir(job/"oshome",own=True)
    exact={"HOME":str(home),"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HERMES_NO_TTY":"1",
           "HERMES_HOME":str(job/"profile"),"HERMES_WEBAPP_DIST":str(dist),
           "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_ALLOW_PROTOCOL":"",
           "GIT_TERMINAL_PROMPT":"0","GIT_NO_LAZY_FETCH":"1","GIT_NO_REPLACE_OBJECTS":"1",
           "GIT_PROTOCOL_FROM_USER":"0"}
    os.environ.clear()
    os.environ.update(exact)
    os.chdir(job)
    sys.path[0:0]=[str(sources["hermes"]),str(sources["jarvis"]),str(sources["jarvis"]/"dev/m05/lease-readback")]

def inspect_runtime_and_job(args):
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    need(os.geteuid()!=0,"NON_ADMIN_REQUIRED")
    runtime_versions()
    openssl_owner()  # Must fail before provisioning or binding on incompatible platforms.
    need(sys.executable and Path(sys.executable).is_absolute(),"PINNED_RUNTIME_REQUIRED")
    base=canonical_dir(args.runtime,own=True)
    job=canonical_dir(args.job,own=True)
    need(not base.is_relative_to(job) and not job.is_relative_to(base),"JOB_RUNTIME_MUST_BE_DISJOINT")
    spec=read_spec(job,args.expected_plan_sha256)
    py=Path(sys.executable).resolve(strict=True)
    need(digest(read_file(py,150000000,private=False))==spec["python_executable_sha256"],"PYTHON_EXECUTABLE_PIN_MISMATCH")
    sources,dist,assets,receipt=verified_runtime(base)
    deny_ip_sockets()  # Real seccomp check; even dependency imports can't dial an IP socket.
    lock_env(job,sources,dist)
    logging.disable(logging.CRITICAL)
    documents=_check_documentary_request(spec)
    return job,spec,dist,assets,receipt,documents

def _ready_marker(job, node):
    stage=job/"uds"
    expected={"schema":1,"window_id":node.window_id,"dns":node.dns,"node_id":node.node_id,
              "cert_leaf_sha256":node.cert_leaf_sha256,"state":"ready"}
    raw=read_file(stage/"window-ready.json",4096)
    s=(stage/"bridge").lstat()
    need(strictly_json(raw)==expected and stat.S_ISSOCK(s.st_mode)
         and stat.S_IMODE(s.st_mode)==0o600 and s.st_uid==os.geteuid(),
         "NATIVE_READY_WITNESS_MISMATCH")
    return digest(raw)

async def start_one(job,spec,dist,assets,receipt,documents,*,firefox_ack_fds=None):
    from gateway.config import GatewayConfig
    from gateway.run import _profile_runtime_scope
    from gateway.run_bootstrap import start_gateway
    from gateway.session_authorities import served_profile_name
    from gateway.jarvis_private_chat_rpc import PrivateChatRPC
    from gateway.webapp_listener import admitted_existing_browser_session_token
    from hermes_cli.dashboard_auth.private_profile_gate import DedicatedBrowserGate
    from hermes_cli.profiles import get_active_profile_name
    from hermes_constants import hermes_home_key
    from jarvis.factual_local_authority import ApprovedFactualScope,open_prepared_signers
    from jarvis.factual_stage_documents import bind_l06_stage_documents
    from jarvis.factual_launch_binding import prepare_local_factual_binding
    from jarvis.native_chat_binding import NativeChatScope
    from jarvis_platform.factual_activation_hooks import ApprovedFactualWindow,build_factual_hooks
    from jarvis_platform.factual_stage_readback import factual_stage_readback
    from jarvis_platform.factual_native_window_callbacks import factual_native_window_callbacks
    from jarvis_platform.private_window_routes import _ASSET
    from jarvis_platform.prepared_factual_startup import PreparedFactualStartup
    from jarvis_platform.isolated_native_origin import prepare_isolated_native_origin

    profile=canonical_dir(job/"profile",own=True)
    durable=canonical_dir(job/"durable",own=True)
    stage=canonical_dir(job/"uds",own=True)
    socket_path=stage/"bridge"
    need(len(os.fsencode(socket_path))<=107 and not any(os.path.lexists(f) for f in (
         socket_path, stage/"window-ready.json", job/"native-status.json",job/"native-exit.json",
         profile/"gateway.pid",profile/"state.db",profile/".env",profile/"auth.json")),"FRESH_NATIVE_JOB_REQUIRED")
    if os.path.lexists(profile/"sessions"):
        need(not any(canonical_dir(profile/"sessions",own=True).iterdir()),"FRESH_NATIVE_JOB_REQUIRED")
    cert,key=stage/"tls-cert.pem",stage/"tls-key.pem"
    cert_raw=read_file(cert,16384)
    check_private_key_shape(key)  # Read no PEM bytes here; native TLS loads and matches it.
    leaf=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_raw.decode("ascii"))).hexdigest()
    need(leaf==spec["tls_leaf_sha256"],"NATIVE_TLS_LEAF_PIN_MISMATCH")
    dns=spec["origin"][8:]
    window_id="offline-uds-"+spec["job_id"]
    node=prepare_isolated_native_origin({
        "schema":1,"window_id":window_id,"dns":dns,"node_id":"offline-uds:"+spec["job_id"],
        "addresses":["192.0.2.1","2001:db8::1"],"cert_leaf_sha256":leaf,
    },approved_window_id=window_id)
    need(node.origin==spec["origin"],"NATIVE_ORIGIN_MISMATCH")
    admitted_existing_browser_session_token(profile)
    credential=strictly_json(read_file(profile/"config.yaml",16384))
    current=credential.get("dashboard",{}).get("basic_auth",{})
    need(type(credential) is dict and set(credential)=={"dashboard"}
         and set(credential["dashboard"])=={"basic_auth"} and type(current) is dict
         and set(current)<={"username","password_hash","secret","session_ttl_seconds"}
         and current.get("username")==spec["test_basic_subject"]
         and type(current.get("password_hash")) is str and bool(current.get("secret")),
         "TEST_BASIC_IDENTITY_NOT_PROVISIONED")
    del credential,current
    pins=spec["documentary_public_sha256"]
    keys=open_prepared_signers(profile,approved_public_sha256=pins)
    project,request_sha=documents
    docs=bind_l06_stage_documents(durable_root=durable,keys=keys,project=project,audience=AUDIENCE,
                                  owner=OWNER,recipient=RECIPIENT,approved_request_sha256=request_sha)
    need(docs.controller.request_sha256==request_sha,"DOCUMENTARY_STORE_L06_NOT_BOUND")
    config=GatewayConfig(platforms={},multiplex_profiles=False,sessions_dir=profile/"sessions",
        reset_triggers=[],write_sessions_json=False,always_log_local=False,stt_enabled=False,stt_echo_transcripts=False,
        session_store_max_age_days=0)
    loop=asyncio.get_running_loop()
    wall_at=spec["not_after_utc"]
    duration=wall_at-time.time()
    need(15<=duration<=240,"NATIVE_DEADLINE_OUT_OF_SCOPE")
    stop_at=loop.time()+duration
    window=ApprovedFactualWindow(profile_home=profile,profile_name=get_active_profile_name() or "default",
        native_profile_id=str(profile),browser_profile=served_profile_name(profile),
        provider_scope=hermes_home_key(profile),basic_subject=spec["test_basic_subject"],current_recipient=RECIPIENT,
        private_dns=node.dns,renderer_root=dist,uds_path=socket_path,tls_certificate=cert,tls_private_key=key,
        not_after=stop_at,approved_config=config,scope_token=object())
    plan=PreparedFactualStartup(window,node,durable,(pins["owner"],pins["recipient"]))
    scope=NativeChatScope(gateway_key="offline-j1-native",profile_key="offline-j1-native",
                          provider="basic",issuer="",user_id=spec["test_basic_subject"])
    gate=DedicatedBrowserGate(scope_token=window.scope_token,profile_scope=window.provider_scope)
    factual=ApprovedFactualScope(native_scope=scope,profile_id=window.native_profile_id,project=project,
          audience=AUDIENCE,owner=OWNER,recipient=RECIPIENT,request_sha256=request_sha,revision=1,expires_at=wall_at)
    binding=prepare_local_factual_binding(approved=factual,keys=keys,controller=docs.controller,browser_gate=gate,
          profile_scope=window.provider_scope,archive_origin=node.origin,wake=docs.wake,
          archive_paths=docs.archive_paths,open_existing_store=docs.open_existing_store,worker_context=docs.worker_context)
    def still_current():
        return loop.time()<stop_at and time.time()<wall_at
    def verify_install(*_):
        # verified_runtime compared this receipt and all bytes to the compiled pins
        # before any Hermes or JARVIS import, in a separate private job.
        return (still_current() and receipt.get("source_trees")==INSTALLED_TREES
                and receipt.get("bootstrap_sha256")==BOOT_SHA and receipt.get("overlay_sha256")==OVERLAY_SHA)
    def verify_renderer(*_):
        return still_current() and digest(read_file(dist/"index.html",1000000))==INDEX_SHA
    ack_link=None
    if firefox_ack_fds is not None:
        from j1_recipe_firefox_ack_link import ChildLink
        need(spec["schema"]=="JARVIS-M01-NATIVE-DEV-RECIPE/2"
             and spec["approved_workload_sha256"]==request_sha,
             "EXACT_APPROVED_FIREFOX_DOCUMENTARY_WORKLOAD_REQUIRED")
        ack_link=ChildLink(firefox_ack_fds,origin=node.origin,profile=window.native_profile_id,
                           workload_sha256=request_sha,current=still_current)
    readback=factual_stage_readback(window,binding,document_db=docs.db_path,fixtures=docs.empty_catalog,
        profile_context=lambda:_profile_runtime_scope(window.profile_home,prepared_secret_scope={},hydrate_secrets=False),
        still_authorized=still_current,max_receipt_age=duration,max_prepared_age=duration,
        register_private_recipe_a_observer=ack_link.register if ack_link is not None else None)
    asset_uris=frozenset("/"+name for name in assets if _ASSET.fullmatch("/"+name))
    policy=factual_native_window_callbacks(plan,binding,readback,renderer_assets=asset_uris,still_authorized=still_current)
    def check_hooks(owner,route,rpc,original):
        return (getattr(owner,"profile_id",None)==window.native_profile_id
             and route is binding.mount.route and getattr(owner,"jarvis_chat",None) is route
             and type(rpc) is PrivateChatRPC and rpc.scope_token is window.scope_token
             and rpc.profile==window.browser_profile and rpc.documentary_chat_configured is True
             and inspect.iscoroutinefunction(original) and getattr(original,"scope_token",None) is window.scope_token
             and still_current())
    hooks=build_factual_hooks(window,verify_source_install=verify_install,verify_renderer=verify_renderer,
        check_installed_hooks=check_hooks,isolated_origin=node,
        approved_recipe_browser_ack_marker_current=ack_link.marker_scope_current if ack_link is not None else None,
        **readback,**policy)
    write_once(job/"native-runtime.once",canonical({"schema":1,"job_id":spec["job_id"],"package_sha256":PACKAGE_SHA})+b"\n")
    task=asyncio.create_task(start_gateway(config=config,sessions_only=True,private_jarvis=hooks))
    marker=stage/"window-ready.json"
    ack_task=None
    try:
        until=min(stop_at,loop.time()+45)
        while not os.path.lexists(marker):
            if task.done():
                await task
                raise Refuse("NATIVE_EXIT_WITHOUT_READY")
            if loop.time()>=until:
                # The genuine bootstrap owns signal handling and keeps any uncertain lock.
                os.kill(os.getpid(),signal.SIGTERM)
                await task
                raise Refuse("NATIVE_STARTUP_DEADLINE")
            await asyncio.sleep(.075)
        need(not task.done() and still_current(),"NATIVE_EXIT_OR_EXPIRED_BEFORE_READY")
        ready_sha=_ready_marker(job,node)
        if ack_link is not None:
            ack_task=asyncio.create_task(ack_link.serve(deadline=stop_at))
        state={"schema":"JARVIS-M01-NATIVE-ONLY/1","state":"NATIVE_UDS_READY_ONLY",
               "job_id":spec["job_id"],"namespace":spec["namespace"],"origin":node.origin,
               "approved_workload_sha256":spec["approved_workload_sha256"],
               "native_profile":window.native_profile_id,"ui_profile":window.browser_profile,
               "window_ready_sha256":ready_sha,"package_sha256":PACKAGE_SHA}
        write_once(job/"native-status.json",canonical(state)+b"\n")
        print(canonical(state).decode("ascii"),flush=True)
        result=await task  # SIGTERM or native window expiry; no browser action, no fake ACK.
        need(result is True and not os.path.lexists(socket_path),"NATIVE_SHUTDOWN_UNCERTAIN")
        return {"schema":"JARVIS-M01-NATIVE-ONLY/1","state":"NATIVE_QUIESCED","job_id":spec["job_id"]}
    finally:
        try:
            if not task.done():
                # A local publication failure must not leave the true owner running.
                os.kill(os.getpid(),signal.SIGTERM)
                await asyncio.shield(task)
        finally:
            if ack_link is not None:
                ack_link.close()
            if ack_task is not None and not ack_task.done():
                ack_task.cancel()
            try:
                if ack_task is not None:
                    await asyncio.gather(ack_task,return_exceptions=True)
            finally:
                binding.retire_recipient()
                binding.retire_document_authority()

def prep_fixture(job,spec,documents):
    from jarvis.factual_local_authority import open_prepared_signers
    from jarvis.factual_stage_documents import prepare_l06_stage_inputs
    profile=canonical_dir(job/"profile",own=True)
    durable=canonical_dir(job/"durable",own=True)
    open_prepared_signers(profile,approved_public_sha256=spec["documentary_public_sha256"])
    need({p.name for p in durable.iterdir()}=={"archive"}
         and not any(canonical_dir(durable/"archive",own=True).iterdir()),"FRESH_DOCUMENT_STORE_REQUIRED")
    project,request_sha=documents
    p=prepare_l06_stage_inputs(durable_root=durable,project=project,owner=OWNER,recipient=RECIPIENT)
    need(p["project"]==project and p["request_sha256"]==request_sha,"PREPARED_DOCUMENT_PIN_MISMATCH")
    print(canonical({"schema":1,"state":"FIXTURE_PREPARED_DISABLED",
                     "fixture_request_sha256":request_sha}).decode("ascii"),flush=True)

def main(argv=None):
    ap=argparse.ArgumentParser()
    ap.add_argument("verb",choices=("preflight","prepare-corpus","launch"))
    ap.add_argument("--runtime",type=Path)
    ap.add_argument("--job",type=Path)
    ap.add_argument("--expected-plan-sha256")
    ap.add_argument("--firefox-recipe-ack-fds",nargs=2,type=int)
    args=ap.parse_args(argv)
    need(args.firefox_recipe_ack_fds is None or args.verb=="launch",
         "FIREFOX_ACK_LINK_LAUNCH_ONLY")
    if args.verb=="preflight":
        runtime_versions()
        openssl_owner()
        deny_ip_sockets()
        print("NATIVE_LOCAL_PREREQUISITES_OK",flush=True)
        return
    need(args.runtime is not None and args.job is not None and HEX(args.expected_plan_sha256),"NATIVE_EXPLICIT_PLAN_REQUIRED")
    job,spec,dist,assets,receipt,documents=inspect_runtime_and_job(args)
    if args.verb=="prepare-corpus":
        return prep_fixture(job,spec,documents)
    fds=None if args.firefox_recipe_ack_fds is None else tuple(args.firefox_recipe_ack_fds)
    out=asyncio.run(start_one(job,spec,dist,assets,receipt,documents,firefox_ack_fds=fds))
    write_once(job/"native-exit.json",canonical(out)+b"\n")
    print(canonical(out).decode("ascii"),flush=True)

if __name__=="__main__":
    try:
        main()
    except Refuse as e:
        sys.exit("J1_NATIVE_REFUSED:"+str(e))
    except Exception as e:
        frames=traceback.extract_tb(e.__traceback__)
        term=frames[-1]
        sys.exit("J1_NATIVE_REFUSED:"+type(e).__name__+":"+Path(term.filename).name+":"+str(term.lineno))
