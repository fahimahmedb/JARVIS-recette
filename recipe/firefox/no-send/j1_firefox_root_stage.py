"""Root-only installer for one approved, private GitHub-hosted recipe job.

Never run on Oracle, a desktop, a non-hosted runner or an unapproved action.
The private asset is input data; root executes only the separately pinned
systemd bootstrap after sealed extraction into a new owned stage.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time

_REPO="fahimahmedb/JARVIS-recette"
_ROOT=Path("/var/lib")
_POS={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux","RUNNER_ARCH":"ARM64",
      "GITHUB_REPOSITORY":_REPO,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"fahimahmedb",
      "GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":"refs/heads/Claude"}
_FX_BOOT="j1-firefox-systemd-bootstrap.py"
_ENTRY="j1-firefox-payload.py"
_BASE="base-runtime/sources/"
_OPERATOR="operator-venv/lib/python3.14/site-packages/"
_NATIVE="native-venv/lib/python3.14/site-packages/"
_PY="cpython/bin/python3.14"
_LIB="python-lib-only/libpython3.14.so.1.0"
_PY_PIN="b2d127e1ab78cb265248593200a0e644b54aed60b0fe03a63c91495822895201"
_LIB_PIN="af69f42e499abf0917f37ba1be3fc8614c58511eb1e203741dea1a45825859c5"
_GECKO="os-tools/geckodriver"
_GECKO_PIN="aed949129c68c12ff52db53eab4a260bc865b63080c050342fb8dc6dd6e684ee"
_GECKO_BYTES=5_689_680
# Only actual, separately hashed public Certifi trust bundles. Do not allow
# general PEMs, CA creation, or new trust on the OS/NSS side.
_PUBLIC_CERTIFI={
    _NATIVE+"certifi/cacert.pem":[238_856,"50f79f98dac192b20dbf73f35c56f0b0c557ab267ff5199d1117cc1180b70785","0444"],
    _OPERATOR+"certifi/cacert.pem":[223_646,"bb92c6ac31c92f4f553bffd6bf093db02c858c23e111b0b4df9bafa3fdbe00d1","0444"],
}
_TOP={_GECKO,*_PUBLIC_CERTIFI,"payload-config.json","approved-l06-input-pins.json","jarvis-m06-firefox-native-projected-overlay.json",
      "JARVIS-J1-firefox-ack-renderer-dev.tar.gz",_FX_BOOT,_ENTRY}


class Rejected(Exception):
    pass


_ROOT_STAGE_CODES=frozenset(('APPROVED_WHEEL_INSTALLATION_ABSENT', 'BOOTSTRAP_NOT_APPROVED', 'DISPOSABLE_ARM64_ROOT_INSTALLER_ONLY', 'FIREFOX_SYSTEM_OPERATOR_DID_NOT_PROVE_COMPLETION', 'FIREFOX_SYSTEM_OPERATOR_PROOF_MISSING', 'FIRST_PRIVATE_RECIPE_DISPATCH_ONLY', 'OPERATOR_SOURCE_SCOPE', 'PRIVATE_KIT_PIN_MISMATCH', 'PRIVATE_STAGE_CERTIFI_PUBLIC_CA_PIN', 'PRIVATE_STAGE_DECLARATION_SCOPE', 'PRIVATE_STAGE_INDEX_REQUIRED', 'PRIVATE_STAGE_INPUT_CHANGED', 'PRIVATE_STAGE_MEMBER_PIN', 'PRIVATE_STAGE_MEMBER_SCOPE', 'PRIVATE_STAGE_OFFICIAL_GECKODRIVER_OWNER_MODE', 'PRIVATE_STAGE_OFFICIAL_GECKODRIVER_PIN', 'PRIVATE_STAGE_PYTHON_LINEAGE', 'PRIVATE_STAGE_TOTAL_LIMIT', 'SEALED_KIT_PATH', 'SEALED_KIT_SIZE_OR_TYPE', 'STAGE_PARENT_NOT_APPROVED', 'STAGE_PROGRAM_NOT_APPROVED'))
_BOOTSTRAP_STATUS_CODES=frozenset(('APPROVED_JOB_DISPATCH_SCOPE', 'APPROVED_JOB_NOT_READONLY', 'APPROVED_JOB_OUTSIDE_STAGE', 'BOOTSTRAP_FileNotFoundError', 'BOOTSTRAP_NotADirectoryError', 'BOOTSTRAP_OSError', 'BOOTSTRAP_PermissionError', 'BOOTSTRAP_TimeoutExpired', 'BOOTSTRAP_UnicodeError', 'BOOTSTRAP_ValueError', 'CANONICAL_OPERATOR_PATH_REQUIRED', 'DIAGNOSTIC_PHASE_RETIREMENT_UNPROVEN', 'DISPOSABLE_ARM64_SYSTEM_OPERATOR_REQUIRED', 'EXACT_INPUT_PIN_MISMATCH', 'EXACT_LOCAL_PURGE_UNPROVEN', 'FIREFOX_PAYLOAD_DEADLINE', 'FIREFOX_PAYLOAD_NOT_QUIESCED', 'FIREFOX_PAYLOAD_SERVICE_FAILED', 'FIRST_PRIVATE_RECIPE_DISPATCH_CONTEXT_REQUIRED', 'LOCAL_SYSTEM_MANAGER_FileNotFoundError', 'LOCAL_SYSTEM_MANAGER_NotADirectoryError', 'LOCAL_SYSTEM_MANAGER_OSError', 'LOCAL_SYSTEM_MANAGER_PermissionError', 'LOCAL_SYSTEM_MANAGER_REJECTED', 'LOCAL_SYSTEM_MANAGER_STATE_UNAVAILABLE', 'LOCAL_SYSTEM_MANAGER_TimeoutExpired', 'LOCAL_SYSTEM_MANAGER_UnicodeError', 'LOCAL_SYSTEM_MANAGER_ValueError', 'MISSING_EXACT_MANIFEST_PIN', 'NAMESPACE_HAS_NONLOOPBACK_ROUTE', 'NAMESPACE_NOT_LOOPBACK_ONLY', 'OPERATOR_INTERRUPTED', 'PAYLOAD_ALREADY_STARTED', 'PRIVATE_NAMESPACE_HOLDER_CHANGED', 'PRIVATE_NAMESPACE_HOLDER_EXITED', 'PRIVATE_NAMESPACE_HOLDER_NOT_ACTIVE', 'PRIVATE_NAMESPACE_IS_HOST', 'PRIVATE_RUNTIME_ALREADY_PRESENT', 'PRIVATE_RUNTIME_OWNER_NOT_PROVEN', 'PRIVATE_SOCKET_NOT_ACTIVE', 'PYTHON_LIBRARY_SCOPE_NOT_EXACT', 'PYTHON_RUNTIME_NOT_EXACT_ARM64', 'RECEIPT_NAME_REFUSED', 'RECIPE_ATTESTED_RECEIPT_MISSING', 'ROOT_OWNED_INPUT_REJECTED', 'ROOT_OWNED_OPERATOR_PATH_REQUIRED', 'SEALED_PAYLOAD_RECEIPT_INVALID', 'SEALED_PAYLOAD_RECEIPT_NOT_AVAILABLE', 'SYSTEM_MANAGER_REQUIRED', 'TRANSIENT_UNIT_CGROUP_NOT_EMPTY', 'TRANSIENT_UNIT_NAME_ALREADY_PRESENT', 'TRANSIENT_UNIT_RETIREMENT_NOT_PROVEN', 'UNIT_OWNERSHIP_NOT_EXACT', 'VENV_PYTHON_NOT_EXACT', 'WINDOW_STAGE_OUTSIDE_APPROVED_PARENT'))
_NATIVE_ENTERED="NATIVE_SUPERVISOR_ENTERED_OUTCOME_UNVERIFIED"


_NO_SEND_PHASE_CODES=frozenset(('PYTHON_ENTERED', 'TRUSTED_PAYLOAD_IMPORTS', 'APPROVED_NO_SEND_UNIT', 'PRIVATE_HTTPS_SOCKET_ADOPTED', 'APP_SOURCE_AND_RENDERER_VERIFIED', 'FRESH_TEST_IDENTITY_PREPARED', 'EXACT_TEST_CORPUS_PREPARED', 'FIREFOX_SANDBOX_ATTESTED', 'NATIVE_GUARD_AND_PRIVATE_BRIDGE_READY', 'NATIVE_BASIC_SCREEN_CLEARED', 'TRUE_COMPOSER_VISIBLE', 'FIREFOX_AND_NATIVE_RETIRED', 'PHASE_CHANNEL_ABSENT', 'PHASE_CHANNEL_UNVERIFIED', 'PYTHON_ENTRY_NOT_ATTESTED'))
_EXACT_RETIREMENT="FIREFOX_NO_SUBMIT_RETIREMENT:UNITS_RUNTIME_CONTROLS_RETIRED"
_SUPERVISOR_WAIT_S=225
_SUPERVISOR_RETIRE_GRACE_S=115

def _extract_diagnostic_status(value):
    if type(value) is not str or len(value)>512:
        return "",False
    found=[]
    reasons=[]
    retirements=0
    for line in value.splitlines():
        if line.startswith("FIREFOX_NO_SUBMIT_PHASE:"):
            k=line.partition(":")[2]
            if k in _NO_SEND_PHASE_CODES:
                found.append(k)
        elif line==_EXACT_RETIREMENT:
            retirements+=1
        elif line.startswith("FIREFOX_RUN_NOT_QUALIFIED:"):
            reasons.append(line)
    if len(found)==1:
        print("FIREFOX_NO_SUBMIT_PHASE:"+found[0],file=sys.stderr)
    return (reasons[0]+"\n" if len(reasons)==1 else ""),retirements==1


def _bounded_supervisor(cmd,env):
    # The existing active window and RuntimeMaxSec are unchanged. Extra time
    # after SIGTERM is exclusively for the sealed operator's bounded finally.
    process=subprocess.Popen(cmd,env=env,stdin=subprocess.DEVNULL,text=True,
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    timed_out=False
    try:
        try:
            stdout,stderr=process.communicate(timeout=_SUPERVISOR_WAIT_S)
        except subprocess.TimeoutExpired:
            timed_out=True
            process.terminate()
            try:
                stdout,stderr=process.communicate(timeout=_SUPERVISOR_RETIRE_GRACE_S)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise
        return process.returncode,stdout,stderr,timed_out
    finally:
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()


def _bootstrap_code(value):
    # The pinned bootstrap already constrains its systemd logs. Do not copy
    # either stdout or stderr; only carry its exact one-line reason code.
    prefix="FIREFOX_RUN_NOT_QUALIFIED:"
    if type(value) is str and len(value)<=256 and value.startswith(prefix) and value.endswith("\n"):
        label=value[len(prefix):-1]
        if label in _BOOTSTRAP_STATUS_CODES:
            return "SUPERVISOR_"+label
    return "SUPERVISOR_COMPLETION_NOT_PROVEN"


def need(v,code):
    if not v:
        raise Rejected(code)


def canonical(v):
    return json.dumps(v,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(x,n=64):
    return type(x) is str and re.fullmatch(r"[a-f0-9]{%s}"%n,x) is not None


def scope_name(n):
    if type(n) is not str or len(n)>400 or not re.fullmatch(r"[A-Za-z0-9_.+@/ (){}\[\]=-]+",n):
        return False
    p=PurePosixPath(n)
    if p.is_absolute() or p.as_posix()!=n or any(x in (".","..") for x in p.parts):
        return False
    if n in _TOP or ("/" not in n and re.fullmatch(r"(?:j1_recipe_|recipe_)[A-Za-z0-9_]+[.]py",n)):
        return True
    banned={".git",".env","auth.json","session-token","ssh","__pycache__"}
    if (any(x in banned for x in p.parts) or n.endswith((".key",".pem",".pfx",".pyc",".sqlite",".sqlite3"))):
        return False
    return n.startswith((_BASE,_OPERATOR,_NATIVE,"cpython/", "python-lib-only/"))


def exact_source(argv,commit):
    need(os.geteuid()==0 and os.uname().sysname=="Linux" and os.uname().machine=="aarch64",
         "DISPOSABLE_ARM64_ROOT_INSTALLER_ONLY")
    need({k:os.environ.get(k) for k in _POS}==_POS and os.environ.get("GITHUB_SHA")==commit
         and sha(commit,40) and re.fullmatch(r"[1-9][0-9]{6,20}",os.environ.get("GITHUB_RUN_ID","")),
         "FIRST_PRIVATE_RECIPE_DISPATCH_ONLY")
    need(argv.resolve(strict=True)==argv and argv.is_absolute(),"OPERATOR_SOURCE_SCOPE")
    for p in (argv,*argv.parents):
        s=p.lstat()
        need(s.st_uid==0 and not s.st_mode&0o022 and not stat.S_ISLNK(s.st_mode),"OPERATOR_SOURCE_SCOPE")


def write(path,b,mode=0o444):
    path.parent.mkdir(parents=True,exist_ok=True)
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,mode),"wb") as w:
        w.write(b)
        w.flush()
        os.fsync(w.fileno())
    path.chmod(mode)


def member_allowed_size(n,m):
    return 0<=m.size<=150_000_000 and (m.isfile() and not m.issparse() and m.name==n)


def extract(asset, expected_bytes, expected_sha, dest):
    need(asset.is_absolute() and asset==asset.resolve(strict=True) and sha(expected_sha),
         "SEALED_KIT_PATH")
    with os.fdopen(os.open(asset,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_size==expected_bytes and st.st_nlink==1
             and 1<=expected_bytes<=1_073_741_824 and not st.st_mode&0o022,
             "SEALED_KIT_SIZE_OR_TYPE")
        actual=hashlib.file_digest(f,"sha256").hexdigest()
        need(actual==expected_sha,"PRIVATE_KIT_PIN_MISMATCH")
        f.seek(0)
        with tarfile.open(fileobj=f,mode="r:gz") as t:
            first=t.next()
            need(first is not None and first.name=="STAGE-INDEX.json" and member_allowed_size(first.name,first)
                 and 1<=first.size<=16_000_000,"PRIVATE_STAGE_INDEX_REQUIRED")
            data=t.extractfile(first).read(first.size+1)
            index=json.loads(data)
            need(canonical(index)==data and type(index) is dict and set(index)=={"schema","pins","files"}
                 and index["schema"]=="JARVIS-M06-DISPOSABLE-FIREFOX-STAGE-INDEX/1"
                 and type(index["files"]) is dict and 1<=len(index["files"])<=55_000,
                 "PRIVATE_STAGE_INDEX_REQUIRED")
            declarations=index["files"]
            need((_TOP|{_PY,_LIB})<=declarations.keys() and all(scope_name(n) for n in declarations)
                 and all(n==_LIB or not n.startswith("python-lib-only/") for n in declarations),
                 "PRIVATE_STAGE_DECLARATION_SCOPE")
            need(all(declarations[k]==v for k,v in _PUBLIC_CERTIFI.items()),
                 "PRIVATE_STAGE_CERTIFI_PUBLIC_CA_PIN")
            consumed=set()
            sum_bytes=0
            while (m:=t.next()) is not None:
                n=m.name
                need(n not in consumed and n in declarations and member_allowed_size(n,m),"PRIVATE_STAGE_MEMBER_SCOPE")
                row=declarations[n]
                need(type(row) is list and len(row)==3 and type(row[0]) is int and row[0]==m.size
                     and sha(row[1]) and row[2] in ("0444","0555"),"PRIVATE_STAGE_MEMBER_PIN")
                raw=t.extractfile(m).read(m.size+1)
                need(len(raw)==m.size and digest(raw)==row[1],"PRIVATE_STAGE_MEMBER_PIN")
                sum_bytes+=m.size
                need(sum_bytes<=2_500_000_000,"PRIVATE_STAGE_TOTAL_LIMIT")
                write(dest/n,raw,int(row[2],8))
                consumed.add(n)
            need(declarations[_GECKO]==[_GECKO_BYTES,_GECKO_PIN,"0555"],
                 "PRIVATE_STAGE_OFFICIAL_GECKODRIVER_PIN")
            gecko=(dest/_GECKO).lstat()
            need(stat.S_ISREG(gecko.st_mode) and
                 (gecko.st_uid,gecko.st_gid,stat.S_IMODE(gecko.st_mode))==(0,0,0o555),
                 "PRIVATE_STAGE_OFFICIAL_GECKODRIVER_OWNER_MODE")
            need(consumed==declarations.keys() and declarations[_PY][1:]==[_PY_PIN,"0555"]
                 and declarations[_LIB][1:]==[_LIB_PIN,"0444"],
                 "PRIVATE_STAGE_PYTHON_LINEAGE")
        now=asset.lstat()
        identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns,s.st_mtime_ns)
        need(identity(now)==identity(st)==identity(os.fstat(f.fileno())),"PRIVATE_STAGE_INPUT_CHANGED")
    return index["pins"]


def venvs(stage):
    home=stage/"cpython"/"bin"
    for name in ("operator-venv","native-venv"):
        amount=stage/name/"lib"/"python3.14"/"site-packages"
        need(amount.is_dir() and any(amount.iterdir()),"APPROVED_WHEEL_INSTALLATION_ABSENT")
        b=stage/name/"bin"
        b.mkdir(mode=0o755)
        os.symlink(str(stage/_PY),b/"python")  # closed, one admitted exact link per venv
        write(stage/name/"pyvenv.cfg",("home = "+str(home)+"\ninclude-system-site-packages = false\n"
             "version = 3.14.9\nexecutable = "+str(stage/_PY)+"\n").encode("ascii"))


def run(argv, *, phase):
    a=argparse.ArgumentParser()
    a.add_argument("--asset",required=True,type=Path)
    a.add_argument("--asset-size",required=True,type=int)
    a.add_argument("--asset-sha256",required=True)
    a.add_argument("--approved-commit",required=True)
    a.add_argument("--approved-bootstrap-sha256",required=True)
    a.add_argument("--approved-payload-sha256",required=True)
    opt=a.parse_args(argv)
    exact_source(Path(__file__),opt.approved_commit)
    need(sha(opt.approved_bootstrap_sha256) and sha(opt.approved_payload_sha256) and sha(opt.asset_sha256),
         "BOOTSTRAP_NOT_APPROVED")
    base_id=digest(canonical([_REPO,opt.approved_commit,int(os.environ["GITHUB_RUN_ID"]),1,opt.asset_sha256]))
    window=base_id[:12]
    stage=_ROOT/("jarvis-recette-stage-"+window)
    phase[0]="VERIFY_AND_EXTRACT_EXACT_KIT"
    s=_ROOT.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,"STAGE_PARENT_NOT_APPROVED")
    stage.mkdir(mode=0o700)
    original=stage.lstat()
    supervisor_may_have_started=False
    retirement_attested=False
    runtime=Path("/run")/("jarvis-j1-"+window)
    controls=_ROOT/("jarvis-j1-"+window+"-controls")
    try:
        pins=extract(opt.asset,opt.asset_size,opt.asset_sha256,stage)
        phase[0]="VERIFY_STAGE_PROGRAM_AND_VENVS"
        need(type(pins) is dict and set(pins)=={"hermes","jarvis","overlay","renderer","chat_config_semantics","fixture","driver"}
             and all(sha(v,40 if k in ("hermes","jarvis") else 64) for k,v in pins.items())
             and digest((stage/"payload-config.json").read_bytes())==pins["driver"]
             and digest((stage/_FX_BOOT).read_bytes())==opt.approved_bootstrap_sha256
             and digest((stage/_ENTRY).read_bytes())==opt.approved_payload_sha256,
             "STAGE_PROGRAM_NOT_APPROVED")
        venvs(stage)
        phase[0]="SEAL_STAGE_AND_APPROVED_PLAN"
        scope=digest(canonical([base_id,"private-systemd-generation",pins]))
        plan={"schema":"JARVIS-M06-ISOLATED-FIREFOX-A-GITHUB-JOB/1","repository":_REPO,
              "dispatch":"workflow_dispatch","run_id":int(os.environ["GITHUB_RUN_ID"]),"attempt":1,
              "approved_commit":opt.approved_commit,"purpose":"j1-firefox-chat-visible-no-submit-v1",
              "state":"/run/jarvis-j1-"+window,"scope_sha256":scope,"asset_sha256":opt.asset_sha256,
              "origin":"https://j1-"+window+".offline.ts.net","expires_utc":int(time.time())+190,"pins":pins}
        approved=canonical(plan)
        path=stage/"approved-job.json"
        write(path,approved)
        # Seal every owned directory, including read-only program and libraries.
        for folder,_,_ in os.walk(stage,topdown=False):
            os.chmod(folder,0o555,follow_symlinks=False)
        env={k:os.environ[k] for k in _POS}
        env["GITHUB_RUN_ID"]=os.environ["GITHUB_RUN_ID"]
        env["GITHUB_SHA"]=opt.approved_commit
        env.update(PATH="/usr/bin:/bin",LANG="C.UTF-8")
        cmd=["/usr/bin/python3","-IB",str(stage/_FX_BOOT),"--window",window,"--stage",str(stage),
             "--approved-job",str(path),"--approved-job-sha256",digest(approved),
             "--payload-sha256",opt.approved_payload_sha256,"--verified-asset-sha256",opt.asset_sha256]
        phase[0]=_NATIVE_ENTERED
        supervisor_may_have_started=True
        code,stdout,stderr,timed_out=_bounded_supervisor(cmd,env)
        known_stderr,exact_retirement=_extract_diagnostic_status(stderr)
        retirement_attested=(code in (0,2) and exact_retirement
                             and not os.path.lexists(runtime) and not os.path.lexists(controls))
        if retirement_attested:
            print(_EXACT_RETIREMENT,file=sys.stderr,flush=True)
        if timed_out:
            raise subprocess.TimeoutExpired(cmd,_SUPERVISOR_WAIT_S)
        if code!=0:
            raise Rejected(_bootstrap_code(known_stderr))
        need(retirement_attested,"FIREFOX_SYSTEM_OPERATOR_PROOF_MISSING")
        row=json.loads(stdout)
        need(type(row) is dict and row.get("scope")=="ONE_PRIVATE_FIREFOX_COMPOSER_NO_SUBMIT"
             and row.get("exact_unit_runtime_purge") is True
             and row.get("state")=="FIREFOX_NATIVE_CHAT_VISIBLE_NO_SUBMIT_AND_RETIREMENT_VERIFIED"
             and sha(row.get("receipt_sha256")),"FIREFOX_SYSTEM_OPERATOR_PROOF_MISSING")
        print(canonical({k:row[k] for k in ("scope","state","exact_unit_runtime_purge","receipt_sha256")}).decode("ascii"))
        return 0
    finally:
        st=stage.lstat()
        # No missing directory, interrupted command or exit code alone is
        # proof of retirement. Preserve the staged inode if the supervisor
        # could have acted and its exact bounded witness is missing.
        if supervisor_may_have_started and not retirement_attested:
            print("FIREFOX_NO_SUBMIT_RETIREMENT:UNPROVEN_STAGE_RETAINED",file=sys.stderr,flush=True)
        if ((st.st_dev,st.st_ino)==(original.st_dev,original.st_ino) and shutil.rmtree.avoids_symlink_attacks
                and (not supervisor_may_have_started or retirement_attested)
                and not os.path.lexists(runtime) and not os.path.lexists(controls)):
            shutil.rmtree(stage)


if __name__=="__main__":
    os.umask(0o077)
    phase=["VERIFY_DISPOSABLE_OPERATOR"]
    try:
        raise SystemExit(run(sys.argv[1:],phase=phase))
    except Rejected as error:
        allowed=(_ROOT_STAGE_CODES|{"SUPERVISOR_"+code for code in _BOOTSTRAP_STATUS_CODES}
                 |{"SUPERVISOR_COMPLETION_NOT_PROVEN"})
        reason=error.args[0] if len(error.args)==1 and error.args[0] in allowed else "OPERATOR_GUARD_REFUSED"
    except subprocess.TimeoutExpired:
        reason="NATIVE_SUPERVISOR_DEADLINE_UNVERIFIED"
    except FileExistsError:
        reason="OUTPUT_ALREADY_EXISTS_NO_REPLACE"
    except FileNotFoundError:
        reason="REQUIRED_PATH_MISSING"
    except PermissionError:
        reason="FILESYSTEM_PERMISSION"
    except OSError:
        reason="FILESYSTEM_REFUSED"
    except (ValueError,TypeError,KeyError,tarfile.TarError):
        reason="DECLARATION_OR_ARCHIVE_INVALID"
    timing="OUTCOME_UNKNOWN_NO_RESUBMIT" if phase[0]==_NATIVE_ENTERED else "BLOCKED_BEFORE_SEND"
    raise SystemExit(timing+":FIREFOX_STAGE_OR_OPERATOR_NOT_QUALIFIED:"+phase[0]+":"+reason) from None
