#!/usr/bin/python3
"""Root-holder bootstrap for one already-authorized disposable GitHub ARM64 job.

No network request, global setting, credential lookup, installation or checkout.
No Firefox/Hermes code ever runs as the operator. Run only from a separately
approved, pinned GitHub workflow; environment checks are not a grant.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import time

VERIFIED_REPO = "fahimahmedb/JARVIS-recette"
SYSTEMCTL = "/usr/bin/systemctl"
SYSTEMD_RUN = "/usr/bin/systemd-run"
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
            "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"}
USERNS_MAX_SECONDS = 235
RECIPE_MAX_SECONDS = 185
STAGING_MAX_BYTES = 65536
RECEIPT_MAX_BYTES = 65536
PYTHON_ELF = "b2d127e1ab78cb265248593200a0e644b54aed60b0fe03a63c91495822895201"
LIBPYTHON_ELF = "af69f42e499abf0917f37ba1be3fc8614c58511eb1e203741dea1a45825859c5"
LIBPYTHON_NAME = "libpython3.14.so.1.0"
PAYLOAD_SCOPE = "ONE_PRIVATE_FIREFOX_COMPOSER_NO_SUBMIT"
PAYLOAD_SUCCESS = "FIREFOX_NATIVE_CHAT_VISIBLE_NO_SUBMIT_AND_RETIREMENT_VERIFIED"
EXACT_RECEIPT = json.dumps({"scope": PAYLOAD_SCOPE, "state": PAYLOAD_SUCCESS},
                           separators=(",", ":"), sort_keys=True).encode("ascii")


class Blocked(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Blocked(reason)


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--window", required=True)
    p.add_argument("--stage", required=True, type=Path)
    p.add_argument("--approved-job", required=True, type=Path)
    p.add_argument("--approved-job-sha256", required=True)
    p.add_argument("--payload-sha256", required=True)
    p.add_argument("--verified-asset-sha256", required=True)
    p.add_argument("--receipt-file", default="firefox-a-only-receipt.json")
    return p.parse_args()


_KNOWN_DIAGNOSTIC_PHASES=('PYTHON_ENTERED', 'TRUSTED_PAYLOAD_IMPORTS', 'APPROVED_NO_SEND_UNIT', 'PRIVATE_HTTPS_SOCKET_ADOPTED', 'APP_SOURCE_AND_RENDERER_VERIFIED', 'FRESH_TEST_IDENTITY_PREPARED', 'EXACT_TEST_CORPUS_PREPARED', 'FIREFOX_SANDBOX_ATTESTED', 'NATIVE_GUARD_AND_PRIVATE_BRIDGE_READY', 'NATIVE_BASIC_SCREEN_CLEARED', 'TRUE_COMPOSER_VISIBLE', 'FIREFOX_AND_NATIVE_RETIRED')


def local_phase_head(path,original):
    if original is None:
        return "PHASE_CHANNEL_ABSENT"
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC),"rb") as f:
        now=os.fstat(f.fileno())
        if ((now.st_dev,now.st_ino)!=(original.st_dev,original.st_ino)
                or not stat.S_ISREG(now.st_mode)
                or (now.st_uid,now.st_gid,stat.S_IMODE(now.st_mode),now.st_nlink)!=(0,0,0o600,1)
                or not 0<=now.st_size<=2048):
            return "PHASE_CHANNEL_UNVERIFIED"
        body=f.read(2049)
        after=os.fstat(f.fileno())
        before_id=(now.st_dev,now.st_ino,now.st_size,now.st_mtime_ns,now.st_ctime_ns)
        if before_id!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            return "PHASE_CHANNEL_UNVERIFIED"
    if not body:
        return "PYTHON_ENTRY_NOT_ATTESTED"
    try:
        events=tuple(body.decode("ascii").splitlines())
        if not body.endswith(b"\n") or events!=_KNOWN_DIAGNOSTIC_PHASES[:len(events)]:
            return "PHASE_CHANNEL_UNVERIFIED"
        return events[-1]
    except (UnicodeError,IndexError):
        return "PHASE_CHANNEL_UNVERIFIED"


def require_context(window):
    context = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
               "RUNNER_OS": "Linux", "RUNNER_ARCH": "ARM64",
               "GITHUB_REPOSITORY": VERIFIED_REPO, "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_ACTOR": "fahimahmedb", "GITHUB_RUN_ATTEMPT": "1"}
    need(os.geteuid() == 0 and os.uname().sysname == "Linux" and os.uname().machine == "aarch64",
         "DISPOSABLE_ARM64_SYSTEM_OPERATOR_REQUIRED")
    need(all(os.environ.get(k) == v for k, v in context.items())
         and re.fullmatch(r"[1-9][0-9]{6,20}", os.environ.get("GITHUB_RUN_ID", ""))
         and re.fullmatch(r"[0-9a-f]{12}", window)
         and os.environ.get("GITHUB_REF") == "refs/heads/Claude",
         "FIRST_PRIVATE_RECIPE_DISPATCH_CONTEXT_REQUIRED")
    need(Path("/proc/1/comm").read_text("ascii").strip() == "systemd", "SYSTEM_MANAGER_REQUIRED")


def pinned_owned(path, *, directory=False):
    need(path.is_absolute() and path.resolve(strict=True) == path,
         "CANONICAL_OPERATOR_PATH_REQUIRED")
    for p in (path, *path.parents):
        s = p.lstat()
        mode_ok = stat.S_ISDIR(s.st_mode) if (p != path or directory) else stat.S_ISREG(s.st_mode)
        need(mode_ok and s.st_uid == 0 and not s.st_mode & 0o022,
             "ROOT_OWNED_OPERATOR_PATH_REQUIRED")
    return path


def bytes_pinned(path, pin, maximum):
    need(re.fullmatch(r"[0-9a-f]{64}", pin), "MISSING_EXACT_MANIFEST_PIN")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        sb = os.fstat(f.fileno())
        need(stat.S_ISREG(sb.st_mode) and sb.st_uid == 0 and not sb.st_mode & 0o022
             and 0 < sb.st_size <= maximum, "ROOT_OWNED_INPUT_REJECTED")
        data = f.read(maximum + 1)
    need(len(data) == sb.st_size and hashlib.sha256(data).hexdigest() == pin, "EXACT_INPUT_PIN_MISMATCH")
    return data


def pinned_arm64_elf(path, pin, size):
    pinned_owned(path)
    data = bytes_pinned(path, pin, size)
    need(len(data) == size and data[:6] == b"\x7fELF\x02\x01"
         and int.from_bytes(data[18:20], byteorder="little") == 183,
         "PYTHON_RUNTIME_NOT_EXACT_ARM64")


def write_exclusive(path, content):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o444), "wb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())


def call(cmd, *, deadline=12, ignore=False):
    try:
        p = subprocess.run(cmd, env=SAFE_ENV, stdin=subprocess.DEVNULL, capture_output=True,
                           close_fds=True, timeout=deadline, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        if ignore:
            return b""
        raise Blocked("LOCAL_SYSTEM_MANAGER_" + type(e).__name__) from None
    if len(p.stdout) > 32768 or len(p.stderr) > 32768 or p.returncode != 0 and not ignore:
        raise Blocked("LOCAL_SYSTEM_MANAGER_REJECTED")
    return p.stdout


def properties(unit):
    fields = ("LoadState", "ActiveState", "SubState", "Description", "Transient",
              "MainPID", "ControlGroup", "Result", "ExecMainStatus")
    raw = call([SYSTEMCTL, "--system", "show", "--all", *(f"--property={f}" for f in fields), unit],
               deadline=5, ignore=True)
    result = dict(line.split("=", 1) for line in raw.decode("utf-8", "strict").splitlines() if "=" in line)
    need(result.get("LoadState") in {"loaded", "not-found", "error", "masked", "bad-setting"},
         "LOCAL_SYSTEM_MANAGER_STATE_UNAVAILABLE")
    return result


def same_unit(unit, label):
    p = properties(unit)
    if p["LoadState"] == "not-found":
        return None
    need(p["LoadState"] == "loaded" and p.get("Description") == label
         and p.get("Transient") == "yes", "UNIT_OWNERSHIP_NOT_EXACT")
    return p


def local_net_for(pid):
    expected = Path("/proc") / str(pid) / "net"
    interfaces = (expected / "dev").read_text("ascii").splitlines()[2:]
    need({line.partition(":")[0].strip() for line in interfaces} == {"lo"}, "NAMESPACE_NOT_LOOPBACK_ONLY")
    v4 = (expected / "route").read_text("ascii").splitlines()
    need(bool(v4) and v4[0].startswith("Iface")
         and all(line.split()[0] == "lo" for line in v4[1:] if line.split()),
         "NAMESPACE_HAS_NONLOOPBACK_ROUTE")
    try:
        v6 = (expected / "ipv6_route").read_text("ascii").splitlines()
    except FileNotFoundError:
        v6 = []
    need(all(line.split()[-1] == "lo" for line in v6 if line.split()), "NAMESPACE_HAS_NONLOOPBACK_ROUTE")


def encode_ns(s):
    return f"{s.st_dev}:{s.st_ino}"


def observe_held_ns(unit, label):
    row = same_unit(unit, label)
    need(row is not None and row.get("ActiveState") == "active"
         and re.fullmatch(r"[1-9][0-9]{0,8}", row.get("MainPID", "0")),
         "PRIVATE_NAMESPACE_HOLDER_NOT_ACTIVE")
    pid = int(row["MainPID"])
    pidfd = os.pidfd_open(pid)
    netfd = None
    try:
        need(not select.select([pidfd], [], [], 0)[0], "PRIVATE_NAMESPACE_HOLDER_EXITED")
        netfd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        observed = os.fstat(netfd)
        outer = os.stat("/proc/self/ns/net")
        need(encode_ns(observed) != encode_ns(outer), "PRIVATE_NAMESPACE_IS_HOST")
        local_net_for(pid)
        need(not select.select([pidfd], [], [], 0)[0]
             and encode_ns(os.stat(f"/proc/{pid}/ns/net")) == encode_ns(observed)
             and same_unit(unit, label).get("MainPID") == str(pid),
             "PRIVATE_NAMESPACE_HOLDER_CHANGED")
        return pidfd, netfd, encode_ns(observed), encode_ns(outer)
    except BaseException:
        if netfd is not None:
            os.close(netfd)
        os.close(pidfd)
        raise


def retired_cgroup(unit):
    path = Path("/sys/fs/cgroup/system.slice") / unit / "cgroup.events"
    try:
        facts = dict(line.split() for line in path.read_text("ascii").splitlines())
        return facts.get("populated") == "0"
    except FileNotFoundError:
        return True


def retire(unit, label):
    row = same_unit(unit, label)
    if row is not None:
        call([SYSTEMCTL, "--system", "stop", unit], deadline=13)
        later = same_unit(unit, label)
        if later is not None and later.get("ActiveState") == "failed":
            call([SYSTEMCTL, "--system", "reset-failed", unit], deadline=5)
        later = same_unit(unit, label)
        need(later is None or later.get("ActiveState") == "inactive",
             "TRANSIENT_UNIT_RETIREMENT_NOT_PROVEN")
    need(retired_cgroup(unit), "TRANSIENT_UNIT_CGROUP_NOT_EMPTY")


def exact_receipt(runtime, basename):
    # Only the sealed payload's deliberately nonsecret receipt, never logs.
    parent = runtime.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid != 0 and stat.S_IMODE(parent.st_mode) == 0o700,
         "PRIVATE_RUNTIME_OWNER_NOT_PROVEN")
    fd = os.open(runtime / basename, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        sb = os.fstat(f.fileno())
        need(stat.S_ISREG(sb.st_mode) and sb.st_uid == parent.st_uid and stat.S_IMODE(sb.st_mode) == 0o600
             and 0 < sb.st_size <= RECEIPT_MAX_BYTES, "SEALED_PAYLOAD_RECEIPT_NOT_AVAILABLE")
        raw = f.read(RECEIPT_MAX_BYTES + 1)
    need(len(raw) == sb.st_size and raw == EXACT_RECEIPT, "SEALED_PAYLOAD_RECEIPT_INVALID")
    return hashlib.sha256(raw).hexdigest()


def systemd_service_result(unit, label, deadline_ns):
    while time.monotonic_ns() < deadline_ns:
        p = same_unit(unit, label)
        need(p is not None and p.get("ActiveState") not in {"failed", "inactive"},
             "FIREFOX_PAYLOAD_SERVICE_FAILED")
        if p.get("ActiveState") == "active" and p.get("SubState") == "exited":
            need(p.get("Result") == "success" and p.get("ExecMainStatus") == "0"
                 and retired_cgroup(unit), "FIREFOX_PAYLOAD_NOT_QUIESCED")
            return
        time.sleep(0.35)
    raise Blocked("FIREFOX_PAYLOAD_DEADLINE")


def interrupt(*_args):
    raise Blocked("OPERATOR_INTERRUPTED")


def main():
    args = parse_args()
    require_context(args.window)
    os.umask(0o077)
    pinned_owned(Path(__file__))
    stage = pinned_owned(args.stage, directory=True)
    need(stage.parent == Path("/var/lib") and stage.name == "jarvis-recette-stage-" + args.window,
         "WINDOW_STAGE_OUTSIDE_APPROVED_PARENT")
    entry = pinned_owned(stage / "j1-firefox-payload.py")
    bytes_pinned(entry, args.payload_sha256, 1_000_000)
    plan_path = pinned_owned(args.approved_job)
    need(plan_path.parent == stage, "APPROVED_JOB_OUTSIDE_STAGE")
    plan = bytes_pinned(plan_path, args.approved_job_sha256, STAGING_MAX_BYTES)
    row = json.loads(plan)
    need(type(row) is dict and row.get("schema") == "JARVIS-M06-ISOLATED-FIREFOX-A-GITHUB-JOB/1"
         and row.get("purpose") == "j1-firefox-chat-visible-no-submit-v1"
         and row.get("repository") == VERIFIED_REPO and row.get("dispatch") == "workflow_dispatch"
         and type(row.get("run_id")) in (str, int) and str(row["run_id"]) == os.environ["GITHUB_RUN_ID"]
         and type(row.get("attempt")) is int and row["attempt"] == 1
         and re.fullmatch(r"[a-f0-9]{64}", args.verified_asset_sha256)
         and row.get("asset_sha256") == args.verified_asset_sha256
         and row.get("origin") == "https://j1-" + args.window + ".offline.ts.net"
         and row.get("state") == "/run/jarvis-j1-" + args.window,
         "APPROVED_JOB_DISPATCH_SCOPE")
    need(stat.S_IMODE(plan_path.stat().st_mode) == 0o444, "APPROVED_JOB_NOT_READONLY")
    python = stage / "operator-venv/bin/python"
    native = stage / "native-venv/bin/python"
    actual_python = stage / "cpython/bin/python3.14"
    for symlink in (python, native):
        pinned_owned(symlink.parent, directory=True)
        need(symlink.is_symlink() and symlink.lstat().st_uid == 0
             and symlink.resolve(strict=True) == actual_python, "VENV_PYTHON_NOT_EXACT")
    pinned_arm64_elf(actual_python, PYTHON_ELF, 72272)
    libonly = pinned_owned(stage / "python-lib-only", directory=True)
    libpython = libonly / LIBPYTHON_NAME
    need(sorted(p.name for p in libonly.iterdir()) == [LIBPYTHON_NAME]
         and stat.S_IMODE(libonly.stat().st_mode) == 0o555
         and stat.S_IMODE(libpython.lstat().st_mode) == 0o444, "PYTHON_LIBRARY_SCOPE_NOT_EXACT")
    pinned_arm64_elf(libpython, LIBPYTHON_ELF, 31760808)
    need(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,71}[.]json", args.receipt_file), "RECEIPT_NAME_REFUSED")

    base = "jarvis-j1-" + args.window
    unit, sock, holder = base + ".service", base + ".socket", base + "-scope.service"
    origin = "https://j1-" + args.window + ".offline.ts.net"
    label = "JARVIS private recipe " + args.window + " " + args.approved_job_sha256
    desc = {holder: label + " holder", sock: label + " socket", unit: label + " service"}
    runtime = Path("/run") / base
    control = Path("/var/lib") / (base + "-controls")
    for name in (unit, sock, holder):
        need(properties(name)["LoadState"] == "not-found", "TRANSIENT_UNIT_NAME_ALREADY_PRESENT")
    need(not os.path.lexists(runtime), "PRIVATE_RUNTIME_ALREADY_PRESENT")
    control.mkdir(mode=0o700)
    control_inode=control.lstat()
    receipt_sha = None
    trace=control/"diagnostic-phase"
    trace_inode=None
    created = []
    pidfd = netfd = None
    cleanup_errors = []
    manager_mutation_in_flight = False
    try:
        fd=os.open(trace,os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_WRONLY,0o600)
        try:
            trace_inode=os.fstat(fd)
        finally:
            os.close(fd)
        hosts = control / "hosts"
        write_exclusive(hosts, ("127.0.0.1 localhost " + origin[8:] + "\n::1 localhost ip6-localhost\n").encode("ascii"))
        created.append(holder)
        manager_mutation_in_flight = True
        call([SYSTEMD_RUN, "--system", "--unit=" + holder, "--service-type=exec",
              "--description=" + desc[holder], "--property=DynamicUser=yes",
              "--property=PrivateNetwork=yes", "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
              "--property=AmbientCapabilities=", "--property=ProtectSystem=strict",
              "--property=ProtectHome=yes", "--property=StandardOutput=null",
              "--property=StandardError=null", f"--property=RuntimeMaxSec={USERNS_MAX_SECONDS}s",
              "/usr/bin/sleep", str(USERNS_MAX_SECONDS + 1)])
        manager_mutation_in_flight = False
        pidfd, netfd, private_ns, host_ns = observe_held_ns(holder, desc[holder])
        nspath = f"/proc/{os.getpid()}/fd/{netfd}"
        need(not select.select([pidfd], [], [], 0)[0], "PRIVATE_NAMESPACE_HOLDER_EXITED")
        created.extend((unit, sock))
        deadline_ns = time.monotonic_ns() + RECIPE_MAX_SECONDS * 1_000_000_000
        manager_mutation_in_flight = True
        call([SYSTEMD_RUN, "--system", "--unit=" + base, "--service-type=exec",
              "--description=" + desc[unit],
              "--socket-property=Description=" + desc[sock],
              "--socket-property=ListenStream=127.0.0.1:443", "--socket-property=Accept=no",
              "--socket-property=FileDescriptorName=jarvis-j1-loopback443",
              "--socket-property=NetworkNamespacePath=" + nspath,
              "--socket-property=BindsTo=" + holder, "--socket-property=After=" + holder,
              "--socket-property=TriggerLimitIntervalSec=900s", "--socket-property=TriggerLimitBurst=1",
              "--property=NetworkNamespacePath=" + nspath, "--property=BindsTo=" + holder,
              "--property=After=" + holder,
              "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=", "--property=AmbientCapabilities=",
              "--property=DynamicUser=yes", "--property=PrivateTmp=yes", "--property=PrivateDevices=yes",
              "--property=PrivateIPC=yes", "--property=ProtectHome=yes", "--property=ProtectSystem=strict",
              "--property=ProtectKernelTunables=yes", "--property=ProtectControlGroups=yes",
              "--property=TemporaryFileSystem=/run:ro", "--property=TemporaryFileSystem=/var/lib:ro",
              "--property=RuntimeDirectory=" + base, "--property=RuntimeDirectoryMode=0700",
              f"--property=BindPaths={runtime}:{runtime}",
              f"--property=BindReadOnlyPaths={stage}:{stage}",
              f"--property=BindReadOnlyPaths={hosts}:/etc/hosts",
              "--property=StandardInput=null", f"--property=StandardOutput=append:{trace}", "--property=StandardError=null",
              "--property=Restart=no", "--property=RemainAfterExit=yes", "--property=KillMode=control-group",
              "--property=StartLimitIntervalSec=900s", "--property=StartLimitBurst=1",
              "--property=TimeoutStopSec=6s", f"--property=RuntimeMaxSec={RECIPE_MAX_SECONDS}s",
              "--property=MemoryMax=3G", "--property=TasksMax=256", "--property=WorkingDirectory=/",
              "--setenv=JARVIS_NETNS_ISOLATED=" + private_ns, "--setenv=JARVIS_NETNS_HOST=" + host_ns,
              "--setenv=JARVIS_HTTPS_ORIGIN=" + origin, "--setenv=JARVIS_RECIPE_STATE_DIR=" + str(runtime),
              "--setenv=JARVIS_RECIPE_CODE_DIR=" + str(stage),
              "--setenv=JARVIS_RECIPE_APPROVED_JOB_SHA256=" + args.approved_job_sha256,
              "--setenv=JARVIS_RECIPE_APPROVED_ASSET_SHA256=" + args.verified_asset_sha256,
              "--setenv=LD_LIBRARY_PATH=" + str(libonly),
              "--setenv=JARVIS_RECIPE_GITHUB_RUN_ID=" + os.environ["GITHUB_RUN_ID"],
              "--setenv=JARVIS_RECIPE_GITHUB_RUN_ATTEMPT=1",
              "--setenv=JARVIS_RECIPE_DEADLINE_MONOTONIC_NS=" + str(deadline_ns),
              str(python), "-IB", str(entry), "--approved-job", str(plan_path),
              "--approved-job-sha256", args.approved_job_sha256])
        manager_mutation_in_flight = False
        observed = same_unit(sock, desc[sock])
        need(observed is not None and observed.get("ActiveState") == "active", "PRIVATE_SOCKET_NOT_ACTIVE")
        need(not select.select([pidfd], [], [], 0)[0], "PRIVATE_NAMESPACE_HOLDER_EXITED")
        prepared = same_unit(unit, desc[unit])
        need(prepared is not None and prepared.get("ActiveState") == "inactive", "PAYLOAD_ALREADY_STARTED")
        manager_mutation_in_flight = True
        call([SYSTEMCTL, "--system", "start", unit], deadline=18)
        manager_mutation_in_flight = False
        systemd_service_result(unit, desc[unit], deadline_ns)
        receipt_sha = exact_receipt(runtime, args.receipt_file)
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        for name in (sock, unit, holder):
            if name in created:
                try:
                    retire(name, desc[name])
                except Exception:
                    cleanup_errors.append(name)
        for fd in (netfd, pidfd):
            if fd is not None:
                os.close(fd)
        if os.path.lexists(runtime):
            cleanup_errors.append("runtime")
        if not cleanup_errors and not manager_mutation_in_flight:
            # Do not let teardown touch a different path after the join.
            named_control=control.lstat()
            need(stat.S_ISDIR(named_control.st_mode) and
                 (named_control.st_dev,named_control.st_ino)==
                 (control_inode.st_dev,control_inode.st_ino),"DIAGNOSTIC_PHASE_RETIREMENT_UNPROVEN")
            # Scope joined; export a single fixed enum, never channel bytes.
            try:
                phase=local_phase_head(trace,trace_inode)
                named=trace.lstat()
                need(trace_inode is not None and (named.st_dev,named.st_ino)==
                     (trace_inode.st_dev,trace_inode.st_ino),"DIAGNOSTIC_PHASE_RETIREMENT_UNPROVEN")
                trace.unlink()
                print("FIREFOX_NO_SUBMIT_PHASE:"+phase,file=sys.stderr)
            except OSError:
                raise Blocked("DIAGNOSTIC_PHASE_RETIREMENT_UNPROVEN") from None
            (control / "hosts").unlink(missing_ok=True)
            control.rmdir()
        # A systemd mutation whose return was not observed is not evidence
        # of retirement, even if the currently inspected names are absent.
        need(not cleanup_errors and not manager_mutation_in_flight
             and not os.path.lexists(runtime) and not os.path.lexists(control),
             "EXACT_LOCAL_PURGE_UNPROVEN")
        print("FIREFOX_NO_SUBMIT_RETIREMENT:UNITS_RUNTIME_CONTROLS_RETIRED",file=sys.stderr,flush=True)
    need(receipt_sha is not None, "RECIPE_ATTESTED_RECEIPT_MISSING")
    print(json.dumps({"state": PAYLOAD_SUCCESS, "scope": PAYLOAD_SCOPE, "exact_unit_runtime_purge": True,
                      "receipt_sha256": receipt_sha}, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    try:
        main()
    except Blocked as e:
        print(f"FIREFOX_RUN_NOT_QUALIFIED:{e}", file=sys.stderr)
        raise SystemExit(2)
    except (OSError, ValueError, UnicodeError) as e:
        print("FIREFOX_RUN_NOT_QUALIFIED:BOOTSTRAP_" + type(e).__name__, file=sys.stderr)
        raise SystemExit(2)
