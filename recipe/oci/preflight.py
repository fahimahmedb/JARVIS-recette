"""Unpublished, no-submit, ARM64 CPython 3.14.11 compatibility rehearsal."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import sysconfig
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile


EXTRA = {"playwright", "greenlet", "pyee"}
SHA = re.compile(r"[0-9a-f]{64}")
PY_NAME = "cpython-3.14.11+20261215-aarch64-unknown-linux-gnu-install_only.tar.gz"
PY_URL = ("https://github.com/astral-sh/python-build-standalone/releases/download/20261215/"
          "cpython-3.14.11%2B20261215-aarch64-unknown-linux-gnu-install_only.tar.gz")
BROWSER_NAME = "chromium-headless-shell-linux-arm64.zip"
BROWSER_URL = ("https://playwright.download.prss.microsoft.com/dbazure/download/playwright/"
               "builds/chromium/1234/" + BROWSER_NAME)
BROWSER_PATH = "chrome-linux/headless_shell"
VENV_SETS = ("native76", "browser79")


class Blocked(RuntimeError):
    pass


def require(result, reason):
    if not result:
        raise Blocked(reason)


def digest(p, max_size=681574400):
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and not s.st_mode & 0o022 and
                0 < s.st_size <= max_size, "UNSAFE_ARTIFACT")
        return hashlib.file_digest(f, "sha256").hexdigest()


def elf_aarch64(p):
    with p.open("rb") as f:
        h = f.read(64)
    return len(h) == 64 and h[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", h, 18) == (183,)


def approved_manifest(p, pin):
    require(isinstance(pin, str) and SHA.fullmatch(pin) and digest(p, 128000) == pin, "UNAPPROVED_MANIFEST")
    m = json.loads(p.read_bytes())
    require(set(m) == {"schema", "python", "browser", "wheels", "rep_imports"} and
            m["schema"] == "JARVIS-M06-UBUNTU-ARM64-CP31411-PREFLIGHT-PINS/1", "MANIFEST_SCHEMA")
    require(m["python"] == {"name": PY_NAME, "url": PY_URL,
                             "sha256": "5426f31ae33f3ace9fed4fea4a381ba8d2592792778933de9e44ca20e2a1805c",
                             "max_size": 68157440} and
            m["browser"] == {"name": BROWSER_NAME, "url": BROWSER_URL,
                              "sha256": "b03443e1e1a60d06e07b6cdfe650b8c2bfcbb3db497d2b652f73dc6912f4ae15",
                              "size": 116380215}, "PUBLIC_PINS_CHANGED")
    names = set()
    filenames = set()
    for k, version, name, url, n, sha in m["wheels"]:
        pattern = r"https://files\.pythonhosted\.org/packages/[a-f0-9]{2}/[a-f0-9]{2}/[a-f0-9]{60}/"
        require(re.fullmatch(r"[a-z0-9-]+", k) and re.fullmatch(r"[A-Za-z0-9+.!_-]+", version) and
                re.fullmatch(r"[A-Za-z0-9+.!_-]+\.whl", name) and
                re.fullmatch(pattern + re.escape(name), url) and
                type(n) is int and 0 < n <= 67108864 and SHA.fullmatch(sha) and
                k not in names and name not in filenames, "WHEEL_PIN_FORMAT")
        names.add(k)
        filenames.add(name)
    require(len(names) == len(m["rep_imports"]) == 79 and names >= EXTRA and
            {r[0] for r in m["rep_imports"]} == names, "WHEEL_COUNT_OR_IMPORT_MAP")
    for (_, plain, ext) in m["rep_imports"]:
        require(all(re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*", mod)
                    for mod in (plain, ext) if mod is not None) and plain is not None, "IMPORT_PIN_FORMAT")
    return m


class AllowOfficialReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new):
        z = urllib.parse.urlsplit(new)
        if req.full_url == PY_URL and z.scheme == "https" and z.netloc == "release-assets.githubusercontent.com":
            return super().redirect_request(req, fp, code, msg, headers, new)
        return None


def acquisition_rows(m):
    return [dict(name=name, url=url, size=n, sha256=sha)
            for _, _, name, url, n, sha in m["wheels"]] + [m["python"], m["browser"]]


def acquire_one(root, spec):
    target = root / spec["name"]
    declared = spec.get("size")
    limit = spec.get("max_size") or declared
    written = 0
    d = hashlib.sha256()
    started = time.monotonic()
    try:
        # No proxy inherited, cookies, credentials, query overrides or third-party mirror.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), AllowOfficialReleaseRedirect)
        with opener.open(spec["url"], timeout=22) as src, target.open("xb") as dst:
            require(src.status == 200 and src.headers.get("Content-Encoding","identity") == "identity",
                    "PUBLIC_DOWNLOAD_NOT_EXACT")
            while True:
                chunk = src.read(1048576)
                if not chunk:
                    break
                written += len(chunk)
                require(written <= limit and time.monotonic() - started < 85, "PUBLIC_DOWNLOAD_BUDGET")
                d.update(chunk)
                dst.write(chunk)
        require(0 < written <= limit and (declared is None or written == declared) and
                d.hexdigest() == spec["sha256"], "ARTIFACT_SHA_OR_LENGTH")
    except urllib.error.HTTPError as error:
        # Don't print signed CDN redirect URLs or retry a refusal.
        raise Blocked("PUBLIC_HTTP_" + str(error.code) + ":" + spec["name"]) from None
    except (TimeoutError, urllib.error.URLError, OSError):
        raise Blocked("PUBLIC_TRANSPORT_UNAVAILABLE:" + spec["name"]) from None


def acquire(m, root):
    root.mkdir(mode=0o700, exist_ok=False)
    require(stat.S_IMODE(root.stat().st_mode) == 0o700, "PRIVATE_ROOT_REQUIRED")
    rows = acquisition_rows(m)
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda spec: acquire_one(root, spec), rows))
    print("OFFICIAL_ARCHIVES_MATCHED_WHEEL79_PYTHON31411_CHROMIUM_NO_RUN")


def prelaunch_os():
    facts = {}
    for line in Path("/etc/os-release").read_text("ascii").splitlines():
        k, sep, v = line.partition("=")
        if sep:
            facts[k] = v.strip('"')
    require(os.uname().sysname == "Linux" and os.uname().machine == "aarch64" and
            facts.get("ID") == "ubuntu" and facts.get("VERSION_ID") == "24.04", "REQUIRES_UBUNTU_2404_ARM64")
    require(len(set(os.getresuid())) == 1 and os.geteuid() > 0, "REQUIRES_ORDINARY_UID")
    p = Path("/usr/bin/openssl")
    s = p.lstat()
    require(p.resolve(strict=True) == p and stat.S_ISREG(s.st_mode) and s.st_uid == 0 and
            not s.st_mode & 0o6022 and s.st_mode & 0o100 and elf_aarch64(p), "SYSTEM_OPENSSL_NOT_ROOT_OWNED_OR_UNSAFE")
    return p


def proc_status(pid):
    return dict((key, val.strip()) for key, _, val in
                (line.partition(":") for line in Path(f"/proc/{pid}/status").read_text().splitlines()))


def ns_id(pid, key):
    s = Path(f"/proc/{pid}/ns/{key}").stat()
    return (s.st_dev, s.st_ino)


def net_only_lo(pid, *, require_up=False):
    base = Path(f"/proc/{pid}/net")
    iface = {r.split(":")[0].strip() for r in (base / "dev").read_text().splitlines()[2:]}
    v4 = [r.split() for r in (base / "route").read_text().splitlines()[1:] if r.strip()]
    v6 = [r.split() for r in (base / "ipv6_route").read_text().splitlines() if r.strip()]
    if require_up and ({name for _, name in socket.if_nameindex()} != {"lo"} or
                       not int(Path("/sys/class/net/lo/flags").read_text().strip(), 16) & 1):
        return False
    # Linux may report an IPv6 unreachable/REJECT default to lo; any other
    # default or any non-loopback interface is forbidden.
    loop = re.compile(r"(?:0{31}1|ff0[0-9a-f]{29})")
    return (iface == {"lo"} and all(r[0] == "lo" and r[1] == "0000007F" and
                                    r[2] == "00000000" and int(r[3], 16) & 2 == 0 for r in v4)
            and all(len(r) == 10 and r[-1] == "lo" and r[4] == "0"*32 and
                    (r[0] == "0"*32 and int(r[8], 16) & 0x200 or loop.fullmatch(r[0])) for r in v6))


def cgroup_self():
    row = Path("/proc/self/cgroup").read_text().strip()
    require(row.startswith("0::/") and "\n" not in row and row != "0::/", "NO_DEDICATED_CGROUP_V2")
    path = Path("/sys/fs/cgroup") / row.removeprefix("0::/")
    require(path.resolve(strict=True) == path and (path / "cgroup.procs").is_file() and
            path.stat().st_uid == 0 and not os.access(path, os.W_OK) and
            not os.access(path / "cgroup.procs", os.W_OK) and not os.access(path.parent, os.W_OK) and
            not os.access(path.parent / "cgroup.procs", os.W_OK) and
            not any(x.is_dir() for x in path.iterdir()), "CGROUP_NOT_EXCLUSIVE_OR_MIGRATABLE")
    return path


def cg_pids(cg):
    return {int(i) for i in (cg / "cgroup.procs").read_text().split() if int(i)}


def prove_worker_boundary(host_net, host_mount):
    me = os.getpid()
    s = proc_status(me)
    require(s.get("NoNewPrivs") == "1" and
            all(int(s[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh", "CapAmb")),
            "ORDINARY_CAPABILITY_RESTRICTIONS_NOT_PROVED")
    require(ns_id(me, "net") != host_net and ns_id(me, "mnt") != host_mount and
            net_only_lo(me, require_up=True), "LOOPBACK_OR_MOUNT_ISOLATION_NOT_PROVED")
    for fd in Path("/proc/self/fd").iterdir():
        try:
            link = os.readlink(fd)
        except FileNotFoundError:
            continue
        require(not link.startswith("socket:[") and int(fd.name) in (0, 1, 2),
                "INHERITED_EXTRA_FILE_OR_SOCKET")
    cg = cgroup_self()
    require(cg_pids(cg) == {me}, "CGROUP_ALREADY_HAS_OTHER_PROCESSES")
    return cg


def child_env(root):
    return {"HOME": str(root), "TMPDIR": str(root), "XDG_CACHE_HOME": str(root),
            "XDG_CONFIG_HOME": str(root), "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin",
            "PIP_CONFIG_FILE": "/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}


def run(argv, home, *, timeout=60):
    return subprocess.run(argv, env=child_env(home), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout, close_fds=True, check=False)


def import_check(m, lane):
    from packaging.specifiers import SpecifierSet
    from packaging.tags import sys_tags
    from packaging.utils import canonicalize_name, parse_wheel_filename

    require(sys.version_info[:3] == (3, 14, 11) and sys.implementation.name == "cpython" and
            sysconfig.get_config_var("SOABI") == "cpython-314-aarch64-linux-gnu" and
            not sysconfig.get_config_var("Py_GIL_DISABLED"), "CP31411_RUNTIME_ABI_MISMATCH")
    glib = os.confstr("CS_GNU_LIBC_VERSION")
    require(glib.startswith("glibc ") and tuple(map(int, glib.split()[1].split("."))) >= (2,27), "GLIBC_TOO_OLD")
    p = Path(sysconfig.get_path("purelib")).resolve(strict=True)
    require(p.is_relative_to(Path(sys.prefix).resolve(strict=True)) and sys.prefix != sys.base_prefix,
            "VENV_NOT_ISOLATED")
    tags = set(sys_tags())
    req = {n:(version, filename) for n,version,filename,_,_,_ in m["wheels"]
           if lane=="browser79" or n not in EXTRA}
    seen = {}
    for dist in importlib.metadata.distributions():
        k = canonicalize_name(dist.metadata["Name"])
        require(k not in seen and Path(dist.locate_file("")).resolve(strict=True) == p,
                "DUPLICATE_OR_OUTSIDE_VENV")
        if k == "pip":
            continue
        seen[k] = dist.version
        require(k in req and req[k][0] == dist.version, "WRONG_DISTRIBUTION:" + k)
        nm, version, _, wheel_tags = parse_wheel_filename(req[k][1])
        decl = dist.metadata.get("Requires-Python")
        require(nm == k and str(version) == dist.version and bool(tags & wheel_tags) and
                (not decl or SpecifierSet(decl).contains("3.14.11", prereleases=False)),
                "WHEEL_TAG_OR_REQUIRES_PYTHON:" + k)
    require(set(seen) == set(req), "DISTRIBUTIONS_MISSING")
    ext_count = 0
    for name, top, ext in m["rep_imports"]:
        if name not in req:
            continue
        try:
            for mod in dict.fromkeys(i for i in (top, ext) if i is not None):
                loaded = importlib.import_module(mod)
                file = Path(loaded.__file__).resolve(strict=True)
                require(file.is_relative_to(p), "IMPORT_OUTSIDE_VENV:" + name)
                if mod == ext:
                    require(elf_aarch64(file), "EXTENSION_NOT_AARCH64:" + name)
                    ext_count += 1
        except (ImportError, OSError, TypeError, AttributeError) as err:
            raise Blocked("REPRESENTATIVE_IMPORT_FAILED:" + name + ":" + type(err).__name__) from None
    print(json.dumps({"imports": len(seen), "elf_extensions": ext_count}, sort_keys=True))


def unpack_browser(src, root):
    with zipfile.ZipFile(src) as z:
        totals = 0
        names = set()
        for i in z.infolist():
            q = PurePosixPath(i.filename)
            mode = (i.external_attr >> 16) & 0xffff
            require(not q.is_absolute() and ".." not in q.parts and "\\" not in i.filename and
                    q.parts[0] == "chrome-linux" and i.filename not in names and
                    stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR),
                    "CHROMIUM_UNSAFE_ARCHIVE")
            names.add(i.filename)
            totals += i.file_size
            require(len(names) <= 64 and totals <= 600 * 1024**2, "CHROMIUM_UNPACK_BOUND")
            dest = root.joinpath(*q.parts)
            if i.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with z.open(i) as f, dest.open("xb") as out:
                    while data := f.read(1048576):
                        out.write(data)
                dest.chmod(0o700 if mode & 0o111 or i.filename == BROWSER_PATH else 0o600)
        require(BROWSER_PATH in names, "CHROMIUM_EXECUTABLE_MISSING")
    exe = root / BROWSER_PATH
    require(elf_aarch64(exe), "CHROMIUM_NOT_AARCH64")
    return exe


def browser_worker(exe, home):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=str(exe), headless=True, chromium_sandbox=True,
                                     timeout=12000, env=child_env(home))
        try:
            ctx = browser.new_context(accept_downloads=False, ignore_https_errors=False, service_workers="block")
            page = ctx.new_page()
            requests = []
            page.on("request", lambda r: requests.append(r.url))
            ctx.route("**/*", lambda route: route.abort())
            require(page.url == "about:blank" and page.evaluate("() => 23 * 4") == 92 and
                    requests == [], "BROWSER_ABOUT_BLANK_NOT_LOCAL")
            print("BROWSER_LOCAL_RENDERER_ACTIVE", flush=True)
            require(sys.stdin.buffer.readline() == b"close\n", "SUPERVISOR_STOP_NOT_OBSERVED")
            ctx.close()
        finally:
            browser.close()


def prove_browser_proc(cg, exe, worker_pid):
    me = os.getpid()
    pids = cg_pids(cg)
    require({me,worker_pid} <= pids, "CHROMIUM_WORKER_NOT_OWNED")
    mine = ns_id(me, "net")
    outer_pid = ns_id(me, "pid")
    browser_rows = []
    renderer_rows = []
    for pid in pids - {me}:
        cur = Path(f"/proc/{pid}")
        s = proc_status(pid)
        require(set(map(int,s["Uid"].split())) == {os.geteuid()} and
                (ns_id(pid, "net") == mine or net_only_lo(pid)), "BROWSER_PROCESS_OUTSIDE_SCOPE")
        if (cur / "exe").resolve(strict=True) != exe:
            continue
        args = (cur / "cmdline").read_bytes().split(b"\0")
        require(not any(a == b"--no-sandbox" or a.startswith(b"--disable-seccomp") or
                        a.startswith(b"--disable-namespace-sandbox") or
                        a.startswith(b"--ignore-certificate-errors") for a in args), "CHROMIUM_SANDBOX_FLAGS_OFF")
        role = [a for a in args if a.startswith(b"--type=")]
        if role == []:
            browser_rows.append((pid,s))
        elif role == [b"--type=renderer"]:
            renderer_rows.append((pid,s))
    require(len(browser_rows) == 1 and renderer_rows, "PHYSICAL_RENDERER_NOT_OBSERVED")
    browser_pid, browser_s = browser_rows[0]
    require(ns_id(browser_pid,"net") == mine and ns_id(browser_pid,"pid") == outer_pid,
            "CHROMIUM_BROWSER_PID_NOT_OWNED")
    baseline = int(browser_s["Seccomp_filters"])
    for pid, row in renderer_rows:
        require(ns_id(pid,"pid") != outer_pid and row["NoNewPrivs"] == "1" and
                row["Seccomp"] == "2" and int(row["Seccomp_filters"]) > baseline,
                "RENDERER_NAMESPACE_AND_OWN_SECCOMP_NOT_PROVED")
    # Fail closed on a rising process set while checking.
    require(cg_pids(cg) <= pids, "CHROMIUM_PROCESSES_CHANGED_DURING_OBSERVATION")


def drive_browser(py, entered, exe, home, cg):
    with subprocess.Popen([str(py),"-IB",str(Path(__file__).resolve()),"browser",
                           "--chrome",str(exe),"--stage",str(home)], env=child_env(home),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          close_fds=True) as proc:
        try:
            require(bool(select.select([proc.stdout],[],[],25)[0]) and
                    proc.stdout.readline() == b"BROWSER_LOCAL_RENDERER_ACTIVE\n",
                    "CHROMIUM_SANDBOX_LAUNCH_OR_RENDERER_BLOCKED")
            require(ns_id(os.getpid(),"net") == entered, "NAMESPACE_CHANGED")
            prove_browser_proc(cg, exe, proc.pid)
        finally:
            try:
                proc.stdin.write(b"close\n")
                proc.stdin.flush()
                proc.stdin.close()
                proc.wait(timeout=12)
            except BrokenPipeError:
                proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=8)
                raise Blocked("CHROMIUM_CLOSE_NOT_OBSERVED") from None
        require(proc.returncode == 0 and cg_pids(cg) == {os.getpid()}, "CHROMIUM_CGROUP_NOT_QUIESCENT")


def verify(m, mp, pin, downloads, stage, host_net, host_mount):
    openssl = prelaunch_os()
    cg = prove_worker_boundary(host_net,host_mount)
    entered = ns_id(os.getpid(),"net")
    require({p.name for p in downloads.iterdir()} == {r["name"] for r in acquisition_rows(m)},
            "OFFICIAL_ARTIFACT_SET_NOT_EXACT")
    for r in acquisition_rows(m):
        p = downloads / r["name"]
        require(digest(p,r.get("size") or r.get("max_size")) == r["sha256"] and
                ("size" not in r or p.stat().st_size == r["size"]), "STAGED_PUBLIC_SHA_MISMATCH:" + p.name)
    stage.mkdir(mode=0o700, exist_ok=False)
    result = run([str(openssl),"version"],stage,timeout=5)
    require(result.returncode == 0 and result.stdout.startswith(b"OpenSSL "), "SYSTEM_OPENSSL_REFUSED")
    with tarfile.open(downloads / PY_NAME,"r:gz") as t:
        require(all(PurePosixPath(x.name).parts[0] == "python" for x in t.getmembers()), "PYTHON_TAR_ROOT")
        t.extractall(stage,filter="data")
    py = stage / "python/bin/python3.14"
    require(py.resolve(strict=True) == py and elf_aarch64(py), "PYTHON_EXECUTABLE_NOT_AARCH64")
    py_pin = digest(py)
    report = {}
    for lane in VENV_SETS:
        dest = stage / lane
        require(run([str(py),"-IB","-m","venv",str(dest)],stage).returncode == 0, "VENV_PROVISION_FAILED:" + lane)
        vpy = dest / "bin/python"
        filenames = [str(downloads / n) for k,_,n,_,_,_ in m["wheels"]
                     if lane == "browser79" or k not in EXTRA]
        require(run([str(vpy),"-IB","-m","pip","--isolated","--disable-pip-version-check","install",
                     "--no-index","--no-deps","--no-cache-dir","--only-binary=:all:","--",*filenames],
                    stage,timeout=120).returncode == 0,"OFFLINE_WHEEL_INSTALL_FAILED:" + lane)
        checked = run([str(vpy),"-IB",str(Path(__file__).resolve()),"imports",
                       "--manifest",str(mp),"--manifest-pin",pin,"--lane",lane],stage,timeout=30)
        if checked.returncode:
            valid = next((line for line in checked.stderr.decode("ascii","ignore").splitlines()
                          if re.fullmatch(r"BLOCKED_BEFORE_SEND:[A-Z0-9_]+(?::[A-Za-z0-9_.-]+){0,2}",line)),
                         None)
            raise Blocked("OFFLINE_IMPORTS_DID_NOT_PASS:" + lane + (":" + valid.split(":",1)[1] if valid else ""))
        report[lane] = json.loads(checked.stdout)
        require(report[lane] == ({"imports":79,"elf_extensions":22} if lane=="browser79"
                                 else {"imports":76,"elf_extensions":21}), "IMPORT_EVIDENCE_INCOMPLETE")
    require(cg_pids(cg) == {os.getpid()} and net_only_lo(os.getpid(),require_up=True),
            "OFFLINE_INSTALL_LEFT_RESIDUAL_PROCESSES_OR_LOST_ISOLATION")
    exe = unpack_browser(downloads / BROWSER_NAME,stage)
    chrome_pin = digest(exe)
    drive_browser(stage / "browser79/bin/python", entered, exe, stage, cg)
    require(prove_worker_boundary(host_net,host_mount) == cg and digest(exe) == chrome_pin,
            "FINAL_SCOPE_OR_CHROMIUM_CHANGED")
    print(json.dumps({"status":"CP31411_ARM64_PREFLIGHT_OK_NO_APP_NO_SEND",
                      "wheels":79, "man_sha256":pin, "python_elf_sha256":py_pin,
                      "chromium_elf_sha256":chrome_pin,"system_openssl_sha256":digest(openssl),
                      "representative_imports":report,
                      "sandbox":"KERNEL_PID_AND_ADDED_SECCOMP_SCOPE_OBSERVED_AND_CLOSED",
                      "application_started":False,"submission_count":0},sort_keys=True))


def pair(s):
    require(bool(re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*",s or "")), "MISSING_OUTER_NAMESPACE_ATTESTATION")
    return tuple(map(int,s.split(":")))


def main():
    a = argparse.ArgumentParser()
    a.add_argument("op",choices=("acquire","verify","imports","browser"))
    for name in ("manifest","downloads","stage","chrome"):
        a.add_argument("--"+name,type=Path)
    for name in ("manifest-pin","host-net","host-mount","lane"):
        a.add_argument("--"+name)
    args = a.parse_args()
    try:
        if args.op == "browser":
            browser_worker(args.chrome,args.stage)
            return
        mp = args.manifest.resolve(strict=True)
        m = approved_manifest(mp,args.manifest_pin)
        if args.op == "acquire":
            acquire(m,args.downloads)
        elif args.op == "imports":
            require(args.lane in VENV_SETS,"IMPORT_LANE_REQUIRED")
            import_check(m,args.lane)
        else:
            verify(m,mp,args.manifest_pin,args.downloads,args.stage,pair(args.host_net),pair(args.host_mount))
    except Blocked as err:
        print("BLOCKED_BEFORE_SEND:"+str(err),file=sys.stderr)
        raise SystemExit(2) from None
    except (OSError,ValueError,TypeError,KeyError,AttributeError, tarfile.TarError,
            zipfile.BadZipFile, subprocess.TimeoutExpired):
        print("BLOCKED_BEFORE_SEND:PREFLIGHT_EVIDENCE_UNAVAILABLE",file=sys.stderr)
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
