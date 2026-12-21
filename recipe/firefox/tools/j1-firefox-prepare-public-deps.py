"""Prepare pinned public Linux ARM64 Python/wheels, without starting an app."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request

sys.path.insert(0,str(Path(__file__).resolve().parent))
from j1_recipe_common import PYTHON_VERSIONS

_PY_URL=("https://github.com/actions/python-versions/releases/download/3.14.9-39619022138/"
         "python-3.14.9-linux-24.04-arm64.tar.gz")
_PY_PIN="43d757fde2b8cd513eb54f2b4a0a825f37be8e71eaee434c92b85ae2117dc17f"
_PY_ELF="b2d127e1ab78cb265248593200a0e644b54aed60b0fe03a63c91495822895201"
_LIB_PIN="af69f42e499abf0917f37ba1be3fc8614c58511eb1e203741dea1a45825859c5"
_PY_SIZE=108907164
_GECKO_URL=("https://github.com/mozilla/geckodriver/releases/download/v0.37.1/"
            "geckodriver-v0.37.1-linux-aarch64.tar.gz")
_GECKO_ARCHIVE_PIN="8fd90b951422fbad5b56539fb344dff66eb3f986d615d8d6fde9f1f62dad610c"
_GECKO_ARCHIVE_BYTES=2_215_672
_GECKO_ELF_PIN="aed949129c68c12ff52db53eab4a260bc865b63080c050342fb8dc6dd6e684ee"
_GECKO_ELF_BYTES=5_689_680
_RELEASE_BINARIES=frozenset({_PY_URL,_GECKO_URL})
_NATIVE_LOCK="573f2930eeb7055c604588e11225be9db30b3b596b8369dbf4c83d8e20c5d5df"
_OPERATOR_LOCK="7871dda456b082cc2c50b031c397e799f41593502b2a67098f10bd6bce4b1c0f"
_WHEEL_HOST="files.pythonhosted.org"
_EXTRAS={"greenlet","playwright","pyee"}


class Block(ValueError): pass


def need(v,code):
    if not v: raise Block(code)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def read_known(p,expected):
    b=p.read_bytes()
    need(digest(b)==expected,"PUBLIC_DEPENDENCY_LOCK_CHANGED")
    return json.loads(b)


def canonical_name(n):
    return re.sub(r"[-_.]+","-",n).lower()


class LimitedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.used=False
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        p=urllib.parse.urlsplit(newurl)
        need(not self.used and req.full_url in _RELEASE_BINARIES and p.scheme=="https" and
             p.hostname in ("release-assets.githubusercontent.com","objects.githubusercontent.com")
             and p.port is None and p.username is None and p.password is None and not p.fragment,
             "PUBLIC_BINARY_REDIRECT_OUTSIDE_PUBLISHER")
        self.used=True
        return urllib.request.Request(newurl,headers={"Accept":"application/octet-stream"},method="GET")


def pinned_get(url,target,expected_size,expected_sha):
    p=urllib.parse.urlsplit(url)
    allowed_public=(p.scheme=="https" and p.hostname==_WHEEL_HOST and
             p.path.startswith("/packages/") and not p.query and not p.fragment and p.port is None
             and p.username is None and p.password is None)
    if os.path.lexists(target):
        with target.open("rb") as f:
            need(target.is_file() and target.resolve(strict=True)==target
                 and target.stat().st_size==expected_size and hashlib.file_digest(f,"sha256").hexdigest()==expected_sha,
                 "PUBLIC_CACHED_BYTES_NOT_PINNED")
        return
    need(url in _RELEASE_BINARIES or allowed_public,"PUBLIC_DEPENDENCY_URL_SCOPE")
    h=hashlib.sha256(); n=0
    req=urllib.request.Request(url,headers={"Accept":"application/octet-stream"})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),LimitedRedirect())
    with opener.open(req,timeout=45) as f, os.fdopen(os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|
                                                      os.O_NOFOLLOW|os.O_CLOEXEC,0o600),"wb") as w:
        need(f.status==200,"PUBLIC_DEPENDENCY_UNAVAILABLE")
        while part:=f.read(262144):
            n+=len(part)
            need(n<=expected_size,"PUBLIC_DEPENDENCY_SIZE")
            h.update(part); w.write(part)
    need(n==expected_size and h.hexdigest()==expected_sha,"PUBLIC_DEPENDENCY_PIN")


def exact_arm_elf(b,pin):
    return (len(b)>64 and b[:6]==b"\x7fELF\x02\x01" and b[18:20]==b"\xb7\x00" and digest(b)==pin)


def output(p,b,mode=0o600):
    p.parent.mkdir(parents=True,exist_ok=True)
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode),"wb") as f:
        f.write(b)


def prep_gecko(work,root):
    archive=work/"official-geckodriver-0.37.1-arm64.tar.gz"
    pinned_get(_GECKO_URL,archive,_GECKO_ARCHIVE_BYTES,_GECKO_ARCHIVE_PIN)
    # Revalidate the actual open descriptor. No extraction paths, symlinks,
    # owner bits or direct execution from the acquired archive are trusted.
    with os.fdopen(os.open(archive,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),"rb") as f:
        sb=os.fstat(f.fileno())
        need(stat.S_ISREG(sb.st_mode) and sb.st_size==_GECKO_ARCHIVE_BYTES
             and hashlib.file_digest(f,"sha256").hexdigest()==_GECKO_ARCHIVE_PIN,
             "PUBLIC_OFFICIAL_GECKODRIVER_ARCHIVE_PIN")
        f.seek(0)
        with tarfile.open(fileobj=f,mode="r:gz") as t:
            row=t.next()
            need(row is not None and row.name=="geckodriver" and row.isfile()
                 and not row.issparse() and row.size==_GECKO_ELF_BYTES,
                 "PUBLIC_OFFICIAL_GECKODRIVER_ENTRY")
            binary=t.extractfile(row).read(_GECKO_ELF_BYTES+1)
            need(t.next() is None and len(binary)==_GECKO_ELF_BYTES
                 and exact_arm_elf(binary,_GECKO_ELF_PIN),"PUBLIC_OFFICIAL_GECKODRIVER_ELF_PIN")
    output(root/"os-tools"/"geckodriver",binary,0o700)


@contextmanager
def exact_python_archive(path):
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_ctime_ns,s.st_mtime_ns)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),"rb") as f:
        sb=os.fstat(f.fileno())
        need(stat.S_ISREG(sb.st_mode) and not sb.st_mode&0o022 and sb.st_size==_PY_SIZE
             and hashlib.file_digest(f,"sha256").hexdigest()==_PY_PIN,
             "PUBLIC_PYTHON_ARCHIVE_PROJECTION_PIN")
        f.seek(0)
        yield f
        need(identity(sb)==identity(os.fstat(f.fileno()))==identity(path.lstat()),
             "PUBLIC_PYTHON_ARCHIVE_CHANGED_DURING_PROJECTION")


def prep_python(archive,root):
    base=root/"cpython"; lib_only=root/"python-lib-only"
    need(not os.path.lexists(base) and not os.path.lexists(lib_only),"FRESH_PRIVATE_PYTHON_REQUIRED")
    base.mkdir(mode=0o700); lib_only.mkdir(mode=0o700)
    found=set()
    with exact_python_archive(archive) as f, tarfile.open(fileobj=f,mode="r:gz") as t:
        for i in t:
            name=i.name.removeprefix("./")
            accepted=(name in ("bin/python3.14","lib/libpython3.14.so.1.0")
                      or name.startswith(("lib/python3.14/","include/python3.14/")))
            # Keep the stdlib/ensurepip, not CPython's public test fixtures
            # or its vendor toolcache site-packages. Locked venvs are below.
            if (not accepted or i.isdir()
                    or name.startswith(("lib/python3.14/test/","lib/python3.14/site-packages/"))
                    or name.endswith((".pyc",".pyo")) or "__pycache__" in name.split("/")):
                continue
            p=PurePosixPath(name)
            need(not p.is_absolute() and p.as_posix()==name and not any(q in (".","..") for q in p.parts)
                 and i.isfile() and not i.issparse() and name not in found and 0<=i.size<=80_000_000,
                 "PUBLIC_PYTHON_ARCHIVE_ENTRY_NOT_ORDINARY")
            found.add(name)
            b=t.extractfile(i).read(i.size+1)
            need(len(b)==i.size,"PUBLIC_PYTHON_ARCHIVE_LENGTH")
            if name=="bin/python3.14":
                need(exact_arm_elf(b,_PY_ELF),"PUBLIC_PYTHON_ELF_PIN")
                output(base/name,b,0o700)
            elif name=="lib/libpython3.14.so.1.0":
                need(exact_arm_elf(b,_LIB_PIN),"PUBLIC_LIBPYTHON_ELF_PIN")
                output(lib_only/"libpython3.14.so.1.0",b)
            else:
                output(base/name,b)
    need({"bin/python3.14","lib/libpython3.14.so.1.0","lib/python3.14/os.py"}<=found,
         "PUBLIC_PYTHON_SELECTED_FILES_NOT_COMPLETE")
    return base/"bin/python3.14",lib_only


def prep(argv=None):
    p=argparse.ArgumentParser()
    p.add_argument("--private-stage-root",required=True,type=Path)
    p.add_argument("--native-lock",required=True,type=Path)
    p.add_argument("--operator-lock",required=True,type=Path)
    p.add_argument("--work",required=True,type=Path)
    a=p.parse_args(argv)
    need(os.geteuid()!=0 and os.uname().sysname=="Linux" and os.uname().machine=="aarch64",
         "PUBLIC_DEPENDENCY_PREPARATION_NEEDS_REAL_ARM64")
    need(not any(k in os.environ for k in ("GITHUB_TOKEN","RECIPE_PRIVATE_READ_TOKEN","JARVIS_RELEASE_READ_TOKEN")),
         "PUBLIC_DEPENDENCY_PREPARATION_MUST_NOT_HAVE_PRIVATE_TOKEN")
    for d in (a.private_stage_root,a.work):
        s=d.lstat()
        need(d.is_absolute() and d.resolve(strict=True)==d and stat.S_ISDIR(s.st_mode)
             and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,"PUBLIC_PREP_PRIVATE_ROOT_REQUIRED")
    available=read_known(a.native_lock,_NATIVE_LOCK)["wheels"]
    operator=read_known(a.operator_lock,_OPERATOR_LOCK)["pins"]
    allowed={canonical_name(n):v for n,v in PYTHON_VERSIONS}
    need(len(available)==79 and {n for n,*_ in available}-allowed.keys()==_EXTRAS and len(operator)==18,
         "PUBLIC_WHEEL_SET_SHAPE")
    native=[row for row in available if row[0] in allowed]
    need(len(native)==76 and {n:v for n,v,*_ in native}==allowed,"PUBLIC_NATIVE_WHEELS_STALE")
    op=[(n,q["version"],q["filename"],q["url"],q["bytes"],q["sha256"]) for n,q in sorted(operator.items())]
    identity_keys=frozenset(('anyio', 'httpcore', 'httpx', 'ruamel-yaml', 'ruamel-yaml-clib'))
    identity_rows=[row for row in native if row[0] in identity_keys]
    need({row[0] for row in identity_rows}==identity_keys and not identity_keys & operator.keys(),
         "PUBLIC_OPERATOR_NATIVE_IDENTITY_WHEELS_STALE")
    op.extend(identity_rows)
    prep_gecko(a.work,a.private_stage_root)
    archive=a.work/"official-python3149-arm64.tar.gz"
    pinned_get(_PY_URL,archive,_PY_SIZE,_PY_PIN)
    # All executed Python/wheels provisioning uses this transient copy, which
    # is outside the package root. ensurepip's child does not inherit -B.
    transient=a.work/"python-install-runtime"
    transient.mkdir(mode=0o700)
    exe,lib=prep_python(archive,transient)
    wheel_root=a.work/"wheelhouse"
    wheel_root.mkdir(mode=0o700)
    for name in ("native","operator"):
        (wheel_root/name).mkdir(mode=0o700)
    for name,rows in (("native",native),("operator",op)):
        loc=wheel_root/name
        for n,v,filename,url,size,sha in rows:
            need(re.fullmatch(r"[a-z][a-z0-9-]*",n) and re.fullmatch(r"[A-Za-z0-9_.+!-]+[.]whl",filename)
                 and type(size) is int and 1<=size<=100_000_000 and re.fullmatch(r"[a-f0-9]{64}",sha)
                 and urllib.parse.urlsplit(url).path.endswith("/"+filename),"PUBLIC_WHEEL_LOCK_ENTRY_REFUSED")
            pinned_get(url,loc/filename,size,sha)
        lines="".join(n+"=="+v+" --hash=sha256:"+sha+"\n" for n,v,_,_,_,sha in rows)
        output(loc/"locked.txt",lines.encode("ascii"))
    env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HOME":str(a.work),"TMPDIR":str(a.work),
         "LD_LIBRARY_PATH":str(lib),"PIP_CONFIG_FILE":"/dev/null","PIP_NO_INDEX":"1",
         "PIP_DISABLE_PIP_VERSION_CHECK":"1"}
    def run(cmd,limit):
        s=subprocess.run(cmd,env=env,cwd=a.work,stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=limit)
        need(s.returncode==0,"PINNED_PYTHON_OR_WHEEL_INSTALLATION_REFUSED")
    run([str(exe),"-IB","-c","import sys,sysconfig; assert sys.version_info[:3]==(3,14,9) and sysconfig.get_config_var('SOABI').startswith('cpython-314-aarch64-')"],25)
    installer=a.work/"install-tool"
    run([str(exe),"-IB","-m","venv","--symlinks","--without-pip",str(installer)],60)
    tool=installer/"bin"/"python"
    cfg=(installer/"pyvenv.cfg").read_text(encoding="utf-8").splitlines()
    need(tool.is_symlink() and tool.resolve(strict=True)==exe and
         [line for line in cfg if line.startswith("home = ")]==["home = "+str(exe.parent)],
         "INSTALL_VENV_NOT_BOUND_TO_TRANSIENT_PYTHON")
    run([str(tool),"-IB","-m","ensurepip","--upgrade"],40)
    for name in ("native","operator"):
        target=a.private_stage_root/(name+"-venv")/"lib"/"python3.14"/"site-packages"
        target.mkdir(parents=True,mode=0o700)
        loc=wheel_root/name
        run([str(tool),"-IB","-m","pip","--isolated","--disable-pip-version-check","--no-color","install",
            "--require-hashes","--only-binary=:all:","--no-deps","--no-index","--no-compile",
            "--find-links",str(loc),"--target",str(target),"-r",str(loc/"locked.txt")],140)
    # Produce a new untouched projection of the same official bytes only
    # after all installations. Neither this interpreter nor its directories
    # have been used by venv, ensurepip or pip, and no link is copied.
    prep_python(archive,a.private_stage_root)
    print("PINNED_ARM64_PUBLIC_DEPENDENCIES_PREPARED_NO_APP")


if __name__=="__main__":
    os.umask(0o077)
    try:
        prep()
    except (OSError,ValueError,TypeError,KeyError,subprocess.TimeoutExpired,tarfile.TarError):
        raise SystemExit("PINNED_ARM64_PUBLIC_DEPENDENCIES_NOT_READY") from None
