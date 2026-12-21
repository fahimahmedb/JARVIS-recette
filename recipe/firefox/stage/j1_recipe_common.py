from pathlib import Path, PurePosixPath
import hashlib, json, os, re, stat

class Refuse(Exception):
    pass

def need(ok, code):
    if not ok:
        raise Refuse(code)

def canonical(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")

def digest(value):
    return hashlib.sha256(value).hexdigest()

def checksum(path):
    with open(path,"rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def strictly_json(raw):
    def pairs(xs):
        a=dict(xs)
        need(len(a)==len(xs),"DUPLICATE_KEY")
        return a
    def false(_):
        raise Refuse("NON_CANONICAL_JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=false)

def canonical_dir(path, *, own=False):
    p=Path(path)
    need(p.is_absolute() and p.resolve(strict=True)==p,"NON_CANONICAL_DIRECTORY")
    uid=os.geteuid()
    need(uid!=0,"NON_ADMIN_REQUIRED")
    for a in (p,*p.parents):
        s=a.lstat()
        need(stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022 and s.st_uid in (0,uid),"UNTRUSTED_DIRECTORY_CHAIN")
    s=p.lstat()
    if own:
        need(s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o700,"PRIVATE_DIRECTORY_REQUIRED")
    return p

def read_file(path, maximum, *, private=True, min_size=1):
    p=Path(path)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC),"rb") as f:
        s=os.fstat(f.fileno())
        who=(os.geteuid(),) if private else (0,os.geteuid())
        mask=0o077 if private else 0o022
        ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(stat.S_ISREG(s.st_mode) and s.st_uid in who and s.st_nlink==1 and not s.st_mode&mask
             and min_size<=s.st_size<=maximum and p.resolve(strict=True)==p,"FILE_SCOPE")
        data=f.read(maximum+1)
        need(len(data)==s.st_size and ident(s)==ident(os.fstat(f.fileno()))==ident(p.lstat()),"FILE_CHANGED")
        return data

def write_once(path, data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600),"wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

NO_CODE_DIRS=frozenset({".git","__pycache__",".mypy_cache",".pytest_cache",".ruff_cache","node_modules"})
NO_CODE_FILES=frozenset({".env","auth.json","session-token"})
def safe_name(name):
    p=PurePosixPath(name)
    return bool(name and not p.is_absolute() and p.as_posix()==name and
                all(x not in {".",".."} for x in p.parts) and "\0" not in name)
def inventory(root,max_items=42000,max_bytes=700000000):
    root=canonical_dir(root)
    rows={}
    total=0
    for parent,dirs,names in os.walk(root,followlinks=False):
        folder=Path(parent)
        dirs[:]=sorted(q for q in dirs if q not in NO_CODE_DIRS)
        for q in dirs:
            s=(folder/q).lstat()
            need(stat.S_ISDIR(s.st_mode) and s.st_uid in (0,os.geteuid()) and not s.st_mode&0o022,
                 "CODE_DIRECTORY_SCOPE")
        for q in sorted(names):
            p=folder/q
            rel=p.relative_to(root).as_posix()
            need(safe_name(rel) and q not in NO_CODE_FILES and p.suffix not in (".pyc",".pem",".key"),
                 "CODE_FILE_OUT_OF_SCOPE")
            data=read_file(p,150000000,private=False,min_size=0)
            total+=len(data)
            rows[rel]=[len(data),digest(data)]
            need(len(rows)<=max_items and total<=max_bytes,"CODE_TREE_TOO_LARGE")
    need(bool(rows),"CODE_TREE_EMPTY")
    return rows

def tree_pin(rows):
    return digest(canonical(rows))

PACKAGE_SHA="96f38486e0fd6590b342947232f665faec895675fe3e2e1f016119224d3806bf"
OVERLAY_SHA="73e1ad4eacfbd896e69025bd80802ea69344bc98302575cefa8d9e5df37239fe"
RENDERER_SHA="3851382101c0a02931cc476292e9f7d5d0b66e41eb2d0e5ba38186aa86252de2"
VITE_OUTPUT_SHA="7a4e8abd2a0f3f2225485ac880356d8a07afdb5c53c95c63f40174ad5073fa05"
INDEX_SHA="fa6a7d7507127c567e5053089ad6354e3cf6b2d3a8ae170e2aea8d8deb7e3125"
HERMES_REF="750c82d8c6ea29fe0d431cd71d4baef86692eb64"
JARVIS_REF="08f6084c76c850e5b5ac51eb7944b4ba33822401"
BOOT_SHA="172f62909a38f1b890bf678ffaec8beb9c6319ccdd1d4da1f2369e9174d834e1"
WORKLOAD_SHA="849475104a7a4d6dbcca6f2c0defe27b4ac0a0269eb8efcff1589c9ee20e2f8a"
BASE_TREES={
    "hermes":"c32a60b26e10adebfe4e56a0913ca12c7618eda0672dfb1897d95dcefa3170e0",
    "jarvis":"5bbb56f721a12278f36067d0c8271388e881480a0c48c9d3537544e8b2f53aff",
}
PYTHON_VERSIONS=[["aiohappyeyeballs","2.7.1"],["aiohttp","3.14.5"],["aiosignal","1.4.0"],["annotated-doc","0.0.5"],["annotated-types","0.8.0"],["anyio","4.15.1"],["attrs","26.1.0"],["browser-harness","0.1.13"],["cdp-use","1.4.5"],["certifi","2026.10.19"],["cffi","2.1.1"],["charset-normalizer","3.5.2"],["click","8.5.0"],["croniter","6.2.4"],["cryptography","50.0.2"],["defusedxml","0.7.1"],["distro","1.9.0"],["fastapi","0.133.1"],["fetch-use","0.4.0"],["fire","0.7.1"],["firecrawl-anydoc","0.2.4"],["frozenlist","1.8.0"],["h11","0.16.0"],["httpcore","1.0.9"],["httptools","0.8.0"],["httpx","0.28.1"],["idna","3.20"],["jinja2","3.1.6"],["jiter","0.17.0"],["markdown","3.11.2"],["markdown-it-py","4.2.0"],["markupsafe","3.0.4"],["mdurl","0.1.2"],["multidict","6.9.1"],["nemo-relay","0.11.0"],["openai","2.54.0"],["packaging","26.3"],["pathspec","1.1.1"],["pillow","13.0.0"],["pillow-heif","1.8.1"],["prompt-toolkit","3.0.53"],["propcache","0.5.4"],["psutil","7.2.2"],["ptyprocess","0.7.0"],["pycparser","3.11"],["pydantic","2.14.1"],["pydantic-core","2.50.1"],["pygments","2.21.0"],["pyjwt","2.15.1"],["pypng","0.20220715.0"],["python-dateutil","2.9.0.post0"],["python-dotenv","1.2.4"],["python-multipart","0.0.32"],["qrcode","7.4.2"],["requests","2.34.2"],["resvg-py","0.5.0"],["rich","14.3.4"],["ruamel-yaml","0.18.16"],["ruamel-yaml-clib","0.2.15"],["six","1.17.0"],["sniffio","1.3.1"],["snowballstemmer","3.1.1"],["socksio","1.0.0"],["starlette","1.9.0"],["termcolor","3.3.0"],["tomli-w","1.2.0"],["tqdm","4.70.1"],["truststore","0.10.5"],["typing-extensions","4.16.0"],["typing-inspection","0.4.4"],["urllib3","2.8.0"],["uvicorn","0.54.0"],["watchfiles","1.3.0"],["wcwidth","0.9.2"],["websockets","15.0.1"],["yarl","1.25.1"]]
def runtime_versions():
    import sys
    from importlib.metadata import distributions
    need(sys.version_info[:3]==(3,14,9) and sys.flags.isolated==1 and sys.dont_write_bytecode
         and os.uname().sysname=="Linux" and os.uname().machine in ("aarch64","x86_64"),
         "REQUIRES_PINNED_LINUX_PYTHON_3149_ISOLATED")
    norm=lambda v: re.sub(r"[-_.]+","-",v).lower()
    seen={}
    expected={norm(k):v for k,v in PYTHON_VERSIONS}
    for pkg in distributions():
        name=pkg.metadata["Name"]
        if isinstance(name,str):
            key=norm(name)
            need(key not in seen,"RUNTIME_DUPLICATE_DISTRIBUTION")
            seen[key]=pkg.version
    mismatched=sorted(k for k in expected if seen.get(k)!=expected[k])
    need(not mismatched,"RUNTIME_VERSION_MISMATCH:"+(mismatched[0] if mismatched else "none"))
    extras=sorted(set(seen)-set(expected)-{"pip"})
    need(not extras,"RUNTIME_UNEXPECTED_DISTRIBUTION:"+(extras[0] if extras else "none"))
def openssl_owner():
    p=Path("/usr/bin/openssl")
    s=p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and s.st_mode&0o111
         and p.resolve(strict=True)==p,"SYSTEM_OPENSSL_NOT_ROOT_OWNED")
    canonical_dir(p.parent)

INSTALLED_TREES = {
   "hermes":"0bc255cdb1d5a7294d34106c0fc95e09a5212c2e99efd2ef8d5a0f19ca99c862",
   "jarvis":"5bbb56f721a12278f36067d0c8271388e881480a0c48c9d3537544e8b2f53aff",
}
def check_private_key_shape(p):
    with os.fdopen(os.open(p,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY|os.O_CLOEXEC),"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600
             and s.st_nlink==1 and 0<s.st_size<=16384 and p.resolve(strict=True)==p
             and (p.lstat().st_dev,p.lstat().st_ino)==(s.st_dev,s.st_ino),"PRIVATE_TLS_KEY_SCOPE")
