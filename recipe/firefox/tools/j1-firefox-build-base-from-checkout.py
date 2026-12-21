"""Private checkout-only source prep. Verify upstream and the one private delta."""
import argparse
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import shutil
import stat
import tarfile
import urllib.parse
import urllib.request

_PUBLIC_URL="https://codeload.github.com/NousResearch/hermes-agent/tar.gz/750c82d8c6ea29fe0d431cd71d4baef86692eb64"
_PUBLIC="c971defd8955161b63197c7b24b775c63b339630572416ea4ebb5baa46737803"
_PUBLIC_BYTES=115421131
_STOCK_TREE="99894cc78fd8eee52bd5a4c60ae5096163b536082a3366aa6bddb5a824f0b4e9"
_ROOT="hermes-agent-750c82d8c6ea29fe0d431cd71d4baef86692eb64"
_DELTA="a9d722c48f7b6515d97f4d9ff319f55081f7437a960966cdd6b8e8504d4f27d4"
_DELTA_BYTES=508462
_INDEX="a613cb3f26e9ab64452d8574b2124b4dc256e7d96cf731a5aeefe9637e9a7ce1"
_HE="debd9bbb19099f432b8dae87a3ab05cc0e7009ec4ee320162c3affe9c30fb1d9"
_JA="5bbb56f721a12278f36067d0c8271388e881480a0c48c9d3537544e8b2f53aff"


class Blocked(ValueError): pass


def need(v,code):
    if not v: raise Blocked(code)


def canonical(v):
    return json.dumps(v,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def digest(x):
    return hashlib.sha256(x).hexdigest()


def member_name(n):
    if type(n) is not str or len(n)>400 or not re.fullmatch(r"[A-Za-z0-9_.+@/ (){}\[\]=-]+",n):
        return False
    p=PurePosixPath(n)
    return not p.is_absolute() and p.as_posix()==n and not any(k in {".","..",".git",".env","auth.json","session-token"} for k in p.parts)


def output(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600),"wb") as w:
        w.write(data)


class StrictArchiveRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        raise Blocked("PUBLIC_SOURCE_REDIRECT_NOT_APPROVED")


def fetch_stock(destination):
    need("GITHUB_TOKEN" not in os.environ and "RECIPE_PRIVATE_READ_TOKEN" not in os.environ,
         "DO_NOT_FORWARD_PRIVATE_TOKEN_TO_PUBLIC_PREPARATION")
    need(output_parent(destination),"PUBLIC_PREP_PATH_NOT_PRIVATE")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),StrictArchiveRedirect())
    h=hashlib.sha256(); count=0
    with opener.open(urllib.request.Request(_PUBLIC_URL,headers={"Accept":"application/gzip"}),
                     timeout=35) as f, os.fdopen(os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|
                     os.O_NOFOLLOW|os.O_CLOEXEC,0o600),"wb") as w:
        need(f.geturl()==_PUBLIC_URL and f.status==200,"PUBLIC_EXACT_ARCHIVE_NOT_AVAILABLE")
        while chunk:=f.read(262144):
            count+=len(chunk)
            need(count<=_PUBLIC_BYTES,"PUBLIC_EXACT_ARCHIVE_SIZE")
            h.update(chunk); w.write(chunk)
    need(count==_PUBLIC_BYTES and h.hexdigest()==_PUBLIC,"PUBLIC_EXACT_ARCHIVE_PIN")


def check_file(path,size,pin):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_size==size and hashlib.file_digest(f,"sha256").hexdigest()==pin,
             "EXACT_BASE_ARCHIVE_REQUIRED")


def output_parent(path):
    if os.geteuid()==0 or not path.is_absolute() or path.parent.resolve(strict=True)!=path.parent:
        return False
    s=path.parent.lstat()
    return stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700


def assemble(stock,delta,dest):
    check_file(stock,_PUBLIC_BYTES,_PUBLIC)
    check_file(delta,_DELTA_BYTES,_DELTA)
    need(output_parent(dest) and dest.name=="base-runtime","EXACT_BASE_OUTPUT_REQUIRED")
    dest.mkdir(mode=0o700)
    original=dest.lstat()
    try:
        private={}
        with tarfile.open(delta,"r:gz") as t:
            first=t.next()
            need(first is not None and first.name=="DELTA-INDEX.json" and first.isfile(),"PRIVATE_BASE_INDEX_REQUIRED")
            raw=t.extractfile(first).read(50000)
            need(digest(raw)==_INDEX,"PRIVATE_BASE_INDEX_PIN")
            idx=json.loads(raw)
            need(idx["schema"]=="JARVIS-M06-PRIVATE-BASE-SOURCE-DELTA/1"
                 and idx["public_tree"]==_STOCK_TREE and idx["hermes_after"]==_HE and idx["jarvis_tree"]==_JA,
                 "PRIVATE_BASE_INDEX_SCOPE")
            while (m:=t.next()) is not None:
                n=m.name
                need(m.isfile() and m.size<=2_000_000 and n not in private and n in idx["files"]
                     and member_name(n) and n.startswith(("hermes/","jarvis/")),"PRIVATE_BASE_MEMBER_SCOPE")
                b=t.extractfile(m).read(m.size+1)
                need([len(b),digest(b)]==idx["files"][n],"PRIVATE_BASE_LEAF_PIN")
                private[n]=b
            need(private.keys()==idx["files"].keys() and len(private)==127,"PRIVATE_BASE_MEMBER_COUNT")
        raw_stock={}; built_h={}
        with tarfile.open(stock,"r:gz") as t:
            for m in t:
                if m.isdir(): continue
                p=PurePosixPath(m.name)
                need(len(p.parts)>=2 and p.parts[0]==_ROOT and m.isfile() and m.size<=30_000_000,
                     "PUBLIC_BASE_MEMBER_SCOPE")
                n=PurePosixPath(*p.parts[1:]).as_posix()
                need(member_name(n) and n not in raw_stock,"PUBLIC_BASE_ENTRY_SCOPE")
                raw=t.extractfile(m).read(m.size+1)
                need(len(raw)==m.size,"PUBLIC_BASE_LENGTH")
                raw_stock[n]=[len(raw),digest(raw)]
                result=private.pop("hermes/"+n,raw)
                built_h[n]=[len(result),digest(result)]
                output(dest/"sources"/"hermes"/n,result)
        need(len(raw_stock)==30727 and digest(canonical(raw_stock))==_STOCK_TREE,"PUBLIC_TREE_NOT_EXACT")
        built_j={}
        for name,data in private.items():
            repo,from_root=name.split("/",1)
            rec=built_h if repo=="hermes" else built_j
            need(from_root not in rec,"DUPLICATE_PRIVATE_SOURCE")
            rec[from_root]=[len(data),digest(data)]
            output(dest/"sources"/name,data)
        need(len(built_h)==30744 and len(built_j)==88 and digest(canonical(built_h))==_HE
             and digest(canonical(built_j))==_JA,"RECONSTRUCTED_BASE_NOT_EXACT")
    except BaseException:
        after=dest.lstat()
        if (after.st_ino,after.st_dev)==(original.st_ino,original.st_dev) and shutil.rmtree.avoids_symlink_attacks:
            shutil.rmtree(dest)
        raise


if __name__=="__main__":
    os.umask(0o077)
    cli=argparse.ArgumentParser()
    cli.add_argument("--public-archive",required=True,type=Path)
    cli.add_argument("--private-delta",required=True,type=Path)
    cli.add_argument("--out",required=True,type=Path)
    opts=cli.parse_args()
    try:
        if not opts.public_archive.exists():
            fetch_stock(opts.public_archive)
        assemble(opts.public_archive,opts.private_delta,opts.out)
        print("EXACT_PRIVATE_CHECKOUT_BASE_BUILT_NOT_DEPLOYED")
    except (OSError,ValueError,TypeError,KeyError,tarfile.TarError):
        raise SystemExit("EXACT_PRIVATE_CHECKOUT_BASE_NOT_READY") from None
