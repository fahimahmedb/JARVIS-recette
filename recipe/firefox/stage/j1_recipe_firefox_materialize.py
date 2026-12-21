"""Build the disabled Firefox A-only runtime from an exact staged J1 base."""
import argparse
import io
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from j1_recipe_common import (Refuse, need, canonical, digest, strictly_json, canonical_dir, read_file, write_once,
                              inventory, tree_pin, safe_name, PACKAGE_SHA, OVERLAY_SHA, RENDERER_SHA, VITE_OUTPUT_SHA,
                              INDEX_SHA, BOOT_SHA, HERMES_REF, JARVIS_REF, INSTALLED_TREES)

_BASE={"hermes":"debd9bbb19099f432b8dae87a3ab05cc0e7009ec4ee320162c3affe9c30fb1d9",
       "jarvis":"5bbb56f721a12278f36067d0c8271388e881480a0c48c9d3537544e8b2f53aff"}
_OLD_PACKAGE="9c94f327d5d71be7f0bc5653ce04a1f6a92bd1c9a27726190a7c80711b0d9b22"
_M="FIREFOX-RECIPE-RENDERER-MANIFEST.json"
_R="FIREFOX-RECIPE-RENDERER-RECEIPT.json"
_I="INPUT-PINS.json"
_LOGICAL_PREFIX="dist-webapp/"
_RAW_RENDERER_MANIFEST_HASH="92d5870144bf90e4f5631f1d397ebbd897a2b6d5bf8ddb65fc8f120573f26368"
_RECEIPT_HASH="88d8528517d1f6b3d26071d34c05d5c3de45f73bdec87feef4ab78142bee61e8"
_CONTENT_SIZE=52_786_667
_PACKAGE_SIZE=21_991_549
_COUNT=1218
_MARKER="assets/onboarding-DawzC99C.js"
_MARKER_SHA="50fbca1113b07e0e299c701d54238f6eceb115dba33e598589d419e52f875f2d"


def read_exact_renderer(package, put=None):
    need(len(package)==_PACKAGE_SIZE and digest(package)==PACKAGE_SHA,"FIREFOX_ARCHIVE_PIN")
    with tarfile.open(fileobj=io.BytesIO(package),mode="r:gz") as t:
        dirs=set(); files={}
        total=0
        for item in t:
            name=item.name
            need(len(files)+len(dirs)<1400 and safe_name(name)
                 and name not in dirs and name not in files,"FIREFOX_ARCHIVE_ENTRY")
            if item.isdir():
                need(item.size==0 and (name=="dist-webapp" or name.startswith(_LOGICAL_PREFIX)),
                     "FIREFOX_ARCHIVE_DIRECTORY")
                dirs.add(name)
                continue
            need(item.isfile() and (name in {_M,_R,_I} or name.startswith(_LOGICAL_PREFIX))
                 and not item.issparse() and 0<=item.size<=20_000_000,"FIREFOX_ARCHIVE_LEAF")
            files[name]=item
            total+=item.size
            need(total<=60_000_000,"FIREFOX_ARCHIVE_LIMIT")
        need({_M,_R,_I}<=files.keys(),"FIREFOX_ARCHIVE_METADATA")
        def member(name):
            item=files[name]
            b=t.extractfile(item)
            need(b is not None,"FIREFOX_ARCHIVE_LEAF")
            data=b.read(item.size+1)
            need(len(data)==item.size,"FIREFOX_ARCHIVE_LEAF")
            return data
        rr=member(_R); raw_manifest=member(_M); manifest=strictly_json(raw_manifest); receipt=strictly_json(rr)
        need(digest(rr)==_RECEIPT_HASH and type(manifest) is dict and len(manifest)==_COUNT
             and digest(canonical(manifest))==RENDERER_SHA and digest(raw_manifest)==_RAW_RENDERER_MANIFEST_HASH
             and type(receipt) is dict and receipt.get("renderer_manifest_sha256")==_RAW_RENDERER_MANIFEST_HASH
             and receipt.get("official_build_output_sha256")==VITE_OUTPUT_SHA
             and receipt.get("renderer_index_sha256")==INDEX_SHA and receipt.get("oracle_deployed") is False
             and receipt.get("browser_exercised") is False
             and receipt.get("native_ack_observed") is False
             and receipt.get("native_companion_overlay_bundled") is False
             and receipt.get("enabled_only_by")=="jarvis-recipe-browser-ack-marker-v1"
             and receipt.get("parent_renderer_archive_sha256")==_OLD_PACKAGE
             and receipt.get("input_pins_sha256")==digest(member(_I))
             and receipt.get("marker_assets")=={_MARKER:_MARKER_SHA}
             and files.keys()==({_M,_R,_I}|{_LOGICAL_PREFIX+p for p in manifest}),"FIREFOX_ARCHIVE_RECEIPT")
        used_dirs={str(p) for name in manifest for p in Path(_LOGICAL_PREFIX+name).parents if str(p)!="."}
        need(dirs<=used_dirs,"FIREFOX_ARCHIVE_UNREFERENCED_DIRECTORY")
        total=0
        for name,info in manifest.items():
            raw=member(_LOGICAL_PREFIX+name)
            pin=digest(raw); total+=len(raw)
            need(safe_name(name) and info=={"sha256":pin,"size":len(raw)},"FIREFOX_RENDERER_LEAF")
            if name=="index.html":
                need(pin==INDEX_SHA,"FIREFOX_INDEX_PIN")
            if name=="hermes-build.json":
                need(strictly_json(raw).get("outputHash")==VITE_OUTPUT_SHA,"FIREFOX_BUILD_ID")
            if name==_MARKER:
                need(pin==_MARKER_SHA and b"jarvis-recipe-browser-ack-marker-v1" in raw
                     and b"data-native-ack" in raw,"FIREFOX_MARKER_ASSET")
            if put is not None:
                put(_LOGICAL_PREFIX+name,raw)
        need("index.html" in manifest and "hermes-build.json" in manifest and _MARKER in manifest
             and total==_CONTENT_SIZE==receipt.get("asset_bytes"),"FIREFOX_ASSET_SET")
        return manifest,receipt


def read_overlay(path, original, original_rows):
    b=read_file(path,1_000_000,private=False)
    need(digest(b)==OVERLAY_SHA,"FIREFOX_NATIVE_OVERLAY_PIN")
    z=strictly_json(b)
    need(type(z) is dict and z.get("schema")=="JARVIS-M06-ISOLATED-FIREFOX-A-NATIVE-SOURCE-CUT/1"
         and z.get("predecessor_tree_sha256")==_BASE["hermes"]
         and type(z.get("overlays")) is list and len(z["overlays"])==7,"FIREFOX_NATIVE_OVERLAY_SET")
    patched={}
    for row in z["overlays"]:
        name=row["path"]
        need(safe_name(name) and name not in patched and name in original_rows
             and original_rows[name][1]==row["before_sha256"],"FIREFOX_NATIVE_BASE_LEAF")
        raw=read_file(original/name,2_000_000,private=False)
        need(digest(raw)==row["before_sha256"],"FIREFOX_NATIVE_BASE_LEAF")
        if "source" in row:
            after=row["source"]
        else:
            after=raw.decode("utf-8")
            for old,new in row["hunks"]:
                need(after.count(old)==1,"FIREFOX_NATIVE_PATCH_ANCHOR")
                after=after.replace(old,new,1)
        raw=after.encode("utf-8")
        need(digest(raw)==row["after_sha256"],"FIREFOX_NATIVE_PATCH_LEAF")
        compile(raw,name,"exec")
        patched[name]=raw
    return patched


def materialize(base_runtime, archive, overlay, dest):
    parent=canonical_dir(dest.parent,own=True)
    base=canonical_dir(base_runtime)
    need(dest==parent/"runtime" and not os.path.lexists(dest)
         and not dest.is_relative_to(base) and not base.is_relative_to(dest),"FRESH_PRIVATE_RUNTIME_REQUIRED")
    package=read_file(archive,_PACKAGE_SIZE,private=False)
    sources={x:canonical_dir(base/"sources"/x) for x in _BASE}
    rows={x:inventory(sources[x]) for x in _BASE}
    need({x:tree_pin(rows[x]) for x in _BASE}==_BASE,"FIREFOX_NATIVE_BASE_TREE")
    patched=read_overlay(overlay,sources["hermes"],rows["hermes"])
    dest.mkdir(mode=0o700)
    own=dest.lstat()
    try:
        def put(name,b):
            out=dest/name
            out.parent.mkdir(parents=True,exist_ok=True)
            write_once(out,b)
        manifest,renderer_receipt=read_exact_renderer(package,put)
        for area,root in sources.items():
            for name,(size,h) in rows[area].items():
                raw=patched.get(name) if area=="hermes" else None
                if raw is None:
                    raw=read_file(root/name,max(1,size),private=False,min_size=0)
                    need(len(raw)==size and digest(raw)==h,"FIREFOX_COPY_SOURCE_CHANGED")
                put("sources/"+area+"/"+name,raw)
        real={x:tree_pin(inventory(dest/"sources"/x)) for x in _BASE}
        need(real==INSTALLED_TREES,"FIREFOX_INSTALLED_TREE")
        write_once(dest/"DOCUMENTARY-RENDERER-MANIFEST.json",canonical(manifest)+b"\n")
        write_once(dest/"DOCUMENTARY-RENDERER-RECEIPT.json",canonical(renderer_receipt)+b"\n")
        result={"schema":"JARVIS-M01-NATIVE-RUNTIME-STAGED/1","state":"STAGED_DISABLED",
                "package_sha256":PACKAGE_SHA,"overlay_sha256":OVERLAY_SHA,
                "renderer_manifest_sha256":RENDERER_SHA,"vite_output_sha256":VITE_OUTPUT_SHA,
                "index_sha256":INDEX_SHA,"bootstrap_sha256":BOOT_SHA,
                "hermes_ref":HERMES_REF,"jarvis_ref":JARVIS_REF,"source_trees":real}
        write_once(dest/"native-runtime-staged.json",canonical(result)+b"\n")
    except BaseException:
        s=dest.lstat()
        if (s.st_dev,s.st_ino)==(own.st_dev,own.st_ino) and shutil.rmtree.avoids_symlink_attacks:
            shutil.rmtree(dest)
        raise
    print("FIREFOX_NATIVE_RUNTIME_STAGED_DISABLED")


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for flag in ("base-runtime","archive","overlay","output"):
        p.add_argument("--"+flag,required=True,type=Path)
    opt=p.parse_args()
    os.umask(0o077)
    try:
        materialize(opt.base_runtime,opt.archive,opt.overlay,opt.output)
    except (OSError,ValueError,TypeError,KeyError,Refuse,tarfile.TarError):
        raise SystemExit("FIREFOX_SOURCE_MATERIALIZATION_REFUSED") from None
