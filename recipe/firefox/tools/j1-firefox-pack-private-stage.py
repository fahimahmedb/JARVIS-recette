"""Produce a private unopened Firefox VM kit, from already verified files."""
import argparse
import gzip
import hashlib
from importlib.metadata import distributions
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import sys
import tarfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
import j1_firefox_root_stage as spec
from j1_recipe_common import (BOOT_SHA,HERMES_REF,JARVIS_REF,OVERLAY_SHA,PACKAGE_SHA,
                              PYTHON_VERSIONS,RENDERER_SHA,INSTALLED_TREES)


# The exact universal Prompt Toolkit wheel includes an optional SSH server.
# This isolated local application never uses it. Its two verified public
# sources are omitted from the stage, not admitted by the root path policy.
_PROMPT_TOOLKIT_SSH_PROJECTION={
    spec._NATIVE+"prompt_toolkit/contrib/ssh/__init__.py":
        (180,"51c446db0736f0410ab4512e768217cff0c5cd628a4230154afe9c7feb9f3e23"),
    spec._NATIVE+"prompt_toolkit/contrib/ssh/server.py":
        (6157,"6ca7ffa7dfd823dbe2aea360c3e4ec04c77d33ebacc71b31a779b7330dd6d35b"),
}
_AREA_LABELS={spec._BASE:"PUBLIC_OR_PRIVATE_BASE",
              spec._NATIVE:"NATIVE_VENV",spec._OPERATOR:"OPERATOR_VENV",
              "cpython/":"CPYTHON","python-lib-only/":"PYTHON_LIB"}
_FIXED_CODES=frozenset({
    "CANDIDATE_KIT_OUTPUT_SCOPE","CANDIDATE_PAYLOAD_CONFIG_NOT_EXACT",
    "DUPLICATE_STAGED_DISTRIBUTION","STAGED_DISTRIBUTIONS_NOT_EXACT",
    "CANDIDATE_KIT_DIRECTORY","CANDIDATE_KIT_PATH","CANDIDATE_KIT_FILE",
    "CANDIDATE_KIT_FILE_CHANGED","CANDIDATE_KIT_MATERIAL_ABSENT",
    "CANDIDATE_STAGE_SIZE","CANDIDATE_INDEX_SIZE",
    "CANDIDATE_PROMPT_TOOLKIT_SOURCE_PROJECTION_UNPROVEN",
}) | {"CANDIDATE_KIT_MEMBER_SCOPE:"+x for x in (*_AREA_LABELS.values(),"STAGE_ROOT")}


def _area(name):
    return next((label for prefix,label in _AREA_LABELS.items() if name.startswith(prefix)),"STAGE_ROOT")


def normalized(name):
    import re
    return re.sub(r"[-_.]+","-",name).lower()


def check_staged_distributions(path,expected):
    found={}
    for d in distributions(path=[str(path)]):
        name=normalized(d.metadata["Name"])
        spec.need(name not in found,"DUPLICATE_STAGED_DISTRIBUTION")
        found[name]=d.version
    spec.need(found==expected,"STAGED_DISTRIBUTIONS_NOT_EXACT")


def safe(path,root):
    spec.need(path.is_relative_to(root) and path.resolve(strict=True)==path,"CANDIDATE_KIT_PATH")
    info=path.lstat()
    spec.need(info.st_uid in (0,os.geteuid()) and not info.st_mode&0o022 and stat.S_ISREG(info.st_mode)
              and 0<=info.st_size<=150_000_000,"CANDIDATE_KIT_FILE")
    return info


def build(root,output):
    spec.need(os.geteuid()!=0 and root.is_absolute() and output.is_absolute()
              and root.resolve(strict=True)==root and not output.is_relative_to(root)
              and output.parent.resolve(strict=True)==output.parent,"CANDIDATE_KIT_OUTPUT_SCOPE")
    cfg=root/"payload-config.json"
    cfg_raw=cfg.read_bytes()
    declared=json.loads(cfg_raw)
    spec.need(spec.canonical(declared)==cfg_raw and declared["schema"]=="JARVIS-M06-ISOLATED-FIREFOX-A-PAYLOAD-CONFIG/1"
              and declared["boot_sha256"]==BOOT_SHA,"CANDIDATE_PAYLOAD_CONFIG_NOT_EXACT")
    n=root/"native-venv/lib/python3.14/site-packages"
    o=root/"operator-venv/lib/python3.14/site-packages"
    check_staged_distributions(n,dict((normalized(k),v) for k,v in PYTHON_VERSIONS))
    op_wheels={x:y["version"] for x,y in json.loads(
                   (root.parent/"firefox-operator-arm64-wheels.json").read_bytes())["pins"].items()}
    op_wheels.update({'anyio': '4.15.1', 'httpcore': '1.0.9', 'httpx': '0.28.1', 'ruamel-yaml': '0.18.16', 'ruamel-yaml-clib': '0.2.15'})
    check_staged_distributions(o,op_wheels)
    rows={}
    skipped=set()
    total=0
    for folder,dirs,files in os.walk(root,followlinks=False):
        for d in dirs:
            p=Path(folder)/d
            s=p.lstat()
            spec.need(stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022,"CANDIDATE_KIT_DIRECTORY")
        for f in files:
            p=Path(folder)/f
            n=p.relative_to(root).as_posix()
            if n in _PROMPT_TOOLKIT_SSH_PROJECTION:
                excluded_info=safe(p,root)
                with p.open("rb") as excluded:
                    content_pin=hashlib.file_digest(excluded,"sha256").hexdigest()
                spec.need(n not in skipped and
                          (excluded_info.st_size,content_pin)==_PROMPT_TOOLKIT_SSH_PROJECTION[n],
                          "CANDIDATE_PROMPT_TOOLKIT_SOURCE_PROJECTION_UNPROVEN")
                skipped.add(n)
                continue
            spec.need(spec.scope_name(n) and n not in rows,"CANDIDATE_KIT_MEMBER_SCOPE:"+_area(n))
            info=safe(p,root)
            with p.open("rb") as src:
                pin=hashlib.file_digest(src,"sha256").hexdigest()
            mode="0555" if info.st_mode&0o111 else "0444"
            rows[n]=[info.st_size,pin,mode]
            total+=info.st_size
            spec.need(len(rows)<=55_000 and total<=2_500_000_000,"CANDIDATE_STAGE_SIZE")
    spec.need(skipped==_PROMPT_TOOLKIT_SSH_PROJECTION.keys(),
              "CANDIDATE_PROMPT_TOOLKIT_SOURCE_PROJECTION_UNPROVEN")
    expected=set(spec._TOP)|{spec._PY,spec._LIB}
    spec.need(expected<=rows.keys() and rows[spec._PY][1:]==[spec._PY_PIN,"0555"]
              and rows[spec._LIB][1:]==[spec._LIB_PIN,"0444"]
              and rows[spec._GECKO]==[spec._GECKO_BYTES,spec._GECKO_PIN,"0555"]
              and all(rows[k]==v for k,v in spec._PUBLIC_CERTIFI.items())
              and rows["JARVIS-J1-firefox-ack-renderer-dev.tar.gz"][1]==PACKAGE_SHA
              and rows["jarvis-m06-firefox-native-projected-overlay.json"][1]==OVERLAY_SHA,
              "CANDIDATE_KIT_MATERIAL_ABSENT")
    h=spec.canonical({"schema":"JARVIS-M06-DISPOSABLE-FIREFOX-STAGE-INDEX/1",
                      "pins":{"hermes":HERMES_REF,"jarvis":JARVIS_REF,"overlay":OVERLAY_SHA,"renderer":RENDERER_SHA,
                              "chat_config_semantics":declared["chat_config_semantics_sha256"],
                              "fixture":rows["approved-l06-input-pins.json"][1],"driver":spec.digest(cfg_raw)},
                      "files":rows})
    spec.need(len(h)<=16_000_000,"CANDIDATE_INDEX_SIZE")
    with os.fdopen(os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600),"wb") as fd:
        with gzip.GzipFile(filename="",fileobj=fd,mode="wb",mtime=0) as zipped:
            with tarfile.open(fileobj=zipped,mode="w|",format=tarfile.PAX_FORMAT) as pack:
                first=tarfile.TarInfo("STAGE-INDEX.json")
                first.size=len(h)
                first.mode=0o444
                pack.addfile(first,BytesIO(h))
                for n,(size,pin,mode) in sorted(rows.items()):
                    p=root/n
                    before=safe(p,root)
                    spec.need(before.st_size==size,"CANDIDATE_KIT_FILE_CHANGED")
                    info=tarfile.TarInfo(n)
                    info.mode=int(mode,8)
                    info.size=size
                    with p.open("rb") as src:
                        spec.need(hashlib.file_digest(src,"sha256").hexdigest()==pin,"CANDIDATE_KIT_FILE_CHANGED")
                        src.seek(0)
                        pack.addfile(info,src)
                    after=safe(p,root)
                    spec.need((before.st_ino,before.st_dev,before.st_size,before.st_ctime_ns)==
                              (after.st_ino,after.st_dev,after.st_size,after.st_ctime_ns),"CANDIDATE_KIT_FILE_CHANGED")
        fd.flush()
        os.fsync(fd.fileno())
    with output.open("rb") as f:
        pin=hashlib.file_digest(f,"sha256").hexdigest()
    print(spec.canonical({"state":"PRIVATE_KIT_BYTES_BUILT_NO_UPLOAD_NO_RUN","bytes":output.stat().st_size,
                          "sha256":pin}).decode("ascii"))


if __name__=="__main__":
    os.umask(0o077)
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",required=True,type=Path)
    ap.add_argument("--output",required=True,type=Path)
    opt=ap.parse_args()
    try:
        build(opt.root,opt.output)
    except spec.Rejected as error:
        # Fixed guard names and coarse areas only. No raw path, bytes or argv.
        reason=error.args[0] if len(error.args)==1 and error.args[0] in _FIXED_CODES else "GUARD_REFUSED"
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
    else:
        reason=None
    if reason is not None:
        raise SystemExit("BLOCKED_BEFORE_SEND:FIREFOX_PRIVATE_KIT_NOT_READY_OR_INCOMPLETE:"+reason) from None
