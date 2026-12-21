"""Restore only the exact existing J1 renderer bytes from an approved checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

_MANIFEST_SHA="02d3bb8a19107aa7bf1eca44b9ce244d60ea55cd6beee8ed6e4386f4864daeca"
_MANIFEST_BYTES=2949
_NAME="JARVIS-J1-firefox-ack-renderer-dev.tar.gz"
_RENDERER_BYTES=21991549
_RENDERER_SHA="96f38486e0fd6590b342947232f665faec895675fe3e2e1f016119224d3806bf"
_CAPSULE="JARVIS-J1-private-source-delta.tar.gz"
_CAPSULE_BYTES=508462
_CAPSULE_SHA="a9d722c48f7b6515d97f4d9ff319f55081f7437a960966cdd6b8e8504d4f27d4"
_COUNT=22
_LIMIT=1_000_000


class Refused(ValueError):
    pass


def need(value, reason):
    if not value:
        raise Refused(reason)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def identity(s):
    return (s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns)


def read_at(fd,name,size,pin):
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
    with os.fdopen(os.open(name,flags,dir_fd=fd),"rb") as f:
        sb=os.fstat(f.fileno())
        need(stat.S_ISREG(sb.st_mode) and sb.st_nlink==1 and not sb.st_mode&0o022 and sb.st_size==size,
             "RENDERER_INPUT_TYPE_OR_SIZE")
        raw=f.read(size+1)
        ended=os.fstat(f.fileno())
        named=os.stat(name,dir_fd=fd,follow_symlinks=False)
        need(len(raw)==size and digest(raw)==pin and identity(sb)==identity(ended)==identity(named),
             "RENDERER_INPUT_SHA_OR_CHANGE")
        return raw


def exact_dir(path):
    need(path.is_absolute() and path.resolve(strict=True)==path,"RENDERER_INPUT_PATH")
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    seen=os.fstat(fd)
    named=path.lstat()
    if not (stat.S_ISDIR(seen.st_mode) and not seen.st_mode&0o022
            and identity(seen)==identity(named)):
        os.close(fd)
        raise Refused("RENDERER_INPUT_DIRECTORY")
    return fd


def restore_exact(inputs):
    """Check all part names/lengths/pins and the capsule, then aggregate in RAM."""
    src=exact_dir(inputs)
    try:
        index=read_at(src,"renderer-fragments-manifest.json",_MANIFEST_BYTES,_MANIFEST_SHA)
        manifest=json.loads(index)
        need(type(manifest) is dict and canonical(manifest)==index
             and set(manifest)=={"schema","renderer","private_source_delta","fragment_bytes","fragments"}
             and manifest["schema"]=="JARVIS-M06-ISOLATED-FIREFOX-RENDERER-FRAGMENTS/1"
             and manifest["renderer"]=={"name":_NAME,"bytes":_RENDERER_BYTES,"sha256":_RENDERER_SHA}
             and manifest["private_source_delta"]=={"name":_CAPSULE,"bytes":_CAPSULE_BYTES,"sha256":_CAPSULE_SHA}
             and type(manifest["fragment_bytes"]) is int and manifest["fragment_bytes"]==_LIMIT,
             "RENDERER_MANIFEST_SCHEMA")
        # Capsule remains an ordinary unchanged file. Validate before public
        # preparation instead of allowing an unpinned corpus into the same job.
        read_at(src,_CAPSULE,_CAPSULE_BYTES,_CAPSULE_SHA)
        expected=[f"part-{i:02d}.bin" for i in range(_COUNT)]
        rows=manifest["fragments"]
        need(type(rows) is list and len(rows)==len(expected),"RENDERER_FRAGMENT_COUNT")
        parts=exact_dir(inputs/"renderer-fragments")
        try:
            need(set(os.listdir(parts))==set(expected),"RENDERER_FRAGMENT_FILE_SET")
            b=bytearray()
            for i,(name,meta) in enumerate(zip(expected,rows,strict=True)):
                size=_LIMIT if i<_COUNT-1 else _RENDERER_BYTES-(_COUNT-1)*_LIMIT
                need(type(meta) is dict and set(meta)=={"name","bytes","sha256"} and meta["name"]==name
                     and type(meta["bytes"]) is int and meta["bytes"]==size
                     and type(meta["sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}",meta["sha256"]),
                     "RENDERER_FRAGMENT_METADATA")
                b.extend(read_at(parts,name,size,meta["sha256"]))
            need(set(os.listdir(parts))==set(expected)
                 and identity(os.fstat(parts))==identity((inputs/"renderer-fragments").lstat()),
                 "RENDERER_FRAGMENT_DIRECTORY_CHANGED")
            need(len(b)==_RENDERER_BYTES and digest(b)==_RENDERER_SHA,"RENDERER_AGGREGATE_NOT_EXACT")
            return b
        finally:
            os.close(parts)
    finally:
        os.close(src)


def write_once(path,data):
    need(path.name==_NAME and path.is_absolute(),"RENDERER_STAGE_FILENAME")
    dest=exact_dir(path.parent)
    try:
        st=os.fstat(dest)
        need(st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,"RENDERER_STAGE_NOT_PRIVATE")
        flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC
        with os.fdopen(os.open(path.name,flags,0o600,dir_fd=dest),"wb") as w:
            w.write(data)
            w.flush()
            os.fsync(w.fileno())
    finally:
        os.close(dest)


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("--inputs",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    a=parser.parse_args()
    try:
        write_once(a.out,restore_exact(a.inputs))
    except Refused as error:
        # Only fixed guard names from this implementation. Never echo paths,
        # file contents, digests from failed inputs, or OS exception text.
        allowed=('RENDERER_INPUT_TYPE_OR_SIZE', 'RENDERER_INPUT_SHA_OR_CHANGE', 'RENDERER_INPUT_PATH', 'RENDERER_INPUT_DIRECTORY', 'RENDERER_MANIFEST_SCHEMA', 'RENDERER_FRAGMENT_COUNT', 'RENDERER_FRAGMENT_FILE_SET', 'RENDERER_FRAGMENT_METADATA', 'RENDERER_FRAGMENT_DIRECTORY_CHANGED', 'RENDERER_AGGREGATE_NOT_EXACT', 'RENDERER_STAGE_FILENAME', 'RENDERER_STAGE_NOT_PRIVATE')
        reason=error.args[0] if len(error.args)==1 and error.args[0] in allowed else "GUARD_REFUSED"
    except FileExistsError:
        reason="OUTPUT_EXISTS"
    except FileNotFoundError:
        reason="REQUIRED_PATH_MISSING"
    except PermissionError:
        reason="FILESYSTEM_PERMISSION"
    except OSError:
        reason="FILESYSTEM_REFUSED"
    except (ValueError,TypeError,KeyError):
        reason="INVALID_DATA"
    else:
        reason=None
    if reason is not None:
        raise SystemExit("BLOCKED_BEFORE_SEND:RENDERER_FRAGMENT_INTEGRITY:"+reason) from None
    print("EXACT_RENDERER_FRAGMENTS_RESTORED_NO_SEND")
