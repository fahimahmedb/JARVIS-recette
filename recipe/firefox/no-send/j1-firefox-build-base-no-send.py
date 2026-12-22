"""NO_SEND-only fixed upstream acquisition; reuse the exact checkout base builder."""
import argparse
import hashlib
import http.client
import os
from pathlib import Path
import socket
import ssl
import stat
import tarfile
import time
from urllib import error, request

_BASE_SHA="183d5a6fb465af78e118c6b2e78a143c4211ab37ce870c6e2ff2cdd265da2aee"
_TRANSIENT_HTTP=frozenset((408,502,503,504))
_BASE_REASONS=frozenset(("EXACT_BASE_ARCHIVE_REQUIRED","EXACT_BASE_OUTPUT_REQUIRED",
    "PRIVATE_BASE_INDEX_REQUIRED","PRIVATE_BASE_INDEX_PIN","PRIVATE_BASE_INDEX_SCOPE",
    "PRIVATE_BASE_MEMBER_SCOPE","PRIVATE_BASE_LEAF_PIN","PRIVATE_BASE_MEMBER_COUNT",
    "PUBLIC_BASE_MEMBER_SCOPE","PUBLIC_BASE_ENTRY_SCOPE","PUBLIC_BASE_LENGTH",
    "PUBLIC_TREE_NOT_EXACT","DUPLICATE_PRIVATE_SOURCE","RECONSTRUCTED_BASE_NOT_EXACT"))


class Stop(ValueError):
    pass


class TransientTransfer(Stop):
    pass


def need(ok,reason):
    if not ok:
        raise Stop(reason)


def _trusted_base(source):
    need(source.is_absolute() and source.resolve(strict=True)==source,"BASE_BUILDER_PATH_NOT_EXACT")
    with os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 1<=st.st_size<=10000,"BASE_BUILDER_NOT_EXACT")
        raw=f.read(10001)
    need(len(raw)==st.st_size and hashlib.sha256(raw).hexdigest()==_BASE_SHA,"BASE_BUILDER_PIN")
    ns={"__name__":"j1_verified_existing_base","__file__":str(source)}
    exec(compile(raw,str(source),"exec",dont_inherit=True),ns)
    return ns


def _transport_error(exc):
    # HTTPError is a subclass of URLError; first use its integer status.
    if isinstance(exc,error.HTTPError):
        code=exc.code
        # Do not retry rate/authorization responses, nor override Retry-After.
        explicit_backoff=exc.headers is not None and exc.headers.get("Retry-After") is not None
        kind=f"HTTP_{code}" if type(code) is int and 400<=code<=599 else "HTTP_STATUS_UNEXPECTED"
        try:
            exc.close()
        except OSError:
            pass
        return kind,(type(code) is int and code in _TRANSIENT_HTTP and not explicit_backoff)
    # urllib wraps connection failures; never infer a class from string text.
    cause=exc.reason if isinstance(exc,error.URLError) else exc
    if isinstance(cause,ssl.SSLError):
        return "TLS_REFUSED",False
    if isinstance(cause,TimeoutError):
        return "HTTP_TIMEOUT",True
    if isinstance(cause,http.client.IncompleteRead):
        return "HTTP_TRANSFER_INCOMPLETE",True
    if isinstance(cause,(ConnectionResetError,ConnectionAbortedError)):
        return "HTTP_CONNECTION_INTERRUPTED",True
    if isinstance(cause,socket.gaierror) and cause.errno==socket.EAI_AGAIN:
        return "DNS_TEMPORARY",True
    return "PUBLIC_TRANSPORT_REFUSED",False


def _network(action,blocked):
    try:
        return action()
    except blocked:
        # Keep the existing handler's closed no-redirect policy.
        raise Stop("PUBLIC_SOURCE_REDIRECT_NOT_APPROVED") from None
    except (OSError,http.client.HTTPException) as exc:
        reason,can_retry=_transport_error(exc)
        raise (TransientTransfer if can_retry else Stop)(reason) from None


def _download(base,attempt_path):
    url=base["_PUBLIC_URL"]
    opener=request.build_opener(request.ProxyHandler({}),base["StrictArchiveRedirect"]())
    response=_network(lambda:opener.open(request.Request(url,headers={"Accept":"application/gzip"}),
                                         timeout=35),base["Blocked"])
    count=0
    digest=hashlib.sha256()
    with response as incoming:
        need(incoming.geturl()==url and incoming.status==200,"PUBLIC_EXACT_ARCHIVE_NOT_AVAILABLE")
        with os.fdopen(os.open(attempt_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|
                               os.O_NOFOLLOW|os.O_CLOEXEC,0o600),"wb") as w:
            while chunk:=_network(lambda:incoming.read(262144),base["Blocked"]):
                count+=len(chunk)
                need(count<=base["_PUBLIC_BYTES"],"PUBLIC_EXACT_ARCHIVE_SIZE")
                digest.update(chunk)
                w.write(chunk)
    return count,digest.hexdigest()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--public-archive",required=True,type=Path)
    parser.add_argument("--private-delta",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    opts=parser.parse_args()
    phase="VERIFY_PRIVATE_WORKSPACE"
    try:
        checkout=Path(__file__).absolute().parent.parent
        base=_trusted_base(checkout/"tools/j1-firefox-build-base-from-checkout.py")
        public,delta,dest=opts.public_archive,opts.private_delta,opts.out
        work=public.parent.parent
        need(os.geteuid()!=0 and not {"GITHUB_TOKEN","RECIPE_PRIVATE_READ_TOKEN",
                                     "JARVIS_RELEASE_READ_TOKEN"}.intersection(os.environ)
             and public==work/"public/hermes.tar.gz" and dest==work/"stage/base-runtime"
             and delta==checkout/"inputs/JARVIS-J1-private-source-delta.tar.gz"
             and delta.resolve(strict=True)==delta
             and all(base["output_parent"](d/"check") for d in (work,public.parent,dest.parent)),
             "PRIVATE_WORKSPACE_SCOPE")
        candidates=tuple(public.with_name(public.name+f".attempt-{n}") for n in (1,2))
        need(not any(os.path.lexists(p) for p in (public,dest,*candidates)),"OUTPUT_ALREADY_EXISTS_NO_REPLACE")
        phase="VERIFY_PRIVATE_CAPSULE"
        print("NO_SEND_PRIVATE_BASE_PHASE:"+phase,flush=True)
        base["check_file"](delta,base["_DELTA_BYTES"],base["_DELTA"])
        phase="FETCH_EXACT_PUBLIC_ARCHIVE"
        print("NO_SEND_PRIVATE_BASE_PHASE:"+phase,flush=True)
        # One retry of the identical request only after a typed transport
        # interruption. Any partial first file stays under its own private
        # name until the workflow's existing exact workdir cleanup.
        for n,path in enumerate(candidates,1):
            try:
                downloaded_size,downloaded_sha=_download(base,path)
            except TransientTransfer as exc:
                if n==2:
                    raise Stop("RETRY_EXHAUSTED_"+exc.args[0]) from None
                print("NO_SEND_PRIVATE_BASE_RETRY:"+exc.args[0],flush=True)
                time.sleep(2)
            else:
                break
        phase="VERIFY_EXACT_PUBLIC_ARCHIVE"
        print("NO_SEND_PRIVATE_BASE_PHASE:"+phase,flush=True)
        need(downloaded_size==base["_PUBLIC_BYTES"],"PUBLIC_EXACT_ARCHIVE_SIZE")
        need(downloaded_sha==base["_PUBLIC"],"PUBLIC_EXACT_ARCHIVE_PIN")
        phase="ASSEMBLE_VERIFIED_BASE"
        print("NO_SEND_PRIVATE_BASE_PHASE:"+phase,flush=True)
        # The unchanged assembler re-checks both file pins, manifest and trees.
        base["assemble"](path,delta,dest)
        print("EXACT_PRIVATE_CHECKOUT_BASE_BUILT_NOT_DEPLOYED",flush=True)
        return
    except Stop as exc:
        reason=exc.args[0]
    except FileExistsError:
        reason="OUTPUT_ALREADY_EXISTS_NO_REPLACE"
    except PermissionError:
        reason="FILESYSTEM_PERMISSION"
    except FileNotFoundError:
        reason="REQUIRED_PATH_MISSING"
    except OSError:
        reason="FILESYSTEM_OR_RESPONSE_CLOSE_REFUSED"
    except (ValueError,TypeError,KeyError,tarfile.TarError) as exc:
        reason=(exc.args[0] if type(exc).__name__=="Blocked" and len(exc.args)==1
                and type(exc.args[0]) is str and exc.args[0] in _BASE_REASONS else "ARCHIVE_OR_DECLARATION_REFUSED")
    raise SystemExit("BLOCKED_BEFORE_SEND:PRIVATE_BASE:"+phase+":"+reason) from None


if __name__=="__main__":
    os.umask(0o077)
    main()
