"""OCI-only Chromium smoke. Ubuntu system Python; no app, no wheels, no network port."""
import fcntl
import json
import os
from pathlib import Path
import runpy
import select
import signal
import stat
import sys
import time

G = runpy.run_path("/kit/oci_preflight.py")
Blocked = G["Blocked"]
need = G["require"]
BROWSER_SNAPSHOT = "b03443e1e1a60d06e07b6cdfe650b8c2bfcbb3db497d2b652f73dc6912f4ae15"
BROWSER_BYTES = 116380215
CHROME = Path("/kit/downloads/chromium-headless-shell-linux-arm64.zip")


def moved(fd):
    clone = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 16)
    os.close(fd)
    return clone


class Pipes:
    def __init__(self, executable, work):
        r, w = map(moved,os.pipe2(os.O_CLOEXEC))
        rr, ww = map(moved,os.pipe2(os.O_CLOEXEC))
        null = moved(os.open("/dev/null",os.O_RDWR | os.O_CLOEXEC))
        err = moved(os.open(work/'browser.stderr',os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,0o600))
        self.w, self.r, self.buf, self.seq = w, rr, bytearray(), 0
        try:
            self.pid = os.posix_spawn(
                executable, [str(executable),"--remote-debugging-pipe",
                             "--user-data-dir=" + str(work/"profile"),"about:blank"],
                G["child_env"](work),
                file_actions=[(os.POSIX_SPAWN_DUP2,null,k) for k in (0,1)] + [(os.POSIX_SPAWN_DUP2,err,2)] +
                    [(os.POSIX_SPAWN_DUP2,r,3),(os.POSIX_SPAWN_DUP2,ww,4)])
        except BaseException:
            os.close(w); os.close(rr)
            raise
        finally:
            for fd in (r,ww,null,err):
                os.close(fd)

    def rpc(self, method, params=None, session=None, *, seconds=4):
        self.seq += 1
        q = {"id":self.seq,"method":method}
        if params is not None: q["params"] = params
        if session is not None: q["sessionId"] = session
        payload = json.dumps(q,separators=(",",":")).encode() + b"\0"
        need(os.write(self.w,payload)==len(payload),"CHROMIUM_CDP_WRITE_INCOMPLETE")
        end = time.monotonic()+seconds
        while time.monotonic() < end:
            while b"\0" in self.buf:
                raw, _, tail = self.buf.partition(b"\0")
                self.buf = tail
                message = json.loads(raw)
                if message.get("id")==self.seq and message.get("sessionId")==session:
                    need(type(message.get("result")) is dict,"CHROMIUM_CDP_COMMAND_REFUSED")
                    return message["result"]
            if not select.select([self.r],[],[],max(0,end-time.monotonic()))[0]:
                break
            b = os.read(self.r,65536)
            need(b,"CHROMIUM_EXITED_BEFORE_RENDERER_PROOF")
            self.buf.extend(b)
            need(len(self.buf)<=1048576,"CHROMIUM_CDP_RESPONSE_LIMIT")
        raise Blocked("CHROMIUM_CDP_RESPONSE_TIMEOUT")

    def close(self):
        try:
            self.rpc("Browser.close",seconds=3)
        except (Blocked,OSError):
            pass
        finally:
            os.close(self.w); os.close(self.r)
        end=time.monotonic()+8
        while time.monotonic()<end:
            pid,status=os.waitpid(self.pid,os.WNOHANG)
            if pid:
                return os.waitstatus_to_exitcode(status)
            time.sleep(0.05)
        os.kill(self.pid,signal.SIGKILL)
        os.waitpid(self.pid,0)
        raise Blocked("CHROMIUM_GRACEFUL_CLOSE_NOT_OBSERVED")


def smoke():
    outer_net=G["pair"](os.environ.get("OCI_OUTER_NET_NS"))
    outer_mnt=G["pair"](os.environ.get("OCI_OUTER_MNT_NS"))
    G["prelaunch_os"]()
    cg=G["prove_worker_boundary"](outer_net,outer_mnt)
    work=Path("/work/chromium-smoke")
    work.mkdir(mode=0o700)
    need(CHROME.lstat().st_uid==0 and CHROME.stat().st_size==BROWSER_BYTES and
         G["digest"](CHROME,BROWSER_BYTES)==BROWSER_SNAPSHOT,"CHROMIUM_ZIP_NOT_EXACT")
    exe=G["unpack_browser"](CHROME,work)
    child=Pipes(exe,work)
    try:
        product=child.rpc("Browser.getVersion",seconds=12)["product"]
        need(product in ("HeadlessChrome/151.0.7922.34","Chrome/151.0.7922.34"),
             "CHROMIUM_VERSION_NOT_EXACT")
        tgt=child.rpc("Target.createTarget",{"url":"about:blank"})["targetId"]
        session=child.rpc("Target.attachToTarget",{"targetId":tgt,"flatten":True})["sessionId"]
        res=child.rpc("Runtime.evaluate",
                      {"expression":"[location.href, 23*4]","returnByValue":True},session)
        need(res["result"].get("value")==["about:blank",92],"CHROMIUM_RENDERER_NOT_LOCAL")
        G["prove_browser_proc"](cg,exe,child.pid)
    finally:
        try:
            rc=child.close()
        finally:
            with (work/"browser.stderr").open("rb") as log:
                for line in log.read(4096).decode("utf-8","replace").splitlines()[:20]:
                    safe = "".join(c if c.isprintable() else "?" for c in line)[:300]
                    print("CHROMIUM_DIAGNOSTIC: "+safe,file=sys.stderr)
    need(rc==0 and G["cg_pids"](cg)=={os.getpid()} and
         G["prove_worker_boundary"](outer_net,outer_mnt)==cg,"OCI_CHROMIUM_NOT_QUIESCENT")
    print(json.dumps({"status":"OCI_ARM64_CHROMIUM_LOOPBACK_SANDBOX_OK_NO_APP_NO_SEND",
                      "browser_archive_sha256":BROWSER_SNAPSHOT,"browser_elf_sha256":G["digest"](exe),
                      "browser_product":product,"application_started":False,"submission_count":0},sort_keys=True))


if __name__ == "__main__":
    try:
        smoke()
    except Blocked as e:
        print("BLOCKED_BEFORE_SEND:"+str(e),file=sys.stderr)
        raise SystemExit(2) from None
    except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError):
        print("BLOCKED_BEFORE_SEND:OCI_BROWSER_KERNEL_OR_CDP_EVIDENCE_UNAVAILABLE",file=sys.stderr)
        raise SystemExit(2) from None
