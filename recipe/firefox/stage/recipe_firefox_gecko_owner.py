"""Physical Firefox/Gecko owner, only inside the admitted J1 systemd job.

No setup, listener, signal or process runs on import or construction. The job
owns one approved browser family; production and native JARVIS are not in it.
Kernel observations adapt M01's stock Firefox/ARM64 predicate, not its probe.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import math
import os
from pathlib import Path
import platform
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time

from recipe_firefox_a_job import FirefoxProcessLease
from recipe_firefox_selenium_starter import AttestedGeckoService
from recipe_runner import ACK_SCENARIO, Job, Plan, Refused, _generation_is_bound


_NS = re.compile(r"[0-9]+:[0-9]+")
_LINUX_UNIT = re.compile(r"jarvis-j1-[a-f0-9]{12}")
_SHA = re.compile(r"[a-f0-9]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_INODE = re.compile(r"socket:\[([1-9][0-9]*)\]")
_LOCAL4 = "0100007F"
_MIN_PORT = 1024
_LIMIT = 256


def _need(value, label):
    if not value:
        raise Refused(label)


def _small(path, limit=65536):
    with path.open("rb") as f:
        data = f.read(limit+1)
    _need(len(data)<=limit, "LOCAL_PROC_OBSERVATION_OVER_LIMIT")
    return data


def _proc(pid, leaf):
    return Path("/proc")/str(pid)/leaf


def _ns(pid, leaf):
    info=_proc(pid,"ns/"+leaf).stat()
    return f"{info.st_dev}:{info.st_ino}"


def _status(pid):
    return dict(line.split(":",1) for line in
                _small(_proc(pid,"status")).decode("ascii").splitlines() if ":" in line)


@dataclass(frozen=True)
class Pid:
    pid: int
    state: str
    parent: int
    session: int
    start: int


def _pid(pid):
    raw=_small(_proc(pid,"stat"),8192)
    tail=raw.rsplit(b")",1)[1].split()
    return Pid(pid,tail[0].decode("ascii"),int(tail[1]),int(tail[3]),int(tail[19]))


def _exe(pid):
    p=_proc(pid,"exe")
    return Path(os.readlink(p)).resolve(strict=True)


def _sha_binary(value, pin):
    path=Path(value)
    _need(type(pin) is str and _SHA.fullmatch(pin) and path.is_absolute()
          and path.resolve(strict=True)==path, "FIREFOX_SYSTEM_BINARY_PIN_INVALID")
    for parent in path.parents:
        ps=parent.stat()
        _need(ps.st_uid==0 and stat.S_ISDIR(ps.st_mode) and not ps.st_mode & 0o022,
              "FIREFOX_SYSTEM_BINARY_PARENT_UNTRUSTED")
    fd=os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno())
        _need(a.st_uid==0 and stat.S_ISREG(a.st_mode) and a.st_mode & 0o111
              and not a.st_mode & (0o022|stat.S_ISUID|stat.S_ISGID)
              and 1<=a.st_size<=512*1024*1024, "FIREFOX_SYSTEM_BINARY_UNTRUSTED")
        digest=hashlib.file_digest(f,"sha256").hexdigest()
        b=os.fstat(f.fileno())
    c=path.stat()
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    _need(identity(a)==identity(b)==identity(c) and digest==pin,
          "FIREFOX_SYSTEM_BINARY_PIN_MISMATCH")
    return path


def _private_directory(value):
    p=Path(value)
    s=p.stat()
    _need(p.is_absolute() and p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode)
          and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,
          "FIREFOX_PRIVATE_PROFILE_DIRECTORY_REQUIRED")
    return p


def _listeners():
    # Kernel socket inventory only. No connect, /status request or devtools.
    rows=[]
    for version in (4,6):
        leaf=Path("/proc/net/tcp" if version==4 else "/proc/net/tcp6")
        try:
            lines=_small(leaf,1024*1024).decode("ascii").splitlines()
        except FileNotFoundError:
            if version==6:
                continue
            raise
        for line in lines[1:]:
            cols=line.split()
            if len(cols)<10 or cols[3]!="0A":
                continue
            address,port=cols[1].split(":")
            inode=int(cols[9])
            rows.append((version,address,int(port,16),inode))
    _need(len(rows)<=_LIMIT,"FIREFOX_PRIVATE_LISTENER_SET_UNBOUNDED")
    return rows


def _fd_inode(pid):
    found=set()
    for fd in _proc(pid,"fd").iterdir():
        try:
            m=_INODE.fullmatch(os.readlink(fd))
            if m:
                found.add(int(m[1]))
        except FileNotFoundError:
            continue
    return found


@dataclass
class _Held:
    plan: Plan
    job: Job
    generation: object
    still_allowed: object
    net: str
    cgroup: str
    cgroup_procs: Path
    binary: Path
    gecko: Path
    profile: Path
    volatile: Path
    child: object = None
    gecko_id: Pid | None = None
    observed: tuple | None = None
    pin_pids: dict = field(default_factory=dict)
    closing: bool = False
    closed: bool = False


class GeckoFamilyOwner:
    """Single exact local Gecko/process reservation. No effects until lookup."""
    def __init__(self, *, state_dir, firefox_binary, firefox_binary_sha256,
                 gecko_binary, gecko_binary_sha256, firefox_profile,
                 webdriver_port, marionette_port, isolated_net, host_net,
                 time_source=time.monotonic):
        self.state=state_dir
        self.ff=(firefox_binary,firefox_binary_sha256)
        self.gx=(gecko_binary,gecko_binary_sha256)
        self.profile=firefox_profile
        self.port=webdriver_port
        self.mport=marionette_port
        self.isolated=isolated_net
        self.host=host_net
        self.now=time_source
        self._held=None
        self._spent=False

    def _boundary(self):
        own=os.getpid()
        st=_status(own)
        p=_private_directory(self.state)
        _need(platform.machine()=="aarch64" and os.geteuid()>0 and callable(self.now)
              and p.parent==Path("/run") and _LINUX_UNIT.fullmatch(p.name)
              and os.environ.get("JARVIS_RECIPE_STATE_DIR")==str(p)
              and st["NoNewPrivs"].strip()=="1" and all(int(st[k],16)==0 for k in
                  ("CapEff","CapPrm","CapAmb","CapBnd"))
              and bool(os.statvfs("/usr").f_flag & os.ST_RDONLY)
              and not Path("/run/docker.sock").exists()
              and not Path("/run/dbus/system_bus_socket").exists(),
              "FIREFOX_ADMITTED_NON_ADMIN_UNIT_REQUIRED")
        net=_ns(own,"net")
        _need(type(self.host) is str and type(self.isolated) is str
              and _NS.fullmatch(self.host) and _NS.fullmatch(self.isolated)
              and os.environ.get("JARVIS_NETNS_ISOLATED")==self.isolated==net
              and os.environ.get("JARVIS_NETNS_HOST")==self.host!=net
              and {name for _,name in socket.if_nameindex()}=={"lo"},
              "FIREFOX_EXCLUSIVE_LOOPBACK_REQUIRED")
        cgroup="0::/system.slice/"+p.name+".service"
        cp=Path("/sys/fs/cgroup")/cgroup[4:]/"cgroup.procs"
        _need(_small(_proc(own,"cgroup"),4096).decode().splitlines()==[cgroup] and cp.is_file(),
              "FIREFOX_DEDICATED_SERVICE_CGROUP_REQUIRED")
        return p,net,cgroup,cp

    def _matching(self, plan, job, generation):
        x=self._held
        return (x if x is not None and plan==x.plan and job==x.job
                and generation==x.generation and _generation_is_bound(generation,job) else None)

    def _members(self,x):
        members={int(line) for line in _small(x.cgroup_procs,16384).splitlines()}
        _need(os.getpid() in members and len(members)<=_LIMIT
              and _small(_proc(os.getpid(),"cgroup"),4096).decode().splitlines()==[x.cgroup]
              and _ns(os.getpid(),"net")==x.net,"FIREFOX_CGROUP_OR_NET_CHANGED")
        return members

    def _same_proc(self,x,row):
        r=_pid(row.pid)
        return (r.start==row.start and r.session==row.session
                and _small(_proc(r.pid,"cgroup"),4096).decode().splitlines()==[x.cgroup])

    def _net_ports(self,x,firefox=None):
        rows=_listeners()
        expected={self.port:x.gecko_id.pid}
        if firefox is not None:
            expected[self.mport]=firefox
        scoped=[r for r in rows if r[2] in (self.port,self.mport)]
        _need(len(scoped)==len(expected) and all(v==4 and a==_LOCAL4 and i>0
                and p in expected and i in _fd_inode(expected[p])
                for v,a,p,i in scoped) and {r[2] for r in scoped}==expected.keys(),
                "FIREFOX_EXACT_LOOPBACK_LISTENERS_NOT_OWNED")
        family=self._family(x)
        own_inodes=set()
        for row in family:
            try: own_inodes.update(_fd_inode(row.pid))
            except (FileNotFoundError,ProcessLookupError): continue
        _need(all(inode not in own_inodes or (v==4 and a==_LOCAL4 and p in expected)
                  for v,a,p,inode in rows),
              "FIREFOX_FAMILY_EXTRA_NETWORK_LISTENER")

    def _family(self,x):
        if x.gecko_id is None:
            return []
        rows=[]
        for pid in self._members(x):
            try:
                row=_pid(pid)
                if row.session==x.gecko_id.pid and self._same_proc(x,row):
                    rows.append(row)
            except (FileNotFoundError,ProcessLookupError): continue
        return rows

    def _track(self,x):
        for row in self._family(x):
            if row.state in ("Z","X") or (row.pid,row.start) in x.pin_pids:
                continue
            fd=None
            try:
                fd=os.pidfd_open(row.pid,0)
                if self._same_proc(x,row):
                    x.pin_pids[(row.pid,row.start)]=fd
                    fd=None
            except (FileNotFoundError,ProcessLookupError): pass
            finally:
                if fd is not None: os.close(fd)

    def _service_current(self,x):
        try:
            if (self._held is not x or x.closing or x.still_allowed() is not True
                    or x.child is None or x.child.poll() is not None or x.gecko_id is None
                    or x.gecko_id.pid not in self._members(x)
                    or not self._same_proc(x,x.gecko_id)
                    or _ns(x.gecko_id.pid,"net")!=x.net or _exe(x.gecko_id.pid)!=x.gecko):
                return False
            firefox=None if x.observed is None else x.observed[1]
            # NewSession may have just started Marionette before Selenium can
            # return the browser PID. Only accept that short transition if the
            # explicit socket is owned by the one stock Firefox child in this
            # Gecko session. This is not yet a browser/admission attestation.
            if firefox is None and any(r[2]==self.mport for r in _listeners()):
                candidates=[]
                for row in self._family(x):
                    if row.parent!=x.gecko_id.pid or row.state in ("Z","X"):
                        continue
                    try:
                        if _exe(row.pid)==x.binary and _ns(row.pid,"net")==x.net:
                            candidates.append(row.pid)
                    except (FileNotFoundError,ProcessLookupError):
                        continue
                if len(candidates)!=1:
                    return False
                firefox=candidates[0]
            self._net_ports(x,firefox)
            return True
        except (OSError,ValueError,TypeError,RuntimeError,Refused):
            return False

    def _browser_kernel(self,x,pid):
        members=self._members(x)
        if pid not in members or pid==x.gecko_id.pid:
            return False
        ff=_pid(pid)
        if (ff.session!=x.gecko_id.pid or _exe(pid)!=x.binary or _ns(pid,"net")!=x.net
                or not self._same_proc(x,ff)):
            return False
        main=_status(pid)
        label=_small(_proc(pid,"attr/current"),4096).split()
        if (label!=[b"firefox",b"(enforce)"] or main["NoNewPrivs"].strip()!="1" or int(main["CapEff"],16)!=0):
            return False
        base_user=_ns(pid,"user")
        filters=int(main["Seccomp_filters"])
        if filters<1:
            return False
        tabs=0
        for child in self._family(x):
            if child.pid in (pid,x.gecko_id.pid) or child.state in ("Z","X"):
                continue
            try:
                if _exe(child.pid)!=x.binary:
                    continue
                args=_small(_proc(child.pid,"cmdline")).split(b"\0")
                if b"-contentproc" not in args or args[-2:-1]!=[b"tab"]:
                    continue
                st=_status(child.pid)
                if (st["Seccomp"].strip()!="2" or st["NoNewPrivs"].strip()!="1"
                        or int(st["Seccomp_filters"])<=filters or _ns(child.pid,"user")==base_user):
                    return False
                tabs+=1
            except (FileNotFoundError,ProcessLookupError):
                continue
        if not tabs or not self._same_proc(x,ff):
            return False
        self._net_ports(x,pid)
        return True

    def _browser_current(self,x,session,pid,profile):
        if (self._held is not x or x.closing or x.still_allowed() is not True
                or type(session) is not str or _ID.fullmatch(session) is None
                or type(pid) is not int or pid<=1 or profile!=str(x.profile)):
            return False
        key=(session,pid,profile)
        if x.observed is not None and x.observed!=key:
            return False
        first=x.observed is None
        deadline=self.now()+2.0
        while True:
            try:
                ready=self._browser_kernel(x,pid)
                if ready and x.still_allowed() is True:
                    self._track(x)
                    _need(any(k[0]==pid for k in x.pin_pids),"FIREFOX_PIDFD_NOT_OWNED")
                    x.observed=key
                    return self._service_current(x)
            except (FileNotFoundError,ProcessLookupError):
                pass
            except (OSError,ValueError,TypeError,KeyError,IndexError,Refused):
                return False
            if not first or self.now()>=deadline or x.still_allowed() is not True:
                return False
            time.sleep(0.05)

    def existing_gecko_for(self,plan,job,generation,*,still_allowed):
        if (self._spent or type(plan) is not Plan or plan.cases!=(ACK_SCENARIO,)
                or type(job) is not Job or job.scenario!=ACK_SCENARIO
                or job.scope_pin!=plan.sha256 or not _generation_is_bound(generation,job)
                or not callable(still_allowed) or still_allowed() is not True):
            raise Refused("FIREFOX_ONE_APPROVED_PROCESS_START_ONLY")
        self._spent=True
        try:
            state,net,cgroup,cp=self._boundary()
            _need(plan.origin==os.environ.get("JARVIS_HTTPS_ORIGIN") and
                  all(type(p) is int and _MIN_PORT<=p<=65535 for p in (self.port,self.mport))
                  and self.port!=self.mport,"FIREFOX_RECIPE_PORT_OR_ORIGIN_INVALID")
            firefox,gecko=_sha_binary(*self.ff),_sha_binary(*self.gx)
            profile=_private_directory(self.profile)
            _need(profile.is_relative_to(state) and profile!=state and firefox!=gecko,
                  "FIREFOX_NSS_PROFILE_OUTSIDE_APPROVED_JOB")
            _need(not any(r[2] in (self.port,self.mport) for r in _listeners()),
                  "FIREFOX_RECIPE_LOCAL_LISTENER_ALREADY_PRESENT")
            for pid in {int(v) for v in _small(cp,16384).splitlines()}-{os.getpid()}:
                try:
                    _need(_exe(pid) not in {firefox,gecko},"FOREIGN_GECKO_FAMILY_IN_JOB")
                except (FileNotFoundError,ProcessLookupError): continue
            _need(still_allowed() is True,"FIREFOX_RECIPE_START_WITHDRAWN")
            volatile=Path(tempfile.mkdtemp(prefix="gecko-owner-",dir=state))
            x=_Held(plan,job,generation,still_allowed,net,cgroup,cp,firefox,gecko,profile,volatile)
            self._held=x
            # Explicit Gecko and Marionette loopback ports; no shell, host DNS,
            # port fallback, certificate settings, extra debug or inherited proxy.
            x.child=subprocess.Popen(
                [str(gecko),"--host","127.0.0.1","--port",str(self.port),
                 "--marionette-port",str(self.mport),"--log","warn"],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                close_fds=True,start_new_session=True,cwd=volatile,
                env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HOME":str(volatile),
                     "TMPDIR":str(volatile),"XDG_CACHE_HOME":str(volatile),
                     "XDG_CONFIG_HOME":str(volatile),"XDG_RUNTIME_DIR":str(volatile)},
            )
            leader_fd=os.pidfd_open(x.child.pid,0)
            try:
                x.gecko_id=_pid(x.child.pid)
                x.pin_pids[(x.child.pid,x.gecko_id.start)]=leader_fd
                leader_fd=None
            finally:
                if leader_fd is not None: x.pin_pids[(x.child.pid,-1)]=leader_fd
            _need(x.gecko_id.session==x.child.pid,"GECKO_PROCESS_SESSION_NOT_OWNED")
            self._track(x)
            deadline=self.now()+4.0
            while self.now()<deadline and still_allowed() is True and x.child.poll() is None:
                if self._service_current(x):
                    return AttestedGeckoService(
                        generation,self.port,self.mport,str(firefox),str(profile),
                        lambda:self._service_current(x),
                        lambda session,pid,path:self._browser_current(x,session,pid,path),
                        lambda *,deadline:self._close(x,deadline),
                    )
                time.sleep(0.05)
            raise Refused("GECKO_LOCAL_LISTENER_NOT_ATTESTED")
        except Exception:
            x=self._held
            if x is not None:
                try: self._close(x,self.now()+5.0)
                except Exception: pass
            raise Refused("FIREFOX_PRIVATE_GECKO_NOT_AVAILABLE") from None

    def preflight_current(self,plan,job,generation):
        x=self._matching(plan,job,generation)
        return (x is not None and x.observed is not None
                and self._browser_current(x,*x.observed) is True)

    def _physically_closed(self,x):
        if x.child is not None and x.child.poll() is None:
            return False
        if any(not select.select([fd],[],[],0)[0] for fd in x.pin_pids.values()):
            return False
        if any(r.state not in ("Z","X") for r in self._family(x)):
            return False
        if any(r[2] in (self.port,self.mport) for r in _listeners()):
            return False
        for pid in self._members(x)-{os.getpid()}:
            try:
                if _pid(pid).state not in ("Z","X") and _exe(pid) in (x.binary,x.gecko):
                    return False
            except (FileNotFoundError,ProcessLookupError): continue
        return True

    def _close(self,x,deadline):
        if (self._held is not x or not isinstance(deadline,(int,float))
                or not math.isfinite(deadline) or self.now()>=deadline):
            return False
        if x.closed:
            return self._physically_closed(x)
        deadline=min(deadline,self.now()+6.0)
        x.closing=True
        term_end=min(deadline,self.now()+1.0)
        delivered=set()
        while self.now()<deadline:
            self._track(x)
            if self._physically_closed(x):
                # Remove only this backend's temporary scratch. The prepared
                # NSS profile and native app have a distinct owner/lifecycle.
                if x.volatile.is_dir() and not x.volatile.is_symlink():
                    shutil.rmtree(x.volatile)
                x.closed=True
                for fd in x.pin_pids.values(): os.close(fd)
                x.pin_pids.clear()
                return True
            sig=signal.SIGTERM if self.now()<term_end else signal.SIGKILL
            for key,fd in x.pin_pids.items():
                if (key,sig) in delivered or select.select([fd],[],[],0)[0]:
                    continue
                delivered.add((key,sig))
                try: signal.pidfd_send_signal(fd,sig,None,0)
                except ProcessLookupError: pass
            time.sleep(0.03)
        return False

    def closed_current(self,plan,job,lease):
        if type(lease) is not FirefoxProcessLease:
            return False
        x=self._matching(plan,job,lease.generation)
        try:
            return (x is not None and x.closed and x.observed is not None
                    and lease.transport.driver.session_id==x.observed[0]
                    and self._physically_closed(x))
        except (OSError,Refused,TypeError,AttributeError,ValueError):
            return False

    def retire(self,plan,job,generation,*,deadline_mono):
        x=self._matching(plan,job,generation)
        if x is None:
            return False
        try: return self._close(x,deadline_mono)
        except (OSError,Refused,TypeError,ValueError): return False
