"""Private inherited ACK observation for one recipe owner/child; no app endpoint."""
import asyncio
import fcntl
import json
import os
import re
import select
import stat
import time

from hashlib import sha256

_MAX=2048
_FIELDS={"v","session_id","admission_id","submission_id","sequence","status","outcome",
         "instance_id","authority_epoch","native_profile_id"}


def _pin(v):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None


def _text(v,maximum):
    return (type(v) is str and 0<len(v)<=maximum
            and not any(ord(c)<32 or ord(c)==127 for c in v))


def _shape(row):
    return (type(row) is dict and row.keys()==_FIELDS and type(row["v"]) is int and row["v"]==1
            and _text(row["session_id"],256) and _text(row["admission_id"],32)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*",row["session_id"]) is not None
            and re.fullmatch(r"[a-f0-9]{32}",row["admission_id"]) is not None
            and _text(row["submission_id"],256) and _text(row["native_profile_id"],512)
            and _text(row["instance_id"],256)
            and type(row["authority_epoch"]) is int and 1<=row["authority_epoch"]<=2**53-1
            and type(row["sequence"]) is int and 1<=row["sequence"]<=2**53-1
            and (row["status"] in ("queued","started") and row["outcome"] is None
                 or row["status"]=="terminal" and row["outcome"]=="completed"))


def _wire(row):
    return json.dumps(row,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def _close(fd):
    try:
        os.close(fd)
    except OSError:
        pass


async def _read_framed(fd, loop):
    # Wait for the completion of the one pipe message, not another app
    # request. Readiness may be observed between parent's write and close.
    frame=bytearray()
    done=loop.create_future()

    def pipe_ready():
        if done.done():
            return
        try:
            part=os.read(fd,_MAX+1-len(frame))
            if not part:
                done.set_result(bytes(frame))
            else:
                frame.extend(part)
                if len(frame)>_MAX:
                    done.set_exception(ValueError("ACK_FRAME_OUTSIDE_SCOPE"))
        except BlockingIOError:
            return
        except OSError as exc:
            done.set_exception(exc)

    loop.add_reader(fd,pipe_ready)
    try:
        return await done
    finally:
        loop.remove_reader(fd)


def _reply(frame):
    return b"VERIFIED:"+sha256(frame).hexdigest().encode("ascii")


def open_parent_link():
    """Called by the admitted operator before starting that one real child."""
    if os.geteuid()==0:
        raise ValueError("RECIPE_NONADMIN_REQUIRED")
    r,w=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        qr,qw=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK)
    except BaseException:
        _close(r);_close(w)
        raise
    return ParentLink(r,w,qr,qw)


class ParentLink:
    def __init__(self,r,w,qr,qw):
        self._child=(r,qw)
        self._parent=(w,qr)

    def child_fds(self):
        if self._child is None or self._parent is None:
            raise ValueError("ACK_LINK_NOT_FRESH")
        return self._child

    def close_child_copy_after_spawn(self):
        if self._child is not None:
            pair,self._child=self._child,None
            for fd in pair:
                _close(fd)

    def close(self):
        self.close_child_copy_after_spawn()
        if self._parent is not None:
            pair,self._parent=self._parent,None
            for fd in pair:
                _close(fd)

    def verify_after_browser_close(self,row,*,deadline,scope_current,browser_generation_closed):
        # browser_generation_closed is independent operator proof for this
        # exact Firefox/Gecko scope; never a value read from the DOM.
        if self._child is not None or self._parent is None:
            return False
        (write_fd,read_fd),self._parent=self._parent,None
        try:
            if (not _shape(row) or time.monotonic()>=deadline or scope_current() is not True
                    or browser_generation_closed() is not True):
                return False
            frame=_wire(row)
            if not 1<=len(frame)<=_MAX or len(frame)>os.fpathconf(write_fd,"PC_PIPE_BUF"):
                return False
            if os.write(write_fd,frame)!=len(frame):
                return False
            os.close(write_fd)
            write_fd=-1
            readable,_,_=select.select([read_fd],[],[],max(0,deadline-time.monotonic()))
            if not readable or time.monotonic()>=deadline or scope_current() is not True:
                return False
            # The positive return is specific to this one private message.
            # Its digest is never logged and is not an authorization token.
            return (os.read(read_fd,_MAX+1)==_reply(frame) and scope_current() is True
                    and browser_generation_closed() is True)
        except (OSError,ValueError,TypeError):
            return False
        finally:
            _close(write_fd);_close(read_fd)


def _child_fds(pair):
    if (os.geteuid()==0 or type(pair) is not tuple or len(pair)!=2
            or any(type(fd) is not int or fd<3 for fd in pair) or pair[0]==pair[1]):
        raise ValueError("INHERITED_ACK_LINK_SCOPE")
    st=[os.fstat(fd) for fd in pair]
    if (any(not stat.S_ISFIFO(q.st_mode) or q.st_uid!=os.geteuid() for q in st)
            or (st[0].st_dev,st[0].st_ino)==(st[1].st_dev,st[1].st_ino)
            or tuple(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE for fd in pair)
               !=(os.O_RDONLY,os.O_WRONLY)):
        raise ValueError("INHERITED_ACK_LINK_SCOPE")
    for fd in pair:
        os.set_inheritable(fd,False)
        os.set_blocking(fd,False)
    return pair


class ChildLink:
    """Owned by the real child; attach to the native RO lane, never HTTP/WS."""
    def __init__(self, inherited_pair, *, origin, profile, workload_sha256, current):
        if (type(origin) is not str or re.fullmatch(r"https://j1-[a-f0-9]{12}\.offline\.ts\.net",origin) is None
                or not _text(profile,512) or not _pin(workload_sha256) or not callable(current)):
            raise ValueError("INHERITED_ACK_LINK_SCOPE")
        self._fds=_child_fds(inherited_pair)
        self._base=(origin,profile,workload_sha256,current)
        self._native=None
        self._marker_owner=None

    def register(self, authority, route, observe_a_once):
        origin,profile,approved_workload,current=self._base
        from jarvis.native_chat_binding import NativeJarvisRoute
        if (self._native is not None or type(route) is not NativeJarvisRoute
                or getattr(authority,"jarvis_chat",None) is not route
                or authority.profile_id!=profile or route.archive_origin!=origin
                or route.intent_for_browser is not None or route.controller.request_sha256!=approved_workload
                or not callable(observe_a_once) or current() is not True):
            return False
        self._native=(authority,route,observe_a_once)
        self._marker_owner=authority
        return True

    def marker_scope_current(self, connection):
        return (self._marker_owner is not None
                and getattr(connection,"authority",None) is self._marker_owner
                and self._base[3]() is True)

    def close(self):
        if self._fds is not None:
            pair,self._fds=self._fds,None
            for fd in pair:
                _close(fd)
        self._native=None
        self._marker_owner=None

    async def serve(self, *, deadline):
        if self._fds is None or self._native is None:
            return False
        (read_fd,write_fd),self._fds=self._fds,None
        (authority,route,observe_a_once),self._native=self._native,None
        origin,profile,workload,current=self._base
        loop=asyncio.get_running_loop()
        try:
            if current() is not True or loop.time()>=deadline:
                return False
            async with asyncio.timeout_at(deadline):
                frame=await _read_framed(read_fd,loop)
                row=json.loads(frame)
                if (not _shape(row) or _wire(row)!=frame or row["native_profile_id"]!=profile
                        or row["instance_id"]!=authority.instance_id or row["authority_epoch"]!=authority.epoch
                        or current() is not True):
                    return False

                def verify(own,active,admissions):
                    from jarvis.native_chat_binding import _binding
                    if (own is not authority or active is not route or own.jarvis_chat is not active
                            or own.profile_id!=profile or own.instance_id!=row["instance_id"]
                            or own.epoch!=row["authority_epoch"] or current() is not True):
                        return False
                    saved=admissions.get(admission_id=row["admission_id"])
                    if (saved is None or saved.admission_id!=row["admission_id"]
                            or saved.target_session_id!=row["session_id"] or saved.seq!=row["sequence"]
                            or saved.request_id!=row["submission_id"]
                            or saved.status not in ("queued","started","terminal")
                            or saved.payload.get("jarvis_archive_origin_v1")!=origin):
                        return False
                    original=_binding(saved,active.scope,active.controller,
                                      session_id=row["session_id"],admission_id=row["admission_id"])
                    return original.document_request_sha256==workload and current() is True

                if await observe_a_once(verify) is not True or current() is not True:
                    return False
                result=_reply(frame)
                return os.write(write_fd,result)==len(result)
        except (OSError,ValueError,TypeError,RuntimeError,TimeoutError,KeyError,AttributeError):
            return False
        finally:
            self._marker_owner=None
            _close(read_fd);_close(write_fd)
