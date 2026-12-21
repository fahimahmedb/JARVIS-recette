"""M01 private transport adapter for M06. Import only, no CLI or host setup.

This adapter neither grants a recipe nor attests a browser. It connects a
private already-approved network namespace to the one real native TLS UDS.
The browser's test CA, Chromium sandbox, approval and lifecycle stay M06's.
"""
from dataclasses import dataclass
from pathlib import Path
import asyncio
import contextlib
import os
import re
import select
import socket
import stat
import struct
import subprocess
import threading
import time

from j1_recipe_common import PACKAGE_SHA, Refuse, canonical_dir, digest, need, read_file, strictly_json

_STATUS = {
    "schema", "state", "job_id", "namespace", "origin", "approved_workload_sha256",
    "native_profile", "ui_profile", "window_ready_sha256", "package_sha256",
}
_HEX = re.compile(r"[0-9a-f]{64}")
_ORIGIN = re.compile(r"https://j1-[0-9a-f]{12}\.offline\.ts\.net")
_MAX_STREAMS = 16


@dataclass(frozen=True)
class AdmittedNetworkNamespace:
    """Independent host-executor observation, not a row supplied by the job.

    The caller must own the pre-existing per-job namespace and certify the
    browser will run inside the same namespace and is unable to leave it.
    """
    isolated: tuple[int, int]
    host: tuple[int, int]


def _identity(path):
    s = path.stat()
    return s.st_dev, s.st_ino


def _net_is_local(scope):
    if (type(scope) is not AdmittedNetworkNamespace or scope.isolated == scope.host
            or any(type(pair) is not tuple or len(pair) != 2
                   or any(type(x) is not int or x <= 0 for x in pair)
                   for pair in (scope.isolated, scope.host))
            or _identity(Path("/proc/thread-self/ns/net")) != scope.isolated):
        return False
    interfaces = Path("/proc/thread-self/net/dev").read_text("ascii").splitlines()[2:]
    if {a.partition(":")[0].strip() for a in interfaces} != {"lo"}:
        return False
    table = Path("/proc/thread-self/net/route").read_text("ascii").splitlines()
    if not table or not table[0].startswith("Iface"):
        return False
    if any(row.split()[0] != "lo" for row in table[1:] if row.split()):
        return False
    # In a Linux build without IPv6 the file is absent. Any present route
    # naming something other than lo fails closed, instead of a v4-only check.
    ipv6 = Path("/proc/thread-self/net/ipv6_route")
    try:
        table6 = ipv6.read_text("ascii").splitlines()
    except FileNotFoundError:
        table6 = []
    return not any(row.split()[-1] != "lo" for row in table6 if row.split())


def _socket_identity(path):
    s = path.lstat()
    need(stat.S_ISSOCK(s.st_mode) and s.st_uid == os.geteuid()
         and stat.S_IMODE(s.st_mode) == 0o600 and path.resolve(strict=True) == path,
         "LOCAL_RELAY_NATIVE_SOCKET_REFUSED")
    return s.st_dev, s.st_ino


def _ready_socket(job_dir, *, job_id, origin, workload_sha256, expected_native_sha256):
    job = canonical_dir(job_dir, own=True)
    profile = canonical_dir(job / "profile", own=True)
    uds = canonical_dir(job / "uds", own=True)
    raw = read_file(job / "native-status.json", 4096)
    need(type(expected_native_sha256) is str and _HEX.fullmatch(expected_native_sha256)
         and digest(raw) == expected_native_sha256, "LOCAL_RELAY_NATIVE_STATUS_PIN")
    row = strictly_json(raw)
    need(type(row) is dict and set(row) == _STATUS
         and row["schema"] == "JARVIS-M01-NATIVE-ONLY/1" and row["state"] == "NATIVE_UDS_READY_ONLY"
         and row["package_sha256"] == PACKAGE_SHA and row["native_profile"] == str(profile)
         and type(job_id) is str and re.fullmatch(r"[a-f0-9]{32,64}", job_id)
         and row["job_id"] == job_id and type(origin) is str and _ORIGIN.fullmatch(origin)
         and row["origin"] == origin and type(workload_sha256) is str and _HEX.fullmatch(workload_sha256)
         and row["approved_workload_sha256"] == workload_sha256,
         "LOCAL_RELAY_NATIVE_STATUS_SCOPE")
    ready = read_file(uds / "window-ready.json", 4096)
    need(digest(ready) == row["window_ready_sha256"], "LOCAL_RELAY_NATIVE_WINDOW_PIN")
    marker = strictly_json(ready)
    need(type(marker) is dict and marker.get("schema") == 1 and marker.get("state") == "ready"
         and marker.get("dns") == origin[8:] and marker.get("window_id") == "offline-uds-" + job_id,
         "LOCAL_RELAY_NATIVE_WINDOW_SCOPE")
    bridge = uds / "bridge"
    return bridge, _socket_identity(bridge)


_ACTIVATION_FD_NAME = "jarvis-j1-loopback443"
# Linux AArch64 asm-generic socket UAPI. No portable fallback.
_SO_NETNS_COOKIE = 71


def _namespace_cookie(sock):
    cookie = sock.getsockopt(socket.SOL_SOCKET, _SO_NETNS_COOKIE, 8)
    need(type(cookie) is bytes and len(cookie) == 8 and cookie != bytes(8),
         "LOCAL_RELAY_NETNS_COOKIE_UNAVAILABLE")
    return cookie


def _fd_identity(sock):
    s = os.fstat(sock.fileno())
    need(stat.S_ISSOCK(s.st_mode), "LOCAL_RELAY_ACTIVATED_SOCKET_REFUSED")
    return s.st_dev, s.st_ino


def _prove_activated_socket(sock, scope):
    need(_net_is_local(scope) and sock.family == socket.AF_INET
         and sock.getsockname() == ("127.0.0.1", 443)
         and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
         and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1,
         "LOCAL_RELAY_ACTIVATED_SOCKET_REFUSED")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as local:
        need(_namespace_cookie(sock) == _namespace_cookie(local),
             "LOCAL_RELAY_ACTIVATED_SOCKET_WRONG_NAMESPACE")


def _prove_private_hosts(origin, *, resolve):
    need(type(origin) is str and _ORIGIN.fullmatch(origin), "LOCAL_RELAY_BAD_ORIGIN")
    dns = origin[8:]
    path = Path("/etc/hosts")
    shape = ("127.0.0.1 localhost " + dns + "\n::1 localhost ip6-localhost\n").encode("ascii")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        sb = os.fstat(f.fileno())
        need(stat.S_ISREG(sb.st_mode) and sb.st_uid == 0
             and stat.S_IMODE(sb.st_mode) == 0o444
             and os.fstatvfs(f.fileno()).f_flag & os.ST_RDONLY
             and f.read(len(shape) + 1) == shape, "LOCAL_RELAY_PRIVATE_HOSTS_NOT_PINNED")
    if resolve:
        rows = socket.getaddrinfo(dns, 443, socket.AF_UNSPEC, socket.SOCK_STREAM,
                                  socket.IPPROTO_TCP, socket.AI_NUMERICSERV)
        need(bool(rows) and all(family == socket.AF_INET and addr == ("127.0.0.1", 443)
                                for family, _, _, _, addr in rows),
             "LOCAL_RELAY_PRIVATE_DNS_NOT_EXACT")
    return sb.st_dev, sb.st_ino


class _ActivatedLoopback443:
    """Owns the one inherited listener until it is transferred to the relay."""
    def __init__(self, sock, scope, origin, hosts_inode):
        self._sock, self._scope, self._origin = sock, scope, origin
        self._hosts_inode = hosts_inode

    def take(self, scope, origin):
        need(self._scope is scope and self._origin == origin and self._sock is not None,
             "LOCAL_RELAY_ACTIVATION_NOT_CURRENT")
        _prove_activated_socket(self._sock, scope)
        s, self._sock = self._sock, None
        return s

    def close(self):
        if self._sock is not None:
            self._sock.close()
            self._sock = None


def take_systemd_loopback443(*, network_scope, origin):
    """Call once in the service main process before starting the native child.

    The externally approved operator previously attached an exact socket unit
    to this network namespace. A stray inherited socket is never accepted.
    """
    need(os.geteuid() != 0 and os.uname().machine == "aarch64"
         and type(network_scope) is AdmittedNetworkNamespace
         and _net_is_local(network_scope), "LOCAL_RELAY_APPROVED_ISOLATION_REQUIRED")
    pid, count, name = (os.environ.pop(k, None) for k in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"))
    need((pid, count, name) == (str(os.getpid()), "1", _ACTIVATION_FD_NAME),
         "LOCAL_RELAY_SYSTEMD_FD_PROVENANCE")
    sock = None
    try:
        # FDs discovered by the systemd protocol must not reach Gecko/Hermes.
        os.set_inheritable(3, False)
        sock = socket.socket(fileno=3)
        _prove_activated_socket(sock, network_scope)
        hosts_inode = _prove_private_hosts(origin, resolve=True)
        return _ActivatedLoopback443(sock, network_scope, origin, hosts_inode)
    except Refuse:
        if sock is not None:
            sock.close()
        raise
    except (OSError, ValueError):
        if sock is not None:
            sock.close()
        raise Refuse("LOCAL_RELAY_SYSTEMD_OR_DNS_UNAVAILABLE") from None


class _Relay:
    def __init__(self, path, inode, scope, child, deadline, current, listener=None, origin=None, hosts_inode=None):
        self._listener = listener
        self._activation_origin = origin if listener is not None else None
        self._activated_hosts_inode = hosts_inode if listener is not None else None
        self._activated_socket_inode = _fd_identity(listener) if listener is not None else None
        self._path, self._inode, self._scope = path, inode, scope
        self._pid, self._deadline, self._current = child.pid, deadline, current
        self._pidfd = os.pidfd_open(child.pid)
        self._stop = threading.Event()
        self._start = threading.Event()
        self._ended = threading.Event()
        self._port = None
        self._stopped_clean = False
        self._clients = set()
        self._thread = threading.Thread(target=self._serve, name="m01-private-loopback", daemon=True)

    def _live(self):
        try:
            return (not self._stop.is_set() and time.monotonic() < self._deadline
                    and self._current() is True and _net_is_local(self._scope)
                    and not select.select([self._pidfd], [], [], 0)[0]
                    and _socket_identity(self._path) == self._inode)
        except Exception:
            return False  # A failed current-policy or native observation retires ingress.

    @property
    def port(self):
        need(self._port is not None and not self._ended.is_set(), "LOCAL_RELAY_NOT_OPEN")
        return self._port

    async def _copy(self, reader, writer):
        while segment := await reader.read(32768):
            writer.write(segment)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()

    async def _client(self, front_reader, front_writer):
        owner = asyncio.current_task()
        back_writer = None
        pumps = []
        upstream = None
        try:
            if len(self._clients) >= _MAX_STREAMS or not self._live():
                return
            self._clients.add(owner)
            async with asyncio.timeout(min(2, max(0, self._deadline - time.monotonic()))):
                upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                upstream.setblocking(False)
                await asyncio.get_running_loop().sock_connect(upstream, str(self._path))
                peer = upstream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
                pid, uid, _gid = struct.unpack("iII", peer)
                if pid != self._pid or uid != os.geteuid() or not self._live():
                    return
                back_reader, back_writer = await asyncio.open_unix_connection(sock=upstream, limit=65536)
                upstream = None  # Ownership moves to the asyncio transport.
            # Do not parse TLS, add headers, disable TLS checks or emit request data.
            for reader, writer in ((front_reader, back_writer), (back_reader, front_writer)):
                pumps.append(asyncio.create_task(self._copy(reader, writer)))
            async with asyncio.timeout(max(0, self._deadline - time.monotonic())):
                await asyncio.gather(*pumps)
        except Exception:
            return  # No request, key, path or response payload can be logged.
        finally:
            for task in pumps:
                task.cancel()
            if pumps:
                await asyncio.gather(*pumps, return_exceptions=True)
            if upstream is not None:
                upstream.close()
            for writer in (back_writer, front_writer):
                if writer is not None:
                    writer.close()
                    with contextlib.suppress(OSError, TimeoutError):
                        await asyncio.wait_for(writer.wait_closed(), .25)
            self._clients.discard(owner)

    async def _listen(self):
        # pre-bind actual checks; do not enter a namespace or change its rules.
        need(self._live(), "LOCAL_RELAY_SCOPE_OR_NATIVE_EXPIRED")
        if self._listener is None:
            server = await asyncio.start_server(
                self._client, "127.0.0.1", 0, family=socket.AF_INET, backlog=_MAX_STREAMS,
                limit=65536, start_serving=False,
            )
        else:
            _prove_activated_socket(self._listener, self._scope)
            server = await asyncio.start_server(
                self._client, sock=self._listener, backlog=_MAX_STREAMS, limit=65536,
                start_serving=False,
            )
        async with server:
            try:
                sockets = server.sockets
                need(len(sockets) == 1, "LOCAL_RELAY_BOUNDARY")
                ip, port = sockets[0].getsockname()
                allowed_port = (1024 <= port <= 65535) if self._listener is None else port == 443
                need(ip == "127.0.0.1" and allowed_port and self._live(), "LOCAL_RELAY_BOUNDARY")
                await server.start_serving()
                self._port = port
                self._start.set()
                while not self._stop.is_set():
                    await asyncio.sleep(.075)
                    if not self._live():
                        break
            finally:
                server.close()
                for task in tuple(self._clients):
                    task.cancel()
                if self._clients:
                    await asyncio.gather(*tuple(self._clients), return_exceptions=True)

    def _serve(self):
        try:
            asyncio.run(self._listen())
            self._stopped_clean = True
        except Exception:
            pass  # The public boundary below distinguishes refusal from uncertain exit.
        finally:
            if self._listener is not None:
                self._listener.close()
            os.close(self._pidfd)
            self._ended.set()
            self._start.set()

    def close(self):
        """Close this ingress only; never stops/deletes the native process or job."""
        self._stop.set()
        self._thread.join(timeout=3)
        return self._ended.is_set() and self._stopped_clean


def open_native_loopback(*, job_dir, job_id, origin, workload_sha256, expected_native_sha256,
                         native_child, network_scope, host_scope_current, deadline_mono,
                         systemd_default_https=None):
    """Call from M06's already authorized native observer arm; no port otherwise.

    host_scope_current must be the operator's bounded thread-safe current check
    for this exact job/process scope, not a bool supplied by a queue job. The
    independently attested native receipt digest comes from the supervised
    child, not from input A or a browser, and never authorizes a browser by itself.
    """
    need(os.geteuid() != 0 and type(native_child) is subprocess.Popen and native_child.poll() is None
         and callable(host_scope_current) and host_scope_current() is True
         and type(deadline_mono) in (float, int) and 0 < deadline_mono - time.monotonic() <= 240
         and _net_is_local(network_scope), "LOCAL_RELAY_APPROVED_ISOLATION_REQUIRED")
    path, inode = _ready_socket(job_dir, job_id=job_id, origin=origin, workload_sha256=workload_sha256,
                               expected_native_sha256=expected_native_sha256)
    need(native_child.poll() is None, "LOCAL_RELAY_NATIVE_EXITED")
    need(systemd_default_https is None or type(systemd_default_https) is _ActivatedLoopback443,
         "LOCAL_RELAY_ACTIVATION_NOT_CURRENT")
    listener = None if systemd_default_https is None else systemd_default_https.take(network_scope, origin)
    try:
        relay = _Relay(path, inode, network_scope, native_child, deadline_mono, host_scope_current, listener, origin,
                       None if systemd_default_https is None else systemd_default_https._hosts_inode)
        try:
            relay._thread.start()
        except BaseException:
            os.close(relay._pidfd)
            raise
    except BaseException:
        if listener is not None:
            listener.close()
        raise
    try:
        need(relay._start.wait(timeout=2), "LOCAL_RELAY_START_DEADLINE")
        try:
            relay.port
        except Refuse:
            raise Refuse("LOCAL_RELAY_NATIVE_OR_SCOPE_REFUSED") from None
        return relay
    except BaseException:
        clean = relay.close()
        if relay._thread.is_alive() or (relay._port is not None and not clean):
            raise Refuse("LOCAL_RELAY_SHUTDOWN_UNCERTAIN") from None
        raise


def attest_systemd_loopback443(relay, *, network_scope, origin):
    """Observe the adopted HTTPS transport of this relay; no I/O to any peer.

    This is transport only. The caller must separately bind the exact relay
    to its actual arm/job/generation, session and accepted authorization.
    """
    try:
        if (type(relay) is not _Relay or relay._scope is not network_scope
                or relay._activation_origin != origin or relay._listener is None
                or not relay._thread.is_alive() or not relay._start.is_set()
                or relay._ended.is_set() or relay.port != 443 or not relay._live()):
            return False
        listener = relay._listener
        _prove_activated_socket(listener, network_scope)
        hosts_inode = _prove_private_hosts(origin, resolve=False)
        return (hosts_inode == relay._activated_hosts_inode and
                _fd_identity(listener) == relay._activated_socket_inode and
                relay._listener is listener and relay._thread.is_alive()
                and not relay._ended.is_set() and relay.port == 443 and relay._live())
    except (OSError, ValueError, Refuse):
        return False
