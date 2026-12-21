"""Source-only assembler for the OCI gate; never launches OCI or a browser."""
from hashlib import sha256
from pathlib import Path
import sys

BASE = "857f5baecacf1e2a2d686e217ebc8b317f4f404ba4a9c32d770085972ed2f14f"

GATE = r'''
def prove_worker_boundary(host_net, host_mount):
    # The stock host gate refuses 0::/. Accept it only as the root of
    # a different, private, exclusive, read-only cgroup namespace.
    me = os.getpid()
    require(me == 1 and os.getresuid() == (20001,)*3 and
            os.getresgid() == (20001,)*3 and set(os.getgroups()) <= {20001},
            "OCI_EXPECTS_SINGLE_NONADMIN_ENTRYPOINT")
    s = proc_status(me)
    require(s.get("NoNewPrivs") == "1" and s.get("Seccomp") == "2" and
            int(s.get("Seccomp_filters","0")) >= 1 and
            all(int(s[k],16) == 0 for k in ("CapEff","CapPrm","CapInh","CapAmb","CapBnd")),
            "OCI_KERNEL_SECURITY_FLOOR_NOT_PROVED")
    outer = {"net":host_net, "mnt":host_mount, "pid":pair(os.environ.get("OCI_OUTER_PID_NS")),
             "cgroup":pair(os.environ.get("OCI_OUTER_CGROUP_NS")), "ipc":pair(os.environ.get("OCI_OUTER_IPC_NS"))}
    require(all(ns_id(me,k) != value for k,value in outer.items()) and
            net_only_lo(me,require_up=True), "OCI_NAMESPACES_NOT_PRIVATE_LOOPBACK_ONLY")
    require(all(os.statvfs(x).f_flag & os.ST_RDONLY for x in
                ("/","/usr/bin/openssl","/kit","/kit/downloads")),
            "OCI_ROOTFS_OR_KIT_IS_WRITABLE")
    for name in ("/", "/usr", "/usr/bin", "/usr/lib", "/usr/lib/aarch64-linux-gnu",
                 "/etc", "/etc/ssl", "/kit", "/kit/downloads"):
        p = Path(name); t = p.lstat()
        require(stat.S_ISDIR(t.st_mode) and t.st_uid == 0 and not t.st_mode & 0o022 and
                not os.access(p,os.W_OK,effective_ids=True), "OCI_SYSTEM_PARENT_NOT_ROOT_OR_WRITABLE:" + name)
    for name in ("/usr/bin/openssl", "/etc/ssl/openssl.cnf", "/etc/resolv.conf",
                 "/etc/hosts", "/etc/hostname", "/kit/oci_preflight.py", "/kit/pins.json"):
        p = Path(name); t = p.lstat()
        require(stat.S_ISREG(t.st_mode) and t.st_uid == 0 and not t.st_mode & 0o6022 and
                not os.access(p,os.W_OK,effective_ids=True), "OCI_SYSTEM_FILE_NOT_ROOT_OR_WRITABLE:" + name)
    require(not any(os.path.lexists(x) for x in ("/var/run/docker.sock", "/run/docker.sock",
                                               "/etc/ld.so.preload")),
            "OCI_FORBIDDEN_DAEMON_SOCKET_OR_LOADER_PRELOAD")
    for fd in Path("/proc/self/fd").iterdir():
        try:
            link = os.readlink(fd)
        except FileNotFoundError:
            continue
        require(not link.startswith("socket:[") and int(fd.name) in (0,1,2), "OCI_INHERITED_EXTRA_FD_OR_SOCKET")
    p = Path("/sys/fs/cgroup")
    table = Path("/proc/self/mountinfo").read_text().splitlines()
    cg = [r.split(" - ",1) for r in table if r.split()[4] == str(p)]
    require(Path("/proc/self/cgroup").read_text().strip() == "0::/" and len(cg) == 1 and
            cg[0][0].split()[3] == "/" and cg[0][1].split()[0] == "cgroup2" and
            os.statvfs(p).f_flag & os.ST_RDONLY and not os.access(p/"cgroup.procs",os.W_OK,effective_ids=True)
            and not any(i.is_dir() for i in p.iterdir()) and cg_pids(p) == {me},
            "OCI_PRIVATE_READONLY_CGROUP_NOT_EXCLUSIVE")
    return p
'''

def assemble(original):
    if sha256(original).hexdigest() != BASE:
        raise ValueError("unexpected exact preflight source")
    base = original.decode("utf-8")
    start = base.index("def prove_worker_boundary(")
    end = base.index("\ndef child_env(",start)
    code = base[:start] + GATE.strip() + "\n\n" + base[end:]
    assert code.count('"CP31411_ARM64_PREFLIGHT_OK_NO_APP_NO_SEND"') == 1
    code = code.replace('"CP31411_ARM64_PREFLIGHT_OK_NO_APP_NO_SEND"',
                        '"CP31411_OCI_ARM64_PREFLIGHT_OK_NO_APP_NO_SEND"')
    compile(code,"oci_preflight.py","exec")
    return code.encode("utf-8")

if __name__ == "__main__":
    with Path(sys.argv[2]).open("xb") as out:
        out.write(assemble(Path(sys.argv[1]).read_bytes()))
