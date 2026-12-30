#!/usr/bin/python3 -ISB
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
"""OCI runtime adapter for a private procfs. Only trusted runtime setup runs here."""
import ctypes
import json
import os
import socket
import stat
import struct
import subprocess
import sys

ANNOTATION = "ai.secvelope.proc"
REQUIRED = "hidepid=2,masked-paths=/proc/kcore:/proc/sys:/proc/self/mem"
RUNC = "/usr/local/bin/runc" if os.path.isfile("/usr/local/bin/runc") else "/usr/bin/runc"


def require(condition):
    if not condition:
        raise ValueError("invalid runtime state")


def configure(spec):
    require(spec["annotations"][ANNOTATION] == REQUIRED)
    linux = spec["linux"]
    for kind in ("mount", "pid"):
        ns, = [item for item in linux["namespaces"] if item["type"] == kind]
        require("path" not in ns)
    if spec["annotations"].get("ai.secvelope.rootless") == "map-caller":
        # Only for the private rootless runtime. Map the host caller to the
        # nonzero workload identity. The child has no additional host IDs.
        require(not any(n["type"] == "user" for n in linux["namespaces"]))
        require(not linux.get("uidMappings") and not linux.get("gidMappings"))
        user = spec["process"]["user"]
        require(spec["process"]["noNewPrivileges"])
        require(not any(spec["process"].get("capabilities", {}).values()))
        for kind in ("uid", "gid"):
            value = user[kind]
            require(0 < value < 65535)
            with open("/proc/self/" + kind + "_map", encoding="ascii") as stream:
                first = list(map(int, stream.readline().split()))
            require(first == [0, value, 1])
            linux[kind + "Mappings"] = [
                {"containerID": 0, "hostID": 1, "size": 1},
                {"containerID": value, "hostID": 0, "size": 1},
            ]
            # devpts assigns the terminal to the image's tty group.
            if kind == "gid" and value != 5:
                linux["gidMappings"].append({"containerID": 5, "hostID": 2, "size": 1})
        linux["namespaces"].append({"type": "user"})
    proc, = [m for m in spec["mounts"] if m["destination"] == "/proc"]
    require(proc["type"] == "proc" and not any(opt.startswith("hidepid") for opt in proc["options"]))
    proc["options"].append("hidepid=2")
    masked = linux.setdefault("maskedPaths", [])
    for name in ("/proc/kcore", "/proc/self/mem"):
        if name not in masked:
            masked.append(name)
    # runc needs /proc/sys/kernel/cap_last_cap during create. Seal sys
    # after create, while the init process is still waiting for start.


def prepare(bundle):
    fd = os.open(os.path.join(bundle, "config.json"), os.O_RDWR | os.O_NOFOLLOW)
    with os.fdopen(fd, "r+", encoding="utf-8") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid())
        spec = json.load(stream)
        configure(spec)
        stream.seek(0)
        json.dump(spec, stream, separators=(",", ":"))
        stream.truncate()


def mount_sys(namespace):
    # Join only the child's private mount namespace. Never launch commands,
    # import modules or load shared libraries from the workload filesystem.
    libc = ctypes.CDLL(None, use_errno=True)
    setns, mount = libc.setns, libc.mount
    child = os.fork()
    if child == 0:
        if setns(namespace, 0x00020000) != 0:  # CLONE_NEWNS
            os._exit(125)
        flags = 1 | 2 | 4 | 8  # RDONLY | NOSUID | NODEV | NOEXEC
        if mount(b"tmpfs", b"/proc/sys", b"tmpfs", flags, b"size=4096,mode=000") != 0:
            os._exit(125)
        os._exit(0)
    require(os.waitpid(child, 0)[1] == 0)


def observe(pid):
    # Only an operator-provisioned, local guest observer can attest a count.
    # Without one the normal launch still enforces the policy.
    address = "/var/tmp/secvelope-observer/count.sock"
    directory = os.path.dirname(os.path.abspath(__file__))
    if not os.path.exists(address):
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
            conn.settimeout(2)
            conn.connect(address)
            if struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] not in (0, 65534):
                return
            conn.sendall(("%d %s" % (pid, os.path.basename(directory))).encode("ascii"))
            if conn.recv(16) == b"ready":
                with open(os.path.join(directory, "count.enabled"), "xb"):
                    pass
    except OSError:
        return


def seal(args):
    # Resolve the stopped init via the runtime's own state, never a PID
    # supplied by the project. Pin the namespace before changing it.
    query = [RUNC, *args[:-2], "state", args[-1]]
    state = json.loads(subprocess.check_output(query, timeout=5))
    require(state["id"] == args[-1] and state["status"] == "created")
    require(state["annotations"][ANNOTATION] == REQUIRED)
    pid = state["pid"]
    require(type(pid) is int and pid > 1)
    base = "/proc/%d/" % pid
    namespace = os.open(base + "ns/mnt", os.O_RDONLY)
    require(not os.path.samestat(os.fstat(namespace), os.stat("/proc/self/ns/mnt")))
    require(not os.path.samefile(base + "ns/pid", "/proc/self/ns/pid"))
    with open(base + "mountinfo", "rb") as stream:
        mounts = [row.split() for row in stream]
    proc, = [row for row in mounts if row[4] == b"/proc"]
    require(proc[proc.index(b"-") + 1] == b"proc")
    require(set(proc[-1].split(b",")) & {b"hidepid=invisible", b"hidepid=2"})
    for row in mounts:
        if row[4] in (b"/", b"/proc", b"/proc/sys"):
            require(not any(field.startswith(b"shared:") for field in row[6:row.index(b"-")]))
    for path in ("proc/1/mem", "proc/kcore"):
        dev = os.stat(base + "root/" + path, follow_symlinks=False)
        require(stat.S_ISCHR(dev.st_mode) and dev.st_rdev == os.makedev(1, 3))
    mount_sys(namespace)
    os.close(namespace)
    sys_path = base + "root/proc/sys"
    top = os.stat(sys_path, follow_symlinks=False)
    require(stat.S_ISDIR(top.st_mode) and stat.S_IMODE(top.st_mode) == 0)
    require(os.statvfs(sys_path).f_flag & os.ST_RDONLY)
    observe(pid)


def main(args):
    if "create" in args:
        prepare(args[args.index("--bundle") + 1])
    elif len(args) >= 2 and args[-2] == "start":
        seal(args)
    os.execv(RUNC, [RUNC, *args])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception:
        os.write(2, b"SECVELOPE_KERNEL_ERROR PROC_ISOLATION\n")
        sys.exit(125)
