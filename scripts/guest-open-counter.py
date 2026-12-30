#!/usr/bin/python3 -ISB
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
"""One-shot observer for a dedicated Linux test guest. Only openat failures.
No global trace settings, sampling, process memory, pathname or argument data.
An administrator starts this separately. No privileged process is run by the CLI.
"""
import ctypes
import fcntl
import os
import re
import select
import socket
import stat
import struct
import sys

ADDRESS = "/var/tmp/secvelope-observer/count.sock"


def check(ok):
    if not ok:
        raise ValueError("observer unavailable")


def open_counter(pid):
    nr = {"aarch64": 241, "x86_64": 298}[os.uname().machine]
    with open("/sys/kernel/tracing/events/syscalls/sys_exit_openat/id", encoding="ascii") as src:
        trace_id = int(src.read())
    # PERF_TYPE_TRACEPOINT, disabled + inherit. Install the exit filter
    # before enabling a counting event on this single stopped container init.
    attr = ctypes.create_string_buffer(128)
    struct.pack_into("IIQQQQQ", attr, 0, 2, 128, trace_id, 0, 0, 0, 3)
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(nr, ctypes.byref(attr), pid, -1, -1, 8)
    if fd == -1:
        raise OSError(ctypes.get_errno(), "counter unavailable")
    try:
        fcntl.ioctl(fd, 0x40082406, b"ret == -13 || ret == -1 || ret == -30\0")
        fcntl.ioctl(fd, 0x2400, 0)
        return fd
    except BaseException:
        os.close(fd)
        raise


def peer(server, uid):
    conn, _ = server.accept()
    conn.settimeout(3)
    _, user, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    check(user == uid)
    return conn


def observe(server, uid):
    with peer(server, uid) as client:
        data = client.recv(128).decode("ascii")
        parsed = re.fullmatch(r"([1-9][0-9]{0,7}) (secvelope-report\.[A-Za-z0-9]{6,32})", data)
        check(parsed)
        pid, token = int(parsed[1]), parsed[2]
        pidfd = os.pidfd_open(pid)
        scope = "/proc/%d/" % pid
        # Refuse unrelated PIDs. Require isolated PID and mount namespaces
        # plus the exact per-run read-only report directory and private pipe.
        base = "/var/tmp/" + token
        info = os.stat(base, follow_symlinks=False)
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == uid)
        mount = scope + "root/run/secvelope-report"
        check(os.path.samefile(base, mount))
        check(os.statvfs(mount).f_flag & os.ST_RDONLY)
        check(stat.S_ISFIFO(os.stat(mount + "/report.fifo", follow_symlinks=False).st_mode))
        for ns in ("pid", "mnt"):
            check(not os.path.samefile(scope + "ns/" + ns, "/proc/self/ns/" + ns))
        with open(scope + "status", encoding="ascii", errors="replace") as src:
            check(any(line.startswith("NSpid:") and line.split()[-1] == "1" for line in src))
        fd = open_counter(pid)
        poll = select.poll()
        poll.register(pidfd, select.POLLIN)
        check(not poll.poll(0))
        client.sendall(b"ready")
    check(poll.poll(330000))
    fcntl.ioctl(fd, 0x2401, 0)
    count, = struct.unpack("Q", os.read(fd, 8))
    os.close(fd)
    os.close(pidfd)
    server.settimeout(15)
    with peer(server, uid) as reader:
        check(reader.recv(100).decode("ascii") == token)
        reader.sendall(str(count).encode("ascii"))


if __name__ == "__main__":
    owner = int(sys.argv[1])
    check(os.geteuid() == 0 and owner > 0 and sys.flags.isolated and sys.flags.no_site)
    os.umask(0o022)
    os.mkdir(os.path.dirname(ADDRESS), 0o755)
    os.umask(0o177)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(ADDRESS)
        try:
            os.chown(ADDRESS, owner, -1)
            listener.settimeout(60)
            listener.listen(1)
            print("Ready for one run", flush=True)
            observe(listener, owner)
        finally:
            os.unlink(ADDRESS)
            os.rmdir(os.path.dirname(ADDRESS))
