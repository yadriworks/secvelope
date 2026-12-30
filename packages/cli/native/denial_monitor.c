// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Observational denial counter for one isolated run. It never decides what the
// workload may do: every notification it receives is answered with -EPERM, and
// the flag that would let a call continue is never set. Enforcement stays with
// Landlock, the mask mounts and the classic seccomp allowlist.
//
// Interface:
//   argv   exactly one of
//            denial_monitor --probe
//            denial_monitor --listener-fd <N> --telemetry-fd <M>
//          N is a seccomp user-notification listener for this run's workload,
//          created by the supervisor that installed the filter. M is the write
//          end of a private anonymous pipe read only by the host. Any other argv
//          is refused before anything is read.
//   output one JSON object per line on the telemetry pipe:
//            {"layer":"monitor","event":"start",...}
//            {"layer":"syscall","seq":k,"nr":<nr>,"name":"<name>","errno":"EPERM","ts":"<ISO-8601 UTC>"}
//            {"layer":"summary",...}   (once, at the end)
//          Only the call number, a fixed call name, a socket family category,
//          the errno and a timestamp are recorded: never arguments, paths,
//          memory, process identifiers, file contents or credentials.
//   errors one line "SECVELOPE_DENIAL_MONITOR_ERROR <CODE> errno=<n>" on stderr
//          and exit status 125. If the monitor ends early, the kernel answers
//          every further notified call with ENOSYS, so the calls stay denied.
//
// Bounds: the first DETAIL_RECORDS_MAX denials are serialized; after that only
// exact counters advance (the loop is single threaded, so the counters are
// exact without atomics). A full telemetry pipe never blocks the reply: the
// record is dropped and counted. Memory use is fixed; nothing is allocated.
//
// Data this monitor cannot provide, reported as such in the summary:
//   - filesystem denials. Landlock audit records (ABI 7 and newer) go to the
//     kernel audit subsystem, which needs a privileged audit reader. This
//     monitor uses no privileged tooling, so fs denials are "unavailable".
//   - egress denials. Those come from the host egress proxy, not from here.
//   - any call the seccomp filter answers by itself without notifying.
//   - platforms other than Linux on x86_64 or aarch64: --probe and any run
//     report "unsupported-platform" and exit with status 3.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DENIAL_MONITOR_VERSION 1
#define DETAIL_RECORDS_MAX 256
#define RECORD_BYTES_MAX 256
#define DESCRIPTOR_MAX 65535
#define SUMMARY_WRITE_WAIT_MS 2000

#if !defined(__linux__) || !(defined(__x86_64__) || defined(__aarch64__))
// No seccomp user notification here: say so and count nothing.
int main(void) {
    if (printf("{\"layer\":\"summary\",\"version\":%d,\"available\":false,\"reason\":\"unsupported-platform\","
               "\"denialSignal\":\"unavailable\",\"complete\":false,\"qualified\":false}\n", DENIAL_MONITOR_VERSION) >= 0)
        fflush(stdout);
    return 3;
}
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

// Linux UAPI values (linux/seccomp.h, linux/landlock.h), spelled here so the
// build needs no kernel-header package.
#if defined(__x86_64__)
#define MONITOR_AUDIT_ARCH 0xC000003Eu /* AUDIT_ARCH_X86_64 */
#else
#define MONITOR_AUDIT_ARCH 0xC00000B7u /* AUDIT_ARCH_AARCH64 */
#endif
#define MONITOR_SECCOMP_GET_NOTIF_SIZES 3u
struct monitor_seccomp_data { int32_t nr; uint32_t arch; uint64_t instruction_pointer; uint64_t args[6]; };
struct monitor_notif { uint64_t id; uint32_t pid; uint32_t flags; struct monitor_seccomp_data data; };
struct monitor_notif_resp { uint64_t id; int64_t val; int32_t error; uint32_t flags; };
struct monitor_notif_sizes { uint16_t notif; uint16_t resp; uint16_t data; };
_Static_assert(sizeof(struct monitor_seccomp_data) == 64, "seccomp_data layout");
_Static_assert(sizeof(struct monitor_notif) == 80, "seccomp_notif layout");
_Static_assert(sizeof(struct monitor_notif_resp) == 24, "seccomp_notif_resp layout");
// _IOWR('!', 0, struct seccomp_notif) and _IOWR('!', 1, struct seccomp_notif_resp).
#define MONITOR_IOCTL_NOTIF_RECV 0xC0502100u
#define MONITOR_IOCTL_NOTIF_SEND 0xC0182101u
#define MONITOR_AF_NETLINK 16u
#define MONITOR_PIPEFS_MAGIC 0x50495045UL
#define MONITOR_NOTIFY_LINK "anon_inode:seccomp notify"
#define LANDLOCK_CREATE_RULESET_VERSION 1
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)        /* ABI 4 */
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)     /* ABI 4 */
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0) /* ABI 6 */
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)               /* ABI 6 */
struct monitor_ruleset_attr { uint64_t handled_access_fs; uint64_t handled_access_net; uint64_t scoped; };
_Static_assert(sizeof(struct monitor_ruleset_attr) == 24, "ruleset attr layout");
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_restrict_self 446
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#define MONITOR_CAPABILITY_VERSION_3 0x20080522u
struct monitor_cap_header { uint32_t version; int pid; };
struct monitor_cap_data { uint32_t effective, permitted, inheritable; };

static void fail(const char *code) {
    fprintf(stderr, "SECVELOPE_DENIAL_MONITOR_ERROR %s errno=%d\n", code, errno);
    exit(125);
}

// The explicitly monitored high-risk calls. A notification for anything else
// is still answered with -EPERM and counted as "other".
struct monitored { long nr; const char *name; };
static const struct monitored monitored_calls[] = {
#ifdef __NR_io_uring_setup
    { __NR_io_uring_setup, "io_uring_setup" },
#endif
    { __NR_ptrace, "ptrace" },
    { __NR_unshare, "unshare" },
    { __NR_bpf, "bpf" },
    { __NR_socket, "socket" },
};

struct counters {
    uint64_t total;        // notifications answered or attempted
    uint64_t detailed;     // records written in full
    uint64_t overflow;     // denials past DETAIL_RECORDS_MAX, counted only
    uint64_t dropped;      // detail records the pipe could not take
    uint64_t other;        // notifications for a call outside the monitored set
    uint64_t foreign_arch; // notifications whose architecture is not the build's
    uint64_t reply_failed; // replies the kernel did not accept (target gone or interrupted)
    uint64_t receive_failed;
    uint64_t by_call[sizeof(monitored_calls) / sizeof(monitored_calls[0])];
    uint64_t netlink;
};
static struct counters counts;
static volatile sig_atomic_t stop_requested;
static int telemetry = -1;

static void on_stop(int signal_number) { (void)signal_number; stop_requested = 1; }

static int parse_fd(const char *text) {
    long value = 0;
    if (text[0] < '1' || text[0] > '9') { errno = EINVAL; fail("ARGUMENTS_INVALID"); }
    for (const char *c = text; *c; c++) {
        if (*c < '0' || *c > '9') { errno = EINVAL; fail("ARGUMENTS_INVALID"); }
        value = value * 10 + (*c - '0');
        if (value > DESCRIPTOR_MAX) { errno = EINVAL; fail("ARGUMENTS_INVALID"); }
    }
    if (value < 3) { errno = EINVAL; fail("ARGUMENTS_INVALID"); }
    return (int)value;
}

// Unprivileged, with no capability of any kind.
static void identity(void) {
    uid_t r, e, s; gid_t gr, ge, gs;
    if (getresuid(&r, &e, &s) || getresgid(&gr, &ge, &gs) || !r || !gr || r != e || e != s || gr != ge || ge != gs)
        fail("UNPRIVILEGED_IDENTITY_REQUIRED");
    struct monitor_cap_header header = { MONITOR_CAPABILITY_VERSION_3, 0 };
    struct monitor_cap_data data[2];
    memset(data, 0, sizeof(data));
    if (syscall(SYS_capget, &header, data)) fail("CAPABILITY_STATUS_REQUIRED");
    for (unsigned i = 0; i < 2; i++)
        if (data[i].effective || data[i].permitted || data[i].inheritable) { errno = EPERM; fail("CAPABILITIES_FORBIDDEN"); }
}

// The kernel's notification layout must be exactly the one this build speaks.
static int sizes_match(void) {
    struct monitor_notif_sizes sizes;
    memset(&sizes, 0, sizeof(sizes));
    if (syscall(__NR_seccomp, MONITOR_SECCOMP_GET_NOTIF_SIZES, 0u, &sizes)) return 0;
    return sizes.notif == sizeof(struct monitor_notif) && sizes.resp == sizeof(struct monitor_notif_resp) &&
        sizes.data == sizeof(struct monitor_seccomp_data);
}

static void validate_listener(int fd) {
    char name[64], target[64];
    if (snprintf(name, sizeof(name), "/proc/self/fd/%d", fd) < 0) fail("LISTENER_INVALID");
    ssize_t n = readlink(name, target, sizeof(target) - 1);
    if (n < 0) fail("LISTENER_INVALID");
    target[n] = 0;
    if (strcmp(target, MONITOR_NOTIFY_LINK)) { errno = EINVAL; fail("LISTENER_INVALID"); }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC)) fail("LISTENER_INVALID");
}

// Only the write end of an anonymous pipe, never stdout or stderr.
static void validate_telemetry(int fd) {
    struct stat info, other; struct statfs fs;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fstat(fd, &info) || fstatfs(fd, &fs)) fail("TELEMETRY_FD_INVALID");
    if (!S_ISFIFO(info.st_mode) || (unsigned long)fs.f_type != MONITOR_PIPEFS_MAGIC || (flags & O_ACCMODE) != O_WRONLY ||
        info.st_uid != getuid()) { errno = EINVAL; fail("TELEMETRY_FD_NOT_PRIVATE"); }
    for (int out = 1; out <= 2; out++)
        if (!fstat(out, &other) && other.st_dev == info.st_dev && other.st_ino == info.st_ino) { errno = EINVAL; fail("TELEMETRY_FD_SHARED"); }
    // A full pipe must never stall a reply.
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC)) fail("TELEMETRY_FD_INVALID");
}

// Keeps only stdin, stdout, stderr, the listener and the telemetry pipe.
static void close_others(int a, int b) {
    int low = a < b ? a : b, high = a < b ? b : a;
    if ((low > 3 && syscall(SYS_close_range, 3u, (unsigned)low - 1u, 0u)) ||
        (high > low + 1 && syscall(SYS_close_range, (unsigned)low + 1u, (unsigned)high - 1u, 0u)) ||
        syscall(SYS_close_range, (unsigned)high + 1u, ~0u, 0u)) fail("DESCRIPTOR_SANITIZE");
}

// No file access, no TCP, and on ABI 6 no abstract sockets or signals out.
static void confine_self(void) {
    int version = (int)syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (version < 3) fail("ABI3_REQUIRED");
    struct monitor_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = version >= 5 ? (1ULL << 16) - 1 : (1ULL << 15) - 1;
    size_t size = sizeof(uint64_t);
    if (version >= 4) { attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP; size = 2 * sizeof(uint64_t); }
    if (version >= 6) { attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL; size = sizeof(attr); }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) fail("NO_NEW_PRIVS");
    int ruleset = (int)syscall(__NR_landlock_create_ruleset, &attr, size, 0);
    if (ruleset < 0) fail("RULESET_CREATE");
    if (syscall(__NR_landlock_restrict_self, ruleset, 0)) fail("RESTRICT_SELF");
    close(ruleset);
}

static int timestamp(char *out, size_t size) {
    struct timespec now; struct tm utc;
    if (clock_gettime(CLOCK_REALTIME, &now) || !gmtime_r(&now.tv_sec, &utc)) return -1;
    int n = snprintf(out, size, "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ", utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                     utc.tm_hour, utc.tm_min, utc.tm_sec, now.tv_nsec / 1000000L);
    return n > 0 && (size_t)n < size ? 0 : -1;
}

// One line, at most RECORD_BYTES_MAX bytes, so a pipe write is all or nothing.
static int emit(const char *line, size_t length) {
    for (;;) {
        ssize_t n = write(telemetry, line, length);
        if (n == (ssize_t)length) return 0;
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
}

static void record(long nr, const char *name, const char *family) {
    if (counts.detailed + counts.dropped >= DETAIL_RECORDS_MAX) { counts.overflow++; return; }
    char line[RECORD_BYTES_MAX], ts[40];
    if (timestamp(ts, sizeof(ts))) { counts.dropped++; return; }
    int n = family
        ? snprintf(line, sizeof(line), "{\"layer\":\"syscall\",\"seq\":%llu,\"nr\":%ld,\"name\":\"%s\",\"family\":\"%s\",\"errno\":\"EPERM\",\"ts\":\"%s\"}\n",
                   (unsigned long long)(counts.detailed + counts.dropped + 1), nr, name, family, ts)
        : snprintf(line, sizeof(line), "{\"layer\":\"syscall\",\"seq\":%llu,\"nr\":%ld,\"name\":\"%s\",\"errno\":\"EPERM\",\"ts\":\"%s\"}\n",
                   (unsigned long long)(counts.detailed + counts.dropped + 1), nr, name, ts);
    if (n <= 0 || (size_t)n >= sizeof(line) || emit(line, (size_t)n)) { counts.dropped++; return; }
    counts.detailed++;
}

// Receives one notification, answers it with -EPERM at once, then counts it.
// Returns 0 to keep going, -1 when the listener can no longer be read.
static int handle_one(int listener) {
    struct monitor_notif request;
    memset(&request, 0, sizeof(request));
    if (ioctl(listener, MONITOR_IOCTL_NOTIF_RECV, &request)) {
        if (errno == EINTR || errno == ENOENT) return 0;
        counts.receive_failed++;
        return -1;
    }
    struct monitor_notif_resp response;
    memset(&response, 0, sizeof(response));
    response.id = request.id;
    response.val = 0;
    response.error = -EPERM;
    response.flags = 0; // never SECCOMP_USER_NOTIF_FLAG_CONTINUE
    if (ioctl(listener, MONITOR_IOCTL_NOTIF_SEND, &response)) counts.reply_failed++;
    counts.total++;
    long nr = (long)request.data.nr;
    if (request.data.arch != MONITOR_AUDIT_ARCH) {
        counts.foreign_arch++;
        record(nr, "foreign-arch", NULL);
        return 0;
    }
    const unsigned n = sizeof(monitored_calls) / sizeof(monitored_calls[0]);
    for (unsigned i = 0; i < n; i++) {
        if (monitored_calls[i].nr != nr) continue;
        counts.by_call[i]++;
        const char *family = NULL;
        if (nr == __NR_socket) {
            int netlink = (uint32_t)request.data.args[0] == MONITOR_AF_NETLINK;
            if (netlink) counts.netlink++;
            family = netlink ? "netlink" : "other";
        }
        record(nr, monitored_calls[i].name, family);
        return 0;
    }
    counts.other++;
    record(nr, "other", NULL);
    return 0;
}

static void write_summary(const char *ended_by) {
    char line[1024], calls[512];
    size_t used = 0;
    const unsigned n = sizeof(monitored_calls) / sizeof(monitored_calls[0]);
    calls[0] = 0;
    for (unsigned i = 0; i < n; i++) {
        int w = snprintf(calls + used, sizeof(calls) - used, "%s\"%s\":%llu", i ? "," : "", monitored_calls[i].name,
                         (unsigned long long)counts.by_call[i]);
        if (w <= 0 || (size_t)w >= sizeof(calls) - used) fail("SUMMARY_FORMAT");
        used += (size_t)w;
    }
    int complete = !strcmp(ended_by, "listener-closed") && !counts.reply_failed && !counts.receive_failed;
    int w = snprintf(line, sizeof(line),
        "{\"layer\":\"summary\",\"version\":%d,\"available\":true,\"denialSignal\":\"kernel-native\",\"source\":\"seccomp-user-notif\","
        "\"syscallDenials\":%llu,\"byCall\":{%s},\"socketNetlink\":%llu,\"other\":%llu,\"foreignArch\":%llu,"
        "\"detailed\":%llu,\"detailLimit\":%d,\"detailTruncated\":%s,\"overflow\":%llu,\"dropped\":%llu,"
        "\"replyFailed\":%llu,\"receiveFailed\":%llu,\"fsDenials\":\"unavailable\",\"fsReason\":\"landlock-audit-needs-privileged-reader\","
        "\"egressDenials\":\"not-observed-here\",\"endedBy\":\"%s\",\"complete\":%s,\"qualified\":false}\n",
        DENIAL_MONITOR_VERSION, (unsigned long long)counts.total, calls, (unsigned long long)counts.netlink,
        (unsigned long long)counts.other, (unsigned long long)counts.foreign_arch, (unsigned long long)counts.detailed,
        DETAIL_RECORDS_MAX, counts.overflow ? "true" : "false", (unsigned long long)counts.overflow,
        (unsigned long long)counts.dropped, (unsigned long long)counts.reply_failed, (unsigned long long)counts.receive_failed,
        ended_by, complete ? "true" : "false");
    if (w <= 0 || (size_t)w >= sizeof(line)) fail("SUMMARY_FORMAT");
    // The summary is the one record worth a short wait for room in the pipe.
    for (int waited = 0;; waited += 100) {
        ssize_t written = write(telemetry, line, (size_t)w);
        if (written == w) return;
        if (written < 0 && errno == EINTR) continue;
        if (written < 0 && errno == EAGAIN && waited < SUMMARY_WRITE_WAIT_MS) {
            struct pollfd p = { telemetry, POLLOUT, 0 };
            if (poll(&p, 1, 100) < 0 && errno != EINTR) break;
            continue;
        }
        break;
    }
    errno = EPIPE;
    fail("SUMMARY_WRITE");
}

static int probe(void) {
    int supported = sizes_match();
    if (printf("{\"layer\":\"probe\",\"version\":%d,\"available\":%s,\"reason\":\"%s\",\"detailLimit\":%d,"
               "\"fsDenials\":\"unavailable\",\"qualified\":false}\n", DENIAL_MONITOR_VERSION, supported ? "true" : "false",
               supported ? "seccomp-user-notif" : "notification-abi-unsupported", DETAIL_RECORDS_MAX) < 0 || fflush(stdout))
        fail("PROBE_WRITE");
    return supported ? 0 : 3;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--probe")) return probe();
    if (argc != 5 || strcmp(argv[1], "--listener-fd") || strcmp(argv[3], "--telemetry-fd")) { errno = EINVAL; fail("ARGUMENTS_INVALID"); }
    int listener = parse_fd(argv[2]);
    telemetry = parse_fd(argv[4]);
    if (listener == telemetry) { errno = EINVAL; fail("ARGUMENTS_INVALID"); }
    identity();
    if (!sizes_match()) { errno = ENOTSUP; fail("NOTIFICATION_ABI_UNSUPPORTED"); }
    validate_listener(listener);
    validate_telemetry(telemetry);
    close_others(listener, telemetry);
    // A reader that goes away must not end the monitor; the write simply fails.
    struct sigaction ignore, stop;
    memset(&ignore, 0, sizeof(ignore));
    memset(&stop, 0, sizeof(stop));
    ignore.sa_handler = SIG_IGN;
    stop.sa_handler = on_stop;
    sigset_t blocked, waiting;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGTERM);
    sigaddset(&blocked, SIGINT);
    sigaddset(&blocked, SIGHUP);
    if (sigaction(SIGPIPE, &ignore, NULL) || sigaction(SIGTERM, &stop, NULL) || sigaction(SIGINT, &stop, NULL) ||
        sigaction(SIGHUP, &stop, NULL) || sigprocmask(SIG_BLOCK, &blocked, &waiting)) fail("SIGNAL_SETUP");
    sigdelset(&waiting, SIGTERM);
    sigdelset(&waiting, SIGINT);
    sigdelset(&waiting, SIGHUP);
    confine_self();
    char start[RECORD_BYTES_MAX];
    int n = snprintf(start, sizeof(start), "{\"layer\":\"monitor\",\"event\":\"start\",\"version\":%d,\"detailLimit\":%d,\"qualified\":false}\n",
                     DENIAL_MONITOR_VERSION, DETAIL_RECORDS_MAX);
    if (n <= 0 || (size_t)n >= sizeof(start) || emit(start, (size_t)n)) fail("TELEMETRY_WRITE");
    const char *ended_by = "listener-error";
    for (;;) {
        if (stop_requested) { ended_by = "signal"; break; }
        struct pollfd p = { listener, POLLIN, 0 };
        // Signals are delivered only inside ppoll, so a stop request is never missed.
        int ready = ppoll(&p, 1, NULL, &waiting);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (p.revents & POLLIN) { if (handle_one(listener)) break; continue; }
        if (p.revents & POLLHUP) { ended_by = "listener-closed"; break; }
        if (p.revents & (POLLERR | POLLNVAL)) break;
    }
    write_summary(ended_by);
    close(telemetry);
    close(listener);
    return 0;
}
#endif
