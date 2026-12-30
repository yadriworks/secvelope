// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// In-sandbox loopback bridge for the opt-in egress proxy. Egress is off by
// default; this helper is staged and started only when a run asks for it.
//
// Shared interface (kept in step with lib/kernel-launch.cjs and lib/kernel-native.cjs):
//   argv   exactly: uds-loopback-bridge --listen 127.0.0.1:<port> --socket /run/secvelope-egress/egress.sock
//          The address and the socket path are fixed; only the port (1024..65535, decimal) is chosen by the
//          launcher. Any other argv is refused before anything is opened.
//   where  inside the run's container, which always has --network none (only lo, no route). It is started
//          beside the confined launcher, never through it, and is never handed a command to run.
//   what   every TCP connection accepted on 127.0.0.1:<port> is joined to one new connection to the fixed Unix
//          socket. Bytes are relayed unchanged in both directions; the host proxy behind the socket
//          (lib/kernel-egress-proxy.cjs, startEgressProxy(options) -> Promise<{socketPath, token, close, on}>)
//          does all authentication, host allowlisting, SNI checks and address pinning. The bridge parses
//          nothing, resolves nothing, and has no route of its own: no shell, no exec, no fork, no DNS, no
//          other address, no other socket.
//   errors one line "SECVELOPE_EGRESS_BRIDGE_ERROR <CODE> errno=<n>" on stderr and exit status 125. A failed
//          setup step always ends the bridge (fail closed); the workload then has no egress at all.
//
// Before relaying, the bridge confirms it is unprivileged and holds no capabilities, sets no_new_privs, asks
// for SIGKILL when its parent goes, caps its descriptors and core size, checks that the socket folder is a
// read-only mount holding a socket, and binds only 127.0.0.1. It then confines itself with Landlock: no file
// access at all, and on ABI 4 or newer no further TCP bind or connect; on ABI 6 abstract Unix sockets and
// signals are scoped. The kernel must offer Landlock ABI 3 or newer, as for the launcher, or it refuses.
// Limits: at most BRIDGE_PAIRS_MAX joined connections, BRIDGE_BUFFER_BYTES buffered per direction, and a pair
// that moves no byte for BRIDGE_IDLE_MS is closed.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define BRIDGE_SOCKET_DIR "/run/secvelope-egress"
#define BRIDGE_SOCKET BRIDGE_SOCKET_DIR "/egress.sock"
#define BRIDGE_LISTEN_PREFIX "127.0.0.1:"
#define BRIDGE_LOOPBACK 0x7f000001u
#define BRIDGE_PORT_MIN 1024u
#define BRIDGE_PORT_MAX 65535u
#define BRIDGE_PAIRS_MAX 32
#define BRIDGE_BACKLOG 16
#define BRIDGE_BUFFER_BYTES 16384
#define BRIDGE_IDLE_MS 300000
#define BRIDGE_TICK_MS 1000
// stdin, stdout, stderr, the listener and two descriptors per pair, with a small margin.
#define BRIDGE_NOFILE_MAX (3 + 1 + 2 * BRIDGE_PAIRS_MAX + 4)

// Linux UAPI values, spelled here as in landlock.c so the build needs no kernel-header package.
#define LANDLOCK_CREATE_RULESET_VERSION 1
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)         /* ABI 4 */
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)      /* ABI 4 */
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)  /* ABI 6 */
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)                /* ABI 6 */
struct bridge_ruleset_attr { uint64_t handled_access_fs; uint64_t handled_access_net; uint64_t scoped; };
_Static_assert(sizeof(struct bridge_ruleset_attr) == 24, "ruleset attr layout");
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_restrict_self 446
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
_Static_assert(sizeof(BRIDGE_SOCKET) <= sizeof(((struct sockaddr_un *)0)->sun_path), "socket path fits sun_path");

static void fail(const char *code) {
    fprintf(stderr, "SECVELOPE_EGRESS_BRIDGE_ERROR %s errno=%d\n", code, errno);
    exit(125);
}

// "127.0.0.1:" followed by a decimal port without a leading zero, inside the allowed range.
static uint16_t parse_listen(const char *text) {
    const size_t prefix = sizeof(BRIDGE_LISTEN_PREFIX) - 1;
    unsigned value = 0, digits = 0;
    if (strncmp(text, BRIDGE_LISTEN_PREFIX, prefix) || text[prefix] < '1' || text[prefix] > '9') {
        errno = EINVAL; fail("LISTEN_ADDRESS_INVALID");
    }
    for (const char *c = text + prefix; *c; c++) {
        if (*c < '0' || *c > '9' || ++digits > 5) { errno = EINVAL; fail("LISTEN_ADDRESS_INVALID"); }
        value = value * 10u + (unsigned)(*c - '0');
    }
    if (value < BRIDGE_PORT_MIN || value > BRIDGE_PORT_MAX) { errno = EINVAL; fail("LISTEN_ADDRESS_INVALID"); }
    return (uint16_t)value;
}

// A non-root user and group, all ids equal, and no capability in any set.
static void identity(void) {
    uid_t r, e, s; gid_t gr, ge, gs;
    if (getresuid(&r, &e, &s) || getresgid(&gr, &ge, &gs) || !r || !gr || r != e || e != s || gr != ge || ge != gs) {
        errno = EPERM; fail("UNPRIVILEGED_IDENTITY_REQUIRED");
    }
    FILE *f = fopen("/proc/self/status", "re");
    if (!f) fail("PROCESS_STATUS_REQUIRED");
    char line[256]; unsigned found = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long value;
        if (!strncmp(line, "CapEff:", 7) || !strncmp(line, "CapPrm:", 7) || !strncmp(line, "CapInh:", 7) ||
            !strncmp(line, "CapAmb:", 7) || !strncmp(line, "CapBnd:", 7)) {
            if (sscanf(line + 7, "%llx", &value) != 1) { errno = EINVAL; fail("CAPABILITY_STATUS_REQUIRED"); }
            // The bounding set is reported but may stay non-empty under a runtime that cleared the others.
            if (strncmp(line, "CapBnd:", 7) && value) { errno = EPERM; fail("CAPABILITIES_FORBIDDEN"); }
            found++;
        }
    }
    fclose(f);
    if (found != 5) { errno = EINVAL; fail("CAPABILITY_STATUS_REQUIRED"); }
}

// no_new_privs, and SIGKILL when the process that started the bridge ends.
static void process_controls(void) {
    pid_t parent = getppid();
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) fail("NO_NEW_PRIVS");
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)) fail("PARENT_DEATH_SIGNAL");
    if (getppid() != parent) { errno = ESRCH; fail("PARENT_GONE"); }
    struct sigaction ignore;
    memset(&ignore, 0, sizeof(ignore));
    ignore.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &ignore, NULL)) fail("SIGNAL_SETUP");
}

// stdin and stdout become /dev/null, stderr stays for the one error line, every other descriptor is closed.
static void descriptors(void) {
    struct stat info;
    if (fstat(2, &info)) _exit(125);
    int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0 || dup2(null, 0) < 0 || dup2(null, 1) < 0) fail("DESCRIPTOR_SANITIZE");
    if (null > 2) close(null);
    if (syscall(SYS_close_range, 3u, ~0u, 0u)) fail("DESCRIPTOR_SANITIZE");
}

// No core file, and never more descriptors than the pair table can use. Limits are only ever lowered.
static void limits(void) {
    struct rlimit none = { 0, 0 }, files;
    if (setrlimit(RLIMIT_CORE, &none) || getrlimit(RLIMIT_NOFILE, &files)) fail("LIMITS");
    if (files.rlim_max == RLIM_INFINITY || files.rlim_max > BRIDGE_NOFILE_MAX) files.rlim_max = BRIDGE_NOFILE_MAX;
    files.rlim_cur = files.rlim_max;
    if (files.rlim_max < BRIDGE_NOFILE_MAX || setrlimit(RLIMIT_NOFILE, &files)) fail("LIMITS");
}

static int target_present(void) {
    struct stat info;
    return !lstat(BRIDGE_SOCKET, &info) && S_ISSOCK(info.st_mode);
}

// The socket folder is a real folder on a read-only mount, so the workload cannot swap the socket.
static void verify_target(void) {
    struct stat info; struct statvfs vfs;
    if (lstat(BRIDGE_SOCKET_DIR, &info) || !S_ISDIR(info.st_mode)) fail("SOCKET_DIRECTORY_INVALID");
    if (statvfs(BRIDGE_SOCKET_DIR, &vfs)) fail("SOCKET_DIRECTORY_INVALID");
    if (!(vfs.f_flag & ST_RDONLY)) { errno = EPERM; fail("SOCKET_DIRECTORY_WRITABLE"); }
    if (!target_present()) fail("SOCKET_UNAVAILABLE");
}

static int open_listener(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) fail("LISTEN_SOCKET");
    struct sockaddr_in address, bound;
    memset(&address, 0, sizeof(address));
    memset(&bound, 0, sizeof(bound));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(BRIDGE_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) || listen(fd, BRIDGE_BACKLOG)) fail("LISTEN_BIND");
    socklen_t length = sizeof(bound);
    if (getsockname(fd, (struct sockaddr *)&bound, &length) || length != sizeof(bound) || bound.sin_family != AF_INET ||
        bound.sin_addr.s_addr != htonl(BRIDGE_LOOPBACK) || bound.sin_port != htons(port)) {
        errno = EADDRNOTAVAIL; fail("LISTEN_VERIFY");
    }
    return fd;
}

// The bridge confines itself once its listener is open: every filesystem right the probed ABI defines is
// handled with no rule (lstat and the Unix-socket connect are not filesystem rights there), TCP bind and
// connect are handled with no rule on ABI 4+, and abstract sockets and signals are scoped on ABI 6+.
static void restrict_self(void) {
    long version = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (version < 3) fail("ABI3_REQUIRED");
    struct bridge_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    size_t size = sizeof(uint64_t);
    attr.handled_access_fs = version >= 5 ? (1ULL << 16) - 1 : (1ULL << 15) - 1;
    if (version >= 4) {
        attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
        size = 2 * sizeof(uint64_t);
    }
    if (version >= 6) {
        attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
        size = sizeof(attr);
    }
    long ruleset = syscall(__NR_landlock_create_ruleset, &attr, size, 0);
    if (ruleset < 0) fail("RULESET_CREATE");
    if (syscall(__NR_landlock_restrict_self, (int)ruleset, 0)) fail("RESTRICT_SELF");
    close((int)ruleset);
}

struct lane { size_t start, end; int eof, shut; char data[BRIDGE_BUFFER_BYTES]; };
struct pair { int client, upstream; int64_t active; struct lane up, down; };
static struct pair pairs[BRIDGE_PAIRS_MAX];

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) fail("CLOCK");
    return (int64_t)t.tv_sec * 1000 + (int64_t)(t.tv_nsec / 1000000);
}
static void reset_lane(struct lane *lane) { lane->start = lane->end = 0; lane->eof = lane->shut = 0; }
static void close_pair(struct pair *p) {
    if (p->client >= 0) close(p->client);
    if (p->upstream >= 0) close(p->upstream);
    p->client = p->upstream = -1;
    reset_lane(&p->up);
    reset_lane(&p->down);
}
static struct pair *free_pair(void) {
    for (unsigned i = 0; i < BRIDGE_PAIRS_MAX; i++) if (pairs[i].client < 0) return &pairs[i];
    return NULL;
}

// One new connection to the fixed socket, or -1. A full backlog on the host side is a refusal, not a wait.
static int open_upstream(void) {
    if (!target_present()) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, BRIDGE_SOCKET, sizeof(BRIDGE_SOCKET));
    if (connect(fd, (struct sockaddr *)&address, sizeof(address))) { close(fd); return -1; }
    return fd;
}

// Errors accept4 reports for one pending connection only; the listener itself is still sound.
static int accept_transient(int error) {
    return error == ECONNABORTED || error == EPROTO || error == ENETDOWN || error == ENOPROTOOPT || error == EHOSTDOWN ||
        error == EHOSTUNREACH || error == EOPNOTSUPP || error == ENETUNREACH || error == EPERM;
}

// Joins pending loopback connections while a pair slot is free; at most one backlog's worth per call.
static void accept_ready(int listener) {
    for (unsigned attempt = 0; attempt < 2 * BRIDGE_BACKLOG; attempt++) {
        struct pair *slot = free_pair();
        if (!slot) return;
        struct sockaddr_in peer;
        memset(&peer, 0, sizeof(peer));
        socklen_t length = sizeof(peer);
        int client = accept4(listener, (struct sockaddr *)&peer, &length, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
            if (accept_transient(errno)) continue;
            fail("ACCEPT");
        }
        if (length != sizeof(peer) || peer.sin_family != AF_INET || peer.sin_addr.s_addr != htonl(BRIDGE_LOOPBACK)) {
            close(client);
            continue;
        }
        int upstream = open_upstream();
        if (upstream < 0) { close(client); continue; }
        slot->client = client;
        slot->upstream = upstream;
        slot->active = now_ms();
        reset_lane(&slot->up);
        reset_lane(&slot->down);
    }
}

// Each returns 1 on progress, 0 when nothing could move, and -1 when the pair must close.
static int lane_read(int fd, struct lane *lane) {
    if (lane->start == lane->end) {
        lane->start = lane->end = 0;
    } else if (lane->start > 0 && lane->end == BRIDGE_BUFFER_BYTES) {
        memmove(lane->data, lane->data + lane->start, lane->end - lane->start);
        lane->end -= lane->start;
        lane->start = 0;
    }
    if (lane->eof || lane->end == BRIDGE_BUFFER_BYTES) return 0;
    ssize_t n = recv(fd, lane->data + lane->end, BRIDGE_BUFFER_BYTES - lane->end, 0);
    if (n > 0) { lane->end += (size_t)n; return 1; }
    if (n == 0) { lane->eof = 1; return 1; }
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? 0 : -1;
}
static int lane_write(int fd, struct lane *lane) {
    if (lane->start == lane->end) return 0;
    ssize_t n = send(fd, lane->data + lane->start, lane->end - lane->start, MSG_NOSIGNAL);
    if (n > 0) { lane->start += (size_t)n; return 1; }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    return -1;
}
// A side that ended and whose bytes are all delivered is passed on as a half-close.
static int lane_finish(int fd, struct lane *lane) {
    if (!lane->eof || lane->shut || lane->start != lane->end) return 0;
    if (shutdown(fd, SHUT_WR) && errno != ENOTCONN) return -1;
    lane->shut = 1;
    return 1;
}
static short wants_in(const struct lane *in) {
    return (!in->eof && (in->end < BRIDGE_BUFFER_BYTES || in->start > 0)) ? POLLIN : 0;
}
static short wants_out(const struct lane *out) { return out->start != out->end ? POLLOUT : 0; }

static void step(int result, int *progress, int *broken) {
    if (result > 0) *progress = 1;
    if (result < 0) *broken = 1;
}

// One pair after poll: read where asked, write where data waits, pass on half-closes, close when done or dead.
static void service(struct pair *p, short client_events, short upstream_events, int64_t now) {
    int progress = 0, broken = 0;
    if ((client_events | upstream_events) & (POLLERR | POLLNVAL)) { close_pair(p); return; }
    if (client_events & (POLLIN | POLLHUP)) step(lane_read(p->client, &p->up), &progress, &broken);
    if (upstream_events & (POLLIN | POLLHUP)) step(lane_read(p->upstream, &p->down), &progress, &broken);
    if (!broken && (client_events & (POLLOUT | POLLHUP))) step(lane_write(p->client, &p->down), &progress, &broken);
    if (!broken && (upstream_events & (POLLOUT | POLLHUP))) step(lane_write(p->upstream, &p->up), &progress, &broken);
    if (!broken) step(lane_finish(p->upstream, &p->up), &progress, &broken);
    if (!broken) step(lane_finish(p->client, &p->down), &progress, &broken);
    // A hang-up that let nothing move can never make progress again.
    if (!progress && ((client_events | upstream_events) & POLLHUP)) broken = 1;
    if (progress) p->active = now;
    if (broken || (p->up.shut && p->down.shut) || now - p->active > BRIDGE_IDLE_MS) close_pair(p);
}

static void relay(int listener) {
    // Hold a private connection to the same per-run proxy. It carries no
    // requests or credentials. Polling also catches loss of the guest relay.
    // Renew before the HTTP server expires incomplete request headers.
    enum { WATCH = 1 + 2 * BRIDGE_PAIRS_MAX };
    static struct pollfd fds[WATCH + 1];
    fds[WATCH].fd = open_upstream();
    if (fds[WATCH].fd < 0) fail("PROXY_WATCH");
    fds[WATCH].events = POLLIN;
    int64_t renew = now_ms() + 25000;
    for (;;) {
        fds[0].fd = free_pair() ? listener : -1;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        for (unsigned i = 0; i < BRIDGE_PAIRS_MAX; i++) {
            struct pair *p = &pairs[i];
            struct pollfd *c = &fds[1 + 2 * i], *u = &fds[2 + 2 * i];
            c->revents = u->revents = 0;
            c->events = p->client >= 0 ? (short)(wants_in(&p->up) | wants_out(&p->down)) : 0;
            u->events = p->client >= 0 ? (short)(wants_in(&p->down) | wants_out(&p->up)) : 0;
            // A descriptor with nothing to wait for is left out, so a hang-up on it cannot spin the loop.
            c->fd = c->events ? p->client : -1;
            u->fd = u->events ? p->upstream : -1;
        }
        if (poll(fds, WATCH + 1, BRIDGE_TICK_MS) < 0) {
            if (errno == EINTR) continue;
            fail("POLL");
        }
        int64_t now = now_ms();
        if (fds[WATCH].revents) { errno = EPIPE; fail("PROXY_LOST"); }
        if (now >= renew) {
            int next = open_upstream();
            if (next < 0) fail("PROXY_WATCH");
            close(fds[WATCH].fd);
            fds[WATCH].fd = next;
            renew = now + 25000;
        }
        if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) { errno = EIO; fail("LISTENER"); }
        for (unsigned i = 0; i < BRIDGE_PAIRS_MAX; i++)
            if (pairs[i].client >= 0) service(&pairs[i], fds[1 + 2 * i].revents, fds[2 + 2 * i].revents, now);
        if (fds[0].revents & POLLIN) accept_ready(listener);
    }
}

int main(int argc, char **argv) {
    // Fixed argv: --listen 127.0.0.1:<port> --socket /run/secvelope-egress/egress.sock
    if (argc != 5 || strcmp(argv[1], "--listen") || strcmp(argv[3], "--socket") || strcmp(argv[4], BRIDGE_SOCKET)) {
        errno = EINVAL; fail("ARGUMENTS_INVALID");
    }
    uint16_t port = parse_listen(argv[2]);
    for (unsigned i = 0; i < BRIDGE_PAIRS_MAX; i++) { pairs[i].client = pairs[i].upstream = -1; }
    descriptors();
    identity();
    process_controls();
    limits();
    verify_target();
    int listener = open_listener(port);
    restrict_self();
    relay(listener);
    return 125;
}
