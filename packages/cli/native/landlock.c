// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Linux filesystem launcher. Policy matching belongs to the Secvelope compiler.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
// Linux UAPI filesystem ABI (same numeric contract as the existing Sentinel
// launcher). Keep this small build independent of a kernel-header package.
#define LANDLOCK_CREATE_RULESET_VERSION 1
#define LANDLOCK_RULE_PATH_BENEATH 1
#define LANDLOCK_ACCESS_FS_EXECUTE (1ULL << 0)
#define LANDLOCK_ACCESS_FS_WRITE_FILE (1ULL << 1)
#define LANDLOCK_ACCESS_FS_READ_FILE (1ULL << 2)
#define LANDLOCK_ACCESS_FS_READ_DIR (1ULL << 3)
#define LANDLOCK_ACCESS_FS_REMOVE_DIR (1ULL << 4)
#define LANDLOCK_ACCESS_FS_REMOVE_FILE (1ULL << 5)
#define LANDLOCK_ACCESS_FS_MAKE_DIR (1ULL << 7)
#define LANDLOCK_ACCESS_FS_MAKE_REG (1ULL << 8)
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)            /* ABI 2 */
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)         /* ABI 3 */
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)        /* ABI 5 */
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)         /* ABI 4 */
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)      /* ABI 4 */
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)  /* ABI 6 */
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)                /* ABI 6 */
// Full ABI 6 layout. The size passed to landlock_create_ruleset is the prefix
// understood by the probed ABI (8, 16 or 24 bytes), so older kernels accept it.
struct landlock_ruleset_attr_v6 {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};
struct landlock_path_beneath_attr { uint64_t allowed_access; int32_t parent_fd; } __attribute__((packed));
_Static_assert(sizeof(struct landlock_ruleset_attr_v6) == 24, "ruleset attr layout");
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule 445
#define __NR_landlock_restrict_self 446
#endif
#include "seccomp_filter.h"

static void fail(const char *code) {
    fprintf(stderr, "SECVELOPE_KERNEL_ERROR %s errno=%d\n", code, errno);
    exit(125);
}
static int abi(void) {
    int value = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (value < 3) fail("ABI3_REQUIRED");
    return value;
}
struct negotiated {
    struct landlock_ruleset_attr_v6 attr;
    size_t size;
    const char *tier;
};
// Masks are built only from rights the probed ABI defines; nothing above the
// probed version is requested and nothing it defines is silently left out.
static struct negotiated negotiate(int version, int deny_net_tcp) {
    struct negotiated n;
    memset(&n, 0, sizeof(n));
    if (version < 3) fail("ABI3_REQUIRED");
    n.attr.handled_access_fs = version >= 5 ? (1ULL << 16) - 1 : (1ULL << 15) - 1;
    n.size = sizeof(uint64_t);
    n.tier = "degraded-abi3";
    if (version >= 4) {
        n.attr.handled_access_net = deny_net_tcp ? (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP) : 0;
        n.size = 2 * sizeof(uint64_t);
        n.tier = "primary-abi4-5";
    }
    if (version >= 6) {
        n.attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
        n.size = sizeof(struct landlock_ruleset_attr_v6);
        n.tier = "primary-abi6";
    }
    return n;
}
static const char *flag(int value) { return value ? "true" : "false"; }
static void identity(void) {
    uid_t r, e, s; gid_t gr, ge, gs;
    if (getresuid(&r, &e, &s) || getresgid(&gr, &ge, &gs) || !r || !gr || r != e || e != s || gr != ge || ge != gs)
        fail("UNPRIVILEGED_IDENTITY_REQUIRED");
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) fail("PROCESS_STATUS_REQUIRED");
    char line[256]; unsigned found = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long value;
        if (!strncmp(line,"CapEff:",7) || !strncmp(line,"CapPrm:",7) ||
            !strncmp(line,"CapInh:",7) || !strncmp(line,"CapAmb:",7)) {
            if (sscanf(line + 7, "%llx", &value) != 1 || value) fail("CAPABILITIES_FORBIDDEN");
            found++;
        }
        if (!strncmp(line,"Threads:",8) && (sscanf(line + 8,"%llu",&value) != 1 || value != 1))
            fail("SINGLE_THREAD_REQUIRED");
    }
    fclose(f);
    if (found != 4) fail("CAPABILITY_STATUS_REQUIRED");
}
static void clean_descriptors(void) {
    int input = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (input < 0 || dup2(input, 0) < 0) fail("STDIN_SANITIZE");
    if (input > 2) close(input);
    for (int fd = 1; fd <= 2; fd++) {
        struct stat s;
        if (fstat(fd, &s) || !S_ISFIFO(s.st_mode)) fail("OUTPUT_PIPE_REQUIRED");
    }
    if (syscall(SYS_close_range, 3u, ~0u, 0u)) fail("DESCRIPTOR_SANITIZE");
}
static uint64_t permissions(char kind) {
    uint64_t read = LANDLOCK_ACCESS_FS_READ_FILE;
    uint64_t write = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
    switch (kind) {
        case 'r': return read;
        case 'w': return write;
        case 'b': return read | write;
        case 'l': return LANDLOCK_ACCESS_FS_READ_DIR;
        case 'x': return read | LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_DIR;
        case 'd': return read | LANDLOCK_ACCESS_FS_READ_DIR;
        case 'c': return write | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR;
        default: fail("UNKNOWN_RULE");
    }
    return 0;
}
// Dedicated scratch space: read, write, create and remove, never execute,
// links, devices, pipes or sockets. Only the two exact scratch roots get it.
#define WORKSPACE_ROOT "/workspace"
#define SCRATCH_TMP "/tmp"
#define SCRATCH_HOME "/run/secvelope-home"
#define SCRATCH_RIGHTS (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_WRITE_FILE | \
    LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR | \
    LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REFER)
// Mask manifest: lines "f<TAB>relative" or "d<TAB>relative" beneath WORKSPACE_ROOT.
#define MASK_RECORDS_MAX 4096
#define MASK_MANIFEST_BYTES_MAX (1024 * 1024)
#define RUNTIME_MASK_LIMIT 64
#define RUNTIME_MASK_SENTINEL "/run/secvelope/mask-empty"
#define SV_TMPFS_MAGIC 0x01021994UL
#define SV_CAPABILITY_VERSION_3 0x20080522u
struct mask { char kind; const char *rel; dev_t dev; ino_t ino; nlink_t nlink; };
static struct mask masks[MASK_RECORDS_MAX];
static unsigned mask_count;
struct sv_cap_header { uint32_t version; int pid; };
struct sv_cap_data { uint32_t effective, permitted, inheritable; };
static int relative_path_valid(const char *rel) {
    size_t length = strlen(rel);
    if (!length || length > 4095 || rel[0] == '/' || rel[length - 1] == '/') return 0;
    for (const unsigned char *c = (const unsigned char *)rel; *c; c++) if (*c < 0x20 || *c == 0x7f) return 0;
    for (const char *part = rel;;) {
        const char *slash = strchr(part, '/');
        size_t n = slash ? (size_t)(slash - part) : strlen(part);
        if (!n || n > 255 || (n == 1 && part[0] == '.') || (n == 2 && part[0] == '.' && part[1] == '.')) return 0;
        if (!slash) return 1;
        part = slash + 1;
    }
}
// True when inner is outer itself or lies beneath it.
static int covers(const char *outer, const char *inner) {
    size_t n = strlen(outer);
    return !strncmp(outer, inner, n) && (inner[n] == 0 || inner[n] == '/');
}
static void load_manifest(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) fail("MASK_MANIFEST_UNAVAILABLE");
    struct stat info;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size < 0 || info.st_size > MASK_MANIFEST_BYTES_MAX)
        fail("MASK_MANIFEST_BOUNDS");
    size_t size = (size_t)info.st_size, got = 0;
    char *text = malloc(size + 1), extra;
    if (!text) fail("MASK_MANIFEST_MEMORY");
    while (got < size) {
        ssize_t n = read(fd, text + got, size - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) fail("MASK_MANIFEST_READ");
        got += (size_t)n;
    }
    if (read(fd, &extra, 1) != 0) fail("MASK_MANIFEST_BOUNDS");
    close(fd);
    text[size] = 0;
    if (size && (memchr(text, 0, size) || text[size - 1] != '\n')) fail("MASK_MANIFEST_BOUNDS");
    for (char *line = text; line < text + size;) {
        char *end = strchr(line, '\n');
        *end = 0;
        size_t length = (size_t)(end - line);
        if (mask_count >= MASK_RECORDS_MAX || length < 3 || line[1] != '\t' || (line[0] != 'f' && line[0] != 'd'))
            fail("MASK_MANIFEST_BOUNDS");
        if (!relative_path_valid(line + 2)) fail("MASK_PATH_INVALID");
        masks[mask_count].kind = line[0];
        masks[mask_count].rel = line + 2;
        mask_count++;
        line = end + 1;
    }
    // A duplicate or nested record is ambiguous: refuse it rather than guess.
    for (unsigned i = 0; i < mask_count; i++)
        for (unsigned j = i + 1; j < mask_count; j++)
            if (covers(masks[i].rel, masks[j].rel) || covers(masks[j].rel, masks[i].rel)) fail("MASK_MANIFEST_AMBIGUOUS");
}
static void fd_path(char *out, size_t size, int fd) {
    if (snprintf(out, size, "/proc/self/fd/%d", fd) < 0) fail("MASK_PATH");
}
static long mount_id(int fd) {
    char name[64], line[256];
    long id = -1;
    if (snprintf(name, sizeof(name), "/proc/self/fdinfo/%d", fd) < 0) fail("MASK_VERIFY_UNAVAILABLE");
    FILE *f = fopen(name, "r");
    if (!f) fail("MASK_VERIFY_UNAVAILABLE");
    while (fgets(line, sizeof(line), f))
        if (!strncmp(line, "mnt_id:", 7)) { if (sscanf(line + 7, "%ld", &id) != 1) id = -1; break; }
    fclose(f);
    if (id < 0) fail("MASK_VERIFY_UNAVAILABLE");
    return id;
}
// Opens rel beneath root one component at a time, never following a link and
// never leaving the tree. Returns an O_PATH descriptor and its parent's.
static int walk(int root, const char *rel, int *parent) {
    char part[256];
    int current = openat(root, ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (current < 0) fail("MASK_OPEN");
    for (const char *at = rel;;) {
        const char *slash = strchr(at, '/');
        size_t n = slash ? (size_t)(slash - at) : strlen(at);
        memcpy(part, at, n);
        part[n] = 0;
        int next = openat(current, part, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) fail(errno == ENOENT ? "MASK_TARGET_MISSING" : "MASK_OPEN");
        if (!slash) { *parent = current; return next; }
        struct stat info;
        if (fstat(next, &info) || !S_ISDIR(info.st_mode)) fail("MASK_TOPOLOGY");
        close(current);
        current = next;
        at = slash + 1;
    }
}
// A record counts as masked only when the visible object is its own mount,
// read-only and mode 0000: the shared empty sentinel for a file, a nosuid,
// nodev, noexec tmpfs for a folder. Anything else ends the launch.
static void verify_mask(int root, const struct mask *m, const struct stat *sentinel, const char *code) {
    int parent, fd = walk(root, m->rel, &parent);
    struct stat info; struct statvfs vfs; struct statfs fs;
    if (fstat(fd, &info) || fstatvfs(fd, &vfs) || fstatfs(fd, &fs)) fail(code);
    if (mount_id(fd) == mount_id(parent) || !(vfs.f_flag & ST_RDONLY) || (info.st_mode & 07777)) fail(code);
    if (m->kind == 'f') {
        if (!S_ISREG(info.st_mode) || info.st_size != 0 || !sentinel || info.st_dev != sentinel->st_dev || info.st_ino != sentinel->st_ino)
            fail(code);
    } else if (!S_ISDIR(info.st_mode) || (unsigned long)fs.f_type != SV_TMPFS_MAGIC ||
               (vfs.f_flag & (ST_NOSUID | ST_NODEV | ST_NOEXEC)) != (ST_NOSUID | ST_NODEV | ST_NOEXEC)) {
        fail(code);
    }
    close(fd);
    close(parent);
}
static void write_proc(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    size_t length = strlen(text);
    if (fd < 0 || write(fd, text, length) != (ssize_t)length || close(fd)) fail("USERNS_SETUP");
}
// Returns 1 inside a new private user and mount namespace that maps only the
// caller's own uid and gid; 0, with nothing changed, when the host refuses it.
static int enter_private_namespace(void) {
    uid_t uid = getuid(); gid_t gid = getgid();
    char map[64];
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) {
        if (errno == EPERM || errno == EACCES || errno == EINVAL || errno == ENOSPC || errno == EUSERS || errno == ENOSYS) return 0;
        fail("USERNS_SETUP");
    }
    write_proc("/proc/self/setgroups", "deny\n");
    if (snprintf(map, sizeof(map), "%u %u 1\n", (unsigned)uid, (unsigned)uid) < 0) fail("USERNS_SETUP");
    write_proc("/proc/self/uid_map", map);
    if (snprintf(map, sizeof(map), "%u %u 1\n", (unsigned)gid, (unsigned)gid) < 0) fail("USERNS_SETUP");
    write_proc("/proc/self/gid_map", map);
    if (getuid() != uid || getgid() != gid) fail("USERNS_SETUP");
    return 1;
}
static void drop_capabilities(void) {
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)) fail("CAPABILITY_DROP");
    for (unsigned long cap = 0; cap < 64; cap++)
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)) { if (errno == EINVAL) break; fail("CAPABILITY_DROP"); }
    struct sv_cap_header header = { SV_CAPABILITY_VERSION_3, 0 };
    struct sv_cap_data data[2];
    memset(data, 0, sizeof(data));
    if (syscall(SYS_capset, &header, data)) fail("CAPABILITY_DROP");
}
static void bounding_set_cleared(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256]; unsigned found = 0;
    if (!f) fail("PROCESS_STATUS_REQUIRED");
    while (fgets(line, sizeof(line), f)) {
        unsigned long long value;
        if (!strncmp(line, "CapBnd:", 7)) {
            if (sscanf(line + 7, "%llx", &value) != 1 || value) fail("CAPABILITIES_FORBIDDEN");
            found++;
        }
    }
    fclose(f);
    if (found != 1) fail("CAPABILITY_STATUS_REQUIRED");
}
// Inside the private namespace: stage an empty mode 0000 file on a small
// read-only tmpfs over /tmp, bind it over each denied file, put an empty
// mode 0000 tmpfs over each denied folder, then detach the stage. Returns 0,
// before any target is touched, when the namespace may not mount.
static int stage_and_mask(int root, struct stat *sentinel_out) {
    char where[64], source[64], target[64];
    for (unsigned i = 0; i < mask_count; i++) {
        int parent, fd = walk(root, masks[i].rel, &parent);
        struct stat info;
        if (fstat(fd, &info)) fail("MASK_OPEN");
        if (masks[i].kind == 'f' ? !S_ISREG(info.st_mode) : !S_ISDIR(info.st_mode)) fail("MASK_TOPOLOGY");
        masks[i].dev = info.st_dev; masks[i].ino = info.st_ino; masks[i].nlink = info.st_nlink;
        close(fd); close(parent);
    }
    // Every name of a hard-linked denied file must be listed, or one name stays readable.
    for (unsigned i = 0; i < mask_count; i++) {
        if (masks[i].kind != 'f' || masks[i].nlink <= 1) continue;
        nlink_t names = 0;
        for (unsigned j = 0; j < mask_count; j++)
            if (masks[j].kind == 'f' && masks[j].dev == masks[i].dev && masks[j].ino == masks[i].ino) names++;
        if (names != masks[i].nlink) fail("MASK_HARDLINK_UNRESOLVED");
    }
    int below = open(SCRATCH_TMP, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (below < 0) fail("MASK_STAGE");
    fd_path(where, sizeof(where), below);
    if (mount("tmpfs", where, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=16k,mode=0700")) {
        if (errno == EPERM || errno == EACCES) { close(below); return 0; }
        fail("MASK_STAGE");
    }
    int stage = open(SCRATCH_TMP, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct statfs fs;
    if (stage < 0 || fstatfs(stage, &fs) || (unsigned long)fs.f_type != SV_TMPFS_MAGIC || mount_id(stage) == mount_id(below))
        fail("MASK_STAGE");
    close(below);
    int made = openat(stage, ".secvelope-mask", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0);
    if (made < 0 || fchmod(made, 0) || close(made)) fail("MASK_SENTINEL");
    int sentinel = openat(stage, ".secvelope-mask", O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (sentinel < 0 || fstat(sentinel, sentinel_out) || !S_ISREG(sentinel_out->st_mode) || sentinel_out->st_size != 0 ||
        (sentinel_out->st_mode & 07777) || sentinel_out->st_nlink != 1) fail("MASK_SENTINEL");
    // Bind mounts copy the stage's read-only, nosuid, nodev and noexec flags.
    fd_path(where, sizeof(where), stage);
    if (mount(NULL, where, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL)) fail("MASK_STAGE");
    fd_path(source, sizeof(source), sentinel);
    for (unsigned i = 0; i < mask_count; i++) {
        int parent, fd = walk(root, masks[i].rel, &parent);
        struct stat info;
        if (fstat(fd, &info) || info.st_dev != masks[i].dev || info.st_ino != masks[i].ino) fail("MASK_TARGET_CHANGED");
        fd_path(target, sizeof(target), fd);
        if (masks[i].kind == 'f' ? mount(source, target, NULL, MS_BIND, NULL)
                                 : mount("tmpfs", target, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=4k,mode=0000"))
            fail("MASK_MOUNT");
        close(fd); close(parent);
    }
    if (umount2(where, MNT_DETACH)) fail("MASK_STAGE");
    close(sentinel);
    close(stage);
    return 1;
}
// Applies the manifest before any restriction. With a private namespace the
// launcher mounts the masks itself and then drops every capability; without
// one the container runtime must already have mounted each mask exactly.
// Either way every record is checked, and the launch ends on any gap.
static const char *enforce_masks(const char *path) {
    load_manifest(path);
    if (!mask_count) return "none";
    int root = open(WORKSPACE_ROOT, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0) fail("WORKSPACE_UNAVAILABLE");
    struct stat sentinel;
    memset(&sentinel, 0, sizeof(sentinel));
    int applied = 0, have_sentinel = 0, private_ns = enter_private_namespace();
    if (private_ns) {
        if (!mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) applied = stage_and_mask(root, &sentinel);
        else if (errno != EPERM && errno != EACCES) fail("MASK_PROPAGATION");
        drop_capabilities();
        identity();
        bounding_set_cleared();
    }
    if (applied) {
        have_sentinel = 1;
    } else {
        if (mask_count > RUNTIME_MASK_LIMIT) fail("USERNS_REQUIRED");
        int fd = open(RUNTIME_MASK_SENTINEL, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            have_sentinel = !fstat(fd, &sentinel) && S_ISREG(sentinel.st_mode) && sentinel.st_size == 0 &&
                !(sentinel.st_mode & 07777) && sentinel.st_nlink == 1;
            close(fd);
        }
    }
    for (unsigned i = 0; i < mask_count; i++)
        verify_mask(root, &masks[i], have_sentinel ? &sentinel : NULL, applied ? "MASK_NOT_ENFORCED" : "USERNS_REQUIRED");
    close(root);
    return applied ? "private-namespace" : "runtime";
}
// A scratch root must be its own writable tmpfs mount that is noexec, nosuid and nodev.
static void verify_scratch(const char *name, int fd) {
    struct statfs fs; struct statvfs vfs; struct stat info;
    int parent = open(!strcmp(name, SCRATCH_TMP) ? "/" : "/run", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parent < 0 || fstat(fd, &info) || !S_ISDIR(info.st_mode) || fstatfs(fd, &fs) || fstatvfs(fd, &vfs) ||
        (unsigned long)fs.f_type != SV_TMPFS_MAGIC || (vfs.f_flag & ST_RDONLY) ||
        (vfs.f_flag & (ST_NOSUID | ST_NODEV | ST_NOEXEC)) != (ST_NOSUID | ST_NODEV | ST_NOEXEC) || mount_id(fd) == mount_id(parent))
        fail("SCRATCH_MOUNT_INSECURE");
    close(parent);
}
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--probe")) {
        int probed = abi();
        struct negotiated p = negotiate(probed, 1);
        if (printf("{\"abi\":%d,\"qualified\":false,\"handledAccessFs\":%llu,\"handledAccessNet\":%llu,\"scoped\":%llu,"
            "\"ioctlDevMediated\":%s,\"netMediated\":%s,\"scopeMediated\":%s,\"enforcementTier\":\"%s\"}\n",
            probed,(unsigned long long)p.attr.handled_access_fs,(unsigned long long)p.attr.handled_access_net,
            (unsigned long long)p.attr.scoped,flag(p.attr.handled_access_fs & LANDLOCK_ACCESS_FS_IOCTL_DEV),
            flag(p.attr.handled_access_net == (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP)),
            flag(p.attr.scoped == (LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL)),p.tier) < 0 || fflush(stdout))
            fail("PROBE_WRITE");
        return 0;
    }
    // [--mask-manifest M] --plan P --report R [--deny-net-tcp] -- /command ...
    // TCP denial is always on; the optional flag only restates the default.
    const char *manifest = NULL;
    if (argc > 3 && !strcmp(argv[1], "--mask-manifest")) {
        if (argv[2][0] != '/') fail("ARGUMENTS_INVALID");
        manifest = argv[2];
        argv += 2;
        argc -= 2;
    }
    if (argc < 7 || strcmp(argv[1], "--plan") || strcmp(argv[3], "--report")) fail("ARGUMENTS_INVALID");
    int command = 6;
    if (!strcmp(argv[5], "--deny-net-tcp")) command = 7;
    if (argc < command + 1 || strcmp(argv[command - 1], "--")) fail("ARGUMENTS_INVALID");
    int deny_net_tcp = 1;
    identity();
    clean_descriptors();
    int version = abi();
    struct negotiated negotiated = negotiate(version, deny_net_tcp);
    if (argv[command][0] != '/') fail("ABSOLUTE_COMMAND_REQUIRED");
    // Masks go in before the plan is read, so grants name what stays visible.
    const char *mask_mode = manifest ? enforce_masks(manifest) : "none";
    FILE *plan = fopen(argv[2], "r");
    if (!plan) fail("PLAN_UNAVAILABLE");
    int report = open(argv[4], O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (report < 0) fail("REPORT_UNAVAILABLE");
    uint64_t handled = negotiated.attr.handled_access_fs;
    int ruleset = syscall(__NR_landlock_create_ruleset, &negotiated.attr, negotiated.size, 0);
    if (ruleset < 0) fail("RULESET_CREATE");
    char line[8192]; unsigned count = 0, scratch = 0; size_t bytes = 0;
    while (fgets(line, sizeof(line), plan)) {
        size_t length = strlen(line); bytes += length;
        if (++count > 8192 || bytes > 1024 * 1024 || length < 4 || line[1] != '\t' || line[length-1] != '\n')
            fail("PLAN_BOUNDS");
        line[length-1] = 0;
        char *name = line + 2;
        if (*name != '/' || strstr(name,"/../") || strstr(name,"/./") || strchr(name,'\r') || strchr(name,'\t'))
            fail("RULE_PATH_INVALID");
        int fd = open(name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) fail("RULE_OPEN");
        struct stat info;
        if (fstat(fd,&info) || S_ISLNK(info.st_mode)) fail("RULE_TOPOLOGY");
        uint64_t rights = permissions(line[0]);
        if (!S_ISDIR(info.st_mode)) rights &= ~(LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR);
        // Scratch rights go only to the exact scratch roots, from b or c rules,
        // never beneath them; creation elsewhere stays inside the workspace.
        unsigned scratch_bit = !strcmp(name, SCRATCH_TMP) ? 1u : !strcmp(name, SCRATCH_HOME) ? 2u : 0u;
        if (scratch_bit) {
            if (line[0] != 'b' && line[0] != 'c') fail("SCRATCH_RULE_INVALID");
            verify_scratch(name, fd);
            rights = SCRATCH_RIGHTS;
            scratch |= scratch_bit;
        } else if (covers(SCRATCH_TMP, name) || covers(SCRATCH_HOME, name)) {
            fail("SCRATCH_RULE_INVALID");
        } else if (line[0] == 'c' && !covers(WORKSPACE_ROOT, name)) {
            fail("CREATION_RULE_INVALID");
        }
        struct landlock_path_beneath_attr rule = { .allowed_access = rights, .parent_fd = fd };
        if (syscall(__NR_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0)) fail("RULE_ADD");
        close(fd);
    }
    if (ferror(plan) || !count) fail("PLAN_READ");
    fclose(plan);
    if (scratch && scratch != 3u) fail("SCRATCH_INCOMPLETE");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) fail("NO_NEW_PRIVS");
    if (syscall(__NR_landlock_restrict_self, ruleset, 0)) fail("RESTRICT_SELF");
    close(ruleset);
    // The system-call allowlist follows the filesystem restriction at once; it
    // permits the report write, fsync, close and execve below. There is no
    // unfiltered path: a failure here ends the launch before the workload.
    if (install_seccomp_filter()) fail("SECCOMP_INSTALL_FAILED");
    // This descriptor was opened by the launcher before restriction. The report
    // is written only after successful restrict_self and seccomp, and closed before exec.
    if (dprintf(report,"{\"abi\":%d,\"restricted\":true,\"qualified\":false,\"uid\":%u,\"gid\":%u,\"rules\":%u,\"handledAccessFs\":%llu,\"truncateMediated\":true,"
        "\"handledAccessNet\":%llu,\"scoped\":%llu,\"ioctlDevMediated\":%s,\"netMediated\":%s,\"scopeMediated\":%s,\"enforcementTier\":\"%s\","
        "\"masks\":%u,\"maskMode\":\"%s\",\"scratch\":%s,"
        "\"seccomp\":\"%s\",\"seccompArch\":\"%s\",\"seccompProfileSha256\":\"%s\"}\n",
        version,getuid(),getgid(),count,(unsigned long long)handled,
        (unsigned long long)negotiated.attr.handled_access_net,(unsigned long long)negotiated.attr.scoped,
        flag(handled & LANDLOCK_ACCESS_FS_IOCTL_DEV),
        flag(negotiated.attr.handled_access_net == (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP)),
        flag(negotiated.attr.scoped == (LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL)),negotiated.tier,
        mask_count,mask_mode,flag(scratch == 3u),
        SECCOMP_PROFILE_NAME,SECCOMP_ARCH_NAME,seccomp_profile_sha256) < 0 || fsync(report)) fail("REPORT_WRITE");
    close(report);
    if (clearenv() || setenv("PATH","/usr/local/bin:/usr/bin:/bin",1) || setenv("LANG","C",1) ||
        setenv("LC_ALL","C",1) || setenv("HOME",scratch ? SCRATCH_HOME : WORKSPACE_ROOT,1) ||
        setenv("TMPDIR",scratch ? SCRATCH_TMP : WORKSPACE_ROOT,1)) fail("ENVIRONMENT");
    umask(0077);
    execv(argv[command], &argv[command]);
    fail("EXEC_FAILED");
}
