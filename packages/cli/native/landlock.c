// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Linux filesystem launcher. Policy matching belongs to the Secvelope compiler.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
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
    // --plan P --report R [--deny-net-tcp] -- /command ...
    // TCP denial is always on; the optional flag only restates the default.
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
    FILE *plan = fopen(argv[2], "r");
    if (!plan) fail("PLAN_UNAVAILABLE");
    int report = open(argv[4], O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (report < 0) fail("REPORT_UNAVAILABLE");
    uint64_t handled = negotiated.attr.handled_access_fs;
    int ruleset = syscall(__NR_landlock_create_ruleset, &negotiated.attr, negotiated.size, 0);
    if (ruleset < 0) fail("RULESET_CREATE");
    char line[8192]; unsigned count = 0; size_t bytes = 0;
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
        struct landlock_path_beneath_attr rule = { .allowed_access = rights, .parent_fd = fd };
        if (syscall(__NR_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0)) fail("RULE_ADD");
        close(fd);
    }
    if (ferror(plan) || !count) fail("PLAN_READ");
    fclose(plan);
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
        "\"seccomp\":\"%s\",\"seccompArch\":\"%s\",\"seccompProfileSha256\":\"%s\"}\n",
        version,getuid(),getgid(),count,(unsigned long long)handled,
        (unsigned long long)negotiated.attr.handled_access_net,(unsigned long long)negotiated.attr.scoped,
        flag(handled & LANDLOCK_ACCESS_FS_IOCTL_DEV),
        flag(negotiated.attr.handled_access_net == (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP)),
        flag(negotiated.attr.scoped == (LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL)),negotiated.tier,
        SECCOMP_PROFILE_NAME,SECCOMP_ARCH_NAME,seccomp_profile_sha256) < 0 || fsync(report)) fail("REPORT_WRITE");
    close(report);
    if (clearenv() || setenv("PATH","/usr/local/bin:/usr/bin:/bin",1) || setenv("LANG","C",1) ||
        setenv("LC_ALL","C",1) || setenv("HOME","/workspace",1) || setenv("TMPDIR","/workspace",1)) fail("ENVIRONMENT");
    umask(0077);
    execv(argv[command], &argv[command]);
    fail("EXEC_FAILED");
}
