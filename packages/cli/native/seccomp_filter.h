// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Launcher seccomp filter strict-allowlist-v1: a classic BPF allowlist installed
// after landlock_restrict_self() and before execv(). It is the inner layer; the
// container runtime applies lib/seccomp-profile.json as the outer layer, and
// SECVELOPE_SECCOMP_PROFILE_SHA256 is the SHA-256 of that profile's exact bytes,
// supplied by the build (kernel-native.cjs) so the binary reports what it was
// built against. Kernel UAPI values are spelled here so the build needs no
// kernel-header package; system call numbers come from the C library.
#ifndef SECVELOPE_SECCOMP_FILTER_H
#define SECVELOPE_SECCOMP_FILTER_H
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SECVELOPE_SECCOMP_PROFILE_SHA256
#error "SECVELOPE_SECCOMP_PROFILE_SHA256 must be supplied by the build"
#endif
_Static_assert(sizeof(SECVELOPE_SECCOMP_PROFILE_SHA256) == 65, "the seccomp profile digest must be 64 hex characters");
static const char seccomp_profile_sha256[] = SECVELOPE_SECCOMP_PROFILE_SHA256;
#define SECCOMP_PROFILE_NAME "strict-allowlist-v1"

#if defined(__x86_64__)
#define SECCOMP_AUDIT_ARCH 0xC000003Eu /* AUDIT_ARCH_X86_64 */
#define SECCOMP_ARCH_NAME "x86_64"
#define SECCOMP_X32_SYSCALL_BIT 0x40000000u
#elif defined(__aarch64__)
#define SECCOMP_AUDIT_ARCH 0xC00000B7u /* AUDIT_ARCH_AARCH64 */
#define SECCOMP_ARCH_NAME "aarch64"
#else
#error "the launcher seccomp filter supports x86_64 and aarch64 only"
#endif

// Classic BPF (linux/filter.h, linux/bpf_common.h).
struct sv_sock_filter { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; };
struct sv_sock_fprog { unsigned short len; struct sv_sock_filter *filter; };
#define SV_BPF_LD_W_ABS 0x20u  /* BPF_LD | BPF_W | BPF_ABS */
#define SV_BPF_JEQ_K 0x15u     /* BPF_JMP | BPF_JEQ | BPF_K */
#define SV_BPF_JSET_K 0x45u    /* BPF_JMP | BPF_JSET | BPF_K */
#define SV_BPF_AND_K 0x54u     /* BPF_ALU | BPF_AND | BPF_K */
#define SV_BPF_RET_K 0x06u     /* BPF_RET | BPF_K */
// linux/seccomp.h
#define SV_SECCOMP_SET_MODE_FILTER 1u
#define SV_SECCOMP_FILTER_FLAG_TSYNC 1u
#define SV_SECCOMP_RET_KILL_PROCESS 0x80000000u
#define SV_SECCOMP_RET_ERRNO 0x00050000u
#define SV_SECCOMP_RET_ALLOW 0x7fff0000u
#define SV_RET_EPERM (SV_SECCOMP_RET_ERRNO | (uint32_t)EPERM)
#define SV_RET_ENOSYS (SV_SECCOMP_RET_ERRNO | (uint32_t)ENOSYS)
// struct seccomp_data: int nr; u32 arch; u64 instruction_pointer; u64 args[6].
// Both supported architectures are little-endian, so +0 is an argument's low word.
#define SV_OFF_NR 0u
#define SV_OFF_ARCH 4u
#define SV_OFF_ARG_LO(i) (16u + 8u * (i))
// Argument values (linux/sched.h, linux/socket.h, linux/net.h, linux/memfd.h, linux/prctl.h).
#define SV_CLONE_NAMESPACE_FLAGS 0x7E020000u /* NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET */
#define SV_AF_UNIX 1u
#define SV_AF_INET 2u
#define SV_AF_INET6 10u
#define SV_SOCK_STREAM 1u
#define SV_SOCK_DGRAM 2u
#define SV_SOCK_TYPE_MASK 0xFFF7F7FFu /* every bit except SOCK_NONBLOCK (0x800) and SOCK_CLOEXEC (0x80000) */
#define SV_MFD_EXEC 0x10u
// clone3 has the same number on both architectures. It is spelled here so an
// older C library still gets the ENOSYS answer below rather than the default EPERM.
#ifndef __NR_clone3
#define __NR_clone3 435
#endif

// Allowed without argument checks. Names a C library does not define for this
// architecture (the legacy x86_64 calls on aarch64) are left out by #ifdef.
static const long seccomp_allowed[] = {
    __NR_read, __NR_write, __NR_readv, __NR_writev, __NR_pread64, __NR_pwrite64, __NR_preadv, __NR_pwritev,
#ifdef __NR_preadv2
    __NR_preadv2, __NR_pwritev2,
#endif
    __NR_lseek, __NR_close, __NR_openat, __NR_fstat, __NR_newfstatat, __NR_statfs, __NR_fstatfs,
#ifdef __NR_openat2
    __NR_openat2,
#endif
#ifdef __NR_statx
    __NR_statx,
#endif
#ifdef __NR_close_range
    __NR_close_range,
#endif
#ifdef __NR_faccessat2
    __NR_faccessat2,
#endif
    __NR_faccessat, __NR_getdents64, __NR_getcwd, __NR_chdir, __NR_fchdir, __NR_readlinkat, __NR_mkdirat,
    __NR_unlinkat, __NR_renameat, __NR_linkat, __NR_symlinkat, __NR_fchmod, __NR_fchmodat, __NR_utimensat,
#ifdef __NR_renameat2
    __NR_renameat2,
#endif
    __NR_truncate, __NR_ftruncate, __NR_fallocate, __NR_fsync, __NR_fdatasync, __NR_fadvise64, __NR_umask,
    __NR_flock, __NR_fcntl, __NR_ioctl, __NR_dup, __NR_dup3, __NR_pipe2, __NR_sendfile,
#ifdef __NR_copy_file_range
    __NR_copy_file_range,
#endif
    __NR_getxattr, __NR_lgetxattr, __NR_fgetxattr, __NR_listxattr, __NR_llistxattr, __NR_flistxattr,
    __NR_mmap, __NR_mprotect, __NR_munmap, __NR_mremap, __NR_msync, __NR_mincore, __NR_madvise, __NR_brk,
#ifdef __NR_membarrier
    __NR_membarrier,
#endif
#ifdef __NR_rseq
    __NR_rseq,
#endif
#ifdef __NR_pkey_alloc
    __NR_pkey_alloc, __NR_pkey_free, __NR_pkey_mprotect,
#endif
    __NR_futex, __NR_set_tid_address, __NR_set_robust_list, __NR_sched_yield, __NR_sched_getaffinity,
    __NR_sched_getparam, __NR_sched_getscheduler, __NR_sched_get_priority_max, __NR_sched_get_priority_min,
    __NR_getcpu, __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigreturn, __NR_rt_sigpending,
    __NR_rt_sigtimedwait, __NR_rt_sigsuspend, __NR_sigaltstack, __NR_restart_syscall, __NR_kill, __NR_tgkill,
    __NR_tkill, __NR_execve, __NR_exit, __NR_exit_group, __NR_wait4, __NR_waitid,
    __NR_getpid, __NR_getppid, __NR_gettid, __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid,
    __NR_getgroups, __NR_getresuid, __NR_getresgid, __NR_getsid, __NR_setsid, __NR_getpgid, __NR_setpgid,
    __NR_getpriority, __NR_getrlimit, __NR_setrlimit, __NR_prlimit64, __NR_getrusage, __NR_capget,
    __NR_uname, __NR_sysinfo, __NR_times, __NR_gettimeofday, __NR_clock_gettime, __NR_clock_getres,
    __NR_clock_nanosleep, __NR_nanosleep, __NR_getitimer, __NR_setitimer, __NR_timer_create,
    __NR_timer_settime, __NR_timer_gettime, __NR_timer_getoverrun, __NR_timer_delete, __NR_timerfd_create,
    __NR_timerfd_settime, __NR_timerfd_gettime, __NR_eventfd2, __NR_signalfd4, __NR_epoll_create1,
    __NR_epoll_ctl, __NR_epoll_pwait,
#ifdef __NR_epoll_pwait2
    __NR_epoll_pwait2,
#endif
    __NR_pselect6, __NR_ppoll, __NR_inotify_init1, __NR_inotify_add_watch, __NR_inotify_rm_watch,
    __NR_getrandom, __NR_connect, __NR_accept, __NR_accept4, __NR_bind, __NR_listen, __NR_getsockname,
    __NR_getpeername, __NR_setsockopt, __NR_getsockopt, __NR_sendto, __NR_recvfrom, __NR_sendmsg,
    __NR_recvmsg, __NR_sendmmsg, __NR_recvmmsg, __NR_shutdown,
#if defined(__x86_64__)
    __NR_open, __NR_creat, __NR_stat, __NR_lstat, __NR_access, __NR_getdents, __NR_readlink, __NR_mkdir,
    __NR_rmdir, __NR_rename, __NR_link, __NR_unlink, __NR_symlink, __NR_chmod, __NR_utime, __NR_utimes,
    __NR_futimesat, __NR_pipe, __NR_dup2, __NR_poll, __NR_select, __NR_epoll_create, __NR_epoll_wait,
    __NR_eventfd, __NR_signalfd, __NR_inotify_init, __NR_alarm, __NR_pause, __NR_time, __NR_getpgrp,
    __NR_fork, __NR_vfork, __NR_arch_prctl,
#endif
};

// Never in the unconditional allowlist. The builder refuses to produce a filter
// if any of these is in seccomp_allowed, so an edit there cannot reopen one
// silently. The last group (clone, socket, socketpair, prctl, memfd_create,
// clone3) is reachable only through the argument checks in build_seccomp_filter.
static const long seccomp_forbidden[] = {
#ifdef __NR_io_uring_setup
    __NR_io_uring_setup, __NR_io_uring_enter, __NR_io_uring_register,
#endif
    __NR_userfaultfd, __NR_bpf, __NR_perf_event_open, __NR_kexec_load, __NR_init_module, __NR_finit_module,
    __NR_delete_module, __NR_ptrace, __NR_process_vm_readv, __NR_process_vm_writev, __NR_kcmp, __NR_unshare,
    __NR_setns, __NR_mount, __NR_umount2, __NR_pivot_root, __NR_chroot, __NR_keyctl, __NR_add_key,
    __NR_request_key, __NR_open_by_handle_at, __NR_name_to_handle_at, __NR_seccomp,
#ifdef __NR_landlock_create_ruleset
    __NR_landlock_create_ruleset, __NR_landlock_add_rule, __NR_landlock_restrict_self,
#endif
#ifdef __NR_kexec_file_load
    __NR_kexec_file_load,
#endif
#ifdef __NR_open_tree
    __NR_open_tree, __NR_move_mount, __NR_fsopen, __NR_fsconfig, __NR_fsmount,
#endif
#ifdef __NR_mount_setattr
    __NR_mount_setattr,
#endif
    __NR_clone, __NR_socket, __NR_socketpair, __NR_prctl, __NR_memfd_create, __NR_clone3,
};

#define SECCOMP_FILTER_MAX 1024
struct seccomp_builder { struct sv_sock_filter insns[SECCOMP_FILTER_MAX]; unsigned len; int overflow; };
static void sv_emit(struct seccomp_builder *b, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
    if (b->len >= SECCOMP_FILTER_MAX) { b->overflow = 1; return; }
    b->insns[b->len++] = (struct sv_sock_filter){ code, jt, jf, k };
}
static void sv_load(struct seccomp_builder *b, uint32_t offset) { sv_emit(b, SV_BPF_LD_W_ABS, 0, 0, offset); }
static void sv_ret(struct seccomp_builder *b, uint32_t action) { sv_emit(b, SV_BPF_RET_K, 0, 0, action); }
// Each block starts with the accumulator holding nr and ends in a return on every
// path, so the next block can test nr again without reloading it.
// [JEQ nr ? next : skip] [RET action]
static void sv_nr_returns(struct seccomp_builder *b, long nr, uint32_t action) {
    sv_emit(b, SV_BPF_JEQ_K, 0, 1, (uint32_t)nr);
    sv_ret(b, action);
}
// [JEQ nr ? next : skip 4] [LD arg] [JSET mask ? deny : allow] [RET ALLOW] [RET EPERM]
static void sv_allow_unless_bits(struct seccomp_builder *b, long nr, unsigned arg, uint32_t mask) {
    sv_emit(b, SV_BPF_JEQ_K, 0, 4, (uint32_t)nr);
    sv_load(b, SV_OFF_ARG_LO(arg));
    sv_emit(b, SV_BPF_JSET_K, 1, 0, mask);
    sv_ret(b, SV_SECCOMP_RET_ALLOW);
    sv_ret(b, SV_RET_EPERM);
}
// [JEQ nr ? next : skip n+4] [LD arg] [AND mask] n x [JEQ value ? allow : next] [RET EPERM] [RET ALLOW]
static void sv_allow_if_in(struct seccomp_builder *b, long nr, unsigned arg, uint32_t mask, const uint32_t *values, unsigned n) {
    sv_emit(b, SV_BPF_JEQ_K, 0, (uint8_t)(n + 4), (uint32_t)nr);
    sv_load(b, SV_OFF_ARG_LO(arg));
    sv_emit(b, SV_BPF_AND_K, 0, 0, mask);
    for (unsigned j = 0; j < n; j++) sv_emit(b, SV_BPF_JEQ_K, (uint8_t)(n - j), 0, values[j]);
    sv_ret(b, SV_RET_EPERM);
    sv_ret(b, SV_SECCOMP_RET_ALLOW);
}
// socket(domain, type, protocol): domain AF_UNIX, AF_INET or AF_INET6, and type
// SOCK_STREAM or SOCK_DGRAM once SOCK_NONBLOCK and SOCK_CLOEXEC are masked off.
//  0 JEQ nr ? 1 : 11      1 LD domain           2 JEQ UNIX ? 5 : 3
//  3 JEQ INET ? 5 : 4     4 JEQ INET6 ? 5 : 10  5 LD type
//  6 AND mask             7 JEQ STREAM ? 9 : 8  8 JEQ DGRAM ? 9 : 10
//  9 RET ALLOW           10 RET EPERM
static void sv_socket(struct seccomp_builder *b) {
    sv_emit(b, SV_BPF_JEQ_K, 0, 10, (uint32_t)__NR_socket);
    sv_load(b, SV_OFF_ARG_LO(0));
    sv_emit(b, SV_BPF_JEQ_K, 2, 0, SV_AF_UNIX);
    sv_emit(b, SV_BPF_JEQ_K, 1, 0, SV_AF_INET);
    sv_emit(b, SV_BPF_JEQ_K, 0, 5, SV_AF_INET6);
    sv_load(b, SV_OFF_ARG_LO(1));
    sv_emit(b, SV_BPF_AND_K, 0, 0, SV_SOCK_TYPE_MASK);
    sv_emit(b, SV_BPF_JEQ_K, 1, 0, SV_SOCK_STREAM);
    sv_emit(b, SV_BPF_JEQ_K, 0, 1, SV_SOCK_DGRAM);
    sv_ret(b, SV_SECCOMP_RET_ALLOW);
    sv_ret(b, SV_RET_EPERM);
}
// prctl(option, arg2, ...): the listed runtime options, and PR_SET_DUMPABLE only
// with arg2 == 0. PR_SET_DUMPABLE 1, PR_SET_PTRACER and everything else: EPERM.
//  0 JEQ nr ? 1 : 13   1 LD option   2..7 JEQ listed ? 12 : next
//  8 JEQ SET_DUMPABLE ? 9 : 11   9 LD arg2   10 JEQ 0 ? 12 : 11
// 11 RET EPERM   12 RET ALLOW
static void sv_prctl(struct seccomp_builder *b) {
    static const uint32_t listed[] = { PR_SET_PDEATHSIG, PR_GET_DUMPABLE, PR_SET_NAME, PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_SET_THP_DISABLE };
    const unsigned n = sizeof(listed) / sizeof(listed[0]);
    sv_emit(b, SV_BPF_JEQ_K, 0, (uint8_t)(n + 6), (uint32_t)__NR_prctl);
    sv_load(b, SV_OFF_ARG_LO(0));
    for (unsigned j = 0; j < n; j++) sv_emit(b, SV_BPF_JEQ_K, (uint8_t)(n - j + 3), 0, listed[j]);
    sv_emit(b, SV_BPF_JEQ_K, 0, 2, PR_SET_DUMPABLE);
    sv_load(b, SV_OFF_ARG_LO(1));
    sv_emit(b, SV_BPF_JEQ_K, 1, 0, 0);
    sv_ret(b, SV_RET_EPERM);
    sv_ret(b, SV_SECCOMP_RET_ALLOW);
}
// Builds the program. Returns 0, or -1 when the tables contradict each other or
// the program does not fit; the caller then refuses to start the workload.
static int build_seccomp_filter(struct seccomp_builder *b) {
    const unsigned allowed = sizeof(seccomp_allowed) / sizeof(seccomp_allowed[0]);
    const unsigned forbidden = sizeof(seccomp_forbidden) / sizeof(seccomp_forbidden[0]);
    for (unsigned i = 0; i < allowed; i++)
        for (unsigned j = 0; j < forbidden; j++)
            if (seccomp_allowed[i] == seccomp_forbidden[j]) return -1;
    b->len = 0; b->overflow = 0;
    // The architecture first: anything else is killed, never allowed.
    sv_load(b, SV_OFF_ARCH);
    sv_emit(b, SV_BPF_JEQ_K, 1, 0, SECCOMP_AUDIT_ARCH);
    sv_ret(b, SV_SECCOMP_RET_KILL_PROCESS);
    sv_load(b, SV_OFF_NR);
#if defined(__x86_64__)
    // The x32 ABI shares AUDIT_ARCH_X86_64 and is told apart by this bit.
    sv_emit(b, SV_BPF_JSET_K, 0, 1, SECCOMP_X32_SYSCALL_BIT);
    sv_ret(b, SV_SECCOMP_RET_KILL_PROCESS);
#endif
    for (unsigned i = 0; i < allowed; i++) sv_nr_returns(b, seccomp_allowed[i], SV_SECCOMP_RET_ALLOW);
    // Threads and processes, never new namespaces.
    sv_allow_unless_bits(b, __NR_clone, 0, SV_CLONE_NAMESPACE_FLAGS);
    // clone3 passes its flags behind a pointer that classic BPF cannot read, so
    // it is refused with ENOSYS, never allowed; the C library then uses clone,
    // whose flags are checked above.
    sv_nr_returns(b, __NR_clone3, SV_RET_ENOSYS);
    sv_socket(b);
    static const uint32_t unix_only[] = { SV_AF_UNIX };
    sv_allow_if_in(b, __NR_socketpair, 0, 0xFFFFFFFFu, unix_only, 1);
    static const uint32_t no_exec[] = { 0 };
    sv_allow_if_in(b, __NR_memfd_create, 1, SV_MFD_EXEC, no_exec, 1);
    sv_prctl(b);
    sv_ret(b, SV_RET_EPERM);
    return b->overflow ? -1 : 0;
}
// Installs the filter on every thread (the launcher has verified it is single
// threaded). no_new_privs must already be set. Returns 0 or -1.
static int install_seccomp_filter(void) {
    for (unsigned i = 0; i < 64; i++) {
        char c = seccomp_profile_sha256[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { errno = EINVAL; return -1; }
    }
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) { errno = EPERM; return -1; }
    static struct seccomp_builder builder;
    if (build_seccomp_filter(&builder)) { errno = EINVAL; return -1; }
    struct sv_sock_fprog prog = { .len = (unsigned short)builder.len, .filter = builder.insns };
    long result = syscall(__NR_seccomp, SV_SECCOMP_SET_MODE_FILTER, SV_SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (result != 0) { if (result > 0) errno = ESRCH; return -1; }
    return 0;
}
#endif
