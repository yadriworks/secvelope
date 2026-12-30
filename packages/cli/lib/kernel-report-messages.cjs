// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An entry code -> [message, next] here replaces the shared entry for that code in kernel-messages.cjs.
// This file holds data only, so loading the messages never loads the kernel runtime.
module.exports = { MESSAGES: new Map([
  ['KERNEL_PROC_ISOLATION_REQUIRED', ['The runtime did not establish the required private proc filesystem.', 'Check the secvelope-runc adapter and the mount requirements in docs/proc-isolation.md.']],
  ['KERNEL_SECCOMP_REQUIRED', ['The kernel launcher did not confirm its strict system-call filter (strict-allowlist-v1) for this architecture and profile digest, so the run was refused and its exit status is not reported as the workload\'s.', 'Run secvelope setup again to rebuild the kernel launcher; the runtime kernel must support seccomp filters on x86_64 or aarch64.']],
]) };
