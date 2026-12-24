// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An entry code -> [message, next] here replaces the shared entry for that code in kernel-messages.cjs.
// This file holds data only, so loading the messages never loads the kernel runtime.
module.exports = { MESSAGES: new Map([
  ['KERNEL_SECCOMP_PROFILE_INVALID', ['The packaged system-call filter profile (lib/seccomp-profile.json) is missing, unreadable or allows a call it must refuse, so no run was started.', 'Reinstall Secvelope so the profile matches the release, then run secvelope setup again.']],
  ['KERNEL_SECCOMP_PROFILE_CHANGED', ['The system-call filter profile copied for this run changed before the container started, so the run was refused.', 'Run secvelope setup again; if it repeats, check what else writes under ~/.secvelope/native.']],
]) };
