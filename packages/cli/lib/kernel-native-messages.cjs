// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An entry code -> [message, next] here replaces the shared entry for that code in kernel-messages.cjs.
// This file holds data only, so loading the messages never loads the kernel runtime.
module.exports = { MESSAGES: new Map([
  ['KERNEL_SECCOMP_PROFILE_INVALID', ['The packaged system-call filter profile (lib/seccomp-profile.json) is missing, unreadable or allows a call it must refuse, so no run was started.', 'Reinstall Secvelope so the profile matches the release, then run secvelope setup again.']],
  ['KERNEL_SECCOMP_PROFILE_CHANGED', ['The system-call filter profile copied for this run changed before the container started, so the run was refused.', 'Run secvelope setup again; if it repeats, check what else writes under ~/.secvelope/native.']],
  ['KERNEL_BINARY_MANIFEST_MISMATCH', ['The prebuilt kernel launcher does not match the committed manifest (digest, size, source identity or system-call profile), so no run was started.', 'Reinstall Secvelope so the launcher and manifest.json come from the same release.']],
  ['KERNEL_MACOS_HOMEDIR_MOUNT_FORBIDDEN', ['On macOS the kernel runtime shares only the active project and Secvelope\'s run state with its VM, never your home folder itself or the filesystem root, so no run was started.', 'Run from a project directory under your home folder (cd into it, or pass --project DIR).']],
  ['KERNEL_ROOTLESS_RUNTIME_REQUIRED', ['The container runtime inside the Colima VM did not report itself as rootless, so no run was started.', 'Configure rootless nerdctl for the VM user, then run secvelope doctor.']],
  ['KERNEL_REPORT_CHANNEL_UNSUPPORTED', ['The private report pipe for the kernel launcher could not be created on this host, so no run was started.', 'On Linux, keep ~/.secvelope private and owner-only; on macOS, make sure the Colima VM runs rootless nerdctl with a writable /var/tmp. Then run secvelope doctor.']],
  ['KERNEL_NATIVE_RELEASE_ARTIFACT_MISSING', ['This install has no signed, manifest-pinned kernel launcher for this architecture, so no run was started.', 'Install a release that ships it. For local development only, set SECVELOPE_BUILD_NATIVE=1 to build the launcher from source.']],
]) };
