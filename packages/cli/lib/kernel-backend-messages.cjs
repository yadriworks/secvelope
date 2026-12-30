// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An entry code -> [message, next] here replaces the shared entry for that code in kernel-messages.cjs.
// This file holds data only, so loading the messages never loads the kernel runtime.
// Setup pulls each pinned image from docker.io; a host without that access follows the offline doc.
const OFFLINE = 'On a host without registry access, follow docs/kernel-offline.md in the Secvelope repository.';
module.exports = { OFFLINE, MESSAGES: new Map([
  ['KERNEL_VM_MOUNTS_MISMATCH', ['The existing Colima profile does not confirm the required project and read-only state mounts.', 'Check the profile mounts for this project before running secvelope setup again.']],
  ['KERNEL_BACKEND_INVALID', ['The requested kernel backend is not one of native, container or auto.', 'Set --backend or SECVELOPE_BACKEND to native, container or auto, or unset it.']],
  ['KERNEL_BACKEND_UNSUPPORTED', ['The requested kernel backend is not offered on this platform. Processes outside Linux, or outside a virtual machine on macOS and Windows, are never confined by Landlock.', 'On Linux use native or container, on macOS use container or auto (Colima), and on Windows use auto, which delegates to WSL2.']],
  ['KERNEL_BACKEND_UNAVAILABLE', ['The selected kernel backend is not available, so the run was refused and no other backend was substituted.', 'Check that the backend module and its Landlock launcher are present, or choose another backend explicitly with --backend container.']],
  ['KERNEL_USERNS_RESTRICTED', ['This host restricts unprivileged user namespaces (for example the AppArmor setting kernel.apparmor_restrict_unprivileged_userns=1 on Ubuntu 24.04), so the native Landlock backend cannot start.', 'Ask the host owner to allow unprivileged user namespaces for this program, or run with --backend container when a rootless Docker runtime is installed.']],
  ['KERNEL_WSL2_UNAVAILABLE', ['WSL2 is not available for delegation: wsl.exe is missing, no WSL2 distribution answered, or the delegated launcher could not be verified.', 'Install and start WSL2 with a distribution that has a Linux kernel with Landlock ABI 3 or newer, then run again. Windows host processes are never confined.']],
  ['KERNEL_IMAGE_SETUP_FAILED', ['A pinned runtime image could not be pulled. secvelope setup needs access to the registry (docker.io) to pull each image by its digest.',
    `Check network access to docker.io, then run secvelope setup again. ${OFFLINE}`]],
  ['KERNEL_CACHED_IMAGE_REQUIRED', ['The owned runtime image is not present.',
    `Run secvelope setup with network access to the registry (docker.io) to pull the pinned images by digest. ${OFFLINE}`]],
]) };
