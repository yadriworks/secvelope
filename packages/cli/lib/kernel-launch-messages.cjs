// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An entry code -> [message, next] here replaces the shared entry for that code in kernel-messages.cjs.
// This file holds data only, so loading the messages never loads the kernel runtime.
module.exports = { MESSAGES: new Map([
  ['KERNEL_USERNS_REQUIRED', ['This run needs more denied-path masks than the container runtime fallback can apply (at most 64), or asks for a mask manifest this backend cannot apply. Nested user namespaces are required for that and are not available here.', 'Reduce the number of denied files and folders, or run on a host that allows nested user namespaces.']],
  ['KERNEL_MASK_INVALID', ['A denied-path mask is not a plain workspace-relative path the kernel can mask safely.', 'Rename the path, or remove it from the denied set.']]
]) };
