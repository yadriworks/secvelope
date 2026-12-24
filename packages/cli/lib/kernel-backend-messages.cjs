// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An entry code -> [message, next] here replaces the shared entry for that code in kernel-messages.cjs.
// This file holds data only, so loading the messages never loads the kernel runtime.
// Setup pulls each pinned image from docker.io; a host without that access follows the offline doc.
const OFFLINE = 'On a host without registry access, follow docs/kernel-offline.md in the Secvelope repository.';
module.exports = { OFFLINE, MESSAGES: new Map([
  ['KERNEL_IMAGE_SETUP_FAILED', ['A pinned runtime image could not be pulled. secvelope setup needs access to the registry (docker.io) to pull each image by its digest.',
    `Check network access to docker.io, then run secvelope setup again. ${OFFLINE}`]],
  ['KERNEL_CACHED_IMAGE_REQUIRED', ['The owned runtime image is not present.',
    `Run secvelope setup with network access to the registry (docker.io) to pull the pinned images by digest. ${OFFLINE}`]],
]) };
