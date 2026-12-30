// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An entry code -> [message, next] here replaces the shared entry for that code in kernel-messages.cjs.
// This file holds data only, so loading the messages never loads the kernel runtime.
module.exports = { MESSAGES: new Map([
  ['KERNEL_POLICY_EXCEPTIONS_UNSUPPORTED', ['The policy lists exact-match exceptions (readExceptions, writeExceptions or bash exceptions), which the kernel cannot apply.',
    'The tool-call gate applies them to agent tool calls. For a kernel run, use a policy without exceptions, or run this workload under the gate instead.']],
]) };
