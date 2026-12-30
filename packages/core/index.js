// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { loadPolicy } = require('./src/policy/load');
const { validatePolicy } = require('./src/policy/schema');
const { canonicalPath } = require('./src/policy/canonical-path');
const glob = Object.freeze(require('./src/policy/glob'));
const { createGate } = require('./src/gate/evaluate');
const { analyzeBash } = require('./src/gate/bash');
const receipts = require('./src/receipts');
const { HARD_MINIMUM, PROTECTED_TOKENS, projectEntries, isUnchecked } = require('./src/gate/self-protection');
// The built-in self-protection set every gate adds, for the kernel compiler
// and the policy checks of the CLI (frozen: the same list the gate reads),
// and isUnchecked: whether a reason code is a call the gate could not check,
// which audit, shadow and dry-run record as a would-deny ("ran unchecked").
const selfProtection = Object.freeze({ HARD_MINIMUM, PROTECTED_TOKENS, projectEntries, isUnchecked });
module.exports = Object.freeze({ loadPolicy, validatePolicy, canonicalPath, glob, createGate, receipts, selfProtection, analyzeBash });
