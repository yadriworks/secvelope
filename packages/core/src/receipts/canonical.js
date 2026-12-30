// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Delegation-only wrapper around the one admitted canonical serializer.
// Receipts never re-implements a second canonicalizer/reflection routine;
// this module only forwards to gate/decision.js after admission.
const { canonicalJSON, sha256Hex } = require('../gate/decision');

function canonicalBytes(value) {
  return Buffer.from(canonicalJSON(value), 'utf8');
}

module.exports = { canonicalJSON, sha256Hex, canonicalBytes };
