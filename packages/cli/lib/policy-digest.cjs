// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The sha256 of a policy after the public core normalizes it, with object keys in a fixed order:
// the same digest the core gate records as policyDigest in every decision receipt.
const { createHash } = require('node:crypto');
const { loadPolicy } = require('@yadriworks/secvelope-core');

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).sort((left, right) => left.at(0) < right.at(0) ? -1 : left.at(0) > right.at(0) ? 1 : 0)
      .map(([key, item]) => [key, canonical(item)]));
  }
  return value;
}

function policyDigest(policy) {
  return createHash('sha256').update(JSON.stringify(canonical(loadPolicy(policy)))).digest('hex');
}

module.exports = Object.freeze({ policyDigest });
