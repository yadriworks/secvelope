// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// createChain(): a synchronous private-capability HMAC-key-ring handle with
// exactly one public method, configure(). Authority lives only in this
// module-private WeakMap; a public object with matching-looking fields can
// never forge membership, and a proxy wrapper around a genuine handle is
// rejected because WeakMap lookup uses identity, not duck typing.
const { types } = require('node:util');
const { admitChainConfig } = require('../gate/input');
const { isHmacKeyId } = require('./admission');
const { deriveHmacKeyId } = require('./crypto-primitives');
const { receiptError } = require('./errors');

const CHAIN_STATE = new WeakMap();
const MAX_KEYS = 16;

function configureChain(handle, config) {
  const state = CHAIN_STATE.get(handle);
  if (!state) throw receiptError('RECEIPT_INPUT_INVALID');
  const admitted = admitChainConfig(config);
  if (!admitted.ok) throw receiptError('RECEIPT_INPUT_INVALID');
  const value = admitted.value;
  const keyId = Object.hasOwn(value, 'keyId') ? value.keyId : deriveHmacKeyId(value.hashChainSecret);
  if (!isHmacKeyId(keyId)) throw receiptError('RECEIPT_INPUT_INVALID');
  const retired = new Map();
  if (Object.hasOwn(value, 'retiredKeys')) {
    for (const [id, secret] of Object.entries(value.retiredKeys)) {
      if (!isHmacKeyId(id) || id === keyId) throw receiptError('RECEIPT_INPUT_INVALID');
      retired.set(id, secret);
    }
  }
  if (retired.size + 1 > MAX_KEYS) throw receiptError('RECEIPT_INPUT_INVALID');
  state.active = Object.freeze({ keyId, secret: value.hashChainSecret });
  state.retired = retired;
}

function createChain() {
  const handle = Object.freeze({ configure: config => configureChain(handle, config) });
  CHAIN_STATE.set(handle, { active: null, retired: new Map() });
  return handle;
}

function isChainHandle(value) {
  return typeof value === 'object' && value !== null && !types.isProxy(value) && CHAIN_STATE.has(value);
}

// Internal-only: returns a frozen deep copy of the chain's current material,
// or null if never configured. Used by keys.js/writer.js to capture a
// private snapshot at authority-binding time; later caller reconfiguration
// of the same handle cannot change an already-captured writer's authority.
function snapshotChain(handle) {
  const state = CHAIN_STATE.get(handle);
  if (!state || !state.active) return null;
  const retired = new Map();
  for (const [keyId, secret] of state.retired) retired.set(keyId, Buffer.from(secret));
  return Object.freeze({
    active: Object.freeze({ keyId: state.active.keyId, secret: Buffer.from(state.active.secret) }),
    retired,
  });
}

module.exports = { createChain, isChainHandle, snapshotChain, MAX_KEYS };
