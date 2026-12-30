// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Native Ed25519 and HMAC-SHA256 primitives only. No ambient key source, no
// filesystem/network access; callers supply already-validated material.
const crypto = require('node:crypto');
const { receiptError } = require('./errors');

function generateEd25519KeyPair() {
  return crypto.generateKeyPairSync('ed25519');
}

function spkiDer(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' });
}

function pkcs8Der(privateKey) {
  return privateKey.export({ type: 'pkcs8', format: 'der' });
}

function spkiFingerprint(publicKey) {
  return crypto.createHash('sha256').update(spkiDer(publicKey)).digest('hex').slice(0, 16);
}

function ed25519Sign(privateKey, data) {
  return crypto.sign(null, data, privateKey);
}

function ed25519Verify(publicKey, data, signature) {
  try { return crypto.verify(null, data, publicKey, signature); }
  catch (_) { return false; }
}

function hmacSha256(secret, data) {
  return crypto.createHmac('sha256', secret).update(data).digest();
}

// Hash-chain key id: 'k' + HMAC(secret, label)[0:16 hex]. The label is chosen by
// the key-generation manifest version, so a store keeps the id it was created
// with. Version 1 is the legacy label of version-1 key generations, kept
// byte-exact; version 2 is the Secvelope label every new generation uses.
const KEY_ID_LABELS = new Map([
  [1, Buffer.from('736f652d686173682d636861696e2d6b65792d6964', 'hex')], // version-1 manifests: legacy label, byte-exact
  [2, Buffer.from('ringwall-hash-chain-key-id', 'utf8')],
]);
function deriveHmacKeyId(secret, version = 2) {
  const label = KEY_ID_LABELS.get(version);
  if (!label) throw receiptError('RECEIPT_INPUT_INVALID');
  return `k${hmacSha256(secret, label).toString('hex').slice(0, 16)}`;
}

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function randomHex(byteLength) {
  return crypto.randomBytes(byteLength).toString('hex');
}

module.exports = {
  generateEd25519KeyPair, spkiDer, pkcs8Der, spkiFingerprint,
  ed25519Sign, ed25519Verify, hmacSha256, deriveHmacKeyId, sha256Hex, randomHex,
};
