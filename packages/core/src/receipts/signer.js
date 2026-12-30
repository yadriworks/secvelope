// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Public trust admission (SPKI PEM / native JWK / published JWK / JWKS) and
// the internal private-signer capability. Caller KeyObjects are never
// accepted anywhere in this module; internal crypto keys come only from
// admitted copied public JSON/PEM data or fixed owned PKCS#8 material.
const crypto = require('node:crypto');
const { types } = require('node:util');
const { admitBoundedJSON } = require('../gate/input');
const { decodeBase64Url32, decodeStandardBase64 } = require('./codec');
const { spkiFingerprint, spkiDer, ed25519Sign, ed25519Verify } = require('./crypto-primitives');
const { isOuterKeyId, isDayKey, isDecisionIdGrammar, isSha256Hex, isValidTimestamp } = require('./admission');
const { receiptError } = require('./errors');

const MAX_PEM_BYTES = 16384;
const SPKI_PEM_RE = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PUBLIC KEY-----\r?\n?$/;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !types.isProxy(value) && !Array.isArray(value);
}

function publicKeyFromPem(pem) {
  if (typeof pem !== 'string') return null;
  if (Buffer.byteLength(pem, 'utf8') > MAX_PEM_BYTES) return null;
  if (/-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----/.test(pem)) return null;
  const beginCount = (pem.match(/-----BEGIN /g) || []).length;
  const match = SPKI_PEM_RE.exec(pem);
  if (beginCount !== 1 || !match) return null;
  const der = decodeStandardBase64(match.at(1).replace(/\r?\n/g, ''), MAX_PEM_BYTES);
  if (!der) return null;
  let key;
  try { key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' }); }
  catch (_) { return null; }
  if (key.asymmetricKeyType !== 'ed25519') return null;
  if (!spkiDer(key).equals(der)) return null;
  return key;
}

// Bare native Node JWK: exactly {kty:'OKP',crv:'Ed25519',x}.
function publicKeyFromBareJwk(jwk) {
  if (!isPlainObject(jwk)) return null;
  const keys = Object.keys(jwk).sort();
  if (JSON.stringify(keys) !== JSON.stringify(['crv', 'kty', 'x'])) return null;
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') return null;
  const raw = decodeBase64Url32(jwk.x);
  if (!raw) return null;
  let key;
  try { key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' }); }
  catch (_) { return null; }
  if (key.asymmetricKeyType !== 'ed25519') return null;
  return key;
}

function hasExactly(value, fields) {
  return isPlainObject(value) && JSON.stringify(Object.keys(value).sort()) === JSON.stringify(fields);
}

// A closed stream position {fileKey, ordinal, eventId, hash}. The same rules as
// history.positionValid, spelled with admission helpers (history requires this
// module, so this module cannot require history).
const MAX_ORDINAL = 2147483647;
function isStreamPosition(value) {
  return hasExactly(value, ['eventId', 'fileKey', 'hash', 'ordinal']) && isDayKey(value.fileKey) &&
    Number.isSafeInteger(value.ordinal) && value.ordinal >= 0 && value.ordinal < MAX_ORDINAL &&
    isDecisionIdGrammar(value.eventId) && isSha256Hex(value.hash);
}

// A retirement record {at, tip}: when the key was retired and the last stream
// position it may sign (null when the stream was empty at rotation).
function isRetirement(value) {
  return hasExactly(value, ['at', 'tip']) && isValidTimestamp(value.at) && (value.tip === null || isStreamPosition(value.tip));
}

// Published entry: exactly {kty,crv,x,kid,use:'sig'}, or the same plus a
// `retired` record; kid must equal the derived fingerprint of the encoded key.
function publishedEntry(entry) {
  if (!isPlainObject(entry)) return null;
  const retired = Object.hasOwn(entry, 'retired');
  if (!hasExactly(entry, retired ? ['crv', 'kid', 'kty', 'retired', 'use', 'x'] : ['crv', 'kid', 'kty', 'use', 'x'])) return null;
  if (entry.use !== 'sig') return null;
  if (retired && !isRetirement(entry.retired)) return null;
  const key = publicKeyFromBareJwk({ kty: entry.kty, crv: entry.crv, x: entry.x });
  if (!key) return null;
  if (!isOuterKeyId(entry.kid) || entry.kid !== spkiFingerprint(key)) return null;
  return { key, retired: retired ? entry.retired : null };
}

// Retirement records of admitted trust, keyed by the Map admitPublicTrust returns.
const RETIREMENTS = new WeakMap();
function frozenRetirement(value) {
  const tip = value.tip === null ? null : Object.freeze({ fileKey: value.tip.fileKey, ordinal: value.tip.ordinal, eventId: value.tip.eventId, hash: value.tip.hash });
  return Object.freeze({ at: value.at, tip });
}
function retirementOf(trust, keyId) {
  const retired = RETIREMENTS.get(trust);
  return retired && retired.has(keyId) ? retired.get(keyId) : null;
}
// A retired key may sign only positions at or before its retirement tip.
// Day keys compare as strings; (fileKey, ordinal) orders stream positions.
function retirementAllowsPosition(trust, keyId, position) {
  const retired = retirementOf(trust, keyId);
  if (retired === null) return true;
  const tip = retired.tip;
  if (tip === null || !isPlainObject(position)) return false;
  if (position.fileKey < tip.fileKey) return true;
  if (position.fileKey === tip.fileKey && position.ordinal < tip.ordinal) return true;
  return position.fileKey === tip.fileKey && position.ordinal === tip.ordinal &&
    position.eventId === tip.eventId && position.hash === tip.hash;
}
// Day granularity, for material without a stream position.
function retirementAllowsDay(trust, keyId, dayKey) {
  const retired = retirementOf(trust, keyId);
  if (retired === null) return true;
  return retired.tip !== null && typeof dayKey === 'string' && dayKey <= retired.tip.fileKey;
}

// PublicTrust := SPKI PEM string | bare JWK | published JWK | {keys:[published,...]} (1-16).
// Returns a private Map(keyId -> native owned KeyObject) or null.
function admitPublicTrust(raw) {
  const admitted = admitBoundedJSON(raw, 'metadata');
  if (!admitted.ok) return null;
  const value = admitted.value;
  const result = new Map(), retirements = new Map();
  const add = (key, retired = null) => {
    const keyId = spkiFingerprint(key);
    if (result.has(keyId)) return false;
    result.set(keyId, key);
    if (retired !== null) retirements.set(keyId, frozenRetirement(retired));
    return true;
  };
  const admittedTrust = () => { RETIREMENTS.set(result, retirements); return result; };
  if (typeof value === 'string') {
    const key = publicKeyFromPem(value);
    if (!key) return null;
    if (!add(key)) return null;
    return result;
  }
  if (!isPlainObject(value)) return null;
  if (Object.hasOwn(value, 'keys')) {
    const keys = Object.keys(value);
    if (keys.length !== 1) return null;
    if (!Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 16) return null;
    for (const entry of value.keys) {
      const published = publishedEntry(entry);
      if (!published || !add(published.key, published.retired)) return null;
    }
    return admittedTrust();
  }
  const asPublished = publishedEntry(value);
  if (asPublished) { if (!add(asPublished.key, asPublished.retired)) return null; return admittedTrust(); }
  const asBare = publicKeyFromBareJwk(value);
  if (asBare) { if (!add(asBare)) return null; return result; }
  return null;
}

function verifyWithTrust(trustMap, keyId, data, signature) {
  if (!(trustMap instanceof Map) || !trustMap.has(keyId)) return false;
  const key = trustMap.get(keyId);
  return ed25519Verify(key, data, signature);
}

// --- Internal private-signer capability -----------------------------------
const SIGNER_STATE = new WeakMap();

// material: { privateKey: KeyObject, publicKey: KeyObject } already
// constructed from fixed owned PKCS#8/SPKI files by keys.js. Never called
// with caller-supplied key material.
function createSigner(material) {
  if (!material || material.privateKey.type !== 'private' || material.privateKey.asymmetricKeyType !== 'ed25519')
    throw receiptError('RECEIPT_KEY_UNAVAILABLE');
  const keyId = spkiFingerprint(material.publicKey);
  const handle = Object.freeze({ keyId });
  SIGNER_STATE.set(handle, Object.freeze({ privateKey: material.privateKey, publicKey: material.publicKey, keyId }));
  return handle;
}

function isSignerHandle(value) {
  return typeof value === 'object' && value !== null && !types.isProxy(value) && SIGNER_STATE.has(value);
}

function signWithHandle(handle, data) {
  const state = SIGNER_STATE.get(handle);
  if (!state) throw receiptError('RECEIPT_KEY_UNAVAILABLE');
  return ed25519Sign(state.privateKey, data);
}

function signerPublicKey(handle) {
  const state = SIGNER_STATE.get(handle);
  return state ? state.publicKey : null;
}

function signerKeyId(handle) {
  const state = SIGNER_STATE.get(handle);
  return state ? state.keyId : null;
}

function publicKeySpkiPem(key) {
  return key.export({ type: 'spki', format: 'pem' });
}

module.exports = {
  admitPublicTrust, verifyWithTrust, publicKeyFromPem, publicKeyFromBareJwk,
  retirementAllowsPosition, retirementAllowsDay, isRetirement, isStreamPosition,
  createSigner, isSignerHandle, signWithHandle, signerPublicKey, signerKeyId, publicKeySpkiPem, spkiDer,
};
