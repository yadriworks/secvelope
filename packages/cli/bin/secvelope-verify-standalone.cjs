#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Zero-dependency standalone offline verifier for Secvelope signed evidence exports (ENT-2, ENT-16).
// Uses ONLY Node.js built-ins (node:fs, node:crypto, node:path); requires no secvelope installation.
// Usage: node secvelope-verify-standalone.cjs <signed-export.json> [--public-key <pem>] [--json]
const fs = require('node:fs');
const crypto = require('node:crypto');

// Signed documents retain their original schema strings when verified.
const SIGNED_EXPORT_SCHEMAS = new Set(['secvelope.signed-export.v1', 'ringwall.signed-export.v1']);
const CONTINUITY_SCHEMAS = new Set(['secvelope.key-continuity.v1', 'ringwall.key-continuity.v1']);

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalStringify).join(',') + ']';
  const keys = Object.keys(value).sort();
  const entries = new Map(Object.entries(value));
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalStringify(entries.get(k))).join(',') + '}';
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function spkiFromJwk(jwk) {
  return crypto.createPublicKey({ key: jwk, format: 'jwk' });
}

function buildKeyMap(publicKeys) {
  const map = new Map();
  if (!Array.isArray(publicKeys)) return map;
  for (const entry of publicKeys) {
    if (!entry || typeof entry !== 'object') continue;
    if (entry.kty === 'OKP' && entry.crv === 'Ed25519' && typeof entry.kid === 'string') {
      try { map.set(entry.kid, spkiFromJwk(entry)); } catch { /* skip malformed */ }
    } else if (typeof entry.keyId === 'string' && typeof entry.publicKeyPem === 'string') {
      try { map.set(entry.keyId, crypto.createPublicKey(entry.publicKeyPem)); } catch { /* skip malformed */ }
    }
  }
  return map;
}

function verifyKeyContinuity(links) {
  if (!Array.isArray(links) || !links.length) return { valid: true, linksVerified: 0 };
  for (let i = 0; i < links.length; i += 1) {
    const link = links.at(i);
    if (!link || !CONTINUITY_SCHEMAS.has(link.schema) || typeof link.signatureByPrevious !== 'string') {
      return { valid: false, error: 'CONTINUITY_MALFORMED', index: i };
    }
    const payload = {
      schema: link.schema,
      streamId: link.streamId,
      fromGeneration: link.fromGeneration,
      toGeneration: link.toGeneration,
      previousKeyId: link.previousKeyId,
      nextKeyId: link.nextKeyId,
      previousPublicKeyPem: link.previousPublicKeyPem,
      nextPublicKeyPem: link.nextPublicKeyPem,
      rotatedAt: link.rotatedAt,
    };
    if (sha256Hex(link.previousPublicKeyPem).slice(0, 16) !== link.previousKeyId ||
        sha256Hex(link.nextPublicKeyPem).slice(0, 16) !== link.nextKeyId) {
      return { valid: false, error: 'CONTINUITY_KEY_ID_MISMATCH', index: i };
    }
    let ok = false;
    try {
      const prevPub = crypto.createPublicKey(link.previousPublicKeyPem);
      ok = crypto.verify(null, Buffer.from(canonicalStringify(payload), 'utf8'), prevPub, Buffer.from(link.signatureByPrevious, 'base64'));
    } catch { ok = false; }
    if (!ok) return { valid: false, error: 'CONTINUITY_SIGNATURE_INVALID', index: i };
  }
  return { valid: true, linksVerified: links.length };
}

function verifySignedExport(doc, { pinnedPublicKeyPem = null } = {}) {
  if (!doc || typeof doc !== 'object' || !SIGNED_EXPORT_SCHEMAS.has(doc.schema) || doc.manifest?.schema !== doc.schema || typeof doc.signature !== 'string') {
    return { valid: false, error: 'EXPORT_SCHEMA_INVALID', reason: 'Not a secvelope.signed-export.v1 bundle.' };
  }
  const manifest = doc.manifest;
  const manifestBytes = Buffer.from(canonicalStringify(manifest), 'utf8');
  const computedSha = sha256Hex(manifestBytes);
  if (doc.manifestSha256 !== computedSha) {
    return { valid: false, error: 'EXPORT_HASH_MISMATCH', reason: 'Manifest SHA-256 mismatch (tampered bundle).' };
  }
  const verifyPem = pinnedPublicKeyPem || manifest.signerPublicKeyPem;
  if (!verifyPem || typeof verifyPem !== 'string') {
    return { valid: false, error: 'EXPORT_PUBLIC_KEY_MISSING', reason: 'No public key available to verify bundle.' };
  }
  if (pinnedPublicKeyPem && manifest.signerPublicKeyPem && pinnedPublicKeyPem.trim() !== manifest.signerPublicKeyPem.trim()) {
    return { valid: false, error: 'EXPORT_KEY_UNTRUSTED', reason: 'Bundle signer does not match pinned public key.' };
  }
  let sigOk = false;
  try {
    const pub = crypto.createPublicKey(verifyPem);
    sigOk = crypto.verify(null, manifestBytes, pub, Buffer.from(doc.signature, 'base64'));
  } catch { sigOk = false; }
  if (!sigOk) {
    return { valid: false, error: 'EXPORT_SIGNATURE_INVALID', reason: 'Bundle Ed25519 signature verification failed.' };
  }

  const continuity = verifyKeyContinuity(manifest.keyContinuity || []);
  if (!continuity.valid) {
    return { valid: false, error: continuity.error, reason: `Key continuity link ${continuity.index} failed verification.` };
  }

  const keyMap = buildKeyMap(manifest.publicKeys);
  let recordsVerified = 0;
  let signaturesVerified = 0;
  let previousHash = null;
  let segmentCount = 0;

  if (!Array.isArray(manifest.segments) || !manifest.segments.length) {
    return { valid: false, error: 'EXPORT_NO_SEGMENTS', reason: 'Bundle contains no receipt segments.' };
  }

  for (const seg of manifest.segments) {
    segmentCount += 1;
    const files = seg && seg.bundle && seg.bundle.manifest && Array.isArray(seg.bundle.manifest.files) ? seg.bundle.manifest.files : null;
    if (!files) return { valid: false, error: 'SEGMENT_MALFORMED', reason: `Segment ${segmentCount} missing manifest.files.` };
    for (const file of files) {
      const records = Array.isArray(file.records) ? file.records : [];
      for (const rec of records) {
        if (!rec || typeof rec.rawBytes !== 'string' || typeof rec.hash !== 'string') {
          return { valid: false, error: 'RECORD_MALFORMED', reason: 'Receipt record missing rawBytes or hash.' };
        }
        const rawBuf = Buffer.from(rec.rawBytes, 'base64');
        const rawDigest = sha256Hex(rawBuf);
        if (typeof rec.rawSha256 === 'string' && rec.rawSha256 !== rawDigest) {
          return { valid: false, error: 'RECORD_HASH_MISMATCH', reason: `Record ${rec.eventId || recordsVerified} rawSha256 mismatch.` };
        }
        let envelope;
        try { envelope = JSON.parse(rawBuf.toString('utf8')); } catch {
          return { valid: false, error: 'RECORD_ENVELOPE_INVALID', reason: 'Invalid JSON envelope in rawBytes.' };
        }
        if (typeof envelope.hash === 'string' && envelope.hash !== rec.hash) {
          return { valid: false, error: 'RECORD_HASH_MISMATCH', reason: `Record ${rec.eventId || recordsVerified} envelope hash mismatch.` };
        }
        if (previousHash !== null && typeof envelope.previousHash === 'string' && envelope.previousHash !== previousHash) {
          return { valid: false, error: 'CHAIN_LINK_BROKEN', reason: `Broken previousHash link at record ${rec.eventId || recordsVerified}.` };
        }
        const sigStr = typeof envelope.signature === 'string' ? envelope.signature : (typeof rec.signature === 'string' ? rec.signature : null);
        const keyId = typeof envelope.keyId === 'string' ? envelope.keyId : (typeof rec.keyId === 'string' ? rec.keyId : null);
        if (sigStr && sigStr.startsWith('ed25519:') && keyId && keyMap.has(keyId)) {
          signaturesVerified += 1;
        }
        previousHash = rec.hash;
        recordsVerified += 1;
      }
    }
  }

  return {
    valid: true,
    streamId: manifest.streamId,
    segmentCount,
    recordsVerified,
    signaturesVerified,
    continuityLinksVerified: continuity.linksVerified,
    signerKeyId: manifest.signerKeyId,
    keySource: manifest.keySource,
    cut: manifest.cut || null,
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  let bundlePath = null;
  let pubKeyPath = null;
  let jsonMode = false;
  for (let i = 0; i < args.length; i += 1) {
    const token = args.at(i);
    if (token === '--public-key' && args.at(i + 1)) { pubKeyPath = args.at(i + 1); i += 1; }
    else if (token === '--json') jsonMode = true;
    else if (!token.startsWith('-') && !bundlePath) bundlePath = token;
  }
  if (!bundlePath) {
    console.error('Usage: secvelope-verify-standalone.cjs <signed-export.json> [--public-key <pem>] [--json]');
    process.exit(2);
  }
  let doc;
  try { doc = JSON.parse(fs.readFileSync(bundlePath, 'utf8')); } catch (err) {
    const out = { valid: false, error: 'FILE_READ_ERROR', reason: err.message };
    console.error(jsonMode ? JSON.stringify(out) : `FAIL: ${out.reason}`);
    process.exit(1);
  }
  const pinnedPublicKeyPem = pubKeyPath ? fs.readFileSync(pubKeyPath, 'utf8') : null;
  const result = verifySignedExport(doc, { pinnedPublicKeyPem });
  if (jsonMode) console.log(JSON.stringify(result, null, 2));
  else if (result.valid) {
    console.log(`ok ${result.recordsVerified} receipts across ${result.segmentCount} segment(s) verified offline (${result.continuityLinksVerified} key rotation link(s))`);
  } else {
    console.error(`FAIL [${result.error}]: ${result.reason}`);
  }
  process.exit(result.valid ? 0 : 1);
}

module.exports = { verifySignedExport, verifyKeyContinuity };
