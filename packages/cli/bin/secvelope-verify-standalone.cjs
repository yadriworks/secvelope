#!/usr/bin/env node
// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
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
  // Current stores publish a JWK Set. Older exports supplied a bare array.
  const entries = Array.isArray(publicKeys) ? publicKeys : publicKeys?.keys;
  if (!Array.isArray(entries)) return map;
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue;
    if (entry.kty === 'OKP' && entry.crv === 'Ed25519' && typeof entry.kid === 'string') {
      try {
        const key = spkiFromJwk(entry);
        const id = sha256Hex(key.export({ type: 'spki', format: 'der' })).slice(0, 16);
        if (id === entry.kid && (entry.use === undefined || entry.use === 'sig')) map.set(id, key);
      } catch { /* skip malformed */ }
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

const K_TIERS = new Set(['primary-abi6', 'primary-abi4-5', 'degraded-abi3', 'delegated-vm-macos', 'delegated-vm-wsl2']);
const K_BACKENDS = new Set(['linux-native-landlock', 'linux-container-landlock', 'colima-container-landlock', 'wsl2-landlock']);
const K_SIGNALS = new Set(['kernel-native', 'proxy-authoritative', 'none']);
const K_ATTESTED = ['enforcementTier', 'backend', 'landlockAbi', 'handledAccessFs', 'handledAccessNet', 'scoped',
  'seccompProfile', 'seccompProfileSha256', 'launcherBinarySha256', 'rulesetSha256', 'policyDigest',
  'egressMode', 'egressPolicySha256', 'qualified'];
const isHex = (v, n) => typeof v === 'string' && v.length === n && /^[0-9a-f]+$/.test(v);

function abiMatchesTier(tier, abi) {
  if (tier === 'primary-abi6') return abi >= 6;
  if (tier === 'primary-abi4-5') return abi === 4 || abi === 5;
  if (tier === 'degraded-abi3') return abi === 3;
  return true;
}

function kernelEventFault(e) {
  if (e.version !== 1 || (e.eventKind !== 'kernel.launch' && e.eventKind !== 'kernel.exit')) return false;
  if (!isHex(e.runId, 32) || !K_TIERS.has(e.enforcementTier) || !K_BACKENDS.has(e.backend)) return false;
  if (!Number.isSafeInteger(e.landlockAbi) || e.landlockAbi < 3 || !abiMatchesTier(e.enforcementTier, e.landlockAbi)) return false;
  for (const m of [e.handledAccessFs, e.handledAccessNet, e.scoped]) if (typeof m !== 'string' || !/^0x[0-9a-f]{16}$/.test(m)) return false;
  if (typeof e.seccompProfile !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(e.seccompProfile)) return false;
  for (const d of [e.seccompProfileSha256, e.launcherBinarySha256, e.rulesetSha256, e.policyDigest]) if (!isHex(d, 64)) return false;
  if (e.egressMode === 'none' ? e.egressPolicySha256 !== null : !(e.egressMode === 'uds-proxy-allowlist' && isHex(e.egressPolicySha256, 64))) return false;
  if (e.qualified !== false || !Number.isSafeInteger(e.denialCount) || e.denialCount < 0 || !K_SIGNALS.has(e.denialSignal)) return false;
  if (e.eventKind === 'kernel.launch') return e.exitCode === null;
  return Number.isSafeInteger(e.exitCode) && e.exitCode >= 0 && e.exitCode <= 255;
}

// Authenticate the wire envelope using the published receipt key. The signed
// event, not the outer envelope, carries the identity and chain fields.
function checkReceiptRecord(envelope, keyMap, state, record, streamId, previousHash) {
  if (envelope?.type !== 'ringwall-receipt' || envelope.version !== 1 || typeof envelope.eventBytes !== 'string')
    return 'RECORD_ENVELOPE_INVALID';
  let inner;
  try { inner = JSON.parse(Buffer.from(envelope.eventBytes, 'base64').toString('utf8')); }
  catch { return 'RECORD_ENVELOPE_INVALID'; }
  const isKernel = inner?.type === 'secvelope-kernel-event';
  if (!isKernel && inner?.type !== 'ringwall-decision') return 'RECORD_ENVELOPE_INVALID';
  const pub = keyMap.get(envelope.key_id);
  const sig = typeof envelope.signature === 'string' && envelope.signature.startsWith('ed25519:') ? envelope.signature.slice(8) : null;
  const signatureError = isKernel ? 'KERNEL_SIGNATURE_INVALID' : 'RECORD_SIGNATURE_INVALID';
  if (!pub || pub.asymmetricKeyType !== 'ed25519' || !sig) return signatureError;
  const preimage = Buffer.from(canonicalStringify({ type: envelope.type, version: envelope.version, key_id: envelope.key_id, eventBytes: envelope.eventBytes }), 'utf8');
  try {
    if (!crypto.verify(null, preimage, pub, Buffer.from(sig, 'base64'))) return signatureError;
  } catch { return signatureError; }
  if (inner.streamId !== streamId || inner.eventId !== record.eventId || inner.hash !== record.hash) return 'RECORD_HASH_MISMATCH';
  if (inner.previousHash !== (previousHash ?? '0')) return 'CHAIN_LINK_BROKEN';
  return isKernel ? observeVerifiedKernelEvent(state, inner) : null;
}

// Both verifier paths feed this collector in stream order after authentication.
// A segment boundary need not be a run boundary.
function createKernelHistory() {
  return { launches: new Map(), exited: new Set(), exits: 0, denials: 0, tail: null };
}

function observeVerifiedKernelEvent(state, inner) {
  if (inner.type !== 'secvelope-kernel-event' || !kernelEventFault(inner)) return 'KERNEL_ATTESTATION_INVALID';
  if (inner.eventKind === 'kernel.launch') {
    if (state.launches.has(inner.runId)) return 'KERNEL_DUPLICATE_RUN';
    state.launches.set(inner.runId, inner);
    state.tail = inner.runId;
    return null;
  }
  const launch = state.launches.get(inner.runId);
  if (!launch) return 'UNMATCHED_KERNEL_EXIT';
  if (state.exited.has(inner.runId)) return 'KERNEL_DUPLICATE_RUN';
  const actualFields = new Map(Object.entries(inner)), launchFields = new Map(Object.entries(launch));
  for (const name of K_ATTESTED) if (actualFields.get(name) !== launchFields.get(name)) return 'KERNEL_ATTESTATION_MISMATCH';
  state.exited.add(inner.runId);
  state.exits += 1;
  state.denials += inner.denialCount;
  return null;
}

function finishKernelHistory(kernel) {
  let unmatched = 0;
  for (const runId of kernel.launches.keys()) {
    if (kernel.exited.has(runId)) continue;
    // Only a trailing launch may still be running; it is reported, not failed.
    if (runId !== kernel.tail) return { valid: false, error: 'UNMATCHED_KERNEL_LAUNCH', reason: `Kernel launch ${runId} has no kernel.exit.` };
    unmatched += 1;
  }
  if (!kernel.launches.size) return { valid: true, kernel: null };
  const latest = kernel.launches.get(kernel.tail);
  const { runId, backend, landlockAbi, seccompProfileSha256, rulesetSha256 } = latest;
  return { valid: true, kernel: {
    launches: kernel.launches.size, exits: kernel.exits, unmatchedLaunches: unmatched,
    denials: kernel.denials, qualified: false,
    latestLaunch: { runId, backend, landlockAbi, seccompProfileSha256, rulesetSha256 },
    findings: unmatched ? [{ code: 'UNMATCHED_KERNEL_LAUNCH', severity: 'warning', runId }] : []
  } };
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
  const kernel = createKernelHistory();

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
        const fault = checkReceiptRecord(envelope, keyMap, kernel, rec, manifest.streamId, previousHash);
        if (fault) return { valid: false, error: fault, reason: `Receipt check failed at record ${recordsVerified}.` };
        signaturesVerified += 1;
        previousHash = rec.hash;
        recordsVerified += 1;
      }
    }
  }

  const history = finishKernelHistory(kernel);
  if (!history.valid) return history;

  return {
    valid: true,
    kernel: history.kernel,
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
    if (result.kernel) {
      console.log(`kernel: ${result.kernel.launches} launch, ${result.kernel.exits} exit, ${result.kernel.unmatchedLaunches} unmatched, ${result.kernel.denials} denial(s), qualified=false`);
    }
  } else {
    console.error(`FAIL [${result.error}]: ${result.reason}`);
  }
  process.exit(result.valid ? 0 : 1);
}

module.exports = { verifySignedExport, verifyKeyContinuity, createKernelHistory, observeVerifiedKernelEvent, finishKernelHistory };
