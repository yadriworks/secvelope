// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Enterprise Audit Evidence (ENT-2, ENT-16):
// - External / read-only signing key directory isolation (SECVELOPE_KEY_DIR / --key-dir)
// - Key rotation with cryptographic old->new continuity records (secvelope keys rotate)
// - Signed self-contained evidence export bundles (secvelope export --signed)
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { receipts } = require('@yadriworks/secvelope-core');

const SIGNED_EXPORT_SCHEMA = 'secvelope.signed-export.v1';
const CONTINUITY_FILE = 'key-continuity.json';

function failure(code, message) {
  const err = new Error(message || code);
  err.code = code;
  if (message) err.publicMessage = message;
  return err;
}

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

function resolveKeyDir({ keyDir = null, env = process.env } = {}) {
  const envMap = new Map(Object.entries(env || {}));
  const raw = (typeof keyDir === 'string' && keyDir.trim()) || envMap.get('SECVELOPE_KEY_DIR') || '';
  return raw ? path.resolve(raw) : null;
}

// Inspects an external signing key directory (e.g., root-owned /etc/secvelope/keys with 0555/0400)
// and verifies it is isolated from agent write access when readOnly is expected.
function loadExternalSigningKey(keyDir) {
  const dir = path.resolve(keyDir);
  let dirStat;
  try { dirStat = fs.statSync(dir); } catch { throw failure('KEY_DIR_NOT_FOUND', `Key directory not found: ${dir}`); }
  if (!dirStat.isDirectory()) throw failure('KEY_DIR_INVALID', `Not a directory: ${dir}`);
  const privFile = path.join(dir, 'ed25519-private.pem');
  const pubFile = path.join(dir, 'ed25519-public.pem');
  if (!fs.existsSync(privFile)) throw failure('KEY_DIR_MISSING_PRIVATE', `Missing ed25519-private.pem in ${dir}`);
  const privatePem = fs.readFileSync(privFile, 'utf8');
  const privateKey = crypto.createPrivateKey(privatePem);
  const publicKey = fs.existsSync(pubFile) ? crypto.createPublicKey(fs.readFileSync(pubFile, 'utf8')) : crypto.createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
  const keyId = sha256Hex(publicKeyPem).slice(0, 16);
  let writableByCurrentUser = false;
  try { fs.accessSync(dir, fs.constants.W_OK); writableByCurrentUser = true; } catch { writableByCurrentUser = false; }
  return {
    keyDir: dir,
    keyId,
    privateKey,
    publicKeyPem,
    isolatedReadOnly: !writableByCurrentUser,
    dirMode: dirStat.mode & 0o777,
  };
}

function readLatestGenerationKey(storeDir) {
  const keysRoot = path.join(storeDir, 'keys');
  if (!fs.existsSync(keysRoot)) throw failure('RECEIPT_KEYS_MISSING', 'Receipt signing keys directory not found.');
  const gens = fs.readdirSync(keysRoot)
    .map(name => /^generation-(\d+)$/.exec(name))
    .filter(Boolean)
    .map(m => Number(m[1]))
    .sort((a, b) => a - b);
  if (!gens.length) throw failure('RECEIPT_KEYS_MISSING', 'No key generations found.');
  const latest = gens.at(-1);
  const genDir = path.join(keysRoot, `generation-${latest}`);
  const privateKey = crypto.createPrivateKey(fs.readFileSync(path.join(genDir, 'ed25519-private.pem'), 'utf8'));
  const publicKeyPem = fs.readFileSync(path.join(genDir, 'ed25519-public.pem'), 'utf8');
  const keyId = sha256Hex(publicKeyPem).slice(0, 16);
  return { generation: latest, keyId, privateKey, publicKeyPem };
}

function readContinuityChain(stateDir) {
  const file = path.join(stateDir, CONTINUITY_FILE);
  if (!fs.existsSync(file)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return Array.isArray(parsed) ? parsed : [];
  } catch { return []; }
}

function writeContinuityChain(stateDir, chain) {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(stateDir, CONTINUITY_FILE), JSON.stringify(chain, null, 2) + '\n', { mode: 0o600 });
}

// Rotates the project's receipt signing key via @yadriworks/secvelope-core and appends a
// signed old->new continuity link so offline verifiers validate across key rotations.
async function rotateSigningKeys(loaded) {
  const before = readLatestGenerationKey(loaded.storeDir);
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  const rotatedAuthority = await receipts.keys.rotate(authority);
  const after = readLatestGenerationKey(loaded.storeDir);
  const rotatedAt = new Date().toISOString();
  const linkPayload = {
    schema: 'secvelope.key-continuity.v1',
    streamId: loaded.config.streamId,
    fromGeneration: before.generation,
    toGeneration: after.generation,
    previousKeyId: before.keyId,
    nextKeyId: after.keyId,
    previousPublicKeyPem: before.publicKeyPem,
    nextPublicKeyPem: after.publicKeyPem,
    rotatedAt,
  };
  const signatureByPrevious = crypto.sign(null, Buffer.from(canonicalStringify(linkPayload), 'utf8'), before.privateKey).toString('base64');
  const chain = readContinuityChain(loaded.stateDir);
  chain.push({ ...linkPayload, signatureByPrevious });
  writeContinuityChain(loaded.stateDir, chain);
  return {
    rotated: true,
    streamId: loaded.config.streamId,
    previousGeneration: before.generation,
    currentGeneration: after.generation,
    previousKeyId: before.keyId,
    currentKeyId: after.keyId,
    retainedPublicKeyCount: Array.isArray(rotatedAuthority.publicKeys) ? rotatedAuthority.publicKeys.length : chain.length + 1,
    continuityLinks: chain.length,
    rotatedAt,
  };
}

// Exports all verified receipt segments, retained public keys, continuity chain, and cut
// into a signed self-contained evidence bundle verifiable by secvelope-verify-standalone.cjs.
async function exportSignedEvidence(loaded, { keyDir = null, env = process.env, outPath = null } = {}) {
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  const segments = [];
  let previous = null;
  let totalRecords = 0;
  let latestCut = null;
  for (let index = 1; ; index += 1) {
    const bundleBuf = await receipts.exportSegment(authority, index);
    const report = receipts.verifySegmentBundle(bundleBuf, {
      publicKeys: authority.publicKeys,
      expectedContext: previous ? { streamId: authority.streamId, previous } : { streamId: authority.streamId },
    });
    if (!report.valid || report.chainStatus !== (index === 1 ? 'genesis-verified' : 'anchored-verified')) {
      throw failure('SECVELOPE_RECEIPTS_INVALID', `Segment ${index} failed verification prior to export.`);
    }
    const parsed = JSON.parse(bundleBuf.toString('utf8'));
    segments.push({ index, bundle: parsed, verified: { chainStatus: report.chainStatus, recordCount: report.recordCount } });
    totalRecords += report.recordCount;
    latestCut = report.cut || { tip: report.segment.tip, streamRecordCount: report.segment.streamRecordCount };
    previous = report.segment;
    if (report.segment.latest) break;
  }

  const externalDir = resolveKeyDir({ keyDir, env });
  const signer = externalDir ? loadExternalSigningKey(externalDir) : readLatestGenerationKey(loaded.storeDir);
  const continuity = readContinuityChain(loaded.stateDir);
  const exportedAt = new Date().toISOString();

  const manifest = {
    schema: SIGNED_EXPORT_SCHEMA,
    version: 1,
    streamId: authority.streamId,
    exportedAt,
    segmentCount: segments.length,
    recordCount: totalRecords,
    cut: latestCut,
    publicKeys: authority.publicKeys,
    keyContinuity: continuity,
    segments,
    signerKeyId: signer.keyId,
    signerPublicKeyPem: signer.publicKeyPem,
    keySource: externalDir ? 'external-key-dir' : 'store-generation',
  };

  const manifestBytes = Buffer.from(canonicalStringify(manifest), 'utf8');
  const manifestSha256 = sha256Hex(manifestBytes);
  const signature = crypto.sign(null, manifestBytes, signer.privateKey).toString('base64');

  const signedExport = {
    schema: SIGNED_EXPORT_SCHEMA,
    manifestSha256,
    signature,
    manifest,
  };

  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(signedExport, null, 2) + '\n', { mode: 0o600 });
  }
  return signedExport;
}

module.exports = {
  SIGNED_EXPORT_SCHEMA,
  resolveKeyDir,
  loadExternalSigningKey,
  readContinuityChain,
  rotateSigningKeys,
  exportSignedEvidence,
};
