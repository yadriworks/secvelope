// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Closed schemas for the private protected-layout metadata files:
// stream-state.json, keys/generation-N/manifest.json and keys/transition.json.
// All three are canonical JSON plus one trailing LF.
const { canonicalJSON, canonicalBytes } = require('./canonical');
const { admitBoundedJSON } = require('../gate/input');
const admission = require('./admission');
const { isRetirement } = require('./signer');

const STATE_MAX_BYTES = 4096;
const METADATA_MAX_BYTES = 65536;
const LF = Buffer.from('\n', 'utf8');

function toFileBytes(value, maxBytes) {
  const bytes = Buffer.concat([canonicalBytes(value), LF]);
  if (bytes.length > maxBytes) throw Object.assign(new Error('metadata-too-large'), { code: 'RECEIPT_LIMIT_EXCEEDED' });
  return bytes;
}

function parseCanonicalFile(bytes, maxBytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maxBytes) return null;
  if (bytes.at(-1) !== 0x0a) return null;
  const body = bytes.subarray(0, bytes.length - 1);
  if (body.includes(0x0a)) return null;
  let text;
  try { text = body.toString('utf8'); } catch (_) { return null; }
  if (!Buffer.from(text, 'utf8').equals(body)) return null;
  let value;
  try { value = JSON.parse(text); } catch (_) { return null; }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  const admitted = admitBoundedJSON(value, 'metadata');
  if (!admitted.ok) return null;
  if (canonicalJSON(value) !== text) return null;
  return value;
}

// --- stream-state.json -------------------------------------------------
function buildStreamState(streamId, started, activeGeneration, generationManifestSha256) {
  const value = { type: 'ringwall-receipt-stream', version: 1, streamId, started, activeGeneration, generationManifestSha256 };
  return { value, bytes: toFileBytes(value, STATE_MAX_BYTES) };
}
function parseStreamState(bytes) {
  const value = parseCanonicalFile(bytes, STATE_MAX_BYTES);
  if (!value) return null;
  const keys = Object.keys(value).sort();
  if (JSON.stringify(keys) !== JSON.stringify(['activeGeneration', 'generationManifestSha256', 'started', 'streamId', 'type', 'version'])) return null;
  if (value.type !== 'ringwall-receipt-stream' || value.version !== 1) return null;
  if (!admission.isDecisionIdGrammar(value.streamId)) return null;
  if (typeof value.started !== 'boolean') return null;
  if (!Number.isSafeInteger(value.activeGeneration) || value.activeGeneration < 1 || value.activeGeneration > 16) return null;
  if (!admission.isSha256Hex(value.generationManifestSha256)) return null;
  return value;
}

// --- keys/generation-N/manifest.json ------------------------------------
// Every manifest written is version 2: version 1 plus `retires`, which is null
// for generation 1 and otherwise records the signer key the new generation
// retired, when, and the stream tip at that moment ({keyId, at, tip}).
function buildManifest(streamId, generation, signer, chain, retained, retires) {
  const value = {
    type: 'ringwall-receipt-key-generation', version: 2, streamId, generation,
    signer: { keyId: signer.keyId, publicSha256: signer.publicSha256, privateSha256: signer.privateSha256 },
    chain: { keyId: chain.keyId, secretSha256: chain.secretSha256 },
    retained: { signers: retained.signers, chains: retained.chains },
    retires,
  };
  return { value, bytes: toFileBytes(value, METADATA_MAX_BYTES) };
}
function isRetainedSignerEntry(entry) {
  return entry && typeof entry === 'object' && !Array.isArray(entry) &&
    JSON.stringify(Object.keys(entry).sort()) === JSON.stringify(['keyId', 'publicSha256', 'sourceGeneration']) &&
    admission.isOuterKeyId(entry.keyId) && admission.isSha256Hex(entry.publicSha256) &&
    Number.isSafeInteger(entry.sourceGeneration) && entry.sourceGeneration >= 1;
}
function isRetainedChainEntry(entry) {
  return entry && typeof entry === 'object' && !Array.isArray(entry) &&
    JSON.stringify(Object.keys(entry).sort()) === JSON.stringify(['keyId', 'secretSha256', 'sourceGeneration']) &&
    admission.isHmacKeyId(entry.keyId) && admission.isSha256Hex(entry.secretSha256) &&
    Number.isSafeInteger(entry.sourceGeneration) && entry.sourceGeneration >= 1;
}
function retiresValid(value) {
  const retires = value.retires;
  if (value.generation === 1) return retires === null;
  if (!retires || typeof retires !== 'object' || Array.isArray(retires) ||
      JSON.stringify(Object.keys(retires).sort()) !== JSON.stringify(['at', 'keyId', 'tip'])) return false;
  return retires.keyId === value.retained.signers.at(-1).keyId && isRetirement({ at: retires.at, tip: retires.tip });
}
function parseManifest(bytes) {
  const value = parseCanonicalFile(bytes, METADATA_MAX_BYTES);
  if (!value) return null;
  // Version 1 (no `retires`) is parsed exactly as before; version 2 adds `retires`.
  const keys = Object.keys(value).sort();
  if (value.version !== 1 && value.version !== 2) return null;
  const expected = ['chain', 'generation', 'retained', ...(value.version === 2 ? ['retires'] : []), 'signer', 'streamId', 'type', 'version'];
  if (JSON.stringify(keys) !== JSON.stringify(expected)) return null;
  if (value.type !== 'ringwall-receipt-key-generation') return null;
  if (!admission.isDecisionIdGrammar(value.streamId)) return null;
  if (!Number.isSafeInteger(value.generation) || value.generation < 1 || value.generation > 16) return null;
  const signer = value.signer, chain = value.chain, retained = value.retained;
  if (!signer || typeof signer !== 'object' || JSON.stringify(Object.keys(signer).sort()) !== JSON.stringify(['keyId', 'privateSha256', 'publicSha256'])) return null;
  if (!admission.isOuterKeyId(signer.keyId) || !admission.isSha256Hex(signer.publicSha256) || !admission.isSha256Hex(signer.privateSha256)) return null;
  if (!chain || typeof chain !== 'object' || JSON.stringify(Object.keys(chain).sort()) !== JSON.stringify(['keyId', 'secretSha256'])) return null;
  if (!admission.isHmacKeyId(chain.keyId) || !admission.isSha256Hex(chain.secretSha256)) return null;
  if (!retained || typeof retained !== 'object' || JSON.stringify(Object.keys(retained).sort()) !== JSON.stringify(['chains', 'signers'])) return null;
  if (!Array.isArray(retained.signers) || !retained.signers.every(isRetainedSignerEntry)) return null;
  if (!Array.isArray(retained.chains) || !retained.chains.every(isRetainedChainEntry)) return null;
  if (retained.signers.length !== value.generation - 1 || retained.chains.length !== value.generation - 1) return null;
  const signerIds = new Set([signer.keyId]), chainIds = new Set([chain.keyId]);
  for (let index = 0; index < value.generation - 1; index += 1) {
    const oldSigner = retained.signers.at(index), oldChain = retained.chains.at(index);
    if (oldSigner.sourceGeneration !== index + 1 || oldChain.sourceGeneration !== index + 1 || signerIds.has(oldSigner.keyId) || chainIds.has(oldChain.keyId)) return null;
    signerIds.add(oldSigner.keyId); chainIds.add(oldChain.keyId);
  }
  if (value.version === 2 && !retiresValid(value)) return null;
  return value;
}

// --- keys/transition.json ------------------------------------------------
function buildTransition(streamId, fromGeneration, toGeneration, previousStateSha256) {
  const value = { type: 'ringwall-receipt-key-transition', version: 1, streamId, fromGeneration, toGeneration, previousStateSha256 };
  return { value, bytes: toFileBytes(value, METADATA_MAX_BYTES) };
}
function parseTransition(bytes) {
  const value = parseCanonicalFile(bytes, METADATA_MAX_BYTES);
  if (!value) return null;
  const keys = Object.keys(value).sort();
  if (JSON.stringify(keys) !== JSON.stringify(['fromGeneration', 'previousStateSha256', 'streamId', 'toGeneration', 'type', 'version'])) return null;
  if (value.type !== 'ringwall-receipt-key-transition' || value.version !== 1) return null;
  if (!admission.isDecisionIdGrammar(value.streamId)) return null;
  if (!Number.isSafeInteger(value.fromGeneration) || value.fromGeneration < 0) return null;
  if (value.toGeneration !== value.fromGeneration + 1 || value.toGeneration > 16) return null;
  if (value.fromGeneration === 0) { if (value.previousStateSha256 !== null) return null; }
  else if (!admission.isSha256Hex(value.previousStateSha256)) return null;
  return value;
}

module.exports = {
  STATE_MAX_BYTES, METADATA_MAX_BYTES,
  buildStreamState, parseStreamState, buildManifest, parseManifest, buildTransition, parseTransition,
};
