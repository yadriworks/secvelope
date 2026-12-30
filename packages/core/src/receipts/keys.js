// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Explicit owned enrollment, complete generation closure and locked history.
// No public input is read before the one shared descriptor-safe admission.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const backend = require('../store/local-backend');
const metadata = require('./metadata');
const { canonicalJSON } = require('./canonical');
const { admitKeyOptions, admitAuthorityOptions } = require('../gate/input');
const { createChain, snapshotChain, isChainHandle } = require('./chain');
const { createSigner, isSignerHandle, signerKeyId, signerPublicKey } = require('./signer');
const { generateEd25519KeyPair, spkiFingerprint, deriveHmacKeyId, sha256Hex } = require('./crypto-primitives');
const { createStoreHandle, isStoreHandle, storeInfo, createGenerationHandle, isGenerationHandle, generationInfo } = require('./capabilities');
const { isDecisionIdGrammar, isValidTimestamp } = require('./admission');
const { positionOf } = require('./history');
const segments = require('./segments');
const { receiptError, RECEIPT_ERROR_CODES } = require('./errors');
const ERROR_CODES = new Set(RECEIPT_ERROR_CODES);
const MAX_GENERATIONS = 16;
const IntrinsicDate = Date;
const intrinsicNow = Date.now;
const intrinsicISOString = Date.prototype.toISOString;
const GENERATION_FILES = ['manifest.json', 'ed25519-private.pem', 'ed25519-public.pem', 'hmac.bin'];
function fail(code = 'RECEIPT_RECOVERY_REQUIRED') { throw receiptError(code); }
function safe(error) { if (error && ERROR_CODES.has(error.code)) throw receiptError(error.code); fail('RECEIPT_STORAGE_UNAVAILABLE'); }
function keysDir(root) { return path.join(root, 'keys'); }
function generationDir(root, generation) { return path.join(keysDir(root), `generation-${generation}`); }
function rootIdentity(root) { const stat = backend.directoryStat(root); return Object.freeze({ dev: stat.dev, ino: stat.ino }); }
function sameIdentity(a, b) { return a.dev === b.dev && a.ino === b.ino; }
function writeGenerationMaterial(root, streamId, generation, material, retained, retires) {
  backend.assertOwned(root);
  const dir = generationDir(root, generation);
  fs.mkdirSync(dir, { mode: 0o700 });
  const privatePem = Buffer.from(material.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const publicPem = Buffer.from(material.publicKey.export({ type: 'spki', format: 'pem' }));
  const built = metadata.buildManifest(streamId, generation,
    { keyId: spkiFingerprint(material.publicKey), publicSha256: sha256Hex(publicPem), privateSha256: sha256Hex(privatePem) },
    { keyId: deriveHmacKeyId(material.hmacSecret, 2), secretSha256: sha256Hex(material.hmacSecret) }, retained, retires);
  backend.writeFileExclusive(path.join(dir, 'ed25519-private.pem'), privatePem);
  backend.writeFileExclusive(path.join(dir, 'ed25519-public.pem'), publicPem);
  backend.writeFileExclusive(path.join(dir, 'hmac.bin'), material.hmacSecret);
  backend.writeFileExclusive(path.join(dir, 'manifest.json'), built.bytes);
  backend.fsyncDir(dir); backend.fsyncDir(keysDir(root));
  return { manifest: built.value, manifestBytes: built.bytes, ...material };
}
function readGenerationMaterial(root, streamId, generation) {
  const dir = generationDir(root, generation);
  const names = backend.boundedReaddirNames(dir, backend.GENERATION_CAP);
  if (names.length !== 4 || names.some(name => !GENERATION_FILES.includes(name))) fail();
  const manifestBytes = backend.readFileStrict(path.join(dir, 'manifest.json'), metadata.METADATA_MAX_BYTES);
  const manifest = manifestBytes && metadata.parseManifest(manifestBytes);
  if (!manifest || manifest.streamId !== streamId || manifest.generation !== generation) fail();
  const privatePem = backend.readFileStrict(path.join(dir, 'ed25519-private.pem'), 16384);
  const publicPem = backend.readFileStrict(path.join(dir, 'ed25519-public.pem'), 16384);
  const hmacSecret = backend.readFileStrict(path.join(dir, 'hmac.bin'), 32);
  if (!privatePem || !publicPem || !hmacSecret || hmacSecret.length !== 32 || sha256Hex(privatePem) !== manifest.signer.privateSha256 || sha256Hex(publicPem) !== manifest.signer.publicSha256 || sha256Hex(hmacSecret) !== manifest.chain.secretSha256 || deriveHmacKeyId(hmacSecret, manifest.version) !== manifest.chain.keyId) fail();
  let privateKey, publicKey;
  try {
    privateKey = crypto.createPrivateKey({ key: privatePem, format: 'pem', type: 'pkcs8' });
    publicKey = crypto.createPublicKey({ key: publicPem, format: 'pem', type: 'spki' });
    if (privateKey.asymmetricKeyType !== 'ed25519' || publicKey.asymmetricKeyType !== 'ed25519') fail();
    // Canonical owned PEM and private/public pair coherence are both mandatory.
    if (!Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).equals(privatePem) || !Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })).equals(publicPem) || spkiFingerprint(publicKey) !== manifest.signer.keyId || !crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).equals(publicKey.export({ type: 'spki', format: 'der' }))) fail();
  } catch (_) { fail(); }
  return { manifest, manifestBytes, privateKey, publicKey, hmacSecret };
}
function retainedFor(materials) {
  return {
    signers: materials.map(item => ({ keyId: item.manifest.signer.keyId, sourceGeneration: item.manifest.generation, publicSha256: item.manifest.signer.publicSha256 })),
    chains: materials.map(item => ({ keyId: item.manifest.chain.keyId, sourceGeneration: item.manifest.generation, secretSha256: item.manifest.chain.secretSha256 })),
  };
}
// A generation whose successor manifest is version 2 is published with that
// manifest's retirement {at, tip}. A successor written as version 1 (a store
// rotated before retirements were recorded) leaves the entry unmarked.
function publicDocument(materials) {
  const entries = materials.map((material, index) => {
    const jwk = material.publicKey.export({ format: 'jwk' });
    const entry = { kty: 'OKP', crv: 'Ed25519', x: jwk.x, kid: material.manifest.signer.keyId, use: 'sig' };
    const successor = materials.at(index + 1);
    if (successor && successor.manifest.version === 2) {
      const { at, tip } = successor.manifest.retires;
      entry.retired = Object.freeze({ at, tip: tip === null ? null : Object.freeze({ ...tip }) });
    }
    return Object.freeze(entry);
  }).reverse();
  return Object.freeze({ keys: Object.freeze(entries) });
}
function buildPublicKeysDocument(root, streamId, manifest) {
  const materials = [];
  for (let generation = 1; generation <= manifest.generation; generation += 1) materials.push(readGenerationMaterial(root, streamId, generation));
  return publicDocument(materials);
}
function chainFor(materials) {
  const active = materials.at(-1);
  const chain = createChain();
  const retiredKeys = Object.fromEntries(materials.slice(0, -1).map(item => [item.manifest.chain.keyId, item.hmacSecret]));
  chain.configure({ hashChainSecret: active.hmacSecret, keyId: active.manifest.chain.keyId, retiredKeys });
  return chain;
}
function sameChain(actual, expected) {
  if (!actual || !expected || actual.active.keyId !== expected.active.keyId || !actual.active.secret.equals(expected.active.secret) || actual.retired.size !== expected.retired.size) return false;
  for (const [id, secret] of expected.retired) { const other = actual.retired.get(id); if (!other || !secret.equals(other)) return false; }
  return true;
}
function buildAuthority(root, streamId, state, materials) {
  const active = materials.at(-1), identity = rootIdentity(root);
  const chain = chainFor(materials), signer = createSigner(active);
  const publicKeys = publicDocument(materials);
  const materialBinding = Object.freeze({ rootIdentity: identity, chainSnapshot: snapshotChain(chain), signerKeyId: signerKeyId(signer), publicKeys });
  const store = createStoreHandle(root, identity, streamId, state.activeGeneration, state.generationManifestSha256);
  const generationBinding = createGenerationHandle(root, streamId, state.activeGeneration, state.generationManifestSha256, materialBinding);
  return Object.freeze({ store, generationBinding, chain, signer, publicKeys, streamId });
}
// `readOnly: true` is for receipts/reader.js alone: the same reads and checks
// without the writer lock (so no lock directory is required either). It
// writes nothing; its caller retries a read that raced a writer.
function loadStoreSnapshot(root, streamId, { headless = false, readOnly = false } = {}, cache) {
  const unlocked = readOnly === true;
  if (!unlocked) backend.assertOwned(root);
  backend.validateRootDirectory(root);
  const rootNames = backend.inspectRootInventory(root);
  if (!['receipts', 'keys', 'stream-state.json', ...(unlocked ? [] : ['.receipt-writer.lock'])].every(name => rootNames.includes(name))) fail();
  const stateBytes = backend.readFileStrict(path.join(root, 'stream-state.json'), metadata.STATE_MAX_BYTES);
  const state = stateBytes && metadata.parseStreamState(stateBytes);
  if (!state || state.streamId !== streamId) fail();
  const names = backend.boundedReaddirNames(keysDir(root), backend.KEYS_CAP);
  if (names.length !== state.activeGeneration) fail();
  const materials = [];
  for (let generation = 1; generation <= state.activeGeneration; generation += 1) {
    if (!names.includes(`generation-${generation}`)) fail();
    const item = readGenerationMaterial(root, streamId, generation);
    if (canonicalJSON(item.manifest.retained) !== canonicalJSON(retainedFor(materials))) fail();
    // Manifest versions never decrease: no version-1 generation after a version-2 one.
    if (materials.length && item.manifest.version < materials.at(-1).manifest.version) fail();
    materials.push(item);
  }
  const material = materials.at(-1);
  if (sha256Hex(material.manifestBytes) !== state.generationManifestSha256) fail();
  const authority = buildAuthority(root, streamId, state, materials);
  const generations = new Map(materials.map(item => [item.manifest.generation, { hmacKeyId: item.manifest.chain.keyId, signingKeyId: item.manifest.signer.keyId }]));
  if (headless) return { state, authority, generations, rootNames };
  const { files, history, head } = segments.loadHead(root, streamId, { rootNames, state, publicKeys: authority.publicKeys, chainSnapshot: snapshotChain(authority.chain), generations, ...(unlocked ? { readOnly: true } : {}) }, cache);
  return { state, stateBytes, material, materials, files, history, head, authority, generations };
}
function verifyCoherentStore(root, streamId) { return loadStoreSnapshot(root, streamId).authority; }
function validateAuthorityOptions(raw) {
  const admitted = admitAuthorityOptions(raw);
  if (!admitted.ok) fail('RECEIPT_INPUT_INVALID');
  const options = admitted.value;
  if (!isStoreHandle(options.store) || !isGenerationHandle(options.generationBinding) || !isChainHandle(options.chain) || !isSignerHandle(options.signer) || !isDecisionIdGrammar(options.streamId)) fail('RECEIPT_INPUT_INVALID');
  const gen = generationInfo(options.generationBinding), store = storeInfo(options.store), expected = gen.materialBinding;
  if (!expected || gen.root !== store.root || gen.streamId !== options.streamId || store.streamId !== gen.streamId || store.generation !== gen.generation || store.manifestSha256 !== gen.manifestSha256 || !sameIdentity(store.rootIdentity, expected.rootIdentity)) fail('RECEIPT_KEY_INCOHERENT');
  const chainSnapshot = snapshotChain(options.chain), signingId = signerKeyId(options.signer);
  if (!sameChain(chainSnapshot, expected.chainSnapshot) || signingId !== expected.signerKeyId || spkiFingerprint(signerPublicKey(options.signer)) !== expected.signerKeyId || canonicalJSON(options.publicKeys) !== canonicalJSON(expected.publicKeys)) fail('RECEIPT_KEY_INCOHERENT');
  return Object.freeze({ root: gen.root, rootIdentity: expected.rootIdentity, streamId: gen.streamId, generation: gen.generation, manifestSha256: gen.manifestSha256, chainSnapshot, signerHandle: options.signer, signerKeyId: signingId, publicKeys: options.publicKeys });
}
// `cache` is optional: a caller that keeps the same cache object across
// repeated calls (see segments.loadHead) skips redundant open-segment
// reverification once nothing has changed on disk. Omitting it (every
// existing caller before this) reverifies in full every time, as before.
function assertFreshAuthority(bound, cache) {
  backend.assertOwned(bound.root);
  if (!sameIdentity(rootIdentity(bound.root), bound.rootIdentity)) fail('RECEIPT_KEY_INCOHERENT');
  const fresh = loadStoreSnapshot(bound.root, bound.streamId, {}, cache);
  if (fresh.state.activeGeneration !== bound.generation || fresh.state.generationManifestSha256 !== bound.manifestSha256 || fresh.material.manifest.signer.keyId !== bound.signerKeyId || !sameChain(snapshotChain(fresh.authority.chain), bound.chainSnapshot) || canonicalJSON(fresh.authority.publicKeys) !== canonicalJSON(bound.publicKeys)) fail('RECEIPT_KEY_INCOHERENT');
  return fresh;
}
function syncStore(bound, fresh) {
  backend.assertOwned(bound.root);
  // Resync the open segment, the last seal and every retained key generation.
  // Sealed segments were resynced before their seal was written.
  for (const file of fresh.files) backend.fsyncRetainedDependency(bound.root, file.key, fresh.head.openIndex);
  for (const material of fresh.materials) {
    const dir = generationDir(bound.root, material.manifest.generation);
    for (const name of GENERATION_FILES) backend.fsyncFile(path.join(dir, name), metadata.METADATA_MAX_BYTES);
    backend.fsyncDir(dir);
  }
  backend.fsyncFile(path.join(bound.root, 'stream-state.json'), metadata.STATE_MAX_BYTES);
  if (fresh.head.segmented) { backend.fsyncSealFile(bound.root, fresh.head.sealCount, segments.SEAL_MAX_BYTES); backend.fsyncDir(backend.segmentsDir(bound.root)); }
  backend.fsyncDir(keysDir(bound.root)); backend.fsyncDir(backend.receiptsDir(bound.root)); backend.fsyncDir(bound.root);
}
function markStarted(bound, fresh) {
  backend.assertOwned(bound.root);
  if (fresh.state.started) return;
  const next = metadata.buildStreamState(bound.streamId, true, bound.generation, bound.manifestSha256);
  backend.atomicReplace(bound.root, path.join(bound.root, 'stream-state.json'), next.bytes);
  fresh.state = next.value; fresh.stateBytes = next.bytes;
}
function admittedKeyOptions(raw) {
  const admitted = admitKeyOptions(raw);
  if (!admitted.ok || !isDecisionIdGrammar(admitted.value.streamId)) fail('RECEIPT_INPUT_INVALID');
  backend.validateRootDirectory(admitted.value.root);
  return admitted.value;
}
function performFreshEnrollment(root, streamId) {
  fs.mkdirSync(keysDir(root), { mode: 0o700 }); backend.fsyncDir(root);
  const transition = metadata.buildTransition(streamId, 0, 1, null);
  backend.writeFileExclusive(path.join(keysDir(root), 'transition.json'), transition.bytes); backend.fsyncDir(keysDir(root));
  backend.ensureReceiptsDir(root);
  const pair = generateEd25519KeyPair();
  const material = writeGenerationMaterial(root, streamId, 1, { ...pair, hmacSecret: crypto.randomBytes(32) }, { signers: [], chains: [] }, null);
  const state = metadata.buildStreamState(streamId, false, 1, sha256Hex(material.manifestBytes));
  backend.atomicReplace(root, path.join(root, 'stream-state.json'), state.bytes);
  fs.unlinkSync(path.join(keysDir(root), 'transition.json')); backend.fsyncDir(keysDir(root)); backend.fsyncDir(root);
  return verifyCoherentStore(root, streamId);
}
async function enroll(raw) {
  const options = admittedKeyOptions(raw);
  const lock = await backend.acquireLock(options.root);
  try {
    const names = backend.inspectRootInventory(options.root).filter(name => name !== '.receipt-writer.lock');
    if (!names.length) return performFreshEnrollment(options.root, options.streamId);
    const fresh = loadStoreSnapshot(options.root, options.streamId);
    syncStore(validateAuthorityOptions(fresh.authority), fresh);
    return fresh.authority;
  } catch (error) { safe(error); }
  finally { lock.release(); }
}
async function open(raw) {
  const options = admittedKeyOptions(raw);
  const lock = await backend.acquireLock(options.root);
  try {
    const fresh = loadStoreSnapshot(options.root, options.streamId);
    syncStore(validateAuthorityOptions(fresh.authority), fresh);
    return fresh.authority;
  } catch (error) { safe(error); }
  finally { lock.release(); }
}
// The outgoing signer key, the time, and the stream tip under the lock: the last
// open-segment row, else the last sealed tip, else null for an empty stream.
function retirementOf(bound, fresh) {
  const at = intrinsicISOString.call(new IntrinsicDate(intrinsicNow()));
  if (!isValidTimestamp(at)) fail('RECEIPT_STORAGE_UNAVAILABLE');
  const last = fresh.history.rows.at(-1), sealed = fresh.head.tip;
  const tip = last ? positionOf(last)
    : sealed ? { fileKey: sealed.fileKey, ordinal: sealed.ordinal, eventId: sealed.event.eventId, hash: sealed.event.hash } : null;
  return { keyId: bound.signerKeyId, at, tip };
}
async function rotate(raw) {
  const bound = validateAuthorityOptions(raw);
  const lock = await backend.acquireLock(bound.root);
  try {
    const fresh = assertFreshAuthority(bound);
    if (fresh.materials.length >= MAX_GENERATIONS) fail('RECEIPT_LIMIT_EXCEEDED');
    syncStore(bound, fresh);
    const nextGeneration = bound.generation + 1;
    const transition = metadata.buildTransition(bound.streamId, bound.generation, nextGeneration, sha256Hex(fresh.stateBytes));
    backend.writeFileExclusive(path.join(keysDir(bound.root), 'transition.json'), transition.bytes); backend.fsyncDir(keysDir(bound.root));
    const pair = generateEd25519KeyPair();
    const material = writeGenerationMaterial(bound.root, bound.streamId, nextGeneration, { ...pair, hmacSecret: crypto.randomBytes(32) }, retainedFor(fresh.materials), retirementOf(bound, fresh));
    const state = metadata.buildStreamState(bound.streamId, fresh.state.started, nextGeneration, sha256Hex(material.manifestBytes));
    backend.atomicReplace(bound.root, path.join(bound.root, 'stream-state.json'), state.bytes);
    fs.unlinkSync(path.join(keysDir(bound.root), 'transition.json')); backend.fsyncDir(keysDir(bound.root)); backend.fsyncDir(bound.root);
    return verifyCoherentStore(bound.root, bound.streamId);
  } catch (error) { safe(error); }
  finally { lock.release(); }
}
module.exports = { admittedKeyOptions, enroll, open, rotate, validateAuthorityOptions, assertFreshAuthority, syncStore, markStarted,
  readGenerationMaterial, verifyCoherentStore, loadStoreSnapshot, keysDir, generationDir, buildPublicKeysDocument };
