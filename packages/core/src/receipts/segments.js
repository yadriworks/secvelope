// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Capacity-bounded stream segments. Segment 1 is receipts/; segment n >= 2 is
// segments/NNNNNN/. A signed seal closes a segment and is chained to the
// previous seal by digest; the receipt chain itself continues unchanged.
const backend = require('../store/local-backend');
const { canonicalJSON, canonicalBytes } = require('./canonical');
const { encodeStandardBase64, decodeStandardBase64 } = require('./codec');
const { sha256Hex } = require('./crypto-primitives');
const { admitPublicTrust, verifyWithTrust, retirementAllowsPosition, signWithHandle } = require('./signer');
const { admitBoundedJSON } = require('../gate/input');
const { isDecisionIdGrammar, isOuterKeyId, isSha256Hex, isValidTimestamp, isDayKey } = require('./admission');
const { inspectFiles, closed, positionValid, positionOf, anchorValid, MAX_RECORDS, MAX_FILES } = require('./history');
const { receiptError } = require('./errors');

const SEGMENT_MAX_RECORDS = 1000;
const SEGMENT_MAX_BYTES = 6815744;
const SEGMENT_MAX_FILES = 31;
const MAX_SEGMENTS = 65535;
const SEAL_MAX_BYTES = 4194304;
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const SEAL_NAME_RE = /^(\d{6})\.seal$/;
const DIR_NAME_RE = /^(\d{6})$/;
const EMPTY = Object.freeze({ report: Object.freeze({ valid: true, hmacVerified: true }), rows: [], totalBytes: 0 });

function fail(code = 'RECEIPT_RECOVERY_REQUIRED') { throw receiptError(code); }

function parseSegmentNames(names) {
  const seals = new Set(), dirs = new Set();
  for (const name of names) {
    const seal = SEAL_NAME_RE.exec(name), dir = DIR_NAME_RE.exec(name);
    if (seal) { const index = Number(seal[1]); if (index < 1 || index > MAX_SEGMENTS) fail(); seals.add(index); }
    else if (dir) { const index = Number(dir[1]); if (index < 2 || index > MAX_SEGMENTS + 1) fail(); dirs.add(index); }
    else fail();
  }
  const sealCount = seals.size;
  for (let index = 1; index <= sealCount; index += 1) if (!seals.has(index)) fail();
  for (let index = 2; index <= sealCount; index += 1) if (!dirs.has(index)) fail();
  for (const index of dirs) if (index > sealCount + 1) fail();
  return { sealCount, openDirPresent: dirs.has(sealCount + 1) };
}

function parseSeal(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 2 || bytes.length > SEAL_MAX_BYTES || bytes.at(-1) !== 0x0a) return null;
  let text, parsed;
  try { text = UTF8.decode(bytes.subarray(0, bytes.length - 1)); parsed = JSON.parse(text); } catch (_) { return null; }
  const admitted = admitBoundedJSON(parsed, 'bundle');
  if (!admitted.ok || canonicalJSON(admitted.value) !== text) return null;
  const value = admitted.value;
  if (!closed(value, ['type', 'version', 'key_id', 'seal', 'signature']) || value.type !== 'ringwall-receipt-seal' ||
      value.version !== 1 || !isOuterKeyId(value.key_id) || typeof value.signature !== 'string' || !value.signature.startsWith('ed25519:')) return null;
  const signature = decodeStandardBase64(value.signature.slice(8), 64);
  if (!signature || signature.length !== 64) return null;
  const seal = value.seal;
  if (!closed(seal, ['type', 'version', 'streamId', 'segment', 'previousSealSha256', 'keyGeneration', 'sealedAt', 'start', 'tip',
    'recordCount', 'streamRecordCount', 'files', 'eventIds']) || seal.type !== 'ringwall-receipt-segment' || seal.version !== 1 ||
      !isDecisionIdGrammar(seal.streamId) || !Number.isSafeInteger(seal.segment) || seal.segment < 1 || seal.segment > MAX_SEGMENTS ||
      (seal.segment === 1 ? seal.previousSealSha256 !== null : !isSha256Hex(seal.previousSealSha256)) ||
      !Number.isSafeInteger(seal.keyGeneration) || seal.keyGeneration < 1 || !isValidTimestamp(seal.sealedAt) ||
      !anchorValid(seal.start, seal.streamId) || (seal.segment === 1) !== (seal.start.previous === null) || !positionValid(seal.tip) ||
      !Number.isSafeInteger(seal.recordCount) || seal.recordCount < 1 || seal.recordCount > MAX_RECORDS ||
      !Number.isSafeInteger(seal.streamRecordCount) || seal.streamRecordCount < seal.recordCount ||
      !Array.isArray(seal.files) || seal.files.length < 1 || seal.files.length > MAX_FILES ||
      !Array.isArray(seal.eventIds) || seal.eventIds.length !== seal.recordCount) return null;
  let previousKey = null, count = 0;
  for (const [index, file] of seal.files.entries()) {
    if (!closed(file, ['key', 'firstOrdinal', 'byteLength', 'sha256', 'recordCount']) || !isDayKey(file.key) ||
        (previousKey !== null && file.key <= previousKey) || !Number.isSafeInteger(file.firstOrdinal) || file.firstOrdinal < 0 ||
        (index > 0 && file.firstOrdinal !== 0) || !Number.isSafeInteger(file.byteLength) || file.byteLength < 1 ||
        !isSha256Hex(file.sha256) || !Number.isSafeInteger(file.recordCount) || file.recordCount < 1) return null;
    previousKey = file.key; count += file.recordCount;
  }
  if (count !== seal.recordCount || seal.start.first.fileKey !== seal.files.at(0).key ||
      seal.start.first.ordinal !== seal.files.at(0).firstOrdinal || seal.tip.fileKey !== previousKey) return null;
  for (let index = 0; index < seal.eventIds.length; index += 1) {
    if (!isDecisionIdGrammar(seal.eventIds.at(index)) || (index > 0 && !(seal.eventIds.at(index - 1) < seal.eventIds.at(index)))) return null;
  }
  return { value, seal, signature, sha256: sha256Hex(bytes), bytes,
    preimage: canonicalBytes({ type: value.type, version: value.version, key_id: value.key_id, seal }) };
}

// previous: undefined (not checked), null (segment 1) or a verified {sha256, seal}.
function sealValid(parsed, context) {
  if (!parsed) return false;
  const seal = parsed.seal;
  if (seal.streamId !== context.streamId || seal.segment !== context.index) return false;
  if (!verifyWithTrust(context.trust, parsed.value.key_id, parsed.preimage, parsed.signature)) return false;
  if (!retirementAllowsPosition(context.trust, parsed.value.key_id, seal.tip)) return false;
  if (context.generations) {
    const generation = context.generations.get(seal.keyGeneration);
    if (!generation || generation.signingKeyId !== parsed.value.key_id) return false;
  }
  if (seal.segment === 1 && seal.streamRecordCount !== seal.recordCount) return false;
  if (context.previous) {
    const previous = context.previous;
    if (seal.previousSealSha256 !== previous.sha256 || canonicalJSON(seal.start.previous) !== canonicalJSON(previous.seal.tip) ||
        seal.streamRecordCount !== previous.seal.streamRecordCount + seal.recordCount) return false;
  }
  return true;
}

function readVerifiedSeal(root, index, context) {
  const bytes = backend.readSealFile(root, index, SEAL_MAX_BYTES);
  if (!bytes) fail();
  const parsed = parseSeal(bytes);
  if (!sealValid(parsed, { ...context, index })) fail();
  return parsed;
}

function rowLike(position) {
  return Object.freeze({ fileKey: position.fileKey, ordinal: position.ordinal, event: Object.freeze({ eventId: position.eventId, hash: position.hash }) });
}

function openFingerprint(files) { return files.map(file => ({ key: file.key, byteLength: file.raw.length, sha256: sha256Hex(file.raw) })); }
function sameFingerprint(a, b) {
  if (!a || a.length !== b.length) return false;
  for (let index = 0; index < a.length; index += 1) {
    const left = a.at(index), right = b.at(index);
    if (left.key !== right.key || left.byteLength !== right.byteLength || left.sha256 !== right.sha256) return false;
  }
  return true;
}

// The bounded head: the last two seals and the complete open segment. A root
// without `segments` follows exactly the original whole-snapshot path (never
// cached: readiness cost for that legacy layout is unchanged by design).
//
// `cache` is optional and additive: every existing caller that omits it gets
// byte-identical full reverification, every time, as before. A caller that
// keeps the same `cache` object across repeated calls (a long-lived writer's
// own commit/check cache) gets its open segment reverified from scratch only
// the first time and whenever it actually changed since. Change detection
// reads the open segment's current bytes regardless (as every call already
// did) and hashes them -- cheap next to Ed25519/HMAC verification -- so a
// tampered or rolled-back byte is still a full-reverify cache miss, never a
// false hit; caching can only skip redundant work, never weaken a check.
// `context.readOnly: true` (receipts/reader.js only) reads the day files
// without the writer lock; every check below is the same either way.
function snapshotReader(context) { return context.readOnly === true ? backend.readSnapshotUnlocked : backend.readSnapshot; }
function loadHead(root, streamId, context, cache) {
  const readSnapshot = snapshotReader(context);
  const owner = { chainSnapshot: context.chainSnapshot, generations: context.generations };
  const options = { publicKeys: context.publicKeys, expectedStreamId: streamId };
  const layout = context.rootNames.includes('segments') ?
    parseSegmentNames(backend.listSegmentNames(root, 2 * MAX_SEGMENTS + 1)) : { sealCount: 0, openDirPresent: false };
  if (layout.sealCount === 0) {
    const files = readSnapshot(root);
    if (context.state.started !== (files.length > 0)) fail();
    const history = files.length ? inspectFiles(files, options, owner) : EMPTY;
    if (!history.report.valid || history.report.hmacVerified !== true) fail();
    return { files, history, head: Object.freeze({ segmented: false, sealCount: 0, openIndex: 1, tip: null, streamRecordCount: 0,
      lastSealSha256: null, previousSealSha256: null }) };
  }
  if (context.state.started !== true) fail();
  const trust = admitPublicTrust(context.publicKeys);
  if (!trust) fail();
  const sealCount = layout.sealCount;
  const previous = sealCount > 1 ? readVerifiedSeal(root, sealCount - 1, { streamId, trust, generations: context.generations }) : null;
  const last = readVerifiedSeal(root, sealCount, { streamId, trust, generations: context.generations, previous });
  const tip = last.seal.tip, openIndex = sealCount + 1;
  const files = layout.openDirPresent ? readSnapshot(root, openIndex) : [];
  if (files.length && files.at(0).key === tip.fileKey) files[0] = { ...files.at(0), firstOrdinal: tip.ordinal + 1 };
  if (cache) {
    const fingerprint = openFingerprint(files), cached = cache.openHead;
    if (cached && cached.sealCount === sealCount && cached.lastSealSha256 === last.sha256 && sameFingerprint(cached.fingerprint, fingerprint))
      return { files, history: cached.history, head: cached.head };
    const history = files.length ? inspectFiles(files, options, { ...owner, continueFrom: tip }) : EMPTY;
    if (!history.report.valid || history.report.hmacVerified !== true) fail();
    const head = Object.freeze({ segmented: true, sealCount, openIndex, tip: rowLike(tip),
      streamRecordCount: last.seal.streamRecordCount, lastSealSha256: last.sha256, previousSealSha256: previous ? previous.sha256 : null });
    cache.openHead = { sealCount, lastSealSha256: last.sha256, fingerprint, history, head };
    return { files, history, head };
  }
  const history = files.length ? inspectFiles(files, options, { ...owner, continueFrom: tip }) : EMPTY;
  if (!history.report.valid || history.report.hmacVerified !== true) fail();
  return { files, history, head: Object.freeze({ segmented: true, sealCount, openIndex, tip: rowLike(tip),
    streamRecordCount: last.seal.streamRecordCount, lastSealSha256: last.sha256, previousSealSha256: previous ? previous.sha256 : null }) };
}

function loadSealedSegment(root, index, context) {
  const trust = admitPublicTrust(context.publicKeys);
  if (!trust) fail();
  const previous = index > 1 ? readVerifiedSeal(root, index - 1, { streamId: context.streamId, trust, generations: context.generations }) : null;
  const parsed = readVerifiedSeal(root, index, { streamId: context.streamId, trust, generations: context.generations, previous });
  const seal = parsed.seal, raw = snapshotReader(context)(root, index);
  if (raw.length !== seal.files.length) fail();
  const files = raw.map((file, position) => {
    const entry = seal.files.at(position);
    if (file.key !== entry.key || file.raw.length !== entry.byteLength || sha256Hex(file.raw) !== entry.sha256) fail();
    return position === 0 && entry.firstOrdinal !== 0 ? { ...file, firstOrdinal: entry.firstOrdinal } : file;
  });
  const owner = { chainSnapshot: context.chainSnapshot, generations: context.generations };
  if (previous) owner.continueFrom = previous.seal.tip;
  const history = inspectFiles(files, { publicKeys: context.publicKeys, expectedStreamId: context.streamId }, owner);
  if (!history.report.valid || history.report.hmacVerified !== true || history.rows.length !== seal.recordCount) fail();
  const counts = new Map();
  for (const row of history.rows) counts.set(row.fileKey, (counts.get(row.fileKey) || 0) + 1);
  if (seal.files.some(entry => counts.get(entry.key) !== entry.recordCount) ||
      canonicalJSON(positionOf(history.rows.at(0))) !== canonicalJSON(seal.start.first) ||
      canonicalJSON(positionOf(history.rows.at(-1))) !== canonicalJSON(seal.tip) ||
      canonicalJSON(history.rows.map(row => row.event.eventId).sort()) !== canonicalJSON(seal.eventIds)) fail();
  return { index, seal, sealBytes: parsed.bytes, sealSha256: parsed.sha256, previousSealBytes: previous ? previous.bytes : null,
    files, rows: history.rows, totalBytes: history.totalBytes };
}

function buildSeal(bound, fresh, sealedAt) {
  const rows = fresh.history.rows, head = fresh.head, counts = new Map();
  for (const row of rows) counts.set(row.fileKey, (counts.get(row.fileKey) || 0) + 1);
  const previous = head.tip ? { fileKey: head.tip.fileKey, ordinal: head.tip.ordinal, eventId: head.tip.event.eventId, hash: head.tip.event.hash } : null;
  const seal = { type: 'ringwall-receipt-segment', version: 1, streamId: bound.streamId, segment: head.sealCount + 1,
    previousSealSha256: head.lastSealSha256, keyGeneration: bound.generation, sealedAt,
    start: { type: 'ringwall-receipt-start-anchor', version: 1, streamId: bound.streamId, first: positionOf(rows.at(0)), previous },
    tip: positionOf(rows.at(-1)), recordCount: rows.length, streamRecordCount: head.streamRecordCount + rows.length,
    files: fresh.files.map(file => ({ key: file.key, firstOrdinal: Object.hasOwn(file, 'firstOrdinal') ? file.firstOrdinal : 0,
      byteLength: file.raw.length, sha256: sha256Hex(file.raw), recordCount: counts.get(file.key) || 0 })),
    eventIds: rows.map(row => row.event.eventId).sort() };
  const unsigned = { type: 'ringwall-receipt-seal', version: 1, key_id: bound.signerKeyId, seal };
  const signature = `ed25519:${encodeStandardBase64(signWithHandle(bound.signerHandle, canonicalBytes(unsigned)))}`;
  const bytes = Buffer.from(`${canonicalJSON({ ...unsigned, signature })}\n`, 'utf8');
  if (bytes.length > SEAL_MAX_BYTES) fail('RECEIPT_LIMIT_EXCEEDED');
  const parsed = parseSeal(bytes);
  if (!parsed) fail('RECEIPT_STORAGE_UNAVAILABLE');
  return parsed;
}

function createSealIndex() { return { seals: [], ids: new Map(), acked: 0, openHead: null }; }

// Writer-private: every sealed eventId, loaded once per writer and extended
// only by seals that appear later. Older seals are immutable evidence checked
// in full by segment export; the head's two seals are re-checked every commit.
function refreshSealIndex(bound, fresh, cache) {
  const count = fresh.head.sealCount;
  if (cache.seals.length > count) fail();
  if (cache.seals.length < count) {
    const trust = admitPublicTrust(fresh.authority.publicKeys);
    if (!trust) fail();
    const added = [], ids = new Map();
    let previous = cache.seals.at(-1) || null;
    for (let index = cache.seals.length + 1; index <= count; index += 1) {
      const parsed = readVerifiedSeal(bound.root, index, { streamId: bound.streamId, trust, generations: fresh.generations, previous });
      for (const id of parsed.seal.eventIds) { if (cache.ids.has(id) || ids.has(id)) fail(); ids.set(id, index); }
      previous = { sha256: parsed.sha256, seal: { tip: parsed.seal.tip, streamRecordCount: parsed.seal.streamRecordCount } };
      added.push(previous);
    }
    for (const entry of added) cache.seals.push(entry);
    for (const [id, index] of ids) cache.ids.set(id, index);
  }
  if (count > 0 && cache.seals.at(count - 1).sha256 !== fresh.head.lastSealSha256) fail();
  if (count > 1 && cache.seals.at(count - 2).sha256 !== fresh.head.previousSealSha256) fail();
  for (const row of fresh.history.rows) if (cache.ids.has(row.event.eventId)) fail();
  return cache;
}

function recordSeal(cache, parsed) {
  for (const id of parsed.seal.eventIds) cache.ids.set(id, parsed.seal.segment);
  cache.seals.push({ sha256: parsed.sha256, seal: { tip: parsed.seal.tip, streamRecordCount: parsed.seal.streamRecordCount } });
}

// Locate the first fault when the head cannot be opened at all. Walks every
// sealed segment in order, then the seal/directory layout, then the open segment.
function diagnose(root, streamId, context) {
  const found = (segment, reason) => ({ segment, reason, errorCode: 'RECEIPT_RECOVERY_REQUIRED' });
  try {
    if (!context.rootNames.includes('segments')) return found(1, 'open-segment');
    const seals = new Set(), dirs = new Set();
    for (const name of backend.listSegmentNames(root, 2 * MAX_SEGMENTS + 1)) {
      const seal = SEAL_NAME_RE.exec(name), dir = DIR_NAME_RE.exec(name);
      if (seal) seals.add(Number(seal[1])); else if (dir) dirs.add(Number(dir[1])); else return found(0, 'layout');
    }
    const trust = admitPublicTrust(context.publicKeys);
    if (!trust) return found(0, 'trust');
    let sealCount = 0;
    while (seals.has(sealCount + 1)) sealCount += 1;
    let previous = null;
    for (let index = 1; index <= sealCount; index += 1) {
      if (index >= 2 && !dirs.has(index)) return found(index, 'segment-missing');
      try { previous = readVerifiedSeal(root, index, { streamId, trust, generations: context.generations, previous }); }
      catch (_) { return found(index, 'seal'); }
      try { loadSealedSegment(root, index, { streamId, publicKeys: context.publicKeys, chainSnapshot: context.chainSnapshot, generations: context.generations }); }
      catch (_) { return found(index, 'segment'); }
    }
    if ([...seals].some(index => index > sealCount) || [...dirs].some(index => index > sealCount + 1)) return found(sealCount + 1, 'seal-missing');
    try { loadHead(root, streamId, context); } catch (_) { return found(sealCount + 1, 'open-segment'); }
    return null;
  } catch (_) { return found(0, 'layout'); }
}

module.exports = { diagnose, SEGMENT_MAX_RECORDS, SEGMENT_MAX_BYTES, SEGMENT_MAX_FILES, MAX_SEGMENTS, SEAL_MAX_BYTES,
  parseSegmentNames, parseSeal, sealValid, readVerifiedSeal, loadHead, loadSealedSegment, buildSeal,
  createSealIndex, refreshSealIndex, recordSeal };
