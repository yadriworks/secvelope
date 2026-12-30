// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { admitBoundedBuffer, admitBoundedJSON, admitBundleOptions } = require('../gate/input');
const { canonicalJSON, canonicalBytes } = require('./canonical');
const { decodeStandardBase64, encodeStandardBase64 } = require('./codec');
const { sha256Hex } = require('./crypto-primitives');
const { admitPublicTrust, verifyWithTrust, retirementAllowsPosition, signWithHandle } = require('./signer');
const { isDecisionIdGrammar, isOuterKeyId, isSha256Hex, isValidTimestamp, isDayKey } = require('./admission');
const { inspectFiles, baseReport, closed, positionValid, positionOf, anchorValid, MAX_BYTES, MAX_FILES, MAX_RECORDS } = require('./history');
const segments = require('./segments');
const { KERNEL_EVENT_TYPE } = require('./wire');
const { snapshotChain } = require('./chain');
const keys = require('./keys');
const backend = require('../store/local-backend');
const { receiptError, RECEIPT_ERROR_CODES } = require('./errors');

const MAX_BUNDLE_BYTES = 16777216;
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function invalid(reason = 'bundle') { return Object.freeze({ ...baseReport('invalid', reason) }); }
function positive(value, max) { return Number.isSafeInteger(value) && value > 0 && value <= max; }

function verifyBundle(rawBundleBytes, rawOptions) {
  try {
    const options = admitBundleOptions(rawOptions), raw = admitBoundedBuffer(rawBundleBytes, MAX_BUNDLE_BYTES);
    if (!options.ok || !raw.ok) return invalid('input');
    const context = options.value.expectedContext;
    if (!closed(context, Object.hasOwn(context || {}, 'expectedCut') ? ['streamId', 'expectedCut'] : ['streamId']) ||
        !isDecisionIdGrammar(context.streamId)) return invalid('context');
    const trust = admitPublicTrust(options.value.publicKeys);
    if (!trust) return invalid('trust');
    if (raw.value.length === 0) return Object.freeze(baseReport('empty'));
    if (raw.value.at(-1) !== 10) return invalid('line');
    const text = UTF8.decode(raw.value.subarray(0, raw.value.length - 1));
    const parsed = JSON.parse(text);
    const admitted = admitBoundedJSON(parsed, 'bundle');
    if (!admitted.ok || canonicalJSON(admitted.value) !== text) return invalid('canonical');
    const bundle = admitted.value;
    if (!closed(bundle, ['type', 'version', 'key_id', 'manifest', 'signature']) ||
        bundle.type !== 'ringwall-receipt-bundle' || bundle.version !== 1 || !isOuterKeyId(bundle.key_id) ||
        typeof bundle.signature !== 'string' || !bundle.signature.startsWith('ed25519:')) return invalid('shape');
    const signature = decodeStandardBase64(bundle.signature.slice(8), 64);
    if (!signature || signature.length !== 64 || !verifyWithTrust(trust, bundle.key_id,
      canonicalBytes({ type: bundle.type, version: bundle.version, key_id: bundle.key_id, manifest: bundle.manifest }), signature)) return invalid('signature');
    const manifest = bundle.manifest;
    if (!closed(manifest, ['type', 'version', 'streamId', 'keyGeneration', 'capturedAt', 'completeness',
      'sourceChainAuthenticated', 'sourceChainContinuous', 'files', 'recordCount', 'tip']) ||
      manifest.type !== 'ringwall-receipt-manifest' || manifest.version !== 1 || manifest.streamId !== context.streamId ||
      !positive(manifest.keyGeneration, Number.MAX_SAFE_INTEGER) || !isValidTimestamp(manifest.capturedAt) ||
      manifest.completeness !== 'snapshot-cut' || manifest.sourceChainAuthenticated !== true || manifest.sourceChainContinuous !== true ||
      !Array.isArray(manifest.files) || !positive(manifest.files.length, MAX_FILES) ||
      !positive(manifest.recordCount, MAX_RECORDS) || !positionValid(manifest.tip)) return invalid('manifest');
    if (!retirementAllowsPosition(trust, bundle.key_id, manifest.tip)) return invalid('retired-key');
    const files = [], expectedRows = [];
    let aggregateBytes = 0, aggregateCount = 0;
    for (const file of manifest.files) {
      if (!closed(file, ['key', 'byteLength', 'sha256', 'recordCount', 'records']) || !isDayKey(file.key) ||
          !positive(file.byteLength, MAX_BYTES) || !isSha256Hex(file.sha256) || !positive(file.recordCount, MAX_RECORDS) ||
          !Array.isArray(file.records) || file.records.length !== file.recordCount) return invalid('file');
      aggregateCount += file.recordCount;
      if (aggregateCount > MAX_RECORDS) return invalid('limit');
      const chunks = [];
      let ordinal = 0, fileBytes = 0;
      for (const record of file.records) {
        if (!closed(record, ['ordinal', 'eventId', 'hash', 'rawSha256', 'rawBytes']) || record.ordinal !== ordinal ||
            !isDecisionIdGrammar(record.eventId) || !isSha256Hex(record.hash) || !isSha256Hex(record.rawSha256) ||
            typeof record.rawBytes !== 'string') return invalid('record');
        // Reject encoded/aggregate budgets before decoding or concatenating.
        if (record.rawBytes.length > 4 * Math.ceil(65536 / 3)) return invalid('limit');
        const padding = record.rawBytes.endsWith('==') ? 2 : record.rawBytes.endsWith('=') ? 1 : 0;
        const decodedLength = record.rawBytes.length / 4 * 3 - padding;
        if (decodedLength <= 0 || decodedLength > 65536 || aggregateBytes + decodedLength > MAX_BYTES) return invalid('limit');
        const bytes = decodeStandardBase64(record.rawBytes, 65536);
        if (!bytes || bytes.length !== decodedLength || sha256Hex(bytes) !== record.rawSha256) return invalid('digest');
        aggregateBytes += bytes.length;
        fileBytes += bytes.length;
        chunks.push(bytes);
        expectedRows.push({ record, fileKey: file.key });
        ordinal += 1;
      }
      if (fileBytes !== file.byteLength) return invalid('length');
      const joined = Buffer.concat(chunks, fileBytes);
      if (sha256Hex(joined) !== file.sha256) return invalid('digest');
      files.push({ key: file.key, raw: joined });
    }
    if (aggregateCount !== manifest.recordCount) return invalid('count');
    const verifyOptions = { publicKeys: options.value.publicKeys, expectedStreamId: context.streamId };
    if (Object.hasOwn(context, 'expectedCut')) verifyOptions.expectedCut = context.expectedCut;
    const inspected = inspectFiles(files, verifyOptions);
    if (!inspected.report.valid || inspected.report.chainStatus !== 'genesis-verified' || inspected.rows.length !== aggregateCount) return invalid('chain');
    let index = 0;
    for (const row of inspected.rows) {
      const expected = expectedRows.at(index++);
      if (row.fileKey !== expected.fileKey || row.ordinal !== expected.record.ordinal ||
          row.event.eventId !== expected.record.eventId || row.event.hash !== expected.record.hash ||
          row.event.keyGeneration > manifest.keyGeneration) return invalid('identity');
      if (row.event.keyGeneration === manifest.keyGeneration && row.signingKeyId !== bundle.key_id)
        return invalid('generation');
    }
    const last = inspected.rows.at(-1);
    if (canonicalJSON(positionOf(last)) !== canonicalJSON(manifest.tip) || last.event.timestamp !== manifest.capturedAt) return invalid('tip');
    return Object.freeze({ ...inspected.report, hmacVerified: false });
  } catch (_) { return invalid(); }
}

function buildBundle(bound, history) {
  const grouped = new Map();
  for (const row of history.rows) {
    if (!grouped.has(row.fileKey)) grouped.set(row.fileKey, []);
    grouped.get(row.fileKey).push(row);
  }
  const files = [];
  for (const [key, rows] of grouped) {
    const raw = Buffer.concat(rows.map(row => row.raw));
    files.push({ key, byteLength: raw.length, sha256: sha256Hex(raw), recordCount: rows.length,
      records: rows.map(row => ({ ordinal: row.ordinal, eventId: row.event.eventId, hash: row.event.hash,
        rawSha256: sha256Hex(row.raw), rawBytes: encodeStandardBase64(row.raw) })) });
  }
  const last = history.rows.at(-1);
  const manifest = { type: 'ringwall-receipt-manifest', version: 1, streamId: bound.streamId,
    keyGeneration: bound.generation, capturedAt: last.event.timestamp, completeness: 'snapshot-cut',
    sourceChainAuthenticated: true, sourceChainContinuous: true, files, recordCount: history.rows.length, tip: positionOf(last) };
  const unsigned = { type: 'ringwall-receipt-bundle', version: 1, key_id: bound.signerKeyId, manifest };
  const signature = `ed25519:${encodeStandardBase64(signWithHandle(bound.signerHandle, canonicalBytes(unsigned)))}`;
  const bundle = { ...unsigned, signature };
  const admitted = admitBoundedJSON(bundle, 'bundle');
  if (!admitted.ok) throw receiptError('RECEIPT_LIMIT_EXCEEDED');
  const raw = Buffer.from(`${canonicalJSON(admitted.value)}\n`, 'utf8');
  if (raw.length > MAX_BUNDLE_BYTES) throw receiptError('RECEIPT_LIMIT_EXCEEDED');
  return raw;
}

async function exportBundle(options) {
  const bound = keys.validateAuthorityOptions(options);
  const lock = await backend.acquireLock(bound.root);
  try {
    const fresh = keys.assertFreshAuthority(bound);
    if (fresh.head.segmented) throw receiptError('RECEIPT_LIMIT_EXCEEDED');
    if (!fresh.history.report.valid || !fresh.history.report.hmacVerified || fresh.history.rows.length === 0)
      throw receiptError('RECEIPT_RECOVERY_REQUIRED');
    const raw = buildBundle(bound, fresh.history);
    keys.syncStore(bound, fresh);
    return raw;
  } catch (error) {
    throw receiptError(error && RECEIPT_ERROR_CODES.includes(error.code) ? error.code : 'RECEIPT_STORAGE_UNAVAILABLE');
  } finally { lock.release(); }
}

const SEGMENT_REPORT_KEYS = ['index', 'latest', 'sealed', 'sealSha256', 'tip', 'recordCount', 'streamRecordCount'];
function invalidSegment(reason = 'bundle') { return Object.freeze({ ...baseReport('invalid', reason), segment: null }); }
function decodedSeal(value) {
  if (value === null) return null;
  if (typeof value !== 'string') return undefined;
  const bytes = decodeStandardBase64(value, segments.SEAL_MAX_BYTES);
  const parsed = bytes && segments.parseSeal(bytes);
  return parsed || undefined;
}

function verifySegmentBundle(rawBundleBytes, rawOptions) {
  try {
    const options = admitBundleOptions(rawOptions), raw = admitBoundedBuffer(rawBundleBytes, MAX_BUNDLE_BYTES);
    if (!options.ok || !raw.ok) return invalidSegment('input');
    const context = options.value.expectedContext;
    const hasPrevious = context !== null && typeof context === 'object' && Object.hasOwn(context, 'previous');
    const hasCut = context !== null && typeof context === 'object' && Object.hasOwn(context, 'expectedCut');
    if (!closed(context, ['streamId', ...(hasPrevious ? ['previous'] : []), ...(hasCut ? ['expectedCut'] : [])]) || !isDecisionIdGrammar(context.streamId)) return invalidSegment('context');
    // A trusted cut pins the stream tip and total; it can only describe the latest segment.
    if (hasCut && (!closed(context.expectedCut, ['tip', 'streamRecordCount']) || !positionValid(context.expectedCut.tip) ||
        !Number.isSafeInteger(context.expectedCut.streamRecordCount) || context.expectedCut.streamRecordCount < 1)) return invalidSegment('cut');
    const previousReport = hasPrevious ? context.previous : null;
    if (hasPrevious && (!closed(previousReport, SEGMENT_REPORT_KEYS) || !Number.isSafeInteger(previousReport.index) || previousReport.index < 1 ||
        previousReport.sealed !== true || !isSha256Hex(previousReport.sealSha256) || !positionValid(previousReport.tip) ||
        !Number.isSafeInteger(previousReport.streamRecordCount))) return invalidSegment('previous');
    const trust = admitPublicTrust(options.value.publicKeys);
    if (!trust) return invalidSegment('trust');
    if (raw.value.length === 0 || raw.value.at(-1) !== 10) return invalidSegment('line');
    const text = UTF8.decode(raw.value.subarray(0, raw.value.length - 1));
    const admitted = admitBoundedJSON(JSON.parse(text), 'bundle');
    if (!admitted.ok || canonicalJSON(admitted.value) !== text) return invalidSegment('canonical');
    const bundle = admitted.value;
    if (!closed(bundle, ['type', 'version', 'key_id', 'manifest', 'signature']) || bundle.type !== 'ringwall-receipt-segment-bundle' ||
        bundle.version !== 1 || !isOuterKeyId(bundle.key_id) || typeof bundle.signature !== 'string' || !bundle.signature.startsWith('ed25519:')) return invalidSegment('shape');
    const signature = decodeStandardBase64(bundle.signature.slice(8), 64);
    if (!signature || signature.length !== 64 || !verifyWithTrust(trust, bundle.key_id,
      canonicalBytes({ type: bundle.type, version: bundle.version, key_id: bundle.key_id, manifest: bundle.manifest }), signature)) return invalidSegment('signature');
    const manifest = bundle.manifest;
    if (!closed(manifest, ['type', 'version', 'streamId', 'keyGeneration', 'capturedAt', 'segment', 'latest', 'seal', 'previousSeal',
      'start', 'tip', 'recordCount', 'streamRecordCount', 'files', 'completeness', 'sourceChainAuthenticated', 'sourceChainContinuous']) ||
        manifest.type !== 'ringwall-receipt-segment-manifest' || manifest.version !== 1 || manifest.streamId !== context.streamId ||
        !positive(manifest.keyGeneration, Number.MAX_SAFE_INTEGER) || !isValidTimestamp(manifest.capturedAt) ||
        !positive(manifest.segment, segments.MAX_SEGMENTS + 1) || typeof manifest.latest !== 'boolean' ||
        !anchorValid(manifest.start, context.streamId) || (manifest.segment === 1) !== (manifest.start.previous === null) ||
        !positionValid(manifest.tip) || !positive(manifest.recordCount, MAX_RECORDS) || !Number.isSafeInteger(manifest.streamRecordCount) ||
        manifest.completeness !== 'snapshot-cut' || manifest.sourceChainAuthenticated !== true || manifest.sourceChainContinuous !== true ||
        !Array.isArray(manifest.files) || !positive(manifest.files.length, MAX_FILES)) return invalidSegment('manifest');
    if (!retirementAllowsPosition(trust, bundle.key_id, manifest.tip)) return invalidSegment('retired-key');
    const seal = decodedSeal(manifest.seal), previousSeal = decodedSeal(manifest.previousSeal);
    if (seal === undefined || previousSeal === undefined || (manifest.segment === 1) !== (previousSeal === null) || (seal === null && manifest.latest !== true))
      return invalidSegment('seal');
    const files = [], expectedRows = [];
    let aggregateBytes = 0, aggregateCount = 0;
    for (const [position, file] of manifest.files.entries()) {
      if (!closed(file, ['key', 'firstOrdinal', 'byteLength', 'sha256', 'recordCount', 'records']) || !isDayKey(file.key) ||
          !Number.isSafeInteger(file.firstOrdinal) || file.firstOrdinal < 0 || (position > 0 && file.firstOrdinal !== 0) ||
          !positive(file.byteLength, MAX_BYTES) || !isSha256Hex(file.sha256) || !positive(file.recordCount, MAX_RECORDS) ||
          !Array.isArray(file.records) || file.records.length !== file.recordCount) return invalidSegment('file');
      aggregateCount += file.recordCount;
      if (aggregateCount > MAX_RECORDS) return invalidSegment('limit');
      const chunks = [];
      let ordinal = file.firstOrdinal, fileBytes = 0;
      for (const record of file.records) {
        if (!closed(record, ['ordinal', 'eventId', 'hash', 'rawSha256', 'rawBytes']) || record.ordinal !== ordinal ||
            !isDecisionIdGrammar(record.eventId) || !isSha256Hex(record.hash) || !isSha256Hex(record.rawSha256) ||
            typeof record.rawBytes !== 'string') return invalidSegment('record');
        if (record.rawBytes.length > 4 * Math.ceil(65536 / 3)) return invalidSegment('limit');
        const bytes = decodeStandardBase64(record.rawBytes, 65536);
        if (!bytes || aggregateBytes + bytes.length > MAX_BYTES || sha256Hex(bytes) !== record.rawSha256) return invalidSegment('digest');
        aggregateBytes += bytes.length; fileBytes += bytes.length; chunks.push(bytes);
        expectedRows.push({ record, fileKey: file.key });
        ordinal += 1;
      }
      if (fileBytes !== file.byteLength) return invalidSegment('length');
      const joined = Buffer.concat(chunks, fileBytes);
      if (sha256Hex(joined) !== file.sha256) return invalidSegment('digest');
      files.push(position === 0 && file.firstOrdinal !== 0 ? { key: file.key, raw: joined, firstOrdinal: file.firstOrdinal } : { key: file.key, raw: joined });
    }
    if (aggregateCount !== manifest.recordCount) return invalidSegment('count');
    const inspected = inspectFiles(files, { publicKeys: options.value.publicKeys, expectedStreamId: context.streamId, expectedAnchor: manifest.start });
    if (!inspected.report.valid || inspected.rows.length !== aggregateCount) return invalidSegment('chain');
    let index = 0;
    for (const row of inspected.rows) {
      const expected = expectedRows.at(index++);
      if (row.fileKey !== expected.fileKey || row.ordinal !== expected.record.ordinal || row.event.eventId !== expected.record.eventId ||
          row.event.hash !== expected.record.hash || row.event.keyGeneration > manifest.keyGeneration) return invalidSegment('identity');
      if (row.event.keyGeneration === manifest.keyGeneration && row.signingKeyId !== bundle.key_id) return invalidSegment('generation');
    }
    const last = inspected.rows.at(-1);
    if (canonicalJSON(positionOf(last)) !== canonicalJSON(manifest.tip) || last.event.timestamp !== manifest.capturedAt) return invalidSegment('tip');
    const ids = inspected.rows.map(row => row.event.eventId).sort();
    if (previousSeal !== null) {
      if (!segments.sealValid(previousSeal, { streamId: context.streamId, index: manifest.segment - 1, trust }) ||
          canonicalJSON(previousSeal.seal.tip) !== canonicalJSON(manifest.start.previous) ||
          manifest.streamRecordCount !== previousSeal.seal.streamRecordCount + manifest.recordCount) return invalidSegment('previous-seal');
    } else if (manifest.streamRecordCount !== manifest.recordCount) return invalidSegment('count');
    if (seal !== null && (!segments.sealValid(seal, { streamId: context.streamId, index: manifest.segment, trust, previous: previousSeal }) ||
        canonicalJSON(seal.seal.start) !== canonicalJSON(manifest.start) || canonicalJSON(seal.seal.tip) !== canonicalJSON(manifest.tip) ||
        seal.seal.recordCount !== manifest.recordCount || seal.seal.streamRecordCount !== manifest.streamRecordCount ||
        canonicalJSON(seal.seal.eventIds) !== canonicalJSON(ids) ||
        canonicalJSON(seal.seal.files) !== canonicalJSON(manifest.files.map(file => ({ key: file.key, firstOrdinal: file.firstOrdinal,
          byteLength: file.byteLength, sha256: file.sha256, recordCount: file.recordCount }))))) return invalidSegment('seal');
    if (hasCut && (manifest.latest !== true || canonicalJSON(context.expectedCut.tip) !== canonicalJSON(manifest.tip) ||
        context.expectedCut.streamRecordCount !== manifest.streamRecordCount)) return invalidSegment('cut');
    let chainStatus = 'genesis-verified';
    if (manifest.segment === 1) { if (hasPrevious || inspected.report.chainStatus !== 'genesis-verified') return invalidSegment('previous'); }
    else if (!hasPrevious) chainStatus = 'seal-anchored';
    else {
      if (previousReport.index !== manifest.segment - 1 || previousReport.sealSha256 !== previousSeal.sha256 ||
          canonicalJSON(previousReport.tip) !== canonicalJSON(manifest.start.previous) ||
          previousReport.streamRecordCount !== previousSeal.seal.streamRecordCount) return invalidSegment('previous');
      chainStatus = 'anchored-verified';
    }
    // A pair may span two segments. Pass only authenticated kernel events to
    // the stream verifier and preserve the original decision-only report.
    const kernelEvents = inspected.rows.filter(row => row.event.type === KERNEL_EVENT_TYPE)
      .map(row => Object.freeze(row.event));
    return Object.freeze({ ...inspected.report, chainStatus, hmacVerified: false,
      ...(kernelEvents.length ? { kernelEvents: Object.freeze(kernelEvents) } : {}),
      externalCutVerified: hasCut, completeness: hasCut ? 'trusted-cut' : 'unanchored',
      segment: Object.freeze({ index: manifest.segment, latest: manifest.latest, sealed: seal !== null, sealSha256: seal ? seal.sha256 : null,
        tip: manifest.tip, recordCount: manifest.recordCount, streamRecordCount: manifest.streamRecordCount }) });
  } catch (_) { return invalidSegment(); }
}

function buildSegmentBundle(bound, segment) {
  const grouped = new Map();
  for (const row of segment.rows) {
    if (!grouped.has(row.fileKey)) grouped.set(row.fileKey, []);
    grouped.get(row.fileKey).push(row);
  }
  const files = [];
  for (const [key, rows] of grouped) {
    const raw = Buffer.concat(rows.map(row => row.raw));
    files.push({ key, firstOrdinal: files.length === 0 ? rows.at(0).ordinal : 0, byteLength: raw.length, sha256: sha256Hex(raw), recordCount: rows.length,
      records: rows.map(row => ({ ordinal: row.ordinal, eventId: row.event.eventId, hash: row.event.hash,
        rawSha256: sha256Hex(row.raw), rawBytes: encodeStandardBase64(row.raw) })) });
  }
  const first = segment.rows.at(0), last = segment.rows.at(-1);
  const manifest = { type: 'ringwall-receipt-segment-manifest', version: 1, streamId: bound.streamId, keyGeneration: bound.generation,
    capturedAt: last.event.timestamp, segment: segment.index, latest: segment.latest,
    seal: segment.sealBytes ? encodeStandardBase64(segment.sealBytes) : null,
    previousSeal: segment.previousSealBytes ? encodeStandardBase64(segment.previousSealBytes) : null,
    start: { type: 'ringwall-receipt-start-anchor', version: 1, streamId: bound.streamId, first: positionOf(first), previous: segment.previous },
    tip: positionOf(last), recordCount: segment.rows.length, streamRecordCount: segment.streamRecordCount, files,
    completeness: 'snapshot-cut', sourceChainAuthenticated: true, sourceChainContinuous: true };
  const unsigned = { type: 'ringwall-receipt-segment-bundle', version: 1, key_id: bound.signerKeyId, manifest };
  const signature = `ed25519:${encodeStandardBase64(signWithHandle(bound.signerHandle, canonicalBytes(unsigned)))}`;
  const admitted = admitBoundedJSON({ ...unsigned, signature }, 'bundle');
  if (!admitted.ok) throw receiptError('RECEIPT_LIMIT_EXCEEDED');
  const raw = Buffer.from(`${canonicalJSON(admitted.value)}\n`, 'utf8');
  if (raw.length > MAX_BUNDLE_BYTES) throw receiptError('RECEIPT_LIMIT_EXCEEDED');
  return raw;
}

async function exportSegment(options, index) {
  const bound = keys.validateAuthorityOptions(options);
  if (index !== undefined && (!Number.isSafeInteger(index) || index < 1)) throw receiptError('RECEIPT_INPUT_INVALID');
  const lock = await backend.acquireLock(bound.root);
  try {
    const fresh = keys.assertFreshAuthority(bound), head = fresh.head;
    const latest = fresh.history.rows.length ? head.openIndex : head.sealCount;
    if (latest === 0) throw receiptError('RECEIPT_RECOVERY_REQUIRED');
    const target = index === undefined ? latest : index;
    if (target > latest) throw receiptError('RECEIPT_INPUT_INVALID');
    let segment;
    if (target === head.openIndex) {
      const previousSealBytes = head.sealCount ? backend.readSealFile(bound.root, head.sealCount, segments.SEAL_MAX_BYTES) : null;
      if (head.sealCount && (!previousSealBytes || sha256Hex(previousSealBytes) !== head.lastSealSha256)) throw receiptError('RECEIPT_RECOVERY_REQUIRED');
      segment = { index: target, rows: fresh.history.rows, sealBytes: null, previousSealBytes,
        previous: head.tip ? { fileKey: head.tip.fileKey, ordinal: head.tip.ordinal, eventId: head.tip.event.eventId, hash: head.tip.event.hash } : null,
        streamRecordCount: head.streamRecordCount + fresh.history.rows.length };
    } else {
      const sealed = segments.loadSealedSegment(bound.root, target, { streamId: bound.streamId, publicKeys: fresh.authority.publicKeys,
        chainSnapshot: snapshotChain(fresh.authority.chain), generations: fresh.generations });
      segment = { index: target, rows: sealed.rows, sealBytes: sealed.sealBytes, previousSealBytes: sealed.previousSealBytes,
        previous: sealed.seal.start.previous, streamRecordCount: sealed.seal.streamRecordCount };
      for (const file of sealed.files) backend.fsyncRetainedDependency(bound.root, file.key, target);
    }
    segment.latest = target === latest;
    const raw = buildSegmentBundle(bound, segment);
    keys.syncStore(bound, fresh);
    return raw;
  } catch (error) {
    throw receiptError(error && RECEIPT_ERROR_CODES.includes(error.code) ? error.code : 'RECEIPT_STORAGE_UNAVAILABLE');
  } finally { lock.release(); }
}

// Localize the first fault of a store whose head cannot be opened. Read-only.
async function diagnoseStore(raw) {
  const options = keys.admittedKeyOptions(raw);
  const lock = await backend.acquireLock(options.root);
  try {
    const loaded = keys.loadStoreSnapshot(options.root, options.streamId, { headless: true });
    return segments.diagnose(options.root, options.streamId, { rootNames: loaded.rootNames, state: loaded.state,
      publicKeys: loaded.authority.publicKeys, chainSnapshot: snapshotChain(loaded.authority.chain), generations: loaded.generations });
  } catch (_) { return { segment: 0, reason: 'store', errorCode: 'RECEIPT_RECOVERY_REQUIRED' }; }
  finally { lock.release(); }
}

module.exports = { verifyBundle, exportBundle, verifySegmentBundle, exportSegment, diagnoseStore };
