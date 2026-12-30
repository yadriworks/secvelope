// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// One synchronous algorithm for public signed continuity and the private
// owner's additional HMAC/generation proof. Callers hold storage ownership;
// this module reads only detached supplied bytes and never invokes callbacks.
const { parseOuterLine, parseInnerEvent, MAX_OUTER_BYTES } = require('./wire');
const { admitPublicTrust, verifyWithTrust, retirementAllowsPosition } = require('./signer');
const { canonicalJSON } = require('./canonical');
const { hmacSha256 } = require('./crypto-primitives');
const { isDayKey, isDecisionIdGrammar, isSha256Hex, dayKeyFromTimestamp } = require('./admission');

const MAX_BYTES = 8388608;
const MAX_FILES = 4096;
const MAX_RECORDS = 10000;
const MAX_ORDINAL = 2147483647;

function closed(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}

function positionValid(value) {
  return closed(value, ['fileKey', 'ordinal', 'eventId', 'hash']) && isDayKey(value.fileKey) &&
    Number.isSafeInteger(value.ordinal) && value.ordinal >= 0 && value.ordinal < MAX_ORDINAL &&
    isDecisionIdGrammar(value.eventId) && isSha256Hex(value.hash);
}

function anchorValid(value, streamId) {
  return closed(value, ['type', 'version', 'streamId', 'first', 'previous']) &&
    value.type === 'ringwall-receipt-start-anchor' && value.version === 1 && value.streamId === streamId &&
    positionValid(value.first) && (value.previous === null || positionValid(value.previous));
}

function cutValid(value, streamId) {
  return closed(value, ['type', 'version', 'streamId', 'cutId', 'start', 'tip', 'recordCount']) &&
    value.type === 'ringwall-receipt-expected-cut' && value.version === 1 && value.streamId === streamId &&
    isDecisionIdGrammar(value.cutId) && anchorValid(value.start, streamId) && positionValid(value.tip) &&
    Number.isSafeInteger(value.recordCount) && value.recordCount > 0 && value.recordCount <= MAX_RECORDS;
}

function positionOf(row) {
  return { fileKey: row.fileKey, ordinal: row.ordinal, eventId: row.event.eventId, hash: row.event.hash };
}

function samePosition(position, row) {
  return position.fileKey === row.fileKey && position.ordinal === row.ordinal &&
    position.eventId === row.event.eventId && position.hash === row.event.hash;
}

function baseReport(status = 'invalid', reason = 'input') {
  return { valid: false, recordCount: 0, signaturesVerified: false, structuralLinksVerified: false,
    chainVerified: false, chainStatus: status, hmacVerified: false,
    externalCutVerified: false, completeness: status === 'empty' ? 'empty' : 'unanchored',
    errorCode: status === 'empty' ? null : 'RECEIPT_INPUT_INVALID', reason: status === 'empty' ? null : reason,
    brokenEventId: null, brokenOrdinal: null };
}

function failure(reason, row = null, count = 0) {
  const report = baseReport('invalid', reason);
  report.recordCount = count;
  if (row) { report.brokenEventId = row.event.eventId; report.brokenOrdinal = row.ordinal; }
  return { report: Object.freeze(report), rows: [], totalBytes: 0 };
}

function firstMatchesAnchor(anchor, row) {
  if (!samePosition(anchor.first, row)) return false;
  const previous = anchor.previous;
  if (previous === null) return row.ordinal === 0 && row.event.previousHash === '0' && !Object.hasOwn(row.event, 'chainCarry');
  if (previous.hash !== row.event.previousHash) return false;
  if (previous.fileKey === row.fileKey) return previous.ordinal === row.ordinal - 1 && !Object.hasOwn(row.event, 'chainCarry');
  return row.ordinal === 0 && previous.fileKey < row.fileKey && Object.hasOwn(row.event, 'chainCarry') &&
    row.event.chainCarry.previousKey === previous.fileKey;
}

function inspectFiles(files, options, owner = null) {
  if (!Array.isArray(files) || files.length > MAX_FILES || !isDecisionIdGrammar(options.expectedStreamId)) return failure('input');
  const trust = admitPublicTrust(options.publicKeys);
  if (!trust) return failure('trust');
  const hasAnchor = Object.hasOwn(options, 'expectedAnchor');
  const hasCut = Object.hasOwn(options, 'expectedCut');
  if (hasAnchor && !anchorValid(options.expectedAnchor, options.expectedStreamId)) return failure('anchor');
  if (hasCut && !cutValid(options.expectedCut, options.expectedStreamId)) return failure('cut');
  if (hasAnchor && hasCut && canonicalJSON(options.expectedAnchor) !== canonicalJSON(options.expectedCut.start)) return failure('anchor-cut');
  const anchor = hasCut ? options.expectedCut.start : hasAnchor ? options.expectedAnchor : null;
  const continuation = owner !== null && Object.hasOwn(owner, 'continueFrom') ? owner.continueFrom : null;
  if (continuation !== null && (anchor !== null || !positionValid(continuation))) return failure('anchor');
  const rows = [];
  const seen = new Set();
  const observedGenerations = new Map();
  let totalBytes = 0, previousFile = null;
  for (const file of files) {
    if (!isDayKey(file.key) || (previousFile !== null && file.key <= previousFile) || !Buffer.isBuffer(file.raw) || file.raw.length === 0)
      return failure('file');
    totalBytes += file.raw.length;
    if (totalBytes > MAX_BYTES) return failure('limit');
    let ordinal = Object.hasOwn(file, 'firstOrdinal') ? file.firstOrdinal : 0;
    if (!Number.isSafeInteger(ordinal) || ordinal < 0 || ordinal >= MAX_ORDINAL ||
        (ordinal !== 0 && (previousFile !== null || (anchor === null && continuation === null)))) return failure('ordinal');
    let offset = 0;
    while (offset < file.raw.length) {
      if (rows.length >= MAX_RECORDS || ordinal >= MAX_ORDINAL) return failure('limit');
      const end = file.raw.indexOf(0x0a, offset);
      if (end < 0 || end - offset + 1 > MAX_OUTER_BYTES) return failure('line');
      const raw = Buffer.from(file.raw.subarray(offset, end + 1));
      const outer = parseOuterLine(raw);
      if (!outer.ok) return failure(outer.errorCode);
      const inner = parseInnerEvent(outer.innerBytes);
      if (!inner.ok) return failure(inner.errorCode);
      const event = inner.event;
      const row = { event, fileKey: file.key, ordinal, raw, signingKeyId: outer.key_id };
      if (event.streamId !== options.expectedStreamId || dayKeyFromTimestamp(event.timestamp) !== file.key) return failure('scope-day', row, rows.length);
      if (!verifyWithTrust(trust, outer.key_id, outer.signaturePreimage, outer.signatureBytes)) return failure('signature', row, rows.length);
      if (!retirementAllowsPosition(trust, outer.key_id, positionOf(row))) return failure('retired-key', row, rows.length);
      if (seen.has(event.eventId)) return failure('duplicate', row, rows.length);
      seen.add(event.eventId);
      const observed = observedGenerations.get(event.keyGeneration);
      if (observed && (observed.signingKeyId !== outer.key_id || observed.hmacKeyId !== event.keyId))
        return failure('generation', row, rows.length);
      observedGenerations.set(event.keyGeneration, { signingKeyId: outer.key_id, hmacKeyId: event.keyId });
      if (owner !== null) {
        const generation = owner.generations.get(event.keyGeneration);
        if (!generation || generation.hmacKeyId !== event.keyId || generation.signingKeyId !== outer.key_id)
          return failure('generation', row, rows.length);
        const keys = owner.chainSnapshot;
        const secret = keys.active.keyId === event.keyId ? keys.active.secret : keys.retired.get(event.keyId);
        if (!secret || hmacSha256(secret, inner.hashPreimage).toString('hex') !== event.hash) return failure('hmac', row, rows.length);
      }
      const previous = rows.at(-1);
      if (previous) {
        if (event.previousHash !== previous.event.hash || event.keyGeneration < previous.event.keyGeneration) return failure('link', row, rows.length);
        if (previous.fileKey === file.key) {
          if (Object.hasOwn(event, 'chainCarry')) return failure('carry', row, rows.length);
        } else if (ordinal !== 0 || !Object.hasOwn(event, 'chainCarry') || event.chainCarry.previousKey !== previous.fileKey) {
          return failure('carry', row, rows.length);
        }
      } else if (ordinal > 0 && Object.hasOwn(event, 'chainCarry')) return failure('carry', row);
      rows.push(row);
      offset = end + 1;
      ordinal += 1;
    }
    previousFile = file.key;
  }
  if (rows.length === 0) {
    if (hasAnchor || hasCut) return failure('empty-cut');
    return { report: Object.freeze(baseReport('empty')), rows, totalBytes };
  }
  const first = rows.at(0), last = rows.at(-1);
  const genesis = first.ordinal === 0 && first.event.previousHash === '0' && !Object.hasOwn(first.event, 'chainCarry');
  if (first.event.previousHash === '0' && !genesis) return failure('genesis', first, rows.length);
  if (first.ordinal === 0 && !genesis && (!Object.hasOwn(first.event, 'chainCarry') ||
      first.event.chainCarry.previousKey >= first.fileKey)) return failure('carry', first, rows.length);
  const effective = anchor || (continuation !== null ? { first: positionOf(first), previous: continuation } : null);
  if (effective && !firstMatchesAnchor(effective, first)) return failure('anchor', first, rows.length);
  if (hasCut && (!samePosition(options.expectedCut.tip, last) || options.expectedCut.recordCount !== rows.length)) return failure('cut', last, rows.length);
  const chainVerified = genesis || effective !== null;
  if (owner !== null && !genesis && continuation === null) return failure('owner-genesis', first, rows.length);
  const report = baseReport();
  Object.assign(report, { valid: chainVerified, recordCount: rows.length, signaturesVerified: true,
    structuralLinksVerified: true, chainVerified, chainStatus: genesis ? 'genesis-verified' : effective ? 'anchored-verified' : 'incomplete',
    hmacVerified: owner !== null && chainVerified, externalCutVerified: hasCut && chainVerified,
    completeness: hasCut && chainVerified ? 'trusted-cut' : 'unanchored',
    errorCode: chainVerified ? null : 'RECEIPT_INPUT_INVALID', reason: chainVerified ? null : 'missing-anchor' });
  return { report: Object.freeze(report), rows, totalBytes };
}

module.exports = { inspectFiles, baseReport, closed, positionValid, positionOf, anchorValid, cutValid,
  MAX_BYTES, MAX_FILES, MAX_RECORDS, MAX_ORDINAL };
