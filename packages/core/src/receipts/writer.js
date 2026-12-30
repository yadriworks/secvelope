// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { types } = require('node:util');
const backend = require('../store/local-backend');
const keys = require('./keys');
const { admitDecisionRecord, admitKernelEventRecord, KERNEL_RECORD_KEYS, admitBoundedJSON, dayKeyFromTimestamp, isValidTimestamp, isDecisionIdGrammar, isSha256Hex, isDayKey } = require('./admission');
const { canonicalJSON } = require('./canonical');
const { buildSignedInnerEvent, buildOuterEnvelope, KERNEL_EVENT_TYPE } = require('./wire');
const segments = require('./segments');
const { MAX_ORDINAL } = require('./history');
const { receiptError, RECEIPT_ERROR_CODES } = require('./errors');

const IntrinsicDate = Date;
const intrinsicNow = Date.now;
const intrinsicISOString = Date.prototype.toISOString;
const MAX_PENDING = 64;
const MAX_PENDING_BYTES = 262144;
const HEADS = new WeakMap();
const RECORD_KEYS = ['version', 'decisionId', 'sessionId', 'agentId', 'toolName', 'originalDecision',
  'effectiveDecision', 'mode', 'layer', 'ruleId', 'policyPointer', 'policyRevision', 'policyDigest',
  'inputDigest', 'occurredAt', 'reasonCodes'];

function safeError(error) {
  return receiptError(error && RECEIPT_ERROR_CODES.includes(error.code) ? error.code : 'RECEIPT_STORAGE_UNAVAILABLE');
}

function recordId(record) {
  return Object.hasOwn(record, 'decisionId') ? record.decisionId : record.eventId;
}

function semanticRecord(event) {
  const fields = event.type === KERNEL_EVENT_TYPE ? KERNEL_RECORD_KEYS : RECORD_KEYS;
  return Object.fromEntries(Object.entries(event).filter(([key]) => fields.includes(key)));
}

function acknowledgement(row, duplicate) {
  return Object.freeze({ eventId: row.event.eventId, committed: true, duplicate,
    hash: row.event.hash, fileKey: row.fileKey, ordinal: row.ordinal });
}

// Every seal must verify, and the stream must not have moved backwards from
// what this process last acknowledged or observed (rollback of newest data).
function checkHead(bound, fresh, cache) {
  segments.refreshSealIndex(bound, fresh, cache);
  const total = fresh.head.streamRecordCount + fresh.history.rows.length;
  if (total < cache.acked) throw receiptError('RECEIPT_RECOVERY_REQUIRED');
  cache.acked = total;
  return cache;
}

async function runCheck(bound, cache) {
  const lock = await backend.acquireLock(bound.root);
  try { checkHead(bound, keys.assertFreshAuthority(bound, cache), cache); }
  catch (error) { throw safeError(error); }
  finally { lock.release(); }
}

// A standalone check with the same strictness as a writer's first commit.
function createStoreCheck(options) {
  const bound = keys.validateAuthorityOptions(options), cache = segments.createSealIndex();
  return () => runCheck(bound, cache);
}

// Called only after asynchronous acquisition. This entire transaction is
// synchronous and holds the same lock through validation, signing, durability
// barriers and acknowledgement construction. It accepts no user callbacks.
function commitDecision(bound, record, semantic) {
  const id = recordId(record);
  const fresh = keys.assertFreshAuthority(bound);
  // Sealed history is never reread per commit: a writer-private index of every
  // sealed event ID keeps same-ID replay stream-wide at bounded cost.
  const sealedIndex = checkHead(bound, fresh, HEADS.get(bound));
  const rows = fresh.history.rows;
  const duplicate = rows.find(row => row.event.eventId === id);
  if (duplicate) {
    if (canonicalJSON(semanticRecord(duplicate.event)) !== semantic) throw receiptError('RECEIPT_ID_CONFLICT');
    keys.syncStore(bound, fresh);
    return acknowledgement(duplicate, true);
  }
  const sealedIn = sealedIndex.ids.get(id);
  if (sealedIn !== undefined) {
    const segment = segments.loadSealedSegment(bound.root, sealedIn, { streamId: bound.streamId, publicKeys: fresh.authority.publicKeys,
      chainSnapshot: bound.chainSnapshot, generations: fresh.generations });
    const original = segment.rows.find(row => row.event.eventId === id);
    if (!original) throw receiptError('RECEIPT_RECOVERY_REQUIRED');
    if (canonicalJSON(semanticRecord(original.event)) !== semantic) throw receiptError('RECEIPT_ID_CONFLICT');
    keys.syncStore(bound, fresh);
    for (const file of segment.files) backend.fsyncRetainedDependency(bound.root, file.key, sealedIn);
    return acknowledgement(original, true);
  }
  const clock = intrinsicISOString.call(new IntrinsicDate(intrinsicNow()));
  if (!isValidTimestamp(clock)) throw receiptError('RECEIPT_STORAGE_UNAVAILABLE');
  const tail = rows.at(-1) || fresh.head.tip;
  // A clock that reads an earlier UTC day than the newest record (stepped back
  // after it ran ahead) is clamped to the newest record's own time, or to the
  // last millisecond of the newest seal's day when the open segment is empty.
  // The record keeps the caller's occurredAt, so the skew stays visible. A step
  // back within the same UTC day is recorded as read.
  const timestamp = tail && dayKeyFromTimestamp(clock) < tail.fileKey ?
    (rows.length > 0 ? rows.at(-1).event.timestamp : `${tail.fileKey.slice(7, 17)}T23:59:59.999Z`) : clock;
  if (!isValidTimestamp(timestamp)) throw receiptError('RECEIPT_STORAGE_UNAVAILABLE');
  const fileKey = dayKeyFromTimestamp(timestamp);
  if (tail && fileKey < tail.fileKey) throw receiptError('RECEIPT_RECOVERY_REQUIRED');
  const existing = fresh.files.find(file => file.key === fileKey);
  const ordinal = tail && tail.fileKey === fileKey ? tail.ordinal + 1 : 0;
  const fields = { streamId: bound.streamId, record, timestamp, keyGeneration: bound.generation,
    previousHash: tail ? tail.event.hash : '0',
    chainCarry: tail && tail.fileKey !== fileKey ? { previousKey: tail.fileKey } : null,
    hmacKeyId: bound.chainSnapshot.active.keyId };
  const inner = buildSignedInnerEvent(fields, bound.chainSnapshot.active.secret);
  const outer = buildOuterEnvelope(inner.bytes, bound.signerHandle);
  // Full bounded construction and capacity checks precede the sticky first
  // append state change. A refused admission cannot turn an empty stream into
  // a started-but-empty recovery incident.
  const roll = rows.length > 0 && (rows.length + 1 > segments.SEGMENT_MAX_RECORDS ||
    fresh.history.totalBytes + outer.line.length > segments.SEGMENT_MAX_BYTES ||
    fresh.files.length + (existing ? 0 : 1) > segments.SEGMENT_MAX_FILES);
  if (ordinal >= MAX_ORDINAL || (roll && fresh.head.sealCount + 1 > segments.MAX_SEGMENTS)) throw receiptError('RECEIPT_LIMIT_EXCEEDED');
  const seal = roll ? segments.buildSeal(bound, fresh, timestamp) : null;
  keys.syncStore(bound, fresh);
  if (!fresh.state.started) keys.markStarted(bound, fresh);
  const target = roll ? fresh.head.sealCount + 2 : fresh.head.openIndex;
  if (roll) {
    const sealIndex = fresh.head.sealCount + 1;
    backend.ensureSegmentsDir(bound.root);
    backend.writeSealFile(bound.root, sealIndex, seal.bytes);
    segments.recordSeal(sealedIndex, seal);
  }
  if (target > 1) backend.ensureSegmentDir(bound.root, target);
  const appendsNewFile = roll || !existing;
  backend.appendDayFile(bound.root, fileKey, outer.line, appendsNewFile, appendsNewFile ? 0 : existing.raw.length, target);
  sealedIndex.acked = fresh.head.streamRecordCount + rows.length + 1;
  return acknowledgement({ event: inner.event, fileKey, ordinal }, false);
}

function createWriter(options) {
  const bound = keys.validateAuthorityOptions(options);
  HEADS.set(bound, segments.createSealIndex());
  const queue = [];
  let closed = false, outstanding = 0, outstandingBytes = 0, active = null, pumpPromise = null;

  function settle(item, error, value) {
    if (item.settled) return;
    item.settled = true;
    outstanding -= 1;
    outstandingBytes -= item.bytes;
    if (error) item.reject(error); else item.resolve(value);
  }

  async function pump() {
    while (queue.length) {
      const item = queue.shift();
      if (item.settled) continue;
      active = item;
      let lock, result, failure;
      try {
        if (closed) throw receiptError('RECEIPT_CLOSED');
        lock = await backend.acquireLock(bound.root);
        if (closed || item.settled) throw receiptError('RECEIPT_CLOSED');
        item.owned = true;
        // Reject an accidental async transaction before it can start. The
        // fixed internal result must also be plain closed ACK data, never a
        // Promise or thenable whose continuation outlives the owned lock.
        if (types.isAsyncFunction(commitDecision)) throw receiptError('RECEIPT_STORAGE_UNAVAILABLE');
        result = commitDecision(bound, item.record, item.semantic);
        const checked = admitBoundedJSON(result, 'metadata');
        if (!checked.ok || Object.keys(checked.value).sort().join(',') !== 'committed,duplicate,eventId,fileKey,hash,ordinal' ||
            checked.value.committed !== true || typeof checked.value.duplicate !== 'boolean' ||
            checked.value.eventId !== recordId(item.record) || !isDecisionIdGrammar(checked.value.eventId) ||
            !isSha256Hex(checked.value.hash) || !isDayKey(checked.value.fileKey) ||
            !Number.isSafeInteger(checked.value.ordinal) || checked.value.ordinal < 0 || checked.value.ordinal >= MAX_ORDINAL)
          throw receiptError('RECEIPT_STORAGE_UNAVAILABLE');
        result = checked.value;
      } catch (error) { failure = safeError(error); }
      finally {
        if (lock) {
          try { lock.release(); }
          catch (error) { failure = safeError(error); }
        }
      }
      settle(item, failure, result);
      active = null;
    }
  }

  function schedulePump() {
    if (!pumpPromise) {
      pumpPromise = Promise.resolve().then(pump).finally(() => {
        pumpPromise = null;
        if (queue.length && !closed) schedulePump();
      });
    }
  }

  async function enqueue(raw, admit) {
    if (closed) throw receiptError('RECEIPT_CLOSED');
    if (outstanding >= MAX_PENDING) throw receiptError('RECEIPT_LIMIT_EXCEEDED');
    outstanding += 1;
    let admitted, semantic, bytes;
    try {
      admitted = admit(raw);
      if (!admitted.ok) throw receiptError('RECEIPT_INPUT_INVALID');
      semantic = canonicalJSON(admitted.value);
      bytes = Buffer.byteLength(semantic, 'utf8');
      if (outstandingBytes + bytes > MAX_PENDING_BYTES) throw receiptError('RECEIPT_LIMIT_EXCEEDED');
    } catch (error) { outstanding -= 1; throw safeError(error); }
    outstandingBytes += bytes;
    return new Promise((resolve, reject) => {
      queue.push({ record: admitted.value, semantic, bytes, resolve, reject, settled: false, owned: false });
      schedulePump();
    });
  }

  async function close() {
    closed = true;
    for (const item of queue) settle(item, receiptError('RECEIPT_CLOSED'));
    queue.length = 0;
    if (active && !active.owned) settle(active, receiptError('RECEIPT_CLOSED'));
    if (pumpPromise) await pumpPromise;
  }

  return Object.freeze({
    writeDecision: raw => enqueue(raw, admitDecisionRecord),
    writeKernelEvent: raw => enqueue(raw, admitKernelEventRecord),
    close, check: () => runCheck(bound, HEADS.get(bound))
  });
}

module.exports = { createWriter, createStoreCheck };
