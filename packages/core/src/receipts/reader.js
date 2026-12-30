// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A lock-free, read-only view of one segment of a receipt store, for live
// viewers (`secvelope observe`) that read while the gate keeps writing. It
// takes no writer lock and creates, writes, renames and fsyncs nothing: it
// reads the stream state, the key generations, the seals and the day files
// directly and verifies them with the same checks the writer's own head load
// and segment export use (signatures, the HMAC chain, seal continuity).
//
// A read that races a writer (a line being appended, a seal being written,
// a key rotation) is detected by a stat-only fingerprint of the store taken
// before and after the read, and retried. A read that fails while the store
// did not change is a real failure and is reported with its receipt code.
const fs = require('node:fs');
const path = require('node:path');
const keys = require('./keys');
const segments = require('./segments');
const { snapshotChain } = require('./chain');
const { receiptError, RECEIPT_ERROR_CODES } = require('./errors');

const ERROR_CODES = new Set(RECEIPT_ERROR_CODES);
const MAX_ATTEMPTS = 8;
const RETRY_MS = 20;
// Two failed reads of an unchanged store: the failure is the store's.
const STABLE_FAILURES = 2;
const OPEN_DIR_RE = /^\d{6}$/;
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

function stamp(file) {
  try {
    const stat = fs.lstatSync(file, { bigint: true });
    return `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeNs}:${stat.ctimeNs}`;
  } catch (error) { return error && typeof error.code === 'string' ? error.code : 'ERROR'; }
}
function listing(dir) {
  try { return fs.readdirSync(dir).filter(name => name !== '.receipt-writer.lock').sort(); }
  catch (error) { return [`!${error && typeof error.code === 'string' ? error.code : 'ERROR'}`]; }
}
// Every name and stat a writer changes: the root inventory (without the
// writer lock, which comes and goes with every write), the stream state,
// the key generations, segment 1's day files, the seals and the newest
// segment directory. Sealed directories other than segment 1 never change.
function fingerprint(root) {
  const parts = [];
  const names = listing(root);
  for (const name of names) parts.push(`${name}=${stamp(path.join(root, name))}`);
  for (const sub of ['receipts', 'keys', 'segments']) {
    if (!names.includes(sub)) continue;
    const dir = path.join(root, sub);
    for (const name of listing(dir)) parts.push(`${sub}/${name}=${stamp(path.join(dir, name))}`);
  }
  if (names.includes('segments')) {
    const newest = listing(path.join(root, 'segments')).filter(name => OPEN_DIR_RE.test(name)).at(-1);
    if (newest) {
      const dir = path.join(root, 'segments', newest);
      for (const name of listing(dir)) parts.push(`segments/${newest}/${name}=${stamp(path.join(dir, name))}`);
    }
  }
  return parts.join('|');
}

function readOnce(root, streamId, index) {
  const fresh = keys.loadStoreSnapshot(root, streamId, { readOnly: true });
  const head = fresh.head, publicKeys = fresh.authority.publicKeys;
  const latest = fresh.history.rows.length ? head.openIndex : head.sealCount;
  // A store with no decision yet: nothing to show, which is not a fault.
  if (latest === 0) {
    if (index !== undefined && index !== 1) throw receiptError('RECEIPT_INPUT_INVALID');
    return Object.freeze({ index: 1, latest: true, sealed: false, publicKeys, rows: Object.freeze([]) });
  }
  const target = index === undefined ? latest : index;
  if (target > latest) throw receiptError('RECEIPT_INPUT_INVALID');
  let rows;
  if (target === head.openIndex) rows = fresh.history.rows;
  else {
    rows = segments.loadSealedSegment(root, target, { streamId, publicKeys, chainSnapshot: snapshotChain(fresh.authority.chain),
      generations: fresh.generations, readOnly: true }).rows;
  }
  return Object.freeze({ index: target, latest: target === latest, sealed: target !== head.openIndex, publicKeys,
    rows: Object.freeze(rows.map(row => Object.freeze({ eventId: row.event.eventId, hash: row.event.hash, raw: Buffer.from(row.raw) }))) });
}

// options: { root, streamId } (the store `keys.open` takes). index: a segment
// number, or undefined for the newest segment that holds a decision.
// Resolves { index, latest, sealed, publicKeys, rows: [{ eventId, hash, raw }] }
// with every row verified; rejects with a receipt error code. RECEIPT_LOCK_BUSY
// means the store kept changing for every attempt: read again later.
async function readSegment(rawOptions, index) {
  const options = keys.admittedKeyOptions(rawOptions);
  if (index !== undefined && (!Number.isSafeInteger(index) || index < 1)) throw receiptError('RECEIPT_INPUT_INVALID');
  let stableFailures = 0;
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
    if (attempt) await pause(RETRY_MS * attempt);
    const before = fingerprint(options.root);
    let result = null, failure = null;
    try { result = readOnce(options.root, options.streamId, index); } catch (error) { failure = error; }
    if (fingerprint(options.root) !== before) continue;
    if (!failure) return result;
    stableFailures += 1;
    if (stableFailures >= STABLE_FAILURES) throw receiptError(failure && ERROR_CODES.has(failure.code) ? failure.code : 'RECEIPT_STORAGE_UNAVAILABLE');
  }
  throw receiptError('RECEIPT_LOCK_BUSY');
}

module.exports = { readSegment, fingerprint };
