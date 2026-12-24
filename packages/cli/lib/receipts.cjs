// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('./private-fs.cjs');
// Looking up one signed decision receipt in a project's store, and the cut hint that lets
// `secvelope verify --expected-cut FILE` prove, offline, that the receipt is still in the signed history.
// A receipt's id is its record hash (64 hex characters); the hook's deny sentence shows its first 8.
// Every segment is verified and anchored to the one before it while it is walked (the same walk as
// state.verifySegments), so a lookup never returns a record from a history that does not verify.
const fs = require('node:fs');
const path = require('node:path');
const { receipts } = require('@yadriworks/secvelope-core');
const state = require('./state.cjs');

const PREFIX = /^[0-9a-f]{8,64}$/;
function failure(code, detail) { const error = new Error(code); error.code = code; if (detail) error.detail = detail; return error; }
function decodeDecision(record) {
  try {
    const envelope = JSON.parse(Buffer.from(record.rawBytes, 'base64').toString('utf8'));
    return JSON.parse(Buffer.from(envelope.eventBytes, 'base64').toString('utf8'));
  } catch { return null; }
}
// Calls visit({record, fileKey, position, segment}) for every record in stream order; position is the
// record's 1-based place in the whole stream, the streamRecordCount a cut at that record names.
async function walk(loaded, visit) {
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  let previous = null, position = 0;
  for (let index = 1; ; index += 1) {
    const bundle = await receipts.exportSegment(authority, index);
    const report = receipts.verifySegmentBundle(bundle, { publicKeys: authority.publicKeys,
      expectedContext: previous ? { streamId: authority.streamId, previous } : { streamId: authority.streamId } });
    if (!report.valid || report.chainStatus !== (index === 1 ? 'genesis-verified' : 'anchored-verified')) throw failure('SECVELOPE_RECEIPTS_INVALID');
    for (const file of JSON.parse(bundle.toString('utf8')).manifest.files) {
      for (const record of file.records) {
        position += 1;
        if (visit({ record, fileKey: file.key, position, segment: index }) === false) return;
      }
    }
    previous = report.segment;
    if (report.segment.latest) return;
  }
}
function view(entry) {
  return { id: entry.record.hash, eventId: entry.record.eventId, fileKey: entry.fileKey, ordinal: entry.record.ordinal,
    position: entry.position, segment: entry.segment, decision: decodeDecision(entry.record) };
}
async function loaded(project) { return state.loadState(project, { requirePolicy: false, allowMoved: true }); }
// The receipt whose id starts with `prefix` (8 to 64 lowercase hex characters). Refuses an ambiguous
// prefix (E_RECEIPT_AMBIGUOUS, with the matching ids) and an unknown one (E_RECEIPT_NOT_FOUND).
async function findReceipt(prefix, { project = process.cwd() } = {}) {
  const wanted = typeof prefix === 'string' ? prefix.toLowerCase() : '';
  if (!PREFIX.test(wanted)) throw failure('E_RECEIPT_ID');
  const matches = [];
  await walk(await loaded(project), entry => { if (entry.record.hash.startsWith(wanted)) matches.push(entry); return matches.length < 5; });
  if (!matches.length) throw failure('E_RECEIPT_NOT_FOUND');
  if (matches.length > 1) throw failure('E_RECEIPT_AMBIGUOUS', { ids: matches.map(entry => entry.record.hash) });
  return view(matches.at(0));
}
// The receipt the gate committed for one decision id (a hook call's tool_use_id), or null.
async function receiptForDecision(project, eventId) {
  let found = null;
  await walk(await loaded(project), entry => { if (entry.record.eventId === eventId) { found = entry; return false; } return true; });
  return found ? view(found) : null;
}
// The closed {tip, streamRecordCount} shape `secvelope verify --expected-cut` accepts, positioned at
// the receipt: verify passes while that exact record still holds that exact place in the stream.
function cutFor(receipt) {
  return { tip: { fileKey: receipt.fileKey, ordinal: receipt.ordinal, eventId: receipt.eventId, hash: receipt.id }, streamRecordCount: receipt.position };
}
// Saves the cut under .secvelope/reports (a private folder Secvelope already owns) and returns its path.
function saveCutHint(stateDir, receipt) {
  const directory = path.join(stateDir, 'reports');
  if (!fs.existsSync(directory)) fs.mkdirSync(directory, { mode: 0o700 });
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || !privateFs.owned(stat)) throw failure('SECVELOPE_STATE_UNSAFE');
  const file = path.join(directory, `receipt-${receipt.id.slice(0, 16)}.cut.json`);
  const temporary = `${file}.${process.pid}.tmp`;
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, JSON.stringify(cutFor(receipt)) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(temporary, file);
  return file;
}
module.exports = { findReceipt, receiptForDecision, cutFor, saveCutHint };
