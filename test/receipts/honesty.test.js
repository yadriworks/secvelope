// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// RECEIPT-HONESTY: Secvelope names in the key-id label and glob programs, verify
// reports that carry only what was checked, and retired signing keys bounded by
// the stream position where they were retired. RECEIPT-HONESTY-6 lives in
// test/remote.test.js.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const receipts = require('../../packages/core/src/receipts/index');
const primitives = require('../../packages/core/src/receipts/crypto-primitives');
const segments = require('../../packages/core/src/receipts/segments');
const signer = require('../../packages/core/src/receipts/signer');
const glob = require('../../packages/core/src/policy/glob');
const state = require('../../packages/cli/lib/state.cjs');
const { record, root, files, lines, enrolled } = require('./fixtures');
const { ownedRoot, updateManifest, ownedSigner, ownedLine, decision } = require('./storage-fixtures');
const { fixture, canonical, digest, position, options, record: fixtureRecord } = require('./verification-fixtures');

const STREAM = 'stream-1';
const LEGACY_LABEL = Buffer.from('736f652d686173682d636861696e2d6b65792d6964', 'hex');
const legacyKeyId = s => `k${crypto.createHmac('sha256', s).update(LEGACY_LABEL).digest('hex').slice(0, 16)}`;
const newKeyId = s => `k${crypto.createHmac('sha256', s).update('ringwall-hash-chain-key-id').digest('hex').slice(0, 16)}`;
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const REPORT_KEYS = ['valid', 'recordCount', 'signaturesVerified', 'structuralLinksVerified', 'chainVerified', 'chainStatus',
  'hmacVerified', 'externalCutVerified', 'completeness', 'errorCode', 'reason', 'brokenEventId', 'brokenOrdinal'];
const recovery = { code: 'RECEIPT_RECOVERY_REQUIRED' };

// Right after enroll/rotate and before any record of that generation.
function downgradeActive(folder) {
  const current = JSON.parse(fs.readFileSync(path.join(folder, 'stream-state.json'), 'utf8'));
  const secret = fs.readFileSync(path.join(folder, 'keys', `generation-${current.activeGeneration}`, 'hmac.bin'));
  updateManifest(folder, m => { m.version = 1; delete m.retires; m.chain.keyId = legacyKeyId(secret); });
}
function manifestOf(folder, generation) {
  return JSON.parse(fs.readFileSync(path.join(folder, 'keys', `generation-${generation}`, 'manifest.json'), 'utf8'));
}
function secretOf(folder, generation) { return fs.readFileSync(path.join(folder, 'keys', `generation-${generation}`, 'hmac.bin')); }
function inner(line) { return JSON.parse(Buffer.from(line.outer.eventBytes, 'base64').toString('utf8')); }
function positionOfLine(line) { const event = inner(line); return { fileKey: line.key, ordinal: line.ordinal, eventId: event.eventId, hash: event.hash }; }
function noAttested(report, label) {
  const found = Object.keys(report).filter(key => /attested/i.test(key));
  assert.deepEqual(found, [], `${label} carries ${found.join(', ')}`);
}
async function open(folder) { return receipts.keys.open({ root: folder, streamId: STREAM }); }
async function write(folder, authority, ids) {
  const writer = receipts.createWriter(authority);
  try { for (const id of ids) await writer.writeDecision(record(id)); await writer.check(); }
  finally { await writer.close(); }
}
function segmentOk(authority, raw) {
  return receipts.verifySegmentBundle(raw, { publicKeys: authority.publicKeys, expectedContext: { streamId: STREAM } });
}
function receiptsOk(folder, publicKeys) { return receipts.verifyReceipts(files(folder), { publicKeys, expectedStreamId: STREAM }); }
// A bundle over already-signed lines, in the shape of verification-fixtures, signed by `by`.
function signedBundle(by, fileRows, keyGeneration) {
  let tip = null, count = 0, capturedAt = null;
  const manifestFiles = fileRows.map(file => {
    const records = file.raws.map((raw, ordinal) => {
      const event = JSON.parse(Buffer.from(JSON.parse(raw.toString('utf8')).eventBytes, 'base64').toString('utf8'));
      tip = { fileKey: file.key, ordinal, eventId: event.eventId, hash: event.hash };
      capturedAt = event.timestamp; count += 1;
      return { ordinal, eventId: event.eventId, hash: event.hash, rawSha256: digest(raw), rawBytes: raw.toString('base64') };
    });
    const joined = Buffer.concat(file.raws);
    return { key: file.key, byteLength: joined.length, sha256: digest(joined), recordCount: records.length, records };
  });
  const unsigned = { type: 'ringwall-receipt-bundle', version: 1, key_id: by.keyId,
    manifest: { type: 'ringwall-receipt-manifest', version: 1, streamId: STREAM, keyGeneration, capturedAt,
      completeness: 'snapshot-cut', sourceChainAuthenticated: true, sourceChainContinuous: true, files: manifestFiles, recordCount: count, tip } };
  const signature = `ed25519:${crypto.sign(null, Buffer.from(canonical(unsigned)), by.privateKey).toString('base64')}`;
  return Buffer.from(`${canonical({ ...unsigned, signature })}\n`);
}
// A segment-1 seal in the closed seal schema, signed by `by`, ending at `tip`.
function signedSeal(by, { key, raws, first, tip, eventIds }) {
  const joined = Buffer.concat(raws);
  const seal = { type: 'ringwall-receipt-segment', version: 1, streamId: STREAM, segment: 1, previousSealSha256: null,
    keyGeneration: 1, sealedAt: '2026-01-01T00:00:00.000Z',
    start: { type: 'ringwall-receipt-start-anchor', version: 1, streamId: STREAM, first, previous: null },
    tip, recordCount: raws.length, streamRecordCount: raws.length,
    files: [{ key, firstOrdinal: 0, byteLength: joined.length, sha256: digest(joined), recordCount: raws.length }],
    eventIds: [...eventIds].sort() };
  const unsigned = { type: 'ringwall-receipt-seal', version: 1, key_id: by.keyId, seal };
  const signature = `ed25519:${crypto.sign(null, Buffer.from(canonical(unsigned)), by.privateKey).toString('base64')}`;
  return Buffer.from(`${canonical({ ...unsigned, signature })}\n`);
}
function nextDay(fileKey) {
  const day = fileKey.slice('events-'.length, 'events-'.length + 10);
  return new Date(Date.parse(`${day}T00:00:00.000Z`) + 86400000).toISOString();
}

test('RECEIPT-HONESTY-1: the key-id label is versioned; version 1 keeps the legacy bytes, version 2 uses the Secvelope label', () => {
  const s = Buffer.alloc(32, 0x11);
  assert.equal(primitives.deriveHmacKeyId(s, 2), 'kb64cca272fc0ec01');
  assert.equal(primitives.deriveHmacKeyId(s, 1), 'k950d342515e3e0cc');
  assert.equal(primitives.deriveHmacKeyId(s), 'kb64cca272fc0ec01');
  assert.equal(legacyKeyId(s), 'k950d342515e3e0cc');
  assert.equal(newKeyId(s), 'kb64cca272fc0ec01');
  assert.throws(() => primitives.deriveHmacKeyId(s, 3), { code: 'RECEIPT_INPUT_INVALID' });
});

test('RECEIPT-HONESTY-2: a fresh enrollment writes a version-2 manifest with the Secvelope key id', async t => {
  const { folder, writer } = await enrolled(t, receipts);
  await writer.writeDecision(record('fresh-1'));
  await writer.writeDecision(record('fresh-2'));
  const manifest = manifestOf(folder, 1);
  assert.equal(manifest.version, 2);
  assert.equal(manifest.retires, null);
  assert.equal(manifest.chain.keyId, newKeyId(secretOf(folder, 1)));
  const written = lines(folder);
  assert.equal(written.length, 2);
  for (const line of written) assert.equal(inner(line).keyId, manifest.chain.keyId);
});

test('RECEIPT-HONESTY-3: an old-label store keeps opening, writing, exporting and verifying; new generations use the new label', async t => {
  const folder = root(t);
  await receipts.keys.enroll({ root: folder, streamId: STREAM });
  downgradeActive(folder);
  let authority = await open(folder);
  await write(folder, authority, ['legacy-1', 'legacy-2', 'legacy-3']);
  const legacy = legacyKeyId(secretOf(folder, 1));
  for (const line of lines(folder)) assert.equal(inner(line).keyId, legacy);
  authority = await open(folder);
  const writer = receipts.createWriter(authority);
  await writer.check(); await writer.close();
  const segment = segmentOk(authority, await receipts.exportSegment(authority));
  assert.equal(segment.valid, true); assert.equal(segment.chainVerified, true);
  assert.equal(receiptsOk(folder, authority.publicKeys).valid, true);
  const retiredTip = positionOfLine(lines(folder).at(2));
  const gen1Kid = manifestOf(folder, 1).signer.keyId;
  const rotated = await receipts.keys.rotate(authority);
  const second = manifestOf(folder, 2);
  assert.equal(second.version, 2);
  assert.equal(second.chain.keyId, newKeyId(secretOf(folder, 2)));
  assert.equal(second.retires.keyId, gen1Kid);
  assert.deepEqual(second.retires.tip, retiredTip);
  await write(folder, rotated, ['current-1', 'current-2']);
  const all = lines(folder);
  assert.equal(all.length, 5);
  for (const line of all.slice(3)) assert.equal(inner(line).keyId, second.chain.keyId);
  const reopened = await open(folder);
  await receipts.createStoreCheck(reopened)();
  const after = segmentOk(reopened, await receipts.exportSegment(reopened));
  assert.equal(after.valid, true); assert.equal(after.chainVerified, true);
  assert.equal(receiptsOk(folder, reopened.publicKeys).valid, true);

  // Legacy rotation: both generations written as version 1; nothing is marked retired.
  const old = root(t);
  await receipts.keys.enroll({ root: old, streamId: STREAM });
  downgradeActive(old);
  await receipts.keys.rotate(await open(old));
  downgradeActive(old);
  const legacyRotated = await open(old);
  await write(old, legacyRotated, ['old-rotated-1']);
  const again = await open(old);
  assert.equal(inner(lines(old).at(0)).keyId, legacyKeyId(secretOf(old, 2)));
  assert.equal(receiptsOk(old, again.publicKeys).valid, true);
  assert.equal(segmentOk(again, await receipts.exportSegment(again)).valid, true);
  assert.equal(again.publicKeys.keys.length, 2);
  for (const entry of again.publicKeys.keys) assert.deepEqual(Object.keys(entry).sort(), ['crv', 'kid', 'kty', 'use', 'x']);
});

test('RECEIPT-HONESTY-4: manifest versions are checked, never decrease, and unknown versions fail closed', async t => {
  const first = ownedRoot(t);
  await receipts.keys.enroll({ root: first, streamId: STREAM });
  assert.equal(manifestOf(first, 1).version, 2);
  const gen1Cases = [
    ['v2 with the legacy key id', (m, s) => { m.chain.keyId = legacyKeyId(s); }],
    ['v1 with the new key id', (m, s) => { m.version = 1; delete m.retires; m.chain.keyId = newKeyId(s); }],
    ['version 3', m => { m.version = 3; }],
    ['generation 1 with a retirement', m => { m.retires = { keyId: m.signer.keyId, at: '2026-01-01T00:00:00.000Z', tip: null }; }],
  ];
  for (const [label, edit] of gen1Cases) {
    const folder = ownedRoot(t);
    await receipts.keys.enroll({ root: folder, streamId: STREAM });
    const secret = secretOf(folder, 1);
    updateManifest(folder, m => edit(m, secret));
    await assert.rejects(open(folder), recovery, label);
  }
  const gen2Cases = [
    ['retires null', m => { m.retires = null; }],
    ['retires names another key', m => { m.retires.keyId = m.signer.keyId; }],
    ['malformed at', m => { m.retires.at = '2026-01-01'; }],
    ['malformed tip', m => { m.retires.tip = { fileKey: 'events-2026-01-01.jsonl', ordinal: 0, eventId: 'x', hash: 'a'.repeat(64), extra: true }; }],
    ['negative tip ordinal', m => { m.retires.tip = { fileKey: 'events-2026-01-01.jsonl', ordinal: -1, eventId: 'x', hash: 'a'.repeat(64) }; }],
    ['version 1 after version 2', null],
  ];
  for (const [label, edit] of gen2Cases) {
    const folder = ownedRoot(t);
    await receipts.keys.rotate(await receipts.keys.enroll({ root: folder, streamId: STREAM }));
    if (edit) updateManifest(folder, edit); else downgradeActive(folder);
    await assert.rejects(open(folder), recovery, label);
  }
  const unchanged = ownedRoot(t);
  await receipts.keys.rotate(await receipts.keys.enroll({ root: unchanged, streamId: STREAM }));
  updateManifest(unchanged, () => {});
  assert.equal((await open(unchanged)).publicKeys.keys.length, 2);
});

test('RECEIPT-HONESTY-5: compiled glob programs carry the Secvelope normalization label', () => {
  const program = glob.compileGlobProgram('**/.env');
  assert.equal(program.normalization, 'secvelope-path-v1');
  assert.equal(program.version, 1);
});

test('RECEIPT-HONESTY-7: no tracked file carries the internal codename', () => {
  const repo = path.resolve(__dirname, '..', '..');
  const word = new RegExp(`\\b${['s', 'o', 'e'].join('')}\\b`, 'i');
  const offending = [];
  for (const name of execFileSync('git', ['ls-files', '-z'], { cwd: repo, encoding: 'utf8' }).split('\0').filter(Boolean)) {
    const file = path.join(repo, name);
    let stat;
    try { stat = fs.lstatSync(file); } catch (_) { continue; }
    if (!stat.isFile()) continue;
    if (word.test(fs.readFileSync(file, 'utf8'))) offending.push(name);
  }
  assert.deepEqual(offending, [], `codename found in: ${offending.join(', ')}`);
});

test('RECEIPT-HONESTY-8: library reports carry no attested flag, valid or invalid', async t => {
  const f = fixture(), first = f.event(), second = f.event(fixtureRecord('decision-2'), { previousHash: first.hash });
  const day = [{ key: 'events-2026-01-01.jsonl', raw: Buffer.concat([f.line(first), f.line(second)]) }];
  const valid = receipts.verifyReceipts(day, options(f));
  assert.equal(valid.valid, true);
  noAttested(valid, 'valid verifyReceipts');
  noAttested(receipts.verifyReceipts(day, { ...options(f), publicKeys: 'not a key' }), 'invalid verifyReceipts');
  const bundleOptions = { publicKeys: f.publicKeys, expectedContext: { streamId: STREAM } };
  const raw = f.signBundle(f.bundle([{ key: 'events-2026-01-01.jsonl', events: [first, second] }]));
  const bundle = receipts.verifyBundle(raw, bundleOptions);
  assert.equal(bundle.valid, true);
  assert.deepEqual(Object.keys(bundle), REPORT_KEYS);
  noAttested(bundle, 'valid verifyBundle');
  const broken = receipts.verifyBundle(Buffer.from(raw.toString('utf8').replace('"recordCount":2', '"recordCount":3')), bundleOptions);
  assert.equal(broken.valid, false);
  noAttested(broken, 'invalid verifyBundle');
  const explained = receipts.explain(f.line(first), options(f));
  assert.equal(explained.valid, true);
  noAttested(explained, 'valid explain');
  noAttested(receipts.explain(Buffer.from('{}\n'), options(f)), 'invalid explain');
  const { authority, writer } = await enrolled(t, receipts);
  await writer.writeDecision(record('segment-1'));
  const exported = await receipts.exportSegment(authority);
  const segment = segmentOk(authority, exported);
  assert.equal(segment.valid, true);
  assert.deepEqual(Object.keys(segment), [...REPORT_KEYS, 'segment']);
  noAttested(segment, 'valid verifySegmentBundle');
  const badSegment = segmentOk(authority, Buffer.from(exported.toString('utf8').replace('"latest":true', '"latest":false')));
  assert.equal(badSegment.valid, false);
  noAttested(badSegment, 'invalid verifySegmentBundle');
});

test('RECEIPT-HONESTY-9: secvelope verify output carries no attested flag, valid or invalid', async t => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-honesty-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  await state.initialize(dir);
  const report = await state.verifySegments(await state.loadState(dir));
  assert.equal(report.valid, true);
  assert.equal(report.recordCount, 3);
  noAttested(report, 'valid secvelope verify');
  const folder = path.join(dir, '.secvelope', 'store', 'receipts');
  const file = path.join(folder, fs.readdirSync(folder).sort().at(0));
  const text = fs.readFileSync(file, 'utf8'), end = text.indexOf('\n');
  const outer = JSON.parse(text.slice(0, end));
  const signature = outer.signature, at = 'ed25519:'.length + 10;
  outer.signature = `${signature.slice(0, at)}${signature.at(at) === 'A' ? 'B' : 'A'}${signature.slice(at + 1)}`;
  const mode = fs.statSync(file).mode & 0o777;
  fs.writeFileSync(file, `${canonical(outer)}${text.slice(end)}`);
  assert.equal(fs.statSync(file).mode & 0o777, mode);
  const failed = await state.verifySegments(await state.loadState(dir));
  assert.equal(failed.valid, false);
  noAttested(failed, 'invalid secvelope verify');
});

test('RECEIPT-HONESTY-10: rotation marks the retired key with its retirement position in the public keys document', async t => {
  const { folder, authority, writer } = await enrolled(t, receipts);
  await writer.writeDecision(record('published-1'));
  await writer.writeDecision(record('published-2'));
  await writer.close();
  const tip = positionOfLine(lines(folder).at(1));
  const gen1Kid = manifestOf(folder, 1).signer.keyId;
  const rotated = await receipts.keys.rotate(await open(folder));
  assert.ok(authority);
  const entries = rotated.publicKeys.keys;
  assert.equal(entries.length, 2);
  assert.deepEqual(Object.keys(entries.at(0)).sort(), ['crv', 'kid', 'kty', 'use', 'x']);
  const retired = entries.at(1);
  assert.equal(retired.kid, gen1Kid);
  assert.deepEqual(Object.keys(retired).sort(), ['crv', 'kid', 'kty', 'retired', 'use', 'x']);
  assert.deepEqual(Object.keys(retired.retired).sort(), ['at', 'tip']);
  assert.match(retired.retired.at, TIMESTAMP_RE);
  assert.deepEqual(retired.retired.tip, tip);
  const retires = manifestOf(folder, 2).retires;
  assert.deepEqual(retires, { keyId: gen1Kid, at: retired.retired.at, tip });
});

test('RECEIPT-HONESTY-11: a copy of a retired key cannot extend the stream past its retirement position', async t => {
  const { folder, writer } = await enrolled(t, receipts);
  await writer.writeDecision(record('honest-1'));
  await writer.writeDecision(record('honest-2'));
  await writer.close();
  const gen1 = ownedSigner(folder, STREAM);
  const rotated = await receipts.keys.rotate(await open(folder));
  const publicKeys = rotated.publicKeys;
  const honest = lines(folder), tipLine = honest.at(-1), tip = positionOfLine(tipLine);
  const tipEvent = inner(tipLine);
  const forged = ownedLine(gen1, decision('forged-after-retirement'), tipEvent.timestamp, tipEvent.hash);
  const forgedPosition = { fileKey: tip.fileKey, ordinal: tip.ordinal + 1, eventId: forged.event.eventId, hash: forged.event.hash };
  const day = files(folder);
  assert.equal(day.length, 1);
  const extended = [{ key: day.at(0).key, raw: Buffer.concat([day.at(0).raw, forged.raw]) }];

  // (i) receipt lines
  const report = receipts.verifyReceipts(extended, { publicKeys, expectedStreamId: STREAM });
  assert.equal(report.valid, false);
  assert.equal(report.reason, 'retired-key');
  assert.equal(report.brokenEventId, forged.event.eventId);
  assert.equal(receipts.verifyReceipts(day, { publicKeys, expectedStreamId: STREAM }).valid, true);

  // (ii) a whole-stream bundle signed by the retired key
  const bundle = signedBundle(gen1, [{ key: day.at(0).key, raws: [...honest.map(line => line.raw), forged.raw] }], 1);
  const bundleReport = receipts.verifyBundle(bundle, { publicKeys, expectedContext: { streamId: STREAM } });
  assert.equal(bundleReport.valid, false);
  assert.equal(bundleReport.reason, 'retired-key');

  // (iii) a seal signed by the retired key
  const trust = signer.admitPublicTrust(publicKeys);
  const first = positionOfLine(honest.at(0));
  const pastTip = signedSeal(gen1, { key: tip.fileKey, raws: [...honest.map(line => line.raw), forged.raw], first, tip: forgedPosition,
    eventIds: [...honest.map(line => inner(line).eventId), forged.event.eventId] });
  assert.equal(segments.sealValid(segments.parseSeal(pastTip), { streamId: STREAM, index: 1, trust }), false);
  const atTip = signedSeal(gen1, { key: tip.fileKey, raws: honest.map(line => line.raw), first, tip,
    eventIds: honest.map(line => inner(line).eventId) });
  assert.equal(segments.sealValid(segments.parseSeal(atTip), { streamId: STREAM, index: 1, trust }), true);

  // (iv) explain has only the day
  const later = ownedLine(gen1, decision('forged-next-day'), nextDay(tip.fileKey), '0');
  assert.equal(receipts.explain(later.raw, { publicKeys, expectedStreamId: STREAM }).valid, false);
  assert.equal(receipts.explain(honest.at(0).raw, { publicKeys, expectedStreamId: STREAM }).valid, true);
});

test('RECEIPT-HONESTY-12: honest history signed before rotation keeps verifying', async t => {
  const { folder, authority, writer } = await enrolled(t, receipts);
  await writer.writeDecision(record('before-1'));
  await writer.writeDecision(record('before-2'));
  await writer.close();
  const exportedBefore = await receipts.exportBundle(await open(folder));
  assert.ok(authority);
  const rotated = await receipts.keys.rotate(await open(folder));
  const publicKeys = rotated.publicKeys;
  assert.equal(Object.hasOwn(publicKeys.keys.at(1), 'retired'), true);
  const beforeReport = receipts.verifyBundle(exportedBefore, { publicKeys, expectedContext: { streamId: STREAM } });
  assert.equal(beforeReport.valid, true);
  await write(folder, rotated, ['after-1', 'after-2']);
  const reopened = await open(folder);
  const all = receiptsOk(folder, reopened.publicKeys);
  assert.equal(all.valid, true); assert.equal(all.recordCount, 4);
  const now = receipts.verifyBundle(await receipts.exportBundle(reopened), { publicKeys: reopened.publicKeys, expectedContext: { streamId: STREAM } });
  assert.equal(now.valid, true); assert.equal(now.recordCount, 4);

  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-honesty-rotated-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  await state.initialize(dir);
  const loaded = await state.loadState(dir);
  const project = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  const projectRotated = await receipts.keys.rotate(project);
  const projectWriter = receipts.createWriter(projectRotated);
  try { await projectWriter.writeDecision(record('project-after-rotation')); } finally { await projectWriter.close(); }
  const verified = await state.verifySegments(await state.loadState(dir));
  assert.equal(verified.valid, true);
  assert.equal(verified.recordCount, 4);
});

test('RECEIPT-HONESTY-13: a key retired before any record verifies nothing', async t => {
  const folder = ownedRoot(t);
  await receipts.keys.enroll({ root: folder, streamId: STREAM });
  const gen1 = ownedSigner(folder, STREAM);
  const rotated = await receipts.keys.rotate(await open(folder));
  const entry = rotated.publicKeys.keys.at(1);
  assert.equal(entry.kid, gen1.keyId);
  assert.equal(entry.retired.tip, null);
  const timestamp = new Date().toISOString();
  const forged = ownedLine(gen1, decision('forged-genesis'), timestamp, '0');
  const report = receipts.verifyReceipts([{ key: `events-${timestamp.slice(0, 10)}.jsonl`, raw: forged.raw }],
    { publicKeys: rotated.publicKeys, expectedStreamId: STREAM });
  assert.equal(report.valid, false);
  assert.equal(report.reason, 'retired-key');
});

test('RECEIPT-HONESTY-14: a published retirement is admitted only in its closed shape', () => {
  const f = fixture(), first = f.event(), second = f.event(fixtureRecord('decision-2'), { previousHash: first.hash });
  const day = [{ key: 'events-2026-01-01.jsonl', raw: Buffer.concat([f.line(first), f.line(second)]) }];
  const check = entry => receipts.verifyReceipts(day, { publicKeys: { keys: [entry] }, expectedStreamId: STREAM });
  const tip = position(second, 1);
  const wellFormed = check({ ...f.published, retired: { at: '2026-01-02T00:00:00.000Z', tip } });
  assert.equal(wellFormed.valid, true);
  assert.equal(check({ ...f.published, retired: { at: '2026-01-02T00:00:00.000Z', tip: position(first, 0) } }).reason, 'retired-key');
  assert.equal(check({ ...f.published, retired: { at: '2026-01-02T00:00:00.000Z', tip: null } }).reason, 'retired-key');
  const at = '2026-01-02T00:00:00.000Z';
  const rejected = [
    ['retired: true', { ...f.published, retired: true }],
    ['retired without tip', { ...f.published, retired: { at } }],
    ['extra member in retired', { ...f.published, retired: { at, tip, extra: 1 } }],
    ['date-only at', { ...f.published, retired: { at: '2026-01-01', tip } }],
    ['tip with an extra key', { ...f.published, retired: { at, tip: { ...tip, extra: 1 } } }],
    ['negative tip ordinal', { ...f.published, retired: { at, tip: { ...tip, ordinal: -1 } } }],
    ['non-hex tip hash', { ...f.published, retired: { at, tip: { ...tip, hash: 'z'.repeat(64) } } }],
    ['unknown top-level member', { ...f.published, notAfter: at }],
  ];
  for (const [label, entry] of rejected) {
    const report = check(entry);
    assert.equal(report.valid, false, label);
    assert.equal(report.reason, 'trust', label);
  }
  const plain = check(f.published);
  assert.equal(plain.valid, true);
  assert.deepEqual(receipts.verifyReceipts(day, options(f)), plain);
});
