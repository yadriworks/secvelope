// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { receipts } = require('@yadriworks/secvelope-core');
const { record, root, files } = require('./fixtures');
const { runtimeCopy, replaceOnce, child, until } = require('./process-fixtures');
const { inventory, copyOwnedTree, canonical, ownedSigner } = require('./storage-fixtures');
const { fixture, position } = require('./verification-fixtures');

const FIXED_CLOCK = "const intrinsicNow = () => Date.parse('2026-01-02T12:00:00.000Z');";
const DAILY_CLOCK = "const intrinsicNow = () => { process.secvelopeDay = (process.secvelopeDay || 0) + 1; return Date.parse('2026-01-01T12:00:00.000Z') + process.secvelopeDay * 86400000; };";
const COUNT_ROWS = 'rows.push(row); process.secvelopeRowsInspected = (process.secvelopeRowsInspected || 0) + 1;';
const WRITE_MANY = `
const spec=JSON.parse(process.argv.at(2));if(spec.noFsync)require('node:fs').fsyncSync=()=>{};
const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const a=await receipts.keys.open({root:process.argv.at(1),streamId:'stream-1'}),w=receipts.createWriter(a);
const out={committed:0,errors:[],acks:[],maxRows:0,last:null};
for(let i=0;i<spec.count;i++){process.secvelopeRowsInspected=0;
 try{const ack=await w.writeDecision({...spec.base,decisionId:spec.prefix+String(i).padStart(5,'0')});
  if(ack.committed&&!ack.duplicate)out.committed+=1;out.last=ack;if(spec.keepAcks)out.acks.push(ack);}
 catch(e){out.errors.push(e.code||'fixture-error');}
 out.maxRows=Math.max(out.maxRows,process.secvelopeRowsInspected||0);}
await w.close();process.stdout.write(JSON.stringify(out));})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;

function cappedCopy(t, { records, files: maxFiles, bytes, clock, countRows } = {}) {
  const copy = runtimeCopy(t);
  if (bytes) replaceOnce(copy.destination, 'src/receipts/segments.js', 'const SEGMENT_MAX_BYTES = 6815744;', `const SEGMENT_MAX_BYTES = ${bytes};`);
  if (records) replaceOnce(copy.destination, 'src/receipts/segments.js', 'const SEGMENT_MAX_RECORDS = 1000;', `const SEGMENT_MAX_RECORDS = ${records};`);
  if (maxFiles) replaceOnce(copy.destination, 'src/receipts/segments.js', 'const SEGMENT_MAX_FILES = 31;', `const SEGMENT_MAX_FILES = ${maxFiles};`);
  if (clock) replaceOnce(copy.destination, 'src/receipts/writer.js', 'const intrinsicNow = Date.now;', clock);
  if (countRows) replaceOnce(copy.destination, 'src/receipts/history.js', 'rows.push(row);', COUNT_ROWS);
  return copy;
}
async function writeMany(t, copy, folder, spec, timeoutMs = 60000) {
  const result = await child(t, copy.folder, WRITE_MANY, [folder, JSON.stringify({ base: record(), ...spec })], timeoutMs).done;
  assert.equal(result.code, 0, result.stderr);
  return JSON.parse(result.stdout);
}
async function segmentedStore(t, count = 10, records = 3) {
  const folder = root(t, 'receipt-segmented-');
  await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
  const out = await writeMany(t, cappedCopy(t, { records, clock: FIXED_CLOCK }), folder, { count, prefix: 'seg-', keepAcks: true });
  assert.deepEqual(out.errors, []); assert.equal(out.committed, count);
  const seals = fs.readdirSync(path.join(folder, 'segments')).filter(name => name.endsWith('.seal'));
  assert.equal(seals.length, Math.ceil(count / records) - 1);
  return { folder, acks: out.acks };
}
function copyStore(t, source) {
  const destination = path.join(root(t, 'receipt-segment-copy-'), 'store');
  copyOwnedTree(source, destination);
  return destination;
}
function segmentFile(folder, index) {
  const dir = index === 1 ? path.join(folder, 'receipts') : path.join(folder, 'segments', String(index).padStart(6, '0'));
  return path.join(dir, fs.readdirSync(dir).sort().at(0));
}
function sealFile(folder, index) { return path.join(folder, 'segments', `${String(index).padStart(6, '0')}.seal`); }
function flipByte(file) { const bytes = fs.readFileSync(file), at = bytes.length - 10; bytes.writeUInt8(bytes.readUInt8(at) ^ 1, at); fs.writeFileSync(file, bytes); }
function dropLine(file, first) {
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
  if (first) lines.shift(); else lines.pop();
  fs.writeFileSync(file, lines.length ? `${lines.join('\n')}\n` : '');
}
function innerEvent(line) { return JSON.parse(Buffer.from(JSON.parse(line).eventBytes, 'base64').toString('utf8')); }
async function verifyAll(authority) {
  const seen = new Set();
  let previous = null, recordCount = 0;
  for (let index = 1; ; index += 1) {
    let bundle;
    try { bundle = await receipts.exportSegment(authority, index); }
    catch (error) { return { valid: false, errorCode: error.code, brokenSegment: index, recordCount }; }
    const report = receipts.verifySegmentBundle(bundle, { publicKeys: authority.publicKeys,
      expectedContext: previous ? { streamId: authority.streamId, previous } : { streamId: authority.streamId } });
    if (!report.valid || report.chainStatus !== (index === 1 ? 'genesis-verified' : 'anchored-verified'))
      return { valid: false, reason: report.reason, brokenSegment: index, recordCount };
    for (const file of JSON.parse(bundle.toString('utf8')).manifest.files) {
      for (const item of file.records) {
        if (seen.has(item.eventId)) return { valid: false, reason: 'duplicate', brokenSegment: index, recordCount };
        seen.add(item.eventId);
      }
    }
    recordCount += report.recordCount; previous = report.segment;
    if (report.segment.latest) return { valid: true, recordCount, segmentCount: index };
  }
}
const recovery = { code: 'RECEIPT_RECOVERY_REQUIRED' };

test('SEGMENT-1: 12,000 decisions in one UTC day never refuse and each commit inspects at most one segment', { timeout: 900000 }, async t => {
  const folder = root(t, 'receipt-bulk-');
  await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
  const copy = cappedCopy(t, { records: 50, clock: FIXED_CLOCK, countRows: true });
  const out = await writeMany(t, copy, folder, { count: 12000, prefix: 'bulk-', noFsync: true }, 900000);
  assert.deepEqual(out.errors, []);
  assert.equal(out.committed, 12000);
  assert.ok(out.maxRows > 0 && out.maxRows <= 50, `rows inspected in one commit: ${out.maxRows}`);
  assert.equal(out.last.ordinal, 11999);
  const names = fs.readdirSync(path.join(folder, 'segments'));
  assert.equal(names.filter(name => name.endsWith('.seal')).length, 239);
  assert.equal(names.filter(name => !name.endsWith('.seal')).length, 239);
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  assert.deepEqual(await verifyAll(authority), { valid: true, recordCount: 12000, segmentCount: 240 });
  const writer = receipts.createWriter(authority); t.after(() => writer.close());
  const next = await writer.writeDecision(record('after-bulk'));
  assert.equal(next.committed, true); assert.equal(next.duplicate, false);
});

test('SEGMENT-2: a day-file cap rolls the segment and the chain carries across the boundary', async t => {
  const folder = root(t, 'receipt-days-');
  await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
  const out = await writeMany(t, cappedCopy(t, { files: 2, clock: DAILY_CLOCK }), folder, { count: 5, prefix: 'day-', keepAcks: true });
  assert.deepEqual(out.errors, []);
  assert.deepEqual(out.acks.map(ack => [ack.fileKey, ack.ordinal]), [['events-2026-01-02.jsonl', 0], ['events-2026-01-03.jsonl', 0],
    ['events-2026-01-04.jsonl', 0], ['events-2026-01-05.jsonl', 0], ['events-2026-01-06.jsonl', 0]]);
  assert.deepEqual(fs.readdirSync(path.join(folder, 'segments')).sort(), ['000001.seal', '000002', '000002.seal', '000003']);
  const seal = JSON.parse(fs.readFileSync(sealFile(folder, 1), 'utf8')).seal;
  assert.deepEqual(seal.files.map(file => file.key), ['events-2026-01-02.jsonl', 'events-2026-01-03.jsonl']);
  const carried = innerEvent(fs.readFileSync(segmentFile(folder, 2), 'utf8').split('\n').at(0));
  assert.deepEqual(carried.chainCarry, { previousKey: 'events-2026-01-03.jsonl' });
  assert.equal(carried.previousHash, out.acks.at(1).hash);
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  assert.deepEqual(await verifyAll(authority), { valid: true, recordCount: 5, segmentCount: 3 });
});

test('SEGMENT-3: replay of a decision in a sealed segment returns the original receipt; changed semantics conflict', async t => {
  const { folder, acks } = await segmentedStore(t, 7, 3);
  assert.ok(JSON.parse(fs.readFileSync(sealFile(folder, 1), 'utf8')).seal.eventIds.includes('seg-00000'));
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  const writer = receipts.createWriter(authority); t.after(() => writer.close());
  const before = inventory(folder);
  assert.deepEqual(await writer.writeDecision({ ...record(), decisionId: 'seg-00000' }), { ...acks.at(0), duplicate: true });
  await assert.rejects(writer.writeDecision({ ...record(), decisionId: 'seg-00000', toolName: 'Write' }), { code: 'RECEIPT_ID_CONFLICT' });
  assert.deepEqual(inventory(folder), before);
});

test('SEGMENT-4: tamper or deletion at the head boundary refuses open and commit and preserves evidence', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const mutations = {
    'last seal changed': store => flipByte(sealFile(store, 3)),
    'previous seal changed': store => flipByte(sealFile(store, 2)),
    'seal deleted': store => fs.unlinkSync(sealFile(store, 2)),
    'sealed segment deleted': store => fs.rmSync(path.join(store, 'segments', '000003'), { recursive: true }),
    'first receipt of the open segment deleted': store => dropLine(segmentFile(store, 4), true),
    'unexpected segment entry': store => fs.writeFileSync(path.join(store, 'segments', 'unexpected'), 'x', { mode: 0o600 }),
  };
  for (const [name, mutate] of Object.entries(mutations)) {
    const store = copyStore(t, folder);
    const writer = receipts.createWriter(await receipts.keys.open({ root: store, streamId: 'stream-1' }));
    t.after(() => writer.close());
    mutate(store);
    const before = inventory(store);
    await assert.rejects(receipts.keys.open({ root: store, streamId: 'stream-1' }), recovery, name);
    await assert.rejects(writer.writeDecision(record(`after-${name.replaceAll(' ', '-')}`)), recovery, name);
    assert.deepEqual(inventory(store), before, name);
  }
});

test('SEGMENT-5: tamper or deletion inside sealed segments is caught by segment export and full verification', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const cases = [
    ['last receipt of segment 1 deleted', store => dropLine(segmentFile(store, 1), false), 1],
    ['first receipt of segment 2 deleted', store => dropLine(segmentFile(store, 2), true), 2],
    ['segment 2 replaced by segment 3 bytes', store => fs.writeFileSync(segmentFile(store, 2), fs.readFileSync(segmentFile(store, 3))), 2],
    ['seal 1 changed', store => flipByte(sealFile(store, 1)), 1],
  ];
  for (const [name, mutate, broken] of cases) {
    const store = copyStore(t, folder);
    mutate(store);
    const authority = await receipts.keys.open({ root: store, streamId: 'stream-1' });
    await assert.rejects(receipts.exportSegment(authority, broken), recovery, name);
    const report = await verifyAll(authority);
    assert.equal(report.valid, false, name); assert.equal(report.brokenSegment, broken, name);
  }
});

test('SEGMENT-6: wrong keys never verify a segment bundle or admit a seal', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  const other = root(t, 'receipt-other-keys-');
  const stranger = await receipts.keys.enroll({ root: other, streamId: 'stream-1' });
  for (const index of [1, 2, 4]) {
    const report = receipts.verifySegmentBundle(await receipts.exportSegment(authority, index), { publicKeys: stranger.publicKeys, expectedContext: { streamId: 'stream-1' } });
    assert.equal(report.valid, false); assert.equal(report.signaturesVerified, false);
  }
  const store = copyStore(t, folder), file = sealFile(store, 3), value = JSON.parse(fs.readFileSync(file, 'utf8'));
  const pair = crypto.generateKeyPairSync('ed25519');
  const keyId = crypto.createHash('sha256').update(pair.publicKey.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
  const unsigned = { type: value.type, version: value.version, key_id: keyId, seal: value.seal };
  const signature = `ed25519:${crypto.sign(null, Buffer.from(canonical(unsigned)), pair.privateKey).toString('base64')}`;
  fs.writeFileSync(file, `${canonical({ ...unsigned, signature })}\n`, { mode: 0o600 });
  await assert.rejects(receipts.keys.open({ root: store, streamId: 'stream-1' }), recovery);
  const first = receipts.verifySegmentBundle(await receipts.exportSegment(authority, 1), { publicKeys: authority.publicKeys, expectedContext: { streamId: 'stream-1' } });
  const skipped = receipts.verifySegmentBundle(await receipts.exportSegment(authority, 3), { publicKeys: authority.publicKeys, expectedContext: { streamId: 'stream-1', previous: first.segment } });
  assert.equal(first.valid, true); assert.equal(skipped.valid, false);
  const foreign = (await segmentedStore(t, 10, 3)).folder, foreignAuthority = await receipts.keys.open({ root: foreign, streamId: 'stream-1' });
  const foreignFirst = receipts.verifySegmentBundle(await receipts.exportSegment(foreignAuthority, 1), { publicKeys: foreignAuthority.publicKeys, expectedContext: { streamId: 'stream-1' } });
  const both = { keys: [...authority.publicKeys.keys, ...foreignAuthority.publicKeys.keys] };
  const spliced = receipts.verifySegmentBundle(await receipts.exportSegment(authority, 2), { publicKeys: both, expectedContext: { streamId: 'stream-1', previous: foreignFirst.segment } });
  assert.equal(foreignFirst.valid, true); assert.equal(spliced.valid, false);
});

test('SEGMENT-7: segment bundles state their anchoring, export deterministically and never pass as whole-stream bundles', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  const options = { publicKeys: authority.publicKeys, expectedContext: { streamId: 'stream-1' } };
  const first = await receipts.exportSegment(authority, 1);
  assert.deepEqual(await receipts.exportSegment(authority, 1), first);
  const one = receipts.verifySegmentBundle(first, options);
  assert.equal(one.chainStatus, 'genesis-verified'); assert.equal(one.segment.sealed, true); assert.equal(one.segment.latest, false);
  const second = await receipts.exportSegment(authority, 2);
  const alone = receipts.verifySegmentBundle(second, options);
  assert.equal(alone.valid, true); assert.equal(alone.chainVerified, true); assert.equal(alone.chainStatus, 'seal-anchored');
  assert.equal(receipts.verifySegmentBundle(second, { ...options, expectedContext: { streamId: 'stream-1', previous: one.segment } }).chainStatus, 'anchored-verified');
  const latest = receipts.verifySegmentBundle(await receipts.exportSegment(authority), options);
  assert.deepEqual([latest.segment.index, latest.segment.latest, latest.segment.sealed, latest.segment.streamRecordCount], [4, true, false, 10]);
  await assert.rejects(receipts.exportBundle(authority), { code: 'RECEIPT_LIMIT_EXCEEDED' });
  assert.equal(receipts.verifyBundle(first, options).valid, false);
  for (const index of [5, 0, 1.5]) await assert.rejects(receipts.exportSegment(authority, index), { code: 'RECEIPT_INPUT_INVALID' });
  const signer = ownedSigner(folder, 'stream-1'), bundle = JSON.parse(second.toString('utf8'));
  const resign = manifest => {
    const unsigned = { type: bundle.type, version: bundle.version, key_id: bundle.key_id, manifest };
    return Buffer.from(`${canonical({ ...unsigned, signature: `ed25519:${crypto.sign(null, Buffer.from(canonical(unsigned)), signer.privateKey).toString('base64')}` })}\n`);
  };
  assert.equal(receipts.verifySegmentBundle(resign(bundle.manifest), options).valid, true);
  for (const mutate of [m => { m.streamRecordCount += 1; }, m => { m.previousSeal = null; }, m => { m.seal = m.previousSeal; }, m => { m.segment = 3; },
    m => { m.start.previous.ordinal += 1; }, m => { m.files.at(0).firstOrdinal += 1; }]) {
    const manifest = JSON.parse(JSON.stringify(bundle.manifest)); mutate(manifest);
    assert.equal(receipts.verifySegmentBundle(resign(manifest), options).valid, false);
  }
});

test('SEGMENT-8: a crash after a durable seal resumes in the next segment; a torn seal requires recovery', async t => {
  for (const phase of ['after-seal', 'torn-seal']) {
    const folder = root(t, `receipt-${phase}-`);
    await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
    const copy = cappedCopy(t, { records: 2 });
    if (phase === 'after-seal') replaceOnce(copy.destination, 'src/receipts/writer.js', 'backend.writeSealFile(bound.root, sealIndex, seal.bytes);',
      "backend.writeSealFile(bound.root, sealIndex, seal.bytes); throw Error('fixture-after-seal');");
    else replaceOnce(copy.destination, 'src/store/local-backend.js', 'writeFileExclusive(sealPath(root, index), bytes);',
      "writeFileExclusive(sealPath(root, index), bytes.subarray(0, Math.floor(bytes.length / 2))); throw Error('fixture-torn-seal');");
    const out = await writeMany(t, copy, folder, { count: 3, prefix: 'crash-' });
    assert.equal(out.committed, 2); assert.deepEqual(out.errors, ['RECEIPT_STORAGE_UNAVAILABLE']);
    assert.deepEqual(fs.readdirSync(path.join(folder, 'segments')), ['000001.seal']);
    if (phase === 'torn-seal') {
      const before = inventory(folder);
      await assert.rejects(receipts.keys.open({ root: folder, streamId: 'stream-1' }), recovery);
      assert.deepEqual(inventory(folder), before);
      continue;
    }
    const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
    const writer = receipts.createWriter(authority); t.after(() => writer.close());
    const retried = await writer.writeDecision({ ...record(), decisionId: 'crash-00002' });
    assert.equal(retried.committed, true); assert.equal(retried.duplicate, false);
    assert.deepEqual(fs.readdirSync(path.join(folder, 'segments')).sort(), ['000001.seal', '000002']);
    assert.deepEqual(await verifyAll(authority), { valid: true, recordCount: 3, segmentCount: 2 });
  }
});

test('SEGMENT-9: an existing single-segment store keeps its bytes and verification, then rolls without rewriting them', async t => {
  const folder = root(t, 'receipt-legacy-');
  const authority = await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
  const writer = receipts.createWriter(authority);
  for (const id of ['legacy-1', 'legacy-2', 'legacy-3', 'legacy-4']) await writer.writeDecision(record(id));
  await writer.close();
  assert.equal(fs.existsSync(path.join(folder, 'segments')), false);
  const legacy = inventory(folder).filter(([name]) => name.startsWith('receipts'));
  const bundle = await receipts.exportBundle(authority);
  assert.deepEqual(await receipts.exportBundle(authority), bundle);
  assert.equal(receipts.verifyBundle(bundle, { publicKeys: authority.publicKeys, expectedContext: { streamId: 'stream-1' } }).chainStatus, 'genesis-verified');
  assert.equal(receipts.verifyReceipts(files(folder), { publicKeys: authority.publicKeys, expectedStreamId: 'stream-1' }).chainStatus, 'genesis-verified');
  const only = receipts.verifySegmentBundle(await receipts.exportSegment(authority), { publicKeys: authority.publicKeys, expectedContext: { streamId: 'stream-1' } });
  assert.deepEqual([only.chainStatus, only.segment.index, only.segment.latest, only.segment.streamRecordCount], ['genesis-verified', 1, true, 4]);
  const out = await writeMany(t, cappedCopy(t, { records: 2 }), folder, { count: 1, prefix: 'rolled-' });
  assert.deepEqual(out.errors, []);
  assert.deepEqual(fs.readdirSync(path.join(folder, 'segments')).sort(), ['000001.seal', '000002']);
  assert.deepEqual(inventory(folder).filter(([name]) => name.startsWith('receipts')), legacy);
  assert.equal(JSON.parse(fs.readFileSync(sealFile(folder, 1), 'utf8')).seal.recordCount, 4);
  assert.equal(receipts.verifyReceipts(files(folder), { publicKeys: authority.publicKeys, expectedStreamId: 'stream-1' }).recordCount, 4);
  assert.deepEqual(await verifyAll(authority), { valid: true, recordCount: 5, segmentCount: 2 });
  await assert.rejects(receipts.exportBundle(authority), { code: 'RECEIPT_LIMIT_EXCEEDED' });
});

test('SEGMENT-10: a trusted anchor past ordinal 9,999 in one UTC day verifies', () => {
  const f = fixture(), key = 'events-2026-01-01.jsonl', previousHash = 'c'.repeat(64);
  const event = f.event(record('ordinal-10000'), { previousHash });
  const previous = { fileKey: key, ordinal: 9999, eventId: 'ordinal-9999', hash: previousHash };
  const anchor = { type: 'ringwall-receipt-start-anchor', version: 1, streamId: 'stream-1', first: position(event, 10000, key), previous };
  const report = receipts.verifyReceipts([{ key, raw: f.line(event), firstOrdinal: 10000 }], { publicKeys: f.publicKeys, expectedStreamId: 'stream-1', expectedAnchor: anchor });
  assert.equal(report.valid, true); assert.equal(report.chainStatus, 'anchored-verified');
});

const RACE_CHILD = `
const fs=require('node:fs'),path=require('node:path');const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const folder=process.argv.at(1),control=process.argv.at(2),id=process.argv.at(3),decision=JSON.parse(process.argv.at(4));
const a=await receipts.keys.open({root:folder,streamId:'stream-1'}),w=receipts.createWriter(a);
fs.writeFileSync(path.join(control,'ready-'+id),'ready');const deadline=Date.now()+10000;
while(!fs.existsSync(path.join(control,'go'))){if(Date.now()>deadline)throw Error('timeout');await new Promise(r=>setTimeout(r,10));}
const out=[];for(let i=0;i<5;i++)out.push(await w.writeDecision({...decision,decisionId:i===0?'common':'p'+id+'-'+i}));
await w.close();process.stdout.write(JSON.stringify(out));})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;

test('SEGMENT-11: competing processes roll segments without forking or duplicating the stream', async t => {
  const folder = root(t, 'receipt-race-'), control = root(t, 'receipt-race-control-');
  await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
  const copy = cappedCopy(t, { records: 3 });
  const children = Array.from({ length: 4 }, (_, id) => child(t, copy.folder, RACE_CHILD, [folder, control, String(id), JSON.stringify(record())]));
  await until(() => fs.readdirSync(control).filter(name => name.startsWith('ready-')).length === 4);
  fs.writeFileSync(path.join(control, 'go'), 'go');
  const results = await Promise.all(children.map(value => value.done));
  for (const result of results) assert.equal(result.code, 0, result.stderr);
  const acks = results.flatMap(result => JSON.parse(result.stdout));
  assert.equal(acks.filter(ack => ack.duplicate).length, 3);
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  assert.deepEqual(await verifyAll(authority), { valid: true, recordCount: 17, segmentCount: 6 });
});

test('SEGMENT-12: seals from earlier key generations still verify after rotation', async t => {
  const folder = root(t, 'receipt-rotated-');
  await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
  const copy = cappedCopy(t, { records: 2 });
  assert.equal((await writeMany(t, copy, folder, { count: 3, prefix: 'before-' })).committed, 3);
  await receipts.keys.rotate(await receipts.keys.open({ root: folder, streamId: 'stream-1' }));
  assert.equal((await writeMany(t, copy, folder, { count: 3, prefix: 'after-' })).committed, 3);
  const generations = [1, 2].map(index => JSON.parse(fs.readFileSync(sealFile(folder, index), 'utf8')).seal.keyGeneration);
  assert.deepEqual(generations, [1, 2]);
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  assert.deepEqual(await verifyAll(authority), { valid: true, recordCount: 6, segmentCount: 3 });
});

test('SEGMENT-13: the byte cap alone rolls a segment before the record and file caps are near', async t => {
  const folder = root(t, 'receipt-bytes-');
  await receipts.keys.enroll({ root: folder, streamId: 'stream-1' });
  const cap = 5000;
  const out = await writeMany(t, cappedCopy(t, { bytes: cap, clock: FIXED_CLOCK }), folder, { count: 12, prefix: 'bytes-' });
  assert.deepEqual(out.errors, []); assert.equal(out.committed, 12);
  const seals = fs.readdirSync(path.join(folder, 'segments')).filter(name => name.endsWith('.seal')).sort();
  assert.ok(seals.length >= 2, `expected byte-cap rolls, got ${seals.length} seals`);
  for (const name of seals) {
    const seal = JSON.parse(fs.readFileSync(path.join(folder, 'segments', name), 'utf8')).seal;
    assert.ok(seal.recordCount < 1000 && seal.files.length < 31);
    assert.ok(seal.files.reduce((sum, file) => sum + file.byteLength, 0) <= cap, `${name} exceeds the byte cap`);
  }
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  assert.deepEqual(await verifyAll(authority), { valid: true, recordCount: 12, segmentCount: seals.length + 1 });
});

test('SEGMENT-14: a bad seal below the head fails the store check, like a fresh writer, though open succeeds', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const foreign = (await segmentedStore(t, 10, 3)).folder;
  const store = copyStore(t, folder);
  fs.writeFileSync(sealFile(store, 1), fs.readFileSync(sealFile(foreign, 1)));
  const authority = await receipts.keys.open({ root: store, streamId: 'stream-1' });
  await assert.rejects(receipts.createStoreCheck(authority)(), recovery);
  const writer = receipts.createWriter(authority); t.after(() => writer.close());
  await assert.rejects(writer.check(), recovery);
  await assert.rejects(writer.writeDecision(record('after-foreign-seal')), recovery);
  const healthy = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  await receipts.createStoreCheck(healthy)();
});

test('SEGMENT-15: a live writer refuses a head that moved backwards from what it acknowledged', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const store = copyStore(t, folder);
  const writer = receipts.createWriter(await receipts.keys.open({ root: store, streamId: 'stream-1' })); t.after(() => writer.close());
  assert.equal((await writer.writeDecision(record('live-one'))).committed, true);
  await writer.check();
  fs.rmSync(path.join(store, 'segments', '000004'), { recursive: true });
  await assert.rejects(writer.check(), recovery);
  await assert.rejects(writer.writeDecision(record('live-two')), recovery);
});

test('SEGMENT-16: an expected cut verifies the latest segment and any removed tail, including a whole removed open segment, is detected', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const authority = await receipts.keys.open({ root: folder, streamId: 'stream-1' });
  const latest = receipts.verifySegmentBundle(await receipts.exportSegment(authority), { publicKeys: authority.publicKeys, expectedContext: { streamId: 'stream-1' } });
  const cut = { tip: latest.segment.tip, streamRecordCount: latest.segment.streamRecordCount };
  const options = context => ({ publicKeys: authority.publicKeys, expectedContext: { streamId: 'stream-1', ...context } });
  const bundle = await receipts.exportSegment(authority);
  const good = receipts.verifySegmentBundle(bundle, options({ expectedCut: cut }));
  assert.deepEqual([good.valid, good.externalCutVerified, good.completeness], [true, true, 'trusted-cut']);
  assert.equal(latest.externalCutVerified, false);
  assert.equal(receipts.verifySegmentBundle(bundle, options({ expectedCut: { ...cut, streamRecordCount: 11 } })).valid, false);
  assert.equal(receipts.verifySegmentBundle(await receipts.exportSegment(authority, 2), options({ expectedCut: cut })).valid, false);
  assert.equal(receipts.verifySegmentBundle(bundle, options({ expectedCut: { tip: cut.tip } })).valid, false);
  const rolledBack = copyStore(t, folder);
  fs.rmSync(path.join(rolledBack, 'segments', '000004'), { recursive: true });
  const back = await receipts.keys.open({ root: rolledBack, streamId: 'stream-1' });
  const stale = receipts.verifySegmentBundle(await receipts.exportSegment(back), { publicKeys: back.publicKeys, expectedContext: { streamId: 'stream-1' } });
  assert.equal(stale.valid, true);
  assert.equal(receipts.verifySegmentBundle(await receipts.exportSegment(back), { publicKeys: back.publicKeys, expectedContext: { streamId: 'stream-1', expectedCut: cut } }).valid, false);
});

test('SEGMENT-18: a long-lived check reverifies the open segment only when it actually changed on disk, and never trusts a tampered one', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const store = copyStore(t, folder);
  const authority = await receipts.keys.open({ root: store, streamId: 'stream-1' });
  const writer = receipts.createWriter(authority); t.after(() => writer.close());
  await writer.check();
  await writer.check(); // repeated, nothing changed: still passes from the same warm cache
  assert.equal((await writer.writeDecision(record('cache-grown'))).committed, true);
  await writer.check(); // legitimate growth of the open segment still verifies
  flipByte(segmentFile(store, 4)); // tamper the open segment directly on disk
  await assert.rejects(writer.check(), recovery); // a changed fingerprint always forces a full reverify
});

test('SEGMENT-17: diagnoseStore names the first bad segment or seal when the head cannot be opened', async t => {
  const { folder } = await segmentedStore(t, 10, 3);
  const foreign = (await segmentedStore(t, 10, 3)).folder;
  const cases = {
    'middle segment deleted': [store => fs.rmSync(path.join(store, 'segments', '000003'), { recursive: true }), 3, 'segment-missing'],
    'head seal foreign': [store => fs.writeFileSync(sealFile(store, 3), fs.readFileSync(sealFile(foreign, 3))), 3, 'seal'],
    'head seal removed': [store => fs.unlinkSync(sealFile(store, 3)), 3, 'seal-missing'],
    'open segment changed': [store => flipByte(segmentFile(store, 4)), 4, 'open-segment'],
    'sealed segment changed': [store => flipByte(segmentFile(store, 2)), 2, 'segment'],
  };
  for (const [name, [mutate, segment, reason]] of Object.entries(cases)) {
    const store = copyStore(t, folder);
    mutate(store);
    const found = await receipts.diagnoseStore({ root: store, streamId: 'stream-1' });
    assert.deepEqual([found.segment, found.reason], [segment, reason], name);
  }
  assert.equal(await receipts.diagnoseStore({ root: folder, streamId: 'stream-1' }), null);
});
