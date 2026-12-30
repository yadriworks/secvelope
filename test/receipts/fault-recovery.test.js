// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Ordinary faults that are not tampering (a clock stepped back, a full disk, a
// dead lock owner) must not lock the receipt store. Everything that might be
// evidence, key material or a live owner stays as it was.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const { receipts } = require('../../packages/core/index.js');
const identity = require('../../packages/core/src/store/process-identity.js');
const { verifySegments } = require('../../packages/cli/lib/state.cjs');
const { record, root, files, lines } = require('./fixtures');
const { runtimeCopy, replaceOnce, child } = require('./process-fixtures');
const { inventory, sha, canonical } = require('./storage-fixtures');

const STREAM = 'stream-1';
const recovery = { code: 'RECEIPT_RECOVERY_REQUIRED' };
const unavailable = { code: 'RECEIPT_STORAGE_UNAVAILABLE' };
// The writer reads its clock from <control>/clock, as RECEIPT-CONCURRENCY-5 does.
const CONTROL_CLOCK = "const fixtureFs = require('node:fs'); const fixturePath = require('node:path'); const intrinsicNow = () => Number(fixtureFs.readFileSync(fixturePath.join(process.argv.at(2), 'clock'), 'utf8'));";
// Commits each step in order, the clock file set to the step's clock first.
const STEPS_CHILD = `
const fs=require('node:fs'),path=require('node:path');const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const folder=process.argv.at(1),control=process.argv.at(2),steps=JSON.parse(process.argv.at(3));
const a=await receipts.keys.open({root:folder,streamId:'stream-1'}),w=receipts.createWriter(a),out=[];
for(const step of steps){fs.writeFileSync(path.join(control,'clock'),step.clock);
 try{out.push({ack:await w.writeDecision(step.decision)});}catch(e){out.push({error:e.code||'fixture-error'});}}
await w.close();process.stdout.write(JSON.stringify(out));})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;

function clockCopy(t, { records } = {}) {
  const copy = runtimeCopy(t);
  replaceOnce(copy.destination, 'src/receipts/writer.js', 'const intrinsicNow = Date.now;', CONTROL_CLOCK);
  if (records) replaceOnce(copy.destination, 'src/receipts/segments.js', 'const SEGMENT_MAX_RECORDS = 1000;', `const SEGMENT_MAX_RECORDS = ${records};`);
  return copy;
}
function step(id, iso) { return { clock: iso === 'NaN' ? 'NaN' : String(Date.parse(iso)), decision: record(id, iso === 'NaN' ? {} : { occurredAt: iso }) }; }
async function commitSteps(t, copy, folder, steps) {
  const control = root(t, 'fault-control-');
  const result = await child(t, copy.folder, STEPS_CHILD, [folder, control, JSON.stringify(steps)], 60000).done;
  assert.equal(result.code, 0, result.stderr);
  return JSON.parse(result.stdout);
}
function events(folder, dir = 'receipts') {
  return fs.readdirSync(path.join(folder, dir)).sort().flatMap(key => fs.readFileSync(path.join(folder, dir, key), 'utf8').trimEnd().split('\n')
    .map((line, ordinal) => ({ key, ordinal, event: JSON.parse(Buffer.from(JSON.parse(line).eventBytes, 'base64').toString('utf8')) })));
}
async function fullyVerified(folder) {
  return verifySegments({ storeDir: folder, config: { streamId: STREAM } });
}

test('FAULT-1: a clock stepped back across UTC midnight is clamped to the newest record and keeps recording', async t => {
  const folder = root(t, 'fault-clock-');
  await receipts.keys.enroll({ root: folder, streamId: STREAM });
  const copy = clockCopy(t);
  const out = await commitSteps(t, copy, folder, [
    step('ahead', '2026-01-05T12:00:00.000Z'), step('behind', '2026-01-03T09:00:00.000Z'),
    step('same-day', '2026-01-05T08:00:00.000Z'), step('epoch', '1970-01-02T00:00:00.000Z'),
    step('y2k', '2000-01-01T00:00:00.000Z'), step('forward', '2026-01-06T00:00:00.000Z')]);
  assert.deepEqual(out.map(result => result.error), Array(6).fill(undefined));
  const rows = events(folder), byId = new Map(rows.map(row => [row.event.eventId, row]));
  assert.deepEqual(rows.map(row => [row.key, row.ordinal, row.event.eventId]), [
    ['events-2026-01-05.jsonl', 0, 'ahead'], ['events-2026-01-05.jsonl', 1, 'behind'], ['events-2026-01-05.jsonl', 2, 'same-day'],
    ['events-2026-01-05.jsonl', 3, 'epoch'], ['events-2026-01-05.jsonl', 4, 'y2k'], ['events-2026-01-06.jsonl', 0, 'forward']]);
  const ahead = byId.get('ahead').event, behind = byId.get('behind').event;
  // Clamped to the newest record's own time; the caller's clock stays in occurredAt.
  assert.equal(behind.timestamp, ahead.timestamp);
  assert.equal(behind.occurredAt, '2026-01-03T09:00:00.000Z');
  assert.equal(Object.hasOwn(behind, 'chainCarry'), false);
  assert.equal(behind.previousHash, ahead.hash);
  // A step back within the same UTC day is recorded as read.
  assert.equal(byId.get('same-day').event.timestamp, '2026-01-05T08:00:00.000Z');
  assert.equal(byId.get('epoch').event.timestamp, '2026-01-05T08:00:00.000Z');
  assert.equal(byId.get('y2k').event.timestamp, '2026-01-05T08:00:00.000Z');
  assert.equal(byId.get('epoch').event.occurredAt, '1970-01-02T00:00:00.000Z');
  const forward = byId.get('forward').event;
  assert.equal(forward.timestamp, '2026-01-06T00:00:00.000Z');
  assert.deepEqual(forward.chainCarry, { previousKey: 'events-2026-01-05.jsonl' });
  assert.equal(forward.previousHash, byId.get('y2k').event.hash);
  assert.deepEqual(out.map(result => [result.ack.fileKey, result.ack.ordinal]), rows.map(row => [row.key, row.ordinal]));

  const authority = await receipts.keys.open({ root: folder, streamId: STREAM });
  assert.equal(receipts.verifyReceipts(files(folder), { publicKeys: authority.publicKeys, expectedStreamId: STREAM }).chainVerified, true);
  const bundle = await receipts.exportBundle(authority);
  const report = receipts.verifyBundle(bundle, { publicKeys: authority.publicKeys, expectedContext: { streamId: STREAM } });
  assert.equal(report.valid, true); assert.equal(report.chainVerified, true);
  // A writer in a new process continues from the clamped tail.
  const next = await commitSteps(t, copy, folder, [step('later-process', '2026-01-04T00:00:00.000Z')]);
  assert.deepEqual([next.at(0).ack.fileKey, next.at(0).ack.ordinal], ['events-2026-01-06.jsonl', 1]);
  assert.equal(events(folder).at(-1).event.timestamp, '2026-01-06T00:00:00.000Z');
  assert.equal(receipts.verifyReceipts(files(folder), { publicKeys: authority.publicKeys, expectedStreamId: STREAM }).chainVerified, true);
  assert.equal(lines(folder).length, 7);
});

test('FAULT-1(b): a clamped commit that rolls the segment seals and verifies', async t => {
  const folder = root(t, 'fault-clock-roll-');
  await receipts.keys.enroll({ root: folder, streamId: STREAM });
  const out = await commitSteps(t, clockCopy(t, { records: 2 }), folder, [
    step('roll-1', '2026-01-05T12:00:00.000Z'), step('roll-2', '2026-01-05T13:00:00.000Z'), step('roll-3', '2026-01-03T09:00:00.000Z')]);
  assert.deepEqual(out.map(result => result.error), [undefined, undefined, undefined]);
  assert.deepEqual(fs.readdirSync(path.join(folder, 'segments')).sort(), ['000001.seal', '000002']);
  const seal = JSON.parse(fs.readFileSync(path.join(folder, 'segments', '000001.seal'), 'utf8')).seal;
  assert.equal(seal.sealedAt, '2026-01-05T13:00:00.000Z');
  const rolled = events(folder, path.join('segments', '000002'));
  assert.deepEqual(rolled.map(row => [row.key, row.event.timestamp, row.event.occurredAt]),
    [['events-2026-01-05.jsonl', '2026-01-05T13:00:00.000Z', '2026-01-03T09:00:00.000Z']]);
  assert.deepEqual([out.at(2).ack.fileKey, out.at(2).ack.ordinal], ['events-2026-01-05.jsonl', 2]);
  const verified = await fullyVerified(folder);
  assert.equal(verified.valid, true); assert.equal(verified.recordCount, 3); assert.equal(verified.segmentCount, 2);
});

test('FAULT-1(c): after a crash right after a seal, a clock behind the tip lands on the last millisecond of its day', async t => {
  const folder = root(t, 'fault-clock-seal-');
  await receipts.keys.enroll({ root: folder, streamId: STREAM });
  const crashing = clockCopy(t, { records: 2 });
  replaceOnce(crashing.destination, 'src/receipts/writer.js', 'backend.writeSealFile(bound.root, sealIndex, seal.bytes);',
    "backend.writeSealFile(bound.root, sealIndex, seal.bytes); throw Error('fixture-after-seal');");
  const first = await commitSteps(t, crashing, folder, [
    step('seal-1', '2026-01-05T12:00:00.000Z'), step('seal-2', '2026-01-05T13:00:00.000Z'), step('seal-3', '2026-01-05T14:00:00.000Z')]);
  assert.deepEqual(first.map(result => result.error), [undefined, undefined, 'RECEIPT_STORAGE_UNAVAILABLE']);
  assert.deepEqual(fs.readdirSync(path.join(folder, 'segments')), ['000001.seal']);
  const out = await commitSteps(t, clockCopy(t, { records: 2 }), folder, [step('seal-3', '2026-01-03T09:00:00.000Z')]);
  assert.equal(out.at(0).error, undefined);
  assert.deepEqual([out.at(0).ack.fileKey, out.at(0).ack.ordinal, out.at(0).ack.duplicate], ['events-2026-01-05.jsonl', 2, false]);
  const rolled = events(folder, path.join('segments', '000002'));
  assert.deepEqual(rolled.map(row => [row.key, row.event.timestamp, Object.hasOwn(row.event, 'chainCarry')]),
    [['events-2026-01-05.jsonl', '2026-01-05T23:59:59.999Z', false]]);
  const verified = await fullyVerified(folder);
  assert.equal(verified.valid, true); assert.equal(verified.recordCount, 3); assert.equal(verified.segmentCount, 2);
});

test('FAULT-1(d): an invalid clock is still refused before anything is written', async t => {
  const folder = root(t, 'fault-clock-nan-');
  await receipts.keys.enroll({ root: folder, streamId: STREAM });
  const copy = clockCopy(t);
  const seeded = await commitSteps(t, copy, folder, [step('valid', '2026-01-05T12:00:00.000Z')]);
  assert.equal(seeded.at(0).error, undefined);
  const before = files(folder);
  const out = await commitSteps(t, copy, folder, [step('invalid', 'NaN')]);
  assert.deepEqual(out, [{ error: 'RECEIPT_STORAGE_UNAVAILABLE' }]);
  assert.deepEqual(files(folder), before);
  await receipts.keys.open({ root: folder, streamId: STREAM });
});

// ---------------------------------------------------------------- own partial writes

function enospc() { return Object.assign(new Error('fixture: no space left on device'), { code: 'ENOSPC' }); }
// The regular files directly in `dir`, by dev/ino, read when the fault fires.
function inDirectory(dir, fd) {
  const opened = fs.fstatSync(fd);
  if (!opened.isFile() || !fs.existsSync(dir)) return false;
  return fs.readdirSync(dir).some(name => { const stat = fs.lstatSync(path.join(dir, name)); return stat.dev === opened.dev && stat.ino === opened.ino; });
}
// Fails the first write that targets `dir` after writing `written(length)` bytes
// of it with the real writeSync (a short write on a full disk), then ENOSPC.
function failWrite(t, dir, written, { bytes } = {}) {
  const original = fs.writeSync;
  let fired = false;
  const mock = t.mock.method(fs, 'writeSync', function writeSync(fd, buffer, offset, length, ...rest) {
    if (!fired && typeof fd === 'number' && inDirectory(dir, fd)) {
      fired = true;
      const count = written(length);
      if (bytes) original.call(fs, fd, Buffer.from(bytes));
      else if (count > 0) original.call(fs, fd, buffer, offset, count);
      throw enospc();
    }
    return original.call(fs, fd, buffer, offset, length, ...rest);
  });
  return { fired: () => fired, restore: () => mock.mock.restore() };
}
async function enrolledStore(t, prefix) {
  const folder = root(t, prefix);
  const authority = await receipts.keys.enroll({ root: folder, streamId: STREAM });
  const writer = receipts.createWriter(authority);
  t.after(() => writer.close());
  return { folder, authority, writer };
}
const half = length => Math.floor(length / 2);
// Applies one write fault to the first day-file write in a child whose clock is
// read from the control file; it reports the outcome and whether the fault fired.
const FAIL_APPEND_CHILD = `
const fs=require('node:fs'),path=require('node:path');const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const folder=process.argv.at(1),control=process.argv.at(2),spec=JSON.parse(process.argv.at(3));
fs.writeFileSync(path.join(control,'clock'),spec.clock);
const a=await receipts.keys.open({root:folder,streamId:'stream-1'}),w=receipts.createWriter(a),nativeWrite=fs.writeSync,dir=path.join(folder,'receipts');
let hit=false;
const isDay=fd=>{const s=fs.fstatSync(fd);return s.isFile()&&fs.readdirSync(dir).some(n=>{const r=fs.lstatSync(path.join(dir,n));return r.dev===s.dev&&r.ino===s.ino;});};
fs.writeSync=(fd,buffer,offset,length,...rest)=>{if(!hit&&spec.fail&&typeof fd==='number'&&isDay(fd)){hit=true;if(spec.fail==='half')nativeWrite(fd,buffer,offset,Math.floor(length/2));throw Object.assign(Error('fixture-enospc'),{code:'ENOSPC'});}return nativeWrite(fd,buffer,offset,length,...rest);};
let outcome;try{outcome={ack:await w.writeDecision(spec.decision)};}catch(e){outcome={error:e.code};}finally{fs.writeSync=nativeWrite;}
await w.close();process.stdout.write(JSON.stringify({...outcome,hit}));})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;
async function failAppendChild(t, copy, folder, spec) {
  const control = root(t, 'fault-append-');
  const result = await child(t, copy.folder, FAIL_APPEND_CHILD, [folder, control, JSON.stringify(spec)], 30000).done;
  assert.equal(result.code, 0, result.stderr);
  return JSON.parse(result.stdout);
}

test('FAULT-2(a): a half-written line on a full disk is removed, and the same decision commits once space is back', async t => {
  const { folder, writer } = await enrolledStore(t, 'fault-append-');
  await writer.writeDecision(record('seed'));
  const day = files(folder).at(0), before = fs.readFileSync(path.join(folder, 'receipts', day.key));
  const fault = failWrite(t, path.join(folder, 'receipts'), half);
  await assert.rejects(writer.writeDecision(record('full-disk')), unavailable);
  assert.equal(fault.fired(), true); fault.restore();
  const after = fs.readFileSync(path.join(folder, 'receipts', day.key));
  assert.deepEqual(after, before); assert.equal(sha(after), sha(before));
  const retry = await writer.writeDecision(record('full-disk'));
  assert.equal(retry.committed, true); assert.equal(retry.duplicate, false);
  const reopened = await receipts.keys.open({ root: folder, streamId: STREAM });
  assert.equal(receipts.verifyReceipts(files(folder), { publicKeys: reopened.publicKeys, expectedStreamId: STREAM }).chainVerified, true);
});

test('FAULT-2(b,c): a new day file the failed append created is removed, whether half a line or no byte was written', async t => {
  for (const fail of ['half', 'none']) {
    const folder = root(t, `fault-new-day-${fail}-`);
    await receipts.keys.enroll({ root: folder, streamId: STREAM });
    const copy = clockCopy(t);
    const seeded = await commitSteps(t, copy, folder, [step('seed', '2026-01-05T12:00:00.000Z')]);
    assert.equal(seeded.at(0).error, undefined);
    const tomorrow = String(Date.parse('2026-01-06T01:00:00.000Z'));
    const failed = await failAppendChild(t, copy, folder, { clock: tomorrow, fail, decision: record('next-day') });
    assert.deepEqual(failed, { error: 'RECEIPT_STORAGE_UNAVAILABLE', hit: true }, fail);
    assert.deepEqual(fs.readdirSync(path.join(folder, 'receipts')), ['events-2026-01-05.jsonl'], fail);
    const retried = await failAppendChild(t, copy, folder, { clock: tomorrow, fail: null, decision: record('next-day') });
    assert.equal(retried.ack.committed, true, fail); assert.equal(retried.ack.duplicate, false, fail);
    const last = events(folder).at(-1);
    assert.equal(last.key, 'events-2026-01-06.jsonl'); assert.deepEqual(last.event.chainCarry, { previousKey: 'events-2026-01-05.jsonl' });
    assert.equal((await fullyVerified(folder)).valid, true, fail);
  }
});

test('FAULT-2(d): bytes that are not the line\'s own prefix are never truncated and still require recovery', async t => {
  const { folder, writer } = await enrolledStore(t, 'fault-foreign-bytes-');
  await writer.writeDecision(record('seed'));
  const key = files(folder).at(0).key, before = fs.readFileSync(path.join(folder, 'receipts', key));
  const fault = failWrite(t, path.join(folder, 'receipts'), () => 0, { bytes: 'X'.repeat(7) });
  await assert.rejects(writer.writeDecision(record('foreign')), unavailable);
  assert.equal(fault.fired(), true); fault.restore();
  assert.deepEqual(fs.readFileSync(path.join(folder, 'receipts', key)), Buffer.concat([before, Buffer.from('X'.repeat(7))]));
  const retained = inventory(folder);
  await assert.rejects(receipts.keys.open({ root: folder, streamId: STREAM }), recovery);
  assert.deepEqual(inventory(folder), retained);
});

test('FAULT-2(e): a truncation that fails leaves the partial bytes and returns the original error', async t => {
  const { folder, writer } = await enrolledStore(t, 'fault-truncate-');
  await writer.writeDecision(record('seed'));
  const key = files(folder).at(0).key, before = fs.readFileSync(path.join(folder, 'receipts', key));
  const fault = failWrite(t, path.join(folder, 'receipts'), half);
  const truncate = t.mock.method(fs, 'ftruncateSync', () => { throw Object.assign(new Error('fixture: io'), { code: 'EIO' }); });
  await assert.rejects(writer.writeDecision(record('stuck')), unavailable);
  assert.equal(fault.fired(), true); assert.equal(truncate.mock.callCount(), 1);
  fault.restore(); truncate.mock.restore();
  const residue = fs.readFileSync(path.join(folder, 'receipts', key));
  assert.ok(residue.length > before.length); assert.deepEqual(residue.subarray(0, before.length), before);
  await assert.rejects(receipts.keys.open({ root: folder, streamId: STREAM }), recovery);
  assert.deepEqual(fs.readFileSync(path.join(folder, 'receipts', key)), residue);
});

test('FAULT-2(f): a complete line followed by a failure keeps its bytes; a same-ID retry deduplicates', async t => {
  const { folder, writer } = await enrolledStore(t, 'fault-whole-line-');
  await writer.writeDecision(record('seed'));
  const fault = failWrite(t, path.join(folder, 'receipts'), length => length);
  await assert.rejects(writer.writeDecision(record('ambiguous')), unavailable);
  assert.equal(fault.fired(), true); fault.restore();
  assert.equal(lines(folder).length, 2);
  const kept = files(folder);
  const retry = await writer.writeDecision(record('ambiguous'));
  assert.equal(retry.committed, true); assert.equal(retry.duplicate, true);
  assert.deepEqual(files(folder), kept);
});

test('FAULT-2(g): a full disk on a fresh store\'s very first commit still leaves a started store that requires recovery', async t => {
  const { folder, writer } = await enrolledStore(t, 'fault-first-commit-');
  const fault = failWrite(t, path.join(folder, 'receipts'), half);
  await assert.rejects(writer.writeDecision(record('first')), unavailable);
  assert.equal(fault.fired(), true); fault.restore();
  assert.deepEqual(fs.readdirSync(path.join(folder, 'receipts')), []);
  assert.equal(JSON.parse(fs.readFileSync(path.join(folder, 'stream-state.json'), 'utf8')).started, true);
  await assert.rejects(receipts.keys.open({ root: folder, streamId: STREAM }), recovery);
});

test('FAULT-3(a): a full disk while publishing the lock owner removes the owner and its directory', async t => {
  for (const written of [half, () => 0]) {
    const { folder, writer } = await enrolledStore(t, 'fault-owner-');
    const lock = path.join(folder, '.receipt-writer.lock');
    const fault = failWrite(t, lock, written);
    await assert.rejects(writer.writeDecision(record('owner')), unavailable);
    assert.equal(fault.fired(), true); fault.restore();
    assert.equal(fs.existsSync(lock), false);
    const started = performance.now();
    assert.equal((await writer.writeDecision(record('owner'))).committed, true);
    assert.ok(performance.now() - started < 1000);
  }
});

test('FAULT-3(a2): a lock directory that cannot be synced after a complete owner publication is removed', async t => {
  const { folder, writer } = await enrolledStore(t, 'fault-owner-sync-');
  const lock = path.join(folder, '.receipt-writer.lock'), original = fs.fsyncSync;
  let fired = false;
  const lstat = fs.lstatSync;
  const mock = process.platform === 'win32' ? t.mock.method(fs, 'lstatSync', (file, ...args) => {
    if (!fired && file === lock && fs.existsSync(lock) && fs.readdirSync(lock).length === 1 && new Error().stack.includes('fsyncDir')) {
      fired = true;
      throw Object.assign(new Error('fixture: io'), { code: 'EIO' });
    }
    return lstat(file, ...args);
  }) : t.mock.method(fs, 'fsyncSync', function fsyncSync(fd) {
    const opened = fs.fstatSync(fd);
    if (!fired && opened.isDirectory() && fs.existsSync(lock)) {
      const stat = fs.lstatSync(lock);
      if (stat.dev === opened.dev && stat.ino === opened.ino && fs.readdirSync(lock).length === 1) {
        fired = true;
        throw Object.assign(new Error('fixture: io'), { code: 'EIO' });
      }
    }
    return original.call(fs, fd);
  });
  await assert.rejects(writer.writeDecision(record('synced')), unavailable);
  assert.equal(fired, true); mock.mock.restore();
  assert.equal(fs.existsSync(lock), false);
  const started = performance.now();
  assert.equal((await writer.writeDecision(record('synced'))).committed, true);
  assert.ok(performance.now() - started < 1000);
});

test('FAULT-3(b): a full disk while writing the stream-state temporary removes it', async t => {
  for (const written of [half, () => 0]) {
    const { folder, writer } = await enrolledStore(t, 'fault-state-temp-');
    const original = fs.writeSync;
    let fired = false;
    const mock = t.mock.method(fs, 'writeSync', function writeSync(fd, buffer, offset, length, ...rest) {
      const opened = fs.fstatSync(fd);
      const temp = opened.isFile() && fs.readdirSync(folder).filter(name => name.startsWith('.tmp-'))
        .some(name => { const stat = fs.lstatSync(path.join(folder, name)); return stat.dev === opened.dev && stat.ino === opened.ino; });
      if (!fired && temp) {
        fired = true;
        const count = written(length);
        if (count > 0) original.call(fs, fd, buffer, offset, count);
        throw enospc();
      }
      return original.call(fs, fd, buffer, offset, length, ...rest);
    });
    await assert.rejects(writer.writeDecision(record('first')), unavailable);
    assert.equal(fired, true); mock.mock.restore();
    assert.deepEqual(fs.readdirSync(folder).filter(name => name.startsWith('.tmp-')), []);
    assert.equal(JSON.parse(fs.readFileSync(path.join(folder, 'stream-state.json'), 'utf8')).started, false);
    await receipts.keys.open({ root: folder, streamId: STREAM });
    assert.equal((await writer.writeDecision(record('first'))).committed, true);
  }
});

// Fails the first .seal write after writing half of it, then commits the rest.
const SEAL_FAULT_CHILD = `
const fs=require('node:fs');const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const folder=process.argv.at(1),spec=JSON.parse(process.argv.at(2));
const a=await receipts.keys.open({root:folder,streamId:'stream-1'}),w=receipts.createWriter(a),nativeOpen=fs.openSync,nativeWrite=fs.writeSync;
let sealFd=null,hit=false;
if(spec.fail){fs.openSync=(file,...args)=>{const fd=nativeOpen(file,...args);if(typeof file==='string'&&file.endsWith('.seal'))sealFd=fd;return fd;};
fs.writeSync=(fd,buffer,offset,length,...rest)=>{if(!hit&&fd===sealFd){hit=true;nativeWrite(fd,buffer,offset,Math.floor(length/2));throw Object.assign(Error('fixture-enospc'),{code:'ENOSPC'});}return nativeWrite(fd,buffer,offset,length,...rest);};}
const out={committed:0,errors:[]};
for(const id of spec.ids){try{const ack=await w.writeDecision({...spec.base,decisionId:id});if(ack.committed&&!ack.duplicate)out.committed+=1;}catch(e){out.errors.push(e.code||'fixture-error');}}
fs.openSync=nativeOpen;fs.writeSync=nativeWrite;await w.close();process.stdout.write(JSON.stringify({...out,hit}));})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;

test('FAULT-3(c): a seal half written on a full disk is removed, and the next commit rolls cleanly', async t => {
  const folder = root(t, 'fault-seal-');
  await receipts.keys.enroll({ root: folder, streamId: STREAM });
  const copy = runtimeCopy(t);
  replaceOnce(copy.destination, 'src/receipts/segments.js', 'const SEGMENT_MAX_RECORDS = 1000;', 'const SEGMENT_MAX_RECORDS = 2;');
  const run = async spec => {
    const result = await child(t, copy.folder, SEAL_FAULT_CHILD, [folder, JSON.stringify({ base: record(), ...spec })], 30000).done;
    assert.equal(result.code, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  assert.deepEqual(await run({ fail: true, ids: ['seal-0', 'seal-1', 'seal-2'] }), { committed: 2, errors: ['RECEIPT_STORAGE_UNAVAILABLE'], hit: true });
  assert.deepEqual(fs.readdirSync(path.join(folder, 'segments')), []);
  await receipts.keys.open({ root: folder, streamId: STREAM });
  assert.deepEqual(await run({ fail: false, ids: ['seal-2'] }), { committed: 1, errors: [], hit: false });
  assert.deepEqual(fs.readdirSync(path.join(folder, 'segments')).sort(), ['000001.seal', '000002']);
  const verified = await fullyVerified(folder);
  assert.equal(verified.valid, true); assert.equal(verified.recordCount, 3); assert.equal(verified.segmentCount, 2);
});

// ---------------------------------------------------------------- process identity

const IDENTITY = /^linux:[0-9a-f-]{36}:[0-9]{1,20}:[0-9]{1,20}$/;
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
// This host's own identity: Linux has one; macOS, and a host without a usable /proc, has none, and
// every owner it writes names only a PID. The tests that prove a reused PID, an earlier boot or a
// zombie gone through /proc run only with an identity; the *m tests check the same faults on a host
// without one, and the injected-probe tests below check every identity decision on any host.
const OWN_IDENTITY = receipts.processIdentity.current();
const NEEDS_IDENTITY = OWN_IDENTITY === null ? 'this host has no process identity (no usable /proc); the *m tests cover it' : false;
const NEEDS_NO_IDENTITY = OWN_IDENTITY === null ? false : 'this host has a process identity; the tests above cover it';
// A process's state letter and start time: /proc where this host has it, else ps (state only).
function procState(pid) {
  // Windows reaps terminated processes without a POSIX zombie state.
  if (process.platform === 'win32') {
    process.kill(pid, 0);
    return { state: 'alive', start: null };
  }
  if (OWN_IDENTITY !== null) return identity.parseStat(fs.readFileSync(`/proc/${pid}/stat`, 'utf8'));
  return { state: execFileSync('ps', ['-o', 'stat=', '-p', String(pid)], { encoding: 'utf8' }).trim().at(0), start: null };
}
// The identity a process of this boot and PID namespace has, read from /proc. A host without one
// cannot compare any, so a well-formed identity from another boot stands in there.
const STAND_IN = 'linux:11111111-2222-4333-8444-555555555555:4026531836:100';
function identityOf(pid, { start, boot, namespace } = {}) {
  const [, ownBoot, ownNamespace, ownStart] = (OWN_IDENTITY || STAND_IN).split(':');
  return `linux:${boot || ownBoot}:${namespace || ownNamespace}:${start || (OWN_IDENTITY ? procState(pid).start : ownStart)}`;
}
function otherBoot() {
  const own = (OWN_IDENTITY || STAND_IN).split(':').at(1);
  return own.startsWith('0') ? `1${own.slice(1)}` : `0${own.slice(1)}`;
}
function otherNamespace() { return String(BigInt((OWN_IDENTITY || STAND_IN).split(':').at(2)) + 1n); }
function otherStart(pid) { return String(BigInt(OWN_IDENTITY ? procState(pid).start : '100') + 1n); }
async function sleeper(t) {
  const proc = spawn('sleep', ['600'], { stdio: 'ignore' });
  t.after(() => { if (proc.exitCode === null && proc.signalCode === null) proc.kill('SIGKILL'); });
  await new Promise((resolve, reject) => { proc.once('spawn', resolve); proc.once('error', reject); });
  return proc.pid;
}
// A child that exited and that Node has reaped: its PID names no process.
async function reapedPid() {
  const proc = spawn('true', [], { stdio: 'ignore' });
  await new Promise((resolve, reject) => { proc.once('exit', resolve); proc.once('error', reject); });
  return proc.pid;
}
// A zombie: sh starts a short sleep in the background, prints its PID, then
// becomes `sleep 30`, which never reaps it.
async function zombie(t) {
  const proc = spawn('sh', ['-c', 'sleep 0.1 & echo $!; exec sleep 30'], { stdio: ['ignore', 'pipe', 'ignore'] });
  t.after(() => { if (proc.exitCode === null && proc.signalCode === null) proc.kill('SIGKILL'); });
  let out = '';
  proc.stdout.on('data', data => { out += data; });
  await pause(300);
  const pid = Number(out.trim());
  assert.ok(Number.isSafeInteger(pid) && pid > 1, out);
  for (let attempt = 0; attempt < 40 && procState(pid).state !== 'Z'; attempt += 1) await pause(50);
  assert.equal(procState(pid).state, 'Z');
  return pid;
}
function code(name) { return Object.assign(new Error(`fixture: ${name}`), { code: name }); }
const FAKE_SELF = 'linux:11111111-2222-4333-8444-555555555555:4026531836:100';
// Injected kill results, in order (the last one repeats), and /proc reads.
function fakeDeps({ kill = ['ok'], stat = 'fixture', self = FAKE_SELF, files = {}, links = {}, platform = 'linux', pid = 4242 } = {}) {
  const calls = { kill: 0, reads: [] }, results = [...kill], fileMap = new Map(Object.entries(files)), linkMap = new Map(Object.entries(links));
  const deps = {
    platform: () => platform, pid: () => pid, self: () => self,
    kill: () => { calls.kill += 1; const result = results.length > 1 ? results.shift() : results.at(0); if (result !== 'ok') throw code(result); },
    readFile: file => {
      calls.reads.push(file);
      const value = fileMap.has(file) ? fileMap.get(file) : file === '/proc/77/stat' ? stat : undefined;
      if (value instanceof Error) throw value;
      if (value === undefined) throw code('ENOENT');
      return value;
    },
    readLink: file => { if (!linkMap.has(file)) throw code('ENOENT'); return linkMap.get(file); },
  };
  return { deps, calls };
}
const statLine = (state, start) => `77 (fixture) ${state} 1 ${Array.from({ length: 17 }, () => '0').join(' ')} ${start} 0 0\n`;

test('FAULT-4: this process has a stable Linux identity and probes itself alive', { skip: NEEDS_IDENTITY }, () => {
  const own = receipts.processIdentity.current();
  assert.match(own, IDENTITY);
  assert.equal(receipts.processIdentity.current(), own);
  assert.equal(own, identityOf(process.pid));
  assert.equal(receipts.processIdentity.probe(process.pid, own), 'alive');
  assert.equal(receipts.processIdentity.probe(process.pid, null), 'alive');
  assert.ok(Object.isFrozen(receipts.processIdentity));
  assert.deepEqual(Object.keys(receipts.processIdentity).sort(), ['current', 'probe']);
  assert.equal(receipts.processIdentity.probe.length, 2);
});

test('FAULT-4m: without a usable /proc this process has no identity; PIDs are probed alone and a recorded identity is never compared', { skip: NEEDS_NO_IDENTITY }, async t => {
  assert.equal(receipts.processIdentity.current(), null);
  assert.ok(Object.isFrozen(receipts.processIdentity));
  assert.deepEqual(Object.keys(receipts.processIdentity).sort(), ['current', 'probe']);
  const pid = await sleeper(t), probe = receipts.processIdentity.probe, original = process.kill, signalled = [];
  assert.equal(probe(process.pid, null), 'alive');
  assert.equal(probe(pid, null), 'alive');
  assert.equal(probe(await reapedPid(), null), 'dead');
  // A recorded identity cannot be compared here: 'foreign', decided before any signal.
  const mock = t.mock.method(process, 'kill', function kill(target, signal) { signalled.push(target); return original.call(process, target, signal); });
  for (const recorded of [identityOf(pid), identityOf(pid, { boot: otherBoot() }), identityOf(pid, { namespace: otherNamespace() })])
    assert.equal(probe(pid, recorded), 'foreign', recorded);
  mock.mock.restore();
  assert.deepEqual(signalled, []);
  // A zombie still exists for kill(pid, 0): without /proc it is not shown gone.
  if (process.platform !== 'win32') {
    const defunct = await zombie(t);
    assert.equal(probe(defunct, null), 'alive');
  }
  for (const malformed of ['linux:x', 123, `${STAND_IN}:9`, `LINUX${STAND_IN.slice(5)}`, undefined, ''])
    assert.equal(probe(pid, malformed), 'unknown', String(malformed));
  for (const badPid of [0, -1, 1.5, 2147483648, '1', null]) assert.equal(probe(badPid, null), 'unknown', String(badPid));
});

test('FAULT-4: a live process is told apart from a PID reused by another process, another boot or another namespace', { skip: NEEDS_IDENTITY }, async t => {
  const pid = await sleeper(t), probe = receipts.processIdentity.probe;
  assert.equal(probe(pid, identityOf(pid)), 'alive');
  assert.equal(probe(pid, identityOf(pid, { start: otherStart(pid) })), 'dead');
  assert.equal(probe(pid, identityOf(pid, { boot: otherBoot() })), 'dead');
  assert.equal(probe(pid, identityOf(pid, { namespace: otherNamespace() })), 'foreign');
  assert.equal(probe(pid, null), 'alive');
  const reaped = await reapedPid();
  assert.equal(probe(reaped, null), 'dead');
  assert.equal(probe(reaped, identityOf(process.pid, { start: '1' })), 'dead');
  const defunct = await zombie(t);
  assert.equal(probe(defunct, null), 'dead');
  assert.equal(probe(defunct, identityOf(defunct)), 'dead');
  const own = receipts.processIdentity.current(), [, boot, namespace, start] = own.split(':');
  for (const malformed of ['linux:x', `linux:${boot}:${start}`, 123, `${own}:9`, `LINUX:${boot}:${namespace}:${start}`, undefined, ''])
    assert.equal(probe(pid, malformed), 'unknown', String(malformed));
  for (const badPid of [0, -1, 1.5, 2147483648, '1', null]) assert.equal(probe(badPid, null), 'unknown', String(badPid));
});

test('FAULT-4: injected probes: another namespace is never signaled, and EPERM alone never proves death', () => {
  const recorded = 'linux:11111111-2222-4333-8444-555555555555:4026531836:500';
  const foreign = 'linux:11111111-2222-4333-8444-555555555555:4026531837:500';
  for (const kill of [['ESRCH'], ['EPERM'], ['ok']]) {
    const { deps, calls } = fakeDeps({ kill });
    assert.equal(identity.probeWith(deps, 77, foreign), 'foreign', kill.at(0));
    assert.equal(calls.kill, 0); assert.deepEqual(calls.reads, []);
  }
  const verdict = (options, value = recorded) => { const { deps, calls } = fakeDeps(options); return [identity.probeWith(deps, 77, value), calls]; };
  assert.equal(verdict({ kill: ['EPERM'], stat: statLine('S', 500) }).at(0), 'alive');
  assert.equal(verdict({ kill: ['EPERM'], stat: statLine('S', 501) }).at(0), 'dead');
  assert.equal(verdict({ kill: ['EPERM'], stat: code('EACCES') }).at(0), 'unknown');
  assert.equal(verdict({ kill: ['EPERM'], stat: 'garbage' }).at(0), 'unknown');
  const [enoent, enoentCalls] = verdict({ kill: ['EPERM', 'EPERM'], stat: code('ENOENT') });
  assert.equal(enoent, 'unknown'); assert.equal(enoentCalls.kill, 2);
  const [gone, goneCalls] = verdict({ kill: ['ok', 'ESRCH'], stat: code('ENOENT') });
  assert.equal(gone, 'dead'); assert.equal(goneCalls.kill, 2);
  assert.equal(verdict({ kill: ['ok'], stat: statLine('Z', 500) }).at(0), 'dead');
  assert.equal(verdict({ kill: ['ok'], stat: 'garbage' }).at(0), 'unknown');
  assert.equal(verdict({ kill: ['ok'], stat: statLine('S', 500) }).at(0), 'alive');
  assert.equal(verdict({ kill: ['ok'], stat: statLine('S', 499) }).at(0), 'dead');
  assert.equal(verdict({ kill: ['EINVAL'] }).at(0), 'unknown');
  assert.equal(verdict({ kill: ['ESRCH'] }).at(0), 'dead');
  assert.equal(verdict({ kill: ['ok'] }, 'linux:01111111-2222-4333-8444-555555555555:4026531836:500').at(0), 'dead');
  // No recorded identity: today's PID rule, plus zombies.
  assert.equal(verdict({ kill: ['EPERM'] }, null).at(0), 'unknown');
  assert.equal(verdict({ kill: ['EINVAL'] }, null).at(0), 'unknown');
  assert.equal(verdict({ kill: ['ESRCH'] }, null).at(0), 'dead');
  assert.equal(verdict({ kill: ['ok'], stat: statLine('Z', 1) }, null).at(0), 'dead');
  assert.equal(verdict({ kill: ['ok'], stat: statLine('X', 1) }, null).at(0), 'dead');
  assert.equal(verdict({ kill: ['ok'], stat: code('EACCES') }, null).at(0), 'alive');
  // The command name may hold spaces and ')'.
  assert.deepEqual(identity.parseStat(`77 (a) b) S) S 1 ${Array.from({ length: 17 }, () => '0').join(' ')} 4242 0\n`), { state: 'S', start: '4242' });
  assert.equal(identity.parseStat('77 (no close S 1'), null);
});

test('FAULT-4: without a usable /proc there is no identity, and a recorded one cannot be compared', () => {
  const noProc = fakeDeps({ links: {}, files: {} }).deps;
  assert.equal(identity.identityWith(noProc), null);
  const self = identity.identityWith(noProc);
  const recorded = 'linux:11111111-2222-4333-8444-555555555555:4026531836:500';
  const foreign = fakeDeps({ self, kill: ['ok'] });
  assert.equal(identity.probeWith(foreign.deps, 77, recorded), 'foreign');
  assert.equal(foreign.calls.kill, 0);
  const pidOnly = fakeDeps({ self, kill: ['ok'] });
  assert.equal(identity.probeWith(pidOnly.deps, 77, null), 'alive');
  assert.deepEqual(pidOnly.calls.reads, []);
  const proc = {
    '/proc/sys/kernel/random/boot_id': '11111111-2222-4333-8444-555555555555\n',
    '/proc/self/stat': statLine('R', 100),
  };
  const links = { '/proc/self': '4242', '/proc/self/ns/pid': 'pid:[4026531836]' };
  assert.equal(identity.identityWith(fakeDeps({ files: proc, links }).deps), FAKE_SELF);
  assert.equal(identity.identityWith(fakeDeps({ files: proc, links: { ...links, '/proc/self': '1' } }).deps), null);
  assert.equal(identity.identityWith(fakeDeps({ files: proc, links, platform: 'darwin' }).deps), null);
  assert.equal(identity.identityWith(fakeDeps({ files: proc, links: { ...links, '/proc/self/ns/pid': 'net:[1]' } }).deps), null);
});

// ---------------------------------------------------------------- receipt-writer lock owners

function plantOwner(folder, value) {
  const dir = path.join(folder, '.receipt-writer.lock'), token = 'c'.repeat(32);
  fs.mkdirSync(dir, { mode: 0o700 });
  const file = path.join(dir, `owner-${token}.json`);
  fs.writeFileSync(file, `${canonical({ ...value, token })}\n`, { mode: 0o600 });
  return { dir, file, bytes: fs.readFileSync(file) };
}

test('FAULT-5: a receipt-writer lock whose owner is proven gone is reclaimed at once', async t => {
  const pid = await sleeper(t), dead = await reapedPid(), host = os.hostname();
  const owners = [
    ['dead-v1', { version: 1, pid: dead, host }],
    ['dead-v2-no-identity', { version: 2, pid: dead, host, process: null }],
  ];
  // A reused PID, an earlier boot and a zombie are proven gone only through /proc.
  if (OWN_IDENTITY !== null) {
    const defunct = await zombie(t);
    owners.push(['reused-pid', { version: 2, pid, host, process: identityOf(pid, { start: otherStart(pid) }) }],
      ['earlier-boot', { version: 2, pid, host, process: identityOf(pid, { boot: otherBoot() }) }],
      ['zombie-v1', { version: 1, pid: defunct, host }],
      ['zombie-v2', { version: 2, pid: defunct, host, process: identityOf(defunct) }]);
  }
  for (const [name, owner] of owners) {
    const folder = root(t, `fault-owner-${name}-`);
    await receipts.keys.enroll({ root: folder, streamId: STREAM });
    const planted = plantOwner(folder, owner);
    const started = performance.now();
    await receipts.keys.open({ root: folder, streamId: STREAM });
    assert.ok(performance.now() - started < 1000, name);
    assert.equal(fs.existsSync(planted.dir), false, name);
  }
  assert.equal(procState(pid).state === 'Z', false);
});

test('FAULT-5: a receipt-writer lock whose owner is live, unknown or in another namespace is never reclaimed', async t => {
  const pid = await sleeper(t), dead = await reapedPid(), host = os.hostname();
  const owners = [
    ['live', { version: 2, pid, host, process: identityOf(pid) }],
    ['other-host', { version: 2, pid: dead, host: `${host}-other`, process: identityOf(pid) }],
    ['bad-identity', { version: 2, pid: dead, host, process: 'linux:x' }],
    ['extra-key', { version: 2, pid: dead, host, process: identityOf(pid), extra: 1 }],
    ['foreign-namespace', { version: 2, pid: dead, host, process: identityOf(pid, { namespace: otherNamespace() }) }],
  ];
  await Promise.all(owners.map(async ([name, owner]) => {
    const folder = root(t, `fault-owner-${name}-`);
    await receipts.keys.enroll({ root: folder, streamId: STREAM });
    const planted = plantOwner(folder, owner);
    const started = performance.now();
    await assert.rejects(receipts.keys.open({ root: folder, streamId: STREAM }), { code: 'RECEIPT_LOCK_BUSY' }, name);
    assert.ok(performance.now() - started >= 4900, name);
    assert.deepEqual(fs.readFileSync(planted.file), planted.bytes, name);
  }));
});

test('FAULT-5m: without a process identity, an owner whose PID still exists is never reclaimed, whatever it records', { skip: NEEDS_NO_IDENTITY }, async t => {
  const pid = await sleeper(t), host = os.hostname();
  const owners = [
    ['live-v1', { version: 1, pid, host }],
    ['live-v2-no-identity', { version: 2, pid, host, process: null }],
    ['reused-pid', { version: 2, pid, host, process: identityOf(pid, { start: otherStart(pid) }) }],
    ['earlier-boot', { version: 2, pid, host, process: identityOf(pid, { boot: otherBoot() }) }],
  ];
  await Promise.all(owners.map(async ([name, owner]) => {
    const folder = root(t, `fault-owner-m-${name}-`);
    await receipts.keys.enroll({ root: folder, streamId: STREAM });
    const planted = plantOwner(folder, owner);
    await assert.rejects(receipts.keys.open({ root: folder, streamId: STREAM }), { code: 'RECEIPT_LOCK_BUSY' }, name);
    assert.deepEqual(fs.readFileSync(planted.file), planted.bytes, name);
  }));
  assert.equal(procState(pid).state === 'Z', false);
});

test('FAULT-5: a writer holding the lock publishes a version 2 owner with its own identity', async t => {
  const folder = root(t, 'fault-owner-held-'), control = root(t, 'fault-owner-control-');
  await receipts.keys.enroll({ root: folder, streamId: STREAM });
  const copy = runtimeCopy(t);
  replaceOnce(copy.destination, 'src/store/local-backend.js', 'writeAll(fd, line); fs.fsyncSync(fd);',
    "writeAll(fd, line); fs.writeFileSync(path.join(process.argv.at(2), 'written'), 'written'); const fixtureDeadline = Date.now() + 10000; while (!fs.existsSync(path.join(process.argv.at(2), 'release'))) { if (Date.now() > fixtureDeadline) throw Error('fixture-timeout'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); } fs.fsyncSync(fd);");
  const holder = child(t, copy.folder, STEPS_CHILD.replace("fs.writeFileSync(path.join(control,'clock'),step.clock);", ''), [folder, control, JSON.stringify([{ decision: record('held') }])]);
  const deadline = Date.now() + 10000;
  while (!fs.existsSync(path.join(control, 'written'))) { assert.ok(Date.now() < deadline); await pause(10); }
  const dir = path.join(folder, '.receipt-writer.lock'), names = fs.readdirSync(dir);
  assert.equal(names.length, 1);
  const owner = JSON.parse(fs.readFileSync(path.join(dir, names.at(0)), 'utf8'));
  assert.deepEqual(Object.keys(owner).sort(), ['host', 'pid', 'process', 'token', 'version']);
  assert.equal(owner.version, 2); assert.equal(owner.pid, holder.process.pid); assert.equal(owner.host, os.hostname());
  assert.equal(owner.process, OWN_IDENTITY === null ? null : identityOf(holder.process.pid));
  fs.writeFileSync(path.join(control, 'release'), 'release');
  const result = await holder.done;
  assert.equal(result.code, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).at(0).ack.committed, true);
});
