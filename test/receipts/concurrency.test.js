// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { receipts } = require('@yadriworks/secvelope-core');
const { record, root, enrolled, files, lines } = require('./fixtures');
const { runtimeCopy, replaceOnce, child, until } = require('./process-fixtures');

const WRITE_CHILD = `
const fs=require('node:fs'),path=require('node:path');
const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{
 const folder=process.argv.at(1), control=process.argv.at(2), id=process.argv.at(3), decision=JSON.parse(process.argv.at(4));
 const authority=await receipts.keys.open({root:folder,streamId:'stream-1'}), writer=receipts.createWriter(authority);
 fs.writeFileSync(path.join(control,'ready-'+id),'ready');
 const deadline=Date.now()+10000;
 while(!fs.existsSync(path.join(control,'go'))){if(Date.now()>deadline)throw Error('timeout');await new Promise(r=>setTimeout(r,10));}
 const out=[];for(let i=0;i<5;i++)out.push(await writer.writeDecision({...decision,decisionId:i===0?'common':'p'+id+'-'+i}));
 await writer.close();process.stdout.write(JSON.stringify(out));
})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;

test('RECEIPT-CONCURRENCY-1: real competing processes serialize shared IDs and preserve a single continuous stream', async t => {
  const { folder, authority } = await enrolled(t, receipts), control = root(t, 'receipt-control-');
  const children = Array.from({ length: 4 }, (_, id) => child(t, path.resolve(__dirname, '../..'), WRITE_CHILD,
    [folder, control, String(id), JSON.stringify(record())]));
  await until(() => fs.readdirSync(control).filter(name => name.startsWith('ready-')).length === 4);
  fs.writeFileSync(path.join(control, 'go'), 'go');
  const results = await Promise.all(children.map(value => value.done));
  for (const result of results) assert.equal(result.code, 0, result.stderr);
  const acks = results.flatMap(result => JSON.parse(result.stdout));
  assert.equal(acks.filter(ack => ack.duplicate).length, 3);
  assert.equal(lines(folder).length, 17);
  const report = receipts.verifyReceipts(files(folder), { publicKeys: authority.publicKeys, expectedStreamId: 'stream-1' });
  assert.equal(report.chainVerified, true); assert.equal(report.signaturesVerified, true);
});

const LOCK_OWNER = `
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const root=process.argv.at(1),control=process.argv.at(2),mode=process.argv.at(3),dir=path.join(root,'.receipt-writer.lock');
fs.mkdirSync(dir,{mode:0o700});const token='a'.repeat(32),file=path.join(dir,'owner-'+token+'.json');
if(mode!=='directory')fs.writeFileSync(file,mode==='partial'?'{':'',{mode:0o600});
fs.writeFileSync(path.join(control,'published'),'ready');
(async()=>{const end=Date.now()+10000;while(!fs.existsSync(path.join(control,'release'))){if(Date.now()>end)throw Error('timeout');await new Promise(r=>setTimeout(r,10));}
if(fs.existsSync(file))fs.unlinkSync(file);fs.rmdirSync(dir);})().catch(()=>{process.exitCode=1});`;

test('RECEIPT-CONCURRENCY-2: live incomplete owner publication remains contention, then succeeds after real release', async t => {
  const { folder, writer } = await enrolled(t, receipts);
  for (const mode of ['directory', 'zero', 'partial']) {
    const control = root(t, 'receipt-owner-');
    const owner = child(t, path.resolve(__dirname, '../..'), LOCK_OWNER, [folder, control, mode]);
    await until(() => fs.existsSync(path.join(control, 'published')));
    let finished = false;
    const pending = writer.writeDecision(record(`publication-${mode}`)).then(value => { finished = true; return value; });
    await new Promise(resolve => setTimeout(resolve, 80));
    assert.equal(finished, false); assert.ok(fs.existsSync(path.join(folder, '.receipt-writer.lock')));
    fs.writeFileSync(path.join(control, 'release'), 'release');
    assert.equal((await owner.done).code, 0);
    assert.equal((await pending).committed, true);
  }
});

test('RECEIPT-CONCURRENCY-3: an unknown abandoned owner is never reclaimed and has a bounded refusal', async t => {
  const { folder, writer } = await enrolled(t, receipts), lock = path.join(folder, '.receipt-writer.lock');
  fs.mkdirSync(lock, { mode: 0o700 });
  const began = performance.now();
  await assert.rejects(writer.writeDecision(record('unknown')), { code: 'RECEIPT_LOCK_BUSY' });
  assert.ok(performance.now() - began >= 4900); assert.ok(performance.now() - began < 9000);
  assert.ok(fs.existsSync(lock)); assert.equal(lines(folder).length, 0);
  fs.rmdirSync(lock);
  assert.equal((await writer.writeDecision(record('after-unknown'))).committed, true);
});

test('RECEIPT-CONCURRENCY-4: closing during a real lock wait rejects unowned work and never appends after release', async t => {
  const { folder, writer } = await enrolled(t, receipts), control = root(t, 'receipt-close-');
  const owner = child(t, path.resolve(__dirname, '../..'), LOCK_OWNER, [folder, control, 'zero']);
  await until(() => fs.existsSync(path.join(control, 'published')));
  const pending = writer.writeDecision(record('closing'));
  const rejected = assert.rejects(pending, { code: 'RECEIPT_CLOSED' });
  await new Promise(resolve => setTimeout(resolve, 30));
  const closing = writer.close();
  await rejected;
  fs.writeFileSync(path.join(control, 'release'), 'release');
  assert.equal((await owner.done).code, 0); await closing;
  assert.equal(lines(folder).length, 0);
});

const ONCE_CHILD = `
const fs=require('node:fs'),path=require('node:path');const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const folder=process.argv.at(1),control=process.argv.at(2),decision=JSON.parse(process.argv.at(3));
const a=await receipts.keys.open({root:folder,streamId:'stream-1'}),w=receipts.createWriter(a);
fs.writeFileSync(path.join(control,'ready'),'ready');
const end=Date.now()+10000;while(!fs.existsSync(path.join(control,'go'))){if(Date.now()>end)throw Error('timeout');await new Promise(r=>setTimeout(r,10));}
const pending=w.writeDecision(decision);fs.writeFileSync(path.join(control,'called'),'called');
const ack=await pending;await w.close();process.stdout.write(JSON.stringify(ack));})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;

test('RECEIPT-CONCURRENCY-5: midnight ingestion is captured after lock acquisition and links the previous day', async t => {
  const { folder, writer } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-midnight-');
  await writer.writeDecision(record('previous-day'));
  const first = lines(folder).at(0), firstEvent = JSON.parse(Buffer.from(first.outer.eventBytes, 'base64'));
  const nextMidnight = new Date(firstEvent.timestamp); nextMidnight.setUTCHours(24, 0, 0, 0);
  fs.writeFileSync(path.join(control, 'clock'), String(nextMidnight.getTime() - 1));
  replaceOnce(copy.destination, 'src/receipts/writer.js', 'const intrinsicNow = Date.now;',
    "const fixtureFs = require('node:fs'); const fixturePath = require('node:path'); const intrinsicNow = () => Number(fixtureFs.readFileSync(fixturePath.join(process.argv.at(2), 'clock'), 'utf8'));" );
  const contender = child(t, copy.folder, ONCE_CHILD, [folder, control, JSON.stringify(record('after-midnight'))]);
  await until(() => fs.existsSync(path.join(control, 'ready')));
  const ownerControl = root(t, 'receipt-midnight-owner-');
  const owner = child(t, copy.folder, LOCK_OWNER, [folder, ownerControl, 'directory']);
  await until(() => fs.existsSync(path.join(ownerControl, 'published')));
  fs.writeFileSync(path.join(control, 'go'), 'go');
  await until(() => fs.existsSync(path.join(control, 'called')));
  await new Promise(resolve => setTimeout(resolve, 40));
  fs.writeFileSync(path.join(control, 'clock'), String(nextMidnight.getTime()));
  fs.writeFileSync(path.join(ownerControl, 'release'), 'release');
  assert.equal((await owner.done).code, 0);
  const result = await contender.done; assert.equal(result.code, 0, result.stderr);
  const final = lines(folder).at(-1), event = JSON.parse(Buffer.from(final.outer.eventBytes, 'base64'));
  assert.equal(final.key, `events-${nextMidnight.toISOString().slice(0, 10)}.jsonl`);
  assert.equal(event.previousHash, firstEvent.hash); assert.deepEqual(event.chainCarry, { previousKey: first.key });
});

const SIMPLE_WRITE = `
const fs=require('node:fs'),path=require('node:path');const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const folder=process.argv.at(1),control=process.argv.at(2),decision=JSON.parse(process.argv.at(3));
const a=await receipts.keys.open({root:folder,streamId:'stream-1'}),w=receipts.createWriter(a);
try{const ack=await w.writeDecision(decision);process.stdout.write(JSON.stringify({ack}));}
catch(e){process.stdout.write(JSON.stringify({error:e.code}));}finally{await w.close();}})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;

function traceAndFailAppend(copy) {
  replaceOnce(copy.destination, 'src/store/local-backend.js', "const fs = require('node:fs');",
    "const fs = require('node:fs'); const fixtureControl = process.argv.at(2);" );
  replaceOnce(copy.destination, 'src/store/local-backend.js', 'function fsyncFile(file, maxBytes) {',
    "function fsyncFile(file, maxBytes) { fs.appendFileSync(require('node:path').join(fixtureControl, 'trace'), 'sync:' + require('node:path').basename(file) + '\\n');" );
  replaceOnce(copy.destination, 'src/store/local-backend.js', 'writeAll(fd, line); fs.fsyncSync(fd);',
    "fs.appendFileSync(path.join(fixtureControl, 'trace'), 'append:' + key + '\\n'); writeAll(fd, line); if (!fs.existsSync(path.join(fixtureControl, 'failed'))) { fs.writeFileSync(path.join(fixtureControl, 'failed'), 'failed'); throw Error('fixture-fsync-failure'); } fs.fsyncSync(fd);" );
}

test('RECEIPT-CONCURRENCY-6: ambiguous append returns no ACK; restart retry resyncs retained bytes before duplicate success', async t => {
  const { folder } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-fsync-');
  traceAndFailAppend(copy);
  const first = await child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record('ambiguous'))]).done;
  assert.equal(first.code, 0, first.stderr); assert.deepEqual(JSON.parse(first.stdout), { error: 'RECEIPT_STORAGE_UNAVAILABLE' });
  const retained = lines(folder).at(0).raw, key = lines(folder).at(0).key;
  fs.writeFileSync(path.join(control, 'trace'), '');
  const second = await child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record('ambiguous'))]).done;
  assert.equal(second.code, 0, second.stderr); const result = JSON.parse(second.stdout);
  assert.equal(result.ack.committed, true); assert.equal(result.ack.duplicate, true);
  assert.deepEqual(lines(folder).at(0).raw, retained); assert.equal(lines(folder).length, 1);
  const trace = fs.readFileSync(path.join(control, 'trace'), 'utf8');
  assert.ok(trace.includes(`sync:${key}\n`)); assert.equal(trace.includes('append:'), false);
});

test('RECEIPT-CONCURRENCY-7: a different ID/day also resyncs all ambiguous retained dependencies before appending', async t => {
  const { folder } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-dependency-');
  traceAndFailAppend(copy);
  const first = await child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record('unacknowledged'))]).done;
  assert.equal(first.code, 0, first.stderr); assert.equal(JSON.parse(first.stdout).error, 'RECEIPT_STORAGE_UNAVAILABLE');
  const retained = lines(folder).at(0), event = JSON.parse(Buffer.from(retained.outer.eventBytes, 'base64'));
  const next = new Date(event.timestamp); next.setUTCHours(24, 0, 0, 0);
  fs.writeFileSync(path.join(control, 'clock'), String(next.getTime())); fs.writeFileSync(path.join(control, 'trace'), '');
  replaceOnce(copy.destination, 'src/receipts/writer.js', 'const intrinsicNow = Date.now;',
    "const fixtureFs = require('node:fs'); const fixturePath = require('node:path'); const intrinsicNow = () => Number(fixtureFs.readFileSync(fixturePath.join(process.argv.at(2), 'clock'), 'utf8'));" );
  const second = await child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record('new-id'))]).done;
  assert.equal(second.code, 0, second.stderr); assert.equal(JSON.parse(second.stdout).ack.committed, true);
  const trace = fs.readFileSync(path.join(control, 'trace'), 'utf8'), last = lines(folder).at(-1);
  assert.ok(trace.indexOf(`sync:${retained.key}\n`) >= 0);
  assert.ok(trace.indexOf(`sync:${retained.key}\n`) < trace.indexOf(`append:${last.key}\n`));
  assert.notEqual(last.key, retained.key); assert.deepEqual(lines(folder).at(0).raw, retained.raw);
  const final = JSON.parse(Buffer.from(last.outer.eventBytes, 'base64'));
  assert.equal(final.previousHash, event.hash); assert.deepEqual(final.chainCarry, { previousKey: retained.key });
});

test('RECEIPT-CONCURRENCY-8: a killed lock owner after complete write leaves bytes for safe recovery and dedupe', async t => {
  const { folder, authority } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-kill-');
  replaceOnce(copy.destination, 'src/store/local-backend.js', 'writeAll(fd, line); fs.fsyncSync(fd);',
    "writeAll(fd, line); fs.writeFileSync(path.join(process.argv.at(2), 'written'), 'written'); const fixtureDeadline = Date.now() + 10000; while (!fs.existsSync(path.join(process.argv.at(2), 'release'))) { if (Date.now() > fixtureDeadline) throw Error('fixture-timeout'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); } fs.fsyncSync(fd);" );
  const doomed = child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record('killed'))]);
  await until(() => fs.existsSync(path.join(control, 'written')));
  const saved = lines(folder).at(0).raw;
  const other = receipts.createWriter(authority); t.after(() => other.close());
  let settled = false;
  const pending = other.writeDecision(record('killed')).then(ack => { settled = true; return ack; });
  await new Promise(resolve => setTimeout(resolve, 80)); assert.equal(settled, false);
  doomed.process.kill('SIGKILL'); const death = await doomed.done; assert.equal(death.signal, 'SIGKILL');
  const ack = await pending; assert.equal(ack.committed, true); assert.equal(ack.duplicate, true);
  assert.deepEqual(lines(folder).at(0).raw, saved); assert.equal(lines(folder).length, 1);
});

test('RECEIPT-CONCURRENCY-9: a waiting process retains stale generation authority after another process rotates', async t => {
  const { folder, writer } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-rotation-');
  await writer.writeDecision(record('generation-one'));
  const staleControl = root(t, 'receipt-stale-');
  const stale = child(t, copy.folder, ONCE_CHILD, [folder, staleControl, JSON.stringify(record('stale'))]);
  await until(() => fs.existsSync(path.join(staleControl, 'ready')));
  replaceOnce(copy.destination, 'src/receipts/keys.js', 'const nextGeneration = bound.generation + 1;',
    "fs.writeFileSync(path.join(process.argv.at(2), 'owned'), 'owned'); const fixtureDeadline = Date.now() + 10000; while (!fs.existsSync(path.join(process.argv.at(2), 'release'))) { if (Date.now() > fixtureDeadline) throw Error('fixture-timeout'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); } const nextGeneration = bound.generation + 1;" );
  const rotateSource = "const {receipts}=require('@yadriworks/secvelope-core');(async()=>{const a=await receipts.keys.open({root:process.argv.at(1),streamId:'stream-1'});await receipts.keys.rotate(a);process.stdout.write('rotated');})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});";
  const rotating = child(t, copy.folder, rotateSource, [folder, control]);
  await until(() => fs.existsSync(path.join(control, 'owned')));
  fs.writeFileSync(path.join(staleControl, 'go'), 'go');
  await until(() => fs.existsSync(path.join(staleControl, 'called')));
  fs.writeFileSync(path.join(control, 'release'), 'release');
  const rotated = await rotating.done; assert.equal(rotated.code, 0, rotated.stderr);
  const result = await stale.done; assert.equal(result.code, 1); assert.equal(result.stderr, 'RECEIPT_KEY_INCOHERENT');
  assert.equal(lines(folder).length, 1);
  const fresh = await receipts.keys.open({ root: folder, streamId: 'stream-1' }), next = receipts.createWriter(fresh); t.after(() => next.close());
  assert.equal((await next.writeDecision(record('generation-two'))).committed, true);
  assert.equal(receipts.verifyReceipts(files(folder), { publicKeys: fresh.publicKeys, expectedStreamId: 'stream-1' }).chainVerified, true);
  assert.ok((await receipts.exportBundle(fresh)).length > 0);
});

test('RECEIPT-CONCURRENCY-10: owner read, export and rotation wait through another process owned append', async t => {
  for (const operation of ['open', 'export', 'rotate']) {
    const { folder, authority } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-owner-operation-');
    replaceOnce(copy.destination, 'src/store/local-backend.js', 'writeAll(fd, line); fs.fsyncSync(fd);',
      "writeAll(fd, line); fs.writeFileSync(path.join(process.argv.at(2), 'written'), 'written'); const fixtureDeadline = Date.now() + 10000; while (!fs.existsSync(path.join(process.argv.at(2), 'release'))) { if (Date.now() > fixtureDeadline) throw Error('fixture-timeout'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); } fs.fsyncSync(fd);" );
    const owner = child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record(operation))]);
    await until(() => fs.existsSync(path.join(control, 'written')));
    let done = false;
    const request = operation === 'open' ? receipts.keys.open({ root: folder, streamId: 'stream-1' }) :
      operation === 'export' ? receipts.exportBundle(authority) : receipts.keys.rotate(authority);
    const pending = request.then(value => { done = true; return value; });
    await new Promise(resolve => setTimeout(resolve, 60)); assert.equal(done, false);
    fs.writeFileSync(path.join(control, 'release'), 'release');
    const result = await owner.done; assert.equal(result.code, 0, result.stderr); assert.equal(JSON.parse(result.stdout).ack.committed, true);
    assert.ok(await pending); assert.equal(lines(folder).length, 1);
  }
});

test('RECEIPT-CONCURRENCY-11: process death before first bytes or mid-line preserves explicit recovery evidence', async t => {
  for (const phase of ['started', 'partial']) {
    const { folder } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-torn-');
    const pause = "fs.writeFileSync(path.join(process.argv.at(2), 'stopped'), 'stopped'); const fixtureDeadline = Date.now() + 10000; while (Date.now() < fixtureDeadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10); throw Error('fixture-timeout');";
    replaceOnce(copy.destination, 'src/store/local-backend.js', 'writeAll(fd, line); fs.fsyncSync(fd);',
      (phase === 'partial' ? 'writeAll(fd, line.subarray(0, Math.floor(line.length / 2))); ' : '') + pause);
    const doomed = child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record(phase))]);
    await until(() => fs.existsSync(path.join(control, 'stopped')));
    doomed.process.kill('SIGKILL'); assert.equal((await doomed.done).signal, 'SIGKILL');
    const retained = files(folder).map(file => ({ key: file.key, raw: Buffer.from(file.raw) }));
    assert.equal(JSON.parse(fs.readFileSync(path.join(folder, 'stream-state.json'))).started, true);
    await assert.rejects(receipts.keys.open({ root: folder, streamId: 'stream-1' }), { code: 'RECEIPT_RECOVERY_REQUIRED' });
    assert.deepEqual(files(folder), retained);
  }
});

test('RECEIPT-CONCURRENCY-12: accidental async and thenable internal transactions never receive a committed ACK', async t => {
  for (const kind of ['async', 'thenable']) {
    const { folder } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-invariant-');
    replaceOnce(copy.destination, 'src/receipts/writer.js', 'function commitDecision(bound, record, semantic) {',
      kind === 'async' ? "async function commitDecision(bound, record, semantic) { require('node:fs').writeFileSync(require('node:path').join(process.argv.at(2), 'invoked'), 'bad');" :
        "function commitDecision(bound, record, semantic) { return { then() { require('node:fs').writeFileSync(require('node:path').join(process.argv.at(2), 'invoked'), 'bad'); } };" );
    const result = await child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record(kind))]).done;
    assert.equal(result.code, 0, result.stderr); assert.deepEqual(JSON.parse(result.stdout), { error: 'RECEIPT_STORAGE_UNAVAILABLE' });
    assert.equal(fs.existsSync(path.join(control, 'invoked')), false); assert.equal(lines(folder).length, 0);
  }
});

const SYNC_FAILURE_CHILD = `
const fs=require('node:fs'),path=require('node:path');const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const folder=process.argv.at(1),control=process.argv.at(2),decision=JSON.parse(process.argv.at(3)),target=process.argv.at(4),afterAppend=process.argv.at(5)==='after';
const a=await receipts.keys.open({root:folder,streamId:'stream-1'}),w=receipts.createWriter(a),targetStat=fs.statSync(path.join(folder,target)),nativeSync=fs.fsyncSync,nativeWrite=fs.writeSync;
let appended=false,hit=false;
const nativeStat=fs.lstatSync;
if(process.platform==='win32' && targetStat.isDirectory()) fs.lstatSync=(file,...args)=>{
  if(!hit && appended && file===path.join(folder,target) && new Error().stack.includes('fsyncDir')){
    hit=true;throw Object.assign(Error('fixture-directory'),{code:'EIO'});
  }
  return nativeStat(file,...args);
};
fs.writeSync=(fd,...args)=>{const stat=fs.fstatSync(fd);if(stat.isFile()&&fs.existsSync(path.join(folder,'receipts'))){for(const n of fs.readdirSync(path.join(folder,'receipts'))){const row=fs.statSync(path.join(folder,'receipts',n));if(row.dev===stat.dev&&row.ino===stat.ino)appended=true;}}return nativeWrite(fd,...args);};
fs.fsyncSync=fd=>{const stat=fs.fstatSync(fd);if(stat.dev===targetStat.dev&&stat.ino===targetStat.ino&&(!afterAppend||appended)){hit=true;throw Object.assign(Error('fixture-sync'),{code:'EIO'});}return nativeSync(fd);};
let outcome;try{outcome={ack:await w.writeDecision(decision)};}catch(e){outcome={error:e.code};}finally{fs.lstatSync=nativeStat;fs.fsyncSync=nativeSync;fs.writeSync=nativeWrite;await w.close();}
process.stdout.write(JSON.stringify({...outcome,hit}));})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});`;

test('RECEIPT-CONCURRENCY-13: receipt-directory sync or identity failure after bytes yields no ACK and preserves retry bytes', async t => {
  const { folder, writer } = await enrolled(t, receipts), control = root(t, 'receipt-directory-sync-');
  const decision = record('directory-failed');
  const result = await child(t, path.resolve(__dirname, '../..'), SYNC_FAILURE_CHILD,
    [folder, control, JSON.stringify(decision), 'receipts', 'after']).done;
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { error: 'RECEIPT_STORAGE_UNAVAILABLE', hit: true });
  const before = lines(folder).at(0).raw;
  assert.equal((await writer.writeDecision(decision)).duplicate, true);
  assert.deepEqual(lines(folder).at(0).raw, before);
});

test('RECEIPT-CONCURRENCY-14: every retained day including a non-tail dependency must actually fsync before later-day ACK', async t => {
  const { folder, writer } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-older-sync-');
  await writer.writeDecision(record('oldest'));
  const first = lines(folder).at(0), timestamp = JSON.parse(Buffer.from(first.outer.eventBytes, 'base64')).timestamp;
  const day = new Date(timestamp); day.setUTCHours(24, 0, 0, 0);
  fs.writeFileSync(path.join(control, 'clock'), String(day.getTime()));
  replaceOnce(copy.destination, 'src/receipts/writer.js', 'const intrinsicNow = Date.now;',
    "const fixtureFs = require('node:fs'); const fixturePath = require('node:path'); const intrinsicNow = () => Number(fixtureFs.readFileSync(fixturePath.join(process.argv.at(2), 'clock'), 'utf8'));" );
  const middle = await child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record('middle'))]).done;
  assert.equal(middle.code, 0, middle.stderr); assert.equal(JSON.parse(middle.stdout).ack.committed, true);
  assert.equal(files(folder).length, 2); const before = files(folder);
  day.setUTCDate(day.getUTCDate() + 1); fs.writeFileSync(path.join(control, 'clock'), String(day.getTime()));
  const decision = record('third-day');
  const result = await child(t, copy.folder, SYNC_FAILURE_CHILD,
    [folder, control, JSON.stringify(decision), path.join('receipts', first.key), 'before']).done;
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { error: 'RECEIPT_STORAGE_UNAVAILABLE', hit: true });
  assert.deepEqual(files(folder), before);
  const corrected = await child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(decision)]).done;
  assert.equal(corrected.code, 0, corrected.stderr); assert.equal(JSON.parse(corrected.stdout).ack.committed, true);
  assert.equal(files(folder).length, 3); assert.deepEqual(files(folder).slice(0, 2), before);
});

test('RECEIPT-CONCURRENCY-15: first-receipt construction failure precedes sticky started publication', async t => {
  const { folder, writer } = await enrolled(t, receipts), copy = runtimeCopy(t), control = root(t, 'receipt-construction-');
  replaceOnce(copy.destination, 'src/receipts/writer.js', 'const outer = buildOuterEnvelope(inner.bytes, bound.signerHandle);',
    "throw Error('fixture-signing-failure'); const outer = buildOuterEnvelope(inner.bytes, bound.signerHandle);" );
  const result = await child(t, copy.folder, SIMPLE_WRITE, [folder, control, JSON.stringify(record('construction'))]).done;
  assert.equal(result.code, 0, result.stderr); assert.equal(JSON.parse(result.stdout).error, 'RECEIPT_STORAGE_UNAVAILABLE');
  assert.equal(JSON.parse(fs.readFileSync(path.join(folder, 'stream-state.json'))).started, false);
  assert.equal(files(folder).length, 0);
  assert.equal((await writer.writeDecision(record('construction'))).committed, true);
});

test('RECEIPT-CONCURRENCY-16: actual append-file fsync failure after bytes yields no ACK and preserves retry bytes', async t => {
  const { folder, writer } = await enrolled(t, receipts), control = root(t, 'receipt-append-sync-');
  await writer.writeDecision(record('append-seed'));
  const seed = lines(folder).at(0), decision = record('append-failed');
  const result = await child(t, path.resolve(__dirname, '../..'), SYNC_FAILURE_CHILD,
    [folder, control, JSON.stringify(decision), path.join('receipts', seed.key), 'after']).done;
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { error: 'RECEIPT_STORAGE_UNAVAILABLE', hit: true });
  const before = files(folder);
  assert.equal(lines(folder).length, 2);
  assert.deepEqual(lines(folder).at(0).raw, seed.raw);
  const retry = await writer.writeDecision(decision);
  assert.equal(retry.committed, true); assert.equal(retry.duplicate, true);
  assert.deepEqual(files(folder), before);
});

const OWNER_RELEASE_RACE_CHILD = `
const fs=require('node:fs'),path=require('node:path');const {receipts}=require('@yadriworks/secvelope-core');
(async()=>{const root=process.argv.at(1),boundary=process.argv.at(2),action=process.argv.at(3),decision=JSON.parse(process.argv.at(4));
const a=await receipts.keys.open({root,streamId:'stream-1'}),w=receipts.createWriter(a),dir=path.join(root,'.receipt-writer.lock'),owner=path.join(dir,'owner-'+ 'a'.repeat(32)+'.json');
fs.mkdirSync(dir,{mode:0o700});fs.writeFileSync(owner,'{',{mode:0o600});const target=fs.statSync(owner,{bigint:true}),nativeRead=fs.readSync,nativeOpenDir=fs.opendirSync;
let unlinked=false,triggered=false,inventories=0,timer;
fs.readSync=(fd,...args)=>{const st=fs.fstatSync(fd,{bigint:true}),value=nativeRead(fd,...args);if(boundary==='second'&&!unlinked&&st.dev===target.dev&&st.ino===target.ino){fs.unlinkSync(owner);unlinked=true;}return value;};
fs.opendirSync=(file,...args)=>{if(file===dir){inventories++;if(!triggered&&inventories===(boundary==='first'?1:2)){triggered=true;if(action==='io')throw Object.assign(Error('fixture-io'),{code:'EIO'});if(fs.existsSync(owner)){fs.unlinkSync(owner);unlinked=true;}fs.rmdirSync(dir);if(action!=='gone'){fs.mkdirSync(dir,{mode:action==='wrong-mode'?0o755:0o700});fs.chmodSync(dir,action==='wrong-mode'?0o755:0o700);if(action==='replaced')timer=setTimeout(()=>fs.rmdirSync(dir),25);}}}return nativeOpenDir(file,...args);};
let outcome;try{const ack=await w.writeDecision(decision);outcome=ack.committed?'committed':'invalid-ack';}catch(error){outcome=error.code;}finally{fs.readSync=nativeRead;fs.opendirSync=nativeOpenDir;await w.close();if(timer)clearTimeout(timer);}
process.stdout.write(JSON.stringify({boundary,action,triggered,outcome}));})().catch(error=>{process.stderr.write(error.code||'fixture-error');process.exitCode=1;});`;

test('RECEIPT-CONCURRENCY-17: disappearing or replaced lock inventories remain unknown while structural and real I/O faults refuse', async t => {
  const actual = [], expected = [];
  for (const boundary of ['first', 'second']) {
    for (const action of ['gone', 'replaced', 'wrong-mode', 'io']) {
      if (process.platform === 'win32' && action === 'wrong-mode') continue;
      const { folder } = await enrolled(t, receipts);
      const result = await child(t, path.resolve(__dirname, '../..'), OWNER_RELEASE_RACE_CHILD,
        [folder, boundary, action, JSON.stringify(record(`${boundary}-${action}`))]).done;
      assert.equal(result.code, 0, result.stderr);
      actual.push({ ...JSON.parse(result.stdout), recordCount: lines(folder).length });
      const succeeds = action === 'gone' || action === 'replaced';
      expected.push({ boundary, action, triggered: true, outcome: succeeds ? 'committed' :
        action === 'io' ? 'RECEIPT_STORAGE_UNAVAILABLE' : 'RECEIPT_RECOVERY_REQUIRED', recordCount: succeeds ? 1 : 0 });
    }
  }
  assert.deepEqual(actual, expected);
});

const OWNER_UNLINK_OBSERVATION_CHILD = String.raw`
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const { spawnSync } = require('node:child_process');
const { receipts } = require('@yadriworks/secvelope-core');
(async () => {
  const root = process.argv.at(1), spec = JSON.parse(process.argv.at(2)), decision = JSON.parse(process.argv.at(3));
  const authority = await receipts.keys.open({ root, streamId: 'stream-1' }), writer = receipts.createWriter(authority);
  const native = { lstat: fs.lstatSync, fstat: fs.fstatSync, open: fs.openSync, close: fs.closeSync,
    read: fs.readSync, unlink: fs.unlinkSync, rmdir: fs.rmdirSync };
  const dir = path.join(root, '.receipt-writer.lock');
  let owner, held, target, counts = { lstat: 0, fstat: 0, open: 0, read: 0, close: 0 };
  let triggered = false, readFailed = false, settled = false, released = false, zeroLink = false, directoryIo = false;
  let beforeRelease = null, releaseDone = Promise.resolve(), unexpectedRemovals = 0, observedDirectory;
  const opened = new Set();
  function receiptCount() {
    return fs.readdirSync(path.join(root, 'receipts')).reduce((sum, name) => {
      const raw = fs.readFileSync(path.join(root, 'receipts', name), 'utf8');
      return sum + (raw ? raw.trimEnd().split('\n').length : 0);
    }, 0);
  }
  function sameObservedDirectory() {
    if (!observedDirectory || !fs.existsSync(dir)) return false;
    const current = native.lstat(dir, { bigint: true });
    return current.dev === observedDirectory.dev && current.ino === observedDirectory.ino;
  }
  function scheduleRelease() {
    observedDirectory = native.lstat(dir, { bigint: true });
    releaseDone = new Promise(resolve => setTimeout(() => {
      beforeRelease = { settled, lockPresent: fs.existsSync(dir), sameDirectory: sameObservedDirectory(), records: receiptCount(), unexpectedRemovals };
      if (!spec.hold) {
        released = true;
        if (fs.existsSync(owner)) native.unlink(owner);
        if (fs.existsSync(dir)) native.rmdir(dir);
      }
      resolve();
    }, 60));
  }
  function detachedStat(options, observedFd = held) {
    triggered = true;
    if (spec.hazard === 'mode') fs.fchmodSync(held, 0o644);
    if (spec.hazard === 'size') fs.ftruncateSync(held, 4097);
    native.unlink(owner);
    let stat = native.fstat(observedFd, options);
    zeroLink = stat.nlink === 0n || stat.nlink === 0;
    if (['uid', 'directory', 'symlink', 'links'].includes(spec.hazard)) {
      // Synthetic mixed-metadata controls; zero-link cases otherwise use native fstat unchanged.
      stat = Object.assign(Object.create(Object.getPrototypeOf(stat)), stat);
      if (spec.hazard === 'uid') stat.uid += typeof stat.uid === 'bigint' ? 1n : 1;
      if (spec.hazard === 'directory') stat.mode = typeof stat.mode === 'bigint' ? 0o40600n : 0o40600;
      if (spec.hazard === 'symlink') stat.mode = typeof stat.mode === 'bigint' ? 0o120600n : 0o120600;
      if (spec.hazard === 'links') stat.nlink = typeof stat.nlink === 'bigint' ? 2n : 2;
    }
    scheduleRelease();
    return stat;
  }
  try {
    if (spec.kind === 'generic') {
      owner = path.join(root, 'stream-state.json');
      held = native.open(owner, fs.constants.O_RDONLY);
      fs.lstatSync = (file, ...args) => {
        if (file === owner && !triggered) {
          triggered = true; native.unlink(owner);
          const stat = native.fstat(held, ...args); zeroLink = stat.nlink === 0n || stat.nlink === 0; return stat;
        }
        return native.lstat(file, ...args);
      };
    } else {
      const dead = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' });
      if (dead.status !== 0 || !Number.isInteger(dead.pid)) throw Error('fixture-dead-process');
      try { process.kill(dead.pid, 0); throw Error('fixture-pid-still-live'); }
      catch (error) { if (error.code !== 'ESRCH') throw error; }
      const token = 'a'.repeat(32); owner = path.join(dir, 'owner-' + token + '.json');
      fs.mkdirSync(dir, { mode: 0o700 });
      fs.writeFileSync(owner, JSON.stringify({ host: os.hostname(), pid: dead.pid, token, version: 1 }) + '\n', { mode: 0o600 });
      held = native.open(owner, fs.constants.O_RDWR); target = native.fstat(held, { bigint: true });
      fs.lstatSync = (file, ...args) => {
        if (file === dir && directoryIo) { directoryIo = false; throw Object.assign(Error('fixture-directory-io'), { code: 'EIO' }); }
        if (file === owner) {
          counts.lstat++;
          if (!triggered && spec.kind === 'dead-directory' && counts.lstat === spec.index) {
            const stat = native.lstat(file, ...args); triggered = true;
            native.unlink(owner); native.rmdir(dir);
            if (spec.action === 'gone') released = true;
            else {
              fs.mkdirSync(dir, { mode: spec.action === 'mode' ? 0o755 : 0o700 });
              fs.chmodSync(dir, spec.action === 'mode' ? 0o755 : 0o700);
              directoryIo = spec.action === 'io'; scheduleRelease();
            }
            return stat;
          }
          if (!triggered && ((spec.kind === 'lstat' && counts.lstat === spec.index) || (spec.kind === 'catch' && readFailed)))
            return detachedStat(args[0]);
        }
        return native.lstat(file, ...args);
      };
      fs.fstatSync = (fd, ...args) => {
        const stat = native.fstat(fd, ...args);
        if (String(stat.dev) === String(target.dev) && String(stat.ino) === String(target.ino)) {
          counts.fstat++;
          if (!triggered && spec.kind === 'fstat' && counts.fstat === spec.index) return detachedStat(args[0], fd);
        }
        return stat;
      };
      fs.openSync = (file, ...args) => {
        if (file === owner) {
          counts.open++;
          if (!triggered && spec.kind === 'open' && counts.open === spec.index) detachedStat({ bigint: true });
        }
        const fd = native.open(file, ...args); if (file === owner) opened.add(fd); return fd;
      };
      fs.closeSync = fd => {
        const ownerFd = opened.has(fd); native.close(fd); opened.delete(fd);
        if (ownerFd) {
          counts.close++;
          if (spec.closeAt === counts.close) throw Object.assign(Error('fixture-close-after-structural'), { code: 'EIO' });
          if (!triggered && spec.kind === 'close-io' && counts.close === spec.index) {
            triggered = true; scheduleRelease(); throw Object.assign(Error('fixture-close-io'), { code: 'EIO' });
          }
        }
      };
      fs.readSync = (fd, ...args) => {
        const stat = native.fstat(fd, { bigint: true });
        if (stat.dev === target.dev && stat.ino === target.ino && args[3] === 0 && args[2] > 1) {
          counts.read++;
          if (spec.kind === 'catch' && !readFailed) { readFailed = true; throw Object.assign(Error('fixture-read-io'), { code: 'EIO' }); }
          if (!triggered && spec.kind === 'read-io' && counts.read === spec.index) {
            triggered = true; scheduleRelease(); throw Object.assign(Error('fixture-read-io'), { code: 'EIO' });
          }
        }
        return native.read(fd, ...args);
      };
      fs.unlinkSync = file => { if (triggered && !released && file === owner) unexpectedRemovals++; return native.unlink(file); };
      fs.rmdirSync = file => { if (triggered && !released && file === dir) unexpectedRemovals++; return native.rmdir(file); };
    }
    const began = performance.now();
    let outcome;
    try {
      const result = spec.kind === 'generic' ? await receipts.keys.open({ root, streamId: 'stream-1' }) : await writer.writeDecision(decision);
      outcome = result.committed ? 'committed' : 'unexpected-open-success';
    } catch (error) { outcome = error.code; }
    settled = true;
    const elapsedMs = performance.now() - began;
    await releaseDone;
    process.stdout.write(JSON.stringify({ triggered, zeroLink, outcome, beforeRelease, openOwnerDescriptors: opened.size,
      lockPresent: fs.existsSync(dir), records: receiptCount(), unexpectedRemovals, sameDirectoryAtRefusal: !spec.hold || sameObservedDirectory(), elapsedMs }));
  } finally {
    fs.lstatSync = native.lstat; fs.fstatSync = native.fstat; fs.openSync = native.open; fs.closeSync = native.close;
    fs.readSync = native.read; fs.unlinkSync = native.unlink; fs.rmdirSync = native.rmdir;
    if (held !== undefined) native.close(held);
    await writer.close();
  }
})().catch(error => { process.stderr.write(error.stack || String(error)); process.exitCode = 1; });
`;

test('RECEIPT-CONCURRENCY-18: unlinked owner observations wait for release while structural, I/O and default-file checks remain strict', async t => {
  const cases = [{"kind":"lstat","index":1},{"kind":"lstat","index":2},{"kind":"lstat","index":3},{"kind":"lstat","index":4},{"kind":"lstat","index":5},{"kind":"lstat","index":6},{"kind":"lstat","index":7},{"kind":"fstat","index":1},{"kind":"fstat","index":2},{"kind":"fstat","index":3},{"kind":"fstat","index":4},{"kind":"open","index":1},{"kind":"open","index":2},{"kind":"catch","index":1},{"kind":"lstat","index":1,"hazard":"mode"},{"kind":"lstat","index":1,"hazard":"size"},{"kind":"lstat","index":1,"hazard":"uid"},{"kind":"lstat","index":1,"hazard":"directory"},{"kind":"lstat","index":1,"hazard":"symlink"},{"kind":"lstat","index":1,"hazard":"links"},{"kind":"lstat","index":2,"hazard":"mode"},{"kind":"lstat","index":2,"hazard":"size"},{"kind":"lstat","index":2,"hazard":"uid"},{"kind":"lstat","index":2,"hazard":"directory"},{"kind":"lstat","index":2,"hazard":"symlink"},{"kind":"lstat","index":2,"hazard":"links"},{"kind":"fstat","index":2,"hazard":"mode"},{"kind":"fstat","index":2,"hazard":"size"},{"kind":"fstat","index":2,"hazard":"uid"},{"kind":"fstat","index":2,"hazard":"directory"},{"kind":"fstat","index":2,"hazard":"symlink"},{"kind":"fstat","index":2,"hazard":"links"},{"kind":"fstat","index":4,"hazard":"mode"},{"kind":"fstat","index":4,"hazard":"size"},{"kind":"fstat","index":4,"hazard":"uid"},{"kind":"fstat","index":4,"hazard":"directory"},{"kind":"fstat","index":4,"hazard":"symlink"},{"kind":"fstat","index":4,"hazard":"links"},{"kind":"read-io","index":2},{"kind":"close-io","index":2},{"kind":"lstat","index":1,"hold":true},{"kind":"generic","index":1},{"kind":"positive","index":0},{"kind":"dead-directory","index":7,"action":"gone"},{"kind":"dead-directory","index":7,"action":"replaced"},{"kind":"dead-directory","index":7,"action":"mode"},{"kind":"dead-directory","index":7,"action":"io"},{"kind":"fstat","index":1,"hazard":"mode","closeAt":1},{"kind":"fstat","index":2,"hazard":"mode","closeAt":1},{"kind":"fstat","index":3,"hazard":"mode","closeAt":2},{"kind":"fstat","index":4,"hazard":"mode","closeAt":2},{"kind":"lstat","index":3,"hazard":"mode","closeAt":1},{"kind":"lstat","index":6,"hazard":"mode","closeAt":2}];
  const actual = [], expected = [];
  for (const [index, spec] of cases.entries()) {
    // Windows metadata carries neither POSIX owner nor permission bits.
    if (process.platform === 'win32' && (['mode', 'uid'].includes(spec.hazard) || spec.action === 'mode')) continue;
    const { folder } = await enrolled(t, receipts);
    const result = await child(t, path.resolve(__dirname, '../..'), OWNER_UNLINK_OBSERVATION_CHILD,
      [folder, JSON.stringify(spec), JSON.stringify(record(`owner-unlink-${index}`))]).done;
    assert.equal(result.code, 0, result.stderr);
    const value = JSON.parse(result.stdout);
    value.deadlineBounded = !spec.hold || (value.elapsedMs >= 4900 && value.elapsedMs < 9000);
    delete value.elapsedMs;
    actual.push({ spec, ...value });
    const positive = spec.kind === 'positive', generic = spec.kind === 'generic';
    const io = spec.kind === 'read-io' || spec.kind === 'close-io' || spec.action === 'io';
    const refusal = Boolean(spec.hazard) || generic || io || spec.hold || spec.action === 'mode';
    expected.push({ spec, triggered: !positive, zeroLink: !positive && !io && spec.kind !== 'dead-directory',
      outcome: io ? 'RECEIPT_STORAGE_UNAVAILABLE' : spec.hold ? 'RECEIPT_LOCK_BUSY' : refusal ? 'RECEIPT_RECOVERY_REQUIRED' : 'committed',
      beforeRelease: positive || generic || spec.action === 'gone' ? null : { settled: Boolean(spec.hazard) || io || spec.action === 'mode', lockPresent: true, sameDirectory: true, records: 0, unexpectedRemovals: 0 },
      openOwnerDescriptors: 0, lockPresent: Boolean(spec.hold), records: refusal ? 0 : 1, unexpectedRemovals: 0, sameDirectoryAtRefusal: true, deadlineBounded: true });
  }
  assert.deepEqual(actual, expected);
});
