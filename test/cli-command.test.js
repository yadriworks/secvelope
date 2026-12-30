// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('./private-path');

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const { spawn, execFileSync } = require('node:child_process');
const { once } = require('node:events');
const state = require('../packages/cli/lib/state.cjs');
const serviceLib = require('../packages/cli/lib/service.cjs');
const { runtimeCopy, replaceOnce, child } = require('./receipts/process-fixtures');
const { ownedSigner, ownedLine, decision } = require('./receipts/storage-fixtures');
const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');

async function project(t, initialize = true) {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-cli-command-')));
  t.after(async () => {
    await command(directory, ['stop', '--json']);
    fs.rmSync(directory, { recursive: true, force: true });
  });
  if (initialize) await state.initialize(directory);
  return directory;
}

// Loosening commands (init --mode audit on an existing project, disconnect, hook claude --remove,
// policy accept) run only for a person at a terminal; test/presence.test.js covers that check. This
// suite tests what those commands do, so it runs them with the test-only preload that stands in for
// that person (test/helpers/human-present.cjs).
// connect also runs with the presence stand-in (its presence gate is tested in test/cli/connect-lock.test.js)
// unless --no-human is given; the Keychain is a fake security tool on PATH.
const KEYCHAIN = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-cli-keychain-')));
fs.mkdirSync(path.join(KEYCHAIN, 'bin'));
fs.writeFileSync(path.join(KEYCHAIN, 'bin', 'security'), `#!${process.execPath}\n${fs.readFileSync(path.join(__dirname, 'fixtures', 'mcp-config', 'fake-security.cjs'), 'utf8')}`, { mode: 0o755 });
test.after(() => fs.rmSync(KEYCHAIN, { recursive: true, force: true }));
const KEYCHAIN_ENV = { PATH: `${path.join(KEYCHAIN, 'bin')}${path.delimiter}${process.env.PATH}`, FAKE_SECURITY_DIR: KEYCHAIN };
const HUMAN_PRESENT = path.join(__dirname, 'helpers', 'human-present.cjs');
const darwin = { skip: process.platform !== 'darwin' && 'secvelope connect keeps the credential in the macOS Keychain; macOS only' };
const loosens = args => ['connect', 'disconnect'].includes(args.at(0)) || args.includes('--remove') || args.includes('accept') || (args.at(0) === 'init' && args.includes('audit'));
const lastLine = text => text.trim().split('\n').at(-1);
function command(root, args, { input = '', env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const human = loosens(args) && !args.includes('--no-human') ? ['--require', HUMAN_PRESENT] : [];
    const child = spawn(process.execPath, [...human, cli, args.at(0), '--project', root, ...args.slice(1).filter(arg => arg !== '--no-human')], {
      env: { ...process.env, SECVELOPE_TOKEN: '', ...KEYCHAIN_ENV, ...env }, stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_COMMAND_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}

function policyCheck(root) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, 'policy', 'check', '--project', root, '--json'], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_COMMAND_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

async function remoteFixture(t) {
  // The control plane: GET /v1/health, and POST /v1/audit committing every event (an upload-only connection).
  const current = { status: 200, requests: 0 };
  const server = http.createServer((request, response) => {
    current.requests += 1;
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      if (request.url === '/v1/health') { response.writeHead(200, { 'Content-Type': 'application/json' }); response.end('{}'); return; }
      assert.equal(request.url, '/v1/audit');
      const events = JSON.parse(Buffer.concat(chunks).toString('utf8')).events;
      response.writeHead(current.status, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ accepted: events.length, total: events.length,
        receipts: events.map(event => ({ eventId: event.eventId, committed: true, duplicate: false })), errors: [] }));
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  return { current, args: ['connect', '--url', `http://127.0.0.1:${server.address().port}`,
    '--tenant', 'cli-tenant', '--agent', 'cli-agent', '--allow-loopback-http', '--token-stdin', '--json'] };
}

test('CLI names the mistyped policy field and the one it probably meant', async t => {
  const root = await project(t);
  const file = path.join(root, '.secvelope', 'policy.json');
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  raw.dataAcess = raw.dataAccess; delete raw.dataAccess;
  fs.writeFileSync(file, JSON.stringify(raw));
  const checked = await policyCheck(root);
  assert.notEqual(checked.code, 0);
  const report = JSON.parse(checked.stderr.trim().split('\n').at(-1));
  assert.equal(report.error, 'POLICY_INVALID');
  assert.match(report.message, /dataAcess/); assert.match(report.message, /dataAccess/);
  assert.doesNotMatch(report.message, /could not complete/);
});

test('CLI rejects ambiguous or misplaced options before any workload execution', async t => {
  const root = await project(t);
  const cases = [['run', '--url', 'https://example.test'], ['connect', '--mode', 'audit'],
    ['status', '--token-stdin'], ['status', '--json', '--json'], ['policy', 'replace'],
    ['connect', '--token', 'fixture-cli-credential'], ['run', '--unknown']];
  for (const args of cases) {
    const result = await command(root, args);
    assert.equal(result.code, 1);
    assert.equal(JSON.parse(result.stderr).error, 'E_USAGE');
    assert.equal((result.stdout + result.stderr).includes('fixture-cli-credential'), false);
  }
});

test('CLI enrollment starts its service, enforce persists, verification names its scope and stop ends service', async t => {
  const root = await project(t, false);
  const initialized = await command(root, ['init', '--json']);
  assert.equal(initialized.code, 0, initialized.stderr);
  assert.equal(JSON.parse(initialized.stdout).service, 'ready');
  const enforced = await command(root, ['enforce', '--json']);
  assert.equal(enforced.code, 0, enforced.stderr);
  assert.equal(JSON.parse(enforced.stdout).mode, 'enforce');
  const status = await command(root, ['status', '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).service, 'ready');
  const verified = await command(root, ['verify', '--json']);
  assert.equal(verified.code, 0, verified.stderr);
  assert.equal(JSON.parse(verified.stdout).scope, 'tool-decision-receipts');
  assert.equal(JSON.parse(verified.stdout).kernelRunReportsVerified, false);
  const stopped = await command(root, ['stop', '--json']);
  assert.equal(stopped.code, 0, stopped.stderr);
  const after = await command(root, ['status', '--json']);
  assert.equal(after.code, 0, after.stderr);
  assert.equal(JSON.parse(after.stdout).service, 'stopped');
});

function writeDecisions(t, copy, storeDir, streamId, ids) {
  const source = "const {receipts}=require('@yadriworks/secvelope-core');(async()=>{const a=await receipts.keys.open({root:process.argv.at(1),streamId:process.argv.at(2)}),w=receipts.createWriter(a);" +
    "for(const id of JSON.parse(process.argv.at(3)))await w.writeDecision({version:1,decisionId:id,sessionId:'cli-session',agentId:'local-agent',toolName:'Read',originalDecision:'allow',effectiveDecision:'allow',mode:'enforce',layer:'policy',ruleId:null,policyPointer:null,policyRevision:'r',policyDigest:'a'.repeat(64),inputDigest:'b'.repeat(64),occurredAt:'2026-09-25T00:00:00.000Z'});" +
    "await w.close();process.stdout.write('written');})().catch(e=>{process.stderr.write(e.code||'fixture-error');process.exitCode=1;});";
  return child(t, copy.folder, source, [storeDir, streamId, JSON.stringify(ids)]).done;
}

async function segmentedProject(t) {
  const root = await project(t);
  const stateDir = path.join(root, '.secvelope'), storeDir = path.join(stateDir, 'store');
  const { streamId } = JSON.parse(fs.readFileSync(path.join(stateDir, 'config.json'), 'utf8'));
  const copy = runtimeCopy(t);
  replaceOnce(copy.destination, 'src/receipts/segments.js', 'const SEGMENT_MAX_RECORDS = 1000;', 'const SEGMENT_MAX_RECORDS = 2;');
  const written = await writeDecisions(t, copy, storeDir, streamId, Array.from({ length: 7 }, (_, i) => `cli-segment-${i}`));
  assert.equal(written.code, 0, written.stderr);
  return { root, stateDir, storeDir, streamId, copy };
}

test('CLI verify checks every receipt segment, status counts across segments, and a changed sealed segment fails verify', async t => {
  const { root, storeDir } = await segmentedProject(t);
  const verified = await command(root, ['verify', '--json']);
  assert.equal(verified.code, 0, verified.stderr);
  const report = JSON.parse(verified.stdout);
  assert.deepEqual([report.scope, report.valid, report.recordCount, report.segmentCount, report.chainStatus, report.brokenSegment],
    ['tool-decision-receipts', true, 10, 5, 'genesis-verified', null]);
  const status = await command(root, ['status', '--json']);
  assert.equal(status.code, 0, status.stderr);
  const scope = JSON.parse(status.stdout).receiptVerification;
  assert.deepEqual([scope.scope, scope.segment, scope.sealed, scope.verifiedRecordCount, scope.streamRecordCount, scope.chainStatus, scope.sealChainChecked, scope.fullVerification],
    ['latest-segment', 5, false, 1, 10, 'seal-anchored', true, 'secvelope verify']);
  assert.equal(JSON.parse(status.stdout).signaturesVerified, undefined);
  assert.equal(JSON.parse(status.stdout).receiptCount, undefined);
  const sealed = path.join(storeDir, 'segments', '000002'), file = path.join(sealed, fs.readdirSync(sealed).at(0));
  const bytes = fs.readFileSync(file), at = bytes.length - 10; bytes.writeUInt8(bytes.readUInt8(at) ^ 1, at); fs.writeFileSync(file, bytes);
  const broken = await command(root, ['verify', '--json']);
  assert.equal(broken.code, 1, broken.stderr);
  const failure = JSON.parse(broken.stdout);
  assert.deepEqual([failure.valid, failure.brokenSegment, failure.errorCode], [false, 2, 'RECEIPT_RECOVERY_REQUIRED']);
});

test('CLI verify reports the failing segment or seal even when the head cannot be opened', async t => {
  const foreign = await segmentedProject(t);
  const cases = {
    'deleted middle segment': [store => fs.rmSync(path.join(store, 'segments', '000003'), { recursive: true }), 3],
    'foreign head seal': [store => fs.writeFileSync(path.join(store, 'segments', '000004.seal'), fs.readFileSync(path.join(foreign.storeDir, 'segments', '000004.seal'))), 4],
  };
  for (const [name, [mutate, segment]] of Object.entries(cases)) {
    const target = await segmentedProject(t);
    mutate(target.storeDir);
    const result = await command(target.root, ['verify', '--json']);
    assert.equal(result.code, 1, name);
    const report = JSON.parse(result.stdout);
    assert.deepEqual([report.valid, report.brokenSegment, report.errorCode], [false, segment, 'RECEIPT_RECOVERY_REQUIRED'], name);
    assert.equal(typeof report.reason, 'string', name);
  }
});

test('CLI verify prints the cut and --expected-cut detects a removed newest segment', async t => {
  const { root, storeDir } = await segmentedProject(t);
  const first = JSON.parse((await command(root, ['verify', '--json'])).stdout);
  assert.equal(first.cut.streamRecordCount, 10); assert.equal(first.externalCutVerified, false);
  const file = path.join(root, 'cut.json'); fs.writeFileSync(file, JSON.stringify(first.cut), { mode: 0o600 });
  const matchedRaw = await command(root, ['verify', '--json', '--expected-cut', file]);
  const matched = JSON.parse(matchedRaw.stdout);
  assert.deepEqual([matched.valid, matched.externalCutVerified, matched.completeness, matched.cutRelation], [true, true, 'trusted-cut', 'equal']);
  fs.rmSync(path.join(storeDir, 'segments', '000005'), { recursive: true });
  const rolled = await command(root, ['verify', '--json', '--expected-cut', file]);
  assert.equal(rolled.code, 1);
  assert.deepEqual([JSON.parse(rolled.stdout).valid, JSON.parse(rolled.stdout).reason, JSON.parse(rolled.stdout).brokenSegment], [false, 'cut-not-prefix', null]);
});

test('CLI verify --expected-cut extends across legitimate growth', async t => {
  const { root, storeDir, streamId, copy } = await segmentedProject(t);
  const first = JSON.parse((await command(root, ['verify', '--json'])).stdout);
  const file = path.join(root, 'cut.json'); fs.writeFileSync(file, JSON.stringify(first.cut), { mode: 0o600 });
  // Two more decisions roll the open segment the cut was taken against (it
  // seals) and start a new one; the cut still names a real, unmoved position.
  const grown = await writeDecisions(t, copy, storeDir, streamId, ['cli-growth-0', 'cli-growth-1']);
  assert.equal(grown.code, 0, grown.stderr);
  const extended = JSON.parse((await command(root, ['verify', '--json', '--expected-cut', file])).stdout);
  assert.deepEqual([extended.valid, extended.externalCutVerified, extended.completeness, extended.cutRelation, extended.recordCount],
    [true, true, 'trusted-cut', 'extends', 12]);
});

test('CLI verify --expected-cut fails a rollback that grows past the old count with different records', async t => {
  const { root, storeDir, streamId, copy } = await segmentedProject(t);
  const first = JSON.parse((await command(root, ['verify', '--json'])).stdout);
  const file = path.join(root, 'cut.json'); fs.writeFileSync(file, JSON.stringify(first.cut), { mode: 0o600 });
  // Roll back by removing the newest (still-open, unsealed) segment, then
  // write different decisions past the old recorded count. Growth alone
  // would verify; a rollback that grows past the old count must not.
  fs.rmSync(path.join(storeDir, 'segments', '000005'), { recursive: true });
  const rewritten = await writeDecisions(t, copy, storeDir, streamId, ['cli-rewrite-0', 'cli-rewrite-1', 'cli-rewrite-2']);
  assert.equal(rewritten.code, 0, rewritten.stderr);
  const afterRollback = JSON.parse((await command(root, ['verify', '--json', '--expected-cut', file])).stdout);
  assert.equal(afterRollback.recordCount, 12);
  assert.deepEqual([afterRollback.valid, afterRollback.reason, afterRollback.brokenSegment], [false, 'cut-not-prefix', 5]);
});

test('CLI verify never turns a failed verification into a trusted cut', async t => {
  const { root, storeDir } = await segmentedProject(t);
  const first = JSON.parse((await command(root, ['verify', '--json'])).stdout);
  const good = path.join(root, 'cut.json'); fs.writeFileSync(good, JSON.stringify(first.cut), { mode: 0o600 });
  fs.rmSync(path.join(storeDir, 'segments', '000005'), { recursive: true });
  const rolledRaw = await command(root, ['verify', '--json', '--expected-cut', good]);
  assert.equal(rolledRaw.code, 1);
  const rolled = JSON.parse(rolledRaw.stdout);
  assert.equal(rolled.reason, 'cut-not-prefix');
  assert.equal(Object.hasOwn(rolled, 'cut'), false, 'a failed walk must not print a cut');
  assert.equal(typeof rolled.observedCut.streamRecordCount, 'number');
  // Feeding the failed output back (whole, or as a hand-made wrapper claiming the observed tip) is refused.
  const failedOut = path.join(root, 'failed.json'); fs.writeFileSync(failedOut, rolledRaw.stdout, { mode: 0o600 });
  const wrapped = path.join(root, 'wrapped.json');
  fs.writeFileSync(wrapped, JSON.stringify({ ...rolled, cut: rolled.observedCut }), { mode: 0o600 });
  for (const file of [failedOut, wrapped]) {
    const result = await command(root, ['verify', '--json', '--expected-cut', file]);
    assert.equal(result.code, 1, file);
    assert.match(result.stdout + result.stderr, /RECEIPT_CUT_INVALID/, file);
  }
  // A successful run's whole output is still accepted.
  const okOut = path.join(root, 'ok.json');
  fs.writeFileSync(okOut, JSON.stringify({ ...first }), { mode: 0o600 });
  const accepted = await command(root, ['verify', '--json', '--expected-cut', okOut]);
  assert.equal(accepted.code, 1, 'rolled-back store still fails against the good cut');
  assert.equal(JSON.parse(accepted.stdout).reason, 'cut-not-prefix');
});

test('CLI verify --expected-cut refuses every non-object cut file as a hard, never-valid error', async t => {
  const { root } = await segmentedProject(t);
  const file = path.join(root, 'cut.json');
  const badContents = ['null', 'false', '0', '""', '[]', '{}', '{"tip":{"fileKey":"events-2026-09-25.jsonl","ordinal":0,"eventId":"x","hash":"y"}}', '{"streamRecordCount":1'];
  for (const contents of badContents) {
    fs.writeFileSync(file, contents, { mode: 0o600 });
    const result = await command(root, ['verify', '--json', '--expected-cut', file]);
    assert.equal(result.code, 1, contents);
    assert.equal(JSON.parse(result.stderr).error, 'RECEIPT_CUT_INVALID', contents);
  }
});

// A large OPEN segment (sealed segment 1, then thousands of records still
// unsealed) built without going through the writer: the writer's own commit
// deliberately still reverifies the whole open segment every time (bounded at
// 1,000 in production, unaffected by this task), so building one this size
// through sequential commits would itself take a prohibitively long time.
// This uses the same real enrolled key material a writer would (`ownedSigner`/
// `ownedLine`, already used by other fixtures to build receipt bytes directly)
// to hand-sign the tail fast; it does not exercise secvelope's own write path,
// only what a reader/verifier and the service's readiness checks see.
async function bigOpenSegmentProject(t, recordCount) {
  const root = await project(t);
  const stateDir = path.join(root, '.secvelope'), storeDir = path.join(stateDir, 'store');
  const { streamId } = JSON.parse(fs.readFileSync(path.join(stateDir, 'config.json'), 'utf8'));
  const copy = runtimeCopy(t);
  replaceOnce(copy.destination, 'src/receipts/segments.js', 'const SEGMENT_MAX_RECORDS = 1000;', 'const SEGMENT_MAX_RECORDS = 2;');
  const seeded = await writeDecisions(t, copy, storeDir, streamId, ['seed-roll']);
  assert.equal(seeded.code, 0, seeded.stderr);
  const seal = JSON.parse(fs.readFileSync(path.join(storeDir, 'segments', '000001.seal'), 'utf8')).seal;
  fs.rmSync(path.join(storeDir, 'segments', '000002'), { recursive: true });
  const signer = ownedSigner(storeDir, streamId);
  const day = new Date(Date.parse(`${seal.tip.fileKey.slice(7, 17)}T00:00:00.000Z`) + 86400000).toISOString();
  const fileKey = `events-${day.slice(0, 10)}.jsonl`;
  const openDir = path.join(storeDir, 'segments', '000002');
  fs.mkdirSync(openDir, { mode: 0o700 });
  const chunks = []; let previousHash = seal.tip.hash;
  for (let i = 0; i < recordCount; i += 1) {
    const line = ownedLine(signer, decision(`big-${String(i).padStart(6, '0')}`), day, previousHash, i === 0 ? seal.tip.fileKey : null);
    chunks.push(line.raw); previousHash = line.event.hash;
  }
  fs.writeFileSync(path.join(openDir, fileKey), Buffer.concat(chunks), { mode: 0o600 });
  return { root, stateDir, storeDir, streamId };
}

test('secvelope init succeeds and /health answers within 250ms after warm-up against a 5,000-record open segment', async t => {
  const { root } = await bigOpenSegmentProject(t, 5000);
  const initialized = await command(root, ['init', '--json']);
  assert.equal(initialized.code, 0, initialized.stderr);
  assert.equal(JSON.parse(initialized.stdout).service, 'ready');
  // secvelope init's own wait for /health already forced at least one
  // successful (necessarily cold, full-verify) call before returning; a fresh
  // direct call now must be answered from the writer's warm check cache.
  const began = performance.now();
  await serviceLib.requestService(root, '/health');
  const elapsedMs = performance.now() - began;
  assert.ok(elapsedMs < 250, `warm /health took ${elapsedMs}ms`);
  const status = await command(root, ['status', '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).receiptVerification.streamRecordCount, 5003);
});

test('service start fails with RECEIPT_RECOVERY_REQUIRED and status refuses when a seal below the head is bad, as a commit would', async t => {
  const foreign = await segmentedProject(t);
  const target = await segmentedProject(t);
  fs.writeFileSync(path.join(target.storeDir, 'segments', '000001.seal'), fs.readFileSync(path.join(foreign.storeDir, 'segments', '000001.seal')));
  await assert.rejects(serviceLib.startService(target.root), { code: 'RECEIPT_RECOVERY_REQUIRED' });
  await assert.rejects(state.status(target.root), { code: 'RECEIPT_RECOVERY_REQUIRED' });
  const health = await command(target.root, ['status', '--json']);
  assert.notEqual(health.code, 0);
  // The refusal is described, not "no description yet".
  const refusal = JSON.parse(health.stderr.trim().split('\n').at(-1));
  assert.equal(refusal.error, 'RECEIPT_RECOVERY_REQUIRED');
  assert.match(refusal.message, /^The receipt store in \.secvelope\/store is damaged or inconsistent/);
  assert.match(refusal.next, /secvelope verify/);
});

test('secvelope init says the service it started exited before it became ready', async t => {
  const root = await project(t);
  const loaded = await state.loadState(root);
  // A lock held by a live process that is not a Secvelope service: the started service exits at once.
  const lock = path.join(root, '.secvelope', 'service.lock');
  fs.writeFileSync(lock, `${JSON.stringify({ version: 1, owner: 'secvelope-cli', enrollmentId: loaded.config.enrollmentId, bootId: '00000000-0000-4000-8000-000000000000', pid: process.pid })}\n`, { mode: 0o600 });
  t.after(() => fs.rmSync(lock, { force: true }));
  const result = await command(root, ['init', '--json']);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.deepEqual(JSON.parse(result.stderr.trim().split('\n').at(-1)), { error: 'E_SERVICE_START',
    message: 'The local Secvelope service exited before it became ready.', next: 'Read .secvelope/service.log for the reason, then run secvelope init again.' });
});

test('CLI connect keeps credentials private and failed reconnect preserves existing configuration', darwin, async t => {
  const root = await project(t), fixture = await remoteFixture(t);
  const connected = await command(root, fixture.args, { input: 'fixture-cli-credential\n' });
  assert.equal(connected.code, 0, connected.stderr);
  assert.equal(JSON.parse(lastLine(connected.stdout)).connected, true);
  assert.equal((connected.stdout + connected.stderr).includes('fixture-cli-credential'), false);
  const file = path.join(root, '.secvelope', 'remote.json');
  const original = fs.readFileSync(file);
  assertPrivatePath(file, 0o600);
  assert.equal(original.includes('fixture-cli-credential'), false, 'remote.json keeps no token');
  assert.equal(JSON.parse(original).credential, 'keychain');
  const status = await command(root, ['status', '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).connection.mode, 'remote');
  assert.equal((status.stdout + status.stderr).includes('fixture-cli-credential'), false);
  const human = await command(root, ['status']);
  assert.equal(human.code, 0, human.stderr);
  assert.match(human.stdout, /  connection  connected 127\.0\.0\.1:\d+ · \d+ pending · last upload never · parked 0/);
  assert.equal(human.stdout.includes('fixture-cli-credential'), false);
  fixture.current.status = 401;
  const rejected = await command(root, fixture.args, { input: 'fixture-cli-credential\n' });
  assert.equal(rejected.code, 1);
  assert.equal(JSON.parse(rejected.stderr).error, 'REMOTE_AUTH_REJECTED');
  assert.match(JSON.parse(rejected.stderr).next, /secvelope connect again/);
  assert.ok(fs.readFileSync(file).equals(original));
  // Disconnecting loosens oversight: without a terminal it is refused and the connection stays.
  const disconnected = await command(root, ['disconnect', '--json', '--no-human']);
  assert.equal(disconnected.code, 3);
  assert.equal(JSON.parse(disconnected.stderr).error, 'E_LOOSEN_NEEDS_HUMAN');
  assert.ok(fs.readFileSync(file).equals(original));
});

test('CLI refuses oversized and malformed credential input before connecting', darwin, async t => {
  const root = await project(t), fixture = await remoteFixture(t);
  for (const [input, code] of [[Buffer.alloc(100000, 0x78), 'E_INPUT_LIMIT'], [Buffer.from([0xff]), 'E_INPUT_ENCODING']]) {
    const result = await command(root, fixture.args, { input });
    assert.equal(result.code, 1);
    assert.equal(JSON.parse(result.stderr).error, code);
    assert.equal(result.stderr.length < 1000, true);
    assert.ok(JSON.parse(result.stderr).next);
  }
  assert.equal(fixture.current.requests, 0);
  assert.equal(fs.existsSync(path.join(root, '.secvelope', 'remote.json')), false);
});

test('CLI corrupt private credential file does not echo its contents', async t => {
  const root = await project(t);
  fs.writeFileSync(path.join(root, '.secvelope', 'remote.json'), 'fixture-private-corrupt-credential', { mode: 0o600 });
  const result = await command(root, ['status', '--json']);
  assert.equal(result.code, 1);
  assert.equal(JSON.parse(result.stderr).error, 'E_STATE');
  assert.equal(JSON.parse(result.stderr).message, 'The connection file .secvelope/remote.json is not valid JSON.');
  assert.match(JSON.parse(result.stderr).next, /Remove \.secvelope\/remote\.json/);
  assert.equal((result.stdout + result.stderr).includes('fixture-private-corrupt-credential'), false);
});

test('CLI connected run uses the local policy and never contacts the control plane', darwin, async t => {
  const root = await project(t), fixture = await remoteFixture(t);
  const connected = await command(root, fixture.args, { input: 'fixture-cli-credential\n' });
  assert.equal(connected.code, 0, connected.stderr);
  const before = fixture.current.requests;
  fixture.current.status = 503;
  const marker = path.join(root, 'must-not-execute');
  // The project option precedes --; everything after it is the workload argv.
  const result = await command(root, ['run', '--', process.execPath, '-e',
    'require("node:fs").writeFileSync(process.argv.at(1), "unsafe execution")', marker]);
  assert.equal(result.code, 1);
  // A human-mode run starts with the one-line preview notice; the refusal follows it as one JSON line.
  const [notice, refusal] = result.stderr.trimEnd().split('\n');
  assert.equal(notice, 'secvelope run is a preview: no network; node, npm, python3 and sh only. See secvelope help run.');
  // The local policy (audit mode here) decides; the control plane being down changes nothing.
  assert.equal(JSON.parse(refusal).error, 'E_AUDIT_MODE');
  assert.equal(fs.existsSync(marker), false);
  assert.equal(fixture.current.requests, before);
});


test('CLI stop waits for in-flight requests and receipt writer shutdown before reporting stopped', async t => {
  const root = await project(t);
  const initialized = await command(root, ['init', '--json']);
  assert.equal(initialized.code, 0, initialized.stderr);
  const runtime = await state.readRuntime(root);
  const slow = http.request({ host: '127.0.0.1', port: runtime.port, path: '/evaluate', method: 'POST',
    headers: { host: `127.0.0.1:${runtime.port}`, authorization: `Bearer ${runtime.token}`, 'content-type': 'application/json' } });
  slow.on('error', () => {});
  slow.on('response', response => response.resume());
  slow.write('{');
  try {
    await new Promise(resolve => setTimeout(resolve, 100));
    const stopped = await command(root, ['stop', '--json']);
    assert.equal(stopped.code, 0, stopped.stderr);
    assert.equal(JSON.parse(stopped.stdout).stopped, true);
    assert.equal(await state.readRuntime(root), null);
    assert.equal(fs.existsSync(path.join(root, '.secvelope', 'service.lock')), false);
    const restarted = await command(root, ['init', '--json']);
    assert.equal(restarted.code, 0, restarted.stderr);
    assert.notEqual((await state.readRuntime(root)).bootId, runtime.bootId);
  } finally { slow.destroy(); }
});


test('CLI stop clears only its authenticated exited boot when an older daemon leaves runtime metadata', async t => {
  const root = await project(t);
  const source = "const state=require(process.argv.at(1));state.clearRuntime=async()=>{};" +
    "require(process.argv.at(2)).startService(process.argv.at(3)).then(()=>process.stdout.write('ready\\n')).catch(e=>{process.stderr.write(e.code);process.exitCode=1;});";
  const child = spawn(process.execPath, ['-e', source, path.resolve(__dirname, '../packages/cli/lib/state.cjs'),
    path.resolve(__dirname, '../packages/cli/lib/service.cjs'), root], { stdio: ['ignore', 'pipe', 'pipe'] });
  const exited = once(child, 'exit');
  let stderr = ''; child.stderr.on('data', value => { stderr += value; });
  try {
    await Promise.race([once(child.stdout, 'data'), exited.then(() => { throw new Error('fixture daemon startup failed'); })]);
    const original = await state.readRuntime(root);
    const stopped = await command(root, ['stop', '--json']);
    assert.equal(stopped.code, 0, stopped.stderr);
    assert.equal(JSON.parse(stopped.stdout).stopped, true);
    assert.equal(JSON.parse(stopped.stdout).bootId, original.bootId);
    assert.equal(await state.readRuntime(root), null);
    assert.equal((await exited).at(0), 0, stderr);
    assert.equal((await state.status(root)).receiptVerification.streamRecordCount, 3);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await exited;
  }
});

test('CLI policy check states the creation consequence in plain words for both policy values', async t => {
  const root = await project(t);
  const policyFile = path.join(root, '.secvelope', 'policy.json');
  const shipped = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  assert.equal(shipped.dataAccess.allowCreate, true, 'the template ships creation-ready');
  fs.writeFileSync(policyFile, JSON.stringify({ ...shipped, dataAccess: { ...shipped.dataAccess, allowCreate: false } }));
  const disabled = await policyCheck(root);
  assert.equal(disabled.code, 0, disabled.stderr);
  const disabledReport = JSON.parse(disabled.stdout);
  assert.deepEqual(disabledReport.creation, { enabled: false, writableSubtrees: [],
    message: 'secvelope run: new files cannot be created; only existing allowed files may be written.' });
  fs.writeFileSync(policyFile, JSON.stringify(shipped));
  const policy = shipped;
  // The template ships creation-ready: allowCreate is on, drafts/ exists after
  // init, and nothing denied lives inside it, so the check reports the real grant.
  const enabled = await policyCheck(root);
  assert.equal(enabled.code, 0, enabled.stderr);
  const enabledReport = JSON.parse(enabled.stdout);
  assert.deepEqual(enabledReport.creation, { enabled: true, writableSubtrees: ['drafts'],
    message: 'New files may be created only within: drafts.' });
  // An existing denied file inside the creation subtree is refused, and named.
  fs.writeFileSync(path.join(root, 'drafts', '.env'), 'SYNTHETIC');
  const blocked = await policyCheck(root);
  assert.equal(blocked.code, 0, blocked.stderr);
  const blockedReport = JSON.parse(blocked.stdout);
  assert.equal(blockedReport.creation.enabled, true);
  assert.deepEqual(blockedReport.creation.writableSubtrees, []);
  assert.equal(blockedReport.creation.refusal.code, 'KERNEL_CREATION_DENY_CONFLICT');
  assert.equal(blockedReport.creation.refusal.detail.file, 'drafts/.env');
  assert.match(blockedReport.creation.message, /secvelope run will refuse to start/);
  assert.match(blockedReport.creation.message, /Move "drafts\/\.env" out of "drafts"/);
  fs.unlinkSync(path.join(root, 'drafts', '.env'));
  // Denies anchored as literal subtrees keep reporting the grant too.
  fs.writeFileSync(policyFile, JSON.stringify({ ...policy, dataAccess: { ...policy.dataAccess, allowCreate: true,
    readAllow: ['README.md', 'docs/**'], readDeny: ['config/**', 'secrets/**'],
    writeDeny: ['config/**', 'secrets/**', '.secvelope/**'] } }));
  const compatible = await policyCheck(root);
  assert.equal(compatible.code, 0, compatible.stderr);
  const compatibleReport = JSON.parse(compatible.stdout);
  assert.deepEqual(compatibleReport.creation, { enabled: true, writableSubtrees: ['drafts'],
    message: 'New files may be created only within: drafts.' });
});

test('a source checkout reports the manifest version and claims no commit', () => {
  const manifest = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../packages/cli/package.json'), 'utf8'));
  assert.equal(manifest.version, '0.5.1');
  assert.equal(fs.existsSync(path.resolve(__dirname, '../packages/cli/lib/build-info.json')), false);
  const run = args => execFileSync(process.execPath, [cli, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20000 });
  assert.equal(run(['--version']).trim(), `secvelope ${manifest.version}`);
  assert.equal(run(['version']).trim(), `secvelope ${manifest.version}`);
  assert.deepEqual(JSON.parse(run(['--version', '--json'])), { name: '@yadriworks/secvelope-cli', version: manifest.version, commit: null, dirty: null });
});

test('the CLI starts the service and its gate helper with --disable-sigusr1 when node supports it, and without it otherwise', () => {
  const asked = [];
  const supported = flag => { asked.push(flag); return true; };
  assert.deepEqual(serviceLib.nodeArgv('/x/secvelope.cjs', ['serve', '--project', '/p'], { supports: supported }),
    ['--disable-sigusr1', '/x/secvelope.cjs', 'serve', '--project', '/p']);
  assert.deepEqual(asked, ['--disable-sigusr1']);
  // Node 20 and Node before 22.14 do not know the flag, and node refuses to start with an unknown flag.
  assert.deepEqual(serviceLib.nodeArgv('/x/secvelope.cjs', ['gate', '--agent', 'claude', '--project', '/p'], { supports: () => false }),
    ['/x/secvelope.cjs', 'gate', '--agent', 'claude', '--project', '/p']);
  // By default the running node answers.
  const expected = process.allowedNodeEnvironmentFlags.has('--disable-sigusr1') ? ['--disable-sigusr1'] : [];
  assert.deepEqual(serviceLib.nodeArgv('/x/secvelope.cjs', ['serve']), [...expected, '/x/secvelope.cjs', 'serve']);
  // Every node process the CLI starts from its own script goes through nodeArgv.
  const source = fs.readFileSync(cli, 'utf8');
  assert.doesNotMatch(source, /spawn\(process\.execPath,\s*\[/);
  assert.equal(source.match(/spawn\(process\.execPath,service\.nodeArgv\(__filename,/g).length, 2);
});

test('the service the CLI starts runs with --disable-sigusr1 on a node that supports it, and SIGUSR1 leaves it serving', async t => {
  const root = await project(t, false);
  const initialized = await command(root, ['init', '--json']);
  assert.equal(initialized.code, 0, initialized.stderr);
  const runtime = await state.readRuntime(root);
  const argv = process.platform === 'win32'
    ? require('../scripts/check-no-leak').listProcesses().find(line => line.startsWith(String(runtime.pid) + ' '))
    : execFileSync('ps', ['-o', 'command=', '-p', String(runtime.pid)], { encoding: 'utf8' });
  assert.match(argv, / serve --project /);
  if (!process.allowedNodeEnvironmentFlags.has('--disable-sigusr1')) {
    assert.doesNotMatch(argv, /--disable-sigusr1/);
    return;
  }
  assert.match(argv, /--disable-sigusr1 /);
  if (process.platform !== 'win32') process.kill(runtime.pid, 'SIGUSR1');
  await new Promise(resolve => setTimeout(resolve, 300));
  process.kill(runtime.pid, 0);
  const log = fs.readFileSync(path.join(root, '.secvelope', 'service.log'), 'utf8');
  assert.doesNotMatch(log, /Debugger listening/);
  const status = await command(root, ['status', '--json']);
  assert.equal(status.code, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).service, 'ready');
  assert.equal((await state.readRuntime(root)).pid, runtime.pid);
});
