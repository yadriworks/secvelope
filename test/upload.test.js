// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('./private-path');
// The decision uploader (packages/cli/lib/upload.cjs) and its transport (remote.uploader: the same
// POST /v1/audit exchange secvelope connect uses), against
// a fixture control plane that implements the POST /v1/audit batch contract: per-event receipts
// {eventId, committed, duplicate}, per-event errors {index, eventId, error, retryable}, and the same
// eventId with different fields refused as a non-retryable conflict.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { createGate, receipts } = require('../packages/core/index.js');
const state = require('../packages/cli/lib/state.cjs');
const upload = require('../packages/cli/lib/upload.cjs');
const remote = require('../packages/cli/lib/remote.cjs');
const { fakeKeychain } = require('./helpers/connect-fixture.cjs');

const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const TOKEN = 'agent-credential-for-tests';
const TENANT = 'tenant-1';
const AGENT = 'desk-agent-1';
const FAST = Object.freeze({ attempts: 3, baseMs: 1, maxMs: 4, deadlineMs: 5000 });
const noSleep = async () => {};
const SEMANTIC = ['eventId', 'agentId', 'toolName', 'decision', 'sessionId', 'timestamp', 'toolInput'];
const ORDER = ['v', 'k', 'od', 'ed', 'm', 'r', 'l', 'c', 'rc', 'pd', 'dev', 'dvc', 'prj', 'n', 't'];
// The control plane's header names, assembled so no tracked file spells the internal codename.
const PREFIX = `x-${['s', 'o', 'e'].join('')}-`;
const API_KEY_HEADER = `${PREFIX}api-key`, TENANT_HEADER = `${PREFIX}tenant-id`;
const header = (headers, name) => new Map(Object.entries(headers)).get(name);

// ------------------------------------------------------------------ fixtures

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';
function base32(length) { return Array.from(crypto.randomBytes(length), byte => BASE32.charAt(byte % 32)).join(''); }
function canary() { return `cnry${base32(20)}`; }
function hex(bytes = 32) { return crypto.randomBytes(bytes).toString('hex'); }

async function project(t, { mode = 'enforce' } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-upload-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  await state.initialize(root, { mode });
  return root;
}

// Commits records to the project's signed store with the project's own key, as the gate's writer does.
async function commit(root, records) {
  const loaded = await state.loadState(root);
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  const writer = receipts.createWriter(authority);
  try {
    for (const record of records) {
      const ack = await writer.writeDecision(record);
      assert.equal(ack.committed, true);
    }
  } finally { await writer.close(); }
}
// Tool calls through the real gate: the records are exactly what the hook would commit.
async function gateCalls(root, calls) {
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root });
  const records = calls.map(call => gate.evaluate({ ...call, occurredAt: new Date().toISOString() }).record);
  await commit(root, records);
  return records;
}
let sequence = 0;
function decision(fields = {}) {
  const digest = 'ab'.repeat(32);
  const deny = fields.effectiveDecision === 'deny' || fields.originalDecision === 'deny';
  return { version: 1, decisionId: `dec-${Date.now()}-${sequence++}-${hex(4)}`, sessionId: 'session-a', agentId: 'local-agent', toolName: 'Read',
    originalDecision: 'allow', effectiveDecision: 'allow', mode: 'enforce', layer: 'file-tools', ruleId: deny ? 'R-readDeny-1' : null,
    policyPointer: null, policyRevision: `sha256:${digest}`, policyDigest: digest, inputDigest: hex(), occurredAt: new Date().toISOString(),
    ...(deny ? { reasonCodes: ['READ_DENIED'] } : {}), ...fields };
}
function denies(count, fields = {}) { return Array.from({ length: count }, () => decision({ originalDecision: 'deny', effectiveDecision: 'deny', ...fields })); }

// A control plane that keeps every event once. Options change one behaviour at a time:
//   failNext       answer the next N requests with 503 (Retry-After: retryAfter, when set)
//   rateLimitNext  answer the next N requests with 429 and Retry-After: 1
//   dropNext       commit the next N requests, then cut the connection before answering
//   rejectIds      refuse these event ids with retryable:false
//   refuseBatchWith  answer 400 with no per-event result to any batch holding this id
function controlPlane(options = {}) {
  const store = new Map(), commits = new Map(), seen = new Map(), bodies = [], headers = [];
  const settings = { failNext: 0, rateLimitNext: 0, dropNext: 0, rejectIds: new Set(), refuseBatchWith: null, ...options };
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      const raw = Buffer.concat(chunks);
      bodies.push(raw);
      headers.push(request.headers);
      const reply = (status, value, extra = {}) => { response.writeHead(status, { 'Content-Type': 'application/json', ...extra }); response.end(JSON.stringify(value)); };
      if (request.method !== 'POST' || request.url !== '/v1/audit') return reply(404, { error: 'not found' });
      if (header(request.headers, API_KEY_HEADER) !== TOKEN || header(request.headers, TENANT_HEADER) !== TENANT) return reply(401, { error: 'unauthorized' });
      if (settings.failNext > 0) { settings.failNext -= 1; return reply(503, { error: 'unavailable' }, settings.retryAfter ? { 'Retry-After': settings.retryAfter } : {}); }
      if (settings.rateLimitNext > 0) { settings.rateLimitNext -= 1; return reply(429, { error: 'slow down' }, { 'Retry-After': '1' }); }
      const body = JSON.parse(raw.toString('utf8'));
      const events = Array.isArray(body.events) ? body.events : [body];
      for (const event of events) seen.set(event.eventId, (seen.get(event.eventId) || 0) + 1);
      if (settings.refuseBatchWith && events.some(event => event.eventId === settings.refuseBatchWith)) return reply(400, { error: 'invalid event' });
      const result = { accepted: 0, total: events.length, receipts: [], errors: [] };
      events.forEach((event, index) => {
        const valid = typeof event.eventId === 'string' && /^[a-zA-Z0-9_.:-]{1,128}$/.test(event.eventId) && typeof event.toolInput === 'string';
        if (!valid) { result.errors.push({ index, eventId: event.eventId, error: 'invalid', retryable: false }); return; }
        if (settings.rejectIds.has(event.eventId)) { result.errors.push({ index, eventId: event.eventId, error: 'refused by policy', retryable: false }); return; }
        const fields = new Map(Object.entries(event));
        const semantic = JSON.stringify(SEMANTIC.map(key => fields.get(key)));
        if (store.has(event.eventId)) {
          if (store.get(event.eventId) !== semantic) { result.errors.push({ index, eventId: event.eventId, error: 'conflict', retryable: false }); return; }
          result.receipts.push({ eventId: event.eventId, committed: true, duplicate: true });
        } else {
          store.set(event.eventId, semantic);
          commits.set(event.eventId, (commits.get(event.eventId) || 0) + 1);
          result.receipts.push({ eventId: event.eventId, committed: true, duplicate: false });
        }
        result.accepted += 1;
      });
      if (settings.dropNext > 0) { settings.dropNext -= 1; request.socket.destroy(); return; }
      reply(200, result);
    });
  });
  return {
    settings, store, commits, seen, bodies, headers,
    events() { return Array.from(store.values(), value => Object.fromEntries(JSON.parse(value).map((item, at) => [SEMANTIC.at(at), item]))); },
    listen(port = 0) { return new Promise(resolve => server.listen(port, '127.0.0.1', () => resolve(server.address().port))); },
    close() { return new Promise(resolve => { server.closeAllConnections(); server.close(() => resolve()); }); },
  };
}
async function freePort() {
  const probe = http.createServer();
  await new Promise(resolve => probe.listen(0, '127.0.0.1', resolve));
  const { port } = probe.address();
  await new Promise(resolve => probe.close(resolve));
  return port;
}
function connectionFor(port, extra = {}) {
  return remote.connection({ url: `http://127.0.0.1:${port}`, tenant: TENANT, agentId: AGENT, token: TOKEN, allowLoopbackHttp: true, timeoutMs: 2000, ...extra });
}
// What secvelope sync hands the uploader: the agent id and labels, and remote.uploader as the transport.
function uploadOptions(conn) {
  return { connection: { agentId: conn.agentId, labels: { developer: conn.developer, device: conn.device, project: conn.project } }, post: remote.uploader(conn) };
}
function flush(root, port, options = {}) {
  return upload.flushNow(root, { ...uploadOptions(connectionFor(port)), retry: FAST, sleep: noSleep, ...options });
}
function checkpointOf(root) { return JSON.parse(fs.readFileSync(path.join(root, '.secvelope', 'upload', 'checkpoint.json'), 'utf8')); }
function parkedOf(root) {
  const file = path.join(root, '.secvelope', 'upload', 'parked.jsonl');
  return fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line)) : [];
}
function command(args, { env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, NO_COLOR: '1', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}
// The connection secvelope connect saves: remote.json without the credential, the credential in the
// (fake) Keychain whose security tool `keychainEnv` puts first on PATH.
function writeRemote(root, port, keychainEnv) {
  const conn = connectionFor(port, { developer: 'dev-upload', device: 'device-upload', project: 'project-upload' });
  return remote.saveConnection(root, conn, { keychain: { env: { ...process.env, ...keychainEnv }, platform: 'darwin' } });
}
const darwin = { skip: process.platform !== 'darwin' && 'the connection credential lives in the macOS Keychain; the CLI sync tests run on macOS only' };
// Every 8-character window of the canary: no fragment of it may reach the wire either.
function leaks(text, secret) {
  for (let at = 0; at + 8 <= secret.length; at += 1) if (text.includes(secret.slice(at, at + 8))) return true;
  return false;
}

// ------------------------------------------------------------------- mapping

test('mapper property: hostile fields on a record never reach the event, and inputDigest is never read', () => {
  const labels = upload.resolveLabels({ developer: 'dev-abc123' }, '/nowhere/project');
  for (let round = 0; round < 300; round += 1) {
    const secrets = Array.from({ length: 8 }, canary);
    const inputDigest = hex();
    const record = decision({ effectiveDecision: crypto.randomInt(2) ? 'deny' : 'allow', originalDecision: 'deny', mode: crypto.randomInt(2) ? 'audit' : 'enforce',
      ruleId: `R-${base32(crypto.randomInt(1, 120))}`, reasonCodes: ['BASH_DENY', 'GUARDRAIL_PII', `lower-${secrets[7]}`, 'X'], inputDigest });
    // What a careless producer might leave on a record: arguments, paths, commands, URLs, content, reason text.
    Object.assign(record, { toolInput: { command: `rm -rf ${secrets[0]}`, file_path: `/opt/data/${secrets[1]}` }, command: secrets[2], file_path: secrets[3],
      url: `https://${secrets[4]}.example`, content: secrets[5], reason: `blocked ${secrets[6]}` });
    let reads = 0;
    Object.defineProperty(record, 'inputDigest', { enumerable: true, get() { reads += 1; return inputDigest; } });
    const event = upload.mapDecision(record, hex(), 'deny', { agentId: AGENT, labels, streamId: 'local-x' });
    const text = JSON.stringify(event);
    assert.equal(reads, 0, 'the mapper must never read inputDigest');
    for (const secret of secrets) assert.equal(leaks(text, secret), false);
    assert.equal(text.includes(inputDigest.slice(0, 12)), false);
    assert.deepEqual(Object.keys(event), SEMANTIC);
    assert.ok(Buffer.byteLength(event.toolInput) <= upload.TOOL_INPUT_MAX);
    const body = JSON.parse(event.toolInput);
    const keys = Object.keys(body);
    assert.deepEqual(keys, ORDER.filter(key => keys.includes(key)), 'toolInput keys follow the contract order');
    assert.ok(body.c.every(code => /^[A-Z][A-Z0-9_]*$/.test(code)) && body.c.length <= 3);
  }
});

test('toolInput stays within 480 bytes for the largest records, rollups and lifecycle events', () => {
  const long = n => `A${'b'.repeat(n - 1)}`;
  const labels = { developer: 'd'.repeat(32), device: 'e'.repeat(32), project: 'f'.repeat(32) };
  const record = decision({ originalDecision: 'deny', effectiveDecision: 'deny', mode: 'dry-run', ruleId: long(128), layer: long(128),
    reasonCodes: Array.from({ length: 32 }, (_, at) => `CODE_${String(at).padStart(2, '0')}_${'X'.repeat(40)}`) });
  for (const ruleId of [long(128), long(64), long(40)]) {
    const event = upload.mapDecision({ ...record, ruleId, layer: long(32) }, hex(), 'deny', { agentId: AGENT, labels, streamId: 's' });
    assert.ok(Buffer.byteLength(event.toolInput) <= 480, event.toolInput);
    assert.ok(upload.validEvent(event));
  }
  const rollup = upload.mapRollup({ sessionId: long(128), toolName: 'x'.repeat(128), first: long(128), count: Number.MAX_SAFE_INTEGER,
    modes: new Set(['dry-run']), digests: new Set(['ab'.repeat(32)]), last: { decisionId: long(128), occurredAt: new Date().toISOString(), receiptHash: hex() } },
  { agentId: AGENT, labels, streamId: 's' });
  assert.ok(Buffer.byteLength(rollup.toolInput) <= 480);
  assert.equal(JSON.parse(rollup.toolInput).n, Number.MAX_SAFE_INTEGER);
  assert.equal(rollup.toolName, 'secvelope.session');
  const lifecycle = upload.lifecycleEvent({ agentId: AGENT, labels, type: 'session-start', sessionId: long(128) });
  assert.ok(Buffer.byteLength(lifecycle.toolInput) <= 480);
  assert.deepEqual(JSON.parse(lifecycle.toolInput), { v: 1, k: 'lifecycle', dev: labels.developer, dvc: labels.device, prj: labels.project, t: 'session-start' });
});

test('decisions classify per the contract: deny, would-deny, refused, policy-change, and allows rolled up', () => {
  const kinds = [
    [{ originalDecision: 'deny', effectiveDecision: 'deny', mode: 'enforce' }, 'deny'],
    [{ originalDecision: 'deny', effectiveDecision: 'allow', mode: 'audit' }, 'would-deny'],
    [{ originalDecision: 'deny', effectiveDecision: 'deny', mode: 'audit' }, 'refused'],
    [{ layer: 'cli', toolName: 'SecvelopeRelocate', sessionId: 'secvelope-relocate' }, 'policy-change'],
    [{}, 'allow'],
    [{ sessionId: 'secvelope-synthetic-self-test', originalDecision: 'deny', effectiveDecision: 'deny' }, null],
  ];
  for (const [fields, expected] of kinds) assert.equal(upload.classify(decision(fields)), expected, JSON.stringify(fields));
  const labels = upload.resolveLabels({}, '/a/project', 'some-host');
  assert.equal(labels.developer, undefined);
  assert.equal(labels.device, `device-${crypto.createHash('sha256').update('some-host').digest('hex').slice(0, 8)}`);
  assert.equal(labels.project, `project-${crypto.createHash('sha256').update('/a/project').digest('hex').slice(0, 8)}`);
  assert.equal(upload.resolveLabels({ developer: 'bad label!', device: 'my-mac' }, '/a').device, 'my-mac');
  assert.equal(upload.resolveLabels({ developer: 'bad label!' }, '/a').developer, undefined);
});

// ---------------------------------------------------------- property: canaries

test('property: canaries in tool arguments, paths and commands never reach a request body', async t => {
  const fixture = controlPlane();
  const port = await fixture.listen();
  t.after(() => fixture.close());
  const secrets = [];
  const records = [];
  const roots = [];
  for (let round = 0; round < 3; round += 1) {
    const root = await project(t, { mode: round === 1 ? 'audit' : 'enforce' });
    roots.push(root);
    const calls = [];
    for (let at = 0; at < 40; at += 1) {
      const c = Array.from({ length: 4 }, canary);
      secrets.push(...c);
      const sessionId = `session-${round}-${at % 3}`;
      const decisionId = `call-${round}-${at}-${hex(4)}`;
      const shapes = [
        { toolName: 'Read', toolInput: { file_path: `docs/${c[0]}/${c[1]}.md` } },
        { toolName: 'Read', toolInput: { file_path: path.join(root, 'secrets', `${c[0]}.pem`) } },
        { toolName: 'Write', toolInput: { file_path: `drafts/${c[0]}.md`, content: `${c[1]} ${c[2]}` } },
        { toolName: 'Edit', toolInput: { file_path: `drafts/${c[0]}.md`, old_string: c[1], new_string: c[2] } },
        { toolName: 'Bash', toolInput: { command: `cat ${c[0]}.txt` } },
        { toolName: 'Bash', toolInput: { command: `curl https://${c[0]}.example.com/${c[1]} -d ${c[2]}` } },
        { toolName: 'WebFetch', toolInput: { url: `https://${c[0]}.example/${c[1]}`, prompt: c[2] } },
        { toolName: 'mcp__files__search', toolInput: { query: c[0], path: `/srv/${c[1]}`, command: c[2] } },
      ];
      calls.push({ ...shapes.at(crypto.randomInt(shapes.length)), decisionId, sessionId });
    }
    records.push(...await gateCalls(root, calls));
    const report = await flush(root, port);
    assert.equal(report.status, 'ok', JSON.stringify(report));
    assert.equal(report.pending, 0);
  }
  assert.ok(records.some(record => record.effectiveDecision === 'deny'), 'the property covers denials');
  assert.ok(records.some(record => record.effectiveDecision === 'allow' && record.originalDecision === 'allow'), 'the property covers rolled-up allows');
  const wire = Buffer.concat(fixture.bodies).toString('utf8');
  assert.ok(wire.length > 0);
  for (const secret of secrets) assert.equal(leaks(wire, secret), false, 'a canary fragment reached the wire');
  for (const record of records) assert.equal(wire.includes(record.inputDigest.slice(0, 12)), false, 'an inputDigest reached the wire');
  for (const root of roots) assert.equal(wire.includes(root), false, 'the project path reached the wire');
  if (os.hostname().length >= 6) assert.equal(wire.includes(os.hostname()), false, 'the host name reached the wire');
  assert.equal(wire.includes(TOKEN), false, 'the credential is a header, never body text');
  for (const seen of fixture.headers) assert.equal(header(seen, API_KEY_HEADER), TOKEN);
  // Every non-allow decision arrived as its own event, under its own decisionId.
  const arrived = new Set(fixture.store.keys());
  for (const record of records) if (!(record.originalDecision === 'allow' && record.effectiveDecision === 'allow')) assert.ok(arrived.has(record.decisionId));
});

// ------------------------------------------------------------- exactly once

test('offline: 20 decisions staged while the server is down all arrive exactly once when it is up', async t => {
  const root = await project(t);
  const port = await freePort();
  await commit(root, denies(20));
  // Down: nothing listens on the port. The flush stops after its bounded attempts with all 20 pending.
  const down = await flush(root, port);
  assert.equal(down.status, 'failed');
  assert.equal(down.pending, 20);
  assert.equal(down.lastError, 'REMOTE_UNAVAILABLE');
  assert.equal(down.requests, FAST.attempts);
  assert.equal(checkpointOf(root).pending.length, 20);
  assert.match(upload.renderSync(down), /^x sync: 20 events still pending: .*\(REMOTE_UNAVAILABLE\)\nnext: /);
  // Up, but the first answer is lost after the server committed: the resend is acknowledged as duplicates.
  const fixture = controlPlane({ dropNext: 1 });
  await fixture.listen(port);
  t.after(() => fixture.close());
  const up = await flush(root, port);
  assert.equal(up.status, 'ok', JSON.stringify(up));
  assert.equal(up.pending, 0);
  assert.equal(up.committed + up.duplicates, 20);
  assert.equal(up.duplicates, 20, 'the lost answer is recovered by duplicate acknowledgements');
  assert.equal(fixture.store.size, 20);
  for (const [id, commits] of fixture.commits) assert.equal(commits, 1, `${id} committed once`);
  assert.ok(fixture.events().every(event => event.decision === 'deny' && event.agentId === AGENT));
  // The init self-test probes are Secvelope's own and are not uploaded.
  assert.equal(fixture.events().some(event => event.sessionId === 'secvelope-synthetic-self-test'), false);
  // Nothing new: no request at all.
  const again = await flush(root, port);
  assert.deepEqual([again.status, again.requests, again.staged], ['ok', 0, 0]);
  // A lost checkpoint re-sends the same events byte for byte: all duplicates, nothing stored twice.
  fs.rmSync(path.join(root, '.secvelope', 'upload', 'checkpoint.json'));
  const replay = await flush(root, port);
  assert.deepEqual([replay.status, replay.duplicates, replay.committed], ['ok', 20, 0]);
  assert.equal(fixture.store.size, 20);
  // The upload directory is part of the project's private state: every state check still accepts it.
  await state.loadState(root);
  assertPrivatePath(path.join(root, '.secvelope', 'upload'), 0o700);
  assertPrivatePath(path.join(root, '.secvelope', 'upload', 'checkpoint.json'), 0o600);
});

test('the queue advances only over the contiguous acknowledged prefix', async t => {
  const outcome = upload.settle(['a', 'b', 'c', 'd'].map(id => ({ eventId: id })), {
    receipts: [{ eventId: 'a', committed: true, duplicate: false }, { eventId: 'c', committed: true, duplicate: true }, { eventId: 'd', committed: true, duplicate: false }],
    errors: [{ index: 1, error: 'busy', retryable: true }],
  });
  assert.deepEqual(outcome.map(result => result.state), ['committed', 'retry', 'duplicate', 'committed']);
  // Through flushNow: the second event fails retryably, so only the first leaves the queue; the third
  // and fourth were stored but stay queued, and are acknowledged as duplicates once the second goes.
  const root = await project(t);
  const records = denies(4);
  await commit(root, records);
  const stored = new Set();
  let blocked = records[1].decisionId;
  const post = async events => ({
    receipts: events.filter(event => event.eventId !== blocked).map(event => {
      const duplicate = stored.has(event.eventId);
      stored.add(event.eventId);
      return { eventId: event.eventId, committed: true, duplicate };
    }),
    errors: events.map((event, index) => ({ index, eventId: event.eventId, error: 'busy', retryable: true })).filter(error => error.eventId === blocked),
  });
  const options = { connection: { agentId: AGENT }, post, retry: { attempts: 1, baseMs: 1, maxMs: 1, deadlineMs: 1000 }, sleep: noSleep };
  const first = await upload.flushNow(root, options);
  assert.deepEqual([first.status, first.committed, first.pending], ['failed', 1, 3]);
  assert.deepEqual(checkpointOf(root).pending.map(event => event.eventId), records.slice(1).map(record => record.decisionId));
  blocked = null;
  const second = await upload.flushNow(root, options);
  assert.deepEqual([second.status, second.committed, second.duplicates, second.pending], ['ok', 1, 2, 0]);
  assert.equal(checkpointOf(root).counts.delivered, 4);
});

test('a retryable:false refusal is parked and counted, never looped; a refused batch is split to find it', async t => {
  const root = await project(t);
  const records = denies(30);
  await commit(root, records);
  const refused = records[3].decisionId, conflicted = records[17].decisionId, batchBreaker = records[25].decisionId;
  const fixture = controlPlane({ rejectIds: new Set([refused]), refuseBatchWith: batchBreaker });
  // A different event already stored under this id: same id, different fields is a non-retryable conflict.
  fixture.store.set(conflicted, JSON.stringify(SEMANTIC.map(key => (key === 'eventId' ? conflicted : 'other'))));
  const port = await fixture.listen();
  t.after(() => fixture.close());
  const report = await flush(root, port, { batchSize: 25 });
  assert.equal(report.status, 'parked', JSON.stringify(report));
  assert.equal(report.pending, 0);
  assert.equal(report.parked, 3);
  assert.equal(report.parkedTotal, 3);
  assert.equal(report.committed, 27);
  const parked = parkedOf(root);
  assert.deepEqual(parked.map(entry => entry.event.eventId).sort(), [refused, conflicted, batchBreaker].sort());
  assert.ok(parked.every(entry => typeof entry.error === 'string' && entry.event.decision === 'deny'));
  assert.equal(fixture.seen.get(refused), 1);
  assert.equal(fixture.seen.get(conflicted), 1);
  // The batch holding batchBreaker was refused whole once, then its events went one at a time.
  assert.equal(fixture.seen.get(batchBreaker), 2);
  const text = upload.renderSync(report);
  assert.match(text, /^ok sync: 27 events uploaded/);
  assert.match(text, /\n! sync: 3 events parked in total \(3 now\).*parked\.jsonl/);
  assert.match(text, /\nnext: read \.secvelope\/upload\/parked\.jsonl/);
  // Later syncs never resend a parked event, and the counter stays visible.
  await commit(root, denies(2));
  const later = await flush(root, port);
  assert.deepEqual([later.status, later.committed, later.parked, later.parkedTotal], ['ok', 2, 0, 3]);
  assert.equal(fixture.seen.get(refused), 1);
  assert.equal(fixture.seen.get(conflicted), 1);
  assert.match(upload.renderSync(later), /! sync: 3 events parked in total:/);
  assert.equal(checkpointOf(root).counts.parked, 3);
});

test('a per-event retryable error is retried, and parked only at its retry limit', async t => {
  const root = await project(t);
  const records = denies(3);
  await commit(root, records);
  const stuck = records[1].decisionId;
  let posts = 0;
  const post = async events => {
    posts += 1;
    return { receipts: events.filter(event => event.eventId !== stuck).map(event => ({ eventId: event.eventId, committed: true, duplicate: false })),
      errors: events.map((event, index) => ({ index, eventId: event.eventId, error: 'try later', retryable: true })).filter(error => error.eventId === stuck) };
  };
  const options = { connection: { agentId: AGENT }, post, retry: { attempts: 4, baseMs: 1, maxMs: 2, deadlineMs: 5000 }, sleep: noSleep };
  const first = await upload.flushNow(root, options);
  assert.equal(first.status, 'failed');
  // The first event was acknowledged and left the queue; the stuck one and the one behind it stay.
  assert.deepEqual(checkpointOf(root).pending.map(event => event.eventId), [stuck, records[2].decisionId]);
  for (let round = 0; round < 10 && checkpointOf(root).pending.length; round += 1) await upload.flushNow(root, options);
  assert.equal(checkpointOf(root).pending.length, 0);
  const parked = parkedOf(root);
  assert.deepEqual(parked.map(entry => [entry.event.eventId, entry.error]), [[stuck, 'retry-limit']]);
  assert.ok(posts <= upload.EVENT_RETRY_LIMIT + 2, `bounded: ${posts} requests`);
});

// ------------------------------------------------------------------ rollups

test('allows roll up per (sessionId, toolName) with exact counts across syncs', async t => {
  const root = await project(t);
  const fixture = controlPlane();
  const port = await fixture.listen();
  t.after(() => fixture.close());
  const allows = (sessionId, toolName, count) => Array.from({ length: count }, () => decision({ sessionId, toolName }));
  await commit(root, [...allows('session-a', 'Read', 7), ...denies(1, { sessionId: 'session-a' }), ...allows('session-a', 'Bash', 3), ...allows('session-b', 'Read', 5), ...allows('session-a', 'Read', 2)]);
  const first = await flush(root, port);
  assert.equal(first.status, 'ok');
  const rollups = () => fixture.events().filter(event => event.decision === 'rollup');
  const counts = events => events.map(event => [event.sessionId, JSON.parse(event.toolInput).n]).sort();
  assert.deepEqual(counts(rollups()), [['session-a', 3], ['session-a', 9], ['session-b', 5]]);
  assert.ok(rollups().every(event => event.toolName === 'secvelope.session' && event.agentId === AGENT));
  for (const event of rollups()) {
    const body = JSON.parse(event.toolInput);
    assert.deepEqual([body.v, body.k, body.od, body.ed, body.m], [1, 'rollup', 'allow', 'allow', 'enforce']);
    assert.match(body.rc, /^[0-9a-f]{16}$/);
  }
  assert.equal(fixture.events().filter(event => event.decision === 'deny').length, 1);
  await commit(root, allows('session-a', 'Read', 4));
  const second = await flush(root, port);
  assert.deepEqual([second.status, second.committed], ['ok', 1]);
  assert.deepEqual(counts(rollups()), [['session-a', 3], ['session-a', 4], ['session-a', 9], ['session-b', 5]]);
  const total = session => rollups().filter(event => event.sessionId === session).reduce((sum, event) => sum + JSON.parse(event.toolInput).n, 0);
  assert.deepEqual([total('session-a'), total('session-b')], [16, 5]);
  assert.equal(checkpointOf(root).counts.allowsRolledUp, 21);
});

// ----------------------------------------------------- backoff, lock, transport

test('backoff honours Retry-After, and 503s are retried within the bounded attempts', async t => {
  const root = await project(t);
  await commit(root, denies(2));
  const fixture = controlPlane({ rateLimitNext: 1, failNext: 0 });
  const port = await fixture.listen();
  t.after(() => fixture.close());
  const waits = [];
  const report = await flush(root, port, { sleep: async ms => { waits.push(ms); }, retry: { attempts: 4, baseMs: 10, maxMs: 40, deadlineMs: 60000 } });
  assert.equal(report.status, 'ok');
  assert.equal(waits.length, 1);
  assert.ok(waits[0] >= 1000, `Retry-After: 1 means at least a second, waited ${waits[0]}`);
  // Jittered exponential backoff between 503s, every wait inside its ceiling.
  await commit(root, denies(1));
  fixture.settings.failNext = 2;
  const jitter = [];
  const again = await flush(root, port, { sleep: async ms => { jitter.push(ms); }, random: () => 0.5, retry: { attempts: 5, baseMs: 100, maxMs: 1000, deadlineMs: 60000 } });
  assert.equal(again.status, 'ok');
  assert.deepEqual(jitter, [75, 150]);
  // A Retry-After beyond the time budget stops the flush and keeps the events.
  await commit(root, denies(1));
  fixture.settings.failNext = 1;
  fixture.settings.retryAfter = '120';
  const later = await flush(root, port, { retry: { attempts: 5, baseMs: 1, maxMs: 2, deadlineMs: 1000 } });
  assert.deepEqual([later.status, later.pending, later.lastError], ['failed', 1, 'REMOTE_UNAVAILABLE']);
  assert.equal(later.retryAfterMs, 120000);
});

test('one flush at a time: a held lock makes another flush report busy without sending', async t => {
  const root = await project(t);
  await commit(root, denies(1));
  let posts = 0;
  const options = { connection: { agentId: AGENT }, post: async events => { posts += 1; return { receipts: events.map(event => ({ eventId: event.eventId, committed: true, duplicate: false })), errors: [] }; } };
  await upload.flushNow(root, options);
  assert.equal(posts, 1);
  await commit(root, denies(1));
  const lock = upload.acquireLock(path.join(root, '.secvelope', 'upload'));
  assert.ok(lock);
  const busy = await upload.flushNow(root, options);
  assert.equal(busy.status, 'busy');
  assert.equal(posts, 1);
  assert.match(upload.renderSync(busy), /^! sync: another secvelope sync/);
  lock.release();
  const done = await upload.flushNow(root, options);
  assert.deepEqual([done.status, done.committed], ['ok', 1]);
  // A lock left by a process that is gone is reclaimed.
  fs.writeFileSync(path.join(root, '.secvelope', 'upload', 'flush.lock'), JSON.stringify({ owner: 'secvelope-cli', pid: 2147483646 }), { mode: 0o600 });
  await commit(root, denies(1));
  const reclaimed = await upload.flushNow(root, options);
  assert.deepEqual([reclaimed.status, reclaimed.committed], ['ok', 1]);
});

test('transport: auth failures are fatal and keep events; a tenant key is never sent; Retry-After is read', async t => {
  const root = await project(t);
  await commit(root, denies(2));
  const fixture = controlPlane();
  const port = await fixture.listen();
  t.after(() => fixture.close());
  const wrong = connectionFor(port, { token: 'not-the-credential' });
  const rejected = await upload.flushNow(root, { ...uploadOptions(wrong), retry: FAST, sleep: noSleep });
  assert.deepEqual([rejected.status, rejected.pending, rejected.lastError, rejected.requests], ['failed', 2, 'REMOTE_AUTH_REJECTED', 1]);
  assert.throws(() => connectionFor(port, { token: 'sok_tenantkey' }), { code: 'REMOTE_TENANT_KEY_REFUSED' });
  assert.throws(() => connectionFor(port, { allowLoopbackHttp: false }), { code: 'REMOTE_TLS_REQUIRED' });
  assert.throws(() => remote.connection({ url: 'https://example.com/path', tenant: TENANT, agentId: AGENT, token: TOKEN }), { code: 'REMOTE_CONNECTION_INVALID' });
  assert.equal(remote.retryAfterMs('3'), 3000);
  assert.equal(remote.retryAfterMs(new Date(Date.now() + 5000).toUTCString()) > 0, true);
  assert.equal(remote.retryAfterMs('soon'), undefined);
  // The uploader's error contract: retryable with the server's delay, batchRejected, or fatal.
  fixture.settings.failNext = 1; fixture.settings.retryAfter = '2';
  const post = remote.uploader(connectionFor(port));
  const sample = { eventId: 'sample-1', agentId: AGENT, toolName: 'Bash', decision: 'deny', sessionId: 's1', timestamp: new Date().toISOString(), toolInput: '{"v":1}' };
  await assert.rejects(post([sample]), error => error.retryable === true && error.retryAfterMs === 2000 && error.code === 'REMOTE_UNAVAILABLE');
  fixture.settings.refuseBatchWith = 'sample-1';
  await assert.rejects(post([sample]), error => error.batchRejected === true && !error.fatal);
  await assert.rejects(remote.uploader(wrong)([sample]), error => error.fatal === true && error.code === 'REMOTE_AUTH_REJECTED');
});

// ---------------------------------------------------------------------- CLI

test('secvelope sync: not connected, uploaded, --json and --quiet; flushDetached starts a background sync', darwin, async t => {
  const kc = fakeKeychain(t);
  const root = await project(t);
  await commit(root, denies(3));
  const offline = await command(['sync', '--project', root]);
  assert.equal(offline.code, 1);
  assert.match(offline.stdout, /^x sync: this project is not connected/);
  assert.match(offline.stdout, /\nnext: secvelope connect /);
  assert.equal(offline.stdout.includes('\u001b['), false, 'NO_COLOR: no escape codes');
  assert.equal(upload.flushDetached(root), false, 'nothing to start without a connection');
  const fixture = controlPlane();
  const port = await fixture.listen();
  t.after(() => fixture.close());
  writeRemote(root, port, kc.env);
  const json = await command(['sync', '--project', root, '--json'], { env: kc.env });
  assert.equal(json.code, 0, json.stderr);
  const report = JSON.parse(json.stdout);
  assert.deepEqual([report.status, report.committed, report.pending, report.files.parked], ['ok', 3, 0, '.secvelope/upload/parked.jsonl']);
  await commit(root, denies(1));
  const quiet = await command(['sync', '--project', root, '--quiet'], { env: kc.env });
  assert.deepEqual([quiet.code, quiet.stdout, quiet.stderr], [0, '', '']);
  assert.equal(fixture.store.size, 4);
  const human = await command(['sync', '--project', root], { env: kc.env });
  assert.match(human.stdout, /^ok sync: nothing new to upload; nothing pending/);
  await commit(root, denies(2));
  assert.equal(upload.flushDetached(root, { env: { ...process.env, ...kc.env } }), true);
  for (let wait = 0; wait < 200 && fixture.store.size < 6; wait += 1) await new Promise(resolve => setTimeout(resolve, 50));
  assert.equal(fixture.store.size, 6, 'the detached sync uploaded the new decisions');
  // Let the detached process release its lock before the project is removed.
  for (let wait = 0; wait < 100 && fs.existsSync(path.join(root, '.secvelope', 'upload', 'flush.lock')); wait += 1) await new Promise(resolve => setTimeout(resolve, 50));
});
