// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// MVP-2 integration (W2.15): the pieces that tie the gate to the uploader.
//   - proxy and hook pairs: an MCP call checked by both the PreToolUse hook and the gateway is uploaded
//     once (same input digest within 5 s), and the digest itself never reaches the wire;
//   - the service's upload trigger: a detached `secvelope sync` at most once every 60 s, only when
//     connected with events pending, never from the /evaluate path;
//   - the Stop hook starts a detached sync for a connected project, as SessionStart does;
//   - `secvelope remove` sends the "removed" lifecycle event through remote.offboard.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { once } = require('node:events');
const { receipts } = require('../packages/core/index.js');
const state = require('../packages/cli/lib/state.cjs');
const upload = require('../packages/cli/lib/upload.cjs');
const remote = require('../packages/cli/lib/remote.cjs');
const service = require('../packages/cli/lib/service.cjs');
const { fakeKeychain, secvelope, connectionFile } = require('./helpers/connect-fixture.cjs');

const TOKEN = 'integration-agent-credential';
const TENANT = 'tenant-1';
const AGENT = 'desk-agent-1';
const FAST = Object.freeze({ attempts: 3, baseMs: 1, maxMs: 4, deadlineMs: 5000 });
const PREFIX = `x-${['s', 'o', 'e'].join('')}-`;
const darwin = { skip: process.platform !== 'darwin' && 'the connection credential lives in the macOS Keychain; macOS only' };
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
function hex(bytes = 32) { return crypto.randomBytes(bytes).toString('hex'); }

async function project(t, { mode = 'enforce' } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-mvp2-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  await state.initialize(root, { mode });
  return root;
}
async function commit(root, records) {
  const loaded = await state.loadState(root);
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  const writer = receipts.createWriter(authority);
  try { for (const record of records) assert.equal((await writer.writeDecision(record)).committed, true); }
  finally { await writer.close(); }
}
let sequence = 0;
// A decision record as the gate signs it. at: milliseconds from now (the pairing window is about time).
function decision({ at = 0, deny = false, ...fields } = {}) {
  const digest = 'ab'.repeat(32);
  return { version: 1, decisionId: `dec-${Date.now()}-${sequence++}-${hex(4)}`, sessionId: 'claude-session-1', agentId: 'local-agent',
    toolName: 'mcp__notes__whoami', originalDecision: deny ? 'deny' : 'allow', effectiveDecision: deny ? 'deny' : 'allow', mode: 'enforce',
    layer: 'mcp-tools', ruleId: deny ? 'R-tool-1' : null, policyPointer: null, policyRevision: `sha256:${digest}`, policyDigest: digest,
    inputDigest: hex(), occurredAt: new Date(Date.now() + at).toISOString(), ...(deny ? { reasonCodes: ['TOOL_DENY'] } : {}), ...fields };
}
// A control plane that commits every event once and keeps the raw request bodies.
async function controlPlane(t) {
  const store = new Map(), bodies = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const reply = (status, value) => { response.writeHead(status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(value)); };
      if (request.method === 'GET' && request.url === '/v1/health') return reply(200, { status: 'ok' });
      if (request.method !== 'POST' || request.url !== '/v1/audit') return reply(404, { error: 'not found' });
      if (new Map(Object.entries(request.headers)).get(`${PREFIX}api-key`) !== TOKEN) return reply(401, { error: 'unauthorized' });
      bodies.push(raw);
      const events = JSON.parse(raw).events;
      const receiptsOut = events.map(event => {
        const duplicate = store.has(event.eventId);
        if (!duplicate) store.set(event.eventId, { ...event, body: JSON.parse(event.toolInput) });
        return { eventId: event.eventId, committed: true, duplicate };
      });
      reply(200, { accepted: events.length, total: events.length, errors: [], receipts: receiptsOut });
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  const port = server.address().port;
  return { port, url: `http://127.0.0.1:${port}`, store, bodies, events: () => Array.from(store.values()) };
}
function flush(root, plane) {
  const conn = remote.connection({ url: plane.url, tenant: TENANT, agentId: AGENT, token: TOKEN, allowLoopbackHttp: true, timeoutMs: 2000 });
  return upload.flushNow(root, { connection: { agentId: AGENT, labels: { developer: 'dev-a', device: 'device-a', project: 'project-a' } },
    post: remote.uploader(conn), retry: FAST, sleep: async () => {} });
}
// Neither a digest nor any 12-character piece of one (the receipt and policy prefixes are other hashes).
function assertNoDigest(plane, records) {
  const wire = plane.bodies.join('\n');
  assert.equal(wire.includes('inputDigest'), false, 'no inputDigest field on the wire');
  for (const record of records) {
    for (let at = 0; at + 12 <= record.inputDigest.length; at += 4) assert.equal(wire.includes(record.inputDigest.slice(at, at + 12)), false, 'an input digest reached the wire');
  }
}

// --------------------------------------------------------------- proxy and hook pairs

test('pairs: a gateway receipt with the hook receipt\'s input digest within 5 s is not uploaded; outside 5 s, or another digest, it is', async t => {
  const root = await project(t);
  const plane = await controlPlane(t);
  const hook = decision({ deny: true });
  const twin = decision({ deny: true, sessionId: 'mcp-gw-1', inputDigest: hook.inputDigest, at: 1200 });
  const lateHook = decision({ deny: true, at: -20000, sessionId: 'claude-session-2' });
  const late = decision({ deny: true, sessionId: 'mcp-gw-1', inputDigest: lateHook.inputDigest, at: 1300 });
  const other = decision({ deny: true, sessionId: 'mcp-gw-1', at: 1400 });
  const records = [lateHook, hook, twin, late, other];
  await commit(root, records);
  const report = await flush(root, plane);
  assert.equal(report.status, 'ok');
  assert.equal(report.paired, 1);
  const ids = plane.events().map(event => event.eventId).sort();
  assert.deepEqual(ids, [lateHook, hook, late, other].map(record => record.decisionId).sort(), 'the twin alone is not uploaded');
  assertNoDigest(plane, records);
});

test('pairs: an allowed MCP call checked twice rolls up as one allow', async t => {
  const root = await project(t);
  const plane = await controlPlane(t);
  const hook = decision();
  const records = [hook, decision({ sessionId: 'mcp-gw-2', inputDigest: hook.inputDigest, at: 300 })];
  await commit(root, records);
  const report = await flush(root, plane);
  assert.equal(report.paired, 1);
  const rollups = plane.events().filter(event => event.decision === 'rollup');
  assert.deepEqual(rollups.map(event => [event.sessionId, event.body.n]), [['claude-session-1', 1]]);
  assertNoDigest(plane, records);
});

test('pairs: a stricter gateway decision replaces the hook\'s event in the same pass; a profile deny stays its own event', async t => {
  const root = await project(t);
  const plane = await controlPlane(t);
  const hook = decision();
  const blocked = decision({ deny: true, sessionId: 'mcp-gw-3', inputDigest: hook.inputDigest, at: 500 });
  const profile = decision({ deny: true, sessionId: 'mcp-gw-3', toolName: 'secvelope-profile__postgres__write', inputDigest: hook.inputDigest, at: 600 });
  await commit(root, [hook, blocked, profile]);
  const report = await flush(root, plane);
  assert.equal(report.paired, 1);
  const events = plane.events();
  assert.equal(events.filter(event => event.decision === 'rollup').length, 0, 'the hook\'s allow is withdrawn');
  assert.deepEqual(events.map(event => event.eventId).sort(), [blocked.decisionId, profile.decisionId].sort());
});

test('pairs: a pair split across two syncs is still found; a stricter gateway decision after the hook\'s was sent is kept', async t => {
  const root = await project(t);
  const plane = await controlPlane(t);
  const hook = decision({ deny: true });
  const allowed = decision({ sessionId: 'claude-session-3' });
  await commit(root, [hook, allowed]);
  assert.equal((await flush(root, plane)).committed, 2);
  const twin = decision({ deny: true, sessionId: 'mcp-gw-4', inputDigest: hook.inputDigest, at: 800 });
  const stricter = decision({ deny: true, sessionId: 'mcp-gw-4', inputDigest: allowed.inputDigest, at: 900 });
  await commit(root, [twin, stricter]);
  const second = await flush(root, plane);
  assert.equal(second.paired, 1);
  assert.equal(second.committed, 1);
  assert.ok(plane.store.has(stricter.decisionId), 'the stricter decision is not lost');
  assert.equal(plane.store.has(twin.decisionId), false);
  assertNoDigest(plane, [hook, allowed, twin, stricter]);
});

// ------------------------------------------------------------------ upload trigger

test('trigger: starts only when connected with events pending, at most once per 60 s, and rereads only after new receipts', async () => {
  let clock = 1000000, connected = false, pending = 0, recorded = 0, reads = 0, starts = 0;
  const trigger = service.createSyncTrigger({ project: '/nowhere', stateDir: '/nowhere/.secvelope' }, {
    now: () => clock, connected: () => connected, recorded: () => recorded,
    pending: async () => { reads += 1; return pending; }, start: () => { starts += 1; return true; } });
  assert.equal(service.SYNC_INTERVAL_MS, 60000);
  assert.equal(await trigger.tick(), false, 'not connected');
  assert.equal(reads, 0, 'an unconnected project never reads the pending count');
  connected = true;
  assert.equal(await trigger.tick(), false, 'connected, nothing pending');
  assert.equal(reads, 1);
  clock += 5000;
  assert.equal(await trigger.tick(), false, 'no new receipt since: the count is not read again');
  assert.equal(reads, 1);
  recorded += 1; pending = 3;
  assert.equal(await trigger.tick(), true, 'a new receipt is pending');
  assert.equal(starts, 1);
  for (let step = 0; step < 11; step += 1) { clock += 5000; recorded += 1; assert.equal(await trigger.tick(), false, 'within 60 s of the last start'); }
  assert.equal(starts, 1);
  clock += 5000;
  assert.equal(await trigger.tick(), true, '60 s after the last start, still pending');
  assert.equal(starts, 2);
  clock += 60000; pending = 0;
  assert.equal(await trigger.tick(), false, 'uploaded: nothing pending');
  pending = Infinity; clock += 60000; recorded += 1;
  assert.equal(await trigger.tick(), true, 'a count that could not be made is read as pending');
  assert.equal(trigger.starts(), 3);
});

async function evaluateMany(root, count) {
  for (let index = 0; index < count; index += 1) {
    const answer = await service.requestService(root, '/evaluate', { method: 'POST', body: { decisionId: `mvp2-${process.pid}-${index}-${hex(4)}`,
      sessionId: 'mvp2-trigger-session', toolName: 'Read', toolInput: { file_path: path.join(root, index % 2 ? '.env' : 'README.md') }, occurredAt: new Date().toISOString() } });
    assert.equal(typeof answer.record.effectiveDecision, 'string');
  }
}

test('service: /evaluate never starts a sync; the timer starts one per interval while connected with events pending', async t => {
  const root = await project(t);
  fs.writeFileSync(path.join(root, 'README.md'), 'readme\n');
  // A timer that never fires in this test: 40 decisions, and no pending read or start at all.
  let reads = 0, starts = 0;
  const quiet = await service.startService(root, { sync: { checkMs: 3600000, connected: () => true, pending: async () => { reads += 1; return 1; }, start: () => { starts += 1; return true; } } });
  try { await evaluateMany(root, 40); } finally { await quiet.close(); }
  assert.deepEqual([reads, starts], [0, 0], 'the /evaluate path neither reads the queue nor starts a sync');
  // A fast timer: one start in the first 60 s however many decisions are signed.
  const ticking = await service.startService(root, { sync: { checkMs: 20, connected: () => true, pending: async () => { reads += 1; return 1; }, start: () => { starts += 1; return true; } } });
  try {
    await evaluateMany(root, 20);
    await pause(400);
  } finally { await ticking.close(); }
  assert.equal(starts, 1, 'at most one start per 60 s');
  // Not connected: nothing is read or started.
  reads = 0; starts = 0;
  const offline = await service.startService(root, { sync: { checkMs: 20, connected: () => false, pending: async () => { reads += 1; return 1; }, start: () => { starts += 1; return true; } } });
  try { await evaluateMany(root, 5); await pause(200); } finally { await offline.close(); }
  assert.deepEqual([reads, starts], [0, 0]);
});

function connectArgs(root, plane) {
  return ['connect', '--project', root, '--url', plane.url, '--tenant', TENANT, '--agent', AGENT, '--allow-loopback-http', '--token-stdin',
    '--developer', 'dev-a', '--device', 'device-a', '--project-label', 'project-a', '--json'];
}

test('service: with its own defaults, a connected project with pending events gets a real detached sync', { ...darwin, timeout: 120000 }, async t => {
  const root = await project(t);
  const plane = await controlPlane(t);
  const kc = fakeKeychain(t);
  const connected = await secvelope(connectArgs(root, plane), { input: TOKEN, env: kc.env, human: true });
  assert.equal(connected.code, 0, connected.stderr);
  await commit(root, [decision({ deny: true, sessionId: 'trigger-session' }), decision({ deny: true, sessionId: 'trigger-session' }), decision({ deny: true, sessionId: 'trigger-session' })]);
  // The detached sync inherits this process's environment: the fake Keychain's security tool first on PATH.
  const saved = { PATH: process.env.PATH, FAKE_SECURITY_DIR: process.env.FAKE_SECURITY_DIR };
  Object.assign(process.env, kc.env);
  const running = await service.startService(root, { sync: { checkMs: 50 } });
  try {
    for (let wait = 0; wait < 200 && plane.events().filter(event => event.sessionId === 'trigger-session').length < 3; wait += 1) await pause(50);
  } finally {
    await running.close();
    process.env.PATH = saved.PATH;
    if (saved.FAKE_SECURITY_DIR === undefined) delete process.env.FAKE_SECURITY_DIR; else process.env.FAKE_SECURITY_DIR = saved.FAKE_SECURITY_DIR;
  }
  assert.equal(plane.events().filter(event => event.sessionId === 'trigger-session').length, 3, 'the service started a sync that uploaded the pending decisions');
  for (let wait = 0; wait < 100 && fs.existsSync(path.join(root, '.secvelope', 'upload', 'flush.lock')); wait += 1) await pause(50);
});

// ------------------------------------------------------------ Stop hook and remove

test('the Stop hook starts a detached sync for a connected project and does not wait for it', { ...darwin, timeout: 120000 }, async t => {
  const root = await project(t);
  const plane = await controlPlane(t);
  const kc = fakeKeychain(t);
  t.after(() => secvelope(['stop', '--project', root, '--json'], { env: kc.env }).catch(() => {}));
  const connected = await secvelope(connectArgs(root, plane), { input: TOKEN, env: kc.env, human: true });
  assert.equal(connected.code, 0, connected.stderr);
  await commit(root, [decision({ deny: true, sessionId: 'stop-session' }), decision({ deny: true, sessionId: 'stop-session' })]);
  const before = plane.store.size;
  const stop = await secvelope(['gate', '--agent', 'claude', '--project', root, '--event', 'stop'],
    { input: JSON.stringify({ session_id: 'stop-session', hook_event_name: 'Stop' }), env: kc.env });
  assert.equal(stop.code, 0, stop.stderr);
  for (let wait = 0; wait < 200 && plane.store.size < before + 2; wait += 1) await pause(50);
  assert.equal(plane.store.size, before + 2, 'the detached sync uploaded the two decisions');
  for (let wait = 0; wait < 100 && fs.existsSync(path.join(root, '.secvelope', 'upload', 'flush.lock')); wait += 1) await pause(50);
});

test('secvelope remove sends the "removed" event and ends the connection; an unconnected remove says nothing about one', { ...darwin, timeout: 120000 }, async t => {
  const root = await project(t);
  const plane = await controlPlane(t);
  const kc = fakeKeychain(t);
  const connected = await secvelope(connectArgs(root, plane), { input: TOKEN, env: kc.env, human: true });
  assert.equal(connected.code, 0, connected.stderr);
  assert.equal(Object.keys(kc.items()).length, 1);
  const removed = await secvelope(['remove', '--project', root], { env: kc.env, human: true });
  assert.equal(removed.code, 0, `${removed.stdout}${removed.stderr}`);
  assert.match(removed.stdout, /^ok connection {2}removed \.secvelope\/remote\.json; decisions from this project are no longer uploaded$/m);
  assert.match(removed.stdout, /^ok credential {2}deleted the agent credential from the macOS Keychain$/m);
  assert.match(removed.stdout, /^ok upload {6}the "removed" event was committed$/m);
  const lifecycle = plane.events().filter(event => event.decision === 'lifecycle').map(event => event.body.t);
  assert.deepEqual(lifecycle, ['connected', 'removed']);
  const event = plane.events().find(item => item.body.t === 'removed');
  assert.equal(event.agentId, AGENT);
  assert.equal(event.toolName, 'secvelope.session');
  assert.equal(fs.existsSync(connectionFile(root)), false);
  assert.deepEqual(kc.items(), {});
  // The same command on a project that is not connected: no connection line, nothing sent.
  const other = await project(t);
  const sent = plane.bodies.length;
  const plain = await secvelope(['remove', '--project', other, '--json'], { env: kc.env, human: true });
  assert.equal(plain.code, 0, plain.stderr);
  const report = JSON.parse(plain.stdout);
  assert.deepEqual(report.connection, { removed: false, credential: 'absent', lifecycle: { state: 'not-connected' } });
  assert.equal(plane.bodies.length, sent);
});
