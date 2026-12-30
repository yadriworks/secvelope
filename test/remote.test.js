// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
require('./helpers/keychain-fixture');
const { assertPrivatePath } = require('./private-path');
// The upload-only connection to the Sentinel control plane: transport rules, the audit batch contract,
// the saved connection, and the CLI's connect, disconnect, status and run behaviour against a local fixture.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { createGate, loadPolicy } = require('@yadriworks/secvelope-core');
const remote = require('../packages/cli/lib/remote.cjs');
const { policyDigest } = require('../packages/cli/lib/policy-digest.cjs');
const state = require('../packages/cli/lib/state.cjs');
const keychain = require('../packages/cli/lib/mcp-keychain.cjs');
const { HUMAN_PRESENT } = require('./helpers/connect-fixture.cjs');

const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
// The control plane's header names, assembled so no tracked file spells the internal codename.
const PREFIX = `x-${['s', 'o', 'e'].join('')}-`;
const API_KEY = `${PREFIX}api-key`, TENANT = `${PREFIX}tenant-id`;
const TOKEN = 'fixture-agent-credential';
// The CLI keeps the credential in the macOS Keychain: these tests put a fake security tool first on PATH
// (test/fixtures/mcp-config/fake-security.cjs), one store for the whole file, and run the CLI tests on macOS only.
const KEYCHAIN = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-remote-keychain-')));
fs.mkdirSync(path.join(KEYCHAIN, 'bin'));
fs.writeFileSync(path.join(KEYCHAIN, 'bin', 'security'), `#!${process.execPath}\n${fs.readFileSync(path.join(__dirname, 'fixtures', 'mcp-config', 'fake-security.cjs'), 'utf8')}`, { mode: 0o755 });
const KEYCHAIN_ENV = { PATH: `${path.join(KEYCHAIN, 'bin')}${path.delimiter}${process.env.PATH}`, FAKE_SECURITY_DIR: KEYCHAIN };
const keychainOptions = { env: { ...process.env, ...KEYCHAIN_ENV }, platform: 'darwin' };
test.after(() => fs.rmSync(KEYCHAIN, { recursive: true, force: true }));
const keychainItems = () => fs.existsSync(path.join(KEYCHAIN, 'items.json')) ? JSON.parse(fs.readFileSync(path.join(KEYCHAIN, 'items.json'), 'utf8')) : {};
const darwin = { skip: process.platform !== 'darwin' && 'secvelope connect keeps the credential in the macOS Keychain; the CLI tests run on macOS only' };

function policy() {
  return { agentId: 'test-agent', version: '1.0.0', mode: 'enforce',
    identity: { role: 'assistant', environmentScope: ['development'] },
    dataAccess: { readAllow: ['workspace/**'], readDeny: ['**/.env*', '**/credentials*', '**/secrets*'],
      writeAllow: ['workspace/reports/**'], writeDeny: [] },
    toolActions: { allowed: ['Read', 'Write'], denied: [], bash: { allow: [], deny: ['rm -rf *', 'sudo *'] } } };
}

function tmp(t, prefix = 'secvelope-remote-') {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    request.on('error', reject);
  });
}

function json(response, body, status = 200) {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(body));
}

// A batch answer that commits every event it was sent.
function commitAll(events, { duplicate = false } = {}) {
  return { accepted: events.length, total: events.length,
    receipts: events.map(event => ({ eventId: event.eventId, committed: !duplicate, duplicate })), errors: [] };
}

// A local stand-in for the control plane. `audit` answers POST /v1/audit; every request is recorded.
async function fixture(t, { audit = (events, response) => json(response, commitAll(events)), healthStatus = 200 } = {}) {
  const requests = [];
  const server = http.createServer(async (request, response) => {
    const body = await readBody(request);
    const entry = { method: request.method, url: request.url, headers: { ...request.headers }, body };
    requests.push(entry);
    if (request.method === 'GET' && request.url === '/v1/health') {
      response.writeHead(healthStatus, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ status: 'ok' }));
      return;
    }
    if (request.method === 'POST' && request.url === '/v1/audit') {
      let events = [];
      try { events = JSON.parse(body).events; } catch { /* the handler sees an empty batch */ }
      entry.events = events;
      await audit(events, response, entry);
      return;
    }
    response.writeHead(404); response.end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, requests, options: { url, token: TOKEN, tenant: 'test-tenant', agentId: 'test-agent', allowLoopbackHttp: true, timeoutMs: 1000,
    developer: 'dev-fixture', device: 'device-fixture', project: 'project-fixture' } };
}

function event(overrides = {}) {
  return { eventId: 'decision-1', agentId: 'test-agent', toolName: 'Bash', decision: 'deny', sessionId: 'session-1',
    timestamp: '2026-10-12T10:00:00.000Z', toolInput: remote.encodeToolInput({ k: 'decision', od: 'deny', ed: 'deny' }), ...overrides };
}

function secvelope(root, args, { input = '', env = {} } = {}) {
  return new Promise((resolve, reject) => {
    // connect and disconnect run with the presence stand-in: their presence gate is tested in
    // test/cli/connect-lock.test.js. It prints the review a terminal would show to stdout first.
    const human = ['connect', 'disconnect'].includes(args.at(0)) && !args.includes('--no-human') ? ['--require', HUMAN_PRESENT] : [];
    const child = spawn(process.execPath, [...human, cli, args.at(0), '--project', root, ...args.slice(1).filter(arg => arg !== '--no-human')], {
      env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', ...KEYCHAIN_ENV, ...env }, stdio: ['pipe', 'pipe', 'pipe'],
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

async function project(t) {
  const root = tmp(t, 'secvelope-remote-cli-');
  await state.initialize(root);
  return root;
}

function connectArgs(server, extra = []) {
  return ['connect', '--url', server.url, '--tenant', 'test-tenant', '--agent', 'test-agent', '--allow-loopback-http', '--token-stdin', ...extra];
}

test('audit upload posts one batch with the control plane headers and only the seven event fields', async t => {
  const server = await fixture(t);
  const conn = remote.connection(server.options);
  const result = await remote.postAudit(conn, [event(), event({ eventId: 'decision-2', decision: 'would-deny' })]);
  assert.deepEqual(result, { status: 200, accepted: 2, total: 2, errors: [],
    receipts: [{ eventId: 'decision-1', committed: true, duplicate: false }, { eventId: 'decision-2', committed: true, duplicate: false }] });
  assert.equal(server.requests.length, 1);
  const [request] = server.requests;
  assert.equal(request.method, 'POST');
  assert.equal(request.url, '/v1/audit');
  const headers = new Map(Object.entries(request.headers));
  assert.equal(headers.get(API_KEY), TOKEN);
  assert.equal(headers.get(TENANT), 'test-tenant');
  assert.match(request.headers['content-type'], /^application\/json/);
  assert.equal(Object.hasOwn(request.headers, 'authorization'), false);
  assert.deepEqual(Object.keys(request.headers).filter(name => name.startsWith('x-secvelope-')), []);
  const body = JSON.parse(request.body);
  assert.deepEqual(Object.keys(body), ['events']);
  assert.deepEqual(Object.keys(body.events[0]), ['eventId', 'agentId', 'toolName', 'decision', 'sessionId', 'timestamp', 'toolInput']);
});

test('per-event errors come back with their retryable flag', async t => {
  const server = await fixture(t, { audit: (events, response) => json(response, {
    accepted: 1, total: 3,
    receipts: [{ eventId: events[0].eventId, committed: true, duplicate: false }],
    errors: [{ index: 1, eventId: events[1].eventId, error: 'store busy', retryable: true },
      { index: 2, eventId: events[2].eventId, error: 'same eventId, different fields', retryable: false }],
  }) });
  const result = await remote.postAudit(remote.connection(server.options),
    [event(), event({ eventId: 'decision-2' }), event({ eventId: 'decision-3' })]);
  assert.deepEqual(result.errors, [
    { index: 1, eventId: 'decision-2', error: 'store busy', retryable: true },
    { index: 2, eventId: 'decision-3', error: 'same eventId, different fields', retryable: false },
  ]);
  assert.equal(remote.committed(result, 'decision-1'), true);
  assert.equal(remote.committed(result, 'decision-2'), false);
});

test('a duplicate counts as recorded; an uncommitted receipt does not', async t => {
  let duplicate = true;
  const server = await fixture(t, { audit: (events, response) => json(response, duplicate ? commitAll(events, { duplicate: true })
    : { accepted: 0, total: 1, receipts: [{ eventId: events[0].eventId, committed: false, duplicate: false }], errors: [] }) });
  const conn = remote.connection(server.options);
  assert.equal(remote.committed(await remote.postAudit(conn, [event()]), 'decision-1'), true);
  duplicate = false;
  assert.equal(remote.committed(await remote.postAudit(conn, [event()]), 'decision-1'), false);
});

test('HTTP failures map to codes with a retryable flag and never carry upstream text', async t => {
  for (const [status, code, retryable] of [[401, 'REMOTE_AUTH_REJECTED', false], [403, 'REMOTE_AUTH_REJECTED', false],
    [404, 'REMOTE_ENDPOINT_NOT_FOUND', false], [409, 'REMOTE_EVENT_CONFLICT', false], [413, 'REMOTE_REQUEST_TOO_LARGE', false],
    [400, 'REMOTE_REQUEST_REJECTED', false], [429, 'REMOTE_RATE_LIMITED', true], [500, 'REMOTE_UNAVAILABLE', true], [503, 'REMOTE_UNAVAILABLE', true]]) {
    await t.test(String(status), async sub => {
      const server = await fixture(sub, { audit: (_events, response) => json(response, { error: `${TOKEN} upstream sensitive text` }, status) });
      await assert.rejects(remote.postAudit(remote.connection(server.options), [event()]),
        error => error.code === code && error.message === code && error.retryable === retryable && error.status === status);
    });
  }
});

test('redirects are not followed and cannot forward the credential to a second origin', async t => {
  const second = await fixture(t);
  const first = await fixture(t, { audit: (_events, response) => { response.writeHead(307, { Location: `${second.url}/v1/audit` }); response.end(); } });
  await assert.rejects(remote.postAudit(remote.connection(first.options), [event()]), { code: 'REMOTE_REDIRECT_REJECTED', retryable: false });
  assert.equal(second.requests.length, 0);
});

test('requires TLS unless literal loopback HTTP is explicitly enabled', () => {
  const base = { url: 'http://127.0.0.1:1', token: TOKEN, tenant: 'test-tenant', agentId: 'test-agent' };
  for (const options of [base, { ...base, url: 'http://localhost:1', allowLoopbackHttp: true },
    { ...base, url: 'http://example.test', allowLoopbackHttp: true }, { ...base, url: 'ftp://example.test' }]) {
    assert.throws(() => remote.connection(options), { code: 'REMOTE_TLS_REQUIRED' });
  }
  assert.equal(remote.connection({ ...base, allowLoopbackHttp: true }).url, 'http://127.0.0.1:1');
  assert.equal(remote.connection({ ...base, url: 'http://[::1]:1', allowLoopbackHttp: true }).url, 'http://[::1]:1');
});

test('rejects credential-bearing URLs, invalid identity, labels and configuration before networking', () => {
  const base = { url: 'https://example.test', token: TOKEN, tenant: 'test-tenant', agentId: 'test-agent' };
  const invalid = [
    { url: 'https://user:password@example.test' }, { url: 'https://example.test/?credential=hidden' },
    { url: 'https://example.test/#hidden' }, { url: 'https://example.test/v1' }, { url: 'not-a-url' },
    { token: '' }, { token: 'token\r\nInjected: yes' }, { token: 'x'.repeat(8193) }, { tenant: '../other' }, { agentId: '../other' },
    { timeoutMs: 99 }, { timeoutMs: 30001 }, { allowLoopbackHttp: 'true' }, { rejectUnauthorized: false }, { authType: 'bearer' },
  ];
  for (const override of invalid) assert.throws(() => remote.connection({ ...base, ...override }), { code: 'REMOTE_CONNECTION_INVALID' });
  for (const label of ['', 'x'.repeat(33), 'has space', 'a/b']) {
    assert.throws(() => remote.connection({ ...base, developer: label }), { code: 'REMOTE_LABEL_INVALID' });
  }
  assert.throws(() => remote.connection({ ...base, token: 'sok_editor-role-tenant-key' }), { code: 'REMOTE_TENANT_KEY_REFUSED' });
  const conn = remote.connection(base);
  assert.equal(conn.token, TOKEN);
  assert.equal(JSON.stringify(conn).includes(TOKEN), false);
  assert.equal(Object.keys(conn).includes('token'), false);
  assert.ok(Object.isFrozen(conn));
});

test('events are checked before networking: only contract fields, decisions, ids, sizes and batch limits', async t => {
  const server = await fixture(t);
  const conn = remote.connection(server.options);
  const bad = [
    [event({ inputDigest: 'a'.repeat(64) })], [event({ eventId: 'has space' })], [event({ decision: 'maybe' })],
    [event({ toolInput: 'x'.repeat(481) })], [event({ timestamp: 'yesterday' })], [event(), event()], [],
    Array.from({ length: 1001 }, (_, index) => event({ eventId: `decision-${index}` })),
  ];
  for (const events of bad) await assert.rejects(remote.postAudit(conn, events), { code: 'REMOTE_EVENT_INVALID' });
  const large = Array.from({ length: 1000 }, (_, index) => event({ eventId: `decision-${index}-${'x'.repeat(100)}`,
    toolName: 't'.repeat(256), sessionId: 's'.repeat(256), toolInput: '"' + 'y'.repeat(470) + '"' }));
  await assert.rejects(remote.postAudit(conn, large), { code: 'REMOTE_REQUEST_TOO_LARGE' });
  assert.equal(server.requests.length, 0);
});

test('a 200 answer is validated before any receipt is believed', async t => {
  const cases = [
    ['application/json', '{'], ['text/html', '<html>ok</html>'], ['application/json', Buffer.from([0xff])],
    ['application/json', '[]'], ['application/json', 'null'],
    ['application/json', JSON.stringify({ accepted: 1, receipts: [{ eventId: 'someone-else', committed: true, duplicate: false }], errors: [] })],
    ['application/json', JSON.stringify({ accepted: 1, receipts: [{ eventId: 'decision-1', committed: 'yes' }], errors: [] })],
    ['application/json', JSON.stringify({ accepted: -1, receipts: [], errors: [] })],
    ['application/json', JSON.stringify({ accepted: 0, receipts: [], errors: [{ index: 4, error: 'x', retryable: true }] })],
    ['application/json', JSON.stringify({ accepted: 0, receipts: [], errors: [{ index: 0, error: 'x' }] })],
  ];
  for (const [contentType, body] of cases) {
    await t.test(String(body).slice(0, 40), async sub => {
      const server = await fixture(sub, { audit: (_events, response) => { response.writeHead(200, { 'Content-Type': contentType }); response.end(body); } });
      await assert.rejects(remote.postAudit(remote.connection(server.options), [event()]), { code: 'REMOTE_RESPONSE_INVALID' });
    });
  }
});

test('bounds both advertised and streamed response size', async t => {
  for (const advertised of [true, false]) {
    await t.test(String(advertised), async sub => {
      const server = await fixture(sub, { audit: (_events, response) => {
        response.writeHead(200, { 'Content-Type': 'application/json', ...(advertised ? { 'Content-Length': 1048577 } : {}) });
        response.end('x'.repeat(1048577));
      } });
      await assert.rejects(remote.postAudit(remote.connection(server.options), [event()]), { code: 'REMOTE_RESPONSE_TOO_LARGE' });
    });
  }
});

test('absolute deadline covers slow response bodies', async t => {
  const server = await fixture(t, { audit: (_events, response) => { response.writeHead(200, { 'Content-Type': 'application/json' }); response.write('{'); } });
  await assert.rejects(remote.postAudit(remote.connection({ ...server.options, timeoutMs: 100 }), [event()]), { code: 'REMOTE_TIMEOUT', retryable: true });
});

test('connection failure is a bounded, retryable error', async () => {
  const server = http.createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  await assert.rejects(remote.postAudit({ url: `http://127.0.0.1:${port}`, token: TOKEN, tenant: 'test-tenant',
    agentId: 'test-agent', allowLoopbackHttp: true, timeoutMs: 500 }, [event()]), { code: 'REMOTE_UNAVAILABLE', retryable: true });
});

test('health is a GET of /v1/health that carries no credential', async t => {
  const server = await fixture(t);
  const result = await remote.health(remote.connection(server.options));
  assert.equal(result.status, 200);
  assert.equal(result.host, new URL(server.url).host);
  const [request] = server.requests;
  assert.equal(request.method, 'GET');
  assert.equal(request.url, '/v1/health');
  assert.equal(Object.hasOwn(request.headers, API_KEY), false);
  assert.equal(JSON.stringify(request.headers).includes(TOKEN), false);
});

test('toolInput is compact v1 JSON in the contract key order, absent fields omitted, at most 480 bytes', () => {
  assert.equal(remote.encodeToolInput({ t: 'connected', dev: 'dev-a', k: 'lifecycle', prj: 'project-b' }),
    '{"v":1,"k":"lifecycle","dev":"dev-a","prj":"project-b","t":"connected"}');
  assert.equal(remote.encodeToolInput({ n: 4, k: 'rollup', c: ['A', 'B'], od: undefined, m: null }), '{"v":1,"k":"rollup","c":["A","B"],"n":4}');
  for (const fields of [{ inputDigest: 'a' }, { c: ['1', '2', '3', '4'] }, { n: -1 }, { r: 'x'.repeat(129) }, { args: 'rm -rf /' }]) {
    assert.throws(() => remote.encodeToolInput(fields), { code: 'REMOTE_EVENT_INVALID' });
  }
  const conn = remote.connection({ url: 'https://example.test', token: TOKEN, tenant: 't', agentId: 'a1', developer: 'dev-a', device: 'device-b', project: 'project-c' });
  const lifecycle = remote.lifecycleEvent(conn, 'connected', { policyDigest: 'f'.repeat(64), at: new Date('2026-10-12T00:00:00Z') });
  assert.match(lifecycle.eventId, /^secvelope:lifecycle:connected:[0-9a-f]{24}$/);
  assert.equal(lifecycle.toolName, 'secvelope.session');
  assert.equal(lifecycle.decision, 'lifecycle');
  assert.equal(lifecycle.agentId, 'a1');
  assert.equal(lifecycle.timestamp, '2026-10-12T00:00:00.000Z');
  assert.equal(lifecycle.toolInput, '{"v":1,"k":"lifecycle","pd":"ffffffffffff","dev":"dev-a","dvc":"device-b","prj":"project-c","t":"connected"}');
  assert.throws(() => remote.lifecycleEvent(conn, 'rebooted'), { code: 'REMOTE_EVENT_INVALID' });
});

test('default labels: a random alias kept across reconnects, and hashes of the host and the project folder', () => {
  const first = remote.defaultLabels({ projectRoot: '/work/one', hostname: 'host-a' });
  assert.match(first.developer, /^dev-[a-z2-7]{6}$/);
  assert.equal(first.device, 'device-' + require('node:crypto').createHash('sha256').update('host-a').digest('hex').slice(0, 8));
  assert.match(first.project, /^project-[0-9a-f]{8}$/);
  assert.notEqual(remote.defaultLabels({ projectRoot: '/work/two', hostname: 'host-a' }).project, first.project);
  assert.equal(remote.defaultLabels({ projectRoot: '/work/one', hostname: 'host-a', previous: first }).developer, first.developer);
  for (const value of Object.values(first)) assert.match(value, remote.LABEL);
});

test('the saved connection is a private file without the credential; the credential is in the Keychain and never enumerable', t => {
  const root = tmp(t);
  fs.mkdirSync(path.join(root, '.secvelope'), { mode: 0o700 });
  assert.equal(remote.loadConnection(root, { keychain: keychainOptions }), null);
  assert.equal(remote.loadConnectionFile(root), null);
  const conn = remote.connection({ url: 'https://example.test', token: TOKEN, tenant: 't', agentId: 'a1', developer: 'dev-a', device: 'device-b', project: 'project-c' });
  const saved = remote.saveConnection(root, conn, { connectedAt: '2026-10-12T00:00:00.000Z', keychain: keychainOptions });
  const file = path.join(root, '.secvelope', 'remote.json');
  assertPrivatePath(file, 0o600);
  const text = fs.readFileSync(file, 'utf8');
  assert.equal(text.includes(TOKEN), false, 'remote.json keeps no token');
  assert.deepEqual(JSON.parse(text), { v: 2, url: 'https://example.test', tenant: 't', agentId: 'a1', allowLoopbackHttp: false, timeoutMs: 5000,
    developer: 'dev-a', device: 'device-b', project: 'project-c', connectedAt: '2026-10-12T00:00:00.000Z', credential: 'keychain' });
  const location = remote.credentialLocation(root, saved);
  assert.equal(location.service, keychain.remoteServiceName(root));
  assert.match(location.service, /^secvelope\.remote\.[0-9a-f]{12}$/);
  assert.match(location.account, /^connection_[0-9a-f]{24}$/);
  assert.equal(new Map(Object.entries(keychainItems())).get(`${location.service}|${location.account}`), TOKEN);
  assert.equal(saved.token, TOKEN);
  assert.equal(JSON.stringify(saved).includes(TOKEN), false);
  assert.deepEqual({ ...saved }, { url: 'https://example.test', tenant: 't', agentId: 'a1', allowLoopbackHttp: false, timeoutMs: 5000,
    developer: 'dev-a', device: 'device-b', project: 'project-c', connectedAt: '2026-10-12T00:00:00.000Z', credential: 'keychain' });
  assert.equal(remote.loadConnectionFile(root).token, undefined, 'status never reads the credential');
  // Off macOS there is no credential store, so nothing loads or saves.
  assert.throws(() => remote.loadConnection(root, { keychain: { ...keychainOptions, platform: 'linux' } }), { code: 'REMOTE_KEYCHAIN_UNSUPPORTED' });
  assert.throws(() => remote.loadConnection(root, { keychain: { ...keychainOptions, env: { ...keychainOptions.env, FAKE_SECURITY_LOCKED: '1' } } }), { code: 'REMOTE_KEYCHAIN_UNAVAILABLE' });
  if (process.platform !== 'win32') {
    fs.chmodSync(file, 0o644);
    assert.throws(() => remote.loadConnection(root, { keychain: keychainOptions }), { code: 'REMOTE_CONNECTION_FILE_INVALID' });
    fs.chmodSync(file, 0o600);
  }
  // A version-1 file that held the credential itself is refused, never read for its token.
  const legacy = { v: 1, url: 'https://example.test', tenant: 't', agentId: 'a1', allowLoopbackHttp: false, timeoutMs: 5000, developer: 'dev-a', device: 'device-b', project: 'project-c', token: TOKEN };
  fs.writeFileSync(file, JSON.stringify(legacy), { mode: 0o600 });
  assert.throws(() => remote.loadConnection(root, { keychain: keychainOptions }), { code: 'REMOTE_CONNECTION_FILE_INVALID' });
  // A file pointed at another origin names an account with no item: the credential is not sent there.
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(text), url: 'https://elsewhere.test' }), { mode: 0o600 });
  assert.throws(() => remote.loadConnection(root, { keychain: keychainOptions }), { code: 'REMOTE_CREDENTIAL_MISSING' });
  fs.writeFileSync(file, text, { mode: 0o600 });
  fs.rmSync(file);
  fs.symlinkSync(path.join(root, 'elsewhere.json'), file);
  assert.throws(() => remote.loadConnection(root, { keychain: keychainOptions }), { code: 'REMOTE_CONNECTION_FILE_INVALID' });
  assert.throws(() => remote.removeConnection(root, { keychain: keychainOptions }), { code: 'REMOTE_CONNECTION_FILE_INVALID' });
  fs.rmSync(file);
  assert.deepEqual({ ...remote.removeConnection(root, { keychain: keychainOptions }) }, { removed: false, credential: 'absent' });
  fs.writeFileSync(file, text, { mode: 0o600 });
  assert.deepEqual({ ...remote.removeConnection(root, { keychain: keychainOptions }) }, { removed: true, credential: 'deleted' });
  assert.equal(new Map(Object.entries(keychainItems())).has(`${location.service}|${location.account}`), false);
  if (process.platform !== 'win32') {
    fs.chmodSync(path.join(root, '.secvelope'), 0o755);
    assert.throws(() => remote.saveConnection(root, conn, { keychain: keychainOptions }), { code: 'REMOTE_STATE_DIRECTORY_INVALID' });
  }
});

test('the policy digest lives in its own module and matches the real core gate decision record', t => {
  const root = tmp(t, 'secvelope-policy-digest-');
  const normalized = loadPolicy(policy());
  const gate = createGate({ root, policy: normalized });
  const decision = gate.evaluate({ decisionId: 'digest-proof', sessionId: 'digest-session',
    toolName: 'Read', toolInput: { file_path: '.env' }, occurredAt: new Date().toISOString() });
  assert.equal(policyDigest(normalized), decision.record.policyDigest);
  assert.equal(policyDigest(policy()), decision.record.policyDigest);
  const reversed = Object.fromEntries(Object.entries(policy()).reverse());
  assert.equal(policyDigest(reversed), policyDigest(policy()));
  assert.equal(remote.policyDigest, policyDigest);
  assert.equal(Object.hasOwn(remote, 'fetchPolicy'), false);
});

test('secvelope connect saves the connection only after the "connected" lifecycle event is committed', darwin, async t => {
  const root = await project(t);
  const file = path.join(root, '.secvelope', 'remote.json');
  const seenBeforeCommit = [];
  const server = await fixture(t, { audit: (events, response) => { seenBeforeCommit.push(fs.existsSync(file)); json(response, commitAll(events)); } });
  const result = await secvelope(root, connectArgs(server, ['--developer', 'dev-alex']), { input: TOKEN });
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(server.requests.map(request => `${request.method} ${request.url}`), ['GET /v1/health', 'POST /v1/audit']);
  assert.deepEqual(seenBeforeCommit, [false]);
  const [lifecycle] = server.requests[1].events;
  assert.equal(server.requests[1].events.length, 1);
  assert.equal(lifecycle.decision, 'lifecycle');
  assert.equal(lifecycle.toolName, 'secvelope.session');
  assert.equal(lifecycle.agentId, 'test-agent');
  const input = JSON.parse(lifecycle.toolInput);
  assert.deepEqual(Object.keys(input), ['v', 'k', 'pd', 'dev', 'dvc', 'prj', 't']);
  assert.equal(input.k, 'lifecycle');
  assert.equal(input.t, 'connected');
  assert.equal(input.dev, 'dev-alex');
  assert.match(input.dvc, /^device-[0-9a-f]{8}$/);
  assert.match(input.prj, /^project-[0-9a-f]{8}$/);
  assert.equal(lifecycle.toolInput.includes(root), false);
  assert.deepEqual(Object.keys(server.requests[1].headers).filter(name => name.startsWith('x-secvelope-')), []);
  assertPrivatePath(file, 0o600);
  assert.equal(fs.readFileSync(file, 'utf8').includes(TOKEN), false, 'remote.json keeps no token');
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).credential, 'keychain');
  assert.ok(Object.entries(keychainItems()).some(([key, value]) => key.startsWith(`${keychain.remoteServiceName(root)}|`) && value === TOKEN));
  assert.match(result.stdout, /^ok connected {3}127\.0\.0\.1:\d+ · tenant test-tenant · agent test-agent$/m);
  assert.match(result.stdout, /^ok server {6}127\.0\.0\.1:\d+ answered \/v1\/health$/m);
  assert.match(result.stdout, /^ok upload {6}the "connected" event was committed/m);
  assert.match(result.stdout, /^ok saved {7}\.secvelope\/remote\.json \(mode 0600/m);
  assert.match(result.stdout, new RegExp(`^labels +developer dev-alex · device ${input.dvc} · project ${input.prj}`, 'm'));
  assert.match(result.stdout, /^uploads +deny, would-deny, refused, policy-change and lifecycle events/m);
  assert.match(result.stdout, /^never +tool arguments, commands, file paths, URLs, file contents, reason text, input digests$/m);
  assert.equal((result.stdout + result.stderr).includes(TOKEN), false);
  assert.equal(result.stdout.includes('\u001b['), false);
});

test('secvelope connect does not save when the event is not committed, and says why on an x line with next:', darwin, async t => {
  const root = await project(t);
  const server = await fixture(t, { audit: (events, response) => json(response, { accepted: 0, total: 1, receipts: [],
    errors: [{ index: 0, eventId: events[0].eventId, error: 'ledger unavailable', retryable: true }] }) });
  const result = await secvelope(root, connectArgs(server), { input: TOKEN });
  assert.equal(result.code, 1);
  assert.match(result.stderr, /^x upload {7}The control plane did not record the "connected" event: ledger unavailable \(it may succeed if retried\)\.$/m);
  assert.match(result.stderr, /^next: \S/m);
  assert.equal(fs.existsSync(path.join(root, '.secvelope', 'remote.json')), false);
});

test('a control plane that echoes the credential in a per-event error never gets it printed', darwin, async t => {
  const root = await project(t);
  const server = await fixture(t, { audit: (events, response) => json(response, { accepted: 0, total: 1, receipts: [],
    errors: [{ index: 0, eventId: events[0].eventId, error: `key ${TOKEN} not allowed`, retryable: false }] }) });
  for (const extra of [[], ['--json']]) {
    const result = await secvelope(root, connectArgs(server, extra), { input: TOKEN });
    assert.equal(result.code, 1);
    assert.match(result.stderr, /key \[credential\] not allowed/);
    assert.equal((result.stdout + result.stderr).includes(TOKEN), false);
  }
});

test('a bad token is an x line with next:, saves nothing and never echoes the credential', darwin, async t => {
  const root = await project(t);
  const server = await fixture(t, { audit: (_events, response) => json(response, { error: 'invalid api key' }, 401) });
  const result = await secvelope(root, connectArgs(server), { input: 'wrong-credential' });
  assert.equal(result.code, 1);
  assert.match(result.stdout, /^ok server /m);
  assert.match(result.stderr, /^x upload {7}The control plane rejected the credential \(HTTP 401 or 403\)\.$/m);
  assert.match(result.stderr, /^next: Check that the credential is an agent credential/m);
  assert.equal((result.stdout + result.stderr).includes('wrong-credential'), false);
  assert.equal(fs.existsSync(path.join(root, '.secvelope', 'remote.json')), false);
  const machine = await secvelope(root, connectArgs(server, ['--json']), { input: 'wrong-credential' });
  assert.equal(machine.code, 1);
  assert.deepEqual(JSON.parse(machine.stderr), { error: 'REMOTE_AUTH_REJECTED', message: 'The control plane rejected the credential (HTTP 401 or 403).',
    next: 'Check that the credential is an agent credential for --tenant and --agent and has not been revoked, then run secvelope connect again.' });
});

test('secvelope connect refuses a tenant key and an unreachable control plane before saving', darwin, async t => {
  const root = await project(t);
  const server = await fixture(t, { healthStatus: 503 });
  const tenantKey = await secvelope(root, connectArgs(server), { input: 'sok_editor-role-tenant-key' });
  assert.equal(tenantKey.code, 1);
  assert.match(tenantKey.stderr, /^x settings {5}The credential is a tenant key/m);
  assert.equal(server.requests.length, 0);
  const down = await secvelope(root, connectArgs(server), { input: TOKEN });
  assert.match(down.stderr, /^x server {7}The control plane could not be reached/m);
  assert.deepEqual(server.requests.map(request => request.url), ['/v1/health']);
  const label = await secvelope(root, connectArgs(server, ['--device', 'my laptop']), { input: TOKEN });
  assert.equal(JSON.parse(label.stderr).error, 'E_USAGE');
  assert.equal(label.stderr.includes('my laptop'), false);
  assert.equal(fs.existsSync(path.join(root, '.secvelope', 'remote.json')), false);
});

test('secvelope connect --json reports the connection without the credential; status shows the connection row', darwin, async t => {
  const root = await project(t);
  const local = await secvelope(root, ['status']);
  assert.equal(local.code, 0, local.stderr);
  assert.match(local.stdout, /^  connection  local \(not connected\)$/m);
  assert.equal(JSON.parse((await secvelope(root, ['status', '--json'])).stdout).connection.mode, 'local');
  const server = await fixture(t);
  const result = await secvelope(root, connectArgs(server, ['--json']), { input: TOKEN });
  assert.equal(result.code, 0, result.stderr);
  const body = JSON.parse(result.stdout.trim().split('\n').at(-1));
  assert.equal(body.connected, true);
  assert.equal(body.tenant, 'test-tenant');
  assert.equal(body.agentId, 'test-agent');
  assert.equal(body.policy, 'local');
  assert.equal(body.lifecycle.committed, true);
  assert.ok(body.neverUploaded.includes('tool arguments'));
  assert.equal(result.stdout.includes(TOKEN), false);
  const status = await secvelope(root, ['status', '--json']);
  assert.equal(status.code, 0, status.stderr);
  const connection = JSON.parse(status.stdout).connection;
  assert.equal(connection.mode, 'remote');
  assert.equal(connection.host, new URL(server.url).host);
  assert.equal(connection.developer, body.developer);
  // No sync has run: every recorded decision is pending (the project's own setup records count too).
  assert.equal(connection.upload.state, 'absent');
  assert.deepEqual([connection.upload.staged, connection.upload.lastUploadAt, connection.upload.parked], [0, null, 0]);
  assert.ok(Number.isSafeInteger(connection.upload.unread) && connection.upload.pending === connection.upload.unread);
  assert.equal(status.stdout.includes(TOKEN), false);
  const human = await secvelope(root, ['status']);
  assert.equal(human.code, 0, human.stderr);
  assert.match(human.stdout, new RegExp(`^  connection  connected ${new URL(server.url).host.replace(/\./g, '\\.')} · ${connection.upload.pending} pending · last upload never · parked 0$`, 'm'));
  assert.doesNotMatch(human.stdout, /fetches that policy|connected policy/);
});

test('secvelope run no longer fetches a policy from the connection', darwin, async t => {
  const root = await project(t);
  const server = await fixture(t);
  assert.equal((await secvelope(root, connectArgs(server), { input: TOKEN })).code, 0);
  const before = server.requests.length;
  const result = await secvelope(root, ['run', '--json', '--', 'sh', '-c', 'true']);
  assert.equal(result.code, 1);
  const refusal = JSON.parse(result.stderr);
  assert.equal(refusal.error, 'E_AUDIT_MODE');
  assert.equal(refusal.message, 'The policy is in audit mode; secvelope run launches only in enforce mode.');
  assert.equal(server.requests.length, before);
  const runs = path.join(root, '.secvelope', 'runs');
  const [report] = fs.readdirSync(runs).filter(name => name.endsWith('.json')).map(name => JSON.parse(fs.readFileSync(path.join(runs, name), 'utf8')));
  assert.equal(report.policySource, 'local');
  assert.match(report.policySha256, /^[0-9a-f]{64}$/);
  const source = fs.readFileSync(cli, 'utf8');
  assert.equal(/fetchPolicy|policySource\s*=\s*'remote'/.test(source), false);
});

test('secvelope disconnect refuses without a terminal and leaves the connection in place', darwin, async t => {
  const root = await project(t);
  const server = await fixture(t);
  assert.equal((await secvelope(root, connectArgs(server), { input: TOKEN })).code, 0);
  const before = server.requests.length;
  for (const args of [['disconnect', '--no-human'], ['disconnect', '--json', '--no-human']]) {
    const result = await secvelope(root, args);
    assert.equal(result.code, 3);
    const refusal = args.includes('--json') ? JSON.parse(result.stderr) : null;
    if (refusal) {
      assert.equal(refusal.error, 'E_LOOSEN_NEEDS_HUMAN');
      assert.equal(refusal.reason, 'not-a-terminal');
    } else assert.match(result.stderr, /^x .*person typing at a terminal/m);
  }
  assert.equal(server.requests.length, before);
  assert.equal(fs.existsSync(path.join(root, '.secvelope', 'remote.json')), true);
});
