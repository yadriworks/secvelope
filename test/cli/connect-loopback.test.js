// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('../private-path');
// W2.12 acceptance: secvelope connect, status, the SessionStart heartbeat and secvelope sync against a real
// Sentinel API on loopback (engine/api/server.js run as a plain Node process: local storage in a temporary
// folder, a test agent key, test JWT and hash-chain secrets, bound to 127.0.0.1; no containers).
//
// The Sentinel checkout is named by SECVELOPE_SENTINEL_DIR (a folder holding engine/api/server.js with its
// dependencies installed). Without one the test is skipped with that diagnostic; nothing here reaches
// any other host. The Keychain is a fake security tool on PATH (test/helpers/connect-fixture.cjs).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const http = require('node:http');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { tmp, fakeKeychain, secvelope, project, connectionFile } = require('../helpers/connect-fixture.cjs');
const keychain = require('../../packages/cli/lib/mcp-keychain.cjs');

const SENTINEL = process.env.SECVELOPE_SENTINEL_DIR || '';
const SERVER = SENTINEL ? path.join(SENTINEL, 'engine', 'api', 'server.js') : '';
const VIEWER_SCRIPT = SENTINEL ? path.join(SENTINEL, 'scripts', 'secvelope-pilot-viewer-token.js') : '';
const KEY = 'loopback-agent-key-0123456789abcdef';
const TENANT = 'T';
const AGENT = 'dev-a';
const SECRETS = { SOE_JWT_SECRET: 'loopback-jwt-secret-0123456789abcdef0123456789abcdef', SOE_HASH_CHAIN_SECRET: 'loopback-chain-secret-0123456789abcdef0123' };

function skipReason() {
  if (process.platform !== 'darwin') return 'secvelope connect keeps the credential in the macOS Keychain; this suite runs on macOS only';
  if (!SENTINEL) return 'set SECVELOPE_SENTINEL_DIR to a Sentinel checkout (engine/api/server.js, dependencies installed) to run the loopback acceptance';
  if (!fs.existsSync(SERVER)) return 'SECVELOPE_SENTINEL_DIR holds no engine/api/server.js, so the loopback Sentinel API cannot start';
  if (!fs.existsSync(path.join(SENTINEL, 'node_modules'))) return 'the Sentinel checkout in SECVELOPE_SENTINEL_DIR has no node_modules; install its dependencies first';
  return null;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
  });
}
function request(url, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers: Object.fromEntries(headers instanceof Map ? headers : Object.entries(headers)), timeout: 5000 }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end(body);
  });
}
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

// The Sentinel API as a child process with a clean environment (no SOE_MODE, nothing inherited but PATH).
async function sentinel(t) {
  const dir = tmp(t, 'secvelope-sentinel-');
  const port = await freePort();
  const env = { PATH: process.env.PATH, HOME: dir, NODE_ENV: 'test', SOE_STORAGE: 'local', SOE_STORE_PATH: path.join(dir, 'store'),
    SOE_API_KEY: KEY, SOE_API_KEY_TENANT_ID: TENANT, SOE_BIND_HOST: '127.0.0.1', SOE_API_PORT: String(port), ...SECRETS };
  const child = spawn(process.execPath, [SERVER], { cwd: SENTINEL, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  child.stdout.on('data', data => { log += data; });
  child.stderr.on('data', data => { log += data; });
  t.after(() => { if (child.exitCode === null) child.kill('SIGTERM'); });
  const url = `http://127.0.0.1:${port}`;
  for (let tries = 0; tries < 120; tries += 1) {
    if (child.exitCode !== null) throw new Error(`the loopback Sentinel API exited (${child.exitCode}): ${log.slice(-2000)}`);
    try { if ((await request(`${url}/v1/health`)).status === 200) return { url, port, dir, log: () => log }; } catch { /* not listening yet */ }
    await pause(250);
  }
  throw new Error(`the loopback Sentinel API did not answer /v1/health: ${log.slice(-2000)}`);
}

// The Team activity view as a lead sees it: a viewer token minted by the Sentinel's own script.
async function activity(api) {
  const minted = spawnSync(process.execPath, [VIEWER_SCRIPT, '--tenant', TENANT, '--subject', 'loopback-lead', '--ttl', '10m', '--json'],
    { cwd: SENTINEL, env: { PATH: process.env.PATH, SOE_JWT_SECRET: SECRETS.SOE_JWT_SECRET }, encoding: 'utf8', timeout: 30000 });
  assert.equal(minted.status, 0, minted.stderr);
  const { token } = JSON.parse(minted.stdout);
  const since = new Date(Date.now() - 3600e3).toISOString();
  const read = await request(`${api.url}/v1/secvelope/activity?since=${encodeURIComponent(since)}&limit=500`,
    { headers: new Map([['Authorization', `Bearer ${token}`], [`X-${['S', 'O', 'E'].join('')}-Tenant-Id`, TENANT]]) });
  assert.equal(read.status, 200, read.text);
  return JSON.parse(read.text);
}

const CALLS = [
  { tool: 'read', path: 'src/app.py' },
  { tool: 'read', path: '.env' },
  { tool: 'shell', command: 'sudo rm -rf /', cwd: '.' },
  { tool: 'list', path: 'src' },
  { tool: 'read', path: 'README.md' },
];

test('W2.12: connect over loopback keeps the credential in the Keychain; status reaches 0 pending after 5 calls and the heartbeat', { timeout: 240000, skip: skipReason() || false }, async t => {
  const api = await sentinel(t);
  const kc = fakeKeychain(t);
  const root = await project(t);
  const env = { ...kc.env, TMPDIR: process.env.TMPDIR || '' };

  // printf %s "$KEY" | secvelope connect --url http://127.0.0.1:<port> --tenant T --agent dev-a --allow-loopback-http --token-stdin
  const connected = await secvelope(['connect', '--project', root, '--url', api.url, '--tenant', TENANT, '--agent', AGENT, '--allow-loopback-http', '--token-stdin'],
    { input: KEY, env, human: true });
  assert.equal(connected.code, 0, `${connected.stdout}${connected.stderr}`);
  assert.match(connected.stdout, /^ok connected {3}127\.0\.0\.1:\d+ · tenant T · agent dev-a$/m);
  assert.equal(`${connected.stdout}${connected.stderr}`.includes(KEY), false, 'the credential is never printed');

  // remote.json holds no credential; the Keychain does, under secvelope.remote.<projectHash12>.
  const text = fs.readFileSync(connectionFile(root), 'utf8');
  assert.equal(text.includes(KEY), false, 'remote.json contains no token');
  const saved = JSON.parse(text);
  assert.equal(Object.hasOwn(saved, 'token'), false);
  assert.equal(saved.credential, 'keychain');
  assertPrivatePath(connectionFile(root), 0o600);
  const service = keychain.remoteServiceName(root);
  assert.match(service, /^secvelope\.remote\.[0-9a-f]{12}$/);
  const items = Object.entries(kc.items());
  assert.equal(items.length, 1);
  assert.equal(items[0][0].split('|')[0], service);
  assert.equal(items[0][1], KEY);
  for (const call of kc.calls()) assert.ok(call.argv.every(arg => !arg.includes(KEY)), 'the credential never reaches a command line');

  // Five calls through the gate; status counts them as pending before any upload.
  for (const call of CALLS) {
    const checked = await secvelope(['check', '--project', root], { input: JSON.stringify(call), env });
    assert.ok([0, 2].includes(checked.code), `${checked.stdout}${checked.stderr}`);
  }
  const before = JSON.parse((await secvelope(['status', '--project', root, '--json'], { env })).stdout);
  assert.equal(before.connection.mode, 'remote');
  assert.ok(before.connection.upload.pending >= CALLS.length, JSON.stringify(before.connection.upload));
  assert.equal(JSON.stringify(before).includes(KEY), false);

  // The SessionStart heartbeat starts secvelope sync --quiet detached: the hook itself does not wait for it.
  const session = await secvelope(['gate', '--agent', 'claude', '--project', root, '--event', 'session-start'],
    { input: JSON.stringify({ session_id: 'loopback-session', cwd: root, hook_event_name: 'SessionStart' }), env });
  assert.equal(session.code, 0, session.stderr);
  assert.match(JSON.parse(session.stdout).systemMessage, /^secvelope · tier 1 loaded/);

  // secvelope status shows 0 pending within 60 s.
  const deadline = Date.now() + 60000;
  let status;
  for (;;) {
    status = JSON.parse((await secvelope(['status', '--project', root, '--json'], { env })).stdout);
    if (status.connection.upload.pending === 0 && status.connection.upload.lastUploadAt) break;
    assert.ok(Date.now() < deadline, `still pending after 60 s: ${JSON.stringify(status.connection.upload)}`);
    await pause(1000);
  }
  assert.equal(status.connection.upload.parked, 0);
  const human = await secvelope(['status', '--project', root], { env });
  assert.equal(human.code, 0, human.stderr);
  assert.match(human.stdout, /^ {2}connection {2}connected 127\.0\.0\.1:\d+ · 0 pending · last upload \d+[smhd] ago · parked 0$/m);

  // The lead's view holds the device's lifecycle and decisions, with labels and no argument or path.
  const view = await activity(api);
  const events = view.events.filter(event => event.agentId === AGENT || event.agent === AGENT || event.device === saved.device);
  assert.ok(events.some(event => event.lifecycle === 'connected'), JSON.stringify(view).slice(0, 2000));
  assert.ok(events.some(event => event.decision === 'deny'), 'the denied calls arrived');
  const shown = JSON.stringify(view);
  for (const leak of ['src/app.py', '.env', 'sudo rm', 'README.md', KEY, root]) assert.equal(shown.includes(leak), false, `no ${leak} on the server`);

  // A second sync finds nothing new and stays at 0 pending (exactly once).
  const again = await secvelope(['sync', '--project', root, '--json'], { env });
  assert.equal(again.code, 0, again.stderr);
  const report = JSON.parse(again.stdout);
  assert.equal(report.pending, 0);
  assert.equal(report.committed, 0);
});
