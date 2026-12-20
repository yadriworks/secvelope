// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const serverSdk = require('../packages/cli/lib/server-sdk.cjs');
const sidecar = require('../packages/cli/lib/sidecar.cjs');
const remote = require('../packages/cli/lib/remote.cjs');

const BASE_POLICY = JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'packages', 'cli', 'lib', 'templates', 'owasp-baseline.json'), 'utf8'));

function tmpDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function httpJson(urlStr, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const bytes = body !== null ? Buffer.from(JSON.stringify(body), 'utf8') : null;
    const req = http.request({
      hostname: parsed.hostname,
      port: parsed.port,
      path: parsed.pathname + parsed.search,
      method,
      headers: {
        ...(bytes ? { 'Content-Type': 'application/json', 'Content-Length': String(bytes.length) } : {}),
        ...headers,
      },
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
    });
    req.on('error', reject);
    if (bytes) req.write(bytes);
    req.end();
  });
}

test('Item 10: server-sdk createServerGate isolates per-tenant policies with zero process spawn and shared FileStore', async t => {
  const work = tmpDir(t, 'ringwall-sdk-');
  const sharedFile = path.join(work, 'shared-state.json');
  const storeReplica1 = serverSdk.createFileStore(sharedFile);
  const storeReplica2 = serverSdk.createFileStore(sharedFile);

  const policyA = structuredClone(BASE_POLICY);
  policyA.mode = 'enforce';
  const policyB = structuredClone(BASE_POLICY);
  policyB.mode = 'audit';

  const gateA = serverSdk.createServerGate({ policy: policyA, root: work, tenantId: 'tenant-a', store: storeReplica1 });
  const gateB = serverSdk.createServerGate({ policy: policyB, root: work, tenantId: 'tenant-b', store: storeReplica2 });

  const resA = await gateA.evaluate({ toolName: 'Read', toolInput: { file_path: path.join(work, '.env') } });
  const resB = await gateB.evaluate({ toolName: 'Read', toolInput: { file_path: path.join(work, '.env') } });

  assert.equal(resA.decision, 'deny');
  assert.equal(resA.code, 'PATH_READDENY');
  assert.equal(resB.decision, 'allow'); // audit mode records would-deny, allows execution

  // Replica 2 sees Replica 1's shared-state stats for tenant-a
  const statsAFromReplica2 = await storeReplica2.stats('tenant-a');
  assert.equal(statsAFromReplica2.total, 1);
  assert.equal(statsAFromReplica2.deny, 1);
});

test('Item 10: long-lived HTTP sidecar serves multi-tenant /evaluate, /stats, /health, and auth', async t => {
  const work = tmpDir(t, 'ringwall-sidecar-');
  const tenantsDir = path.join(work, 'tenants');
  fs.mkdirSync(path.join(tenantsDir, 'acme'), { recursive: true });
  fs.mkdirSync(path.join(tenantsDir, 'beta'), { recursive: true });
  fs.writeFileSync(path.join(tenantsDir, 'acme', 'policy.json'), JSON.stringify(BASE_POLICY));
  const betaPolicy = structuredClone(BASE_POLICY);
  betaPolicy.mode = 'audit';
  fs.writeFileSync(path.join(tenantsDir, 'beta', 'policy.json'), JSON.stringify(betaPolicy));

  const started = await sidecar.startSidecar({ port: 0, tenantsDir, root: work, token: 'sidecar-tok-1' });
  t.after(() => started.close());

  const unauth = await httpJson(`${started.url}/health`);
  assert.equal(unauth.status, 401);

  const authHeaders = { Authorization: 'Bearer sidecar-tok-1' };
  const health = await httpJson(`${started.url}/health`, { headers: authHeaders });
  assert.equal(health.status, 200);
  assert.deepEqual(health.body.tenants, ['acme', 'beta']);

  const evalAcme = await httpJson(`${started.url}/v1/tenants/acme/evaluate`, {
    method: 'POST',
    headers: authHeaders,
    body: { toolName: 'Bash', toolInput: { command: 'rm -rf /' } },
  });
  assert.equal(evalAcme.status, 200);
  assert.equal(evalAcme.body.decision, 'deny');
  assert.equal(evalAcme.body.code, 'BASH_DENY');

  const evalBeta = await httpJson(`${started.url}/v1/tenants/beta/evaluate`, {
    method: 'POST',
    headers: authHeaders,
    // Not "rm -rf /": deleting / reaches ~/.ringwall, which self-protection denies in every mode
    // where the walk of / completes (macOS). A force push is an ordinary would-deny in audit.
    body: { toolName: 'Bash', toolInput: { command: 'git push --force origin main' } },
  });
  assert.equal(evalBeta.status, 200);
  assert.equal(evalBeta.body.decision, 'allow');

  const statsAcme = await httpJson(`${started.url}/v1/tenants/acme/stats`, { headers: authHeaders });
  assert.equal(statsAcme.status, 200);
  assert.equal(statsAcme.body.deny, 1);
});

test('Item 10: Sentinel upload works on Linux via file-backed and env credentials', async t => {
  const project = tmpDir(t, 'ringwall-linux-upload-');
  fs.mkdirSync(path.join(project, '.ringwall'), { recursive: true, mode: 0o700 });

  const uploaded = [];
  const sentinel = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      uploaded.push(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        accepted: body.events.length,
        total: body.events.length,
        receipts: body.events.map(e => ({ eventId: e.eventId, committed: true, duplicate: false })),
        errors: [],
      }));
    });
  });
  await new Promise(resolve => sentinel.listen(0, '127.0.0.1', resolve));
  t.after(() => sentinel.close());

  const url = `http://127.0.0.1:${sentinel.address().port}`;
  const conn = remote.connection({
    url,
    token: 'agt_linux_token_12345',
    tenant: 'acme-prod',
    agentId: 'linux-worker-01',
    allowLoopbackHttp: true,
    developer: 'svc-worker',
    device: 'linux-pod-1',
    project: 'payments-api',
  });

  // Save with file-backed credential store (works on Linux without macOS Keychain)
  const saved = remote.saveConnection(project, conn, { credentialStore: 'file' });
  assert.equal(saved.credential, 'file');

  // Load back on Linux platform explicitly
  const loaded = remote.loadConnection(project, { keychain: { platform: 'linux' } });
  assert.equal(loaded.agentId, 'linux-worker-01');
  assert.equal(loaded.credential, 'file');

  const evt = remote.lifecycleEvent(loaded, 'connected');
  const postRes = await remote.postAudit(loaded, [evt]);
  assert.equal(postRes.accepted, 1);
  assert.equal(uploaded.length, 1);
});

test('sidecar and server-sdk decision records name the tenant, not claude-code', async t => {
  const work = tmpDir(t, 'ringwall-sidecar-agent-');
  const tenantsDir = path.join(work, 'tenants');
  fs.mkdirSync(path.join(tenantsDir, 'acme'), { recursive: true });
  fs.writeFileSync(path.join(tenantsDir, 'acme', 'policy.json'), JSON.stringify(BASE_POLICY));
  const started = await sidecar.startSidecar({ port: 0, tenantsDir, root: work, allowUnauthenticated: true });
  t.after(() => started.close());
  const res = await httpJson(started.url + '/v1/tenants/acme/evaluate', { method: 'POST', headers: { 'content-type': 'application/json' }, body: { toolName: 'Read', toolInput: { file_path: '.env' } } });
  assert.equal(res.body.record.agentId, 'tenant:acme');
  const gate = serverSdk.createServerGate({ policy: BASE_POLICY, root: work, tenantId: 'beta' });
  const direct = await gate.evaluate({ toolName: 'Read', toolInput: { file_path: '.env' } });
  assert.equal(direct.record.agentId, 'tenant:beta');
});

const CLI = path.resolve(__dirname, '..', 'packages', 'cli', 'bin', 'ringwall.cjs');
const { spawn, spawnSync } = require('node:child_process');

function tenantsFixture(t) {
  const work = tmpDir(t, 'ringwall-sidecar-auth-');
  const tenantsDir = path.join(work, 'tenants');
  fs.mkdirSync(path.join(tenantsDir, 'acme'), { recursive: true });
  fs.writeFileSync(path.join(tenantsDir, 'acme', 'policy.json'), JSON.stringify(BASE_POLICY));
  return { work, tenantsDir };
}

test('sidecar: startSidecar refuses to start without a token unless allowUnauthenticated is true', async t => {
  const { work, tenantsDir } = tenantsFixture(t);
  await assert.rejects(sidecar.startSidecar({ port: 0, tenantsDir, root: work }), { code: 'SIDECAR_TOKEN_REQUIRED' });
  await assert.rejects(sidecar.startSidecar({ port: 0, tenantsDir, root: work, token: '   ' }), { code: 'SIDECAR_TOKEN_REQUIRED' });
  await assert.rejects(sidecar.startSidecar({ port: 0, tenantsDir, root: work, token: '', allowUnauthenticated: false }), { code: 'SIDECAR_TOKEN_REQUIRED' });
});

test('sidecar: with a token, missing, wrong and malformed Authorization headers get 401 and the valid Bearer token gets 200', async t => {
  const { work, tenantsDir } = tenantsFixture(t);
  const started = await sidecar.startSidecar({ port: 0, tenantsDir, root: work, token: 'sidecar-secret-token' });
  t.after(() => started.close());
  const evaluate = headers => httpJson(`${started.url}/v1/tenants/acme/evaluate`, {
    method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: { toolName: 'Read', toolInput: { file_path: 'README.md' } },
  });
  for (const headers of [{}, { Authorization: 'Bearer wrong-token' }, { Authorization: 'Bearer sidecar-secret-toke' },
    { Authorization: 'sidecar-secret-token' }, { Authorization: 'Basic sidecar-secret-token' }]) {
    const res = await evaluate(headers);
    assert.equal(res.status, 401, JSON.stringify(headers));
    assert.equal(res.body.error, 'SIDECAR_UNAUTHORIZED');
  }
  assert.equal((await httpJson(`${started.url}/health`)).status, 401, '/health is authenticated too');
  assert.equal((await httpJson(`${started.url}/v1/tenants/acme/stats`)).status, 401);
  const ok = await evaluate({ Authorization: 'Bearer sidecar-secret-token' });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.record.agentId, 'tenant:acme');
  assert.equal((await httpJson(`${started.url}/health`, { headers: { Authorization: 'Bearer sidecar-secret-token' } })).status, 200);
});

test('sidecar: explicit allowUnauthenticated: true still starts an open sidecar for local development', async t => {
  const { work, tenantsDir } = tenantsFixture(t);
  const started = await sidecar.startSidecar({ port: 0, tenantsDir, root: work, allowUnauthenticated: true });
  t.after(() => started.close());
  assert.equal((await httpJson(`${started.url}/health`)).status, 200);
  const res = await httpJson(`${started.url}/v1/tenants/acme/evaluate`, { method: 'POST', body: { toolName: 'Read', toolInput: { file_path: '.env' } } });
  assert.equal(res.status, 200);
  assert.equal(res.body.decision, 'deny');
});

function startCliSidecar(t, args, env) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [CLI, 'sidecar', '--port', '0', ...args, '--json'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill(); resolve({ timeout: true, stdout, stderr }); }, 15000);
    child.stdout.on('data', d => { stdout += d; if (stdout.includes('\n')) { clearTimeout(timer); t.after(() => child.kill()); resolve({ child, stdout, stderr }); } });
    child.stderr.on('data', d => { stderr += d; });
    child.on('exit', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

test('sidecar CLI: refuses to start without a token, accepts RINGWALL_SIDECAR_TOKEN, --token and --allow-unauthenticated', async t => {
  const { tenantsDir } = tenantsFixture(t);
  const base = { ...process.env };
  delete base.RINGWALL_SIDECAR_TOKEN;
  const refused = spawnSync(process.execPath, [CLI, 'sidecar', '--port', '0', '--tenants-dir', tenantsDir, '--json'], { env: base, encoding: 'utf8', timeout: 15000 });
  assert.equal(refused.status, 1, refused.stdout + refused.stderr);
  assert.equal(JSON.parse(refused.stderr.trim().split('\n').at(-1)).error, 'SIDECAR_TOKEN_REQUIRED');

  const withEnv = await startCliSidecar(t, ['--tenants-dir', tenantsDir], { ...base, RINGWALL_SIDECAR_TOKEN: 'cli-env-token' });
  assert.ok(withEnv.child, JSON.stringify(withEnv));
  const url = JSON.parse(withEnv.stdout.trim().split('\n').at(0)).url;
  assert.equal((await httpJson(`${url}/health`)).status, 401);
  assert.equal((await httpJson(`${url}/health`, { headers: { Authorization: 'Bearer cli-env-token' } })).status, 200);

  const withFlag = await startCliSidecar(t, ['--tenants-dir', tenantsDir, '--token', 'cli-flag-token'], base);
  assert.ok(withFlag.child, JSON.stringify(withFlag));
  const flagUrl = JSON.parse(withFlag.stdout.trim().split('\n').at(0)).url;
  assert.equal((await httpJson(`${flagUrl}/health`, { headers: { Authorization: 'Bearer cli-env-token' } })).status, 401);
  assert.equal((await httpJson(`${flagUrl}/health`, { headers: { Authorization: 'Bearer cli-flag-token' } })).status, 200);

  const open = await startCliSidecar(t, ['--tenants-dir', tenantsDir, '--allow-unauthenticated'], base);
  assert.ok(open.child, JSON.stringify(open));
  const openUrl = JSON.parse(open.stdout.trim().split('\n').at(0)).url;
  assert.equal((await httpJson(`${openUrl}/health`)).status, 200);
});
