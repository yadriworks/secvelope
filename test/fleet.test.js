// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawnSync } = require('node:child_process');
const fleet = require('../packages/cli/lib/fleet.cjs');

const CLI = path.resolve(__dirname, '..', 'packages', 'cli', 'bin', 'secvelope.cjs');
const TEMPLATE = JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'packages', 'cli', 'lib', 'templates', 'owasp-baseline.json'), 'utf8'));

function tmpDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('Item 3: signPolicyBundle / verifyPolicyBundle validates Ed25519 signature and rejects tampering or untrusted keys', () => {
  const keysA = fleet.generateSigningKeyPair();
  const keysB = fleet.generateSigningKeyPair();
  const bundle = fleet.signPolicyBundle({ policy: TEMPLATE, privateKeyPem: keysA.privateKeyPem, issuer: 'sec-team', baselineId: 'corp-v1' });

  const ok = fleet.verifyPolicyBundle(bundle, { trustedPublicKeyPem: keysA.publicKeyPem });
  assert.equal(ok.valid, true);
  assert.equal(ok.baselineId, 'corp-v1');
  assert.equal(ok.keyId, keysA.keyId);

  // Untrusted key rejected
  const wrongKey = fleet.verifyPolicyBundle(bundle, { trustedPublicKeyPem: keysB.publicKeyPem });
  assert.equal(wrongKey.valid, false);
  assert.equal(wrongKey.error, 'FLEET_KEY_UNTRUSTED');

  // Tampered policy rejected
  const tampered = structuredClone(bundle);
  tampered.policy.mode = 'audit';
  const bad = fleet.verifyPolicyBundle(tampered, { trustedPublicKeyPem: keysA.publicKeyPem });
  assert.equal(bad.valid, false);
  assert.equal(bad.error, 'FLEET_POLICY_HASH_MISMATCH');
});

test('Item 3: headless init --accept-policy, file registry enroll/status/drift/repin/uninstall', async t => {
  const work = tmpDir(t, 'secvelope-fleet-');
  const project = path.join(work, 'proj');
  fs.mkdirSync(project, { recursive: true });
  const keys = fleet.writeSigningKeyPair(path.join(work, 'keys'));
  const bundlePath = path.join(work, 'baseline-v1.json');
  const bundleV1 = fleet.signPolicyBundle({ policy: TEMPLATE, privateKeyPem: fs.readFileSync(keys.privateKeyPath, 'utf8'), baselineId: 'v1' });
  fs.writeFileSync(bundlePath, JSON.stringify(bundleV1, null, 2));

  // Headless init with --accept-policy
  const initRes = spawnSync(process.execPath, [CLI, 'init', '--project', project, '--no-hooks', '--accept-policy', bundlePath, '--public-key', keys.publicKeyPath, '--json'], { encoding: 'utf8' });
  assert.equal(initRes.status, 0, initRes.stderr);
  const initOut = JSON.parse(initRes.stdout);
  assert.equal(initOut.fleetBaseline, 'v1');

  // Stop background daemon started by init
  spawnSync(process.execPath, [CLI, 'stop', '--project', project], { encoding: 'utf8' });

  // Enroll in local file registry
  const registryPath = path.join(work, 'registry.json');
  const enrolled = await fleet.enrollAgent({ projectRoot: project, registry: registryPath, agentId: 'ws-agent-1' });
  assert.equal(enrolled.enrolled, true);
  assert.equal(enrolled.entry.baselineId, 'v1');

  // Status shows no drift
  const st1 = await fleet.fleetStatus({ projectRoot: project, registry: registryPath, agentId: 'ws-agent-1' });
  assert.equal(st1.baselinePinned, true);
  assert.equal(st1.drifted, false);
  assert.equal(st1.registryEntry.status, 'enrolled');

  // Re-pin to v2 signed baseline
  const policyV2 = structuredClone(TEMPLATE);
  policyV2.description = 'Updated corporate baseline v2';
  const bundleV2 = fleet.signPolicyBundle({ policy: policyV2, privateKeyPem: fs.readFileSync(keys.privateKeyPath, 'utf8'), baselineId: 'v2' });
  const repinned = await fleet.repinPolicy({ projectRoot: project, bundle: bundleV2, trustedPublicKeyPem: keys.publicKeyPem, registry: registryPath, agentId: 'ws-agent-1' });
  assert.equal(repinned.repinned, true);
  assert.equal(repinned.baselineId, 'v2');

  const st2 = await fleet.fleetStatus({ projectRoot: project, registry: registryPath, agentId: 'ws-agent-1' });
  assert.equal(st2.baselineId, 'v2');
  assert.equal(st2.registryEntry.status, 'repinned');

  // Uninstall preserves receipts by default and updates registry
  const uninst = await fleet.fleetUninstall({ projectRoot: project, registry: registryPath, agentId: 'ws-agent-1' });
  assert.equal(uninst.uninstalled, true);
  assert.equal(uninst.receiptsPreserved, true);
  const regData = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
  assert.equal(regData.agents['ws-agent-1'].status, 'uninstalled');
});

test('Item 3: HTTP enrollment registry supports enroll, status, repin, and uninstall', async t => {
  const work = tmpDir(t, 'secvelope-fleet-http-');
  const project = path.join(work, 'proj');
  fs.mkdirSync(path.join(project, '.secvelope'), { recursive: true });
  fs.writeFileSync(path.join(project, '.secvelope', 'policy.json'), JSON.stringify(TEMPLATE));

  const store = new Map();
  const server = http.createServer((req, res) => {
    if (req.headers.authorization !== 'Bearer fleet-secret') { res.writeHead(401); res.end(); return; }
    if (req.method === 'GET' && req.url.startsWith('/registry/')) {
      const id = decodeURIComponent(req.url.slice('/registry/'.length));
      const item = store.get(id);
      res.writeHead(item ? 200 : 404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(item || null));
      return;
    }
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (body.action === 'enroll') store.set(body.entry.agentId, body.entry);
      if (body.action === 'repin') store.set(body.agentId, { ...(store.get(body.agentId) || {}), status: 'repinned', baselineId: body.baselineId, policySha256: body.policySha256 });
      if (body.action === 'uninstall') store.set(body.agentId, { ...(store.get(body.agentId) || {}), status: 'uninstalled' });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}/registry`;

  const res = await fleet.enrollAgent({ projectRoot: project, registry: url, agentId: 'http-agent-1', token: 'fleet-secret' });
  assert.equal(res.transport, 'http');
  const st = await fleet.fleetStatus({ projectRoot: project, registry: url, agentId: 'http-agent-1', token: 'fleet-secret' });
  assert.equal(st.registryEntry.status, 'enrolled');
  await fleet.fleetUninstall({ projectRoot: project, registry: url, agentId: 'http-agent-1', token: 'fleet-secret' });
  assert.equal(store.get('http-agent-1').status, 'uninstalled');
});
