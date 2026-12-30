// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const evidence = require('../packages/cli/lib/evidence.cjs');
const standalone = require('../packages/cli/bin/secvelope-verify-standalone.cjs');

const CLI = path.resolve(__dirname, '..', 'packages', 'cli', 'bin', 'secvelope.cjs');
const STANDALONE_BIN = path.resolve(__dirname, '..', 'packages', 'cli', 'bin', 'secvelope-verify-standalone.cjs');

function tmpDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('Item 6: key rotation links continuity chain, signed export & standalone verifier validate across rotations and reject tampering', async t => {
  const project = tmpDir(t, 'secvelope-evidence-');
  await state.initialize(project, { mode: 'enforce', template: 'owasp-baseline' });
  const loaded = await state.loadState(project);

  // Rotate signing keys via secvelope keys rotate
  const rotRes = spawnSync(process.execPath, [CLI, 'keys', 'rotate', '--project', project, '--json'], { encoding: 'utf8' });
  assert.equal(rotRes.status, 0, rotRes.stderr);
  const rotated = JSON.parse(rotRes.stdout);
  assert.equal(rotated.rotated, true);
  assert.equal(rotated.previousGeneration, 1);
  assert.equal(rotated.currentGeneration, 2);
  assert.equal(rotated.continuityLinks, 1);

  // Existing secvelope verify still validates across rotation
  const verifyRes = spawnSync(process.execPath, [CLI, 'verify', '--project', project, '--json'], { encoding: 'utf8' });
  assert.equal(verifyRes.status, 0, verifyRes.stderr);
  assert.equal(JSON.parse(verifyRes.stdout).valid, true);

  // Export signed evidence bundle via secvelope export --signed
  const bundlePath = path.join(project, 'audit-export.json');
  const expRes = spawnSync(process.execPath, [CLI, 'export', '--signed', '--project', project, '--out', bundlePath, '--json'], { encoding: 'utf8' });
  assert.equal(expRes.status, 0, expRes.stderr);
  const expOut = JSON.parse(expRes.stdout);
  assert.equal(expOut.exported, true);
  assert.equal(expOut.signed, true);

  // Verify offline with zero-dependency standalone verifier CLI
  const svRes = spawnSync(process.execPath, [STANDALONE_BIN, bundlePath, '--json'], { encoding: 'utf8' });
  assert.equal(svRes.status, 0, svRes.stderr);
  const svOut = JSON.parse(svRes.stdout);
  assert.equal(svOut.valid, true);
  assert.equal(svOut.continuityLinksVerified, 1);
  assert.ok(svOut.recordsVerified >= 1);

  // Tampering with bundle fails closed in standalone verifier
  const tampered = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
  assert.equal(tampered.schema, 'secvelope.signed-export.v1');
  assert.equal(tampered.manifest.keyContinuity.at(0).schema, 'secvelope.key-continuity.v1');
  assert.equal(standalone.verifySignedExport({ ...tampered, schema: 'ringwall.signed-export.v1' }).error, 'EXPORT_SCHEMA_INVALID');
  tampered.manifest.streamId = 'tampered-stream-id';
  const badRes = standalone.verifySignedExport(tampered);
  assert.equal(badRes.valid, false);
  assert.equal(badRes.error, 'EXPORT_HASH_MISMATCH');
});

test('Item 6: external read-only SECVELOPE_KEY_DIR signs exports without requiring write access to the key directory', async t => {
  const work = tmpDir(t, 'secvelope-keydir-');
  const project = path.join(work, 'proj');
  const keyDir = path.join(work, 'isolated-keys');
  fs.mkdirSync(project, { recursive: true });
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString('utf8');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
  for (const [file, pem, mode] of [
    ['ed25519-private.pem', privPem, 0o400],
    ['ed25519-public.pem', pubPem, 0o444],
  ]) {
    fs.writeFileSync(path.join(keyDir, file), pem, { mode, flag: 'wx' });
  }
  fs.chmodSync(keyDir, 0o555);
  try {
    await state.initialize(project, { mode: 'enforce', template: 'owasp-baseline' });
    const loaded = await state.loadState(project);
    const exported = await evidence.exportSignedEvidence(loaded, { env: { SECVELOPE_KEY_DIR: keyDir } });
    assert.equal(exported.manifest.keySource, 'external-key-dir');

    const verified = standalone.verifySignedExport(exported, { pinnedPublicKeyPem: pubPem });
    assert.equal(verified.valid, true);
    assert.equal(verified.keySource, 'external-key-dir');
  } finally {
    fs.chmodSync(keyDir, 0o700);
  }
});

test('secvelope keys rotate stops the running service so the next check signs with the rotated key', async t => {
  const project = tmpDir(t, 'secvelope-rotate-live-');
  const cli = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  const check = () => spawnSync(process.execPath, [CLI, 'check', '--project', project, '--json'], { encoding: 'utf8', input: '{"tool":"shell","command":"ls"}' });
  t.after(() => { cli('stop', '--project', project, '--json'); });

  assert.equal(cli('init', '--project', project, '--no-hooks', '--json').status, 0);
  const first = check();
  assert.equal(first.status, 0, first.stderr);
  assert.equal(JSON.parse(first.stdout).decision, 'allow');

  const rotated = cli('keys', 'rotate', '--project', project, '--json');
  assert.equal(rotated.status, 0, rotated.stderr);
  const rotation = JSON.parse(rotated.stdout);
  assert.equal(rotation.rotated, true);
  assert.equal(rotation.currentGeneration, rotation.previousGeneration + 1);
  assert.equal(rotation.serviceStopped, true, 'rotation stops the service that cached the previous key');

  // No manual secvelope stop: the next check restarts the service on the rotated key.
  const second = check();
  assert.equal(second.status, 0, second.stdout + second.stderr);
  const decision = JSON.parse(second.stdout);
  assert.equal(decision.decision, 'allow');
  assert.notEqual(decision.code, 'RECEIPT_KEY_INCOHERENT');
  assert.ok(decision.receipt, 'the decision after rotation is signed');

  const verified = cli('verify', '--project', project, '--json');
  assert.equal(verified.status, 0, verified.stderr);
  assert.equal(JSON.parse(verified.stdout).valid, true);

  // Rotating while no service runs is fine and reports that nothing was stopped.
  cli('stop', '--project', project, '--json');
  const idle = JSON.parse(cli('keys', 'rotate', '--project', project, '--json').stdout);
  assert.equal(idle.rotated, true);
  assert.equal(idle.serviceStopped, false);
});
