// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { stageKernelArtifacts } = require('../scripts/stage-kernel-artifacts.js');

const sha = data => crypto.createHash('sha256').update(data).digest('hex');
const NAMES = ['landlock', 'uds-loopback-bridge'], ARCHES = ['linux-arm64', 'linux-x64'];

// Synthetic fixture: a fake package folder with pinned sources and a manifest, plus a matching artifact folder.
function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'stage-artifacts-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const cli = path.join(root, 'cli'), artifacts = path.join(root, 'artifacts');
  fs.mkdirSync(path.join(cli, 'native'), { recursive: true });
  fs.mkdirSync(path.join(cli, 'lib'));
  fs.mkdirSync(path.join(artifacts, 'bin'), { recursive: true });
  const sources = { 'landlock.c': 'FIXTURE-LAUNCHER', 'seccomp_filter.h': 'FIXTURE-FILTER', 'uds-loopback-bridge.c': 'FIXTURE-BRIDGE' };
  for (const [name, text] of Object.entries(sources)) fs.writeFileSync(path.join(cli, 'native', name), text);
  fs.writeFileSync(path.join(cli, 'lib', 'seccomp-profile.json'), '{"fixture":true}');
  const sourceMap = new Map(Object.entries(sources));
  const line = name => `${sha(sourceMap.get(name))}  ${name}\n`;
  const manifest = { version: 1, sourceSha256: sha(line('landlock.c') + line('seccomp_filter.h')),
    seccompProfileSha256: sha('{"fixture":true}'), binaries: {}, bridge: { sourceSha256: sha(line('uds-loopback-bridge.c')), binaries: {} } };
  const landlockEntries = new Map(), bridgeEntries = new Map();
  for (const name of NAMES) for (const arch of ARCHES) {
    const bytes = Buffer.from(`FIXTURE-${name}-${arch}`), rel = `bin/${name}-${arch}`;
    fs.writeFileSync(path.join(artifacts, rel), bytes);
    (name === 'landlock' ? landlockEntries : bridgeEntries).set(arch, { path: rel, sha256: sha(bytes), size: bytes.length });
  }
  manifest.binaries = Object.fromEntries(landlockEntries);
  manifest.bridge.binaries = Object.fromEntries(bridgeEntries);
  const manifestText = JSON.stringify(manifest, null, 2) + '\n';
  fs.writeFileSync(path.join(cli, 'native', 'manifest.json'), manifestText);
  return { cli, artifacts, manifestText, manifest };
}
const snapshot = cli => fs.existsSync(path.join(cli, 'native', 'bin')) ? fs.readdirSync(path.join(cli, 'native', 'bin')).sort() : null;

test('STAGE-1: valid artifacts are staged, repeated staging is a no-op, and the manifest is untouched', t => {
  const { cli, artifacts, manifestText } = fixture(t);
  const first = stageKernelArtifacts(artifacts, { cliDir: cli });
  assert.equal(first.staged.length, 4);
  assert.equal(snapshot(cli).length, 4);
  assert.equal(fs.statSync(path.join(cli, 'native', 'bin', 'landlock-linux-x64')).mode & 0o777, 0o755);
  assert.deepEqual(stageKernelArtifacts(artifacts, { cliDir: cli }), { staged: [], unchanged: 4 });
  assert.equal(fs.readFileSync(path.join(cli, 'native', 'manifest.json'), 'utf8'), manifestText);
});

test('STAGE-2: a digest, size or missing-file mismatch writes nothing', t => {
  for (const mutate of [
    (a) => fs.writeFileSync(path.join(a, 'bin', 'landlock-linux-x64'), 'FIXTURE-landlock-linux-X64'),
    (a) => fs.writeFileSync(path.join(a, 'bin', 'uds-loopback-bridge-linux-arm64'), 'short'),
    (a) => fs.rmSync(path.join(a, 'bin', 'uds-loopback-bridge-linux-x64')),
  ]) {
    const { cli, artifacts } = fixture(t);
    mutate(artifacts);
    assert.throws(() => stageKernelArtifacts(artifacts, { cliDir: cli }), /stage-kernel-artifacts/);
    assert.equal(snapshot(cli), null);
  }
});

test('STAGE-3: sources or profile that differ from the manifest are refused', t => {
  const a = fixture(t);
  fs.writeFileSync(path.join(a.cli, 'native', 'landlock.c'), 'CHANGED');
  assert.throws(() => stageKernelArtifacts(a.artifacts, { cliDir: a.cli }), /differ from the pinned manifest/);
  const b = fixture(t);
  fs.writeFileSync(path.join(b.cli, 'native', 'uds-loopback-bridge.c'), 'CHANGED');
  assert.throws(() => stageKernelArtifacts(b.artifacts, { cliDir: b.cli }), /bridge source differs/);
  const c = fixture(t);
  fs.writeFileSync(path.join(c.cli, 'lib', 'seccomp-profile.json'), '{}');
  assert.throws(() => stageKernelArtifacts(c.artifacts, { cliDir: c.cli }), /differ from the pinned manifest/);
  for (const x of [a, b, c]) assert.equal(snapshot(x.cli), null);
});

test('STAGE-4: symlinked artifacts, symlinked artifact directory and traversal paths are refused', t => {
  const a = fixture(t);
  const real = path.join(a.artifacts, 'bin', 'landlock-linux-x64');
  const moved = path.join(a.artifacts, 'moved');
  fs.renameSync(real, moved);
  fs.symlinkSync(moved, real);
  assert.throws(() => stageKernelArtifacts(a.artifacts, { cliDir: a.cli }), /not a regular file/);
  assert.equal(snapshot(a.cli), null);

  const b = fixture(t);
  const link = path.join(path.dirname(b.artifacts), 'artifacts-link');
  fs.symlinkSync(b.artifacts, link);
  assert.throws(() => stageKernelArtifacts(link, { cliDir: b.cli }), /real directory/);

  const c = fixture(t);
  c.manifest.binaries['linux-x64'].path = 'bin/../../escape';
  fs.writeFileSync(path.join(c.cli, 'native', 'manifest.json'), JSON.stringify(c.manifest));
  assert.throws(() => stageKernelArtifacts(c.artifacts, { cliDir: c.cli }), /invalid native manifest entry/);
  assert.equal(snapshot(c.cli), null);
});

test('STAGE-5: a differing file at the destination is never overwritten and nothing else is written', t => {
  const { cli, artifacts } = fixture(t);
  fs.mkdirSync(path.join(cli, 'native', 'bin'));
  const existing = path.join(cli, 'native', 'bin', 'landlock-linux-x64');
  fs.writeFileSync(existing, 'LOCAL-DIFFERENT');
  assert.throws(() => stageKernelArtifacts(artifacts, { cliDir: cli }), /refusing to overwrite/);
  assert.equal(fs.readFileSync(existing, 'utf8'), 'LOCAL-DIFFERENT');
  assert.deepEqual(snapshot(cli), ['landlock-linux-x64']);
});

test('STAGE-6: a symlinked destination bin directory is refused', t => {
  const { cli, artifacts } = fixture(t);
  const elsewhere = path.join(path.dirname(cli), 'elsewhere');
  fs.mkdirSync(elsewhere);
  fs.symlinkSync(elsewhere, path.join(cli, 'native', 'bin'));
  assert.throws(() => stageKernelArtifacts(artifacts, { cliDir: cli }), /not a real directory/);
  assert.deepEqual(fs.readdirSync(elsewhere), []);
});
