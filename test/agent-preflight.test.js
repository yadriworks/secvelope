// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { statusView, boundaryPreflight } = require('../packages/cli/lib/human.cjs');

const bin = path.join(__dirname, '..', 'packages', 'cli', 'bin', 'secvelope.cjs');
const root = '/tmp/secvelope-fixture';
const base = { project: root, mode: 'enforce', policyPath: root + '/.secvelope/policy.json', service: 'stopped', address: null,
  connection: { mode: 'local' }, receiptVerification: { scope: 'latest-segment', streamRecordCount: 0, verifiedRecordCount: 0 }, agentHooks: { wired: false, files: [] } };

test('the preflight reports the given platform and arch and scopes each platform without claiming a dedicated guest', () => {
  const mac = boundaryPreflight({ platform: 'darwin', arch: 'arm64' });
  assert.equal(mac.platform, 'darwin');
  assert.equal(mac.arch, 'arm64');
  assert.match(mac.processScope, /shared Colima guest/);
  assert.match(mac.processScope, /no confirmed dedicated guest/);
  assert.match(mac.processScope, /host processes are not confined/);
  const linux = boundaryPreflight({ platform: 'linux', arch: 'x64' });
  assert.match(linux.processScope, /native Linux/);
  assert.match(linux.processScope, /container sharing this host/);
  assert.match(linux.processScope, /no confirmed dedicated guest/);
  const win = boundaryPreflight({ platform: 'win32', arch: 'x64' });
  assert.match(win.processScope, /WSL2/);
  assert.match(win.processScope, /no confirmed dedicated guest/);
  assert.match(boundaryPreflight({ platform: 'plan9', arch: 'x64' }).processScope, /no supported/);
});

test('the preflight keeps routed checks apart from process scope and claims no kernel protection', () => {
  const view = boundaryPreflight({ platform: 'linux', arch: 'x64' });
  assert.match(view.routedChecks, /routed through the Secvelope hook only/);
  assert.ok(view.unverified.some(item => /kernel confinement/.test(item)));
  assert.ok(view.unverified.some(item => /qualified: false/.test(item)));
  assert.match(view.next, /secvelope doctor/);
  assert.doesNotMatch(JSON.stringify(view), /is confined|verified protection/);
});

test('the preflight lists /proc and interactive or dedicated guest support as unverified and gives unsupported hosts a next step', () => {
  for (const platform of ['darwin', 'linux', 'win32', 'plan9']) {
    const view = boundaryPreflight({ platform, arch: 'x64' });
    assert.ok(view.unverified.some(item => /\/proc/.test(item) && /not read/.test(item)), platform);
    assert.ok(view.unverified.some(item => /interactive session/.test(item) && /dedicated guest/.test(item) && /not observed/.test(item)), platform);
    assert.doesNotMatch(JSON.stringify(view), /is confined|verified protection/);
  }
  const unsupported = boundaryPreflight({ platform: 'plan9', arch: 'x64' });
  assert.match(unsupported.next, /no supported secvelope run boundary/);
  assert.match(unsupported.next, /hook-routed checks/);
  assert.match(boundaryPreflight({ platform: 'linux', arch: 'x64' }).next, /may start a probe container/);
});

test('the preflight is JSON-serializable with a stable key order', () => {
  const view = boundaryPreflight({ platform: 'darwin', arch: 'x64' });
  assert.deepEqual(JSON.parse(JSON.stringify(view)), view);
  assert.deepEqual(Object.keys(view), ['platform', 'arch', 'routedChecks', 'processScope', 'unverified', 'next']);
});

test('the status text shows the preflight rows before next, from synthetic state', () => {
  const text = statusView({ ...base, boundaryPreflight: boundaryPreflight({ platform: 'darwin', arch: 'arm64' }) }, { cwd: root, color: false });
  const lines = text.split('\n');
  assert.ok(lines.some(line => line.startsWith('  boundary    darwin/arm64 (offline preflight; nothing launched)')));
  assert.ok(lines.some(line => line.startsWith('  routed      tool calls routed through')));
  assert.ok(lines.some(line => line.startsWith('  process     macOS:')));
  assert.ok(lines.some(line => line.startsWith('  unverified  kernel confinement')));
  assert.ok(lines.some(line => line.startsWith('  safe next   secvelope doctor')));
  assert.ok(lines.at(-1).startsWith('next: '));
  assert.ok(lines.indexOf(lines.find(line => line.startsWith('  tier 2'))) < lines.findIndex(line => line.startsWith('  boundary')));
});

test('without a preflight the status text is unchanged', () => {
  const text = statusView(base, { cwd: root, color: false });
  assert.doesNotMatch(text, /boundary|unverified|safe next/);
});

test('--preflight is a listed status option and takes no value', () => {
  const help = spawnSync(process.execPath, [bin, 'status', '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /--preflight/);
  const valued = spawnSync(process.execPath, [bin, 'status', '--preflight=yes'], { encoding: 'utf8' });
  assert.notEqual(valued.status, 0);
  assert.match(valued.stderr + valued.stdout, /--preflight takes no value/);
  const other = spawnSync(process.execPath, [bin, 'doctor', '--preflight'], { encoding: 'utf8' });
  assert.notEqual(other.status, 0);
  assert.match(other.stderr + other.stdout, /not an option of secvelope doctor/);
});

test('the status CLI exposes offline scope in JSON only when requested', async t => {
  const fs = require('node:fs');
  const os = require('node:os');
  const state = require('../packages/cli/lib/state.cjs');
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'preflight-')));
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  await state.initialize(project, { mode: 'audit', template: 'claude-code' });
  function status(...extra) {
    const result = spawnSync(process.execPath, [bin, 'status', '--json', ...extra],
      { cwd: project, encoding: 'utf8', timeout: 30000 });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  }
  assert.ok(!Object.hasOwn(status(), 'boundaryPreflight'));
  const report = status('--preflight');
  assert.equal(report.kernel, 'not-observed-by-status');
  assert.deepEqual(report.boundaryPreflight, boundaryPreflight({ platform: process.platform, arch: process.arch }));
});
