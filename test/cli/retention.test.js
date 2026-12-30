// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');

const cli = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');

function secvelope(args, { cwd } = {}) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: 'utf8',
    cwd,
    input: '',
    env: { ...process.env, SECVELOPE_TOKEN: '' },
  });
}

function makeProject(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-retention-')));
  t.after(() => {
    secvelope(['stop', '--project', dir]);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function setOldMtime(filePath, daysAgo) {
  const past = new Date(Date.now() - daysAgo * 24 * 60 * 60 * 1000);
  fs.utimesSync(filePath, past, past);
}

test('secvelope retention status, rotate, prune and verified archive preserve receipt chain integrity', async t => {
  const project = makeProject(t);
  const archiveDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-retention-arch-')));
  t.after(() => fs.rmSync(archiveDir, { recursive: true, force: true }));

  await state.initialize(project, { mode: 'enforce', template: 'claude-code' });
  const stateDir = path.join(project, '.secvelope');

  // Seed service.log, old & recent cut hints, and old & recent run records.
  const serviceLog = path.join(stateDir, 'service.log');
  fs.writeFileSync(serviceLog, '{"event":"boot"}\n{"event":"ready"}\n', { mode: 0o600 });

  const reportsDir = path.join(stateDir, 'reports');
  fs.mkdirSync(reportsDir, { recursive: true, mode: 0o700 });
  const oldCut = path.join(reportsDir, 'receipt-0000000000000001.cut.json');
  const newCut = path.join(reportsDir, 'receipt-0000000000000002.cut.json');
  fs.writeFileSync(oldCut, '{"tip":{},"streamRecordCount":1}\n', { mode: 0o600 });
  fs.writeFileSync(newCut, '{"tip":{},"streamRecordCount":2}\n', { mode: 0o600 });
  setOldMtime(oldCut, 120);

  const runsDir = path.join(stateDir, 'runs');
  fs.mkdirSync(runsDir, { recursive: true, mode: 0o700 });
  const oldRun = path.join(runsDir, 'run-old.ndjson');
  const newRun = path.join(runsDir, 'run-new.ndjson');
  fs.writeFileSync(oldRun, '{"event":"start"}\n', { mode: 0o600 });
  fs.writeFileSync(newRun, '{"event":"start"}\n', { mode: 0o600 });
  setOldMtime(oldRun, 120);

  // 1. status --json
  const statusRes = secvelope(['retention', 'status', '--project', project, '--json']);
  assert.equal(statusRes.status, 0, statusRes.stderr);
  const statusData = JSON.parse(statusRes.stdout);
  assert.equal(statusData.action, 'status');
  assert.equal(statusData.store.inPlacePruningAllowed, false);
  assert.ok(statusData.logs.activeBytes > 0);
  assert.equal(statusData.reports.fileCount, 2);
  assert.equal(statusData.runs.fileCount, 2);

  // 2. rotate --max-log-mb 0 --json
  const rotateRes = secvelope(['retention', 'rotate', '--project', project, '--max-log-mb', '0', '--max-log-files', '3', '--json']);
  assert.equal(rotateRes.status, 0, rotateRes.stderr);
  const rotateData = JSON.parse(rotateRes.stdout);
  assert.equal(rotateData.rotated, true);
  assert.ok(rotateData.rotatedBytes > 0);
  assert.equal(fs.statSync(serviceLog).size, 0, 'service.log truncated in place');
  assert.ok(fs.existsSync(path.join(project, rotateData.rotatedFile)), 'rotated copy exists');

  // Age the rotated log so prune removes it
  const rotatedAbs = path.join(project, rotateData.rotatedFile);
  setOldMtime(rotatedAbs, 120);

  // 3. prune --dry-run does not delete anything
  const dryRes = secvelope(['retention', 'prune', '--project', project, '--max-age-days', '30', '--dry-run', '--json']);
  assert.equal(dryRes.status, 0, dryRes.stderr);
  const dryData = JSON.parse(dryRes.stdout);
  assert.equal(dryData.dryRun, true);
  assert.equal(dryData.prunedCount, 3, 'dry-run reports old cut hint, old run record, and old rotated log');
  assert.equal(dryData.receiptStorePreserved, true);
  assert.ok(fs.existsSync(oldCut) && fs.existsSync(oldRun) && fs.existsSync(rotatedAbs));

  // 4. real prune + --archive-sealed
  const pruneRes = secvelope(['retention', 'prune', '--project', project, '--max-age-days', '30', '--archive-sealed', '--archive-dir', archiveDir, '--json']);
  assert.equal(pruneRes.status, 0, pruneRes.stderr);
  const pruneData = JSON.parse(pruneRes.stdout);
  assert.equal(pruneData.dryRun, false);
  assert.equal(pruneData.prunedCount, 3);
  assert.equal(pruneData.receiptStorePreserved, true);
  assert.equal(pruneData.archive.archived, true);
  assert.equal(pruneData.archive.verified, true);
  assert.ok(fs.existsSync(pruneData.archive.archivePath), 'verified archive tarball created');

  // Verify old operational artifacts were pruned while recent ones remain
  assert.equal(fs.existsSync(oldCut), false);
  assert.equal(fs.existsSync(oldRun), false);
  assert.equal(fs.existsSync(rotatedAbs), false);
  assert.equal(fs.existsSync(newCut), true, 'newest cut hint kept');
  assert.equal(fs.existsSync(newRun), true, 'recent run record kept');

  // 5. secvelope verify still passes cleanly after rotation, pruning, and archival
  const verifyRes = secvelope(['verify', '--project', project, '--json']);
  assert.equal(verifyRes.status, 0, verifyRes.stderr);
  const verifyData = JSON.parse(verifyRes.stdout);
  assert.equal(verifyData.valid, true);
});

test('secvelope retention refuses invalid arguments and rejects archive-dir inside project', async t => {
  const project = makeProject(t);
  await state.initialize(project, { mode: 'enforce', template: 'claude-code' });

  const badSub = secvelope(['retention', 'nope', '--project', project]);
  assert.notEqual(badSub.status, 0);

  const badDays = secvelope(['retention', 'prune', '--project', project, '--max-age-days', 'abc']);
  assert.notEqual(badDays.status, 0);

  const insideArchive = secvelope(['retention', 'prune', '--project', project, '--archive-sealed', '--archive-dir', path.join(project, 'backup'), '--json']);
  assert.notEqual(insideArchive.status, 0);
  assert.match(insideArchive.stderr, /E_RETENTION_ARCHIVE/);
});
