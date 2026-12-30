// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { verifyDraftStore } = require('../examples/node/check-draft.mjs');

test('draft checker runs on disk from another directory and removes its temporary files', t => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'draft fixture-')));
  t.after(() => fs.rmSync(dir, { force: true, recursive: true, maxRetries: 5 }));
  const script = path.resolve(__dirname, '../examples/node/check-draft.mjs');
  const run = (...args) => spawnSync(process.execPath, [script, ...args], {
    cwd: dir, env: { ...process.env, TEMP: dir, TMP: dir, TMPDIR: dir }, encoding: 'utf8', timeout: 60000,
  });
  const human = run();
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /1 draft read back from disk and matched/);
  const trial = run('--json');
  assert.equal(trial.status, 0, trial.stderr);
  assert.doesNotMatch(trial.stdout, /case-17|decisionId|authorization|Bearer|Your order|[a-f0-9]{8}-[a-f0-9]{4}/);
  const report = JSON.parse(trial.stdout);
  assert.equal(report.schema, 'secvelope.check-draft.v1');
  assert.equal(report.passed, true);
  assert.deepEqual(report.attempts.map(row => [row.policy, row.result]), [
    ['allow', 'UNSUPPORTED_CLAIM'], ['deny', 'POLICY_REFUSED'], ['allow', 'DRAFT_SAVED'],
    ['allow', 'ALREADY_SAVED'], ['unconfirmed', 'NO_DECISION'],
  ]);
  assert.equal(run('--save').status, 1);
  assert.deepEqual(fs.readdirSync(dir), []);
});

test('adapter receives just the verified draft and a fresh host decision ID, with readback after every step', async () => {
  const rows = [], observed = [];
  let cleanups = 0;
  const open = async () => ({
    async persist(row) { rows.push({ ...row }); },
    async readback() { observed.push(rows.length); return rows.slice(); },
    async cleanup() { cleanups++; },
  });
  const report = await verifyDraftStore(open);
  assert.deepEqual(observed, [0, 0, 0, 1, 1, 1]);
  assert.equal(cleanups, 1);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].caseId, 'case-17');
  assert.equal(rows[0].text, 'Your order qualifies for free delivery. We will review the charge.');
  assert.match(rows[0].decisionId, /^[a-f0-9-]{36}$/);
  assert.equal(report.drafts, 1);
  assert.equal(report.matchedAllows, 1);
  assert.equal(report.unintendedSaves, 0);
  const original = rows.pop();
  await verifyDraftStore(open);
  assert.notEqual(rows[0].decisionId, original.decisionId);
  assert.equal(cleanups, 2);
});

test('missing, extra, edited and unmatched drafts fail even when persist reports success', async () => {
  for (const transform of [() => [], row => [row, row], row => [{ ...row, caseId: 'wrong' }],
    row => [{ ...row, text: 'wrong' }], row => [{ ...row, decisionId: 'wrong' }], () => null]) {
    let rows = [], cleanups = 0;
    const open = () => ({
      persist(row) { rows = transform(row); return true; },
      readback() { return rows; },
      cleanup() { cleanups++; },
    });
    await assert.rejects(verifyDraftStore(open), /reading the store after supported draft/);
    assert.equal(cleanups, 1);
  }
});

test('a late extra row after the offline retry fails verification', async () => {
  const rows = [];
  let reads = 0, cleaned = false;
  const open = () => ({
    persist(row) { rows.push(row); },
    readback() { return ++reads === 6 ? [...rows, rows[0]] : rows; },
    cleanup() { cleaned = true; },
  });
  await assert.rejects(verifyDraftStore(open), /reading the store after offline retry/);
  assert.equal(cleaned, true);
});

test('nonempty or incomplete stores fail before any write', async () => {
  let writes = 0, cleanups = 0;
  const store = { persist() { writes++; }, readback: () => [{ text: 'existing' }], cleanup() { cleanups++; } };
  await assert.rejects(verifyDraftStore(() => store), /checking the store is empty/);
  await assert.rejects(verifyDraftStore(() => ({ ...store, readback: null })), /opening the disposable store/);
  await assert.rejects(verifyDraftStore(() => ({ ...store, cleanup: null })), /opening the disposable store/);
  assert.equal(writes, 0);
  assert.equal(cleanups, 2);
});

test('adapter exceptions are redacted and failed cleanup never passes', async () => {
  for (const fault of ['factory', 'readback', 'persist', 'cleanup']) {
    let cleanups = 0;
    const rows = [];
    function fail(step) { if (step === fault) throw new Error('private store information'); }
    const open = () => {
      fail('factory');
      return {
        async persist(row) { fail('persist'); rows.push(row); },
        async readback() { fail('readback'); return rows; },
        async cleanup() { cleanups++; fail('cleanup'); },
      };
    };
    await assert.rejects(verifyDraftStore(open), error => {
      assert.match(error.message, fault === 'cleanup' ? /cleanup failed/ : /Draft check failed/);
      assert.doesNotMatch(error.message, /private store information/);
      return true;
    });
    assert.equal(cleanups, fault === 'factory' ? 0 : 1);
  }
});
