// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const state = require('../packages/cli/lib/state.cjs');
const { manageDraft } = require('../packages/cli/lib/policy-draft.cjs');

const request = 'Claude may read the project, edit only src/, and never read secrets';
async function setup(t, mode = 'enforce') {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope drafts ')));
  t.after(() => fs.rmSync(project, { recursive: true, force: true, maxRetries: 5 }));
  await state.initialize(project, { mode, template: 'claude-code' });
  const manage = (op, text, confirm) => manageDraft(project, op, text, confirm);
  const loaded = await state.loadState(project);
  const file = path.join(loaded.stateDir, 'policy.json');
  const dir = path.join(loaded.stateDir, 'workflows', 'policy-drafts');
  return { project, manage, loaded, dir, file };
}
async function simulate(manage) {
  const draft = await manage('draft', request);
  const audit = await manage('audit');
  assert.equal(audit.stage, 'audited');
  assert.equal(audit.passed, true);
  assert.ok(audit.rows.length && audit.rows.every(row => ['allow','deny'].includes(row.before)));
  const result = await manage('simulate');
  assert.equal(result.stage, 'simulated');
  assert.equal(result.passed, true);
  assert.equal(result.digest, draft.digest);
  return draft;
}

for (const mode of ['audit', 'enforce']) {
  test('draft requires separate owner confirmation and preserves ' + mode + ' mode', async t => {
    const { project, manage, loaded, dir } = await setup(t, mode);
    const draft = await simulate(manage);
    assert.equal(draft.baseDigest, loaded.policyDigest);
    assert.equal(draft.policy.mode, mode);
    assert.match(draft.digest, /^[a-f0-9]{64}$/);
    assert.equal((await state.loadState(project)).policyDigest, loaded.policyDigest);
    const original = fs.readFileSync(path.join(dir, 'v1.json'), 'utf8');
    assert.ok(!original.includes(request));
    for (const consent of [undefined, () => false, () => 'yes']) {
      await assert.rejects(manage('apply', undefined, consent), { code: 'POLICY_DRAFT_CONFIRMATION_REQUIRED' });
      assert.equal((await manage('show')).stage, 'simulated');
      assert.equal((await state.loadState(project)).policyDigest, loaded.policyDigest);
    }
    const report = await manage('apply', undefined, async review => {
      assert.ok(review.includes('v1') && review.includes(draft.digest) && review.includes(mode));
      assert.ok(draft.summary.every(line => review.includes(line)));
      assert.match(review, /ALLOW  write "src\/example.js"/);
      assert.match(review, /DENY  read ".env"/);
      assert.match(review, /What it does not do/);
      assert.match(review, /Confirming saves this version to .secvelope\/policy.json/);
      assert.match(review, /Cancelling leaves the active policy unchanged/);
      assert.match(review, mode === 'audit' ? /Audit mode records/ : /Enforce mode blocks/);
      assert.equal((await state.loadState(project)).policyDigest, loaded.policyDigest);
      return true;
    });
    assert.equal(report.stage, 'applied');
    assert.equal(report.accepted, true);
    const applied = await state.loadState(project);
    assert.equal(applied.policy.mode, mode);
    assert.deepEqual(applied.policy, draft.policy);
    assert.equal(applied.policyDigest, report.sha256);
    assert.equal(state.policyChanged(applied), false);
    assert.equal((await manage('show')).stage, 'applied');
    assert.equal(fs.readFileSync(path.join(dir, 'v1.json'), 'utf8'), original);
    await assert.rejects(manage('apply', undefined, () => true));
  });
}

test('invalid prose creates no draft and a new version cannot reuse earlier checks', async t => {
  const { dir, manage, project, loaded } = await setup(t);
  await assert.rejects(manage('show'), { code: 'POLICY_DRAFT_MISSING' });
  await assert.rejects(manage('draft', 'Never upload customer data'));
  assert.equal(fs.existsSync(dir), false);
  const first = await simulate(manage);
  const before = fs.readFileSync(path.join(dir, 'v1.json'));
  const second = await manage('draft', 'Block Bash');
  assert.equal(second.version, 2);
  assert.notEqual(first.digest, second.digest);
  assert.equal(second.stage, 'draft');
  assert.deepEqual((await manage('show')), second);
  await assert.rejects(manage('simulate'), { code: 'POLICY_DRAFT_STAGE' });
  await assert.rejects(manage('apply', undefined, () => true), { code: 'POLICY_DRAFT_STAGE' });
  assert.deepEqual(fs.readFileSync(path.join(dir, 'v1.json')), before);
  assert.equal((await state.loadState(project)).policyDigest, loaded.policyDigest);
});

test('a successful repeat audit still requires a new simulation', async t => {
  const { manage } = await setup(t);
  await simulate(manage);
  assert.equal((await manage('audit')).stage, 'audited');
  await assert.rejects(manage('apply', undefined, () => true), { code: 'POLICY_DRAFT_STAGE' });
});

test('a new draft during confirmation invalidates the earlier owner decision', async t => {
  const { project, manage, loaded } = await setup(t);
  await simulate(manage);
  await assert.rejects(manage('apply', undefined, async () => {
    await manage('draft', 'Block Bash');
    return true;
  }), { code: 'SECVELOPE_STATE_CONFLICT' });
  assert.equal((await manage('show')).version, 2);
  assert.equal((await state.loadState(project)).policyDigest, loaded.policyDigest);
});

test('a concurrent raw byte change cannot be accepted through an existing draft', async t => {
  const { project, manage, file } = await setup(t);
  await simulate(manage);
  const changed = fs.readFileSync(file, 'utf8') + '\n';
  await assert.rejects(manage('apply', undefined, () => {
    fs.writeFileSync(file, changed);
    return true;
  }), { code: 'SECVELOPE_STATE_CONFLICT' });
  assert.equal(fs.readFileSync(file, 'utf8'), changed);
  for (const op of ['show', 'audit', 'draft', 'apply'])
    await assert.rejects(manage(op, request), { code: 'POLICY_CHANGED_OUTSIDE_SECVELOPE' });
  await state.acceptPolicy(project, (await state.loadState(project)).policyDigest);
  await assert.rejects(manage('show'), { code: 'SECVELOPE_STATE_CONFLICT' });
  assert.equal((await manage('draft', request)).version, 2);
});

test('a stale draft gives a next step, never applies, and a new draft needs fresh checks', async t => {
  const { project, manage, loaded, file } = await setup(t);
  await simulate(manage);
  const accepted = path.join(loaded.stateDir, 'policy-accepted.json');
  const changedPolicy = fs.readFileSync(file, 'utf8') + '\n';
  let asked = false;
  await assert.rejects(manage('apply', undefined, () => {
    asked = true;
    fs.writeFileSync(file, changedPolicy);
    return true;
  }), error => {
    assert.equal(error.code, 'SECVELOPE_STATE_CONFLICT');
    assert.match(error.draftMessage, /new draft/);
    assert.match(error.draftMessage, /nothing was applied/);
    assert.ok(!error.draftMessage.includes(request));
    return true;
  });
  assert.equal(asked, true);
  assert.equal(fs.readFileSync(file, 'utf8'), changedPolicy);
  const acceptedBefore = fs.readFileSync(accepted);
  await state.acceptPolicy(project, (await state.loadState(project)).policyDigest);
  const acceptedNew = fs.readFileSync(accepted);
  assert.notDeepEqual(acceptedNew, acceptedBefore);
  await assert.rejects(manage('apply', undefined, () => assert.fail()), { code: 'SECVELOPE_STATE_CONFLICT' });
  assert.equal(fs.readFileSync(file, 'utf8'), changedPolicy);
  assert.deepEqual(fs.readFileSync(accepted), acceptedNew);
  const fresh = await manage('draft', request);
  assert.equal(fresh.version, 2);
  assert.equal(fresh.stage, 'draft');
  await assert.rejects(manage('apply', undefined, () => assert.fail()), { code: 'POLICY_DRAFT_STAGE' });
  assert.equal(fs.readFileSync(file, 'utf8'), changedPolicy);
  assert.deepEqual(fs.readFileSync(accepted), acceptedNew);
});

test('edited eligibility, modified policy data and linked files fail before confirmation', async t => {
  const { dir, manage } = await setup(t);
  await manage('draft', request);
  const cursor = path.join(dir, 'current.json');
  const original = fs.readFileSync(cursor);
  fs.writeFileSync(cursor, JSON.stringify({ ...JSON.parse(original), stage: 'simulated' }, null, 2) + '\n');
  await assert.rejects(manage('apply', undefined, () => assert.fail()), { code: 'POLICY_DRAFT_INVALID' });
  fs.writeFileSync(cursor, original);
  const file = path.join(dir, 'v1.json');
  fs.linkSync(file, path.join(dir, 'other.json'));
  await assert.rejects(manage('show'), { code: 'SECVELOPE_STATE_UNSAFE' });
  fs.unlinkSync(path.join(dir, 'other.json'));
  fs.appendFileSync(file, '\n');
  await assert.rejects(manage('audit'), { code: 'POLICY_DRAFT_INVALID' });
});

test('a complete draft store copied from another enrollment is refused', async t => {
  const first = await setup(t);
  const second = await setup(t);
  await simulate(first.manage);
  fs.mkdirSync(path.dirname(second.dir), { mode: 0o700 });
  fs.renameSync(first.dir, second.dir);
  await assert.rejects(second.manage('show'), { code: 'POLICY_DRAFT_INVALID' });
});

test('an occupied policy lock blocks draft creation', async t => {
  const { dir, loaded, manage } = await setup(t);
  const lock = path.join(loaded.stateDir, 'policy.lock');
  fs.writeFileSync(lock, 'busy', { mode: 0o600 });
  await assert.rejects(manage('draft', request), { code: 'SECVELOPE_POLICY_LOCK_BUSY' });
  assert.equal(fs.existsSync(dir), false);
  assert.equal(fs.readFileSync(lock, 'utf8'), 'busy');
});

test('interrupted publications cannot expose a partial draft or revive a previous candidate', async t => {
  const { dir, manage } = await setup(t);
  const interrupted = dir + '-unfinished';
  fs.mkdirSync(interrupted, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(interrupted, 'v1.json'), '{', { mode: 0o600 });
  await assert.rejects(manage('show'), { code: 'POLICY_DRAFT_MISSING' });
  assert.equal((await manage('draft', request)).version, 1);
  const orphan = path.join(dir, 'v2.json');
  fs.writeFileSync(orphan, '{', { mode: 0o600 });
  await assert.rejects(manage('show'), { code: 'POLICY_DRAFT_INVALID' });
  assert.equal((await manage('draft', request)).version, 3);
  assert.equal((await manage('show')).stage, 'draft');
  assert.equal(fs.readFileSync(orphan, 'utf8'), '{');
});

test('a changed acceptance record during review stops the write', async t => {
  const { loaded, file, manage } = await setup(t);
  const original = fs.readFileSync(file);
  await simulate(manage);
  await assert.rejects(manage('apply', undefined, () => {
    fs.unlinkSync(path.join(loaded.stateDir, 'policy-accepted.json'));
    return true;
  }), { code: 'SECVELOPE_STATE_CONFLICT' });
  assert.deepEqual(fs.readFileSync(file), original);
});

test('malformed and frozen base policies never create a draft', async t => {
  const { dir, file, manage } = await setup(t, 'frozen');
  await assert.rejects(manage('draft', request), { code: 'POLICY_DRAFT_INVALID' });
  fs.writeFileSync(file, '{');
  await assert.rejects(manage('draft', request), { code: 'SECVELOPE_STATE_INVALID' });
  assert.equal(fs.existsSync(dir), false);
});

test('the single-command review cannot switch to a replacement draft', async t => {
  const { project } = await setup(t);
  const first = await manageDraft(project, 'draft', request);
  await manageDraft(project, 'draft', 'Read README.md');
  await assert.rejects(manageDraft(project, 'audit', undefined, undefined, { digest: first.digest }),
    { code: 'SECVELOPE_STATE_CONFLICT' });
  assert.equal((await manageDraft(project, 'show')).stage, 'draft');
});
