// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('../private-path');
// The local service checks each call against the policy file the secvelope CLI last wrote (init, a
// mode change) or a person accepted (secvelope policy accept). A policy file changed any other way,
// or a missing or unreadable record of the accepted one, denies every call with
// POLICY_CHANGED_OUTSIDE_SECVELOPE until a person reviews it and runs secvelope policy accept.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');
const { startService, requestService } = require('../../packages/cli/lib/service.cjs');
const human = require('../../packages/cli/lib/human.cjs');
const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
const { describeError } = require('../../packages/cli/lib/messages.cjs');

const CLI = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');
const CODE = 'POLICY_CHANGED_OUTSIDE_SECVELOPE';

async function project(t, options = { mode: 'enforce', template: 'claude-code' }) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-policy-guard-')));
  fs.writeFileSync(path.join(root, 'README.md'), 'readme\n');
  fs.writeFileSync(path.join(root, '.env'), 'TOKEN=x\n');
  await state.initialize(root, options);
  const handle = await startService(root);
  t.after(async () => { await handle.close(); fs.rmSync(root, { recursive: true, force: true }); });
  return root;
}
let counter = 0;
function evaluate(root, file = 'README.md') {
  counter += 1;
  return requestService(root, '/evaluate', { method: 'POST', body: { decisionId: `guard-${process.pid}-${counter}`, sessionId: 'guard-session', toolName: 'Read',
    toolInput: { file_path: path.join(root, file) }, occurredAt: '2026-09-27T12:00:00.000Z' } });
}
async function decision(root, file) {
  try { return (await evaluate(root, file)).record.effectiveDecision; } catch (error) { return error.code; }
}
function policyFile(root) { return path.join(root, '.secvelope', 'policy.json'); }
function editPolicy(root, edit) {
  const policy = JSON.parse(fs.readFileSync(policyFile(root), 'utf8'));
  edit(policy);
  fs.writeFileSync(policyFile(root), `${JSON.stringify(policy, null, 2)}\n`);
}
function cli(args, { input = '' } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '' }, stdio: ['pipe', 'pipe', 'pipe'] });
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
// secvelope policy accept runs only for a person at a terminal (lib/presence.cjs). The test stands in for
// one with the test-only preload test/helpers/human-present.cjs, which answers the presence check yes and
// prints the review to stdout; test/presence.test.js covers the check itself.
const HUMAN_PRESENT = path.join(__dirname, '..', 'helpers', 'human-present.cjs');
function acceptInTerminal(root) {
  const result = spawnSync(process.execPath, ['--require', HUMAN_PRESENT, CLI, 'policy', 'accept', '--project', root],
    { encoding: 'utf8', timeout: 60000, input: '', env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1' } });
  return { code: result.status, output: `${result.stdout}${result.stderr}` };
}

test('POLICY-GUARD-1: init then evaluate is allowed, a direct edit denies every call, and secvelope policy accept restores it', async t => {
  const root = await project(t);
  assert.equal(await decision(root), 'allow');
  assert.equal(await decision(root, '.env'), 'deny');
  editPolicy(root, policy => { policy.dataAccess.readDeny = policy.dataAccess.readDeny.filter(glob => glob !== '**/.env'); policy.description = 'edited by hand'; });
  assert.equal(await decision(root), CODE);
  assert.equal(await decision(root, '.env'), CODE);
  // Without a terminal (an agent's Bash tool, a script), accept refuses and records nothing.
  const refused = await cli(['policy', 'accept', '--project', root, '--json']);
  assert.equal(refused.code, 3, refused.stderr);
  assert.equal(JSON.parse(refused.stderr).error, 'E_LOOSEN_NEEDS_HUMAN');
  const refusedText = await cli(['policy', 'accept', '--project', root]);
  assert.equal(refusedText.code, 3);
  assert.match(refusedText.stderr, /^x secvelope policy accept loosens the project's policy[^\n]*Nothing was changed\.\nnext: [^\n]+\n$/);
  assert.equal(await decision(root), CODE);
  const accepted = acceptInTerminal(root);
  assert.equal(accepted.code, 0, accepted.output);
  assert.match(accepted.output, /\.secvelope\/policy\.json changed since it was recorded \(sha256 [0-9a-f]{12} -> [0-9a-f]{12}\):/);
  assert.match(accepted.output, /dataAccess\.readDeny: removed 1: "\*\*\/\.env"/);
  assert.match(accepted.output, /description: "Secvelope base template[^\n]*-> "edited by hand"/);
  assert.match(accepted.output, /accepted: sha256 [0-9a-f]{12} is now the recorded policy/);
  assert.equal(await decision(root), 'allow');
  assert.equal(await decision(root, '.env'), 'allow');
  // Accepting again with nothing changed says so.
  assert.match(acceptInTerminal(root).output, /is the policy already recorded \(sha256 [0-9a-f]{12}\); nothing changed\./);
});

test('POLICY-GUARD-2: secvelope enforce keeps working, records its own change, and refuses to take over a direct edit', async t => {
  const root = await project(t, { mode: 'audit', template: 'claude-code' });
  assert.equal(await decision(root, '.env'), 'allow');
  const enforced = await cli(['enforce', '--project', root, '--json']);
  assert.equal(enforced.code, 0, enforced.stderr);
  assert.equal(JSON.parse(enforced.stdout).mode, 'enforce');
  assert.equal(await decision(root), 'allow');
  assert.equal(await decision(root, '.env'), 'deny');
  await state.setMode(root, 'audit');
  assert.equal(await decision(root, '.env'), 'allow');
  editPolicy(root, policy => { policy.description = 'edited by hand'; });
  const refused = await cli(['enforce', '--project', root, '--json']);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, new RegExp(CODE));
  assert.equal(JSON.parse(fs.readFileSync(policyFile(root), 'utf8')).mode, 'audit');
  assert.equal(await decision(root), CODE);
  const review = await state.reviewPolicy(root);
  await state.acceptPolicy(root, review.sha256);
  assert.equal(await decision(root), 'allow');
  assert.equal((await cli(['enforce', '--project', root, '--json'])).code, 0);
  assert.equal(await decision(root, '.env'), 'deny');
});

test('POLICY-GUARD-3: a missing or unreadable record denies with the same code; the record is written by init and is private', async t => {
  const root = await project(t);
  const record = path.join(root, '.secvelope', 'policy-accepted.json');
  assertPrivatePath(record, 0o600);
  const stored = JSON.parse(fs.readFileSync(record, 'utf8'));
  assert.equal(stored.by, 'init');
  assert.match(stored.sha256, /^[0-9a-f]{64}$/);
  assert.equal(await decision(root), 'allow');
  const bytes = fs.readFileSync(record);
  fs.unlinkSync(record);
  assert.equal(await decision(root), CODE);
  fs.writeFileSync(record, '{broken', { mode: 0o600 });
  assert.equal(await decision(root), CODE);
  fs.writeFileSync(record, JSON.stringify({ ...stored, sha256: '0'.repeat(64) }), { mode: 0o600 });
  assert.equal(await decision(root), CODE);
  fs.writeFileSync(record, JSON.stringify({ ...stored, enrollmentId: '00000000-0000-0000-0000-000000000000' }), { mode: 0o600 });
  assert.equal(await decision(root), CODE);
  fs.writeFileSync(record, bytes);
  const alias = path.join(root, 'acceptance-alias');
  if (process.platform === 'win32') fs.linkSync(record, alias);
  else fs.chmodSync(record, 0o644);
  assert.equal(await decision(root), CODE);
  if (process.platform === 'win32') fs.unlinkSync(alias);
  else fs.chmodSync(record, 0o600);
  assert.equal(await decision(root), 'allow');
  // A record replaced by a link is not followed, and accept replaces the link itself.
  fs.unlinkSync(record); fs.symlinkSync(path.join(root, 'README.md'), record);
  assert.equal(await decision(root), CODE);
  const review = await state.reviewPolicy(root);
  assert.equal(review.recordedSha256, null);
  assert.match(human.policyReviewText(review, { cwd: root }), /has no usable record of an accepted policy; recording the current file/);
  await state.acceptPolicy(root, review.sha256);
  assert.equal(fs.lstatSync(record).isSymbolicLink(), false);
  assert.equal(fs.readFileSync(path.join(root, 'README.md'), 'utf8'), 'readme\n');
  assert.equal(await decision(root), 'allow');
  // accept records only the file that was reviewed.
  editPolicy(root, policy => { policy.description = 'changed after the review'; });
  await assert.rejects(state.acceptPolicy(root, review.sha256), { code: 'SECVELOPE_STATE_CONFLICT' });
  assert.equal(await decision(root), CODE);
});

test('POLICY-GUARD-4: the change summary names changed settings and added or removed rules; the agent is told to leave the policy alone', () => {
  const before = { mode: 'enforce', toolActions: { bash: { deny: ['sudo *', 'git push* --force*'] } }, dataAccess: { readDeny: ['**/.env'] } };
  const after = { mode: 'audit', toolActions: { bash: { deny: ['sudo *'] } }, dataAccess: { readDeny: ['**/.env', '**/*.pem'] }, unknownTools: 'audit' };
  assert.deepEqual(state.policyChanges(before, after), [
    { path: 'dataAccess.readDeny', added: ['**/*.pem'], removed: [] },
    { path: 'mode', from: 'enforce', to: 'audit' },
    { path: 'toolActions.bash.deny', added: [], removed: ['git push* --force*'] },
    { path: 'unknownTools', from: undefined, to: 'audit' },
  ]);
  const text = human.policyReviewText({ policyPath: '/p/.secvelope/policy.json', sha256: 'b'.repeat(64), recordedSha256: 'a'.repeat(64), unchanged: false,
    changes: state.policyChanges(before, after) }, { cwd: '/p' });
  assert.deepEqual(text.split('\n'), [
    '.secvelope/policy.json changed since it was recorded (sha256 aaaaaaaaaaaa -> bbbbbbbbbbbb):',
    '  dataAccess.readDeny: added 1: "**/*.pem"',
    '  mode: "enforce" -> "audit"',
    '  toolActions.bash.deny: removed 1: "git push* --force*"',
    '  unknownTools: (absent) -> "audit"',
  ]);
  const sentence = claudeHook.hookSentence(CODE, { toolName: 'Read', target: 'README.md', detail: {} });
  assert.match(sentence, /changed outside Secvelope, so every call stays blocked until the user reviews it and runs secvelope policy accept \(POLICY_CHANGED_OUTSIDE_SECVELOPE\)\. Tell the user; do not change the policy yourself\.$/);
  const described = describeError(CODE);
  assert.match(described.next, /secvelope policy accept/);
  assert.match(describeError('E_POLICY_ACCEPT_TERMINAL').message, /interactive terminal/);
});
