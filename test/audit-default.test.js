// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The init mode, and the session-end tally: a new project starts in enforce unless --mode audit asks for
// a trial (no person needed), an existing project keeps its mode (an audit project stays in audit and init
// says so; --mode audit on it needs a person), the Claude Code Stop hook prints one line counted from this session's signed receipts (an
// MCP gateway receipt of the same call counted once), a session without calls prints nothing, and
// secvelope enforce shows the audit-mode tally of the last 7 days before it switches.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const core = require('../packages/core/index.js');
const state = require('../packages/cli/lib/state.cjs');
const claudeHook = require('../packages/cli/lib/claude-hook.cjs');
const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');

// Loosening commands (hook claude --remove) need a person at a terminal; the test-only preload stands in.
const HUMAN_PRESENT = path.join(__dirname, 'helpers', 'human-present.cjs');
function run(args, { env = {}, input = null, human = false } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...(human || args.includes('--remove') ? ['--require', HUMAN_PRESENT] : []), cli, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.on('error', () => {});
    child.stdin.end(input === null ? '' : input);
  });
}
// The stop hook is registered before the folder removal, so a service init started exits first.
function tmp(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-audit-default-')));
  // One hook, in this order: node runs after hooks in the order they were added, and a removed
  // folder leaves its service running.
  t.after(async () => { await run(['stop', '--project', root, '--json']).catch(() => {}); fs.rmSync(root, { recursive: true, force: true }); });
  return root;
}
const PATH_ONLY = { PATH: '/usr/bin:/bin' };
// The node a hook installed under PATH_ONLY pins. inspect() compares against this same choice: the test
// runner's own PATH can find a different node first (a CI runner's tool cache), which reads as stale.
const PINNED_NODE = claudeHook.stableNodePath({ env: PATH_ONLY }).nodePath;

const policyMode = project => JSON.parse(fs.readFileSync(path.join(project, '.secvelope', 'policy.json'), 'utf8')).mode;
const KEPT_AUDIT = 'note     this project stays in audit (init keeps an existing project\'s mode); new projects now start in enforce; secvelope enforce turns blocking on';
function readEnv(project) {
  return run(['gate', '--agent', 'claude', '--project', project], { input: JSON.stringify({ session_id: SESSION, hook_event_name: 'PreToolUse',
    tool_name: 'Read', tool_input: { file_path: path.join(project, '.env') }, tool_use_id: 'toolu_01env' }) });
}

test('a new project with no --mode starts in enforce and blocks a .env read', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  const human = await run(['init', '--project', project], { env: PATH_ONLY });
  assert.equal(human.code, 0, human.stdout + human.stderr);
  const lines = human.stdout.trimEnd().split('\n');
  assert.ok(lines.includes('template daily-developer · mode enforce: denied tool calls are blocked (secvelope init --mode audit records them, does not block)'), human.stdout);
  assert.match(human.stdout, /^ok first block {2}Read \.env → denied in \d+ ms/m);
  assert.ok(!lines.includes(KEPT_AUDIT), human.stdout);
  assert.equal(policyMode(project), 'enforce');
  // The hook's own call: denied with exit 2 and the deny sentence.
  const denied = await readEnv(project);
  assert.equal(denied.code, 2, denied.stdout + denied.stderr);
  assert.match(denied.stderr, /secvelope denied Read \.env: secret files are off-limits to agents \(PATH_READDENY/);
  // A rerun without --mode keeps enforce and says the mode was kept.
  const again = JSON.parse((await run(['init', '--project', project, '--json'], { env: PATH_ONLY })).stdout);
  assert.deepEqual([again.mode, again.modeSource, again.modeChange], ['enforce', 'kept', undefined]);
});

test('a new project with --mode audit needs no person, records the would-deny, and stays in audit on a rerun; the Stop tally is wired', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  // No human preload: starting a new project in audit is an opt-in, not a loosening.
  const first = await run(['init', '--project', project, '--mode', 'audit'], { env: PATH_ONLY });
  assert.equal(first.code, 0, first.stdout + first.stderr);
  // Printed only once the probe's own signed receipt shows the audit would-deny.
  assert.match(first.stdout, /^would deny {2}Read \.env in \d+ ms \(audit: recorded, not blocked; secvelope enforce would block it\)\.$/m);
  assert.ok(!first.stdout.split('\n').includes(KEPT_AUDIT), first.stdout);
  assert.equal(policyMode(project), 'audit');
  const allowed = await readEnv(project);
  assert.deepEqual([allowed.code, allowed.stdout], [0, ''], allowed.stderr);

  // An existing audit project rerun without --mode stays in audit and says so; --json says the mode was kept.
  const json = await run(['init', '--project', project, '--json'], { env: PATH_ONLY });
  assert.equal(json.code, 0, json.stderr);
  const body = JSON.parse(json.stdout);
  assert.deepEqual([body.mode, body.modeSource, body.modeChange], ['audit', 'kept', undefined]);
  assert.equal(policyMode(project), 'audit');

  const settings = JSON.parse(fs.readFileSync(path.join(project, '.claude', 'settings.local.json'), 'utf8'));
  assert.deepEqual(Object.keys(settings.hooks), ['PreToolUse', 'SessionStart', 'Stop']);
  const stop = settings.hooks.Stop.at(0);
  assert.equal(stop.matcher, '*');
  assert.equal(stop.hooks.at(0).timeout, 10);
  // A Stop hook that exits 2 keeps Claude Code from stopping: every exit of this command is 0.
  assert.match(stop.hooks.at(0).command, / gate --agent claude --project '[^']+' --event stop \|\| exit 0 # secvelope-managed:v1$/);
  assert.match(stop.hooks.at(0).command, /exit 0; \}; /);
  assert.equal(claudeHook.inspect(project, { binPath: cli, nodePath: PINNED_NODE }).status, 'pass');

  // The human view of a rerun: the mode line, that the project stays in audit, what audit lets run and
  // what it still blocks.
  const human = await run(['init', '--project', project], { env: PATH_ONLY });
  assert.equal(human.code, 0, human.stdout + human.stderr);
  const lines = human.stdout.trimEnd().split('\n');
  assert.ok(lines.includes('template daily-developer · mode audit: policy denies are recorded, not blocked (secvelope enforce blocks them)'), human.stdout);
  assert.ok(lines.includes(KEPT_AUDIT), human.stdout);
  assert.equal(policyMode(project), 'audit');
  assert.ok(lines.some(line => /^audit {4}blocked in every mode: changes to Secvelope's own controls \(/.test(line)), human.stdout);
  assert.ok(lines.some(line => /^audit {4}recorded, not blocked: calls the policy would deny \(would deny in enforce\) and most calls Secvelope cannot check \(ran unchecked\)/.test(line)), human.stdout);
  assert.ok(lines.includes('ok claude    hooks unchanged: PreToolUse + SessionStart + Stop · remove: secvelope hook claude --remove'), human.stdout);
  assert.match(human.stdout, /^would deny {2}Read \.env in \d+ ms/m);
  assert.ok(lines.some(line => line.startsWith('denies        in every mode: changes to Secvelope\'s own controls; in enforce: reading secret files; ')), human.stdout);

  // A hook installed before the tally existed (no Stop entry) is stale, and secvelope hook claude adds it.
  const file = path.join(project, '.claude', 'settings.local.json');
  const old = JSON.parse(fs.readFileSync(file, 'utf8'));
  delete old.hooks.Stop;
  fs.writeFileSync(file, `${JSON.stringify(old, null, 2)}\n`);
  const stale = claudeHook.inspect(project, { binPath: cli, nodePath: PINNED_NODE });
  assert.equal(stale.status, 'fail');
  assert.equal(stale.drift, 'stale');
  assert.equal(stale.stale.noStop, true);
  const rewired = await run(['hook', 'claude', '--project', project, '--json']);
  assert.equal(JSON.parse(rewired.stdout).action, 'updated');
  assert.equal(claudeHook.inspect(project, { binPath: cli }).status, 'pass');
  // --remove takes the Stop entry with the other two.
  assert.equal(JSON.parse((await run(['hook', 'claude', '--project', project, '--remove', '--json'], { human: true })).stdout).action, 'removed');
  assert.equal(fs.existsSync(file) ? Object.hasOwn(JSON.parse(fs.readFileSync(file, 'utf8')).hooks || {}, 'Stop') : false, false);
});

test('an existing enforce project keeps enforce when init runs again without --mode', async t => {
  const project = tmp(t);
  const first = await run(['init', '--project', project, '--mode', 'enforce', '--no-hooks', '--json'], { env: PATH_ONLY });
  assert.equal(first.code, 0, first.stderr);
  assert.equal(JSON.parse(first.stdout).mode, 'enforce');
  const again = await run(['init', '--project', project, '--no-hooks', '--json'], { env: PATH_ONLY });
  assert.equal(again.code, 0, again.stderr);
  const body = JSON.parse(again.stdout);
  assert.equal(body.mode, 'enforce');
  assert.equal(body.modeSource, 'kept');
  assert.equal(body.modeChange, undefined);
  assert.equal(policyMode(project), 'enforce');
  const human = await run(['init', '--project', project, '--no-hooks'], { env: PATH_ONLY });
  assert.ok(!human.stdout.split('\n').includes(KEPT_AUDIT), human.stdout);
});

test('init --mode audit on an existing project without a person is refused and changes nothing', async t => {
  const project = tmp(t);
  const first = await run(['init', '--project', project, '--no-hooks', '--json'], { env: PATH_ONLY });
  assert.equal(first.code, 0, first.stderr);
  assert.deepEqual([JSON.parse(first.stdout).mode, JSON.parse(first.stdout).modeSource], ['enforce', 'default']);
  const before = fs.readFileSync(path.join(project, '.secvelope', 'policy.json'));
  const refused = await run(['init', '--project', project, '--mode', 'audit', '--no-hooks', '--json'], { env: PATH_ONLY });
  assert.equal(refused.code, 3, refused.stdout + refused.stderr);
  assert.equal(JSON.parse(refused.stderr).error, 'E_LOOSEN_NEEDS_HUMAN');
  assert.equal(refused.stdout, '');
  assert.ok(before.equals(fs.readFileSync(path.join(project, '.secvelope', 'policy.json'))));
  assert.equal(policyMode(project), 'enforce');
});

// ---------------------------------------------------------------- the tally

const SESSION = '0b6f1a52-3c4d-4e5f-8a9b-0c1d2e3f4a5b';
const OTHER = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d';
const EMPTY = '11111111-2222-4333-8444-555555555555';
const digest = n => String(n).padStart(2, '0').repeat(32);
const ago = minutes => new Date(Date.now() - minutes * 60000).toISOString();
// One record per row: [session, original, effective, reason code or null, input digest number, minutes ago].
const ROWS = [
  [SESSION, 'allow', 'allow', null, 1, 30], [SESSION, 'allow', 'allow', null, 2, 29], [SESSION, 'allow', 'allow', null, 3, 28],
  // A hard refusal: denied in audit too.
  [SESSION, 'deny', 'deny', 'GATE_TARGET_UNRESOLVED', 4, 27],
  // Ordinary policy denies, let through in audit: enforce would have denied them.
  [SESSION, 'deny', 'allow', 'PATH_READDENY', 5, 26], [SESSION, 'deny', 'allow', 'GUARDRAIL_INJECTION', 6, 25],
  // An advisory: allowed in enforce too, so it counts as allowed.
  [SESSION, 'deny', 'allow', 'SUBPROCESS_AUDIT', 7, 24],
  // The MCP gateway's receipt of the call the hook recorded as digest 6: the same call, counted once.
  ['mcp-gw-1a2b3c', 'deny', 'allow', 'GUARDRAIL_INJECTION', 6, 25],
  // A gateway call with no hook twin inside this session's window: counted.
  ['mcp-gw-1a2b3c', 'allow', 'allow', null, 8, 20],
  // A gateway call before this session's first receipt: another session's.
  ['mcp-gw-1a2b3c', 'deny', 'allow', 'PATH_READDENY', 9, 120],
  // Another session, and Secvelope's own probes: never this session's.
  [OTHER, 'deny', 'allow', 'BASH_DENY', 10, 22], [OTHER, 'allow', 'allow', null, 11, 21],
  ['secvelope-self-test-0123456789ab', 'deny', 'allow', 'PATH_READDENY', 12, 23],
];
async function writeRows(project, rows, prefix = 'fixture') {
  const loaded = await state.loadState(project);
  const authority = await core.receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  const writer = core.receipts.createWriter(authority);
  try {
    let index = 0;
    for (const [sessionId, originalDecision, effectiveDecision, code, input, minutes] of rows) {
      await writer.writeDecision({ version: 1, decisionId: `${prefix}-${index += 1}`, sessionId, agentId: 'claude-code', toolName: 'Read',
        originalDecision, effectiveDecision, mode: 'audit', layer: 'policy', ruleId: code, policyPointer: null, policyRevision: 'revision-1',
        policyDigest: 'a'.repeat(64), inputDigest: digest(input), occurredAt: ago(minutes), reasonCodes: code ? [code] : [] });
    }
  } finally { await writer.close(); }
}
async function fixtureProject(t) {
  const project = tmp(t);
  await state.initialize(project, { mode: 'audit', template: 'claude-code' });
  await writeRows(project, ROWS);
  return project;
}
function stopHook(project, sessionId) {
  return run(['gate', '--agent', 'claude', '--project', project, '--event', 'stop'], {
    env: { CLAUDE_PROJECT_DIR: project },
    input: JSON.stringify({ session_id: sessionId, transcript_path: '', cwd: project, permission_mode: 'default', hook_event_name: 'Stop', stop_hook_active: false }),
  });
}

test('the Stop hook prints this session\'s tally from its signed receipts, with an MCP duplicate counted once', async t => {
  const project = await fixtureProject(t);
  const audit = await stopHook(project, SESSION);
  assert.equal(audit.code, 0, audit.stderr);
  assert.equal(audit.stderr, '');
  // 3 allowed + 1 advisory = 4 allowed; 2 would deny (the gateway twin of one is the same call); 1
  // blocked. A gateway call with no hook twin counts in its own gateway session, not this one.
  assert.deepEqual(JSON.parse(audit.stdout), { systemMessage: 'secvelope · this session: 4 allowed · 2 would deny in enforce · 0 ran unchecked · 1 blocked · next: secvelope enforce' });
  assert.equal(audit.stdout.split('\n').filter(Boolean).length, 1);

  // The same numbers are not shown twice, whatever the mode.
  await state.setMode(project, 'enforce');
  const again = await stopHook(project, SESSION);
  assert.deepEqual([again.code, again.stdout], [0, '']);
  // In enforce the line keeps the session's audit-mode would-denies and drops the switch.
  fs.rmSync(path.join(project, '.secvelope', 'tally-shown.json'));
  const enforce = await stopHook(project, SESSION);
  assert.equal(enforce.code, 0, enforce.stderr);
  assert.deepEqual(JSON.parse(enforce.stdout), { systemMessage: 'secvelope · this session: 4 allowed · 2 would deny in enforce · 0 ran unchecked · 1 blocked' });
});

test('a session that made no tool call prints nothing, and a broken project never blocks the stop', async t => {
  const project = await fixtureProject(t);
  const quiet = await stopHook(project, EMPTY);
  assert.equal(quiet.code, 0, quiet.stderr);
  assert.equal(quiet.stdout, '');
  assert.equal(quiet.stderr, '');
  // A project without Secvelope state: one line naming the code, exit 0 (exit 2 would keep the agent going).
  const missing = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-audit-missing-')));
  t.after(() => fs.rmSync(missing, { recursive: true, force: true }));
  const broken = await stopHook(missing, SESSION);
  assert.equal(broken.code, 0, broken.stderr);
  assert.deepEqual(JSON.parse(broken.stdout), { systemMessage: 'secvelope · this session: tally unavailable (SECVELOPE_HOOK_PROJECT_MISSING) · next: secvelope status' });
});

test('secvelope enforce shows the audit-mode tally of the last 7 days before it switches', async t => {
  const project = await fixtureProject(t);
  // A week-old audit call is outside the window.
  await writeRows(project, [[OTHER, 'deny', 'allow', 'PATH_READDENY', 13, 8 * 24 * 60]], 'old');
  const human = await run(['enforce', '--project', project]);
  assert.equal(human.code, 0, human.stderr);
  // Every agent session: SESSION's 7 and OTHER's 2 hook calls, plus the 2 gateway calls with no hook twin
  // (digests 8 and 9); the gateway twin of digest 6 is counted once.
  assert.deepEqual(human.stdout.trimEnd().split('\n'), [
    'ok audit    last 7 days in audit mode: 6 allowed · 4 would deny in enforce · 0 ran unchecked · 1 blocked',
    'ok mode     enforce: tool calls that break the policy are blocked (was audit)',
  ]);
  assert.equal((await state.loadState(project)).policy.mode, 'enforce');
  const json = await run(['enforce', '--project', project, '--json']);
  assert.equal(json.code, 0, json.stderr);
  const body = JSON.parse(json.stdout);
  assert.equal(body.mode, 'enforce');
  assert.equal(body.previousMode, 'enforce');
  assert.deepEqual(body.auditTally, { days: 7, calls: 11, allowed: 5, advisory: 1, wouldDeny: 4, ranUnchecked: 0, blocked: 1, denied: 1, duplicates: 1, scope: 'all' });
});
