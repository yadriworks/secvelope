// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');

const cli = path.resolve(__dirname, '../../packages/cli/bin/ringwall.cjs');
const managedFixture = require('../helpers/managed-fixture.cjs');
function ringwall(args, { cwd, env = {}, input = '', nodeArgs = [] } = {}) {
  return spawnSync(process.execPath, [...nodeArgs, cli, ...args], { encoding: 'utf8', cwd, env: { ...process.env, RINGWALL_TOKEN: '', ...env }, input });
}
function tmp(t) {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ringwall-cli-ux-')));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}
async function initialized(t) {
  const root = tmp(t);
  await state.initialize(root);
  return root;
}
// Every refusal is one JSON line with exactly these keys and a real sentence.
function refusal(result) {
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stderr.trim().split('\n').length, 1, result.stderr);
  const body = JSON.parse(result.stderr);
  assert.deepEqual(Object.keys(body).sort(), ['error', 'message', 'next']);
  assert.doesNotMatch(body.message, /could not complete the operation|Unsupported or duplicate option/);
  return body;
}

test('usage errors name the offending option and the correct form', async t => {
  const root = await initialized(t), fresh = path.join(tmp(t), 'fresh');
  const cases = [
    [['--project', fresh, 'init'], '--project must follow the command: ringwall init --project DIR'],
    [['--json', 'status'], '--json must follow the command: ringwall status --json'],
    [['--json'], '--json must follow a command, for example: ringwall status --json'],
    [['--expected-cut', 'cut.json'], '--expected-cut must follow a command, for example: ringwall verify --expected-cut FILE'],
    [['--mode', 'audit'], '--mode must follow a command, for example: ringwall init --mode audit|enforce'],
    [['--remove'], '--remove must follow a command, for example: ringwall hook claude --remove'],
    [['--events', 'x.ndjson'], '--events must follow a command, for example: ringwall run --events TARGET'],
    [['status', '--json', '--json'], '--json is given more than once; give it once.'],
    [['run', '--url', 'https://example.test'], '--url is not an option of ringwall run.'],
    [['connect', '--token', 'fixture-cli-credential'], '--token is not an option of ringwall connect.'],
    [['status', 'fixture-cli-credential'], 'ringwall status got an unexpected value (not shown, in case it is a credential); a value only follows its option.'],
    [['init', '--project'], '--project needs a value: ringwall init --project DIR'],
    [['init', '--project=' + fresh], '--project takes its value after a space: ringwall init --project DIR'],
    [['status', '--json=yes'], '--json takes no value: ringwall status --json'],
    [['policy', 'replace'], 'replace is not a policy subcommand; the subcommands are check, explain, test, accept and export: ringwall policy check'],
    [['policy', '--json', 'check'], '--json must follow the subcommand: ringwall policy check --json'],
    [['run', 'node', 'x.js'], 'Put the workload command after --: ringwall run -- COMMAND [ARGS...]'],
    [['run'], 'ringwall run needs a command after --: ringwall run -- COMMAND [ARGS...]'],
    [['run', '--events', 'x.ndjson', '--no-events', '--', 'sh'], '--events and --no-events cannot be combined; give one.'],
    [['disconnect', '--', 'x'], 'A command after -- is accepted only by ringwall run.'],
    [['connect', '--url', 'https://example.test', '--token-stdin'], 'ringwall connect needs --tenant and --agent.'],
    [['connect', '--url', 'https://example.test', '--tenant', 't', '--agent', 'a1', '--token-stdin', '--token-env', 'X'], '--token-stdin and --token-env both supply the credential; give only one.'],
  ];
  for (const [args, message] of cases) {
    const result = ringwall(args, { cwd: root });
    const body = refusal(result);
    assert.equal(body.error, 'E_USAGE', args.join(' '));
    assert.equal(body.message, message, args.join(' '));
    if (args.includes('fixture-cli-credential')) assert.equal((result.stdout + result.stderr).includes('fixture-cli-credential'), false);
    if (args.some(value => value.includes(fresh))) assert.equal(result.stderr.includes(fresh), false);
  }
  assert.equal(fs.existsSync(path.join(fresh, '.ringwall')), false);
  assert.match(JSON.parse(ringwall(['run', '--url', 'https://example.test'], { cwd: root }).stderr).next, /--events TARGET, --no-events, --json/);
  const secret = ringwall(['connect', '--url', 'https://example.test', '--tenant', 't', '--agent', 'a1', '--token-env', 'lower-secret-value'], { cwd: root });
  assert.match(refusal(secret).message, /^--token-env must name an environment variable/);
  assert.equal(secret.stderr.includes('lower-secret-value'), false);
  const unknown = refusal(ringwall(['frobnicate'], { cwd: root }));
  assert.equal(unknown.error, 'E_UNKNOWN_COMMAND');
  assert.equal(unknown.message, 'frobnicate is not a Ringwall command.');
});

test('every refusal carries a sentence and a next step', async t => {
  const root = await initialized(t);
  const empty = refusal(ringwall(['status'], { cwd: tmp(t) }));
  assert.equal(empty.error, 'RINGWALL_STATE_INCOMPLETE');
  assert.match(empty.message, /no complete Ringwall state/);
  assert.match(empty.next, /ringwall init/);

  const stopped = refusal(ringwall(['stop'], { cwd: root }));
  assert.equal(stopped.error, 'RINGWALL_SERVICE_NOT_RUNNING');
  assert.match(stopped.next, /ringwall init/);

  const audit = refusal(ringwall(['run', '--json', '--', 'sh', '-c', 'true'], { cwd: root }));
  assert.equal(audit.error, 'E_AUDIT_MODE');
  assert.equal(audit.message, 'The policy is in audit mode; ringwall run launches only in enforce mode.');
  assert.equal(audit.next, 'Run ringwall enforce, then run the command again.');

  const policyFile = path.join(root, '.ringwall', 'policy.json');
  const original = fs.readFileSync(policyFile, 'utf8');
  fs.writeFileSync(policyFile, JSON.stringify({ ...JSON.parse(original), unknownControl: true }));
  const invalid = refusal(ringwall(['policy', 'check'], { cwd: root }));
  assert.equal(invalid.error, 'POLICY_INVALID');
  assert.match(invalid.next, /ringwall policy check/);
  fs.writeFileSync(policyFile, original);

  fs.writeFileSync(path.join(root, '.ringwall', '.DS_Store'), '', { mode: 0o600 });
  const unknown = refusal(ringwall(['status'], { cwd: root }));
  assert.equal(unknown.error, 'RINGWALL_STATE_UNKNOWN');
  assert.ok(unknown.message.includes('".DS_Store"'));

  const layout = tmp(t);
  fs.writeFileSync(path.join(layout, 'drafts'), 'plain file');
  const refused = refusal(ringwall(['init'], { cwd: layout, env: { PATH: '/usr/bin:/bin' } }));
  assert.equal(refused.error, 'RINGWALL_PROJECT_LAYOUT');
  assert.match(refused.message, /file named drafts/);
  assert.doesNotMatch(refused.message, /Rename/);
  assert.equal(refused.next, 'Rename that file, then run ringwall init again.');
});

test('status prints a human view by default and keeps --json for machines', async t => {
  const root = await initialized(t);
  // Managed settings are read from empty fixture channels, never the machine's own locations.
  const managed = managedFixture.fixtureSources(tmp(t));
  const human = ringwall(['status'], { cwd: root, nodeArgs: managedFixture.preloadArgs(), env: managedFixture.preloadEnv(managed) });
  assert.equal(human.status, 0, human.stderr);
  assert.throws(() => JSON.parse(human.stdout));
  const expected = [
    'Ringwall status for ' + root,
    '  mode        audit: tool calls the policy would deny are recorded, not blocked; changes to Ringwall\'s own controls and some calls Ringwall cannot check are blocked; ringwall run refuses to launch',
    '  policy      .ringwall/policy.json',
    '  service     stopped',
    '  connection  local (not connected)',
    '  receipts    3 signed decisions; status checked the latest segment (3); ringwall verify checks every signature',
    '  tier 1      tool-call gate: service stopped; no Ringwall hook found in .claude/settings.json or .claude/settings.local.json (managed settings checked; server-managed and user settings not checked)',
    '  managed     ok managed settings do not restrict project hooks (read: managed-settings.json, managed-settings.d/*.json, configuration profile com.anthropic.claudecode; not checked: server-managed settings)',
    '  tier 2      kernel: not observed by status — run ringwall doctor',
    'next: ringwall init (starts the local service; safe to rerun)',
  ];
  assert.deepEqual(human.stdout.trimEnd().split('\n'), expected);
  const esc = String.fromCharCode(27);
  assert.equal(human.stdout.includes(esc), false);
  assert.equal(ringwall(['status'], { cwd: root, env: { NO_COLOR: '1' } }).stdout.includes(esc), false);

  const machine = ringwall(['status', '--json'], { cwd: root });
  assert.equal(machine.status, 0, machine.stderr);
  const body = JSON.parse(machine.stdout);
  assert.equal(body.service, 'stopped');
  assert.equal(body.connection.mode, 'local');
  assert.equal(body.kernel, 'not-observed-by-status');
  assert.equal(body.initialized, true);
  assert.equal(body.mode, 'audit');
  assert.equal(body.receiptVerification.streamRecordCount, 3);
  assert.deepEqual(body.agentHooks, { wired: false, files: [] });

  fs.mkdirSync(path.join(root, '.claude'));
  fs.writeFileSync(path.join(root, '.claude', 'settings.local.json'), JSON.stringify({ hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'ringwall gate # ringwall-managed:v1' }] }] } }));
  assert.ok(ringwall(['status'], { cwd: root }).stdout.includes('a Ringwall hook is wired in .claude/settings.local.json'));
  assert.deepEqual(JSON.parse(ringwall(['status', '--json'], { cwd: root }).stdout).agentHooks, { wired: true, files: ['.claude/settings.local.json'] });
});

test('help documents --json for run', () => {
  const help = ringwall(['--help']).stdout;
  assert.match(help, /ringwall run \[--project DIR\] \[--events TARGET\|--no-events\] \[--json\] -- COMMAND/);
  assert.match(help, /ringwall --version \[--json\]/);
  assert.match(help, /NO_COLOR/);
});

test('help labels ringwall run a preview and lists its known limits', () => {
  const help = ringwall(['--help']).stdout;
  assert.match(help, /-- COMMAND \[ARGS\.\.\.\] {3}\(preview: no network; node, npm, python3 and sh only; ringwall help run\)/);
  const topic = ringwall(['help', 'run']);
  assert.equal(topic.status, 0, topic.stderr);
  assert.match(topic.stdout, /^ringwall run -- COMMAND \[ARGS\.\.\.\] is a preview\./);
  assert.match(topic.stdout, /no network inside the run/);
  assert.match(topic.stdout, /only node, npm, python3 and sh start/);
  assert.match(topic.stdout, /many writable files, or with symbolic links that point outside the project, may refuse to launch/);
  assert.match(topic.stdout, /links inside the project are followed/);
  assert.match(topic.stdout, /a run can report success after running zero tests/);
  assert.match(topic.stdout, /counts file accesses the sandbox refused, from the workload's own EACCES\/EPERM\/EROFS output/);
  assert.doesNotMatch(topic.stdout, /refused or not/);
  assert.match(topic.stdout, /every run that starts, and every launch the kernel refused, writes \.ringwall\/runs\/<runId>\.json; ringwall runs lists refused launches as refused \(CODE\)/);
  assert.match(topic.stdout, /ringwall test launches a tiny workload in this project/);
});

test('every human-mode ringwall run starts with the preview notice on stderr; --json does not', async t => {
  const root = await initialized(t);
  const file = path.join(root, '.ringwall', 'policy.json');
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), mode: 'audit' }));
  const human = ringwall(['run', '--', 'sh', '-c', 'true'], { cwd: root });
  assert.equal(human.status, 1);
  assert.equal(human.stderr.split('\n').at(0), 'ringwall run is a preview: no network; node, npm, python3 and sh only. See ringwall help run.');
  const machine = ringwall(['run', '--json', '--', 'sh', '-c', 'true'], { cwd: root });
  assert.doesNotMatch(machine.stderr, /is a preview/);
  assert.equal(refusal(machine).error, 'E_AUDIT_MODE');
  // Refused before launch is still a recorded run, listed as refused, not interrupted.
  const listed = ringwall(['runs'], { cwd: root });
  assert.equal(listed.status, 0, listed.stderr);
  assert.equal((listed.stdout.match(/refused \(E_AUDIT_MODE\)/g) || []).length, 2, listed.stdout);
  assert.doesNotMatch(listed.stdout, /interrupted or still running/);
});

// npx is not started directly: the next step wraps it in sh -c with the tool
// the command named, never "npx npx".
test('ringwall run -- npx TOOL is refused with a next step that runs npx through sh -c', async t => {
  // The kernel checks the command before it starts anything, but on macOS the
  // project must first be under the home directory; this one is tiny and removed after.
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), '.ringwall-cli-ux-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  await state.initialize(root);
  const file = path.join(root, '.ringwall', 'policy.json');
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), mode: 'enforce' }));
  const body = refusal(ringwall(['run', '--json', '--', 'npx', '--yes', 'vitest', 'run'], { cwd: root }));
  if (process.platform === 'win32') {
    assert.equal(body.error, 'KERNEL_PLATFORM_UNSUPPORTED');
    assert.match(body.message, /Kernel confinement/);
    return;
  }
  assert.equal(body.error, 'KERNEL_NAMED_RUNTIME_REQUIRED');
  assert.match(body.next, /ringwall run -- sh -c "npx vitest \.\.\."/);
  assert.doesNotMatch(body.next, /npx npx/);
});

test('the audit-mode refusal names the actual mode', async t => {
  const root = await initialized(t);
  const file = path.join(root, '.ringwall', 'policy.json');
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), mode: 'frozen' }));
  const body = refusal(ringwall(['run', '--json', '--', 'sh', '-c', 'true'], { cwd: root }));
  assert.equal(body.error, 'E_AUDIT_MODE');
  assert.equal(body.message, 'The policy is in frozen mode; ringwall run launches only in enforce mode.');
});

test('help accepts a command name', () => {
  for (const args of [['help', 'run'], ['--help', 'status'], ['-h', 'connect']]) {
    const result = ringwall(args);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, new RegExp('ringwall ' + args[1]));
  }
  assert.equal(refusal(ringwall(['help', 'bogus'])).error, 'E_USAGE');
});

test('a hook is detected only as a real command inside a real project file', async t => {
  const root = await initialized(t), outside = tmp(t);
  const hooks = command => JSON.stringify({ hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command }] }] } });
  const wired = () => JSON.parse(ringwall(['status', '--json'], { cwd: root }).stdout).agentHooks;
  fs.mkdirSync(path.join(outside, 'real'));
  fs.writeFileSync(path.join(outside, 'real', 'settings.json'), hooks('ringwall gate # ringwall-managed:v1'));
  fs.symlinkSync(path.join(outside, 'real'), path.join(root, '.claude'));
  assert.deepEqual(wired(), { wired: false, files: [] });
  fs.rmSync(path.join(root, '.claude'));
  fs.mkdirSync(path.join(root, '.claude'));
  fs.writeFileSync(path.join(root, '.claude', 'settings.json'), JSON.stringify({ note: 'ringwall-managed:v1', hooks: {} }));
  assert.deepEqual(wired(), { wired: false, files: [] });
  fs.writeFileSync(path.join(root, '.claude', 'settings.json'), hooks('ringwall gate # ringwall-managed:v1'));
  assert.deepEqual(wired(), { wired: true, files: ['.claude/settings.json'] });
});
