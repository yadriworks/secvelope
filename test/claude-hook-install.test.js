// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { posixSh } = require('./posix-shell');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawn, execFileSync } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const claudeHook = require('../packages/cli/lib/claude-hook.cjs');
const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');

function tmp(t, name = 'secvelope-hook-install-') {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), name)));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
async function initialized(t, name) {
  const root = tmp(t, name);
  await state.initialize(root, { mode: 'enforce', template: 'claude-code' });
  return root;
}
// hook claude --remove loosens the policy, so it runs only for a person at a terminal (lib/presence.cjs,
// covered by test/presence.test.js). These suites test what remove does, so they run it with the
// test-only preload that stands in for that person.
const HUMAN_PRESENT = path.join(__dirname, 'helpers', 'human-present.cjs');
function run(args, { env = {}, cwd } = {}) {
  const human = args.includes('--remove') ? ['--require', HUMAN_PRESENT] : [];
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...human, cli, ...args], { cwd, env: { ...process.env, SECVELOPE_TOKEN: '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}
const hook = (project, extra = [], options = {}) => run(['hook', 'claude', '--project', project, '--json', ...extra], options);
function refusalCode(result) { assert.equal(result.code, 1, result.stdout); return JSON.parse(result.stderr).error; }
function settingsFile(project) { return path.join(project, '.claude', 'settings.local.json'); }
function writeFixture(project, value) { fs.mkdirSync(path.join(project, '.claude'), { recursive: true }); fs.writeFileSync(settingsFile(project), `${JSON.stringify(value, null, 2)}\n`); }
function readSettings(project) { return JSON.parse(fs.readFileSync(settingsFile(project), 'utf8')); }
function ownedHooks(value, event) {
  const groups = value.hooks && new Map(Object.entries(value.hooks)).get(event);
  return (Array.isArray(groups) ? groups : []).flatMap(group => (Array.isArray(group.hooks) ? group.hooks : []).filter(h => /secvelope-managed:v\d+$/.test(h.command)));
}

test('installing merges into an existing settings file without touching foreign keys', async t => {
  const project = await initialized(t);
  const fixture = { permissions: { allow: ['Bash(npm test:*)'] }, env: { FOO: 'bar' },
    hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo foreign-pre' }] }], PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'echo foreign-post' }] }] },
    statusLine: { type: 'command', command: 'echo status' } };
  writeFixture(project, fixture);
  const result = await hook(project);
  assert.equal(JSON.parse(result.stdout).action, 'installed', result.stdout + result.stderr);
  const value = readSettings(project);
  assert.deepEqual(value.permissions, fixture.permissions);
  assert.equal(claudeHook.ENV_KEY, 'CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR');
  assert.deepEqual(value.env, { ...fixture.env, CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: '1' });
  assert.deepEqual(value.statusLine, fixture.statusLine);
  assert.deepEqual(value.hooks.PostToolUse, fixture.hooks.PostToolUse);
  assert.deepEqual(value.hooks.PreToolUse.find(g => g.matcher === 'Bash'), fixture.hooks.PreToolUse.at(0));
  const owned = ownedHooks(value, 'PreToolUse');
  assert.equal(owned.length, 1);
  assert.equal(owned.at(0).timeout, 20);
  const ownedGroup = value.hooks.PreToolUse.find(g => g.matcher === '*' && ownedHooks({ hooks: { PreToolUse: [g] } }, 'PreToolUse').length === 1);
  assert.ok(ownedGroup, 'a matcher:* group holds exactly the owned hook');
  assert.equal(ownedGroup.hooks.length, 1);
  assert.equal(ownedHooks(value, 'SessionStart').length, 1);
});

// The env key is not owned by name alone: a user's own CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR
// (say '0', set on purpose) must not be overwritten to '1' on install or deleted on --remove. Only a
// value Secvelope itself set (exactly '1') is ever touched.
test('a foreign CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR value is left alone by install and remove', async t => {
  const project = await initialized(t);
  writeFixture(project, { env: { CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: '0' } });
  const installed = await hook(project);
  const installedBody = JSON.parse(installed.stdout);
  assert.equal(installedBody.action, 'installed');
  assert.match(installedBody.warnings.join('\n'), /already sets CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR.*not.*"1"/);
  assert.equal(readSettings(project).env.CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR, '0');
  const again = await hook(project);
  assert.equal(JSON.parse(again.stdout).action, 'unchanged');
  assert.equal(readSettings(project).env.CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR, '0');
  const removed = await hook(project, ['--remove']);
  assert.equal(JSON.parse(removed.stdout).action, 'removed');
  assert.equal(readSettings(project).env.CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR, '0');
});

test('a second install is unchanged and byte-identical; remove restores the fixture exactly', async t => {
  const project = await initialized(t);
  const fixture = { permissions: { allow: ['Bash(npm test:*)'] }, env: { FOO: 'bar' },
    hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo foreign-pre' }] }] } };
  writeFixture(project, fixture);
  const fixtureBytes = fs.readFileSync(settingsFile(project));
  await hook(project);
  const after = fs.readFileSync(settingsFile(project));
  const again = await hook(project);
  assert.equal(JSON.parse(again.stdout).action, 'unchanged');
  assert.ok(after.equals(fs.readFileSync(settingsFile(project))));

  const removed = await hook(project, ['--remove']);
  assert.equal(JSON.parse(removed.stdout).action, 'removed');
  assert.ok(fixtureBytes.equals(fs.readFileSync(settingsFile(project))), 'remove must restore the exact fixture bytes');

  const secondRemove = await hook(project, ['--remove']);
  assert.equal(JSON.parse(secondRemove.stdout).action, 'absent');
});

test('a lone owned hook is removed entirely, deleting empty hooks and the file if nothing is left', async t => {
  const project = await initialized(t);
  await hook(project);
  assert.ok(fs.existsSync(settingsFile(project)));
  const removed = await hook(project, ['--remove']);
  assert.equal(JSON.parse(removed.stdout).action, 'removed');
  assert.equal(fs.existsSync(settingsFile(project)), false);
});

test('an old marker version is migrated and a mixed group keeps its foreign hook', async t => {
  const project = await initialized(t);
  writeFixture(project, { hooks: { PreToolUse: [
    { matcher: '*', hooks: [{ type: 'command', command: 'old-secvelope-command # secvelope-managed:v0', timeout: 20 }] },
    { matcher: 'Write', hooks: [{ type: 'command', command: 'echo mine' }, { type: 'command', command: 'old-secvelope-command # secvelope-managed:v0' }] },
  ] } });
  await hook(project);
  const value = readSettings(project);
  const owned = ownedHooks(value, 'PreToolUse');
  assert.equal(owned.length, 1);
  assert.doesNotMatch(owned.at(0).command, /secvelope-managed:v0/);
  const mixed = value.hooks.PreToolUse.find(g => g.matcher === 'Write');
  assert.deepEqual(mixed.hooks, [{ type: 'command', command: 'echo mine' }]);
});

test('refusals: invalid JSON, a symlinked file, home scope and an uninitialized project', async t => {
  const project = await initialized(t);
  fs.mkdirSync(path.join(project, '.claude'), { recursive: true });
  fs.writeFileSync(settingsFile(project), '{not json');
  const before = fs.readFileSync(settingsFile(project));
  const invalid = await hook(project);
  assert.equal(refusalCode(invalid), 'SECVELOPE_HOOK_SETTINGS_INVALID');
  assert.ok(before.equals(fs.readFileSync(settingsFile(project))));

  const linked = await initialized(t);
  fs.mkdirSync(path.join(linked, '.claude'), { recursive: true });
  const real = path.join(linked, 'real-settings.json');
  fs.writeFileSync(real, '{}');
  fs.symlinkSync(real, settingsFile(linked));
  const symlinkResult = await hook(linked);
  assert.equal(refusalCode(symlinkResult), 'SECVELOPE_HOOK_SETTINGS_UNSAFE');

  const homeProject = await initialized(t);
  const homeResult = await hook(homeProject, [], { env: { HOME: homeProject, USERPROFILE: homeProject } });
  assert.equal(refusalCode(homeResult), 'E_PROJECT_SCOPE');

  const bare = tmp(t);
  const bareResult = await hook(bare);
  assert.equal(refusalCode(bareResult), 'E_NOT_INITIALIZED');

  const inside = await initialized(t);
  await assert.rejects(claudeHook.installHook({ project: inside, binPath: path.join(inside, 'secvelope.cjs') }), { code: 'SECVELOPE_HOOK_BINARY_IN_PROJECT' });
});

test('the installed command runs as Claude Code would, from a project path with a space', async t => {
  // This test executes the installed hook command directly (below), which starts a real
  // `secvelope serve` process. tmp(t) registers the fixture-removal hook immediately, so the
  // stop hook is registered here, deliberately before calling tmp(t): node:test runs t.after
  // hooks in registration order, and stopping the service while its .secvelope state directory
  // still exists is what lets it exit instead of leaking.
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hook-install-'));
  const project = path.join(root, 'a project with spaces');
  t.after(async () => { await run(['stop', '--project', project, '--json']).catch(() => {}); });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(project, { recursive: true });
  await state.initialize(project, { mode: 'enforce', template: 'claude-code' });
  fs.mkdirSync(path.join(project, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(project, 'src.js'), 'x\n');
  fs.writeFileSync(path.join(project, '.env'), 'x\n');
  const installed = await hook(project);
  const command = JSON.parse(installed.stdout).command;

  const exec = payload => new Promise((resolve, reject) => {
    const child = spawn(posixSh, ['-c', command], { env: { PATH: '/usr/bin:/bin', HOME: os.homedir() }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('TIMEOUT')); }, 15000);
    child.stdout.on('data', d => { stdout += d; }); child.stderr.on('data', d => { stderr += d; });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(JSON.stringify(payload));
  });
  const okCall = { session_id: crypto.randomUUID(), hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: path.join(project, 'src.js') }, tool_use_id: 'toolu_01abc' };
  const allow = await exec(okCall);
  assert.equal(allow.code, 0, allow.stdout + allow.stderr);
  assert.equal(allow.stdout, ''); assert.equal(allow.stderr, '');
  const denyCall = { ...okCall, tool_input: { file_path: path.join(project, '.env') } };
  const deny = await exec(denyCall);
  assert.equal(deny.code, 2);
  assert.match(deny.stdout, /"permissionDecision":"deny"/);
});

// A broken hook (crash, timeout, wrong exit code) must not print "ok self-test". These cover
// classifySelfTest directly, independent of actually spawning a hook.
test('classifySelfTest only accepts an enforce deny or an audit no-op; anything else fails', () => {
  assert.equal(claudeHook.classifySelfTest({ mode: 'enforce', selfTest: { code: 2, sentence: 'secvelope denied Read .env: nope.', ms: 5 } }).ok, true);
  const wrongCode = claudeHook.classifySelfTest({ mode: 'enforce', selfTest: { code: 0, sentence: '', ms: 5 } });
  assert.equal(wrongCode.ok, false);
  assert.match(wrongCode.reason, /expected exit 2/);
  const notADeny = claudeHook.classifySelfTest({ mode: 'enforce', selfTest: { code: 2, sentence: 'not a deny sentence', ms: 5 } });
  assert.equal(notADeny.ok, false);
  // Audit's exit 0 with no output is also what a hook that never reached the gate looks
  // like, so audit passes only with the probe's own signed audit record of a deny that was let through.
  const probe = { code: 0, sentence: '', ms: 5, decisionId: 'toolu-init-selftest-abc' };
  const auditRecord = { decisionId: 'toolu-init-selftest-abc', mode: 'audit', originalDecision: 'deny', effectiveDecision: 'allow' };
  assert.equal(claudeHook.classifySelfTest({ mode: 'audit', selfTest: probe, recorded: auditRecord }).ok, true);
  const unrecorded = claudeHook.classifySelfTest({ mode: 'audit', selfTest: probe, recorded: null });
  assert.equal(unrecorded.ok, false);
  assert.match(unrecorded.reason, /no audit record of the probe was written, so the call never reached the gate/);
  assert.equal(claudeHook.classifySelfTest({ mode: 'audit', selfTest: { code: 0, sentence: '', ms: 5 } }).ok, false);
  for (const wrong of [{ decisionId: 'toolu-other' }, { originalDecision: 'allow' }, { effectiveDecision: 'deny' }, { mode: 'enforce' }]) {
    assert.equal(claudeHook.classifySelfTest({ mode: 'audit', selfTest: probe, recorded: { ...auditRecord, ...wrong } }).ok, false, JSON.stringify(wrong));
  }
  const auditLeaked = claudeHook.classifySelfTest({ mode: 'audit', selfTest: { code: 2, sentence: 'secvelope denied Read .env: nope.', ms: 5 } });
  assert.equal(auditLeaked.ok, false);
  assert.match(auditLeaked.reason, /expected exit 0/);
  const crashed = claudeHook.classifySelfTest({ mode: 'enforce', selfTest: { error: 'timed out', code: null, sentence: '', ms: 5000 } });
  assert.equal(crashed.ok, false);
  assert.match(crashed.reason, /timed out/);
  assert.equal(claudeHook.classifySelfTest({ mode: 'enforce', selfTest: undefined }).ok, false);
  const unsupported = claudeHook.classifySelfTest({ mode: 'frozen', selfTest: { code: 2, sentence: '', ms: 1 } });
  assert.equal(unsupported.ok, false);
  assert.match(unsupported.reason, /no defined outcome/);
});

// A broken pinned node can exit before reading the probe; writing the probe then fails with EPIPE.
// The payload here is larger than a pipe buffer, so the write is still pending when the hook exits
// and the EPIPE happens on every platform. The self-test must report the hook's exit, not crash init.
test('the init self-test reports a hook that exits without reading the probe instead of crashing', async () => {
  const project = path.join(os.tmpdir(), 'p'.repeat(262144));
  const selfTest = await claudeHook.initSelfTest({ command: 'exit 0', project });
  assert.equal(selfTest.error, undefined);
  assert.equal(selfTest.code, 0);
  assert.equal(selfTest.sentence, '');
  const outcome = claudeHook.classifySelfTest({ mode: 'enforce', selfTest });
  assert.equal(outcome.ok, false);
  assert.match(outcome.reason, /expected exit 2 with a deny sentence in enforce mode, got exit 0 and no output/);
});

test('hookNodePath reads back the interpreter hookCommand pinned, quotes included', () => {
  for (const nodePath of ['/usr/local/bin/node', "/opt/it's here/bin/node"]) {
    const command = claudeHook.hookCommand({ nodePath, binPath: '/x/secvelope.cjs', project: '/p', event: undefined });
    assert.equal(claudeHook.hookNodePath(command), nodePath);
  }
  assert.equal(claudeHook.hookNodePath('node secvelope.cjs gate'), null);
  assert.equal(claudeHook.hookNodePath(undefined), null);
});

// env is fixed to an empty PATH throughout: stableNodePath now also walks PATH (see the PATH-specific
// tests below), and without pinning PATH here these candidate-list-only cases would be at the mercy
// of whatever "node" happens to be resolvable on this machine's real PATH.
const NO_PATH_ENV = { PATH: '' };
test('stableNodePath prefers a stable node symlink over one that is version-specific', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-node-'));
  try {
    const real = process.execPath;
    const goodLink = path.join(directory, 'good-node');
    fs.symlinkSync(real, goodLink);
    const badLink = path.join(directory, 'bad-node');
    fs.writeFileSync(badLink, '', { mode: 0o755 });
    const versionOf = file => (fs.realpathSync(file) === fs.realpathSync(real) ? 'v22.14.0' : '');
    const chosen = claudeHook.stableNodePath({ execPath: real, candidates: [badLink, goodLink], versionOf, env: NO_PATH_ENV });
    assert.equal(fs.realpathSync(chosen.nodePath), fs.realpathSync(goodLink));
    const none = claudeHook.stableNodePath({ execPath: real, candidates: [badLink], versionOf, env: NO_PATH_ENV });
    assert.equal(none.nodePath, real);
    assert.match(none.warning, /No stable node/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

// stableNodePath must not ignore PATH, or it could pin a node the invoking shell would never resolve
// to. These cover: PATH wins over the fixed candidate list, a version-manager PATH directory (nvm/fnm/volta/asdf
// /Cellar) is skipped even though it is on PATH, and among several stable candidates the one whose
// major matches the node currently running Secvelope is preferred over an arbitrary stable one.
test('stableNodePath prefers a stable node found on PATH over the fixed candidate list', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-node-path-'));
  try {
    const real = process.execPath;
    const onPath = path.join(directory, process.platform === 'win32' ? 'node.exe' : 'node');
    fs.symlinkSync(real, onPath);
    const fixedOnly = path.join(directory, 'fixed-node');
    fs.symlinkSync(real, fixedOnly);
    const versionOf = file => (fs.realpathSync(file) === fs.realpathSync(real) ? 'v22.14.0' : '');
    const chosen = claudeHook.stableNodePath({ execPath: real, candidates: [fixedOnly], versionOf, env: { PATH: directory }, runningVersion: 'v22.14.0' });
    assert.equal(chosen.nodePath, onPath);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
test('stableNodePath skips a version-manager directory on PATH (nvm/fnm/volta/asdf/Cellar)', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-node-nvm-'));
  const nvmDir = path.join(directory, '.nvm', 'versions', 'node', 'v20.0.0', 'bin');
  fs.mkdirSync(nvmDir, { recursive: true });
  try {
    const real = process.execPath;
    fs.symlinkSync(real, path.join(nvmDir, 'node'));
    const goodLink = path.join(directory, 'good-node');
    fs.symlinkSync(real, goodLink);
    const versionOf = file => (fs.realpathSync(file) === fs.realpathSync(real) ? 'v22.14.0' : '');
    const chosen = claudeHook.stableNodePath({ execPath: real, candidates: [goodLink], versionOf, env: { PATH: nvmDir } });
    assert.equal(chosen.nodePath, goodLink);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
test('stableNodePath prefers the candidate whose major matches the node running Secvelope', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-node-major-'));
  try {
    const node24 = path.join(directory, 'node24'), node22 = path.join(directory, 'node22');
    fs.writeFileSync(node24, ''); fs.chmodSync(node24, 0o755);
    fs.writeFileSync(node22, ''); fs.chmodSync(node22, 0o755);
    const versionOf = file => (file === node24 ? 'v24.0.0' : file === node22 ? 'v22.14.0' : '');
    const chosen = claudeHook.stableNodePath({ execPath: '/does/not/matter', candidates: [node24, node22], versionOf, env: NO_PATH_ENV, runningVersion: 'v22.14.0' });
    assert.equal(chosen.nodePath, node22);
    const chosenOther = claudeHook.stableNodePath({ execPath: '/does/not/matter', candidates: [node24, node22], versionOf, env: NO_PATH_ENV, runningVersion: 'v24.0.0' });
    assert.equal(chosenOther.nodePath, node24);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('(SHOULD) the per-user settings file is git-excluded on install and un-excluded on remove', async t => {
  const project = await initialized(t);
  // Isolate from the developer machine's own global/system git config: a real ~/.config/git/ignore
  // (or any core.excludesFile) can already list "**/.claude/settings.local.json" for unrelated reasons,
  // which would make check-ignore report the file as already ignored before Secvelope ever writes
  // anything, and flip "added" to "present" through no fault of the code under test. When core.excludesFile
  // is unset, git still falls back to $XDG_CONFIG_HOME/git/ignore on its own, so that must be cleared too.
  const empty = tmp(t);
  const gitEnv = { GIT_CONFIG_GLOBAL: path.join(empty, 'absent'), GIT_CONFIG_NOSYSTEM: '1', XDG_CONFIG_HOME: empty };
  const git = (...args) => execFileSync('git', ['-C', project, ...args], { env: { ...process.env, ...gitEnv } });
  execFileSync('git', ['init', '--quiet', project], { env: { ...process.env, ...gitEnv } });
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'user.name', 'Test');
  const installed = await hook(project, [], { env: gitEnv });
  assert.equal(JSON.parse(installed.stdout).gitExclude, 'added');
  git('check-ignore', '-q', '.claude/settings.local.json');
  const again = await hook(project, [], { env: gitEnv });
  assert.equal(JSON.parse(again.stdout).gitExclude, 'present');
  const removed = await hook(project, ['--remove'], { env: gitEnv });
  assert.equal(JSON.parse(removed.stdout).gitExclude, 'removed');
  let raised = false;
  try { git('check-ignore', '-q', '.claude/settings.local.json'); }
  catch (error) { raised = true; assert.equal(error.status, 1); }
  assert.ok(raised);
});

test('a fixture that is a git worktree fixture under the home directory never touches an enclosing repository', () => {
  assert.equal(claudeHook.gitExclude(os.tmpdir()), 'skipped');
});

test('stableNodePath rejects every runtime below the CLI floor even when it matches the running major', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hook-floor-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const candidate = path.join(dir, 'node');
  fs.writeFileSync(candidate, '', { mode: 0o755 });
  assert.equal(claudeHook.stableNodePath({ candidates: [candidate], versionOf: () => 'v22.14.0',
    runningVersion: 'v22.14.0', env: NO_PATH_ENV }).nodePath, candidate);
  for (const version of ['v20.19.5', 'v22.13.9', '', 'garbage']) {
    const result = claudeHook.stableNodePath({ execPath: 'fallback', candidates: [candidate],
      versionOf: () => version, runningVersion: 'v22.14.0', env: NO_PATH_ENV });
    assert.equal(result.nodePath, 'fallback');
    assert.match(result.warning, /22\.14\.0/);
  }
});
