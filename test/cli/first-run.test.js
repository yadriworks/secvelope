// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { posixSh } = require('../posix-shell');
// First run and removal: a missing kernel runtime or project folder is named with a next step, and a
// Claude Code hook whose CLI or node is gone denies with one actionable line instead of a stack trace.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');
const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
const { describeKernelError } = require('../../packages/cli/lib/kernel-messages.cjs');
const root = path.resolve(__dirname, '../..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const RUNTIME = process.platform === 'darwin' ? 'colima' : 'docker';
// These cases intentionally remove the container runtime from PATH.
const missingRuntime = home => ({ PATH: '', HOME: home, ...(process.platform === 'linux' ? { SECVELOPE_BACKEND: 'container' } : {}) });
const ROOT_ON_LINUX = process.platform !== 'darwin' && typeof process.getuid === 'function' && process.getuid() === 0;

function spawnRun(command, args, { input = '', env = {}, timeoutMs = 30000, cwd } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, env: { ...process.env, SECVELOPE_TOKEN: '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}
const run = (args, options) => spawnRun(process.execPath, [cli, ...args], options);
function tempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function lastJsonLine(stderr) {
  const lines = stderr.trimEnd().split('\n');
  return JSON.parse(lines.at(-1));
}
function assertRuntimeRefusal(result) {
  assert.equal(result.code, 1, result.stderr);
  const lines = result.stderr.trimEnd().split('\n');
  const answer = JSON.parse(lines.at(-1));
  assert.deepEqual(Object.keys(answer), ['error', 'message', 'next']);
  if (process.platform === 'win32') {
    assert.equal(answer.error, 'KERNEL_PLATFORM_UNSUPPORTED');
    assert.match(answer.message, /Kernel confinement/);
    return { answer, lines };
  }
  assert.equal(answer.error, 'KERNEL_RUNTIME_NOT_INSTALLED');
  assert.ok(answer.message.includes(RUNTIME), answer.message);
  assert.match(answer.next, /secvelope setup/);
  assert.doesNotMatch(result.stderr, /no description yet/);
  return { answer, lines };
}

test('B1 doctor names the missing kernel runtime and the next step', async t => {
  if (ROOT_ON_LINUX) { t.diagnostic('running as root on Linux: doctor refuses KERNEL_UNPRIVILEGED_CALLER_REQUIRED first; B2 covers the missing runtime'); return; }
  const home = tempDir(t, 'secvelope-first-home-');
  const { lines } = assertRuntimeRefusal(await run(['doctor', '--json'], { env: missingRuntime(home) }));
  assert.equal(lines.length, 1);
});

test('B2 setup names the missing kernel runtime and the next step', async t => {
  const home = tempDir(t, 'secvelope-first-home-');
  const { lines } = assertRuntimeRefusal(await run(['setup', '--json'], { env: missingRuntime(home) }));
  assert.equal(lines.length, 1);
});

test('B3 run names the missing kernel runtime as its last line', async t => {
  if (ROOT_ON_LINUX) { t.diagnostic('running as root on Linux: run refuses KERNEL_UNPRIVILEGED_CALLER_REQUIRED first; B2 covers the missing runtime'); return; }
  const home = tempDir(t, 'secvelope-first-home-');
  const project = path.join(home, 'project');
  fs.mkdirSync(path.join(project, 'src'), { recursive: true });
  fs.writeFileSync(path.join(project, 'src/app.js'), 'module.exports = 1;\n');
  await state.initialize(project, { mode: 'enforce', template: 'claude-code' });
  const result = await run(['run', '--project', project, '--', 'sh', '-c', 'true'], { env: missingRuntime(home) });
  assert.equal(result.code, 1, result.stderr);
  assert.equal(lastJsonLine(result.stderr).error, process.platform === 'win32' ? 'KERNEL_PLATFORM_UNSUPPORTED' : 'KERNEL_RUNTIME_NOT_INSTALLED', result.stderr);
});

test('B4 a --project folder that does not exist is named, not a raw ENOENT', async t => {
  const base = tempDir(t, 'secvelope-first-');
  const missing = path.join(base, 'missing');
  for (const args of [['status', '--project', missing], ['init', '--project', missing, '--no-hooks']]) {
    const result = await run(args, { env: { HOME: base } });
    assert.equal(result.code, 1, result.stderr);
    const answer = lastJsonLine(result.stderr);
    assert.equal(answer.error, 'E_PROJECT_NOT_FOUND', `${args.at(0)}: ${result.stderr}`);
    assert.ok(answer.message.includes(JSON.stringify(missing)), answer.message);
    assert.equal(fs.existsSync(missing), false, `${args.at(0)} created the missing folder`);
  }
});

test('B5 the missing-runtime message names the install step for each binary', () => {
  const colima = describeKernelError('KERNEL_RUNTIME_NOT_INSTALLED', { binary: 'colima' });
  assert.match(colima.message, /colima/);
  assert.match(colima.next, /brew install colima/);
  const docker = describeKernelError('KERNEL_RUNTIME_NOT_INSTALLED', { binary: 'docker' });
  assert.match(docker.message, /docker/);
  assert.match(docker.next, /Docker/);
  const generic = describeKernelError('KERNEL_RUNTIME_NOT_INSTALLED');
  assert.match(generic.message, /Colima/);
  assert.match(generic.message, /Docker/);
  for (const d of [colima, docker, generic]) {
    assert.ok(d.message.length > 20 && /[.!]$/.test(d.message));
    assert.ok(d.next.length > 10);
    assert.doesNotMatch(`${d.message} ${d.next}`, /commercial/i);
  }
});

// ------------------------------------------------------------------ C: removed CLI or node

async function hookProject(t) {
  const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-first-hook-')));
  const project = path.join(home, 'project');
  // One cleanup, in this order: a service the hook started is stopped before the folder is removed.
  t.after(async () => { await run(['stop', '--project', project, '--json']).catch(() => {}); fs.rmSync(home, { recursive: true, force: true }); });
  fs.mkdirSync(path.join(project, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(project, '.env'), 'TOKEN=x\n');
  await state.initialize(project, { mode: 'enforce', template: 'claude-code' });
  return { home, project };
}
function preToolUse(project) {
  return JSON.stringify({ session_id: 'secvelope-first-run-test', transcript_path: '', cwd: project, permission_mode: 'default',
    hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: path.join(project, '.env') }, tool_use_id: 'toolu-first-run-test' });
}
function installedCommands(project) {
  const settings = JSON.parse(fs.readFileSync(path.join(project, '.claude/settings.local.json'), 'utf8'));
  const commandOf = event => new Map(Object.entries(settings.hooks)).get(event).find(group => group.hooks.some(hook => / # secvelope-managed:v\d+$/.test(hook.command))).hooks.at(0).command;
  return { preToolUse: commandOf('PreToolUse'), sessionStart: commandOf('SessionStart'), settings };
}
const shell = (command, input, project) => spawnRun(posixSh, ['-c', command], { input, cwd: project, env: { CLAUDE_PROJECT_DIR: project } });
function assertGuidance(stderr) {
  const lines = stderr.split('\n');
  assert.equal(lines.length, 2, `expected exactly one line, got: ${stderr}`);
  assert.equal(lines.at(1), '');
  const line = lines.at(0);
  assert.match(line, /^secvelope denied /);
  assert.match(line, /secvelope hook claude --remove/);
  assert.match(line, /settings\.local\.json/);
  assert.match(line, /secvelope-managed:v1/);
  assert.match(line, /secvelope init/);
  assert.match(line, /This is final; tell the user\.$/);
  assert.doesNotMatch(line, /Cannot find module|at Module\.|node:internal/);
  assert.ok(line.length <= 600, `${line.length} characters`);
}

test('C1 a PreToolUse hook whose CLI is gone denies with one actionable line', async t => {
  const { home, project } = await hookProject(t);
  await claudeHook.installHook({ project, binPath: path.join(home, 'gone/secvelope.cjs'), nodePath: process.execPath, home });
  const result = await shell(installedCommands(project).preToolUse, preToolUse(project), project);
  assert.equal(result.code, 2, result.stderr);
  assertGuidance(result.stderr);
});

test('C2 the SessionStart hook with the CLI gone exits 0 with the same guidance', async t => {
  const { home, project } = await hookProject(t);
  await claudeHook.installHook({ project, binPath: path.join(home, 'gone/secvelope.cjs'), nodePath: process.execPath, home });
  const result = await shell(installedCommands(project).sessionStart, JSON.stringify({ session_id: 'secvelope-first-run-test', hook_event_name: 'SessionStart' }), project);
  assert.equal(result.code, 0, result.stderr);
  assertGuidance(result.stderr);
});

test('C3 a hook whose pinned node is gone denies with the same line', async t => {
  const { home, project } = await hookProject(t);
  const command = claudeHook.hookCommand({ nodePath: path.join(home, 'gone/bin/node'), binPath: cli, project, event: undefined });
  const result = await shell(command, preToolUse(project), project);
  assert.equal(result.code, 2, result.stderr);
  assertGuidance(result.stderr);
});

test('C4 the guard does not change a working hook', async t => {
  const { home, project } = await hookProject(t);
  await claudeHook.installHook({ project, binPath: cli, nodePath: process.execPath, home });
  const result = await shell(installedCommands(project).preToolUse, preToolUse(project), project);
  assert.equal(result.code, 2, result.stderr);
  assert.match(result.stderr, /^secvelope denied Read \.env: /);
});

test('C5 a hook written before the guard existed is stale and init rewrites it', async t => {
  const { home, project } = await hookProject(t);
  const q = value => `'${value.replaceAll("'", "'\\''")}'`;
  const old = session => `${q(process.execPath)} ${q(cli)} gate --agent claude --project ${q(project)}${session ? ' --event session-start' : ''} || exit ${session ? 0 : 2} # secvelope-managed:v1`;
  const settings = { env: { CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR: '1' }, hooks: {
    PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: old(false), timeout: 20 }] }],
    SessionStart: [{ matcher: '*', hooks: [{ type: 'command', command: old(true), timeout: 10 }] }] } };
  fs.writeFileSync(path.join(project, '.claude/settings.local.json'), `${JSON.stringify(settings, null, 2)}\n`);
  const inspected = claudeHook.inspect(project, { binPath: cli, nodePath: process.execPath, home });
  assert.equal(inspected.status, 'fail');
  assert.equal(inspected.drift, 'stale');
  assert.equal(inspected.stale.unguarded, true);
  const installed = await claudeHook.installHook({ project, binPath: cli, nodePath: process.execPath, home });
  assert.equal(installed.action, 'updated');
  const now = installedCommands(project);
  assert.ok(now.preToolUse.startsWith('[ -x '), now.preToolUse);
  assert.ok(now.preToolUse.endsWith(' || exit 2 # secvelope-managed:v1'), now.preToolUse);
  assert.ok(now.sessionStart.endsWith(' || exit 0 # secvelope-managed:v1'), now.sessionStart);
  assert.equal(claudeHook.inspect(project, { binPath: cli, nodePath: process.execPath, home }).status, 'pass');
});
