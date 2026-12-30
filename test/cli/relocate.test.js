// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A project folder that was moved, renamed or copied after secvelope init (MOVE-n). Every fixture
// lives in its own folder under os.tmpdir(); t.after stops every service it started and removes it.
// Each spawn sets CLAUDE_PROJECT_DIR explicitly or removes it, and init and relocate get a
// CLAUDE_CODE_TMPDIR inside the fixture, so no test depends on the real /tmp/claude-<uid>.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, execFileSync } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');
const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
const genericGate = require('../../packages/cli/lib/generic-gate.cjs');
const { describeError } = require('../../packages/cli/lib/messages.cjs');
const relocateLib = require('../../packages/cli/lib/relocate.cjs');
const cli = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');
const READ = JSON.stringify({ tool: 'read', path: 'README.md' });
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

// The environment of every spawn: CLAUDE_PROJECT_DIR is removed unless a test sets it, and a key
// given as undefined is removed too.
function spawnEnv(env) {
  const merged = new Map(Object.entries({ ...process.env, SECVELOPE_TOKEN: '' }));
  merged.delete('CLAUDE_PROJECT_DIR');
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) merged.delete(key); else merged.set(key, value);
  }
  return Object.fromEntries(merged);
}
function collect(child, input, timeoutMs) {
  return new Promise((resolve, reject) => {
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('SPAWN_TIMEOUT')); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}
function run(args, { input = '', env = {}, cwd, timeoutMs = 60000 } = {}) {
  return collect(spawn(process.execPath, [cli, ...args], { cwd, env: spawnEnv(env), stdio: ['pipe', 'pipe', 'pipe'] }), input, timeoutMs);
}
// The CLI's refusal line on stderr: { error, message, next }.
function refusal(result, code) {
  assert.equal(result.code, 1, `${result.stdout}${result.stderr}`);
  const body = JSON.parse(result.stderr.trim());
  assert.equal(body.error, code, result.stderr);
  return body;
}
function json(result) {
  assert.equal(result.code, 0, `${result.stdout}${result.stderr}`);
  return JSON.parse(result.stdout);
}

// ---------------------------------------------------------------- fixtures

function servePids(root) {
  const { listProcesses, leakedServeLines } = require('../../scripts/check-no-leak');
  return leakedServeLines(listProcesses(), [root]).map(line => Number(line.split(' ').at(0)))
    .filter(pid => Number.isInteger(pid) && pid > 0);
}
function alive(pid) { try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; } }
// Stops every service a fixture started (at whatever path it now lives), then removes the fixture.
async function cleanup(root) {
  for (const name of fs.existsSync(root) ? fs.readdirSync(root) : []) {
    if (fs.existsSync(path.join(root, name, '.secvelope', 'runtime.json'))) await run(['stop', '--project', path.join(root, name), '--json']).catch(() => {});
  }
  const pids = servePids(root);
  for (const pid of pids) { try { process.kill(pid, 'SIGTERM'); } catch (_) { /* already gone */ } }
  for (let waited = 0; waited < 5000 && pids.some(alive); waited += 100) await pause(100);
  for (const pid of pids.length ? servePids(root).filter(id => pids.includes(id)) : []) { try { process.kill(pid, 'SIGKILL'); } catch (_) { /* already gone */ } }
  fs.rmSync(root, { recursive: true, force: true });
}
function fixture(t) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-move-')));
  t.after(() => cleanup(root));
  const taskBase = path.join(root, 'claude-tmp');
  fs.mkdirSync(taskBase, { mode: 0o700 });
  return {
    root, taskBase,
    dir: name => path.join(root, name),
    // A project with README.md, src/a.js, .env and .claude/.
    create(name) {
      const project = path.join(root, name);
      for (const [file, text] of [['README.md', '# moved fixture\n'], ['src/a.js', 'module.exports = 1;\n'], ['.env', 'TOKEN=x\n']]) {
        fs.mkdirSync(path.dirname(path.join(project, file)), { recursive: true });
        fs.writeFileSync(path.join(project, file), text);
      }
      fs.mkdirSync(path.join(project, '.claude'), { recursive: true });
      return project;
    },
    // secvelope init through the CLI: claude-code, enforce, hooks installed, service started.
    async init(name, { args = [], env = {} } = {}) {
      const project = this.create(name);
      const result = await run(['init', '--project', project, '--json', '--mode', 'enforce', ...args], { env: { CLAUDE_CODE_TMPDIR: taskBase, ...env } });
      json(result);
      return project;
    },
    relocate(project, { env = {} } = {}) {
      return run(['relocate', '--project', project, '--json'], { env: { CLAUDE_CODE_TMPDIR: taskBase, ...env } });
    },
  };
}
async function stop(project) {
  const previous = runtimeOf(project);
  const stopped = json(await run(['stop', '--project', project, '--json']));
  assert.equal(stopped.stopped, true);
  assert.equal(stopped.bootId, previous.bootId);
  if (process.platform === 'win32') assert.ok(await waitGone(previous.pid, 8000), 'service still holds the project');
}
// Windows can briefly retain a service log handle after the process exits.
// Only retry a stopped fixture's rename. Live moves exercise the lock directly.
async function renameStopped(from, to) {
  for (let attempt = 0; ; attempt++) {
    try { return fs.renameSync(from, to); }
    catch (error) {
      if (process.platform !== 'win32' || attempt >= 6 || !['EPERM', 'EACCES', 'EBUSY'].includes(error.code)) throw error;
      await pause(25 * (2 ** attempt));
    }
  }
}
async function recordCount(project) {
  const report = json(await run(['verify', '--project', project, '--json']));
  assert.equal(report.valid, true);
  return report.recordCount;
}
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const configOf = project => readJson(path.join(project, '.secvelope', 'config.json'));

// ---------------------------------------------------------------- hook helpers

function settingsOf(project) { return readJson(path.join(project, '.claude', 'settings.local.json')); }
function ownedCommand(project, event) {
  const groups = new Map(Object.entries(settingsOf(project).hooks)).get(event);
  const owned = groups.flatMap(group => group.hooks).filter(hook => / # secvelope-managed:v\d+$/.test(hook.command));
  assert.equal(owned.length, 1);
  return owned.at(0).command;
}
function payload(cwd, toolName, toolInput, extra = {}) {
  return { session_id: crypto.randomUUID(), transcript_path: path.join(os.tmpdir(), 't.jsonl'), cwd, permission_mode: 'default',
    hook_event_name: 'PreToolUse', tool_name: toolName, tool_input: toolInput, tool_use_id: `toolu_${crypto.randomBytes(8).toString('hex')}`, ...extra };
}
// Runs a hook command as Claude Code does: through /bin/sh, in the session folder, with CLAUDE_PROJECT_DIR.
function runHook(command, body, { cwd, projectDir }) {
  return collect(spawn(require('../posix-shell').posixSh, ['-c', command], { cwd, env: spawnEnv({ CLAUDE_PROJECT_DIR: projectDir }), stdio: ['pipe', 'pipe', 'pipe'] }), JSON.stringify(body), 30000);
}
function hookDenied(result) {
  assert.equal(result.code, 2, `${result.stdout}${result.stderr}`);
  const reason = JSON.parse(result.stdout).hookSpecificOutput.permissionDecisionReason;
  assert.equal(result.stderr, `${reason}\n`);
  assert.ok(reason.length <= 600 && !reason.includes('\n'), reason);
  return reason;
}
function hookAllowed(result) {
  assert.equal(result.code, 0, `${result.stdout}${result.stderr}`);
  assert.equal(result.stdout, '');
}

// ---------------------------------------------------------------- MOVE-1

test('MOVE-1: a moved project names both folders and secvelope relocate; a malformed recorded path stays SECVELOPE_STATE_INVALID', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  await stop(A);
  const B = fx.dir('proj-b');
  await renameStopped(A, B);
  for (const command of [['status'], ['init'], ['hook', 'claude'], ['enforce'], ['runs']]) {
    const body = refusal(await run([...command, '--project', B, '--json']), 'SECVELOPE_PROJECT_MOVED');
    const text = `${body.message} ${body.next}`;
    assert.ok(text.includes(JSON.stringify(A)) && text.includes(JSON.stringify(B)), `${command.join(' ')}: ${text}`);
    assert.match(body.next, /secvelope relocate --project /);
  }
  await assert.rejects(state.loadState(B), { code: 'SECVELOPE_PROJECT_MOVED', detail: { recorded: A, current: B } });

  const checked = await run(['check', '--project', B, '--json'], { input: READ });
  assert.equal(checked.code, 2, checked.stderr);
  const decision = JSON.parse(checked.stdout);
  assert.equal(decision.decision, 'deny');
  assert.equal(decision.code, 'SECVELOPE_PROJECT_MOVED');
  assert.equal(decision.receipt, null);
  assert.ok(decision.reason.includes(claudeHook.shownProjectPath(A)), decision.reason);
  assert.match(decision.reason, /secvelope relocate/);
  assert.doesNotMatch(decision.reason, /run secvelope status/);
  assert.doesNotMatch(decision.reason, /This is final/);

  // A config.json that fails the shape check is still SECVELOPE_STATE_INVALID, never MOVED.
  const file = path.join(B, '.secvelope', 'config.json'), original = fs.readFileSync(file), config = JSON.parse(original);
  for (const broken of [{ ...config, project: 123 }, { ...config, project: 'proj-b' }, { ...config, project: `/x/${'a'.repeat(4094)}` },
    { ...config, project: `${A}\u0000x` }, { ...config, extra: true }, { ...config, enrollmentId: 'not-an-enrollment' }]) {
    fs.writeFileSync(file, `${JSON.stringify(broken)}\n`);
    await assert.rejects(state.loadState(B), { code: 'SECVELOPE_STATE_INVALID' }, JSON.stringify(broken).slice(0, 80));
    await assert.rejects(state.loadState(B, { allowMoved: true }), { code: 'SECVELOPE_STATE_INVALID' });
  }
  assert.equal(`/x/${'a'.repeat(4094)}`.length, 4097);
  fs.writeFileSync(file, original);
  await assert.rejects(state.loadState(B), { code: 'SECVELOPE_PROJECT_MOVED' });
});

test('MOVE-1: SECVELOPE_PROJECT_MOVED reads as whole sentences with and without detail', () => {
  for (const detail of [{ recorded: '/old/place', current: '/new/place' }, undefined, {}]) {
    const { message, next } = describeError('SECVELOPE_PROJECT_MOVED', detail);
    assert.ok(message.length > 20 && /[.!]$/.test(message), message);
    assert.ok(next.length > 10, next);
    assert.match(next, /secvelope relocate/);
    assert.match(next, /secvelope init/);
    assert.doesNotMatch(`${message} ${next}`, /undefined|""/);
  }
  const named = describeError('SECVELOPE_PROJECT_MOVED', { recorded: '/old/place', current: '/new/place' });
  assert.ok(named.message.includes('"/old/place"') && named.message.includes('"/new/place"'), named.message);
  assert.match(named.next, /secvelope relocate --project "\/new\/place"/);
  const plain = describeError('SECVELOPE_PROJECT_MOVED');
  assert.match(plain.message, /set up for another folder, but it is now opened at this folder/);
  // Each path is capped at 512 characters before it is quoted.
  const long = describeError('SECVELOPE_PROJECT_MOVED', { recorded: `/x/${'a'.repeat(3000)}`, current: '/y' });
  assert.ok(long.message.includes(JSON.stringify(`/x/${'a'.repeat(509)}`)) && !long.message.includes('a'.repeat(510)));
  // The phrase without detail (the every-code test passes only kb and seconds).
  const hook = claudeHook.hookSentence('SECVELOPE_PROJECT_MOVED', { toolName: 'Read', target: 'a', detail: { kb: 300, seconds: 10 } });
  const check = genericGate.blockedSentence('SECVELOPE_PROJECT_MOVED', { kind: 'read', target: 'a', detail: { seconds: 10 } });
  for (const line of [hook, check]) {
    assert.match(line, /this project's folder moved, so its Secvelope state does not match this path \(SECVELOPE_PROJECT_MOVED\)\. Tell the user to run secvelope relocate in the project folder\.$/);
    assert.doesNotMatch(line, /undefined|""|This is final/);
  }
});

// ---------------------------------------------------------------- MOVE-12

const BOUND_PATHS = [`/x/${'a'.repeat(3000)}`, '/y/b\nc', '/z/a\u2028b\u202ec'];
function assertBounded(line, code, advice) {
  assert.ok(line.includes(`(${code})`), line);
  assert.ok(line.endsWith(advice), line);
  assert.doesNotMatch(line, /[\n\u2028\u202e]/);
  assert.ok(line.length <= 600, `${line.length}`);
}
test('MOVE-12: a SECVELOPE_PROJECT_MOVED sentence keeps its code and advice on one line of at most 600 characters', () => {
  const advice = 'Tell the user to run secvelope relocate in the project folder.';
  for (const target of ['README.md', `src/${'b'.repeat(900)}`]) {
    for (const detail of [...BOUND_PATHS.map(value => ({ recorded: value, current: value })), null]) {
      const extra = detail ? { seconds: 10, ...detail } : { kb: 1, seconds: 10 };
      assertBounded(claudeHook.hookSentence('SECVELOPE_PROJECT_MOVED', { toolName: 'Read', target, detail: extra }), 'SECVELOPE_PROJECT_MOVED', advice);
      assertBounded(genericGate.blockedSentence('SECVELOPE_PROJECT_MOVED', { kind: 'read', target, detail: extra }), 'SECVELOPE_PROJECT_MOVED', advice);
    }
  }
  assert.equal(claudeHook.shownProjectPath('/y/b\nc'), '"/y/b?c"');
  assert.equal(claudeHook.shownProjectPath('/z/a\u2028b\u202ec'), '"/z/a?b?c"');
  assert.equal(claudeHook.shownProjectPath(`/x/${'a'.repeat(3000)}`).length, 162);
  assert.ok(claudeHook.shownProjectPath('"'.repeat(400)).length <= 162);
});

// ---------------------------------------------------------------- MOVE-2

// Flips one base64 character of the newest record in the newest receipt file: still JSON, no longer signed.
function flipNewestRecord(project) {
  const folder = path.join(project, '.secvelope', 'store', 'receipts');
  const file = path.join(folder, fs.readdirSync(folder).filter(name => /^events-.*\.jsonl$/.test(name)).sort().at(-1));
  const text = fs.readFileSync(file, 'utf8'), at = text.lastIndexOf('"eventBytes":"') + '"eventBytes":"'.length + 40;
  fs.writeFileSync(file, `${text.slice(0, at)}${text.charAt(at) === 'A' ? 'B' : 'A'}${text.slice(at + 1)}`);
}
test('MOVE-2: verify checks the signed history from a moved folder and names both folders', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  const before = await recordCount(A);
  assert.equal(Object.hasOwn(json(await run(['verify', '--project', A, '--json'])), 'projectMoved'), false);
  await stop(A);
  const B = fx.dir('proj-b');
  await renameStopped(A, B);
  const report = json(await run(['verify', '--project', B, '--json']));
  assert.equal(report.valid, true);
  assert.equal(report.recordCount, before);
  assert.deepEqual(report.projectMoved, { recorded: A, current: B });
  flipNewestRecord(B);
  const broken = await run(['verify', '--project', B, '--json']);
  assert.equal(broken.code, 1, broken.stderr);
  const failed = JSON.parse(broken.stdout);
  assert.equal(failed.valid, false);
  assert.deepEqual(failed.projectMoved, { recorded: A, current: B });
});

// ---------------------------------------------------------------- MOVE-3

const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const pins = (project, folder) => ['PreToolUse', 'SessionStart'].every(event => ownedCommand(project, event).includes(`--project ${claudeHook.quote(folder)}`));
test('MOVE-3 daily: a project stays scoped on relocation and never acquires a temporary folder grant', async t => {
  const fx = fixture(t);
  const A = await fx.init('daily-a');
  await stop(A);
  const before = readJson(path.join(A, '.secvelope', 'policy.json'));
  assert.equal(before.version, 'daily-developer@1');
  for (const list of [before.dataAccess.readAllow, before.dataAccess.writeAllow])
    assert.equal(list.some(pattern => path.isAbsolute(pattern)), false);
  const B = fx.dir('daily-b');
  await renameStopped(A, B);
  const result = json(await fx.relocate(B));
  assert.equal(result.relocated, true);
  assert.equal(result.policy.changed, false);
  assert.deepEqual(readJson(path.join(B, '.secvelope', 'policy.json')), before);
  assert.ok(pins(B, B));
  const command = ownedCommand(B, 'PreToolUse');
  hookAllowed(await runHook(command, payload(B, 'Read', { file_path: path.join(B, 'README.md') }), { cwd: B, projectDir: B }));
  assert.match(hookDenied(await runHook(command, payload(B, 'Read', { file_path: path.join(B, '.env') }), { cwd: B, projectDir: B })), /PATH_READDENY/);
});

test('MOVE-3: relocate rebinds a moved project and re-pins its hooks; a rerun changes nothing', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a', { args: ['--template', 'claude-code'] });
  await stop(A);
  const before = configOf(A);
  // init wrote Claude Code's task folder for A (under the fixture's CLAUDE_CODE_TMPDIR) into both lists.
  const taskOf = project => `${fx.taskBase}/claude-${process.getuid()}/${relocateLib.encodeProject(project)}/**`;
  const lists = project => new Map(Object.entries(readJson(path.join(project, '.secvelope', 'policy.json')).dataAccess));
  const taskLists = typeof process.getuid === 'function' ? ['readAllow', 'writeAllow'] : [];
  const grantIndex = new Map(taskLists.map(list => [list, lists(A).get(list).indexOf(taskOf(A))]));
  for (const [list, index] of grantIndex) assert.ok(index > 0, `${list} holds ${taskOf(A)}`);
  const B = fx.dir('proj-b');
  await renameStopped(A, B);
  const result = json(await fx.relocate(B));
  assert.equal(result.relocated, true);
  // The task-folder grant now names B's task folder, at the same index, in both lists; the change is
  // reported and, the policy having been accepted, re-recorded as accepted.
  for (const [list, index] of grantIndex) {
    const entries = lists(B).get(list);
    assert.equal(entries.at(index), taskOf(B), list);
    assert.equal(entries.includes(taskOf(A)), false, list);
  }
  if (taskLists.length) {
    assert.deepEqual(result.policy, { changed: true, accepted: true, dropped: [],
      replaced: [{ list: 'readAllow', from: taskOf(A), to: taskOf(B) }, { list: 'writeAllow', from: taskOf(A), to: taskOf(B) }] });
    assert.equal(readJson(path.join(B, '.secvelope', 'policy-accepted.json')).by, 'relocate');
  } else {
    assert.equal(result.policy.changed, false);
    assert.deepEqual(result.policy.replaced, []);
    assert.deepEqual(result.policy.dropped, []);
  }
  assert.equal(result.from, A);
  assert.equal(result.to, B);
  assert.equal(result.kind, 'moved');
  assert.equal(result.original, 'gone');
  assert.equal(result.service, 'not-running');
  assert.equal(result.hooks.action, 'updated');
  assert.deepEqual(result.adopted, { mode: 'enforce', policySha256: sha256(fs.readFileSync(path.join(B, '.secvelope', 'policy.json'))), accepted: true, enrollmentCreatedAt: before.createdAt });
  assert.ok(result.notice.startsWith(`Relocated from ${JSON.stringify(A)}, which no longer exists.`), result.notice);
  const after = configOf(B);
  assert.deepEqual(Object.keys(after), Object.keys(before));
  assert.deepEqual(after, { ...before, project: B });
  assert.ok(pins(B, B));
  json(await run(['status', '--project', B, '--json']));
  const command = ownedCommand(B, 'PreToolUse');
  hookAllowed(await runHook(command, payload(B, 'Read', { file_path: path.join(B, 'README.md') }), { cwd: B, projectDir: B }));
  assert.match(hookDenied(await runHook(command, payload(B, 'Read', { file_path: path.join(B, '.env') }), { cwd: B, projectDir: B })), /PATH_READDENY/);

  const count = await recordCount(B);
  const settings = fs.readFileSync(path.join(B, '.claude', 'settings.local.json'));
  const again = json(await fx.relocate(B));
  assert.equal(again.relocated, false);
  assert.equal(again.from, B);
  assert.equal(again.to, B);
  assert.equal(again.policy.changed, false);
  assert.equal(again.hooks.action, 'unchanged');
  assert.equal(Object.hasOwn(again, 'adopted'), false);
  assert.equal(await recordCount(B), count);
  assert.ok(fs.readFileSync(path.join(B, '.claude', 'settings.local.json')).equals(settings));

  // No Secvelope-owned hook: none is installed, and no settings file is created.
  const P = await fx.init('proj-p', { args: ['--no-hooks'] });
  await stop(P);
  const Q = fx.dir('proj-q');
  await renameStopped(P, Q);
  const plain = json(await fx.relocate(Q));
  assert.equal(plain.relocated, true);
  assert.deepEqual(plain.hooks, { action: 'absent' });
  assert.equal(fs.existsSync(path.join(Q, '.claude', 'settings.local.json')), false);
});

// ---------------------------------------------------------------- MOVE-4

const runtimeOf = project => readJson(path.join(project, '.secvelope', 'runtime.json'));
// Gone: no such process, or a zombie (Linux), which holds nothing.
function gone(pid) {
  try { process.kill(pid, 0); } catch (error) { return error.code === 'ESRCH'; }
  try { return /^\d+ \(.*\) Z /s.test(fs.readFileSync(`/proc/${pid}/stat`, 'utf8')); } catch (_) { return false; }
}
async function waitGone(pid, ms) {
  for (const started = Date.now(); Date.now() - started < ms; await pause(100)) if (gone(pid)) return true;
  return gone(pid);
}
function freePort() {
  return new Promise((resolve, reject) => {
    const server = require('node:net').createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
  });
}
// Windows locks the containing directory of a service log opened for
// redirection. Run the same serve command with no project-local log handle
// so the live move itself can be exercised.
async function movableService(fx, env = {}) {
  const project = await fx.init('proj-a', { env });
  if (process.platform !== 'win32') return project;
  await stop(project);
  const child = spawn(process.execPath, [cli, 'serve', '--project', project], {
    cwd: fx.root, env: spawnEnv(env), stdio: 'ignore',
  });
  for (let i = 0; i < 200 && child.exitCode === null; i++) {
    if (fs.existsSync(path.join(project, '.secvelope', 'runtime.json')) && runtimeOf(project).pid === child.pid) return project;
    await pause(50);
  }
  if (child.exitCode === null) child.kill('SIGKILL');
  assert.fail('the movable service did not start');
}
test('MOVE-4a: relocate stops the live service that ran before the move', async t => {
  const fx = fixture(t);
  const A = await movableService(fx);
  assert.equal(JSON.parse((await run(['check', '--project', A, '--json'], { input: READ })).stdout).decision, 'allow');
  const old = runtimeOf(A);
  const E = fx.dir('proj-e');
  fs.renameSync(A, E);
  const result = json(await fx.relocate(E));
  assert.equal(result.service, 'stopped');
  assert.ok(await waitGone(old.pid, 8000), `process ${old.pid} still runs`);
  const checked = await run(['check', '--project', E, '--json'], { input: READ });
  assert.equal(JSON.parse(checked.stdout).decision, 'allow', checked.stdout);
  const fresh = runtimeOf(E);
  assert.notEqual(fresh.bootId, old.bootId);
  assert.notEqual(fresh.pid, old.pid);
});
test('MOVE-4b: a service that idled out after the move is cleared by relocate', async t => {
  const fx = fixture(t);
  const A = await movableService(fx, { SECVELOPE_SERVE_IDLE_MS: '5000' });
  const old = runtimeOf(A);
  const E = fx.dir('proj-e');
  fs.renameSync(A, E);
  assert.ok(await waitGone(old.pid, 15000), `process ${old.pid} did not idle out`);
  assert.ok(fs.existsSync(path.join(E, '.secvelope', 'runtime.json')), 'its clean-up named the old folder');
  const result = json(await fx.relocate(E));
  assert.equal(result.service, 'stale-cleared');
  assert.equal(result.hooks.action, 'updated');
  assert.ok(pins(E, E));
  assert.equal(fs.existsSync(path.join(E, '.secvelope', 'runtime.json')), false);
  const checked = await run(['check', '--project', E, '--json'], { input: READ });
  assert.equal(JSON.parse(checked.stdout).decision, 'allow', checked.stdout);
  assert.notEqual(runtimeOf(E).pid, old.pid);
});
test('MOVE-4c: a live PID that the old service record names but nothing proves is the service is never offered as one to end, after the hooks are re-pinned', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  await stop(A);
  const E = fx.dir('proj-e');
  await renameStopped(A, E);
  const runtimeFile = path.join(E, '.secvelope', 'runtime.json');
  fs.writeFileSync(runtimeFile, `${JSON.stringify({ version: 2, owner: 'secvelope-cli', enrollmentId: configOf(E).enrollmentId, port: await freePort(), pid: process.pid,
    bootId: crypto.randomUUID(), token: crypto.randomBytes(32).toString('hex'), build: require('../../packages/cli/lib/build-id.cjs').buildId() })}\n`, { mode: 0o600, flag: 'wx' });
  t.after(() => fs.rmSync(runtimeFile, { force: true }));
  const files = ['.secvelope/config.json', '.secvelope/policy.json', '.secvelope/runtime.json', '.claude/settings.local.json'];
  let snapshot = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const body = refusal(await fx.relocate(E), 'E_SERVICE_STOP');
    // The PID is this test process: no lock records an identity for it, so it is not called the service.
    assert.match(body.message, new RegExp(`process ${process.pid}, which its record names, still exists; Secvelope cannot tell whether that process is the service\\.$`));
    assert.doesNotMatch(`${body.message} ${body.next}`, /end process|kill|\(process \d+\) that ran/);
    assert.match(body.next, /Secvelope does not stop a process it cannot identify\.$/);
    assert.ok(pins(E, E));
    assert.equal(configOf(E).project, E);
    const now = files.map(file => fs.readFileSync(path.join(E, file)));
    if (snapshot) snapshot.forEach((bytes, index) => assert.ok(bytes.equals(now.at(index)), files.at(index)));
    snapshot = now;
  }
});

// A moved, stopped project whose runtime.json and service.lock name `pid` (same boot id in both) and
// a closed port, with these holder fields in the lock: what an idle-out or a crash leaves behind.
async function plantOldService(project, pid, holder = {}) {
  const enrollmentId = configOf(project).enrollmentId, bootId = crypto.randomUUID();
  const runtime = { version: 2, owner: 'secvelope-cli', enrollmentId, port: await freePort(), pid, bootId, token: crypto.randomBytes(32).toString('hex'),
    build: require('../../packages/cli/lib/build-id.cjs').buildId() };
  for (const [name, value] of [['runtime.json', runtime], ['service.lock', { version: 1, owner: 'secvelope-cli', enrollmentId, bootId, pid, ...holder }]]) {
    fs.rmSync(path.join(project, '.secvelope', name), { force: true });
    fs.writeFileSync(path.join(project, '.secvelope', name), `${JSON.stringify(value)}\n`, { mode: 0o600, flag: 'wx' });
  }
  return bootId;
}
// A PID that named a process this test started and that has exited and been reaped.
async function reapedPid() {
  const child = spawn('true', [], { stdio: 'ignore' });
  await new Promise((resolve, reject) => { child.once('exit', resolve); child.once('error', reject); });
  return child.pid;
}
// A live process this test owns and kills in t.after: a PID that is not the old service.
async function sleeper(t) {
  const child = spawn('sleep', ['600'], { stdio: 'ignore' });
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); });
  await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
  return child.pid;
}
async function movedStopped(fx) {
  const A = await fx.init('proj-a');
  await stop(A);
  const E = fx.dir('proj-e');
  await renameStopped(A, E);
  return E;
}
const stateFiles = project => ['runtime.json', 'service.lock'].map(name => fs.readFileSync(path.join(project, '.secvelope', name)));
// The identity the service child records in its lock: none where this host has no usable /proc
// (macOS), else this boot and PID namespace with the child's own start time, as FAULT-7 derives it
// in test/cli/fault-recovery.test.js. The test process's own start time never stands in for it.
function serviceIdentity(pid) {
  const own = require('../../packages/core/index.js').receipts.processIdentity.current();
  if (own === null) return null;
  const { parseStat } = require('../../packages/core/src/store/process-identity.js');
  const [, boot, namespace] = own.split(':');
  return `linux:${boot}:${namespace}:${parseStat(fs.readFileSync(`/proc/${pid}/stat`, 'utf8')).start}`;
}
test('MOVE-4d: a service killed after the move is cleared by relocate, with or without a recorded process identity', async t => {
  const fx = fixture(t);
  const A = await movableService(fx);
  const old = runtimeOf(A), lock = readJson(path.join(A, '.secvelope', 'service.lock'));
  // The lock and runtime.json name the same live service child, which this fixture started.
  assert.equal(lock.pid, old.pid);
  assert.equal(lock.bootId, old.bootId);
  assert.equal(lock.host, os.hostname());
  assert.notEqual(old.pid, process.pid);
  assert.ok(servePids(fx.root).includes(old.pid), `process ${old.pid} is not this fixture's service`);
  assert.equal(lock.process, serviceIdentity(old.pid));
  assert.equal(require('../../packages/core/index.js').receipts.processIdentity.probe(old.pid, lock.process), 'alive');
  const E = fx.dir('proj-e');
  fs.renameSync(A, E);
  process.kill(old.pid, 'SIGKILL');
  assert.ok(await waitGone(old.pid, 8000), `process ${old.pid} still runs`);
  const result = json(await fx.relocate(E));
  assert.equal(result.service, 'stale-cleared');
  for (const name of ['runtime.json', 'service.lock']) assert.equal(fs.existsSync(path.join(E, '.secvelope', name)), false, name);
  const checked = await run(['check', '--project', E, '--json'], { input: READ });
  assert.equal(JSON.parse(checked.stdout).decision, 'allow', checked.stdout);
});
test('MOVE-4e: a dead holder that recorded no identity, or a legacy lock, is cleared by relocate; another host keeps it', async t => {
  const fx = fixture(t);
  const E = await movedStopped(fx);
  for (const holder of [{}, { host: os.hostname() }, { host: os.hostname(), process: null }]) {
    await plantOldService(E, await reapedPid(), holder);
    const result = json(await fx.relocate(E));
    assert.equal(result.service, 'stale-cleared', JSON.stringify(holder));
    for (const name of ['runtime.json', 'service.lock']) assert.equal(fs.existsSync(path.join(E, '.secvelope', name)), false, `${JSON.stringify(holder)} ${name}`);
  }
  // A lock written on another host: the PID says nothing about that host's processes.
  await plantOldService(E, await reapedPid(), { host: 'other-host', process: null });
  const before = stateFiles(E);
  refusal(await fx.relocate(E), 'E_SERVICE_STOP');
  stateFiles(E).forEach((bytes, index) => assert.ok(bytes.equals(before.at(index))));
  fs.rmSync(path.join(E, '.secvelope', 'runtime.json')); fs.rmSync(path.join(E, '.secvelope', 'service.lock'));
});
test('MOVE-4f: a live PID that a lock without identity names is never signalled, cleared or offered as one to end', async t => {
  const fx = fixture(t);
  const E = await movedStopped(fx);
  const pid = await sleeper(t), signals = [];
  for (const holder of [{}, { host: os.hostname(), process: null }]) {
    await plantOldService(E, pid, holder);
    const before = stateFiles(E);
    const body = refusal(await fx.relocate(E), 'E_SERVICE_STOP');
    assert.doesNotMatch(`${body.message} ${body.next}`, /end process|kill|\(process \d+\) that ran/, JSON.stringify(holder));
    assert.ok(body.message.includes(`process ${pid}`), body.message);
    stateFiles(E).forEach((bytes, index) => assert.ok(bytes.equals(before.at(index)), JSON.stringify(holder)));
    signals.push(alive(pid));
  }
  assert.deepEqual(signals, [true, true]);
  // The lock and runtime.json name different boots (another service replaced one of them): nothing is cleared.
  const dead = await reapedPid();
  await plantOldService(E, dead);
  const lockFile = path.join(E, '.secvelope', 'service.lock'), lock = readJson(lockFile);
  fs.rmSync(lockFile);
  fs.writeFileSync(lockFile, `${JSON.stringify({ ...lock, bootId: crypto.randomUUID() })}\n`, { mode: 0o600, flag: 'wx' });
  const before = stateFiles(E);
  refusal(await fx.relocate(E), 'E_SERVICE_STOP');
  stateFiles(E).forEach((bytes, index) => assert.ok(bytes.equals(before.at(index))));
  fs.rmSync(path.join(E, '.secvelope', 'runtime.json')); fs.rmSync(lockFile);
  // With the PID gone, the same lock is cleared, and the next call starts a fresh service.
  await plantOldService(E, pid);
  process.kill(pid, 'SIGKILL');
  assert.ok(await waitGone(pid, 8000));
  assert.equal(json(await fx.relocate(E)).service, 'stale-cleared');
  const checked = await run(['check', '--project', E, '--json'], { input: READ });
  assert.equal(JSON.parse(checked.stdout).decision, 'allow', checked.stdout);
});

// ---------------------------------------------------------------- MOVE-5

test('MOVE-5: relocate refuses a copy that shares its original\'s history and changes nothing', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  const service = runtimeOf(A);
  const C = fx.dir('proj-c');
  execFileSync('cp', ['-a', A, C]);
  const files = ['.secvelope/config.json', '.secvelope/policy.json', '.claude/settings.local.json'];
  const bytes = files.map(file => fs.readFileSync(path.join(C, file)));
  const countA = await recordCount(A), countC = json(await run(['verify', '--project', C, '--json'])).recordCount;
  const body = refusal(await fx.relocate(C), 'SECVELOPE_PROJECT_COPIED');
  assert.ok(body.message.includes(JSON.stringify(A)) && body.message.includes(JSON.stringify(C)), body.message);
  files.forEach((file, index) => assert.ok(fs.readFileSync(path.join(C, file)).equals(bytes.at(index)), file));
  assert.equal(json(await run(['status', '--project', A, '--json'])).service, 'ready');
  assert.equal(runtimeOf(A).bootId, service.bootId, 'the original\'s service was not stopped');
  const checked = await run(['check', '--project', C, '--json'], { input: READ });
  assert.equal(JSON.parse(checked.stdout).code, 'SECVELOPE_PROJECT_MOVED');
  assert.equal(await recordCount(A), countA);
  assert.equal(json(await run(['verify', '--project', C, '--json'])).recordCount, countC);

  // (a) The original's config.json cannot be read: still refused.
  const originalConfig = path.join(A, '.secvelope', 'config.json'), saved = fs.readFileSync(originalConfig);
  fs.writeFileSync(originalConfig, 'not json at all');
  refusal(await fx.relocate(C), 'SECVELOPE_PROJECT_COPIED');
  fs.writeFileSync(originalConfig, saved);
  files.forEach((file, index) => assert.ok(fs.readFileSync(path.join(C, file)).equals(bytes.at(index)), file));

  // (b) The original was given a new history: the copy may be rebound, with no adoption notice.
  await stop(A);
  await renameStopped(path.join(A, '.secvelope'), path.join(fx.root, 'proj-a-secvelope-aside'));
  json(await run(['init', '--project', A, '--json', '--mode', 'enforce'], { env: { CLAUDE_CODE_TMPDIR: fx.taskBase } }));
  const rebound = json(await fx.relocate(C));
  assert.equal(rebound.relocated, true);
  assert.equal(rebound.kind, 'moved');
  assert.equal(rebound.original, 'other-history');
  assert.equal(Object.hasOwn(rebound, 'adopted') || Object.hasOwn(rebound, 'notice'), false);
  assert.ok(pins(C, C));

  // (c) A fresh copy whose original folder was then deleted: relocated, and what it adopted is shown.
  const X = await fx.init('proj-x');
  await stop(X);
  const D = fx.dir('proj-d');
  execFileSync('cp', ['-a', X, D]);
  fs.rmSync(X, { recursive: true, force: true });
  const adopted = json(await fx.relocate(D));
  assert.equal(adopted.kind, 'moved');
  assert.equal(adopted.original, 'gone');
  assert.equal(adopted.adopted.mode, 'enforce');
  assert.match(adopted.notice, /If you did not move this folder yourself/);
});

// ---------------------------------------------------------------- MOVE-6

test('MOVE-6: a folder reached through a leftover link is rebound as an alias; links to an unmoved project still work', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  await stop(A);
  const B = fx.dir('proj-b');
  await renameStopped(A, B);
  fs.symlinkSync(B, A);
  refusal(await run(['status', '--project', B, '--json']), 'SECVELOPE_PROJECT_MOVED');
  const result = json(await fx.relocate(B));
  assert.equal(result.relocated, true);
  assert.equal(result.kind, 'alias');
  assert.equal(result.original, 'same-directory');
  assert.equal(Object.hasOwn(result, 'adopted'), false);
  assert.equal(json(await run(['status', '--project', A, '--json'])).project, B);

  const P = await fx.init('proj-p', { args: ['--no-hooks'] });
  const link = fx.dir('link-to-p');
  fs.symlinkSync(P, link);
  assert.equal(json(await run(['status', '--project', link, '--json'])).project, P);
});

// ---------------------------------------------------------------- MOVE-11

test('MOVE-11: secvelope relocate is listed, takes only its options and needs Secvelope state', async t => {
  const fx = fixture(t);
  const help = await run(['--help'], { cwd: fx.root });
  assert.match(help.stdout, /\n {2}secvelope relocate \[--project DIR\] {3}\(after you move or rename the project folder: rebinds its state and hooks\)\n/);
  refusal(await run(['relocate', '--bogus'], { cwd: fx.root }), 'E_USAGE');
  refusal(await fx.relocate(fx.create('plain')), 'SECVELOPE_STATE_INCOMPLETE');
  assert.ok(claudeHook.HOOK_CODES.includes('SECVELOPE_PROJECT_MOVED'));
});

// ---------------------------------------------------------------- MOVE-13

// planPolicyRelocation and state.rewritePolicy on their own, then through secvelope relocate: init writes
// path-derived grants into a claude-code policy (state.initGrants), and relocate moves them.
const core = require('../../packages/core/index.js');
const { parseExternalGrant } = require('../../packages/core/src/gate/file-tools.js');
const template = () => JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../packages/cli/lib/templates/claude-code.json'), 'utf8'));
function grantFixture(t) {
  const fx = fixture(t), uid = typeof process.getuid === 'function' ? process.getuid() : 1000;
  fs.mkdirSync(path.join(fx.taskBase, `claude-${uid}`), { mode: 0o700 });
  const tmp = path.join(fx.root, 'tmpx');
  fs.mkdirSync(tmp);
  // The task-folder grant init writes for a project: <task base real path>/claude-<uid>/<encoded path>/**.
  const task = project => `${fx.taskBase}/claude-${uid}/${relocateLib.encodeProject(project)}/**`;
  return { fx, uid, tmp, task, from: path.join(fx.root, 'out', 'proj-a'), to: path.join(fx.root, 'out', 'proj-b') };
}
function grantPolicy(read, write, edit) {
  const policy = { ...template(), mode: 'enforce' };
  policy.dataAccess = { ...policy.dataAccess, readAllow: read, writeAllow: write, ...(edit ? { editAllow: edit } : {}) };
  return policy;
}

test('MOVE-13: encodeProject spells a project path as init\'s task-folder grant does', t => {
  assert.equal(relocateLib.encodeProject('/work/My Project.v2'), '-work-My-Project-v2');
  assert.equal(relocateLib.encodeProject('/srv/app_01/é'), '-srv-app-01--');
  // init's task-folder grant (state.initGrants) is spelled the same, for the paths of these tests and for
  // one with spaces, dots, underscores and a non-ASCII letter.
  const { fx, uid, to } = grantFixture(t);
  for (const project of [to, path.join(fx.root, 'out', 'My Project.v2_é')]) {
    const grants = state.initGrants({ project, template: 'claude-code', uid, env: { CLAUDE_CODE_TMPDIR: fx.taskBase }, tmpdir: fx.root, home: fx.root }).grants;
    if (typeof process.getuid !== 'function') assert.deepEqual(grants, []);
    else assert.ok(grants.includes(`${fx.taskBase}/claude-${uid}/${relocateLib.encodeProject(project)}/**`), grants.join(' '));
  }
  // relocate asks initGrants for the template the policy was made from; only the shipped coding templates have grants.
  assert.equal(relocateLib.projectTemplate(template()), 'claude-code');
  assert.equal(relocateLib.projectTemplate(JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../packages/cli/lib/templates/owasp-baseline.json'), 'utf8'))), 'owasp-baseline');
  for (const policy of [{ ...template(), version: undefined }, { ...template(), version: 'mine@1' }, null]) assert.equal(relocateLib.projectTemplate(policy), 'default');
});

test('MOVE-13: planPolicyRelocation moves the task-folder grant and drops grants that newly hold the project', t => {
  const { fx, uid, tmp, task, from, to } = grantFixture(t);
  const plan = (policy, freshGrants, target = to) => relocateLib.planPolicyRelocation(policy, { from, to: target, uid, freshGrants });
  const temp = `${tmp}/**`;

  // (i) The stale task grant is replaced by the fresh one at the same index, in both lists; nothing else changes.
  const policy = grantPolicy(['**', task(from), temp], ['**', task(from), temp]);
  const moved = plan(policy, [task(to), temp]);
  assert.deepEqual(moved.next.dataAccess.readAllow, ['**', task(to), temp]);
  assert.deepEqual(moved.next.dataAccess.writeAllow, ['**', task(to), temp]);
  assert.deepEqual(moved.replaced, [{ list: 'readAllow', from: task(from), to: task(to) }, { list: 'writeAllow', from: task(from), to: task(to) }]);
  assert.deepEqual(moved.dropped, []);
  assert.deepEqual(Object.keys(moved.next), Object.keys(policy));
  assert.deepEqual({ ...moved.next, dataAccess: null }, { ...policy, dataAccess: null });
  assert.deepEqual(Object.keys(moved.next.dataAccess), Object.keys(policy.dataAccess));
  assert.deepEqual(moved.next.dataAccess.readDeny, policy.dataAccess.readDeny);
  assert.deepEqual(policy.dataAccess.readAllow, ['**', task(from), temp], 'the input is not changed');

  // (ii) No fresh grant (init skipped it: the per-user folder is writable by others): the stale one is only removed.
  // The same when the fresh grant is already in that list.
  const skipped = plan(policy, [temp]);
  assert.deepEqual(skipped.next.dataAccess.readAllow, ['**', temp]);
  assert.deepEqual(skipped.next.dataAccess.writeAllow, ['**', temp]);
  assert.deepEqual(skipped.replaced, []);
  assert.deepEqual(skipped.dropped, [{ list: 'readAllow', entry: task(from) }, { list: 'writeAllow', entry: task(from) }]);
  const present = plan(grantPolicy(['**', task(from), task(to)], ['**', task(from)]), [task(to)]);
  assert.deepEqual(present.next.dataAccess.readAllow, ['**', task(to)]);
  assert.deepEqual(present.next.dataAccess.writeAllow, ['**', task(to)]);

  // (iii) A grant that held neither folder and now holds the project is dropped from all three lists.
  const into = path.join(tmp, 'proj-b');
  const contained = plan(grantPolicy(['**', temp], ['**', temp], ['src/**', temp]), [], into);
  for (const list of ['readAllow', 'writeAllow']) assert.deepEqual(new Map(Object.entries(contained.next.dataAccess)).get(list), ['**']);
  assert.deepEqual(contained.next.dataAccess.editAllow, ['src/**']);
  assert.deepEqual(contained.dropped, ['readAllow', 'writeAllow', 'editAllow'].map(list => ({ list, entry: temp })));

  // (iv) A grant that already held the old folder stays. (v) One newly inside the project is dropped.
  const held = plan(grantPolicy(['**', `${fx.root}/**`, `${to}/sub/**`], ['**', `${fx.root}/**`]), []);
  assert.deepEqual(held.next.dataAccess.readAllow, ['**', `${fx.root}/**`]);
  assert.deepEqual(held.next.dataAccess.writeAllow, ['**', `${fx.root}/**`]);
  assert.deepEqual(held.dropped, [{ list: 'readAllow', entry: `${to}/sub/**` }]);

  // (vi) Relative entries, unrelated grants and patterns the gate does not read as a grant are never touched.
  const untouched = ['**', 'src/**', `${tmp}/**/x`, `${fx.root}/elsewhere/**`, '/**', `${tmp}/*/**`, `${tmp}/?/**`];
  for (const pattern of ['/**', `${tmp}/*/**`, `${tmp}/?/**`, `${tmp}/**/x`]) assert.equal(parseExternalGrant(pattern), null, pattern);
  assert.equal(plan(grantPolicy(untouched, untouched), [], into).next, null);

  // (vii) Nothing stale and nothing newly held: no edit.
  const none = plan(grantPolicy(['**', temp], ['**', temp]), [task(to), temp]);
  assert.deepEqual(none, { next: null, replaced: [], dropped: [] });

  // (viii) Two folders whose task-folder names are spelled the same: that grant is not stale.
  const same = relocateLib.planPolicyRelocation(grantPolicy(['**', task(`${fx.root}/out/a-b`)], ['**']),
    { from: `${fx.root}/out/a-b`, to: `${fx.root}/out/a/b`, uid, freshGrants: [task(`${fx.root}/out/a/b`)] });
  assert.equal(same.next, null);
});

test('MOVE-13: a grant that newly holds the project allows a write the policy does not; the relocated policy denies it', t => {
  const { tmp } = grantFixture(t);
  const root = path.join(tmp, 'P');
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'README.md'), '# P\n');
  const policy = grantPolicy(['**'], ['src/**', `${tmp}/**`]);
  const write = gatePolicy => core.createGate({ policy: gatePolicy, root }).evaluate({ decisionId: `w-${crypto.randomUUID()}`, sessionId: 'move-13',
    toolName: 'Write', toolInput: { file_path: 'README.md', content: 'x' }, occurredAt: new Date().toISOString() }).record;
  assert.equal(write(policy).effectiveDecision, 'allow');
  const relocated = relocateLib.planPolicyRelocation(policy, { from: path.join(path.dirname(tmp), 'out', 'P'), to: root, uid: typeof process.getuid === 'function' ? process.getuid() : null, freshGrants: [] });
  assert.deepEqual(relocated.next.dataAccess.writeAllow, ['src/**']);
  const denied = write(relocated.next);
  assert.equal(denied.effectiveDecision, 'deny');
  assert.deepEqual(denied.reasonCodes, ['PATH_NOT_ALLOWED']);
});

// The policy file as written, with `change` applied, rewritten in place (mode and owner kept).
function editPolicy(project, change) {
  const file = path.join(project, '.secvelope', 'policy.json');
  const policy = readJson(file);
  change(policy.dataAccess);
  fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
}
// A host without POSIX ownership receives no automatic task-folder
// grant. Exercise the same drop and acceptance paths with a temp grant.
const hasTaskOwner = typeof process.getuid === 'function';
const tempEnv = dir => ({ TMPDIR: dir, TEMP: dir, TMP: dir });
const tempGrant = dir => dir.split(path.sep).join('/') + '/**';
// Exercise the template with external task grants explicitly. Daily projects have none.
test('MOVE-13: rewritePolicy re-records an accepted policy and never accepts one nobody accepted', async t => {
  const { fx, uid, tmp, task } = grantFixture(t);
  // The grants init would write at `project` with this fixture's task base: only the task folder (the
  // fixture holds the temp folder and has no plans folder).
  const freshAt = project => state.initGrants({ project, template: 'claude-code', uid: hasTaskOwner ? uid : null, env: { CLAUDE_CODE_TMPDIR: fx.taskBase }, tmpdir: fx.root, home: fx.root, systemTemp: null }).grants;
  const relocatePolicy = async (from, to) => {
    const loaded = await state.loadState(to, { allowMoved: true });
    assert.equal(loaded.recordedProject, from);
    const freshGrants = freshAt(to);
    assert.deepEqual(freshGrants, hasTaskOwner ? [task(to)] : []);
    const plans = [];
    const result = await state.rewritePolicy(loaded, policy => { const planned = relocateLib.planPolicyRelocation(policy, { from, to, uid, freshGrants }); plans.push(planned); return planned.next; }, 'relocate');
    state.rebindProject(loaded, to);
    return { result, plan: plans.at(0) };
  };
  const decide = async project => JSON.parse((await run(['check', '--project', project, '--json'], { input: READ })).stdout);
  const swapped = (from, to) => !hasTaskOwner ? [] : ['readAllow', 'writeAllow'].map(list => ({ list, from: task(from), to: task(to) }));

  // An accepted policy whose grant now holds the project: rewritten and still accepted. init (through the
  // CLI, with the fixture's task base) wrote the task-folder grant, which moves too.
  const P = await fx.init('out/P', { args: ['--template', 'claude-code', '--no-hooks'] });
  await stop(P);
  editPolicy(P, access => { access.readAllow.push(tempGrant(tmp)); access.writeAllow.push(tempGrant(tmp)); });
  await state.acceptPolicy(P);
  const movedP = path.join(tmp, 'P');
  await renameStopped(P, movedP);
  const contained = await relocatePolicy(P, movedP);
  // sha256: the file the rewrite wrote, as recorded under the lock.
  assert.deepEqual(contained.result, { changed: true, accepted: true, sha256: sha256(fs.readFileSync(path.join(movedP, '.secvelope', 'policy.json'))) });
  assert.deepEqual(contained.plan.dropped, [{ list: 'readAllow', entry: tempGrant(tmp) }, { list: 'writeAllow', entry: tempGrant(tmp) }]);
  assert.deepEqual(contained.plan.replaced, swapped(P, movedP));
  assert.equal(state.policyChanged(await state.loadState(movedP)), false);
  assert.equal(readJson(path.join(movedP, '.secvelope', 'policy-accepted.json')).by, 'relocate');
  assert.equal((await decide(movedP)).decision, 'allow');
  // Nothing left to change: no edit, the same bytes.
  const bytes = fs.readFileSync(path.join(movedP, '.secvelope', 'policy.json'));
  const loaded = await state.loadState(movedP);
  assert.deepEqual(await state.rewritePolicy(loaded, policy => relocateLib.planPolicyRelocation(policy, { from: P, to: movedP, uid, freshGrants: freshAt(movedP) }).next, 'relocate'), { changed: false });
  assert.ok(fs.readFileSync(path.join(movedP, '.secvelope', 'policy.json')).equals(bytes));

  // A policy edited by hand and never accepted: the grant still moves, the file stays unaccepted, the gate
  // keeps denying, and policy review shows the hand edit next to the grant swap.
  const Q = await fx.init('out/Q', { args: ['--template', 'claude-code', '--no-hooks'], env: hasTaskOwner ? {} : tempEnv(tmp) });
  const R = hasTaskOwner ? path.join(fx.root, 'out', 'R') : path.join(tmp, 'R');
  await stop(Q);
  editPolicy(Q, access => { access.readDeny.push('**/private-notes/**'); });
  await renameStopped(Q, R);
  const unaccepted = await relocatePolicy(Q, R);
  assert.deepEqual(unaccepted.result, { changed: true, accepted: false });
  assert.deepEqual(unaccepted.plan.replaced, swapped(Q, R));
  assert.equal((await decide(R)).code, 'POLICY_CHANGED_OUTSIDE_SECVELOPE');
  const review = await state.reviewPolicy(R);
  assert.deepEqual(review.changes.filter(change => change.path === 'dataAccess.readDeny'), [{ path: 'dataAccess.readDeny', added: ['**/private-notes/**'], removed: [] }]);
  for (const list of ['readAllow', 'writeAllow']) {
    assert.deepEqual(review.changes.filter(change => change.path === `dataAccess.${list}`), [{ path: `dataAccess.${list}`, added: hasTaskOwner ? [task(R)] : [], removed: [hasTaskOwner ? task(Q) : tempGrant(tmp)] }]);
  }
  await state.acceptPolicy(R);
  assert.equal((await decide(R)).decision, 'allow');
});

test('MOVE-13: relocate drops a temp-folder grant that init wrote and that now holds the moved project', async t => {
  const { fx, tmp, task } = grantFixture(t);
  // init with TMPDIR inside the fixture writes that temp folder as a grant: it holds neither the project nor home.
  const P = await fx.init('out/P', { args: ['--template', 'claude-code'], env: tempEnv(tmp) });
  await stop(P);
  const initial = new Map(Object.entries(readJson(path.join(P, '.secvelope', 'policy.json')).dataAccess));
  for (const list of ['readAllow', 'writeAllow']) assert.ok(initial.get(list).includes(tempGrant(tmp)), list);
  const moved = path.join(tmp, 'P');
  await renameStopped(P, moved);
  const result = json(await fx.relocate(moved, { env: tempEnv(tmp) }));
  assert.equal(result.relocated, true);
  assert.equal(result.policy.changed, true);
  assert.equal(result.policy.accepted, true);
  assert.deepEqual(result.policy.dropped, [{ list: 'readAllow', entry: tempGrant(tmp) }, { list: 'writeAllow', entry: tempGrant(tmp) }]);
  assert.deepEqual(result.policy.replaced, !hasTaskOwner ? [] : ['readAllow', 'writeAllow'].map(list => ({ list, from: task(P), to: task(moved) })));
  assert.equal(result.adopted.accepted, true);
  assert.equal(result.adopted.policySha256, sha256(fs.readFileSync(path.join(moved, '.secvelope', 'policy.json'))));
  const access = readJson(path.join(moved, '.secvelope', 'policy.json')).dataAccess;
  for (const list of ['readAllow', 'writeAllow', 'editAllow']) assert.equal((new Map(Object.entries(access)).get(list) || []).includes(tempGrant(tmp)), false, list);
  json(await run(['status', '--project', moved, '--json']));
  const checked = JSON.parse((await run(['check', '--project', moved, '--json'], { input: READ })).stdout);
  assert.equal(checked.decision, 'allow', JSON.stringify(checked));
});

test('MOVE-13: relocate rewrites a policy nobody accepted and leaves it for review', async t => {
  const { fx, task, tmp } = grantFixture(t);
  const A = await fx.init('proj-a', { args: ['--template', 'claude-code'], env: hasTaskOwner ? {} : tempEnv(tmp) });
  await stop(A);
  // A hand edit (the template already denies **/*.pem, so a rule it does not hold).
  editPolicy(A, access => { access.readDeny.push('**/*.p12.bak'); });
  const B = hasTaskOwner ? fx.dir('proj-b') : path.join(tmp, 'proj-b');
  await renameStopped(A, B);
  const result = json(await fx.relocate(B));
  assert.equal(result.relocated, true);
  assert.deepEqual(result.policy, { changed: true, accepted: false,
    dropped: hasTaskOwner ? [] : ['readAllow', 'writeAllow'].map(list => ({ list, entry: tempGrant(tmp) })),
    replaced: !hasTaskOwner ? [] : ['readAllow', 'writeAllow'].map(list => ({ list, from: task(A), to: task(B) })),
    next: 'review .secvelope/policy.json, then run secvelope policy accept in a terminal' });
  assert.equal(result.adopted.accepted, false);
  assert.notEqual(readJson(path.join(B, '.secvelope', 'policy-accepted.json')).by, 'relocate', 'no acceptance was recorded');
  const denied = JSON.parse((await run(['check', '--project', B, '--json'], { input: READ })).stdout);
  assert.equal(denied.code, 'POLICY_CHANGED_OUTSIDE_SECVELOPE', JSON.stringify(denied));
  const review = await state.reviewPolicy(B);
  assert.deepEqual(review.changes.filter(change => change.path === 'dataAccess.readDeny'), [{ path: 'dataAccess.readDeny', added: ['**/*.p12.bak'], removed: [] }]);
  for (const list of ['readAllow', 'writeAllow']) {
    assert.deepEqual(review.changes.filter(change => change.path === `dataAccess.${list}`), [{ path: `dataAccess.${list}`, added: hasTaskOwner ? [task(B)] : [], removed: [hasTaskOwner ? task(A) : tempGrant(tmp)] }]);
  }
  await stop(B);
  await state.acceptPolicy(B);
  const allowed = JSON.parse((await run(['check', '--project', B, '--json'], { input: READ })).stdout);
  assert.equal(allowed.decision, 'allow', JSON.stringify(allowed));
});

test('MOVE-13: after relocate the installed hook reads Claude Code task output in the new task folder, not the old one', async t => {
  const { fx, uid } = grantFixture(t);
  const A = await fx.init('proj-a', { args: ['--template', 'claude-code'] });
  await stop(A);
  const B = fx.dir('proj-b');
  await renameStopped(A, B);
  json(await fx.relocate(B));
  // Claude Code writes a task's output under <task base>/claude-<uid>/<encoded project path>/<session>/tasks/.
  const output = project => {
    const file = path.join(fx.taskBase, `claude-${uid}`, relocateLib.encodeProject(project), crypto.randomUUID(), 'tasks', 'x.output');
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, 'done\n');
    return file;
  };
  const fresh = output(B), stale = output(A);
  const command = ownedCommand(B, 'PreToolUse');
  const current = await runHook(command, payload(B, 'Read', { file_path: fresh }), { cwd: B, projectDir: B });
  if (hasTaskOwner) hookAllowed(current);
  else assert.match(hookDenied(current), /PATH_OUTSIDE_SCOPE/);
  assert.match(hookDenied(await runHook(command, payload(B, 'Read', { file_path: stale }), { cwd: B, projectDir: B })), /PATH_OUTSIDE_SCOPE/);
  assert.match(hookDenied(await runHook(command, payload(B, 'Read', { file_path: path.join(B, '.env') }), { cwd: B, projectDir: B })), /PATH_READDENY/);
});

// ---------------------------------------------------------------- MOVE-7

test('MOVE-7: relocate appends one signed relocation record that no report counts as a live session', async t => {
  const fx = fixture(t);
  for (const template of ['claude-code', 'default']) {
    const A = await fx.init(`proj-a-${template}`, { args: ['--template', template] });
    await stop(A);
    const before = await recordCount(A), { enrollmentId } = configOf(A);
    const B = fx.dir(`proj-b-${template}`);
    await renameStopped(A, B);
    const result = json(await fx.relocate(B));
    assert.match(result.record.eventId, /^relocate-[0-9a-f-]{36}$/);
    assert.match(result.record.hash, /^[0-9a-f]{64}$/);
    assert.equal(await recordCount(B), before + 1);
    const record = await state.findDecision(B, result.record.eventId);
    assert.equal(record.sessionId, 'secvelope-relocate');
    assert.equal(record.toolName, 'SecvelopeRelocate');
    assert.deepEqual(record.reasonCodes, ['PROJECT_RELOCATED']);
    assert.equal(record.layer, 'cli');
    assert.equal(record.effectiveDecision, 'allow');
    assert.equal(record.inputDigest, sha256(JSON.stringify({ enrollmentId, from: A, to: B })));
    assert.doesNotMatch(JSON.stringify(record), new RegExp(path.basename(fx.root)), 'no path in the record');

    if (template === 'claude-code') {
      // secvelope test right after relocate, with no hook call: tier 1 is not "observed" through the record.
      const report = JSON.parse((await run(['test', '--project', B, '--skip-kernel', '--json'])).stdout);
      assert.notEqual(report.hooks.state.status, 'observed');
      assert.notEqual(report.hooks.state.lastLiveSessionId, 'secvelope-relocate');
      const runs = json(await run(['runs', '--project', B, '--json']));
      const session = runs.sessions.find(entry => entry.sessionId === 'secvelope-relocate');
      assert.equal(session.selfTest, true);
      assert.equal(session.agent, null);
    }

    // The next gate decision records the same policy digest and revision.
    const checked = JSON.parse((await run(['check', '--project', B, '--json'], { input: READ })).stdout);
    assert.equal(checked.decision, 'allow');
    const decision = await state.findDecision(B, checked.decisionId);
    assert.equal(decision.policyDigest, record.policyDigest);
    assert.equal(decision.policyRevision, record.policyRevision);
    assert.equal(record.policyRevision, `sha256:${record.policyDigest}`);
    if (template === 'default') {
      const selfTest = await state.findDecision(B, `self-test-${enrollmentId}-0`);
      assert.equal(selfTest.policyDigest, record.policyDigest);
      assert.equal(selfTest.policyRevision, record.policyRevision);
    }
  }
});

// ---------------------------------------------------------------- MOVE-8, MOVE-9, MOVE-10

const sessionStart = (cwd, extra = {}) => ({ session_id: crypto.randomUUID(), transcript_path: path.join(os.tmpdir(), 't.jsonl'), hook_event_name: 'SessionStart', source: 'startup', ...(cwd === undefined ? {} : { cwd }), ...extra });
function banner(result) {
  assert.equal(result.code, 0, `${result.stdout}${result.stderr}`);
  return JSON.parse(result.stdout).systemMessage;
}
test('MOVE-8: the hook of a moved project names the move and secvelope relocate, and allows again after relocate', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  await stop(A);
  const command = ownedCommand(A, 'PreToolUse'), start = ownedCommand(A, 'SessionStart');
  const B = fx.dir('proj-b');
  await renameStopped(A, B);
  const read = payload(B, 'Read', { file_path: path.join(B, 'README.md') });
  const moved = hookDenied(await runHook(command, read, { cwd: B, projectDir: B }));
  assert.match(moved, /\(SECVELOPE_PROJECT_MOVED\)\. Tell the user to run secvelope relocate in the project folder\.$/);
  assert.ok(moved.includes(claudeHook.shownProjectPath(A)), moved);
  assert.match(banner(await runHook(start, sessionStart(B), { cwd: B, projectDir: B })), /^secvelope · tier 1 NOT LOADED \(SECVELOPE_PROJECT_MOVED\)/);
  assert.match(hookDenied(await runHook(command, read, { cwd: B, projectDir: undefined })), /SECVELOPE_HOOK_PROJECT_MISSING/);
  assert.match(banner(await runHook(start, sessionStart(B), { cwd: B, projectDir: undefined })), /NOT LOADED \(SECVELOPE_HOOK_PROJECT_MISSING\)/);
  json(await fx.relocate(B));
  hookAllowed(await runHook(ownedCommand(B, 'PreToolUse'), read, { cwd: B, projectDir: B }));
  assert.match(banner(await runHook(ownedCommand(B, 'SessionStart'), sessionStart(B), { cwd: B, projectDir: B })), /^secvelope · tier 1 loaded · enforce/);
});

// Every call of a session in another folder is denied, whatever it asks for, and decided by no gate.
async function assertMismatchSession(command, start, { original, session }) {
  const before = await recordCount(original);
  const hooksFile = path.join(original, '.secvelope', 'agent-hooks.json');
  const hooksBefore = fs.existsSync(hooksFile) ? fs.readFileSync(hooksFile) : null;
  const calls = [
    payload(session, 'Read', { file_path: path.join(session, 'README.md') }),
    payload(session, 'Write', { file_path: path.join(session, 'src', 'new.js'), content: 'x' }),
    payload(session, 'Bash', { command: 'ls' }),
    payload(session, 'Read', { file_path: path.join(original, 'README.md') }),
    payload(session, 'WebFetch', { url: 'https://example.com/', prompt: 'x' }),
    payload(session, 'Read', { file_path: path.join(original, '.env') }),
    (({ cwd, ...rest }) => rest)(payload(session, 'Read', { file_path: path.join(session, 'README.md') })),
    payload('', 'Read', { file_path: path.join(session, 'README.md') }),
  ];
  for (const call of calls) {
    const reason = hookDenied(await runHook(command, call, { cwd: session, projectDir: session }));
    assert.match(reason, /\(SECVELOPE_HOOK_PROJECT_MISMATCH\)\. Tell the user to run secvelope relocate in this folder\.$/, `${call.tool_name} ${JSON.stringify(call.tool_input)}`);
    assert.ok(reason.includes(claudeHook.shownProjectPath(original)) && reason.includes(claudeHook.shownProjectPath(session)), reason);
    assert.doesNotMatch(reason, /This is final/);
  }
  assert.match(banner(await runHook(start, sessionStart(session), { cwd: session, projectDir: session })), /^secvelope · tier 1 NOT LOADED \(SECVELOPE_HOOK_PROJECT_MISMATCH\)/);
  assert.deepEqual(fs.existsSync(hooksFile) ? fs.readFileSync(hooksFile) : null, hooksBefore, 'nothing recorded into the other project');
  assert.equal(await recordCount(original), before, 'no decision recorded in the other project');
}
test('MOVE-9: a copied project\'s hook, which still pins the original, denies every call of a session in the copy', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  const C = fx.dir('proj-c');
  execFileSync('cp', ['-a', A, C]);
  await assertMismatchSession(ownedCommand(C, 'PreToolUse'), ownedCommand(C, 'SessionStart'), { original: A, session: C });
});
test('MOVE-9: a session in a bind mount of the project (same directory, other path) is denied the same way', async t => {
  if (process.platform !== 'linux' || process.getuid() !== 0) { t.skip('a bind mount needs root on Linux'); return; }
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  const M = fx.dir('mount-of-a');
  fs.mkdirSync(M);
  try { execFileSync('mount', ['--bind', A, M], { stdio: 'ignore' }); } catch (_) { t.skip('mount --bind is not available here'); return; }
  try {
    assert.equal(fs.statSync(path.join(M, '.secvelope')).ino, fs.statSync(path.join(A, '.secvelope')).ino);
    await assertMismatchSession(ownedCommand(A, 'PreToolUse'), ownedCommand(A, 'SessionStart'), { original: A, session: M });
  } finally { execFileSync('umount', [M]); }
});
test('MOVE-10: the hook decides as before for every session inside its project, or without a usable CLAUDE_PROJECT_DIR', async t => {
  const fx = fixture(t);
  const A = await fx.init('proj-a');
  const command = ownedCommand(A, 'PreToolUse'), start = ownedCommand(A, 'SessionStart');
  const link = fx.dir('link-to-a'), unrelated = fx.dir('unrelated');
  fs.symlinkSync(A, link);
  fs.mkdirSync(unrelated);
  const read = (file, extra) => payload(A, 'Read', { file_path: path.join(A, file) }, extra);
  const withoutCwd = file => (({ cwd, ...rest }) => rest)(read(file));
  for (const projectDir of [A, path.join(A, 'src'), link, undefined, fx.dir('does-not-exist')]) {
    for (const call of [read('README.md'), withoutCwd('README.md')]) hookAllowed(await runHook(command, call, { cwd: A, projectDir }));
    for (const call of [read('.env'), withoutCwd('.env')]) assert.match(hookDenied(await runHook(command, call, { cwd: A, projectDir })), /PATH_READDENY/, String(projectDir));
  }
  // CLAUDE_PROJECT_DIR outside, but the call's own cwd is inside the project: decided as before.
  hookAllowed(await runHook(command, read('README.md'), { cwd: A, projectDir: unrelated }));
  assert.match(hookDenied(await runHook(command, read('.env'), { cwd: A, projectDir: unrelated })), /PATH_READDENY/);
  // A SessionStart without a cwd is decided as before.
  assert.match(banner(await runHook(start, sessionStart(undefined), { cwd: A, projectDir: unrelated })), /^secvelope · tier 1 loaded · enforce/);
});

test('MOVE-11, MOVE-12: SECVELOPE_HOOK_PROJECT_MISMATCH is a hook code with bounded one-line sentences', () => {
  assert.ok(claudeHook.HOOK_CODES.includes('SECVELOPE_HOOK_PROJECT_MISMATCH'));
  const advice = 'Tell the user to run secvelope relocate in this folder.';
  for (const target of ['README.md', `src/${'b'.repeat(900)}`]) {
    for (const value of [...BOUND_PATHS, null]) {
      const detail = value === null ? { kb: 1, seconds: 10 } : { seconds: 10, hookProject: value, sessionDir: value };
      assertBounded(claudeHook.hookSentence('SECVELOPE_HOOK_PROJECT_MISMATCH', { toolName: 'Read', target, detail }), 'SECVELOPE_HOOK_PROJECT_MISMATCH', advice);
    }
  }
  const plain = claudeHook.hookSentence('SECVELOPE_HOOK_PROJECT_MISMATCH', { toolName: 'Read', target: 'a', detail: { kb: 300, seconds: 10 } });
  assert.match(plain, /: this hook belongs to another Secvelope project, not to this session's folder \(SECVELOPE_HOOK_PROJECT_MISMATCH\)\./);
  assert.doesNotMatch(plain, /undefined|""|This is final/);
  for (const detail of [{ hookProject: '/a', sessionDir: '/b' }, undefined]) {
    const { message, next } = describeError('SECVELOPE_HOOK_PROJECT_MISMATCH', detail);
    assert.ok(message.length > 20 && /[.!]$/.test(message) && next.length > 10, message);
    assert.match(next, /^Run secvelope relocate in /);
    assert.doesNotMatch(`${message} ${next}`, /undefined|""/);
  }
  assert.match(describeError('SECVELOPE_HOOK_PROJECT_MISMATCH', { hookProject: '/a', sessionDir: '/b' }).message, /project at "\/a", but Claude Code is running in "\/b"/);
});
