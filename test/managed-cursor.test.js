// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Managed-settings channels and observed liveness, and the Cursor disclosure.
// - Every managed channel (managed-settings.json, managed-settings.d/*.json, the macOS configuration
//   profile read with `defaults read`, server-managed settings) is reported as read or "not checked";
//   a profile with allowManagedHooksOnly makes init exit 1 with `x hook will not load`.
// - init and status say `! hook installed, no live decision seen yet` until a receipt from a real
//   Claude Code session id (not a self-test) exists.
// - With .cursor/ in the project or its git root, init and status say Cursor's tool calls are blocked
//   here, and a Cursor preToolUse payload still exits 2 with Cursor's deny JSON.
// Managed settings come from fixture channels injected at the library boundary, never the system.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, execFileSync } = require('node:child_process');
const managedSettings = require('../packages/cli/lib/managed-settings.cjs');
const { liveDecision, cursorPresence } = require('../packages/cli/lib/agent-hooks.cjs');
const managedFixture = require('./helpers/managed-fixture.cjs');

const root = path.resolve(__dirname, '..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const NO_LIVE = '! hook installed, no live decision seen yet';
const CURSOR_LINE = '! cursor  Cursor loads this project\'s Claude hooks and Secvelope blocks every Cursor tool call here (not supported yet)';

// cleanup false: the caller removes the folder itself (after stopping its service: node runs after
// hooks in the order they were added, and a removed folder leaves its service running).
function tempDir(t, prefix, { cleanup = true } = {}) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  if (cleanup) t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function spawnRun(args, { env = {}, input = '', timeoutMs = 90000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', PATH: process.platform === 'win32' ? process.env.PATH : '/usr/bin:/bin', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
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
// A project with a .claude folder (so init wires the hook) and empty fixture managed channels.
function fixture(t, { gitRoot = false } = {}) {
  const top = tempDir(t, 'secvelope-channels-', { cleanup: false });
  let project = top;
  if (gitRoot) {
    execFileSync('git', ['init', '-q', top], { stdio: 'ignore' });
    project = path.join(top, 'service');
    fs.mkdirSync(project);
  }
  fs.mkdirSync(path.join(project, '.claude'));
  const sources = managedFixture.fixtureSources(tempDir(t, 'secvelope-managed-fixture-'));
  const env = managedFixture.preloadEnv(sources);
  const run = (args, options = {}) => spawnRun([...managedFixture.preloadArgs(), cli, ...args], { ...options, env: { ...env, ...(options.env || {}) } });
  t.after(async () => { await spawnRun([cli, 'stop', '--project', project]).catch(() => {}); fs.rmSync(top, { recursive: true, force: true }); });
  return { top, project, sources, profile: path.join(path.dirname(sources.dir), 'profile.plist'), run };
}
// One PreToolUse call through the installed hook's gate, as Claude Code (or Cursor) sends it.
function gateCall(fx, payload) {
  return spawnRun([cli, 'gate', '--agent', 'claude', '--project', fx.project], { input: JSON.stringify(payload) });
}
function readPayload(fx, sessionId, event = 'PreToolUse') {
  return { session_id: sessionId, transcript_path: '', cwd: fx.project, hook_event_name: event, tool_name: 'Read',
    tool_input: { file_path: path.join(fx.project, 'README.md') }, tool_use_id: `toolu_${crypto.randomBytes(6).toString('hex')}` };
}
function lastLine(text) { return text.trimEnd().split('\n').at(-1); }
// `defaults read com.anthropic.claudecode` output for a profile that allows managed hooks only.
const PROFILE_HOOKS_ONLY = '{\n    allowManagedHooksOnly = 1;\n}\n';
function profileWithHook(command) {
  const escaped = command.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
  return `{\n    allowManagedHooksOnly = 1;\n    hooks =     {\n        PreToolUse =         (\n                        {\n                hooks =                 (\n                                        {\n                        command = "${escaped}";\n                        timeout = 20;\n                        type = command;\n                    }\n                );\n                matcher = "*";\n            }\n        );\n    };\n}\n`;
}

test('managed channels: each one is read or "not checked", and server-managed settings are not checked', t => {
  const dir = tempDir(t, 'secvelope-managed-unit-');
  const sources = managedFixture.fixtureSources(dir);
  const profile = path.join(dir, 'profile.plist');
  const project = '/work/demo';
  let view = managedSettings.inspectManaged({ sources, project });
  assert.deepEqual(view.channels.map(entry => [entry.id, entry.status]), [['file', 'read'], ['drop-in', 'read'], ['profile', 'read'], ['server', 'not-checked']]);
  assert.equal(view.channels.find(entry => entry.id === 'profile').found, false);
  assert.equal(view.channels.find(entry => entry.id === 'server').why, managedSettings.SERVER_NOT_CHECKED);
  assert.equal(view.blocksProjectHooks, false);
  assert.equal(managedSettings.managedLine(view), 'ok managed settings do not restrict project hooks (read: managed-settings.json, managed-settings.d/*.json, configuration profile com.anthropic.claudecode; not checked: server-managed settings)');

  // The system defaults: the profile channel on macOS only, and no server cache on any platform.
  assert.deepEqual(managedSettings.systemSources('darwin'), { dir: '/Library/Application Support/ClaudeCode', defaults: { command: '/usr/bin/defaults', domain: 'com.anthropic.claudecode' }, serverCache: null });
  assert.deepEqual(managedSettings.systemSources('linux'), { dir: '/etc/claude-code', defaults: null, serverCache: null });
  // No environment variable moves a location: the module never reads the environment.
  const text = fs.readFileSync(path.join(root, 'packages/cli/lib/managed-settings.cjs'), 'utf8');
  assert.doesNotMatch(text, /process\.env|\benv\b/);
  assert.equal(managedSettings.managedDir({ platform: 'darwin', env: { SECVELOPE_MANAGED_SETTINGS_DIR: dir } }), '/Library/Application Support/ClaudeCode');
  // Injected sources replace the system ones whole: a channel left out is not read.
  view = managedSettings.inspectManaged({ sources: { dir: sources.dir } });
  assert.deepEqual(view.channels.map(entry => [entry.id, entry.status]), [['file', 'read'], ['drop-in', 'read'], ['profile', 'not-checked'], ['server', 'not-checked']]);

  // The configuration profile, as `defaults read` prints it.
  fs.writeFileSync(profile, PROFILE_HOOKS_ONLY);
  view = managedSettings.inspectManaged({ sources, project });
  assert.equal(view.blocksProjectHooks, true);
  assert.equal(view.reason, 'managed-hooks-only');
  assert.equal(view.source, 'configuration profile com.anthropic.claudecode');
  assert.equal(managedSettings.managedLine(view), 'x hook will not load: managed settings allow managed hooks only (configuration profile com.anthropic.claudecode)');

  // The Secvelope hook for this project inside the profile loads; one for another project does not count.
  const command = `node bin gate --agent claude --project '${project}' || exit 2 # secvelope-managed:v1`;
  fs.writeFileSync(profile, profileWithHook(command));
  view = managedSettings.inspectManaged({ sources, project });
  assert.equal(view.secvelopeHook, true);
  assert.equal(view.blocksProjectHooks, false);
  assert.match(managedSettings.managedLine(view), /^ok managed settings allow managed hooks only, and the Secvelope hook is in them/);
  assert.equal(managedSettings.inspectManaged({ sources, project: '/work/other' }).blocksProjectHooks, true);

  // Managed hooks only in the profile, the Secvelope hook only in the file: not known to combine.
  fs.writeFileSync(profile, PROFILE_HOOKS_ONLY);
  fs.writeFileSync(path.join(sources.dir, 'managed-settings.json'), JSON.stringify(JSON.parse(managedSettings.adminSnippet({ preToolUse: command, sessionStart: 'x # secvelope-managed:v1' }))));
  view = managedSettings.inspectManaged({ sources, project });
  assert.equal(view.reason, 'managed-hooks-other-channel');
  assert.equal(view.blocksProjectHooks, false);
  assert.match(managedSettings.managedLine(view), /^! managed settings allow managed hooks only \(configuration profile com\.anthropic\.claudecode\) and the Secvelope hook is in another channel/);
  fs.rmSync(path.join(sources.dir, 'managed-settings.json'));

  // A profile that sets disableAllHooks with YES, or that cannot be parsed, is never read as "nothing set".
  fs.writeFileSync(profile, '{ disableAllHooks = YES; }');
  assert.equal(managedSettings.inspectManaged({ sources, project }).reason, 'managed-disable-all-hooks');
  fs.writeFileSync(profile, '{ allowManagedHooksOnly = 1 ');
  view = managedSettings.inspectManaged({ sources, project });
  assert.deepEqual(view.unreadable, [{ file: 'configuration profile com.anthropic.claudecode', error: 'not a property list' }]);
  assert.equal(view.channels.find(entry => entry.id === 'profile').status, 'unreadable');
  assert.match(managedSettings.managedLine(view), /^! managed settings configuration profile com\.anthropic\.claudecode not a property list: whether hooks load is not known$/);
  // A defaults command that cannot run is unreadable too.
  view = managedSettings.inspectManaged({ sources: { ...sources, defaults: { command: path.join(dir, 'missing'), domain: 'com.anthropic.claudecode' } }, project });
  assert.deepEqual(view.unreadable, [{ file: 'configuration profile com.anthropic.claudecode', error: 'defaults could not be run' }]);

  // A readable server-managed cache, once one is known, is read like a managed file.
  const cache = path.join(dir, 'server-cache.json');
  fs.writeFileSync(cache, JSON.stringify({ disableAllHooks: true }));
  view = managedSettings.inspectManaged({ sources: { dir: sources.dir, serverCache: cache }, project });
  assert.deepEqual(view.channels.find(entry => entry.id === 'server'), { id: 'server', label: 'server-managed settings', location: cache, status: 'read', found: true });
  assert.equal(view.reason, 'managed-disable-all-hooks');
  assert.equal(view.source, cache);
});

test('the old-style property list parser reads what defaults prints, and refuses anything else', () => {
  assert.deepEqual(managedSettings.parseOldPlist('{\n    a = 1;\n    "b c" = "x \\"q\\" \\\\ \\U00e9 \\012";\n    list = (\n        one,\n        "two"\n    );\n    empty = ();\n    nested = { k = v; };\n    data = <0fbd7f>;\n}\n'),
    { a: '1', 'b c': 'x "q" \\ é \n', list: ['one', 'two'], empty: [], nested: { k: 'v' }, data: '<0fbd7f>' });
  for (const bad of ['', '{ a = 1 }', '{ a = 1; } trailing', '( a b )', '{ a = "open; }', `${'{ a = '.repeat(40)}1;${' };'.repeat(40)}`]) {
    assert.throws(() => managedSettings.parseOldPlist(bad), /not a property list/, bad);
  }
});

test('a configuration-profile fixture with allowManagedHooksOnly makes init exit 1 with x hook will not load', async t => {
  const fx = fixture(t);
  fs.writeFileSync(fx.profile, PROFILE_HOOKS_ONLY);
  const result = await fx.run(['init', '--project', fx.project]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stdout, /^x hook will not load: managed settings allow managed hooks only$/m);
  assert.match(result.stdout, /^ {2}an admin adds these entries to the "hooks" of configuration profile com\.anthropic\.claudecode:$/m);
  assert.doesNotMatch(result.stdout, /first block|tier 1 requested|no live decision/);
  assert.equal(lastLine(result.stdout), 'next: ask an admin to add the entries above to configuration profile com.anthropic.claudecode, then run secvelope init again');

  const json = JSON.parse((await fx.run(['init', '--project', fx.project, '--json'])).stdout);
  assert.equal(json.tier1, 'blocked-by-managed-settings');
  assert.equal(json.managedSettings.source, 'configuration profile com.anthropic.claudecode');

  const status = await fx.run(['status', '--project', fx.project]);
  assert.match(status.stdout, /^ {2}managed {5}x hook will not load: managed settings allow managed hooks only \(configuration profile com\.anthropic\.claudecode\)$/m);
  assert.doesNotMatch(status.stdout, /no live decision/);
  const body = JSON.parse((await fx.run(['status', '--project', fx.project, '--json'])).stdout);
  assert.equal(body.managedSettings.blocksProjectHooks, true);
  assert.equal(body.liveDecision, undefined);
  // The server-managed channel is reported as not checked.
  assert.deepEqual(body.managedSettings.channels.find(entry => entry.id === 'server'), { id: 'server', label: 'server-managed settings', location: null, status: 'not-checked', why: managedSettings.SERVER_NOT_CHECKED });
});

test('a fresh init shows the liveness line until one hook decision from a real Claude session id', async t => {
  const fx = fixture(t);
  const init = await fx.run(['init', '--project', fx.project]);
  assert.equal(init.code, 0, init.stdout + init.stderr);
  const lines = init.stdout.trimEnd().split('\n');
  const tier = lines.findIndex(line => line.startsWith('claude code  tier 1 requested'));
  assert.equal(lines.at(tier + 1), NO_LIVE);
  assert.equal(lines.includes(CURSOR_LINE), false);
  assert.equal(lastLine(init.stdout), 'next: secvelope run claude');

  let status = await fx.run(['status', '--project', fx.project]);
  assert.match(status.stdout, /^ {2}live {8}! hook installed, no live decision seen yet$/m);
  assert.match(status.stdout, /^ {2}managed {5}ok managed settings do not restrict project hooks \(read: managed-settings\.json, managed-settings\.d\/\*\.json, configuration profile com\.anthropic\.claudecode; not checked: server-managed settings\)$/m);
  let body = JSON.parse((await fx.run(['status', '--project', fx.project, '--json'])).stdout);
  assert.deepEqual(body.liveDecision, { seen: false, lastAt: null, sessionId: null, scope: 'all', error: null });

  // Decisions that are not a real Claude Code session's do not count: a self-test session, a
  // `secvelope check` call, or a hook payload without a session id.
  assert.equal((await gateCall(fx, readPayload(fx, 'secvelope-self-test-0001'))).code, 0);
  assert.equal((await gateCall(fx, readPayload(fx, undefined))).code, 0);
  assert.equal((await spawnRun([cli, 'check', '--project', fx.project], { input: JSON.stringify({ tool: 'read', path: 'README.md' }) })).code, 0);
  status = await fx.run(['status', '--project', fx.project]);
  assert.match(status.stdout, /^ {2}live {8}! hook installed, no live decision seen yet$/m);

  // One hook decision from a real Claude Code session id: the line is gone from status and init.
  const session = crypto.randomUUID();
  const answer = await gateCall(fx, readPayload(fx, session));
  assert.equal(answer.code, 0, answer.stdout + answer.stderr);
  status = await fx.run(['status', '--project', fx.project]);
  assert.doesNotMatch(status.stdout, /no live decision/);
  assert.match(status.stdout, new RegExp(`^ {2}live {8}ok live decision seen at \\S+ \\(session ${session}\\)$`, 'm'));
  body = JSON.parse((await fx.run(['status', '--project', fx.project, '--json'])).stdout);
  assert.equal(body.liveDecision.seen, true);
  assert.equal(body.liveDecision.sessionId, session);
  const again = await fx.run(['init', '--project', fx.project]);
  assert.equal(again.code, 0, again.stdout + again.stderr);
  assert.doesNotMatch(again.stdout, /no live decision/);
});

test('liveDecision: only a UUID session counts, and an unread history is unknown, never "none"', () => {
  const uuid = crypto.randomUUID();
  assert.deepEqual(liveDecision({ records: [
    { sessionId: 'secvelope-init-self-test', occurredAt: '2026-10-12T10:00:03.000Z' },
    { sessionId: uuid, occurredAt: '2026-10-12T10:00:01.000Z' },
    { sessionId: 'agent-0123456789ab', occurredAt: '2026-10-12T10:00:02.000Z' },
  ], scope: 'all' }), { seen: true, lastAt: '2026-10-12T10:00:01.000Z', sessionId: uuid, scope: 'all', error: null });
  assert.deepEqual(liveDecision({ records: [{ sessionId: 'secvelope-relocate', occurredAt: 'x' }], scope: 'recent-segments' }), { seen: false, lastAt: null, sessionId: null, scope: 'recent-segments', error: null });
  assert.equal(liveDecision({ error: 'RECEIPT_SEGMENT_INVALID' }).error, 'RECEIPT_SEGMENT_INVALID');
  assert.equal(liveDecision(null).error, 'RECEIPT_UNAVAILABLE');
});

test('Cursor: the disclosure appears only with .cursor/ in the project or its git root', async t => {
  const fx = fixture(t, { gitRoot: true });
  assert.deepEqual(cursorPresence(fx.project, fx.top), { present: false, dirs: [] });
  fs.mkdirSync(path.join(fx.top, '.cursor'));
  assert.deepEqual(cursorPresence(fx.project, fx.top), { present: true, dirs: [path.join(fx.top, '.cursor')] });
  // A .cursor that is a file is not Cursor's folder.
  fs.writeFileSync(path.join(fx.project, '.cursor'), '');
  assert.deepEqual(cursorPresence(fx.project, null), { present: false, dirs: [] });
  fs.rmSync(path.join(fx.project, '.cursor'));

  const init = await fx.run(['init', '--project', fx.project]);
  assert.equal(init.code, 0, init.stdout + init.stderr);
  assert.ok(init.stdout.split('\n').includes(CURSOR_LINE), init.stdout);
  assert.equal(lastLine(init.stdout), 'next: secvelope run claude; Cursor tool calls are blocked here, so to use Cursor, route its tool calls through the secvelope check wrapper (docs/any-agent.md)');
  const json = JSON.parse((await fx.run(['init', '--project', fx.project, '--json'])).stdout);
  assert.deepEqual(json.cursor, { present: true, dirs: [path.join(fx.top, '.cursor')] });
  assert.match(json.next, /use Claude Code, or route Cursor's tool calls through the secvelope check wrapper \(docs\/any-agent\.md\)$/);

  const status = await fx.run(['status', '--project', fx.project]);
  assert.ok(status.stdout.split('\n').includes(`  ${CURSOR_LINE}`), status.stdout);
  assert.equal(lastLine(status.stdout), 'next: use Claude Code in this project; to use Cursor here, route its tool calls through the secvelope check wrapper (docs/any-agent.md)');
  assert.equal(JSON.parse((await fx.run(['status', '--project', fx.project, '--json'])).stdout).cursor.present, true);

  // Cursor's own preToolUse payload still exits 2 with Cursor's deny JSON.
  const cursorCall = await gateCall(fx, readPayload(fx, crypto.randomUUID(), 'preToolUse'));
  assert.equal(cursorCall.code, 2, cursorCall.stdout + cursorCall.stderr);
  const deny = JSON.parse(cursorCall.stdout);
  assert.deepEqual(Object.keys(deny).sort(), ['agent_message', 'permission', 'user_message']);
  assert.equal(deny.permission, 'deny');
  assert.match(deny.agent_message, /SECVELOPE_HOOK_EVENT_UNSUPPORTED/);

  // Without .cursor/ the line and the Cursor next step are gone.
  fs.rmSync(path.join(fx.top, '.cursor'), { recursive: true });
  const plain = await fx.run(['status', '--project', fx.project]);
  assert.doesNotMatch(plain.stdout, /! cursor|Cursor/);
  const rerun = await fx.run(['init', '--project', fx.project]);
  assert.doesNotMatch(rerun.stdout, /! cursor/);
  assert.equal(lastLine(rerun.stdout), 'next: secvelope run claude');
});

test('Cursor: no line when the Claude hook is not wired, since Cursor then has nothing of Secvelope\'s to run', async t => {
  const fx = fixture(t);
  fs.mkdirSync(path.join(fx.project, '.cursor'));
  const init = await fx.run(['init', '--project', fx.project, '--no-hooks']);
  assert.equal(init.code, 0, init.stdout + init.stderr);
  assert.doesNotMatch(init.stdout, /! cursor|no live decision/);
  assert.doesNotMatch(init.stdout, /secvelope hook claude/);
  assert.match(lastLine(init.stdout), /^next: secvelope status/);
});

test('docs/any-agent.md states the Cursor behaviour and its route', () => {
  const text = fs.readFileSync(path.join(root, 'docs/any-agent.md'), 'utf8');
  assert.match(text, /## Cursor in a Claude Code project/);
  assert.match(text, /blocks every Cursor tool call/);
  assert.match(text, /preToolUse/);
});
