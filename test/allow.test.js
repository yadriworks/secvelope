// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('./private-path');
// secvelope allow RECEIPT (lib/allow.cjs): a denial becomes the narrowest rule that lets the same call
// through, only after a person at a terminal confirms it; secret-file rules are never widened; an
// expiring rule is ignored by the gate and undone by the service; the probe replay stays under its 2 s
// budget. The repair cases follow the allow must-fix bar: outside-project grants are <dir>/** of an
// existing folder, the proposed policy is dry-run in a gate first, an unaccepted policy is refused before
// any write, deny narrowing ships only behind an exactness property test, every shipped and hard deny
// entry is classified, and targets go through the strict renderer. Each project runs the real local
// service in this process, so denials, receipts and the journal are the real ones.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const service = require('../packages/cli/lib/service.cjs');
const presence = require('../packages/cli/lib/presence.cjs');
const claudeHook = require('../packages/cli/lib/claude-hook.cjs');
const allow = require('../packages/cli/lib/allow.cjs');
const renderSafe = require('../packages/cli/lib/render-safe.cjs');
const observeLib = require('../packages/cli/lib/observe.cjs');
const human = require('../packages/cli/lib/human.cjs');
const { createGate, loadPolicy, glob } = require('../packages/core/index.js');
const CLAUDE_CODE_TEMPLATE = require('../packages/cli/lib/templates/claude-code.json');
const OWASP_TEMPLATE = require('../packages/cli/lib/templates/owasp-baseline.json');

const CLI = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
// This file may itself run under a coding agent, or in an editor's terminal panel: the probes drop the
// agent markers and the editor variables, so what refuses is the condition under test, not the runner's
// environment. SSH_CONNECTION goes too: over ssh the editor refusal is worded for ssh.
const CLEAN_ENV = { ...Object.fromEntries(Object.entries(process.env).filter(([name, value]) => !presence.isAgentMarker(name) && !presence.editorVariable(Object.fromEntries([[name, value]])) &&
  name !== 'SSH_CONNECTION')), NO_COLOR: '1' };
const HUMAN_TREE = new Map([[500, { ppid: 300, comm: '/bin/zsh', argv: [] }], [300, { ppid: 1, comm: 'Terminal', argv: [] }], [1, { ppid: 0, comm: '/sbin/launchd', argv: [] }]]);
const AGENT_TREE = new Map([[500, { ppid: 400, comm: '/bin/bash', argv: [] }], [400, { ppid: 1, comm: 'claude', argv: [] }], [1, { ppid: 0, comm: '/sbin/launchd', argv: [] }]]);

function sink(isTTY) { const chunks = []; return { isTTY, write(text) { chunks.push(String(text)); return true; }, text: () => chunks.join('') }; }
// A person at a terminal (or, with tree AGENT_TREE, a terminal inside an agent) who types the phrase.
// onType runs just before the phrase is typed (a change made while the person reads the review).
function person({ tree = HUMAN_TREE, tty = true, onType = () => {} } = {}) {
  const shown = [], stdout = sink(tty), stderr = sink(false);
  const io = { stdin: { isTTY: tty }, stdout, stderr, pid: 500, readProcess: pid => tree.get(pid) || null, phrase: 'loosen 0042',
    terminal: () => ({ write(text) { shown.push(String(text)); }, readLine() { onType(); return 'loosen 0042'; }, close() {} }) };
  return { io, stdout, stderr, shown: () => shown.join('') };
}
async function project(t, template = 'default') {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-allow-')));
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'README.md'), 'readme\n');
  fs.writeFileSync(path.join(root, 'src', 'app.js'), 'module.exports = 1;\n');
  fs.writeFileSync(path.join(root, 'src', 'other.js'), 'module.exports = 2;\n');
  fs.writeFileSync(path.join(root, '.env'), 'TOKEN=x\n');
  await state.initialize(root, { mode: 'enforce', template });
  // These tests exercise allow-list misses (PATH_NOT_ALLOWED). The built-in default
  // policy now reads and writes the whole project, so narrow it back to the explicit
  // allow lists this suite was written against.
  if (template === 'default') {
    const rewritten = await state.rewritePolicy(await state.loadState(root), current => ({
      ...current,
      dataAccess: { ...current.dataAccess, readAllow: ['README.md', 'docs/**', 'drafts/**'], writeAllow: ['drafts/**'] },
      toolActions: { ...current.toolActions, allowed: ['Read', 'Write', 'Edit', 'Bash'], bash: { ...current.toolActions.bash, allow: ['cat *', 'ls*', 'pwd'] } },
      subprocessPolicy: 'deny',
    }), 'test');
    if (!rewritten.accepted) throw new Error('narrowed test policy was not accepted');
  }
  const handle = await service.startService(root);
  t.after(async () => { await handle.close(); fs.rmSync(root, { recursive: true, force: true }); });
  return root;
}
let counter = 0;
async function call(root, toolName, toolInput, sessionId = 'allow-test-session') {
  counter += 1;
  return service.requestService(root, '/evaluate', { method: 'POST', body: { decisionId: `allow-${process.pid}-${counter}`, sessionId, toolName, toolInput, occurredAt: new Date().toISOString() } });
}
async function decision(root, toolName, toolInput) { return (await call(root, toolName, toolInput)).record.effectiveDecision; }
function policyBytes(root) { return fs.readFileSync(path.join(root, '.secvelope', 'policy.json')); }
function policyOf(root) { return JSON.parse(policyBytes(root).toString('utf8')); }
function digest(root) { return crypto.createHash('sha256').update(policyBytes(root)).digest('hex'); }
async function runAllow(root, receipt, options = {}, who = person()) {
  const code = await allow.runAllow({ project: root, receipt, json: true, env: CLEAN_ENV, platform: 'darwin', io: who.io, ...options });
  const text = code === 0 ? who.stdout.text() : who.stderr.text();
  return { code, result: text.trim() ? JSON.parse(text.trim().split('\n').at(-1)) : null, shown: who.shown(), stderr: who.stderr.text() };
}
function cli(args, env = CLEAN_ENV) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end('');
  });
}

test('an allow-list miss gets the narrowest rule after one reviewed confirmation, and the next identical call is allowed', async t => {
  const root = await project(t);
  const denied = await call(root, 'Read', { file_path: path.join(root, 'src/app.js') });
  assert.equal(denied.record.effectiveDecision, 'deny');
  assert.equal(denied.record.reasonCodes[0], 'PATH_NOT_ALLOWED');
  const { code, result, shown } = await runAllow(root, denied.receipt.hash.slice(0, 8));
  assert.equal(code, 0);
  assert.deepEqual(result.edits, [{ op: 'add', pointer: '/dataAccess/readAllow', value: 'src/app.js' }]);
  assert.equal(result.expiresAt, null);
  // The review is shown on the terminal before the phrase: the call, the change, the check, the replay,
  // what stays on, the scope and the expiry.
  for (const label of ['denied ', 'proposal  add to dataAccess.readAllow: "src/app.js"', 'check     the same call is allowed', 'replay ', 'stays on  content guardrails', 'scope ', 'expiry    none'])
    assert.ok(shown.includes(label), `${label} in:\n${shown}`);
  assert.ok(shown.indexOf('expiry') < shown.indexOf('type "loosen 0042"'), 'the review comes before the confirmation');
  assert.ok(result.replay.ms < allow.REPLAY_BUDGET_MS, `replay took ${result.replay.ms} ms`);
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'src/app.js') }), 'allow');
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'src/other.js') }), 'deny', 'only that path');
  // A second allow of the same receipt changes nothing.
  const again = await runAllow(root, denied.receipt.hash.slice(0, 8));
  assert.equal(again.code, 0);
  assert.equal(again.result.already, true);

  // A command: the exact command plus the same command with more arguments; --exact only the command.
  const count = await call(root, 'Bash', { command: 'wc -l README.md' });
  assert.equal(count.record.reasonCodes[0], 'BASH_NOT_ALLOWED');
  const exact = await runAllow(root, count.receipt.hash, { exact: true });
  assert.equal(exact.code, 0, exact.stderr);
  assert.deepEqual(exact.result.edits, [{ op: 'add', pointer: '/toolActions/bash/allow', value: 'wc -l README.md' }]);
  assert.equal(await decision(root, 'Bash', { command: 'wc -l README.md' }), 'allow');
  assert.equal(await decision(root, 'Bash', { command: 'wc -c README.md' }), 'deny');
  const echo = await call(root, 'Bash', { command: 'echo hi' });
  const prefix = await runAllow(root, echo.receipt.hash.slice(0, 12));
  assert.equal(prefix.code, 0, prefix.stderr);
  assert.deepEqual(prefix.result.edits.map(edit => edit.value), ['echo hi', 'echo hi *']);
  assert.equal(await decision(root, 'Bash', { command: 'echo hi there' }), 'allow');
  assert.equal(await decision(root, 'Bash', { command: 'echo bye' }), 'deny');
  // Every change went through the policy rewrite: the file is still the accepted one.
  assert.equal(state.policyChanged(await state.loadState(root)), false);
});

test('after the phrase allow prints ok policy <before> -> <after> (the policy file\'s SHA-256, 12 hex), and --json has both digests in full', async t => {
  const root = await project(t);
  const denied = await call(root, 'Read', { file_path: path.join(root, 'src/app.js') });
  const before = digest(root), id = denied.receipt.hash.slice(0, 8);
  const who = person();
  assert.equal(await allow.runAllow({ project: root, receipt: id, env: CLEAN_ENV, platform: 'darwin', io: who.io }), 0, who.stderr.text());
  const after = digest(root);
  assert.notEqual(after, before);
  assert.deepEqual(who.stdout.text().trimEnd().split('\n'), [
    'ok add to dataAccess.readAllow: "src/app.js"',
    `ok policy ${before.slice(0, 12)} -> ${after.slice(0, 12)}`,
    `ok the earlier denial (receipt ${id}) is lifted: the same call is allowed from now on`,
  ]);
  // The terminal asked for the phrase under the review, the process chain and the close-this-window line.
  const shown = who.shown();
  assert.ok(shown.includes('\n! secvelope allow ' + id + ' loosens this project\'s policy.\nstarted by: zsh (process 500) <- Terminal (process 300) <- launchd (process 1)\nclose this window if you did not just run this\ntype "loosen 0042"'), shown);
  assert.ok(shown.indexOf('expiry') < shown.indexOf('started by: '), 'the review comes first');
  const other = await call(root, 'Read', { file_path: path.join(root, 'src/other.js') });
  const json = await runAllow(root, other.receipt.hash);
  assert.equal(json.code, 0, json.stderr);
  assert.equal(json.result.policySha256Before, after);
  assert.equal(json.result.policySha256, digest(root));
  assert.notEqual(json.result.policySha256, after);
});

// allow with another writer's rewrite of the policy file landing after allow's own rewrite released the
// policy lock and before allow prints: allow marks the denial lifted (service.markDenialLifted) in that gap,
// so the rewrite runs there. land(record) gets the accepted record allow wrote.
async function allowWithLaterRewrite(root, receipt, who, land, options = {}) {
  const original = service.markDenialLifted, seen = {};
  service.markDenialLifted = (...args) => {
    seen.record = JSON.parse(fs.readFileSync(path.join(root, '.secvelope', 'policy-accepted.json'), 'utf8'));
    seen.onDisk = digest(root);
    land(seen.record);
    return original(...args);
  };
  try { const code = await allow.runAllow({ project: root, receipt, env: CLEAN_ENV, platform: 'darwin', io: who.io, ...options }); return { code, ...seen }; }
  finally { service.markDenialLifted = original; }
}
test('the after digest allow prints and returns is the file its own rewrite wrote, not the one a later writer left', async t => {
  const root = await project(t);
  const loaded = await state.loadState(root);
  // An earlier allow --for grant whose time has passed: an agent's call reaching /evaluate in that gap has the
  // service undo it, under the same policy lock.
  const early = await call(root, 'Read', { file_path: path.join(root, 'src/other.js') });
  assert.equal((await runAllow(root, early.receipt.hash, { forDuration: '30m' })).code, 0);
  const denied = await call(root, 'Read', { file_path: path.join(root, 'src/app.js') });
  const before = digest(root), who = person();
  let expiry = null;
  const text = await allowWithLaterRewrite(root, denied.receipt.hash.slice(0, 8), who,
    record => { expiry = service.expireGrants({ ...loaded, acceptedDigest: record.sha256 }, Date.now() + 3600000); });
  await expiry;
  assert.equal(text.code, 0, who.stderr.text());
  assert.equal(text.record.by, 'allow');
  assert.equal(text.record.sha256, text.onDisk, 'the accepted record allow wrote names the bytes it wrote');
  assert.equal(policyOf(root).dataAccess.readAllow.includes('src/other.js'), false, 'the expiry rewrote the file after allow');
  assert.notEqual(digest(root), text.record.sha256);
  assert.ok(who.stdout.text().includes(`\nok policy ${before.slice(0, 12)} -> ${text.record.sha256.slice(0, 12)}\n`), who.stdout.text());
  // --json, with another command's rewrite (a switch to audit) landing in the same gap.
  const counted = await call(root, 'Bash', { command: 'wc -l README.md' }), middle = digest(root), asJson = person();
  const json = await allowWithLaterRewrite(root, counted.receipt.hash, asJson,
    record => state.rewritePolicy({ ...loaded, acceptedDigest: record.sha256 }, policy => ({ ...policy, mode: 'audit' }), 'test'), { json: true, exact: true });
  assert.equal(json.code, 0, asJson.stderr.text());
  const result = JSON.parse(asJson.stdout.text().trim());
  assert.equal(result.policySha256Before, middle);
  assert.equal(result.policySha256, json.record.sha256);
  assert.equal(json.record.sha256, json.onDisk);
  assert.equal(policyOf(root).mode, 'audit');
  assert.notEqual(digest(root), result.policySha256);
});

test('an unlisted MCP tool gets its exact name, and a URL outside the allow list gets scheme://host/path*', async t => {
  const root = await project(t, 'owasp-baseline');
  const tool = await call(root, 'mcp__tracker__create_issue', { title: 'x' });
  assert.equal(tool.record.reasonCodes[0], 'UNKNOWN_TOOL_DENY');
  const named = await runAllow(root, tool.receipt.hash);
  assert.equal(named.code, 0, named.stderr);
  assert.deepEqual(named.result.edits, [{ op: 'add', pointer: '/toolActions/allowed', value: 'mcp__tracker__create_issue' }]);
  assert.equal(await decision(root, 'mcp__tracker__create_issue', { title: 'y' }), 'allow');
  assert.equal(await decision(root, 'mcp__tracker__delete_project', {}), 'deny');
  const page = await call(root, 'WebFetch', { url: 'http://docs.example.com/guide/start?page=2', prompt: 'summarize' });
  assert.equal(page.record.reasonCodes[0], 'API_NOT_ALLOWED');
  const exact = await runAllow(root, page.receipt.hash, { exact: true });
  assert.equal(exact.result.error, 'E_ALLOW_NO_NARROW_RULE', 'the query is not kept, so --exact cannot name the URL');
  const url = await runAllow(root, page.receipt.hash);
  assert.equal(url.code, 0, url.stderr);
  assert.deepEqual(url.result.edits, [{ op: 'add', pointer: '/toolActions/api/allow', value: 'http://docs.example.com/guide/start*' }]);
  assert.equal(await decision(root, 'WebFetch', { url: 'http://docs.example.com/guide/start?page=2', prompt: 'summarize' }), 'allow');
  assert.equal(await decision(root, 'WebFetch', { url: 'http://docs.example.com/admin', prompt: 'summarize' }), 'deny');
});

test('a secret-file deny is refused with the never-widen message and nothing changes', async t => {
  const root = await project(t, 'claude-code');
  const denied = await call(root, 'Read', { file_path: path.join(root, '.env') });
  assert.equal(denied.record.reasonCodes[0], 'PATH_READDENY');
  const before = digest(root);
  const { code, result, shown } = await runAllow(root, denied.receipt.hash.slice(0, 8));
  assert.equal(code, 1);
  assert.equal(result.error, 'E_ALLOW_NEVER_WIDEN');
  assert.match(result.message, /a secret-file rule; secvelope allow never widens secret-file, guardrail, self-protection or Secvelope profile rules\./);
  assert.ok(result.next.length > 10);
  assert.equal(shown, '', 'no confirmation is asked for a change that will not be made');
  assert.equal(digest(root), before);
  // Human output: one fact per line, an x line and a next: line last.
  const who = person();
  assert.equal(await allow.runAllow({ project: root, receipt: denied.receipt.hash.slice(0, 8), env: CLEAN_ENV, io: who.io }), 1);
  const lines = who.stderr.text().trimEnd().split('\n');
  assert.match(lines.at(0), /^! receipt [0-9a-f]{8}: Read \.env · denied by PATH_READDENY \(dataAccess\.readDeny\[\d+\] "\*\*\/\.env"\)/);
  assert.match(lines.at(-2), /^x Receipt [0-9a-f]{8} was denied by a secret-file rule/);
  assert.match(lines.at(-1), /^next: /);
  // Self-protection: the journal itself is denied to the agent, and allow will not widen that either.
  const journal = await call(root, 'Read', { file_path: path.join(root, '.secvelope', 'reports', 'denials.json') });
  assert.equal(journal.record.effectiveDecision, 'deny');
  const self = await runAllow(root, journal.receipt.hash);
  assert.equal(self.result.error, 'E_ALLOW_NEVER_WIDEN');
  assert.match(self.result.message, /self-protection/);
});

test('only a person at a terminal can allow: a pipe, an agent ancestor or an agent environment is refused before any change', async t => {
  const root = await project(t);
  const denied = await call(root, 'Read', { file_path: path.join(root, 'src/app.js') });
  const before = digest(root), id = denied.receipt.hash.slice(0, 8);
  const piped = await cli(['allow', id, '--project', root]);
  assert.equal(piped.code, 3, piped.stderr);
  assert.match(piped.stderr, /^x secvelope allow [0-9a-f]{8} loosens the project's policy, so it runs only for a person typing at a terminal; its standard input or output is not a terminal/m);
  assert.match(piped.stderr, /^next: /m);
  const agent = await runAllow(root, id, {}, person({ tree: AGENT_TREE }));
  assert.equal(agent.code, 3);
  assert.equal(agent.result.error, 'E_LOOSEN_NEEDS_HUMAN');
  assert.equal(agent.result.reason, 'agent-ancestor');
  assert.equal(agent.shown, '', 'the review and phrase are never shown to an agent');
  const marked = await runAllow(root, id, { env: { ...CLEAN_ENV, CLAUDECODE: '1' } });
  assert.equal(marked.result.reason, 'agent-environment');
  // An editor's terminal panel (journey step 19): refused with the editor named, before the review.
  for (const env of [{ TERM_PROGRAM: 'vscode' }, { TERMINAL_EMULATOR: 'JetBrains-JediTerm' }, { CURSOR_TRACE_ID: 'abc' }]) {
    const panel = await runAllow(root, id, { env: { ...CLEAN_ENV, ...env } });
    assert.equal(panel.code, 3, JSON.stringify(env));
    assert.equal(panel.result.reason, 'editor-terminal');
    assert.match(panel.result.message, /Run it from a terminal outside (?:VS Code|the JetBrains IDE|Cursor), for example Terminal\.app\./);
    assert.equal(panel.shown, '', 'the review and phrase are never shown in an editor\'s panel');
  }
  const noTty = await runAllow(root, id, {}, person({ tty: false }));
  assert.equal(noTty.result.reason, 'not-a-terminal');
  const yes = await cli(['allow', id, '--yes', '--project', root]);
  assert.equal(yes.code, 1);
  assert.match(yes.stderr, /secvelope allow has no --yes/);
  assert.equal(digest(root), before);
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'src/app.js') }), 'deny');
});

test('--for writes an expiring rule: allowed until it expires, then the service undoes it', async t => {
  const root = await project(t);
  const denied = await call(root, 'Read', { file_path: path.join(root, 'src/app.js') });
  const { code, result, shown } = await runAllow(root, denied.receipt.hash, { forDuration: '8h' });
  assert.equal(code, 0);
  const left = Date.parse(result.expiresAt) - Date.now();
  assert.ok(left > 7.9 * 3600000 && left <= 8 * 3600000, `expires in ${left} ms`);
  assert.match(shown, /expiry    \d{4}-\d\d-\d\dT[^ ]+ \(in 8h\)/);
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'src/app.js') }), 'allow');
  assert.deepEqual(service.readGrants(path.join(root, '.secvelope')).map(grant => grant.expiresAt), [result.expiresAt]);
  // Nine hours later the service's own expiry pass removes the rule and the grant.
  await service.expireGrants(await state.loadState(root), Date.now() + 9 * 3600000);
  assert.equal(policyOf(root).dataAccess.readAllow.includes('src/app.js'), false);
  assert.deepEqual(service.readGrants(path.join(root, '.secvelope')), []);
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'src/app.js') }), 'deny');
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'README.md') }), 'allow', 'the undone policy is still the accepted one');

  // A grant whose time has already passed when the next call arrives is undone by that call itself.
  const other = await call(root, 'Read', { file_path: path.join(root, 'src/other.js') });
  const stale = await runAllow(root, other.receipt.hash, { forDuration: '1h', now: () => Date.now() - 2 * 3600000 });
  assert.equal(stale.code, 0, stale.stderr);
  assert.ok(policyOf(root).dataAccess.readAllow.includes('src/other.js'));
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'src/other.js') }), 'deny');
  assert.equal(policyOf(root).dataAccess.readAllow.includes('src/other.js'), false);
});

test('the replay covers only the probes a changed rule touches, finishes under 2 s and catches an attack let through', async t => {
  const root = await project(t, 'claude-code');
  const before = policyOf(root);
  const widen = [{ op: 'remove', pointer: '/dataAccess/readDeny', value: '**/.env' }];
  const after = service.applyPolicyEdits(before, widen);
  const started = Date.now();
  const result = allow.replay(widen, before, after, root);
  assert.ok(Date.now() - started < allow.REPLAY_BUDGET_MS && result.ms < allow.REPLAY_BUDGET_MS, `replay took ${result.ms} ms`);
  assert.ok(result.touched > 0 && result.touched < result.total, `${result.touched} of ${result.total}`);
  assert.ok(result.attackAllowed.includes('LLM01-A1'), `attack probes let through: ${result.attackAllowed}`);
  const narrow = [{ op: 'add', pointer: '/dataAccess/readAllow', value: 'src/app.js' }];
  const quiet = allow.replay(narrow, before, service.applyPolicyEdits(before, narrow), root);
  assert.equal(quiet.attackAllowed.length, 0);
  assert.ok(quiet.ms < allow.REPLAY_BUDGET_MS);
});

test('a parser refusal carries its receipt id, and allow explains it and names a simpler form instead of a rule', async t => {
  const root = await project(t, 'claude-code');
  const refused = await call(root, 'Bash', { command: 'echo $(( 1 + 1 ))' });
  const code = refused.record.reasonCodes[0];
  assert.ok(claudeHook.isRefusal(code), code);
  const sentence = claudeHook.policySentence({ toolName: 'Bash', input: { command: 'echo $(( 1 + 1 ))' }, project: root, home: os.homedir(), record: refused.record, receipt: refused.receipt, policy: policyOf(root) });
  assert.ok(sentence.includes(`receipt ${refused.receipt.hash.slice(0, 8)}`), sentence);
  assert.match(sentence, /^secvelope couldn't check this command's syntax \(.*\)\. Tell the user, or use a simpler form\.$/);
  assert.doesNotMatch(sentence, /secvelope allow|secvelope policy/, 'the agent is never handed a command');
  const before = digest(root);
  const { code: exit, result } = await runAllow(root, refused.receipt.hash.slice(0, 8));
  assert.equal(exit, 1);
  assert.equal(result.error, 'E_ALLOW_REFUSAL');
  assert.match(result.next, /simpler form/);
  assert.equal(digest(root), before);
});

test('the denial journal is private, bounded, redacted and kept 7 days', async t => {
  const root = await project(t);
  const stateDir = path.join(root, '.secvelope');
  await call(root, 'Bash', { command: 'curl -H "Authorization: Bearer ' + 'abcdef0123456789abcdef' + '" https://example.com/x' });
  const outside = await call(root, 'Read', { file_path: path.join(os.tmpdir(), 'secvelope-allow-outside.txt') });
  const file = path.join(stateDir, 'reports', 'denials.json');
  assertPrivatePath(file, 0o600);
  assertPrivatePath(path.dirname(file), 0o700);
  const text = fs.readFileSync(file, 'utf8');
  assert.doesNotMatch(text, /abcdef0123456789abcdef/, 'no credential is written down');
  // A path outside the project is kept as its canonical absolute path: allow needs the folder that holds it.
  assert.ok(JSON.parse(text).entries.some(entry => entry.target && entry.target.outside === true && entry.target.value === path.join(fs.realpathSync(os.tmpdir()), 'secvelope-allow-outside.txt')));
  const [curl] = JSON.parse(text).entries;
  assert.equal(curl.target.redacted, true);
  assert.deepEqual(Object.keys(curl).sort(), ['at', 'decisionId', 'effectiveDecision', 'layer', 'mode', 'pattern', 'policyDigest', 'policyPointer', 'reasonCode', 'receipt', 'ruleId', 'sessionId', 'target', 'toolName']);
  const redacted = await runAllow(root, curl.receipt);
  assert.equal(redacted.result.error, 'E_ALLOW_NO_NARROW_RULE');
  assert.match(redacted.result.message, /redacted/);
  // Its folder (the temporary folder) holds this project, so no grant for it is narrow.
  const away = await runAllow(root, outside.receipt.hash);
  assert.equal(away.result.error, 'E_ALLOW_NO_NARROW_RULE');
  assert.match(away.result.message, /holds this project/);
  // Bounded: at most JOURNAL_MAX_ENTRIES, the oldest dropped; entries older than 7 days are gone.
  const old = Date.now() - 8 * 86400000;
  service.recordDenial(stateDir, { receipt: 'a'.repeat(64), at: new Date(old).toISOString(), target: null }, old);
  for (let index = 0; index < service.JOURNAL_MAX_ENTRIES + 20; index += 1)
    service.recordDenial(stateDir, { receipt: crypto.createHash('sha256').update(String(index)).digest('hex'), at: new Date().toISOString(), toolName: 'Read', target: null });
  const kept = JSON.parse(fs.readFileSync(file, 'utf8')).entries;
  assert.equal(kept.length, service.JOURNAL_MAX_ENTRIES);
  assert.ok(fs.statSync(file).size <= service.JOURNAL_MAX_BYTES);
  assert.equal(kept.some(entry => entry.receipt === 'a'.repeat(64)), false);
  assert.deepEqual(service.findDenials(stateDir, 'a'.repeat(8)), []);
  const unknown = await runAllow(root, 'deadbeef');
  assert.equal(unknown.result.error, 'E_ALLOW_NOT_FOUND');
  // The service still starts and loads with the journal in place.
  assert.equal((await state.loadState(root)).policy.mode, 'enforce');
});

// ------------------------------------------------------------ must-fix bar

async function editPolicy(root, edit) {
  const loaded = await state.loadState(root);
  const result = state.rewritePolicy(loaded, policy => edit(structuredClone(policy)), 'test');
  assert.equal(result.accepted, true);
}
function outsideFolder(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-allow-out-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('outside the project the narrowest grant is <dir>/** of the existing folder, and the review says it allows every path under it', async t => {
  const root = await project(t);
  const dir = outsideFolder(t), sibling = outsideFolder(t);
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'n\n');
  fs.writeFileSync(path.join(dir, 'other.txt'), 'o\n');
  fs.writeFileSync(path.join(sibling, 'notes.txt'), 's\n');
  const denied = await call(root, 'Read', { file_path: path.join(dir, 'notes.txt') });
  assert.equal(denied.record.reasonCodes[0], 'PATH_OUTSIDE_SCOPE');
  const { code, result, shown, stderr } = await runAllow(root, denied.receipt.hash);
  assert.equal(code, 0, stderr);
  assert.deepEqual(result.edits, [{ op: 'add', pointer: '/dataAccess/readAllow', value: `${dir}/**` }]);
  assert.ok(shown.includes(`proposal  add to dataAccess.readAllow: "${dir}/**" (also allows every path under ${dir})`), shown);
  assert.equal(await decision(root, 'Read', { file_path: path.join(dir, 'notes.txt') }), 'allow');
  assert.equal(await decision(root, 'Read', { file_path: path.join(dir, 'other.txt') }), 'allow', 'every path under the folder, as the review said');
  assert.equal(await decision(root, 'Read', { file_path: path.join(sibling, 'notes.txt') }), 'deny', 'nothing outside it');
  assert.equal(state.policyChanged(await state.loadState(root)), false);
  // A write into a folder that does not exist yet cannot be granted: an outside grant names an existing folder.
  const missing = await call(root, 'Write', { file_path: path.join(dir, 'new', 'a.txt'), content: 'x' });
  assert.equal(missing.record.reasonCodes[0], 'PATH_OUTSIDE_SCOPE');
  const refused = await runAllow(root, missing.receipt.hash);
  assert.equal(refused.result.error, 'E_ALLOW_NO_NARROW_RULE');
  assert.match(refused.result.message, /does not exist or is not a folder/);
});

test('a Bash write outside the project: the gate names the path from the command words, and the grant is its folder (journey step 16)', async t => {
  const root = await project(t, 'claude-code');
  const dir = path.join(outsideFolder(t), "quoted folder's output");
  fs.mkdirSync(dir);
  const quote = value => `'${value.replace(/'/g, "'\\''")}'`;
  const intended = path.join(dir, 'out.log'), decoy = path.join(path.dirname(dir), 'printed.txt');
  const command = `echo ${quote(decoy)} > ${quote(intended)}`;
  const raw = policyOf(root);
  const denied = await call(root, 'Bash', { command });
  assert.equal(denied.record.reasonCodes[0], 'PATH_OUTSIDE_SCOPE');
  const { code, result, shown, stderr } = await runAllow(root, denied.receipt.hash);
  assert.equal(code, 0, stderr);
  assert.deepEqual(result.edits, [{ op: 'add', pointer: '/dataAccess/writeAllow', value: `${dir}/**` }]);
  assert.ok(shown.includes(`(also allows every path under ${dir})`), shown);
  assert.match(shown, /^check {5}the same call is allowed under the changed policy$/m);
  assert.equal(await decision(root, 'Bash', { command }), 'allow', 'the same command is allowed now');
  const sibling = path.join(path.dirname(dir), 'sibling');
  fs.mkdirSync(sibling);
  assert.equal(await decision(root, 'Write', { file_path: path.join(sibling, 'out.log'), content: 'x' }), 'deny', 'the grant does not cover a sibling');
  assert.equal(await decision(root, 'Read', { file_path: path.join(dir, 'out.log') }), 'deny', 'a write grant does not grant read access');
  const unrelated = path.join(sibling, 'printed.txt');
  const journal = value => ({ receipt: 'f'.repeat(64), toolName: 'Bash', reasonCode: 'PATH_OUTSIDE_SCOPE', target: { kind: 'command', value } });
  for (const value of [
    `echo ${quote(unrelated)} > ${quote(intended)}`,
    `echo ${quote(decoy)} > ${quote(intended)}`,
    `echo x > ${intended.replace(/([^A-Za-z0-9/_-])/g, '\\$1')}`,
  ]) {
    const found = allow.outsideCommandTarget(journal(value), raw, root);
    assert.deepEqual(found.target, { kind: 'path', value: intended, access: 'write', outside: true });
    assert.equal(found.command, value);
  }
  assert.deepEqual(allow.outsideCommandTarget(journal(`cat ${quote(intended)}`), raw, root).target,
    { kind: 'path', value: intended, access: 'read', outside: true });
  for (const value of [
    'cat $HOME/x', 'echo x > "$UNKNOWN/out.log"', "echo x > 'unterminated",
    `cat ${quote(dir)}/*`, 'echo x > "$(unknown)"',
    `echo x > ${quote(intended)} && echo x > ${quote(unrelated)}`,
    `cat ${quote(intended)} > ${quote(intended)}`,
    `cp ${quote(unrelated)} ${quote(intended)}`,
    `cd ${quote(dir)} && echo x > out.log`,
    `unknown ${quote(unrelated)} > ${quote(intended)}`,
  ]) {
    const original = journal(value);
    assert.equal(allow.outsideCommandTarget(original, raw, root), original, value);
  }
  // A command with no outside path the gate denies keeps the journal's command target: no narrow rule.
  const entry = { receipt: 'f'.repeat(64), toolName: 'Bash', reasonCode: 'PATH_OUTSIDE_SCOPE', target: { kind: 'command', value: 'cat $HOME/x' } };
  assert.equal(allow.outsideCommandTarget(entry, policyOf(root), root), entry);
});

test('the proposed policy is dry-run in a gate before anything is written: a grant rooted on a file would fail every call closed', async t => {
  const root = await project(t);
  const dir = outsideFolder(t);
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'n\n');
  const before = policyOf(root);
  const fileRooted = service.applyPolicyEdits(before, [{ op: 'add', pointer: '/dataAccess/readAllow', value: path.join(dir, 'notes.txt') }]);
  assert.equal(allow.gateFor(fileRooted, root, { enforce: false }).code, 'GATE_EXTERNAL_SCOPE_UNSUPPORTED');
  const folder = service.applyPolicyEdits(before, [{ op: 'add', pointer: '/dataAccess/readAllow', value: `${dir}/**` }]);
  assert.ok(allow.gateFor(folder, root, { enforce: false }).gate);
  // The folder disappears after the denial: the proposal is refused before the review, and nothing is written.
  const denied = await call(root, 'Read', { file_path: path.join(dir, 'notes.txt') });
  fs.rmSync(dir, { recursive: true, force: true });
  const bytes = digest(root);
  const gone = await runAllow(root, denied.receipt.hash);
  assert.equal(gone.code, 1);
  assert.equal(gone.shown, '', 'no review and no confirmation');
  assert.equal(digest(root), bytes);
});

test('a policy that is not the accepted one is refused before anything is written, also when it changes during the review', async t => {
  const root = await project(t);
  const denied = await call(root, 'Read', { file_path: path.join(root, 'src/app.js') });
  const file = path.join(root, '.secvelope', 'policy.json');
  const accepted = fs.readFileSync(file);
  // Changed outside Secvelope before allow runs.
  fs.writeFileSync(file, Buffer.concat([accepted, Buffer.from('\n')]));
  const changed = fs.readFileSync(file);
  const early = await runAllow(root, denied.receipt.hash);
  assert.equal(early.code, 1);
  assert.equal(early.result.error, 'POLICY_CHANGED_OUTSIDE_SECVELOPE');
  assert.equal(early.shown, '');
  assert.ok(fs.readFileSync(file).equals(changed), 'the unaccepted file is not rewritten');
  fs.writeFileSync(file, accepted);
  // Changed while the person reads the review: refused after the confirmation, before any write.
  const during = await runAllow(root, denied.receipt.hash, {}, person({ onType: () => fs.writeFileSync(file, Buffer.concat([accepted, Buffer.from(' ')])) }));
  assert.equal(during.code, 1);
  assert.equal(during.result.error, 'POLICY_CHANGED_OUTSIDE_SECVELOPE');
  assert.ok(during.shown.includes('proposal  add to dataAccess.readAllow: "src/app.js"'), 'the review was shown');
  assert.equal(fs.readFileSync(file, 'utf8'), `${accepted.toString('utf8')} `, 'allow wrote nothing');
  assert.equal(policyOf(root).dataAccess.readAllow.includes('src/app.js'), false);
});

// A tiny seeded generator, so a failing case can be replayed.
function prng(seed) { let x = seed >>> 0; return () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x / 4294967296; }; }
// The policy with every allow list open: only deny lists decide. Written here, apart from allow.cjs.
function openAllows(raw) {
  return { ...raw, mode: 'enforce', dataAccess: { ...raw.dataAccess, readAllow: ['**'], writeAllow: ['**'] },
    toolActions: { ...raw.toolActions, allowed: ['*'], bash: { ...raw.toolActions.bash, allow: ['*'] }, api: { ...(raw.toolActions.api || {}), allow: ['*'] } } };
}
function deniedBy(gate, toolName, toolInput) {
  try { return gate.evaluate({ decisionId: `prop-${crypto.randomUUID()}`, sessionId: 'prop', toolName, toolInput, occurredAt: new Date().toISOString() }).record.effectiveDecision === 'deny'; }
  catch (_) { return true; }
}
function canonical(root, relative) {
  const absolute = path.join(root, ...relative.split('/'));
  try { return path.relative(root, fs.realpathSync.native(absolute)).split(path.sep).join('/'); }
  catch (_) { try { return path.relative(root, path.join(fs.realpathSync.native(path.dirname(absolute)), path.basename(absolute))).split(path.sep).join('/'); } catch (__) { return relative; } }
}
function mutations(random, text, alphabet, count) {
  const out = new Set();
  while (out.size < count) {
    let value = text;
    for (let step = 0, steps = 1 + Math.floor(random() * 3); step < steps; step += 1) {
      const at = Math.floor(random() * (value.length + 1)), character = alphabet.charAt(Math.floor(random() * alphabet.length)), op = random();
      if (op < 0.3) value = `${value.slice(0, at)}${character}${value.slice(at)}`;
      else if (op < 0.5 && value.length > 1) value = `${value.slice(0, at)}${value.slice(at + 1)}`;
      else if (op < 0.75) value = `${value.slice(0, at)}${character}${value.slice(at + 1)}`;
      else value = Array.from(value, item => (random() < 0.3 ? (item === item.toUpperCase() ? item.toLowerCase() : item.toUpperCase()) : item)).join('');
    }
    out.add(value);
  }
  return [...out];
}

test('deny narrowing ships only behind an exactness property: whenever allow removes a deny entry, the deny lists then match exactly what they matched before minus the target', async t => {
  const root = await project(t, 'claude-code');
  const raw = policyOf(root);
  const random = prng(0x5eed);
  let accepted = 0, refused = 0;
  const cases = [];
  for (let index = 0; index < 24; index += 1) {
    // Path targets: digits-only names (case-invariant) and names with letters, existing and not.
    const digits = random() < 0.5, exists = random() < 0.5;
    const name = digits ? `${Math.floor(random() * 9000) + 1000}-${Math.floor(random() * 90) + 10}.${Math.floor(random() * 9)}` : `${['app', 'Notes', 'build', 'data'].at(index % 4)}${index}.${['js', 'txt', 'md'].at(index % 3)}`;
    if (exists) fs.writeFileSync(path.join(root, 'src', name), 'x');
    cases.push({ family: 'path', target: `src/${name}` });
  }
  for (let index = 0; index < 12; index += 1) {
    const digits = index % 2 === 0;
    cases.push({ family: 'bash', target: digits ? `sleep ${Math.floor(random() * 900) + 1}` : `make ${['deploy', 'Release', 'all'].at(index % 3)}${index}` });
  }
  for (let index = 0; index < 4; index += 1) cases.push({ family: 'tool', target: `mcp__srv${index}__tool_${index}` });
  for (const item of cases) {
    const listPointer = item.family === 'path' ? '/dataAccess/readDeny' : item.family === 'bash' ? '/toolActions/bash/deny' : '/toolActions/denied';
    const before = service.applyPolicyEdits(raw, [{ op: 'add', pointer: listPointer, value: item.target }]);
    const list = item.family === 'path' ? before.dataAccess.readDeny : item.family === 'bash' ? before.toolActions.bash.deny : before.toolActions.denied;
    const entry = { receipt: 'f'.repeat(64), toolName: item.family === 'path' ? 'Read' : item.family === 'bash' ? 'Bash' : item.target,
      reasonCode: item.family === 'path' ? 'PATH_READDENY' : item.family === 'bash' ? 'BASH_DENY' : 'TOOL_DENY', policyPointer: `${listPointer}/${list.indexOf(item.target)}`, pattern: item.target,
      target: item.family === 'path' ? { kind: 'path', access: 'read', value: item.target } : item.family === 'bash' ? { kind: 'command', value: item.target } : { kind: 'tool', value: item.target } };
    const verdict = allow.classify(entry);
    assert.equal(verdict.kind, 'deny', `${item.target} is narrowable by class`);
    const proposal = allow.propose(entry, verdict, before, { exact: false }, root);
    assert.ok(proposal.edits && proposal.narrowing, item.target);
    const after = service.applyPolicyEdits(before, proposal.edits);
    const check = allow.narrowingCheck(entry, verdict, before, after, root);
    if (!check.exact) { refused += 1; item.refused = check.offenders; continue; }
    accepted += 1;
    // The property, over an independent generated corpus around the target: no call other than this
    // target (any spelling the filesystem resolves to it) is denied before and not after, and none the
    // other way round.
    const beforeGate = createGate({ policy: loadPolicy(openAllows(before)), root }), afterGate = createGate({ policy: loadPolicy(openAllows(after)), root });
    if (item.family === 'path') {
      const corpus = [...mutations(random, item.target, 'aZ09._-', 150), `${item.target}/x`, `${item.target}.bak`, item.target.toUpperCase(), item.target.normalize('NFD')]
        .filter(value => value && !value.endsWith('/') && !value.startsWith('/') && !value.includes('//') && !value.split('/').includes('..'));
      for (const value of corpus) {
        const file = path.join(root, ...value.split('/'));
        const was = deniedBy(beforeGate, 'Read', { file_path: file }), now = deniedBy(afterGate, 'Read', { file_path: file });
        if (canonical(root, value) === item.target) continue;
        assert.equal(now, was, `${value} changed when ${item.target} was narrowed`);
        // The same, by the pattern alone (case-folded, as deny rules match).
        const folded = list => list.some(pattern => glob.globMatch(value, pattern) || glob.globMatch(value, pattern, { caseInsensitive: true }));
        assert.equal(folded(after.dataAccess.readDeny), folded(before.dataAccess.readDeny), `${value} by pattern`);
      }
      assert.equal(deniedBy(afterGate, 'Read', { file_path: path.join(root, ...item.target.split('/')) }), false);
    } else {
      const corpus = [...mutations(random, item.target, 'ax09 -', 120), `${item.target} x`, item.target.toUpperCase()];
      for (const value of corpus) {
        const was = deniedBy(beforeGate, 'Bash', { command: value }), now = deniedBy(afterGate, 'Bash', { command: value });
        const words = value.trim().split(/\s+/), same = words.length && [words.at(0).toLowerCase(), ...words.slice(1)].join(' ') === item.target;
        if (same) continue;
        assert.equal(now, was, `${JSON.stringify(value)} changed when ${item.target} was narrowed`);
      }
    }
  }
  // Narrowing does ship for exact cases (case-invariant names, existing files whose other spellings
  // resolve to the same file), and is refused where a deny rule matches more than the target.
  assert.ok(accepted >= 4, `accepted ${accepted}`);
  assert.ok(refused >= 4, `refused ${refused}`);
  assert.ok(cases.filter(item => item.family === 'tool').every(item => item.refused), 'tool denies match case-folded, so a lower-case name is never exact');
  // Command denies also see lower-cased arguments: a lower-case `make deploy1` also denies `make DEPLOY1`.
  // (A rule with an upper-case argument, `make Release5`, matches only itself and its command-name spellings.)
  const lowerMake = cases.filter(item => item.family === 'bash' && /^make [a-z0-9]+$/.test(item.target));
  assert.ok(lowerMake.length >= 2 && lowerMake.every(item => item.refused), 'command denies also see lower-cased arguments');

  // End to end: an exact narrowing is made after the review; a non-exact one becomes an exact-match
  // exception (W1.24, the OD-2 fallback) that lifts only this command line. The narrowed file's whole
  // path is case-invariant, so removing its rule is exact on a case-sensitive volume too. There a rule
  // for src/app.js is not: matched case-folded, it also covers SRC/app.js and src/APP.js, other paths.
  const exactTarget = '2026-10.1';
  fs.writeFileSync(path.join(root, ...exactTarget.split('/')), 'x');
  await editPolicy(root, policy => { policy.dataAccess.readDeny.push(exactTarget); policy.toolActions.bash.deny.push('make deploy'); return policy; });
  const read = await call(root, 'Read', { file_path: path.join(root, ...exactTarget.split('/')) });
  assert.equal(read.record.reasonCodes[0], 'PATH_READDENY');
  const narrowed = await runAllow(root, read.receipt.hash);
  assert.equal(narrowed.code, 0, narrowed.stderr);
  assert.deepEqual(narrowed.result.edits, [{ op: 'remove', pointer: '/dataAccess/readDeny', value: exactTarget }]);
  assert.equal(narrowed.result.exactness.exact, true);
  assert.match(narrowed.shown, /exact     removing it lifts \d+ of \d+ generated calls around the target, and only spellings of this call/);
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, ...exactTarget.split('/')) }), 'allow');
  const make = await call(root, 'Bash', { command: 'make deploy' });
  assert.equal(make.record.reasonCodes[0], 'BASH_DENY');
  const wide = await runAllow(root, make.receipt.hash);
  assert.equal(wide.code, 0, wide.stderr);
  assert.deepEqual(wide.result.edits, [{ op: 'add', pointer: '/toolActions/bash/exceptions', value: 'make deploy' }]);
  assert.equal(wide.result.exception, true);
  assert.match(wide.shown, /^proposal  add to toolActions\.bash\.exceptions: .*make deploy.* \(exactly this target, compared as written, case and all; nothing else is lifted, and secvelope run refuses a policy with exceptions\)$/m);
  assert.match(wide.shown, /^exact     an exact-match exception, not a rule removal: Removing .*make deploy.* is not an exact narrowing: it would also lift .*make DEPLOY/m);
  assert.ok(policyOf(root).toolActions.bash.deny.includes('make deploy'), 'the deny rule stays');
  assert.equal(await decision(root, 'Bash', { command: 'make deploy' }), 'allow');
  for (const command of ['make DEPLOY', 'make deploy && make deploy2', 'true && make deploy']) assert.equal(await decision(root, 'Bash', { command }), 'deny', command);
});

test('a wildcard deny gets an exact-match exception for the one path; a tool deny, which has none, is still refused', async t => {
  const root = await project(t, 'claude-code');
  fs.mkdirSync(path.join(root, 'build'));
  for (const name of ['out.txt', 'other.txt']) fs.writeFileSync(path.join(root, 'build', name), 'x');
  await editPolicy(root, policy => { policy.dataAccess.readDeny.push('build/**'); policy.toolActions.denied = [...(policy.toolActions.denied || []), 'mcp__srv__tool']; return policy; });
  const read = await call(root, 'Read', { file_path: path.join(root, 'build', 'out.txt') });
  assert.equal(read.record.reasonCodes[0], 'PATH_READDENY');
  const lifted = await runAllow(root, read.receipt.hash);
  assert.equal(lifted.code, 0, lifted.stderr);
  assert.deepEqual(lifted.result.edits, [{ op: 'add', pointer: '/dataAccess/readExceptions', value: 'build/out.txt' }]);
  assert.match(lifted.shown, /^exact     an exact-match exception, not a rule removal: the deny rule .*build\/\*\*.* covers more than this call/m);
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'build', 'out.txt') }), 'allow');
  // (A case variant of the existing file opens that same file on a case-insensitive volume: KNOWN-ISSUES ENT-11.)
  for (const name of ['other.txt', 'out.txt.bak', 'out.tx', 'new.txt']) assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'build', name) }), 'deny', name);
  // Tool denies match case-folded and have no exact-match exceptions: refused, nothing changes.
  const tool = await call(root, 'mcp__srv__tool', {});
  assert.equal(tool.record.reasonCodes[0], 'TOOL_DENY');
  const bytes = digest(root);
  const refused = await runAllow(root, tool.receipt.hash);
  assert.equal(refused.result.error, 'E_ALLOW_NOT_EXACT');
  assert.match(refused.result.message, /this kind of deny rule has no exact-match exceptions/);
  assert.equal(refused.shown, '');
  assert.equal(digest(root), bytes);
});

// The built-in hard set as the product plan lists it (brace forms written out), independent of allow.cjs.
const PLAN_HARD_MINIMUM = {
  path: ['.secvelope/**', '~/.secvelope/**', '**/.claude/settings*.json', '**/.claude/hooks/**', '**/.claude/helpers/**', '**/.claude/commands/**', '**/.claude/agents/**',
    '**/.claude/skills/**', '~/.claude.json', '~/.claude/settings*.json', '~/.claude/hooks/**', '~/.claude/commands/**', '~/.claude/agents/**', '~/.claude/skills/**',
    '.mcp.json', '**/.cursor/mcp.json', '**/.cursor/hooks.json', '**/.cursor/rules/**', '.git/config', '.git/hooks/**'],
  bash: ['secvelope *', '*/secvelope *', 'claude* --bare*', 'claude* --settings*', 'claude* --setting-sources*', 'claude* --safe-mode*', 'claude plugin*', 'claude mcp add*',
    'claude mcp add-json*', 'claude mcp remove*', 'security *', 'secret-tool*', 'osascript *', 'open -a Terminal*', 'open -a iTerm*', 'open *.command',
    'git config --global *', 'ps eww*', 'ps -E*'],
  tool: ['secvelope-profile__*'],
};
test('never-widen coverage: every deny entry of both templates and of the built-in hard set is classified as protected or narrowable', () => {
  const lists = policy => ({ path: [...policy.dataAccess.readDeny, ...policy.dataAccess.writeDeny, ...((policy.toolActions.edit || {}).denyPaths || [])],
    bash: policy.toolActions.bash.deny || [], api: (policy.toolActions.api || {}).deny || [], tool: policy.toolActions.denied || [] });
  let classified = 0;
  for (const template of [CLAUDE_CODE_TEMPLATE, OWASP_TEMPLATE]) {
    for (const [family, patterns] of Object.entries(lists(template))) {
      for (const pattern of patterns) {
        const verdict = allow.denyClass(family, pattern);
        assert.ok(verdict.kind === 'never' || verdict.kind === 'deny', `${family} ${pattern}`);
        // Every protection Secvelope ships is protected: allow never removes one.
        assert.equal(verdict.kind, 'never', `${family} ${pattern} is shipped`);
        classified += 1;
      }
    }
  }
  assert.ok(classified > 300, `${classified} template entries`);
  // Specific classes for the families that must never be widened, whatever the policy says.
  assert.equal(allow.denyClass('path', '**/.env').why, 'a secret-file rule');
  assert.equal(allow.denyClass('path', '**/*.pem').why, 'a secret-file rule');
  assert.match(allow.denyClass('path', '.secvelope/**').why, /^self-protection/);
  for (const [family, patterns] of Object.entries(PLAN_HARD_MINIMUM)) {
    for (const pattern of patterns) {
      const verdict = allow.denyClass(family, pattern);
      assert.equal(verdict.kind, 'never', `hard ${family} ${pattern}`);
      assert.match(verdict.why, family === 'tool' ? /Secvelope profile rule/ : /^self-protection/, `hard ${family} ${pattern}: ${verdict.why}`);
    }
  }
  for (const pattern of [...allow.HARD_MINIMUM.read, ...allow.HARD_MINIMUM.write]) assert.equal(allow.denyClass('path', pattern).kind, 'never', pattern);
  for (const pattern of allow.HARD_MINIMUM.bash) assert.equal(allow.denyClass('bash', pattern).kind, 'never', pattern);
  // A rule the user wrote, inside a hard family, is protected too; an ordinary one is narrowable.
  assert.equal(allow.denyClass('bash', 'security find-generic-password -s x').kind, 'never');
  assert.equal(allow.denyClass('path', 'docs/.cursor/rules/a.md').kind, 'never');
  assert.equal(allow.denyClass('path', 'build/output.log').kind, 'deny');
  assert.equal(allow.denyClass('bash', 'make deploy').kind, 'deny');
  assert.equal(allow.classify({ receipt: 'f'.repeat(64), toolName: 'Write', reasonCode: 'PATH_WRITEDENY', policyPointer: '/hard/builtin/3', pattern: null, target: null }).kind, 'never');
  assert.equal(allow.classify({ receipt: 'f'.repeat(64), toolName: 'secvelope-profile__postgres__write', reasonCode: 'UNKNOWN_TOOL_DENY', target: { kind: 'tool', value: 'secvelope-profile__postgres__write' } }).kind, 'never');
});

test('an expired rule is ignored when the gate loads, even when the policy file cannot be rewritten yet', async t => {
  const root = await project(t);
  const denied = await call(root, 'Read', { file_path: path.join(root, 'src/app.js') });
  const granted = await runAllow(root, denied.receipt.hash, { forDuration: '1h', now: () => Date.now() - 2 * 3600000 });
  assert.equal(granted.code, 0, granted.stderr);
  assert.ok(policyOf(root).dataAccess.readAllow.includes('src/app.js'), 'the file holds the rule');
  // Another command holds the policy lock: the file keeps the rule, but the gate decides without it.
  const lock = path.join(root, '.secvelope', 'policy.lock');
  fs.writeFileSync(lock, '{}\n', { mode: 0o600 });
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'src/app.js') }), 'deny');
  assert.ok(policyOf(root).dataAccess.readAllow.includes('src/app.js'), 'not rewritten while the lock is held');
  const loaded = await state.loadState(root);
  const ignored = await service.expireGrants(loaded, Date.now(), { rewrite: () => { const error = new Error('busy'); error.code = 'SECVELOPE_POLICY_LOCK_BUSY'; throw error; } });
  assert.equal(ignored.policy.dataAccess.readAllow.includes('src/app.js'), false);
  assert.equal(createGate({ policy: ignored.policy, root }).evaluate({ decisionId: 'expired-1', sessionId: 's', toolName: 'Read', toolInput: { file_path: path.join(root, 'src/app.js') }, occurredAt: new Date().toISOString() }).record.effectiveDecision, 'deny');
  // Once the lock is gone the next call removes the rule from the file and the grant from the list.
  fs.unlinkSync(lock);
  assert.equal(await decision(root, 'Read', { file_path: path.join(root, 'src/app.js') }), 'deny');
  assert.equal(policyOf(root).dataAccess.readAllow.includes('src/app.js'), false);
  assert.deepEqual(service.readGrants(path.join(root, '.secvelope')), []);
  assert.equal(state.policyChanged(await state.loadState(root)), false);
});

test('the strict renderer shows control and bidi characters as visible escapes, and an exact rule is refused for a glob or control target', async t => {
  assert.equal(renderSafe.renderSafe('a\u001b[2Jb'), 'a\\x1b[2Jb');
  assert.equal(renderSafe.renderSafe('x‮y\u0085z '), 'x\\u202ey\\x85z\\u2028');
  assert.equal(renderSafe.renderSafe('plain/path.js'), 'plain/path.js');
  assert.match(observeLib.clean('cat a\u001bb', 80), /\\x1b/);
  const review = human.policyReviewText({ policyPath: '/p/.secvelope/policy.json', sha256: 'b'.repeat(64), recordedSha256: 'a'.repeat(64), changes: [{ path: 'dataAccess.readAllow', added: ['a‮b.js'], removed: [] }] }, { cwd: '/p' });
  assert.ok(review.includes('\\u202e') && !review.includes('‮'), review);

  const root = await project(t);
  const esc = `echo '\u001b[2Jhi'`;
  const deniedEsc = await call(root, 'Bash', { command: esc });
  assert.equal(deniedEsc.record.effectiveDecision, 'deny');
  const who = person();
  assert.equal(await allow.runAllow({ project: root, receipt: deniedEsc.receipt.hash, env: CLEAN_ENV, io: who.io }), 1);
  const text = who.stderr.text();
  assert.ok(text.includes('\\x1b[2Jhi'), text);
  assert.equal(text.includes('\u001b'), false, 'no raw ESC reaches the terminal');
  assert.match(text, /control, bidirectional or line-break characters/);
  assert.equal(who.shown(), '');

  // Windows cannot create a literal star. Check the proposed path before it exists.
  if (process.platform !== 'win32') fs.writeFileSync(path.join(root, 'src', 'a*b.js'), 'x');
  const star = await call(root, 'Read', { file_path: path.join(root, 'src', 'a*b.js') });
  assert.equal(star.record.reasonCodes[0], 'PATH_NOT_ALLOWED');
  const refused = await runAllow(root, star.receipt.hash, { exact: true });
  assert.equal(refused.result.error, 'E_ALLOW_NO_NARROW_RULE');
  assert.match(refused.result.message, /glob character/);
  // A proposal that covers more than the call says so.
  const echo = await call(root, 'Bash', { command: 'echo hi' });
  const wider = await runAllow(root, echo.receipt.hash);
  assert.equal(wider.code, 0, wider.stderr);
  assert.ok(wider.shown.includes('proposal  add to toolActions.bash.allow: "echo hi *" (matches more than this call: the same command with more arguments)'), wider.shown);
});
