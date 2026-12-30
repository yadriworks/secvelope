// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { posixSh } = require('./posix-shell');
const { assertPrivatePath } = require('./private-path');
// First run: managed settings that only allow managed hooks make init refuse to claim protection; the
// first-block proof names its signed receipt and an offline verify line that passes; secvelope remove
// takes the hook off and stops the service, and --purge refuses without the typed folder name.
// Managed settings are always read from fixture channels injected at the library boundary
// (test/helpers/managed-fixture.cjs), never the system locations.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn, spawnSync, execFileSync } = require('node:child_process');
const managedSettings = require('../packages/cli/lib/managed-settings.cjs');
const receiptsLib = require('../packages/cli/lib/receipts.cjs');
const managedFixture = require('./helpers/managed-fixture.cjs');

const root = path.resolve(__dirname, '..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const MARKER = /# secvelope-managed:v\d+$/;
const HAS_PTY = spawnSync('python3', ['-c', 'import pty'], { stdio: 'ignore' }).status === 0;
const HUMAN_PRESENT = path.join(__dirname, 'helpers', 'human-present.cjs');
// Runs argv under a pseudo-terminal (stdin and stdout are a TTY), typing `answer` once `prompt` appears.
const PTY = `import os,pty,sys,select
pid,fd=pty.fork()
if pid==0:
    os.execv(sys.argv[1],sys.argv[1:])
answer=os.environ.get('PTY_ANSWER');prompt=os.environ.get('PTY_PROMPT','').encode()
buf=b''
while True:
    try:
        ready,_,_=select.select([fd],[],[],60)
        if not ready: break
        data=os.read(fd,4096)
    except OSError:
        break
    if not data: break
    buf+=data;sys.stdout.buffer.write(data);sys.stdout.flush()
    if answer is not None and prompt in buf:
        os.write(fd,answer.encode()+b'\\n');answer=None
_,status=os.waitpid(pid,0)
sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1)
`;

function spawnRun(command, args, { input = '', env = {}, cwd, timeoutMs = 60000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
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
// cleanup false: the caller removes the folder itself (after stopping its service: node runs after
// hooks in the order they were added, and a removed folder leaves its service running).
function tempDir(t, prefix, { cleanup = true } = {}) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  if (cleanup) t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
// A project with a .claude folder (so init wires the hook), and an empty managed-settings fixture folder.
// A new project starts in enforce; these tests check the enforce-mode first block and pass --mode enforce
// anyway, so they do not depend on the default (test/audit-default.test.js covers it).
// init wires three owned hook entries: PreToolUse, SessionStart and the Stop tally.
function fixture(t) {
  const project = tempDir(t, 'secvelope-first-run-', { cleanup: false });
  fs.mkdirSync(path.join(project, '.claude'));
  const sources = managedFixture.fixtureSources(tempDir(t, 'secvelope-managed-'));
  const managed = sources.dir;
  const env = managedFixture.preloadEnv(sources);
  const node = [...managedFixture.preloadArgs(), cli];
  const run = (args, options = {}) => spawnRun(process.execPath, [...node, ...args], { ...options, env: { ...env, ...(options.env || {}) } });
  // Under the pseudo-terminal the CLI runs with the test-only preload that stands in for a person
  // (test/helpers/human-present.cjs): remove loosens, and test/presence.test.js covers the real check.
  const runTty = (args, { answer, prompt, env: extra = {} } = {}) => spawnRun('python3', ['-c', PTY, process.execPath, '--require', HUMAN_PRESENT, ...node, ...args],
    { env: { ...env, ...extra, ...(answer !== undefined ? { PTY_ANSWER: answer, PTY_PROMPT: prompt || 'to continue: ' } : {}) } });
  t.after(async () => { await spawnRun(process.execPath, [cli, 'stop', '--project', project]).catch(() => {}); fs.rmSync(project, { recursive: true, force: true }); });
  return { project, managed, env, run, runTty };
}
function owned(project) {
  const file = path.join(project, '.claude', 'settings.local.json');
  if (!fs.existsSync(file)) return [];
  const hooks = JSON.parse(fs.readFileSync(file, 'utf8')).hooks || {};
  return Object.values(hooks).flat().flatMap(group => group.hooks || []).filter(hook => MARKER.test(hook.command));
}
function lastLine(text) { return text.trimEnd().split('\n').at(-1); }

test('managed-settings: reads only the fixture folder and names what blocks the project hook', t => {
  const dir = tempDir(t, 'secvelope-managed-unit-');
  const project = '/work/demo';
  assert.equal(managedSettings.managedDir({ platform: 'darwin' }), '/Library/Application Support/ClaudeCode');
  assert.equal(managedSettings.managedDir({ platform: 'linux' }), '/etc/claude-code');
  // No environment variable moves the location; fixtures arrive through `sources` only.
  assert.equal(managedSettings.managedDir({ platform: 'darwin', env: { SECVELOPE_MANAGED_SETTINGS_DIR: dir } }), '/Library/Application Support/ClaudeCode');
  const sources = { dir };

  let view = managedSettings.inspectManaged({ sources, project });
  assert.equal(view.blocksProjectHooks, false);
  assert.deepEqual(view.files, []);

  const file = path.join(dir, 'managed-settings.json');
  fs.writeFileSync(file, JSON.stringify({ allowManagedHooksOnly: true }));
  view = managedSettings.inspectManaged({ sources, project });
  assert.equal(view.blocksProjectHooks, true);
  assert.equal(view.reason, 'managed-hooks-only');
  assert.match(managedSettings.managedLine(view), /^x hook will not load: managed settings allow managed hooks only/);

  // The Secvelope hook for this project in the managed hooks loads: nothing is blocked.
  const snippet = JSON.parse(managedSettings.adminSnippet({ preToolUse: `node bin gate --agent claude --project '${project}' || exit 2 # secvelope-managed:v1`, sessionStart: 'x # secvelope-managed:v1' }));
  fs.writeFileSync(file, JSON.stringify({ allowManagedHooksOnly: true, ...snippet }));
  view = managedSettings.inspectManaged({ sources, project });
  assert.equal(view.secvelopeHook, true);
  assert.equal(view.blocksProjectHooks, false);
  assert.match(managedSettings.managedLine(view), /^ok managed settings allow managed hooks only, and the Secvelope hook is in them/);
  // ...but a hook for another project does not count.
  assert.equal(managedSettings.inspectManaged({ sources, project: '/work/other' }).blocksProjectHooks, true);

  // A drop-in file can set disableAllHooks; an unreadable file is reported, never read as "nothing set".
  fs.writeFileSync(file, '{not json');
  fs.mkdirSync(path.join(dir, 'managed-settings.d'));
  fs.writeFileSync(path.join(dir, 'managed-settings.d', '10-policy.json'), JSON.stringify({ disableAllHooks: true }));
  view = managedSettings.inspectManaged({ sources, project });
  assert.deepEqual(view.unreadable, [{ file, error: 'not valid JSON' }]);
  assert.equal(view.reason, 'managed-disable-all-hooks');
  assert.equal(view.blocksProjectHooks, true);
});

test('init refuses to claim protection under allowManagedHooksOnly and prints the admin snippet', async t => {
  const fx = fixture(t);
  fs.writeFileSync(path.join(fx.managed, 'managed-settings.json'), JSON.stringify({ allowManagedHooksOnly: true }));
  const result = await fx.run(['init', '--project', fx.project, '--mode', 'enforce']);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stdout, /^x hook will not load: managed settings allow managed hooks only$/m);
  assert.doesNotMatch(result.stdout, /first block|tier 1 requested/);
  assert.match(result.stdout, /tier 1 NOT loading/);
  assert.match(lastLine(result.stdout), /^next: ask an admin to add the entries above to .*managed-settings\.json, then run secvelope init again$/);
  // The snippet is the exact pair of entries secvelope hook claude wrote for this project.
  const lines = result.stdout.split('\n');
  const start = lines.findIndex(line => line.startsWith('  an admin adds these entries'));
  const end = lines.findIndex((line, index) => index > start && line === '    }');
  const snippet = JSON.parse(lines.slice(start + 1, end + 1).join('\n'));
  const installed = JSON.parse(fs.readFileSync(path.join(fx.project, '.claude', 'settings.local.json'), 'utf8')).hooks;
  assert.deepEqual(snippet.hooks.PreToolUse, installed.PreToolUse);
  assert.deepEqual(snippet.hooks.SessionStart, installed.SessionStart);

  const json = await fx.run(['init', '--project', fx.project, '--json']);
  assert.equal(json.code, 1);
  const report = JSON.parse(json.stdout);
  assert.equal(report.tier1, 'blocked-by-managed-settings');
  assert.equal(report.managedSettings.reason, 'managed-hooks-only');

  const status = await fx.run(['status', '--project', fx.project]);
  assert.match(status.stdout, /managed {5}x hook will not load: managed settings allow managed hooks only/);
  assert.match(lastLine(status.stdout), /^next: ask an admin to add the Secvelope hook to /);
  assert.equal(JSON.parse((await fx.run(['status', '--project', fx.project, '--json'])).stdout).managedSettings.blocksProjectHooks, true);
  // doctor reports it in its JSON, or, where the kernel runtime is missing, on stderr before that refusal.
  const doctor = await fx.run(['doctor', '--json']);
  if (doctor.code === 0) assert.equal(JSON.parse(doctor.stdout).claudeManagedSettings.allowManagedHooksOnly, true);
  else assert.match(doctor.stderr, /^x hook will not load: managed settings allow managed hooks only/m);

  // Once the admin adds the snippet, init claims protection again.
  fs.writeFileSync(path.join(fx.managed, 'managed-settings.json'), JSON.stringify({ allowManagedHooksOnly: true, ...snippet }));
  const after = await fx.run(['init', '--project', fx.project]);
  assert.equal(after.code, 0, after.stdout + after.stderr);
  assert.match(after.stdout, /^ok managed settings allow managed hooks only, and the Secvelope hook is in them/m);
  assert.match(after.stdout, /first block/);
});

test('init names the first block\'s signed receipt, and its verify line passes offline', async t => {
  const fx = fixture(t);
  const result = await fx.run(['init', '--project', fx.project, '--mode', 'enforce']);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  const receiptLine = /^ok receipt {5}([0-9a-f]{16}) signed for this decision/m.exec(result.stdout);
  assert.ok(receiptLine, result.stdout);
  // The receipt in the hook's own deny sentence is the same receipt.
  assert.match(result.stdout, new RegExp(`receipt ${receiptLine[1].slice(0, 8)}\\)`));
  const verifyLine = /^ {3}verify offline: (secvelope verify .*)$/m.exec(result.stdout);
  assert.ok(verifyLine, result.stdout);
  assert.match(verifyLine[1], /--expected-cut /);

  // Offline: the service is stopped first, then the printed command runs as a person would paste it.
  await fx.run(['stop', '--project', fx.project]);
  const command = verifyLine[1].replace(/^secvelope /, `'${process.execPath}' '${cli}' `);
  const verified = await spawnRun(posixSh, ['-c', command], { env: fx.env });
  assert.equal(verified.code, 0, verified.stdout + verified.stderr);
  // One line for a person on stderr; the report stays JSON on stdout.
  assert.match(verified.stderr, /^ok \d+ receipts verified offline with this project's key$/m);
  const report = JSON.parse(verified.stdout);
  assert.equal(report.valid, true);
  assert.equal(report.externalCutVerified, true);

  // findReceipt: a hash prefix finds the same signed decision; bad, unknown and ambiguous prefixes are refused.
  const found = await receiptsLib.findReceipt(receiptLine[1].slice(0, 8), { project: fx.project });
  assert.ok(found.id.startsWith(receiptLine[1]));
  assert.equal(found.decision.toolName, 'Read');
  assert.equal(found.decision.effectiveDecision, 'deny');
  await assert.rejects(receiptsLib.findReceipt('xyz', { project: fx.project }), { code: 'E_RECEIPT_ID' });
  // A 64-character id is a whole record hash; all zeros is not one.
  await assert.rejects(receiptsLib.findReceipt('0'.repeat(64), { project: fx.project }), { code: 'E_RECEIPT_NOT_FOUND' });
});

test('remove refuses without a person at a terminal and changes nothing', async t => {
  const fx = fixture(t);
  assert.equal((await fx.run(['init', '--project', fx.project, '--mode', 'enforce'])).code, 0);
  const result = await fx.run(['remove', '--project', fx.project]);
  assert.equal(result.code, 3);
  assert.match(result.stderr, /^x secvelope remove loosens the project's policy, so it runs only for a person typing at a terminal; /m);
  assert.match(lastLine(result.stderr), /^next: /);
  assert.equal(owned(fx.project).length, 3);
});

test('remove takes the hook off, stops the service and keeps the receipts', { skip: !HAS_PTY && 'python3 pty is not available' }, async t => {
  const fx = fixture(t);
  assert.equal((await fx.run(['init', '--project', fx.project, '--mode', 'enforce'])).code, 0);
  assert.equal(owned(fx.project).length, 3);
  // One denial from an agent session, so the denial journal and the session tally exist.
  const denied = await fx.run(['check', '--project', fx.project], { input: '{"tool":"read","path":".env"}' });
  assert.equal(denied.code, 2, denied.stdout + denied.stderr);
  assert.ok(fs.existsSync(path.join(fx.project, '.secvelope', 'reports', 'denials.json')), 'the journal holds the denial');
  const result = await fx.runTty(['remove', '--project', fx.project]);
  const text = result.stdout.replaceAll('\r', '');
  assert.equal(result.code, 0, text);
  assert.match(text, /^ok hooks {7}removed Secvelope's PreToolUse, SessionStart and Stop entries/m);
  assert.match(text, /^ok service {5}stopped$/m);
  assert.match(text, /^ok mcp {9}no MCP server is routed through the gateway here$/m);
  // The denial journal and the session tally go; the signed receipts stay.
  assert.match(text, /^ok journal {5}deleted denials\.json, tally\.json(, tally-shown\.json)? \(the denial journal and the session tally\); the signed receipts are kept$/m);
  for (const name of ['reports/denials.json', 'tally.json', 'tally-shown.json']) assert.equal(fs.existsSync(path.join(fx.project, '.secvelope', name)), false, name);
  assert.match(text, /^ok receipts {4}kept in \.secvelope\/store: \d+ signed decisions · verify offline: secvelope verify --project /m);
  assert.match(text, /^! left {8}\.secvelope\//m);
  assert.match(lastLine(text), /^next: restart any Claude Code session open in this project/);
  assert.deepEqual(owned(fx.project), []);
  const status = JSON.parse((await fx.run(['status', '--project', fx.project, '--json'])).stdout);
  assert.equal(status.service, 'stopped');
  assert.equal(status.agentHooks.wired, false);
});

test('remove --purge refuses without the typed folder name, and deletes .secvelope only after a verified archive', { skip: !HAS_PTY && 'python3 pty is not available' }, async t => {
  const fx = fixture(t);
  assert.equal((await fx.run(['init', '--project', fx.project, '--mode', 'enforce'])).code, 0);
  const refused = await fx.runTty(['remove', '--project', fx.project, '--purge'], { answer: 'not-the-name' });
  const refusedText = refused.stdout.replaceAll('\r', '');
  assert.equal(refused.code, 1, refusedText);
  assert.match(refusedText, /^x The folder name typed did not match this project, so nothing was removed or deleted\.$/m);
  assert.match(lastLine(refusedText), /^next: /);
  assert.ok(fs.existsSync(path.join(fx.project, '.secvelope', 'store')));
  assert.equal(owned(fx.project).length, 3);

  // The archive holds the signing key, so it goes to ~/.secvelope/archive, never into the project.
  // HOME is a fixture folder here, so the real home directory is never written.
  const home = tempDir(t, 'secvelope-home-');
  const purged = await fx.runTty(['remove', '--project', fx.project, '--purge'], { answer: path.basename(fx.project), env: { HOME: home } });
  const text = purged.stdout.replaceAll('\r', '');
  assert.equal(purged.code, 0, text);
  assert.equal(fs.existsSync(path.join(fx.project, '.secvelope')), false);
  assert.deepEqual(owned(fx.project), []);
  assert.deepEqual(fs.readdirSync(fx.project).filter(name => name.endsWith('.tar.gz')), [], 'no archive inside the project');
  const archiveDir = path.join(home, '.secvelope', 'archive');
  assertPrivatePath(archiveDir, 0o700);
  const label = path.basename(fx.project).replace(/[^A-Za-z0-9._-]+/g, '-');
  const archive = fs.readdirSync(archiveDir).find(name => name.startsWith(`${label}-`) && /-\d{8}T\d{6}Z\.tar\.gz$/.test(name));
  assert.ok(archive, text);
  const archivePath = path.join(archiveDir, archive);
  assertPrivatePath(archivePath, 0o600);
  assert.ok(text.includes(`ok archive     ${archivePath}: `), text);
  assert.match(text, /^ok archive {5}.*: \d+ signed decisions, verified before \.secvelope was deleted$/m);
  assert.match(text, /^! archive {5}it holds the receipt signing key .*kept outside the project/m);
  // The archive verifies offline as printed: the verify line runs as-is in a shell.
  const verifyLine = text.split('\n').find(line => line.startsWith('ok verify      ')).slice('ok verify      '.length);
  const shell = await spawnRun(posixSh, ['-c', verifyLine.replace(/secvelope verify/, `"${process.execPath}" "${cli}" verify`)], { env: fx.env });
  assert.equal(shell.code, 0, shell.stdout + shell.stderr);
  assert.equal(JSON.parse(shell.stdout).valid, true);
  const check = tempDir(t, 'secvelope-archive-');
  execFileSync(process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar', ['-xzf', archivePath, '-C', check]);
  const verified = await fx.run(['verify', '--project', check]);
  assert.equal(verified.code, 0, verified.stdout + verified.stderr);
  assert.equal(JSON.parse(verified.stdout).valid, true);
  assert.equal(fs.existsSync(path.join(check, '.secvelope', 'remote.json')), false);
  assert.equal(fs.existsSync(path.join(check, '.secvelope', 'service.log')), false);
});
