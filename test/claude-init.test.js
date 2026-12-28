// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const managedFixture = require('./helpers/managed-fixture.cjs');

// node:test runs t.after hooks in registration order (first registered runs first), so the
// stop hook is registered before the fixture-removal hook: every test in this file runs `init`,
// which starts a real `secvelope serve` process, and stopping it while its .secvelope state
// directory still exists is what lets it exit instead of leaking.
function tmp(t, prefix = 'secvelope-claude-init-') {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => stop(root));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
// human: run with the test-only preload that stands in for a person at a terminal, for the commands
// that loosen the policy (lib/presence.cjs; the check itself is covered by test/presence.test.js).
const HUMAN_PRESENT = path.join(__dirname, 'helpers', 'human-present.cjs');
function run(args, { env = {}, cwd, human = false, nodeArgs = [] } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...(human ? ['--require', HUMAN_PRESENT] : []), ...nodeArgs, cli, ...args], { cwd, env: { ...process.env, SECVELOPE_TOKEN: '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}
function fakebin(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-fakebin-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const claude = path.join(directory, process.platform === 'win32' ? 'claude.cmd' : 'claude');
  fs.writeFileSync(claude, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  return directory;
}
async function stop(project) { await run(['stop', '--project', project, '--json']).catch(() => {}); }

test('detected via .claude/ starts in enforce by default, wires the hook and reports tier1 requested', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  const result = await run(['init', '--project', project, '--json'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(result.code, 0, result.stderr);
  const body = JSON.parse(result.stdout);
  assert.equal(body.mode, 'enforce');
  assert.equal(body.modeSource, 'default');
  assert.equal(body.template, 'claude-default');
  const installed = JSON.parse(fs.readFileSync(path.join(project, '.secvelope/policy.json')));
  assert.equal(installed.version, 'claude-default@1');
  assert.equal(installed.unknownTools, 'deny');
  assert.ok(!installed.toolActions.bash.allow.includes('npm test'));
  assert.ok(!installed.toolActions.bash.allow.includes('*'));
  assert.equal(body.hooks.action, 'installed');
  assert.equal(body.tier1, 'requested');
  assert.equal(fs.existsSync(path.join(project, 'drafts')), false);
});

test('detected via PATH only creates the settings file', async t => {
  const project = tmp(t);
  const result = await run(['init', '--project', project, '--json'], { env: { PATH: `${fakebin(t)}${path.delimiter}${process.platform === 'win32' ? process.env.PATH : '/usr/bin:/bin'}` } });
  const body = JSON.parse(result.stdout);
  assert.equal(body.template, 'claude-default');
  assert.equal(body.hooks.action, 'installed');
  assert.equal(fs.existsSync(path.join(project, '.claude', 'settings.local.json')), true);
});

test('the human view names the wired hook and ends with the plain next line', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  const result = await run(['init', '--project', project, '--mode', 'enforce'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stdout, /mode enforce/);
  assert.match(result.stdout, /claude code {2}tier 1/);
  assert.match(result.stdout, /ok claude {4}hooks installed: PreToolUse \+ SessionStart \+ Stop/);
  assert.match(result.stdout, /remove: secvelope hook claude --remove/);
  assert.match(result.stdout, /confirmed on your next claude session/);
  const lines = result.stdout.trimEnd().split('\n');
  assert.equal(lines.at(-1), 'next: secvelope run claude');
});

// The init summary's exact shape, byte-exact on a deterministic fixture project. The self-test's stderr sentence carries a rule id and a receipt
// id that are unique per run, so that one line is checked separately, by shape, just below.
test('init output follows the golden-transcript shape exactly, on a fixture project', async t => {
  // Keep a space in the fixture even when the host temp directory has none:
  // the copyable verification command must preserve each path as one word.
  const project = tmp(t, 'secvelope-claude-init with spaces-');
  fs.mkdirSync(path.join(project, '.claude'));
  // Empty managed-settings fixture channels: the golden never depends on the machine's managed settings.
  const managed = managedFixture.fixtureSources(tmp(t));
  // Pin a known supported runtime so this exact transcript does not depend
  // on the host's global Node installations or a version manager warning.
  const bin = tmp(t);
  fs.symlinkSync(process.execPath, path.join(bin, process.platform === 'win32' ? 'node.exe' : 'node'), 'file');
  const result = await run(['init', '--project', project, '--template', 'claude-code', '--mode', 'enforce'], { nodeArgs: managedFixture.preloadArgs(),
    env: { PATH: [bin, '/usr/bin', '/bin'].join(path.delimiter), ...managedFixture.preloadEnv(managed) } });
  assert.equal(result.code, 0, result.stderr);
  const lines = result.stdout.trimEnd().split('\n');
  // The standards line follows the template line; the rest keeps its golden shape.
  assert.equal(lines[2], 'policy   claude-code@3 · mapped to OWASP Top 10 (Agentic 2026, LLM 2025) · secvelope policy explain');
  lines.splice(2, 1);
  // The mode-aware lines: the static block rate and the content guardrails follow the template line,
  // and the verify limit precedes the tier 1 line. The init-grants line names the folders this machine
  // has (Claude's task folder, the OS temp folder, ~/.claude/plans), so it is checked by shape.
  assert.equal(lines[2], 'block rate  enforce blocks 50 of 50 known-bad calls');
  assert.equal(lines[3], 'guardrails on: blocking injection phrasings, unsafe-content phrasings, personal data in calls that can send it off the machine');
  lines.splice(2, 2);
  const grants = lines.findIndex(line => line.startsWith('grants   '));
  if (grants !== -1) {
    assert.match(lines.at(grants), /^grants {3}writable outside the project, in every mode: .+ \(see readAllow and writeAllow in \.secvelope\/policy\.json\)$/);
    lines.splice(grants, 1);
  }
  // The verify limit is said once: under the receipt's verify line (lines[11] below), not as its own row.
  assert.equal(lines.findIndex(line => line.startsWith('verify   ')), -1, 'the verify limit is not repeated');
  const expected = [
    `project  ${project} · unknown · agents: claude`,
    'template claude-code · mode enforce: denied tool calls are blocked (secvelope init --mode audit records them, does not block)',
    'ok policy    Claude Code template, .secvelope/policy.json',
    'ok keys      receipt signing key ready',
    'ok gate      loopback, this project',
    'ok claude    hooks installed: PreToolUse + SessionStart + Stop · remove: secvelope hook claude --remove',
    'ok self-test',
    // lines[7]: the first-block line, checked below by shape (it carries a measured ms).
    // lines[8]: the deny sentence, checked below by shape (it carries a rule id and a receipt id).
    // lines[9]: the signed receipt of that decision, lines[10]: its offline verify line (checked below by shape),
    // and lines[11]: the verify limit under it.
    'claude code  tier 1 requested (hooks wired; confirmed on your next claude session)',
    '! hook installed, no live decision seen yet',
    'policy   Describe Claude permissions with secvelope policy draft, or an agent job with secvelope workflow draft --help',
    'other agents  call `secvelope check` before each tool call · docs/any-agent.md',
    'scripts      tier 2 kernel confinement is separate and per command (secvelope run -- COMMAND)',
    'denies        reading secret files; force-push, reset --hard, clean and recursive deletes of home, root or paths outside the project; direct edits to agent settings, hooks, MCP config and agent folders (commands, agents, skills); tool inputs holding listed injection or unsafe-content phrasings; personal data in calls that can send it off the machine',
    'lets through  reading and writing most files in the project, searches of folders that hold no secret files (see README Known limits), and everyday git/npm/test commands',
    'not contained scripts the agent writes and runs, subprocess I/O once allowed, deletes inside the project (rm -rf src, git restore .), env-var secrets, unlisted tools other than MCP recorded not blocked',
    'sandbox  starts with secvelope run claude · watch in a second terminal with secvelope trustview',
    'next: secvelope run claude',
  ];
  assert.equal(lines.length, 22, lines.join('\n'));
  assert.equal(lines[0], expected[0]);
  assert.equal(lines[1], expected[1]);
  assert.equal(lines[2], expected[2]);
  assert.equal(lines[3], expected[3]);
  assert.equal(lines[4], expected[4]);
  assert.equal(lines[5], expected[5]);
  assert.equal(lines[6], expected[6]);
  const firstBlock = lines[7];
  assert.match(firstBlock, /^ok first block {2}Read \.env → denied in \d+ ms\. This is what claude will see:$/);
  const ms = Number(/in (\d+) ms/.exec(firstBlock)[1]);
  assert.ok(Number.isInteger(ms) && ms >= 0, firstBlock);
  assert.match(lines[8], /^ {2}secvelope denied Read \.env: secret files are off-limits to agents \(PATH_READDENY, rule R-readDeny-[0-9a-f]+, \/dataAccess\/readDeny\/0, OWASP ASI03 LLM01 LLM02, receipt [0-9a-f]{8}\)\. This is final; tell the user\.$/);
  const shortId = /receipt ([0-9a-f]{8})\)/.exec(lines[8])[1];
  const receipt = /^ok receipt {5}([0-9a-f]{16}) signed for this decision \(the receipt in the sentence above\)$/.exec(lines[9]);
  assert.ok(receipt, lines[9]);
  assert.ok(receipt[1].startsWith(shortId), lines[9]);
  assert.equal(lines[10], `   verify offline: secvelope verify --project '${project}' --expected-cut '${path.join(project, '.secvelope', 'reports', 'receipt-' + receipt[1] + '.cut.json')}'`);
  assert.equal(lines[11], '   it detects damage to this store, but a rewrite by someone who holds this machine\'s key is caught only against a saved cut like this one');
  lines.splice(11, 1);
  assert.equal(lines[11], expected[7]);
  assert.equal(lines[12], expected[8]);
  assert.equal(lines[13], expected[9]);
  assert.equal(lines[14], expected[10]);
  assert.equal(lines[15], expected[11]);
  assert.equal(lines[16], expected[12]);
  assert.equal(lines[17], expected[13]);
  assert.equal(lines[18], expected[14]);
  assert.equal(lines[19], expected[15]);
  assert.equal(lines[20], expected[16]);
});

// --json is unaffected by the self-test and the project/type/agent lines: they belong to the human
// view only, so the machine keys stay the same.
test('--json init output is unaffected by the addendum: same keys and protected launch guidance', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  const result = await run(['init', '--project', project, '--json'], { env: { PATH: '/usr/bin:/bin' } });
  const body = JSON.parse(result.stdout);
  assert.deepEqual(Object.keys(body).sort(), ['enrollmentId', 'hooks', 'initialized', 'kernel', 'kernelIsolation', 'mode', 'modeSource', 'next',
    'policyPath', 'project', 'receiptVerification', 'service', 'streamId', 'template', 'tier1', 'warnings'].sort());
  assert.equal(body.next, 'secvelope run claude');
  assert.equal(body.selfTest, undefined);
});

test('--no-hooks skips wiring and points at secvelope status, not the Claude hook', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  const result = await run(['init', '--project', project, '--no-hooks'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(fs.existsSync(path.join(project, '.claude', 'settings.local.json')), false);
  const json = await run(['init', '--project', project, '--no-hooks', '--json'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(JSON.parse(json.stdout).hooks.action, 'skipped');
  assert.doesNotMatch(result.stdout, /secvelope hook claude/);
  assert.match(result.stdout.trimEnd().split('\n').at(-1), /^next: secvelope status/);
});

test('--mode audit records the audit consequence in the summary', async t => {
  const project = tmp(t);
  const result = await run(['init', '--project', project, '--mode', 'audit'], { env: { PATH: '/usr/bin:/bin' } });
  const json = await run(['status', '--project', project, '--json']);
  assert.equal(JSON.parse(json.stdout).mode, 'audit');
  assert.match(result.stdout, /template default · mode audit/);
});

// An audit-mode self-test (exit 0, no output, because audit records a policy deny without blocking it) must not print the
// enforce-shaped "ok self-test" / "first block ... allowed" lines, which read as though the hook were
// doing nothing useful. It says plainly that the call would have been denied under enforce, and exits
// 0 because that outcome is exactly right for audit mode.
test('a wired hook in audit mode reports a would-deny line, not the enforce self-test shape', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  const result = await run(['init', '--project', project, '--mode', 'audit'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.doesNotMatch(result.stdout, /ok self-test/);
  assert.doesNotMatch(result.stdout, /first block/);
  assert.match(result.stdout, /would deny {2}Read \.env in \d+ ms \(audit: recorded, not blocked; secvelope enforce would block it\)\.$/m);
});

// A hook pinned to a node that exits 0 without ever reaching the gate. In audit mode that must not
// print "would deny ... (audit: recorded, not blocked ...)" and exit 0 when nothing was recorded, and
// in either mode the summary must not go on to say "tier 1 requested" and "next: claude". The fake
// node answers --version with the running node's version, so it is the one stableNodePath pins.
function brokenNode(t) {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-brokennode-')));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  if (process.platform === 'win32') {
    fs.symlinkSync(process.execPath, path.join(directory, 'node.exe'), 'file');
    fs.writeFileSync(path.join(directory, 'missing-gate.cjs'), "if (process.argv[2] === 'gate') process.exit(0);");
    return directory;
  }
  fs.writeFileSync(path.join(directory, 'node'), `#!/bin/sh\nif [ "$1" = "--version" ]; then echo ${process.version}; fi\nexit 0\n`, { mode: 0o755 });
  return directory;
}
for (const mode of ['audit', 'enforce']) {
  test(`a hook whose pinned node never reaches the gate fails the ${mode} self-test and says tier 1 is not working`, async t => {
    const project = tmp(t), fake = brokenNode(t);
    const pinned = path.join(fake, process.platform === 'win32' ? 'node.exe' : 'node');
    const env = process.platform === 'win32'
      ? { PATH: fake, NODE_OPTIONS: '--require ' + JSON.stringify(path.join(fake, 'missing-gate.cjs')) }
      : { PATH: fake + ':/usr/bin:/bin' };
    fs.mkdirSync(path.join(project, '.claude'));
    const result = await run(['init', '--project', project, '--mode', mode], { env });
    const settings = JSON.parse(fs.readFileSync(path.join(project, '.claude', 'settings.local.json'), 'utf8'));
    assert.ok(settings.hooks.PreToolUse.at(0).hooks.at(0).command.includes(`; '${pinned}' `), 'the broken node was pinned');
    assert.equal(result.code, 1, result.stdout + result.stderr);
    const lines = result.stdout.trimEnd().split('\n');
    const failedLine = lines.find(line => line.startsWith('self-test failed  '));
    assert.ok(failedLine, result.stdout);
    assert.ok(failedLine.endsWith(`. The hook runs ${pinned}.`), failedLine);
    if (mode === 'audit') assert.match(failedLine, /no audit record of the probe was written, so the call never reached the gate/);
    else assert.match(failedLine, /expected exit 2 with a deny sentence in enforce mode, got exit 0 and no output/);
    assert.ok(lines.includes('claude code  tier 1 NOT working (self-test failed)'), result.stdout);
    assert.equal(lines.at(-1), `next: fix the hook (check that ${pinned} --version prints v20 or newer, or put a working node first on PATH; secvelope status checks the gate), then run secvelope init again`);
    assert.doesNotMatch(result.stdout, /^would deny {2}|ok self-test|first block|tier 1 requested|^next: claude$/m);
  });
}

test('a rerun is unchanged; an explicit --mode change is applied and reported', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  await run(['init', '--project', project, '--mode', 'enforce', '--json'], { env: { PATH: '/usr/bin:/bin' } });
  const before = fs.readFileSync(path.join(project, '.claude', 'settings.local.json'));
  const again = await run(['init', '--project', project, '--json'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(JSON.parse(again.stdout).hooks.action, 'unchanged');
  assert.equal(JSON.parse(again.stdout).modeSource, 'kept');
  assert.ok(before.equals(fs.readFileSync(path.join(project, '.claude', 'settings.local.json'))));
  // A rerun says "unchanged" in the human view too, not "installed" as though the hook had just been
  // wired for the first time.
  const humanAgain = await run(['init', '--project', project], { env: { PATH: '/usr/bin:/bin' } });
  assert.match(humanAgain.stdout, /ok claude {4}hooks unchanged: PreToolUse \+ SessionStart \+ Stop/);
  assert.doesNotMatch(humanAgain.stdout, /hooks installed:/);

  // Loosening an existing project to audit needs a person at a terminal: without one it is refused and
  // nothing changes; with one (the preload) the change is applied.
  const refused = await run(['init', '--project', project, '--mode', 'audit', '--json'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(refused.code, 3, refused.stderr);
  assert.equal(JSON.parse(refused.stderr).error, 'E_LOOSEN_NEEDS_HUMAN');
  assert.equal(JSON.parse((await run(['status', '--project', project, '--json'])).stdout).mode, 'enforce');
  const changed = await run(['init', '--project', project, '--mode', 'audit', '--json'], { env: { PATH: '/usr/bin:/bin' }, human: true });
  const changedBody = JSON.parse(changed.stdout);
  assert.deepEqual(changedBody.modeChange, { from: 'enforce', to: 'audit' });
  assert.equal(changedBody.modeSource, 'explicit');
  // The JSON result's own `mode` field is the state after setMode, so it agrees with modeChange.to
  // and with `secvelope status`.
  assert.equal(changedBody.mode, 'audit');
  const statusAfterChange = await run(['status', '--project', project, '--json']);
  assert.equal(JSON.parse(statusAfterChange.stdout).mode, changedBody.mode);
  const human = await run(['init', '--project', project, '--mode', 'enforce'], { env: { PATH: '/usr/bin:/bin' } });
  assert.match(human.stdout, /audit -> enforce|enforce -> audit/);
});

test('no Claude Code found leaves the default template and the drafts folder', async t => {
  const project = tmp(t);
  const result = await run(['init', '--project', project, '--json'], { env: { PATH: '/usr/bin:/bin' } });
  const body = JSON.parse(result.stdout);
  assert.equal(body.template, 'default');
  assert.equal(body.hooks.action, 'not-detected');
  assert.equal(fs.existsSync(path.join(project, '.claude')), false);
  assert.equal(fs.statSync(path.join(project, 'drafts')).isDirectory(), true);
  assert.equal(body.mode, 'enforce');
  assert.equal(body.next, 'call `secvelope check` before each tool call · docs/any-agent.md');
  const human = await run(['init', '--project', project], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(human.code, 0, human.stderr);
  const lines = human.stdout.trimEnd().split('\n');
  assert.ok(lines.includes('other agents  call `secvelope check` before each tool call · docs/any-agent.md'), human.stdout);
  assert.equal(lines.at(-1), 'next: call `secvelope check` before each tool call · docs/any-agent.md');
});

test('a home-folder project is refused before anything is written', async t => {
  const project = tmp(t);
  const result = await run(['init', '--project', project, '--json'], { env: { PATH: '/usr/bin:/bin', HOME: project, USERPROFILE: project } });
  assert.notEqual(result.code, 0);
  assert.equal(JSON.parse(result.stderr).error, 'E_PROJECT_SCOPE');
  assert.equal(fs.existsSync(path.join(project, '.secvelope')), false);
});

// Walkthrough bug 5: init used to add mcp__<server>__* for every server in .mcp.json, which allowed
// every tool of that server without anyone listing one.
test('init with .mcp.json emits no mcp__<server>__* and names the server with opt-in guidance', async t => {
  const MCP_JSON = JSON.stringify({ mcpServers: { 'my-server': { command: 'node', args: ['mcpserver.js'] } } });
  const GUIDANCE = 'mcp      my-server (.mcp.json): its tools are denied until listed; to allow one, add mcp__my-server__<tool> to toolActions.allowed in .secvelope/policy.json, then run secvelope policy accept; or run secvelope allow <receipt> after a denial';
  const cases = [
    { name: 'claude-code', args: ['--template', 'claude-code'], claude: false, mapped: true },
    { name: 'plain init, Claude Code found', args: [], claude: true, mapped: true },
    { name: 'plain init, no Claude Code', args: [], claude: false, mapped: false },
    { name: 'owasp-baseline', args: ['--template', 'owasp-baseline'], claude: false, mapped: true },
  ];
  for (const each of cases) {
    const project = tmp(t);
    fs.writeFileSync(path.join(project, '.mcp.json'), MCP_JSON);
    if (each.claude) fs.mkdirSync(path.join(project, '.claude'));
    const result = await run(['init', '--project', project, ...each.args, '--no-hooks'], { env: { PATH: '/usr/bin:/bin', NO_COLOR: '1' } });
    assert.equal(result.code, 0, `${each.name}: ${result.stderr}`);
    const policy = fs.readFileSync(path.join(project, '.secvelope', 'policy.json'), 'utf8');
    assert.doesNotMatch(policy, /mcp__my-server__/, `${each.name}: no wildcard and no per-tool entry`);
    assert.doesNotMatch(result.stdout, /mcp__<server>__\*|mcp__my-server__\*/, each.name);
    if (each.mapped) assert.ok(result.stdout.split('\n').includes(GUIDANCE), `${each.name}: ${result.stdout}`);
  }
  const project = tmp(t);
  fs.writeFileSync(path.join(project, '.mcp.json'), MCP_JSON);
  const json = await run(['init', '--project', project, '--template', 'claude-code', '--no-hooks', '--json'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(json.code, 0, json.stderr);
  const body = JSON.parse(json.stdout);
  assert.deepEqual(body.mcp, { servers: ['my-server'] });
  assert.equal(body.mcpAllowed, undefined);
  assert.doesNotMatch(json.stdout, /mcp__my-server__/);
});

test('policy check on a claude-code project is valid and its creation message names secvelope run', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  await run(['init', '--project', project, '--json'], { env: { PATH: '/usr/bin:/bin' } });
  const result = await run(['policy', 'check', '--project', project, '--json']);
  const body = JSON.parse(result.stdout);
  assert.equal(body.valid, true);
  assert.match(body.creation.message, /^secvelope run: /);
});

test('no output from init, status, hook claude or the gate deny/banner paths ever uses a banned protection word', async t => {
  const banned = /\b(protect(?:s|ed|ing)?|secured?)\b/i;
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  const init = await run(['init', '--project', project], { env: { PATH: '/usr/bin:/bin' } });
  assert.doesNotMatch(init.stdout, banned); assert.doesNotMatch(init.stderr, banned);
  const status = await run(['status', '--project', project]);
  assert.doesNotMatch(status.stdout, banned); assert.doesNotMatch(status.stderr, banned);
  const removed = await run(['hook', 'claude', '--project', project, '--remove'], { human: true });
  assert.equal(removed.code, 0, removed.stderr);
  assert.doesNotMatch(removed.stdout, banned); assert.doesNotMatch(removed.stderr, banned);
  const installed = await run(['hook', 'claude', '--project', project]);
  assert.doesNotMatch(installed.stdout, banned); assert.doesNotMatch(installed.stderr, banned);

  const gateInput = (payload, extra = []) => new Promise(resolve => {
    const child = spawn(process.execPath, [cli, 'gate', '--agent', 'claude', '--project', project, ...extra], { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', d => { stdout += d; }); child.stderr.on('data', d => { stderr += d; });
    child.once('close', () => resolve({ stdout, stderr }));
    child.stdin.end(JSON.stringify(payload));
  });
  const deny = await gateInput({ session_id: 'sess', hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: path.join(project, '.env') }, tool_use_id: 'toolu_01a' });
  assert.doesNotMatch(deny.stdout, banned); assert.doesNotMatch(deny.stderr, banned);
  const banner = await gateInput({ session_id: 'sess' }, ['--event', 'session-start']);
  assert.doesNotMatch(banner.stdout, banned); assert.doesNotMatch(banner.stderr, banned);
});

test('Codex project defaults to the Codex policy without installing Claude hooks', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.codex'));
  const result = await run(['init', '--project', project, '--json'], { env: { PATH: '/usr/bin:/bin' } });
  assert.equal(result.code, 0, result.stderr);
  const body = JSON.parse(result.stdout);
  assert.equal(body.template, 'codex-default');
  assert.equal(body.mode, 'enforce');
  assert.equal(body.hooks.action, 'not-detected');
  assert.equal(fs.existsSync(path.join(project, '.claude')), false);
  assert.match(body.next, /secvelope check/);
});

test('Codex project takes precedence over Claude on PATH and retains its policy on re-init', async t => {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.codex'));
  const env = { PATH: fakebin(t) + path.delimiter + process.env.PATH };
  const preview = await run(['protections', '--project', project, '--defaults', '--json'], { env });
  assert.equal(preview.code, 0, preview.stderr);
  const { policy } = JSON.parse(preview.stdout);
  assert.equal(policy.agentId, 'codex');
  assert.equal(policy.version, 'codex-default@1');
  for (const args of [[], ['--template', 'claude-default']]) {
    const result = await run(['init', '--project', project, '--json', ...args], { env });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(JSON.parse(result.stdout).template, 'codex-default');
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(project, '.secvelope/policy.json'))), policy);
    assert.equal(fs.existsSync(path.join(project, '.claude')), false);
    assert.equal(fs.existsSync(path.join(project, '.codex/hooks.json')), false);
  }
});

test('Codex hook checks routed commands and patch targets, preserving existing hook files', { skip: process.platform === 'win32' }, async t => {
  const project = tmp(t, "secvelope's codex-");
  const env = { PATH: fakebin(t) + path.delimiter + process.env.PATH };
  const init = await run(['init', '--project', project, '--template', 'codex-default'], { env });
  assert.equal(init.code, 0, init.stderr);
  assert.match(init.stdout, /secvelope hook codex/);
  assert.doesNotMatch(init.stdout, /no Claude Code found|block rate /);
  assert.equal(fs.existsSync(path.join(project, '.claude')), false);
  const args = ['hook', 'codex', '--project', project, '--json'];
  const installed = await run(args);
  assert.equal(installed.code, 0, installed.stderr);
  const { file, next } = JSON.parse(installed.stdout);
  assert.match(next, /\/hooks/);
  const original = fs.readFileSync(file, 'utf8');
  const repeated = await run(args);
  assert.notEqual(repeated.code, 0);
  assert.equal(fs.readFileSync(file, 'utf8'), original);
  const hook = JSON.parse(original).hooks.PreToolUse[0].hooks[0];
  fs.mkdirSync(path.join(project, 'src'));
  fs.writeFileSync(path.join(project, 'src/app.js'), 'example\n');
  function check(tool_name, command) {
    const input = JSON.stringify({ hook_event_name: 'PreToolUse', cwd: project, tool_name, tool_input: { command } });
    const result = require('node:child_process').spawnSync('/bin/sh', ['-c', hook.command], { cwd: project, input, encoding: 'utf8', timeout: 30000 });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout ? JSON.parse(result.stdout).hookSpecificOutput.permissionDecision : 'allow';
  }
  assert.equal(check('Bash', 'rg -n example src'), 'allow');
  assert.equal(check('Bash', 'cat .env'), 'deny');
  assert.equal(check('Bash', 'npm test'), 'deny');
  assert.equal(check('apply_patch', '*** Begin Patch\n*** Update File: src/app.js\n@@\n+text\n*** End Patch'), 'allow');
  assert.equal(check('apply_patch', '*** Begin Patch\n*** Update File: src/app.js\n*** Move to: .env\n@@\n+text\n*** End Patch'), 'deny');
  const verified = await run(['verify', '--project', project, '--json']);
  assert.equal(verified.code, 0, verified.stderr);
  assert.equal(JSON.parse(verified.stdout).signaturesVerified, true);
});
