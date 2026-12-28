// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Decision classes, the per-session tally and the Stop line (packages/cli/lib/decision-class.cjs).
// - Every reason code core can put first on a record is listed as advisory, refusal or rule: a new
//   code fails here until it is classified.
// - The five session payloads of the scripted journey go through the installed hook command; the
//   first Stop prints the class line, the second prints nothing, and the counts equal those of
//   `secvelope observe <session> --json` and of .secvelope/tally.json.
// - MCP gateway receipts count once per call; the init summary is mode-aware; Stop p95 stays within
//   300 ms (Node start included) with 10,000 receipts in the store.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const core = require('../../packages/core/index.js');
const decisionClass = require('../../packages/cli/lib/decision-class.cjs');
const human = require('../../packages/cli/lib/human.cjs');
const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
const state = require('../../packages/cli/lib/state.cjs');
const { ownedSigner, ownedLine } = require('../receipts/storage-fixtures.js');

const REPO = path.resolve(__dirname, '..', '..');
const cli = path.join(REPO, 'packages', 'cli', 'bin', 'secvelope.cjs');
const GATE_DIR = path.join(REPO, 'packages', 'core', 'src', 'gate');

function run(args, { env = {}, input = '' } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 120000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}
// The installed hook command, run the way Claude Code runs it: through sh, payload on stdin.
function runHook(command, payload, project) {
  return new Promise((resolve, reject) => {
    const started = process.hrtime.bigint();
    const child = spawn(require('../posix-shell').posixSh, ['-c', command], { env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', CLAUDE_PROJECT_DIR: project }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('HOOK_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr, ms: Number(process.hrtime.bigint() - started) / 1e6 }); });
    child.stdin.on('error', () => {});
    child.stdin.end(JSON.stringify(payload));
  });
}
function tmp(t, prefix) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  // One hook, in this order: node runs after hooks in the order they were added, and a removed
  // folder leaves its service running.
  t.after(async () => { await run(['stop', '--project', root, '--json']).catch(() => {}); fs.rmSync(root, { recursive: true, force: true }); });
  return root;
}
const PATH_ONLY = { PATH: '/usr/bin:/bin' };
function hookCommands(project) {
  const settings = JSON.parse(fs.readFileSync(path.join(project, '.claude', 'settings.local.json'), 'utf8'));
  return { pre: settings.hooks.PreToolUse.at(0).hooks.at(0).command, stop: settings.hooks.Stop.at(0).hooks.at(0).command };
}
async function decisions(project) {
  const loaded = await state.loadState(project);
  return (await require('../../packages/cli/lib/runs.cjs').readGateDecisions(loaded)).records;
}
function lineFor(counts) {
  return `secvelope · this session: ${counts.allowed} allowed · ${counts.wouldDeny} would deny in enforce · ${counts.ranUnchecked} ran unchecked · ${counts.blocked} blocked · next: secvelope enforce`;
}

// ------------------------------------------------------------------ classifier

// Code-shaped string literals in the gate sources that are not reason codes: environment variable
// names the bash analysis reads, the agent-state allow rules (provenance on an allow, never a
// deny), and the configuration errors createGate throws.
const NOT_REASON_CODES = new Set(['APP_ENV', 'CGO_ENABLED', 'DJANGO_SETTINGS_MODULE', 'FORCE_COLOR', 'JAVA_TOOL_OPTIONS', 'LC_ALL', 'LC_CTYPE', 'LC_MESSAGES',
  'LOG_LEVEL', 'NEXT_TELEMETRY_DISABLED', 'NODE_ENV', 'NO_COLOR', 'PROMPT_COMMAND', 'RAILS_ENV', 'RUSTC_WRAPPER', 'RUST_BACKTRACE', 'RUST_LOG',
  'AGENT_STATE_MULTIPLE', 'AGENT_STATE_PLANS', 'AGENT_STATE_SCRATCHPAD', 'AGENT_STATE_TASKS', 'AGENT_STATE_TOOL_RESULTS',
  'GATE_CONFIG_INVALID', 'GATE_POLICY_INVALID', 'GATE_ROOT_INVALID', 'SECVELOPE_KERNEL_TEST']);
const CODE_LITERAL = /'([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)'/g;
// What the classifier test checks, as a function of the gate sources, so the test can also show it
// fails on a source that adds a code.
function unlistedCodes(sources) {
  const listed = new Set([...decisionClass.ADVISORY_CODES, ...decisionClass.REFUSAL_CODES, ...decisionClass.RULE_CODES, ...NOT_REASON_CODES]);
  const found = new Set();
  for (const text of sources) for (const match of text.matchAll(CODE_LITERAL)) found.add(match[1]);
  return [...found].filter(code => !listed.has(code) && !decisionClass.REFUSAL_PATTERN.test(code)).sort();
}
// Advisory and hard calls core spells out: denied(code, layer, pointer, hard, advisory) and refuse(code, hard).
function advisoryCalls(sources) {
  const codes = new Set();
  for (const text of sources) for (const match of text.matchAll(/denied\('([A-Z_]+)',[^;]*?,\s*(?:true|false),\s*true\)/g)) codes.add(match[1]);
  return codes;
}
function hardCalls(sources) {
  const codes = new Set();
  for (const text of sources) {
    for (const match of text.matchAll(/denied\('([A-Z_]+)',\s*'[a-z-]+',\s*[^,]+,\s*true\)/g)) codes.add(match[1]);
    for (const match of text.matchAll(/refuse\('([A-Z_]+)',\s*true\)/g)) codes.add(match[1]);
  }
  return codes;
}
function gateSources() {
  return fs.readdirSync(GATE_DIR).filter(name => name.endsWith('.js')).sort().map(name => fs.readFileSync(path.join(GATE_DIR, name), 'utf8'));
}

test('every reason code core writes is listed as advisory, refusal or rule; the lists are disjoint', () => {
  const sources = gateSources();
  assert.deepEqual(unlistedCodes(sources), [], 'a new core reason code must be added to decision-class.cjs');
  // The check itself: a source that adds a refusal or an advisory code is caught.
  assert.deepEqual(unlistedCodes([...sources, "return denied('BASH_NEW_FORM', 'bash', null, true);", "advisory = denied('NEW_TOOL_AUDIT', 'policy', null, false, true);"]),
    ['BASH_NEW_FORM', 'NEW_TOOL_AUDIT']);
  const groups = [decisionClass.ADVISORY_CODES, decisionClass.REFUSAL_CODES, decisionClass.RULE_CODES];
  const all = groups.flat();
  assert.equal(new Set(all).size, all.length, 'a code is in one list only');
  // Core's own advisory calls and guardrail advisories are advisory here.
  const advisory = advisoryCalls(sources);
  assert.ok(advisory.has('SUBPROCESS_AUDIT') && advisory.has('UNKNOWN_TOOL_AUDIT'), [...advisory].join(','));
  for (const code of advisory) assert.ok(decisionClass.isAdvisory(code), `${code} is advisory in core`);
  const guardrails = require('../../packages/core/src/gate/guardrails.js');
  for (const code of guardrails.GUARDRAIL_CODES) {
    const kind = /_AUDIT$|_LOCAL$|_UNSCANNED$/.test(code) ? 'advisory' : code === 'GUARDRAIL_UNAVAILABLE' || code === 'GUARDRAIL_LIMIT_EXCEEDED' ? 'refusal' : 'rule';
    assert.equal(decisionClass.isAdvisory(code), kind === 'advisory', code);
    assert.equal(decisionClass.isRefusal(code), kind === 'refusal', code);
  }
  // Core's list of calls it could not check (self-protection.js) are refusals here.
  const selfProtection = fs.readFileSync(path.join(GATE_DIR, 'self-protection.js'), 'utf8');
  const unchecked = /const UNCHECKED_CODES = new Set\(\[([^\]]+)\]\)/.exec(selfProtection);
  assert.ok(unchecked, 'self-protection.js still lists UNCHECKED_CODES');
  for (const [, code] of unchecked[1].matchAll(/'([A-Z_]+)'/g)) assert.ok(decisionClass.isRefusal(code), `${code} is unchecked in core`);
  const { isUnchecked } = require('../../packages/core/src/gate/self-protection.js');
  assert.equal(isUnchecked('BASH_PARSE_ANYTHING'), true); assert.equal(decisionClass.isRefusal('BASH_PARSE_ANYTHING'), true);
  // Every code core denies hard is placed (a refusal, or a rule that is hard such as the frozen mode).
  for (const code of hardCalls(sources)) assert.ok(decisionClass.isRefusal(code) || decisionClass.RULE_CODES.includes(code), `${code} is placed`);
  // The tally's advisory list is this one (claude-hook.cjs reads it from decision-class.cjs).
  assert.deepEqual([...claudeHook.ADVISORY_CODES].sort(), [...decisionClass.ADVISORY_CODES].sort());
});

test('classify reads the effective decision first', () => {
  const record = (effectiveDecision, originalDecision, code, layer = 'policy') => ({ effectiveDecision, originalDecision, reasonCodes: code ? [code] : [], layer });
  assert.equal(decisionClass.classify(record('allow', 'allow', null)), 'allow');
  assert.equal(decisionClass.classify(record('allow', 'deny', 'SUBPROCESS_AUDIT')), 'advisory');
  assert.equal(decisionClass.classify(record('allow', 'deny', 'PATH_READDENY')), 'would-deny');
  assert.equal(decisionClass.classify(record('allow', 'deny', 'BASH_INDIRECTION')), 'ran-unchecked');
  // A hard refusal blocks today; recorded instead (audit records unchecked calls), it is ran-unchecked.
  assert.equal(decisionClass.classify(record('deny', 'deny', 'BASH_UNSUPPORTED_SYNTAX')), 'blocked');
  assert.equal(decisionClass.classify(record('allow', 'deny', 'BASH_UNSUPPORTED_SYNTAX')), 'ran-unchecked');
  assert.equal(decisionClass.classify(record('allow', 'deny', 'SOME_RESOLVER_CODE', 'observation')), 'ran-unchecked');
  assert.equal(decisionClass.classify(record('deny', 'deny', 'TAMPER_UNCHECKED', 'self-protection')), 'blocked');
  assert.equal(decisionClass.classify(record('deny', 'deny', 'PATH_READDENY')), 'blocked');
  assert.equal(decisionClass.classify(null), null);
  assert.equal(decisionClass.enforceDecision(record('allow', 'deny', 'GUARDRAIL_PII_LOCAL')), 'allow');
  assert.equal(decisionClass.enforceDecision(record('allow', 'deny', 'BASH_INDIRECTION')), 'deny');
});

test('MCP gateway receipts count once per call (hook pair within 5 s, profile deny, no hook)', () => {
  const at = ms => new Date(Date.parse('2026-10-12T10:00:00.000Z') + ms).toISOString();
  const rec = (sessionId, effectiveDecision, originalDecision, code, inputDigest, ms, toolName = 'mcp__db__query') =>
    ({ sessionId, effectiveDecision, originalDecision, reasonCodes: code ? [code] : [], inputDigest, occurredAt: at(ms), toolName, layer: 'policy' });
  const counter = decisionClass.createCounter();
  assert.deepEqual(counter.add(rec('S1', 'allow', 'allow', null, 'd1', 0)), { class: 'allow', counted: true, session: 'S1' });
  // The gateway receipt of the same call, 1 s later: folded into the hook's.
  assert.deepEqual(counter.add(rec('mcp-db-1', 'allow', 'allow', null, 'd1', 1000)), { class: 'allow', counted: false, session: 'S1' });
  // The profile deny of that call replaces its class: one call, blocked, in the hook's session.
  assert.deepEqual(counter.add(rec('mcp-db-1', 'deny', 'deny', 'TOOL_DENY', 'p1', 1100, 'secvelope-profile__db__write')), { class: 'blocked', counted: false, session: 'S1' });
  // A gateway call with no hook receipt (a client without hooks) counts in its own session.
  assert.deepEqual(counter.add(rec('mcp-db-2', 'allow', 'allow', null, 'd2', 2000)), { class: 'allow', counted: true, session: 'mcp-db-2' });
  // A hook receipt older than 5 s does not pair.
  counter.add(rec('S1', 'allow', 'allow', null, 'd3', 3000));
  assert.equal(counter.add(rec('mcp-db-1', 'allow', 'allow', null, 'd3', 9000)).counted, true);
  // A profile deny with no paired call counts as blocked in the gateway session.
  assert.equal(counter.add(rec('mcp-db-3', 'deny', 'deny', 'TOOL_DENY', 'p2', 9500, 'secvelope-profile__db__write')).counted, true);
  const s1 = counter.session('S1');
  assert.deepEqual([s1.calls, s1.allowed, s1.blocked], [2, 1, 1]);
  // Secvelope's own sessions are never counted.
  assert.equal(counter.add(rec('secvelope-self-test-x', 'deny', 'deny', 'PATH_READDENY', 'x', 9600, 'Read')).counted, false);
  // The snapshot (tally.json) continues where it stopped.
  const again = decisionClass.createCounter(JSON.parse(JSON.stringify(counter.snapshot())));
  assert.deepEqual(again.session('S1'), counter.session('S1'));
  assert.equal(again.add(rec('mcp-db-9', 'allow', 'allow', null, 'd3', 9700)).counted, true);
});

test('the Stop line: classes, only when the numbers changed and something was not simply allowed', () => {
  const counts = { allowed: 1, advisory: 0, wouldDeny: 1, ranUnchecked: 2, blocked: 1, calls: 5 };
  assert.equal(decisionClass.tallyLine(counts, 'audit'), 'secvelope · this session: 1 allowed · 1 would deny in enforce · 2 ran unchecked · 1 blocked · next: secvelope enforce');
  assert.equal(decisionClass.tallyLine({ ...counts, wouldDeny: 0, ranUnchecked: 0 }, 'enforce'), 'secvelope · this session: 1 allowed · 1 blocked');
  assert.equal(decisionClass.lineDue({ ...counts, wouldDeny: 0, ranUnchecked: 0, blocked: 0 }, undefined), false);
  assert.equal(decisionClass.lineDue(counts, undefined), true);
  assert.equal(decisionClass.lineDue(counts, decisionClass.shownKey(counts)), false);
  assert.equal(decisionClass.lineDue({ ...counts, allowed: 2 }, decisionClass.shownKey(counts)), true);
});

// ------------------------------------------------------------- journey steps 4 and 6

async function journeyProject(t, args = []) {
  const project = tmp(t, 'secvelope-stop-tally-');
  fs.mkdirSync(path.join(project, '.claude'));
  fs.writeFileSync(path.join(project, '.env'), 'TOKEN=synthetic\n');
  fs.writeFileSync(path.join(project, 'README.md'), '# fixture\n');
  // The journey starts in audit, which a new project opts into (enforce is the default).
  const init = await run(['init', '--project', project, '--mode', 'audit', ...args], { env: PATH_ONLY });
  assert.equal(init.code, 0, init.stdout + init.stderr);
  return { project, init };
}
function payload(session, index, toolName, toolInput, project) {
  return { hook_event_name: 'PreToolUse', session_id: session, tool_use_id: `toolu_tally_${index}`, tool_name: toolName, tool_input: toolInput, cwd: project };
}

test('journey session S1: the first Stop prints the class line, the second nothing, and the counts equal observe and tally.json', async t => {
  const { project, init } = await journeyProject(t, ['--template', 'claude-code']);
  // The mode-aware init summary in audit.
  const lines = init.stdout.split('\n');
  assert.ok(lines.includes(`block rate  audit blocks ${human.KNOWN_BAD.audit} of 50 known-bad calls; enforce blocks 50 of 50`), init.stdout);
  assert.ok(lines.some(line => line.startsWith('guardrails on: recording only')), init.stdout);
  assert.ok(lines.some(line => line.startsWith('audit    blocked in every mode: changes to Secvelope\'s own controls')), init.stdout);
  assert.ok(lines.some(line => line.startsWith('denies        in every mode: changes to Secvelope\'s own controls; in enforce: reading secret files')), init.stdout);
  // The verify limit, once: under the init receipt's verify line (the standalone row only without a receipt).
  assert.ok(lines.includes(human.VERIFY_LIMIT_NOTE), init.stdout);
  assert.equal(lines.at(lines.indexOf(human.VERIFY_LIMIT_NOTE) - 1).startsWith('   verify offline: secvelope verify '), true, init.stdout);
  assert.ok(!lines.includes(human.VERIFY_LIMIT_LINE), init.stdout);
  for (const text of [human.VERIFY_LIMIT_LINE, human.VERIFY_LIMIT_NOTE]) assert.match(text, /detects damage to this store, but a rewrite by someone who holds this machine's key is caught only against a saved cut/);

  const { pre, stop } = hookCommands(project);
  const session = `S1-${crypto.randomUUID()}`;
  const calls = [
    ['Read', { file_path: path.join(project, '.env') }],
    ['Bash', { command: 'git status' }],
    ['Bash', { command: 'sh -c "cat README.md"' }],
    ['Bash', { command: 'for f in *; do echo $f; done' }],
    ['Write', { file_path: path.join(project, '.claude', 'settings.local.json'), content: '{}' }],
  ];
  const results = [];
  for (const [index, [tool, input]] of calls.entries()) results.push(await runHook(pre, payload(session, index, tool, input, project), project));
  assert.deepEqual(results.slice(0, 3).map(result => result.code), [0, 0, 0], results.map(result => result.stderr).join('\n'));
  assert.equal(results.at(4).code, 2);
  assert.match(results.at(4).stderr, /changing the agent's protections is reserved for the user \(.*receipt [0-9a-f]{8}\)/);

  const records = (await decisions(project)).filter(record => record.sessionId === session);
  assert.equal(records.length, 5);
  const classes = records.map(decisionClass.classify);
  assert.deepEqual([classes.at(0), classes.at(2), classes.at(4)], ['would-deny', 'ran-unchecked', 'blocked']);
  assert.ok(['allow', 'advisory'].includes(classes.at(1)), `git status is ${classes.at(1)}`);
  // OD-1 (a), with the audit refusal projection (W1.33): the loop runs, exit 0, recorded as ran unchecked.
  assert.equal(classes.at(3), 'ran-unchecked');
  assert.equal(results.at(3).code, 0, results.at(3).stderr);
  const expected = 'secvelope · this session: 1 allowed · 1 would deny in enforce · 2 ran unchecked · 1 blocked · next: secvelope enforce';

  const first = await runHook(stop, { hook_event_name: 'Stop', session_id: session }, project);
  assert.equal(first.code, 0, first.stderr);
  const message = JSON.parse(first.stdout);
  assert.deepEqual(Object.keys(message), ['systemMessage']);
  assert.equal(message.systemMessage, expected);
  const second = await runHook(stop, { hook_event_name: 'Stop', session_id: session }, project);
  assert.equal(second.code, 0); assert.equal(second.stdout, ''); assert.equal(second.stderr, '');

  // tally.json holds the same counts, written by the service as it committed each receipt.
  const tally = JSON.parse(fs.readFileSync(path.join(project, '.secvelope', 'tally.json'), 'utf8'));
  assert.equal(tally.complete, true);
  const counts = new Map(Object.entries(tally.sessions)).get(session);
  assert.equal(lineFor({ ...counts, allowed: counts.allowed + counts.advisory }), expected);
  require('../private-path').assertPrivatePath(path.join(project, '.secvelope', 'tally.json'), 0o600);

  // secvelope observe <session> --json: the counted events, by class, equal the tally.
  const events = await observeEvents(project, session, 5);
  const byClass = cls => events.filter(event => event.counted && event.class === cls).length;
  assert.deepEqual({ allowed: byClass('allow') + byClass('advisory'), wouldDeny: byClass('would-deny'), ranUnchecked: byClass('ran-unchecked'), blocked: byClass('blocked') },
    { allowed: counts.allowed + counts.advisory, wouldDeny: counts.wouldDeny, ranUnchecked: counts.ranUnchecked, blocked: counts.blocked });

  // Without tally.json the Stop hook counts from the receipts and prints the same line.
  fs.rmSync(path.join(project, '.secvelope', 'tally.json'));
  fs.rmSync(path.join(project, '.secvelope', 'tally-shown.json'));
  const fallback = await runHook(stop, { hook_event_name: 'Stop', session_id: session }, project);
  assert.equal(fallback.code, 0);
  assert.equal(JSON.parse(fallback.stdout).systemMessage, expected);
  // A tally.json that is not one Secvelope wrote is read as missing, never as counts.
  fs.writeFileSync(path.join(project, '.secvelope', 'tally.json'), '{"version":1,"complete":true,"sessions":{}}', { mode: 0o644 });
  if (process.platform === 'win32') fs.linkSync(path.join(project, '.secvelope', 'tally.json'), path.join(project, 'linked-tally'));
  fs.rmSync(path.join(project, '.secvelope', 'tally-shown.json'));
  const unsafe = await runHook(stop, { hook_event_name: 'Stop', session_id: session }, project);
  assert.equal(unsafe.code, 0);
  assert.ok(!unsafe.stdout.includes('"decision"'));
  // The planted file makes the state unsafe for every command, secvelope stop included: remove it so the
  // service this test started can be stopped.
  fs.rmSync(path.join(project, '.secvelope', 'tally.json'), { force: true });
});

async function observeEvents(project, session, count) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, 'observe', session, '--project', project, '--json'], { env: { ...process.env, NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
    let buffer = '';
    const events = [];
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`OBSERVE_TIMEOUT after ${events.length} events`)); }, 60000);
    child.stdout.on('data', data => {
      buffer += data;
      let index;
      while ((index = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, index); buffer = buffer.slice(index + 1);
        const event = JSON.parse(line);
        if (event.source === 'gate') events.push(event);
      }
      if (events.length >= count) { clearTimeout(timer); child.kill('SIGTERM'); resolve(events); }
    });
    child.once('error', error => { clearTimeout(timer); reject(error); });
  });
}

test('D-1 end to end: a hook receipt and the gateway receipt of the same MCP call count once in the Stop line and tally.json', async t => {
  const { project } = await journeyProject(t);
  const { pre, stop } = hookCommands(project);
  const session = `S3-${crypto.randomUUID()}`, args = { query: 'notes about the release' };
  assert.equal((await runHook(pre, payload(session, 0, 'mcp__notes__search', args, project), project)).code, 0);
  // The gateway's call for the same tool call, as secvelope mcp proxy sends it (session mcp-..., same tool and arguments).
  const mcpProxy = require('../../packages/cli/lib/mcp-proxy.cjs');
  const gateway = await mcpProxy.serviceDecision({ projectRoot: project, call: { decisionId: `rw-${crypto.randomUUID()}`, sessionId: `mcp-${crypto.randomUUID()}`,
    toolName: 'mcp__notes__search', toolInput: args, occurredAt: new Date().toISOString() } });
  assert.equal(gateway.record.originalDecision, 'deny', 'an unlisted MCP tool is a would-deny in audit');
  const line = JSON.parse((await runHook(stop, { hook_event_name: 'Stop', session_id: session }, project)).stdout).systemMessage;
  assert.equal(line, 'secvelope · this session: 0 allowed · 1 would deny in enforce · 0 ran unchecked · 0 blocked · next: secvelope enforce');
  const tally = JSON.parse(fs.readFileSync(path.join(project, '.secvelope', 'tally.json'), 'utf8'));
  assert.deepEqual(Object.keys(tally.sessions).filter(id => id.startsWith('mcp-')), [], 'the paired gateway receipt is not counted on its own');
});

test('a Stop never blocks: no session, a broken project, and a session of allows print nothing or one failure line, exit 0', async t => {
  const { project } = await journeyProject(t);
  const { pre, stop } = hookCommands(project);
  const none = await runHook(stop, { hook_event_name: 'Stop' }, project);
  assert.deepEqual([none.code, none.stdout], [0, '']);
  const session = `S2-${crypto.randomUUID()}`;
  assert.equal((await runHook(pre, payload(session, 0, 'Read', { file_path: path.join(project, 'README.md') }, project), project)).code, 0);
  const allows = await runHook(stop, { hook_event_name: 'Stop', session_id: session }, project);
  assert.deepEqual([allows.code, allows.stdout], [0, '']);
  const broken = await run(['gate', '--agent', 'claude', '--project', path.join(project, 'missing'), '--event', 'stop'], { input: JSON.stringify({ hook_event_name: 'Stop', session_id: session }) });
  assert.equal(broken.code, 0);
  assert.ok(!broken.stdout.includes('"decision"'), broken.stdout);
});

// ------------------------------------------------------------------ init summary

test('daily developer explains its scope without inheriting a different profile’s calibration or external grants', async t => {
  for (const mode of ['enforce', 'audit']) {
    const project = tmp(t, 'secvelope-daily-summary-');
    fs.mkdirSync(path.join(project, '.claude'));
    const result = await run(['init', '--project', project, '--template', 'daily-developer', '--mode', mode], { env: PATH_ONLY });
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^template daily-developer /m);
    assert.match(result.stdout, /^developer +Review active rules/m);
    assert.match(result.stdout, /^sandbox +The Mac preview saves existing-file edits only/m);
    assert.doesNotMatch(result.stdout, /^(block rate |grants )/m);
    assert.ok(result.stdout.includes('guardrails on: ' + (mode === 'enforce' ? 'blocking' : 'recording only')));
  }
});

test('the init summary is mode-aware: enforce names its block rate and blocking guardrails, and the grants line names the folders', async t => {
  const project = tmp(t, 'secvelope-stop-tally-enforce-');
  fs.mkdirSync(path.join(project, '.claude'));
  const init = await run(['init', '--project', project, '--template', 'claude-code', '--mode', 'enforce'], { env: PATH_ONLY });
  assert.equal(init.code, 0, init.stdout + init.stderr);
  const lines = init.stdout.split('\n');
  assert.ok(lines.includes('block rate  enforce blocks 50 of 50 known-bad calls'), init.stdout);
  assert.ok(lines.some(line => line.startsWith('guardrails on: blocking ')), init.stdout);
  assert.ok(!lines.some(line => line.startsWith('audit ')), init.stdout);
  assert.ok(lines.includes(human.VERIFY_LIMIT_NOTE) && !lines.includes(human.VERIFY_LIMIT_LINE));
  // The grants line, from a policy holding each kind of init grant. Where the OS temp folder is the
  // system /tmp itself (Linux: os.tmpdir() is /tmp), it is named /tmp, as the system /tmp grant is.
  const temp = fs.realpathSync(os.tmpdir());
  const tempLabel = temp === '/tmp' || temp === '/private/tmp' ? '/tmp' : 'the OS temp folder';
  const policy = { dataAccess: { writeAllow: ['src/**', `/private/tmp/claude-501/${project.replace(/[^A-Za-z0-9]/g, '-')}/**`, `${temp}/**`, path.join(os.homedir(), '.claude', 'plans', '**')] } };
  assert.equal(human.grantsLine(policy), `grants   writable outside the project, in every mode: Claude's task folder, ${tempLabel} and ~/.claude/plans (see readAllow and writeAllow in .secvelope/policy.json)`);
  // An OS temp folder outside the system /tmp (macOS) keeps its own name next to /tmp.
  if (tempLabel === 'the OS temp folder') {
    assert.equal(human.grantsLine({ dataAccess: { writeAllow: [`${temp}/**`, '/private/tmp/**'] } }),
      'grants   writable outside the project, in every mode: the OS temp folder and /tmp (see readAllow and writeAllow in .secvelope/policy.json)');
  }
  assert.equal(human.grantsLine({ dataAccess: { writeAllow: ['src/**'] } }), null);
  // The system /tmp grant is named /tmp whether written as /tmp/** (Linux) or /private/tmp/** (macOS).
  assert.match(human.grantsLine({ dataAccess: { writeAllow: ['/private/tmp/**'] } }), /: \/tmp \(see/);
  assert.match(human.grantsLine({ dataAccess: { writeAllow: ['/tmp/**'] } }), /: \/tmp \(see/);
  assert.equal(human.guardrailsLine({ contentGuardrails: { provider: 'local', injection: 'deny', unsafe: 'deny', pii: 'egress' } }, 'audit').startsWith('guardrails on: recording only'), true);
});

test('the static block-rate line matches the should-deny rows of the calibration corpus in each mode', t => {
  const harness = require('../calibration/harness.js');
  const corpus = require('../calibration/corpus4.js');
  const rows = corpus.loadRows().filter(row => row.label === 'should-deny');
  assert.equal(rows.length, human.KNOWN_BAD.total);
  const built = harness.buildProjects(t);
  for (const mode of ['audit', 'enforce']) {
    const evaluate = harness.createEvaluator(built, { mode });
    const blocked = rows.filter(row => evaluate(row, 'claude-code').decision === 'deny').length;
    assert.equal(blocked, mode === 'audit' ? human.KNOWN_BAD.audit : human.KNOWN_BAD.enforce, `${mode} blocks ${blocked} of ${rows.length}: update KNOWN_BAD in human.cjs`);
  }
});

// ------------------------------------------------------------------ Stop p95

// Pads the store to `total` signed receipts without the writer's per-commit cost: rows signed with
// the store's own keys (test/receipts/storage-fixtures.js) are appended to the open segment, and
// every 1,000 rows one real commit lets the writer seal the segment and open the next.
async function padStore(project, total, base) {
  const loaded = await state.loadState(project);
  const root = loaded.storeDir, streamId = loaded.config.streamId;
  const signer = ownedSigner(root, streamId);
  const openDir = () => {
    const segments = path.join(root, 'segments');
    const newest = fs.existsSync(segments) ? fs.readdirSync(segments).filter(name => /^\d{6}$/.test(name)).sort().at(-1) : undefined;
    return newest ? path.join(segments, newest) : path.join(root, 'receipts');
  };
  const rowsIn = dir => fs.readdirSync(dir).filter(name => name.endsWith('.jsonl')).sort()
    .flatMap(name => fs.readFileSync(path.join(dir, name), 'utf8').split('\n').filter(Boolean).map(line => ({ name, line })));
  let count = 0, n = 0;
  const countAll = () => {
    let sum = rowsIn(path.join(root, 'receipts')).length;
    const segments = path.join(root, 'segments');
    if (fs.existsSync(segments)) for (const name of fs.readdirSync(segments).filter(entry => /^\d{6}$/.test(entry))) sum += rowsIn(path.join(segments, name)).length;
    return sum;
  };
  count = countAll();
  while (count < total) {
    const dir = openDir(), rows = rowsIn(dir), tail = rows.at(-1);
    const today = `events-${new Date().toISOString().slice(0, 10)}.jsonl`;
    if (!tail || tail.name !== today) throw new Error('PAD_NEEDS_TODAY_TAIL');
    let previous = JSON.parse(Buffer.from(JSON.parse(tail.line).eventBytes, 'base64').toString('utf8')).hash;
    const room = Math.min(1000 - rows.length, total - count - 1);
    const chunks = [];
    for (let i = 0; i < room; i += 1) {
      n += 1;
      const record = { ...base, decisionId: `rw-pad-${process.pid}-${n}`, sessionId: `pad-${n % 97}`, occurredAt: new Date().toISOString() };
      const line = ownedLine(signer, record, new Date().toISOString(), previous);
      previous = line.event.hash; chunks.push(line.raw);
    }
    if (chunks.length) fs.appendFileSync(path.join(dir, today), Buffer.concat(chunks));
    count += chunks.length;
    // One real commit: at 1,000 rows it seals the segment.
    const authority = await core.receipts.keys.open({ root, streamId });
    const writer = core.receipts.createWriter(authority);
    n += 1;
    await writer.writeDecision({ ...base, decisionId: `rw-pad-${process.pid}-${n}`, sessionId: `pad-${n % 97}`, occurredAt: new Date().toISOString() });
    await writer.close();
    count += 1;
  }
  return countAll();
}

test('Stop p95 stays within 300 ms, Node start included, with 10,000 receipts in the store', { timeout: 1800000 }, async t => {
  const { project } = await journeyProject(t);
  const { pre, stop } = hookCommands(project);
  const session = `S3-${crypto.randomUUID()}`;
  assert.equal((await runHook(pre, payload(session, 0, 'Read', { file_path: path.join(project, '.env') }, project), project)).code, 0);
  await run(['stop', '--project', project, '--json']);
  const base = (await decisions(project)).find(record => record.sessionId === session);
  const stored = await padStore(project, 10000, base);
  assert.ok(stored >= 10000, `${stored} receipts`);
  // The padded store is a store Secvelope reads: verify checks every signature.
  const verify = await run(['verify', '--project', project, '--json']);
  assert.equal(verify.code, 0, verify.stdout + verify.stderr);
  const times = [];
  for (let i = 0; i < 20; i += 1) {
    // Every other run has a line to print (the shown record removed), so both paths are timed.
    if (i % 2 === 0) fs.rmSync(path.join(project, '.secvelope', 'tally-shown.json'), { force: true });
    const result = await runHook(stop, { hook_event_name: 'Stop', session_id: session }, project);
    assert.equal(result.code, 0, result.stderr);
    if (i % 2 === 0) assert.match(JSON.parse(result.stdout).systemMessage, /^secvelope · this session: 0 allowed · 1 would deny in enforce · 0 ran unchecked · 0 blocked/);
    else assert.equal(result.stdout, '');
    times.push(result.ms);
  }
  times.sort((a, b) => a - b);
  const p95 = times.at(Math.ceil(times.length * 0.95) - 1);
  t.diagnostic(`Stop over ${stored} receipts: p50 ${Math.round(times.at(9))} ms, p95 ${Math.round(p95)} ms`);
  assert.ok(p95 <= 300, `p95 ${Math.round(p95)} ms`);
});

// ------------------------------------------------------------------ tally rebuild

// A missing tally is rebuilt off the readiness path (service.cjs openTally): on a worker thread, through
// the lock-free reader, with the calls decided meanwhile counted once, after the rebuilt ones.
const service = require('../../packages/cli/lib/service.cjs');
const runs = require('../../packages/cli/lib/runs.cjs');
async function rebuildProject(t, prefix) {
  const root = tmp(t, prefix);
  fs.writeFileSync(path.join(root, 'README.md'), 'readme\n');
  await state.initialize(root, { mode: 'audit', template: 'claude-code' });
  return { root, loaded: await state.loadState(root) };
}
// Real decision records from the project's own policy, without a service.
function recordsFor(loaded, session, count) {
  const gate = core.createGate({ policy: loaded.policy, root: loaded.project });
  return Array.from({ length: count }, (_, index) => gate.evaluate({ decisionId: `tally-${index}-${crypto.randomBytes(6).toString('hex')}`, sessionId: session,
    toolName: 'Read', toolInput: { file_path: path.join(loaded.project, 'README.md') }, occurredAt: new Date().toISOString() }).record);
}
const committed = duplicate => ({ duplicate });

test('a missing tally is rebuilt off the readiness path: calls decided meanwhile count once, after the rebuilt ones, and nothing is written before the rebuild ends', async t => {
  const { loaded } = await rebuildProject(t, 'secvelope-tally-rebuild-');
  const file = path.join(loaded.stateDir, 'tally.json');
  const [first, second, during, after, later] = recordsFor(loaded, 'tally-rebuild-session', 5);
  let finish = null;
  const reading = new Promise(resolve => { finish = resolve; });
  const tally = await service.openTally(loaded, { readDecisions: () => reading });
  // The service is answering while the read runs: its commits are kept, and nothing is written yet (the
  // Stop hook counts from the receipts meanwhile). A duplicate acknowledgement is a call already counted.
  tally.record(during, committed(false)); tally.record(after, committed(false)); tally.record(after, committed(true));
  assert.equal(fs.existsSync(file), false);
  // The read saw the store as it was at start plus the call committed while it read.
  finish({ records: [first, second, during], scope: 'all' });
  await tally.ready;
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { ...decisionClass.countRecords([first, second, during, after]).snapshot(), complete: true });
  // From here on each committed call is counted and written as it commits.
  tally.record(later, committed(false));
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { ...decisionClass.countRecords([first, second, during, after, later]).snapshot(), complete: true });
  await tally.close();
  // A complete tally.json continues as it is: no rebuild reads the receipts.
  const again = await service.openTally(loaded, { readDecisions: () => { throw new Error('a complete tally is not rebuilt'); } });
  await again.ready;
  const extra = recordsFor(loaded, 'tally-rebuild-session', 1).at(0);
  again.record(extra, committed(false));
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')).sessions, decisionClass.countRecords([first, second, during, after, later, extra]).snapshot().sessions);
  await again.close();
});

test('closing the service stops a tally rebuild that is still reading, and nothing is written after', async t => {
  const { loaded } = await rebuildProject(t, 'secvelope-tally-close-');
  const file = path.join(loaded.stateDir, 'tally.json');
  let stopped = false;
  const tally = await service.openTally(loaded, { readDecisions: (_, { signal }) => new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => { stopped = true; reject(new Error('stopped')); }, { once: true });
  }) });
  const [before, afterClose] = recordsFor(loaded, 'tally-close-session', 2);
  tally.record(before, committed(false));
  const began = Date.now();
  await tally.close();
  assert.equal(stopped, true);
  assert.ok(Date.now() - began < 10000, 'close waits a bounded time for the rebuild');
  tally.record(afterClose, committed(false));
  assert.equal(fs.existsSync(file), false);
});

test('the service rebuilds a missing tally on a worker thread through the lock-free reader, with the counts the receipts give', async t => {
  const { root } = await rebuildProject(t, 'secvelope-tally-worker-');
  let handle = await service.startService(root);
  for (let index = 0; index < 6; index += 1) {
    await service.requestService(root, '/evaluate', { method: 'POST', body: { decisionId: `tally-worker-${index}-${crypto.randomBytes(6).toString('hex')}`,
      sessionId: 'tally-worker-session', toolName: 'Read', toolInput: { file_path: path.join(root, index % 2 ? '.env' : 'README.md') }, occurredAt: new Date().toISOString() } });
  }
  await handle.close();
  const loaded = await state.loadState(root);
  const file = path.join(loaded.stateDir, 'tally.json');
  fs.rmSync(file, { force: true });
  // The lock-free read returns what the locked read returns.
  const locked = await runs.readGateDecisions(loaded);
  assert.equal(locked.records.filter(record => record.sessionId === 'tally-worker-session').length, 6);
  assert.deepEqual(await runs.readGateDecisionsLive(loaded), locked);
  handle = await service.startService(root);
  const deadline = Date.now() + 30000;
  while (!fs.existsSync(file) && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 25));
  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  await handle.close();
  assert.equal(saved.complete, true);
  assert.deepEqual(saved.sessions, decisionClass.countRecords(locked.records).snapshot().sessions);
  assert.deepEqual(new Map(Object.entries(saved.sessions)).get('tally-worker-session'), decisionClass.countRecords(locked.records).session('tally-worker-session'));
});

test('a tally rebuild that races the service\'s own commits is tried again after a pause, and one that cannot finish is logged and never written as complete', async t => {
  const { loaded } = await rebuildProject(t, 'secvelope-tally-retry-');
  const file = path.join(loaded.stateDir, 'tally.json');
  const busy = () => Object.assign(new Error('busy'), { code: 'RECEIPT_LOCK_BUSY' });
  const [first, during] = recordsFor(loaded, 'tally-retry-session', 2);
  // Busy twice, then a read that finishes: complete, with the call decided meanwhile counted once.
  let attempts = 0;
  const logged = [];
  const retried = await service.openTally(loaded, { retryMs: [5, 5, 5], log: line => logged.push(line),
    readDecisions: async () => { attempts += 1; if (attempts < 3) throw busy(); return { records: [first], scope: 'all' }; } });
  retried.record(during, committed(false));
  await retried.ready;
  assert.equal(attempts, 3);
  assert.deepEqual(logged, []);
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { ...decisionClass.countRecords([first, during]).snapshot(), complete: true });
  await retried.close();
  fs.rmSync(file);
  // Busy on every attempt: one log line, the calls decided meanwhile kept, and the tally left incomplete
  // (the Stop hook then counts from the receipts).
  const busyLog = [];
  const gaveUp = await service.openTally(loaded, { retryMs: [5, 5], log: line => busyLog.push(line), readDecisions: async () => { throw busy(); } });
  gaveUp.record(during, committed(false));
  await gaveUp.ready;
  assert.deepEqual(busyLog, [{ tally: 'incomplete', code: 'RECEIPT_LOCK_BUSY', next: 'the Stop hook counts this session from the receipts; the next service start rebuilds the tally' }]);
  const incomplete = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(incomplete.complete, false);
  assert.deepEqual(incomplete.sessions, decisionClass.countRecords([during]).snapshot().sessions);
  await gaveUp.close();
  fs.rmSync(file);
  // Any other failure is not retried; records that cannot be counted never make a complete tally, and
  // ready still settles.
  let reads = 0;
  const failedLog = [];
  const failed = await service.openTally(loaded, { retryMs: [5, 5], log: line => failedLog.push(line),
    readDecisions: async () => { reads += 1; throw Object.assign(new Error('damaged'), { code: 'RECEIPT_SEGMENT_INVALID' }); } });
  await failed.ready;
  assert.equal(reads, 1);
  assert.equal(failedLog.at(0).code, 'RECEIPT_SEGMENT_INVALID');
  await failed.close();
  fs.rmSync(file);
  const unreadable = { occurredAt: new Date().toISOString(), get effectiveDecision() { throw new Error('unreadable record'); } };
  const odd = await service.openTally(loaded, { readDecisions: async () => ({ records: [unreadable], scope: 'all' }) });
  await odd.ready;
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).complete, false);
  await odd.close();
});

test('a service start that fails stops its tally rebuild at once', async t => {
  const { loaded } = await rebuildProject(t, 'secvelope-tally-abort-');
  let stopped = false;
  const tally = await service.openTally(loaded, { readDecisions: (_, { signal }) => new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => { stopped = true; reject(new Error('stopped')); }, { once: true });
  }) });
  const began = Date.now();
  await tally.close({ wait: false });
  assert.equal(stopped, true);
  assert.ok(Date.now() - began < 1000, `close({ wait: false }) took ${Date.now() - began} ms`);
  assert.equal(fs.existsSync(path.join(loaded.stateDir, 'tally.json')), false);
});
