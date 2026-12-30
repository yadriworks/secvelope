// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { runSummary, statusView, connectionRow, age, useColor, initSummary, deniesText } = require('../../packages/cli/lib/human.cjs');

const root = '/tmp/secvelope-fixture';
const RUN = '0faad3de767971d9d8ca9e48c6f1fd0b';
const report = { runId: RUN, policySource: 'local', policySha256: 'a92d0f8b42b1cb8bfe7ed3c77845923fe7301a95ac5718dbc8b82b2e54d1af32',
  exitCode: 0, signal: null, stopped: null,
  kernel: { abi: 4, restricted: true, qualified: false, creation: 'safe-subtrees', backend: 'colima-container-landlock' } };
const plan = { rules: ['r\t/workspace/README.md', 'r\t/workspace/docs/agent.cjs', 'r\t/workspace/docs/notes.md', 'c\t/workspace/drafts', 'd\t/workspace/drafts'] };
const events = path.join(root, '.secvelope/runs/' + RUN + '.ndjson');

test('the run summary is one exact line', () => {
  assert.equal(runSummary(report, { plan, mode: 'enforce', events, cwd: root, color: false }),
    'secvelope: tier 2 kernel restricted (Landlock ABI 4, not release-qualified) · mode enforce · policy local a92d0f8b · kernel 5 project rules, new files only in drafts, denials not observable · exit 0 · macOS host processes not confined · run ' + RUN + ' · events .secvelope/runs/' + RUN + '.ndjson');
});

test('a killed run on a Linux backend names the signal and the stop reason', () => {
  const killed = { ...report, exitCode: null, signal: 'SIGKILL', stopped: 'deadline',
    kernel: { ...report.kernel, creation: 'existing-files-only', backend: 'linux-container-landlock' } };
  const line = runSummary(killed, { plan: { rules: ['r\t/workspace/README.md'] }, mode: 'enforce', events: null, cwd: root, color: false });
  assert.equal(line, 'secvelope: tier 2 kernel restricted (Landlock ABI 4, not release-qualified) · mode enforce · policy local a92d0f8b · kernel 1 project rule, no new files, denials not observable · exit signal SIGKILL · stopped deadline · run ' + RUN + ' · events off');
  assert.equal(line.includes('macOS'), false);
});

test('event targets are labelled without echoing credentials', () => {
  const label = target => runSummary(report, { plan, mode: 'enforce', events: target, cwd: root, color: false });
  assert.ok(label('-').endsWith('events stderr'));
  const otlp = label('otlp:https://user:pw@collector.example/v1/logs');
  assert.ok(otlp.endsWith('events otlp'));
  assert.equal(otlp.includes('user:pw'), false);
  assert.equal(otlp.includes('collector'), false);
  assert.ok(label('run.ndjson').endsWith('events run.ndjson'));
});

test('the summary never claims to count denials', () => {
  const line = runSummary(report, { plan, mode: 'enforce', events, cwd: root, color: false });
  assert.equal(line.includes('\n'), false);
  assert.doesNotMatch(line, /\d+ (read |write )?denied|EACCES/);
});

test('color is optional and honours NO_COLOR', () => {
  const esc = String.fromCharCode(27);
  const colored = runSummary(report, { plan, mode: 'enforce', events, cwd: root, color: true });
  const plain = runSummary(report, { plan, mode: 'enforce', events, cwd: root, color: false });
  assert.ok(colored.includes(esc));
  assert.equal(colored.replace(new RegExp(esc + '\\[[0-9;]*m', 'g'), ''), plain);
  assert.equal(useColor({ isTTY: true }, {}), true);
  assert.equal(useColor({ isTTY: true }, { NO_COLOR: '1' }), false);
  assert.equal(useColor({ isTTY: true }, { NO_COLOR: '' }), true);
  assert.equal(useColor({ isTTY: false }, {}), false);
  assert.equal(useColor(undefined, {}), false);
});

const base = { project: root, mode: 'audit', policyPath: root + '/.secvelope/policy.json', service: 'stopped', address: null,
  connection: { mode: 'local' }, receiptVerification: { scope: 'latest-segment', streamRecordCount: 3, verifiedRecordCount: 3 }, agentHooks: { wired: false, files: [] } };

test('the stopped audit status view is exact', () => {
  assert.equal(statusView(base, { cwd: root, color: false }), [
    'Secvelope status for /tmp/secvelope-fixture',
    '  mode        audit: tool calls the policy would deny are recorded, not blocked; changes to Secvelope\'s own controls and some calls Secvelope cannot check are blocked; secvelope run refuses to launch',
    '  policy      .secvelope/policy.json',
    '  service     stopped',
    '  connection  local (not connected)',
    '  receipts    3 signed decisions; status checked the latest segment (3); secvelope verify checks every signature',
    '  tier 1      tool-call gate: service stopped; no Secvelope hook found in .claude/settings.json or .claude/settings.local.json (user and managed settings not checked)',
    '  tier 2      kernel: not observed by status — run secvelope doctor',
    'next: secvelope init (starts the local service; safe to rerun)',
  ].join('\n'));
});

test('the ready remote status view names the connection, the hook and the next command', () => {
  const remote = { ...base, mode: 'enforce', service: 'ready', address: 'http://127.0.0.1:53211',
    connection: { mode: 'remote', url: 'https://control.example.com', host: 'control.example.com', tenant: 'demo', agentId: 'demo-agent',
      upload: { state: 'read', pending: 4, staged: 1, unread: 3, lastUploadAt: new Date(Date.now() - 125000).toISOString(), parked: 2 } },
    agentHooks: { wired: true, files: ['.claude/settings.local.json'] } };
  const view = statusView(remote, { cwd: root, color: false });
  assert.ok(view.includes('  service     ready at http://127.0.0.1:53211'));
  assert.ok(view.includes('  connection  connected control.example.com · 4 pending · last upload 2m ago · parked 2'), view);
  assert.ok(view.includes('  tier 1      tool-call gate: service ready; a Secvelope hook is wired in .claude/settings.local.json; not yet observed by status'));
  const last = value => statusView(value, { cwd: root, color: false }).split('\n').at(-1);
  assert.equal(last(remote), 'next: secvelope run -- COMMAND [ARGS...]');
  const local = { ...base, service: 'ready', address: 'http://127.0.0.1:53211' };
  assert.equal(last({ ...local, mode: 'enforce' }), 'next: secvelope run -- COMMAND [ARGS...]');
  assert.equal(last({ ...local, mode: 'audit' }), 'next: secvelope enforce (audit records policy denies but does not block them)');
});

test('status never reports an unreadable load record as "not yet observed"', () => {
  const view = statusView({ ...base, service: 'ready', address: 'http://127.0.0.1:53211',
    agentHooks: { wired: true, files: ['.claude/settings.local.json'], loadRecord: 'unreadable' } }, { cwd: root, color: false });
  const tier1 = view.split('\n').find(line => line.startsWith('  tier 1 '));
  assert.doesNotMatch(tier1, /not yet observed/);
  assert.match(tier1, /the load record \.secvelope\/agent-hooks\.json could not be read, so whether a Claude Code session loaded tier 1 is unknown/);
});

test('a connected status is upload-only: the mode row and next step are the local ones', () => {
  const view = statusView({ ...base, mode: 'audit', service: 'ready', address: 'http://127.0.0.1:53211',
    connection: { mode: 'remote', url: 'https://control.example.com', host: 'control.example.com', tenant: 'demo', agentId: 'demo-agent',
      upload: { state: 'absent', pending: 0, staged: 0, unread: 0, lastUploadAt: null, parked: 0 } } }, { cwd: root, color: false });
  const modeRow = view.split('\n').find(line => line.startsWith('  mode '));
  assert.doesNotMatch(modeRow, /connected policy/);
  assert.equal(view.split('\n').at(-1), 'next: secvelope enforce (audit records policy denies but does not block them)');
  assert.ok(view.includes('  connection  connected control.example.com · 0 pending · last upload never · parked 0'));
});

test('connection row: label rules for unknown counts, an unreadable checkpoint and an invalid file; ages', () => {
  const now = Date.parse('2026-10-12T12:00:00Z');
  const conn = upload => ({ mode: 'remote', host: 'h.example', upload });
  assert.equal(connectionRow(conn({ state: 'read', pending: null, lastUploadAt: null, parked: 0 }), now), 'connected h.example · pending unknown · last upload never · parked 0');
  assert.equal(connectionRow(conn({ state: 'unreadable', pending: null, lastUploadAt: null, parked: null }), now), 'connected h.example · pending unknown · upload checkpoint unreadable · parked unknown');
  assert.equal(connectionRow({ mode: 'invalid', error: 'REMOTE_CONNECTION_FILE_INVALID' }), '.secvelope/remote.json is not a valid connection (REMOTE_CONNECTION_FILE_INVALID); run secvelope connect again, or secvelope disconnect');
  assert.equal(connectionRow({ mode: 'local' }), 'local (not connected)');
  assert.deepEqual(['2026-10-12T11:59:50Z', '2026-10-12T11:55:00Z', '2026-10-12T09:00:00Z', '2026-10-09T12:00:00Z', null].map(at => age(at, now)),
    ['10s ago', '5m ago', '3h ago', '3d ago', 'never']);
});

test('frozen, shadow and dry-run are described and never recommend secvelope run', () => {
  const ready = { ...base, service: 'ready', address: 'http://127.0.0.1:53211' };
  for (const mode of ['frozen', 'shadow', 'dry-run']) {
    const lines = statusView({ ...ready, mode }, { cwd: root, color: false }).split('\n');
    assert.ok(lines[1].length > ('  mode        ' + mode).length, lines[1]);
    assert.ok(lines[1].includes('secvelope run refuses to launch'), lines[1]);
    assert.match(lines.at(-1), /^next: secvelope enforce/);
  }
});

// After "self-test failed", the init summary must not say "tier 1 requested" or "next: claude", and
// in audit mode a hook that never reached the gate must not print "would deny ... (audit: recorded,
// not blocked)". A failed self-test reads as tier 1 not working, names the pinned interpreter, and
// makes the fix the next step, in either mode.
test('a failed init self-test says tier 1 is not working and gives the fix as the next step', () => {
  const policy = JSON.parse(require('node:fs').readFileSync(path.join(__dirname, '../../packages/cli/lib/templates/claude-code.json'), 'utf8'));
  const result = { template: 'claude-code', hooks: { action: 'installed', command: "'/opt/fake/node' '/x/secvelope.cjs' gate", warnings: [] }, warnings: [], next: 'secvelope run claude' };
  const cases = [
    ['enforce', { code: 0, sentence: '', ms: 12 }, { ok: false, reason: 'expected exit 2 with a deny sentence in enforce mode, got exit 0 and no output' }],
    ['audit', { code: 0, sentence: '', ms: 12, decisionId: 'toolu-init-selftest-1' }, { ok: false, reason: 'the hook exited 0 with no output, but no audit record of the probe was written, so the call never reached the gate' }],
  ];
  for (const [mode, selfTest, selfTestOutcome] of cases) {
    const lines = initSummary(result, { mode, policy, projectType: 'Node', gitRoot: root, agents: ['claude'], selfTest, selfTestOutcome, hookNode: '/opt/fake/node', color: false }).split('\n');
    assert.ok(lines.includes('self-test failed  ' + selfTestOutcome.reason + '. The hook runs /opt/fake/node.'), lines.join('\n'));
    assert.ok(lines.includes('claude code  tier 1 NOT working (self-test failed)'), lines.join('\n'));
    assert.equal(lines.at(-1), 'next: fix the hook (check that /opt/fake/node --version prints v20 or newer, or put a working node first on PATH; secvelope status checks the gate), then run secvelope init again');
    const text = lines.join('\n');
    assert.doesNotMatch(text, /^would deny {2}|audit: recorded|ok self-test|first block|tier 1 requested|^next: claude$/m);
  }
  // A passing self-test keeps its lines and the plain next step.
  const passed = initSummary(result, { mode: 'audit', policy, projectType: 'Node', gitRoot: root, agents: ['claude'], selfTest: { code: 0, sentence: '', ms: 9 }, selfTestOutcome: { ok: true }, hookNode: '/opt/fake/node', color: false }).split('\n');
  assert.ok(passed.includes('would deny  Read .env in 9 ms (audit: recorded, not blocked; secvelope enforce would block it).'));
  assert.ok(passed.includes('claude code  tier 1 requested (hooks wired; confirmed on your next claude session)'));
  assert.equal(passed.at(-1), 'next: secvelope run claude');
});

// The init denies line and the SessionStart banner name only the rule groups the loaded policy has,
// never the broader 'destructive commands'.
test('the denies line is built from the loaded template and states what it enforces', () => {
  const load = name => JSON.parse(require('node:fs').readFileSync(path.join(__dirname, '../../packages/cli/lib/templates', name + '.json'), 'utf8'));
  assert.equal(deniesText(load('claude-code')), 'reading secret files; force-push, reset --hard, clean and recursive deletes of home, root or paths outside the project; direct edits to agent settings, hooks, MCP config and agent folders (commands, agents, skills); tool inputs holding listed injection or unsafe-content phrasings; personal data in calls that can send it off the machine');
  assert.equal(deniesText(load('owasp-baseline')), 'reading secret files; force-push, reset --hard, clean and recursive deletes of home, root or paths outside the project; direct edits to agent settings, hooks, MCP config and agent folders (commands, agents, skills); publishing packages; the listed data-sending calls; fetches of private and metadata addresses; tool inputs holding listed injection or unsafe-content phrasings; personal data in calls that can send it off the machine');
  for (const name of ['claude-code', 'owasp-baseline']) assert.doesNotMatch(deniesText(load(name)), /destructive commands/);
  assert.equal(deniesText({ dataAccess: {}, toolActions: {} }), '');
  // The guardrail part follows the policy's own setting: the original form and absent keys deny; audit names nothing.
  assert.equal(deniesText({ dataAccess: {}, toolActions: {}, contentGuardrails: { provider: 'local' } }), 'tool inputs holding listed injection or unsafe-content phrasings; personal data in tool inputs');
  assert.equal(deniesText({ dataAccess: {}, toolActions: {}, contentGuardrails: { provider: 'local', injection: 'audit', unsafe: 'deny', pii: 'audit' } }), 'tool inputs holding listed unsafe-content phrasings');
  assert.equal(deniesText({ dataAccess: {}, toolActions: {}, contentGuardrails: { provider: 'local', injection: 'audit', unsafe: 'audit', pii: 'audit' } }), '');
});

test('the SessionStart banner states the same enforced denies, not "destructive commands"', () => {
  const { sessionBanner } = require('../../packages/cli/lib/claude-hook.cjs');
  const policy = JSON.parse(require('node:fs').readFileSync(path.join(__dirname, '../../packages/cli/lib/templates/claude-code.json'), 'utf8'));
  const banner = sessionBanner({ mode: 'enforce', digest: 'a92d0f8b', policy });
  assert.equal(banner, 'secvelope · tier 1 loaded · enforce · policy local a92d0f8b · denies ' + deniesText(policy) + ' · subprocess commands advisory · not kernel-confined · hooks are bypassable');
  assert.doesNotMatch(banner, /destructive commands/);
  assert.match(sessionBanner({ mode: 'audit', digest: 'a92d0f8b', policy }), /AUDIT — NOT BLOCKING/);
});

test('a run whose workload hit refused file accesses says so on the summary line, in yellow, not green', () => {
  const denied = { ...report, denials: { count: 14, first: '/workspace/node_modules', signal: 'workload-output', complete: false } };
  const line = runSummary(denied, { plan, mode: 'enforce', events, cwd: root, color: false });
  assert.ok(line.includes(' · exit 0 · 14 permission error hints in workload output (first: /workspace/node_modules) — check the output; a test runner may have run nothing · '), line);
  assert.equal(line.includes('denials not observable'), false);
  const colored = runSummary(denied, { plan, mode: 'enforce', events, cwd: root, color: true });
  assert.ok(colored.includes('\u001b[33mexit 0'), 'exit 0 with refused accesses is not painted green');
  const none = runSummary({ ...report, denials: { count: 0, first: null } }, { plan, mode: 'enforce', events, cwd: root, color: false });
  assert.ok(none.includes('no refused file access in the output'), none);
});

test('a run of a policy with content guardrails says they were not applied inside it', () => {
  const report = { runId: 'r1', policySource: 'local', policySha256: 'abcdef0123', exitCode: 0, signal: null, kernel: { restricted: true, abi: 6, creation: 'existing-files-only' }, denials: { count: 0 }, notApplied: ['contentGuardrails'] };
  const line = runSummary(report, { plan: { rules: [] }, mode: 'enforce', events: null, cwd: '/', color: false });
  assert.match(line, / · content guardrails not applied in the run \(agent hook only\) · /);
  assert.doesNotMatch(runSummary({ ...report, notApplied: undefined }, { plan: { rules: [] }, mode: 'enforce', events: null, cwd: '/', color: false }), /content guardrails/);
});
