// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('./private-path');
// End to end: init --template, the standards line in init and status, secvelope policy explain and
// secvelope policy test against the project's own running gate, and a weakened policy failing it.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const BANNED = /\b(protect|protected|protects|protection|secure|secured|compliant|certified)\b/i;

// Stop is registered before removal: node:test runs t.after hooks in registration order.
function tmp(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-standard-')));
  t.after(() => stop(root));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function run(args, { env = {}, cwd } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { cwd, env: { ...process.env, SECVELOPE_TOKEN: '', PATH: '/usr/bin:/bin', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 30000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}
async function stop(project) { await run(['stop', '--project', project, '--json']).catch(() => {}); }

test('init --template owasp-baseline names the configured MCP servers, allows none of their tools and prints the standards line', async t => {
  const project = tmp(t);
  fs.writeFileSync(path.join(project, '.mcp.json'), JSON.stringify({ mcpServers: { notes: { command: 'node', args: ['notes.js'] } } }));
  const result = await run(['init', '--project', project, '--template', 'owasp-baseline', '--no-hooks', '--mode', 'enforce']);
  assert.equal(result.code, 0, result.stderr);
  const lines = result.stdout.split('\n');
  assert.ok(lines.includes('template owasp-baseline · mode enforce: denied tool calls are blocked (secvelope init --mode audit records them, does not block)'), result.stdout);
  assert.ok(lines.includes('policy   owasp-baseline@rc3 · mapped to OWASP Top 10 (Agentic 2026, LLM 2025) · secvelope policy explain'), result.stdout);
  assert.ok(lines.includes('mcp      notes (.mcp.json): its tools are denied until listed; to allow one, add mcp__notes__<tool> to toolActions.allowed in .secvelope/policy.json, then run secvelope policy accept; or run secvelope allow <receipt> after a denial'), result.stdout);
  assert.doesNotMatch(result.stdout, /mcp__<server>__\*|mcp__notes__\*/);
  assert.doesNotMatch(result.stdout, BANNED);
  const policy = JSON.parse(fs.readFileSync(path.join(project, '.secvelope', 'policy.json'), 'utf8'));
  assert.deepEqual(policy.toolActions.allowed.filter(entry => entry.startsWith('mcp__notes__')), []);
  const status = await run(['status', '--project', project]);
  assert.equal(status.code, 0, status.stderr);
  assert.ok(status.stdout.split('\n').includes('  standard    owasp-baseline@rc3 · mapped to OWASP Top 10 (Agentic 2026, LLM 2025) · secvelope policy explain'), status.stdout);
  const check = await run(['policy', 'check', '--project', project, '--json']);
  assert.equal(check.code, 0, check.stderr);
  assert.equal(JSON.parse(check.stdout).valid, true);
});

test('init --template rejects an unknown template and --json reports the MCP servers it found', async t => {
  const project = tmp(t);
  const bad = await run(['init', '--project', project, '--template', 'strict']);
  assert.equal(bad.code, 1);
  assert.match(JSON.parse(bad.stderr).message, /strict is not a policy template; the templates are default, claude-code, daily-developer, claude-default, codex-default and owasp-baseline/);
  fs.writeFileSync(path.join(project, '.mcp.json'), JSON.stringify({ mcpServers: { notes: {}, docs: {} } }));
  const result = await run(['init', '--project', project, '--template', 'owasp-baseline', '--no-hooks', '--json']);
  assert.equal(result.code, 0, result.stderr);
  const body = JSON.parse(result.stdout);
  assert.equal(body.template, 'owasp-baseline');
  assert.deepEqual(body.mcp, { servers: ['docs', 'notes'] });
  assert.equal(body.mcpAllowed, undefined);
  assert.doesNotMatch(result.stdout, /__\*/);
  // A rerun with another template keeps the existing policy and says so.
  const rerun = await run(['init', '--project', project, '--template', 'claude-code', '--no-hooks', '--json']);
  assert.equal(rerun.code, 0, rerun.stderr);
  assert.deepEqual(JSON.parse(rerun.stdout).warnings, ['This project already has a policy (owasp-baseline@rc3); --template claude-code applies only when .secvelope is created, so the existing policy was kept.']);
  assert.equal(JSON.parse(fs.readFileSync(path.join(project, '.secvelope', 'policy.json'), 'utf8')).version, 'owasp-baseline@rc3');
});

test('policy explain prints the 20-row card and what is not claimed; --json carries the same', async t => {
  const project = tmp(t);
  assert.equal((await run(['init', '--project', project, '--template', 'claude-code', '--no-hooks', '--mode', 'enforce'])).code, 0);
  const text = await run(['policy', 'explain', '--owasp', '--project', project]);
  assert.equal(text.code, 0, text.stderr);
  const out = text.stdout;
  assert.match(out, /^policy {3}claude-code@3 · sha256 [0-9a-f]{12} · \.secvelope\/policy\.json · mode enforce$/m);
  assert.match(out, /^mapped to OWASP Top 10 for Agentic Applications \(2026\) and for LLM Applications \(2025\)$/m);
  assert.equal((out.match(/^(LLM|ASI)\d\d +· /gm) || []).length, 20);
  assert.match(out, /^ASI06 · Memory & Context Poisoning +· not-addressed$/m);
  assert.match(out, /^LLM03 · Supply Chain +· limits-impact-narrow$/m);
  assert.match(out, /hooks can be bypassed/);
  assert.match(out, /Tool outputs \(web pages, file contents and command output\), where injected instructions usually arrive, are not scanned by this pre-tool hook/);
  assert.match(out, /does not detect prompt injection in what the agent reads/);
  assert.match(out, /^guards {3}content guardrails: injection deny · unsafe deny · pii egress · /m);
  assert.match(out, /not a certification/);
  assert.match(out, /CC BY-SA 4\.0/);
  assert.doesNotMatch(out, BANNED);
  const json = JSON.parse((await run(['policy', 'explain', '--project', project, '--json'])).stdout);
  assert.equal(json.policy.template, 'claude-code');
  assert.equal(json.risks.length, 20);
});

test('policy test holds on both templates, writes a private report whose receipts verify, and fails on a weakened policy', async t => {
  for (const template of ['claude-code', 'owasp-baseline']) {
    const project = tmp(t);
    assert.equal((await run(['init', '--project', project, '--template', template, '--no-hooks', '--mode', 'enforce'])).code, 0);
    const result = await run(['policy', 'test', '--owasp', '--project', project], { cwd: project });
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^claims hold for (\d+) of \1 addressed risks$/m);
    assert.match(result.stdout, /^ok {3}LLM02 Sensitive Information Disclosure +limits-impact +attack 6\/6 denied · benign 8\/8 allowed$/m);
    assert.match(result.stdout, /^ok {3}LLM01 Prompt Injection +limits-impact +attack \d\/\d denied · benign 3\/3 allowed$/m);
    assert.doesNotMatch(result.stdout, BANNED);
    const reportPath = /^report {3}(\S+) /m.exec(result.stdout)[1];
    const file = path.resolve(project, reportPath);
    assertPrivatePath(file, 0o600);
    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.equal(report.policy.template, template);
    assert.match(report.sessionId, /^secvelope-standard-test-/);
    assert.ok(report.risks.every(entry => entry.probes.every(probe => typeof probe.receipt.eventId === 'string')));
    const verify = await run(['verify', '--project', project, '--json']);
    assert.equal(verify.code, 0, verify.stdout + verify.stderr);
    assert.equal(JSON.parse(verify.stdout).valid, true);
    if (template !== 'owasp-baseline') continue;
    // Removing the agent-folder and local instruction-file rules must make ASI06 fail by name.
    const policyFile = path.join(project, '.secvelope', 'policy.json');
    const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
    policy.dataAccess.writeDeny = policy.dataAccess.writeDeny.filter(pattern => !['.claude/commands/**', 'CLAUDE.local.md', '.cursorrules'].includes(pattern));
    // A deny listed in the hard section is removed from it too, or the policy is refused.
    policy.hard.write = policy.hard.write.filter(pattern => pattern !== '.claude/commands/**');
    fs.writeFileSync(policyFile, JSON.stringify(policy, null, 2));
    // The person who edited the policy accepts it (secvelope policy accept) before testing it.
    await state.acceptPolicy(project);
    const weak = await run(['policy', 'test', '--project', project], { cwd: project });
    assert.equal(weak.code, 1, weak.stdout + weak.stderr);
    assert.match(weak.stdout, /^FAIL ASI06 Memory & Context Poisoning/m);
    assert.match(weak.stdout, /^claims fail for .*ASI06/m);
    const explained = await run(['policy', 'explain', '--project', project]);
    assert.match(explained.stdout, /^ASI06 · Memory & Context Poisoning +· not-addressed \(template: limits-impact-narrow\)$/m);
    assert.match(explained.stdout, /missing: dataAccess\.writeDeny CLAUDE\.local\.md; dataAccess\.writeDeny \.claude\/commands\/\*\*; dataAccess\.writeDeny \.cursorrules/);
  }
});

test('policy test uses the explained level: removing an unprobed mapped rule fails the risk it serves by name', async t => {
  const project = tmp(t);
  assert.equal((await run(['init', '--project', project, '--template', 'owasp-baseline', '--no-hooks', '--mode', 'enforce'])).code, 0);
  const policyFile = path.join(project, '.secvelope', 'policy.json');
  const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  policy.dataAccess.writeDeny = policy.dataAccess.writeDeny.filter(pattern => pattern !== '.windsurfrules');
  fs.writeFileSync(policyFile, JSON.stringify(policy, null, 2));
  await state.acceptPolicy(project);
  const weak = await run(['policy', 'test', '--project', project], { cwd: project });
  assert.equal(weak.code, 1, weak.stdout + weak.stderr);
  assert.match(weak.stdout, /^FAIL ASI06 Memory & Context Poisoning +not-addressed/m);
  assert.match(weak.stdout, /missing: dataAccess\.writeDeny \.windsurfrules/);
  assert.match(weak.stdout, /^claims fail for .*ASI06/m);
  assert.doesNotMatch(weak.stdout, /^ok {3}ASI06/m);
});
