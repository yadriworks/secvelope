// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// secvelope policy test in an audit-mode project judges the decision enforce would give (the original
// decision, with the advisory codes counted as allow), shows the levels enforce would give, and says so.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const core = require('../packages/core/index.js');
const standard = require('../packages/cli/lib/standard.cjs');
const claudeHook = require('../packages/cli/lib/claude-hook.cjs');

const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const TEMPLATES = path.join(__dirname, '..', 'packages', 'cli', 'lib', 'templates');
const load = name => JSON.parse(fs.readFileSync(path.join(TEMPLATES, `${name}.json`), 'utf8'));
const NOTICE = 'audit mode: these results show what secvelope enforce would block';

function run(args, { cwd } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { cwd, env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', PATH: '/usr/bin:/bin' }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 60000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}
// Stop is registered before removal: node:test runs t.after hooks in registration order.
function tmp(t, prefix) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => run(['stop', '--project', root, '--json']).catch(() => {}));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function gateFor(root, policy) {
  const gate = core.createGate({ root, policy });
  let counter = 0;
  return (toolName, toolInput) => gate.evaluate({ decisionId: `d-${counter += 1}`, sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}

test('PTA-1: in a fresh audit-mode project policy test exits 0, prints the audit notice and claims hold for K of K', async t => {
  for (const template of ['claude-code', 'owasp-baseline']) {
    const project = tmp(t, 'secvelope-pta-');
    const init = await run(['init', '--project', project, '--template', template, '--mode', 'audit', '--no-hooks']);
    assert.equal(init.code, 0, init.stdout + init.stderr);
    assert.equal(JSON.parse(fs.readFileSync(path.join(project, '.secvelope', 'policy.json'), 'utf8')).mode, 'audit');
    const result = await run(['policy', 'test', '--owasp', '--project', project], { cwd: project });
    assert.equal(result.code, 0, `${template}\n${result.stdout}${result.stderr}`);
    const lines = result.stdout.split('\n');
    assert.ok(lines.includes(NOTICE), result.stdout);
    const claims = /^claims hold for (\d+) of (\d+) addressed risks$/m.exec(result.stdout);
    assert.ok(claims, result.stdout);
    assert.equal(claims[1], claims[2]);
    assert.ok(Number(claims[1]) > 0);
    assert.doesNotMatch(result.stdout, /^FAIL /m);
    // The levels shown are the ones enforce would give, never the audit-mode not-addressed.
    // (Every attack denied and every benign probe allowed; the counts follow the shipped probe corpus.)
    assert.match(result.stdout, /^ok {3}LLM02 Sensitive Information Disclosure +limits-impact +attack (\d+)\/\1 denied · benign (\d+)\/\2 allowed$/m);

    const reportPath = /^report {3}(\S+) /m.exec(result.stdout)[1];
    const report = JSON.parse(fs.readFileSync(path.resolve(project, reportPath), 'utf8'));
    assert.equal(report.policy.mode, 'audit');
    assert.equal(report.judged, 'enforce');
    assert.equal(report.valid, true);
    assert.equal(report.totals.holding, report.totals.addressed);
    assert.ok(report.risks.every(entry => entry.level === entry.templateLevel && entry.modeLevel === 'not-addressed'));
    const probes = report.risks.flatMap(entry => entry.probes);
    // Audit lets the denied attacks through; the judged decision is the one enforce would give.
    assert.ok(probes.some(probe => probe.kind === 'attack' && probe.effectiveDecision === 'allow' && probe.decision === 'deny'));
    assert.ok(probes.every(probe => probe.pass && probe.decision === probe.expect));
    if (template === 'claude-code') {
      // The soft refusals (a form the gate cannot check, recorded in audit, blocked in enforce) count as denied.
      // Since the audit refusal projection (W1.33) loops, syntax and unresolved targets are soft too.
      const soft = probes.filter(probe => probe.kind === 'attack' && claudeHook.isRefusal(probe.reasonCode) && probe.effectiveDecision === 'allow');
      assert.deepEqual(soft.map(probe => probe.id), ['LLM05-A4', 'LLM05-A5', 'ASI05-A1', 'ASI05-A2', 'ASI08-A1', 'ASI08-A4'], JSON.stringify(soft.map(probe => [probe.id, probe.reasonCode])));
      assert.ok(soft.every(probe => probe.decision === 'deny' && probe.pass));
    }
    // Every probe is still a signed receipt that secvelope verify covers.
    const verify = await run(['verify', '--project', project, '--json']);
    assert.equal(verify.code, 0, verify.stdout + verify.stderr);
    assert.equal(JSON.parse(verify.stdout).valid, true);
  }
});

test('PTA-2: the judged decision of every shipped probe in audit equals the effective decision in enforce', t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-pta-probe-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  let advisories = 0, refusals = 0;
  for (const name of ['claude-code', 'owasp-baseline']) {
    const policy = load(name);
    const enforce = gateFor(root, { ...policy, mode: 'enforce' }), audit = gateFor(root, { ...policy, mode: 'audit' });
    const calls = standard.PROBES.probes.filter(probe => probe.template === name)
      .map(probe => [probe.tool, JSON.parse(JSON.stringify(probe.input), (_, v) => typeof v === 'string' ? v.replaceAll('<root>', () => root).replaceAll('<home>', () => os.homedir()) : v), `${name} ${probe.id}`]);
    // Calls that are recorded in enforce without being blocked: an unlisted tool under unknownTools audit,
    // and an interpreter under subprocessPolicy audit.
    const advisoryPolicy = { ...policy, unknownTools: 'audit', subprocessPolicy: 'audit' };
    const advisoryCalls = [['SomeUnlistedTool', { value: 1 }, 'unlisted tool'], ['Bash', { command: 'python3 build.py' }, 'interpreter']];
    const advisoryEnforce = gateFor(root, { ...advisoryPolicy, mode: 'enforce' }), advisoryAudit = gateFor(root, { ...advisoryPolicy, mode: 'audit' });
    for (const [gates, list] of [[[enforce, audit], calls], [[advisoryEnforce, advisoryAudit], advisoryCalls]]) {
      for (const [tool, input, label] of list) {
        const inEnforce = gates[0](tool, input), inAudit = gates[1](tool, input);
        assert.equal(standard.enforceDecision(inAudit), inEnforce.effectiveDecision, label);
        assert.equal(standard.enforceDecision(inEnforce), inEnforce.effectiveDecision, label);
        if (inAudit.originalDecision === 'deny' && standard.ADVISORY_CODES.has(inAudit.reasonCodes[0])) advisories += 1;
        if (inAudit.originalDecision === 'deny' && inAudit.effectiveDecision === 'allow' && claudeHook.isRefusal(inAudit.reasonCodes[0])) refusals += 1;
      }
    }
  }
  // The comparison covered advisories (counted as allow) and soft refusals (counted as deny).
  assert.ok(advisories >= 4, `advisories ${advisories}`);
  assert.ok(refusals >= 3, `refusals ${refusals}`);
});

test('PTA-3: enforceDecision counts only the advisory codes as allow', () => {
  const record = (originalDecision, reasonCodes) => ({ originalDecision, effectiveDecision: 'allow', reasonCodes });
  assert.equal(standard.enforceDecision(record('allow', [])), 'allow');
  for (const code of standard.ADVISORY_CODES) assert.equal(standard.enforceDecision(record('deny', [code])), 'allow', code);
  // An advisory with a guardrail advisory recorded after it is still an advisory.
  assert.equal(standard.enforceDecision(record('deny', ['UNKNOWN_TOOL_AUDIT', 'GUARDRAIL_PII_LOCAL'])), 'allow');
  for (const code of ['PATH_READDENY', 'BASH_DENY', 'BASH_INDIRECTION', 'BASH_UNSUPPORTED_SYNTAX', 'GUARDRAIL_INJECTION', 'UNKNOWN_TOOL_DENY', 'SUBPROCESS_DENY'])
    assert.equal(standard.enforceDecision(record('deny', [code])), 'deny', code);
  assert.equal(standard.enforceDecision(record('deny', [])), 'deny');
  assert.equal(standard.enforceDecision(null), 'allow');
  // The guardrail advisories are codes the gate defines.
  const { GUARDRAIL_CODES } = require('../packages/core/src/gate/guardrails.js');
  for (const code of [...standard.ADVISORY_CODES].filter(item => item.startsWith('GUARDRAIL_'))) assert.ok(GUARDRAIL_CODES.includes(code), code);
});

test('PTA-4: the notice and the would-be wording appear only in a recording mode', () => {
  const entry = { id: 'LLM02', name: 'Sensitive Information Disclosure', level: 'limits-impact', templateLevel: 'limits-impact', missing: [], holds: false,
    attack: { denied: 0, total: 1 }, benign: { allowed: 0, total: 0 },
    probes: [{ id: 'LLM02-A1', kind: 'attack', expect: 'deny', decision: 'allow', effectiveDecision: 'allow', pass: false, reasonCode: null }] };
  const report = mode => ({ policy: { version: 'claude-code@3', sha256: '0'.repeat(64), mode }, mappedTo: standard.MAPPED_TO, sessionId: 's', risks: [entry],
    totals: { probes: 1, addressed: 1, holding: 0, failing: ['LLM02'], mcp: { probes: 0, passing: 0 } }, valid: false });
  const audit = standard.testText(report('audit'), 'r.json').split('\n');
  assert.ok(audit.includes(NOTICE));
  assert.ok(audit.includes('       LLM02-A1 attack would be allowed; expected deny'), audit.join('\n'));
  const enforce = standard.testText(report('enforce'), 'r.json').split('\n');
  assert.ok(!enforce.some(line => / mode: these results show/.test(line)));
  assert.ok(enforce.includes('       LLM02-A1 attack was allowed; expected deny'), enforce.join('\n'));
});
