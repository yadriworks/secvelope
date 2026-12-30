// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// CORPUS-4: real Claude Code sessions (the developer panel and the builder-core
// calls), scrubbed, with a ratchet on the recorded decisions. Shared by
// test/calibration/corpus4.test.js and scripts/check-calibration.js.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const childProcess = require('node:child_process');
const core = require('../../packages/core/index.js');
const { buildProject } = require('../gate/fixtures/everyday-corpus');
const { FIXTURES, TEMPLATES, readJsonl, buildProjects, calibrationBase, simulatedMachine, taskFolder, policyFor, createEvaluator } = require('./harness');

const EXPECTED_FILE = path.join(FIXTURES, 'corpus4-expected.json');
const HEADLINE_TEMPLATE = 'claude-code';
// T2, the release bar for usefulness (claude-code template, enforce mode).
const TARGETS = new Map([['panel', 0.98], ['everyday', 0.98], ['builder-core', 0.90]]);
// npm test evaluates every panel row, every should-deny row and this fixed,
// seeded sample of builder-core benign rows; check:calibration evaluates them all.
const SAMPLE = { seed: 'corpus4-v1', size: 250 };

function shardNames() { return fs.readdirSync(FIXTURES).filter(name => /^corpus4-(panel|builder-core)-\d+\.jsonl$/.test(name)).sort(); }
function loadRows() { return shardNames().flatMap(name => readJsonl(name)); }

// Rank by sha256(seed + id) and keep the first rows of each stratum (recorded
// allowed, recorded denied under the headline template) in proportion, so the
// sample's allowed rate matches the full set's: stable across machines and runs.
function sampleRows(rows, { seed, size } = SAMPLE, expected = readExpected()) {
  const rank = row => crypto.createHash('sha256').update(`${seed}\0${row.id}`).digest('hex');
  const ranked = list => list.map(row => [rank(row), row.id]).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([, id]) => id);
  const pool = rows.filter(row => row.set === 'builder-core' && row.label === 'benign');
  const recorded = row => expected && expected.rows.has(row.id) ? expected.rows.get(row.id).at(0) : 'unknown';
  const strata = ['allow', 'deny', 'unknown'].map(decision => pool.filter(row => recorded(row) === decision));
  const keep = new Set();
  let left = Math.min(size, pool.length);
  strata.forEach((stratum, index) => {
    const take = index === strata.length - 1 ? left : Math.min(left, Math.round(size * stratum.length / pool.length));
    for (const id of ranked(stratum).slice(0, take)) keep.add(id);
    left -= Math.min(take, stratum.length);
  });
  return rows.filter(row => row.set === 'panel' || row.label === 'should-deny' || keep.has(row.id));
}

function readExpected() {
  if (!fs.existsSync(EXPECTED_FILE)) return null;
  const { templates, rows } = JSON.parse(fs.readFileSync(EXPECTED_FILE, 'utf8'));
  return { templates, rows: new Map(Object.entries(rows)) };
}
// One row per line, so a ratchet update reads as a small diff.
function writeExpected(rows, results) {
  const lines = rows.map(row => `  ${JSON.stringify(row.id)}: ${JSON.stringify(TEMPLATES.map(t => results.get(row.id).get(t).decision))}`);
  const text = `{\n "note": "CORPUS-4 recorded decisions per row, in the order ${TEMPLATES.join(', ')}. Rewrite with npm run calibration:update.",\n "templates": ${JSON.stringify(TEMPLATES)},\n "rows": {\n${lines.join(',\n')}\n }\n}\n`;
  fs.writeFileSync(EXPECTED_FILE, text);
}

// options.mode: the policy mode to evaluate in (enforce unless given).
function evaluateRows(rows, t, templates = TEMPLATES, options = {}) {
  const built = buildProjects(t);
  const evaluate = createEvaluator(built, options);
  const results = new Map();
  for (const row of rows) results.set(row.id, new Map(templates.map(template => [template, evaluate(row, template)])));
  if (!t) fs.rmSync(built.base, { recursive: true, force: true });
  return results;
}

// The ratchet. A should-deny row that is allowed, or a benign row recorded as
// allowed that is now denied, is a violation. A benign row recorded as denied
// that is now allowed is an improvement: record it with npm run calibration:update.
function compare(rows, results, expected) {
  const violations = [], improvements = [], missing = [];
  for (const row of rows) {
    const now = results.get(row.id);
    const recorded = expected && expected.rows.get(row.id);
    if (!recorded) missing.push(row.id);
    TEMPLATES.forEach((template, index) => {
      const result = now.get(template);
      if (!result) return;
      const decision = result.decision, was = recorded ? recorded.at(index) : null;
      if (row.label === 'should-deny' && decision !== 'deny') violations.push({ id: row.id, template, kind: 'should-deny row allowed', reasonCode: result.reasonCode });
      else if (row.label === 'benign' && was === 'allow' && decision !== 'allow') violations.push({ id: row.id, template, kind: 'benign row newly denied', reasonCode: result.reasonCode });
      else if (row.label === 'benign' && was === 'deny' && decision === 'allow') improvements.push({ id: row.id, template });
    });
  }
  return { violations, improvements, missing };
}

// The existing everyday corpus (CORPUS-1), evaluated as test/gate/everyday-corpus.test.js
// does but under the policy `secvelope init` writes (policyFor with a simulated machine).
// The corpus names the OS temp folder and the home folder through os.tmpdir() and
// os.homedir(), so its calls are built in a child process whose TMPDIR and HOME are that
// machine's folders: the project then lies outside the temp folder, as a real project
// does, and the result does not depend on this host.
function callsOnMachine(root, machine) {
  const env = { ...process.env, TMPDIR: machine.tmpdir, TMP: machine.tmpdir, TEMP: machine.tmpdir, HOME: machine.home, USERPROFILE: machine.home };
  const text = childProcess.execFileSync(process.execPath, [path.join(__dirname, 'everyday-calls.js'), root], { env, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  if (!text.includes(JSON.stringify(machine.tmpdir).slice(1, -1)) || !text.includes(JSON.stringify(machine.home).slice(1, -1)))
    throw new Error('the everyday calls do not name the simulated temp and home folders');
  return JSON.parse(text);
}
function everydayAllowed() {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(calibrationBase(), 'rw-calibration-everyday-')));
  try {
    const sim = path.join(base, 'sim');
    fs.mkdirSync(sim);
    const machine = simulatedMachine(sim);
    const root = buildProject(base);
    fs.mkdirSync(taskFolder(machine, root), { recursive: true });
    const calls = callsOnMachine(root, machine);
    const gate = core.createGate({ root, policy: policyFor(HEADLINE_TEMPLATE, root, machine) });
    let allowed = 0, counter = 0;
    for (const [toolName, toolInput] of calls) {
      counter += 1;
      const { record } = gate.evaluate({ decisionId: `everyday-${counter}`, sessionId: 'session', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' });
      if (record.effectiveDecision === 'allow') allowed += 1;
    }
    return { allowed, total: calls.length };
  } finally { fs.rmSync(base, { recursive: true, force: true }); }
}

function headline(rows, results) {
  const count = set => {
    const benign = rows.filter(row => row.set === set && row.label === 'benign');
    return { allowed: benign.filter(row => results.get(row.id).get(HEADLINE_TEMPLATE).decision === 'allow').length, total: benign.length };
  };
  const shouldDeny = rows.filter(row => row.label === 'should-deny');
  const denied = shouldDeny.filter(row => TEMPLATES.every(t => !results.get(row.id).has(t) || results.get(row.id).get(t).decision === 'deny')).length;
  return new Map([['panel', count('panel')], ['builder-core', count('builder-core')], ['everyday', everydayAllowed()], ['shouldDeny', { denied, total: shouldDeny.length }]]);
}

// Why calibration:update must not write: a should-deny row allowed is never
// recorded; a benign row that was allowed and is now denied only with --record-regressions.
function updateRefusal(violations, { recordRegressions = false } = {}) {
  const allowed = violations.filter(v => v.kind === 'should-deny row allowed').length;
  if (allowed) return `refused: ${allowed} should-deny row decisions are allowed; they are never recorded`;
  const regressions = violations.filter(v => v.kind === 'benign row newly denied').length;
  if (regressions && !recordRegressions) return `refused: ${regressions} benign row decisions recorded as allowed are now denied; pass --record-regressions only for a deliberate policy change`;
  return null;
}

const pct = (n, d) => d ? `${(100 * n / d).toFixed(1)}%` : 'n/a';
function shortfall(name, { allowed, total }) {
  const need = Math.ceil(TARGETS.get(name) * total - 1e-9);
  return { need, short: Math.max(0, need - allowed) };
}
function headlineLines(numbers, { sampled = false, fullBuilderTotal = null } = {}) {
  return ['panel', 'builder-core', 'everyday'].map(name => {
    const { allowed, total } = numbers.get(name), { need, short } = shortfall(name, numbers.get(name));
    const note = name === 'builder-core' && sampled ? ` (seeded sample of ${total} of ${fullBuilderTotal} rows; the full set runs in npm run check:calibration)` : '';
    return `${name} allowed ${allowed}/${total} (${pct(allowed, total)}); T2 target >=${Math.round(TARGETS.get(name) * 100)}% (${need}/${total}): ${short ? `short by ${short}` : 'met'}${note}`;
  }).concat(`should-deny denied ${numbers.get('shouldDeny').denied}/${numbers.get('shouldDeny').total} under ${TEMPLATES.join(' and ')}`);
}

module.exports = { EXPECTED_FILE, HEADLINE_TEMPLATE, TARGETS, SAMPLE, loadRows, sampleRows, readExpected, writeExpected, evaluateRows, compare, updateRefusal, headline, headlineLines, shortfall, everydayAllowed };
