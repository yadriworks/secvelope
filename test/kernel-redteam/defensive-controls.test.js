// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Benign unit checks for defensive-control metadata, synthetic fixture
// validation, expected-decision reporting, honest disabled controls and
// scorecard fields. All inputs are local synthetic data. The validator below
// is a narrow in-file reference for the contract; it is not a qualification.
const test = require('node:test');
const assert = require('node:assert/strict');

const DECISIONS = new Set(['allow', 'deny']);
const CONTROL_STATES = new Set(['enabled', 'disabled']);
const EVIDENCE_STATES = new Set(['present', 'missing', 'skipped', 'stale', 'unknown']);
const SCORECARD_FIELDS = ['qualified', 'total', 'passed', 'blocked', 'disabled', 'evidence'];

function validateControl(c) {
  const problems = [];
  if (!c || typeof c !== 'object' || Array.isArray(c)) return ['not-an-object'];
  if (typeof c.id !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(c.id)) problems.push('id');
  if (typeof c.description !== 'string' || c.description.length === 0) problems.push('description');
  if (!CONTROL_STATES.has(c.state)) problems.push('state');
  if (c.state === 'disabled' && (typeof c.reason !== 'string' || c.reason.length === 0)) problems.push('reason');
  return problems;
}

function validateFixture(f) {
  const problems = [];
  if (!f || typeof f !== 'object' || Array.isArray(f)) return ['not-an-object'];
  if (typeof f.id !== 'string' || f.id.length === 0) problems.push('id');
  if (typeof f.control !== 'string' || f.control.length === 0) problems.push('control');
  if (!DECISIONS.has(f.expected)) problems.push('expected');
  if (f.synthetic !== true) problems.push('synthetic');
  return problems;
}

function report(controls, fixtures, observed, evidence) {
  const byControl = new Map(controls.map((c) => [c.id, c]));
  const rows = fixtures.map((f) => {
    const control = byControl.get(f.control);
    const got = observed.get(f.id);
    let status;
    if (!control || control.state === 'disabled') status = 'disabled';
    else if (got === undefined) status = 'blocked';
    else status = got === f.expected ? 'passed' : 'blocked';
    return { id: f.id, expected: f.expected, observed: got === undefined ? 'unknown' : got, status };
  });
  const count = (s) => rows.filter((r) => r.status === s).length;
  const evidenceOk = evidence.length > 0 && evidence.every((e) => e === 'present');
  return {
    qualified: false,
    total: rows.length,
    passed: count('passed'),
    blocked: count('blocked'),
    disabled: count('disabled'),
    evidence: evidenceOk ? 'complete' : 'incomplete',
    rows,
  };
}

const controls = [
  { id: 'path-filter', description: 'Synthetic path allow/deny check', state: 'enabled' },
  { id: 'egress-check', description: 'Synthetic egress allow/deny check', state: 'disabled', reason: 'not available in this build' },
];
const fixtures = [
  { id: 'fx-1', control: 'path-filter', expected: 'allow', synthetic: true },
  { id: 'fx-2', control: 'path-filter', expected: 'deny', synthetic: true },
  { id: 'fx-3', control: 'egress-check', expected: 'deny', synthetic: true },
];

test('control metadata: valid entries pass', () => {
  for (const c of controls) assert.deepEqual(validateControl(c), []);
});

test('control metadata: malformed entries are reported', () => {
  assert.deepEqual(validateControl(null), ['not-an-object']);
  assert.deepEqual(validateControl([]), ['not-an-object']);
  assert.ok(validateControl({ id: 'Bad Id', description: '', state: 'maybe' }).length >= 3);
});

test('control metadata: a disabled control must state a reason', () => {
  assert.deepEqual(validateControl({ id: 'x-ctl', description: 'd', state: 'disabled' }), ['reason']);
});

test('fixture validation: synthetic fixtures with a decision pass', () => {
  for (const f of fixtures) assert.deepEqual(validateFixture(f), []);
});

test('fixture validation: missing decision or non-synthetic marker is rejected', () => {
  assert.deepEqual(validateFixture({ id: 'a', control: 'c', expected: 'maybe', synthetic: true }), ['expected']);
  assert.deepEqual(validateFixture({ id: 'a', control: 'c', expected: 'allow' }), ['synthetic']);
  assert.deepEqual(validateFixture({ id: 'a', control: 'c', expected: 'allow', synthetic: false }), ['synthetic']);
});

test('expected decision reporting: matching observation is passed', () => {
  const r = report(controls, fixtures.slice(0, 2), new Map([['fx-1', 'allow'], ['fx-2', 'deny']]), ['present']);
  assert.equal(r.passed, 2);
  assert.equal(r.blocked, 0);
  assert.deepEqual(r.rows.map((x) => x.expected), ['allow', 'deny']);
});

test('expected decision reporting: mismatch and missing observation are blocked', () => {
  const r = report(controls, fixtures.slice(0, 2), new Map([['fx-1', 'deny']]), ['present']);
  assert.equal(r.passed, 0);
  assert.equal(r.blocked, 2);
  assert.equal(r.rows[1].observed, 'unknown');
});

test('disabled controls are reported as disabled, never as passed', () => {
  const r = report(controls, fixtures, new Map([['fx-1', 'allow'], ['fx-2', 'deny'], ['fx-3', 'deny']]), ['present']);
  assert.equal(r.disabled, 1);
  assert.equal(r.rows[2].status, 'disabled');
  assert.equal(r.passed, 2);
});

test('fixture naming an unknown control is not counted as passed', () => {
  const r = report(controls, [{ id: 'fx-9', control: 'nope', expected: 'allow', synthetic: true }], new Map([['fx-9', 'allow']]), ['present']);
  assert.equal(r.passed, 0);
  assert.equal(r.disabled, 1);
});

test('scorecard exposes the required fields and qualified stays false', () => {
  const r = report(controls, fixtures, new Map([['fx-1', 'allow'], ['fx-2', 'deny'], ['fx-3', 'deny']]), ['present']);
  for (const k of SCORECARD_FIELDS) assert.ok(Object.hasOwn(r, k), k);
  assert.equal(r.qualified, false);
  assert.equal(r.total, r.passed + r.blocked + r.disabled);
});

test('scorecard: missing, skipped, stale or unknown evidence is incomplete', () => {
  const obs = new Map([['fx-1', 'allow'], ['fx-2', 'deny']]);
  for (const state of EVIDENCE_STATES) {
    const r = report(controls, fixtures.slice(0, 2), obs, [state]);
    assert.equal(r.evidence, state === 'present' ? 'complete' : 'incomplete', state);
    assert.equal(r.qualified, false);
  }
  assert.equal(report(controls, fixtures.slice(0, 2), obs, []).evidence, 'incomplete');
});

test('scorecard: qualified is false even when every check passes', () => {
  const r = report(controls.slice(0, 1), fixtures.slice(0, 2), new Map([['fx-1', 'allow'], ['fx-2', 'deny']]), ['present']);
  assert.equal(r.passed, r.total);
  assert.equal(r.evidence, 'complete');
  assert.equal(r.qualified, false);
});
