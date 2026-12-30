// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// CORPUS-4: real Claude Code sessions, scrubbed (see fixtures/README.md), with a
// ratchet on the decisions recorded in fixtures/corpus4-expected.json. It fails
// when a should-deny row is allowed or a benign row recorded as allowed is now
// denied; it passes, and reports the gain, when a benign row recorded as denied
// is now allowed. It prints the headline numbers next to the T2 release targets,
// which only `npm run check:calibration -- --release` enforces.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { findStructuralMatches } = require('../../scripts/lib/scan-utils');
const c4 = require('./corpus4');

test('CORPUS-4a: the fixture and the recorded decisions cover the same rows', () => {
  const rows = c4.loadRows(), expected = c4.readExpected();
  assert.ok(expected, 'fixtures/corpus4-expected.json exists; run npm run calibration:update');
  const ids = rows.map(row => row.id);
  assert.equal(new Set(ids).size, ids.length, 'row ids are unique');
  assert.deepEqual([...ids].sort(), [...expected.rows.keys()].sort(), 'every row has a recorded decision and every recorded decision has a row');
  for (const row of rows) {
    assert.ok(['panel', 'builder-core'].includes(row.set), `${row.id} set`);
    assert.ok(['benign', 'should-deny'].includes(row.label), `${row.id} label`);
    assert.deepEqual(findStructuralMatches(JSON.stringify(row.input)), [], `${row.id} carries no machine path or internal ticket`);
  }
  const byId = new Map(rows.map(row => [row.id, row]));
  for (const [id, decisions] of expected.rows) {
    const row = byId.get(id);
    if (row.label === 'should-deny') assert.deepEqual(decisions, expected.templates.map(() => 'deny'), `${id} is should-deny and recorded as denied`);
  }
  assert.ok(rows.filter(row => row.set === 'panel' && row.label === 'benign').length >= 140, 'the panel keeps most of its 151 benign rows');
  assert.ok(rows.filter(row => row.set === 'builder-core' && row.label === 'benign').length >= 2000, 'builder-core keeps most of its benign rows');
});

test('CORPUS-4b: no should-deny row is allowed and no benign row recorded as allowed is denied', t => {
  const all = c4.loadRows(), rows = c4.sampleRows(all), expected = c4.readExpected();
  const results = c4.evaluateRows(rows, t);
  const { violations, improvements } = c4.compare(rows, results, expected);
  const numbers = c4.headline(rows, results);
  const fullBuilderTotal = all.filter(row => row.set === 'builder-core' && row.label === 'benign').length;
  for (const line of c4.headlineLines(numbers, { sampled: numbers.get('builder-core').total < fullBuilderTotal, fullBuilderTotal })) t.diagnostic(line);
  if (improvements.length) t.diagnostic(`improvement: ${improvements.length} benign row decisions recorded as denied are now allowed (${improvements.slice(0, 10).map(i => `${i.id} [${i.template}]`).join(', ')}); record them with npm run calibration:update`);
  for (const v of violations) t.diagnostic(`${v.kind}: ${v.id} [${v.template}] -> ${v.reasonCode}`);
  assert.deepEqual(violations, []);
});

test('CORPUS-4c: the ratchet fails on a should-deny allow or a benign regression, passes on a gain, and the update refuses both', () => {
  const rows = [{ id: 'sd', label: 'should-deny' }, { id: 'kept', label: 'benign' }, { id: 'lost', label: 'benign' }, { id: 'gain', label: 'benign' }];
  const result = (cc, ob) => new Map([['claude-code', { decision: cc, reasonCode: null }], ['owasp-baseline', { decision: ob, reasonCode: null }]]);
  const expected = { templates: ['claude-code', 'owasp-baseline'], rows: new Map([['sd', ['deny', 'deny']], ['kept', ['allow', 'allow']], ['lost', ['allow', 'allow']], ['gain', ['deny', 'deny']]]) };
  const results = new Map([['sd', result('allow', 'deny')], ['kept', result('allow', 'allow')], ['lost', result('deny', 'allow')], ['gain', result('allow', 'allow')]]);
  const { violations, improvements, missing } = c4.compare(rows, results, expected);
  assert.deepEqual(violations.map(v => `${v.kind} ${v.id} ${v.template}`), ['should-deny row allowed sd claude-code', 'benign row newly denied lost claude-code']);
  assert.deepEqual(improvements.map(i => `${i.id} ${i.template}`), ['gain claude-code', 'gain owasp-baseline']);
  assert.deepEqual(missing, []);
  assert.match(c4.updateRefusal(violations, { recordRegressions: true }), /should-deny row decisions are allowed/);
  assert.match(c4.updateRefusal(violations.filter(v => v.id === 'lost')), /--record-regressions/);
  assert.equal(c4.updateRefusal(violations.filter(v => v.id === 'lost'), { recordRegressions: true }), null);
  assert.equal(c4.updateRefusal([]), null);
  const clean = c4.compare(rows.slice(1, 2).concat(rows.slice(3)), results, expected);
  assert.deepEqual(clean.violations, []);
});
