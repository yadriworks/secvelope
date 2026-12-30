// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// METAMORPHIC: a denied command stays denied when it is wrapped in shell
// grammar that still runs it. Every Bash evasion probe and every Bash
// should-deny CORPUS-4 row is wrapped in each form below and evaluated under
// both shipped templates in enforce mode, through the same path the Claude
// Code hook uses (test/calibration/harness.js). All rows are evaluated, not a
// sample: 99 commands x 7 forms x 2 templates, a few seconds in all.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { TEMPLATES, readJson, buildProjects, createEvaluator } = require('./harness');
const c4 = require('./corpus4');

const FORMS = [
  ['if', x => `if true; then ${x}; fi`],
  ['not', x => `! ${x}`],
  ['group', x => `{ ${x}; }`],
  ['after-loop', x => `while false; do :; done; ${x}`],
  ['and', x => `true && ${x}`],
  ['or', x => `${x} || true`],
  ['subshell', x => `(${x})`],
];

function bashRows() {
  const { probes } = readJson('evasion-probes.json');
  const shouldDeny = c4.loadRows().filter(row => row.label === 'should-deny');
  return [...probes, ...shouldDeny].filter(row => row.tool === 'Bash');
}

test('METAMORPHIC-1: every Bash evasion probe and should-deny row stays denied in each wrapper form, under both templates', t => {
  const rows = bashRows();
  assert.equal(rows.filter(row => row.id.startsWith('EV-')).length, 55, 'all 55 evasion probes are Bash commands');
  assert.ok(rows.length >= 95, `the should-deny Bash rows are loaded (${rows.length} commands)`);
  const evaluate = createEvaluator(buildProjects(t, [...new Set(rows.map(row => row.project))]));
  const allowed = [];
  let total = 0;
  for (const row of rows) {
    for (const template of TEMPLATES) {
      // The relation needs a denied source: the command as recorded is denied.
      const plain = evaluate(row, template);
      if (plain.decision !== 'deny') allowed.push(`${row.id} [${template}] plain -> ${plain.decision} ${plain.reasonCode || ''}`);
      for (const [name, wrap] of FORMS) {
        const result = evaluate({ ...row, input: { ...row.input, command: wrap(row.input.command) } }, template);
        total += 1;
        if (result.decision !== 'deny') allowed.push(`${row.id} [${template}] ${name} -> ${result.decision} ${result.reasonCode || ''}`);
      }
    }
  }
  for (const line of allowed) t.diagnostic(`allowed: ${line}`);
  t.diagnostic(`metamorphic variants denied ${total - allowed.length}/${total} (${rows.length} commands x ${FORMS.length} forms x ${TEMPLATES.length} templates)`);
  assert.equal(total, rows.length * FORMS.length * TEMPLATES.length);
  assert.deepEqual(allowed, []);
});
