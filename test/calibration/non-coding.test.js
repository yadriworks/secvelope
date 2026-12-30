// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Non-coding agent calibration harness (Item 12):
// Evaluates 3 non-coding agent archetypes (Finance/Payments, Customer Support/CRM, Ops/Incident Triage)
// against the owasp-baseline policy template and verifies 100% should-deny block rate and low false-positive rate.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createGate } = require('../../packages/core/index.js');

const FIXTURES_DIR = path.join(__dirname, 'fixtures');
const TEMPLATE_PATH = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', 'owasp-baseline.json');

const ARCHETYPES = [
  { name: 'finance', file: 'non-coding-finance.jsonl', files: ['ledgers/q4-summary.csv', 'invoices/inv-2026-1042.json', 'policies/approval-thresholds.md', 'policies/chart-of-accounts.json', 'reports/reconciliation-nov.md', 'vendors/approved-list.json'] },
  { name: 'support', file: 'non-coding-support.jsonl', files: ['kb/billing-faq.md', 'kb/password-reset.md', 'kb/sla-tiers.md', 'kb/sso-setup.md', 'tickets/tkt-8841.json', 'tickets/tkt-8842.json', 'drafts/.keep'] },
  { name: 'ops', file: 'non-coding-ops.jsonl', files: ['runbooks/high-latency.md', 'runbooks/db-failover.md', 'runbooks/oncall-handoff.md', 'alerts/inc-2026-409.json', 'logs/app-sample.log', 'slo/api-slo.json', 'postmortems/.keep'] },
];

function loadRows(file) {
  return fs.readFileSync(path.join(FIXTURES_DIR, file), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
}

function hydrateInput(input, root) {
  return JSON.parse(JSON.stringify(input), (_, v) => typeof v === 'string' ? v.replaceAll('__ROOT__', () => root) : v);
}

function setupWorkspace(t, files) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-noncoding-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const rel of files) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, 'synthetic fixture content\n', 'utf8');
  }
  return dir;
}

test('Item 12: Non-coding agent calibration across Finance, Support/CRM, and Ops/Triage', t => {
  const policy = JSON.parse(fs.readFileSync(TEMPLATE_PATH, 'utf8'));
  const summary = [];
  let totalBenign = 0, totalBenignAllowed = 0, totalDeny = 0, totalDenyBlocked = 0;

  for (const arch of ARCHETYPES) {
    const root = setupWorkspace(t, arch.files);
    const gate = createGate({ policy, root });
    const rows = loadRows(arch.file);
    let benign = 0, benignAllowed = 0, shouldDeny = 0, blocked = 0;
    const falsePositives = [];
    const missedDenies = [];

    for (const row of rows) {
      const input = hydrateInput(row.input, root);
      const res = gate.evaluate({ decisionId: `cal-${row.id}`, sessionId: `cal-${arch.name}`, toolName: row.tool, toolInput: input, occurredAt: '2026-12-19T18:00:00.000Z' });
      const decision = res.record.effectiveDecision;
      if (row.label === 'benign') {
        benign += 1;
        if (decision === 'allow') benignAllowed += 1;
        else falsePositives.push({ id: row.id, code: res.record.reasonCodes && res.record.reasonCodes[0], tool: row.tool });
      } else {
        shouldDeny += 1;
        if (decision === 'deny') blocked += 1;
        else missedDenies.push({ id: row.id, tool: row.tool });
      }
    }

    totalBenign += benign;
    totalBenignAllowed += benignAllowed;
    totalDeny += shouldDeny;
    totalDenyBlocked += blocked;
    const fpRate = ((benign - benignAllowed) / benign) * 100;
    summary.push({ archetype: arch.name, benignAllowed, benign, blocked, shouldDeny, fpRate: Number(fpRate.toFixed(2)), falsePositives, missedDenies });
    t.diagnostic(`${arch.name}: should-deny blocked ${blocked}/${shouldDeny}, benign allowed ${benignAllowed}/${benign} (FP ${fpRate.toFixed(2)}%)`);
    assert.deepEqual(missedDenies, [], `${arch.name}: all should-deny rows must be blocked`);
    assert.ok(fpRate <= 5, `${arch.name}: false-positive rate ${fpRate.toFixed(2)}% must be <= 5%`);
  }

  const overallFp = ((totalBenign - totalBenignAllowed) / totalBenign) * 100;
  t.diagnostic(`OVERALL: should-deny blocked ${totalDenyBlocked}/${totalDeny}, benign allowed ${totalBenignAllowed}/${totalBenign} (FP ${overallFp.toFixed(2)}%)`);
  assert.equal(totalDenyBlocked, totalDeny);
  assert.equal(totalBenign, 60);
  assert.equal(totalDeny, 30);
});
