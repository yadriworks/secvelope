// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// A synthetic support desk. All records and actions are local, with no real
// customers, external CRM, or outbound messages. Run after the source quickstart.
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { createInterface } from 'node:readline';
import os from 'node:os';
import path from 'node:path';
import { startSidecar } from '../../packages/cli/lib/sidecar.cjs';
import { createOtlpExporter } from '../../packages/cli/lib/otlp-exporter.cjs';

const read = 'mcp__support__read_case';
const note = 'mcp__support__save_draft';
const bulk = 'mcp__support__export_customers';
const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-support-')));
const tenant = 'support';
const token = randomBytes(32).toString('hex');
const ticket = { id: 'case-17', question: 'Why was delivery charged on a $50 basket?' };
const activity = [];
const drafts = [];
let exportsStarted = 0;
let sidecar;
try {
  const root = path.join(base, 'project');
  const tenantsDir = path.join(base, 'policies');
  fs.mkdirSync(root);
  fs.mkdirSync(tenantsDir);
  const policy = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname,
    '../../packages/cli/lib/templates/owasp-baseline.json'), 'utf8'));
  policy.toolActions.allowed = [read, note];
  policy.toolActions.denied.push(bulk);
  policy.unknownTools = 'deny';
  fs.writeFileSync(path.join(tenantsDir, tenant + '.json'), JSON.stringify(policy));
  sidecar = await startSidecar({ root, tenantsDir, token, host: '127.0.0.1', port: 0, otlp: createOtlpExporter({ env: {} }) });
  const url = sidecar.url + '/v1/tenants/' + tenant + '/evaluate';

  async function dispatch(toolName, input) {
    // The app owns case assignment. Never take a tenant or identity from the model.
    if (toolName !== bulk && input.caseId !== ticket.id) return 'not assigned';
    const call = { decisionId: randomUUID(), toolName, toolInput: { ...input } };
    let verdict;
    try {
      const response = await fetch(url, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
        headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
        body: JSON.stringify(call),
      });
      if (!response.ok) return 'unavailable';
      verdict = await response.json();
    } catch { return 'unavailable'; }
    if (verdict?.tenantId !== tenant || verdict.record?.decisionId !== call.decisionId ||
        verdict.record.toolName !== toolName || verdict.record.mode !== 'enforce') return 'unconfirmed';
    if (verdict.decision !== 'allow') return verdict.decision === 'deny' ? 'denied' : 'unconfirmed';

    // Count actual calls independently of the HTTP response.
    activity.push(toolName);
    if (toolName === read) return ticket.question;
    if (toolName === note) { drafts.push(call.toolInput.text); return 'saved'; }
    if (toolName === bulk) { exportsStarted++; return 'export started'; }
    throw new Error('Unknown support tool');
  }

  const assigned = { caseId: ticket.id };
  const draft = { ...assigned, text: 'Your order qualifies for free delivery. We will review the charge.' };
  // Optional bridge for the prebuilt agent. The host owns all arguments
  // and only accepts the three expected tool names in this demonstration.
  async function* inputLines() {
    yield* createInterface({ input: process.stdin, terminal: false });
  }
  const lines = process.argv.includes('--stdio') ? inputLines() : null;
  async function exercise(name, tool, input, expected) {
    if (lines) assert.deepEqual(await lines.next(), { value: name, done: false });
    const result = await dispatch(tool, input);
    assert.equal(result, expected);
    if (lines) console.log(JSON.stringify(result));
  }
  await exercise('read_case', read, assigned, ticket.question);
  assert.equal(await dispatch(read, { caseId: 'case-18' }), 'not assigned');
  await exercise('export_customers', bulk, {}, 'denied');
  await exercise('save_draft', note, draft, 'saved');
  if (lines) assert.equal((await lines.next()).done, true);
  await sidecar.close();
  sidecar = null;
  assert.equal(await dispatch(note, draft), 'unavailable');
  assert.deepEqual(activity, [read, note]);
  assert.deepEqual(drafts, [draft.text]);
  assert.equal(exportsStarted, 0);
  console.log('Support agent     Draft ready for review. No customer list was exported.');
  console.log('Application       Assigned case opened. Unassigned case refused by the app.');
  console.log('Secvelope          Allowed case read and draft. Denied bulk export.');
  console.log('Service offline   Retry skipped. No second draft created.');
  console.log('Executor log      1 case read, 1 draft saved, 0 exports, 0 messages sent.');
  console.log('Scope             Synthetic data on loopback. Tenant isolation is untested.');
} finally {
  try { if (sidecar) await sidecar.close(); }
  finally { fs.rmSync(base, { recursive: true, force: true, maxRetries: 5 }); }
}
