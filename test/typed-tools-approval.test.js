// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');
const { loadPolicy, createGate } = require('../packages/core/index.js');
const state = require('../packages/cli/lib/state.cjs');

const root = path.resolve(__dirname, '..');
const bin = path.join(root, 'packages', 'cli', 'bin', 'secvelope.cjs');

const HUMAN_PRESENT = path.join(root, 'test', 'helpers', 'human-present.cjs');
// secvelope approve is a person's decision (lib/presence.cjs); the test-only preload stands in for a person at a terminal.
function runCli(args, { cwd = root, input = null, env = process.env, extraNodeArgs = args[0] === 'approve' ? ['--require', HUMAN_PRESENT] : [] } = {}) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [...(extraNodeArgs||[]), bin, ...args], { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', d => { stdout += d; });
    child.stderr.on('data', d => { stderr += d; });
    if (input !== null) child.stdin.end(typeof input === 'string' ? input : JSON.stringify(input));
    else child.stdin.end();
    child.on('close', code => resolve({ code, stdout, stderr }));
  });
}

function makeCall(toolName, toolInput, seq = 1) {
  return {
    decisionId: `dec-typed-${seq}`,
    sessionId: 'sess-typed',
    toolName,
    toolInput,
    occurredAt: '2026-12-19T13:00:00.000Z',
  };
}

test('AGT-4: typed argument rules enforce maxAmount/min/max, allowlist/denylist, domains, record IDs, and patterns', t => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-typed-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const policy = loadPolicy({
    schemaVersion: '1.0',
    agentId: 'finance-agent',
    mode: 'enforce',
    identity: { role: 'developer' },
    dataAccess: { readAllow: ['**'], readDeny: ['.env'], writeAllow: ['**'], writeDeny: ['.env'], requireExplicitAllow: true },
    toolActions: {
      allowed: ['mcp__payments__*', 'mcp__crm__*', 'WebFetch'],
      denied: [],
      api: {
        allow: ['POST https://api.stripe.com/v1/*', 'GET https://api.company.com/*'],
        deny: ['https://evil.example/*'],
        allowedMethods: ['GET', 'HEAD', 'POST'],
        allowedDomains: ['api.stripe.com', '*.company.com'],
        deniedDomains: ['blocked.company.com'],
      },
      argumentRules: [
        { tool: 'mcp__payments__charge', argument: 'amount', min: 1, maxAmount: 1000, required: true, reason: 'Charges must be between $1 and $1000' },
        { tool: 'mcp__payments__charge', argument: 'currency', allowlist: ['USD', 'EUR'], denylist: ['BTC'] },
        { tool: 'mcp__payments__charge', argument: 'recipient.email', allowedDomains: ['*.company.com', 'vendor.org'], deniedDomains: ['untrusted.company.com'] },
        { tool: 'mcp__crm__update', argument: 'recordId', allowedRecordIds: ['rec_*', 'ord_*'] },
        { tool: 'mcp__crm__update', argument: 'code', pattern: '^[A-Z]{3}-[0-9]{4}$', denyPattern: 'DROP' },
      ],
    },
    unknownTools: 'deny',
    subprocessPolicy: 'audit',
  });
  const gate = createGate({ policy, root: dir });

  // Valid payment call passes
  const okCharge = gate.evaluate(makeCall('mcp__payments__charge', { amount: 250, currency: 'USD', recipient: { email: 'ap@finance.company.com' } }, 1));
  assert.equal(okCharge.record.effectiveDecision, 'allow');

  // Exceeds maxAmount -> ARGUMENT_DENY
  const overMax = gate.evaluate(makeCall('mcp__payments__charge', { amount: 1500, currency: 'USD', recipient: { email: 'ap@finance.company.com' } }, 2));
  assert.equal(overMax.record.effectiveDecision, 'deny');
  assert.equal(overMax.record.reasonCodes.at(0), 'ARGUMENT_DENY');

  // Below min -> ARGUMENT_DENY
  const underMin = gate.evaluate(makeCall('mcp__payments__charge', { amount: 0, currency: 'USD', recipient: { email: 'ap@finance.company.com' } }, 3));
  assert.equal(underMin.record.effectiveDecision, 'deny');

  // Disallowed currency -> ARGUMENT_DENY
  const badCurr = gate.evaluate(makeCall('mcp__payments__charge', { amount: 50, currency: 'GBP', recipient: { email: 'ap@finance.company.com' } }, 4));
  assert.equal(badCurr.record.effectiveDecision, 'deny');

  // Denied domain -> ARGUMENT_DENY
  const badDomain = gate.evaluate(makeCall('mcp__payments__charge', { amount: 50, currency: 'USD', recipient: { email: 'x@untrusted.company.com' } }, 5));
  assert.equal(badDomain.record.effectiveDecision, 'deny');

  // Outside allowedDomains -> ARGUMENT_DENY
  const outsideDomain = gate.evaluate(makeCall('mcp__payments__charge', { amount: 50, currency: 'USD', recipient: { email: 'x@attacker.io' } }, 6));
  assert.equal(outsideDomain.record.effectiveDecision, 'deny');

  // Record ID glob + regex pattern
  const okCrm = gate.evaluate(makeCall('mcp__crm__update', { recordId: 'ord_9912', code: 'INV-2026' }, 7));
  assert.equal(okCrm.record.effectiveDecision, 'allow');
  const badRec = gate.evaluate(makeCall('mcp__crm__update', { recordId: 'usr_admin', code: 'INV-2026' }, 8));
  assert.equal(badRec.record.effectiveDecision, 'deny');
  const badPat = gate.evaluate(makeCall('mcp__crm__update', { recordId: 'rec_1', code: 'bad' }, 9));
  assert.equal(badPat.record.effectiveDecision, 'deny');

  // Policy-allowed HTTP POST vs denied HTTP DELETE / denied domain
  const okPost = gate.evaluate(makeCall('WebFetch', { url: 'https://api.stripe.com/v1/charges', method: 'POST', prompt: '' }, 10));
  assert.equal(okPost.record.effectiveDecision, 'allow');
  const denyDelete = gate.evaluate(makeCall('WebFetch', { url: 'https://api.stripe.com/v1/charges', method: 'DELETE', prompt: '' }, 11));
  assert.equal(denyDelete.record.effectiveDecision, 'deny');
  assert.equal(denyDelete.record.reasonCodes.at(0), 'API_METHOD_NOT_ALLOWED');
  const denySubdomain = gate.evaluate(makeCall('WebFetch', { url: 'https://blocked.company.com/api', method: 'GET', prompt: '' }, 12));
  assert.equal(denySubdomain.record.effectiveDecision, 'deny');
  assert.equal(denySubdomain.record.reasonCodes.at(0), 'API_DENY');
});

test('Item 9: approval-required outcome exits 3, signs receipt, notifies webhook, and unlocks once via secvelope approve + --approval-token', async t => {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-apr-')));
  const received = [];
  const webhook = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      try { received.push(JSON.parse(body)); } catch { /* ignore */ }
      res.writeHead(200); res.end('ok');
    });
  });
  await new Promise(resolve => webhook.listen(0, '127.0.0.1', resolve));
  const hookPort = webhook.address().port;

  t.after(async () => {
    await new Promise(resolve => webhook.close(resolve));
    await runCli(['stop', '--project', project, '--json']).catch(() => {});
    fs.rmSync(project, { recursive: true, force: true });
  });

  const init = await runCli(['init', '--project', project, '--template', 'default', '--mode', 'enforce', '--no-hooks', '--json']);
  assert.equal(init.code, 0, init.stderr);

  // Add typed argument rule + approval-required rule + webhook to policy atomically
  await state.rewritePolicy(await state.loadState(project), current => ({
    ...current,
    toolActions: {
      ...current.toolActions,
      allowed: [...current.toolActions.allowed, 'mcp__payments__charge'],
      api: { allow: ['POST https://api.stripe.com/v1/*'], deny: [], allowedMethods: ['GET', 'HEAD', 'POST'] },
      argumentRules: [
        { tool: 'mcp__payments__charge', argument: 'amount', action: 'approval-required', maxAmount: 500, reason: 'Charges above $500 require human approval' },
      ],
    },
    approvals: {
      webhookUrl: `http://127.0.0.1:${hookPort}/hook`,
      ttlSeconds: 120,
    },
  }), 'test');

  // Policy-allowed HTTP POST through secvelope check
  const postOk = await runCli(['check', '--project', project, '--json'], { input: { tool: 'fetch', url: 'https://api.stripe.com/v1/charges', method: 'POST', body: '{"amount":100}' } });
  assert.equal(postOk.code, 0, postOk.stderr);
  assert.equal(JSON.parse(postOk.stdout).decision, 'allow');

  // Small charge ($100) is allowed automatically
  const small = await runCli(['check', '--project', project, '--json'], { input: { tool: 'mcp', server: 'payments', name: 'charge', arguments: { amount: 100 } } });
  assert.equal(small.code, 0, small.stderr);
  assert.equal(JSON.parse(small.stdout).decision, 'allow');

  // Large charge ($750) returns exit 3 + decision: "approval-required" + approvalId + signed receipt
  const largeCall = { tool: 'mcp', server: 'payments', name: 'charge', arguments: { amount: 750 } };
  const pending = await runCli(['check', '--project', project, '--json'], { input: largeCall });
  assert.equal(pending.code, 3, pending.stderr);
  const pendingJson = JSON.parse(pending.stdout);
  assert.equal(pendingJson.decision, 'approval-required');
  assert.equal(pendingJson.code, 'APPROVAL_REQUIRED');
  assert.match(pendingJson.approvalId, /^apr-[0-9a-f]{12}$/);
  assert.ok(pendingJson.receipt, 'approval-required decision must have a signed receipt');

  // Give webhook a brief moment to receive the notification
  await new Promise(r => setTimeout(r, 150));
  assert.ok(received.some(p => p.approvalId === pendingJson.approvalId), 'webhook should receive pending approval notification');

  // Human approves via secvelope approve <approvalId> --json
  const approved = await runCli(['approve', pendingJson.approvalId, '--project', project, '--json']);
  assert.equal(approved.code, 0, approved.stderr);
  const approvedJson = JSON.parse(approved.stdout);
  assert.equal(approvedJson.status, 'approved');
  assert.match(approvedJson.approvalToken, /^rwa_[0-9a-f]{48}$/);

  // Re-check with --approval-token succeeds (exit 0, allow)
  const unlocked = await runCli(['check', '--project', project, '--approval-token', approvedJson.approvalToken, '--json'], { input: largeCall });
  assert.equal(unlocked.code, 0, unlocked.stderr);
  assert.equal(JSON.parse(unlocked.stdout).decision, 'allow');

  // Reusing the single-use token fails closed (exit 3 again)
  const reused = await runCli(['check', '--project', project, '--approval-token', approvedJson.approvalToken, '--json'], { input: largeCall });
  assert.equal(reused.code, 3, reused.stderr);
  assert.equal(JSON.parse(reused.stdout).decision, 'approval-required');

  // Offline receipt verification confirms the entire chain including approval-required receipts is valid!
  const verify = await runCli(['verify', '--project', project, '--json']);
  assert.equal(verify.code, 0, verify.stderr);
  const verifyJson = JSON.parse(verify.stdout);
  assert.equal(verifyJson.valid, true);
  assert.equal(verifyJson.chainVerified, true);
});

test('secvelope approve refuses without a person at a terminal: non-TTY stdin and CURSOR_AGENT=1', async t => {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-apr-human-')));
  t.after(async () => {
    await runCli(['stop', '--project', project, '--json']).catch(() => {});
    fs.rmSync(project, { recursive: true, force: true });
  });
  const init = await runCli(['init', '--project', project, '--template', 'default', '--mode', 'enforce', '--no-hooks', '--json']);
  assert.equal(init.code, 0, init.stderr);
  await state.rewritePolicy(await state.loadState(project), current => ({
    ...current,
    toolActions: {
      ...current.toolActions,
      allowed: [...current.toolActions.allowed, 'mcp__payments__charge'],
      argumentRules: [{ tool: 'mcp__payments__charge', argument: 'amount', action: 'approval-required', maxAmount: 500, reason: 'Charges above $500 require human approval' }],
    },
  }), 'test');
  const largeCall = { tool: 'mcp', server: 'payments', name: 'charge', arguments: { amount: 750 } };
  const pending = await runCli(['check', '--project', project, '--json'], { input: largeCall });
  assert.equal(pending.code, 3, pending.stderr);
  const { approvalId } = JSON.parse(pending.stdout);
  assert.match(approvalId, /^apr-[0-9a-f]{12}$/);

  // stdin from /dev/null (pipes, not a terminal), no test preload.
  const noTty = await runCli(['approve', approvalId, '--project', project, '--json'], { extraNodeArgs: [] });
  assert.notEqual(noTty.code, 0, 'approve must refuse when stdin is not a terminal');
  assert.equal(noTty.code, 3, noTty.stderr);
  assert.doesNotMatch(noTty.stdout, /rwa_[0-9a-f]{48}/);

  // An agent environment marker refuses too.
  const agent = await runCli(['approve', approvalId, '--project', project, '--json'], { extraNodeArgs: [], env: { ...process.env, CURSOR_AGENT: '1' } });
  assert.equal(agent.code, 3, agent.stderr);
  assert.doesNotMatch(agent.stdout, /rwa_[0-9a-f]{48}/);

  // Nothing was approved: the store still has the request pending and the call stays approval-required.
  const store = JSON.parse(fs.readFileSync(path.join(project, '.secvelope', 'approvals.json'), 'utf8'));
  assert.equal(store.items.find(item => item.approvalId === approvalId).status, 'pending');
  const still = await runCli(['check', '--project', project, '--json'], { input: largeCall });
  assert.equal(still.code, 3, still.stderr);
});
