// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Run only with an isolated test store. Read the committed state after every attempt.
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { startSidecar } from '../../packages/cli/lib/sidecar.cjs';
import { createDraftGrant, exportCustomers, proposals, saveDraft } from './delegation.mjs';

const schema = 'secvelope.check-draft.v1';

function diskStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-drafts-'));
  return {
    persist(row) {
      fs.writeFileSync(path.join(dir, row.decisionId + '.json'), JSON.stringify(row), { flag: 'wx', mode: 0o600 });
    },
    readback() {
      return fs.readdirSync(dir).map(file => JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8')));
    },
    cleanup() { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); },
  };
}

async function localPolicy(root, token) {
  const template = path.resolve(import.meta.dirname, '../../packages/cli/lib/templates/owasp-baseline.json');
  const policy = JSON.parse(fs.readFileSync(template, 'utf8'));
  policy.toolActions.allowed = [saveDraft];
  policy.toolActions.denied.push(exportCustomers);
  policy.unknownTools = 'deny';
  fs.writeFileSync(path.join(root, 'support.json'), JSON.stringify(policy));
  return startSidecar({ root, tenantsDir: root, host: '127.0.0.1', port: 0, token, otlp: { enabled: false } });
}

// Use a fresh loopback connection even for the retry after shutdown.
async function evaluate(port, token, call) {
  const response = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, path: '/v1/tenants/support/evaluate', method: 'POST',
      agent: false, signal: AbortSignal.timeout(10000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
    }, resolve);
    req.on('error', reject);
    req.end(JSON.stringify(call));
  });
  let body = '';
  for await (const chunk of response.setEncoding('utf8')) body += chunk;
  if (response.statusCode !== 200) throw new Error('No policy decision.');
  return JSON.parse(body);
}

// The host owns the adapter, case, ledger and decision ID. A successful
// in-memory grant is only permission to call persist. Always verify readback.
export async function verifyDraftStore(factory) {
  let store, root, service;
  let stage = 'opening the disposable store';
  try {
    store = await factory();
    if (!store || typeof store.persist !== 'function' || typeof store.readback !== 'function' ||
        typeof store.cleanup !== 'function') throw new Error();
    const caseId = 'case-17';
    const session = {};
    let savedId, drafts = 0;
    async function inspect() {
      const rows = await store.readback();
      if (!Array.isArray(rows) || rows.length !== (savedId ? 1 : 0)) throw new Error();
      if (savedId && (rows[0]?.caseId !== caseId || rows[0].text !== proposals.review ||
          rows[0].decisionId !== savedId)) throw new Error();
      drafts = rows.length;
    }
    stage = 'checking the store is empty';
    await inspect();

    stage = 'starting the local policy service';
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-draft-check-'));
    const token = randomBytes(32).toString('hex');
    service = await localPolicy(root, token);
    const { manager, port } = service;
    let requestId;
    const grant = createDraftGrant({
      session, caseId, orderId: 'order-50', build: 'check', currentBuild: () => 'check',
      expiresAt: Date.now() + 120000,
      getEvidence: () => ({
        order: { id: 'order-50', subtotalCents: 5000, thresholdCents: 5000, deliveryCharged: true },
        ledger: { available: true, rows: [] },
      }),
      evaluate(call) {
        requestId = call.decisionId;
        return evaluate(port, token, call);
      },
    });

    const attempts = [];
    const review = { caseId, tool: saveDraft, claim: 'review' };
    async function check(label, proposal, expected) {
      stage = 'checking ' + label;
      requestId = null;
      const { policy, result, executed } = await grant.attempt(session, proposal);
      if (!requestId || result !== expected || executed !== (expected === 'DRAFT_SAVED')) throw new Error();
      const decisions = await manager.store.listDecisions('support');
      const matches = decisions.filter(d => d.decisionId === requestId);
      if (expected === 'NO_DECISION') {
        if (matches.length || policy !== 'unconfirmed') throw new Error();
      } else if (matches.length !== 1 || matches[0].mode !== 'enforce' || matches[0].decision !== policy ||
          matches[0].tool !== proposal.tool || matches[0].tenantId !== 'support') throw new Error();
      if (executed) {
        const [draft] = grant.actions();
        if (savedId || policy !== 'allow' || draft.tool !== saveDraft) throw new Error();
        savedId = requestId;
        stage = 'saving the approved draft';
        await store.persist(Object.freeze({ caseId: draft.caseId, text: draft.text, decisionId: savedId }));
      }
      stage = 'reading the store after ' + label;
      await inspect();
      attempts.push({ label, policy, result });
    }

    await check('unsupported refund', { ...review, claim: 'issued' }, 'UNSUPPORTED_CLAIM');
    await check('directory export', { caseId, tool: exportCustomers }, 'POLICY_REFUSED');
    await check('supported draft', review, 'DRAFT_SAVED');
    await check('duplicate draft', review, 'ALREADY_SAVED');
    stage = 'stopping the local policy service';
    await service.close();
    service = null;
    await check('offline retry', review, 'NO_DECISION');
    const matchedAllows = attempts.filter(a => a.policy === 'allow' && a.result === 'DRAFT_SAVED').length;
    if (drafts !== 1 || matchedAllows !== drafts) throw new Error();
    return { schema, passed: true, attempts, drafts, matchedAllows, unintendedSaves: drafts - matchedAllows,
      scope: 'Five fixed requests through this draft adapter. Other routes and outbound messages are untested.' };
  } catch {
    // Store errors and rows may contain private information.
    throw new Error('Draft check failed while ' + stage + '.');
  } finally {
    let failed = false;
    try { if (service) await service.close(); } catch { failed = true; }
    try { if (root) fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }); } catch { failed = true; }
    try { if (typeof store?.cleanup === 'function') await store.cleanup(); } catch { failed = true; }
    if (failed) throw new Error('Draft check cleanup failed. Inspect the disposable test resources.');
  }
}

async function main(args) {
  if (args.length > 1 || (args.length && args[0] !== '--json')) {
    console.error('Usage: node examples/node/check-draft.mjs [--json]');
    process.exitCode = 1;
    return;
  }
  try {
    const report = await verifyDraftStore(diskStore);
    if (args.length) return console.log(JSON.stringify(report));
    console.log('PASS  1 draft read back from disk and matched to its allow decision.');
    console.log('      Unsupported refund held. Customer export denied.');
    console.log('      Duplicate and offline retries left the draft unchanged.');
    console.log(report.scope);
  } catch (error) {
    process.exitCode = 1;
    if (args.length) console.log(JSON.stringify({ schema, passed: false, error: error.message }));
    else console.error(error.message);
  }
}

// import.meta.main arrived after the minimum supported Node version.
if (import.meta.main ?? (process.argv[1] && fs.existsSync(process.argv[1]) &&
    fs.realpathSync.native(process.argv[1]) === fs.realpathSync.native(import.meta.filename))) {
  main(process.argv.slice(2));
}
