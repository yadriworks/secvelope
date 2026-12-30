// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const http = require('node:http');
const state = require('./state.cjs');
const { policyDigest } = require('./policy-digest.cjs');
const { agentOf } = require('./runs.cjs');
const { isSelfTestSession } = require('./claude-hook.cjs');
const { classify, PROFILE_TOOL_PREFIX } = require('./decision-class.cjs');

const HELP = [
  'secvelope trust-view [--project DIR] [--agent NAME | --session ID] [--expected-cut FILE] [--local-model NAME | --json]',
  'Explain the signed decisions in this project. By default this runs offline.',
  'An agent name selects a default session label, not an authenticated identity.',
  'Use an exact session ID for custom sessions. Self-tests are excluded.',
  'The optional local Ollama model selects wording only. No project data is sent.',
  'Exit 0 means the history verified. It does not grant permission or prove execution.',
  'Use secvelope verify --json to save a checkpoint separately. See docs/trust-view.md.',
].join('\n');

function validate({ agentId, session, localModel, json }) {
  if (agentId && session) return 'Select either an agent label or a session.';
  if (agentId && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(agentId)) return 'Use a valid agent label from secvelope check.';
  if (session && !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(session)) return 'Use a valid session ID.';
  if (localModel && json) return 'Local phrasing is available only for the human view.';
  if (localModel && (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(:[A-Za-z0-9][A-Za-z0-9._-]{0,63})?$/.test(localModel) ||
      /cloud/i.test(localModel))) return 'Choose an installed local model by name and optional tag.';
  return null;
}

// Use a closed vocabulary. Never print arbitrary tool names, input, session IDs or rule text.
const tools = new Map([['Read', 'reads'], ['Write', 'writes'], ['Edit', 'edits'], ['MultiEdit', 'edits'],
  ['Bash', 'commands'], ['WebFetch', 'web requests'], ['WebSearch', 'web requests'],
  ['Grep', 'searches'], ['Glob', 'searches']]);
const nouns = new Map(Object.entries({ reads: 'file read', writes: 'file write', edits: 'file edit', commands: 'shell command',
  'web requests': 'web request', searches: 'search', 'MCP requests': 'MCP request', 'other requests': 'other request' }));
function action(tool) {
  if (typeof tool === 'string' && (tool.startsWith('mcp__') || tool.startsWith(PROFILE_TOOL_PREFIX))) return 'MCP requests';
  return tools.get(tool) || 'other requests';
}
function counts() { return { allowed: 0, refused: 0, approvalRequired: 0 }; }

async function build(loaded, { agentId, session } = {}, expectedCut) {
  const scope = agentId ? 'agent-label' : session ? 'session' : 'project';
  const base = { schema: 'secvelope.trust-view.v1', scope, identityVerified: false, executionVerified: false,
    outcomeVerified: false, coverageVerified: false };
  const digest = policyDigest(loaded.policy);
  const byAction = new Map();
  const summary = { ...counts(), decisions: 0, audit: 0, shadow: 0, dryRun: 0, advisory: 0,
    allowedDespiteDenial: 0, allowedDespiteApproval: 0, unchecked: 0,
    protectedReadsRefused: 0, otherPolicy: 0 };
  let excludedSelfTests = 0;
  function visitDecision(record) {
    if (isSelfTestSession(record.sessionId)) { excludedSelfTests++; return; }
    if ((agentId && agentOf(record.sessionId) !== agentId) || (session && session !== record.sessionId)) return;
    const kind = action(record.toolName);
    if (!byAction.has(kind)) byAction.set(kind, counts());
    const verdict = record.effectiveDecision;
    summary.decisions++;
    for (const tally of [summary, byAction.get(kind)]) {
      if (verdict === 'allow') tally.allowed++;
      else if (verdict === 'deny') tally.refused++;
      else tally.approvalRequired++;
    }
    if (record.mode === 'audit') summary.audit++;
    if (record.mode === 'shadow') summary.shadow++;
    if (record.mode === 'dry-run') summary.dryRun++;
    if (record.policyDigest !== digest) summary.otherPolicy++;
    // An original deny may be an advisory even in enforce mode.
    const category = classify(record);
    if (category === 'advisory') summary.advisory++;
    if (category === 'ran-unchecked') summary.unchecked++;
    if (category === 'would-deny') {
      if (record.originalDecision === 'approval-required') summary.allowedDespiteApproval++;
      else summary.allowedDespiteDenial++;
    }
    if (verdict === 'deny' && record.reasonCodes?.includes('PATH_READDENY')) summary.protectedReadsRefused++;
  }
  const proof = await state.verifySegments(loaded, { expectedCut, visitDecision });
  if (!proof.valid || !proof.signaturesVerified || !proof.chainVerified) {
    return { ...base, verified: false, review: 'hold', error: proof.errorCode === 'RECEIPT_CUT_MISMATCH' ?
      'checkpoint-mismatch' : 'history-unverified' };
  }
  const changed = state.policyChanged(loaded);
  const mode = loaded.policy.mode;
  const needsReview = summary.advisory || summary.allowedDespiteDenial || summary.allowedDespiteApproval ||
    summary.unchecked || summary.refused || summary.approvalRequired;
  // A kernel receipt is scoped to the project, without agent or session identity.
  const kernel = scope === 'project' ? proof.kernel : null;
  const review = changed ? 'policy-changed' : mode === 'frozen' ? 'frozen' : !summary.decisions ? (kernel ? 'kernel-only' : 'no-evidence') :
    mode !== 'enforce' ? mode : summary.otherPolicy ? 'retest' : needsReview ? 'review' : 'limited-evidence';
  return { ...base, verified: true, review, mode, policyChanged: changed, externalCutVerified: proof.externalCutVerified === true,
    ...(kernel ? { kernel: { launches: kernel.launches, exits: kernel.exits, unmatchedLaunches: kernel.unmatchedLaunches,
      latestAbi: kernel.latestLaunch.landlockAbi, reportedDenials: kernel.denials, qualified: false } } : {}),
    verifiedRecords: proof.recordCount, excludedSelfTests, summary,
    actions: Array.from(byAction, ([name, values]) => ({ name, ...values })) };
}

// The model receives the same generic choices for every project. It has no
// project context, no tools and no authority over counts, conclusions or advice.
const phrases = {
  question: ['What did Secvelope decide?', 'How did Secvelope respond?', 'What do the records show?'],
  limits: ['What remains unknown?', 'What still needs checking?', 'What can’t these records prove?'],
  explanation: ['Decisions do not prove who made a request, whether a tool ran or whether the result was correct.',
    'The records show permission decisions. Check identity, tool activity and the result separately.'],
  coverage: ['Calls outside Secvelope are invisible here.', 'This view only covers requests that reached Secvelope.'],
  next: ['What should I do next?', 'Before you delegate again', 'What needs your attention?'],
};
function chooseWords(model, port = 11434) {
  const schema = { type: 'object', additionalProperties: false, required: Object.keys(phrases),
    properties: Object.fromEntries(Object.entries(phrases).map(([key, choices]) => [key, { type: 'string', enum: choices }])) };
  const body = JSON.stringify({ model, stream: false, format: schema, options: { temperature: 0, num_predict: 192 },
    prompt: 'Write a short explanation and three headings about tool permissions for a nontechnical reader. Select one phrase per field. ' + JSON.stringify(phrases) });
  return new Promise(resolve => {
    const request = http.request({ hostname: '127.0.0.1', port, path: '/api/generate', method: 'POST', agent: false,
      signal: AbortSignal.timeout(8000), headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } }, res => {
      if (res.statusCode !== 200) { res.destroy(); resolve(null); return; }
      let size = 0;
      const chunks = [];
      res.on('error', () => resolve(null));
      res.on('aborted', () => resolve(null));
      res.on('data', chunk => {
        size += chunk.length;
        if (size > 16384) { res.destroy(); resolve(null); return; }
        chunks.push(chunk);
      });
      res.on('end', () => {
        try {
          const reply = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (reply.done !== true || typeof reply.response !== 'string') return resolve(null);
          const selected = JSON.parse(reply.response);
          if (Object.keys(selected).length !== Object.keys(phrases).length ||
              !phrases.explanation.includes(selected.explanation) || !phrases.coverage.includes(selected.coverage) ||
              !phrases.question.includes(selected.question) || !phrases.limits.includes(selected.limits) || !phrases.next.includes(selected.next)) return resolve(null);
          resolve(selected);
        } catch { resolve(null); }
      });
    });
    request.on('error', () => resolve(null));
    request.on('upgrade', (_response, socket) => { socket.destroy(); resolve(null); });
    request.end(body);
  }).catch(() => null);
}

const advice = new Map(Object.entries({
  'policy-changed': 'The current policy differs from its acceptance record or that record is missing. Review it before continuing.',
  'kernel-only': 'Run secvelope runs for individual results and secvelope verify for signed launch details.',
  'no-evidence': 'There is no matching activity to assess. Try one harmless request and one request that should be refused.',
  audit: 'Audit mode can let restricted requests through. Test the policy in enforce mode before running tools.',
  shadow: 'Shadow mode can let restricted requests through. Test the policy in enforce mode before running tools.',
  'dry-run': 'Dry-run mode can let restricted requests through. Test the policy in enforce mode before running tools.',
  frozen: 'The current policy refuses all requests. Check why it was frozen before resuming work.',
  retest: 'Some decisions used a different policy. Recheck permission under the current rules without running the tool.',
  review: 'Run secvelope runs to find the session. Compare its decisions with the tool log.',
  'limited-evidence': 'A history of allowed requests does not establish a limit. Test a request that should be refused.',
}));
function quantity(n, one, many = one + 's') { return (n === 1 ? 'one' : n) + ' ' + (n === 1 ? one : many); }
async function describe(report, model) {
  if (!report.verified) return (report.error === 'checkpoint-mismatch'
    ? 'The history does not match your saved checkpoint.' : 'Secvelope could not verify the signed history.') +
    ' Do not rely on these records. Preserve the project and run secvelope verify.';
  const chosen = model ? await chooseWords(model) : null;
  const labels = chosen || Object.fromEntries(Object.entries(phrases).map(([k, v]) => [k, v[0]]));
  const s = report.summary;
  const where = new Map(Object.entries({ project: 'this project', session: 'this session', 'agent-label': 'this agent label' })).get(report.scope);
  const lines = [labels.question];
  lines.push('The current project policy is in ' + report.mode + ' mode.');
  if (s.decisions) lines.push('I found ' + quantity(s.decisions, 'decision') + ' for ' + where + '.');
  if (report.kernel) {
    const k = report.kernel;
    lines.push('Signed kernel receipts · ' + k.launches + ' launched · ' + k.exits + ' exited · ' + k.unmatchedLaunches +
      ' unmatched. Latest launch used Landlock ABI ' + k.latestAbi + ' (preview).');
    if (k.reportedDenials) lines.push('Denials reported in signed exit receipts: ' + k.reportedDenials + '. Coverage is partial.');
    if (k.unmatchedLaunches) lines.push('An exit receipt is missing. Check whether the workload is still running.');
  }
  if (!s.decisions) lines.push('No signed tool decisions matched ' + where + '.');
  for (const row of report.actions) {
    const noun = nouns.get(row.name);
    const count = n => quantity(n, noun, noun === 'search' ? 'searches' : noun + 's');
    const parts = [];
    if (row.allowed) parts.push('allowed ' + count(row.allowed));
    if (row.refused) parts.push('refused ' + count(row.refused));
    if (row.approvalRequired) parts.push('required approval for ' + count(row.approvalRequired));
    lines.push('Secvelope ' + parts.join(' and ') + '.');
  }
  if (s.protectedReadsRefused) lines.push(s.protectedReadsRefused === 1 ?
    'One refusal was for a protected file.' : s.protectedReadsRefused + ' refusals were for protected files.');
  if (s.allowedDespiteDenial) lines.push('The policy flagged ' + quantity(s.allowedDespiteDenial, 'request') + ' for denial, but Secvelope allowed ' + (s.allowedDespiteDenial === 1 ? 'it.' : 'them.'));
  if (s.allowedDespiteApproval) lines.push('Secvelope allowed ' + quantity(s.allowedDespiteApproval, 'request') + ' that called for approval.');
  if (s.advisory) lines.push('Secvelope allowed ' + quantity(s.advisory, 'request') + ' with an advisory.');
  if (s.unchecked) lines.push('Secvelope allowed ' + quantity(s.unchecked, 'request') + ' without a complete check.');
  if (s.audit) lines.push('Audit mode applied to ' + quantity(s.audit, 'decision') + '.');
  if (s.shadow) lines.push('Shadow mode applied to ' + quantity(s.shadow, 'decision') + '.');
  if (s.dryRun) lines.push('Dry-run mode applied to ' + quantity(s.dryRun, 'decision') + '.');
  if (s.otherPolicy) lines.push('A different policy applied to ' + quantity(s.otherPolicy, 'decision') + '.');
  lines.push('', 'Secvelope verified ' + quantity(report.verifiedRecords, 'signed record') + ' across the project' +
    (report.externalCutVerified ? ' and matched your saved checkpoint.' : ' using local keys. No external checkpoint was supplied.'));
  if (report.excludedSelfTests) lines.push('The activity summary excludes ' + quantity(report.excludedSelfTests, 'project self-test decision') + '.');
  lines.push('', labels.limits);
  if (report.scope === 'agent-label') lines.push('This label comes from the session name.');
  lines.push(labels.explanation, labels.coverage, '', labels.next, advice.get(report.review));
  if (model) lines.push('', chosen ? 'A local model selected approved wording. Secvelope supplied the facts.' :
    'Local phrasing was unavailable or invalid. Secvelope used its standard wording.');
  return lines.join('\n');
}
module.exports = { HELP, validate, build, describe, chooseWords };
