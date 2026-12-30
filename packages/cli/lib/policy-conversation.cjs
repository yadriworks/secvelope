// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const { isDeepStrictEqual } = require('node:util');
const { createGate, selfProtection } = require('@yadriworks/secvelope-core');
const { readCall, toGateTool } = require('./agent-map.cjs');
const { compilePolicy } = require('./policy-compiler.cjs');
const { manageDraft } = require('./policy-draft.cjs');
const state = require('./state.cjs');

// Only the host retains a preview. The model proposes a delta. It cannot
// supply a replacement history, clear earlier denials or mark a check passed.
const previews = new WeakMap();
const verbs = new Map([
  ['read', 'Allow reading'], ['write', 'Allow writing'],
  ['deny-read', 'Deny reading'], ['deny-write', 'Deny writing'],
]);
function invalid(message) {
  throw Object.assign(new Error(message), { code: 'POLICY_CONVERSATION_INVALID' });
}
function stale() {
  throw Object.assign(new Error('The project or preview changed. Reset the conversation and review the current policy.'),
    { code: 'POLICY_CONVERSATION_STALE' });
}
function failed() {
  throw Object.assign(new Error('The preview did not pass every check. Revise the rules and try again.'),
    { code: 'POLICY_CONVERSATION_FAILED' });
}

function merge(prior, delta) {
  if (!Array.isArray(delta) || !delta.length || delta.length > 8) invalid('Supply one to eight file rules.');
  const rules = prior.map(item => ({ ...item }));
  const revised = new Set();
  for (const rule of delta) {
    if (!rule || typeof rule !== 'object' || Array.isArray(rule) || Object.keys(rule).length !== 2 ||
        !Object.hasOwn(rule, 'op') || !Object.hasOwn(rule, 'target')) invalid('Each rule needs only an operation and target.');
    const { op, target } = rule;
    if (!verbs.has(op) || typeof target !== 'string' || !target || target.length > 241 ||
        target.startsWith('/') || target.includes('//') || target.includes('..') ||
        /[^A-Za-z0-9_./-]/.test(target)) invalid('Choose a supported file operation and a literal project path.');
    if (op.startsWith('deny-')) {
      if (!rules.some(item => item.op === op && item.target === target)) rules.push({ op, target });
    } else {
      if (revised.has(op)) invalid('Choose a single scope for each permitted operation in this revision.');
      revised.add(op);
      const at = rules.findIndex(item => item.op === op);
      if (at < 0) rules.push({ op, target });
      else rules.splice(at, 1, { op, target });
    }
  }
  if (rules.length > 8) invalid('Keep at most eight rules. Reset explicitly to remove prior denials.');
  return rules;
}

function clause({ op, target }) {
  // Quote literal names so that words like "repo" or "credentials" cannot
  // change the scope. The compiler validates the path and policy ceiling.
  let scope = target;
  if (target !== 'secrets' && target !== 'project') {
    scope = target.endsWith('/') ? 'folder "' + target.slice(0, -1) + '"' : 'file "' + target + '"';
  }
  return verbs.get(op) + ' ' + scope;
}

// Evaluate in memory. Persisting a draft, auditing signed probes and applying
// a policy are separate operations. Neither gate here executes a tool.
function preview(loaded, rules) {
  const sentence = rules.map(clause).join('; ');
  const { policy, summary, probes } = compilePolicy(loaded.policy, sentence);
  const root = loaded.project;
  const before = createGate({ root, policy: { ...loaded.policy, mode: 'enforce' } });
  const after = createGate({ root, policy: { ...policy, mode: 'enforce' } });
  const rows = probes.map(({ call, expect }, index) => {
    const input = { ...toGateTool(readCall(call), root), sessionId: 'policy-preview',
      decisionId: 'probe-' + index, occurredAt: new Date().toISOString() };
    const original = before.evaluate(input).record;
    const proposed = after.evaluate(input).record;
    return { call, expect, before: original.effectiveDecision, actual: proposed.effectiveDecision,
      code: proposed.reasonCodes[0] || null };
  });
  const passed = rows.length > 0 && rows.every(row => ['allow', 'deny'].includes(row.before) &&
    row.actual === row.expect && !selfProtection.isUnchecked(row.code));
  return { rules, summary, rows, passed, baseDigest: loaded.policyDigest, policy, sentence };
}

function verified(loaded, prior) {
  const saved = previews.get(prior);
  if (!saved || saved.enrollmentId !== loaded.config.enrollmentId || saved.project !== loaded.project ||
      saved.snapshot.baseDigest !== loaded.policyDigest || !isDeepStrictEqual(saved.snapshot, prior)) stale();
  return saved.snapshot;
}

async function revise(project, prior, rules) {
  const loaded = await state.loadState(project);
  if (state.policyChanged(loaded)) stale();
  const previous = prior === null ? [] : verified(loaded, prior).rules;
  const next = preview(loaded, merge(previous, rules));
  if (prior !== null) previews.delete(prior);
  previews.set(next, { project: loaded.project, enrollmentId: loaded.config.enrollmentId, snapshot: structuredClone(next) });
  return next;
}

async function save(project, candidate) {
  const loaded = await state.loadState(project);
  if (state.policyChanged(loaded)) stale();
  const previous = verified(loaded, candidate);
  if (!previous.passed) failed();
  const checked = preview(loaded, previous.rules);
  if (!checked.passed) failed();
  if (!isDeepStrictEqual(previous, checked)) stale();
  const expected = { baseDigest: loaded.policyDigest, enrollmentId: loaded.config.enrollmentId };
  return manageDraft(loaded.project, 'draft', checked.sentence, undefined, expected);
}

module.exports = { revise, save };
