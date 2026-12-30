// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { loadPolicy } = require('@yadriworks/secvelope-core');
const state = require('./state.cjs');
const { privateMode, syncDirectory } = require('./private-fs.cjs');
const { compilePolicy } = require('./policy-compiler.cjs');
const { simulatePolicy } = require('./policy-simulation.cjs');

const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const encode = value => JSON.stringify(value, null, 2) + '\n';
const maxDraft = 2 * 1024 * 1024;
function requireDraft(ok, message, code = 'POLICY_DRAFT_INVALID') {
  if (!ok) throw Object.assign(new Error(message), { code, draftMessage: message });
}
const changed = 'The policy or draft changed, so earlier checks no longer apply and nothing was applied. ' +
  'Create a new draft from the current policy, then audit, simulate and confirm it again.';
const invalid = 'The saved policy draft could not be verified. Check the private draft files.';
function parse(bytes) {
  try { return JSON.parse(bytes.toString('utf8')); }
  catch { requireDraft(false, invalid); }
}

function verifyBase({stateDir,policyDigest,config}) {
  const current = parse(state.readOwnedBytes(path.join(stateDir, 'config.json'), 16384));
  requireDraft(isDeepStrictEqual(current, config) &&
    state.readAccepted(stateDir, config)?.sha256 === policyDigest &&
    hash(state.readOwnedBytes(path.join(stateDir, 'policy.json'))) === policyDigest,
    changed, 'SECVELOPE_STATE_CONFLICT');
}

// The CLI owns this directory. A local integrity key detects edited files,
// but does not defend against a writer who also controls the CLI's keys.
// Never use the stored stage as owner consent. Recheck the actual candidate
// and require fresh confirmation at the point of application.
function open(loaded, create = false, initialDir) {
  const { stateDir, policyDigest, config } = loaded;
  verifyBase(loaded);
  const dir = initialDir || location(loaded);
  const head = path.join(dir, 'current.json');
  const keyFile = path.join(dir, 'integrity.key');
  const stat = fs.lstatSync(dir, { throwIfNoEntry: false });
  requireDraft(stat, 'Create a policy draft first.', 'POLICY_DRAFT_MISSING');
  requireDraft(stat.isDirectory() && privateMode(stat, true), invalid);
  if (initialDir) state.writeNew(keyFile, crypto.randomBytes(32).toString('hex'));
  const key = state.readOwnedBytes(keyFile, 64);
  requireDraft(/^[a-f0-9]{64}$/.test(key.toString()), invalid);
  const seal = row => crypto.createHmac('sha256', key).update(JSON.stringify(row)).digest('hex');
  const file = version => path.join(dir, 'v' + version + '.json');
  const raw = initialDir ? null : state.readOwnedBytes(head, 2048);
  const cursor = raw ? parse(raw) : null;
  function save(version, digest, stage) {
    const row = { version, digest, stage, revision: crypto.randomUUID() };
    const value = encode({ ...row, tag: seal(row) });
    if (raw) state.replaceJSON(head, value, raw);
    else state.writeNew(head, value, { removeOnFailure: true });
    return row.revision;
  }
  if (!raw) return { save, file, version: 0 };
  const { version, digest, stage, revision } = cursor || {};
  const signed = { version, digest, stage, revision };
  requireDraft(Number.isSafeInteger(version) && version > 0 &&
    raw.equals(Buffer.from(encode({ ...signed, tag: seal(signed) }))) &&
    (create || !fs.lstatSync(file(version + 1), { throwIfNoEntry: false })), invalid);
  const bytes = state.readOwnedBytes(file(version), maxDraft);
  requireDraft(hash(bytes) === digest, invalid);
  const data = parse(bytes);
  requireDraft(data.version === version && data.enrollmentId === config.enrollmentId, invalid);
  const { baseDigest, summary, policy, probes } = data;
  const applied = stage === 'applying' && hash(encode(policy)) === policyDigest;
  requireDraft(create || applied || baseDigest === policyDigest, changed, 'SECVELOPE_STATE_CONFLICT');
  return { save, file, version, revision, report: { version, digest, baseDigest, summary, policy, probes,
    stage: applied ? 'applied' : stage === 'applying' ? 'draft' : stage } };
}

function location(loaded, create = false) {
  const parent = path.join(loaded.stateDir, 'workflows');
  let stat = fs.lstatSync(parent, { throwIfNoEntry: false });
  if (!stat && create) {
    fs.mkdirSync(parent, { mode: 0o700 });
    syncDirectory(loaded.stateDir);
    stat = fs.lstatSync(parent);
  }
  requireDraft(stat, 'Create a policy draft first.', 'POLICY_DRAFT_MISSING');
  requireDraft(stat.isDirectory() && privateMode(stat, true), invalid);
  return path.join(parent, 'policy-drafts');
}

function store(loaded, compiled) {
  const { policy, summary, probes } = compiled;
  requireDraft(policy.mode === loaded.policy.mode && Array.isArray(summary) && summary.length &&
    summary.every(value => typeof value === 'string') && Array.isArray(probes) && probes.length,
    'The compiler did not produce a complete draft.');
  loadPolicy(policy);
  requireDraft(Buffer.byteLength(encode(policy)) <= 1048576, 'The compiled policy is too large.');
  const dir = location(loaded, true);
  if (fs.lstatSync(dir, { throwIfNoEntry: false })) return append(open(loaded, true), loaded, compiled);
  // Publish a complete first draft atomically. An interrupted initialisation
  // never leaves a partial key, candidate or cursor at the published name.
  const temp = fs.mkdtempSync(dir + '-');
  try {
    const result = append(open(loaded, true, temp), loaded, compiled);
    fs.renameSync(temp, dir);
    syncDirectory(path.dirname(dir));
    return result;
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
}

function append(ctx, loaded, { summary, policy, probes }) {
  // A crash can leave an unreferenced version between writeNew and the
  // cursor swap. Only a new draft may recover, never by adopting those bytes.
  let version = ctx.version + 1;
  while (fs.lstatSync(ctx.file(version), { throwIfNoEntry: false })) version++;
  const baseDigest = loaded.policyDigest;
  const text = encode({ version, enrollmentId: loaded.config.enrollmentId, baseDigest, summary, policy, probes });
  requireDraft(Buffer.byteLength(text) <= maxDraft, 'The compiled draft is too large.');
  const digest = hash(text);
  state.writeNew(ctx.file(version), text, { removeOnFailure: true });
  ctx.save(version, digest, 'draft');
  return { version, digest, baseDigest, summary, policy, probes, stage: 'draft' };
}

// The review comes from the checked policy and gate decisions, never from
// provider prose. Rebuild it at approval even for a previously saved draft.
function review(loaded, report, rows) {
  const changes = state.policyChanges(loaded.policy, report.policy);
  const decisions = rows.map(({actual,call}) =>
    '  ' + actual.toUpperCase() + '  ' + call.tool + ' ' + JSON.stringify(call.path || call.command || ''));
  return ['Apply policy draft v' + report.version + ' in ' + report.policy.mode + ' mode?',
    'Project  ' + JSON.stringify(loaded.project),
    'Scope  All agents routed through this project share these rules. Agent names do not grant separate permissions.',
    'Proposed rules', ...report.summary,
    'What this policy does under enforcement', ...decisions,
    'What it does not do',
    '  It cannot control calls outside the Secvelope gate or isolate a process.',
    '  A filename rule cannot detect a credential inside an ordinary file.',
    report.policy.mode === 'audit'
      ? '  Audit mode records ordinary denials. It does not block them.'
      : '  Enforce mode blocks denied calls routed through Secvelope.',
    'Exact changes', ...changes.map(change => JSON.stringify(change)),
    'Draft SHA-256 ' + report.digest, 'Base SHA-256 ' + report.baseDigest,
    'Confirming saves this version to .secvelope/policy.json. The project mode stays unchanged.',
    'Cancelling leaves the active policy unchanged. The inactive draft remains available for review.'].join('\n');
}

async function manageDraft(project, operation, text, confirm, expectedBase) {
  requireDraft(['draft', 'show', 'audit', 'simulate', 'apply'].includes(operation), 'Unknown policy draft operation.');
  const loaded = await state.loadState(project);
  requireDraft(!state.policyChanged(loaded), 'Review and accept the current policy before using a draft.',
    'POLICY_CHANGED_OUTSIDE_SECVELOPE');
  requireDraft(['audit', 'enforce'].includes(loaded.policy.mode), 'Policy drafts require audit or enforce mode.');
  const locked = fn => state.withPolicyLock(loaded, fn);
  if (operation === 'draft') {
    if (expectedBase !== undefined)
      requireDraft(expectedBase?.baseDigest === loaded.policyDigest && expectedBase?.enrollmentId === loaded.config.enrollmentId,
        'The project changed after preview. Start a new draft.', 'POLICY_CONVERSATION_STALE');
    const compiled = compilePolicy(loaded.policy, text);
    return locked(() => store(loaded, compiled));
  }
  const ctx = locked(() => open(loaded));
  const { report } = ctx;
  // A shortcut spans several calls. Refuse a replacement between stages.
  if (expectedBase?.digest !== undefined)
    requireDraft(report.digest === expectedBase.digest, changed, 'SECVELOPE_STATE_CONFLICT');
  if (operation === 'show') return report;
  const { version, digest, policy, probes, stage } = report;
  requireDraft(stage !== 'applied', 'This draft is already applied. Create another draft for changes.');
  requireDraft(operation === 'audit' || (operation === 'simulate' && ['audited', 'simulated'].includes(stage)) ||
    (operation === 'apply' && stage === 'simulated'), 'Audit the draft, then simulate it before applying.',
    'POLICY_DRAFT_STAGE');
  loadPolicy(policy);
  requireDraft(policy.mode === loaded.policy.mode, invalid);

  // Never hold a filesystem lock while waiting for simulations or a person.
  // A fresh revision prevents stale results, including a concurrent same-stage retry.
  let revision = ctx.revision;
  function advance(next) {
    const now = open(loaded);
    requireDraft(now.revision === revision && now.report.digest === digest, changed, 'SECVELOPE_STATE_CONFLICT');
    revision = now.save(version, digest, next);
  }
  const reset = operation === 'audit' ? 'draft' : 'audited';
  locked(() => advance(reset));
  const baseline = operation === 'audit' ? await simulatePolicy(loaded.project, loaded.policy, probes) : null;
  const result = await simulatePolicy(loaded.project, policy, probes);
  const rows = result.rows.map((row, i) => baseline ? { ...row, before: baseline.rows.at(i)?.actual } : row);
  const passed = result.passed === true && rows.length === probes.length && rows.length > 0 &&
    rows.every((row, i) => row.actual === probes.at(i).expect && row.expect === row.actual &&
      (!baseline || ['allow', 'deny'].includes(row.before)));
  const next = passed ? (operation === 'audit' ? 'audited' : 'simulated') : reset;
  locked(() => advance(next));
  if (operation !== 'apply' || !passed) return { ...report, stage: next, passed, rows };
  requireDraft(typeof confirm === 'function' && await confirm(review(loaded, report, rows)) === true,
    'A person must confirm this exact policy draft before applying.', 'POLICY_DRAFT_CONFIRMATION_REQUIRED');
  // Consume eligibility inside the same policy lock as the final byte check.
  // If the write fails, an unchanged base must be audited and simulated again.
  let applied;
  try { applied = state.applyPolicyDraft(loaded, report.baseDigest, policy, () => advance('applying')); }
  catch (error) {
    // Keep the stable code and add fixed guidance. Never echo state content.
    if (error?.code === 'SECVELOPE_STATE_CONFLICT' && !error.draftMessage) error.draftMessage = changed;
    throw error;
  }
  return { ...report, ...applied, stage: 'applied', passed, rows };
}

// Read the authenticated head under the same lock used by save and apply.
// Only absence of the directory means no draft. Broken state is a stop.
function launchSnapshot(loaded, visit) {
  return state.withPolicyLock(loaded, () => {
    verifyBase(loaded);
    let dir;
    try { dir=location(loaded); }
    catch (error) { if (error.code!=='POLICY_DRAFT_MISSING') throw error; }
    const head = dir && fs.lstatSync(dir,{throwIfNoEntry:false}) ? open(loaded) : null;
    return visit(head?.report,head?.revision);
  });
}
module.exports = { manageDraft, launchSnapshot };
