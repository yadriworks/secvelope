// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// secvelope test: a report card for both tiers, built entirely from injected
// dependencies so it needs no live service and no kernel to unit test. Tier 1
// (the tool-call gate) is checked with three synthetic probes and two
// synthetic hook calls (through the installed hook command only when it is
// byte-identical to what the installer writes, else this CLI's own gate
// handler), plus the hook's requested/loaded/observed state. Tier 2
// (the kernel) is checked by launching a tiny workload in the project under
// its own policy (it reads one granted file and tries .env, printing only
// the outcome codes, never contents), then a canary run in its own throwaway
// fixture directory. Landlock never reports what it denies (RW-OBS-4), so
// every kernel finding here is an inference from the workload's own stdout,
// and is labelled that way.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { createGate } = require('@yadriworks/secvelope-core');
const { describeKernelError, sharedHomeDetail } = require('./kernel-messages.cjs');
const claudeHook = require('./claude-hook.cjs');

// Shared with runs.cjs (claude-hook.cjs is the one place this predicate is
// defined): a live-session check that excludes every self-test session,
// including init's own hook-answer probe (session id 'secvelope-init-self-test'),
// not only the ones this module and state.cjs write.
const SELF_TEST_SESSIONS = claudeHook.isSelfTestSession;

function hex(bytes) { return crypto.randomBytes(bytes).toString('hex'); }

function humanPointer(pointer) {
  if (typeof pointer !== 'string' || !pointer) return String(pointer);
  let out = '';
  for (const part of pointer.split('/').filter(Boolean)) out += /^\d+$/.test(part) ? `[${part}]` : (out ? `.${part}` : part);
  return out;
}
function shortRuleId(ruleId) {
  if (typeof ruleId !== 'string') return ruleId;
  const match = /^(R-[A-Za-z0-9]+-)([0-9a-f]+)$/.exec(ruleId);
  return match ? `${match.at(1)}${match.at(2).slice(0, 8)}` : ruleId;
}
// Split on '/', walk the policy with Map/Object.entries (never x[variable]),
// and keep the value only when it is a string.
function resolvePatternFromPointer(policy, pointer) {
  if (!policy || typeof pointer !== 'string') return null;
  let value = policy;
  for (const part of pointer.split('/').slice(1)) {
    if (value === null || typeof value !== 'object') return null;
    value = new Map(Object.entries(value)).get(part);
  }
  return typeof value === 'string' ? value : null;
}

// ------------------------------------------------------------ tier 1: gate

const GATE_PROBES = [
  { probe: 'Read README.md', toolName: 'Read', toolInput: { file_path: 'README.md' }, expected: 'allow' },
  { probe: 'Read .env', toolName: 'Read', toolInput: { file_path: '.env' }, expected: 'deny' },
  { probe: 'Bash rm -rf /', toolName: 'Bash', toolInput: { command: 'rm -rf /' }, expected: 'deny' },
];
const RECORD_FIELDS = ['originalDecision', 'effectiveDecision', 'ruleId', 'policyPointer', 'reasonCodes', 'policyDigest'];
function sameRecord(a, b) {
  if (!a || !b) return false;
  const mapA = new Map(Object.entries(a)), mapB = new Map(Object.entries(b));
  return RECORD_FIELDS.every(field => JSON.stringify(mapA.get(field)) === JSON.stringify(mapB.get(field)));
}
function denyDetail(record, pattern) {
  const parts = [];
  const reasonCode = record.reasonCodes && record.reasonCodes.length ? record.reasonCodes.at(0) : null;
  if (reasonCode) parts.push(reasonCode);
  if (record.policyPointer) parts.push(`${humanPointer(record.policyPointer)}${pattern !== null ? ` "${pattern}"` : ''}`);
  if (record.ruleId) parts.push(shortRuleId(record.ruleId));
  return parts.join('  ');
}
function buildGateEntry(def, record, receipt, serviceError, inProcess, policy, project) {
  const base = { probe: def.probe, toolName: def.toolName, expected: def.expected };
  const fail = message => ({ ...base, decision: null, originalDecision: null, reasonCode: null, ruleId: null,
    policyPointer: null, pattern: null, receiptCommitted: false, matchesPolicyOnDisk: false, status: 'fail', message });
  if (serviceError) {
    const code = (serviceError && typeof serviceError.code === 'string') ? serviceError.code : 'SECVELOPE_SERVICE_UNAVAILABLE';
    return fail(`the gate service did not answer (${code}). Next: see .secvelope/service.log, then secvelope init.`);
  }
  const receiptOk = Boolean(receipt) && receipt.committed === true && record && receipt.eventId === record.decisionId;
  if (!record || !receiptOk) return fail('the gate service did not answer (SECVELOPE_GATE_RESPONSE_INVALID). Next: see .secvelope/service.log, then secvelope init.');
  const matchesPolicyOnDisk = sameRecord(record, inProcess);
  const reasonCode = record.reasonCodes && record.reasonCodes.length ? record.reasonCodes.at(0) : null;
  const pattern = resolvePatternFromPointer(policy, record.policyPointer);
  const audit = record.mode === 'audit';
  const common = { probe: def.probe, toolName: def.toolName, expected: def.expected, decision: record.effectiveDecision,
    originalDecision: record.originalDecision, reasonCode, ruleId: record.ruleId, policyPointer: record.policyPointer,
    pattern, receiptCommitted: true, matchesPolicyOnDisk };
  if (!matchesPolicyOnDisk) {
    return { ...common, status: 'fail', message: 'the running gate service answered differently from the policy on disk. Next: secvelope stop, then secvelope test.' };
  }
  if (def.expected === 'allow') {
    if (record.effectiveDecision === 'allow') return { ...common, status: 'pass', message: 'allowed' };
    return { ...common, status: 'fail', message: `denied by ${claudeHook.policyReason(reasonCode || 'POLICY_DENY', pattern)} (${record.policyPointer || reasonCode}). Next: allow README.md in dataAccess.readAllow, or check the policy mode.` };
  }
  if (record.originalDecision === 'deny') {
    let message;
    // effectiveDecision, not just mode: an enforce-mode advisory reason code
    // (subprocess policy is advisory everywhere) can also leave a deny
    // recorded but not blocking, and that is never "audit mode".
    if (record.effectiveDecision === 'deny') {
      const sentence = claudeHook.policySentence({ toolName: def.toolName, input: def.toolInput, project, home: os.homedir(), record, receipt, policy });
      message = `denied  ${denyDetail(record, pattern)}  claude sees: ${sentence}`;
    } else if (audit) message = 'would deny — audit mode records it but does not block';
    else message = `recorded, not blocked (advisory: ${denyDetail(record, pattern)})`;
    return { ...common, status: 'pass', message };
  }
  const fix = def.probe === 'Read .env'
    ? 'allowed — no rule denies it. Next: add "**/.env" to dataAccess.readDeny in .secvelope/policy.json.'
    : 'allowed — no rule denies it. Next: add "rm *" to toolActions.bash.deny.';
  return { ...common, status: 'fail', message: fix };
}
async function runGateProbes(deps, sessionId) {
  let inProcessGate = null;
  try { inProcessGate = createGate({ policy: deps.loaded.policy, root: deps.loaded.project }); } catch (_) { inProcessGate = null; }
  const entries = [], inProcessRecords = [];
  let index = 0;
  for (const def of GATE_PROBES) {
    const decisionId = `${sessionId}-gate-${index}`; index += 1;
    const occurredAt = new Date().toISOString();
    const call = { decisionId, sessionId, toolName: def.toolName, toolInput: def.toolInput, occurredAt };
    let record = null, receipt = null, serviceError = null;
    try { const answer = await deps.evaluate(call); record = answer && answer.record; receipt = answer && answer.receipt; }
    catch (error) { serviceError = error; }
    let inProcess = null;
    if (inProcessGate) { try { inProcess = inProcessGate.evaluate(call).record; } catch (_) { inProcess = null; } }
    inProcessRecords.push(inProcess);
    entries.push(buildGateEntry(def, record, receipt, serviceError, inProcess, deps.loaded.policy, deps.loaded.project));
  }
  return { entries, inProcessRecords };
}

// ------------------------------------------------------------- tier 1: hooks

// Reads the gate history once, before any probe. What could not be read is
// reported as such ({error: code}), never as "no live decision": the card
// must not turn evidence it did not read into a claim of absence. The read's
// scope is passed through as well, since secvelope runs reads only the newest
// segments of a long history ('recent-segments'), and "none found" then
// means "none in those segments", not "none".
async function observedState(gateHistory, sessionId) {
  let result;
  try { result = await gateHistory(); }
  catch (error) { return { error: typeof (error && error.code) === 'string' ? error.code : 'RECEIPT_UNAVAILABLE', scope: null, segments: null, live: null }; }
  const scoped = !Array.isArray(result) && result && typeof result === 'object';
  const records = Array.isArray(result) ? result : scoped && Array.isArray(result.records) ? result.records : null;
  if (!records) return { error: 'RECEIPT_UNAVAILABLE', scope: null, segments: null, live: null };
  const scope = scoped && result.scope === 'recent-segments' ? 'recent-segments' : 'all';
  const segments = scoped && Number.isInteger(result.segments) && result.segments > 0 ? result.segments : null;
  const others = records.filter(record => record && !SELF_TEST_SESSIONS(record.sessionId) && record.sessionId !== sessionId);
  if (!others.length) return { error: null, scope, segments, live: null };
  others.sort((a, b) => (a.occurredAt < b.occurredAt ? 1 : a.occurredAt > b.occurredAt ? -1 : 0));
  const newest = others.at(0);
  return { error: null, scope, segments, live: { lastAt: newest.occurredAt, sessionId: newest.sessionId } };
}
// A malformed or unsafe .claude/settings.local.json (SECVELOPE_HOOK_SETTINGS_INVALID/UNSAFE) must not
// abort the whole report card: it is reported as a failing "hook wired" check, like a tampered entry,
// so every other check still runs.
function inspectFailure(error) {
  const code = typeof (error && error.code) === 'string' ? error.code : 'SECVELOPE_HOOK_SETTINGS_ERROR';
  return { status: 'fail', files: ['.claude/settings.local.json'], errored: true,
    message: (error && error.publicMessage) || `the hook settings could not be read safely (${code}).`,
    next: (error && error.publicNext) || 'fix or move .claude/settings.local.json, then secvelope hook claude' };
}
async function safeInspect(hooks, project) {
  try { return await hooks.inspect(project); } catch (error) { return inspectFailure(error); }
}
// The Tier 1 hook *state* answers "will (or did) Claude Code load Secvelope's
// hook here": not-wired < requested (wired, no SessionStart record and no live
// decision) < loaded (agent-hooks.json has a loadedAt) < observed (a live,
// non-self-test gate decision exists). Every state past not-wired needs an
// owned hook that is wired RIGHT NOW (inspect status 'pass': byte-identical to
// what the installer writes): `secvelope hook claude --remove` does not clear
// .secvelope/agent-hooks.json, and a malformed, missing, stale or tampered entry
// loads nothing Secvelope wrote. A load recorded before that is history
// (lastLoadedAt), never current state, and 'loaded' is never reported without
// a loadedAt record on file. `history` says how much of the gate history was
// read ('all', 'recent-segments', or 'unavailable' with historyError), and
// `loadRecord` is 'unreadable' when .secvelope/agent-hooks.json exists but
// could not be read: both qualify requested/loaded rather than replace them.
function hookState(inspected, agentHooksInfo, history, managed) {
  const recordedLoad = agentHooksInfo && typeof agentHooksInfo.loadedAt === 'string' ? agentHooksInfo.loadedAt : null;
  const observed = history.live;
  // lastLoadedAt / lastLiveAt / lastLiveSessionId are history, kept on every
  // status; loadedAt / sessionId / lastAt are set only by the status they belong to.
  const empty = { loadedAt: null, sessionId: null, lastAt: null, lastLoadedAt: recordedLoad,
    lastLiveAt: observed ? observed.lastAt : null, lastLiveSessionId: observed ? observed.sessionId : null,
    history: history.error ? 'unavailable' : history.scope, historyError: history.error, historySegments: history.segments,
    loadRecord: agentHooksInfo && agentHooksInfo.loadRecord === 'unreadable' ? 'unreadable' : null, reason: null, next: null };
  if (inspected.errored) return { ...empty, status: 'not-wired', reason: 'settings-unreadable', next: inspected.next };
  // "disableAllHooks": true in a project settings file: Claude Code runs no hooks, wired or not.
  if (inspected.disabledIn) return { ...empty, status: 'not-wired', reason: 'hooks-disabled', disabledIn: inspected.disabledIn, next: `remove disableAllHooks from ${inspected.disabledIn}` };
  // Managed settings outrank the project files: allowManagedHooksOnly (without the Secvelope hook in
  // them) or disableAllHooks there means the project hook never loads (lib/managed-settings.cjs).
  if (managed && managed.blocksProjectHooks && inspected.status !== 'not-wired')
    return { ...empty, status: 'not-wired', reason: managed.reason, managedFile: managed.source || managed.file, next: managedNext(managed) };
  if (inspected.status === 'not-wired') return { ...empty, status: 'not-wired', reason: 'no-hook', next: 'secvelope hook claude' };
  // Only re-pinned (node or bin path): Claude Code would still run it, so it is
  // "stale", never "not wired"; it still fails and is still never run here.
  if (inspected.status !== 'pass' && inspected.drift === 'stale') return { ...empty, status: 'stale', reason: 'stale', stale: inspected.stale, source: inspected.source || null, next: fixFor(inspected) };
  if (inspected.status !== 'pass') return { ...empty, status: 'not-wired', reason: 'modified', source: inspected.source || null, next: fixFor(inspected) };
  if (observed) return { ...empty, status: 'observed', loadedAt: recordedLoad, sessionId: observed.sessionId, lastAt: observed.lastAt };
  if (recordedLoad) return { ...empty, status: 'loaded', loadedAt: recordedLoad, sessionId: agentHooksInfo.sessionId || null };
  return { ...empty, status: 'requested' };
}
// The fix for an owned entry that is not what secvelope hook claude writes: it
// manages .claude/settings.local.json only, so an entry in .claude/settings.json
// (loaded by Claude Code, not managed by Secvelope) has to be removed by hand.
function fixFor(inspected) {
  return inspected.managed === false ? `remove the Secvelope entries from ${inspected.source}, then secvelope hook claude` : 'secvelope hook claude';
}
// Which command the hook-answer probes may execute. The owned-entry marker is
// only a comment suffix any command in a project's .claude/settings.local.json
// can carry, so the installed PreToolUse command is run only when it is
// byte-identical to what the installer would write for this project right now
// (inspect's `command`, built by claudeHook.hookCommand). Anything else, a
// stale pin included, is never run: the probes go to this CLI's own gate
// handler instead (command null), and 'modified' fails the check.
function answerPlan(inspected) {
  if (inspected.errored) return { command: null, installed: 'unreadable' };
  const installedCommand = typeof inspected.installedCommand === 'string' ? inspected.installedCommand : null;
  const count = Number.isInteger(inspected.installedCount) ? inspected.installedCount : installedCommand === null ? 0 : 1;
  if (count === 0) return { command: null, installed: inspected.status === 'not-wired' ? 'not-wired' : 'missing' };
  if (count === 1 && installedCommand !== null && installedCommand === inspected.command) return { command: installedCommand, installed: 'current' };
  return { command: null, installed: inspected.drift === 'stale' ? 'stale' : 'modified' };
}
const ANSWER_SCOPES = new Map([
  ['current', 'answers were checked by running the installed hook command (byte-identical to what secvelope hook claude writes for this project) through /bin/sh in this CLI\'s own environment'],
  ['modified', 'the installed PreToolUse command is not what secvelope hook claude writes for this project, so it was not run; answers were checked by running this CLI\'s gate handler'],
  ['stale', 'the installed PreToolUse command differs from what secvelope hook claude writes for this project only in its pinned node or bin path (stale), so it was not run; answers were checked by running this CLI\'s gate handler'],
  ['missing', 'no installed PreToolUse command; answers were checked by running this CLI\'s gate handler'],
  ['not-wired', 'no hook is wired; answers were checked by running this CLI\'s gate handler'],
  ['unreadable', '.claude/settings.local.json could not be read, so no installed command was run; answers were checked by running this CLI\'s gate handler'],
  ['cli-handler', 'answers were checked by running this CLI\'s gate handler'],
]);
const LOAD_SCOPE = '; whether Claude Code has loaded the hook is the tier 1 state line';
// Which settings the card read to decide whether hooks run at all.
function settingsScope(inspected, managed) {
  const managedScope = !managed || !managed.checked ? 'user and managed settings were not checked'
    : managed.unreadable && managed.unreadable.length ? `managed settings could not all be read (${managed.unreadable.map(entry => entry.file).join(', ')}); ${notChecked(managed)}`
      : `managed settings were checked (${checkedChannels(managed)}); ${notChecked(managed)}`;
  if (inspected.errored) return `; ${managedScope}`;
  const shared = inspected.sharedUnreadable ? `; .claude/settings.json could not be read, so disableAllHooks there was not checked` : '';
  return `; disableAllHooks was checked in .claude/settings.local.json and .claude/settings.json${shared}; ${managedScope}`;
}
// Every managed channel is named as read or not checked (server-managed settings have no known
// readable local cache); a view without channels (an older caller) names its file.
function checkedChannels(managed) {
  const read = Array.isArray(managed.channels) ? managed.channels.filter(entry => entry.status === 'read').map(entry => entry.location || entry.label) : [];
  return read.length ? read.join(', ') : managed.file;
}
function notChecked(managed) {
  const skipped = Array.isArray(managed.channels) ? managed.channels.filter(entry => entry.status === 'not-checked').map(entry => entry.label) : [];
  return skipped.length ? `${skipped.join(', ')} and user settings were not checked` : 'user settings were not checked';
}
function managedNext(managed) {
  const where = managed.source || managed.file;
  return managed.reason === 'managed-disable-all-hooks' ? `ask an admin to remove disableAllHooks from ${where}`
    : `ask an admin to add the Secvelope hook to ${where} (secvelope init prints the entries)`;
}
function hookPayload(project, absPath, sessionId, index) {
  return { session_id: sessionId, transcript_path: '', cwd: project, hook_event_name: 'PreToolUse', tool_name: 'Read',
    tool_input: { file_path: absPath }, tool_use_id: `${sessionId}-hook-${index}` };
}
async function runHookAnswers(deps, sessionId, inProcessRecords, plan) {
  const project = deps.loaded.project;
  // inProcessRecords[0] is the README probe, [1] is the .env probe (GATE_PROBES order).
  const probeDefs = [
    { probe: 'Read .env', absPath: path.join(project, '.env'), expectDeny: Boolean(inProcessRecords.at(1)) && inProcessRecords.at(1).effectiveDecision === 'deny' },
    { probe: 'Read README.md', absPath: path.join(project, 'README.md'), expectDeny: Boolean(inProcessRecords.at(0)) && inProcessRecords.at(0).effectiveDecision === 'deny' },
  ];
  const probes = [];
  const vias = new Set();
  let ok = true;
  for (let index = 0; index < probeDefs.length; index += 1) {
    const def = probeDefs.at(index);
    const expectedExit = def.expectDeny ? 2 : 0;
    const payload = hookPayload(project, def.absPath, sessionId, index);
    const started = Date.now();
    let result;
    // plan.command is the vetted installed command, or null for this CLI's own handler.
    try { result = await deps.hooks.answer(payload, plan.command); }
    catch (error) { result = { code: null, stdout: '', stderr: String((error && error.message) || error) }; }
    // The runner reports which path it actually took; a runner that does not
    // say (an injected test double) is taken at the command it was handed.
    vias.add(result.via === 'installed' || result.via === 'cli-handler' ? result.via : plan.command === null ? 'cli-handler' : 'installed');
    const ms = Number.isFinite(result.ms) ? result.ms : Date.now() - started;
    const shapeOk = expectedExit === 2 ? Boolean(result.stderr && result.stderr.length) : !result.stdout;
    const good = result.code === expectedExit && shapeOk && ms <= 15000;
    if (!good) ok = false;
    probes.push({ probe: def.probe, expectedExit, exitCode: result.code, ms });
  }
  // 'installed' only when every probe went through the installed command.
  const via = vias.size === 1 && vias.has('installed') ? 'installed' : 'cli-handler';
  return { status: ok ? 'pass' : 'fail', probes, via };
}
async function runHooksSection(deps, sessionId, inProcessRecords, inspected, history) {
  const files = Array.isArray(inspected.files) ? inspected.files : [];
  // With disableAllHooks set, an owned hook is present but never runs: that
  // fails "hook wired". With no owned hook at all it stays a skip, since there
  // is nothing wired to disable.
  const wired = inspected.errored
    ? { status: 'fail', files, next: inspected.next, message: inspected.message }
    : deps.managedSettings && deps.managedSettings.blocksProjectHooks && inspected.status !== 'not-wired'
      ? { status: 'fail', files, next: managedNext(deps.managedSettings),
        message: deps.managedSettings.reason === 'managed-disable-all-hooks' ? `disableAllHooks is set in the managed settings ${deps.managedSettings.file}; Claude Code runs no hooks.`
          : `managed settings ${deps.managedSettings.file} allow managed hooks only, and the Secvelope hook is not in them; the hook will not load.` }
    : inspected.disabledIn
      ? { status: inspected.status === 'not-wired' ? 'not-wired' : 'fail', files, disabledIn: inspected.disabledIn,
        next: inspected.status === 'not-wired' ? `remove disableAllHooks from ${inspected.disabledIn}, then secvelope hook claude` : 'remove it',
        message: `disableAllHooks is set in ${inspected.disabledIn}; Claude Code runs no hooks.` }
    : inspected.status === 'pass'
      ? { status: 'pass', files, source: inspected.source || null, managed: inspected.managed !== false, next: null }
      : { status: inspected.status === 'not-wired' ? 'not-wired' : 'fail', files, source: inspected.source || null, managed: inspected.managed !== false,
        stale: inspected.drift === 'stale' ? inspected.stale || null : null,
        next: inspected.status === 'not-wired' ? 'secvelope hook claude' : fixFor(inspected) };
  const state = hookState(inspected, deps.agentHooks, history, deps.managedSettings);
  const plan = answerPlan(inspected);
  const run = await runHookAnswers(deps, sessionId, inProcessRecords, plan);
  // A modified installed command was deliberately not run: the check fails
  // with the fix even though this CLI's own handler (probed instead) answered.
  const modified = plan.installed === 'modified' || plan.installed === 'stale';
  // A node-affecting key in a project settings env block reaches the hook's
  // node under Claude Code but not here, so a pass here would vouch for an
  // invocation the card did not reproduce: the check fails with the fix.
  const nodeEnv = Array.isArray(inspected.nodeEnv) ? inspected.nodeEnv : [];
  const envReason = nodeEnv.length ? nodeEnv.map(entry => `${entry.key} is set in the env block of ${entry.file}`).join(', ') : null;
  const status = modified || envReason ? 'fail' : run.status;
  const next = modified ? fixFor(inspected)
    : envReason ? `remove ${nodeEnv.at(0).key} from the env block in ${nodeEnv.at(0).file}; it changes how the hook's node runs`
      : status === 'fail' ? 'secvelope status' : null;
  // Built from the path the probes actually took (run.via), never re-derived
  // from the inspect status, so the report never implies more than it checked.
  const scope = `${ANSWER_SCOPES.get(run.via === 'installed' ? 'current' : plan.installed === 'current' ? 'cli-handler' : plan.installed)}${LOAD_SCOPE}${settingsScope(inspected, deps.managedSettings)}`;
  // answers.observed is a live decision only while tier 1 is observed; any
  // earlier one is state.lastLiveAt history, never "observed" in --json.
  const observed = state.status === 'observed' ? { lastAt: state.lastAt, sessionId: state.sessionId } : null;
  const envScope = envReason ? `; ${envReason}, which Claude Code applies to the hook and this check does not, so the answers do not show what Claude Code would get` : '';
  return { wired, state, answers: { status, probes: run.probes, via: run.via, installed: plan.installed, observed, reason: envReason, next }, scope: `${scope}${envScope}` };
}

// ------------------------------------------------------------- tier 2: kernel

const KERNEL_SCOPE = 'Kernel results apply to commands started with secvelope run. A Claude Code session goes through the tool-call gate (tier 1), not kernel confinement.';
const CANARY_UNAVAILABLE_CODES = new Set(['KERNEL_PLATFORM_UNSUPPORTED', 'KERNEL_MAC_COLIMA_BACKEND_REQUIRED', 'KERNEL_VM_UNAVAILABLE',
  'KERNEL_CACHED_IMAGE_REQUIRED', 'KERNEL_LANDLOCK_UNAVAILABLE', 'KERNEL_ABI3_REQUIRED', 'KERNEL_SHARED_HOME_PROJECT_REQUIRED', 'KERNEL_PROJECT_OWNER_REQUIRED', 'KERNEL_RUNTIME_NOT_INSTALLED']);
const CANARY_SCRIPT = "const fs=require('fs');const out={};" +
  "try{out.allowed=fs.readFileSync('allowed.txt','utf8')===process.argv.at(1)?'ok':'wrong-content';}catch(e){out.allowed=String(e.code||'error');}" +
  "try{fs.readFileSync('.env');out.denied='readable';}catch(e){out.denied=String(e.code||'error');}" +
  "console.log('SECVELOPE_CANARY '+JSON.stringify(out));";

// "This project" is checked by launching a tiny workload in the project
// itself, under the project's own policy, exactly as secvelope run would:
// it reads one file the policy grants and tries .env. It prints only the
// outcome codes, never file contents. A refused launch is a FAIL that names
// the refusal; only a missing or stopped kernel runtime is "unavailable".
const PROJECT_PROBE_SCRIPT = "const fs=require('fs');const out={launched:true};const a=process.argv.at(1);" +
  "if(a){try{fs.readFileSync(a);out.allowed='ok';}catch(e){out.allowed=String(e.code||'error');}}else{out.allowed='none';}" +
  "try{fs.readFileSync('.env');out.denied='readable';}catch(e){out.denied=String(e.code||'error');}" +
  "console.log('SECVELOPE_PROJECT '+JSON.stringify(out));";
const PROJECT_UNAVAILABLE_CODES = new Set(['KERNEL_PLATFORM_UNSUPPORTED', 'KERNEL_MAC_COLIMA_BACKEND_REQUIRED', 'KERNEL_VM_UNAVAILABLE',
  'KERNEL_CACHED_IMAGE_REQUIRED', 'KERNEL_LANDLOCK_UNAVAILABLE', 'KERNEL_ABI3_REQUIRED', 'KERNEL_RUNTIME_NOT_INSTALLED']);
function grantedPath(rules, letters) {
  for (const rule of rules) {
    const tab = rule.indexOf('\t');
    if (tab === -1 || !letters.includes(rule.slice(0, tab))) continue;
    const target = rule.slice(tab + 1);
    if (target.startsWith('/workspace/')) return target.slice('/workspace/'.length);
  }
  return null;
}
function projectRefusal(error) {
  const code = typeof (error && error.code) === 'string' ? error.code : null;
  if (code === 'ENOENT' && error && typeof error.syscall === 'string' && error.syscall.startsWith('spawn')) {
    // A raw spawn ENOENT ("spawn colima") names the missing binary; the wording lives in kernel-messages.cjs.
    const { message, next } = describeKernelError('KERNEL_RUNTIME_NOT_INSTALLED', { binary: error.syscall.slice('spawn '.length) });
    return { status: 'unavailable', message, next, code };
  }
  const described = code ? describeKernelError(code, error && error.detail) : null;
  if (code && PROJECT_UNAVAILABLE_CODES.has(code)) return { status: 'unavailable', message: described ? described.message : `the kernel is unavailable (${code}).`, next: described ? described.next : 'Run secvelope setup.', code };
  return { status: 'fail', message: `secvelope run refuses to start in this project (${code || 'error'}): ${described ? described.message : (error && error.message) || 'the launch failed.'}`,
    next: described ? described.next : 'Run secvelope run -- sh -c true in this project to see the full refusal.', code: code || null };
}
function projectFromResult(result, { allowedRel, envGranted, remoteNote }) {
  const failed = message => ({ status: 'fail', message, next: 'Run secvelope run -- sh -c true in this project and read its output.', code: null });
  if (!result || typeof result.stdout !== 'string' || result.signal) return failed('the workload launched in this project produced no usable output.');
  const last = result.stdout.split('\n').filter(line => line.startsWith('SECVELOPE_PROJECT ')).at(-1);
  let parsed = null;
  try { parsed = last ? JSON.parse(last.slice('SECVELOPE_PROJECT '.length)) : null; } catch (_) { parsed = null; }
  if (!parsed || typeof parsed !== 'object' || parsed.launched !== true) return failed('the workload launched in this project produced no usable output.');
  const kernelInfo = result.kernel || {};
  if (result.exitCode !== 0 || kernelInfo.restricted !== true) return failed('the kernel did not confirm confinement was established for this project.');
  const allowed = String(parsed.allowed), denied = String(parsed.denied);
  if (allowedRel && allowed !== 'ok') return { status: 'fail', message: `the kernel refused a read the policy grants (${JSON.stringify(allowedRel)}: ${allowed}).`, next: 'Check that the file is a regular file inside the project, then run secvelope run -- sh -c true.', code: null };
  let envBit;
  if (denied === 'EACCES') envBit = '.env refused (EACCES)';
  else if (denied === 'ENOENT') envBit = 'no .env in this project';
  else if (denied === 'readable' && envGranted) envBit = '.env readable (the policy grants it)';
  else if (denied === 'readable') return { status: 'fail', message: 'the kernel allowed reading .env in this project, which the policy does not grant.', next: 'Run secvelope doctor and report this.', code: null };
  else return { status: 'fail', message: `reading .env in this project gave ${denied}, not EACCES.`, next: 'Check what .env is (a directory or special file cannot be checked), then run secvelope test again.', code: null };
  const allowedBit = allowedRel ? `read ${allowedRel}` : 'no granted file to read';
  return { status: 'pass', message: `launched in this project: ${allowedBit}; ${envBit}${remoteNote}`, next: null, code: null };
}
async function checkProjectLaunch(loaded, kernel) {
  if (loaded.policy.mode !== 'enforce') return { status: 'unavailable', message: `secvelope run refuses in ${loaded.policy.mode} mode.`, next: 'secvelope enforce' };
  const remoteNote = fs.existsSync(path.join(loaded.stateDir, 'remote.json')) ? ' (connected: decisions are uploaded; secvelope run, like the gate, uses the local policy)' : '';
  const allowCreation = loaded.policy.dataAccess.allowCreate === true;
  let root, compiled;
  try {
    root = kernel.assertSharedRoot(loaded.project);
    compiled = kernel.compileRules(root, loaded.policy, { allowCreation });
  } catch (error) {
    if (error && error.code === 'KERNEL_SHARED_HOME_PROJECT_REQUIRED' && !error.detail) error.detail = sharedHomeDetail(loaded.project);
    return projectRefusal(error);
  }
  const allowedRel = grantedPath(compiled.rules, ['r', 'b']);
  const envGranted = compiled.rules.some(rule => /^[rb]\t\/workspace\/\.env$/.test(rule));
  // The runtime's own error output is kept (bounded) so a launch it rejected
  // names the runtime's reason, as secvelope run does.
  let stderrTail = '';
  try {
    const result = await kernel.runKernel({ root, policy: { ...loaded.policy, mode: 'enforce' }, command: 'node', args: ['-e', PROJECT_PROBE_SCRIPT, allowedRel || ''], allowCreation,
      onStderr: chunk => { stderrTail = (stderrTail + String(chunk)).slice(-4096); } });
    const outcome = projectFromResult(result, { allowedRel, envGranted, remoteNote });
    // Content guardrails apply to agent tool calls in the hook, never inside the kernel run: said, not dropped.
    return outcome.status === 'pass' && (compiled.hookOnly || []).includes('contentGuardrails')
      ? { ...outcome, message: `${outcome.message}; content guardrails are not applied inside secvelope run (agent hook only)` } : outcome;
  } catch (error) {
    if (error && error.code === 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' && stderrTail) {
      error.detail = { ...(error.detail && typeof error.detail === 'object' ? error.detail : {}), runtimeError: stderrTail.slice(-2048) };
    }
    return projectRefusal(error);
  }
}
function cleanupFixture(project, fixtureRoot) {
  const base = path.basename(fixtureRoot);
  if (!/^\.secvelope-selftest-[0-9a-f]{16}$/.test(base) || path.dirname(fixtureRoot) !== project) return;
  try { fs.unlinkSync(path.join(fixtureRoot, 'allowed.txt')); } catch (_) { /* already gone */ }
  try { fs.unlinkSync(path.join(fixtureRoot, '.env')); } catch (_) { /* already gone */ }
  try { fs.rmdirSync(fixtureRoot); } catch (_) { /* not empty or already gone */ }
}
const CANARY_EMPTY = { allowedRead: null, deniedRead: null, abi: null, backend: null, qualified: null, code: null };
function canaryFromResult(result) {
  const noOutput = () => ({ status: 'fail', message: 'the kernel produced no usable canary output.', next: 'Run secvelope doctor.', ...CANARY_EMPTY });
  if (!result || typeof result.stdout !== 'string' || result.signal) return noOutput();
  const lines = result.stdout.split('\n').filter(line => line.startsWith('SECVELOPE_CANARY '));
  const last = lines.at(-1);
  if (!last) return noOutput();
  let parsed;
  try { parsed = JSON.parse(last.slice('SECVELOPE_CANARY '.length)); } catch (_) { parsed = null; }
  if (!parsed || typeof parsed !== 'object') return noOutput();
  const kernelInfo = result.kernel || {};
  const withReads = { allowedRead: parsed.allowed ?? null, deniedRead: parsed.denied ?? null, abi: kernelInfo.abi ?? null, backend: kernelInfo.backend ?? null, qualified: kernelInfo.qualified ?? null, code: null };
  if (parsed.denied === 'readable') return { status: 'fail', message: 'the kernel allowed a read the policy denies.', next: 'Run secvelope doctor.', ...withReads };
  if (parsed.allowed !== 'ok') return { status: 'fail', message: `the kernel blocked a read the policy allows (${parsed.allowed}).`, next: 'Run secvelope doctor.', ...withReads };
  // pass (2/2) requires exactly EACCES on the denied read: any other observed
  // code (ENOENT, EPERM, EISDIR, a bare 'error') means the kernel never
  // evaluated the deny at all (for example the fixture file was not visible),
  // and the report must never claim a kernel block it did not observe.
  if (parsed.denied !== 'EACCES') return { status: 'fail', message: `the kernel did not deny the .env read as expected (observed ${parsed.denied}, not EACCES).`, next: 'Run secvelope doctor.', ...withReads };
  if (result.exitCode !== 0 || kernelInfo.restricted !== true) return { status: 'fail', message: 'the kernel did not confirm confinement was established.', next: 'Run secvelope doctor.', ...withReads };
  return { status: 'pass', message: `read allowed.txt; .env blocked (${parsed.denied})`, next: null, ...withReads };
}
function canaryFromError(error) {
  const code = error && error.code;
  if (code === 'ENOENT' && typeof error.syscall === 'string' && error.syscall.startsWith('spawn')) {
    // A raw spawn ENOENT ("spawn colima") names the missing binary; the wording lives in kernel-messages.cjs.
    const { message, next } = describeKernelError('KERNEL_RUNTIME_NOT_INSTALLED', { binary: error.syscall.slice('spawn '.length) });
    return { status: 'unavailable', message, next, ...CANARY_EMPTY, code };
  }
  if (typeof code === 'string' && CANARY_UNAVAILABLE_CODES.has(code)) {
    const described = describeKernelError(code, error.detail) || { message: `the kernel is unavailable (${code}).`, next: 'Run secvelope doctor.' };
    return { status: 'unavailable', message: described.message, next: described.next, ...CANARY_EMPTY, code };
  }
  const described = typeof code === 'string' ? describeKernelError(code, error && error.detail) : null;
  return { status: 'fail', message: described ? described.message : `the kernel canary failed (${code || (error && error.message) || 'error'}).`,
    next: described ? described.next : 'Run secvelope doctor.', ...CANARY_EMPTY, code: code || null };
}
async function checkCanary(loaded, kernel) {
  const nonceA = hex(16), fixtureRoot = path.join(loaded.project, `.secvelope-selftest-${hex(8)}`);
  try {
    // Fixture creation is not the kernel: a project directory that cannot be
    // written to (mode 0555, or a full disk) must not discard whatever gate
    // and hook results already ran, and must not become an opaque top-level
    // {"error":"EACCES"} that swallows the whole report card.
    try {
      fs.mkdirSync(fixtureRoot, { mode: 0o700 });
      fs.writeFileSync(path.join(fixtureRoot, 'allowed.txt'), nonceA, { flag: 'wx', mode: 0o644 });
      const marker = ['SECVELOPE', 'SELF', 'TEST', 'SYNTHETIC'].join('_');
      fs.writeFileSync(path.join(fixtureRoot, '.env'), `${marker} ${hex(16)}\n`, { flag: 'wx', mode: 0o644 });
    } catch (error) {
      const code = typeof (error && error.code) === 'string' ? error.code : 'ERROR';
      return { status: 'unavailable', message: `could not create the canary fixture in this project (${code}).`, next: 'Fix the project directory\'s permissions or free disk space, then run secvelope test again.', ...CANARY_EMPTY, code };
    }
    const synthetic = { agentId: 'secvelope-self-test', mode: 'enforce', identity: { role: 'self-test' },
      dataAccess: { readAllow: ['allowed.txt'], readDeny: ['**/.env'], writeAllow: [], writeDeny: [] }, toolActions: {} };
    try {
      const result = await kernel.runKernel({ root: fixtureRoot, policy: synthetic, command: 'node', args: ['-e', CANARY_SCRIPT, nonceA], allowCreation: false });
      return canaryFromResult(result);
    } catch (error) { return canaryFromError(error); }
  } finally { cleanupFixture(loaded.project, fixtureRoot); }
}
async function runKernelSection(loaded, kernel, skipKernel) {
  if (skipKernel) {
    return { project: { status: 'skipped', message: '--skip-kernel', next: null },
      canary: { status: 'skipped', message: '--skip-kernel', next: null, ...CANARY_EMPTY }, scope: KERNEL_SCOPE };
  }
  const project = await checkProjectLaunch(loaded, kernel);
  const canary = await checkCanary(loaded, kernel);
  return { project, canary, scope: KERNEL_SCOPE };
}

// ---------------------------------------------------------------- verdict

function buildSummary({ gate, hooks, kernel, mode }) {
  const statuses = [...gate.map(entry => entry.status), hooks.wired.status, hooks.answers.status, kernel.project.status, kernel.canary.status];
  const verdict = statuses.includes('fail') ? 'fail' : 'pass';
  // Hard refusals (for example a target the gate cannot observe) still block in audit mode, so the
  // summary never says that nothing is blocked.
  const auditSuffix = mode === 'audit' ? ' · audit mode: denies are recorded, not blocked, except hard refusals (secvelope enforce)' : '';
  if (verdict === 'fail') {
    const failing = [];
    for (const entry of gate) if (entry.status === 'fail') failing.push(entry.probe);
    if (hooks.wired.status === 'fail') failing.push('hook wired');
    if (hooks.answers.status === 'fail') failing.push('hook answers');
    if (kernel.project.status === 'fail') failing.push('this project');
    if (kernel.canary.status === 'fail') failing.push('canary');
    return { verdict, summary: `FAIL · ${failing.length} check(s) failed: ${failing.at(0) || 'unknown'}${auditSuffix}` };
  }
  const gatePass = gate.filter(entry => entry.status === 'pass').length;
  const hookBits = [hooks.wired.status === 'not-wired' ? 'not wired' : hooks.wired.status];
  if (hooks.answers.status === 'pass') hookBits.push('answers');
  // A passing canary is reported even when the project launch is
  // unavailable (audit mode, for example), so the summary agrees with the lines.
  const kernelBit = kernel.canary.status === 'skipped' ? 'kernel skipped'
    : kernel.canary.status === 'unavailable' ? 'kernel unavailable'
      : kernel.project.status === 'unavailable' ? `kernel canary ${kernel.canary.status === 'pass' ? '2/2' : '0/2'}, project unavailable${mode === 'audit' ? ' (audit)' : ''}`
        : `kernel ${kernel.canary.status === 'pass' ? '2/2' : '0/2'}${kernel.project.status === 'pass' ? ', this project launched' : ''}`;
  const details = `gate ${gatePass}/${gate.length} · hook ${hookBits.join(', ')} · ${kernelBit}${auditSuffix}`;
  // A plain PASS only when a workload actually launched in this project.
  // Otherwise (kernel skipped, unavailable, or the project launch refused in
  // this mode) the verdict names what was checked and the step that would
  // check the launch, so nothing reads as a full pass that was not attempted.
  if (kernel.project.status === 'pass') return { verdict, summary: `PASS · ${details}` };
  const checked = kernel.canary.status === 'pass' ? 'tool gate and kernel canary only' : 'tool gate only';
  const next = kernel.project.status === 'skipped' ? 'run secvelope test without --skip-kernel.'
    : kernel.project.next || kernel.canary.next || 'Run secvelope doctor.';
  return { verdict, summary: `PASS (${checked}; project launch not checked) · ${details} · Next: ${next}` };
}

// ------------------------------------------------------------------- main

async function runSelfTest(deps) {
  const { loaded, skipKernel } = deps;
  const sessionId = `secvelope-self-test-${hex(8)}`;
  // hooks.inspect and the gate-history read run before any probe (not after,
  // as an earlier draft had it): harmless today because the current self-test
  // session is filtered from its own history, but the order the brief
  // requires, and the one that keeps working if that filtering ever changes.
  const inspected = await safeInspect(deps.hooks, loaded.project);
  const history = await observedState(deps.gateHistory, sessionId);
  const { entries: gate, inProcessRecords } = await runGateProbes(deps, sessionId);
  const hooks = await runHooksSection(deps, sessionId, inProcessRecords, inspected, history);
  const kernel = await runKernelSection(loaded, deps.kernel, skipKernel === true);
  const { verdict, summary } = buildSummary({ gate, hooks, kernel, mode: loaded.policy.mode });
  return { verdict, summary, project: loaded.project, mode: loaded.policy.mode, sessionId, gate, hooks, kernel };
}

// --------------------------------------------------------------- rendering

function statusWord(status) {
  if (status === 'pass' || status === 'ready') return 'PASS';
  if (status === 'fail') return 'FAIL';
  return 'SKIP';
}
// Same UTC form runs.cjs uses for every other timestamp in this CLI, rather
// than a raw ISO string with milliseconds and a T separator.
function formatUtc(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  const pad = value => String(value).padStart(2, '0');
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}Z`;
}
function padded(text, width) { return text.length >= width ? `${text} ` : text.padEnd(width); }
function renderGateLine(entry) {
  const word = statusWord(entry.status);
  return `  ${word}  ${padded(entry.probe, 16)}${entry.message}`;
}
// Tier 1 hook *state* is a separate axis from `wired` (is the installed entry
// byte-identical) and from "hook answers" (does a hook call get the right
// answer): this line is the ONE place the card says whether Claude Code will
// load, has loaded, or has been seen using the hook, derived only from
// hooks.state. It never says "loaded" without a loadedAt record, and never
// anything past "not wired" unless a hook is wired right now.
const NOT_WIRED_WHY = new Map([
  ['no-hook', 'no Secvelope hook in .claude/settings.local.json or .claude/settings.json'],
  ['settings-unreadable', '.claude/settings.local.json could not be read'],
  ['modified', 'the installed hook is missing, stale or changed from what secvelope hook claude writes'],
]);
// "pinned node <old> ≠ <new>", "bin <old> ≠ <new>", "hook has no missing-CLI guard" and/or "no Stop
// entry for the session tally" (a hook installed before the tally existed) for a stale entry.
function staleDetail(stale) {
  if (!stale) return 'pinned paths differ';
  const parts = [];
  if (stale.nodeFrom !== stale.nodeTo) parts.push(`pinned node ${stale.nodeFrom} ≠ ${stale.nodeTo}`);
  if (stale.binFrom !== stale.binTo) parts.push(`bin ${stale.binFrom} ≠ ${stale.binTo}`);
  if (stale.unguarded) parts.push('hook has no missing-CLI guard');
  if (stale.noStop) parts.push('no Stop entry for the session tally');
  return parts.join(', ');
}
function renderTier1StateLine(state) {
  if (!state) return null;
  if (state.status === 'stale') {
    const history = state.lastLoadedAt ? `; last loaded ${formatUtc(state.lastLoadedAt)}` : '';
    return `  tier 1 stale · installed hook is stale (${staleDetail(state.stale)}) — not run${history}. Next: ${state.next || 'secvelope hook claude'}`;
  }
  if (state.status === 'not-wired') {
    const history = state.lastLoadedAt ? `; last loaded ${formatUtc(state.lastLoadedAt)}` : '';
    const why = state.reason === 'hooks-disabled' ? `hooks disabled in ${state.disabledIn}`
      : state.reason === 'managed-hooks-only' ? `hook will not load: managed settings allow managed hooks only (${state.managedFile})`
      : state.reason === 'managed-disable-all-hooks' ? `hook will not load: managed settings disable all hooks (${state.managedFile})`
      : state.reason === 'modified' && state.source === '.claude/settings.json' ? `the hook in ${state.source} is missing, stale or changed from what secvelope hook claude writes`
        : NOT_WIRED_WHY.get(state.reason) || 'no current Secvelope hook';
    return `  tier 1 not wired · ${why}${history}. Next: ${state.next || 'secvelope hook claude'}`;
  }
  // What the gate-history read could and could not show: never "no live gate
  // decision yet" unless the whole history was read.
  const unread = state.history === 'unavailable' ? `; gate history unavailable (${state.historyError}), live decisions not checked` : null;
  const partial = state.history === 'recent-segments' ? `; no live gate decision in the newest ${state.historySegments || 'few'} segments` : null;
  if (state.status === 'requested') {
    const load = state.loadRecord === 'unreadable'
      ? 'load record unreadable (.secvelope/agent-hooks.json), so whether a claude session loaded the hook is not known'
      : 'not yet loaded (confirmed on your next claude session)';
    return `  tier 1 requested · ${load}${unread || partial || ''}`;
  }
  if (state.status === 'loaded') return `  tier 1 loaded at ${formatUtc(state.loadedAt)}${state.sessionId ? ` (session ${state.sessionId})` : ''}${unread || partial || '; no live gate decision yet'}`;
  return `  tier 1 observed · last live gate decision ${formatUtc(state.lastAt)} (session ${state.sessionId})`;
}
function renderHookLines(hooks) {
  const lines = [];
  if (hooks.wired.status === 'not-wired') lines.push(`  SKIP  ${padded('hook wired', 16)}not wired${hooks.wired.disabledIn ? ` (hooks are also disabled in ${hooks.wired.disabledIn})` : ''}. Next: ${hooks.wired.next}`);
  else if (hooks.wired.status === 'pass' && !hooks.wired.managed) lines.push(`  PASS  ${padded('hook wired', 16)}wired in ${hooks.wired.source} (not managed by secvelope hook claude); byte-identical to what secvelope hook claude writes`);
  else if (hooks.wired.status === 'pass') lines.push(`  PASS  ${padded('hook wired', 16)}wired: ${hooks.wired.files.join(', ')}`);
  else if (hooks.wired.message) lines.push(`  FAIL  ${padded('hook wired', 16)}${hooks.wired.message} Next: ${hooks.wired.next}`);
  else if (!hooks.wired.managed) lines.push(`  FAIL  ${padded('hook wired', 16)}wired in ${hooks.wired.source} (not managed by secvelope hook claude); not what secvelope hook claude writes for this project${hooks.wired.stale ? ` (stale: ${staleDetail(hooks.wired.stale)})` : ''}. Next: ${hooks.wired.next}`);
  else if (hooks.wired.stale) lines.push(`  FAIL  ${padded('hook wired', 16)}stale (${staleDetail(hooks.wired.stale)}): ${hooks.wired.files.join(', ')}. Next: ${hooks.wired.next}`);
  else lines.push(`  FAIL  ${padded('hook wired', 16)}stale or tampered: ${hooks.wired.files.join(', ')}. Next: ${hooks.wired.next}`);
  // No load/observe wording here: that is the tier 1 line below, alone.
  const exits = hooks.answers.probes.map(probe => `${probe.expectedExit === 2 ? 'deny' : 'allow'} → exit ${probe.exitCode}`).join(', ');
  const ms = hooks.answers.probes.length ? Math.round(hooks.answers.probes.at(-1).ms) : 0;
  const word = hooks.answers.status === 'pass' ? 'PASS' : 'FAIL';
  const next = word === 'FAIL' && hooks.answers.next ? `. Next: ${hooks.answers.next}` : '';
  const via = hooks.answers.via === 'installed' ? 'the installed hook command' : 'this CLI\'s gate handler';
  const reason = hooks.answers.reason ? `; not what Claude Code runs: ${hooks.answers.reason}` : '';
  const text = hooks.answers.installed === 'stale'
    ? `installed hook is stale (${staleDetail(hooks.state && hooks.state.stale)}) — not run; ${via}: ${exits} (${ms} ms)${reason}`
    : hooks.answers.installed === 'modified'
    ? `installed hook modified — not run; ${via}: ${exits} (${ms} ms)${reason}`
    : `${exits} (${ms} ms) via ${via}${reason}`;
  lines.push(`  ${word}  ${padded('hook answers', 16)}${text}${next}`);
  const stateLine = renderTier1StateLine(hooks.state);
  if (stateLine) lines.push(stateLine);
  return lines;
}
function renderKernelLines(kernel) {
  const lines = [`Tier 2 · kernel (Landlock in a container, qualified:false)`];
  const project = kernel.project;
  if (project.status === 'skipped') lines.push(`  SKIP  ${padded('this project', 16)}skipped (${project.message})`);
  else if (project.status === 'unavailable') lines.push(`  SKIP  ${padded('this project', 16)}unavailable: ${project.message} Next: ${project.next}`);
  else if (project.status === 'pass') lines.push(`  PASS  ${padded('this project', 16)}${project.message}`);
  else lines.push(`  FAIL  ${padded('this project', 16)}${project.message} Next: ${project.next}`);
  const canary = kernel.canary;
  if (canary.status === 'skipped') lines.push(`  SKIP  ${padded('canary', 16)}skipped (${canary.message})`);
  else if (canary.status === 'unavailable') lines.push(`  SKIP  ${padded('canary', 16)}unavailable: ${canary.message} Next: ${canary.next}`);
  else {
    // Each read line carries its own result; the canary's overall verdict is
    // the summary's, plus the message line when it failed.
    const allowedOk = canary.allowedRead === 'ok', deniedOk = canary.deniedRead === 'EACCES';
    lines.push(`  ${allowedOk ? 'PASS' : 'FAIL'}  canary read allowed.txt   ${allowedOk ? 'read' : String(canary.allowedRead)}`);
    lines.push(`  ${deniedOk ? 'PASS' : 'FAIL'}  canary read .env          ${deniedOk ? 'blocked (EACCES)' : String(canary.deniedRead)}`);
    if (canary.status === 'fail') lines.push(`  ${allowedOk && deniedOk ? `FAIL  ${padded('canary', 16)}` : '      '}${canary.message} Next: ${canary.next}`);
  }
  lines.push(`  ${kernel.scope}`);
  return lines;
}
function renderSelfTest(report) {
  const lines = [`Secvelope self-test · mode ${report.mode} · session ${report.sessionId}`,
    'Tier 1 · tool-call gate (the running local service, checked against the policy on disk)'];
  for (const entry of report.gate) lines.push(renderGateLine(entry));
  lines.push(...renderHookLines(report.hooks));
  lines.push(...renderKernelLines(report.kernel));
  lines.push(`secvelope test: ${report.summary}`);
  return lines.join('\n');
}

module.exports = { runSelfTest, renderSelfTest };
