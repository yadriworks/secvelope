// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// `secvelope relocate`: after a person moves or renames a project folder, its state (config.json) and
// its Claude Code hooks still name the old folder, and every command and call is refused with
// SECVELOPE_PROJECT_MOVED. Relocate rebinds them to the folder it runs in. A copy is never rebound: the
// copy and its original would then share one signed history and one signing key.
//
// Steps, in order (a rerun after any partial relocate reaches the same end state):
//   1. load the state at the real path of the folder, accepting a recorded folder that differs;
//   2. classify the recorded folder (classifyOriginal) and refuse a copy;
//   3. move init's path-derived grants in policy.json to the new folder (moveGrants; a rerun finds
//      nothing stale);
//   4. append a signed relocation record to the project's own history, before the rebind, so there is
//      never a rebind without a record (a rerun after a record without a rebind writes one more);
//   5. rebind config.json (state.rebindProject, a compare-and-swap);
//   6. re-pin the hooks, only where Secvelope-owned hooks are installed;
//   7. stop the service that ran for the old folder.
// Steps 6 and 7 run on every relocate, each even when the other fails; the first error is reported
// after both, hooks first.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { receipts } = require('@yadriworks/secvelope-core');
const { policyDigest } = require('./policy-digest.cjs');
const state = require('./state.cjs');
const service = require('./service.cjs');
const claudeHook = require('./claude-hook.cjs');

const CONFIG_LIMIT = 16384;
function failure(code, detail) { const error = new Error(code); error.code = code; if (detail) error.detail = detail; return error; }

// The recorded folder's config.json as a plain object, or null when it is missing, unreadable, not a
// regular file, over 16 KiB or not a JSON object. Opened without following a link and without blocking.
function readOriginalConfig(file) {
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch (_) { return null; }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > CONFIG_LIMIT) return null;
    const buffer = Buffer.alloc(CONFIG_LIMIT + 1);
    let length = 0;
    for (;;) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
      if (length > CONFIG_LIMIT) return null;
    }
    const value = JSON.parse(buffer.subarray(0, length).toString('utf8'));
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch (_) { return null; } finally { fs.closeSync(fd); }
}
// What the recorded folder is now, seen from here, with fs calls only:
//   'gone'           <recorded>/.secvelope does not exist (ENOENT or ENOTDIR): moved, renamed, deleted,
//                    or never on this machine (a backup, an archive, another disk); not proof of a move;
//   'same-directory' it is this folder's own .secvelope (same dev and inode): a leftover link or a bind mount;
//   'same-history'   another .secvelope holding this enrollment: this folder is a copy of it;
//   'other-history'  another .secvelope holding another enrollment: the original was initialized again;
//   'unknown'        anything that cannot be checked (an unreadable or invalid config.json, any other error).
function classifyOriginal({ recorded, current, enrollmentId }) {
  let original;
  try { original = fs.statSync(path.join(recorded, '.secvelope'), { bigint: true }); }
  catch (error) { return error.code === 'ENOENT' || error.code === 'ENOTDIR' ? 'gone' : 'unknown'; }
  let own;
  try { own = fs.statSync(path.join(current, '.secvelope'), { bigint: true }); } catch (_) { return 'unknown'; }
  if (original.dev === own.dev && original.ino === own.ino) return 'same-directory';
  const config = readOriginalConfig(path.join(recorded, '.secvelope', 'config.json'));
  if (!config || typeof config.enrollmentId !== 'string') return 'unknown';
  return config.enrollmentId === enrollmentId ? 'same-history' : 'other-history';
}

// The service that ran for this folder, gone without clearing its runtime.json (it idled out after
// the move and its clean-up named the old folder, or it crashed): cleared as service.clearStaleService
// decides (the lock names the same boot and pid, and that process is proven gone). A lock that
// recorded no process identity (macOS, or one an older release wrote) on this host is cleared when its
// PID no longer exists. True when it was cleared.
async function clearIfGone(root, runtime) {
  return Boolean(await service.clearStaleService(root, runtime, { unrecorded: true }));
}
// Only a PID shown by its recorded identity to be the old service is named as one to end. Any other
// PID may now be an unrelated process: it is neither signalled nor offered as one to end.
function stopRefused(pid, proven) {
  const error = failure('E_SERVICE_STOP', { pid });
  if (proven) {
    error.publicMessage = `The Secvelope service (process ${pid}) that ran for this project before the move did not stop.`;
    error.publicNext = `Wait a few seconds and run secvelope relocate again; if it stays, end process ${pid} yourself.`;
  } else {
    error.publicMessage = `The Secvelope service that ran for this project before the move did not answer, and process ${pid}, which its record names, still exists; Secvelope cannot tell whether that process is the service.`;
    error.publicNext = `Wait a few seconds and run secvelope relocate again; it finishes once process ${pid} no longer exists. Secvelope does not stop a process it cannot identify.`;
  }
  return error;
}
// 'not-running', 'stopped' or 'stale-cleared'. A new service is not started: the next call starts one.
async function stopOldService(root) {
  const runtime = await state.readRuntime(root);
  if (!runtime) return 'not-running';
  try {
    const stopped = await service.stopService(root, { bootId: runtime.bootId, unrecorded: true });
    return stopped.stale ? 'stale-cleared' : 'stopped';
  } catch (_) {
    const now = await state.readRuntime(root);
    if (!now || now.bootId !== runtime.bootId) return 'stopped';
    if (await clearIfGone(root, now)) return 'stale-cleared';
    throw stopRefused(now.pid, await service.serviceProven(root, now));
  }
}

// ---- policy grants after a move ------------------------------------------------------------------
// secvelope init writes visible external grants into a claude-code or owasp-baseline policy, each as
// <real path>/** in readAllow and writeAllow; one is Claude Code's task folder for the project,
// <base>/claude-<uid>/<encodeProject(project)>, which is derived from the project's own path. After a
// move it names the old path's task folder (which belongs to whatever project lives there next) and not
// the new one, and a grant that held neither path may now contain the project or lie inside it, which
// would allow in-project paths writeAllow does not. planPolicyRelocation computes the edit; it changes
// nothing else, never touches a relative entry, and never adds a grant that init would have skipped.
// moveGrants applies it through state.rewritePolicy, between the classification and the record.
const GRANT_LISTS = ['readAllow', 'writeAllow', 'editAllow'];
// Claude Code's own spelling of a project path in its task folder name (the same rule init uses).
function encodeProject(project) { return project.replace(/[^A-Za-z0-9]/g, '-'); }
// The gate's external grant (core's parseExternalGrant): an absolute pattern ending in /** whose prefix
// has no * or ? and is not the filesystem root. Returns that prefix, or null.
function externalGrantPrefix(pattern) {
  if (typeof pattern !== 'string' || !path.isAbsolute(pattern) || !pattern.endsWith('/**')) return null;
  const prefix = pattern.slice(0, -3);
  if (!prefix || prefix === path.parse(prefix).root || prefix.includes('*') || prefix.includes('?')) return null;
  return prefix;
}
function insideOrSame(child, parent) {
  const rel = path.relative(parent, child);
  return rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel);
}
function overlaps(prefix, project) { return insideOrSame(project, prefix) || insideOrSame(prefix, project); }
// policy is the parsed policy.json as written; freshGrants are the grants init would write at `to`
// (state.initGrants({ project: to, template: 'claude-code' }).grants, so every skip rule of init applies).
// Returns { next, replaced: [{ list, from, to }], dropped: [{ list, entry }] }; next is null when nothing changes.
function planPolicyRelocation(policy, { from, to, uid, freshGrants = [] }) {
  const replaced = [], dropped = [];
  const access = policy && typeof policy === 'object' && !Array.isArray(policy) && policy.dataAccess && typeof policy.dataAccess === 'object' && !Array.isArray(policy.dataAccess) ? policy.dataAccess : null;
  if (!access) return { next: null, replaced, dropped };
  // A task folder whose name does not change (both paths spell the same) is not stale.
  const taskFolders = Number.isInteger(uid) && encodeProject(from) !== encodeProject(to);
  const staleSuffix = `/claude-${uid}/${encodeProject(from)}/**`, freshSuffix = `/claude-${uid}/${encodeProject(to)}/**`;
  const fresh = taskFolders ? (Array.isArray(freshGrants) ? freshGrants : []).find(grant => typeof grant === 'string' && grant.endsWith(freshSuffix)) || null : null;
  const lists = new Map(Object.entries(access));
  for (const list of GRANT_LISTS) {
    const entries = lists.get(list);
    if (!Array.isArray(entries)) continue;
    const kept = [];
    for (const entry of entries) {
      if (taskFolders && typeof entry === 'string' && entry.endsWith(staleSuffix)) {
        if (fresh !== null && !entries.includes(fresh) && !kept.includes(fresh)) { kept.push(fresh); replaced.push({ list, from: entry, to: fresh }); }
        else dropped.push({ list, entry });
        continue;
      }
      // A grant that held the project (or lay inside it) before the move was the person's accepted choice and stays.
      const prefix = externalGrantPrefix(entry);
      if (prefix !== null && overlaps(prefix, to) && !overlaps(prefix, from)) { dropped.push({ list, entry }); continue; }
      kept.push(entry);
    }
    if (kept.length !== entries.length || kept.some((entry, index) => entry !== entries.at(index))) lists.set(list, kept);
  }
  if (!replaced.length && !dropped.length) return { next: null, replaced, dropped };
  return { next: Object.fromEntries(Object.entries(policy).map(([key, value]) => [key, key === 'dataAccess' ? Object.fromEntries(lists) : value])), replaced, dropped };
}
// The shipped template a policy was made from, read from its version (claude-code@1, owasp-baseline@rc1);
// any other policy is 'default', for which init writes no grant, so a stale task-folder grant is only removed.
function projectTemplate(policy) {
  const version = policy && typeof policy.version === 'string' ? policy.version : '';
  return ['claude-code', 'owasp-baseline'].find(name => version.startsWith(`${name}@`)) || 'default';
}
// Step 3: rewrites policy.json under the policy lock (state.rewritePolicy). freshGrants are the grants
// init would write for this template at the new folder, with every skip rule of init (a link or unsafe
// per-user folder, a root that holds the project or lies inside it). An accepted file stays accepted
// (re-recorded by 'relocate'); a file nobody accepted is rewritten and stays unaccepted.
function moveGrants(loaded, { from, to }) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  const freshGrants = state.initGrants({ project: to, template: projectTemplate(loaded.policy), uid }).grants;
  let plan = null;
  const edit = policy => {
    plan = planPolicyRelocation(policy, { from, to, uid, freshGrants });
    return plan.next;
  };
  const { changed } = state.rewritePolicy(loaded, edit, 'relocate');
  return { changed, replaced: changed ? plan.replaced : [], dropped: changed ? plan.dropped : [] };
}

// ---- the relocation record ----------------------------------------------------------------------
// One decision record in the tool-decision stream, written with the project's own key and writer as
// secvelope init writes its self-test records (the store's per-commit lock orders it with any service
// still running). Like every decision record it holds no path: only a digest of the enrollment and both
// folders. Its policy digest and revision are those the gate records for the same policy, and its
// session id is one Secvelope itself writes (claudeHook.isSelfTestSession), never a live agent session.
const RELOCATE_SESSION = 'secvelope-relocate';
async function appendRelocationRecord(loaded, { from, to }) {
  const digest = policyDigest(loaded.policy);
  const record = { version: 1, decisionId: `relocate-${crypto.randomUUID()}`, sessionId: RELOCATE_SESSION, agentId: loaded.policy.agentId,
    toolName: 'SecvelopeRelocate', originalDecision: 'allow', effectiveDecision: 'allow', mode: loaded.policy.mode, layer: 'cli', ruleId: null,
    policyPointer: null, policyRevision: `sha256:${digest}`, policyDigest: digest,
    inputDigest: crypto.createHash('sha256').update(JSON.stringify({ enrollmentId: loaded.config.enrollmentId, from, to })).digest('hex'),
    occurredAt: new Date().toISOString(), reasonCodes: ['PROJECT_RELOCATED'] };
  const authority = await receipts.keys.open({ root: loaded.storeDir, streamId: loaded.config.streamId });
  const writer = receipts.createWriter(authority);
  try {
    const ack = await writer.writeDecision(record);
    if (!ack.committed || ack.eventId !== record.decisionId) throw failure('SECVELOPE_COMMIT_FAILED');
    return { eventId: ack.eventId, hash: ack.hash };
  } finally { await writer.close(); }
}

const ADOPTED_NOTICE = recorded => `Relocated from ${JSON.stringify(recorded)}, which no longer exists. If you did not move this folder yourself, its Secvelope state (policy and signing key) came from elsewhere: move .secvelope out of the project and run secvelope init.`;
const POLICY_REVIEW = 'review .secvelope/policy.json, then run secvelope policy accept in a terminal';
function policyReport(loaded, { changed = false, replaced = [], dropped = [] } = {}) {
  const accepted = !state.policyChanged(loaded);
  return { changed, accepted, replaced, dropped, ...(accepted ? {} : { next: POLICY_REVIEW }) };
}

async function relocate({ project, binPath }) {
  const loaded = await state.loadState(project, { allowMoved: true });
  const root = loaded.project;
  const result = { relocated: false, from: root, to: root, kind: null, original: null, record: null, policy: policyReport(loaded) };
  if (loaded.recordedProject) {
    const from = loaded.recordedProject;
    const original = classifyOriginal({ recorded: from, current: root, enrollmentId: loaded.config.enrollmentId });
    if (original === 'same-history' || original === 'unknown') throw failure('SECVELOPE_PROJECT_COPIED', { recorded: from, current: root });
    const moved = moveGrants(loaded, { from, to: root });
    // The record and `adopted` describe the policy as it now stands; config.json is unchanged by the
    // rewrite, so the rebind still compares against the config loaded first.
    const current = moved.changed ? await state.loadState(root, { allowMoved: true }) : loaded;
    if (current.recordedProject !== from || !isDeepStrictEqual(current.config, loaded.config)) throw failure('SECVELOPE_STATE_CONFLICT');
    result.policy = policyReport(current, moved);
    result.record = await appendRelocationRecord(current, { from, to: root });
    state.rebindProject(loaded, root);
    Object.assign(result, { relocated: true, from, kind: original === 'same-directory' ? 'alias' : 'moved', original });
    if (original === 'gone') {
      result.adopted = { mode: current.policy.mode, policySha256: current.policyDigest, accepted: result.policy.accepted, enrollmentCreatedAt: loaded.config.createdAt };
      result.notice = ADOPTED_NOTICE(from);
    }
  }
  let hookError = null, serviceError = null;
  try { result.hooks = claudeHook.hasOwnedHook(root) ? await claudeHook.installHook({ project: root, binPath }) : { action: 'absent' }; }
  catch (error) { hookError = error; }
  try { result.service = await stopOldService(root); } catch (error) { serviceError = error; }
  if (hookError) throw hookError;
  if (serviceError) throw serviceError;
  return { relocated: result.relocated, from: result.from, to: result.to, kind: result.kind, original: result.original, record: result.record,
    policy: result.policy, service: result.service, hooks: result.hooks, ...(result.adopted ? { adopted: result.adopted, notice: result.notice } : {}) };
}

module.exports = { relocate, classifyOriginal, clearIfGone, encodeProject, planPolicyRelocation, projectTemplate, RELOCATE_SESSION };
