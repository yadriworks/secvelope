// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Sequential metadata observations are not an atomic snapshot or a dispatch
// sandbox. W1 supplies normalization and native canonical component resolution.
const fs = require('node:fs');
const path = require('node:path');
const { canonicalPath, normalizeInputStringEx, isContainedIn } = require('../policy/canonical-path');
const { admitConfig } = require('./input');
const { freezeDeep, isValidId } = require('./decision');
const { walk, MAX_ENTRIES, MAX_CALL_ENTRIES, MAX_MATCH_STEPS, MAX_CALL_STEPS } = require('./subtree-index');

const MAX_REQUESTS = 128;
const MAX_PATH_UNITS = 16384;
const MAX_PATH_BYTES = 65536;
const MAX_COMPONENTS = 1024;
const SUCCESS_KEYS = ['ok', 'resolved', 'normalized', 'leafExists', 'viaSymlink', 'caseInsensitive',
  'foldedResolved', 'contained', 'entryType', 'deviceId', 'inodeId', 'existingAncestor', 'unresolvedSuffix'];
// A regular file's fact also carries its link count from the same stat. A
// trusted resolver may leave it out; the gate then treats the count as unknown.
const FILE_KEYS = [...SUCCESS_KEYS, 'nlink'];
function failure(reasonCode = 'GATE_TARGET_UNRESOLVED') { return Object.freeze({ ok: false, reasonCode }); }
// A grant root that does not exist yet (a missing leaf below a valid existing
// ancestor) is refused like every other grant root that is not a directory.
// The refusal is the ordinary failure value, so recorded facts and per-call
// rechecks are unchanged; only gate construction asks isMissingGrantRoot, and
// binds nothing for that grant instead of failing.
const MISSING_GRANT_ROOTS = new WeakSet();
function missingGrantRoot() { const result = failure(); MISSING_GRANT_ROOTS.add(result); return result; }
function isMissingGrantRoot(result) { return MISSING_GRANT_ROOTS.has(result); }
function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function withinBounds(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_PATH_UNITS &&
    value.isWellFormed() && !value.includes('\0') && Buffer.byteLength(value) <= MAX_PATH_BYTES &&
    value.split(process.platform === 'win32' ? /[\\/]/ : '/').filter(Boolean).length <= MAX_COMPONENTS;
}
function validatePathString(value) {
  if (!withinBounds(value)) return false;
  const normalized = normalizeInputStringEx(value);
  return normalized.ok && withinBounds(normalized.value);
}
function canonicalAbsolute(value) {
  return withinBounds(value) && path.isAbsolute(value) && path.normalize(value) === value;
}
function decimal(value) { return typeof value === 'string' && /^(0|[1-9][0-9]*)$/.test(value) && value.length <= 128; }
function statBigint(resolved) {
  try { return { ok: true, stat: fs.statSync(resolved, { bigint: true }) }; }
  catch (error) { return { ok: false, missing: error.code === 'ENOENT' }; }
}
function entryTypeOf(stat) {
  if (stat.isDirectory()) return 'directory';
  return stat.isFile() ? 'file' : 'other';
}
function findExistingAncestor(resolved) {
  let current = resolved;
  const suffix = [];
  for (let steps = 0; steps <= MAX_COMPONENTS; steps += 1) {
    const result = statBigint(current);
    if (result.ok) {
      // A leaf that appeared after canonicalization, or a nondirectory on the
      // missing suffix walk, is a contradiction, not evidence of a missing path.
      if (!suffix.length || !result.stat.isDirectory()) return null;
      return { resolved: current, deviceId: result.stat.dev.toString(), inodeId: result.stat.ino.toString(),
        unresolvedSuffix: suffix.slice().reverse() };
    }
    if (!result.missing) return null;
    const parent = path.dirname(current);
    if (parent === current) return null;
    suffix.push(path.basename(current));
    current = parent;
  }
  return null;
}
function resolveObservation(request) {
  if (!validatePathString(request.path) || !validatePathString(request.root)) return failure('GATE_LIMIT_EXCEEDED');
  const canonical = canonicalPath(request.path, { root: request.root });
  if (!canonical.ok || canonical.caseInsensitive !== false || canonical.foldedResolved !== canonical.resolved)
    return failure();
  if (!canonicalAbsolute(canonical.resolved)) return failure('GATE_LIMIT_EXCEEDED');
  if (canonical.leafExists) {
    const result = statBigint(canonical.resolved);
    if (!result.ok) return failure();
    const fact = { ok: true, resolved: canonical.resolved, normalized: canonical.normalized, leafExists: true,
      viaSymlink: canonical.viaSymlink, caseInsensitive: false, foldedResolved: canonical.resolved,
      contained: canonical.contained, entryType: entryTypeOf(result.stat), deviceId: result.stat.dev.toString(),
      inodeId: result.stat.ino.toString(), existingAncestor: null, unresolvedSuffix: null };
    return fact.entryType === 'file' ? { ...fact, nlink: result.stat.nlink.toString() } : fact;
  }
  const ancestor = findExistingAncestor(canonical.resolved);
  if (!ancestor) return failure();
  return { ok: true, resolved: canonical.resolved, normalized: canonical.normalized, leafExists: false,
    viaSymlink: canonical.viaSymlink, caseInsensitive: false, foldedResolved: canonical.resolved,
    contained: canonical.contained, entryType: 'missing', deviceId: null, inodeId: null,
    existingAncestor: { resolved: ancestor.resolved, deviceId: ancestor.deviceId, inodeId: ancestor.inodeId },
    unresolvedSuffix: ancestor.unresolvedSuffix };
}
function admitObservation(raw, request) {
  const admitted = admitConfig(raw);
  if (!admitted.ok) return failure();
  const value = admitted.value;
  if (exactKeys(value, ['ok', 'reasonCode']) && value.ok === false && isValidId(value.reasonCode)) return freezeDeep(value);
  const withLinks = Object.hasOwn(value, 'nlink');
  if (!exactKeys(value, withLinks ? FILE_KEYS : SUCCESS_KEYS) || value.ok !== true || !canonicalAbsolute(value.resolved) ||
      value.normalized !== normalizeInputStringEx(request.path).value ||
      typeof value.leafExists !== 'boolean' || typeof value.viaSymlink !== 'boolean' ||
      value.caseInsensitive !== false || value.foldedResolved !== value.resolved || typeof value.contained !== 'boolean') return failure();
  // Construction may resolve a root alias. Every other request is made against
  // an already bound canonical root; a callback cannot broaden that authority.
  const root = request.kind === 'project-root' ? value.resolved : request.root;
  if (value.contained !== isContainedIn(value.resolved, root)) return failure();
  if (value.leafExists) {
    if (!['directory', 'file', 'other'].includes(value.entryType) || !decimal(value.deviceId) || !decimal(value.inodeId) ||
        value.existingAncestor !== null || value.unresolvedSuffix !== null ||
        (withLinks && (value.entryType !== 'file' || !decimal(value.nlink)))) return failure();
  } else {
    const ancestor = value.existingAncestor, suffix = value.unresolvedSuffix;
    if (withLinks || value.entryType !== 'missing' || value.deviceId !== null || value.inodeId !== null ||
        !exactKeys(ancestor, ['resolved', 'deviceId', 'inodeId']) || !canonicalAbsolute(ancestor.resolved) ||
        !decimal(ancestor.deviceId) || !decimal(ancestor.inodeId) || !Array.isArray(suffix) ||
        !suffix.length || suffix.length > MAX_COMPONENTS || suffix.some(part => typeof part !== 'string' || !part ||
          part === '.' || part === '..' || part.includes('/') || part.includes('\\')) ||
        path.join(ancestor.resolved, ...suffix) !== value.resolved) return failure();
  }
  if (request.kind === 'grant-root' && !value.leafExists) return missingGrantRoot();
  if (request.kind !== 'target' && (!value.leafExists || value.entryType !== 'directory')) return failure();
  return freezeDeep(value);
}
// An enrolled agent-state folder (see agent-state.js) is decided on who owns
// each folder on its path, which the ordinary fact does not carry. Every
// component from the file system root is read with lstat, so no link is
// followed; the walk stops at the first entry that is not a directory. Each
// entry records its kind, device/inode, owner and permission bits, as decimal
// strings. A resolver from the configuration cannot supply these facts, so this
// observation is always made here, as one request of the same budget.
function observeOwnedChain(request) {
  if (!canonicalAbsolute(request.path)) return failure('GATE_LIMIT_EXCEEDED');
  const parts = request.path.split('/').filter(Boolean), chain = [];
  for (let index = 0; index <= parts.length; index += 1) {
    const current = `/${parts.slice(0, index).join('/')}`;
    let stat;
    try { stat = fs.lstatSync(current, { bigint: true }); }
    catch (error) { chain.push({ type: error.code === 'ENOENT' ? 'missing' : 'unreadable' }); break; }
    const type = stat.isSymbolicLink() ? 'symlink' : entryTypeOf(stat);
    chain.push({ type, deviceId: stat.dev.toString(), inodeId: stat.ino.toString(), uid: stat.uid.toString(), mode: (stat.mode & 0o7777n).toString() });
    if (type !== 'directory') break;
  }
  return freezeDeep({ ok: true, resolved: request.path, chain });
}
function sameIdentity(left, right) {
  if (!left.ok || !right.ok || left.resolved !== right.resolved || left.leafExists !== right.leafExists || left.entryType !== right.entryType)
    return false;
  if (left.leafExists) return left.deviceId === right.deviceId && left.inodeId === right.inodeId;
  return left.existingAncestor.resolved === right.existingAncestor.resolved &&
    left.existingAncestor.deviceId === right.existingAncestor.deviceId && left.existingAncestor.inodeId === right.existingAncestor.inodeId &&
    JSON.stringify(left.unresolvedSuffix) === JSON.stringify(right.unresolvedSuffix);
}
function createBudget(resolver = resolveObservation) {
  const seen = new Map(), facts = [];
  let spent = 0, steps = 0;
  function observe(request) {
    const key = JSON.stringify([request.kind, request.root, request.path]);
    if (seen.has(key)) return seen.get(key);
    const frozenRequest = freezeDeep({ ...request });
    let result;
    if (seen.size >= MAX_REQUESTS || !['project-root', 'target', 'grant-root', 'agent-state'].includes(request.kind) ||
        !validatePathString(request.path) || !validatePathString(request.root)) result = failure('GATE_LIMIT_EXCEEDED');
    else if (request.kind === 'agent-state') {
      try { result = observeOwnedChain(frozenRequest); }
      catch (_) { result = failure(); }
    } else {
      try { result = admitObservation(resolver(frozenRequest), frozenRequest); }
      catch (_) { result = failure(); }
    }
    seen.set(key, result);
    facts.push(freezeDeep({ request: frozenRequest, result }));
    return result;
  }
  // A bounded directory walk is one more request against the same budget. The
  // fact commits to what was examined by count and digest, never by name. The
  // walks of one call share an entry budget and an ignore-matching budget; a
  // repeated walk costs nothing.
  observe.index = (request, spec) => {
    const key = JSON.stringify([request.kind, request.root, request.path, request.profile]);
    if (seen.has(key)) return seen.get(key);
    const frozenRequest = freezeDeep({ ...request });
    let result;
    if (seen.size >= MAX_REQUESTS || request.kind !== 'index' || typeof request.profile !== 'string' ||
        !validatePathString(request.path) || !validatePathString(request.root)) result = failure('GATE_LIMIT_EXCEEDED');
    else {
      try {
        result = walk(request.path, spec, request.root, { maxEntries: Math.max(0, Math.min(MAX_ENTRIES, MAX_CALL_ENTRIES - spent)),
          maxSteps: Math.max(0, Math.min(MAX_MATCH_STEPS, MAX_CALL_STEPS - steps)) });
      } catch (_) { result = failure(); }
      if (result.ok) { spent += result.count; steps += result.steps; }
    }
    seen.set(key, result);
    facts.push(freezeDeep({ request: frozenRequest, result: result.ok ? { ok: true, entries: result.count, digest: result.digest } : { ok: false, reasonCode: result.reasonCode } }));
    return result;
  };
  observe.facts = () => Object.freeze(facts.slice());
  return observe;
}
module.exports = { resolveObservation, createBudget, validatePathString, sameIdentity, isMissingGrantRoot, MAX_REQUESTS };
