// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Restrictive composition derives from the source policy vocabulary; see MIT notice.
const { validateFragment, clone } = require('./schema');
const modes = ['frozen', 'enforce', 'audit', 'shadow', 'dry-run'];
// Exact-match exceptions loosen like allow entries, so a child keeps a subset of its parent's.
const allowPaths = new Set(['dataAccess.readAllow', 'dataAccess.writeAllow', 'toolActions.allowed', 'toolActions.bash.allow', 'toolActions.api.allow', 'toolActions.edit.allowPaths',
  'dataAccess.readExceptions', 'dataAccess.writeExceptions', 'toolActions.bash.exceptions']);
// The hard self-protection lists only grow down the chain, exactly like the deny
// lists they must also appear in: a child can add a hard entry, never drop one.
const denyPaths = new Set(['dataAccess.readDeny', 'dataAccess.writeDeny', 'toolActions.denied', 'toolActions.bash.deny', 'toolActions.api.deny', 'toolActions.edit.denyPaths',
  'hard.read', 'hard.write', 'hard.bash', 'hard.tools']);
const selectors = new Set(['identity.role', 'identity.authorityLevel', 'identity.allowedPersonas', 'identity.dataClassification']);
function invalid(detail) { const error = new Error('POLICY_INVALID'); error.code = 'POLICY_INVALID'; if (typeof detail === 'string') error.detail = detail.slice(0, 300); return error; }
function same(a, b) { return JSON.stringify(a) === JSON.stringify(b); }
// dataAccess.agentState only narrows: a child keeps its parent's project and
// enabled paths, may turn single roots or the whole field off, and never enables
// a root its parent does not. An object with no enabled root is off (false).
const AGENT_STATE_ROOTS = ['tasks', 'projects', 'plans'];
function enablesRoot(fields) { return AGENT_STATE_ROOTS.some(name => fields.has(name) && fields.get(name) !== false); }
function mergeAgentState(parent, child) {
  const before = new Map(parent && typeof parent === 'object' ? Object.entries(parent) : []);
  if (child === undefined) return enablesRoot(before) ? clone(parent) : false;
  if (child === false) return false;
  const after = new Map(Object.entries(child));
  if (!enablesRoot(before)) {
    if (enablesRoot(after)) throw invalid();
    return false;
  }
  if (after.has('project') && after.get('project') !== before.get('project')) throw invalid();
  const merged = new Map(before.has('project') ? [['project', before.get('project')]] : []);
  for (const name of AGENT_STATE_ROOTS) {
    const inherited = before.has(name) ? before.get(name) : false;
    const value = after.has(name) ? after.get(name) : inherited;
    if (value === false) continue;
    if (value !== inherited) throw invalid();
    merged.set(name, value);
  }
  return enablesRoot(merged) ? Object.fromEntries(merged) : false;
}
// contentGuardrails only tightens. The original form ({provider:'local'} alone) runs the original
// detector with every family denying, so it is the strictest setting: once either side holds it, the
// result holds it. Otherwise each family keeps the stricter action (deny > egress > audit), an absent
// family key in the per-family form being deny.
const GUARDRAIL_FAMILIES = ['injection', 'unsafe', 'pii'];
const GUARDRAIL_RANK = new Map([['audit', 0], ['egress', 1], ['deny', 2]]);
function originalGuardrails(value) { return !GUARDRAIL_FAMILIES.some(name => Object.hasOwn(value, name)); }
function mergeGuardrails(parent, child) {
  if (parent === undefined) return clone(child);
  if (originalGuardrails(parent) || originalGuardrails(child)) return { provider: 'local' };
  const action = (value, name) => Object.hasOwn(value, name) ? new Map(Object.entries(value)).get(name) : 'deny';
  const stricter = name => [action(parent, name), action(child, name)].sort((a, b) => GUARDRAIL_RANK.get(b) - GUARDRAIL_RANK.get(a)).at(0);
  return { provider: 'local', ...Object.fromEntries(GUARDRAIL_FAMILIES.map(name => [name, stricter(name)])) };
}
function mergeValue(parent, child, key) {
  if (key === 'dataAccess.agentState') return mergeAgentState(parent, child);
  if (child === undefined) return clone(parent);
  if (key === 'contentGuardrails') return mergeGuardrails(parent, child);
  if (allowPaths.has(key)) {
    const inherited = parent ?? [];
    if (child.some(pattern => !inherited.includes(pattern))) throw invalid();
    return [...new Set(child)];
  }
  if (denyPaths.has(key)) return [...new Set([...(parent ?? []), ...child])];
  if (key === 'identity.environmentScope') {
    const scope = (parent ?? ['development']).filter(item => child.includes(item));
    if (!scope.length) throw invalid();
    return [...new Set(scope)];
  }
  if (key === 'mode') return modes.at(Math.min(modes.indexOf(parent ?? 'audit'), modes.indexOf(child)));
  if (key === 'unknownTools' && ((parent && typeof parent === 'object') || (child && typeof child === 'object'))) {
    // Per kind of tool, a child may only keep or tighten its parent's setting.
    const kind = (value, name) => value === undefined ? 'deny' : typeof value === 'string' ? value : name === 'mcp' ? value.mcp : value.other;
    const merged = name => kind(parent, name) === 'deny' || kind(child, name) === 'deny' ? 'deny' : 'audit';
    return { mcp: merged('mcp'), other: merged('other') };
  }
  if (key === 'unknownTools' || key === 'subprocessPolicy') return (parent ?? 'deny') === 'deny' || child === 'deny' ? 'deny' : 'audit';
  if (key === 'dataAccess.requireExplicitAllow') {
    if ((parent ?? true) && !child) throw invalid();
    return child;
  }
  if (selectors.has(key)) {
    if (parent !== undefined && !same(parent, child)) throw invalid();
    // Only adding a role is proven harmless here; contentGuardrails is merged above.
    if (parent === undefined && key !== 'identity.role') throw invalid();
    return clone(child);
  }
  if (child && typeof child === 'object' && !Array.isArray(child)) {
    const before = new Map(Object.entries(parent ?? {}));
    const after = new Map(Object.entries(child));
    const names = [...new Set([...before.keys(), ...after.keys()])].filter(name => name !== 'extends');
    return Object.fromEntries(names.map(name => [name, mergeValue(before.get(name), after.get(name), key ? `${key}.${name}` : name)]));
  }
  return clone(child);
}
function resolveInheritance(input, resolveParent) {
  const chain = [], seen = new Set();
  let current = input;
  for (;;) {
    const fragment = validateFragment(current);
    if (chain.length >= 5 || !fragment.valid) throw invalid(fragment.errors[0]);
    chain.unshift(clone(current));
    if (!Object.hasOwn(current, 'extends')) break;
    if (typeof resolveParent !== 'function' || seen.has(current.extends)) throw invalid();
    seen.add(current.extends);
    try { current = resolveParent(current.extends); } catch (_) { throw invalid(); }
    // Async/network resolvers are not part of the explicit synchronous object contract.
    if (!current || typeof current !== 'object' || Array.isArray(current) || typeof current.then === 'function') throw invalid();
  }
  let result = Object.fromEntries(Object.entries(chain.shift()).filter(([key]) => key !== 'extends'));
  for (const child of chain) result = mergeValue(result, child, '');
  return result;
}
module.exports = { resolveInheritance };
