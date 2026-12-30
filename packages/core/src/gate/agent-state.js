// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// dataAccess.agentState: agent-state folders a policy enrolls explicitly. The
// accepted policy names the project and each folder by its canonical path; a
// matching project encoding, session id or folder name never grants anything.
// A bound folder grants only these shapes (U is one lowercase UUID component):
//   tasks T     read T/U/tasks/F (one direct file) and T/U/scratchpad/**;
//               write T/U/scratchpad/** only
//   projects C  read C/U/tool-results/**
//   plans L     read and write L/F.md (one direct .md file)
// Ownership means the operating-system account owns the folders. It does not
// show which program wrote their contents, and other code running as the same
// account can change them. Folders are observed in sequence before a call runs;
// this is not an atomic snapshot or runtime confinement.
const path = require('node:path');
const { isContainedIn } = require('../policy/canonical-path');
const { validatePathString } = require('./observation');

const ROOT_KINDS = ['tasks', 'projects', 'plans'];
const SESSION = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const POINTER = '/dataAccess/agentState';
const RULES = new Map([['tasks', 'AGENT_STATE_TASKS'], ['tool-results', 'AGENT_STATE_TOOL_RESULTS'],
  ['scratchpad', 'AGENT_STATE_SCRATCHPAD'], ['plans', 'AGENT_STATE_PLANS']]);
const MULTIPLE = 'AGENT_STATE_MULTIPLE';
function configError(code) { const error = new Error(code); error.code = code; return error; }
function encodeProject(project) { return project.replace(/[^A-Za-z0-9]/g, '-'); }
function components(value) { return value.split('/').filter(Boolean).length; }

// Admission of one observed chain (observeOwnedChain in observation.js): the
// entries from the file system root to the folder, in order. Every entry must
// be a directory; from index ownedFrom on, each must also be owned by uid,
// readable and searchable by it and not writable by group or others. Returns
// 'ok', 'missing' (a component does not exist yet; nothing before it failed)
// or 'invalid'. Pure: tests supply facts for an owner they cannot create.
function admitChain(chain, { uid, ownedFrom }) {
  if (!Array.isArray(chain) || !chain.length || typeof uid !== 'string' || !/^(0|[1-9][0-9]*)$/.test(uid)) return 'invalid';
  for (const [index, entry] of chain.entries()) {
    if (!entry || typeof entry !== 'object') return 'invalid';
    if (entry.type === 'missing') return index === chain.length - 1 && index > 0 ? 'missing' : 'invalid';
    if (entry.type !== 'directory' || typeof entry.mode !== 'string' || !/^[0-9]{1,5}$/.test(entry.mode)) return 'invalid';
    const mode = Number(entry.mode);
    if (index >= ownedFrom && (entry.uid !== uid || (mode & 0o022) !== 0 || (mode & 0o500) !== 0o500)) return 'invalid';
  }
  return 'ok';
}
function sameChain(left, right) {
  return Boolean(left && right && left.ok && right.ok) && left.resolved === right.resolved && JSON.stringify(left.chain) === JSON.stringify(right.chain);
}
// The folders a policy root must be, given the canonical project P and home H:
// tasks <base>/claude-<uid>/E, projects H/.claude/projects/E, plans H/.claude/plans,
// where E is P with every character outside A-Z, a-z and 0-9 replaced by a
// hyphen. E is only a layout check: two projects can share it, and the policy
// binding, not E, is the authority. Returns the folder the owner checks start at.
function layoutAnchor(kind, value, { project, home, uid }) {
  const encoded = encodeProject(project);
  if (kind === 'tasks') {
    const anchor = path.dirname(value);
    return path.basename(value) === encoded && path.basename(anchor) === `claude-${uid}` && path.dirname(anchor) !== anchor ? anchor : null;
  }
  if (home === null) return null;
  const expected = kind === 'projects' ? path.join(home, '.claude', 'projects', encoded) : path.join(home, '.claude', 'plans');
  return value === expected ? home : null;
}
// Binds the enabled roots when the gate is built. Absent or false binds nothing.
// A root that does not exist yet binds nothing (the next gate built after it
// exists binds it); a malformed or mismatched setting, or an existing root that
// is not an owned plain directory, refuses the policy.
function bindAgentState({ policy, root, observe, home, uid }) {
  const setting = policy.dataAccess.agentState;
  if (setting === undefined || setting === false) return null;
  const fields = new Map(Object.entries(setting));
  const project = root.resolved;
  if (fields.get('project') !== project) throw configError('GATE_POLICY_INVALID');
  const roots = [];
  for (const kind of ROOT_KINDS) {
    const value = fields.has(kind) ? fields.get(kind) : false;
    if (value === false) continue;
    if (typeof value !== 'string' || !validatePathString(value) || !path.isAbsolute(value) || path.normalize(value) !== value ||
        value.normalize('NFC') !== value || value === path.parse(value).root) throw configError('GATE_POLICY_INVALID');
    // A root may not hold the home folder, the project or the file system
    // root, and may not lie inside the project.
    if ((home !== null && isContainedIn(home, value)) || isContainedIn(project, value) || isContainedIn(value, project)) throw configError('GATE_POLICY_INVALID');
    if (uid === null) continue; // No user id on this host: no folder can be shown to be the user's.
    const anchor = layoutAnchor(kind, value, { project, home, uid });
    if (anchor === null) throw configError('GATE_POLICY_INVALID');
    const ownedFrom = components(anchor);
    const chain = observe({ kind: 'agent-state', path: value, root: anchor });
    if (!chain.ok) throw configError(chain.reasonCode === 'GATE_LIMIT_EXCEEDED' ? chain.reasonCode : 'GATE_EXTERNAL_SCOPE_UNSUPPORTED');
    const admitted = admitChain(chain.chain, { uid, ownedFrom });
    if (admitted === 'missing') continue;
    if (admitted !== 'ok') throw configError('GATE_EXTERNAL_SCOPE_UNSUPPORTED');
    // The ordinary observation of the same folder must agree on its identity.
    const fact = observe({ kind: 'target', path: value, root: project });
    const leaf = chain.chain.at(-1);
    if (!fact.ok || !fact.leafExists || fact.entryType !== 'directory' || fact.viaSymlink || fact.resolved !== value || fact.contained ||
        fact.deviceId !== leaf.deviceId || fact.inodeId !== leaf.inodeId) throw configError('GATE_EXTERNAL_SCOPE_UNSUPPORTED');
    roots.push(Object.freeze({ kind, path: value, anchor, ownedFrom, chain }));
  }
  return Object.freeze({ uid, roots: Object.freeze(roots) });
}
// The bound roots holding a path.
function rootsHolding(binding, value) {
  return binding ? binding.roots.filter(item => isContainedIn(value, item.path)) : [];
}
// Re-observes a bound root under the call's budget; null when it is unchanged.
function rootChanged(item, observe) {
  return !sameChain(item.chain, observe({ kind: 'agent-state', path: item.path, root: item.anchor }));
}
// The typed shape a resolved path has inside one bound root, or null. walk is
// set for a directory a search may read: 'flat' (direct files only), 'flat-md'
// (direct .md files only) or 'tree'. area is the typed folder the path is in.
function shapeIn(item, value) {
  const parts = value === item.path ? [] : value.slice(item.path.length + 1).split('/');
  if (item.kind === 'plans') {
    if (!parts.length) return { rule: RULES.get('plans'), read: true, write: false, leaf: false, walk: 'flat-md', area: item.path };
    return parts.length === 1 && parts.at(0).length > 3 && parts.at(0).endsWith('.md')
      ? { rule: RULES.get('plans'), read: true, write: true, leaf: true, walk: null, area: item.path } : null;
  }
  if (parts.length < 2 || !SESSION.test(parts.at(0))) return null;
  const typed = item.kind === 'tasks' ? ['tasks', 'scratchpad'] : ['tool-results'];
  const area = parts.at(1);
  if (!typed.includes(area)) return null;
  const base = path.join(item.path, parts.at(0), area), rule = RULES.get(area);
  if (area === 'tasks') {
    if (parts.length === 2) return { rule, read: true, write: false, leaf: false, walk: 'flat', area: base };
    return parts.length === 3 ? { rule, read: true, write: false, leaf: true, walk: null, area: base } : null;
  }
  if (parts.length === 2) return { rule, read: true, write: false, leaf: false, walk: 'tree', area: base };
  return { rule, read: true, write: area === 'scratchpad', leaf: true, walk: 'tree', area: base };
}
// The deny contexts a path has inside the bound roots: each root and each typed
// folder holding it. They only add deny matches; they never grant.
function contextRoots(binding, value) {
  const roots = [];
  for (const item of rootsHolding(binding, value)) {
    roots.push(item.path);
    const parts = value === item.path ? [] : value.slice(item.path.length + 1).split('/');
    if (item.kind !== 'plans' && parts.length >= 2 && SESSION.test(parts.at(0))) roots.push(path.join(item.path, parts.at(0), parts.at(1)));
  }
  return roots;
}
// The receipt rule for the kinds that allowed a call.
function provenanceRule(rules) {
  const distinct = [...new Set(rules)];
  return distinct.length === 1 ? distinct.at(0) : MULTIPLE;
}
module.exports = { admitChain, sameChain, bindAgentState, rootsHolding, rootChanged, shapeIn, contextRoots, provenanceRule, encodeProject, POINTER };
