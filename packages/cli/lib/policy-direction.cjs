// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Which way a reviewed policy change goes, for `secvelope policy accept`: 'tighten' or 'loosen'.
// changes is the list state.policyChanges returns. The rule is conservative: the set is 'tighten' only
// when every change is one of these, and anything else (an unknown key, any other scalar, an empty or
// missing list of changes) is 'loosen':
//   - entries added to a deny list (DENY_LISTS);
//   - entries removed from an allow list (ALLOW_LISTS) that still holds at least one entry afterwards:
//     an empty or absent allow list can mean "no allow list", which allows more (toolActions.api.allow);
//   - an allow entry added that a glob removed from the same list in the same change covers: a literal
//     tool name or URL the removed glob matches (mcp__x__* -> mcp__x__search), or, in a path list, a
//     literal path under a removed DIR/** whose DIR holds no wildcard;
//   - mode audit -> enforce.
const { glob } = require('@yadriworks/secvelope-core');

const DENY_LISTS = Object.freeze(['dataAccess.readDeny', 'dataAccess.writeDeny', 'toolActions.denied', 'toolActions.bash.deny', 'toolActions.api.deny',
  'toolActions.edit.denyPaths', 'hard.read', 'hard.write', 'hard.bash', 'hard.tools']);
// Each allow list with how the gate matches it: 'command' (tool names and URLs, whole-value globs) or
// 'path'. toolActions.bash.allow is matched per command segment, so no added entry counts as covered.
const ALLOW_LISTS = new Map([['dataAccess.readAllow', 'path'], ['dataAccess.writeAllow', 'path'], ['toolActions.edit.allowPaths', 'path'],
  ['toolActions.allowed', 'command'], ['toolActions.api.allow', 'command'], ['toolActions.bash.allow', null]]);
const TIGHTER_MODES = Object.freeze([['audit', 'enforce']]);
const WILDCARD = /[*?]/;

function covered(entry, removed, kind) {
  if (typeof entry !== 'string' || !entry.length || WILDCARD.test(entry)) return false;
  return removed.some(pattern => {
    if (typeof pattern !== 'string') return false;
    if (kind === 'command') {
      try { return glob.globMatch(entry, pattern, { commandMode: true }); } catch { return false; }
    }
    if (kind === 'path') {
      if (!pattern.endsWith('/**')) return false;
      const dir = pattern.slice(0, -3);
      const plain = text => text.split('/').every(segment => segment.length > 0 && segment !== '.' && segment !== '..');
      return dir.length > 0 && !WILDCARD.test(dir) && plain(dir) && entry.startsWith(`${dir}/`) && plain(entry.slice(dir.length + 1));
    }
    return false;
  });
}
function changeTightens(change) {
  if (!change || typeof change.path !== 'string') return false;
  if (Array.isArray(change.added) && Array.isArray(change.removed)) {
    if (DENY_LISTS.includes(change.path)) return change.removed.length === 0 && change.added.length > 0;
    if (!ALLOW_LISTS.has(change.path)) return false;
    const kind = ALLOW_LISTS.get(change.path);
    if (!change.added.every(entry => covered(entry, change.removed, kind))) return false;
    // policyChanges does not carry the list after the change; with entries removed it is non-empty only
    // when something was left or added, which `remaining` says (from the caller), or an entry was added.
    return change.removed.length > 0 && (change.added.length > 0 || change.remaining > 0);
  }
  if (change.path === 'mode') return TIGHTER_MODES.some(([from, to]) => change.from === from && change.to === to);
  return false;
}
// changes from state.policyChanges; after (optional) the policy as it is now, to tell whether an allow
// list still holds entries after some were removed. Without it a removal that adds nothing is 'loosen'.
function classifyChanges(changes, after) {
  if (!Array.isArray(changes) || changes.length === 0) return 'loosen';
  const withRemaining = changes.map(change => {
    if (!change || !ALLOW_LISTS.has(change.path) || !after) return change;
    const list = change.path.split('.').reduce((value, key) => (value && typeof value === 'object' && !Array.isArray(value) && Object.hasOwn(value, key) ? new Map(Object.entries(value)).get(key) : undefined), after);
    return { ...change, remaining: Array.isArray(list) ? list.length : 0 };
  });
  return withRemaining.every(changeTightens) ? 'tighten' : 'loosen';
}

module.exports = { classifyChanges, DENY_LISTS, ALLOW_LISTS };
