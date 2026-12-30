// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Canonical permissions use the retained W1 matcher. Denies also use its
// explicit case-insensitive mode; allow and containment authority never fold.
const path = require('node:path');
const { isContainedIn, normalizeInputStringEx } = require('../policy/canonical-path');
const glob = require('../policy/glob');
const { buildRuleId, freezeDeep } = require('./decision');
const selfProtection = require('./self-protection');
const exceptions = require('./exceptions');

// The hard section's list for each compiled deny family (see policy/load.js).
const HARD_KEYS = new Map([['readDeny', 'read'], ['writeDeny', 'write'], ['bashDeny', 'bash'], ['toolDeny', 'tools']]);
// homes: the home folder spellings the built-in ~/ entries are anchored at.
function compileRules(policy, { homes = [] } = {}) {
  const families = [
    ['readDeny', '/dataAccess/readDeny', policy.dataAccess.readDeny],
    ['writeDeny', '/dataAccess/writeDeny', policy.dataAccess.writeDeny],
    ['readAllow', '/dataAccess/readAllow', policy.dataAccess.readAllow],
    ['writeAllow', '/dataAccess/writeAllow', policy.dataAccess.writeAllow],
    ['editDeny', '/toolActions/edit/denyPaths', policy.toolActions.edit.denyPaths],
    ['editAllow', '/toolActions/edit/allowPaths', policy.toolActions.edit.allowPaths],
    ['bashDeny', '/toolActions/bash/deny', policy.toolActions.bash.deny],
    ['bashAllow', '/toolActions/bash/allow', policy.toolActions.bash.allow],
    ['apiDeny', '/toolActions/api/deny', policy.toolActions.api.deny],
    ['apiAllow', '/toolActions/api/allow', policy.toolActions.api.allow],
    ['toolDeny', '/toolActions/denied', policy.toolActions.denied],
    ['toolAllow', '/toolActions/allowed', policy.toolActions.allowed],
  ];
  const result = new Map(), identities = new Map();
  const hardSection = new Map(Object.entries(policy.hard || {}));
  const builtin = selfProtection.builtinRules(homes);
  const admit = (family, pattern) => {
    const ruleId = buildRuleId(family, pattern), identity = JSON.stringify([family, pattern]);
    if (identities.has(ruleId) && identities.get(ruleId) !== identity) throw new Error('GATE_POLICY_INVALID');
    identities.set(ruleId, identity);
    return ruleId;
  };
  for (const [family, pointer, patterns] of families) {
    const rules = [], seen = new Set();
    const hard = new Set(HARD_KEYS.has(family) ? hardSection.get(HARD_KEYS.get(family)) || [] : []);
    for (const [index, pattern] of (patterns || []).entries()) {
      if (seen.has(pattern)) continue;
      seen.add(pattern);
      const ruleId = admit(family, pattern);
      rules.push(freezeDeep(hard.has(pattern) ? { family, pattern, ruleId, policyPointer: `${pointer}/${index}`, hard: true }
        : { family, pattern, ruleId, policyPointer: `${pointer}/${index}` }));
    }
    // The built-in self-protection entries follow the policy's own, so a
    // policy rule that also matches keeps its reason; the hard pass (see
    // hardRulesOf) still finds them first.
    for (const rule of builtin.rules.get(family) || []) { admit(family, rule.pattern); rules.push(freezeDeep({ ...rule })); }
    result.set(family, Object.freeze(rules));
  }
  result.set('hardChecks', Object.freeze(builtin.checks));
  // Exact-match exceptions (gate/exceptions.js), checked again here so a
  // policy that did not come through loadPolicy cannot lift a protected entry.
  if (exceptions.exceptionErrors(policy).length) throw new Error('GATE_POLICY_INVALID');
  for (const [key, list] of exceptions.compileExceptions(policy)) result.set(key, list);
  return result;
}
// The same families holding only the hard rules, for the passes that must find
// a hard deny before any other (one map per compiled rule set).
const HARD_RULES = new WeakMap();
function hardRulesOf(rules) {
  let hard = HARD_RULES.get(rules);
  if (!hard) {
    // Exceptions never apply to the hard pass, so its lists hold none.
    hard = new Map([...rules].map(([family, list]) => [family, family === 'hardChecks' ? list : Object.freeze(list.filter(rule => rule.hard))]));
    HARD_RULES.set(rules, hard);
  }
  return hard;
}
function parseExternalGrant(pattern) {
  if (typeof pattern !== 'string' || !path.isAbsolute(pattern) || !pattern.endsWith('/**')) return null;
  const prefix = pattern.slice(0, -3);
  if (!prefix || prefix === path.parse(prefix).root || prefix.includes('*') || prefix.includes('?')) return null;
  return prefix;
}
function toProjectRelative(resolved, projectRoot) {
  return isContainedIn(resolved, projectRoot) ? path.relative(projectRoot, resolved).split(path.sep).join('/') : null;
}
// A path glob matches only a value that holds its longest literal run (the
// units between wildcards match one for one, case-folded for a deny). Values
// without it are rejected before the matcher runs; this keeps long prose
// operands cheap to check against every deny.
const literalRuns = new Map();
const foldedTexts = new Map();
function foldText(text) {
  let folded = foldedTexts.get(text);
  if (folded === undefined) {
    const units = [];
    for (let i = 0; i < text.length; i += 1) units.push(String.fromCharCode(foldUnit(text.charCodeAt(i))));
    folded = units.join('');
    if (foldedTexts.size >= 16) foldedTexts.clear();
    foldedTexts.set(text, folded);
  }
  return folded;
}
function literalRun(pattern) {
  let entry = literalRuns.get(pattern);
  if (!entry) {
    let best = '', run = '';
    const text = glob.normalize(pattern);
    for (let i = 0; i < text.length; i += 1) {
      const c = text.charAt(i);
      if (c === '*' || c === '?') { if (run.length > best.length) best = run; run = ''; if (text.startsWith('**/', i)) i += 2; continue; }
      run += c;
    }
    if (run.length > best.length) best = run;
    entry = { exact: best, folded: foldText(best) };
    literalRuns.set(pattern, entry);
  }
  return entry;
}
function matches(value, pattern, deny) {
  if (typeof value === 'string' && value.length > 256 && value.isWellFormed() && !value.includes('\0')) {
    const run = literalRun(pattern), text = glob.normalize(value);
    if (deny ? !foldText(text).includes(run.folded) : !text.includes(run.exact)) { glob.globToRegex(pattern); return false; }
  }
  return glob.globMatch(value, pattern) || (deny && glob.globMatch(value, pattern, { caseInsensitive: true }));
}
// Compiling a glob per call is too slow to test every entry of a directory
// tree against every rule. GLOB-6 proves the regex and the NFA agree.
const compiled = new Map();
function compiledGlob(pattern) {
  let entry = compiled.get(pattern);
  if (!entry) {
    const normalized = glob.normalize(pattern);
    entry = { exact: glob.globToRegex(normalized), folded: glob.globToRegex(normalized, { caseInsensitive: true }) };
    compiled.set(pattern, entry);
  }
  return entry;
}
function matchesFast(value, pattern, deny) {
  const entry = compiledGlob(pattern), text = glob.normalize(value);
  return entry.exact.test(text) || (deny && entry.folded.test(text));
}
function directoryNamesDenyRoot(value, pattern) {
  const wildcard = pattern.search(/[?*]/);
  const literal = wildcard === -1 ? pattern : pattern.slice(0, wildcard);
  const cut = literal.lastIndexOf('/');
  if (cut < 0) return false;
  const root = literal.slice(0, cut).replace(/\/+$/, '') || (path.isAbsolute(pattern) ? '/' : '');
  return Boolean(root) && matches(value, root, true);
}
// A deny rule is matched as written and, when that differs, in NFC, as its
// subjects are: a decomposed literal still names a file stored precomposed.
// This only adds refusals; allow rules match as written. NFC keeps every
// wildcard and slash, so the rule's shape is the same. A form past the glob
// length bound is not added.
function denyPatterns(pattern) {
  if (/^[\x00-\x7f]*$/.test(pattern)) return [pattern];
  const nfc = pattern.normalize('NFC');
  return nfc === pattern || nfc.length > 2048 ? [pattern] : [pattern, nfc];
}
// With fast, a rule is matched by its compiled regex (matchesFast), which
// GLOB-6 proves equivalent to matches.
function pathRuleMatches(rule, resolved, contexts, deny, directory = false, fast = false) {
  return (deny ? denyPatterns(rule.pattern) : [rule.pattern]).some(pattern => {
    const candidates = path.isAbsolute(pattern) ? [resolved] : contexts.filter(value => value !== null);
    if (!path.isAbsolute(pattern) && pattern.startsWith('**/')) candidates.push(resolved);
    return candidates.some(value => (directory && deny && directoryNamesDenyRoot(value, pattern)) ||
      (fast ? matchesFast(value, pattern, deny) : matches(value, pattern, deny)));
  });
}
// Command-mode globs are compiled once per pattern. `*` and `?` stop only at a
// line break, so on a value without one a pattern is a sequence of literals,
// `?` and `*`, matched by a linear two-pointer scan. A pattern holding `**/`
// and a value holding a line break use the canonical matcher.
const LINE_BREAK = /[\n\r\u2028\u2029]/;
const commandPrograms = new Map();
function foldUnit(unit) {
  const upper = String.fromCharCode(unit).toUpperCase();
  return upper.length !== 1 || (unit >= 128 && upper.charCodeAt(0) < 128) ? unit : upper.charCodeAt(0);
}
function commandProgram(pattern) {
  let entry = commandPrograms.get(pattern);
  if (!entry) {
    glob.globToRegex(pattern, { commandMode: true }); // admits the pattern
    const units = (fold) => Array.from({ length: pattern.length }, (_, i) => {
      const c = pattern.charCodeAt(i);
      return c === 42 ? -1 : c === 63 ? -2 : fold ? foldUnit(c) : c;
    });
    entry = { simple: !pattern.includes('**/'), exact: units(false), folded: units(true) };
    commandPrograms.set(pattern, entry);
  }
  return entry;
}
function scan(text, units, fold) {
  let t = 0, p = 0, star = -1, resume = 0;
  const n = text.length, m = units.length;
  while (t < n) {
    const unit = fold ? foldUnit(text.charCodeAt(t)) : text.charCodeAt(t), want = units.at(p);
    if (p < m && (want === -2 || want === unit)) { t += 1; p += 1; }
    else if (p < m && want === -1) { star = p; p += 1; resume = t; }
    else if (star !== -1) { p = star + 1; resume += 1; t = resume; }
    else return false;
  }
  while (p < m && units.at(p) === -1) p += 1;
  return p === m;
}
function commandMatch(value, pattern, fold) {
  const entry = commandProgram(pattern);
  if (typeof value !== 'string' || !value.isWellFormed() || value.includes('\0')) throw new TypeError('Unsupported glob input');
  if (!entry.simple || LINE_BREAK.test(value)) return glob.globMatch(value, pattern, { commandMode: true, caseInsensitive: fold });
  return scan(value, fold ? entry.folded : entry.exact, fold);
}
// With `deny`, a rule matches case-folded (tool names, URLs; a fold only adds
// matches). Command rules are not folded, because option letters differ by
// case; bash.js supplies the lower-cased spellings instead. With `whole`, a rule
// that starts with * or names a command separator is also matched against the
// whole command line; every other rule sees only the per-command values.
function firstCommandRule(rules, values, { deny = false, whole = null } = {}) {
  return rules.find(rule => {
    const candidates = whole !== null && (rule.pattern.startsWith('*') || /[;&|\n]/.test(rule.pattern)) ? [whole, ...values] : values;
    return candidates.some(value => commandMatch(value, rule.pattern, deny));
  }) || null;
}
// A hard rule's deny holds in every mode (selfProtection marks it for the
// layer audit records it on; see evaluateCall).
function denyResult(rule) {
  const result = { decision: 'deny', reasonCode: `PATH_${rule.family.toUpperCase()}`, layer: 'file-tools',
    ruleId: rule.ruleId, policyPointer: rule.policyPointer };
  return rule.hard ? { ...result, hard: true, selfProtection: true } : result;
}
const INDEX_LIMIT_DENY = Object.freeze({ decision: 'deny', reasonCode: 'PATH_INDEX_LIMIT', layer: 'file-tools', ruleId: 'PATH_INDEX_LIMIT', policyPointer: null });
// A regular file with more than one name (a hard link) is written through all
// of them, and the gate sees only the name it was given: it cannot show that
// every other name may be written. A count the resolver did not report is
// unknown and decided the same way.
const HARDLINK_ALIAS_DENY = Object.freeze({ decision: 'deny', reasonCode: 'PATH_WRITEDENY', layer: 'file-tools', ruleId: 'PATH_HARDLINK_ALIAS', policyPointer: null });
// A write through a name that another part of the same command links or moves
// first: the gate observes names before the command runs, so it cannot see
// what that name will reach (see linkedInCall in evaluate.js).
const LINKED_IN_CALL_DENY = Object.freeze({ decision: 'deny', reasonCode: 'PATH_WRITEDENY', layer: 'file-tools', ruleId: 'PATH_LINKED_IN_CALL', policyPointer: null });
function hardLinkDeny(observation) {
  return observation && observation.leafExists && observation.entryType === 'file' && observation.nlink !== '1' ? HARDLINK_ALIAS_DENY : null;
}
// A directory target is decided by its own spelling first (a denied directory
// root still denies), then by what a recursive operation would actually reach.
// subtreeDecision is computed from the entries present; see subtree-index.js.
// A ruleFilter skips deny rules a caller has shown cannot match (the literal-
// run prefilter of subtree-index.js); fast selects the compiled matcher.
// contextRoots (a list, or a function of the resolved path) adds the
// agent-state folders holding the path as deny contexts only. agentState is the
// typed profile admission of this target (see agent-state.js): it is used only
// after every deny and ordinary allow, and its rule is pushed onto admitted.
function evaluateTargetAccess({ observation, projectRoot, rules, externalGrants, mode, subtreeDecision = null, requireExplicitAllow, denyOnly = false,
  fast = false, ruleFilter = null, contextRoots = [], agentState = null, admitted = null }) {
  const relative = toProjectRelative(observation.resolved, projectRoot);
  const containingGrants = externalGrants.filter(grant => isContainedIn(observation.resolved, grant.rootFact.resolved));
  const agentRoots = (typeof contextRoots === 'function' ? contextRoots(observation.resolved) : contextRoots).filter(root => isContainedIn(observation.resolved, root));
  const contexts = [relative, ...containingGrants.map(grant => path.relative(grant.rootFact.resolved, observation.resolved)),
    ...agentRoots.map(root => path.relative(root, observation.resolved))];
  // The resolved path holds the native spelling the filesystem opens. Deny
  // rules also see it in NFC, as the policy text is matched, which only adds
  // refusals; containment, roots and allow rules use the native spelling alone.
  const nfc = value => value === null ? null : value.normalize('NFC');
  const spellings = [[observation.resolved, contexts]];
  if (nfc(observation.resolved) !== observation.resolved || contexts.some(value => nfc(value) !== value))
    spellings.push([nfc(observation.resolved), contexts.map(nfc)]);
  // Evaluate ALL applicable deny contexts before selecting ANY granting root. A path can be listed
  // in more than one deny family (the templates list secrets in both readDeny and writeDeny, since a
  // secret must never be read OR written), and this loop returns on the first family that matches;
  // the call is denied either way, but the family decides the reasonCode the agent sees. For a write,
  // writeDeny/editDeny are the families that actually describe it, so they are checked first (a
  // Write of .secvelope/policy.json reports PATH_WRITEDENY, not the read-deny "secret files are
  // off-limits"); readDeny still runs after them, so a path denied only for reads (not listed in
  // writeDeny/editDeny at all) is still refused for writes too.
  //
  // An exact-match exception for this mode that names the target's native
  // project-relative spelling, case and all, skips the deny rules, except a
  // hard rule or a secret family (exceptions.protectedRule); the allow lists
  // and the scope below still decide.
  const excepted = exceptions.pathExcepted(rules, mode, relative);
  for (const family of mode === 'write' ? ['writeDeny', 'editDeny', 'readDeny'] : ['readDeny']) {
    for (const rule of rules.get(family)) {
      if (ruleFilter && !ruleFilter(rule)) continue;
      if (excepted && !exceptions.protectedRule(rule)) continue;
      if (spellings.some(([resolved, values]) => pathRuleMatches(rule, resolved, values, true, observation.entryType === 'directory', fast))) return denyResult(rule);
    }
  }
  if (subtreeDecision) {
    if (subtreeDecision.deny) return subtreeDecision.deny;
    if (subtreeDecision.limit) return INDEX_LIMIT_DENY;
  }
  if (denyOnly) return null;
  const allowFamilies = mode === 'write' ? ['writeAllow', 'editAllow'] : ['readAllow'];
  if (relative !== null) {
    for (const family of allowFamilies) {
      for (const rule of rules.get(family)) {
        if (pathRuleMatches(rule, observation.resolved, [relative], false)) return null;
      }
    }
    if (mode === 'read' && !requireExplicitAllow) return null;
  }
  for (const grant of containingGrants) if (allowFamilies.includes(grant.rule.family)) return null;
  if (agentState) {
    if (agentState.deny) return agentState.deny;
    if (admitted) admitted.push(agentState.rule);
    return null;
  }
  return { decision: 'deny', reasonCode: relative === null ? 'PATH_OUTSIDE_SCOPE' : 'PATH_NOT_ALLOWED', layer: 'file-tools',
    ruleId: relative === null ? 'PATH_OUTSIDE_SCOPE' : 'PATH_NOT_ALLOWED', policyPointer: mode === 'write' ? '/dataAccess/writeAllow' : '/dataAccess/requireExplicitAllow' };
}
// A candidate that is not a usable filesystem path (prose, format strings) is
// checked against the deny families by spelling alone. It never grants and is
// never observed, so it cannot fail as an unresolved or over-limit target.
function evaluateLexicalDeny({ value, projectRoot, rules, externalGrants, decode = true, mode = 'write', entryType = 'missing', fast = false, ruleFilter = null, contextRoots = [] }) {
  const decoded = decode ? normalizeInputStringEx(value) : { ok: false };
  const text = decoded.ok ? decoded.value : value;
  const resolved = path.isAbsolute(text) ? path.normalize(text) : path.resolve(projectRoot, text);
  return evaluateTargetAccess({ observation: { resolved, entryType }, projectRoot, rules, externalGrants, mode, denyOnly: true, fast, ruleFilter, contextRoots });
}
module.exports = { compileRules, hardRulesOf, parseExternalGrant, toProjectRelative, evaluateTargetAccess, evaluateLexicalDeny, firstCommandRule, matchesFast, literalRun, foldText,
  denyPatterns, denyResult, hardLinkDeny, HARDLINK_ALIAS_DENY, LINKED_IN_CALL_DENY, INDEX_LIMIT_DENY };
