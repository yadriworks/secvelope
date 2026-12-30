// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Metadata is observed once per distinct request, before policy evaluation.
// This is sequential observation, not an atomic snapshot or tool confinement.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadPolicy } = require('../policy/load');
const glob = require('../policy/glob');
const { isContainedIn, decodeInputStringEx } = require('../policy/canonical-path');
const { admitConfig, admitCall } = require('./input');
const { createBudget, validatePathString, sameIdentity, isMissingGrantRoot } = require('./observation');
const { compileRules, hardRulesOf, parseExternalGrant, evaluateTargetAccess, evaluateLexicalDeny, firstCommandRule, foldText, denyPatterns, denyResult, hardLinkDeny, HARDLINK_ALIAS_DENY,
  LINKED_IN_CALL_DENY, INDEX_LIMIT_DENY } = require('./file-tools');
const { bindAgentState, rootsHolding, rootChanged, shapeIn, contextRoots, admitChain, provenanceRule, POINTER: AGENT_STATE_POINTER } = require('./agent-state');
const { analyzeBash, XARGS_SPLIT } = require('./bash');
const { expandGlob } = require('./shell-glob');
const { walkSpec, profileKey, splitGlobTokens, decideSubtree, denyPrefilter, agentStateEntries, gitSearch } = require('./subtree-index');
const { validateClassification, authorityDeny, identityDeny, classificationDeny } = require('./identity');
const { runLayers } = require('./layers');
const { evaluateGuardrails, guardrailActions, decideGuardrails } = require('./guardrails');
const { projectDecision } = require('./mode');
const { evaluateArgumentRules, extractHost, domainMatches } = require('./argument-rules');
const { canonicalJSON, sha256Hex, isValidId, buildRecord, isValidTimestamp, freezeDeep } = require('./decision');
const { LAYER: SELF_PROTECTION, TAMPER_UNCHECKED, bashChecks, protectedToken, isUnchecked } = require('./self-protection');
const { protectedRule, commandExcepted } = require('./exceptions');

const FUNCTION_SLOTS = new Set(['resolvePath', 'layers.rateLimiter', 'layers.riskReader', 'layers.tighteningReader', 'layers.beaconReader']);
const CONFIG_KEYS = new Set(['policy', 'root', 'environment', 'policyRevision', 'resolvePath', 'layers']);
const LAYER_KEYS = new Set(['rateLimiter', 'riskReader', 'tighteningReader', 'beaconReader']);
function configError(code) { const error = new Error(code); error.code = code; return error; }
function isBoundedIdentityField(value) {
  return typeof value === 'string' && value.length >= 1 && value.length <= 128 && value.isWellFormed() && !/[\x00-\x1f\x7f-\x9f]/.test(value);
}
function denied(reasonCode, layer = 'policy', policyPointer = null, hard = false, advisory = false) {
  return { decision: 'deny', reasonCode, layer, ruleId: reasonCode, policyPointer, hard, advisory };
}
// An integrity failure: the project root or a grant root is no longer the
// folder the gate was built on. It stays hard in every mode, whichever
// observation code names it (see recordedUnchecked).
function integrityFailure(reasonCode) { return { ...denied(reasonCode, 'observation', null, true), integrity: true }; }
// A grant never provides a working directory or a git repository: a cd/pushd
// target, or a path a git command reads (its -C directory), outside the project
// is refused even inside a grant, once the deny lists have run. It is reported
// as the scope refusal it is, in the shape evaluateTargetAccess uses.
const WORKDIR_OUTSIDE_SCOPE = Object.freeze({ decision: 'deny', reasonCode: 'PATH_OUTSIDE_SCOPE', layer: 'file-tools',
  ruleId: 'PATH_OUTSIDE_SCOPE', policyPointer: '/dataAccess/requireExplicitAllow' });
// The words of a segment as the parser spelled them. A word holding a space
// splits into more words, which can only find an option that is not there.
function segmentWords(segment) {
  return [segment.normalizedText || segment.text, ...(segment.commandTexts || [])].flatMap(text => text.split(' '));
}
// A link the command makes (ln, cp -s), or copies or moves as a link (mv,
// cp -a/-d/-P/-R/-r, rsync -a/-l), could lead a later cd or git -C of the same
// command outside the project, so a grant never provides a link either: the
// sources of such a command are working directories too. A relative source is
// also read from the project root, and a folder in the project lies at or
// below the root, so a relative link made there leads no further out.
const LINK_COPY_OPTIONS = new Map([
  ['cp', /^(?:-[A-Za-z]*[adPRrs][A-Za-z]*|--(?:archive|no-dereference|recursive|symbolic-link|preserve(?:=.*)?))$/],
  ['rsync', /^(?:-[A-Za-z]*[al][A-Za-z]*|--(?:archive|links))$/]]);
function carriesLinks(segment) {
  if (segment.command === 'ln' || segment.command === 'mv') return true;
  const options = LINK_COPY_OPTIONS.get(segment.command);
  return options !== undefined && segmentWords(segment).some(word => options.test(word));
}
// A hard rule's deny holds in every mode (selfProtection marks it for the
// layer audit records it on; see evaluateCall).
function patternDenied(rule, reasonCode, layer) {
  return rule.hard ? { decision: 'deny', reasonCode, layer, ruleId: rule.ruleId, policyPointer: rule.policyPointer, hard: true, selfProtection: true }
    : { decision: 'deny', reasonCode, layer, ruleId: rule.ruleId, policyPointer: rule.policyPointer };
}
// git config, read for a single key. The policy language cannot say "deny git
// config except reads", so a git segment whose git-verb text (without git's
// global options) is a read of exactly one key, with no value, offers the
// bash.deny rules the one spelling `git config <key lower-cased>` instead of its
// other `git config …` spellings; its other spellings (an exec wrapper such as
// nohup) are kept. Every other git config segment also offers its verb text
// lower-cased: git section and variable names are case-insensitive and command
// rules are not case-folded. The templates' git config rules then deny every
// option, value, listing, editor and credential-like key, so only that read
// passes them. A word holding a space can only merge an option with the key
// (git then refuses an unknown option); a value always adds a word.
const GIT_CONFIG_SCOPES = ['--global', '--system', '--local', '--worktree'];
const GIT_CONFIG_READ_OPTIONS = new Set(['--get', '--get-all', '--show-origin', '--show-scope', ...GIT_CONFIG_SCOPES]);
const GIT_CONFIG_GET_OPTIONS = new Set(['--all', '--show-origin', '--show-scope', ...GIT_CONFIG_SCOPES]);
const GIT_CONFIG_KEY = /^[A-Za-z][A-Za-z0-9-]*(\.[A-Za-z0-9_.:/@+-]+)?\.[A-Za-z][A-Za-z0-9-]*$/;
const GIT_CONFIG_SECRET_WORDS = /credential|url|extraheader|token|pass|secret|key|auth|proxy|cookie/;
function gitConfigReadKey(verbText) {
  const words = verbText.split(' ').slice(2), key = words.at(-1);
  if (key === undefined || !GIT_CONFIG_KEY.test(key) || GIT_CONFIG_SECRET_WORDS.test(key.toLowerCase())) return null;
  const subcommand = words.at(0) === 'get' && words.length > 1;
  const options = words.slice(subcommand ? 1 : 0, -1), allowed = subcommand ? GIT_CONFIG_GET_OPTIONS : GIT_CONFIG_READ_OPTIONS;
  if (options.some(option => !allowed.has(option)) || new Set(options).size !== options.length) return null;
  const count = names => options.filter(option => names.includes(option)).length;
  return count(GIT_CONFIG_SCOPES) <= 1 && count(['--get', '--get-all']) <= 1 ? key.toLowerCase() : null;
}
function commandSpellings(segment) {
  const texts = [segment.text, segment.normalizedText || segment.text, ...(segment.commandTexts || [])];
  // A deny such as rm -*r* /* also covers a drive-qualified absolute
  // operand. Keep the original spelling for every existing deny rule.
  if (process.platform === 'win32' && segment.command === 'rm') {
    for (const text of texts.slice()) texts.push(text.replace(/(^|\s)[A-Za-z]:[\\/]/g, '$1/'));
  }
  if (segment.command !== 'git') return texts;
  const verb = (segment.commandTexts || []).findLast(text => /^git config(?: |$)/i.test(text));
  if (verb === undefined) return texts;
  const key = gitConfigReadKey(verb);
  return key === null ? [...texts, verb.toLowerCase()] : [...texts.filter(text => !text.startsWith('git config ')), `git config ${key}`];
}
// A command a bash.deny rule names is denied by that rule. The built-in
// self-protection command rules are read only by the hard pass (builtin), so
// the policy's own rules and the per-command checks below keep the reasons
// they gave before; the hard pass still denies what only a built-in names.
const POLICY_COMMAND_RULES = new WeakMap();
function policyCommandRules(rules) {
  const all = rules.get('bashDeny');
  if (!POLICY_COMMAND_RULES.has(all)) POLICY_COMMAND_RULES.set(all, Object.freeze(all.filter(rule => !rule.builtin)));
  return POLICY_COMMAND_RULES.get(all);
}
// A command line that is exactly a bash exception (gate/exceptions.js) is
// matched only against the policy's rules an exception never lifts: hard ones
// and the secret families. The hard pass (builtin) never reads exceptions.
const PROTECTED_COMMAND_RULES = new WeakMap();
function protectedCommandRules(rules) {
  const all = policyCommandRules(rules);
  if (!PROTECTED_COMMAND_RULES.has(all)) PROTECTED_COMMAND_RULES.set(all, Object.freeze(all.filter(protectedRule)));
  return PROTECTED_COMMAND_RULES.get(all);
}
function bashCommandDeny(rules, call, profile, builtin = false) {
  if (profile.kind !== 'bash' || !profile.analysis || !profile.analysis.ok) return null;
  // A rule anchored at a command name is matched against each command on its
  // own, so it cannot match text that follows a later && or ||. A rule that
  // starts with * or names a separator also sees the whole command line.
  const segmentTexts = [...new Set(profile.analysis.segments.flatMap(commandSpellings))];
  const candidates = builtin ? rules.get('bashDeny') : commandExcepted(rules, call.toolInput.command) ? protectedCommandRules(rules) : policyCommandRules(rules);
  const rule = firstCommandRule(candidates, segmentTexts, { whole: call.toolInput.command });
  return rule ? patternDenied(rule, 'BASH_DENY', 'bash') : null;
}
// Per-command denies that a bash.deny glob cannot express, set by bash.js on
// segment.envInspect: the `ps` spellings that print another process's
// environment (psReadsEnvironment), SIGUSR1 in the signal operand of kill,
// pkill or killall by name or number, and a numeric signal operand it cannot
// read with certainty (sendsUsr1; a kill process-group target such as
// `kill -TERM -48213` is not a signal operand), and sysctl reads of
// kern.procargs/kern.procargs2
// (sysctlReadsProcargs), a command that prints the environment (env, printenv,
// export -p, declare -p, compgen -e; envDumpForm, ENV_DUMP), and one-line
// interpreter code that reads it (node, bun, deno, python, perl, ruby, php, lua,
// julia, R, PowerShell, osascript, awk or jq code; INLINE_ENV). Each reports as
// an ordinary BASH_DENY so enforce mode blocks it and audit mode records it,
// like every other denied command; a bash.deny rule that names the command is
// checked first and is the reason when it matches. Runs on the unwrapped inner
// segment and on the commands of a $(…), so `nice ps eww`, `/bin/kill -usr1 1`,
// `timeout 5 sysctl kern.procargs2.1` and `echo "$(env)"` are covered by the
// same check.
const ENV_INSPECT_RULES = new Map([['ps', 'PS_ENVIRON'], ['signal', 'KILL_USR1'], ['sysctl', 'SYSCTL_PROCARGS'], ['env-dump', 'ENV_DUMP'], ['inline-env', 'INLINE_ENV']]);
function bashEnvInspectDeny(profile) {
  if (profile.kind !== 'bash' || !profile.analysis || !profile.analysis.ok) return null;
  const segment = profile.analysis.segments.find(segment => segment.envInspect);
  return segment ? { decision: 'deny', reasonCode: 'BASH_DENY', layer: 'bash', ruleId: ENV_INSPECT_RULES.get(segment.envInspect), policyPointer: null } : null;
}
// Unknown-wrapper defense (FQ-5.2): if an unmodelled (opaque) program's argv
// contains a trailing word sequence matching a bash.deny rule (e.g.
// `unknownwrap --opt terraform destroy`), fail closed with BASH_INDIRECTION so
// newly encountered exec wrappers cannot bypass deny rules without a table edit.
// Multi-word bash.deny rules (at least 2 non-wildcard words, e.g. `terraform destroy*`,
// `kubectl delete *`, `git push --force*`) are checked against trailing argv suffixes of
// opaque commands; single-word rules like `secvelope *` are excluded here so a project or
// profile name passed as an option value (e.g. `colima ssh -p secvelope -- ...`) does not
// false-deny.
function multiWordRule(rule) {
  const parts = String(rule.pattern || '').trim().split(/\s+/).filter(p => p && p !== '*');
  return parts.length >= 2;
}
function bashSuffixIndirectionDeny(rules, call, profile) {
  if (profile.kind !== 'bash' || !profile.analysis || !profile.analysis.ok) return null;
  const base = commandExcepted(rules, call.toolInput.command) ? protectedCommandRules(rules) : policyCommandRules(rules);
  const candidates = base.filter(multiWordRule);
  if (!candidates.length) return null;
  for (const segment of profile.analysis.segments) {
    if (!segment.opaque || !Array.isArray(segment.words) || segment.words.length < 3) continue;
    const words = segment.words;
    for (let j = 1; j <= words.length - 2; j += 1) {
      const w = words.at(j);
      if (!w || w.startsWith('-') || /\s/.test(w)) continue;
      const head = w.slice(w.lastIndexOf('/') + 1).toLowerCase();
      if (!head) continue;
      const suffixArgs = words.slice(j + 1);
      const tail = suffixArgs.length ? ' ' + suffixArgs.join(' ') : '';
      const spellings = [words.slice(j).join(' '), head + tail];
      if (firstCommandRule(candidates, spellings)) return denied('BASH_INDIRECTION', 'bash');
    }
  }
  return null;
}
function requireObservation(result, code) {
  if (!result.ok) throw configError(result.reasonCode === 'GATE_LIMIT_EXCEEDED' ? result.reasonCode : code);
  return result;
}
function collectExternalGrants(rules, rootPath, root, observe) {
  const grants = [];
  for (const family of ['readAllow', 'writeAllow', 'editAllow']) {
    for (const rule of rules.get(family)) {
      if (!path.isAbsolute(rule.pattern)) continue;
      const prefix = parseExternalGrant(rule.pattern);
      const lexicalProject = isContainedIn(prefix || rule.pattern, rootPath) || isContainedIn(prefix || rule.pattern, root.resolved);
      if (!lexicalProject) {
        if (!prefix) throw configError('GATE_EXTERNAL_SCOPE_UNSUPPORTED');
        const observed = observe({ kind: 'grant-root', path: prefix, root: root.resolved });
        // A grant whose root does not exist yet grants nothing. It binds in the
        // first gate built after the folder is created; every other root that
        // is not a directory still refuses the policy.
        if (isMissingGrantRoot(observed)) continue;
        const binding = requireObservation(observed, 'GATE_EXTERNAL_SCOPE_UNSUPPORTED');
        grants.push(freezeDeep({ rule, path: prefix, rootFact: binding }));
      } else {
        // Inspect the literal part even for non-/** project patterns. A project
        // alias that resolves outside is never promoted into a new authority.
        const wildcard = rule.pattern.search(/[?*]/);
        const literal = prefix || (wildcard === -1 ? rule.pattern : rule.pattern.slice(0, wildcard).replace(/[^/]*$/, '').replace(/\/+$/, ''));
        const result = requireObservation(observe({ kind: 'target', path: literal, root: root.resolved }), 'GATE_EXTERNAL_SCOPE_UNSUPPORTED');
        if (!result.contained) throw configError('GATE_EXTERNAL_SCOPE_UNSUPPORTED');
      }
    }
  }
  return Object.freeze(grants);
}
// The home folder as the OS spells it after its own aliases. A later change of
// HOME never reinterprets a bound path: a gate built then must match it again.
function canonicalHome() {
  try { return fs.realpathSync.native(os.homedir()); } catch (_) { return null; }
}
function createGate(config) {
  const admitted = admitConfig(config, FUNCTION_SLOTS);
  if (!admitted.ok) throw configError('GATE_CONFIG_INVALID');
  const value = admitted.value;
  if (Object.keys(value).some(key => !CONFIG_KEYS.has(key))) throw configError('GATE_CONFIG_INVALID');
  if (Object.hasOwn(value, 'layers') && (value.layers === null || typeof value.layers !== 'object' || Array.isArray(value.layers) ||
      Object.entries(value.layers).some(([key, callback]) => !LAYER_KEYS.has(key) || typeof callback !== 'function'))) throw configError('GATE_CONFIG_INVALID');
  if (Object.hasOwn(value, 'resolvePath') && typeof value.resolvePath !== 'function') throw configError('GATE_CONFIG_INVALID');
  if (!value.policy || typeof value.policy !== 'object' || Array.isArray(value.policy) || Object.hasOwn(value.policy, 'extends')) throw configError('GATE_POLICY_INVALID');
  let policy;
  try { policy = loadPolicy(value.policy); } catch (_) { throw configError('GATE_POLICY_INVALID'); }
  if (typeof value.root !== 'string' || !path.isAbsolute(value.root)) throw configError('GATE_ROOT_INVALID');
  if (!validatePathString(value.root)) throw configError('GATE_LIMIT_EXCEEDED');
  const environment = Object.hasOwn(value, 'environment') ? value.environment : 'development';
  if (!isBoundedIdentityField(environment)) throw configError('GATE_CONFIG_INVALID');
  if (!isBoundedIdentityField(policy.agentId) || !validateClassification(policy.identity.dataClassification).ok) throw configError('GATE_POLICY_INVALID');
  const policyDigest = sha256Hex(canonicalJSON(policy));
  const policyRevision = Object.hasOwn(value, 'policyRevision') ? value.policyRevision : `sha256:${policyDigest}`;
  if (!isBoundedIdentityField(policyRevision)) throw configError('GATE_CONFIG_INVALID');
  const observe = createBudget(value.resolvePath);
  const root = requireObservation(observe({ kind: 'project-root', path: value.root, root: value.root }), 'GATE_ROOT_INVALID');
  // The built-in self-protection entries under ~/ are anchored at the home
  // folder as the OS spells it now, after its own aliases and as reported.
  const home = canonicalHome(), homes = [...new Set([home, os.homedir()].filter(value => typeof value === 'string' && path.isAbsolute(value) && value !== path.sep))];
  let rules;
  try { rules = compileRules(policy, { homes }); } catch (_) { throw configError('GATE_POLICY_INVALID'); }
  const externalGrants = collectExternalGrants(rules, value.root, root, observe);
  const agentState = policy.dataAccess.agentState ? bindAgentState({ policy, root, observe, home,
    uid: typeof process.getuid === 'function' ? String(process.getuid()) : null }) : null;
  const instance = { policy, rootPath: value.root, root, rules, externalGrants, agentState, environment, policyRevision, policyDigest,
    layers: value.layers || {}, resolvePath: value.resolvePath };
  return Object.freeze({ evaluate: (call, options) => evaluateCall(instance, call, options) });
}
// A deny-only candidate that cannot be a path (over-long, undecodable) is
// matched lexically instead of observed, so prose cannot become a hard deny.
function denyOnlyCandidate(value, mode = 'write') {
  return validatePathString(value) ? { path: value, mode, denyOnly: true, subtree: false }
    : { path: value, mode, denyOnly: true, subtree: false, lexical: true };
}
function genericPaths(value, output) {
  if (typeof value === 'string') {
    if (value.includes('/') || value.includes('\\') || /(^|\/)\.[^/]|credential|secret|\.env|\.pem|id_rsa/i.test(value))
      output.push(denyOnlyCandidate(value));
  } else if (Array.isArray(value)) value.forEach(item => genericPaths(item, output));
  else if (value && typeof value === 'object') {
    const entries = Object.entries(value).sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
    entries.forEach(([, item]) => genericPaths(item, output));
  }
}
// A relative operand is read in every directory the command may be running in.
function inCwds(value, cwds) {
  if (typeof value !== 'string' || !value || path.isAbsolute(value)) return [value];
  return [...new Set(cwds.map(c => c ? `${c}/${value}` : value))];
}
// Operands of a reading command (mode 'read') are checked against the read
// denies only; an option value is always checked as a write.
function opaqueScheme(value) {
  // A Windows drive is a filesystem operand, even in a command whose
  // remaining arguments the gate cannot interpret.
  return !path.isAbsolute(value) && /^[A-Za-z][A-Za-z0-9+.-]*:/.test(value);
}
function opaqueLiteralPaths(operands, output, cwds = [''], mode = 'write') {
  let options = true;
  for (const operand of operands) {
    if (options && operand === '--') { options = false; continue; }
    let value = operand, operandMode = mode;
    if (options && operand.startsWith('-')) {
      const equal = operand.startsWith('--') ? operand.indexOf('=') : -1;
      if (equal < 0) {
        // A short option may carry its value attached (-oFILE, -so FILE as
        // -soFILE): each spelling after an option letter is a candidate.
        const letters = /^-([A-Za-z]{1,16})/.exec(operand);
        if (letters && !operand.startsWith('--'))
          for (let index = 2; index <= letters[1].length + 1 && index < operand.length; index += 1) {
            const attached = operand.slice(index);
            if (!opaqueScheme(attached))
              for (const candidate of inCwds(attached, cwds)) output.push(denyOnlyCandidate(candidate, 'write'));
          }
        continue;
      }
      value = operand.slice(equal + 1); operandMode = 'write';
    }
    // A bare literal or explicit long-option value can be a file operand.
    // URLs and Git object syntax are opaque, not claimed as worktree paths.
    if (value && !opaqueScheme(value))
      for (const candidate of inCwds(value, cwds)) output.push(denyOnlyCandidate(candidate, operandMode));
  }
}
// sed -i, perl -i, ruby -i and gawk -i inplace rewrite the files they are
// given, so their operands are writes into those files. A long option counts
// in any abbreviation getopt accepts (sed --in-pl, gawk --incl=inplace), and
// perl and ruby take -i after a digit switch (-0i, -0777pi).
const IN_PLACE_EDITORS = new Map([['sed', 'in-place'], ['perl', null], ['ruby', null], ['awk', 'include'], ['gawk', 'include']]);
function editsInPlace(segment) {
  if (!IN_PLACE_EDITORS.has(segment.command)) return false;
  const long = IN_PLACE_EDITORS.get(segment.command);
  for (const arg of segment.opaqueOperands || []) {
    if (arg === '--') return false;
    const name = /^--([^=]+)/.exec(arg);
    if (name ? long !== null && long.startsWith(name.at(1)) : /^-[A-Za-z0-9]*i/.test(arg)) return true;
  }
  return false;
}
// The value of an output option (git diff --output=FILE, --output FILE) is
// written, not only named.
const OUTPUT_NAMES = new Set(['out', 'output', 'outfile', 'out-file', 'output-file']);
// Opaque commands whose output option is also spelled as a short option, with
// its value attached (-oFILE, -soFILE) or as the next word, and whose long
// option getopt accepts in any unambiguous abbreviation: shuf -o, iconv -o,
// patch -o and its reject file -r. patch -d DIR (--directory) runs in DIR, so
// its outputs are named from there too.
const SHORT_OUTPUTS = new Map([['shuf', { letters: 'o', names: ['output'] }], ['iconv', { letters: 'o', names: ['output'] }],
  ['patch', { letters: 'or', names: ['output', 'reject-file'], directory: 'd' }]]);
// The files an opaque command writes into, as written: an output option's
// value in every spelling above and the word after a bare --output (git diff
// --output FILE) for any command, each also named from every directory the
// command runs in (patch -d, git -C, which nest).
function contentOutputs(segment) {
  const operands = segment.opaqueOperands || [], known = SHORT_OUTPUTS.get(segment.command), values = [], dirs = [];
  const take = (list, i, attached) => { if (attached !== undefined) list.push(attached); else if (operands.at(i + 1) !== undefined) list.push(operands.at(i + 1)); };
  for (let i = 0; i < operands.length; i += 1) {
    const arg = operands.at(i);
    if (arg === '--') break;
    if (segment.command === 'git' && arg === '-C') { take(dirs, i); continue; }
    const long = /^--([^=]+)(?:=([^]*))?$/.exec(arg);
    if (long) {
      if (known && known.directory && long.at(1).length > 1 && 'directory'.startsWith(long.at(1))) take(dirs, i, long.at(2));
      else if (OUTPUT_NAMES.has(long.at(1)) || (known && known.names.some(name => name.startsWith(long.at(1))))) take(values, i, long.at(2));
      continue;
    }
    if (!known || !/^-[A-Za-z]/.test(arg)) continue;
    // The first option letter that takes a value takes the rest of the word.
    for (let k = 1; k < arg.length && /[A-Za-z]/.test(arg.at(k)); k += 1) {
      const letter = arg.at(k), rest = k + 1 < arg.length ? arg.slice(k + 1) : undefined;
      if (known.letters.includes(letter)) { take(values, i, rest); break; }
      if (letter === known.directory) { take(dirs, i, rest); break; }
    }
  }
  // Directories nest in the order given (git -C a -C b runs in a/b); patch has one.
  const base = dirs.reduce((joined, dir) => !joined || path.isAbsolute(dir) ? dir : `${joined}/${dir}`, '');
  return [...new Set(values.flatMap(value => !value ? [] : base && !path.isAbsolute(value) ? [value, `${base}/${value}`] : [value]))];
}
// The spellings a URL rule is matched against: the URL as written and as a
// URL parser reads it (lower-cased host, decimal and hex IPv4 forms in
// dotted form). Used for denies only; allows match the URL as written.
function urlCandidates(value) {
  const candidates = [value];
  try { const href = new URL(value).href; if (href !== value) candidates.push(href); } catch (_) { /* matched as written */ }
  return candidates;
}
// The only Glob patterns the agent-state profile admits, recognized whole in
// one left-to-right pass. A pattern is one or more '/'-separated components,
// none empty or '.', with no '..' anywhere. A component is '**' alone, or a
// run of: ASCII letters, digits, space, '_', '-' and '.'; '*' and '?' (no
// '**' run); a flat {a,b} group of two or more nonempty members made of
// letters, digits, '_' and '-'; or a [...] class of letters, digits and '_',
// ranges inside one of A-Z, a-z or 0-9 in ascending order, and one '-' as
// its first or last member. A component that starts with '.' is literal only.
// Everything else is refused: a leading '/' or '~', backslashes, other
// punctuation, control and non-ASCII characters, nested, empty or one-member
// groups, negated, named or empty classes, unmatched delimiters and extglobs.
// A group or class always stands for at least one letter, digit, '_' or '-',
// so it cannot vanish or add a dot or separator. This is a syntax contract,
// not a model of any glob engine; only the agent-state profile reads it.
const GLOB_LITERAL = /^[A-Za-z0-9 _.-]$/, GLOB_MEMBER = /^[A-Za-z0-9_-]$/, GLOB_CLASS = /^[A-Za-z0-9_]$/;
const rangeKind = c => typeof c !== 'string' ? null : /^[A-Z]$/.test(c) ? 'A' : /^[a-z]$/.test(c) ? 'a' : /^[0-9]$/.test(c) ? '0' : null;
// The index just past a flat group starting at i, or -1.
function globGroupEnd(text, i) {
  let members = 0, size = 0;
  for (let j = i + 1; j < text.length; j += 1) {
    const c = text.at(j);
    if (GLOB_MEMBER.test(c)) size += 1;
    else if (c !== ',' && c !== '}') return -1;
    else if (!size) return -1;
    else if (c === ',') { members += 1; size = 0; } else return members ? j + 1 : -1;
  }
  return -1;
}
// The index just past a positive class starting at i, or -1.
function globClassEnd(text, i) {
  let j = i + 1, members = 0, hyphen = false;
  if (text.at(j) === '-') { hyphen = true; members += 1; j += 1; }
  while (j < text.length) {
    const c = text.at(j);
    if (c === ']') return members ? j + 1 : -1;
    if (c === '-') {
      if (hyphen || !members || text.at(j + 1) !== ']') return -1;
      hyphen = true; members += 1; j += 1;
    } else if (!GLOB_CLASS.test(c)) return -1;
    else if (text.at(j + 1) === '-' && text.at(j + 2) !== ']') {
      const high = text.at(j + 2);
      if (!rangeKind(c) || rangeKind(c) !== rangeKind(high) || high < c) return -1;
      members += 1; j += 3;
    } else { members += 1; j += 1; }
  }
  return -1;
}
function agentStateGlob(pattern) {
  if (typeof pattern !== 'string' || !pattern || pattern.includes('..')) return false;
  return pattern.split('/').every(component => {
    if (component === '**') return true;
    if (!component || component === '.') return false;
    const hidden = component.startsWith('.');
    for (let i = 0; i < component.length;) {
      const c = component.at(i);
      if (GLOB_LITERAL.test(c)) i += 1;
      else if (hidden) return false;
      else if (c === '?' || (c === '*' && component.at(i + 1) !== '*')) i += 1;
      else if (c === '{' || c === '[') {
        i = c === '{' ? globGroupEnd(component, i) : globClassEnd(component, i);
        if (i < 0) return false;
      } else return false;
    }
    return true;
  });
}
function toolProfile(toolName, input, root) {
  const profile = { kind: 'generic', paths: [], transfers: [], analysis: null, failure: null };
  const add = (value, mode, subtree = false, parents = false, nameOnly = false, workdir = false) => {
    if (typeof value !== 'string' || !value) profile.failure = denied('GATE_INPUT_INVALID', 'contract', null, true);
    else profile.paths.push(workdir ? { path: value, mode, subtree, parents, nameOnly, workdir } : { path: value, mode, subtree, parents, nameOnly });
  };
  if (['Read', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'Glob', 'Grep'].includes(toolName)) {
    profile.kind = 'file';
    profile.tool = toolName;
    const mode = ['Read', 'Glob', 'Grep'].includes(toolName) ? 'read' : 'write';
    const search = toolName === 'Glob' || toolName === 'Grep';
    let target = search ? Object.hasOwn(input, 'path') ? input.path : root : toolName === 'NotebookEdit' ? input.notebook_path : input.file_path;
    let subtree = false;
    if (toolName === 'Grep') subtree = { klass: 'content', profile: 'grep-tool', globs: splitGlobTokens(Object.hasOwn(input, 'glob') ? input.glob : '') };
    if (toolName === 'Glob') {
      subtree = { klass: 'names' };
      // An absolute or parent-relative pattern chooses its own base directory.
      const pattern = input.pattern;
      // Whether the pattern is in the closed syntax the agent-state profile
      // admits (see agentStateGlob). Only that profile reads this.
      profile.globAdmitted = agentStateGlob(pattern);
      if (typeof pattern === 'string' && typeof target === 'string' && (path.isAbsolute(pattern) || pattern.split('/').includes('..'))) {
        const wildcard = pattern.search(/[?*[{]/);
        const literal = (wildcard === -1 ? pattern : pattern.slice(0, wildcard)).replace(/[^/]*$/, '').replace(/\/+$/, '') || (path.isAbsolute(pattern) ? '/' : '');
        if (literal) target = path.isAbsolute(literal) ? literal : `${target}/${literal}`;
      }
    }
    add(target, mode, subtree);
    if (toolName === 'MultiEdit' && (!Array.isArray(input.edits) || !input.edits.length || input.edits.some(edit => !edit ||
        typeof edit !== 'object' || Array.isArray(edit) || Object.keys(edit).some(key => !['old_string', 'new_string', 'replace_all'].includes(key)) ||
        typeof edit.old_string !== 'string' || typeof edit.new_string !== 'string' ||
        (Object.hasOwn(edit, 'replace_all') && typeof edit.replace_all !== 'boolean')))) profile.failure = denied('GATE_INPUT_INVALID', 'contract', null, true);
  } else if (toolName === 'Bash') {
    profile.kind = 'bash';
    // $HOME and $PWD resolve against the home directory and the project root;
    // a glob expands over the project.
    profile.analysis = analyzeBash(input.command, { root, home: os.homedir(), expandGlob: (pattern, cwd) => expandGlob(root, cwd, pattern) });
    if (!profile.analysis.ok) profile.failure = denied(profile.analysis.reasonCode, 'bash', null, Boolean(profile.analysis.hard));
    else for (const [index, segment] of profile.analysis.segments.entries()) {
      const pathStart = profile.paths.length, transferStart = profile.transfers.length;
      const cwds = segment.cwds || [''];
      const each = (values, mode, subtree = false, parents = false) => { for (const value of values || []) for (const variant of inCwds(value, cwds)) add(variant, mode, subtree, parents); };
      // A cd/pushd target and every path a git command reads are working
      // directories (see WORKDIR_OUTSIDE_SCOPE). A git segment's reads also
      // hold redirect sources and a command word given by path; the parser
      // does not tell them apart from -C directories, so all of them count.
      // So do the sources of a command that makes or carries links.
      const workdirs = new Set(segment.command === 'git' || carriesLinks(segment) ? segment.reads || []
        : segment.cwdChange !== undefined ? [segment.cwdChange] : []);
      for (const value of segment.reads || []) for (const variant of inCwds(value, cwds)) add(variant, 'read', false, false, false, workdirs.has(value));
      // A hard link is one more name for the source's file, and a write
      // through that name is never matched against the source's name. The
      // source is checked against the deny rules as a write, and a recursive
      // link copy against every entry it would reach.
      for (const transfer of segment.transfers || []) if (transfer.hardlink) for (const variant of inCwds(transfer.source, cwds))
        profile.paths.push({ path: variant, mode: 'write', subtree: transfer.recursive ? { path: variant, klass: 'write', profile: 'plain' } : false, denyOnly: true });
      // A name-level write (rm, mv, ln) changes which names exist, not what a
      // file holds. Each one bash.js lists covers one occurrence of its path
      // among the writes, so a redirect to the same path is still a write.
      const names = new Map(), destinations = new Set((segment.transfers || []).map(transfer => transfer.destination));
      for (const value of segment.nameWrites || []) names.set(value, (names.get(value) || 0) + 1);
      for (const value of segment.writes || []) {
        const nameOnly = (names.get(value) || 0) > 0, start = profile.paths.length;
        if (nameOnly) names.set(value, names.get(value) - 1);
        for (const variant of inCwds(value, cwds)) add(variant, 'write', false, false, nameOnly);
        // A transfer destination may be a directory the transfer writes into (see linkedInCall).
        if (destinations.has(value)) for (const item of profile.paths.slice(start)) item.destination = true;
      }
      // A git grep folder searched in the index also names the folder git runs
      // in (gitBase), taken in the same working directory as the folder.
      for (const item of segment.readSubtrees || []) {
        if (item.gitBase === undefined) { for (const variant of inCwds(item.path, cwds)) add(variant, 'read', { ...item, path: variant }); continue; }
        const pairs = new Map(cwds.map(c => {
          const variant = inCwds(item.path, [c]).at(0), gitBase = inCwds(item.gitBase, [c]).at(0);
          return [`${variant}\0${gitBase}`, { ...item, path: variant, gitBase }];
        }));
        for (const pair of pairs.values()) add(pair.path, 'read', pair);
      }
      for (const item of segment.writeSubtrees || []) for (const variant of inCwds(item.path, cwds))
        add(variant, 'write', { ...item, path: variant }, false, (segment.nameWrites || []).includes(item.path));
      each(segment.parentWrites, 'write', false, true);
      // An extraction directory receives names the gate cannot list.
      for (const value of segment.extractDirs || []) for (const variant of inCwds(value, cwds)) profile.paths.push({ path: variant, mode: 'write', subtree: false, extractInto: true });
      for (const value of segment.bracketPaths || []) for (const variant of inCwds(value, cwds)) profile.paths.push({ path: variant, mode: 'read', subtree: false, bracket: true });
      const within = (value, c) => c && !path.isAbsolute(value) ? `${c}/${value}` : value;
      for (const transfer of segment.transfers) for (const c of cwds)
        profile.transfers.push({ ...transfer, source: within(transfer.source, c), destination: within(transfer.destination, c) });
      const opaqueStart = profile.paths.length, inPlace = editsInPlace(segment);
      opaqueLiteralPaths(segment.opaqueOperands || [], profile.paths, cwds);
      if (inPlace) for (const item of profile.paths.slice(opaqueStart)) if (item.mode === 'write') item.writesContent = true;
      // An output option's file is written into, however the option is spelled.
      for (const value of contentOutputs(segment)) for (const variant of inCwds(value, cwds))
        profile.paths.push({ ...denyOnlyCandidate(variant), writesContent: true });
      opaqueLiteralPaths(segment.opaqueReadOperands || [], profile.paths, cwds, 'read');
      // A path literal in inline code is checked against the deny rules by
      // spelling, as a directory too, so a rule under it also applies. It is
      // also observed, bare words (t, lnk) included: a symbolic link is
      // followed, a name another part of the command links is refused
      // (linkedInCall), and code may write what it opens, so a file with other
      // hard-linked names is refused too. A directory is checked like rm -r of
      // it when the literal looks like a path, and a bare word only when it is
      // reached through a symbolic link.
      for (const value of segment.codePaths || []) for (const variant of inCwds(value, cwds)) {
        profile.paths.push({ path: variant, mode: 'write', denyOnly: true, subtree: false, lexical: true, codeLiteral: true });
        if (validatePathString(variant)) profile.paths.push({ path: variant, mode: 'write', denyOnly: true, writesContent: true,
          subtree: { path: variant, klass: 'write', profile: 'plain' }, ...(value.includes('/') || value.startsWith('.') ? {} : { subtreeViaLink: true }) });
      }
      // split and csplit write every name of a generated language into a folder.
      for (const item of segment.generatedOutputs || []) for (const variant of inCwds(item.dir, cwds))
        profile.paths.push({ path: variant, mode: 'write', denyOnly: true, subtree: false, generated: item });
      // A <rev>:<path> path names the file from the repository root; ./ names it from the directory.
      for (const value of segment.historyReads || []) for (const variant of new Set([value, ...inCwds(value, cwds)])) profile.paths.push(denyOnlyCandidate(variant, 'read'));
      // Which part of the command each path and transfer belongs to (see linkedInCall).
      for (const item of [...profile.paths.slice(pathStart), ...profile.transfers.slice(transferStart)]) item.segment = index;
    }
  } else if (toolName === 'WebFetch') {
    profile.kind = 'api';
    try {
      if (typeof input.url !== 'string' || /[\x00-\x20\x7f-\x9f]/.test(input.url)) throw new Error('invalid');
      const url = new URL(input.url);
      if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password) throw new Error('invalid');
    } catch (_) { profile.failure = denied('GATE_INPUT_INVALID', 'contract', null, true); }
  } else if (toolName === 'WebSearch') profile.kind = 'readonly';
  else genericPaths(input, profile.paths);
  return profile;
}
// An unquoted [group] reaches the command as itself only when bash finds no
// match. That holds when the named leaf exists and, for every component that
// holds a group, no entry of its parent directory matches the component read
// as a glob (case-folded, which only adds refusals).
function bracketNamesExisting(spelling, observation, instance, observe) {
  if (!observation.leafExists) return false;
  const parts = spelling.split('/');
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts.at(index);
    if (!/\[[A-Za-z0-9_.]+\]/.test(part)) continue;
    const parentSpelling = parts.slice(0, index).join('/') || (spelling.startsWith('/') ? '/' : '.');
    const parent = observe({ kind: 'target', path: parentSpelling, root: instance.root.resolved });
    if (!parent.ok || !parent.leafExists || parent.entryType !== 'directory') return false;
    const pattern = new RegExp(`^${part.replace(/\[([A-Za-z0-9_.]+)\]|([^[\]])/g, (_, group, literal) => group ? `[${group.replace(/[.]/g, '\\.')}]` : literal.replace(/[\\^$.*+?()|{}/-]/g, '\\$&'))}$`, 'i');
    let names;
    try { names = fs.readdirSync(parent.resolved); } catch (_) { return false; }
    if (names.some(name => pattern.test(name))) return false;
  }
  return true;
}
// A directory operand of a recursive operation is decided on what is present
// in it. Listings need only the anchored-root check; reads and deletes also
// walk the entries the tool would reach.
function subtreeCheck(instance, subtree, observation, observe, decisions) {
  // A recursive write at the project volume root already reaches Secvelope's
  // own state. Refuse even in audit without indexing the entire drive during
  // the init probe. Enforce keeps the normal command-rule precedence.
  const directory = observation.resolved;
  if (subtree.klass === 'write' && directory === path.parse(directory).root && isContainedIn(instance.root.resolved, directory)) {
    const deny = { ...denied('PATH_WRITEDENY', 'file-tools', null, true), selfProtection: true };
    return { decision: { deny, hardDeny: deny, limit: false } };
  }
  const spec = walkSpec(subtree);
  let walked = null;
  if (subtree.klass !== 'names') {
    walked = observe.index({ kind: 'index', path: observation.resolved, root: instance.root.resolved, profile: profileKey(subtree, spec) }, spec);
    if (!walked.ok) return { failure: denied(walked.reasonCode, 'observation', null, true) };
  }
  // observe.index returns the same object only for an identical directory
  // and walk profile in this call. Never reuse a decision across calls.
  if (walked && decisions.has(walked)) return { decision: decisions.get(walked), walked };
  const decision = decideSubtree({ directory, subtree, spec, walked, rules: instance.rules,
    projectRoot: instance.root.resolved, externalGrants: instance.externalGrants, contextRoots: agentStateWalkRoots(instance, directory) });
  if (walked) decisions.set(walked, decision);
  return { decision, walked };
}
// xargs after find hands the reader every name find prints below a root (see
// findEmission in bash.js). Returns null when a printed name could split into
// other words (split: outside -print0 with -0) or any reached name cannot be
// spelled, and otherwise the links the reader reaches, with entries of an
// unknown type, each read by name as the reader opens it. select narrows the
// printed names to what -name '*.EXT' and -type can print; an entry of an
// unknown type is always printed. A reader that recurses (grep -r, diff -r,
// zip) reads a printed folder whole, so everything below one is reached too,
// and so is everything when the root itself is printed (all). The walk lists
// each folder's entries right after it, so one prefix marks the folder being
// read.
function xargsPrinted(select, name, kind) {
  return !select || (select.suffixes.every(suffix => name.endsWith(suffix)) &&
    (!select.type || kind === 'other' || kind === (select.type === 'f' ? 'file' : 'dir')));
}
function xargsNames(xargs, walked, all) {
  const reads = [];
  let inside = null;
  for (const entry of walked.entries) {
    const shown = xargsPrinted(xargs.select, entry.rel.slice(entry.rel.lastIndexOf('/') + 1), entry.kind);
    if (inside !== null && !entry.rel.startsWith(inside)) inside = null;
    if (!shown && !all && inside === null) continue;
    if (entry.rel.includes('\ufffd') || (shown && xargs.split && XARGS_SPLIT.test(entry.rel))) return null;
    if (shown && entry.kind === 'dir' && inside === null) inside = `${entry.rel}/`;
    if (entry.kind === 'link' || entry.kind === 'other') reads.push(entry.rel);
  }
  return reads;
}
// The agent-state deny contexts of a walk: the bound roots and typed folders
// holding the directory, and the bound roots inside it.
function agentStateWalkRoots(instance, directory) {
  if (!instance.agentState) return [];
  return [...new Set([...contextRoots(instance.agentState, directory),
    ...instance.agentState.roots.map(item => item.path).filter(root => isContainedIn(root, directory))])];
}
const contextRootsOf = instance => value => contextRoots(instance.agentState, value);
// The agent-state profile grants ordinary data targets only: never a working
// directory, git repository, executable, link source, name-only change,
// transfer, extraction or generated output, and never a recursive write. A
// Glob qualifies only when its pattern is in the closed admitted syntax (see
// agentStateGlob). In Bash only a segment that runs a file command it can read
// through (not an interpreter, sourced file, package runner, egress, privilege
// or a command given by path) and that does not change directory or carry
// links, and only when no segment of the call runs opaque, interpreted or
// sourced code: the segments do not say which one a pipe feeds, so data read
// through the profile could become that code's input. An interpreter stays
// one when the parser reads its syntax check (node -c FILE) as a read, so a
// syntax check anywhere in the call keeps the whole call out.
const AGENT_STATE_TOOLS = new Set(['Read', 'Write', 'Edit', 'MultiEdit', 'Glob', 'Grep']);
function agentStateEligible(target, profile) {
  if (target.lexical || target.denyOnly || target.workdir || target.nameOnly || target.destination || target.transferred || target.extractInto ||
      target.generated || target.bracket || target.codeLiteral || target.expected || (target.mode === 'write' && target.subtree)) return false;
  if (profile.kind === 'file') return AGENT_STATE_TOOLS.has(profile.tool) &&
    (profile.tool !== 'Glob' || profile.globAdmitted === true);
  if (profile.kind !== 'bash' || !profile.analysis || !profile.analysis.ok) return false;
  if (profile.analysis.segments.some(item => item.opaque || item.interpreter || item.sourced || item.syntaxCheck)) return false;
  const segment = profile.analysis.segments.at(target.segment);
  return Boolean(segment) && !segment.opaque && !segment.interpreter && !segment.sourced && !segment.egress && !segment.privilege &&
    segment.cwdChange === undefined && segment.command !== 'git' && !carriesLinks(segment) && !(segment.transfers || []).length &&
    !segment.generatedOutputs && !(segment.extractDirs || []).length && !(segment.codePaths || []).length &&
    !(segment.normalizedText || segment.text).split(' ').at(0).includes('/');
}
// Whether a target lies in a typed agent-state shape this call may use: the
// path as given is the canonical path itself (no link, alias, encoding or dot
// component), every folder from the root's owner anchor to the target's parent
// is an owned plain directory, and an existing file has exactly one name. A
// directory is admitted only for a read (a listing or a search), when every
// entry a plain walk of it finds fits the shape. Returns { rule, deny } or null; a failure stops the call.
function admitAgentState(instance, target, observation, profile, observe) {
  if (!agentStateEligible(target, profile) || observation.viaSymlink || target.path !== observation.normalized || observation.normalized !== observation.resolved) return null;
  const resolved = observation.resolved, directory = observation.leafExists && observation.entryType === 'directory';
  for (const item of rootsHolding(instance.agentState, resolved)) {
    const shape = shapeIn(item, resolved);
    if (!shape || (target.mode === 'write' ? !shape.write : !shape.read)) continue;
    if (directory ? target.mode !== 'read' || !shape.walk : !shape.leaf || (observation.leafExists ? observation.entryType !== 'file' : target.mode === 'read')) continue;
    const owned = observe({ kind: 'agent-state', path: directory ? resolved : path.dirname(resolved), root: item.anchor });
    if (!owned.ok || admitChain(owned.chain, { uid: instance.agentState.uid, ownedFrom: item.ownedFrom }) !== 'ok') continue;
    if (directory) {
      const walked = observe.index({ kind: 'index', path: resolved, root: instance.root.resolved, profile: `agent-state/${shape.walk}` }, walkSpec({ klass: 'write' }));
      if (!walked.ok) return { failure: denied(walked.reasonCode, 'observation', null, true) };
      const verdict = agentStateEntries(resolved, walked, shape.walk);
      if (verdict === 'outside') continue;
      return { rule: shape.rule, deny: verdict === 'limit' ? INDEX_LIMIT_DENY : verdict === 'alias' ? HARDLINK_ALIAS_DENY : null };
    }
    return { rule: shape.rule, deny: observation.leafExists && observation.nlink !== '1' ? HARDLINK_ALIAS_DENY : null };
  }
  return null;
}
// A copied or moved directory creates every name it holds under the destination.
// A name whose absolute, project-relative and grant-relative spellings hold no
// deny rule's literal run cannot match one; the others run only the rules
// whose runs they hold, through the compiled matcher, in today's order.
function transferNamesDeny(instance, sourceObservation, resolved, observe) {
  const spec = walkSpec({ klass: 'content', profile: 'plain' });
  const walked = observe.index({ kind: 'index', path: sourceObservation.resolved, root: instance.root.resolved, profile: profileKey({ klass: 'content', profile: 'plain' }, spec) }, spec);
  if (!walked.ok) return { failure: denied(walked.reasonCode, 'observation', null, true) };
  const projectRoot = instance.root.resolved;
  // The hard rules are a subset of the same rule objects. Select candidates
  // once per destination, keeping the first match of each pass independently.
  // An ordinary denial must never conceal a later self-protection match.
  const hard = hardRulesOf(instance.rules), prefilter = denyPrefilter(instance.rules);
  let hardDeny = null, deny = null;
  for (const entry of walked.entries) {
    const value = path.join(resolved, entry.rel);
    const agentRoots = contextRoots(instance.agentState, value);
    const contexts = [value, ...isContainedIn(value, projectRoot) ? [path.relative(projectRoot, value)] : [],
      ...instance.externalGrants.filter(grant => isContainedIn(value, grant.rootFact.resolved)).map(grant => path.relative(grant.rootFact.resolved, value)),
      ...agentRoots.map(root => path.relative(root, value))];
    // select includes the NFC spelling of each context.
    const selected = prefilter.select(contexts);
    if (!selected) continue;
    const check = rules => evaluateLexicalDeny({ value, decode: false, projectRoot, rules, externalGrants: instance.externalGrants,
      fast: true, ruleFilter: rule => selected.has(rule), contextRoots: agentRoots });
    if (!deny) deny = check(instance.rules);
    if (!hardDeny && [...selected].some(rule => rule.hard)) hardDeny = check(hard);
    if (deny && hardDeny) break;
  }
  if (deny) return { deny, hardDeny };
  return { deny: walked.overflow ? INDEX_LIMIT_DENY : null, hardDeny, links: walked.entries.some(entry => entry.kind === 'link') };
}
// What a transfer leaves at its destination name, for the other parts of the
// same command (see linkedInCall): another name of a file that has several
// (PATH_HARDLINK_ALIAS); a name the gate cannot see through, because it is or
// holds a symbolic link, or its source does not exist yet (PATH_LINKED_IN_CALL,
// through); a moved directory whose files may have other names
// (PATH_LINKED_IN_CALL); or a plain copy or a moved file with one name (null).
const UNSEEN_NAME = Object.freeze({ deny: LINKED_IN_CALL_DENY, through: true });
function createdName(transfer, source, links) {
  const alias = { deny: HARDLINK_ALIAS_DENY, through: false };
  if (transfer.symbolic || !source.leafExists || source.viaSymlink || source.entryType === 'other' || links) return UNSEEN_NAME;
  if (source.entryType === 'directory') return transfer.hardlink ? alias : transfer.command === 'mv' ? { deny: LINKED_IN_CALL_DENY, through: false } : null;
  return transfer.hardlink || (transfer.command === 'mv' && source.nlink !== '1') ? alias : null;
}
// Whether a glob (as tokens) can match some path that starts with text: a
// name created under an extraction directory may be any name.
function globPrefixFeasible(tokens, text) {
  const memo = new Map();
  const step = (i, j, body) => {
    const key = `${i}:${j}:${body ? 1 : 0}`;
    if (memo.has(key)) return memo.get(key);
    memo.set(key, false);
    let ok;
    if (i === text.length) ok = true;
    else if (j === tokens.length) ok = false;
    else {
      const [kind, unit] = tokens.at(j), c = text.at(i);
      if (body) ok = (c === '/' && step(i + 1, j + 1, false)) || step(i + 1, j, true);
      else if (kind === 'prefix') ok = step(i, j + 1, false) || step(i, j, true);
      else if (kind === 'any') ok = step(i, j + 1, false) || step(i + 1, j, false);
      else if (kind === 'segment') ok = step(i, j + 1, false) || (c !== '/' && step(i + 1, j, false));
      else if (kind === 'character') ok = c !== '/' && step(i + 1, j + 1, false);
      else ok = String.fromCharCode(unit).toLowerCase() === c && step(i + 1, j + 1, false);
    }
    memo.set(key, ok);
    return ok;
  };
  return step(0, 0, false);
}
function globTokens(pattern, unitOf = c => c.toLowerCase().charCodeAt(0)) {
  const tokens = [];
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern.at(i);
    if (c === '*' && pattern.at(i + 1) === '*') {
      if (pattern.at(i + 2) === '/') { tokens.push(['prefix']); i += 2; } else { tokens.push(['any']); i += 1; }
    } else if (c === '*') tokens.push(['segment']);
    else if (c === '?') tokens.push(['character']);
    else tokens.push(['literal', unitOf(c)]);
  }
  return tokens;
}
// unzip extracts members the gate cannot list into a directory. The directory
// is refused when a write-deny (or read-deny) rule can match a name created
// under it whose path runs through the directory's own name: the directory is
// write-denied itself (.claude/hooks under **/.claude/hooks/**) or a denied
// name lies below it (.claude/settings.local.json under .claude). A rule that
// reaches the name only through a leading **/ that swallows the whole
// directory (**/.env under out/) is left to the per-file checks. As a deny is
// matched (evaluateTargetAccess), the directory is spelled natively and in NFC
// and each rule is read as written and in NFC (denyPatterns): this only adds
// refusals, and the rule that matches keeps its own id and pointer. A relative
// rule is read from the project, from each grant root holding the directory
// and from each agent-state folder holding it (agentRoots), as a direct write
// is: these are deny contexts only.
function extractionDeny(resolved, projectRoot, rules, externalGrants = [], agentRoots = []) {
  const roots = [projectRoot, ...externalGrants.map(grant => grant.rootFact.resolved), ...agentRoots].filter(root => isContainedIn(resolved, root));
  const spellings = text => [...new Set([text, text.normalize('NFC')])];
  const partsList = [...new Set(roots.map(root => path.relative(root, resolved)))].filter(Boolean)
    .flatMap(relative => spellings(relative).map(text => text.split(path.sep).filter(Boolean)));
  for (const family of ['writeDeny', 'editDeny', 'readDeny']) {
    for (const rule of rules.get(family)) {
      for (const written of denyPatterns(rule.pattern)) {
        const pattern = written.replace(/^\.\//, '');
        const absolute = path.isAbsolute(pattern);
        const anywhere = !absolute && /^\*\*(?:\/|$)/.test(pattern);
        const tokens = globTokens(anywhere ? pattern.replace(/^\*\*\/?/, '') : pattern);
        const subjects = [];
        if (absolute) subjects.push(...spellings(`${resolved.replace(/\/+$/, '')}/`));
        else {
          for (const parts of partsList.filter(list => list.length)) {
            subjects.push(`${parts.join('/')}/`);
            if (anywhere) for (let k = 1; k < parts.length; k += 1) subjects.push(`${parts.slice(k).join('/')}/`);
          }
        }
        if (subjects.some(subject => globPrefixFeasible(tokens, subject.toLowerCase()))) return denyResult(rule);
      }
    }
  }
  return null;
}
// split and csplit name each output file PREFIX, a run of generated characters
// and a suffix (see splitOutputs in bash.js). The run can be longer than any
// sample, so a deny rule is checked against the whole language: whether some
// name in it, spelled from the folder (project-relative, grant-relative or
// absolute, as pathRuleMatches spells a path), is a name the rule matches. The
// two are walked together as automata over one UTF-16 code unit at a time,
// case-folded per unit like a deny (foldText), with the name in NFC as a path
// is matched; the states are bounded by the rule's length times the name's, so
// this stays small.
const SLASH = 47;
function languageIntersects(patternTokens, nameTokens) {
  const seen = new Set(), stack = [[0, 0, 0]];
  const push = (i, j, body) => { const key = `${i}:${j}:${body}`; if (!seen.has(key)) { seen.add(key); stack.push([i, j, body]); } };
  while (stack.length) {
    const [i, j, body] = stack.pop();
    if (i === patternTokens.length && j === nameTokens.length && !body) return true;
    if (j < nameTokens.length && nameTokens.at(j).loop) push(i, j + 1, body);
    const kind = i < patternTokens.length ? patternTokens.at(i).at(0) : null;
    if (!body && (kind === 'segment' || kind === 'any')) push(i + 1, j, 0);
    if (!body && kind === 'prefix') { push(i + 1, j, 0); push(i, j, 1); }
    if (j >= nameTokens.length) continue;
    const step = nameTokens.at(j).loop ? j : j + 1;
    for (const c of nameTokens.at(j).chars) {
      if (body) { push(i, step, 1); if (c === SLASH) push(i + 1, step, 0); continue; }
      if (kind === 'literal') { if (patternTokens.at(i).at(1) === c) push(i + 1, step, 0); }
      else if (kind === 'character') { if (c !== SLASH) push(i + 1, step, 0); }
      else if (kind === 'segment') { if (c !== SLASH) push(i, step, 0); }
      else if (kind === 'any') push(i, step, 0);
    }
  }
  return false;
}
function generatedNamesDeny(resolvedDir, generated, projectRoot, rules, externalGrants, agentRoots = []) {
  const units = text => { const folded = foldText(text); return Array.from({ length: folded.length }, (_, k) => folded.charCodeAt(k)); };
  const literal = text => units(text.normalize('NFC')).map(c => ({ chars: [c], loop: false }));
  const run = [...new Set(units(generated.chars))];
  // A bounded run is exactly min long (splitOutputs sets max to min or null).
  const tail = [...Array.from({ length: generated.min }, () => ({ chars: run, loop: false })), ...(generated.max === null ? [{ chars: run, loop: true }] : [])];
  const spell = folder => [...literal(`${folder}${generated.prefix}`), ...tail, ...literal(generated.suffix)];
  const within = folder => {
    const prefix = folder.split(path.sep).join('/');
    return prefix === '' || prefix.endsWith('/') ? prefix : prefix + '/';
  };
  const relative = isContainedIn(resolvedDir, projectRoot) ? within(path.relative(projectRoot, resolvedDir)) : null;
  const grantRelative = [...externalGrants.filter(grant => isContainedIn(resolvedDir, grant.rootFact.resolved)).map(grant => within(path.relative(grant.rootFact.resolved, resolvedDir))),
    ...agentRoots.map(root => within(path.relative(root, resolvedDir)))];
  const absolute = spell(within(resolvedDir));
  const contexts = [...(relative === null ? [] : [relative]), ...grantRelative].map(spell);
  for (const family of ['writeDeny', 'editDeny', 'readDeny']) {
    for (const rule of rules.get(family)) {
      // The rule as written and in NFC: matching both only adds refusals.
      const spellings = [...new Set([rule.pattern, rule.pattern.normalize('NFC')])].map(pattern => globTokens(glob.normalize(pattern), c => foldText(c).charCodeAt(0)));
      const subjects = path.isAbsolute(rule.pattern) ? [absolute] : rule.pattern.startsWith('**/') ? [...contexts, absolute] : contexts;
      if (spellings.some(tokens => subjects.some(subject => languageIntersects(tokens, subject)))) return denyResult(rule);
    }
  }
  return null;
}
// Every generated name is also a write that writeAllow must allow, as
// evaluateTargetAccess decides one: inside the project by an allow rule, and
// outside it by a containing grant. One allowed name does not stand for the
// rest, so an allow rule allows the folder's outputs only when it matches
// every name of the language. That is decided exactly: the rule's own NFA
// (glob.compileGlobProgram, the program the matcher runs) is walked over the
// language as sets of states, and the language is inside the rule when no
// name reaches a set without the accepting state. A language no single rule
// holds whole is refused, as is one whose walk passes GENERATED_ALLOW_STATES.
const GENERATED_ALLOW_STATES = 4096;
function languageWithin(program, nameTokens) {
  const accepting = program.states.length - 1;
  const close = active => {
    const pending = [...active];
    for (let k = 0; k < pending.length; k += 1) for (const next of program.states.at(pending.at(k)).epsilon) if (!active.has(next)) { active.add(next); pending.push(next); }
    return active;
  };
  const step = (active, unit) => {
    const next = new Set();
    for (const state of active) for (const [low, high, target] of program.states.at(state).edges) if (unit >= low && unit <= high) next.add(target);
    return close(next);
  };
  const seen = new Set(), stack = [];
  const visit = (j, active) => {
    const key = `${j}:${[...active].sort((a, b) => a - b).join(',')}`;
    if (seen.has(key)) return true;
    seen.add(key);
    stack.push([j, active]);
    return seen.size <= GENERATED_ALLOW_STATES;
  };
  if (!visit(0, close(new Set([0])))) return false;
  while (stack.length) {
    const [j, active] = stack.pop();
    if (j === nameTokens.length) { if (!active.has(accepting)) return false; continue; }
    const token = nameTokens.at(j);
    if (token.loop && !visit(j + 1, active)) return false;
    for (const unit of token.chars) {
      const next = step(active, unit);
      if (!next.size || !visit(token.loop ? j : j + 1, next)) return false;
    }
  }
  return true;
}
function generatedAllowDeny(resolvedDir, generated, projectRoot, rules, externalGrants) {
  const allowFamilies = ['writeAllow', 'editAllow'];
  const units = text => Array.from({ length: text.length }, (_, k) => text.charCodeAt(k));
  // Names as the command creates them: an allow rule matches the native
  // spelling only, as a direct write is matched (no NFC).
  const literal = text => units(text).map(c => ({ chars: [c], loop: false }));
  const run = [...new Set(units(generated.chars))];
  const tail = [...Array.from({ length: generated.min }, () => ({ chars: run, loop: false })), ...(generated.max === null ? [{ chars: run, loop: true }] : [])];
  const spell = folder => [...literal(`${folder}${generated.prefix}`), ...tail, ...literal(generated.suffix)];
  const within = folder => {
    const prefix = folder.split(path.sep).join('/');
    return prefix === '' || prefix.endsWith('/') ? prefix : prefix + '/';
  };
  const relative = isContainedIn(resolvedDir, projectRoot) ? within(path.relative(projectRoot, resolvedDir)) : null;
  if (relative !== null) {
    const inProject = spell(relative), absolute = spell(within(resolvedDir));
    for (const family of allowFamilies) {
      for (const rule of rules.get(family)) {
        const subjects = path.isAbsolute(rule.pattern) ? [absolute] : rule.pattern.startsWith('**/') ? [inProject, absolute] : [inProject];
        const program = glob.compileGlobProgram(rule.pattern);
        if (subjects.some(subject => languageWithin(program, subject))) return null;
      }
    }
  }
  if (externalGrants.some(grant => isContainedIn(resolvedDir, grant.rootFact.resolved) && allowFamilies.includes(grant.rule.family))) return null;
  const reason = relative === null ? 'PATH_OUTSIDE_SCOPE' : 'PATH_NOT_ALLOWED';
  return { decision: 'deny', reasonCode: reason, layer: 'file-tools', ruleId: reason, policyPointer: '/dataAccess/writeAllow' };
}
// The files already in the folder whose names the language holds: split and
// csplit open each output for writing, through a symbolic link and into a file
// with other hard-linked names alike. Each such entry is returned to be
// checked as a write (so Rule B and the deny rules apply to what it reaches);
// a regular file with one name is covered by the language check above. Names
// are compared case-folded and in NFC, as a case- or normalization-insensitive
// file system opens them. A folder that cannot be read (removed or replaced
// since it was observed, or not readable) is a failure, never an empty folder.
// The entries read and the names returned are bounded per call (budget).
const GENERATED_SCAN_LIMIT = 16384;
const GENERATED_ALIAS_LIMIT = 16;
function generatedExisting(resolvedDir, generated, budget) {
  const escape = text => text.normalize('NFC').replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&');
  const count = generated.max === null ? `{${generated.min},}` : `{${generated.min}}`;
  const name = new RegExp(`^${escape(generated.prefix)}[${escape(generated.chars)}]${count}${escape(generated.suffix)}$`, 'i');
  let entries;
  try { entries = fs.readdirSync(resolvedDir, { withFileTypes: true }); } catch (_) { return { failure: denied('GATE_TARGET_UNRESOLVED', 'observation', null, true) }; }
  budget.entries += entries.length;
  if (budget.entries > GENERATED_SCAN_LIMIT) return { deny: INDEX_LIMIT_DENY };
  const names = [];
  for (const entry of entries) {
    if (entry.isDirectory() || !name.test(entry.name.normalize('NFC'))) continue;
    if (entry.isFile()) {
      let stat;
      try { stat = fs.lstatSync(path.join(resolvedDir, entry.name)); } catch (_) { stat = null; }
      if (stat && stat.isFile() && stat.nlink === 1) continue;
    }
    names.push(entry.name);
    budget.names += 1;
    if (budget.names > GENERATED_ALIAS_LIMIT) return { deny: INDEX_LIMIT_DENY };
  }
  return { names };
}
function collectObservations(instance, profile, observe) {
  const root = observe({ kind: 'project-root', path: instance.rootPath, root: instance.rootPath });
  if (!sameIdentity(instance.root, root)) return { failure: integrityFailure(root.reasonCode || 'GATE_ROOT_INVALID'), targets: [] };
  for (const grant of instance.externalGrants) {
    const fresh = observe({ kind: 'grant-root', path: grant.path, root: instance.root.resolved });
    if (!sameIdentity(grant.rootFact, fresh)) return { failure: integrityFailure(fresh.reasonCode || 'GATE_GRANT_CHANGED'), targets: [] };
  }
  const targets = [], pending = [...profile.paths, ...profile.transfers.map(transfer => ({ transfer }))], generatedBudget = { entries: 0, names: 0 };
  const checkedRoots = new Set(), xargsWalked = new Set(), subtreeDecisions = new WeakMap();
  // What git grep run in a folder reads in its default mode (gitSearch), once
  // per folder; { from: null } when that is no folder (git then fails, and the
  // folders named are walked all the same).
  const searches = new Map(), movedSearches = new Set();
  const gitSearchIn = spelling => {
    if (!searches.has(spelling)) {
      const base = typeof spelling === 'string' ? observe({ kind: 'target', path: spelling, root: instance.root.resolved }) : null;
      searches.set(spelling, base && base.ok && base.leafExists && base.entryType === 'directory' ? { ...gitSearch(base.resolved), base: base.resolved } : { from: null });
    }
    return searches.get(spelling);
  };
  for (let index = 0; index < pending.length; index += 1) {
    let target = pending.at(index);
    if (target.transfer) {
      const transfer = target.transfer;
      const source = targets.find(item => item.mode === 'read' && item.path === transfer.source);
      const destination = targets.find(item => item.mode === 'write' && item.path === transfer.destination);
      if (!source || !destination) return { failure: denied('GATE_TARGET_UNRESOLVED', 'observation', null, true), targets };
      // The copy is named by the source as written, in the spelling the
      // filesystem opens (a decomposed name stays decomposed).
      const native = decodeInputStringEx(source.path);
      const spelling = native.ok ? native.value : source.observation.normalized;
      if (spelling.endsWith('/') || ['.', '..'].includes(path.basename(spelling))) {
        profile.failure = denied('BASH_UNSUPPORTED_SYNTAX', 'bash');
        continue;
      }
      const base = path.basename(spelling);
      const resolved = !transfer.noTargetDirectory && destination.observation.entryType === 'directory'
        ? path.join(destination.observation.resolved, base) : destination.observation.resolved;
      let namesDeny = null, hardNamesDeny = null, links = false;
      if (source.observation.entryType === 'directory') {
        const named = transferNamesDeny(instance, source.observation, resolved, observe);
        if (named.failure) return { failure: named.failure, targets };
        namesDeny = named.deny; hardNamesDeny = named.hardDeny; links = named.links;
      }
      // A destination reached through a symbolic link (ln -n, mv -T) may replace that link itself.
      const transferred = { from: source.observation.resolved, created: createdName(transfer, source.observation, links),
        names: destination.observation.viaSymlink ? [destination.observation.resolved] : [] };
      target = { path: resolved, mode: 'write', subtree: false, namesDeny, hardNamesDeny, segment: transfer.segment, destination: true, transferred,
        nameOnly: ['mv', 'ln'].includes(transfer.command) || Boolean(transfer.hardlink) || Boolean(transfer.symbolic),
        refuseExistingSubtree: transfer.command === 'cp' && transfer.recursive && source.observation.entryType === 'directory' };
    }
    if (target.lexical) { targets.push({ ...target, observation: null }); continue; }
    const observation = observe({ kind: 'target', path: target.path, root: instance.root.resolved });
    // A generated-output folder that cannot be observed is not read by spelling: its names are unknown.
    if (!observation.ok && target.denyOnly && !target.generated && observation.reasonCode === 'GATE_TARGET_UNRESOLVED') { targets.push({ ...target, lexical: true, observation: null }); continue; }
    if (!observation.ok) return { failure: denied(observation.reasonCode, 'observation', null, true), targets };
    if (target.bracket && !bracketNamesExisting(target.path, observation, instance, observe)) profile.failure = denied('BASH_UNSUPPORTED_SYNTAX', 'bash');
    // Win32 may collapse '..' before following a link while Bash follows
    // the link first. Never authorize one file and dispatch to the other.
    if (process.platform === 'win32' && observation.viaSymlink && observation.normalized.split('/').includes('..')) {
      const lexical = path.resolve(instance.root.resolved, observation.normalized);
      const alternate = observe({ kind: 'target', path: lexical, root: instance.root.resolved });
      if (!sameIdentity(observation, alternate)) {
        const code = !observation.contained || !alternate.contained ? 'PATH_OUTSIDE_SCOPE' : 'GATE_TARGET_CHANGED';
        return { failure: denied(code, 'observation', null, true), targets };
      }
    }
    if (target.refuseExistingSubtree && observation.leafExists && observation.entryType === 'directory')
      profile.failure = denied('BASH_DESTINATION_SUBTREE_UNPROVEN', 'bash');
    if (target.expected && !sameIdentity(target.expected, observation))
      return { failure: denied('GATE_TARGET_CHANGED', 'observation', null, true), targets };
    for (const grant of instance.externalGrants) {
      if (isContainedIn(observation.resolved, grant.rootFact.resolved)) {
        const fresh = observe({ kind: 'target', path: observation.resolved, root: grant.rootFact.resolved });
        if (!sameIdentity(observation, fresh) || !fresh.contained) return { failure: denied(fresh.reasonCode || 'GATE_TARGET_CHANGED', 'observation', null, true), targets };
      }
    }
    // A bound agent-state root holding the target, as resolved or as spelled, is
    // observed again, once per call: removed, replaced, relinked, re-owned or
    // newly group/other-writable fails.
    const spelled = path.isAbsolute(observation.normalized) ? path.normalize(observation.normalized) : observation.resolved;
    for (const item of new Set([...rootsHolding(instance.agentState, observation.resolved), ...rootsHolding(instance.agentState, spelled)])) {
      if (checkedRoots.has(item)) continue;
      checkedRoots.add(item);
      if (rootChanged(item, observe)) return { failure: integrityFailure('GATE_GRANT_CHANGED'), targets };
    }
    // git grep reads from where git's search for a repository, from the folder
    // it runs in (gitBase), leaves it. In its default mode, where git uses a
    // repository, it reads the files it tracks, which the gate does not see,
    // so nothing is walked; elsewhere, and with --no-index, it searches the
    // folder named, which is walked, unless git moved to a repository it
    // refused above that folder: it then searches the folder holding that
    // repository, which is walked once instead, whether or not the folder
    // named exists. A git-grep subtree without gitBase is walked.
    let subtree = target.subtree;
    if (subtree && subtree.profile === 'git-grep' && (subtree.index === true || subtree.gitBase !== undefined)) {
      const search = gitSearchIn(subtree.gitBase);
      const moved = typeof search.from === 'string' && search.from !== search.base;
      subtree = { ...subtree, index: moved || (subtree.index === true && search.index === true) };
      if (moved && !movedSearches.has(`${search.from}\0${subtree.excludes === true}`)) {
        movedSearches.add(`${search.from}\0${subtree.excludes === true}`);
        pending.push({ path: search.from, mode: 'read', segment: target.segment,
          subtree: { path: search.from, klass: 'content', profile: 'git-grep', index: false, excludes: subtree.excludes === true } });
      }
    }
    let subtreeDecision = null;
    if (subtree && observation.leafExists && observation.entryType === 'directory' && (!target.subtreeViaLink || observation.viaSymlink)) {
      const checked = subtreeCheck(instance, subtree, observation, observe, subtreeDecisions);
      if (checked.failure) return { failure: checked.failure, targets };
      subtreeDecision = checked.decision;
      // A link the reader reaches is read through like a named operand, and a
      // linked folder is walked whole, its names never printed by find; once
      // per folder, form and whether the root spelling is printed, so two
      // spellings of one folder are read alike in either order.
      const all = Boolean(target.subtree.xargs) && [path.basename(target.path), path.basename(observation.resolved)]
        .some(name => xargsPrinted(target.subtree.xargs.select, name, 'dir'));
      const walkedKey = target.subtree.xargs ? `${observation.resolved}\n${JSON.stringify(target.subtree.xargs)}\n${all}` : null;
      if (walkedKey !== null && !xargsWalked.has(walkedKey)) {
        xargsWalked.add(walkedKey);
        const reads = xargsNames(target.subtree.xargs, checked.walked, all);
        const linked = { ...target.subtree, xargs: { split: false, select: null } };
        if (!reads) profile.failure = denied('BASH_INDIRECTION', 'bash');
        else for (const rel of reads) pending.push({ path: path.join(target.path, rel), mode: 'read', subtree: linked, segment: target.segment });
      }
    }
    // Each names check is also run over the hard rules alone (hardNamesDeny),
    // for the hard pass; namesDeny keeps today's order over every rule.
    const hardRules = hardRulesOf(instance.rules);
    const extraction = rules => extractionDeny(observation.resolved, instance.root.resolved, rules, instance.externalGrants, contextRoots(instance.agentState, observation.resolved));
    const generated = rules => generatedNamesDeny(observation.resolved, target.generated, instance.root.resolved, rules, instance.externalGrants,
      contextRoots(instance.agentState, observation.resolved));
    let namesDeny = target.extractInto ? extraction(instance.rules) : target.namesDeny;
    const hardNamesDeny = target.extractInto ? extraction(hardRules) : target.generated ? generated(hardRules) : target.hardNamesDeny || null;
    if (target.generated) {
      namesDeny = generated(instance.rules) ||
        generatedAllowDeny(observation.resolved, target.generated, instance.root.resolved, instance.rules, instance.externalGrants);
      if (!namesDeny && observation.leafExists && observation.entryType === 'directory') {
        const existing = generatedExisting(observation.resolved, target.generated, generatedBudget);
        if (existing.failure) return { failure: existing.failure, targets };
        namesDeny = existing.deny || null;
        for (const name of existing.names || []) pending.push({ path: path.join(target.path, name), mode: 'write', subtree: false, segment: target.segment });
      }
    }
    const agentState = instance.agentState ? admitAgentState(instance, target, observation, profile, observe) : null;
    if (agentState && agentState.failure) return { failure: agentState.failure, targets };
    targets.push({ ...target, observation, subtreeDecision, namesDeny, hardNamesDeny, agentState });
    // mkdir -p creates every missing parent, not just the final operand.
    // Re-observe each canonical parent under the same request budget and bind
    // its missing ancestor/suffix to the initial fact before checking policy.
    if (target.parents && !observation.leafExists) {
      for (let length = 1; length < observation.unresolvedSuffix.length; length += 1) {
        const unresolvedSuffix = observation.unresolvedSuffix.slice(0, length);
        const resolved = path.join(observation.existingAncestor.resolved, ...unresolvedSuffix);
        pending.push({ path: resolved, mode: 'write', subtree: false, segment: target.segment,
          expected: { ...observation, resolved, unresolvedSuffix } });
      }
    }
  }
  return { failure: null, targets };
}
// The gate observes every name before the command runs. A name that another
// part of the same command links, copies or moves (createdName) does not exist
// yet, or is about to change, so its observation says nothing about what a
// write through it reaches: a write into it or below it is denied. Removing
// that name, or renaming it or linking over it, is decided as before; at a name
// the gate cannot see through (a symbolic link) only removing or renaming it
// is. A transfer from such a name leaves one the gate cannot see through
// either. Parts of a pipeline run at the same time, so the order of the parts
// does not matter, and names are compared without case and in NFC (a name
// another part links may be spelled decomposed and opened precomposed).
function nameKey(name) { return name.normalize('NFC').toLowerCase(); }
function createdInCall(targets) {
  const moves = targets.filter(target => target.transferred && target.observation).map(target => ({ segment: target.segment,
    from: nameKey(target.transferred.from), created: target.transferred.created,
    names: [...new Set([target.path, target.observation.resolved, ...target.transferred.names].map(nameKey))] }));
  const reaches = (value, names) => names.some(name => value === name || isContainedIn(value, name));
  for (let changed = true; changed;) {
    changed = false;
    for (const move of moves) {
      if (move.created === UNSEEN_NAME || !moves.some(other => other.created && other.segment !== move.segment && reaches(move.from, other.names))) continue;
      move.created = UNSEEN_NAME; changed = true;
    }
  }
  return moves.filter(move => move.created);
}
function linkedInCall(target, created) {
  if (target.mode !== 'write' || !target.observation) return null;
  const reached = nameKey(target.observation.resolved);
  for (const name of created) {
    if (name.segment === target.segment) continue;
    for (const at of name.names) {
      const below = reached !== at && isContainedIn(reached, at);
      if (reached !== at && !below) continue;
      const through = below || target.destination || /\/\.?$/.test(target.path);
      if (!target.nameOnly || (name.created.through && through)) return name.created.deny;
    }
  }
  return null;
}
// Whether a call can send data off the machine, for the pii family's egress action: WebFetch and
// WebSearch; a shell command whose parsed segments include a network command (curl, wget, ssh,
// scp, rsync, nc, gh, cloud CLIs, git push/fetch/pull/clone/remote, and for this question also git
// ls-remote/send-email/request-pull, submodule add/update, archive --remote and the mail clients:
// bash.js offMachine); MCP tools and every tool not
// listed below. The file tools and Claude Code's own local tools (subagents, todos, plans,
// questions to the user, skills, LSP, worktrees, background shells) keep their input on the
// machine. A command Secvelope cannot see into (an interpreter or script) is not counted as sending
// data: like the subprocess advisory, it is recorded, not blocked. A command that could not be
// parsed is refused by its own parse rule below in every case (profile.failure, the same or a
// harder refusal), so it is not counted here and keeps that recoverable reason.
const LOCAL_TOOLS = new Set(['Task', 'Agent', 'TodoWrite', 'TodoRead', 'LS', 'NotebookRead', 'AskUserQuestion', 'EnterPlanMode', 'ExitPlanMode', 'Skill', 'ToolSearch', 'LSP',
  'EnterWorktree', 'ExitWorktree', 'BashOutput', 'KillShell', 'KillBash', 'SlashCommand', 'TaskCreate', 'TaskUpdate', 'TaskGet', 'TaskList', 'TaskOutput', 'TaskStop']);
function guardrailEgress(call, profile) {
  if (profile.kind === 'api' || profile.kind === 'readonly') return true;
  if (profile.kind === 'file') return false;
  if (profile.kind === 'bash') return Boolean(profile.analysis && profile.analysis.ok) && profile.analysis.segments.some(segment => segment.egress || segment.offMachine);
  return !LOCAL_TOOLS.has(call.toolName);
}
// The login destinations in a parsed shell command (bash.js networkDestinations), which the pii
// family does not read as personal data (guardrails.js destinationRanges).
function guardrailDestinations(profile) {
  if (profile.kind !== 'bash' || !profile.analysis || !profile.analysis.ok) return [];
  return profile.analysis.segments.flatMap(segment => segment.destinations || []);
}
// A content-guardrail advisory recorded next to another advisory: the other one names the call
// (its rule and pointer), and the guardrail code follows it in reasonCodes.
function withAdvisory(result, guard) {
  if (!guard) return result;
  if (!result) return guard;
  return { ...result, alsoCodes: [...(result.alsoCodes || []), guard.reasonCode] };
}
// admitted collects the agent-state rule of each target the profile alone allowed.
function evaluatePolicy(instance, call, profile, targets, fact, admitted = []) {
  const { policy, rules } = instance;
  const layer = runLayers(instance.layers, fact);
  if (layer) return { ...layer, policyPointer: null };
  let guardAdvisory = null;
  const guardActions = policy.contentGuardrails ? guardrailActions(policy.contentGuardrails) : null;
  if (guardActions && !guardActions.original) {
    // The per-family form: integrity failures stay hard in every mode.
    let outcome;
    try { outcome = decideGuardrails(evaluateGuardrails(call.toolInput, policy.contentGuardrails, { toolName: call.toolName, destinations: guardrailDestinations(profile) }), policy.contentGuardrails, guardrailEgress(call, profile)); }
    catch (_) { return denied('GUARDRAIL_UNAVAILABLE', 'guardrails', '/contentGuardrails', true); }
    if (!outcome || !['allow', 'deny', 'advisory'].includes(outcome.decision)) return denied('GUARDRAIL_UNAVAILABLE', 'guardrails', '/contentGuardrails', true);
    if (outcome.decision === 'deny') return denied(outcome.reasonCode, 'guardrails', '/contentGuardrails', outcome.hard === true);
    if (outcome.decision === 'advisory') guardAdvisory = denied(outcome.reasonCode, 'guardrails', '/contentGuardrails', false, true);
  } else if (policy.contentGuardrails) {
    let guard;
    try { guard = evaluateGuardrails(call.toolInput, policy.contentGuardrails); }
    catch (_) { return denied('GUARDRAIL_UNAVAILABLE', 'guardrails', '/contentGuardrails', true); }
    if (!guard || guard.active !== true || typeof guard.limitExceeded !== 'boolean' || (!guard.limitExceeded && typeof guard.blocked !== 'boolean'))
      return denied('GUARDRAIL_UNAVAILABLE', 'guardrails', '/contentGuardrails', true);
    if (guard.limitExceeded) return denied('GUARDRAIL_LIMIT_EXCEEDED', 'guardrails', '/contentGuardrails', true);
    if (guard.blocked) return denied(guard.injectionDetected ? 'GUARDRAIL_INJECTION' : guard.piiDetected ? 'GUARDRAIL_PII' : 'GUARDRAIL_CONTENT_UNSAFE', 'guardrails', '/contentGuardrails');
  }
  const identity = identityDeny(policy.identity, policy.agentId, instance.environment);
  if (identity) return denied(identity, 'identity', identity === 'IDENTITY_ENVIRONMENT_SCOPE' ? '/identity/environmentScope' : '/identity');
  const analysis = profile.analysis && profile.analysis.ok ? profile.analysis : null;
  const effects = analysis ? { write: analysis.segments.some(segment => segment.write || segment.writes.length || (segment.writeSubtrees || []).length),
    egress: analysis.segments.some(segment => segment.egress), interpreter: analysis.segments.some(segment => segment.interpreter),
    privilege: analysis.segments.some(segment => segment.privilege), production: analysis.segments.some(segment => segment.production),
    sqlDestructive: analysis.segments.some(segment => segment.sqlDestructive) } : null;
  const authority = authorityDeny(policy.identity.authorityLevel, call.toolName, effects, instance.environment);
  if (authority) return denied(authority, 'identity', '/identity/authorityLevel');
  const classification = classificationDeny(policy.identity.dataClassification, targets.flatMap(target => target.observation ? [target.path, target.observation.resolved] : [target.path]));
  if (classification) return denied(classification, 'identity', '/identity/dataClassification');
  const toolDeny = firstCommandRule(rules.get('toolDeny'), [call.toolName], { deny: true });
  if (toolDeny) return patternDenied(toolDeny, 'TOOL_DENY', 'policy');
  if (profile.failure) return profile.failure;
  const commandDeny = bashCommandDeny(rules, call, profile);
  if (commandDeny) return commandDeny;
  const envInspectDeny = bashEnvInspectDeny(profile);
  if (envInspectDeny) return envInspectDeny;
  const suffixDeny = bashSuffixIndirectionDeny(rules, call, profile);
  if (suffixDeny) return suffixDeny;
  if (profile.kind === 'bash') {
    const urls = analysis.segments.flatMap(segment => (segment.urls || []).flatMap(urlCandidates));
    const urlDeny = urls.length ? firstCommandRule(rules.get('apiDeny'), urls, { deny: true }) : null;
    if (urlDeny) return patternDenied(urlDeny, 'API_DENY', 'policy');
  }
  const created = createdInCall(targets);
  for (const target of targets) {
    if (target.lexical) {
      const lexical = evaluateLexicalDeny({ value: target.path, projectRoot: instance.root.resolved, rules, externalGrants: instance.externalGrants, mode: target.mode,
        entryType: target.codeLiteral ? 'directory' : 'missing', contextRoots: contextRootsOf(instance) });
      if (lexical) return lexical;
      continue;
    }
    const result = evaluateTargetAccess({ ...target, projectRoot: instance.root.resolved, rules, externalGrants: instance.externalGrants,
      requireExplicitAllow: policy.dataAccess.requireExplicitAllow, contextRoots: contextRootsOf(instance), admitted });
    if (result) return result;
    if (target.workdir && !isContainedIn(target.observation.resolved, instance.root.resolved)) return WORKDIR_OUTSIDE_SCOPE;
    if (target.namesDeny) return target.namesDeny;
    // A write into an existing file with other hard-linked names. Name-level
    // writes, deny-only operands and reads keep the decision above.
    if (target.mode === 'write' && !target.nameOnly && (!target.denyOnly || target.writesContent)) {
      const alias = hardLinkDeny(target.observation);
      if (alias) return alias;
    }
    const linked = linkedInCall(target, created);
    if (linked) return linked;
  }
  // Inline Python that reaches outside the closed import and member surface is
  // refused here, after the path and environment checks above, so a concrete
  // read, write or environment deny keeps its own reason and this layer only
  // catches what those do not.
  if (profile.kind === 'bash' && analysis.segments.some(segment => segment.closedViolation)) return denied('BASH_INDIRECTION', 'bash', null, true);
  // A git grep word that may name a revision (bash.js gitGrepForm) searches
  // history the gate cannot see. It is refused here, after the path checks
  // above, so a word that names a denied file keeps that reason.
  if (profile.kind === 'bash' && analysis.segments.some(segment => segment.gitRevisions)) return denied('BASH_UNSUPPORTED_SYNTAX', 'bash');
  let advisory = null;
  if (profile.kind === 'bash') {
    // The policy's own denies: the built-in self-protection entries every gate adds do not count.
    const hasDenies = ['readDeny', 'writeDeny', 'editDeny'].some(family => rules.get(family).some(rule => !rule.builtin));
    if (hasDenies && analysis.segments.some(segment => segment.opaque || segment.interpreter)) {
      if (policy.subprocessPolicy === 'deny') return denied('SUBPROCESS_DENY', 'bash', '/subprocessPolicy');
      advisory = denied('SUBPROCESS_AUDIT', 'bash', '/subprocessPolicy', false, true);
    }
    for (const segment of analysis.segments) {
      if (!firstCommandRule(rules.get('bashAllow'), [segment.normalizedText || segment.text])) return denied('BASH_NOT_ALLOWED', 'bash', '/toolActions/bash/allow');
    }
  }
  if (profile.kind === 'api') {
    const apiCfg = policy.toolActions && policy.toolActions.api ? policy.toolActions.api : {};
    const method = typeof call.toolInput.method === 'string' && call.toolInput.method.trim() ? call.toolInput.method.trim().toUpperCase() : 'GET';
    const urlStr = call.toolInput.url;
    const host = extractHost(urlStr);
    const methodCandidates = [`${method} ${urlStr}`, ...urlCandidates(urlStr)];
    const deny = firstCommandRule(rules.get('apiDeny'), methodCandidates, { deny: true });
    if (deny) return patternDenied(deny, 'API_DENY', 'policy');
    if (Array.isArray(apiCfg.deniedDomains) && host && apiCfg.deniedDomains.some(d => domainMatches(host, d))) {
      return denied('API_DENY', 'policy', '/toolActions/api/deniedDomains');
    }
    const allowedMethods = Array.isArray(apiCfg.allowedMethods) && apiCfg.allowedMethods.length ? apiCfg.allowedMethods : ['GET', 'HEAD'];
    const methodPrefixedAllow = rules.get('apiAllow').find(r => typeof r.pattern === 'string' && r.pattern.toUpperCase().startsWith(`${method} `) && firstCommandRule([r], [`${method} ${urlStr}`]));
    if (!allowedMethods.includes(method) && !methodPrefixedAllow) {
      return denied('API_METHOD_NOT_ALLOWED', 'policy', '/toolActions/api/allowedMethods');
    }
    if (Array.isArray(apiCfg.allowedDomains) && apiCfg.allowedDomains.length) {
      if (!host || !apiCfg.allowedDomains.some(d => domainMatches(host, d))) {
        return denied('API_NOT_ALLOWED', 'policy', '/toolActions/api/allowedDomains');
      }
    }
    const urlAllowed = Boolean(methodPrefixedAllow) || Boolean(firstCommandRule(rules.get('apiAllow'), [`${method} ${urlStr}`, urlStr]));
    if (!urlAllowed && !(Array.isArray(apiCfg.allowedDomains) && apiCfg.allowedDomains.length) &&
        (policy.dataAccess.requireExplicitAllow || rules.get('apiAllow').length)) {
      return denied('API_NOT_ALLOWED', 'policy', '/toolActions/api/allow');
    }
  }
  if (profile.kind === 'generic' && !firstCommandRule(rules.get('toolAllow'), [call.toolName])) {
    // The object form sets MCP tools (mcp__server__tool) and other tools apart.
    const kind = call.toolName.startsWith('mcp__') ? 'mcp' : 'other';
    const setting = typeof policy.unknownTools === 'string' ? policy.unknownTools : kind === 'mcp' ? policy.unknownTools.mcp : policy.unknownTools.other;
    const pointer = typeof policy.unknownTools === 'string' ? '/unknownTools' : `/unknownTools/${kind}`;
    if (setting !== 'audit') return denied('UNKNOWN_TOOL_DENY', 'policy', pointer);
    advisory = denied('UNKNOWN_TOOL_AUDIT', 'policy', pointer, false, true);
  }
  return withAdvisory(advisory, guardAdvisory);
}
// Self-protection, decided apart from the rest of the policy: a hard rule (a
// policy deny listed in its hard section, or a built-in entry) that matches
// any part of the call denies it in every mode, whichever rule the ordinary
// evaluation reached first. Only the hard rules are read here, against the
// tool name, the parsed commands and every target already observed; nothing
// new is observed.
function selfProtectionDeny(instance, call, profile, targets) {
  const hard = hardRulesOf(instance.rules), projectRoot = instance.root.resolved, externalGrants = instance.externalGrants;
  const tool = firstCommandRule(hard.get('toolDeny'), [call.toolName], { deny: true });
  if (tool) return patternDenied(tool, 'TOOL_DENY', 'policy');
  if (profile.kind === 'bash' && profile.analysis && profile.analysis.ok) {
    const command = bashCommandDeny(hard, call, profile, true);
    if (command) return command;
    const check = bashChecks(hard.get('hardChecks'), profile.analysis.segments);
    if (check) return { decision: 'deny', reasonCode: 'BASH_DENY', layer: 'bash', ruleId: check.ruleId, policyPointer: check.policyPointer, hard: true, selfProtection: true };
  }
  for (const target of targets) {
    const deny = target.observation
      ? evaluateTargetAccess({ observation: target.observation, projectRoot, rules: hard, externalGrants, mode: target.mode, denyOnly: true, fast: true,
        contextRoots: contextRootsOf(instance) })
      : evaluateLexicalDeny({ value: target.path, projectRoot, rules: hard, externalGrants, mode: target.mode, fast: true,
        entryType: target.codeLiteral ? 'directory' : 'missing', contextRoots: contextRootsOf(instance) });
    if (deny) return deny;
    // What a recursive operation, an extraction or a copied folder reaches,
    // over the hard rules alone (decideSubtree hardDeny, hardNamesDeny).
    for (const reached of [target.subtreeDecision && target.subtreeDecision.hardDeny, target.hardNamesDeny]) if (reached) return reached;
  }
  return null;
}
// Audit refusal projection. In audit, shadow and dry-run a call the gate could not check is
// recorded as a would-deny ("ran unchecked"), not refused: a parse or syntax
// refusal (BASH_PARSE_*, BASH_UNSUPPORTED_SYNTAX, loops included,
// BASH_INDIRECTION), an observation it could not make (GATE_TARGET_UNRESOLVED,
// GATE_TARGET_CHANGED, GATE_LIMIT_EXCEEDED, PATH_INDEX_LIMIT and the other
// isUnchecked codes), a bash.deny rule given for an unobservable target (its
// refusal code follows in reasonCodes), and an ordinary deny that was hard
// only because the call holds a loop. The original decision stays deny with
// its reason. It stays hard when it is self-protection, and the
// self-protection pass that follows still denies a call that touches it (a
// hard rule anywhere in the call, or TAMPER_UNCHECKED for a protected token in
// its text). Malformed input (GATE_INPUT_INVALID), a frozen policy and
// integrity failures (the project or a grant root changed, a content-guardrail
// integrity check) stay hard in every mode. Enforce is unchanged.
function recordedUnchecked(result) {
  if (!result || !result.hard || result.advisory || result.selfProtection || result.integrity) return result;
  if (!result.loopRefusal && !result.refusalCode && !isUnchecked(result.reasonCode)) return result;
  return { ...result, hard: false, unchecked: true };
}
function evaluateCall(instance, rawCall, evalOptions = {}) {
  const admitted = admitCall(rawCall);
  if (!admitted.ok) throw configError('GATE_INPUT_INVALID');
  const call = admitted.value;
  if (!isValidId(call.decisionId) || !isValidId(call.sessionId) || !isBoundedIdentityField(call.toolName) || !isValidTimestamp(call.occurredAt)) throw configError('GATE_INPUT_INVALID');
  freezeDeep(call);
  const observe = createBudget(instance.resolvePath);
  const profile = toolProfile(call.toolName, call.toolInput, instance.root.resolved);
  let result = instance.policy.mode === 'frozen' ? denied('POLICY_FROZEN', 'policy', '/mode', true) : null;
  let collected = { targets: [], failure: null };
  if (!result && profile.failure && profile.failure.hard) result = profile.failure;
  if (!result) {
    collected = collectObservations(instance, profile, observe);
    result = collected.failure;
    // A target that cannot be observed never allows. When a bash.deny rule
    // names the command, that rule is the reason given; the refusal stays hard
    // (outside enforce, unless it is an integrity failure, it is recorded as a
    // would-deny instead: recordedUnchecked), and it keeps the refusal's code.
    if (result && !profile.failure) {
      const commandDeny = bashCommandDeny(instance.rules, call, profile) || bashEnvInspectDeny(profile);
      if (commandDeny) result = { ...commandDeny, hard: true, ...(result.integrity ? { integrity: true } : { refusalCode: result.reasonCode }) };
    }
  }
  const observations = observe.facts();
  const inputDigest = sha256Hex(canonicalJSON({ version: 1, toolName: call.toolName, toolInput: call.toolInput, environment: instance.environment, observations }));
  const fact = freezeDeep({ version: 1, agentId: instance.policy.agentId, toolName: call.toolName, toolInput: call.toolInput,
    observations, inputDigest, occurredAt: call.occurredAt, policyDigest: instance.policyDigest, policyRevision: instance.policyRevision, environment: instance.environment });
  const profileRules = [];
  if (!result) result = evaluatePolicy(instance, call, profile, collected.targets, fact, profileRules);
  // A call holding a for loop was refused hard before loops were read, in
  // whichever command the refusal fell, so a refusal of it stays hard in every
  // mode with its own reason. The subprocess advisory is not a refusal, and
  // stays only when every command of the call has an effect bash.js proves
  // (loopAdmits): one that does not is refused hard as before, unless another
  // refusal already names the call.
  if (!result || result.advisory) {
    const argResult = evaluateArgumentRules(instance.policy, call, { approvalGranted: Boolean(evalOptions && evalOptions.approvalGranted) });
    if (argResult) result = argResult;
  }
  const loop = profile.kind === 'bash' && profile.analysis && profile.analysis.ok && profile.analysis.loop;
  if (loop && (!result || result.advisory) && profile.analysis.unproved !== undefined) result = denied('BASH_UNSUPPORTED_SYNTAX', 'bash', null, true);
  if (result && !result.hard && !result.advisory && loop) result = { ...result, hard: true, loopRefusal: true };
  // Outside enforce a call the gate could not check is recorded, not refused
  // (recordedUnchecked); self-protection below still decides it.
  const mode = instance.policy.mode;
  if (mode !== 'enforce' && mode !== 'frozen') result = recordedUnchecked(result);
  // Self-protection holds in every mode (a frozen policy already denies every
  // call). When the decision so far would not deny in this mode (an allow, an
  // advisory, or an ordinary would-deny in audit, shadow or dry-run), a hard
  // rule anywhere in the call decides it; failing that, a command Secvelope
  // refused (a parse or syntax refusal, or an observation it could not make)
  // whose text names Secvelope, the agent's hook or MCP settings or the
  // keychain is TAMPER_UNCHECKED, a hard deny. A refusal that already denies
  // (in enforce, or a hard one) keeps its own reason. Outside enforce a hard
  // deny is recorded on the self-protection layer; enforce keeps the layer
  // of the rule that denied, as before.
  if (mode !== 'frozen') {
    const holds = Boolean(result) && !result.advisory && (mode === 'enforce' || result.hard);
    const protectedDeny = holds ? null : selfProtectionDeny(instance, call, profile, collected.targets);
    if (protectedDeny) result = protectedDeny;
    else if (!holds && result && profile.kind === 'bash' && (isUnchecked(result.reasonCode) || result.unchecked) &&
      protectedToken(call.toolInput.command, [instance.rootPath, instance.root.resolved])) result = TAMPER_UNCHECKED;
    if (result && result.selfProtection && mode !== 'enforce') result = { ...result, layer: SELF_PROTECTION };
  }
  const originalDecision = !result ? 'allow' : (result.decision === 'approval-required' ? 'approval-required' : 'deny');
  const effectiveDecision = projectDecision(instance.policy.mode, originalDecision, result || {});
  // An allow the agent-state profile decided names its kind; a deny or an
  // advisory keeps its own rule and reason.
  const provenance = !result && profileRules.length ? { layer: 'file-tools', ruleId: provenanceRule(profileRules), policyPointer: AGENT_STATE_POINTER } : null;
  const source = result || provenance;
  const record = buildRecord({ decisionId: call.decisionId, sessionId: call.sessionId, agentId: instance.policy.agentId, toolName: call.toolName,
    originalDecision, effectiveDecision, mode: instance.policy.mode, layer: source ? source.layer : 'policy', ruleId: source ? source.ruleId : null,
    policyPointer: source ? source.policyPointer : null, policyRevision: instance.policyRevision, policyDigest: instance.policyDigest,
    inputDigest, occurredAt: call.occurredAt, reasonCodes: result ? [result.reasonCode, ...(result.advisory && result.alsoCodes ? result.alsoCodes : []),
      ...(result.unchecked && result.refusalCode ? [result.refusalCode] : [])] : [] });
  const reasonText = !result ? 'Allowed by policy.'
    : effectiveDecision === 'approval-required' ? (result.reason || 'Human approval required by policy.')
    : effectiveDecision === 'allow' ? 'Policy would deny; configured advisory mode permits this call.'
    : (result.reason || 'Denied by policy or required integrity checks.');
  return Object.freeze({ record, reason: reasonText });
}
module.exports = { createGate };
