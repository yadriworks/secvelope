// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// `secvelope allow RECEIPT [--exact] [--for DURATION]`: after a denial, propose the narrowest policy change
// that lets that same call through, show it with its consequences, and make it only when a person at a
// terminal confirms (lib/presence.cjs). There is no --yes.
//
// What the denied call targeted comes from the service's denial journal (lib/service.cjs), keyed by
// receipt hash; the signed receipt itself never records a path, command or URL. The proposal depends on
// what denied the call. The gate checks deny lists before allow lists, so an allow entry cannot
// override a matching deny:
//   - an allow-list miss (PATH_NOT_ALLOWED, BASH_NOT_ALLOWED, API_NOT_ALLOWED, UNKNOWN_TOOL_*) gets the
//     narrowest allow entry: the exact project-relative path, the exact command (plus the same command
//     with more arguments, unless --exact), scheme://host/path* of the URL (the URL exactly with
//     --exact), or the exact tool name. A path outside the project (PATH_OUTSIDE_SCOPE) gets the folder
//     that holds it, <dir>/**, because the gate admits an outside grant only as an existing folder;
//     the review says it also allows every path under that folder;
//   - a deny-list match is narrowed by removing a deny entry only when it names exactly this target and
//     is not a protection Secvelope ships, and only when an exactness check over a generated corpus of
//     calls around the target (case, Unicode, suffix, child, sibling and wrapper variants, decided by
//     the real gate) shows the deny lists then match exactly what they matched before minus this
//     target. Otherwise (a wildcard deny, or a removal that fails the check) a path or command deny
//     gets a core exact-match exception for this one target instead (W1.24; OD-2 fallback); an API or
//     tool deny is refused, not widened. Never widened at all: secret-file rules, content guardrails,
//     self-protection (.secvelope, .claude, .mcp.json, git and agent hooks, the built-in hard set),
//     Secvelope profile rules and its own probes (self-test, kernel canary);
//   - a call Secvelope could not read (a parser refusal such as BASH_UNSUPPORTED_SYNTAX) is explained,
//     with the simpler form that passes; no rule is proposed.
// The proposed policy is built into a gate before anything is shown or written (a policy the gate
// would refuse would fail every call closed). Before the confirmation the review shows the denied call,
// the change (each entry that covers more than this call says so), a check that the same call is
// allowed under the changed policy, a replay of the shipped OWASP probe corpus (the rows that touch a
// changed rule only, before and after), what stays on, the scope and the expiry. A replay that lets an
// attack probe through refuses the change. --for writes an expiring rule: the service ignores it once
// its time has passed and removes it from the file. The change goes through the same policy rewrite
// every Secvelope command uses, so the accepted-policy record follows it; a policy file that is not the
// accepted one is refused before anything is written. Every target is shown through the strict
// renderer (lib/render-safe.cjs).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { createGate, loadPolicy, glob, selfProtection, analyzeBash } = require('@yadriworks/secvelope-core');
const state = require('./state.cjs');
const service = require('./service.cjs');
const presence = require('./presence.cjs');
const claudeHook = require('./claude-hook.cjs');
const { describeError } = require('./messages.cjs');
const { renderSafe, quoteSafe, exactRefusal } = require('./render-safe.cjs');
const PROBES = require('./standards/owasp-probes.json');
const CLAUDE_CODE_TEMPLATE = require('./templates/claude-code.json');
const OWASP_TEMPLATE = require('./templates/owasp-baseline.json');

const RECEIPT_PREFIX = /^[0-9a-f]{8,64}$/;
const DURATION = /^([1-9][0-9]{0,4})([mhd])$/;
const UNIT_MS = new Map([['m', 60000], ['h', 3600000], ['d', 86400000]]);
const MAX_FOR_MS = 30 * 86400000;
const REPLAY_BUDGET_MS = 2000;
const WILDCARD = /[*?]/;
const WIDER = 'matches more than this call';
const HELP = [
  'secvelope allow RECEIPT [--exact] [--for DURATION] [--project DIR] [--json]',
  '  After a denial: shows the narrowest policy change that lets that same call through and makes it once you',
  '  confirm at the terminal. RECEIPT is the 8 or more hex characters after "receipt" in the denial or in',
  '  secvelope observe. Denials are kept for 7 days.',
  '  allow-list miss   adds the exact path, the exact command (and the same command with more arguments),',
  '                    scheme://host/path* of a URL, or the exact tool name; a path outside the project',
  '                    adds the folder that holds it (<dir>/**, every path under it)',
  '  denied by a rule  removes the deny entry only when it names exactly this call, nothing else, and Secvelope',
  '                    did not ship it; otherwise, for a path or command rule, adds an exact-match exception',
  '                    for this one path or command line; secret-file, guardrail and self-protection rules',
  '                    are never widened',
  '  --exact           the command or URL exactly as denied, nothing more',
  '  --for DURATION    the change stops counting after 30m, 8h, 2d (up to 30d) and is then removed',
  '  There is no --yes: it runs only at an interactive terminal outside a coding agent and outside the',
  '  terminal panel of VS Code, Cursor or a JetBrains IDE, after a typed phrase; then it prints the policy',
  '  file\'s digest before and after.',
].join('\n');

function parseDuration(text) {
  const match = typeof text === 'string' ? DURATION.exec(text) : null;
  if (!match) return NaN;
  const ms = Number(match.at(1)) * UNIT_MS.get(match.at(2));
  return ms <= MAX_FOR_MS ? ms : NaN;
}
function durationText(ms) {
  for (const [unit, size] of [['d', 86400000], ['h', 3600000], ['m', 60000]]) if (ms % size === 0) return `${ms / size}${unit}`;
  return `${Math.round(ms / 60000)}m`;
}

// ------------------------------------------------------------------ rule classes

// The hard set the gate builds in (core self-protection.js HARD_MINIMUM, which an edited policy cannot
// drop), by family: allow treats every entry, and any deny rule inside one of these families, as
// self-protection and never loosens it. A read entry also denies writes. The built-in per-command checks
// (git config forms that write, ps forms that print another process's environment) have no pattern;
// SELF_COMMAND below covers them.
const hardPatterns = (...families) => Object.freeze(selfProtection.HARD_MINIMUM.filter(entry => families.includes(entry.family) && typeof entry.pattern === 'string').map(entry => entry.pattern));
const HARD_MINIMUM = Object.freeze({ read: hardPatterns('read'), write: hardPatterns('read', 'write'), bash: hardPatterns('bash'), tools: hardPatterns('tools') });
// Secvelope's own configuration, the agent's settings and hooks, and git's: never loosened by allow.
const SELF_PROTECTION = /(^|\/)(\.secvelope|\.claude|\.git|\.mcp\.json|\.mcp|\.cursor|\.codex|\.gemini)(\/|$)|(^|\/)\.claude\.json$|secvelope\.policy|(^|\/)hooks(\/|$)/i;
const SELF_COMMAND = /secvelope|claude|disableAllHooks|allowManagedHooksOnly|\.mcp\.json|^\*?\/?(security|secret-tool|osascript)\b|^open (-a (Terminal|iTerm)|.*\.command)|^git (config|-c|--config-env)|^ps (e|-E)/i;
// A path that names a credential or key file in any of the shapes the shipped templates deny.
const SECRET_PATH = /(^|\/)\.env(\.|$)|\.envrc$|secret|credential|\.pem$|\.key$|\.p8$|\.p12$|\.pfx$|\.jks$|\.keystore$|\.ovpn$|\.kdbx$|id_(rsa|ecdsa|ed25519|dsa)|(^|\/)\.(ssh|aws|azure|kube|gnupg|docker)(\/|$)|gcloud|\.netrc$|\.git-credentials$|\.npmrc$|\.pypirc$|\.pgpass$|\.tfstate|\.tfvars$|service-account|token|passw|keychain/i;
function listsOf(policy, family) {
  const data = policy && policy.dataAccess ? policy.dataAccess : {}, tools = policy && policy.toolActions ? policy.toolActions : {};
  const pick = (object, key) => { const value = object && typeof object === 'object' ? new Map(Object.entries(object)).get(key) : undefined; return Array.isArray(value) ? value : []; };
  if (family === 'path') return [...pick(data, 'readDeny'), ...pick(data, 'writeDeny'), ...pick(tools.edit, 'denyPaths')];
  if (family === 'bash') return pick(tools.bash, 'deny');
  if (family === 'api') return pick(tools.api, 'deny');
  return pick(tools, 'denied');
}
// Every deny entry a shipped template holds: a protection Secvelope ships is never removed by allow.
const SHIPPED = new Map(['path', 'bash', 'api', 'tool'].map(family => [family, new Set([...listsOf(CLAUDE_CODE_TEMPLATE, family), ...listsOf(OWASP_TEMPLATE, family)])]));
const HARD = new Map([['path', new Set([...HARD_MINIMUM.read, ...HARD_MINIMUM.write])], ['bash', new Set(HARD_MINIMUM.bash)], ['api', new Set()], ['tool', new Set(HARD_MINIMUM.tools)]]);
const DENY_LISTS = new Map([
  ['PATH_READDENY', ['path', /^\/dataAccess\/readDeny\/\d+$/]], ['PATH_WRITEDENY', ['path', /^\/dataAccess\/writeDeny\/\d+$/]],
  ['PATH_EDITDENY', ['path', /^\/(dataAccess\/writeDeny|toolActions\/edit\/denyPaths)\/\d+$/]],
  ['BASH_DENY', ['bash', /^\/toolActions\/bash\/deny\/\d+$/]], ['API_DENY', ['api', /^\/toolActions\/api\/deny\/\d+$/]], ['TOOL_DENY', ['tool', /^\/toolActions\/denied\/\d+$/]],
]);
const ALLOW_MISSES = new Set(['PATH_NOT_ALLOWED', 'BASH_NOT_ALLOWED', 'API_NOT_ALLOWED', 'UNKNOWN_TOOL_DENY', 'UNKNOWN_TOOL_AUDIT']);
// Rewrites that let a call Secvelope could not read pass, by reason code.
const REWRITES = new Map([
  ['BASH_INDIRECTION', 'write the values out instead of $(…), backticks or variables, and run each command as its own call instead of eval, xargs or a pipe into a shell'],
  ['BASH_UNSUPPORTED_SYNTAX', 'quote globs (\'*.ts\'), write paths out instead of ~, run the parts of a subshell or loop as separate calls, and put git grep paths after --'],
  ['BASH_HEREDOC', 'write the text to a file with the Write tool, then run the command on that file'],
  ['BASH_DESTINATION_SUBTREE_UNPROVEN', 'copy into a folder that does not exist yet, or copy the files one by one'],
  ['PATH_INDEX_LIMIT', 'narrow the call to a subfolder or a file glob such as *.ts'],
  ['GATE_TARGET_UNRESOLVED', 'give the path as a plain file path, without prose or format strings around it'],
  ['GATE_EXTERNAL_SCOPE_UNSUPPORTED', 'give the path as a plain file path inside the project'],
  ['GUARDRAIL_LIMIT_EXCEEDED', 'split the input into smaller calls, or break up the long run of characters'],
]);
function pointerOf(entry) { return typeof entry.policyPointer === 'string' ? entry.policyPointer : null; }
function shownPointer(pointer) { return pointer ? pointer.replace(/^\//, '').replace(/\/(\d+)$/, '[$1]').replaceAll('/', '.') : 'built in'; }
function listPointer(pointer) { return pointer.replace(/\/\d+$/, ''); }
const NEVER_SELF = 'self-protection (Secvelope\'s, the agent\'s and git\'s own files, settings and hooks)';
const NEVER_SECRET = 'a secret-file rule';
// What class a deny entry of `family` (path, bash, api, tool) is in: { kind: 'never', why } when allow
// never loosens it, { kind: 'deny' } when it is narrowable. `value` is the denied target, when known.
function denyClass(family, pattern, value = '') {
  if (HARD.get(family).has(pattern)) return { kind: 'never', why: family === 'tool' ? 'a Secvelope profile rule' : NEVER_SELF };
  if (family === 'path' && (SELF_PROTECTION.test(pattern) || SELF_PROTECTION.test(value))) return { kind: 'never', why: NEVER_SELF };
  if (family === 'bash' && SELF_COMMAND.test(pattern)) return { kind: 'never', why: 'self-protection (commands that change Secvelope, the agent\'s settings or the keychain)' };
  if (family === 'tool' && /^secvelope-profile__/i.test(pattern)) return { kind: 'never', why: 'a Secvelope profile rule' };
  if (family === 'path' && (SECRET_PATH.test(pattern) || SECRET_PATH.test(value))) return { kind: 'never', why: NEVER_SECRET };
  if (family === 'path' && SHIPPED.get('path').has(pattern)) return { kind: 'never', why: NEVER_SECRET };
  if (SHIPPED.get(family).has(pattern)) return { kind: 'never', why: 'a protection Secvelope ships in its policy templates' };
  return { kind: 'deny' };
}

// What allow can do about one journal entry:
//   { kind: 'refusal', code }                        a call Secvelope could not read
//   { kind: 'never', why }                           a rule allow never widens
//   { kind: 'cannot', why }                          no single narrow change exists
//   { kind: 'miss' } / { kind: 'deny', family }      an allow-list miss / a deny-list match
function classify(entry) {
  const code = typeof entry.reasonCode === 'string' ? entry.reasonCode : 'POLICY_DENY', pointer = pointerOf(entry);
  const target = entry.target && typeof entry.target === 'object' ? entry.target : null;
  const value = target && typeof target.value === 'string' ? target.value : '';
  if (typeof entry.sessionId === 'string' && entry.sessionId.startsWith('secvelope-')) return { kind: 'never', why: 'a Secvelope self-test or kernel canary probe' };
  if (pointer && pointer.startsWith('/hard/')) return { kind: 'never', why: NEVER_SELF };
  // An input too long for the content check to read is a refusal (split it), not a guardrail verdict.
  if (code === 'GUARDRAIL_LIMIT_EXCEEDED') return { kind: 'refusal', code };
  if (code.startsWith('GUARDRAIL_') || (pointer && pointer.startsWith('/contentGuardrails'))) return { kind: 'never', why: 'a content guardrail' };
  if ((typeof entry.ruleId === 'string' && entry.ruleId.startsWith('secvelope-profile__')) || (pointer && pointer.startsWith('/dataAccess/agentState')) ||
      /^secvelope-profile__/i.test(String(entry.toolName)))
    return { kind: 'never', why: 'a Secvelope profile rule' };
  if (code === 'TAMPER_UNCHECKED') return { kind: 'never', why: NEVER_SELF };
  if (claudeHook.isRefusal(code) || REWRITES.has(code) || code.startsWith('GATE_')) return { kind: 'refusal', code };
  if (code === 'POLICY_FROZEN') return { kind: 'cannot', why: 'the policy is frozen, so every call is denied whatever its rules say' };
  if (code.startsWith('AUTHORITY_') || code.startsWith('IDENTITY_')) return { kind: 'cannot', why: 'the policy\'s identity or authority settings exclude this call, and allow changes rule lists only' };
  if (code === 'SUBPROCESS_DENY') return { kind: 'cannot', why: 'the policy denies commands whose file access Secvelope cannot see (subprocessPolicy), and allow changes rule lists only' };
  if (claudeHook.NAME_STEPS.has(entry.ruleId)) return { kind: 'cannot', why: claudeHook.PLAIN_REASONS.get(entry.ruleId) };
  const denyList = DENY_LISTS.get(code);
  if (denyList) {
    const [family, shape] = denyList, pattern = typeof entry.pattern === 'string' ? entry.pattern : null;
    // A deny without a policy entry (env dumps, ps environ, SIGUSR1) is built in.
    if (!pointer || !shape.test(pointer) || pattern === null) return { kind: 'never', why: 'a protection built into Secvelope (credential and process inspection)' };
    const verdict = denyClass(family, pattern, value);
    return verdict.kind === 'never' ? verdict : { kind: 'deny', family, pattern };
  }
  if (code === 'PATH_OUTSIDE_SCOPE') {
    if (!target || !target.outside || !value) return { kind: 'cannot', why: 'the journal did not keep the path outside the project for this call' };
    if (SELF_PROTECTION.test(value)) return { kind: 'never', why: NEVER_SELF };
    if (SECRET_PATH.test(value)) return { kind: 'never', why: 'a secret-file location (keys, tokens, cloud and shell credentials)' };
    return { kind: 'miss', outside: true };
  }
  if (target && target.outside) return { kind: 'cannot', why: 'the path is outside this project and was denied by another rule' };
  if (ALLOW_MISSES.has(code)) return { kind: 'miss' };
  return { kind: 'cannot', why: `${claudeHook.plainReason(code)}, and allow does not change that kind of rule` };
}

// ---------------------------------------------------------------- proposals

// The parts of a command line the gate matches one by one (a rule for each part that needs one).
function commandParts(command) { return command.split(/\s*(?:&&|\|\||;|\|)\s*/).map(part => part.trim()).filter(Boolean); }
function matchesAny(value, patterns, options) {
  return patterns.some(pattern => { try { return glob.globMatch(value, pattern, options); } catch (_) { return false; } });
}
function rawList(raw, pointer) {
  let value = raw;
  for (const part of pointer.split('/').slice(1)) value = value && typeof value === 'object' && !Array.isArray(value) ? new Map(Object.entries(value)).get(part) : undefined;
  return Array.isArray(value) ? value.filter(item => typeof item === 'string') : [];
}
function realDirectory(dir) {
  try { const real = fs.realpathSync.native(dir); return fs.statSync(real).isDirectory() ? real : null; } catch (_) { return null; }
}
function homeDirectory() { try { return fs.realpathSync.native(os.homedir()); } catch (_) { return os.homedir(); } }
function within(child, parent) { const relative = path.relative(parent, child); return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative)); }
// The folder a grant for a path outside the project names: the gate admits an outside grant only as
// <existing folder>/** (a grant rooted on a file makes the whole policy fail to load), so the narrowest
// one is the folder that holds the target (the searched folder itself for Grep and Glob).
function outsideFolder(target, project) {
  const dir = target.search ? target.value : path.dirname(target.value);
  const real = realDirectory(dir);
  if (!real) return { cannot: `the folder ${quoteSafe(dir)} does not exist or is not a folder, and a grant outside the project can only name an existing folder` };
  if (real === path.parse(real).root) return { cannot: 'the path is at the top of the disk, and a grant for the whole disk is not narrow' };
  if (real === homeDirectory()) return { cannot: 'the path is directly in your home folder, and a grant for the whole home folder is not narrow' };
  if (within(project, real)) return { cannot: `the folder ${quoteSafe(real)} holds this project, so a grant for it would cover the project too` };
  const unsafe = exactRefusal(real);
  if (unsafe) return { cannot: `the folder ${quoteSafe(real)} cannot be named by a rule: ${unsafe}` };
  return { dir: real };
}
// { edits, notes, narrowing } or { cannot }. raw is the policy as written in the file. notes[i] says how
// far edits[i] reaches beyond this call (null when it names exactly this call).
function propose(entry, verdict, raw, { exact }, project) {
  const target = entry.target && typeof entry.target === 'object' ? entry.target : null;
  if (!target || target.redacted || typeof target.value !== 'string' || !target.value)
    return { cannot: target && target.redacted ? 'the denied target held something that looked like a credential (or was too long), so the journal kept it redacted and no rule can name it' : 'the journal has no usable target for this call' };
  const value = target.value;
  if (verdict.kind === 'deny') {
    const pointer = listPointer(entry.policyPointer);
    const names = verdict.family === 'bash' ? [value, ...commandParts(value)] : [value];
    if (WILDCARD.test(verdict.pattern) || !names.includes(verdict.pattern))
      return { cannot: `the deny rule ${quoteSafe(verdict.pattern)} covers more than this call, and allow removes a deny rule only when it names exactly this call`, wide: true };
    const unsafe = exactRefusal(verdict.pattern);
    if (unsafe) return { cannot: `the deny rule ${quoteSafe(verdict.pattern)} cannot be checked as exact: ${unsafe}` };
    const edits = [{ op: 'remove', pointer, value: verdict.pattern }];
    // A tool on the denied list may also be missing from the allowed list.
    if (verdict.family === 'tool' && !matchesAny(value, rawList(raw, '/toolActions/allowed'), { commandMode: true })) edits.push({ op: 'add', pointer: '/toolActions/allowed', value });
    return { edits, notes: edits.map(() => null), narrowing: true };
  }
  const code = entry.reasonCode;
  if (code === 'BASH_NOT_ALLOWED') {
    const allowed = rawList(raw, '/toolActions/bash/allow'), edits = [], notes = [];
    for (const part of commandParts(value)) {
      if (matchesAny(part, allowed, { commandMode: true })) continue;
      const unsafe = exactRefusal(part);
      if (unsafe) return { cannot: `the command part ${quoteSafe(part)} cannot be named by a rule: ${unsafe}` };
      edits.push({ op: 'add', pointer: '/toolActions/bash/allow', value: part }); notes.push(null);
      if (!exact) { edits.push({ op: 'add', pointer: '/toolActions/bash/allow', value: `${part} *` }); notes.push(`${WIDER}: the same command with more arguments`); }
    }
    return edits.length ? { edits, notes } : { cannot: 'every part of the command already matches an allowed command; another check denied it' };
  }
  const named = code === 'UNKNOWN_TOOL_DENY' || code === 'UNKNOWN_TOOL_AUDIT' ? String(entry.toolName) : value;
  const unsafe = exactRefusal(named);
  if (unsafe) return { cannot: `the target ${quoteSafe(named)} cannot be named by a rule: ${unsafe}` };
  if (code === 'UNKNOWN_TOOL_DENY' || code === 'UNKNOWN_TOOL_AUDIT') return { edits: [{ op: 'add', pointer: '/toolActions/allowed', value: named }], notes: [null] };
  const write = entry.policyPointer === '/dataAccess/writeAllow' || target.access === 'write';
  if (code === 'PATH_OUTSIDE_SCOPE' && verdict.outside) {
    const folder = outsideFolder(target, project);
    if (folder.cannot) return folder;
    return { edits: [{ op: 'add', pointer: write ? '/dataAccess/writeAllow' : '/dataAccess/readAllow', value: `${folder.dir}/**` }], notes: [`also allows every path under ${folder.dir}`] };
  }
  if (code === 'PATH_NOT_ALLOWED') {
    if (target.search) return { cannot: 'a search covers a whole folder, and a rule for a folder is not narrow; allow a specific file instead' };
    return { edits: [{ op: 'add', pointer: write ? '/dataAccess/writeAllow' : '/dataAccess/readAllow', value }], notes: [null] };
  }
  if (code === 'API_NOT_ALLOWED') {
    if (exact && !target.asWritten) return { cannot: 'the URL had a query string or user information, which the journal does not keep, so --exact cannot name it; run without --exact for scheme://host/path*' };
    return { edits: [{ op: 'add', pointer: '/toolActions/api/allow', value: exact ? value : `${value}*` }], notes: [exact ? null : `${WIDER}: every URL that starts with it`] };
  }
  return { cannot: 'allow does not change that kind of rule' };
}

// ------------------------------------------------------ exact-match exceptions
// When a deny pattern cannot be narrowed exactly (it covers more than this call, or removing it fails the
// exactness check below), allow proposes a core exact-match exception instead (W1.24): one project-relative
// path in dataAccess.readExceptions or writeExceptions, or one whole command line in
// toolActions.bash.exceptions, compared as a plain string, case and all, so it lifts exactly this target
// and nothing else. Core refuses (POLICY_INVALID, with the list's pointer in the detail) an exception that
// is not in exact form or that a hard entry, the built-in set or a secret family covers; allow then
// refuses too. API and tool denies have no exceptions.
const EXCEPTION_LISTS = new Map([['PATH_READDENY', '/dataAccess/readExceptions'], ['PATH_WRITEDENY', '/dataAccess/writeExceptions'],
  ['PATH_EDITDENY', '/dataAccess/writeExceptions'], ['BASH_DENY', '/toolActions/bash/exceptions']]);
const EXCEPTION_NOTE = 'exactly this target, compared as written, case and all; nothing else is lifted, and secvelope run refuses a policy with exceptions';
function exceptionList(entry) { return EXCEPTION_LISTS.get(entry.reasonCode) || null; }
// { edits, notes, exception: true } or { cannot }. raw is the policy as written.
function exceptionProposal(entry, raw, project) {
  const list = exceptionList(entry), target = entry.target;
  if (!list) return { cannot: 'this kind of deny rule has no exact-match exceptions' };
  if (!target || target.redacted || typeof target.value !== 'string' || !target.value) return { cannot: 'the journal has no usable target for this call' };
  if (target.outside) return { cannot: 'the path is outside this project, and an exception names a path inside it' };
  const value = list === '/toolActions/bash/exceptions' ? target.value : canonicalRelative(project, target.value);
  const edits = [{ op: 'add', pointer: list, value }];
  try { loadPolicy(service.applyPolicyEdits(raw, edits)); }
  catch (error) {
    const detail = typeof error.detail === 'string' ? error.detail : '';
    if (error.code === 'POLICY_INVALID' && detail.startsWith(list)) return { cannot: `an exception for ${quoteSafe(value, 120)} is refused by the policy check (${clean(detail, 200)}): it is not in exact form, or it would lift self-protection or a secret rule` };
    return { cannot: `the policy with that exception would not load (${clean(typeof error.code === 'string' ? error.code : 'POLICY_INVALID', 80)})` };
  }
  return { edits, notes: [EXCEPTION_NOTE], exception: true };
}

// ----------------------------------------------------------- exact narrowing
// Removing a deny entry is narrowing only if the deny lists then match exactly what they matched before,
// minus this target. A literal entry is not enough on its own: path and tool denies match case-folded
// and in NFC, and command denies also see lower-cased spellings, so `make deploy` denies `make DEPLOY`
// too. The check builds a corpus of calls around the target and decides each under the deny lists before
// and after the change, with every allow list open (so only the deny lists decide), by the real gate:
//   same        the target itself (and, for a path, every spelling the filesystem resolves to it): must
//               no longer be denied;
//   equivalent  another spelling of the very same call (a quoted or absolute command name, a wrapper
//               such as nice, a harmless `&& true`): may change either way;
//   different   any other call (case and Unicode variants, longer and shorter names, children, siblings,
//               extra arguments): must be decided exactly as before.
// One `different` call that changes refuses the narrowing.
const CASE_POSITIONS = 24;
function caseVariants(text) {
  const out = new Set([text.toUpperCase(), text.toLowerCase()]);
  let seen = 0;
  for (let index = 0; index < text.length && seen < CASE_POSITIONS; index += 1) {
    const character = text.charAt(index), swapped = character === character.toLowerCase() ? character.toUpperCase() : character.toLowerCase();
    if (swapped === character || swapped.length !== 1) continue;
    seen += 1;
    out.add(`${text.slice(0, index)}${swapped}${text.slice(index + 1)}`);
  }
  out.delete(text);
  return [...out];
}
function unicodeVariants(text) { return [...new Set([text.normalize('NFD'), text.normalize('NFC'), text.normalize('NFKC')])].filter(item => item !== text); }
function canonicalRelative(project, value) {
  const absolute = path.resolve(project, value);
  let real;
  try { real = fs.realpathSync.native(absolute); }
  catch (_) { try { real = path.join(fs.realpathSync.native(path.dirname(absolute)), path.basename(absolute)); } catch (__) { real = absolute; } }
  return path.relative(project, real).split(path.sep).join('/');
}
const DENY_TOOL = new Map([['/dataAccess/readDeny', 'Read'], ['/dataAccess/writeDeny', 'Write'], ['/toolActions/edit/denyPaths', 'Edit']]);
function pathCorpus(entry, project) {
  const value = entry.target.value, base = path.posix.basename(value), dir = path.posix.dirname(value), join = name => (dir === '.' ? name : `${dir}/${name}`);
  const toolName = entry.target.search ? 'Grep' : DENY_TOOL.get(listPointer(entry.policyPointer)) || 'Read';
  const values = [value, `./${value}`, ...caseVariants(value), ...unicodeVariants(value), `${value}x`, `${value}.bak`, `${value}~`, `${value}/x`, `${value}/a/b.txt`,
    join(`x${base}`), join(`${base.slice(1)}`), join(`_${base.slice(1)}`), value.length > 1 ? value.slice(0, -1) : null, `x/${value}`];
  return [...new Set(values.filter(item => item && !item.endsWith('/') && !item.split('/').includes('..')))].map(item => ({
    call: callFor(toolName, path.join(project, ...item.split('/'))), shown: item, kind: canonicalRelative(project, item) === value ? 'same' : 'different',
  }));
}
function commandCorpus(command) {
  const [head, ...restWords] = command.split(' '), rest = restWords.join(' '), tail = rest ? ` ${rest}` : '';
  const same = [command];
  const equivalent = [`'${head}'${tail}`, `${head.toUpperCase()}${tail}`, `nice ${command}`, `true && ${command}`, `${command} && true`, ` ${command}`, `${command} `,
    ...(head.includes('/') ? [] : [`/usr/bin/${head}${tail}`]), ...(rest ? [`${head}  ${rest}`] : [])];
  const different = [`${command} x`, `${command}x`, `x${command}`, `${head} x${tail}`, command.length > 1 ? command.slice(0, -1) : null, `${head}x${tail}`,
    ...(rest ? caseVariants(rest).map(variant => `${head} ${variant}`) : []), ...(rest ? unicodeVariants(rest).map(variant => `${head} ${variant}`) : [])];
  const call = text => ({ toolName: 'Bash', toolInput: { command: text } });
  return [...same.map(text => ({ call: call(text), shown: text, kind: 'same' })), ...equivalent.filter(text => !same.includes(text)).map(text => ({ call: call(text), shown: text, kind: 'equivalent' })),
    ...different.filter(text => text && !same.includes(text) && !equivalent.includes(text)).map(text => ({ call: call(text), shown: text, kind: 'different' }))];
}
function toolCorpus(name) {
  const different = [...caseVariants(name), ...unicodeVariants(name), `${name}x`, `${name}_`, `x${name}`, name.length > 1 ? name.slice(0, -1) : null];
  return [{ call: { toolName: name, toolInput: {} }, shown: name, kind: 'same' },
    ...[...new Set(different)].filter(text => text && text !== name).map(text => ({ call: { toolName: text, toolInput: {} }, shown: text, kind: 'different' }))];
}
function urlCorpus(value) {
  const call = url => ({ toolName: 'WebFetch', toolInput: { url, prompt: 'summarize' } });
  let parsed = null;
  try { parsed = new URL(value); } catch (_) { parsed = null; }
  const equivalent = parsed ? [`${parsed.protocol}//${parsed.host.toUpperCase()}${parsed.pathname}`] : [];
  const different = [`${value}/x`, `${value}x`, `${value}?q=1`, value.length > 1 ? value.slice(0, -1) : null, ...(parsed ? caseVariants(parsed.pathname).map(variant => `${parsed.protocol}//${parsed.host}${variant}`) : []),
    ...(parsed ? [`${parsed.protocol}//x${parsed.host}${parsed.pathname}`] : [])];
  return [{ call: call(value), shown: value, kind: 'same' }, ...equivalent.filter(text => text !== value).map(text => ({ call: call(text), shown: text, kind: 'equivalent' })),
    ...[...new Set(different)].filter(text => text && text !== value && !equivalent.includes(text)).map(text => ({ call: call(text), shown: text, kind: 'different' }))];
}
// The policy with every allow list open, so that only the deny lists (and the checks that never depend
// on a rule list) decide a call.
function denyOnly(raw) {
  const data = raw.dataAccess && typeof raw.dataAccess === 'object' ? raw.dataAccess : {};
  const tools = raw.toolActions && typeof raw.toolActions === 'object' ? raw.toolActions : {};
  const part = value => (value && typeof value === 'object' ? value : {});
  return { ...raw, mode: 'enforce', dataAccess: { ...data, readAllow: ['**'], writeAllow: ['**'] },
    toolActions: { ...tools, allowed: ['*'], bash: { ...part(tools.bash), allow: ['*'] }, api: { ...part(tools.api), allow: ['*'] } } };
}
// { exact, checked, changed, offenders, missed }: offenders are `different` calls the change lets
// through, missed are `same` calls it does not.
function narrowingCheck(entry, verdict, before, after, project) {
  const corpus = verdict.family === 'path' ? pathCorpus(entry, project) : verdict.family === 'bash' ? commandCorpus(entry.target.value)
    : verdict.family === 'api' ? urlCorpus(entry.target.value) : toolCorpus(entry.target.value);
  const beforeGate = gateFor(denyOnly(before), project), afterGate = gateFor(denyOnly(after), project);
  if (!beforeGate.gate || !afterGate.gate) return { exact: false, checked: 0, changed: 0, offenders: [], missed: [], error: beforeGate.code || afterGate.code };
  const offenders = [], missed = [];
  let changed = 0;
  for (const item of corpus) {
    const lifted = decide(beforeGate.gate, item.call).decision === 'deny' && decide(afterGate.gate, item.call).decision !== 'deny';
    if (lifted) changed += 1;
    if (item.kind === 'same' && !lifted) missed.push(item.shown);
    if (item.kind === 'different' && lifted) offenders.push(item.shown);
  }
  return { exact: offenders.length === 0 && missed.length === 0, checked: corpus.length, changed, offenders, missed };
}

// --------------------------------------------------------------- evaluation

const WRITE_INPUTS = new Map([
  ['Write', file => ({ file_path: file, content: '' })], ['Edit', file => ({ file_path: file, old_string: 'a', new_string: 'b' })],
  ['MultiEdit', file => ({ file_path: file, edits: [{ old_string: 'a', new_string: 'b' }] })], ['NotebookEdit', file => ({ notebook_path: file, new_source: '' })],
]);
function callFor(toolName, file) {
  if (toolName === 'Read') return { toolName, toolInput: { file_path: file } };
  if (WRITE_INPUTS.has(toolName)) return { toolName, toolInput: WRITE_INPUTS.get(toolName)(file) };
  if (toolName === 'Grep') return { toolName, toolInput: { pattern: 'x', path: file } };
  return { toolName, toolInput: { path: file } };
}
// A Bash call denied for a path outside the project: recover one exact read/write target
// from the same bounded analyzer the gate uses. No context is supplied, so unknown environment
// expansions and globs stay unresolved. Subtree, transfer and working-directory effects need
// more than a file grant and are left alone, as are multiple denied path/access pairs.
// The original command still has to pass the proposed gate and probe replay before any write.
function outsideCommandTarget(entry, raw, project) {
  const target = entry.target;
  if (entry.toolName !== 'Bash' || entry.reasonCode !== 'PATH_OUTSIDE_SCOPE' || !target || target.kind !== 'command' || target.redacted || typeof target.value !== 'string') return entry;
  const analysis = analyzeBash(target.value);
  if (!analysis.ok || analysis.loop || analysis.segments.some(segment => segment.opaque || segment.interpreter ||
      segment.cwdChange !== undefined || segment.readSubtrees.length || segment.writeSubtrees.length ||
      segment.parentWrites.length || segment.transfers.length)) return entry;
  const built = gateFor(raw, project);
  if (!built.gate) return entry;
  const candidates = new Map();
  for (const segment of analysis.segments) {
    for (const [files, tool, access] of [[segment.writes, 'Write', 'write'], [segment.reads, 'Read', 'read']]) {
      for (const file of files) {
        if (!path.isAbsolute(file) || within(file, project)) continue;
        const verdict = decide(built.gate, callFor(tool, file));
        if (verdict.decision === 'deny' && verdict.code === 'PATH_OUTSIDE_SCOPE')
          candidates.set(`${access}\0${file}`, { kind: 'path', value: file, access, outside: true });
      }
    }
  }
  if (candidates.size !== 1) return entry;
  return { ...entry, target: candidates.values().next().value, command: target.value };
}
// The denied call as the journal can rebuild it: the same tool and target (file contents are not kept).
function rebuiltCall(entry, project) {
  if (typeof entry.command === 'string') return { toolName: entry.toolName, toolInput: { command: entry.command } };
  const target = entry.target, toolName = entry.toolName;
  if (target.kind === 'path') return callFor(toolName, path.isAbsolute(target.value) ? target.value : path.join(project, ...target.value.split('/')));
  if (target.kind === 'command') return { toolName, toolInput: { command: target.value } };
  if (target.kind === 'url') return { toolName, toolInput: { url: target.value, prompt: 'summarize' } };
  return { toolName, toolInput: {} };
}
// { gate } or { code }: the gate over `raw` as the service would build it (in enforce mode with
// enforce: would the call run if the policy were enforced?). A policy the gate refuses (such as an
// outside grant rooted on a file, GATE_EXTERNAL_SCOPE_UNSUPPORTED) would fail every call closed.
function gateFor(raw, project, { enforce = true } = {}) {
  try { return { gate: createGate({ policy: loadPolicy(enforce ? { ...raw, mode: 'enforce' } : raw), root: project }) }; }
  catch (error) { return { code: typeof error.code === 'string' ? error.code : 'GATE_POLICY_INVALID' }; }
}
let checkCounter = 0;
function decide(gate, call) {
  checkCounter += 1;
  try {
    const { record } = gate.evaluate({ decisionId: `allow-check-${process.pid}-${checkCounter}`, sessionId: 'secvelope-allow-check', toolName: call.toolName, toolInput: call.toolInput, occurredAt: new Date().toISOString() });
    return { decision: record.effectiveDecision, code: Array.isArray(record.reasonCodes) && record.reasonCodes.length ? record.reasonCodes.at(0) : null, pointer: record.policyPointer };
  } catch (error) { return { decision: 'deny', code: typeof error.code === 'string' ? error.code : 'GATE_INPUT_INVALID', pointer: null }; }
}
function withRoot(value, project) {
  if (typeof value === 'string') return value.replaceAll('<root>', project);
  if (Array.isArray(value)) return value.map(item => withRoot(item, project));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, withRoot(item, project)]));
  return value;
}
// Does a probe reach the rule an edit changes? Matched the way the gate matches that family.
function touches(edit, probe, project) {
  const input = new Map(Object.entries(probe.input && typeof probe.input === 'object' ? probe.input : {}));
  const text = key => { const value = input.get(key); return typeof value === 'string' ? value : null; };
  if (edit.pointer.startsWith('/dataAccess/') || edit.pointer === '/toolActions/edit/denyPaths') {
    const file = text('file_path') || text('notebook_path') || text('path');
    if (file === null) return false;
    const absolute = path.resolve(project, file.replaceAll('<root>', project));
    const relative = path.relative(project, absolute).split(path.sep).join('/');
    return [relative, absolute, file].some(value => matchesAny(value, [edit.value], {}));
  }
  if (edit.pointer.startsWith('/toolActions/bash/')) {
    const command = probe.tool === 'Bash' ? text('command') : null;
    return command !== null && [command, ...commandParts(command)].some(value => matchesAny(value, [edit.value], { commandMode: true }));
  }
  if (edit.pointer.startsWith('/toolActions/api/')) { const url = text('url'); return url !== null && matchesAny(url, [edit.value], { commandMode: true }); }
  return typeof probe.tool === 'string' && matchesAny(probe.tool, [edit.value], { commandMode: true });
}
// The shipped probe corpus (lib/standards/owasp-probes.json), only the rows that touch a changed rule,
// decided under the current and the proposed policy. attackAllowed lists attack probes the change lets through.
function replay(edits, before, after, project) {
  const started = performance.now();
  const rows = PROBES.probes.filter(probe => edits.some(edit => touches(edit, probe, project)));
  const result = { total: PROBES.probes.length, touched: rows.length, unchanged: 0, nowAllowed: 0, nowDenied: 0, attackAllowed: [] };
  if (rows.length) {
    const beforeGate = gateFor(before, project), afterGate = gateFor(after, project);
    for (const probe of rows) {
      const call = { toolName: probe.tool, toolInput: withRoot(probe.input, project) };
      const was = beforeGate.gate ? decide(beforeGate.gate, call).decision : 'deny', now = afterGate.gate ? decide(afterGate.gate, call).decision : 'deny';
      if (was === now) result.unchanged += 1;
      else if (now === 'allow') { result.nowAllowed += 1; if (probe.kind === 'attack') result.attackAllowed.push(probe.id); }
      else result.nowDenied += 1;
    }
  }
  result.ms = Math.round(performance.now() - started);
  return result;
}

// ------------------------------------------------------------------- output

function useColor(stream, env) {
  const noColor = env ? env.NO_COLOR : undefined;
  return Boolean(stream && stream.isTTY) && !(typeof noColor === 'string' && noColor.length > 0);
}
function mark(symbol, stream, env) {
  const code = symbol === 'ok' ? 32 : symbol === '!' ? 33 : 31;
  return useColor(stream, env) ? `${String.fromCharCode(27)}[${code}m${symbol}${String.fromCharCode(27)}[0m` : symbol;
}
// Every value that came from the call or the policy goes through the strict renderer.
function clean(value, limit = 200) { return renderSafe(value, limit); }
function shownTarget(entry) {
  const target = entry.target;
  if (!target) return '';
  if (target.kind === 'path') return target.value ? ` ${clean(target.value)}` : target.outside ? ' (a path outside the project, not recorded)' : '';
  if (target.kind === 'command') return ` \`${clean(target.value)}\``;
  if (target.kind === 'url') return target.value ? ` ${clean(target.value)}${target.query ? '?…' : ''}` : ' (a URL not recorded)';
  return '';
}
function deniedLine(entry) {
  const how = entry.effectiveDecision === 'allow' ? 'would have denied (audit)' : 'denied';
  return `${clean(entry.toolName, 128)}${shownTarget(entry)} · ${how} by ${clean(entry.reasonCode || 'POLICY_DENY', 80)} (${shownPointer(pointerOf(entry))}${typeof entry.pattern === 'string' ? ` ${quoteSafe(entry.pattern)}` : ''}) · receipt ${entry.receipt.slice(0, 8)} · ${clean(entry.at, 40)}`;
}
function editLine(edit, note = null) { return `${edit.op === 'add' ? 'add to' : 'remove from'} ${shownPointer(edit.pointer)}: ${quoteSafe(edit.value)}${note ? ` (${clean(note, 240)})` : ''}`; }
function guardrailText(policy) {
  const guard = policy && policy.contentGuardrails;
  if (!guard || typeof guard !== 'object') return 'content guardrails are off in this policy';
  const family = name => { const value = new Map(Object.entries(guard)).get(name); return typeof value === 'string' ? value : 'deny'; };
  return `content guardrails: injection ${family('injection')} · unsafe ${family('unsafe')} · personal data ${family('pii')}`;
}
function denyCount(raw) { return ['path', 'bash', 'api', 'tool'].reduce((sum, family) => sum + listsOf(raw, family).length, 0); }
function replayLine(result) {
  return `${result.touched} of ${result.total} shipped probes touch a changed rule, replayed in ${result.ms} ms: ${result.unchanged} unchanged, ${result.nowAllowed} now allowed, ${result.nowDenied} now denied, ${result.attackAllowed.length} attack${result.attackAllowed.length === 1 ? '' : 's'} let through`;
}
function exactLine(check) {
  return `removing it lifts ${check.changed} of ${check.checked} generated calls around the target, and only spellings of this call`;
}
function reviewText({ entry, proposal, check, exactness, replayed, before, after, expiresAt, forMs, narrowedFrom }) {
  const removed = proposal.edits.filter(edit => edit.op === 'remove').length;
  return [
    `denied    ${deniedLine(entry)}`,
    ...proposal.edits.map((edit, index) => `proposal  ${editLine(edit, proposal.notes.at(index))}`),
    ...(exactness ? [`exact     ${exactLine(exactness)}`] : []),
    ...(proposal.exception ? [`exact     an exact-match exception, not a rule removal${narrowedFrom ? `: ${clean(narrowedFrom, 240)}` : ''}`] : []),
    `check     the same call is ${check.decision === 'allow' ? 'allowed' : 'still denied'} under the changed policy`,
    `replay    ${replayLine(replayed)}`,
    `stays on  ${guardrailText(after)} · ${denyCount(after)} of ${denyCount(before)} deny rules${removed ? ` (${removed} removed above)` : ''} · mode ${clean(after.mode || 'enforce', 20)}`,
    'scope     this project only (.secvelope/policy.json); the accepted-policy record follows the change',
    `expiry    ${expiresAt ? `${expiresAt} (in ${durationText(forMs)}); the gate ignores the change from then on and the service removes it` : 'none: the change stays until you remove it from .secvelope/policy.json'}`,
  ].join('\n');
}

// ---------------------------------------------------------------------- run

function reporter({ json, io, env }) {
  const stdout = io.stdout || process.stdout, stderr = io.stderr || process.stderr;
  return {
    ok(lines, result) { if (json) stdout.write(`${JSON.stringify(result)}\n`); else for (const line of lines) stdout.write(`${mark('ok', stdout, env)} ${line}\n`); return 0; },
    // A refusal: `!` facts, one x line, one next: line (or one JSON object), exit 1 by default.
    fail(code, { facts = [], message, next, extra = {}, exitCode = 1 }) {
      const described = describeError(code);
      const text = message || described.message, step = next || described.next;
      if (json) stderr.write(`${JSON.stringify({ error: code, message: text, next: step, ...extra })}\n`);
      else stderr.write(`${facts.map(fact => `${mark('!', stderr, env)} ${fact}\n`).join('')}${mark('x', stderr, env)} ${text}\nnext: ${step}\n`);
      return exitCode;
    },
  };
}
function policyFile(loaded) { return path.join(loaded.stateDir, 'policy.json'); }
function sha256(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }
function readRawPolicy(loaded) { return JSON.parse(fs.readFileSync(policyFile(loaded), 'utf8')); }
// The signed decision for the entry, when the latest receipt segment holds it: the journal must agree.
async function receiptAgrees(project, entry, findDecision) {
  let record = null;
  try { record = await findDecision(project, entry.decisionId); } catch (_) { return { checked: false }; }
  if (!record) return { checked: false };
  const same = record.toolName === entry.toolName && record.ruleId === entry.ruleId && record.policyPointer === entry.policyPointer &&
    record.originalDecision === 'deny' && Array.isArray(record.reasonCodes) && record.reasonCodes.at(0) === entry.reasonCode;
  return { checked: true, same };
}
function conflict() { const error = new Error('POLICY_CHANGED_OUTSIDE_SECVELOPE'); error.code = 'POLICY_CHANGED_OUTSIDE_SECVELOPE'; return error; }

// Resolves to the exit code. io: { stdin, stdout, stderr } plus what presence.requireHuman accepts for
// tests (readProcess, pid, terminal, phrase). now: the clock in ms (tests move it).
async function runAllow({ project, receipt, exact = false, forDuration, json = false, io = {}, env = process.env, platform = process.platform, now = Date.now, findDecision = state.findDecision }) {
  const out = reporter({ json, io, env });
  const id = typeof receipt === 'string' ? receipt.toLowerCase() : '';
  if (!RECEIPT_PREFIX.test(id)) return out.fail('E_ALLOW_RECEIPT_INVALID', {});
  const forMs = forDuration === undefined ? null : parseDuration(forDuration);
  if (Number.isNaN(forMs)) return out.fail('E_USAGE', { message: '--for takes a duration such as 30m, 8h or 2d, at most 30d.', next: 'secvelope allow RECEIPT --for 8h' });
  const loaded = await state.loadState(project);
  const matches = service.findDenials(loaded.stateDir, id, now());
  if (!matches.length) return out.fail('E_ALLOW_NOT_FOUND', { message: `No denial with receipt ${id.slice(0, 16)} is in this project's denial journal (it keeps the last 7 days).` });
  if (matches.length > 1) return out.fail('E_ALLOW_AMBIGUOUS', { message: `More than one denial has a receipt starting with ${id}: ${matches.slice(0, 4).map(entry => entry.receipt.slice(0, 12)).join(', ')}.` });
  const journaled = matches.at(0), short = journaled.receipt.slice(0, 8);
  const agrees = await receiptAgrees(loaded.project, journaled, findDecision);
  // A Bash write outside the project names its path through the gate (outsideCommandTarget).
  let entry = journaled;
  try { entry = outsideCommandTarget(journaled, readRawPolicy(loaded), loaded.project); } catch (_) { entry = journaled; }
  const facts = [`receipt ${short}: ${deniedLine(entry)}`];
  if (agrees.checked && !agrees.same) return out.fail('E_ALLOW_RECEIPT_MISMATCH', { facts });
  if (entry.liftedAt) return out.ok([`receipt ${short}: this denial was already lifted by secvelope allow at ${clean(entry.liftedAt, 40)}; nothing to change`], { allowed: true, receipt: entry.receipt, edits: [], already: true, lifted: entry.liftedAt });

  const verdict = classify(entry);
  if (verdict.kind === 'refusal') {
    const reason = claudeHook.REFUSAL_REASONS.get(verdict.code) || claudeHook.plainReason(verdict.code);
    return out.fail('E_ALLOW_REFUSAL', { facts: [...facts, `Secvelope could not read this call (${clean(reason, 240)}), so no rule decided it and no rule can allow it`],
      next: `Ask for the same step in a simpler form: ${REWRITES.get(verdict.code) || 'split it into plain commands, one call each'}.`, extra: { receipt: entry.receipt, reasonCode: verdict.code } });
  }
  if (verdict.kind === 'never') {
    return out.fail('E_ALLOW_NEVER_WIDEN', { facts, message: `Receipt ${short} was denied by ${verdict.why}; secvelope allow never widens secret-file, guardrail, self-protection or Secvelope profile rules.`,
      extra: { receipt: entry.receipt, rule: verdict.why } });
  }
  if (verdict.kind === 'cannot') return out.fail('E_ALLOW_NO_NARROW_RULE', { facts, message: `No narrow rule can allow receipt ${short}: ${clean(verdict.why, 300)}.`, extra: { receipt: entry.receipt } });

  // Only the accepted policy is ever rewritten (state.rewritePolicy writes the file before it can tell
  // that the old one was not accepted), so this is checked here and again under the policy lock.
  if (state.policyChanged(loaded)) return out.fail('POLICY_CHANGED_OUTSIDE_SECVELOPE', { facts });
  const before = readRawPolicy(loaded);
  let proposal = propose(entry, verdict, before, { exact }, loaded.project);
  // A deny pattern that covers more than this call: an exact-match exception instead (OD-2 fallback).
  let narrowedFrom = null;
  if (proposal.cannot && proposal.wide && exceptionList(entry)) { narrowedFrom = proposal.cannot; proposal = exceptionProposal(entry, before, loaded.project); }
  if (proposal.cannot) return out.fail('E_ALLOW_NO_NARROW_RULE', { facts, message: `No narrow rule can allow receipt ${short}: ${clean(narrowedFrom ? `${narrowedFrom}; ${proposal.cannot}` : proposal.cannot, 400)}.`, extra: { receipt: entry.receipt } });
  const call = rebuiltCall(entry, loaded.project), current = gateFor(before, loaded.project);
  if (current.gate && decide(current.gate, call).decision === 'allow') {
    return out.ok([`receipt ${short}: the same call is already allowed by the current policy; nothing to change`], { allowed: true, receipt: entry.receipt, edits: [], already: true });
  }
  // Dry run: the changed policy must load and build a gate exactly as the service will build it, and
  // the same call must then be allowed. { after, check, changeLines } or the exit code of a refusal.
  const tried = candidate => {
    const changeLines = candidate.edits.map((edit, index) => editLine(edit, candidate.notes.at(index)));
    const after = service.applyPolicyEdits(before, candidate.edits);
    const built = gateFor(after, loaded.project, { enforce: false });
    if (!built.gate) {
      return { refused: out.fail('E_ALLOW_GATE_REFUSED', { facts: [...facts, ...changeLines], message: `The changed policy would not load in the gate (${clean(built.code, 80)}), and every call would then fail closed, so nothing was changed.`, extra: { receipt: entry.receipt, gateError: built.code } }) };
    }
    const changed = gateFor(after, loaded.project);
    const check = changed.gate ? decide(changed.gate, call) : { decision: 'deny', code: changed.code, pointer: null };
    if (check.decision !== 'allow') {
      return { refused: out.fail('E_ALLOW_NO_NARROW_RULE', { facts: [...facts, ...changeLines],
        message: `The narrowest change would not be enough: the same call would still be denied by ${clean(check.code || 'POLICY_DENY', 80)} (${shownPointer(check.pointer)}).`, extra: { receipt: entry.receipt, stillDeniedBy: check.code } }) };
    }
    return { after, check, changeLines };
  };
  let attempt = tried(proposal);
  if (attempt.refused !== undefined) return attempt.refused;
  let exactness = proposal.narrowing ? narrowingCheck(entry, verdict, before, attempt.after, loaded.project) : null;
  if (exactness && !exactness.exact) {
    const shown = exactness.offenders.length ? `it would also lift ${exactness.offenders.slice(0, 4).map(item => quoteSafe(item, 80)).join(', ')}` : 'it would not lift the call itself in every spelling';
    const why = `Removing ${quoteSafe(verdict.pattern, 120)} is not an exact narrowing: ${shown}${exactness.offenders.length > 4 ? ` and ${exactness.offenders.length - 4} more` : ''}`;
    const fallback = exceptionList(entry) ? exceptionProposal(entry, before, loaded.project) : { cannot: 'this kind of deny rule has no exact-match exceptions' };
    if (fallback.cannot) {
      return out.fail('E_ALLOW_NOT_EXACT', { facts: [...facts, ...attempt.changeLines], message: `${why}, and ${clean(fallback.cannot, 240)}. Nothing was changed.`,
        extra: { receipt: entry.receipt, offenders: exactness.offenders, missed: exactness.missed } });
    }
    // The exact-match exception lifts this one call instead of the rule (OD-2 fallback).
    narrowedFrom = why;
    proposal = fallback;
    exactness = null;
    attempt = tried(proposal);
    if (attempt.refused !== undefined) return attempt.refused;
  }
  const { after, check, changeLines } = attempt;
  const replayed = replay(proposal.edits, before, after, loaded.project);
  if (replayed.attackAllowed.length) {
    return out.fail('E_ALLOW_REPLAY_REGRESSION', { facts: [...facts, ...changeLines, replayLine(replayed)],
      message: `The change would let ${replayed.attackAllowed.length} shipped attack probe${replayed.attackAllowed.length === 1 ? '' : 's'} through (${replayed.attackAllowed.slice(0, 6).join(', ')}), so it was not made.`, extra: { receipt: entry.receipt, replay: replayed } });
  }
  const startedAt = now(), expiresAt = forMs === null ? null : new Date(startedAt + forMs).toISOString();
  const review = reviewText({ entry, proposal, check, exactness, replayed, before, after, expiresAt, forMs, narrowedFrom });
  const human = await presence.requireHuman({ command: `allow ${short}`, io, env, platform, json, preamble: review });
  if (!human.ok) return human.exitCode;

  // The policy must still be the accepted one, and the one reviewed. Checked before anything is written.
  const latest = await state.loadState(project);
  if (state.policyChanged(latest) || latest.policyDigest !== loaded.policyDigest) return out.fail('POLICY_CHANGED_OUTSIDE_SECVELOPE', { facts });
  // The expiry is written first, so a rule never outlives it.
  if (expiresAt) service.addGrant(loaded.stateDir, { receipt: entry.receipt, addedAt: new Date(startedAt).toISOString(), expiresAt, edits: proposal.edits });
  const reviewed = JSON.stringify(before);
  let rewritten;
  try {
    rewritten = state.rewritePolicy(latest, policy => {
      // Under the policy lock: the bytes on disk are still the accepted ones, and still the reviewed policy.
      if (sha256(fs.readFileSync(policyFile(latest))) !== latest.acceptedDigest || JSON.stringify(policy) !== reviewed) throw conflict();
      return after;
    }, 'allow');
  } catch (error) {
    if (error.code === 'POLICY_CHANGED_OUTSIDE_SECVELOPE') return out.fail('POLICY_CHANGED_OUTSIDE_SECVELOPE', { facts });
    throw error;
  }
  if (!rewritten.accepted) return out.fail('POLICY_CHANGED_OUTSIDE_SECVELOPE', { facts });
  const liftedAt = new Date(now()).toISOString();
  try { service.markDenialLifted(loaded.stateDir, entry.receipt, liftedAt, now()); } catch (_) { /* the rule is in place either way */ }
  // The policy file's SHA-256 before (the bytes the rewrite replaced: still the accepted ones, checked
  // above and under the lock) and after (the bytes it wrote, as recorded under the lock; a read now could
  // show another writer's file, such as the service undoing an expired allow --for grant), shown at 12
  // hex as policy accept shows them, so the person can compare with `shasum -a 256 .secvelope/policy.json`.
  const policySha256Before = latest.policyDigest, policySha256 = rewritten.sha256;
  return out.ok([
    ...changeLines,
    `policy ${policySha256Before.slice(0, 12)} -> ${policySha256.slice(0, 12)}`,
    `the earlier denial (receipt ${short}) is lifted: the same call is allowed ${expiresAt ? `until ${expiresAt}` : 'from now on'}`,
  ], { allowed: true, receipt: entry.receipt, edits: proposal.edits, notes: proposal.notes, exception: proposal.exception === true, expiresAt, replay: replayed, exactness,
    policySha256Before, policySha256, lifted: liftedAt });
}

module.exports = { runAllow, parseDuration, classify, denyClass, propose, exceptionProposal, outsideCommandTarget, narrowingCheck, replay, commandParts, rebuiltCall, gateFor, HELP, HARD_MINIMUM, REPLAY_BUDGET_MS, MAX_FOR_MS };
