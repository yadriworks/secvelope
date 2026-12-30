// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('./private-fs.cjs');
const { isSupportedNode, MIN_NODE_VERSION } = require('./version.cjs');
// The Claude Code side of Secvelope: `secvelope gate --agent claude` answers one PreToolUse hook call
// (with --event session-start, one SessionStart call; with --event stop, one Stop call that prints the
// session tally); `secvelope hook claude` installs and removes the three owned hook entries. The
// PreToolUse gate fails closed: any failure is a deny with exit 2. SessionStart and Stop never block.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const service = require('./service.cjs');
const state = require('./state.cjs');
const { redactErrorText } = require('./redact-error.cjs');
const { HOOK_MARKER } = require('./agent-hooks.cjs');
const standard = require('./standard.cjs');
const { policyDigest } = require('./policy-digest.cjs');
const { deniesText } = require('./human.cjs');
const decisionClass = require('./decision-class.cjs');
const { execFileSync, spawn } = require('node:child_process');
const { isDeepStrictEqual } = require('node:util');

// Every session id Secvelope itself writes, in one place: the self-tests and the relocation record.
// `secvelope test` (the gate probes), `secvelope init`'s own hook-answer probe (initSelfTest, run with
// session_id 'secvelope-init-self-test'), the three synthetic probes `state.initialize` writes once under
// 'secvelope-synthetic-self-test', and the record `secvelope relocate` appends under 'secvelope-relocate'.
// Any caller that lists, counts or "last observed" a live session must exclude all of these the same
// way, or one of them reads as a live agent session.
const SELF_TEST_SESSION_IDS = new Set(['secvelope-synthetic-self-test', 'secvelope-init-self-test', 'secvelope-relocate']);
const SELF_TEST_SESSION_PREFIX = 'secvelope-self-test-';
function isSelfTestSession(sessionId) {
  return typeof sessionId === 'string' && (SELF_TEST_SESSION_IDS.has(sessionId) || sessionId.startsWith(SELF_TEST_SESSION_PREFIX));
}

const HOOK_DEADLINE_MS = 10000;
const STDIN_LIMIT = 1048576;
const STDIN_DEADLINE_MS = 3000;
const CALL_LIMIT_BYTES = 262144;
const STRING_LIMIT_UNITS = 100000;
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SENTENCE_LIMIT = 600;

function failure(code, publicMessage, publicNext) {
  const error = new Error(publicMessage || code); error.code = code;
  if (publicMessage) error.publicMessage = publicMessage;
  if (publicNext) error.publicNext = publicNext;
  return error;
}

// ---------------------------------------------------------------- deny output

// Claude Code reads the JSON at any exit code; exit 2 blocks the call even if the JSON is refused.
function denyOutput(reason) {
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } };
}
function writeAll(fd, text) {
  const bytes = Buffer.from(text, 'utf8'); let offset = 0;
  while (offset < bytes.length) {
    try { offset += fs.writeSync(fd, bytes, offset); }
    catch (error) { if (error.code === 'EAGAIN') continue; return; }
  }
}
function finish(code, stdout, stderr) {
  if (stdout) writeAll(1, stdout);
  if (stderr) writeAll(2, stderr);
  process.exit(code);
}
function denyAndExit(reason) {
  finish(2, `${JSON.stringify(denyOutput(reason))}\n`, `${reason}\n`);
}

// ------------------------------------------------------------ plain reasons

const PLAIN_REASONS = new Map([
  ['PATH_INDEX_LIMIT', 'the call reaches more entries than Secvelope checks at once'],
  ['PATH_NOT_ALLOWED', 'the path is not covered by the policy'],
  ['PATH_OUTSIDE_SCOPE', 'the path is outside this project, and the policy only covers files inside it'],
  ['PATH_HARDLINK_ALIAS', 'the file has other hard-linked names, and Secvelope checks only the name it is given'],
  ['PATH_LINKED_IN_CALL', 'the command writes through a name that another part of it links or moves first, and Secvelope checks names before the command runs'],
  ['BASH_DENY', 'the command matches a denied pattern'],
  ['BASH_NOT_ALLOWED', 'the command is not in the policy\'s allowed commands'],
  ['BASH_INDIRECTION', 'the command uses $(…), backticks, variables, eval, xargs or a pipe into a shell'],
  ['BASH_UNSUPPORTED_SYNTAX', 'the command uses syntax Secvelope cannot check'],
  ['BASH_HEREDOC', 'here-documents (<<) are not supported'],
  ['BASH_DESTINATION_SUBTREE_UNPROVEN', 'a recursive copy into an existing folder cannot be checked'],
  ['SUBPROCESS_DENY', 'the policy denies commands whose file access Secvelope cannot see'],
  ['TOOL_DENY', 'the tool is on the denied list'],
  ['UNKNOWN_TOOL_DENY', 'the tool is not on the allowed list'],
  ['API_DENY', 'the URL matches a denied pattern'],
  ['API_NOT_ALLOWED', 'the URL is not covered by the policy'],
  ['API_METHOD_NOT_ALLOWED', 'the HTTP method is not allowed by the policy for that URL'],
  ['AUTHORITY_STANDARD', 'destructive commands need a human'],
  ['POLICY_FROZEN', 'the policy is frozen, so every call is denied'],
  ['GUARDRAIL_INJECTION', 'the input holds a listed prompt-injection phrasing'],
  ['GUARDRAIL_CONTENT_UNSAFE', 'the input holds a listed unsafe-content phrasing'],
  ['GUARDRAIL_PII', 'the input holds personal data or a credential-like value that the policy does not let this call carry'],
  ['GUARDRAIL_UNAVAILABLE', 'the content check failed to run, so the call could not be checked'],
]);
const PLAIN_PREFIXES = [
  ['AUTHORITY_', 'the policy\'s authority level does not allow this action'],
  ['IDENTITY_', 'the policy\'s identity settings exclude this call'],
  ['GUARDRAIL_', 'the content check flagged this call'],
  ['GATE_', 'Secvelope could not resolve a path in this call safely'],
];
const PLAIN_FALLBACK = 'the policy denied it';
// The gate refuses a WebFetch URL that is not plain http(s) with a host, or that carries user information.
const WEBFETCH_URL_REASON = 'the URL must be plain http or https with a host and no user information before it';
// Codes that mean "the command could not be checked", not "the policy forbids it".
const REFUSAL_REASONS = new Map([
  ['PATH_INDEX_LIMIT', 'the call reaches more entries than Secvelope checks at once; narrow it with a file glob such as *.ts through Grep\'s glob or rg -g, with --exclude-dir for grep -r, or to a subfolder'],
  ['BASH_INDIRECTION', 'it uses $(…), backticks, variables, eval, xargs or a pipe into a shell'],
  ['BASH_UNSUPPORTED_SYNTAX', 'it uses unquoted * ? ~ # brackets or subshells, an unrecognized option form, or a word git grep may read as a revision, so put paths after --'],
  ['BASH_HEREDOC', 'here-documents (<<) are not supported'],
  ['BASH_DESTINATION_SUBTREE_UNPROVEN', 'a recursive copy into an existing folder cannot be checked'],
  ['GATE_TARGET_UNRESOLVED', 'a path in the call could not be resolved; prose with slashes is read as a path'],
  ['GATE_EXTERNAL_SCOPE_UNSUPPORTED', 'a path in the call could not be resolved'],
  ['GUARDRAIL_LIMIT_EXCEEDED', 'the content check could not read all of its input; split it into smaller calls or break up the long run of characters'],
]);
const CORE_PREFIX_FALLBACKS = PLAIN_PREFIXES.map(entry => entry[0]);
function plainReason(code) {
  if (PLAIN_REASONS.has(code)) return PLAIN_REASONS.get(code);
  const prefix = PLAIN_PREFIXES.find(entry => code.startsWith(entry[0]));
  return prefix ? prefix[1] : PLAIN_FALLBACK;
}
function isRefusal(code) { return REFUSAL_REASONS.has(code) || code.startsWith('BASH_PARSE_'); }

// The class of a deny decides the plain reason an agent reads. Remedies never appear here.
function resolvePattern(policy, pointer) {
  if (!policy || typeof pointer !== 'string') return null;
  let value = policy;
  for (const part of pointer.split('/').slice(1)) {
    if (value === null || typeof value !== 'object') return null;
    value = new Map(Object.entries(value)).get(part.replaceAll('~1', '/').replaceAll('~0', '~'));
  }
  return typeof value === 'string' ? value : null;
}
const TAMPER_PATH = /(\.claude|\.secvelope|\.git\b|secvelope\.policy|\.mcp|\.cursor|\.codex|\.gemini)/;
const TAMPER_COMMAND = /(secvelope|claude|disableAllHooks|^git (config|-c|--config-env))/;
const DESTRUCTIVE_COMMAND = /^(rm|sudo|su|doas|git push|git reset|git clean|chmod|docker run|crontab|launchctl|mkfs|dd)\b/;
const CREDENTIAL_COMMAND = /^(printenv|env|set|export|declare|aws|gcloud|az|npm token|docker login|op|gh auth|git credential|security)\b/;
// A project can deny ordinary source paths. Only known secret patterns
// justify that explanation, including when reused in a write restriction.
const SECRET_PATTERNS = new Set(standard.MAPPING.groups['secret-files'].rules.map(rule => rule.pattern));
function policyReason(code, pattern) {
  if (code === 'PATH_READDENY' || code === 'PATH_WRITEDENY' || code === 'PATH_EDITDENY') {
    if (pattern && TAMPER_PATH.test(pattern)) return code === 'PATH_READDENY' ? 'Secvelope\'s own files are off-limits to agents' : 'changing the agent\'s protections is reserved for the user';
    if (SECRET_PATTERNS.has(pattern)) return 'secret files are off-limits to agents';
    return code === 'PATH_READDENY' ? 'the policy blocks reading this path' : 'the policy blocks changes to this path';
  }
  if (code === 'BASH_DENY' && pattern) {
    if (TAMPER_COMMAND.test(pattern)) return 'changing the agent\'s protections is reserved for the user';
    if (DESTRUCTIVE_COMMAND.test(pattern)) return 'destructive commands need a human';
    if (CREDENTIAL_COMMAND.test(pattern)) return 'reading or exporting credentials is reserved for the user';
  }
  return plainReason(code);
}

// ------------------------------------------------------------------ targets

function shownPath(value, project, home) {
  if (typeof value !== 'string' || !value) return '';
  const resolved = path.resolve(project, value);
  const inside = path.relative(project, resolved);
  if (inside === '') return '.';
  if (!inside.startsWith('..') && !path.isAbsolute(inside)) return inside.split(path.sep).join('/');
  const underHome = path.relative(home, resolved);
  if (underHome && !underHome.startsWith('..') && !path.isAbsolute(underHome)) return `~/${underHome.split(path.sep).join('/')}`;
  return resolved;
}
function scrubPaths(text, project, home) {
  let out = text;
  if (project && project !== path.sep) out = out.replaceAll(project, '.');
  if (home && home !== path.sep) out = out.replaceAll(home, '~');
  return out;
}
function targetOf(toolName, input, project, home) {
  const data = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const text = key => { const value = new Map(Object.entries(data)).get(key); return typeof value === 'string' ? value : ''; };
  if (['Read', 'Write', 'Edit', 'MultiEdit'].includes(toolName)) return shownPath(text('file_path'), project, home);
  if (toolName === 'NotebookEdit') return shownPath(text('notebook_path'), project, home);
  if (toolName === 'Grep' || toolName === 'Glob') return text('path') ? shownPath(text('path'), project, home) : '(whole project)';
  if (toolName === 'Bash' && text('command')) return `\`${scrubPaths(redactErrorText(text('command'), { maxLen: 160 }), project, home)}\``;
  if (toolName === 'WebFetch' && text('url')) return redactErrorText(text('url'), { maxLen: 160 });
  return '';
}

// -------------------------------------------------------------- sentences

function fit(build, target) {
  let shown = target, line = build(shown);
  while (line.length > SENTENCE_LIMIT && shown.length > 8) { shown = `${shown.slice(0, Math.max(8, shown.length - (line.length - SENTENCE_LIMIT) - 1))}…`; line = build(shown); }
  return line.length > SENTENCE_LIMIT ? line.slice(0, SENTENCE_LIMIT - 1) + '…' : line;
}
function subject(toolName, target) { return `${toolName}${target ? ` ${target}` : ''}`; }
// A PATH_READDENY on a search tool (Grep/Glob) means a denied entry is present under the searched
// folder, not that the searched path is itself a named secret. That is recoverable the same way a
// parser refusal is: search a narrower folder, or read specific files.
const SEARCH_TOOLS = new Set(['Grep', 'Glob']);
// The next step after a write through a name with other names, or through a name the same command
// links or moves first. The gate checks each call before it runs, so the second step needs a call
// of its own: in one call it is checked against the names as they were.
const NAME_STEPS = new Map([
  ['PATH_HARDLINK_ALIAS', 'To change only this name, remove it in one call and create the file again in the next; otherwise tell the user.'],
  ['PATH_LINKED_IN_CALL', 'Run the link or move in one call and the write in the next; otherwise tell the user.'],
]);
// A policy deny is final; a parser refusal is recoverable with a simpler form.
function policySentence({ toolName, input, project, home, record, receipt, policy }) {
  const code = String(record.reasonCodes && record.reasonCodes[0] || 'POLICY_DENY');
  if (isRefusal(code)) {
    // A folder-size refusal is about what the call reaches, never its syntax.
    const what = toolName === 'Bash' && code !== 'PATH_INDEX_LIMIT' ? 'this command\'s syntax' : 'this call';
    const reason = REFUSAL_REASONS.get(code) || 'the command uses syntax Secvelope cannot check';
    // The code and receipt let the user look the refusal up (it is signed like any decision).
    const receiptId = receipt && typeof receipt.hash === 'string' ? `, receipt ${receipt.hash.slice(0, 8)}` : '';
    return `secvelope couldn't check ${what} (${reason}; ${code}${receiptId}). Tell the user, or use a simpler form.`;
  }
  const target = targetOf(toolName, input, project, home);
  const pattern = resolvePattern(policy, record.policyPointer);
  const rule = record.ruleId && record.ruleId !== code ? `, rule ${record.ruleId}` : '';
  const pointer = record.policyPointer ? `, ${record.policyPointer}` : '';
  const id = receipt && typeof receipt.hash === 'string' ? `, receipt ${receipt.hash.slice(0, 8)}` : '';
  // A write through a name Secvelope cannot see all of (PATH_WRITEDENY with a NAME_STEPS rule) is
  // not final: the sentence names the step that lets the agent go on.
  if (NAME_STEPS.has(record.ruleId)) {
    return fit(shown => `secvelope denied ${subject(toolName, shown)}: ${PLAIN_REASONS.get(record.ruleId)} (${code}${rule}${pointer}${id}). ${NAME_STEPS.get(record.ruleId)}`, target);
  }
  // "secvelope denied Grep (whole project): secret files are off-limits to agents ... This is final"
  // would teach the model that code search is forbidden forever, although the search target itself
  // is not a secret. The matched deny pattern is that of a denied entry under the searched folder,
  // not of the folder itself, so the tamper check here tests the searched target itself (is this
  // search over .secvelope/.claude/.git, Secvelope's or Claude's own config): only a real tamper-path
  // search stays a final "off-limits" deny; every other Grep/Glob PATH_READDENY gets a recoverable
  // sentence naming the narrower remedy (read specific files). Read/Write/Edit are unaffected: a
  // PATH_READDENY there always names one exact path, so policyReason's own pattern-based tamper
  // check stays correct.
  if (SEARCH_TOOLS.has(toolName) && code === 'PATH_READDENY' && !TAMPER_PATH.test(target)) {
    return fit(shown => `secvelope couldn't check ${subject(toolName, shown)}: a secret pattern could match inside it (${code}${rule}${pointer}${id}). Tell the user, or read specific files instead.`, target);
  }
  // The matched rule's group names the OWASP risks it is mapped to and, where known, the plain reason.
  const mapped = standard.ruleInfo(policy, record.policyPointer, code);
  const owasp = mapped && mapped.risks.length ? `, OWASP ${riskOrder(mapped.risks).join(' ')}` : '';
  const reason = mapped && mapped.reason ? mapped.reason
    : toolName === 'WebFetch' && code === 'GATE_INPUT_INVALID' ? WEBFETCH_URL_REASON : policyReason(code, pattern);
  return fit(shown => `secvelope denied ${subject(toolName, shown)}: ${reason} (${code}${rule}${pointer}${owasp}${id}). This is final; tell the user.`, target);
}
function riskOrder(ids) {
  const key = id => [id.startsWith('ASI') ? 0 : 1, Number(id.replace(/^\D+/, ''))];
  return [...ids].sort((a, b) => key(a)[0] - key(b)[0] || key(a)[1] - key(b)[1]);
}
// A project folder inside a one-line deny sentence (from config.json or CLAUDE_PROJECT_DIR, so any
// bytes): control, line-separator and bidirectional-control characters become ?, and the JSON-quoted
// result is at most 160 characters plus its quotes, so a sentence always keeps its code and advice.
const UNSHOWN_PATH_CHARACTERS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
const SHOWN_PATH_LIMIT = 160;
function shownProjectPath(value) {
  const characters = Array.from(String(value).replace(UNSHOWN_PATH_CHARACTERS, '?'));
  let shown = characters.join('');
  for (let keep = SHOWN_PATH_LIMIT - 1; JSON.stringify(shown).length > SHOWN_PATH_LIMIT + 2 && keep >= 0; keep -= 1) shown = `${characters.slice(0, keep).join('')}…`;
  return JSON.stringify(shown);
}
const movedPhrase = detail => (typeof detail.recorded === 'string' ? `this project's folder moved; its Secvelope state was set up for ${shownProjectPath(detail.recorded)}`
  : 'this project\'s folder moved, so its Secvelope state does not match this path');
// Hook-originated failures: the call was blocked because it could not be checked, not because a rule forbids it.
const HOOK_PHRASES = new Map([
  ['SECVELOPE_HOOK_INPUT_INVALID', () => 'the hook input was not one JSON tool call'],
  ['SECVELOPE_HOOK_INPUT_TOO_LARGE', detail => `the call is ${detail.kb || 1024} KB, over the limit of ${STRING_LIMIT_UNITS} characters per value and 256 KB per call; split the change into smaller Write or Edit calls`],
  ['SECVELOPE_HOOK_COMMAND_INVALID', () => 'the hook command is not one Secvelope recognizes'],
  ['SECVELOPE_HOOK_PROJECT_MISSING', () => 'this project has no Secvelope state'],
  ['SECVELOPE_PROJECT_MOVED', movedPhrase],
  ['SECVELOPE_HOOK_PROJECT_MISMATCH', detail => (typeof detail.hookProject === 'string' && typeof detail.sessionDir === 'string'
    ? `this hook belongs to the Secvelope project at ${shownProjectPath(detail.hookProject)}, not to this session's folder ${shownProjectPath(detail.sessionDir)}`
    : 'this hook belongs to another Secvelope project, not to this session\'s folder')],
  ['SECVELOPE_HOOK_CWD_OUTSIDE', () => 'the command would run outside this project'],
  ['SECVELOPE_GATE_UNAVAILABLE', detail => `the local gate is not running and did not start within ${detail.seconds} seconds, so the call could not be checked`],
  ['SECVELOPE_HOOK_DEADLINE', detail => `the check did not finish within ${detail.seconds} seconds`],
  ['SECVELOPE_GATE_RESPONSE_INVALID', () => 'the gate answered with something Secvelope does not accept'],
  ['SECVELOPE_SERVICE_BUILD_BUSY', () => `the local gate was started less than ${service.REPLACE_MIN_AGE_MS / 1000} seconds ago by a different Secvelope build, so it was not replaced and the call was not checked`],
  ['SECVELOPE_SERVICE_BUILD_MISMATCH', () => 'the local gate runs a different Secvelope build and was not replaced by one of this build, so the call was not checked'],
  ['SECVELOPE_BUILD_UNREADABLE', () => 'Secvelope could not read its own installed files to tell which build it is (an install or upgrade may be in progress)'],
  ['POLICY_CHANGED_OUTSIDE_SECVELOPE', () => 'the policy file .secvelope/policy.json changed outside Secvelope, so every call stays blocked until the user reviews it and runs secvelope policy accept'],
]);
const HOOK_CODES = Array.from(HOOK_PHRASES.keys());
function hookSentence(code, { toolName, target, detail }) {
  const phrase = HOOK_PHRASES.has(code) ? HOOK_PHRASES.get(code)(detail || {}) : `the gate could not record a decision (${code}), and calls stay blocked until it can`;
  const advice = code === 'SECVELOPE_HOOK_INPUT_TOO_LARGE' ? '' : code === 'POLICY_CHANGED_OUTSIDE_SECVELOPE' ? ' Tell the user; do not change the policy yourself.' :
    code === 'SECVELOPE_SERVICE_BUILD_BUSY' ? ' Retry it in a few seconds; if this keeps happening, tell the user to run secvelope status.' :
      code === 'SECVELOPE_PROJECT_MOVED' ? ' Tell the user to run secvelope relocate in the project folder.' :
        code === 'SECVELOPE_HOOK_PROJECT_MISMATCH' ? ' Tell the user to run secvelope relocate in this folder.' : ' Tell the user to run secvelope status.';
  return fit(shown => `secvelope blocked ${toolName ? subject(toolName, shown) : 'this call'}: ${phrase} (${code}).${advice}`, target || '');
}

// A recoverable refusal, like a parser refusal: the call was not checked against the policy at all,
// because the shell's working directory moved and Secvelope never trusts the payload's own cwd as
// authority for a path. A simpler form (an absolute path, or running from the project root) recovers.
function cwdMovedSentence(relativeDir) {
  return fit(shown => `secvelope couldn't check this command because the working directory moved to ${shown}. Tell the user, or run it from the project root.`, relativeDir);
}
// A session in another folder than the project this hook belongs to: a copy whose settings still pin
// the original, or a folder reached another way. Such a call is never decided against the other
// project's state: it is denied with SECVELOPE_HOOK_PROJECT_MISMATCH. Returns { hookProject, sessionDir }
// when both hold, else null:
//   (a) CLAUDE_PROJECT_DIR is set, differs from `project`, resolves, and lies outside the project;
//   (b) PreToolUse: the payload cwd does not resolve inside the project (missing, empty, not text and
//       unresolvable all count as outside). SessionStart: the payload has a cwd that does not resolve
//       inside it (one without a cwd is decided as before).
// Both sides are compared by their native real paths, as the gate does, so a different letter case of
// the same folder on a case-insensitive volume is not outside. The payload cwd never allows a call.
function nativeReal(value) { try { return fs.realpathSync.native(value); } catch { return null; } }
function sessionOutsideProject({ env, payload, project, event }) {
  const sessionDir = new Map(Object.entries(env || {})).get('CLAUDE_PROJECT_DIR');
  if (typeof sessionDir !== 'string' || !sessionDir || sessionDir === project) return null;
  const realSession = nativeReal(sessionDir);
  if (realSession === null) return null;
  const base = nativeReal(project) || project;
  if (within(base, realSession)) return null;
  const cwd = payload && typeof payload === 'object' && !Array.isArray(payload) ? new Map(Object.entries(payload)).get('cwd') : undefined;
  const given = typeof cwd === 'string' && cwd !== '';
  if (event === 'SessionStart' && !given) return null;
  const realCwd = given ? nativeReal(cwd) : null;
  if (realCwd !== null && within(base, realCwd)) return null;
  return { hookProject: project, sessionDir: realSession };
}
function mismatchFailure(detail) { return Object.assign(failure('SECVELOPE_HOOK_PROJECT_MISMATCH'), { detail }); }

// ------------------------------------------------------- unsupported events

// Secvelope registers this command for PreToolUse, SessionStart and Stop only, so any other event name, or
// none, means something other than Claude Code is running it. Cursor loads .claude/settings*.json
// hooks by default and sends its own event names (preToolUse, beforeShellExecution,
// beforeMCPExecution, beforeReadFile, ...) and payload shapes; Gemini CLI sends BeforeTool. Letting
// such a call through would allow it unchecked, so it is denied with exit 2, which blocks in all three.
const EVENT_UNSUPPORTED = 'SECVELOPE_HOOK_EVENT_UNSUPPORTED';
const EVENT_SHOWN_LIMIT = 40;
function shownEvent(event) {
  if (event === undefined || event === null) return 'no event name';
  if (typeof event !== 'string') return 'event name not text';
  if (event === '') return 'empty event name';
  const clean = event.replace(/[^A-Za-z0-9._:-]/g, '?');
  return clean.length > EVENT_SHOWN_LIMIT ? `${clean.slice(0, EVENT_SHOWN_LIMIT - 1)}…` : clean;
}
function unsupportedEventSentence(event) {
  return `secvelope blocked this call: this hook is for Claude Code and received an event it does not handle (${shownEvent(event)}, ${EVENT_UNSUPPORTED}). If another agent is running this hook, it is not supported yet. Tell the user.`;
}
// Cursor's own event names are lower camel case (before*, after*, preToolUse). For those, stdout also
// carries Cursor's documented flat deny JSON so Cursor shows the reason; any other event gets stderr
// only, which is what Gemini CLI expects with exit 2.
function isCursorEvent(event) {
  return typeof event === 'string' && (event.startsWith('before') || event.startsWith('after') || event === 'preToolUse');
}
function unsupportedEventOutput(event) {
  const line = unsupportedEventSentence(event);
  return { stdout: isCursorEvent(event) ? `${JSON.stringify({ permission: 'deny', agent_message: line, user_message: line })}\n` : '', stderr: `${line}\n` };
}

// ------------------------------------------------------------ input mapping

// Only PreToolUse is gated; SessionStart and Stop map to null (the banner and the tally have their own
// paths) and every other event, or a missing one, is refused. Ignores cwd, transcript_path and permission_mode.
function toGateCall(payload, { now = () => new Date(), uuid = () => crypto.randomUUID() } = {}) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw failure('SECVELOPE_HOOK_INPUT_INVALID');
  const get = key => new Map(Object.entries(payload)).get(key);
  const event = get('hook_event_name');
  if (event === 'SessionStart' || event === 'Stop') return null;
  if (event !== 'PreToolUse') throw Object.assign(failure(EVENT_UNSUPPORTED), { detail: { event } });
  const toolName = get('tool_name');
  if (typeof toolName !== 'string' || toolName.length < 1 || toolName.length > 128) throw failure('SECVELOPE_HOOK_INPUT_INVALID');
  const toolInput = get('tool_input') ?? {};
  if (!toolInput || typeof toolInput !== 'object' || Array.isArray(toolInput)) throw failure('SECVELOPE_HOOK_INPUT_INVALID');
  const useId = get('tool_use_id'), session = get('session_id');
  return {
    decisionId: typeof useId === 'string' && ID_PATTERN.test(useId) ? useId : `rw-${uuid()}`,
    sessionId: typeof session === 'string' && ID_PATTERN.test(session) ? session : 'claude-session-unknown',
    toolName, toolInput, occurredAt: now().toISOString(),
  };
}
function longestString(value, depth = 0) {
  if (typeof value === 'string') return value.length;
  if (depth > 40 || value === null || typeof value !== 'object') return 0;
  let longest = 0;
  for (const child of Object.values(value)) longest = Math.max(longest, longestString(child, depth + 1));
  return longest;
}

// -------------------------------------------------------------- arguments

// Exactly --agent claude and --project DIR, plus --event session-start or --event stop, in any order.
const GATE_EVENTS = new Map([['session-start', 'SessionStart'], ['stop', 'Stop']]);
function parseGateArgs(argv) {
  let agent = null, project = null, event = null;
  for (let index = 0; index < argv.length; index += 2) {
    const name = argv.at(index), value = argv.at(index + 1);
    if (typeof value !== 'string' || value.startsWith('--')) throw failure('SECVELOPE_HOOK_COMMAND_INVALID');
    if (name === '--agent' && agent === null) agent = value;
    else if (name === '--project' && project === null) project = value;
    else if (name === '--event' && event === null) event = value;
    else throw failure('SECVELOPE_HOOK_COMMAND_INVALID');
  }
  if (agent !== 'claude' || (event !== null && !GATE_EVENTS.has(event))) throw failure('SECVELOPE_HOOK_COMMAND_INVALID');
  return { project, event };
}
function deadlineFrom(env) {
  const raw = new Map(Object.entries(env || {})).get('SECVELOPE_HOOK_DEADLINE_MS');
  const value = typeof raw === 'string' && /^\d{1,5}$/.test(raw) ? Number(raw) : NaN;
  return Number.isInteger(value) && value >= 1000 && value <= HOOK_DEADLINE_MS ? value : HOOK_DEADLINE_MS;
}
// Claude Code does not treat a hook it cancelled for time as a deny, so the hook must answer first:
// each event's deadline stays HOST_MARGIN_MS under the timeout installHook writes for it (EVENTS),
// which leaves time for node to start before the deadline timer is armed.
const HOST_MARGIN_MS = 2000;
function eventDeadlineMs(event, env) {
  const entry = EVENTS.find(([name]) => name === event);
  if (!entry) throw failure('SECVELOPE_HOOK_EVENT_UNSUPPORTED');
  return Math.min(deadlineFrom(env), entry.at(1) * 1000 - HOST_MARGIN_MS);
}
async function readStdin(input) {
  const chunks = []; let length = 0;
  const timer = { id: null };
  const expired = new Promise((_, reject) => { timer.id = setTimeout(() => reject(failure('SECVELOPE_HOOK_INPUT_INVALID')), STDIN_DEADLINE_MS); });
  const reading = (async () => {
    for await (const chunk of input) {
      length += chunk.length;
      if (length > STDIN_LIMIT) throw failure('SECVELOPE_HOOK_INPUT_TOO_LARGE');
      chunks.push(chunk);
    }
  })();
  try { await Promise.race([reading, expired]); } finally { clearTimeout(timer.id); }
  const text = Buffer.concat(chunks).toString('utf8');
  let value;
  try { value = JSON.parse(text); } catch { throw failure('SECVELOPE_HOOK_INPUT_INVALID'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw failure('SECVELOPE_HOOK_INPUT_INVALID');
  return value;
}

// ------------------------------------------------------------------- gate

// A service of another build (SECVELOPE_SERVICE_BUILD_MISMATCH: requestService asks no decision of it)
// is handled like a stopped one: ensureService replaces it, once, and the call is asked again.
const SERVICE_DOWN = new Set(['SECVELOPE_SERVICE_NOT_RUNNING', 'SECVELOPE_SERVICE_UNAVAILABLE', 'SECVELOPE_SERVICE_STOPPING', 'SECVELOPE_SERVICE_BUILD_MISMATCH']);
// Why ensureService left no service of this build: the reason the call is blocked, kept as it is.
const BUILD_REFUSALS = new Set(['SECVELOPE_SERVICE_BUILD_BUSY', 'SECVELOPE_SERVICE_BUILD_MISMATCH', 'SECVELOPE_BUILD_UNREADABLE']);
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
function safeJson(value) { try { return JSON.stringify(value); } catch { return ''; } }
// state.loadState closes the SessionStart/recordAgentHook race at its source: it ignores its own
// in-flight replaceJSON temp names, and it retries a read that lands inside an atomic replace (nlink 0
// or a dev/ino change between lstat and open) instead of reporting SECVELOPE_STATE_UNSAFE (see
// state.cjs). This retry is a second, independent layer for a transient SECVELOPE_STATE_UNKNOWN only.
// SECVELOPE_STATE_UNSAFE is deliberately not retried here (a real anomaly must fail at once), and
// SECVELOPE_STATE_CONFLICT cannot reach this point: loadState never writes, and runSessionStart already
// treats a failed recordAgentHook as best effort.
async function loadStateRetrying(project, attempts = 3, delayMs = 150) {
  for (let attempt = 1; ; attempt += 1) {
    try { return await state.loadState(project); }
    catch (error) { if (error.code !== 'SECVELOPE_STATE_UNKNOWN' || attempt >= attempts) throw error; await sleep(delayMs); }
  }
}

// The state of the project the hook pins, for PreToolUse and SessionStart alike. A pinned folder with no
// state is SECVELOPE_HOOK_PROJECT_MISSING, unless CLAUDE_PROJECT_DIR holds Secvelope state that was set up
// elsewhere (the project was moved and the hook still pins the old folder): then the deny is that load's
// own SECVELOPE_PROJECT_MOVED, which names relocate. That second load only chooses the sentence.
async function loadHookState(project, env) {
  try { return await loadStateRetrying(project); }
  catch (error) {
    if (!['SECVELOPE_STATE_INCOMPLETE', 'ENOENT', 'SECVELOPE_PROJECT_INVALID'].includes(error.code)) throw error;
    const sessionDir = new Map(Object.entries(env || {})).get('CLAUDE_PROJECT_DIR');
    if (typeof sessionDir === 'string' && sessionDir) {
      try { await state.loadState(sessionDir); } catch (moved) { if (moved.code === 'SECVELOPE_PROJECT_MOVED') throw moved; }
    }
    throw failure('SECVELOPE_HOOK_PROJECT_MISSING');
  }
}

async function evaluateOnce(project, call, remaining) {
  const timeoutMs = Math.floor(Math.max(100, Math.min(5000, remaining() - 500)));
  return service.requestService(project, '/evaluate', { method: 'POST', body: call, timeoutMs });
}
async function gateDecision({ project, call, ensureService, remaining }) {
  let answer;
  try { answer = await evaluateOnce(project, call, remaining); }
  catch (error) {
    if (SERVICE_DOWN.has(error.code)) {
      try { await ensureService(project, { deadlineMs: Math.max(1000, remaining() - 1000), probeTimeoutMs: 2000 }); }
      catch (error) { throw BUILD_REFUSALS.has(error.code) ? error : failure('SECVELOPE_GATE_UNAVAILABLE'); }
      answer = await evaluateOnce(project, call, remaining);
    } else if (error.code === 'SECVELOPE_STATE_UNKNOWN') {
      await sleep(150);
      answer = await evaluateOnce(project, call, remaining);
    } else throw error;
  }
  const { record, receipt } = answer || {};
  if (!record || !receipt || record.decisionId !== call.decisionId || record.sessionId !== call.sessionId || record.toolName !== call.toolName ||
      receipt.committed !== true || receipt.eventId !== call.decisionId || !['allow', 'deny'].includes(record.effectiveDecision)) throw failure('SECVELOPE_GATE_RESPONSE_INVALID');
  return answer;
}

async function runGate({ argv, ensureService, env = process.env, stdin = process.stdin, home = os.homedir(), now = () => new Date() }) {
  const flag = argv.includes('--event') ? argv.at(argv.indexOf('--event') + 1) : null;
  const sessionMode = flag === 'session-start', stopMode = flag === 'stop';
  const deadline = eventDeadlineMs(sessionMode ? 'SessionStart' : stopMode ? 'Stop' : 'PreToolUse', env), started = Date.now(), remaining = () => deadline - (Date.now() - started);
  let context = { toolName: '', target: '', project: null };
  const deny = (code, detail) => denyAndExit(hookSentence(code, { ...context, detail: { seconds: Math.round(deadline / 1000), ...(detail || {}) } }));
  const guard = error => {
    if (sessionMode) return finish(0, sessionOutput(sessionBanner({ failed: true, code: error && error.code }), SESSION_CONTEXT_FAILED));
    // A Stop hook that exits 2 makes Claude Code keep going instead of stopping, so the tally never
    // blocks: a failure is one line naming its code, with exit 0.
    if (stopMode) return finish(0, stopOutput(stopFailureLine(error && error.code)));
    if (error && error.code === EVENT_UNSUPPORTED) {
      const output = unsupportedEventOutput(error.detail && error.detail.event);
      return finish(2, output.stdout, output.stderr);
    }
    const code = error && typeof error.code === 'string' && /^(SECVELOPE_|RECEIPT_|GATE_|POLICY_)[A-Z0-9_]+$/.test(error.code) ? error.code : 'SECVELOPE_GATE_UNAVAILABLE';
    deny(code, error && error.detail);
  };
  process.on('uncaughtException', guard); process.on('unhandledRejection', guard);
  // Not unref'd: the process stays alive until this fires or the gate answers. Routed through guard
  // (not deny directly) so a SessionStart call that times out gets the session banner failure shape
  // (exit 0, SessionStart additionalContext), not a PreToolUse deny JSON with exit 2.
  setTimeout(() => guard(failure('SECVELOPE_HOOK_DEADLINE')), deadline);
  try {
    const args = parseGateArgs(argv);
    if (args.event === 'session-start') return await runSessionStart({ args, stdin, env, ensureService });
    if (args.event === 'stop') return await runStop({ args, stdin, env, now });
    const payload = await readStdin(stdin);
    const call = toGateCall(payload);
    if (call === null) return finish(0);
    context = { toolName: call.toolName, target: targetOf(call.toolName, call.toolInput, args.project || '', home), project: args.project };
    const envMap = new Map(Object.entries(env || {}));
    const project = args.project || envMap.get('CLAUDE_PROJECT_DIR');
    if (!project) throw failure('SECVELOPE_HOOK_PROJECT_MISSING');
    context.project = project;
    const loaded = await loadHookState(project, env);
    const outside = sessionOutsideProject({ env, payload, project: loaded.project, event: 'PreToolUse' }); if (outside) throw mismatchFailure(outside);
    context.target = targetOf(call.toolName, call.toolInput, loaded.project, home);
    const size = Buffer.byteLength(safeJson(call));
    if (size > CALL_LIMIT_BYTES || longestString(call.toolInput) > STRING_LIMIT_UNITS) {
      throw Object.assign(failure('SECVELOPE_HOOK_INPUT_TOO_LARGE'), { detail: { kb: Math.max(1, Math.ceil(size / 1024)) } });
    }
    // Claude Code keeps the Bash tool's working directory between calls in a session: `cd secrets` in
    // one call means `cat prod.json` in the next arrives here as a bare command with cwd moved to
    // <project>/secrets. A cwd outside the project is a final policy deny; a cwd that only moved within
    // the project is a recoverable parser refusal, because a simpler form (an absolute path, or running
    // from the project root) lets the same call through.
    const cwd = new Map(Object.entries(payload)).get('cwd');
    if (call.toolName === 'Bash' && typeof cwd === 'string' && cwd) {
      let real;
      try { real = fs.realpathSync(cwd); } catch { real = null; }
      const inside = real ? path.relative(loaded.project, real) : null;
      if (inside === null || inside.startsWith('..') || path.isAbsolute(inside)) throw failure('SECVELOPE_HOOK_CWD_OUTSIDE');
      if (inside !== '') return denyAndExit(cwdMovedSentence(inside));
    }
    const answer = await gateDecision({ project: loaded.project, call, ensureService, remaining });
    if (answer.record.effectiveDecision === 'allow') return finish(0);
    let policy = null;
    try { policy = (await state.loadState(loaded.project)).policy; } catch { /* the sentence just omits the pattern */ }
    return denyAndExit(policySentence({ toolName: call.toolName, input: call.toolInput, project: loaded.project, home, record: answer.record, receipt: answer.receipt, policy }));
  } catch (error) { return guard(error); }
}

// ---------------------------------------------------------- session start

const SESSION_CONTEXT = 'A local policy (Secvelope) checks every tool call before it runs. A denied call is final. Do not retry it another way; tell the user what was blocked.';
// Audit, as the gate decides it (decision-class.cjs): a policy deny is recorded and the call runs;
// changes to Secvelope's own controls are blocked in every mode (self-protection); a call the gate
// cannot check is recorded as ran unchecked, or blocked when it touches those controls or is a
// refusal core keeps hard. "Some" covers both without naming a rule the agent could work around.
const SESSION_CONTEXT_AUDIT = 'A local policy (Secvelope) checks every tool call before it runs. In audit mode it records a call the policy would deny and lets it run. It blocks changes to Secvelope\'s own controls (its state folder, the agent\'s hook settings, the MCP config and the signing keys) in every mode, and some calls it cannot check. A blocked call is final. Do not retry it another way; tell the user what was blocked.';
const SESSION_CONTEXT_FAILED = 'A local policy (Secvelope) checks every tool call before it runs, but it could not load for this session, so calls are blocked until the user fixes it. Tell the user what was blocked.';
function sessionBanner({ mode, digest, failed, code, policy }) {
  if (failed) return `secvelope · tier 1 NOT LOADED${typeof code === 'string' && /^[A-Z][A-Z0-9_]{1,60}$/.test(code) ? ` (${code})` : ''} · tool calls are blocked until it is fixed · run secvelope status`;
  const digestText = `policy local ${digest}`;
  if (mode === 'enforce') return `secvelope · tier 1 loaded · enforce · ${digestText} · denies ${deniesText(policy) || 'nothing beyond the allow list'} · subprocess commands advisory · not kernel-confined · hooks are bypassable`;
  if (mode === 'frozen') return `secvelope · tier 1 loaded · FROZEN — every call is denied · ${digestText} · not kernel-confined`;
  // Audit lets an ordinary policy deny run and records it; self-protection blocks in every mode, and
  // so do the refusals core keeps hard: say all three.
  return `secvelope · tier 1 loaded · AUDIT — NOT BLOCKING policy denies (recorded only) · changes to Secvelope's own controls and some calls it cannot check are blocked · ${digestText} · not a protection until secvelope enforce`;
}
function sessionOutput(banner, context) {
  return `${JSON.stringify({ systemMessage: banner, hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: context } })}\n`;
}
async function runSessionStart({ args, stdin, env }) {
  let payload = {};
  try { payload = await readStdin(stdin); } catch { /* the banner does not need the payload */ }
  const project = args.project || new Map(Object.entries(env || {})).get('CLAUDE_PROJECT_DIR');
  if (!project) throw failure('SECVELOPE_HOOK_PROJECT_MISSING');
  const loaded = await loadHookState(project, env);
  const outside = sessionOutsideProject({ env, payload, project: loaded.project, event: 'SessionStart' }); if (outside) throw mismatchFailure(outside);
  if (state.policyChanged(loaded)) throw failure('POLICY_CHANGED_OUTSIDE_SECVELOPE');
  const digest = policyDigest(loaded.policy).slice(0, 8);
  const session = new Map(Object.entries(payload)).get('session_id');
  try {
    await state.recordAgentHook(loaded.project, 'claude', { loadedAt: new Date().toISOString(), sessionId: typeof session === 'string' && ID_PATTERN.test(session) ? session : 'claude-session-unknown' });
  } catch { /* the banner is still true: the policy loaded */ }
  // Heartbeat: a connected project starts `secvelope sync --quiet` as a detached process with its output
  // ignored, so the session never waits on the network; an unconnected project starts nothing.
  // Required here, not at the top: PreToolUse never loads the uploader.
  try { require('./upload.cjs').flushDetached(loaded.project, { env }); } catch { /* the heartbeat never blocks the session */ }
  const context = loaded.policy.mode === 'enforce' ? SESSION_CONTEXT : loaded.policy.mode === 'frozen' ? SESSION_CONTEXT : SESSION_CONTEXT_AUDIT;
  return finish(0, sessionOutput(sessionBanner({ mode: loaded.policy.mode, digest, policy: loaded.policy }), context));
}

// ------------------------------------------------------------- session tally

// The Stop hook's one line for the user: what this session's tool calls came to, by decision class
// (decision-class.cjs: allowed, would deny in enforce, ran unchecked, blocked). The service keeps the
// per-session counts in .secvelope/tally.json as it commits each receipt; without a complete
// tally.json the counts come from the signed receipts themselves. MCP gateway receipts are counted
// once per call (plan D-1, decision-class.cjs createCounter).
const ADVISORY_CODES = new Set(decisionClass.ADVISORY_CODES);
const { MCP_SESSION_PREFIX, isMcpSession } = decisionClass;
function isOwnSession(sessionId) { return isSelfTestSession(sessionId) || decisionClass.isOwnSession(sessionId); }
// Counts records the way the Stop line does: one session's (sessionId), or every agent session's
// from `since` (the enforce switch), optionally only those decided in `mode`. Returns the classes,
// with denied (= blocked) and duplicates (gateway receipts folded into a hook receipt) as well.
function tallyDecisions(records, { sessionId = null, since = null, until = null, mode = null } = {}) {
  const list = (Array.isArray(records) ? records : []).filter(record => record && typeof record === 'object' && typeof record.occurredAt === 'string' &&
    (mode === null || record.mode === mode) && (since === null || record.occurredAt >= since) && (until === null || record.occurredAt <= until) &&
    !isSelfTestSession(record.sessionId));
  const counter = decisionClass.createCounter(null, { sessionLimit: Infinity });
  let duplicates = 0;
  for (const record of list) { const added = counter.add(record); if (added.class && !added.counted && added.session !== record.sessionId) duplicates += 1; }
  let totals = decisionClass.emptyCounts();
  for (const [id, counts] of Object.entries(counter.snapshot().sessions)) if (sessionId === null || id === sessionId) totals = decisionClass.addCounts(totals, counts);
  return { ...totals, denied: totals.blocked, duplicates };
}
function tallyLine(counts, mode) { return decisionClass.tallyLine(counts, mode); }
function stopFailureLine(code) {
  const shown = typeof code === 'string' && /^[A-Z][A-Z0-9_]{1,60}$/.test(code) ? code : 'SECVELOPE_GATE_UNAVAILABLE';
  return `secvelope · this session: tally unavailable (${shown}) · next: secvelope status`;
}
// The same user channel as the SessionStart banner: systemMessage is shown to the user, not the model.
function stopOutput(line) { return `${JSON.stringify({ systemMessage: line })}\n`; }
// Read through runs.cjs at call time: runs.cjs requires this module, so a top-level require would cycle.
function readGateDecisions(loaded) { return require('./runs.cjs').readGateDecisions(loaded); }
// This session's counts: from tally.json when the service has a complete one, else from the receipts.
async function sessionCounts(loaded, session, readDecisions) {
  let saved = null;
  try { saved = state.readTallyFile(loaded.stateDir, state.TALLY); } catch (_) { saved = null; }
  if (saved && saved.version === 1 && saved.complete === true) {
    const counts = decisionClass.createCounter(saved).session(session);
    return { counts: counts || decisionClass.emptyCounts(), source: 'tally' };
  }
  const read = await readDecisions(loaded);
  return { counts: decisionClass.countRecords(read.records).session(session) || decisionClass.emptyCounts(), source: 'receipts' };
}
// What the last line of each session showed (tally-shown.json), so the same numbers are not shown
// twice. Kept for the newest SESSION_LIMIT sessions; a write that fails only means a repeat line.
function readShown(loaded) {
  try {
    const saved = state.readTallyFile(loaded.stateDir, state.TALLY_SHOWN);
    return saved && typeof saved === 'object' && saved.sessions && typeof saved.sessions === 'object' && !Array.isArray(saved.sessions) ? new Map(Object.entries(saved.sessions)) : new Map();
  } catch (_) { return new Map(); }
}
function writeShown(loaded, shown) {
  const kept = [...shown.entries()].filter(([, key]) => typeof key === 'string').slice(-decisionClass.SESSION_LIMIT);
  try { state.writeTallyFile(loaded.stateDir, state.TALLY_SHOWN, { version: 1, sessions: Object.fromEntries(kept) }); } catch (_) { /* a repeat line next time */ }
}
// Prints the line only when something other than an allow happened and the numbers changed since
// the last line; never a `decision` (a Stop hook that blocks keeps Claude Code going), always exit 0.
async function runStop({ args, stdin, env, readDecisions = readGateDecisions }) {
  let payload;
  try { payload = await readStdin(stdin); } catch { return finish(0); }
  const session = new Map(Object.entries(payload)).get('session_id');
  // Without a usable session id no receipt can be attributed to this session: nothing to say.
  if (typeof session !== 'string' || !ID_PATTERN.test(session) || isOwnSession(session)) return finish(0);
  const project = args.project || new Map(Object.entries(env || {})).get('CLAUDE_PROJECT_DIR');
  if (!project) throw failure('SECVELOPE_HOOK_PROJECT_MISSING');
  const loaded = await loadHookState(project, env);
  // The turn ended: a connected project starts `secvelope sync --quiet` detached (as at SessionStart), so
  // this turn's decisions go up without the hook waiting on the network; an unconnected one starts nothing.
  try { require('./upload.cjs').flushDetached(loaded.project, { env }); } catch { /* the heartbeat never blocks the turn */ }
  const { counts } = await sessionCounts(loaded, session, readDecisions);
  const shown = readShown(loaded);
  if (!decisionClass.lineDue(counts, shown.get(session))) return finish(0);
  shown.delete(session); shown.set(session, decisionClass.shownKey(counts));
  writeShown(loaded, shown);
  return finish(0, stopOutput(tallyLine(counts, loaded.policy.mode)));
}

// -------------------------------------------------------------- installer

const OWNED = / # secvelope-managed:v\d+$/;
const SETTINGS_MAX = 1048576;
const EVENTS = [['PreToolUse', 20], ['SessionStart', 10], ['Stop', 10]];
// The --event value hookCommand writes for each registered event (PreToolUse has none).
const EVENT_FLAGS = new Map([['SessionStart', 'session-start'], ['Stop', 'stop']]);
function eventFlag(event) { return EVENT_FLAGS.get(event); }
const EXCLUDE_LINES = ['# secvelope-managed:v1 per-user Claude Code hook', '**/.claude/settings.local.json'];
const VERSION_SPECIFIC = /(\/Cellar\/|\/\.nvm\/|\/fnm\/|\/\.volta\/|\/asdf\/)/;
const NODE_CANDIDATES = process.platform === 'win32' ? [] : [
  '/opt/homebrew/bin/node', '/usr/local/bin/node', '/usr/bin/node',
  // A keg-only Homebrew installation has no unversioned bin link. Its opt
  // link follows patch upgrades without pinning a path inside the Cellar.
  ...(process.platform === 'darwin' ? ['/opt/homebrew', '/usr/local'].map(prefix =>
    path.join(prefix, 'opt', 'node@' + process.versions.node.split('.').at(0), 'bin', 'node')) : []),
];
const isOwned = hook => Boolean(hook) && typeof hook === 'object' && typeof hook.command === 'string' && OWNED.test(hook.command);
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;

function realOrSelf(file) { try { return fs.realpathSync(file); } catch { return path.resolve(file); } }
function within(root, file) { const relative = path.relative(root, file); return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative)); }
// Home and / are never a project: a hook there would gate every session of the user.
function assertProjectScope(project, home = os.homedir()) {
  const real = realOrSelf(project);
  if (real === realOrSelf(home) || real === path.parse(real).root) throw failure('E_PROJECT_SCOPE');
  return real;
}
function nodeVersion(file) {
  try {
    return execFileSync(file, ['--version'], { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch { return ''; }
}
function majorOf(version) { const match = /^v?(\d+)\./.exec(version || ''); return match ? Number(match[1]) : 0; }
// The hook must survive `brew upgrade`, nvm and friends: pin a stable node when one exists, else the
// running one with a warning. The fixed NODE_CANDIDATES alone would ignore the user's own PATH, so
// they could pin a node on this machine the invoking shell would never resolve to, and a different
// major than the one the user chose to run Secvelope on. PATH entries (skipping version-manager
// directories such as nvm/fnm/volta/asdf/Cellar) are walked first, then the fixed candidates; among
// the stable supported candidates found, one whose major matches the node currently running Secvelope
// wins outright, so the hook keeps running the same major the user picked instead of merely "any
// stable one".
function stableNodePath({ execPath = process.execPath, candidates = NODE_CANDIDATES, versionOf = nodeVersion, env = process.env, runningVersion = process.version } = {}) {
  const environment = new Map(Object.entries(env || {}));
  const search = environment.get('PATH') ?? (process.platform === 'win32' ? environment.get('Path') : null);
  const versionSpecific = file => VERSION_SPECIFIC.test(file.split(path.sep).join('/'));
  const pathDirs = typeof search === 'string' ? search.split(path.delimiter).filter(Boolean) : [];
  const pathCandidates = pathDirs.filter(dir => !versionSpecific(dir)).map(dir => path.join(dir, process.platform === 'win32' ? 'node.exe' : 'node'));
  const ordered = [...pathCandidates, ...candidates];
  const runningMajor = majorOf(runningVersion);
  let firstStable = null;
  for (const candidate of ordered) {
    if (!path.isAbsolute(candidate) || versionSpecific(candidate)) continue;
    try {
      if (!fs.statSync(candidate).isFile()) continue;
      fs.accessSync(candidate, fs.constants.X_OK);
    } catch { continue; }
    const version = versionOf(candidate);
    if (!version || !isSupportedNode(version)) continue;
    if (majorOf(version) === runningMajor) return { nodePath: candidate, warning: null };
    if (!firstStable) firstStable = candidate;
  }
  if (firstStable) return { nodePath: firstStable, warning: null };
  return { nodePath: execPath, warning: `No stable node ${MIN_NODE_VERSION} or newer was found on PATH or in ${candidates.join(', ')}; the hook uses the node running Secvelope (${execPath}), so run secvelope init again if that node moves.` };
}
// What the hook says when the CLI or the pinned node it runs is gone (Secvelope uninstalled or moved, Node
// upgraded): one line with the fix, instead of a Node stack trace on every tool call.
const HOOK_MISSING_CLI = `secvelope denied this call: the Secvelope CLI or the Node.js this project's hook runs is no longer where the hook expects it (Secvelope was uninstalled or moved, or Node was upgraded). If Secvelope is still installed, run secvelope init in this project to re-pin the hook. To remove Secvelope from this project, run secvelope hook claude --remove, or delete the hooks whose command ends in # ${HOOK_MARKER} from .claude/settings.local.json, then restart Claude Code. This is final; tell the user.`;
// A POSIX guard runs first: a missing node or CLI fails with HOOK_MISSING_CLI and the same exit as the
// gate's own failure (2 denies PreToolUse; SessionStart and Stop stay 0, since exit 2 on Stop would
// keep Claude Code from stopping). The marker stays at the end.
// Match Claude Code's Git Bash command hooks. Never resolve a shell from the project.
function hookShell(platform = process.platform, env = process.env) {
  if (platform !== 'win32') return '/bin/sh';
  const bash = env.CLAUDE_CODE_GIT_BASH_PATH || path.win32.join(env.ProgramFiles || 'C:\\Program Files', 'Git', 'bin', 'bash.exe');
  if (path.win32.isAbsolute(bash) && path.win32.basename(bash).toLowerCase() === 'bash.exe') {
    try { if (fs.statSync(bash).isFile()) return bash; } catch (_) { /* require an installed shell */ }
  }
  throw failure('SECVELOPE_HOOK_PLATFORM');
}
function hookCommand({ nodePath, binPath, project, event }) {
  const flag = GATE_EVENTS.has(event) ? event : null;
  const code = flag ? 0 : 2;
  const guard = `[ -x ${quote(nodePath)} ] && [ -f ${quote(binPath)} ] || { printf '%s\\n' ${quote(HOOK_MISSING_CLI)} >&2; exit ${code}; }; `;
  return `${guard}${quote(nodePath)} ${quote(binPath)} gate --agent claude --project ${quote(project)}${flag ? ` --event ${flag}` : ''} || exit ${code} # ${HOOK_MARKER}`;
}
// A light, best-effort read of what kind of project this is, for the init summary's "project" line
// only: it never changes any decision the gate makes. Order matters where a project could match more
// than one (for example a Node project with a requirements.txt helper script stays "Node").
const PROJECT_TYPE_MARKERS = [
  ['package.json', 'Node'], ['pyproject.toml', 'Python'], ['requirements.txt', 'Python'],
  ['setup.py', 'Python'], ['Cargo.toml', 'Rust'], ['go.mod', 'Go'], ['pom.xml', 'Java'], ['build.gradle', 'Java'],
];
function detectProjectType(project) {
  for (const [marker, type] of PROJECT_TYPE_MARKERS) {
    try { if (fs.statSync(path.join(project, marker)).isFile()) return type; } catch { /* not present */ }
  }
  return 'unknown';
}
// The init summary's "project" line names the git root when the project is inside one, so a person
// recognizes it even when --project points at a subfolder. Any git failure (no repo, no git binary)
// just falls back to the project path itself; this is display-only.
function gitRootOf(project) {
  try {
    const out = execFileSync('git', ['-C', project, 'rev-parse', '--show-toplevel'], { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    return out ? fs.realpathSync(out) : project;
  } catch { return project; }
}
function detectClaude(project, env = process.env) {
  try { if (fs.statSync(path.join(project, '.claude')).isDirectory()) return true; } catch { /* not a directory */ }
  const environment = new Map(Object.entries(env || {}));
  const search = environment.get('PATH') ?? (process.platform === 'win32' ? environment.get('Path') : null);
  const commands = process.platform === 'win32' ? ['claude.exe', 'claude.cmd', 'claude'] : ['claude'];
  for (const entry of typeof search === 'string' ? search.split(path.delimiter) : []) {
    if (!entry) continue;
    for (const command of commands) try {
      const file = path.join(entry, command);
      if (!fs.statSync(file).isFile()) continue;
      fs.accessSync(file, fs.constants.X_OK);
      return true;
    } catch { /* keep looking */ }
  }
  return false;
}

function unsafe(what, name = 'settings.local.json') { return failure('SECVELOPE_HOOK_SETTINGS_UNSAFE', `.claude/${name} cannot be edited safely: ${what}.`, `Make .claude a real folder and ${name} a regular file under 1 MiB, then run secvelope hook claude again.`); }
function invalid(what, name = 'settings.local.json') { return failure('SECVELOPE_HOOK_SETTINGS_INVALID', `.claude/${name} is not a Claude Code settings file Secvelope can merge into: ${what}. Nothing was written.`, 'Fix the file or move it aside, then run secvelope hook claude again.'); }
// Reads .claude/settings.local.json (the file Secvelope writes) by default; inspect also reads
// .claude/settings.json, which Claude Code loads too, through the same checks.
function readSettings(project, name = 'settings.local.json') {
  const directory = path.join(project, '.claude'), file = path.join(directory, name);
  let directoryExists = true;
  try {
    const stat = fs.lstatSync(directory);
    if (stat.isSymbolicLink() || !stat.isDirectory()) throw unsafe('.claude is not a real folder', name);
  } catch (error) { if (error.code === 'ENOENT') directoryExists = false; else throw error; }
  const result = { directory, file, directoryExists, bytes: null, value: null, mode: 0o644 };
  if (!directoryExists) return result;
  let stat;
  try { stat = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return result; throw error; }
  if (stat.isSymbolicLink() || !stat.isFile() || stat.size > SETTINGS_MAX) throw unsafe(`${name} is a link, not a regular file, or over 1 MiB`, name);
  let bytes;
  try {
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try { bytes = fs.readFileSync(fd); } finally { fs.closeSync(fd); }
  } catch { throw unsafe(`${name} could not be opened as a regular file`, name); }
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { throw invalid('it is not valid JSON', name); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalid('its top level is not an object', name);
  const hooks = new Map(Object.entries(value)).get('hooks');
  if (hooks !== undefined) {
    if (!hooks || typeof hooks !== 'object' || Array.isArray(hooks)) throw invalid('"hooks" is not an object', name);
    for (const [event] of EVENTS) {
      const groups = new Map(Object.entries(hooks)).get(event);
      if (groups === undefined) continue;
      if (!Array.isArray(groups) || groups.some(group => !group || typeof group !== 'object' || Array.isArray(group))) throw invalid(`hooks.${event} is not a list of objects`, name);
      if (groups.some(group => group.hooks !== undefined && !Array.isArray(group.hooks))) throw invalid(`a group in hooks.${event} has hooks that are not a list`, name);
    }
  }
  const env = new Map(Object.entries(value)).get('env');
  if (env !== undefined && (!env || typeof env !== 'object' || Array.isArray(env))) throw invalid('"env" is not an object', name);
  return { ...result, bytes, value, mode: stat.mode & 0o777 };
}
function stripOwned(groups) {
  const kept = [];
  for (const group of groups) {
    const list = Array.isArray(group.hooks) ? group.hooks : [];
    if (!list.some(isOwned)) { kept.push(group); continue; }
    const foreign = list.filter(hook => !isOwned(hook));
    if (foreign.length) kept.push({ ...group, hooks: foreign });
  }
  return kept;
}
function ownedIn(groups) { return groups.flatMap(group => (Array.isArray(group.hooks) ? group.hooks : []).filter(isOwned)); }
function eventGroups(value, event) {
  const hooks = value && typeof value.hooks === 'object' && value.hooks ? value.hooks : {};
  const groups = new Map(Object.entries(hooks)).get(event);
  return Array.isArray(groups) ? groups : [];
}
function isCurrent(value, event, expected) {
  const groups = eventGroups(value, event), owned = ownedIn(groups);
  if (owned.length !== 1 || !isDeepStrictEqual(owned.at(0), expected)) return false;
  return groups.some(group => group.matcher === '*' && Array.isArray(group.hooks) && group.hooks.length === 1 && isOwned(group.hooks.at(0)));
}
// Rebuilds the settings object without index assignment, keeping every key's position so a remove restores the original bytes.
function withEvent(value, event, groups) {
  const current = Object.entries(value.hooks || {});
  const replaced = current.some(entry => entry[0] === event) ? current.map(entry => (entry[0] === event ? [event, groups] : entry)) : [...current, [event, groups]];
  const hooks = replaced.filter(entry => !(entry[0] === event && entry[1].length === 0));
  const top = Object.entries(value);
  const placed = top.some(entry => entry[0] === 'hooks') ? top.map(entry => (entry[0] === 'hooks' ? ['hooks', Object.fromEntries(hooks)] : entry)) : [...top, ['hooks', Object.fromEntries(hooks)]];
  return Object.fromEntries(placed.filter(entry => !(entry[0] === 'hooks' && hooks.length === 0)));
}
// Claude Code keeps the Bash tool's working directory across calls in a session (cd persists), so a
// gate call after `cd sub` arrives with a bare command and a moved cwd. This setting tells Claude Code
// to reset the Bash tool's cwd to the project root after every command, closing that gap at the source.
// It is owned by key name alone: Secvelope is the only thing that ever writes this exact key.
const ENV_KEY = 'CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR';
function currentEnvValue(value) {
  const env = value && typeof value.env === 'object' && value.env && !Array.isArray(value.env) ? value.env : undefined;
  return env ? new Map(Object.entries(env)).get(ENV_KEY) : undefined;
}
// Rebuilds the settings object without index assignment, preserving key order (see withEvent above).
function withEnvSet(value, wanted) {
  const top = Object.entries(value);
  const currentEnv = top.find(([key]) => key === 'env');
  const envEntries = currentEnv && typeof currentEnv[1] === 'object' && currentEnv[1] && !Array.isArray(currentEnv[1]) ? Object.entries(currentEnv[1]) : [];
  const replaced = envEntries.some(([key]) => key === ENV_KEY) ? envEntries.map(([key, v]) => (key === ENV_KEY ? [key, wanted] : [key, v])) : [...envEntries, [ENV_KEY, wanted]];
  const placed = top.some(([key]) => key === 'env') ? top.map(([key, v]) => (key === 'env' ? ['env', Object.fromEntries(replaced)] : [key, v])) : [...top, ['env', Object.fromEntries(replaced)]];
  return Object.fromEntries(placed);
}
function withEnvRemoved(value) {
  const top = Object.entries(value);
  const currentEnv = top.find(([key]) => key === 'env');
  if (!currentEnv || typeof currentEnv[1] !== 'object' || !currentEnv[1] || Array.isArray(currentEnv[1])) return value;
  const kept = Object.entries(currentEnv[1]).filter(([key]) => key !== ENV_KEY);
  const placed = kept.length ? top.map(([key, v]) => (key === 'env' ? ['env', Object.fromEntries(kept)] : [key, v])) : top.filter(([key]) => key !== 'env');
  return Object.fromEntries(placed);
}
function sameBytes(file, bytes) {
  try { const current = fs.readFileSync(file); return bytes !== null && current.equals(bytes); }
  catch (error) { if (error.code === 'ENOENT') return bytes === null; throw error; }
}
function conflict() { return failure('SECVELOPE_HOOK_SETTINGS_CONFLICT', 'The settings file changed while Secvelope was writing it; nothing was overwritten.', 'Run the same secvelope command again.'); }
const syncFolder = privateFs.syncDirectory;
// Compare-and-swap: Claude Code itself writes this file when a user picks "always allow".
function writeSettings(settings, value) {
  if (!settings.directoryExists) { fs.mkdirSync(settings.directory, { mode: 0o755 }); settings.bytes = null; }
  const temporary = path.join(settings.directory, `.settings.local.json.${crypto.randomBytes(8).toString('hex')}.tmp`);
  const fd = fs.openSync(temporary, 'wx', settings.mode);
  try {
    try { fs.writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    if (!sameBytes(settings.file, settings.bytes)) throw conflict();
    fs.renameSync(temporary, settings.file);
    syncFolder(settings.directory);
  } finally { fs.rmSync(temporary, { force: true }); }
}
function removeSettings(settings) {
  if (!sameBytes(settings.file, settings.bytes)) throw conflict();
  fs.unlinkSync(settings.file);
  syncFolder(settings.directory);
}

// Per-user file: keep it out of commits, but only in a repository this project is the top of.
function gitExclude(project, { remove = false } = {}) {
  try {
    const git = args => execFileSync('git', ['-C', project, ...args], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (realOrSelf(git(['rev-parse', '--show-toplevel'])) !== project) return 'skipped';
    const exclude = path.resolve(project, git(['rev-parse', '--git-path', 'info/exclude']));
    if (remove) {
      let text;
      try { text = fs.readFileSync(exclude, 'utf8'); } catch { return 'skipped'; }
      const lines = text.split('\n'), first = lines.findIndex((line, index) => line === EXCLUDE_LINES.at(0) && lines.at(index + 1) === EXCLUDE_LINES.at(1));
      if (first === -1) return 'skipped';
      lines.splice(first, 2);
      fs.writeFileSync(exclude, lines.join('\n'));
      return 'removed';
    }
    let ignored = true;
    try { git(['check-ignore', '-q', '.claude/settings.local.json']); } catch (error) { if (error.status === 1) ignored = false; else return 'skipped'; }
    if (ignored) return 'present';
    fs.mkdirSync(path.dirname(exclude), { recursive: true });
    const before = fs.existsSync(exclude) ? fs.readFileSync(exclude, 'utf8') : '';
    fs.appendFileSync(exclude, `${before && !before.endsWith('\n') ? '\n' : ''}${EXCLUDE_LINES.join('\n')}\n`);
    return 'added';
  } catch { return 'skipped'; }
}

async function installHook({ project, binPath, nodePath, execPath = process.execPath, candidates, versionOf, env = process.env, platform = process.platform, home = os.homedir() }) {
  hookShell(platform, env);
  const real = assertProjectScope(project, home);
  try { await state.loadState(real); }
  catch (error) { throw error.code === 'SECVELOPE_STATE_INCOMPLETE' || error.code === 'SECVELOPE_PROJECT_INVALID' ? failure('E_NOT_INITIALIZED') : error; }
  {
    const warnings = [];
    let pinned = nodePath;
    if (!pinned) { const stable = stableNodePath({ execPath, candidates, versionOf, env }); pinned = stable.nodePath; if (stable.warning) warnings.push(stable.warning); }
    if (within(real, realOrSelf(binPath)) || within(real, realOrSelf(pinned))) throw failure('SECVELOPE_HOOK_BINARY_IN_PROJECT');
    const settings = readSettings(real);
    const value = settings.value || {};
    const wanted = EVENTS.map(([event, timeout]) => [event, { type: 'command', ...(process.platform === 'win32' ? { shell: 'bash' } : {}), command: hookCommand({ nodePath: pinned, binPath, project: real, event: eventFlag(event) }), timeout }]);
    const existing = wanted.some(([event]) => ownedIn(eventGroups(value, event)).length > 0);
    const shown = '.claude/settings.local.json';
    const command = wanted.at(0).at(1).command;
    // The env key is not owned by name alone: a user's own CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR
    // (say '0', to keep the Bash tool's cwd sticky on purpose) must not be overwritten. Secvelope only
    // ever sets the key when it is absent; any other existing value is left exactly as the user set
    // it, with a warning, and is therefore never something Secvelope claims to own or later deletes
    // on --remove.
    const envValue = currentEnvValue(value);
    const envForeign = envValue !== undefined && envValue !== '1';
    if (envForeign) warnings.push(`.claude/settings.local.json already sets ${ENV_KEY} to a value Secvelope did not set (not "1"); Secvelope left it as is. The Bash tool's working directory may not reset to the project root between calls, so a moved cwd is refused more often; see README Known limits.`);
    const envNeedsWrite = envValue === undefined;
    if (!envNeedsWrite && wanted.every(([event, hook]) => isCurrent(value, event, hook))) return { agent: 'claude', action: 'unchanged', file: shown, command, warnings, gitExclude: gitExclude(real) };
    let next = value;
    for (const [event, hook] of wanted) next = withEvent(next, event, [...stripOwned(eventGroups(next, event)), { matcher: '*', hooks: [hook] }]);
    if (envNeedsWrite) next = withEnvSet(next, '1');
    writeSettings(settings, next);
    return { agent: 'claude', action: existing ? 'updated' : 'installed', file: shown, command, warnings, gitExclude: gitExclude(real) };
  }
}
function removeHook({ project, home = os.homedir() }) {
  const real = assertProjectScope(project, home);
  const settings = readSettings(real);
  const shown = '.claude/settings.local.json';
  const hasOwnedHooks = Boolean(settings.value) && EVENTS.some(([event]) => ownedIn(eventGroups(settings.value, event)).length > 0);
  // Only a value of exactly '1' is one Secvelope itself could have set (see installHook above); a
  // foreign value is never removed, so a user's own setting survives secvelope hook claude --remove.
  const hasOwnedEnv = Boolean(settings.value) && currentEnvValue(settings.value) === '1';
  if (!hasOwnedHooks && !hasOwnedEnv) return { agent: 'claude', action: 'absent', file: shown, gitExclude: gitExclude(real, { remove: true }) };
  let next = settings.value;
  for (const [event] of EVENTS) next = withEvent(next, event, stripOwned(eventGroups(next, event)));
  if (hasOwnedEnv) next = withEnvRemoved(next);
  if (Object.keys(next).length === 0) removeSettings(settings); else writeSettings(settings, next);
  return { agent: 'claude', action: 'removed', file: shown, gitExclude: gitExclude(real, { remove: true }) };
}
// Whether .claude/settings.local.json holds a Secvelope-owned PreToolUse, SessionStart or Stop hook (as removeHook
// computes it): secvelope relocate re-pins only such a hook and never installs one where none was owned.
function hasOwnedHook(project) {
  const settings = readSettings(project);
  return Boolean(settings.value) && EVENTS.some(([event]) => ownedIn(eventGroups(settings.value, event)).length > 0);
}
// Read-only counterpart of installHook: reports whether an owned PreToolUse
// entry is present, and whether it is byte-identical to what installHook
// would write right now. Reuses installHook's own matching (readSettings,
// eventGroups, ownedIn, isCurrent, EVENTS, hookCommand, stableNodePath) so a
// caller (secvelope test) never re-implements the marker/matcher logic.
// It also reads .claude/settings.json, which Claude Code loads alongside the
// local file: "disableAllHooks": true in either one means Claude Code runs no
// hooks at all (disabledIn names the file). A settings.json that cannot be read
// is reported (sharedUnreadable), never taken as "nothing set there". User and
// managed settings are outside the project and are not read.
const LOCAL_SETTINGS = '.claude/settings.local.json', SHARED_SETTINGS = '.claude/settings.json';
const NODE_ENV_KEYS = ['NODE_OPTIONS', 'NODE_PATH'];
// A command hookCommand wrote: the quoted node path, the quoted bin path, then the rest (see quote()).
const COMMAND_PARTS = /^'((?:[^']|'\\'')*)' '((?:[^']|'\\'')*)' (.*)$/s;
// The missing-CLI guard hookCommand puts first: [ -x '<node>' ] && [ -f '<bin>' ] || { printf ...; exit N; }; .
// A command written before the guard existed has none and parses as the bare invocation.
const QUOTED = "'((?:[^']|'\\\\'')*)'";
const COMMAND_GUARD = new RegExp(`^\\[ -x ${QUOTED} \\] && \\[ -f ${QUOTED} \\] \\|\\| \\{ printf '%s\\\\n' '(?:[^']|'\\\\'')*' >&2; exit [02]; \\}; `, 's');
const unquote = text => text.replaceAll("'\\''", "'");
function commandParts(command) {
  if (typeof command !== 'string') return null;
  const guard = COMMAND_GUARD.exec(command);
  const match = COMMAND_PARTS.exec(guard ? command.slice(guard.at(0).length) : command);
  if (!match) return null;
  const parts = { node: unquote(match.at(1)), bin: unquote(match.at(2)), rest: match.at(3), guarded: Boolean(guard) };
  // A guard that tests other paths than the ones it runs is not a shape hookCommand writes.
  if (guard && (unquote(guard.at(1)) !== parts.node || unquote(guard.at(2)) !== parts.bin)) return null;
  return parts;
}
// Stale, not modified: the one owned entry for `event` is what installHook writes except for the pinned
// node path and/or the bin path (a node upgrade, a moved install), or it was written before the
// missing-CLI guard existed (unguarded, even with the same paths). Returns both pairs, else null.
// A hook installed before the Stop tally existed has no Stop entry at all: Claude Code still runs its
// PreToolUse and SessionStart entries, so that is stale too (noStop), and secvelope hook claude adds it.
function staleEntry(value, event, expected) {
  const groups = eventGroups(value, event), owned = ownedIn(groups);
  const want = commandParts(expected.command);
  if (event === 'Stop' && owned.length === 0 && want) return { nodeFrom: want.node, nodeTo: want.node, binFrom: want.bin, binTo: want.bin, noStop: true };
  if (owned.length !== 1) return null;
  const have = commandParts(owned.at(0).command);
  if (!have || !want || have.rest !== want.rest) return null;
  const unguarded = !have.guarded;
  if (!unguarded && have.node === want.node && have.bin === want.bin) return null;
  // An older Windows hook predates the explicit shell field. A different
  // shell remains a modified entry and is never classified as a stale pin.
  const oldShell = expected.shell === 'bash' && !Object.hasOwn(owned.at(0), 'shell') ? { shell: 'bash' } : {};
  if (!isDeepStrictEqual({ ...owned.at(0), ...oldShell, command: expected.command }, expected)) return null;
  if (!groups.some(group => group.matcher === '*' && Array.isArray(group.hooks) && group.hooks.length === 1 && isOwned(group.hooks.at(0)))) return null;
  return { nodeFrom: have.node, nodeTo: want.node, binFrom: have.bin, binTo: want.bin, ...(unguarded ? { unguarded: true } : {}) };
}
function inspect(project, { binPath, nodePath, execPath = process.execPath, candidates, versionOf, home = os.homedir() } = {}) {
  const real = assertProjectScope(project, home);
  const settings = readSettings(real);
  const value = settings.value || {};
  let shared = null, sharedUnreadable = null;
  try { shared = readSettings(real, 'settings.json').value; }
  catch (error) { sharedUnreadable = (error && error.publicMessage) || `${SHARED_SETTINGS} could not be read.`; }
  const disabledIn = value.disableAllHooks === true ? LOCAL_SETTINGS : shared && shared.disableAllHooks === true ? SHARED_SETTINGS : null;
  // Claude Code passes a settings file's "env" block to the commands it runs, hooks included, so a
  // node-affecting key there (NODE_OPTIONS can preload code, NODE_PATH changes module lookup) changes
  // how the hook's node runs in a way secvelope test does not reproduce.
  const nodeEnv = [];
  for (const [file, settingsValue] of [[LOCAL_SETTINGS, value], [SHARED_SETTINGS, shared]]) {
    const env = settingsValue && typeof settingsValue.env === 'object' && settingsValue.env && !Array.isArray(settingsValue.env) ? new Map(Object.entries(settingsValue.env)) : new Map();
    for (const key of NODE_ENV_KEYS) if (env.has(key) && env.get(key) !== '') nodeEnv.push({ key, file });
  }
  let pinned = nodePath;
  if (!pinned) { const stable = stableNodePath({ execPath, candidates, versionOf }); pinned = stable.nodePath; }
  const wanted = EVENTS.map(([event, timeout]) => [event, { type: 'command', ...(process.platform === 'win32' ? { shell: 'bash' } : {}), command: hookCommand({ nodePath: pinned, binPath, project: real, event: eventFlag(event) }), timeout }]);
  // The env key counts wherever Claude Code would read it (it merges env from both files).
  const envCurrent = currentEnvValue(value) === '1' || (Boolean(shared) && currentEnvValue(shared) === '1');
  // One record per project settings file that holds an owned entry. `current`
  // means byte-identical to what installHook writes (same matcher, one owned
  // entry per event); installedCommand is the literal PreToolUse command bytes
  // on disk. A caller must never execute installedCommand unless it equals
  // `command`: the owned marker is only a comment suffix any command can carry.
  const sources = [[LOCAL_SETTINGS, value], [SHARED_SETTINGS, shared]].filter(([, settingsValue]) => settingsValue)
    .map(([file, settingsValue]) => {
      const ownedPreToolUse = ownedIn(eventGroups(settingsValue, 'PreToolUse'));
      const current = envCurrent && wanted.every(([event, hook]) => isCurrent(settingsValue, event, hook));
      // Stale: every event's entry is current or differs only in its pinned paths, and at least one differs.
      const drifts = current || !envCurrent ? [] : wanted.map(([event, hook]) => (isCurrent(settingsValue, event, hook) ? 'current' : staleEntry(settingsValue, event, hook)));
      const stale = drifts.length && drifts.every(Boolean) ? drifts.find(entry => entry !== 'current') || null : null;
      return { file, owned: wanted.some(([event]) => ownedIn(eventGroups(settingsValue, event)).length > 0), current, stale: stale ? { file, ...stale } : null,
        installedCommand: ownedPreToolUse.length === 1 ? ownedPreToolUse.at(0).command : null, installedCount: ownedPreToolUse.length };
    }).filter(source => source.owned);
  const owned = sources.length > 0;
  const current = owned && sources.every(source => source.current);
  const status = !owned ? 'not-wired' : current ? 'pass' : 'fail';
  // Claude Code runs every matching hook but drops identical commands, so the
  // same current entry in both files is one hook. Otherwise installedCount
  // counts every owned PreToolUse entry it would run (more than 1: none vetted).
  const installedCount = current ? 1 : sources.reduce((sum, source) => sum + source.installedCount, 0);
  const single = sources.find(source => source.installedCount > 0);
  const installedCommand = current ? wanted.at(0).at(1).command : installedCount === 1 && single ? single.installedCommand : null;
  // `source` is the settings file the verdict is about: settings.local.json (which secvelope hook claude
  // manages) whenever it holds an owned entry, else settings.json (loaded by Claude Code, not managed).
  const source = sources.some(entry => entry.file === LOCAL_SETTINGS) || !owned ? LOCAL_SETTINGS : SHARED_SETTINGS;
  const files = owned ? sources.map(entry => entry.file) : [settings.file ? path.relative(real, settings.file) : LOCAL_SETTINGS];
  // drift says why a wired entry fails: 'stale' when every owned entry is current or only re-pinned
  // (Claude Code would still run it and it would still gate; it is not what the installer writes now),
  // 'modified' for any other difference. Neither is ever run by secvelope test.
  const drift = status !== 'fail' ? null : sources.every(entry => entry.current || entry.stale) ? 'stale' : 'modified';
  const staleInfo = drift === 'stale' ? sources.find(entry => entry.stale).stale : null;
  return { status, files, source, managed: source === LOCAL_SETTINGS, command: wanted.at(0).at(1).command, installedCommand, installedCount,
    disabledIn, sharedUnreadable, nodeEnv, drift, stale: staleInfo };
}
function hookSummary(result) {
  if (result.action === 'absent') return 'No Secvelope hook found; nothing changed.';
  if (result.action === 'removed') return `Removed Secvelope's Claude Code hook from ${result.file}; other settings were left as they were.`;
  const lines = [result.action === 'unchanged' ? `Claude Code hook already installed (unchanged): ${result.file}.` : `Claude Code hook installed: ${result.file} (PreToolUse on all tools, a SessionStart banner and a Stop session tally).`];
  for (const warning of result.warnings || []) lines.push(`warning: ${warning}`);
  lines.push('Claude Code reads hooks when a session starts; restart any session already open in this project.', 'next: claude');
  return lines.join('\n');
}

const INIT_SELF_TEST_TIMEOUT_MS = 5000;
// secvelope init's own self-test: pipes one synthetic PreToolUse "Read .env" payload
// through the exact installed hook command line, so the summary can show a person what claude will see
// the first time it tries to read a secret. The gate is path-only (it never opens a file), so this is
// safe even when the project has no real .env: no path in the fixture is ever read.
function initSelfTest({ command, project, timeoutMs = INIT_SELF_TEST_TIMEOUT_MS }) {
  const payload = {
    session_id: 'secvelope-init-self-test', transcript_path: '', cwd: project, permission_mode: 'default',
    hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: path.join(project, '.env') },
    tool_use_id: `toolu-init-selftest-${crypto.randomBytes(6).toString('hex')}`,
  };
  return new Promise(resolve => {
    const started = Date.now();
    let settled = false, timer;
    const done = result => { if (settled) return; settled = true; clearTimeout(timer); resolve({ ms: Date.now() - started, code: null, sentence: '', decisionId: payload.tool_use_id, ...result }); };
    let child;
    try { child = spawn(hookShell(), ['-c', command], { stdio: ['pipe', 'pipe', 'pipe'] }); }
    catch (error) { done({ error: error.message }); return; }
    timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* already gone */ } done({ error: 'timed out' }); }, timeoutMs);
    let stderr = '';
    child.stdout.on('data', () => {});
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.once('error', error => done({ error: error.message }));
    child.once('close', code => done({ code, sentence: stderr.trim() }));
    // A hook that exits before reading the probe (a broken pinned node) makes this write fail with
    // EPIPE. That is reported through the hook's exit below; unhandled, it would crash init.
    child.stdin.on('error', () => {});
    try { child.stdin.end(JSON.stringify(payload)); } catch { /* the close handler still fires */ }
  });
}

// The self-test's outcome is checked, never assumed: `ok self-test` and the first-block line must not
// print for a timeout, a crash, or exit 0 in enforce mode. A local policy in enforce mode must deny
// this probe with exit 2 and a deny sentence; a local policy in audit mode must record it (exit 0,
// no output) because audit records a policy deny and does not block it. Anything else means the hook is not actually enforcing,
// which is the entire point of the self-test.
// In audit mode, exit 0 with no output is also exactly what a hook that never reached the gate
// looks like (a pinned node that exits 0 silently, say), so audit additionally needs
// `recorded`: the signed decision record the gate wrote for this probe's own decisionId (see
// state.findDecision). Only an audit record of a deny that was let through proves the probe was
// checked; without it the self-test fails, exactly as a wrong exit code does in enforce mode.
function classifySelfTest({ mode, selfTest, recorded }) {
  if (!selfTest || selfTest.error) return { ok: false, reason: (selfTest && selfTest.error) || 'the self-test produced no result' };
  if (mode === 'enforce') {
    if (selfTest.code === 2 && typeof selfTest.sentence === 'string' && selfTest.sentence.startsWith('secvelope denied ')) return { ok: true };
    return { ok: false, reason: `expected exit 2 with a deny sentence in enforce mode, got exit ${selfTest.code === null ? 'none' : selfTest.code}${selfTest.sentence ? `: ${selfTest.sentence}` : ' and no output'}` };
  }
  if (mode === 'audit') {
    if (selfTest.code !== 0 || selfTest.sentence) return { ok: false, reason: `expected exit 0 with no output in audit mode (audit records this deny and does not block it), got exit ${selfTest.code === null ? 'none' : selfTest.code}${selfTest.sentence ? `: ${selfTest.sentence}` : ''}` };
    const checked = Boolean(recorded) && typeof selfTest.decisionId === 'string' && recorded.decisionId === selfTest.decisionId &&
      recorded.mode === 'audit' && recorded.originalDecision === 'deny' && recorded.effectiveDecision === 'allow';
    if (checked) return { ok: true };
    return { ok: false, reason: 'the hook exited 0 with no output, but no audit record of the probe was written, so the call never reached the gate' };
  }
  return { ok: false, reason: `the self-test has no defined outcome for mode ${mode}` };
}
// The interpreter a hook command pins: the first single-quoted word of the invocation hookCommand wrote,
// after its missing-CLI guard when there is one (see quote()).
function hookNodePath(command) {
  if (typeof command !== 'string') return null;
  const guard = COMMAND_GUARD.exec(command);
  const match = /^'((?:[^']|'\\'')*)' /.exec(guard ? command.slice(guard.at(0).length) : command);
  return match ? unquote(match.at(1)) : null;
}

module.exports = {
  hookShell,
  HOOK_DEADLINE_MS, HOOK_CODES, eventDeadlineMs, CORE_PREFIX_FALLBACKS, PLAIN_REASONS, REFUSAL_REASONS, NAME_STEPS, ENV_KEY,
  denyOutput, toGateCall, parseGateArgs, policySentence, hookSentence, plainReason, policyReason, targetOf, shownPath, resolvePattern, isRefusal,
  runGate, failure, installHook, removeHook, hookCommand, stableNodePath, detectClaude, assertProjectScope, gitExclude, hookSummary, quote,
  sessionBanner, cwdMovedSentence, detectProjectType, gitRootOf, initSelfTest, classifySelfTest, hookNodePath, inspect, isSelfTestSession,
  unsupportedEventSentence, unsupportedEventOutput, shownProjectPath, movedPhrase, hasOwnedHook, sessionOutsideProject,
  tallyDecisions, tallyLine, isMcpSession, ADVISORY_CODES,
};
