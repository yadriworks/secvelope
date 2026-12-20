// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// `ringwall check`: the agent-neutral gate. Any agent loop pipes exactly one tool call, in the generic
// shape agent-map.cjs documents, to `ringwall check` before it runs the call. The call is evaluated by
// this project's local gate service exactly as the Claude Code hook's calls are (same policy, same
// signed receipts). Exit 0 means allow; exit 2 means deny, with one sentence on stderr. Every failure
// (malformed input, an unknown tool kind, a gate that cannot start, the deadline) is a deny: exit 2.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const service = require('./service.cjs');
const state = require('./state.cjs');
const agentMap = require('./agent-map.cjs');
const claudeHook = require('./claude-hook.cjs');
const { describeError } = require('./messages.cjs');
const decisionClass = require('./decision-class.cjs');

const CHECK_DEADLINE_MS = 10000;
const STDIN_LIMIT = 1048576;
const STDIN_DEADLINE_MS = 3000;
const CALL_LIMIT_BYTES = 262144;
const STRING_LIMIT_UNITS = 100000;
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const AGENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const SENTENCE_LIMIT = 600;
const SEARCH_KINDS = new Set(['search', 'list']);
// A service of another build (RINGWALL_SERVICE_BUILD_MISMATCH: requestService asks no decision of it)
// is handled like a stopped one: ensureService replaces it, once, and the call is asked again.
const SERVICE_DOWN = new Set(['RINGWALL_SERVICE_NOT_RUNNING', 'RINGWALL_SERVICE_UNAVAILABLE', 'RINGWALL_SERVICE_STOPPING', 'RINGWALL_SERVICE_BUILD_MISMATCH']);
// Why ensureService left no service of this build: the reason the call is blocked, kept as it is.
const BUILD_REFUSALS = new Set(['RINGWALL_SERVICE_BUILD_BUSY', 'RINGWALL_SERVICE_BUILD_MISMATCH', 'RINGWALL_BUILD_UNREADABLE']);

const failure = claudeHook.failure;

// ------------------------------------------------------------------ output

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
function fit(build, target) {
  let shown = target, line = build(shown);
  while (line.length > SENTENCE_LIMIT && shown.length > 8) { shown = `${shown.slice(0, Math.max(8, shown.length - (line.length - SENTENCE_LIMIT) - 1))}…`; line = build(shown); }
  return line.length > SENTENCE_LIMIT ? line.slice(0, SENTENCE_LIMIT - 1) + '…' : line;
}
function subject(kind, target) { return `${kind || 'this call'}${target ? ` ${target}` : ''}`; }

// Failures of the check itself: the call was blocked because it could not be checked.
const CHECK_PHRASES = new Map([
  ['RINGWALL_CHECK_INPUT_INVALID', () => 'the input was not one JSON tool call in the documented shape (docs/any-agent.md)'],
  ['RINGWALL_CHECK_INPUT_TOO_LARGE', () => `the call is over the limit of ${STRING_LIMIT_UNITS} characters per value and 256 KB per call`],
  ['RINGWALL_CHECK_INPUT_UNSUPPORTED', () => 'that HTTP method is not supported by ringwall check'],
  ['RINGWALL_CHECK_ARGS_INVALID', () => 'the options are not ones ringwall check accepts (--project DIR, --session ID, --agent NAME, --json)'],
  ['RINGWALL_CHECK_PROJECT_MISSING', () => 'this project has no Ringwall state; run ringwall init in it'],
  ['RINGWALL_PROJECT_MOVED', claudeHook.movedPhrase],
  ['RINGWALL_CHECK_CWD_OUTSIDE', () => 'the command would run outside this project'],
  ['RINGWALL_GATE_UNAVAILABLE', detail => `the local gate is not running and did not start within ${detail.seconds} seconds, so the call could not be checked`],
  ['RINGWALL_CHECK_DEADLINE', detail => `the check did not finish within ${detail.seconds} seconds`],
  ['RINGWALL_GATE_RESPONSE_INVALID', () => 'the gate answered with something Ringwall does not accept'],
  ['RINGWALL_SERVICE_BUILD_BUSY', () => `the local gate was started less than ${service.REPLACE_MIN_AGE_MS / 1000} seconds ago by a different Ringwall build, so it was not replaced and the call was not checked`],
  ['RINGWALL_SERVICE_BUILD_MISMATCH', () => 'the local gate runs a different Ringwall build and was not replaced by one of this build, so the call was not checked'],
  ['RINGWALL_BUILD_UNREADABLE', () => 'Ringwall could not read its own installed files to tell which build it is (an install or upgrade may be in progress)'],
]);
const CHECK_CODES = Array.from(CHECK_PHRASES.keys()).concat(['RINGWALL_CHECK_TOOL_UNKNOWN']);
function blockedSentence(code, { kind, target, detail }) {
  if (code === 'RINGWALL_CHECK_TOOL_UNKNOWN') {
    return fit(shown => `ringwall denied ${subject(shown, '')}: this tool kind is not one ringwall check knows (${agentMap.KINDS.join(', ')}) (${code}). This is final; tell the user.`, (detail && detail.kind) || 'this call');
  }
  const phrase = CHECK_PHRASES.has(code) ? CHECK_PHRASES.get(code)(detail || {}) : `the gate could not record a decision (${code}), and calls stay blocked until it can`;
  const advice = ['RINGWALL_CHECK_INPUT_INVALID', 'RINGWALL_CHECK_INPUT_TOO_LARGE', 'RINGWALL_CHECK_INPUT_UNSUPPORTED', 'RINGWALL_CHECK_ARGS_INVALID'].includes(code) ? ' Tell the user.' :
    code === 'RINGWALL_SERVICE_BUILD_BUSY' ? ' Retry it in a few seconds; if this keeps happening, tell the user to run ringwall status.' :
      code === 'RINGWALL_PROJECT_MOVED' ? ' Tell the user to run ringwall relocate in the project folder.' : ' Tell the user to run ringwall status.';
  return fit(shown => `ringwall blocked ${subject(kind, shown)}: ${phrase} (${code}).${advice}`, target || '');
}

// A decision of the gate, as one agent-neutral sentence. A policy deny is final; a parser refusal
// (the call could not be checked in this form) is recoverable with a simpler form.
function decisionSentence({ kind, target, record, receipt, policy }) {
  const code = String(record.reasonCodes && record.reasonCodes[0] || 'POLICY_DENY');
  const rule = record.ruleId && record.ruleId !== code ? `, rule ${record.ruleId}` : '';
  const id = receipt && typeof receipt.hash === 'string' ? `, receipt ${receipt.hash.slice(0, 8)}` : '';
  if (claudeHook.isRefusal(code)) {
    const reason = claudeHook.REFUSAL_REASONS.get(code) || 'the command uses syntax Ringwall cannot check';
    return fit(shown => `ringwall couldn't check ${subject(kind, shown)}: ${reason} (${code}${id}). Tell the user, or use a simpler form.`, target);
  }
  if (SEARCH_KINDS.has(kind) && code === 'PATH_READDENY') {
    return fit(shown => `ringwall couldn't check ${subject(kind, shown)}: a secret pattern could match inside it (${code}${rule}${id}). Tell the user, or read specific files instead.`, target);
  }
  if (claudeHook.NAME_STEPS.has(record.ruleId)) {
    return fit(shown => `ringwall denied ${subject(kind, shown)}: ${claudeHook.PLAIN_REASONS.get(record.ruleId)} (${code}${rule}${id}). ${claudeHook.NAME_STEPS.get(record.ruleId)}`, target);
  }
  const pattern = claudeHook.resolvePattern(policy, record.policyPointer);
  return fit(shown => `ringwall denied ${subject(kind, shown)}: ${claudeHook.policyReason(code, pattern)} (${code}${rule}${id}). This is final; tell the user.`, target);
}

// ------------------------------------------------------------------ input

function deadlineFrom(raw) {
  const value = typeof raw === 'string' && /^\d{1,5}$/.test(raw) ? Number(raw) : NaN;
  return Number.isInteger(value) && value >= 1000 && value <= CHECK_DEADLINE_MS ? value : CHECK_DEADLINE_MS;
}
// --project DIR, --session ID, --agent NAME and --json, each at most once, in any order.
function parseCheckArgs(argv, env, cwd) {
  const seen = new Map();
  for (let index = 0; index < argv.length; index += 1) {
    const name = argv.at(index);
    if (name === '--json' && !seen.has(name)) { seen.set(name, true); continue; }
    const value = argv.at(index + 1);
    if (!['--project', '--session', '--agent', '--approval-token'].includes(name) || seen.has(name) || typeof value !== 'string' || !value || value.startsWith('--')) throw failure('RINGWALL_CHECK_ARGS_INVALID');
    seen.set(name, value); index += 1;
  }
  const agent = seen.get('--agent') || env.get('RINGWALL_AGENT') || 'agent';
  const session = seen.get('--session') || env.get('RINGWALL_SESSION') || null;
  if (!AGENT_PATTERN.test(agent) || (session !== null && !ID_PATTERN.test(session))) throw failure('RINGWALL_CHECK_ARGS_INVALID');
  const projectExplicit = seen.has('--project');
  const project = projectExplicit ? path.resolve(cwd, seen.get('--project')) : state.discoverProjectRoot(cwd);
  const approvalToken = seen.get('--approval-token') || env.get('RINGWALL_APPROVAL_TOKEN') || null;
  return { project, projectExplicit, agent, session, approvalToken, json: seen.has('--json') };
}
// The default session: one stable id per agent label and project, so every call of that agent in this
// project lands in one session in the receipts.
function defaultSession(agent, project) {
  return `${agent}-${crypto.createHash('sha256').update(project).digest('hex').slice(0, 12)}`;
}
async function readStdin(input) {
  const chunks = []; let length = 0;
  const timer = { id: null };
  const expired = new Promise((_, reject) => { timer.id = setTimeout(() => reject(failure('RINGWALL_CHECK_INPUT_INVALID')), STDIN_DEADLINE_MS); });
  const reading = (async () => {
    for await (const chunk of input) {
      length += chunk.length;
      if (length > STDIN_LIMIT) throw failure('RINGWALL_CHECK_INPUT_TOO_LARGE');
      chunks.push(chunk);
    }
  })();
  try { await Promise.race([reading, expired]); } finally { clearTimeout(timer.id); }
  // Bytes that are not UTF-8 would decode to U+FFFD, a different string from the one the agent acts on.
  // A byte order mark is refused too, as JSON text may not start with one.
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks))); } catch { throw failure('RINGWALL_CHECK_INPUT_INVALID'); }
}
function longestString(value, depth = 0) {
  if (typeof value === 'string') return value.length;
  if (depth > 40 || value === null || typeof value !== 'object') return 0;
  let longest = 0;
  for (const child of Object.values(value)) longest = Math.max(longest, longestString(child, depth + 1));
  return longest;
}
function shownTarget(kind, fields, gate, project, home) {
  if (kind === 'mcp') return `${fields.server}/${fields.name}`;
  if (kind === 'list') return claudeHook.shownPath(gate.toolInput.path, project, home);
  return claudeHook.targetOf(gate.toolName, gate.toolInput, project, home);
}

// ------------------------------------------------------------------- gate

function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
async function loadStateRetrying(project, attempts = 3, delayMs = 150) {
  for (let attempt = 1; ; attempt += 1) {
    try { return await state.loadState(project); }
    catch (error) { if (error.code !== 'RINGWALL_STATE_UNKNOWN' || attempt >= attempts) throw error; await sleep(delayMs); }
  }
}
async function evaluateOnce(project, call, remaining, approvalToken) {
  const timeoutMs = Math.floor(Math.max(100, Math.min(5000, remaining() - 500)));
  const headers = approvalToken ? { 'x-ringwall-approval-token': approvalToken } : undefined;
  return service.requestService(project, '/evaluate', { method: 'POST', body: call, headers, timeoutMs });
}
async function gateDecision({ project, call, ensureService, remaining, approvalToken }) {
  let answer;
  try { answer = await evaluateOnce(project, call, remaining, approvalToken); }
  catch (error) {
    if (SERVICE_DOWN.has(error.code)) {
      try { await ensureService(project, { deadlineMs: Math.max(1000, remaining() - 1000), probeTimeoutMs: 2000 }); }
      catch (error) { throw BUILD_REFUSALS.has(error.code) ? error : failure('RINGWALL_GATE_UNAVAILABLE'); }
      answer = await evaluateOnce(project, call, remaining, approvalToken);
    } else if (error.code === 'RINGWALL_STATE_UNKNOWN') {
      await sleep(150);
      answer = await evaluateOnce(project, call, remaining, approvalToken);
    } else throw error;
  }
  const { record, receipt } = answer || {};
  if (!record || !receipt || record.decisionId !== call.decisionId || record.sessionId !== call.sessionId || record.toolName !== call.toolName ||
      receipt.committed !== true || receipt.eventId !== call.decisionId || !['allow', 'deny', 'approval-required'].includes(record.effectiveDecision)) throw failure('RINGWALL_GATE_RESPONSE_INVALID');
  return answer;
}

// ------------------------------------------------------------------- main

async function runCheck({ argv, ensureService, env = process.env, stdin = process.stdin, home = os.homedir(), cwd = process.cwd() }) {
  const envMap = new Map(Object.entries(env || {}));
  const deadline = deadlineFrom(envMap.get('RINGWALL_CHECK_DEADLINE_MS'));
  const started = Date.now(), remaining = () => deadline - (Date.now() - started);
  const json = argv.includes('--json');
  let context = { kind: '', gateTool: null, target: '', session: null };
  const emitDeny = (code, sentence, extra = {}) => {
    const body = { decision: 'deny', code, ruleId: null, reason: sentence, receipt: null, layer: 'check', tool: context.kind || null, gateTool: context.gateTool, session: context.session, ...extra };
    finish(2, json ? `${JSON.stringify(body)}\n` : '', `${sentence}\n`);
  };
  const guard = error => {
    const code = error && typeof error.code === 'string' && /^(RINGWALL_|RECEIPT_|GATE_|POLICY_)[A-Z0-9_]+$/.test(error.code) ? error.code : 'RINGWALL_GATE_UNAVAILABLE';
    // An error's own detail (the recorded folder of a moved project) goes first: seconds and kind keep their values.
    const own = error && error.detail && typeof error.detail === 'object' && !Array.isArray(error.detail) ? error.detail : {};
    emitDeny(code, blockedSentence(code, { ...context, detail: { ...own, seconds: Math.round(deadline / 1000), kind: error && error.kind } }));
  };
  process.on('uncaughtException', guard); process.on('unhandledRejection', guard);
  setTimeout(() => guard(failure('RINGWALL_CHECK_DEADLINE')), deadline);
  try {
    const args = parseCheckArgs(argv, envMap, cwd);
    const call = agentMap.readCall(await readStdin(stdin));
    context.kind = call.kind;
    let loaded;
    try { loaded = await loadStateRetrying(args.project); }
    catch (error) { throw ['RINGWALL_STATE_INCOMPLETE', 'ENOENT', 'ENOTDIR', 'RINGWALL_PROJECT_INVALID'].includes(error.code) ? failure('RINGWALL_CHECK_PROJECT_MISSING') : error; }
    const project = loaded.project;
    let baseDir = project;
    if (!args.projectExplicit) {
      try {
        const realCwd = fs.realpathSync(path.resolve(cwd));
        const rel = path.relative(project, realCwd);
        if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) baseDir = realCwd;
      } catch { /* fall back to project root */ }
    }
    const gate = agentMap.toGateTool(call, project, baseDir);
    context = { ...context, gateTool: gate.toolName, target: shownTarget(call.kind, call.fields, gate, project, home), session: args.session || defaultSession(args.agent, project) };
    const gateCall = { decisionId: `rw-${crypto.randomUUID()}`, sessionId: context.session, toolName: gate.toolName, toolInput: gate.toolInput, occurredAt: new Date().toISOString() };
    if (Buffer.byteLength(JSON.stringify(gateCall)) > CALL_LIMIT_BYTES || longestString(gate.toolInput) > STRING_LIMIT_UNITS) throw failure('RINGWALL_CHECK_INPUT_TOO_LARGE');
    // As with the Claude Code hook, a shell cwd is never authority for a path: outside the project it
    // is refused; moved inside the project it cannot be checked (relative paths resolve at the root).
    if (call.kind === 'shell' && typeof call.fields.cwd === 'string') {
      let real;
      // Resolved physically by the OS, unnormalized, so 'link/..' is the directory the shell would enter.
      const given = call.fields.cwd;
      // Win32 collapses parent components before following links. A Bash
      // process can interpret them differently, so refuse an ambiguous cwd.
      if (process.platform === 'win32' && given.split(/[\\/]/).includes('..')) throw failure('RINGWALL_CHECK_CWD_OUTSIDE');
      try { real = fs.realpathSync.native(path.isAbsolute(given) ? given : `${project}${path.sep}${given}`); } catch { real = null; }
      const inside = real ? path.relative(project, real) : null;
      if (inside === null || inside.startsWith('..') || path.isAbsolute(inside)) throw failure('RINGWALL_CHECK_CWD_OUTSIDE');
      if (inside !== '') {
        return emitDeny('RINGWALL_CHECK_CWD_MOVED', fit(shown => `ringwall couldn't check this command because its working directory is ${shown}, not the project root (RINGWALL_CHECK_CWD_MOVED). Tell the user, or run it from the project root.`, inside));
      }
    }
    const answer = await gateDecision({ project, call: gateCall, ensureService, remaining, approvalToken: args.approvalToken });
    const { record, receipt } = answer;
    const code = record.reasonCodes && record.reasonCodes[0] ? String(record.reasonCodes[0]) : null;
    const cls = decisionClass.classify(record);
    const fields = { code, ruleId: record.ruleId || null, receipt: typeof receipt.hash === 'string' ? receipt.hash : null, layer: record.layer || null, mode: record.mode || null, tool: call.kind, gateTool: gate.toolName, session: context.session, decisionId: gateCall.decisionId, class: cls };
    let policy = null;
    const sentence = () => { return decisionSentence({ kind: call.kind, target: context.target, record, receipt, policy }); };
    if (record.effectiveDecision === 'allow') {
      // A recording mode lets a would-deny (a policy rule) and a ran-unchecked call (one the gate
      // could not read) through and records them; the agent is told it was not blocked. wouldDeny
      // is true for both: enforce would deny either. An advisory code (SUBPROCESS_AUDIT,
      // UNKNOWN_TOOL_AUDIT, content-guardrail advisories) is an allow in every mode: recorded only.
      const wouldDeny = cls === 'would-deny' || cls === 'ran-unchecked';
      if (wouldDeny) { try { policy = (await state.loadState(project)).policy; } catch { /* the sentence omits the pattern */ } }
      // A content-guardrail advisory (personal data kept on this machine, a family set to audit, an
      // input not fully read) is said once on stderr, so a recorded finding is never silent.
      const guardNote = cls === 'advisory' && code && code.startsWith('GUARDRAIL_') ? `ringwall recorded ${subject(call.kind, context.target)} (${code}): ${describeError(code).message}` : '';
      const note = cls === 'would-deny' ? `ringwall ${record.mode || 'audit'}: would deny ${subject(call.kind, context.target)} (${code || 'POLICY_DENY'}); recorded, not blocked.`
        : cls === 'ran-unchecked' ? `ringwall ${record.mode || 'audit'}: couldn't check ${subject(call.kind, context.target)} (${code || 'GATE_UNCHECKED'}); it ran unchecked and was recorded.` : guardNote;
      return finish(0, json ? `${JSON.stringify({ decision: 'allow', ...fields, reason: wouldDeny ? sentence() : null, wouldDeny })}\n` : '', note ? `${note}\n` : '');
    }
    if (record.effectiveDecision === 'approval-required') {
      const approvalId = answer.approval ? answer.approval.approvalId : null;
      const expiresAt = answer.approval ? answer.approval.expiresAt : null;
      const why = typeof answer.reason === 'string' && answer.reason ? answer.reason : 'Human approval required by policy.';
      const shortReceipt = typeof receipt.hash === 'string' ? receipt.hash.slice(0, 8) : '';
      const line = `ringwall requires human approval for ${subject(call.kind, context.target)}: ${why} (APPROVAL_REQUIRED${approvalId ? `, approval ${approvalId}` : ''}${shortReceipt ? `, receipt ${shortReceipt}` : ''}).${approvalId ? ` Approve with: ringwall approve ${approvalId}` : ''}`;
      return finish(3, json ? `${JSON.stringify({ decision: 'approval-required', approvalId, expiresAt, ...fields, reason: line })}\n` : '', `${line}\n`);
    }
    try { policy = (await state.loadState(project)).policy; } catch { /* the sentence omits the pattern */ }
    const line = sentence();
    return finish(2, json ? `${JSON.stringify({ decision: 'deny', ...fields, reason: line })}\n` : '', `${line}\n`);
  } catch (error) { return guard(error); }
}

module.exports = { CHECK_DEADLINE_MS, CHECK_CODES, runCheck, parseCheckArgs, defaultSession, blockedSentence, decisionSentence };
