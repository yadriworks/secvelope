// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('./private-fs.cjs');
// `secvelope observe`: a live, read-only view of the calls in this project
// that reach Secvelope. Two sources, both read in the formats their writers
// already use, never changed here:
//   - the gate's signed receipt store (every tool-call decision from the
//     Claude Code hook, `secvelope check` and SDK integrations), read segment
//     by segment with the core's lock-free reader (receipts.readSegment),
//     which verifies every row and never takes the writer lock;
//   - the run event files .secvelope/runs/<runId>.ndjson that lib/events.cjs
//     writes for `secvelope run` workloads, followed as they grow.
// Receipts record the tool, the decision and the rule, never the path or the
// command, so a gate line never shows a target: only what the store holds.
// Run events show no workload output text either (it can be file contents):
// a stderr line the kernel refused (inferred from EACCES/EROFS) shows only
// the path found in it, redacted and cut to width, never the line. A run's
// ruleset is shown as requested; only a run.finished with kernel.restricted:
// true confirms it, and one with refused.code shows the refusal. The finished
// count is the run's own (denials.count, stdout and stderr lines), when the
// event carries one. Any event type events.cjs does not write today
// is shown generically, so new kinds (network connections, say) appear as
// soon as a writer emits them.
// Mechanism: fs.watch on .secvelope (recursive where the platform has it) plus
// a stat-only poll as the fallback. The store is read only when its files
// changed; an idle observe only stats a handful of files. Observe never
// writes to .secvelope and never takes the gate's writer lock, so the gate
// never waits for it.
const fs = require('node:fs');
const path = require('node:path');
const { receipts } = require('@yadriworks/secvelope-core');
const claudeHook = require('./claude-hook.cjs');
const runsLib = require('./runs.cjs');
const standard = require('./standard.cjs');
const { policyDigest } = require('./policy-digest.cjs');
const state = require('./state.cjs');
const { redactErrorText } = require('./redact-error.cjs');
const { renderSafe } = require('./render-safe.cjs');
const decisionClass = require('./decision-class.cjs');

const SCHEMA = 'secvelope.observe/1';
const POLL_MS = 250;            // poll interval when fs.watch is unavailable
const SAFETY_POLL_MS = 1000;    // poll interval behind a working fs.watch
const SETTLE_MS = 40;           // coalesces a burst of watch events into one read
const GATE_READ_GAP_MS = 250;   // at most four store reads a second, however busy the gate is
const TARGET_WIDTH = 80, DETAIL_WIDTH = 160, TOOL_WIDTH = 48, FIELD_WIDTH = 40;
const READ_CHUNK_BYTES = 1048576;
const MAX_HISTORY_SEGMENTS = runsLib.MAX_SEGMENTS_READ;
const RUN_FILE_RE = /^([0-9a-f]{32})\.(json|ndjson)$/;
const ID_GRAMMAR = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const LOCK_BUSY_NOTICE_AFTER = 3;
const HELP = [
  'secvelope observe [<run or session id prefix>] [--since DURATION|ISO] [--project DIR] [--json]',
  '  Streams the calls in this project that reach Secvelope, live: each tool-call decision the gate signed',
  '  (Claude Code hook, secvelope check, SDK integrations; allowed and denied) and each event of a',
  '  secvelope run workload. Ctrl-C stops it.',
  '  no id        everything in the project, from now (--since 10m, 2h, 1d or an ISO time replays history first)',
  '  id prefix    one gate session or one run: its history so far, then live; a run exits when it finishes',
  '  --json       one JSON object per event (fields: docs/observe.md)',
  '  Receipts record the tool, the decision and the rule, not the path or command; workload output text is',
  '  never shown. Colour marks DENIED only, and is off when NO_COLOR is set or output is not a terminal.',
].join('\n');

// ------------------------------------------------------------------ text

// Everything shown that came from outside the store's fixed vocabulary has its control, C1 and
// bidirectional characters made visible (lib/render-safe.cjs), goes through the event log's redactor,
// then is cut to `width` characters.
function clean(text, width) {
  const redacted = redactErrorText(renderSafe(String(text)), { maxLen: 65536 }).replace(/\s+/g, ' ').trim();
  return redacted.length > width ? `${redacted.slice(0, width - 1)}…` : redacted;
}
// Plain reasons come from the gate's own sentences, worded for this view.
function neutral(text) {
  return String(text).replace(/the agent's protections/g, "the agent's Secvelope settings").replace(/protect\w*/gi, 'guard').replace(/\bsecur\w*/gi, 'safe');
}
function pad2(value) { return String(value).padStart(2, '0'); }
function clock(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '--:--:--';
  return `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}
function shortRuleId(ruleId) {
  const match = /^(R-[A-Za-z0-9]+-)([0-9a-f]+)$/.exec(ruleId);
  return match ? `${match.at(1)}${match.at(2).slice(0, 8)}` : clean(ruleId, FIELD_WIDTH);
}
function codeError(code) { const error = new Error(code); error.code = code; return error; }

// ---------------------------------------------------------------- --since

const UNIT_MS = new Map([['s', 1000], ['m', 60000], ['h', 3600000], ['d', 86400000]]);
// A duration (30s, 10m, 2h, 1d) back from now, or an ISO date/time. NaN when
// the value is neither; the CLI turns that into a usage error.
function parseSince(value, now = Date.now()) {
  if (value === undefined || value === null) return null;
  const duration = /^(\d{1,6})(s|m|h|d)$/.exec(value);
  if (duration) return now - Number(duration.at(1)) * UNIT_MS.get(duration.at(2));
  if (/^\d{4}-\d{2}-\d{2}([T ][0-9:.]+(Z|[+-]\d{2}:?\d{2})?)?$/.test(value)) {
    const at = Date.parse(value);
    if (Number.isFinite(at)) return at;
  }
  return NaN;
}

// ------------------------------------------------------------ gate events

function agentLabel(sessionId) { return runsLib.agentOf(sessionId); }
// Advisory codes: recorded in enforce mode without blocking the call.
const ADVISORY_REASONS = new Map([
  ['SUBPROCESS_AUDIT', 'it starts programs whose file access the gate cannot see'],
  ['UNKNOWN_TOOL_AUDIT', 'the tool is not on the allowed list'],
  ['GUARDRAIL_PII_LOCAL', 'the input holds personal data, in a call not classified as sending data off the machine'],
  ['GUARDRAIL_PII_AUDIT', 'the input holds personal data (pii set to audit)'],
  ['GUARDRAIL_INJECTION_AUDIT', 'the input holds a listed prompt-injection phrasing (injection set to audit)'],
  ['GUARDRAIL_CONTENT_UNSAFE_AUDIT', 'the input holds a listed unsafe-content phrasing (unsafe set to audit)'],
  ['GUARDRAIL_UNSCANNED', 'the content check could not read all of the input'],
]);
// Only a path or command rule has a pattern worth showing. A self-protection pointer (/hard/...)
// names a built-in entry or rule, not a policy pattern, and is shown as "self-protection".
const PATTERN_POINTER = /^\/(dataAccess|toolActions)\//;
const SELF_PROTECTION_POINTER = /^\/hard\//;
function reasonFor(code, pattern, info) {
  if (!code) return null;
  if (ADVISORY_REASONS.has(code)) return ADVISORY_REASONS.get(code);
  if (claudeHook.isRefusal(code)) return neutral(claudeHook.REFUSAL_REASONS.get(code) || 'the call uses a form the gate cannot check');
  if (info && info.reason) return neutral(info.reason);
  return neutral(claudeHook.policyReason(code, pattern));
}
// One receipt record (already verified) as an observe event.
// counted: whether the tally counts this decision (decision-class.cjs createCounter): false for
// Secvelope's own sessions and for an MCP gateway receipt folded into the hook receipt of the same call.
function gateEvent(record, row, policyView, counted = true) {
  const code = Array.isArray(record.reasonCodes) && record.reasonCodes.length ? String(record.reasonCodes.at(0)) : null;
  const current = Boolean(policyView.digest) && record.policyDigest === policyView.digest;
  const selfProtection = typeof record.policyPointer === 'string' && SELF_PROTECTION_POINTER.test(record.policyPointer);
  const pattern = selfProtection ? 'self-protection'
    : current && typeof record.policyPointer === 'string' && PATTERN_POINTER.test(record.policyPointer) ? claudeHook.resolvePattern(policyView.policy, record.policyPointer) : null;
  let info = null;
  if ((current || selfProtection) && code) { try { info = standard.ruleInfo(policyView.policy, record.policyPointer, code); } catch (_) { info = null; } }
  const flagged = record.originalDecision === 'deny';
  return {
    schema: SCHEMA, source: 'gate', type: 'gate.decision', at: record.occurredAt,
    sessionId: record.sessionId, agent: agentLabel(record.sessionId), selfTest: claudeHook.isSelfTestSession(record.sessionId), runId: null,
    tool: clean(record.toolName, TOOL_WIDTH), target: null,
    decision: record.effectiveDecision, originalDecision: record.originalDecision, class: decisionClass.classify(record), counted: counted !== false,
    mode: record.mode || null, layer: record.layer || null,
    reasonCode: code, ruleId: record.ruleId || null, policyPointer: record.policyPointer || null,
    policyPattern: pattern ? clean(pattern, TARGET_WIDTH) : null, policyCurrent: current,
    owasp: info && Array.isArray(info.risks) ? info.risks.slice() : [],
    reason: flagged ? reasonFor(code, pattern, info) : null,
    receiptId: typeof row.hash === 'string' ? row.hash : null, decisionId: record.decisionId,
  };
}

// ------------------------------------------------------------- run events

const OUTPUT_TYPES = new Set(['workload.stdout', 'workload.stderr']);
const GENERIC_SKIP = new Set(['at', 'runId', 'type', 'policySha256', 'policySource', 'decision', 'denied', 'allowed', 'note', 'deniedPathsObservable']);
// Keys that can hold file contents or workload output are never shown.
const CONTENT_KEY = /^(text|content|contents|data|body|output|stdout|stderr|value|payload|bytes)$/i;
const PATH_PATTERNS = [
  /\bopen ['"]([^'"\n]{1,512})['"]/,
  /(?:Permission denied|Read-only file system): ['"]([^'"\n]{1,512})['"]/,
  /(?:cannot create|can't create|cannot open|can't open|cannot remove|cannot touch) ['"]?([^'":\n]{1,512}?)['"]?: (?:Permission denied|Read-only file system)/,
  /^(?:[A-Za-z0-9_.-]{1,64}: )?(?:line \d+: )?([^:\s][^:\n]{0,511}): (?:Permission denied|Read-only file system)/,
];
// Only something shaped like a path is ever taken from a line: no spaces,
// quotes or `=`, and at least one `/` or `.`, so neither a line of output text
// nor a bare word such as a token value passes for one.
const PATH_SHAPE = /^[A-Za-z0-9._~@%+,\/-]{1,512}$/;
const PATH_MARK = /[/.]/;
function refusedPath(text) {
  for (const pattern of PATH_PATTERNS) {
    const match = pattern.exec(text);
    if (!match) continue;
    const found = match.at(1).trim();
    if (!PATH_SHAPE.test(found) || !PATH_MARK.test(found)) continue;
    return found.startsWith('/workspace/') ? found.slice('/workspace/'.length) : found;
  }
  return null;
}
const REFUSAL_CODE = /^[A-Z][A-Z0-9_]{1,80}$/;
function plainObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
// What a run.finished event (or, synthesized, the run report) says about the
// kernel: whether the launcher confirmed the ruleset, the refusal code, and
// the run's own denial count. Only denials.count is read: denials.first can be
// a path found on stdout, and observe never shows one.
function finishFacts(source) {
  const entries = new Map(Object.entries(plainObject(source) ? source : {}));
  const kernel = entries.get('kernel'), refused = entries.get('refused'), denials = entries.get('denials');
  const code = plainObject(refused) ? refused.code : undefined;
  const count = plainObject(denials) ? denials.count : undefined;
  return { observation: runsLib.openObservation(denials), restricted: plainObject(kernel) && kernel.restricted === true, refused: typeof code === 'string' && REFUSAL_CODE.test(code) ? { code } : null,
    count: Number.isSafeInteger(count) && count >= 0 ? count : null };
}
function genericDecision(raw) {
  const entries = new Map(Object.entries(raw));
  const value = entries.get('decision');
  if (typeof value === 'string') {
    const lower = value.toLowerCase();
    if (['deny', 'denied', 'refused', 'refuse', 'blocked', 'block', 'reject', 'rejected'].includes(lower)) return 'deny';
    if (['allow', 'allowed', 'permit', 'permitted'].includes(lower)) return 'allow';
  }
  if (entries.get('denied') === true || entries.get('allowed') === false) return 'deny';
  if (entries.get('allowed') === true || entries.get('denied') === false) return 'allow';
  return null;
}
// The field an event names its object by: a path, a URL, host:port, or a command.
function genericTarget(raw) {
  const entries = new Map(Object.entries(raw));
  for (const key of ['target', 'path', 'url']) if (typeof entries.get(key) === 'string' && entries.get(key)) return { keys: [key], value: clean(entries.get(key), TARGET_WIDTH) };
  const host = entries.get('host');
  if (typeof host === 'string' && host) {
    const port = entries.get('port');
    return { keys: ['host', 'port'], value: clean(Number.isInteger(port) || typeof port === 'string' ? `${host}:${port}` : host, TARGET_WIDTH) };
  }
  if (typeof entries.get('command') === 'string' && entries.get('command')) return { keys: ['command'], value: clean(entries.get('command'), TARGET_WIDTH) };
  return { keys: [], value: null };
}
// An event type observe does not know shows values only for these keys; any
// other field shows its name alone (a token, an env line or a message could
// be in it, in a shape the redactor does not know).
const DETAIL_VALUE_KEYS = new Set(['target', 'path', 'url', 'host', 'port', 'pid', 'errno', 'code', 'rule']);
function genericDetail(raw, used) {
  const parts = [];
  for (const [key, value] of Object.entries(raw)) {
    if (GENERIC_SKIP.has(key) || used.includes(key) || CONTENT_KEY.test(key) || !/^[A-Za-z][A-Za-z0-9_.-]{0,39}$/.test(key)) continue;
    if (value === null || value === undefined) continue;
    if (!DETAIL_VALUE_KEYS.has(key)) parts.push(key);
    else if (typeof value === 'string') parts.push(`${key}=${clean(value, ['path', 'url', 'target', 'host'].includes(key) ? TARGET_WIDTH : FIELD_WIDTH)}`);
    else if (typeof value === 'number' || typeof value === 'boolean') parts.push(`${key}=${value}`);
    else if (Array.isArray(value)) parts.push(`${key}=[${value.length}]`);
    else parts.push(key);
  }
  const joined = parts.join(' ');
  return joined ? (joined.length > DETAIL_WIDTH ? `${joined.slice(0, DETAIL_WIDTH - 1)}…` : joined) : null;
}
// One parsed NDJSON record as an observe event. `run` carries per-run counts.
function runEvent(raw, runId, run) {
  const entries = new Map(Object.entries(raw));
  const type = typeof entries.get('type') === 'string' && entries.get('type') ? clean(entries.get('type'), FIELD_WIDTH) : 'unknown';
  const at = typeof entries.get('at') === 'string' ? entries.get('at') : new Date().toISOString();
  const base = { schema: SCHEMA, source: 'run', type, at, sessionId: null, agent: null, runId };
  if (/^kernel\.(linux|macos)\.(closed|refused)$/.test(type)) {
    run.finished = true;
    return { ...base, decision: null, target: null, detail: entries.get('code') === 'END' ? 'ended' : 'stopped' };
  }
  if (type === 'kernel.linux.ready' && entries.get('code') === 'HOOK_VERIFIED')
    return { ...base, decision:null, target:'Landlock', detail:'seccomp and hook checked · partial visibility' };
  if (type === 'kernel.macos.edit' && ['SAVED','REJECTED'].includes(entries.get('code')))
    return { ...base, decision:null, target:'project edit', detail:entries.get('code') === 'SAVED' ? 'saved to original file' : 'save failed' };
  if (type === 'kernel.macos.ready' && entries.get('code') === 'MONITOR_VERIFIED')
    return { ...base, decision:null, target:'macOS sandbox', detail:'denial monitor and hook checked' };
  if (type === 'proxy.blocked' && entries.get('code') === 'HOST_POLICY' && entries.get('decision') === 'deny')
    return { ...base, decision:'deny', target:'HTTPS', detail:'proxy refused request' };
  if (type === 'kernel.macos.blocked') {
    const code = entries.get('code');
    const target = entries.get('target');
    const valid = typeof code === 'string' && /^[a-z0-9-]{1,56}$/.test(code) &&
      ['protected .env','private policy state','project','outside project','operating system','network'].includes(target);
    if (valid && entries.get('decision') === 'deny')
      return { ...base, decision: 'deny', target, detail: code, evidence: 'macos-sandbox-log', complete: false };
    return { ...base, decision: null, target: null, detail: 'invalid monitor record' };
  }
  if (type === 'kernel.ruleset') {
    const rules = entries.get('rules');
    const sha = entries.get('policySha256');
    return { ...base, decision: null, target: null, rules: Array.isArray(rules) ? rules.length : null,
      policySha256: typeof sha === 'string' ? clean(sha, 64) : null, policySource: typeof entries.get('policySource') === 'string' ? clean(entries.get('policySource'), 16) : null,
      confirmed: false };
  }
  if (OUTPUT_TYPES.has(type)) {
    // Only stderr carries the workload's own error for a refused access;
    // stdout is output (file contents, logs) and is never read for one.
    const text = typeof entries.get('text') === 'string' ? entries.get('text') : '';
    const inferred = type === 'workload.stderr' && runsLib.isInferredKernelBlock(text);
    if (inferred) run.inferred += 1;
    const found = inferred ? refusedPath(text) : null;
    return { ...base, stream: type === 'workload.stdout' ? 'stdout' : 'stderr', bytes: Buffer.byteLength(text, 'utf8'),
      inferred, decision: null, target: found ? clean(found, TARGET_WIDTH) : null };
  }
  if (type === 'run.finished') {
    run.finished = true;
    const exitCode = entries.get('exitCode'), signal = entries.get('signal');
    const facts = finishFacts(raw);
    // The run's own count when the event carries one; older streams fall back to the stderr access lines seen.
    return { ...base, decision: null, target: null, exitCode: Number.isInteger(exitCode) ? exitCode : null,
      signal: typeof signal === 'string' ? clean(signal, 16) : null, inferredKernelBlocks: facts.count !== null ? facts.count : run.inferred, ...facts.observation, eventsRecorded: true, synthesized: false,
      restricted: facts.restricted, refused: facts.refused, inferredFrom: facts.observation ? 'workload-output' : facts.count !== null ? 'run' : 'stderr-events' };
  }
  const target = genericTarget(raw);
  return { ...base, decision: genericDecision(raw), target: target.value, detail: genericDetail(raw, target.keys) };
}
function noticeEvent(type, code, message, extra = {}) {
  return { schema: SCHEMA, source: 'observe', type, at: new Date().toISOString(), code, message, ...extra };
}

// ------------------------------------------------------------ human lines

function paintDenied(color) { return color ? '\u001b[31mDENIED\u001b[0m' : 'DENIED'; }
function whoOf(event) {
  if (event.source === 'run') return `run ${event.runId.slice(0, 8)}`;
  if (event.agent) return event.agent;
  if (event.selfTest) return 'self-test';
  return `session ${clean(event.sessionId, 12)}`;
}
// Keep raw inputs, filenames, shell text and provider payloads out of the live list.
function trustLine(event) {
  const label = event.decision === 'allow' ? 'ALLOWED' : event.decision === 'deny' ? 'BLOCKED' : 'APPROVAL REQUIRED';
  const detail = event.originalDecision !== event.decision || event.class === 'advisory' || event.class === 'ran-unchecked'
    ? ' · ' + event.class : '';
  const code = event.reasonCode && /^[A-Z][A-Z0-9_]{0,79}$/.test(event.reasonCode) ? ' · ' + event.reasonCode : '';
  const receipt = event.receiptId ? ' · receipt ' + event.receiptId.slice(0,8) : '';
  const who = event.selfTest ? 'self-test' : whoOf(event);
  return clock(event.at) + '  ' + label.padEnd(17) + '  ' + who + '  ' + event.tool + ' · ' +
    (event.mode || 'unknown mode') + detail + code + receipt;
}
function gateLine(event, color) {
  const head = `${clock(event.at)}  ${whoOf(event)}  ${event.tool}`;
  const receipt = event.receiptId ? `receipt ${event.receiptId.slice(0, 8)}` : 'no receipt id';
  if (event.decision === 'allow' && event.originalDecision === 'allow') return `${head}  allowed · ${receipt}`;
  const bits = [event.reasonCode || 'POLICY_DENY'];
  if (event.ruleId && event.ruleId !== event.reasonCode) bits.push(`rule ${shortRuleId(event.ruleId)}`);
  if (event.policyPattern) bits.push(`matched "${event.policyPattern}"`);
  if (event.owasp.length) bits.push(`OWASP ${event.owasp.join(' ')}`);
  bits.push(receipt);
  const why = `${event.reason ? `${event.reason} ` : ''}(${bits.join(' · ')})`;
  if (event.decision === 'approval-required') return head + '  APPROVAL REQUIRED  ' + why;
  if (event.decision === 'deny') return `${head}  ${paintDenied(color)}  ${why}`;
  if (event.class === 'ran-unchecked') return `${head}  ran unchecked (${event.mode || 'audit'} mode: allowed; enforce would deny it)  ${why}`;
  if (event.class === 'would-deny') return `${head}  would be denied (${event.mode || 'audit'} mode: allowed)  ${why}`;
  return `${head}  allowed · advisory ${event.reasonCode || 'POLICY_DENY'}: ${event.reason || 'recorded, not blocked'} · ${receipt}`;
}
function runLine(event, color) {
  const head = `${clock(event.at)}  ${whoOf(event)}`;
  if (event.type === 'kernel.macos.blocked' && event.evidence === 'macos-sandbox-log')
    return `${head}  macOS kernel  ${event.target}  ${paintDenied(color)}  ${event.detail} (local sandbox log)`;
  if (event.type === 'kernel.ruleset') {
    const policy = event.policySha256 ? ` · ${event.policySource || 'local'} policy ${event.policySha256.slice(0, 8)}` : '';
    return `${head}  started  ${event.rules === null ? 'kernel ruleset requested' : `${event.rules} kernel rule${event.rules === 1 ? '' : 's'} requested`}${policy}`;
  }
  if (OUTPUT_TYPES.has(event.type)) {
    // Output text is never shown; only an access the kernel refused gets a
    // line, naming the path found in it and nothing else from the line.
    if (!event.inferred) return null;
    return `${head}  access  ${event.target || '(path not recognised)'}  HINT  unverified permission error on ${event.stream}`;
  }
  if (event.type === 'run.finished') {
    const source = event.synthesized ? ' · from the run report; no events were recorded' : '';
    // A refusal wins over everything else on the event: the workload never ran under a confirmed ruleset.
    if (event.refused) return `${head}  finished  refused (${event.refused.code}) · kernel ruleset not confirmed${source}`;
    const outcome = event.exitCode !== null ? `exit ${event.exitCode}` : event.signal ? `stopped by ${event.signal}` : 'no exit code recorded';
    const confirmed = event.restricted === true ? ' · kernel ruleset confirmed' : '';
    const blocks = Number.isSafeInteger(event.observedOpenFailures) ? ' · ' + runsLib.openPhrase(event.observedOpenFailures)
      : event.inferredKernelBlocks ? ` · ${event.inferredKernelBlocks} permission error hint${event.inferredKernelBlocks === 1 ? '' : 's'} in workload output` : event.restricted ? ' · output only · incomplete coverage' : '';
    return `${head}  finished  ${outcome}${confirmed}${blocks}${source}`;
  }
  const decision = event.decision === 'deny' ? `  ${paintDenied(color)}` : event.decision === 'allow' ? '  allowed' : '';
  return `${head}  ${event.type}${event.target ? `  ${event.target}` : ''}${decision}${event.detail ? `  ${event.detail}` : ''}`;
}
function noticeLine(event) {
  return `${clock(event.at)}  observe  ${event.type === 'observe.error' ? 'ERROR' : 'note'}  ${event.message}`;
}
function humanLine(event, color) {
  if (event.source === 'gate') return gateLine(event, color);
  if (event.source === 'run') return runLine(event, color);
  return noticeLine(event);
}

// ------------------------------------------------------------- gate store

const START_BUSY_TRIES = 20, START_BUSY_PAUSE_MS = 100;
function createGateReader(loaded, { explain = receipts.explain } = {}) {
  const streamId = loaded.config.streamId;
  const store = { root: loaded.storeDir, streamId };
  const cursor = { segment: 0, consumed: 0 };
  // Row event ids already shown. The cursor is a row count per segment; this
  // set makes a row that a seal moves between segments show exactly once.
  const seen = new Set();
  const SEEN_CAP = 4 * 1000 + 64;
  const remember = row => { seen.add(row.eventId); if (seen.size > SEEN_CAP) seen.delete(seen.values().next().value); };
  // One verified segment, read without the writer lock (the newest when
  // `index` is undefined). Rows are { eventId, hash, raw }.
  function segment(index) { return index === undefined ? receipts.readSegment(store) : receipts.readSegment(store, index); }
  // At start a store that stays busy for a moment is waited for, not failed.
  async function settledSegment(index) {
    for (let tries = 1; ; tries += 1) {
      try { return await segment(index); }
      catch (error) {
        if (!error || error.code !== 'RECEIPT_LOCK_BUSY' || tries >= START_BUSY_TRIES) throw error;
        await new Promise(resolve => setTimeout(resolve, START_BUSY_PAUSE_MS));
      }
    }
  }
  function explainRows(publicKeys, rows) {
    const out = [];
    let unexplained = 0;
    for (const row of rows) {
      if (seen.has(row.eventId)) continue;
      remember(row);
      const explained = explain(row.raw, { publicKeys, expectedStreamId: streamId });
      // Kernel launches are already shown on the run stream, never as tool calls.
      if (explained?.valid && explained.kernel) continue;
      if (explained?.valid && explained.record) out.push({ record: explained.record, row }); else unexplained += 1;
    }
    return { entries: out, unexplained };
  }
  return {
    // The newest segments (up to MAX_HISTORY_SEGMENTS when history is wanted),
    // oldest first; sets the cursor at the end of the newest.
    async start({ history }) {
      const newest = await settledSegment();
      const parts = [newest];
      if (history) for (let index = newest.index - 1; index >= 1 && parts.length < MAX_HISTORY_SEGMENTS; index -= 1) parts.unshift(await settledSegment(index));
      cursor.segment = newest.index; cursor.consumed = newest.rows.length;
      if (!history) for (const row of newest.rows) remember(row);
      return explainRows(newest.publicKeys, history ? parts.flatMap(part => part.rows) : []);
    },
    // Rows appended since the cursor, across a segment rollover. A store whose
    // newest segment went backwards, or shrank, is not the store this observe
    // started on: that is a verification failure, not a quiet restart.
    async poll() {
      const newest = await segment();
      let fresh;
      if (newest.index === cursor.segment) {
        if (newest.rows.length < cursor.consumed) throw codeError('RECEIPT_SEGMENT_INVALID');
        fresh = newest.rows.slice(cursor.consumed);
      } else if (newest.index > cursor.segment) {
        fresh = cursor.segment >= 1 ? (await segment(cursor.segment)).rows.slice(cursor.consumed) : [];
        for (let index = cursor.segment + 1; index < newest.index; index += 1) fresh = fresh.concat((await segment(index)).rows);
        fresh = fresh.concat(newest.rows);
      } else throw codeError('RECEIPT_SEGMENT_INVALID');
      cursor.segment = newest.index; cursor.consumed = newest.rows.length;
      return explainRows(newest.publicKeys, fresh);
    },
  };
}
// A cheap, stat-only fingerprint of the store's files: the store is read only
// when this changes. The writer lock directory is left out on purpose.
// Segment 1's day files sit in receipts/, but a later segment keeps its day
// files one level deeper, in segments/<NNNNNN>/, where an append changes the
// day file and not the directory. So the newest segment directory's files are
// statted too: it is the only one a writer appends to (sealed segments never
// change), so an idle tick stats one more directory, not the whole history.
const SEGMENT_DIR_RE = /^\d{6}$/;
function storeFingerprint(storeDir) {
  const parts = [];
  const segmentsDir = path.join(storeDir, 'segments');
  let open = null;
  const add = (dir, depth) => {
    let names;
    try { names = fs.readdirSync(dir); } catch (error) { parts.push(`${dir}:${error.code || 'ERR'}`); return; }
    names.sort();
    for (const name of names) {
      if (name === 'keys' || name.endsWith('.lock')) continue;
      const file = path.join(dir, name);
      let stat;
      try { stat = fs.lstatSync(file); } catch (_) { continue; }
      parts.push(`${name}:${stat.ino}:${stat.size}:${stat.mtimeMs}`);
      if (stat.isDirectory() && depth > 0) add(file, depth - 1);
      // Names are sorted, so the last real directory seen is the newest (a link is never followed).
      else if (stat.isDirectory() && dir === segmentsDir && SEGMENT_DIR_RE.test(name)) open = { name, file };
    }
  };
  add(storeDir, 1);
  if (open) { parts.push(`segments/${open.name}/`); add(open.file, 0); }
  return parts.join('|');
}

// --------------------------------------------------------------- run files

// The same private-file rule `secvelope runs` applies: a regular file owned by
// you, mode 0600, one link, not a symlink. Anything else is reported, never read.
function privateStat(file) {
  let stat;
  try { stat = fs.lstatSync(file); } catch (error) { return error.code === 'ENOENT' ? { missing: true } : { unsafe: true }; }
  if (!stat.isFile() || stat.isSymbolicLink() || !privateFs.privateAccess(stat) || stat.nlink !== 1) return { unsafe: true };
  return { stat };
}
function readRange(file, stat, from, to) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const opened = fs.fstatSync(fd);
    if (opened.ino !== stat.ino || opened.dev !== stat.dev) return null;
    const length = Math.min(to - from, READ_CHUNK_BYTES);
    const buffer = Buffer.alloc(length);
    let got = 0;
    while (got < length) { const count = fs.readSync(fd, buffer, got, length - got, from + got); if (count === 0) break; got += count; }
    return buffer.subarray(0, got);
  } finally { fs.closeSync(fd); }
}
function listRunFiles(runsDir) {
  let names;
  try { names = fs.readdirSync(runsDir); } catch (_) { return new Map(); }
  const found = new Map();
  for (const name of names) {
    const match = RUN_FILE_RE.exec(name);
    if (!match) continue;
    const id = match.at(1);
    if (!found.has(id)) found.set(id, { ndjson: false, report: false });
    if (match.at(2) === 'ndjson') found.get(id).ndjson = true; else found.get(id).report = true;
  }
  return found;
}
function createRunFollower(runsDir, { onRecord, onNotice }) {
  const runs = new Map();
  function track(runId, { fromStart }) {
    if (runs.has(runId)) return runs.get(runId);
    const file = path.join(runsDir, `${runId}.ndjson`);
    let offset = 0;
    if (!fromStart) { const info = privateStat(file); offset = info.stat ? info.stat.size : 0; }
    const run = { runId, file, offset, ino: null, partial: Buffer.alloc(0), inferred: 0, finished: false, reported: false, unsafeNoted: false, malformed: 0, done: false };
    runs.set(runId, run);
    return run;
  }
  function drain(run) {
    if (run.done) return;
    const info = privateStat(run.file);
    if (info.missing) return;
    if (info.unsafe) {
      if (!run.unsafeNoted) { run.unsafeNoted = true; onNotice('observe.notice', 'RUN_FILE_UNREADABLE', `run ${run.runId.slice(0, 8)}: events file is not a private file (mode 0600, yours, not a link); not read`, { runId: run.runId }); }
      return;
    }
    const stat = info.stat;
    if (run.ino !== null && run.ino !== stat.ino) { run.offset = 0; run.partial = Buffer.alloc(0); }
    run.ino = stat.ino;
    if (stat.size < run.offset) { run.offset = 0; run.partial = Buffer.alloc(0); }
    while (stat.size > run.offset) {
      let bytes;
      try { bytes = readRange(run.file, stat, run.offset, stat.size); } catch (_) { return; }
      if (!bytes || !bytes.length) return;
      run.offset += bytes.length;
      let buffer = run.partial.length ? Buffer.concat([run.partial, bytes]) : bytes;
      let newline = buffer.indexOf(10);
      while (newline !== -1) {
        const line = buffer.subarray(0, newline).toString('utf8');
        buffer = buffer.subarray(newline + 1);
        if (line.trim()) {
          let value = null;
          try { value = JSON.parse(line); } catch (_) { value = null; }
          if (value && typeof value === 'object' && !Array.isArray(value)) onRecord(run, value);
          else { run.malformed += 1; onNotice('observe.notice', 'RUN_EVENT_MALFORMED', `run ${run.runId.slice(0, 8)}: one events line is not JSON; skipped`, { runId: run.runId }); }
        }
        newline = buffer.indexOf(10);
      }
      // A line still being written stays here until its newline arrives.
      run.partial = Buffer.from(buffer);
    }
  }
  return {
    runs, track,
    scan({ only, newFromStart }) {
      const files = listRunFiles(runsDir);
      for (const [runId, kinds] of files) {
        if (only && runId !== only) continue;
        const run = runs.has(runId) ? runs.get(runId) : track(runId, { fromStart: newFromStart });
        if (kinds.ndjson) drain(run);
        run.reported = kinds.report;
        // A finished run with a report written gets no more events: stop statting it.
        if (run.finished && run.reported && !run.partial.length) run.done = true;
      }
    },
  };
}

// ---------------------------------------------------------------- resolve

// An id prefix names one gate session or one run. Returns { kind, id } or
// throws E_RUN_NOT_FOUND / E_OBSERVE_ID_AMBIGUOUS (with the candidates).
function resolveId(id, { sessionIds, runIds }) {
  const runs = /^[0-9a-f]{1,32}$/.test(id) ? runIds.filter(runId => runId.startsWith(id)) : [];
  const sessions = sessionIds.filter(sessionId => sessionId.startsWith(id));
  const exact = sessions.find(sessionId => sessionId === id);
  if (exact) return { kind: 'session', id: exact };
  const candidates = runs.map(runId => ({ kind: 'run', id: runId })).concat(sessions.map(sessionId => ({ kind: 'session', id: sessionId })));
  if (candidates.length === 1) return candidates.at(0);
  if (!candidates.length) {
    const error = codeError('E_RUN_NOT_FOUND');
    error.publicMessage = `No run or gate session matches ${id}.`;
    error.publicNext = 'List them with secvelope runs; a session appears after its first call.';
    throw error;
  }
  const error = codeError('E_OBSERVE_ID_AMBIGUOUS');
  const shown = candidates.slice(0, 10).map(candidate => `${candidate.kind} ${candidate.id}`);
  error.publicMessage = `More than one run or gate session matches ${id}: ${shown.join(', ')}${candidates.length > 10 ? `, and ${candidates.length - 10} more` : ''}.`;
  error.publicNext = 'Give more of the id; secvelope runs lists the full ids.';
  error.candidates = candidates;
  throw error;
}

// -------------------------------------------------------------------- main

// Runs until Ctrl-C (or SIGTERM), until an observed run finishes, or until
// the store cannot be read or fails verification. Resolves with the exit code.
async function observe(options) {
  // A consumer can stop us as soon as it sees the first history row.
  // Cover replay and early returns as well as the live polling loop.
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    return await observeStream(options, controller.signal);
  } finally {
    process.removeListener('SIGINT', stop);
    process.removeListener('SIGTERM', stop);
  }
}

async function observeStream({ loaded, id, since, trustLive, json, env = process.env, out = process.stdout, err = process.stderr, pollMs, color, explain }, signal) {
  const useColor = color !== undefined ? color : Boolean(out.isTTY) && !(typeof env.NO_COLOR === 'string' && env.NO_COLOR.length > 0);
  const runsDir = path.join(loaded.stateDir, 'runs');
  const policyView = { policy: loaded.policy, digest: null };
  try { policyView.digest = policyDigest(loaded.policy); } catch (_) { policyView.digest = null; }
  let stopped = false, exitCode = 0, finish = () => {};
  const done = new Promise(resolve => { finish = code => { if (stopped) return; stopped = true; exitCode = code; resolve(); }; });
  signal.addEventListener('abort', () => finish(0), { once: true });
  const write = event => {
    if (stopped) return;
    const line = json ? JSON.stringify(event) :
      trustLive && event.source === 'gate' ? trustLine(event) : humanLine(event, useColor);
    if (line === null) return;
    try { out.write(`${line}\n`); } catch (_) { finish(0); }
  };
  if (typeof out.on === 'function') out.on('error', () => finish(0));
  const storeError = error => {
    const code = error && typeof error.code === 'string' && /^[A-Z][A-Z0-9_]{1,80}$/.test(error.code) ? error.code : 'RECEIPT_UNAVAILABLE';
    write(noticeEvent('observe.error', code, `receipt store unreadable or failed verification (${code}); observe stopped. Run secvelope verify.`));
    finish(1);
  };

  // What to show, and from when. No id: everything, from now. An id: that
  // session or run, from its start. --since overrides the start either way.
  const wantsHistory = since !== null || Boolean(id);
  const cutoff = since !== null ? since : id ? -Infinity : Date.now();
  let filter = null;
  const gate = createGateReader(loaded, explain ? { explain } : {});
  let history = [];
  let replayUndecoded = 0;
  let gateStarted = false;
  if (id) {
    if (!ID_GRAMMAR.test(id)) { const error = codeError('E_USAGE'); error.publicMessage = 'The id is not a run id prefix or a session id.'; error.publicNext = 'secvelope observe [<run or session id prefix>] [--json]'; throw error; }
    let started = null, gateFailure = null;
    try { started = await gate.start({ history: true }); gateStarted = true; } catch (error) { gateFailure = error; }
    const sessionIds = started ? Array.from(new Set(started.entries.map(entry => entry.record.sessionId))) : [];
    const runIds = Array.from(listRunFiles(runsDir).keys());
    try { filter = resolveId(id, { sessionIds, runIds }); }
    catch (error) { if (gateFailure && error.code === 'E_RUN_NOT_FOUND') { storeError(gateFailure); return exitCode; } throw error; }
    if (filter.kind === 'session') {
      if (gateFailure) { storeError(gateFailure); return exitCode; }
      history = started.entries;
      replayUndecoded = started.unexplained;
    }
  } else {
    try { const started = await gate.start({ history: wantsHistory }); history = started.entries; replayUndecoded = started.unexplained; gateStarted = true; }
    catch (error) { storeError(error); return exitCode; }
  }
  const watchGate = !filter || filter.kind === 'session';
  const watchRuns = !filter || filter.kind === 'run';

  // Verified rows that are not decision records are counted, never dropped silently.
  const undecoded = count => write(noticeEvent('observe.notice', 'OBSERVE_RECEIPT_UNDECODED',
    `${count} verified receipt row${count === 1 ? '' : 's'} could not be decoded as a decision; not shown`, { count }));
  // Every gate entry goes through one counter in order, so `counted` follows the tally's rules
  // (an MCP gateway receipt pairs with a hook receipt of another session).
  const counter = decisionClass.createCounter();
  const emitGate = entries => {
    for (const { record, row } of entries) {
      const added = counter.add(record);
      if (filter && record.sessionId !== filter.id) continue;
      write(gateEvent(record, row, policyView, added.counted));
    }
  };
  const initial = [];
  if (watchGate && gateStarted) {
    for (const entry of history) if (Date.parse(entry.record.occurredAt) >= cutoff && (!filter || entry.record.sessionId === filter.id)) initial.push({ at: entry.record.occurredAt, gate: entry });
  }
  const follower = createRunFollower(runsDir, {
    onRecord: (run, value) => {
      const event = runEvent(value, run.runId, run);
      if (collecting) { if (Date.parse(event.at) >= cutoff) initial.push({ at: event.at, run: event }); return; }
      write(event);
    },
    onNotice: (type, code, message, extra) => write(noticeEvent(type, code, message, extra)),
  });
  let collecting = true;
  if (watchRuns) {
    const only = filter ? filter.id : null;
    // Existing runs: from their start when history is wanted, else from now.
    for (const runId of listRunFiles(runsDir).keys()) if (!only || runId === only) follower.track(runId, { fromStart: wantsHistory });
    follower.scan({ only, newFromStart: true });
  }
  collecting = false;
  initial.sort((a, b) => (Date.parse(a.at) || 0) - (Date.parse(b.at) || 0));
  if (watchGate && replayUndecoded > 0) undecoded(replayUndecoded);
  for (const item of initial) { if (item.gate) emitGate([item.gate]); else write(item.run); }
  // The banner goes to stderr in both modes: stdout carries only events.
  {
    const scope = filter ? `${filter.kind} ${filter.id}` : 'every gate decision and run in this project';
    const from = trustLive && since === 0 ? 'history and live updates' : since !== null ? `since ${new Date(since).toISOString()}` : filter ? 'from its start' : 'from now';
    try { err.write(`Observing ${scope}, ${from}. Ctrl-C stops.\n`); } catch (_) { /* stderr gone: keep streaming */ }
  }

  const runFinished = () => {
    if (!filter || filter.kind !== 'run') return false;
    const run = follower.runs.get(filter.id);
    if (!run) return false;
    if (run.finished) return true;
    const files = listRunFiles(runsDir).get(filter.id);
    if (run.reported && files && !files.ndjson) {
      // No events file: observe writes the one run.finished itself, marked
      // synthesized, with the exit code, signal, denial count, confirmation
      // and refusal code the run report holds.
      let report = null;
      try { report = runsLib.readRun(loaded.stateDir, filter.id).report; } catch (_) { report = null; }
      const entries = new Map(Object.entries(report || {}));
      const reportExit = entries.get('exitCode'), reportSignal = entries.get('signal');
      const at = typeof entries.get('at') === 'string' && !Number.isNaN(Date.parse(entries.get('at'))) ? entries.get('at') : new Date().toISOString();
      const facts = finishFacts(report);
      write({ schema: SCHEMA, source: 'run', type: 'run.finished', at, sessionId: null, agent: null, runId: filter.id,
        decision: null, target: null, exitCode: Number.isInteger(reportExit) ? reportExit : null,
        signal: typeof reportSignal === 'string' ? clean(reportSignal, 16) : null, inferredKernelBlocks: facts.count !== null ? facts.count : run.inferred, ...facts.observation, eventsRecorded: false, synthesized: true,
        restricted: facts.restricted, refused: facts.refused, inferredFrom: facts.observation ? 'workload-output' : facts.count !== null ? 'run' : null });
      return true;
    }
    return false;
  };
  if (stopped || runFinished()) return exitCode;

  // ---- live loop
  // Writing into a pipe whose parent has gone (reparented to pid 1) means the
  // reader is gone too; an idle observe would never learn it from EPIPE.
  let piped = false;
  try { const outStat = fs.fstatSync(typeof out.fd === 'number' ? out.fd : 1); piped = outStat.isFIFO() || outStat.isSocket(); } catch (_) { piped = false; }
  const parentAtStart = process.ppid;
  let fingerprint = watchGate ? storeFingerprint(loaded.storeDir) : '';
  let lockBusy = 0, busy = false, again = false, settle = null, lastGateRead = 0, deferred = null;
  const tick = async () => {
    if (stopped) return;
    if (piped && parentAtStart !== 1 && process.ppid === 1) { finish(0); return; }
    if (busy) { again = true; return; }
    busy = true;
    try {
      if (watchRuns) { follower.scan({ only: filter ? filter.id : null, newFromStart: true }); if (runFinished()) { finish(0); return; } }
      if (watchGate && !stopped) {
        const now = storeFingerprint(loaded.storeDir);
        const wait = lastGateRead + GATE_READ_GAP_MS - Date.now();
        if (now !== fingerprint && wait > 0) {
          // A busy gate: read again once the gap has passed, not on every write.
          if (!deferred) deferred = setTimeout(() => { deferred = null; tick(); }, wait);
        } else if (now !== fingerprint) {
          lastGateRead = Date.now();
          try {
            const read = await gate.poll();
            fingerprint = now; lockBusy = 0;
            if (read.entries.some(entry => policyView.digest && entry.record.policyDigest !== policyView.digest)) {
              try { const fresh = await state.loadState(loaded.project); policyView.policy = fresh.policy; policyView.digest = policyDigest(fresh.policy); } catch (_) { /* keep the policy view we have */ }
            }
            emitGate(read.entries);
            if (read.unexplained) undecoded(read.unexplained);
          } catch (error) {
            if (error && error.code === 'RECEIPT_LOCK_BUSY') {
              lockBusy += 1;
              if (lockBusy === LOCK_BUSY_NOTICE_AFTER) write(noticeEvent('observe.notice', 'RECEIPT_LOCK_BUSY', 'the receipt store has been busy for a while; still retrying'));
            } else storeError(error);
          }
        }
      }
    } finally {
      busy = false;
      if (again && !stopped) { again = false; setImmediate(() => { tick(); }); }
    }
  };
  const kick = () => { if (stopped || settle) return; settle = setTimeout(() => { settle = null; tick(); }, SETTLE_MS); };
  let watcher = null;
  try {
    watcher = fs.watch(loaded.stateDir, { recursive: true, persistent: true }, () => kick());
    watcher.on('error', () => { try { watcher.close(); } catch (_) { /* already closed */ } watcher = null; restartTimer(POLL_MS); });
  } catch (_) { watcher = null; }
  let timer = null;
  const restartTimer = ms => { if (timer) clearInterval(timer); timer = setInterval(() => { tick(); }, ms); };
  restartTimer(pollMs || (watcher ? SAFETY_POLL_MS : POLL_MS));
  await done;
  if (timer) clearInterval(timer);
  if (settle) clearTimeout(settle);
  if (deferred) clearTimeout(deferred);
  if (watcher) { try { watcher.close(); } catch (_) { /* already closed */ } }
  return exitCode;
}

module.exports = { SCHEMA, HELP, observe, parseSince, resolveId, gateEvent, runEvent, humanLine, refusedPath, storeFingerprint, clean };
