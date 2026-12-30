// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The class of one signed gate decision, and the per-session counts built from those classes.
// One place for both, so the Stop line, `secvelope observe`, `secvelope check`, `secvelope policy
// test` and the service's tally.json all say the same thing about the same receipt.
//
// A class is read from the effective decision first, then from the original decision and the
// first reason code (packages/core/src/gate/evaluate.js, mode.js):
//   blocked        the call did not run (effective deny), in any mode;
//   allow          the policy allowed it;
//   advisory       a deny the policy itself marks as advisory (enforce allows it too): counted
//                  as allowed;
//   ran-unchecked  the gate refused to read the call (a parse or syntax refusal, or a target it
//                  could not observe) and a recording mode let it run;
//   would-deny     a policy rule denied it and a recording mode let it run.
// The effective decision comes first so a refusal that blocks in audit (a hard refusal today)
// and one that is recorded (the owner-chosen audit behaviour) are both counted as what happened.

const CLASSES = Object.freeze(['allow', 'advisory', 'would-deny', 'ran-unchecked', 'blocked', 'approval-required']);

// Advisory codes: core records them as a deny and allows the call in enforce too (mode.js,
// `advisory`). SUBPROCESS_AUDIT and UNKNOWN_TOOL_AUDIT come from evaluate.js; the content
// guardrail advisories from guardrails.js (decideGuardrails). `secvelope policy test` counts the
// same list as allowed (standard.cjs reads it from here).
const ADVISORY_CODES = Object.freeze(['SUBPROCESS_AUDIT', 'UNKNOWN_TOOL_AUDIT', 'GUARDRAIL_PII_LOCAL', 'GUARDRAIL_PII_AUDIT',
  'GUARDRAIL_INJECTION_AUDIT', 'GUARDRAIL_CONTENT_UNSAFE_AUDIT', 'GUARDRAIL_UNSCANNED']);
// Refusal codes: the gate could not check the call, so no policy rule decided it. The parse and
// observation refusals (core self-protection.js UNCHECKED_CODES and BASH_PARSE_*), the content
// check that failed or could not read all of its input, a policy layer that could not run, a
// granted folder that changed under the gate, an input the gate could not admit, and
// TAMPER_UNCHECKED (a refused command naming Secvelope's own controls; it always blocks).
const REFUSAL_CODES = Object.freeze(['BASH_INDIRECTION', 'BASH_UNSUPPORTED_SYNTAX', 'BASH_HEREDOC', 'BASH_DESTINATION_SUBTREE_UNPROVEN',
  'GATE_TARGET_UNRESOLVED', 'GATE_TARGET_CHANGED', 'GATE_EXTERNAL_SCOPE_UNSUPPORTED', 'GATE_LIMIT_EXCEEDED', 'GATE_GRANT_CHANGED',
  'GATE_INPUT_INVALID', 'PATH_INDEX_LIMIT', 'GUARDRAIL_UNAVAILABLE', 'GUARDRAIL_LIMIT_EXCEEDED', 'LAYER_UNAVAILABLE', 'TAMPER_UNCHECKED']);
const REFUSAL_PATTERN = /^BASH_PARSE_[A-Z0-9_]+$/;
// Rule codes: a policy rule (or the frozen mode) denied the call. Listed so the classifier test
// can tell a new core code apart from one already placed; an unknown code is read as a rule.
const RULE_CODES = Object.freeze(['API_DENY', 'API_METHOD_NOT_ALLOWED', 'API_NOT_ALLOWED', 'APPROVAL_REQUIRED', 'ARGUMENT_DENY', 'AUTHORITY_ADVISORY_ONLY', 'AUTHORITY_ANALYST', 'AUTHORITY_DEPLOY_UAT_ONLY',
  'AUTHORITY_MONITOR_ONLY', 'AUTHORITY_READ_ONLY', 'AUTHORITY_STANDARD', 'BASH_DENY', 'BASH_NOT_ALLOWED', 'ENV_DUMP', 'GIT_CONFIG_WRITE',
  'GUARDRAIL_CONTENT_UNSAFE', 'GUARDRAIL_INJECTION', 'GUARDRAIL_PII', 'IDENTITY_CLASSIFICATION', 'IDENTITY_CLASSIFICATION_INVALID',
  'IDENTITY_ENVIRONMENT_SCOPE', 'IDENTITY_PERSONA', 'INLINE_ENV', 'KILL_USR1', 'PATH_HARDLINK_ALIAS', 'PATH_LINKED_IN_CALL', 'PATH_NOT_ALLOWED',
  'PATH_OUTSIDE_SCOPE', 'PATH_READDENY', 'PATH_WRITEDENY', 'PATH_EDITDENY', 'POLICY_FROZEN', 'PS_ENVIRON', 'SUBPROCESS_DENY', 'SYSCTL_PROCARGS',
  'TOOL_DENY', 'UNKNOWN_TOOL_DENY']);
const ADVISORY = new Set(ADVISORY_CODES), REFUSAL = new Set(REFUSAL_CODES);
function isAdvisory(code) { return typeof code === 'string' && ADVISORY.has(code); }
function isRefusal(code) { return typeof code === 'string' && (REFUSAL.has(code) || REFUSAL_PATTERN.test(code)); }
function firstCode(record) {
  const codes = record && Array.isArray(record.reasonCodes) ? record.reasonCodes : [];
  return codes.length && typeof codes.at(0) === 'string' ? codes.at(0) : null;
}
// The class of one decision record, or null when it is not one.
function classify(record) {
  if (!record || typeof record !== 'object' || !['allow', 'deny', 'approval-required'].includes(record.effectiveDecision)) return null;
  if (record.effectiveDecision === 'approval-required') return 'approval-required';
  if (record.effectiveDecision === 'deny') return 'blocked';
  if (record.originalDecision !== 'deny' && record.originalDecision !== 'approval-required') return 'allow';
  const code = firstCode(record);
  if (isAdvisory(code)) return 'advisory';
  // An observation the gate could not make is a refusal whatever its code (observation.js passes
  // the resolver's own code through).
  if (isRefusal(code) || record.layer === 'observation') return 'ran-unchecked';
  return 'would-deny';
}
// What enforce mode decides for the same call: every refusal and every rule deny, an advisory
// allowed (`secvelope policy test` judges an audit project by this).
function enforceDecision(record) {
  if (!record || record.originalDecision !== 'deny') return 'allow';
  return isAdvisory(firstCode(record)) ? 'allow' : 'deny';
}

// ------------------------------------------------------------------ counting

// Session ids Secvelope writes itself (self-tests, init's probe, relocation, policy test probes)
// start with secvelope-; none is an agent's tool call.
function isOwnSession(sessionId) { return typeof sessionId === 'string' && sessionId.startsWith('secvelope-'); }
// The MCP gateway signs under session ids starting with mcp- (it cannot know the client's id).
const MCP_SESSION_PREFIX = 'mcp-';
function isMcpSession(sessionId) { return typeof sessionId === 'string' && sessionId.startsWith(MCP_SESSION_PREFIX); }
// A server profile's deny (the read-only Postgres profile) is recorded as this synthetic tool.
const PROFILE_TOOL_PREFIX = 'secvelope-profile__';
// Plan D-1: one decision per MCP call. A gateway receipt counts only when it is a profile deny,
// or when no hook receipt with the same input digest was signed within PAIR_WINDOW_MS. A matched
// gateway receipt replaces the hook's class when it is stricter; a profile deny right after a
// matched call of the same gateway session replaces that call's class (it is the same call).
const PAIR_WINDOW_MS = 5000;
const RECENT_LIMIT = 256;
const SESSION_LIMIT = 500;
const RANK = new Map([['allow', 0], ['advisory', 0], ['would-deny', 1], ['ran-unchecked', 2], ['blocked', 3], ['approval-required', 3]]);
function addClass(counts, cls, by) {
  switch (cls) {
    case 'allow': counts.allowed += by; break;
    case 'advisory': counts.advisory += by; break;
    case 'would-deny': counts.wouldDeny += by; break;
    case 'ran-unchecked': counts.ranUnchecked += by; break;
    case 'blocked':
    case 'approval-required': counts.blocked += by; break;
    default: break;
  }
}
function emptyCounts() { return { allowed: 0, advisory: 0, wouldDeny: 0, ranUnchecked: 0, blocked: 0, calls: 0 }; }
function timeOf(record) { const ms = Date.parse(record.occurredAt); return Number.isFinite(ms) ? ms : null; }
const COUNT_FIELDS = ['allowed', 'advisory', 'wouldDeny', 'ranUnchecked', 'blocked', 'calls'];
function pickCounts(value) {
  const { allowed, advisory, wouldDeny, ranUnchecked, blocked, calls, firstAt, lastAt } = value;
  return { allowed, advisory, wouldDeny, ranUnchecked, blocked, calls, firstAt, lastAt };
}
// Sums count objects (the totals of several sessions).
function addCounts(total, counts) {
  return { allowed: total.allowed + counts.allowed, advisory: total.advisory + counts.advisory, wouldDeny: total.wouldDeny + counts.wouldDeny,
    ranUnchecked: total.ranUnchecked + counts.ranUnchecked, blocked: total.blocked + counts.blocked, calls: total.calls + counts.calls };
}
function validCounts(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const fields = new Map(Object.entries(value));
  return COUNT_FIELDS.every(key => Number.isSafeInteger(fields.get(key)) && fields.get(key) >= 0) &&
    typeof value.firstAt === 'string' && typeof value.lastAt === 'string';
}

// An incremental counter. add(record) takes decision records in commit order and returns
// { class, counted, session } for that record: counted is false for Secvelope's own sessions and
// for a gateway receipt folded into a hook receipt (session is then the hook's session).
// snapshot() is the tally.json body; a snapshot passed to createCounter continues it.
function createCounter(saved = null, { sessionLimit = SESSION_LIMIT } = {}) {
  const sessions = new Map();
  let recent = [], pairs = new Map(), seq = 0;
  const validEntry = entry => entry && typeof entry.digest === 'string' && Number.isFinite(entry.at) && Number.isSafeInteger(entry.seq) &&
    typeof entry.session === 'string' && RANK.has(entry.class) && typeof entry.paired === 'boolean';
  if (saved && typeof saved === 'object' && saved.sessions && typeof saved.sessions === 'object' && !Array.isArray(saved.sessions)) {
    for (const [id, counts] of Object.entries(saved.sessions)) if (validCounts(counts)) sessions.set(id, pickCounts(counts));
    if (Array.isArray(saved.recent)) recent = saved.recent.filter(validEntry).map(entry => ({ ...entry })).slice(-RECENT_LIMIT);
    if (saved.pairs && typeof saved.pairs === 'object') {
      for (const [proxy, seqOf] of Object.entries(saved.pairs)) if (Number.isSafeInteger(seqOf)) pairs.set(proxy, seqOf);
    }
    seq = recent.reduce((most, entry) => Math.max(most, entry.seq), 0);
  }
  function bump(session, cls, by, at) {
    let counts = sessions.get(session);
    if (!counts) counts = { ...emptyCounts(), firstAt: at, lastAt: at };
    addClass(counts, cls, by);
    if (at > counts.lastAt) counts.lastAt = at;
    // Most recently used last, so the oldest session is the one dropped past SESSION_LIMIT.
    sessions.delete(session); sessions.set(session, counts);
    return counts;
  }
  function count(session, cls, at) {
    bump(session, cls, 1, at).calls += 1;
    while (sessions.size > sessionLimit) sessions.delete(sessions.keys().next().value);
  }
  function stricter(entry, cls, at) {
    if (RANK.get(cls) <= RANK.get(entry.class) || !sessions.has(entry.session)) return;
    bump(entry.session, entry.class, -1, at); bump(entry.session, cls, 1, at); entry.class = cls;
  }
  // Only hook receipts newer than the pairing window can still be paired.
  function prune(now) {
    recent = recent.filter(entry => now === null || now - entry.at <= PAIR_WINDOW_MS).slice(-RECENT_LIMIT);
    const live = new Set(recent.map(entry => entry.seq));
    for (const [proxy, id] of pairs) if (!live.has(id)) pairs.delete(proxy);
  }
  function add(record) {
    const cls = classify(record);
    if (!cls || typeof record.sessionId !== 'string') return { class: cls, counted: false, session: null };
    const session = record.sessionId, at = timeOf(record), iso = typeof record.occurredAt === 'string' ? record.occurredAt : '';
    if (isOwnSession(session)) return { class: cls, counted: false, session };
    prune(at);
    if (!isMcpSession(session)) {
      count(session, cls, iso);
      if (typeof record.inputDigest === 'string' && at !== null) { seq += 1; recent.push({ seq, digest: record.inputDigest, at, session, class: cls, paired: false }); }
      return { class: cls, counted: true, session };
    }
    if (typeof record.toolName === 'string' && record.toolName.startsWith(PROFILE_TOOL_PREFIX)) {
      const id = pairs.get(session), entry = id === undefined ? undefined : recent.find(item => item.seq === id);
      pairs.delete(session);
      if (entry && sessions.has(entry.session)) { stricter(entry, cls, iso); return { class: cls, counted: false, session: entry.session }; }
      count(session, cls, iso);
      return { class: cls, counted: true, session };
    }
    const entry = typeof record.inputDigest === 'string' ? recent.find(item => !item.paired && item.digest === record.inputDigest) : undefined;
    if (entry) {
      entry.paired = true; pairs.set(session, entry.seq);
      stricter(entry, cls, iso);
      return { class: cls, counted: false, session: entry.session };
    }
    count(session, cls, iso);
    return { class: cls, counted: true, session };
  }
  function snapshot() {
    return { version: 1, sessions: Object.fromEntries(sessions), recent: recent.map(entry => ({ ...entry })), pairs: Object.fromEntries(pairs) };
  }
  function session(id) { const counts = sessions.get(id); return counts ? { ...counts } : null; }
  return { add, snapshot, session };
}
// Counts every record (oldest first) and returns the counter.
function countRecords(records) {
  const counter = createCounter();
  const list = (Array.isArray(records) ? records : []).filter(record => record && typeof record.occurredAt === 'string');
  for (const record of list) counter.add(record);
  return counter;
}

// ---------------------------------------------------------------- wording

const RECORDING_MODES = new Set(['audit', 'shadow', 'dry-run']);
// The turn-end line. A recording mode names what enforce would deny, what ran unchecked and the
// switch; enforce and frozen say allowed and blocked only, unless this session holds records from
// a recording mode. Advisories are allowed calls.
function tallyLine(counts, mode) {
  const allowed = counts.allowed + counts.advisory;
  const recording = RECORDING_MODES.has(mode);
  if (!recording && counts.wouldDeny + counts.ranUnchecked === 0) return `secvelope · this session: ${allowed} allowed · ${counts.blocked} blocked`;
  return `secvelope · this session: ${allowed} allowed · ${counts.wouldDeny} would deny in enforce · ${counts.ranUnchecked} ran unchecked · ${counts.blocked} blocked` +
    (recording ? ' · next: secvelope enforce' : '');
}
// The key of what a Stop line showed, so the same numbers are not shown twice.
function shownKey(counts) { return [counts.allowed + counts.advisory, counts.wouldDeny, counts.ranUnchecked, counts.blocked].join(','); }
// A line is due when something other than an allow happened and the numbers moved since the last one.
function lineDue(counts, previousKey) {
  if (!counts || counts.wouldDeny + counts.ranUnchecked + counts.blocked === 0) return false;
  return shownKey(counts) !== previousKey;
}

module.exports = { CLASSES, ADVISORY_CODES, REFUSAL_CODES, REFUSAL_PATTERN, RULE_CODES, RECORDING_MODES, PAIR_WINDOW_MS, SESSION_LIMIT,
  MCP_SESSION_PREFIX, PROFILE_TOOL_PREFIX, isAdvisory, isRefusal, classify, enforceDecision, isOwnSession, isMcpSession, createCounter,
  countRecords, emptyCounts, addCounts, tallyLine, shownKey, lineDue };
