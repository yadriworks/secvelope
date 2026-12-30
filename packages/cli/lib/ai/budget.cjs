// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Per-session AI call limits and the AI allow cap.
//
// A session may make at most 20 AI calls in any rolling minute (2 once its risk state is THROTTLE or
// worse) and 300 over its life, and the AI may allow at most 30 of its calls in any rolling hour. The
// service checks these before every AI call. A refusal is a skip marker, never a decision:
// { ok: false, skipped: 'RATE', reason, detail }. The caller keeps the hot-path answer, and a refusal
// consumes nothing.
//
// These counters live in memory for the life of the service process, so a service restart resets
// them. The spend caps in cost.cjs are the persistent part. The session table is bounded: a new
// session is tracked only when there is room, after sessions idle for over an hour are dropped.
//
// beginAiCall is the one entry point for an AI call: admit (a peek), reserve its cost, then consume.
// Each step runs only when the one before it succeeded, so a refusal at any step leaves nothing behind.

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const MAX_SESSION_ID_LENGTH = 256;
const RISK_STATES = new Set(['NORMAL', 'WARN', 'THROTTLE', 'CRITICAL', 'EXHAUSTED']);
const THROTTLED_STATES = new Set(['THROTTLE', 'CRITICAL', 'EXHAUSTED']);
const DEFAULT_LIMITS = Object.freeze({ callsPerMinute: 20, callsPerMinuteThrottled: 2, callsPerSession: 300, allowsPerHour: 30, maxSessions: 10000 });
const DETAILS = new Map([
  ['AI_SESSION_REQUIRED', 'An AI call needs a session id of 1 to 256 characters; the policy answer stands.'],
  ['AI_RISK_STATE_INVALID', 'The session risk state is not one Secvelope knows; the policy answer stands.'],
  ['AI_RATE_SESSION', 'This session has used all of its AI calls; the policy answer stands.'],
  ['AI_RATE_MINUTE', 'This session has reached its AI calls for the last minute; the policy answer stands.'],
  ['AI_SESSION_TABLE_FULL', 'Too many sessions are already tracked for AI calls; the policy answer stands.'],
]);

function refusal(reason) { return { ok: false, skipped: 'RATE', reason, detail: DETAILS.get(reason) }; }
function isCount(value) { return Number.isSafeInteger(value) && value >= 0; }
function isWindow(value) { return Number.isSafeInteger(value) && value > 0; }
// Timestamps strictly inside the window ending at `at`: a call exactly windowMs old has left it.
function recent(times, windowMs, at) { return times.filter(time => time > at - windowMs); }
function fields(args) { return args !== null && typeof args === 'object' ? args : {}; }
function validSessionId(value) { return typeof value === 'string' && value.length > 0 && value.length <= MAX_SESSION_ID_LENGTH; }

// Sliding-window call limiter keyed by a string. check() admits and records a call, or returns
// { limited: true, count, maxCalls, windowMs } where count is the calls counted against that limit;
// peek() answers the same without recording anything. Per-call overrides take { maxCalls, windowMs }.
// A limit of 0 refuses every call. Each key keeps its newest call times for the largest limit and the
// longest window it has been checked with, so an override never erases history another check needs.
// Keys with no call left in their window are dropped once the table grows past maxEntries.
function createRateLimiter({ maxCalls, windowMs, maxEntries = 10000, now = Date.now } = {}) {
  if (!isCount(maxCalls)) throw new TypeError('maxCalls must be a safe integer >= 0');
  if (!isWindow(windowMs)) throw new TypeError('windowMs must be a safe integer > 0');
  if (!isWindow(maxEntries)) throw new TypeError('maxEntries must be a safe integer > 0');
  if (typeof now !== 'function') throw new TypeError('now must be a function');
  const windows = new Map(); // key -> { times, keepCalls, keepSpan }
  function keyOf(key) {
    if (typeof key !== 'string') throw new TypeError('the limiter key must be a string');
    return key;
  }
  function settings(overrides) {
    let calls = maxCalls, span = windowMs;
    if (overrides !== undefined && overrides !== null) {
      if (typeof overrides !== 'object') throw new TypeError('overrides must be an object');
      if (overrides.maxCalls !== undefined) {
        if (!isCount(overrides.maxCalls)) throw new TypeError('maxCalls must be a safe integer >= 0');
        calls = overrides.maxCalls;
      }
      if (overrides.windowMs !== undefined) {
        if (!isWindow(overrides.windowMs)) throw new TypeError('windowMs must be a safe integer > 0');
        span = overrides.windowMs;
      }
    }
    return { calls, span };
  }
  function evaluate(key, overrides) {
    const { calls, span } = settings(overrides), at = now();
    const entry = windows.get(keyOf(key));
    const keepCalls = Math.max(maxCalls, calls, entry ? entry.keepCalls : 0);
    const keepSpan = Math.max(windowMs, span, entry ? entry.keepSpan : 0);
    let times = recent(entry ? entry.times : [], keepSpan, at);
    // Only the newest keepCalls timestamps can matter, so sustained refused checks never grow a key.
    if (times.length > keepCalls) times = times.slice(times.length - keepCalls);
    const count = Math.min(recent(times, span, at).length, calls);
    return { times, keepCalls, keepSpan, calls, span, at, count, limited: count >= calls };
  }
  function store(key, state) {
    if (state.times.length) windows.set(key, { times: state.times, keepCalls: state.keepCalls, keepSpan: state.keepSpan });
    else windows.delete(key);
  }
  function limited(state) { return { limited: true, count: state.count, maxCalls: state.calls, windowMs: state.span }; }
  function evict(at) {
    for (const [key, entry] of windows) {
      const active = recent(entry.times, entry.keepSpan, at);
      if (active.length) windows.set(key, { ...entry, times: active });
      else windows.delete(key);
    }
  }
  return {
    check(key, overrides) {
      const state = evaluate(key, overrides);
      if (state.limited) {
        store(key, state);
        return limited(state);
      }
      state.times.push(state.at);
      store(key, state);
      if (windows.size > maxEntries) evict(state.at);
      return null;
    },
    peek(key, overrides) {
      const state = evaluate(key, overrides);
      return state.limited ? limited(state) : null;
    },
    reset(key) {
      if (key === undefined) windows.clear();
      else windows.delete(keyOf(key));
    },
    getState(key) {
      const entry = windows.get(keyOf(key));
      const count = entry ? recent(entry.times, windowMs, now()).length : 0;
      return { count, maxCalls, windowMs, remaining: Math.max(0, maxCalls - count) };
    },
    size() { return windows.size; },
  };
}

function resolveLimits(limits) {
  if (limits === null || typeof limits !== 'object' || Array.isArray(limits)) throw new TypeError('limits must be an object');
  for (const [name, value] of Object.entries(limits)) {
    if (!Object.hasOwn(DEFAULT_LIMITS, name)) throw new TypeError(`unknown AI limit: ${name}`);
    if (!isCount(value)) throw new TypeError(`the AI limit ${name} must be a safe integer >= 0`);
  }
  return Object.freeze({ ...DEFAULT_LIMITS, ...limits });
}

// In-memory per-session counters for one service process. admit() is peek-only; consume() records a
// call and must run only after admit() succeeded and the cost reservation was made. The budget's clock
// never runs backward (a wall clock that steps back reads as standing still), so time between admit and
// consume can only expire calls and idle sessions: a consume right after a successful admit never refuses.
function createSessionBudget({ limits = DEFAULT_LIMITS, now = Date.now } = {}) {
  const table = resolveLimits(limits);
  if (typeof now !== 'function') throw new TypeError('now must be a function');
  let latest = -Infinity;
  function tick() {
    const at = now();
    if (at > latest) latest = at;
    return latest;
  }
  const keepCalls = Math.max(table.callsPerMinute, table.callsPerMinuteThrottled);
  // sessionId -> { calls: call times in the last minute, total, allows: allow times in the last hour, lastActive }
  const sessions = new Map();
  function idle(entry, at) { return at - entry.lastActive > HOUR_MS; }
  function roomFor(at) {
    if (sessions.size < table.maxSessions) return true;
    for (const entry of sessions.values()) if (idle(entry, at)) return true;
    return false;
  }
  function track(sessionId, at) {
    let entry = sessions.get(sessionId);
    if (!entry) {
      if (sessions.size >= table.maxSessions) {
        for (const [id, candidate] of sessions) if (idle(candidate, at)) sessions.delete(id);
      }
      entry = { calls: [], total: 0, allows: [], lastActive: at };
      sessions.set(sessionId, entry);
    }
    return entry;
  }
  function check(input, at) {
    const { sessionId, riskState } = input;
    if (!validSessionId(sessionId)) return refusal('AI_SESSION_REQUIRED');
    if (!RISK_STATES.has(riskState)) return refusal('AI_RISK_STATE_INVALID');
    const entry = sessions.get(sessionId);
    if ((entry ? entry.total : 0) >= table.callsPerSession) return refusal('AI_RATE_SESSION');
    const perMinute = THROTTLED_STATES.has(riskState) ? table.callsPerMinuteThrottled : table.callsPerMinute;
    if ((entry ? recent(entry.calls, MINUTE_MS, at).length : 0) >= perMinute) return refusal('AI_RATE_MINUTE');
    if (!entry && !roomFor(at)) return refusal('AI_SESSION_TABLE_FULL');
    return null;
  }
  return {
    admit(args) { return check(fields(args), tick()) || { ok: true }; },
    consume(args) {
      const input = fields(args), at = tick(), refused = check(input, at);
      if (refused) return refused;
      const entry = track(input.sessionId, at);
      entry.calls = recent(entry.calls, MINUTE_MS, at);
      entry.calls.push(at);
      if (entry.calls.length > keepCalls) entry.calls = entry.calls.slice(entry.calls.length - keepCalls);
      entry.total += 1;
      entry.lastActive = at;
      return { ok: true };
    },
    // Meters AI allows: at most allowsPerHour per session in any rolling hour. A slot is consumed only
    // when allowed; the caller turns { allowed: false } into deny and escalate.
    recordAllow(sessionId) {
      const max = table.allowsPerHour;
      if (!validSessionId(sessionId)) return { allowed: false, count: 0, max };
      const at = tick();
      let entry = sessions.get(sessionId);
      if (entry) entry.allows = recent(entry.allows, HOUR_MS, at);
      const count = entry ? entry.allows.length : 0;
      if (count >= max) return { allowed: false, count, max };
      if (!entry) {
        if (!roomFor(at)) return { allowed: false, count: 0, max };
        entry = track(sessionId, at);
      }
      entry.allows.push(at);
      entry.lastActive = at;
      return { allowed: true, count: entry.allows.length, max };
    },
    allowCapReached(sessionId) {
      if (!validSessionId(sessionId)) return true;
      const entry = sessions.get(sessionId);
      return (entry ? recent(entry.allows, HOUR_MS, tick()).length : 0) >= table.allowsPerHour;
    },
    snapshot(sessionId) {
      const entry = validSessionId(sessionId) ? sessions.get(sessionId) : undefined, at = tick();
      return {
        callsLastMinute: entry ? recent(entry.calls, MINUTE_MS, at).length : 0,
        callsThisSession: entry ? entry.total : 0,
        allowsLastHour: entry ? recent(entry.allows, HOUR_MS, at).length : 0,
        limits: { ...table },
      };
    },
  };
}

// The one entry point for an AI call. Returns { ok: true, reservation } or the first refusal (RATE
// from the session, CAP from the ledger) as it is. Nothing is consumed or reserved on a refusal.
function beginAiCall({ session, ledger, sessionId, riskState, estimateUsdMicros } = {}) {
  const admitted = session.admit({ sessionId, riskState });
  if (!admitted.ok) return admitted;
  const reserved = ledger.reserve({ usdMicros: estimateUsdMicros });
  if (!reserved.ok) return reserved;
  const consumed = session.consume({ sessionId, riskState });
  if (!consumed.ok) {
    // The session budget's clock never runs backward, so this cannot follow a successful admit with the
    // budget from this module. It guards a session object that behaves otherwise: the reservation is
    // released (tried twice) so the refusal leaves nothing charged.
    const released = ledger.settle(reserved.reservation, { sent: false });
    if (!released || !released.ok) ledger.settle(reserved.reservation, { sent: false });
    return consumed;
  }
  return { ok: true, reservation: reserved.reservation };
}

// Settles the reservation from beginAiCall with the outcome of the call; see settle in cost.cjs.
function finishAiCall({ ledger, reservation, sent, usage, model, prices } = {}) {
  return ledger.settle(reservation, { sent, usage, model, prices });
}

module.exports = { DEFAULT_LIMITS, createRateLimiter, createSessionBudget, beginAiCall, finishAiCall };
