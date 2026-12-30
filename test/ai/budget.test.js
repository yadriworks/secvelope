// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const budget = require('../../packages/cli/lib/ai/budget.cjs');
const cost = require('../../packages/cli/lib/ai/cost.cjs');
const { DEFAULT_LIMITS, createRateLimiter, createSessionBudget, beginAiCall, finishAiCall } = budget;

const START = Date.UTC(2026, 8, 15, 12, 0, 0);
const MINUTE = 60_000, HOUR = 3_600_000;
const RISK_STATES = ['NORMAL', 'WARN', 'THROTTLE', 'CRITICAL', 'EXHAUSTED'];

function clock(start = START) {
  let at = start;
  return { now: () => at, advance(ms) { at += ms; } };
}
function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rw-ai-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function seedLedger(dir, at, fields) {
  const iso = new Date(at).toISOString();
  fs.mkdirSync(dir, { mode: 0o700 });
  const ledger = { version: 1, owner: 'secvelope-cli', month: iso.slice(0, 7), day: iso.slice(0, 10),
    monthUsdMicros: 0, dayUsdMicros: 0, calls: 0, reservations: [], ...fields };
  fs.writeFileSync(path.join(dir, 'cost.json'), `${JSON.stringify(ledger)}\n`, { mode: 0o600 });
  return ledger;
}
function assertRefusal(result, skipped, reason) {
  assert.equal(result.ok, false);
  assert.equal(result.skipped, skipped);
  assert.equal(result.reason, reason);
  assert.equal(typeof result.detail, 'string');
  assert.ok(!Object.hasOwn(result, 'decision'), 'a refusal carries no decision');
}
function consumeCalls(session, sessionId, riskState, count) {
  for (let i = 0; i < count; i += 1) {
    assert.deepEqual(session.admit({ sessionId, riskState }), { ok: true }, `admit ${i + 1}`);
    assert.deepEqual(session.consume({ sessionId, riskState }), { ok: true }, `consume ${i + 1}`);
  }
}

test('DEFAULT_LIMITS is the frozen spec table', () => {
  assert.deepEqual(DEFAULT_LIMITS, { callsPerMinute: 20, callsPerMinuteThrottled: 2, callsPerSession: 300, allowsPerHour: 30, maxSessions: 10000 });
  assert.ok(Object.isFrozen(DEFAULT_LIMITS));
});

// B1: the ported limiter cases, with an injected clock.
test('B1 limiter: allows calls within the limit', () => {
  const limiter = createRateLimiter({ maxCalls: 5, windowMs: 10000, now: clock().now });
  for (let i = 0; i < 5; i += 1) assert.equal(limiter.check('a'), null);
});
test('B1 limiter: denies calls exceeding the limit', () => {
  const limiter = createRateLimiter({ maxCalls: 3, windowMs: 10000, now: clock().now });
  for (let i = 0; i < 3; i += 1) assert.equal(limiter.check('a'), null);
  assert.deepEqual(limiter.check('a'), { limited: true, count: 3, maxCalls: 3, windowMs: 10000 });
});
test('B1 limiter: tracks keys independently', () => {
  const limiter = createRateLimiter({ maxCalls: 2, windowMs: 10000, now: clock().now });
  assert.equal(limiter.check('a'), null);
  assert.equal(limiter.check('a'), null);
  assert.equal(limiter.check('a').limited, true);
  assert.equal(limiter.check('b'), null);
});
test('B1 limiter: per-call overrides work', () => {
  const c = clock();
  const limiter = createRateLimiter({ maxCalls: 10, windowMs: 10000, now: c.now });
  assert.equal(limiter.check('a'), null);
  assert.equal(limiter.check('a'), null);
  assert.deepEqual(limiter.check('a', { maxCalls: 2 }), { limited: true, count: 2, maxCalls: 2, windowMs: 10000 });
  assert.equal(limiter.check('a'), null, 'the default limit still admits');
  c.advance(5);
  assert.equal(limiter.peek('a', { maxCalls: 1, windowMs: 5 }), null, 'a shorter window no longer sees the earlier calls');
  assert.deepEqual(limiter.peek('a', { maxCalls: 1 }), { limited: true, count: 1, maxCalls: 1, windowMs: 10000 });
  assert.throws(() => limiter.check('a', { maxCalls: -1 }), TypeError);
  assert.throws(() => limiter.check('a', { windowMs: 0 }), TypeError);
});
test('B1 limiter: reset clears one key, or every key', () => {
  const limiter = createRateLimiter({ maxCalls: 1, windowMs: 10000, now: clock().now });
  assert.equal(limiter.check('a'), null);
  assert.equal(limiter.check('b'), null);
  assert.equal(limiter.check('a').limited, true);
  limiter.reset('a');
  assert.equal(limiter.check('a'), null);
  assert.equal(limiter.check('b').limited, true, 'the other key kept its window');
  limiter.reset();
  assert.equal(limiter.check('a'), null);
  assert.equal(limiter.check('b'), null);
  assert.equal(limiter.size(), 2);
});
test('B1 limiter: getState reports the window', () => {
  const limiter = createRateLimiter({ maxCalls: 5, windowMs: 10000, now: clock().now });
  for (let i = 0; i < 3; i += 1) limiter.check('a');
  assert.deepEqual(limiter.getState('a'), { count: 3, maxCalls: 5, windowMs: 10000, remaining: 2 });
  assert.deepEqual(limiter.getState('unknown'), { count: 0, maxCalls: 5, windowMs: 10000, remaining: 5 });
});
test('B1 limiter: the window expires on the injected clock', () => {
  const c = clock();
  const limiter = createRateLimiter({ maxCalls: 2, windowMs: 50, now: c.now });
  assert.equal(limiter.check('a'), null);
  assert.equal(limiter.check('a'), null);
  assert.equal(limiter.check('a').limited, true);
  c.advance(49);
  assert.equal(limiter.check('a').limited, true);
  c.advance(1);
  assert.equal(limiter.check('a'), null);
});
test('B1 limiter: storage is bounded under sustained over-limit checks', () => {
  const limiter = createRateLimiter({ maxCalls: 5, windowMs: 60000, now: clock().now });
  for (let i = 0; i < 500; i += 1) limiter.check('a');
  assert.equal(limiter.getState('a').count, 5);
  assert.equal(limiter.size(), 1);
});
test('limiter: peek records nothing, and expired keys are evicted past maxEntries', () => {
  const c = clock();
  const limiter = createRateLimiter({ maxCalls: 2, windowMs: 1000, maxEntries: 2, now: c.now });
  assert.equal(limiter.peek('a'), null);
  assert.equal(limiter.peek('a'), null);
  assert.deepEqual(limiter.getState('a'), { count: 0, maxCalls: 2, windowMs: 1000, remaining: 2 });
  assert.equal(limiter.size(), 0);
  limiter.check('a'); limiter.check('a');
  assert.deepEqual(limiter.peek('a'), { limited: true, count: 2, maxCalls: 2, windowMs: 1000 });
  limiter.check('b');
  c.advance(1001);
  limiter.check('c');
  assert.equal(limiter.size(), 1, 'a and b expired and were evicted when the table grew past maxEntries');
});
test('limiter: options are validated, and a limit of 0 always refuses', () => {
  for (const maxCalls of [-1, 1.5, '20', undefined, Infinity]) assert.throws(() => createRateLimiter({ maxCalls, windowMs: 1000 }), TypeError);
  for (const windowMs of [0, -1, 1.5, '1000', undefined]) assert.throws(() => createRateLimiter({ maxCalls: 1, windowMs }), TypeError);
  assert.throws(() => createRateLimiter({ maxCalls: 1, windowMs: 1000, maxEntries: 0 }), TypeError);
  assert.throws(() => createRateLimiter({ maxCalls: 1, windowMs: 1000, now: 'now' }), TypeError);
  const limiter = createRateLimiter({ maxCalls: 0, windowMs: 1000, now: clock().now });
  assert.deepEqual(limiter.check('a'), { limited: true, count: 0, maxCalls: 0, windowMs: 1000 });
  assert.deepEqual(limiter.peek('a'), { limited: true, count: 0, maxCalls: 0, windowMs: 1000 });
});

test('limiter: a per-call window override never erases history another check needs', () => {
  const c = clock();
  const short = createRateLimiter({ maxCalls: 3, windowMs: 10000, now: c.now });
  for (let i = 0; i < 3; i += 1) assert.equal(short.check('a'), null);
  c.advance(5);
  assert.equal(short.check('a', { windowMs: 1 }), null, 'nothing in the last millisecond');
  assert.deepEqual(short.check('a'), { limited: true, count: 3, maxCalls: 3, windowMs: 10000 }, 'the 10 s window still sees its calls');
  const long = createRateLimiter({ maxCalls: 2, windowMs: 1000, maxEntries: 1, now: c.now });
  assert.equal(long.check('b', { windowMs: 60000 }), null);
  assert.equal(long.check('b', { windowMs: 60000 }), null);
  c.advance(2000);
  assert.equal(long.check('b'), null, 'the 1 s window is empty again');
  assert.equal(long.check('other'), null, 'a second key triggers eviction past maxEntries');
  assert.deepEqual(long.check('b', { windowMs: 60000 }), { limited: true, count: 2, maxCalls: 2, windowMs: 60000 }, 'the 60 s window kept its calls');
});

// B2: the per-minute limit.
test('B2: the 21st call in 60 s is refused, and admitted once the minute has passed', () => {
  const c = clock();
  const session = createSessionBudget({ now: c.now });
  consumeCalls(session, 's1', 'NORMAL', 20);
  assertRefusal(session.admit({ sessionId: 's1', riskState: 'NORMAL' }), 'RATE', 'AI_RATE_MINUTE');
  assert.equal(session.snapshot('s1').callsLastMinute, 20);
  c.advance(MINUTE);
  assert.deepEqual(session.admit({ sessionId: 's1', riskState: 'NORMAL' }), { ok: true });
  assert.equal(session.snapshot('s1').callsLastMinute, 0);
});

// B3: throttled states.
test('B3: THROTTLE, CRITICAL and EXHAUSTED get 2 calls a minute; WARN gets 20', () => {
  for (const riskState of ['THROTTLE', 'CRITICAL', 'EXHAUSTED']) {
    const session = createSessionBudget({ now: clock().now });
    consumeCalls(session, 's1', riskState, 2);
    assertRefusal(session.admit({ sessionId: 's1', riskState }), 'RATE', 'AI_RATE_MINUTE');
  }
  const session = createSessionBudget({ now: clock().now });
  consumeCalls(session, 's1', 'WARN', 20);
  assertRefusal(session.admit({ sessionId: 's1', riskState: 'WARN' }), 'RATE', 'AI_RATE_MINUTE');
});
test('B3: a session that moves to THROTTLE is limited to 2 in the minute already counted', () => {
  const c = clock();
  const session = createSessionBudget({ now: c.now });
  consumeCalls(session, 's1', 'NORMAL', 5);
  assertRefusal(session.admit({ sessionId: 's1', riskState: 'THROTTLE' }), 'RATE', 'AI_RATE_MINUTE');
  c.advance(MINUTE);
  consumeCalls(session, 's1', 'THROTTLE', 2);
  assertRefusal(session.admit({ sessionId: 's1', riskState: 'THROTTLE' }), 'RATE', 'AI_RATE_MINUTE');
});

// B4: the per-session limit.
test('B4: the 301st call in a session is refused, and another session is unaffected', () => {
  const c = clock();
  const session = createSessionBudget({ now: c.now });
  for (let i = 0; i < 300; i += 1) { consumeCalls(session, 's1', 'NORMAL', 1); c.advance(4000); }
  assertRefusal(session.admit({ sessionId: 's1', riskState: 'NORMAL' }), 'RATE', 'AI_RATE_SESSION');
  assert.equal(session.snapshot('s1').callsThisSession, 300);
  assert.deepEqual(session.admit({ sessionId: 's2', riskState: 'NORMAL' }), { ok: true });
  assert.equal(session.snapshot('s2').callsThisSession, 0);
});

// B5: input validation.
test('B5: a missing, empty or over-long sessionId and an unknown riskState are refused', () => {
  const session = createSessionBudget({ now: clock().now });
  for (const sessionId of [undefined, null, '', 'x'.repeat(300), 42]) {
    assertRefusal(session.admit({ sessionId, riskState: 'NORMAL' }), 'RATE', 'AI_SESSION_REQUIRED');
    assertRefusal(session.consume({ sessionId, riskState: 'NORMAL' }), 'RATE', 'AI_SESSION_REQUIRED');
  }
  assertRefusal(session.admit(), 'RATE', 'AI_SESSION_REQUIRED');
  assert.deepEqual(session.admit({ sessionId: 'x'.repeat(256), riskState: 'NORMAL' }), { ok: true });
  for (const riskState of ['normal', undefined, '', 'THROTTLED', 7]) {
    assertRefusal(session.admit({ sessionId: 's1', riskState }), 'RATE', 'AI_RISK_STATE_INVALID');
    assertRefusal(session.consume({ sessionId: 's1', riskState }), 'RATE', 'AI_RISK_STATE_INVALID');
  }
  for (const riskState of RISK_STATES) assert.deepEqual(session.admit({ sessionId: 's1', riskState }), { ok: true });
  assert.equal(session.snapshot('s1').callsThisSession, 0, 'admit is peek-only');
  assert.equal(session.snapshot('s1').callsLastMinute, 0);
});

// B6: the allow cap.
test('B6: 30 allows an hour; the 31st is refused and consumes nothing', () => {
  const c = clock();
  const session = createSessionBudget({ now: c.now });
  for (let i = 1; i <= 30; i += 1) {
    assert.equal(session.allowCapReached('s1'), false);
    assert.deepEqual(session.recordAllow('s1'), { allowed: true, count: i, max: 30 });
  }
  assert.equal(session.allowCapReached('s1'), true);
  assert.deepEqual(session.recordAllow('s1'), { allowed: false, count: 30, max: 30 });
  assert.deepEqual(session.recordAllow('s1'), { allowed: false, count: 30, max: 30 });
  assert.equal(session.snapshot('s1').allowsLastHour, 30);
  c.advance(HOUR + 1);
  assert.equal(session.allowCapReached('s1'), false);
  assert.deepEqual(session.recordAllow('s1'), { allowed: true, count: 1, max: 30 });
  for (const sessionId of [undefined, '', 'x'.repeat(257), 3]) {
    assert.deepEqual(session.recordAllow(sessionId), { allowed: false, count: 0, max: 30 });
    assert.equal(session.allowCapReached(sessionId), true);
  }
  assert.equal(session.snapshot('other').allowsLastHour, 0);
});

// B7: beginAiCall leaves nothing behind when a step refuses.
test('B7: a ledger at the cap refuses beginAiCall and no call is consumed', t => {
  const dir = path.join(tempDir(t), 'ai');
  const c = clock();
  seedLedger(dir, c.now(), { monthUsdMicros: 5_000_000 });
  const before = fs.readFileSync(path.join(dir, 'cost.json'));
  const session = createSessionBudget({ now: c.now });
  const ledger = cost.createCostLedger({ dir, now: c.now });
  const result = beginAiCall({ session, ledger, sessionId: 's1', riskState: 'NORMAL', estimateUsdMicros: 2100 });
  assertRefusal(result, 'CAP', 'AI_COST_CAP_MONTH');
  assert.equal(result.costCapExhausted, true);
  assert.deepEqual(session.snapshot('s1'), { callsLastMinute: 0, callsThisSession: 0, allowsLastHour: 0, limits: { ...DEFAULT_LIMITS } });
  assert.ok(fs.readFileSync(path.join(dir, 'cost.json')).equals(before), 'the ledger bytes are unchanged');
});
test('B7: a session that refuses leaves no reservation in cost.json', t => {
  const dir = path.join(tempDir(t), 'ai');
  const c = clock();
  const session = createSessionBudget({ now: c.now });
  const ledger = cost.createCostLedger({ dir, now: c.now });
  assertRefusal(beginAiCall({ session, ledger, sessionId: 's1', riskState: 'bogus', estimateUsdMicros: 2100 }), 'RATE', 'AI_RISK_STATE_INVALID');
  assert.equal(fs.existsSync(path.join(dir, 'cost.json')), false, 'nothing was reserved or written');
  consumeCalls(session, 's2', 'NORMAL', 20);
  assertRefusal(beginAiCall({ session, ledger, sessionId: 's2', riskState: 'NORMAL', estimateUsdMicros: 2100 }), 'RATE', 'AI_RATE_MINUTE');
  assert.equal(fs.existsSync(path.join(dir, 'cost.json')), false);
  assert.equal(ledger.status().pendingUsd, 0);
});
test('B7: an admitted call holds one reservation, consumes one call and settles through finishAiCall', t => {
  const dir = path.join(tempDir(t), 'ai');
  const c = clock();
  const session = createSessionBudget({ now: c.now });
  const ledger = cost.createCostLedger({ dir, now: c.now });
  const begun = beginAiCall({ session, ledger, sessionId: 's1', riskState: 'NORMAL', estimateUsdMicros: 2100 });
  assert.equal(begun.ok, true);
  assert.equal(begun.reservation.usdMicros, 2100);
  assert.equal(typeof begun.reservation.id, 'string');
  assert.equal(session.snapshot('s1').callsThisSession, 1);
  assert.equal(session.snapshot('s1').callsLastMinute, 1);
  const stored = JSON.parse(fs.readFileSync(path.join(dir, 'cost.json'), 'utf8'));
  assert.equal(stored.reservations.length, 1);
  assert.equal(stored.reservations[0].id, begun.reservation.id);
  const finished = finishAiCall({ ledger, reservation: begun.reservation, sent: true, usage: { inputTokens: 1000, outputTokens: 100 }, model: 'claude-haiku-4-5' });
  assert.equal(finished.ok, true);
  assert.equal(finished.chargedUsdMicros, 1500);
  const status = ledger.status();
  assert.equal(status.ok, true);
  assert.equal(status.monthUsd, 0.0015);
  assert.equal(status.pendingUsd, 0);
  assert.equal(status.calls, 1);
  assertRefusal(beginAiCall({ session, ledger, sessionId: 's1', riskState: 'NORMAL', estimateUsdMicros: 'many' }), 'CAP', 'AI_COST_REQUEST_INVALID');
  assert.equal(session.snapshot('s1').callsThisSession, 1, 'a ledger refusal consumes no call');
});

test('B7: a wall clock that steps back between admit and consume does not refuse the admitted call', () => {
  let at = START;
  const session = createSessionBudget({ now: () => at });
  consumeCalls(session, 's1', 'THROTTLE', 2);
  at = START + MINUTE;
  const settled = [];
  const ledger = {
    reserve() { at -= 1; return { ok: true, reservation: { id: 'r1', usdMicros: 10 } }; },
    settle(reservation, outcome) { settled.push(outcome); return { ok: true, chargedUsdMicros: 0 }; },
  };
  assert.deepEqual(beginAiCall({ session, ledger, sessionId: 's1', riskState: 'THROTTLE', estimateUsdMicros: 10 }), { ok: true, reservation: { id: 'r1', usdMicros: 10 } });
  assert.deepEqual(settled, [], 'nothing had to be released');
  assert.equal(session.snapshot('s1').callsThisSession, 3);
});

// B8: refusal shape.
test('B8: every refusal has ok:false, a RATE or CAP skip marker, a string reason and no decision', t => {
  const dir = path.join(tempDir(t), 'ai');
  const c = clock();
  const session = createSessionBudget({ limits: { callsPerSession: 1, maxSessions: 1 }, now: c.now });
  const ledger = cost.createCostLedger({ dir, caps: { monthlyUsd: 0 }, now: c.now });
  consumeCalls(session, 's1', 'NORMAL', 1);
  const refusals = [
    session.admit({ sessionId: 's1', riskState: 'NORMAL' }),
    session.admit({ sessionId: 's2', riskState: 'NORMAL' }),
    session.admit({ sessionId: '', riskState: 'NORMAL' }),
    session.admit({ sessionId: 's1', riskState: 'x' }),
    session.consume({ sessionId: 's1', riskState: 'NORMAL' }),
    createSessionBudget({ limits: { callsPerMinute: 0 }, now: c.now }).admit({ sessionId: 's1', riskState: 'NORMAL' }),
    ledger.reserve({ usdMicros: 1 }),
    beginAiCall({ session: createSessionBudget({ now: c.now }), ledger, sessionId: 's9', riskState: 'NORMAL', estimateUsdMicros: 1 }),
  ];
  const reasons = new Set();
  for (const refusal of refusals) {
    assert.equal(refusal.ok, false);
    assert.ok(['RATE', 'CAP'].includes(refusal.skipped), refusal.reason);
    assert.equal(typeof refusal.reason, 'string');
    assert.match(refusal.reason, /^AI_[A-Z_]+$/);
    assert.equal(typeof refusal.detail, 'string');
    assert.ok(!Object.hasOwn(refusal, 'decision'));
    reasons.add(refusal.reason);
  }
  assert.deepEqual([...reasons].sort(), ['AI_COST_DISABLED', 'AI_RATE_MINUTE', 'AI_RATE_SESSION', 'AI_RISK_STATE_INVALID', 'AI_SESSION_REQUIRED', 'AI_SESSION_TABLE_FULL']);
});

// B9: limit validation.
test('B9: invalid limits throw at creation, and a limit of 0 refuses every call', () => {
  for (const value of [-1, 1.5, '20', null, NaN]) {
    for (const field of ['callsPerMinute', 'callsPerMinuteThrottled', 'callsPerSession', 'allowsPerHour', 'maxSessions']) {
      assert.throws(() => createSessionBudget({ limits: Object.fromEntries([[field, value]]) }), TypeError, `${field}=${value}`);
    }
  }
  assert.throws(() => createSessionBudget({ limits: { unknownLimit: 1 } }), TypeError);
  assert.throws(() => createSessionBudget({ limits: null }), TypeError);
  assert.throws(() => createSessionBudget({ now: 5 }), TypeError);
  const partial = createSessionBudget({ limits: { callsPerMinute: 3 }, now: clock().now });
  assert.deepEqual(partial.snapshot('s1').limits, { ...DEFAULT_LIMITS, callsPerMinute: 3 });
  const noCalls = createSessionBudget({ limits: { callsPerSession: 0 }, now: clock().now });
  assertRefusal(noCalls.admit({ sessionId: 's1', riskState: 'NORMAL' }), 'RATE', 'AI_RATE_SESSION');
  const noMinute = createSessionBudget({ limits: { callsPerMinute: 0 }, now: clock().now });
  assertRefusal(noMinute.admit({ sessionId: 's1', riskState: 'NORMAL' }), 'RATE', 'AI_RATE_MINUTE');
  const noThrottled = createSessionBudget({ limits: { callsPerMinuteThrottled: 0 }, now: clock().now });
  assert.deepEqual(noThrottled.admit({ sessionId: 's1', riskState: 'WARN' }), { ok: true });
  assertRefusal(noThrottled.admit({ sessionId: 's1', riskState: 'THROTTLE' }), 'RATE', 'AI_RATE_MINUTE');
  const noAllows = createSessionBudget({ limits: { allowsPerHour: 0 }, now: clock().now });
  assert.deepEqual(noAllows.recordAllow('s1'), { allowed: false, count: 0, max: 0 });
  const noSessions = createSessionBudget({ limits: { maxSessions: 0 }, now: clock().now });
  assertRefusal(noSessions.admit({ sessionId: 's1', riskState: 'NORMAL' }), 'RATE', 'AI_SESSION_TABLE_FULL');
});

// B10: the session table is bounded.
test('B10: a full session table evicts a session idle for over an hour, or refuses a new one', () => {
  const c = clock();
  const session = createSessionBudget({ limits: { maxSessions: 3 }, now: c.now });
  consumeCalls(session, 's1', 'NORMAL', 2);
  consumeCalls(session, 's2', 'NORMAL', 1);
  consumeCalls(session, 's3', 'NORMAL', 1);
  assertRefusal(session.admit({ sessionId: 's4', riskState: 'NORMAL' }), 'RATE', 'AI_SESSION_TABLE_FULL');
  assertRefusal(session.consume({ sessionId: 's4', riskState: 'NORMAL' }), 'RATE', 'AI_SESSION_TABLE_FULL');
  assert.deepEqual(session.admit({ sessionId: 's1', riskState: 'NORMAL' }), { ok: true }, 'a tracked session is unaffected');
  c.advance(HOUR);
  assertRefusal(session.admit({ sessionId: 's4', riskState: 'NORMAL' }), 'RATE', 'AI_SESSION_TABLE_FULL');
  session.recordAllow('s2');
  c.advance(1);
  assert.deepEqual(session.admit({ sessionId: 's4', riskState: 'NORMAL' }), { ok: true });
  assert.equal(session.snapshot('s1').callsThisSession, 2, 'admit is peek-only: nothing evicted yet');
  consumeCalls(session, 's4', 'NORMAL', 1);
  assert.equal(session.snapshot('s1').callsThisSession, 0, 'the idle session was evicted and its counters reset');
  assert.equal(session.snapshot('s3').callsThisSession, 0);
  assert.equal(session.snapshot('s2').callsThisSession, 1, 'the session with a recent allow was kept');
  assert.equal(session.snapshot('s4').callsThisSession, 1);
  consumeCalls(session, 's1', 'NORMAL', 1);
  assert.equal(session.snapshot('s1').callsThisSession, 1, 're-admitted with fresh counters');
  assertRefusal(session.admit({ sessionId: 's5', riskState: 'NORMAL' }), 'RATE', 'AI_SESSION_TABLE_FULL');
  assert.deepEqual(session.recordAllow('s5'), { allowed: false, count: 0, max: 30 }, 'a full table refuses an allow for a new session');
});
