// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('../private-path');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const cost = require('../../packages/cli/lib/ai/cost.cjs');
const { DEFAULT_CAPS, DEFAULT_PRICES, UNKNOWN_MODEL_PRICE, priceFor, estimateInputTokens, estimateUsdMicros, defaultLedgerDir, createCostLedger } = cost;

const NOW = Date.UTC(2026, 8, 14, 12, 0, 0);
const CHILD = path.join(__dirname, 'cost-child.js');
const MAX_LEDGER_BYTES = 64 * 1024;

function tempRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rw-ai-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function clock(start = NOW) {
  let at = start;
  return { now: () => at, advance(ms) { at += ms; }, set(ms) { at = ms; } };
}
function record(at, fields = {}) {
  const iso = new Date(at).toISOString();
  return { version: 1, owner: 'secvelope-cli', month: iso.slice(0, 7), day: iso.slice(0, 10),
    monthUsdMicros: 0, dayUsdMicros: 0, calls: 0, reservations: [], ...fields };
}
function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dir, 0o700);
}
function writeLedgerText(dir, text, mode = 0o600) {
  ensureDir(dir);
  const file = path.join(dir, 'cost.json');
  fs.writeFileSync(file, text, { mode });
  fs.chmodSync(file, mode);
  return fs.readFileSync(file);
}
function seed(dir, at, fields) { return writeLedgerText(dir, `${JSON.stringify(record(at, fields))}\n`); }
function stored(dir) { return JSON.parse(fs.readFileSync(path.join(dir, 'cost.json'), 'utf8')); }
function leftovers(dir) { return fs.readdirSync(dir).filter(name => name !== 'cost.json'); }
function reservation(usdMicros, at) { return { id: crypto.randomUUID(), usdMicros, at }; }
function assertCap(result, reason) {
  assert.equal(result.ok, false, JSON.stringify(result));
  assert.equal(result.skipped, 'CAP');
  assert.equal(result.reason, reason);
  assert.equal(typeof result.detail, 'string');
  assert.ok(!Object.hasOwn(result, 'decision'), 'a refusal carries no decision');
}
function reserveOk(ledger, usdMicros) {
  const result = ledger.reserve({ usdMicros });
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.reservation.usdMicros, usdMicros);
  return result.reservation;
}
function writeLock(dir, content, mode = 0o600) {
  const file = path.join(dir, 'cost.lock');
  fs.writeFileSync(file, content, { mode });
  fs.chmodSync(file, mode);
  return file;
}
function lockContent(fields) {
  return `${JSON.stringify({ version: 1, owner: 'secvelope-cli', pid: process.pid, id: crypto.randomUUID(), at: Date.now(), ...fields })}\n`;
}
function deadPid() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', ''], { stdio: 'ignore' });
    child.once('error', reject);
    child.once('exit', () => resolve(child.pid));
  });
}

test('constants: default caps, list-price rows and the unknown-model placeholder are frozen', () => {
  assert.deepEqual(DEFAULT_CAPS, { monthlyUsd: 5, dailyUsd: 1 });
  assert.ok(Object.isFrozen(DEFAULT_CAPS));
  assert.deepEqual(DEFAULT_PRICES, [
    ['claude-haiku', { inputPerMTokUsd: 1, outputPerMTokUsd: 5 }],
    ['gpt-4o-mini', { inputPerMTokUsd: 0.15, outputPerMTokUsd: 0.6 }],
  ]);
  assert.ok(Object.isFrozen(DEFAULT_PRICES));
  for (const row of DEFAULT_PRICES) { assert.ok(Object.isFrozen(row)); assert.ok(Object.isFrozen(row.at(1))); }
  assert.deepEqual(UNKNOWN_MODEL_PRICE, { inputPerMTokUsd: 5, outputPerMTokUsd: 25 });
  assert.ok(Object.isFrozen(UNKNOWN_MODEL_PRICE));
});

// C1: the monthly cap.
test('C1: a ledger at the monthly cap refuses with CAP and leaves the file bytes as they were', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const before = seed(dir, NOW, { monthUsdMicros: 5_000_000, calls: 3200 });
  const ledger = createCostLedger({ dir, now: clock().now });
  const result = ledger.reserve({ usdMicros: 1 });
  assertCap(result, 'AI_COST_CAP_MONTH');
  assert.equal(result.costCapExhausted, true);
  assert.equal(result.detail, 'Monthly AI spend cap reached; the policy answer stands.');
  assert.ok(fs.readFileSync(path.join(dir, 'cost.json')).equals(before));
  assert.deepEqual(leftovers(dir), [], 'no lock or temp file remains');
});

// C2: the daily cap; equal to the cap is allowed.
test('C2: the daily cap refuses a request that would pass it, and admits one that reaches it exactly', t => {
  const dir = path.join(tempRoot(t), 'ai');
  seed(dir, NOW, { monthUsdMicros: 999_000, dayUsdMicros: 999_000 });
  const ledger = createCostLedger({ dir, now: clock().now });
  const refused = ledger.reserve({ usdMicros: 2_000 });
  assertCap(refused, 'AI_COST_CAP_DAY');
  assert.equal(refused.costCapExhausted, true);
  assert.equal(refused.detail, 'Daily AI spend cap reached; the policy answer stands.');
  reserveOk(ledger, 1_000);
  assertCap(ledger.reserve({ usdMicros: 1 }), 'AI_COST_CAP_DAY');
});

test('C2: a request larger than a cap on its own is refused without creating anything', t => {
  const root = tempRoot(t);
  const dir = path.join(root, 'missing', 'ai');
  assertCap(createCostLedger({ dir, caps: { monthlyUsd: 0.001 }, now: clock().now }).reserve({ usdMicros: 1_001 }), 'AI_COST_CAP_MONTH');
  assertCap(createCostLedger({ dir, caps: { dailyUsd: 0.001 }, now: clock().now }).reserve({ usdMicros: 1_001 }), 'AI_COST_CAP_DAY');
  assert.equal(fs.existsSync(path.join(root, 'missing')), false);
});

test('C4: caps finer than a micro-USD never round up past themselves', t => {
  const root = tempRoot(t);
  const month = createCostLedger({ dir: path.join(root, 'month'), caps: { monthlyUsd: 0.0000015 }, now: clock().now });
  assertCap(month.reserve({ usdMicros: 2 }), 'AI_COST_CAP_MONTH');
  reserveOk(month, 1);
  const day = createCostLedger({ dir: path.join(root, 'day'), caps: { dailyUsd: 0.0000025 }, now: clock().now });
  assertCap(day.reserve({ usdMicros: 3 }), 'AI_COST_CAP_DAY');
  reserveOk(day, 2);
  const exact = createCostLedger({ dir: path.join(root, 'exact'), caps: { monthlyUsd: 0.000249 }, now: clock().now });
  reserveOk(exact, 249);
  assertCap(exact.reserve({ usdMicros: 1 }), 'AI_COST_CAP_MONTH');
});

// C3: no overshoot: pending reservations count.
test('C3: settled plus pending plus the request is checked against both caps', t => {
  const root = tempRoot(t);
  const month = createCostLedger({ dir: path.join(root, 'month'), caps: { monthlyUsd: 0.01 }, now: clock().now });
  const first = reserveOk(month, 4_000);
  reserveOk(month, 4_000);
  assertCap(month.reserve({ usdMicros: 4_000 }), 'AI_COST_CAP_MONTH');
  assert.equal(month.status().monthUsd, 0, 'refused although nothing is settled yet');
  assert.equal(month.settle(first, { sent: false }).ok, true);
  reserveOk(month, 2_000);
  reserveOk(month, 4_000);
  assert.equal(month.status().pendingUsd, 0.01, 'pending now equals the cap, which is allowed');
  assertCap(month.reserve({ usdMicros: 1 }), 'AI_COST_CAP_MONTH');

  const day = createCostLedger({ dir: path.join(root, 'day'), caps: { dailyUsd: 0.01 }, now: clock().now });
  reserveOk(day, 6_000);
  assertCap(day.reserve({ usdMicros: 4_001 }), 'AI_COST_CAP_DAY');
  reserveOk(day, 4_000);

  const dir = path.join(root, 'settled');
  seed(dir, NOW, { monthUsdMicros: 6_000, dayUsdMicros: 6_000 });
  const settled = createCostLedger({ dir, caps: { monthlyUsd: 0.01 }, now: clock().now });
  reserveOk(settled, 3_000);
  assertCap(settled.reserve({ usdMicros: 1_001 }), 'AI_COST_CAP_MONTH');
  reserveOk(settled, 1_000);
});

// C4: a cap of 0 disables AI; invalid caps fail closed.
test('C4: a zero cap disables AI and an invalid cap is refused, before anything is created', t => {
  const root = tempRoot(t);
  const dir = path.join(root, 'ai');
  for (const caps of [{ monthlyUsd: 0 }, { dailyUsd: 0 }, { monthlyUsd: 0, dailyUsd: 0 }]) {
    const result = createCostLedger({ dir, caps, now: clock().now }).reserve({ usdMicros: 1 });
    assertCap(result, 'AI_COST_DISABLED');
    assert.ok(!Object.hasOwn(result, 'costCapExhausted'));
  }
  for (const value of [NaN, -1, '5', 1e9, Infinity, null, undefined]) {
    for (const field of ['monthlyUsd', 'dailyUsd']) {
      const result = createCostLedger({ dir, caps: Object.fromEntries([[field, value]]), now: clock().now }).reserve({ usdMicros: 1 });
      assertCap(result, 'AI_COST_CAPS_INVALID');
    }
  }
  for (const caps of [null, 5, [], { monthlyUsd: 5, weeklyUsd: 2 }]) {
    assertCap(createCostLedger({ dir, caps, now: clock().now }).reserve({ usdMicros: 1 }), 'AI_COST_CAPS_INVALID');
  }
  assert.equal(createCostLedger({ dir, caps: { monthlyUsd: 1000, dailyUsd: 1000 }, now: clock().now }).status().monthlyCapUsd, 1000);
  assert.equal(fs.existsSync(dir), false, 'nothing was created');
  const status = createCostLedger({ dir, caps: { monthlyUsd: -1 }, now: clock().now }).status();
  assert.equal(status.ok, false);
  assert.equal(status.reason, 'AI_COST_CAPS_INVALID');
});
test('C4: an invalid request amount is refused and reserves nothing', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const ledger = createCostLedger({ dir, now: clock().now });
  for (const request of [{ usdMicros: -1 }, { usdMicros: 1.5 }, { usdMicros: '10' }, { usdMicros: NaN }, {}, null, undefined]) {
    assertCap(ledger.reserve(request), 'AI_COST_REQUEST_INVALID');
  }
  assert.equal(fs.existsSync(dir), false);
  reserveOk(ledger, 0);
});

// C5: settle.
test('C5: settle charges usage, zero, or the full reservation, and never twice', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const ledger = createCostLedger({ dir, now: clock().now });
  const model = 'claude-haiku-4-5';
  const measured = reserveOk(ledger, 2_100);
  assert.deepEqual(ledger.settle(measured, { sent: true, usage: { inputTokens: 100, outputTokens: 10 }, model }), { ok: true, chargedUsdMicros: 150 });
  assert.deepEqual(ledger.settle(measured, { sent: true, usage: { inputTokens: 100, outputTokens: 10 }, model }), { ok: true, alreadySettled: true });
  assert.equal(stored(dir).monthUsdMicros, 150, 'the second settle charged nothing');
  const notSent = reserveOk(ledger, 2_100);
  assert.deepEqual(ledger.settle(notSent, { sent: false, usage: { inputTokens: 100, outputTokens: 10 }, model }), { ok: true, chargedUsdMicros: 0 });
  assert.equal(stored(dir).calls, 1, 'a call that was not sent is not counted');
  const noUsage = reserveOk(ledger, 2_100);
  assert.deepEqual(ledger.settle(noUsage, { sent: true, model }), { ok: true, chargedUsdMicros: 2_100 });
  const zeroInput = reserveOk(ledger, 2_100);
  assert.deepEqual(ledger.settle(zeroInput, { sent: true, usage: { inputTokens: 0, outputTokens: 50 }, model }), { ok: true, chargedUsdMicros: 2_100 });
  const invalid = reserveOk(ledger, 2_100);
  assert.deepEqual(ledger.settle(invalid, { sent: true, usage: { inputTokens: '100', outputTokens: 5 }, model }), { ok: true, chargedUsdMicros: 2_100 });
  const over = reserveOk(ledger, 2_100);
  assert.deepEqual(ledger.settle(over, { sent: true, usage: { inputTokens: 5_000, outputTokens: 200 }, model }), { ok: true, chargedUsdMicros: 6_000 }, 'the true figure is recorded');
  const badPrices = reserveOk(ledger, 2_100);
  assert.deepEqual(ledger.settle(badPrices, { sent: true, usage: { inputTokens: 10, outputTokens: 1 }, model, prices: [['x', { inputPerMTokUsd: -1, outputPerMTokUsd: 0 }]] }), { ok: true, chargedUsdMicros: 2_100 });
  const status = ledger.status();
  assert.equal(status.monthUsd, (150 + 2_100 * 4 + 6_000) / 1e6);
  assert.equal(status.dayUsd, status.monthUsd);
  assert.equal(status.pendingUsd, 0);
  assert.equal(status.calls, 6);
  assert.deepEqual(stored(dir).reservations, []);
  assert.deepEqual(ledger.settle({ id: crypto.randomUUID(), usdMicros: 5 }, { sent: true }), { ok: true, alreadySettled: true });
  for (const bad of [null, undefined, 'id', { id: 'not-a-uuid' }]) {
    assert.deepEqual(ledger.settle(bad, { sent: true }), { ok: false, reason: 'AI_COST_REQUEST_INVALID' });
  }
  const noOutcome = reserveOk(ledger, 700);
  assert.deepEqual(ledger.settle(noOutcome), { ok: true, chargedUsdMicros: 700 }, 'an unknown outcome is treated as sent');
  assert.deepEqual(leftovers(dir), []);
});
test('C5: settle never throws, and a ledger it cannot write leaves the reservation to expire', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const ledger = createCostLedger({ dir, now: clock().now });
  const held = reserveOk(ledger, 900);
  const file = path.join(dir, 'cost.json');
  const alias = path.join(dir, 'alias.json');
  if (process.platform === 'win32') fs.linkSync(file, alias);
  else fs.chmodSync(file, 0o644);
  assert.deepEqual(ledger.settle(held, { sent: false }), { ok: false, reason: 'AI_COST_LEDGER_UNSAFE' });
  if (process.platform === 'win32') fs.unlinkSync(alias);
  else fs.chmodSync(file, 0o600);
  assert.equal(stored(dir).reservations.length, 1);
});

test('C5: a directory fsync failure after the rename still reports the recorded reservation and charge', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const ledger = createCostLedger({ dir, now: clock().now });
  const original = fs.fsyncSync;
  t.after(() => { fs.fsyncSync = original; });
  fs.fsyncSync = fd => {
    if (fs.fstatSync(fd).isDirectory()) throw Object.assign(new Error('simulated directory fsync failure'), { code: 'EIO' });
    return original(fd);
  };
  const held = reserveOk(ledger, 1_500);
  assert.equal(stored(dir).reservations.length, 1, 'the reservation the caller was told about is on disk');
  assert.deepEqual(ledger.settle(held, { sent: false }), { ok: true, chargedUsdMicros: 0 });
  fs.fsyncSync = original;
  assert.deepEqual(stored(dir).reservations, []);
  assert.deepEqual(leftovers(dir), []);
});

// C6: UTC month and day rollover.
test('C6: a new UTC month resets the month and the day, and open reservations carry over as pending', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const start = Date.UTC(2026, 8, 1, 0, 0, 0, 0);
  const open = reservation(2_000, start - 1_000);
  const before = writeLedgerText(dir, `${JSON.stringify({ version: 1, owner: 'secvelope-cli', month: '2026-08', day: '2026-08-31',
    monthUsdMicros: 3_000_000, dayUsdMicros: 500_000, calls: 7, reservations: [open] })}\n`);
  const c = clock(start);
  const ledger = createCostLedger({ dir, now: c.now });
  assert.deepEqual(ledger.status(), { ok: true, month: '2026-09', day: '2026-09-01', monthUsd: 0, dayUsd: 0, pendingUsd: 0.002, calls: 0, monthlyCapUsd: 5, dailyCapUsd: 1 });
  assert.ok(fs.readFileSync(path.join(dir, 'cost.json')).equals(before), 'status wrote nothing');
  reserveOk(ledger, 1_000);
  const after = stored(dir);
  assert.equal(after.month, '2026-09');
  assert.equal(after.day, '2026-09-01');
  assert.equal(after.monthUsdMicros, 0);
  assert.equal(after.dayUsdMicros, 0);
  assert.equal(after.calls, 0);
  assert.equal(after.reservations.length, 2);
  assert.deepEqual(ledger.settle(open, { sent: true }), { ok: true, chargedUsdMicros: 2_000 });
  assert.equal(stored(dir).monthUsdMicros, 2_000, 'the carried reservation is charged to the new period');
});
test('C6: midnight inside a month resets only the day', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const c = clock(Date.UTC(2026, 8, 14, 23, 59, 59, 999));
  seed(dir, c.now(), { monthUsdMicros: 300_000, dayUsdMicros: 200_000, calls: 4 });
  const ledger = createCostLedger({ dir, now: c.now });
  reserveOk(ledger, 1_000);
  assert.equal(stored(dir).day, '2026-09-14');
  assert.equal(stored(dir).dayUsdMicros, 200_000);
  c.advance(1);
  assert.equal(ledger.status().dayUsd, 0);
  reserveOk(ledger, 1_000);
  const after = stored(dir);
  assert.equal(after.month, '2026-09');
  assert.equal(after.day, '2026-09-15');
  assert.equal(after.dayUsdMicros, 0);
  assert.equal(after.monthUsdMicros, 300_000);
  assert.equal(after.calls, 4);
  assert.equal(after.reservations.length, 2, 'open reservations carry across midnight');
});

test('C6: a clock that steps back never zeroes recorded spend', t => {
  const root = tempRoot(t);
  const monthDir = path.join(root, 'month');
  writeLedgerText(monthDir, `${JSON.stringify({ version: 1, owner: 'secvelope-cli', month: '2026-10', day: '2026-10-01',
    monthUsdMicros: 4_999_000, dayUsdMicros: 999_000, calls: 12, reservations: [] })}\n`);
  const back = createCostLedger({ dir: monthDir, now: () => Date.UTC(2026, 8, 30, 23, 59, 59) });
  assertCap(back.reserve({ usdMicros: 900_000 }), 'AI_COST_CAP_MONTH');
  const status = back.status();
  assert.equal(status.month, '2026-10');
  assert.equal(status.monthUsd, 4.999);
  assert.equal(status.calls, 12);
  assert.equal(stored(monthDir).monthUsdMicros, 4_999_000);
  const dayDir = path.join(root, 'day');
  seed(dayDir, Date.UTC(2026, 8, 15, 8), { monthUsdMicros: 999_000, dayUsdMicros: 999_000 });
  const earlier = createCostLedger({ dir: dayDir, now: () => Date.UTC(2026, 8, 14, 23) });
  assertCap(earlier.reserve({ usdMicros: 2_000 }), 'AI_COST_CAP_DAY');
  assert.equal(stored(dayDir).day, '2026-09-15');
  assert.equal(stored(dayDir).dayUsdMicros, 999_000);
});

// C7: expiry.
test('C7: a reservation older than its time to live, or dated too far ahead, is charged in full and removed', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const old = reservation(2_100, NOW - 61_000), future = reservation(500, NOW + 61_000), fresh = reservation(700, NOW - 59_000);
  seed(dir, NOW, { reservations: [old, future, fresh] });
  const ledger = createCostLedger({ dir, now: clock().now });
  const status = ledger.status();
  assert.equal(status.monthUsd, 0.0026, 'status reports expired reservations as charged');
  assert.equal(status.pendingUsd, 0.0007);
  assert.equal(stored(dir).reservations.length, 3, 'status wrote nothing');
  const added = reserveOk(ledger, 1);
  const after = stored(dir);
  assert.equal(after.monthUsdMicros, 2_600);
  assert.equal(after.dayUsdMicros, 2_600);
  assert.equal(after.calls, 0);
  assert.deepEqual(after.reservations.map(entry => entry.id), [fresh.id, added.id]);
  assert.deepEqual(ledger.settle(old, { sent: false }), { ok: true, alreadySettled: true }, 'an expired id is never charged twice');
  assert.equal(stored(dir).monthUsdMicros, 2_600);
});
test('C7: an expiry is persisted even when the request itself is refused', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const old = reservation(4_000_000, NOW - 61_000);
  seed(dir, NOW, { monthUsdMicros: 1_000_000, reservations: [old] });
  const ledger = createCostLedger({ dir, now: clock().now });
  assertCap(ledger.reserve({ usdMicros: 1 }), 'AI_COST_CAP_MONTH');
  const after = stored(dir);
  assert.equal(after.monthUsdMicros, 5_000_000);
  assert.equal(after.dayUsdMicros, 4_000_000);
  assert.deepEqual(after.reservations, []);
});

// C8: file hygiene.
test('C8: the ledger is 0600 in a 0700 directory, and no temp or lock file remains', t => {
  const root = tempRoot(t);
  const dir = path.join(root, 'deeper', 'ai');
  const ledger = createCostLedger({ dir, now: clock().now });
  ledger.settle(reserveOk(ledger, 10), { sent: false });
  assertPrivatePath(path.join(dir, 'cost.json'), 0o600);
  assertPrivatePath(dir, 0o700);
  assertPrivatePath(path.join(root, 'deeper'), 0o700);
  assert.deepEqual(fs.readdirSync(dir), ['cost.json']);
  const value = stored(dir);
  assert.deepEqual(Object.keys(value), ['version', 'owner', 'month', 'day', 'monthUsdMicros', 'dayUsdMicros', 'calls', 'reservations']);
  assert.equal(value.version, 1);
  assert.equal(value.owner, 'secvelope-cli');
});
test('C8: a symlinked, loosely permitted or hard-linked ledger is unsafe and left untouched', t => {
  const root = tempRoot(t);
  const symlinked = path.join(root, 'symlinked');
  ensureDir(symlinked);
  const target = path.join(root, 'elsewhere.json');
  fs.writeFileSync(target, `${JSON.stringify(record(NOW))}\n`, { mode: 0o600 });
  fs.symlinkSync(target, path.join(symlinked, 'cost.json'));
  const loose = path.join(root, 'loose');
  const looseBytes = writeLedgerText(loose, `${JSON.stringify(record(NOW))}\n`, 0o644);
  const linked = path.join(root, 'linked');
  const linkedBytes = seed(linked, NOW);
  fs.linkSync(path.join(linked, 'cost.json'), path.join(root, 'second-name.json'));
  for (const dir of process.platform === 'win32' ? [symlinked, linked] : [symlinked, loose, linked]) {
    const ledger = createCostLedger({ dir, now: clock().now });
    assertCap(ledger.reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_UNSAFE');
    assert.equal(ledger.status().ok, false);
    assert.equal(ledger.status().reason, 'AI_COST_LEDGER_UNSAFE');
    assert.equal(ledger.status().monthUsd, null, 'an unreadable ledger is not reported as zero spend');
    assert.deepEqual(leftovers(dir), []);
  }
  assert.ok(fs.lstatSync(path.join(symlinked, 'cost.json')).isSymbolicLink());
  assert.ok(fs.readFileSync(path.join(loose, 'cost.json')).equals(looseBytes));
  assert.ok(fs.readFileSync(path.join(linked, 'cost.json')).equals(linkedBytes));
});
test('C8: an unsafe directory is refused', t => {
  const root = tempRoot(t);
  const open = path.join(root, 'open');
  seed(open, NOW);
  fs.chmodSync(open, 0o755);
  const real = path.join(root, 'real');
  seed(real, NOW);
  const alias = path.join(root, 'alias');
  fs.symlinkSync(real, alias, 'dir');
  const file = path.join(root, 'file');
  fs.writeFileSync(file, 'x');
  const unsafe = [alias, file, path.join(file, 'ai')];
  if (process.platform !== 'win32') unsafe.push(open);
  for (const dir of unsafe) {
    assertCap(createCostLedger({ dir, now: clock().now }).reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_UNSAFE');
  }
  if (process.platform !== 'win32') assert.equal(fs.statSync(open).mode & 0o777, 0o755);
});
test('C8: corrupt JSON, a wrong shape or an oversized ledger is invalid and left untouched', t => {
  const root = tempRoot(t);
  const oversized = `${JSON.stringify(record(NOW))}${' '.repeat(MAX_LEDGER_BYTES)}\n`;
  const cases = [
    '{"version":1,',
    '[]',
    'null',
    `${JSON.stringify({ ...record(NOW), extra: 1 })}\n`,
    `${JSON.stringify({ ...record(NOW), month: undefined })}\n`,
    `${JSON.stringify(record(NOW, { version: 2 }))}\n`,
    `${JSON.stringify(record(NOW, { owner: 'someone-else' }))}\n`,
    `${JSON.stringify(record(NOW, { monthUsdMicros: -1 }))}\n`,
    `${JSON.stringify(record(NOW, { monthUsdMicros: 1.5 }))}\n`,
    `${JSON.stringify(record(NOW, { month: '2026-13' }))}\n`,
    `${JSON.stringify(record(NOW, { day: '2026-10-01' }))}\n`,
    `${JSON.stringify(record(NOW, { reservations: {} }))}\n`,
    `${JSON.stringify(record(NOW, { reservations: [{ id: 'x', usdMicros: 1, at: NOW }] }))}\n`,
    `${JSON.stringify(record(NOW, { reservations: [{ ...reservation(1, NOW), note: 'x' }] }))}\n`,
    `${JSON.stringify(record(NOW, { reservations: [{ ...reservation(1, NOW), usdMicros: -5 }] }))}\n`,
    '{"__proto__":{"polluted":true}}\n',
    oversized,
  ];
  let index = 0;
  for (const text of cases) {
    const dir = path.join(root, `case-${index++}`);
    const before = writeLedgerText(dir, text);
    const ledger = createCostLedger({ dir, now: clock().now });
    assertCap(ledger.reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_INVALID');
    assert.equal(ledger.settle(reservation(1, NOW), { sent: true }).reason, 'AI_COST_LEDGER_INVALID');
    assert.equal(ledger.status().reason, 'AI_COST_LEDGER_INVALID');
    assert.ok(fs.readFileSync(path.join(dir, 'cost.json')).equals(before), `case ${index - 1} untouched`);
    assert.deepEqual(leftovers(dir), []);
  }
  const duplicated = reservation(1, NOW);
  const dir = path.join(root, 'duplicate-id');
  writeLedgerText(dir, `${JSON.stringify(record(NOW, { reservations: [duplicated, duplicated] }))}\n`);
  assertCap(createCostLedger({ dir, now: clock().now }).reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_INVALID');
  const binary = path.join(root, 'binary');
  ensureDir(binary);
  fs.writeFileSync(path.join(binary, 'cost.json'), Buffer.from([0xff, 0xfe, 0x7b, 0x7d]), { mode: 0o600 });
  assertCap(createCostLedger({ dir: binary, now: clock().now }).reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_INVALID');
});
test('C8: the ledger never grows past its size bound', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const reservations = [];
  for (let i = 0; i < 780; i += 1) reservations.push(reservation(1, NOW));
  seed(dir, NOW, { reservations });
  const ledger = createCostLedger({ dir, now: clock().now });
  let refused = null;
  for (let i = 0; i < 100 && !refused; i += 1) {
    const result = ledger.reserve({ usdMicros: 1 });
    if (!result.ok) refused = result;
  }
  assert.ok(refused, 'a reservation was refused before the ledger outgrew its bound');
  assertCap(refused, 'AI_COST_RESERVATIONS_FULL');
  assert.ok(fs.statSync(path.join(dir, 'cost.json')).size <= MAX_LEDGER_BYTES);
  assert.equal(ledger.status().ok, true);
});

// C9: locks.
test('C9: a lock left by a process that no longer exists is broken and the reserve succeeds', async t => {
  const dir = path.join(tempRoot(t), 'ai');
  ensureDir(dir);
  writeLock(dir, lockContent({ pid: await deadPid() }));
  const ledger = createCostLedger({ dir, now: clock().now, lockWaitMs: 50 });
  reserveOk(ledger, 1);
  assert.deepEqual(leftovers(dir), []);
});
test('C9: a lock older than lockStaleMs is broken even if its pid is alive', t => {
  const dir = path.join(tempRoot(t), 'ai');
  ensureDir(dir);
  writeLock(dir, lockContent({ at: Date.now() - 20_000 }));
  reserveOk(createCostLedger({ dir, now: clock().now, lockWaitMs: 50, lockStaleMs: 10_000 }), 1);
  assert.deepEqual(leftovers(dir), []);
});
test('C9: a lock dated ahead of the clock ages out like an old one', t => {
  const dir = path.join(tempRoot(t), 'ai');
  ensureDir(dir);
  writeLock(dir, lockContent({ at: Date.now() + 20_000 }));
  reserveOk(createCostLedger({ dir, now: clock().now, lockWaitMs: 0, lockStaleMs: 10_000 }), 1);
  assert.deepEqual(leftovers(dir), []);
});
test('C9: a live foreign lock gives AI_COST_LEDGER_BUSY within lockWaitMs and is left in place', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const before = seed(dir, NOW);
  const content = lockContent({});
  const lock = writeLock(dir, content);
  const ledger = createCostLedger({ dir, now: clock().now, lockWaitMs: 50 });
  // The wall clock steps back 5 s once the wait has begun; the wait stays bounded by lockWaitMs.
  const realNow = Date.now;
  t.after(() => { Date.now = realNow; });
  let reads = 0;
  Date.now = () => (reads++ === 0 ? realNow() : realNow() - 5_000);
  const started = performance.now();
  const busy = ledger.reserve({ usdMicros: 1 });
  const elapsed = performance.now() - started;
  Date.now = realNow;
  assertCap(busy, 'AI_COST_LEDGER_BUSY');
  assert.ok(elapsed >= 45 && elapsed < 2_000, `waited ${Math.round(elapsed)} ms`);
  assert.deepEqual(ledger.settle(reservation(1, NOW), { sent: true }), { ok: false, reason: 'AI_COST_LEDGER_BUSY' });
  assert.equal(fs.readFileSync(lock, 'utf8'), content, 'a lock that is not ours is never removed');
  assert.ok(fs.readFileSync(path.join(dir, 'cost.json')).equals(before));
  assert.equal(ledger.status().ok, true, 'status reads without the lock');
});
function fakeStat(real, fields) {
  return { ...real, isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false, ...fields };
}
test('C9: a lock caught mid-release (nlink 0) is treated as gone, not unsafe', t => {
  const dir = path.join(tempRoot(t), 'ai');
  seed(dir, NOW);
  const lockPath = writeLock(dir, lockContent({}));
  const original = fs.lstatSync;
  t.after(() => { fs.lstatSync = original; });
  let releasing = true;
  fs.lstatSync = (file, options) => {
    const stat = original(file, options);
    if (releasing && path.basename(String(file)) === 'cost.lock') {
      releasing = false;
      fs.unlinkSync(lockPath); // the holder's release completes while this lstat is in flight
      return fakeStat(stat, { nlink: 0 });
    }
    return stat;
  };
  const ledger = createCostLedger({ dir, now: clock().now, lockWaitMs: 0 });
  const held = reserveOk(ledger, 1);
  fs.lstatSync = original;
  assert.equal(releasing, false, 'the mid-release lock was seen');
  assert.deepEqual(ledger.settle(held, { sent: false }), { ok: true, chargedUsdMicros: 0 });
  assert.deepEqual(leftovers(dir), []);
});
test('C9: a stale lock that another breaker replaced, even on a reused inode, is never removed', async t => {
  const dir = path.join(tempRoot(t), 'ai');
  seed(dir, NOW);
  const lockPath = writeLock(dir, lockContent({ pid: await deadPid() }));
  const fresh = lockContent({});
  const original = fs.lstatSync;
  t.after(() => { fs.lstatSync = original; });
  let calls = 0, judged = null;
  fs.lstatSync = (file, options) => {
    if (path.basename(String(file)) !== 'cost.lock') return original(file, options);
    calls += 1;
    if (calls === 1) { judged = original(file, options); return judged; }
    if (calls === 2) {
      // Another breaker removes the stale lock and creates its own; the file system reuses the inode.
      fs.unlinkSync(lockPath);
      fs.writeFileSync(lockPath, fresh, { mode: 0o600 });
      return fakeStat(original(file, options), { dev: judged.dev, ino: judged.ino, size: judged.size, mtimeMs: judged.mtimeMs, ctimeMs: judged.ctimeMs });
    }
    return original(file, options);
  };
  const result = createCostLedger({ dir, now: clock().now, lockWaitMs: 0 }).reserve({ usdMicros: 1 });
  fs.lstatSync = original;
  assertCap(result, 'AI_COST_LEDGER_BUSY');
  assert.equal(fs.readFileSync(lockPath, 'utf8'), fresh, "the other process's live lock is untouched");
});
test('C9: a process whose lock was taken from it never overwrites the ledger', t => {
  const dir = path.join(tempRoot(t), 'ai');
  const before = seed(dir, NOW);
  const lockPath = path.join(dir, 'cost.lock');
  const foreign = lockContent({});
  const original = fs.openSync;
  t.after(() => { fs.openSync = original; });
  let stolen = false;
  fs.openSync = (file, flags, mode) => {
    if (!stolen && path.basename(String(file)) === 'cost.json') {
      stolen = true; // another process judged this one's lock stale and took it
      fs.unlinkSync(lockPath);
      fs.writeFileSync(lockPath, foreign, { mode: 0o600 });
    }
    return original(file, flags, mode);
  };
  const result = createCostLedger({ dir, now: clock().now, lockWaitMs: 0 }).reserve({ usdMicros: 1 });
  fs.openSync = original;
  assert.equal(stolen, true);
  assertCap(result, 'AI_COST_LEDGER_BUSY');
  assert.ok(fs.readFileSync(path.join(dir, 'cost.json')).equals(before), 'the ledger was not written');
  assert.equal(fs.readFileSync(lockPath, 'utf8'), foreign, 'the new holder keeps its lock');
});
test('C9: a lock whose close fails after it was written is removed, not left to block others', t => {
  const dir = path.join(tempRoot(t), 'ai');
  seed(dir, NOW);
  const originalWrite = fs.writeFileSync, originalClose = fs.closeSync;
  t.after(() => { fs.writeFileSync = originalWrite; fs.closeSync = originalClose; });
  let lockWritten = false;
  fs.writeFileSync = (target, data, options) => {
    if (typeof target === 'number' && String(data).includes('"pid"')) lockWritten = true;
    return originalWrite(target, data, options);
  };
  fs.closeSync = fd => {
    originalClose(fd);
    if (lockWritten) { lockWritten = false; throw Object.assign(new Error('simulated close failure'), { code: 'EIO' }); }
  };
  const result = createCostLedger({ dir, now: clock().now, lockWaitMs: 0 }).reserve({ usdMicros: 1 });
  fs.writeFileSync = originalWrite;
  fs.closeSync = originalClose;
  assertCap(result, 'AI_COST_LEDGER_UNSAFE');
  assert.deepEqual(leftovers(dir), [], 'no lock is left behind');
});
test('C9: an empty lock is held until its mtime is stale', t => {
  const dir = path.join(tempRoot(t), 'ai');
  ensureDir(dir);
  const lock = writeLock(dir, '');
  assertCap(createCostLedger({ dir, now: clock().now, lockWaitMs: 0 }).reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_BUSY');
  const old = (Date.now() - 20_000) / 1000;
  fs.utimesSync(lock, old, old);
  reserveOk(createCostLedger({ dir, now: clock().now, lockWaitMs: 0 }), 1);
  assert.deepEqual(leftovers(dir), []);
});
test('C9: an unsafe lock file is refused and left in place', t => {
  const root = tempRoot(t);
  const loose = path.join(root, 'loose');
  ensureDir(loose);
  writeLock(loose, lockContent({ pid: 999_999_999 }), 0o644);
  const big = path.join(root, 'big');
  ensureDir(big);
  writeLock(big, 'x'.repeat(5_000));
  const linked = path.join(root, 'linked');
  ensureDir(linked);
  fs.symlinkSync(path.join(root, 'nowhere'), path.join(linked, 'cost.lock'));
  for (const dir of process.platform === 'win32' ? [big, linked] : [loose, big, linked]) {
    assertCap(createCostLedger({ dir, now: clock().now, lockWaitMs: 20 }).reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_UNSAFE');
    assert.ok(fs.lstatSync(path.join(dir, 'cost.lock')));
    assert.equal(fs.existsSync(path.join(dir, 'cost.json')), false);
  }
});

test('C9: transient Windows lock delete contention is bounded and rechecks ownership', t => {
  const dir = path.join(tempRoot(t), 'ai');
  seed(dir, NOW);
  const original = fs.openSync;
  let attempts = 0;
  t.mock.method(fs, 'openSync', (file, flags, mode) => {
    if (path.basename(String(file)) === 'cost.lock' && (flags & fs.constants.O_EXCL) && ++attempts === 1) {
      throw Object.assign(new Error('pending deletion'), { code: 'EPERM' });
    }
    return original(file, flags, mode);
  });
  const ledger = createCostLedger({ dir, now: clock().now });
  if (process.platform === 'win32') {
    reserveOk(ledger, 1);
    assert.equal(attempts, 2);
  } else {
    assertCap(ledger.reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_UNSAFE');
    assert.equal(attempts, 1);
  }
  attempts = 0;
  assertCap(createCostLedger({ dir, now: clock().now, lockWaitMs: 0 }).reserve({ usdMicros: 1 }), 'AI_COST_LEDGER_UNSAFE');
  assert.equal(attempts, 1);
  assert.deepEqual(leftovers(dir), []);
});

// C10: cross-process.
test('C10: two processes share one ledger with no lost update and no overshoot', async t => {
  // Registered before the temp directory, so a failed run kills the children before removing it.
  const children = [];
  t.after(async () => {
    const live = children.filter(child => child.pid !== undefined && child.exitCode === null && child.signalCode === null);
    const exited = live.map(child => new Promise(resolve => child.once('exit', resolve)));
    for (const child of live) child.kill('SIGKILL');
    await Promise.all(exited);
  });
  const dir = path.join(tempRoot(t), 'ai');
  function run() {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CHILD, dir, '40', String(NOW)], { stdio: ['ignore', 'pipe', 'pipe'] });
      children.push(child);
      let stdout = '', stderr = '';
      child.stdout.on('data', data => { stdout += data; });
      child.stderr.on('data', data => { stderr += data; });
      child.once('error', reject);
      child.once('close', code => resolve({ code, stdout, stderr }));
    });
  }
  let timer;
  const deadline = new Promise((resolve, reject) => { timer = setTimeout(() => reject(new Error('the children did not finish within 30 s')), 30_000); });
  let results;
  try { results = await Promise.race([Promise.all([run(), run()]), deadline]); } finally { clearTimeout(timer); }
  let admitted = 0, refused = 0;
  for (const result of results) {
    assert.equal(result.code, 0, result.stdout + result.stderr);
    const summary = JSON.parse(result.stdout);
    assert.deepEqual(summary.problems, []);
    admitted += summary.admitted;
    refused += summary.refused;
  }
  assert.equal(admitted, 50);
  assert.equal(refused, 30);
  const after = stored(dir);
  assert.equal(after.monthUsdMicros, 500_000);
  assert.equal(after.dayUsdMicros, 500_000);
  assert.equal(after.calls, 50);
  assert.deepEqual(after.reservations, []);
  assert.deepEqual(leftovers(dir), []);
});

// C11: pricing and estimates.
test('C11: prices are matched by the longest prefix, and unknown models get the high placeholder', () => {
  assert.equal(priceFor('gpt-4o-mini-2024-07-18'), DEFAULT_PRICES.at(1).at(1));
  assert.equal(priceFor('GPT-4o-Mini'), DEFAULT_PRICES.at(1).at(1));
  assert.equal(priceFor('claude-haiku-4-5'), DEFAULT_PRICES.at(0).at(1));
  assert.equal(priceFor('some-new-model'), UNKNOWN_MODEL_PRICE);
  assert.equal(priceFor(undefined), UNKNOWN_MODEL_PRICE);
  const custom = [['local', { inputPerMTokUsd: 1, outputPerMTokUsd: 1 }], ['local-large', { inputPerMTokUsd: 0, outputPerMTokUsd: 0 }]];
  assert.equal(priceFor('local-large-7b', custom), custom.at(1).at(1));
  assert.equal(priceFor('local-small', custom), custom.at(0).at(1));
  for (const prices of ['x', [['x']], [['', { inputPerMTokUsd: 1, outputPerMTokUsd: 1 }]], [['x', { inputPerMTokUsd: -1, outputPerMTokUsd: 1 }]], [['x', { inputPerMTokUsd: 1, outputPerMTokUsd: NaN }]]]) {
    assert.throws(() => priceFor('x', prices), TypeError);
  }
});
test('C11: estimates are integer micro-USD rounded up, and input tokens are over-counted', () => {
  assert.equal(estimateUsdMicros({ model: 'claude-haiku-4-5', inputTokens: 1_100, outputTokens: 200 }), 2_100);
  assert.equal(estimateUsdMicros({ model: 'gpt-4o-mini', inputTokens: 1, outputTokens: 0 }), 1, 'rounded up');
  assert.equal(estimateUsdMicros({ model: 'gpt-4o-mini', inputTokens: 1_100, outputTokens: 200 }), 285);
  assert.equal(estimateUsdMicros({ model: 'mystery', inputTokens: 1_100, outputTokens: 200 }), 10_500);
  assert.equal(estimateUsdMicros({ model: 'free', inputTokens: 5, outputTokens: 5, prices: [['free', { inputPerMTokUsd: 0, outputPerMTokUsd: 0 }]] }), 0);
  for (const tokens of [-1, 1.5, '3', NaN, undefined]) {
    assert.throws(() => estimateUsdMicros({ model: 'gpt-4o-mini', inputTokens: tokens, outputTokens: 0 }), TypeError);
    assert.throws(() => estimateUsdMicros({ model: 'gpt-4o-mini', inputTokens: 0, outputTokens: tokens }), TypeError);
  }
  assert.equal(estimateInputTokens(''), 0);
  assert.ok(!Number.isNaN(estimateInputTokens('')));
  assert.equal(estimateInputTokens('abc'), 1);
  assert.equal(estimateInputTokens('abcd'), 2);
  assert.equal(estimateInputTokens('é'), 1);
  assert.equal(estimateInputTokens('x'.repeat(8_192)), 2_731);
  assert.throws(() => estimateInputTokens(undefined), TypeError);
});

// C12: status is read-only.
test('C12: status on a missing directory reports zero totals and creates nothing', t => {
  const root = tempRoot(t);
  const dir = path.join(root, 'missing', 'ai');
  const ledger = createCostLedger({ dir, caps: { monthlyUsd: 2, dailyUsd: 0.5 }, now: clock().now });
  assert.deepEqual(ledger.status(), { ok: true, month: '2026-09', day: '2026-09-14', monthUsd: 0, dayUsd: 0, pendingUsd: 0, calls: 0, monthlyCapUsd: 2, dailyCapUsd: 0.5 });
  assert.equal(fs.existsSync(path.join(root, 'missing')), false);
  const empty = path.join(root, 'empty');
  ensureDir(empty);
  assert.equal(createCostLedger({ dir: empty, now: clock().now }).status().ok, true);
  assert.deepEqual(fs.readdirSync(empty), []);
});
test('C12: defaultLedgerDir is a pure path under the given home', () => {
  const fakeHome = path.join(os.tmpdir(), 'rw-ai-fake-home');
  assert.equal(defaultLedgerDir(fakeHome), path.join(fakeHome, '.secvelope', 'ai'));
  assert.equal(fs.existsSync(fakeHome), false);
  assert.throws(() => defaultLedgerDir(''), TypeError);
});
test('createCostLedger validates its options', t => {
  const dir = path.join(tempRoot(t), 'ai');
  assert.throws(() => createCostLedger({}), TypeError);
  assert.throws(() => createCostLedger({ dir: 'relative/ai' }), TypeError);
  assert.throws(() => createCostLedger({ dir, now: 5 }), TypeError);
  assert.throws(() => createCostLedger({ dir, lockWaitMs: -1 }), TypeError);
  assert.throws(() => createCostLedger({ dir, lockStaleMs: 0 }), TypeError);
  assert.throws(() => createCostLedger({ dir, reservationTtlMs: 1.5 }), TypeError);
  assert.equal(fs.existsSync(dir), false);
});
