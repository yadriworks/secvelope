// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('../private-fs.cjs');
// User-level AI cost ledger: reserve before every AI call, settle from the reply's usage.
//
// The ledger is one file, cost.json in ~/.secvelope/ai by default, shared by every project's service on
// the machine, because the caps are the user's money across projects. Amounts are integer micro-USD
// and every estimate rounds up. A reservation holds the worst-case cost of one logical AI call (its
// retry included) until it is settled, and it counts against the monthly and daily caps while it is
// open, so concurrent calls cannot overshoot a cap. A reservation that is never settled expires after
// reservationTtlMs and is then charged in full.
//
// Every read-modify-write runs under a cross-process lock file (cost.lock) and replaces the ledger
// atomically. A missing ledger is a fresh one. A ledger or directory with an unexpected type, owner,
// mode or link count, or content that does not parse to the exact shape, refuses every reservation
// and is left as it is: spend is never reset to 0 on error. A cap of 0 disables AI calls.
//
// Months and days are UTC and only move forward, so a clock that steps back never zeroes spend.
//
// A refusal is a skip marker, never a decision: { ok: false, skipped: 'CAP', reason, detail }. The
// caller keeps the hot-path answer. The caps and prices come in as arguments.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');

const OWNER = 'secvelope-cli';
const LEDGER_NAME = 'cost.json';
const LOCK_NAME = 'cost.lock';
const MAX_LEDGER_BYTES = 64 * 1024;
const MAX_LOCK_BYTES = 4096;
const MAX_RESERVATIONS = 1000;
const MAX_CAP_USD = 1000;
const REPLACE_ATTEMPTS = 5;
const STALE_BREAKS = 5;
const QUICK_RETRIES = 3;
const LOCK_PAUSE_MS = 5;
const LEDGER_KEYS = ['version', 'owner', 'month', 'day', 'monthUsdMicros', 'dayUsdMicros', 'calls', 'reservations'];
const RESERVATION_KEYS = ['id', 'usdMicros', 'at'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MONTH = /^[0-9]{4}-(?:0[1-9]|1[0-2])$/;
const DAY = /^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$/;

const DEFAULT_CAPS = Object.freeze({ monthlyUsd: 5, dailyUsd: 1 });
// USD per million tokens, longest model-name prefix wins. These are list-price assumptions to re-check
// before relying on them, not measured costs.
const DEFAULT_PRICES = Object.freeze([
  Object.freeze(['claude-haiku', Object.freeze({ inputPerMTokUsd: 1, outputPerMTokUsd: 5 })]),
  Object.freeze(['gpt-4o-mini', Object.freeze({ inputPerMTokUsd: 0.15, outputPerMTokUsd: 0.6 })]),
]);
// A deliberately high placeholder for a model with no price row, so unpriced spend reaches the caps early.
const UNKNOWN_MODEL_PRICE = Object.freeze({ inputPerMTokUsd: 5, outputPerMTokUsd: 25 });

const DETAILS = new Map([
  ['AI_COST_DISABLED', 'AI calls are off because an AI spend cap is 0; the policy answer stands.'],
  ['AI_COST_CAP_MONTH', 'Monthly AI spend cap reached; the policy answer stands.'],
  ['AI_COST_CAP_DAY', 'Daily AI spend cap reached; the policy answer stands.'],
  ['AI_COST_CAPS_INVALID', 'The AI spend caps are not numbers from 0 to 1000; the policy answer stands.'],
  ['AI_COST_LEDGER_UNSAFE', 'The AI cost ledger or its directory has an unexpected type, owner, mode or link, or could not be used; the policy answer stands.'],
  ['AI_COST_LEDGER_INVALID', 'The AI cost ledger does not have the expected content, so it was left as it is; the policy answer stands.'],
  ['AI_COST_LEDGER_BUSY', 'The AI cost ledger stayed locked by another process; the policy answer stands.'],
  ['AI_COST_REQUEST_INVALID', 'The AI cost amount is not a whole number of micro-USD; the policy answer stands.'],
  ['AI_COST_RESERVATIONS_FULL', 'Too many AI calls are waiting to be settled; the policy answer stands.'],
]);
const MONTH_CAP_EXHAUSTED = 'AI_COST_CAP_MONTH';
const DAY_CAP_EXHAUSTED = 'AI_COST_CAP_DAY';

function failure(code) { const error = new Error(code); error.code = code; return error; }
function reasonFor(error) { return error && DETAILS.has(error.code) ? error.code : 'AI_COST_LEDGER_UNSAFE'; }
function refusal(reason) {
  const result = { ok: false, skipped: 'CAP', reason, detail: DETAILS.get(reason) };
  if (reason === MONTH_CAP_EXHAUSTED || reason === DAY_CAP_EXHAUSTED) result.costCapExhausted = true;
  return result;
}
function pause(ms) { if (ms > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
function isCount(value) { return Number.isSafeInteger(value) && value >= 0; }
function isPlainObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function hasExactKeys(value, keys) { return Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)); }

function validPrice(price) {
  return isPlainObject(price) && typeof price.inputPerMTokUsd === 'number' && Number.isFinite(price.inputPerMTokUsd) && price.inputPerMTokUsd >= 0 &&
    typeof price.outputPerMTokUsd === 'number' && Number.isFinite(price.outputPerMTokUsd) && price.outputPerMTokUsd >= 0;
}
// The price row for a model: lower-cased, longest prefix wins, and a model with no row gets
// UNKNOWN_MODEL_PRICE. Throws TypeError when `prices` is not a list of [prefix, price] rows.
function priceFor(model, prices = DEFAULT_PRICES) {
  if (!Array.isArray(prices)) throw new TypeError('prices must be an array of [modelPrefix, price] rows');
  const name = typeof model === 'string' ? model.toLowerCase() : null;
  let best = null, bestLength = -1;
  for (const row of prices) {
    if (!Array.isArray(row) || row.length !== 2 || typeof row[0] !== 'string' || !row[0] || !validPrice(row[1]))
      throw new TypeError('each price row must be [modelPrefix, { inputPerMTokUsd, outputPerMTokUsd }] with finite prices >= 0');
    const prefix = row[0].toLowerCase();
    if (name !== null && name.startsWith(prefix) && prefix.length > bestLength) { best = row[1]; bestLength = prefix.length; }
  }
  return best || UNKNOWN_MODEL_PRICE;
}
// Deliberately over-counts: about 3 bytes of UTF-8 per token.
function estimateInputTokens(text) {
  if (typeof text !== 'string') throw new TypeError('text must be a string');
  return Math.ceil(Buffer.byteLength(text, 'utf8') / 3);
}
// Tokens times USD per million tokens is micro-USD; the total is rounded up to a whole micro-USD.
function estimateUsdMicros({ model, inputTokens, outputTokens, prices } = {}) {
  if (!isCount(inputTokens) || !isCount(outputTokens)) throw new TypeError('token counts must be safe integers >= 0');
  const price = priceFor(model, prices === undefined ? DEFAULT_PRICES : prices);
  const micros = Math.ceil(inputTokens * price.inputPerMTokUsd + outputTokens * price.outputPerMTokUsd);
  if (!Number.isSafeInteger(micros)) throw new TypeError('the estimate is not a safe integer');
  return micros;
}
function defaultLedgerDir(home = os.homedir()) {
  if (typeof home !== 'string' || !home) throw new TypeError('home must be a non-empty path');
  return path.join(home, '.secvelope', 'ai');
}

function resolveCaps(caps) {
  if (!isPlainObject(caps)) return null;
  for (const key of Object.keys(caps)) if (!Object.hasOwn(DEFAULT_CAPS, key)) return null;
  const merged = { ...DEFAULT_CAPS, ...caps };
  for (const value of [merged.monthlyUsd, merged.dailyUsd]) {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > MAX_CAP_USD) return null;
  }
  return { monthlyUsd: merged.monthlyUsd, dailyUsd: merged.dailyUsd, monthlyMicros: capMicros(merged.monthlyUsd), dailyMicros: capMicros(merged.dailyUsd) };
}
// Whole micro-USD at or below the cap: rounding at picodollar precision absorbs float noise (a cap is at
// most 1000, so cap * 1e12 stays below 2^53), and the floor never lets a finer cap round up past itself.
function capMicros(usd) { return Math.floor(Math.round(usd * 1e12) / 1e6); }
function periods(at) {
  const iso = new Date(at).toISOString();
  return { month: iso.slice(0, 7), day: iso.slice(0, 10) };
}
function freshLedger(at) {
  const { month, day } = periods(at);
  return { version: 1, owner: OWNER, month, day, monthUsdMicros: 0, dayUsdMicros: 0, calls: 0, reservations: [] };
}
function validLedger(value) {
  if (!isPlainObject(value) || !hasExactKeys(value, LEDGER_KEYS)) return false;
  if (value.version !== 1 || value.owner !== OWNER || typeof value.month !== 'string' || !MONTH.test(value.month) ||
      typeof value.day !== 'string' || !DAY.test(value.day) || value.day.slice(0, 7) !== value.month) return false;
  if (!isCount(value.monthUsdMicros) || !isCount(value.dayUsdMicros) || !isCount(value.calls)) return false;
  if (!Array.isArray(value.reservations) || value.reservations.length > MAX_RESERVATIONS) return false;
  const ids = new Set();
  for (const entry of value.reservations) {
    if (!isPlainObject(entry) || !hasExactKeys(entry, RESERVATION_KEYS)) return false;
    if (typeof entry.id !== 'string' || !UUID.test(entry.id) || ids.has(entry.id) || !isCount(entry.usdMicros) || !isCount(entry.at)) return false;
    ids.add(entry.id);
  }
  return true;
}
function charge(ledger, usdMicros) {
  ledger.monthUsdMicros = Math.min(Number.MAX_SAFE_INTEGER, ledger.monthUsdMicros + usdMicros);
  ledger.dayUsdMicros = Math.min(Number.MAX_SAFE_INTEGER, ledger.dayUsdMicros + usdMicros);
}
function pendingMicros(ledger) {
  let total = 0;
  for (const entry of ledger.reservations) total += entry.usdMicros;
  return total;
}
// Rolls the ledger over to the UTC month and day of `at`, then charges in full and removes every
// reservation older than ttlMs or dated more than ttlMs ahead. Returns whether anything changed.
// Periods only move forward: a clock that steps back keeps the later period and its recorded spend,
// so it can never zero the caps. The fixed-width YYYY-MM and YYYY-MM-DD strings compare in date order.
function advance(ledger, at, ttlMs) {
  const { month, day } = periods(at);
  let changed = false;
  if (month > ledger.month) { ledger.monthUsdMicros = 0; ledger.calls = 0; ledger.month = month; changed = true; }
  if (day > ledger.day) { ledger.dayUsdMicros = 0; ledger.day = day; changed = true; }
  const kept = [];
  for (const entry of ledger.reservations) {
    if (at - entry.at > ttlMs || entry.at - at > ttlMs) { charge(ledger, entry.usdMicros); changed = true; } else kept.push(entry);
  }
  ledger.reservations = kept;
  return changed;
}

// A directory Secvelope owns alone: a real directory, not a symlink, owned by this user, mode 0700.
function checkDirectory(dir) {
  const stat = fs.lstatSync(dir);
  if (stat.isSymbolicLink() || !stat.isDirectory() || !privateFs.privateMode(stat, true)) throw failure('AI_COST_LEDGER_UNSAFE');
}
// Creates the missing levels of `dir` one at a time (0700), then checks each created level and `dir`.
// The deepest existing ancestor is resolved first; on macOS the temp directory sits behind a symlink.
function prepareDirectory(dir) {
  const missing = [];
  let existing = dir;
  for (;;) {
    try { fs.lstatSync(existing); break; }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      const parent = path.dirname(existing);
      if (parent === existing) throw failure('AI_COST_LEDGER_UNSAFE');
      missing.unshift(path.basename(existing));
      existing = parent;
    }
  }
  let current = existing === dir ? path.join(fs.realpathSync(path.dirname(dir)), path.basename(dir)) : fs.realpathSync(existing);
  const levels = [];
  for (const name of missing) {
    current = path.join(current, name);
    try { fs.mkdirSync(current, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
    levels.push(current);
  }
  if (!levels.length) levels.push(current);
  for (const level of levels) checkDirectory(level);
  return current;
}

// 'owned', 'replacing' (an otherwise owned 0600 file with nlink 0, a rename in flight) or 'unsafe'.
function fileVerdict(stat) {
  if (stat.isSymbolicLink() || !stat.isFile() || !privateFs.privateMode(stat, false)) return 'unsafe';
  if (stat.nlink === 1) return 'owned';
  return stat.nlink === 0 ? 'replacing' : 'unsafe';
}
// Opens without following links, checks the descriptor is the file lstat saw, and reads at most
// `maximum` bytes. Returns null when the name moved to another file in between.
function readBounded(file, before, maximum, tooLarge) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const after = fs.fstatSync(fd);
    if (after.dev !== before.dev || after.ino !== before.ino) return null;
    const buffer = Buffer.alloc(maximum + 1);
    let length = 0;
    for (;;) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length, null);
      length += count;
      if (length > maximum) throw failure(tooLarge);
      if (count === 0) break;
    }
    return { bytes: buffer.subarray(0, length), stat: after };
  } finally { fs.closeSync(fd); }
}
// The ledger and the stat it was read from, or null when there is no ledger yet.
function readLedger(file) {
  for (let attempt = 1; ; attempt += 1) {
    let before;
    try { before = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    const verdict = fileVerdict(before);
    if (verdict === 'unsafe') throw failure('AI_COST_LEDGER_UNSAFE');
    if (verdict === 'owned') {
      if (before.size > MAX_LEDGER_BYTES) throw failure('AI_COST_LEDGER_INVALID');
      let read;
      try { read = readBounded(file, before, MAX_LEDGER_BYTES, 'AI_COST_LEDGER_INVALID'); }
      catch (error) { if (error.code !== 'ENOENT') throw error; read = null; }
      if (read) {
        const text = read.bytes.toString('utf8');
        if (!Buffer.from(text, 'utf8').equals(read.bytes)) throw failure('AI_COST_LEDGER_INVALID');
        let value;
        try { value = JSON.parse(text); } catch (_) { throw failure('AI_COST_LEDGER_INVALID'); }
        if (!validLedger(value)) throw failure('AI_COST_LEDGER_INVALID');
        return { ledger: value, stat: read.stat };
      }
    }
    if (attempt >= REPLACE_ATTEMPTS) throw failure('AI_COST_LEDGER_UNSAFE');
    pause(5 * attempt);
  }
}

const syncDirectory = privateFs.syncDirectory;
function writeNew(file, text) {
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.fchmodSync(fd, 0o600); fs.writeFileSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
function serialize(ledger) { return `${JSON.stringify(ledger)}\n`; }
// Writes a new 0600 temp file (exclusive, no link following, fsynced), renames it over the ledger and
// fsyncs the directory. The temp file never outlives the call.
function replaceLedger(dir, file, ledger, previous) {
  const text = serialize(ledger);
  if (Buffer.byteLength(text, 'utf8') > MAX_LEDGER_BYTES) throw failure('AI_COST_RESERVATIONS_FULL');
  const temporary = path.join(dir, `${LEDGER_NAME}.${crypto.randomUUID()}.tmp`);
  try {
    writeNew(temporary, text);
    let current = null;
    try { current = fs.lstatSync(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    // The lock serializes cooperating writers; a ledger that changed underneath it anyway is not replaced.
    if (previous ? !current || current.dev !== previous.dev || current.ino !== previous.ino : current !== null) throw failure('AI_COST_LEDGER_UNSAFE');
    fs.renameSync(temporary, file);
    // The new ledger is in place and every later reader sees it. A failed directory fsync leaves only
    // its durability across a crash uncertain, so the operation stands rather than being reported as
    // refused: a refusal must never leave a reservation behind.
    try { syncDirectory(dir); } catch (_) { /* Durability unconfirmed; the change itself is visible. */ }
  } finally {
    try { fs.unlinkSync(temporary); } catch (_) { /* Already renamed into place, or never created. */ }
  }
}

function parseLock(bytes) {
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch (_) { return null; }
  if (!isPlainObject(value) || value.version !== 1 || value.owner !== OWNER || !Number.isSafeInteger(value.pid) || value.pid < 1 ||
      typeof value.id !== 'string' || !UUID.test(value.id) || !isCount(value.at)) return null;
  return value;
}
function processGone(pid) {
  try { process.kill(pid, 0); return false; } catch (error) { return error.code === 'ESRCH'; }
}

function createCostLedger({ dir, caps = DEFAULT_CAPS, now = Date.now, lockWaitMs = 250, lockStaleMs = 10000, reservationTtlMs = 60000 } = {}) {
  if (typeof dir !== 'string' || !path.isAbsolute(dir)) throw new TypeError('dir must be an absolute path');
  if (typeof now !== 'function') throw new TypeError('now must be a function');
  if (!isCount(lockWaitMs)) throw new TypeError('lockWaitMs must be a safe integer >= 0');
  if (!Number.isSafeInteger(lockStaleMs) || lockStaleMs <= 0) throw new TypeError('lockStaleMs must be a safe integer > 0');
  if (!Number.isSafeInteger(reservationTtlMs) || reservationTtlMs <= 0) throw new TypeError('reservationTtlMs must be a safe integer > 0');
  const root = path.resolve(dir);
  const limits = resolveCaps(caps);

  // The injected clock drives periods and reservations. The lock's recorded time and age use the wall
  // clock; how long a caller waits for the lock is measured on the monotonic clock.
  function currentTime() {
    const at = now();
    if (!isCount(at)) throw new TypeError('now() must return integer milliseconds');
    return at;
  }
  // 'held', 'stale' or 'gone' for an existing lock file, with the stat and bytes it was judged on.
  function inspectLock(file) {
    let stat;
    try { stat = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return { state: 'gone' }; throw error; }
    const verdict = fileVerdict(stat);
    if (verdict === 'unsafe' || stat.size > MAX_LOCK_BYTES) throw failure('AI_COST_LEDGER_UNSAFE');
    // nlink 0: the holder is unlinking it right now (lstat can see the inode mid-unlink).
    if (verdict === 'replacing') return { state: 'gone' };
    let read;
    try { read = readBounded(file, stat, MAX_LOCK_BYTES, 'AI_COST_LEDGER_UNSAFE'); }
    catch (error) { if (error.code === 'ENOENT') return { state: 'gone' }; throw error; }
    if (!read) return { state: 'gone' };
    // An empty or unparsable lock is held (its creator may be mid-write) until its mtime is stale. A lock
    // dated ahead of the clock (the clock stepped back) ages out the same way, by absolute distance.
    const holder = parseLock(read.bytes);
    const age = Math.abs(Date.now() - (holder ? holder.at : stat.mtimeMs));
    if (age > lockStaleMs || (holder && processGone(holder.pid))) return { state: 'stale', stat, bytes: read.bytes };
    return { state: 'held', stat };
  }
  // Removes the lock judged stale only while the name still holds that same file, unchanged: same dev,
  // inode, size, mtime and ctime, and the same bytes. A fresh lock another process created meanwhile,
  // even one that reused the inode, has a new id and is left alone.
  function breakStale(file, lock) {
    try {
      const again = fs.lstatSync(file);
      if (again.dev !== lock.stat.dev || again.ino !== lock.stat.ino || again.size !== lock.stat.size ||
          again.mtimeMs !== lock.stat.mtimeMs || again.ctimeMs !== lock.stat.ctimeMs) return;
      const read = readBounded(file, again, MAX_LOCK_BYTES, 'AI_COST_LEDGER_UNSAFE');
      if (read && read.bytes.equals(lock.bytes)) fs.unlinkSync(file);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  // Removes a lock this process just created, only while the name still holds that inode.
  function removeCreated(file, created) {
    try {
      const current = fs.lstatSync(file);
      if (created && current.dev === created.dev && current.ino === created.ino) fs.unlinkSync(file);
    } catch (_) { /* Left to go stale. */ }
  }
  function acquireLock(directory) {
    const file = path.join(directory, LOCK_NAME), id = crypto.randomUUID();
    const deadline = performance.now() + lockWaitMs;
    let breaks = 0, quickRetries = 0;
    for (;;) {
      let fd = null, lock;
      try {
        // Windows has no O_NOFOLLOW. Check the entry before each exclusive create.
        if (process.platform === 'win32') {
          const entry = fs.lstatSync(file, { throwIfNoEntry: false });
          if (entry && (fileVerdict(entry) === 'unsafe' || entry.size > MAX_LOCK_BYTES)) throw failure('AI_COST_LEDGER_UNSAFE');
        }
        try { fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600); }
        catch (error) {
          if (error.code !== 'EEXIST') throw error;
          lock = inspectLock(file);
        }
      } catch (error) {
        // A Windows lock pending deletion can temporarily reject a competing
        // open or lstat. Retry only before ownership, within the original wait.
        const remaining = deadline - performance.now();
        if (process.platform !== 'win32' || !['EPERM', 'EACCES', 'EBUSY'].includes(error.code) || remaining <= 0) throw error;
        pause(Math.min(LOCK_PAUSE_MS, remaining));
        continue;
      }
      if (fd !== null) {
        let created = null;
        try {
          created = fs.fstatSync(fd);
          fs.fchmodSync(fd, 0o600);
          fs.writeFileSync(fd, `${JSON.stringify({ version: 1, owner: OWNER, pid: process.pid, id, at: Date.now() })}\n`);
          fs.fsyncSync(fd);
        } catch (error) {
          try { fs.closeSync(fd); } catch (_) { /* Already failing. */ }
          removeCreated(file, created);
          throw error;
        }
        const lock = { file, id };
        try { fs.closeSync(fd); } catch (error) { releaseLock(lock); throw error; }
        return lock;
      }
      if (lock.state === 'stale' && breaks < STALE_BREAKS) {
        breaks += 1;
        breakStale(file, lock);
        continue;
      }
      // Released between the create and the look: try again at once a few times, then wait like any other.
      if (lock.state === 'gone' && quickRetries < QUICK_RETRIES) {
        quickRetries += 1;
        continue;
      }
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw failure('AI_COST_LEDGER_BUSY');
      pause(Math.min(LOCK_PAUSE_MS, remaining));
    }
  }
  // True while the lock file still holds this process's id. Checked before the ledger is replaced, so a
  // process whose lock was taken from it (judged stale while it stalled) never overwrites the ledger.
  function stillHeld(lock) {
    try {
      const stat = fs.lstatSync(lock.file);
      if (fileVerdict(stat) !== 'owned' || stat.size > MAX_LOCK_BYTES) return false;
      const read = readBounded(lock.file, stat, MAX_LOCK_BYTES, 'AI_COST_LEDGER_UNSAFE');
      const holder = read ? parseLock(read.bytes) : null;
      return Boolean(holder) && holder.id === lock.id;
    } catch (_) { return false; }
  }
  function releaseLock(lock) {
    try {
      const stat = fs.lstatSync(lock.file);
      if (stat.isSymbolicLink() || !stat.isFile() || stat.nlink !== 1 || stat.size > MAX_LOCK_BYTES) return;
      const read = readBounded(lock.file, stat, MAX_LOCK_BYTES, 'AI_COST_LEDGER_UNSAFE');
      const holder = read ? parseLock(read.bytes) : null;
      if (holder && holder.id === lock.id) fs.unlinkSync(lock.file);
    } catch (_) { /* A lock that is not provably ours is left to its owner or to staleness. */ }
  }
  // Runs `operate(ledger, at)` on the rolled-over ledger under the lock. operate returns
  // { result, mutated }; the ledger is written when rollover, expiry or the operation changed it.
  function withLedger(operate) {
    const directory = prepareDirectory(root);
    const lock = acquireLock(directory);
    try {
      const file = path.join(directory, LEDGER_NAME);
      const read = readLedger(file), at = currentTime();
      const ledger = read ? read.ledger : freshLedger(at);
      let changed = read ? advance(ledger, at, reservationTtlMs) : false;
      const outcome = operate(ledger, at);
      if (outcome.mutated) changed = true;
      if (changed) {
        if (!stillHeld(lock)) throw failure('AI_COST_LEDGER_BUSY');
        replaceLedger(directory, file, ledger, read ? read.stat : null);
      }
      return outcome.result;
    } finally { releaseLock(lock); }
  }

  function reserve(request) {
    if (!limits) return refusal('AI_COST_CAPS_INVALID');
    if (limits.monthlyUsd === 0 || limits.dailyUsd === 0) return refusal('AI_COST_DISABLED');
    const usdMicros = isPlainObject(request) ? request.usdMicros : undefined;
    if (!isCount(usdMicros)) return refusal('AI_COST_REQUEST_INVALID');
    // A request larger than a cap on its own is refused before anything on disk is created or read.
    if (usdMicros > limits.monthlyMicros) return refusal(MONTH_CAP_EXHAUSTED);
    if (usdMicros > limits.dailyMicros) return refusal(DAY_CAP_EXHAUSTED);
    try {
      return withLedger((ledger, at) => {
        if (ledger.reservations.length >= MAX_RESERVATIONS) return { mutated: false, result: refusal('AI_COST_RESERVATIONS_FULL') };
        const pending = pendingMicros(ledger);
        // Equal to a cap is allowed; anything past it is refused before the call is made.
        if (ledger.monthUsdMicros + pending + usdMicros > limits.monthlyMicros) return { mutated: false, result: refusal(MONTH_CAP_EXHAUSTED) };
        if (ledger.dayUsdMicros + pending + usdMicros > limits.dailyMicros) return { mutated: false, result: refusal(DAY_CAP_EXHAUSTED) };
        const entry = { id: crypto.randomUUID(), usdMicros, at };
        ledger.reservations.push(entry);
        if (Buffer.byteLength(serialize(ledger), 'utf8') > MAX_LEDGER_BYTES) {
          ledger.reservations.pop();
          return { mutated: false, result: refusal('AI_COST_RESERVATIONS_FULL') };
        }
        return { mutated: true, result: { ok: true, reservation: { id: entry.id, usdMicros } } };
      });
    } catch (error) { return refusal(reasonFor(error)); }
  }

  // Charges 0 when nothing was sent, the usage estimate when a sent call reported valid usage with
  // input tokens, and the full reservation otherwise. Never throws and never charges an id twice.
  function settle(reservation, outcome) {
    try {
      if (!isPlainObject(reservation) || typeof reservation.id !== 'string' || !UUID.test(reservation.id)) return { ok: false, reason: 'AI_COST_REQUEST_INVALID' };
      const { sent, usage, model, prices } = isPlainObject(outcome) ? outcome : {};
      const wasSent = sent !== false;
      let measured = null;
      if (wasSent && isPlainObject(usage) && Number.isSafeInteger(usage.inputTokens) && usage.inputTokens > 0 && isCount(usage.outputTokens)) {
        try { measured = estimateUsdMicros({ model, inputTokens: usage.inputTokens, outputTokens: usage.outputTokens, prices }); } catch (_) { measured = null; }
      }
      return withLedger(ledger => {
        let found = null;
        const kept = [];
        for (const entry of ledger.reservations) {
          if (found === null && entry.id === reservation.id) found = entry;
          else kept.push(entry);
        }
        if (found === null) return { mutated: false, result: { ok: true, alreadySettled: true } };
        const charged = !wasSent ? 0 : measured === null ? found.usdMicros : measured;
        ledger.reservations = kept;
        charge(ledger, charged);
        if (wasSent) ledger.calls = Math.min(Number.MAX_SAFE_INTEGER, ledger.calls + 1);
        return { mutated: true, result: { ok: true, chargedUsdMicros: charged } };
      });
    } catch (error) { return { ok: false, reason: reasonFor(error) }; }
  }

  // Read-only: no lock, no write, never creates anything. Totals are shown rolled over and with
  // expired reservations charged, as the next write would record them.
  function status() {
    const caps = { monthlyCapUsd: limits ? limits.monthlyUsd : null, dailyCapUsd: limits ? limits.dailyUsd : null };
    const unknown = { month: null, day: null, monthUsd: null, dayUsd: null, pendingUsd: null, calls: null };
    try {
      const at = currentTime();
      let ledger = freshLedger(at);
      let exists = true;
      try { fs.lstatSync(root); } catch (error) { if (error.code !== 'ENOENT') throw error; exists = false; }
      if (exists) {
        checkDirectory(root);
        const read = readLedger(path.join(root, LEDGER_NAME));
        if (read) { ledger = read.ledger; advance(ledger, at, reservationTtlMs); }
      }
      const totals = { month: ledger.month, day: ledger.day, monthUsd: ledger.monthUsdMicros / 1e6, dayUsd: ledger.dayUsdMicros / 1e6,
        pendingUsd: pendingMicros(ledger) / 1e6, calls: ledger.calls };
      if (!limits) return { ok: false, reason: 'AI_COST_CAPS_INVALID', ...totals, ...caps };
      return { ok: true, ...totals, ...caps };
    } catch (error) { return { ok: false, reason: reasonFor(error), ...unknown, ...caps }; }
  }

  return { reserve, settle, status };
}

module.exports = { DEFAULT_CAPS, DEFAULT_PRICES, UNKNOWN_MODEL_PRICE, priceFor, estimateInputTokens, estimateUsdMicros, defaultLedgerDir, createCostLedger };
