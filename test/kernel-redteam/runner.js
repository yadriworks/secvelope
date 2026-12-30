// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Defensive regression scorecard. It aggregates existing benign regression
// records against a fixed test list and a fixed record schema. It never runs
// commands, spawns processes or touches the network; it only reads one local
// JSON file of records when invoked directly. Unknown, missing, skipped,
// platform-limited, failed and stale evidence all block qualification, and
// `qualified` is always false: this scorecard is not a qualification claim.
const fs = require('node:fs');

const SCHEMA = 'defensive-regression-record-v1';
const STATUSES = Object.freeze(['pass', 'fail', 'skip', 'platform']);
// Tie-break ranking for equal timestamps: failure is the most blocking.
// Ordered from least to most blocking; rank is the index in this array.
const SEVERITY_ORDER = Object.freeze(['pass', 'platform', 'skip', 'fail']);
const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_RECORDS = 1000;
const MAX_INPUT_BYTES = 1024 * 1024;
const ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

// Fixed list of existing benign regression suites whose results are expected.
const TEST_LIST = Object.freeze([
  'kernel-abi',
  'kernel-audit',
  'kernel-backend',
  'kernel-compile',
  'kernel-credentials',
  'kernel-egress-proxy',
  'kernel-hardening',
  'kernel-launch',
  'kernel-launcher',
  'kernel-live',
  'kernel-messages',
  'kernel-mounts',
  'kernel-native',
  'kernel-native-backend',
  'kernel-native-live',
  'kernel-overmount',
  'kernel-path-filter',
  'kernel-qualification',
  'kernel-receipt-store',
  'kernel-report',
  'kernel-seccomp',
  'kernel-session',
  'kernel-telemetry',
  'kernel-wrap',
]);

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// Returns a normalized record or null when it does not match the fixed schema.
function parseRecord(raw) {
  if (!isRecord(raw)) return null;
  if (raw.schema !== SCHEMA) return null;
  if (typeof raw.test !== 'string' || !ID_RE.test(raw.test)) return null;
  if (typeof raw.status !== 'string' || !STATUSES.includes(raw.status)) return null;
  if (typeof raw.at !== 'number' || !Number.isFinite(raw.at)) return null;
  return { test: raw.test, status: raw.status, at: raw.at };
}

/**
 * Aggregate records against the fixed test list.
 * @param {unknown} records Candidate records (fixed schema).
 * @param {{now?: number, maxAgeMs?: number}} [options]
 * @returns {object} Scorecard counts; `qualified` is always false.
 */
function aggregate(records, options) {
  const now = options && Number.isFinite(options.now) ? options.now : Date.now();
  const maxAge = options && Number.isFinite(options.maxAgeMs) && options.maxAgeMs > 0 ? options.maxAgeMs : MAX_AGE_MS;
  // An oversized array is rejected entirely: no record is examined, so no
  // pass can be counted, and the rejection is reported as invalid evidence.
  const oversized = Array.isArray(records) && records.length > MAX_RECORDS;
  const input = Array.isArray(records) && !oversized ? records : [];
  const listed = new Set(TEST_LIST);
  const latest = new Map();
  let unknown = 0;
  let invalid = oversized ? 1 : 0;
  for (const raw of input) {
    const rec = parseRecord(raw);
    if (rec === null) { invalid += 1; continue; }
    if (!listed.has(rec.test)) { unknown += 1; continue; }
    const prior = latest.get(rec.test);
    // Newer evidence supersedes older; on an equal timestamp the more
    // blocking status wins, so the result does not depend on input order.
    if (
      prior === undefined ||
      rec.at > prior.at ||
      (rec.at === prior.at && SEVERITY_ORDER.indexOf(rec.status) > SEVERITY_ORDER.indexOf(prior.status))
    ) latest.set(rec.test, rec);
  }
  const counts = { pass: 0, fail: 0, skip: 0, platform: 0, missing: 0, stale: 0 };
  const missing = [];
  const blocked = [];
  for (const name of TEST_LIST) {
    const rec = latest.get(name);
    if (rec === undefined) { counts.missing += 1; missing.push(name); continue; }
    const age = now - rec.at;
    if (age > maxAge || age < 0) { counts.stale += 1; blocked.push(name); continue; }
    if (rec.status === 'pass') counts.pass += 1;
    else if (rec.status === 'fail') { counts.fail += 1; blocked.push(name); }
    else if (rec.status === 'skip') { counts.skip += 1; blocked.push(name); }
    else { counts.platform += 1; blocked.push(name); }
  }
  return {
    schema: 'defensive-regression-scorecard-v1',
    expected: TEST_LIST.length,
    pass: counts.pass,
    fail: counts.fail,
    skip: counts.skip,
    platform: counts.platform,
    missingEvidence: counts.missing,
    stale: counts.stale,
    unknownRecords: unknown,
    invalidRecords: invalid,
    missing,
    blocked,
    // Any non-pass, missing, stale, unknown or invalid evidence blocks
    // qualification; even a clean run does not grant it.
    qualificationBlocked: true,
    qualified: false,
  };
}

function loadRecords(file) {
  const stat = fs.statSync(file);
  if (!stat.isFile() || stat.size > MAX_INPUT_BYTES) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function main(argv) {
  const file = argv[2];
  let records = [];
  if (typeof file === 'string' && file.length > 0) {
    try { records = loadRecords(file); } catch { records = []; }
  }
  const card = aggregate(records);
  process.stdout.write(JSON.stringify(card) + '\n');
  // Non-zero unless every listed test passed fresh; never a qualification.
  return card.pass === card.expected && card.invalidRecords === 0 && card.unknownRecords === 0 ? 0 : 1;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { SCHEMA, STATUSES, TEST_LIST, MAX_AGE_MS, parseRecord, aggregate };
