// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { SCHEMA, TEST_LIST, MAX_AGE_MS, aggregate } = require('./runner.js');
const now = 1800000000000;
function row(test, status = 'pass', at = now) {
  return {schema: SCHEMA, test, status, at};
}
function score(records) {
  const card = aggregate(records, {now});
  assert.equal(card.qualified, false);
  assert.equal(card.qualificationBlocked, true);
  assert.equal(card.pass + card.fail + card.skip + card.platform + card.stale + card.missingEvidence, card.expected);
  return card;
}
test('scorecard maps each standalone kernel suite to a distinct identifier', () => {
  const files = fs.readdirSync(path.join(__dirname, '..')).filter(f => /^kernel-.*\.test\.js$/.test(f));
  assert.deepEqual([...TEST_LIST].sort(), files.map(f => f.slice(0, -8)).sort());
});
test('scorecard counts fresh evidence without granting qualification', () => {
  const card = score(TEST_LIST.map(id => row(id)));
  assert.equal(card.pass, TEST_LIST.length);
  assert.equal(card.missingEvidence, 0);
});
test('scorecard distinguishes absent, invalid and unknown results', () => {
  const card = score([null, {}, row('unlisted'), row(TEST_LIST[0], 'unknown')]);
  assert.equal(card.unknownRecords, 1);
  assert.equal(card.invalidRecords, 3);
  assert.equal(card.missingEvidence, TEST_LIST.length);
});
test('scorecard flags stale and future timestamps', () => {
  const card = score([row(TEST_LIST[0], 'pass', now - MAX_AGE_MS - 1), row(TEST_LIST[1], 'pass', now + 1)]);
  assert.equal(card.stale, 2);
  assert.equal(card.pass, 0);
});
test('scorecard counts failures, skips and unsupported platforms separately', () => {
  const card = score([row(TEST_LIST[0], 'fail'), row(TEST_LIST[1], 'skip'), row(TEST_LIST[2], 'platform')]);
  assert.deepEqual([card.fail, card.skip, card.platform, card.pass], [1,1,1,0]);
});
const LIMIT = 1000;
function passes() {
  return TEST_LIST.map(id => row(id));
}
function padded(count) {
  const records = passes();
  while (records.length < count) records.push(row(TEST_LIST[0]));
  return records;
}
test('a failure wins a same-timestamp tie in either order', () => {
  const failure = row(TEST_LIST[0], 'fail');
  const forward = score([...passes(), failure]);
  const reverse = score([failure, ...passes()]);
  for (const card of [forward, reverse]) {
    assert.equal(card.fail, 1);
    assert.equal(card.pass, TEST_LIST.length - 1);
  }
  assert.deepEqual(forward, reverse);
});
test('an identical duplicate record is harmless', () => {
  const card = score([...passes(), row(TEST_LIST[0])]);
  assert.equal(card.pass, TEST_LIST.length);
  assert.equal(card.fail, 0);
  assert.equal(card.invalidRecords, 0);
});
test('a strictly newer pass supersedes an older failure in either order', () => {
  const older = row(TEST_LIST[0], 'fail', now - 1);
  const newer = row(TEST_LIST[0], 'pass', now);
  for (const records of [[older, newer], [newer, older]]) {
    const card = score(records);
    assert.equal(card.pass, 1);
    assert.equal(card.fail, 0);
  }
});
test('exactly 1000 valid records are supported', () => {
  const card = score(padded(LIMIT));
  assert.equal(card.pass, TEST_LIST.length);
  assert.equal(card.invalidRecords, 0);
});
test('a failure at the final accepted position still counts', () => {
  const records = padded(LIMIT - 1);
  records.push(row(TEST_LIST[0], 'fail'));
  assert.equal(records.length, LIMIT);
  const card = score(records);
  assert.equal(card.fail, 1);
  assert.equal(card.pass, TEST_LIST.length - 1);
});
test('an oversized array is rejected as invalid evidence with no passes', () => {
  const records = padded(LIMIT);
  records.push(row(TEST_LIST[0], 'fail'));
  assert.equal(records.length, LIMIT + 1);
  const card = score(records);
  assert.ok(card.invalidRecords > 0);
  assert.equal(card.pass, 0);
});
test('older evidence cannot supersede a new failure', () => {
  const card = score([row(TEST_LIST[0], 'fail'), row(TEST_LIST[0], 'pass', now - 1)]);
  assert.equal(card.fail, 1);
  assert.equal(card.pass, 0);
});
