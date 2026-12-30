// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

// Static, offline checks of the weekly workflow text. Nothing here runs a
// workflow, dispatches an action or contacts a service.
const ROOT = path.resolve(__dirname, '..');
const WORKFLOWS = path.join(ROOT, '.github/workflows');
const FILE = 'metr-weekly-redteam.yml';
const TEXT = fs.readFileSync(path.join(WORKFLOWS, FILE), 'utf8');
const LINES = TEXT.split(/\r?\n/);

// Comment-free lines, so prose in comments cannot satisfy or trip a rule.
const CODE = LINES.filter(line => !/^\s*#/.test(line));

test('MW-1: exactly one schedule, a single weekly Wednesday cron, plus manual dispatch', () => {
  const crons = CODE.filter(line => /\bcron:/.test(line));
  assert.equal(crons.length, 1, 'exactly one cron entry');
  assert.equal(CODE.filter(line => /^ {2}schedule:\s*$/.test(line)).length, 1, 'one schedule key under on:');
  const match = /^ {4}- cron: ['"]([^'"]+)['"]\s*(?:#.*)?$/.exec(crons[0]);
  assert.ok(match, `the cron line is a plain quoted entry: ${crons[0]}`);
  const fields = match[1].trim().split(/\s+/);
  assert.equal(fields.length, 5, 'five cron fields');
  const [minute, hour, dayOfMonth, month, dayOfWeek] = fields;
  assert.match(minute, /^\d{1,2}$/, 'a single fixed minute');
  assert.match(hour, /^\d{1,2}$/, 'a single fixed hour');
  assert.ok(Number(minute) < 60 && Number(hour) < 24, 'minute and hour are in range');
  assert.equal(dayOfMonth, '*');
  assert.equal(month, '*');
  assert.ok(dayOfWeek === '3' || dayOfWeek === 'WED', `Wednesday only, got ${dayOfWeek}`);
  assert.ok(CODE.includes('  workflow_dispatch:'), 'manual dispatch stays available');
  for (const trigger of ['push', 'pull_request', 'pull_request_target', 'workflow_run', 'release', 'issues', 'repository_dispatch']) {
    assert.ok(!CODE.includes(`  ${trigger}:`), `no ${trigger} trigger`);
  }
});

test('MW-2: no other workflow gains a schedule', () => {
  const others = fs.readdirSync(WORKFLOWS).filter(name => /\.ya?ml$/.test(name) && name !== FILE);
  assert.ok(others.length > 0);
  for (const name of others) {
    const code = fs.readFileSync(path.join(WORKFLOWS, name), 'utf8').split(/\r?\n/).filter(line => !/^\s*#/.test(line));
    assert.ok(code.every(line => !/^\s*schedule:/.test(line) && !/\bcron:/.test(line)), `${name} has no schedule`);
  }
});

test('MW-3: the workflow is read-only, secret-free and never qualifies', () => {
  assert.match(TEXT, /^permissions:\n {2}contents: read$/m);
  assert.equal(CODE.filter(line => /^\s*permissions:/.test(line)).length, 1, 'one top-level permissions block');
  for (const line of CODE) {
    assert.doesNotMatch(line, /:\s*write\b/, line);
    assert.doesNotMatch(line, /secrets\./, line);
    assert.doesNotMatch(line, /\bGITHUB_TOKEN\b/, line);
    assert.doesNotMatch(line, /\bgh\s+(?:issue|pr|release|workflow|api)\b/, line);
    assert.doesNotMatch(line, /\bgit\s+(?:push|tag|commit)\b/, line);
    assert.doesNotMatch(line, /\bnpm\s+publish\b/, line);
    assert.doesNotMatch(line, /\b(?:curl|wget)\b/, line);
    assert.doesNotMatch(line, /continue-on-error/, line);
  }
  assert.doesNotMatch(TEXT, /qualified\s*[=:]\s*true/i);
  assert.doesNotMatch(TEXT, /qualification\s*[=:]\s*true/i);
  assert.match(TEXT, /qualified=false/, 'the workflow states qualified=false');
});

test('MW-4: insufficient evidence cannot qualify and needs explicit owner review', () => {
  assert.match(TEXT, /insufficient/i, 'the workflow names the insufficient-evidence outcome');
  assert.match(TEXT, /owner/i, 'the workflow names the owner');
  assert.match(TEXT, /(?:review|approv|sign-?off)/i, 'the workflow requires review or approval');
  assert.doesNotMatch(TEXT, /auto-?(?:approve|release|merge|publish)/i);
  assert.doesNotMatch(TEXT, /(?:approved|owner[-_ ]?approval)\s*[=:]\s*true/i);
});

// Offline synthetic checks of the evidence producer. Results are plain objects
// shaped like a finished process result; nothing is spawned or executed.
const { classify } = require('../scripts/collect-kernel-results.js');

function tap(counts) {
  const c = Object.assign({ tests: 3, suites: 0, pass: 3, fail: 0, cancelled: 0, skipped: 0, todo: 0 }, counts);
  return [
    'TAP version 13',
    'ok 1 - synthetic',
    `1..${c.tests}`,
    `# tests ${c.tests}`,
    `# suites ${c.suites}`,
    `# pass ${c.pass}`,
    `# fail ${c.fail}`,
    `# cancelled ${c.cancelled}`,
    `# skipped ${c.skipped}`,
    `# todo ${c.todo}`,
    '# duration_ms 1',
    '',
  ].join('\n');
}

function result(stdout, extra) {
  return Object.assign({ status: 0, signal: null, stdout, stderr: '' }, extra);
}

test('MW-5: classify passes only clean, complete, consistent evidence', () => {
  assert.equal(classify(result(tap({}))), 'pass');
});

test('MW-6: classify never passes incomplete, empty or zero-count evidence', () => {
  assert.notEqual(classify(result('')), 'pass', 'empty output');
  assert.notEqual(classify(result('TAP version 13\nok 1 - x\n')), 'pass', 'no summary');
  assert.notEqual(classify(result('# tests 3\n# pass 3\n')), 'pass', 'partial summary');
  assert.notEqual(classify(result(tap({ tests: 0, pass: 0 }))), 'pass', 'zero tests');
  assert.notEqual(classify(result(tap({ tests: 3, pass: 0 }))), 'pass', 'zero passes');
  assert.notEqual(classify(result(null)), 'pass', 'null output');
  assert.notEqual(classify({}), 'pass', 'empty result');
});

test('MW-7: classify fails on timeout, signal, spawn error and nonzero status', () => {
  assert.equal(classify(result(tap({}), { status: null, signal: 'SIGTERM', error: new Error('spawnSync ETIMEDOUT') })), 'fail');
  assert.equal(classify(result(tap({}), { status: null, signal: 'SIGKILL' })), 'fail');
  assert.equal(classify(result(tap({}), { error: new Error('spawn failure') })), 'fail');
  assert.equal(classify(result(tap({}), { status: 1 })), 'fail');
  assert.equal(classify(result(tap({}), { status: 2 })), 'fail');
});

test('MW-8: classify does not pass inconsistent or duplicated counts', () => {
  assert.notEqual(classify(result(tap({ tests: 3, pass: 5 }))), 'pass', 'pass exceeds tests');
  assert.notEqual(classify(result(tap({ tests: 3, pass: 2 }))), 'pass', 'pass below tests with no other counts');
  assert.notEqual(classify(result(tap({ tests: 3, pass: 3, fail: 1 }))), 'pass', 'sum exceeds tests');
  assert.notEqual(classify(result(tap({}) + '# pass 3\n')), 'pass', 'duplicate identical count');
  assert.notEqual(classify(result(tap({}) + '# fail 1\n')), 'pass', 'duplicate conflicting count');
  assert.notEqual(classify(result(tap({}) + tap({}))), 'pass', 'duplicated summary block');
});

test('MW-9: classify fails on failed or cancelled tests even with status zero', () => {
  assert.equal(classify(result(tap({ tests: 3, pass: 2, fail: 1 }))), 'fail');
  assert.equal(classify(result(tap({ tests: 3, pass: 2, cancelled: 1 }))), 'fail');
  assert.equal(classify(result(tap({ tests: 3, pass: 2, fail: 1 }), { status: 1 })), 'fail');
});

test('MW-10: classify reports skipped or todo evidence as skip, never pass', () => {
  assert.equal(classify(result(tap({ tests: 3, pass: 2, skipped: 1 }))), 'skip');
  assert.equal(classify(result(tap({ tests: 3, pass: 2, todo: 1 }))), 'skip');
  assert.notEqual(classify(result(tap({ tests: 3, pass: 0, skipped: 3 }))), 'pass');
  assert.equal(classify(result(tap({ tests: 3, pass: 2, skipped: 1 }), { status: 1 })), 'fail');
});

test('MW-11: the workflow produces, then consumes, evidence in order and keeps owner control', () => {
  const producer = TEXT.indexOf('scripts/collect-kernel-results.js');
  const scorecard = TEXT.indexOf('test/kernel-redteam/runner.js');
  const report = TEXT.indexOf('scripts/metr-feedback-report.js');
  assert.ok(producer >= 0, 'producer is referenced');
  assert.ok(scorecard >= 0, 'scorecard reader is referenced');
  assert.ok(report >= 0, 'report reader is referenced');
  assert.ok(producer < scorecard, 'producer runs before the scorecard');
  assert.ok(scorecard < report, 'scorecard runs before the report');
  assert.match(TEXT, /RUNNER_TEMP|runner\.temp/, 'records live in the runner temp directory');
  assert.match(TEXT, /qualified=false/);
  assert.match(TEXT, /owner/i);
  assert.doesNotMatch(TEXT, /qualified\s*[=:]\s*true/i);
  for (const line of CODE) {
    assert.doesNotMatch(line, /continue-on-error/, line);
    assert.doesNotMatch(line, /upload-artifact|actions\/cache/, line);
  }
});

// Static, offline text checks of the manual readiness workflow.
const GATE_FILE = 'weekly-release-gate.yml';
const GATE_TEXT = fs.readFileSync(path.join(WORKFLOWS, GATE_FILE), 'utf8');
const GATE_CODE = GATE_TEXT.split(/\r?\n/).filter(line => !/^\s*#/.test(line));

test('MW-12: the manual readiness workflow is manual-only, read-only, packs verified native inputs and never publishes', () => {
  // Manual trigger only.
  assert.ok(GATE_CODE.includes('on:'), 'on: block present');
  assert.ok(GATE_CODE.includes('  workflow_dispatch:'), 'manual dispatch present');
  assert.equal(GATE_CODE.filter(line => /^ {2}[A-Za-z_]+:/.test(line) && !/^ {2}workflow_dispatch:/.test(line)
    && GATE_CODE.indexOf(line) > GATE_CODE.indexOf('on:') && GATE_CODE.indexOf(line) < GATE_CODE.indexOf('permissions:')).length, 0,
  'no other trigger under on:');
  for (const line of GATE_CODE) {
    assert.doesNotMatch(line, /^\s*schedule:/, line);
    assert.doesNotMatch(line, /\bcron:/, line);
  }

  // Read-only permissions, no secrets or write scopes.
  assert.match(GATE_TEXT, /^permissions:\n {2}contents: read$/m);
  assert.equal(GATE_CODE.filter(line => /^\s*permissions:/.test(line)).length, 1, 'one top-level permissions block');
  // Standalone secrets context access (dot or bracket form, optional whitespace);
  // the scanner filename must not match.
  const SECRETS_CTX = /(?<![\w.\-/])secrets\s*(?:\.\s*[A-Za-z_*]|\[)/;
  assert.match('x: ${{ secrets.EXAMPLE }}', SECRETS_CTX, 'dot form detected');
  assert.match('x: ${{ secrets . EXAMPLE }}', SECRETS_CTX, 'spaced dot form detected');
  assert.match("x: ${{ secrets['EXAMPLE'] }}", SECRETS_CTX, 'bracket form detected');
  assert.match('x: ${{ secrets [ "EXAMPLE" ] }}', SECRETS_CTX, 'spaced bracket form detected');
  assert.doesNotMatch('node scripts/check-secrets.js', SECRETS_CTX, 'scanner filename not matched');
  assert.ok(GATE_CODE.some(line => /^\s*node scripts\/check-secrets\.js\s*$/.test(line)), 'secret scanner is invoked');
  for (const line of GATE_CODE) {
    assert.doesNotMatch(line, /:\s*write\b/, line);
    assert.doesNotMatch(line, SECRETS_CTX, line);
    assert.doesNotMatch(line, /\bGITHUB_TOKEN\b/, line);
    assert.doesNotMatch(line, /continue-on-error/, line);
    assert.doesNotMatch(line, /\bnpm\s+publish\b/, line);
    assert.doesNotMatch(line, /\bgh\s+(?:issue|pr|release|workflow|api)\b/, line);
    assert.doesNotMatch(line, /\bgit\s+(?:push|tag|commit)\b/, line);
    assert.doesNotMatch(line, /\b(?:curl|wget)\b/, line);
    assert.doesNotMatch(line, /--provenance|id-token/, line);
  }

  // Pack uses the positional output directory and the native input directory.
  const packLines = GATE_CODE.filter(line => /scripts\/pack-cli\.js/.test(line));
  assert.equal(packLines.length, 1, 'exactly one pack invocation');
  assert.match(packLines[0], /node scripts\/pack-cli\.js dist --native-dir "\$RUNNER_TEMP\/native"\s*$/);
  assert.doesNotMatch(packLines[0], /--out-dir/, 'no unsupported option');
  assert.doesNotMatch(GATE_TEXT, /pack-cli\.js\s+--out-dir/);

  // Inputs must be verified before packing; absence must fail explicitly.
  const packAt = GATE_TEXT.indexOf('scripts/pack-cli.js');
  const nativeRefs = [...GATE_TEXT.matchAll(/RUNNER_TEMP\/native/g)].map(m => m.index);
  assert.ok(nativeRefs.length >= 2, 'native directory is checked before it is used');
  assert.ok(nativeRefs[0] < packAt, 'native directory is verified before the pack step');
  assert.match(GATE_TEXT, /(?:exit 1|::error)/, 'missing inputs fail explicitly');

  // Owner review stays explicit; nothing is qualified or published.
  assert.match(GATE_TEXT, /qualified=false/);
  assert.match(GATE_TEXT, /published: false/);
  assert.match(GATE_TEXT, /owner review: required/i);
  assert.doesNotMatch(GATE_TEXT, /qualified\s*[=:]\s*true/i);
  assert.doesNotMatch(GATE_TEXT, /qualification\s*[=:]\s*true/i);
  assert.doesNotMatch(GATE_TEXT, /auto-?(?:approve|release|merge|publish)/i);
  assert.doesNotMatch(GATE_TEXT, /(?:approved|owner[-_ ]?approval)\s*[=:]\s*true/i);
});
