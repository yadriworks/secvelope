// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { describeError, MESSAGE_CODES } = require('../packages/cli/lib/messages.cjs');
const { describeKernelError, KERNEL_MESSAGE_CODES } = require('../packages/cli/lib/kernel-messages.cjs');

const root = path.resolve(__dirname, '..');
const NOT_REFUSAL_CODES = new Set(['RINGWALL_TOKEN', 'RINGWALL_HOOK_DEADLINE_MS', 'RINGWALL_CHECK_DEADLINE_MS', 'RINGWALL_AGENT', 'RINGWALL_SESSION']);
const CLI_PATTERN = /['"`]((?:RINGWALL|REMOTE|RECEIPT|E)_[A-Z0-9_]+)['"`]/g;
const POLICY_PATTERN = /['"`](POLICY_[A-Z0-9_]+)['"`]/g;
const KERNEL_PATTERN = /['"`](KERNEL_[A-Z0-9_]+)['"`]/g;

function codesIn(source, pattern) { return new Set(Array.from(source.matchAll(pattern), match => match[1])); }
function read(...parts) { return fs.readFileSync(path.join(root, ...parts), 'utf8'); }
function scanned() {
  const found = new Set();
  const add = codes => { for (const code of codes) if (!NOT_REFUSAL_CODES.has(code)) found.add(code); };
  add(codesIn(read('packages/cli/bin/ringwall.cjs'), CLI_PATTERN));
  const lib = path.join(root, 'packages/cli/lib');
  for (const name of fs.readdirSync(lib)) {
    if (!name.endsWith('.cjs') || name === 'kernel-messages.cjs' || name === 'messages.cjs') continue;
    add(codesIn(fs.readFileSync(path.join(lib, name), 'utf8'), CLI_PATTERN));
  }
  const policy = path.join(root, 'packages/core/src/policy');
  for (const name of fs.readdirSync(policy)) {
    if (name.endsWith('.js')) add(codesIn(fs.readFileSync(path.join(policy, name), 'utf8'), POLICY_PATTERN));
  }
  for (const name of fs.readdirSync(lib)) if (/^kernel(?:-[a-z]+)*\.cjs$/.test(name) && !name.endsWith('messages.cjs')) add(codesIn(fs.readFileSync(path.join(lib, name), 'utf8'), KERNEL_PATTERN));
  // The receipt store's closed set of codes reaches the CLI through state.cjs, the local service and verify.
  add(codesIn(read('packages/core/src/receipts/errors.js'), CLI_PATTERN));
  return found;
}

test('every refusal code the CLI can print has a sentence and a next step', () => {
  const found = scanned();
  assert.ok(found.size >= 124, `expected at least 124 codes, saw ${found.size}`);
  for (const sentinel of ['REMOTE_AUTH_REJECTED', 'RINGWALL_ORIGIN_DENIED', 'E_EVENTS_TARGET_INVALID', 'E_RINGWALL', 'POLICY_INVALID', 'KERNEL_VM_DISCOVERY_FAILED',
    'RECEIPT_RECOVERY_REQUIRED', 'RECEIPT_LOCK_BUSY', 'RECEIPT_CUT_INVALID', 'RECEIPT_CUT_MISMATCH']) {
    assert.ok(found.has(sentinel), `the scan must see ${sentinel}`);
  }
  const known = new Set([...MESSAGE_CODES, ...KERNEL_MESSAGE_CODES]);
  assert.deepEqual(Array.from(found).filter(code => !known.has(code)), []);
  for (const code of MESSAGE_CODES) {
    const { message, next } = describeError(code);
    assert.ok(message.length > 20, `${code}: message`);
    assert.match(message, /[.!]$/, `${code}: message must be a sentence`);
    assert.ok(next.length > 10, `${code}: next`);
    assert.doesNotMatch(message, /could not complete the operation/);
  }
});

test('the guard catches a new unmessaged code', () => {
  const found = codesIn("throw failure('RINGWALL_SOMETHING_NEW');", CLI_PATTERN);
  assert.ok(found.has('RINGWALL_SOMETHING_NEW'));
  assert.equal(MESSAGE_CODES.includes('RINGWALL_SOMETHING_NEW'), false);
});

test('kernel codes resolve through the same entry point', () => {
  for (const code of KERNEL_MESSAGE_CODES) assert.deepEqual(describeError(code), describeKernelError(code));
  assert.match(describeError('KERNEL_CREATION_DENY_CONFLICT', { prefix: 'drafts', pattern: 'drafts/**', kind: 'write' }).message,
    /covers the creation-granted subtree "drafts" outright/);
});

test('an unknown code still gets a sentence and a next step', () => {
  const described = describeError('ENOENT');
  assert.deepEqual(Object.keys(described).sort(), ['message', 'next']);
  assert.ok(described.message.includes('ENOENT'));
  assert.ok(described.next.length > 10);
});

test('the unexpected .ringwall entry is named', () => {
  assert.ok(describeError('RINGWALL_STATE_UNKNOWN', { name: '.DS_Store' }).message.includes('".DS_Store"'));
  assert.equal(describeError('RINGWALL_STATE_UNKNOWN').message, 'The .ringwall directory contains a file Ringwall did not create.');
  assert.match(describeError('RINGWALL_PROJECT_LAYOUT').next, /Rename that file/);
});

test('every content-guardrail reason code has a sentence: a denial says denied, an advisory says recorded without blocking', () => {
  const { GUARDRAIL_CODES } = require('../packages/core/src/gate/guardrails.js');
  const found = new Set();
  for (const name of ['guardrails.js', 'evaluate.js']) for (const match of read('packages/core/src/gate', name).matchAll(/'(GUARDRAIL_[A-Z_]+)'/g)) found.add(match[1]);
  assert.deepEqual(Array.from(found).sort(), [...GUARDRAIL_CODES].sort());
  const advisories = new Set(['GUARDRAIL_PII_LOCAL', 'GUARDRAIL_PII_AUDIT', 'GUARDRAIL_INJECTION_AUDIT', 'GUARDRAIL_CONTENT_UNSAFE_AUDIT', 'GUARDRAIL_UNSCANNED']);
  for (const code of GUARDRAIL_CODES) {
    assert.ok(MESSAGE_CODES.includes(code), code);
    const { message, next } = describeError(code);
    assert.match(message, advisories.has(code) ? /^Ringwall recorded the call without blocking it: / : /^Ringwall denied the call: /, code);
    assert.match(message, /\.$/, code);
    assert.ok(next.length > 10, code);
    assert.doesNotMatch(`${message} ${next}`, /has no description yet/, code);
  }
  assert.match(describeError('GUARDRAIL_LIMIT_EXCEEDED').message, /denied in every mode/);
  assert.match(describeError('GUARDRAIL_PII').message, /calls that can send data off the machine/);
});
