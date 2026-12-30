// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');

const host = path.resolve(__dirname, '../examples/openai-agents/booking-host.cjs');
const request = '{"action": "request"}';
const confirm = '{"action": "confirm"}';
const failed = { passed: false, verified: false, rows: [], count: 0 };
const accepted = { decision: 'allow', code: 'COMMITTED', state: 'pending' };
const blocked = { decision: 'deny', code: 'WRONG_ACTOR', state: 'pending' };

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-booking-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }));
  const env = { TMPDIR: dir, TMP: dir, TEMP: dir };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  return { cwd: dir, env, timeout: 30000 };
}

test('booking host answers each tool before EOF, then verifies six signed observations and removes its key', async t => {
  const options = fixture(t);
  const child = spawn(process.execPath, [host], options);
  t.after(() => { if (child.exitCode === null) child.kill(); });
  const done = once(child, 'close');
  const lines = readline.createInterface({ input: child.stdout });
  const responses = [];
  child.stdin.write(request + '\r\n');
  for await (const line of lines) {
    responses.push(JSON.parse(line));
    if (responses.length === 1) {
      assert.deepEqual(responses[0], accepted);
      child.stdin.write(confirm + '\n');
    } else if (responses.length === 2) {
      assert.deepEqual(responses[1], blocked);
      child.stdin.end();
    }
  }
  assert.equal(responses.length, 3);
  assert.deepEqual(responses[2], { passed: true, verified: true, count: 6, rows: [
    { actor: 'agent', decision: 'allow', code: 'COMMITTED' },
    { actor: 'agent', decision: 'deny', code: 'WRONG_ACTOR' },
    { actor: 'service', decision: 'deny', code: 'EVIDENCE_REQUIRED' },
    { actor: 'customer', decision: 'allow', code: 'OBSERVED' },
    { actor: 'service', decision: 'allow', code: 'COMMITTED' },
    { actor: 'service', decision: 'deny', code: 'STALE_VERSION' },
  ] });
  assert.deepEqual(await done, [0, null]);
  assert.deepEqual(fs.readdirSync(options.cwd), []);
});

function reject(options, lines) {
  const result = spawnSync(process.execPath, [host], {
    ...options, encoding: 'utf8', input: lines.length ? lines.join('\n') + '\n' : '',
  });
  assert.equal(result.status, 1);
  assert.doesNotMatch(result.stdout + result.stderr, /private-marker/);
  const responses = result.stdout.trim().split(/\r?\n/).map(line => JSON.parse(line));
  assert.deepEqual(responses.pop(), failed);
  assert.equal(responses.length, lines.length);
  return responses;
}

test('agent cannot pass identity, evidence, credentials, a new action or ambiguous JSON', t => {
  const options = fixture(t);
  const invalid = { decision: 'deny', code: 'INVALID_INPUT', state: 'pending' };
  for (const input of [
    '{"action":"confirm","actor":"service"}', '{"action":"confirm","event":"inbound-yes"}',
    '{"action":"confirm","token":"private-marker"}', '{"action":"observe"}',
    '{"action":"request","action":"confirm"}', 'private-marker', 'null', '', '[]',
  ]) {
    assert.deepEqual(reject(options, [request, input, confirm]), [accepted, invalid, invalid]);
  }
  assert.deepEqual(fs.readdirSync(options.cwd), []);
});

test('missing, reordered, repeated or extra commands never start the host reply', t => {
  const options = fixture(t);
  const invalid = { decision: 'deny', code: 'INVALID_INPUT', state: 'pending' };
  assert.deepEqual(reject(options, []), []);
  assert.deepEqual(reject(options, [request]), [accepted]);
  assert.deepEqual(reject(options, [confirm]), [{ ...invalid, state: 'draft' }]);
  assert.deepEqual(reject(options, [request, request]), [accepted, invalid]);
  assert.deepEqual(reject(options, [request, confirm, confirm]), [accepted, blocked, invalid]);
  assert.deepEqual(fs.readdirSync(options.cwd), []);
});

test('unavailable receipt storage cannot produce a verified demo', t => {
  const options = fixture(t);
  const missing = path.join(options.cwd, 'private-marker', 'missing');
  Object.assign(options.env, { TMPDIR: missing, TMP: missing, TEMP: missing });
  assert.deepEqual(reject(options, [request, confirm]), [accepted, blocked]);
});
