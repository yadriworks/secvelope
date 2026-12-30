// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Unit tests for the host-side credential binding resolver. Every check passes a synthetic environment map and a
// synthetic secret to resolveCredentials; no real secret, environment file, process environment or network is used.
const test = require('node:test');
const assert = require('node:assert/strict');
const {resolveCredentials} = require('../packages/cli/lib/kernel-credentials.cjs');

const SECRET = 'synthetic-secret-value-0001';
const binding = (extra = {}) => ({
  id: 'llm-primary',
  host: 'api.example.test',
  header: 'x-api-key',
  sourceEnv: 'FAKE_SOURCE_KEY',
  sandboxEnv: 'FAKE_API_KEY',
  sandboxBaseUrlEnv: 'FAKE_BASE_URL',
  ...extra,
});
const env = () => ({FAKE_SOURCE_KEY: SECRET});
const message = fn => { try { fn(); } catch (error) { return String(error && error.message); } return null; };

test('CRED-1: a valid binding resolves and yields the opaque placeholder', () => {
  const resolved = resolveCredentials([binding()], env());
  assert.ok(JSON.stringify(resolved).includes('secvelope-managed-llm-primary'));
  assert.ok(!JSON.stringify(resolved).includes(SECRET));
  assert.ok(resolved.sandboxEnv(3128).includes('FAKE_API_KEY=secvelope-managed-llm-primary'));
  assert.ok(!JSON.stringify(resolved.sandboxEnv(3128)).includes(SECRET));
});
test('CRED-2: the placeholder is derived from the binding id and never from the secret', () => {
  const resolved = JSON.stringify(resolveCredentials([binding({id: 'other-id'})], {FAKE_SOURCE_KEY: 'a-different-synthetic-value'}));
  assert.ok(resolved.includes('secvelope-managed-other-id'));
  assert.ok(!resolved.includes('secvelope-managed-llm-primary'));
});
test('CRED-3: a missing source variable is rejected without echoing any value', () => {
  const text = message(() => resolveCredentials([binding()], {OTHER: SECRET}));
  assert.notEqual(text, null);
  assert.ok(!text.includes(SECRET));
});
test('CRED-4: an empty source variable is rejected', () => {
  assert.throws(() => resolveCredentials([binding()], {FAKE_SOURCE_KEY: ''}));
});
test('CRED-5: errors never contain the secret value', () => {
  const bad = [
    binding({host: 'api.example.test/path'}),
    binding({host: '*.example.test'}),
    binding({header: 'bad header'}),
    binding({id: 'Bad Id'}),
  ];
  for (const item of bad) {
    const text = message(() => resolveCredentials([item], env()));
    assert.notEqual(text, null, JSON.stringify(item));
    assert.ok(!text.includes(SECRET), JSON.stringify(item));
  }
});
test('CRED-6: hosts must be exact names, not URLs, wildcards, ports, userinfo or addresses with paths', () => {
  for (const host of ['https://api.example.test', '*.example.test', 'api.example.test:443', 'user@api.example.test', 'api.example.test/', '', ' api.example.test', 'api.example.test.']) {
    assert.throws(() => resolveCredentials([binding({host})], env()), undefined, JSON.stringify(host));
  }
});
test('CRED-7: duplicate ids and duplicate sandbox variables are rejected', () => {
  assert.throws(() => resolveCredentials([binding(), binding()], env()));
  assert.throws(() => resolveCredentials([binding(), binding({id: 'second'})], env()));
});
test('CRED-8: unknown fields are rejected by the strict schema', () => {
  assert.throws(() => resolveCredentials([binding({extra: 'value'})], env()));
});
test('CRED-9: missing required fields are rejected', () => {
  for (const field of ['id', 'host', 'header', 'sourceEnv', 'sandboxEnv']) {
    const item = Object.fromEntries(Object.entries(binding()).filter(([key]) => key !== field));
    assert.throws(() => resolveCredentials([item], env()), undefined, field);
  }
});
test('CRED-10: non-array and non-object bindings are rejected', () => {
  for (const value of [null, undefined, 'text', 7, {}, [null], ['text'], [[]]]) assert.throws(() => resolveCredentials(value, env()), undefined, String(value));
});
test('CRED-11: a sandbox variable name that targets the loader or the proxy token is rejected', () => {
  for (const sandboxEnv of ['LD_PRELOAD', 'PATH', 'HTTPS_PROXY', 'NODE_OPTIONS', 'bad-name', '1BAD']) {
    assert.throws(() => resolveCredentials([binding({sandboxEnv})], env()), undefined, sandboxEnv);
  }
});
test('CRED-12: an empty binding list resolves to nothing and carries no secret', () => {
  const resolved = resolveCredentials([], env());
  assert.deepEqual(resolved.routes, []);
  assert.deepEqual(resolved.sandboxEnv(3128), []);
  assert.ok(!JSON.stringify(resolved).includes(SECRET));
});
test('CRED-13: the resolver does not mutate its inputs', () => {
  const bindings = [binding()];
  const source = env();
  const before = JSON.stringify([bindings, source]);
  resolveCredentials(bindings, source);
  assert.equal(JSON.stringify([bindings, source]), before);
});
