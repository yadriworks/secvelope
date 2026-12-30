// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
require('./helpers/keychain-fixture');
// lib/mcp-keychain.cjs against a fake `security` tool put first on PATH (test/fixtures/mcp-config/
// fake-security.cjs): no test touches a real keychain. Every call's argv and stdin are recorded, so the
// tests can show a secret never reaches a command line.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const keychain = require('../packages/cli/lib/mcp-keychain.cjs');
const { describeError } = require('../packages/cli/lib/messages.cjs');

const SECRET = ['fixture', 'keychain', 'secret', '0101'].join('-');
function fakeKeychain(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-keychain-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const bin = path.join(dir, 'bin'); fs.mkdirSync(bin);
  const source = fs.readFileSync(path.join(__dirname, 'fixtures', 'mcp-config', 'fake-security.cjs'), 'utf8');
  fs.writeFileSync(path.join(bin, 'security'), `#!${process.execPath}\n${source}`, { mode: 0o755 });
  const env = { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}`, FAKE_SECURITY_DIR: dir };
  const calls = () => fs.existsSync(path.join(dir, 'calls.jsonl')) ? fs.readFileSync(path.join(dir, 'calls.jsonl'), 'utf8').trim().split('\n').filter(Boolean).map(row => JSON.parse(row)) : [];
  return { env, calls, items: () => JSON.parse(fs.readFileSync(path.join(dir, 'items.json'), 'utf8')) };
}
const options = env => ({ env, platform: 'darwin' });

test('a secret is stored through security -i as hex on stdin, never on a command line, and reads back unchanged', t => {
  const fake = fakeKeychain(t);
  const service = keychain.serviceName('/projects/app', 'github');
  assert.match(service, /^secvelope\.mcp\.[0-9a-f]{12}\.github$/);
  assert.equal(service, `secvelope.mcp.${keychain.projectHash('/projects/app')}.github`);
  keychain.store(service, 'GITHUB_TOKEN', SECRET, options(fake.env));
  assert.equal(keychain.read(service, 'GITHUB_TOKEN', options(fake.env)), SECRET);
  const calls = fake.calls();
  assert.deepEqual(calls[0].argv, ['-i']);
  assert.equal(calls[0].stdin, `add-generic-password -U -a GITHUB_TOKEN -s ${service} -X ${Buffer.from(SECRET).toString('hex')}\n`);
  assert.deepEqual(calls.at(-1).argv, ['find-generic-password', '-a', 'GITHUB_TOKEN', '-s', service, '-w']);
  for (const call of calls) {
    assert.ok(call.argv.every(arg => !arg.includes(SECRET)), 'no secret on argv');
    assert.ok(!call.stdin.includes(SECRET), 'the secret travels as hex only');
    // Never any application (-A), never an empty trusted list (-T '') that would prompt on every read.
    assert.ok(!call.argv.includes('-A') && !call.argv.includes('-T') && !/ -A\b| -T\b/.test(call.stdin));
  }
});

test('a missing item and a locked keychain fail closed, each with its own code and a next step', t => {
  const fake = fakeKeychain(t);
  const service = keychain.serviceName('/projects/app', 'github');
  assert.throws(() => keychain.read(service, 'GITHUB_TOKEN', options(fake.env)), error => error.code === 'SECVELOPE_MCP_SECRET_MISSING' && error.detail.account === 'GITHUB_TOKEN');
  keychain.store(service, 'GITHUB_TOKEN', SECRET, options(fake.env));
  assert.throws(() => keychain.read(service, 'GITHUB_TOKEN', options({ ...fake.env, FAKE_SECURITY_LOCKED: '1' })), { code: 'SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE' });
  // A store whose read-back fails (the locked keychain) is a failure too, not a silent success.
  assert.throws(() => keychain.store(service, 'OTHER_TOKEN', SECRET, options({ ...fake.env, FAKE_SECURITY_LOCKED: '1' })), { code: 'SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE' });
  // A tool that cannot start at all is the same refusal.
  assert.throws(() => keychain.read(service, 'GITHUB_TOKEN', options({ ...fake.env, PATH: path.join(os.tmpdir(), 'secvelope-no-such-bin') })), { code: 'SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE' });
  assert.match(describeError('SECVELOPE_MCP_SECRET_MISSING', { account: 'GITHUB_TOKEN' }).message, /GITHUB_TOKEN/);
  assert.match(describeError('SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE').next, /Unlock/);
});

test('delete purges an item and reports whether there was one', t => {
  const fake = fakeKeychain(t);
  const service = keychain.serviceName('/projects/app', 'db');
  keychain.store(service, 'SECVELOPE_ARG_2', SECRET, options(fake.env));
  assert.equal(keychain.remove(service, 'SECVELOPE_ARG_2', options(fake.env)), true);
  assert.deepEqual(fake.items(), {});
  assert.equal(keychain.remove(service, 'SECVELOPE_ARG_2', options(fake.env)), false);
  assert.deepEqual(fake.calls().at(-1).argv, ['delete-generic-password', '-a', 'SECVELOPE_ARG_2', '-s', service]);
});

test('names that could break the stdin command stream, unstorable values and other platforms are refused before any call', t => {
  const fake = fakeKeychain(t);
  const service = keychain.serviceName('/projects/app', 'github');
  assert.throws(() => keychain.serviceName('/projects/app', 'bad name'), { code: 'SECVELOPE_MCP_NAME_INVALID' });
  assert.throws(() => keychain.store(service, 'TOKEN\nadd-generic-password', SECRET, options(fake.env)), { code: 'SECVELOPE_MCP_SECRET_NAME_INVALID' });
  assert.throws(() => keychain.store(`${service} -A`, 'TOKEN', SECRET, options(fake.env)), { code: 'SECVELOPE_MCP_NAME_INVALID' });
  assert.throws(() => keychain.store(service, 'TOKEN', 'line one\nline two', options(fake.env)), { code: 'SECVELOPE_MCP_SECRET_UNSTORABLE' });
  assert.throws(() => keychain.store(service, 'TOKEN', 'café', options(fake.env)), { code: 'SECVELOPE_MCP_SECRET_UNSTORABLE' });
  for (const platform of ['linux', 'win32']) {
    assert.throws(() => keychain.store(service, 'TOKEN', SECRET, { env: fake.env, platform }), { code: 'SECVELOPE_MCP_PLATFORM' });
    assert.throws(() => keychain.read(service, 'TOKEN', { env: fake.env, platform }), { code: 'SECVELOPE_MCP_PLATFORM' });
  }
  assert.deepEqual(fake.calls(), []);
});
