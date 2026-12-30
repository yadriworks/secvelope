// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Upstream pinning for the stdio MCP gateway (packages/cli/lib/mcp-pin.cjs): npx packages resolved to
// one exact version (npm view is injected; no network), node entry files hashed, drift refused at
// proxy start with an x line and a next: line, and the initialize identity trusted on first use and
// refused when it changes.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const pinning = require('../packages/cli/lib/mcp-pin.cjs');
const proxy = require('../packages/cli/lib/mcp-proxy.cjs');

const fakeServer = path.join(__dirname, 'fixtures/mcp/fake-server.cjs');
const INTEGRITY = `sha512-${'A'.repeat(86)}==`;
const NOW = () => new Date('2026-10-12T12:00:00.000Z');
const PG_URL = 'postgresql://localhost/app';

function viewer(answers) {
  const asked = [];
  const npmView = async spec => {
    asked.push(spec);
    const table = new Map(Object.entries(answers));
    if (!table.has(spec)) throw Object.assign(new Error('E404'), { code: 1 });
    return JSON.stringify(table.get(spec));
  };
  return { asked, npmView };
}
function tempDir(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-pin-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('npx packages are resolved to one exact version and the argument is rewritten', async () => {
  const { asked, npmView } = viewer({
    '@modelcontextprotocol/server-postgres': { version: '0.6.2', 'dist.integrity': INTEGRITY },
    'some-server@latest': { version: '2.1.0', 'dist.integrity': INTEGRITY },
    'ranged-server@^1': [{ version: '1.2.0', 'dist.integrity': INTEGRITY }, { version: '1.10.0', 'dist.integrity': INTEGRITY }, { version: '1.9.3', 'dist.integrity': INTEGRITY }],
  });
  const record = { name: 'pg', command: 'npx', args: ['-y', '@modelcontextprotocol/server-postgres', PG_URL], identity: { name: 'old', version: '1' } };
  const pinned = await pinning.pinUpstream(record, { npmView, now: NOW });
  assert.equal(pinned.ok, true);
  assert.deepEqual(pinned.record.args, ['-y', '@modelcontextprotocol/server-postgres@0.6.2', PG_URL]);
  assert.deepEqual(pinned.record.pin, { kind: 'npm', package: '@modelcontextprotocol/server-postgres', version: '0.6.2', integrity: INTEGRITY, resolvedAt: '2026-10-12T12:00:00.000Z' });
  assert.equal(pinned.record.identity, undefined, 'protecting again trusts the identity anew');
  assert.deepEqual(record.args, ['-y', '@modelcontextprotocol/server-postgres', PG_URL], 'the input record is not changed');
  assert.deepEqual(pinned.lines, ['ok pg: pinned @modelcontextprotocol/server-postgres@0.6.2 (sha512-AAAAAAAAAAAA)']);

  const latest = await pinning.pinUpstream({ name: 'a', command: '/usr/local/bin/npx', args: ['--yes', 'some-server@latest'] }, { npmView, now: NOW });
  assert.deepEqual(latest.record.args, ['--yes', 'some-server@2.1.0']);
  const ranged = await pinning.pinUpstream({ name: 'b', command: 'npx', args: ['-y', 'ranged-server@^1', '--port', '1'] }, { npmView, now: NOW });
  assert.deepEqual(ranged.record.args, ['-y', 'ranged-server@1.10.0', '--port', '1']);
  assert.deepEqual(asked, ['@modelcontextprotocol/server-postgres', 'some-server@latest', 'ranged-server@^1']);
  for (const result of [pinned, latest, ranged]) assert.equal(pinning.verifyPin(result.record).ok, true);
});

test('pinning fails with an x line and a next: line when it cannot resolve or read the launch', async t => {
  const { npmView } = viewer({ 'no-integrity': { version: '1.0.0' }, 'ranged@*': { version: 'not-a-version', 'dist.integrity': INTEGRITY } });
  const cases = [
    [{ command: 'npx', args: ['-y', 'missing-package'] }, 'SECVELOPE_MCP_PIN_UNRESOLVED'],
    [{ command: 'npx', args: ['-y', 'no-integrity'] }, 'SECVELOPE_MCP_PIN_UNRESOLVED'],
    [{ command: 'npx', args: ['-y', 'ranged@*'] }, 'SECVELOPE_MCP_PIN_UNRESOLVED'],
    [{ command: 'npx', args: ['-p', 'pkg', 'bin'] }, 'SECVELOPE_MCP_PIN_UNSUPPORTED'],
    [{ command: 'npx', args: ['-y', 'github:someone/server'] }, 'SECVELOPE_MCP_PIN_UNSUPPORTED'],
    [{ command: 'node', args: ['-e', 'require("x")'] }, 'SECVELOPE_MCP_PIN_UNSUPPORTED'],
    [{ command: 'node', args: ['--require=./hook.js', 'server.js'] }, 'SECVELOPE_MCP_PIN_UNSUPPORTED'],
    [{ command: 'node', args: [path.join(tempDir(t), 'missing.js')] }, 'SECVELOPE_MCP_PIN_ENTRY_UNREADABLE'],
    [{ command: 'npx', args: 'not-a-list' }, 'SECVELOPE_MCP_UPSTREAM_INVALID'],
  ];
  for (const [record, code] of cases) {
    const result = await pinning.pinUpstream({ name: 's', ...record }, { npmView, now: NOW });
    assert.equal(result.ok, false, JSON.stringify(record));
    assert.equal(result.code, code, JSON.stringify(record));
    assert.match(result.lines[0], /^x s: /);
    assert.match(result.lines.at(-1), /^next: /);
  }
  // A command Secvelope does not pin is recorded as not pinned, with an honest ! line.
  const other = await pinning.pinUpstream({ name: 'py', command: 'uvx', args: ['some-server'] }, { npmView, now: NOW });
  assert.equal(other.ok, true);
  assert.deepEqual(other.record.pin, { kind: 'none', resolvedAt: '2026-10-12T12:00:00.000Z' });
  assert.match(other.lines[0], /^! py: not pinned; /);
  assert.match(other.lines.at(-1), /^next: /);
  assert.equal(pinning.verifyPin(other.record).ok, true);
});

test('verifyPin refuses drift: a changed version, a changed command, a missing pin, an edited entry file', async t => {
  const { npmView } = viewer({ 'some-server': { version: '2.1.0', 'dist.integrity': INTEGRITY } });
  const { record } = await pinning.pinUpstream({ name: 'a', command: 'npx', args: ['-y', 'some-server'] }, { npmView, now: NOW });
  const refusals = [
    [{ ...record, args: ['-y', 'some-server@latest'] }, /it starts some-server@latest but some-server@2\.1\.0 was pinned/],
    [{ ...record, args: ['-y', 'some-server@2.2.0'] }, /some-server@2\.2\.0 but some-server@2\.1\.0/],
    [{ ...record, args: ['-y', 'other-server@2.1.0'] }, /other-server@2\.1\.0 but some-server@2\.1\.0/],
    [{ ...record, command: 'node', args: ['server.js'] }, /its command changed/],
    [{ ...record, pin: undefined }, /has no pin record/],
  ];
  for (const [drifted, line] of refusals) {
    const verdict = pinning.verifyPin(drifted);
    assert.equal(verdict.ok, false);
    assert.match(verdict.lines[0], /^x a: /);
    assert.match(verdict.lines[0], line);
    // A drift is trusted only through secvelope mcp trust (a person at a terminal); a missing pin is protected.
    assert.match(verdict.lines.at(-1), drifted.pin ? /^next: secvelope mcp trust a, in a terminal, / : /^next: protect a with secvelope mcp protect$/);
  }
  assert.equal(pinning.verifyPin(record, { upstream: { command: 'npx', args: ['-y', 'some-server@9.9.9'] } }).code, 'SECVELOPE_MCP_PIN_DRIFT');

  const dir = tempDir(t);
  fs.writeFileSync(path.join(dir, 'server.js'), 'console.log(1)\n');
  const file = await pinning.pinUpstream({ name: 'f', command: 'node', args: ['--no-warnings', 'server.js'], cwd: dir }, { now: NOW });
  assert.equal(file.ok, true);
  assert.equal(file.record.pin.kind, 'file');
  assert.equal(file.record.pin.entry, path.join(dir, 'server.js'));
  assert.match(file.record.pin.sha256, /^[0-9a-f]{64}$/);
  assert.match(file.lines[0], /^ok f: pinned the entry file server\.js \(sha256 [0-9a-f]{12}\)$/);
  assert.equal(pinning.verifyPin(file.record).ok, true);
  fs.appendFileSync(path.join(dir, 'server.js'), 'process.exit(0)\n');
  const edited = pinning.verifyPin(file.record);
  assert.equal(edited.code, 'SECVELOPE_MCP_PIN_DRIFT');
  assert.match(edited.lines[0], /^x f: its entry file changed since it was pinned/);
  fs.rmSync(path.join(dir, 'server.js'));
  assert.equal(pinning.verifyPin(file.record).code, 'SECVELOPE_MCP_PIN_DRIFT');
});

// ------------------------------------------------------------ through the proxy

function startProxy({ upstream, pin }) {
  const input = new PassThrough(), output = new PassThrough(), errorOutput = new PassThrough();
  const frames = [], waiters = [];
  let stdout = '', stderr = '';
  output.on('data', chunk => {
    stdout += chunk;
    let newline;
    while ((newline = stdout.indexOf('\n')) !== -1) {
      const message = JSON.parse(stdout.slice(0, newline)); stdout = stdout.slice(newline + 1);
      const waiter = waiters.find(entry => entry.id === message.id);
      if (waiter) { waiters.splice(waiters.indexOf(waiter), 1); waiter.resolve(message); } else frames.push(message);
    }
  });
  errorOutput.on('data', chunk => { stderr += chunk; });
  const evaluateCall = async call => ({
    record: { decisionId: call.decisionId, sessionId: call.sessionId, toolName: call.toolName, effectiveDecision: 'allow', originalDecision: 'allow', mode: 'enforce', ruleId: null, reasonCodes: [], policyPointer: null },
    receipt: { committed: true, eventId: call.decisionId, hash: 'f'.repeat(64) },
  });
  const exited = proxy.runProxy({ serverName: 'fake', projectRoot: os.tmpdir(), upstream, pin, input, output, errorOutput, evaluateCall, handleSignals: false });
  const request = (id, method, params) => {
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    const seen = frames.find(message => message.id === id);
    if (seen) { frames.splice(frames.indexOf(seen), 1); return Promise.resolve(seen); }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no answer to ${id}; stderr: ${stderr}`)), 15000);
      waiters.push({ id, resolve: message => { clearTimeout(timer); resolve(message); } });
    });
  };
  return { request, exited, stderr: () => stderr, close: () => { input.end(); return exited; } };
}
const INIT = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } };

test('the proxy refuses to start a drifted upstream, with an x line and a next: line', async () => {
  const { record } = await pinning.pinUpstream({ name: 'fake', command: process.execPath, args: [fakeServer] }, { now: NOW });
  const drifted = { ...record, pin: { ...record.pin, sha256: '0'.repeat(64) } };
  const client = startProxy({ upstream: { command: drifted.command, args: drifted.args }, pin: { record: drifted, saveIdentity: () => {} } });
  assert.equal(await client.exited, 1);
  assert.match(client.stderr(), /^x fake: its entry file changed since it was pinned/m);
  assert.match(client.stderr(), /^next: .+$/m);
  assert.doesNotMatch(client.stderr(), /fake-server: starting/, 'the server never started');
  // An upstream other than the pinned command is refused the same way.
  const other = startProxy({ upstream: { command: process.execPath, args: [fakeServer, '--extra'] }, pin: { record, saveIdentity: () => {} } });
  assert.equal(await other.exited, 1);
  assert.match(other.stderr(), /^x fake: the command it was started with is not the pinned one$/m);
});

test('the initialize identity is trusted on first use, accepted when unchanged, and refused when it changes', async () => {
  const { record } = await pinning.pinUpstream({ name: 'fake', command: process.execPath, args: [fakeServer] }, { now: NOW });
  const upstream = { command: record.command, args: record.args };
  const saved = [];

  // Before initialize, a tools/call cannot be checked against the identity and is refused.
  const first = startProxy({ upstream, pin: { record, saveIdentity: identity => { saved.push(identity); } } });
  const early = await first.request(1, 'tools/call', { name: 'echo', arguments: {} });
  assert.match(early.result.content[0].text, /Secvelope could not check this call \(SECVELOPE_MCP_IDENTITY_UNCHECKED\)/);
  assert.equal((await first.request(2, 'initialize', INIT)).result.serverInfo.name, 'fake');
  assert.equal((await first.request(3, 'tools/call', { name: 'echo', arguments: {} })).result.isError, undefined);
  assert.equal(await first.close(), 0);
  assert.deepEqual(saved, [{ name: 'fake', version: '1.0.0' }]);
  assert.match(first.stderr(), /^ok fake: first start; recorded the server as fake 1\.0\.0$/m);

  const known = { ...record, identity: saved[0] };
  const second = startProxy({ upstream, pin: { record: known, saveIdentity: () => assert.fail('an unchanged identity is not saved again') } });
  assert.equal((await second.request(1, 'initialize', INIT)).result.serverInfo.version, '1.0.0');
  assert.equal(await second.close(), 0);

  const changed = { ...record, identity: { name: 'fake', version: '0.9.0' } };
  const third = startProxy({ upstream, pin: { record: changed, saveIdentity: () => assert.fail('a changed identity is never saved') } });
  const refused = await third.request(1, 'initialize', INIT);
  assert.equal(refused.result, undefined);
  assert.match(refused.error.message, /^secvelope refused the MCP server fake: it is not the server that was protected\. This is final; do not retry or work around it; tell the user\.$/);
  assert.doesNotMatch(refused.error.message, /secvelope mcp|run /);
  assert.equal(await third.exited, 1);
  assert.match(third.stderr(), /^x fake: the server now says it is fake 1\.0\.0, not fake 0\.9\.0 as on its first start$/m);
  assert.match(third.stderr(), /^next: .+$/m);
  assert.doesNotMatch(third.stderr(), /received tools\/call/);

  // A first start whose identity cannot be recorded is refused too.
  const unsaved = startProxy({ upstream, pin: { record, saveIdentity: () => { throw Object.assign(new Error('read-only'), { code: 'SECVELOPE_CONFIG_UNWRITABLE' }); } } });
  assert.match((await unsaved.request(1, 'initialize', INIT)).error.message, /refused the MCP server fake/);
  assert.equal(await unsaved.exited, 1);
  assert.match(unsaved.stderr(), /^x fake: its identity could not be recorded \(SECVELOPE_CONFIG_UNWRITABLE\)$/m);
});

test('checkIdentity refuses a server that does not say who it is', () => {
  for (const info of [undefined, {}, { name: 'x' }, { name: '', version: '1' }, { name: 'x', version: 1 }, { name: 'x\n', version: '1' }]) {
    const verdict = pinning.checkIdentity({ name: 's' }, info);
    assert.equal(verdict.ok, false);
    assert.equal(verdict.code, 'SECVELOPE_MCP_IDENTITY_INVALID');
    assert.match(verdict.lines.at(-1), /^next: /);
  }
});

test('pin warnings: under 7 days old, no attestations, or not checkable; none for an older attested version or a file pin', async () => {
  const now = () => new Date('2026-10-12T12:00:00Z');
  const pin = { kind: 'npm', package: 'pkg', version: '1.0.0' };
  const meta = fields => async spec => { assert.equal(spec, 'pkg@1.0.0'); return JSON.stringify({ version: '1.0.0', ...fields }); };
  const attested = { 'dist.attestations': { url: 'https://registry.example/a', provenance: {} } };
  assert.deepEqual(await pinning.pinWarnings(pin, { serverName: 's', now, npmMeta: meta({ time: { '1.0.0': '2026-09-01T00:00:00Z' }, ...attested }) }), []);
  const fresh = await pinning.pinWarnings(pin, { serverName: 's', now, npmMeta: meta({ time: { '1.0.0': '2026-10-10T00:00:00Z' }, ...attested }) });
  assert.deepEqual(fresh, ['! s: pkg@1.0.0 was published 2 days ago; a version under 7 days old has had little time to be reviewed',
    "next: if you want an older, reviewed version, put pkg@<version> in s's entry, then protect s again"]);
  const bare = await pinning.pinWarnings(pin, { serverName: 's', now, npmMeta: meta({ time: { '1.0.0': '2026-01-01T00:00:00Z' } }) });
  assert.equal(bare[0], '! s: pkg@1.0.0 has no npm attestations, so the registry cannot show which source and build produced it');
  assert.equal(bare.length, 2);
  const failed = await pinning.pinWarnings(pin, { serverName: 's', now, npmMeta: async () => { throw new Error('offline'); } });
  assert.deepEqual(failed, ['! s: the age and attestations of pkg@1.0.0 could not be checked', 'next: check your network, then protect s again to check them']);
  assert.deepEqual(await pinning.pinWarnings({ kind: 'file', entry: '/x', sha256: 'a' }, { npmMeta: async () => { throw new Error('not called'); } }), []);
  for (const lines of [fresh, bare, failed]) for (const text of lines) assert.doesNotMatch(text, /identity check/);
});

test('applyPin starts the pinned version in place of the package argument and leaves other launches alone', () => {
  const pin = { kind: 'npm', package: '@scope/pkg', version: '2.0.1' };
  assert.deepEqual(pinning.applyPin({ command: 'npx', args: ['-y', '@scope/pkg', '--flag'] }, pin).args, ['-y', '@scope/pkg@2.0.1', '--flag']);
  assert.deepEqual(pinning.applyPin({ command: 'npx', args: ['-y', '@scope/pkg@latest'] }, pin).args, ['-y', '@scope/pkg@2.0.1']);
  const other = { command: 'npx', args: ['-y', 'another'] };
  assert.equal(pinning.applyPin(other, pin), other, 'another package is not rewritten; verifyPin refuses it');
  const file = { command: 'node', args: ['server.js'] };
  assert.equal(pinning.applyPin(file, { kind: 'file', entry: '/x', sha256: 'a' }), file);
});
