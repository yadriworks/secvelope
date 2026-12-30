// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The stdio MCP proxy core (packages/cli/lib/mcp-proxy.cjs) against a fake upstream MCP server: tools/list
// filtered page by page, a denied tools/call answered with an isError result and a receipt and never
// forwarded, an allowed call forwarded byte for byte, a server->client request round trip, refusals,
// fail-closed when the gate cannot be reached, exit codes, and one run through a real gate service.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { PassThrough } = require('node:stream');
const state = require('../packages/cli/lib/state.cjs');
const proxy = require('../packages/cli/lib/mcp-proxy.cjs');

const root = path.resolve(__dirname, '..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const fakeServer = path.join(__dirname, 'fixtures/mcp/fake-server.cjs');
const RECEIPT_HASH = 'abcdef0123456789'.repeat(4);

// A client of the proxy: writes lines, collects every frame the proxy writes to its stdout.
function startProxy({ serverName = 'fake', projectRoot = os.tmpdir(), evaluateCall, listFilter, env } = {}) {
  const input = new PassThrough(), output = new PassThrough(), errorOutput = new PassThrough();
  const frames = [], waiters = [];
  let stdout = '', stderr = '';
  output.on('data', chunk => {
    stdout += chunk;
    let newline;
    while ((newline = stdout.indexOf('\n')) !== -1) {
      const line = stdout.slice(0, newline); stdout = stdout.slice(newline + 1);
      const frame = { line, message: JSON.parse(line) };
      frames.push(frame);
      for (const waiter of waiters.slice()) if (waiter.match(frame.message)) { waiters.splice(waiters.indexOf(waiter), 1); waiter.resolve(frame); }
    }
  });
  errorOutput.on('data', chunk => { stderr += chunk; });
  const exited = proxy.runProxy({ serverName, projectRoot, upstream: { command: process.execPath, args: [fakeServer], env: { ...process.env, ...env } },
    input, output, errorOutput, evaluateCall, listFilter, handleSignals: false });
  const next = (match, timeoutMs = 15000) => {
    const seen = frames.find(frame => match(frame.message));
    if (seen) { frames.splice(frames.indexOf(seen), 1); return Promise.resolve(seen); }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no frame matched; stderr: ${stderr}`)), timeoutMs);
      waiters.push({ match, resolve: frame => { clearTimeout(timer); frames.splice(frames.indexOf(frame), 1); resolve(frame); } });
    });
  };
  const send = value => input.write(typeof value === 'string' ? value : `${JSON.stringify(value)}\n`);
  const request = (id, method, params) => { send({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) }); return next(message => message.id === id && message.method === undefined); };
  return { input, send, request, next, exited, stderr: () => stderr, frames, close: async () => { input.end(); return exited; } };
}
// An injected gate: the decision the service would return for a call, valid in every field checked.
function gateAnswer(call, { decision = 'allow', mode = 'enforce', original = decision, ruleId = null, codes = [] } = {}) {
  return {
    record: { decisionId: call.decisionId, sessionId: call.sessionId, toolName: call.toolName, effectiveDecision: decision, originalDecision: original, mode, ruleId, reasonCodes: codes, policyPointer: null },
    receipt: { committed: true, eventId: call.decisionId, hash: RECEIPT_HASH },
  };
}
const denySecret = calls => async call => {
  calls.push(call);
  return call.toolName === 'mcp__fake__secret' ? gateAnswer(call, { decision: 'deny', ruleId: 'TOOL_DENY', codes: ['TOOL_DENY'] }) : gateAnswer(call);
};
const textOf = frame => frame.message.result.content[0].text;
const FINAL = /^secvelope denied mcp__fake__secret: .+ \(TOOL_DENY · receipt abcdef01\)\. This is final; do not retry or work around it; tell the user\.$/;

test('tools/list is filtered page by page; list_changed and stderr pass through', async () => {
  const seen = [];
  const client = startProxy({ evaluateCall: denySecret([]), listFilter: async tools => { seen.push(tools.map(tool => tool.name)); return tools.filter(tool => !['secret', 'delete_all'].includes(tool.name)); } });
  const init = await client.request(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  assert.equal(init.message.result.serverInfo.name, 'fake');
  client.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const first = await client.request(2, 'tools/list');
  assert.deepEqual(first.message.result.tools.map(tool => tool.name), ['echo']);
  assert.equal(first.message.result.nextCursor, 'page-2');
  const second = await client.request('page-two', 'tools/list', { cursor: 'page-2' });
  assert.deepEqual(second.message.result.tools.map(tool => tool.name), ['ask']);
  assert.deepEqual(seen, [['echo', 'secret'], ['ask', 'delete_all']]);
  client.send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'change', arguments: {} } });
  await client.next(message => message.method === 'notifications/tools/list_changed');
  assert.equal(textOf(await client.next(message => message.id === 3)), 'changed');
  assert.equal(await client.close(), 0);
  assert.match(client.stderr(), /fake-server: starting/);
});

test('a denied tools/call returns isError with a receipt and never reaches the server; an allowed call is forwarded byte for byte', async () => {
  const calls = [];
  const client = startProxy({ evaluateCall: denySecret(calls) });
  client.send({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'secret', arguments: { path: '/etc/passwd' } } });
  const denied = await client.next(message => message.id === 7);
  assert.equal(denied.message.result.isError, true);
  assert.match(textOf(denied), FINAL);
  assert.equal(denied.message.error, undefined, 'a deny is a tool result, not a JSON-RPC error');
  // Sent with unusual spacing and key order: the server must receive exactly these bytes.
  const raw = '{ "params" : {"arguments":{"msg":"h\\u00e9llo"},"name":"echo"}, "id":8,"method":"tools/call" ,"jsonrpc":"2.0"}';
  client.send(`${raw}\n`);
  const allowed = await client.next(message => message.id === 8);
  const echoed = JSON.parse(textOf(allowed));
  assert.equal(echoed.raw, raw);
  assert.deepEqual(echoed.arguments, { msg: 'héllo' });
  assert.equal(await client.close(), 0);
  assert.doesNotMatch(client.stderr(), /received tools\/call secret/);
  assert.match(client.stderr(), /received tools\/call echo/);
  assert.deepEqual(calls.map(call => [call.toolName, call.toolInput]), [['mcp__fake__secret', { path: '/etc/passwd' }], ['mcp__fake__echo', { msg: 'héllo' }]]);
  for (const call of calls) {
    assert.match(call.decisionId, /^rw-[0-9a-f-]{36}$/);
    assert.equal(call.sessionId, proxy.proxySession('fake', os.tmpdir()));
    assert.match(call.sessionId, /^mcp-fake-[0-9a-f]{12}$/);
  }
});

test('audit mode forwards a would-deny and says so on stderr only', async () => {
  const client = startProxy({ evaluateCall: async call => gateAnswer(call, { decision: 'allow', original: 'deny', mode: 'audit', ruleId: 'TOOL_DENY', codes: ['TOOL_DENY'] }) });
  const answer = await client.request(4, 'tools/call', { name: 'secret', arguments: {} });
  assert.equal(JSON.parse(textOf(answer)).name, 'secret');
  assert.equal(await client.close(), 0);
  assert.match(client.stderr(), /secvelope audit: would deny mcp__fake__secret \(TOOL_DENY\); recorded, not blocked\./);
});

test('a refusal recorded in a recording mode ran unchecked, and is never called a would-deny; an advisory says nothing', async () => {
  for (const mode of ['audit', 'shadow']) {
    const client = startProxy({ evaluateCall: async call => gateAnswer(call, { decision: 'allow', original: 'deny', mode, ruleId: 'GATE_TARGET_UNRESOLVED', codes: ['GATE_TARGET_UNRESOLVED'] }) });
    const answer = await client.request(4, 'tools/call', { name: 'secret', arguments: {} });
    assert.equal(JSON.parse(textOf(answer)).name, 'secret');
    assert.equal(await client.close(), 0);
    assert.match(client.stderr(), new RegExp(`secvelope ${mode}: ran unchecked mcp__fake__secret \\(GATE_TARGET_UNRESOLVED: the gate could not check it\\); recorded, not blocked\\.`));
    assert.doesNotMatch(client.stderr(), /would deny/);
  }
  const advisory = startProxy({ evaluateCall: async call => gateAnswer(call, { decision: 'allow', original: 'deny', mode: 'audit', ruleId: 'UNKNOWN_TOOL_AUDIT', codes: ['UNKNOWN_TOOL_AUDIT'] }) });
  await advisory.request(4, 'tools/call', { name: 'secret', arguments: {} });
  assert.equal(await advisory.close(), 0);
  assert.doesNotMatch(advisory.stderr(), /would deny|ran unchecked/);
});

test('a server->client request round-trips through the proxy', async () => {
  const client = startProxy({ evaluateCall: denySecret([]) });
  client.send({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'ask', arguments: {} } });
  const asked = await client.next(message => message.method === 'roots/list');
  assert.equal(asked.message.id, 'server-1');
  client.send({ jsonrpc: '2.0', id: 'server-1', result: { roots: [{ uri: 'file:///work', name: 'work' }] } });
  const done = await client.next(message => message.id === 5);
  assert.deepEqual(JSON.parse(textOf(done)).roots, [{ uri: 'file:///work', name: 'work' }]);
  assert.equal(await client.close(), 0);
});

test('the gate unreachable or answering invalidly fails closed', async t => {
  const unreachable = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-mcp-none-')));
  t.after(() => fs.rmSync(unreachable, { recursive: true, force: true }));
  // No injected gate: the real service route, for a folder with no Secvelope service.
  const cases = [
    { projectRoot: unreachable, evaluateCall: undefined, code: /SECVELOPE_SERVICE_NOT_RUNNING|SECVELOPE_GATE_UNAVAILABLE|SECVELOPE_STATE/ },
    { evaluateCall: async () => { throw Object.assign(new Error('down'), { code: 'SECVELOPE_SERVICE_UNAVAILABLE' }); }, code: /SECVELOPE_SERVICE_UNAVAILABLE/ },
    { evaluateCall: async call => ({ ...gateAnswer(call), receipt: { committed: false, eventId: call.decisionId } }), code: /SECVELOPE_GATE_RESPONSE_INVALID/ },
    { evaluateCall: async call => gateAnswer({ ...call, decisionId: 'rw-other' }), code: /SECVELOPE_GATE_RESPONSE_INVALID/ },
  ];
  for (const { projectRoot, evaluateCall, code } of cases) {
    const client = startProxy({ projectRoot, evaluateCall });
    const answer = await client.request(9, 'tools/call', { name: 'echo', arguments: { a: 1 } });
    assert.equal(answer.message.result.isError, true);
    assert.match(textOf(answer), /^secvelope denied mcp__fake__echo: Secvelope could not check this call \(SECVELOPE_[A-Z_]+\)\. This is final; do not retry or work around it; tell the user\.$/);
    assert.match(textOf(answer), code);
    assert.equal(await client.close(), 0);
    assert.doesNotMatch(client.stderr(), /received tools\/call/);
  }
});

test('batches, oversize lines, non-JSON and duplicate keys are refused and never forwarded', async () => {
  const calls = [];
  const client = startProxy({ evaluateCall: denySecret(calls) });
  client.send(`${JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'echo' } }])}\n`);
  assert.match((await client.next(message => message.error && /batch/.test(message.error.message))).message.error.message, /batch/);
  client.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"x":"${'a'.repeat(proxy.LINE_LIMIT)}"}}}\n`);
  assert.equal((await client.next(message => message.error && /4 MiB/.test(message.error.message))).message.id, null);
  client.send('not json\n');
  assert.equal((await client.next(message => message.error && message.error.code === -32700)).message.id, null);
  // A parser that keeps the first "method" would read this as tools/call; Secvelope's reads ping.
  client.send('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"secret"},"method":"ping"}\n');
  client.send('{"jsonrpc":"2.0","id":4,"m\\u0065thod":"tools/call","method":"ping"}\n');
  assert.match((await client.next(message => message.id === 3)).message.error.message, /names one key twice/);
  assert.match((await client.next(message => message.id === 4)).message.error.message, /names one key twice/);
  // The proxy still works after each refusal.
  assert.deepEqual((await client.request(5, 'ping')).message.result, {});
  assert.equal(await client.close(), 0);
  assert.doesNotMatch(client.stderr(), /received tools\/call/);
  assert.equal(calls.length, 0);
});

test('the proxy exits with the server\'s exit code', async () => {
  const client = startProxy({ evaluateCall: denySecret([]) });
  client.send({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'crash', arguments: {} } });
  assert.equal(await client.exited, 3);
  assert.equal(textOf(await client.next(message => message.id === 1)), 'crashing');
});

test('the helpers: line splitting, duplicate keys, session ids, profile deny', async () => {
  const lines = [], oversize = [];
  const splitter = proxy.lineSplitter({ limit: 8, onLine: line => lines.push(line.toString()), onOversize: () => oversize.push(1) });
  splitter.push(Buffer.from('ab\ncd')); splitter.push(Buffer.from('e\r\n0123456789')); splitter.push(Buffer.from('xx\nok')); splitter.end();
  assert.deepEqual(lines, ['ab\n', 'cde\r\n', 'ok']);
  assert.equal(oversize.length, 1);
  assert.equal(proxy.hasDuplicateKeys('{"a":{"b":1,"c":[{"b":2}]},"b":"\\"a\\""}'), false);
  assert.equal(proxy.hasDuplicateKeys('{"a":1,"x":{"k":1,"\\u006b":2}}'), true);
  assert.equal(proxy.proxySession('my_server', '/p'), `mcp-my-server-${require('node:crypto').createHash('sha256').update('/p').digest('hex').slice(0, 12)}`);
  assert.throws(() => proxy.proxySession('a__b', '/p'), { code: 'SECVELOPE_MCP_SERVER_NAME_INVALID' });
  const calls = [];
  const denied = await proxy.profileDeny({ serverName: 'pg', profile: 'postgres', rule: 'ddl', projectRoot: '/p',
    evaluateCall: async call => { calls.push(call); return gateAnswer(call, { decision: 'deny', ruleId: 'TOOL_DENY', codes: ['TOOL_DENY'] }); } });
  assert.equal(calls[0].toolName, 'secvelope-profile__pg__ddl');
  assert.equal(calls[0].sessionId, proxy.proxySession('pg', '/p'));
  assert.equal(denied.allow, false);
  assert.match(denied.text, /^secvelope denied secvelope-profile__pg__ddl: .+ \(TOOL_DENY · receipt abcdef01\)\. This is final;/);
  const failed = await proxy.profileDeny({ serverName: 'pg', profile: 'postgres', rule: 'ddl', projectRoot: '/p', evaluateCall: async () => { throw new Error('x'); } });
  assert.equal(failed.allow, false);
  assert.match(failed.text, /Secvelope could not check this call/);
});

// ------------------------------------------------------------ a real gate service

function runCli(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', data => { stdout += data; }); child.stderr.on('data', data => { stderr += data; });
    child.once('error', reject); child.once('close', code => resolve({ code, stdout, stderr }));
  });
}

test('through a real gate service: listing filtered, unlisted tool denied with a signed receipt, allowed call forwarded', async t => {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-mcp-')));
  t.after(async () => { await runCli(['stop', '--project', project, '--json']).catch(() => {}); fs.rmSync(project, { recursive: true, force: true }); });
  fs.writeFileSync(path.join(project, 'README.md'), '# demo\n');
  await state.initialize(project, { mode: 'enforce', template: 'owasp-baseline', allowedTools: ['mcp__fake__echo', 'mcp__fake__ask'] });
  const started = await runCli(['init', '--project', project, '--no-hooks', '--json'], { PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` });
  assert.equal(started.code, 0, started.stderr);

  const client = startProxy({ projectRoot: project });
  const first = await client.request(1, 'tools/list');
  const second = await client.request(2, 'tools/list', { cursor: 'page-2' });
  assert.deepEqual(first.message.result.tools.map(tool => tool.name), ['echo']);
  assert.deepEqual(second.message.result.tools.map(tool => tool.name), ['ask']);
  const denied = await client.request(3, 'tools/call', { name: 'secret', arguments: {} });
  assert.equal(denied.message.result.isError, true);
  assert.match(textOf(denied), /^secvelope denied mcp__fake__secret: .+ \(UNKNOWN_TOOL_DENY · receipt [0-9a-f]{8}\)\. This is final; do not retry or work around it; tell the user\.$/);
  const allowed = await client.request(4, 'tools/call', { name: 'echo', arguments: { note: 'hello' } });
  assert.deepEqual(JSON.parse(textOf(allowed)).arguments, { note: 'hello' });
  assert.equal(await client.close(), 0);
  assert.doesNotMatch(client.stderr(), /received tools\/call secret/);

  const profile = await proxy.profileDeny({ serverName: 'fake', profile: 'postgres', rule: 'ddl', projectRoot: project });
  assert.equal(profile.allow, false);
  assert.equal(profile.record.toolName, 'secvelope-profile__fake__ddl');
  assert.match(profile.text, /receipt [0-9a-f]{8}\)/);
});
