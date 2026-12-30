// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// W2.13 acceptance: a first connect, a connect that replaces the saved connection, and disconnect all need
// a person at a terminal (lib/presence.cjs requireHuman). Under a stub agent parent (a process whose
// executable is named claude) each exits 3 with E_LOOSEN_NEEDS_HUMAN and changes nothing. With the presence
// provider injected (test/helpers/human-present.cjs), disconnect unlinks the connection, deletes the
// Keychain item and sends the "disconnected" lifecycle event to a loopback API stand-in; secvelope remove's
// path (remote.offboard with 'removed') sends "removed" the same way.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { createInterface } = require('node:readline');
const { CLI, tmp, fakeKeychain, secvelope, project, connectionFile } = require('../helpers/connect-fixture.cjs');
const remote = require('../../packages/cli/lib/remote.cjs');

const TOKEN = 'lock-agent-credential-0101';
const darwin = { skip: process.platform !== 'darwin' && 'secvelope connect keeps the credential in the macOS Keychain; this suite runs on macOS only' };

// A loopback stand-in for the control plane: /v1/health and POST /v1/audit, committing every event.
async function api(t) {
  const events = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      if (request.method === 'GET' && request.url === '/v1/health') { response.writeHead(200, { 'Content-Type': 'application/json' }); response.end('{"status":"ok"}'); return; }
      if (request.method === 'POST' && request.url === '/v1/audit') {
        const batch = JSON.parse(Buffer.concat(chunks).toString('utf8')).events;
        for (const event of batch) events.push({ ...event, body: JSON.parse(event.toolInput), apiKey: new Map(Object.entries(request.headers)).get(`x-${['s', 'o', 'e'].join('')}-api-key`) });
        response.writeHead(200, { 'Content-Type': 'application/json' });
        response.end(JSON.stringify({ accepted: batch.length, total: batch.length, errors: [], receipts: batch.map(event => ({ eventId: event.eventId, committed: true, duplicate: false })) }));
        return;
      }
      response.writeHead(404); response.end();
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  return { url: `http://127.0.0.1:${server.address().port}`, events, lifecycle: type => events.filter(event => event.body.t === type) };
}

function connectArgs(root, server, agent = 'dev-a') {
  return ['connect', '--project', root, '--url', server.url, '--tenant', 'T', '--agent', agent, '--allow-loopback-http', '--token-stdin'];
}

// Runs the CLI as the child of a stub agent: a link named claude to node runs a driver that starts the
// CLI and relays its exit code and output. Where script(1) is available the CLI gets a real
// pseudo-terminal, so the terminal check passes and the refusal comes from the agent in its ancestry.
function underAgent(t, args, env) {
  const bin = tmp(t, 'secvelope-stub-agent-');
  const agent = path.join(bin, 'claude');
  fs.symlinkSync(process.execPath, agent);
  const argv = [process.execPath, CLI, ...args, '--json'];
  const pty = process.platform === 'darwin' && fs.existsSync('/usr/bin/script') ? ['/usr/bin/script', ['-q', '/dev/null', ...argv]] : null;
  const [command, commandArgs] = pty || [argv[0], argv.slice(1)];
  const driver = path.join(bin, 'driver.js');
  fs.writeFileSync(driver, `const { spawnSync } = require('node:child_process');
const r = spawnSync(${JSON.stringify(command)}, ${JSON.stringify(commandArgs)}, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });
process.stdout.write(JSON.stringify({ status: r.status, out: String(r.stdout) + String(r.stderr) }));
`);
  const clean = { PATH: env.PATH, FAKE_SECURITY_DIR: env.FAKE_SECURITY_DIR, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR || '/tmp', NO_COLOR: '1' };
  const result = spawnSync(agent, [driver], { env: clean, encoding: 'utf8', timeout: 90000 });
  assert.equal(result.status, 0, result.stderr);
  const relayed = JSON.parse(result.stdout);
  const match = /\{"error":"E_LOOSEN_NEEDS_HUMAN".*?\}/.exec(relayed.out.replace(/\r?\n/g, ''));
  return { pty: Boolean(pty), status: relayed.status, out: relayed.out, refusal: match ? JSON.parse(match[0]) : null };
}
function assertRefused(outcome, label) {
  assert.ok(outcome.refusal, `${label}: ${outcome.out}`);
  assert.equal(outcome.refusal.error, 'E_LOOSEN_NEEDS_HUMAN', label);
  assert.equal(outcome.status, 3, label);
  assert.ok(['agent-ancestor', 'not-a-terminal'].includes(outcome.refusal.reason), `${label}: ${outcome.refusal.reason}`);
  if (outcome.pty) assert.equal(outcome.refusal.reason, 'agent-ancestor', `${label}: ${outcome.refusal.message}`);
}

test('connect project fixture stops its live service before removing the project', { timeout: 30000 }, async t => {
  let root, child, exited;
  // Own the process handle even when the cleanup regression fails, so its red case cannot leak.
  t.after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    if (exited) await exited;
  });
  await t.test('the fixture owns a real running service', async fixture => {
    root = await project(fixture);
    child = spawn(process.execPath, [CLI, 'serve', '--project', root, '--json'], { stdio: ['ignore', 'pipe', 'pipe'] });
    exited = once(child, 'exit');
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    const lines = createInterface({ input: child.stdout });
    const [line] = await once(lines, 'line');
    lines.close();
    assert.equal(JSON.parse(line).service, 'ready', stderr);
    assert.ok(Number.isInteger(child.pid) && child.pid > 0);
    assert.doesNotThrow(() => process.kill(child.pid, 0), 'the service is alive before fixture cleanup');
    assert.equal(fs.existsSync(path.join(root, '.secvelope', 'runtime.json')), true);
  });
  // The nested test has finished all of its actual t.after hooks.
  assert.equal(fs.existsSync(root), false, 'the fixture removes its project after stopping');
  let timer;
  try {
    await Promise.race([exited, new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('fixture cleanup left its service running')), 2000);
    })]);
  } finally { clearTimeout(timer); }
  assert.throws(() => process.kill(child.pid, 0), { code: 'ESRCH' }, 'the owned service PID is gone');
});

test('W2.13: first connect, replacing connect and disconnect are refused under a stub agent parent and change nothing', { ...darwin, timeout: 240000 }, async t => {
  const server = await api(t);
  const kc = fakeKeychain(t);
  const root = await project(t);

  // First connect: refused before any network or Keychain use.
  assertRefused(underAgent(t, connectArgs(root, server), kc.env), 'first connect');
  assert.equal(fs.existsSync(connectionFile(root)), false);
  assert.deepEqual(kc.items(), {});
  assert.equal(server.events.length, 0);

  // The same refusal without a terminal: exit 3 and the JSON refusal on stderr.
  const piped = await secvelope([...connectArgs(root, server), '--json'], { input: TOKEN, env: kc.env });
  assert.equal(piped.code, 3, piped.stderr);
  assert.equal(JSON.parse(piped.stderr).error, 'E_LOOSEN_NEEDS_HUMAN');
  assert.equal(fs.existsSync(connectionFile(root)), false);

  // A person connects (presence injected).
  const first = await secvelope(connectArgs(root, server), { input: TOKEN, env: kc.env, human: true });
  assert.equal(first.code, 0, `${first.stdout}${first.stderr}`);
  assert.match(first.stdout, /^ok connected /m);
  const saved = fs.readFileSync(connectionFile(root));
  const items = kc.items();
  assert.equal(server.lifecycle('connected').length, 1);

  // A reconnect to the same control plane, tenant and agent (a new credential) is not a loosening: no prompt.
  const same = await secvelope(connectArgs(root, server), { input: `${TOKEN}-rotated`, env: kc.env });
  assert.equal(same.code, 0, `${same.stdout}${same.stderr}`);
  assert.equal(Object.values(kc.items()).at(0), `${TOKEN}-rotated`);
  const rotated = fs.readFileSync(connectionFile(root));

  // Replacing the connection (another agent id here) is refused under the stub agent and changes nothing.
  assertRefused(underAgent(t, connectArgs(root, server, 'dev-b'), kc.env), 'replacing connect');
  const replacingPiped = await secvelope([...connectArgs(root, server, 'dev-b'), '--json'], { input: TOKEN, env: kc.env });
  assert.equal(replacingPiped.code, 3, replacingPiped.stderr);
  assert.ok(fs.readFileSync(connectionFile(root)).equals(rotated));
  assert.equal(Object.keys(kc.items()).length, 1);
  assert.equal(server.lifecycle('connected').length, 2);

  // Disconnect is refused under the stub agent and leaves the connection and the credential in place.
  assertRefused(underAgent(t, ['disconnect', '--project', root], kc.env), 'disconnect');
  assert.ok(fs.readFileSync(connectionFile(root)).equals(rotated));
  assert.equal(Object.keys(kc.items()).length, 1);
  assert.equal(server.lifecycle('disconnected').length, 0);
  assert.ok(saved.length > 0 && Object.keys(items).length === 1);
});

test('W2.13: with the presence provider injected, a replacing connect moves the credential and disconnect sends "disconnected"', { ...darwin, timeout: 240000 }, async t => {
  const server = await api(t);
  const kc = fakeKeychain(t);
  const root = await project(t);
  assert.equal((await secvelope(connectArgs(root, server), { input: TOKEN, env: kc.env, human: true })).code, 0);
  const replaced = await secvelope([...connectArgs(root, server, 'dev-b'), '--json'], { input: `${TOKEN}-b`, env: kc.env, human: true });
  assert.equal(replaced.code, 0, replaced.stderr);
  // The presence stand-in prints the review a terminal would show to stdout first; the JSON is the last line.
  const [review, answer] = [replaced.stdout.split('\n').at(0), JSON.parse(replaced.stdout.trim().split('\n').at(-1))];
  assert.match(review, /^secvelope connect replaces the connection to 127\.0\.0\.1:\d+ with 127\.0\.0\.1:\d+/);
  assert.equal(answer.replaced, true);
  assert.equal(answer.agentId, 'dev-b');
  // The replaced connection's Keychain item is gone; only the new one is left.
  assert.deepEqual(Object.values(kc.items()), [`${TOKEN}-b`]);

  const disconnected = await secvelope(['disconnect', '--project', root], { env: kc.env, human: true });
  assert.equal(disconnected.code, 0, `${disconnected.stdout}${disconnected.stderr}`);
  assert.match(disconnected.stdout, /^ok disconnected {2}removed \.secvelope\/remote\.json/m);
  assert.match(disconnected.stdout, /^ok credential {4}deleted the agent credential from the macOS Keychain$/m);
  assert.match(disconnected.stdout, /^ok upload {8}the "disconnected" event was committed$/m);
  assert.equal(fs.existsSync(connectionFile(root)), false);
  assert.deepEqual(kc.items(), {});
  const [event] = server.lifecycle('disconnected');
  assert.ok(event, JSON.stringify(server.events));
  assert.equal(event.agentId, 'dev-b');
  assert.equal(event.decision, 'lifecycle');
  assert.equal(event.toolName, 'secvelope.session');
  assert.equal(event.apiKey, `${TOKEN}-b`);
  for (const call of kc.calls()) assert.ok(call.argv.every(arg => !arg.includes(TOKEN)), 'the credential never reaches a command line');

  // Disconnecting again is a no-op that still answers ok.
  const again = await secvelope(['disconnect', '--project', root, '--json'], { env: kc.env, human: true });
  assert.equal(again.code, 0, again.stderr);
  assert.deepEqual(JSON.parse(again.stdout), { mode: 'local', removed: false, credential: 'absent', lifecycle: { state: 'not-connected' } });
});

test('secvelope remove path: offboard with "removed" sends the event, then removes the file and the credential', { ...darwin, timeout: 120000 }, async t => {
  const server = await api(t);
  const kc = fakeKeychain(t);
  const root = await project(t);
  assert.equal((await secvelope(connectArgs(root, server), { input: TOKEN, env: kc.env, human: true })).code, 0);
  const keychainOptions = { env: { ...process.env, ...kc.env }, platform: 'darwin' };
  const result = await remote.offboard(root, 'removed', { keychain: keychainOptions });
  assert.equal(result.removed, true);
  assert.equal(result.credential, 'deleted');
  assert.equal(result.lifecycle.state, 'committed');
  assert.equal(server.lifecycle('removed').length, 1);
  assert.equal(fs.existsSync(connectionFile(root)), false);
  assert.deepEqual(kc.items(), {});
  await assert.rejects(remote.offboard(root, 'connected', { keychain: keychainOptions }), { code: 'REMOTE_EVENT_INVALID' });
});

test('a remote.json pointed at another origin names no Keychain item, so the credential is never sent there', { ...darwin, timeout: 120000 }, async t => {
  const server = await api(t);
  const other = await api(t);
  const kc = fakeKeychain(t);
  const root = await project(t);
  assert.equal((await secvelope(connectArgs(root, server), { input: TOKEN, env: kc.env, human: true })).code, 0);
  const file = connectionFile(root);
  const edited = { ...JSON.parse(fs.readFileSync(file, 'utf8')), url: other.url };
  fs.writeFileSync(file, `${JSON.stringify(edited)}\n`, { mode: 0o600 });
  const synced = await secvelope(['sync', '--project', root, '--json'], { env: kc.env });
  assert.notEqual(synced.code, 0);
  assert.equal(JSON.parse(synced.stderr).error, 'REMOTE_CREDENTIAL_MISSING');
  assert.equal(other.events.length, 0);
  // A version-1 file that carried the credential itself is refused, never read for its token.
  fs.writeFileSync(file, `${JSON.stringify({ ...edited, v: 1, url: server.url, token: TOKEN, credential: undefined })}\n`, { mode: 0o600 });
  const legacy = await secvelope(['sync', '--project', root, '--json'], { env: kc.env });
  assert.equal(JSON.parse(legacy.stderr).error, 'REMOTE_CONNECTION_FILE_INVALID');
  const status = await secvelope(['status', '--project', root], { env: kc.env });
  assert.match(status.stdout, /^ {2}connection {2}\.secvelope\/remote\.json is not a valid connection \(REMOTE_CONNECTION_FILE_INVALID\)/m);
});
