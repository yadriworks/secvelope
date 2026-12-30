// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Live acceptance for the MCP gateway against real components (macOS only, never skipped):
//   - a scratch PostgreSQL (initdb, a random loopback port, password auth) behind the pinned reference
//     @modelcontextprotocol/server-postgres, started by `secvelope mcp proxy` as Claude Code starts it;
//   - the pinned @modelcontextprotocol/server-everything, for progress, cancel, list_changed and sampling
//     round trips through the proxy;
//   - a temporary keychain made with `security create-keychain`: a `security` shim first on PATH names it
//     in every item command, so the login keychain is never read or written;
//   - the real claude CLI, for one `claude mcp add-json -s local` / `claude mcp remove -s local` round
//     trip on a throwaway project; the entry in ~/.claude.json is restored byte for byte.
// The servers are fetched into the test's scratch folder at run time (they are not dependencies). This
// file is not part of `npm test`: it needs PostgreSQL, the claude CLI and the npm registry, like the
// live kernel tests. Run it with `node --test test/mcp-real.test.js`.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const mcp = require('../packages/cli/lib/mcp-config.cjs');
const pinning = require('../packages/cli/lib/mcp-pin.cjs');
const keychain = require('../packages/cli/lib/mcp-keychain.cjs');

const cli = fs.realpathSync(path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs'));
const PG_BIN = process.env.SECVELOPE_TEST_PG_BIN || '/opt/homebrew/opt/postgresql@15/bin';
const EVERYTHING = '@modelcontextprotocol/server-everything@2026.8.31';
const POSTGRES = '@modelcontextprotocol/server-postgres@0.6.2';
const SECURITY = '/usr/bin/security';
const PASSWORD = `rwpg${crypto.randomBytes(12).toString('hex')}`;
const LOCAL_TOKEN = `rwlocal${crypto.randomBytes(12).toString('hex')}`;
const LOCAL_NAME = `rw-local-${crypto.randomBytes(3).toString('hex')}`;

const ctx = {};
const cleanups = [];

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', timeout: 180000, ...options });
  if (result.error) throw result.error;
  return result;
}
function must(command, args, options) {
  const result = run(command, args, options);
  assert.equal(result.status, 0, `${path.basename(command)} ${args[0]} failed: ${result.stderr}`);
  return result;
}
function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
  });
}
function userConfig() { return JSON.parse(fs.readFileSync(path.join(os.homedir(), '.claude.json'), 'utf8')); }
// The local-scope entry for one project in ~/.claude.json, serialized the way Claude Code writes it.
function localEntryText(project, name) {
  const projects = new Map(Object.entries(userConfig().projects || {}));
  const servers = new Map(Object.entries((projects.get(project) || {}).mcpServers || {}));
  return servers.has(name) ? JSON.stringify(servers.get(name), null, 2) : null;
}
function psql(sql) {
  return must(path.join(PG_BIN, 'psql'), ['-h', '127.0.0.1', '-p', String(ctx.port), '-U', 'admin', '-d', 'postgres', '-At', '-c', sql],
    { env: { ...process.env, PGPASSWORD: PASSWORD } }).stdout.trim();
}

// An MCP client that starts an entry as Claude Code does and answers the server's own requests.
function client(entry, { onRequest = () => ({}) } = {}) {
  const child = spawn(entry.command, entry.args || [], { env: { ...ctx.env, ...(entry.env || {}) }, cwd: ctx.root, stdio: ['pipe', 'pipe', 'pipe'] });
  const waiters = [], notifications = [], requests = [];
  let buffered = '', stderr = '';
  child.stdout.setEncoding('utf8');
  const send = value => child.stdin.write(`${JSON.stringify(value)}\n`);
  child.stdout.on('data', chunk => {
    buffered += chunk;
    let newline;
    while ((newline = buffered.indexOf('\n')) !== -1) {
      const text = buffered.slice(0, newline); buffered = buffered.slice(newline + 1);
      const message = JSON.parse(text);
      assert.equal(message.jsonrpc, '2.0', 'stdout carries protocol frames only');
      if (typeof message.method === 'string' && message.id !== undefined) {
        requests.push(message);
        send({ jsonrpc: '2.0', id: message.id, result: onRequest(message) });
      } else if (typeof message.method === 'string') notifications.push(message);
      for (const waiter of waiters.slice()) if (waiter.match(message)) { waiters.splice(waiters.indexOf(waiter), 1); waiter.resolve(message); }
    }
  });
  child.stderr.on('data', chunk => { stderr += chunk; });
  const exited = new Promise(resolve => child.once('close', code => resolve(code)));
  const waitFor = (match, what, ms = 30000) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`no ${what}; stderr: ${stderr}`)), ms);
    waiters.push({ match, resolve: message => { clearTimeout(timer); resolve(message); } });
  });
  let nextId = 1;
  const request = (method, params, id = nextId++) => {
    const answer = waitFor(message => message.id === id && message.method === undefined, `answer to ${method}`);
    send({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) });
    return answer;
  };
  return { child, send, request, waitFor, notifications, requests, exited, stderr: () => stderr, close: () => { child.stdin.end(); return exited; } };
}
async function initialize(c, capabilities = {}) {
  const init = await c.request('initialize', { protocolVersion: '2025-06-18', capabilities, clientInfo: { name: 'secvelope-real-test', version: '1' } });
  assert.ok(init.result, JSON.stringify(init));
  c.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  return init.result;
}

before(async () => {
  assert.equal(process.platform, 'darwin', 'the live MCP acceptance runs on macOS (Keychain custody)');
  for (const tool of ['initdb', 'pg_ctl', 'psql']) assert.ok(fs.existsSync(path.join(PG_BIN, tool)), `PostgreSQL ${tool} is in ${PG_BIN}`);
  assert.equal(run('claude', ['--version']).status, 0, 'the claude CLI is on PATH');
  ctx.base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-mcp-real-')));
  cleanups.push(() => fs.rmSync(ctx.base, { recursive: true, force: true }));
  for (const dir of ['bin', 'servers', 'project', 'local-project', 'sock']) fs.mkdirSync(path.join(ctx.base, dir));
  ctx.root = path.join(ctx.base, 'project');
  ctx.localRoot = path.join(ctx.base, 'local-project');

  // The pinned servers, fetched now into the scratch folder.
  must('npm', ['install', '--prefix', path.join(ctx.base, 'servers'), '--ignore-scripts', '--no-audit', '--no-fund', '--no-save', '--loglevel=error', EVERYTHING, POSTGRES]);
  const modules = path.join(ctx.base, 'servers', 'node_modules', '@modelcontextprotocol');
  ctx.everything = path.join(modules, 'server-everything', 'dist', 'index.js');
  ctx.postgres = path.join(modules, 'server-postgres', 'dist', 'index.js');
  assert.equal(JSON.parse(fs.readFileSync(path.join(modules, 'server-everything', 'package.json'), 'utf8')).version, '2026.8.31');

  // A temporary keychain, and a security shim that names it in every item command.
  ctx.searchList = must(SECURITY, ['list-keychains', '-d', 'user']).stdout;
  ctx.keychain = path.join(ctx.base, 'secvelope-test.keychain-db');
  must(SECURITY, ['create-keychain', '-p', 'secvelope-test', ctx.keychain]);
  cleanups.push(() => run(SECURITY, ['delete-keychain', ctx.keychain]));
  must(SECURITY, ['set-keychain-settings', ctx.keychain]);
  must(SECURITY, ['unlock-keychain', '-p', 'secvelope-test', ctx.keychain]);
  fs.writeFileSync(path.join(ctx.base, 'bin', 'security'), [
    `#!${process.execPath}`,
    "'use strict';",
    "const { spawnSync } = require('node:child_process');",
    `const KEYCHAIN = ${JSON.stringify(ctx.keychain)};`,
    "const ITEM = /^(add|find|delete)-generic-password$/;",
    'const argv = process.argv.slice(2);',
    "let input = '';",
    "if (argv[0] === '-i') input = require('node:fs').readFileSync(0, 'utf8').split('\\n').map(line => (ITEM.test(line.split(' ')[0]) ? `${line} ${KEYCHAIN}` : line)).join('\\n');",
    'else if (ITEM.test(argv[0])) argv.push(KEYCHAIN);',
    'else process.exit(64);',
    `const result = spawnSync(${JSON.stringify(SECURITY)}, argv, { input, stdio: ['pipe', 'inherit', 'inherit'] });`,
    'process.exit(result.status === null ? 1 : result.status);',
    ''].join('\n'), { mode: 0o755 });
  ctx.env = { ...process.env, PATH: `${path.join(ctx.base, 'bin')}${path.delimiter}${process.env.PATH}`, NO_COLOR: '1', SECVELOPE_TOKEN: '' };
  delete ctx.env.CLAUDE_PROJECT_DIR;

  // A scratch PostgreSQL on a random loopback port, password auth only.
  ctx.port = await freePort();
  ctx.pgdata = path.join(ctx.base, 'pgdata');
  const pwfile = path.join(ctx.base, 'pwfile');
  fs.writeFileSync(pwfile, `${PASSWORD}\n`, { mode: 0o600 });
  // macOS: the postmaster refuses to start without a valid LC_ALL ("became multithreaded during startup").
  const pgEnv = { ...process.env, LC_ALL: 'C' };
  must(path.join(PG_BIN, 'initdb'), ['-D', ctx.pgdata, '-U', 'admin', '--auth=scram-sha-256', `--pwfile=${pwfile}`, '-E', 'UTF8', '--no-instructions'], { env: pgEnv });
  fs.rmSync(pwfile);
  must(path.join(PG_BIN, 'pg_ctl'), ['-D', ctx.pgdata, '-l', path.join(ctx.base, 'pg.log'), '-w', '-o', `-p ${ctx.port} -k ${path.join(ctx.base, 'sock')} -c listen_addresses=127.0.0.1`, 'start'], { env: pgEnv });
  cleanups.push(() => run(path.join(PG_BIN, 'pg_ctl'), ['-D', ctx.pgdata, '-m', 'fast', '-w', 'stop'], { env: pgEnv }));
  psql('CREATE TABLE t (id int); INSERT INTO t VALUES (1), (2), (3);');
  assert.equal(psql('SELECT count(*) FROM t'), '3');

  // The project: both servers in .mcp.json, the postgres password in its connection URL.
  fs.writeFileSync(path.join(ctx.root, 'README.md'), '# demo\n');
  fs.writeFileSync(path.join(ctx.root, '.mcp.json'), `${JSON.stringify({ mcpServers: {
    pg: { command: process.execPath, args: [ctx.postgres, `postgresql://admin:${PASSWORD}@127.0.0.1:${ctx.port}/postgres`] },
    everything: { command: process.execPath, args: [ctx.everything, 'stdio'] },
  } }, null, 2)}\n`);
  for (const project of [ctx.root, ctx.localRoot]) {
    const started = run(process.execPath, [cli, 'init', '--project', project, '--template', 'claude-code', '--mode', 'enforce', '--no-hooks', '--json'], { env: ctx.env });
    assert.equal(started.status, 0, started.stderr);
    cleanups.push(() => run(process.execPath, [cli, 'stop', '--project', project, '--json'], { env: ctx.env }));
  }
  const protectedRun = await mcp.protect({ project: ctx.root, all: true, binPath: cli, env: ctx.env, platform: 'darwin', io: { interactive: true, ask: async () => 'a' } });
  ctx.protectText = mcp.render(protectedRun);
  assert.equal(protectedRun.ok, true, ctx.protectText);
  // The sampling tool is offered only to a client that can sample, so protect's listing cannot name it;
  // a person adds it to the allow list as they would by hand.
  await state.rewritePolicy(await state.loadState(ctx.root), policy => ({ ...policy, toolActions: { ...policy.toolActions,
    allowed: [...policy.toolActions.allowed, 'mcp__everything__trigger-sampling-request'] } }), 'mcp-protect');
  ctx.entries = JSON.parse(fs.readFileSync(path.join(ctx.root, '.mcp.json'), 'utf8')).mcpServers;
});

after(() => {
  const errors = [];
  for (const cleanup of cleanups.reverse()) { try { cleanup(); } catch (error) { errors.push(error); } }
  // The temporary keychain never joined the user's search list.
  if (ctx.searchList !== undefined) assert.equal(run(SECURITY, ['list-keychains', '-d', 'user']).stdout, ctx.searchList);
  if (errors.length) throw errors[0];
});

test('protect: the postgres password moves to the Keychain as PGPASSWORD, both servers get a version pin and a label', async () => {
  const text = ctx.protectText;
  assert.match(text, /^ok pg protected \(project scope\) · Keychain: PGPASSWORD$/m);
  assert.match(text, /^ok pg: the database password is passed as PGPASSWORD; the connection URL on its command line holds none$/m);
  assert.doesNotMatch(text, /takes a secret on its command line/, 'no secret is left on a command line');
  assert.match(text, /^ok pg: pinned the entry file index\.js \(sha256 [0-9a-f]{12}\)$/m);
  assert.match(text, /^ok everything protected \(project scope\) · Keychain: none$/m);
  assert.ok(!text.includes(PASSWORD) && !text.includes('identity check'));
  assert.ok(!fs.readFileSync(path.join(ctx.root, '.mcp.json'), 'utf8').includes(PASSWORD));
  for (const name of fs.readdirSync(path.join(ctx.root, '.secvelope', 'mcp'))) assert.ok(!fs.readFileSync(path.join(ctx.root, '.secvelope', 'mcp', name), 'utf8').includes(PASSWORD));

  const listed = await mcp.list({ project: ctx.root });
  const labels = new Map(listed.lines.filter(item => item.name).map(item => [item.name, item.label]));
  assert.equal(labels.get('pg'), 'custody at rest · version pin (trust on first use) · SQL read-only · tool calls gated');
  assert.equal(labels.get('everything'), 'version pin (trust on first use) · tool calls gated');
  const status = run(process.execPath, [cli, 'status', '--project', ctx.root], { env: ctx.env });
  assert.match(status.stdout, /^ {2}mcp {9}pg \(project scope\): custody at rest · version pin \(trust on first use\) · SQL read-only · tool calls gated$/m);

  // Keychain custody is at rest only: a second same-user process reads the item back.
  const service = JSON.parse(fs.readFileSync(path.join(ctx.root, '.secvelope', 'mcp', 'pg.json'), 'utf8')).service;
  const read = must(SECURITY, ['find-generic-password', '-s', service, '-a', 'PGPASSWORD', '-w', ctx.keychain]);
  assert.equal(read.stdout.trim(), PASSWORD);
});

test('pin warnings come from the registry: a version without attestations is named, an older attested one is not', async () => {
  const pinOf = async args => {
    const pinned = await pinning.pinUpstream({ command: 'npx', args }, { serverName: 'probe' });
    assert.equal(pinned.ok, true, pinned.lines.join('\n'));
    return [pinned.pin, await pinning.pinWarnings(pinned.pin, { serverName: 'probe' })];
  };
  const [everythingPin, everythingWarnings] = await pinOf(['-y', EVERYTHING]);
  assert.equal(everythingPin.version, '2026.8.31');
  assert.deepEqual(everythingWarnings, [], 'published over 7 days ago, with attestations');
  const [, postgresWarnings] = await pinOf(['-y', POSTGRES]);
  assert.deepEqual(postgresWarnings, ['! probe: @modelcontextprotocol/server-postgres@0.6.2 has no npm attestations, so the registry cannot show which source and build produced it',
    "next: if you want an older, reviewed version, put @modelcontextprotocol/server-postgres@<version> in probe's entry, then protect probe again"]);
});

test('postgres behind the proxy: no password on any command line, a read works, COMMIT; DELETE is refused with a receipt', async () => {
  const c = client(ctx.entries.pg);
  try {
    const info = await initialize(c);
    assert.equal(info.serverInfo.name, 'example-servers/postgres');
    const tools = await c.request('tools/list');
    assert.deepEqual(tools.result.tools.map(tool => tool.name), ['query']);
    const read = await c.request('tools/call', { name: 'query', arguments: { sql: 'SELECT count(*) AS n FROM t' } });
    assert.notEqual(read.result.isError, true, JSON.stringify(read));
    assert.deepEqual(JSON.parse(read.result.content[0].text), [{ n: '3' }], 'the server connected with PGPASSWORD');

    // While the real server runs behind the proxy, no process shows the password on its command line.
    const ps = must('ps', ['-axo', 'command']).stdout;
    assert.ok(ps.includes(ctx.postgres), 'the postgres server is running');
    assert.ok(!ps.includes(PASSWORD), 'no command line holds the password');

    const escaped = await c.request('tools/call', { name: 'query', arguments: { sql: 'COMMIT; DELETE FROM t' } });
    assert.equal(escaped.result.isError, true);
    assert.match(escaped.result.content[0].text, /^secvelope denied mcp__pg__query: .+ \(sql-not-readonly · receipt [0-9a-f]{8}\)\./);
    assert.equal(psql('SELECT count(*) FROM t'), '3', 'the row count is unchanged');
  } finally { await c.close(); }
  // The first start recorded the server's identity next to its version pin.
  const record = JSON.parse(fs.readFileSync(path.join(ctx.root, '.secvelope', 'mcp', 'pg.json'), 'utf8'));
  assert.deepEqual(record.identity, { name: 'example-servers/postgres', version: '0.1.0' });
});

test('server-everything through the proxy: list_changed both ways, progress, cancel and sampling round trips', async () => {
  const c = client(ctx.entries.everything, {
    onRequest: message => {
      if (message.method === 'roots/list') return { roots: [{ uri: `file://${ctx.root}`, name: 'project' }] };
      if (message.method === 'sampling/createMessage') return { role: 'assistant', content: { type: 'text', text: 'sampled-reply-7' }, model: 'secvelope-test', stopReason: 'endTurn' };
      return {};
    },
  });
  try {
    const listChanged = c.waitFor(message => message.method === 'notifications/tools/list_changed', 'tools/list_changed');
    const firstRoots = c.waitFor(message => message.method === 'roots/list', 'roots/list');
    await initialize(c, { sampling: {}, roots: { listChanged: true } });
    await listChanged;
    await firstRoots;
    // The client says its roots changed; the server asks for them again through the proxy.
    const againRoots = c.waitFor(message => message.method === 'roots/list' && c.requests.filter(item => item.method === 'roots/list').length >= 2, 'a second roots/list');
    c.send({ jsonrpc: '2.0', method: 'notifications/roots/list_changed' });
    await againRoots;

    const tools = (await c.request('tools/list')).result.tools.map(tool => tool.name);
    for (const name of ['echo', 'trigger-long-running-operation', 'trigger-sampling-request']) assert.ok(tools.includes(name), `${name} is listed`);

    // Progress: every step reaches the client before the result.
    const done = await c.request('tools/call', { name: 'trigger-long-running-operation', arguments: { duration: 1, steps: 2 }, _meta: { progressToken: 'p-1' } });
    assert.notEqual(done.result.isError, true, JSON.stringify(done));
    assert.deepEqual(c.notifications.filter(item => item.method === 'notifications/progress' && item.params.progressToken === 'p-1').map(item => item.params.progress), [1, 2]);

    // Cancel: after the first progress the client cancels; the server never answers that request.
    const cancelId = 'cancel-me';
    let answered = false;
    c.waitFor(message => message.id === cancelId && message.method === undefined, 'cancelled answer', 60000).then(() => { answered = true; }, () => {});
    const firstStep = c.waitFor(message => message.method === 'notifications/progress' && message.params.progressToken === 'p-2', 'progress p-2');
    c.send({ jsonrpc: '2.0', id: cancelId, method: 'tools/call', params: { name: 'trigger-long-running-operation', arguments: { duration: 3, steps: 3 }, _meta: { progressToken: 'p-2' } } });
    await firstStep;
    c.send({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: cancelId, reason: 'test' } });
    await new Promise(resolve => setTimeout(resolve, 4000));
    assert.equal(answered, false, 'a cancelled request gets no answer');
    const echoed = await c.request('tools/call', { name: 'echo', arguments: { message: 'after-cancel' } });
    assert.match(echoed.result.content[0].text, /after-cancel/);

    // Sampling: the server asks the client for a completion through the proxy and returns it.
    const sampled = await c.request('tools/call', { name: 'trigger-sampling-request', arguments: { prompt: 'say hello', maxTokens: 5 } });
    assert.notEqual(sampled.result.isError, true, JSON.stringify(sampled));
    assert.ok(c.requests.some(item => item.method === 'sampling/createMessage'));
    assert.match(sampled.result.content[0].text, /sampled-reply-7/);
  } finally { await c.close(); }
});

test('local scope: protect and unprotect through the real claude CLI restore the entry in ~/.claude.json byte for byte', async () => {
  const entry = { command: process.execPath, args: [ctx.everything, 'stdio'], env: { EVERYTHING_TOKEN: LOCAL_TOKEN } };
  must('claude', ['mcp', 'add-json', '-s', 'local', LOCAL_NAME, JSON.stringify(entry)], { cwd: ctx.localRoot, env: ctx.env });
  cleanups.push(() => { if (localEntryText(ctx.localRoot, LOCAL_NAME) !== null) run('claude', ['mcp', 'remove', '-s', 'local', LOCAL_NAME], { cwd: ctx.localRoot, env: ctx.env }); });
  const before = localEntryText(ctx.localRoot, LOCAL_NAME);
  assert.ok(before && before.includes(LOCAL_TOKEN));

  const result = await mcp.protect({ project: ctx.localRoot, server: LOCAL_NAME, yes: true, binPath: cli, env: ctx.env, platform: 'darwin' });
  assert.equal(result.ok, true, mcp.render(result));
  assert.match(mcp.render(result), new RegExp(`^ok ${LOCAL_NAME} protected \\(local scope\\) · Keychain: EVERYTHING_TOKEN$`, 'm'));
  const gateway = localEntryText(ctx.localRoot, LOCAL_NAME);
  assert.deepEqual(JSON.parse(gateway), { command: cli, args: ['mcp', 'proxy', '--server', LOCAL_NAME, '--project', ctx.localRoot] });
  assert.ok(!JSON.stringify(userConfig()).includes(LOCAL_TOKEN), 'the secret left ~/.claude.json');

  const asked = [];
  const restored = await mcp.unprotect({ project: ctx.localRoot, server: LOCAL_NAME, env: ctx.env, platform: 'darwin', io: { interactive: true, confirm: async question => { asked.push(question); return true; } } });
  assert.equal(restored.ok, true, mcp.render(restored));
  assert.match(asked[0], /local configuration for this project/);
  assert.equal(localEntryText(ctx.localRoot, LOCAL_NAME), before, 'the entry is restored byte for byte');
  const gone = run(SECURITY, ['find-generic-password', '-s', keychain.serviceName(ctx.localRoot, LOCAL_NAME), '-a', 'EVERYTHING_TOKEN', '-w', ctx.keychain]);
  assert.equal(gone.status, keychain.NOT_FOUND, 'the written-back secret left the Keychain');

  must('claude', ['mcp', 'remove', '-s', 'local', LOCAL_NAME], { cwd: ctx.localRoot, env: ctx.env });
  assert.equal(localEntryText(ctx.localRoot, LOCAL_NAME), null);
});
