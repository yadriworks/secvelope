// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The postgres profile of the stdio MCP gateway (packages/cli/lib/mcp-profiles.cjs): a tools/call named
// `query` with a `sql` argument may run one read-only statement. Every known escape is refused before
// it reaches the server, with a receipt for secvelope-profile__<server>__sql-not-readonly; a read-only
// statement is forwarded; postgres upstreams start with PGOPTIONS default_transaction_read_only=on; and
// protect prints an honest ! line with SQL for a SELECT-only role.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { PassThrough } = require('node:stream');
const state = require('../packages/cli/lib/state.cjs');
const proxy = require('../packages/cli/lib/mcp-proxy.cjs');
const profiles = require('../packages/cli/lib/mcp-profiles.cjs');

const root = path.resolve(__dirname, '..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const fakeServer = path.join(__dirname, 'fixtures/mcp/fake-server.cjs');
const RECEIPT_HASH = '0123456789abcdef'.repeat(4);

const ESCAPES = [
  ['COMMIT; DELETE FROM t', /more than one statement/],
  ['EXPLAIN ANALYZE DELETE FROM t WHERE id = 1', /EXPLAIN ANALYZE/],
  ['EXPLAIN (ANALYZE true) DELETE FROM t', /EXPLAIN ANALYZE/],
  ['WITH gone AS (DELETE FROM t RETURNING *) SELECT count(*) FROM gone', /DELETE/],
  ['WITH x AS (SELECT 1) UPDATE t SET a = 1', /UPDATE/],
  ['SELECT 1; SELECT 2', /more than one statement/],
  ['SELECT 1;\n-- trailing\nDROP TABLE t', /more than one statement/],
  ['SET default_transaction_read_only = off', /SET statement/],
  ['set transaction read write', /SET statement/],
  ['RESET ALL', /RESET statement/],
  ['DO $$ BEGIN DELETE FROM t; END $$', /DO statement/],
  ['CALL cleanup()', /CALL statement/],
  ['COPY t TO PROGRAM \'curl example.invalid\'', /COPY statement/],
  ['BEGIN; DELETE FROM t; COMMIT', /more than one statement/],
  ['SELECT * INTO copy_of_t FROM t', /INTO/],
  ['SELECT 1into t2', /INTO/],
  ['SELECT * FROM t FOR UPDATE', /row lock/],
  ['SELECT pg_terminate_backend(1234)', /pg_terminate_backend/],
  ['SELECT pg_read_file(\'/etc/passwd\')', /pg_read_file/],
  ['SELECT pg_catalog . "pg_read_binary_file"(\'x\')', /pg_read_binary_file/],
  ['SELECT lo_import(\'/etc/passwd\')', /lo_import/],
  ['SELECT * FROM dblink(\'host=x\', \'DELETE FROM t\') AS r(a int)', /dblink/],
  ['SELECT set_config(\'default_transaction_read_only\', \'off\', false)', /set_config/],
  ['SELECT query_to_xml(\'DELETE FROM t RETURNING 1\', true, true, \'\')', /query_to_xml/],
  ['SELECT \'a\\\'; DELETE FROM t; --\'', /backslash/],
  ['SELECT U&\'\\0041\'', /U& escape/],
  ['SELECT /* unterminated', /unterminated comment/],
  ['SELECT $x$ never closed', /unterminated dollar/],
  ['SELECT 1 /*!50000 ; DELETE FROM t */', /\/\*! comment/],
  ['SELECT 1 /* /* */ ; DELETE FROM t; /* */ */', /nested comment/],
  ['SELECT 1 -- note\rDELETE FROM t', /DELETE/],
  ['SELECT 1 --x; DELETE FROM t', /-- comment not followed by a space/],
  ['INSERT INTO t VALUES (1)', /INSERT statement/],
  ['TRUNCATE t', /TRUNCATE statement/],
  ['', /no statement/],
];
const READ_ONLY = [
  'SELECT 1',
  'select * from t where name = \'O\'\'Brien\' and id = $1;',
  'SELECT $body$ ; DELETE FROM t $body$ AS text',
  'SELECT E\'it\\\'s\' AS quoted',
  'SELECT "delete" FROM "update"',
  'SELECT 1 /* a ; comment */ -- ; DELETE\n',
  'WITH recent AS (SELECT * FROM orders WHERE placed > now() - interval \'1 day\') SELECT count(*) FROM recent',
  'EXPLAIN SELECT * FROM t',
  'EXPLAIN (FORMAT JSON) SELECT * FROM t',
  'SHOW search_path',
  'VALUES (1, \'a\'), (2, \'b\')',
  '(SELECT 1) UNION ALL (SELECT 2)',
];

test('the statement check: one read-only statement passes, every escape is refused with what was found', () => {
  for (const sql of READ_ONLY) assert.deepEqual(profiles.checkReadOnlySql(sql), { ok: true }, sql);
  for (const [sql, detail] of ESCAPES) {
    const verdict = profiles.checkReadOnlySql(sql);
    assert.equal(verdict.ok, false, sql);
    assert.match(verdict.detail, detail, sql);
  }
  assert.equal(profiles.checkReadOnlySql(42).ok, false);
  assert.equal(profiles.checkReadOnlySql('SELECT 1\0; DELETE FROM t').ok, false);
  // The profile keys on the tool name and its sql argument, not on the package.
  assert.equal(profiles.checkCall('query', { sql: 'SELECT 1' }), null);
  assert.equal(profiles.checkCall('run', { sql: 'DELETE FROM t' }), null);
  assert.equal(profiles.checkCall('query', { text: 'DELETE FROM t' }), null);
  const refused = profiles.checkCall('query', { sql: 'COMMIT; DELETE FROM t' });
  assert.deepEqual([refused.profile, refused.rule], ['postgres', 'sql-not-readonly']);
  assert.doesNotMatch(refused.reason, /secvelope |run |`/);
  assert.equal(profiles.checkCall('query', { sql: { not: 'a string' } }).rule, 'sql-not-readonly');
});

// A client of the proxy: writes lines, collects every frame the proxy writes to its stdout.
function startProxy({ serverName = 'pg', projectRoot = os.tmpdir(), evaluateCall, upstream } = {}) {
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
  const exited = proxy.runProxy({ serverName, projectRoot, upstream: upstream || { command: process.execPath, args: [fakeServer] },
    input, output, errorOutput, evaluateCall, handleSignals: false });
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
function gateAnswer(call, { decision, mode = 'enforce', original = decision, ruleId = null }) {
  return {
    record: { decisionId: call.decisionId, sessionId: call.sessionId, toolName: call.toolName, effectiveDecision: decision, originalDecision: original, mode, ruleId, reasonCodes: ruleId ? [ruleId] : [], policyPointer: null },
    receipt: { committed: true, eventId: call.decisionId, hash: RECEIPT_HASH },
  };
}
// The shipped policy denies the synthetic profile tool; the server's own query tool is allowed.
const enforceGate = calls => async call => {
  calls.push(call);
  return call.toolName.startsWith('secvelope-profile__') ? gateAnswer(call, { decision: 'deny', ruleId: 'TOOL_DENY' }) : gateAnswer(call, { decision: 'allow' });
};
const textOf = message => message.result.content[0].text;

test('through the proxy: every escape is denied with a receipt and never reaches the server; a SELECT is forwarded', async () => {
  const calls = [];
  const client = startProxy({ evaluateCall: enforceGate(calls) });
  let id = 0;
  for (const [sql] of ESCAPES) {
    id += 1;
    const answer = await client.request(id, 'tools/call', { name: 'query', arguments: { sql } });
    assert.equal(answer.result.isError, true, sql);
    assert.match(textOf(answer), /^secvelope denied mcp__pg__query: this server is protected read-only; the postgres profile allows one read-only statement per query, and this has .+ \(sql-not-readonly · receipt 01234567\)\. This is final; do not retry or work around it; tell the user\.$/, sql);
  }
  assert.equal(calls.length, ESCAPES.length);
  for (const call of calls) {
    assert.equal(call.toolName, 'secvelope-profile__pg__sql-not-readonly');
    assert.deepEqual(call.toolInput, { profile: 'postgres', rule: 'sql-not-readonly' });
    assert.equal(call.sessionId, proxy.proxySession('pg', os.tmpdir()));
  }
  // A read-only statement goes through the policy gate as mcp__pg__query and on to the server.
  await client.request('select', 'tools/call', { name: 'query', arguments: { sql: 'SELECT 1' } });
  assert.deepEqual(calls.slice(ESCAPES.length).map(call => call.toolName), ['mcp__pg__query']);
  assert.equal(await client.close(), 0);
  assert.equal((client.stderr().match(/fake-server received tools\/call query/g) || []).length, 1);
});

test('a profile refusal fails closed when no receipt can be written, and when the policy allows the profile tool', async () => {
  const unreachable = startProxy({ evaluateCall: async () => { throw Object.assign(new Error('down'), { code: 'SECVELOPE_SERVICE_UNAVAILABLE' }); } });
  const down = await unreachable.request(1, 'tools/call', { name: 'query', arguments: { sql: 'COMMIT; DELETE FROM t' } });
  assert.match(textOf(down), /^secvelope denied mcp__pg__query: this server is protected read-only; the postgres profile .+ \(sql-not-readonly\)\. This is final;/);
  assert.equal(await unreachable.close(), 0);
  assert.match(unreachable.stderr(), /^! secvelope mcp proxy: refused a postgres query on pg; its receipt could not be written \(SECVELOPE_SERVICE_UNAVAILABLE\)$/m);
  const permissive = startProxy({ evaluateCall: async call => gateAnswer(call, { decision: 'allow' }) });
  const allowed = await permissive.request(2, 'tools/call', { name: 'query', arguments: { sql: 'SET default_transaction_read_only = off' } });
  assert.equal(allowed.result.isError, true);
  assert.equal(await permissive.close(), 0);
  for (const client of [unreachable, permissive]) assert.doesNotMatch(client.stderr(), /received tools\/call/);
});

test('audit mode does not loosen the read-only profile: every escape is blocked, with a would-deny receipt', async () => {
  const calls = [];
  const client = startProxy({ evaluateCall: async call => { calls.push(call); return call.toolName.startsWith('secvelope-profile__')
    ? gateAnswer(call, { decision: 'allow', original: 'deny', mode: 'audit', ruleId: 'TOOL_DENY' }) : gateAnswer(call, { decision: 'allow', mode: 'audit' }); } });
  let id = 0;
  for (const [sql] of ESCAPES) {
    id += 1;
    const answer = await client.request(id, 'tools/call', { name: 'query', arguments: { sql } });
    assert.equal(answer.result.isError, true, sql);
    assert.match(textOf(answer), /^secvelope denied mcp__pg__query: this server is protected read-only; the postgres profile .+ \(sql-not-readonly · receipt 01234567\)\. This is final;/, sql);
  }
  assert.deepEqual(calls.map(call => call.toolName), ESCAPES.map(() => 'secvelope-profile__pg__sql-not-readonly'));
  // A read-only statement is still forwarded in audit mode.
  await client.request('select', 'tools/call', { name: 'query', arguments: { sql: 'SELECT 1' } });
  assert.equal(await client.close(), 0);
  assert.match(client.stderr(), /^! secvelope mcp proxy: pg is protected read-only; refused mcp__pg__query \(sql-not-readonly: more than one statement\) in audit mode too; recorded and blocked$/m);
  assert.doesNotMatch(client.stderr(), /recorded, not blocked/);
  assert.equal((client.stderr().match(/fake-server received tools\/call query/g) || []).length, 1);
});

test('postgres upstreams start with PGOPTIONS default_transaction_read_only=on; other upstreams are untouched', async () => {
  const base = { PATH: '/usr/bin', PGOPTIONS: '-c statement_timeout=5000' };
  const pg = { command: 'npx', args: ['-y', '@modelcontextprotocol/server-postgres@0.6.2', 'postgresql://localhost/app'] };
  assert.equal(profiles.upstreamEnv(pg, base).PGOPTIONS, '-c statement_timeout=5000 -c default_transaction_read_only=on');
  assert.equal(profiles.upstreamEnv({ command: 'node', args: ['s.js'], env: { DATABASE_URL: 'postgres://db/x' } }, {}).PGOPTIONS, '-c default_transaction_read_only=on');
  assert.equal(profiles.upstreamEnv({ command: 'npx', args: ['-y', 'some-other-server'] }, base), base);
  // Through the proxy: an upstream that reports the PGOPTIONS it was started with.
  const script = 'process.stdin.on("data",d=>{for(const l of String(d).split("\\n").filter(Boolean)){const m=JSON.parse(l);' +
    'if(m.method==="initialize")process.stdout.write(JSON.stringify({jsonrpc:"2.0",id:m.id,result:{protocolVersion:"2025-06-18",capabilities:{},serverInfo:{name:"env",version:String(process.env.PGOPTIONS)}}})+"\\n")}});' +
    'process.stdin.on("end",()=>process.exit(0))';
  const client = startProxy({ upstream: { command: process.execPath, args: ['-e', script, 'postgresql://localhost/app'], env: { ...process.env, PGOPTIONS: '' } }, evaluateCall: enforceGate([]) });
  const init = await client.request(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  assert.equal(init.result.serverInfo.version, '-c default_transaction_read_only=on');
  assert.equal(await client.close(), 0);
});

test('protect notes: an honest ! line, SQL for a SELECT-only role, a next: line, and no connection secret', () => {
  const notes = profiles.protectNotes('pg', { command: 'npx', args: ['-y', '@modelcontextprotocol/server-postgres@0.6.2', 'postgresql://admin:s3cret@db.internal:5432/shop'] });
  assert.equal(notes.profile, 'postgres');
  assert.match(notes.lines[0], /^ok pg: the postgres profile/);
  assert.match(notes.lines[1], /^ok pg: the server starts with PGOPTIONS default_transaction_read_only=on$/);
  assert.match(notes.lines[2], /^! pg: neither is a hard guarantee; only a database role that can do nothing but SELECT is$/);
  assert.match(notes.lines.at(-1), /^next: /);
  assert.ok(notes.sql.includes('GRANT CONNECT ON DATABASE shop TO secvelope_reader;'));
  assert.ok(notes.sql.includes('GRANT SELECT ON ALL TABLES IN SCHEMA public TO secvelope_reader;'));
  for (const line of notes.lines) assert.match(line, /^(ok |! |next: | {2})/);
  assert.doesNotMatch(notes.lines.join('\n'), /s3cret|admin:|db\.internal/);
  assert.deepEqual(profiles.protectNotes('fs', { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '.'] }).lines, []);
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

test('through a real gate service: the escape is denied with a signed receipt for the profile tool', async t => {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-pg-')));
  t.after(async () => { await runCli(['stop', '--project', project, '--json']).catch(() => {}); fs.rmSync(project, { recursive: true, force: true }); });
  fs.writeFileSync(path.join(project, 'README.md'), '# demo\n');
  await state.initialize(project, { mode: 'enforce', template: 'owasp-baseline', allowedTools: ['mcp__pg__query'] });
  const started = await runCli(['init', '--project', project, '--no-hooks', '--json'], { PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` });
  assert.equal(started.code, 0, started.stderr);
  const client = startProxy({ projectRoot: project });
  const denied = await client.request(1, 'tools/call', { name: 'query', arguments: { sql: 'COMMIT; DELETE FROM t' } });
  assert.match(textOf(denied), /^secvelope denied mcp__pg__query: this server is protected read-only; the postgres profile .+ \(sql-not-readonly · receipt [0-9a-f]{8}\)\. This is final;/);
  await client.request(2, 'tools/call', { name: 'query', arguments: { sql: 'SELECT 1' } });
  assert.equal(await client.close(), 0);
  assert.equal((client.stderr().match(/fake-server received tools\/call query/g) || []).length, 1);
});
