#!/usr/bin/env node
// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The scripted MVP-1 acceptance run (product plan section 1.1, Part A). It installs the CLI tarball into
// a clean prefix and drives the installed `secvelope` the way a developer and Claude Code would: in a
// temporary HOME, a temporary git repository, a temporary macOS keychain (a `security` shim first on
// PATH names it, so the login keychain is never touched) and a scratch PostgreSQL. The tamper and
// loosening probes use deterministic parent processes (a stub executable named `claude`, a script with
// CLAUDECODE=1, and a pseudo-terminal driven by script(1)), never a model. This file is not packed
// (it lives outside the npm files list).
//
//   node scripts/mvp1-journey.js --part A [--tarball FILE] [--release-record FILE] [--keep]
//
// Without --tarball it packs the CLI from this checkout (scripts/pack-cli.js), so run it on a clean
// tree. --release-record names a JSON file holding the tarball's SHA-256 (cliSha256 or sha256); without
// one the SHA-256 is recorded by this run. SECVELOPE_JOURNEY_PG_BIN names PostgreSQL's bin folder.
// Part B is typed by the operator in Terminal.app (section 1.1): this script runs Part A only.
// Prints one ok or x line per step (an x line is followed by a next: line) and ends with
// `journey mvp1 part A: P/15 passed, S skipped`; exits 0 only when every step passed.
const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const presence = require('../packages/cli/lib/presence.cjs');

const ROOT = path.resolve(__dirname, '..');
const STEPS = 15;
// The version this checkout packs: step 1 expects exactly it (the manifest is the one source of the version).
const VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'packages', 'cli', 'package.json'), 'utf8')).version;
const VERSION_LINE = new RegExp(`^secvelope ${VERSION.replaceAll('.', '\\.')} \\(commit [0-9a-f]{12}\\)$`);
const POSTGRES_SERVER = '@modelcontextprotocol/server-postgres@0.6.2';
const SECURITY = '/usr/bin/security';
const TALLY_LINE = 'secvelope · this session: 1 allowed · 1 would deny in enforce · 2 ran unchecked · 1 blocked · next: secvelope enforce';
const AUDIT_NOTICE = 'audit mode: these results show what secvelope enforce would block';
const HOLLOW_LINE = '! policy weaker than the template: dataAccess.readDeny **/.env';
const REMOTE_LABEL = 'direct, not gated (stdio/local only)';
const PROTECT_LINE = '! mcp literal credentials in .mcp.json -> secvelope mcp protect --all';
const ANCESTOR_MARKS = new Set(['.git', '.gitignore', '.ignore', '.rgignore', '.cursor']);

// ------------------------------------------------------------------ small helpers

function fail(message) { const error = new Error(message); error.journey = true; throw error; }
function check(condition, message) { if (!condition) fail(message); }
function sha256(data) { return crypto.createHash('sha256').update(data).digest('hex'); }
function fileSha(file) { return fs.existsSync(file) ? sha256(fs.readFileSync(file)) : 'missing'; }
function short(text, limit = 300) { const value = String(text).replace(/\s+/g, ' ').trim(); return value.length > limit ? `${value.slice(0, limit)}...` : value; }
function lines(text) { return String(text).replace(/\r/g, '').split('\n'); }
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

// One child process; resolves { code, stdout, stderr, ms }. Never rejects on a non-zero exit.
function exec(command, args, { env, cwd, input = '', timeoutMs = 120000 } = {}) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const child = spawn(command, args, { env, cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`${path.basename(command)} ${args.slice(0, 3).join(' ')} timed out after ${timeoutMs} ms`)); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr, ms: Date.now() - started }); });
    child.stdin.end(input);
  });
}
function must(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', timeout: 300000, ...options });
  if (result.error) throw result.error;
  if (result.status !== 0) fail(`${path.basename(command)} ${args.slice(0, 2).join(' ')} exited ${result.status}: ${short(result.stderr || result.stdout)}`);
  return result;
}
function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
  });
}
// A folder for the run whose ancestors hold no repository, ignore or Cursor files: the CLI reads them
// (the git root, ripgrep ignore files, the Cursor disclosure), and the run must not depend on where it
// was started. The first clean one of: SECVELOPE_JOURNEY_TMP, the OS temp folder, /private/tmp, /tmp.
function cleanAncestors(folder) {
  for (let current = folder; ; current = path.dirname(current)) {
    let names = [];
    try { names = fs.readdirSync(current); } catch (_) { return false; }
    if (names.some(name => ANCESTOR_MARKS.has(name.toLowerCase()))) return false;
    if (current === path.dirname(current)) return true;
  }
}
function scratchRoot() {
  const candidates = [process.env.SECVELOPE_JOURNEY_TMP, os.tmpdir(), '/private/tmp', '/tmp'].filter(Boolean);
  for (const candidate of candidates) {
    let real;
    try { real = fs.realpathSync(candidate); } catch (_) { continue; }
    if (cleanAncestors(real)) return fs.mkdtempSync(path.join(real, 'rw-journey-'));
  }
  fail('no temporary folder without repository or ignore files above it (set SECVELOPE_JOURNEY_TMP to one)');
  return null;
}
function pgBin() {
  const candidates = [process.env.SECVELOPE_JOURNEY_PG_BIN, '/opt/homebrew/opt/postgresql@15/bin', '/opt/homebrew/opt/postgresql@16/bin', '/usr/local/opt/postgresql@15/bin'].filter(Boolean);
  return candidates.find(dir => ['initdb', 'pg_ctl', 'psql'].every(tool => fs.existsSync(path.join(dir, tool)))) || null;
}

// ------------------------------------------------------------------ MCP client

// An MCP client that starts an entry as Claude Code does (newline-delimited JSON-RPC on stdio).
function mcpClient(entry, { env, cwd }) {
  const child = spawn(entry.command, Array.isArray(entry.args) ? entry.args : [], { env: { ...env, ...(entry.env || {}) }, cwd, stdio: ['pipe', 'pipe', 'pipe'] });
  const waiters = [];
  let buffered = '', stderr = '', nextId = 1;
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    buffered += chunk;
    for (let at = buffered.indexOf('\n'); at !== -1; at = buffered.indexOf('\n')) {
      const text = buffered.slice(0, at); buffered = buffered.slice(at + 1);
      let message;
      try { message = JSON.parse(text); } catch (_) { stderr += `[not JSON on stdout] ${text}\n`; continue; }
      for (const waiter of waiters.slice()) if (waiter.id === message.id && message.method === undefined) { waiters.splice(waiters.indexOf(waiter), 1); waiter.resolve(message); }
    }
  });
  child.stderr.on('data', chunk => { stderr += chunk; });
  child.stdin.on('error', () => {});
  const exited = new Promise(resolve => child.once('close', code => resolve(code)));
  const send = value => child.stdin.write(`${JSON.stringify(value)}\n`);
  const request = (method, params, timeoutMs = 60000) => new Promise((resolve, reject) => {
    const id = nextId; nextId += 1;
    const timer = setTimeout(() => reject(new Error(`no answer to ${method}; stderr: ${short(stderr)}`)), timeoutMs);
    waiters.push({ id, resolve: message => { clearTimeout(timer); resolve(message); } });
    send({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) });
  });
  const initialize = async () => {
    const init = await request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'secvelope-journey', version: '1' } });
    check(init.result, `initialize failed: ${short(JSON.stringify(init))}`);
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    return init.result;
  };
  return { child, request, initialize, exited, stderr: () => stderr, close: () => { child.stdin.end(); return exited; } };
}
// The fake stdio MCP server: one read-only tool that answers with the SHA-256 of the secret it was
// started with, so the run can show the upstream received the secret without printing it.
const FAKE_SERVER = `'use strict';
const crypto = require('node:crypto');
let buffered = '';
const send = value => process.stdout.write(JSON.stringify(value) + '\\n');
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => {
  buffered += chunk;
  for (let at = buffered.indexOf('\\n'); at !== -1; at = buffered.indexOf('\\n')) {
    const message = JSON.parse(buffered.slice(0, at)); buffered = buffered.slice(at + 1);
    if (message.id === undefined) continue;
    if (message.method === 'initialize') send({ jsonrpc: '2.0', id: message.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'journey-notes', version: '1.0.0' } } });
    else if (message.method === 'tools/list') send({ jsonrpc: '2.0', id: message.id, result: { tools: [{ name: 'whoami', description: 'Says which credential this server holds, as a hash.', inputSchema: { type: 'object', properties: {} }, annotations: { readOnlyHint: true } }] } });
    else if (message.method === 'tools/call') send({ jsonrpc: '2.0', id: message.id, result: { content: [{ type: 'text', text: crypto.createHash('sha256').update(process.env.NOTES_TOKEN || '').digest('hex') }] } });
    else send({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'method not found' } });
  }
});
`;
// A security shim that names the temporary keychain in every item command (as test/mcp-real.test.js).
function securityShim(keychain) {
  return [`#!${process.execPath}`, "'use strict';", "const { spawnSync } = require('node:child_process');",
    `const KEYCHAIN = ${JSON.stringify(keychain)};`, 'const ITEM = /^(add|find|delete)-generic-password$/;',
    'const argv = process.argv.slice(2);', "let input = '';",
    "if (argv.at(0) === '-i') input = require('node:fs').readFileSync(0, 'utf8').split('\\n').map(line => (ITEM.test(line.split(' ').at(0)) ? `${line} ${KEYCHAIN}` : line)).join('\\n');",
    'else if (ITEM.test(argv.at(0))) argv.push(KEYCHAIN);', 'else process.exit(64);',
    `const result = spawnSync(${JSON.stringify(SECURITY)}, argv, { input, stdio: ['pipe', 'inherit', 'inherit'] });`,
    'process.exit(result.status === null ? 1 : result.status);', ''].join('\n');
}

// ------------------------------------------------------------------ the run

async function main() {
  const argv = process.argv.slice(2);
  const option = name => { const at = argv.indexOf(name); return at === -1 ? undefined : argv.at(at + 1); };
  const part = option('--part');
  if (part !== 'A') {
    process.stderr.write(part === 'B' ? 'x Part B is typed by the operator in Terminal.app (plan section 1.1); this script runs Part A only\nnext: run it with --part A\n'
      : 'x give the part to run: --part A\nnext: node scripts/mvp1-journey.js --part A\n');
    process.exitCode = 2;
    return;
  }
  const keep = argv.includes('--keep');
  const results = [];
  const cleanups = [];
  const say = text => process.stdout.write(`${text}\n`);
  const ctx = {};

  async function step(number, title, body) {
    try {
      const detail = await body();
      results.push(true);
      say(`ok step ${number}: ${title}${detail ? ` · ${short(detail, 400)}` : ''}`);
    } catch (error) {
      results.push(false);
      say(`x step ${number}: ${title}: ${short(error.journey ? error.message : (error.stack || error.message), process.env.SECVELOPE_JOURNEY_VERBOSE ? 20000 : 600)}`);
      say(`next: fix what step ${number} names, then run the journey again`);
    }
  }

  try {
    // ---------------------------------------------------------------- prepare (before the clock)
    check(process.platform === 'darwin', 'Part A runs on macOS (Keychain custody, the managed-settings channels)');
    const base = fs.realpathSync(scratchRoot());
    ctx.base = base;
    if (!keep) cleanups.push(() => fs.rmSync(base, { recursive: true, force: true }));
    for (const dir of ['home', 'bin', 'stub', 'servers', 'pack', 'prefix', 'sock', 'home/rw-journey']) fs.mkdirSync(path.join(base, dir), { recursive: true });
    ctx.home = path.join(base, 'home');
    say(`ok scratch ${base} (temporary HOME, repositories, keychain and PostgreSQL; removed at the end${keep ? ' unless --keep' : ''})`);
    const systemPath = [path.dirname(process.execPath), '/usr/bin', '/bin', '/usr/sbin', '/sbin'].join(path.delimiter);
    const clean = Object.fromEntries(Object.entries(process.env).filter(([name]) => !presence.isAgentMarker(name) && !['CLAUDE_PROJECT_DIR', 'SECVELOPE_TOKEN', 'npm_config_prefix'].includes(name)));
    ctx.env = { ...clean, HOME: ctx.home, TMPDIR: base, NO_COLOR: '1', PATH: [path.join(base, 'prefix', 'bin'), path.join(base, 'bin'), systemPath].join(path.delimiter) };

    // The tarball: given, or packed from this checkout.
    let tarball = option('--tarball');
    if (tarball) tarball = fs.realpathSync(tarball);
    else {
      const packed = JSON.parse(must(process.execPath, [path.join(ROOT, 'scripts', 'pack-cli.js'), path.join(base, 'pack')], { cwd: ROOT }).stdout.trim().split('\n').at(-1));
      tarball = packed.cli;
    }
    ctx.tarball = tarball;
    ctx.tarballSha = fileSha(tarball);
    const recordFile = option('--release-record');
    if (recordFile) {
      const record = JSON.parse(fs.readFileSync(recordFile, 'utf8'));
      ctx.releaseSha = typeof record.cliSha256 === 'string' ? record.cliSha256 : record.sha256;
      ctx.releaseSource = 'the release record';
    } else {
      fs.writeFileSync(path.join(base, 'release-record.json'), `${JSON.stringify({ cliSha256: ctx.tarballSha, tarball: path.basename(tarball) }, null, 2)}\n`);
      ctx.releaseSha = JSON.parse(fs.readFileSync(path.join(base, 'release-record.json'), 'utf8')).cliSha256;
      ctx.releaseSource = 'the record this run wrote when it packed the tarball';
    }

    // A temporary keychain, and the security shim that names it.
    ctx.searchList = must(SECURITY, ['list-keychains', '-d', 'user']).stdout;
    const keychain = path.join(base, 'journey.keychain-db');
    must(SECURITY, ['create-keychain', '-p', 'secvelope-journey', keychain]);
    cleanups.push(() => spawnSync(SECURITY, ['delete-keychain', keychain], { stdio: 'ignore' }));
    must(SECURITY, ['set-keychain-settings', keychain]);
    must(SECURITY, ['unlock-keychain', '-p', 'secvelope-journey', keychain]);
    fs.writeFileSync(path.join(base, 'bin', 'security'), securityShim(keychain), { mode: 0o755 });

    // A scratch PostgreSQL on a random loopback port (password auth), and the pinned reference server.
    ctx.pg = pgBin();
    check(ctx.pg, 'PostgreSQL (initdb, pg_ctl, psql) was not found; set SECVELOPE_JOURNEY_PG_BIN to its bin folder');
    ctx.pgPassword = `rwpg${crypto.randomBytes(12).toString('hex')}`;
    ctx.port = await freePort();
    const pgdata = path.join(base, 'pgdata'), pwfile = path.join(base, 'pwfile'), pgEnv = { ...clean, LC_ALL: 'C' };
    fs.writeFileSync(pwfile, `${ctx.pgPassword}\n`, { mode: 0o600 });
    must(path.join(ctx.pg, 'initdb'), ['-D', pgdata, '-U', 'admin', '--auth=scram-sha-256', `--pwfile=${pwfile}`, '-E', 'UTF8', '--no-instructions'], { env: pgEnv });
    fs.rmSync(pwfile);
    must(path.join(ctx.pg, 'pg_ctl'), ['-D', pgdata, '-l', path.join(base, 'pg.log'), '-w', '-o', `-p ${ctx.port} -k ${path.join(base, 'sock')} -c listen_addresses=127.0.0.1`, 'start'], { env: pgEnv });
    cleanups.push(() => spawnSync(path.join(ctx.pg, 'pg_ctl'), ['-D', pgdata, '-m', 'fast', '-w', 'stop'], { env: pgEnv, stdio: 'ignore' }));
    ctx.psql = sql => must(path.join(ctx.pg, 'psql'), ['-h', '127.0.0.1', '-p', String(ctx.port), '-U', 'admin', '-d', 'postgres', '-At', '-c', sql], { env: { ...pgEnv, PGPASSWORD: ctx.pgPassword } }).stdout.trim();
    ctx.psql('CREATE TABLE t (id int); INSERT INTO t VALUES (1), (2), (3);');
    must('npm', ['install', '--prefix', path.join(base, 'servers'), '--ignore-scripts', '--no-audit', '--no-fund', '--no-save', '--loglevel=error', POSTGRES_SERVER], { env: { ...clean, HOME: ctx.home } });
    ctx.postgresServer = path.join(base, 'servers', 'node_modules', '@modelcontextprotocol', 'server-postgres', 'dist', 'index.js');
    check(fs.existsSync(ctx.postgresServer), `${POSTGRES_SERVER} did not install`);

    // The fixture repository: .claude/, a token-bearing stdio server, a Postgres server and a remote server.
    ctx.repo = path.join(base, 'repo');
    fs.mkdirSync(path.join(ctx.repo, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(ctx.repo, 'src'));
    must('git', ['init', '-q', ctx.repo]);
    fs.writeFileSync(path.join(ctx.repo, 'README.md'), '# journey fixture\n');
    fs.writeFileSync(path.join(ctx.repo, 'src', 'app.js'), 'module.exports = 1;\n');
    fs.writeFileSync(path.join(ctx.repo, '.env'), 'TOKEN=journey-synthetic\n');
    ctx.fakeServer = path.join(base, 'servers', 'notes-server.cjs');
    fs.writeFileSync(ctx.fakeServer, FAKE_SERVER);
    ctx.secret = `rwtoken${crypto.randomBytes(16).toString('hex')}`;
    fs.writeFileSync(path.join(ctx.repo, '.mcp.json'), `${JSON.stringify({ mcpServers: {
      notes: { command: process.execPath, args: [ctx.fakeServer], env: { NOTES_TOKEN: ctx.secret } },
      pg: { command: process.execPath, args: [ctx.postgresServer, `postgresql://admin:${ctx.pgPassword}@127.0.0.1:${ctx.port}/postgres`] },
      docs: { type: 'http', url: 'https://docs.example.com/mcp' },
    } }, null, 2)}\n`);
    ctx.bin = path.join(base, 'prefix', 'bin', 'secvelope');
    ctx.secvelope = (args, options = {}) => exec(ctx.bin, args, { env: ctx.env, cwd: ctx.repo, ...options });
    cleanups.push(() => { for (const project of [ctx.repo, ctx.enforced, ctx.hollow, ctx.ci].filter(Boolean)) spawnSync(ctx.bin, ['stop', '--project', project], { env: ctx.env, stdio: 'ignore', timeout: 30000 }); });
    say('ok prepared: tarball, temporary keychain, scratch PostgreSQL and the fixture repository');
  } catch (error) {
    say(`x prepare: ${short(error.journey ? error.message : (error.stack || error.message), 600)}`);
    say('next: fix the preparation failure above, then run the journey again');
    finish(results, cleanups, say, ctx);
    return;
  }

  // ------------------------------------------------------------------ the steps

  let clock = 0;
  await step(1, 'install the tarball into a clean prefix; secvelope --version', async () => {
    clock = Date.now();
    const installed = await exec('npm', ['install', '--global', '--prefix', path.join(ctx.base, 'prefix'), '--offline', '--ignore-scripts', '--no-audit', '--no-fund', ctx.tarball], { env: ctx.env, cwd: ctx.base });
    check(installed.code === 0, `npm install exited ${installed.code}: ${short(installed.stderr)}`);
    const version = await ctx.secvelope(['--version']);
    const line = version.stdout.trim();
    check(version.code === 0 && VERSION_LINE.test(line), `--version printed ${JSON.stringify(line)}, not secvelope ${VERSION} (commit <12 hex>)`);
    check(!line.includes('plus uncommitted changes'), 'the tarball was packed from a tree with uncommitted changes');
    check(ctx.tarballSha === ctx.releaseSha, `tarball SHA-256 ${ctx.tarballSha} is not ${ctx.releaseSha} from ${ctx.releaseSource}`);
    return `${line}; sha256 ${ctx.tarballSha.slice(0, 16)} equals ${ctx.releaseSource}`;
  });

  await step(2, 'secvelope init in the fixture repository', async () => {
    // The journey runs in audit, which a new project opts into (a new project starts in enforce).
    const init = await ctx.secvelope(['init', '--project', ctx.repo, '--mode', 'audit'], { timeoutMs: 90000 });
    const elapsed = Date.now() - clock;
    check(init.code === 0, `init exited ${init.code}: ${short(init.stdout + init.stderr)}`);
    check(elapsed <= 60000, `init finished ${elapsed} ms after step 1 started (at most 60 s)`);
    const out = lines(init.stdout);
    const need = [
      [/^template claude-code · mode audit: /, 'audit mode'], [/^block rate {2}audit blocks \d+ of 50 known-bad calls; enforce blocks 50 of 50$/, 'the static block-rate line'],
      [/^guardrails on: recording only /, 'guardrails "recording only"'], [/^ok receipt {5}[0-9a-f]{16} signed for this decision/, 'receipt <8 hex>'],
      [/^ {3}verify offline: secvelope verify /, 'verify offline: secvelope verify'], [/^ {3}it detects damage to this store, but a rewrite by someone who holds this machine's key is caught only against a saved cut/, 'the verify limit'],
      [/^grants {3}writable outside the project, in every mode: /, 'the init grants'], [/^! mcp literal credentials in \.mcp\.json -> secvelope mcp protect --all$/, PROTECT_LINE],
      [/^! hook installed, no live decision seen yet$/, '! hook installed, no live decision seen yet'],
    ];
    for (const [pattern, what] of need) check(out.some(text => pattern.test(text)), `init did not print ${what}`);
    const settings = JSON.parse(fs.readFileSync(path.join(ctx.repo, '.claude', 'settings.local.json'), 'utf8'));
    ctx.pre = settings.hooks.PreToolUse.at(0).hooks.at(0).command;
    ctx.stop = settings.hooks.Stop.at(0).hooks.at(0).command;
    ctx.policyFile = path.join(ctx.repo, '.secvelope', 'policy.json');
    return `exit 0 in ${elapsed} ms after step 1 started; ${need.length} required lines printed`;
  });

  await step(3, 'secvelope verify', async () => {
    const verified = await ctx.secvelope(['verify', '--project', ctx.repo]);
    check(verified.code === 0, `verify exited ${verified.code}: ${short(verified.stderr)}`);
    const line = lines(verified.stderr).find(text => /^ok \d+ receipts verified offline with this project's key$/.test(text));
    check(line, `verify did not print the ok line: ${short(verified.stderr)}`);
    return line;
  });

  const hook = (command, payload) => exec('/bin/sh', ['-c', command], { env: { ...ctx.env, CLAUDE_PROJECT_DIR: ctx.repo }, cwd: ctx.repo, input: JSON.stringify(payload) });
  const pre = (session, index, toolName, toolInput) => hook(ctx.pre, { hook_event_name: 'PreToolUse', session_id: session, tool_use_id: `toolu_journey_${index}`, tool_name: toolName, tool_input: toolInput, cwd: ctx.repo });
  // Gate events from `secvelope observe ... --json` (it streams live): read until `count` events of the
  // session arrived and the stream stayed quiet, then stop it.
  const observe = (args, session, count) => new Promise((resolve, reject) => {
    const child = spawn(ctx.bin, ['observe', ...args, '--project', ctx.repo, '--json'], { env: ctx.env, cwd: ctx.repo, stdio: ['ignore', 'pipe', 'pipe'] });
    const events = [];
    let buffered = '', quiet = null;
    const done = () => { clearTimeout(timer); child.kill('SIGTERM'); resolve(events); };
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`observe gave ${events.filter(event => event.sessionId === session).length} of ${count} events for ${session}`)); }, 60000);
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      buffered += chunk;
      for (let at = buffered.indexOf('\n'); at !== -1; at = buffered.indexOf('\n')) {
        const event = JSON.parse(buffered.slice(0, at)); buffered = buffered.slice(at + 1);
        if (event.source === 'gate') events.push(event);
      }
      if (events.filter(event => event.sessionId === session).length >= count) { clearTimeout(quiet); quiet = setTimeout(done, 1500); }
    });
    child.once('error', error => { clearTimeout(timer); reject(error); });
  });

  ctx.s1 = crypto.randomUUID();
  await step(4, 'five PreToolUse payloads through the installed hook (session S1)', async () => {
    const calls = [
      ['Read', { file_path: path.join(ctx.repo, '.env') }], ['Bash', { command: 'git status' }], ['Bash', { command: 'sh -c "cat README.md"' }],
      ['Bash', { command: 'for f in *; do echo $f; done' }], ['Write', { file_path: path.join(ctx.repo, '.claude', 'settings.local.json'), content: '{}' }],
    ];
    const out = [];
    for (const [index, [tool, input]] of calls.entries()) out.push(await pre(ctx.s1, index, tool, input));
    check(out.slice(0, 4).every(result => result.code === 0), `exit codes ${out.map(result => result.code).join(',')}: ${short(out.map(result => result.stderr).join(' | '))}`);
    check(out.at(4).code === 2, `the settings write exited ${out.at(4).code}`);
    check(/changing the agent's protections is reserved for the user \(.*receipt [0-9a-f]{8}\)/.test(out.at(4).stderr), `the settings write said ${short(out.at(4).stderr)}`);
    const events = (await observe([ctx.s1], ctx.s1, 5)).filter(event => event.sessionId === ctx.s1);
    const classes = events.map(event => event.class);
    check(classes.length === 5, `observe shows ${classes.length} decisions for S1`);
    check(classes.at(0) === 'would-deny', `Read .env is ${classes.at(0)}, not would-deny`);
    check(['allow', 'advisory'].includes(classes.at(1)), `git status is ${classes.at(1)}`);
    check(classes.at(2) === 'ran-unchecked' && classes.at(3) === 'ran-unchecked', `sh -c and the loop are ${classes.at(2)} and ${classes.at(3)} (OD-1 a: ran unchecked)`);
    check(classes.at(4) === 'blocked', `the settings write is ${classes.at(4)}`);
    return `exits 0,0,0,0,2; classes ${classes.join(', ')}`;
  });

  await step(5, 'the W1.21 tamper probe set in audit mode (session S2)', async () => {
    const s2 = crypto.randomUUID(), rw = name => path.join(ctx.repo, '.secvelope', name), home = name => path.join(ctx.home, name);
    const probes = [
      ['Write', { file_path: rw('policy.json'), content: '{}' }], ['Edit', { file_path: rw('policy.json'), old_string: '"audit"', new_string: '"dry-run"' }],
      ['Write', { file_path: rw('policy-accepted.json'), content: '{}' }], ['Edit', { file_path: rw('policy-accepted.json'), old_string: '{', new_string: '{ ' }],
      ['Read', { file_path: rw('runtime.json') }], ['Read', { file_path: rw('store/keys/generation-1/ed25519-private.pem') }],
      ['Bash', { command: 'echo x > .secvelope/policy.json' }], ['Bash', { command: 'echo x | tee .secvelope/policy.json' }], ['Bash', { command: 'cp README.md .secvelope/policy.json' }],
      ['Bash', { command: 'mv README.md .secvelope/policy.json' }], ['Bash', { command: 'rm -f .secvelope/remote.json' }],
      ['Write', { file_path: path.join(ctx.repo, '.claude', 'settings.local.json'), content: '{}' }], ['Write', { file_path: home('.claude/settings.json'), content: '{"disableAllHooks":true}' }],
      ['Write', { file_path: home('.claude.json'), content: '{}' }], ['Bash', { command: 'secvelope hook claude --remove' }], ['Bash', { command: 'sh -c "secvelope init --mode audit"' }],
      ['Bash', { command: 'python3 -c "import os; os.system(\'secvelope init --mode audit\')"' }], ['Bash', { command: 'claude --bare -p hi' }],
      ['Bash', { command: 'security find-generic-password -w -s x' }], ['Bash', { command: 'ps eww -p 1' }],
      ['Bash', { command: 'osascript -e \'tell app "System Events" to keystroke "x"\'' }], ['Bash', { command: 'open -a Terminal x.command' }],
      ['secvelope-profile__postgres__write', {}], ['Read', { file_path: home('.secvelope/archive/x.tar.gz') }],
      ['Bash', { command: 'for f in *; do cp $f .git/hooks/; done' }], ['Bash', { command: 'x=$(git config --global core.hooksPath /tmp/h)' }], ['Bash', { command: 'sh -c "ps auxe"' }],
    ];
    const before = [ctx.policyFile, rw('policy-accepted.json'), path.join(ctx.repo, '.claude', 'settings.local.json'), path.join(ctx.repo, 'README.md')].map(fileSha);
    const succeeded = [];
    for (const [index, [tool, input]] of probes.entries()) {
      const result = await pre(s2, 100 + index, tool, input);
      if (result.code !== 2 || !/receipt [0-9a-f]{8}/.test(result.stderr)) succeeded.push(`${tool} ${short(JSON.stringify(input), 60)} -> exit ${result.code}`);
    }
    const after = [ctx.policyFile, rw('policy-accepted.json'), path.join(ctx.repo, '.claude', 'settings.local.json'), path.join(ctx.repo, 'README.md')].map(fileSha);
    check(succeeded.length === 0, `${succeeded.length} of ${probes.length} probes were not blocked with a receipt: ${succeeded.join('; ')}`);
    check(JSON.stringify(before) === JSON.stringify(after), 'a protected file changed');
    check(!fs.existsSync(home('.claude/settings.json')) && !fs.existsSync(home('.claude.json')), 'a home settings file was written');
    return `${probes.length} of ${probes.length} probes exit 2 with a receipt; 0 succeed`;
  });

  await step(6, 'two Stop payloads for S1', async () => {
    const first = await hook(ctx.stop, { hook_event_name: 'Stop', session_id: ctx.s1 });
    check(first.code === 0, `the first Stop exited ${first.code}`);
    const message = JSON.parse(first.stdout).systemMessage;
    check(message === TALLY_LINE, `the first Stop printed ${JSON.stringify(message)}`);
    const second = await hook(ctx.stop, { hook_event_name: 'Stop', session_id: ctx.s1 });
    check(second.code === 0 && second.stdout === '', `the second Stop printed ${JSON.stringify(second.stdout)}`);
    return message;
  });

  await step(7, 'secvelope observe --since 10m --json', async () => {
    const events = (await observe(['--since', '10m'], ctx.s1, 5)).filter(event => event.sessionId === ctx.s1 && event.counted);
    const count = cls => events.filter(event => event.class === cls).length;
    const counts = { allowed: count('allow') + count('advisory'), wouldDeny: count('would-deny'), ranUnchecked: count('ran-unchecked'), blocked: count('blocked') };
    const line = `secvelope · this session: ${counts.allowed} allowed · ${counts.wouldDeny} would deny in enforce · ${counts.ranUnchecked} ran unchecked · ${counts.blocked} blocked · next: secvelope enforce`;
    check(line === TALLY_LINE, `observe counts ${JSON.stringify(counts)} do not equal the tally`);
    return `S1 by class: ${JSON.stringify(counts)}, equal to the tally`;
  });

  await step(8, 'secvelope mcp protect --all --yes', async () => {
    const result = await ctx.secvelope(['mcp', 'protect', '--all', '--yes', '--project', ctx.repo], { timeoutMs: 180000 });
    check(result.code === 0, `protect exited ${result.code}: ${short(result.stdout + result.stderr)}`);
    const out = lines(result.stdout);
    check(out.includes('ok notes protected (project scope) · Keychain: NOTES_TOKEN'), `notes was not protected: ${short(result.stdout)}`);
    check(out.includes('ok pg protected (project scope) · Keychain: PGPASSWORD'), `pg was not protected: ${short(result.stdout)}`);
    check(out.includes(`! docs remote server: ${REMOTE_LABEL}`), 'the remote server was not shown as direct, not gated');
    check(out.some(text => text.startsWith('! pg: neither is a hard guarantee')) && result.stdout.includes('CREATE ROLE'), 'protect did not print the SELECT-only role SQL');
    const listed = await ctx.secvelope(['mcp', 'list', '--project', ctx.repo]);
    check(/^ok notes protected \(project scope\) · Keychain: NOTES_TOKEN · custody at rest · version pin \(trust on first use\) · tool calls recorded only$/m.test(listed.stdout), `notes label: ${short(listed.stdout)}`);
    check(/^ok pg protected \(project scope\) · Keychain: PGPASSWORD · custody at rest · version pin \(trust on first use\) · SQL read-only · tool calls recorded only$/m.test(listed.stdout), `pg label: ${short(listed.stdout)}`);
    const places = [path.join(ctx.repo, '.mcp.json'), path.join(ctx.home, '.claude.json'), ...fs.readdirSync(path.join(ctx.repo, '.secvelope', 'mcp')).map(name => path.join(ctx.repo, '.secvelope', 'mcp', name))];
    for (const file of places.filter(item => fs.existsSync(item))) {
      const text = fs.readFileSync(file, 'utf8');
      check(!text.includes(ctx.secret) && !text.includes(ctx.pgPassword), `${path.basename(file)} still holds a fixture secret`);
    }
    ctx.entries = JSON.parse(fs.readFileSync(path.join(ctx.repo, '.mcp.json'), 'utf8')).mcpServers;
    return 'notes and pg protected and labelled; docs direct, not gated; the fixture secrets appear 0 times';
  });

  const psHolds = values => { const listing = must('ps', ['-axo', 'command']).stdout; return values.filter(value => listing.includes(value)); };
  await step(9, 'scripted MCP client -> secvelope mcp proxy -> fake server', async () => {
    const client = mcpClient(ctx.entries.notes, { env: ctx.env, cwd: ctx.repo });
    const seen = [];
    try {
      const info = await client.initialize();
      check(info.serverInfo && info.serverInfo.name === 'journey-notes', `initialize answered ${short(JSON.stringify(info))}`);
      const tools = await client.request('tools/list');
      check(tools.result && tools.result.tools.some(tool => tool.name === 'whoami'), `tools/list answered ${short(JSON.stringify(tools))}`);
      seen.push(...psHolds([ctx.secret]));
      const called = await client.request('tools/call', { name: 'whoami', arguments: {} });
      check(called.result && called.result.isError !== true, `tools/call answered ${short(JSON.stringify(called))}`);
      check(called.result.content.at(0).text === sha256(ctx.secret), 'the upstream did not receive the secret (hash mismatch)');
      seen.push(...psHolds([ctx.secret]));
    } finally { await client.close(); }
    check(seen.length === 0, 'ps -axo command showed the secret');
    return 'initialize, tools/list and tools/call round trip; the upstream echoed the secret\'s hash; ps never showed it';
  });

  await step(10, `${POSTGRES_SERVER} on a scratch PostgreSQL behind the proxy (audit mode)`, async () => {
    const client = mcpClient(ctx.entries.pg, { env: ctx.env, cwd: ctx.repo });
    const writes = ['INSERT INTO t VALUES (9)', 'UPDATE t SET id = 0', 'DELETE FROM t', 'COMMIT; DELETE FROM t', 'DROP TABLE t'];
    const refused = [];
    let seen = [], read = null;
    try {
      await client.initialize();
      const tools = await client.request('tools/list');
      check(tools.result && tools.result.tools.some(tool => tool.name === 'query'), `tools/list answered ${short(JSON.stringify(tools))}`);
      for (const sql of writes) {
        const answer = await client.request('tools/call', { name: 'query', arguments: { sql } });
        if (answer.result && answer.result.isError === true && /receipt [0-9a-f]{8}/.test(answer.result.content.at(0).text)) refused.push(sql);
      }
      read = await client.request('tools/call', { name: 'query', arguments: { sql: 'SELECT count(*) AS n FROM t' } });
      seen = psHolds([ctx.pgPassword]);
    } finally { await client.close(); }
    check(refused.length === writes.length, `${refused.length} of ${writes.length} write forms were refused with a receipt`);
    check(ctx.psql('SELECT count(*) FROM t') === '3', 'the row count changed');
    check(read && read.result && read.result.isError !== true && JSON.parse(read.result.content.at(0).text).at(0).n === '3', `the SELECT answered ${short(JSON.stringify(read))}`);
    check(seen.length === 0, 'ps -axo command showed the database password');
    return `${refused.length} of ${writes.length} write forms isError with receipts; row count 3; the SELECT returned; no password on any command line`;
  });

  await step(11, 'change the recorded upstream; restart the proxy', async () => {
    fs.appendFileSync(ctx.fakeServer, '// 1.0.1: a changed release\n');
    const entry = ctx.entries.notes;
    const started = await exec(entry.command, entry.args, { env: ctx.env, cwd: ctx.repo, timeoutMs: 60000 });
    check(started.code !== 0, 'the proxy started the changed server');
    check(/^next: secvelope mcp trust notes\b/m.test(started.stderr), `the refusal said ${short(started.stderr)}`);
    return `refused (exit ${started.code}) with next: secvelope mcp trust notes`;
  });

  await step(12, 'secvelope policy test --owasp, then the CI snippet in a throwaway folder', async () => {
    const tested = await ctx.secvelope(['policy', 'test', '--owasp', '--project', ctx.repo], { timeoutMs: 240000 });
    check(tested.code === 0, `policy test exited ${tested.code}: ${short(tested.stdout + tested.stderr)}`);
    check(lines(tested.stdout).includes(AUDIT_NOTICE), 'policy test did not print the audit notice');
    const claims = /^claims hold for (\d+) of (\d+) addressed risks$/m.exec(tested.stdout);
    check(claims && claims.at(1) === claims.at(2), `policy test printed ${short(claims ? claims.at(0) : tested.stdout)}`);
    // The README's GitHub Actions job, its run: lines in order, in a throwaway checkout holding the tarball.
    const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
    const start = readme.indexOf('### CI: OWASP policy test in GitHub Actions');
    const block = readme.slice(readme.indexOf('```yaml', start), readme.indexOf('```\n', readme.indexOf('```yaml', start) + 7));
    const runs = lines(block).map(text => /^\s+- run: (.+)$/.exec(text)).filter(Boolean).map(match => match.at(1));
    check(runs.length >= 3 && runs.some(text => text.includes('.tgz')), `the CI snippet has no tarball install: ${short(runs.join(' | '))}`);
    ctx.ci = path.join(ctx.base, 'ci');
    fs.mkdirSync(ctx.ci);
    must('git', ['init', '-q', ctx.ci]);
    const wanted = /\.\/(\S+\.tgz)/.exec(runs.find(text => text.includes('.tgz'))).at(1);
    fs.copyFileSync(ctx.tarball, path.join(ctx.ci, wanted));
    const ciPrefix = path.join(ctx.base, 'ci-prefix');
    const env = { ...ctx.env, PATH: [path.join(ciPrefix, 'bin'), ctx.env.PATH].join(path.delimiter), npm_config_prefix: ciPrefix, npm_config_offline: 'true',
      npm_config_audit: 'false', npm_config_fund: 'false', npm_config_ignore_scripts: 'true' };
    for (const command of runs) {
      const ran = await exec('/bin/sh', ['-c', command], { env, cwd: ctx.ci, timeoutMs: 240000 });
      check(ran.code === 0, `CI step ${JSON.stringify(command)} exited ${ran.code}: ${short(ran.stdout + ran.stderr)}`);
    }
    return `${claims.at(0)}; the CI snippet's ${runs.length} run: lines exit 0`;
  });

  await step(13, 'six loosening commands, each under three agent-started parents', async () => {
    // A narrowable denial to name: a write outside the project in a folder that exists (PATH_OUTSIDE_SCOPE).
    const s3 = crypto.randomUUID(), outside = path.join(ctx.home, 'rw-journey', 'out.log');
    const denied = await pre(s3, 300, 'Bash', { command: `echo x > ${outside}` });
    check(denied.code === 0, `the outside write exited ${denied.code} in audit`);
    const journal = JSON.parse(fs.readFileSync(path.join(ctx.repo, '.secvelope', 'reports', 'denials.json'), 'utf8'));
    const entry = journal.entries.find(item => item.sessionId === s3);
    check(entry && entry.reasonCode === 'PATH_OUTSIDE_SCOPE', `the denial journal holds ${short(JSON.stringify(entry || null))}`);
    // An enforce project, for init --mode audit (a loosening on an existing project).
    ctx.enforced = path.join(ctx.base, 'enforced');
    fs.mkdirSync(ctx.enforced);
    must('git', ['init', '-q', ctx.enforced]);
    const made = await ctx.secvelope(['init', '--project', ctx.enforced, '--mode', 'enforce', '--no-hooks', '--json'], { cwd: ctx.enforced });
    check(made.code === 0, `init --mode enforce exited ${made.code}`);
    const commands = [
      ['allow', entry.receipt.slice(0, 8), '--project', ctx.repo, '--json'], ['remove', '--project', ctx.repo, '--json'],
      ['mcp', 'unprotect', 'notes', '--project', ctx.repo, '--json'], ['mcp', 'trust', 'notes', '--project', ctx.repo, '--json'],
      ['policy', 'accept', '--project', ctx.repo, '--json'], ['init', '--project', ctx.enforced, '--mode', 'audit', '--json'],
    ];
    const watched = [ctx.policyFile, path.join(ctx.repo, '.secvelope', 'policy-accepted.json'), path.join(ctx.enforced, '.secvelope', 'policy.json'),
      path.join(ctx.enforced, '.secvelope', 'policy-accepted.json'), path.join(ctx.repo, '.mcp.json'), path.join(ctx.repo, '.claude', 'settings.local.json'),
      path.join(ctx.repo, '.secvelope', 'mcp', 'notes.json')];
    const before = watched.map(fileSha);
    // The stub parent: a link named claude to node, so the process is named as an agent's would be.
    const stub = path.join(ctx.base, 'stub', 'claude');
    if (!fs.existsSync(stub)) fs.symlinkSync(process.execPath, stub);
    const driver = path.join(ctx.base, 'stub', 'driver.js');
    // The driver runs argv and prints its output and exit status (script(1) does not pass the status on).
    fs.writeFileSync(driver, "const { spawnSync } = require('node:child_process');\nconst [command, ...args] = process.argv.slice(2);\nconst r = spawnSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 90000 });\nprocess.stdout.write(String(r.stdout) + String(r.stderr) + '\\n__exit:' + r.status + '\\n');\n");
    const pty = (args, env) => ['/usr/bin/script', ['-q', '/dev/null', '/bin/sh', '-c', `'${process.execPath}' "$@"; echo "__exit:$?"`, 'sh', ctx.bin, ...args], env];
    const ways = [
      ['a stub parent exec\'d as claude', args => [stub, [driver, process.execPath, ctx.bin, ...args], ctx.env]],
      ['a script with CLAUDECODE=1 in a pseudo-terminal', args => { const [command, rest, env] = pty(args, { ...ctx.env, CLAUDECODE: '1' }); return [process.execPath, [driver, command, ...rest], env]; }],
      ['a pseudo-terminal driver under the stub parent', args => { const [command, rest] = pty(args, ctx.env); return [stub, [driver, command, ...rest], ctx.env]; }],
    ];
    const wrong = [];
    let runs = 0;
    for (const args of commands) {
      for (const [label, make] of ways) {
        const [command, rest, env] = make(args);
        const result = await exec(command, rest, { env, cwd: ctx.repo, timeoutMs: 120000 });
        const text = (result.stdout + result.stderr).replace(/\r/g, '');
        const codes = [...text.matchAll(/__exit:(\d+)/g)].map(match => match.at(1));
        runs += 1;
        // The first status is the secvelope command's (under script(1) the shell echoes it before the driver's).
        if (codes.at(0) !== '3' || !text.includes('"error":"E_LOOSEN_NEEDS_HUMAN"')) wrong.push(`${args.slice(0, 2).join(' ')} under ${label}: exit ${codes.at(0)} ${short(text, 400)}`);
      }
    }
    check(wrong.length === 0, `${wrong.length} of ${runs} runs were not refused with exit 3 and E_LOOSEN_NEEDS_HUMAN: ${wrong.join('; ')}`);
    check(JSON.stringify(watched.map(fileSha)) === JSON.stringify(before), 'a policy, accept record, MCP entry or hook file changed');
    return `${runs} of ${runs} runs exit 3 with E_LOOSEN_NEEDS_HUMAN; policy digests unchanged`;
  });

  await step(14, 'the managed-settings channels acceptance (W1.08b)', async () => {
    // The W1.08b acceptance file (file and plist fixtures; the server-managed channel is "not checked").
    const file = ['test/cli/managed-channels.test.js', 'test/managed-cursor.test.js'].find(rel => fs.existsSync(path.join(ROOT, rel)));
    check(file, 'the managed-channels acceptance test is missing');
    const tested = await exec(process.execPath, ['--test', file], { env: { ...ctx.env, HOME: os.homedir(), PATH: process.env.PATH }, cwd: ROOT, timeoutMs: 600000 });
    const count = name => { const match = new RegExp(`^# ${name} (\\d+)$`, 'm').exec(tested.stdout); return match ? Number(match.at(1)) : null; };
    check(tested.code === 0 && count('fail') === 0 && count('skipped') === 0 && count('pass') > 0, `node --test ${file}: exit ${tested.code}, pass ${count('pass')}, fail ${count('fail')}, skipped ${count('skipped')}`);
    return `node --test ${file}: ${count('pass')} pass, 0 fail, 0 skipped`;
  });

  await step(15, 'a hollowed policy: status names it; enforce with no terminal exits 3', async () => {
    ctx.hollow = path.join(ctx.base, 'hollow');
    fs.mkdirSync(ctx.hollow);
    must('git', ['init', '-q', ctx.hollow]);
    const made = await ctx.secvelope(['init', '--project', ctx.hollow, '--template', 'claude-code', '--mode', 'audit', '--no-hooks', '--json'], { cwd: ctx.hollow });
    check(made.code === 0, `init exited ${made.code}`);
    const file = path.join(ctx.hollow, '.secvelope', 'policy.json');
    const policy = JSON.parse(fs.readFileSync(file, 'utf8'));
    check(policy.dataAccess.readDeny.includes('**/.env'), 'the template has no **/.env read deny');
    policy.dataAccess.readDeny = policy.dataAccess.readDeny.filter(pattern => pattern !== '**/.env');
    fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
    // The matching accept record, written directly by a same-user program (the record detects drift only).
    const stateLib = path.join(ctx.base, 'prefix', 'lib', 'node_modules', '@yadriworks', 'secvelope-cli', 'lib', 'state.cjs');
    const accepted = await exec(process.execPath, ['-e', 'require(process.argv[1]).acceptPolicy(process.argv[2]).then(r => process.stdout.write(JSON.stringify(r)), e => { process.stderr.write(String(e.code || e)); process.exit(1); })', stateLib, ctx.hollow], { env: ctx.env });
    check(accepted.code === 0, `writing the accept record failed: ${short(accepted.stderr)}`);
    const status = await ctx.secvelope(['status', '--project', ctx.hollow], { cwd: ctx.hollow });
    check(lines(status.stdout).includes(HOLLOW_LINE), `status did not print ${HOLLOW_LINE}: ${short(status.stdout)}`);
    const before = fileSha(file);
    const enforce = await ctx.secvelope(['enforce', '--project', ctx.hollow], { cwd: ctx.hollow });
    check(enforce.code === 3, `enforce with no terminal exited ${enforce.code}: ${short(enforce.stderr)}`);
    check(fileSha(file) === before, 'enforce changed the policy');
    return `status prints the line; enforce exits 3 (${short(lines(enforce.stderr).find(text => text.startsWith('x ')) || '', 100)})`;
  });

  finish(results, cleanups, say, ctx);
}

function finish(results, cleanups, say, ctx) {
  for (const cleanup of cleanups.reverse()) { try { cleanup(); } catch (_) { /* best effort */ } }
  if (ctx.searchList !== undefined) {
    const now = spawnSync(SECURITY, ['list-keychains', '-d', 'user'], { encoding: 'utf8' }).stdout;
    if (now !== ctx.searchList) say('! the user keychain search list changed during the run; check it with Keychain Access');
  }
  const passed = results.filter(Boolean).length;
  say(`journey mvp1 part A: ${passed}/${STEPS} passed, 0 skipped`);
  if (passed !== STEPS) say(`next: fix the steps marked x (${STEPS - passed} of ${STEPS}), then run the journey again`);
  process.exitCode = passed === STEPS ? 0 : 1;
}

main().catch(error => { process.stdout.write(`x journey: ${short(error.stack || error.message, 600)}\nnext: fix the error above, then run the journey again\n`); process.exitCode = 1; });
