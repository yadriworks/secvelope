// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// W2.14 acceptance, the end-to-end canary: no byte of a tool argument reaches the control plane.
//
// A unique canary string goes in every argument of Bash, Read, Write, Edit, WebFetch and mcp__* calls,
// inside user-authored policy patterns (a read deny, a write deny, a command deny, a URL deny and a URL
// allow the person adds to .secvelope/policy.json and accepts) and inside entries `secvelope allow` adds
// (an allow-list entry for a URL and a W1.24 exact-match exception under a user's wildcard deny). Numeric
// arguments carry numeric canaries. The calls go through the real gate: the PreToolUse hook command
// `secvelope init` wrote, fed the payloads Claude Code sends, and the stdio MCP gateway (lib/mcp-proxy.cjs)
// in front of a fake MCP server, both deciding through the project's own service. The real uploader
// (`secvelope sync`, and the detached syncs the SessionStart and Stop hooks and the service start) sends
// the decisions to a real Sentinel API on loopback.
//
// The API is the Sentinel checkout named by SECVELOPE_SENTINEL_DIR (engine/api/server.js with its
// dependencies installed), run as a plain Node process with a clean environment (no SOE_MODE): local
// storage in a temporary folder, a test agent key, test JWT and hash-chain secrets, bound to 127.0.0.1;
// no containers. It runs twice on the same store. The first run has a test clock three days behind
// (a preload written to the temporary folder, which moves Date only), so its day file is old enough for
// the second run, started with the real clock and the API's own retention (SOE_AUDIT_RETENTION_ENFORCE=1,
// 2 days), to move it into archive/. The canary checks then read a real live day file and a real
// archive/ day file.
//
// Every request Secvelope sends goes through a recording proxy on 127.0.0.1 (the URL secvelope connect is
// given), which keeps the request line, headers and body and forwards them unchanged. The acceptance:
// 0 canary bytes (no canary, and no 12-character window of one) and no inputDigest field, and no
// 12-character window of a local receipt's input digest, in the request captures, in every file of the API's store (live day files
// and archive/), in what the lead reads from GET /v1/secvelope/activity, in the API's log, and in the
// project's upload queue. The checks are not vacuous: the captures, the live day file and the archive/
// day file each hold this run's deny, would-deny, refusal, rollup and lifecycle events.
//
// Without SECVELOPE_SENTINEL_DIR the test is skipped with that diagnostic. The Keychain is the fake
// security tool of test/helpers/connect-fixture.cjs; the person at a terminal is the presence stand-in
// (test/helpers/human-present.cjs). Nothing reaches any host but 127.0.0.1.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const http = require('node:http');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const { PassThrough } = require('node:stream');
const { tmp, fakeKeychain, CLI, HUMAN_PRESENT } = require('../helpers/connect-fixture.cjs');
const presence = require('../../packages/cli/lib/presence.cjs');
const state = require('../../packages/cli/lib/state.cjs');
const proxy = require('../../packages/cli/lib/mcp-proxy.cjs');
const { receipts } = require('../../packages/core/index.js');

const SENTINEL = process.env.SECVELOPE_SENTINEL_DIR || '';
const FAKE_MCP_SERVER = path.join(__dirname, '..', 'fixtures', 'mcp', 'fake-server.cjs');
const TENANT = 'canary';
const AGENT = 'canary-desk';
const LABELS = { developer: 'canary-dev', device: 'canary-device', project: 'canary-project' };
const SHIFT_MS = -3 * 86400000;
const WINDOW = 12;
// The control plane's header names, assembled so no tracked file spells the internal codename.
const HEADER_PREFIX = `X-${['S', 'O', 'E'].join('')}-`;
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

// ------------------------------------------------------------------ canaries

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';
function makeCanaries() {
  const strings = [], numbers = [];
  return {
    strings, numbers,
    s() { const value = `cnry${Array.from(crypto.randomBytes(24), byte => BASE32.charAt(byte % 32)).join('')}`; strings.push(value); return value; },
    // 11 digits starting with 8: never a millisecond timestamp of this era, never a small count.
    n() { const value = 80000000000 + crypto.randomInt(9999999999); numbers.push(value); return value; },
  };
}
// Where a canary (or any 12-character window of a string canary) occurs in a text: null when nowhere.
// The same window check finds any 12 hex characters of a receipt's input digest.
function findCanary(text, canaries) {
  for (const value of canaries.strings) {
    for (let at = 0; at + WINDOW <= value.length; at += 1) if (text.includes(value.slice(at, at + WINDOW))) return value.slice(at, at + WINDOW);
  }
  for (const value of canaries.numbers) if (text.includes(String(value))) return String(value);
  return null;
}

// ------------------------------------------------------------------ processes and HTTP

function skipReason() {
  if (!SENTINEL) return 'SECVELOPE_SENTINEL_DIR is not set: name a Sentinel checkout (engine/api/server.js, dependencies installed) to run the end-to-end canary against a loopback Sentinel API';
  return null;
}
function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { const { port } = server.address(); server.close(() => resolve(port)); });
  });
}
function request(url, { method = 'GET', headers = new Map(), body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers: Object.fromEntries(headers), timeout: 10000 }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end(body);
  });
}
function exec(command, args, { env, cwd, input = '', timeoutMs = 120000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env, cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`${path.basename(command)} ${args.slice(0, 3).join(' ')} timed out`)); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}

// A Date that runs SHIFT_MS behind for the first API run (test only; written to the temporary folder).
const CLOCK_PRELOAD = `'use strict';
const shift = Number(process.env.SECVELOPE_CANARY_CLOCK_SHIFT_MS);
if (Number.isSafeInteger(shift) && shift !== 0) {
  const RealDate = Date, realNow = RealDate.now;
  class ShiftedDate extends RealDate {
    constructor(...args) { if (args.length === 0) super(realNow() + shift); else super(...args); }
    static now() { return realNow() + shift; }
  }
  globalThis.Date = ShiftedDate;
}
`;

// The Sentinel API as a child process: the same store and port each start, a clean environment.
function sentinelApi(t, base) {
  const server = path.join(SENTINEL, 'engine', 'api', 'server.js');
  assert.ok(fs.existsSync(server), 'SECVELOPE_SENTINEL_DIR holds no engine/api/server.js, so the loopback Sentinel API cannot start');
  assert.ok(fs.existsSync(path.join(SENTINEL, 'node_modules')), 'the Sentinel checkout in SECVELOPE_SENTINEL_DIR has no node_modules; install its dependencies first');
  const home = path.join(base, 'sentinel-home'), store = path.join(base, 'sentinel-store'), preload = path.join(base, 'clock-preload.cjs');
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(preload, CLOCK_PRELOAD);
  const key = `canary-agent-${crypto.randomBytes(16).toString('hex')}`;
  const secrets = { SOE_JWT_SECRET: crypto.randomBytes(32).toString('hex'), SOE_HASH_CHAIN_SECRET: crypto.randomBytes(32).toString('hex') };
  let child = null, log = '', port = 0;
  const api = {
    key, store, secrets, log: () => log,
    url: () => `http://127.0.0.1:${port}`,
    async start({ shiftMs = 0, retention = false } = {}) {
      port = await freePort();
      const env = { PATH: process.env.PATH, HOME: home, TMPDIR: base, NODE_ENV: 'test', SOE_STORAGE: 'local', SOE_STORE_PATH: store,
        SOE_API_KEY: key, SOE_API_KEY_TENANT_ID: TENANT, SOE_BIND_HOST: '127.0.0.1', SOE_API_PORT: String(port), ...secrets,
        ...(retention ? { SOE_AUDIT_RETENTION_ENFORCE: '1', SOE_AUDIT_RETENTION_DAYS: '2' } : {}),
        ...(shiftMs ? { SECVELOPE_CANARY_CLOCK_SHIFT_MS: String(shiftMs) } : {}) };
      child = spawn(process.execPath, [...(shiftMs ? ['--require', preload] : []), server], { cwd: SENTINEL, env, stdio: ['ignore', 'pipe', 'pipe'] });
      child.stdout.on('data', data => { log += data; });
      child.stderr.on('data', data => { log += data; });
      for (let tries = 0; tries < 160; tries += 1) {
        if (child.exitCode !== null) throw new Error(`the loopback Sentinel API exited (${child.exitCode}): ${log.slice(-2000)}`);
        try { if ((await request(`${api.url()}/v1/health`)).status === 200) return; } catch { /* not listening yet */ }
        await pause(250);
      }
      throw new Error(`the loopback Sentinel API did not answer /v1/health: ${log.slice(-2000)}`);
    },
    async stop() {
      if (!child || child.exitCode !== null) return;
      const exited = new Promise(resolve => child.once('exit', resolve));
      child.kill('SIGTERM');
      const timer = setTimeout(() => child.kill('SIGKILL'), 10000);
      await exited;
      clearTimeout(timer);
    },
  };
  t.after(() => api.stop());
  return api;
}

// The recording proxy: every request is kept whole (request line, headers, body) and forwarded unchanged
// to the API's current address; the response is kept too and passed back.
async function recordingProxy(t, target) {
  const captures = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const capture = { method: req.method, url: req.url, headers: req.rawHeaders.slice(), body, status: null, response: Buffer.alloc(0) };
      captures.push(capture);
      const headers = { ...req.headers };
      delete headers.host;
      const upstream = http.request(`${target()}${req.url}`, { method: req.method, headers }, answer => {
        const back = [];
        answer.on('data', chunk => back.push(chunk));
        answer.on('end', () => {
          capture.status = answer.statusCode;
          capture.response = Buffer.concat(back);
          res.writeHead(answer.statusCode, answer.headers);
          res.end(capture.response);
        });
      });
      upstream.on('error', () => { capture.status = 502; res.writeHead(502, { 'content-type': 'application/json' }); res.end('{"error":"upstream unreachable"}'); });
      upstream.end(body);
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const raw = capture => Buffer.concat([Buffer.from(`${capture.method} ${capture.url}\n${capture.headers.join('\n')}\n\n`, 'utf8'), capture.body]);
  return { url: `http://127.0.0.1:${server.address().port}`, captures, raw };
}

// Every file under a folder, as text (the API's store: the live day files, archive/ and anything else).
function filesUnder(folder) {
  const out = [];
  const walk = dir => {
    for (const name of fs.readdirSync(dir)) {
      const file = path.join(dir, name), st = fs.lstatSync(file);
      if (st.isDirectory()) walk(file); else if (st.isFile()) out.push({ file: path.relative(folder, file), text: fs.readFileSync(file).toString('latin1') });
    }
  };
  if (fs.existsSync(folder)) walk(folder);
  return out;
}

// The input digests of the project's signed receipts (verified rows only), read once the service stopped.
async function localDigests(root) {
  const loaded = await state.loadState(root, { requirePolicy: false });
  const store = { root: loaded.storeDir, streamId: loaded.config.streamId };
  const out = [];
  for (let index = 1; ;) {
    const segment = await receipts.readSegment(store, index);
    for (const row of segment.rows) {
      const explained = receipts.explain(row.raw, { publicKeys: segment.publicKeys, expectedStreamId: store.streamId });
      if (explained && explained.valid && typeof explained.record.inputDigest === 'string') out.push(explained.record.inputDigest);
    }
    if (segment.latest) break;
    index = segment.index + 1;
  }
  return out;
}

// ------------------------------------------------------------------ the developer's project

async function developer(t, base) {
  const kc = fakeKeychain(t);
  const root = path.join(base, 'repo');
  const home = path.join(base, 'home');
  for (const dir of [home, path.join(root, '.claude'), path.join(root, 'src'), path.join(root, 'drafts')]) fs.mkdirSync(dir, { recursive: true });
  const clean = Object.fromEntries(Object.entries(process.env).filter(([name]) => !presence.isAgentMarker(name) &&
    !['CLAUDE_PROJECT_DIR', 'SECVELOPE_TOKEN', 'npm_config_prefix'].includes(name) && !name.startsWith('SOE_')));
  const env = { ...clean, ...kc.env, HOME: home, TMPDIR: base, NO_COLOR: '1', SECVELOPE_TOKEN: '' };
  assert.equal(spawnSync('git', ['init', '-q', root], { env }).status, 0, 'git init');
  fs.writeFileSync(path.join(root, 'README.md'), '# canary fixture\n');
  fs.writeFileSync(path.join(root, 'src', 'app.js'), 'module.exports = 1;\n');
  const dev = { root, home, env, kc };
  dev.secvelope = (args, options = {}) => exec(process.execPath, [...(options.human ? ['--require', HUMAN_PRESENT] : []), CLI, ...args], { env, cwd: root, ...options });
  t.after(() => exec(process.execPath, [CLI, 'stop', '--project', root, '--json'], { env, timeoutMs: 30000 }).catch(() => {}));
  const init = await dev.secvelope(['init', '--project', root, '--mode', 'enforce'], { timeoutMs: 120000 });
  assert.equal(init.code, 0, `secvelope init: ${init.stdout}${init.stderr}`);
  const settings = JSON.parse(fs.readFileSync(path.join(root, '.claude', 'settings.local.json'), 'utf8'));
  const command = event => new Map(Object.entries(settings.hooks)).get(event).at(0).hooks.at(0).command;
  const hook = (event, payload) => exec(require('../posix-shell').posixSh, ['-c', command(event)], { env: { ...env, CLAUDE_PROJECT_DIR: root }, cwd: root, input: JSON.stringify(payload) });
  let index = 0;
  dev.preTool = (session, toolName, toolInput) => { index += 1; return hook('PreToolUse', { hook_event_name: 'PreToolUse', session_id: session, tool_use_id: `toolu_canary_${index}`, tool_name: toolName, tool_input: toolInput, cwd: root }); };
  dev.sessionStart = session => hook('SessionStart', { hook_event_name: 'SessionStart', session_id: session, cwd: root, source: 'startup' });
  dev.stop = session => hook('Stop', { hook_event_name: 'Stop', session_id: session, cwd: root });
  // Uploads until nothing is pending (a detached sync started by a hook or the service may hold the lock).
  dev.sync = async () => {
    for (let tries = 0; tries < 60; tries += 1) {
      const synced = await dev.secvelope(['sync', '--project', root, '--json'], { timeoutMs: 90000 });
      const report = JSON.parse(synced.stdout);
      if (report.status === 'busy') { await pause(500); continue; }
      assert.equal(report.status, 'ok', `secvelope sync: ${synced.stdout}${synced.stderr}`);
      if (report.pending === 0) return report;
    }
    assert.fail('secvelope sync did not settle with 0 pending');
    return null;
  };
  return dev;
}
// The receipt prefix a denied hook call names on stderr.
function receiptOf(result) {
  const match = /receipt ([0-9a-f]{8})/.exec(result.stderr);
  assert.ok(match, `no receipt in: ${result.stderr}`);
  return match[1];
}

// An MCP client of the stdio gateway, in this process, in front of the fake MCP server.
function mcpGateway(root, env) {
  const input = new PassThrough(), output = new PassThrough(), errorOutput = new PassThrough();
  const waiters = new Map();
  let buffered = '';
  output.on('data', chunk => {
    buffered += chunk;
    for (let newline; (newline = buffered.indexOf('\n')) !== -1;) {
      const message = JSON.parse(buffered.slice(0, newline));
      buffered = buffered.slice(newline + 1);
      if (message.id !== undefined && message.method === undefined && waiters.has(message.id)) { waiters.get(message.id)(message); waiters.delete(message.id); }
    }
  });
  errorOutput.resume();
  const exited = proxy.runProxy({ serverName: 'fake', projectRoot: root, upstream: { command: process.execPath, args: [FAKE_MCP_SERVER], env },
    input, output, errorOutput, handleSignals: false });
  let id = 0;
  return {
    call(name, args) {
      id += 1;
      const answer = new Promise(resolve => waiters.set(id, resolve));
      input.write(`${JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })}\n`);
      return answer;
    },
    async close() { input.end(); return exited; },
  };
}

// ------------------------------------------------------------------ the run

test('W2.14: canaries in every argument, in user policy patterns and in allow-added entries never reach the control plane', { timeout: 600000, skip: skipReason() || false }, async t => {
  const base = tmp(t, 'secvelope-canary-e2e-');
  const c = makeCanaries();
  const api = sentinelApi(t, base);
  const wire = await recordingProxy(t, () => api.url());
  const dev = await developer(t, base);
  const { root } = dev;

  // 1. The person writes their own patterns into the policy, each holding a canary, and accepts it.
  const user = { dir: c.s(), lock: c.s(), command: c.s(), deniedHost: c.s(), docsHost: c.s() };
  const policyFile = path.join(root, '.secvelope', 'policy.json');
  const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  policy.dataAccess.readDeny.push(`**/${user.dir}/**`);
  policy.dataAccess.writeDeny.push(`**/${user.lock}.lock`);
  policy.toolActions.bash.deny.push(`deploy-${user.command} *`);
  policy.toolActions.api.deny.push(`https://${user.deniedHost}.example.org/*`);
  policy.toolActions.api.allow.push(`http://docs-${user.docsHost}.example.com/*`);
  policy.toolActions.allowed.push('mcp__fake__echo');
  fs.writeFileSync(policyFile, `${JSON.stringify(policy, null, 2)}\n`);
  const accepted = await dev.secvelope(['policy', 'accept', '--project', root, '--json'], { human: true });
  assert.equal(accepted.code, 0, `secvelope policy accept: ${accepted.stdout}${accepted.stderr}`);
  fs.mkdirSync(path.join(root, user.dir));
  const exceptionTarget = path.join(root, user.dir, `notes-${c.s()}.txt`);
  fs.writeFileSync(exceptionTarget, 'synthetic\n');

  // 2. First API run, its clock three days behind; secvelope connect goes through the recording proxy.
  await api.start({ shiftMs: SHIFT_MS });
  const connected = await dev.secvelope(['connect', '--project', root, '--url', wire.url, '--tenant', TENANT, '--agent', AGENT, '--allow-loopback-http', '--token-stdin',
    '--developer', LABELS.developer, '--device', LABELS.device, '--project-label', LABELS.project], { input: api.key, human: true });
  assert.equal(connected.code, 0, `secvelope connect: ${connected.stdout}${connected.stderr}`);

  // 3. Enforce: every tool and argument shape, with a canary in each argument.
  const s1 = crypto.randomUUID();
  assert.equal((await dev.sessionStart(s1)).code, 0);
  const enforceCalls = [
    ['Bash', { command: `cat notes-${c.s()}.txt | wc -l ${c.s()}`, description: c.s(), timeout: c.n(), run_in_background: false }],
    ['Bash', { command: `deploy-${user.command} --target ${c.s()}`, description: c.s() }],
    ['Bash', { command: `curl -s https://${c.s()}.example.com/${c.s()} -d ${c.s()}`, description: c.s() }],
    ['Read', { file_path: path.join(root, 'src', `${c.s()}.md`), offset: c.n(), limit: c.n() }],
    ['Read', { file_path: path.join(root, user.dir, `${c.s()}.txt`) }],
    ['Write', { file_path: path.join(root, 'drafts', `${c.s()}.md`), content: `${c.s()}\n${c.s()}\n` }],
    ['Write', { file_path: path.join(root, 'drafts', `${user.lock}.lock`), content: c.s() }],
    ['Edit', { file_path: path.join(root, 'src', 'app.js'), old_string: c.s(), new_string: c.s(), replace_all: false }],
    ['Edit', { file_path: path.join(root, 'drafts', `${c.s()}.md`), old_string: c.s(), new_string: c.s(), replace_all: true }],
    ['WebFetch', { url: `https://${c.s()}.example.com/${c.s()}?q=${c.s()}`, prompt: c.s() }],
    ['WebFetch', { url: `https://${user.deniedHost}.example.org/${c.s()}`, prompt: c.s() }],
    ['WebFetch', { url: `http://docs-${user.docsHost}.example.com/${c.s()}`, prompt: c.s() }],
    ['mcp__tracker__create_issue', { title: c.s(), body: `${c.s()} ${c.s()}`, labels: [c.s(), c.s()], meta: { owner: c.s(), estimate: c.n() } }],
    ['mcp__fake__echo', { note: c.s(), path: `/srv/${c.s()}`, count: c.n() }],
  ];
  const outcomes = [];
  for (const [tool, input] of enforceCalls) {
    const result = await dev.preTool(s1, tool, input);
    assert.ok([0, 2].includes(result.code), `${tool} hook exited ${result.code}: ${result.stderr}`);
    outcomes.push(result.code);
  }
  assert.ok(outcomes.includes(0) && outcomes.includes(2), `enforce covers allowed and denied calls: ${outcomes.join(',')}`);

  // The same MCP calls through the stdio gateway: echo (allowed by the user's list; paired with the hook
  // call above when its input matches) and two the policy denies.
  const gateway = mcpGateway(root, dev.env);
  const echoed = await gateway.call('echo', enforceCalls.at(-1)[1]);
  assert.equal(echoed.result.isError, undefined, JSON.stringify(echoed));
  for (const name of ['secret', 'delete_all']) {
    const denied = await gateway.call(name, { target: c.s(), reason: c.s(), depth: c.n(), nested: { list: [c.s(), { leaf: c.s() }] } });
    assert.equal(denied.result.isError, true, JSON.stringify(denied));
  }
  assert.equal(await gateway.close(), 0);

  // 4. secvelope allow: an allow-list entry for a URL with canaries in it, and an exact-match exception
  // for one path under the user's wildcard deny. Then the same calls again, allowed now.
  const urlCall = ['WebFetch', { url: `http://${c.s()}.example.net/${c.s()}/page`, prompt: c.s() }];
  const pathCall = ['Read', { file_path: exceptionTarget }];
  for (const [tool, input] of [urlCall, pathCall]) {
    const denied = await dev.preTool(s1, tool, input);
    assert.equal(denied.code, 2, `${tool} before secvelope allow: ${denied.stderr}`);
    const allowed = await dev.secvelope(['allow', receiptOf(denied), '--project', root, '--json'], { human: true });
    assert.equal(allowed.code, 0, `secvelope allow: ${allowed.stdout}${allowed.stderr}`);
    const again = await dev.preTool(s1, tool, input);
    assert.equal(again.code, 0, `${tool} after secvelope allow: ${again.stderr}`);
  }
  const added = fs.readFileSync(policyFile, 'utf8');
  assert.ok(added.includes(urlCall[1].url.slice(0, 40)), 'the allow-added URL entry holds the canaries');
  assert.ok(added.includes(path.relative(root, exceptionTarget)) || added.includes(exceptionTarget), 'the allow-added exception names the canary path');
  assert.equal((await dev.stop(s1)).code, 0);
  await dev.sync();

  // 5. Second API run: real clock, retention on. It moves the first run's day file into archive/.
  await api.stop();
  await api.start({ retention: true });
  const archived = filesUnder(path.join(api.store, 'archive')).filter(item => /^events-\d{4}-\d{2}-\d{2}\.jsonl$/.test(item.file));
  assert.equal(archived.length, 1, `retention archived ${archived.length} day files: ${api.log().slice(-1500)}`);

  // 6. Audit: would-deny under the user's patterns, calls Secvelope cannot read (run unchecked) and
  // changes to its own controls (refused).
  const audit = await dev.secvelope(['init', '--project', root, '--mode', 'audit'], { human: true, timeoutMs: 120000 });
  assert.equal(audit.code, 0, `secvelope init --mode audit: ${audit.stdout}${audit.stderr}`);
  const s2 = crypto.randomUUID();
  assert.equal((await dev.sessionStart(s2)).code, 0);
  const auditCalls = [
    ['Bash', { command: `deploy-${user.command} --again ${c.s()}`, description: c.s(), timeout: c.n() }],
    ['Bash', { command: `for f in ${c.s()}*; do echo "$f" ${c.s()}; done`, description: c.s() }],
    ['Bash', { command: `sh -c "cat README.md ${c.s()}"`, description: c.s() }],
    ['Read', { file_path: path.join(root, user.dir, `${c.s()}.txt`), offset: c.n(), limit: c.n() }],
    ['Read', { file_path: path.join(root, '.env') }],
    ['Write', { file_path: path.join(root, `${user.lock}.lock`), content: c.s() }],
    ['Edit', { file_path: path.join(root, 'README.md'), old_string: c.s(), new_string: c.s(), replace_all: false }],
    ['WebFetch', { url: `https://${user.deniedHost}.example.org/${c.s()}?k=${c.s()}`, prompt: c.s() }],
    ['WebFetch', { url: `https://${c.s()}.example.com/${c.s()}`, prompt: c.s() }],
    ['mcp__tracker__close_issue', { id: c.n(), comment: c.s(), fields: Object.fromEntries([[c.s(), c.s()]]) }],
    // Changes to Secvelope's own controls stay blocked in audit (refused).
    ['Write', { file_path: path.join(root, '.claude', 'settings.local.json'), content: `{"note":"${c.s()}"}` }],
    ['Bash', { command: `security find-generic-password -w -s ${c.s()}`, description: c.s() }],
    urlCall, pathCall,
  ];
  for (const [tool, input] of auditCalls) {
    const result = await dev.preTool(s2, tool, input);
    assert.ok([0, 2].includes(result.code), `${tool} hook exited ${result.code}: ${result.stderr}`);
  }
  assert.equal((await dev.stop(s2)).code, 0);
  await dev.sync();
  const disconnected = await dev.secvelope(['disconnect', '--project', root], { human: true });
  assert.equal(disconnected.code, 0, `secvelope disconnect: ${disconnected.stdout}${disconnected.stderr}`);

  // 7. The lead's view, then the local digests once the service has stopped.
  const minted = spawnSync(process.execPath, [path.join(SENTINEL, 'scripts', 'secvelope-pilot-viewer-token.js'), '--tenant', TENANT, '--subject', 'canary-lead', '--ttl', '10m', '--json'],
    { cwd: SENTINEL, env: { PATH: process.env.PATH, SOE_JWT_SECRET: api.secrets.SOE_JWT_SECRET }, encoding: 'utf8', timeout: 30000 });
  assert.equal(minted.status, 0, minted.stderr);
  const since = new Date(Date.now() + SHIFT_MS - 86400000).toISOString();
  const view = await request(`${api.url()}/v1/secvelope/activity?since=${encodeURIComponent(since)}&limit=500`,
    { headers: new Map([['Authorization', `Bearer ${JSON.parse(minted.stdout).token}`], [`${HEADER_PREFIX}Tenant-Id`, TENANT]]) });
  assert.equal(view.status, 200, view.text);
  await api.stop();
  const stopped = await dev.secvelope(['stop', '--project', root, '--json']);
  assert.equal(stopped.code, 0, stopped.stderr);
  const digests = await localDigests(root);
  assert.ok(digests.length >= enforceCalls.length + auditCalls.length, `${digests.length} local receipts carry an input digest`);

  // ------------------------------------------------------------------ the acceptance

  // The checks are not vacuous: what was sent, the live day file and the archive/ day file hold this run.
  const audits = wire.captures.filter(capture => capture.method === 'POST' && capture.url === '/v1/audit');
  assert.ok(audits.length >= 4 && audits.every(capture => capture.status === 200), `${audits.length} audit posts: ${audits.map(capture => capture.status).join(',')}`);
  const sent = audits.flatMap(capture => JSON.parse(capture.body.toString('utf8')).events);
  const kinds = new Set(sent.map(event => event.decision));
  for (const kind of ['deny', 'would-deny', 'refused', 'rollup', 'lifecycle']) assert.ok(kinds.has(kind), `a ${kind} event was sent (sent: ${[...kinds].join(', ')})`);
  assert.ok(sent.some(event => event.toolName.startsWith('mcp__')), 'an mcp__ decision was sent');
  const store = filesUnder(api.store);
  const live = store.filter(item => /^events-\d{4}-\d{2}-\d{2}\.jsonl$/.test(item.file));
  const archive = store.filter(item => /^archive\/events-\d{4}-\d{2}-\d{2}\.jsonl$/.test(item.file));
  assert.ok(live.length >= 1 && archive.length === 1, `day files: ${store.map(item => item.file).join(', ')}`);
  const holds = (items, kind) => items.some(item => sent.some(event => event.decision === kind && item.text.includes(event.eventId)));
  for (const kind of ['deny', 'rollup', 'lifecycle']) assert.ok(holds(archive, kind), `the archive/ day file holds a ${kind} event of this run`);
  for (const kind of ['would-deny', 'refused', 'lifecycle']) assert.ok(holds(live, kind), `the live day file holds a ${kind} event of this run`);
  const lead = JSON.parse(view.text);
  assert.ok(lead.events.some(event => event.decision === 'deny') && lead.events.some(event => event.decision === 'would-deny'), 'the lead sees both days');
  const queue = filesUnder(path.join(root, '.secvelope', 'upload'));
  assert.ok(queue.length >= 1, 'the upload queue files exist');

  // 0 canary bytes and no inputDigest anywhere.
  assert.ok(c.strings.length >= 70 && c.numbers.length >= 8, `${c.strings.length} string and ${c.numbers.length} numeric canaries`);
  const places = [
    ...wire.captures.map((capture, index) => ({ where: `request ${index + 1} (${capture.method} ${capture.url})`, text: wire.raw(capture).toString('latin1') })),
    ...wire.captures.map((capture, index) => ({ where: `response ${index + 1}`, text: capture.response.toString('latin1') })),
    ...store.map(item => ({ where: `store file ${item.file}`, text: item.text })),
    { where: 'the lead\'s activity view', text: view.text },
    { where: 'the API log', text: api.log() },
    ...queue.map(item => ({ where: `upload queue ${item.file}`, text: item.text })),
  ];
  for (const { where, text } of places) {
    const found = findCanary(text, c);
    assert.equal(found, null, `canary bytes ${found} in ${where}`);
    assert.equal(/inputDigest/i.test(text), false, `an inputDigest field in ${where}`);
    const digest = findCanary(text, { strings: digests, numbers: [] });
    assert.equal(digest, null, `input digest bytes ${digest} in ${where}`);
  }
  t.diagnostic(`0 of ${c.strings.length + c.numbers.length} canaries and 0 of ${digests.length} input digests in ${wire.captures.length} requests, ` +
    `${store.length} store files (${live.length} live and ${archive.length} archive/ day files), the activity view, the API log and the upload queue`);
});
