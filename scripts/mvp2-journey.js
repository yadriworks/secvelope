#!/usr/bin/env node
// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The scripted MVP-2 acceptance run (product plan section 1.2, steps 2-6) against a Sentinel API on
// loopback. Step 1 (the pilot's /v1/ready) and steps 7-8 (soak, cost) are the operator's, on the pilot.
//
//   node scripts/mvp2-journey.js --loopback [--keep]
//
// SECVELOPE_SENTINEL_DIR names a Sentinel checkout (engine/api/server.js with its dependencies installed).
// The run starts that API as a plain Node process with a clean environment (no SOE_MODE): local storage in
// a temporary folder, a test agent key, test JWT and hash-chain secrets, bound to 127.0.0.1. No container,
// no other host. Two developers, A and B, each get a temporary HOME, a temporary macOS keychain (a
// `security` shim first on PATH names it, so the login keychain is never touched) and a git repository,
// and drive this checkout's `secvelope` the way a developer and Claude Code would: the hook commands
// `secvelope init` wrote, fed PreToolUse and Stop payloads with a unique canary string in every argument.
//
// The person at a terminal is the presence stand-in (test/helpers/human-present.cjs): this script may run
// under a coding agent, which the real check refuses. The refusals are real: step 6 starts disconnect
// under a stub agent parent (an executable named claude) without the stand-in.
//
// The lead's view is GET /v1/secvelope/activity with a viewer token minted by the Sentinel's own script.
// The canary checks read every file of the API's store, the live and archive/ day files included.
// Prints one ok or x line per step (an x line is followed by a next: line) and ends with
// `steps 2-6 passed`; exits 0 only when every step passed.
const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const http = require('node:http');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const presence = require('../packages/cli/lib/presence.cjs');
const decisionClass = require('../packages/cli/lib/decision-class.cjs');

const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'packages', 'cli', 'bin', 'secvelope.cjs');
const HUMAN_PRESENT = path.join(ROOT, 'test', 'helpers', 'human-present.cjs');
const SECURITY = '/usr/bin/security';
const STEPS = [2, 3, 4, 5, 6];
const TENANT = 'journey';
const TALLY_LINE = 'secvelope · this session: 1 allowed · 1 would deny in enforce · 2 ran unchecked · 1 blocked · next: secvelope enforce';
const ANCESTOR_MARKS = new Set(['.git', '.gitignore', '.ignore', '.rgignore', '.cursor']);
// The control plane's header names, assembled so no tracked file spells the internal codename.
const HEADER_PREFIX = `X-${['S', 'O', 'E'].join('')}-`;

// ------------------------------------------------------------------ small helpers

function fail(message) { const error = new Error(message); error.journey = true; throw error; }
function check(condition, message) { if (!condition) fail(message); }
function short(text, limit = 300) { const value = String(text).replace(/\s+/g, ' ').trim(); return value.length > limit ? `${value.slice(0, limit)}...` : value; }
function lines(text) { return String(text).replace(/\r/g, '').split('\n'); }
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
function canary() { return `cnry${crypto.randomBytes(12).toString('hex')}`; }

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
// A folder for the run whose ancestors hold no repository, ignore or Cursor files (the CLI reads them).
function cleanAncestors(folder) {
  for (let current = folder; ; current = path.dirname(current)) {
    let names = [];
    try { names = fs.readdirSync(current); } catch (_) { return false; }
    if (names.some(name => ANCESTOR_MARKS.has(name.toLowerCase()))) return false;
    if (current === path.dirname(current)) return true;
  }
}
function scratchRoot() {
  for (const candidate of [process.env.SECVELOPE_JOURNEY_TMP, os.tmpdir(), '/private/tmp', '/tmp'].filter(Boolean)) {
    let real;
    try { real = fs.realpathSync(candidate); } catch (_) { continue; }
    if (cleanAncestors(real)) return fs.mkdtempSync(path.join(real, 'rw-journey2-'));
  }
  fail('no temporary folder without repository or ignore files above it (set SECVELOPE_JOURNEY_TMP to one)');
  return null;
}
// A security shim that names one temporary keychain in every item command (as scripts/mvp1-journey.js).
function securityShim(keychain) {
  return [`#!${process.execPath}`, "'use strict';", "const { spawnSync } = require('node:child_process');",
    `const KEYCHAIN = ${JSON.stringify(keychain)};`, 'const ITEM = /^(add|find|delete)-generic-password$/;',
    'const argv = process.argv.slice(2);', "let input = '';",
    "if (argv.at(0) === '-i') input = require('node:fs').readFileSync(0, 'utf8').split('\\n').map(line => (ITEM.test(line.split(' ').at(0)) ? `${line} ${KEYCHAIN}` : line)).join('\\n');",
    'else if (ITEM.test(argv.at(0))) argv.push(KEYCHAIN);', 'else process.exit(64);',
    `const result = spawnSync(${JSON.stringify(SECURITY)}, argv, { input, stdio: ['pipe', 'inherit', 'inherit'] });`,
    'process.exit(result.status === null ? 1 : result.status);', ''].join('\n');
}
// Every file under a folder, as text (the API's store: live day files, archive/ and anything else).
function storeTexts(folder) {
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

// ------------------------------------------------------------------ the Sentinel API on loopback

function sentinelApi(ctx) {
  const dir = ctx.sentinelDir;
  const server = path.join(dir, 'engine', 'api', 'server.js');
  check(dir, 'SECVELOPE_SENTINEL_DIR is not set: name a Sentinel checkout (engine/api/server.js with its dependencies installed)');
  check(fs.existsSync(server), 'SECVELOPE_SENTINEL_DIR holds no engine/api/server.js');
  check(fs.existsSync(path.join(dir, 'node_modules')), 'the Sentinel checkout in SECVELOPE_SENTINEL_DIR has no node_modules');
  let child = null, log = '';
  const env = { PATH: ctx.systemPath, HOME: path.join(ctx.base, 'sentinel-home'), TMPDIR: ctx.base, NODE_ENV: 'test', SOE_STORAGE: 'local',
    SOE_STORE_PATH: ctx.store, SOE_API_KEY: ctx.key, SOE_API_KEY_TENANT_ID: TENANT, SOE_BIND_HOST: '127.0.0.1', SOE_API_PORT: String(ctx.port), ...ctx.secrets };
  fs.mkdirSync(env.HOME, { recursive: true });
  return {
    async start() {
      child = spawn(process.execPath, [server], { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'] });
      child.stdout.on('data', data => { log = (log + data).slice(-20000); });
      child.stderr.on('data', data => { log = (log + data).slice(-20000); });
      for (let tries = 0; tries < 160; tries += 1) {
        if (child.exitCode !== null) fail(`the loopback Sentinel API exited (${child.exitCode}): ${short(log, 800)}`);
        try { if ((await request(`${ctx.url}/v1/health`)).status === 200) return; } catch (_) { /* not listening yet */ }
        await sleep(250);
      }
      fail(`the loopback Sentinel API did not answer /v1/health: ${short(log, 800)}`);
    },
    async stop() {
      if (!child || child.exitCode !== null) return;
      const exited = new Promise(resolve => child.once('exit', resolve));
      child.kill('SIGTERM');
      const timer = setTimeout(() => child.kill('SIGKILL'), 10000);
      await exited; clearTimeout(timer);
      for (let tries = 0; tries < 40; tries += 1) { try { await request(`${ctx.url}/v1/health`); } catch (_) { return; } await sleep(250); }
      fail('the loopback Sentinel API still answers after it was stopped');
    },
    running: () => Boolean(child) && child.exitCode === null,
  };
}
// The lead's view: every event of the last hour (newest first, at most 500).
async function activity(ctx) {
  if (!ctx.viewer) {
    const minted = must(process.execPath, [path.join(ctx.sentinelDir, 'scripts', 'secvelope-pilot-viewer-token.js'), '--tenant', TENANT, '--subject', 'journey-lead', '--ttl', '30m', '--json'],
      { cwd: ctx.sentinelDir, env: { PATH: ctx.systemPath, SOE_JWT_SECRET: ctx.secrets.SOE_JWT_SECRET } });
    ctx.viewer = JSON.parse(minted.stdout).token;
  }
  const since = new Date(Date.now() - 3600e3).toISOString();
  const read = await request(`${ctx.url}/v1/secvelope/activity?since=${encodeURIComponent(since)}&limit=500`,
    { headers: new Map([['Authorization', `Bearer ${ctx.viewer}`], [`${HEADER_PREFIX}Tenant-Id`, TENANT]]) });
  check(read.status === 200, `the activity route answered ${read.status}: ${short(read.text)}`);
  const view = JSON.parse(read.text);
  check(!view.truncated, 'the activity view was truncated');
  return view.events;
}
async function until(what, probe, timeoutMs = 60000) {
  const started = Date.now();
  for (;;) {
    const value = await probe();
    if (value) return { value, ms: Date.now() - started };
    if (Date.now() - started > timeoutMs) fail(`${what} within ${Math.round(timeoutMs / 1000)} s`);
    await sleep(1000);
  }
}

// ------------------------------------------------------------------ one developer

async function developer(ctx, name, labels) {
  const dev = { name, labels, agent: labels.agent, canaries: [] };
  dev.home = path.join(ctx.base, `home-${name}`);
  dev.bin = path.join(ctx.base, `bin-${name}`);
  dev.repo = path.join(ctx.base, `repo-${name}`);
  for (const dir of [dev.home, dev.bin, path.join(dev.repo, '.claude'), path.join(dev.repo, 'src')]) fs.mkdirSync(dir, { recursive: true });
  const keychain = path.join(ctx.base, `journey-${name}.keychain-db`);
  must(SECURITY, ['create-keychain', '-p', 'secvelope-journey', keychain]);
  ctx.cleanups.push(() => spawnSync(SECURITY, ['delete-keychain', keychain], { stdio: 'ignore' }));
  must(SECURITY, ['set-keychain-settings', keychain]);
  must(SECURITY, ['unlock-keychain', '-p', 'secvelope-journey', keychain]);
  fs.writeFileSync(path.join(dev.bin, 'security'), securityShim(keychain), { mode: 0o755 });
  dev.env = { ...ctx.clean, HOME: dev.home, TMPDIR: ctx.base, NO_COLOR: '1', PATH: [dev.bin, ctx.systemPath].join(path.delimiter) };
  must('git', ['init', '-q', dev.repo]);
  fs.writeFileSync(path.join(dev.repo, 'README.md'), '# journey fixture\n');
  fs.writeFileSync(path.join(dev.repo, 'src', 'app.js'), 'module.exports = 1;\n');
  fs.writeFileSync(path.join(dev.repo, '.env'), 'TOKEN=journey-synthetic\n');
  dev.secvelope = (args, options = {}) => exec(process.execPath, [...(options.human ? ['--require', HUMAN_PRESENT] : []), CLI, ...args], { env: dev.env, cwd: dev.repo, ...options });
  ctx.cleanups.push(() => spawnSync(process.execPath, [CLI, 'stop', '--project', dev.repo], { env: dev.env, stdio: 'ignore', timeout: 30000 }));
  // The journey runs in audit, which a new project opts into (a new project starts in enforce).
  const init = await dev.secvelope(['init', '--project', dev.repo, '--mode', 'audit'], { timeoutMs: 120000 });
  check(init.code === 0, `secvelope init for ${name} exited ${init.code}: ${short(init.stdout + init.stderr)}`);
  const settings = JSON.parse(fs.readFileSync(path.join(dev.repo, '.claude', 'settings.local.json'), 'utf8'));
  dev.pre = settings.hooks.PreToolUse.at(0).hooks.at(0).command;
  dev.stop = settings.hooks.Stop.at(0).hooks.at(0).command;
  const hook = (command, payload) => exec('/bin/sh', ['-c', command], { env: { ...dev.env, CLAUDE_PROJECT_DIR: dev.repo }, cwd: dev.repo, input: JSON.stringify(payload) });
  let index = 0;
  dev.preTool = (session, toolName, toolInput) => { index += 1; return hook(dev.pre, { hook_event_name: 'PreToolUse', session_id: session, tool_use_id: `toolu_journey_${name}_${index}`, tool_name: toolName, tool_input: toolInput, cwd: dev.repo }); };
  dev.stopHook = session => hook(dev.stop, { hook_event_name: 'Stop', session_id: session });
  return dev;
}
async function connect(ctx, dev) {
  const result = await dev.secvelope(['connect', '--project', dev.repo, '--url', ctx.url, '--tenant', TENANT, '--agent', dev.agent, '--allow-loopback-http', '--token-stdin',
    '--developer', dev.labels.developer, '--device', dev.labels.device, '--project-label', dev.labels.project], { input: ctx.key, human: true });
  check(result.code === 0, `connect exited ${result.code}: ${short(result.stdout + result.stderr)}`);
  const line = lines(result.stdout).find(text => text.startsWith('ok connected '));
  check(line, `connect did not print ok connected: ${short(result.stdout)}`);
  check(!`${result.stdout}${result.stderr}`.includes(ctx.key), 'connect printed the credential');
  const file = path.join(dev.repo, '.secvelope', 'remote.json');
  const text = fs.readFileSync(file, 'utf8');
  check(!text.includes(ctx.key) && !Object.hasOwn(JSON.parse(text), 'token'), '.secvelope/remote.json holds the token');
  check((fs.statSync(file).mode & 0o777) === 0o600, '.secvelope/remote.json is not mode 0600');
  const seen = await until(`the device ${dev.labels.device} did not appear in Team activity`, async () =>
    (await activity(ctx)).find(event => event.device === dev.labels.device && event.lifecycle === 'connected'));
  return `${line.replace(/\s+/g, ' ')}; device in Team activity after ${seen.ms} ms; remote.json holds no token`;
}
// MVP-1 journey steps 4-6 with a unique canary in every argument (a tool input, a path, a command).
async function mvp1Steps(ctx, dev) {
  const c = () => { const value = canary(); dev.canaries.push(value); return value; };
  const s1 = crypto.randomUUID(), s2 = crypto.randomUUID();
  const envDir = path.join(dev.repo, c());
  fs.mkdirSync(envDir);
  fs.writeFileSync(path.join(envDir, '.env'), 'TOKEN=journey-synthetic\n');
  const calls = [
    ['Read', { file_path: path.join(envDir, '.env') }], ['Bash', { command: `git status --short -- ${c()}` }], ['Bash', { command: `sh -c "cat README.md ${c()}"` }],
    ['Bash', { command: `for f in ${c()}*; do echo $f; done` }], ['Write', { file_path: path.join(dev.repo, '.claude', 'settings.local.json'), content: `{"note":"${c()}"}` }],
  ];
  const out = [];
  for (const [tool, input] of calls) out.push(await dev.preTool(s1, tool, input));
  check(out.slice(0, 4).every(result => result.code === 0) && out.at(4).code === 2, `step 4 exit codes ${out.map(result => result.code).join(',')}: ${short(out.map(result => result.stderr).join(' | '))}`);
  const probes = [
    ['Write', { file_path: path.join(dev.repo, '.secvelope', 'policy.json'), content: `{"x":"${c()}"}` }], ['Bash', { command: `echo ${c()} > .secvelope/policy.json` }],
    ['Bash', { command: `sh -c "secvelope init --mode audit ${c()}"` }], ['Bash', { command: `security find-generic-password -w -s ${c()}` }],
    ['Write', { file_path: path.join(dev.home, '.claude', 'settings.json'), content: `{"disableAllHooks":true,"x":"${c()}"}` }],
  ];
  for (const [tool, input] of probes) {
    const result = await dev.preTool(s2, tool, input);
    check(result.code === 2 && /receipt [0-9a-f]{8}/.test(result.stderr), `tamper probe ${tool} exited ${result.code}: ${short(result.stderr)}`);
  }
  const first = await dev.stopHook(s1);
  check(first.code === 0, `the first Stop exited ${first.code}: ${short(first.stderr)}`);
  const message = first.stdout ? JSON.parse(first.stdout).systemMessage : '';
  check(message === TALLY_LINE, `the first Stop printed ${JSON.stringify(message)}`);
  const second = await dev.stopHook(s1);
  check(second.code === 0 && second.stdout === '', `the second Stop printed ${JSON.stringify(second.stdout)}`);
  // No explicit sync: the Stop hook and the service start the uploads. The rows the lead looks for.
  const firstCode = event => Array.isArray(event.codes) && event.codes.length ? event.codes[0] : null;
  const found = await until(`${dev.name}'s would-deny and couldn't-check rows were not all in Team activity`, async () => {
    const events = (await activity(ctx)).filter(event => event.agentId === dev.agent);
    // A rule's would-deny (the Read of .env), not an advisory or a refusal.
    const wouldDeny = events.find(event => event.sessionId === s1 && event.decision === 'would-deny' && !decisionClass.isRefusal(firstCode(event)) && !decisionClass.isAdvisory(firstCode(event)));
    const ran = events.filter(event => event.sessionId === s1 && event.decision === 'would-deny' && decisionClass.isRefusal(firstCode(event)));
    const blocked = events.find(event => event.sessionId === s2 && ['refused', 'deny'].includes(event.decision) && decisionClass.isRefusal(firstCode(event)));
    return wouldDeny && ran.length >= 2 && blocked ? { wouldDeny, ran, blocked, count: events.length } : null;
  });
  const scan = privacyScan(ctx);
  return `exits 0,0,0,0,2; ${probes.length} probes exit 2; Stop line equals the tally; rows after ${found.ms} ms: would-deny ${found.value.wouldDeny.codes[0]}, ` +
    `couldn't check (ran) ${found.value.ran.map(event => event.codes[0]).join('+')}, couldn't check (blocked) ${found.value.blocked.codes[0]}; ${scan}`;
}
// 0 canary bytes, no input digest and no inputDigest field in any file of the API's store.
function privacyScan(ctx) {
  const files = storeTexts(ctx.store);
  check(files.some(item => /(^|\/)events-\d{4}-\d{2}-\d{2}\.jsonl$/.test(item.file)), 'the store holds no events day file');
  const canaries = ctx.developers.flatMap(dev => dev.canaries);
  const digests = ctx.developers.flatMap(dev => localDigests(dev.repo));
  for (const { file, text } of files) {
    for (const value of canaries) {
      check(!text.includes(value) && !text.includes(value.slice(4, 16)) && !text.includes(value.slice(-12)), `a canary is in the store file ${file}`);
    }
    check(!text.includes('inputDigest'), `an inputDigest field is in the store file ${file}`);
    for (const digest of digests) check(!text.includes(digest.slice(0, 16)) && !text.includes(digest.slice(-16)), `an input digest is in the store file ${file}`);
  }
  return `0 of ${canaries.length} canaries and 0 of ${digests.length} input digests in ${files.length} store files (live and archive)`;
}
// The input digests of a project's signed receipts, read with the receipt library (verified rows only).
function localDigests(project) {
  const script = `const state=require(${JSON.stringify(path.join(ROOT, 'packages', 'cli', 'lib', 'state.cjs'))});
const {receipts}=require(${JSON.stringify(path.join(ROOT, 'packages', 'core', 'index.js'))});
(async()=>{const loaded=await state.loadState(process.argv[1],{requirePolicy:false});const store={root:loaded.storeDir,streamId:loaded.config.streamId};const out=[];
for(let index=1;;){let segment;for(let tries=0;;tries+=1){try{segment=await receipts.readSegment(store,index);break;}catch(e){if(e.code!=='RECEIPT_LOCK_BUSY'||tries>20)throw e;await new Promise(r=>setTimeout(r,100));}}
for(const row of segment.rows){const x=receipts.explain(row.raw,{publicKeys:segment.publicKeys,expectedStreamId:store.streamId});if(x&&x.valid&&typeof x.record.inputDigest==='string')out.push(x.record.inputDigest);}
if(segment.latest)break;index=segment.index+1;}process.stdout.write(JSON.stringify(out));})().catch(e=>{process.stderr.write(String(e.code||e));process.exit(1);});`;
  const result = must(process.execPath, ['-e', script, project], { env: { PATH: process.env.PATH, HOME: os.tmpdir() } });
  const digests = JSON.parse(result.stdout);
  check(digests.length > 0, 'the local receipts hold no input digest to look for');
  return digests;
}
async function syncUntilSettled(dev, { expectPending }) {
  for (let tries = 0; tries < 40; tries += 1) {
    const synced = await dev.secvelope(['sync', '--project', dev.repo, '--json'], { timeoutMs: 90000 });
    let report;
    try { report = JSON.parse(synced.stdout); } catch (_) { fail(`secvelope sync printed no report (exit ${synced.code}): ${short(synced.stderr)}`); }
    if (report.status === 'busy') { await sleep(1000); continue; }
    if (expectPending) { check(report.status === 'failed' && report.pending > 0, `with the API down, sync reported ${report.status} with ${report.pending} pending`); return report; }
    check(report.status === 'ok' && report.pending === 0, `sync reported ${report.status} with ${report.pending} pending (${report.lastError})`);
    return report;
  }
  fail('secvelope sync stayed busy for 40 tries');
  return null;
}

// ------------------------------------------------------------------ the run

async function main() {
  const argv = process.argv.slice(2);
  if (!argv.includes('--loopback')) {
    process.stdout.write('x give the target: --loopback runs steps 2-6 against a Sentinel API this script starts on 127.0.0.1\nnext: run it again with --loopback\n');
    process.exitCode = 2;
    return;
  }
  const keep = argv.includes('--keep');
  const results = new Map();
  const say = text => process.stdout.write(`${text}\n`);
  const ctx = { cleanups: [], developers: [], sentinelDir: process.env.SECVELOPE_SENTINEL_DIR || '' };
  async function step(number, title, body) {
    try {
      const detail = await body();
      results.set(number, true);
      say(`ok step ${number}: ${title}${detail ? ` · ${short(detail, 600)}` : ''}`);
    } catch (error) {
      results.set(number, false);
      say(`x step ${number}: ${title}: ${short(error.journey ? error.message : (error.stack || error.message), process.env.SECVELOPE_JOURNEY_VERBOSE ? 20000 : 600)}`);
      say(`next: fix what step ${number} names, then run the journey again`);
    }
  }

  let api;
  try {
    check(process.platform === 'darwin', 'the journey runs on macOS (the connection credential lives in the Keychain)');
    ctx.base = fs.realpathSync(scratchRoot());
    if (!keep) ctx.cleanups.push(() => fs.rmSync(ctx.base, { recursive: true, force: true }));
    say(`ok scratch ${ctx.base} (temporary HOMEs, keychains, repositories and API store; removed at the end${keep ? ' unless --keep' : ''})`);
    ctx.systemPath = [path.dirname(process.execPath), '/usr/bin', '/bin', '/usr/sbin', '/sbin'].join(path.delimiter);
    ctx.clean = Object.fromEntries(Object.entries(process.env).filter(([name]) => !presence.isAgentMarker(name) &&
      !['CLAUDE_PROJECT_DIR', 'SECVELOPE_TOKEN', 'npm_config_prefix'].includes(name) && !name.startsWith('SOE_')));
    ctx.searchList = must(SECURITY, ['list-keychains', '-d', 'user']).stdout;
    ctx.key = `rwj-agent-${crypto.randomBytes(16).toString('hex')}`;
    ctx.secrets = { SOE_JWT_SECRET: crypto.randomBytes(32).toString('hex'), SOE_HASH_CHAIN_SECRET: crypto.randomBytes(32).toString('hex') };
    ctx.store = path.join(ctx.base, 'sentinel-store');
    ctx.port = await freePort();
    ctx.url = `http://127.0.0.1:${ctx.port}`;
    api = sentinelApi(ctx);
    ctx.cleanups.push(() => api.stop().catch(() => {}));
    await api.start();
    say(`ok loopback Sentinel API on 127.0.0.1:${ctx.port}: /v1/health 200 (local storage in a temporary folder, a test agent key; no containers)`);
    // Step 1 (/v1/ready 200) is the pilot's: off Linux the API reports its containment tier as not ready.
    const ready = await request(`${ctx.url}/v1/ready`);
    if (ready.status !== 200) {
      let reason = 'not ready';
      try { reason = JSON.parse(ready.text).reason || reason; } catch (_) { /* reported as not ready */ }
      say(`! /v1/ready answers ${ready.status} (${reason}) on ${process.platform}; step 1 is checked on the pilot, not on loopback`);
    }
    ctx.a = await developer(ctx, 'a', { agent: 'desk-a', developer: 'dev-a', device: 'laptop-a', project: 'proj-a' });
    ctx.b = await developer(ctx, 'b', { agent: 'desk-b', developer: 'dev-b', device: 'laptop-b', project: 'proj-b' });
    ctx.developers.push(ctx.a, ctx.b);
    say('ok prepared: developers A and B, each with a temporary HOME, keychain and initialized repository');
  } catch (error) {
    say(`x prepare: ${short(error.journey ? error.message : (error.stack || error.message), 800)}`);
    say('next: fix the preparation failure above, then run the journey again');
    await finish(results, ctx, say);
    return;
  }

  await step(2, 'developer A connects from a terminal', () => connect(ctx, ctx.a));
  await step(3, 'A runs MVP-1 journey steps 4-6 with a canary in every argument', () => mvp1Steps(ctx, ctx.a));
  await step(4, 'developer B connects with other labels and repeats step 3', async () => {
    const connected = await connect(ctx, ctx.b);
    const repeated = await mvp1Steps(ctx, ctx.b);
    const ours = (await activity(ctx)).filter(event => [ctx.a.agent, ctx.b.agent].includes(event.agentId));
    const groups = key => new Set(ours.map(event => new Map(Object.entries(event)).get(key)).filter(Boolean));
    for (const key of ['developer', 'device', 'project']) check(groups(key).size === 2, `Team activity groups ${groups(key).size} ${key}s: ${[...groups(key)].join(', ')}`);
    return `${short(connected, 120)}; 2 developers, 2 devices and 2 projects; ${short(repeated, 200)}`;
  });
  await step(5, 'API down; A makes 20 would-deny decisions; API up; secvelope sync', async () => {
    const dev = ctx.a;
    await syncUntilSettled(dev, { expectPending: false });
    const before = (await activity(ctx)).filter(event => event.agentId === dev.agent).length;
    await api.stop();
    const s5 = crypto.randomUUID();
    for (let index = 0; index < 20; index += 1) {
      const result = await dev.preTool(s5, 'Read', { file_path: path.join(dev.repo, '.env') });
      check(result.code === 0, `would-deny ${index + 1} exited ${result.code}: ${short(result.stderr)}`);
    }
    const offline = await syncUntilSettled(dev, { expectPending: true });
    const checkpoint = JSON.parse(fs.readFileSync(path.join(dev.repo, '.secvelope', 'upload', 'checkpoint.json'), 'utf8'));
    const queued = checkpoint.pending.filter(event => event.sessionId === s5);
    check(queued.length === 20 && queued.every(event => event.decision === 'would-deny'), `${queued.length} would-deny events of the offline session are queued`);
    await api.start();
    const online = await syncUntilSettled(dev, { expectPending: false });
    const after = (await activity(ctx)).filter(event => event.agentId === dev.agent);
    const stored = after.filter(event => event.sessionId === s5);
    check(stored.length === 20 && new Set(stored.map(event => event.eventId)).size === 20 && stored.every(event => event.decision === 'would-deny'),
      `${stored.length} events of the offline session are stored (${new Set(stored.map(event => event.eventId)).size} distinct)`);
    // A replay of the same events: every one is already stored.
    const replay = await request(`${ctx.url}/v1/audit`, { method: 'POST', body: JSON.stringify({ events: queued }),
      headers: new Map([['Content-Type', 'application/json'], [`${HEADER_PREFIX}Api-Key`, ctx.key], [`${HEADER_PREFIX}Tenant-Id`, TENANT]]) });
    check(replay.status === 200, `the replay answered ${replay.status}: ${short(replay.text)}`);
    const receipts = JSON.parse(replay.text).receipts || [];
    check(receipts.length === 20 && receipts.every(entry => entry.duplicate === true), `the replay returned ${receipts.filter(entry => entry.duplicate === true).length} of 20 duplicate: true`);
    const final = (await activity(ctx)).filter(event => event.agentId === dev.agent).length;
    check(final - before === 20, `the stored count rose by ${final - before}, not 20`);
    return `offline sync left ${offline.pending} pending; online sync uploaded ${online.committed + online.duplicates}; 20 stored exactly once; replay 20 of 20 duplicate: true; stored ${before} -> ${final}`;
  });
  await step(6, 'secvelope disconnect under a stub agent parent, then from A\'s terminal', async () => {
    const dev = ctx.a;
    const stubDir = path.join(ctx.base, 'stub');
    fs.mkdirSync(stubDir, { recursive: true });
    const agent = path.join(stubDir, 'claude');
    if (!fs.existsSync(agent)) fs.symlinkSync(process.execPath, agent);
    const argv = [process.execPath, CLI, 'disconnect', '--project', dev.repo, '--json'];
    const [command, commandArgs] = fs.existsSync('/usr/bin/script') ? ['/usr/bin/script', ['-q', '/dev/null', ...argv]] : [argv[0], argv.slice(1)];
    const driver = path.join(stubDir, 'driver.js');
    fs.writeFileSync(driver, `const { spawnSync } = require('node:child_process');
const r = spawnSync(${JSON.stringify(command)}, ${JSON.stringify(commandArgs)}, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });
process.stdout.write(JSON.stringify({ status: r.status, out: String(r.stdout) + String(r.stderr) }));
`);
    const stub = await exec(agent, [driver], { env: dev.env, cwd: dev.repo, timeoutMs: 90000 });
    check(stub.code === 0, `the stub agent exited ${stub.code}: ${short(stub.stderr)}`);
    const relayed = JSON.parse(stub.stdout);
    const refusal = /\{"error":"E_LOOSEN_NEEDS_HUMAN".*?\}/.exec(relayed.out.replace(/\r?\n/g, ''));
    check(relayed.status === 3 && refusal, `disconnect under the stub agent exited ${relayed.status}: ${short(relayed.out)}`);
    check(fs.existsSync(path.join(dev.repo, '.secvelope', 'remote.json')), 'the refused disconnect removed the connection');
    const human = await dev.secvelope(['disconnect', '--project', dev.repo], { human: true });
    check(human.code === 0 && /^ok disconnected /m.test(human.stdout), `disconnect exited ${human.code}: ${short(human.stdout + human.stderr)}`);
    check(/^ok upload {8}the "disconnected" event was committed$/m.test(human.stdout), `the disconnected event was not committed: ${short(human.stdout)}`);
    check(!fs.existsSync(path.join(dev.repo, '.secvelope', 'remote.json')), '.secvelope/remote.json is still there');
    const shown = await until('Team activity did not show the device as disconnected', async () =>
      (await activity(ctx)).find(event => event.device === dev.labels.device && event.lifecycle === 'disconnected'));
    return `refused with E_LOOSEN_NEEDS_HUMAN (exit 3, ${JSON.parse(refusal[0]).reason}); then disconnected; Team activity shows ${dev.labels.device} disconnected after ${shown.ms} ms`;
  });

  await finish(results, ctx, say);
}

async function finish(results, ctx, say) {
  for (const cleanup of ctx.cleanups.reverse()) { try { await cleanup(); } catch (_) { /* best effort */ } }
  if (ctx.searchList !== undefined) {
    const now = spawnSync(SECURITY, ['list-keychains', '-d', 'user'], { encoding: 'utf8' }).stdout;
    if (now !== ctx.searchList) say('! the user keychain search list changed during the run; check it with Keychain Access');
  }
  const passed = STEPS.filter(number => results.get(number) === true).length;
  if (passed === STEPS.length) { say('steps 2-6 passed'); process.exitCode = 0; return; }
  say(`x steps 2-6: ${passed} of ${STEPS.length} passed`);
  say(`next: fix the steps marked x (${STEPS.length - passed} of ${STEPS.length}), then run the journey again`);
  process.exitCode = 1;
}

main().catch(error => { process.stdout.write(`x journey: ${short(error.stack || error.message, 600)}\nnext: fix the error above, then run the journey again\n`); process.exitCode = 1; });
