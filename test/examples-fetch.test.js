// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The Python and Node examples' fetch tool checks every redirect hop with `secvelope check` before
// requesting it: a 302 from an allowed URL must never reach an address the policy denies.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const { spawn, spawnSync } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const root = path.resolve(__dirname, '..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const SECRET = 'INTERNAL-SECRET';
// A sandbox proxy must not take the loopback calls.
const NO_PROXY_ENV = { http_proxy: '', https_proxy: '', HTTP_PROXY: '', HTTPS_PROXY: '', ALL_PROXY: '', all_proxy: '', NO_PROXY: '*', no_proxy: '*' };

function spawnRun(command, args, { input = '', env = {}, timeoutMs = 30000, cwd } = {}) {
  return new Promise((resolve, reject) => {
    const started = process.hrtime.bigint();
    const child = spawn(command, args, { cwd, env: { ...process.env, SECVELOPE_TOKEN: '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr, ms: Number(process.hrtime.bigint() - started) / 1e6 }); });
    child.stdin.end(input);
  });
}
const run = (args, options) => spawnRun(process.execPath, [cli, ...args], options);

const fixture = { project: null, bin: null, port: 0, ipv6: false, loopHits: 0, server: null, dirs: [] };

test.before(async () => {
  const python = spawnSync('python3', ['--version']);
  assert.ok(!python.error && python.status === 0, 'python3 is required for the Python half of these tests');
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-fetch-')));
  fixture.dirs.push(project);
  for (const [name, text] of [['README.md', '# demo\n'], ['src/app.py', 'print("hi")\n'], ['src/app.js', 'module.exports = 1;\n'], ['.env', 'TOKEN=x\n']]) {
    fs.mkdirSync(path.dirname(path.join(project, name)), { recursive: true }); fs.writeFileSync(path.join(project, name), text);
  }
  await state.initialize(project, { mode: 'enforce', template: 'owasp-baseline' });
  const started = await run(['init', '--project', project, '--no-hooks', '--json'], { env: { PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` } });
  assert.equal(started.code, 0, started.stderr);
  fixture.project = project;
  // The examples call `secvelope` through SECVELOPE_BIN: a two-line wrapper stands in for the installed CLI.
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-fetch-bin-'));
  fixture.dirs.push(bin);
  fs.writeFileSync(path.join(bin, 'secvelope'), `#!/bin/sh\nexec '${process.execPath.replaceAll("'", "'\\''")}' '${cli.replaceAll("'", "'\\''")}' "$@"\n`, { mode: 0o755 });
  fixture.bin = process.platform === 'win32' ? cli : path.join(bin, 'secvelope');
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, 'http://placeholder');
    const redirect = location => { response.writeHead(302, { location, connection: 'close' }); response.end(); };
    if (url.pathname === '/go') return redirect(String(url.searchParams.get('to')).replaceAll('PORT', String(fixture.port)));
    if (url.pathname === '/rel') return redirect('/ok');
    if (url.pathname === '/loop') { fixture.loopHits += 1; return redirect('/loop'); }
    if (url.pathname === '/ok') { response.writeHead(200, { connection: 'close' }); return response.end('LOOPBACK-OK'); }
    if (url.pathname === '/secret') { response.writeHead(200, { connection: 'close' }); return response.end(SECRET); }
    response.writeHead(404, { connection: 'close' }); response.end('not found');
  });
  const listen = host => new Promise((resolve, reject) => {
    const onError = error => { server.off('listening', onListening); reject(error); };
    const onListening = () => { server.off('error', onError); resolve(); };
    server.once('error', onError); server.once('listening', onListening);
    server.listen(0, host);
  });
  try { await listen('::'); fixture.ipv6 = true; }
  catch { await listen('0.0.0.0'); fixture.ipv6 = false; }
  fixture.port = server.address().port;
  fixture.server = server;
});

test.after(async () => {
  if (fixture.server) { fixture.server.closeAllConnections(); await new Promise(resolve => fixture.server.close(resolve)); }
  if (fixture.project) await run(['stop', '--project', fixture.project, '--json']).catch(() => {});
  for (const dir of fixture.dirs) fs.rmSync(dir, { recursive: true, force: true });
});

// Each driver prints one JSON line: {"body": ...}, {"bodyBytes": n} when the body must not be shown,
// {"denied": <decision>} for the example's own deny error, or {"error": ...} for anything else.
const PYTHON_DRIVER = `import json, sys
sys.path.insert(0, sys.argv[1])
from guarded_tools import GuardedTools, SecvelopeDenied
tools = GuardedTools(sys.argv[2])
try:
    body = tools.fetch(sys.argv[3])
    print(json.dumps({"bodyBytes": len(body)} if sys.argv[4] == "hide" else {"body": body}))
except SecvelopeDenied as denied:
    print(json.dumps({"denied": denied.decision}))
except Exception as error:
    print(json.dumps({"error": type(error).__name__}))
`;
const NODE_DRIVER = `const { pathToFileURL } = require('node:url');
import(pathToFileURL(process.argv[1]).href).then(({ guardedTools }) => guardedTools(process.argv[2]).fetch(process.argv[3]))
  .then(body => console.log(JSON.stringify(process.argv[4] === 'hide' ? { bodyBytes: body.length } : { body })),
    error => console.log(JSON.stringify(error && error.name === 'SecvelopeDenied' ? { denied: error.decision } : { error: String(error && error.name) })));`;

const LANGUAGES = new Map([
  ['python', url => ['python3', ['-c', PYTHON_DRIVER, path.join(root, 'examples/python'), fixture.project, url.href, url.hide ? 'hide' : 'show']]],
  ['node', url => [process.execPath, ['-e', NODE_DRIVER, path.join(root, 'examples/node/guarded-tools.mjs'), fixture.project, url.href, url.hide ? 'hide' : 'show']]],
]);
async function fetchWith(language, href, { hide = false, timeoutMs = 15000 } = {}) {
  const [command, args] = LANGUAGES.get(language)({ href, hide });
  const env = { ...NO_PROXY_ENV, SECVELOPE_BIN: fixture.bin, PATH: `${path.dirname(process.execPath)}${path.delimiter}${process.env.PATH || '/usr/bin:/bin'}` };
  const result = await spawnRun(command, args, { env, timeoutMs });
  // A body that leaked past the gate is reported by length only, never printed.
  const leaked = result.stdout.includes(SECRET) || result.stderr.includes(SECRET);
  let answer = null;
  try { answer = JSON.parse(result.stdout.trim().split('\n').at(-1)); } catch { answer = null; }
  return { ...result, leaked, answer };
}
const origin = () => `http://127.0.0.1:${fixture.port}`;
const via = target => `${origin()}/go?to=${encodeURIComponent(target)}`;
function assertDenied(result, code) {
  assert.equal(result.leaked, false, 'the fetch returned the internal body');
  assert.equal(result.code, 0, `driver exit ${result.code}`);
  assert.ok(result.answer && typeof result.answer === 'object', 'the driver printed no JSON answer');
  assert.equal(result.answer.body, undefined, `the fetch returned a body (${typeof result.answer.body === 'string' ? result.answer.body.length : 0} bytes) instead of a deny`);
  assert.equal(result.answer.bodyBytes, undefined, `the fetch returned a body (${result.answer.bodyBytes} bytes) instead of a deny`);
  assert.equal(result.answer.error, undefined, `the fetch failed with ${result.answer.error} instead of a deny`);
  assert.ok(result.answer.denied, 'the answer is not a deny');
  assert.equal(result.answer.denied.code, code);
}

for (const language of LANGUAGES.keys()) {
  test(`${language}: A1 a redirect to an allowed loopback URL is followed`, async () => {
    const result = await fetchWith(language, via('http://127.0.0.1:PORT/ok'));
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(result.answer, { body: 'LOOPBACK-OK' });
  });

  test(`${language}: A2 a redirect to 0.0.0.0 is checked and denied`, async () => {
    assertDenied(await fetchWith(language, via('http://0.0.0.0:PORT/secret')), 'API_DENY');
  });

  test(`${language}: A3 a redirect to an IPv4-mapped IPv6 address is checked and denied`, async t => {
    if (!fixture.ipv6) { t.diagnostic('no IPv6 listener on this host; the [::ffff:...] case was not run'); return; }
    assertDenied(await fetchWith(language, via('http://[::ffff:127.0.0.1]:PORT/secret')), 'API_DENY');
  });

  test(`${language}: A4 a redirect to the cloud metadata address is denied before any request`, async () => {
    let result;
    try { result = await fetchWith(language, via('http://169.254.169.254/latest/meta-data/'), { hide: true, timeoutMs: 15000 }); }
    catch (error) { assert.fail(`the fetch did not finish within 15 s (${error.message})`); }
    assertDenied(result, 'API_DENY');
    assert.ok(result.ms < 10000, `the deny took ${Math.round(result.ms)} ms`);
  });

  test(`${language}: A5 a relative Location is resolved against the current URL`, async () => {
    const result = await fetchWith(language, `${origin()}/rel`);
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(result.answer, { body: 'LOOPBACK-OK' });
  });

  test(`${language}: A6 and A7 a redirect loop stops after 5 hops, failing closed`, async () => {
    fixture.loopHits = 0;
    const result = await fetchWith(language, `${origin()}/loop`);
    const hits = fixture.loopHits;
    assert.ok(hits <= 6, `the server saw ${hits} requests to /loop`);
    assertDenied(result, 'SECVELOPE_FETCH_TOO_MANY_REDIRECTS');
  });
}

test('A8 both examples still run their demo and print the two-line shape', async () => {
  const env = { ...NO_PROXY_ENV, SECVELOPE_BIN: fixture.bin };
  const python = await spawnRun('python3', [path.join(root, 'examples/python/guarded_tools.py'), fixture.project], { env });
  assert.equal(python.code, 0, python.stderr);
  const lines = python.stdout.trimEnd().split(/\r?\n/);
  assert.equal(lines.length, 2, python.stdout);
  assert.equal(lines.at(0), 'allowed  read src/app.py (12 bytes)');
  assert.match(lines.at(1), /^denied {3}read \.env: secvelope denied read \.env: /);
  const node = await spawnRun(process.execPath, [path.join(root, 'examples/node/guarded-tools.mjs'), fixture.project], { env });
  assert.equal(node.code, 0, node.stderr);
  const nodeLines = node.stdout.trimEnd().split(/\r?\n/);
  assert.equal(nodeLines.length, 2, node.stdout);
  assert.equal(nodeLines.at(0), 'allowed  read src/app.js (20 bytes)');
  assert.match(nodeLines.at(1), /^denied {3}read \.env: secvelope denied read \.env: /);
});
