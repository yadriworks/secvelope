// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// `secvelope serve` exits on its own after a stretch without requests, through the same close() as
// `secvelope stop`, and the next check starts it again. No setting turns the timeout off.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');
const service = require('../../packages/cli/lib/service.cjs');
const root = path.resolve(__dirname, '../..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function spawnRun(args, { input = '', env = {}, timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}

async function makeProject(t) {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-idle-')));
  // One cleanup, in this order: a service a test started is stopped before its project is removed.
  t.after(async () => { await spawnRun(['stop', '--project', project, '--json']).catch(() => {}); fs.rmSync(project, { recursive: true, force: true }); });
  fs.writeFileSync(path.join(project, 'README.md'), '# demo\n');
  await state.initialize(project, { mode: 'enforce', template: 'claude-code' });
  return project;
}
// Starts `secvelope serve` in the foreground and resolves once it printed its ready line.
async function serve(t, project, idleMs) {
  const child = spawn(process.execPath, [cli, 'serve', '--project', project, '--json'],
    { env: { ...process.env, SECVELOPE_TOKEN: '', SECVELOPE_SERVE_IDLE_MS: String(idleMs) }, stdio: ['ignore', 'pipe', 'pipe'] });
  const exit = { code: undefined, at: 0 };
  const exited = new Promise(resolve => child.once('exit', code => { exit.code = code; exit.at = Date.now(); resolve(code); }));
  t.after(async () => {
    if (exit.code !== undefined) return;
    child.kill('SIGTERM');
    const done = await Promise.race([exited.then(() => true), sleep(3000).then(() => false)]);
    if (!done) { child.kill('SIGKILL'); await exited; }
  });
  let stdout = '', stderr = '';
  child.stderr.on('data', data => { stderr += data; });
  const ready = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`serve did not become ready: ${stderr}`)), 15000);
    child.stdout.on('data', data => {
      stdout += data;
      const line = stdout.split('\n').find(text => text.startsWith('{"service":"ready"'));
      if (line) { clearTimeout(timer); resolve(JSON.parse(line)); }
    });
    exited.then(code => { clearTimeout(timer); reject(new Error(`serve exited with ${code} before it was ready: ${stderr}`)); });
  });
  return { child, ready, exit, exited, startedAt: Date.now() };
}
async function exitWithin(running, ms) {
  const code = await Promise.race([running.exited, sleep(ms).then(() => 'timeout')]);
  assert.notEqual(code, 'timeout', `serve was still running ${ms} ms later`);
  return code;
}

test('D1 an idle service exits with code 0 and clears its runtime and lock', async t => {
  const project = await makeProject(t);
  const running = await serve(t, project, 1500);
  assert.equal(await exitWithin(running, 1500 + 8000), 0);
  assert.equal(await state.readRuntime(project), null);
  assert.equal(fs.existsSync(path.join(project, '.secvelope/service.lock')), false);

  await t.test('D3 the next check starts the service again', async () => {
    const checked = await spawnRun(['check', '--project', project], { input: JSON.stringify({ tool: 'read', path: 'README.md' }) });
    assert.equal(checked.code, 0, checked.stderr);
    const runtime = await state.readRuntime(project);
    assert.ok(runtime, 'the check did not start the service again');
    assert.notEqual(runtime.bootId, running.ready.bootId);
  });
});

test('D2 requests keep the service alive, and it exits once they stop', async t => {
  const project = await makeProject(t);
  const running = await serve(t, project, 3000);
  const until = Date.now() + 7000;
  while (Date.now() < until) {
    assert.equal(running.exit.code, undefined, 'serve exited while it was being used');
    const health = await service.requestService(project, '/health', { timeoutMs: 2000 });
    assert.equal(health.bootId, running.ready.bootId);
    await sleep(500);
  }
  assert.equal(running.exit.code, undefined, 'serve exited while it was being used');
  assert.equal(await exitWithin(running, 3000 + 8000), 0);
  assert.equal(await state.readRuntime(project), null);
});

test('D4 SECVELOPE_SERVE_IDLE_MS accepts only whole milliseconds in range, and nothing disables the timeout', () => {
  assert.equal(service.SERVE_IDLE_MS_DEFAULT, 1800000);
  assert.equal(service.serveIdleMs({}), 1800000);
  for (const value of ['', 'abc', '0', '999', '-5', '1.5e3', ' 1500', '86400001', '1e3', '1500.5']) {
    assert.equal(service.serveIdleMs({ SECVELOPE_SERVE_IDLE_MS: value }), 1800000, JSON.stringify(value));
  }
  assert.equal(service.serveIdleMs({ SECVELOPE_SERVE_IDLE_MS: '1500' }), 1500);
  assert.equal(service.serveIdleMs({ SECVELOPE_SERVE_IDLE_MS: '1000' }), 1000);
  assert.equal(service.serveIdleMs({ SECVELOPE_SERVE_IDLE_MS: '86400000' }), 86400000);
});
