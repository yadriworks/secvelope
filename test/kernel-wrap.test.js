// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
// Local synthetic fixtures only: nothing here starts a confined agent, a container runtime or a network peer.
const WRAP = path.join(__dirname, '../packages/cli/lib/kernel-wrap.cjs');
const BIN = path.join(__dirname, '../packages/cli/bin/secvelope.cjs');
const SAFE_ENV = Object.freeze({ PATH: '/usr/bin:/bin' });
const workDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-wrap-'));
const cleanup = dir => fs.rmSync(dir, { recursive: true, force: true });
// A fixture child that would leave a marker file if it ever started.
const markerChild = marker => [process.execPath, '-e', `require('node:fs').writeFileSync(process.argv[1], 'started')`, marker];
const settle = async options => {
  const { wrapKernel } = require('../packages/cli/lib/kernel-wrap.cjs');
  try { return { value: await wrapKernel(options), error: null }; } catch (error) { return { value: undefined, error }; }
};
const exitOf = outcome => {
  if (outcome.error) return typeof outcome.error.exitCode === 'number' ? outcome.error.exitCode : -1;
  const v = outcome.value;
  if (typeof v === 'number') return v;
  if (v && typeof v.exitCode === 'number') return v.exitCode;
  if (v && typeof v.code === 'number') return v.code;
  return 0;
};
test('WRAP-1: kernel-wrap.cjs exposes wrapKernel and keeps the shared source contract', () => {
  const mod = require('../packages/cli/lib/kernel-wrap.cjs');
  assert.equal(typeof mod.wrapKernel, 'function');
  const text = fs.readFileSync(WRAP, 'utf8');
  assert.match(text, /^\/\/ SPDX-License-Identifier: /m);
  assert.match(text, /^\/\/ SPDX-FileCopyrightText: /m);
  assert.ok(!text.includes('require("') && !text.includes('require(`'), 'single-quoted requires');
});
test('WRAP-2: the source starts children from explicit argv, never through a shell or generated code', () => {
  const text = fs.readFileSync(WRAP, 'utf8');
  assert.doesNotMatch(text, /shell\s*:\s*true/);
  assert.doesNotMatch(text, /\b(?:exec|execSync)\s*\(/);
  assert.doesNotMatch(text, /\beval\s*\(|new\s+Function\s*\(/);
  // The wrapper delegates to runKernel. The backend owns the process and must pass an argv array.
  const cli = fs.readFileSync(BIN, 'utf8');
  assert.match(cli, /kernelWrap\.wrapKernel\(\{[^}]*runKernel:kernel\.runKernel/);
  assert.match(text, /const run = options\.runKernel/);
  assert.doesNotMatch(text, /require\('\.\/kernel\.cjs'\)/);
  assert.match(text, /await run\(\{/);
  const backend = fs.readFileSync(path.join(__dirname, '../packages/cli/lib/kernel-backend.cjs'), 'utf8');
  assert.match(backend, /\bspawn\(program, args, \{/);
  assert.match(backend, /const \{ spawn \} = require\('node:child_process'\)/);
  assert.equal(backend.match(/child_process/g)?.length, 1);
  assert.doesNotMatch(backend, /shell\s*:\s*true|(?<!\/)\.(?:exec|execSync)\s*\(|(?<!\.)\b(?:exec|execSync)\s*\(/);
});
test('WRAP-3: teardown escalates from SIGTERM to SIGKILL', () => {
  const text = fs.readFileSync(WRAP, 'utf8');
  assert.ok(text.includes('SIGTERM'), 'graceful stop first');
  assert.ok(text.includes('SIGKILL'), 'forced stop second');
  assert.ok(text.indexOf('SIGTERM') < text.indexOf('SIGKILL'), 'SIGTERM precedes SIGKILL');
});
test('WRAP-4: the source never copies the whole host environment into the child', () => {
  const text = fs.readFileSync(WRAP, 'utf8');
  assert.doesNotMatch(text, /\.\.\.\s*process\.env\b/);
  assert.doesNotMatch(text, /env\s*:\s*process\.env\b/);
  assert.doesNotMatch(text, /Object\.assign\([^)]*process\.env/);
});
test('WRAP-5: an empty, non-array or shell-string command is refused before any child starts', async () => {
  const dir = workDir();
  try {
    const marker = path.join(dir, 'marker');
    const bad = [[], 'echo hi', null, undefined, [''], [42]];
    for (const argv of bad) {
      const outcome = await settle({ project: dir, argv, command: argv, args: [] });
      assert.ok(outcome.error !== null || exitOf(outcome) !== 0, `refused: ${JSON.stringify(argv)}`);
    }
    assert.equal(fs.existsSync(marker), false);
  } finally { cleanup(dir); }
});
test('WRAP-6: a missing project or policy fails closed and the child never starts', async () => {
  const dir = workDir();
  try {
    const marker = path.join(dir, 'marker');
    const argv = markerChild(marker);
    const missing = path.join(dir, 'does-not-exist');
    for (const options of [{ project: missing }, { project: dir, policy: path.join(dir, 'no-policy.json') }]) {
      const outcome = await settle({ ...options, argv, command: argv[0], args: argv.slice(1) });
      assert.ok(outcome.error !== null || exitOf(outcome) !== 0, JSON.stringify(options));
    }
    assert.equal(fs.existsSync(marker), false, 'fixture child never ran');
  } finally { cleanup(dir); }
});
test('WRAP-7: invalid budgets are refused before any child starts', async () => {
  const dir = workDir();
  try {
    const marker = path.join(dir, 'marker');
    const argv = markerChild(marker);
    for (const extra of [{ timeoutMs: -1 }, { timeoutMs: 1.5 }, { timeoutMs: 'soon' }, { pidsLimit: 0 }, { pidsLimit: -3 }, { cpus: 0 }, { memory: 'lots' }]) {
      const outcome = await settle({ project: dir, argv, command: argv[0], args: argv.slice(1), ...extra });
      assert.ok(outcome.error !== null || exitOf(outcome) !== 0, JSON.stringify(extra));
    }
    assert.equal(fs.existsSync(marker), false);
  } finally { cleanup(dir); }
});
const runCli = (args, cwd) => spawnSync(process.execPath, [BIN, ...args], { cwd, env: SAFE_ENV, encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'] });
test('WRAP-8: the wrap command is listed in help with its budget and tty flags', () => {
  const text = fs.readFileSync(BIN, 'utf8');
  for (const token of ['wrap', '--timeout-ms', '--memory', '--cpus', '--pids-limit', '--tty', '--no-tty', '--egress-allow', '--policy', '--project', '--json']) assert.ok(text.includes(token), token);
  assert.ok(text.includes("'run'") || text.includes('"run"') || /\brun\b/.test(text), 'the run command is kept');
});
test('WRAP-9: wrap without a command after the separator exits non-zero without starting anything', () => {
  const dir = workDir();
  try {
    const result = runCli(['wrap', '--project', dir], dir);
    assert.equal(result.error, undefined);
    assert.notEqual(result.status, 0);
    assert.notEqual(result.status, null, 'exited rather than being killed');
  } finally { cleanup(dir); }
});
test('WRAP-10: wrap with a missing project folder exits 125 and never runs the command', () => {
  const dir = workDir();
  try {
    const marker = path.join(dir, 'marker');
    const result = runCli(['wrap', '--project', path.join(dir, 'absent'), '--no-tty', '--', ...markerChild(marker)], dir);
    assert.equal(result.error, undefined);
    assert.equal(result.status, 125);
    assert.equal(fs.existsSync(marker), false);
  } finally { cleanup(dir); }
});
test('WRAP-11: wrap refuses an unknown flag instead of passing it through', () => {
  const dir = workDir();
  try {
    const marker = path.join(dir, 'marker');
    const result = runCli(['wrap', '--project', dir, '--not-a-flag', '--', ...markerChild(marker)], dir);
    assert.notEqual(result.status, 0);
    assert.equal(fs.existsSync(marker), false);
  } finally { cleanup(dir); }
});

test('wrap passes the selected backend and preserves a safe refusal without raw stderr', async () => {
  const {wrapKernel} = require('../packages/cli/lib/kernel-wrap.cjs');
  let selected;
  const result = await wrapKernel({project:'/project',policy:{mode:'enforce'},argv:['sh'],backend:'native',
    runKernel:async options => {
      selected = options.backend;
      throw Object.assign(new Error('private diagnostic'),{code:'KERNEL_BACKEND_UNAVAILABLE',publicNext:'Check the selected backend.'});
    }});
  assert.equal(selected, 'native');
  assert.deepEqual(result.refused, {code:'KERNEL_BACKEND_UNAVAILABLE',publicNext:'Check the selected backend.'});
  assert.equal(result.kernel,null);
  assert.notEqual(result.exitCode,0);
});
