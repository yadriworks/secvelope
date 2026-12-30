// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');

const root = path.resolve(__dirname, '..');
const bin = path.join(root, 'packages', 'cli', 'bin', 'secvelope.cjs');

function runCli(args, { cwd = root, input = null, env = process.env } = {}) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [bin, ...args], { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', d => { stdout += d; });
    child.stderr.on('data', d => { stderr += d; });
    if (input !== null) child.stdin.end(typeof input === 'string' ? input : JSON.stringify(input));
    else child.stdin.end();
    child.on('close', code => resolve({ code, stdout, stderr }));
  });
}

test('discoverProjectRoot walks upward to .secvelope/ and stops before $HOME and /', t => {
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-sub-')));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const fakeHome = path.join(tmp, 'home');
  const proj = path.join(fakeHome, 'work', 'repo');
  const nested = path.join(proj, 'src', 'api', 'v1');
  fs.mkdirSync(nested, { recursive: true });
  fs.mkdirSync(path.join(proj, '.secvelope'), { recursive: true });
  fs.writeFileSync(path.join(proj, '.secvelope', 'policy.json'), '{}');

  assert.equal(state.discoverProjectRoot(nested, fakeHome), proj);
  assert.equal(state.discoverProjectRoot(proj, fakeHome), proj);

  // A stray .secvelope/ directly in $HOME (like ~/.secvelope/native) must NEVER be discovered as a project root.
  const other = path.join(fakeHome, 'uninitialized', 'sub');
  fs.mkdirSync(other, { recursive: true });
  fs.mkdirSync(path.join(fakeHome, '.secvelope'), { recursive: true });
  fs.writeFileSync(path.join(fakeHome, '.secvelope', 'config.json'), '{}');
  assert.equal(state.discoverProjectRoot(other, fakeHome), other);
  assert.equal(state.discoverProjectRoot(fakeHome, fakeHome), fakeHome);
});

test('secvelope check, status, and verify work from nested subfolders and --project overrides discovery', async t => {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-subcli-')));
  const other = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-other-')));
  t.after(async () => {
    await runCli(['stop', '--project', project, '--json']).catch(() => {});
    fs.rmSync(project, { recursive: true, force: true });
    fs.rmSync(other, { recursive: true, force: true });
  });
  fs.mkdirSync(path.join(project, 'src', 'nested'), { recursive: true });
  fs.writeFileSync(path.join(project, 'src', 'nested', 'index.js'), 'module.exports = 1;\n');
  fs.writeFileSync(path.join(project, '.env'), 'SECRET=1\n');

  const init = await runCli(['init', '--project', project, '--template', 'default', '--mode', 'enforce', '--no-hooks', '--json']);
  assert.equal(init.code, 0, init.stderr);

  const subDir = path.join(project, 'src', 'nested');

  // status from nested subfolder discovers project root
  const st = await runCli(['status', '--json'], { cwd: subDir });
  assert.equal(st.code, 0, st.stderr);
  assert.equal(JSON.parse(st.stdout).project, project);

  // verify from nested subfolder discovers project root
  const ver = await runCli(['verify', '--json'], { cwd: subDir });
  assert.equal(ver.code, 0, ver.stderr);
  assert.equal(JSON.parse(ver.stdout).valid, true);

  // check from nested subfolder allows relative project file and denies ../../.env
  const allowRead = await runCli(['check', '--json'], { cwd: subDir, input: { tool: 'read', path: 'index.js' } });
  assert.equal(allowRead.code, 0, allowRead.stderr);
  assert.equal(JSON.parse(allowRead.stdout).decision, 'allow');

  const denyEnv = await runCli(['check', '--json'], { cwd: subDir, input: { tool: 'read', path: '../../.env' } });
  assert.equal(denyEnv.code, 2, denyEnv.stderr);
  assert.equal(JSON.parse(denyEnv.stdout).code, 'PATH_READDENY');

  // --project explicitly overrides upward discovery
  const override = await runCli(['status', '--project', other, '--json'], { cwd: subDir });
  assert.notEqual(override.code, 0, 'explicit --project pointing to uninitialized folder must not walk up');
});

test('examples/shell/secvelope-guard.sh from a nested subfolder discovers the project root without --project', { skip: process.platform === 'win32' && 'secvelope-guard.sh is a POSIX /bin/sh script' }, async t => {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-guard-sub-')));
  t.after(async () => {
    await runCli(['stop', '--project', project, '--json']).catch(() => {});
    fs.rmSync(project, { recursive: true, force: true });
  });
  const subDir = path.join(project, 'src', 'nested');
  fs.mkdirSync(subDir, { recursive: true });
  fs.writeFileSync(path.join(project, '.env'), 'SECRET=1\n');
  const init = await runCli(['init', '--project', project, '--template', 'default', '--mode', 'enforce', '--no-hooks', '--json']);
  assert.equal(init.code, 0, init.stderr);

  const guard = path.join(root, 'examples', 'shell', 'secvelope-guard.sh');
  const wrapper = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-guard-bin-'));
  t.after(() => fs.rmSync(wrapper, { recursive: true, force: true }));
  fs.writeFileSync(path.join(wrapper, 'secvelope'), "#!/bin/sh\nexec '" + process.version + "'\n", { mode: 0o755 });
  fs.writeFileSync(path.join(wrapper, 'secvelope'), '#!/bin/sh\nexec ' + JSON.stringify(process.execPath) + ' ' + JSON.stringify(bin) + ' "$@"\n', { mode: 0o755 });
  const env = { PATH: wrapper + ':' + path.dirname(process.execPath) + ':/usr/bin:/bin' };
  const runGuard = (args, extraEnv = {}) => new Promise(resolve => {
    const child = spawn('/bin/sh', [guard, ...args], { cwd: subDir, env: { ...env, ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', d => { stdout += d; });
    child.stderr.on('data', d => { stderr += d; });
    child.on('close', code => resolve({ code, stdout, stderr }));
  });

  // No --project and no SECVELOPE_PROJECT: the guard lets secvelope check find the ancestor .secvelope.
  const allowed = await runGuard(['--', 'pwd']);
  assert.equal(allowed.code, 0, allowed.stderr);
  assert.equal(allowed.stdout.trim(), subDir, 'without an explicit project the command runs in the calling subfolder');

  const denied = await runGuard(['--', 'cat', '../../.env']);
  assert.equal(denied.code, 2, denied.stderr);
  assert.equal(denied.stdout, '');
  assert.match(denied.stderr, /PATH_READDENY/);

  // An explicit project still reaches the same gate.
  const explicit = await runGuard(['--project', project, '--', 'pwd']);
  assert.equal(explicit.code, 0, explicit.stderr);
  assert.equal(explicit.stdout.trim(), project, 'an explicit --project runs the command in that project');
  const viaEnv = await runGuard(['--', 'pwd'], { SECVELOPE_PROJECT: project });
  assert.equal(viaEnv.code, 0, viaEnv.stderr);
  assert.equal(viaEnv.stdout.trim(), project);
});
