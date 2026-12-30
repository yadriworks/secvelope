// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// TEST ONLY: shared pieces of the connect suites (test/cli/connect-lock.test.js and
// test/cli/connect-loopback.test.js). A fake `security` tool first on PATH stands in for the macOS
// Keychain (test/fixtures/mcp-config/fake-security.cjs), so no test touches a real keychain; the CLI runs
// as a child process, with the presence check answered by test/helpers/human-present.cjs only when a test
// asks for it.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');

const CLI = path.resolve(__dirname, '..', '..', 'packages', 'cli', 'bin', 'secvelope.cjs');
const HUMAN_PRESENT = path.join(__dirname, 'human-present.cjs');

function tmp(t, prefix) {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

// A keychain stand-in: { env (PATH and FAKE_SECURITY_DIR set), items(), calls() }.
function fakeKeychain(t) {
  const dir = tmp(t, 'secvelope-connect-keychain-');
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  const source = fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'mcp-config', 'fake-security.cjs'), 'utf8');
  fs.writeFileSync(path.join(bin, 'security'), `#!${process.execPath}\n${source}`, { mode: 0o755 });
  const items = () => fs.existsSync(path.join(dir, 'items.json')) ? JSON.parse(fs.readFileSync(path.join(dir, 'items.json'), 'utf8')) : {};
  const calls = () => fs.existsSync(path.join(dir, 'calls.jsonl'))
    ? fs.readFileSync(path.join(dir, 'calls.jsonl'), 'utf8').trim().split('\n').filter(Boolean).map(row => JSON.parse(row)) : [];
  return { env: { PATH: `${bin}${path.delimiter}${process.env.PATH}`, FAKE_SECURITY_DIR: dir }, items, calls };
}

// Runs the CLI: { code, stdout, stderr, ms }. human: true preloads the presence stand-in.
function secvelope(args, { input = '', env = {}, human = false, timeoutMs = 60000 } = {}) {
  return new Promise((resolve, reject) => {
    const started = process.hrtime.bigint();
    const argv = [...(human ? ['--require', HUMAN_PRESENT] : []), CLI, ...args];
    // The test runner's own agent markers would make every presence check refuse for that reason; the
    // suites decide presence themselves (the stub parent or the preload).
    const base = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(?:CLAUDECODE|CLAUDE_CODE_|AI_AGENT|CURSOR_|CODEX_|GEMINI_CLI)/.test(name)));
    const child = spawn(process.execPath, argv, { env: { ...base, SECVELOPE_TOKEN: '', NO_COLOR: '1', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`CLI_TIMEOUT ${args.slice(0, 2).join(' ')}`)); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr, ms: Number(process.hrtime.bigint() - started) / 1e6 }); });
    child.stdin.end(input);
  });
}

// An initialized project (enforce, default template) whose service is stopped when the test ends.
async function project(t, { mode = 'enforce' } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-connect-project-')));
  // after hooks run in registration order. Keep runtime.json available until stop completes;
  // an unexpected shutdown failure must fail cleanup and leave its state available for recovery.
  t.after(async () => {
    const stopped = await secvelope(['stop', '--project', root, '--json']);
    if (stopped.code !== 0) {
      assert.equal(JSON.parse(stopped.stderr).error, 'SECVELOPE_SERVICE_NOT_RUNNING', stopped.stderr);
    }
    fs.rmSync(root, { recursive: true, force: true });
  });
  for (const [name, text] of [['README.md', '# demo\n'], ['src/app.py', 'print("hi")\n'], ['.env', 'TOKEN=x\n']]) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
  await state.initialize(root, { mode });
  return root;
}

function connectionFile(root) { return path.join(root, '.secvelope', 'remote.json'); }

module.exports = { CLI, HUMAN_PRESENT, tmp, fakeKeychain, secvelope, project, connectionFile };
