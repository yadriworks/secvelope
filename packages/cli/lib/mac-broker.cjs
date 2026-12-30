// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { spawnSync, spawn } = require('node:child_process');
const { stripVTControlCharacters } = require('node:util');
const { createInterface } = require('node:readline/promises');

const service = 'ai.yadriworks.secvelope.claude.subscription.v1';
const lifetime = 360 * 86400000;
const requirement = 'anchor apple generic and identifier "com.anthropic.claude-code" and certificate leaf[subject.OU] = "Q6L2SF6YDW"';
const tokenForm = /^sk-ant-oat[0-9]{1,3}-[A-Za-z0-9._~-]{24,512}$/;
const systemEnv = { PATH: '/usr/bin:/bin', LANG: 'C' };

function identity(file) {
  const s = fs.lstatSync(file, { bigint: true });
  if (!s.isFile() || (s.mode & 0o022n)) throw Error('Expected a trusted native Claude installation.');
  return [s.dev, s.ino, s.ctimeNs, s.size].join(':');
}

// Check before the host runs any authentication code and again by file
// identity at dispatch. A custom executable cannot request a saved login.
function verifyClient(file) {
  const id = identity(file);
  const result = spawnSync('/usr/bin/codesign', ['-v', '--strict', '-R=' + requirement, file],
    { cwd: '/', stdio: 'ignore', timeout: 30000, env: systemEnv });
  if (result.status !== 0) throw Error('Install the signed native Claude Code client from Anthropic.');
  const unchanged = () => {
    if (identity(file) !== id) throw Error('Claude Code changed during startup. Restart Secvelope.');
  };
  unchanged();
  return unchanged;
}

// Never consult Claude's own Keychain entries. The account identifies one
// project enrollment. No project-controlled string enters security's stdin.
function keychain(root, enrollmentId) {
  const account = createHash('sha256').update(JSON.stringify([root, enrollmentId])).digest('hex');
  const match = ['-a', account, '-s', service];
  function invoke(args, input, missing = false) {
    const result = spawnSync('/usr/bin/security', args, {
      cwd: '/', env: systemEnv, input, stdio: ['pipe', 'pipe', 'ignore'], timeout: 30000, maxBuffer: 4096
    });
    if (missing && result.status === 44) return null;
    if (result.status !== 0) throw Error('Secvelope could not access its login item. Check your macOS Keychain and retry.');
    return result.stdout;
  }
  function read() {
    const bytes = invoke(['find-generic-password', ...match, '-w'], undefined, true);
    if (!bytes) return null;
    try {
      const [expires, value, ...extra] = bytes.toString().trim().split(':');
      if (extra.length || !/^\d{13}$/.test(expires) || !tokenForm.test(value))
        throw Error('Invalid Secvelope login item. Retry with SECVELOPE_MAC_AUTH=renew.');
      return { expires: Number(expires), value };
    } finally { bytes.fill(0); }
  }
  return {
    read,
    save({ expires, value }) {
      if (!Number.isSafeInteger(expires) || !/^\d{13}$/.test(String(expires)) || !tokenForm.test(value))
        throw Error('Invalid Claude subscription result.');
      // security -i reads a fixed command privately. Never put the token in argv.
      const input = Buffer.from('add-generic-password -U -a ' + account + ' -s ' + service + ' -w ' + expires + ':' + value + '\n');
      try { invoke(['-i'], input); } finally { input.fill(0); }
      const saved = read();
      if (!saved || saved.value !== value || saved.expires !== expires)
        throw Error('Could not verify the saved Secvelope login. Nothing started.');
    },
    forget() { invoke(['delete-generic-password', ...match], undefined, true); }
  };
}

function extractSubscription(text) {
  // A terminal redraw may repeat the same result. Keep line boundaries
  // and tolerate wrapping of a long token in a narrow terminal.
  const output = stripVTControlCharacters(text).replace(/\r/g, '');
  const lines = output.split('\n').map(line => line.trim());
  const values = new Set();
  for (let i = 0; i < lines.length; i++) {
    const match = /(?:^|\s)(sk-ant-oat[0-9]{1,3}-[A-Za-z0-9._~-]+)$/.exec(lines.at(i));
    if (!match) continue;
    let token = match[1];
    while (token.length < 525 && /^(?!sk-ant-)[A-Za-z0-9._~-]+$/.test(lines.at(i + 1) || ''))
      token += lines.at(++i);
    if (tokenForm.test(token)) values.add(token);
  }
  if (values.size !== 1) throw Error('Claude did not return a usable subscription. Retry or use SECVELOPE_MAC_AUTH=subscription.');
  return values.values().next().value;
}

async function confirmBrowser(signal) {
  const terminal = createInterface({ input: process.stdin, output: process.stderr, terminal: true, historySize: 0 });
  const abort = new AbortController();
  const cancel = () => abort.abort();
  signal.addEventListener('abort', cancel, { once: true });
  terminal.once('SIGINT', cancel);
  terminal.once('close', cancel);
  try {
    if (signal.aborted) return false;
    const answer = await terminal.question(
      'Sign in with your Claude subscription. Secvelope saves a long-lived token for this project in macOS Keychain.\n' +
      'Press Return to open your browser, or type cancel to stop > ', { signal: abort.signal });
    return answer === '';
  } catch { return false; }
  finally {
    signal.removeEventListener('abort', cancel);
    terminal.close();
    process.stdin.pause();
  }
}

// The only host-side Claude command is the signed subscription setup flow.
// No project, inherited shell config, service credentials or model prompts.
function browserLogin(file, cwd, signal) {
  const env = {
    ...systemEnv, HOME: cwd, TMPDIR: cwd, CLAUDE_CODE_TMPDIR: cwd, CLAUDE_CONFIG_DIR: path.join(cwd, '.claude'),
    DISABLE_AUTOUPDATER: '1', CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', NO_COLOR: '1',
    TERM: 'xterm-256color', SHELL: '/bin/bash', LANG: 'en_US.UTF-8'
  };
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(Error('Sign-in cancelled.'));
    // Claude's interactive setup may wait indefinitely without a terminal.
    // BSD script provides a private PTY. Discard the transcript in /dev/null.
    const args = ['--setting-sources', '', '--strict-mcp-config', 'setup-token'];
    const tty = !!process.stdin.isTTY;
    const saved = tty && spawnSync('/bin/stty', ['-g'], {
      stdio: ['inherit', 'pipe', 'ignore'], encoding: 'utf8', env: systemEnv
    });
    if (tty && (saved.status !== 0 || !saved.stdout.trim())) return reject(Error('Open a terminal for sign-in.'));
    const child = spawn(tty ? '/usr/bin/script' : file, tty ? ['-q', '/dev/null', file, ...args] : args, {
      cwd, env, detached: true, stdio: [tty ? 'inherit' : 'ignore', 'pipe', 'pipe']
    });
    let failure, size = 0;
    const chunks = [];
    const stop = message => {
      failure ||= message;
      if (child.pid) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); }
      }
    };
    const cancel = () => stop('Sign-in cancelled.');
    const timeout = setTimeout(() => stop('Claude sign-in timed out. Run secvelope run claude again.'), 180000);
    signal.addEventListener('abort', cancel, { once: true });
    child.once('error', () => { failure = 'Claude sign-in could not start.'; });
    for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => {
      size += chunk.length;
      if (size > 262144) return stop('Unexpected sign-in response.');
      chunks.push(chunk);
    });
    child.once('close', code => {
      clearTimeout(timeout);
      if (tty) spawnSync('/bin/stty', [saved.stdout.trim()], {
        stdio: ['inherit', 'ignore', 'ignore'], env: systemEnv
      });
      signal.removeEventListener('abort', cancel);
      try {
        if (failure || code !== 0 || signal.aborted) throw Error(failure || 'Browser sign-in did not complete. Retry secvelope run claude.');
        resolve(extractSubscription(chunks.map(chunk => chunk.toString()).join('')));
      } catch (error) { reject(error); }
      finally { for (const chunk of chunks) chunk.fill(0); }
    });
  });
}

async function authorize({ store, renew, signal, confirm, login, check, now = Date.now }) {
  const saved = renew ? null : store.read();
  if (signal.aborted) throw Error('Sign-in cancelled.');
  if (saved && saved.expires > now()) return Buffer.from(saved.value);
  if (!(await confirm(signal)) || signal.aborted) throw Error('Sign-in cancelled.');
  check();
  const value = await login(signal);
  if (signal.aborted || !tokenForm.test(value)) throw Error('Claude sign-in did not complete.');
  check();
  store.save({ expires: now() + lifetime, value });
  return Buffer.from(value);
}

async function browserSubscription({ root, enrollmentId, executable, dir, signal, renew, check }) {
  const store = keychain(root, enrollmentId);
  return authorize({
    store, renew, signal, check, confirm: confirmBrowser,
    login: abort => {
      process.stderr.write('Approve Claude access in your browser. Ctrl-C cancels.\n');
      return browserLogin(executable, fs.mkdtempSync(path.join(dir, 'sign-in-')), abort);
    }
  });
}
module.exports = { browserSubscription, verifyClient, keychain, authorize, extractSubscription, browserLogin };
