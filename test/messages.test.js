// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { posixSh } = require('./posix-shell');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');
const { describeError, MESSAGE_CODES } = require('../packages/cli/lib/messages.cjs');
const { describeKernelError, KERNEL_MESSAGE_CODES } = require('../packages/cli/lib/kernel-messages.cjs');

const root = path.resolve(__dirname, '..');
const NOT_REFUSAL_CODES = new Set(['SECVELOPE_TOKEN', 'SECVELOPE_HOOK_DEADLINE_MS', 'SECVELOPE_CHECK_DEADLINE_MS', 'SECVELOPE_AGENT', 'SECVELOPE_SESSION', 'SECVELOPE_SIDECAR_TOKEN', 'SECVELOPE_KEY_DIR', 'SECVELOPE_APPROVAL_TOKEN', 'SECVELOPE_SENTINEL_TOKEN', 'SECVELOPE_OTLP_ENDPOINT', 'SECVELOPE_OTLP_HEADERS', 'SECVELOPE_OTLP_BEARER_TOKEN', 'SECVELOPE_OTLP_API_KEY', 'SECVELOPE_OTLP_BATCH_SIZE', 'SECVELOPE_OTLP_FLUSH_MS', 'SECVELOPE_OTLP_MAX_RETRIES']);
const CLI_PATTERN = /['"`]((?:SECVELOPE|REMOTE|RECEIPT|E)_[A-Z0-9_]+)['"`]/g;
const POLICY_PATTERN = /['"`](POLICY_[A-Z0-9_]+)['"`]/g;
const KERNEL_PATTERN = /['"`](KERNEL_[A-Z0-9_]+)['"`]/g;

function codesIn(source, pattern) { return new Set(Array.from(source.matchAll(pattern), match => match[1])); }
function read(...parts) { return fs.readFileSync(path.join(root, ...parts), 'utf8'); }
function scanned() {
  const found = new Set();
  const add = codes => { for (const code of codes) if (!NOT_REFUSAL_CODES.has(code)) found.add(code); };
  add(codesIn(read('packages/cli/bin/secvelope.cjs'), CLI_PATTERN));
  const lib = path.join(root, 'packages/cli/lib');
  for (const name of fs.readdirSync(lib)) {
    if (!name.endsWith('.cjs') || name === 'kernel-messages.cjs' || name === 'messages.cjs') continue;
    add(codesIn(fs.readFileSync(path.join(lib, name), 'utf8'), CLI_PATTERN));
  }
  const policy = path.join(root, 'packages/core/src/policy');
  for (const name of fs.readdirSync(policy)) {
    if (name.endsWith('.js')) add(codesIn(fs.readFileSync(path.join(policy, name), 'utf8'), POLICY_PATTERN));
  }
  for (const name of fs.readdirSync(lib)) if (/^kernel(?:-[a-z]+)*\.cjs$/.test(name) && !name.endsWith('messages.cjs')) add(codesIn(fs.readFileSync(path.join(lib, name), 'utf8'), KERNEL_PATTERN));
  // The receipt store's closed set of codes reaches the CLI through state.cjs, the local service and verify.
  add(codesIn(read('packages/core/src/receipts/errors.js'), CLI_PATTERN));
  return found;
}

test('every refusal code the CLI can print has a sentence and a next step', () => {
  const found = scanned();
  assert.ok(found.size >= 124, `expected at least 124 codes, saw ${found.size}`);
  for (const sentinel of ['REMOTE_AUTH_REJECTED', 'SECVELOPE_ORIGIN_DENIED', 'E_EVENTS_TARGET_INVALID', 'E_SECVELOPE', 'POLICY_INVALID', 'KERNEL_VM_DISCOVERY_FAILED',
    'RECEIPT_RECOVERY_REQUIRED', 'RECEIPT_LOCK_BUSY', 'RECEIPT_CUT_INVALID', 'RECEIPT_CUT_MISMATCH']) {
    assert.ok(found.has(sentinel), `the scan must see ${sentinel}`);
  }
  const known = new Set([...MESSAGE_CODES, ...KERNEL_MESSAGE_CODES]);
  assert.deepEqual(Array.from(found).filter(code => !known.has(code)), []);
  for (const code of MESSAGE_CODES) {
    const { message, next } = describeError(code);
    assert.ok(message.length > 20, `${code}: message`);
    assert.match(message, /[.!]$/, `${code}: message must be a sentence`);
    assert.ok(next.length > 10, `${code}: next`);
    assert.doesNotMatch(message, /could not complete the operation/);
  }
});

test('the guard catches a new unmessaged code', () => {
  const found = codesIn("throw failure('SECVELOPE_SOMETHING_NEW');", CLI_PATTERN);
  assert.ok(found.has('SECVELOPE_SOMETHING_NEW'));
  assert.equal(MESSAGE_CODES.includes('SECVELOPE_SOMETHING_NEW'), false);
});

test('kernel codes resolve through the same entry point', () => {
  for (const code of KERNEL_MESSAGE_CODES) assert.deepEqual(describeError(code), describeKernelError(code));
  assert.match(describeError('KERNEL_CREATION_DENY_CONFLICT', { prefix: 'drafts', pattern: 'drafts/**', kind: 'write' }).message,
    /covers the creation-granted subtree "drafts" outright/);
});

test('an unknown code still gets a sentence and a next step', () => {
  const described = describeError('ENOENT');
  assert.deepEqual(Object.keys(described).sort(), ['message', 'next']);
  assert.ok(described.message.includes('ENOENT'));
  assert.ok(described.next.length > 10);
});

test('the unexpected .secvelope entry is named', () => {
  assert.ok(describeError('SECVELOPE_STATE_UNKNOWN', { name: '.DS_Store' }).message.includes('".DS_Store"'));
  assert.equal(describeError('SECVELOPE_STATE_UNKNOWN').message, 'The .secvelope directory contains a file Secvelope did not create.');
  assert.match(describeError('SECVELOPE_PROJECT_LAYOUT').next, /Rename that file/);
});

test('every content-guardrail reason code has a sentence: a denial says denied, an advisory says recorded without blocking', () => {
  const { GUARDRAIL_CODES } = require('../packages/core/src/gate/guardrails.js');
  const found = new Set();
  for (const name of ['guardrails.js', 'evaluate.js']) for (const match of read('packages/core/src/gate', name).matchAll(/'(GUARDRAIL_[A-Z_]+)'/g)) found.add(match[1]);
  assert.deepEqual(Array.from(found).sort(), [...GUARDRAIL_CODES].sort());
  const advisories = new Set(['GUARDRAIL_PII_LOCAL', 'GUARDRAIL_PII_AUDIT', 'GUARDRAIL_INJECTION_AUDIT', 'GUARDRAIL_CONTENT_UNSAFE_AUDIT', 'GUARDRAIL_UNSCANNED']);
  for (const code of GUARDRAIL_CODES) {
    assert.ok(MESSAGE_CODES.includes(code), code);
    const { message, next } = describeError(code);
    assert.match(message, advisories.has(code) ? /^Secvelope recorded the call without blocking it: / : /^Secvelope denied the call: /, code);
    assert.match(message, /\.$/, code);
    assert.ok(next.length > 10, code);
    assert.doesNotMatch(`${message} ${next}`, /has no description yet/, code);
  }
  assert.match(describeError('GUARDRAIL_LIMIT_EXCEEDED').message, /denied in every mode/);
  assert.match(describeError('GUARDRAIL_PII').message, /calls that can send data off the machine/);
});

// Regression: the one-line installer run from the home folder (a fresh terminal starts there), and
// secvelope init run in the home folder. ~/.secvelope holds Secvelope's own user-level runtime files,
// so the home folder is never set up as a project.
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const installer = path.join(root, 'scripts/install.sh');

// The installer's demo checks start the project's local `secvelope serve` service, which outlives
// the installer; stop every service whose install or project lives under the fixture before removing it.
// Linux lists processes and their argv under /proc; macOS has no /proc, so ps lists them there.
function listProcesses() {
  if (fs.existsSync('/proc')) {
    const out = [];
    for (const name of fs.readdirSync('/proc')) {
      if (!/^[0-9]+$/.test(name)) continue;
      try { out.push({ pid: Number(name), args: fs.readFileSync('/proc/' + name + '/cmdline', 'utf8').split('\0') }); } catch { /* exited */ }
    }
    return out;
  }
  const { spawnSync } = require('node:child_process');
  // ps prints one command text per process with no argument boundaries, so keep it intact.
  const ps = spawnSync('ps', ['-Aww', '-o', 'pid=,command='], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (ps.status !== 0) return [];
  return ps.stdout.split('\n').map(line => line.trim()).filter(Boolean).map(line => {
    const m = /^(\d+)\s+(.*)$/.exec(line);
    return m ? { pid: Number(m[1]), text: m[2] } : null;
  }).filter(Boolean);
}
// True for the path itself or anything beneath it; a sibling sharing the name prefix does not match.
function pathWithin(dir, value) { return value === dir || value.startsWith(dir + '/'); }
const NODE_FLAG = '--disable-sigusr1';
const SCRIPT_MARK = '/bin/secvelope.cjs';
// Linux: structured argv of `<node> [--disable-sigusr1] <.../bin/secvelope.cjs> serve [--project <dir>]`.
// The service runs with this suite's own Node executable.
function argvServesUnder(dir, args) {
  if (args[0] !== process.execPath) return false;
  const at = args.indexOf('serve');
  if (at < 2 || (at > 2 && (at !== 3 || args[1] !== NODE_FLAG))) return false;
  const script = args.at(at - 1);
  if (!script.startsWith('/') || !script.endsWith(SCRIPT_MARK)) return false;
  const pi = args.indexOf('--project', at), project = pi >= 0 ? args.at(pi + 1) || '' : '';
  return pathWithin(dir, script) || pathWithin(dir, project);
}
// macOS: the intact command text, `<node> [--disable-sigusr1] <.../bin/secvelope.cjs> serve [--project <dir>]`,
// matched with literal markers. The script and project paths may contain spaces.
function textServesUnder(dir, text) {
  let rest = process.execPath + ' ';
  if (!text.startsWith(rest)) return false;
  rest = text.slice(rest.length);
  if (rest.startsWith(NODE_FLAG + ' ')) rest = rest.slice(NODE_FLAG.length + 1);
  const end = rest.indexOf(SCRIPT_MARK + ' serve');
  if (!rest.startsWith('/') || end < 0) return false;
  const script = rest.slice(0, end + SCRIPT_MARK.length);
  const after = rest.slice(script.length + ' serve'.length);
  if (after !== '' && !after.startsWith(' --')) return false;
  const project = after.startsWith(' --project ') ? after.slice(' --project '.length) : '';
  return pathWithin(dir, script) || pathWithin(dir, project);
}
function servesUnder(dir, proc) { return proc.args ? argvServesUnder(dir, proc.args) : textServesUnder(dir, proc.text); }
function stopServicesUnder(dir) {
  for (const proc of listProcesses()) {
    if (servesUnder(dir, proc)) { try { process.kill(proc.pid, 'SIGTERM'); } catch {} }
  }
}

test('service matcher takes only serve commands under the exact fixture directory, spaces included', () => {
  const dir = '/volume/a b/secvelope-home-abc';
  const script = `${dir}/.local/lib/node_modules/@scope/secvelope-cli/bin/secvelope.cjs`;
  const other = '/opt/secvelope/bin/secvelope.cjs';
  const node = process.execPath;
  const flag = '--disable-sigusr1';
  // Installed script under the fixture, project elsewhere; with and without the flag.
  assert.equal(textServesUnder(dir, `${node} ${flag} ${script} serve --project /volume/a b/other/app`), true);
  assert.equal(textServesUnder(dir, `${node} ${script} serve --project /volume/a b/other/app`), true);
  // Project under the fixture, installed script elsewhere.
  assert.equal(textServesUnder(dir, `${node} ${flag} ${other} serve --project ${dir}/proj one`), true);
  assert.equal(textServesUnder(dir, `${node} ${other} serve --project ${dir}`), true);
  // Executable alone under the fixture does not own the service.
  assert.equal(textServesUnder(dir, `${node} ${flag} ${other} serve --project /volume/a b/other/app`), false);
  // Sibling prefix, other subcommand, unknown flag, shell wrapper, other program.
  assert.equal(textServesUnder(dir, `${node} ${flag} ${dir}-2/bin/secvelope.cjs serve --project ${dir}-2/proj`), false);
  assert.equal(textServesUnder(dir, `${node} ${flag} ${script} status --project ${dir}/proj`), false);
  assert.equal(textServesUnder(dir, `${node} --other-flag ${script} serve`), false);
  assert.equal(textServesUnder(dir, `/bin/sh -c ${node} ${flag} ${script} serve`), false);
  assert.equal(textServesUnder(dir, `/bin/sh ${script} serve`), false);
  assert.equal(textServesUnder(dir, `/usr/bin/vim ${dir}/notes serve`), false);
  assert.equal(textServesUnder(dir, '/usr/sbin/cupsd -l'), false);
  // Linux structured argv keeps its boundaries and the optional flag.
  assert.equal(argvServesUnder(dir, [node, flag, script, 'serve', '--project', '/elsewhere']), true);
  assert.equal(argvServesUnder(dir, [node, script, 'serve']), true);
  assert.equal(argvServesUnder(dir, [node, flag, other, 'serve', '--project', dir + '/p q']), true);
  assert.equal(argvServesUnder(dir, [node, flag, other, 'serve', '--project', '/elsewhere']), false);
  assert.equal(argvServesUnder(dir, [node, flag, dir + '-2/bin/secvelope.cjs', 'serve', '--project', dir + '-2']), false);
  assert.equal(argvServesUnder(dir, ['/bin/sh', script, 'serve']), false);
});
function tmp(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => { stopServicesUnder(dir); fs.rmSync(dir, { recursive: true, force: true }); });
  return dir;
}
function install(cwd, home, prefix, extraPath) {
  const env = { ...process.env, HOME: home, PATH: (extraPath ? extraPath + ':' : '') + process.env.PATH };
  delete env.SECVELOPE_PROJECT;
  return spawnSync(posixSh, [installer, '--source', root, '--profile', 'developer', '--prefix', prefix], { cwd, env, encoding: 'utf8', timeout: 300000 });
}
function userRuntimeHome(t) {
  const home = tmp(t, 'secvelope-home-');
  fs.chmodSync(home, 0o700);
  for (const d of ['.secvelope', '.secvelope/native', '.secvelope/kernel-tests']) { fs.mkdirSync(path.join(home, d)); fs.chmodSync(path.join(home, d), 0o700); }
  fs.writeFileSync(path.join(home, '.secvelope/kernel-vm-owner.json'), '{}\n', { mode: 0o600 });
  return home;
}
function listing(dir) { return fs.readdirSync(dir).sort(); }

for (const preexisting of [true, false]) {
  test('installer run from the home folder ' + (preexisting ? 'with' : 'without') + ' ~/.secvelope sets up no project there and demos a sample project', { skip: process.platform === 'win32' && 'POSIX installer. PowerShell installation is exercised in platform-windows.' }, t => {
    const home = preexisting ? userRuntimeHome(t) : tmp(t, 'secvelope-home-');
    const before = listing(home);
    const beforeState = preexisting ? listing(path.join(home, '.secvelope')) : null;
    const result = install(home, home, path.join(home, '.local'));
    const out = result.stdout + result.stderr;
    assert.equal(result.status, 0, out);
    assert.ok(fs.existsSync(path.join(home, '.local/bin/secvelope')), 'CLI installed');
    assert.ok(fs.existsSync(path.join(home, '.local/share/secvelope/starters')), 'starters copied');
    assert.equal(fs.existsSync(path.join(home, '.git')), false, 'no ~/.git');
    assert.equal(fs.existsSync(path.join(home, '.secvelope-starter')), false, 'no ~/.secvelope-starter');
    if (preexisting) assert.deepEqual(listing(path.join(home, '.secvelope')), beforeState, '~/.secvelope untouched');
    else assert.equal(fs.existsSync(path.join(home, '.secvelope')), false, 'no ~/.secvelope created');
    assert.deepEqual(listing(home).filter(n => n !== '.local' && n !== '.npm'), before, 'nothing else created in the home folder');
    assert.match(out, /is your home directory, not a project folder/);
    assert.match(out, /Demo \(developer profile, sample project\):/);
    assert.match(out, /"path":"README\.md"\}\s+allow/);
    assert.match(out, /"command":"git status"\}\s+allow/);
    assert.match(out, /"path":"\.env"\}\s+deny/);
    assert.match(out, /"command":"rm -rf \/"\}\s+deny/);
    assert.match(out, /ok \d+ receipts verified offline/);
    assert.doesNotMatch(out, /SECVELOPE_STATE_/);
    assert.match(out, /cd into a project folder and run:\s+secvelope init --mode enforce/);
    assert.doesNotMatch(out, /Secvelope is set up for the/);
  });
}

for (const agent of ['claude', 'codex']) {
test(agent + ' installer run in a project folder initializes it and the demo shows allow, deny and verify ok', { skip: process.platform === 'win32' && 'POSIX installer. PowerShell installation is exercised in platform-windows.' }, t => {
  const home = tmp(t, 'secvelope-home-');
  const project = tmp(t, 'secvelope-proj-');
  fs.mkdirSync(path.join(project, '.' + agent));
  fs.writeFileSync(path.join(project, 'README.md'), '# app\n');
  const result = install(project, home, path.join(home, '.local'));
  const out = result.stdout + result.stderr;
  assert.equal(result.status, 0, out);
  assert.equal(JSON.parse(fs.readFileSync(path.join(project, '.secvelope/policy.json'))).version, agent + '-default@1');
  assert.match(out, /Demo \(developer profile\):/);
  assert.match(out, /"path":"README\.md"\}\s+allow/);
  assert.match(out, /"path":"\.env"\}\s+deny/);
  assert.match(out, /ok \d+ receipts verified offline/);
  assert.match(out, /Secvelope is set up for the developer profile/);
});

}

test('installer in a project whose .secvelope cannot be read reports the state error and exits non-zero', { skip: process.platform === 'win32' && 'POSIX installer. PowerShell installation is exercised in platform-windows.' }, t => {
  const home = tmp(t, 'secvelope-home-');
  const project = tmp(t, 'secvelope-proj-');
  fs.mkdirSync(path.join(project, '.secvelope'), { mode: 0o700 });
  fs.writeFileSync(path.join(project, '.secvelope/stray.txt'), 'x', { mode: 0o600 });
  const result = install(project, home, path.join(home, '.local'));
  const out = result.stdout + result.stderr;
  assert.notEqual(result.status, 0, out);
  assert.match(out, /SECVELOPE_STATE_UNKNOWN/);
  assert.match(out, /stray\.txt/);
  assert.doesNotMatch(out, /Secvelope is set up for the/);
});

test('installer warns when another secvelope earlier on PATH shadows the installed one', { skip: process.platform === 'win32' && 'POSIX installer. PowerShell installation is exercised in platform-windows.' }, t => {
  const home = tmp(t, 'secvelope-home-');
  const other = tmp(t, 'secvelope-other-');
  fs.writeFileSync(path.join(other, 'secvelope'), '#!/bin/sh\necho 0.0.0\n', { mode: 0o755 });
  const project = tmp(t, 'secvelope-proj-');
  const result = install(project, home, path.join(home, '.local'), other);
  const out = result.stdout + result.stderr;
  assert.equal(result.status, 0, out);
  const expected = require('../packages/cli/package.json').version;
  const warning = out.split('\n').find(line => line.startsWith("Warning: 'secvelope' on your PATH runs "));
  assert.ok(warning, out);
  assert.match(warning, /secvelope-other-.*not the secvelope /);
  assert.ok(warning.includes('not the secvelope ' + expected + ' '), warning);
});

test('secvelope init in the home folder gives a clear, actionable error', t => {
  for (const preexisting of [true, false]) {
    const home = preexisting ? userRuntimeHome(t) : tmp(t, 'secvelope-home-');
    const result = spawnSync(process.execPath, [cli, 'init'], { cwd: home, env: { ...process.env, HOME: home, USERPROFILE: home }, encoding: 'utf8', timeout: 60000 });
    assert.notEqual(result.status, 0);
    const body = JSON.parse(result.stderr);
    assert.equal(body.error, 'E_PROJECT_SCOPE');
    assert.match(body.message, /home folder/);
    assert.match(body.message, /~\/\.secvelope/);
    assert.match(body.next, /cd into a project folder/);
    assert.doesNotMatch(result.stderr, /could not complete the operation/);
    if (!preexisting) assert.equal(fs.existsSync(path.join(home, '.secvelope')), false);
    else assert.deepEqual(listing(path.join(home, '.secvelope')), ['kernel-tests', 'kernel-vm-owner.json', 'native']);
  }
});

test('a state error naming a user-level runtime entry points to a project folder', () => {
  const { describeError } = require('../packages/cli/lib/messages.cjs');
  const d = describeError('SECVELOPE_STATE_UNKNOWN', { name: 'native' });
  assert.match(d.message, /user-level runtime/);
  assert.match(d.next, /cd into a project folder/);
  const other = describeError('SECVELOPE_STATE_UNKNOWN', { name: 'stray.txt' });
  assert.match(other.next, /Move "stray\.txt" out of \.secvelope/);
});

test('one-line installation remembers the compatible runtime when a fresh shell defaults to an older Node', {
  skip: process.platform === 'win32' && 'POSIX installer',
}, t => {
  const home = tmp(t, 'secvelope-home-');
  const old = path.join(home, 'old');
  const fallback = path.join(home, "user's runtime");
  fs.mkdirSync(old);
  fs.mkdirSync(fallback);
  fs.writeFileSync(path.join(old, 'node'), '#!/bin/sh\nexit 91\n', { mode: 0o755 });
  fs.symlinkSync(process.execPath, path.join(fallback, 'node'));
  const npm = process.env.PATH.split(path.delimiter).map(dir => path.join(dir, 'npm')).find(file => fs.existsSync(file));
  assert.ok(npm);
  fs.symlinkSync(path.resolve(npm), path.join(fallback, 'npm'));
  const env = { ...process.env, HOME: home, PATH: old + ':' + process.env.PATH };
  const prefix = path.join(home, ".local");
  const input = fs.readFileSync(installer, 'utf8').replace(/^  for dir in .*node@24.*; do$/m, '  for dir in "$HOME/user\'s runtime"; do');
  const result = spawnSync(posixSh, ['-s', '--', '--source', root, '--prefix', prefix, '--no-setup'], {
    cwd: home, input, env, encoding: 'utf8', timeout: 300000,
  });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(spawnSync('node', ['--version'], { env }).status, 91);
  const probe = spawnSync(path.join(prefix, 'bin/secvelope'), ['workflow', '--help'], { cwd: home, env, encoding: 'utf8' });
  assert.equal(probe.status, 0, probe.stdout + probe.stderr);
  assert.match(probe.stdout, /secvelope workflow plan/);
  assert.equal(fs.existsSync(path.join(home, '.secvelope')), false);
});
