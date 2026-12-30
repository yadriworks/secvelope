// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { MIN_NODE_VERSION } = require('../packages/cli/lib/version.cjs');
// secvelope local: real child processes against tiny temporary bundles. Every bundle here is a
// test fixture created in a temporary folder; none is a production asset.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const local = require('../packages/cli/lib/local.cjs');

const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
// A probe that reports what the bundle received, then behaves as BUNDLE_MODE asks.
const PROBE = `'use strict';
const fs = require('node:fs');
const mode = process.env.BUNDLE_MODE || 'ok';
process.stdout.write(JSON.stringify({ argv: process.argv.slice(2), entry: process.argv.at(1), cwd: process.cwd(), execPath: process.execPath }) + '\\n');
if (mode === 'fail') { process.stderr.write('bundle-stderr: docker is not running\\n'); process.exitCode = 7; }
if (mode === 'self-signal') process.kill(process.pid, 'SIGTERM');
if (mode === 'wait') {
  process.on('SIGTERM', () => { process.stdout.write('bundle got SIGTERM\\n'); process.removeAllListeners('SIGTERM'); process.kill(process.pid, 'SIGTERM'); });
  process.stdout.write('ready\\n');
  setInterval(() => {}, 1000);
}
`;
const MARKER_SOURCE = file => `require('node:fs').writeFileSync(${JSON.stringify(file)}, 'ran');\n`;

function scratch(t, prefix = 'secvelope-local-') {
  const directory = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}
function manifest(overrides = {}) {
  return JSON.stringify({ schemaVersion: 1, kind: 'secvelope-local-bundle', entrypoint: 'cli.cjs', ...overrides });
}
function makeBundle(parent, name = 'bundle', { source = PROBE, manifestText = manifest() } = {}) {
  const dir = path.join(parent, name);
  fs.mkdirSync(dir, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'bundle.json'), manifestText, { mode: 0o644 });
  if (source !== null) fs.writeFileSync(path.join(dir, 'cli.cjs'), source, { mode: 0o644 });
  return dir;
}
function secvelope(args, { env = {}, cwd, onStdout } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { cwd, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('LOCAL_CLI_TIMEOUT')); }, 30000);
    child.stdout.on('data', data => { stdout += data; if (onStdout) onStdout(stdout, child); });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal, stdout, stderr }); });
  });
}
function errorOf(result) {
  const line = result.stderr.trim().split('\n').at(-1);
  return JSON.parse(line);
}
function probeOf(result) { return JSON.parse(result.stdout.split('\n').at(0)); }

test('help never runs the bundle, and names trusted local execution and crawl vs protection', async t => {
  const root = scratch(t);
  const marker = path.join(root, 'ran');
  const bundle = makeBundle(root, 'bundle', { source: MARKER_SOURCE(marker) });
  for (const args of [['local', '--help'], ['local', '-h'], ['help', 'local'], ['--help', 'local'],
    ['local', 'up', '--bundle', bundle, '--help'], ['local', 'demo', '--help', '--bundle', bundle]]) {
    const result = await secvelope(args);
    assert.equal(result.code, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.match(result.stdout, /secvelope local up\|status\|stop\|demo --bundle DIR/);
    assert.match(result.stdout, /Trusted local bundles only/);
    assert.match(result.stdout, /never downloads a bundle/);
    assert.match(result.stdout, /Crawl, not protection/);
    assert.equal(result.stderr, '');
  }
  assert.equal(fs.existsSync(marker), false, 'help must not start the bundle');
});

test('the top-level help lists secvelope local beside the existing commands, and unknown commands still fail', async () => {
  const help = await secvelope(['--help']);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /secvelope local up\|status\|stop\|demo --bundle DIR \[--project NAME\] \[--app-image IMAGE\] \[--json\]/);
  for (const line of ['secvelope init [--project DIR]', 'secvelope run [--project DIR]', 'secvelope observe [ID]', 'secvelope stop', 'secvelope --version [--json]'])
    assert.ok(help.stdout.includes(line), `help keeps: ${line}`);
  const unknown = await secvelope(['locals', 'up']);
  assert.equal(unknown.code, 1);
  assert.equal(errorOf(unknown).error, 'E_UNKNOWN_COMMAND');
  const topic = await secvelope(['help', 'nonsense']);
  assert.equal(topic.code, 1);
  assert.equal(errorOf(topic).error, 'E_USAGE');
  const misplaced = await secvelope(['--bundle', '/tmp', 'local', 'up']);
  assert.equal(misplaced.code, 1);
  assert.match(errorOf(misplaced).message, /--bundle must follow the command: secvelope local --bundle DIR/);
  const runTopic = await secvelope(['help', 'run']);
  assert.equal(runTopic.code, 0);
  assert.match(runTopic.stdout, /is a preview/);
});

test('argv with spaces and shell metacharacters reaches the bundle verbatim, without a shell, in the bundle folder', async t => {
  const root = scratch(t, process.platform === 'win32' ? 'secvelope local %TEMP% ;&!^-' : 'secvelope local $(touch pwned) `x`; |&-');
  const bundle = makeBundle(root, process.platform === 'win32' ? "bun dle $HOME;'q'" : "bun dle $HOME;'q'\"");
  const project = 'demo proj; touch "$PWNED" $(touch pwned2) `touch pwned3` | cat > pwned4 & *';
  const image = 'registry.local/app:1.0 && touch pwned5 || $((1+1)) > /dev/null';
  const result = await secvelope(['local', 'up', '--bundle', bundle, '--project', project, '--app-image', image, '--json'], { cwd: root, env: { PWNED: path.join(root, 'pwned0') } });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stderr, '', 'a successful bundle gets no secvelope commentary');
  const seen = probeOf(result);
  assert.deepEqual(seen.argv, ['up', '--project', project, '--app-image', image, '--json']);
  assert.equal(seen.entry, path.join(bundle, 'cli.cjs'));
  assert.equal(seen.cwd, bundle);
  assert.equal(seen.execPath, process.execPath, 'the bundle runs on the same Node.js as secvelope');
  for (const name of ['pwned', 'pwned0', 'pwned2', 'pwned3', 'pwned4', 'pwned5'])
    for (const where of [root, bundle, process.cwd()]) assert.equal(fs.existsSync(path.join(where, name)), false, `${name} in ${where}`);
});

test('options are passed only when given, so the bundle supplies its own defaults; a relative --bundle resolves from the cwd', async t => {
  const root = scratch(t);
  makeBundle(root);
  for (const action of local.ACTIONS) {
    const result = await secvelope(['local', action, '--bundle', 'bundle'], { cwd: root });
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(probeOf(result).argv, [action]);
  }
  const ordered = await secvelope(['local', 'status', '--json', '--app-image', 'img:1', '--bundle', './bundle'], { cwd: root });
  assert.deepEqual(probeOf(ordered).argv, ['status', '--app-image', 'img:1', '--json']);
});

test('a failing bundle keeps its stdout and stderr, its exit status, and is reported as a failure', async t => {
  const root = scratch(t);
  const bundle = makeBundle(root);
  const human = await secvelope(['local', 'up', '--bundle', bundle], { env: { BUNDLE_MODE: 'fail' } });
  assert.equal(human.code, 7);
  assert.deepEqual(probeOf(human).argv, ['up']);
  assert.match(human.stderr, /^bundle-stderr: docker is not running\n/);
  assert.match(human.stderr, /The local bundle's up exited with status 7; secvelope local up did not succeed\./);
  assert.doesNotMatch(human.stdout + human.stderr, /succeeded|is running|protected/);
  const json = await secvelope(['local', 'demo', '--bundle', bundle, '--json'], { env: { BUNDLE_MODE: 'fail' } });
  assert.equal(json.code, 7);
  const reported = errorOf(json);
  assert.equal(reported.error, 'LOCAL_BUNDLE_FAILED');
  assert.equal(reported.action, 'demo');
  assert.equal(reported.exitCode, 7);
  assert.equal(reported.signal, null);
});

test('a bundle ended by a signal ends secvelope with the same signal', { skip: process.platform === 'win32' && 'POSIX signal propagation' }, async t => {
  const root = scratch(t);
  const bundle = makeBundle(root);
  const result = await secvelope(['local', 'stop', '--bundle', bundle], { env: { BUNDLE_MODE: 'self-signal' } });
  assert.equal(result.signal, 'SIGTERM');
  assert.equal(result.code, null);
  assert.match(result.stderr, /The local bundle's stop was stopped by SIGTERM; secvelope local stop did not succeed\./);
});

test('SIGTERM sent to secvelope reaches the bundle, and secvelope ends as the bundle does', { skip: process.platform === 'win32' && 'POSIX signal propagation' }, async t => {
  const root = scratch(t);
  const bundle = makeBundle(root);
  let sent = false;
  const result = await secvelope(['local', 'up', '--bundle', bundle], {
    env: { BUNDLE_MODE: 'wait' },
    onStdout: (stdout, child) => { if (!sent && stdout.includes('ready\n')) { sent = true; child.kill('SIGTERM'); } },
  });
  assert.ok(sent);
  assert.match(result.stdout, /bundle got SIGTERM/);
  assert.equal(result.signal, 'SIGTERM');
});

test('invalid manifests and entrypoints that escape the bundle are refused before anything runs', async t => {
  const root = scratch(t);
  const marker = path.join(root, 'outside-ran');
  const outside = path.join(root, 'outside.cjs');
  fs.writeFileSync(outside, MARKER_SOURCE(marker));
  const cases = [];
  const add = (label, code, pattern, build) => cases.push({ label, code, pattern, dir: build(path.join(root, `case-${cases.length}`)) });
  add('missing folder', 'LOCAL_BUNDLE_NOT_FOUND', /There is no bundle folder/, dir => dir);
  add('a file, not a folder', 'LOCAL_BUNDLE_NOT_FOUND', /is not a folder/, dir => { fs.writeFileSync(dir, '{}'); return dir; });
  add('no bundle.json', 'LOCAL_BUNDLE_INVALID', /has no bundle\.json/, dir => { fs.mkdirSync(dir); fs.writeFileSync(path.join(dir, 'cli.cjs'), MARKER_SOURCE(marker)); return dir; });
  add('not JSON', 'LOCAL_BUNDLE_INVALID', /not valid JSON/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: '{schemaVersion:1', source: MARKER_SOURCE(marker) }));
  add('an array', 'LOCAL_BUNDLE_INVALID', /must be a JSON object/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: '[1]', source: MARKER_SOURCE(marker) }));
  add('schemaVersion 2', 'LOCAL_BUNDLE_INVALID', /schemaVersion 2; this secvelope supports schemaVersion 1/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ schemaVersion: 2 }), source: MARKER_SOURCE(marker) }));
  add('schemaVersion "1"', 'LOCAL_BUNDLE_INVALID', /schemaVersion \(missing or not a number\)/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ schemaVersion: '1' }), source: MARKER_SOURCE(marker) }));
  add('wrong kind', 'LOCAL_BUNDLE_INVALID', /kind must be secvelope-local-bundle/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ kind: 'docker-compose' }), source: MARKER_SOURCE(marker) }));
  add('no entrypoint', 'LOCAL_BUNDLE_INVALID', /must name its entrypoint/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ entrypoint: undefined }), source: MARKER_SOURCE(marker) }));
  add('../ escape', 'LOCAL_BUNDLE_INVALID', /plain relative path/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ entrypoint: '../outside.cjs' }), source: null }));
  add('nested ../ escape', 'LOCAL_BUNDLE_INVALID', /plain relative path/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ entrypoint: 'lib/../../outside.cjs' }), source: null }));
  add('absolute path', 'LOCAL_BUNDLE_INVALID', /plain relative path/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ entrypoint: outside }), source: null }));
  add('backslash', 'LOCAL_BUNDLE_INVALID', /plain relative path/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ entrypoint: '..\\outside.cjs' }), source: null }));
  add('not a script', 'LOCAL_BUNDLE_INVALID', /\.cjs, \.mjs or \.js file/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ entrypoint: 'run.sh' }), source: null }));
  add('entrypoint symlink out', 'LOCAL_BUNDLE_INVALID', /symbolic link/, dir => { makeBundle(path.dirname(dir), path.basename(dir), { source: null }); fs.symlinkSync(outside, path.join(dir, 'cli.cjs')); return dir; });
  add('entrypoint symlink inside', 'LOCAL_BUNDLE_INVALID', /symbolic link/, dir => { makeBundle(path.dirname(dir), path.basename(dir), { source: null }); fs.writeFileSync(path.join(dir, 'real.cjs'), MARKER_SOURCE(marker)); fs.symlinkSync('real.cjs', path.join(dir, 'cli.cjs')); return dir; });
  add('folder symlink on the path', 'LOCAL_BUNDLE_INVALID', /symbolic link/, dir => { makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ entrypoint: 'lib/cli.cjs' }), source: null }); fs.symlinkSync(root, path.join(dir, 'lib')); fs.copyFileSync(outside, path.join(root, 'cli.cjs')); return dir; });
  add('bundle.json symlink', 'LOCAL_BUNDLE_INVALID', /bundle\.json in the bundle folder is a symbolic link/, dir => { fs.mkdirSync(dir); const real = path.join(root, `manifest-${path.basename(dir)}.json`); fs.writeFileSync(real, manifest()); fs.symlinkSync(real, path.join(dir, 'bundle.json')); fs.writeFileSync(path.join(dir, 'cli.cjs'), MARKER_SOURCE(marker)); return dir; });
  add('entrypoint is a folder', 'LOCAL_BUNDLE_INVALID', /not a regular file/, dir => { makeBundle(path.dirname(dir), path.basename(dir), { source: null }); fs.mkdirSync(path.join(dir, 'cli.cjs')); return dir; });
  if (process.platform !== 'win32') add('FIFO manifest', 'LOCAL_BUNDLE_INVALID', /not a regular file/, dir => {
    fs.mkdirSync(dir); execFileSync('mkfifo', [path.join(dir, 'bundle.json')]);
    fs.writeFileSync(path.join(dir, 'cli.cjs'), MARKER_SOURCE(marker)); return dir;
  });
  add('entrypoint missing', 'LOCAL_BUNDLE_ENTRYPOINT_MISSING', /not in the bundle folder/, dir => makeBundle(path.dirname(dir), path.basename(dir), { source: null }));
  if (process.platform !== 'win32') add('world-writable entrypoint', 'LOCAL_BUNDLE_INVALID', /can be changed by any user/, dir => { makeBundle(path.dirname(dir), path.basename(dir), { source: MARKER_SOURCE(marker) }); fs.chmodSync(path.join(dir, 'cli.cjs'), 0o666); return dir; });
  if (process.platform !== 'win32') add('world-writable manifest', 'LOCAL_BUNDLE_INVALID', /can be changed by any user/, dir => { makeBundle(path.dirname(dir), path.basename(dir), { source: MARKER_SOURCE(marker) }); fs.chmodSync(path.join(dir, 'bundle.json'), 0o666); return dir; });
  if (process.platform !== 'win32') add('world-writable folder', 'LOCAL_BUNDLE_INVALID', /can be changed by any user/, dir => { makeBundle(path.dirname(dir), path.basename(dir), { source: MARKER_SOURCE(marker) }); fs.chmodSync(dir, 0o777); return dir; });
  add('oversized manifest', 'LOCAL_BUNDLE_INVALID', /larger than 65536 bytes/, dir => makeBundle(path.dirname(dir), path.basename(dir), { manifestText: manifest({ padding: 'x'.repeat(70000) }), source: MARKER_SOURCE(marker) }));
  for (const item of cases) {
    const result = await secvelope(['local', 'up', '--bundle', item.dir, '--json']);
    assert.equal(result.code, 1, `${item.label}: ${result.stderr}`);
    assert.equal(result.stdout, '', `${item.label}: nothing ran`);
    const reported = errorOf(result);
    assert.equal(reported.error, item.code, item.label);
    assert.match(reported.message, item.pattern, item.label);
    assert.ok(typeof reported.next === 'string' && reported.next.length > 10, `${item.label}: next step`);
    assert.equal(fs.existsSync(marker), false, `${item.label}: the entrypoint must not run`);
  }
});

test('strict arguments: every malformed command line is refused before any bundle is read or run, and values are never echoed', async t => {
  const root = scratch(t);
  const marker = path.join(root, 'ran');
  const bundle = makeBundle(root, 'bundle', { source: MARKER_SOURCE(marker) });
  const secret = 'fixture-value-never-printed-0123456789';
  const cases = [
    [['local'], /needs an action/],
    [['local', 'start', '--bundle', bundle], /start is not a secvelope local action/],
    [['local', '--bundle', bundle, 'up'], /--bundle must follow the action/],
    [['local', 'up'], /needs --bundle DIR/],
    [['local', 'up', '--project', 'demo'], /needs --bundle DIR/],
    [['local', 'up', '--bundle'], /--bundle needs a value/],
    [['local', 'up', '--bundle', ''], /--bundle needs a value/],
    [['local', 'up', '--bundle', '--json'], /--bundle needs a value/],
    [['local', 'up', '--bundle', bundle, '--project', '-x'], /--project needs a value that does not start with -/],
    [['local', 'up', '--bundle', bundle, '--app-image'], /--app-image needs a value/],
    [['local', 'up', `--bundle=${bundle}`], /--bundle takes its value after a space/],
    [['local', 'up', '--json=true', '--bundle', bundle], /--json takes no value/],
    [['local', 'up', '--bundle', bundle, '--json', '--json'], /--json is given more than once/],
    [['local', 'up', '--bundle', bundle, '--bundle', bundle], /--bundle is given more than once/],
    [['local', 'up', '--bundle', bundle, '--url', 'https://example.invalid'], /--url is not an option of secvelope local/],
    [['local', 'up', '--bundle', bundle, '--', 'node', 'x.js'], /That option is not an option of secvelope local/],
    [['local', 'up', '--bundle', bundle, secret], /unexpected value \(not shown/],
    [['local', 'up', '--bundle', bundle, '--project', `a\nb${secret}`], /no control characters \(not shown\)/],
    [['local', 'up', '--bundle', bundle, '--app-image', 'x'.repeat(257)], /at most 256 characters/],
    [['local', '--help', 'up'], /takes nothing after it/],
  ];
  for (const [args, pattern] of cases) {
    const result = await secvelope(args, { env: { SECVELOPE_TOKEN: secret } });
    assert.equal(result.code, 1, `${args.join(' ')}: ${result.stderr}`);
    assert.equal(result.stdout, '');
    const reported = errorOf(result);
    assert.equal(reported.error, 'E_USAGE', args.join(' '));
    assert.match(reported.message, pattern, args.join(' '));
    assert.ok(!result.stderr.includes(secret), 'a value or credential is never echoed');
  }
  assert.equal(fs.existsSync(marker), false);
});

test('the environment and credentials are not printed by secvelope, even when the bundle fails', async t => {
  const root = scratch(t);
  const bundle = makeBundle(root, 'bundle', { source: "process.stdout.write('started\\n'); process.exitCode = 2;\n" });
  const secret = 'fixture-env-value-never-printed';
  const result = await secvelope(['local', 'up', '--bundle', bundle, '--json'], { env: { SECVELOPE_TOKEN: secret, SOME_API_KEY: secret } });
  assert.equal(result.code, 2);
  assert.ok(!(result.stdout + result.stderr).includes(secret));
  assert.ok(!(result.stdout + result.stderr).includes('SOME_API_KEY'));
});

test('a missing runtime is an actionable refusal, not a success', async t => {
  const root = scratch(t);
  const bundle = makeBundle(root);
  const before = process.exitCode;
  const sink = { write: () => true };
  await assert.rejects(local.runLocal({ argv: ['up', '--bundle', bundle], execPath: path.join(root, 'no-such-node'), stdout: sink, stderr: sink }),
    error => error.code === 'LOCAL_RUNTIME_UNAVAILABLE' && /could not start the local bundle/.test(error.publicMessage) && error.publicNext.includes('Node.js ' + MIN_NODE_VERSION + ' or newer'));
  assert.equal(process.exitCode, before);
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) assert.equal(process.listenerCount(signal), 0, `${signal} forwarder removed`);
});

test('parseLocal and bundleArgv build the exact argv contract', () => {
  const parsed = local.parseLocal(['demo', '--bundle', 'b', '--project', 'p q', '--app-image', 'i:1', '--json']);
  assert.deepEqual(local.bundleArgv('/b/cli.cjs', parsed), ['/b/cli.cjs', 'demo', '--project', 'p q', '--app-image', 'i:1', '--json']);
  assert.deepEqual(local.bundleArgv('/b/cli.cjs', local.parseLocal(['stop', '--bundle', 'b'])), ['/b/cli.cjs', 'stop']);
  assert.deepEqual(local.parseLocal(['up', '--help']), { help: true });
});

// The setup command must reach the trusted bundle intact while refusing an
// accidental machine-readable secret export before the bundle can run.
test('bootstrap-code delegates the private setup command and refuses --json before execution', async t => {
  const root = scratch(t);
  const bundle = makeBundle(root);
  const result = await secvelope(['local', 'bootstrap-code', '--bundle', bundle, '--project', 'local-owner']);
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(probeOf(result).argv, ['bootstrap-code', '--project', 'local-owner']);
  const marker = path.join(root, 'secret-command-ran');
  const blockedBundle = makeBundle(root, 'blocked', { source: MARKER_SOURCE(marker) });
  const blocked = await secvelope(['local', 'bootstrap-code', '--bundle', blockedBundle, '--json']);
  assert.equal(blocked.code, 1);
  assert.equal(blocked.stdout, '');
  assert.match(blocked.stderr, /--json is not supported/);
  assert.equal(fs.existsSync(marker), false);
});
