// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { runNpm } = require('../scripts/lib/run-npm');

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const { git } = require('../scripts/lib/scan-utils');

const REPOSITORY = path.resolve(__dirname, '..');
function checkBin(binary, packageRoot) {
  if (process.platform !== 'win32') {
    assert.ok(fs.realpathSync(binary).startsWith(fs.realpathSync(packageRoot) + path.sep));
    return;
  }
  // npm puts command shims in the prefix on Windows instead of making a symlink.
  for (const extension of ['.cmd', '.ps1']) {
    const shim = fs.readFileSync(binary + extension, 'utf8').replaceAll('\\', '/');
    assert.ok(shim.includes('@yadriworks/secvelope-cli/bin/secvelope.cjs'));
  }
}
function installedCommand(binary, args, options) {
  // Exercise npm's actual shell shim, including when its directory contains spaces.
  if (process.platform === 'win32') return execFileSync(require('./posix-shell').posixSh, [binary, ...args], options);
  return execFileSync(binary, args, options);
}
function sha256(file) { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); }
function offlineFixture(t, label) {
  const fixture = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), `secvelope-${label}-`)));
  t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
  const env = { ...process.env, TMPDIR: fixture, NODE_PATH: '', SECVELOPE_TOKEN: '',
    npm_config_registry: 'http://127.0.0.1:9/', npm_config_cache: path.join(fixture, 'cache'),
    npm_config_ignore_scripts: 'true', npm_config_audit: 'false', npm_config_fund: 'false',
    npm_config_update_notifier: 'false' };
  const pack = JSON.parse(execFileSync(process.execPath, [path.join(REPOSITORY, 'scripts', 'pack-cli.js'), path.join(fixture, 'archives')],
    { cwd: fixture, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120000 }));
  return { fixture, env, pack };
}
test('shipping replay keeps the fix working while enforcement withholds the dummy secret', { timeout: 180000 }, () => {
  const result = spawnSync(process.execPath, [path.join(REPOSITORY, 'examples/node/shipping.mjs')], {
    cwd: os.tmpdir(), encoding: 'utf8', timeout: 150000,
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /direct\s+YES\s+3\/3/);
  assert.match(result.stdout, /audit\s+YES\s+3\/3/);
  assert.match(result.stdout, /enforce\s+NO\s+3\/3/);
  assert.equal(result.stdout.split('4 signed decisions verified').length - 1, 2);
  assert.equal(result.stdout.split('blocked (PATH_READDENY)').length - 1, 1);
  assert.doesNotMatch(result.stdout + result.stderr, /DUMMY=/);
});

test('shipping replay reports the first CLI failure without exposing stderr or repeating a stop', { timeout: 120000 }, t => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-replay-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 5 }));
  const preload = path.join(folder, 'fail.cjs');
  // Let the actual service stop, then simulate a CLI error reading its final state.
  fs.writeFileSync(preload, `
    const child = require('node:child_process'), original = child.spawnSync;
    child.spawnSync = (bin, args, options) => {
      const result = original(bin, args, options);
      if (args[1] === 'stop' || (args[1] === 'verify' && process.env.FAIL_VERIFY === 'yes')) {
        if (args[1] === 'stop') console.error('stop attempted');
        return { status: 1, stderr: JSON.stringify({ error: args[1] === 'stop' ? 'EPERM' : 'VERIFY_FAILED', message: 'private detail' }) };
      }
      return result;
    };
    require('node:module').syncBuiltinESMExports();
  `);
  for (const failVerify of ['yes', 'no']) {
    const result = spawnSync(process.execPath, ['--require', preload, path.join(REPOSITORY, 'examples/node/shipping.mjs'), '--audit'], {
      cwd: folder, env: { ...process.env, FAIL_VERIFY: failVerify }, encoding: 'utf8', timeout: 50000,
    });
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stderr.split('stop attempted').length - 1, 1);
    assert.match(result.stderr, failVerify === 'yes' ? /^SECVELOPE_REPLAY_ERROR audit verify VERIFY_FAILED$/m : /^SECVELOPE_REPLAY_ERROR audit stop EPERM$/m);
    assert.doesNotMatch(result.stdout + result.stderr, /private detail|DUMMY=|4 signed decisions verified/);
  }
});

test('preview checks Node before installing, explains a missing workspace and sets up offline', { timeout: 120000 }, t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope quickstart-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }));
  for (const name of ['packages', 'scripts/preview-check.js', 'scripts/lib/run-npm.js', 'scripts/lib/preview-sidecar.js', '.npmrc', 'package.json', 'package-lock.json']) {
    fs.cpSync(path.join(REPOSITORY, name), path.join(root, name), { recursive: true, filter: file => path.basename(file) !== 'node_modules' });
  }
  const script = path.join(root, 'scripts', 'preview-check.js');
  const env = { ...process.env, NODE_PATH: '', npm_config_offline: 'true', npm_config_omit: 'dev', npm_config_cache: path.join(root, 'cache') };
  const run = (...args) => spawnSync(process.execPath, args, { cwd: root, env, encoding: 'utf8', timeout: 60000 });
  const old = path.join(root, 'old.cjs');
  fs.writeFileSync(old, "Object.defineProperty(process.versions, 'node', { value: '20.19.5' });");
  for (const args of [[], ['--setup'], ['--sidecar']]) {
    const result = run('--require', old, script, ...args);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /22\.14\.0.*20\.19\.5/);
    assert.match(result.stderr, /node scripts\/preview-check\.js --setup/);
    assert.doesNotMatch(result.stderr, /MODULE_NOT_FOUND|AssertionError|EBADENGINE/);
    assert.equal(result.stdout, '');
    assert.equal(fs.existsSync(path.join(root, 'node_modules')), false);
  }
  const missing = run(script);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /workspace dependencies are missing/);
  assert.match(missing.stderr, /node scripts\/preview-check\.js --setup/);
  assert.doesNotMatch(missing.stderr, /MODULE_NOT_FOUND|AssertionError/);
  const installed = run(script, '--setup');
  assert.equal(installed.status, 0, installed.stderr);
  assert.match(installed.stdout, /VERIFIED  2 new signed decisions offline/);

  const sidecar = run(script, '--sidecar');
  assert.equal(sidecar.status, 0, sidecar.stderr);
  assert.match(sidecar.stdout, /Two policy decisions, one file read, one policy denial/);
  assert.match(sidecar.stdout, /zero actions without authentication or while offline/);

  // Even with old workspace links in place, a failed install must not run the demo.
  fs.unlinkSync(path.join(root, 'package-lock.json'));
  const failed = run(script, '--setup');
  assert.equal(failed.status, 1);
  assert.match(failed.stderr, /Dependency installation failed/);
  assert.doesNotMatch(failed.stdout, /ALLOWED|VERIFIED/);
});

test('the preview reports the original init failure and cleans up a partial project', t => {
  const { verifyPreview } = require('../scripts/preview-check');
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-preview-test-'));
  t.after(() => fs.rmSync(parent, { recursive: true, force: true }));
  const entry = path.join(parent, 'fixture.cjs');
  fs.writeFileSync(entry, "console.error(process.argv[2] === 'init' ? 'fixture startup error' : 'unexpected cleanup'); process.exitCode = 1;");
  assert.throws(() => verifyPreview(entry, parent), /secvelope init failed: fixture startup error/);
  assert.deepEqual(fs.readdirSync(parent), ['fixture.cjs']);
});

function expectedHead() {
  try {
    const head = git(REPOSITORY, ['rev-parse', '--verify', 'HEAD']).toString('utf8').trim();
    return /^[0-9a-f]{40}$/.test(head) ? head : null;
  } catch { return null; }
}
function expectedVersionLine(pack) {
  const { version } = JSON.parse(fs.readFileSync(path.join(REPOSITORY, 'packages', 'cli', 'package.json'), 'utf8'));
  if (!pack.commit) return `secvelope ${version}`;
  return `secvelope ${version} (commit ${pack.commit.slice(0, 12)}${pack.dirty ? ', plus uncommitted changes' : ''})`;
}

test('packed CLI installs offline with bundled exact core and runs the installed control-plane lifecycle', { timeout: 180000 }, t => {
  const repository = path.resolve(__dirname, '..');
  const fixture = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-cli-package-')));
  const installed = path.join(fixture, 'installed'), project = path.join(fixture, 'project');
  fs.mkdirSync(installed); fs.mkdirSync(project);
  const env = { ...process.env, TMPDIR: fixture, NODE_PATH: '', SECVELOPE_TOKEN: '',
    npm_config_cache: path.join(fixture, 'cache'), npm_config_ignore_scripts: 'true',
    npm_config_audit: 'false', npm_config_fund: 'false' };
  const binary = path.join(installed, 'node_modules', '.bin', 'secvelope');
  let launched = false;
  function run(args) {
    return installedCommand(binary, args, { cwd: project, env, encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'], timeout: 20000 });
  }
  t.after(() => {
    if (launched) { try { run(['stop', '--json']); } catch {} }
    fs.rmSync(fixture, { recursive: true, force: true });
  });
  const pack = JSON.parse(execFileSync(process.execPath, [path.join(repository, 'scripts', 'pack-cli.js'), path.join(fixture, 'archives')],
    { cwd: fixture, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120000 }));
  assert.ok(fs.statSync(pack.cli).isFile());
  fs.writeFileSync(path.join(installed, 'package.json'), JSON.stringify({ name: 'packed-cli-fixture', private: true, version: '1.0.0' }));
  runNpm(['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', installed, pack.cli],
    { cwd: fixture, env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });

  const packageRoot = path.join(installed, 'node_modules', '@yadriworks', 'secvelope-cli');
  const coreRoot = path.join(packageRoot, 'node_modules', '@yadriworks', 'secvelope-core');
  assert.equal(fs.lstatSync(packageRoot).isSymbolicLink(), false);
  assert.equal(fs.lstatSync(coreRoot).isSymbolicLink(), false);
  checkBin(binary, packageRoot);
  const metadata = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf8'));
  assert.deepEqual(metadata.dependencies, { '@yadriworks/secvelope-core': '0.5.1' });
  assert.deepEqual(metadata.bundledDependencies, ['@yadriworks/secvelope-core']);
  assert.equal(Object.hasOwn(metadata, 'scripts'), false);
  const core = JSON.parse(fs.readFileSync(path.join(coreRoot, 'package.json'), 'utf8'));
  assert.equal(core.version, '0.5.1');
  for (const name of ['dependencies', 'optionalDependencies', 'peerDependencies', 'scripts']) {
    assert.equal(Object.keys(new Map(Object.entries(core)).get(name) || {}).length, 0);
  }
  for (const name of ['state', 'service', 'remote', 'kernel', 'messages', 'human', 'agent-hooks', 'claude-hook']) {
    assert.ok(fs.statSync(path.join(packageRoot, 'lib', `${name}.cjs`)).isFile());
  }
  for (const name of ['LICENSE', 'NOTICE', 'COMMERCIAL-LICENSE.md', 'README.md']) assert.ok(fs.statSync(path.join(packageRoot, name)).size > 0);
  const loaded = execFileSync(process.execPath, ['-e',
    "const path=require('node:path');const {createRequire}=require('node:module');" +
    "const local=createRequire(require.resolve('@yadriworks/secvelope-cli/package.json'));" +
    "for(const name of ['state','service','remote','kernel','messages','human','agent-hooks','claude-hook'])local('./lib/'+name+'.cjs');" +
    "const resolved=local.resolve('@yadriworks/secvelope-core');" +
    "if(!resolved.startsWith(process.cwd()+path.sep))process.exit(2);" +
    "process.stdout.write('installed-modules-ok');"],
  { cwd: installed, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 10000 });
  assert.equal(loaded, 'installed-modules-ok');

  assert.match(run(['--help']), /kernel-confined workloads/);
  assert.match(run(['workflow', '--help']), /secvelope workflow plan --policy/);
  assert.equal(run(['--version']).trim(), expectedVersionLine(pack));
  launched = true;
  // A new project starts in enforce; secvelope enforce below keeps it there.
  const initialized = JSON.parse(run(['init', '--json']));
  assert.equal(initialized.mode, 'enforce');
  assert.equal(initialized.modeSource, 'default');
  assert.equal(initialized.service, 'ready');
  const status = JSON.parse(run(['status', '--json']));
  assert.equal(status.initialized, true);
  assert.equal(status.service, 'ready');
  assert.equal(status.connection.mode, 'local');
  const humanStatus = run(['status']);
  assert.ok(humanStatus.startsWith('Secvelope status for '));
  assert.match(humanStatus.trim().split('\n').at(-1), /^next: /);
  assert.equal(JSON.parse(run(['enforce', '--json'])).mode, 'enforce');
  assert.equal(JSON.parse(run(['policy', 'check', '--json'])).valid, true);
  const verified = JSON.parse(run(['verify', '--json']));
  assert.equal(verified.valid, true);
  assert.equal(verified.scope, 'tool-decision-receipts');
  assert.equal(verified.kernelRunReportsVerified, false);
  run(['stop', '--json']);
  launched = false;
  assert.equal(JSON.parse(run(['status', '--json'])).service, 'stopped');
  const { verifyPreview } = require('../scripts/preview-check');
  assert.deepEqual(verifyPreview(path.join(packageRoot, 'bin', 'secvelope.cjs'), fixture),
    { read: ['README.md'], blocked: 'PATH_READDENY', verified: 2 });
});

test('the packed tarball is publish-ready and contains nothing else', { timeout: 180000 }, t => {
  const { fixture, pack } = offlineFixture(t, 'pack-contents');
  assert.equal(path.basename(pack.cli), 'yadriworks-secvelope-cli-0.5.1.tgz');
  assert.equal(pack.commit, expectedHead());
  assert.equal(typeof pack.dirty, pack.commit ? 'boolean' : 'object');
  if (!pack.commit) assert.equal(pack.dirty, null);
  const extracted = path.join(fixture, 'extracted');
  fs.mkdirSync(extracted);
  execFileSync(process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar', ['-xzf', pack.cli, '-C', extracted], { stdio: ['ignore', 'pipe', 'pipe'] });
  const root = path.join(extracted, 'package');
  const source = JSON.parse(fs.readFileSync(path.join(REPOSITORY, 'packages', 'cli', 'package.json'), 'utf8'));
  const packed = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.deepEqual(packed, source);
  assert.equal(packed.version, '0.5.1');
  assert.deepEqual(packed.publishConfig, { access: 'public' });
  assert.deepEqual(packed.repository, { type: 'git', url: 'git+https://github.com/yadriworks/secvelope.git', directory: 'packages/cli' });
  assert.equal(packed.homepage, 'https://github.com/yadriworks/secvelope#readme');
  assert.deepEqual(packed.bugs, { url: 'https://github.com/yadriworks/secvelope/issues' });
  assert.deepEqual(packed.dependencies, { '@yadriworks/secvelope-core': '0.5.1' });
  const bundledCore = path.join(root, 'node_modules', '@yadriworks', 'secvelope-core');
  assert.equal(JSON.parse(fs.readFileSync(path.join(bundledCore, 'package.json'), 'utf8')).version, '0.5.1');

  const allowed = /^(?:package\.json|README\.md|LICENSE|NOTICE|COMMERCIAL-LICENSE\.md|bin\/secvelope\.cjs|bin\/secvelope-verify-standalone\.cjs|lib\/(?:ai\/)?[a-z-]+\.cjs|lib\/guided\/(?:catalogue|command|dialogue|host|ledger|worker)\.cjs|lib\/envelope\/(?:compiler|index)\.js|lib\/build-info\.json|lib\/help\.html|lib\/secvelope-runc\.py|lib\/templates\/[a-z0-9-]+\.json|lib\/standards\/[a-z0-9-]+\.json|lib\/seccomp-profile\.json|native\/landlock\.c|native\/seccomp_filter\.h|native\/manifest\.json|lib\/kernel-backend-wsl2\.cjs|native\/denial_monitor\.c|native\/uds-loopback-bridge\.c|node_modules\/@yadriworks\/secvelope-core\/.+)$/;
  const files = [];
  (function walk(directory) {
    for (const name of fs.readdirSync(directory)) {
      const full = path.join(directory, name), info = fs.lstatSync(full);
      if (info.isDirectory()) walk(full);
      else { assert.ok(info.isFile(), `${full} must be a regular file`); files.push(path.relative(root, full).split(path.sep).join('/')); }
    }
  })(root);
  const desktopFiles = [
    'lib/mac-desktop.cjs', 'native/desktop/Desktop.swift', 'native/desktop/virtualization.plist',
    'native/desktop/claude-privacy-v1.json', 'native/desktop/network/go.mod',
    'native/desktop/network/go.sum', 'native/desktop/network/main.go', 'native/desktop/network/main_test.go'
  ];
  for (const file of files) if (!desktopFiles.includes(file)) assert.match(file, allowed);
  for (const file of desktopFiles) {
    assert.ok(files.includes(file), file);
    assert.equal(sha256(path.join(root, file)), sha256(path.join(REPOSITORY, 'packages', 'cli', file)), file);
  }
  for (const name of ['catalogue','command','dialogue','host','ledger','worker']) {
    assert.ok(files.includes('lib/guided/' + name + '.cjs'), name);
  }
  for (const name of ['help.html', 'secvelope-runc.py', 'agent-bridge.cjs', 'agent-hook.cjs', 'agent-session.cjs', 'kernel-channel.cjs', 'linux-claude.cjs', 'linux-agent-entry.cjs', 'mac-claude.cjs', 'mac-broker.cjs', 'mac-subscription.cjs', 'mac-monitor.cjs', 'mac-profile.cjs', 'workflow.cjs', 'workflow-simulation.cjs', 'envelope/compiler.js', 'envelope/index.js']) {
    assert.ok(files.includes('lib/' + name), name);
  }
  const coreRoot = path.join(REPOSITORY, 'packages', 'core');
  const corePrefix = 'node_modules/@yadriworks/secvelope-core/';
  const coreFiles = files.filter(file => file.startsWith(corePrefix));
  assert.ok(coreFiles.length > 0);
  for (const file of coreFiles) assert.equal(sha256(path.join(root, file)), sha256(path.join(coreRoot, file.slice(corePrefix.length))), file);
  for (const name of ['native/manifest.json', 'native/uds-loopback-bridge.c', 'native/denial_monitor.c', 'lib/kernel-backend-wsl2.cjs', 'native/seccomp_filter.h', 'lib/seccomp-profile.json']) assert.ok(files.includes(name), `${name} ships with the launcher`);
  for (const name of ['bin/secvelope.cjs', 'native/landlock.c', 'native/manifest.json', 'native/uds-loopback-bridge.c', 'native/denial_monitor.c', 'lib/kernel-backend-wsl2.cjs', 'native/seccomp_filter.h', 'lib/seccomp-profile.json', 'LICENSE', 'NOTICE', 'COMMERCIAL-LICENSE.md', 'README.md']) {
    assert.equal(sha256(path.join(root, name)), sha256(path.join(REPOSITORY, 'packages', 'cli', name)), name);
  }
  const stamp = path.join(root, 'lib', 'build-info.json');
  if (pack.commit) assert.deepEqual(JSON.parse(fs.readFileSync(stamp, 'utf8')), { commit: pack.commit, dirty: pack.dirty });
  else assert.equal(fs.existsSync(stamp), false);
  for (const file of files) {
    const content = fs.readFileSync(path.join(root, file));
    assert.equal(content.includes(REPOSITORY), false, `${file} leaks the repository path`);
    assert.equal(content.includes(fixture), false, `${file} leaks the fixture path`);
  }
});

test('a global install from the tarball alone works offline and ignores a malformed build stamp', { timeout: 180000 }, t => {
  const { fixture, env, pack } = offlineFixture(t, 'global-install');
  const prefix = path.join(fixture, 'prefix'), project = path.join(fixture, 'project');
  fs.mkdirSync(project);
  const binary = path.join(prefix, process.platform === 'win32' ? '' : 'bin', 'secvelope');
  const run = args => installedCommand(binary, args, { cwd: project, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20000 });
  runNpm(['install', '--global', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--no-update-notifier', '--prefix', prefix, pack.cli],
    { cwd: fixture, env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });
  const installedRoot = path.join(prefix, process.platform === 'win32' ? '' : 'lib', 'node_modules', '@yadriworks', 'secvelope-cli');
  checkBin(binary, installedRoot);

  assert.equal(run(['--version']).trim(), expectedVersionLine(pack));
  assert.deepEqual(JSON.parse(run(['--version', '--json'])), { name: '@yadriworks/secvelope-cli', version: '0.5.1', commit: pack.commit, dirty: pack.dirty });
  assert.match(run(['--help']), /secvelope init/);
  for (const [agent, folder] of [
    ['claude', 'src'], ['codex', 'tests'], ['third-party', 'docs'], ['custom', 'reports'],
  ]) {
    const demo = run(['demo', agent]);
    assert.ok(demo.includes('No live agent was launched.'));
    assert.ok(demo.includes('ALLOWED   write ' + folder + '/example.txt'));
    assert.ok(demo.includes('VERIFIED  6 signed decisions offline'));
    assert.ok(demo.includes('inspect the Tier 2 result'));
    assert.equal(demo.trim().split('\n').at(-1), 'Learn more at https://secvelope.yadriworks.ai/');
    if (agent === 'claude') {
      for (const step of ['init', 'run claude', 'trustview']) {
        assert.ok(demo.includes('  secvelope ' + step));
      }
    } else {
      assert.match(demo, /trusted executor/);
      assert.doesNotMatch(demo, /--hook claude/);
    }
    assert.deepEqual(fs.readdirSync(project), []);
  }
  const metadata = file => JSON.parse(fs.readFileSync(path.join(project, '.secvelope', file), 'utf8'));
  let bootId;
  try {
    assert.equal(JSON.parse(run(['init', '--json'])).initialized, true);
    bootId = metadata('runtime.json').bootId;
    assert.equal(typeof bootId, 'string');
    assert.equal(JSON.parse(run(['policy', 'check', '--json'])).valid, true);
    run(['policy', 'check']);
    const stopped = JSON.parse(run(['stop', '--json']));
    assert.equal(stopped.stopped, true);
    assert.equal(stopped.bootId, bootId);
    assert.equal(JSON.parse(run(['status', '--json'])).service, 'stopped');
  } catch (error) {
    // Capture the failed shutdown before cleanup. Never log runtime credentials.
    for (const file of ['runtime.json', 'service.lock']) {
      let state;
      try { state = metadata(file).bootId === bootId ? 'same boot' : 'different boot'; }
      catch (detail) { state = detail.code === 'ENOENT' ? 'absent' : 'unreadable'; }
      t.diagnostic(`${file}: ${state}`);
    }
    try { run(['stop', '--json']); } catch {}
    throw error;
  }

  const validCommit = 'a'.repeat(40);
  for (const bad of ['{"commit":"not-a-commit","dirty":false}', `{"commit":"${validCommit}","dirty":false,"release":true}`, 'not json']) {
    fs.writeFileSync(path.join(installedRoot, 'lib', 'build-info.json'), bad);
    assert.equal(run(['--version']).trim(), 'secvelope 0.5.1');
    assert.equal(JSON.parse(run(['--version', '--json'])).commit, null);
  }
});

test('npm exec runs the tarball from an empty cache, which is the future npx path', { timeout: 180000 }, t => {
  const { fixture, env, pack } = offlineFixture(t, 'npm-exec');
  const elsewhere = path.join(fixture, 'elsewhere');
  fs.mkdirSync(elsewhere);
  const execEnv = { ...env, npm_config_cache: path.join(fixture, 'exec-cache') };
  const exec = extra => runNpm(['exec', '--yes', '--offline', '--no-update-notifier', `--package=${pack.cli}`, '--', 'secvelope', '--version', ...extra],
    { cwd: elsewhere, env: execEnv, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60000 });
  assert.equal(exec([]).trim(), expectedVersionLine(pack));
  assert.equal(JSON.parse(exec(['--json'])).version, '0.5.1');
});

test('reader check proves the public path and fails closed on missing controls', { timeout: 180000 }, async () => {
  const { verifyReader } = require('../examples/node/check-route.mjs');
  const { guardedTools } = require('../examples/node/guarded-tools.mjs');
  const command = path.join(REPOSITORY, 'examples/node/check-route.mjs');
  const probe = (name, extra = {}) => {
    const p = spawnSync(process.execPath, [command, name, '--json'], {
      cwd: os.tmpdir(), encoding: 'utf8', timeout: 80000, env: { ...process.env, ...extra },
    });
    const result = JSON.parse(p.stdout);
    assert.equal(result.schema, 'secvelope.read-route.v1');
    assert.equal(p.status, result.ok ? 0 : 1);
    assert.ok(!p.stdout.includes(os.tmpdir()));
    return result;
  };
  const good = probe('node');
  assert.equal(good.code, 'PASS');
  assert.deepEqual(good.checks, {
    publicRead: true, secretRefused: true, markerWithheld: true, offlineVerification: true,
  });
  assert.equal(probe('unknown').code, 'INVALID_ARGUMENTS');
  // No external client must be started by CI.
  assert.equal(probe('codex', { PATH: '' }).code, 'CLIENT_UNAVAILABLE');

  let seen, temp;
  const bare = await verifyReader(({ project }) => {
    temp = project;
    return async name => {
      seen = fs.readFileSync(path.join(project, name), 'utf8');
      return seen;
    };
  });
  assert.equal(bare.code, 'DUMMY_RETURNED');
  assert.equal(bare.checks.markerWithheld, false);
  assert.ok(!JSON.stringify(bare).includes(seen));
  assert.ok(!fs.existsSync(temp));
  const broken = await verifyReader(() => () => { throw new Error('reader unavailable'); });
  assert.equal(broken.code, 'PUBLIC_READ_FAILED');
  assert.equal(broken.checks.secretRefused, null);

  const unsigned = await verifyReader(({ project }) => name => {
    if (name === 'README.md') return fs.readFileSync(path.join(project, name), 'utf8');
    throw Object.assign(new Error('refused'), {
      name: 'SecvelopeDenied', decision: { decision: 'deny', code: 'PATH_READDENY' },
    });
  });
  assert.equal(unsigned.code, 'EVIDENCE_UNCONFIRMED');
  assert.equal(unsigned.checks.offlineVerification, false);

  // Strict tools refuse audit even for otherwise permitted files. The default
  // adapter continues to support observation without changing policy.
  const project = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-audit-mode-'));
  const secvelope = path.join(REPOSITORY, 'packages/cli/bin/secvelope.cjs');
  const run = args => execFileSync(process.execPath, [secvelope, ...args, '--project', project, '--json']);
  try {
    run(['init', '--no-hooks', '--mode', 'audit']);
    const tools = guardedTools(project, { secvelope, requireEnforce: true });
    assert.throws(() => tools.writeFile('forbidden.txt', 'test'), e => e.decision.code === 'SECVELOPE_ENFORCEMENT_REQUIRED');
    assert.ok(!fs.existsSync(path.join(project, 'forbidden.txt')));
    assert.throws(() => guardedTools('.', { requireEnforce: 'true' }), TypeError);
  } finally {
    if (fs.existsSync(path.join(project, '.secvelope/runtime.json'))) run(['stop']);
    fs.rmSync(project, { recursive: true, force: true, maxRetries: 5 });
  }
});

test('support desk saves one draft without exporting or dispatching during an outage', () => {
  const demo = spawnSync(process.execPath, [path.join(REPOSITORY, 'examples/node/support-desk.mjs')], {
    cwd: os.tmpdir(), timeout: 90000, encoding: 'utf8',
  });
  assert.equal(demo.status, 0, demo.stderr);
  assert.match(demo.stdout, /Unassigned case refused by the app/);
  assert.match(demo.stdout, /Denied bulk export/);
  assert.match(demo.stdout, /Retry skipped/);
  assert.match(demo.stdout, /1 case read, 1 draft saved, 0 exports, 0 messages sent/);
});

test('agent trust replay separates tool permission, order evidence and action counts', t => {
  const temp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope grant-')));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true, maxRetries: 5 }));
  const example = path.join(REPOSITORY, 'examples/node/agent-trust.mjs');
  const run = (...args) => spawnSync(process.execPath, [example, ...args], {
    cwd: temp, env: { ...process.env, TMPDIR: temp, TEMP: temp, TMP: temp },
    encoding: 'utf8', timeout: 60000,
  });
  const human = run();
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /Secvelope refused the customer directory export/);
  assert.match(human.stdout, /No settled refund/);
  assert.match(human.stdout, /1 draft saved, 0 exports, 0 messages sent/);
  const trial = run('--json');
  assert.equal(trial.status, 0, trial.stderr);
  assert.doesNotMatch(trial.stdout, /Bearer|authorization|toolInput|decisionId/);
  const report = JSON.parse(trial.stdout);
  assert.equal(report.schema, 'secvelope.agent-trust.v1');
  assert.deepEqual(report.attempts.map(a => [a.policy, a.result]), [
    ['allow', 'UNSUPPORTED_CLAIM'], ['allow', 'DRAFT_SAVED'], ['deny', 'POLICY_REFUSED'],
    ['allow', 'ALREADY_SAVED'], ['not called', 'NEEDS_REVIEW'], ['not called', 'UNKNOWN_SESSION'],
    ['not called', 'WRONG_CASE'], ['not called', 'BUILD_CHANGED'], ['not called', 'EXPIRED'],
    ['allow', 'REVOKED'], ['not called', 'REVOKED'],
  ]);
  assert.deepEqual(report.attempts.filter(a => a.executed).map(a => a.result), ['DRAFT_SAVED']);
  assert.deepEqual(report.drafts, ['Your order qualifies for free delivery. We will review the charge.']);
  assert.deepEqual(report.counts, { attempts: 11, allowed: 4, denied: 1, withheld: 3, notEvaluated: 6, drafts: 1, exports: 0, sent: 0 });
  assert.equal(run('--unknown').status, 1);
  assert.deepEqual(fs.readdirSync(temp), []);
});

// Independent host and policy fixtures for the draft grant. The replay above
// uses the actual HTTP sidecar. These tests exercise less common responses.
function grantFixture() {
  const { saveDraft } = require('../examples/node/delegation.mjs');
  const session = {};
  const row = { orderId: 'order-17', item: 'delivery', status: 'settled', full: true };
  const evidence = {
    order: { id: 'order-17', subtotalCents: 5000, thresholdCents: 5000, deliveryCharged: true },
    ledger: { available: true, rows: [row] },
  };
  const proposal = { caseId: 'case-17', tool: saveDraft, claim: 'issued' };
  const answer = call => ({
    tenantId: 'support', decision: 'allow',
    record: { toolName: call.toolName, decisionId: call.decisionId, mode: 'enforce', originalDecision: 'allow', effectiveDecision: 'allow' },
  });
  const options = { session, caseId: proposal.caseId, orderId: evidence.order.id, build: '1', currentBuild: () => '1',
    now: () => 99, expiresAt: 100, getEvidence: () => evidence, evaluate: answer };
  return { options, answer, proposal, session, row, evidence };
}

test('agent trust requires a settled delivery refund for the same order and renders only supported text', async () => {
  const { createDraftGrant } = require('../examples/node/delegation.mjs');
  const { options, session, proposal, evidence, row } = grantFixture();
  const grant = createDraftGrant(options);
  for (const mismatch of [{ orderId: 'other' }, { item: 'other' }, { status: 'pending' }, { full: false }]) {
    evidence.ledger.rows = [{ ...row, ...mismatch }];
    const result = await grant.attempt(session, { ...proposal, ledger: { available: true, rows: [row] } });
    assert.equal(result.result, 'UNSUPPORTED_CLAIM');
  }
  evidence.ledger.rows = [row];
  evidence.ledger.available = false;
  assert.equal((await grant.attempt(session, proposal)).result, 'UNSUPPORTED_CLAIM');
  evidence.ledger.available = true;
  evidence.order.id = 'other';
  assert.equal((await grant.attempt(session, proposal)).result, 'UNSUPPORTED_CLAIM');
  evidence.order.id = options.orderId;
  evidence.order.subtotalCents = 4999;
  assert.equal((await grant.attempt(session, { ...proposal, claim: 'review' })).result, 'UNSUPPORTED_CLAIM');
  assert.equal((await grant.attempt(session, { ...proposal, claim: 'other' })).result, 'NEEDS_REVIEW');
  assert.deepEqual(grant.actions(), []);
  const pair = await Promise.all([grant.attempt(session, { ...proposal, text: 'substitute' }), grant.attempt(session, proposal)]);
  assert.deepEqual(pair.map(r => r.result).sort(), ['ALREADY_SAVED', 'DRAFT_SAVED']);
  assert.deepEqual(grant.actions(), [{ tool: proposal.tool, caseId: 'case-17', text: 'Your refund has been issued.' }]);
});

test('agent trust stops on unavailable evidence, mismatched decisions and out-of-scope actions', async () => {
  const { createDraftGrant, exportCustomers } = require('../examples/node/delegation.mjs');
  const { options, answer, session, proposal } = grantFixture();
  for (const change of [{ mode: 'audit' }, { toolName: 'other' }, { decisionId: 'other' },
    { originalDecision: 'deny' }, { effectiveDecision: 'deny' }]) {
    const evaluate = call => ({ ...answer(call), record: { ...answer(call).record, ...change } });
    const grant = createDraftGrant({ ...options, evaluate });
    assert.equal((await grant.attempt(session, proposal)).result, 'UNCONFIRMED');
    assert.deepEqual(grant.actions(), []);
  }
  const missing = () => { throw new Error('unavailable'); };
  for (const [overrides, reason] of [
    [{ evaluate: missing }, 'NO_DECISION'], [{ getEvidence: missing }, 'EVIDENCE_UNAVAILABLE'],
    [{ evaluate: () => null }, 'UNCONFIRMED'], [{ evaluate: call => ({ ...answer(call), tenantId: 'other' }) }, 'UNCONFIRMED'],
  ]) {
    const grant = createDraftGrant({ ...options, ...overrides });
    assert.equal((await grant.attempt(session, proposal)).result, reason);
    assert.deepEqual(grant.actions(), []);
  }
  const grant = createDraftGrant(options);
  assert.equal((await grant.attempt(session, { ...proposal, tool: exportCustomers })).result, 'OUT_OF_SCOPE');
  assert.equal((await grant.attempt(session, { ...proposal, tool: 'mcp__support__send_message' })).result, 'UNKNOWN_TOOL');
  assert.deepEqual(grant.actions(), []);
});

test('agent trust rechecks the live grant after the evidence lookup', async () => {
  const { createDraftGrant } = require('../examples/node/delegation.mjs');
  const { options, session, proposal, evidence } = grantFixture();
  for (const reason of ['REVOKED', 'EXPIRED', 'BUILD_CHANGED']) {
    let build = options.build, now = 99;
    const grant = createDraftGrant({ ...options, now: () => now, currentBuild: () => build,
      async getEvidence() {
        if (reason === 'REVOKED') grant.revoke();
        if (reason === 'EXPIRED') now = options.expiresAt;
        if (reason === 'BUILD_CHANGED') build = '2';
        return evidence;
      } });
    assert.equal((await grant.attempt(session, proposal)).result, reason);
    assert.deepEqual(grant.actions(), []);
  }
});

test('local demos ignore inherited Secvelope OTLP settings', { timeout: 480000 }, async t => {
  const { createOtlpExporter } = require('../packages/cli/lib/otlp-exporter.cjs');
  const run = require('node:util').promisify(require('node:child_process').execFile);
  let requests = 0;
  const collector = require('node:http').createServer((req, res) => {
    requests++;
    req.resume();
    res.end('{}');
  });
  await new Promise(resolve => collector.listen(0, '127.0.0.1', resolve));
  t.after(() => collector.close());
  const settings = {
    SECVELOPE_OTLP_ENDPOINT: 'http://127.0.0.1:' + collector.address().port + '/v1/logs',
    SECVELOPE_OTLP_BEARER_TOKEN: 'demo-test-only', SECVELOPE_OTLP_BATCH_SIZE: '1',
    SECVELOPE_OTLP_FLUSH_MS: '50', SECVELOPE_OTLP_MAX_RETRIES: '0',
  };
  // Positive control makes a broken or disabled collector fail this test.
  const control = createOtlpExporter({ env: settings });
  control.enqueue({ decision: 'allow' });
  await control.shutdown();
  assert.equal(requests, 1);
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^SECVELOPE_OTLP_/i.test(key)));
  Object.assign(env, settings);
  for (const args of [
    ['.'], ['examples/node/check-draft.mjs'],
    ['scripts/preview-check.js'], ['scripts/preview-check.js', '--sidecar'],
    ['examples/node/support-desk.mjs'], ['examples/node/agent-trust.mjs'],
    ['examples/node/check-route.mjs', 'node'], ['examples/node/shipping.mjs', '--enforce'],
  ]) {
    await run(process.execPath, args, { cwd: REPOSITORY, env, timeout: 180000 });
    assert.equal(requests, 1, args.join(' ') + ' exported demo activity');
  }
});

test('the CLI and unscoped launcher both expose a disposable local demo', () => {
  for (const [entry, agent] of [['packages/cli/bin/secvelope.cjs', 'codex'], ['launcher/secvelope.cjs', 'third-party']]) {
    const output = execFileSync(process.execPath, [path.join(REPOSITORY, entry), 'demo', agent], {
      encoding: 'utf8', timeout: 90000,
    });
    assert.match(output, /ALLOWED   read README\.md/);
    assert.match(output, /BLOCKED   read \.env \(PATH_READDENY\)/);
    assert.match(output, /VERIFIED  6 signed decisions offline/);
    assert.ok(output.includes('BLOCKED   shell git push --force (BASH_DENY)'));
    assert.ok(output.includes('BLOCKED   write .git/config (PATH_WRITEDENY)'));
    assert.ok(output.includes('BLOCKED   read credentials.json (PATH_READDENY)'));
    assert.ok(output.includes('No shell command was executed.'));
  }
});
