// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const version = require('../packages/cli/lib/version.cjs');
const platformPath = require('../packages/cli/lib/platform-path.cjs');

const ROOT = path.resolve(__dirname, '..');

test('Item 5: Node 22.14.0 minimum version enforcement rejects Node 20 and 22.13 and accepts 22.14+', () => {
  assert.equal(version.MIN_NODE_VERSION, '22.14.0');
  assert.equal(version.isSupportedNode('20.18.0'), false);
  assert.equal(version.isSupportedNode('22.13.9'), false);
  assert.equal(version.isSupportedNode('22.14.0'), true);
  assert.equal(version.isSupportedNode('22.15.1'), true);
  assert.equal(version.isSupportedNode('24.0.0'), true);
  assert.throws(() => version.assertSupportedNode('20.18.0'), { code: 'E_NODE_VERSION' });
  assert.equal(version.assertSupportedNode('22.14.0'), true);
});

test('Item 5: Windows path normalization, drive-letter containment, project-scope checks, and shims', () => {
  assert.equal(platformPath.isWindowsPath('C:\\Work\\dev\\repo'), true);
  assert.equal(platformPath.normalizePolicyPath('c:\\Work\\dev\\repo\\.env'), 'C:/Work/dev/repo/.env');
  assert.equal(platformPath.normalizePolicyPath('\\\\server\\share\\dir\\'), '//server/share/dir');
  assert.equal(platformPath.isWindowsDriveRoot('C:\\'), true);
  assert.equal(platformPath.isWindowsDriveRoot('d:/'), true);
  assert.equal(platformPath.isWindowsDriveRoot('C:\\repo'), false);

  assert.equal(platformPath.isContainedPath('c:\\Repo\\src\\app.js', 'C:\\repo', { platform: 'win32' }), true);
  assert.equal(platformPath.isContainedPath('D:\\other\\app.js', 'C:\\repo', { platform: 'win32' }), false);
  assert.equal(platformPath.relativePolicyPath('C:\\repo', 'C:\\repo\\src\\index.js', { platform: 'win32' }), 'src/index.js');

  assert.equal(platformPath.checkProjectScope('C:\\', { homeDir: 'C:\\Work\\demo', platform: 'win32' }).ok, false);
  assert.equal(platformPath.checkProjectScope('C:\\Work\\demo', { homeDir: 'C:\\Work\\demo', platform: 'win32' }).ok, false);
  assert.equal(platformPath.checkProjectScope('C:\\Windows\\System32', { homeDir: 'C:\\Work\\demo', platform: 'win32' }).ok, false);
  assert.equal(platformPath.checkProjectScope('C:\\Work\\demo\\projects\\app', { homeDir: 'C:\\Work\\demo', platform: 'win32' }).ok, true);

  const cmd = platformPath.windowsCmdShim('C:\\Work\\demo\\AppData\\Local\\Secvelope\\app\\bin\\secvelope.cjs');
  assert.match(cmd, /@echo off/);
  assert.match(cmd, /secvelope\.cjs/);
  const ps1 = platformPath.windowsPs1Shim('C:\\Secvelope\\bin\\secvelope.cjs');
  assert.match(ps1, /& node/);
});

test('Item 5: scripts/install.sh and scripts/install.ps1 enforce Node >=22.14.0', () => {
  const sh = fs.readFileSync(path.join(ROOT, 'scripts', 'install.sh'), 'utf8');
  assert.match(sh, /Node\.js 22\.14\.0 or newer is required/);
  const ps1 = fs.readFileSync(path.join(ROOT, 'scripts', 'install.ps1'), 'utf8');
  assert.match(ps1, /Node\.js 22\.14\.0 or newer is required/);
  assert.match(ps1, /secvelope\.cmd/);
  assert.match(ps1, /secvelope\.ps1/);
});

test('the Windows launcher installs the extracted copy without changing machine settings', () => {
  const cmd = fs.readFileSync(path.join(ROOT, 'Install.cmd'), 'utf8');
  const ps = fs.readFileSync(path.join(ROOT, 'scripts', 'install.ps1'), 'utf8');
  assert.match(cmd, /-NonInteractive -File "%~dp0scripts\\install\.ps1" -Source "%~dp0\."/i);
  assert.doesNotMatch(cmd + ps, /-ExecutionPolicy|Set-ExecutionPolicy|SetEnvironmentVariable|\bsetx\b|HKCU:|HKLM:|Invoke-Expression/i);
  assert.match(ps, /Install Node\.js 24 from https:\/\/nodejs\.org\/en\/download/);
  assert.match(ps, /& \$launcher --version/);
  assert.match(ps, /verifyPreview\(/);
});

const privateFs = require('../packages/cli/lib/private-fs.cjs');
const backend = require('../packages/core/src/store/local-backend');
const { globMatch } = require('../packages/core/src/policy/glob');
const { leakedServeLines } = require('../scripts/check-no-leak');
const os = require('node:os');

// Exercise the Windows branches on POSIX runners too. The temp files and
// file flushes are real. Only the platform selection is simulated.
function windows(t) {
  const original = process.platform;
  Object.defineProperty(process, 'platform', { value: 'win32' });
  t.after(() => Object.defineProperty(process, 'platform', { value: original }));
}

test('Windows keeps file flushes and refuses linked state even without POSIX modes', t => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'rw fs-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'record');
  windows(t);
  const sync = fs.fsyncSync;
  let files = 0;
  t.mock.method(fs, 'fsyncSync', fd => {
    assert.ok(fs.fstatSync(fd).isFile());
    files++;
    return sync(fd);
  });
  assert.equal(privateFs.privateMode({ mode: 0o777 }, true), true);
  assert.equal(privateFs.privateAccess({ mode: 0o666 }), true);
  privateFs.syncDirectory(dir);
  backend.fsyncDir(dir);
  backend.writeFileExclusive(file, Buffer.from('value'));
  backend.fsyncFile(file, 5);
  assert.equal(files, 2);
  fs.linkSync(file, path.join(dir, 'second'));
  assert.throws(() => backend.fsyncFile(file, 5), { code: 'RECEIPT_RECOVERY_REQUIRED' });
  assert.throws(() => backend.fsyncDir(file), { code: 'RECEIPT_RECOVERY_REQUIRED' });
  assert.equal(files, 2);
});

test('POSIX private files still require correct user, mode and directory flush', { skip: process.platform === 'win32' }, t => {
  const uid = process.getuid();
  assert.equal(privateFs.privateMode({ mode: 0o600, uid }, false), true);
  assert.equal(privateFs.privateMode({ mode: 0o644, uid }, false), false);
  assert.equal(privateFs.privateMode({ mode: 0o700, uid: uid + 1 }, true), false);
  assert.equal(privateFs.privateAccess({ mode: 0o666, uid }), false);
  t.mock.method(fs, 'fsyncSync', () => { throw new Error('failed directory sync'); });
  assert.throws(() => privateFs.syncDirectory(ROOT), /failed directory sync/);
});

test('Windows globs accept path separators and preserve command text', t => {
  windows(t);
  assert.equal(globMatch('src\\nested\\app.js', 'src/**'), true);
  assert.equal(globMatch('src\\nested\\app.js', 'src/*'), false);
  assert.equal(globMatch('src\\.env', '**/.env'), true);
  assert.equal(globMatch('echo a\\b', 'echo a/b', { commandMode: true }), false);
});

test('Windows service scan recognizes quoted paths, drive case and temp boundaries', () => {
  const root = 'C:\\Temp Root';
  const service = '42 "C:\\Program Files\\node.exe" "C:\\App Files\\secvelope.cjs" serve --project "c:\\Temp Root\\fixture"';
  assert.deepEqual(leakedServeLines([service, service.replace('Root', 'Root2'), service.replace('serve', 'status')], [root], 'win32'), [service]);
});

test('Windows rejects a relative Git Bash setting even if a matching program exists on PATH', () => {
  const hooks = require('../packages/cli/lib/claude-hook.cjs');
  assert.throws(() => hooks.hookShell('win32', { CLAUDE_CODE_GIT_BASH_PATH: 'bash.exe' }),
    { code: 'SECVELOPE_HOOK_PLATFORM' });
});

test('native PowerShell installation runs the gate, verifies its decisions and leaves the working directory untouched',
  { skip: process.platform !== 'win32' && 'PowerShell installer targets native Windows', timeout: 120000 }, t => {
    const { execFileSync } = require('node:child_process');
    const { verifyPreview } = require('../scripts/preview-check');
    const tmp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-install-')));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5 }));
    const prefix = path.join(tmp, "developer's tools");
    const ps = ['-NoProfile', '-NonInteractive', '-File'];
    const options = { cwd: tmp, encoding: 'utf8', timeout: 60000 };
    const output = execFileSync('powershell.exe', [...ps, path.join(ROOT, 'scripts', 'install.ps1'),
      '-Source', ROOT, '-Prefix', prefix, '-NoSetup'], options);
    assert.ok(output.includes("& '" + path.join(prefix, 'bin', 'secvelope.cmd').replaceAll("'", "''") + "' init"));
    assert.doesNotMatch(output, /Verified two signed decisions/);
    assert.deepEqual(fs.readdirSync(tmp), [path.basename(prefix)]);
    assert.match(execFileSync('powershell.exe', [...ps, path.join(prefix, 'bin', 'secvelope.ps1'), '--version'], options), /secvelope 0\./);
    assert.match(execFileSync('cmd.exe', ['/d', '/c', 'secvelope.cmd', '--version'], { ...options, cwd: path.join(prefix, 'bin') }), /secvelope 0\./);
    assert.deepEqual(verifyPreview(path.join(prefix, 'app', 'bin', 'secvelope.cjs'), tmp),
      { read: ['README.md'], blocked: 'PATH_READDENY', verified: 2 });
  });

test('Install.cmd rejects Node 20 before copying and verifies a local installation without touching the source',
  { skip: process.platform !== 'win32' && 'Requires Windows command and PowerShell hosts', timeout: 150000 }, t => {
    const { spawnSync } = require('node:child_process');
    const tmp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope click-')));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5 }));
    const source = path.join(tmp, "developer's source");
    const local = path.join(tmp, 'local apps');
    for (const file of ['Install.cmd', 'packages', 'scripts']) {
      fs.cpSync(path.join(ROOT, file), path.join(source, file), {
        recursive: true, filter: entry => path.basename(entry) !== 'node_modules',
      });
    }
    const run = nodeOptions => spawnSync('cmd.exe', ['/d', '/c', 'Install.cmd'], {
      cwd: source, encoding: 'utf8', timeout: 65000,
      env: { ...process.env, CI: 'true', LOCALAPPDATA: local, NODE_OPTIONS: nodeOptions, NODE_PATH: '' },
    });
    const old = path.join(tmp, 'old.cjs');
    fs.writeFileSync(old, "Object.defineProperty(process.versions, 'node', { value: '20.19.5' });");
    const bad = run('--require="' + old.replaceAll('\\', '/') + '"');
    assert.notEqual(bad.status, 0);
    assert.match(bad.stderr, /22\.14\.0/);
    assert.match(bad.stderr, /Node\.js 24/);
    assert.equal(fs.existsSync(path.join(local, 'Secvelope')), false);
    const result = run('');
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Installed secvelope 0\./);
    assert.match(result.stdout, /Allowed README\.md\. Blocked \.env\. Verified two signed decisions offline\./);
    assert.ok(fs.existsSync(path.join(local, 'Secvelope', 'bin', 'secvelope.cmd')));
    assert.equal(fs.existsSync(path.join(source, '.secvelope')), false);
    assert.equal(fs.existsSync(path.join(source, 'node_modules')), false);
  });

test('Windows drive paths retain numeric and escape-like file names', t => {
  const { decodeInputStringEx } = require('../packages/core/src/policy/canonical-path');
  windows(t);
  for (const name of ['2026-10.1', 'x4A.txt', 'u1234.txt']) {
    assert.deepEqual(decodeInputStringEx('C:\\project\\' + name), { ok: true, value: 'C:/project/' + name });
  }
  assert.equal(decodeInputStringEx('C:\\project/safe/\\x2E\\x2E/target').value, 'C:/project/safe/../target');
  assert.equal(decodeInputStringEx('C:\\project\\%00.txt').ok, false);
  assert.equal(decodeInputStringEx('\\x00').ok, false);
});

test('Windows latency checks run without competing workers and every suite runs once', () => {
  const { suiteGroups } = require('../scripts/run-tests');
  const args = ['--test', 'test/cli/stop-tally.test.js', 'test/allow.test.js', 'test/claude-gate.test.js', 'test/gate/subtree-bound.test.js', 'test/receipts.test.js', 'test/receipts/segments.test.js'];
  const groups = suiteGroups(args, 'win32');
  assert.deepEqual(groups, [
    ['--test', 'test/allow.test.js'],
    ['--test', '--test-concurrency=1', 'test/cli/stop-tally.test.js', 'test/claude-gate.test.js', 'test/gate/subtree-bound.test.js', 'test/receipts.test.js', 'test/receipts/segments.test.js'],
  ]);
  assert.deepEqual(suiteGroups(args, 'linux'), [args]);
  assert.deepEqual(suiteGroups([...args, 'test/gate/agent-state-paths.test.js'], 'darwin'), [
    ['--test', ...args.slice(2)],
    ['--test', '--test-concurrency=1', 'test/cli/stop-tally.test.js', 'test/gate/agent-state-paths.test.js'],
  ]);
  assert.deepEqual(suiteGroups(['--test', 'test/ai/cost.test.js', 'test/allow.test.js'], 'win32'), [
    ['--test', 'test/allow.test.js'],
    ['--test', '--test-concurrency=1', 'test/ai/cost.test.js'],
  ]);
  assert.deepEqual(suiteGroups(['--test'], 'win32'), [['--test']]);
});

test('the development container and team starters use the supported quickstart major', () => {
  const read = file => fs.readFileSync(path.join(ROOT, file), 'utf8');
  const major = version.MIN_NODE_VERSION.split('.')[0];
  assert.equal(read('.nvmrc').trim(), major);
  assert.equal(JSON.parse(read('.devcontainer/devcontainer.json')).image, 'mcr.microsoft.com/devcontainers/javascript-node:' + major);
  assert.ok(read('starters/team/container/Dockerfile').split(/\r?\n/).includes('FROM node:' + major + '-slim'));
  assert.equal(read('starters/team/.github/workflows/secvelope-policy.yml').match(/node-version: (\d+)/)[1], major);
});

test('node . exercises the actual examples in an extracted tree without Git, npm or installed dependencies',
  { timeout: 240000 }, t => {
    const { spawnSync } = require('node:child_process');
    const folder = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope first run-')));
    t.after(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 5 }));
    const checkout = path.join(folder, 'source tree');
    for (const item of ['index.js', 'package.json', 'packages/cli/bin', 'packages/cli/lib', 'packages/cli/package.json',
      'packages/core/src', 'packages/core/index.js', 'packages/core/package.json', 'examples/node', 'scripts/lib/demo-report.html']) {
      fs.cpSync(path.join(ROOT, item), path.join(checkout, item), { recursive: true });
    }
    const env = { ...process.env, TMPDIR: folder, TEMP: folder, TMP: folder, NODE_PATH: '', NODE_OPTIONS: '' };
    delete env.Path;
    env.PATH = '';
    const demo = (...args) => spawnSync(process.execPath, ['.', ...args], {
      cwd: checkout, env, encoding: 'utf8', timeout: 210000,
    });
    const reportFile = path.join(checkout, 'first result.html');
    const out = demo('--report', 'first result.html');
    assert.equal(out.status, 0, out.stderr);
    assert.match(out.stdout, /One draft saved/);
    assert.match(out.stdout, /Enforcement withheld it/);
    const html = fs.readFileSync(reportFile, 'utf8');
    assert.doesNotMatch(html, /<script|@@DATA@@|@@TIME@@|DUMMY=|Bearer /i);
    assert.equal(html.includes(folder), false);
    const data = JSON.parse(html.split('<pre>').at(-1).split('</pre>').at(0));
    assert.equal(data.schema, 'secvelope.demo.v1');
    assert.deepEqual(data.shipping.map(row => row.markerReturned), [true, true, false]);
    assert.match(data.trustViews.enforce, /One refusal was for a protected file/);
    assert.match(data.trustViews.audit, /Secvelope allowed 2 file reads/);
    assert.ok(html.includes('<pre>' + data.trustViews.enforce + '</pre>'));
    assert.equal(data.storage.matchedAllows, 1);
    assert.equal(data.storage.unintendedSaves, 0);
    assert.equal(data.storage.attempts.at(-1).result, 'NO_DECISION');
    assert.equal(data.support.exports, 0);
    assert.equal(data.support.drafts, 1);
    assert.equal(data.support.sent, 0);
    assert.ok(data.attempts.some(row => row.result === 'REVOKED' && !row.executed));
    assert.equal(fs.existsSync(path.join(checkout, 'node_modules')), false);
    assert.equal(fs.existsSync(path.join(checkout, '.secvelope')), false);
    assert.equal(fs.readdirSync(folder).some(name => name.startsWith('secvelope-demo-')), false);
    assert.equal(demo('--report', 'first result.html').status, 1);
    assert.equal(fs.readFileSync(reportFile, 'utf8'), html);
    assert.equal(demo('--report', 'oops.txt').status, 1);
    assert.equal(demo('--json', '--report', 'extra.html').status, 1);
    const reader = demo('--check', 'node');
    assert.equal(reader.status, 0, reader.stderr);
    assert.match(reader.stdout, /PATH_READDENY/);
    const store = demo('--check', 'draft');
    assert.equal(store.status, 0, store.stderr);
    assert.match(store.stdout, /matched to its allow decision/);
    assert.equal(demo('--check', 'other').status, 1);
    assert.equal(demo('--check', 'claude', '--json').status, 1);
    // A failed nested CLI should identify the failing step without relaying raw stderr.
    fs.writeFileSync(path.join(checkout, 'examples/node/shipping.mjs'), [
      "console.error('sensitive diagnostic');",
      "console.error('SECVELOPE_REPLAY_ERROR audit stop EPERM');",
      "console.error('SECVELOPE_REPLAY_ERROR audit stop EPERM extra data');",
      'process.exitCode = 1;',
    ].join('\n'));
    const failed = demo('--report', 'failed.html');
    assert.equal(failed.status, 1);
    assert.match(failed.stderr, /stop in audit mode \(EPERM\)/);
    assert.doesNotMatch(failed.stderr, /sensitive diagnostic|extra data/);
    assert.equal(fs.existsSync(path.join(checkout, 'failed.html')), false);
    // A missing control must not leave a partial report or a successful result.
    fs.unlinkSync(path.join(checkout, 'examples/node/delegation.mjs'));
    const missing = demo('--report', 'unverified.html');
    assert.equal(missing.status, 1);
    assert.equal(fs.existsSync(path.join(checkout, 'unverified.html')), false);
    assert.equal(fs.readdirSync(folder).some(name => name.startsWith('secvelope-demo-')), false);
  });
