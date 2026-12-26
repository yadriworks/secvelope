// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// secvelope COMMAND --help and secvelope COMMAND -h print that command's help, the same text as
// secvelope help COMMAND, exit 0 and run nothing; the global usage stays where it was.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');

const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const GLOBAL = /policy controls and kernel-confined workloads/;
// Every command a person can ask help for (secvelope help COMMAND).
const COMMANDS = ['setup', 'init', 'check', 'enforce', 'status', 'run', 'connect', 'disconnect', 'policy', 'hook', 'verify', 'trust-view', 'workflow', 'retention', 'relocate',
  'doctor', 'serve', 'stop', 'test', 'runs', 'observe', 'sync', 'allow', 'local', 'remove', 'mcp', 'version'];
function secvelope(args, { cwd } = {}) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', cwd, input: '', env: { ...process.env, SECVELOPE_TOKEN: '' } });
}
function tmp(t) {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-cli-help-')));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}
function snapshot(directory) {
  const files = new Map();
  for (const entry of fs.readdirSync(directory, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const file = path.join(entry.parentPath || entry.path, entry.name);
    files.set(path.relative(directory, file), fs.readFileSync(file, 'utf8'));
  }
  return files;
}

test('every <cmd> --help prints that command\'s help and exits 0', t => {
  const cwd = tmp(t);
  for (const command of COMMANDS) {
    const topic = secvelope(['help', command], { cwd });
    assert.equal(topic.status, 0, `help ${command}: ${topic.stderr}`);
    assert.doesNotMatch(topic.stdout, GLOBAL, `help ${command} prints the global usage`);
    assert.match(topic.stdout, new RegExp(`secvelope ${command}`));
    for (const flag of ['--help', '-h']) {
      const result = secvelope([command, flag], { cwd });
      assert.equal(result.status, 0, `${command} ${flag}: ${result.stderr}`);
      assert.equal(result.stderr, '', `${command} ${flag}`);
      assert.equal(result.stdout, topic.stdout, `${command} ${flag} prints the same text as secvelope help ${command}`);
    }
  }
  assert.deepEqual(fs.readdirSync(cwd), [], 'help created nothing');
});

test('policy subcommand --help prints the policy help, not the global usage', t => {
  const cwd = tmp(t);
  const policy = secvelope(['help', 'policy'], { cwd }).stdout;
  assert.match(policy, /secvelope policy check\|explain\|test\|accept/);
  for (const args of [['policy', '--help'], ['policy', '-h'], ['policy', 'check', '--help'], ['policy', 'accept', '--help'],
    ['policy', 'explain', '-h'], ['policy', 'export', '--help'], ['policy', 'check', '--json', '--help']]) {
    const result = secvelope(args, { cwd });
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.equal(result.stdout, policy, args.join(' '));
  }
});

test('subcommands and values before --help still print that command\'s help', t => {
  const cwd = tmp(t);
  for (const [args, topic] of [[['workflow', 'enforce', '--help'], 'workflow'], [['mcp', 'list', '--help'], 'mcp'], [['runs', 'show', '--help'], 'runs'], [['allow', 'abc123', '--help'], 'allow'],
    [['observe', 'abc', '-h'], 'observe'], [['hook', 'claude', '--help'], 'hook'], [['init', '--mode', 'audit', '--help'], 'init'],
    [['run', '--help', '--', 'node', '-e', 'process.exit(9)'], 'run']]) {
    const result = secvelope(args, { cwd });
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.equal(result.stdout, secvelope(['help', topic], { cwd }).stdout, args.join(' '));
  }
  assert.deepEqual(fs.readdirSync(cwd), []);
});

test('the global usage and the unknown command refusal are unchanged', t => {
  const cwd = tmp(t);
  for (const args of [['--help'], ['-h'], ['help'], []]) {
    const result = secvelope(args, { cwd });
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.match(result.stdout, GLOBAL, args.join(' '));
  }
  for (const args of [['bogus', '--help'], ['bogus', '-h']]) {
    const result = secvelope(args, { cwd });
    assert.notEqual(result.status, 0, args.join(' '));
    assert.equal(JSON.parse(result.stderr).error, 'E_UNKNOWN_COMMAND');
  }
});

test('--help never runs the command', async t => {
  const fresh = tmp(t);
  assert.equal(spawnSync('git', ['init', '-q'], { cwd: fresh }).status, 0);
  for (const flag of ['--help', '-h']) {
    const result = secvelope(['init', flag], { cwd: fresh });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.existsSync(path.join(fresh, '.secvelope')), false, `init ${flag} created .secvelope`);
  }
  const project = tmp(t);
  await state.initialize(project);
  const file = path.join(project, '.secvelope', 'policy.json');
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), note: 'edited by hand' }));
  const before = snapshot(path.join(project, '.secvelope'));
  for (const args of [['policy', 'accept', '--help'], ['policy', 'accept', '-h'], ['remove', '--purge', '--help'], ['enforce', '--help']]) {
    const result = secvelope(args, { cwd: project });
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    assert.doesNotMatch(result.stdout + result.stderr, /type "|\[y\/N\]/, `${args.join(' ')} asked something`);
  }
  assert.deepEqual(snapshot(path.join(project, '.secvelope')), before);
});

test('offline guide and live decision help are available before init', t => {
  const cwd = tmp(t);
  assert.match(secvelope(['help', 'start'], { cwd }).stdout, /secvelope trustview/);
  const page = new URL(secvelope(['help', 'page'], { cwd }).stdout.trim());
  assert.equal(page.protocol, 'file:');
  const html = fs.readFileSync(page, 'utf8');
  for (const term of ['secvelope init', 'OpenAI', 'Claude', 'Codex', 'secvelope trustview']) assert.ok(html.includes(term));
  assert.match(secvelope(['trustview', '--help'], { cwd }).stdout, /--once/);
  assert.deepEqual(fs.readdirSync(cwd), []);
});

test('host launch refuses missing setup, extra arguments and unsupported agents', t => {
  const cwd = tmp(t);
  for (const args of [['--hook', 'claude'], ['--hook', 'claude', 'extra'], ['--hook', 'codex'], ['codex']]) {
    const result = secvelope(['run', ...args], { cwd });
    assert.ok(result.status > 0);
    assert.match(result.stderr, /init|hook|Claude|Codex/i);
  }
});

test('monitored Claude launch uses fixed install locations and refuses an invalid explicit override', {
  skip: process.platform !== 'darwin'
}, t => {
  const {defaults} = require('../packages/cli/lib/mac-claude.cjs');
  const root = tmp(t);
  const bin = path.join(root,'.local/bin');
  fs.mkdirSync(bin,{recursive:true});
  fs.symlinkSync(process.execPath,path.join(bin,'claude'));
  const resolved=defaults(root,{PATH:root});
  assert.equal(resolved.executable,fs.realpathSync.native(process.execPath));
  assert.equal(resolved.storage,path.join(root,'.secvelope-macos'));
  assert.throws(()=>defaults(root,{SECVELOPE_MAC_CLAUDE:'./claude'}),/absolute/);
  const missing=secvelope(['run','claude'],{cwd:root});
  assert.ok(missing.status>0);
  assert.match(missing.stderr,/interactive terminal|monitor/i);
  assert.doesNotMatch(missing.stderr,/host process/);
});
