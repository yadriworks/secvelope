// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Explicit Linux acceptance test. No mocked backend and no success on unavailable hosts.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

test('native Linux protects an initialized project using run and wrap', t => {
  assert.equal(process.platform, 'linux');
  assert.notEqual(process.getuid(), 0);
  const cli = path.resolve(process.env.SECVELOPE_TEST_CLI || path.join(__dirname, '../packages/cli/bin/secvelope.cjs'));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'native-acceptance-'));
  const cwd = path.join(home, 'project');
  fs.mkdirSync(cwd, {mode:0o700});
  const call = args => spawnSync(process.execPath, [cli,...args], {cwd, encoding:'utf8',timeout:90000,
    env:{HOME:home,PATH:'/usr/local/bin:/usr/bin:/bin',TMPDIR:home,SECVELOPE_BACKEND:'native'}});
  t.after(() => {
    call(['stop']);
    fs.rmSync(home, {recursive:true,force:true});
  });
  const mustRun = (...args) => {
    const res = call(args);
    assert.ifError(res.error);
    assert.equal(res.status,0,res.stderr);
    return res;
  };
  fs.writeFileSync(path.join(cwd,'README.md'),'public\n');
  mustRun('init','--template','default','--mode','enforce','--no-hooks','--json');
  const first = mustRun('run','--json','--','sh','-c','cat README.md');
  assert.equal(first.stdout,'public\n');
  const report = JSON.parse(first.stderr.trim().split('\n').at(-1)).secvelope.kernel;
  assert.equal(report.backend,'linux-native-landlock');
  assert.equal(report.maskMode,'private-namespace');
  assert.ok(report.masks >= 1);
  assert.ok(report.abi >= 3);
  assert.equal(report.seccomp,'strict-allowlist-v1');
  assert.equal(report.qualified,false);
  t.diagnostic('Linux ' + process.arch + ' Landlock ABI ' + report.abi + ' with seccomp and private masks');
  fs.writeFileSync(path.join(cwd,'.env'),'synthetic\n');
  const check = [
    "const fs = require('node:fs'), assert = require('node:assert/strict')",
    "assert.equal(fs.readFileSync('README.md','utf8').trim(),'public')",
    "for (const name of ['.env','.secvelope/policy.json']) assert.throws(() => fs.openSync(name,'r'), {code:'EACCES'})",
    "fs.writeFileSync('drafts/review.txt','saved',{flag:'wx'})",
    "console.log('two denied opens and one permitted write')"
  ].join(';\n');
  const run = mustRun('run','--backend','native','--','node','-e',check);
  assert.match(run.stdout,/two denied opens and one permitted write/);
  assert.equal(fs.readFileSync(path.join(cwd,'drafts/review.txt'),'utf8'),'saved');
  assert.equal(fs.readFileSync(path.join(cwd,'.env'),'utf8'),'synthetic\n');
  const wrapped = mustRun('wrap','--backend','native','--','sh','-c','cat README.md');
  assert.equal(wrapped.stdout,'public\n');
  const refusal = call(['wrap','--backend','native','--','unsupported-runtime']);
  assert.notEqual(refusal.status,0);
  assert.equal(JSON.parse(refusal.stderr).error,'KERNEL_NAMED_RUNTIME_REQUIRED');
  const verified = JSON.parse(mustRun('verify','--json').stdout);
  assert.equal(verified.valid,true);
  assert.equal(verified.signaturesVerified,true);
  assert.equal(verified.kernel.launches,3);
  assert.equal(verified.kernel.exits,3);
  assert.equal(verified.kernel.unmatchedLaunches,0);
  t.diagnostic('Verified three signed launch/exit pairs, including wrap');
});
