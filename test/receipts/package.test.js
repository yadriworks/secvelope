// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { npmInvocation } = require('../../packages/cli/lib/npm-invocation.cjs');
const npmSync = (args, options) => { const call = npmInvocation(args); return execFileSync(call.file, call.args, options); };
const core = require('@yadriworks/ringwall-core');
const { root } = require('./fixtures');
const { checkGraph } = require('../../scripts/check-require-graph');

test('RECEIPT-PACKAGE-1: exact frozen namespace preserves five prior exports and exposes no key material/test hooks', () => {
  assert.deepEqual(Object.keys(core).sort(), ['analyzeBash', 'canonicalPath', 'createGate', 'glob', 'loadPolicy', 'receipts', 'selfProtection', 'validatePolicy']);
  assert.deepEqual(Object.keys(core.receipts).sort(), ['createChain', 'createStoreCheck', 'createWriter', 'diagnoseStore', 'explain', 'exportBundle', 'exportSegment', 'keys', 'processIdentity', 'readSegment', 'verifyBundle', 'verifyReceipts', 'verifySegmentBundle']);
  assert.deepEqual(Object.keys(core.receipts.keys).sort(), ['enroll', 'open', 'rotate']);
  assert.ok(Object.isFrozen(core.receipts)); assert.ok(Object.isFrozen(core.receipts.keys));
  assert.deepEqual(Object.keys(core.receipts.createChain()), ['configure']);
});

test('RECEIPT-PACKAGE-2: isolated offline installed package writes, deduplicates, exports and verifies without runtime dependencies', t => {
  const folder = root(t, 'receipt-pack-'), repo = path.resolve(__dirname, '../..');
  const archives = path.join(folder, 'archives'), installed = path.join(folder, 'installed');
  fs.mkdirSync(archives); fs.mkdirSync(installed);
  const env = { ...process.env, npm_config_cache: path.join(folder, 'cache'), npm_config_ignore_scripts: 'true', npm_config_audit: 'false', npm_config_fund: 'false' };
  const packed = JSON.parse(npmSync(['pack', '--ignore-scripts', '--json', '--pack-destination', archives],
    { cwd: path.join(repo, 'packages/core'), env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })).at(0);
  assert.ok(packed.files.some(file => file.path === 'src/receipts/writer.js'));
  assert.ok(packed.files.some(file => file.path === 'src/store/local-backend.js'));
  assert.ok(packed.files.every(file => ['index.js', 'package.json', 'LICENSE', 'LICENSES/MIT-derived.txt', 'NOTICE', 'COMMERCIAL-LICENSE.md', 'README.md'].includes(file.path) ||
    ['src/policy/', 'src/gate/', 'src/receipts/', 'src/store/'].some(prefix => file.path.startsWith(prefix))));
  fs.writeFileSync(path.join(installed, 'package.json'), JSON.stringify({ name: 'receipt-fixture', version: '1.0.0', private: true }));
  npmSync(['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', path.join(archives, packed.filename)], { cwd: installed, env, stdio: ['ignore', 'pipe', 'pipe'] });
  const destination = path.join(installed, 'node_modules/@yadriworks/ringwall-core');
  assert.equal(fs.lstatSync(destination).isSymbolicLink(), false);
  const metadata = JSON.parse(fs.readFileSync(path.join(destination, 'package.json'), 'utf8'));
  for (const name of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies', 'scripts']) assert.equal(Object.hasOwn(metadata, name), false);
  const source = `
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {receipts}=require('@yadriworks/ringwall-core');
(async()=>{const root=path.join(process.cwd(),'owned');fs.mkdirSync(root,{mode:0o700});
const a=await receipts.keys.enroll({root,streamId:'packed'}),w=receipts.createWriter(a);
const d={version:1,decisionId:'d',sessionId:'s',agentId:'a',toolName:'Read',originalDecision:'allow',effectiveDecision:'allow',mode:'enforce',layer:'policy',ruleId:null,policyPointer:null,policyRevision:'r',policyDigest:'a'.repeat(64),inputDigest:'b'.repeat(64),occurredAt:'2026-09-25T00:00:00.000Z'};
const ack=await w.writeDecision(d);assert.equal(ack.committed,true);assert.equal((await w.writeDecision(d)).duplicate,true);
const bytes=await receipts.exportBundle(a);const report=receipts.verifyBundle(bytes,{publicKeys:a.publicKeys,expectedContext:{streamId:'packed'}});
assert.equal(report.chainVerified,true);assert.equal(report.hmacVerified,false);assert.equal(report.externalCutVerified,false);
assert.throws(()=>require('@yadriworks/ringwall-core/src/receipts/keys'),{code:'ERR_PACKAGE_PATH_NOT_EXPORTED'});
await w.close();process.stdout.write('receipts-packed-ok');})().catch(()=>process.exitCode=1);`;
  assert.equal(execFileSync(process.execPath, ['-e', source], { cwd: installed, env, encoding: 'utf8' }), 'receipts-packed-ok');
});

test('RECEIPT-PACKAGE-3: only the thirteen exact receipt test paths receive the public self-import exception', t => {
  const repo = path.resolve(__dirname, '../..'), folder = root(t, 'receipt-graph-');
  const tracked = execFileSync('git', ['ls-files', '-z'], { cwd: repo, encoding: 'utf8' }).split('\0').filter(Boolean);
  for (const file of tracked) { fs.mkdirSync(path.dirname(path.join(folder, file)), { recursive: true }); fs.copyFileSync(path.join(repo, file), path.join(folder, file)); }
  execFileSync('git', ['init', '--quiet', folder]); execFileSync('git', ['add', '--', ...tracked], { cwd: folder });
  assert.deepEqual(checkGraph(folder), []);
  for (const file of ['test/receipts/unlisted.test.js', 'test/receipts/helper.js']) {
    fs.mkdirSync(path.dirname(path.join(folder, file)), { recursive: true });
    fs.writeFileSync(path.join(folder, file), "require('@yadriworks/ringwall-core');\n");
    execFileSync('git', ['add', '--', file], { cwd: folder });
    assert.ok(checkGraph(folder).some(finding => finding.rule === 'external-dependency'));
    execFileSync('git', ['rm', '--cached', '--', file], { cwd: folder, stdio: 'ignore' }); fs.unlinkSync(path.join(folder, file));
  }
});
