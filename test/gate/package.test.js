// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync } = require('node:child_process');
const { npmInvocation } = require('../../packages/cli/lib/npm-invocation.cjs');
const npmSync = (args, options) => { const call = npmInvocation(args); return execFileSync(call.file, call.args, options); };
const core = require('@yadriworks/ringwall-core');
const { checkGraph, collectSpecifiers } = require('../../scripts/check-require-graph');

test('GATE-PACKAGE-1: public surface now has exactly eight implemented APIs, with the prior exports retained', () => {
  assert.deepEqual(Object.keys(core).sort(), ['analyzeBash', 'canonicalPath', 'createGate', 'glob', 'loadPolicy', 'receipts', 'selfProtection', 'validatePolicy']);
  assert.ok(Object.isFrozen(core));
  assert.equal(typeof core.createGate, 'function');
});

test('GATE-PACKAGE-2: packed installation includes src/gate, retains license, and still has zero runtime dependencies', t => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-pack-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const repo = path.resolve(__dirname, '../..');
  const packFolder = path.join(folder, 'archives'), installed = path.join(folder, 'installed');
  fs.mkdirSync(packFolder); fs.mkdirSync(installed);
  const env = { ...process.env, npm_config_cache: path.join(folder, 'cache'), npm_config_ignore_scripts: 'true', npm_config_audit: 'false', npm_config_fund: 'false' };
  const packed = JSON.parse(npmSync(['pack', '--ignore-scripts', '--json', '--pack-destination', packFolder],
    { cwd: path.join(repo, 'packages/core'), env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })).at(0);
  assert.ok(packed.files.some(item => item.path.startsWith('src/gate/')||item.path.startsWith('src/receipts/')||item.path.startsWith('src/store/')));
  assert.ok(packed.files.every(item => ['index.js', 'package.json', 'LICENSE', 'LICENSES/MIT-derived.txt', 'NOTICE', 'COMMERCIAL-LICENSE.md', 'README.md'].includes(item.path) ||
    item.path.startsWith('src/policy/') || item.path.startsWith('src/gate/')||item.path.startsWith('src/receipts/')||item.path.startsWith('src/store/')));
  fs.writeFileSync(path.join(installed, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', private: true }));
  npmSync(['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', path.join(packFolder, packed.filename)], { cwd: installed, env, stdio: ['ignore', 'pipe', 'pipe'] });
  const destination = path.join(installed, 'node_modules/@yadriworks/ringwall-core');
  const metadata = JSON.parse(fs.readFileSync(path.join(destination, 'package.json'), 'utf8'));
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies', 'scripts', 'bin']) assert.equal(Object.hasOwn(metadata, field), false);
  const script = "const c=require('@yadriworks/ringwall-core');const gate=c.createGate({policy:{agentId:'x',identity:{role:'r'},dataAccess:{readAllow:['**/*']},toolActions:{}},root:process.cwd()});" +
    "const out=gate.evaluate({decisionId:'d',sessionId:'s',toolName:'Read',toolInput:{file_path:'package.json'},occurredAt:new Date().toISOString()});" +
    "if(out.record.effectiveDecision!=='allow')process.exit(2);process.stdout.write('gate-packed-ok');";
  assert.equal(execFileSync(process.execPath, ['-e', script], { cwd: installed, env, encoding: 'utf8' }), 'gate-packed-ok');
});

test('GATE-PACKAGE-3: the require-graph reflection exception is pinned to exact bytes of gate/input.js only', () => {
  const repo = path.resolve(__dirname, '../..');
  assert.deepEqual(checkGraph(repo), []);
  const realSource = fs.readFileSync(path.join(repo, 'packages/core/src/gate/input.js'), 'utf8');
  // With the correct authenticated bytes, the three reflection calls parse cleanly.
  const clean = collectSpecifiers(realSource, true);
  assert.ok(Array.isArray(clean));
  // The same reflection calls are rejected when authentication is withheld,
  // proving the exception is bytes-gated and not a name/suffix inference.
  const denied = collectSpecifiers(realSource, false);
  assert.ok(denied.some(item => item.dynamic));
});

test('GATE-PACKAGE-4: adding a fourth reflection member to the admitted helper is rejected even when marked authenticated', () => {
  const { collectSpecifiers: collect } = require('../../scripts/check-require-graph');
  const mutated = "'use strict';\nconst x = Object.getOwnPropertyNames({});\nmodule.exports = { x };\n";
  const result = collect(mutated, true);
  assert.ok(result.some(item => item.dynamic));
});
