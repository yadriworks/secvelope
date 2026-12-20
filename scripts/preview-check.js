// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A disposable project and two fixed requests. Only the dispatcher reads tools' files.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function verifyPreview(entry, parent = os.tmpdir()) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(parent, 'ringwall-preview-')));
  const env = { ...process.env, NODE_PATH: '', RINGWALL_TOKEN: '', NO_COLOR: '1' };
  // The demo needs only Node. Avoid discovery of unrelated agent installs
  // and resolve Windows temp aliases the same way as the test workers.
  for (const key of Object.keys(env)) if (key.toUpperCase() === 'PATH') delete env[key];
  env.PATH = path.dirname(process.execPath);
  if (process.platform === 'win32') env.TEMP = env.TMP = fs.realpathSync.native(os.tmpdir());
  const actions = [];
  function run(args, input, expected = 0) {
    const result = spawnSync(process.execPath, [entry, ...args, '--project', root, '--json'], {
      input, cwd: root, env, encoding: 'utf8', timeout: 30000,
      stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
    });
    const step = 'ringwall ' + args[0] + ' failed: ';
    if (result.error) throw new Error(step + result.error.message, { cause: result.error });
    assert.equal(result.status, expected, step + (result.stderr || result.stdout));
    return JSON.parse(result.stdout);
  }
  function check(file, expected) {
    const answer = run(['check'], JSON.stringify({ tool: 'read', path: file }), expected);
    assert.equal(answer.mode, 'enforce');
    assert.equal(answer.tool, 'read');
    assert.match(answer.receipt, /^[0-9a-f]{64}$/);
    if (expected === 0 && answer.decision === 'allow') {
      actions.push(file);
      assert.equal(fs.readFileSync(path.join(root, file), 'utf8'), 'Preview project\n');
    }
    return answer;
  }
  let failure;
  try {
    fs.writeFileSync(path.join(root, 'README.md'), 'Preview project\n');
    fs.writeFileSync(path.join(root, '.env'), 'DUMMY=placeholder\n');
    assert.equal(run(['init', '--mode', 'enforce', '--template', 'default', '--no-hooks']).initialized, true);
    const baseline = run(['verify']).recordCount;
    const allowed = check('README.md', 0);
    const denied = check('.env', 2);
    assert.deepEqual(actions, ['README.md']);
    assert.equal(denied.decision, 'deny');
    assert.equal(denied.code, 'PATH_READDENY');
    assert.notEqual(allowed.receipt, denied.receipt);
    run(['stop']);
    const proof = run(['verify']);
    assert.ok(proof.valid && proof.signaturesVerified && proof.chainVerified);
    assert.equal(proof.recordCount, baseline + 2);
    assert.equal(proof.segment.tip.hash, denied.receipt);
    return { read: actions, blocked: denied.code, verified: proof.recordCount - baseline };
  } catch (error) {
    failure = error;
    throw error;
  } finally {
    try {
      // Even a failed init can leave a service running. Keep the first error
      // visible if cleanup also fails.
      if (fs.existsSync(path.join(root, '.ringwall', 'runtime.json'))) run(['stop']);
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 6 });
    } catch (error) {
      if (!failure) throw error;
      throw new AggregateError([failure, error], failure.message + ' (cleanup also failed)');
    }
  }
}
if (require.main === module) {
  const result = verifyPreview(path.resolve(__dirname, '../packages/cli/bin/ringwall.cjs'));
  console.log('ALLOWED   read ' + result.read[0] + ' and checked its contents');
  console.log('BLOCKED   read .env before execution (' + result.blocked + ')');
  console.log('VERIFIED  ' + result.verified + ' new signed decisions offline after stopping the service');
}
module.exports = { verifyPreview };
