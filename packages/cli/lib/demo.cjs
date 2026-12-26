// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A disposable project and two fixed requests. Only the dispatcher reads tools' files.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
function demoEnv() {
  const { TMPDIR, TEMP, TMP, SystemRoot, WINDIR, COMSPEC, LANG, LC_ALL } = process.env;
  return { TMPDIR, TEMP, TMP, SystemRoot, WINDIR, COMSPEC, LANG, LC_ALL };
}

function verifyPreview(entry, agent, parent = os.tmpdir()) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(parent, 'secvelope-preview-')));
  const env = { ...demoEnv(), NODE_PATH: '', SECVELOPE_TOKEN: '', NO_COLOR: '1' };
  // The demo needs only Node. Avoid discovery of unrelated agent installs
  // and resolve Windows temp aliases the same way as the test workers.
  delete env.Path;
  env.PATH = path.dirname(process.execPath);
  if (process.platform === 'win32') env.TEMP = env.TMP = fs.realpathSync.native(os.tmpdir());
  const actions = [];
  function run(args, input, expected = 0) {
    const result = spawnSync(process.execPath, [entry, ...args, '--project', root, '--json'], {
      input, cwd: root, env, encoding: 'utf8', timeout: 30000,
      stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
    });
    const step = 'secvelope ' + args[0] + ' failed: ';
    if (result.error) throw new Error(step + result.error.message, { cause: result.error });
    assert.equal(result.status, expected, step + (result.stderr || result.stdout));
    return JSON.parse(result.stdout);
  }
  function check(file, expected) {
    const answer = run(['check', '--agent', agent], JSON.stringify({ tool: 'read', path: file }), expected);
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
      if (fs.existsSync(path.join(root, '.secvelope', 'runtime.json'))) run(['stop']);
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 6 });
    } catch (error) {
      if (!failure) throw error;
      throw new AggregateError([failure, error], failure.message + ' (cleanup also failed)');
    }
  }
}
function runDemo(entry) {
  const agent = process.argv[3] || 'claude';
  if (process.argv.length > 4 || !['claude', 'codex', 'third-party', 'custom'].includes(agent)) {
    console.error('Usage: secvelope demo [claude|codex|third-party|custom]');
    process.exitCode = 1;
  } else {
    try {
      const r = verifyPreview(entry, agent);
      console.log('Secvelope Developer Edition · ' + agent + ' sample · synthetic files only');
      console.log('ALLOWED   read README.md');
      console.log('BLOCKED   read .env (' + r.blocked + ')');
      console.log('VERIFIED  ' + r.verified + ' signed decisions offline');
      console.log('No live agent was launched.');
      console.log();
      if (agent === 'claude') {
        const cli = 'npx --yes secvelope@' + require('../package.json').version;
        console.log('Ready to protect Claude Code? In a trusted project, review and approve the hooks.');
        console.log('  ' + cli + ' init --template claude-code --mode enforce');
        console.log('  ' + cli + ' run --hook claude');
        console.log('In another terminal in the same project, watch decisions with');
        console.log('  ' + cli + ' trustview');
      } else {
        console.log('To protect a live agent, route its tools through a trusted executor.');
        console.log('https://github.com/yadriworks/secvelope/blob/main/docs/any-agent.md');
      }
      console.log('Learn more at https://secvelope.yadriworks.ai/');
    } catch (err) {
      console.error('Demo verification failed.', err.message);
      process.exitCode = 1;
    }
  }
}
module.exports = { runDemo };
