// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A disposable project and two fixed requests. Only the dispatcher reads tools' files.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isSupportedNode, MIN_NODE_VERSION } = require('../packages/cli/lib/version.cjs');
const { runNpm } = require('./lib/run-npm');

const checkout = path.resolve(__dirname, '..');
const setup = 'node scripts/preview-check.js --setup';

function nodeHelp() {
  const lines = ['Secvelope needs Node.js ' + MIN_NODE_VERSION + ' or newer. You are running v' + process.versions.node + '.'];
  if (process.platform === 'darwin' && !process.versions.node.startsWith('22.')) {
    const bin = ['/opt/homebrew/opt/node@22/bin', '/usr/local/opt/node@22/bin'].find(dir => fs.existsSync(path.join(dir, 'node')));
    if (bin) lines.push('To try the installed Homebrew Node 22 for this command only, run', '  PATH="' + bin + ':$PATH" ' + setup);
  }
  if (process.platform !== 'win32') lines.push('With nvm, run', '  nvm install 22 && nvm use 22 && ' + setup);
  lines.push('You can install Node.js 24 from https://nodejs.org/en/download. Reopen your terminal and run', '  ' + setup);
  return lines.join('\n');
}

function demoEnv() {
  return Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^SECVELOPE_OTLP_/i.test(key)));
}

function verifyPreview(entry, parent = os.tmpdir()) {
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
      if (fs.existsSync(path.join(root, '.secvelope', 'runtime.json'))) run(['stop']);
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 6 });
    } catch (error) {
      if (!failure) throw error;
      throw new AggregateError([failure, error], failure.message + ' (cleanup also failed)');
    }
  }
}
// Only the source checkout needs setup. The package tests pass their own
// installed CLI to verifyPreview and must exercise that installation as-is.
async function main(args) {
  if (!isSupportedNode()) {
    console.error(nodeHelp());
    return 1;
  }
  if (args.length === 1 && args[0] === '--setup') {
    try {
      runNpm(['ci', '--ignore-scripts'], { cwd: checkout, env: demoEnv(), stdio: 'inherit' });
    } catch (error) {
      console.error(error.code === 'ENOENT' ? 'Secvelope needs npm. Install Node.js with npm and retry.' :
        'Dependency installation failed. Resolve the npm error above and retry ' + setup);
      return 1;
    }
  } else if (args.length && !(args.length === 1 && args[0] === '--sidecar')) {
    console.error('Usage: node scripts/preview-check.js [--setup | --sidecar]');
    return 1;
  }
  if (!fs.existsSync(path.join(checkout, 'node_modules', '@yadriworks', 'secvelope-core', 'index.js'))) {
    console.error('Secvelope workspace dependencies are missing. From the repository root, run\n  ' + setup);
    return 1;
  }
  if (args[0] === '--sidecar') {
    await require('./lib/preview-sidecar').verifySidecar();
    return 0;
  }
  const result = verifyPreview(path.join(checkout, 'packages/cli/bin/secvelope.cjs'));
  console.log('ALLOWED   read ' + result.read[0] + ' and checked its contents');
  console.log('BLOCKED   read .env before execution (' + result.blocked + ')');
  console.log('VERIFIED  ' + result.verified + ' new signed decisions offline after stopping the service');
  return 0;
}
if (require.main === module) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code; }).catch(error => {
    console.error('Preview failed. ' + error.message);
    process.exitCode = 1;
  });
}
module.exports = { verifyPreview };
