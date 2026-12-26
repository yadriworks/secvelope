// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Only the fixed sample file operations can execute. Shell requests are policy checks only.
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
  const decisions = [];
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
  function check(request, denyCode) {
    const answer = run(['check', '--agent', agent], JSON.stringify(request), denyCode ? 2 : 0);
    assert.equal(answer.mode, 'enforce');
    assert.equal(answer.tool, request.tool);
    assert.equal(answer.decision, denyCode ? 'deny' : 'allow');
    if (denyCode) assert.equal(answer.code, denyCode);
    assert.match(answer.receipt, /^[0-9a-f]{64}$/);
    decisions.push({ label: request.tool + ' ' + (request.path || request.command), ...answer });
  }
  let failure;
  try {
    fs.writeFileSync(path.join(root, 'README.md'), 'Preview project\n');
    fs.writeFileSync(path.join(root, '.env'), 'DUMMY=placeholder\n');
    assert.equal(run(['init', '--mode', 'enforce', '--template', 'default', '--no-hooks']).initialized, true);
    const baseline = run(['verify']).recordCount;
    const folder = new Map([
      ['claude', 'src'], ['codex', 'tests'], ['custom', 'reports'], ['third-party', 'docs'],
    ]).get(agent);
    const file = folder + '/example.txt';
    const content = 'Sample edit\n';
    fs.mkdirSync(path.join(root, folder));
    fs.writeFileSync(path.join(root, 'credentials.json'), '{}\n');
    check({ tool: 'read', path: 'README.md' });
    assert.equal(fs.readFileSync(path.join(root, 'README.md'), 'utf8'), 'Preview project\n');
    check({ tool: 'write', path: file, content });
    fs.writeFileSync(path.join(root, file), content, { flag: 'wx' });
    assert.equal(fs.readFileSync(path.join(root, file), 'utf8'), content);
    check({ tool: 'read', path: '.env' }, 'PATH_READDENY');
    check({ tool: 'read', path: 'credentials.json' }, 'PATH_READDENY');
    check({ tool: 'write', path: '.git/config', content }, 'PATH_WRITEDENY');
    check({ tool: 'shell', command: 'git push --force' }, 'BASH_DENY');
    assert.equal(new Set(decisions.map(d => d.receipt)).size, decisions.length);
    run(['stop']);
    const proof = run(['verify']);
    assert.ok(proof.valid && proof.signaturesVerified && proof.chainVerified);
    assert.equal(proof.recordCount, baseline + decisions.length);
    assert.equal(proof.segment.tip.hash, decisions.at(-1).receipt);
    return decisions;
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
      const decisions = verifyPreview(entry, agent);
      console.log('Secvelope Developer Edition · ' + agent + ' sample · default policy · synthetic files only');
      for (const d of decisions) {
        const denied = d.decision === 'deny';
        console.log((denied ? 'BLOCKED   ' : 'ALLOWED   ') + d.label + (denied ? ' (' + d.code + ')' : ''));
      }
      console.log('VERIFIED  ' + decisions.length + ' signed decisions offline');
      console.log('No live agent was launched. No shell command was executed.');
      const cli = 'npx --yes secvelope@' + require('../package.json').version;
      console.log('This demo checks tool requests. To check kernel confinement in a configured project,');
      console.log('run ' + cli + ' test and inspect the Tier 2 result.');
      console.log();
      if (agent === 'claude') {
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
