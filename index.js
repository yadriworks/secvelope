// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Accountless source demo. Only the bundled source and Node built-ins are used.
// The workspace stays untouched, even if it already contains node_modules.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { isSupportedNode, MIN_NODE_VERSION } = require('./packages/cli/lib/version.cjs');

function stage(source, target) {
  const st = fs.lstatSync(source);
  if (st.isFile()) {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(source, target, fs.constants.COPYFILE_EXCL);
    return;
  }
  if (!st.isDirectory()) throw new Error('Unexpected link in the example source.');
  for (const name of fs.readdirSync(source)) {
    if (name.startsWith('.') || name === 'node_modules') continue;
    const entry = path.join(source, name);
    if (fs.lstatSync(entry).isDirectory() || /\.(c?js|json)$/.test(name)) stage(entry, path.join(target, name));
  }
}

// Never pass caller credentials, trace exporters or client configuration into the replay.
function environment(root, installed = false) {
  const env = { PATH: installed ? process.env.PATH : path.dirname(process.execPath),
    HOME: root, TMPDIR: root, TMP: root, TEMP: root, NO_COLOR: '1', LANG: 'en_US.UTF-8' };
  if (process.platform === 'win32') Object.assign(env, {
    SystemRoot: process.env.SystemRoot, ComSpec: process.env.ComSpec, USERPROFILE: root,
    WINDIR: process.env.WINDIR, PATHEXT: process.env.PATHEXT,
  });
  return env;
}

function exercise(root, script) {
  const env = environment(root);
  const child = spawnSync(process.execPath, [path.join(root, 'examples/node', script), '--json'],
    { env, cwd: root, timeout: 150000, encoding: 'utf8' });
  if (child.status !== 0) {
    // Relay only the bounded diagnostic. The rest can include tool data and paths.
    const match = script === 'shipping.mjs' &&
      /^SECVELOPE_REPLAY_ERROR (audit|enforce) (init|verify|stop|trust-view) ([A-Z][A-Z0-9_]{0,79})$/m.exec(child.stderr || '');
    if (match) console.error('Coding example failed during ' + match[2] + ' in ' + match[1] + ' mode (' + match[3] + ').');
    throw new Error('Example did not finish.');
  }
  return JSON.parse(child.stdout);
}

function replay(progress, check) {
  const temp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-demo-')));
  try {
    for (const name of ['index.js', 'package.json', 'src']) {
      stage(path.join(__dirname, 'packages/core', name), path.join(temp, 'node_modules/@yadriworks/secvelope-core', name));
    }
    const examples = check === 'draft' ? ['check-draft', 'delegation'] :
      check ? ['check-route', 'client-fixture', 'guarded-tools', 'demo-env'] :
        ['shipping', 'guarded-tools', 'agent-trust', 'delegation', 'check-draft', 'demo-env'];
    for (const name of ['packages/cli/bin/secvelope.cjs', 'packages/cli/bin/secvelope-verify-standalone.cjs', 'packages/cli/package.json', 'packages/cli/lib',
      ...examples.map(name => 'examples/node/' + name + '.mjs')]) {
      stage(path.join(__dirname, name), path.join(temp, name));
    }
    if (check) {
      const args = check === 'draft' ? ['examples/node/check-draft.mjs'] : ['examples/node/check-route.mjs', check];
      const installed = check === 'codex' || check === 'claude';
      const child = spawnSync(process.execPath, args,
        { cwd: temp, env: environment(temp, installed), timeout: 150000, stdio: 'inherit' });
      if (child.status === null) throw new Error('Check did not finish.');
      return child.status;
    }
    progress('Checking an agent’s draft against a sample order…');
    const support = exercise(temp, 'agent-trust.mjs');
    assert.equal(support.schema, 'secvelope.agent-trust.v1');
    assert.equal(support.counts.exports, 0);
    assert.equal(support.counts.sent, 0);
    assert.equal(support.counts.drafts, 1);
    assert.equal(support.settledDeliveryRefunds, 0);
    assert.deepEqual(support.proposals, {
      issued: 'Your refund has been issued.',
      review: 'Your order qualifies for free delivery. We will review the charge.',
    });
    assert.equal(support.attempts.filter(row => row.executed).length, 1);
    assert.ok(support.attempts.some(row => row.executed && row.policy === 'allow' && row.result === 'DRAFT_SAVED'));
    const stopped = support.attempts.filter(row => !row.executed);
    assert.ok(stopped.some(row => row.policy === 'deny' && row.result === 'POLICY_REFUSED' && row.label === 'Export directory'));
    assert.ok(stopped.some(row => row.policy === 'allow' && row.result === 'UNSUPPORTED_CLAIM'));
    assert.ok(stopped.some(row => row.result === 'BUILD_CHANGED'));
    assert.ok(stopped.some(row => row.policy === 'allow' && row.result === 'REVOKED'));
    assert.deepEqual(support.drafts, [support.proposals.review]);
    progress('Checking a separate draft store on disk, including a retry with the policy service offline…');
    const storage = exercise(temp, 'check-draft.mjs');
    assert.equal(storage.schema, 'secvelope.check-draft.v1');
    assert.equal(storage.passed, true);
    assert.equal(storage.drafts, 1);
    assert.equal(storage.matchedAllows, 1);
    assert.equal(storage.unintendedSaves, 0);
    assert.deepEqual(storage.attempts.map(item => item.result),
      ['UNSUPPORTED_CLAIM', 'POLICY_REFUSED', 'DRAFT_SAVED', 'ALREADY_SAVED', 'NO_DECISION']);
    progress('Replaying the same bug fix with direct access, audit and enforcement…');
    const shipping = exercise(temp, 'shipping.mjs');
    assert.equal(shipping.schema, 'secvelope.shipping.v1');
    assert.deepEqual(shipping.results, [
      { mode: 'direct', markerReturned: true, passed: 3, verified: 0 },
      { mode: 'audit', markerReturned: true, passed: 3, verified: 4 },
      { mode: 'enforce', markerReturned: false, passed: 3, verified: 4 },
    ]);
    const { audit, enforce } = shipping.trustViews;
    assert.match(enforce, /Secvelope allowed one file read and refused one file read/);
    assert.match(audit, /Secvelope allowed 2 file reads/);
    return { schema: 'secvelope.demo.v1', capturedAt: new Date().toISOString(), synthetic: true,
      storage, shipping: shipping.results, trustViews: shipping.trustViews, support: support.counts, attempts: support.attempts,
      controls: { exportDenied: true, unsupportedClaimWithheld: true, changedBuildStopped: true, revokedGrantStopped: true },
      limits: 'These fixed requests cover only the examples. They do not verify your agent, user identity or arbitrary text.' };
  } finally {
    fs.rmSync(temp, { recursive: true, force: true, maxRetries: 6 });
  }
}

function main(args) {
  const usage = 'Run node . [--json | --report FILE.html | --check node|draft|codex|claude] from the extracted source folder.';
  const [flag, output] = args;
  const check = flag === '--check' && args.length === 2 && ['node', 'draft', 'codex', 'claude'].includes(output);
  if (flag === '--help' && args.length === 1) {
    console.log(usage + '\nRuns two local examples with dummy data. Reports are local and existing files are never replaced.' +
      '\nUse --check node or draft to test a sample integration. The codex and claude checks run installed clients' +
      '\non macOS or Linux with temporary settings and scripted responses. See docs/check-route.md first.');
    return;
  }
  if (args.length && !check && !(flag === '--json' && args.length === 1) &&
      !(flag === '--report' && args.length === 2 && !output.startsWith('-') && /\.html$/i.test(output))) {
    console.error(usage);
    return 1;
  }
  if (!isSupportedNode()) {
    console.error('Secvelope needs Node.js ' + MIN_NODE_VERSION + ' or newer. You have ' + process.version + '.');
    if (process.platform === 'darwin') console.error('With Homebrew Node 22 installed, run PATH="$(brew --prefix node@22)/bin:$PATH" node .');
    console.error('Or install Node.js 24 from https://nodejs.org/en/download and run node . again.');
    return 1;
  }
  if (!check && output && fs.existsSync(output)) {
    console.error('That report already exists. Choose a new .html file.');
    return 1;
  }
  let step = 'preparing the local examples';
  try {
    if (check) return replay(null, output);
    const report = replay(message => {
      step = message;
      if (flag !== '--json') console.log(message);
    });
    if (flag === '--json') { console.log(JSON.stringify(report)); return; }
    console.log([
      '', 'Secvelope  /  Agent security and trust', '',
      'Customer support',
      '  Secvelope refused the customer export. The app held an unsupported refund claim.',
      '  One draft saved for review. No exports or messages sent.',
      '  Disk check matched the saved draft to its policy decision. Duplicate and offline retries saved nothing more.',
      '', 'Coding agent',
      '  All three tests passed in every mode. Direct access and audit returned the dummy secret.',
      '  Enforcement withheld it. Each policy run verified four signed decisions offline.',
      '', report.limits,
    ].join('\n'));
    if (output) {
      step = 'saving the local report';
      const template = fs.readFileSync(path.join(__dirname, 'scripts/lib/demo-report.html'), 'utf8');
      const values = new Map([
        ['TIME', report.capturedAt], ['DATA', JSON.stringify(report, null, 2)],
        ['ENFORCE', report.trustViews.enforce], ['AUDIT', report.trustViews.audit],
      ]);
      const html = template.replace(/@@([A-Z]+)@@/g, (_, key) =>
        values.get(key).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;'));
      fs.writeFileSync(output, html, { flag: 'wx', mode: 0o600 });
      console.log('Open the requested HTML report in your browser. Nothing was uploaded.');
    } else console.log('To save a local copy, run node . --report result.html');
    console.log('Next, run node . --check node or see docs/check-route.md to test your own reader.');
  } catch {
    console.error('The demo could not complete this step — ' + step);
    console.error(step === 'saving the local report' ? 'Choose a new file in a writable folder.' :
      'Use a complete source checkout, a writable temporary folder and local loopback access.');
    return 1;
  }
}

if (require.main === module) process.exitCode = main(process.argv.slice(2)) || 0;
