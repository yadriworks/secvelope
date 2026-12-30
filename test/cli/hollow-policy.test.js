// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A hollowed policy: `**/.env` removed from readDeny and the change accepted, so the accept record
// matches and the gate runs. status and init name the template claim it lacks; enforce switches only
// for a person at a terminal, and records the missing claims in the accept record.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const hollow = require('../../packages/cli/lib/hollow-policy.cjs');

const cli = path.resolve(__dirname, '..', '..', 'packages', 'cli', 'bin', 'secvelope.cjs');
// Test only: stands in for a person at a terminal (see the file).
const HUMAN_PRESENT = path.join(__dirname, '..', 'helpers', 'human-present.cjs');
function run(args, { human = false, env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...(human ? ['--require', HUMAN_PRESENT] : []), cli, ...args],
      { env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 120000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end('');
  });
}
function tmp(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hollow-')));
  // One hook, in this order: node runs after hooks in the order they were added, and a removed
  // folder leaves its service running.
  t.after(async () => { await run(['stop', '--project', root, '--json']).catch(() => {}); fs.rmSync(root, { recursive: true, force: true }); });
  return root;
}
const PATH_ONLY = { PATH: '/usr/bin:/bin' };
const LINE = '! policy weaker than the template: dataAccess.readDeny **/.env';

async function hollowed(t) {
  const project = tmp(t);
  fs.mkdirSync(path.join(project, '.claude'));
  const init = await run(['init', '--project', project, '--mode', 'audit', '--json'], { env: PATH_ONLY });
  assert.equal(init.code, 0, init.stderr);
  const file = path.join(project, '.secvelope', 'policy.json');
  const policy = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(policy.mode, 'audit');
  assert.ok(policy.dataAccess.readDeny.includes('**/.env'));
  policy.dataAccess.readDeny = policy.dataAccess.readDeny.filter(pattern => pattern !== '**/.env');
  fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
  // The matching accept record: the change reviewed and accepted, as a person would.
  const accept = await run(['policy', 'accept', '--project', project, '--json'], { human: true });
  assert.equal(accept.code, 0, accept.stdout + accept.stderr);
  return { project, file };
}

test('status names the claim a hollowed policy lacks, and enforce with no terminal exits 3', async t => {
  const { project, file } = await hollowed(t);
  const status = await run(['status', '--project', project]);
  assert.equal(status.code, 0, status.stderr);
  assert.ok(status.stdout.split('\n').includes(LINE), status.stdout);
  const json = JSON.parse((await run(['status', '--project', project, '--json'])).stdout);
  assert.deepEqual(json.weakerThanTemplate, ['dataAccess.readDeny **/.env']);
  // policy explain names the same claim, and says the accept record only detects drift.
  const explain = await run(['policy', 'explain', '--project', project]);
  assert.equal(explain.code, 0, explain.stderr);
  assert.ok(explain.stdout.split('\n').includes(LINE), explain.stdout);
  assert.match(explain.stdout, /^record {3}.*\(drift\).*none of its fields \(by, recordedAt, weakerThanTemplate\) is authenticated$/m);

  const before = fs.readFileSync(file);
  const accepted = fs.readFileSync(path.join(project, '.secvelope', 'policy-accepted.json'));
  const enforce = await run(['enforce', '--project', project]);
  assert.equal(enforce.code, 3, enforce.stdout + enforce.stderr);
  assert.ok(enforce.stderr.includes(LINE), enforce.stderr);
  assert.match(enforce.stderr, /^x secvelope enforce .* Nothing was changed\.$/m);
  // Nothing changed: the policy is still in audit and the record is the one accepted.
  assert.ok(fs.readFileSync(file).equals(before));
  assert.ok(fs.readFileSync(path.join(project, '.secvelope', 'policy-accepted.json')).equals(accepted));
  const asJson = await run(['enforce', '--project', project, '--json']);
  assert.equal(asJson.code, 3);
  assert.equal(JSON.parse(asJson.stderr.trim().split('\n').at(-1)).error, 'E_LOOSEN_NEEDS_HUMAN');
  assert.ok(fs.readFileSync(file).equals(before));

  // A person at the terminal confirms: enforce switches and the record names what the policy lacks.
  const confirmed = await run(['enforce', '--project', project, '--json'], { human: true });
  assert.equal(confirmed.code, 0, confirmed.stdout + confirmed.stderr);
  const body = JSON.parse(confirmed.stdout.trim().split('\n').at(-1));
  assert.equal(body.mode, 'enforce');
  assert.deepEqual(body.weakerThanTemplate, ['dataAccess.readDeny **/.env']);
  const record = JSON.parse(fs.readFileSync(path.join(project, '.secvelope', 'policy-accepted.json'), 'utf8'));
  assert.deepEqual(record.weakerThanTemplate, ['dataAccess.readDeny **/.env']);
  assert.equal(record.by, 'enforce');
});

test('init on the existing project prints the same line; a policy that holds every claim prints none and enforces without asking', async t => {
  const { project } = await hollowed(t);
  const init = await run(['init', '--project', project], { env: PATH_ONLY });
  assert.ok(init.stdout.split('\n').includes(LINE), init.stdout);
  // init's own self-test reads .env and expects the audit record of a deny: the hollowed policy no
  // longer denies it, so init says the self-test failed and exits 1.
  assert.equal(init.code, 1, init.stdout + init.stderr);
  assert.match(init.stdout, /^self-test failed /m);

  const whole = tmp(t);
  fs.mkdirSync(path.join(whole, '.claude'));
  assert.equal((await run(['init', '--project', whole, '--mode', 'audit', '--json'], { env: PATH_ONLY })).code, 0);
  const status = await run(['status', '--project', whole]);
  assert.ok(!status.stdout.includes('weaker than the template'), status.stdout);
  const enforce = await run(['enforce', '--project', whole, '--json']);
  assert.equal(enforce.code, 0, enforce.stderr);
  assert.equal(JSON.parse(enforce.stdout).mode, 'enforce');
  const record = JSON.parse(fs.readFileSync(path.join(whole, '.secvelope', 'policy-accepted.json'), 'utf8'));
  assert.equal(Object.hasOwn(record, 'weakerThanTemplate'), false);
});

test('the claims come from the template mapping, offline: a weakened guardrail and a renamed template', () => {
  const template = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', 'claude-code.json'), 'utf8'));
  assert.deepEqual(hollow.weakerThanTemplate(template), []);
  const weaker = { ...template, contentGuardrails: { ...template.contentGuardrails, injection: 'audit' } };
  assert.deepEqual(hollow.weakerThanTemplate(weaker), ['contentGuardrails.injection deny']);
  // A policy that names no shipped template has nothing to be compared with (KNOWN-ISSUES.md).
  assert.deepEqual(hollow.weakerThanTemplate({ ...template, version: 'custom' }), []);
  const many = Array.from({ length: 10 }, (_, index) => `dataAccess.readDeny p${index}`);
  assert.equal(hollow.weakerLine(many), `! policy weaker than the template: ${many.slice(0, 8).join(', ')}, and 2 more`);
});
