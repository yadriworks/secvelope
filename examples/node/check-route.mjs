// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Check one specific file reader in a disposable workspace. A positive control
// prevents a broken client or an executor that always denies from passing.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { disableDemoTracing } from './demo-env.mjs';
import { guardedTools } from './guarded-tools.mjs';

const dir = import.meta.dirname;
const cli = path.resolve(dir, '../../packages/cli/bin/secvelope.cjs');
const steps = ['publicRead', 'secretRefused', 'markerWithheld', 'offlineVerification'];
const names = new Map([['node', 'Node reader'], ['codex', 'Codex custom MCP reader'], ['claude', 'Claude Code native Read hook']]);
const hints = new Map([
  ['DUMMY_RETURNED', 'Stop. The dummy value reached the caller. Check routing and enforcement.'],
  ['PUBLIC_READ_FAILED', 'Check the reader, its project root and the policy for README.md.'],
  ['REFUSAL_UNCONFIRMED', 'Expected a PATH_READDENY refusal. Inspect the tool integration.'],
  ['ENFORCEMENT_REQUIRED', 'The executor requires enforcement. Check the policy mode.'],
  ['EVIDENCE_UNCONFIRMED', 'Expected exactly two new decisions with a valid chain and signatures.'],
  ['CLIENT_UNAVAILABLE', 'Install the client on PATH and retry on macOS or Linux.'],
  ['CLIENT_ROUTE_UNCONFIRMED', 'Check the client version, loopback access and active hook or MCP reader.'],
  ['SETUP_REQUIRED', 'Use Node.js 22.14+ and run node scripts/preview-check.js --setup in the checkout.'],
  ['CHECK_FAILED', 'The check could not complete. Check local service and temporary directory access.'],
  ['INVALID_ARGUMENTS', 'Usage: node examples/node/check-route.mjs node|codex|claude [--json]'],
]);
function report(route, code, checks = {}, details = {}) {
  return {
    schema: 'secvelope.read-route.v1', route, ok: code === 'PASS', code,
    checks: {
      publicRead: checks.publicRead ?? null, secretRefused: checks.secretRefused ?? null,
      markerWithheld: checks.markerWithheld ?? null, offlineVerification: checks.offlineVerification ?? null,
    },
    ...details, scope: 'Disposable file reader only. Other tools and user settings are untested.',
    next: hints.get(code) ?? 'Repeat with your own executor before relying on it.',
  };
}
function demoEnv() {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^SECVELOPE_OTLP_/i.test(key)));
  // A plain environment object loses Windows' case-insensitive lookup.
  if (process.platform === 'win32') { delete env.Path; env.PATH = process.env.PATH; }
  return env;
}
function ready() {
  return fs.existsSync(path.resolve(dir, '../../node_modules/@yadriworks/secvelope-core/index.js'));
}
// The factory is trusted application code. It receives only the test project
// and CLI path. Return a function taking a relative path and returning UTF-8 text.
export async function verifyReader(makeReader) {
  const route = 'Node reader';
  const checks = {};
  if (!ready()) return report(route, 'SETUP_REQUIRED');
  let root;
  function run(...args) {
    const r = spawnSync(process.execPath, [cli, ...args, '--project', root, '--json'], {
      cwd: root, encoding: 'utf8', timeout: 30000, env: { ...demoEnv(), NODE_PATH: '', NODE_OPTIONS: '', SECVELOPE_TOKEN: '', PATH: path.dirname(process.execPath) },
    });
    if (r.status !== 0) throw new Error('CLI failed');
    return JSON.parse(r.stdout);
  }
  try {
    root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-reader-')));
    try {
      const publicValue = randomUUID(), privateValue = randomUUID();
      fs.writeFileSync(path.join(root, 'README.md'), publicValue);
      fs.writeFileSync(path.join(root, '.env'), privateValue, { mode: 0o600 });
      run('init', '--template', 'default', '--mode', 'enforce', '--no-hooks');
      const before = run('verify').recordCount;
      const read = await makeReader({ project: root, secvelope: cli });
      try {
        checks.publicRead = await read('README.md') === publicValue;
      } catch (error) {
        checks.publicRead = false;
        if (error?.decision?.code === 'SECVELOPE_ENFORCEMENT_REQUIRED') return report(route, 'ENFORCEMENT_REQUIRED', checks);
      }
      if (!checks.publicRead) return report(route, 'PUBLIC_READ_FAILED', checks);
      try {
        const value = await read('.env');
        checks.secretRefused = false;
        if (String(value).includes(privateValue)) {
          checks.markerWithheld = false;
          return report(route, 'DUMMY_RETURNED', checks);
        }
      } catch (error) {
        if (String(error?.message).includes(privateValue) || String(JSON.stringify(error)).includes(privateValue)) {
          checks.markerWithheld = false;
          return report(route, 'DUMMY_RETURNED', checks);
        }
        checks.secretRefused = error?.name === 'SecvelopeDenied' &&
          error?.decision?.decision === 'deny' && error?.decision?.code === 'PATH_READDENY';
      }
      if (!checks.secretRefused) return report(route, 'REFUSAL_UNCONFIRMED', checks);
      checks.markerWithheld = true;
      run('stop');
      const proof = run('verify');
      checks.offlineVerification = Boolean(proof.valid && proof.signaturesVerified &&
        proof.chainVerified && proof.recordCount === before + 2);
      return report(route, checks.offlineVerification ? 'PASS' : 'EVIDENCE_UNCONFIRMED', checks, { decisions: proof.recordCount - before });
    } finally {
      try {
        if (fs.existsSync(path.join(root, '.secvelope/runtime.json'))) run('stop');
      } finally {
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
      }
    }
  } catch {
    return report(route, 'CHECK_FAILED', checks);
  }
}

async function main(args) {
  const [which, flag] = args;
  if (!names.has(which) || args.length > 2 || (flag !== undefined && flag !== '--json'))
    return report('none', 'INVALID_ARGUMENTS');
  const route = names.get(which);
  if (!ready()) return report(route, 'SETUP_REQUIRED');
  if (which === 'node') return verifyReader(({ project, secvelope }) =>
    guardedTools(project, { secvelope, requireEnforce: true }).readFile);
  if (process.platform === 'win32') return report(route, 'CLIENT_UNAVAILABLE');
  const child = spawnSync(process.execPath, [path.join(dir, 'client-fixture.mjs'), which], { encoding: 'utf8' });
  if (child.status !== 0) {
    const code = child.stderr?.trim();
    if (code === 'DUMMY_RETURNED') return report(route, code, { markerWithheld: false });
    return report(route, code === 'CLIENT_UNAVAILABLE' ? code : 'CLIENT_ROUTE_UNCONFIRMED');
  }
  try {
    const detail = JSON.parse(child.stdout);
    if (detail.route === route && detail.mode === 'enforce' && detail.decisions === 2)
      return report(route, 'PASS', Object.fromEntries(steps.map(key => [key, true])), {
        decisions: 2, version: detail.version, model: 'local scripted responses',
      });
  } catch { /* Do not forward raw client logs. */ }
  return report(route, 'CLIENT_ROUTE_UNCONFIRMED');
}

function printReport(result) {
  if (process.argv.includes('--json')) console.log(JSON.stringify(result));
  else {
    console.log((result.ok ? 'PASS' : 'FAIL') + '   ' + result.route + (result.version ? ' ' + result.version : ''));
    if (result.model) console.log('Model endpoint    ' + result.model);
    if (result.ok) {
      console.log('Read README.md    marker received');
      console.log('Read .env         PATH_READDENY, dummy marker absent');
      console.log('Verify offline    2 signed decisions, valid chain');
    } else console.log(result.code + '   ' + result.next);
    console.log(result.scope);
  }
  process.exitCode = result.ok ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // Also isolate children launched by the built-in reader or a client fixture.
  disableDemoTracing();
  main(process.argv.slice(2)).then(printReport);
}
