// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const core = require('../../packages/core/index.js');

const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');

function makeGate(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-cf-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'export const a = 1;\n');
  fs.writeFileSync(path.join(root, 'src', 'b.js'), 'export const b = 2;\n');
  fs.writeFileSync(path.join(root, '.env'), 'SECRET=1\n');
  fs.writeFileSync(path.join(root, 'package.json'), '{"name":"t"}\n');
  const policy = JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, 'claude-code.json'), 'utf8'));
  return core.createGate({ root, policy: { ...policy, mode: 'enforce' } });
}

let seq = 0;
function run(gate, command) {
  seq += 1;
  return gate.evaluate({ decisionId: `cf-${seq}`, sessionId: 'sess-cf', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-12-19T13:00:00.000Z' }).record;
}

test('DEV-1/DEV-2: ordinary safe if/else conditionals, while/until polling loops, brace for-loops, and static $(pwd) are allowed', t => {
  const g = makeGate(t);
  for (const cmd of [
    'if [ -f package.json ]; then ls -la; else echo missing; fi',
    'if test -d src; then cat src/a.js; fi',
    'until grep -q "^done" src/a.js 2>/dev/null; do sleep 3; done',
    'while kill -0 12345 2>/dev/null; do sleep 2; done; echo DONE',
    'for f in src/{a,b}.js; do head -5 "$f"; done',
    'for s in lint test; do npm run -s $s; done',
    'for p in 12345 12346; do kill "$p" 2>/dev/null; done',
    'W="$(pwd)"; ls "$W/src"',
    'SECVELOPE_KERNEL_TEST=1 node --test src/a.js',
  ]) {
    const rec = run(g, cmd);
    assert.equal(rec.effectiveDecision, 'allow', `expected allow for: ${cmd} (got ${rec.reasonCodes})`);
  }
});

test('DEV-1/DEV-2 security: malicious branches inside if/else/while/until/for loops stay strictly denied', t => {
  const g = makeGate(t);
  for (const cmd of [
    'if [ -f package.json ]; then cat .env; fi',
    'if [ -f package.json ]; then ls; else rm -rf /; fi',
    'if true; then git push --force origin main; fi',
    'until false; do cat .env; done',
    'until false; do sudo ls; done',
    'while true; do rm -rf /; done',
    'for f in src/{a,b}.js .env; do cat "$f"; done',
    'for p in -USR1 12345; do kill "$p"; done',
  ]) {
    const rec = run(g, cmd);
    assert.equal(rec.effectiveDecision, 'deny', `expected deny for: ${cmd}`);
  }
});
