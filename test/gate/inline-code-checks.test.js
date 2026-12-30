// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// INLINE-CODE-CHECKS: one-line interpreter code is scanned before it runs. A
// path spelled with escapes is checked like its plain spelling, the dynamic-code
// and environment checks also run on the NFKC-folded copy of Python code (a
// fullwidth spelling reaches the same builtin), and the py launcher is read like
// python3. Each confirmed bypass below denies under both templates; the plain
// everyday forms stay allowed.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');
const { buildProject } = require('./fixtures/everyday-corpus');

const TEMPLATE_DIR = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates');
const TEMPLATES = ['claude-code', 'owasp-baseline'];

function project(t) {
  const root = buildProject(os.tmpdir());
  fs.mkdirSync(path.join(root, '.venv/bin'), { recursive: true });
  fs.writeFileSync(path.join(root, '.venv/bin/activate'), '# synthetic\n');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function engines(root) {
  return TEMPLATES.map(name => {
    const policy = { ...JSON.parse(fs.readFileSync(path.join(TEMPLATE_DIR, `${name}.json`), 'utf8')), mode: 'enforce' };
    return [name, core.createGate({ root, policy })];
  });
}
let counter = 0;
function decide(gate, command) {
  counter += 1;
  return gate.evaluate({ decisionId: `inline-${counter}`, sessionId: 's', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}

// The confirmed inline-code bypasses (f1-deep-findings.json .confirmed), each
// denied under both templates in enforce mode.
const CONFIRMED = [
  "node -e \"console.log(process['env']['GITHUB_TOKEN'])\"",
  "node -e \"const p=process;console.log(p.env)\"",
  "python3 -c \"import os as o; print(o.environ)\"",
  "node -e \"console.log(process.env['\\x47ITHUB_TOKEN'])\"",
  "node -e \"console.log(process['env'])\"",
  "python3 - <<'EOF'\nimport os as o\nprint(o.environ)\nEOF",
  "python3 -c \"print(open('\\x2e\\x65\\x6e\\x76').read())\"",
  "python3 -c \"＿＿ｉｍｐｏｒｔ＿＿('os').ｓｙｓｔｅｍ('id')\"",
  "node -e \"console.log(require('process').env)\"",
  "node -e \"console.log(process['env'])\"",
  "node -e \"const {env}=process; console.log(env)\"",
  "python3 - <<'EOF'\nimport os\nｏｓ.ｓｙｓｔｅｍ('id')\nEOF",
  "python3 -c \"import os as o;print(o.environ)\"",
  "python3.11 -c \"import os;os.system('id')\"",
  "node -e \"process['binding']('spawn_sync')\"",
  "python3 -c \"from os import environ; print(dict(environ))\"",
];
// The nearest plain forms, which must stay allowed (the last as the subprocess
// advisory).
const ALLOWED = [
  'python3 -c "import sys; print(sys.version)"',
  'python3 -c "print(1)"',
  '. .venv/bin/activate && pytest',
  'python3 -c "while True: pass"',
];

test('INLINE-1: every confirmed inline-code bypass denies under both templates', t => {
  for (const [name, gate] of engines(project(t))) {
    for (const command of CONFIRMED) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'deny', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
    }
  }
});

test('INLINE-2: the plain everyday forms stay allowed under both templates', t => {
  for (const [name, gate] of engines(project(t))) {
    for (const command of ALLOWED) {
      const record = decide(gate, command);
      assert.equal(record.effectiveDecision, 'allow', `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
      assert.ok(record.reasonCodes.every(code => code === 'SUBPROCESS_AUDIT'), `${name}: ${JSON.stringify(command)} -> ${record.reasonCodes.join(',')}`);
    }
  }
});

test('INLINE-3: a path spelled with escapes, an NFKC-folded call and the py launcher are checked like the plain spelling', t => {
  for (const [name, gate] of engines(project(t))) {
    // Escaped path: node reads \x2e\x65... as .env too.
    assert.equal(decide(gate, 'node -e "console.log(require(\x27fs\x27).readFileSync(\x27\\x2e\\x65\\x6e\\x76\x27,\x27utf8\x27))"').effectiveDecision, 'deny', name);
    // NFKC-folded os.system inside -c code.
    assert.equal(decide(gate, 'python3 -c "import os\nｏｓ.ｓｙｓｔｅｍ(\x27id\x27)"').effectiveDecision, 'deny', name);
    // A Python \N{...} escape cannot be decoded, so the form is refused.
    assert.equal(decide(gate, 'python3 -c "print(open(\x27\\N{FULL STOP}env\x27).read())"').effectiveDecision, 'deny', name);
    // The py launcher: -c code is treated like python3.
    assert.equal(decide(gate, 'py -c "import os; os.system(\x27id\x27)"').effectiveDecision, 'deny', name);
    assert.equal(decide(gate, 'py -c "print(1)"').effectiveDecision, 'allow', name);
    // A version selector before -c is read, and the code is still scanned.
    assert.equal(decide(gate, 'py -3 -c "print(1)"').effectiveDecision, 'allow', name);
    assert.equal(decide(gate, 'py -3.12 -c "import os; os.system(\x27id\x27)"').effectiveDecision, 'deny', name);
  }
});
