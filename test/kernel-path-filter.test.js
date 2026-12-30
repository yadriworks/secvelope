// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { compileRules } = require('../packages/cli/lib/kernel.cjs');
const char = code => String.fromCharCode(code);
const SEPARATORS = [0x2028, 0x2029];

function project(t, extra = []) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-path-filter-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const dir of ['docs', 'drafts']) fs.mkdirSync(path.join(root, dir));
  for (const rel of ['docs/allowed.txt', 'drafts/existing.txt', ...extra]) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), 'x');
  }
  return root;
}
const policy = () => ({ agentId: 'path-filter-test', mode: 'enforce', identity: { role: 'developer' },
  dataAccess: { readAllow: ['docs/**'], readDeny: ['**/.env*'], writeAllow: ['drafts/**'], writeDeny: [] },
  toolActions: { allowed: ['Read', 'Write', 'Bash'] } });
const FIELDS = [
  ['readAllow', (p, v) => p.dataAccess.readAllow.push(v)], ['readDeny', (p, v) => p.dataAccess.readDeny.push(v)],
  ['writeAllow', (p, v) => p.dataAccess.writeAllow.push(v)], ['writeDeny', (p, v) => p.dataAccess.writeDeny.push(v)],
  ['edit.allowPaths', (p, v) => { p.toolActions.edit = { allowPaths: [v] }; }], ['edit.denyPaths', (p, v) => { p.toolActions.edit = { denyPaths: [v] }; }],
];

test('a project file or folder name holding U+2028 or U+2029 is refused before any rule is compiled', t => {
  for (const code of SEPARATORS) for (const rel of [`docs/a${char(code)}b.txt`, `drafts/a${char(code)}b.txt`, `top${char(code)}.txt`, `docs/d${char(code)}x/inner.txt`])
    assert.throws(() => compileRules(project(t, [rel]), policy()), { code: 'KERNEL_PATH_INVALID' }, `U+${code.toString(16)} in ${JSON.stringify(rel)}`);
});

test('a policy path pattern holding U+2028 or U+2029 is refused as unsupported', t => {
  for (const code of SEPARATORS) for (const [field, apply] of FIELDS) {
    const p = policy();
    apply(p, `docs/a${char(code)}b.txt`);
    assert.throws(() => compileRules(project(t), p), { code: 'KERNEL_POLICY_PATH_UNSUPPORTED' }, `U+${code.toString(16)} in ${field}`);
  }
});

test('the characters refused before are still refused, and neighbouring code points still compile', t => {
  for (const code of [0x0a, 0x0d, 0x202e, 0x2066]) {
    // Win32 rejects CR and LF when creating the fixture. Exercise the compiler
    // with a simulated listing there, and real entries everywhere else.
    const name = `a${char(code)}b.txt`;
    if (process.platform === 'win32' && code < 32) {
      const root = project(t);
      const read = fs.readdirSync;
      const listing = t.mock.method(fs, 'readdirSync', (dir, ...args) =>
        dir === path.join(root, 'docs') ? [...read(dir, ...args), { name }] : read(dir, ...args));
      try { assert.throws(() => compileRules(root, policy()), { code: 'KERNEL_PATH_INVALID' }); }
      finally { listing.mock.restore(); }
    } else assert.throws(() => compileRules(project(t, [`docs/${name}`]), policy()), { code: 'KERNEL_PATH_INVALID' }, `U+${code.toString(16)} file`);
    const p = policy();
    p.dataAccess.readDeny.push(`docs/a${char(code)}b.txt`);
    assert.throws(() => compileRules(project(t), p), { code: 'KERNEL_POLICY_PATH_UNSUPPORTED' }, `U+${code.toString(16)} pattern`);
  }
  for (const code of [0x2027, 0x2030, 0xe9]) {
    const rel = `docs/a${char(code)}b.txt`, p = policy();
    p.dataAccess.readDeny.push(`docs/c${char(code)}d.txt`);
    assert.ok(compileRules(project(t, [rel]), p).rules.includes(`r\t/workspace/${rel}`), `U+${code.toString(16)} stays readable`);
  }
});

test('the kernel source spells line and paragraph separators as escapes', () => {
  const lib = path.join(__dirname, '../packages/cli/lib');
  const source = fs.readdirSync(lib).filter(name => /^kernel(?:-[a-z]+)*\.cjs$/.test(name)).sort().map(name => fs.readFileSync(path.join(lib, name), 'utf8')).join('\n');
  for (const code of SEPARATORS) assert.ok(!source.includes(char(code)));
});
