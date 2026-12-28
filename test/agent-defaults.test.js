// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const { spawnSync } = require('node:child_process');
const { claudeDefault, codexDefault } = require('../packages/cli/lib/agent-defaults.cjs');
const { callsFor } = require('../packages/cli/lib/codex-hook.cjs');
const base = () => JSON.parse(fs.readFileSync(path.join(__dirname, '../packages/cli/lib/templates/claude-code.json'), 'utf8'));
const event = (tool_name, command) => ({ hook_event_name: 'PreToolUse', cwd: '/work', tool_name, tool_input: { command } });

for (const [name, make] of [['claude', claudeDefault], ['codex', codexDefault]]) {
  test(name + ' default excludes project test and build commands', () => {
    for (const command of make({ ...base(), mode: 'enforce' }).toolActions.bash.allow)
      assert.doesNotMatch(command, /^(node(?! --version$)|npm (?!ci --ignore-scripts$|--version$)|npx|pytest|python|go |cargo |sh |bash |make|git commit)/, command);
  });
  test(name + ' default keeps every secret read denial of the base template', () => {
    const denied = new Set(make({ ...base(), mode: 'enforce' }).dataAccess.readDeny);
    for (const rule of base().dataAccess.readDeny) assert.ok(denied.has(rule), rule);
  });
}
test('codex adapter checks every file in a patch, including a move target', () => {
  const calls = callsFor(event('apply_patch', '*** Begin Patch\n*** Update File: src/a.js\n*** Move to: .env\n@@\n+x\n*** Add File: test/b.js\n+y\n*** End Patch'));
  assert.deepEqual(calls.map(call => call.path), ['src/a.js', '.env', 'test/b.js'].map(file => path.join('/work', file)));
  assert.deepEqual(calls.map(call => call.content), ['', 'x\n', 'y\n']);
});
test('codex adapter refuses what it cannot read', () => {
  for (const bad of [event('apply_patch', 'nothing'), event('apply_patch', '*** Begin Patch\n*** Copy File: a\n*** End Patch'), event('Bash', ''), event('new_tool', 'x')])
    assert.throws(() => callsFor(bad));
});
test('codex adapter turns malformed input into an explicit deny', () => {
  const result = spawnSync(process.execPath, [path.join(__dirname, '../packages/cli/lib/codex-hook.cjs'), '--project', __dirname], { input: 'x', encoding: 'utf8' });
  assert.equal(JSON.parse(result.stdout).hookSpecificOutput.permissionDecision, 'deny');
});

test('Codex hook installation refuses a linked settings directory', { skip: process.platform === 'win32' }, t => {
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'codex-settings-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const target = path.join(root, 'target');
  fs.mkdirSync(target);
  fs.symlinkSync(target, path.join(root, '.codex'));
  assert.throws(() => require('../packages/cli/lib/codex-hook.cjs').install(root));
  assert.deepEqual(fs.readdirSync(target), []);
});
