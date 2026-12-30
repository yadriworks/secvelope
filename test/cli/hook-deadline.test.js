// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The hook must answer before Claude Code gives up on it. Claude Code does not treat a hook it
// cancelled for time as a deny, so for each event the hook's own deadline, plus time for node to
// start, stays below the timeout `secvelope init` writes into .claude/settings.local.json.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const state = require('../../packages/cli/lib/state.cjs');
const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');

const STARTUP_MS = 1000;

test('HOOK-DEADLINE-1: the internal deadline of every hook event is below the timeout init writes for it', async t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hook-deadline-')));
  const bin = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-hook-bin-')));
  t.after(() => { fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(bin, { recursive: true, force: true }); });
  await state.initialize(root, { mode: 'enforce', template: 'claude-code' });
  const binPath = path.join(bin, 'secvelope.cjs'); fs.writeFileSync(binPath, '// fixture\n');
  await claudeHook.installHook({ project: root, binPath });
  const settings = JSON.parse(fs.readFileSync(path.join(root, '.claude', 'settings.local.json'), 'utf8'));
  const written = new Map();
  for (const [event, groups] of Object.entries(settings.hooks)) {
    for (const group of groups) for (const hook of group.hooks) if (hook.command.includes('secvelope-managed')) written.set(event, hook.timeout);
  }
  assert.deepEqual([...written.keys()].sort(), ['PreToolUse', 'SessionStart', 'Stop']);
  for (const [event, timeoutSeconds] of written) {
    // The largest deadline the environment can ask for, and the default.
    for (const env of [{}, { SECVELOPE_HOOK_DEADLINE_MS: String(claudeHook.HOOK_DEADLINE_MS) }, { SECVELOPE_HOOK_DEADLINE_MS: '99999' }]) {
      const deadline = claudeHook.eventDeadlineMs(event, env);
      assert.ok(deadline + STARTUP_MS <= timeoutSeconds * 1000, `${event}: deadline ${deadline} ms + ${STARTUP_MS} ms startup must stay under the ${timeoutSeconds} s host timeout`);
    }
  }
  assert.equal(claudeHook.eventDeadlineMs('PreToolUse', {}), claudeHook.HOOK_DEADLINE_MS);
});
