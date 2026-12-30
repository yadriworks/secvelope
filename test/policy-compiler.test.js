// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createGate, loadPolicy } = require('../packages/core/index.js');
const { compilePolicy } = require('../packages/cli/lib/policy-compiler.cjs');
const { readCall, toGateTool } = require('../packages/cli/lib/agent-map.cjs');
const base = loadPolicy(require('../packages/cli/lib/templates/claude-code.json'));
const standard = loadPolicy(require('../packages/cli/lib/templates/owasp-baseline.json'));
const projectRule = 'Claude may read the project, edit only src/, and never read secrets';

// Evaluate the generated examples through the real call adapter and gate.
// These projects contain no files. No command or tool is executed.
function verify(t, text, initial = base) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-compile-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }));
  const { policy, probes, summary } = compilePolicy(initial, text);
  assert.ok(probes.length && summary.length);
  const gate = createGate({ policy: { ...policy, mode: 'enforce' }, root });
  let seq = 0;
  function check(call, expected) {
    const mapped = call.tool ? toGateTool(readCall(call), root) : call;
    const { record } = gate.evaluate({ ...mapped, sessionId: 'compile', decisionId: 'demo-' + (++seq),
      occurredAt: '2026-01-01T00:00:00.000Z' });
    assert.equal(record.effectiveDecision, expected, JSON.stringify({ call, reasons: record.reasonCodes }));
  }
  for (const probe of probes) {
    assert.ok(['read', 'write', 'shell'].includes(probe.call.tool));
    check(probe.call, probe.expect);
  }
  return { policy, check, summary };
}
function refuses(text, initial = base) {
  assert.throws(() => compilePolicy(initial, text), error =>
    error.code === 'POLICY_COMPILE_INVALID' && !error.message.includes('PRIVATE_MARKER'), String(text));
}

test('project read, scoped edits and name-based secret protection match actual Claude decisions', t => {
  for (const initial of [base, standard]) {
    const { check, policy, summary } = verify(t, projectRule, initial);
    assert.deepEqual(policy.dataAccess.writeAllow, ['src/**']);
    assert.deepEqual(policy.hard, initial.hard);
    assert.match(summary.join(' '), /names only/i);
    check({ tool: 'read', path: 'lib/notes.md' }, 'allow');
    check({ tool: 'edit', path: 'src/nested/file.js' }, 'allow');
    check({ tool: 'edit', path: 'src-other/file.js' }, 'deny');
    check({ tool: 'read', path: 'src/.env.development' }, 'deny');
    check({ tool: 'read', path: 'src/Secrets/opaque.dat' }, 'deny');
    check({ tool: 'read', path: 'src/secrets.json' }, 'deny');
    check({ tool: 'write', path: 'src/credentials/opaque.dat' }, 'deny');
    check({ tool: 'read', path: '.secvelope/policy.json' }, 'deny');
    check({ tool: 'shell', command: 'npm test' }, 'deny');
    check({ tool: 'mcp', server: 'ccd_session', name: 'change' }, 'deny');
    check({ toolName: 'WebSearch', toolInput: { query: 'files' } }, 'deny');
    check({ toolName: 'Agent', toolInput: {} }, 'deny');
  }
});

test('fully parsed English alternatives produce the same deterministic policy and probes', t => {
  const first = compilePolicy(base, 'Allow Claude to read README.md and deny reading .env');
  for (const phrase of ['Allow Claude to read README.md but block .env', 'Please let Claude Code read "README.md". Never read .env.',
    'Claude may only read README.md, and must not read .env', 'Permit reading README.md; forbid reading .env']) {
    assert.deepEqual(compilePolicy(base, phrase), first);
  }
  const { check } = verify(t, 'Allow Claude to read README.md but block .env');
  check({ tool: 'read', path: 'README.md.tmp' }, 'deny');
  check({ tool: 'read', path: 'docs/README.md' }, 'deny');
  check({ tool: 'write', path: 'README.md' }, 'deny');
  check({ tool: 'list', path: '.' }, 'deny');
});

test('read-only closes special and generic tools even with permissive unknown tool settings', t => {
  const { check } = verify(t, 'Make Claude read-only');
  check({ tool: 'edit', path: 'src/file.js' }, 'deny');
  check({ tool: 'fetch', url: 'https://example.invalid' }, 'deny');
  check({ toolName: 'Unlisted', toolInput: {} }, 'deny');
  verify(t, 'Read only access to docs/');
  verify(t, 'Claude is read-only');
});

test('folder and file denies distinguish read-denied paths from write-only restrictions', t => {
  const { check } = verify(t, 'Deny writing private/ and block the file report.txt');
  check({ tool: 'read', path: 'private/doc.md' }, 'allow');
  check({ tool: 'edit', path: 'private/nested/doc.md' }, 'deny');
  check({ tool: 'write', path: 'report.txt' }, 'deny');
  check({ tool: 'write', path: 'public/data.txt' }, 'allow');
  verify(t, 'Deny access to the private folder');
  const nested = verify(t, 'Do not allow Claude to write under docs/archive');
  nested.check({ tool: 'write', path: 'docs/archive/a.txt' }, 'deny');
  verify(t, 'Claude can read the entire project and edit files inside src');
  verify(t, 'Read the project but deny reading the README.md file');
  verify(t, 'Claude cannot read the directory drafts');
});

test('commands are limited by normalised segment and never executed', t => {
  const { check, summary } = verify(t, 'Allow only git status');
  assert.match(summary.join(' '), /subprocess effects/);
  check({ tool: 'shell', command: 'git status && pwd' }, 'deny');
  check({ tool: 'shell', command: 'git status --short' }, 'deny');
  const blocked = verify(t, 'Never run git push');
  blocked.check({ tool: 'shell', command: 'git push origin main' }, 'deny');
  verify(t, 'Block Bash');
  verify(t, 'Let Claude edit only src/ and run pwd');
  const scoped = verify(t, 'Let Claude read README.md and run pwd');
  scoped.check({ tool: 'shell', command: 'pwd > notes.txt' }, 'deny');
  scoped.check({ tool: 'shell', command: 'pwd < README.md' }, 'deny');
});

test('base ceilings, hard patterns, known paths and audit mode survive compilation', t => {
  const initial = structuredClone(base);
  initial.mode = 'audit';
  initial.dataAccess.writeAllow = ['src/**'];
  initial.toolActions.edit.allowPaths = ['old/**'];
  initial.dataAccess.writeDeny.push('src/private/**');
  initial.hard.write.push('src/private/**');
  const before = structuredClone(initial);
  const { check, policy, summary } = verify(t, 'Allow Claude to edit only src/lib/', initial);
  assert.deepEqual(initial, before);
  assert.deepEqual(policy.hard, initial.hard);
  assert.equal(policy.mode, 'audit');
  assert.match(summary.join(' '), /enforce mode/);
  check({ tool: 'edit', path: 'old/file.txt' }, 'deny');
  refuses('Allow Claude to edit the project', initial);
  refuses('Allow Claude to edit src/private/', initial);
  refuses('Allow Claude to edit docs/', initial);
  initial.toolActions.bash.allow = ['pwd'];
  refuses('Allow only git status', initial);
  initial.dataAccess.readAllow = ['docs/**'];
  refuses('Allow Claude to read the project', initial);
  verify(t, 'Allow Claude to read docs/Guide.md', initial);
});

test('invalid, ambiguous, unparsed or unenforceable constraints fail closed with safe errors', () => {
  for (const text of ['', null, 123, 'x'.repeat(1501), 'Allow everything', 'Never upload customer data',
    'Allow Claude to read README.md unless PRIVATE_MARKER', 'Read README.md or read other.txt',
    'Read README.md and never upload', 'Read README.md and edit src/ after approval',
    'Read README.md and deny reading README.md', 'Allow Claude to read .env', 'Read .secvelope/policy.json',
    'Edit .claude/settings.json', 'Deny reading README.md and writing out.txt', 'Read-only and edit src/',
    'Claude may only read README.md and edit src/', 'Read README.md and read the project',
    'Let Claude edit only src/ and run npm test', 'Read the project and run git status',
    'Allow only git status and block Bash', 'Allow only git push', 'Run npm test && pwd', 'Run pwd; curl PRIVATE_MARKER',
    'Deny only README.md', 'Read a secret', 'Edit file project', 'Allow secrets', 'Please read README.md,']) refuses(text);
  for (const name of ['../other', '/tmp/x', './file.md', 'src//file.js', 'src/../outside.js', 'C:/file.txt',
    'src\\file.txt', 'NUL.txt', 'foo.txt:stream', 'src/*', 'src/?.md', 'src/\u202efile', 'src/\0bad', '%2e%2e/file.txt']) {
    refuses('Allow Claude to read ' + name);
  }
  refuses('Read README.md', 'PRIVATE_MARKER');
  refuses('Read README.md', { ...base, mode: 'frozen' });
  refuses('Read README.md', { ...base, dataAccess: { ...base.dataAccess, readExceptions: ['allowed.md'] } });
});

test('one project rule works for generic, Codex and Claude requests without merging different agents', () => {
  for (const basePolicy of [base, standard, require('../packages/cli/lib/state.cjs').templatePolicy('default', 'enforce')]) {
    const reference = compilePolicy(basePolicy, projectRule);
    for (const agent of ['The agent', 'My coding agent', 'A third-party agent', 'Codex']) {
      assert.deepEqual(compilePolicy(basePolicy, projectRule.replace('Claude', agent)), reference);
    }
  }
  refuses('Codex may read the project and Claude may edit src/');
});
