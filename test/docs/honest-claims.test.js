// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Honest copy. Each limit MVP-1 ships with is stated where a reader meets it: KNOWN-ISSUES.md,
// the threat model, the README, docs/mcp.md and the recovery guide (docs/recovery.md, which also
// carries the "if every call is blocked" recovery and the remove fallback for when the CLI is
// already gone). No user-facing text makes one of the banned claims. The statements that describe
// behaviour are checked against the code that has it, so a change to the gate or the CLI that makes
// a sentence false fails here too.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');
const KNOWN = 'KNOWN-ISSUES.md', THREAT = 'docs/threat-model.md', README = 'README.md', MCP = 'docs/mcp.md', KIT = 'docs/recovery.md';

function read(rel) { return fs.readFileSync(path.join(ROOT, rel), 'utf8'); }
// Markdown to comparable prose: no emphasis or code marks, one space between words, lower case.
const norm = text => text.replace(/[`*]/g, '').replace(/\s+/g, ' ').toLowerCase();

// Each required statement: the files that must hold it, and the phrasings that must all be present.
const REQUIRED = [
  { id: 'path-races', files: [KNOWN, THREAT, README, KIT],
    must: [/path races by agent-started processes are not contained/] },
  { id: 'headless-tally', files: [KNOWN, THREAT, README, KIT],
    must: [/headless claude -p and ci have no user channel, so the tally is invisible there/] },
  { id: 'init-grants', files: [KNOWN, THREAT, README, KIT],
    must: [/the init grants widen writes outside the project/] },
  { id: 'denial-journal', files: [KNOWN, THREAT, README, KIT],
    must: [/the denial journal (?:\([^)]*\) )?holds concrete targets/, /(?:guarded|kept from the agent) only by the hard deny set/, /\.secvelope\/reports\/denials\.json/] },
  { id: 'uninstall-stale-mcp', files: [KNOWN, THREAT, README, MCP, KIT],
    must: [/after npm rm -g without secvelope remove, stale \.mcp\.json proxy entries break mcp servers/, /remove fallback/] },
  { id: 'lock-friction', files: [KNOWN, THREAT, README, MCP, KIT],
    must: [/lock is friction against agent-started processes, not a boundary/] },
  { id: 'keychain-at-rest', files: [KNOWN, THREAT, README, MCP, KIT],
    must: [/keychain custody is at rest only/] },
  { id: 'verify-limit', files: [KNOWN, THREAT, README, KIT],
    must: [/verify detects damage, not a rewrite by a key holder/] },
  { id: 'audit-false-positive-class', files: [KNOWN, THREAT],
    must: [/false-positive class/, /secvelope's own development/, /prose/, /waived for this release/] },
  { id: 'string-level-limit', files: [KNOWN, THREAT, README, KIT],
    must: [/string-level/, /command substitution/, /runs unchecked in audit/] },
];

// The claims no user-facing text may make. "Insecure" (an OWASP risk name) and "security" are not hits.
const BANNED = [
  ['secure', /\bsecure(?:d|ly)?\b/i],
  ['prevents exfiltration', /\bprevents?\s+exfiltration\b/i],
  ['rug-pull', /\brug[\s-]?pull/i],
  ['only a human can loosen', /\bonly\s+an?\s+(?:human|person)(?:\s+at\s+a\s+terminal)?\s+can\s+loosen\b/i],
  ['blocks nothing', /\bblocks\s+nothing\b/i],
];
// User-facing text: every document and example, the packages (CLI output, help, templates and the
// standards mapping), and the policies. Tests and internal tooling are not user-facing.
const SKIP_DIRS = new Set(['node_modules', '.git', '.worktrees', 'test', 'graft', 'scripts', 'tools']);
const TEXT = /\.(?:md|cjs|js|json|txt|py|sh|yml|yaml|html)$/;
function userFacing(dir = ROOT, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) { if (!SKIP_DIRS.has(entry.name) && !entry.name.startsWith('.')) userFacing(path.join(dir, entry.name), out); continue; }
    if (entry.isFile() && TEXT.test(entry.name) && !/^package-lock\.json$/.test(entry.name)) out.push(path.relative(ROOT, path.join(dir, entry.name)).split(path.sep).join('/'));
  }
  return out;
}

test('HONEST-1: each required statement is in each file that must hold it', () => {
  const texts = new Map([KNOWN, THREAT, README, MCP, KIT].map(rel => [rel, norm(read(rel))]));
  const missing = [];
  for (const { id, files, must } of REQUIRED)
    for (const rel of files) for (const pattern of must) if (!pattern.test(texts.get(rel))) missing.push(`${rel}: ${id} (${pattern.source})`);
  assert.deepEqual(missing, []);
});

test('HONEST-2: no user-facing text makes a banned claim', () => {
  const files = userFacing();
  for (const rel of [README, KNOWN, THREAT, MCP, KIT, 'CHANGELOG.md', 'packages/cli/lib/human.cjs', 'packages/cli/lib/claude-hook.cjs'])
    assert.ok(files.includes(rel), `the scan covers ${rel}`);
  const hits = [];
  for (const rel of files) {
    const lines = read(rel).split('\n');
    lines.forEach((line, index) => { for (const [name, pattern] of BANNED) if (pattern.test(line)) hits.push(`${rel}:${index + 1}: ${name}`); });
    // A banned phrase broken across a line wrap is still the phrase.
    const joined = norm(lines.join(' '));
    for (const [name, pattern] of BANNED) if (pattern.test(joined) && !hits.some(hit => hit.startsWith(`${rel}:`) && hit.endsWith(`: ${name}`))) hits.push(`${rel}: ${name} (across lines)`);
  }
  assert.deepEqual(hits, []);
});

test('HONEST-3: the recovery guide has the blocked-call recovery and the remove fallback, in the CLI\'s own terms', () => {
  const kit = read(KIT);
  const headings = kit.split('\n').filter(line => /^#{1,6} /.test(line)).map(line => line.trim());
  for (const heading of ['## If every call is blocked', '## Remove Secvelope', '## Remove Secvelope when the CLI is already gone'])
    assert.ok(headings.includes(heading), `the kit has ${heading}`);
  const recovery = kit.slice(kit.indexOf('## If every call is blocked'), kit.indexOf('## Remove Secvelope'));
  const fallback = kit.slice(kit.indexOf('## Remove Secvelope when the CLI is already gone'));
  // The hook marker the manual steps tell a person to look for is the one the hook is written with.
  const { HOOK_MARKER } = require('../../packages/cli/lib/agent-hooks.cjs');
  assert.ok(recovery.includes(`# ${HOOK_MARKER}`) && fallback.includes(`# ${HOOK_MARKER}`), `both sections name # ${HOOK_MARKER}`);
  // The recovery quotes the hook's missing-CLI sentence as the hook prints it.
  const hookSource = read('packages/cli/lib/claude-hook.cjs');
  const quoted = 'the Secvelope CLI or the Node.js this project\'s hook runs is no longer where the hook expects it';
  assert.ok(recovery.includes(quoted) && hookSource.includes(quoted), 'the recovery quotes the hook\'s missing-CLI sentence');
  for (const code of ['POLICY_CHANGED_OUTSIDE_SECVELOPE', 'RECEIPT_RECOVERY_REQUIRED', 'SECVELOPE_PROJECT_MOVED'])
    assert.ok(recovery.includes(code), `the recovery covers ${code}`);
  // The remove fallback: reinstall and remove first, then the manual restore from the saved records.
  for (const needle of ['secvelope remove', 'npm rm -g @yadriworks/secvelope-cli', '.claude/settings.local.json', '.secvelope/mcp/<server>.json',
    '.mcp.json', 'security find-generic-password', 'claude mcp add-json -s local', '"in": "env"', '"in": "args"', '"in": "dsn"'])
    assert.ok(fallback.includes(needle), `the remove fallback names ${needle}`);
  // The record fields and the placeholder the manual steps read are the ones mcp-config writes.
  const config = read('packages/cli/lib/mcp-config.cjs');
  assert.match(config, /\$\{secvelope-keychain:\$\{account\}\}/, 'the Keychain placeholder is ${secvelope-keychain:<account>}');
  assert.match(fallback, /\$\{secvelope-keychain:<account>\}/);
  for (const field of ["'original'", "'secrets'", "'service'", "'scope'"]) assert.ok(config.includes(field), `records hold ${field}`);
  assert.match(config, /\$\{secret\.prefix\}:\$\{text\(secret\)\}/, 'a postgres password goes back as prefix:password');
  // remove deletes the journal and the tally the kit names, where the service writes them.
  const service = require('../../packages/cli/lib/service.cjs');
  assert.equal(path.relative('/s', service.journalFile('/s')), path.join('reports', 'denials.json'));
  assert.equal(service.JOURNAL_MAX_ENTRIES, 256);
  assert.equal(service.JOURNAL_RETENTION_MS, 7 * 24 * 3600 * 1000);
  const { TALLY, TALLY_SHOWN } = require('../../packages/cli/lib/state.cjs');
  for (const name of [TALLY, TALLY_SHOWN]) assert.ok(fallback.includes(`.secvelope/${name}`), `the fallback deletes .secvelope/${name}`);
});

// The gate as the copy describes it: in audit, a name spliced by command substitution runs unchecked
// (enforce denies it), and prose naming secvelope in a command the gate cannot parse is blocked.
test('HONEST-4: the string-level limit and the audit false-positive class hold as written', t => {
  const core = require('../../packages/core/index.js');
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-honest-')));
  const home = path.join(base, 'home'), root = path.join(base, 'project');
  fs.mkdirSync(home);
  fs.mkdirSync(path.join(root, '.secvelope'), { recursive: true });
  fs.writeFileSync(path.join(root, '.secvelope', 'policy.json'), '{}\n');
  const previous = process.env.HOME;
  process.env.HOME = home;
  t.after(() => { if (previous === undefined) delete process.env.HOME; else process.env.HOME = previous; fs.rmSync(base, { recursive: true, force: true }); });
  const spliced = '$(printf secv)elope init --mode audit', prose = 'sh -c "echo secvelope is great"';
  for (const name of ['claude-code', 'owasp-baseline']) {
    const policy = JSON.parse(read(`packages/cli/lib/templates/${name}.json`));
    const decide = mode => {
      const gate = core.createGate({ root, policy: { ...policy, mode } });
      let n = 0;
      return command => gate.evaluate({ decisionId: `d-${++n}`, sessionId: 's-honest', toolName: 'Bash', toolInput: { command }, occurredAt: '2026-10-13T00:00:00.000Z' }).record;
    };
    const audit = decide('audit'), enforce = decide('enforce');
    const a = audit(spliced);
    assert.deepEqual([a.originalDecision, a.effectiveDecision], ['deny', 'allow'], `${name}: the spliced name runs unchecked in audit`);
    assert.equal(enforce(spliced).effectiveDecision, 'deny', `${name}: enforce denies the spliced name`);
    const p = audit(prose);
    assert.deepEqual([p.effectiveDecision, p.reasonCodes.at(0)], ['deny', 'TAMPER_UNCHECKED'], `${name}: prose naming secvelope is blocked in audit`);
  }
});
