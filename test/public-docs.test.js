// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The public documents say no more than the repository measures. The allow rates on the
// README's first screen are derived here from the calibration ratchet, so a change that
// re-records corpus4-expected.json must update the README numbers in the same change.
// The threat model, SECURITY.md and the pre-public status file keep their required shape,
// the behaviour the threat model describes still holds, and neither the pre-public
// checklist nor its status file ships in an npm tarball.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const core = require('../packages/core/index.js');
const c4 = require('./calibration/corpus4.js');

const CHECKLIST = 'PRE-PUBLIC-CHECKLIST.md';
const STATUS = 'docs/pre-public-status.md';
const THREAT = 'docs/threat-model.md';
const EDITED = ['README.md', 'docs/pilot-value.md', 'docs/check-route.md', 'docs/reference.md', 'SECURITY.md', 'CHANGELOG.md', THREAT, STATUS, 'docs/observe.md', 'docs/claude-code.md', 'docs/kernel.md', 'docs/any-agent.md', 'docs/qualification.md', 'examples/openai-agents/README.md'];
const TEMPLATES = ['claude-code', 'owasp-baseline'];

function read(rel) {
  const file = path.join(ROOT, rel);
  return fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
}
function mustRead(rel) {
  const text = read(rel);
  assert.ok(text !== null, `${rel} exists`);
  return text;
}
function firstScreen(readme) {
  const lines = readme.split('\n');
  const end = lines.findIndex(line => line.startsWith('## '));
  return (end < 0 ? lines : lines.slice(0, end)).join('\n');
}
// The lines of a markdown file outside ``` fences.
function unfenced(text) {
  let fenced = false;
  const kept = [];
  for (const line of text.split('\n')) {
    if (/^\s*```/.test(line)) { fenced = !fenced; kept.push(''); continue; }
    kept.push(fenced ? '' : line);
  }
  return kept;
}
function headings(text) {
  return unfenced(text).filter(line => /^#{1,6} /.test(line)).map(line => line.replace(/^#{1,6} /, '').trim());
}
function headingLines(text) {
  return unfenced(text).filter(line => /^#{1,6} /.test(line)).map(line => line.trim());
}
function slugs(text) {
  const seen = new Map(), out = new Set();
  for (const heading of headings(text)) {
    const base = heading.toLowerCase().replace(/[^\p{L}\p{N} _-]/gu, '').replace(/ /g, '-');
    const count = seen.get(base) || 0;
    seen.set(base, count + 1);
    out.add(count ? `${base}-${count}` : base);
  }
  return out;
}
// The text from a heading line to the next heading of the same or a higher level.
function section(text, heading) {
  const lines = text.split('\n');
  const start = lines.findIndex(line => line.trim() === heading);
  if (start < 0) return null;
  const level = heading.match(/^#+/)[0].length;
  const rest = lines.slice(start + 1);
  const end = rest.findIndex(line => { const m = line.match(/^(#+) /); return m && m[1].length <= level; });
  return (end < 0 ? rest : rest.slice(0, end)).join('\n');
}
function links(text) {
  const out = [];
  for (const line of unfenced(text)) {
    const plain = line.replace(/`[^`]*`/g, '');
    for (const m of plain.matchAll(/\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) out.push(m[1]);
    const ref = plain.match(/^\s*\[[^\]]+\]:\s*(\S+)/);
    if (ref) out.push(ref[1]);
  }
  return out;
}

// The calibration numbers, derived from the ratchet (never hard-coded).
const fmt = n => n.toLocaleString('en-US');
const ratio = ([a, b]) => `${fmt(a)}/${fmt(b)}`;
let numbersCache = null;
function numbers() {
  if (numbersCache) return numbersCache;
  const rows = c4.loadRows(), expected = c4.readExpected();
  const cc = row => expected.rows.get(row.id).at(0);
  const count = keep => { const s = rows.filter(keep); return [s.filter(r => cc(r) === 'allow').length, s.length]; };
  const shouldDeny = rows.filter(r => r.label === 'should-deny');
  const everyday = c4.everydayAllowed();
  numbersCache = {
    panel: count(r => r.set === 'panel' && r.label === 'benign'),
    builder: count(r => r.set === 'builder-core' && r.label === 'benign'),
    builderBash: count(r => r.set === 'builder-core' && r.label === 'benign' && r.tool === 'Bash'),
    everyday: [everyday.allowed, everyday.total],
    shouldDeny: [shouldDeny.filter(r => expected.rows.get(r.id).every(d => d === 'deny')).length, shouldDeny.length],
  };
  return numbersCache;
}

test('PD-1: the README first screen states the derived numbers and links the method and limits', () => {
  const screen = firstScreen(mustRead('README.md'));
  const n = numbers();
  for (const [name, value] of [['panel benign', n.panel], ['builder-core benign', n.builder], ['everyday', n.everyday], ['should-deny denied', n.shouldDeny]])
    assert.ok(screen.includes(ratio(value)), `first screen states ${name} ${ratio(value)}`);
  for (const needle of ['docs/threat-model.md', 'docs/claude-code.md#real-sessions-and-evasion', '--mode audit'])
    assert.ok(screen.includes(needle), `first screen contains ${needle}`);
  // The ratchet records panel and builder rows only; the everyday count is the everyday suite's live result.
  assert.ok(norm(screen).includes(`${ratio(n.everyday)} is the everyday suite's live result, which the ratchet does not record`),
    'first screen labels the everyday count as a live result, not a ratchet record');
});

test('PD-2: no overclaims remain and the curation is disclosed', () => {
  const readme = mustRead('README.md');
  for (const claim of [/keep using your agent as usual/i, /corpus-validated/i, /independently signed/i, /streams every call/i, /every Claude Code\s+tool call is checked/i])
    assert.doesNotMatch(readme, claim);
  assert.doesNotMatch(mustRead('docs/observe.md'), /every call an agent makes/i);
  assert.doesNotMatch(mustRead('CHANGELOG.md'), /corpus-validated/i);
  const claude = mustRead('docs/claude-code.md');
  assert.doesNotMatch(claude, /corpus-validated/i);
  assert.ok(claude.includes(ratio(numbers().builderBash)), `docs/claude-code.md states the builder shell ratio ${ratio(numbers().builderBash)}`);
  assert.ok(claude.includes('811'), 'docs/claude-code.md states the 811 excluded harness calls');
  assert.match(claude, /\b(?:3|three) should-deny\b/i);
  assert.ok(claude.includes('threat-model.md'), 'docs/claude-code.md links the threat model');
});

test('PD-3a: the threat model has its structure, and every relative link in the public documents resolves', () => {
  const threat = mustRead(THREAT);
  const wanted = ['# Threat model', '## Adversary and scope', '## Tiers', '### Tier 1: tool-call gate',
    '### Tier 2: kernel (`secvelope run`, preview)', '### Receipts', '## What is enforced, recorded or not addressed',
    '## Known bypasses', '## What the kernel tier bounds', '## Reporting'];
  const found = headingLines(threat);
  let at = -1;
  for (const heading of wanted) {
    const next = found.indexOf(heading, at + 1);
    assert.ok(next > at, `threat model heading in order: ${heading}`);
    at = next;
  }

  const bypasses = section(threat, '## Known bypasses');
  const items = [];
  for (const line of bypasses.split('\n')) {
    const m = line.match(/^(\d+)\. /);
    if (m) items.push({ number: Number(m[1]), text: line });
    else if (items.length) items.at(-1).text += `\n${line}`;
  }
  assert.ok(items.length >= 5, `at least 5 numbered known bypasses (found ${items.length})`);
  const keywords = [['subprocessPolicy'], ['timeout'], ['policy.json'], ['key'], ['network', 'secvelope run']];
  keywords.forEach((words, index) => {
    const item = items.at(index);
    assert.equal(item.number, index + 1, `bypass ${index + 1} is numbered ${index + 1}`);
    for (const word of words) assert.ok(item.text.includes(word), `bypass ${index + 1} mentions ${word}`);
  });

  const kernel = section(threat, '## What the kernel tier bounds');
  for (const needle of ['Landlock', 'qualified:false', 'no external network']) assert.ok(kernel.includes(needle), `kernel section contains ${needle}`);

  for (const rel of ['README.md', 'SECURITY.md', 'docs/claude-code.md'])
    assert.ok(mustRead(rel).includes('threat-model.md'), `${rel} links threat-model.md`);

  for (const rel of EDITED) {
    const text = read(rel);
    if (text === null) continue;
    for (const target of links(text)) {
      if (/^[a-z][a-z0-9+.-]*:/i.test(target)) continue;
      const hash = target.indexOf('#');
      const file = hash < 0 ? target : target.slice(0, hash);
      const fragment = hash < 0 ? null : target.slice(hash + 1);
      const resolved = file ? path.resolve(path.dirname(path.join(ROOT, rel)), decodeURIComponent(file)) : path.join(ROOT, rel);
      assert.ok(fs.existsSync(resolved), `${rel}: link ${target} resolves to a file`);
      if (fragment && resolved.endsWith('.md'))
        assert.ok(slugs(fs.readFileSync(resolved, 'utf8')).has(fragment), `${rel}: link ${target} names a heading`);
    }
  }
});

test('PD-3b: the behaviour the threat model documents holds under both templates', t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-public-docs-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, '.env'), 'TOKEN=example\n');
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'console.log(1);\n');
  let id = 0;
  const decide = (policy, toolName, toolInput) => {
    id += 1;
    const gate = core.createGate({ policy, root });
    return gate.evaluate({ decisionId: `d-${id}`, sessionId: 's', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
  };
  for (const name of TEMPLATES) {
    const template = JSON.parse(fs.readFileSync(path.join(ROOT, 'packages', 'cli', 'lib', 'templates', `${name}.json`), 'utf8'));
    const policy = { ...template, mode: 'enforce' };
    assert.equal(decide(policy, 'Write', { file_path: 'src/t.py', content: 'print(1)\n' }).effectiveDecision, 'allow', `${name}: Write src/t.py`);
    const run = decide(policy, 'Bash', { command: 'python3 src/t.py' });
    assert.equal(run.effectiveDecision, 'allow', `${name}: python3 src/t.py`);
    assert.ok(run.reasonCodes.includes('SUBPROCESS_AUDIT'), `${name}: python3 src/t.py is recorded SUBPROCESS_AUDIT`);
    const strict = { ...policy, subprocessPolicy: 'deny' };
    for (const command of ['python3 src/t.py', 'git status']) {
      const record = decide(strict, 'Bash', { command });
      assert.equal(record.effectiveDecision, 'deny', `${name} with subprocessPolicy deny: ${command}`);
      assert.ok(record.reasonCodes.includes('SUBPROCESS_DENY'), `${name} with subprocessPolicy deny: ${command} is SUBPROCESS_DENY`);
    }
    const policyRead = decide(policy, 'Read', { file_path: '.secvelope/policy.json' });
    assert.equal(policyRead.effectiveDecision, 'deny', `${name}: Read .secvelope/policy.json`);
    assert.ok(policyRead.reasonCodes.includes('PATH_READDENY'), `${name}: Read .secvelope/policy.json is PATH_READDENY`);
    assert.equal(decide(policy, 'Bash', { command: 'curl -s https://example.com -o out.html' }).effectiveDecision, 'allow', `${name}: a plain curl download`);
  }
});

test('PD-4: SECURITY.md gives private reporting, supported versions and the disclosure timeline', () => {
  const security = mustRead('SECURITY.md');
  // The supported line is the version the CLI package carries, so it cannot fall behind a release.
  const [major, minor] = JSON.parse(mustRead('packages/cli/package.json')).version.split('.');
  for (const needle of ['https://github.com/yadriworks/secvelope/security/advisories/new', 'support@yadriworks.ai', `\`${major}.${minor}.x\``,
    '3 business days', '10 business days', '90 days', 'threat-model.md'])
    assert.ok(security.includes(needle), `SECURITY.md contains ${needle}`);
  assert.ok(headings(security).some(heading => /Supported versions/.test(heading)), 'SECURITY.md has a Supported versions heading');
  assert.ok(!security.includes('security@yadriworks.ai'), 'SECURITY.md names no security@ mailbox');
});

test('PD-5: every pre-public checklist item has a recorded status', t => {
  const checklist = read(CHECKLIST), status = read(STATUS);
  assert.equal(checklist === null, status === null, `${CHECKLIST} and ${STATUS} exist together or not at all`);
  if (status === null) { t.skip('neither file exists'); return; }
  assert.ok(status.includes('../PRE-PUBLIC-CHECKLIST.md'), 'the status file links the checklist');
  const rows = new Map();
  for (const line of status.split('\n')) {
    const cells = line.split('|').map(cell => cell.trim());
    if (cells.length >= 4 && line.trim().startsWith('|')) rows.set(cells.at(1), cells.at(2));
  }
  const mustDo = ['Internal codename in the remote-policy protocol', 'Attestation flags printed without a check',
    'Retired signing keys stay trusted', 'Container images pulled by mutable tag', 'Kernel path filter omits U+2028 and U+2029',
    'AI co-author commit trailers', 'MIT-derived licence text'];
  for (const label of mustDo) {
    assert.ok(status.includes(`| ${label} |`), `status row for ${label}`);
    assert.ok(['Open', 'Done', 'Owner decision'].includes(rows.get(label)), `${label} has status Open, Done or Owner decision (got ${rows.get(label)})`);
  }
  assert.equal(rows.get('AI co-author commit trailers'), 'Owner decision');
  assert.equal(rows.get('MIT-derived licence text'), 'Owner decision');
  for (const label of ['README says setup downloads a VM and images', 'Publishing is one reviewed commit', 'Named runtimes listed where readers look first'])
    assert.ok(status.includes(`| ${label} |`), `status row for ${label}`);
  const kernelTier = section(mustRead('README.md'), '### Kernel tier: `secvelope run` (Preview)');
  assert.ok(kernelTier, 'README has the Kernel tier section');
  const paragraphs = kernelTier.split(/\n\s*\n/);
  assert.ok(paragraphs.some(p => p.includes('secvelope setup') && /download/i.test(p)), 'a Kernel tier paragraph says secvelope setup downloads');
});

// The entries of a tarball listing that must never ship.
function forbiddenEntries(paths) {
  const names = new Set([CHECKLIST.toLowerCase(), path.basename(STATUS).toLowerCase()]);
  return paths.filter(entry => names.has(path.posix.basename(entry).toLowerCase()));
}

test('PD-6: neither the checklist nor its status file ships in an npm tarball', { timeout: 180000 }, t => {
  assert.deepEqual(forbiddenEntries(['package/README.md', 'package/lib/PRE-PUBLIC-CHECKLIST.md']), ['package/lib/PRE-PUBLIC-CHECKLIST.md']);
  assert.deepEqual(forbiddenEntries(['package/docs/Pre-Public-Status.md', 'package/lib/status.md']), ['package/docs/Pre-Public-Status.md']);
  const fixture = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-public-docs-pack-')));
  t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
  const env = { ...process.env, TMPDIR: fixture, npm_config_registry: 'http://127.0.0.1:9/', npm_config_cache: path.join(fixture, 'cache'),
    npm_config_ignore_scripts: 'true', npm_config_audit: 'false', npm_config_fund: 'false', npm_config_update_notifier: 'false' };
  const pack = JSON.parse(execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'pack-cli.js'), path.join(fixture, 'archives')],
    { cwd: fixture, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120000 }));
  for (const tarball of [pack.core, pack.cli]) {
    const listing = execFileSync(process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar', ['-tzf', tarball], { encoding: 'utf8' }).split(/\r?\n/).filter(Boolean);
    assert.ok(listing.length > 0, `${path.basename(tarball)} lists entries`);
    assert.deepEqual(forbiddenEntries(listing), [], `${path.basename(tarball)} holds no pre-public file`);
  }
});

test('PD-7: the public documents avoid the banned words', () => {
  const banned = /\b(protect|protected|protects|protection|protections|protecting|secure|secured|securely)\b/i;
  // The one exception is the MVP-1 command's own name, written as code: `secvelope mcp protect ...`.
  const commandName = /`secvelope mcp protect(?: [^`]*)?`/g;
  for (const rel of EDITED) {
    const text = read(rel);
    if (text === null) continue;
    const hit = text.split('\n').findIndex(line => banned.test(line.replace(commandName, '')));
    assert.equal(hit, -1, `${rel}:${hit + 1} uses a banned word`);
  }
});

// The kernel tier as the code has it: the docs drop the claims the code does not back, state the
// limits it has, cite lines that hold their facts, and show summary lines the CLI prints today.
const human = require('../packages/cli/lib/human.cjs');
const norm = text => text.replace(/\s+/g, ' ').replaceAll('`', '').toLowerCase();

test('PD-8: retracted and stale kernel claims are gone, and the docs say the agent is not kernel-confined', () => {
  const stale = ['128 writable overlays', 'not exposed by the current cli', 'the workspace is mounted read-only', 'real boundary',
    'what the kernel tier is for', 'to an opentelemetry endpoint', 'would be a complete signal', 'escape-proof', 'tamper-proof',
    'prevents exfiltration', 'zero trust', 'production-grade'];
  const docs = fs.readdirSync(path.join(ROOT, 'docs')).filter(name => name.endsWith('.md')).sort().map(name => `docs/${name}`);
  const examples = fs.readdirSync(path.join(ROOT, 'examples'), { withFileTypes: true }).filter(entry => entry.isDirectory())
    .map(entry => `examples/${entry.name}/README.md`).filter(rel => read(rel) !== null).sort();
  const missing = [];
  for (const rel of ['README.md', ...docs, ...examples, 'examples/openai-agents/guarded_agent.py']) {
    const text = norm(mustRead(rel));
    for (const phrase of stale) if (text.includes(phrase)) missing.push(`${rel}: ${phrase}`);
  }
  for (const rel of ['README.md', 'docs/kernel.md', THREAT, 'docs/standards.md'])
    if (!norm(mustRead(rel)).includes('not kernel-confined')) missing.push(`${rel}: does not say not kernel-confined`);
  // The standards page and the mapping limits secvelope policy explain prints must not say the kernel tier covers what the agent runs.
  const covers = ['unless it runs in the kernel tier', 'which is why the kernel tier exists'];
  for (const rel of ['docs/standards.md']) for (const phrase of covers) if (norm(mustRead(rel)).includes(phrase)) missing.push(`${rel}: ${phrase}`);
  const mapping = JSON.parse(mustRead('packages/cli/lib/standards/owasp.json'));
  for (const risk of mapping.risks) for (const [name, entry] of Object.entries(risk.templates)) {
    const limit = norm(entry.limit);
    for (const phrase of covers) if (limit.includes(phrase)) missing.push(`owasp.json ${risk.id}/${name}: ${phrase}`);
    if (/\bkernel tier confines\b/.test(limit) && !limit.includes('not kernel-confined')) missing.push(`owasp.json ${risk.id}/${name}: does not say not kernel-confined`);
  }
  assert.deepEqual(missing, []);
});

test('PD-9: docs/kernel.md and the README state each run limit while the code has it', () => {
  const lib = path.join(ROOT, 'packages', 'cli', 'lib');
  const kernelSource = fs.readdirSync(lib).filter(name => /^kernel(?:-[a-z]+)*\.cjs$/.test(name)).sort()
    .map(name => fs.readFileSync(path.join(lib, name), 'utf8')).join('\n');
  const sources = new Map([['K', kernelSource], ['C', mustRead('packages/cli/bin/secvelope.cjs')], ['E', mustRead('packages/cli/lib/events.cjs')]]);
  const rows = [
    ['K', /'strict-allowlist-v1'/, 'docs/kernel.md', /native launcher installs the matching strict-allowlist-v1 workload filter/],
    ['K', /seccompProfileSha256/, 'docs/kernel.md', /records the profile sha-256 \(seccompprofilesha256\)/],
    ['K', /qualified !== false/, 'docs/kernel.md', /unqualified preview/],
    ['K', />\s*3600\b/, 'docs/kernel.md', /\b3,600 bytes\b/],
    ['K', />\s*3600\b/, 'docs/kernel.md', /kernel_mount_limit/],
    ['K', /timeoutMs\s*=\s*30000\b/, 'docs/kernel.md', /\b30 seconds\b/],
    ['K', /2\s*\*\s*1024\s*\*\s*1024/, 'docs/kernel.md', /\b2 mib\b/],
    ['K', /homedir\(\)\}:w/, 'docs/kernel.md', /whole home folder/],
    ['C', /dataAccess\.allowCreate/, 'docs/kernel.md', /dataaccess\.allowcreate/],
    ['E', /JSON\.stringify\(\[record\]\)/, 'README.md', /one-element json array/],
  ];
  const missing = [];
  for (const [source, marker, doc, phrase] of rows)
    if (marker.test(sources.get(source)) && !phrase.test(norm(mustRead(doc)))) missing.push(`${doc}: ${phrase} (the code has ${marker})`);
  assert.deepEqual(missing, []);
});

// Every docs/kernel.md and README.md line the threat model cites, with a keyword the cited lines must hold.
const CITED = new Map([
  ['docs/kernel.md:368-381', 'delegated-vm-wsl2'],
  ['docs/kernel.md:383-392', 'kernel_wsl2_report_channel_unavailable'],
  ['docs/kernel.md:396-410', 'cap_sys_admin'],
  ['docs/kernel.md:232-236', 'hostile container runtime'],
  ['README.md:230-231', 'prompt injection'],
  ['README.md:225', 'reading listed secret files'],
  ['README.md:995-1002', 'policy_changed_outside_secvelope'],
  ['docs/kernel.md:15-18', 'landlock filesystem restrictions'],
  ['docs/kernel.md:154-155', 'no external network'],
  ['docs/kernel.md:17-18', 'qualified:false'],
  ['README.md:579-580', 'never the path'],
  ['README.md:1023', 'record is not signed'],
  ['docs/kernel.md:154', 'no external network'],
  ['README.md:791-794', 'plan mode'],
  ['docs/kernel.md:15-17', 'refuses launch if the boundary cannot be established'],
  ['docs/kernel.md:336', 'inherited by descendants'],
  ['docs/kernel.md:192-204', 'mounted read-write when it holds no denied or withheld file'],
  ['docs/kernel.md:205-210', 'kernel_symlink_outside_project'],
  ['docs/kernel.md:160-162', 'operator credentials and loader variables are not forwarded'],
  ['docs/kernel.md:148-150', 'the current runtime selectors are node, python3, npm, and sh'],
  ['docs/kernel.md:91-94', 'carry its pinned digest'],
  ['docs/kernel.md:109-111', 'pinned by the digest'],
  ['docs/kernel.md:20-22', 'not kernel-confined'],
  ['docs/kernel.md:68', 'native macos processes outside the launched guest are not confined'],
  ['README.md:373-374', 'does not isolate native macos'],
  ['docs/kernel.md:232-234', 'must not be concurrently modified'],
  ['docs/kernel.md:336-340', 'fdimportfilter:false'],
  ['docs/kernel.md:278-289', "workload's own output"],
  ['docs/kernel.md:291-294', 'reports are plain json files and are not signed'],
  ['README.md:1020-1021', 'a script that starts the cli'],
  ['docs/kernel.md:156-159', 'strict-allowlist-v1 workload filter. the run report records the profile sha-256'],
  ['docs/kernel.md:195-204', 'read-only parent'],
  ['docs/kernel.md:69-71', 'whole home folder'],
  ['README.md:1025-1026', 'does not check the accepted record'],
  ['README.md:873-874', 'fresh authenticated policy'],
  ['docs/kernel.md:216-228', 'kernel_mount_limit'],
  ['docs/kernel.md:163-166', '30 seconds'],
  ['docs/kernel.md:168-177', 'cannot delete'],
  ['docs/kernel.md:244-248', 'true only in the built-in default template'],
  ['docs/kernel.md:181-183', 'classification or persona controls that this profile cannot implement refuse launch. content guardrails'],
  ['docs/kernel.md:74-77', 'rootful docker'],
  ['docs/kernel.md:71-73', 'fake runtime'],
  ['docs/kernel.md:95-101', 'compiled again on every run'],
]);

test('PD-10: every docs/kernel.md and README.md citation in the threat model names a line that holds its fact', () => {
  const threat = mustRead(THREAT);
  const lines = threat.split('\n');
  const span = heading => {
    const start = lines.findIndex(line => line.trim() === heading);
    if (start < 0) return [-1, -1];
    const level = heading.match(/^#+/)[0].length;
    const end = lines.findIndex((line, index) => { const m = line.match(/^(#+) /); return index > start && m !== null && m[1].length <= level; });
    return [start, end < 0 ? lines.length : end];
  };
  const strict = [span('### Tier 2: kernel (`secvelope run`, preview)'), span('## What the kernel tier bounds')];
  const inStrict = index => strict.some(([start, end]) => index >= start && index < end);
  const fileRe = /^((?:[\w.-]+\/)*[\w.-]+\.(?:md|cjs|js|json|c|py|yml))(?::(\d+)(?:-(\d+))?)?$/;
  const checked = new Set(['docs/kernel.md', 'README.md']);
  const missing = [], cited = new Set();
  lines.forEach((line, index) => {
    if (/(?:kernel|README)\.md:\d/.test(line.replace(/`[^`]*`/g, ''))) missing.push(`line ${index + 1}: a citation outside backticks`);
  });
  let current = null;
  for (const match of threat.matchAll(/`([^`]*)`/g)) {
    const text = match.at(1), index = threat.slice(0, match.index).split('\n').length - 1, where = `line ${index + 1}`;
    const bare = text.match(/^:(\d+)(?:-(\d+))?$/);
    if (bare) {
      if (checked.has(current)) missing.push(`${where}: bare ${text} cites ${current}; write it in full`);
      else if (inStrict(index)) missing.push(`${where}: bare ${text} in a kernel section; write it in full`);
      continue;
    }
    const named = text.match(fileRe);
    if (!named) continue;
    current = named.at(1);
    const base = path.posix.basename(current);
    if ((base === 'kernel.md' || base === 'README.md') && !checked.has(current)) { missing.push(`${where}: ${text} names another ${base}`); continue; }
    if (!checked.has(current) || named.at(2) === undefined) continue;
    const from = Number(named.at(2)), to = named.at(3) === undefined ? from : Number(named.at(3));
    const target = mustRead(current), targetLines = target.split('\n');
    const last = targetLines.length - (target.endsWith('\n') ? 1 : 0);
    cited.add(text);
    if (to < from || to - from + 1 > 15 || to > last) { missing.push(`${where}: ${text} is not a range of at most 15 lines inside ${current}`); continue; }
    if (!CITED.has(text)) { missing.push(`${where}: ${text} has no keyword in CITED`); continue; }
    if (!norm(targetLines.slice(from - 1, to).join('\n')).includes(CITED.get(text))) missing.push(`${where}: ${text} does not hold "${CITED.get(text)}"`);
  }
  for (const key of CITED.keys()) if (!cited.has(key)) missing.push(`CITED ${key} is never cited`);
  assert.deepEqual(missing, []);
});

test('PD-11: the threat model lists the tier 2 known limits', () => {
  const threat = mustRead(THREAT);
  const missing = [];
  const known = section(threat, '### Tier 2 known limits') ?? '';
  const order = headingLines(threat);
  const at = heading => order.indexOf(heading);
  if (!(at('## What the kernel tier bounds') < at('### Tier 2 known limits') && at('### Tier 2 known limits') < at('## Reporting')))
    missing.push('### Tier 2 known limits sits after ## What the kernel tier bounds and before ## Reporting');
  const items = [];
  for (const line of known.split('\n')) {
    const m = line.match(/^(\d+)\. /);
    if (m) items.push({ number: Number(m[1]), text: line });
    else if (items.length) items.at(-1).text += `\n${line}`;
  }
  if (items.length < 16) missing.push(`at least 16 numbered known limits (found ${items.length})`);
  items.forEach((item, index) => {
    if (item.number !== index + 1) missing.push(`known limit ${index + 1} is numbered ${item.number}`);
    if (!/`(?:[\w.-]+\/)*[\w.-]+\.(?:md|cjs|js|json|c|py|yml):\d+(?:-\d+)?`/.test(item.text)) missing.push(`known limit ${item.number} cites no file line`);
  });
  const text = norm(known);
  for (const keyword of ['not kernel-confined', 'strict-allowlist-v1', 'unqualified preview', 'quiescent', 'read-only parent', "workload's own output", 'not signed',
    'whole home folder', 'policy-accepted.json', 'remote policy', 'kernel_mount_limit', /\b30 seconds\b/, /\b2 mib\b/, 'cannot delete',
    'two answers', 'rootful docker', 'fake runtime', 'compiled from source'])
    if (typeof keyword === 'string' ? !text.includes(keyword) : !keyword.test(text)) missing.push(`known limits do not say ${keyword}`);
  assert.deepEqual(missing, []);
});

test('PD-12: the README summary-line examples are what human.runSummary prints', () => {
  const RUN = '0faad3de767971d9d8ca9e48c6f1fd0b';
  const base = path.join(os.tmpdir(), 'secvelope-docs-fixture');
  const report = { runId: RUN, policySource: 'local', policySha256: 'a92d0f8b' + '0'.repeat(56), exitCode: 0, signal: null, stopped: null,
    denials: { count: 0, first: null, signal: 'workload-output', complete: false },
    kernel: { abi: 4, restricted: true, qualified: false, creation: 'safe-subtrees', backend: 'colima-container-landlock' } };
  const plan = { rules: ['r\t/workspace/README.md', 'r\t/workspace/docs/agent.cjs', 'r\t/workspace/docs/notes.md', 'c\t/workspace/drafts', 'd\t/workspace/drafts'] };
  const options = { plan, mode: 'enforce', events: path.join(base, '.secvelope', 'runs', RUN + '.ndjson'), cwd: base, color: false };
  const readme = mustRead('README.md').split('\n');
  // The first line inside the first fence after the line a test finds.
  const fenced = find => {
    const start = readme.findIndex(find);
    if (start < 0) return null;
    const open = readme.findIndex((line, index) => index > start && /^\s*```/.test(line));
    return open < 0 ? null : readme.at(open + 1);
  };
  const missing = [];
  const plain = fenced(line => line.includes('Every `secvelope run` ends with one summary line on stderr, for example:'));
  const expected = human.runSummary(report, options);
  if (plain !== expected) missing.push(`README summary example:\n  ${plain}\nis not what runSummary prints:\n  ${expected}`);
  const refused = fenced(line => line.startsWith('When the workload hit file accesses the sandbox refused'));
  const head = 'secvelope: … · ', tail = ' · …';
  if (refused === null || !refused.startsWith(head) || !refused.endsWith(tail)) missing.push(`README refused-access example is not "${head}…${tail}": ${refused}`);
  else {
    const middle = refused.slice(head.length, refused.length - tail.length);
    const full = human.runSummary({ ...report, denials: { count: 14, first: '/workspace/node_modules', signal: 'workload-output', complete: false } }, options);
    if (!full.includes(middle)) missing.push(`README refused-access example is not part of what runSummary prints:\n  ${middle}\n  ${full}`);
    if (!norm(mustRead('docs/kernel.md')).includes(norm(middle))) missing.push(`docs/kernel.md does not show the refused-access example: ${middle}`);
  }
  assert.deepEqual(missing, []);
});

test('PD-13: docs/qualification.md states the bar and claims no qualification', () => {
  const missing = [];
  const page = read('docs/qualification.md');
  if (page === null) missing.push('docs/qualification.md does not exist');
  else {
    const found = headingLines(page);
    let at = -1;
    for (const heading of ['# Release qualification', '## Status', '## Criteria', '## Boundary suite case families']) {
      const next = found.indexOf(heading, at + 1);
      if (next > at) at = next; else missing.push(`heading missing or out of order: ${heading}`);
    }
    const status = norm(section(page, '## Status') ?? '');
    for (const needle of ['no release of secvelope is qualified', 'qualified:false', 'receipt-provenance.md'])
      if (!status.includes(needle)) missing.push(`## Status does not say ${needle}`);
    const numbered = text => {
      const items = [];
      for (const line of text.split('\n')) {
        const m = line.match(/^(\d+)\. /);
        if (m) items.push({ number: Number(m[1]), text: line });
        else if (items.length) items.at(-1).text += `\n${line}`;
      }
      items.forEach((item, index) => { if (item.number !== index + 1) missing.push(`item ${index + 1} is numbered ${item.number}`); });
      return items;
    };
    const titles = ['Immutable candidate', 'Launcher provenance', 'Platform matrix', 'Boundary suite', 'Positive controls', 'Runtime conditions',
      'Evidence', 'Documentation consistency', 'Independent review', 'Fail-closed proof', 'Owner sign-off and private evidence', 'Re-qualification triggers'];
    const criteria = numbered(section(page, '## Criteria') ?? '');
    if (criteria.length !== titles.length) missing.push(`## Criteria holds ${criteria.length} numbered items, not ${titles.length}`);
    criteria.forEach((item, index) => {
      const m = item.text.match(/^\d+\. \*\*(.+?)\.?\*\*/);
      if (!m || m[1] !== titles.at(index)) missing.push(`criterion ${index + 1} is titled ${m ? m[1] : 'nothing'}, not ${titles.at(index)}`);
    });
    const familiesText = section(page, '## Boundary suite case families') ?? '';
    const families = numbered(familiesText);
    if (families.length !== 16) missing.push(`## Boundary suite case families holds ${families.length} numbered items, not 16`);
    for (const needle of ["owner's written sign-off", 'never as passed'])
      if (!norm(familiesText).includes(needle)) missing.push(`## Boundary suite case families does not say ${needle}`);
  }
  for (const rel of ['README.md', 'docs/kernel.md', THREAT])
    if (!links(mustRead(rel)).some(target => target.split('#').at(0).endsWith('qualification.md'))) missing.push(`${rel} does not link qualification.md`);
  assert.deepEqual(missing, []);
});

test('the README keeps installation, starter profiles, benchmark evidence and the comparison visible', () => {
  const intro = firstScreen(mustRead('README.md'));
  const top = intro.split('\n').slice(0, 20).join('\n');
  assert.ok(top.includes('curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/v0.6.1+secvelope/scripts/install.sh | sh -s -- --ref v0.6.1+secvelope --profile developer'));
  for (const link of ['https://codespaces.new/yadriworks/secvelope?quickstart=1', 'starters/developer/', 'starters/team/', 'starters/enterprise-security/', 'docs/benchmarks.md', '#how-secvelope-compares']) {
    assert.ok(top.includes('(' + link + ')'), link);
  }
  const comparison = section(intro, '### How Secvelope compares');
  assert.ok(comparison);
  assert.ok(links(comparison).includes('docs/benchmarks.md#how-secvelope-compares'));
  assert.ok(intro.includes('docs/secvelope-architecture.svg'));
  const report = mustRead('docs/benchmarks.md');
  const sources = section(report, '## How Secvelope compares');
  assert.ok(sources);
  for (const product of ['Secvelope', 'NeMo Guardrails', 'Guardrails AI', 'Lakera', 'Llama Guard', 'Docker', 'gVisor']) {
    for (const table of [comparison, sources]) {
      assert.ok(table.split('\n').some(line => line.startsWith('|') && line.split('|').at(1).includes(product)),
        `missing comparison row for ${product}`);
    }
  }
  const n = numbers();
  for (const counts of [n.panel, n.builder, n.everyday, n.shouldDeny]) assert.ok(report.includes(ratio(counts)));
  assert.ok(report.includes('npm run check:calibration -- --release'));
});
