// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The release as documented matches the release as built: one version across both manifests and
// the CLI's pin on core, the release check wired to `npm run release:check`, and the README,
// docs/publishing.md and CHANGELOG naming that same version, the MVP-1 commands, the pinned CI
// job, the owner's flip and one-time-password publish, and the missing provenance.
// `npm run release:check` itself installs the packed tarball; this test does not repeat it.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const json = rel => JSON.parse(read(rel));
const cli = json('packages/cli/package.json');
const core = json('packages/core/package.json');
const VERSION = cli.version;
const RELEASE = process.env.SECVELOPE_RELEASE === '1';
const MVP1 = ['init', 'observe', 'allow', 'mcp protect', 'policy test --owasp', 'verify', 'remove', 'enforce'];
// What MVP-2 (0.3.0) adds: team visibility on the Sentinel control plane.
const MVP2 = ['connect', 'sync', 'disconnect', 'status', 'remove'];

// The text from a heading line to the next heading of the same or a higher level.
function section(text, heading) {
  const lines = text.split('\n');
  const start = lines.findIndex(line => line.trim() === heading);
  assert.ok(start >= 0, `heading ${heading}`);
  const level = heading.match(/^#+/)[0].length;
  const end = lines.findIndex((line, index) => { const m = line.match(/^(#+) /); return index > start && m !== null && m[1].length <= level; });
  return lines.slice(start, end < 0 ? lines.length : end).join('\n');
}

test('both packages carry one version, the CLI pins core to it exactly, and only explicit release runs accept publishable manifests', () => {
  assert.equal(VERSION, '0.5.1');
  assert.equal(core.version, VERSION);
  assert.deepEqual(cli.dependencies, { '@yadriworks/secvelope-core': VERSION });
  assert.deepEqual(cli.bundledDependencies, ['@yadriworks/secvelope-core']);
  assert.equal(cli.private, !RELEASE, 'the CLI is publishable only in an explicit release run');
  assert.equal(core.private, !RELEASE, 'core is publishable only in an explicit release run');
  const lock = json('package-lock.json').packages;
  assert.equal(lock['packages/cli'].version, VERSION);
  assert.equal(lock['packages/core'].version, VERSION);
  assert.deepEqual(lock['packages/cli'].dependencies, { '@yadriworks/secvelope-core': VERSION });
});

test('CI selects release mode only for release branches and version tags', () => {
  const workflow = read('.github/workflows/ci.yml');
  const step = workflow.match(/      - name: Run scaffold, policy, gate, receipt and CLI tests\n([\s\S]*?)(?=\n      - name:)/);
  assert.ok(step, 'the ordinary test step exists');
  assert.match(step[1], /^        run: npm test$/m);
  const flag = step[1].match(/^          SECVELOPE_RELEASE: \$\{\{ (.+) \}\}$/m);
  assert.ok(flag, 'the test step explicitly selects the manifest mode');
  assert.equal((workflow.match(/SECVELOPE_RELEASE:/g) || []).length, 1, 'no other scope overrides the release mode');
  // Parse this restricted two-prefix selector; do not execute workflow text as code.
  const selector = flag[1].match(/^\(startsWith\(github\.ref, '([^']+)'\) \|\| startsWith\(github\.ref, '([^']+)'\)\) && '1' \|\| '0'$/);
  assert.ok(selector, 'release mode is selected by two ref prefixes with an explicit 0 fallback');
  for (const [ref, expected] of [
    ['refs/heads/main', '0'], ['refs/heads/validation/release-gate', '0'],
    ['refs/pull/12/merge', '0'], ['refs/heads/release/v0.3.0', '1'],
    ['refs/tags/v0.3.0', '1'], ['refs/heads/release-preview', '0'],
    ['refs/tags/preview-v0.3.0', '0'],
  ]) {
    // GitHub startsWith is case-insensitive.
    const actual = selector.slice(1).some(prefix => ref.toLowerCase().startsWith(prefix.toLowerCase())) ? '1' : '0';
    assert.equal(actual, expected, ref);
  }
});

test('npm run release:check runs scripts/release-check.js, which installs from the packed tarball offline', () => {
  assert.equal(json('package.json').scripts['release:check'], 'node scripts/release-check.js');
  const script = read('scripts/release-check.js');
  for (const needle of ["'--global', '--prefix', prefix, '--offline'", "'--version', '--json'", "'init', '--project', repo", "'enforce'", 'gate --agent claude', 'PATH_READDENY'])
    assert.ok(script.includes(needle), `release check contains ${needle}`);
  assert.doesNotMatch(script, /\bnpm\b[^\n]*\bpublish\b['"]/, 'the release check never publishes');
});

test('the README install, first run, MVP-1 commands, CI job and Cursor/Codex route match the release', () => {
  const readme = read('README.md');
  const install = section(readme, '## Install and start');
  assert.ok(install.includes('npm i -g @yadriworks/secvelope-cli'));
  assert.ok(install.includes(`./dist/yadriworks-secvelope-cli-${VERSION}.tgz`));
  assert.ok(install.includes('npm run release:check'));
  assert.doesNotMatch(readme, /secvelope-cli-0\.1\.0\.tgz|version\s+0\.1\.0/);

  const quick = section(readme, '## MVP-1 quick start');
  assert.ok(section(quick, '### Install with npm').includes('npm i -g @yadriworks/secvelope-cli'));
  const first = section(quick, '### First run in 60 seconds');
  for (const step of ['secvelope init', 'secvelope observe', 'secvelope verify', 'secvelope enforce']) assert.ok(first.includes(step), `first run names ${step}`);
  const table = section(quick, '### MVP-1 commands');
  for (const command of MVP1) assert.match(table, new RegExp(`^\\| \`secvelope ${command}[^|]*\` \\|`, 'm'), `command table lists secvelope ${command}`);

  const ci = section(quick, '### CI: OWASP policy test in GitHub Actions');
  // Until a registry version exists the job installs the tarball by its path (plan W1.30), and names the
  // pinned registry form for later.
  assert.ok(ci.includes(`- run: npm install --global ./yadriworks-secvelope-cli-${VERSION}.tgz\n`), 'the CI job installs the pinned tarball by path');
  assert.ok(ci.includes(`# Registry alternative: npm install --global @yadriworks/secvelope-cli@${VERSION}\n`), 'the CI job names the pinned registry version');
  assert.ok(ci.includes('- run: secvelope policy test --owasp\n'));
  for (const uses of ci.match(/uses: \S+/g)) assert.match(uses, /@[0-9a-f]{40}$/, `${uses} is pinned to a commit`);

  const route = section(quick, '### Cursor and Codex today');
  assert.ok(route.includes('secvelope check') && route.includes('(docs/any-agent.md)'));
  assert.match(route, /not\s+checked/, 'the route says what it does not check');
});

test('docs/publishing.md gives the owner the flip, a one-time password on every publish, and says there is no provenance', () => {
  const doc = read('docs/publishing.md');
  assert.ok(doc.includes('npm run release:check'));
  const release = doc.slice(doc.indexOf('## The release commit'), doc.indexOf('## Publishing'));
  assert.ok(release.includes(`git switch --create release/secvelope-v${VERSION}`));
  assert.ok(release.includes(`git tag --annotate v${VERSION}`));
  assert.ok(release.includes('GIT_COMMITTER_NAME=YadriWorks GIT_COMMITTER_EMAIL=support@yadriworks.ai git tag --annotate'), 'the annotated tag has the approved tagger identity');
  assert.ok(release.includes('"\\"private\\": true", 1]') && release.includes('"\\"private\\":true", 2]'), 'the flip names each private flag it changes');
  assert.match(release, /\n {3}npm run release:check\n/, 'the release checks include the install check');
  const publishing = doc.slice(doc.indexOf('## Publishing'), doc.indexOf('## Verify from a clean machine'));
  const publishes = publishing.split('\n').filter(line => /^npm publish /.test(line) && line.endsWith('.tgz'));
  assert.equal(publishes.length, 4);
  for (const line of publishes) {
    assert.ok(line.endsWith(`-${VERSION}.tgz`), line);
    if (!line.includes('--dry-run')) assert.ok(line.includes('--otp '), `${line} passes a one-time password`);
  }
  assert.doesNotMatch(publishing.replace(/Do not add `--provenance`/, ''), /--provenance/);
  const at = doc.indexOf('**Register the unscoped name `secvelope`**');
  assert.ok(at >= 0 && at < doc.indexOf('## The release commit'), 'the launcher is registered in the one-time setup');
  const launcher = doc.slice(at, doc.indexOf('## The release commit'));
  assert.ok(launcher.includes('"name": "secvelope"'));
  assert.ok(launcher.includes(`"@yadriworks/secvelope-cli": "${VERSION}"`));
  assert.ok(launcher.includes("require('@yadriworks/secvelope-cli/bin/secvelope.cjs')"));
  assert.match(launcher, /after both scoped packages have been\s+published/);
  assert.doesNotMatch(launcher, /^   npm publish --otp /m, 'preparation does not publish the launcher');
  assert.ok(publishing.includes('npm publish --otp <6-digit code from the authenticator>'), 'the owner publishes the launcher with a one-time password');
  assert.ok(publishing.indexOf('After core and CLI are published and verified') > publishing.lastIndexOf('.tgz'), 'the launcher publish follows the scoped tarballs');
  assert.ok(release.indexOf('git tag --annotate') > release.indexOf('release checks passed'), 'tag creation follows the local checks');
  assert.match(release, /Only after the local gates and exact-SHA hosted checks are green/);
  assert.match(release, /extra macOS minutes need separate approval/);
  assert.match(release, /Branch push, tag creation\/push, and each real npm publish\s+are separate approval items/);
  assert.match(publishing, /The owner performs each real npm publication/);
  assert.match(doc, /\*\*The first 0\.x publish has no provenance\.\*\*/);
  assert.match(doc.slice(0, doc.indexOf('## What each tarball contains')), /carries no npm provenance/);
});

test('the CHANGELOG has a 0.2.0 entry that names the MVP-1 set and the missing provenance', () => {
  const changelog = read('CHANGELOG.md');
  const entry = section(changelog, '## [0.2.0] - MVP-1, source only');
  for (const command of MVP1) assert.ok(entry.includes(`secvelope ${command}`), `CHANGELOG 0.2.0 names secvelope ${command}`);
  assert.match(entry, /no npm provenance/);
  assert.match(entry, /parallel changes/, 'the entry says some of the set lands in parallel changes');
  assert.ok(changelog.indexOf('## [0.2.0]') < changelog.indexOf('## [Unreleased]'));
});

test('the pending preview precedes MVP-2 and states the qualification limits', () => {
  const changelog = read('CHANGELOG.md');
  const entry = section(changelog, `## [${VERSION}] - Unreleased kernel preview`);
  assert.match(entry, /Procfs isolation/);
  assert.match(entry, /no npm provenance/);
  assert.match(entry, /no qualification claim/);
  assert.ok(changelog.indexOf(`## [${VERSION}]`) < changelog.indexOf('## [0.3.0]'));
});

test('the CHANGELOG has an entry for the previous MVP-2 release, above 0.2.0, naming what it adds and what is never uploaded', () => {
  const changelog = read('CHANGELOG.md');
  const entry = section(changelog, `## [0.3.0] - MVP-2, 2026-12-24`);
  for (const command of MVP2) assert.ok(entry.includes(`secvelope ${command}`), `CHANGELOG 0.3.0 names secvelope ${command}`);
  assert.match(entry, /no npm provenance/);
  assert.match(entry, /input digest/, 'the entry says the input digest is never uploaded');
  assert.ok(changelog.indexOf(`## [0.3.0]`) < changelog.indexOf('## [0.2.0]'));
});
