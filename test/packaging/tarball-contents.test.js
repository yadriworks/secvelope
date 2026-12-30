// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Every npm tarball scripts/pack-cli.js builds carries Secvelope's licence terms and a
// package README, and holds nothing but tracked files of its package (plus the CLI's
// commit stamp and its bundled core). Untracked files in a package folder never ship.
//
// SECVELOPE_RELEASE=1 is the release-commit run in docs/publishing.md: the manifests no
// longer say private, and the tarballs must come from a clean checkout of a commit.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const RELEASE = process.env.SECVELOPE_RELEASE === '1';
const LICENSE_LINE = 'Free for personal, noncommercial use only. Commercial and organizational use requires a separate written license. See LICENSE and COMMERCIAL-LICENSE.md.';
const REQUIRED = ['LICENSE', 'NOTICE', 'COMMERCIAL-LICENSE.md', 'README.md'];
const BUNDLED = 'node_modules/@yadriworks/secvelope-core/';
const STAMP = 'lib/build-info.json';
const PACKAGES = [
  { key: 'core', dir: 'packages/core', name: '@yadriworks/secvelope-core', extra: ['LICENSES/MIT-derived.txt'] },
  { key: 'cli', dir: 'packages/cli', name: '@yadriworks/secvelope-cli', extra: [] },
];
// Written independently of pack-cli.js: .env*, .secvelope, key and keystore files
// (*.pem, *.key, id_rsa and the other ssh key names, *.p12, *.pfx, *.jks, *.keystore,
// *.ppk), .netrc, .npmrc, test/, .DS_Store and node_modules never appear (the CLI's
// bundled core is checked apart, below).
const FORBIDDEN = [/(?:^|\/)\.env/i, /(?:^|\/)\.(?:secvelope|ringwall)(?:\/|$)/i, /\.pem$/i, /\.key$/i,
  /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)/i, /\.(?:p12|pfx|jks|keystore|ppk)$/i,
  /(?:^|\/)\.(?:netrc|npmrc)$/i,
  /(?:^|\/)test\//i, /(?:^|\/)\.DS_Store$/i, /(?:^|\/)node_modules(?:\/|$)/i];
// A PEM private-key block, assembled at run time so this file holds no key marker.
const DASHES = '-'.repeat(5);
function fakePrivateKey(kind) {
  const body = Array.from({ length: 4 }, (_, i) => `${'QUJD'.repeat(16)}${i}`.slice(0, 64)).join('\n');
  return `${DASHES}BEGIN ${kind}PRIVATE KEY${DASHES}\n${body}\n${DASHES}END ${kind}PRIVATE KEY${DASHES}\n`;
}

function gitIn(cwd, args) {
  return execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_OPTIONAL_LOCKS: '0' } });
}
function tracked(cwd, dir) {
  return gitIn(cwd, ['ls-files', '-z', '--', dir]).split('\0').filter(Boolean).map(rel => rel.slice(dir.length + 1));
}
function tempDir(t, label) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `secvelope-${label}-`)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
// Runs the pack script offline, with its staging directory under this test's temp dir.
function pack(script, out, cwd) {
  const env = { ...process.env, TMPDIR: cwd, npm_config_registry: 'http://127.0.0.1:9/', npm_config_cache: path.join(cwd, 'cache'),
    npm_config_ignore_scripts: 'true', npm_config_audit: 'false', npm_config_fund: 'false', npm_config_update_notifier: 'false' };
  return spawnSync(process.execPath, [script, out], { cwd, env, encoding: 'utf8', timeout: 120000 });
}
function entries(tarball) {
  const names = execFileSync(process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar', ['-tzf', tarball], { encoding: 'utf8' }).split(/\r?\n/).filter(Boolean);
  for (const name of names) assert.ok(name.startsWith('package/'), `${name} is outside package/`);
  return names.filter(name => !name.endsWith('/')).map(name => name.slice('package/'.length)).sort();
}
function extract(tarball, into) {
  fs.mkdirSync(into, { recursive: true });
  execFileSync(process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar', ['-xzf', tarball, '-C', into], { stdio: ['ignore', 'pipe', 'pipe'] });
  return path.join(into, 'package');
}
function bytes(...parts) { return fs.readFileSync(path.join(...parts)); }
function readJson(...parts) { return JSON.parse(bytes(...parts).toString('utf8')); }

test('the licence files checked into each package are byte-identical to the root files', () => {
  const copies = [
    ['packages/cli/LICENSE', 'LICENSE'], ['packages/core/LICENSE', 'LICENSE'],
    ['packages/cli/COMMERCIAL-LICENSE.md', 'COMMERCIAL-LICENSE.md'], ['packages/core/COMMERCIAL-LICENSE.md', 'COMMERCIAL-LICENSE.md'],
    ['packages/cli/NOTICE', 'NOTICE'], ['packages/core/LICENSES/MIT-derived.txt', 'LICENSES/MIT-derived.txt'],
  ];
  for (const [copy, source] of copies) assert.ok(bytes(ROOT, copy).equals(bytes(ROOT, source)), `${copy} differs from ${source}`);
  for (const { dir } of PACKAGES) {
    const files = new Set(tracked(ROOT, dir));
    for (const rel of REQUIRED) assert.ok(files.has(rel), `${dir}/${rel} is not tracked`);
  }
});

test('the repo manifests carry the licence and publishing metadata', () => {
  for (const { dir, name } of PACKAGES) {
    const manifest = readJson(ROOT, dir, 'package.json');
    assert.equal(manifest.name, name);
    assert.equal(manifest.license, 'SEE LICENSE IN LICENSE');
    if (RELEASE) assert.notEqual(manifest.private, true, `${dir} is still private in a release run`);
    else assert.equal(manifest.private, true, `${dir} must stay private until the release commit`);
    assert.deepEqual(manifest.repository, { type: 'git', url: 'git+https://github.com/yadriworks/secvelope.git', directory: dir });
    assert.equal(manifest.homepage, 'https://github.com/yadriworks/secvelope#readme');
    assert.deepEqual(manifest.bugs, { url: 'https://github.com/yadriworks/secvelope/issues' });
    assert.ok(Array.isArray(manifest.keywords) && manifest.keywords.length > 0 && manifest.keywords.includes('secvelope'));
    assert.deepEqual(manifest.engines, { node: '>=22.14.0' });
    // Provenance is a flag on the CI publish (docs/publishing.md), not a manifest setting.
    assert.deepEqual(manifest.publishConfig, { access: 'public' });
    for (const rel of REQUIRED) assert.ok(manifest.files.includes(rel), `${dir} files allowlist omits ${rel}`);
  }
});

test('the release steps stop on a failing check and confirm the packed commit before publishing', () => {
  const doc = bytes(ROOT, 'docs', 'publishing.md').toString('utf8');
  const release = doc.slice(doc.indexOf('## The release commit'), doc.indexOf('## Publishing'));
  const publishing = doc.slice(doc.indexOf('## Publishing'), doc.indexOf('## Verify from a clean machine'));
  assert.doesNotMatch(release, /\|\|\s*break/, 'a failing gate only breaks the loop');
  assert.match(release, /\(\n\s*set -e\n/, 'the release checks run under set -e in a subshell');
  for (const gate of ['scrub', 'identity', 'headers', 'require-graph', 'scaffold'])
    assert.ok(release.includes(`node scripts/check-${gate}.js\n`), `release steps run check-${gate}`);
  assert.match(release, /Do not publish unless every command\s+exits 0/);
  const firstPublish = publishing.indexOf('\nnpm publish ');
  const packAt = publishing.indexOf('node scripts/pack-cli.js ./dist');
  assert.ok(publishing.indexOf('rm -rf dist') >= 0 && publishing.indexOf('rm -rf dist') < packAt, 'dist is rebuilt from empty');
  const confirm = publishing.indexOf('"dirty":false');
  assert.ok(packAt >= 0 && confirm > packAt && confirm < firstPublish, 'the packed commit and "dirty":false are confirmed before npm publish');
  assert.ok(publishing.slice(packAt, firstPublish).includes('git rev-parse v0.5.1+secvelope^{commit}'));
});

test('each tarball holds the licence terms, a package README and only tracked files', { timeout: 180000 }, t => {
  const work = tempDir(t, 'tarball-contents');
  const result = pack(path.join(ROOT, 'scripts', 'pack-cli.js'), path.join(work, 'out'), work);
  assert.equal(result.status, 0, result.stderr);
  const packed = JSON.parse(result.stdout);
  assert.deepEqual(fs.readdirSync(path.join(work, 'out')).sort(), ['yadriworks-secvelope-cli-0.5.1.tgz', 'yadriworks-secvelope-core-0.5.1.tgz']);
  if (RELEASE) { assert.match(packed.commit, /^[0-9a-f]{40}$/); assert.equal(packed.dirty, false, 'release tarballs come from a clean checkout'); }
  const tarballs = new Map(Object.entries(packed)), lists = new Map();
  for (const { key, dir, name, extra } of PACKAGES) {
    const tarball = tarballs.get(key);
    const list = entries(tarball);
    lists.set(key, list);
    for (const file of list) {
      assert.doesNotMatch(file, /(?:^|\/)(?:cloud-sdk|fleet|tenant-service)\.cjs$|(?:^|\/)marketplace\//, 'hosted implementation in '+file);
    }
    if (key === 'cli') {
      for (const component of ['policy-chat','policy-model','policy-compiler','policy-simulation','workflow-drafter','workflow-simulation','sidecar']) {
        assert.ok(list.includes('lib/'+component+'.cjs'), 'missing local capability '+component);
      }
    }
    const own = list.filter(rel => !rel.startsWith(BUNDLED));
    const root = extract(tarball, path.join(work, key));
    for (const rel of [...REQUIRED, ...extra, 'package.json']) assert.ok(own.includes(rel), `${key} tarball lacks ${rel}`);
    assert.ok(bytes(root, 'LICENSE').equals(bytes(ROOT, 'LICENSE')), `${key} LICENSE differs from the root LICENSE`);
    assert.ok(bytes(root, 'COMMERCIAL-LICENSE.md').equals(bytes(ROOT, 'COMMERCIAL-LICENSE.md')), `${key} COMMERCIAL-LICENSE.md differs from the root`);
    assert.ok(bytes(root, 'NOTICE').equals(bytes(ROOT, dir, 'NOTICE')), `${key} NOTICE differs from ${dir}/NOTICE`);
    for (const rel of extra) assert.ok(bytes(root, rel).equals(bytes(ROOT, rel)), `${key} ${rel} differs from the root`);
    const readme = bytes(root, 'README.md').toString('utf8');
    assert.ok(bytes(root, 'README.md').equals(bytes(ROOT, dir, 'README.md')), `${key} README.md is not ${dir}/README.md`);
    assert.ok(readme.startsWith(`# ${name}\n`), `${key} README names the package`);
    assert.match(readme, /```sh\nnpm install (?:--global )?@yadriworks\/secvelope-(?:cli|core)\n```/);
    assert.ok(readme.includes('https://github.com/yadriworks/secvelope#readme'), `${key} README links the main README`);
    assert.ok(readme.includes(`## License\n\n${LICENSE_LINE}\n`), `${key} README has the License section`);

    const shipped = readJson(root, 'package.json');
    assert.deepEqual(shipped, readJson(ROOT, dir, 'package.json'));
    assert.equal(shipped.license, 'SEE LICENSE IN LICENSE');

    // Nothing forbidden, and nothing that is not a tracked file of this package.
    const files = new Set(tracked(ROOT, dir));
    for (const rel of own) {
      assert.ok(!FORBIDDEN.some(pattern => pattern.test(rel)), `${key} tarball ships forbidden ${rel}`);
      assert.ok(files.has(rel) || (key === 'cli' && rel === STAMP), `${key} tarball ships ${rel}, which is not tracked`);
    }
    // And nothing tracked that the manifest's files allowlist names is left out.
    const allow = shipped.files;
    const expected = [...files].filter(rel => rel === 'package.json' || rel === 'README.md' ||
      allow.some(entry => rel === entry || rel.startsWith(`${entry}/`)));
    if (key === 'cli' && packed.commit) expected.push(STAMP);
    assert.deepEqual(own, expected.sort(), `${key} tarball is exactly its allowlisted tracked files`);
  }
  assert.equal(lists.get('core').some(rel => rel.startsWith('node_modules/')), false);
  // The CLI bundles the core tarball byte for byte, and nothing else under node_modules.
  const bundled = lists.get('cli').filter(rel => rel.startsWith(BUNDLED)).map(rel => rel.slice(BUNDLED.length));
  assert.deepEqual(bundled, lists.get('core'));
  for (const rel of bundled)
    assert.ok(bytes(work, 'cli', 'package', BUNDLED, rel).equals(bytes(work, 'core', 'package', rel)), `bundled ${rel} differs from the core tarball`);
});

test('untracked files in a package folder never ship, and a tracked forbidden file stops the pack', { timeout: 180000 }, t => {
  // A copy of the tracked files the pack needs, as its own git repository.
  const work = tempDir(t, 'tarball-untracked');
  const repo = path.join(work, 'repo');
  const sources = gitIn(ROOT, ['ls-files', '-z', '--', 'scripts/pack-cli.js', 'scripts/lib/run-npm.js', 'scripts/lib/scan-utils.js', 'packages/core', 'packages/cli'])
    .split('\0').filter(Boolean);
  for (const rel of sources) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.copyFileSync(path.join(ROOT, rel), path.join(repo, rel));
  }
  gitIn(work, ['init', '--quiet', repo]);
  gitIn(repo, ['add', '--', ...sources]);
  const planted = ['packages/cli/lib/.env', 'packages/cli/.env.local', 'packages/core/src/policy/.env',
    'packages/cli/.secvelope/config.json', 'packages/cli/lib/.DS_Store', 'packages/core/src/gate/local.pem',
    'packages/cli/lib/untracked-extra.cjs', 'packages/cli/lib/notes.swp.bak', 'packages/core/src/policy/draft.js'];
  for (const rel of planted) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), 'FAKE_VALUE=not-a-real-value\n');
  }
  const untracked = gitIn(repo, ['status', '--porcelain', '--untracked-files=all']).split('\n').filter(line => line.startsWith('?? ')).map(line => line.slice(3)).sort();
  assert.deepEqual(untracked, [...planted].sort());

  const clean = pack(path.join(repo, 'scripts', 'pack-cli.js'), path.join(work, 'out'), work);
  assert.equal(clean.status, 0, clean.stderr);
  const packed = JSON.parse(clean.stdout);
  const names = planted.map(rel => rel.replace(/^packages\/(?:cli|core)\//, ''));
  for (const [key, tarball] of [['core', packed.core], ['cli', packed.cli]]) {
    for (const rel of entries(tarball)) {
      const own = rel.startsWith(BUNDLED) ? rel.slice(BUNDLED.length) : rel;
      assert.equal(names.includes(own), false, `${key} tarball ships untracked ${rel}`);
      assert.ok(!FORBIDDEN.some(pattern => pattern.test(own)), `${key} tarball ships forbidden ${rel}`);
    }
  }

  // Tracking a forbidden file does not smuggle it in: the pack refuses and leaves no tarball.
  gitIn(repo, ['add', '--', 'packages/cli/lib/.env']);
  const refused = pack(path.join(repo, 'scripts', 'pack-cli.js'), path.join(work, 'refused'), work);
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /refusing to pack packages\/cli\/lib\/\.env/);
  assert.deepEqual(fs.readdirSync(path.join(work, 'refused')).filter(name => name.endsWith('.tgz')), []);
  gitIn(repo, ['rm', '--cached', '--quiet', '--', 'packages/cli/lib/.env']);

  // Key and credential file names are refused when tracked, whatever they hold.
  const keyNames = ['packages/cli/.secvelope/config.json', 'packages/cli/.ringwall/config.json', 'packages/core/src/receipts/id_rsa', 'packages/cli/lib/id_ed25519', 'packages/core/src/id_ecdsa.pub',
    'packages/cli/lib/signing.p12', 'packages/core/src/cert.pfx', 'packages/cli/lib/store.jks', 'packages/core/src/release.keystore',
    'packages/cli/.netrc', 'packages/core/.npmrc', 'packages/cli/lib/putty.ppk'];
  for (const [index, rel] of keyNames.entries()) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), 'FAKE_VALUE=not-a-real-value\n');
    gitIn(repo, ['add', '--', rel]);
    const out = path.join(work, `refused-name-${index}`);
    const result = pack(path.join(repo, 'scripts', 'pack-cli.js'), out, work);
    assert.equal(result.status, 1, `${rel}: ${result.stderr}`);
    assert.ok(result.stderr.includes(`refusing to pack ${rel}`), `${rel}: ${result.stderr}`);
    assert.deepEqual(fs.readdirSync(out).filter(name => name.endsWith('.tgz')), [], `${rel} left a tarball`);
    gitIn(repo, ['rm', '--cached', '--quiet', '--', rel]);
  }

  // A private key under a neutral name is found by its content, in core and in the CLI:
  // a PEM block with real newlines, and a key kept as a JSON or .env string with escaped
  // newlines (a service-account file), with nothing but the marker to go on.
  const escaped = kind => JSON.stringify({ private_key: fakePrivateKey(kind) });
  for (const [index, [rel, body]] of [
    ['packages/core/src/receipts/notes.txt', `// sample\n${fakePrivateKey('OPENSSH ')}`],
    ['packages/cli/lib/fixture-data.cjs', `// sample\n${fakePrivateKey('')}`],
    ['packages/core/src/policy/sample.json', `// sample\n${fakePrivateKey('EC ')}`],
    ['packages/core/src/policy/service-account.json', escaped('')],
    ['packages/cli/lib/account-data.cjs', `module.exports = ${escaped('RSA ')};\n`],
    ['packages/core/src/receipts/settings.txt', `KEY="${DASHES}BEGIN ENCRYPTED PRIVATE KEY${DASHES}"\n`],
    ['packages/cli/lib/deploy-notes.txt', `${DASHES}BEGIN DSA PRIVATE KEY${DASHES} MIIB\n`],
  ].entries()) {
    if (index >= 3) assert.ok(!body.includes(`KEY${DASHES}\n`), `${rel} must not have a real newline after the marker`);
    if (index === 3 || index === 4) assert.ok(body.includes(`KEY${DASHES}\\n`), `${rel} must hold an escaped newline`);
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), body);
    gitIn(repo, ['add', '--', rel]);
    const out = path.join(work, `refused-content-${index}`);
    const result = pack(path.join(repo, 'scripts', 'pack-cli.js'), out, work);
    assert.equal(result.status, 1, `${rel}: ${result.stderr}`);
    assert.ok(result.stderr.includes(`refusing to pack ${rel}: it holds a private key`), `${rel}: ${result.stderr}`);
    assert.deepEqual(fs.readdirSync(out).filter(name => name.endsWith('.tgz')), [], `${rel} left a tarball`);
    gitIn(repo, ['rm', '--cached', '--quiet', '--', rel]);
  }

  // Prose that only mentions private keys is not key material: the pack still succeeds.
  const readme = path.join(repo, 'packages', 'cli', 'README.md');
  const original = fs.readFileSync(readme);
  fs.appendFileSync(readme, '\nNever commit a private key. Keep your PRIVATE KEY files, and any BEGIN marker, out of the repository.\n');
  gitIn(repo, ['add', '--', 'packages/cli/README.md']);
  const mention = pack(path.join(repo, 'scripts', 'pack-cli.js'), path.join(work, 'mention'), work);
  assert.equal(mention.status, 0, mention.stderr);
  assert.equal(fs.readdirSync(path.join(work, 'mention')).filter(name => name.endsWith('.tgz')).length, 2);
  fs.writeFileSync(readme, original);
  gitIn(repo, ['add', '--', 'packages/cli/README.md']);
});
