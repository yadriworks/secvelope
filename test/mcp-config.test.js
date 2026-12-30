// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('./private-path');
// secvelope mcp protect | unprotect | list (lib/mcp-config.cjs). Every fixture lives under os.tmpdir() with
// its own HOME, and PATH starts with fake `security` and `claude` tools (test/fixtures/mcp-config), so no
// test touches a real keychain or a real ~/.claude.json. The fakes record every argv they are given.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const mcp = require('../packages/cli/lib/mcp-config.cjs');

const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const fixtures = path.join(__dirname, 'fixtures', 'mcp-config');
const FIXTURE = fs.readFileSync(path.join(fixtures, 'mcp.json'));
// The fixture's credential values, joined at run time so the source never holds one whole.
const fixtureValue = (...parts) => ['fixture', ...parts].join('-');
const GH_TOKEN = fixtureValue('gh', 'token', '0001'), PG_PASS = fixtureValue('pg', 'pass', '0002');
const SEARCH_KEY = fixtureValue('search', 'key', '0003'), NOTES_TOKEN = fixtureValue('notes', 'token', '0004');
const SECRETS = [GH_TOKEN, PG_PASS, SEARCH_KEY, NOTES_TOKEN];
const REMOTE_LINE = '! docs remote server: direct, not gated (stdio/local only)';
const darwin = { skip: process.platform !== 'darwin' && 'secvelope mcp protect is macOS only in this version' };

async function fixture(t, { mcpJson = FIXTURE, claudeJson } = {}) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-mcp-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const root = path.join(base, 'project'), home = path.join(base, 'home'), bin = path.join(base, 'bin'), fake = path.join(base, 'fake');
  for (const dir of [root, home, bin, fake]) fs.mkdirSync(dir);
  for (const [name, source] of [['security', 'fake-security.cjs'], ['claude', 'fake-claude.cjs'], ['npm', 'fake-npm.cjs']])
    fs.writeFileSync(path.join(bin, name), `#!${process.execPath}\n${fs.readFileSync(path.join(fixtures, source), 'utf8')}`, { mode: 0o755 });
  if (mcpJson) fs.writeFileSync(path.join(root, '.mcp.json'), mcpJson);
  if (claudeJson) fs.writeFileSync(path.join(home, '.claude.json'), JSON.stringify(claudeJson(root), null, 2));
  await state.initialize(root, { mode: 'audit' });
  const env = { ...process.env, HOME: home, PATH: `${bin}${path.delimiter}${process.env.PATH}`, FAKE_SECURITY_DIR: fake, FAKE_CLAUDE_LOG: path.join(fake, 'claude.jsonl'), NO_COLOR: '1' };
  // The fixture must never fetch registry data, even if npm itself launched the suite.
  env.npm_config_registry = 'http://127.0.0.1:9/';
  env.npm_config_offline = 'true';
  env.npm_config_cache = path.join(base, 'empty-npm-cache');
  delete env.CLAUDE_PROJECT_DIR;
  const read = file => fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  return {
    root, home, env,
    run: (...args) => spawnSync(process.execPath, [cli, 'mcp', ...args, '--project', root], { env, encoding: 'utf8', input: '' }),
    mcpJson: () => fs.readFileSync(path.join(root, '.mcp.json')),
    records: () => { const dir = path.join(root, '.secvelope', 'mcp'); return fs.existsSync(dir) ? fs.readdirSync(dir).map(name => read(path.join(dir, name))).join('\n') : ''; },
    securityCalls: () => read(path.join(fake, 'calls.jsonl')).trim().split('\n').filter(Boolean).map(row => JSON.parse(row)),
    claudeCalls: () => read(path.join(fake, 'claude.jsonl')).trim().split('\n').filter(Boolean).map(row => JSON.parse(row)),
    items: () => { const text = read(path.join(fake, 'items.json')); return text ? JSON.parse(text) : {}; },
  };
}
// A person at the terminal: answers every question with `answer` and keeps the questions.
function person(answer) { const asked = []; return { asked, interactive: true, confirm: async question => { asked.push(question); return answer; } }; }
function assertNoSecret(text, where) { for (const secret of SECRETS) assert.ok(!text.includes(secret), `${where} must not hold ${secret}`); }

test('acceptance: protect --all --yes moves every plaintext secret out of .mcp.json, and unprotect restores the exact original', darwin, async t => {
  const f = await fixture(t);
  const protectedRun = f.run('protect', '--all', '--yes');
  assert.equal(protectedRun.status, 0, protectedRun.stderr);
  const out = protectedRun.stdout.split('\n');
  assert.ok(out.includes('ok github protected (project scope) · Keychain: GITHUB_PERSONAL_ACCESS_TOKEN'), protectedRun.stdout);
  assert.ok(out.includes('ok postgres protected (project scope) · Keychain: PGPASSWORD'), protectedRun.stdout);
  assert.ok(out.includes('ok postgres: the database password is passed as PGPASSWORD; the connection URL on its command line holds none'));
  assert.ok(out.includes('ok search protected (project scope) · Keychain: SECVELOPE_ARG_1'));
  assert.ok(out.includes('! search takes a secret on its command line: visible to same-user processes while it runs'));
  assert.ok(!out.some(text => /^! (github|postgres|files) takes a secret/.test(text)), 'only a secret left on the command line is warned about');
  assert.ok(out.includes('ok files protected (project scope) · Keychain: none'));
  // npx packages get a version pin (the fake npm resolves every package to 1.2.3, 30 days old).
  assert.ok(out.includes('ok github: pinned @modelcontextprotocol/server-github@1.2.3 (sha512-QG1vZGVsY29u)'), protectedRun.stdout);
  assert.ok(out.includes('! search: not pinned; Secvelope pins npx packages and node entry files only, so a change to search-mcp is not detected'));
  assert.ok(!protectedRun.stdout.includes('identity check'));
  assert.ok(out.includes(REMOTE_LINE));
  assert.equal(out.at(out.indexOf(REMOTE_LINE) + 1).startsWith('next: '), true, 'every non-success line is followed by next:');

  // No secret string in .mcp.json, in .secvelope/mcp/*.json or on any spawned command line.
  assertNoSecret(f.mcpJson().toString('utf8'), '.mcp.json');
  assertNoSecret(f.records(), '.secvelope/mcp');
  const calls = f.securityCalls();
  assert.ok(calls.length >= 3);
  for (const call of calls) { assertNoSecret(call.argv.join('\0'), 'security argv'); assertNoSecret(call.stdin, 'security stdin'); }
  assert.deepEqual(f.claudeCalls(), [], 'project scope is written directly, never through the claude CLI');

  // The server names stay; each entry runs the gateway with no env.
  const config = JSON.parse(f.mcpJson());
  assert.deepEqual(Object.keys(config.mcpServers), ['github', 'postgres', 'search', 'files', 'docs']);
  assert.deepEqual(config.mcpServers.github, { command: fs.realpathSync(cli), args: ['mcp', 'proxy', '--server', 'github', '--project', f.root] });
  assert.deepEqual(config.mcpServers.postgres, { type: 'stdio', command: fs.realpathSync(cli), args: ['mcp', 'proxy', '--server', 'postgres', '--project', f.root] });
  assert.deepEqual(config.mcpServers.docs, JSON.parse(FIXTURE).mcpServers.docs, 'a remote server is left as it was');

  // The records are private, the state check accepts the mcp folder, and the proxy gets the secrets back.
  assertPrivatePath(path.join(f.root, '.secvelope', 'mcp'), 0o700);
  assertPrivatePath(path.join(f.root, '.secvelope', 'mcp', 'github.json'), 0o600);
  await state.loadState(f.root);
  const record = JSON.parse(fs.readFileSync(path.join(f.root, '.secvelope', 'mcp', 'postgres.json'), 'utf8'));
  assert.equal(record.original.args[2], 'postgresql://admin@localhost:5432/app', 'the recorded URL holds no password');
  assert.deepEqual(record.secrets, [{ account: 'PGPASSWORD', in: 'dsn', index: 2, prefix: 'postgresql://admin' }]);
  assert.equal(record.pin.kind, 'npm');
  assert.equal(record.pin.version, '1.2.3');
  const opts = { env: f.env, platform: 'darwin' };
  assert.deepEqual(mcp.loadUpstream('github', f.root, opts), { command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'], env: { GITHUB_PERSONAL_ACCESS_TOKEN: GH_TOKEN, LOG_LEVEL: 'info' }, cwd: null });
  // The postgres password reaches the server as PGPASSWORD; the URL on its command line has none.
  assert.deepEqual(mcp.loadUpstream('postgres', f.root, opts).args, ['-y', '@modelcontextprotocol/server-postgres', 'postgresql://admin@localhost:5432/app']);
  assert.deepEqual(mcp.loadUpstream('postgres', f.root, opts).env, { PGPASSWORD: PG_PASS });
  const started = mcp.proxyStart('postgres', f.root, opts);
  assert.deepEqual(started.upstream.args, ['-y', '@modelcontextprotocol/server-postgres@1.2.3', 'postgresql://admin@localhost:5432/app'], 'the proxy starts the pinned version');
  assert.equal(started.upstream.env.PGPASSWORD, PG_PASS);
  assert.equal(started.pin.record.pin.version, '1.2.3');
  assert.deepEqual(mcp.loadUpstream('search', f.root, opts), { command: 'search-mcp', args: ['--api-key', SEARCH_KEY, '--region=eu'], env: {}, cwd: 'tools' });
  // A ${NAME} reference is not a secret: it stays in the record for the environment to fill in.
  assert.deepEqual(mcp.loadUpstream('files', f.root, opts).env, { FILES_HOME: '${HOME}', GITHUB_TOKEN: '${GITHUB_TOKEN}' });

  // Idempotent: a second run changes nothing.
  const before = f.mcpJson();
  const again = f.run('protect', '--all', '--yes');
  assert.equal(again.status, 0);
  assert.match(again.stdout, /^ok github already protected \(project scope\)$/m);
  assert.ok(f.mcpJson().equals(before));

  const listed = f.run('list', '--json');
  assert.equal(listed.status, 0);
  const rows = new Map(JSON.parse(listed.stdout).lines.filter(row => row.name).map(row => [row.name, row]));
  assert.deepEqual([...rows.entries()].map(([name, row]) => [name, row.status, row.scope]),
    [['docs', 'remote', 'project'], ['files', 'protected', 'project'], ['github', 'protected', 'project'], ['postgres', 'protected', 'project'], ['search', 'protected', 'project']]);
  assert.deepEqual(rows.get('github').keychain, ['GITHUB_PERSONAL_ACCESS_TOKEN']);
  // Labels: an audit-mode policy records MCP calls only; the remote server is direct.
  assert.equal(rows.get('github').label, 'custody at rest · version pin (trust on first use) · tool calls recorded only');
  assert.equal(rows.get('postgres').label, 'custody at rest · version pin (trust on first use) · SQL read-only · tool calls recorded only');
  assert.equal(rows.get('files').label, 'no version pin · tool calls recorded only');
  assert.equal(rows.get('docs').label, 'direct, not gated (stdio/local only)');
  assertNoSecret(listed.stdout, 'list output');

  // unprotect, confirmed by the person at the terminal: the file is byte for byte the original again.
  for (const name of ['github', 'postgres', 'search', 'files']) {
    const io = person(true);
    const result = await mcp.unprotect({ project: f.root, server: name, home: f.home, env: f.env, platform: 'darwin', io });
    assert.equal(result.ok, true);
    assert.equal(io.asked.length, name === 'files' ? 0 : 1, 'a server without secrets is not asked about');
  }
  assert.ok(f.mcpJson().equals(FIXTURE), 'unprotect restores the exact original entries');
  assert.deepEqual(f.items(), {}, 'the Keychain items are purged once the secrets are written back');
  assert.deepEqual(fs.readdirSync(path.join(f.root, '.secvelope', 'mcp')), []);
});

test('protect refuses without a person to ask; unprotect runs only at a terminal', darwin, async t => {
  const f = await fixture(t);
  const asked = f.run('protect', '--all');
  assert.equal(asked.status, 1);
  assert.match(asked.stderr, /^x secvelope mcp protect --all asks once/m);
  assert.match(asked.stderr, /^next: .*--yes/m);
  assert.ok(f.mcpJson().equals(FIXTURE));
  assert.equal(f.run('protect', 'github').status, 0, 'protecting one named server does not ask');
  // unprotect and trust loosen: the CLI runs requireHuman first (lib/presence.cjs), exit 3.
  const loosen = f.run('unprotect', 'github');
  assert.equal(loosen.status, 3);
  assert.match(loosen.stderr, /^x secvelope mcp unprotect github loosens the project's policy, so it runs only for a person typing at a terminal; /m);
  assert.equal(f.run('unprotect', 'github', '--yes').status, 1);
  const trusted = f.run('trust', 'github');
  assert.equal(trusted.status, 3);
  assert.match(trusted.stderr, /^x secvelope mcp trust github loosens the project's policy/m);
  await assert.rejects(mcp.unprotect({ project: f.root, server: 'github', home: f.home, env: f.env, platform: 'darwin', io: { interactive: false, confirm: async () => true } }), { code: 'SECVELOPE_MCP_UNPROTECT_TERMINAL' });
  assert.equal(JSON.parse(f.mcpJson()).mcpServers.github.args[1], 'proxy', 'nothing was loosened');
});

test('a declined write-back leaves the secret in the Keychain and the entry reads it from the environment', darwin, async t => {
  const f = await fixture(t);
  assert.equal(f.run('protect', 'github').status, 0);
  const io = person(false);
  const result = await mcp.unprotect({ project: f.root, server: 'github', home: f.home, env: f.env, platform: 'darwin', io });
  assert.match(io.asked[0], /Write 1 secret for github \(GITHUB_PERSONAL_ACCESS_TOKEN\) back into \.mcp\.json as plain text\?/);
  assert.match(mcp.render(result), /^! github: GITHUB_PERSONAL_ACCESS_TOKEN stays in the Keychain .*\nnext: Set GITHUB_PERSONAL_ACCESS_TOKEN in the environment/m);
  const entry = JSON.parse(f.mcpJson()).mcpServers.github;
  assert.deepEqual(entry.env, { GITHUB_PERSONAL_ACCESS_TOKEN: '${GITHUB_PERSONAL_ACCESS_TOKEN}', LOG_LEVEL: 'info' });
  assert.ok(!f.mcpJson().toString('utf8').includes(GH_TOKEN), 'the declined secret is not written back');
  assert.equal(Object.keys(f.items()).length, 1, 'the secret stays in the Keychain');
});

test('list reports drift, and the proxy fails closed without its Keychain secret', darwin, async t => {
  const f = await fixture(t);
  assert.equal(f.run('protect', 'github').status, 0);
  const edited = JSON.parse(f.mcpJson());
  edited.mcpServers.github = { command: 'npx', args: ['-y', 'other-server'] };
  fs.writeFileSync(path.join(f.root, '.mcp.json'), `${JSON.stringify(edited, null, 2)}\n`);
  const listed = f.run('list');
  assert.equal(listed.status, 1);
  assert.match(listed.stdout, /^x github drift: the client entry no longer matches what protect wrote \(project scope\) · Keychain: GITHUB_PERSONAL_ACCESS_TOKEN\nnext: /m);
  assert.match(listed.stdout, /^! postgres direct \(project scope\): not gated by the gateway\nnext: Run secvelope mcp protect postgres\.$/m);
  assert.ok(listed.stdout.includes(REMOTE_LINE));
  const refused = f.run('protect', 'github');
  assert.equal(refused.status, 1);
  assert.match(refused.stdout, /^x github drift/m);
  const opts = { env: { ...f.env, FAKE_SECURITY_LOCKED: '1' }, platform: 'darwin' };
  assert.throws(() => mcp.loadUpstream('github', f.root, opts), { code: 'SECVELOPE_MCP_KEYCHAIN_UNAVAILABLE' });
  fs.writeFileSync(path.join(f.env.FAKE_SECURITY_DIR, 'items.json'), '{}');
  assert.throws(() => mcp.loadUpstream('github', f.root, { env: f.env, platform: 'darwin' }), { code: 'SECVELOPE_MCP_SECRET_MISSING' });
  assert.throws(() => mcp.loadUpstream('postgres', f.root, { env: f.env, platform: 'darwin' }), { code: 'SECVELOPE_MCP_NOT_PROTECTED' });
});

test('user and local scope go through the claude CLI without a secret on its command line; bad names are refused', darwin, async t => {
  const f = await fixture(t, {
    mcpJson: `${JSON.stringify({ mcpServers: { 'bad name': { command: 'x' } } }, null, 2)}\n`,
    claudeJson: root => ({ mcpServers: { notes: { type: 'stdio', command: 'notes-mcp', args: [], env: { NOTES_TOKEN: NOTES_TOKEN } } },
      projects: Object.fromEntries([[root, { mcpServers: { scratch: { command: 'scratch-mcp' } } }]]) }),
  });
  const result = f.run('protect', '--all', '--yes');
  assert.equal(result.status, 1, 'the unusable name is a refusal');
  assert.match(result.stdout, /^ok notes protected \(user scope\) · Keychain: NOTES_TOKEN$/m);
  assert.match(result.stdout, /^ok scratch protected \(local scope\) · Keychain: none$/m);
  assert.match(result.stdout, /^x "bad name" is not a name Secvelope can protect.*\nnext: Rename the server/m);
  const claudeCalls = f.claudeCalls();
  assert.deepEqual(claudeCalls.map(argv => argv.slice(0, 5)), [['mcp', 'remove', '-s', 'user', 'notes'], ['mcp', 'add-json', '-s', 'user', 'notes'],
    ['mcp', 'remove', '-s', 'local', 'scratch'], ['mcp', 'add-json', '-s', 'local', 'scratch']]);
  const claudeJson = JSON.parse(fs.readFileSync(path.join(f.home, '.claude.json'), 'utf8'));
  assert.deepEqual(new Map(Object.entries(claudeJson.projects)).get(f.root).mcpServers.scratch, { command: fs.realpathSync(cli), args: ['mcp', 'proxy', '--server', 'scratch', '--project', f.root] });
  assert.deepEqual(JSON.parse(claudeCalls[1][5]), { type: 'stdio', command: fs.realpathSync(cli), args: ['mcp', 'proxy', '--server', 'notes', '--project', f.root] });
  for (const argv of claudeCalls) assertNoSecret(argv.join('\0'), 'claude argv');
  assertNoSecret(fs.readFileSync(path.join(f.home, '.claude.json'), 'utf8'), '~/.claude.json');
  assert.equal(f.run('protect', 'bad name').status, 1);
  assert.match(f.run('list').stdout, /^ok notes protected \(user scope\) · Keychain: NOTES_TOKEN · custody at rest · no version pin · tool calls recorded only$/m);
  // unprotect puts the local entry back through the claude CLI, exactly as it was.
  const restored = await mcp.unprotect({ project: f.root, server: 'scratch', home: f.home, env: f.env, platform: 'darwin', io: person(true) });
  assert.equal(restored.ok, true);
  assert.deepEqual(new Map(Object.entries(JSON.parse(fs.readFileSync(path.join(f.home, '.claude.json'), 'utf8')).projects)).get(f.root).mcpServers.scratch, { command: 'scratch-mcp' });
});

test('protect is refused off macOS and before secvelope init', async t => {
  const f = await fixture(t);
  await assert.rejects(mcp.protect({ project: f.root, all: true, yes: true, binPath: cli, home: f.home, env: f.env, platform: 'linux' }), { code: 'SECVELOPE_MCP_PLATFORM' });
  const bare = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-mcp-bare-')));
  t.after(() => fs.rmSync(bare, { recursive: true, force: true }));
  fs.writeFileSync(path.join(bare, '.mcp.json'), FIXTURE);
  await assert.rejects(mcp.protect({ project: bare, all: true, yes: true, binPath: cli, home: f.home, env: f.env, platform: 'darwin' }), { code: 'SECVELOPE_MCP_NOT_INITIALIZED' });
  assert.ok(fs.readFileSync(path.join(bare, '.mcp.json')).equals(FIXTURE));
  assert.equal(f.securityCalls().length, 0);
});

test('secret classification: secret-looking names, URLs with userinfo, NAME=value and the value after a secret flag', () => {
  const found = mcp.findSecrets({ command: 'x', env: { API_KEY: 'a', DB_PASS: 'b', LOG_LEVEL: 'c', DSN: 'mysql://u:p@h/db', EMPTY_TOKEN: '', REF_TOKEN: '${REF_TOKEN}' },
    args: ['--token', 'd', '-e', 'AUTH_SECRET=e', 'https://user@host/x', '--password=f', 'plain', '--key', '--next'] });
  assert.deepEqual(found.map(secret => [secret.account, secret.value]), [['API_KEY', 'a'], ['DB_PASS', 'b'], ['DSN', 'mysql://u:p@h/db'],
    ['SECVELOPE_ARG_1', 'd'], ['SECVELOPE_ARG_3', 'e'], ['SECVELOPE_ARG_4', 'https://user@host/x'], ['SECVELOPE_ARG_5', 'f']]);
  assert.equal(found.find(secret => secret.account === 'SECVELOPE_ARG_3').prefix, 'AUTH_SECRET=');
  assert.equal(mcp.isRemote({ type: 'sse', url: 'https://x' }), true);
  assert.equal(mcp.isRemote({ url: 'https://x' }), true);
  assert.equal(mcp.isRemote({ type: 'stdio', command: 'x' }), false);
});

test('protect prints the postgres read-only notes; protecting again keeps a changed pin and names secvelope mcp trust, which re-pins', darwin, async t => {
  const f = await fixture(t);
  const first = f.run('protect', '--all', '--yes');
  assert.equal(first.status, 0, first.stderr);
  // protectNotes (mcp-profiles.cjs): the profile, the session default, and the SELECT-only role SQL.
  assert.match(first.stdout, /^ok postgres: the postgres profile lets each query call run one read-only statement$/m);
  assert.match(first.stdout, /^! postgres: neither is a hard guarantee; only a database role that can do nothing but SELECT is\n {2}SQL to create one \(run it as a database admin\):\n {4}CREATE ROLE /m);
  assert.match(first.stdout, /^next: create the role, then put \S+ in postgres's connection URL/m);
  assert.ok(!/^ok github: the postgres profile/m.test(first.stdout), 'only a postgres server gets the notes');
  const pinOf = name => JSON.parse(fs.readFileSync(path.join(f.root, '.secvelope', 'mcp', `${name}.json`), 'utf8')).pin;
  assert.equal(pinOf('github').version, '1.2.3');

  // A new release: protecting again does not trust it.
  const env = { ...f.env, FAKE_NPM_VERSION: '1.3.0' };
  const again = spawnSync(process.execPath, [cli, 'mcp', 'protect', 'github', '--project', f.root], { env, encoding: 'utf8', input: '' });
  assert.equal(again.status, 0, again.stderr);
  assert.match(again.stdout, /^! github changed since it was pinned \(its npm version or entry file\); the recorded pin is kept, so the gateway will not start it\nnext: secvelope mcp trust github, in a terminal, if you expected this change$/m);
  assert.equal(pinOf('github').version, '1.2.3');

  // secvelope mcp trust (after requireHuman in the CLI) re-pins and drops the recorded serverInfo.
  const file = path.join(f.root, '.secvelope', 'mcp', 'github.json');
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), identity: { name: 'github', version: '1.2.3' } }, null, 2), { mode: 0o600 });
  const trusted = await mcp.trust({ project: f.root, server: 'github', env });
  assert.equal(trusted.ok, true, mcp.render(trusted));
  assert.match(mcp.render(trusted), /^ok github: pinned @modelcontextprotocol\/server-github@1\.3\.0 /m);
  assert.match(mcp.render(trusted), /^ok github trusted as it is now \(project scope\): the new pin replaces the old one; /m);
  assert.equal(pinOf('github').version, '1.3.0');
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).identity, undefined);
  await assert.rejects(mcp.trust({ project: f.root, server: 'docs', env }), { code: 'SECVELOPE_MCP_NOT_PROTECTED' });
});

test('literalCredentials names the stdio servers whose .mcp.json entry still holds a literal secret (the init line)', darwin, async t => {
  const f = await fixture(t);
  assert.deepEqual(mcp.literalCredentials(f.root), ['github', 'postgres', 'search'], 'files uses ${} references; docs is remote');
  assert.equal(f.run('protect', '--all', '--yes').status, 0);
  assert.deepEqual(mcp.literalCredentials(f.root), [], 'gateway entries hold none');
  assert.deepEqual(mcp.literalCredentials(path.join(f.root, 'missing')), []);
});

test('restoreAll (secvelope remove) puts every protected server back through unprotect and names a server it could not restore', darwin, async t => {
  const f = await fixture(t);
  assert.equal(f.run('protect', '--all', '--yes').status, 0);
  const io = person(true);
  const restored = await mcp.restoreAll({ project: f.root, home: f.home, env: f.env, platform: 'darwin', io });
  assert.deepEqual(restored.servers.map(item => [item.name, item.restored]), [['files', true], ['github', true], ['postgres', true], ['search', true]]);
  assert.ok(f.mcpJson().equals(FIXTURE), 'remove restores the exact original entries');
  assert.equal(f.records(), '');
  assert.deepEqual((await mcp.restoreAll({ project: f.root, home: f.home, env: f.env, platform: 'darwin', io })).lines.map(item => item.text), ['no MCP server is routed through the gateway here']);
  // A changed entry the person keeps: its record stays and remove names it with an x line.
  assert.equal(f.run('protect', 'github').status, 0);
  const config = JSON.parse(f.mcpJson());
  config.mcpServers.github = { command: 'other-github-mcp' };
  fs.writeFileSync(path.join(f.root, '.mcp.json'), JSON.stringify(config, null, 2));
  const kept = await mcp.restoreAll({ project: f.root, home: f.home, env: f.env, platform: 'darwin', io: person(false) });
  assert.deepEqual(kept.servers, [{ name: 'github', restored: false }]);
  assert.ok(kept.lines.some(item => item.level === 'x' && item.text.startsWith('github still points at the gateway')), JSON.stringify(kept.lines));
});
