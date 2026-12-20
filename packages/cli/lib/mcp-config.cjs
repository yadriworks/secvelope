// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// ringwall mcp protect | unprotect | list: routes a Claude Code stdio MCP server through the Ringwall
// gateway. protect keeps the server's name (the agent's tool names mcp__<name>__<tool> do not change),
// moves its original entry into .ringwall/mcp/<name>.json with every secret value replaced by a Keychain
// placeholder, stores the secrets in the macOS Keychain (lib/mcp-keychain.cjs), and points the client
// entry at `ringwall mcp proxy`. unprotect puts the recorded entry back. Scopes: project (.mcp.json,
// rewritten atomically here), and user and local (~/.claude.json, changed only through the claude CLI).
// Remote (http/sse/url) servers are never routed. Custody is at rest only: the proxy hands each secret
// to the server it starts, in its environment (PGPASSWORD for a postgres URL's password) or, for a
// secret the server takes as an argument, on its command line, where same-user processes can see it.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { isDeepStrictEqual } = require('node:util');
const state = require('./state.cjs');
const keychain = require('./mcp-keychain.cjs');
const mcpTools = require('./mcp-tools.cjs');
const pinning = require('./mcp-pin.cjs');
const profiles = require('./mcp-profiles.cjs');
const { describeError } = require('./messages.cjs');

const OWNER = 'ringwall-cli';
const SERVER_NAME = keychain.SERVER_NAME;
const ACCOUNT = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const SECRET_NAME = /KEY|TOKEN|SECRET|PASSWORD|PASS|CREDENTIAL/i;
const URL_USERINFO = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#\s@]+@/;
// A value that is only a ${NAME} reference holds no secret: Claude Code fills it in from the environment.
const ENV_REFERENCE = /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/;
const FLAG = /^--?[A-Za-z][A-Za-z0-9_.-]*$/;
const ASSIGNMENT = /^(-{0,2}([A-Za-z_][A-Za-z0-9_.-]*)=)([\s\S]+)$/;
const CONFIG_LIMIT = 1048576, USER_CONFIG_LIMIT = 67108864, RECORD_LIMIT = 1048576;
const CLAUDE_TIMEOUT_MS = 60000;
const RECORD_KEYS = ['version', 'owner', 'server', 'scope', 'project', 'service', 'original', 'secrets', 'entry', 'protectedAt'];
// Written by protect (pin: the version pin, tools: whether the tools were listed) and by the proxy
// (identity: the serverInfo of the first start, trusted on first use).
const OPTIONAL_RECORD_KEYS = ['pin', 'tools', 'identity'];
const REMOTE_LABEL = 'direct, not gated (stdio/local only)';
const REMOTE_TEXT = `remote server: ${REMOTE_LABEL}`;
const DIRECT_LABEL = 'direct, not gated';
// A postgres URL with a password: scheme://user (group 1) and the password as written (group 2).
const POSTGRES_DSN = /^(postgres(?:ql)?:\/\/[^/?#\s@:]*):([^/?#\s@]*)@/i;
const PG_ACCOUNT = 'PGPASSWORD';
const SCOPE_ORDER = ['local', 'project', 'user']; // the order Claude Code picks a name from

function failure(code, detail) { const error = new Error(code); error.code = code; if (detail !== undefined) error.detail = detail; return error; }
function isObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function realOrSelf(file) { try { return fs.realpathSync(file); } catch { return path.resolve(file); } }
function within(root, file) { const relative = path.relative(root, file); return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative)); }
function shownName(name) { return SERVER_NAME.test(name) ? name : JSON.stringify(String(name).slice(0, 64)); }
function placeholder(account) { return `\${ringwall-keychain:${account}}`; }
function clone(value) { return JSON.parse(JSON.stringify(value)); }
// Own keys only, without computed member access (scripts/check-require-graph.js admits none): a Map read,
// and an order-keeping copy with one key replaced, added at the end, or (value undefined) removed.
function own(object, key) { return isObject(object) ? new Map(Object.entries(object)).get(key) : undefined; }
function withKey(object, key, value) {
  const entries = Object.entries(object).filter(entry => value !== undefined || entry.at(0) !== key);
  if (value === undefined) return Object.fromEntries(entries);
  const at = entries.findIndex(entry => entry.at(0) === key);
  return Object.fromEntries(at === -1 ? [...entries, [key, value]] : entries.with(at, [key, value]));
}
function syncDirectory(folder) { if (process.platform === 'win32') return; const fd = fs.openSync(folder, fs.constants.O_RDONLY); try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); } }

// ---- secrets ------------------------------------------------------------------------------------
function secretValue(value) { return typeof value === 'string' && value !== '' && !ENV_REFERENCE.test(value); }
// Every secret in a stdio entry: env values under a secret-looking name or holding a URL with userinfo,
// and argv elements that are such a URL, a NAME=value with a secret-looking name, or the value after a
// secret-looking flag (--token VALUE). Each is named by the account it is stored under.
function findSecrets(entry) {
  const secrets = [];
  if (isObject(entry.env)) {
    for (const [key, value] of Object.entries(entry.env)) {
      if (secretValue(value) && (SECRET_NAME.test(key) || URL_USERINFO.test(value))) secrets.push({ account: key, in: 'env', key, value });
    }
  }
  const args = Array.isArray(entry.args) ? entry.args : [];
  const add = (index, prefix, value) => secrets.push({ account: `RINGWALL_ARG_${index}`, in: 'args', index, prefix, value });
  // The first postgres URL's password becomes PGPASSWORD at start (node-postgres and libpq read it when
  // the URL has none), so the URL on the server's command line holds no password. Only one can.
  let dsnFree = !(isObject(entry.env) && Object.hasOwn(entry.env, PG_ACCOUNT));
  for (let index = 0; index < args.length; index += 1) {
    const arg = args.at(index), following = args.at(index + 1);
    if (!secretValue(arg)) continue;
    const assigned = ASSIGNMENT.exec(arg), dsn = POSTGRES_DSN.exec(arg);
    // A ${NAME} password is filled in from the environment at start: it is not a secret held here.
    if (!assigned && dsn && ENV_REFERENCE.test(dsn[2])) continue;
    if (assigned && secretValue(assigned[3]) && (SECRET_NAME.test(assigned[2]) || URL_USERINFO.test(assigned[3]))) add(index, assigned[1], assigned[3]);
    else if (dsn && dsnFree && dsn[2] !== '' && decodable(dsn[2])) { secrets.push({ account: PG_ACCOUNT, in: 'dsn', index, prefix: dsn[1], value: dsn[2] }); dsnFree = false; }
    else if (URL_USERINFO.test(arg)) add(index, '', arg);
    else if (FLAG.test(arg) && SECRET_NAME.test(arg) && secretValue(following) && !following.startsWith('-')) { add(index + 1, '', following); index += 1; }
  }
  return secrets;
}
function decodable(text) { try { decodeURIComponent(text); return true; } catch { return false; } }
// The entry with each secret's place set to text(secret) (the value's own prefix kept). A postgres
// password (in 'dsn') is handled by `dsn`: 'strip' takes it out of the URL (the entry as given holds
// it), 'insert' puts text(secret) back into the password-free URL, and 'env' leaves the URL without
// one and sets PGPASSWORD to the decoded text(secret).
function replaceSecrets(entry, secrets, text, { dsn = 'insert' } = {}) {
  let next = clone(entry);
  for (const secret of secrets) {
    if (secret.in === 'env') next = { ...next, env: withKey(next.env, secret.key, text(secret)) };
    else if (secret.in === 'dsn') {
      const arg = next.args.at(secret.index);
      if (dsn === 'strip') next = { ...next, args: next.args.with(secret.index, secret.prefix + arg.slice(secret.prefix.length + 1 + secret.value.length)) };
      else if (dsn === 'insert') next = { ...next, args: next.args.with(secret.index, `${secret.prefix}:${text(secret)}${arg.slice(secret.prefix.length)}`) };
      else next = { ...next, env: withKey(isObject(next.env) ? next.env : {}, PG_ACCOUNT, decodeURIComponent(text(secret))) };
    } else next = { ...next, args: next.args.with(secret.index, secret.prefix + text(secret)) };
  }
  // The spreads above keep every key in place; only env and args are new arrays and objects.
  return next;
}
function withPlaceholders(entry, secrets) { return replaceSecrets(entry, secrets, secret => placeholder(secret.account), { dsn: 'strip' }); }
// The recorded entry with each placeholder replaced by valueOf(secret): what unprotect writes back.
function fillIn(record, valueOf) { return replaceSecrets(record.original, record.secrets, valueOf); }
// The recorded entry as the server is started: the same, except that a postgres password goes into
// PGPASSWORD and the URL on the command line stays without one.
function startEntry(original, secrets, valueOf) { return replaceSecrets(original, secrets, valueOf, { dsn: 'env' }); }

// ---- launching the upstream ---------------------------------------------------------------------
// How Claude Code starts a stdio server: in its own environment plus the entry's env, with ${NAME} and
// ${NAME:-default} filled in from that environment. The secret positions are never expanded, so a
// secret that happens to hold ${...} reaches the server unchanged. A relative cwd is the project's.
const ENV_EXPANSION = /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/g;
function expandText(text, vars) {
  return text.replace(ENV_EXPANSION, (whole, name, fallback) => {
    const value = vars.get(name);
    return typeof value === 'string' && value !== '' ? value : fallback !== undefined ? fallback : whole;
  });
}
function launchOf(entry, secrets, root, env) {
  const vars = new Map(Object.entries(env || {}));
  const secretKeys = new Set(secrets.filter(secret => secret.in !== 'args').map(secret => (secret.in === 'dsn' ? PG_ACCOUNT : secret.key)));
  const secretArgs = new Set(secrets.filter(secret => secret.in === 'args').map(secret => secret.index));
  const args = (Array.isArray(entry.args) ? entry.args : []).map((arg, index) => typeof arg === 'string' && !secretArgs.has(index) ? expandText(arg, vars) : String(arg));
  const own = isObject(entry.env) ? Object.entries(entry.env).map(([key, value]) => [key, typeof value === 'string' && !secretKeys.has(key) ? expandText(value, vars) : String(value)]) : [];
  const cwd = typeof entry.cwd === 'string' && entry.cwd ? path.resolve(root, expandText(entry.cwd, vars)) : root;
  return { command: expandText(String(entry.command), vars), args, env: Object.fromEntries([...vars, ...own]), cwd };
}
function secretFields(secret) {
  if (secret.in === 'env') return { account: secret.account, in: 'env', key: secret.key };
  return { account: secret.account, in: secret.in, index: secret.index, prefix: secret.prefix };
}

// ---- client entries -----------------------------------------------------------------------------
function proxyArgs(name, root) { return ['mcp', 'proxy', '--server', name, '--project', root]; }
function proxyEntry(bin, name, root, original) {
  return { ...(original && original.type !== undefined ? { type: original.type } : {}), command: bin, args: proxyArgs(name, root) };
}
// Entries compared the way Claude Code reads them: type stdio, no env and no args are the defaults.
function normal(entry) {
  if (!isObject(entry)) return entry;
  const copy = { ...entry };
  if (copy.type === 'stdio') delete copy.type;
  if (isObject(copy.env) && Object.keys(copy.env).length === 0) delete copy.env;
  if (Array.isArray(copy.args) && copy.args.length === 0) delete copy.args;
  return copy;
}
function sameEntry(a, b) { return isDeepStrictEqual(normal(a), normal(b)); }
function isProxyEntry(entry, name, root) {
  return isObject(entry) && typeof entry.command === 'string' && isDeepStrictEqual(entry.args, proxyArgs(name, root)) &&
    (entry.env === undefined || (isObject(entry.env) && Object.keys(entry.env).length === 0));
}
function isRemote(entry) { return isObject(entry) && (typeof entry.url === 'string' || (entry.type !== undefined && entry.type !== 'stdio')); }

// ---- project scope: .mcp.json -------------------------------------------------------------------
function readProjectConfig(root) {
  const file = path.join(root, '.mcp.json');
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch (error) { if (error.code === 'ENOENT') return { file, exists: false, bytes: null, value: null, servers: {}, mode: 0o644 }; throw failure('RINGWALL_MCP_CONFIG_UNSAFE'); }
  let bytes, stat;
  try {
    stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) throw failure('RINGWALL_MCP_CONFIG_UNSAFE');
    if (stat.size > CONFIG_LIMIT) throw failure('RINGWALL_MCP_CONFIG_INVALID');
    bytes = fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { throw failure('RINGWALL_MCP_CONFIG_INVALID'); }
  if (!isObject(value)) throw failure('RINGWALL_MCP_CONFIG_INVALID');
  const servers = Object.hasOwn(value, 'mcpServers') ? value.mcpServers : {};
  if (!isObject(servers)) throw failure('RINGWALL_MCP_CONFIG_INVALID');
  return { file, exists: true, bytes, value, servers, mode: stat.mode & 0o777 };
}
function indentOf(text) { const match = /\n([ \t]+)"/.exec(text); return match ? match[1] : 2; }
// Replaces (or with entry null removes) one server and renames the result over .mcp.json, only while the
// file still holds exactly `expected`: an edit made in between is never overwritten.
function writeProjectServer(root, name, entry, expected) {
  const current = readProjectConfig(root);
  if (!current.exists || !current.bytes.equals(expected)) throw failure('RINGWALL_MCP_CONFIG_CONFLICT');
  const text = current.bytes.toString('utf8');
  const value = withKey(current.value, 'mcpServers', withKey(current.servers, name, entry === null ? undefined : entry));
  const next = JSON.stringify(value, null, indentOf(text)) + (text.endsWith('\n') ? '\n' : '');
  const file = current.file, temporary = `${file}.${crypto.randomUUID()}.tmp`;
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, current.mode);
  try { fs.fchmodSync(fd, current.mode); fs.writeFileSync(fd, next); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try {
    const again = readProjectConfig(root);
    if (!again.exists || !again.bytes.equals(expected)) throw failure('RINGWALL_MCP_CONFIG_CONFLICT');
    fs.renameSync(temporary, file); syncDirectory(root);
  } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
}

// ---- user and local scope: ~/.claude.json (read here; changed only by the claude CLI) -------------
function readUserConfig(home) {
  const file = path.join(home, '.claude.json');
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch (error) { return error.code === 'ENOENT' ? { exists: false, value: null } : { exists: true, invalid: true, value: null }; }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > USER_CONFIG_LIMIT) return { exists: true, invalid: true, value: null };
    const value = JSON.parse(fs.readFileSync(fd, 'utf8'));
    return isObject(value) ? { exists: true, value } : { exists: true, invalid: true, value: null };
  } catch { return { exists: true, invalid: true, value: null }; } finally { fs.closeSync(fd); }
}
function tableOf(value) { return isObject(value) ? value : {}; }
function userServers(user) { return user.value ? tableOf(user.value.mcpServers) : {}; }
function localServers(user, roots) {
  const projects = user.value ? tableOf(user.value.projects) : {};
  for (const root of roots) if (isObject(own(projects, root))) return tableOf(own(projects, root).mcpServers);
  return {};
}
function claudeCli(args, { env, cwd }) {
  const result = spawnSync('claude', args, { env, cwd, encoding: 'utf8', timeout: CLAUDE_TIMEOUT_MS, maxBuffer: 1048576, stdio: ['ignore', 'pipe', 'pipe'] });
  if (result.error || result.status !== 0) throw failure('RINGWALL_MCP_CLAUDE_FAILED');
}
// The claude CLI refuses to add a name that exists, so a present entry is removed first. The error says
// which step failed: after a failed add the entry is gone from the client and only the record holds it.
// scope is user or local; local is the entry under this project in ~/.claude.json, so the claude CLI
// runs in the project folder.
function writeClaudeServer(scope, name, entry, { present, env, cwd }) {
  if (present) claudeCli(['mcp', 'remove', '-s', scope, name], { env, cwd });
  if (entry === null) return;
  try { claudeCli(['mcp', 'add-json', '-s', scope, name, JSON.stringify(entry)], { env, cwd }); }
  catch (error) { error.detail = { removed: present }; throw error; }
}

// ---- inventory ----------------------------------------------------------------------------------
function inventory({ root, given, home }) {
  const projectConfig = readProjectConfig(root), user = readUserConfig(home);
  const rows = [];
  for (const [name, entry] of Object.entries(projectConfig.servers)) rows.push({ name, scope: 'project', entry });
  for (const [name, entry] of Object.entries(userServers(user))) rows.push({ name, scope: 'user', entry });
  for (const [name, entry] of Object.entries(localServers(user, [...new Set([root, given])]))) rows.push({ name, scope: 'local', entry });
  return { projectConfig, user, rows };
}
function rowsFor(rows, name) { return rows.filter(row => row.name === name).sort((a, b) => SCOPE_ORDER.indexOf(a.scope) - SCOPE_ORDER.indexOf(b.scope)); }
function currentEntry(inv, scope, name) { const row = inv.rows.find(item => item.scope === scope && item.name === name); return row ? row.entry : undefined; }

// ---- records: .ringwall/mcp/<name>.json ---------------------------------------------------------
function recordFile(stateDir, name) { return path.join(stateDir, 'mcp', `${name}.json`); }
function checkOwned(stat, directory) {
  if (stat.isSymbolicLink() || (directory ? !stat.isDirectory() : !stat.isFile()) ||
      (typeof process.getuid === 'function' && stat.uid !== process.getuid()) ||
      (process.platform !== 'win32' && (stat.mode & 0o777) !== (directory ? 0o700 : 0o600)) || (!directory && stat.nlink !== 1)) throw failure('RINGWALL_MCP_RECORD_UNSAFE');
}
function recordDir(stateDir, { create = false } = {}) {
  const dir = path.join(stateDir, 'mcp');
  if (create) { try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; } }
  try { checkOwned(fs.lstatSync(dir), true); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  return dir;
}
function validRecord(record, name, root) {
  if (!isObject(record) || RECORD_KEYS.some(key => !Object.hasOwn(record, key)) ||
      Object.keys(record).some(key => !RECORD_KEYS.includes(key) && !OPTIONAL_RECORD_KEYS.includes(key))) return false;
  if (Object.hasOwn(record, 'pin') && !isObject(record.pin)) return false;
  if (Object.hasOwn(record, 'tools') && !(isObject(record.tools) && typeof record.tools.listed === 'boolean')) return false;
  if (Object.hasOwn(record, 'identity') && !isObject(record.identity)) return false;
  if (record.version !== 1 || record.owner !== OWNER || record.server !== name || record.project !== root || !['project', 'user', 'local'].includes(record.scope) ||
      record.service !== keychain.serviceName(root, name) || typeof record.protectedAt !== 'string' ||
      !isObject(record.original) || typeof record.original.command !== 'string' || !isObject(record.entry) || !Array.isArray(record.secrets)) return false;
  const accounts = new Set();
  for (const secret of record.secrets) {
    if (!isObject(secret) || typeof secret.account !== 'string' || !ACCOUNT.test(secret.account) || accounts.has(secret.account)) return false;
    accounts.add(secret.account);
    if (secret.in === 'env') {
      if (Object.keys(secret).length !== 3 || typeof secret.key !== 'string' || own(record.original.env, secret.key) !== placeholder(secret.account)) return false;
    } else if (secret.in === 'dsn') {
      const arg = Array.isArray(record.original.args) ? record.original.args.at(secret.index) : undefined;
      if (Object.keys(secret).length !== 4 || secret.account !== PG_ACCOUNT || !Number.isSafeInteger(secret.index) || typeof secret.prefix !== 'string' ||
          typeof arg !== 'string' || !arg.startsWith(`${secret.prefix}@`) || !/^postgres(?:ql)?:\/\/[^/?#\s@:]*$/i.test(secret.prefix) ||
          (isObject(record.original.env) && Object.hasOwn(record.original.env, PG_ACCOUNT))) return false;
    } else if (secret.in === 'args') {
      if (Object.keys(secret).length !== 4 || !Number.isSafeInteger(secret.index) || typeof secret.prefix !== 'string' || !Array.isArray(record.original.args) ||
          secret.index < 0 || record.original.args.at(secret.index) !== secret.prefix + placeholder(secret.account)) return false;
    } else return false;
  }
  return true;
}
function readRecord(stateDir, name, root) {
  const file = recordFile(stateDir, name);
  let before;
  try { if (!recordDir(stateDir)) return null; before = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  checkOwned(before, false);
  if (before.size > RECORD_LIMIT) throw failure('RINGWALL_MCP_RECORD_INVALID');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  let bytes;
  try {
    const after = fs.fstatSync(fd);
    if (after.dev !== before.dev || after.ino !== before.ino) throw failure('RINGWALL_MCP_RECORD_UNSAFE');
    bytes = fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
  let record;
  try { record = JSON.parse(bytes.toString('utf8')); } catch { throw failure('RINGWALL_MCP_RECORD_INVALID'); }
  if (!validRecord(record, name, root)) throw failure('RINGWALL_MCP_RECORD_INVALID');
  return record;
}
// A new record is linked into place (it never replaces one written in the meantime); `replace` renames.
function writeRecord(stateDir, name, record, { replace = false } = {}) {
  const dir = recordDir(stateDir, { create: true }), file = recordFile(stateDir, name), temporary = `${file}.${crypto.randomUUID()}.tmp`;
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, `${JSON.stringify(record, null, 2)}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try {
    if (replace) fs.renameSync(temporary, file);
    else { try { fs.linkSync(temporary, file); } catch (error) { if (error.code === 'EEXIST') throw failure('RINGWALL_MCP_CONFIG_CONFLICT'); throw error; } }
    syncDirectory(dir);
  } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
}
function deleteRecord(stateDir, name) { fs.unlinkSync(recordFile(stateDir, name)); syncDirectory(path.join(stateDir, 'mcp')); }
function recordNames(stateDir) {
  const dir = stateDir ? recordDir(stateDir) : null;
  if (!dir) return [];
  return fs.readdirSync(dir).filter(file => file.endsWith('.json')).map(file => file.slice(0, -5)).filter(name => SERVER_NAME.test(name)).sort();
}

// ---- outcomes -----------------------------------------------------------------------------------
function line(level, text, next, fields = {}) { return { level, text, ...(next ? { next } : {}), ...fields }; }
async function loadInitialized(project) {
  try { return await state.loadState(project, { requirePolicy: false }); }
  catch (error) { throw error.code === 'RINGWALL_STATE_INCOMPLETE' ? failure('RINGWALL_MCP_NOT_INITIALIZED') : error; }
}
function checkName(name) { if (typeof name !== 'string' || !SERVER_NAME.test(name)) throw failure('RINGWALL_MCP_NAME_INVALID'); }
function nonStdio(row) {
  const name = row.name;
  if (isRemote(row.entry)) return line('!', `${name} ${REMOTE_TEXT}`, 'Nothing to change: the gateway gates local (stdio) servers only.', { name, scope: row.scope, status: 'remote', label: REMOTE_LABEL });
  if (!isObject(row.entry) || typeof row.entry.command !== 'string' || !row.entry.command) return line('x', `${name} has no command to start (${row.scope} scope), so it cannot be protected`, `Fix the ${name} entry so it names a command, then run ringwall mcp protect ${name}.`, { name, scope: row.scope, status: 'invalid' });
  return null;
}
function shadowLines(rows) {
  return rows.slice(1).map(row => line('!', `${row.name} is also in ${row.scope} scope: Claude Code uses the ${rows[0].scope} entry, so the ${row.scope} one is left as is`,
    `Remove the ${row.scope} entry for ${row.name} if you no longer use it.`, { name: row.name, scope: row.scope, status: 'shadowed' }));
}
function secretList(accounts) { return accounts.length ? accounts.join(', ') : 'none'; }

function writeClient(ctx, scope, name, entry, present) {
  if (scope === 'project') writeProjectServer(ctx.root, name, entry, readProjectConfigExpecting(ctx.root, name, present));
  else writeClaudeServer(scope, name, entry, { present: present !== undefined, env: ctx.env, cwd: ctx.root });
}
// Lines in the output contract's text form ('ok …', '! …', 'x …', each '! '/'x ' followed by 'next: …')
// as line objects carrying fields.
function contractLines(texts, fields) {
  const out = [];
  for (const text of texts) {
    if (text.startsWith('next: ') && out.length) { out.splice(-1, 1, { ...out.at(-1), next: text.slice(6) }); continue; }
    const match = /^(ok|!|x) ([\s\S]*)$/.exec(text);
    if (match) out.push(line(match[1], match[2], null, fields));
  }
  return out;
}
// What protect says about how a server's secrets reach it: a postgres password as PGPASSWORD, and a ! for
// any other secret the server takes on its command line.
function secretLines(name, secrets, scope) {
  const out = [];
  if (secrets.some(secret => secret.in === 'dsn')) out.push(line('ok', `${name}: the database password is passed as PGPASSWORD; the connection URL on its command line holds none`, null, { name, scope, status: 'pgpassword' }));
  if (secrets.some(secret => secret.in === 'args')) {
    out.push(line('!', `${name} takes a secret on its command line: visible to same-user processes while it runs`,
      `If ${name} can read the secret from an environment variable, move it into the entry's env, then run ringwall mcp unprotect ${name} in a terminal and ringwall mcp protect ${name} again.`, { name, scope, status: 'argv-secret' }));
  }
  return out;
}
// Whether this protect run found the server changed since its recorded pin (a new npm version, a changed
// entry file). Protecting again never trusts a change: ringwall mcp trust does, for a person at a terminal.
function samePin(a, b) { return isObject(a) && isObject(b) && isDeepStrictEqual({ ...a, resolvedAt: null }, { ...b, resolvedAt: null }); }
function pinChanged(record, extra) { return Boolean(extra.pin && isObject(record.pin) && !samePin(record.pin, extra.pin)); }
// The record after this protect run: a server pinned for the first time takes the new pin; a recorded pin
// (and the serverInfo recorded on its first start) is kept as it is, changed or not.
function repinned(record, extra) {
  let next = { ...record };
  if (extra.pin && !isObject(record.pin)) { next = { ...next, pin: extra.pin }; delete next.identity; }
  if (typeof extra.listed === 'boolean') next = { ...next, tools: { listed: extra.listed } };
  return next;
}
function changedPinLine(name, scope) {
  return line('!', `${name} changed since it was pinned (its npm version or entry file); the recorded pin is kept, so the gateway will not start it`,
    `ringwall mcp trust ${name}, in a terminal, if you expected this change`, { name, scope, status: 'pin-changed' });
}
// What protect says about a postgres server: the profile, the read-only session default, and the SQL for a
// role that can only SELECT (mcp-profiles.cjs protectNotes); the indented SQL lines stay with the ! line.
function noteLines(name, upstream, scope) {
  const notes = profiles.protectNotes(name, upstream);
  const out = [];
  for (const text of notes.lines) {
    if (text.startsWith('next: ') && out.length) { out.splice(-1, 1, { ...out.at(-1), next: text.slice(6) }); continue; }
    if (text.startsWith(' ') && out.length) { out.splice(-1, 1, { ...out.at(-1), text: `${out.at(-1).text}\n${text}` }); continue; }
    const match = /^(ok|!|x) ([\s\S]*)$/.exec(text);
    if (match) out.push(line(match[1], match[2], null, { name, scope, status: 'postgres-profile', ...(match[1] === '!' ? { sql: notes.sql } : {}) }));
  }
  return out;
}
// The current .mcp.json bytes, only while the named entry is still the one this command decided on.
function readProjectConfigExpecting(root, name, present) {
  const current = readProjectConfig(root);
  const now = own(current.servers, name);
  if (!current.exists || !isDeepStrictEqual(now, present)) throw failure('RINGWALL_MCP_CONFIG_CONFLICT');
  return current.bytes;
}

// extra: { pin, pinLines, listed } from the pin and the tool listing done before anything changes.
function protectOne(ctx, rows, extra = {}) {
  const out = shadowLines(rows), row = rows[0], name = row.name;
  const other = nonStdio(row);
  if (other) return [other, ...out];
  const record = readRecord(ctx.stateDir, name, ctx.root);
  const wanted = proxyEntry(ctx.bin, name, ctx.root, record ? record.original : row.entry);
  const changed = Boolean(record && pinChanged(record, extra));
  const pinLines = changed ? [changedPinLine(name, row.scope)] : contractLines(extra.pinLines || [], { name, scope: row.scope, status: 'pin' });
  if (record) {
    if (record.scope !== row.scope) return [line('x', `${name} was protected in ${record.scope} scope, but Claude Code now uses its ${row.scope} entry`, `Remove the ${row.scope} entry for ${name}, or run ringwall mcp unprotect ${name} in a terminal and protect it again.`, { name, scope: row.scope, status: 'drift' }), ...out];
    const held = record.secrets.map(s => s.account), after = secretLines(name, record.secrets, row.scope);
    if (sameEntry(row.entry, record.entry) && record.entry.command === ctx.bin) {
      const next = repinned(record, extra);
      if (!isDeepStrictEqual(next, record)) writeRecord(ctx.stateDir, name, next, { replace: true });
      return [line('ok', `${name} already protected (${row.scope} scope)`, null, { name, scope: row.scope, status: 'protected', outcome: 'unchanged', keychain: held }), ...after, ...pinLines, ...out];
    }
    if (!isProxyEntry(row.entry, name, ctx.root)) return [line('x', `${name} drift: the client entry no longer matches what protect wrote (${row.scope} scope)`, `Run ringwall mcp unprotect ${name} in a terminal to put the recorded entry back, then ringwall mcp protect ${name}.`, { name, scope: row.scope, status: 'drift' }), ...out];
    // The gateway entry with an older ringwall path (the CLI was reinstalled elsewhere): point it here.
    writeClient(ctx, row.scope, name, wanted, row.entry);
    writeRecord(ctx.stateDir, name, { ...repinned(record, extra), entry: wanted }, { replace: true });
    return [line('ok', `${name} protected (${row.scope} scope): gateway entry updated to this ringwall`, null, { name, scope: row.scope, status: 'protected', outcome: 'updated', keychain: held }), ...after, ...pinLines,
      ...noteLines(name, record.original, row.scope), ...out];
  }
  if (isProxyEntry(row.entry, name, ctx.root)) return [line('x', `${name} points at the Ringwall gateway, but this project has no record of its original entry`, `Put the original ${name} entry back in your MCP configuration, then run ringwall mcp protect ${name}.`, { name, scope: row.scope, status: 'drift' }), ...out];
  const secrets = findSecrets(row.entry);
  const accounts = new Set();
  for (const secret of secrets) {
    if (!ACCOUNT.test(secret.account) || accounts.has(secret.account)) return [line('x', `${name}: a secret is held under an environment variable name the Keychain record cannot use`, `Rename the variable to letters, digits and _ only, then run ringwall mcp protect ${name}.`, { name, scope: row.scope, status: 'direct' }), ...out];
    if (!keychain.storable(secret.value)) return [line('x', `${name}: the secret ${secret.account} holds characters the macOS Keychain tool cannot return unchanged`, `Use a secret of printable ASCII characters (at most 8192), then run ringwall mcp protect ${name}.`, { name, scope: row.scope, status: 'direct' }), ...out];
    accounts.add(secret.account);
  }
  const service = keychain.serviceName(ctx.root, name), stored = [];
  const undoKeychain = () => { for (const secret of stored) { try { keychain.remove(service, secret.account, ctx.keychain); } catch { /* reported by the refusal below */ } } };
  try { for (const secret of secrets) { keychain.store(service, secret.account, secret.value, ctx.keychain); stored.push(secret); } }
  catch (error) { undoKeychain(); return [refusal(error, name, row.scope), ...out]; }
  const fresh = { version: 1, owner: OWNER, server: name, scope: row.scope, project: ctx.root, service,
    original: withPlaceholders(row.entry, secrets), secrets: secrets.map(secretFields), entry: wanted, protectedAt: new Date().toISOString(),
    ...(extra.pin ? { pin: extra.pin } : {}), ...(typeof extra.listed === 'boolean' ? { tools: { listed: extra.listed } } : {}) };
  try { writeRecord(ctx.stateDir, name, fresh); }
  catch (error) { undoKeychain(); return [refusal(error, name, row.scope), ...out]; }
  try { writeClient(ctx, row.scope, name, wanted, row.entry); }
  catch (error) {
    if (error.code === 'RINGWALL_MCP_CLAUDE_FAILED' && error.detail && error.detail.removed) {
      // The claude CLI removed the entry but did not add the gateway one: the record is the only copy now.
      return [line('x', `${name}: the claude CLI removed the user entry but did not add the gateway entry`, `Run ringwall mcp unprotect ${name} in a terminal to put the original entry back.`, { name, scope: row.scope, status: 'drift' }), ...out];
    }
    try { deleteRecord(ctx.stateDir, name); } catch { /* the refusal below still stands */ }
    undoKeychain();
    return [refusal(error, name, row.scope), ...out];
  }
  const held = secrets.map(s => s.account);
  return [line('ok', `${name} protected (${row.scope} scope) · Keychain: ${secretList(held)}`, null, { name, scope: row.scope, status: 'protected', outcome: 'protected', keychain: held }),
    ...secretLines(name, secrets, row.scope), ...pinLines, ...noteLines(name, fresh.original, row.scope), ...out];
}
function refusal(error, name, scope) {
  const code = typeof error.code === 'string' && /^[A-Z][A-Z0-9_]{1,80}$/.test(error.code) ? error.code : 'E_RINGWALL';
  const described = describeError(code);
  return line('x', `${name}: ${described.message.replace(/\.$/, '')}`, described.next, { name, scope, status: 'refused', code });
}

// ---- tools: the allow entries protect writes ----------------------------------------------------
// Both mapped templates deny an MCP tool the policy does not name. protect lists the server's tools
// (initialize and tools/list, nothing called) and names the ones the person keeps, each as one exact
// entry mcp__<server>__<tool>: by default the tools the server marks readOnlyHint true, plus the other
// tools when the person confirms them at the terminal. A server-wide mcp__<server>__* that init added
// is replaced by those entries (a narrowing, so it needs no terminal). Entries a person already wrote
// are kept. Discovery never downloads a server (npm_config_offline): it lists what is installed.
const DISCOVERY_ENV = [['npm_config_offline', 'true']];
const SHOWN_TOOLS = 12;
function toolGlob(name) { return `mcp__${name}__*`; }
function toolEntry(name, tool) { return `mcp__${name}__${tool}`; }
function shownTools(names) { return names.length > SHOWN_TOOLS ? `${names.slice(0, SHOWN_TOOLS).join(', ')} and ${names.length - SHOWN_TOOLS} more` : names.join(', '); }
async function discoverTools(ctx, row, discover, pin) {
  try {
    const record = readRecord(ctx.stateDir, row.name, ctx.root);
    const env = Object.fromEntries([...Object.entries(ctx.env || {}), ...DISCOVERY_ENV]);
    let launch;
    if (record) launch = launchOf(startEntry(record.original, record.secrets, secret => keychain.read(record.service, secret.account, ctx.keychain)), record.secrets, ctx.root, env);
    else {
      const secrets = findSecrets(row.entry);
      launch = launchOf(startEntry(withPlaceholders(row.entry, secrets), secrets, secret => secret.value), secrets, ctx.root, env);
    }
    const listed = await discover(pinning.applyPin(launch, pin || (record && record.pin)));
    return { tools: listed.tools.filter(tool => isObject(tool) && typeof tool.name === 'string').map(tool => ({ name: tool.name, readOnly: tool.readOnly === true })) };
  } catch (error) {
    return { tools: null, code: typeof error.code === 'string' && /^[A-Z][A-Z0-9_]{1,80}$/.test(error.code) ? error.code : 'RINGWALL_MCP_TOOLS_UNAVAILABLE' };
  }
}
// The plan for one server's tools against the current allow list.
function toolPlan(name, found, allowed) {
  if (!found.tools) return { name, listed: false, code: found.code };
  const usable = found.tools.filter(tool => mcpTools.policyToolName(tool.name));
  const already = new Set(usable.filter(tool => allowed.includes(toolEntry(name, tool.name))).map(tool => tool.name));
  return { name, listed: true, readOnly: usable.filter(tool => tool.readOnly).map(tool => tool.name),
    changing: usable.filter(tool => !tool.readOnly).map(tool => tool.name), already,
    pending: usable.filter(tool => !tool.readOnly && !already.has(tool.name)).map(tool => tool.name),
    unusable: found.tools.length - usable.length, glob: allowed.includes(toolGlob(name)) };
}
function summaryOf(plan) {
  if (!plan) return '';
  if (!plan.listed) return `\n    tools: not listed (${plan.code}); none will be added`;
  return `\n    read-only, allowed: ${plan.readOnly.length ? shownTools(plan.readOnly) : 'none'}` +
    (plan.pending.length ? `\n    can change things: ${shownTools(plan.pending)}` : '');
}
// The allow list after the plans: per server, its init glob out and its kept tools in.
function applyPlans(allowed, plans) {
  let next = [...allowed];
  for (const plan of plans) {
    if (!plan.listed) continue;
    next = next.filter(entry => entry !== toolGlob(plan.name));
    for (const tool of plan.kept) if (!next.includes(toolEntry(plan.name, tool))) next.push(toolEntry(plan.name, tool));
  }
  return next;
}
function toolLines(plan) {
  const name = plan.name;
  if (!plan.listed) {
    return [line('!', `${name}: its tools could not be listed (${plan.code}), so none were added to the allow list${plan.glob ? `; ${toolGlob(name)} from ringwall init still allows all of them` : ''}`,
      `Check that ${name} starts (it may need to be installed or run once first), then run ringwall mcp protect ${name} again.`, { name, status: 'tools-unlisted' })];
  }
  const out = [];
  const kept = plan.kept, left = plan.changing.filter(tool => !kept.includes(tool));
  out.push(line('ok', kept.length ? `${name} tools allowed: ${shownTools(kept)}` : `${name}: no tool allowed (none is marked read-only)`, null, { name, status: 'tools', allowed: kept }));
  if (left.length) out.push(line('!', `${name}: ${shownTools(left)} can change things and ${left.length === 1 ? 'is' : 'are'} not allowed${plan.glob ? ` (${toolGlob(name)} from ringwall init is replaced)` : ''}`,
    `Run ringwall mcp protect ${name} in a terminal and answer y to allow ${left.length === 1 ? 'it' : 'them'}.`, { name, status: 'tools-denied', denied: left }));
  if (plan.unusable) out.push(line('!', `${name}: ${plan.unusable} tool name${plan.unusable === 1 ? '' : 's'} cannot be written as a policy entry, so ${plan.unusable === 1 ? 'it stays' : 'they stay'} denied`,
    'Nothing to change in Ringwall: only tools with plain names (letters, digits, _ . -) can be allowed.', { name, status: 'tools-unusable' }));
  return out;
}
async function ask(io, question) {
  if (io && typeof io.ask === 'function') return String(await io.ask(question)).trim().toLowerCase();
  return io && typeof io.confirm === 'function' && await io.confirm(question) ? 'y' : 'n';
}

// The version pin for one server, taken before anything changes: { ok, pin, lines } with the pin lines
// and, for an npm version, the warnings (under 7 days old, no attestations); or { ok: false, lines }.
async function pinFor(ctx, name, source) {
  const cwd = typeof source.cwd === 'string' && source.cwd ? path.resolve(ctx.root, source.cwd) : ctx.root;
  const pinned = await pinning.pinUpstream({ command: source.command, args: source.args, cwd }, { serverName: name, cwd, npmView: spec => ctx.npmView(spec, { env: ctx.env }) });
  if (!pinned.ok) return pinned;
  const warnings = await pinning.pinWarnings(pinned.pin, { serverName: name, npmMeta: spec => ctx.npmMeta(spec, { env: ctx.env }) });
  return { ok: true, pin: pinned.pin, lines: [...pinned.lines, ...warnings] };
}

// io: { interactive, confirm(question) -> Promise<boolean>, ask(question) -> Promise<string> }.
// npmView and npmMeta run `npm view` for the version pin (mcp-pin.cjs); tests pass their own.
async function protect({ project, server, all = false, yes = false, binPath, home = os.homedir(), env = process.env, platform = process.platform, io, discover = mcpTools.listTools,
  npmView = pinning.npmView, npmMeta = pinning.npmMeta }) {
  keychain.assertSupported(platform);
  if (server !== undefined) checkName(server);
  const loaded = await loadInitialized(project), root = loaded.project;
  const bin = realOrSelf(binPath);
  if (within(root, bin)) throw failure('RINGWALL_MCP_BINARY_IN_PROJECT');
  const ctx = { root, stateDir: loaded.stateDir, bin, env, keychain: { env, platform }, npmView, npmMeta };
  const inv = inventory({ root, given: path.resolve(project), home });
  const lines = [];
  if (inv.user.invalid) lines.push(line('!', '~/.claude.json could not be read, so user and local scope servers are not included', 'Check that ~/.claude.json is valid JSON (claude mcp list reads it too).'));
  let names;
  if (all) names = [...new Set(inv.rows.map(row => row.name))].sort();
  else {
    if (!inv.rows.some(row => row.name === server)) throw failure('RINGWALL_MCP_SERVER_UNKNOWN', { name: server });
    names = [server];
  }
  const plans = [];
  for (const name of names) {
    if (!SERVER_NAME.test(name)) { lines.push(line('x', `${shownName(name)} is not a name Ringwall can protect: use letters, digits, _ and - (at most 64, starting with a letter or digit)`, 'Rename the server in your MCP configuration, then run ringwall mcp protect again.', { status: 'invalid' })); continue; }
    plans.push(rowsFor(inv.rows, name));
  }
  const stdio = plans.filter(rows => !nonStdio(rows[0]));
  if (all && stdio.length && !yes && (!io || !io.interactive)) throw failure('RINGWALL_MCP_CONFIRM_NEEDED');
  // Each server's version pin, before its tools are listed (the listing starts the pinned version).
  const pins = new Map();
  for (const rows of stdio) {
    const record = readRecord(ctx.stateDir, rows[0].name, root);
    pins.set(rows[0].name, await pinFor(ctx, rows[0].name, record ? record.original : rows[0].entry));
  }
  const eligible = stdio.filter(rows => pins.get(rows[0].name).ok);
  // Each eligible server's tools, listed before anything changes, so the one question can name them.
  let allowedNow = [];
  try { const policy = (await state.loadState(root)).policy; allowedNow = [...((policy && policy.toolActions && policy.toolActions.allowed) || [])]; } catch { allowedNow = []; }
  const found = await Promise.all(eligible.map(rows => discoverTools(ctx, rows[0], discover, pins.get(rows[0].name).pin)));
  const toolPlans = new Map(eligible.map((rows, index) => [rows[0].name, toolPlan(rows[0].name, found.at(index), allowedNow)]));
  let confirmChanging = false;
  if (all && eligible.length && !yes) {
    const summary = eligible.map(rows => {
      const record = readRecord(ctx.stateDir, rows[0].name, root);
      const held = record ? record.secrets.map(s => s.account) : findSecrets(rows[0].entry).map(s => s.account);
      return `  ${rows[0].name} (${rows[0].scope} scope) · Keychain: ${secretList(held)}${record ? ' · already protected' : ''}${summaryOf(toolPlans.get(rows[0].name))}`;
    });
    const changing = [...toolPlans.values()].some(plan => plan.listed && plan.pending.length);
    const count = `${eligible.length} server${eligible.length === 1 ? '' : 's'}`;
    const answer = await ask(io, `Route these MCP servers through the Ringwall gateway, moving their secrets to the macOS Keychain?\n${summary.join('\n')}\n` +
      (changing ? `Protect ${count} and allow the read-only tools (y), also allow the tools that can change things (a), or change nothing (n)? [y/a/N] ` : `Protect ${count} and allow the read-only tools? [y/N] `));
    if (!['y', 'yes', ...(changing ? ['a', 'all'] : [])].includes(answer)) return finish('protect', root, [...lines, line('!', 'nothing changed: protect was not confirmed', 'Run ringwall mcp protect --all again and answer y, or protect one server with ringwall mcp protect NAME.')]);
    confirmChanging = answer === 'a' || answer === 'all';
  } else if (!all && eligible.length && io && io.interactive) {
    // One named server: the only question is whether to allow the tools that can change things.
    const plan = toolPlans.get(eligible[0][0].name);
    if (plan && plan.listed && plan.pending.length) {
      confirmChanging = ['y', 'yes'].includes(await ask(io, `${plan.name} lists ${plan.pending.length} tool${plan.pending.length === 1 ? '' : 's'} that can change things: ${shownTools(plan.pending)}.\nAllow ${plan.pending.length === 1 ? 'it' : 'them'} through the gateway too? [y/N] `));
    }
  }
  const protectedNames = [];
  for (const rows of plans) {
    const pinned = pins.get(rows[0].name);
    if (pinned && !pinned.ok) { lines.push(...contractLines(pinned.lines, { name: rows[0].name, scope: rows[0].scope, status: 'refused' }), ...shadowLines(rows)); continue; }
    const plan = toolPlans.get(rows[0].name);
    const out = protectOne(ctx, rows, pinned ? { pin: pinned.pin, pinLines: pinned.lines, listed: plan ? plan.listed : undefined } : {});
    if (out.length && out[0].status === 'protected' && toolPlans.has(rows[0].name)) protectedNames.push(rows[0].name);
    lines.push(...out);
  }
  if (protectedNames.length) {
    const chosen = protectedNames.map(name => toolPlans.get(name)).map(plan => plan.listed
      ? { ...plan, kept: [...new Set([...plan.readOnly, ...plan.already, ...(confirmChanging ? plan.pending : [])])].filter(tool => plan.readOnly.includes(tool) || plan.changing.includes(tool)) }
      : plan);
    try {
      const current = await state.loadState(root);
      state.rewritePolicy(current, policy => {
        const before = (policy.toolActions && policy.toolActions.allowed) || [];
        const after = applyPlans(before, chosen);
        return isDeepStrictEqual(before, after) ? null : { ...policy, toolActions: { ...policy.toolActions, allowed: after } };
      }, 'mcp-protect');
      for (const plan of chosen) lines.push(...toolLines(plan));
    } catch (error) {
      lines.push(refusal(error, protectedNames.join(', '), null));
    }
  }
  if (all && !plans.length) lines.push(line('ok', 'no MCP servers are configured for this project'));
  return finish('protect', root, lines);
}

async function unprotect({ project, server, home = os.homedir(), env = process.env, platform = process.platform, io }) {
  // A loosening command: only a person at a terminal runs it.
  if (!io || !io.interactive) throw failure('RINGWALL_MCP_UNPROTECT_TERMINAL');
  checkName(server);
  const loaded = await loadInitialized(project), root = loaded.project;
  const record = readRecord(loaded.stateDir, server, root);
  if (!record) throw failure('RINGWALL_MCP_NOT_PROTECTED', { name: server });
  const inv = inventory({ root, given: path.resolve(project), home });
  const current = currentEntry(inv, record.scope, server);
  const where = record.scope === 'project' ? '.mcp.json' : record.scope === 'local' ? 'your local configuration for this project (~/.claude.json, through the claude CLI)' : 'your user configuration (~/.claude.json, through the claude CLI)';
  if (current !== undefined && !sameEntry(current, record.entry) && !isProxyEntry(current, server, root)) {
    const replace = await io.confirm(`The ${server} entry in ${where} changed after protect. Replace it with the entry recorded at protect? [y/N] `);
    if (!replace) return finish('unprotect', root, [line('!', `${server}: nothing changed: the current entry was kept`, `Remove or fix the ${server} entry yourself, then run ringwall mcp unprotect ${server} again.`, { name: server, scope: record.scope, status: 'drift' })]);
  }
  const accounts = record.secrets.map(s => s.account);
  let writeBack = false;
  if (accounts.length) {
    keychain.assertSupported(platform);
    const exposure = record.scope !== 'project' ? ' The claude CLI takes the entry on its command line, so other programs you run can briefly see the values.' : '';
    writeBack = await io.confirm(`Write ${accounts.length} secret${accounts.length === 1 ? '' : 's'} for ${server} (${accounts.join(', ')}) back into ${where} as plain text?${exposure} [y/N] `);
  }
  const values = new Map();
  if (writeBack) {
    for (const secret of record.secrets) {
      try { values.set(secret.account, keychain.read(record.service, secret.account, { env, platform })); }
      catch (error) {
        // Nothing was changed. Answering no instead restores the entry without the secret values.
        if (error.code === 'RINGWALL_MCP_SECRET_MISSING') error.publicNext = `Run ringwall mcp unprotect ${server} again and answer n: the entry is restored and reads the secret from an environment variable instead.`;
        throw error;
      }
    }
  }
  // Declined: each secret stays in the Keychain, and the entry reads it from an environment variable.
  const restored = fillIn(record, secret => writeBack ? values.get(secret.account) : `\${${secret.account}}`);
  writeClient({ root, env }, record.scope, server, restored, current);
  deleteRecord(loaded.stateDir, server);
  const lines = [line('ok', `${server} restored to its recorded entry (${record.scope} scope): no longer gated by the gateway`, null, { name: server, scope: record.scope, status: 'direct' })];
  if (writeBack) {
    const left = [];
    for (const secret of record.secrets) { try { keychain.remove(record.service, secret.account, { env, platform }); } catch { left.push(secret.account); } }
    lines.push(line('ok', `${server}: ${accounts.length} secret${accounts.length === 1 ? '' : 's'} written back and removed from the Keychain`));
    if (left.length) lines.push(line('!', `${server}: ${left.join(', ')} could not be removed from the Keychain (service ${record.service})`, `Delete them in Keychain Access (search for ${record.service}).`));
  } else if (accounts.length) {
    lines.push(line('!', `${server}: ${accounts.join(', ')} ${accounts.length === 1 ? 'stays' : 'stay'} in the Keychain (service ${record.service}); the entry now reads ${accounts.length === 1 ? 'it from the environment variable' : 'them from the environment variables'} of the same name`,
      `Set ${accounts.join(', ')} in the environment Claude Code starts in, or run ringwall mcp protect ${server} again.`));
  }
  return finish('unprotect', root, lines);
}

// For ringwall remove (after its requireHuman): every server this project routes through the gateway goes
// back to its recorded entry through unprotect, asking the same questions. Never throws: a server that
// could not be restored is an x line, and a record still in .ringwall/mcp afterwards is named.
// Resolves to { servers: [{ name, restored }], lines }.
async function restoreAll({ project, home = os.homedir(), env = process.env, platform = process.platform, io }) {
  let stateDir;
  try { stateDir = (await loadInitialized(project)).stateDir; } catch { return { servers: [], lines: [] }; }
  let names;
  try { names = recordNames(stateDir); } catch (error) { return { servers: [], lines: [refusal(error, 'the MCP records', null)] }; }
  if (!names.length) return { servers: [], lines: [line('ok', 'no MCP server is routed through the gateway here')] };
  const lines = [];
  for (const name of names) {
    try { lines.push(...(await unprotect({ project, server: name, home, env, platform, io })).lines); }
    catch (error) { lines.push(refusal(error, name, null)); }
  }
  let left = [];
  try { left = recordNames(stateDir); } catch { left = names; }
  if (left.length && !lines.some(item => item.level === 'x')) {
    lines.push(line('x', `${left.join(', ')} ${left.length === 1 ? 'still points' : 'still point'} at the gateway: ${left.length === 1 ? 'its' : 'their'} recorded entry was not put back`,
      `Run ringwall mcp unprotect ${left.at(0)} in a terminal, then ringwall remove again.`, { status: 'drift' }));
  }
  return { servers: names.map(name => ({ name, restored: !left.includes(name) })), lines };
}

// ringwall mcp trust NAME (the CLI runs requireHuman first): pins the protected server again as it is now,
// after the proxy refused a changed version or entry file. The new pin replaces the old one, and the
// serverInfo recorded on the first start is dropped, so the next start records it again.
async function trust({ project, server, env = process.env, npmView = pinning.npmView, npmMeta = pinning.npmMeta }) {
  checkName(server);
  const loaded = await loadInitialized(project), root = loaded.project;
  const record = readRecord(loaded.stateDir, server, root);
  if (!record) throw failure('RINGWALL_MCP_NOT_PROTECTED', { name: server });
  const fields = { name: server, scope: record.scope };
  const pinned = await pinFor({ root, env, npmView, npmMeta }, server, record.original);
  if (!pinned.ok) return finish('trust', root, contractLines(pinned.lines, { ...fields, status: 'refused' }));
  const same = samePin(record.pin, pinned.pin);
  const next = { ...record, pin: pinned.pin };
  delete next.identity;
  writeRecord(loaded.stateDir, server, next, { replace: true });
  return finish('trust', root, [...contractLines(pinned.lines, { ...fields, status: 'pin' }),
    line('ok', `${server} trusted as it is now (${record.scope} scope)${same ? ': the same version as its old pin' : ': the new pin replaces the old one'}; its name and version are recorded again on its next start`, null, { ...fields, status: 'trusted' })]);
}

// ---- labels -------------------------------------------------------------------------------------
// One label per protected server, saying what the gateway does for it and nothing more:
//   custody at rest                    its secrets are in the Keychain (at rest only: see docs/mcp.md)
//   version pin (trust on first use)   an npm version or an entry file's hash, and the first serverInfo
//   SQL read-only                      the postgres profile (one read-only statement per query call)
//   tool calls gated | recorded only   gated when unlisted MCP tools are denied (unknownTools mcp deny),
//                                      protect listed the server's tools, and the policy is in enforce
//                                      mode; otherwise each call is recorded and only the profile blocks
// A remote server is REMOTE_LABEL; a stdio server that is not protected is DIRECT_LABEL.
function mcpUnknown(policy) {
  const unknown = isObject(policy) ? policy.unknownTools : undefined;
  return typeof unknown === 'string' ? unknown : own(unknown, 'mcp');
}
function protectedLabel(record, policy) {
  const parts = [];
  if (record.secrets.length) parts.push('custody at rest');
  parts.push(isObject(record.pin) && ['npm', 'file'].includes(record.pin.kind) ? 'version pin (trust on first use)' : 'no version pin');
  if (profiles.isPostgresUpstream(record.original)) parts.push('SQL read-only');
  const gated = mcpUnknown(policy) === 'deny' && isObject(record.tools) && record.tools.listed === true && isObject(policy) && policy.mode === 'enforce';
  parts.push(gated ? 'tool calls gated' : 'tool calls recorded only');
  return parts.join(' · ');
}

async function list({ project, home = os.homedir() }) {
  const given = path.resolve(project), root = realOrSelf(given);
  let stateDir = null, policy = null;
  try { stateDir = (await state.loadState(root, { requirePolicy: false })).stateDir; }
  catch (error) { if (error.code !== 'RINGWALL_STATE_INCOMPLETE') throw error; }
  // The policy decides only the labels: one that cannot be loaded labels every call recorded only.
  if (stateDir) { try { policy = (await state.loadState(root)).policy || null; } catch { policy = null; } }
  const inv = inventory({ root, given, home });
  const lines = [];
  if (inv.user.invalid) lines.push(line('!', '~/.claude.json could not be read, so user and local scope servers are not listed', 'Check that ~/.claude.json is valid JSON (claude mcp list reads it too).'));
  const names = [...new Set([...inv.rows.map(row => row.name), ...(stateDir ? recordNames(stateDir) : [])])].sort();
  for (const name of names) {
    if (!SERVER_NAME.test(name)) { lines.push(line('x', `${shownName(name)} is not a name Ringwall can protect`, 'Rename the server in your MCP configuration to letters, digits, _ and -.', { status: 'invalid' })); continue; }
    const rows = rowsFor(inv.rows, name);
    let record = null;
    if (stateDir) {
      try { record = readRecord(stateDir, name, root); }
      catch (error) { lines.push(refusal(error, name, rows.length ? rows[0].scope : null)); continue; }
    }
    const row = rows[0];
    if (record) {
      const entry = currentEntry(inv, record.scope, name), held = record.secrets.map(s => s.account);
      if (entry !== undefined && sameEntry(entry, record.entry)) {
        const label = protectedLabel(record, policy);
        lines.push(line('ok', `${name} protected (${record.scope} scope) · Keychain: ${secretList(held)} · ${label}`, null, { name, scope: record.scope, status: 'protected', keychain: held, label }));
      }
      else lines.push(line('x', `${name} drift: the client entry no longer matches what protect wrote (${record.scope} scope) · Keychain: ${secretList(held)}`,
        entry !== undefined && isProxyEntry(entry, name, root) ? `Run ringwall mcp protect ${name} to rewrite the gateway entry.` : `Run ringwall mcp unprotect ${name} in a terminal to put the recorded entry back, then ringwall mcp protect ${name}.`,
        { name, scope: record.scope, status: 'drift', keychain: held }));
      lines.push(...rows.filter(item => item.scope !== record.scope).map(item => line('!', `${name} is also in ${item.scope} scope (stays direct)`, `Remove the ${item.scope} entry for ${name} if you no longer use it.`, { name, scope: item.scope, status: 'shadowed' })));
      continue;
    }
    const other = nonStdio(row);
    if (other) lines.push(other);
    else if (isProxyEntry(row.entry, name, root)) lines.push(line('x', `${name} points at the Ringwall gateway, but this project has no record of its original entry`, `Put the original ${name} entry back in your MCP configuration, then run ringwall mcp protect ${name}.`, { name, scope: row.scope, status: 'drift' }));
    else lines.push(line('!', `${name} direct (${row.scope} scope): not gated by the gateway`, `Run ringwall mcp protect ${name}.`, { name, scope: row.scope, status: 'direct', label: DIRECT_LABEL }));
    lines.push(...shadowLines(rows));
  }
  if (!names.length) lines.push(line('ok', 'no MCP servers are configured for this project'));
  return finish('list', root, lines);
}
// The rows `ringwall status` and `ringwall init` show: one per MCP server of this project (its .mcp.json,
// its local scope, or protected by it), with its label (null for a server in drift). A user-scope server
// this project has not protected belongs to every project and is left to ringwall mcp list. Never
// throws: a project whose MCP configuration cannot be read shows no rows.
async function serverLabels({ project, home = os.homedir() }) {
  try {
    const result = await list({ project, home });
    return result.lines.filter(item => typeof item.name === 'string' && item.status !== 'shadowed' && (item.scope !== 'user' || ['protected', 'drift'].includes(item.status)))
      .map(item => ({ name: item.name, scope: item.scope || null, status: item.status, label: item.label || null }));
  } catch { return []; }
}
// The project-scope stdio servers in .mcp.json whose entry still holds a literal credential (findSecrets),
// for the init line that points at ringwall mcp protect --all. A remote server, a gateway entry and an
// unreadable file name nothing. Never throws.
function literalCredentials(project) {
  try {
    const config = readProjectConfig(realOrSelf(path.resolve(project)));
    return Object.entries(config.servers).filter(([name, entry]) => SERVER_NAME.test(name) && isObject(entry) && !isRemote(entry) &&
      typeof entry.command === 'string' && !(Array.isArray(entry.args) && entry.args.at(0) === 'mcp' && entry.args.at(1) === 'proxy') && findSecrets(entry).length)
      .map(([name]) => name).sort();
  } catch { return []; }
}
function finish(action, root, lines) { return { action, project: root, ok: !lines.some(item => item.level === 'x'), lines }; }

// For the proxy: the recorded upstream with its Keychain secrets filled in where the server is started
// with them (a postgres password as PGPASSWORD, the URL without it). Fails closed: no record, an unsafe
// or invalid record, a missing item or a locked keychain each throw.
function protectedRecord(serverName, projectRoot) {
  checkName(serverName);
  const root = fs.realpathSync(path.resolve(projectRoot));
  const record = readRecord(path.join(root, '.ringwall'), serverName, root);
  if (!record) throw failure('RINGWALL_MCP_NOT_PROTECTED', { name: serverName });
  return { root, record };
}
function loadUpstream(serverName, projectRoot, { env = process.env, platform = process.platform } = {}) {
  const { record } = protectedRecord(serverName, projectRoot);
  const entry = startEntry(record.original, record.secrets, secret => keychain.read(record.service, secret.account, { env, platform }));
  return { command: entry.command, args: Array.isArray(entry.args) ? entry.args : [], env: isObject(entry.env) ? entry.env : {}, cwd: typeof entry.cwd === 'string' ? entry.cwd : null };
}
// What `ringwall mcp proxy` starts: the recorded upstream as Claude Code would have started it (its
// environment, here the proxy's own, plus the entry's env with the Keychain secrets filled in), at the
// pinned version.
function upstreamLaunch(serverName, projectRoot, options = {}) { return proxyStart(serverName, projectRoot, options).upstream; }
// { upstream, pin } for runProxy: pin.record is the launch with the recorded pin and identity, which the
// proxy verifies before the start; pin.saveIdentity records the first start's serverInfo.
function proxyStart(serverName, projectRoot, { env = process.env, platform = process.platform } = {}) {
  const { root, record } = protectedRecord(serverName, projectRoot);
  const launch = launchOf(startEntry(record.original, record.secrets, secret => keychain.read(record.service, secret.account, { env, platform })), record.secrets, root, env);
  const upstream = pinning.applyPin(launch, record.pin);
  const pinRecord = { command: upstream.command, args: upstream.args, cwd: upstream.cwd, ...(isObject(record.pin) ? { pin: record.pin } : {}), ...(isObject(record.identity) ? { identity: record.identity } : {}) };
  return { upstream, pin: { record: pinRecord, saveIdentity: identity => saveIdentity(serverName, root, record.pin, identity) } };
}
// Records the identity of a first start, only while the record still holds the same pin.
function saveIdentity(serverName, root, pin, identity) {
  const stateDir = path.join(root, '.ringwall');
  const record = readRecord(stateDir, serverName, root);
  if (!record || !isDeepStrictEqual(record.pin, pin)) throw failure('RINGWALL_MCP_CONFIG_CONFLICT');
  if (isObject(record.identity)) {
    if (isDeepStrictEqual(record.identity, identity)) return;
    throw failure('RINGWALL_MCP_CONFIG_CONFLICT');
  }
  writeRecord(stateDir, serverName, { ...record, identity: { name: identity.name, version: identity.version } }, { replace: true });
}

// ---- output -------------------------------------------------------------------------------------
const ESC = String.fromCharCode(27);
const COLORS = new Map([['ok', '32'], ['!', '33'], ['x', '31'], ['next', '2']]);
function render(result, { color = false } = {}) {
  const paint = (level, text) => color ? `${ESC}[${COLORS.get(level)}m${text}${ESC}[0m` : text;
  const out = [];
  for (const item of result.lines) {
    out.push(`${paint(item.level, item.level)} ${item.text}`);
    if (item.next) out.push(`${paint('next', 'next:')} ${item.next}`);
  }
  return out.join('\n');
}
const HELP = ['ringwall mcp protect NAME|--all [--yes] [--project DIR] [--json]   route a stdio MCP server through the Ringwall gateway; its secrets move to the macOS Keychain',
  'ringwall mcp unprotect NAME [--project DIR] [--json]                put the recorded entry back (terminal only; asks before writing secrets back as plain text)',
  'ringwall mcp trust NAME [--project DIR] [--json]                    after the gateway refused a changed version or entry file: pin the server as it is now (terminal only)',
  'ringwall mcp list [--project DIR] [--json]                          each server: protected, direct or remote, its scope, the secret names in the Keychain, its label, and drift',
  'ringwall mcp test NAME [--project DIR] [--json]                     each tool of the server against this policy (allowed, denied or unknown), plus injection and denied-path arguments; no tool is called',
  'protect lists the server\'s tools and allows the read-only ones (readOnlyHint); tools that can change things are allowed only when you confirm them at the terminal.',
  'Scopes: project (.mcp.json), and user and local (through the claude CLI). Remote (http/sse) servers stay direct, not gated.',
  'Custody is at rest only: a running server holds its secrets in its environment or on its command line, where same-user processes can read them.'].join('\n');

module.exports = { protect, unprotect, restoreAll, trust, literalCredentials, list, serverLabels, loadUpstream, upstreamLaunch, proxyStart, render, findSecrets, proxyArgs, isRemote, placeholder, protectedLabel, HELP, REMOTE_TEXT, REMOTE_LABEL, DIRECT_LABEL };
