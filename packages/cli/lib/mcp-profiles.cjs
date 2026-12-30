// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Server profiles for the stdio MCP gateway: checks that know what one kind of MCP tool does with its
// arguments. MVP-1 ships one, the postgres profile. It keys on the call, not on the package: any
// tools/call named `query` whose arguments hold `sql` (the shape of the reference
// @modelcontextprotocol/server-postgres) may run exactly one read-only statement.
//
// Why a profile at all: the reference server wraps each call in BEGIN TRANSACTION READ ONLY and runs
// the string through the simple-query protocol, so 'COMMIT; DELETE FROM t' ends the read-only
// transaction and deletes. PGOPTIONS='-c default_transaction_read_only=on' (injected here for postgres
// upstreams) stops that single string, but a later call can SET it off on the pooled session. Only a
// database role that can do nothing but SELECT is a hard guarantee; protectNotes says so at protect time.
//
// The statement check reads the SQL with PostgreSQL's lexical rules (strings, E'' strings, dollar
// quotes, quoted identifiers, block comments) and fails closed on anything it cannot read the same
// way the server would: a backslash in a plain string (its meaning depends on
// standard_conforming_strings), U& escapes, nested comments, an unterminated literal, a NUL.

const PROFILE = 'postgres';
const RULE = 'sql-not-readonly';
const SQL_LIMIT = 1048576;
const READ_ONLY_OPTION = '-c default_transaction_read_only=on';

// The first keyword of an allowed statement (after any opening parentheses).
const FIRST = new Set(['select', 'values', 'with', 'show', 'explain']);
// Words that never appear in a read-only statement the profile allows. Some are over-broad on purpose
// (an unquoted column named `set` is refused): a refusal is cheap, a missed write is not.
const DENIED_WORDS = new Set([
  'insert', 'update', 'delete', 'merge', 'truncate', 'create', 'alter', 'drop', 'grant', 'revoke', 'comment',
  'copy', 'call', 'do', 'into', 'lock', 'vacuum', 'analyze', 'analyse', 'cluster', 'reindex', 'refresh',
  'set', 'reset', 'begin', 'commit', 'rollback', 'abort', 'savepoint', 'release', 'start', 'prepare', 'execute',
  'deallocate', 'discard', 'listen', 'notify', 'unlisten', 'load', 'import', 'security', 'checkpoint', 'reassign',
]);
// Side-effecting or arbitrary-SQL functions, by exact name or by prefix. A user-defined function can
// still do anything its owner allows: that is what the SELECT-only role is for.
const DENIED_FUNCTIONS = new Set([
  'set_config', 'pg_terminate_backend', 'pg_cancel_backend', 'pg_signal_backend', 'pg_reload_conf', 'pg_rotate_logfile',
  'pg_sleep', 'pg_sleep_for', 'pg_sleep_until', 'pg_notify', 'pg_switch_wal', 'pg_switch_xlog', 'pg_promote',
  'pg_start_backup', 'pg_stop_backup', 'pg_backup_start', 'pg_backup_stop', 'pg_logical_emit_message',
  'pg_import_system_collations', 'pg_stat_reset', 'pg_stat_file', 'nextval', 'setval', 'currval', 'lastval',
  'query_to_xml', 'query_to_xmlschema', 'query_to_xml_and_xmlschema', 'cursor_to_xml', 'cursor_to_xmlschema',
  'txid_current', 'pg_current_xact_id',
]);
const DENIED_PREFIXES = ['lo_', 'dblink', 'pg_read_', 'pg_ls_', 'pg_file_', 'pg_advisory', 'pg_try_advisory',
  'pg_create_', 'pg_drop_', 'pg_replication_', 'pg_stat_reset', 'pg_log_', 'pg_wal_replay_'];

function refused(detail) { return { ok: false, detail }; }

// ------------------------------------------------------------------ lexer

const IDENT_START = /[A-Za-z_\u0080-￿]/;
const IDENT_PART = /[A-Za-z0-9_$\u0080-￿]/;

// Tokens: { type: 'word' | 'quoted' | 'string' | 'number' | 'param' | 'op' | ';' | '(' | ')', value }.
// Comments and whitespace are dropped. Throws a refusal detail on anything not read with certainty.
function tokenize(sql) {
  const tokens = [];
  let index = 0;
  const fail = detail => { const error = new Error(detail); error.detail = detail; throw error; };
  while (index < sql.length) {
    const char = sql.charAt(index), nextChar = sql.charAt(index + 1);
    if (char === '\0') fail('a NUL character');
    // PostgreSQL's whitespace is ASCII only; any other character, U+00A0 included, is part of a name.
    if (/[ \t\n\r\f\v]/.test(char)) { index += 1; continue; }
    // The profile keys on the tool, not the package, so it may front another SQL server too. MySQL
    // runs /*! ... */ comments and reads --x (no space) as code: both are refused, never skipped.
    if (char === '-' && nextChar === '-' && !/^[ \t\n\r\f\v]?$/.test(sql.charAt(index + 2))) fail('a -- comment not followed by a space');
    if (char === '/' && nextChar === '*' && sql.charAt(index + 2) === '!') fail('a /*! comment');
    // A -- comment ends at a newline or a carriage return, as PostgreSQL reads it.
    if (char === '-' && nextChar === '-') { const end = /[\n\r]/.exec(sql.slice(index)); index = end ? index + end.index + 1 : sql.length; continue; }
    if (char === '/' && nextChar === '*') {
      const end = sql.indexOf('*/', index + 2);
      if (end === -1) fail('an unterminated comment');
      // PostgreSQL nests comments and MySQL does not, so the two would end this comment apart.
      if (sql.slice(index + 2, end).includes('/*')) fail('a nested comment');
      index = end + 2; continue;
    }
    if ((char === 'U' || char === 'u') && nextChar === '&') fail('a U& escape');
    // E'...' strings: backslash escapes, always.
    if ((char === 'E' || char === 'e') && nextChar === '\'') {
      index += 2;
      let value = '';
      for (;;) {
        if (index >= sql.length) fail('an unterminated string');
        if (sql.charAt(index) === '\\') { value += sql.slice(index, index + 2); index += 2; continue; }
        if (sql.charAt(index) === '\'') { if (sql.charAt(index + 1) === '\'') { value += '\''; index += 2; continue; } index += 1; break; }
        value += sql.charAt(index); index += 1;
      }
      tokens.push({ type: 'string', value }); continue;
    }
    // B'', X'', N'' and plain '' strings.
    if (char === '\'' || (/[BbXxNn]/.test(char) && nextChar === '\'')) {
      index += char === '\'' ? 1 : 2;
      let value = '';
      for (;;) {
        if (index >= sql.length) fail('an unterminated string');
        if (sql.charAt(index) === '\\') fail('a backslash in a string');
        if (sql.charAt(index) === '\'') { if (sql.charAt(index + 1) === '\'') { value += '\''; index += 2; continue; } index += 1; break; }
        value += sql.charAt(index); index += 1;
      }
      tokens.push({ type: 'string', value }); continue;
    }
    if (char === '"') {
      index += 1;
      let value = '';
      for (;;) {
        if (index >= sql.length) fail('an unterminated quoted name');
        if (sql.charAt(index) === '"') { if (sql.charAt(index + 1) === '"') { value += '"'; index += 2; continue; } index += 1; break; }
        value += sql.charAt(index); index += 1;
      }
      tokens.push({ type: 'quoted', value }); continue;
    }
    if (char === '$') {
      if (/[0-9]/.test(nextChar || '')) { let end = index + 1; while (/[0-9]/.test(sql.charAt(end) || '')) end += 1; tokens.push({ type: 'param', value: sql.slice(index, end) }); index = end; continue; }
      const tag = /^\$(?:[A-Za-z_\u0080-￿][A-Za-z0-9_\u0080-￿]*)?\$/.exec(sql.slice(index));
      if (!tag) fail('a stray $');
      const close = sql.indexOf(tag[0], index + tag[0].length);
      if (close === -1) fail('an unterminated dollar-quoted string');
      tokens.push({ type: 'string', value: sql.slice(index + tag[0].length, close) });
      index = close + tag[0].length; continue;
    }
    if (IDENT_START.test(char)) {
      let end = index + 1;
      while (end < sql.length && IDENT_PART.test(sql.charAt(end))) end += 1;
      tokens.push({ type: 'word', value: sql.slice(index, end).toLowerCase() });
      index = end; continue;
    }
    // A number is digits, _ and . with an optional exponent. Letters straight after it are read as
    // a word of their own, as older servers do: `SELECT 1into t` is SELECT 1 INTO t there.
    if (/[0-9]/.test(char) || (char === '.' && /[0-9]/.test(nextChar || ''))) {
      const number = /^[0-9_.]+(?:[eE][+-]?[0-9]+)?/.exec(sql.slice(index))[0];
      tokens.push({ type: 'number', value: number });
      index += number.length; continue;
    }
    if (char === ';' || char === '(' || char === ')') { tokens.push({ type: char, value: char }); index += 1; continue; }
    tokens.push({ type: 'op', value: char }); index += 1;
  }
  return tokens;
}

function deniedFunction(name) {
  return DENIED_FUNCTIONS.has(name) || DENIED_PREFIXES.some(prefix => name.startsWith(prefix));
}

// { ok: true } for one read-only statement, otherwise { ok: false, detail } saying what was refused.
function checkReadOnlySql(sql) {
  if (typeof sql !== 'string') return refused('the sql argument is not a string');
  if (sql.length > SQL_LIMIT) return refused('the statement is over 1 MiB');
  if (!sql.isWellFormed()) return refused('the statement is not well-formed text');
  let tokens;
  try { tokens = tokenize(sql); } catch (error) { return refused(error.detail || 'the statement could not be read'); }
  // One statement: a single trailing semicolon is allowed, nothing may follow it.
  const semicolon = tokens.findIndex(token => token.type === ';');
  if (semicolon !== -1) {
    if (semicolon !== tokens.length - 1) return refused('more than one statement');
    tokens = tokens.slice(0, -1);
  }
  if (!tokens.length) return refused('no statement');
  let start = 0;
  while (start < tokens.length && tokens.at(start).type === '(') start += 1;
  const first = tokens.at(start);
  if (!first || first.type !== 'word' || !FIRST.has(first.value)) {
    return refused(first && first.type === 'word' ? `a ${first.value.toUpperCase()} statement` : 'a statement that does not start with a read-only keyword');
  }
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens.at(index);
    if (token.type === 'word' && DENIED_WORDS.has(token.value)) {
      if (token.value === 'analyze' || token.value === 'analyse') return refused('EXPLAIN ANALYZE, which runs the statement');
      return refused(`${token.value.toUpperCase()} in the statement`);
    }
    // A function, called or named, by its unquoted (folded) or quoted (exact) name.
    if ((token.type === 'word' || token.type === 'quoted') && deniedFunction(token.value)) return refused(`the function ${token.value}`);
    // SELECT ... FOR UPDATE / SHARE takes row locks.
    if (token.type === 'word' && token.value === 'for' && tokens.at(index + 1) && tokens.at(index + 1).type === 'word' &&
        ['update', 'share', 'no', 'key'].includes(tokens.at(index + 1).value)) return refused('a row lock (FOR UPDATE or FOR SHARE)');
  }
  return { ok: true };
}

// ------------------------------------------------------------- the profile

function isObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }

// The profile check for one tools/call: null when no profile applies or the call passes, otherwise
// { profile, rule, reason } where reason is a plain sentence for the agent (never a command).
function checkCall(name, args) {
  if (name !== 'query' || !isObject(args) || !Object.hasOwn(args, 'sql')) return null;
  const verdict = checkReadOnlySql(args.sql);
  if (verdict.ok) return null;
  return { profile: PROFILE, rule: RULE, detail: verdict.detail, reason: `this server is protected read-only; the postgres profile allows one read-only statement per query, and this has ${verdict.detail}` };
}

// ------------------------------------------------------------- upstreams

const POSTGRES_URL = /^postgres(?:ql)?:\/\//i;
function isPostgresUpstream(upstream) {
  if (!isObject(upstream)) return false;
  if (upstream.profile === PROFILE) return true;
  const values = [upstream.command, ...(Array.isArray(upstream.args) ? upstream.args : [])].filter(value => typeof value === 'string');
  if (isObject(upstream.pin) && typeof upstream.pin.package === 'string') values.push(upstream.pin.package);
  if (values.some(value => POSTGRES_URL.test(value) || /(^|[/@])server-postgres(@|$)/.test(value))) return true;
  return isObject(upstream.env) && Object.values(upstream.env).some(value => typeof value === 'string' && POSTGRES_URL.test(value));
}
// The environment a postgres upstream starts with: PGOPTIONS gains default_transaction_read_only=on,
// last, so it wins over any earlier -c of the same setting. Any other upstream's environment is unchanged.
function upstreamEnv(upstream, baseEnv) {
  if (!isPostgresUpstream(upstream)) return baseEnv;
  const existing = typeof baseEnv.PGOPTIONS === 'string' ? baseEnv.PGOPTIONS.trim() : '';
  return { ...baseEnv, PGOPTIONS: existing ? `${existing} ${READ_ONLY_OPTION}` : READ_ONLY_OPTION };
}

// The database name of the first postgres URL in the server's arguments, when it is a plain name.
// The URL itself (which may hold a password) is never printed.
function databaseName(upstream) {
  const values = [...(Array.isArray(upstream.args) ? upstream.args : []), ...(isObject(upstream.env) ? Object.values(upstream.env) : [])];
  for (const value of values) {
    if (typeof value !== 'string' || !POSTGRES_URL.test(value)) continue;
    try {
      const name = decodeURIComponent(new URL(value).pathname.replace(/^\//, ''));
      if (/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(name)) return name;
    } catch { /* not a URL that can be read */ }
  }
  return null;
}
const READER_ROLE = 'secvelope_reader';
function readOnlyRoleSql(database) {
  const db = database || '<database>';
  return [
    `CREATE ROLE ${READER_ROLE} LOGIN PASSWORD '<choose a password>';`,
    `GRANT CONNECT ON DATABASE ${db} TO ${READER_ROLE};`,
    `GRANT USAGE ON SCHEMA public TO ${READER_ROLE};`,
    `GRANT SELECT ON ALL TABLES IN SCHEMA public TO ${READER_ROLE};`,
    `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO ${READER_ROLE};`,
    `ALTER ROLE ${READER_ROLE} SET default_transaction_read_only = on;`,
    '-- PostgreSQL 14 and older also let every role create tables in public:',
    'REVOKE CREATE ON SCHEMA public FROM PUBLIC;',
  ];
}
// What `secvelope mcp protect` prints for a postgres upstream, as { lines, sql } (empty for any other).
// The lines follow the output contract: one fact per line, ok / ! prefixes, a next: line last.
function protectNotes(serverName, upstream) {
  if (!isPostgresUpstream(upstream)) return { profile: null, lines: [], sql: [] };
  const sql = readOnlyRoleSql(databaseName(upstream));
  return {
    profile: PROFILE,
    sql,
    lines: [
      `ok ${serverName}: the postgres profile lets each query call run one read-only statement`,
      `ok ${serverName}: the server starts with PGOPTIONS default_transaction_read_only=on`,
      `! ${serverName}: neither is a hard guarantee; only a database role that can do nothing but SELECT is`,
      '  SQL to create one (run it as a database admin):',
      ...sql.map(line => `    ${line}`),
      `next: create the role, then put ${READER_ROLE} in ${serverName}'s connection URL (or point ${serverName} at a read replica)`,
    ],
  };
}

module.exports = { PROFILE, RULE, READ_ONLY_OPTION, checkReadOnlySql, checkCall, isPostgresUpstream, upstreamEnv, protectNotes, readOnlyRoleSql, tokenize };
