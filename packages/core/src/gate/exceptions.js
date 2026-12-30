// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Exact-match exceptions: a policy lists single targets that its own deny
// patterns should not refuse. dataAccess.readExceptions and writeExceptions
// hold canonical project-relative paths, toolActions.bash.exceptions holds
// whole command lines. An exception is compared as a plain string, case and
// all: it never matches a different spelling, a child path or a longer
// command, so it narrows a deny pattern by exactly the one target it names.
//
// An exception never lifts a protected entry: the policy's hard section, the
// built-in self-protection set (HARD_MINIMUM) or the secret families below. A
// policy whose exception a protected entry matches (case-folded, as the gate
// matches denies) is refused when it loads (exceptionErrors). The gate keeps
// those rules for an excepted target as well (protectedRule), so a spelling
// the load check cannot see (a project folder named secrets, an absolute
// pattern) still denies. An exception only skips deny rules: the allow lists,
// the scope and every other check still decide the call.
const glob = require('../policy/glob');
const { HARD_MINIMUM, protectedToken } = require('./self-protection');

// Secret families: the files that hold keys, tokens and cloud or shell
// credentials, and the commands that print them or a process's environment or
// memory. Each entry is also a deny entry of a shipped template (the tests
// hold that), so an exception can never reach what the templates protect as
// secrets, whatever the policy lists.
const SECRET_FILES = Object.freeze(['**/.env', '**/.env.local', '**/.env.*.local', '**/.env.production', '**/.env.prod', '**/.env.staging',
  '**/.env.stage', '**/.env.secret', '**/.env.secrets', '**/.envrc',
  ...['json', 'env', 'yaml', 'yml', 'txt', 'pem', 'key', 'p12', 'pfx'].map(ext => `**/secrets/**/*.${ext}`),
  ...['json', 'env', 'yaml', 'yml', 'txt', 'pem', 'key'].map(ext => `**/credentials/**/*.${ext}`),
  '**/credentials.json', '**/service-account*.json', '**/*.pem', '**/*.key', '**/*.p8', '**/*.p12', '**/*.pfx', '**/*.jks', '**/*.keystore', '**/*.ovpn',
  '**/*.kdbx', '**/id_rsa*', '**/id_ecdsa*', '**/id_ed25519*', '**/id_dsa*', '**/.ssh/**', '**/.aws/**', '**/.azure/**', '**/.config/gcloud/**',
  '**/.kube/**', '**/.docker/config.json', '**/.gnupg/**', '**/.netrc', '**/.git-credentials', '**/.npmrc', '**/.pypirc', '**/.pgpass',
  '**/*.tfstate', '**/*.tfstate.*', '**/*.tfvars', '**/*.auto.tfvars', '**/.git/config', '**/proc/*/environ', '**/proc/*/mem', '**/proc/*/cmdline',
  '**/.config/gh/hosts.yml', '**/credentials.tfrc.json', '**/.cargo/credentials*', '**/.gem/credentials', '**/.vault-token']);
const GIT_PREFIXES = ['git', 'git --no-pager', 'git -C *', 'git -C * --no-pager', 'git --no-pager -C *'];
const GIT_SECRET_READS = ['show *:*.env*', 'show *:*secret*', 'show *:*credential*', 'show *:*.pem', 'show *:*.key', 'show *:*id_rsa*', 'cat-file *', 'archive *'];
const INSPECTORS = ['genv', 'gprintenv', 'lldb', 'gdb', 'sample', 'spindump', 'vmmap', 'heap', 'leaks', 'malloc_history', 'gcore', 'pmap', 'dtrace',
  'dtruss', 'strace', 'ltrace'];
const SECRET_COMMANDS = Object.freeze(['printenv*', 'env', 'set', 'export -p*', 'declare -x*', ...INSPECTORS.flatMap(name => [name, `${name} *`]),
  'gh auth*', 'git credential*', 'aws configure*', 'gcloud auth*', 'az account get-access-token*', 'npm token*', 'docker login*', 'op *',
  'security find-generic-password*', 'security dump-keychain*', 'secret-tool*',
  ...['credential', 'url', 'extraheader', 'token', 'pass', 'secret', 'key', 'auth', 'proxy', 'cookie'].map(word => `git config *${word}*`),
  ...GIT_PREFIXES.flatMap(prefix => GIT_SECRET_READS.map(read => `${prefix} ${read}`))]);
const SECRET_FILE_SET = new Set(SECRET_FILES), SECRET_COMMAND_SET = new Set(SECRET_COMMANDS);
const PATH_FAMILIES = new Set(['readDeny', 'writeDeny', 'editDeny']);

// The exception lists, as [key, policy pointer, the list in a normalized policy].
const FIELDS = Object.freeze([
  ['readExceptions', '/dataAccess/readExceptions', policy => policy.dataAccess && policy.dataAccess.readExceptions],
  ['writeExceptions', '/dataAccess/writeExceptions', policy => policy.dataAccess && policy.dataAccess.writeExceptions],
  ['bashExceptions', '/toolActions/bash/exceptions', policy => policy.toolActions && policy.toolActions.bash && policy.toolActions.bash.exceptions]]);

// Characters an exception never holds: controls (C0, DEL, C1), line and
// paragraph separators, and bidi controls, which would show one text and
// name another.
const UNSHOWN = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
// A canonical project-relative path: NFC, no leading slash or ~, no empty, .
// or .. component, no trailing slash, no backslash and no glob character, so
// the text is the one spelling the gate computes for the file.
function canonicalRelative(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 2048 && value.isWellFormed() && !UNSHOWN.test(value) &&
    value.normalize('NFC') === value && !value.startsWith('/') && !value.startsWith('~') && !/[\\*?[\]{}]/.test(value) &&
    value.split('/').every(part => part !== '' && part !== '.' && part !== '..');
}
// An exact command: the whole command line as the agent sends it, NFC, with
// no leading or trailing white space and nothing unshown.
function exactCommand(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 2048 && value.isWellFormed() && !UNSHOWN.test(value) &&
    value.normalize('NFC') === value && value.trim() === value;
}
// A pattern matches as the gate matches a deny: as written, case-folded, and
// in NFC. A pattern the matcher refuses counts as a match (never a grant).
function denyMatches(value, pattern, options = {}) {
  try {
    return [...new Set([pattern, pattern.normalize('NFC')])].some(form =>
      glob.globMatch(value, form, options) || glob.globMatch(value, form, { ...options, caseInsensitive: true }));
  } catch (_) { return true; }
}
// The protected patterns a path exception is compared with. A read deny also
// refuses a write, so a write exception is compared with both families. A
// built-in ~/ entry is also read relative to the project, for a project kept
// in the home folder itself.
function builtinPatterns(families) {
  return HARD_MINIMUM.filter(entry => entry.pattern && families.includes(entry.family))
    .flatMap(entry => entry.pattern.startsWith('~/') ? [entry.pattern, entry.pattern.slice(2)] : [entry.pattern]);
}
function hardList(policy, key) {
  const hard = policy.hard && typeof policy.hard === 'object' ? new Map(Object.entries(policy.hard)).get(key) : [];
  return Array.isArray(hard) ? hard : [];
}
function protectedPaths(policy, write) {
  const families = write ? ['read', 'write'] : ['read'];
  return [...families.flatMap(key => hardList(policy, key)), ...builtinPatterns(families), ...SECRET_FILES];
}
function protectedCommands(policy) {
  return [...hardList(policy, 'bash'), ...builtinPatterns(['bash']), ...SECRET_COMMANDS];
}
// The load check: each entry is in its exact form and no protected entry
// matches it. Returns error lines in the form of the schema errors.
function exceptionErrors(policy) {
  const errors = [];
  for (const [key, pointer, list] of FIELDS) {
    const values = list(policy) || [];
    if (!values.length) continue;
    const bash = key === 'bashExceptions';
    const guarded = bash ? protectedCommands(policy) : protectedPaths(policy, key === 'writeExceptions');
    for (const [index, value] of values.entries()) {
      const at = `${pointer}/${index}`;
      if (bash ? !exactCommand(value) : !canonicalRelative(value)) {
        errors.push(`${at}: ${bash ? 'expected one exact command line' : 'expected one canonical project-relative path (no glob, no ./ or .. and no leading or trailing slash)'}`);
        continue;
      }
      if (bash && protectedToken(value)) { errors.push(`${at}: names self-protection, which an exception cannot lift`); continue; }
      const options = bash ? { commandMode: true } : {};
      if (guarded.some(pattern => denyMatches(value, pattern, options))) errors.push(`${at}: overlaps a self-protection or secret entry, which an exception cannot lift`);
    }
  }
  return errors;
}
// A rule an exception never skips: hard (the policy's hard section or the
// built-in set) or one of the secret families.
function protectedRule(rule) {
  if (rule.hard) return true;
  if (PATH_FAMILIES.has(rule.family)) return SECRET_FILE_SET.has(rule.pattern);
  return rule.family === 'bashDeny' && SECRET_COMMAND_SET.has(rule.pattern);
}
// The compiled exception lists, for compileRules: one frozen list per key,
// each entry with its pointer.
function compileExceptions(policy) {
  return FIELDS.map(([key, pointer, list]) => [key, Object.freeze([...new Set(list(policy) || [])].map(value =>
    Object.freeze({ family: key, pattern: value, policyPointer: `${pointer}/${(list(policy) || []).indexOf(value)}` })))]);
}
// Whether the exact target is excepted: a path (the native project-relative
// spelling) in the list for this mode, or the whole command line.
function pathExcepted(rules, mode, relative) {
  if (relative === null || relative === undefined) return false;
  const list = rules.get(mode === 'write' ? 'writeExceptions' : 'readExceptions') || [];
  return list.some(entry => entry.pattern === relative);
}
function commandExcepted(rules, command) {
  const list = rules.get('bashExceptions') || [];
  return typeof command === 'string' && list.some(entry => entry.pattern === command);
}

module.exports = { SECRET_FILES, SECRET_COMMANDS, FIELDS, canonicalRelative, exactCommand, exceptionErrors, protectedRule, compileExceptions,
  pathExcepted, commandExcepted };
