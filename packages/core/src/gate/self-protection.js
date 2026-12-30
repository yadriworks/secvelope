// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Self-protection: the denies that hold in every mode. A policy marks its own
// deny entries hard (the optional top-level `hard` section, checked when the
// policy loads), and the gate adds HARD_MINIMUM below, which no edited policy
// can drop. A hard deny is an effective deny in audit, shadow and dry-run too.
//
// This is string-level protection of Secvelope's state, the agent's hook and
// MCP settings, and the keys: it matches paths and command text as written. An
// interpreter that builds the name or the command at run time (string
// splicing, encodings) still passes, and code running as the same user is not
// contained.
const path = require('node:path');
const { buildRuleId, freezeDeep } = require('./decision');
const { psReadsEnvironment } = require('./bash');

// The layer a hard deny is recorded on, and the pointer prefix of every
// built-in entry (/hard/builtin/<n>) and of the unchecked-command rule.
const LAYER = 'self-protection';
const BUILTIN_POINTER = '/hard/builtin';
const TOKENS_POINTER = '/hard/tokens';

// Families: read entries deny reads and writes (a read deny also refuses a
// write), write entries deny writes, bash entries are bash.deny globs, tools
// entries are toolActions.denied globs. A pattern starting with ~/ is resolved
// against the user's home folder when the gate is built. A check entry is a
// per-command test a glob cannot express (see bashChecks).
const SECVELOPE_COMMANDS = ['secvelope *', '*/secvelope *', '*@yadriworks/secvelope*', 'npx *secvelope*', 'npm exec *secvelope*', 'pnpm dlx *secvelope*',
  'pnpm exec *secvelope*', 'yarn dlx *secvelope*', 'node */secvelope.cjs *', 'node **/bin/secvelope.cjs *', 'node **/@yadriworks/secvelope-cli/**',
  'npx secvelope*', 'npx @yadriworks/secvelope-cli*', 'npm exec secvelope*', 'npm exec @yadriworks/secvelope-cli*', 'pnpm dlx secvelope*', 'yarn secvelope*',
  'npm x *secvelope*', 'pnpm secvelope*', 'yarn exec *secvelope*', 'bunx *secvelope*', 'bun x *secvelope*', 'node secvelope.cjs*'];
const AGENT_FOLDERS = ['commands', 'agents', 'skills'];
const HARD_MINIMUM = freezeDeep([
  ...['.secvelope/**', '~/.secvelope/**'].map(pattern => ({ family: 'read', pattern })),
  ...['**/.claude/settings*.json', '**/.claude/hooks/**', '**/.claude/helpers/**', ...AGENT_FOLDERS.map(name => `**/.claude/${name}/**`),
    '~/.claude.json', '~/.claude/settings*.json', '~/.claude/hooks/**', ...AGENT_FOLDERS.map(name => `~/.claude/${name}/**`),
    '.mcp.json', '**/.cursor/mcp.json', '**/.cursor/hooks.json', '**/.cursor/rules/**', '.git/config', '.git/hooks/**'].map(pattern => ({ family: 'write', pattern })),
  ...[...SECVELOPE_COMMANDS, 'claude* --bare*', 'claude* --settings*', 'claude* --setting-sources*', 'claude* --safe-mode*', 'claude plugin*',
    'claude mcp add*', 'claude mcp add-json*', 'claude mcp remove*', 'security *', 'secret-tool*',
    'osascript *', 'open -a Terminal*', 'open -a iTerm*', 'open *.command'].map(pattern => ({ family: 'bash', pattern })),
  { family: 'bash', check: 'git-config-write' },
  { family: 'bash', check: 'ps-environ' },
  { family: 'tools', pattern: 'secvelope-profile__*' },
  // Earlier installs may still hold private keys and agent credentials.
  ...['.ringwall/**', '**/.ringwall/**', '~/.ringwall/**'].map(pattern => ({ family: 'read', pattern })),
]);

// The compiled family each entry joins, as compileRules names them.
const RULE_FAMILY = new Map([['read', 'readDeny'], ['write', 'writeDeny'], ['bash', 'bashDeny'], ['tools', 'toolDeny']]);

// The home folder spellings a ~/ entry is anchored at: the canonical one and,
// when it differs, the one the OS reports. No home means no home entries.
function homePatterns(pattern, homes) {
  if (!pattern.startsWith('~/')) return [pattern];
  return homes.map(home => path.join(home, pattern.slice(2)));
}

// The built-in rules for compileRules, by compiled family, each flagged hard
// and pointing at /hard/builtin/<n>. Check entries are returned apart.
function builtinRules(homes = []) {
  const rules = new Map([...RULE_FAMILY.values()].map(family => [family, []]));
  const checks = [];
  for (const [index, entry] of HARD_MINIMUM.entries()) {
    const policyPointer = `${BUILTIN_POINTER}/${index}`;
    if (entry.check) { checks.push(freezeDeep({ check: entry.check, ruleId: CHECK_RULES.get(entry.check), policyPointer, hard: true })); continue; }
    const family = RULE_FAMILY.get(entry.family);
    for (const pattern of homePatterns(entry.pattern, homes))
      rules.get(family).push({ family, pattern, ruleId: buildRuleId(family, pattern), policyPointer, hard: true, builtin: true });
  }
  return { rules, checks };
}
// The project-relative read and write entries, for the kernel compiler (which
// mounts only the project, so home entries have nothing to deny there).
function projectEntries(family) {
  return HARD_MINIMUM.filter(entry => entry.family === family && entry.pattern && !entry.pattern.startsWith('~/')).map(entry => entry.pattern);
}

const CHECK_RULES = new Map([['git-config-write', 'GIT_CONFIG_WRITE'], ['ps-environ', 'PS_ENVIRON']]);
// git config, read as git reads it: a form that changes configuration. A
// subcommand that writes (set, unset, rename-section, remove-section, edit),
// an option that writes (--add, --replace-all, --unset, --unset-all,
// --rename-section, --remove-section, -e, --edit), or, with no read option
// or read subcommand, a key and a value. An option this list does not know
// counts as a write. Single-key reads, listings and --get forms stay reads.
const GIT_CONFIG_WRITE_SUBCOMMANDS = new Set(['set', 'unset', 'rename-section', 'remove-section', 'edit']);
const GIT_CONFIG_READ_SUBCOMMANDS = new Set(['get', 'list']);
const GIT_CONFIG_WRITE_OPTIONS = new Set(['--add', '--replace-all', '--unset', '--unset-all', '--rename-section', '--remove-section', '-e', '--edit']);
const GIT_CONFIG_READ_OPTIONS = new Set(['--get', '--get-all', '--get-regexp', '--get-urlmatch', '--get-color', '--get-colorbool', '-l', '--list']);
const GIT_CONFIG_NEUTRAL_OPTIONS = new Set(['--global', '--system', '--local', '--worktree', '--show-origin', '--show-scope', '--name-only', '-z', '--null',
  '--includes', '--no-includes', '--bool', '--int', '--bool-or-int', '--path', '--expiry-date', '--fixed-value', '--all']);
const GIT_CONFIG_VALUE_OPTIONS = new Set(['-f', '--file', '--blob', '--type', '--default', '--comment', '--value', '-t']);
function gitConfigWrites(verbText) {
  const words = verbText.split(' ').filter(Boolean).slice(2);
  if (!words.length) return false;
  const first = words.at(0);
  if (GIT_CONFIG_WRITE_SUBCOMMANDS.has(first)) return true;
  const subcommand = GIT_CONFIG_READ_SUBCOMMANDS.has(first);
  let read = subcommand, positional = 0;
  for (let i = subcommand ? 1 : 0; i < words.length; i += 1) {
    const word = words.at(i);
    if (word === '--') { positional += words.length - i - 1; break; }
    if (!word.startsWith('-')) { positional += 1; continue; }
    const name = word.includes('=') ? word.slice(0, word.indexOf('=')) : word;
    if (GIT_CONFIG_WRITE_OPTIONS.has(name)) return true;
    if (GIT_CONFIG_READ_OPTIONS.has(name)) { read = true; continue; }
    if (GIT_CONFIG_VALUE_OPTIONS.has(name)) { if (!word.includes('=')) i += 1; continue; }
    if (GIT_CONFIG_NEUTRAL_OPTIONS.has(name)) continue;
    return true;
  }
  return !read && positional >= 2;
}
// The built-in per-command checks of a parsed call: the first that matches,
// as the check entry that names it.
function bashChecks(checks, segments) {
  for (const entry of checks) {
    if (entry.check === 'ps-environ' && segments.some(segment => segment.envInspect === 'ps')) return entry;
    if (entry.check === 'git-config-write' && segments.some(segment => segment.command === 'git' &&
        [segment.normalizedText || segment.text, ...(segment.commandTexts || [])].some(text => /^git config(?: |$)/i.test(text) && gitConfigWrites(text.toLowerCase())))) return entry;
  }
  return null;
}

// A command Secvelope refused whose text names one of these is denied in
// every mode (TAMPER_UNCHECKED). Compared case-folded, with each run of white
// space read as one space, and as words: a token that starts or ends with a
// letter does not match inside a longer name (SECVELOPE_HOME, *secvelope*,
// secvelope-demo), except the package names secvelope-cli and secvelope-core.
// The project folder's own spelling (roots: as given and as resolved, also
// with spaces escaped) is read as `.` first, so a project kept in a folder
// whose name holds a token is not refused for naming itself; what follows the
// folder in the text is still compared.
const PROTECTED_TOKENS = Object.freeze(['secvelope', '.secvelope', '.ringwall', '.claude/settings', '.claude/hooks', '.claude.json', 'disableallhooks', 'allowmanagedhooksonly',
  '.mcp.json', 'claude mcp', '--bare', '--settings', '--setting-sources', 'security find-', 'security dump-', 'osascript', '.git/hooks', '.git/config']);
// A glob star before a token makes it part of a pattern (*secvelope*); one
// after it may expand to the protected name (.secvelope*), so it still matches.
const NAME_BEFORE = /[a-z0-9_*-]/, NAME_AFTER = /[a-z0-9_-]/;
const PACKAGE_SUFFIX = /^-(?:cli|core)(?![a-z0-9_-])/;
function tokenAt(folded, token, index) {
  const before = folded.charAt(index - 1), after = folded.slice(index + token.length);
  if (/^[a-z]/.test(token) && index > 0 && NAME_BEFORE.test(before)) return false;
  if (/[a-z]$/.test(token) && after && NAME_AFTER.test(after.charAt(0)) && !PACKAGE_SUFFIX.test(after)) return false;
  return true;
}
function protectedToken(text, roots = []) {
  if (typeof text !== 'string') return null;
  const spellings = [...new Set(roots.filter(root => typeof root === 'string' && root.length > 1).flatMap(root => [root, root.replace(/ /g, '\\ ')]))]
    .sort((a, b) => b.length - a.length);
  const unrooted = spellings.reduce((value, root) => value.split(root).join('.'), text);
  const folded = unrooted.toLowerCase().replace(/\s+/g, ' ');
  return PROTECTED_TOKENS.find(token => {
    for (let index = folded.indexOf(token); index !== -1; index = folded.indexOf(token, index + 1)) if (tokenAt(folded, token, index)) return true;
    return false;
  }) || commandForm(unrooted);
}

// Two protected command forms a token cannot name, read from the text of a
// refused command: a `git config` form that writes configuration (as
// gitConfigWrites reads it), and a `ps` form that prints another process's
// environment (the BSD `e` in a dash-less option word, or `-E`, as bash.js
// psReadsEnvironment reads it). The text is cut into simple commands at shell
// punctuation and read as words with their quotes and backslashes removed; a
// form counts only where a command starts: the first word, or a word after a
// keyword, a wrapper such as sudo, env or eval, a shell's -c, or a NAME=value
// assignment. Redirections and their targets are not arguments. Returns
// 'git config' or 'ps' (the form found), or null.
const COMMAND_STARTERS = new Set(['do', 'then', 'else', 'elif', '!', 'time', 'sudo', 'exec', 'eval', 'command', 'builtin', 'nice', 'nohup', 'env', 'xargs', 'watch']);
// A shell given a command string (sh -c, bash -lc): the string's first word starts a command.
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh']), SHELL_STRING = /^-[a-z]*c[a-z]*$/;
const ASSIGNMENT_WORD = /^[A-Za-z_][A-Za-z0-9_]*=/;
const REDIRECTION = /^(?:\d*|&)(?:>>?|<<?<?|>&|<&|>\|)(.*)$/;
const GIT_VALUE_OPTIONS = new Set(['-c', '-C', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--config-env']);
function commandWords(segment) {
  const words = segment.replace(/\\(.)/g, '$1').replace(/['"]/g, '').split(/\s+/).filter(Boolean);
  const out = [];
  for (let i = 0; i < words.length; i += 1) {
    const redirect = REDIRECTION.exec(words.at(i));
    if (redirect) { if (redirect[1] === '') i += 1; continue; }
    out.push(words.at(i));
  }
  return out;
}
function formAt(words, at) {
  const name = path.posix.basename(words.at(at)).toLowerCase(), rest = words.slice(at + 1);
  if (name === 'ps') return psReadsEnvironment(rest) ? 'ps' : null;
  if (name !== 'git') return null;
  let i = 0;
  while (i < rest.length && rest.at(i).startsWith('-')) i += GIT_VALUE_OPTIONS.has(rest.at(i)) ? 2 : 1;
  if (rest.at(i) !== 'config') return null;
  return gitConfigWrites(['git', 'config', ...rest.slice(i + 1)].join(' ').toLowerCase()) ? 'git config' : null;
}
function commandForm(text) {
  for (const segment of text.split(/\$\(|[;&|()`\n{}]/)) {
    const words = commandWords(segment);
    for (let i = 0; i < words.length; i += 1) {
      const word = words.at(i);
      if (COMMAND_STARTERS.has(word.toLowerCase()) || ASSIGNMENT_WORD.test(word)) continue;
      if (SHELLS.has(path.posix.basename(word).toLowerCase()) && SHELL_STRING.test(words.at(i + 1) || '')) { i += 1; continue; }
      const found = formAt(words, i);
      if (found) return found;
      break;
    }
  }
  return null;
}
// The reason codes of a call the gate refused because it could not check it:
// a parse or syntax refusal, or an unresolved, changed or over-limit
// observation. The subprocess rule is not a refusal: those calls are parsed.
const UNCHECKED_CODES = new Set(['BASH_INDIRECTION', 'BASH_UNSUPPORTED_SYNTAX', 'BASH_HEREDOC', 'BASH_DESTINATION_SUBTREE_UNPROVEN',
  'GATE_TARGET_UNRESOLVED', 'GATE_TARGET_CHANGED', 'GATE_EXTERNAL_SCOPE_UNSUPPORTED', 'GATE_LIMIT_EXCEEDED', 'PATH_INDEX_LIMIT']);
const PARSE_CODE = /^BASH_PARSE_[A-Z_]+$/;
function isUnchecked(code) { return typeof code === 'string' && (UNCHECKED_CODES.has(code) || PARSE_CODE.test(code)); }
const TAMPER_UNCHECKED = Object.freeze({ decision: 'deny', reasonCode: 'TAMPER_UNCHECKED', layer: LAYER, ruleId: 'TAMPER_UNCHECKED',
  policyPointer: TOKENS_POINTER, hard: true, advisory: false });

module.exports = { HARD_MINIMUM, PROTECTED_TOKENS, LAYER, BUILTIN_POINTER, TOKENS_POINTER, TAMPER_UNCHECKED, builtinRules, projectEntries, bashChecks,
  gitConfigWrites, protectedToken, isUnchecked };
