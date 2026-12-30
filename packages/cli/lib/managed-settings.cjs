// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Read-only view of Claude Code's managed settings, the one settings level Secvelope never writes.
// Two managed keys decide whether the hook secvelope init writes to .claude/settings.local.json loads:
//   "allowManagedHooksOnly": true  — Claude Code runs only hooks defined in managed settings, so a
//                                    project hook never loads unless the same hook is in the managed settings.
//   "disableAllHooks": true        — Claude Code runs no hooks at all, managed ones included.
// Managed settings take precedence over user and project settings, and both keys are honoured only
// there (or, for disableAllHooks, also in project settings, which claude-hook.cjs inspect already
// reads), so user settings are not read here.
//
// Managed settings reach a machine through four channels, and every one is reported as read or as
// "not checked":
//   file     <dir>/managed-settings.json (macOS /Library/Application Support/ClaudeCode, Linux /etc/claude-code)
//   drop-in  <dir>/managed-settings.d/*.json, merged after the file
//   profile  the macOS configuration-profile domain com.anthropic.claudecode, read with `defaults read`
//   server   server-managed settings: no readable local cache is known, so this channel is "not checked"
// Any channel that sets a key counts. When managed hooks only is set in one channel and the Secvelope
// hook sits only in another, whether Claude Code merges the two is not known, and that is said.
//
// Nothing in this module writes a file. No environment variable changes where it reads: tests inject
// fixture channels at the library boundary (the `sources` option, or injectSources for a CLI process
// a test preloads), never through the environment of a real run.
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const MANAGED_DIRS = new Map([
  ['darwin', '/Library/Application Support/ClaudeCode'],
  ['linux', '/etc/claude-code'],
]);
const FILE = 'managed-settings.json';
const DROP_IN = 'managed-settings.d';
const PROFILE_DOMAIN = 'com.anthropic.claudecode';
const DEFAULTS_COMMAND = '/usr/bin/defaults';
const MAX_BYTES = 1048576;
const MAX_DROP_INS = 64;
const MAX_DEPTH = 32;
const PROFILE_TIMEOUT_MS = 3000;
const OWNED = / # secvelope-managed:v\d+$/;
// Short names for the human lines; --json carries the full locations.
const LABELS = new Map([
  ['file', 'managed-settings.json'],
  ['drop-in', 'managed-settings.d/*.json'],
  ['profile', `configuration profile ${PROFILE_DOMAIN}`],
  ['server', 'server-managed settings'],
]);
const SERVER_NOT_CHECKED = 'no readable local cache of server-managed settings is known';

let injected = null;
// The library boundary for tests: replaces every channel's location for this process. `null` restores
// the system locations. Only code running inside the process can call it; nothing outside does.
function injectSources(sources) {
  injected = sources && typeof sources === 'object' ? { ...sources } : null;
}
// Where each channel is read on this platform. The profile channel exists on macOS only; the server
// channel has no known readable local cache anywhere, so it stays null (not checked).
function systemSources(platform = process.platform) {
  return { dir: MANAGED_DIRS.get(platform) || null,
    defaults: platform === 'darwin' ? { command: DEFAULTS_COMMAND, domain: PROFILE_DOMAIN } : null,
    serverCache: null };
}
// Injected sources replace the system locations whole: a channel they leave out is not read, so a
// test never reaches a real system location by omission.
function sourcesFor({ platform = process.platform, sources } = {}) {
  const given = sources && typeof sources === 'object' ? sources : injected;
  return given ? { dir: null, defaults: null, serverCache: null, ...given } : systemSources(platform);
}
function managedDir(options = {}) { return sourcesFor(options).dir; }

// One managed file: absent (null), unreadable ({error}) or its parsed object ({value}).
function readOne(file) {
  let raw;
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile()) return { error: 'not a regular file' };
    if (stat.size > MAX_BYTES) return { error: 'larger than 1 MiB' };
    raw = fs.readFileSync(file, 'utf8');
  } catch (error) {
    if (error && (error.code === 'ENOENT' || error.code === 'ENOTDIR')) return null;
    return { error: error && error.code === 'EACCES' ? 'not readable by you' : 'could not be read' };
  }
  try {
    const value = JSON.parse(raw);
    if (!value || typeof value !== 'object' || Array.isArray(value)) return { error: 'not a JSON object' };
    return { value };
  } catch { return { error: 'not valid JSON' }; }
}

// `defaults read DOMAIN` prints the domain as an old-style (OpenStep) property list:
//   { allowManagedHooksOnly = 1; hooks = { PreToolUse = ( { matcher = "*"; hooks = ( {...} ); } ); }; }
// Booleans print as 1 or 0. This parser reads that text into plain objects, arrays and strings; it
// throws on anything else, and the channel is then reported as unreadable.
function parseOldPlist(text) {
  let index = 0;
  const fail = () => { throw new Error('not a property list'); };
  const skip = () => {
    for (;;) {
      while (index < text.length && /\s/.test(text.charAt(index))) index += 1;
      if (text.startsWith('//', index)) { const end = text.indexOf('\n', index); index = end < 0 ? text.length : end + 1; continue; }
      if (text.startsWith('/*', index)) { const end = text.indexOf('*/', index + 2); if (end < 0) fail(); index = end + 2; continue; }
      return;
    }
  };
  const quoted = () => {
    index += 1;
    let out = '';
    for (;;) {
      if (index >= text.length) fail();
      const char = text.charAt(index);
      if (char === '"') { index += 1; return out; }
      if (char !== '\\') { out += char; index += 1; continue; }
      const next = text.charAt(index + 1);
      if (next === undefined) fail();
      if (next === 'U' || next === 'u') {
        const hex = text.slice(index + 2, index + 6);
        if (!/^[0-9A-Fa-f]{4}$/.test(hex)) fail();
        out += String.fromCharCode(parseInt(hex, 16)); index += 6; continue;
      }
      if (/[0-7]/.test(next)) {
        const octal = /^[0-7]{1,3}/.exec(text.slice(index + 1, index + 4))[0];
        out += String.fromCharCode(parseInt(octal, 8)); index += 1 + octal.length; continue;
      }
      const escapes = new Map([['n', '\n'], ['t', '\t'], ['r', '\r'], ['a', '\x07'], ['b', '\b'], ['f', '\f'], ['v', '\v']]);
      out += escapes.has(next) ? escapes.get(next) : next; index += 2;
    }
  };
  const bare = () => {
    const match = /^[A-Za-z0-9_$+/:.-]+/.exec(text.slice(index, index + 4096));
    if (!match) fail();
    index += match[0].length;
    return match[0];
  };
  const value = depth => {
    if (depth > MAX_DEPTH) fail();
    skip();
    const char = text.charAt(index);
    if (char === '{') {
      index += 1;
      const entries = [];
      for (;;) {
        skip();
        if (text.charAt(index) === '}') { index += 1; return Object.fromEntries(entries); }
        const key = text.charAt(index) === '"' ? quoted() : bare();
        skip(); if (text.charAt(index) !== '=') fail(); index += 1;
        const item = value(depth + 1);
        skip(); if (text.charAt(index) !== ';') fail(); index += 1;
        entries.push([key, item]);
      }
    }
    if (char === '(') {
      index += 1;
      const items = [];
      skip();
      if (text.charAt(index) === ')') { index += 1; return items; }
      for (;;) {
        items.push(value(depth + 1));
        skip();
        if (text.charAt(index) === ',') { index += 1; skip(); if (text.charAt(index) === ')') { index += 1; return items; } continue; }
        if (text.charAt(index) === ')') { index += 1; return items; }
        fail();
      }
    }
    if (char === '"') return quoted();
    if (char === '<') { const end = text.indexOf('>', index); if (end < 0) fail(); const data = text.slice(index, end + 1); index = end + 1; return data; }
    return bare();
  };
  const result = value(0);
  skip();
  if (index !== text.length) fail();
  return result;
}
// A profile boolean prints as 1 or 0 (YES/NO or true/false in hand-written plists).
function profileTrue(value) { return value === true || value === 1 || value === '1' || value === 'YES' || value === 'true'; }
// The configuration-profile domain: absent (null) when `defaults` says the domain does not exist,
// unreadable ({error}) for any other failure, or the settings it holds ({value}).
function readProfile({ command, domain, args = [] }) {
  let out;
  try {
    out = execFileSync(command, [...args, 'read', domain], { encoding: 'utf8', timeout: PROFILE_TIMEOUT_MS, maxBuffer: MAX_BYTES, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (error) {
    if (error && error.code === 'ENOENT') return { error: 'defaults could not be run' };
    if (error && error.code === 'ENOBUFS') return { error: 'larger than 1 MiB' };
    if (error && error.signal) return { error: 'defaults did not answer in time' };
    if (error && error.status === 1 && /does not exist/.test(String(error.stderr || ''))) return null;
    return { error: 'defaults read failed' };
  }
  let parsed;
  try { parsed = parseOldPlist(out); } catch { return { error: 'not a property list' }; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { error: 'not a property list' };
  const value = Object.fromEntries(Object.entries(parsed).map(([key, item]) => [key, ['allowManagedHooksOnly', 'disableAllHooks'].includes(key) ? profileTrue(item) : item]));
  return { value };
}
function hookCommands(value, event) {
  const hooks = value && value.hooks && typeof value.hooks === 'object' && !Array.isArray(value.hooks) ? new Map(Object.entries(value.hooks)) : new Map();
  const groups = hooks.get(event);
  return (Array.isArray(groups) ? groups : []).flatMap(group => (group && Array.isArray(group.hooks) ? group.hooks : []))
    .filter(hook => hook && typeof hook === 'object' && typeof hook.command === 'string').map(hook => hook.command);
}
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
// The file and its drop-ins are documented to merge; the profile and the server channel are separate
// deliveries, so a key in one and the hook in another are reported as not known to combine.
const FAMILY = new Map([['file', 'files'], ['drop-in', 'files'], ['profile', 'profile'], ['server', 'server']]);

// What Claude Code would load from the managed level, and what that means for the project hook.
// `project` (a real path) narrows secvelopeHook to a hook that gates this project; without it any
// Secvelope-owned PreToolUse hook in the managed settings counts.
function inspectManaged({ platform = process.platform, sources, project } = {}) {
  const where = sourcesFor({ platform, sources });
  const base = typeof where.dir === 'string' && where.dir ? where.dir : null;
  const profile = where.defaults && typeof where.defaults.command === 'string' && typeof where.defaults.domain === 'string' ? where.defaults : null;
  const serverCache = typeof where.serverCache === 'string' && where.serverCache ? where.serverCache : null;
  const result = { checked: Boolean(base || profile), file: base ? path.join(base, FILE) : null, files: [], unreadable: [], channels: [],
    allowManagedHooksOnly: false, disableAllHooks: false, secvelopeHook: false, blocksProjectHooks: false, reason: null, source: null };
  const wanted = typeof project === 'string' && project ? `--project ${quote(project)}` : null;
  const restricting = new Set(), hooked = new Set();
  let disabledBy = null, restrictedBy = null;
  const take = (id, location, read) => {
    if (read === null) return 'read';
    if (read.error) { result.unreadable.push({ file: location, error: read.error }); return 'unreadable'; }
    if (id !== 'profile') result.files.push(location);
    if (read.value.disableAllHooks === true) { result.disableAllHooks = true; disabledBy = disabledBy || location; }
    if (read.value.allowManagedHooksOnly === true) { result.allowManagedHooksOnly = true; restricting.add(FAMILY.get(id)); restrictedBy = restrictedBy || location; }
    if (hookCommands(read.value, 'PreToolUse').some(command => OWNED.test(command) && (!wanted || command.includes(wanted)))) { result.secvelopeHook = true; hooked.add(FAMILY.get(id)); }
    return 'read';
  };
  const channel = (id, location, status, extra = {}) => result.channels.push({ id, label: LABELS.get(id), location, status, ...extra });
  if (base) {
    const file = path.join(base, FILE);
    const status = take('file', file, readOne(file));
    channel('file', file, status, status === 'unreadable' ? { error: result.unreadable.at(-1).error } : { found: result.files.includes(file) });
    const folder = path.join(base, DROP_IN);
    let names = [];
    try { names = fs.readdirSync(folder).filter(name => name.endsWith('.json') && !name.startsWith('.')).sort().slice(0, MAX_DROP_INS); } catch { /* no drop-in folder */ }
    const statuses = names.map(name => take('drop-in', path.join(folder, name), readOne(path.join(folder, name))));
    channel('drop-in', folder, statuses.includes('unreadable') ? 'unreadable' : 'read', { files: names.map(name => path.join(folder, name)) });
  } else {
    channel('file', null, 'not-checked', { why: 'no managed-settings location on this platform' });
    channel('drop-in', null, 'not-checked', { why: 'no managed-settings location on this platform' });
  }
  const profileLocation = profile ? `configuration profile ${profile.domain}` : null;
  if (profile) {
    const read = readProfile(profile);
    const status = take('profile', profileLocation, read);
    channel('profile', profileLocation, status, status === 'unreadable' ? { error: result.unreadable.at(-1).error } : { found: read !== null });
  } else channel('profile', null, 'not-checked', { why: 'configuration profiles are read on macOS only' });
  if (serverCache) {
    const read = readOne(serverCache);
    const status = take('server', serverCache, read);
    channel('server', serverCache, status, status === 'unreadable' ? { error: result.unreadable.at(-1).error } : { found: read !== null });
  } else channel('server', null, 'not-checked', { why: SERVER_NOT_CHECKED });
  result.source = disabledBy || restrictedBy;
  if (result.disableAllHooks) { result.blocksProjectHooks = true; result.reason = 'managed-disable-all-hooks'; }
  else if (result.allowManagedHooksOnly && !result.secvelopeHook) { result.blocksProjectHooks = true; result.reason = 'managed-hooks-only'; }
  else if (result.allowManagedHooksOnly && ![...hooked].some(family => restricting.has(family))) result.reason = 'managed-hooks-other-channel';
  return result;
}
// The managed-settings fragment an administrator adds so the hook loads under allowManagedHooksOnly:
// the same two entries secvelope hook claude writes to .claude/settings.local.json for this project.
function adminSnippet({ preToolUse, sessionStart }) {
  const entry = (command, timeout) => [{ matcher: '*', hooks: [{ type: 'command', ...(process.platform === 'win32' ? { shell: 'bash' } : {}), command, timeout }] }];
  return JSON.stringify({ hooks: { PreToolUse: entry(preToolUse, 20), SessionStart: entry(sessionStart, 10) } }, null, 2);
}
// Where the deciding key was found (the file, or the profile domain), for the human lines.
function managedSource(view) { return (view && (view.source || view.file)) || 'the managed settings'; }
// Which channels were read and which were not checked, in short names.
function channelsText(view) {
  const channels = view && Array.isArray(view.channels) ? view.channels : [];
  const read = channels.filter(entry => entry.status === 'read').map(entry => entry.label);
  const unread = channels.filter(entry => entry.status !== 'read').map(entry => entry.label + (entry.status === 'unreadable' ? ' (unreadable)' : ''));
  return [read.length ? `read: ${read.join(', ')}` : 'read: none', unread.length ? `not checked: ${unread.join(', ')}` : null].filter(Boolean).join('; ');
}
// Whether the managed level says anything about Secvelope's hook: what status and init show (and what
// init's --json carries); unremarkable managed settings add nothing to init's output.
function managedMatters(view) {
  return Boolean(view && view.checked && (view.blocksProjectHooks || view.allowManagedHooksOnly || view.secvelopeHook || view.unreadable.length));
}
// One line for secvelope status and doctor; `ok`, `!` or `x` first, as every other status fact.
function managedLine(view) {
  if (!view || !view.checked) return 'ok managed settings: no managed-settings location on this platform';
  const where = managedSource(view);
  if (view.reason === 'managed-disable-all-hooks') return `x hook will not load: managed settings disable all hooks (${where})`;
  if (view.reason === 'managed-hooks-only') return `x hook will not load: managed settings allow managed hooks only (${where})`;
  if (view.reason === 'managed-hooks-other-channel') return `! managed settings allow managed hooks only (${where}) and the Secvelope hook is in another channel: whether Claude Code combines them is not known`;
  if (view.allowManagedHooksOnly) return `ok managed settings allow managed hooks only, and the Secvelope hook is in them (${where})`;
  if (view.unreadable.length) return `! managed settings ${view.unreadable.map(entry => `${entry.file} ${entry.error}`).join('; ')}: whether hooks load is not known`;
  return `ok managed settings do not restrict project hooks (${channelsText(view)})`;
}
module.exports = { MANAGED_DIRS, PROFILE_DOMAIN, DEFAULTS_COMMAND, SERVER_NOT_CHECKED, injectSources, systemSources, managedDir, inspectManaged,
  parseOldPlist, adminSnippet, managedLine, managedMatters, managedSource, channelsText };
