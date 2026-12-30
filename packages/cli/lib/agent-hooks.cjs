// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const HOOK_MARKER = 'secvelope-managed:v1';
const HOOK_SETTINGS = ['.claude/settings.json', '.claude/settings.local.json'];
function commands(value) {
  const found = [];
  const hooks = value && typeof value === 'object' ? value.hooks : null;
  if (!hooks || typeof hooks !== 'object') return found;
  for (const groups of Object.values(hooks)) {
    if (!Array.isArray(groups)) continue;
    for (const group of groups) {
      if (!group || !Array.isArray(group.hooks)) continue;
      for (const hook of group.hooks) if (hook && typeof hook.command === 'string') found.push(hook.command);
    }
  }
  return found;
}
// Read-only: status must never fail, write, follow a link or print content because of an agent settings file.
// Neither the .claude directory nor the settings file may be a link, and the marker counts only inside a hook command.
// "disableAllHooks": true in either project file means Claude Code runs no hooks, so a marker there is
// not wired (disabledIn names the file, settings.local.json first when both set it).
function agentHooks(project) {
  const root = path.resolve(project), files = [], disabled = [];
  for (const relative of HOOK_SETTINGS) {
    try {
      const file = path.join(root, relative);
      if (!fs.lstatSync(path.dirname(file)).isDirectory()) continue;
      const stat = fs.lstatSync(file);
      if (!stat.isFile() || stat.size > 1048576) continue;
      const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      let raw;
      try { raw = fs.readFileSync(fd, 'utf8'); } finally { fs.closeSync(fd); }
      const value = JSON.parse(raw);
      if (value && typeof value === 'object' && value.disableAllHooks === true) disabled.push(relative);
      if (commands(value).some(command => command.includes(HOOK_MARKER))) files.push(relative);
    } catch (_) { /* absent, unreadable, linked or not JSON: not wired */ }
  }
  const disabledIn = disabled.includes('.claude/settings.local.json') ? '.claude/settings.local.json' : disabled.at(0);
  const result = { wired: files.length > 0 && !disabledIn, files };
  if (disabledIn) result.disabledIn = disabledIn;
  const record = loadRecord(root);
  if (record.loadedAt) {
    result.loadedAt = record.loadedAt;
    if (record.sessionId) result.sessionId = record.sessionId;
  }
  if (record.unreadable) result.loadRecord = 'unreadable';
  return result;
}
// A SessionStart hook records that a Claude Code session loaded Tier 1; no file (or no claude entry)
// means only "requested". A record that exists but cannot be read (not JSON, a link, oversized, a
// claude entry of the wrong shape) is unreadable: whether a session loaded the hook is then unknown,
// and is never reported as "not loaded".
function loadRecord(root) {
  const file = path.join(root, '.secvelope', 'agent-hooks.json');
  let stat;
  try { stat = fs.lstatSync(file); } catch (error) { return error.code === 'ENOENT' ? {} : { unreadable: true }; }
  if (!stat.isFile() || stat.size > 16384) return { unreadable: true };
  try {
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    let raw;
    try { raw = fs.readFileSync(fd, 'utf8'); } finally { fs.closeSync(fd); }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { unreadable: true };
    const claude = new Map(Object.entries(parsed)).get('claude');
    if (claude === undefined) return {};
    if (!claude || typeof claude !== 'object' || typeof claude.loadedAt !== 'string' || claude.loadedAt.length > 40) return { unreadable: true };
    return { loadedAt: claude.loadedAt, sessionId: typeof claude.sessionId === 'string' && claude.sessionId.length <= 128 ? claude.sessionId : null };
  } catch (_) { return { unreadable: true }; }
}
// Observed liveness. The hook counts as live only once the signed receipts hold a decision from a real
// Claude Code session: its session id is a UUID, which no Secvelope self-test, relocation record or
// `secvelope check` default session uses. `read` is what runs.cjs readGateDecisions returned
// ({records, scope}) or {error: CODE} when the history could not be read; an unread history is never
// reported as "no live decision".
const CLAUDE_SESSION = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function isClaudeSession(sessionId) { return typeof sessionId === 'string' && CLAUDE_SESSION.test(sessionId); }
function liveDecision(read) {
  if (!read || read.error || !Array.isArray(read.records)) {
    return { seen: false, lastAt: null, sessionId: null, scope: null, error: (read && typeof read.error === 'string' && read.error) || 'RECEIPT_UNAVAILABLE' };
  }
  const scope = read.scope === 'recent-segments' ? 'recent-segments' : 'all';
  let newest = null;
  for (const record of read.records) {
    if (!record || !isClaudeSession(record.sessionId) || typeof record.occurredAt !== 'string') continue;
    if (!newest || record.occurredAt > newest.occurredAt) newest = record;
  }
  return newest ? { seen: true, lastAt: newest.occurredAt, sessionId: newest.sessionId, scope, error: null }
    : { seen: false, lastAt: null, sessionId: null, scope, error: null };
}
// Cursor loads a project's .claude/settings*.json hooks, so where a .cursor folder sits in the project
// or its git root, Cursor is in use there and Secvelope's Claude hook refuses its every tool call.
// Read-only; a .cursor that is not a folder (or cannot be read) does not count.
function cursorPresence(project, gitRoot) {
  const roots = [...new Set([project, gitRoot].filter(root => typeof root === 'string' && root).map(root => path.resolve(root)))];
  const dirs = roots.map(root => path.join(root, '.cursor')).filter(dir => {
    try { return fs.statSync(dir).isDirectory(); } catch (_) { return false; }
  });
  return { present: dirs.length > 0, dirs };
}
module.exports = { agentHooks, liveDecision, isClaudeSession, cursorPresence, HOOK_MARKER, HOOK_SETTINGS };
