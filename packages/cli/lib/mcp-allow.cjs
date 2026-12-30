// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The MCP servers this project already configures in .mcp.json. init names them but allows none of
// their tools: a tool is allowed only once a person lists it (mcp__<server>__<tool>) in
// toolActions.allowed and accepts the policy, or confirms secvelope allow after a denial.
const fs = require('node:fs');
const path = require('node:path');

const LIMIT = 262144;
const SERVER_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
function configuredServers(root) {
  const file = path.join(root, '.mcp.json');
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW); } catch { return { servers: [], skipped: 0 }; }
  let text;
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > LIMIT) return { servers: [], skipped: 0 };
    text = fs.readFileSync(fd, 'utf8');
  } finally { fs.closeSync(fd); }
  let parsed;
  try { parsed = JSON.parse(text); } catch { return { servers: [], skipped: 0 }; }
  const table = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? new Map(Object.entries(parsed)).get('mcpServers') : null;
  if (!table || typeof table !== 'object' || Array.isArray(table)) return { servers: [], skipped: 0 };
  const names = Object.keys(table).sort();
  // A name that cannot be written as a plain tool-name prefix is not reported as a server.
  return { servers: names.filter(name => SERVER_NAME.test(name)), skipped: names.filter(name => !SERVER_NAME.test(name)).length };
}
function toolGlob(server) { return `mcp__${server}__*`; }
// How a person allows one tool of a configured server (init summary).
function optInGuidance(server) {
  return `add mcp__${server}__<tool> to toolActions.allowed in .secvelope/policy.json, then run secvelope policy accept; or run secvelope allow <receipt> after a denial`;
}
// The claude-code template's own Claude desktop session tool: shipped as a server wildcard on purpose.
const TEMPLATE_GLOBS = new Set(['mcp__ccd_session__*']);
const SERVER_GLOB = /^mcp__([A-Za-z0-9][A-Za-z0-9_-]{0,63})__\*$/;
// secvelope policy check: one warning per mcp__<server>__* entry in toolActions.allowed (a policy an
// earlier init wrote still carries them, and they keep working), naming the server and how to narrow it.
function wildcardWarnings(policy) {
  const allowed = policy && policy.toolActions && Array.isArray(policy.toolActions.allowed) ? policy.toolActions.allowed : [];
  const warnings = [];
  for (const entry of allowed) {
    const match = typeof entry === 'string' && !TEMPLATE_GLOBS.has(entry) ? SERVER_GLOB.exec(entry) : null;
    if (match) warnings.push(`${entry} in toolActions.allowed is a wildcard that allows every tool of ${match[1]}; to narrow it, replace it with the tools you use (mcp__${match[1]}__<tool>) and run secvelope policy accept, or run secvelope mcp protect ${match[1]}`);
  }
  return warnings;
}

module.exports = { configuredServers, toolGlob, optInGuidance, wildcardWarnings };
