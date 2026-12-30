// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A stand-in for the claude CLI's `mcp add-json -s user|local` and `mcp remove -s user|local`, put first
// on PATH by the mcp tests. It edits $HOME/.claude.json (a fixture home): user scope at the top, local
// scope under projects[<cwd>]. It appends each argv to $FAKE_CLAUDE_LOG.
const fs = require('node:fs');
const path = require('node:path');
const argv = process.argv.slice(2);
fs.appendFileSync(process.env.FAKE_CLAUDE_LOG, `${JSON.stringify(argv)}\n`);
const file = path.join(process.env.HOME, '.claude.json');
const config = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
const [group, verb, flag, scope, name, json] = argv;
if (group !== 'mcp' || flag !== '-s' || !['user', 'local'].includes(scope)) { process.stderr.write('unsupported\n'); process.exit(1); }
const projects = new Map(Object.entries(config.projects || {}));
const project = projects.get(process.cwd()) || {};
const servers = new Map(Object.entries((scope === 'local' ? project.mcpServers : config.mcpServers) || {}));
if (verb === 'remove') {
  if (!servers.has(name)) { process.stderr.write(`No ${scope}-scoped MCP server found with name: ${name}\n`); process.exit(1); }
  servers.delete(name);
} else if (verb === 'add-json') {
  if (servers.has(name)) { process.stderr.write(`MCP server ${name} already exists in ${scope} config\n`); process.exit(1); }
  servers.set(name, JSON.parse(json));
} else { process.stderr.write('unsupported\n'); process.exit(1); }
if (scope === 'local') projects.set(process.cwd(), { ...project, mcpServers: Object.fromEntries(servers) });
const next = scope === 'local' ? { ...config, projects: Object.fromEntries(projects) } : { ...config, mcpServers: Object.fromEntries(servers) };
fs.writeFileSync(file, JSON.stringify(next, null, 2));
