// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The generic tool-call shape `secvelope check` reads, and its map onto the tool names the gate
// evaluates. The gate understands Claude Code's tool names; every generic kind maps onto one of them
// so the same policy, the same rules and the same receipts apply to any agent. An unknown kind, an
// unknown field or a value of the wrong type is refused here, before the gate sees it (fail closed).
const path = require('node:path');

// kind -> gate tool name. mcp maps to mcp__<server>__<name>, the name the gate and the policy's
// toolActions lists use for MCP tools.
const TOOL_MAP = Object.freeze({
  shell: 'Bash', read: 'Read', write: 'Write', edit: 'Edit', search: 'Grep', list: 'Glob', fetch: 'WebFetch', mcp: 'mcp__<server>__<name>',
});
const KINDS = Object.freeze(Object.keys(TOOL_MAP));
// The fields each kind accepts; `tool` is always required. Anything else is refused.
const FIELDS = new Map([
  ['shell', { required: ['command'], optional: ['cwd'] }],
  ['read', { required: ['path'], optional: [] }],
  ['write', { required: ['path'], optional: ['content'] }],
  ['edit', { required: ['path'], optional: ['old', 'new'] }],
  ['search', { required: ['pattern'], optional: ['path'] }],
  ['list', { required: ['path'], optional: [] }],
  ['fetch', { required: ['url'], optional: ['method', 'body', 'headers'] }],
  ['mcp', { required: ['server', 'name'], optional: ['arguments'] }],
]);
const MCP_PART = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const FETCH_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

function failure(code) { const error = new Error(code); error.code = code; return error; }
function isObject(value) { return Boolean(value) && typeof value === 'object' && !Array.isArray(value); }
// The kind as shown in a sentence: a known kind, or a bounded, printable echo of an unknown one.
function shownKind(value) { return typeof value === 'string' && /^[A-Za-z][A-Za-z0-9_.-]{0,31}$/.test(value) ? value : ''; }

// Validates one generic call. Returns { kind, fields } or throws SECVELOPE_CHECK_INPUT_INVALID,
// SECVELOPE_CHECK_TOOL_UNKNOWN or SECVELOPE_CHECK_INPUT_UNSUPPORTED.
function readCall(value) {
  if (!isObject(value)) throw failure('SECVELOPE_CHECK_INPUT_INVALID');
  const entries = new Map(Object.entries(value));
  const kind = entries.get('tool');
  if (typeof kind !== 'string' || !kind) throw failure('SECVELOPE_CHECK_INPUT_INVALID');
  // Accept Claude Code / MCP qualified tool names (mcp__<server>__<name>) as an alias for the
  // documented { tool: "mcp", server, name, arguments } shape. Ambiguous forms fail closed.
  if (kind.startsWith('mcp__')) {
    const parts = kind.slice(5).split('__');
    if (parts.length !== 2) throw failure('SECVELOPE_CHECK_INPUT_INVALID');
    const [server, name] = parts;
    if (!MCP_PART.test(server) || !MCP_PART.test(name)) throw failure('SECVELOPE_CHECK_INPUT_INVALID');
    for (const key of entries.keys()) if (key !== 'tool' && key !== 'arguments') throw failure('SECVELOPE_CHECK_INPUT_INVALID');
    if (entries.has('arguments') && !isObject(entries.get('arguments'))) throw failure('SECVELOPE_CHECK_INPUT_INVALID');
    const fields = { tool: 'mcp', server, name };
    if (entries.has('arguments')) fields.arguments = entries.get('arguments');
    return { kind: 'mcp', fields };
  }
  if (!FIELDS.has(kind)) throw Object.assign(failure('SECVELOPE_CHECK_TOOL_UNKNOWN'), { kind: shownKind(kind) });
  const spec = FIELDS.get(kind);
  for (const key of entries.keys()) if (key !== 'tool' && !spec.required.includes(key) && !spec.optional.includes(key)) throw failure('SECVELOPE_CHECK_INPUT_INVALID');
  for (const key of spec.required) if (typeof entries.get(key) !== 'string' || !entries.get(key)) throw failure('SECVELOPE_CHECK_INPUT_INVALID');
  for (const key of spec.optional) {
    if (!entries.has(key)) continue;
    const field = entries.get(key);
    if (key === 'arguments' || key === 'headers' ? !isObject(field) : typeof field !== 'string') throw failure('SECVELOPE_CHECK_INPUT_INVALID');
  }
  if (kind === 'mcp' && (!MCP_PART.test(entries.get('server')) || !MCP_PART.test(entries.get('name')) || entries.get('server').includes('__') || entries.get('name').includes('__'))) {
    throw failure('SECVELOPE_CHECK_INPUT_INVALID');
  }
  // The gate checks a fetch as a read of the URL. A method that sends data is not one it can check.
  if (kind === 'fetch' && entries.has('method') && !FETCH_METHODS.has(entries.get('method').toUpperCase())) throw failure('SECVELOPE_CHECK_INPUT_UNSUPPORTED');
  return { kind, fields: Object.fromEntries(entries) };
}

// Maps a validated call onto the gate's { toolName, toolInput }. Relative paths are anchored at the
// project root, the directory the policy's patterns are written for. Paths are never normalized
// lexically: the gate resolves each component physically, so 'link/..' is checked where the OS opens it.
function toGateTool({ kind, fields }, root, baseDir = root) {
  const anchor = baseDir || root;
  const file = value => (path.isAbsolute(value) ? value : `${anchor}${anchor.endsWith(path.sep) || anchor.endsWith('/') ? '' : '/'}${value}`);
  switch (kind) {
    case 'shell': return { toolName: 'Bash', toolInput: { command: fields.command } };
    case 'read': return { toolName: 'Read', toolInput: { file_path: file(fields.path) } };
    case 'write': return { toolName: 'Write', toolInput: { file_path: file(fields.path), content: typeof fields.content === 'string' ? fields.content : '' } };
    case 'edit': return { toolName: 'Edit', toolInput: { file_path: file(fields.path), old_string: typeof fields.old === 'string' ? fields.old : '', new_string: typeof fields.new === 'string' ? fields.new : '' } };
    case 'search': return { toolName: 'Grep', toolInput: { pattern: fields.pattern, ...(typeof fields.path === 'string' ? { path: file(fields.path) } : {}) } };
    case 'list': return { toolName: 'Glob', toolInput: { pattern: '*', path: file(fields.path) } };
    case 'fetch': return { toolName: 'WebFetch', toolInput: { url: fields.url, prompt: '', ...(typeof fields.method === 'string' && fields.method.toUpperCase() !== 'GET' ? { method: fields.method.toUpperCase() } : {}), ...(typeof fields.body === 'string' ? { body: fields.body } : {}) } };
    case 'mcp': return { toolName: `mcp__${fields.server}__${fields.name}`, toolInput: isObject(fields.arguments) ? fields.arguments : {} };
    default: throw failure('SECVELOPE_CHECK_TOOL_UNKNOWN');
  }
}

module.exports = { TOOL_MAP, KINDS, FIELDS, readCall, toGateTool, shownKind };
