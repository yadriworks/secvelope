// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A small stdio MCP server for the proxy tests: one JSON-RPC message per line. It answers initialize,
// lists four tools over two pages, echoes tools/call (with the exact line it received), asks its client
// for roots/list in the middle of the `ask` tool, sends notifications/tools/list_changed for `change`,
// exits with code 3 for `crash`, and writes noise to stderr. Every tools/call it receives is logged on
// stderr as `fake-server received tools/call <name>`, so a test can tell a call never reached it.
const PAGES = new Map([
  [undefined, { tools: [{ name: 'echo', inputSchema: { type: 'object' } }, { name: 'secret', inputSchema: { type: 'object' } }], nextCursor: 'page-2' }],
  ['page-2', { tools: [{ name: 'ask', inputSchema: { type: 'object' } }, { name: 'delete_all', inputSchema: { type: 'object' } }] }],
]);
let buffered = '';
const waiting = new Map();
let asked = 0;
function send(value) { process.stdout.write(`${JSON.stringify(value)}\n`); }
function result(id, value) { send({ jsonrpc: '2.0', id, result: value }); }
function text(id, value) { result(id, { content: [{ type: 'text', text: value }] }); }
process.stderr.write('fake-server: starting (this line is noise on stderr)\n');
function handle(line) {
  if (!line.trim()) return;
  const message = JSON.parse(line);
  if (message.method === undefined && waiting.has(message.id)) { const then = waiting.get(message.id); waiting.delete(message.id); then(message); return; }
  if (message.method === 'initialize') return result(message.id, { protocolVersion: '2025-06-18', capabilities: { tools: { listChanged: true } }, serverInfo: { name: 'fake', version: '1.0.0' } });
  if (message.method === 'notifications/initialized') return;
  if (message.method === 'ping') return result(message.id, {});
  if (message.method === 'tools/list') {
    const page = PAGES.get(message.params && message.params.cursor);
    if (!page) return send({ jsonrpc: '2.0', id: message.id, error: { code: -32602, message: 'unknown cursor' } });
    return result(message.id, page);
  }
  if (message.method === 'tools/call') {
    const name = message.params.name;
    process.stderr.write(`fake-server received tools/call ${name}\n`);
    if (name === 'echo' || name === 'secret' || name === 'delete_all') return text(message.id, JSON.stringify({ name, arguments: message.params.arguments, raw: line }));
    if (name === 'ask') {
      asked += 1;
      const requestId = `server-${asked}`;
      waiting.set(requestId, answer => text(message.id, JSON.stringify({ roots: answer.result && answer.result.roots })));
      return send({ jsonrpc: '2.0', id: requestId, method: 'roots/list' });
    }
    if (name === 'change') { send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' }); return text(message.id, 'changed'); }
    if (name === 'crash') { text(message.id, 'crashing'); process.stdout.write('', () => process.exit(3)); return; }
    return send({ jsonrpc: '2.0', id: message.id, error: { code: -32602, message: `unknown tool ${name}` } });
  }
  if (message.id !== undefined) send({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'method not found' } });
}
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => {
  buffered += chunk;
  let newline;
  while ((newline = buffered.indexOf('\n')) !== -1) { const line = buffered.slice(0, newline); buffered = buffered.slice(newline + 1); handle(line); }
});
process.stdin.on('end', () => { process.stderr.write('fake-server: input closed\n'); process.exit(0); });
