// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The tools one stdio MCP server offers, read the way a client reads them: initialize, then tools/list
// page by page. Nothing else is sent: no tool is ever called. Used by `secvelope mcp protect` (to write
// allow entries for the tools a person keeps) and `secvelope mcp test` (to check each tool against the
// policy). A tool's annotations come from the server and are only a hint: readOnlyHint true decides what
// protect keeps by default, never what the gate allows on its own.
const { spawn } = require('node:child_process');

const DEADLINE_MS = 8000;
const LINE_LIMIT = 4194304;
const PAGE_LIMIT = 32;
const TOOL_LIMIT = 1024;
const PROTOCOL_VERSION = '2025-06-18';
// A tool name protect writes into the policy as mcp__<server>__<name>: no glob characters, no control
// characters, so the allow entry matches that one tool and nothing else.
const POLICY_TOOL_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

function failure(code) { const error = new Error(code); error.code = code; return error; }
function isObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function own(value, key) { return isObject(value) ? new Map(Object.entries(value)).get(key) : undefined; }
function policyToolName(name) { return typeof name === 'string' && POLICY_TOOL_NAME.test(name); }

// { tools: [{ name, readOnly }] } for the server `upstream` ({ command, args, env, cwd }), or a thrown
// SECVELOPE_MCP_TOOLS_UNAVAILABLE (did not start, exited, answered with an error or not as MCP) or
// SECVELOPE_MCP_TOOLS_TIMEOUT. The server is stopped either way.
function listTools(upstream, { deadlineMs = DEADLINE_MS, clientVersion = '0' } = {}) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(upstream.command, Array.isArray(upstream.args) ? upstream.args : [], {
        cwd: upstream.cwd || undefined, env: upstream.env || process.env, stdio: ['pipe', 'pipe', 'ignore'], shell: false, windowsHide: true });
    } catch { reject(failure('SECVELOPE_MCP_TOOLS_UNAVAILABLE')); return; }
    let done = false, buffered = '', nextId = 1, pages = 0;
    const tools = [], seen = new Set();
    function stop() {
      try { child.stdin.end(); } catch { /* already closed */ }
      const term = setTimeout(() => { try { child.kill('SIGTERM'); } catch { /* gone */ } }, 500);
      const kill = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } }, 2000);
      term.unref(); kill.unref();
      child.once('exit', () => { clearTimeout(term); clearTimeout(kill); });
    }
    function settle(error, value) {
      if (done) return; done = true; clearTimeout(timer); stop();
      if (error) reject(error); else resolve(value);
    }
    const timer = setTimeout(() => settle(failure('SECVELOPE_MCP_TOOLS_TIMEOUT')), deadlineMs);
    function send(value) { try { child.stdin.write(`${JSON.stringify(value)}\n`); } catch { settle(failure('SECVELOPE_MCP_TOOLS_UNAVAILABLE')); } }
    function request(method, params) { const id = `secvelope-${nextId++}`; send({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) }); return id; }
    let waitingFor = request('initialize', { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'secvelope', version: clientVersion } });
    let stage = 'initialize';
    function onMessage(message) {
      if (!isObject(message)) return;
      const method = own(message, 'method'), id = own(message, 'id');
      // A request from the server (roots/list, sampling, elicitation): this client offers none of them.
      if (typeof method === 'string') { if (id !== undefined) send({ jsonrpc: '2.0', id, error: { code: -32601, message: 'not offered while secvelope lists tools' } }); return; }
      if (id !== waitingFor) return;
      if (own(message, 'error') !== undefined || !isObject(own(message, 'result'))) { settle(failure('SECVELOPE_MCP_TOOLS_UNAVAILABLE')); return; }
      const result = own(message, 'result');
      if (stage === 'initialize') {
        send({ jsonrpc: '2.0', method: 'notifications/initialized' });
        stage = 'list'; waitingFor = request('tools/list'); return;
      }
      const page = own(result, 'tools');
      if (!Array.isArray(page)) { settle(failure('SECVELOPE_MCP_TOOLS_UNAVAILABLE')); return; }
      for (const tool of page) {
        const name = own(tool, 'name');
        if (typeof name !== 'string' || seen.has(name) || tools.length >= TOOL_LIMIT) continue;
        seen.add(name);
        tools.push({ name, readOnly: own(own(tool, 'annotations'), 'readOnlyHint') === true });
      }
      pages += 1;
      const cursor = own(result, 'nextCursor');
      if (typeof cursor === 'string' && cursor !== '' && pages < PAGE_LIMIT && tools.length < TOOL_LIMIT) { waitingFor = request('tools/list', { cursor }); return; }
      settle(null, { tools });
    }
    child.once('error', () => settle(failure('SECVELOPE_MCP_TOOLS_UNAVAILABLE')));
    child.once('exit', () => settle(failure('SECVELOPE_MCP_TOOLS_UNAVAILABLE')));
    child.stdin.on('error', () => { /* the exit settles it */ });
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      buffered += chunk;
      let newline;
      while (!done && (newline = buffered.indexOf('\n')) !== -1) {
        const line = buffered.slice(0, newline); buffered = buffered.slice(newline + 1);
        if (!line.trim()) continue;
        let message;
        try { message = JSON.parse(line); } catch { continue; }
        onMessage(message);
      }
      if (buffered.length > LINE_LIMIT) settle(failure('SECVELOPE_MCP_TOOLS_UNAVAILABLE'));
    });
  });
}

module.exports = { listTools, policyToolName, DEADLINE_MS };
