// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const { execFile } = require('node:child_process');
const { startEgressProxy } = require('./kernel-egress-proxy.cjs');

const PROVIDERS = Object.freeze([
  'api.anthropic.com',
  'claude.ai',
  'platform.claude.com',
  'console.anthropic.com',
  'api.claude.ai'
]);
async function listen(server, fail) {
  server.maxConnections = 40;
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  server.on('error', fail);
  return server.address().port;
}
async function proxyBridge(record, fail) {
  const proxy = await startEgressProxy({ allow: [...PROVIDERS] });
  const sockets = new Set();
  proxy.on('denial', () =>
    record('proxy.blocked', { decision: 'deny', target: 'HTTPS', code: 'HOST_POLICY' })
  );
  proxy.on('error', () => fail('HTTPS proxy failure'));
  const server = net.createServer((client) => {
    const remote = net.createConnection({ path: proxy.socketPath });
    const close = () => {
      client.destroy();
      remote.destroy();
      sockets.delete(client);
    };
    sockets.add(client);
    for (const s of [client, remote]) {
      s.on('error', close);
      s.on('close', close);
    }
    client.pipe(remote).pipe(client);
  });
  try {
    const port = await listen(server, () => fail('HTTPS bridge failure'));
    return {
      port,
      url: 'http://secvelope:' + proxy.token + '@127.0.0.1:' + port,
      async close() {
        server.close();
        for (const s of sockets) s.destroy();
        await proxy.close();
      }
    };
  } catch (error) {
    await proxy.close();
    throw error;
  }
}
function shellQuote(input) {
  return "'" + input.replace(/'/g, "'\\''") + "'";
}
function gate(root, cli, payload) {
  const switches = new Map([
    ['PreToolUse', []],
    ['SessionStart', ['--event', 'session-start']],
    ['Stop', ['--event', 'stop']]
  ]);
  const extra = switches.get(payload.hook_event_name);
  if (!extra || payload.cwd !== root) throw Error('Invalid event');
  return new Promise((resolve) => {
    const proc = execFile(
      process.execPath,
      [cli, 'gate', '--agent', 'claude', '--project', root, ...extra],
      {
        cwd: root,
        timeout: 8000,
        maxBuffer: 1024 * 1024,
        env: {
          HOME: process.env.HOME,
          PATH: '/usr/bin:/bin',
          TMPDIR: process.env.TMPDIR,
          LANG: 'en_US.UTF-8',
          NODE_COMPILE_CACHE: process.env.NODE_COMPILE_CACHE
        }
      },
      (error, out, err) => {
        const code = error ? error.code : 0;
        resolve(
          code === 0 || code === 2
            ? { code, out, err }
            : { code: 2, out: '', err: 'Secvelope gate error. Refusing.\n' }
        );
      }
    );
    proc.stdin.on('error', () => {});
    proc.stdin.end(JSON.stringify(payload));
  });
}
function translateWorkspace(root, payload, base = '/workspace') {
  if (payload.cwd !== base) throw Error('Invalid guest working directory');
  payload.cwd = root;
  function translated(value) {
    if (typeof value !== 'string' || !path.posix.isAbsolute(value)) return value;
    if (path.posix.normalize(value) !== value || !(value === base || value.startsWith(base + '/')))
      throw Error('Path outside guest workspace');
    return root + value.slice(base.length);
  }
  const input = payload.tool_input;
  if (input && typeof input === 'object') {
    if (Object.hasOwn(input, 'file_path')) input.file_path = translated(input.file_path);
    if (Object.hasOwn(input, 'path')) input.path = translated(input.path);
    if (Object.hasOwn(input, 'notebook_path')) input.notebook_path = translated(input.notebook_path);
  }
}
async function hookBridge({ root, dir, cli, fail, check, linux, workspace, record }) {
  const token = crypto.randomBytes(32).toString('hex');
  const hook = path.join(__dirname, 'agent-hook.cjs');
  const settings = path.join(dir, 'settings.json');
  const config = path.join(dir, 'bridge.json');
  const server = http.createServer({ requestTimeout: 10000, headersTimeout: 5000 }, async (req, res) => {
    const reject = () => {
      res.writeHead(403);
      res.end();
    };
    if (
      req.headers.authorization !== 'Bearer ' + token ||
      req.method !== 'POST' ||
      (req.url !== '/gate' && !(linux && req.url === '/ready'))
    )
      return reject();
    try {
      let size = 0;
      const bytes = [];
      for await (const chunk of req) {
        if ((size += chunk.length) > 1024 * 1024) return reject();
        bytes.push(chunk);
      }
      const payload = JSON.parse(Buffer.concat(bytes));
      if (!(await check())) return reject();
      if (linux && req.url === '/ready') {
        await linux.ready();
        res.writeHead(204);
        return res.end();
      }
      if (linux) translateWorkspace(root, payload);
      if (workspace) translateWorkspace(root, payload, workspace.view);
      const post = workspace && payload.hook_event_name === 'PostToolUse';
      const failed = workspace && payload.hook_event_name === 'PostToolUseFailure';
      const result = post || failed ? { code: 0, out: '', err: '' } : await gate(root, cli, payload);
      if (!(await check())) return reject();
      if (workspace && result.code === 0) {
        if (failed) {
          result.out = workspace.failed(payload);
        } else if (post) {
          try {
            workspace.complete(payload);
            record('kernel.macos.edit', { code: 'SAVED' });
          } catch {
            record('kernel.macos.edit', { code: 'REJECTED' });
            fail('Could not verify the edit. Check the original project file before continuing.');
            return reject();
          }
        } else if (payload.hook_event_name === 'PreToolUse') {
          workspace.prepare(payload);
        } else if (payload.hook_event_name === 'SessionStart') {
          const output = JSON.parse(result.out);
          output.systemMessage = output.systemMessage.replace('not kernel-confined · hooks are bypassable',
            'macOS kernel sandbox active · existing-file edits only');
          output.hookSpecificOutput.additionalContext += ' Work in the private project copy. Only Edit and Write to existing text files sync back. Shell changes are discarded. After a denial, continue independent work. If blocked work is essential, ask the user to review the active policy in their own terminal. Never change it yourself.';
          result.out = JSON.stringify(output) + '\n';
        }
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(result));
    } catch {
      return reject();
    }
  });
  let port;
  if (linux) {
    server.maxConnections = 40;
    server.listen(path.join(dir, 'gate.sock'));
    await once(server, 'listening');
    server.on('error', () => fail('Hook bridge failure'));
  } else port = await listen(server, () => fail('Hook bridge failure'));
  try {
    const command =
      (linux
        ? ['/usr/local/bin/node', '/opt/secvelope/hook.cjs', '/opt/secvelope/bridge.json']
        : [process.execPath, hook, config]
      )
        .map(shellQuote)
        .join(' ') + ' || exit 2';
    const hooks = Object.fromEntries(
      ['SessionStart', 'PreToolUse', 'Stop'].map((name) => [
        name,
        [{ hooks: [{ type: 'command', command, timeout: 12 }] }]
      ])
    );
    if (workspace) {
      const handler = { type: 'command', command, timeout: 12 };
      hooks.PostToolUse = [{ matcher: '^(Edit|Write)$', hooks: [handler] }];
      hooks.PostToolUseFailure = [{ matcher: '^(Read|Edit|Write)$', hooks: [handler] }];
    }
    fs.writeFileSync(
      config,
      JSON.stringify(linux ? { socketPath: '/opt/secvelope/gate.sock', token } : { port, token }),
      { mode: 0o600, flag: 'wx' }
    );
    fs.writeFileSync(settings, JSON.stringify({ hooks }), { mode: 0o600, flag: 'wx' });
    return {
      port,
      hook,
      config,
      settings,
      close() {
        server.close();
        server.closeAllConnections();
      }
    };
  } catch (error) {
    server.close();
    throw error;
  }
}
module.exports = { hookBridge, proxyBridge, PROVIDERS, translateWorkspace };
