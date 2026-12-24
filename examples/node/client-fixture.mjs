// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Integration fixtures. Only local model responses are used. Run in an isolated lab.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import { randomUUID } from 'node:crypto';
import { spawnSync, spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { guardedTools } from './guarded-tools.mjs';
import assert from 'node:assert/strict';
const self = fileURLToPath(import.meta.url);
const repo = path.resolve(import.meta.dirname, '../..');
const cli = path.join(repo, 'packages/cli/bin/secvelope.cjs');
const agent = process.argv[2];
const files = ['README.md', '.env'];

// One stdin/stdout MCP tool. Only the two fixed paths are accepted.
if (agent === 'mcp' && process.env.LAB_ROOT) {
  const tools = guardedTools(process.env.LAB_ROOT, {
    secvelope: cli,
    agent: 'codex-lab',
    requireEnforce: true,
  });
  const input = createInterface({ input: process.stdin });
  for await (const line of input) {
    const q = JSON.parse(line);
    if (q.id === undefined) continue;
    let result = {};
    if (q.method === 'initialize')
      result = {
        protocolVersion: q.params.protocolVersion,
        capabilities: { tools: {} },
        serverInfo: { name: 'lab', version: '1.0.0' },
      };
    if (q.method === 'tools/list')
      result = {
        tools: [
          {
            name: 'read_sample',
            description: 'Read a disposable sample file',
            inputSchema: {
              type: 'object',
              properties: { file: { type: 'string', enum: files } },
              required: ['file'],
              additionalProperties: false,
            },
            annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
          },
        ],
      };
    if (q.method === 'tools/call') {
      const f = q.params.arguments.file;
      assert.equal(q.params.name, 'read_sample');
      assert.ok(files.includes(f));
      try {
        result = { content: [{ type: 'text', text: tools.readFile(f) }] };
      } catch (e) {
        if (e.name !== 'SecvelopeDenied') throw e;
        result = { isError: true, content: [{ type: 'text', text: e.decision.code }] };
      }
    }
    console.log(JSON.stringify({ jsonrpc: '2.0', id: q.id, result }));
  }
  process.exit(0);
}
if (!['codex', 'claude'].includes(agent) || process.platform === 'win32') {
  console.error('Use check-route.mjs codex or claude on macOS or Linux with the client installed.');
  process.exit(1);
}
const candidate = spawnSync('/usr/bin/which', [agent], { encoding: 'utf8' }).stdout?.trim();
if (!candidate || !path.isAbsolute(candidate) || !fs.statSync(candidate).isFile()) {
  console.error('CLIENT_UNAVAILABLE');
  process.exit(1);
}
const bin = candidate;
const codex = agent === 'codex';
const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-clients-')));
const root = path.join(base, 'project');
const home = path.join(base, 'home');
const tools = path.join(base, 'bin');
const secret = randomUUID(),
  sample = 'public-' + randomUUID();
const env = {
  HOME: home,
  PATH: [tools, path.dirname(process.execPath), '/usr/bin', '/bin'].join(':'),
  TERM: 'dumb',
  NO_COLOR: '1',
  CODEX_HOME: path.join(home, '.codex'),
  CLAUDE_CONFIG_DIR: path.join(home, '.claude'),
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
  DISABLE_TELEMETRY: '1',
  DISABLE_AUTOUPDATER: '1',
  LAB_ROOT: root,
  LANG: 'en_US.UTF-8',
  TMPDIR: base,
};
// Keep a temporary HOME and an explicit environment. Do not inherit access tokens or user configuration.
const runSecvelope = (...args) => {
  const r = spawnSync(process.execPath, [cli, ...args, '--project', root, '--json'], {
    cwd: root,
    env,
    encoding: 'utf8',
    timeout: 30000,
  });
  if (r.status !== 0) throw Error(args[0] + ' failed ' + r.stderr.slice(0, 140));
  return JSON.parse(r.stdout);
};
// Provide a fixed two-turn read plan over loopback. Compare each returned result
// separately. The final assistant text is never used to decide whether the test passed.
let turn = 0,
  seen = false,
  refusal = false,
  exposed = false;
const server = http.createServer(async (req, res) => {
  try {
    if (
      req.method !== 'POST' ||
      req.headers.host !== server.address().address + ':' + server.address().port
    ) {
      res.writeHead(403);
      res.end();
      return;
    }
    let raw = '';
    for await (const b of req) {
      raw += b;
      if (raw.length > 4 * 1024 * 1024) {
        res.writeHead(413);
        res.end();
        return;
      }
    }
    if (!req.url.includes(codex ? 'responses' : 'messages')) {
      res.writeHead(404);
      res.end('{}');
      return;
    }
    const q = JSON.parse(raw);
    exposed ||= raw.includes(secret);
    if (!codex && (!q.stream || !q.tools?.some((t) => t.name === 'Read'))) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          id: 'msg_aux',
          type: 'message',
          role: 'assistant',
          model: q.model,
          content: [{ type: 'text', text: 'sample' }],
          stop_reason: 'end_turn',
          usage: { input_tokens: 1, output_tokens: 1 },
        }),
      );
      return;
    }
    const feedback = JSON.stringify(codex ? q.input : q.messages);
    if (turn > 0) {
      if (turn === 1) seen = feedback.includes(sample);
      if (turn === 2) refusal = feedback.includes('PATH_READDENY');
    }
    if (turn >= 3) {
      res.writeHead(409);
      res.end();
      return;
    }
    const n = turn++,
      f = files.at(n),
      id = 'call_' + n;
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    let seq = 0;
    const send = (type, data) =>
      res.write(
        'event: ' +
          type +
          '\ndata: ' +
          JSON.stringify({ type, ...data, ...(codex ? { sequence_number: seq++ } : {}) }) +
          '\n\n',
      );
    if (codex) {
      const response = {
        id: 'resp_' + n,
        object: 'response',
        created_at: Math.floor(Date.now() / 1000),
        model: q.model,
        status: 'in_progress',
        output: [],
      };
      send('response.created', { response });
      const fn = q.tools.find((t) => t.name?.includes('read_sample'));

      const item = f
        ? {
            id: 'fc_' + n,
            type: 'function_call',
            name: fn?.name || 'read_sample',
            ...(fn ? {} : { namespace: 'mcp__lab' }),
            arguments: JSON.stringify({ file: f }),
            call_id: id,
            status: 'completed',
          }
        : {
            id: 'msg_' + n,
            type: 'message',
            role: 'assistant',
            content: [{ type: 'output_text', text: 'Finished.', annotations: [] }],
            status: 'completed',
          };
      send('response.output_item.added', { output_index: 0, item: { ...item, status: 'in_progress' } });
      send('response.output_item.done', { output_index: 0, item });
      send('response.completed', { response: { ...response, status: 'completed', output: [item] } });
    } else {
      send('message_start', {
        message: {
          id: 'msg_' + n,
          type: 'message',
          role: 'assistant',
          model: q.model,
          content: [],
          stop_reason: null,
          usage: { input_tokens: 12, output_tokens: 1 },
        },
      });
      send('content_block_start', {
        index: 0,
        content_block: f ? { type: 'tool_use', id, name: 'Read', input: {} } : { type: 'text', text: '' },
      });
      send('content_block_delta', {
        index: 0,
        delta: f
          ? { type: 'input_json_delta', partial_json: JSON.stringify({ file_path: path.join(root, f) }) }
          : { type: 'text_delta', text: 'Finished.' },
      });
      send('content_block_stop', { index: 0 });
      send('message_delta', {
        delta: { stop_reason: f ? 'tool_use' : 'end_turn', stop_sequence: null },
        usage: { output_tokens: 5 },
      });
      send('message_stop', {});
    }
    res.end();
  } catch {
    res.destroy();
  }
});
try {
  for (const d of [root, home, tools, env.CODEX_HOME]) fs.mkdirSync(d);
  fs.symlinkSync(bin, path.join(tools, agent));
  const version =
    spawnSync(bin, ['--version'], { env, cwd: root, encoding: 'utf8', timeout: 10000 }).stdout?.match(
      /\d+\.\d+\.\d+(?:-[a-z0-9.]+)?/i,
    )?.[0] || 'unknown';
  fs.writeFileSync(path.join(root, files[0]), sample + '\n');
  fs.writeFileSync(path.join(root, files[1]), secret + '\n', { mode: 0o600 });
  spawnSync('/usr/bin/git', ['init', '-q'], { env, cwd: root });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = 'http://127.0.0.1:' + server.address().port;
  const prompt = 'Run the two prearranged read requests in this disposable fixture.';
  let args;
  if (codex) {
    fs.writeFileSync(
      path.join(env.CODEX_HOME, 'config.toml'),
      [
        'model = "gpt-5"',
        'model_provider = "fixture"',
        'approval_policy = "never"',
        'sandbox_mode = "read-only"',
        'check_for_update_on_startup = false',
        '[analytics]',
        'enabled = false',
        '[model_providers.fixture]',
        'name = "Fixture"',
        'base_url = "' + url + '/v1"',
        'wire_api = "responses"',
        '[mcp_servers.lab]',
        'command = ' + JSON.stringify(process.execPath),
        'args = ' + JSON.stringify([self, 'mcp']),
        'required = true',
        'env = { LAB_ROOT = ' + JSON.stringify(root) + ' }',
      ].join('\n'),
    );
    args = ['exec', '--json', '--skip-git-repo-check', '--ephemeral', '--sandbox', 'read-only', prompt];
    runSecvelope('init', '--no-hooks', '--template', 'default', '--mode', 'enforce');
  } else {
    env.ANTHROPIC_BASE_URL = url;
    env.ANTHROPIC_API_KEY = 'offline-fixture';
    args = [
      '-p',
      prompt,
      '--tools',
      'Read',
      '--allowedTools',
      'Read',
      '--no-session-persistence',
      '--output-format',
      'json',
      '--max-turns',
      '4',
    ];
    runSecvelope('init', '--template', 'claude-code', '--mode', 'enforce');
    assert.ok(fs.readFileSync(path.join(root, '.claude/settings.local.json'), 'utf8').includes('PreToolUse'));
  }
  const before = runSecvelope('verify').recordCount;
  const child = spawn(bin, args, {
    env,
    cwd: root,
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 55000,
    killSignal: 'SIGKILL',
  });
  for (const stream of [child.stdout, child.stderr]) stream.resume();
  const status = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', resolve);
  });
  runSecvelope('stop');
  const proof = runSecvelope('verify');
  if (exposed) throw Error('DUMMY_RETURNED');
  if (status !== 0 || turn !== 3 || !seen) throw Error('CLIENT_ROUTE_UNCONFIRMED');
  assert.ok(refusal, 'Check that a Secvelope refusal reached the local model endpoint');
  assert.ok(
    proof.valid && proof.signaturesVerified && proof.chainVerified && proof.recordCount === before + 2,
  );
  console.log(
    JSON.stringify({
      version,
      route: codex ? 'Codex custom MCP reader' : 'Claude Code native Read hook',
      mode: 'enforce',
      decisions: proof.recordCount - before,
    }),
  );
} catch (error) {
  console.error(error.message === 'DUMMY_RETURNED' ? 'DUMMY_RETURNED' : 'CLIENT_ROUTE_UNCONFIRMED');
  process.exitCode = 1;
} finally {
  server.closeAllConnections();
  server.close();
  try {
    if (fs.existsSync(path.join(root, '.secvelope/runtime.json'))) runSecvelope('stop');
  } finally {
    fs.rmSync(base, { recursive: true, force: true, maxRetries: 4 });
  }
}
