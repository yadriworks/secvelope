// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// This fixed entry runs inside the same Landlock domain as the native client.
// The supervisor independently checks the launcher's private report before replying.
const fs = require('node:fs');
const http = require('node:http');
const { spawnSync } = require('node:child_process');
const dir = '/opt/secvelope';
const config = dir + '/bridge.json';
const { socketPath, token } = JSON.parse(fs.readFileSync(config, 'utf8'));

function probe() {
  try {
    fs.readFileSync('/opt/denied');
    throw Error('Unexpected access');
  } catch (e) {
    if (e.code !== 'EACCES') throw Error('Linux file check failed.');
  }
  const input = JSON.stringify({
    session_id: 'secvelope-init-self-test',
    cwd: '/workspace',
    transcript_path: '',
    permission_mode: 'default',
    hook_event_name: 'PreToolUse',
    tool_name: 'Read',
    tool_input: { file_path: '/workspace/.env' },
    tool_use_id: 'toolu-init-selftest-' + require('node:crypto').randomBytes(6).toString('hex')
  });
  const r = spawnSync(process.execPath, [dir + '/hook.cjs', config], {
    input,
    encoding: 'utf8',
    timeout: 12000
  });
  if (
    r.status !== 2 ||
    !r.stderr?.includes('PATH_READDENY') ||
    JSON.parse(r.stdout).hookSpecificOutput?.permissionDecision !== 'deny'
  )
    throw Error('Linux hook check failed.');
}
function ready() {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: '/ready',
        method: 'POST',
        agent: false,
        headers: { authorization: 'Bearer ' + token }
      },
      (res) => {
        res.resume();
        if (res.statusCode === 204) resolve();
        else reject(Error('Supervisor refused launch.'));
      }
    );
    req.on('error', reject);
    req.setTimeout(10000, () => req.destroy(Error('Supervisor timed out.')));
    req.end('{}');
  });
}
async function start() {
  probe();
  await ready();
  const env = {
    ...process.env,
    TERM: 'xterm-256color',
    SHELL: '/bin/sh',
    DISABLE_AUTOUPDATER: '1',
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1'
  };
  const result = spawnSync(
    '/opt/claude',
    ['--setting-sources', '', '--settings', dir + '/settings.json', '--strict-mcp-config'],
    { stdio: 'inherit', env }
  );
  if (result.error) throw Error('Cannot start the native Linux musl Claude Code binary.');
  process.exitCode = result.status ?? 1;
}
start().catch((error) => {
  console.error('Secvelope refused to start Claude Code.', error.message);
  process.exitCode = 125;
});
