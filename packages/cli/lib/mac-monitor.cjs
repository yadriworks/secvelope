// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { spawn } = require('node:child_process');
const readline = require('node:readline');
const { once } = require('node:events');

function parse(row, marker, root, canary) {
  if (
    !row ||
    typeof row !== 'object' ||
    row.processID !== 0 ||
    row.processImagePath !== '/kernel' ||
    row.senderImagePath !== '/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox' ||
    typeof row.eventMessage !== 'string'
  )
    return null;
  const [msg, tag, ...rest] = row.eventMessage.split('\n');
  if (tag !== marker || rest.length) return null;
  const hit = /^Sandbox: .+?\(\d+\) deny\(\d+\) ([a-z0-9-]+)(?: (.*))?$/.exec(msg);
  if (!hit) return null;
  const [, code, resource = ''] = hit;
  if (resource === canary && code === 'file-read-data') return { canary: true };
  // Keep labels bounded. A unified log message can include user-controlled filenames.
  let target = 'operating system';
  if (code.startsWith('network-')) target = 'network';
  if (code.startsWith('file-')) {
    target = 'outside project';
    if (resource === root || resource.startsWith(root + '/')) {
      target = 'project';
      const suffix = resource.slice(root.length + 1);
      if (/^\.secvelope(?:\/|$)/.test(suffix)) target = 'private policy state';
      if (/(^|\/)\.env(?:\.|$)/.test(suffix)) target = 'protected .env';
    }
  }
  return { code: code.slice(0, 56), target };
}

// macOS can coalesce duplicate reports. Only count distinct reports we observed.
// The workload's stderr, Claude's explanation and hook replies never enter this path.
async function monitor({ marker, root, canary, record, fail }) {
  if (!/^sv-[a-f0-9]{32}$/.test(marker)) throw Error('Invalid monitor binding');
  const log = spawn(
    '/usr/bin/log',
    [
      'stream',
      '--style',
      'ndjson',
      '--level',
      'info',
      '--predicate',
      'processID == 0 AND eventMessage CONTAINS "' + marker + '"'
    ],
    { stdio: ['ignore', 'pipe', 'ignore'], env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' } }
  );
  let closing = false,
    seen = false,
    count = 0,
    overflow = 0;
  const died = () => {
    if (!closing) fail('macOS denial monitor stopped');
  };
  log.on('error', died);
  log.on('exit', died);
  const input = readline.createInterface({ input: log.stdout });
  input.on('close', died);
  input.on('error', died);
  input.on('line', (line) => {
    if (line.length > 32768 || !line.startsWith('{')) return;
    let row;
    try {
      row = JSON.parse(line);
    } catch {
      return;
    }
    const event = parse(row, marker, root, canary);
    if (!event) return;
    if (event.canary) {
      seen = true;
      return;
    }
    if (!seen) return;
    if (++count > 4096) {
      if (++overflow === 1) fail('macOS denial monitor overflow');
      return;
    }
    try {
      record('kernel.macos.blocked', { decision: 'deny', ...event });
    } catch {
      fail('Cannot record kernel event');
    }
  });
  await once(log, 'spawn');
  return {
    ready: () => seen,
    count: () => count,
    close: () => {
      closing = true;
      input.close();
      log.kill();
    }
  };
}
module.exports = { parse, monitor };
