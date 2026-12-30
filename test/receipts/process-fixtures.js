// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { root } = require('./fixtures');

function runtimeCopy(t) {
  const folder = root(t, 'receipt-process-');
  const destination = path.join(folder, 'node_modules/@yadriworks/secvelope-core');
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.cpSync(path.resolve(__dirname, '../../packages/core'), destination, { recursive: true });
  return { folder, destination };
}
function replaceOnce(destination, file, before, after) {
  const target = path.join(destination, file), source = fs.readFileSync(target, 'utf8');
  if (source.split(before).length !== 2) throw Error('private-fixture-seam-changed');
  fs.writeFileSync(target, source.replace(before, after));
}
function child(t, cwd, source, args = [], timeoutMs = 15000) {
  const processChild = spawn(process.execPath, ['-e', source, ...args], { cwd, env: process.env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '', exited = false;
  processChild.stdout.on('data', data => { stdout += data; });
  processChild.stderr.on('data', data => { stderr += data; });
  const timer = setTimeout(() => { processChild.kill('SIGKILL'); }, timeoutMs);
  const done = new Promise((resolve, reject) => {
    processChild.once('error', reject);
    processChild.once('exit', (code, signal) => { exited = true; clearTimeout(timer); resolve({ code, signal, stdout, stderr }); });
  });
  t.after(async () => { if (!exited) processChild.kill('SIGKILL'); await done; });
  return { process: processChild, done };
}
async function until(predicate, timeoutMs = 12000) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw Error('private-fixture-timeout');
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}
module.exports = { runtimeCopy, replaceOnce, child, until };
