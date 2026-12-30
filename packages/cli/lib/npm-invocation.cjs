// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Runs npm through node and npm's own CLI script, so Windows (where npm is npm.cmd) needs no shell.
const fs = require('node:fs');
const path = require('node:path');
function npmCli() {
  const candidates = [process.env.npm_execpath,
    path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(path.dirname(process.execPath), '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(path.dirname(process.execPath), '..', '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js')];
  for (const candidate of candidates) if (candidate && /npm-cli\.js$/.test(candidate) && fs.existsSync(candidate)) return candidate;
  return null;
}
function npmInvocation(args) {
  // Unix callers intentionally select their npm executable through PATH.
  if (process.platform !== 'win32') return { file: 'npm', args };
  const cli = npmCli();
  return cli ? { file: process.execPath, args: [cli, ...args] } : { file: 'npm', args };
}
module.exports = { npmInvocation };
