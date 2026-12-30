// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { execFileSync } = require('node:child_process');
const path = require('node:path');

// npm.cmd cannot be executed directly by execFileSync. Keep user-supplied
// paths as separate arguments and avoid cmd.exe expansion.
function runNpm(args, options) {
  if (process.platform !== 'win32') return execFileSync('npm', args, options);
  const cli = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');
  return execFileSync(process.execPath, [cli, ...args], options);
}
module.exports = { runNpm };
