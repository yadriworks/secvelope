// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const path = require('node:path');
const { spawnSync } = require('node:child_process');

// npm uses cmd.exe on Windows. Run both steps without shell operators.
function runSuite(args, launch = spawnSync) {
  const run = argv => {
    const result = launch(process.execPath, argv, { stdio: 'inherit' });
    if (result.error) console.error(result.error.message);
    return result.status ?? 1;
  };
  const status = run(args);
  const leak = run([path.join(__dirname, 'check-no-leak.js')]);
  return leak || status;
}
if (require.main === module) {
  // GitHub's Windows runner can supply the same temp root under an 8.3 alias.
  // Give every test worker, its subprocesses and the leak check the long name.
  if (process.platform === 'win32') {
    const temp = require('node:fs').realpathSync.native(require('node:os').tmpdir());
    process.env.TEMP = temp;
    process.env.TMP = temp;
  }
  process.exitCode = runSuite(['--test', ...process.argv.slice(2)]);
}
module.exports = { runSuite };
