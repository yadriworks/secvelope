// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const path = require('node:path');
const { spawnSync } = require('node:child_process');

// npm uses cmd.exe on Windows. Run both steps without shell operators.
// Windows and macOS CI run disk, process latency and hook stress suites without other
// test workers contending for the same cores. Preserve every test, budget
// and exit status. A failure in either group still runs the other group.
// The agent-state path checks spawn bounded child processes on macOS.
// The receipt suite includes the one-second dead-owner recovery check.
// The segment test still races four independent writers against the production
// lock timeout. Run it away from unrelated package installs and disk stress.
function suiteGroups(args, platform = process.platform) {
  if (!['win32', 'darwin'].includes(platform) || args.at(0) !== '--test' || args.slice(1).some(arg => !arg.endsWith('.test.js'))) return [args];
  const timed = new Set(platform === 'darwin' ? ['test/cli/stop-tally.test.js', 'test/gate/agent-state-paths.test.js'] :
    ['test/ai/cost.test.js', 'test/claude-gate.test.js', 'test/cli/stop-tally.test.js', 'test/gate/subtree-bound.test.js', 'test/receipts.test.js', 'test/receipts/segments.test.js']);
  const files = args.slice(1);
  const isolated = files.filter(file => timed.has(file));
  if (!isolated.length) return [args];
  const other = files.filter(file => !timed.has(file));
  return [...(other.length ? [['--test', ...other]] : []), ['--test', '--test-concurrency=1', ...isolated]];
}
function runSuite(args, launch = spawnSync) {
  const run = argv => {
    const result = launch(process.execPath, argv, { stdio: 'inherit' });
    if (result.error) console.error(result.error.message);
    return result.status ?? 1;
  };
  let status = 0;
  for (const group of suiteGroups(args)) status = run(group) || status;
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
module.exports = { runSuite, suiteGroups };
