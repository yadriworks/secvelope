// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Post-suite leak check. The "test" script runs it as its own step, AFTER the
// whole Node test run has exited, never as one of that run's test files.
// It runs whether the tests passed or failed, so a leak in a failing run is
// still reported, and the script exits with the test run's own code when no
// leak is found.
//
// Why a separate step: `node --test f1 ... fN` runs test files concurrently,
// so a no-leak test file listed last can finish before the other files have
// started, let alone leaked, anything. Wired that way it passed while 11
// `secvelope serve` processes leaked. Run after the whole `node --test` run, this
// check starts only once every test file, and every t.after hook in it, has finished.
//
// The class of bug it guards against: a test that starts `secvelope serve`
// (directly, or through `ensureService` inside `init`, `test` or the gate
// hook) but removes its fixture directory without stopping the service leaves
// a detached serve process polling a `.secvelope` store that no longer exists.
//
// Scope: a leak is a process running a secvelope.cjs bin as `serve` whose
// --project is under this run's temp root, os.tmpdir(), where every test
// fixture in the suite is created. ASSUMPTION: the suite owns TMPDIR. Run
// `npm test` with a TMPDIR no other secvelope user shares (a fresh per-run
// directory is best): a serve process that another suite or tool started under
// the same TMPDIR is reported here as this suite's leak. Projects outside the
// temp root (a person's real, registered projects) are never matched.
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

// A service asked to stop (t.after) may still be exiting when the suite ends:
// poll, and fail only on what is still present once it has had time to settle.
const DEFAULT_SETTLE_MS = 10000;
const POLL_INTERVAL_MS = 500;

function tempRoots() {
  const roots = new Set([path.resolve(os.tmpdir())]);
  try { roots.add(fs.realpathSync.native(os.tmpdir())); } catch (_) { /* the plain form is still checked */ }
  return [...roots];
}
function listProcesses() {
  if (process.platform === 'win32') {
    const command = [
      "$ErrorActionPreference = 'Stop'",
      '[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)',
      `Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" | ForEach-Object { "$($_.ProcessId) $($_.CommandLine)" }`,
    ].join('; ');
    const output = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
      { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 30000, windowsHide: true });
    return output.split(/\r?\n/).filter(Boolean);
  }
  // -A: every process. -ww: never truncate the command column (BSD and procps
  // both accept it). pid=,command=: two columns, no header, on macOS and Linux.
  const output = execFileSync('ps', ['-Aww', '-o', 'pid=,command='], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return output.split('\n').map(line => line.trim()).filter(Boolean);
}
// secvelope.cjs spawns its service as `<node> <bin>/secvelope.cjs serve --project <dir>`.
function leakedServeLines(lines, roots, platform = process.platform) {
  const windows = platform === 'win32';
  const normalize = value => windows ? value.replaceAll('\\', '/').toLowerCase() : value;
  return lines.filter(line => {
    if (!/secvelope\.cjs"? serve(?: |$)/.test(line)) return false;
    const at = line.indexOf(' --project ');
    if (at === -1) return false;
    const project = normalize(line.slice(at + ' --project '.length).replace(/^"|"$/g, ''));
    return roots.some(root => project.startsWith(normalize(root) + '/'));
  });
}
function settleMs(argv) {
  const flag = argv.find(arg => arg.startsWith('--settle-ms='));
  if (!flag) return DEFAULT_SETTLE_MS;
  const value = Number(flag.slice('--settle-ms='.length));
  return Number.isSafeInteger(value) && value >= 0 ? value : DEFAULT_SETTLE_MS;
}
async function main() {
  const roots = tempRoots();
  let lines;
  try { lines = listProcesses(); }
  catch (error) {
    // Never a silent "no leaks" when the processes could not be listed at all.
    console.error(`no-leak: could not list processes to check for leaked secvelope serve processes (${error.code || error.message}).`);
    return 1;
  }
  let leaked = leakedServeLines(lines, roots);
  const deadline = Date.now() + settleMs(process.argv.slice(2));
  while (leaked.length && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, POLL_INTERVAL_MS));
    try { lines = listProcesses(); } catch (_) { break; }
    leaked = leakedServeLines(lines, roots);
  }
  if (!leaked.length) {
    console.log(`no-leak: ok, no secvelope serve process remains for a test fixture under ${roots.at(0)}`);
    return 0;
  }
  const pids = leaked.map(line => line.split(/\s+/).at(0));
  console.error(`no-leak: FAIL, ${leaked.length} secvelope serve process(es) still running for test fixtures under ${roots.at(0)} after the whole suite finished (their fixture directories may already be gone):`);
  for (const line of leaked) console.error(`  ${line}`);
  console.error(`Next: stop them (kill ${pids.join(' ')}), then find the test that starts a service without a matching secvelope stop in its t.after.`);
  return 1;
}
if (require.main === module) main().then(code => { process.exitCode = code; });
module.exports = { leakedServeLines, tempRoots, listProcesses };
