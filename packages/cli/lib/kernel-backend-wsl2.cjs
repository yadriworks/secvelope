// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The Windows WSL2 delegation backend. A Windows host process is never confined: this module only
// validates a WSL2 guest and hands a prebuilt, hash-checked Linux launcher to it through wsl.exe with
// fixed argument arrays (no shell, no string commands). Every unmet prerequisite refuses; there is no
// unconfined retry. The backend reports qualified:false and is not release-qualified.
const { spawn } = require('node:child_process');
const { refuse } = require('./kernel-common.cjs');

const WSL_PROGRAM = 'wsl.exe';
const DESCRIPTOR = Object.freeze({
  backend: 'wsl2-landlock',
  enforcementTier: 'delegated-vm-wsl2',
  delegated: true,
  qualified: false,
  qualification: false,
});
const MIN_ABI = 3;
const PROBE_TIMEOUT_MS = 15000;
const OUTPUT_LIMIT = 64 * 1024;

// Runs one fixed argument array without a shell. Resolves {exitCode, stdout, stderr}; a missing
// program resolves exitCode null with missing:true so the caller refuses explicitly.
function defaultRun(program, args, options = {}) {
  return new Promise(resolve => {
    let stdout = '', stderr = '', settled = false;
    const done = result => { if (settled) return; settled = true; clearTimeout(timer); resolve(result); };
    let child;
    try { child = spawn(program, args, {shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']}); }
    catch (_) { resolve({exitCode: null, stdout: '', stderr: '', missing: true}); return; }
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch (_) { /* already gone */ } done({exitCode: null, stdout, stderr, timedOut: true}); }, options.timeoutMs || PROBE_TIMEOUT_MS);
    child.stdout.on('data', data => { if (stdout.length < OUTPUT_LIMIT) stdout += data.toString('utf8'); });
    child.stderr.on('data', data => { if (stderr.length < OUTPUT_LIMIT) stderr += data.toString('utf8'); });
    child.on('error', error => done({exitCode: null, stdout, stderr, missing: !!error && error.code === 'ENOENT'}));
    child.on('close', code => done({exitCode: code, stdout, stderr}));
  });
}

// Output of a Linux command through wsl.exe is UTF-8; stray NULs (UTF-16 wsl.exe status text) are dropped.
const clean = text => String(text).replace(/\0/g, '').trim();
async function wsl(run, args, options) {
  const result = await run(WSL_PROGRAM, args, options);
  if (!result || result.missing || result.timedOut || result.exitCode !== 0) return null;
  return clean(result.stdout);
}

// A Windows absolute path (drive letter or UNC) with no control characters.
function windowsProjectPath(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 1024 || /[\0-\x1f]/.test(value) || !/^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/])/.test(value))
    refuse('KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  return value;
}
// A Linux absolute path, no control characters, no parent segments.
function linuxPath(value, code) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096 || /[\0-\x1f]/.test(value) || !value.startsWith('/') || value.split('/').includes('..')) refuse(code);
  return value;
}

// A WSL2 kernel release string (not WSL1, not a generic Linux kernel).
const isWsl2Kernel = release => typeof release === 'string' && /^\d+\.\d+[\w.+-]*$/.test(release) && /microsoft/i.test(release) && /wsl2/i.test(release);
// Confirms a WSL2 guest: wsl.exe exists, `uname -r` reports a WSL2 kernel (not WSL1).
async function checkKernel(run) {
  const release = await wsl(run, ['--exec', 'uname', '-r']);
  if (release === null || !isWsl2Kernel(release)) refuse('KERNEL_WSL2_UNAVAILABLE');
  return release;
}

// Pure preflight over gathered facts: {platform, wslPresent, wslKernel, abi, wslpath}. Returns the frozen, stable,
// unqualified delegation descriptor, or refuses. It describes delegation into the guest only; it never states that
// a Windows host process is confined.
function probeWsl2(facts) {
  if (!facts || typeof facts !== 'object') refuse('KERNEL_WSL2_UNAVAILABLE');
  if (facts.platform !== 'win32') refuse('KERNEL_PLATFORM_UNSUPPORTED');
  if (facts.wslPresent !== true || !isWsl2Kernel(facts.wslKernel)) refuse('KERNEL_WSL2_UNAVAILABLE');
  if (!Number.isSafeInteger(facts.abi) || facts.abi < MIN_ABI) refuse('KERNEL_ABI3_REQUIRED');
  const linuxProjectRoot = linuxPath(facts.wslpath, 'KERNEL_WSL2_UNAVAILABLE');
  return Object.freeze({...DESCRIPTOR, kernel: facts.wslKernel, abi: facts.abi, linuxProjectRoot});
}

// Asks the Linux launcher itself for the Landlock ABI (`--probe`, expected to print one JSON object
// with an integer `abi`). No answer, or an ABI below 3, refuses.
async function checkAbi(run, linuxBinary) {
  const text = await wsl(run, ['--exec', linuxBinary, '--probe']);
  if (text === null) refuse('KERNEL_WSL2_UNAVAILABLE');
  let abi;
  try { abi = JSON.parse(text).abi; } catch (_) { refuse('KERNEL_WSL2_UNAVAILABLE'); }
  if (!Number.isSafeInteger(abi) || abi < MIN_ABI) refuse('KERNEL_ABI3_REQUIRED');
  return abi;
}

// The launcher inside the guest must match the expected SHA-256 before anything runs.
async function checkBinaryHash(run, linuxBinary, expectedSha256) {
  if (typeof expectedSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(expectedSha256)) refuse('KERNEL_WSL2_UNAVAILABLE');
  const text = await wsl(run, ['--exec', 'sha256sum', '--', linuxBinary]);
  const observed = text === null ? '' : text.split(/\s+/).at(0);
  if (observed !== expectedSha256) refuse('KERNEL_WSL2_UNAVAILABLE');
}

// Translates the Windows project path with the guest's own wslpath.
async function translateProjectPath(run, projectRoot) {
  const text = await wsl(run, ['--exec', 'wslpath', '-a', '-u', '--', windowsProjectPath(projectRoot)]);
  if (text === null) refuse('KERNEL_WSL2_UNAVAILABLE');
  return linuxPath(text, 'KERNEL_WSL2_UNAVAILABLE');
}

// Validates everything and returns the stable, unqualified backend descriptor. Fails closed. The launcher's digest
// is verified before the launcher is ever invoked, so even its `--probe` never runs an unverified file.
async function validate(options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32') refuse('KERNEL_PLATFORM_UNSUPPORTED');
  const run = typeof options.run === 'function' ? options.run : defaultRun;
  const linuxBinary = linuxPath(options.linuxBinary, 'KERNEL_WSL2_UNAVAILABLE');
  const kernel = await checkKernel(run);
  await checkBinaryHash(run, linuxBinary, options.expectedSha256);
  const abi = await checkAbi(run, linuxBinary);
  const linuxProjectRoot = await translateProjectPath(run, options.projectRoot);
  const described = probeWsl2({platform, wslPresent: true, wslKernel: kernel, abi, wslpath: linuxProjectRoot});
  return Object.freeze({...described, linuxBinary});
}

// The wsl.exe argument array for one delegated launch. Pure: nothing is executed here. wsl.exe cannot
// pass an extra inherited descriptor into the guest, so a `--report-fd` launcher argument is refused
// until a guest-side report channel exists.
function delegationArguments(validated, launcherArgs, command) {
  if (!validated || validated.backend !== DESCRIPTOR.backend || validated.enforcementTier !== DESCRIPTOR.enforcementTier) refuse('KERNEL_WSL2_UNAVAILABLE');
  if (!Array.isArray(launcherArgs) || !Array.isArray(command) || command.length === 0) refuse('KERNEL_WSL2_UNAVAILABLE');
  for (const item of [...launcherArgs, ...command]) if (typeof item !== 'string' || item.includes('\0')) refuse('KERNEL_WSL2_UNAVAILABLE');
  if (launcherArgs.some(item => item === '--report-fd' || item.startsWith('--report-fd='))) refuse('KERNEL_WSL2_REPORT_CHANNEL_UNAVAILABLE');
  return ['--cd', validated.linuxProjectRoot, '--exec', validated.linuxBinary, ...launcherArgs, '--', ...command];
}

// Starts the delegated launch with stdin closed and piped output. Returns the child process.
function delegate(validated, launcherArgs, command, options = {}) {
  const args = delegationArguments(validated, launcherArgs, command);
  const start = typeof options.spawn === 'function' ? options.spawn : spawn;
  return start(WSL_PROGRAM, args, {shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']});
}

// The helper the backend selector loads: wslBackend(options) -> frozen {backend, qualified, probe, run}.
// options are the validate options {platform?, run?, linuxBinary, expectedSha256, projectRoot}; a selector request
// that names the project as `root` is accepted for projectRoot. Nothing is executed until probe() or run() is called.
// probe() resolves {available:true, abi, ...} only after validate() has passed every check, and otherwise refuses.
// run() always refuses: wsl.exe cannot carry a private report channel into the guest, and a run without the
// launcher's report cannot show that confinement was established, so nothing is launched.
function wslBackend(options = {}) {
  if (!options || typeof options !== 'object') refuse('KERNEL_ARGUMENTS_INVALID');
  const settings = Object.freeze({
    platform: options.platform, run: options.run, linuxBinary: options.linuxBinary, expectedSha256: options.expectedSha256,
    projectRoot: options.projectRoot !== undefined ? options.projectRoot : options.root,
  });
  async function probe() {
    const validated = await validate(settings);
    return Object.freeze({
      available: true, abi: validated.abi, backend: validated.backend, enforcementTier: validated.enforcementTier, kernel: validated.kernel,
      delegated: true, qualified: false, qualification: false,
      // Only the WSL2 guest's launcher applies Landlock; the Windows host process is never confined.
      hostProcessConfinement: 'none', reportChannel: 'unavailable', runSupported: false,
    });
  }
  async function run(request) {
    if (!request || typeof request !== 'object') refuse('KERNEL_ARGUMENTS_INVALID');
    refuse('KERNEL_WSL2_REPORT_CHANNEL_UNAVAILABLE');
  }
  return Object.freeze({backend: DESCRIPTOR.backend, enforcementTier: DESCRIPTOR.enforcementTier, delegated: true, qualified: false, probe, run});
}

module.exports = { DESCRIPTOR, MIN_ABI, wslBackend, probeWsl2, validate, delegationArguments, delegate, checkKernel, checkAbi, checkBinaryHash, translateProjectPath };
