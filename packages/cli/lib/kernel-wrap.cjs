// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Confined launch of one command with signed launch and exit receipts. There is no unconfined form: every launch goes
// through the kernel tier (runKernel) or is refused. Arguments are an explicit argv, never a shell string; the host
// environment is never forwarded (credentials only reach the sandbox through strict bindings, as placeholders).
//
// Exit codes: 0..124 child exit code; 125 setup or enforcement failure (child not started, or its record incomplete);
// 126 command blocked by the named-runtime allowlist; 137 stopped by timeout, host request or egress watchdog.
// Code 127 is the child's own: the command is resolved inside the sandbox, so a missing program exits 127 there.
const crypto = require('node:crypto');
const { refuse } = require('./kernel-common.cjs');
// The budgets the kernel tier enforces today (see kernel-launch). A request that differs is refused, never recorded as
// if it were applied. Only the timeout can be lowered per run.
const ENFORCED = Object.freeze({ memoryBytes: 512 * 1024 * 1024, cpus: 1, pidsLimit: 128, maxTimeoutMs: 300000, defaultTimeoutMs: 30000 });
const EXIT = Object.freeze({ SETUP_FAILED: 125, BLOCKED: 126, NOT_FOUND: 127, KILLED: 137 });
const RUN_ID = /^[a-f0-9]{32}$/;
function memoryBytes(value) {
  if (typeof value === 'number' && Number.isSafeInteger(value)) return value;
  const match = typeof value === 'string' ? value.trim().match(/^(\d{1,12})([kmg]?)$/i) : null;
  if (!match) return refuse('KERNEL_ARGUMENTS_INVALID');
  const unit = match[2].toLowerCase();
  const factor = unit === 'g' ? 1024 ** 3 : unit === 'm' ? 1024 ** 2 : unit === 'k' ? 1024 : 1;
  return Number(match[1]) * factor;
}
function checkBudgets(options) {
  if (options.tty === true) refuse('KERNEL_TTY_UNSUPPORTED');
  if (options.memory !== undefined && memoryBytes(options.memory) !== ENFORCED.memoryBytes) refuse('KERNEL_BUDGET_UNSUPPORTED');
  if (options.cpus !== undefined && Number(options.cpus) !== ENFORCED.cpus) refuse('KERNEL_BUDGET_UNSUPPORTED');
  if (options.pidsLimit !== undefined && Number(options.pidsLimit) !== ENFORCED.pidsLimit) refuse('KERNEL_BUDGET_UNSUPPORTED');
  const timeoutMs = options.timeoutMs === undefined ? ENFORCED.defaultTimeoutMs : options.timeoutMs;
  // Unbounded (0) and anything past the ceiling are refused: no run is left without a deadline.
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > ENFORCED.maxTimeoutMs) refuse('KERNEL_BUDGET_UNSUPPORTED');
  return timeoutMs;
}
function exitCodeForRefusal(error) {
  const code = error && typeof error.code === 'string' ? error.code : '';
  if (code === 'KERNEL_NAMED_RUNTIME_REQUIRED') return EXIT.BLOCKED;
  if (code === 'KERNEL_EGRESS_PROXY_DIED') return EXIT.KILLED;
  return EXIT.SETUP_FAILED;
}
/**
 * Runs argv confined and records signed kernel.launch and kernel.exit receipts.
 * options: project (workspace root), policy (object in enforce mode), argv ([command, ...args]), timeoutMs, memory, cpus,
 * pidsLimit, tty (true is refused), egress, credentials, signal (AbortSignal: SIGTERM, then SIGKILL after a grace period),
 * onStdout, onStderr, runId (32 hex), and the required runKernel function and optional receipts module.
 * Resolves {exitCode, runId, signal, stopped, refused, receiptError, kernel}; never throws for a refusal.
 */
async function wrapKernel(options = {}) {
  const runId = typeof options.runId === 'string' ? options.runId : crypto.randomBytes(16).toString('hex');
  const outcome = { exitCode: EXIT.SETUP_FAILED, runId, signal: null, stopped: null, refused: null, receiptError: null, kernel: null };
  let launched = null;
  try {
    const { argv, policy } = options;
    if (!RUN_ID.test(runId) || !Array.isArray(argv) || argv.length < 1 || typeof argv[0] !== 'string' || argv[0] === '') refuse('KERNEL_ARGUMENTS_INVALID');
    if (!policy || typeof policy !== 'object' || policy.mode !== 'enforce') refuse('KERNEL_POLICY_NOT_ENFORCED');
    const timeoutMs = checkBudgets(options);
    const run = options.runKernel;
    if (typeof run !== 'function') refuse('KERNEL_LAUNCH_FAILED');
    const receipts = options.receipts || require('./receipts.cjs');
    const result = await run({ backend: options.backend, root: options.project, policy, command: argv[0], args: argv.slice(1), timeoutMs,
      allowCreation: policy.dataAccess ? policy.dataAccess.allowCreate === true : false,
      egress: options.egress, credentials: options.credentials, signal: options.signal,
      onStdout: options.onStdout, onStderr: options.onStderr, onPlan: options.onPlan,
      // The launch receipt is written once the launcher report is validated; if it cannot be written the run fails closed.
      onLaunchReport: async summary => { await receipts.appendKernelLaunchReceipt({ project: options.project, runId, kernel: summary }); launched = summary; } });
    outcome.kernel = result.kernel || null; outcome.signal = result.signal || null; outcome.stopped = result.stopped || null;
    outcome.exitCode = Number.isInteger(result.exitCode) && result.exitCode >= 0 && result.exitCode <= 255 ? result.exitCode : (outcome.stopped || outcome.signal === 'SIGKILL' ? EXIT.KILLED : 1);
    if (outcome.stopped && outcome.exitCode !== EXIT.KILLED) outcome.exitCode = EXIT.KILLED;
    if (launched) {
      // Hand the receipt only the proxy-authoritative egress count the run collected; layers this tier does not observe stay out.
      const found = result.denialTelemetry;
      const egressCount = found && found.denialSignal === 'proxy-authoritative' && found.denialBreakdown ? found.denialBreakdown.egress : null;
      const withTelemetry = Number.isSafeInteger(egressCount) && egressCount >= 0
        ? { ...launched, denialTelemetry: { available: true, signal: 'proxy-authoritative', breakdown: { fs: 0, syscall: 0, egress: egressCount } } }
        : launched;
      try { await receipts.appendKernelExitReceipt({ project: options.project, runId, kernel: withTelemetry, exitCode: result.exitCode, signal: result.signal, stopped: result.stopped }); }
      catch (error) { outcome.receiptError = typeof error.code === 'string' ? error.code : 'unknown'; outcome.exitCode = EXIT.SETUP_FAILED; }
    }
  } catch (error) {
    outcome.refused = { code: error && typeof error.code === 'string' ? error.code : 'KERNEL_LAUNCH_FAILED' };
    if (/^KERNEL_[A-Z0-9_]+$/.test(outcome.refused.code)) {
      if (typeof error.publicMessage === 'string') outcome.refused.publicMessage = error.publicMessage;
      if (typeof error.publicNext === 'string') outcome.refused.publicNext = error.publicNext;
    }
    outcome.exitCode = exitCodeForRefusal(error);
    // A recorded launch is always followed by an exit, even when the run ended abnormally.
    if (launched && options.receipts !== null) {
      try { await (options.receipts || require('./receipts.cjs')).appendKernelExitReceipt({ project: options.project, runId, kernel: launched, exitCode: null, signal: null, stopped: 'abnormal-exit' }); }
      catch (inner) { outcome.receiptError = typeof inner.code === 'string' ? inner.code : 'unknown'; }
    }
  }
  return outcome;
}
module.exports = { wrapKernel, EXIT, ENFORCED };
