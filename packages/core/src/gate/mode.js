// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Mode projection. Enforce uses the original decision except the
// explicitly configured advisory controls (unknown-tool audit, subprocess
// audit, and the content-guardrail advisories: a family set to audit, pii
// set to egress on a call that stays on the machine, and an input a
// recording-only family could not read in full). Audit/shadow/dry-run turn an ordinary policy would-deny into
// effective allow, but never a hard integrity/observation/frozen failure,
// and frozen always denies.
const MODES = new Set(['frozen', 'enforce', 'audit', 'shadow', 'dry-run']);

function projectDecision(mode, original, options) {
  const opts = options || {};
  if (!MODES.has(mode)) throw new Error('GATE_CONFIG_INVALID');
  if (mode === 'frozen') return 'deny';
  if (original === 'allow') return 'allow';
  if (opts.hard) return 'deny';
  if (mode === 'enforce') return opts.advisory ? 'allow' : (original === 'approval-required' ? 'approval-required' : 'deny');
  return 'allow';
}

module.exports = { projectDecision, MODES };
