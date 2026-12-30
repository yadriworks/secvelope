// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// Review only. Derive dependencies from the compiled graph, never model prose.
// A state with two incoming transitions needs one of them, not both.
function reviewBrief(report, problem) {
  if (report.stage !== 'preview' || report.active !== false || report.autonomy !== 'bounded' ||
      !report.machine || !Array.isArray(report.policiesByState) || !problem?.trim()) {
    throw new Error('A bounded workflow preview and a problem statement are required.');
  }
  const incoming = new Map(report.policiesByState.map(row => [row.state, []]));
  for (const row of report.policiesByState) {
    for (const { action, actor, to, requires } of row.actions) {
      incoming.get(to).push({ from: row.state, actor, action, requires });
    }
  }
  const states = report.policiesByState.map(({ state, actions, default: fallback }) => ({
    state, initial: state === report.machine.initial, terminal: actions.length === 0,
    enterViaAny: incoming.get(state), policy: { default: fallback, actions }
  }));
  return {
    format: 'secvelope-review-v1', active: false, purpose: 'review-only',
    problem, source: report.source, previewDigest: report.digest,
    workflow: report.machine.id, initial: report.machine.initial, states,
    planningBlockers: report.blockers
  };
}

function renderBrief(brief) {
  // Keep control characters and direction overrides out of terminal output.
  const quote = text => JSON.stringify(text).replace(/[\p{Cf}\p{Cc}\u2028\u2029]/gu, '?');
  const lines = ['Problem · ' + quote(brief.problem), 'Entry requirements · any one listed transition'];
  for (const row of brief.states) {
    const paths = row.enterViaAny.map(edge => edge.from + ' via ' + edge.action);
    lines.push('  ' + row.state + ' ← ' + (row.initial ? 'START' : paths.join(' OR ')));
  }
  lines.push('Review only. The host must enforce actions and supply independent evidence.');
  return lines.join('\n');
}
module.exports = { reviewBrief, renderBrief };
