// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A hollowed policy: one that still names a shipped template (claude-code, owasp-baseline) but no
// longer holds every rule that template's OWASP mapping claims, for example `**/.env` removed from
// readDeny and the change accepted. The accept record only detects drift (a policy changed outside
// the secvelope CLI); it cannot tell a deliberate weakening from a reviewed one, so status and init
// name what is missing, and `secvelope enforce` asks a person at a terminal before it switches.
// The check is the template-claims comparison of `secvelope policy explain` (standard.cjs explain),
// read offline: no service and no receipt.
const standard = require('./standard.cjs');

// The mapped rules the policy no longer holds, as `<field> <pattern>` (for example
// `dataAccess.readDeny **/.env`), each once, in the mapping's order. Empty for a policy that names
// no shipped template: there is nothing to compare it with.
function weakerThanTemplate(policy) {
  if (!policy || typeof policy !== 'object' || standard.templateOf(policy) === null) return [];
  const report = standard.explain(policy, Buffer.alloc(0));
  return [...new Set(report.risks.flatMap(risk => risk.missing))];
}
const SHOWN = 8;
function claimsText(claims) {
  const shown = claims.slice(0, SHOWN).join(', ');
  return claims.length > SHOWN ? `${shown}, and ${claims.length - SHOWN} more` : shown;
}
// The status and init line.
function weakerLine(claims) { return `! policy weaker than the template: ${claimsText(claims)}`; }

module.exports = { weakerThanTemplate, weakerLine, claimsText };
