// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Known authority/command-effect semantics and classification checks. Persona
// is the immutable policy agent identity, not a caller claim; no
// identitySource:'verified' claim and no identity-secret discovery, external
// verification or tenant context.
const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
const CLASSIFICATION_LEVELS = ['public', 'internal', 'confidential', 'restricted', 'top-secret'];

function validateClassification(value) {
  if (value === undefined || value === null || value === '') return { ok: true, level: null };
  if (typeof value !== 'string') return { ok: false };
  const level = value.toLowerCase();
  if (!CLASSIFICATION_LEVELS.includes(level)) return { ok: false };
  return { ok: true, level };
}

// bashEffects: {write,egress,interpreter,privilege,production} or null when
// toolName !== 'Bash'. Returns a reasonCode or null (no authority denial).
function identityDeny(identity, agentId, environment) {
  if (identity.allowedPersonas?.length && !identity.allowedPersonas.includes(agentId)) return 'IDENTITY_PERSONA';
  if (identity.environmentScope?.length && !identity.environmentScope.includes(environment)) return 'IDENTITY_ENVIRONMENT_SCOPE';
  if (identity.authorityLevel === 'deploy-uat-only' && environment.toLowerCase() === 'production') return 'AUTHORITY_DEPLOY_UAT_ONLY';
  return null;
}

// Source marker semantics use non-letter boundaries: e.g. "phi" must not
// classify "demographics". No filename or matched marker enters the result.
const CLASSIFICATION_MARKERS = [
  ['top-secret', 4], ['topsecret', 4], ['restricted', 3], ['confidential', 2],
  ['internal', 1], ['public', 0], ['pii', 3], ['phi', 3], ['secrets', 4],
];
function classificationDeny(classification, paths) {
  const admitted = validateClassification(classification);
  if (!admitted.ok) return 'IDENTITY_CLASSIFICATION_INVALID';
  if (admitted.level === null) return null;
  const clearance = CLASSIFICATION_LEVELS.indexOf(admitted.level);
  for (const value of paths) {
    for (const [marker, level] of CLASSIFICATION_MARKERS) {
      if (level > clearance && new RegExp(`(?:^|[^a-z])${marker}(?:[^a-z]|$)`, 'i').test(value)) return 'IDENTITY_CLASSIFICATION';
    }
  }
  return null;
}

function authorityDeny(authorityLevel, toolName, bashEffects, environment = 'development') {
  if (authorityLevel === 'read-only') {
    if (WRITE_TOOLS.has(toolName) || toolName === 'Bash') return 'AUTHORITY_READ_ONLY';
    return null;
  }
  if (authorityLevel === 'monitor-only') {
    if (WRITE_TOOLS.has(toolName)) return 'AUTHORITY_MONITOR_ONLY';
    if (toolName === 'Bash' && bashEffects && (bashEffects.write || bashEffects.egress || bashEffects.interpreter || bashEffects.privilege))
      return 'AUTHORITY_MONITOR_ONLY';
    return null;
  }
  if (authorityLevel === 'advisory-only') {
    if (toolName === 'Bash') return 'AUTHORITY_ADVISORY_ONLY';
    return null;
  }
  if (authorityLevel === 'analyst') {
    if (toolName === 'Bash' && bashEffects && (bashEffects.egress || bashEffects.interpreter || bashEffects.privilege))
      return 'AUTHORITY_ANALYST';
    return null;
  }
  if (authorityLevel === 'deploy-uat-only') {
    if (environment.toLowerCase() === 'production' || (toolName === 'Bash' && bashEffects?.privilege)) return 'AUTHORITY_DEPLOY_UAT_ONLY';
    return null;
  }
  if (authorityLevel === 'standard') {
    if (toolName === 'Bash' && bashEffects && bashEffects.privilege) return 'AUTHORITY_STANDARD';
    return null;
  }
  return null;
}

module.exports = { validateClassification, identityDeny, classificationDeny, authorityDeny, CLASSIFICATION_LEVELS };
