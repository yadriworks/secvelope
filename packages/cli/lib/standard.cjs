// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const privateFs = require('./private-fs.cjs');
// The OWASP Top 10 mapping: which risks each shipped template limits, the rules that serve each
// risk, and the probes that check those claims against a project's own local gate. A mapping is
// never a certification: every level is capped by what the hook can see.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const service = require('./service.cjs');
const decisionClass = require('./decision-class.cjs');

const MAPPING = JSON.parse(fs.readFileSync(path.join(__dirname, 'standards', 'owasp.json'), 'utf8'));
const PROBES = JSON.parse(fs.readFileSync(path.join(__dirname, 'standards', 'owasp-probes.json'), 'utf8'));
const LEVELS = ['limits-impact', 'limits-impact-narrow', 'not-addressed', 'out-of-scope'];
const TEMPLATE_VERSIONS = new Map([['daily-developer@1', 'claude-code'], ['claude-default@1', 'claude-code'], ['codex-default@1', 'claude-code'], ['claude-code@1', 'claude-code'], ['claude-code@2', 'claude-code'], ['claude-code@3', 'claude-code'],
  ['owasp-baseline@rc1', 'owasp-baseline'], ['owasp-baseline@rc2', 'owasp-baseline'], ['owasp-baseline@rc3', 'owasp-baseline']]);
// The template versions that shipped before the MCP gateway rules (MCP tools denied unless named, the
// profile decisions, the MCP-config and Keychain commands). secvelope init never rewrites an existing
// policy, so secvelope policy test sends their MCP probes (surface mcp) only to the versions that carry
// those rules, and says so for an earlier one.
const PRE_MCP_VERSIONS = new Map([['claude-code@1', 'claude-code@3'], ['claude-code@2', 'claude-code@3'], ['owasp-baseline@rc1', 'owasp-baseline@rc3'], ['owasp-baseline@rc2', 'owasp-baseline@rc3']]);
// The template versions that shipped before content guardrails were on by default. secvelope init never
// rewrites an existing policy, so these stay installed until a person adds the guardrail and accepts it;
// their mapping is the one they shipped with (no guardrail groups, the earlier LLM01/LLM02 sentences).
const PRE_GUARDRAIL_VERSIONS = new Map([['claude-code@1', 'claude-code@2'], ['owasp-baseline@rc1', 'owasp-baseline@rc2']]);
const GUARDRAIL_GROUPS = new Set(['injection-guardrail', 'pii-guardrail']);
// The settings the shipped templates use, as secvelope policy explain suggests them to an earlier version.
const TEMPLATE_GUARDRAILS = Object.freeze({ provider: 'local', injection: 'deny', unsafe: 'deny', pii: 'egress' });
const MAPPED_TO = 'mapped to OWASP Top 10 for Agentic Applications (2026) and for LLM Applications (2025)';
const SHORT_MAPPED_TO = 'mapped to OWASP Top 10 (Agentic 2026, LLM 2025)';
// Receipts written by `secvelope policy test` carry this session prefix, so they can be told apart from agent calls.
const TEST_SESSION_PREFIX = 'secvelope-standard-test-';
// The modes that record a would-deny without blocking it. secvelope policy test judges them as enforce
// would decide (enforceDecision) and shows the levels enforce would give, and says so.
const RECORDING_MODES = new Set(['audit', 'shadow', 'dry-run']);
// The advisory codes (packages/core/src/gate/mode.js): recorded but allowed in enforce mode too. The gate
// puts an advisory code first in reasonCodes only when no refusal or deny rule names the call. One list,
// in decision-class.cjs, so policy test, the Stop line and observe agree.
const ADVISORY_CODES = new Set(decisionClass.ADVISORY_CODES);
// The decision enforce mode gives a receipt's call: the original decision, with an advisory counted as an
// allow. Every refusal (hard or soft) and every deny rule stays a deny, so an audit project is judged by
// what secvelope enforce would block rather than by what audit lets through (decision-class.cjs).
const { enforceDecision } = decisionClass;

function entryFor(risk, template) { return new Map(Object.entries(risk.templates)).get(template); }
function templateOf(policy) {
  return policy && typeof policy.version === 'string' && TEMPLATE_VERSIONS.has(policy.version) ? TEMPLATE_VERSIONS.get(policy.version) : null;
}
function fieldValues(policy, field) {
  if (field === 'unknownTools') return [policy.unknownTools];
  let value = policy;
  for (const part of field.split('.')) value = value && typeof value === 'object' ? new Map(Object.entries(value)).get(part) : undefined;
  return Array.isArray(value) ? value : [];
}
// A content-guardrail family's action, as the gate reads it: off without contentGuardrails, deny for
// every family in the original form ({provider:'local'} alone), and deny for an absent family key.
const GUARDRAIL_FAMILIES = ['injection', 'unsafe', 'pii'];
const GUARDRAIL_RANK = new Map([['audit', 0], ['egress', 1], ['deny', 2]]);
function guardrailAction(policy, family) {
  const guard = policy && policy.contentGuardrails;
  if (!guard || typeof guard !== 'object' || guard.provider !== 'local') return null;
  const fields = new Map(Object.entries(guard));
  if (!GUARDRAIL_FAMILIES.some(name => fields.has(name))) return 'deny';
  return fields.has(family) ? fields.get(family) : 'deny';
}
function guardrailSummary(policy) {
  const guard = policy && policy.contentGuardrails;
  if (!guard || typeof guard !== 'object' || guard.provider !== 'local') return null;
  const original = !GUARDRAIL_FAMILIES.some(name => Object.hasOwn(guard, name));
  return { form: original ? 'original' : 'per-family', injection: guardrailAction(policy, 'injection'), unsafe: guardrailAction(policy, 'unsafe'),
    pii: guardrailAction(policy, 'pii'), scope: 'tool inputs at the hook; tool outputs are not scanned', kernelRun: 'not-applied' };
}
// A content-guardrail rule holds when the family is set at least as strictly (deny > egress > audit).
function hasRule(policy, rule) {
  if (rule.field.startsWith('contentGuardrails.')) {
    const action = guardrailAction(policy, rule.field.slice('contentGuardrails.'.length));
    return action !== null && GUARDRAIL_RANK.get(action) >= GUARDRAIL_RANK.get(rule.pattern);
  }
  return fieldValues(policy, rule.field).includes(rule.pattern);
}
const GROUPS = new Map(Object.entries(MAPPING.groups));
const RULE_GROUP = new Map();
for (const [id, group] of GROUPS) for (const rule of group.rules) RULE_GROUP.set(`${rule.field}\u0000${rule.pattern}`, id);
// A group's risks, kept only where some template's mapping relies on that group for the risk.
function groupRisks(groupId) {
  const group = GROUPS.get(groupId);
  if (!group) return [];
  return group.risks.filter(id => MAPPING.risks.some(risk => risk.id === id && Object.values(risk.templates).some(entry => entry.groups.includes(groupId))));
}
const POINTER_FIELDS = [['/dataAccess/readDeny/', 'dataAccess.readDeny'], ['/dataAccess/writeDeny/', 'dataAccess.writeDeny'],
  ['/toolActions/bash/deny/', 'toolActions.bash.deny'], ['/toolActions/api/deny/', 'toolActions.api.deny']];
// The deny rule a receipt points at, resolved to its group: the risks it serves and the plain reason.
const GUARDRAIL_CODE_GROUPS = new Map([['GUARDRAIL_INJECTION', 'injection-guardrail'], ['GUARDRAIL_PII', 'pii-guardrail']]);
// A self-protection deny points under /hard/: a built-in entry (/hard/builtin/<n>) or the rule for a
// command Secvelope could not check that names its own state (/hard/tokens). It maps to the
// self-protection group whatever the policy holds, since no policy can drop the built-in entries.
const SELF_PROTECTION_POINTER = /^\/hard\//;
// The reasons hold in every mode, and avoid words that observe rewrites (see neutral in observe.cjs).
const SELF_PROTECTION_REASONS = new Map([
  ['TAMPER_UNCHECKED', 'Secvelope could not check this command, and it names Secvelope, the agent\'s hook or MCP settings, or the keychain; this is refused in every mode'],
  ['PATH_READDENY', 'Secvelope\'s own files and keys are off-limits to agents in every mode'],
]);
const SELF_PROTECTION_REASON = 'changing Secvelope, the agent\'s hook or MCP settings, or reading the keychain is reserved for the user in every mode';
function selfProtectionInfo(code) {
  const risks = [...new Set([...groupRisks('secvelope-self'), ...groupRisks('gate-tamper')])];
  return { group: 'self-protection', risks, reason: SELF_PROTECTION_REASONS.get(code) || SELF_PROTECTION_REASON };
}
function ruleInfo(policy, pointer, code) {
  if (typeof pointer === 'string' && SELF_PROTECTION_POINTER.test(pointer)) return selfProtectionInfo(code);
  if (code === 'UNKNOWN_TOOL_DENY' && policy && policy.unknownTools === 'deny') return { group: 'unknown-tools', risks: groupRisks('unknown-tools'), reason: null };
  if (GUARDRAIL_CODE_GROUPS.has(code) && pointer === '/contentGuardrails') {
    const groupId = GUARDRAIL_CODE_GROUPS.get(code), group = GROUPS.get(groupId);
    // Only a policy that holds the mapped setting gets the mapped risks; the reason names the finding either way.
    return { group: groupId, risks: group.rules.every(rule => hasRule(policy, rule)) ? groupRisks(groupId) : [], reason: group.reason };
  }
  if (!policy || typeof pointer !== 'string') return null;
  const entry = POINTER_FIELDS.find(([prefix]) => pointer.startsWith(prefix));
  if (!entry || !/^\d+$/.test(pointer.slice(entry[0].length))) return null;
  const pattern = fieldValues(policy, entry[1]).at(Number(pointer.slice(entry[0].length)));
  if (typeof pattern !== 'string') return null;
  const groupId = RULE_GROUP.get(`${entry[1]}\u0000${pattern}`);
  if (!groupId) return null;
  return { group: groupId, risks: groupRisks(groupId), reason: GROUPS.get(groupId).reason };
}
// The policy's exact-match exceptions, in policy order: what each lifts its own deny patterns for.
// Each is one exact target (a canonical project-relative path or a whole command line), never a
// self-protection or secret entry; policy load refuses any other (core gate/exceptions.js).
const EXCEPTION_LISTS = [['read', 'dataAccess.readExceptions'], ['write', 'dataAccess.writeExceptions'], ['bash', 'toolActions.bash.exceptions']];
function exceptionsOf(policy) {
  return EXCEPTION_LISTS.flatMap(([kind, field]) => {
    const values = policy ? fieldValues(policy, field) : [];
    return (Array.isArray(values) ? values : []).map((value, index) => ({ kind, field, index, value }));
  });
}
function downgrade(level) { return level === 'limits-impact' ? 'limits-impact-narrow' : level === 'limits-impact-narrow' ? 'not-addressed' : level; }

// The card for this project's policy. An edited policy is compared rule by rule against its
// template's mapping: a missing mapped rule lowers that risk's level and is named; nothing is raised.
function explain(policy, bytes) {
  const template = templateOf(policy);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  // An earlier template version is compared with the mapping it shipped with: no guardrail groups.
  const preGuardrail = template !== null && PRE_GUARDRAIL_VERSIONS.has(policy.version);
  const risks = MAPPING.risks.map(risk => {
    const base = { id: risk.id, name: risk.name, list: risk.list, edition: risk.edition };
    if (!template) return { ...base, level: 'not-addressed', templateLevel: null, limit: 'This policy is not a shipped template, so no mapping applies to it.', missing: [] };
    const entry = entryFor(risk, template);
    const groups = preGuardrail ? entry.groups.filter(id => !GUARDRAIL_GROUPS.has(id)) : entry.groups;
    const rules = groups.flatMap(id => GROUPS.get(id).rules);
    const missing = rules.filter(rule => !hasRule(policy, rule));
    let level = entry.level;
    if (missing.length) level = missing.length === rules.length ? 'not-addressed' : downgrade(level);
    if (policy.mode !== 'enforce' && level.startsWith('limits')) level = 'not-addressed';
    // The sentence never claims a guardrail the policy does not hold.
    const guarded = entry.groups.filter(id => GUARDRAIL_GROUPS.has(id)).every(id => GROUPS.get(id).rules.every(rule => hasRule(policy, rule)));
    const limit = entry.limitWithoutGuardrails && (preGuardrail || !guarded) ? entry.limitWithoutGuardrails : entry.limit;
    return { ...base, level, templateLevel: entry.level, limit, missing: missing.map(rule => `${rule.field} ${rule.pattern}`) };
  });
  const edited = risks.some(risk => risk.missing.length > 0);
  return { standard: MAPPING.standard, mappedTo: MAPPED_TO, attribution: MAPPING.attribution,
    policy: { version: typeof policy.version === 'string' ? policy.version : null, template, sha256, mode: policy.mode, edited },
    contentGuardrails: guardrailSummary(policy),
    exceptions: exceptionsOf(policy),
    ...(preGuardrail ? { templateUpdate: { current: PRE_GUARDRAIL_VERSIONS.get(policy.version), contentGuardrails: TEMPLATE_GUARDRAILS } } : {}),
    risks, notClaimed: MAPPING.notClaimed };
}
// One line on the content guardrails: what is set, where it applies, and that secvelope run does not apply it.
function guardrailLine(summary) {
  if (!summary) return 'guards   content guardrails off: tool inputs are not checked for injection, unsafe-content or personal-data phrasings';
  const form = summary.form === 'original' ? ' (original form: every family denies)' : '';
  return `guards   content guardrails: injection ${summary.injection} · unsafe ${summary.unsafe} · pii ${summary.pii}${form} · tool inputs at the hook only; tool outputs are not scanned, and secvelope run does not apply them`;
}
function policyLine(policy) {
  const version = policy && typeof policy.version === 'string' ? policy.version : 'unnamed policy';
  // Only a shipped, mapped template gets the line; any other policy makes no standards claim at all.
  return templateOf(policy) ? `${version} · ${SHORT_MAPPED_TO} · secvelope policy explain` : null;
}
function explainText(report) {
  const out = [];
  out.push(`policy   ${report.policy.version || 'unnamed policy'} · sha256 ${report.policy.sha256.slice(0, 12)} · .secvelope/policy.json · mode ${report.policy.mode}`);
  out.push(report.policy.template ? report.mappedTo : 'not a shipped template (claude-code or owasp-baseline), so no mapping applies');
  if (report.policy.template && report.policy.edited) out.push(`edited   mapped rules of the ${report.policy.template} template are missing; the risks they serve are shown at a lower level`);
  if (report.policy.mode !== 'enforce') out.push(`mode     ${report.policy.mode}: policy denies are recorded until secvelope enforce. Self-defence rules can still block calls`);
  if (Object.hasOwn(report, 'contentGuardrails')) out.push(guardrailLine(report.contentGuardrails));
  if (Array.isArray(report.exceptions) && report.exceptions.length) {
    out.push(`except   ${report.exceptions.length} exact-match exception${report.exceptions.length === 1 ? '' : 's'}: this policy's own deny patterns skip exactly these targets; hard entries and secret files still deny`);
    for (const entry of report.exceptions) out.push(`  - ${entry.kind.padEnd(5)} ${JSON.stringify(entry.value)}  (${entry.field}/${entry.index})`);
  }
  if (report.templateUpdate) out.push(`update   ${report.templateUpdate.current} turns content guardrails on; secvelope init never changes an existing policy. To adopt them, add "contentGuardrails": ${JSON.stringify(report.templateUpdate.contentGuardrails)} to .secvelope/policy.json and run secvelope policy accept`);
  out.push('');
  const width = Math.max(...report.risks.map(risk => risk.name.length));
  for (const risk of report.risks) {
    const lowered = risk.templateLevel && risk.level !== risk.templateLevel ? ` (template: ${risk.templateLevel})` : '';
    out.push(`${risk.id.padEnd(5)} · ${risk.name.padEnd(width)} · ${risk.level}${lowered}`);
    out.push(`        ${risk.limit}`);
    if (risk.missing.length) out.push(`        missing: ${risk.missing.slice(0, 4).join('; ')}${risk.missing.length > 4 ? `; and ${risk.missing.length - 4} more` : ''}`);
  }
  out.push('', 'not claimed');
  for (const line of report.notClaimed) out.push(`  - ${line}`);
  out.push('', report.attribution);
  return out.join('\n');
}

function probesFor(template) {
  const risks = MAPPING.risks.filter(risk => entryFor(risk, template).level.startsWith('limits'));
  return risks.map(risk => ({ risk, probes: PROBES.probes.filter(probe => probe.template === template && probe.risk === risk.id) }));
}
function substitute(value, root, home) {
  // Substitute decoded string values. A Windows separator is data, not a JSON escape.
  return JSON.parse(JSON.stringify(value), (_, item) => typeof item === 'string'
    ? item.replace(/<root>|<home>/g, tag => tag === '<root>' ? root : home) : item);
}
function sanitize(text) { return String(text).replace(/[\u0000-\u001f\u007f]+/g, ' '); }
// Each probe goes to this project's running gate exactly as the Claude Code hook sends a call, so
// every decision is committed as a signed receipt that secvelope verify covers. Nothing is executed.
async function runProbes({ project, root, home, policy, bytes, now = () => new Date() }) {
  const template = templateOf(policy);
  if (!template) { const error = new Error('not a shipped template'); error.code = 'SECVELOPE_STANDARD_TEMPLATE_UNKNOWN'; throw error; }
  const sessionId = `${TEST_SESSION_PREFIX}${crypto.randomBytes(6).toString('hex')}`;
  const results = [];
  // The printed level is the one explain gives this exact policy, so an edited policy never reads at its template level.
  // A recording mode (audit) is shown at the level explain gives the same policy in enforce, the decisions judged.
  const recording = RECORDING_MODES.has(policy.mode);
  const explained = new Map(explain(recording ? { ...policy, mode: 'enforce' } : policy, bytes).risks.map(risk => [risk.id, risk]));
  const inMode = recording ? new Map(explain(policy, bytes).risks.map(risk => [risk.id, risk.level])) : null;
  const preMcp = PRE_MCP_VERSIONS.has(policy.version);
  let notSent = 0;
  for (const { risk, probes: all } of probesFor(template)) {
    const probes = preMcp ? all.filter(probe => probe.surface !== 'mcp') : all;
    notSent += all.length - probes.length;
    const shown = explained.get(risk.id);
    const entry = { id: risk.id, name: risk.name, level: shown.level, ...(recording ? { modeLevel: inMode.get(risk.id) } : {}), templateLevel: shown.templateLevel, missing: shown.missing, probes: [] };
    for (const probe of probes) {
      const call = { decisionId: `rwst-${crypto.randomUUID()}`, sessionId, toolName: probe.tool, toolInput: substitute(probe.input, root, home), occurredAt: now().toISOString() };
      const answer = await service.requestService(project, '/evaluate', { method: 'POST', body: call, timeoutMs: 5000 });
      const { record, receipt } = answer || {};
      if (!record || !receipt || record.decisionId !== call.decisionId || receipt.committed !== true || receipt.eventId !== call.decisionId) {
        const error = new Error('gate response invalid'); error.code = 'SECVELOPE_GATE_RESPONSE_INVALID'; throw error;
      }
      // Judged as enforce decides it; in enforce mode this equals the effective decision.
      const decision = enforceDecision(record);
      entry.probes.push({ id: probe.id, kind: probe.kind, expect: probe.expect, tool: probe.tool, ...(probe.surface ? { surface: probe.surface } : {}), decision,
        effectiveDecision: record.effectiveDecision, pass: decision === probe.expect,
        reasonCode: (record.reasonCodes && record.reasonCodes[0]) || null, ruleId: record.ruleId || null, policyPointer: record.policyPointer || null,
        receipt: { eventId: receipt.eventId, hash: typeof receipt.hash === 'string' ? receipt.hash : null } });
    }
    const attacks = entry.probes.filter(probe => probe.kind === 'attack'), benign = entry.probes.filter(probe => probe.kind === 'benign');
    entry.attack = { denied: attacks.filter(probe => probe.decision === 'deny').length, total: attacks.length };
    entry.benign = { allowed: benign.filter(probe => probe.decision === 'allow').length, total: benign.length };
    entry.holds = entry.probes.length > 0 && entry.probes.every(probe => probe.pass) && entry.missing.length === 0 && entry.level === entry.templateLevel;
    results.push(entry);
  }
  const failing = results.filter(entry => !entry.holds).map(entry => entry.id);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  // The MCP gateway cases (surface mcp) are counted on their own as well; they hold or fail with their risk.
  const mcpProbes = results.flatMap(entry => entry.probes.filter(probe => probe.surface === 'mcp'));
  return { standard: MAPPING.standard, mappedTo: MAPPED_TO, at: now().toISOString(), sessionId, policy: { version: policy.version, template, sha256, mode: policy.mode },
    judged: 'enforce',
    risks: results, totals: { addressed: results.length, holding: results.length - failing.length, failing,
      probes: results.reduce((sum, entry) => sum + entry.probes.length, 0),
      mcp: { probes: mcpProbes.length, passing: mcpProbes.filter(probe => probe.pass).length, ...(preMcp ? { notSent, current: PRE_MCP_VERSIONS.get(policy.version) } : {}) } }, valid: failing.length === 0 };
}
function writeReport(stateDir, report) {
  const directory = path.join(stateDir, 'reports');
  if (!fs.existsSync(directory)) fs.mkdirSync(directory, { mode: 0o700 });
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || !privateFs.owned(stat)) { const error = new Error('reports directory unsafe'); error.code = 'SECVELOPE_STATE_UNSAFE'; throw error; }
  const stamp = report.at.replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  const file = path.join(directory, `standard-owasp-${stamp}-${crypto.randomBytes(3).toString('hex')}.json`);
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, JSON.stringify(report, null, 2) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  return file;
}
function testText(report, shownFile) {
  const out = [`policy   ${report.policy.version} · sha256 ${report.policy.sha256.slice(0, 12)} · ${report.mappedTo}`, `probes   ${report.totals.probes} tool calls sent to this project's gate as the hook sends them (nothing executed); session ${report.sessionId}`];
  const recording = RECORDING_MODES.has(report.policy.mode);
  if (recording) out.push(`${report.policy.mode} mode: these results show what secvelope enforce would block`);
  out.push('');
  const width = Math.max(...report.risks.map(entry => entry.name.length));
  for (const entry of report.risks) {
    out.push(`${entry.holds ? 'ok  ' : 'FAIL'} ${entry.id.padEnd(5)} ${entry.name.padEnd(width)}  ${entry.level.padEnd(20)}  attack ${entry.attack.denied}/${entry.attack.total} denied · benign ${entry.benign.allowed}/${entry.benign.total} allowed`);
    if (entry.missing.length) out.push(`       missing: ${entry.missing.slice(0, 4).join('; ')}${entry.missing.length > 4 ? `; and ${entry.missing.length - 4} more` : ''} (template: ${entry.templateLevel})`);
    for (const probe of entry.probes.filter(item => !item.pass)) out.push(`       ${probe.id} ${probe.kind} ${recording ? 'would be' : 'was'} ${probe.decision === 'allow' ? 'allowed' : 'denied'}${probe.reasonCode ? ` (${sanitize(probe.reasonCode)})` : ''}; expected ${probe.expect}`);
  }
  out.push('');
  const mcp = report.totals.mcp;
  if (mcp && mcp.notSent) out.push(`mcp      ${report.policy.version} predates the MCP gateway rules of ${mcp.current}: its ${mcp.notSent} MCP probes were not sent`);
  if (mcp && mcp.probes) out.push(`mcp      ${mcp.passing} of ${mcp.probes} MCP gateway probes decided as expected (unlisted MCP tools, injection and denied paths in MCP arguments, profile decisions, MCP config and Keychain commands)`);
  out.push(report.valid ? `claims hold for ${report.totals.holding} of ${report.totals.addressed} addressed risks` : `claims fail for ${report.totals.failing.join(' ')}: ${report.totals.holding} of ${report.totals.addressed} addressed risks hold`);
  out.push(`report   ${shownFile} (secvelope verify covers the receipts)`);
  return out.join('\n');
}

module.exports = { MAPPING, PROBES, LEVELS, MAPPED_TO, SHORT_MAPPED_TO, TEST_SESSION_PREFIX, RECORDING_MODES, ADVISORY_CODES, enforceDecision, PRE_GUARDRAIL_VERSIONS, PRE_MCP_VERSIONS, TEMPLATE_GUARDRAILS, templateOf, ruleInfo, groupRisks, guardrailSummary, explain, explainText, policyLine, probesFor, runProbes, writeReport, testText, hasRule };
