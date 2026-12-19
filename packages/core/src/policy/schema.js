// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Private admission rules are independent of the editable exported editor schema.
// The pattern reference below is checked with the exact UTF-16 predicate.
const schema = freeze({"$schema":"http://json-schema.org/draft-07/schema#","title":"Ringwall complete policy","description":"Complete policy admission. Resolve inheritance explicitly before validation. No gate or enforcement is provided by this schema.","type":"object","additionalProperties":false,"properties":{"schemaVersion":{"const":"1.0"},"version":{"type":"string","minLength":1,"pattern":"^(?:[\\u0001-\\uD7FF\\uE000-\\uFFFF]|[\\u{10000}-\\u{10FFFF}])*$"},"description":{"type":"string","pattern":"^(?:[\\u0001-\\uD7FF\\uE000-\\uFFFF]|[\\u{10000}-\\u{10FFFF}])*$"},"agentId":{"type":"string","minLength":1,"pattern":"^(?:[\\u0001-\\uD7FF\\uE000-\\uFFFF]|[\\u{10000}-\\u{10FFFF}])*$"},"mode":{"enum":["frozen","enforce","audit","shadow","dry-run"]},"identity":{"type":"object","additionalProperties":false,"properties":{"role":{"type":"string","minLength":1,"pattern":"^(?:[\\u0001-\\uD7FF\\uE000-\\uFFFF]|[\\u{10000}-\\u{10FFFF}])*$"},"environmentScope":{"type":"array","items":{"type":"string","minLength":1,"pattern":"^(?:[\\u0001-\\uD7FF\\uE000-\\uFFFF]|[\\u{10000}-\\u{10FFFF}])*$"},"minItems":1},"authorityLevel":{"enum":["read-only","monitor-only","advisory-only","analyst","deploy-uat-only","standard"]},"allowedPersonas":{"type":"array","items":{"type":"string","minLength":1,"pattern":"^(?:[\\u0001-\\uD7FF\\uE000-\\uFFFF]|[\\u{10000}-\\u{10FFFF}])*$"}},"dataClassification":{"type":"string","minLength":1,"pattern":"^(?:[\\u0001-\\uD7FF\\uE000-\\uFFFF]|[\\u{10000}-\\u{10FFFF}])*$"}},"required":["role"]},"dataAccess":{"type":"object","additionalProperties":false,"properties":{"readAllow":{"$ref":"#/definitions/patterns"},"readDeny":{"$ref":"#/definitions/patterns"},"writeAllow":{"$ref":"#/definitions/patterns"},"writeDeny":{"$ref":"#/definitions/patterns"},"readExceptions":{"$ref":"#/definitions/exceptions"},"writeExceptions":{"$ref":"#/definitions/exceptions"},"requireExplicitAllow":{"type":"boolean"},"allowCreate":{"type":"boolean"},"agentState":{"$ref":"#/definitions/agentState"}}},"toolActions":{"type":"object","additionalProperties":false,"properties":{"allowed":{"$ref":"#/definitions/patterns"},"denied":{"$ref":"#/definitions/patterns"},"bash":{"type":"object","additionalProperties":false,"properties":{"allow":{"$ref":"#/definitions/patterns"},"deny":{"$ref":"#/definitions/patterns"},"exceptions":{"$ref":"#/definitions/exceptions"}}},"api":{"type":"object","additionalProperties":false,"properties":{"allow":{"$ref":"#/definitions/patterns"},"deny":{"$ref":"#/definitions/patterns"}}},"edit":{"type":"object","additionalProperties":false,"properties":{"allowPaths":{"$ref":"#/definitions/patterns"},"denyPaths":{"$ref":"#/definitions/patterns"}}}}},"unknownTools":{"oneOf":[{"enum":["deny","audit"]},{"type":"object","additionalProperties":false,"required":["mcp","other"],"properties":{"mcp":{"enum":["deny","audit"]},"other":{"enum":["deny","audit"]}}}]},"subprocessPolicy":{"enum":["deny","audit"]},"contentGuardrails":{"description":"Fixed local content checks of every tool input. With provider alone every family denies (the original form). A family key sets that family: deny blocks, audit records only, and pii egress blocks only calls that can send data off the machine and records the rest. An absent family key in the per-family form denies.","type":"object","additionalProperties":false,"properties":{"provider":{"const":"local"},"injection":{"enum":["deny","audit"]},"unsafe":{"enum":["deny","audit"]},"pii":{"enum":["deny","egress","audit"]}},"required":["provider"]},"hard":{"description":"Self-protection entries, which deny in every mode (audit, shadow and dry-run included). Each entry must also be listed in the matching deny list: read in dataAccess.readDeny, write in dataAccess.writeDeny, bash in toolActions.bash.deny and tools in toolActions.denied. Ringwall adds a fixed built-in set of its own that a policy cannot remove.","type":"object","additionalProperties":false,"properties":{"read":{"$ref":"#/definitions/patterns"},"write":{"$ref":"#/definitions/patterns"},"bash":{"$ref":"#/definitions/patterns"},"tools":{"$ref":"#/definitions/patterns"}}}},"required":["agentId","identity","dataAccess","toolActions"],"definitions":{"pattern":{"type":"string"},"patterns":{"type":"array","items":{"$ref":"#/definitions/pattern"}},"exceptions":{"description":"Exact-match exceptions to this policy's own deny patterns: readExceptions and writeExceptions hold canonical project-relative paths, bash.exceptions holds whole command lines, each compared case and all. An exception never lifts a hard, built-in self-protection or secret entry; a policy where one would is refused when it loads.","type":"array","items":{"$ref":"#/definitions/pattern"}},"agentState":{"description":"Optional explicitly enrolled agent-state folders. Absent or false is off.","oneOf":[{"const":false},{"type":"object","additionalProperties":false,"required":["project"],"properties":{"project":{"$ref":"#/definitions/agentStatePath"},"tasks":{"$ref":"#/definitions/agentStateRoot"},"projects":{"$ref":"#/definitions/agentStateRoot"},"plans":{"$ref":"#/definitions/agentStateRoot"}},"anyOf":[{"type":"object","required":["tasks"],"properties":{"tasks":{"type":"string"}}},{"type":"object","required":["projects"],"properties":{"projects":{"type":"string"}}},{"type":"object","required":["plans"],"properties":{"plans":{"type":"string"}}}]}]},"agentStateRoot":{"oneOf":[{"const":false},{"$ref":"#/definitions/agentStatePath"}]},"agentStatePath":{"type":"string","pattern":"^(?:/(?!\\.\\.?(?:/|$))[^\\u0000-\\u001F\\u007F-\\u009F/\\\\$%<>{}*?\\[\\]~\\uD800-\\uDFFF]+)+$"}}});
const definitions = new Map(Object.entries(schema.definitions));
// The editor schema's agent-state path pattern, run as a standard validator runs it.
const AGENT_STATE_PATH = new RegExp(definitions.get('agentStatePath').pattern, 'u');
const own = (value, key) => Object.hasOwn(value, key);
const pointer = value => value.replace(/~/g, '~0').replace(/\//g, '~1');
// Edit distance, used only to suggest the known field a mistyped one most likely meant.
function distance(a, b) {
  let row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next.push(Math.min(row.at(j) + 1, next.at(j - 1) + 1, row.at(j - 1) + (a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1)));
    row = next;
  }
  return row.at(-1);
}
function suggest(key, fields) {
  let best = null, bestDistance = 3;
  for (const known of fields.keys()) { const d = distance(key, known); if (d < bestDistance) { best = known; bestDistance = d; } }
  return best === null ? '' : `; did you mean "${best}"?`;
}
function validateNode(value, rule, location, errors, partial) {
  const fail = message => errors.push(`${location || '/'}: ${message}`);
  if (rule.$ref) {
    if (rule.$ref === '#/definitions/pattern') {
      if (typeof value !== 'string' || !value.length || value.length > 2048 || !value.isWellFormed() || value.includes('\0')) fail('expected a nonempty well-formed glob of at most 2048 UTF-16 units');
      return;
    }
    if (rule.$ref === '#/definitions/agentStatePath') {
      if (typeof value !== 'string' || !value.isWellFormed() || !AGENT_STATE_PATH.test(value)) fail('expected an absolute path without empty, dot or template components');
      return;
    }
    return validateNode(value, definitions.get(rule.$ref.slice('#/definitions/'.length)), location, errors, partial);
  }
  if (rule.oneOf) {
    const forms = rule.oneOf.filter(option => { const found = []; validateNode(value, option, location, found, partial); return !found.length; });
    if (forms.length !== 1) fail('expected one of the supported forms');
    return;
  }
  if (own(rule, 'const') && value !== rule.const) { fail(`unsupported value; expected ${JSON.stringify(rule.const)}`); return; }
  if (rule.enum && !rule.enum.includes(value)) { fail('unsupported enum value'); return; }
  if (rule.type === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value)) { fail('expected an object'); return; }
    const fields = new Map(Object.entries(rule.properties));
    for (const [key, item] of Object.entries(value)) {
      if (location === '' && key === 'extends') {
        if (partial) { if (typeof item !== 'string' || !item.trim() || !item.isWellFormed() || item.includes('\0')) fail('invalid inheritance reference'); }
        else fail('unresolved inheritance');
      } else if (!fields.has(key)) errors.push(`${location}/${pointer(key)}: unknown field in schema ${schema.properties.schemaVersion.const}${suggest(key, fields)}`);
      else validateNode(item, fields.get(key), `${location}/${pointer(key)}`, errors, partial);
    }
    if (!partial) for (const key of rule.required || []) if (!own(value, key)) errors.push(`${location}/${pointer(key)}: required`);
    // A complete object must hold one of the listed properties in the listed form
    // (agentState: at least one enabled root). Fragments are checked after inheritance.
    const present = new Map(Object.entries(value));
    if (!partial && rule.anyOf && !rule.anyOf.some(option => option.required.every(key => own(value, key)) &&
        Object.entries(option.properties).every(([key, item]) => { const found = []; validateNode(present.get(key), item, location, found, partial); return !found.length; })))
      fail('expected at least one enabled property');
  } else if (rule.type === 'array') {
    if (!Array.isArray(value)) { fail('expected an array'); return; }
    if (rule.minItems !== undefined && value.length < rule.minItems) fail('array must not be empty');
    for (const [index, item] of value.entries()) validateNode(item, rule.items, `${location}/${index}`, errors, partial);
  } else if (rule.type === 'string') {
    if (typeof value !== 'string' || !value.isWellFormed() || value.includes('\0') || (rule.minLength && !value.length)) fail('expected a well-formed string');
  } else if (rule.type === 'boolean' && typeof value !== 'boolean') fail('expected a boolean');
}
function validatePolicy(policy) {
  const errors = [];
  try { validateNode(policy, schema, '', errors, false); }
  catch (_) { errors.push('/: invalid policy value'); }
  return { valid: errors.length === 0, errors, warnings: [] };
}
function validateFragment(policy) {
  const errors = [];
  try { validateNode(policy, schema, '', errors, true); }
  catch (_) { errors.push('/: invalid policy fragment'); }
  return { valid: errors.length === 0, errors, warnings: [] };
}
function clone(value) {
  if (Array.isArray(value)) return value.map(clone);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, clone(item)]));
  return value;
}
function freeze(value) {
  if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); }
  return value;
}
function normalizePolicy(input) {
  const policy = clone(input);
  const data = policy.dataAccess || {};
  const tools = policy.toolActions || {};
  return { ...policy, schemaVersion: policy.schemaVersion ?? '1.0', mode: policy.mode ?? 'audit',
    unknownTools: policy.unknownTools ?? 'deny', subprocessPolicy: policy.subprocessPolicy ?? 'deny',
    identity: { ...policy.identity, environmentScope: policy.identity?.environmentScope ?? ['development'] },
    dataAccess: { ...data, readAllow: data.readAllow ?? [], readDeny: data.readDeny ?? [], writeAllow: data.writeAllow ?? [], writeDeny: data.writeDeny ?? [], requireExplicitAllow: data.requireExplicitAllow ?? true, allowCreate: data.allowCreate ?? false },
    toolActions: { ...tools, allowed: tools.allowed ?? [], denied: tools.denied ?? [],
      // bash.exceptions is kept only when written, so a policy without it keeps its digest.
      bash: { allow: tools.bash?.allow ?? [], deny: tools.bash?.deny ?? [], ...(tools.bash && Object.hasOwn(tools.bash, 'exceptions') ? { exceptions: tools.bash.exceptions } : {}) },
      api: { allow: tools.api?.allow ?? [], deny: tools.api?.deny ?? [] },
      edit: { allowPaths: tools.edit?.allowPaths ?? [], denyPaths: tools.edit?.denyPaths ?? [] } } };
}
module.exports = { validatePolicy, validateFragment, normalizePolicy, clone, freeze };
