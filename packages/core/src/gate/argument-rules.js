// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Typed tool argument-value rules (toolActions.argumentRules) and human approval rules (approvals.rules).
// Evaluates numeric bounds (maxAmount/min/max/above), string allowlist/denylist, domain allowlist/denylist,
// record ID glob allowlists, bounded regex patterns, and required argument presence on any tool or MCP call.
const crypto = require('node:crypto');
const { globMatch } = require('../policy/glob');

const MAX_REGEX_LEN = 256;
const MAX_VALUE_LEN = 16384;

function ruleId(prefix, key) {
  return `R-${prefix}-${crypto.createHash('sha256').update(key).digest('hex').slice(0, 32)}`;
}

// Safely walks a dot-separated path (e.g. "recipient.email" or "amount") without computed member access.
function readDotPath(obj, dotPath) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { found: false, value: undefined };
  const parts = String(dotPath).split('.').filter(Boolean);
  if (!parts.length) return { found: false, value: undefined };
  let cur = obj;
  for (const part of parts) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return { found: false, value: undefined };
    const entries = new Map(Object.entries(cur));
    if (!entries.has(part)) return { found: false, value: undefined };
    cur = entries.get(part);
  }
  return { found: true, value: cur };
}

// Extracts a lowercase hostname from a URL, an email address, or a bare hostname.
function extractHost(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  if (/^https?:\/\//i.test(trimmed)) {
    try { return new URL(trimmed).hostname.toLowerCase() || null; } catch { return null; }
  }
  const at = trimmed.lastIndexOf('@');
  if (at > 0 && at < trimmed.length - 1 && !/\s/.test(trimmed)) {
    const domain = trimmed.slice(at + 1).toLowerCase();
    return /^[a-z0-9.-]+$/.test(domain) && domain.includes('.') ? domain : null;
  }
  const bare = trimmed.split('/')[0].split(':')[0].toLowerCase();
  return /^[a-z0-9.-]+$/.test(bare) && bare.includes('.') ? bare : null;
}

// Matches a hostname against an exact domain or wildcard (*.example.com).
function domainMatches(hostname, pattern) {
  if (!hostname || typeof pattern !== 'string') return false;
  const h = hostname.toLowerCase(), p = pattern.trim().toLowerCase();
  if (!p) return false;
  if (p.startsWith('*.')) {
    const suffix = p.slice(2);
    return h === suffix || h.endsWith(`.${suffix}`);
  }
  return h === p;
}

function toFiniteNumber(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '' && /^-?\d+(?:\.\d+)?$/.test(value.trim())) {
    const n = Number(value.trim());
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function safeRegex(pattern) {
  if (typeof pattern !== 'string' || !pattern || pattern.length > MAX_REGEX_LEN) return null;
  try { return new RegExp(pattern); } catch { return null; }
}

function checkConstraint(rule, found, value) {
  if (rule.required === true && (!found || value === null || value === undefined || value === '')) {
    return 'required argument is missing';
  }
  if (!found || value === null || value === undefined) return null;

  const upper = typeof rule.maxAmount === 'number' ? rule.maxAmount : (typeof rule.max === 'number' ? rule.max : null);
  const lower = typeof rule.min === 'number' ? rule.min : null;
  const above = typeof rule.above === 'number' ? rule.above : null;
  if (upper !== null || lower !== null || above !== null) {
    const num = toFiniteNumber(value);
    if (num === null) return 'argument must be a valid number';
    if (upper !== null && num > upper) return `value ${num} exceeds maximum ${upper}`;
    if (lower !== null && num < lower) return `value ${num} is below minimum ${lower}`;
    if (above !== null && num > above) return `value ${num} exceeds threshold ${above}`;
  }

  const str = typeof value === 'string' ? value : (typeof value === 'number' || typeof value === 'boolean' ? String(value) : null);

  if (Array.isArray(rule.denylist) && rule.denylist.length) {
    if (str !== null && rule.denylist.includes(str)) return 'argument value is denied by denylist';
  }
  if (Array.isArray(rule.allowlist) && rule.allowlist.length) {
    if (str === null || !rule.allowlist.includes(str)) return 'argument value is not in allowlist';
  }

  if (Array.isArray(rule.deniedDomains) && rule.deniedDomains.length) {
    const host = extractHost(str);
    if (host && rule.deniedDomains.some(d => domainMatches(host, d))) return `domain ${host} is denied`;
  }
  if (Array.isArray(rule.allowedDomains) && rule.allowedDomains.length) {
    const host = extractHost(str);
    if (!host || !rule.allowedDomains.some(d => domainMatches(host, d))) return 'domain is not in allowedDomains';
  }

  if (Array.isArray(rule.allowedRecordIds) && rule.allowedRecordIds.length) {
    if (str === null || !rule.allowedRecordIds.some(pat => globMatch(str, pat, { commandMode: true }))) {
      return 'record id is not in allowedRecordIds';
    }
  }

  if (typeof rule.pattern === 'string') {
    const re = safeRegex(rule.pattern);
    if (!re || str === null || str.length > MAX_VALUE_LEN || !re.test(str)) return 'argument does not match required pattern';
  }
  if (typeof rule.denyPattern === 'string') {
    const re = safeRegex(rule.denyPattern);
    if (re && str !== null && str.length <= MAX_VALUE_LEN && re.test(str)) return 'argument matches denied pattern';
  }

  return null;
}

function evaluateArgumentRules(policy, call, { approvalGranted = false } = {}) {
  const toolName = call && typeof call.toolName === 'string' ? call.toolName : '';
  const input = call && call.toolInput && typeof call.toolInput === 'object' ? call.toolInput : {};
  const argRules = policy && policy.toolActions && Array.isArray(policy.toolActions.argumentRules) ? policy.toolActions.argumentRules : [];

  for (let index = 0; index < argRules.length; index += 1) {
    const rule = argRules.at(index);
    if (!rule || typeof rule.tool !== 'string') continue;
    if (!globMatch(toolName, rule.tool, { commandMode: true })) continue;
    const { found, value } = readDotPath(input, rule.argument);
    const violation = checkConstraint(rule, found, value);
    if (!violation) continue;
    const action = rule.action === 'approval-required' ? 'approval-required' : 'deny';
    if (action === 'approval-required' && approvalGranted) continue;
    return {
      decision: action,
      reasonCode: action === 'approval-required' ? 'APPROVAL_REQUIRED' : 'ARGUMENT_DENY',
      layer: 'policy',
      ruleId: ruleId(action === 'approval-required' ? 'approval' : 'argRule', `${index}:${rule.tool}:${rule.argument}`),
      policyPointer: `/toolActions/argumentRules/${index}`,
      reason: rule.reason || violation,
    };
  }

  // Evaluate top-level policy.approvals.rules when not already approved by a human token.
  const approvalRules = policy && policy.approvals && Array.isArray(policy.approvals.rules) ? policy.approvals.rules : [];
  if (!approvalGranted) {
    for (let index = 0; index < approvalRules.length; index += 1) {
      const rule = approvalRules.at(index);
      if (!rule || typeof rule.tool !== 'string') continue;
      if (!globMatch(toolName, rule.tool, { commandMode: true })) continue;
      let triggered = false;
      if (typeof rule.command === 'string') {
        const cmd = typeof input.command === 'string' ? input.command : '';
        if (cmd && globMatch(cmd, rule.command, { commandMode: true })) triggered = true;
      } else if (typeof rule.argument === 'string') {
        const { found, value } = readDotPath(input, rule.argument);
        if (checkConstraint(rule, found, value) !== null) triggered = true;
      } else {
        // Tool-level approval rule (matches any call to that tool)
        triggered = true;
      }
      if (triggered) {
        return {
          decision: 'approval-required',
          reasonCode: 'APPROVAL_REQUIRED',
          layer: 'policy',
          ruleId: ruleId('approval', `${index}:${rule.tool}:${rule.argument || rule.command || '*'}`),
          policyPointer: `/approvals/rules/${index}`,
          reason: rule.reason || 'Human approval required by policy.',
        };
      }
    }
  }

  return null;
}

module.exports = { evaluateArgumentRules, extractHost, domainMatches, readDotPath };
