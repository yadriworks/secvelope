// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const { canonicalPath } = require('./canonical-path');
const { validatePolicy, normalizePolicy, freeze } = require('./schema');
const { resolveInheritance } = require('./inherit');
const { exceptionErrors } = require('../gate/exceptions');
function error(code) { const result = new Error(code); result.code = code; return result; }
function readPolicy(filename, root) {
  let fd;
  try {
    const canonical = canonicalPath(filename, { root });
    if (!canonical.ok || !canonical.contained || !canonical.leafExists) throw error('POLICY_LOAD_FAILED');
    const before = fs.statSync(canonical.resolved);
    if (!before.isFile() || before.size > 1048576) throw error('POLICY_LOAD_FAILED');
    fd = fs.openSync(canonical.resolved, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const opened = fs.fstatSync(fd);
    const again = canonicalPath(filename, { root });
    if (!opened.isFile() || before.dev !== opened.dev || before.ino !== opened.ino || opened.size > 1048576 ||
        !again.ok || !again.contained || again.resolved !== canonical.resolved) throw error('POLICY_LOAD_FAILED');
    const bytes = Buffer.alloc(1048577);
    let length = 0;
    for (;;) {
      const count = fs.readSync(fd, bytes, length, bytes.length - length, null);
      length += count;
      if (length > 1048576) throw error('POLICY_LOAD_FAILED');
      if (!count) break;
    }
    const content = bytes.subarray(0, length);
    const decoded = content.toString('utf8');
    if (!Buffer.from(decoded, 'utf8').equals(content)) throw error('POLICY_LOAD_FAILED');
    return JSON.parse(decoded);
  } catch (_) { throw error('POLICY_LOAD_FAILED'); }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch (_) { throw error('POLICY_LOAD_FAILED'); } } }
}
// The first validation error names the field and, for a mistyped one, the field it
// probably meant. It is about the caller's own policy and carries no policy values.
function invalid(validation) {
  const result = error('POLICY_INVALID');
  if (validation && validation.errors && validation.errors.length) result.detail = String(validation.errors[0]).slice(0, 300);
  return result;
}
// A hard entry only marks a deny the policy already states as self-protection:
// each one must also be listed in the matching deny list, so removing a deny
// can never leave a hard entry that silently stops denying.
const HARD_LISTS = [['read', policy => policy.dataAccess.readDeny, '/dataAccess/readDeny'], ['write', policy => policy.dataAccess.writeDeny, '/dataAccess/writeDeny'],
  ['bash', policy => policy.toolActions.bash.deny, '/toolActions/bash/deny'], ['tools', policy => policy.toolActions.denied, '/toolActions/denied']];
function hardErrors(policy) {
  if (!Object.hasOwn(policy, 'hard')) return [];
  const errors = [], hard = new Map(Object.entries(policy.hard));
  for (const [key, list, pointer] of HARD_LISTS) {
    const listed = new Set(list(policy));
    for (const [index, pattern] of (hard.get(key) || []).entries())
      if (!listed.has(pattern)) errors.push(`/hard/${key}/${index}: not listed in ${pointer}`);
  }
  return errors;
}
function loadPolicy(input, options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      Object.keys(options).some(key => !['root', 'resolveParent'].includes(key)) ||
      (Object.hasOwn(options, 'resolveParent') && typeof options.resolveParent !== 'function')) throw error('POLICY_INVALID');
  const object = typeof input === 'string' ? readPolicy(input, options.root) : input;
  try {
    const resolved = resolveInheritance(object, options.resolveParent);
    const first = validatePolicy(resolved);
    if (!first.valid) throw invalid(first);
    const policy = normalizePolicy(resolved);
    const second = validatePolicy(policy);
    if (!second.valid) throw invalid(second);
    const hard = hardErrors(policy);
    if (hard.length) throw invalid({ errors: hard });
    // An exact-match exception must be in its exact form and may not lift a
    // hard, built-in self-protection or secret entry (gate/exceptions.js).
    const exceptions = exceptionErrors(policy);
    if (exceptions.length) throw invalid({ errors: exceptions });
    return freeze(policy);
  } catch (caught) { throw caught && caught.code === 'POLICY_INVALID' && caught.detail ? caught : error('POLICY_INVALID'); }
}
module.exports = { loadPolicy };
