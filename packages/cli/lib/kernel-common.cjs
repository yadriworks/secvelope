// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Leaf helpers shared by the kernel modules. This file requires Node builtins only.
const crypto = require('node:crypto');
// publicMessage/publicNext name the exact file when the refusal is about one.
function refuse(code, detail, publicMessage, publicNext) {
  throw Object.assign(new Error(code), {code}, detail ? {detail} : {}, publicMessage ? {publicMessage} : {}, publicNext ? {publicNext} : {});
}
const sha = value => crypto.createHash('sha256').update(value).digest('hex');
function beneath(value,root) { return value === root || value.startsWith(root + '/') || (process.platform === 'win32' && value.startsWith(root + '\\')); }
function insistSuccess(result, code) { if (result.exitCode !== 0) refuse(code); return result.stdout.trim(); }
const under =(rel, prefix) => prefix === '' || beneath(rel,prefix);
const collapse = list => [...new Set(list)].sort((a,b) => a.length - b.length).reduce((kept,prefix) => kept.some(outer => under(prefix,outer)) ? kept : [...kept,prefix],[]);
// The folder part of a pattern before its first wildcard: '' for "**", 'src'
// for "src/**/*.js"; null for a pattern without wildcards (a single file).
function literalPrefix(pattern) {
  const parts = pattern.split('/');
  const at = parts.findIndex(part => /[?*[\]{}]/.test(part));
  return at === -1 ? null : parts.slice(0,at).join('/');
}
module.exports = { refuse, sha, beneath, insistSuccess, under, collapse, literalPrefix };
