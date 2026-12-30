// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { gateFiles, readTextOrFail, readPolicy, findScrubMatches, findStructuralMatches,
  opaqueId, commits, git, objectBytes, decodeText, readCommit, runCli, fail } = require('./lib/scan-utils');
// A blob that is not in HEAD's tree and is not text (a NUL byte, invalid UTF-8) is
// scanned as Latin-1 instead of failing the gate: a file committed by mistake and
// later deleted, such as a Python bytecode cache, stays in history and cannot be
// removed without rewriting it. Its bytes are still searched for every scrub
// literal and structural pattern. Binary or non-LF content in HEAD still fails.
function decodeHistoryBlob(buf) {
  if (buf.length > 512 * 1024) return decodeText(buf);
  if (!buf.includes(0)) {
    try { return decodeText(buf); } catch (error) { if (error.message !== 'unsupported-artifact') throw error; }
  }
  return buf.toString('latin1');
}
function checkScrub(root) {
  const policy = readPolicy(root), findings = [];
  function scan(value, id) {
    for (const f of [...findScrubMatches(value, policy), ...findStructuralMatches(value)])
      findings.push({ rule: f.rule, fileId: opaqueId(id) });
  }
  const current = gateFiles(root);
  for (const rel of current) { scan(rel, rel); scan(readTextOrFail(root, rel), rel); }
  if (!process.argv.includes('--precommit')) {
    // The index may include additions or deletions. Classify HEAD blobs from its own complete tree.
    const inHead = new Set();
    for (const row of git(root, ['ls-tree', '-r', '-z', 'HEAD']).toString('utf8').split('\0').filter(Boolean)) {
      const m = /^(100644|100755) blob ([0-9a-f]{40})\t(.+)$/s.exec(row);
      if (!m) fail('historical-nonregular-artifact');
      inHead.add(m[2]);
    }
    const seen = new Set();
    for (const id of commits(root)) {
      scan(readCommit(root, id).text, id);
      const rows = git(root, ['ls-tree', '-r', '-z', id]).toString('utf8').split('\0').filter(Boolean);
      for (const row of rows) {
        const m = /^(100644|100755) blob ([0-9a-f]{40})\t(.+)$/s.exec(row);
        if (!m) fail('historical-nonregular-artifact');
        scan(m[3], m[2]);
        if (!seen.has(m[2])) { scan((inHead.has(m[2]) ? decodeText : decodeHistoryBlob)(objectBytes(root, 'blob', m[2])), m[2]); seen.add(m[2]); }
        if (seen.size > 20000) fail('history-bounds');
      }
    }
  }
  return findings;
}
if (require.main === module) runCli('scrub', checkScrub);
module.exports = { checkScrub };
