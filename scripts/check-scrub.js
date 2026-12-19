// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { gateFiles, readTextOrFail, readPolicy, findScrubMatches, findStructuralMatches,
  opaqueId, commits, git, objectBytes, decodeText, readCommit, runCli, fail } = require('./lib/scan-utils');
function checkScrub(root) {
  const policy = readPolicy(root), findings = [];
  function scan(value, id) {
    for (const f of [...findScrubMatches(value, policy), ...findStructuralMatches(value)])
      findings.push({ rule: f.rule, fileId: opaqueId(id) });
  }
  for (const rel of gateFiles(root)) { scan(rel, rel); scan(readTextOrFail(root, rel), rel); }
  if (!process.argv.includes('--precommit')) {
    const seen = new Set();
    for (const id of commits(root)) {
      scan(readCommit(root, id).text, id);
      const rows = git(root, ['ls-tree', '-r', '-z', id]).toString('utf8').split('\0').filter(Boolean);
      for (const row of rows) {
        const m = /^(100644|100755) blob ([0-9a-f]{40})\t(.+)$/s.exec(row);
        if (!m) fail('historical-nonregular-artifact');
        scan(m[3], m[2]);
        if (!seen.has(m[2])) { scan(decodeText(objectBytes(root, 'blob', m[2])), m[2]); seen.add(m[2]); }
        if (seen.size > 20000) fail('history-bounds');
      }
    }
  }
  return findings;
}
if (require.main === module) runCli('scrub', checkScrub);
module.exports = { checkScrub };
