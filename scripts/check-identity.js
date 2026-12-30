// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { commits, readCommit, readPolicy, findScrubMatches, findStructuralMatches,
  opaqueId, git, runCli, fail } = require('./lib/scan-utils');
// One scope: the release, every commit reachable from HEAD through any parent
// (`commits`). That is the history a release ships. On each such commit the object
// is re-hashed, decoded and parsed, its author and committer must be YadriWorks
// <support@yadriworks.ai>, and its full text is scanned for scrub literals, machine
// paths and internal tickets; a finding on HEAD or on any ancestor, merged side
// branches included, fails. A ref that HEAD does not contain, such as a remote
// dependency-bump branch, cannot ship and is not checked.
// The release scope must be complete: a shallow or grafted history hides ancestors,
// so the gate refuses it rather than check part of the release.
function releaseCommits(root, all) {
  if (git(root, ['rev-parse', '--is-shallow-repository']).toString('utf8').trim() !== 'false') fail('incomplete-history');
  const grafts = git(root, ['rev-parse', '--path-format=absolute', '--git-path', 'info/grafts']).toString('utf8').trim();
  let grafted = true;
  try { fs.lstatSync(path.resolve(grafts)); }
  catch (e) { if (e.code !== 'ENOENT') throw e; grafted = false; }
  if (grafted) fail('incomplete-history');
  const ids = git(root, ['rev-list', 'HEAD', '--']).toString('utf8').trim().split('\n');
  if (!ids.length || ids.some(s => !/^[0-9a-f]{40}$/.test(s) || !all.has(s))) fail('history-bounds');
  return new Set(ids);
}
function checkIdentity(root) {
  const policy = readPolicy(root), findings = [];
  const all = commits(root), release = releaseCommits(root, new Set(all));
  for (const id of all) {
    const c = readCommit(root, id);
    if (release.has(id)) {
      for (const [field, value] of [['author', c.author], ['committer', c.committer]]) {
        const expected = new RegExp(`^${field} YadriWorks <support@yadriworks\\.ai> [0-9]+ [+-][0-9]{4}$`);
        if (!expected.test(value)) findings.push({ rule: field, fileId: opaqueId(id) });
      }
    }
    for (const f of [...findScrubMatches(c.text, policy), ...findStructuralMatches(c.text)])
      findings.push({ rule: f.rule, fileId: opaqueId(id) });
  }
  return findings;
}
if (require.main === module) runCli('identity', checkIdentity);
module.exports = { checkIdentity };
