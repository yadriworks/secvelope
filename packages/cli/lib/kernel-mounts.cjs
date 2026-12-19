// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The mount planner: which folders and files the run mounts read-write, which private state is masked,
// and whether the plan fits the container runtime's mount label.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { refuse, under, collapse, literalPrefix } = require('./kernel-common.cjs');
function planMounts({ root, files, directories, privateState, creationRoots, writableFiles, writeAllow, listingRoots }) {
  // Writes are mounted per folder, not per file: the folder a writeAllow
  // pattern names (the project root for "**") is mounted read-write and
  // Landlock still limits writes to the granted files inside it.
  const writePrefixes = writeAllow.map(literalPrefix).filter(prefix => prefix !== null && directories.has(prefix));
  const wanted = [...creationRoots], literalFiles = [];
  for (const rel of writableFiles) {
    const prefix = writePrefixes.filter(candidate => candidate !== rel && under(rel,candidate)).sort((a,b) => a.length - b.length).at(0);
    if (prefix === undefined) literalFiles.push(rel); else wanted.push(prefix);
  }
  const writeDirectories = collapse(wanted);
  const writeFiles = literalFiles.filter(rel => !writeDirectories.some(prefix => under(rel,prefix)));
  // A folder is mounted read-write only when it holds no denied or withheld
  // file and no private state. Landlock does not mediate chmod, utimes or
  // extended attributes, and on a case-insensitive host a second spelling of
  // a name reaches the same file, so a guarded file must sit under a
  // read-only parent. A write folder that holds guarded files is split into
  // its clean subfolders plus one read-write mount per writable file directly
  // inside it; the guarded files stay on the read-only project mount.
  const parentOf = rel => rel.lastIndexOf('/') > 0 ? rel.slice(0,rel.lastIndexOf('/')) : '';
  const ancestors = rel => { const out = ['']; for (let at = rel.lastIndexOf('/'); at > 0; at = rel.lastIndexOf('/',at - 1)) out.push(rel.slice(0,at)); return out; };
  const holdsGuarded = new Set(), holdsWritable = new Set(creationRoots.flatMap(prefix => [prefix,...ancestors(prefix)]));
  for (const file of files) for (const dir of ancestors(file.rel)) { if (file.guarded) holdsGuarded.add(dir); if (file.write) holdsWritable.add(dir); }
  for (const rel of privateState) for (const dir of [rel,...ancestors(rel)]) holdsGuarded.add(dir);
  const childDirectories = new Map();
  for (const dir of directories) if (dir) childDirectories.set(parentOf(dir),[...(childDirectories.get(parentOf(dir)) || []),dir]);
  const mountDirectories = [], mountFiles = [...writeFiles];
  const split = dir => {
    if (!holdsGuarded.has(dir)) { mountDirectories.push(dir); return; }
    const owner = creationRoots.find(prefix => under(dir,prefix));
    if (owner !== undefined) {
      const file = files.find(entry => entry.guarded && under(entry.rel,dir));
      refuse('KERNEL_CREATION_DENY_CONFLICT', {prefix: owner, pattern: file ? file.rel : dir, kind: 'write', file: file ? file.rel : dir});
    }
    for (const child of childDirectories.get(dir) || []) if (holdsWritable.has(child)) split(child);
    for (const file of files) if (file.write && parentOf(file.rel) === dir) mountFiles.push(file.rel);
  };
  for (const dir of writeDirectories) split(dir);
  const writable = rel => mountDirectories.some(prefix => under(rel,prefix));
  // Private state under a listable folder is hidden behind an empty read-only
  // folder that nobody in the run can open.
  const privateMasks = privateState.filter(rel => listingRoots.some(prefix => under(rel,prefix)) || writable(rel));
  for (const rel of privateMasks) {
    const stat = fs.lstatSync(path.join(root,rel));
    if (!stat.isDirectory() || stat.isSymbolicLink()) refuse('KERNEL_TOPOLOGY_UNSUPPORTED');
    if (rel.includes(':')) refuse('KERNEL_PATH_INVALID');
  }
  // The container runtime records every mount in one label of at most 4096
  // bytes; a plan that does not fit is refused rather than weakened.
  const cost = rel => 2 * (root.length + rel.length) + 150;
  const base = cost('') + 2 * os.homedir().length + 200;
  const total = [...mountDirectories.filter(Boolean),...mountFiles,...privateMasks].reduce((sum,rel) => sum + cost(rel),base);
  const mountCount = mountDirectories.filter(Boolean).length + mountFiles.length + privateMasks.length;
  if (total > 3600) refuse('KERNEL_MOUNT_LIMIT', {mounts: mountCount},
    `This run needs ${mountCount} separate mounts (write folders, and writable files that share a folder with denied files), more than the container runtime can record.`);
  return { writeDirectories: mountDirectories, writeFiles: mountFiles, masks: [], privateMasks, droppedMasks: 0 };
}
module.exports = { planMounts };
