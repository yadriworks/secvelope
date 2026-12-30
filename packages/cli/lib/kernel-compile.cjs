// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The policy-to-rules compiler: policy checks, the project walk, per-file rules, creation and listing
// rules, then the mount plan (kernel-mounts.cjs) and the rule limit.
const fs = require('node:fs');
const path = require('node:path');
const { loadPolicy, glob, selfProtection } = require('@yadriworks/secvelope-core');
const { refuse, beneath, collapse, literalPrefix } = require('./kernel-common.cjs');
const { planMounts } = require('./kernel-mounts.cjs');
// Never grant access to private state from current or earlier installations.
const PRIVATE_DIRS = new Set(['.secvelope', '.ringwall']);
// Entries the project walk examines before it refuses, and the file count at which a provably clean
// folder is granted by one directory rule instead of one rule per file. Smaller folders keep per-file
// rules and the 4,096-rule limit.
const TREE_ENTRY_LIMIT = 500000;
const COMPACT_MIN_FILES = 8192;
function isPrivateDir(name) { return PRIVATE_DIRS.has(name); }
function cleanRelative(value) {
  if (typeof value !== 'string' || !value || value.startsWith('/') || /[\x00-\x1f\x7f%\\\u2028\u2029\u202a-\u202e\u2066-\u2069]/.test(value) || value.normalize('NFC') !== value ||
      value.split('/').some(part => part === '..' || part === '.')) refuse('KERNEL_POLICY_PATH_UNSUPPORTED');
  return value;
}
function literalSubtree(pattern) {
  if (!pattern.endsWith('/**')) return null;
  const prefix = pattern.slice(0,-3);
  return prefix && !/[?*]/.test(prefix) ? prefix : null;
}
// No caller today; kept unchanged and unexported.
function intersects(prefix, pattern) {
  const subtree = literalSubtree(pattern);
  if (subtree) return beneath(prefix,subtree) || beneath(subtree,prefix);
  if (/[?*]/.test(pattern)) return true; // Unknown overlap is a refusal, never a grant.
  return beneath(pattern,prefix) || pattern === prefix;
}
function compileRules(root, rawPolicy, {allowCreation = false, isolateClaude = false, literalListings = false} = {}) {
  const policy = loadPolicy(rawPolicy);
  if (policy.mode !== 'enforce') refuse('KERNEL_ENFORCE_MODE_REQUIRED');
  // Exact-match exceptions are decided per call by the tool-call gate. The kernel compiles deny
  // patterns to mounts and has no exact-target form, so a policy that lists any is refused, never
  // compiled with its exceptions dropped (which would deny what the gate allows) or applied loosely.
  if ([policy.dataAccess.readExceptions, policy.dataAccess.writeExceptions, policy.toolActions.bash.exceptions].some(list => Array.isArray(list) && list.length))
    refuse('KERNEL_POLICY_EXCEPTIONS_UNSUPPORTED');
  if (!policy.identity.environmentScope.includes('development')) refuse('KERNEL_ENVIRONMENT_SCOPE');
  if (policy.identity.dataClassification || policy.identity.allowedPersonas?.length)
    refuse('KERNEL_POLICY_CONTROL_UNSUPPORTED');
  // Content guardrails read tool-call input in the hook; the kernel sees file access, never content.
  // A policy with them still runs, and the result names them as not applied inside the run
  // (hookOnly), so secvelope run and secvelope policy say so instead of dropping them silently.
  const hookOnly = policy.contentGuardrails ? ['contentGuardrails'] : [];
  const readOnly = policy.identity.authorityLevel === 'read-only';
  if (policy.identity.authorityLevel && !['read-only','standard'].includes(policy.identity.authorityLevel))
    refuse('KERNEL_POLICY_CONTROL_UNSUPPORTED');
  // An absolute <folder>/** allow is an external grant (secvelope init writes them for Claude Code's task
  // folder and the OS temp folder). The run mounts only the project, so such a grant gives nothing there:
  // it is dropped, never refused. Every other absolute pattern, and every absolute deny, still refuses.
  const externalGrant = pattern => {
    if (typeof pattern !== 'string' || !path.isAbsolute(pattern) || !pattern.endsWith('/**')) return false;
    const prefix = pattern.slice(0,-3);
    return Boolean(prefix) && prefix !== path.parse(prefix).root && !prefix.includes('*') && !prefix.includes('?');
  };
  const inProject = patterns => (patterns || []).filter(pattern => !externalGrant(pattern));
  const access = {...policy.dataAccess, readAllow: inProject(policy.dataAccess.readAllow), writeAllow: inProject(policy.dataAccess.writeAllow)};
  const editAllowPaths = inProject(policy.toolActions.edit.allowPaths);
  for (const [field,patterns] of Object.entries(access))
    if (['readAllow','readDeny','writeAllow','writeDeny','editAllow','editDeny'].includes(field))
      for (const pattern of patterns || []) cleanRelative(pattern);
  // Self-protection compiles like any deny: the policy's hard entries are
  // already in its deny lists (policy load checks it), and the built-in
  // project entries are added here. The built-in home entries (~/) lie
  // outside the project mount, so the run cannot reach them anyway.
  const hardWrite = [...(policy.hard && policy.hard.write || []), ...selfProtection.projectEntries('write')];
  const readDeny = [...new Set([...access.readDeny, ...[...PRIVATE_DIRS].flatMap(name => [name + '/**', '**/' + name + '/**']), ...selfProtection.projectEntries('read')])];
  const writeAllow = readOnly ? [] : [...access.writeAllow, ...editAllowPaths];
  const writeDeny = [...new Set([...readDeny, ...access.writeDeny, ...hardWrite, ...policy.toolActions.edit.denyPaths])];
  for (const pattern of [...writeAllow,...writeDeny]) cleanRelative(pattern);
  const readDenySet = new Set(readDeny), writeDenyRest = writeDeny.filter(pattern => !readDenySet.has(pattern));
  // Every pattern that can reach a match is validated here, up front, by the canonical glob guards
  // (a malformed pattern throws whether or not any file exists or an earlier pattern matches).
  for (const pattern of [...access.readAllow,...writeAllow,...readDeny,...writeDeny]) glob.compileGlobProgram(pattern);
  // Prefilter: for simple ASCII patterns compared with printable ASCII text, each nonempty literal run
  // between '*', '?' or '/' must occur in the text (case-folded for denies, as the canonical matcher
  // folds ASCII). It only ever skips a comparison that cannot match; every possible match, and every
  // non-ASCII, control-character or unusual input, is decided by glob.globMatch.
  const SIMPLE_PATTERN = /^[A-Za-z0-9._\-/*?]+$/, PLAIN_TEXT = /^[\x20-\x5b\x5d-\x7e]*$/;
  const compiledPatterns = new Map();
  const patternEntry = (pattern, deny) => {
    const key = (deny ? 'd' : 'a') + pattern;
    let entry = compiledPatterns.get(key);
    if (entry === undefined) {
      const simple = SIMPLE_PATTERN.test(pattern) && !pattern.startsWith('./') && !pattern.includes('//') && !pattern.endsWith('/');
      const runs = simple ? pattern.split(/[*?/]+/).filter(run => run.length > 0).map(run => deny ? run.toLowerCase() : run) : [];
      entry = {pattern, runs, anyDepth: pattern.startsWith('**/'), options: deny ? {caseInsensitive:true} : {caseInsensitive:false}, deny};
      compiledPatterns.set(key,entry);
    }
    return entry;
  };
  // One context per filename: the joined absolute path and the lowercase forms are computed once.
  const context = name => ({name, lower: null, plain: null, absolute: null, absoluteLower: null, absolutePlain: null});
  const possible = (entry, text, lower, plain) => !plain || entry.runs.every(run => (entry.deny ? lower : text).includes(run));
  const matchEntry = (entry, ctx) => {
    if (ctx.plain === null) { ctx.plain = PLAIN_TEXT.test(ctx.name); ctx.lower = ctx.plain ? ctx.name.toLowerCase() : ctx.name; }
    if (possible(entry,ctx.name,ctx.lower,ctx.plain) && glob.globMatch(ctx.name,entry.pattern,entry.options)) return true;
    if (!entry.anyDepth) return false;
    if (ctx.absolute === null) {
      ctx.absolute = path.join(root,ctx.name);
      ctx.absolutePlain = PLAIN_TEXT.test(ctx.absolute);
      ctx.absoluteLower = ctx.absolutePlain ? ctx.absolute.toLowerCase() : ctx.absolute;
    }
    return possible(entry,ctx.absolute,ctx.absoluteLower,ctx.absolutePlain) && glob.globMatch(ctx.absolute,entry.pattern,entry.options);
  };
  const matches = (ctx, patterns, deny = false) => patterns.some(pattern => matchEntry(patternEntry(pattern,deny),ctx));
  const rules = [], creationRoots = [], writableFiles = [], subtreeReadRoots = new Set();
  const creationDenies = [...new Set([...access.writeDeny,...hardWrite,...policy.toolActions.edit.denyPaths])];
  const rootDevice = fs.statSync(root).dev;
  if (allowCreation) {
    if (readOnly) refuse('KERNEL_AUTHORITY_READ_ONLY');
    for (const pattern of writeAllow) {
      // '**' (the built-in default policy) lets the gate write anywhere in the
      // project, but it is not a literal subtree, so it grants no creation root:
      // inside secvelope run new files can be created only under a literal subtree
      // such as drafts/**, and existing allowed files stay writable.
      if (pattern === '**') continue;
      const prefix = literalSubtree(pattern);
      if (!prefix || prefix.split('/').some(isPrivateDir)) refuse('KERNEL_CREATION_PATTERN_UNSUPPORTED');
      // Secvelope's private state may not be introduced beneath a granted writable tree.
      // Inside a creation-granted subtree the kernel cannot deny names: a file
      // the workload creates there is writable, and readable when the subtree
      // is read-granted, whatever it is called. That is the accepted cost of
      // creation. What is never accepted is exposing EXISTING data: a file
      // already inside the subtree that a deny pattern names would become
      // reachable through the subtree grants, so its presence refuses the
      // run (checked per file below, with the file named). A deny whose own
      // literal subtree covers the creation root contradicts the grant
      // outright and is refused here.
      const configuredDenies = creationDenies;
      const literalDeny = configuredDenies.find(deny => { const s = literalSubtree(deny); return s !== null && (s === prefix || beneath(prefix,s)); });
      if (literalDeny !== undefined) refuse('KERNEL_CREATION_DENY_CONFLICT', {prefix, pattern: literalDeny, kind: 'write'});
      // A deny nested INSIDE the creation root could only cover files that
      // already exist there; files the workload creates beneath it would be
      // uncovered, silently. Refused, so the policy says what it enforces.
      const nestedDeny = configuredDenies.find(deny => { const s = literalSubtree(deny); return s !== null && beneath(s,prefix); });
      if (nestedDeny !== undefined) refuse('KERNEL_CREATION_DENY_CONFLICT', {prefix, pattern: nestedDeny, kind: 'write', nested: true});
      if (access.readAllow.some(pattern => literalSubtree(pattern) === prefix)) subtreeReadRoots.add(prefix);
      const full = path.join(root,prefix);
      if (!fs.existsSync(full) || !fs.lstatSync(full).isDirectory()) refuse('KERNEL_CREATION_ROOT_REQUIRED');
      creationRoots.push(prefix);
    }
  }
  // A link is followed inside the run, where the project is mounted at
  // /workspace. Landlock checks the file the link resolves to, never the link,
  // so a link grants nothing by itself: a link to a denied file stays denied.
  // What must be refused is a link the run cannot follow at all: an absolute
  // target (a host path) or a relative one that leaves the project.
  function checkLink(rel, full) {
    const raw = fs.readlinkSync(full);
    const target = process.platform === 'win32' ? raw.replaceAll('\\', '/') : raw;
    const venv = rel.split('/').some(part => /^\.?venv$/.test(part));
    const next = venv
      ? `A .venv created on macOS cannot run inside the Linux sandbox; create it inside secvelope run (for example secvelope run -- python3 -m venv .venv), or remove ${JSON.stringify(rel)}.`
      : 'Make the link relative and keep its target inside the project, or replace the link with a copy of what it points to.';
    const outside = reason => refuse('KERNEL_SYMLINK_OUTSIDE_PROJECT', {link: rel, target},
      `The link ${JSON.stringify(rel)} points to ${JSON.stringify(target)}, ${reason}`, next);
    if (path.isAbsolute(target)) outside(beneath(target,root)
      ? 'an absolute host path; inside the run the project is mounted at /workspace, so the link would not resolve.'
      : 'which is outside the project; the run can only follow links that stay inside the project folder.');
    if (!beneath(path.resolve(path.dirname(full),target),root)) outside('which is outside the project; the run can only follow links that stay inside the project folder.');
    let real = null;
    try { real = fs.realpathSync(full); } catch (error) { if (!['ENOENT','ENOTDIR','ELOOP'].includes(error.code)) throw error; }
    if (real !== null && !beneath(real,root)) outside(`which resolves to ${JSON.stringify(real)}, outside the project; the run can only follow links that stay inside the project folder.`);
  }
  let count = 0;
  const files = [], links = [], privateState = [], directories = new Set(['']);
  function visit(directory, relative, depth) {
    if (depth > 48) refuse('KERNEL_TREE_LIMIT');
    for (const entry of fs.readdirSync(directory,{withFileTypes:true})) {
      if (++count > TREE_ENTRY_LIMIT) refuse('KERNEL_TREE_LIMIT');
      const rel = relative ? relative + '/' + entry.name : entry.name;
      if (/[\x00-\x1f\x7f,%\\\u2028\u2029\u202a-\u202e\u2066-\u2069]/.test(rel) || rel.normalize('NFC') !== rel) refuse('KERNEL_PATH_INVALID');
      if (isPrivateDir(entry.name) || (isolateClaude && entry.name === '.claude' && entry.isDirectory())) {
        if (creationRoots.some(prefix => beneath(rel,prefix))) refuse('KERNEL_CREATION_PRIVATE_STATE_CONFLICT');
        privateState.push(rel);
        continue;
      }
      const full = path.join(root,rel), stat = fs.lstatSync(full);
      if (stat.dev !== rootDevice) refuse('KERNEL_MOUNT_CROSSING_UNSUPPORTED', {path: rel});
      if (stat.isSymbolicLink()) { checkLink(rel,full); links.push(rel); continue; }
      if (stat.isDirectory()) { directories.add(rel); visit(full,rel,depth+1); continue; }
      if (!stat.isFile()) refuse('KERNEL_TOPOLOGY_UNSUPPORTED', {path: rel});
      const owner = creationRoots.find(prefix => beneath(rel,prefix));
      const ctx = context(rel);
      if (owner !== undefined) {
        // Inside a creation grant every name is writable, so a second name for
        // an outside file would carry that grant to the outside file.
        if (stat.nlink !== 1) refuse('KERNEL_TOPOLOGY_UNSUPPORTED', {file: rel},
          `The file ${JSON.stringify(rel)} inside the creation-granted subtree ${JSON.stringify(owner)} has hard links; a creation grant would reach every name of that file.`,
          `Replace ${JSON.stringify(rel)} with a copy (cp, then remove the link), or turn allowCreate off.`);
        const deniedWrite = creationDenies.find(deny => matches(ctx,[deny],true));
        if (deniedWrite !== undefined) refuse('KERNEL_CREATION_DENY_CONFLICT', {prefix: owner, pattern: deniedWrite, kind: 'write', file: rel});
        const deniedRead = subtreeReadRoots.has(owner) ? access.readDeny.find(deny => matches(ctx,[deny],true)) : undefined;
        if (deniedRead !== undefined) refuse('KERNEL_CREATION_DENY_CONFLICT', {prefix: owner, pattern: deniedRead, kind: 'read', file: rel});
      }
      // writeDeny contains every readDeny pattern, so only its remainder needs testing when the read deny missed.
      const readDenied = matches(ctx,readDeny,true), writeDenied = readDenied || matches(ctx,writeDenyRest,true);
      files.push({rel, ino: stat.ino, nlink: stat.nlink, readDenied, guarded: readDenied || writeDenied,
        read: !readDenied && matches(ctx,access.readAllow), write: !writeDenied && matches(ctx,writeAllow)});
    }
  }
  visit(root,'',0);
  // Landlock grants follow the inode, not the name, so every name of a
  // hard-linked file carries the access of any one of them. A file with a
  // denied name, or with a name outside the project that this compiler cannot
  // see, is withheld under every name: it stays unreadable and unwritable.
  const inodes = new Map(), withheld = [];
  for (const file of files) if (file.nlink > 1) inodes.set(file.ino,[...(inodes.get(file.ino) || []),file]);
  for (const group of inodes.values()) {
    const denied = group.some(file => file.guarded), unsafe = denied || group.length < group[0].nlink;
    const read = !unsafe && group.every(file => file.read), write = !unsafe && group.every(file => file.write);
    // Only a file with a denied name counts as a secret for the read-only
    // re-mount; one linked from outside (a package store) is withheld alone.
    for (const file of group) { file.read = read; file.write = write; if (unsafe) { file.guarded = true; file.readDenied = file.readDenied || denied; withheld.push(file.rel); } }
  }
  // Compaction: a large folder is granted by one directory rule only when the grant can be proven
  // equal to what the per-file rules would give. Every file beneath it must be read-allowed, not
  // denied, uniformly read-only or uniformly writable, and the only name of its inode (so no hard-link carries a denied or
  // outside name); the folder holds no private state and lies outside every creation root, and
  // none of those roots lies inside it. Anything else keeps per-file rules, so no denied name,
  // linked file or protected inode is ever covered by a directory grant. A readable file guarded only by a
  // write deny (never writable, never read-denied, never withheld) counts as read-only: a read-only folder
  // rule gives it exactly the read it already has and no write, so it never blocks a read-only folder.
  const ancestorsOf = rel => { const out = ['']; for (let at = rel.indexOf('/'); at !== -1; at = rel.indexOf('/',at + 1)) out.push(rel.slice(0,at)); return out; };
  const folderStats = new Map(), withheldSet = new Set(withheld);
  for (const dir of directories) folderStats.set(dir,{files:0,clean:true,readOnly:0,readWrite:0});
  const dirty = dir => { const stat = folderStats.get(dir); if (stat) stat.clean = false; };
  for (const file of files) {
    const clean = !file.readDenied && file.read && file.nlink === 1 && !withheldSet.has(file.rel) && !(file.guarded && file.write);
    for (const dir of ancestorsOf(file.rel)) {
      const stat = folderStats.get(dir);
      if (!stat) continue;
      stat.files++;
      if (!clean) stat.clean = false;
      else if (file.write) stat.readWrite++;
      else stat.readOnly++;
    }
  }
  for (const rel of privateState) for (const dir of ancestorsOf(rel)) dirty(dir);
  for (const prefix of creationRoots) {
    for (const dir of ancestorsOf(prefix)) dirty(dir);
    for (const dir of directories) if (beneath(dir,prefix)) dirty(dir);
  }
  // A uniformly read-only folder is one 'd' rule; a uniformly readable and writable one is one 'b' rule
  // (read, write and truncate of existing files; no creation, listing or execute). A folder mixing the two
  // keeps per-file rules. Writable files under a 'b' folder still count as writableFiles.
  const compacted = [];
  for (const dir of [...directories].sort((a,b) => a.split('/').length - b.split('/').length || a.length - b.length)) {
    const stat = folderStats.get(dir);
    if (dir === '' && privateState.length) continue;
    const uniform = (stat.readOnly > 0) !== (stat.readWrite > 0);
    if (stat.clean && uniform && stat.files >= COMPACT_MIN_FILES && !compacted.some(outer => outer.dir === '' || beneath(dir,outer.dir)))
      compacted.push({dir, rule: stat.readWrite > 0 ? 'b' : 'd'});
  }
  for (const entry of compacted) rules.push(`${entry.rule}\t/workspace${entry.dir ? '/' + entry.dir : ''}`);
  const covered = rel => compacted.some(entry => entry.dir === '' || beneath(rel,entry.dir));
  for (const {rel,read,write} of files) {
    if (covered(rel)) {
      if (write && !creationRoots.some(prefix=>beneath(rel,prefix))) writableFiles.push(rel);
      continue;
    }
    if (read || write) rules.push(`${read && write ? 'b' : read ? 'r' : 'w'}\t/workspace/${rel}`);
    if (write && !creationRoots.some(prefix=>beneath(rel,prefix))) writableFiles.push(rel);
  }
  for (const prefix of creationRoots) {
    rules.push(`c\t/workspace/${prefix}`);
    if (subtreeReadRoots.has(prefix)) rules.push(`d\t/workspace/${prefix}`);
  }
  // Folders a readAllow pattern grants are listable (READ_DIR only: names,
  // never file contents), so test runners and importers can discover files.
  // The grant covers every folder beneath; file contents stay per-file grants.
  const listingRoots = collapse(access.readAllow.map(literalPrefix).filter(prefix => prefix !== null && directories.has(prefix) &&
    !prefix.split('/').some(isPrivateDir) && !matches(context(prefix),readDeny,true)));
  let listings = listingRoots;
  if (literalListings) {
    // macOS literal grants cover one directory. Expand only explicit recursive
    // scopes, never file globs. The walk visits parents before their children.
    const recursive = new Set(access.readAllow.map(p => p === '**' ? '' : literalSubtree(p)).filter(p => p !== null));
    const roots = new Set(listingRoots), active = new Set(), blocked = new Set();
    const deniedTrees = readDeny.filter(p => p.endsWith('/**')).map(p => p.slice(0,-3));
    listings = [];
    for (const dir of directories) {
      const parent = dir.slice(0, Math.max(0,dir.lastIndexOf('/')));
      const ctx = context(dir);
      if (blocked.has(parent) || matches(ctx,readDeny,true) || matches(ctx,deniedTrees,true)) {
        blocked.add(dir);
        continue;
      }
      if (recursive.has(dir) || active.has(parent)) active.add(dir);
      // Avoid exposing names in additional directories with unreadable files or private state.
      if (roots.has(dir) || (active.has(dir) && folderStats.get(dir).clean)) listings.push(dir);
    }
  }
  for (const prefix of listings) rules.push(`l\t/workspace${prefix ? '/' + prefix : ''}`);
  // Runtime masks: every denied file under every one of its in-project names (a denied name taints the
  // whole hard-link group above), and private state at every depth. Both come from the walk, which never
  // follows a symlink; the planner validates the names and drops directories it already masks.
  const fileMasks = files.filter(file => file.readDenied).map(file => file.rel);
  const directoryMasks = [...privateState];
  const mounts = planMounts({ root, files, directories, privateState, creationRoots, writableFiles, writeAllow, listingRoots, fileMasks, directoryMasks });
  if (rules.length > 4096) refuse('KERNEL_GRANT_LIMIT');
  return {rules,policy,writableFiles,creationRoots,entriesExamined:count,creation:allowCreation ? 'safe-subtrees' : 'existing-files-only',hookOnly,
    mounts,
    listingRoots,symlinks:links.length,withheld};
}
module.exports = { compileRules, literalSubtree };
