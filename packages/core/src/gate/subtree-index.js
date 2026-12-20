// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Directory operations are decided on the denied entries actually present,
// within a fixed bound. Two checks combine:
//  (b) a denied directory root that exists below the target directory, and
//  (a) a bounded walk whose entries are matched against the deny families.
// The walk never follows symlinks unless the profile says the tool does, and
// only skips what the named tool provably does not read.
const fs = require('node:fs');
const path = require('node:path');
const { isContainedIn } = require('../policy/canonical-path');
const { sha256Hex } = require('./decision');
const glob = require('../policy/glob');
const { matchesFast, literalRun, foldText, denyPatterns, denyResult } = require('./file-tools');
const { compileIgnoreFile, whitelistOnly, fileVerdict, nameVerdict, createCounter, toBytes, WHITELIST_ALL, MAX_MATCH_STEPS } = require('./ignore-rules');

// A walk examines at most MAX_ENTRIES entries, and the walks of one call at
// most MAX_CALL_ENTRIES together (mv walks its source twice). The ignore
// matching of one call spends at most MAX_CALL_STEPS, of one walk
// MAX_MATCH_STEPS.
const MAX_ENTRIES = 100000;
const MAX_CALL_ENTRIES = 2 * MAX_ENTRIES;
const MAX_CALL_STEPS = 2 * MAX_MATCH_STEPS;
const MAX_DEPTH = 64;
const MAX_IGNORE_BYTES = 65536;
const VCS_DIRECTORIES = new Set(['.git', '.svn', '.hg', '.bzr', '.jj', '.sl']);
const EXTENSION = '[A-Za-z0-9_+-]{1,32}';
const EXTENSION_TOKEN = new RegExp(`^(?:\\*\\*/)?\\*\\.(?:(${EXTENSION})|\\{(${EXTENSION}(?:,${EXTENSION})*)\\})$`);
const FAMILIES = new Map([['names', ['readDeny']], ['content', ['readDeny']], ['write', ['readDeny', 'writeDeny', 'editDeny']]]);

// ---- profiles -------------------------------------------------------------

// Claude Code's Grep tool splits its glob parameter on whitespace, then on
// commas unless the token holds both braces.
function splitGlobTokens(value) {
  if (typeof value !== 'string') return ['<invalid>'];
  const tokens = [];
  for (const piece of value.split(/\s+/).filter(Boolean)) {
    if (piece.includes('{') && piece.includes('}')) tokens.push(piece);
    else tokens.push(...piece.split(',').filter(Boolean));
  }
  return tokens;
}
// Returns the sorted extensions when every token is a simple extension form,
// [] when there are no tokens, and null when any token is something else.
function extensionCredit(tokens) {
  const live = tokens.filter(token => !token.startsWith('!'));
  if (!live.length) return [];
  const extensions = new Set();
  for (const token of live) {
    const match = EXTENSION_TOKEN.exec(token);
    if (!match) return null;
    for (const extension of (match.at(1) || match.at(2)).split(',')) extensions.add(extension.toLowerCase());
  }
  return [...extensions].sort();
}
// grep's --include is an fnmatch glob (GNU and BSD): braces and a leading !
// are literal characters there, not alternatives or a negation. Extension
// credit is given only when every include is a single-extension form (*.js,
// **/*.js); null otherwise, [] when there is none.
function grepIncludeCredit(includes) {
  const extensions = new Set();
  for (const token of includes) {
    const match = typeof token === 'string' ? EXTENSION_TOKEN.exec(token) : null;
    if (!match || !match.at(1)) return null;
    extensions.add(match.at(1).toLowerCase());
  }
  return [...extensions].sort();
}
// What the walk may skip for a subtree object emitted by bash.js or the tool
// profile. Every credit that is not proven is simply absent. Hidden and ignore
// credit are 'all' (files and directories) or 'dirs': ripgrep's type filter
// and whitelist globs decide files only, so rg -t/-T still reads a hidden file
// of the selected type, and with an extension glob a hidden or ignored file of
// that extension; folders still go through the ignore and hidden rules.
// unknownBase marks rg run through Bash, whose reading of the ignore files
// above the search root depends on what the gate does not see (see walk).
// git grep (bash.js gitGrepForm) never reads a .git folder. In the index it
// reads only the files git tracks, which the gate does not see: where git
// finds a repository it uses (evaluate.js decides that with gitSearch) index
// is set and nothing is walked; elsewhere git fails unless its own
// grep.fallbackToNoIndex setting makes it search like --no-index, and the
// folder is walked as that reads it, or, where git moves to a repository it
// refuses, the folder holding that repository. Under git's standard excludes
// (state) a .ringwall folder holding the `*` .gitignore `ringwall init`
// writes is skipped; no other ignore rule is credited, since git reads some
// lines differently from ripgrep (trailing tabs, `foo\/`, `[a-c-e]`).
function walkSpec(subtree) {
  const spec = { vcs: false, hidden: false, ignore: false, ext: null, excludeDirs: [], followLinks: false, unknownBase: false, index: false, state: false };
  if (subtree.klass === 'write') return spec;
  if (subtree.profile === 'grep-r') {
    spec.excludeDirs = [...new Set(subtree.excludeDirs || [])].sort();
    const ext = grepIncludeCredit(Array.isArray(subtree.includes) ? subtree.includes : []);
    if (ext && ext.length) spec.ext = ext;
  } else if (subtree.profile === 'git-grep') {
    spec.excludeDirs = ['.git'];
    spec.index = subtree.index === true;
    spec.state = subtree.excludes === true;
  } else if (subtree.profile === 'plain') spec.followLinks = Boolean(subtree.followLinks);
  else if (subtree.profile === 'grep-tool' || subtree.profile === 'rg') {
    const ext = extensionCredit(subtree.globs || []);
    if (ext === null) return spec;
    if (ext.length) {
      spec.ext = ext;
      if (subtree.profile === 'grep-tool') { spec.vcs = !ext.some(item => VCS_DIRECTORIES.has(`.${item}`)); spec.ignore = 'dirs'; }
      else {
        spec.hidden = subtree.hidden ? false : 'dirs';
        spec.ignore = subtree.noIgnore ? false : 'dirs';
        spec.unknownBase = true;
      }
    } else if (subtree.profile === 'grep-tool') { spec.vcs = true; spec.ignore = 'all'; }
    else {
      spec.hidden = subtree.hidden ? false : subtree.typeFilter ? 'dirs' : 'all';
      spec.ignore = subtree.noIgnore ? false : 'all';
      spec.unknownBase = true;
    }
  }
  return spec;
}
function profileKey(subtree, spec) {
  const parts = [];
  if (spec.vcs) parts.push('vcs');
  if (spec.hidden) parts.push(spec.hidden === 'dirs' ? 'hidden=dirs' : 'hidden');
  if (spec.ignore) parts.push(spec.ignore === 'dirs' ? 'ignore=dirs' : 'ignore');
  if (spec.ext) parts.push(`ext=${spec.ext.join('|')}`);
  if (spec.excludeDirs.length) parts.push(`exclude=${spec.excludeDirs.join('|')}`);
  if (spec.followLinks) parts.push('follow');
  if (spec.index) parts.push('index');
  if (spec.state) parts.push('state');
  return `${subtree.klass}/${subtree.profile || 'plain'}/${parts.join('+') || 'none'}`;
}
// ---- where git grep runs ----------------------------------------------------
//
// What git, run in a folder, searches in its default (index) mode. Git finds
// its repository as its setup code does (Git 2.39 and 2.49 alike): from that
// folder up, each folder's .git entry and then the folder itself as a bare
// repository, stopping at the first git directory and at a file system
// boundary. A git directory has a HEAD that is a link into refs/ or a file
// naming a ref under refs/ or an object id, and objects and refs folders git
// can enter, in the folder its commondir file names when it has one; a .git
// file names one after `gitdir: `. Git uses the repository only when it reads
// the format its config declares, and the gate counts one only when every
// release in use does: no core.repositoryformatversion (git then checks
// nothing), or version 0 with only the extensions of V0_EXTENSIONS, or 1 with
// only those of V1_EXTENSIONS. Every release refuses a version past 1 and an
// extension it does not know at version 1; git 2.49 refuses one that needs
// version 1 at version 0 (a later release may make others so); git 2.39
// (`xcrun git` on macOS) does not know refStorage, compatObjectFormat and
// relativeWorktrees. A refused repository is not searched: git fails unless
// grep.fallbackToNoIndex makes it search like --no-index, from the folder
// holding that repository, where git has already moved; so does git where it
// finds none, from the folder it runs in.
//
// gitSearch returns { index: true } where git uses a repository (it searches
// the files it tracks, or with no work tree fails) or fails on a .git file
// whose gitdir: names no git directory, and otherwise { from }: the folder a
// --no-index search reads. A .git file that does not start with `gitdir: `
// makes git fail too; the search goes on upward past it, as past a .git
// folder that is no git directory. What the gate does not read as git does
// never counts as a repository: past a .git that is a link (git follows it),
// a commondir it cannot resolve or a config it cannot read, the search goes on
// upward with that folder as the least that is read, and past a file system
// boundary (which git crosses only under GIT_DISCOVERY_ACROSS_FILESYSTEM) with
// the folder git runs in.
const GITDIR_PREFIX = 'gitdir: ';
const HEAD_BYTES = 255;
const VALID_HEAD = /^(?:ref:[ \t\n\r]*refs\/|[0-9a-fA-F]{40})/;
const MAX_GITFILE_BYTES = 1024 * 1024;
const MAX_CONFIG_BYTES = 1024 * 1024;
const V0_EXTENSIONS = new Set(['noop', 'preciousobjects', 'partialclone', 'worktreeconfig']);
const V1_EXTENSIONS = new Set([...V0_EXTENSIONS, 'noop-v1', 'objectformat']);
const MISSING = Symbol('missing');
const UTF8_BOM = String.fromCharCode(0xef, 0xbb, 0xbf);
// The first bytes of a regular file, opened without following a link, or null.
function leadingText(file, size) {
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch (_) { return null; }
  try {
    if (!fs.fstatSync(fd).isFile()) return null;
    const buffer = Buffer.alloc(size);
    return buffer.toString('latin1', 0, fs.readSync(fd, buffer, 0, size, 0));
  } catch (_) { return null; } finally { try { fs.closeSync(fd); } catch (_) { /* already closed */ } }
}
// A regular file of at most max bytes, opened as git opens it (through a
// link) and read byte for byte: MISSING when there is no such entry, null
// when it is something else, larger or unreadable.
function readRegular(file, max) {
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK); } catch (error) { return error.code === 'ENOENT' ? MISSING : null; }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > max) return null;
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const got = fs.readSync(fd, buffer, length, buffer.length - length, length);
      if (got === 0) break;
      length += got;
    }
    return length > stat.size ? null : buffer.toString('latin1', 0, length);
  } catch (_) { return null; } finally { try { fs.closeSync(fd); } catch (_) { /* already closed */ } }
}
function enterable(folder) {
  try { fs.accessSync(folder, fs.constants.X_OK); return true; } catch (_) { return false; }
}
// The repository format a config file declares, read as git's config parser
// reads it, one byte a character: { version, extensions }, version the last
// core.repositoryformatversion value (undefined when there is none, null when
// it has no value), extensions the names set under `extensions.` (with any
// subsection); null where git stops on the syntax. A UTF-8 byte order mark
// starts it, \r\n reads as \n and the end as one more \n; # and ; start a
// comment; a value takes quotes, the escapes \\ \" \n \t \b, and a \ at the
// line end that continues it, and loses the blanks around it.
function configFormat(text) {
  let at = text.startsWith(UTF8_BOM) ? 3 : 0, eof = false, comment = false, section = null, version;
  const extensions = new Set();
  const next = () => {
    if (at >= text.length) { eof = true; return '\n'; }
    const c = text.charAt(at);
    at += 1;
    if (c === '\r' && text.charAt(at) === '\n') { at += 1; return '\n'; }
    return c;
  };
  const blank = c => c === ' ' || c === '\t' || c === '\n' || c === '\r';
  const keyChar = c => /^[A-Za-z0-9-]$/.test(c);
  // [name] or [name "subsection"]: the name lower-cased, then . and the subsection.
  const header = () => {
    let name = '', c;
    for (;;) {
      c = next();
      if (eof) return null;
      if (c === ']') return name || null;
      if (blank(c)) break;
      if (!keyChar(c) && c !== '.') return null;
      name += c.toLowerCase();
    }
    while (blank(c)) {
      if (c === '\n') return null;
      c = next();
    }
    if (c !== '"') return null;
    name += '.';
    for (;;) {
      c = next();
      if (c === '\n') return null;
      if (c === '"') break;
      if (c === '\\') {
        c = next();
        if (c === '\n') return null;
      }
      name += c;
    }
    return next() === ']' ? name : null;
  };
  const value = () => {
    let quote = false, ignored = false, read = '', trim = 0;
    for (;;) {
      let c = next();
      if (c === '\n') {
        if (quote) return null;
        return trim ? read.slice(0, trim) : read;
      }
      if (ignored) continue;
      if (blank(c) && !quote) {
        if (!trim) trim = read.length;
        if (read.length) read += c;
        continue;
      }
      if (!quote && (c === ';' || c === '#')) { ignored = true; continue; }
      trim = 0;
      if (c === '\\') {
        c = next();
        if (c === '\n') continue;
        const escaped = c === 't' ? '\t' : c === 'b' ? '\b' : c === 'n' ? '\n' : c === '\\' || c === '"' ? c : null;
        if (escaped === null) return null;
        read += escaped;
      } else if (c === '"') quote = !quote;
      else read += c;
    }
  };
  for (;;) {
    const c = next();
    if (c === '\n') {
      if (eof) return { version, extensions };
      comment = false;
      continue;
    }
    if (comment || blank(c)) continue;
    if (c === '#' || c === ';') { comment = true; continue; }
    if (c === '[') {
      section = header();
      if (section === null) return null;
      continue;
    }
    if (!/^[A-Za-z]$/.test(c)) return null;
    let name = c.toLowerCase(), d = next();
    for (; !eof && keyChar(d); d = next()) name += d.toLowerCase();
    while (d === ' ' || d === '\t') d = next();
    let given = null;
    if (d !== '\n') {
      if (d !== '=') return null;
      given = value();
      if (given === null) return null;
    }
    const key = section === null ? name : `${section}.${name}`;
    if (key === 'core.repositoryformatversion') version = given;
    else if (key.startsWith('extensions.')) extensions.add(key.slice('extensions.'.length));
  }
}
// Whether every git release in use reads the format (see above).
function formatRead(format) {
  if (format === null) return false;
  if (format.version === undefined) return true;
  const known = format.version === '0' ? V0_EXTENSIONS : format.version === '1' ? V1_EXTENSIONS : null;
  return known !== null && [...format.extensions].every(name => known.has(name));
}
// A folder as git reads a git directory: null when it is none (git looks
// further), 'index' when git uses it, 'refused' when git refuses it or fails
// there, 'unknown' when the gate cannot read it as git does.
function gitDirectory(folder) {
  const head = `${folder}/HEAD`;
  let stat;
  try { stat = fs.lstatSync(head); } catch (_) { return null; }
  if (stat.isSymbolicLink()) {
    let target;
    try { target = fs.readlinkSync(head, 'latin1'); } catch (_) { return null; }
    if (!target.split(path.sep).join('/').startsWith('refs/')) return null;
  } else {
    const text = leadingText(head, HEAD_BYTES);
    if (text === null || !VALID_HEAD.test(text)) return null;
  }
  let common = folder, named = false;
  try { fs.lstatSync(`${folder}/commondir`); named = true; } catch (_) { named = false; }
  if (named) {
    const text = readRegular(`${folder}/commondir`, MAX_GITFILE_BYTES);
    if (typeof text !== 'string' || !text.length) return 'refused';
    let place = text.replace(/[\r\n]+$/, '');
    if (place.includes('\0')) place = place.slice(0, place.indexOf('\0'));
    try { common = fs.realpathSync.native(path.isAbsolute(place) ? place : `${folder}/${place}`); } catch (_) { return 'unknown'; }
  }
  if (!enterable(`${common}/objects`) || !enterable(`${common}/refs`)) return null;
  const config = readRegular(`${common}/config`, MAX_CONFIG_BYTES);
  if (config === MISSING) return 'index';
  if (config === null) return 'unknown';
  return formatRead(configFormat(config)) ? 'index' : 'refused';
}
// A .git file as git reads it: `gitdir: ` and the git directory it names, from
// the folder holding the file when relative. null for any other file, on which
// git fails; 'index' where git uses the folder named or fails on it, as it
// does when the folder is no git directory; 'refused' where git refuses it, or
// the gate cannot read it as git does.
function gitFile(file, folder) {
  const text = readRegular(file, MAX_GITFILE_BYTES);
  if (typeof text !== 'string' || !text.startsWith(GITDIR_PREFIX)) return null;
  let place = text.replace(/[\r\n]+$/, '').slice(GITDIR_PREFIX.length);
  if (place.includes('\0')) place = place.slice(0, place.indexOf('\0'));
  if (!place) return 'index';
  const found = gitDirectory(path.isAbsolute(place) ? place : `${folder}/${place}`);
  return found === null || found === 'index' ? 'index' : 'refused';
}
// What git finds in one folder: its .git entry, then the folder as a bare repository.
function repositoryAt(folder) {
  const dotGit = path.join(folder, '.git');
  let stat = null;
  try { stat = fs.lstatSync(dotGit); } catch (_) { stat = null; }
  if (stat && stat.isSymbolicLink()) return 'unknown';
  if (stat && stat.isFile()) return gitFile(dotGit, folder);
  const found = stat && stat.isDirectory() ? gitDirectory(dotGit) : null;
  return found === null ? gitDirectory(folder) : found;
}
function gitSearch(directory) {
  let device;
  try { device = fs.statSync(directory).dev; } catch (_) { return { from: directory }; }
  let least = null;
  for (let current = directory; ;) {
    const found = repositoryAt(current);
    if (found === 'refused') return { from: current };
    if (found === 'index') return least === null ? { index: true } : { from: least };
    if (found === 'unknown') least = current;
    const parent = path.dirname(current);
    if (parent === current) return { from: least === null ? directory : least };
    let same = false;
    try { same = fs.statSync(parent).dev === device; } catch (_) { same = false; }
    if (!same && least === null) least = directory;
    current = parent;
  }
}
// Whether a folder holds the .gitignore `ringwall init` writes there: `*`,
// under which git skips every entry in the folder. A regular file, by lstat.
function stateIgnored(folder) {
  const file = path.join(folder, '.gitignore');
  try {
    const stat = fs.lstatSync(file);
    return stat.isFile() && stat.size === 2 && fs.readFileSync(file, 'utf8') === '*\n';
  } catch (_) { return false; }
}

// ---- ignore frames ------------------------------------------------------------

// A frame is a directory from the file system root down to an entry's parent,
// with the ignore files ripgrep reads there, in its precedence order:
// .rgignore, .ignore, .gitignore, then .git/info/exclude. The rules of each
// file are compiled by ignore-rules.js.
const SOURCES = ['.rgignore', '.ignore', '.gitignore'];
const EXCLUDE = 3;
const MAX_IGNORE_TOTAL = 4 * 1024 * 1024;
// One ignore file, read by its path (the OS resolves the name the way
// ripgrep's open does): null when missing, WHITELIST_ALL when it is not a
// regular file, too large, unreadable or past what a walk reads in all.
function loadIgnoreFile(file, room, whitelistLines) {
  let stat;
  try { stat = fs.lstatSync(file); } catch (error) { return error.code === 'ENOENT' || error.code === 'ENOTDIR' ? null : WHITELIST_ALL; }
  if (!stat.isFile() || stat.size > MAX_IGNORE_BYTES || stat.size > room.left) return WHITELIST_ALL;
  room.left -= stat.size;
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (_) { return WHITELIST_ALL; }
  const compiled = compileIgnoreFile(text);
  return whitelistLines ? whitelistOnly(compiled) : compiled;
}
// A git marker is a .git directory or regular file. A .git of another kind
// (ripgrep follows a link and git may not) voids every skip below it. A case
// variant of .git (.GIT, what ripgrep opens on a case-insensitive file system)
// is a repository boundary, never a marker. So is a .jj entry of any kind:
// ripgrep 15 reads a Jujutsu folder as a repository.
function frameAbove(directory, room) {
  const files = [[], [], [], []];
  SOURCES.forEach((name, source) => { const file = loadIgnoreFile(path.join(directory, name), room, false); if (file) files.at(source).push(file); });
  let git = null, voidAll = false, jujutsu = false;
  try { git = fs.lstatSync(path.join(directory, '.git')); } catch (error) { voidAll = error.code !== 'ENOENT' && error.code !== 'ENOTDIR'; }
  try { fs.lstatSync(path.join(directory, '.jj')); jujutsu = true; } catch (error) { jujutsu = error.code !== 'ENOENT' && error.code !== 'ENOTDIR'; }
  const marker = Boolean(git) && (git.isDirectory() || git.isFile());
  if (git && !marker) voidAll = true;
  if (git && git.isDirectory()) {
    const exclude = loadIgnoreFile(path.join(directory, '.git', 'info', 'exclude'), room, false);
    if (exclude) files.at(EXCLUDE).push(exclude);
  }
  return { files, marker, boundary: marker || jujutsu, voidAll };
}
// Inside the walk, files are found among the directory's own entries by
// folded name: a case variant gives its whitelist lines only.
function frameWithin(directory, dirents, room) {
  const files = [[], [], [], []];
  let marker = false, boundary = false, voidAll = false;
  for (const dirent of dirents) {
    if (dirent.name.charCodeAt(0) !== 46) continue;
    const folded = foldName(dirent.name), source = SOURCES.indexOf(folded);
    if (source !== -1) {
      const file = loadIgnoreFile(path.join(directory, dirent.name), room, dirent.name !== folded);
      if (file) files.at(source).push(file);
    } else if (folded === '.jj') boundary = true;
    else if (folded === '.git') {
      boundary = true;
      if (dirent.name === '.git' && (dirent.isDirectory() || dirent.isFile())) marker = true;
      else if (dirent.name === '.git') voidAll = true;
      if (dirent.isDirectory()) {
        const exclude = loadIgnoreFile(path.join(directory, dirent.name, 'info', 'exclude'), room, dirent.name !== '.git');
        if (exclude) files.at(EXCLUDE).push(exclude);
      }
    }
  }
  return { files, marker, boundary, voidAll };
}

// ---- the bounded walk -----------------------------------------------------

function safeReal(file) { try { return fs.realpathSync(file); } catch (_) { return null; } }
function entryKind(dirent) {
  return dirent.isSymbolicLink() ? 'link' : dirent.isDirectory() ? 'dir' : dirent.isFile() ? 'file' : 'other';
}
// Returns { ok, entries, count, overflow, digest, steps } or { ok:false }.
// Entries are { rel, kind: file|dir|link|other, skip, real?, target? }
// relative to the directory. Skipped entries were examined (they count toward
// the bound) but the profile provably does not read them. steps is what the
// ignore matching spent; past maxSteps the walk overflows.
//
// An entry's verdict comes from its frames: for each source in precedence
// order the deepest frame whose file has a matching line decides that source,
// the last matching line of a file winning, and the first source with a
// decision gives 'ignore' or 'whitelist'. .rgignore and .ignore lines apply
// from every frame. .gitignore and exclude ignore lines apply only when some
// frame holds a git marker, and then only up to the nearest frame holding a
// marker or a boundary. Whitelist lines apply from every frame. Ignore credit
// skips an 'ignore' verdict when the walk root is in the project; hidden
// credit skips a dot-named entry only when no line matches it. The walk root
// itself is never skipped.
//
// What ripgrep matches the files of a frame above the walk root against
// depends on its release. ripgrep 14 joins the walk root to the entry's name
// alone (it drops the folders in between), and ripgrep 15 to the entry's
// path. An ignore line there skips an entry only when it matches both
// spellings, and a whitelist line blocks a skip when it matches either.
//
// For rg run through Bash (unknownBase) the gate also does not see two
// things. When the search path is spelled `.`, ripgrep 14 strips it from
// `./name` as a byte prefix, so a top-level dot name loses its dot. And when
// one command searches several paths, ripgrep before 15.2 may join the
// entries of one to the folder of another searched before it. So for rg the
// files above the walk root are read by the entry's name alone: only a line
// that matches on the name (no slash, or **/ and one segment) skips, never an
// entry whose walk-root-relative path starts with a dot, and a whitelist line
// blocks a skip when its last segment matches the name, with or without its
// dot.
function walk(directory, spec, projectRoot, { maxEntries = MAX_ENTRIES, maxSteps = MAX_MATCH_STEPS } = {}) {
  if (spec.index) return { ok: true, entries: [], count: 0, overflow: false, digest: sha256Hex(''), steps: 0 };
  const entries = [], followed = [directory];
  let count = 0, overflow = false, failed = false;
  const counter = createCounter(Math.min(MAX_MATCH_STEPS, maxSteps)), room = { left: MAX_IGNORE_TOTAL };
  const ignoreLines = Boolean(spec.ignore) && isContainedIn(directory, projectRoot);
  const framed = Boolean(spec.ignore || spec.hidden) && !directory.includes('\ufffd');
  // The frames with files of each source, shallowest first.
  const withFiles = [[], [], [], []];
  const push = (frame, parent) => {
    frame.position = parent ? parent.position + 1 : 0;
    frame.stop = frame.marker || frame.boundary ? frame.position : parent ? parent.stop : -1;
    frame.anyGit = frame.marker || Boolean(parent && parent.anyGit);
    frame.voids = frame.voidAll || Boolean(parent && parent.voids);
    frame.files.forEach((files, source) => { if (files.length) withFiles.at(source).push(frame); });
    return frame;
  };
  const pop = frame => frame.files.forEach((files, source) => { if (files.length) withFiles.at(source).pop(); });
  let top = null;
  if (framed) {
    const above = [];
    for (let current = directory; current !== path.dirname(current);) {
      current = path.dirname(current);
      above.unshift(current);
    }
    for (const current of above) {
      const frame = frameAbove(current, room);
      const lead = toBytes(path.relative(current, directory).split(path.sep).join('/'));
      top = push(Object.assign(frame, { above: true, lead: `${lead}/`, strip: 0 }), top);
    }
  }
  function verdictOf(relBytes, directoryEntry, parent) {
    const slash = relBytes.lastIndexOf('/'), name = relBytes.slice(slash + 1);
    const dotted = spec.unknownBase && relBytes.charCodeAt(0) === 46;
    const names = dotted && slash === -1 ? [name, name.slice(1)] : [name];
    for (let source = 0; source < withFiles.length; source += 1) {
      const frames = withFiles.at(source);
      for (let index = frames.length - 1; index >= 0; index -= 1) {
        const frame = frames.at(index);
        const applies = ignoreLines && (source < 2 || (parent.anyGit && frame.position >= parent.stop));
        const paths = !frame.above ? [relBytes.slice(frame.strip)] : slash === -1 ? [frame.lead + name] : [frame.lead + name, frame.lead + relBytes];
        let found = null;
        for (const file of frame.files.at(source)) {
          const said = !frame.above || !spec.unknownBase ? fileVerdict(file, applies, paths, directoryEntry, counter)
            : nameVerdict(file, applies && !dotted ? name : null, names, directoryEntry, counter);
          if (said === 'whitelist') { found = said; break; }
          if (said) found = said;
        }
        if (found) return found;
      }
    }
    return null;
  }
  // With 'dirs' credit only folders are skipped, and never one whose name a
  // credited extension glob matches: ripgrep's whitelist glob enters it.
  function skipped(name, kind, rel, parent) {
    if (rel.includes('\ufffd')) return false;
    // Grep's VCS globs (-g '!.git') exclude a file of that name too.
    if ((kind === 'dir' && spec.excludeDirs.includes(name)) || (spec.vcs && VCS_DIRECTORIES.has(name))) return true;
    if (spec.state && kind === 'dir' && name === '.ringwall' && stateIgnored(path.join(directory, rel))) return true;
    if (!parent || parent.voids) return false;
    if (kind === 'dir' && spec.ext !== null && spec.ext.some(extension => name.toLowerCase().endsWith(`.${extension}`))) return false;
    const hidden = spec.hidden && name.charCodeAt(0) === 46 && (spec.hidden === 'all' || kind === 'dir');
    const ignored = ignoreLines && (spec.ignore === 'all' || kind === 'dir');
    if (!hidden && !ignored) return false;
    const said = verdictOf(toBytes(rel), kind === 'dir', parent);
    if (counter.over) return false;
    return (ignored && said === 'ignore') || (hidden && said === null);
  }
  function visit(absolute, relative, depth, linkBase, outer) {
    if (overflow || failed) return;
    if (depth > MAX_DEPTH) { overflow = true; return; }
    let dirents;
    try { dirents = fs.readdirSync(absolute, { withFileTypes: true }); } catch (_) { failed = true; return; }
    dirents.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
    const frame = framed ? push(Object.assign(frameWithin(absolute, dirents, room), { above: false, lead: '', strip: relative ? toBytes(relative).length + 1 : 0 }), outer) : null;
    try {
      for (const dirent of dirents) {
        count += 1;
        if (count > maxEntries) { overflow = true; return; }
        const rel = relative ? `${relative}/${dirent.name}` : dirent.name;
        const child = absolute === path.sep ? `${path.sep}${dirent.name}` : `${absolute}${path.sep}${dirent.name}`, kind = entryKind(dirent);
        const entry = { rel, kind, skip: false, real: linkBase ? path.join(linkBase.real, rel.slice(linkBase.rel.length + 1)) : null };
        entries.push(entry);
        if (skipped(dirent.name, kind, rel, frame)) { entry.skip = true; continue; }
        if (counter.over) { overflow = true; return; }
        if (kind === 'dir') visit(child, rel, depth + 1, linkBase, frame);
        else if (kind === 'link' && spec.followLinks) {
          const target = safeReal(child);
          if (!target) continue;
          entry.target = target;
          let stat = null;
          try { stat = fs.statSync(target); } catch (_) { stat = null; }
          // A link back to an ancestor would loop; one outside the project is
          // reported by the caller and never entered.
          if (stat && stat.isDirectory() && isContainedIn(target, projectRoot) && !followed.some(item => isContainedIn(item, target))) {
            followed.push(target);
            visit(child, rel, depth + 1, { rel, real: target }, frame);
            followed.pop();
          }
        }
        if (overflow || failed) return;
      }
    } finally { if (frame) pop(frame); }
  }
  visit(directory, '', 0, null, top);
  if (failed) return { ok: false, reasonCode: 'GATE_TARGET_UNRESOLVED' };
  const digest = sha256Hex(entries.map(entry => entry.rel).sort().join('\n'));
  return { ok: true, entries, count, overflow, digest, steps: counter.steps };
}

// ---- (b) anchored denied roots --------------------------------------------

// The literal directory a rule anchors, cut at its last slash; null when the
// rule anchors nothing that can be named (a bare name or a leading wildcard).
function anchoredRoot(pattern) {
  const wildcard = pattern.search(/[?*]/);
  const literal = wildcard === -1 ? pattern : pattern.slice(0, wildcard);
  const cut = literal.lastIndexOf('/');
  if (cut <= 0) return null;
  const root = literal.slice(0, cut).replace(/\/+$/, '');
  return root && !root.startsWith('**') ? root : null;
}
function foldName(value) { return value.normalize('NFC').toLowerCase(); }
// Whether the native directory holds the relative path, each name compared
// exactly or case-folded in NFC. Every entry with a matching name is tried, so
// one sibling (a precomposed name beside its decomposed spelling, Secrets
// beside secrets) never stands for another. Past MAX_ANCHOR_READS folder
// reads in one call the path is taken to be present.
const MAX_ANCHOR_READS = 1024;
function existsBelow(directory, relative, cache) {
  const parts = relative.split(path.sep).filter(Boolean);
  const below = (current, index) => {
    if (index === parts.length) return true;
    let dirents = cache.get(current);
    if (!dirents) {
      if (cache.size >= MAX_ANCHOR_READS) return true;
      try { dirents = fs.readdirSync(current, { withFileTypes: true }); } catch (_) { dirents = []; }
      cache.set(current, dirents);
    }
    const wanted = parts.at(index), folded = foldName(wanted), last = index === parts.length - 1;
    return dirents.some(item => (item.name === wanted || foldName(item.name) === folded) && (last || item.isDirectory()) &&
      below(path.join(current, item.name), index + 1));
  };
  return below(directory, 0);
}
// The root a rule anchors and the directory are compared in NFC, as a deny
// matches them (an NFC root of an NFC or a decomposed rule spelling is the
// same); the walk reads the native directory. Which bases apply stays native.
// contextRoots (agent-state folders) are bases for deny rules only.
function anchoredDeny({ directory, klass, rules, projectRoot, externalGrants, contextRoots = [], only = null }) {
  const cache = new Map();
  const grantRoots = [...externalGrants.map(grant => grant.rootFact.resolved), ...contextRoots].filter(root => isContainedIn(directory, root));
  const nfcDirectory = directory.normalize('NFC');
  for (const family of FAMILIES.get(klass)) {
    for (const rule of rules.get(family)) {
      if (only && !only(rule)) continue;
      const root = anchoredRoot(rule.pattern);
      if (root === null) continue;
      const absolutePattern = path.isAbsolute(rule.pattern);
      const bases = absolutePattern ? [''] : [projectRoot, ...grantRoots];
      for (const base of bases) {
        const candidate = (absolutePattern ? path.normalize(root) : path.join(base, root)).normalize('NFC');
        if (!isContainedIn(candidate, nfcDirectory) || candidate === nfcDirectory) continue;
        if (klass !== 'write') {
          const from = (base || projectRoot).normalize('NFC');
          const fromRoot = isContainedIn(candidate, from) ? path.relative(from, candidate) : '';
          const first = fromRoot.split(path.sep).at(0);
          // Listings expose names only, and content searches never read VCS or
          // Ringwall state; what is inside them is judged by the walk below.
          if (first === '.ringwall' || first === '.git') continue;
        }
        if (existsBelow(directory, path.relative(nfcDirectory, candidate), cache)) return denyResult(rule);
      }
    }
  }
  return null;
}

// ---- deny prefilter ------------------------------------------------------------

// A deny glob matches only a value that holds its longest literal run, case-
// folded (see literalRun in file-tools.js). One alternation of every deny
// rule's folded run, tested on the folded value, rejects most entries before
// any rule runs, and the runs a value holds select the rules worth running. A
// rule without a run is selected for every value. The alternation is not a
// case-insensitive regex: V8 factors /i alternatives by Unicode case folding,
// so /SA|SB|\u017f/i misses U+017F although /\u017f/i matches it.
// Built once per compiled rules object.
const PREFILTERS = new WeakMap();
const DENY_FAMILIES = ['readDeny', 'writeDeny', 'editDeny'];
function foldValue(value) { return /^[\x00-\x7f]*$/.test(value) ? value.toUpperCase() : foldText(value); }
function denyPrefilter(rules) {
  let prefilter = PREFILTERS.get(rules);
  if (prefilter) return prefilter;
  const groups = new Map(), always = [];
  // A rule is selected by the run of each spelling it is matched in.
  for (const family of DENY_FAMILIES) {
    for (const rule of rules.get(family) || []) {
      const runs = denyPatterns(rule.pattern).map(pattern => literalRun(pattern).folded);
      if (runs.some(run => !run)) { always.push(rule); continue; }
      for (const run of new Set(runs)) {
        if (!groups.has(run)) groups.set(run, []);
        groups.get(run).push(rule);
      }
    }
  }
  const escaped = [...groups.keys()].map(run => run.replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&'));
  const alternation = always.length ? null : new RegExp(escaped.length ? escaped.join('|') : '[^\\s\\S]');
  // Every position where some run starts is a match position of the global
  // alternation, visited in order; the runs starting there are then compared.
  const scanner = new RegExp(escaped.length ? escaped.join('|') : '[^\\s\\S]', 'g');
  const byFirst = new Map();
  for (const run of groups.keys()) {
    if (!byFirst.has(run.charAt(0))) byFirst.set(run.charAt(0), []);
    byFirst.get(run.charAt(0)).push(run);
  }
  // glob.normalize, skipped when it would change nothing.
  const normalize = value => (process.platform === 'win32' && value.includes('\\')) || value.startsWith('./') || value.includes('//') || value.endsWith('/') ? glob.normalize(value) : value;
  // The rules that may match one of the values (as matchesFast reads them),
  // or null when none can. A deny is also matched against a value's NFC
  // spelling (evaluateTargetAccess), so each value selects for that too.
  function select(values) {
    let selected = null;
    for (const given of values) {
      const nfc = /^[\x00-\x7f]*$/.test(given) ? given : given.normalize('NFC');
      for (const raw of nfc === given ? [given] : [given, nfc]) {
        const value = foldValue(normalize(raw));
        if (alternation && !alternation.test(value)) continue;
        if (!selected) selected = new Set(always);
        scanner.lastIndex = 0;
        for (let match = scanner.exec(value); match !== null; match = scanner.exec(value)) {
          for (const run of byFirst.get(value.charAt(match.index))) if (value.startsWith(run, match.index)) for (const rule of groups.get(run)) selected.add(rule);
          scanner.lastIndex = match.index + 1;
        }
      }
    }
    return selected;
  }
  prefilter = Object.freeze({ select });
  PREFILTERS.set(rules, prefilter);
  return prefilter;
}

// ---- (a) entries against the deny families ----------------------------------

// contextRoots (agent-state folders) add deny contexts only; a link into one
// is still outside the scope.
// The subjects are built once; the returned matcher decides them over the
// rules only selects (all rules when only is null), and checks links only
// when asked, so a hard pass and the full pass share one build.
function entryMatcher({ directory, klass, spec, rules, projectRoot, externalGrants, walked, contextRoots = [] }) {
  // A directory has no content to read; a listing or a delete still names it.
  const matchable = walked.entries.filter(entry => !entry.skip && (klass === 'write' || (entry.kind !== 'dir' &&
    (!spec.ext || spec.ext.some(extension => entry.rel.toLowerCase().endsWith(`.${extension}`))))));
  const grantRoots = externalGrants.map(grant => grant.rootFact.resolved);
  const deniedRoots = [...grantRoots, ...contextRoots];
  const prefilter = denyPrefilter(rules);
  // The subjects that selected each rule, in subject order: a subject that
  // selects no rule cannot match one, so the first deny is today's.
  const byRule = new Map();
  const keep = (subject, selected) => {
    if (selected) for (const rule of selected) { if (!byRule.has(rule)) byRule.set(rule, []); byRule.get(rule).push(subject); }
  };
  const addSubject = absolute => {
    const contexts = [];
    if (isContainedIn(absolute, projectRoot)) contexts.push(path.relative(projectRoot, absolute));
    for (const root of deniedRoots) if (isContainedIn(absolute, root)) contexts.push(path.relative(root, absolute));
    const forms = new Set([absolute, absolute.normalize('NFC')]);
    const folded = contexts.flatMap(value => [value, value.normalize('NFC')]);
    const subject = { absolute: [...forms], contexts: [...new Set(folded)] };
    keep(subject, prefilter.select([...subject.absolute, ...subject.contexts]));
  };
  // An entry below the directory has the same subject, built from prefixes:
  // its contexts are the directory's plus its own path. They are suffixes of
  // its absolute spellings (NFC keeps a slash-separated suffix one), so those
  // alone select every rule a context could match. That holds when no root
  // lies strictly inside the directory.
  const roots = [projectRoot, ...deniedRoots];
  const prefixes = roots.every(root => isContainedIn(directory, root) || !isContainedIn(root, directory))
    ? roots.filter(root => isContainedIn(directory, root)).map(root => path.relative(root, directory)) : null;
  const plain = value => /^[\x00-\x7f]*$/.test(value);
  // Each entry already uses '/' below the directory. Convert the common
  // prefix once on Windows instead of re-normalizing it for every file.
  const prefix = directory.endsWith(path.sep) ? directory : directory + path.sep;
  const policyPrefix = prefix.split(path.sep).join('/');
  const directoryPlain = plain(directory);
  const unique = values => values.length < 2 ? values : [...new Set(values)];
  const addEntry = rel => {
    if (!prefixes) { addSubject(path.join(directory, rel)); return; }
    const absolute = policyPrefix + rel;
    const ascii = directoryPlain && plain(rel);
    const forms = ascii ? [absolute] : unique([absolute, absolute.normalize('NFC')]);
    const selected = prefilter.select(forms);
    if (!selected) return;
    const contexts = prefixes.map(prefix => prefix ? `${prefix}/${rel}` : rel);
    const folded = ascii ? contexts : contexts.flatMap(value => [value, value.normalize('NFC')]);
    keep({ absolute: forms, contexts: unique(folded) }, selected);
  };
  for (const entry of matchable) {
    addEntry(entry.rel);
    if (entry.real) addSubject(entry.real);
    if (entry.target) addSubject(entry.target);
  }
  return (only, links) => {
    for (const family of FAMILIES.get(klass)) {
      for (const rule of rules.get(family)) {
        if (only && !only(rule)) continue;
        const absolutePattern = path.isAbsolute(rule.pattern), anyDepth = !absolutePattern && rule.pattern.startsWith('**/');
        const patterns = denyPatterns(rule.pattern);
        for (const subject of byRule.get(rule) || []) {
          const candidates = absolutePattern ? subject.absolute : [...subject.contexts, ...(anyDepth ? subject.absolute : [])];
          if (candidates.some(value => patterns.some(pattern => matchesFast(value, pattern, true)))) return denyResult(rule);
        }
      }
    }
    if (links && spec.followLinks) {
      for (const entry of matchable) {
        if (entry.kind !== 'link' || !entry.target) continue;
        const inside = isContainedIn(entry.target, projectRoot) || grantRoots.some(root => isContainedIn(entry.target, root));
        if (!inside) return { decision: 'deny', reasonCode: 'PATH_OUTSIDE_SCOPE', layer: 'file-tools', ruleId: 'PATH_OUTSIDE_SCOPE', policyPointer: '/dataAccess/requireExplicitAllow' };
      }
    }
    return null;
  };
}

// The decision for one directory target: a deny from an anchored root or a
// present entry, or the index limit. walked comes from the observation budget.
// deny is decided over every rule in today's order. hardDeny is the first
// hard (self-protection) rule that matches an anchored root or an entry, for
// the hard pass of evaluate.js; both share one build of the entry subjects.
function decideSubtree({ directory, subtree, spec, walked, rules, projectRoot, externalGrants, contextRoots = [] }) {
  const klass = subtree.klass, hard = rule => rule.hard === true, anyHard = FAMILIES.get(klass).some(family => rules.get(family).some(hard));
  const entries = klass === 'names' || !walked ? null : entryMatcher({ directory, klass, spec, rules, projectRoot, externalGrants, walked, contextRoots });
  const hardDeny = anyHard ? anchoredDeny({ directory, klass, rules, projectRoot, externalGrants, contextRoots, only: hard }) || (entries && entries(hard, false)) || null : null;
  const anchored = anchoredDeny({ directory, klass, rules, projectRoot, externalGrants, contextRoots });
  if (anchored) return { deny: anchored, limit: false, hardDeny };
  if (!entries) return { deny: null, limit: false, hardDeny };
  const deny = entries(null, true);
  return { deny, limit: !deny && walked.overflow, hardDeny };
}

// ---- agent-state shapes ----------------------------------------------------------

// Whether every entry a plain walk of an agent-state folder found fits its
// typed shape (see agent-state.js): 'flat' holds direct files only, 'flat-md'
// direct .md files only, 'tree' files and folders at any depth. A link or any
// other kind of entry is outside. Each file is read with lstat (bounded by the
// walk's own count) and must be a regular file with exactly one name: a listing
// never stands in for that check. Returns 'ok', 'outside', 'alias' or 'limit'.
function agentStateEntries(directory, walked, shape) {
  if (walked.overflow) return 'limit';
  for (const entry of walked.entries) {
    const flat = shape !== 'tree';
    if (entry.kind === 'dir' ? flat : entry.kind !== 'file') return 'outside';
    if (flat && entry.rel.includes('/')) return 'outside';
    if (shape === 'flat-md' && (entry.rel.length <= 3 || !entry.rel.endsWith('.md'))) return 'outside';
    if (entry.kind !== 'file') continue;
    let stat;
    try { stat = fs.lstatSync(path.join(directory, entry.rel), { bigint: true }); } catch (_) { return 'outside'; }
    if (!stat.isFile()) return 'outside';
    if (stat.nlink !== 1n) return 'alias';
  }
  return 'ok';
}

module.exports = { walk, walkSpec, profileKey, splitGlobTokens, decideSubtree, denyPrefilter, anchoredRoot, agentStateEntries, gitSearch, MAX_ENTRIES, MAX_CALL_ENTRIES,
  MAX_MATCH_STEPS, MAX_CALL_STEPS, MAX_DEPTH };
