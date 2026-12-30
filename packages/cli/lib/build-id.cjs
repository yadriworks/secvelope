// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

// The build a CLI process or a local service runs: the CLI version for people, then 16 hex digits
// that change whenever a shipped code or data file of the CLI or of its core changes (an npm
// upgrade, a git pull, a local edit). The service reports its build in runtime.json and /health;
// a client of another build replaces it (lib/service.cjs replacement, bin/secvelope.cjs ensureService).
//
// The shipped files are the .js, .cjs, .mjs and .json files under each entry of a package's
// package.json "files" list (plain paths, as both manifests use), plus that package.json. Tests,
// docs and node_modules are never read. Each file contributes its path inside its package, its
// size, mtimeMs and ctimeMs, and no contents: one stat per file keeps the cost to about 3 ms per
// process for both packages, against 7 ms or more for reading and hashing them. The ctime is
// there for npm, which gives every file it extracts the same fixed mtime; writing a file always sets
// a new ctime, so even a reinstall that keeps the version and every size changes the build. A
// spurious change (a touch, a chmod) costs one service restart, never a wrong decision.
const CODE_FILE = /\.(?:c?js|mjs|json)$/;
const VERSION_SHOWN = /[^0-9A-Za-z.-]/g;
const BUILD_PATTERN = /^[0-9A-Za-z.-]{1,40}\+[0-9a-f]{16}$/;

function failure(code) { const error = new Error(code); error.code = code; return error; }

// The CLI package this file belongs to, then the core it loads: bundled in an npm install, the
// workspace folder in a source checkout. The core is found the way require() finds it from this
// folder (the nearest node_modules/@yadriworks/secvelope-core going up, symlinks resolved), which
// costs a few stats; require.resolve, about a millisecond more per process, is the fallback.
const CORE_NAME = '@yadriworks/secvelope-core';
function coreRoot() {
  for (let dir = __dirname; ; dir = path.dirname(dir)) {
    if (path.basename(dir) !== 'node_modules') {
      const candidate = `${dir}/node_modules/${CORE_NAME}`;
      if (fs.statSync(`${candidate}/package.json`, { throwIfNoEntry: false })) return fs.realpathSync(candidate);
    }
    if (path.dirname(dir) === dir) return path.dirname(require.resolve('@yadriworks/secvelope-core'));
  }
}
function packageRoots() { return [path.resolve(__dirname, '..'), coreRoot()]; }

function shippedFiles(root, entries) {
  const found = ['package.json'];
  function walk(rel) {
    for (const entry of fs.readdirSync(`${root}/${rel}`, { withFileTypes: true })) {
      if (entry.name === 'node_modules') continue;
      const child = `${rel}/${entry.name}`;
      if (entry.isDirectory()) walk(child);
      else if (entry.isFile() && CODE_FILE.test(entry.name)) found.push(child);
    }
  }
  for (const entry of entries) {
    if (typeof entry !== 'string' || entry === '' || path.isAbsolute(entry) || entry.split(/[\\/]/).includes('..')) continue;
    const rel = entry.replace(/\/+$/, '');
    const stat = fs.statSync(`${root}/${rel}`, { throwIfNoEntry: false });
    if (!stat) continue;
    if (stat.isDirectory()) walk(rel);
    else if (stat.isFile() && CODE_FILE.test(rel) && rel !== 'package.json') found.push(rel);
  }
  return found.sort();
}

// roots: package folders, the first one naming the version. Throws SECVELOPE_BUILD_UNREADABLE when a
// package cannot be read (for example while an install is replacing it).
function computeBuildId(roots) {
  try {
    const hash = crypto.createHash('sha256');
    let version = null;
    for (const root of roots) {
      const manifest = JSON.parse(fs.readFileSync(`${root}/package.json`, 'utf8'));
      if (!manifest || typeof manifest.name !== 'string' || typeof manifest.version !== 'string' || !Array.isArray(manifest.files)) throw failure('SECVELOPE_BUILD_UNREADABLE');
      if (version === null) version = manifest.version;
      let listing = `${manifest.name}\n`;
      for (const rel of shippedFiles(root, manifest.files)) {
        const stat = fs.statSync(`${root}/${rel}`);
        listing += `${rel}\0${stat.size}\0${stat.mtimeMs}\0${stat.ctimeMs}\n`;
      }
      hash.update(listing);
    }
    if (version === null) throw failure('SECVELOPE_BUILD_UNREADABLE');
    const shown = version.replace(VERSION_SHOWN, '-').slice(0, 40) || '0';
    return `${shown}+${hash.digest('hex').slice(0, 16)}`;
  } catch (_) { throw failure('SECVELOPE_BUILD_UNREADABLE'); }
}

// Computed once per process: a service keeps the build it started with, and a client compares the
// build it loaded with.
let cached = null;
function buildId() {
  if (cached !== null) return cached;
  let roots;
  try { roots = packageRoots(); } catch (_) { throw failure('SECVELOPE_BUILD_UNREADABLE'); }
  cached = computeBuildId(roots);
  return cached;
}

module.exports = { buildId, computeBuildId, BUILD_PATTERN };
