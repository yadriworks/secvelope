// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Expands an unquoted shell glob (* and ?) the way bash and zsh would, so the
// gate can check the words the command really receives. The match is a
// superset of the shell's: dot files and every letter case match too, and a
// component of two or more stars also matches any number of directories
// (bash globstar, zsh ** and ***). Returns the matches spelled as the pattern
// is (relative to cwd, or absolute), [] when nothing matches, or null when the
// walk or the match count exceeds its bound. A folder the ** walk cannot list
// is skipped, as the shell skips it, and the result is marked `unlisted`: code
// that joins a pattern to a folder name reaches below such a folder without
// listing it, so a caller standing in for that join cannot use the result.
const fs = require('node:fs');
const path = require('node:path');

const GLOB_MATCH_LIMIT = 128;
const GLOB_WALK_LIMIT = 2048;
function globComponent(component) {
  return new RegExp(`^${component.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*+/g, '.*').replace(/\?/g, '.')}$`, 'is');
}
function isDirectoryEntry(directory, entry) {
  if (entry.isDirectory()) return true;
  if (!entry.isSymbolicLink()) return false;
  try { return fs.statSync(path.join(directory, entry.name)).isDirectory(); } catch (_) { return false; }
}
function exists(file) {
  try { fs.lstatSync(file); return true; } catch (_) { return false; }
}
function readEntries(directory) {
  try { return fs.readdirSync(directory, { withFileTypes: true }); } catch (_) { return null; }
}
function expandGlob(root, cwd, pattern) {
  const absolute = path.isAbsolute(pattern);
  const spell = (state, name) => state.spell === null ? name : `${state.spell}/${name}`;
  const anchor = absolute ? path.parse(pattern).root : '';
  let states = [{ dir: absolute ? path.resolve(root, anchor) : path.resolve(root, cwd || '.'),
    spell: absolute ? anchor.slice(0, -1) : null }];
  const components = pattern.split('/');
  let walked = 0, unlisted = false;
  for (let k = absolute ? 1 : 0; k < components.length; k += 1) {
    const component = components.at(k), last = k === components.length - 1;
    if (component === '') { if (last) states = states.map(state => ({ ...state, spell: `${state.spell}/` })); continue; }
    if (!/[*?]/.test(component)) { states = states.map(state => ({ dir: path.join(state.dir, component), spell: spell(state, component) })); continue; }
    const next = [];
    if (/^\*{2,}$/.test(component) && !last) {
      // Zero or more directories, breadth first.
      const queue = states.slice();
      while (queue.length) {
        const state = queue.shift();
        next.push(state);
        if ((walked += 1) > GLOB_WALK_LIMIT) return null;
        const entries = readEntries(state.dir);
        if (entries === null) { unlisted = true; continue; }
        for (const entry of entries) if (isDirectoryEntry(state.dir, entry)) queue.push({ dir: path.join(state.dir, entry.name), spell: spell(state, entry.name) });
      }
      states = next; continue;
    }
    const matcher = globComponent(component);
    for (const state of states) {
      for (const entry of readEntries(state.dir) || []) {
        if (!matcher.test(entry.name) || (!last && !isDirectoryEntry(state.dir, entry))) continue;
        next.push({ dir: path.join(state.dir, entry.name), spell: spell(state, entry.name) });
        if (next.length > GLOB_WALK_LIMIT) return null;
      }
    }
    states = next;
  }
  // Literal components after the last wildcard name entries that must exist.
  const lastWildcard = components.findLastIndex(component => /[*?]/.test(component));
  if (lastWildcard < components.length - 1) states = states.filter(state => exists(state.dir));
  if (states.length > GLOB_MATCH_LIMIT) return null;
  const matches = states.map(state => absolute && state.spell === '' ? '/' : state.spell);
  if (unlisted) matches.unlisted = true;
  return matches;
}
module.exports = { expandGlob };
