// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Normalization derives from the retained MIT source; explicit-root I/O is local.
const fs = require('node:fs');
const path = require('node:path');
function shellUnescape(s) {
  return s
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\([0-3][0-7]{2})/g, (_, o) => String.fromCharCode(parseInt(o, 8)));
}

const BIDI_CONTROL_RE = /[‎‏‪-‮⁦-⁩؜]/;

function normalizeInputString(raw) {
  const r = normalizeInputStringEx(raw);
  return r.ok ? r.value : null;
}

// The policy spelling of a path: decoded as below, then in NFC.
function normalizeInputStringEx(raw) {
  const decoded = decodeInputStringEx(raw);
  if (!decoded.ok) return decoded;
  let s = decoded.value;
  try { s = s.normalize('NFC'); } catch { /* old runtimes */ }
  return { ok: true, value: s };
}

// The spelling a filesystem opens: percent and shell escapes decoded and
// separators collapsed, but not normalized. A name stored decomposed (NFD) is
// a different name from its NFC spelling on a filesystem that keeps them apart.
function decodeInputStringEx(raw) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 16384 || !raw.isWellFormed()) return { ok: false, reason: 'empty-input' };
  if (raw.indexOf('\0') !== -1) return { ok: false, reason: 'null-byte' };
  if (BIDI_CONTROL_RE.test(raw)) return { ok: false, reason: 'bidi-control' };

  // Drive-qualified Win32 input uses backslashes as separators even
  // before a numeric filename. Decode escaped text only after separating it.
  let s = raw;
  if (process.platform === 'win32' && /^[A-Za-z]:[\\/]/.test(raw)) {
    // An escaped component after a slash still requires shell decoding.
    s = raw.split('/').map(part => part.startsWith('\\') ? part : part.replaceAll('\\', '/')).join('/');
  }

  for (let i = 0; i < 8; i += 1) {
    let next;
    try { next = decodeURIComponent(s); } catch { return { ok: false, reason: 'invalid-encoding' }; }
    if (next === s) break;
    if (next.indexOf('\0') !== -1) return { ok: false, reason: 'null-byte' };
    if (BIDI_CONTROL_RE.test(next)) return { ok: false, reason: 'bidi-control' };
    s = next;
    if (i === 7) return { ok: false, reason: 'decode-limit' };
  }

  s = shellUnescape(s);
  if (!s.isWellFormed()) return { ok: false, reason: 'invalid-unicode' };
  if (s.indexOf('\0') !== -1) return { ok: false, reason: 'null-byte' };
  if (BIDI_CONTROL_RE.test(s)) return { ok: false, reason: 'bidi-control' };

  s = s.replace(/\\/g, '/').replace(/\/{2,}/g, '/');

  return { ok: true, value: s };

}

function rootPath(root) {
  if (typeof root !== 'string' || !root || !path.isAbsolute(root) || !root.isWellFormed() || root.includes('\0')) return null;
  try { const real = fs.realpathSync.native(root); return fs.statSync(real).isDirectory() ? real : null; }
  catch (_) { return null; }
}
function failure(error) {
  if (['EACCES', 'EPERM'].includes(error.code)) return { ok: false, reason: 'access-denied' };
  if (['ELOOP', 'BROKEN_SYMLINK'].includes(error.code)) return { ok: false, reason: 'broken-symlink' };
  return { ok: false, reason: 'unresolvable' };
}
function resolveComponents(value, root) {
  const anchor = path.isAbsolute(value) ? path.parse(value).root : '';
  const components = value.slice(anchor.length).split('/').filter(Boolean);
  // Work from a native drive root even for a slash-only absolute path.
  let current = anchor ? path.resolve(root, anchor) : root, missing = false, viaSymlink = false;
  for (const component of components) {
    if (missing) {
      if (component === '..' || component === '.') return { ok: false, reason: 'unresolvable' };
      current = path.join(current, component); continue;
    }
    try {
      // Resolve every ancestor before interpreting the next '..'. Lexical
      // path.resolve on the whole input would erase symlink traversal.
      if (!fs.statSync(current).isDirectory()) return { ok: false, reason: 'unresolvable' };
      if (component === '.') continue;
      if (component === '..') { current = path.dirname(current); continue; }
      const next = path.join(current, component);
      let entry;
      try { entry = fs.lstatSync(next); }
      catch (error) {
        if (error.code !== 'ENOENT') return failure(error);
        current = next; missing = true; continue;
      }
      try { current = fs.realpathSync.native(next); }
      catch (error) { return entry.isSymbolicLink() && error.code === 'ENOENT' ? { ok: false, reason: 'broken-symlink' } : failure(error); }
      viaSymlink = viaSymlink || entry.isSymbolicLink();
    } catch (error) {
      return failure(error);
    }
  }
  return { ok: true, resolved: current, leafExists: !missing, viaSymlink };
}
function isContainedIn(resolved, root) {
  if (typeof resolved !== 'string' || typeof root !== 'string' || !path.isAbsolute(resolved) || !path.isAbsolute(root)) return false;
  // Compare native and policy separators without collapsing dot segments or folding case.
  if (path.sep === '\\') {
    resolved = resolved.replaceAll('/', path.sep);
    root = root.replaceAll('/', path.sep);
  }
  return resolved === root || resolved.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
}
function canonicalPath(rawPath, options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options) || Object.keys(options).some(key => key !== 'root')) return { ok: false, reason: 'root-invalid' };
  const root = rootPath(options.root);
  if (!root) return { ok: false, reason: 'root-invalid' };
  const native = decodeInputStringEx(rawPath);
  if (!native.ok) return { ok: false, reason: native.reason };
  const norm = normalizeInputStringEx(rawPath);
  // Components are resolved by the native spelling, so resolved, existence and
  // the missing suffix describe the object the filesystem opens; normalized is
  // the NFC policy spelling and never selects a different object.
  const result = resolveComponents(native.value, root);
  if (!result.ok) return result;
  // Native resolution supplies existing component spelling. A same-inode alias
  // can be a symlink, so it cannot authorize folding distinct directory names.
  return { ...result, normalized: norm.value, caseInsensitive: false,
    foldedResolved: result.resolved, contained: isContainedIn(result.resolved, root) };
}
function canonicalizeRoot(raw, projectRoot) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.replace(/\/\*\*?$/, '');
  if (trimmed.includes('*') || trimmed.includes('?')) return null;
  const result = canonicalPath(trimmed, { root: projectRoot });
  return result.ok ? result.resolved : null;
}
function firstContainingRoot(resolved, roots, projectRoot) {
  if (!Array.isArray(roots)) return null;
  for (const raw of roots) { const root = canonicalizeRoot(raw, projectRoot); if (root && isContainedIn(resolved, root)) return root; }
  return null;
}
module.exports = { canonicalPath, canonicalizeRoot, firstContainingRoot, isContainedIn, normalizeInputString, normalizeInputStringEx, decodeInputStringEx };
