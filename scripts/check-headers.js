// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// Checks that every emitted .js/.ts/.rs/.py/.c/.sh file carries the required
// SPDX header, in the right comment style, at the right position (line 1, or
// line 2 immediately after a shebang) -- not merely present somewhere in the
// file. Also checks that the license/community files and package.json's
// license field agree.
//
// License split: the engine and CLI (everything outside examples/ and
// policies/) are LicenseRef-Secvelope-Personal-1.0. The adapters under examples/ and the policies
// under policies/ are Apache-2.0, and each of those trees carries the verbatim
// Apache License 2.0 text as its LICENSE.

const fs = require('node:fs');
const path = require('node:path');
const { repoRoot, gateFiles, readTextOrFail, opaqueId, sha256Hex, runCli } = require('./lib/scan-utils');

const SPDX_ID_PREFIX = 'SPDX-License-Identifier: ';
const PERSONAL_ID = 'LicenseRef-Secvelope-Personal-1.0';
const APACHE_ID = 'Apache-2.0';
const APACHE_TREES = ['examples/', 'policies/'];
// sha256 of https://www.apache.org/licenses/LICENSE-2.0.txt, byte for byte.
const APACHE_TEXT_SHA256 = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30';
const APACHE_TEXT_FILES = ['examples/LICENSE', 'policies/LICENSE', 'LICENSES/Apache-2.0.txt'];
const SPDX_COPYRIGHT_LINE = 'SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.';

const HASH_COMMENT_EXT = new Set(['.py', '.sh']);
const SLASH_COMMENT_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.rs', '.c']);
const HEADER_EXTENSIONS = new Set([...HASH_COMMENT_EXT, ...SLASH_COMMENT_EXT]);

function commentPrefixFor(ext) {
  if (HASH_COMMENT_EXT.has(ext)) return '#';
  return '//';
}

function licenseIdFor(relPath) {
  return APACHE_TREES.some(tree => relPath.startsWith(tree)) ? APACHE_ID : PERSONAL_ID;
}

// A file of any type under examples/ or policies/ that names an SPDX identifier
// must name Apache-2.0, so a Dockerfile or YAML manifest cannot keep a stale one.
function checkTreeIdentifier(root, relPath) {
  if (licenseIdFor(relPath) !== APACHE_ID || HEADER_EXTENSIONS.has(path.extname(relPath))) return null;
  for (const line of readTextOrFail(root, relPath).split('\n')) {
    const at = line.indexOf(SPDX_ID_PREFIX);
    if (at >= 0 && line.slice(at + SPDX_ID_PREFIX.length).trim() !== APACHE_ID) {
      return { relPath, reason: 'wrong-spdx-identifier' };
    }
  }
  return null;
}

function checkFileHeader(root, relPath) {
  const ext = path.extname(relPath);
  if (!HEADER_EXTENSIONS.has(ext)) return checkTreeIdentifier(root, relPath);
  const text = readTextOrFail(root, relPath);
  const lines = text.split('\n');
  const prefix = commentPrefixFor(ext);
  let idx = 0;
  if (lines[0] && lines[0].startsWith('#!')) idx = 1;
  const idLine = lines.at(idx);
  const copyrightLine = lines.at(idx + 1);
  const wantId = `${prefix} ${SPDX_ID_PREFIX}${licenseIdFor(relPath)}`;
  const wantCopyright = `${prefix} ${SPDX_COPYRIGHT_LINE}`;
  if (idLine !== wantId || copyrightLine !== wantCopyright) {
    return { relPath, reason: 'missing-or-misplaced-spdx-header' };
  }
  return null;
}

function checkLicenseAgreement(root) {
  const violations = [];
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  if (pkg.license !== 'SEE LICENSE IN LICENSE') {
    violations.push({ relPath: 'package.json', reason: 'license-field-mismatch' });
  }
  const licenseText = fs.readFileSync(path.join(root, 'LICENSE'), 'utf8');
  if (sha256Hex(licenseText) !== '7c97dbb280c690bf3e69a19ecf69e504a01cde52382162c2e25b3328eed051e2') {
    violations.push({ relPath: 'LICENSE', reason: 'unexpected-license-text' });
  }
  for (const rel of APACHE_TEXT_FILES) {
    const abs = path.join(root, rel);
    if (!fs.existsSync(abs)) {
      violations.push({ relPath: rel, reason: 'missing-required-file' });
    } else if (sha256Hex(fs.readFileSync(abs, 'utf8')) !== APACHE_TEXT_SHA256) {
      violations.push({ relPath: rel, reason: 'unexpected-license-text' });
    }
  }
  for (const required of ['NOTICE', 'COMMERCIAL-LICENSE.md']) {
    if (!fs.existsSync(path.join(root, required))) {
      violations.push({ relPath: required, reason: 'missing-required-file' });
    }
  }
  return violations;
}

function checkHeaders(root) {
  const violations = gateFiles(root).map(rel => checkFileHeader(root, rel)).filter(Boolean);
  violations.push(...checkLicenseAgreement(root));
  return violations.map(v => ({ rule: v.reason, fileId: opaqueId(v.relPath) }));
}
if (require.main === module) runCli('headers', checkHeaders);
module.exports = { checkHeaders };
