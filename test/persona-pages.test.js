// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const DIR = path.join(ROOT, 'docs', 'personas');
const PAGES = ['index.html', '01-solo-dev.html', '02-platform-eng.html', '03-mcp-builder.html',
  '04-security-ciso.html', '05-defense-airgapped.html', '06-devops-k8s.html', '07-aws-gcp.html',
  '08-agency.html', '09-framework-vendor.html', '10-compliance-grc.html'];

// Every href/src value in an HTML page.
function links(html) {
  const out = [];
  for (const m of html.matchAll(/\b(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) out.push(m[1] ?? m[2]);
  return out;
}

// Relative links in `file` whose target file does not exist inside `root`.
function brokenLinks(file, root) {
  const broken = [];
  for (const raw of links(fs.readFileSync(file, 'utf8'))) {
    const href = raw.trim().replace(/&amp;/g, '&');
    if (href === '' || href.startsWith('#') || /^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('//')) continue;
    const rel = decodeURIComponent(href.split('#')[0].split('?')[0]);
    if (rel === '') continue;
    const target = path.resolve(path.dirname(file), rel);
    const inside = path.relative(root, target);
    if (inside.startsWith('..') || path.isAbsolute(inside) || !fs.existsSync(target)) broken.push(raw);
  }
  return broken;
}

test('docs/personas holds the index and the ten persona pages', () => {
  for (const page of PAGES) assert.ok(fs.existsSync(path.join(DIR, page)), `docs/personas/${page} exists`);
});

test('persona pages link only to files that exist', () => {
  const failures = [];
  let checked = 0;
  for (const page of fs.readdirSync(DIR).filter(n => n.endsWith('.html')).sort()) {
    const file = path.join(DIR, page);
    checked += links(fs.readFileSync(file, 'utf8')).length;
    for (const href of brokenLinks(file, ROOT)) failures.push(`docs/personas/${page}: ${href}`);
  }
  assert.ok(checked > PAGES.length, 'the pages carry links to check');
  assert.deepEqual(failures, [], `broken links:\n${failures.join('\n')}`);
});

test('the link check reports a link to a missing file', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'persona-links-'));
  try {
    fs.mkdirSync(path.join(root, 'docs', 'personas'), { recursive: true });
    fs.writeFileSync(path.join(root, 'README.md'), '# x\n');
    const page = path.join(root, 'docs', 'personas', 'p.html');
    fs.writeFileSync(page, '<a href="../../README.md#top">ok</a><a href="https://example.com/">ext</a>'
      + '<a href="#here">frag</a><a href="../missing.md">bad</a><img src="nope.png"><a href="../../../outside.md">out</a>');
    assert.deepEqual(brokenLinks(page, root), ['../missing.md', 'nope.png', '../../../outside.md']);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('README links the persona index once', () => {
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.equal(readme.split('docs/personas/index.html').length - 1, 1);
});
