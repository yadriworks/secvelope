// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { generateSbom } = require('../scripts/generate-sbom');

const ROOT = path.resolve(__dirname, '..');

test('Item 1: generate-sbom.js produces a valid CycloneDX 1.5 JSON SBOM', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-sbom-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const outPath = path.join(dir, 'sbom.cdx.json');
  const fakeTarball = path.join(dir, 'cli.tgz');
  fs.writeFileSync(fakeTarball, 'fake-tarball-bytes');

  const sbom = generateSbom({ root: ROOT, outPath, tarballPath: fakeTarball });
  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.specVersion, '1.5');
  assert.match(sbom.serialNumber, /^urn:uuid:/);
  assert.equal(sbom.metadata.component.name, 'secvelope-cli');
  assert.equal(sbom.metadata.component.group, '@yadriworks');
  assert.equal(sbom.metadata.component.hashes.length, 1);
  assert.equal(sbom.metadata.component.hashes[0].alg, 'SHA-256');
  assert.equal(sbom.components.length, 1);
  assert.equal(sbom.components[0].name, 'secvelope-core');
  assert.ok(fs.existsSync(outPath));
  const parsed = JSON.parse(fs.readFileSync(outPath, 'utf8'));
  assert.equal(parsed.specVersion, '1.5');
});

test('Item 1: release-npm.yml is strictly workflow_dispatch-only with provenance and OIDC id-token: write', () => {
  const wf = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'release-npm.yml'), 'utf8');
  assert.match(wf, /workflow_dispatch:/);
  assert.doesNotMatch(wf, /^\s*(push|pull_request|schedule|release):/m);
  assert.match(wf, /id-token:\s*write/);
  assert.match(wf, /npm publish .*--provenance --access public/);
  assert.match(wf, /generate-sbom.js/);
});

test('Item 1: docs/release-policy.md documents support windows, provenance, SBOM, and Node >=22.14.0', () => {
  const doc = fs.readFileSync(path.join(ROOT, 'docs', 'release-policy.md'), 'utf8');
  assert.match(doc, /Support Window/);
  assert.match(doc, /CycloneDX 1.5/);
  assert.match(doc, /--provenance/);
  assert.match(doc, /22.14.0/);
});
