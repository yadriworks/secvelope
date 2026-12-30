// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Generates a CycloneDX 1.5 JSON SBOM for @yadriworks/secvelope-cli and its bundled @yadriworks/secvelope-core.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = path.resolve(__dirname, '..');

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function generateSbom({ root = ROOT, outPath = null, tarballPath = null, timestamp = new Date().toISOString() } = {}) {
  const cliPkg = readJson(path.join(root, 'packages', 'cli', 'package.json'));
  const corePkg = readJson(path.join(root, 'packages', 'core', 'package.json'));
  const cliPurl = `pkg:npm/%40yadriworks/secvelope-cli@${cliPkg.version}`;
  const corePurl = `pkg:npm/%40yadriworks/secvelope-core@${corePkg.version}`;

  const mainHashes = [];
  if (tarballPath && fs.existsSync(tarballPath)) {
    mainHashes.push({ alg: 'SHA-256', content: sha256File(tarballPath) });
  }

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            name: 'secvelope-generate-sbom',
            version: cliPkg.version,
            publisher: 'YadriWorks Inc.',
          },
        ],
      },
      supplier: {
        name: 'YadriWorks Inc.',
        url: ['https://github.com/yadriworks/secvelope'],
      },
      component: {
        type: 'application',
        'bom-ref': cliPurl,
        group: '@yadriworks',
        name: 'secvelope-cli',
        version: cliPkg.version,
        description: cliPkg.description,
        purl: cliPurl,
        licenses: [{ license: { id: cliPkg.license } }],
        ...(mainHashes.length ? { hashes: mainHashes } : {}),
        externalReferences: [
          { type: 'vcs', url: 'https://github.com/yadriworks/secvelope' },
          { type: 'website', url: 'https://github.com/yadriworks/secvelope#readme' },
          { type: 'issue-tracker', url: 'https://github.com/yadriworks/secvelope/issues' },
        ],
      },
    },
    components: [
      {
        type: 'library',
        'bom-ref': corePurl,
        group: '@yadriworks',
        name: 'secvelope-core',
        version: corePkg.version,
        description: corePkg.description,
        purl: corePurl,
        scope: 'required',
        licenses: [{ license: { id: corePkg.license } }],
        properties: [
          { name: 'secvelope:bundled', value: 'true' },
          { name: 'secvelope:runtime-dependencies', value: '0' },
        ],
      },
    ],
    dependencies: [
      {
        ref: cliPurl,
        dependsOn: [corePurl],
      },
      {
        ref: corePurl,
        dependsOn: [],
      },
    ],
    properties: [
      { name: 'secvelope:engines:node', value: cliPkg.engines.node },
      { name: 'secvelope:zero-third-party-runtime-deps', value: 'true' },
    ],
  };

  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(sbom, null, 2) + '\n', 'utf8');
  }
  return sbom;
}

if (require.main === module) {
  const args = process.argv.slice(2);
  let outPath = path.join(ROOT, 'sbom.cdx.json');
  let tarballPath = null;
  for (let i = 0; i < args.length; i += 1) {
    if (args.at(i) === '--out' && args.at(i + 1)) { outPath = args.at(i + 1); i += 1; }
    else if (args.at(i) === '--tarball' && args.at(i + 1)) { tarballPath = args.at(i + 1); i += 1; }
  }
  const sbom = generateSbom({ root: ROOT, outPath, tarballPath });
  console.log(`sbom: wrote ${outPath} (CycloneDX ${sbom.specVersion}, ${sbom.components.length} bundled component(s))`);
}

module.exports = { generateSbom };
