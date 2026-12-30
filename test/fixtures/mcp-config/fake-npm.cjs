// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A stand-in for `npm view` as the version pin calls it (packages/cli/lib/mcp-pin.cjs), put first on
// PATH by the mcp tests so no test reaches the registry. Every package resolves to 1.2.3, published
// 30 days before now with attestations, unless FAKE_NPM_FRESH names it (published 2 days ago, no
// attestations). FAKE_NPM_VERSION replaces 1.2.3 (a new release). Each argv is appended to $FAKE_NPM_LOG
// when it is set.
const fs = require('node:fs');
const argv = process.argv.slice(2);
if (process.env.FAKE_NPM_LOG) fs.appendFileSync(process.env.FAKE_NPM_LOG, `${JSON.stringify(argv)}\n`);
const [verb, spec, ...fields] = argv;
if (verb !== 'view' || fields.at(-1) !== '--json') { process.stderr.write('unsupported\n'); process.exit(1); }
const at = spec.indexOf('@', spec.startsWith('@') ? 1 : 0);
const name = at === -1 ? spec : spec.slice(0, at);
const version = process.env.FAKE_NPM_VERSION || '1.2.3';
const fresh = (process.env.FAKE_NPM_FRESH || '').split(',').includes(name);
const published = new Date(Date.now() - (fresh ? 2 : 30) * 86400000).toISOString();
const out = { version };
if (fields.includes('dist.integrity')) out['dist.integrity'] = `sha512-${Buffer.from(name).toString('base64')}`;
if (fields.includes('time')) out.time = Object.fromEntries([['created', published], [version, published]]);
if (fields.includes('dist.attestations') && !fresh) out['dist.attestations'] = { url: `https://registry.example/attestations/${name}@${version}`, provenance: { predicateType: 'https://slsa.dev/provenance/v1' } };
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
