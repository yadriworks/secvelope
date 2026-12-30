// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const cliPackage = require('../package.json');

const MIN_NODE_MAJOR = 22;
const MIN_NODE_MINOR = 14;
const MIN_NODE_PATCH = 0;
const MIN_NODE_VERSION = `${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.${MIN_NODE_PATCH}`;

function parseNodeVersion(raw = process.versions.node) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(raw || ''));
  if (!match) return null;
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) };
}

function isSupportedNode(raw = process.versions.node) {
  const parsed = parseNodeVersion(raw);
  if (!parsed) return false;
  if (parsed.major > MIN_NODE_MAJOR) return true;
  if (parsed.major < MIN_NODE_MAJOR) return false;
  if (parsed.minor > MIN_NODE_MINOR) return true;
  if (parsed.minor < MIN_NODE_MINOR) return false;
  return parsed.patch >= MIN_NODE_PATCH;
}

function assertSupportedNode(raw = process.versions.node) {
  if (isSupportedNode(raw)) return true;
  const err = new Error(`Node.js ${MIN_NODE_VERSION} or newer is required (Node 20 is end-of-life; found ${raw}).`);
  err.code = 'E_NODE_VERSION';
  err.publicMessage = err.message;
  err.publicNext = `Upgrade to Node.js ${MIN_NODE_VERSION}+ (LTS) and retry.`;
  throw err;
}

// scripts/pack-cli.js stamps lib/build-info.json into the packed copy only; a source
// checkout has none, and a malformed stamp is ignored rather than trusted.
function buildIdentity() {
  let info;
  try {info=JSON.parse(fs.readFileSync(path.join(__dirname,'build-info.json'),'utf8'));}catch{return {commit:null,dirty:null};}
  const keys=info&&typeof info==='object'&&!Array.isArray(info)?Object.keys(info).sort().join(','):'';
  if(keys!=='commit,dirty'||typeof info.commit!=='string'||!/^[0-9a-f]{40}$/.test(info.commit)||typeof info.dirty!=='boolean')return {commit:null,dirty:null};
  return {commit:info.commit,dirty:info.dirty};
}
function versionReport() { return {name:cliPackage.name,version:cliPackage.version,...buildIdentity()}; }
function versionLine(report) {
  if(!report.commit)return `secvelope ${report.version}`;
  return `secvelope ${report.version} (commit ${report.commit.slice(0,12)}${report.dirty?', plus uncommitted changes':''})`;
}
module.exports = { versionReport, versionLine, MIN_NODE_VERSION, parseNodeVersion, isSupportedNode, assertSupportedNode };
