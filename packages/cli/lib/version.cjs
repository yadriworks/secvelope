// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const cliPackage = require('../package.json');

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
  if(!report.commit)return `ringwall ${report.version}`;
  return `ringwall ${report.version} (commit ${report.commit.slice(0,12)}${report.dirty?', plus uncommitted changes':''})`;
}
module.exports = { versionReport, versionLine };
