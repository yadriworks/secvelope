// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Shared project fixtures for the kernel tests. This file holds helpers only, no tests.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
function fixture() {
  const parent = path.join(os.homedir(),'.secvelope-kernel-tests');
  fs.mkdirSync(parent,{recursive:true,mode:0o700});
  const root = fs.mkdtempSync(path.join(parent,'case-'));
  for (const name of ['docs','drafts','.secvelope']) fs.mkdirSync(path.join(root,name),{mode:0o700});
  fs.writeFileSync(path.join(root,'docs/allowed.txt'),'ALLOWED_BYTES');
  fs.writeFileSync(path.join(root,'.env'),'SYNTHETIC_PRIVATE_BYTES');
  fs.writeFileSync(path.join(root,'.secvelope/remote.json'),'SYNTHETIC_TOKEN');
  fs.writeFileSync(path.join(root,'drafts/existing.txt'),'ORIGINAL');
  fs.writeFileSync(path.join(root,'drafts/orphan.txt'),'ORIGINAL');
  return root;
}
function policy() { return {agentId:'kernel-test',mode:'enforce',identity:{role:'developer'},
  dataAccess:{readAllow:['docs/**'],readDeny:['**/.env*'],writeAllow:['drafts/**'],writeDeny:[]},
  toolActions:{allowed:['Read','Write','Bash']}}; }
// ── Real project shapes under the shipped Claude Code template ──────────────
const template = () => JSON.parse(fs.readFileSync(path.join(__dirname,'../packages/cli/lib/templates/claude-code.json'),'utf8'));
function project(files) {
  const parent = path.join(os.homedir(),'.secvelope-kernel-tests');
  fs.mkdirSync(parent,{recursive:true,mode:0o700});
  const root = fs.mkdtempSync(path.join(parent,'project-'));
  for (const [name,body] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root,name)),{recursive:true}); fs.writeFileSync(path.join(root,name),body); }
  fs.mkdirSync(path.join(root,'.secvelope'),{mode:0o700}); fs.writeFileSync(path.join(root,'.secvelope/remote.json'),'SYNTHETIC_TOKEN');
  return root;
}
const nodeTests = (n, offset) => "const test=require('node:test'),assert=require('node:assert');const add=require('../src/add.js');\n" +
  Array.from({length:n},(_,i)=>`test('t${offset+i}',()=>assert.equal(add(${i},1),${i+1}));`).join('\n');
module.exports = { fixture, policy, template, project, nodeTests };
