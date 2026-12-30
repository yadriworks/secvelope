// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const {randomBytes} = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {runKernel} = require('../kernel.cjs');
const {appendKernelLaunchReceipt,appendKernelExitReceipt} = require('../receipts.cjs');
const {accessFor,check,hash} = require('./catalogue.cjs');

// These are the only inputs to the fixed guest program. No user code, paths
// or credentials cross the boundary. The host retains the ledger.
const fixtures = new Map([
  ['order.json','{"order":"order-17","fee":1200}'],
  ['directory.json','{"synthetic":true}'],
  ['public.txt','ready']
]);
function prepare(root) {
  for (const [name,body] of fixtures) fs.writeFileSync(path.join(root,name),body,{flag:'wx',mode:0o600});
}
function scopedPolicy(base, phase) {
  const policy = structuredClone(base);
  const access = policy.dataAccess;
  // Intersect with the base grants. Never replace a narrower read allowlist.
  access.readDeny = [...access.readDeny,'directory.json'];
  if (accessFor(phase).order!=='read') access.readDeny.push('order.json');
  policy.identity.authorityLevel = 'read-only';
  return policy;
}
const probe = `
const fs = require('node:fs');
function read(name) {
  try { fs.readFileSync(name); return 'read'; }
  catch (err) { return err.code; }
}
console.log(JSON.stringify([read('public.txt'),read('order.json'),read('directory.json')]));
`;
async function worker(loaded,phase) {
  const project = loaded.project;
  for (const [name,body] of fixtures) {
    const file = path.join(project,name);
    const st = fs.lstatSync(file);
    check(st.isFile() && st.nlink === 1 && st.size === Buffer.byteLength(body) &&
      fs.readFileSync(file,'utf8') === body,'The synthetic inputs changed. Stop this exercise.');
  }
  const policy = scopedPolicy(loaded.policy,phase);
  const runId = randomBytes(16).toString('hex');
  let launched = false;
  const result = await runKernel({root:project,policy,command:'node',args:['-e',probe],
    allowCreation:false, onLaunchReport:async kernel=>{
      await appendKernelLaunchReceipt({project,runId,kernel});
      launched = true;
    }});
  if (launched) await appendKernelExitReceipt({project,runId,kernel:result.kernel,exitCode:result.exitCode,
    signal:result.signal,stopped:result.stopped});
  check(launched && result.kernel?.restricted && !result.signal && !result.stopped && result.exitCode===0,
    'The confined worker did not finish safely. Dispatch is on hold.');
  const {order,directory} = accessFor(phase);
  const expected = ['read',order,directory];
  check(result.stdout.trim()===JSON.stringify(expected),'The observed file access differed from the state policy.');
  return {runId,phase,policyDigest:hash(policy),order,directory,
    backend:result.kernel.backend,abi:result.kernel.abi,qualified:result.kernel.qualified===true};
}
module.exports = {worker,prepare,scopedPolicy};
