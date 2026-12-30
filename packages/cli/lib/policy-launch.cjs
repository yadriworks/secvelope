// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const state = require('./state.cjs');
const { manageDraft, launchSnapshot } = require('./policy-draft.cjs');
const { openTerminal } = require('./presence.cjs');

function stop(message,code='POLICY_LAUNCH_HELD') {
  throw Object.assign(new Error(message),{code,publicMessage:message,
    publicNext:'Review secvelope policy show or use secvelope policy to start a replacement. Then retry the launch.'});
}

function choose(message) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return null;
  const terminal = openTerminal();
  if (!terminal) return null;
  try {
    terminal.write(message+'\nType review to check and apply the draft, edit to reopen the designer, or active to use the existing policy once.\nPress Return to cancel > ');
    return terminal.readLine().trim();
  } finally { terminal.close(); }
}

// Never hold a lock across input, simulation, or a running child. Bind the
// one launch to both the project and the exact draft cursor the user saw.
function snapshot(loaded, dispatch) {
  let entered=false;
  try {
    return launchSnapshot(loaded,(head,revision)=>{
      entered=true;
      return dispatch(head,revision);
    });
  } catch (error) {
    if (entered) throw error;
    stop('The active policy or saved draft could not be verified. Nothing started.');
  }
}

function selection(loaded,head,revision) {
  let used=false;
  return {loaded, start(spawn) {
    if (used) stop('This launch decision was already used.');
    used=true;
    return snapshot(loaded,(now,cursor)=>{
      if (cursor!==revision || now?.digest!==head?.digest)
        stop('The draft changed during the launch check. Nothing started.');
      return spawn();
    });
  }};
}

async function prepare(loaded,{chooseAction=choose,confirm,edit}={}) {
  const {head,revision}=snapshot(loaded,(head,revision)=>({head,revision}));
  if (!head || head.stage==='applied') return selection(loaded,head,revision);
  const message = [
    'Draft v'+head.version+' is saved but inactive. Its restrictions will not protect this session.',
    'Active policy · '+loaded.policy.mode+' · '+loaded.policyDigest,
    'Draft v'+head.version+' · '+head.stage+' · '+head.digest,
    ...head.summary
  ].join('\n');
  const action = confirm ? chooseAction(message) : null;
  if (action==='edit' && edit) {
    await edit();
    return null;
  }
  if (action==='active') {
    if (await confirm('run active',message+'\nStart once using only the existing policy? The draft will stay inactive.')!==true) return null;
    return selection(loaded,head,revision);
  }
  if (action!=='review') stop(action===null?message.split('\n').slice(0,3).join(' '):'Launch cancelled. Nothing started.','POLICY_DRAFT_PENDING');
  let result;
  try {
    for (const step of ['audit','simulate','apply']) {
      result=await manageDraft(loaded.project,step,undefined,text=>confirm('policy apply',text),{digest:head.digest});
      if (!result.passed) stop('The saved draft failed its checks. Nothing started.');
    }
  } catch (error) {
    if (error.code==='POLICY_DRAFT_CONFIRMATION_REQUIRED') return null;
    if (error.publicMessage) throw error;
    stop('The draft could not be applied safely. Nothing started.');
  }
  const fresh=await state.loadState(loaded.project);
  return snapshot(fresh,(current,cursor)=>{
    if (current?.stage!=='applied'||current.digest!==head.digest||fresh.policyDigest!==result.sha256||
        fresh.config.enrollmentId!==loaded.config.enrollmentId)
      stop('The policy changed after approval. Nothing started.');
    return selection(fresh,current,cursor);
  });
}
// A kernel command cannot silently switch the policy or opt into hook mode.
async function projectPolicy(project) {
  return assertProjectPolicy(await state.loadState(project));
}
function assertProjectPolicy(loaded) {
  return snapshot(loaded,head=>{
    if (head && head.stage!=='applied')
      stop('Draft v'+head.version+' is inactive. Review it before starting this workload.','POLICY_DRAFT_PENDING');
    return loaded;
  });
}
module.exports={prepare,projectPolicy,assertProjectPolicy};
