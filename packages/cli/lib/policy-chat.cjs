// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const { proposePolicy, readOnlyRequest } = require('./policy-model.cjs');
const { revise, save } = require('./policy-conversation.cjs');
const state = require('./state.cjs');

function report(view) {
  const lines = ['Preview only · current → proposed enforcement', ...view.summary];
  for (const row of view.rows) {
    const target = JSON.stringify(row.call.path || row.call.command || '');
    lines.push(row.before.toUpperCase() + ' → ' + row.actual.toUpperCase() + '   ' + row.call.tool + ' ' + target);
  }
  lines.push(view.passed ? 'Sample checks passed. The active policy is unchanged.' :
    'The checks failed. Review the requested scope before saving.');
  return lines.join('\n');
}

// Only the current message goes to the model. The session, base policy and
// comparisons stay here. A chat command is never interpreted as model output.
async function chat({ project, model, input, print, propose = proposePolicy }) {
  const loaded = await state.loadState(project);
  if (state.policyChanged(loaded)) {
    throw Object.assign(new Error('Review the project policy first.'), {code:'POLICY_CHANGED_OUTSIDE_SECVELOPE'});
  }
  print('Claude Code · ' + loaded.policy.mode + ' mode · policy chat');
  print('Only your current message and derived target names go to ' + (model.destination || 'local Ollama') + '. Avoid sensitive data.');
  print('Example  Let Claude read README.md but never access .env');
  print('Add restrictions one message at a time. A new read or edit scope replaces the previous one.');
  print('Commands  /show  /undo  /reset  /save  /quit');
  const history = [];
  let reviewRequired = false;
  function checkBase(view) {
    if (view.baseDigest !== loaded.policyDigest)
      throw Object.assign(new Error('Project policy changed.'),{ code:'POLICY_CONVERSATION_STALE' });
  }
  while (true) {
    const message = (await input())?.trim();
    if (message === undefined || message === '/quit') {
      print('Closed without saving. The active policy is unchanged.');
      return null;
    }
    if (!message) continue;
    if (message === '/reset') {
      history.length = 0;
      print('Preview cleared.');
      continue;
    }
    if (message === '/undo') {
      history.pop();
      if (history.length) {
        const restored = await revise(project, null, history.pop().rules);
        checkBase(restored);
        history.push(restored);
      }
    }
    if (message === '/show' || message === '/undo') {
      reviewRequired = false;
      print(history.length ? report(history.at(-1)) : 'No preview yet.');
      continue;
    }
    if (message === '/save') {
      if (!history.at(-1)?.passed) {
        print('A passing preview is required. Describe the permissions first.');
        continue;
      }
      if (reviewRequired) {
        print('The last request was rejected. Use /show to review the unchanged preview before saving.');
        continue;
      }
      return save(project, history.at(-1));
    }
    reviewRequired = true;
    if (message.startsWith('/')) {
      print('Use /show, /undo, /reset, /save or /quit. Applying a policy is separate.');
      continue;
    }
    if (history.length >= 32) {
      print('Session limit reached. Save the draft, undo or reset.');
      continue;
    }
    if (readOnlyRequest(message) && history.at(-1)?.rules.some(rule => rule.op === 'write')) {
      print('The preview includes edits. Use /reset and describe the read-only policy, including any exclusions.');
      continue;
    }
    try {
      const rules = await propose(model, message);
      const view = await revise(project, history.at(-1) || null, rules);
      checkBase(view);
      reviewRequired = false;
      history.push(view);
      print(report(view));
    } catch (error) {
      if (!['POLICY_MODEL_UNCLEAR','POLICY_COMPILE_INVALID','POLICY_CONVERSATION_INVALID','POLICY_CONVERSATION_FAILED',
        'WORKFLOW_MODEL_INVALID','WORKFLOW_MODEL_RESPONSE'].includes(error.code)) throw error;
      print('Could not validate that instruction. The preview is unchanged. Name one file or a folder ending in /.');
    }
  }
}

async function single(project, model, text) {
  const rules = await proposePolicy(model, text);
  const view = await revise(project, null, rules);
  const draft = await save(project, view);
  return { ...draft, rows:view.rows, passed:view.passed };
}

module.exports = { chat, single, report };
