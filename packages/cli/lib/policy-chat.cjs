// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const { proposePolicy, readOnlyRequest, localRules } = require('./policy-model.cjs');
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

// Build one plain-language request. Never pass a command, free-form clause or
// an empty answer as a project-wide grant. The usual model checks still apply.
async function guide(input, print) {
  print('Secret filenames stay off limits. Use a trailing / for folders. Type /cancel to stop.');
  const fields = [
    'What can the agent read? Enter project or one path, such as docs/.',
    'What can the agent edit? Enter one path, such as src/, or none.',
    'What else is private? Enter paths separated by commas, such as data/, production/, or none.',
  ];
  const answers = [];
  function path(value) {
    return /[./]/.test(value) && !value.includes('..') && value.length <= 240 &&
      /^[a-zA-Z0-9_.][a-zA-Z0-9._-]*(?:\/[a-zA-Z0-9_.][a-zA-Z0-9._-]*)*\/?$/.test(value) &&
      !value.split('/').some(part => part.endsWith('.'));
  }
  while (answers.length < fields.length) {
    const i = answers.length;
    print(fields.at(i));
    const line = (await input())?.trim();
    if (line === undefined || line === '/quit') return '/quit';
    if (line === '/cancel') return null;
    const values = line.split(',').map(v => v.trim());
    const special = i === 0 ? 'project' : 'none';
    const max = i === 2 ? (answers.at(1) === 'none' ? 6 : 5) : 1;
    if (line !== special && (values.length > max || !values.every(path) || new Set(values).size !== values.length)) {
      if (i < 2 && /[ ,]/.test(line)) {
        print('This prompt expects one path. Type /cancel to return to chat, then paste your complete sentence.');
        continue;
      }
      print('Choose up to ' + max + ' distinct file or folder paths, or enter ' + special + '.');
      continue;
    }
    answers.push(line);
  }
  const [read, edit, hidden] = answers;
  const request = ['The agent may read ' + (read === 'project' ? 'the project' : read)];
  if (edit !== 'none') request.push('edit only ' + edit);
  request.push('never read secrets');
  if (hidden !== 'none') for (const target of hidden.split(',')) request.push('never read ' + target.trim());
  return request.join(', ');
}

// A goal is not a permission. Recognize only a bare opening. A longer
// sentence may contain restrictions and must go through the usual checks.
const opening = /^(?:i (?:want|need) to |please )?protect (?:my |the |our )?(?:coding )?agent(?: and (?:avoid|prevent) (?:any )?wrongful actions)?[.!?]?$/i;
async function chooseJob(input, print) {
  print('What job should the agent do? Type code for project files, refund for a guided refund, or workflow for other approvals.');
  print('This choice stays local. It grants no permissions. Use /cancel to return.');
  const job = (await input())?.trim().toLowerCase();
  if (!job || job === '/quit') return '/quit';
  if (job === 'code') return '/guide';
  if (job === 'refund' || job === 'workflow') {
    print(job === 'refund' ? 'For a synthetic exercise, run secvelope workflow guide in an empty folder.' :
      'A multi-step job needs a connected executor. Run secvelope help workflow to review the supported steps.');
    print('Closing file chat without saving. No workflow was activated.');
    return '/quit';
  }
  if (job !== '/cancel') print('No job selected. Describe your file rules in full or type /start to try again.');
  return null;
}

// Only the current message goes to the model. The session, base policy and
// comparisons stay here. A chat command is never interpreted as model output.
async function chat({ project, model, input, print, baseDigest, propose = proposePolicy }) {
  const loaded = await state.loadState(project);
  if (baseDigest && baseDigest !== loaded.policyDigest)
    throw Object.assign(new Error('Project policy changed.'),{code:'POLICY_CONVERSATION_STALE'});
  if (state.policyChanged(loaded)) {
    throw Object.assign(new Error('Review the project policy first.'), {code:'POLICY_CHANGED_OUTSIDE_SECVELOPE'});
  }
  print('Project policy · ' + loaded.policy.mode + ' mode · policy chat');
  if (model===null) print('Built-in translator · no model or network requests.');
  else print('Only your current message and derived target names go to ' + (model.destination || 'local Ollama') + '. Avoid sensitive data.');
  print('Type /start to choose a job.');
  print('Type /guide for three questions, or describe the rules in your own words.');
  print('Example  Let the agent read README.md but never access .env');
  print('Add restrictions one message at a time. A new read or edit scope replaces the previous one.');
  print('Commands  /show  /undo  /reset  /save  /quit');
  const history = [];
  // Remember unresolved turns, never the original text. A later valid turn or
  // viewing the preview must not quietly discard an earlier exclusion.
  const unresolved = [];
  function pending() {
    const rules = unresolved.at(-1);
    print('The last request was rejected. '+unresolved.length+' unresolved. Saving is paused.');
    if (rules) {
      print('Suggested correction from the local parser. No changes yet.');
      for (const rule of rules) print((rule.op === 'deny-write' ? 'Block changes to ' : 'Block access to ') + JSON.stringify(rule.target));
      print('Use /offline to preview this correction with your previous rules, or /discard to reject it.');
    }
    print('Use /discard to drop that rejected request explicitly, /reset to start over or /quit.');
  }
  function checkBase(view) {
    if (view.baseDigest !== loaded.policyDigest)
      throw Object.assign(new Error('Project policy changed.'),{ code:'POLICY_CONVERSATION_STALE' });
  }
  while (true) {
    let message = (await input())?.trim();
    if (message === '/start' || (!history.length && !unresolved.length && opening.test(message))) {
      if (history.length || unresolved.length) {
        print('Use /show to review the current work or /reset to clear it before choosing another job.');
        continue;
      }
      message = await chooseJob(input, print);
      if (message === null) continue;
    }
    if (message === '/guide') {
      if (history.length) {
        print('A preview already exists. Use /show to review it or /reset to start over.');
        continue;
      }
      message = await guide(input, print);
      if (message === null) { print('Guide cancelled. No request was sent.'); continue; }
      if (message !== '/quit') print('Request  ' + message);
    }
    if (message === undefined || message === '/quit') {
      print('Closed without saving. The active policy is unchanged.');
      return null;
    }
    if (!message) continue;
    if (message === '/reset') {
      history.length = 0;
      unresolved.length = 0;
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
      print(history.length ? report(history.at(-1)) : 'No preview yet.');
      if (unresolved.length) pending();
      continue;
    }
    if (message === '/discard') {
      if (!unresolved.length) { print('No unresolved instruction.'); continue; }
      unresolved.pop();
      print('Dropped one rejected instruction. No new rule was added.');
      if (unresolved.length) pending();
      else print(history.length ? report(history.at(-1)) : 'No preview yet.');
      continue;
    }
    if (message === '/save') {
      if (unresolved.length) { pending(); continue; }
      if (!history.at(-1)?.passed) {
        print('A passing preview is required. Describe the permissions first.');
        continue;
      }
      return save(project, history.at(-1));
    }
    const offline = message === '/offline';
    if (offline && !unresolved.at(-1)) {
      print('No supported offline recovery for this instruction.');
      if (unresolved.length) pending();
      continue;
    }
    if (!offline && message.startsWith('/')) {
      print('Use /guide, /show, /undo, /reset, /save or /quit. Applying a policy is separate.');
      continue;
    }
    // A file draft cannot authorize shell execution, even if a model
    // interprets the rest of a mixed request as valid file operations.
    if (!offline && /\bnpm\s+(?:run\s+)?test\b/i.test(message)) {
      unresolved.push(null);
      print('File policies cannot grant npm test. The entire message was rejected and the preview is unchanged.');
      print('Project owner only · Review the test scripts and dependencies. In a configured project, check secvelope doctor before using secvelope run -- npm test in a separate terminal.');
      print('Stop if confinement is unavailable. This does not give the agent a shell or supply independent workflow evidence.');
      print('Use /discard to drop this message, repeat any file restrictions, then /show and /save. Approval is separate.');
      continue;
    }
    if (history.length >= 32) {
      unresolved.push(null);
      print('Session limit reached. Save the draft, undo or reset.');
      continue;
    }
    if (readOnlyRequest(message) && history.at(-1)?.rules.some(rule => rule.op === 'write')) {
      unresolved.push(null);
      print('The preview includes edits. Use /reset and describe the read-only policy, including any exclusions.');
      continue;
    }
    try {
      const rules = offline ? unresolved.at(-1) : await propose(model, message);
      const view = await revise(project, history.at(-1) || null, rules);
      checkBase(view);
      if (offline) {
        unresolved.pop();
        print('Built-in interpretation. Review the result before saving.');
      }
      history.push(view);
      print(report(view));
      if (unresolved.length) { pending(); continue; }
      print('Any changes? Describe another restriction, /show to review, /save for an inactive draft or /quit.');
    } catch (error) {
      if (!['POLICY_MODEL_UNCLEAR','POLICY_COMPILE_INVALID','POLICY_CONVERSATION_INVALID','POLICY_CONVERSATION_FAILED',
        'WORKFLOW_MODEL_INVALID','WORKFLOW_MODEL_RESPONSE'].includes(error.code)) throw error;
      if (!offline) {
        let recovery = null;
        // Never silently substitute an interpretation, grant access, or
        // overwrite a newer scope when resolving an older rejected message.
        if (model && error.code==='POLICY_MODEL_UNCLEAR') {
          try {
            const parsed = localRules(null,message);
            if (parsed.length && parsed.every(rule=>rule.op.startsWith('deny-'))) recovery=parsed;
          } catch { /* unsupported syntax requires a new instruction */ }
        }
        unresolved.push(recovery);
      }
      print('Could not validate that instruction. The preview is unchanged.');
      print(error.policyFeedback || (error.code === 'POLICY_COMPILE_INVALID' ? error.message :
        'Try one rule at a time, such as "Edit only src/" or "Never read data/". A folder ends in /.'));
      pending();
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
