// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const http = require('node:http');
const state = require('./state.cjs');
const {manageDraft} = require('./policy-draft.cjs');
const {selectProvider} = require('./policy-provider.cjs');
const {localRules} = require('./policy-model.cjs');
const {chat} = require('./policy-chat.cjs');

// Discover only on request. Never follow redirects or use a project-supplied URL.
function localModels(port = 11434) {
  return new Promise(resolve => {
    const req = http.get({host:'127.0.0.1', port, path:'/api/tags', agent:false}, res => {
      if (res.statusCode !== 200) { res.destroy(); return finish([]); }
      const chunks = [];
      let size = 0;
      res.on('error', () => finish([]));
      res.on('data', chunk => {
        size += chunk.length;
        if (size > 262144) return finish([]);
        chunks.push(chunk);
      });
      res.on('end', () => {
        try {
          const names = JSON.parse(Buffer.concat(chunks).toString()).models
            .filter(item => !item?.remote_host && !item?.remote_model)
            .map(item => item?.name)
            .filter(name => typeof name === 'string' && !/cloud|remote/i.test(name) &&
              /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(:[A-Za-z0-9][A-Za-z0-9._-]{0,63})?$/.test(name));
          finish([...new Set(names)].slice(0,32));
        } catch { finish([]); }
      });
    });
    const timer = setTimeout(() => finish([]), 1500);
    function finish(names) {
      clearTimeout(timer);
      req.destroy();
      resolve(names);
    }
    req.on('error', () => finish([]));
  });
}

async function choose({input,print,discover=localModels,provider=selectProvider}) {
  for (;;) {
    print('Choose a translator for this session. No credentials are saved.');
    print('1  Local Ollama (Qwen or Llama)     2  Built-in (offline)');
    print('3  OpenAI    4  Claude    5  OpenAI-compatible server    6  Local llama.cpp');
    const answer=(await input('Choose 1–6 or press Return to cancel > '))?.trim();
    if (!answer || answer==='/quit') return null;
    if (answer==='2') return {model:null,propose:localRules};
    if (answer==='1') {
      const names=await discover();
      if (!names.length) {
        print('No supported model found. Start Ollama, check ollama list or choose 2 for offline drafting.');
        continue;
      }
      names.forEach((name,i)=>print((i+1)+'  '+name));
      const choice=(await input('Model number or Return to go back > '))?.trim();
      if (choice===undefined) return null;
      if (!/^[1-9][0-9]?$/.test(choice) || !names.at(Number(choice)-1)) continue;
      const model=names.at(Number(choice)-1);
      print('Using Ollama on 127.0.0.1 · '+model);
      return {model};
    }
    const kind=new Map([['3','openai'],['4','claude'],['5','openai-compatible'],['6','llama']]).get(answer);
    if (!kind) continue;
    print('Enter a model name only. Never paste a credential here.');
    const model=(await input('Model name > '))?.trim();
    if (model===undefined) return null;
    if (!model) continue;
    let baseUrl;
    if (kind==='llama') baseUrl='http://127.0.0.1:8080/v1';
    if (kind==='openai-compatible') {
      baseUrl=(await input('API base URL without credentials, including /v1 > '))?.trim();
      if (baseUrl===undefined) return null;
      if (!baseUrl) continue;
    }
    try {
      const selected=provider({provider:kind,model,baseUrl});
      print('Destination · '+selected.destination+' · '+model);
      print('Each turn sends your current request and derived target names. Charges may apply.');
      if ((await input('Type connect to continue > '))!=='connect') return null;
      return {model:selected};
    } catch (error) {
      if (error.code!=='POLICY_PROVIDER_CONFIG') throw error;
      print(error.message);
    }
  }
}

async function design({project,input,print,...adapters}) {
  const loaded=await state.loadState(project);
  if (state.policyChanged(loaded))
    throw Object.assign(new Error('Review the project policy first.'),{code:'POLICY_CHANGED_OUTSIDE_SECVELOPE'});
  let current;
  try { current=await manageDraft(project,'show'); }
  catch (error) { if (error.code!=='POLICY_DRAFT_MISSING') throw error; }
  const active=current?.stage==='applied' ? ' v'+current.version : '';
  print('Active policy'+active+' · '+loaded.policy.mode+' · SHA-256 '+loaded.policyDigest);
  print('These rules cover routed calls across this project. Use secvelope policy explain to inspect them.');
  if (current && current.stage!=='applied') {
    print('Inactive draft v'+current.version+' · '+current.stage+' · SHA-256 '+current.digest);
    print('Use secvelope policy show to review it. Starting over builds from the active policy.');
    if (await input('Type new to start a replacement, or Return to keep the draft > ')!=='new') return null;
  } else print('No pending draft.');
  const selected=await choose({input,print,...adapters});
  if (!selected) return null;
  return chat({project,...selected,input:()=>input('You > '),print,baseDigest:loaded.policyDigest});
}
module.exports={design,choose,localModels};
