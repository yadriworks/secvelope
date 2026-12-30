// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const http = require('node:http');
const https = require('node:https');

function error(code, message) {
  return Object.assign(new Error(message), {code});
}
function config(message) { throw error('POLICY_PROVIDER_CONFIG', message); }
function invalid() { return error('POLICY_MODEL_UNCLEAR', 'The model returned an invalid proposal.'); }
function unavailable() { return error('POLICY_PROVIDER_UNAVAILABLE', 'The policy provider did not complete the request.'); }

function compatibleBase(raw) {
  let base;
  try { base = new URL(raw); } catch { config('Specify a valid API base URL ending in /v1.'); }
  if (base.hostname === 'localhost') base.hostname = '127.0.0.1';
  const local = ['127.0.0.1','[::1]'].includes(base.hostname);
  if (!(base.protocol === 'https:' || (local && base.protocol === 'http:')) ||
      base.username || base.password || /[?#\\\s]/.test(raw) || !/^https?:\/\//i.test(raw))
    config('Use HTTPS or a loopback HTTP address without credentials, query or fragment.');
  base.pathname = base.pathname.replace(/\/+$/, '') || '/v1';
  return base;
}

// Resolve credentials only for the selected provider. A custom endpoint must
// never inherit a service key or redirect a request to another destination.
function selectProvider({provider, model, baseUrl}, env = process.env) {
  if (provider === 'anthropic') provider = 'claude';
  if (!['openai','claude','openai-compatible','llama','ollama'].includes(provider))
    config('Choose openai, claude, ollama, llama or openai-compatible.');
  if (typeof model !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}$/.test(model))
    config('Choose a model with --model NAME.');
  const compatible = provider === 'openai-compatible' || provider === 'llama';
  if (baseUrl && !compatible) config('Use --base-url only with openai-compatible or llama.');
  if (provider === 'ollama') return model;

  const claude = provider === 'claude';
  const headers = {};
  let url;
  if (compatible) {
    const pinned = env.SECVELOPE_COMPAT_BASE_URL;
    const raw = baseUrl || pinned || (provider === 'llama' ? 'http://127.0.0.1:8080/v1' : null);
    if (!raw) config('Set --base-url or SECVELOPE_COMPAT_BASE_URL to the compatible API base.');
    url = compatibleBase(raw);
    if (env.SECVELOPE_COMPAT_API_KEY) {
      if (!pinned || url.href !== compatibleBase(pinned).href)
        config('Bind SECVELOPE_COMPAT_API_KEY to the matching SECVELOPE_COMPAT_BASE_URL.');
      headers.authorization = 'Bearer ' + env.SECVELOPE_COMPAT_API_KEY;
    }
    url.pathname += '/chat/completions';
  } else if (claude) {
    if (!env.ANTHROPIC_API_KEY) config('Set ANTHROPIC_API_KEY in your terminal for Claude.');
    url = new URL('https://api.anthropic.com/v1/messages');
    headers['x-api-key'] = env.ANTHROPIC_API_KEY;
    headers['anthropic-version'] = '2023-06-01';
  } else {
    if (!env.OPENAI_API_KEY) config('Set OPENAI_API_KEY in your terminal for OpenAI.');
    url = new URL('https://api.openai.com/v1/chat/completions');
    headers.authorization = 'Bearer ' + env.OPENAI_API_KEY;
  }
  return {
    destination: url.origin,
    async request(text, system, schema) {
      const user = {role:'user', content:JSON.stringify(text)};
      const body = claude ? {model, system, messages:[user], max_tokens:1536} : {
        model, messages:[{role:'system',content:system}, user],
        ...(compatible ? {max_tokens:1536} : {max_completion_tokens:1536, store:false}),
        response_format:{type:'json_schema',json_schema:{name:'file_permissions', strict:true, schema}},
      };
      const response = await post(url, headers, body);
      let content;
      if (claude) {
        if (response?.stop_reason !== 'end_turn' || response.content?.length !== 1 ||
            response.content[0]?.type !== 'text') throw invalid();
        content = response.content[0].text;
      } else {
        const choice = response?.choices?.[0], message = choice?.message;
        if (response?.choices?.length !== 1 || choice?.finish_reason !== 'stop' ||
            !message || message.refusal || message.tool_calls?.length || message.function_call) throw invalid();
        content = message.content;
      }
      if (typeof content !== 'string') throw invalid();
      try { return JSON.parse(content); } catch { throw invalid(); }
    },
  };
}

function post(url, headers, input) {
  // One bounded POST. Never echo the provider body, headers or transport errors.
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(input);
    const transport = url.protocol === 'https:' ? https : http;
    const fail = () => reject(unavailable());
    try {
      const req = transport.request(url, {
        method:'POST', agent:false, signal:AbortSignal.timeout(60000), rejectUnauthorized:true,
        headers:{...headers,'content-type':'application/json','content-length':Buffer.byteLength(body)},
      }, res => {
        res.on('error', fail);
        res.on('aborted', fail);
        if (res.statusCode !== 200) {
          const denied = [401,403].includes(res.statusCode);
          reject(denied ? error('POLICY_PROVIDER_AUTH', 'The provider rejected the credentials or model access.') : unavailable());
          res.destroy();
          return;
        }
        const chunks = [];
        let size = 0;
        res.on('data', chunk => {
          size += chunk.length;
          if (size > 65536) { reject(invalid()); res.destroy(); }
          else chunks.push(chunk);
        });
        res.on('end', () => {
          try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
          catch { reject(invalid()); }
        });
      });
      req.on('error', fail);
      req.end(body);
    } catch { fail(); }
  });
}
module.exports = {selectProvider};
