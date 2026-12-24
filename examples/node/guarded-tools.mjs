#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// A minimal tool executor for any JavaScript agent loop, gated by `secvelope check`.
// Each tool asks the project's local Secvelope gate before it acts, and acts only when `secvelope check`
// exits 0 with one JSON decision object whose decision is allow. Anything else throws a SecvelopeDenied
// error (fail closed: a missing secvelope, a timeout, an empty, unreadable or contradictory answer is a
// deny too). A permitted shell command that exits nonzero throws execSync's own error, not a deny.
//
//   node guarded-tools.mjs /path/to/project
//
// reads src/app.js and .env in that project and prints what the gate decided. No dependencies.
// Every SecvelopeDenied, including this executor's own fail-closed denies (a secvelope that could not
// run or gave no usable answer), prints `denied   read <file>: <reason>` and the demo goes on to the
// next read. An allowed read of a file that is not there prints `read_file <file>: not found (<path>)`
// and the demo goes on. It exits 0 when every read ends as one of these: allowed, denied or not found.
// Any other error prints one line on stderr and exits 1.
// SECVELOPE_BIN names the secvelope executable when it is not on PATH.
import { spawnSync, execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

// fetch follows at most this many redirects, checking each hop; one more is a deny.
const MAX_REDIRECTS = 5;
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

// The error every tool throws on a deny; `decision` is secvelope check's --json answer, or a deny this
// executor writes when there was no usable answer.
export function secvelopeDenied(decision) {
  const error = new Error(decision.reason || decision.code || 'denied');
  error.name = 'SecvelopeDenied';
  error.decision = decision;
  return error;
}
// A deny for an answer the executor cannot act on. Its reason never repeats the check's stdout or
// stderr: either could hold anything, including the content the call was about. It has no receipt.
const unusable = (code, why) => secvelopeDenied({ decision: 'deny', code, reason: `secvelope blocked this call: ${why} (${code}). Tell the user to run secvelope status.`, receipt: null });
// The --json answer: exactly one JSON object in UTF-8, or null. Bytes that are not UTF-8 are not
// decoded with replacement characters, and a byte order mark is kept, so JSON.parse refuses it.
function answerOf(stdout) {
  let value;
  try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(stdout)); } catch { return null; }
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

// Set requireEnforce for tools that must stop even on an audit-mode allow.
// The receipt field is a reference. Use offline verification to check signatures.
export function guardedTools(project, {
  agent = 'node-agent', session = null, secvelope = process.env.SECVELOPE_BIN || 'secvelope', requireEnforce = false,
} = {}) {
  if (typeof requireEnforce !== 'boolean') throw new TypeError('requireEnforce must be a boolean');
  const root = path.resolve(project);
  const check = call => {
    const args = ['check', '--project', root, '--agent', agent, '--json', ...(session ? ['--session', session] : [])];
    // Native Windows cannot spawn npm command shims directly. An explicit
    // absolute CLI script uses this Node executable without a shell.
    const script = path.isAbsolute(secvelope) && secvelope.endsWith('.cjs');
    const result = spawnSync(script ? process.execPath : secvelope, script ? [secvelope, ...args] : args, { input: JSON.stringify(call), timeout: 30000 });
    if (result.error) throw secvelopeDenied({ decision: 'deny', code: 'SECVELOPE_CHECK_NOT_RUN', reason: `secvelope check could not run: ${result.error.message}`, receipt: null });
    const answer = answerOf(result.stdout);
    const decision = answer ? answer.decision : undefined;
    // Exit 0 and decision allow, together, are the only allow. In audit mode that includes a recorded
    // would-deny (wouldDeny: true): audit mode records denies and does not block them.
    if (result.status === 0) {
      if (decision === 'allow') {
        if (requireEnforce) {
          if (answer.mode !== 'enforce' || answer.wouldDeny !== false)
            throw unusable('SECVELOPE_ENFORCEMENT_REQUIRED', 'this tool requires an enforce-mode allow');
          if (answer.tool !== call.tool || typeof answer.receipt !== 'string' || !/^[a-f0-9]{64}$/.test(answer.receipt))
            throw unusable('SECVELOPE_CHECK_ANSWER_INVALID', 'expected a matching tool and a receipt reference');
        }
        return answer;
      }
      throw decision === 'deny' ? unusable('SECVELOPE_CHECK_ANSWER_CONTRADICTORY', 'secvelope check exited 0 with a deny decision')
        : unusable('SECVELOPE_CHECK_ANSWER_INVALID', 'secvelope check exited 0 without one JSON allow decision');
    }
    if (decision === 'deny') throw secvelopeDenied(answer);
    const exit = result.status === null ? `on signal ${result.signal}` : `with status ${result.status}`;
    throw decision === 'allow' ? unusable('SECVELOPE_CHECK_ANSWER_CONTRADICTORY', `secvelope check exited ${exit} with an allow decision`)
      : unusable('SECVELOPE_CHECK_FAILED', `secvelope check exited ${exit} without a decision`);
  };
  // Act on exactly the path string the gate checked: an absolute path as given, a relative one as
  // `${root}/${file}`. path.join or path.resolve would collapse '..' lexically, and with a symlinked
  // directory that is a different file from the one the gate resolved physically.
  const target = file => (path.isAbsolute(file) ? file : `${root}/${file}`);
  // Every tool asks through tools.check, so a caller can wrap it (to log each decision, for example).
  const tools = {
    check,
    runShell(command) { tools.check({ tool: 'shell', command }); return execSync(command, { cwd: root, encoding: 'utf8' }); },
    readFile(file) { tools.check({ tool: 'read', path: file }); return fs.readFileSync(target(file), 'utf8'); },
    writeFile(file, content) { tools.check({ tool: 'write', path: file, content }); fs.writeFileSync(target(file), content); },
    // Redirects are never followed automatically: each Location is resolved, checked with
    // `secvelope check`, and only then requested, as exactly the string the gate checked.
    async fetch(url) {
      let current = url;
      for (let hop = 0; ; hop++) {
        tools.check({ tool: 'fetch', url: current, method: 'GET' });
        const response = await fetch(current, { redirect: 'manual' });
        const location = REDIRECT_CODES.has(response.status) ? response.headers.get('location') : null;
        if (location === null) return response.text();
        await response.body?.cancel();
        if (hop === MAX_REDIRECTS) throw secvelopeDenied({ decision: 'deny', code: 'SECVELOPE_FETCH_TOO_MANY_REDIRECTS', reason: `fetch stopped after ${MAX_REDIRECTS} redirects without reaching a page.` });
        current = new URL(location, current).href;
      }
    },
  };
  return tools;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const tools = guardedTools(process.argv[2] || process.cwd());
  for (const file of ['src/app.js', '.env']) {
    try { console.log(`allowed  read ${file} (${tools.readFile(file).length} bytes)`); }
    catch (error) {
      if (error.name === 'SecvelopeDenied') console.log(`denied   read ${file}: ${error.message}`);
      else if (error.code === 'ENOENT') console.log(`read_file ${file}: not found (${error.path})`);
      else { console.error(`guarded-tools: read ${file}: ${String(error.message).split('\n')[0]}`); process.exitCode = 1; break; }
    }
  }
}
