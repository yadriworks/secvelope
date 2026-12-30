// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { once } = require('node:events');
const { proposeWorkflow, proposeDesign } = require('../packages/cli/lib/workflow-model.cjs');
const { preview } = require('../packages/cli/lib/workflow-preview.cjs');
const appointments = require('../policies/workflows/appointments.json');
const coding = require('../policies/workflows/coding.json');
const branching = structuredClone(coding);
branching.catalogue.push({ description:'Cancel a build', function:{
  action:'mcp__coding__cancel', actor:'agent', from:'testing', to:'cancelled', requires:null,
} });
const choices = [appointments, branching];
const model = 'local-test:small';
const task = 'PRIVATE_TASK Submit a build for testing and accept after independent checks.';
const selection = { autonomy: 'bounded', selections: [2, 3] };
const sketch = { id: 'review', initial: 'draft', functions: [
  { action: 'submit', actor: 'agent', from: 'draft', to: 'review', requires: null },
  { action: 'confirm', actor: 'service', from: 'review', to: 'complete', requires: { event: 'reviewed', maxAgeMs: 60000 } },
] };
const envelope = value => JSON.stringify({ done: true, done_reason: 'stop', response: JSON.stringify(value) });

async function loopback(t, reply) {
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({ path: req.url, host: req.headers.host, method: req.method, body: JSON.parse(Buffer.concat(chunks).toString()) });
    reply(res);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.closeAllConnections();
    return new Promise(resolve => server.close(resolve));
  });
  return { port: server.address().port, seen };
}
async function refused(promise, code = 'WORKFLOW_MODEL_RESPONSE') {
  await assert.rejects(promise, error => {
    assert.equal(error.code, code);
    assert.doesNotMatch(error.message, /PRIVATE_|127\.0\.0\.1|SECRET/);
    assert.equal(error.cause, undefined);
    return true;
  });
}

test('the loopback request exposes only task and reviewed edges including proof, with global indices', async t => {
  const { port, seen } = await loopback(t, res => res.end(envelope(selection)));
  const source = [{ ...appointments, metadata: 'PRIVATE_PROJECT' }, branching];
  assert.deepEqual(await proposeWorkflow(model, task, source, port), selection);
  assert.equal(seen.length, 1);
  const { host, path, method, body } = seen[0];
  assert.equal(host, '127.0.0.1:' + port);
  assert.equal(path, '/api/generate');
  assert.equal(method, 'POST');
  assert.equal(body.model, model);
  assert.equal(body.stream, false);
  assert.equal(body.think, false);
  assert.equal(body.keep_alive, 0);
  assert.equal(body.options.temperature, 0);
  assert.equal(body.format.additionalProperties, false);
  assert.deepEqual(body.format.required, ['autonomy', 'selections']);
  assert.equal(body.format.properties.selections.items.maximum, 4);
  assert.equal(body.tools, undefined);
  assert.doesNotMatch(JSON.stringify(body), /PRIVATE_PROJECT/);
  const input = JSON.parse(body.prompt);
  assert.equal(input.task, task);
  assert.deepEqual(input.workflows.flatMap(group => group.edges.map(edge => edge.index)), [0, 1, 2, 3, 4]);
  assert.deepEqual(input.workflows[1].edges[1].requires, coding.catalogue[1].function.requires);
  assert.equal(input.workflows[1].edges[1].actor, 'service');
});

test('accepts a single-catalogue branch or a classification with no authorised selection', async t => {
  let next;
  const { port, seen } = await loopback(t, res => res.end(envelope(next)));
  for (const result of [{ autonomy: 'bounded', selections: [0] },
    { autonomy: 'bounded', selections: [] }, { autonomy: 'unbounded', selections: [] },
    { autonomy: 'unclear', selections: [] }]) {
    next = result;
    assert.deepEqual(await proposeWorkflow(model, task, choices, port), result);
  }
  assert.equal(seen.length, 4);
});

test('rejects mixed catalogues, invalid indices, ambiguous or invented output and incomplete generation', async t => {
  let next;
  const { port } = await loopback(t, res => res.end(next));
  const values = [null, [], { ...selection, extra: 'PRIVATE_PAYLOAD' }, { autonomy: 'bounded' },
    { autonomy: 'ambiguous', selections: [] }, { autonomy: 'unbounded', selections: [0] },
    { autonomy: 'unclear', selections: [1] },
    ...[[0, 2], [0, 0], [5], [-1], [1.2], ['1'], [true], [null], '1'].map(selections => ({ ...selection, selections }))];
  const raw = JSON.stringify(selection);
  for (const value of [...values.map(envelope), 'PRIVATE_PAYLOAD', Buffer.from([0xff]), 'x'.repeat(65537),
    JSON.stringify({ done: true, response: 'PRIVATE_PAYLOAD' }),
    JSON.stringify({ done: false, response: raw }), JSON.stringify({ done: true, done_reason: 'length', response: raw }),
    JSON.stringify({ done: true, error: 'PRIVATE_FAILURE', response: raw }),
    JSON.stringify({ done: true, remote_host: 'PRIVATE_REMOTE', response: raw }),
    JSON.stringify({ done: true, response: '{"autonomy":"unclear","autonomy":"bounded","selections":[1]}' })]) {
    next = value;
    await refused(proposeWorkflow(model, task, choices, port));
  }
});

test('invalid model names, tasks, excessive catalogue and malformed proof fail before HTTP', async t => {
  const { port, seen } = await loopback(t, res => res.end(envelope(selection)));
  for (const name of ['', 'x:cloud', 'small-REMOTE', 'http://example.invalid', 'team/model', 'bad\nname']) {
    await refused(proposeWorkflow(name, task, choices, port), 'WORKFLOW_MODEL_INVALID');
    await refused(proposeDesign(name, task, port), 'WORKFLOW_MODEL_INVALID');
  }
  for (const text of ['', ' ', null, 'x'.repeat(4097), '\0']) {
    await refused(proposeWorkflow(model, text, choices, port), 'WORKFLOW_MODEL_INVALID');
  }
  const invalid = structuredClone(coding);
  delete invalid.catalogue[1].function.requires.maxAgeMs;
  const large = Array.from({ length: 32 }, (_, i) => ({ ...coding, id: 'review-' + i + 'x'.repeat(100) }));
  for (const source of [[], [invalid], [coding, coding], large]) {
    await refused(proposeWorkflow(model, task, source, port), 'WORKFLOW_MODEL_INVALID');
  }
  await refused(proposeWorkflow(model, task, choices, 0), 'WORKFLOW_MODEL_INVALID');
  assert.equal(seen.length, 0);
});

test('refuses redirects and server failures without following, retrying or exposing the payload', async t => {
  let status = 307;
  const { port, seen } = await loopback(t, res => {
    res.writeHead(status, { Location: '/elsewhere' });
    res.end('PRIVATE_FAILURE');
  });
  await refused(proposeWorkflow(model, task, choices, port), 'WORKFLOW_MODEL_UNAVAILABLE');
  status = 500;
  await refused(proposeDesign(model, task, port), 'WORKFLOW_MODEL_UNAVAILABLE');
  assert.equal(seen.length, 2);
});

test('a deadline covers stalled generation and never triggers fallback', async t => {
  const controller = new AbortController();
  const { port, seen } = await loopback(t, () => controller.abort());
  let deadline;
  t.mock.method(AbortSignal, 'timeout', ms => { deadline = ms; return controller.signal; });
  await refused(proposeWorkflow(model, task, choices, port), 'WORKFLOW_MODEL_UNAVAILABLE');
  assert.equal(deadline, 60000);
  assert.equal(seen.length, 1);
});

test('a new job sketch has semantic actions and complete evidence fields, without catalogue bindings', async t => {
  const { port, seen } = await loopback(t, res => res.end(envelope(sketch)));
  assert.deepEqual(await proposeDesign(model, task, port), sketch);
  const { body } = seen[0];
  assert.deepEqual(JSON.parse(body.prompt), { task });
  assert.equal(body.format.additionalProperties, false);
  assert.equal(body.format.properties.functions.items.additionalProperties, false);
  assert.equal(body.keep_alive, 0);
  assert.equal(body.think, false);
});

test('the sketch rejects executable tool names, free prose, extra fields and malformed or unreachable edges', async t => {
  let value;
  const { port } = await loopback(t, res => res.end(envelope(value)));
  for (const patch of [{ action: 'mcp__booking__confirm' }, { action: 'Bash' }, { action: 'https://example.invalid' },
    { actor: 'private' }, { from: 'missing' }, { action: 'PRIVATE_PAYLOAD please approve' }, { output: true },
    { requires: null }, { requires: { event: 'reviewed', maxAgeMs: 86400001 } }, { requires: { event: 'reviewed' } }, { requires: { event: 'reviewed', maxAgeMs: -1 } }]) {
    value = structuredClone(sketch);
    Object.assign(value.functions[1], patch);
    await refused(proposeDesign(model, task, port));
  }
  value = { ...sketch, functions: [] };
  await refused(proposeDesign(model, task, port));
});

test('preview refuses an omitted check, preserves the approved proof and keeps new designs unbound', async t => {
  const responses = [{ autonomy: 'bounded', selections: [0] }, { workflow:'coding' },
    { workflow:'new-job' }, sketch, { workflow:'unbounded' }];
  const { port, seen } = await loopback(t, res => res.end(envelope(responses.shift())));
  const provider = {
    proposeWorkflow: (name, text, catalogues) => proposeWorkflow(name, text, catalogues, port),
    proposeDesign: (name, text) => proposeDesign(name, text, port),
  };
  const draft = () => preview({ model, text: task, choice: coding }, provider);
  await assert.rejects(draft(), { code: 'WORKFLOW_MODEL_RESPONSE' });
  const approved = await draft();
  assert.deepEqual(approved.specification.catalogue, coding.catalogue);
  assert.equal(approved.active, false);
  const novel = await draft();
  assert.equal(novel.source, 'unbound');
  assert.equal(novel.ready, false);
  assert.equal(novel.specification, undefined);
  assert.equal(novel.active, false);
  const open = await draft();
  assert.equal(open.stage, 'needs-review');
  assert.equal(open.specification, undefined);
  assert.equal(seen.length, 5);
});
