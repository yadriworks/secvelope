// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// The definition is owner-supplied JSON. Reject unknown fields rather than
// silently dropping a misspelled constraint.
function exact(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function label(value) {
  return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value);
}
function validFunction(fn) {
  if (!exact(fn, ['action', 'from', 'to', 'actor', 'requires']) ||
      ![fn.action, fn.from, fn.to].every(label) || !['agent', 'service'].includes(fn.actor)) return false;
  const proof = fn.requires;
  return proof === null || (exact(proof, ['event', 'maxAgeMs']) && label(proof.event) &&
    Number.isSafeInteger(proof.maxAgeMs) && proof.maxAgeMs >= 1);
}
function compile(definition) {
  const invalid = () => { throw new TypeError('Invalid workflow definition'); };
  if (!exact(definition, ['id', 'initial', 'functions']) || !label(definition.id) ||
      !label(definition.initial) || !Array.isArray(definition.functions) ||
      !definition.functions.length || definition.functions.length > 512) invalid();
  const states = new Map([[definition.initial, []]]);
  for (const fn of definition.functions) {
    if (!validFunction(fn)) invalid();
    const proof = fn.requires;
    if (!states.has(fn.from)) states.set(fn.from, []);
    if (!states.has(fn.to)) states.set(fn.to, []);
    const edges = states.get(fn.from);
    if (edges.some(edge => edge.action === fn.action)) invalid();
    edges.push(Object.freeze({
      action: fn.action, actor: fn.actor, to: fn.to,
      requires: proof === null ? null : Object.freeze({ event: proof.event, maxAgeMs: proof.maxAgeMs }),
    }));
  }
  const reachable = new Set([definition.initial]);
  for (const name of reachable) {
    for (const edge of states.get(name)) reachable.add(edge.to);
  }
  if (reachable.size !== states.size) invalid();
  const envelopes = Array.from(states, ([state, actions]) =>
    Object.freeze({ state, actions: Object.freeze(actions) }));
  return Object.freeze({ id: definition.id, initial: definition.initial, envelopes: Object.freeze(envelopes) });
}

// Controlled language. A trusted catalogue binds each supported phrase
// to a complete function. The input cannot supply or override a tool name.
function describe(specification) {
  if (!exact(specification, ['id', 'initial', 'features', 'catalogue']))
    throw new TypeError('Invalid workflow specification');
  const { id, initial, features, catalogue } = specification;
  const normalize = s => {
    if (typeof s !== 'string' || s.length > 256 || !/[\p{L}\p{N}]/u.test(s)) throw new TypeError('Invalid feature');
    return s.trim().toLowerCase().replace(/\.$/, '');
  };
  if (!Array.isArray(features) || !features.length || features.length > 512 || !Array.isArray(catalogue))
    throw new TypeError('Features and catalogue required');
  const index = new Map();
  for (const item of catalogue) {
    if (!exact(item, ['description','function']) || !validFunction(item.function)) throw new TypeError('Invalid catalogue');
    const key = normalize(item.description);
    if (index.has(key)) throw new TypeError('Ambiguous feature');
    index.set(key, item.function);
  }
  const functions = features.map(description => {
    const fn = index.get(normalize(description));
    if (!fn) throw new TypeError('Unknown feature');
    return structuredClone(fn);
  });
  const definition = { id, initial, functions };
  compile(definition);
  return definition;
}
module.exports = { compile, describe, exact, label };
