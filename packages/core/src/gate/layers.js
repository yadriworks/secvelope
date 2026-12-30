// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Explicit synchronous subtractive-observation seam. Fixed order: rateLimiter,
// riskReader, tighteningReader, beaconReader. Each returns exactly null or a
// bounded {decision:'deny',ruleId,reasonCode}; anything else (undefined,
// thrown error, Promise/thenable, getters, unknown keys, allow/escalate/log)
// is a hard LAYER_UNAVAILABLE deny, never a quiet skip. No allowTool, cached
// allow, AI override or caller-attested rescue exists here.
const { isValidId } = require('./decision');
const { admitConfig } = require('./input');

const ORDER = ['rateLimiter', 'riskReader', 'tighteningReader', 'beaconReader'];

function hardDeny(layer) {
  return { decision: 'deny', ruleId: 'LAYER_UNAVAILABLE', reasonCode: 'LAYER_UNAVAILABLE', layer, hard: true };
}

function runLayers(layers, fact) {
  const layerMap = new Map(Object.entries(layers));
  for (const name of ORDER) {
    if (!layerMap.has(name)) continue;
    const callback = layerMap.get(name);
    let result;
    try { result = callback(fact); }
    catch (_) { return hardDeny(name); }
    if (result === null) continue;
    const admitted = admitConfig(result, new Set());
    if (!admitted.ok) return hardDeny(name);
    const value = admitted.value;
    const keys = Object.keys(value);
    const validShape = keys.length === 3 && Object.hasOwn(value, 'decision') && Object.hasOwn(value, 'ruleId') &&
      Object.hasOwn(value, 'reasonCode') && value.decision === 'deny' && isValidId(value.ruleId) && isValidId(value.reasonCode);
    if (!validShape) return hardDeny(name);
    return { decision: 'deny', ruleId: value.ruleId, reasonCode: value.reasonCode, layer: name, hard: false };
  }
  return null;
}

module.exports = { runLayers, ORDER };
