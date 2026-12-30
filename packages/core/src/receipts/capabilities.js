// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Membership is identity-only. These factories are never public package exports.
const STORE_STATE = new WeakMap();
const GENERATION_STATE = new WeakMap();
function createStoreHandle(root, rootIdentity, streamId, generation, manifestSha256) {
  const handle = Object.freeze({});
  STORE_STATE.set(handle, Object.freeze({ root, rootIdentity, streamId, generation, manifestSha256 }));
  return handle;
}
function isStoreHandle(value) { return STORE_STATE.has(value); }
function storeRoot(handle) { const state = STORE_STATE.get(handle); return state ? state.root : null; }
function storeInfo(handle) { return STORE_STATE.get(handle) || null; }
function createGenerationHandle(root, streamId, generation, manifestSha256, materialBinding) {
  const handle = Object.freeze({});
  GENERATION_STATE.set(handle, Object.freeze({ root, streamId, generation, manifestSha256, materialBinding }));
  return handle;
}
function isGenerationHandle(value) { return GENERATION_STATE.has(value); }
function generationInfo(handle) { return GENERATION_STATE.get(handle) || null; }
module.exports = { createStoreHandle, isStoreHandle, storeRoot, storeInfo, createGenerationHandle, isGenerationHandle, generationInfo };
