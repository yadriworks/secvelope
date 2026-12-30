// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Only this private, byte-pinned helper may use the three direct reflection
// calls below. Reject proxies before inspection and read caller data solely
// from descriptors. Never invoke a getter, toJSON hook or proxy trap.
const { types } = require('node:util');

const MAX_DEPTH = 32;
const MAX_MEMBERS = 10000;
const MAX_STRING_UNITS = 100000;
const MAX_BYTES = 262144;
const CALL_KEYS = new Set(['decisionId', 'sessionId', 'toolName', 'toolInput', 'occurredAt']);
const LAYER_KEYS = new Set(['rateLimiter', 'riskReader', 'tighteningReader', 'beaconReader']);

// W2's fixed operation profile. W3 operations pass their own closed, smaller
// { maxDepth, maxMembers, maxBytes, maxStringUnits? } profile through the
// same descriptor-safe traversal below; no caller ever selects a profile.
const W2_LIMITS = Object.freeze({ maxDepth: MAX_DEPTH, maxMembers: MAX_MEMBERS, maxBytes: MAX_BYTES, maxStringUnits: MAX_STRING_UNITS });

function invalid(reason) { return { ok: false, reason }; }

function validString(value, maxStringUnits, allowNul = false) {
  return value.length <= maxStringUnits && value.isWellFormed() && (allowNul || !value.includes('\0'));
}

// JSON key order cannot change the byte count. Charge the exact primitive
// spelling, separators and brackets before retaining each detached child;
// do not build an unbounded copy and stringify it only afterwards.
function charge(counters, bytes, limits) {
  counters.bytes += bytes;
  return counters.bytes <= limits.maxBytes;
}

function admitScalar(value, counters, limits) {
  const kind = typeof value;
  if (kind === 'string') {
    if (!validString(value, limits.maxStringUnits, limits.allowNul)) return invalid('invalid-string');
  } else if (kind === 'number') {
    if (!Number.isFinite(value) || Object.is(value, -0)) return invalid('invalid-number');
  } else if (value !== null && kind !== 'boolean') return invalid('unsupported-scalar');
  if (!charge(counters, Buffer.byteLength(JSON.stringify(value), 'utf8'), limits)) return invalid('input-too-large');
  return { ok: true, value };
}

function dataDescriptor(descriptor) {
  return Object.hasOwn(descriptor, 'value') && !Object.hasOwn(descriptor, 'get') && !Object.hasOwn(descriptor, 'set');
}

// Enumerable preflight avoids creating descriptors for an obviously oversized
// object. The intrinsic descriptor operation itself is atomic; JavaScript has
// no bounded iterator over hidden own properties. Bound its result before
// creating entries or any detached child copies.
function inspectObject(value, remaining, remainingBytes, limits) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) return invalid('not-plain-object');
  const array = Array.isArray(value);
  const prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype : (prototype !== Object.prototype && prototype !== null))
    return invalid('custom-prototype');
  if (array && value.length > remaining) return invalid('too-many-members');
  let enumerable = 0, keyBytes = 0;
  for (const key in value) {
    if (!Object.hasOwn(value, key)) continue;
    enumerable += 1;
    if (enumerable > remaining) return invalid('too-many-members');
    if (!validString(key, limits.maxStringUnits, limits.allowNul)) return invalid('invalid-key');
    if (!array) {
      keyBytes += Buffer.byteLength(JSON.stringify(key), 'utf8') + 1;
      if (keyBytes > remainingBytes) return invalid('input-too-large');
    }
  }
  if (Object.getOwnPropertySymbols(value).length) return invalid('symbol-key');
  const descriptors = Object.getOwnPropertyDescriptors(value);
  let count = 0, descriptorKeyBytes = 0;
  for (const key in descriptors) {
    count += 1;
    if (count > remaining + (array ? 1 : 0)) return invalid('too-many-members');
    if (!validString(key, limits.maxStringUnits, limits.allowNul)) return invalid('invalid-key');
    if (!array) {
      descriptorKeyBytes += Buffer.byteLength(JSON.stringify(key), 'utf8') + 1;
      if (descriptorKeyBytes > remainingBytes) return invalid('input-too-large');
    }
  }
  if (array) {
    const length = descriptors.length;
    if (!length || !dataDescriptor(length) || length.enumerable || length.configurable ||
        !Number.isInteger(length.value) || length.value < 0 || count !== length.value + 1)
      return invalid('invalid-array');
  }
  return { ok: true, array, descriptors };
}

function permittedFunction(path, functionSlots) {
  if (!functionSlots) return false;
  const documented = (path.length === 1 && path.at(0) === 'resolvePath') ||
    (path.length === 2 && path.at(0) === 'layers' && LAYER_KEYS.has(path.at(1)));
  return documented && functionSlots.has(path.join('.'));
}

function admitNode(value, depth, counters, path, functionSlots, active, limits) {
  if (depth > limits.maxDepth) return invalid('depth-exceeded');
  if (typeof value === 'function') {
    if (!types.isProxy(value) && permittedFunction(path, functionSlots)) return { ok: true, value };
    return invalid('function-not-allowed');
  }
  if (value === null || typeof value !== 'object') return admitScalar(value, counters, limits);
  if (types.isProxy(value)) return invalid('proxy-not-allowed');
  if (active.has(value)) return invalid('cyclic-input');
  if (!charge(counters, 2, limits)) return invalid('input-too-large');
  const inspected = inspectObject(value, limits.maxMembers - counters.count, limits.maxBytes - counters.bytes, limits);
  if (!inspected.ok) return inspected;
  active.add(value);
  try {
    const items = [];
    let index = 0;
    for (const [key, descriptor] of Object.entries(inspected.descriptors)) {
      if (inspected.array && key === 'length') continue;
      if (!dataDescriptor(descriptor)) return invalid('accessor-property');
      if (!descriptor.enumerable) return invalid('hidden-property');
      // Ordinary array indices enumerate in numeric order. Count equality
      // alone is insufficient: a named property can replace a missing index.
      if (inspected.array && key !== String(index)) return invalid('invalid-array-index');
      counters.count += 1;
      if (counters.count > limits.maxMembers) return invalid('too-many-members');
      const keyBytes = inspected.array ? 0 : Buffer.byteLength(JSON.stringify(key), 'utf8') + 1;
      if (!charge(counters, keyBytes + (index ? 1 : 0), limits)) return invalid('input-too-large');
      const child = admitNode(descriptor.value, depth + 1, counters, path.concat(key), functionSlots, active, limits);
      if (!child.ok) return child;
      items.push(inspected.array ? child.value : [key, child.value]);
      index += 1;
    }
    return { ok: true, value: Object.freeze(inspected.array ? items : Object.fromEntries(items)) };
  } finally {
    active.delete(value);
  }
}

function admitObject(value, functionSlots) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || Array.isArray(value))
    return invalid('not-plain-object');
  return admitNode(value, 0, { count: 0, bytes: 0 }, [], functionSlots, new WeakSet(), W2_LIMITS);
}

function admitToolInput(value) { return admitObject(value, null); }

// Config and callback data follow the same bounds and descriptor rules.
// Only an internal constructor caller supplies the documented function slots.
function admitConfig(value, functionSlots) { return admitObject(value, functionSlots); }

// The call envelope has its own closed shape. Its five members and metadata
// do not consume the toolInput's independent depth/member/byte allowances.
function admitCall(value) {
  const inspected = inspectObject(value, CALL_KEYS.size, W2_LIMITS.maxBytes, W2_LIMITS);
  if (!inspected.ok) return inspected;
  if (inspected.array) return invalid('invalid-call');
  const entries = Object.entries(inspected.descriptors);
  if (entries.length !== CALL_KEYS.size) return invalid('invalid-call');
  for (const [key, descriptor] of entries) {
    if (!CALL_KEYS.has(key) || !dataDescriptor(descriptor) || !descriptor.enumerable) return invalid('invalid-call');
    if (key !== 'toolInput' && (typeof descriptor.value !== 'string' || descriptor.value.length > 128 || !validString(descriptor.value, W2_LIMITS.maxStringUnits)))
      return invalid('invalid-call-metadata');
  }
  const toolInput = admitToolInput(inspected.descriptors.toolInput.value);
  if (!toolInput.ok) return toolInput;
  const metadata = entries.map(([key, descriptor]) => [key, key === 'toolInput' ? toolInput.value : descriptor.value]);
  return { ok: true, value: Object.freeze(Object.fromEntries(metadata)) };
}

// W3 operation-selected wrapper: the same private descriptor-safe traversal,
// bounded by a receipts-owned closed profile instead of W2's fixed one. No
// caller ever supplies `limits`; only internal receipts modules pick one of
// the fixed named profiles below, and JSON admitted this way never carries
// function slots. This is the "single reflection authority" extension the
// binding admission brief requires instead of a second reflection helper.
const RECEIPT_PROFILES = new Map([
  ['event', Object.freeze({ maxDepth: 10, maxMembers: 100000, maxBytes: 32768, maxStringUnits: 32768, allowNul: true })],
  ['envelope', Object.freeze({ maxDepth: 10, maxMembers: 100000, maxBytes: 65536, maxStringUnits: 65536, allowNul: true })],
  ['metadata', Object.freeze({ maxDepth: 10, maxMembers: 100000, maxBytes: 65536, maxStringUnits: 65536, allowNul: true })],
  ['bundle', Object.freeze({ maxDepth: 10, maxMembers: 1000000, maxBytes: 16777216, maxStringUnits: 16777216, allowNul: true })],
]);

function admitBoundedJSON(value, profileName) {
  const limits = RECEIPT_PROFILES.get(profileName);
  if (!limits) return invalid('unknown-profile');
  return admitNode(value, 0, { count: 1, bytes: 0 }, [], null, new WeakSet(), limits);
}

// Intrinsics are captured from trusted built-in prototypes, never caller
// properties. A poisoned own length/buffer/species cannot influence copying.
const TYPED_ARRAY_DESCRIPTORS = Object.getOwnPropertyDescriptors(Object.getPrototypeOf(Uint8Array.prototype));
const ARRAY_BUFFER_DESCRIPTORS = Object.getOwnPropertyDescriptors(ArrayBuffer.prototype);
const byteLengthGetter = TYPED_ARRAY_DESCRIPTORS.byteLength.get;
const bufferGetter = TYPED_ARRAY_DESCRIPTORS.buffer.get;
const arrayBufferByteLength = ARRAY_BUFFER_DESCRIPTORS.byteLength.get;
const arrayBufferResizable = ARRAY_BUFFER_DESCRIPTORS.resizable && ARRAY_BUFFER_DESCRIPTORS.resizable.get;
const typedArraySet = Uint8Array.prototype.set;

function inspectBuffer(value, maxBytes) {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || !types.isUint8Array(value))
    return invalid('not-a-buffer');
  if (Object.getPrototypeOf(value) !== Buffer.prototype) return invalid('not-a-buffer');
  try {
    const length = byteLengthGetter.call(value);
    const backing = bufferGetter.call(value);
    if (!types.isArrayBuffer(backing) || types.isSharedArrayBuffer(backing)) return invalid('shared-backing');
    if (arrayBufferResizable && arrayBufferResizable.call(backing)) return invalid('resizable-backing');
    arrayBufferByteLength.call(backing);
    if (!Number.isSafeInteger(length) || length < 0 || length > maxBytes) return invalid('input-too-large');
    return { ok: true, value, length };
  } catch (_) { return invalid('not-a-buffer'); }
}

function copyInspectedBuffer(inspected) {
  try {
    const copy = Buffer.alloc(inspected.length);
    typedArraySet.call(copy, inspected.value);
    return { ok: true, value: copy };
  } catch (_) { return invalid('not-a-buffer'); }
}

function admitBoundedBuffer(value, maxBytes) {
  const inspected = inspectBuffer(value, maxBytes);
  return inspected.ok ? copyInspectedBuffer(inspected) : inspected;
}

// Only fixed operation wrappers below can retain typed slots. This helper
// handles descriptors; receipt modules subsequently verify opaque capability
// membership without reading their properties.
function inspectClosed(value, required, optional = []) {
  const inspected = inspectObject(value, required.length + optional.length, 65536, RECEIPT_PROFILES.get('metadata'));
  if (!inspected.ok || inspected.array) return invalid('invalid-options');
  const entries = Object.entries(inspected.descriptors);
  for (const key of required) if (!Object.hasOwn(inspected.descriptors, key)) return invalid('missing-option');
  for (const [key, descriptor] of entries) {
    if ((!required.includes(key) && !optional.includes(key)) || !dataDescriptor(descriptor) || !descriptor.enumerable)
      return invalid('invalid-option');
  }
  return { ok: true, value: Object.fromEntries(entries.map(([key, descriptor]) => [key, descriptor.value])) };
}

function admitJSONOptions(value, required, optional = []) {
  const shape = inspectClosed(value, required, optional);
  return shape.ok ? admitBoundedJSON(shape.value, 'metadata') : shape;
}

function admitKeyOptions(value) { return admitJSONOptions(value, ['root', 'streamId']); }
function admitVerifierOptions(value) { return admitJSONOptions(value, ['publicKeys', 'expectedStreamId'], ['expectedAnchor', 'expectedCut']); }
function admitBundleOptions(value) { return admitJSONOptions(value, ['publicKeys', 'expectedContext']); }
function admitExplainOptions(value) { return admitJSONOptions(value, ['publicKeys', 'expectedStreamId']); }

function admitAuthorityOptions(value) {
  const shape = inspectClosed(value, ['store', 'generationBinding', 'chain', 'signer', 'publicKeys', 'streamId']);
  if (!shape.ok) return shape;
  const out = shape.value;
  for (const name of ['store', 'generationBinding', 'chain', 'signer']) {
    const handle = new Map(Object.entries(out)).get(name);
    if (handle === null || typeof handle !== 'object' || types.isProxy(handle)) return invalid('invalid-capability');
  }
  const metadata = admitBoundedJSON({ publicKeys: out.publicKeys, streamId: out.streamId }, 'metadata');
  if (!metadata.ok) return metadata;
  return { ok: true, value: Object.freeze({ ...out, ...metadata.value }) };
}

function admitChainConfig(value) {
  const shape = inspectClosed(value, ['hashChainSecret'], ['keyId', 'retiredKeys']);
  if (!shape.ok) return shape;
  const active = admitBoundedBuffer(shape.value.hashChainSecret, 32);
  if (!active.ok || active.value.length !== 32) return invalid('invalid-secret');
  const out = { hashChainSecret: active.value };
  if (Object.hasOwn(shape.value, 'keyId')) {
    const id = shape.value.keyId;
    if (typeof id !== 'string' || id.length > 64 || !id.isWellFormed()) return invalid('invalid-key-id');
    out.keyId = id;
  }
  if (Object.hasOwn(shape.value, 'retiredKeys')) {
    const retired = inspectObject(shape.value.retiredKeys, 15, 65536, RECEIPT_PROFILES.get('metadata'));
    if (!retired.ok || retired.array) return invalid('invalid-retired-keys');
    const rows = [];
    for (const [id, descriptor] of Object.entries(retired.descriptors)) {
      if (!dataDescriptor(descriptor) || !descriptor.enumerable) return invalid('invalid-retired-key');
      const secret = admitBoundedBuffer(descriptor.value, 32);
      if (!secret.ok || secret.value.length !== 32) return invalid('invalid-retired-secret');
      rows.push([id, secret.value]);
    }
    out.retiredKeys = Object.freeze(Object.fromEntries(rows));
  }
  return { ok: true, value: Object.freeze(out) };
}

function admitReceiptFiles(value) {
  const array = inspectObject(value, 4096, 8388608, RECEIPT_PROFILES.get('metadata'));
  if (!array.ok || !array.array) return invalid('invalid-files');
  const rows = [];
  let totalBytes = 0, index = 0;
  for (const [key, descriptor] of Object.entries(array.descriptors)) {
    if (key === 'length') continue;
    if (key !== String(index++) || !dataDescriptor(descriptor) || !descriptor.enumerable) return invalid('invalid-file-array');
    const shape = inspectClosed(descriptor.value, ['key', 'raw'], ['firstOrdinal']);
    if (!shape.ok) return shape;
    const file = shape.value;
    if (typeof file.key !== 'string' || file.key.length > 128 || !file.key.isWellFormed()) return invalid('invalid-file-key');
    if (Object.hasOwn(file, 'firstOrdinal') && (!Number.isSafeInteger(file.firstOrdinal) || Object.is(file.firstOrdinal, -0) || file.firstOrdinal < 0))
      return invalid('invalid-ordinal');
    const raw = inspectBuffer(file.raw, 8388608);
    if (!raw.ok) return raw;
    totalBytes += raw.length;
    if (totalBytes > 8388608) return invalid('input-too-large');
    rows.push({ file, raw });
  }
  const files = [];
  for (const row of rows) {
    const copy = copyInspectedBuffer(row.raw);
    if (!copy.ok) return copy;
    files.push(Object.freeze({ ...row.file, raw: copy.value }));
  }
  return { ok: true, value: Object.freeze(files) };
}

module.exports = {
  admitToolInput, admitConfig, admitCall, admitBoundedJSON, admitBoundedBuffer,
  admitKeyOptions, admitAuthorityOptions, admitChainConfig, admitReceiptFiles,
  admitVerifierOptions, admitBundleOptions, admitExplainOptions,
};
