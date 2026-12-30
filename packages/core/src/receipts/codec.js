// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Two distinct exact codecs. Receipt/event/bundle byte strings and
// `ed25519:` signature payloads use standard base64 with required padding
// and decode->standard-base64 encode equality. JWKS Ed25519 public `x` uses
// unpadded base64url, exactly 43 URL-alphabet characters decoding to 32
// bytes, with decode->base64url encode equality. Neither codec is
// whitespace-tolerant; neither accepts the other's alphabet or padding.
const STANDARD_ALPHABET_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const URL_43_RE = /^[A-Za-z0-9_-]{43}$/;

function decodeStandardBase64(text, maxBytes) {
  if (typeof text !== 'string' || !text.length || text.length % 4 !== 0) return null;
  if (typeof maxBytes === 'number' && text.length > 4 * Math.ceil(maxBytes / 3)) return null;
  if (!STANDARD_ALPHABET_RE.test(text)) return null;
  let buffer;
  try { buffer = Buffer.from(text, 'base64'); } catch (_) { return null; }
  if (typeof maxBytes === 'number' && buffer.length > maxBytes) return null;
  if (buffer.toString('base64') !== text) return null;
  return buffer;
}

function encodeStandardBase64(buffer) {
  return buffer.toString('base64');
}

function decodeBase64Url32(text) {
  if (typeof text !== 'string' || !URL_43_RE.test(text)) return null;
  let buffer;
  try { buffer = Buffer.from(text, 'base64url'); } catch (_) { return null; }
  if (buffer.length !== 32) return null;
  if (buffer.toString('base64url') !== text) return null;
  return buffer;
}

function encodeBase64Url32(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length !== 32) return null;
  return buffer.toString('base64url');
}

module.exports = { decodeStandardBase64, encodeStandardBase64, decodeBase64Url32, encodeBase64Url32 };
