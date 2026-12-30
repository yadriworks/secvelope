// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The exact closed set of stable receipt error codes. No raw filesystem,
// crypto or parsing message ever reaches a caller; only these codes do.
const RECEIPT_ERROR_CODES = Object.freeze([
  'RECEIPT_INPUT_INVALID',
  'RECEIPT_KEY_UNAVAILABLE',
  'RECEIPT_KEY_INCOHERENT',
  'RECEIPT_ID_CONFLICT',
  'RECEIPT_STORAGE_UNAVAILABLE',
  'RECEIPT_LOCK_BUSY',
  'RECEIPT_RECOVERY_REQUIRED',
  'RECEIPT_LIMIT_EXCEEDED',
  'RECEIPT_CLOSED',
]);
const CODE_SET = new Set(RECEIPT_ERROR_CODES);

function receiptError(code) {
  const safeCode = CODE_SET.has(code) ? code : 'RECEIPT_STORAGE_UNAVAILABLE';
  const error = new Error(safeCode);
  error.code = safeCode;
  return error;
}

module.exports = { receiptError, RECEIPT_ERROR_CODES };
