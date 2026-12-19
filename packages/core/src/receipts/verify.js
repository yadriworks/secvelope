// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { admitReceiptFiles, admitVerifierOptions } = require('../gate/input');
const { inspectFiles, baseReport } = require('./history');

function verifyReceipts(rawFiles, rawOptions) {
  try {
    const options = admitVerifierOptions(rawOptions);
    const files = admitReceiptFiles(rawFiles);
    if (!options.ok || !files.ok) return Object.freeze(baseReport());
    return inspectFiles(files.value, options.value).report;
  } catch (_) { return Object.freeze(baseReport()); }
}

module.exports = { verifyReceipts };
