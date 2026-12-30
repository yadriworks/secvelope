// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { createChain } = require('./chain');
const { createWriter, createStoreCheck } = require('./writer');
const { enroll, open, rotate } = require('./keys');
const { verifyReceipts } = require('./verify');
const { verifyBundle, exportBundle, verifySegmentBundle, exportSegment, diagnoseStore } = require('./bundle');
const { explain } = require('./explain');
const { readSegment } = require('./reader');
const { current, probe } = require('../store/process-identity');
const keys = Object.freeze({ enroll, open, rotate });
const processIdentity = Object.freeze({ current, probe });
module.exports = Object.freeze({ createChain, createWriter, keys, verifyReceipts, verifyBundle, exportBundle, exportSegment, verifySegmentBundle, diagnoseStore, createStoreCheck, explain, readSegment, processIdentity });
