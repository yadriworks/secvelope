// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The service's tally rebuild (service.cjs openTally) reads the receipts here, on a worker thread and
// through the lock-free reader (runs.cjs readGateDecisionsLive), so the service keeps answering and
// committing while every segment is verified and every record explained.
const { parentPort, workerData } = require('node:worker_threads');
const { readGateDecisionsLive } = require('./runs.cjs');

readGateDecisionsLive({ storeDir: workerData.storeDir, config: { streamId: workerData.streamId } })
  .then(value => parentPort.postMessage({ ok: true, value }),
    error => parentPort.postMessage({ ok: false, code: error && typeof error.code === 'string' ? error.code : null }));
