// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Child process for the cross-process ledger test in cost.test.js; it is not a test file.
// Arguments: <ledger dir> <number of calls> <fixed clock ms>. Each call reserves 10,000 micro-USD and
// settles a sent call whose usage costs exactly 10,000 at the test price. Prints one JSON line.
const { createCostLedger } = require('../../packages/cli/lib/ai/cost.cjs');

const PRICES = [['test-model', { inputPerMTokUsd: 10, outputPerMTokUsd: 0 }]];
const dir = process.argv.at(2);
const count = Number(process.argv.at(3));
const fixed = Number(process.argv.at(4));
const ledger = createCostLedger({ dir, caps: { monthlyUsd: 0.5, dailyUsd: 1 }, now: () => fixed, lockWaitMs: 5000 });
let admitted = 0, refused = 0;
const problems = [];
for (let i = 0; i < count; i += 1) {
  const reserved = ledger.reserve({ usdMicros: 10_000 });
  if (!reserved.ok) {
    if (reserved.reason === 'AI_COST_CAP_MONTH') refused += 1;
    else problems.push(reserved.reason);
    continue;
  }
  admitted += 1;
  const settled = ledger.settle(reserved.reservation, { sent: true, usage: { inputTokens: 1000, outputTokens: 0 }, model: 'test-model', prices: PRICES });
  if (!settled.ok || settled.chargedUsdMicros !== 10_000) problems.push(settled.reason || 'CHARGE_MISMATCH');
}
process.stdout.write(`${JSON.stringify({ admitted, refused, problems })}\n`);
process.exitCode = problems.length ? 1 : 0;
