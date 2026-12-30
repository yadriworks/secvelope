// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Test-only preload (node --require): moves this process's Date.now by
// SECVELOPE_TEST_CLOCK_SKEW_MS milliseconds, as a clock that runs ahead does.
// Product code never requires it.
const skew = Number(process.env.SECVELOPE_TEST_CLOCK_SKEW_MS);
if (Number.isSafeInteger(skew) && skew !== 0) {
  const now = Date.now;
  Date.now = () => now() + skew;
}
