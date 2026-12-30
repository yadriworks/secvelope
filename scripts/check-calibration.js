// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Real-session calibration (CORPUS-4) over the full fixture, both shipped templates.
//
//   npm run check:calibration                 ratchet check and headline numbers
//   npm run check:calibration -- --release    also fails when a T2 target is missed
//   npm run calibration:update                rewrites test/calibration/fixtures/corpus4-expected.json
//
// The update refuses to record a should-deny row as allowed. It also refuses to
// record a benign row that was allowed as denied, unless --record-regressions is
// given (for a deliberate policy change that must be explained in its commit).
const c4 = require('../test/calibration/corpus4');

function main(argv) {
  const update = argv.includes('--update'), release = argv.includes('--release'), recordRegressions = argv.includes('--record-regressions');
  const rows = c4.loadRows(), expected = c4.readExpected();
  const started = Date.now();
  const results = c4.evaluateRows(rows, null);
  const { violations, improvements, missing } = c4.compare(rows, results, expected);
  const numbers = c4.headline(rows, results);
  for (const line of c4.headlineLines(numbers)) console.log(line);
  console.log(`evaluated ${rows.length} rows under 2 templates in ${((Date.now() - started) / 1000).toFixed(1)} s`);
  const regressions = violations.filter(v => v.kind === 'benign row newly denied');
  for (const v of violations) console.log(`${v.kind}: ${v.id} [${v.template}] -> ${v.reasonCode}`);
  if (improvements.length) console.log(`improvement: ${improvements.length} benign row decisions recorded as denied are now allowed`);

  if (update) {
    const refusal = c4.updateRefusal(violations, { recordRegressions });
    if (refusal) { console.error(refusal); return 1; }
    c4.writeExpected(rows, results);
    console.log(`recorded ${rows.length} rows (${improvements.length} newly allowed, ${regressions.length} newly denied, ${missing.length} new)`);
    return 0;
  }
  let status = 0;
  if (missing.length) { console.error(`${missing.length} rows have no recorded decision; run npm run calibration:update`); status = 1; }
  if (violations.length) status = 1;
  if (release) {
    const missed = ['panel', 'builder-core', 'everyday'].map(name => [name, numbers.get(name), c4.shortfall(name, numbers.get(name))]).filter(([, , s]) => s.short > 0);
    for (const [name, { allowed, total }, { need, short }] of missed) console.error(`release bar missed: ${name} allows ${allowed}/${total}, needs ${need} (>=${Math.round(c4.TARGETS.get(name) * 100)}%): short by ${short}`);
    if (missed.length) status = 1;
    else console.log('release bar met: every T2 target');
  }
  return status;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));
module.exports = { main };
