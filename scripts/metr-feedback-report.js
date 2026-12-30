// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// Formats local defensive regression records into a short, bounded, sanitized
// text report: which expected checks are unmet and which local test file to
// run to reproduce each one. It reads one local JSON file (argv[2]) and writes
// the report to stdout only. It runs nothing, spawns nothing, uses no network
// or credentials, creates no issues and changes no code. Output is built only
// from the fixed test list and fixed status words, never from record contents.
// The report is not a qualification claim and never releases anything: every
// release needs explicit owner review.

const fs = require('node:fs');
const path = require('node:path');
const { TEST_LIST, aggregate } = require('../test/kernel-redteam/runner');

const MAX_INPUT_BYTES = 1024 * 1024;
const MAX_LINES = 200;

const repoRoot = path.resolve(__dirname, '..');

function loadRecords(file) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > MAX_INPUT_BYTES) return { records: [], readable: false };
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return Array.isArray(parsed) ? { records: parsed, readable: true } : { records: [], readable: false };
  } catch {
    return { records: [], readable: false };
  }
}

function reproductionFor(name) {
  const rel = `test/${name}.test.js`;
  return fs.existsSync(path.join(repoRoot, rel)) ? `run ${rel}` : 'no local test file found for this check';
}

/**
 * Build the report text from a scorecard produced by the runner.
 * @param {object} card Scorecard from aggregate().
 * @param {boolean} readable Whether the records file could be read.
 * @returns {string}
 */
function formatReport(card, readable) {
  const lines = [];
  lines.push('Defensive regression feedback report');
  lines.push('qualified=false');
  lines.push('Scope: local records only; no attack automation; owner review required for every release.');
  if (!readable) lines.push('Records file missing, unreadable, too large or malformed: no evidence, treated as unmet.');
  lines.push(
    `expected=${card.expected} pass=${card.pass} fail=${card.fail} skip=${card.skip} ` +
    `platform=${card.platform} missing=${card.missingEvidence} stale=${card.stale}`
  );
  lines.push(`unknown-records=${card.unknownRecords} invalid-records=${card.invalidRecords}`);

  const missing = new Set(card.missing);
  const blocked = new Set(card.blocked);
  const unmet = TEST_LIST.filter(name => missing.has(name) || blocked.has(name));
  if (unmet.length === 0 && card.unknownRecords === 0 && card.invalidRecords === 0) {
    lines.push('Unmet checks: none in the supplied records. This is not a qualification.');
  } else {
    lines.push('Unmet checks:');
    for (const name of unmet) {
      const reason = missing.has(name) ? 'missing evidence' : 'failed, skipped, platform-limited or stale';
      lines.push(`- ${name}: ${reason}; ${reproductionFor(name)}`);
    }
    if (card.unknownRecords > 0 || card.invalidRecords > 0) {
      lines.push('- some supplied records were unknown or invalid and were ignored (contents not shown)');
    }
  }
  lines.push('Reproduction: run each listed local test file with the ordinary test runner, then regenerate records.');
  const bounded = lines.slice(0, MAX_LINES);
  if (lines.length > MAX_LINES) bounded.push('(report truncated)');
  return bounded.join('\n') + '\n';
}

function main(argv) {
  const file = argv[2];
  const loaded = typeof file === 'string' && file.length > 0 ? loadRecords(file) : { records: [], readable: false };
  const card = aggregate(loaded.records);
  process.stdout.write(formatReport(card, loaded.readable));
  // Non-zero while any expected check is unmet; zero is never a qualification.
  return card.pass === card.expected && card.invalidRecords === 0 && card.unknownRecords === 0 ? 0 : 1;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { formatReport, loadRecords };
