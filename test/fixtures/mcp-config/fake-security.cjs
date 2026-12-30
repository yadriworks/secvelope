// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A stand-in for the macOS `security` tool, put first on PATH by the mcp tests so they never touch a real
// keychain. Items live in $FAKE_SECURITY_DIR/items.json; every call appends {argv, stdin} to calls.jsonl.
// FAKE_SECURITY_LOCKED=1 makes every read fail as a locked keychain does (exit 36). Like the real tool,
// `security -i` reads commands from stdin and reports a failed command on stderr without failing itself.
const fs = require('node:fs');
const path = require('node:path');
const dir = process.env.FAKE_SECURITY_DIR;
const argv = process.argv.slice(2);
let stdin = '';
try { stdin = fs.readFileSync(0, 'utf8'); } catch { stdin = ''; }
fs.appendFileSync(path.join(dir, 'calls.jsonl'), `${JSON.stringify({ argv, stdin })}\n`);
const file = path.join(dir, 'items.json');
const items = new Map(Object.entries(fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {}));
function option(args, flag) { const at = args.indexOf(flag); return at === -1 ? undefined : args.at(at + 1); }
function exec(args) {
  const key = `${option(args, '-s')}|${option(args, '-a')}`;
  if (args[0] === 'add-generic-password') {
    if (items.has(key) && !args.includes('-U')) return { status: 45, err: 'already exists' };
    items.set(key, Buffer.from(option(args, '-X'), 'hex').toString('utf8'));
    return { status: 0 };
  }
  if (args[0] === 'find-generic-password') {
    if (process.env.FAKE_SECURITY_LOCKED === '1') return { status: 36, err: 'User interaction is not allowed.' };
    if (!items.has(key)) return { status: 44, err: 'The specified item could not be found in the keychain.' };
    return { status: 0, out: args.includes('-w') ? `${items.get(key)}\n` : 'keychain item\n' };
  }
  if (args[0] === 'delete-generic-password') {
    if (!items.has(key)) return { status: 44, err: 'The specified item could not be found in the keychain.' };
    items.delete(key);
    return { status: 0 };
  }
  return { status: 1, err: 'unknown command' };
}
let status = 0;
if (argv[0] === '-i') {
  for (const text of stdin.split('\n').filter(Boolean)) {
    const result = exec(text.trim().split(/\s+/));
    if (result.err) process.stderr.write(`${result.err}\n`);
  }
} else {
  const result = exec(argv);
  if (result.out) process.stdout.write(result.out);
  if (result.err) process.stderr.write(`security: ${result.err}\n`);
  status = result.status;
}
fs.writeFileSync(file, JSON.stringify(Object.fromEntries(items)));
process.exitCode = status;
