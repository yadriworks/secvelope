// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const readline = require('node:readline');
const { Writable } = require('node:stream');

// Only accept an explicit foreground terminal handoff. Never inherit a host
// login, read the clipboard, or pass authentication to the service or hooks.
async function readSubscription(input = process.stdin, output = process.stderr) {
  if (!input.isTTY || !output.isTTY) throw Error('Open an interactive terminal for subscription sign-in.');
  const muted = new Writable({ write(chunk, encoding, done) { done(); } });
  const reader = readline.createInterface({
    input, output: muted, terminal: true, historySize: 0, escapeCodeTimeout: 100
  });
  try {
    output.write('Secvelope · macOS sandbox · Keychain access stays blocked.\n' +
      'Use claude setup-token in a separate trusted terminal. Never enter your Mac password.\n' +
      'Paste the Claude subscription token here for this launch only (hidden, Ctrl-C cancels) > ');
    const line = await new Promise((resolve, reject) => {
      const cancel = () => reject(Error('Subscription sign-in cancelled.'));
      reader.once('SIGINT', cancel);
      reader.once('close', cancel);
      reader.once('line', resolve);
    });
    const token = line.trim();
    if (!/^sk-ant-oat[0-9]{1,3}-[A-Za-z0-9._~-]{24,512}$/.test(token))
      throw Error('Expected a subscription token from claude setup-token. Nothing started.');
    return Buffer.from(token);
  } finally {
    reader.close();
    input.pause();
    muted.end();
    output.write('\n');
  }
}

// FD 3 is a private, one-use pipe. Leave the terminal descriptors unchanged.
function subscriptionOptions(env) {
  return {
    env: { ...env, CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR: '3' },
    stdio: ['inherit', 'inherit', 'inherit', 'pipe']
  };
}
module.exports = { readSubscription, subscriptionOptions };
