// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// This process inherits the agent sandbox. Only the trusted parent can sign a receipt.
const http = require('node:http');
const fs = require('node:fs');
const limit = 1024 * 1024;
function stop() {
  process.stderr.write('Secvelope hook unavailable. Tool call refused.\n');
  process.exit(2);
}
async function main() {
  const { port, token, socketPath } = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const data = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    if ((size += chunk.length) > limit) return stop();
    data.push(chunk);
  }
  const request = http.request(
    {
      ...(socketPath ? { socketPath } : { host: '127.0.0.1', port }),
      method: 'POST',
      path: '/gate',
      agent: false,
      headers: { authorization: 'Bearer ' + token, 'content-length': size }
    },
    (response) => {
      let raw = '';
      response.on('data', (chunk) => {
        raw += chunk;
        if (raw.length > limit) stop();
      });
      response.on('error', stop);
      response.on('end', () => {
        if (response.statusCode !== 200) return stop();
        try {
          const { code, out, err } = JSON.parse(raw);
          if ((code !== 0 && code !== 2) || typeof out !== 'string' || typeof err !== 'string') return stop();
          process.stdout.write(out);
          process.stderr.write(err);
          process.exitCode = code;
        } catch {
          stop();
        }
      });
    }
  );
  request.setTimeout(9500, stop);
  request.on('error', stop);
  request.end(Buffer.concat(data));
}
main().catch(stop);
