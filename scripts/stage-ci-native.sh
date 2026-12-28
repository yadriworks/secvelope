#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# The 0.6.1 native sources and manifest match 0.6.0. Verify the entire
# archive before extracting files, then check the current source and binary pins.
set -euo pipefail
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
archive="$stage/cli.tgz"
curl --fail --silent --show-error --retry 3 --max-time 60 \
  https://registry.npmjs.org/@yadriworks/secvelope-cli/-/secvelope-cli-0.6.0.tgz -o "$archive"
node - "$archive" <<'NODE'
const bytes = require('node:fs').readFileSync(process.argv[2]);
const digest = require('node:crypto').createHash('sha512').update(bytes).digest('base64');
if (digest !== '1d64aL0SqbXdq9Q1yoMIfHR6+oev0YRRAGhKBDZrUzMrh8cs2bSg65Wo3rihbqrm2YnG0/S0BLRbh0pRpBJLEQ==')
  throw new Error('Unexpected native artifact archive');
NODE
tar -xzf "$archive" -C "$stage" package/native/bin/{landlock,uds-loopback-bridge}-linux-{arm64,x64}
node scripts/stage-kernel-artifacts.js "$stage/package/native"
