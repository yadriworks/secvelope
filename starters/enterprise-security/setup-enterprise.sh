#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Enterprise security starter: sets up the strict OWASP baseline policy in enforce mode (when the
# project has no Ringwall state yet), copies the offline setup guide, and runs verify-and-export.sh.
#
#   sh setup-enterprise.sh [PROJECT]
set -eu
project="${1:-$PWD}"
here=$(cd "$(dirname "$0")" && pwd)
rw="${RINGWALL_BIN:-ringwall}"
command -v "$rw" >/dev/null 2>&1 || { echo "setup-enterprise: ringwall is not on PATH" >&2; exit 1; }
cd "$project"
if [ ! -d .ringwall ]; then
  "$rw" init --project . --template owasp-baseline --mode enforce >/dev/null
  echo "ok  ringwall init (owasp-baseline template, enforce)"
else
  echo "ok  .ringwall is set up; keeping its policy and mode"
fi
mkdir -p .ringwall-security
cp "$here/policy.json" .ringwall-security/owasp-baseline-policy.json
cp "$here/offline-setup.md" .ringwall-security/offline-setup.md
cp "$here/verify-and-export.sh" .ringwall-security/verify-and-export.sh
echo "ok  reference policy and offline guide: .ringwall-security/"
echo '{"tool":"read","path":".env"}' | "$rw" check --project . --agent security-demo >/dev/null 2>&1 && echo "UNEXPECTED  read .env was allowed" || echo "ok  sample check: read .env denied"
sh .ringwall-security/verify-and-export.sh . ringwall-evidence
