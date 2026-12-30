#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Enterprise security starter: sets up the strict OWASP baseline policy in enforce mode (when the
# project has no Secvelope state yet), copies the offline setup guide, and runs verify-and-export.sh.
#
#   sh setup-enterprise.sh [PROJECT]
set -eu
project="${1:-$PWD}"
here=$(cd "$(dirname "$0")" && pwd)
rw="${SECVELOPE_BIN:-secvelope}"
command -v "$rw" >/dev/null 2>&1 || { echo "setup-enterprise: secvelope is not on PATH" >&2; exit 1; }
cd "$project"
if [ ! -d .secvelope ]; then
  "$rw" init --project . --template owasp-baseline --mode enforce >/dev/null
  echo "ok  secvelope init (owasp-baseline template, enforce)"
else
  echo "ok  .secvelope is set up; keeping its policy and mode"
fi
mkdir -p .secvelope-security
cp "$here/policy.json" .secvelope-security/owasp-baseline-policy.json
cp "$here/offline-setup.md" .secvelope-security/offline-setup.md
cp "$here/verify-and-export.sh" .secvelope-security/verify-and-export.sh
echo "ok  reference policy and offline guide: .secvelope-security/"
echo '{"tool":"read","path":".env"}' | "$rw" check --project . --agent security-demo >/dev/null 2>&1 && echo "UNEXPECTED  read .env was allowed" || echo "ok  sample check: read .env denied"
sh .secvelope-security/verify-and-export.sh . secvelope-evidence
