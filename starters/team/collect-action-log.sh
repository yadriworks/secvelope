#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Collects one project's agent action log: verifies the signed receipts offline, then writes the
# verified decision stream (secvelope observe --json, which checks each receipt before showing it)
# and the session summary (secvelope runs --json) into an output folder a team can archive or ship
# with its own log collector.
#
#   sh collect-action-log.sh [PROJECT] [OUT_DIR]      (defaults: current folder, secvelope-action-log)
#
# Signing keys and the policy are not copied. The log holds decision metadata (tool, decision,
# rule, session, receipt id), not file contents.
set -eu
project="${1:-$PWD}"
out="${2:-secvelope-action-log}"
rw="${SECVELOPE_BIN:-secvelope}"
command -v "$rw" >/dev/null 2>&1 || { echo "collect-action-log: secvelope is not on PATH" >&2; exit 1; }
project=$(cd "$project" && pwd)
[ -d "$project/.secvelope" ] || { echo "collect-action-log: $project has no .secvelope" >&2; exit 1; }
mkdir -p "$out"
out=$(cd "$out" && pwd)

if "$rw" verify --project "$project" --json > "$out/verify.json" 2>/dev/null; then verified=yes; else verified=no; fi
"$rw" runs --project "$project" --json > "$out/sessions.json" 2>/dev/null || true

# observe follows the stream; give it a moment to print the history, then stop it.
"$rw" observe --project "$project" --since 3650d --json > "$out/decisions.ndjson" 2>/dev/null &
pid=$!
sleep "${SECVELOPE_COLLECT_SECONDS:-3}"
kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true

count=$(grep -c '"type":"gate.decision"' "$out/decisions.ndjson" || true)
blocked=$(grep -c '"class":"blocked"' "$out/decisions.ndjson" || true)
echo "ok  action log: $count decisions ($blocked blocked), receipts verified: $verified -> $out"
[ "$verified" = yes ]
