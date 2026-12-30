#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# One command for security and compliance review of one project:
#   1. secvelope verify --json           checks the signed receipt chain offline
#   2. secvelope policy test --owasp     checks the policy's OWASP Top 10 mapping against the local gate
#   3. secvelope policy export --sentinel writes the accepted policy as a Sentinel policy definition
#   4. saves the cut that secvelope verify reports, so a later check can detect a rewritten history
#
#   sh verify-and-export.sh [PROJECT] [OUT_DIR]     (defaults: current folder, secvelope-evidence)
#
# The receipts are signed with a key stored in the project, readable by the agent's user, so they
# are local proof, not independent audit evidence (KNOWN-ISSUES.md, ENT-2). Keep cut.json outside
# the project and pass it back with: secvelope verify --expected-cut cut.json
set -u
project="${1:-$PWD}"
out="${2:-secvelope-evidence}"
rw="${SECVELOPE_BIN:-secvelope}"
command -v "$rw" >/dev/null 2>&1 || { echo "verify-and-export: secvelope is not on PATH" >&2; exit 1; }
project=$(cd "$project" && pwd) || exit 1
[ -d "$project/.secvelope" ] || { echo "verify-and-export: $project has no .secvelope; run secvelope init first" >&2; exit 1; }
mkdir -p "$out" || exit 1
out=$(cd "$out" && pwd)
fail=0

if "$rw" verify --project "$project" --json > "$out/verify.json" 2>"$out/verify.txt"; then v=ok; else v=FAILED; fail=1; fi
valid=$(node -p 'try { JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).valid } catch { "unknown" }' "$out/verify.json")
records=$(node -p 'try { JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).recordCount } catch { "?" }' "$out/verify.json")
echo "$v  receipts: valid=$valid, records=$records -> $out/verify.json"
node -e 'const fs=require("fs"); try { const v=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); if (v.cut) fs.writeFileSync(process.argv[2], JSON.stringify(v.cut, null, 2)+"\n", {mode:0o600}); } catch {}' "$out/verify.json" "$out/cut.json"
[ -f "$out/cut.json" ] && echo "ok  cut saved: $out/cut.json (keep a copy outside the project)"

if "$rw" policy test --owasp --project "$project" > "$out/owasp-policy-test.txt" 2>&1; then o=ok; else o=FAILED; fail=1; fi
echo "$o  OWASP mapping test -> $out/owasp-policy-test.txt"
grep -E '^claims' "$out/owasp-policy-test.txt" | sed 's/^/    /'

if "$rw" policy export --sentinel --project "$project" --out "$out/sentinel-policy.json" --json > "$out/sentinel-export-report.json" 2>"$out/sentinel-export.txt"; then e=ok; else e=FAILED; fail=1; fi
echo "$e  Sentinel policy export -> $out/sentinel-policy.json"

cp "$project/.secvelope/policy.json" "$out/policy.json" 2>/dev/null || true
if [ "$fail" -eq 0 ]; then echo "evidence bundle complete: $out"; else echo "evidence bundle has failures: $out"; fi
exit "$fail"
