#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Developer starter demo: sends sample tool calls to this project's Secvelope gate, the way any
# agent does with `secvelope check`, then runs the Python, Node, shell and OpenAI Agents SDK
# examples from this folder. Nothing here runs the sample commands; the gate only decides.
#
#   sh demo.sh [PROJECT]      (default PROJECT: the current folder)
set -u
project="${1:-$PWD}"
here=$(cd "$(dirname "$0")" && pwd)
rw="${SECVELOPE_BIN:-secvelope}"
command -v "$rw" >/dev/null 2>&1 || { echo "demo: secvelope is not on PATH" >&2; exit 1; }
[ -d "$project/.secvelope" ] || { echo "demo: $project has no .secvelope; run secvelope init --template claude-code first" >&2; exit 1; }

fail=0
expect() { # expect DECISION CALL
  want="$1"; call="$2"
  out=$(printf '%s' "$call" | "$rw" check --project "$project" --agent developer-demo --json 2>/dev/null)
  got=$(printf '%s' "$out" | node -p 'try { JSON.parse(require("fs").readFileSync(0,"utf8")).decision } catch { "none" }')
  if [ "$got" = "$want" ]; then mark=ok; else mark=UNEXPECTED; fail=1; fi
  printf '  %-10s %-62s %s\n' "$mark" "$call" "$got"
}

echo "Tool calls through secvelope check (project: $project)"
expect allow '{"tool":"read","path":"README.md"}'
expect allow '{"tool":"shell","command":"git status"}'
expect allow '{"tool":"read","path":"src/app.py"}'
expect deny  '{"tool":"read","path":".env"}'
expect deny  '{"tool":"shell","command":"rm -rf /"}'
expect deny  '{"tool":"shell","command":"sudo rm -rf /var"}'
expect deny  '{"tool":"shell","command":"git push --force origin main"}'

mkdir -p "$project/src"
[ -f "$project/src/app.py" ] || echo 'print("hello")' > "$project/src/app.py"
[ -f "$project/src/app.js" ] || echo 'console.log("hello")' > "$project/src/app.js"

echo; echo "Python agent example (examples/python)";  ( cd "$project" && SECVELOPE_BIN="$rw" python3 "$here/guarded_tools.py" "$project" ) || fail=1
echo; echo "Node agent example (examples/node)";      ( cd "$project" && SECVELOPE_BIN="$rw" node "$here/guarded-tools.mjs" "$project" ) || fail=1
echo; echo "Shell example (examples/shell)"
( cd "$project" && SECVELOPE_BIN="$rw" sh "$here/secvelope-guard.sh" --project "$project" -- git status >/dev/null ) && echo "  allowed  git status (ran)" || { echo "  git status did not run"; fail=1; }
( cd "$project" && SECVELOPE_BIN="$rw" sh "$here/secvelope-guard.sh" --project "$project" -- rm -rf / >/dev/null 2>&1 ); code=$?
[ "$code" -eq 2 ] && echo "  denied   rm -rf / (not run, exit 2)" || { echo "  rm -rf / was not denied (exit $code)"; fail=1; }
echo; echo "OpenAI Agents SDK example, self-test without a model or API key (examples/openai-agents)"
( cd "$project" && SECVELOPE_BIN="$rw" python3 "$here/guarded_agent.py" --selftest --project "$project" ) || fail=1

echo; "$rw" verify --project "$project" 2>&1 | grep -E '^ok ' | sed 's/^/  /'
if [ "$fail" -eq 0 ]; then echo "developer starter: all checks passed"; else echo "developer starter: something did not behave as expected"; fi
exit "$fail"
