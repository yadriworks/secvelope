#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Wrap one shell command with `ringwall check`: the command runs only when the gate allows it.
#
#   ringwall-guard.sh [--project DIR] -- COMMAND [ARGS...]
#
# On a deny the gate's sentence is on stderr and the exit code is ringwall check's (2). The command
# is checked as the gate sees shell text: each argument is single-quoted when it needs quoting.
# RINGWALL_BIN names the ringwall executable when it is not on PATH.
set -eu
ringwall="${RINGWALL_BIN:-ringwall}"
project="${RINGWALL_PROJECT:-$PWD}"
usage() { echo "usage: ringwall-guard.sh [--project DIR] -- COMMAND [ARGS...]" >&2; exit 64; }
if [ "${1:-}" = "--project" ]; then [ "$#" -ge 2 ] || usage; project="$2"; shift 2; fi
[ "${1:-}" = "--" ] || usage
shift
[ "$#" -gt 0 ] || usage

tab=$(printf '\t')
newline='
'
text=""
for arg in "$@"; do
  case "$arg" in
    *"$tab"*|*"$newline"*) echo "ringwall-guard: arguments with tabs or newlines cannot be checked; not run." >&2; exit 2 ;;
    ""|*[!A-Za-z0-9_./=:,@%+-]*) quoted="'$(printf '%s' "$arg" | sed "s/'/'\\\\''/g")'" ;;
    *) quoted="$arg" ;;
  esac
  text="${text:+$text }$quoted"
done
json_text=$(printf '%s' "$text" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')

printf '{"tool":"shell","command":"%s"}' "$json_text" | "$ringwall" check --project "$project" --agent "${RINGWALL_AGENT:-shell}"
cd "$project"
exec "$@"
