#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Team starter setup: puts the shared policy where the team can review it, copies the manual-only
# CI workflow template and the container recipe into the repository, and collects the action log.
#
#   sh setup-team.sh [PROJECT]      (default PROJECT: the current folder)
#
# .ringwall/ is local state written by ringwall init, so the shared copy lives in
# .ringwall-team/policy.json and is committed with the repository. Ringwall does not load it by
# itself: each checkout runs its own gate (KNOWN-ISSUES.md, ENT-3).
set -eu
project="${1:-$PWD}"
here=$(cd "$(dirname "$0")" && pwd)
rw="${RINGWALL_BIN:-ringwall}"
command -v "$rw" >/dev/null 2>&1 || { echo "setup-team: ringwall is not on PATH" >&2; exit 1; }
cd "$project"

if [ ! -d .ringwall ]; then
  "$rw" init --project . --template claude-code --mode enforce >/dev/null
  echo "ok  ringwall init (claude-code template, enforce)"
else
  echo "ok  .ringwall already present; policy kept"
fi

mkdir -p .ringwall-team
[ -f .ringwall-team/policy.json ] || cp "$here/policy.json" .ringwall-team/policy.json
cp "$here/collect-action-log.sh" .ringwall-team/collect-action-log.sh
echo "ok  shared policy for review: .ringwall-team/policy.json"

if [ -e .github/workflows/ringwall-policy.yml ]; then
  echo "ok  .github/workflows/ringwall-policy.yml already present; kept"
else
  mkdir -p .github/workflows
  cp "$here/.github/workflows/ringwall-policy.yml" .github/workflows/ringwall-policy.yml
  echo "ok  manual CI workflow: .github/workflows/ringwall-policy.yml (workflow_dispatch only)"
fi

if [ ! -e ringwall-container ]; then
  mkdir -p ringwall-container
  cp "$here/container/Dockerfile" "$here/container/job.yaml" ringwall-container/
  echo "ok  container recipe: ringwall-container/Dockerfile and job.yaml (from examples/kubernetes)"
fi

"$rw" policy check --project . >/dev/null && echo "ok  the active policy passes ringwall policy check"
sh .ringwall-team/collect-action-log.sh .
echo
echo "Adopt the shared policy in a checkout: copy .ringwall-team/policy.json over .ringwall/policy.json,"
echo "run ringwall policy check, then ringwall policy accept yourself in a terminal (a person's step)."
