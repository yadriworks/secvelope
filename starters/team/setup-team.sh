#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Team starter setup: puts the shared policy where the team can review it, copies the manual-only
# CI workflow template and the container recipe into the repository, and collects the action log.
#
#   sh setup-team.sh [PROJECT]      (default PROJECT: the current folder)
#
# .secvelope/ is local state written by secvelope init, so the shared copy lives in
# .secvelope-team/policy.json and is committed with the repository. Secvelope does not load it by
# itself: each checkout runs its own gate (KNOWN-ISSUES.md, ENT-3).
set -eu
project="${1:-$PWD}"
here=$(cd "$(dirname "$0")" && pwd)
rw="${SECVELOPE_BIN:-secvelope}"
command -v "$rw" >/dev/null 2>&1 || { echo "setup-team: secvelope is not on PATH" >&2; exit 1; }
cd "$project"

if [ ! -d .secvelope ]; then
  "$rw" init --project . --template claude-code --mode enforce >/dev/null
  echo "ok  secvelope init (claude-code template, enforce)"
else
  echo "ok  .secvelope already present; policy kept"
fi

mkdir -p .secvelope-team
[ -f .secvelope-team/policy.json ] || cp "$here/policy.json" .secvelope-team/policy.json
cp "$here/collect-action-log.sh" .secvelope-team/collect-action-log.sh
echo "ok  shared policy for review: .secvelope-team/policy.json"

if [ -e .github/workflows/secvelope-policy.yml ]; then
  echo "ok  .github/workflows/secvelope-policy.yml already present; kept"
else
  mkdir -p .github/workflows
  cp "$here/.github/workflows/secvelope-policy.yml" .github/workflows/secvelope-policy.yml
  echo "ok  manual CI workflow: .github/workflows/secvelope-policy.yml (workflow_dispatch only)"
fi

if [ ! -e secvelope-container ]; then
  mkdir -p secvelope-container
  cp "$here/container/Dockerfile" "$here/container/job.yaml" secvelope-container/
  echo "ok  container recipe: secvelope-container/Dockerfile and job.yaml (from examples/kubernetes)"
fi

"$rw" policy check --project . >/dev/null && echo "ok  the active policy passes secvelope policy check"
sh .secvelope-team/collect-action-log.sh .
echo
echo "Adopt the shared policy in a checkout: copy .secvelope-team/policy.json over .secvelope/policy.json,"
echo "run secvelope policy check, then secvelope policy accept yourself in a terminal (a person's step)."
