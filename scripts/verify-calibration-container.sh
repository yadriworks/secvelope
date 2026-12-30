#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
#
# Reproduces Secvelope's calibration numbers (EVASION + CORPUS-4) deterministically.
#
# Usage:
#   sh scripts/verify-calibration-container.sh              # runs inside Docker if available, else local
#   sh scripts/verify-calibration-container.sh --docker     # require Docker build + run (Dockerfile.verify)
#   sh scripts/verify-calibration-container.sh --local      # run directly with local Node.js (no Docker)

set -eu

MODE="auto"
IMAGE_TAG="secvelope-verify"

for arg in "$@"; do
  case "$arg" in
    --in-container|--local)
      MODE="local"
      ;;
    --docker)
      MODE="docker"
      ;;
    --help|-h)
      cat <<'EOF'
Usage: sh scripts/verify-calibration-container.sh [--docker | --local]

Reproduces Secvelope's EVASION (55 probes x 2 templates = 110/110) and CORPUS-4
real-session calibration metrics (panel, builder-core, everyday, should-deny).

Options:
  --docker   Build Dockerfile.verify and execute verification inside the container.
  --local    Execute verification directly using the local Node.js runtime.
  --help     Show this help text.
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

if [ "$MODE" = "auto" ]; then
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    MODE="docker"
  else
    MODE="local"
  fi
fi

if [ "$MODE" = "docker" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "Error: docker is not installed. Re-run with --local to verify using Node.js directly." >&2
    exit 1
  fi
  echo "=== Building $IMAGE_TAG from Dockerfile.verify ==="
  docker build -f Dockerfile.verify -t "$IMAGE_TAG" .
  echo "=== Running containerized calibration verification ==="
  exec docker run --rm "$IMAGE_TAG"
fi

COMMIT_SHA="unknown"
if command -v git >/dev/null 2>&1 && git rev-parse --short HEAD >/dev/null 2>&1; then
  COMMIT_SHA=$(git rev-parse --short HEAD)
fi

echo "================================================================"
echo "Secvelope Calibration Verification Report"
echo "================================================================"
echo "Runtime : Node.js $(node -v)"
echo "Commit  : $COMMIT_SHA"
echo "Date    : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "----------------------------------------------------------------"

echo ""
echo "[1/2] Running EVASION suite (55 probes x 2 templates = 110/110)..."
node --test test/calibration/evasion.test.js

echo ""
echo "[2/2] Running CORPUS-4 calibration check (panel, builder-core, everyday, should-deny)..."
node scripts/check-calibration.js

echo ""
echo "================================================================"
echo "RESULT: ALL CALIBRATION CHECKS PASSED"
echo "================================================================"
