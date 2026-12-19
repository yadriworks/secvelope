#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Ringwall one-line installer: installs the ringwall CLI from this repository (never from the
# unrelated `ringwall` package on npm) and sets up one of the three starter profiles.
#
#   curl -fsSL https://raw.githubusercontent.com/yadriworks/ringwall/main/scripts/install.sh | sh -s -- --profile developer
#
#   --profile developer|team|enterprise   which starter to set up (default: developer)
#   --project DIR                          project to set up (default: the current folder)
#   --source PATH                          local checkout, extracted source tarball, or .tar.gz (offline)
#   --prefix DIR                           install prefix (default: $HOME/.local)
#   --ref REF                              branch or tag to download (default: main)
#   --no-setup                             install the CLI only
#   --no-demo                              set up, but skip the short demo
#   --offline                              never contact the npm registry (same as npm_config_offline=true)
#
# Environment equivalents: RINGWALL_PROFILE, RINGWALL_PROJECT, RINGWALL_SOURCE, RINGWALL_PREFIX, RINGWALL_REF.
#
# Offline: --source may be a checkout folder, a .tar.gz with one top-level folder (GitHub tarball or
# git archive --prefix=ringwall/) or a flat .tar.gz (git archive without --prefix). If the source
# already contains node_modules/ with the packages the build needs, it is reused and npm ci is skipped.
set -eu

REPO_URL="https://github.com/yadriworks/ringwall"
profile="${RINGWALL_PROFILE:-developer}"
project="${RINGWALL_PROJECT:-$PWD}"
source_path="${RINGWALL_SOURCE:-}"
prefix="${RINGWALL_PREFIX:-$HOME/.local}"
ref="${RINGWALL_REF:-main}"
setup=1
demo=1
offline=0
case "${npm_config_offline:-}" in true|1|yes) offline=1 ;; esac

usage() { sed -n '4,17p' "$0" 2>/dev/null || echo "usage: install.sh [--profile developer|team|enterprise] [--project DIR] [--source PATH] [--prefix DIR] [--ref REF] [--no-setup] [--no-demo]"; }
die() { echo "ringwall install: $*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile) [ "$#" -ge 2 ] || die "--profile needs a value"; profile="$2"; shift 2 ;;
    --profile=*) profile="${1#--profile=}"; shift ;;
    --project) [ "$#" -ge 2 ] || die "--project needs a value"; project="$2"; shift 2 ;;
    --project=*) project="${1#--project=}"; shift ;;
    --source) [ "$#" -ge 2 ] || die "--source needs a value"; source_path="$2"; shift 2 ;;
    --source=*) source_path="${1#--source=}"; shift ;;
    --prefix) [ "$#" -ge 2 ] || die "--prefix needs a value"; prefix="$2"; shift 2 ;;
    --prefix=*) prefix="${1#--prefix=}"; shift ;;
    --ref) [ "$#" -ge 2 ] || die "--ref needs a value"; ref="$2"; shift 2 ;;
    --ref=*) ref="${1#--ref=}"; shift ;;
    --no-setup) setup=0; shift ;;
    --no-demo) demo=0; shift ;;
    --offline|--npm-offline) offline=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

case "$profile" in
  developer|dev) profile=developer; template=claude-code; starter=developer ;;
  team|platform) profile=team; template=claude-code; starter=team ;;
  enterprise|enterprise-security|security) profile=enterprise; template=owasp-baseline; starter=enterprise-security ;;
  *) die "unknown profile: $profile (use developer, team or enterprise)" ;;
esac

started=$(date +%s)

command -v node >/dev/null 2>&1 || die "Node.js 20 or newer is required: https://nodejs.org"
command -v npm >/dev/null 2>&1 || die "npm is required (it comes with Node.js)"
command -v git >/dev/null 2>&1 || die "git is required"
command -v tar >/dev/null 2>&1 || die "tar is required"
node_major=$(node -p 'process.versions.node.split(".")[0]')
[ "$node_major" -ge 20 ] || die "Node.js 20 or newer is required (found $(node --version))"

work=$(mktemp -d "${TMPDIR:-/tmp}/ringwall-install.XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT HUP INT TERM

# 1. Get the source: a local path (offline), or the GitHub source tarball.
if [ -n "$source_path" ]; then
  if [ -d "$source_path" ]; then
    src=$(cd "$source_path" && pwd)
  elif [ -f "$source_path" ]; then
    mkdir -p "$work/src"
    tar --no-same-owner -xzf "$source_path" -C "$work/src" || die "could not extract $source_path"
    # A flat tarball has the checkout at the extracted root; a prefixed one has it in one folder.
    if [ -f "$work/src/package.json" ] && [ -d "$work/src/packages/cli" ]; then
      src="$work/src"
    else
      src=""
      for d in "$work/src"/*/; do
        d=${d%/}
        if [ -f "$d/package.json" ] && [ -d "$d/packages/cli" ]; then src="$d"; break; fi
      done
      [ -n "$src" ] || src=$(find "$work/src" -mindepth 1 -maxdepth 1 -type d | head -n 1)
    fi
  else
    die "--source $source_path does not exist"
  fi
else
  command -v curl >/dev/null 2>&1 || die "curl is required to download the source (or pass --source PATH)"
  echo "Downloading Ringwall ($ref) from $REPO_URL ..."
  curl -fsSL "$REPO_URL/archive/$ref.tar.gz" -o "$work/src.tar.gz" || die "download failed"
  mkdir -p "$work/src"
  tar --no-same-owner -xzf "$work/src.tar.gz" -C "$work/src"
  src=$(find "$work/src" -mindepth 1 -maxdepth 1 -type d | head -n 1)
fi
[ -n "${src:-}" ] && [ -f "$src/scripts/pack-cli.js" ] && [ -f "$src/packages/cli/bin/ringwall.cjs" ] || die "the source is not a Ringwall checkout"

# 2. Build the CLI tarball. scripts/pack-cli.js reads tracked files from git, and a GitHub source
#    tarball has no .git, so pack from a throwaway local snapshot commit (never pushed anywhere).
build="$work/build"
mkdir -p "$build"
# Reuse vendored dependencies (node_modules/ shipped with an offline source) when they are complete.
vendored=0
if [ -d "$src/node_modules" ]; then
  vendored=1
  for pkg in acorn ajv; do
    [ -f "$src/node_modules/$pkg/package.json" ] || vendored=0
  done
fi
if [ "$vendored" -eq 1 ]; then
  ( cd "$src" && tar -cf - --exclude=./.git --exclude=./dist . ) | ( cd "$build" && tar --no-same-owner -xf - )
  echo "Using the vendored node_modules from the source (npm ci skipped)."
else
  ( cd "$src" && tar -cf - --exclude=./node_modules --exclude=./.git --exclude=./dist . ) | ( cd "$build" && tar --no-same-owner -xf - )
fi
npm_flags=""
[ "$offline" -eq 0 ] || npm_flags="--offline"
npm_log="$work/npm.log"
(
  cd "$build"
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  git init -q
  git add -A
  git -c user.name=YadriWorks -c user.email=support@yadriworks.ai -c commit.gpgsign=false commit -q --no-verify -m "ringwall install snapshot"
  if [ "$vendored" -ne 1 ]; then
    # shellcheck disable=SC2086
    if ! npm ci --ignore-scripts --no-audit --no-fund $npm_flags >"$npm_log" 2>&1; then
      # shellcheck disable=SC2086
      npm install --ignore-scripts --no-audit --no-fund $npm_flags >>"$npm_log" 2>&1 || exit 3
    fi
  fi
  mkdir -p dist
  node scripts/pack-cli.js ./dist >"$work/pack.log" 2>&1 || exit 4
) || {
  rc=$?
  if [ "$rc" -eq 3 ]; then
    echo "ringwall install: installing the build dependencies with npm failed:" >&2
    tail -n 25 "$npm_log" >&2
    if [ "$offline" -eq 1 ]; then
      echo "ringwall install: offline mode is on. Vendor node_modules/ into the source (see starters/enterprise-security/offline-setup.md) or provide the npm cache." >&2
    else
      echo "ringwall install: if this machine has no internet access, vendor node_modules/ into the source (see starters/enterprise-security/offline-setup.md)." >&2
    fi
  else
    echo "ringwall install: building the CLI tarball failed:" >&2
    tail -n 25 "$work/pack.log" >&2 2>/dev/null || true
  fi
  exit 1
}
tarball=$(ls "$build"/dist/yadriworks-ringwall-cli-*.tgz 2>/dev/null | head -n 1)
[ -n "$tarball" ] || die "building the CLI tarball failed"

# 3. Install into the prefix (no sudo, no registry download of Ringwall itself).
mkdir -p "$prefix"
npm install --global --prefix "$prefix" --offline --ignore-scripts --no-audit --no-fund "$tarball" >"$npm_log" 2>&1 || {
  echo "ringwall install: npm install into $prefix failed:" >&2; tail -n 25 "$npm_log" >&2; exit 1; }
bin="$prefix/bin/ringwall"
[ -x "$bin" ] || die "ringwall was not installed into $prefix/bin"

# Keep the starter packs next to the install, for later use.
share="$prefix/share/ringwall"
if [ -d "$build/starters" ]; then
  rm -rf "$share/starters"
  mkdir -p "$share"
  cp -R "$build/starters" "$share/starters"
fi

version=$("$bin" --version)
echo "Installed $version into $prefix/bin"
case ":$PATH:" in
  *":$prefix/bin:"*) ;;
  *) echo "Note: $prefix/bin is not on your PATH. Add it:  export PATH=\"$prefix/bin:\$PATH\"" ;;
esac

[ "$setup" -eq 1 ] || exit 0

# 4. Set up the project with the profile's template, in enforce mode, keeping any existing policy.
[ -d "$project" ] || die "--project $project is not a folder"
project=$(cd "$project" && pwd)
if [ ! -d "$project/.git" ] && ! git -C "$project" rev-parse --show-toplevel >/dev/null 2>&1; then
  git -C "$project" init -q
fi
if [ -d "$project/.ringwall" ]; then
  echo "Project $project already has .ringwall; keeping its policy and mode."
else
  "$bin" init --project "$project" --template "$template" --mode enforce
fi

# Copy the starter pack into the project (never over an existing copy).
if [ -d "$share/starters/$starter" ] && [ ! -e "$project/.ringwall-starter" ]; then
  cp -R "$share/starters/$starter" "$project/.ringwall-starter"
  echo "Starter pack: $project/.ringwall-starter (see its README.md)"
fi

# 5. Short demo: one ordinary call allowed, one secret-file read denied, receipts verified.
if [ "$demo" -eq 1 ]; then
  echo
  echo "Demo ($profile profile):"
  for call in '{"tool":"read","path":"README.md"}' '{"tool":"shell","command":"git status"}' '{"tool":"read","path":".env"}' '{"tool":"shell","command":"rm -rf /"}'; do
    out=$(printf '%s' "$call" | "$bin" check --project "$project" --agent install-demo --json 2>/dev/null || true)
    decision=$(printf '%s' "$out" | node -p 'try { const d = JSON.parse(require("fs").readFileSync(0, "utf8")); d.decision + (d.code ? " (" + d.code + ")" : "") } catch { "no answer" }')
    printf '  %-52s %s\n' "$call" "$decision"
  done
  "$bin" verify --project "$project" > "$work/verify.txt" 2>&1 || true
  grep -E '^ok ' "$work/verify.txt" | sed 's/^/  /' || true
fi

elapsed=$(( $(date +%s) - started ))
echo
echo "Ringwall is set up for the $profile profile in ${elapsed}s."
case "$profile" in
  developer) echo "Next: start Claude Code in this project, or route your own agent's tool calls through 'ringwall check' (docs/any-agent.md)." ;;
  team) echo "Next: see .ringwall-starter/README.md for the shared policy, the manual CI workflow and the action-log collector." ;;
  enterprise) echo "Next: see .ringwall-starter/README.md for offline setup and the one-command receipt verification and export." ;;
esac
