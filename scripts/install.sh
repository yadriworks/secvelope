#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Secvelope one-line installer: installs the secvelope CLI from this repository
# and sets up one of the three starter profiles.
#
#   curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/v0.6.1+secvelope/scripts/install.sh | sh -s -- --ref v0.6.1+secvelope --profile developer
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
# Environment equivalents: SECVELOPE_PROFILE, SECVELOPE_PROJECT, SECVELOPE_SOURCE, SECVELOPE_PREFIX, SECVELOPE_REF.
#
# Offline: --source may be a checkout folder, a .tar.gz with one top-level folder (GitHub tarball or
# git archive --prefix=secvelope/) or a flat .tar.gz (git archive without --prefix). If the source
# already contains node_modules/ with the packages the build needs, it is reused and npm ci is skipped.
set -eu

REPO_URL="https://github.com/yadriworks/secvelope"
profile="${SECVELOPE_PROFILE:-developer}"
project="${SECVELOPE_PROJECT:-$PWD}"
source_path="${SECVELOPE_SOURCE:-}"
prefix="${SECVELOPE_PREFIX:-$HOME/.local}"
ref="${SECVELOPE_REF:-main}"
setup=1
demo=1
offline=0
case "${npm_config_offline:-}" in true|1|yes) offline=1 ;; esac

usage() { sed -n '4,17p' "$0" 2>/dev/null || echo "usage: install.sh [--profile developer|team|enterprise] [--project DIR] [--source PATH] [--prefix DIR] [--ref REF] [--no-setup] [--no-demo]"; }
die() { echo "secvelope install: $*" >&2; exit 1; }

# The real path of a folder, or of a file through any symbolic links (macOS and Linux).
canonical() {
  target=$1; hops=0
  while [ -L "$target" ] && [ "$hops" -lt 40 ]; do
    link=$(readlink "$target") || return 1
    case "$link" in /*) target=$link ;; *) target=$(dirname "$target")/$link ;; esac
    hops=$((hops + 1))
  done
  if [ -d "$target" ]; then (cd "$target" 2>/dev/null && pwd -P)
  else
    dir=$(cd "$(dirname "$target")" 2>/dev/null && pwd -P) || return 1
    case "$dir" in */) ;; *) dir="$dir/" ;; esac
    printf '%s%s\n' "$dir" "$(basename "$target")"
  fi
}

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
  developer|dev) profile=developer; template=; starter=developer ;;
  team|platform) profile=team; template=; starter=team ;;
  enterprise|enterprise-security|security) profile=enterprise; template=owasp-baseline; starter=enterprise-security ;;
  *) die "unknown profile: $profile (use developer, team or enterprise)" ;;
esac

started=$(date +%s)

supported() {
  "$1" -e 'const [major,minor]=process.versions.node.split(".").map(Number);process.exit(major>22||major===22&&minor>=14?0:1)' >/dev/null 2>&1
}
original_path=$PATH
runtime=
if ! supported node; then
  for dir in /opt/homebrew/opt/node@24/bin /opt/homebrew/opt/node@22/bin /usr/local/opt/node@24/bin /usr/local/opt/node@22/bin; do
    if [ -x "$dir/npm" ] && supported "$dir/node"; then
      runtime="$dir/node"
      export PATH="$dir:$PATH"
      printf 'Secvelope will use %s. Your default Node version stays unchanged.\n' "$runtime"
      break
    fi
  done
fi
command -v node >/dev/null 2>&1 || die "Node.js 22.14.0 or newer is required (Node 20 is EOL): https://nodejs.org"
command -v npm >/dev/null 2>&1 || die "npm is required (it comes with Node.js)"
command -v git >/dev/null 2>&1 || die "git is required"
command -v tar >/dev/null 2>&1 || die "tar is required"
node_major=$(node -p 'process.versions.node.split(".")[0]')
node_minor=$(node -p 'process.versions.node.split(".")[1]')
[ "$node_major" -gt 22 ] || { [ "$node_major" -eq 22 ] && [ "$node_minor" -ge 14 ]; } || die "Node.js 22.14.0 or newer is required (Node 20 is EOL; found $(node --version))"

work=$(mktemp -d "${TMPDIR:-/tmp}/secvelope-install.XXXXXX")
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
  echo "Downloading Secvelope ($ref) from $REPO_URL ..."
  curl -fsSL "$REPO_URL/archive/$ref.tar.gz" -o "$work/src.tar.gz" || die "download failed"
  mkdir -p "$work/src"
  tar --no-same-owner -xzf "$work/src.tar.gz" -C "$work/src"
  src=$(find "$work/src" -mindepth 1 -maxdepth 1 -type d | head -n 1)
fi
[ -n "${src:-}" ] && [ -f "$src/scripts/pack-cli.js" ] && [ -f "$src/packages/cli/bin/secvelope.cjs" ] || die "the source is not a Secvelope checkout"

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
  git -c user.name=YadriWorks -c user.email=support@yadriworks.ai -c commit.gpgsign=false commit -q --no-verify -m "secvelope install snapshot"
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
    echo "secvelope install: installing the build dependencies with npm failed:" >&2
    tail -n 25 "$npm_log" >&2
    if [ "$offline" -eq 1 ]; then
      echo "secvelope install: offline mode is on. Vendor node_modules/ into the source (see starters/enterprise-security/offline-setup.md) or provide the npm cache." >&2
    else
      echo "secvelope install: if this machine has no internet access, vendor node_modules/ into the source (see starters/enterprise-security/offline-setup.md)." >&2
    fi
  else
    echo "secvelope install: building the CLI tarball failed:" >&2
    tail -n 25 "$work/pack.log" >&2 2>/dev/null || true
  fi
  exit 1
}
tarball=$(ls "$build"/dist/yadriworks-secvelope-cli-*.tgz 2>/dev/null | head -n 1)
[ -n "$tarball" ] || die "building the CLI tarball failed"

# 3. Install into the prefix (no sudo, no registry download of Secvelope itself).
mkdir -p "$prefix"
npm install --global --prefix "$prefix" --offline --ignore-scripts --no-audit --no-fund "$tarball" >"$npm_log" 2>&1 || {
  echo "secvelope install: npm install into $prefix failed:" >&2; tail -n 25 "$npm_log" >&2; exit 1; }
bin="$prefix/bin/secvelope"
[ -x "$bin" ] || die "secvelope was not installed into $prefix/bin"

if [ -n "$runtime" ]; then
  # npm links to a script with an env node shebang. Keep the Homebrew opt
  # path for future shells without editing shell profiles or the packed CLI.
  node - "$prefix" "$runtime" <<'JS'
const fs = require('node:fs');
const path = require('node:path');
const [, , prefix, runtime] = process.argv;
const bin = path.join(prefix, 'bin/secvelope');
const cli = path.join(prefix, 'lib/node_modules/@yadriworks/secvelope-cli/bin/secvelope.cjs');
if (!fs.lstatSync(bin).isSymbolicLink() || fs.realpathSync(bin) !== fs.realpathSync(cli)) {
  throw new Error('Unexpected Secvelope executable. Check the npm installation prefix.');
}
const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
const wrapper = path.join(path.dirname(cli), 'secvelope-local');
const script = '#!/bin/sh\nexec ' + quote(runtime) + ' ' + quote(cli) + ' "$@"\n';
const tmp = fs.mkdtempSync(path.join(path.dirname(cli), '.launcher-'));
try {
  fs.writeFileSync(path.join(tmp, 'run'), script, { mode: 0o755, flag: 'wx' });
  fs.renameSync(path.join(tmp, 'run'), wrapper);
  fs.symlinkSync(path.relative(path.dirname(bin), wrapper), path.join(tmp, 'link'));
  fs.renameSync(path.join(tmp, 'link'), bin);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
JS
fi
PATH="$original_path" "$bin" --version >/dev/null || die "Secvelope failed to start with the original PATH"

# Keep the starter packs next to the install, for later use.
share="$prefix/share/secvelope"
if [ -d "$build/starters" ] && [ ! -e "$share/starters" ] && [ ! -L "$share/starters" ]; then
  mkdir -p "$share"
  cp -R "$build/starters" "$share/starters"
fi

version=$("$bin" --version)
echo "Installed $version into $prefix/bin"
case ":$PATH:" in
  *":$prefix/bin:"*) ;;
  *) echo "Note: $prefix/bin is not on your PATH. Add it:  export PATH=\"$prefix/bin:\$PATH\"" ;;
esac
# Another secvelope earlier on PATH (for example an older global install) would answer instead of this one.
found=$(command -v secvelope 2>/dev/null || true)
if [ -n "$found" ]; then
  found_real=$(canonical "$found" || true)
  bin_real=$(canonical "$bin" || true)
  if [ -n "$found_real" ] && [ "$found_real" != "$bin_real" ]; then
    echo "Warning: 'secvelope' on your PATH runs $found ($("$found" --version 2>/dev/null || echo "version unknown")), not the $version just installed at $bin."
    echo "         Until that is fixed, '$bin' is the one this installer set up. Put $prefix/bin first on your PATH, or remove $found."
  fi
fi

[ "$setup" -eq 1 ] || exit 0

# Keep the CLI's agent detection for developer and team projects. Only
# enterprise pins its own baseline. Existing projects keep policy and mode.
initialize_project() {
  init_dir=$1
  set -- init --project "$init_dir" --mode enforce
  if [ -n "$template" ]; then
    set -- "$@" --template "$template"
  elif [ ! -d "$init_dir/.codex" ] || [ -L "$init_dir/.codex" ]; then
    # Keep a scoped coding policy even if the client is installed later.
    set -- "$@" --template claude-default
  fi
  "$bin" "$@"
}
[ -d "$project" ] || die "--project $project is not a folder"
project=$(cd "$project" && pwd -P)
home_real=$(canonical "$HOME" 2>/dev/null || printf '%s' "$HOME")

# Run the four demo calls and the receipt check against one project. Sets demo_state=1 when a call
# was refused because the project's Secvelope state could not be read (SECVELOPE_STATE_*), so the
# installer never reports success over a broken setup.
run_demo() {
  demo_dir=$1; demo_label=$2; demo_state=0; demo_code=""
  [ "$demo" -eq 1 ] || return 0
  echo
  echo "$demo_label"
  for call in '{"tool":"read","path":"README.md"}' '{"tool":"shell","command":"git status"}' '{"tool":"read","path":".env"}' '{"tool":"shell","command":"rm -rf /"}'; do
    out=$(printf '%s' "$call" | "$bin" check --project "$demo_dir" --agent install-demo --json 2>/dev/null || true)
    decision=$(printf '%s' "$out" | node -p 'try { const d = JSON.parse(require("fs").readFileSync(0, "utf8")); d.decision + (d.code ? " (" + d.code + ")" : "") } catch { "no answer" }')
    code=$(printf '%s' "$out" | node -p 'try { String(JSON.parse(require("fs").readFileSync(0, "utf8")).code || "") } catch { "" }')
    case "$code" in SECVELOPE_STATE_*) demo_state=1; demo_code=$code ;; esac
    printf '  %-52s %s\n' "$call" "$decision"
  done
  "$bin" verify --project "$demo_dir" > "$work/verify.txt" 2>&1 || true
  grep -E '^ok ' "$work/verify.txt" | sed 's/^/  /' || true
  if grep -q 'SECVELOPE_STATE_' "$work/verify.txt"; then
    demo_state=1
    [ -n "$demo_code" ] || demo_code=$(grep -o 'SECVELOPE_STATE_[A-Z_]*' "$work/verify.txt" | head -n 1)
  fi
}

# Your home folder and / are never a project: ~/.secvelope holds Secvelope's own user-level runtime
# files (native/, kernel-vm-owner.json, kernel-tests/), so a project .secvelope there would collide
# with them. Install the CLI only, change nothing in the home folder, and show the demo in a
# throwaway sample project.
if [ "$project" = "$home_real" ] || [ "$project" = / ]; then
  if [ "$project" = / ]; then where="/ is the top of the disk"; else where="$project is your home directory"; fi
  echo
  echo "Note: $where, not a project folder, so no project was set up here."
  echo "      Nothing was created or changed in $project (no .git, no project .secvelope, no .secvelope-starter)."
  if [ "$project" = "$home_real" ]; then
    echo "      Secvelope keeps its own user-level runtime files in ~/.secvelope; leave that folder as it is."
  fi
  sample="$work/demo-project"
  mkdir -p "$sample"
  git -C "$sample" init -q
  printf '# Sample project\n' > "$sample/README.md"
  if ! initialize_project "$sample" > "$work/sample-init.txt" 2>&1; then
    echo "secvelope install: the CLI is installed, but the sample project for the demo could not be set up:" >&2
    cat "$work/sample-init.txt" >&2
    exit 1
  fi
  run_demo "$sample" "Demo ($profile profile, sample project):"
  if [ "$demo_state" -eq 1 ]; then
    echo
    echo "secvelope install: the CLI is installed, but the demo in the sample project failed with $demo_code." >&2
    "$bin" status --project "$sample" > /dev/null 2>"$work/sample-status.txt" || true
    cat "$work/sample-status.txt" >&2
    exit 1
  fi
  elapsed=$(( $(date +%s) - started ))
  echo
  echo "$version is installed in ${elapsed}s. The $profile profile is ready to use in a project."
  echo "Next: cd into a project folder and run:  secvelope init${template:+ --template $template} --mode enforce"
  echo "      Starter packs are in $share/starters."
  exit 0
fi

if [ ! -d "$project/.git" ] && ! git -C "$project" rev-parse --show-toplevel >/dev/null 2>&1; then
  git -C "$project" init -q
fi
if [ -d "$project/.secvelope" ]; then
  echo "Project $project already has .secvelope; keeping its policy and mode."
else
  initialize_project "$project"
fi

# Copy the starter pack into the project (never over an existing copy).
if [ -d "$share/starters/$starter" ] && [ ! -e "$project/.secvelope-starter" ]; then
  cp -R "$share/starters/$starter" "$project/.secvelope-starter"
  echo "Starter pack: $project/.secvelope-starter (see its README.md)"
fi

# 5. Short demo: one ordinary call allowed, one secret-file read denied, receipts verified.
run_demo "$project" "Demo ($profile profile):"
if [ "$demo_state" -eq 1 ]; then
  echo
  echo "secvelope install: Secvelope is installed, but the project $project is not working: its checks failed with $demo_code." >&2
  "$bin" status --project "$project" > /dev/null 2>"$work/status.txt" || true
  if [ -s "$work/status.txt" ]; then sed 's/^/  /' "$work/status.txt" >&2; fi
  if [ -d "$project/.secvelope" ]; then ls -A "$project/.secvelope" 2>/dev/null | sed 's/^/  in .secvelope: /' >&2; fi
  printf '  Fix the problem above, then run:  secvelope status --project "%s"\n' "$project" >&2
  exit 1
fi

elapsed=$(( $(date +%s) - started ))
echo
echo "Secvelope is set up for the $profile profile in ${elapsed}s."
case "$profile" in
  developer) echo "Next: for Codex, run secvelope hook codex and review /hooks. For Claude Code, check secvelope status. Route other agents through 'secvelope check' (docs/any-agent.md)." ;;
  team) echo "Next: see .secvelope-starter/README.md for the shared policy, the manual CI workflow and the action-log collector." ;;
  enterprise) echo "Next: see .secvelope-starter/README.md for offline setup and the one-command receipt verification and export." ;;
esac
