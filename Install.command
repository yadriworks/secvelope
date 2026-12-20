#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Install the CLI for this user. Leave project selection and hook setup to them.
set -eu
repo=$(CDPATH='' cd "$(dirname "$0")" && pwd -P)
pause_at_exit() {
  if [ -t 0 ] && [ -t 1 ]; then
    printf '\nPress Return to close. '
    read -r answer || true
  fi
}
trap pause_at_exit EXIT

supported() {
  "$1" -e 'const [major,minor]=process.versions.node.split(".").map(Number);process.exit(major>22||major===22&&minor>=14?0:1)' >/dev/null 2>&1
}
if ! supported node; then
  for dir in /opt/homebrew/opt/node@24/bin /opt/homebrew/opt/node@22/bin /usr/local/opt/node@24/bin /usr/local/opt/node@22/bin; do
    if [ -x "$dir/npm" ] && supported "$dir/node"; then
      export PATH="$dir:$PATH"
      printf 'Using %s for this installation. To use it in another terminal run\n  export PATH="%s:$HOME/.local/bin:$PATH"\n' "$dir" "$dir"
      break
    fi
  done
fi
if ! supported node; then
  echo 'Install Node.js 24 from https://nodejs.org/en/download and reopen Install.command.' >&2
  exit 1
fi
prefix="$HOME/.local"
sh "$repo/scripts/install.sh" --source "$repo" --prefix "$prefix" --no-setup
"$prefix/bin/ringwall" workflow --help >/dev/null
printf 'Ringwall is installed. From the project you want to protect, run\n  "$HOME/.local/bin/ringwall" init\n'
