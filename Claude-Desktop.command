#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
set -euo pipefail
umask 077
unset NODE_OPTIONS NODE_PATH
cd -P -- "$(dirname -- "$0")"
export PATH="/opt/homebrew/opt/node@22/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

if [[ ! -f packages/cli/lib/mac-desktop.cjs ]]; then
  echo 'Keep the launcher in the extracted Secvelope folder.' >&2
  exit 1
fi
if ! command -v node >/dev/null || ! node -e '
  const [major, minor] = process.versions.node.split(".").map(Number);
  process.exit(process.platform === "darwin" && process.arch === "arm64" &&
    (major > 22 || (major === 22 && minor >= 14)) ? 0 : 1)'; then
  echo 'Use native Node.js 22.14 or later on an Apple silicon Mac.' >&2
  exit 1
fi

desktop() {
  node -e '
    const desktop = require("./packages/cli/lib/mac-desktop.cjs");
    desktop.launch(process.argv.slice(1)).catch(err => {
      console.error(err.message);
      process.exitCode = 1;
    });' -- "$@"
}

# The standalone path and the full CLI share one launcher and policy.
if (( $# )); then
  if [[ "$1" == "--help" ]]; then
    echo 'Claude-Desktop.command [--check | --restore-url | --install FILE.ipsw | --test-reads | --online] [--pick-files] [--vm DIR]'
    exit 0
  fi
  desktop "$@"
  exit
fi

printf '%s\n' 'Secvelope • Claude Desktop preview for Apple silicon' \
  'Use synthetic files until you verify isolation. Keep the regular Claude app separate.' \
  'Personal use only. Review LICENSE, docs/claude-desktop.md and policies/desktop/README.md.'
printf 'VM folder [~/Library/Application Support/Secvelope/Desktop.vm] (enter an absolute path or press Return)\n> '
IFS= read -r vm || exit 1
vm=${vm:-"$HOME/Library/Application Support/Secvelope/Desktop.vm"}
[[ "$vm" == /* ]] || { echo 'Use an absolute path.' >&2; exit 1; }

printf '%s\n' '1  Show the compatible Apple restore URL (download the IPSW manually)' \
  '2  Install macOS from a local IPSW into a new VM folder' \
  '3  Check the signed app, read-only sample image and VM files' \
  '4  Start offline with sample files and verify reads' \
  '5  Start offline without shared files' \
  '6  Start offline and choose files for a disposable session' \
  '7  Start with filtered HTTPS and no shared files' \
  '8  Start with filtered HTTPS and choose files for a disposable session' \
  'Q  Quit'
printf 'Choose an option > '
IFS= read -r action || exit 1
case "$action" in
  1) desktop --restore-url ;;
  2) printf 'Absolute path to the downloaded Apple .ipsw file > '
     IFS= read -r image || exit 1
     [[ "$image" == /* ]] || { echo 'Use an absolute path.' >&2; exit 1; }
     desktop --install "$image" --vm "$vm" ;;
  3) desktop --check --vm "$vm" ;;
  4) desktop --test-reads --vm "$vm" ;;
  5) desktop --vm "$vm" ;;
  6) desktop --pick-files --vm "$vm" ;;
  7|8) echo 'Approved services can receive guest data and telemetry. Login and chat are unverified.'
       if [[ "$action" == 7 ]]; then desktop --online --vm "$vm"
       else desktop --online --pick-files --vm "$vm"; fi ;;
  Q|q) exit 0 ;;
  *) echo 'No action selected.' >&2; exit 1 ;;
esac
