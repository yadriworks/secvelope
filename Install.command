#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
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

prefix="$HOME/.local"
sh "$repo/scripts/install.sh" --source "$repo" --prefix "$prefix" --no-setup
"$prefix/bin/secvelope" workflow --help >/dev/null
printf 'Secvelope is installed. From the project you want to protect, run\n  "$HOME/.local/bin/secvelope" init\n'
