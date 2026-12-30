#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# GitHub Codespaces setup: installs the secvelope CLI from this checkout (no npm download of
# Secvelope, never the unrelated `secvelope` npm package), sets up a demo project for the developer
# profile, runs the short demo, and prints the three starter options.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
prefix="$HOME/.local"
started=$(date +%s)

export PATH="$prefix/bin:$PATH"

demo="$HOME/secvelope-demo"
mkdir -p "$demo/src"
[ -f "$demo/README.md" ] || printf '# Secvelope demo project\n' > "$demo/README.md"
[ -f "$demo/src/app.py" ] || printf 'print("hello from the demo project")\n' > "$demo/src/app.py"
sh "$repo/scripts/install.sh" --source "$repo" --prefix "$prefix" --profile developer --project "$demo"
grep -Fqs "$prefix/bin" "$HOME/.bashrc" || echo "export PATH=\"$prefix/bin:\$PATH\"" >> "$HOME/.bashrc"

# Rebuilding a Codespace must preserve local edits in existing starter packs.
for pack in developer team enterprise-security; do
  if [ -e "$demo/$pack" ] || [ -L "$demo/$pack" ]; then continue; fi
  cp -R "$repo/starters/$pack" "$demo/$pack"
done

elapsed=$(( $(date +%s) - started ))
cat <<MENU

Secvelope is ready in ${elapsed}s. Demo project: $demo (try: cd ~/secvelope-demo)

The starter packs are copied into the demo project ($demo/developer, $demo/team,
$demo/enterprise-security). Pick your starter (each folder has a README with a quick start under 1 minute):
  1) Developers and agent builders     sh $demo/developer/demo.sh $demo
  2) Engineering and platform teams    sh $demo/team/setup-team.sh $demo
  3) Enterprise security and compliance sh $demo/enterprise-security/setup-enterprise.sh $demo

Any agent whose tool calls you route through 'secvelope check' can use the same gate.
MENU
