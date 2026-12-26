# Offline and air-gapped setup

The tool-call gate (`secvelope check`, the Claude Code hook, `secvelope verify`) runs locally and
needs no network and no account once the CLI is installed. This guide gets it onto a machine
without internet access.

## 1. On a connected machine: prepare the bundle

```sh
git clone https://github.com/yadriworks/secvelope.git
cd secvelope
git archive --format=tar.gz --prefix=secvelope/ -o ../secvelope-src.tar.gz HEAD
cp scripts/install.sh ../secvelope-install.sh
```

`--source` also accepts a flat archive (`git archive` without `--prefix`). `git archive` does not
include the untracked `node_modules/`, though, so for a machine with no registry access, vendor the
build dependencies into the bundle instead:

```sh
npm ci --ignore-scripts
tar --exclude=./.git -czf ../secvelope-src.tar.gz .                  # flat, with node_modules/
# or, with one top-level folder:
tar --exclude=.git -czf ../secvelope-src.tar.gz -C .. secvelope
```

When the source already contains `node_modules/`, the installer reuses it and skips `npm ci`.

Also bring a Node.js 22.14 or newer installer for the target operating system, plus `git` and `tar`,
if the target machine does not have them. The installer's only npm packages are the repository's
development dependencies (`acorn`, `ajv` and their dependencies). When the source already contains
`node_modules/` with them, the installer reuses it and skips `npm ci`.

## 2. Move the bundle

Copy `secvelope-src.tar.gz`, `secvelope-install.sh` and the Node.js installer to the offline machine
by your approved transfer route.

## 3. On the offline machine: install and set up

```sh
sh secvelope-install.sh --profile enterprise --source secvelope-src.tar.gz
export PATH="$HOME/.local/bin:$PATH"
sh .secvelope-starter/verify-and-export.sh
```

`--source` accepts the `.tar.gz` file (flat or with one top-level folder) or an extracted folder, so
nothing is downloaded. Add `--offline` (or set `npm_config_offline=true`) to make npm fail fast
instead of trying the registry when dependencies are missing; npm errors are printed if it fails.

## Kernel tier

`secvelope run` (preview) needs container images. `docker save` / `docker load` is not a supported
route for them; the supported offline route is an internal registry mirror. See
[docs/kernel-offline.md](../../docs/kernel-offline.md). The tool-call gate above does not need it.

## What this does not give you

There is no central fleet management yet: no central policy distribution, managed install, fleet
inventory or audit export across machines ([KNOWN-ISSUES.md](../../KNOWN-ISSUES.md), ENT-3, ENT-4).
Each machine enforces its own local policy and keeps its own signed receipts.
