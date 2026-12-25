<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->
# Publishing the npm packages

This candidate is on hold. The owner must approve the exact release artifacts and distribution tag. The examples use `next` for the prerelease. Keep `latest` on the stable version. Set `NATIVE_DIR` to the verified native staging directory with both architectures before packing.

This page is the owner's release procedure for the two
packages, `@yadriworks/secvelope-core` and `@yadriworks/secvelope-cli` (the `secvelope`
command), and for the unscoped `secvelope` launcher.

Both packages are version 0.4.0-rc.0, a proposed kernel preview, and both stay `"private": true`
until the owner flips them in the release commit below. The first 0.x publish is made
by hand from the owner's machine and **carries no npm provenance**: see
[Provenance](#provenance).

The first release used local checks with owner approval. GitHub Actions in
this repository requires manual dispatch. Pushing a branch or tag does not
start the matrix. For new releases, use a fresh version and tag, and agree
on any hosted runs before starting them.

## Check that the tarball installs: `npm run release:check`

Run this from any checkout, before the release commit and again on it:

```sh
npm run release:check
```

It packs both packages with `scripts/pack-cli.js` into a temporary folder, installs the
CLI tarball offline into a fresh temporary npm prefix
(`npm install --global --prefix <tmp> --offline <tgz>`, so the core package can only
come from the bundle inside the tarball), and then runs the installed `secvelope`:
`secvelope --version --json` (the packed version and commit), `secvelope init` in a new
git repository (Claude Code hook installed, content guardrails on), `secvelope enforce`,
and the PreToolUse hook command that `init` wrote, fed a Read of `.env`, which must be
denied as a secret-file read (`PATH_READDENY`). It prints one `ok` line per step and
exits 0, or prints an `x` line and a `next:` line and exits 1. `--json` prints one JSON
object instead; `--keep` keeps the temporary folder. HOME points into that folder, so
nothing outside it is read or written, and nothing is published. It runs on macOS and
Linux.

## What each tarball contains

`node scripts/pack-cli.js DIR` writes both tarballs to `DIR`. Each one contains:

- `LICENSE`: the AGPL-3.0 text, byte-identical to the root `LICENSE`.
- `NOTICE`: the CLI ships the root `NOTICE`; core ships `packages/core/NOTICE`.
- `COMMERCIAL-LICENSE.md`: the dual-licensing terms, byte-identical to the root file.
- `README.md`: the package's own short README (`packages/cli/README.md`,
  `packages/core/README.md`), which links to the main README and ends with the
  License section.
- core only: `LICENSES/MIT-derived.txt`.
- The package's code, named by the `files` allowlist in its `package.json`. The CLI
  also carries `lib/build-info.json` (the source commit, and whether the packaged
  files differed from it) and the exact core package under
  `node_modules/@yadriworks/secvelope-core/`.

The licence files are checked into each package directory as copies. Edit the root
`LICENSE`, `NOTICE` or `COMMERCIAL-LICENSE.md`, then copy it over the package copies:
`scripts/check-scaffold.js` and `test/packaging/tarball-contents.test.js` fail while a
copy differs from its root file.

Only tracked files ship. The pack script stages each package from `git ls-files`, so
an untracked `.env`, a `.secvelope/` folder, editor files or local build output inside a
package folder is never packed. It refuses to pack a tracked file named `.env*`,
`.secvelope`, `*.pem`, `*.key`, `id_rsa*`, `id_dsa*`, `id_ecdsa*`, `id_ed25519*`,
`*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.ppk`, `.netrc`, `.npmrc`, `test/`,
`.DS_Store` or `node_modules`, and any tracked file, whatever its name, that holds a
PEM private-key block or a PuTTY key. It then checks
that each tarball holds exactly the tracked files its `files` allowlist names, plus
`package.json`, `README.md` and the CLI's commit stamp, and deletes the tarballs if
not. It needs a git checkout.

`test/packaging/tarball-contents.test.js` runs in `npm test`. It builds the tarballs,
lists every entry and checks all of the above independently of the pack script.

## Why both packages are private

Both manifests keep `"private": true`, so an accidental `npm publish` is refused. The
flag changes only in the release commit below. `main` keeps `"private": true`.

## One-time setup

1. **Turn on two-factor authentication** for the npm account that will publish:
   npmjs.com, Account, Two-Factor Authentication, mode "Authorization and writes",
   with an authenticator app or a hardware key.
2. **Create the npm organization `yadriworks`**: npmjs.com, Add Organization, name
   `yadriworks`, the free plan (public packages). Only members of the organization
   can then publish under `@yadriworks/`, and every member who can publish turns on
   two-factor authentication as in step 1.
3. **Register the unscoped name `secvelope`** after both scoped packages have been
   published. The launcher runs the exact matching `@yadriworks/secvelope-cli` package. First check, while logged out, that `npm view secvelope` and
   `npm view secvelope-cli` return 404. If a name is taken, say so in the README
   instead. In an empty directory outside the repository, create three files and copy
   the root `LICENSE` beside them:

   `package.json`

   ```json
   {
     "name": "secvelope",
     "version": "0.4.0-rc.0",
     "bin": {"secvelope": "secvelope.cjs"},
     "engines": {"node": ">=22.14.0"},
     "dependencies": {"@yadriworks/secvelope-cli": "0.4.0-rc.0"},
     "description": "Command-line launcher for @yadriworks/secvelope-cli",
     "license": "AGPL-3.0-only",
     "repository": {"type": "git", "url": "git+https://github.com/yadriworks/secvelope.git"},
     "homepage": "https://github.com/yadriworks/secvelope#readme",
     "files": ["secvelope.cjs", "README.md", "LICENSE"]
   }
   ```

   `secvelope.cjs` (mark executable with `chmod +x secvelope.cjs`)

   ```js
   #!/usr/bin/env node
   // SPDX-License-Identifier: AGPL-3.0-only
   // SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
   require('@yadriworks/secvelope-cli/bin/secvelope.cjs');
   ```

   `README.md`

   ````markdown
   # Secvelope

   Check AI agent tool calls against a local policy and verify signed receipts offline.
   This launcher runs the matching `@yadriworks/secvelope-cli` with Node.js 22.14 or newer.

   ```sh
   npm install --global secvelope
   secvelope init
   ```

   See https://github.com/yadriworks/secvelope#readme.
   ````

   Then, in that directory:

   ```sh
   npm login
   npm whoami
   npm publish --dry-run --tag next --ignore-scripts
   ```

   Check that the dry run lists only `LICENSE`, `README.md`, `secvelope.cjs` and `package.json`, and that
   `npm whoami` names the publishing account. Keep the prepared directory for the
   owner to publish after core and CLI, as described below. Nothing is published
   during this preparation.

## The release commit

1. On a release branch from a clean checkout of `main` (for example
   `release/secvelope-v0.4.0-rc.0`), change `"private": true` to `"private": false` in
   `packages/core/package.json` and `packages/cli/package.json`, and make the same
   change to `CORE_PACKAGE` and `CLI_PACKAGE` in `scripts/check-scaffold.js` (the gate
   pins both manifests exactly). Change nothing else in that commit. Keep it local
   and untagged until the checks and approvals below are complete. Do not merge the
   flip into `main`. The exact commands:

   ```sh
   git switch main
   git status --short
   git switch --create release/secvelope-v0.4.0-rc.0
   node -e '
   const fs = require("node:fs");
   for (const [file, from, count] of [
     ["packages/core/package.json", "\"private\": true", 1],
     ["packages/cli/package.json", "\"private\": true", 1],
     ["scripts/check-scaffold.js", "\"private\":true", 2],
   ]) {
     const text = fs.readFileSync(file, "utf8");
     const found = text.split(from).length - 1;
     if (found !== count) throw new Error(file + ": expected " + count + " x " + from + ", found " + found);
     fs.writeFileSync(file, text.split(from).join(from.replace("true", "false")));
   }'
   git diff --stat
   git -c user.name=YadriWorks -c user.email=support@yadriworks.ai commit --all --message "release: v0.4.0-rc.0 publishable manifests"
   ```

   `git status --short` must print nothing before you branch. `git diff --stat` must end
   with `3 files changed, 4 insertions(+), 4 deletions(-)`; if it shows anything else,
   run `git checkout -- .` and start again.
2. With that commit checked out and no uncommitted changes:

   ```sh
   (
   set -e
   npm ci --ignore-scripts
   SECVELOPE_RELEASE=1 npm test
   node scripts/check-scrub.js
   node scripts/check-identity.js
   node scripts/check-headers.js
   node scripts/check-require-graph.js
   node scripts/check-scaffold.js
   npm run check:calibration -- --release
   SECVELOPE_RELEASE=1 node --test test/packaging/tarball-contents.test.js
   npm run release:check
   echo "release checks passed"
   )
   ```

   `set -e` inside the parentheses stops at the first command that fails, without
   closing your shell. Do not publish unless every command
   exits 0 and the last line printed is `release checks passed`.

   With `SECVELOPE_RELEASE=1` the tarball test requires that both manifests are no
   longer private and that the tarballs come from a clean commit. Without it, the same
   test requires `"private": true`, which is why a plain `npm test` fails on the release
   commit and why the flip stays off `main`.

3. Review the exact local commit and its gate receipts before requesting the owner's
   approval to push the release branch. For hosted checks,
   the extra macOS minutes need separate approval. Only dispatch a
   workflow manually with that approval. After approval, push this unchanged commit:

   ```sh
   git rev-parse HEAD
   git push origin release/secvelope-v0.4.0-rc.0
   ```

   Wait for the hosted checks on that exact SHA, including the test matrix and native
   kernel jobs, to pass. A green run on an earlier SHA is not release evidence. If a
   correction changes the commit, rerun its required local and hosted checks.
4. Only after the local gates and exact-SHA hosted checks are green, obtain the
   owner's separate approval to create and push the annotated tag. A hosted
   tag check also needs explicit approval for macOS minutes.

   ```sh
   GIT_COMMITTER_NAME=YadriWorks GIT_COMMITTER_EMAIL=support@yadriworks.ai git tag --annotate v0.4.0-rc.0+secvelope --message "Secvelope 0.4.0-rc.0 (kernel preview)"
   git push origin v0.4.0-rc.0+secvelope
   ```

   Verify the tag resolves to the checked commit and wait for its hosted checks to
   pass before publishing. Branch push, tag creation/push, and each real npm publish
   are separate approval items; approval of one does not authorize the others.

## Publishing

Build the tarballs into an empty `./dist` from the tagged release commit:

```sh
rm -rf dist
node scripts/pack-cli.js ./dist --native-dir "${NATIVE_DIR:?set NATIVE_DIR}"
git rev-parse v0.4.0-rc.0+secvelope^{commit}
```

The pack prints one JSON line. Before any `npm publish`, confirm that its `"commit"` is
the commit printed by `git rev-parse` and that it shows `"dirty":false`. If either
differs, or the pack exits non-zero, do not publish: check out the tag with no
uncommitted changes and build `./dist` again from `rm -rf dist`.

The owner performs each real npm publication, with separate approval for core, CLI
and the unscoped launcher in that order. Preparation only runs the dry runs.
Publish the tarballs, core first, because the CLI depends on it:

```sh
npm whoami
npm publish --dry-run --tag next --ignore-scripts --access public ./dist/yadriworks-secvelope-core-0.4.0-rc.0.tgz
npm publish --tag next --access public --otp <6-digit code> ./dist/yadriworks-secvelope-core-0.4.0-rc.0.tgz
npm publish --dry-run --tag next --ignore-scripts --access public ./dist/yadriworks-secvelope-cli-0.4.0-rc.0.tgz
npm publish --tag next --access public --otp <6-digit code> ./dist/yadriworks-secvelope-cli-0.4.0-rc.0.tgz
```

Each dry run lists the files and says "public access". Check that it lists `LICENSE`,
`NOTICE`, `COMMERCIAL-LICENSE.md` and `README.md`. Read a fresh one-time password from
the authenticator for each `--otp`; without `--otp`, npm prompts for it at each publish
(or opens the browser for a security key). Do not add `--provenance`: a publish from a
laptop cannot carry it, and npm refuses the flag outside a supported CI runner.

**Publish the tarball, never the directory.** `npm publish` inside `packages/cli`, or
with `--workspace`, bundles nothing, and it would pack whatever is in the folder rather
than the checked tarball.

After core and CLI are published and verified, the owner publishes the prepared
launcher from its directory outside the repository, with separate approval:

```sh
npm whoami
npm publish --dry-run --tag next --ignore-scripts
npm publish --otp <6-digit code from the authenticator> --tag next
```

Check that this dry run still lists only `LICENSE`, `README.md`, `secvelope.cjs` and `package.json`.
Read a fresh one-time password for this publish too.

After the first publish, set each package's publishing access to "Require two-factor
authentication and disallow tokens" (the package's Settings page on npmjs.com).

## Verify from a clean machine

The registry can show a temporary `0.0.0-stage` version while it processes a
new package. Check `npm stage list` for pending approvals. Wait for each
`latest` tag and registry tarball to match the version and integrity hash
from the dry run before relying on the package. Do not resubmit an accepted
upload while it is processing.

On a machine, container or new user account with no Secvelope installed and an empty
npm cache:

```sh
npx --yes @yadriworks/secvelope-cli --version
npm view @yadriworks/secvelope-cli license
npm view @yadriworks/secvelope-core license
npm view secvelope description
npx --yes secvelope@0.4.0-rc.0 --version
```

The first line prints `secvelope 0.4.0-rc.0 (commit <first 12 characters of the release
commit>)` and never "plus uncommitted changes". Both licences print `AGPL-3.0-only`.
On npmjs.com, check that each package page shows its short README, and that the Code
tab lists `LICENSE`, `NOTICE` and `COMMERCIAL-LICENSE.md`.

## Provenance

npm provenance links a published version to the commit and the CI run that built it.
It can only be generated when publishing from a supported CI provider (GitHub Actions
or GitLab CI/CD on hosted runners) that issues an OIDC token: in GitHub Actions the job
needs `permissions: id-token: write`, and the source repository must be public. A
publish from a laptop cannot carry provenance, which is why no manifest sets
`publishConfig.provenance`.

**The first 0.x publish has no provenance.** The public repository uses manual
workflows. Version 0.3.0 was built locally and published without a provenance
attestation. The package pages on
npmjs.com show no provenance, and `npm audit signatures` verifies only the registry
signature for those versions. Say so in the release notes. `secvelope --version` names
the source commit the tarball was packed from, but that is the packer's own statement,
not an attestation anyone else can verify.

To publish with provenance later:

1. Once the packages exist, add a trusted publisher on each package's Settings page
   on npmjs.com: GitHub Actions, organization `yadriworks`, repository `secvelope`, and
   the release workflow's file name.
2. Add a release workflow that runs on the release tag, builds the tarballs with
   `node scripts/pack-cli.js`, runs the tarball test, and publishes them with
   `npm publish --access public` (a trusted publish attaches provenance; with a
   token, add `--provenance`). Trusted publishing needs npm 11.5.1 or newer.
   `scripts/check-scaffold.js` pins the set of workflows by hash, so the new workflow
   is added to its `WORKFLOWS` list in the same commit.
3. After a release, `npm audit signatures` in a project that installs the package
   verifies the registry signatures and the provenance attestation.
