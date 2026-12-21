<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->
# Publishing the npm packages

Release only `@yadriward/ringwall-core` and `@yadriward/ringwall-cli`.
The unscoped npm name `ringwall` belongs to another project. Our installed
executable is still called `ringwall`.

The default branch keeps both manifests private. Use the release branch for
0.3.0. GitHub Actions builds the packages and signs their provenance. The
owner completes the first publication with npm authentication and 2FA.
Every workflow requires a manual dispatch.

## Check that the tarball installs: `npm run release:check`

Run this from any checkout, before the release commit and again on it:

```sh
npm run release:check
```

It packs both packages with `scripts/pack-cli.js` into a temporary folder, installs the
CLI tarball offline into a fresh temporary npm prefix
(`npm install --global --prefix <tmp> --offline <tgz>`, so the core package can only
come from the bundle inside the tarball), and then runs the installed `ringwall`:
`ringwall --version --json` (the packed version and commit), `ringwall init` in a new
git repository with a temporary `.claude/` directory (hook installed, content guardrails on), `ringwall enforce`,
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
  `node_modules/@yadriward/ringwall-core/`.

The licence files are checked into each package directory as copies. Edit the root
`LICENSE`, `NOTICE` or `COMMERCIAL-LICENSE.md`, then copy it over the package copies:
`scripts/check-scaffold.js` and `test/packaging/tarball-contents.test.js` fail while a
copy differs from its root file.

Only tracked files ship. The pack script stages each package from `git ls-files`, so
an untracked `.env`, a `.ringwall/` folder, editor files or local build output inside a
package folder is never packed. It refuses to pack a tracked file named `.env*`,
`.ringwall`, `*.pem`, `*.key`, `id_rsa*`, `id_dsa*`, `id_ecdsa*`, `id_ed25519*`,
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

Use the npm publishing account with two-factor authentication and
write access to the npm scope `@yadriward`. Check the public account name
and email before publishing. npm records the maintainer identity publicly.
Keep credentials and one-time passwords out of the source, shell history and
workflow logs. Use `npm login --registry=https://registry.npmjs.org/` and
`npm whoami --registry=https://registry.npmjs.org/` on the owner's machine.

## The release commit

1. On a release branch from a clean checkout of `main` (for example
   `release/yadriward-v0.3.0`), change `"private": true` to `"private": false` in
   `packages/core/package.json` and `packages/cli/package.json`, and make the same
   change to `CORE_PACKAGE` and `CLI_PACKAGE` in `scripts/check-scaffold.js` (the gate
   pins both manifests exactly). Change nothing else in that commit. Keep it local
   and untagged until the checks and approvals below are complete. Do not merge the
   flip into `main`. The exact commands:

   ```sh
   git switch main
   git status --short
   git switch --create release/yadriward-v0.3.0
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
   git -c user.name=YadriWorks -c user.email=support@yadriworks.ai commit --all --message "release: v0.3.0 publishable manifests"
   ```

   `git status --short` must print nothing before you branch. `git diff --stat` must end
   with `3 files changed, 4 insertions(+), 4 deletions(-)`; if it shows anything else,
   run `git checkout -- .` and start again.
2. With that commit checked out and no uncommitted changes:

   ```sh
   (
   set -e
   npm ci --ignore-scripts
   RINGWALL_RELEASE=1 npm test
   node scripts/check-scrub.js
   node scripts/check-identity.js
   node scripts/check-headers.js
   node scripts/check-require-graph.js
   node scripts/check-scaffold.js
   npm run check:calibration -- --release
   RINGWALL_RELEASE=1 node --test test/packaging/tarball-contents.test.js
   npm run release:check
   echo "release checks passed"
   )
   ```

   `set -e` inside the parentheses stops at the first command that fails, without
   closing your shell. Do not publish unless every command
   exits 0 and the last line printed is `release checks passed`.

   With `RINGWALL_RELEASE=1` the tarball test requires that both manifests are no
   longer private and that the tarballs come from a clean commit. Without it, the same
   test requires `"private": true`, which is why a plain `npm test` fails on the release
   commit and why the flip stays off `main`.

3. Review the exact local commit and gate receipts. Confirm owner approval for
   the release branch, the tag and the scoped packages. Push the release branch
   without force and dispatch the full matrix manually.

   ```sh
   git push origin release/yadriward-v0.3.0
   gh workflow run ci.yml --ref release/yadriward-v0.3.0
   ```

4. Only after the local gates and exact-SHA hosted checks are green, tag that
   same commit. Check the Linux, macOS and Windows jobs on Node 22 and 24
   plus both kernel architectures. Repeat validation if the commit changes.

   ```sh
   GIT_COMMITTER_NAME=YadriWorks GIT_COMMITTER_EMAIL=support@yadriworks.ai git tag --annotate v0.3.0 --message "Ringwall 0.3.0"
   git push origin refs/tags/v0.3.0
   gh workflow run release-npm.yml --ref v0.3.0 -f mode=prepare
   ```

## Publishing

Use an empty temporary directory for a second build from the tagged commit.
Use the workflow's Node and npm versions for a byte-for-byte comparison.

```sh
mkdir dist
node scripts/pack-cli.js ./dist
git rev-parse v0.3.0^{commit}
```

Confirm the packed commit matches the tag and the pack output includes
`"dirty":false`. Check the GitHub run's repository, workflow, tag and commit.
Download its artifact to a separate, empty directory. Check the two tarballs
against the local build and verify the manifest and CLI build stamp before
publishing. Never publish from a workspace directory.

```sh
gh run download "$RUN_ID" --pattern 'ringwall-npm-*' --dir "$ARTIFACT"
cmp dist/yadriward-ringwall-core-0.3.0.tgz "$ARTIFACT/yadriward-ringwall-core-0.3.0.tgz"
cmp dist/yadriward-ringwall-cli-0.3.0.tgz "$ARTIFACT/yadriward-ringwall-cli-0.3.0.tgz"
cd "$ARTIFACT"
shasum -a 512 -c SHA512SUMS
```

The owner performs each real npm publication from this directory. Check the
dry runs for both scoped names, version 0.3.0, the licence files, the CLI's
bundled core and public access. Complete 2FA in npm's interactive prompt.
Use the signed bundle for the matching tarball. Verify the published core
version and integrity before uploading the CLI. If interrupted, verify the
already published version before resuming with the missing package.

```sh
npm publish --dry-run --ignore-scripts --access public ./yadriward-ringwall-core-0.3.0.tgz
npm publish --dry-run --ignore-scripts --access public ./yadriward-ringwall-cli-0.3.0.tgz
npm publish --ignore-scripts --access public --provenance-file ./yadriward-ringwall-core-0.3.0.tgz.sigstore.json ./yadriward-ringwall-core-0.3.0.tgz
npm view @yadriward/ringwall-core@0.3.0 dist.integrity
npm publish --ignore-scripts --access public --provenance-file ./yadriward-ringwall-cli-0.3.0.tgz.sigstore.json ./yadriward-ringwall-cli-0.3.0.tgz
```

## Verify from a clean machine

Run from a fresh temporary folder and cache. Compare the installed build's
commit with the checked tag. Both licences must be AGPL-3.0-only.

```sh
npm init -y
npm install --ignore-scripts @yadriward/ringwall-core@0.3.0 @yadriward/ringwall-cli@0.3.0
npm audit signatures
./node_modules/.bin/ringwall --version --json
npm view @yadriward/ringwall-cli@0.3.0 license
npm view @yadriward/ringwall-core@0.3.0 license
```

## Provenance

The workflow defaults to `dry-run`. The first release uses `prepare` on
the annotated tag. It generates npm Sigstore bundles on a hosted runner
with the provenance implementation supplied by the pinned npm CLI. The
registry credentials remain local. The package checksum, source commit
and signing workflow must all match before release.

Once each package exists, the owner can configure
[npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) for
`yadriworks/ringwall` and `release-npm.yml`. Mode `publish` uses those
relationships to publish both packages with OIDC on a subsequent release.
