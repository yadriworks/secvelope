# Contributing to Secvelope

## How to contribute

Bug reports, questions and pull requests are welcome on
<https://github.com/yadriworks/secvelope>. Report security issues privately as
[SECURITY.md](SECURITY.md) describes, never in a public issue or pull request.

Before a large change, open an issue so the approach can be agreed first.
Keep pull requests focused, add or update tests for what they change, and run
`npm test` and the `check:*` scripts in `package.json` before asking for
review.

## Licensing of contributions

Secvelope is licensed in two parts, and what a contribution needs depends on
which part it touches:

| Part | License | What a contribution needs |
|---|---|---|
| Engine and CLI: the repository root, `packages/core`, `packages/cli` | AGPL-3.0-only, or the commercial option in `COMMERCIAL-LICENSE.md` | DCO sign-off **and** a signed [Contributor License Agreement](CLA.md) |
| Adapters under `examples/` and policies under `policies/` | Apache-2.0 | DCO sign-off; the contribution is taken under Apache-2.0 |

- **DCO sign-off.** Every commit carries a `Signed-off-by:` trailer from its
  real author (`git commit -s`), certifying under the
  [Developer Certificate of Origin](https://developercertificate.org/) that
  the author has the right to submit the work under the license of the part
  it changes.
- **CLA for the AGPL parts.** YadriWorks offers the engine and CLI under both
  AGPL-3.0-only and a commercial license. To keep offering both on the
  combined code, contributions to those parts need the
  [Contributor License Agreement](CLA.md). You keep ownership of your
  contribution; the CLA grants YadriWorks Inc. the copyright and patent
  licenses needed for dual licensing. The CLA is currently a draft under
  owner and counsel review, so a pull request that changes the AGPL parts
  cannot be merged until it is approved and signed.
- Nobody -- including YadriWorks -- will forge another person's authorship
  or sign-off, or strip a required third-party attribution to pass a check.

## How an accepted pull request lands

The identity gate described below requires every commit in the release
history to carry the YadriWorks identity, so the identity check fails on a
pull request whose commits carry the contributor's own name; that failure is
expected. After review, a maintainer re-commits the accepted change under the
YadriWorks identity, keeps the contributor's `Signed-off-by:` trailer, and
credits the contributor in the commit message. The contributor's authorship
is never rewritten as anyone else's.

## Code of Conduct

Participation in this project is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Commit identity and trailers

This is the convention as practised today:

- Every commit's author and committer is `YadriWorks <support@yadriworks.ai>`.
  `scripts/check-identity.js` checks every commit reachable from the
  checked-out `HEAD`, through every parent, merged side branches included.
  That is the history a release ships. Each such commit is re-hashed and
  parsed, its author and committer must be the YadriWorks identity, and its
  full text is scanned for scrub literals, machine paths and internal tickets.
  A finding on `HEAD` or on any ancestor fails, a bot or the hosting service
  included. The gate refuses a shallow or grafted clone, because it would hide
  part of that history. `scripts/check-scrub.js` scans the same commits.
  CI checks out the pull request head, not the merge commit GitHub makes for
  it, and a ref that `HEAD` does not contain, such as a hosted dependency-bump
  branch, is not scanned: it cannot ship. If its change is wanted, it is
  re-committed under the YadriWorks identity on a branch that becomes the
  release; checking out such a commit as `HEAD` fails the identity check.
- New commits carry no `Co-Authored-By:` line that names an AI assistant,
  whatever tool helped write the change. `scripts/check-identity.js` does not check
  trailers yet, so reviewers check them.
- This repository starts from a single squashed commit; earlier development history is
  not part of it.

## CI and macOS

Every workflow in this repository is manual-only (`workflow_dispatch`): nothing runs on a push or a
pull request. A maintainer starts a run from Actions, the workflow, Run workflow, on the branch to
check. macOS test legs run only on those manual runs. Run `npm test` and the `npm run check:*` scripts
locally before you open a pull request.

## Merging

`main` moves by fast-forward only. The identity gate requires every commit's author and committer to be
`YadriWorks <support@yadriworks.ai>`; a merge commit created by GitHub's merge button is authored by the merging
account and committed by GitHub, and fails that gate on `main` and on every later branch. Review on the pull request,
then push the reviewed head to `main` as a fast-forward.
