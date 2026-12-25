# Linux native test results for Secvelope 0.4.0-rc.0

**25 December 2026 · Both native smoke tests passed. Release qualification remains open.**

These tests used local candidate `0dc8a91950dbb43a0d597ef1544915ede093f452`.
The candidate has not been published to npm. This evidence branch records the results separately from the candidate source. The [machine-readable results](results.json) identify the exact source tree, three package archives, native binaries and seccomp profile by digest. They also contain the launcher reports and suite counts.

| Test environment | Linux kernel | Landlock ABI | Seccomp profile | Result |
| --- | --- | ---: | --- | --- |
| AMD64 on a Google Compute Engine Spot VM | 7.0.0-1022-gcp | 8 | strict-allowlist-v1, x86_64 | Pass |
| ARM64 in a Linux guest on Apple silicon | 6.8.0-117-generic | 4 | strict-allowlist-v1, aarch64 | Pass |

## What was tested on both architectures

1. Extract the launcher and loopback bridge from the same packaged CLI. Compare the binary hashes with its manifest. Check the running kernel architecture and query Landlock.
2. Run as an unprivileged user. First verify the user can read the private fixture without confinement. Start the launcher with a read-only policy plan and a private report pipe owned by that user.
3. Require a successful restriction report with the matching architecture and profile digest. Run Python under the launcher. Verify the permitted read and write, denied private read and denied overwrite. Verify that TCP bind and connect attempts are refused.
4. Test the packaged bridge separately. Keep its health connection open and exchange a synthetic request and reply over loopback and a Unix socket.

The first fixture used a report pipe owned by a different user. Both launchers refused it. The corrected fixture gives the pipe to the workload identity and distinguishes the bridge health connection from the data connection. The same packaged binaries passed the rerun. Both launcher reports still set `qualified` to `false`.

## Additional checks on the ARM64 host

The installed package ran Node.js, Python 3, sh and npm inside the Linux guest. The focused denial suite passed all 11 tests. The broader live suite recorded 239 passes, one failure, one skip and three TODOs. The full regression command across its two test groups recorded 2,086 passes, two failures, 40 skips and four TODOs. These suites overlap.

- The runtime did not apply the required `/proc` mount options. Access denials alone do not satisfy that requirement.
- The CLI message catalogue lacked three host launch errors. A follow-up change passed all 15 message tests. The original regression counts above are unchanged.

The AMD64 result covers the listed native checks only. The full container suite, cross-platform release tests and independent qualification remain separate. These measurements are local test records without external attestation.
