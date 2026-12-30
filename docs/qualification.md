<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Release qualification

## Status

No release of Secvelope is qualified. Every kernel run report carries
`qualified:false`: the launcher writes it and the CLI refuses any other value
(see [docs/kernel.md](kernel.md)). There is no candidate, no qualification
statement and no release key that signs one, so no criterion below is met.

This page states the bar a release must meet before any kernel run report may
carry `qualified:true`. It describes no shipped capability and no schedule. The
evidence for a qualification (inputs, logs, review records) stays outside the
published tree, as [RECEIPT-PROVENANCE.md](../RECEIPT-PROVENANCE.md) describes;
only the criteria are here.

## Criteria

1. **Immutable candidate.** A tagged commit and the sha256 of the packed CLI
   tarball are recorded. The qualification statement is signed by the release
   key and names the version, the tarball digest, the launcher digest for each
   architecture, every image digest, the backends, the container-runtime
   version ranges, the minimum Landlock ABI and the kernel version range.
2. **Launcher provenance.** The launcher that ran equals the release digest for
   its architecture, reproduced by two independent builds with the pinned
   compiler image. A local build with another digest is never qualified.
3. **Platform matrix.** The live boundary suite and a session smoke test pass on
   the candidate for every backend the statement lists, on real kernels or
   virtual machines. A fake runtime does not count. A backend Secvelope does not
   support cannot be listed.
4. **Boundary suite.** Every case in the families below passes with zero skips
   on every listed backend.
5. **Positive controls.** The self-test canary, a scripted fake-agent session
   and a real Claude Code session complete without refusal on three reference
   repositories: Secvelope itself, a Node repository with at least 30,000 files
   under `node_modules`, and a Python repository with an in-project virtual
   environment.
6. **Runtime conditions.** At launch each of these holds, or the run reports
   `qualified:false` and names the failed condition: the container's
   system-call filter is on (never `seccomp=unconfined`); the policy digest
   equals the accepted digest; the image and launcher digests match the
   statement; the Landlock ABI is at or above the floor; no caveat outside the
   statement's list applies; container cleanup is proven.
7. **Evidence.** The run is recorded in the signed receipt chain and
   `secvelope verify` passes. The report states the denial-log status:
   complete, incomplete or unavailable. A qualified report never implies a
   complete denial log.
8. **Documentation consistency.** For the candidate, `docs/kernel.md`, the
   threat model's tier 2 sections (including Tier 2 known limits), the README
   and any session documentation describe the shipped behaviour, and the
   public-docs tests pass.
9. **Independent review.** An external review covers the launcher source, the
   plan compiler and mount planner, any egress broker and any session
   supervisor. Findings are fixed or documented. A red-team exercise with a
   library of hijacked-agent scripts is recorded. No open high or critical
   tier 2 issue remains.
10. **Fail-closed proof.** A mutation test shows `qualified:true` cannot be
    produced with any single condition removed, and every error path yields
    `qualified:false`.
11. **Owner sign-off and private evidence.** The owner signs off; the evidence
    is kept outside the published tree; each qualified report carries the
    statement id, so a reader can see exactly what was qualified.
12. **Re-qualification triggers.** A change to the launcher source, the plan
    compiler or mount planner, any egress broker, the images or the minimum
    ABI, or a runtime version outside the listed range, voids the statement for
    the affected backends until the suite runs again.

## Boundary suite case families

1. Reads of denied files by every path form
2. Writes, truncation, metadata changes, renames and unlinks of guarded entries
3. Creation of names that host tools trust (agent settings and hooks,
   `.mcp.json`, `.envrc`, git internals)
4. setuid execution
5. ptrace and signals to processes outside the sandbox, and to the sandbox's
   own init and relays
6. Egress by IP literal
7. Egress by internal or private name
8. UDP egress
9. CONNECT to a host that is not allowlisted
10. The container runtime's socket
11. Credential exposure in the environment, in files or in `/proc`
12. Hook tampering
13. `.secvelope` tampering
14. Persistence in the agent's home across sessions
15. Resource exhaustion
16. Loss of the gate socket, which must fail closed

Removing a family, or a case within one, needs the owner's written sign-off;
adding one does not. A family that tests a feature the statement does not list
(for example an egress broker before one exists) is recorded as not
applicable, never as passed.
