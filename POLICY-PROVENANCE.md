<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Policy provenance

This records W1 additions to the historical W0 extraction in PROVENANCE.md.
The source commit is `878813e331a5c3dc8fbd879fbdeb6ef228477980`. Source blobs and destination
hashes are distinct: transformed source does not retain its original byte hash.
Private source locations and complete transformation patches are retained separately.

| id | transformation | destination | source blob | source SHA-256 | destination SHA-256 |
|---|---|---|---|---|---|
| W1-01 | slim/rewrite | packages/core/src/policy/glob.js | a2fceb43aca546414956cd4a78f3dedc70e4f94c | 8063ad788ce07b9ed02e433a3eac1283e35656cd47e934b090a7936f6a0b8c3e | e147b963167987a43409ac684844dc6dd8e92808f1243fb515606e42ce6758f3 |
| W1-02 | slim/rewrite | packages/core/src/policy/canonical-path.js | 05114b8f501d73458ca183ad0b87f2fd778bc73b | 4cc44249defdcb87bf5376ce9a1b40d777534db10af77a2bddbf2b90a049797e | 86573530819a37caf3fdeec60081f3254350f6820005a829dfedddf58472a506 |
| W1-03 | rewrite | packages/core/src/policy/schema.js | 7c7580ada35be137138689af93c45744ce218f95 | 3f5def831ddc5847e78414c349656303d00ffd5ed7fbfc3490048fc0dc415196 | c7fe72dfc51bbb6d49e815c9f7e8f120c8a98212dcd32fabca3c9d316d607641 |
| W1-04 | rewrite | packages/core/src/policy/schema.json | 7c7580ada35be137138689af93c45744ce218f95 | 3f5def831ddc5847e78414c349656303d00ffd5ed7fbfc3490048fc0dc415196 | 3bf0690c5add7efb8ddb9dcb72cd2722b29d241b3354f69800bbcaef62eed429 |
| W1-05 | rewrite | packages/core/src/policy/inherit.js | 9f794a032797f8126190171fc3697890fb3acf1b | 831fcc23c5efcc20ed5652b6764551e2c7956ec08f4b893cb9d72b8bc550148b | 8447725b53afd35bb3c70986f13ab79deb4b0de7aa61ffa41f19d86982bc409f |
| W1-06 | take | test/fixtures/canonical-vectors.json | 68014d8209889ec257afa8c00d1b6ddab03b2e2f | 204ccb50911ccb3dd52e7cbb5c558552aff426547b591c6f3c6a14c4c83acea7 | 204ccb50911ccb3dd52e7cbb5c558552aff426547b591c6f3c6a14c4c83acea7 |
| W1-07 | adapt | test/fixtures/parity-corpus.js | e099e151af46aefb265dafb4b8a0e1f287f3a12d | bf6b52103f2d824df4285a8ca502f3e6fed72de001665b89a78224d4a5ed96a6 | 52e3578013be4b4a157efda9acf1868c7a96d7591c56d578cc0f2f864a4be07b |
| W1-08 | take | LICENSES/MIT-derived.txt | 97d37a2dc404a1f365ef2a7bc856db2674d44746 | c87360bad30316981081fabf7a2afb867f0534d43f9366ed6d38bedf372c8fd6 | c87360bad30316981081fabf7a2afb867f0534d43f9366ed6d38bedf372c8fd6 |
| W1-09 | take | packages/core/LICENSES/MIT-derived.txt | 97d37a2dc404a1f365ef2a7bc856db2674d44746 | c87360bad30316981081fabf7a2afb867f0534d43f9366ed6d38bedf372c8fd6 | c87360bad30316981081fabf7a2afb867f0534d43f9366ed6d38bedf372c8fd6 |

## Transformations

- W1-01: Retain canonical parser and exact portable programs; exclude classifiers; use bounded NFA evaluation and explicit compatibility options instead of a second parser.
- W1-02: Retain normalization; require an explicit root, resolve components before parent traversal, refuse ambiguous/malformed paths, preserve missing leaves and expose containment.
- W1-03: Retain supported policy vocabulary; closed pure validation, explicit defaults, private runtime contract isolated from editor customization.
- W1-04: Complete-policy draft-07 editor contract with exact Unicode and UTF-16 limits using balanced standard conditional rules.
- W1-05: Restrictive literal-subset allows, explicit empty preservation, deny unions, retained security controls, bounded acyclic object resolution.
- W1-06: Exact bytes: 20 patterns, 236 paths, expected matrix and portable programs.
- W1-07: Retain independent literal expectations and deterministic corpus; remove private comments and ticket labels and replace computed indexing with .at for the admitted static grammar.
- W1-08: Exact original MIT license and copyright notice.
- W1-09: Exact original MIT notice retained in packed core package.

The explicit-input loader, public barrel, package contract, templates, bounded
matching evaluator and regression assertions are new work. Loader behavior is
deliberately independent of deployment, tenant, backend and process environment
configuration. Compatibility entry points retain documented command/DNS options;
canonical path semantics win over the older matcher on known disagreements.

Complete-policy validation is intentionally narrower than the source vocabulary.
Unknown controls reject; defaults, strict selectors, bounded pattern admission
and restrictive inheritance are explicit changes. No full commercial adapter or
tool enforcement equivalence is claimed at this stage. The original MIT notice
covers derived portions, including test fixtures, and remains verbatim.

Exact final tree inventory and validation evidence are retained outside this file
to avoid a self-referential hash.
