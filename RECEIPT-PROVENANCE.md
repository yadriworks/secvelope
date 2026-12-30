<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Receipt derivation and protocol changes

This receipt library contains adaptations of MIT-licensed source. The full
original copyright notice and license grant remain verbatim in
`LICENSES/MIT-derived.txt` and in the packed core package. This document
identifies the selected algorithms and intentional changes; the exact source
spans, immutable inputs, patches and reproducible output inventory are retained
with qualification evidence outside the published tree.

| Area | Treatment and retained behavior |
| --- | --- |
| HMAC primitives and key IDs | Retain HMAC-SHA256 and the original key-ID derivation constant. Configure isolated copied key rings explicitly. |
| Inner chain | Retain insertion-order JSON HMAC preimages and carry to the previous populated day. Newly versioned receipts reject legacy per-day chain resets. |
| Writer | Adapt same-stream all-history identity lookup and committed append. Compare every versioned decision field; capture ingestion time and construct signatures inside the owned transaction. |
| Filesystem store | Adapt unique-owner interprocess locking, dead-owner recovery, bounded coherent reads and fsync-before-result. Add all-entry inventory bounds, strict identities, short-I/O loops, hardlink refusal and retained-history resync. |
| Committed reads | Authenticate the head (the last two seals and the whole open segment) before selection, preserving raw bytes and private verified authority. Sealed segments are authenticated in full by segment export. Owner HMAC verification remains separate from public signature/link verification. |
| Segments and seals | New: capacity-bounded segments, signed seals chained by digest, whole-stream identity lookup through sealed identifier lists, and per-segment signed bundles. |
| Ed25519 signatures | Retain native Ed25519 operations and the truncated SPKI fingerprint. Replace permissive input decoding and implicit path/environment/private-key coercion with closed explicit public trust. |
| Canonical serialization | Delegate to the existing admitted decision canonicalizer. The inner HMAC order is intentionally distinct from sorted outer/bundle JSON. No second serializer is introduced. |
| Explain | Adapt decision presentation only after verifying the signed receipt. Presentation cannot alter authoritative receipt bytes, and a single receipt does not establish its chain. |
| Export bundles | Adapt exact-byte digest, order, identity and key checks. The local canonical manifest and signed envelope are new wire formats; source export bytes are not claimed compatible. |
| Enrollment and generations | New closed state/intent protocol, opaque authority capabilities, explicit rotation, sticky started state and fail-closed recovery requirements. |
| Admission and queue | Extend the existing single descriptor-safe helper with fixed receipt operations, intrinsic byte copies and per-instance outstanding-call/byte bounds. Existing policy-gate limits remain separate. |

The public API accepts no tenant, deployment, cluster, cloud backend or service
configuration. Commercial record writers, trace routes, dropping appenders,
secret providers, ambient signers and retention jobs are not included. Public
verification does not read private material or recompute HMAC. Signed exporter
statements remain attestations, and local state is not an external trusted
history anchor.

The thirteen receipt test modules cover the selected local API and protocol.
Adapted tests and deliberate format/authority changes do not establish full
commercial or installed-host equivalence. Host integration, execution custody,
isolation and complete product qualification remain separate work.
