<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Licensing FAQ & AGPL-3.0 Internal-Use Confirmation

This document provides plain-English guidance on how Secvelope's licenses apply to internal enterprise deployments, custom policies, agent wrappers, and commercial products. It supplements [LICENSE](../LICENSE), [NOTICE](../NOTICE), [COMMERCIAL-LICENSE.md](../COMMERCIAL-LICENSE.md), and [COMMERCIAL-SUPPORT.md](../COMMERCIAL-SUPPORT.md).

> *Note: This FAQ summarizes YadriWorks Inc.'s licensing policy and written confirmation for evaluators. In the event of any conflict, the verbatim text of `LICENSE` or an executed Commercial License agreement governs.*

## 1. Does internal, unmodified use under AGPL-3.0 require a commercial license?

**No.** YadriWorks Inc. confirms in writing (here and in [COMMERCIAL-LICENSE.md](../COMMERCIAL-LICENSE.md)) that **internal, unmodified use of Secvelope under AGPL-3.0-only requires no commercial license**, regardless of company size or seat count.

You may install and run unmodified Secvelope across 10, 100, or 10,000+ employee workstations, CI runners, and internal servers under AGPL-3.0-only with zero license fees.

## 2. Which files are AGPL-3.0-only vs. Apache-2.0?

| Repository Tree | License | Rationale |
|---|---|---|
| `packages/core/`, `packages/cli/`, `scripts/`, `test/` | **AGPL-3.0-only** | Core enforcement engine, policy compiler, receipt chain, and CLI |
| `policies/` | **Apache-2.0** | Permissively licensed so teams can freely adapt and embed policy packs |
| `examples/` | **Apache-2.0** | Permissively licensed so teams can copy and integrate agent wrappers into proprietary codebases without copyleft impact |

## 3. Summary Matrix: Do I Need a Commercial License?

| Scenario | Commercial License Required? | Explanation |
|---|---|---|
| Running unmodified `secvelope` on employee laptops (Claude Code hooks, `secvelope check`, `secvelope run`) | **No** | Permitted under AGPL-3.0-only |
| Deploying unmodified `secvelope` across a 1,000-employee internal fleet or internal CI/CD | **No** | Internal, unmodified use requires no commercial license |
| Authoring custom `.secvelope/policy.json` files for your organization | **No** | Policy data and `policies/` templates (Apache-2.0) are not AGPL derivative works |
| Wrapping your proprietary internal or commercial agent to invoke `secvelope check` over stdin/stdout or adapting `examples/` | **No** | Invoking an unmodified CLI over standard I/O or using Apache-2.0 examples does not require relicensing your agent |
| Purchasing 24×7 enterprise support SLAs, LTS maintenance, IP indemnification, or source-code escrow | **Yes (Support / MSA)** | Covered under [COMMERCIAL-SUPPORT.md](../COMMERCIAL-SUPPORT.md) |
| Modifying Secvelope's engine/CLI and offering it as a hosted SaaS / network service to external customers without releasing your modifications under AGPL-3.0 | **Yes** | AGPL-3.0 Section 13 requires corresponding source disclosure for modified network services unless commercially licensed |
| Embedding or redistributing Secvelope (modified or unmodified) inside a closed-source commercial product, SDK, or OEM appliance | **Yes** | Avoids AGPL-3.0-only copyleft distribution obligations |

## 4. What if we modify Secvelope strictly for internal company use?

Under AGPL-3.0-only, modifications used strictly inside a single legal entity (without distributing binaries outside the organization and without exposing the modified Secvelope service to external third-party users over a network) do not require publishing source code to the general public. If you distribute modified binaries externally or expose a modified Secvelope service to external users/customers over a network, AGPL-3.0 Section 13 requires offering the modified corresponding source code under AGPL-3.0-only — or obtaining a commercial license from YadriWorks Inc.

## 5. Contact

For commercial licensing, enterprise support agreements, or custom legal review letters: **`support@yadriworks.ai`**.
