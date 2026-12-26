<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Secvelope Commercial Support & Enterprise Offer

YadriWorks Inc. provides commercial support, enterprise SLA guarantees, LTS maintenance, source-code escrow, and commercial licensing for organizations deploying Secvelope at scale.

For licensing terms (including written confirmation that unmodified internal use under AGPL-3.0-only requires no commercial license), see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) and [docs/licensing-faq.md](docs/licensing-faq.md).

> **Release Qualification Notice:** As noted in [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md), Secvelope is currently in pre-1.0 release qualification (`0.3.x`). Pilot-to-fleet commercial agreements include mutually agreed pre-production milestones (signed npm provenance packages, independent security review, and production GA readiness) prior to full fleet rollout billing.

---

## 1. Support Tiers

| Feature | Standard | Enterprise | Dedicated |
|---|---|---|---|
| **Intended Deployment** | Up to 250 seats | 250 – 2,500+ seats | Global / regulated fleets |
| **Support Channels** | Email & ticket portal | Email, portal & private Slack/Teams bridge | Dedicated TAM, private Slack/Teams & phone hotline |
| **Coverage Hours** | Business hours (Mon–Fri, 09:00–18:00 ET) | 24×7 for P1; Business hours for P2–P4 | 24×7×365 for P1 & P2; extended hours for P3–P4 |
| **Named Technical Contacts** | Up to 3 | Up to 10 | Unlimited |
| **LTS Maintenance Window** | Current minor + 1 prior | Current minor + 2 prior (12-month LTS line) | Custom 18-month LTS line |
| **Quarterly Policy & Architecture Review** | — | Included | Monthly |
| **Source-Code Escrow** | Optional add-on | Optional add-on | Included |
| **Commercial License & Indemnification** | Optional add-on | Included (subject to MSA) | Included (subject to MSA) |

---

## 2. Severity Definitions & SLA Response Times

| Severity | Definition | Standard Response | Enterprise Response | Dedicated Response | Update Cadence |
|---|---|---|---|---|---|
| **P1 — Critical** | Production enforcement outage, fail-open security regression, or receipt verification failure impacting a fleet | 4 business hours | **1 hour (24×7)** | **30 minutes (24×7)** | Every 2 hours until mitigated |
| **P2 — High** | Severe policy false-positive wave blocking developer workflows, SIEM/upload pipeline outage, or major CLI failure with no workaround | 8 business hours | **4 hours** | **2 hours (24×7)** | Every 4 business hours |
| **P3 — Normal** | Non-critical bug, policy authoring question, single-workstation issue, or feature workaround available | 1 business day | **1 business day** | **4 business hours** | Every 2 business days |
| **P4 — Low** | Documentation question, enhancement request, or general guidance | 3 business days | **2 business days** | **1 business day** | As scheduled |

Target mitigation for P1 security regressions is a hotfix or documented policy mitigation within **24 hours** (Enterprise/Dedicated).

---

## Security Updates: Weekly CVE Fixes and 0-Day Fixes

Every Commercial Support tier (Standard, Enterprise and Dedicated) includes:

- **Weekly CVE fixes:** a scheduled weekly release of fixes for dependency and runtime CVEs that affect Secvelope, with release notes naming each CVE.
- **Weekly evasion-rule updates:** new rules for newly discovered agent-evasion techniques, shipped with the weekly update.
- **0-day security and evasion-bypass fixes under domain-standard enterprise SLAs:** a newly disclosed vulnerability or gate bypass that is exploited or exploitable is handled as **P1 — Critical**, with the P1 response times above (Standard 4 business hours, Enterprise 1 hour 24×7, Dedicated 30 minutes 24×7) and an emergency patch or documented policy mitigation targeted within 24 hours for Enterprise and Dedicated.

---

## 3. Escalation Path

1. **Level 1 — Support Engineering:** Initial triage, reproduction, configuration/policy diagnosis, and receipt/log analysis (`support@yadriworks.ai`).
2. **Level 2 — Core Engine & Security Engineering:** Escalated automatically if a P1 issue is unmitigated after 2 hours (Enterprise/Dedicated) or a P2 issue after 8 business hours, or immediately for any suspected security vulnerability or fail-open behavior.
3. **Level 3 — Principal Engineering & Executive Escalation:** Customer-invocable at any time for unresolved P1 incidents, SLA breaches, or security disclosures by emailing `support@yadriworks.ai` with `[ESCALATE-P1]` in the subject line.

Security vulnerabilities may also be reported privately via GitHub Private Vulnerability Reporting or per [SECURITY.md](SECURITY.md).

---

## 4. Supported Versions & LTS Support Window

- **Runtime Baseline:** Node.js **22.14+ LTS** (Node.js 20 is end-of-life and deprecated for production deployments).
- **Supported Platforms:** macOS (Apple Silicon & Intel) and Linux (x86_64 & arm64, including container environments); Windows support is tracked on the production GA roadmap.
- **Release & LTS Policy:**
  - Standard support covers the **current minor release and one prior minor release**.
  - Enterprise LTS lines receive **12 months of security patches and critical bug fixes** from the date of minor GA release.
  - YadriWorks provides at least **90 days' written notice** before End-of-Life (EOL) for any supported minor version.
  - Signed releases include npm provenance attestations and CycloneDX/SPDX SBOMs as part of production GA milestones.

---

## 5. Source-Code Escrow

For organizations with business-continuity or vendor-risk requirements, YadriWorks offers third-party **source-code escrow** through an accredited escrow agent (e.g., Iron Mountain or NCC Group):

- **Deposit Scope:** Complete Secvelope engine, CLI, policy compiler, verification tools, build scripts, and release documentation.
- **Deposit Cadence:** Quarterly deposits plus automatic deposit on every GA minor release.
- **Release Triggers:** Standard escrow release events (insolvency/bankruptcy, cessation of business operations, or uncured material breach of support obligations).
- **Availability:** Included with the **Dedicated** tier; available as an optional add-on for **Standard** and **Enterprise** tiers.

---

## 6. Commercial Pricing Schedule (1,000-Seat Fleet Reference)

*All figures below represent standard list pricing and a pilot-to-fleet commercial offer, subject to a mutually executed Order Form and Master Services Agreement (MSA). Volume discounts and multi-year pricing are available.*

| Offering | Seat Band | List Rate | Annual Total (USD) | Notes |
|---|---|---|---|---|
| **Guided Pilot (30–60 Days)** | 20 – 50 seats | Fixed fee | **$5,000** (100% credited to Year 1 fleet contract) | Audit-to-enforce rollout, policy tuning, weekly check-ins |
| **Standard Support** | Up to 250 seats | $6 / seat / month | From $18,000 / year (250-seat cap) | Business-hours SLA, ticket portal |
| **Enterprise Fleet (1,000 Seats)** | 1,000 seats | **$8 / seat / month** | **$96,000 / year** | 24×7 P1 SLA (1h), private Slack/Teams, 12-month LTS, Commercial License & indemnification |
| **Enterprise Fleet (Volume Tier, 1,001–2,500 Seats)** | 1,001 – 2,500 seats | $6.50 / seat / month | Custom | Tiered volume discount |
| **Dedicated Tier Upgrade** | 1,000+ seats | +$3 / seat / month | +$36,000 / year (at 1,000 seats) | 30-min P1 SLA, dedicated TAM, 18-month LTS, source-code escrow included |
| **Source-Code Escrow Add-On** | Any tier | Flat annual fee | **$4,500 / year** | Third-party agent fees & quarterly verified deposits (included in Dedicated) |

### Pilot-to-Fleet Contract Milestones

For enterprise evaluations starting with a 30–60 day pilot (20–50 seats, audit mode transitioning to enforce mode):
- Pilot fee ($5,000) is credited in full toward a 1,000-seat Enterprise annual agreement executed within 90 days of pilot start.
- Fleet rollout billing begins only upon mutual sign-off of agreed contract milestones (e.g., signed npm provenance release, independent security assessment report, and executed MSA/SLA).

---

## Contact

Commercial support, pilot scoping, and order forms: **`support@yadriworks.ai`**
