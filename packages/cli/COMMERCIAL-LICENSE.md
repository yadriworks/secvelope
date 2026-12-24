# Commercial License

Secvelope is published under **AGPL-3.0-only** (see `LICENSE`). Policy definitions
under `policies/` and example adapters under `examples/` are licensed under
**Apache-2.0** (see `policies/LICENSE`, `examples/LICENSE`, and `NOTICE`).

## Written Confirmation: Unmodified Internal Use Under AGPL-3.0

**YadriWorks Inc. confirms that internal, unmodified use of Secvelope under
AGPL-3.0-only requires no commercial license.**

Specifically, an organization may deploy and run unmodified Secvelope across any
number of internal developer workstations, CI runners, build servers, or
internal agent fleets (including 1,000+ employee deployments) at no license fee
under AGPL-3.0-only, provided it complies with the standard license and
copyright notice terms of AGPL-3.0-only.

Running unmodified Secvelope internally does **not** trigger AGPL-3.0's source
disclosure obligation for your own repositories, prompts, agent code, or
internal applications that invoke the `secvelope` CLI over stdin/stdout or hooks.
See [docs/licensing-faq.md](docs/licensing-faq.md) for detailed scenarios.

## Uses That Require a Commercial License

A separate commercial license from YadriWorks Inc. is required only if you want
rights beyond AGPL-3.0-only, including:

- **Proprietary / closed-source distribution or OEM embedding:** Embedding,
  bundling, or redistributing Secvelope (or derivative works) inside a
  closed-source commercial product, appliance, or SDK without AGPL-3.0-only
  copyleft obligations.
- **Modified networked / SaaS offerings without AGPL source disclosure:**
  Running a **modified** version of Secvelope as a network service or SaaS
  offering for external users without making the modified corresponding source
  code available under AGPL-3.0-only (AGPL-3.0 Section 13).
- **Commercial warranties, indemnification, SLAs, and escrow:** Contractual
  enterprise support SLAs, IP indemnification, LTS maintenance guarantees, and
  source-code escrow (see [COMMERCIAL-SUPPORT.md](COMMERCIAL-SUPPORT.md)).

## What the commercial license covers

- Use of Secvelope (or derivative works) in closed-source or proprietary
  network services without AGPL-3.0-only's network source-disclosure
  requirement.
- Redistribution terms suited to OEM and embedded use.
- Optional commercial support SLAs, LTS windows, and source-code escrow per
  [COMMERCIAL-SUPPORT.md](COMMERCIAL-SUPPORT.md).

## What is available to license today

This repository contains the Secvelope enforcement engine, policy compiler and
command-line interface under AGPL-3.0-only. A commercial licence for the same
code is available on the terms above.

No release has been qualified yet: run reports carry `qualified: false`, the
packages are not published to a registry, and provenance is a local build. A
commercial agreement made before release qualification should say so.

## Contact

Commercial licensing and support inquiries: `support@yadriworks.ai`
