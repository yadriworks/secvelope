# Secvelope Release Policy & Support Window

This document defines the release lifecycle, provenance guarantees, SBOM artifacts, and support windows for `@yadriworks/secvelope-cli` and `@yadriworks/secvelope-core`.

## Versioning

Secvelope follows Semantic Versioning (`MAJOR.MINOR.PATCH`):

- **Pre-1.0 (`0.x.y`):** Minor releases may add policy schema fields, receipt fields, or CLI commands while preserving backward compatibility for existing receipt verification. Patch releases contain bug fixes and security fixes only.
- **1.0+ LTS lines:** Each `MAJOR.MINOR` release designated as LTS is supported on the schedule below.

## Support Window

| Release Track | Active Support (bug + security fixes) | Security-Only Maintenance | Total Support Window |
|---|---|---|---|
| Current Minor (`0.6.x`) | 6 months from release | 6 months after next minor | 12 months |
| Enterprise LTS (`1.x LTS`) | 12 months from release | 12 months after Active ends | 24 months |

### Security Patch Targets

- **Critical (CVSS >= 9.0 or Tier 1 bypass):** Patch release within 48 hours of confirmed report.
- **High (CVSS 7.0–8.9):** Patch release within 7 calendar days.
- **Medium / Low:** Included in the next scheduled minor or patch release (within 30 days).

## Runtime Requirements

- **Node.js:** `>=22.14.0` (Node.js 22 Active LTS or newer). Node.js 20 is end-of-life and is not supported.
- Linux and macOS support x86_64 and arm64. Tier 2 kernel confinement requires Linux.
- Native Windows x86_64 support is experimental. The Tier 1 CLI and receipt store need
  validation on both Windows CI jobs before general release. See the [setup guide](setup-guides.md#native-windows-limitations)
  for permission and durability limits and the [commercial support policy](../COMMERCIAL-SUPPORT.md#4-supported-versions--lts-support-window)
  for supported platforms.

## Signed Packages, Provenance & SBOM

1. **npm Provenance:** The 0.3.0 and 0.5.0 npm packages were built locally without provenance attestations. For releases with provenance, use GitHub Actions (`.github/workflows/release-npm.yml`, triggered manually via `workflow_dispatch`) using OIDC `id-token: write` and `npm publish --provenance --access public`. Evaluators can verify package provenance with:
   ```sh
   npm audit signatures
   ```
2. **CycloneDX 1.5 SBOM:** Every release generates a CycloneDX 1.5 JSON SBOM (`sbom.cdx.json`) via:
   ```sh
   node scripts/generate-sbom.js --out dist/sbom.cdx.json --tarball dist/yadriworks-secvelope-cli-0.6.1.tgz
   ```
   The shipped CLI has **zero third-party runtime dependencies** (only the bundled `@yadriworks/secvelope-core` package).
3. **Offline Verification:** Every tarball is assembled solely from tracked repository files by `scripts/pack-cli.js` and verified against forbidden paths and private-key patterns before release.
