<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Data Handling, Retention, and Log Rotation

This document describes what data Secvelope stores locally, what leaves the machine (none by default), how sensitive data is redacted, how to rotate logs and prune operational artifacts without breaking cryptographic receipt verification, and how to purge project state.

## 1. Zero-Telemetry Default

Secvelope operates **100% locally by default**:

- No background telemetry, crash reporting, analytics, or phone-home requests are sent during `secvelope init`, `secvelope check`, `secvelope gate`, `secvelope run`, `secvelope verify`, or `secvelope observe`.
- Connecting a project to Sentinel enables optional metadata uploads with `secvelope sync`. See the upload scope below.
- [Model-assisted drafting](policy-drafts.md) sends the instruction, format guidance and candidate target names to the selected provider. A remote provider can receive sensitive names you include. The built-in file grammar works offline.
- The [kernel preview](policy-drafts.md#allow-https-for-one-run) defaults to offline execution. An explicit `--egress-allow` option lets a proxy-aware workload send data to an approved HTTPS host. Choose destinations that may receive the data the workload can read.
- These defaults describe Secvelope. A separately launched agent may have its own network access.

## 2. Local Data Stored in `.secvelope/`

All project-scoped state lives under `<project>/.secvelope/` with owner-only permissions (`0700` directories, `0600` files):

| Path | Contents | Sensitivity / Notes |
|---|---|---|
| `.secvelope/policy.json` | Active policy rules and mode (`audit` or `enforce`) | Configuration; no secrets |
| `.secvelope/policy-accepted.json` | SHA-256 digest and accepted policy snapshot | Drift detection |
| `.secvelope/config.json` | Project binding, stream ID, and local service config | No credentials |
| `.secvelope/store/receipts/` & `segments/` | Ed25519-signed, hash-chained tool decision receipts and sealed segment manifests | Cryptographic audit trail |
| `.secvelope/store/` keys | Project Ed25519 receipt signing key | Owner-only (`0600`); never committed to git |
| `.secvelope/service.log` | Local loopback gate daemon stderr/lifecycle log (JSON lines) | Operational log; rotatable via `secvelope retention rotate` |
| `.secvelope/reports/` | Offline verification cut hints (`receipt-*.cut.json`) and rotated logs (`reports/logs/`) | Operational artifacts; prunable via `secvelope retention prune` |
| `.secvelope/runs/` | Kernel-confined workload run records and event streams (`.ndjson`) | Operational artifacts; prunable via `secvelope retention prune` |
| `.secvelope/tally.json` & `tally-shown.json` | Derived per-session allow/deny counters | Derived cache |
| `.secvelope/remote.json` & `upload/` | Optional Sentinel endpoint metadata and upload checkpoint | Only created if `secvelope connect` is used; credentials live in the OS Keychain, not in `remote.json` |

Secvelope writes `.secvelope/.gitignore` (`*`) so local receipts, keys, and logs are ignored by Git by default.

## 3. PII and Secret Redaction

- **Error and diagnostic redaction:** CLI error paths pass through `packages/cli/lib/redact-error.cjs`, stripping credentials, tokens, and unsafe control characters before output or logging.
- **Content guardrails:** In `enforce` mode, built-in guardrails inspect outbound-capable tool calls for personal data (PII) and secret-file reads (`.env`, SSH keys, cloud credentials) and block them before execution.
- **Receipt records:** Decision receipts record the decision outcome (`allow` / `deny`), rule ID, OWASP mapping, decision class, tool category, timestamp, and cryptographic hash/signature. File contents and environment variable values are never recorded in receipts.
- **No credential echoing:** CLI argument validation refuses to echo unrecognized values back to stderr/stdout in case a caller passed a secret or token.

## 4. Retention and Log Rotation Controls

### Built-In Receipt Segment Bounds

The receipt store automatically bounds active segments in `packages/core/src/receipts/segments.js`:

- Maximum **1,000 records** per segment
- Maximum **6.5 MiB (6,815,744 bytes)** per segment
- Maximum **31 day files** per segment

When a segment reaches capacity, Secvelope writes an Ed25519-signed seal (`NNNNNN.seal`) chained to the previous seal's SHA-256 digest and opens the next segment.

### CLI Retention Commands (`secvelope retention`)

Use `secvelope retention` to inspect disk usage, rotate logs, prune expired operational artifacts, and archive receipts safely:

```sh
# Inspect storage usage across receipts, logs, cut hints, and kernel runs
secvelope retention status --json

# Rotate .secvelope/service.log when it exceeds 10 MiB, keeping 5 rotated copies
secvelope retention rotate --max-log-mb 10 --max-log-files 5

# Preview what would be pruned older than 90 days (no files modified)
secvelope retention prune --max-age-days 90 --dry-run

# Prune operational artifacts older than 90 days and create a verified receipt archive
secvelope retention prune --max-age-days 90 --archive-sealed --archive-dir /var/backups/secvelope
```

### Cryptographic Chain-Integrity Guarantee

Signed receipt segments under `.secvelope/store/` are hash-chained from genesis (Segment 1) through the current open segment. `secvelope verify` validates the full chain from genesis.

- `secvelope retention prune` **never deletes live receipt files or sealed segments in place**, so `secvelope verify` remains valid after every rotation or prune run.
- Operational artifacts that do not affect receipt verification (rotated `service.log` archives, superseded cut hints while always keeping the newest cut hint, and expired kernel run logs under `.secvelope/runs/`) are pruned according to `--max-age-days`.
- When `--archive-sealed` is specified, Secvelope writes a `0600` `.tar.gz` archive **outside the project directory** (defaulting to `~/.secvelope/archive`, or `--archive-dir`), extracts it into a private temporary directory, verifies it offline with `verifySegments`, and removes the tarball if verification fails.

## 5. Opt-In Sentinel Upload Scope

When an organization explicitly opts in via `secvelope connect` and `secvelope sync`:

- **Uploaded:** Decision metadata only — event ID, timestamp, project/device/developer labels, decision outcome (`allow` / `deny`), rule ID, policy digest, and OWASP mapping.
- **Never uploaded:** Source code, file contents, prompts, command arguments, file paths, environment variables, or local signing keys.
- **Credentials:** Connection tokens are stored in the OS Keychain (macOS Keychain) or supplied via environment variable / stdin; they are never written in plaintext to `.secvelope/remote.json`.
- **Disconnecting:** Run `secvelope disconnect` at a terminal to remove the connection configuration and delete the stored credential.

## 6. Deletion, Purging, and Offboarding

- **Remove hooks and stop daemon (keep audit receipts):**
  ```sh
  secvelope remove
  ```
- **Archive, verify, and permanently delete `.secvelope/`:**
  ```sh
  secvelope remove --purge
  ```
  `secvelope remove --purge` requires interactive human confirmation at a terminal, writes a verified archive of `.secvelope/store/` and `.secvelope/reports/` to `~/.secvelope/archive/`, and only deletes `.secvelope/` after offline verification succeeds.
- **Complete archive erasure:** After transferring or expiring archives per your organization's retention schedule, permanently delete the corresponding tarball(s) under `~/.secvelope/archive/` (or your configured `--archive-dir`).
