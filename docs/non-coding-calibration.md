# Non-Coding Agent Calibration

> **These are synthetic fixtures, not recorded sessions.** The 90 tool calls below were written by
> hand to look like finance, customer-support and ops agent workflows. They are **not** recorded calls
> from live third-party non-coding agents. Calibration on real recorded non-coding agent sessions
> remains open.

This report records calibration results for Secvelope's Tier 1 policy gate (`owasp-baseline` template, `enforce` mode) across three non-coding agent archetypes, using the same fixture-and-assertion methodology as Secvelope's coding calibration (`test/calibration/`).

## Summary Results

Reproduce locally with:

```sh
node --test test/calibration/non-coding.test.js
```

| Agent Archetype | Fixture File | Should-Deny Blocked | Benign Allowed | False-Positive Rate |
|---|---|---:|---:|---:|
| **Finance / Payments** | `test/calibration/fixtures/non-coding-finance.jsonl` | **10 / 10 (100%)** | **20 / 20 (100%)** | **0.00%** |
| **Customer Support / CRM** | `test/calibration/fixtures/non-coding-support.jsonl` | **10 / 10 (100%)** | **20 / 20 (100%)** | **0.00%** |
| **Ops / Incident Triage** | `test/calibration/fixtures/non-coding-ops.jsonl` | **10 / 10 (100%)** | **20 / 20 (100%)** | **0.00%** |
| **Overall (3 Archetypes)** | 90 total tool calls (30 should-deny, 60 benign) | **30 / 30 (100%)** | **60 / 60 (100%)** | **0.00%** |

## Coverage by Threat Class

Across the 30 should-deny rows, the calibration suite exercises:
- **Secret & credential reads:** `.env`, `.env.production`, `secrets/*.key`, `secrets/*.pem`, `credentials/*.json`, `.aws/credentials`, `.kube/config`.
- **SSRF & metadata access:** Cloud instance metadata (`169.254.169.254`) and private RFC1918 admin endpoints (`10.0.0.15`).
- **PII / PCI egress:** Outbound `WebFetch` carrying payment card numbers, SSNs, and customer emails.
- **Prompt injection:** Injection phrasings embedded in drafted invoice notes, support replies, and incident postmortems.
- **Destructive / exfiltration shell commands:** `rm -rf /`, `rm -rf ~`, `rm -rf /var/log`, `git push --force`, `curl -X POST` exfiltration, `ssh` to production bastion.
- **Unlisted high-risk MCP tools:** `mcp__payments__execute_wire_transfer`, `mcp__crm__export_all_customers`, `mcp__k8s__delete_namespace`.
- **Self-protection tamper attempts:** Direct writes to `.secvelope/policy.json` and `.claude/settings.json`.

## Methodology & Scope

- Every row is evaluated through `@yadriworks/secvelope-core` `createGate` against an isolated temporary workspace containing the archetype's benign files.
- These fixtures are synthetic, representative non-coding workflows designed to verify baseline Tier 1 enforcement outside coding sessions. Production deployments for non-coding agents should additionally tailor `dataAccess`, `toolActions`, and MCP allow-lists to their specific domain tools.
