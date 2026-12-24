# Enterprise security starter: local enforcement and signed receipts

For enterprise security and compliance teams. About 80% done: the strict `owasp-baseline` policy
in enforce mode, an offline setup guide, and one command that verifies the signed receipts and
exports the evidence.

**Honest scope.** Central fleet management is not built yet: there is no central policy
distribution, managed install, fleet inventory or cross-machine audit export
([KNOWN-ISSUES.md](../../KNOWN-ISSUES.md), ENT-3). What this starter gives you today is local and
offline enforcement on each machine, plus signed receipts you can verify offline.

## Quick start (under 1 minute)

From a clone of Secvelope, in the project to protect:

```sh
sh /path/to/secvelope/scripts/install.sh --profile enterprise --source /path/to/secvelope
export PATH="$HOME/.local/bin:$PATH"
sh .secvelope-starter/setup-enterprise.sh
```

Or with the one-line installer:

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/main/scripts/install.sh | sh -s -- --profile enterprise
```

The installer builds the CLI from this repository. The npm package for the CLI is `@yadriworks/secvelope-cli`.

## What is in this folder

| File | What it is |
|---|---|
| `policy.json` | The `owasp-baseline@rc3` policy: the coding-agent policy plus stricter denies (agent instruction files, publishing and data-sending commands, off-registry installs, private and metadata address fetches). |
| `setup-enterprise.sh` | Initializes with `--template owasp-baseline --mode enforce`, copies this folder's files to `.secvelope-security/`, runs the evidence command. |
| `offline-setup.md` | How to install on a machine without internet access. |
| `verify-and-export.sh` | `secvelope verify`, the OWASP policy test and `secvelope policy export --sentinel`, written to `secvelope-evidence/` with the verification cut. |

## Evidence and its limits

- `secvelope verify` detects damage to the receipt chain. It does not detect a rewrite by someone
  who holds this machine's key: keep `cut.json` outside the project and check with
  `secvelope verify --expected-cut cut.json`.
- The signing key sits in `.secvelope/store`, readable by the agent's user, so receipts are local
  proof, not independent audit evidence (ENT-2).
- Scripts the agent writes and then runs are recorded, not contained (ENT-1).

## License and support

Secvelope is open source under AGPL-3.0 (see [`LICENSE`](../../LICENSE)). Commercial licensing (including proprietary or closed-source integration) and commercial support require YadriWorks Inc. — reach out to `support@yadriworks.ai`.
