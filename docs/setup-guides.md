<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Setup guides: four tracks

Secvelope checks an AI agent's tool calls against a local policy and signs a receipt for every
decision. It is not tied to one agent: Claude Code is wired natively through its hooks, and every
other agent reaches the same gate through `secvelope check`, the in-process server SDK, or the HTTP
sidecar. Pick the track that matches your agent.

| Track | For | How calls reach the gate |
|---|---|---|
| [1. Claude Code](#track-1-claude-code) | Claude Code sessions | Native `PreToolUse` hook written by `secvelope init` |
| [2. Other coding agents](#track-2-other-coding-agents-cursor-codex-aider-windsurf) | Cursor, Codex, Aider, Windsurf and similar | `secvelope check`, `examples/shell/secvelope-guard.sh`, subfolder discovery |
| [3. General-purpose agents running locally](#track-3-general-purpose-agents-running-locally) | OpenClaw, local Python, Node, shell and MCP agents | `secvelope check`, typed argument rules, HTTP method rules, `approval-required` |
| [4. Third-party, backend and enterprise agents](#track-4-third-party-backend-and-enterprise-agents) | Server-side and multi-tenant agents, fleets, SIEM | HTTP sidecar, in-process `server-sdk`, fleet baselines, OTLP, signed export |

### Native Windows limitations

Native Windows support is experimental. Run Secvelope in a private project folder. Restrict
access to the project, its `.secvelope` state, and any local bundle using Windows ACLs.
Secvelope does not verify those ACLs. Node reports synthetic POSIX permission bits on
Windows, so Secvelope cannot use them to confirm file ownership or privacy. The agent-state
profile requires a POSIX user ID and remains unbound when none is available.

Secvelope flushes file contents on Windows. It cannot separately flush the containing
directory, so a power loss can leave a rename or a new directory entry uncommitted.
Kernel confinement requires Linux. Claude Code command hooks and the shell tests
require Git for Windows. For a custom Git installation, set
`CLAUDE_CODE_GIT_BASH_PATH` to the absolute path of its `bash.exe`. The hook checks
tool requests. Its Bash rules do not provide a PowerShell command parser.

## Install once (all tracks)

From a clone of this repository, with Node.js 22.14 or newer:

```sh
npm ci --ignore-scripts
node scripts/pack-cli.js ./dist
npm install --global --offline --ignore-scripts --no-audit --no-fund ./dist/yadriworks-secvelope-cli-0.3.0.tgz
secvelope --version
```

Or use the one-line installer, which installs the CLI and sets up a starter profile:
`curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/main/scripts/install.sh | sh -s -- --profile developer`
(profiles: `developer`, `team`, `enterprise`). Use the scoped package `@yadriworks/secvelope-cli` for npm installs.

## Track 1: Claude Code

One command in the project sets up the policy, the keys, the local gate and the Claude Code hooks:

```sh
cd your-project
secvelope init                 # detects Claude Code and wires its PreToolUse hook; enforce by default
secvelope status               # shows the mode, the policy and the hook state
```

From a clone, the installer does the same in one line, offline:
`sh scripts/install.sh --profile developer --source .`

To try it without blocking, start with `secvelope init --mode audit`, then run `secvelope enforce`
to turn blocking on. Details: [claude-code.md](claude-code.md).

## Track 2: Other coding agents (Cursor, Codex, Aider, Windsurf)

Native adapters for these agents are not included. Their tool calls are checked wherever you
control the code that runs them, for example a wrapper script or an MCP server you give the agent.
Without `--template`, `secvelope init` installs the built-in `default` policy for general agents
when Claude Code is not detected.

```sh
cd your-project
secvelope init --no-hooks                                   # once per project: policy, keys and local gate, no Claude Code hook
echo '{"tool":"read","path":"src/app.py"}' | secvelope check # exit 0: allowed
echo '{"tool":"read","path":".env"}' | secvelope check       # exit 2: denied, one sentence on stderr
examples/shell/secvelope-guard.sh -- npm test                # runs npm test only if the gate allows it
```

**Subfolder discovery.** When `--project` is omitted, `secvelope check`, `secvelope status`,
`secvelope verify` and other project commands walk up from the current folder to the nearest
`.secvelope/` project, stopping strictly before `$HOME` and `/`. An agent working in
`your-project/packages/api/` is checked against `your-project`'s policy without `--project`.

`secvelope check` sees only the calls routed through it: what an agent does with its own built-in
tools is not checked. Call shapes and exit codes: [any-agent.md](any-agent.md).

## Track 3: General-purpose agents running locally

Local general-purpose agents (OpenClaw, Python, Node, shell or MCP agents) send each tool call to
`secvelope check` from their tool executor, before the tool runs.

```sh
cd your-agent-project
secvelope init --template default --no-hooks
echo '{"tool":"mcp","server":"payments","name":"charge","arguments":{"amount":100}}' | secvelope check --json
echo '{"tool":"fetch","url":"https://api.stripe.com/v1/charges","method":"POST"}' | secvelope check --json
```

Exit codes: `0` allow, `2` deny, `3` approval required.

The built-in `default` policy allows the common file and shell tools; an MCP tool such as
`mcp__payments__charge` is denied with `UNKNOWN_TOOL_DENY` until the policy names it in
`toolActions.allowed`, and `POST` is denied with `API_METHOD_NOT_ALLOWED` until the policy allows it.

**Typed argument rules, HTTP methods and approvals** are policy settings in
`.secvelope/policy.json`. For example, allow `POST` to one API, bound a charge amount, and require a
person's approval above 500:

```json
"toolActions": {
  "api": { "allow": ["POST https://api.stripe.com/v1/*"], "allowedMethods": ["GET", "HEAD", "POST"] },
  "argumentRules": [
    { "tool": "mcp__payments__charge", "argument": "amount", "min": 1, "maxAmount": 5000 },
    { "tool": "mcp__payments__charge", "argument": "amount", "action": "approval-required", "maxAmount": 500 }
  ]
}
```

After editing `.secvelope/policy.json`, a person runs `secvelope policy accept` at a terminal to
review and record the change; until then calls are denied with `POLICY_CHANGED_OUTSIDE_SECVELOPE`.

**Human approval flow:**

```sh
secvelope approve APPROVAL_ID                                   # a person approves; prints a single-use token
echo '{"tool":"mcp","server":"payments","name":"charge","arguments":{"amount":750}}' \
  | secvelope check --approval-token TOKEN --json               # exit 0 once, for that approved call
secvelope verify                                                # the signed receipt chain, including approval-required decisions
```

The approval id comes from the `approval-required` answer (`--json` includes `approvalId`).
An optional `approvals.webhookUrl` in the policy notifies a webhook when an approval is pending.

## Track 4: Third-party, backend and enterprise agents

### Local control plane

On one machine, the local control plane prepares the kernel runtime, initializes the project and
turns on enforcement:

```sh
secvelope setup      # prepares the owned kernel runtime (Colima on macOS, Docker on Linux)
secvelope init       # initializes .secvelope in the project
secvelope enforce    # blocks what the policy denies
```

`secvelope local up|status|stop|demo --bundle DIR` runs a trusted Secvelope local bundle that is
already on this machine (`DIR` holds `bundle.json`); starting a stack is not protection by itself.


### Multi-tenant HTTP sidecar

The sidecar can operate without a local or cloud control plane. It reads policy files
from disk. Your trusted tool executor sends a proposed call for evaluation and
dispatches that exact call only after an explicit allow in enforce mode. Stop on
denial, timeout or an invalid response. [Try the support example](../examples/node/support-desk.mjs).

The built-in listener uses HTTP on loopback by default. It does not inspect
outbound HTTPS requests. Keep it private. If the executor is on another host,
use an authenticated TLS proxy or service mesh. Bind tenant selection to the
authenticated caller in your application. The shared bearer token authenticates
access to the sidecar and does not identify a tenant.

A third-party agent needs a blocking hook, a configurable tool endpoint or another
route you control. A direct API call can bypass a standalone sidecar. Project
Trust View and the sidecar's decision store are separate. For filesystem controls
on a launched process and its descendants, see the [Linux kernel preview](kernel.md).

Each tenant has its own policy: `tenants/<tenant>/policy.json` or `tenants/<tenant>.json`.

```sh
mkdir -p tenants/acme
cp packages/cli/lib/templates/owasp-baseline.json tenants/acme/policy.json
export SECVELOPE_SIDECAR_TOKEN="$(openssl rand -hex 32)"           # required: the sidecar refuses to start without a token
secvelope sidecar --port 8080 --tenants-dir ./tenants          # listens on 127.0.0.1:8080
```

Send a tool call for a tenant:

```sh
curl -s -X POST http://127.0.0.1:8080/v1/tenants/acme/evaluate \
  -H "authorization: Bearer $SECVELOPE_SIDECAR_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"toolName":"Read","toolInput":{"file_path":".env"}}'
```

The sidecar requires a bearer token by default. Give it the token in `SECVELOPE_SIDECAR_TOKEN`,
in the variable named by `--token-env NAME`, or with `--token TOKEN` (an environment variable keeps
the token out of the process list). Every request, `/health` included, must then send
`Authorization: Bearer <token>`; a missing or wrong token gets HTTP 401. Without a token the sidecar
exits with `SIDECAR_TOKEN_REQUIRED`. `--allow-unauthenticated` starts it without a token, for local
development only.
`--store-file FILE` shares decision counters across processes.

### In-process server SDK

For a Node.js backend, the SDK evaluates calls in process, with no per-call process spawn:

```js
const fs = require('node:fs');
const sdk = require('@yadriworks/secvelope-cli/lib/server-sdk.cjs'); // from a clone: ./packages/cli/lib/server-sdk.cjs
const policy = JSON.parse(fs.readFileSync('packages/cli/lib/templates/owasp-baseline.json', 'utf8'));
const gate = sdk.createServerGate({ policy, root: process.cwd(), tenantId: 'acme' });
const result = await gate.evaluate({ toolName: 'Read', toolInput: { file_path: '.env' } });
console.log(result.decision, result.code);
```

### Fleet baseline, OTLP SIEM and signed offline verification

```sh
secvelope fleet keygen --out-dir ./fleet-keys                                   # signing key pair for baselines
secvelope fleet sign-policy --policy policy.json --key ./fleet-keys/fleet-signing-private.pem --out baseline.json
secvelope fleet verify-policy --bundle baseline.json --public-key ./fleet-keys/fleet-signing-public.pem
secvelope init --no-hooks --accept-policy baseline.json --public-key ./fleet-keys/fleet-signing-public.pem   # headless enrollment on a baseline
secvelope fleet enroll --registry ./registry.json
secvelope fleet status --registry ./registry.json
```

Stream decisions to a SIEM as OTLP/HTTP JSON by setting `SECVELOPE_OTLP_ENDPOINT` (off by default;
`SECVELOPE_OTLP_HEADERS` or `SECVELOPE_OTLP_BEARER_TOKEN` for authentication).

Export signed receipts and verify them offline with the standalone verifier, which needs no
Secvelope install:

```sh
secvelope export --signed --out evidence.json
node packages/cli/bin/secvelope-verify-standalone.cjs evidence.json
secvelope retention status                                     # disk use of .secvelope/
```

`secvelope keys rotate` rotates the project receipt signing keys, which live in
`.secvelope/store/keys`, while keeping the chain continuous. `SECVELOPE_KEY_DIR` (or
`secvelope export --signed --key-dir DIR`) names a separate directory holding an external Ed25519
key pair (`ed25519-private.pem`, `ed25519-public.pem`) that signs the exported evidence bundle;
it does not move or replace the project receipt keys.

## Honest limits

Every track checks only the calls an agent routes through the gate. See
[KNOWN-ISSUES.md](../KNOWN-ISSUES.md) and the [threat model](threat-model.md).
