<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Exporting the policy to Sentinel: `secvelope policy export --sentinel`

One policy, written and accepted at a developer's terminal, can also be deployed to
the Sentinel control plane, so the same agent gets its verdicts locally
(`secvelope check`) and centrally (Sentinel `POST /v1/evaluate`).

`secvelope policy export --sentinel` converts the project's **accepted** policy into a
Sentinel policy definition. It is read-only: it never
changes `.secvelope`. Sentinel enforces only what it can express; every rule it cannot
express is listed in the export report and stays enforced locally by `secvelope check`.
Secvelope is a guardrail with signed evidence, not a sandbox, and the export does not
change that: Sentinel only sees the calls an agent sends to it.

```sh
secvelope policy export --sentinel [--project DIR] [--agent-id ID] [--environment ENV]... [--out FILE] [--json]
secvelope policy export --sentinel --check-corpus [--project DIR] [--agent-id ID] [--json]
```

## The flow

```sh
# 1. A person reviews .secvelope/policy.json and accepts it (terminal only).
secvelope policy accept

# 2. Export the accepted policy. The definition goes to stdout (or --out FILE, written 0600);
#    a summary of what mapped, what was added and what was dropped goes to stderr.
secvelope policy export --sentinel --agent-id claude-code --environment development --json --out export.json

# 3. Take the deployBody object from --json and deploy it as the body (editor role).
#    SENTINEL_KEY_HEADER is the "Name: key" API key header line of your Sentinel server.
node -e 'process.stdout.write(JSON.stringify(require("./export.json").deployBody))' > deploy.json
curl -X POST "$SENTINEL/v1/deploy" \
  -H "$SENTINEL_KEY_HEADER" -H 'Content-Type: application/json' \
  -d @deploy.json

# 4. The agent asks both before it runs a tool call: the local gate decides and records a
#    signed receipt; Sentinel decides centrally from the deployed definition.
echo '{"tool":"read","path":".env"}' | secvelope check
curl -X POST "$SENTINEL/v1/evaluate" -H "$SENTINEL_KEY_HEADER" -H 'Content-Type: application/json' \
  -d '{"agentId":"claude-code","toolName":"Read","toolInput":{"file_path":".env"}}'
```

Run the call only when both answers allow it. A local deny from a rule Sentinel was not
given is still a deny: the local verdict is never weakened by the central one.

## What the export reads, and when it refuses

- **Only the accepted policy.** The export makes the same check the gate makes: the
  digest recorded in `.secvelope/policy-accepted.json` must match `.secvelope/policy.json`.
  A policy edited and not yet accepted is refused with
  `SECVELOPE_EXPORT_POLICY_NOT_ACCEPTED` (next step: `secvelope policy accept`).
- **agentId.** `--agent-id ID`, otherwise the policy's `agentId`. It must match
  Sentinel's id rule (2 to 64 letters, digits and hyphens, starting and ending with a
  letter or digit), otherwise `SECVELOPE_EXPORT_AGENT_ID_INVALID`.
- **environmentScope.** One value per `--environment` (default `development`). Match it
  to the server's `SOE_ENVIRONMENT`: `development` when that is unset (the default chart),
  `local` on the local stack. A definition whose `environmentScope` does not contain the
  server's environment is denied with `Agent not authorized for environment`. The export
  summary says the same, and that in mode `audit` Sentinel only records, it does not block.
- **`--out FILE`** is written with mode 0600; a symbolic link at that name is refused
  (`SECVELOPE_EXPORT_OUT_UNSAFE`), never followed.
- **`--json`** prints `{definition, added, dropped, mapped, sourceDigest, provenance, deployBody}`;
  `deployBody` is the exact `POST /v1/deploy` body, with the definition inside.

## What maps

| Secvelope policy | Sentinel policy definition |
|---|---|
| `mode` | `mode`, as it is (audit stays audit: Sentinel records, it does not block) |
| `agentId` (or `--agent-id`) | `agentId` and `identity.allowedPersonas: [agentId]` |
| `identity.role` | `identity.role` (`Agent` when the policy has none) |
| — | `identity.authorityLevel: standard` (Sentinel subtracts only privilege escalation; the limits come from `dataAccess` and `toolActions`, as in Secvelope. `read-only` would deny Bash and Write outright) |
| `--environment` | `identity.environmentScope` |
| `dataAccess.readAllow`, `writeAllow` | the same lists, only the entries Sentinel can express without widening them: `X/**` (no wildcard in `X`), `**` and `**/*` (as `./**`) and a literal that is a file in the project; the rest is dropped, as are entries for a folder on this machine (absolute paths and `~/...`, such as the temp-folder grant `secvelope init` writes) (see below) |
| `dataAccess.readDeny`, `writeDeny` | the same lists |
| `hard.read`, `hard.write` | merged into `readDeny`, `writeDeny` |
| `toolActions.edit.denyPaths` | merged into `writeDeny` |
| `toolActions.allowed`, `denied` (and `hard.tools`) | `toolActions.allowed`, `denied` |
| `toolActions.bash.allow`, `deny` (and `hard.bash`) | `toolActions.bash.allow`, `deny` |

`hard` rules are blocked by the local gate even in audit mode; in Sentinel they are
ordinary denies, applied under the mode of the definition.

**Allow entries are roots in Sentinel.** Sentinel strips one trailing `/*` or `/**` from
each `readAllow` and `writeAllow` entry and treats the rest as a recursive root, resolved
against the agent's working directory (`./**` is the project root). So `src/*` (the files
directly in `src` here) would allow all of `src` there, and a literal folder name such as
`docs` would allow everything under `docs`. The export never widens an allow entry. It keeps:

- `X/**` with no wildcard in `X` (`src/**`, `./docs/**`, `a/b/**`), as it is;
- a pattern that covers the whole project (exactly `**` or `**/*`), as `./**`, reported under `mapped`;
- a literal with no wildcard that is a regular file in the project at export time (`README.md`).

Sentinel resolves each root with `path.resolve` and then follows symbolic links, so a kept root
must also be a clean path inside the project: no empty, `.` or `..` segment, and no symbolic
link on the way to it (a root that does not exist yet is kept when its deepest existing folder
is reached without one). The literal check is made at export time: export again after the
project layout changes (for example when an exported literal file becomes a folder or a link).

Everything else is listed under `dropped`, by pattern, and stays enforced locally only:

| Allow entry | Why it is dropped |
|---|---|
| `src/*`, a literal that is a folder (`docs`, `.`), a literal that does not exist yet | Sentinel would widen it to the whole folder |
| `src/*.md`, `src/**/*.js`, `a/*/c/**` | Sentinel ignores mid-path wildcards |
| `**/*.md`, `*.js`, `*` | Sentinel allow lists are directory roots; a pattern with no literal root cannot be expressed |
| `src/../**`, `../shared/**`, `src/./**`, `.//src/**`, `././src/**` | Sentinel resolves . and .. in an allow root |
| `vend/**` where `vend` is a symbolic link, a literal that is a link to a file | the allow root is a symbolic link; Sentinel would follow it |
| `X/**` when no project folder is given to check it against | cannot check the allow root without a project |
| a root with `%`, a backslash, or a Unicode form that is not NFC | Sentinel decodes %, backslash escapes and Unicode forms in an allow root |

Dropping an allow entry only narrows what Sentinel allows. The `mapped` counts are the
exported lists, without the dropped entries, and the summary names each dropped entry.
Deny lists are patterns in Sentinel (`**/.env*` works) and are exported unchanged.

## What is added

Sentinel refuses a deploy unless these exact patterns are present. The export adds each
one that is missing and lists it under `added`:

- `dataAccess.readDeny`: `**/.env*`, `**/credentials*`, `**/secrets*`
- `toolActions.bash.deny`: `rm -rf *`, `sudo *`

These can deny calls the local policy allows (for example `rm -rf build`, or reading
`src/secrets-helper.js`). Sentinel is stricter there, not looser.

## What is dropped, and stays local

Listed under `dropped`, with the reason. None of these is in the definition, so Sentinel does
not enforce them; `secvelope check` still does.

| Secvelope rule | Why it is not exported |
|---|---|
| `dataAccess.requireExplicitAllow` | not exported: Sentinel's deploy schema does not define this field; a path no list names is decided by Sentinel's own default |
| `dataAccess.allowCreate` | no Sentinel field; Sentinel does not separate creating a file from writing one |
| `dataAccess.readExceptions`, `writeExceptions`, `toolActions.bash.exceptions` | no exact-match exceptions in Sentinel; leaving them out makes Sentinel stricter |
| `dataAccess.agentState` | bound to folders on this machine |
| `toolActions.edit.allowPaths` | not exported: Sentinel's deploy schema does not define this field; Edit is decided by `writeAllow` there |
| `toolActions.api` (URL allow and deny lists) | not exported: Sentinel's deploy schema does not define this field; web fetches are not limited by URL by this export |
| `unknownTools` | no equivalent setting for a tool no list names |
| `subprocessPolicy` | no equivalent setting for commands Secvelope cannot fully check |
| `contentGuardrails` | Sentinel's content guardrails are a different model (its own detectors and settings); configure them on the Sentinel side if you want them there |
| `identity.authorityLevel` (when not `standard`), `environmentScope`, `allowedPersonas`, `dataClassification` | replaced as in the table above |
| rules from `secvelope allow --for DURATION` | Sentinel has no expiry for a rule, so a time-limited rule is not exported; it applies locally until it expires |
| Secvelope's built-in self-protection | added by the local gate itself, not written in the policy |

## Provenance

The definition carries only fields a deploy is known to accept (`schemaVersion`, `version`,
`agentId`, `mode`, `identity`, `dataAccess`, `toolActions`). The provenance is in the
`--json` report only: `sourceDigest` (and `provenance.policyDigest`) is the digest of the
accepted policy, the same `policyDigest` every local decision receipt records, so a
deployed definition can be traced to the policy and the receipts it came from.
`provenance.policyFileSha256` is the SHA-256 of the policy file bytes.

## Checking parity: `--check-corpus`

```sh
secvelope policy export --sentinel --check-corpus [--json]
```

decides a small fixed corpus (read `.env`, read `src/x.js`, write `drafts/x.md`,
`rm -rf /`, `sudo ls`, `git status`, an unlisted tool) with the local gate in the CLI
process, records nothing (no receipt, no journal), and prints each local verdict next to
the `POST /v1/evaluate` body that replays the same call against Sentinel. Verdicts can
differ where the export dropped a rule or added a mandatory deny, and where Sentinel's
pattern matching differs from Secvelope's; the corpus is how you find out before you rely
on the central verdict.
