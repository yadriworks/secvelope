<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# MCP servers: `secvelope mcp`

```
secvelope mcp protect NAME|--all [--yes] [--project DIR] [--json]
secvelope mcp unprotect NAME [--project DIR] [--json]      (terminal only)
secvelope mcp trust NAME [--project DIR] [--json]          (terminal only)
secvelope mcp list [--project DIR] [--json]
secvelope mcp test NAME [--project DIR] [--json]
```

Secvelope puts a gateway between Claude Code and a **local (stdio) MCP server**. The server keeps its
name, so the agent's tool names (`mcp__<server>__<tool>`) do not change. Claude Code starts
`secvelope mcp proxy`, and the proxy starts the real server.

## What is covered in this version

- **Stdio servers only.** These are servers that Claude Code starts as a local command, configured in the
  project's `.mcp.json` (project scope), in your user configuration (user scope), or under this project
  in `~/.claude.json` (local scope). User and local entries are changed only through the claude CLI
  (`claude mcp add-json -s user|local`, `claude mcp remove -s user|local`).
- **Remote servers stay direct and ungated.** `http`, `sse` and `url` servers, including remote
  servers that sign in with OAuth, are not routed through the gateway. `secvelope mcp list` and
  `protect` print `! <name> remote server: direct, not gated (stdio/local only)`. The Claude Code
  hook still sees their tool calls by name, like any other tool call (see the policy below).
- **macOS only.** Secrets go to the macOS Keychain. On other systems `protect` refuses, and the
  servers stay direct.

## What `protect` does

1. It reads the server's entry. Each secret moves to the macOS Keychain: env values whose names
   contain KEY, TOKEN, SECRET, PASSWORD, PASS or CREDENTIAL, URLs with a user and password, and
   secret-looking `NAME=value` and `--token VALUE` arguments. The original entry is kept in
   `.secvelope/mcp/<name>.json` (folder mode 0700, file mode 0600), with a Keychain placeholder in
   place of each secret.
   - **A postgres password.** In a `postgres://` or `postgresql://` URL argument, only the password
     moves to the Keychain (as `PGPASSWORD`), and the record keeps the URL without it. When the proxy
     starts the server, it passes the password in the server's environment as `PGPASSWORD` and puts
     the password-free URL on its command line; node-postgres and libpq read `PGPASSWORD` when the URL
     has none. Protect prints `ok <name>: the database password is passed as PGPASSWORD; …`.
   - **Any other secret argument** (`--token VALUE`, `NAME=value`, another URL with a password) has to
     be on the server's command line when it runs. Protect prints
     `! <name> takes a secret on its command line: visible to same-user processes while it runs`.
   - **A version pin** is taken for the server (see "Pinning upstream servers" below), before its
     tools are listed.
2. It points the client entry at `secvelope mcp proxy --server NAME --project DIR`, with no env. Your
   MCP configuration then holds no secret.
3. It lists the server's tools, sending only `initialize` and `tools/list`; no tool is called. To do
   this it starts the server, but it never downloads one: npm-based servers are started with
   `npm_config_offline=true`, so a server that is not installed yet is reported as not listed.
4. It writes one allow entry, `mcp__<server>__<tool>`, for each tool you keep:
   - by default, the tools the server marks `readOnlyHint: true`;
   - the other tools only when you confirm them at the terminal. `protect NAME` asks one y/N
     question. `protect --all` asks one summary question: `y` keeps the read-only tools, `a` keeps
     every listed tool, and anything else changes nothing.

   Without a terminal, or with `--yes`, only the read-only tools are kept. A server-wide
   `mcp__<server>__*` entry (an earlier `secvelope init` wrote one per configured server) is replaced
   by these exact entries. That narrows
   the policy, so it needs no terminal. Allow entries that you wrote yourself are kept.

   Running `protect` again on a protected server lists its tools again and asks again about the ones
   not yet allowed.

A tool annotation is a hint from the server, not a guarantee: `readOnlyHint` only decides what
`protect` keeps by default. Read the tool names in the summary before you answer.

## What the gateway checks

Every `tools/call` goes to this project's gate service. It uses the same `POST /evaluate` route, the
same policy and the same signed receipts as the Claude Code hook. The call is checked as
`mcp__<server>__<tool>` with its arguments:

- the tool must be named in `toolActions.allowed`. Both shipped templates deny MCP tools that the
  policy does not name (`claude-code`: `"unknownTools": {"mcp": "deny", "other": "audit"}`;
  `owasp-baseline`: `"unknownTools": "deny"`);
- arguments are checked by the content guardrails (the listed prompt-injection and unsafe-content
  phrasings, and personal data, because an MCP call can send data off the machine);
- path-like and secret-keyword strings in the arguments are checked against the read and write
  deny lists (for example, a `path` argument naming the project's `.env`);
- a call the gate denies never reaches the server. The client gets a tool result marked `isError`
  that names the rule and the receipt. That text never contains a command for the agent to run;
- `tools/list` answers are cut down to the tools the gate would allow, page by page.

Whatever cannot be checked is denied: an unreachable gate, an invalid answer, a malformed or
oversized message, or a message that names one key twice. The proxy writes only MCP protocol frames
to stdout and logs everything else on stderr.

In **audit mode** (`secvelope init --mode audit`; a new project starts in enforce), these denies are recorded but not blocked. The
call goes through, the receipt says it would have been denied, and the session tally counts it.
Every call is still recorded. `secvelope enforce` turns the denies into blocks.

The shipped templates also deny commands that would undo the gateway or read its secrets:
`claude mcp add`, `claude mcp add-json`, `claude mcp remove` and `claude mcp serve`, the Keychain
readers `security find-generic-password`, `security dump-keychain` and `secret-tool`, and the
synthetic `secvelope-profile__*` tool names. A server profile records its own decisions under
`secvelope-profile__*`, so the policy denies those names.

## What it does not check

- Tool **results** are passed back unchanged and are not inspected.
- The version pin says only that the same version starts every time (trust on first use). It does
  not say who published that version, and a changed tool description is not flagged.
- Only the tool name and the argument strings are checked. There are no per-tool argument rules yet.
- Remote servers (above) are not routed.

## Labels

`secvelope mcp list`, `secvelope status` and `secvelope init` show one label per server, made of these
parts and nothing more:

| Part | Shown when |
|---|---|
| `custody at rest` | protect moved at least one secret of the server to the Keychain |
| `version pin (trust on first use)` | the server is pinned to an npm version or an entry file's hash (`no version pin` otherwise) |
| `SQL read-only` | the server is a postgres server, so the postgres profile applies |
| `tool calls gated` | unlisted MCP tools are denied (`unknownTools` `mcp: "deny"`), protect listed the server's tools, and the policy is in enforce mode |
| `tool calls recorded only` | otherwise: each call is checked and recorded, and only the postgres profile blocks |

A remote server is labelled `direct, not gated (stdio/local only)`, and a stdio server that is not
protected `direct, not gated`. For example: `custody at rest · version pin (trust on first use) · SQL
read-only · tool calls gated`. `secvelope status` and `secvelope init` show this project's servers (its
`.mcp.json`, its local scope, and any server it protected); `secvelope mcp list` also shows user-scope
servers it has not protected.

## Keychain custody: at rest only

Keychain custody is **at rest only**. The Keychain keeps a server's secrets out of its configuration files
while the server is not running. While it runs, the server holds them as any program holds its
configuration:

- secrets passed in the environment, `PGPASSWORD` included, are visible to same-user processes:
  `ps eww <pid>` prints a process's environment;
- secrets the server takes as arguments are visible to every process on the machine in `ps` output
  (protect warns about these, above).

The Keychain is **cooperative custody for the same OS user**. It keeps secrets out of `.mcp.json`,
out of `~/.claude.json`, out of the proxy's command line and out of the agent's file reads (the
templates deny reading `.secvelope/**`). It is not a boundary against another program that runs as
you: a program that runs as you and can use your unlocked login keychain can read these items, just
as it could have read the plain-text entry before. Secvelope writes each item with `security -i`, so the
value never appears on a command line, and the proxy reads it back when the client starts it.

**The Keychain ACL.** Items are created without `-A` and without `-T`, so the tool that created them,
`/usr/bin/security`, is their trusted reader. Any process you run can call that tool, so
`security find-generic-password -s <service> -a <account> -w` prints the secret without a dialog
while the keychain is unlocked. The live acceptance test (`test/mcp-real.test.js`) does exactly this
from a second process to show it. The templates deny that command to the agent's Bash tool, but that
is a policy rule, not a property of the Keychain.

A locked keychain or a missing item stops the server from starting, and the reason is logged on
stderr. `secvelope mcp unprotect NAME` (terminal only) puts the recorded entry back. It asks before it
writes any secret back as plain text.

## Removing the CLI

Run `secvelope remove` (or `secvelope mcp unprotect NAME` for each server) before
`npm rm -g @yadriworks/secvelope-cli`. After `npm rm -g` without `secvelope remove`, stale `.mcp.json`
proxy entries break MCP servers: each routed server still starts `secvelope mcp proxy`, which is gone,
so it does not start. The same holds for routed entries in user or local scope. The original entries
stay in `.secvelope/mcp/<name>.json` and their secrets in the Keychain, so the recovery guide has a
`remove` fallback: [Remove Secvelope when the CLI is already gone](recovery.md#remove-secvelope-when-the-cli-is-already-gone)
reinstalls the CLI to run `secvelope remove`, or restores each entry by hand.

## `secvelope mcp test NAME`

This command checks one server against this project's policy in process, without receipts and
without the service:

- each tool the server lists, and each `mcp__<server>__<tool>` that the policy names, is shown as
  `allowed`, `denied` (a deny rule) or `unknown` (not named, so the `unknownTools` setting decides);
- on a tool that the policy allows, an argument holding a listed injection phrasing is checked, and
  so is an argument naming the project's `.env`. Both must be denied;
- a tool name that the policy does not list must be denied.

Only `initialize` and `tools/list` are sent to the server. No tool is called, so a database behind
the server is never touched.

`secvelope policy test --owasp` also sends the MCP cases to the running gate, with a signed receipt
for each one. These are the probes marked `surface: mcp` in
`packages/cli/lib/standards/owasp-probes.json`. A policy from an earlier template version
(`claude-code@2`, `owasp-baseline@rc2` or older) does not carry these rules. For that policy the
report says that its MCP probes were not sent.

## Postgres servers: four layers

An MCP server that runs SQL can change data. The reference server,
`@modelcontextprotocol/server-postgres` (deprecated, still installable at 0.6.2), wraps each call in
`BEGIN TRANSACTION READ ONLY`. It sends the whole string as one simple query, so
`COMMIT; DELETE FROM t` ends the read-only transaction and then deletes.

Secvelope gives you three layers. A fourth, a read-only role, is yours to add, and it is the only hard
guarantee.

| Layer | What it stops | What it does not stop |
|---|---|---|
| 1. The postgres profile (Secvelope) | Every call that is not one read-only statement (list below) | Side effects inside your own functions; SQL it cannot see |
| 2. `PGOPTIONS=-c default_transaction_read_only=on` (Secvelope injects it) | Writes from a single string, such as the `COMMIT; DELETE` escape | A later call that runs `SET default_transaction_read_only = off` on the same pooled session (layer 1 refuses that `SET`) |
| 3. A SELECT-only database role (**recommended**) | Every write, whatever the SQL says | Reads the role is allowed |
| 4. A read replica | Every write to the primary | Load on the replica |

### Layer 1: the profile

The profile keys on the call, not on the package. Any `tools/call` named `query` whose arguments
hold `sql` may run exactly one statement that starts with `SELECT`, `EXPLAIN`, `SHOW`, `VALUES` or
`WITH`. A single trailing `;` is allowed. The profile refuses:

- more than one statement (`COMMIT; DELETE FROM t`, `SELECT 1; SELECT 2`);
- transaction and session control: `BEGIN`, `COMMIT`, `ROLLBACK`, `SET`, `RESET`, `DISCARD`;
- `EXPLAIN ANALYZE`, which runs the statement it explains;
- data-modifying CTEs (`WITH d AS (DELETE ... RETURNING *) SELECT ...`) and any `INSERT`, `UPDATE`,
  `DELETE`, `MERGE`, `TRUNCATE` or DDL anywhere in the statement;
- `SELECT ... INTO`, row locks (`FOR UPDATE`, `FOR SHARE`), `DO` blocks, `CALL`, `COPY`, `LOCK`,
  `NOTIFY`, `PREPARE` and `EXECUTE`;
- side-effecting functions: `set_config`, `pg_terminate_backend`, `pg_cancel_backend`, `pg_reload_conf`,
  `pg_sleep`, `nextval`, `setval`, `query_to_xml`, every `pg_read_*`, `pg_ls_*`, `pg_file_*`,
  `pg_advisory*`, `lo_*` and `dblink*` function, and others of the same kind;
- SQL it cannot read the same way the server does: a backslash in a plain `'...'` string (its meaning
  depends on `standard_conforming_strings`), `U&` escapes, an unterminated string or comment, or a NUL.

The profile reads SQL with PostgreSQL's lexical rules: strings, `E'...'` strings, dollar quotes, quoted
names and nested comments. A `;` or a keyword inside a literal does not count. It refuses some
harmless SQL, such as an unquoted column named `set`. That is on purpose: a refusal costs little, and a
missed write costs a lot.

A refused call never reaches the server. The client gets a tool result with `isError: true`. Secvelope
records the refusal through the gate as the tool `secvelope-profile__<server>__sql-not-readonly`, so it
has a signed receipt and shows in `secvelope observe` and the session tally. If the receipt cannot be
written, the call is still refused.

The read-only profile is enforced in every mode, audit mode included. The user chose read-only for
that server at protect time, so audit mode does not loosen it: the refusal is recorded as a would-deny
with its signed receipt, and the call is still blocked. Other calls on the server follow the project's
mode as usual.

### Layer 2: PGOPTIONS

When the server's command, arguments or environment name `server-postgres` or a `postgres://` or
`postgresql://` URL, Secvelope starts it with `default_transaction_read_only=on` added to the end of
`PGOPTIONS`. Any earlier setting in `PGOPTIONS` is kept, but the read-only setting comes last.

### Layer 3: a SELECT-only role (recommended)

At protect time, Secvelope prints a `!` line saying layers 1 and 2 are not a hard guarantee. It also prints
the SQL for a role that can only read:

```sql
CREATE ROLE secvelope_reader LOGIN PASSWORD '<choose a password>';
GRANT CONNECT ON DATABASE <database> TO secvelope_reader;
GRANT USAGE ON SCHEMA public TO secvelope_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO secvelope_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO secvelope_reader;
ALTER ROLE secvelope_reader SET default_transaction_read_only = on;
-- PostgreSQL 14 and older also let every role create tables in public:
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
```

Run it as a database admin. Then put `secvelope_reader` in the server's connection URL. Grant `USAGE`
and `SELECT` on any other schema the agent should read. `ALTER DEFAULT PRIVILEGES` covers tables later
created by the role that runs it.

### Layer 4: a replica

To keep load off the primary as well, point the server at a read replica.

## Pinning upstream servers

`secvelope mcp protect` records exactly what each server starts. The proxy refuses to start anything
else.

- **npx packages** (`npx -y pkg`, `pkg@latest`, `pkg@^1`) are resolved once, at protect time, with
  `npm view <spec> version dist.integrity --json`. For a range, the highest matching version is used.
  The server record gets `pin: { kind: "npm", package, version, integrity, resolvedAt }`, and the proxy
  starts `pkg@x.y.z` in place of the package argument. The record keeps the entry exactly as you wrote
  it, so `unprotect` puts it back byte for byte. Options such as `-p`/`--package`,
  and aliases, git, file and URL specs, cannot be pinned, and protect refuses them.
- **node entry files** (`node server.js`) are hashed:
  `pin: { kind: "file", entry, sha256, resolvedAt }`, where `entry` is the real path. If node is started
  with options that run other code (`-e`, `-r`, `--import`, `--loader`), the server cannot be pinned.
- **anything else** (`uvx`, a binary, docker) is recorded as `pin: { kind: "none" }`, and protect
  prints a `!` line saying a change to it will not be detected.

**Pin warnings.** For an npm pin, protect also runs
`npm view <pkg>@<version> version time dist.attestations --json` and prints a `!` line (with a `next:`
line) when the version was published less than 7 days ago, when the registry has no attestations
(provenance) for it, or when neither could be checked. These are warnings: the pin is still taken.

At start, the proxy checks the record. For npx, the exact pinned `pkg@x.y.z` must be what it starts. For a file, the entry file must still hash to the recorded sha256. The command must be the
recorded one. On any drift the proxy exits 1 with an `x` line and a `next:` line, and the server is
not started.

**Version pin, trust on first use.** On the first start, the server's `initialize` answer
(`serverInfo.name` and `serverInfo.version`) is recorded. On every later start it must match. If it
changes, the client gets an error for `initialize` and the server is stopped. The proxy then exits 1
with an `x` line and a `next:` line. No `tools/call` is forwarded until the first start's answer has
been compared. The refusal's `next:` line is `secvelope mcp trust NAME`: run in a terminal (it runs only at
an interactive terminal outside any coding agent and asks for a typed phrase; that lock is friction against
agent-started processes, not a boundary), it pins the server as
it is now, drops the recorded `serverInfo`, and the next start records it again. Protecting the server
again never trusts a change: protect keeps the recorded pin and prints a `!` line naming
`secvelope mcp trust`.

For callers: `pinUpstream(record, { npmView, now, cwd })` resolves the pin and returns
`{ ok, record, pin, lines }`. `verifyPin(record, { upstream, cwd })` returns `{ ok, code, lines }`.
`runProxy` takes `pin: { record, saveIdentity(identity) }`. All three are in
`packages/cli/lib/mcp-pin.cjs` and `mcp-proxy.cjs`. The postgres protect lines come from
`protectNotes(serverName, record)` in `mcp-profiles.cjs`.

### Not done in MVP-1

- **Tool-description hashing.** A server whose version and identity stay the same can still change
  its tool descriptions without being refused.
- **An installed copy.** npx still fetches the pinned version through the npm cache. The recorded
  integrity is kept for audit but is not re-checked at start. The pinned version's contents are
  trusted to the registry.
- `kind: "none"` servers are not pinned at all.

## Typed tool argument rules and human approvals

Beyond path and content-guardrail checks, policies can constrain individual MCP and tool argument values with `toolActions.argumentRules`:

```json
{
  "toolActions": {
    "allowed": ["mcp__payments__charge", "mcp__crm__update"],
    "argumentRules": [
      { "tool": "mcp__payments__charge", "argument": "amount", "min": 1, "maxAmount": 1000, "required": true },
      { "tool": "mcp__payments__charge", "argument": "currency", "allowlist": ["USD", "EUR"] },
      { "tool": "mcp__payments__charge", "argument": "recipient.email", "allowedDomains": ["*.company.com"] },
      { "tool": "mcp__crm__update", "argument": "recordId", "allowedRecordIds": ["rec_*", "ord_*"] },
      { "tool": "mcp__payments__charge", "argument": "amount", "action": "approval-required", "maxAmount": 500, "reason": "Charges above $500 require human approval" }
    ]
  },
  "approvals": {
    "webhookUrl": "https://approvals.internal/secvelope",
    "ttlSeconds": 300
  }
}
```

Supported constraints: `maxAmount` / `min` / `max`, `allowlist` / `denylist`, `allowedDomains` / `deniedDomains`, `allowedRecordIds` (glob), `pattern` / `denyPattern` (regex), and `required`. Set `"action": "approval-required"` (or configure `approvals.rules`) to return exit code `3` with `"decision": "approval-required"` and an `approvalId`. A human approves the call with `secvelope approve <approvalId>`, which issues a single-use `--approval-token` for `secvelope check`.
