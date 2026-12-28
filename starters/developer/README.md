# Developer starter: any agent you build, plus Claude Code

For developers and agent builders. New projects use the same agent detection as `secvelope init`
in enforce mode. The wrappers for Python, Node, shell and the OpenAI Agents SDK are
copied from [`examples/`](../../examples/).

## Quick start (under 1 minute)

From a clone of this repository, in the project your agent works in:

```sh
sh /path/to/secvelope/scripts/install.sh --profile developer --source /path/to/secvelope
export PATH="$HOME/.local/bin:$PATH"
sh .secvelope-starter/demo.sh
```

Or with the one-line installer:

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/v0.6.1+secvelope/scripts/install.sh | sh -s -- --ref v0.6.1+secvelope --profile developer
```

The installer builds the `secvelope` CLI from this repository's source. The npm package for the CLI is `@yadriworks/secvelope-cli`.

## What is in this folder

| File | What it is |
|---|---|
| `policy.json` | The `claude-code@3` policy, byte for byte what `secvelope init --template claude-code` writes before its per-project grants. Reference copy. |
| `demo.sh` | Sample tool calls through `secvelope check`, then each example below, then `secvelope verify`. |
| `guarded_tools.py` | Python tool executor that asks `secvelope check` before each tool call. |
| `guarded-tools.mjs` | The same for Node. |
| `secvelope-guard.sh` | Runs one shell command only when the gate allows it. |
| `guarded_agent.py` | OpenAI Agents SDK tools gated by `secvelope check`; `--selftest` needs no model or key. |

## Connect your agent

- **Claude Code:** run `secvelope hook claude` in the project. Each Claude Code tool call then goes
  to the gate while the hook is installed.
- **Your own agent (Python, Node, shell, OpenAI Agents SDK):** call the gate inside the tool
  executor you control, as the files above do. See [docs/any-agent.md](../../docs/any-agent.md).
- **Codex** on macOS or Linux uses `secvelope hook codex`. Review and trust it in `/hooks`.
- **Cursor, Gemini CLI:** no native adapter yet. They are covered only where their tool
  calls are routed through `secvelope check` by code you run. In a project wired for Claude Code,
  Cursor's calls are all denied ([KNOWN-ISSUES.md](../../KNOWN-ISSUES.md), AGT-1).

A `.codex/` project without `.claude/` uses `codex-default`. Detected Claude Code projects
use `claude-default`. With no detected client the installer still selects `claude-default`.
To choose a specific policy, run `secvelope init --template NAME` before setup.

## Changing the policy

To use a tuned copy of `policy.json`, edit `.secvelope/policy.json`, run `secvelope policy check`,
then run `secvelope policy accept` yourself in a terminal. Acceptance is deliberately a person's
step, so the installer never does it for you.

## Limits

Secvelope checks the tool calls an agent routes through it. Scripts the agent writes and runs are
recorded, not contained.
The known package-runner and exec-wrapper bypasses are closed; a few runners such as `uv run` and `bundle exec` are still unmodelled.
See [KNOWN-ISSUES.md](../../KNOWN-ISSUES.md) and the [threat model](../../docs/threat-model.md).

The four example files here are copies of the ones under [`examples/`](../../examples/), with the
license header changed to AGPL-3.0-only because `starters/` is outside the Apache-2.0 folders.
