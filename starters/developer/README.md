# Developer starter: any agent you build, plus Claude Code

For developers and agent builders. About 80% done: the policy is the shipped `claude-code`
template in enforce mode, and the wrappers for Python, Node, shell and the OpenAI Agents SDK are
copied from [`examples/`](../../examples/).

## Quick start (under 1 minute)

From a clone of this repository, in the project your agent works in:

```sh
sh /path/to/ringwall/scripts/install.sh --profile developer --source /path/to/ringwall
export PATH="$HOME/.local/bin:$PATH"
sh .ringwall-starter/demo.sh
```

Or with the one-line installer, once the repository is public:

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/ringwall/main/scripts/install.sh | sh -s -- --profile developer
```

The installer builds the `ringwall` CLI from this repository's source. It never installs the
unrelated `ringwall` package from npm, so do not use `npx ringwall`.

## What is in this folder

| File | What it is |
|---|---|
| `policy.json` | The `claude-code@3` policy, byte for byte what `ringwall init --template claude-code` writes before its per-project grants. Reference copy. |
| `demo.sh` | Sample tool calls through `ringwall check`, then each example below, then `ringwall verify`. |
| `guarded_tools.py` | Python tool executor that asks `ringwall check` before each tool call. |
| `guarded-tools.mjs` | The same for Node. |
| `ringwall-guard.sh` | Runs one shell command only when the gate allows it. |
| `guarded_agent.py` | OpenAI Agents SDK tools gated by `ringwall check`; `--selftest` needs no model or key. |

## Connect your agent

- **Claude Code:** run `ringwall hook claude` in the project. Each Claude Code tool call then goes
  to the gate while the hook is installed.
- **Your own agent (Python, Node, shell, OpenAI Agents SDK):** call the gate inside the tool
  executor you control, as the files above do. See [docs/any-agent.md](../../docs/any-agent.md).
- **Cursor, Codex, Gemini CLI:** no native adapter yet. They are covered only where their tool
  calls are routed through `ringwall check` by code you run. In a project wired for Claude Code,
  Cursor's calls are all denied ([KNOWN-ISSUES.md](../../KNOWN-ISSUES.md), AGT-1).

The installer passes `--template claude-code` explicitly, so a machine without Claude Code still
gets the coding-agent policy instead of the docs-only `default` template.

## Changing the policy

To use a tuned copy of `policy.json`, edit `.ringwall/policy.json`, run `ringwall policy check`,
then run `ringwall policy accept` yourself in a terminal. Acceptance is deliberately a person's
step, so the installer never does it for you.

## Limits

Ringwall checks the tool calls an agent routes through it. Scripts the agent writes and runs are
recorded, not contained.
The known package-runner and exec-wrapper bypasses are closed; a few runners such as `uv run` and `bundle exec` are still unmodelled.
See [KNOWN-ISSUES.md](../../KNOWN-ISSUES.md) and the [threat model](../../docs/threat-model.md).

The four example files here are copies of the ones under [`examples/`](../../examples/), with the
license header changed to AGPL-3.0-only because `starters/` is outside the Apache-2.0 folders.
