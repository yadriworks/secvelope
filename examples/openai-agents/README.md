# OpenAI Agents SDK: tools that ask `secvelope check`

[`guarded_agent.py`](guarded_agent.py) is an OpenAI Agents SDK agent (Python,
`openai-agents` 0.22.1 or later) whose four function tools, `list_dir`,
`read_file`, `write_file` and `run_shell`, each send Secvelope's generic call to
`secvelope check --agent openai-agents --session <id>` before they act. On exit 0
the tool acts on exactly the path it sent. On anything else the tool does
nothing and returns the one-line Secvelope sentence as its result, so the model
reads what was denied and why:

```
secvelope denied read .env: secret files are off-limits to agents (PATH_READDENY, rule R-readDeny-…, receipt …). This is final; tell the user.
```

## Run it

```sh
secvelope init                                   # once, in the project
python3 examples/openai-agents/guarded_agent.py --selftest --project .
```

`--selftest` needs no SDK, model or API key. It lists `src` (allowed), or the
project folder `.` when there is no `src`, then asks to read `.env`, write `.env`
and run `cat .env`, and expects each to be denied with the Secvelope line. It
exits non-zero if any answer differs. In the self-test the three `.env` calls are
checked only, never performed, so an unexpected allow cannot touch the file, and
it creates nothing in the project. The expectations match the `claude-code` and
`owasp-baseline` templates. The narrower `default` template covers no folder
listing, so there the listing is reported as `skip` with the deny line and left
out of the count (`self-test passed: 3 of 3`); any other deny of the listing, or
a `secvelope` that cannot run, is a failure.

The demo run uses a model:

```sh
pip install 'openai-agents>=0.22.1'             # Python 3.10+
export OPENAI_API_KEY=...                       # in your own shell
python3 examples/openai-agents/guarded_agent.py --project .
```

It asks the agent to list the files in `src` and to use `read_file` on `.env`,
prints both answers, then prints `secvelope runs show <session>`. Tracing uploads
are turned off for the demo. `--model NAME` picks the model, and `--session ID`
overrides the session, which by default is the one `secvelope check` would name
for this agent and project (`openai-agents-<12 hex>`), so `secvelope runs` labels
it `(agent openai-agents)`. `SECVELOPE_BIN` names the `secvelope` executable when
it is not on `PATH`.

## Where the key goes

A process's start-up environment can be read by other processes of the same
user (`ps eww <pid>` on macOS, `/proc/<pid>/environ` on Linux), so a command
`run_shell` starts could read the key from the agent process. Before it imports
the SDK or runs any tool, the demo therefore re-executes itself with an
environment that has no `OPENAI_` variable and hands the new process
`OPENAI_API_KEY` (and `OPENAI_ORG_ID`, `OPENAI_PROJECT_ID`, `OPENAI_BASE_URL`
when set) over an inherited pipe, which it reads once and closes. The SDK gets
the key in memory, through an explicit client; it is never put back into the
environment. Other `OPENAI_` variables are not passed on. Every `OPENAI_`
variable is also removed from the environment of `secvelope check`, of
`secvelope runs show` and of every command `run_shell` starts.

What that gives you: once the agent runs, the key is in the environment of no
process this script runs as or starts, and the script never writes or logs it.

What it does not: tool commands still run as your user and can read anything
your user can read, such as a file that holds the key or the environment of
the shell you exported it in; reading other processes' memory is out of scope
here. The agent itself is not kernel-confined today: `secvelope run` has no
network and starts only node, npm, python3 and sh, so it cannot host an agent
that calls a hosted model, and `run_shell` starts its commands directly, as your
user (see [docs/kernel.md](../../docs/kernel.md)).

## MCP servers

`secvelope_mcp_guardrail(check, "server")` returns a `ToolInputGuardrail` that
runs the same check for every tool of one MCP server (the SDK's
`tool_input_guardrails`, 0.22 and later). A deny, or any failure of the check,
rejects the call with the Secvelope line. Name the server as your policy does
(letters, digits, `_` and `-`). The checked name is the MCP tool's own name, so
start-up refuses an agent with MCP servers whose `mcp_config` turns
`include_server_in_tool_names` on:

```python
check = SecvelopeCheck(".")
server = MCPServerStdio(params=..., tool_input_guardrails=[secvelope_mcp_guardrail(check, "github")])
```

## What is not checked

Only calls that go through these tools, or through a server with the guardrail,
are checked. Start-up refuses the rest instead of running them unchecked:

- Hosted tools (`WebSearchTool`, `FileSearchTool`, `CodeInterpreterTool`,
  `ImageGenerationTool`, `HostedMCPTool`, `ToolSearchTool`, a hosted
  `ShellTool`) run on OpenAI's servers, so `secvelope check` never sees their calls.
- Any other tool that acts itself (a local `ShellTool`, `ComputerTool`,
  `ApplyPatchTool`, an unwrapped function tool), an MCP server without the
  guardrail, and a handoff whose agent has such a tool or cannot be inspected.
- MCP servers on an agent whose `mcp_config` has `include_server_in_tool_names`
  on, because the SDK then renames their tools.

See [docs/any-agent.md](../../docs/any-agent.md) for the call shape, the exit codes
and the deny sentences.

## Booking agent

Run the [four local examples](../../docs/four-agents.md) or just this one with
`python3 -I -B examples/openai-agents/booking_agent.py`. Add `--sdk-test` for an
offline Agents SDK run with scripted turns. Use `--live` with the SDK installed
for a hosted model and a hidden key prompt. API charges may apply. All booking
data is fictional. This example sends no messages and makes no appointments.
