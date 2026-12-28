# Secvelope

**[Try the signed demo in your browser](https://secvelope.yadriworks.ai/)** · Control what AI agents can read, write and run through connected tools. Explore [kernel enforcement for supported workloads](https://secvelope.yadriworks.ai/#kernel). No installation, account or project access required. The demo replays recorded tool decisions. [Discuss a pilot or commercial licensing](mailto:support@yadriworks.ai?subject=Secvelope%20pilot).

[Run locally](starters/developer/#quick-start-under-1-minute) · [Four agent examples](docs/four-agents.md) · [Benchmarks](docs/benchmarks.md) · [Compare Secvelope, NeMo, Lakera and more](#how-secvelope-compares) · [Open in Codespaces](https://codespaces.new/yadriworks/secvelope?quickstart=1) · [Watch the examples](https://secvelope.yadriworks.ai/#videos)

### One command to try Developer Edition

With Node.js 22.14+ and npm, pick a local example. Each command uses a temporary
project with synthetic files, checks six requests and verifies signed receipts.
No agent login or API key is needed.

```sh
npx --yes secvelope@0.6.1 demo claude
npx --yes secvelope@0.6.1 demo codex
npx --yes secvelope@0.6.1 demo third-party
```

The names label sample requests. These demos do not launch a model or sandbox
an agent. To connect Claude Code in a trusted project, use
`npx --yes secvelope@0.6.1 init --template claude-default --mode enforce` and then
`npx --yes secvelope@0.6.1 run --hook claude`. Use
`npx --yes secvelope@0.6.1 trustview` in another terminal.
For a new Codex project on macOS or Linux, run `npx --yes secvelope@0.6.1 init --template codex-default`,
then `npx --yes secvelope@0.6.1 hook codex`. Review and trust the hook in Codex with `/hooks`.
For persistent hooks, install the CLI globally so that clearing the npm cache cannot break the hook.
For third-party agents, connect a [trusted executor](https://github.com/yadriworks/secvelope/blob/main/docs/any-agent.md)
that runs only explicitly allowed requests. Tools outside that route are outside the gate.

[Secvelope Cloud](https://secvelope.yadriworks.ai/#start) requires a
commercial agreement for managed hosting or private cloud deployment. Security
teams can request scoped review of proprietary code under NDA. Developer Edition
remains available under AGPL-3.0, including for compliant self-hosting.
