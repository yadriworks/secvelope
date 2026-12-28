# @yadriworks/secvelope-cli

The `secvelope` command. Secvelope checks your coding agent's tool calls against a local
policy before they run. Install it, run `secvelope init` in your project, and keep using
your agent as usual.

This package bundles its exact library, `@yadriworks/secvelope-core`, and needs Node.js 22.14
or newer.

**Using Secvelope at work?** [Contact us about a pilot, deployment support or commercial licensing](mailto:support@yadriworks.ai?subject=Secvelope%20for%20our%20team).
Tell us which agents you use and what calls you want to control. Unmodified internal use is free under the [published terms](https://github.com/yadriworks/secvelope/blob/main/COMMERCIAL-LICENSE.md).

## Install

For the developer preview, follow the [source quickstart](https://github.com/yadriworks/secvelope#secvelope).
To install the CLI from npm, run

```sh
npm install --global @yadriworks/secvelope-cli
```

## Agent defaults

Use `secvelope protections --defaults` to preview settings. Fresh Claude Code projects
use `claude-default`. A project with `.codex/` and no `.claude/` selects `codex-default`.
Both allow source inspection and scoped edits. In enforce mode, run project tests
yourself or with a supported sandbox. Existing projects keep their policy.

For a fresh Codex project on macOS or Linux, run `secvelope init --template codex-default`,
then `secvelope hook codex`. Review and trust the project hook in Codex with `/hooks`.
Only routed requests are checked. Verify the signed decisions with `secvelope verify`.

## Local bundle: `secvelope local`

```sh
secvelope local up|status|stop|demo --bundle DIR [--project NAME] [--app-image IMAGE] [--json]
```

Runs a Secvelope local bundle that is already on your machine. `DIR` holds `bundle.json`
(`"schemaVersion": 1`, `"kind": "secvelope-local-bundle"`, `"entrypoint": "cli.cjs"`) and that
entrypoint. Secvelope checks the manifest and that the entrypoint is a regular file inside `DIR`
(no symbolic links, no `..`, not world-writable), then runs it with the same Node.js, in
`DIR`, without a shell: `node <entrypoint> ACTION [--project NAME] [--app-image IMAGE] [--json]`.
Options you leave out are not sent, so the bundle's own defaults apply. The exit status, or the
signal, is the bundle's; a failed bundle is reported as a failure.

- **Trusted local bundles only.** The bundle is code that runs as you, with your environment.
  Secvelope never downloads a bundle, discovers one in the cloud or falls back to a remote service.
- **Crawl, not protection.** Starting the local stack or running its demo does not put an agent
  under Secvelope protection. An app is protected only when its tool calls reach a Secvelope gate
  (`secvelope init`, `secvelope check`) or its traffic passes an enforcing sidecar, and that
  enforcement is observed.
- `secvelope local` is separate from `secvelope run`, which launches one command under kernel
  file restrictions.

## Documentation

What Secvelope checks, what it does not, and every command are described in the main
README: <https://github.com/yadriworks/secvelope#readme>

## License

AGPL-3.0-only. A commercial licence is available; see COMMERCIAL-LICENSE.md.

For the supported local console bundle, retrieve the one-time owner setup code:

```sh
secvelope local bootstrap-code --bundle ./secvelope-local
```

Keep the code private and enter it into the loopback console. It is consumed at
owner setup. This command does not support `--json`; status and demo receipts
never need the raw code. After setup, sign in with the owner account.
