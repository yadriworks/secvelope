# @yadriworks/ringwall-cli

The `ringwall` command. Ringwall checks your coding agent's tool calls against a local
policy before they run. Install it, run `ringwall init` in your project, and keep using
your agent as usual.

This package bundles its exact library, `@yadriworks/ringwall-core`, and needs Node.js 22.14
or newer.

## Install

Install the scoped CLI. The unscoped npm package named `ringwall` belongs to another project.
See the [source quickstart](https://github.com/yadriworks/ringwall#ringwall) for an alternative.

```sh
npm install --global @yadriworks/ringwall-cli
```

## Local bundle: `ringwall local`

```sh
ringwall local up|status|stop|demo --bundle DIR [--project NAME] [--app-image IMAGE] [--json]
```

Runs a Ringwall local bundle that is already on your machine. `DIR` holds `bundle.json`
(`"schemaVersion": 1`, `"kind": "ringwall-local-bundle"`, `"entrypoint": "cli.cjs"`) and that
entrypoint. Ringwall checks the manifest and that the entrypoint is a regular file inside `DIR`
(no symbolic links, no `..`, not world-writable), then runs it with the same Node.js, in
`DIR`, without a shell: `node <entrypoint> ACTION [--project NAME] [--app-image IMAGE] [--json]`.
Options you leave out are not sent, so the bundle's own defaults apply. The exit status, or the
signal, is the bundle's; a failed bundle is reported as a failure.

- **Trusted local bundles only.** The bundle is code that runs as you, with your environment.
  Ringwall never downloads a bundle, discovers one in the cloud or falls back to a remote service.
- **Crawl, not protection.** Starting the local stack or running its demo does not put an agent
  under Ringwall protection. An app is protected only when its tool calls reach a Ringwall gate
  (`ringwall init`, `ringwall check`) or its traffic passes an enforcing sidecar, and that
  enforcement is observed.
- `ringwall local` is separate from `ringwall run`, which launches one command under kernel
  file restrictions.

## Documentation

What Ringwall checks, what it does not, and every command are described in the main
README: <https://github.com/yadriworks/ringwall#readme>

## License

AGPL-3.0-only. A commercial licence is available; see COMMERCIAL-LICENSE.md.

For the supported local console bundle, retrieve the one-time owner setup code:

```sh
ringwall local bootstrap-code --bundle ./ringwall-local
```

Keep the code private and enter it into the loopback console. It is consumed at
owner setup. This command does not support `--json`; status and demo receipts
never need the raw code. After setup, sign in with the owner account.
