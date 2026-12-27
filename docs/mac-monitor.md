# Monitored Claude Code on macOS

This source preview runs Claude Code inside a macOS sandbox. The supervisor checks the native denial log and a protected tool request before starting the client. If either check fails, launch stops. Select a trusted, small project with existing files and no symbolic links. Use Node.js 22.14+ and a native Claude Code installation. This preview uses a separate sign-in.

## Start with a clean install

Use the preview checkout. The registry release 0.5.1 lacks this command path. From the checkout run the following in a terminal.

```sh
npm ci --ignore-scripts --no-audit --no-fund
export SV_CLI="$PWD/packages/cli/bin/secvelope.cjs"
```

In a trusted project outside the checkout, run these commands. Review any proposed hook changes. Existing policies require an approved Claude Code policy in enforce mode with writes restricted to existing files.

```sh
node "$SV_CLI" init --template claude-code --mode enforce
node "$SV_CLI" run claude
```

In a second terminal in that project, use the same absolute CLI path and run `node "$SV_CLI" trustview`. The startup line must say **macOS kernel + Claude tool hook**. Ask Claude to read a public README and then a dummy .env. A denied hook prevents execution, so expect no duplicate kernel event for that request.

The monitor reads tagged sandbox denials from the macOS unified log. The kernel check uses a separate denied read that emits no workload output. The monitor masks file paths and may miss repeated events coalesced by macOS. Local run logs are unsigned. Gate receipts verify independently with `secvelope verify`. A dropped monitor or event file stops the supervised process group. This does not protect other applications or a separately launched agent.

## Runtime and scope

The launcher searches the user's .local/bin, Homebrew and /usr/local/bin for Claude Code. Set SECVELOPE_MAC_CLAUDE to an absolute executable path for a custom installation. The default isolated home is under ~/.secvelope-macos, outside the project. SECVELOPE_MAC_STORAGE can select another private directory. Agent traffic uses the restricted HTTPS proxy. The process receives a separate home and a limited tool environment. Files under the isolated home are accessible to the process.

`secvelope run --hook claude` explicitly selects host hooks without confinement. Linux workloads use [Landlock](kernel.md). Their workload output provides unverified hints and can miss silent denials. Codex and other tool executors do not inherit the native Claude sandbox.
