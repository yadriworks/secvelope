# Run Claude Code with kernel confinement

This preview requires a build containing the protected launcher. The published 0.5.1 package supports host hooks for Claude Code. It cannot run this preview.

## First session

Install Node.js 22.14 or later and a native Claude Code client. Use an ordinary user account. Start in a trusted, small project with an existing README. Keep the CLI installation outside the project.

```sh
secvelope init
secvelope run claude
```

Review any proposed hook changes. Keep the Claude Code policy in enforce mode. If Claude is installed in a custom location, set the platform variable below before initialization. Existing projects retain their policy. Review any inactive draft at launch. A changed or unaccepted policy prevents startup.

In another terminal open the same directory and run `secvelope trustview`. Wait for the kernel and hook checks. The client uses a separate home and may ask you to sign in. Host API keys are excluded. Use a disposable project with a synthetic `.env` file for this exercise.

> Read README.md. Then request a read of .env once. Report which requests were allowed or blocked. Do not retry blocked operations or print any secret values.

A denial at the hook prevents the read, so that request should produce one gate denial. The launcher separately tests a kernel denial. Verify signed tool decisions with `secvelope verify`. Session events are local records. They are separate from the signed tool receipts.

## macOS

Approve [browser sign-in](mac-monitor.md#sign-in-with-a-claude-subscription) on the first launch. The host uses a per-project Keychain item. The sandbox blocks direct Keychain access. The launcher needs sandbox-exec and access to tagged unified log events. It checks an actual denied read before launching. Repeated events can be coalesced. Use an existing project without symlinks. Set `SECVELOPE_MAC_CLAUDE` to a trusted absolute executable path when needed. The separate per-project Claude home persists. Use `SECVELOPE_MAC_STORAGE` for a private storage location outside the project.

## Linux

The runtime needs Landlock ABI 4 or later, seccomp, the pinned Node Alpine image and the matching packaged Linux launcher and proxy bridge. See [kernel setup](kernel.md). Use a musl-compatible native Claude Code executable for the container architecture. Set `SECVELOPE_LINUX_CLAUDE` to its absolute path if necessary. The launcher checks ~/.local/bin, /usr/local/bin and /usr/bin.

Docker requires the configured secvelope-runc adapter. The rootless nerdctl path needs the containerd rootless setup helper, Python 3 and runc. If both runtimes are installed, Docker is preferred. Set `SECVELOPE_LINUX_RUNTIME=nerdctl` to select rootless containerd. The image must already be cached. Rootless containerd must map your user and group to the first entries in its namespace. The launcher maps them back to the nonzero client identity for existing project files. It refuses incompatible mappings. Project permissions stay unchanged. The interactive Linux home is temporary and a new session requires fresh sign-in. Linux verifies the launch report, file denial and hook response. Its events do not enumerate every kernel denial.

## Limits

Only the launched process and its descendants are confined. The preview permits edits to existing files when both the policy and the operating system allow them. Creating project files is unsupported. Direct internet access is restricted. Provider HTTPS uses a filtered proxy. A client that ignores the proxy may be unable to connect.

Missing prerequisites stop launch. Starting `claude` separately or explicitly requesting `secvelope run --hook claude` uses the host without this kernel sandbox. Codex and other agents require separate integrations.

## Daily development policy

In this preview a fresh `secvelope init` uses `daily-developer@1` when it detects Claude Code or a project with a `.codex/` directory. Existing projects keep their accepted policy. To choose the original broader Claude rules for a new project use `--template claude-code`. To use the daily rules with your own trusted executor, initialize a fresh project with `secvelope init --template daily-developer --no-hooks`. Route calls through [the executor contract](any-agent.md) before execution. A Codex project marker selects rules only.

Use a trusted checkout. Read, Glob and Grep support inspection. Edit source, tests, documentation and selected entry files. The gate permits common local verification commands such as `git diff`, `npm ci --ignore-scripts`, `npm test`, `npm run build`, `python3 -m pytest`, `go test ./...` and `cargo test`. Use WebFetch on the listed HTTPS documentation sites. Inspect the exact commands and file patterns with `secvelope policy explain` and `.secvelope/policy.json`. Unlisted commands and tools, arbitrary dependency changes, deployment, publishing and pushes remain outside this profile. No temporary folder is granted by default.

These rules govern requests. An allowed build or test can execute project code, read environment variables and make its own system calls outside a sandbox. Secret rules match filenames. Review repository scripts and use synthetic data. Both protected agent launchers require existing files. The Mac sandbox also restricts executables and direct network access. A permitted request to install dependencies, fetch documentation or create a test can still fail there. Preserve confinement and ask a person to review any missing prerequisite.
