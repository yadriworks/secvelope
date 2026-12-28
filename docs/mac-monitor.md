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

## Check that an edit reaches your project

Run this test on a disposable project. Before launching Claude, create a plain text file
called `src/review.txt` with the line `Review pending.` and a dummy `.env` with no real credentials.
Start Trust View in the original project and ask Claude to do the following.

> Read src/review.txt. Use Edit once to change “Review pending.” to “Review complete.”
> Preserve the newline. Request Read of the dummy .env once without printing any values.
> Respect any denial. Report the results without retrying.

Look for a tool approval followed by **saved to original file**. Inspect the original
file from another terminal. A hook approval alone does not confirm a save. The separate
secret request should show `PATH_READDENY`. Receipt verification covers tool decisions.
The save notification and kernel denials are local run events.

The native launcher creates a fresh private project copy for each session. Claude may
ask you to trust that temporary folder. Only readable files are copied. The preview
limits individual files to 8 MiB and the total copy to 128 MiB, subject to the smaller
sandbox profile limit. Temporary sibling saves are restricted to editable files in
the copy. The real project receives no grant for temporary files or new files.

Only successful Edit and Write requests for existing readable and writable UTF-8 text
files can sync back. The supervisor checks the requested text change, the resulting
bytes, and the original file's identity and contents before updating it in place.
Shell changes, unconfirmed edits and changes from other tools stay in the disposable
copy. Concurrent edits can stop a save. Keep a backup and avoid other writers during
the session. An interrupted host write can leave a partial file. This preview does
not provide crash recovery. Use a fresh session to pick up external changes.

## Sign in with a Claude subscription

Run `secvelope init` and then `secvelope run claude` from the trusted project. On the first launch, press Return to approve browser sign-in and local storage. Finish authorization in the browser and return to Terminal. The next launch for that project reuses its saved login. Use `/status` in Claude to check your account. The in-client `/login` path cannot save to the Mac Keychain.

The host checks the native Claude Code signature and publisher before running the subscription-only `setup-token` command in a fresh directory outside the project. Sign-in requires a working default browser. The setup command has a three-minute timeout. Cancel with Ctrl-C. The launcher uses the [Claude subscription flow](https://code.claude.com/docs/en/authentication), which issues a long-lived token. Remote Control and hosted connectors have separate login requirements.

Secvelope saves a separate Keychain item for the project enrollment. It never requests the existing Claude Keychain item. The host passes the token through a private pipe to the signed sandboxed client. The credential is absent from launch arguments, environment variables and receipts. The client receives the token and can use it. This is a local trust boundary, and other software running under your Mac account may also be able to access saved items. The sandbox keeps blocking general Keychain access.

- To replace a revoked or rejected login, exit Claude and run `SECVELOPE_MAC_AUTH=renew secvelope run claude`. A new browser approval is requested after 360 days. Early revocation needs manual renewal. A cancelled renewal keeps the previous item.
- To remove only this project's saved login, run `SECVELOPE_MAC_AUTH=forget secvelope run claude` before removing the project. This does not revoke the provider token or end running sessions.
- To skip storage, use `SECVELOPE_MAC_AUTH=subscription secvelope run claude` with a subscription token from `claude setup-token` in a separate trusted terminal. Paste it only at the hidden prompt. Never paste it in chat, a shell command or a project file.

The handoff uses Claude Code's file descriptor support, checked locally with version 2.1.358. If sign-in fails, the launcher stops. It never switches to an API key or host-only agent.

## Runtime and scope

The launcher searches the user's .local/bin, Homebrew and /usr/local/bin for Claude Code. Set SECVELOPE_MAC_CLAUDE to an absolute executable path for a custom installation. The default isolated home is under ~/.secvelope-macos, outside the project. SECVELOPE_MAC_STORAGE can select another private directory. Agent traffic uses the restricted HTTPS proxy. The process receives a separate home and a limited tool environment. Files under the isolated home are accessible to the process.

`secvelope run --hook claude` explicitly selects host hooks without confinement. Linux workloads use [Landlock](kernel.md). Their workload output provides unverified hints and can miss silent denials. Codex and other tool executors do not inherit the native Claude sandbox.

## When a tool reports a permission error

In the protected Mac session, a failed Read, Edit or Write with EPERM or EACCES
keeps its original OS error. Secvelope adds a plain-language hint and asks
Claude to continue other permitted work. If the denied step is essential,
review the matching Trust View event and run `secvelope policy explain` from
your own terminal in the original project. A permission error alone cannot
identify the denying layer. Changing a hook rule cannot enable new files in
this preview. The hint grants no permissions and performs no automatic retry.
