<!-- SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0 -->
<!-- SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc. -->

# Claude Desktop on an isolated Mac

**Experimental preview for Apple silicon.** Use this when you want Claude Desktop
to see a separate Mac with its own files, Keychain and account. A copy already
running on the host stays outside Secvelope. Opening the Dock icon still starts
the host app.

| What you start | What Secvelope controls |
| --- | --- |
| `secvelope run claude-desktop` | A dedicated macOS VM with a persistent disk and no network adapter by default |
| `secvelope run claude` | [Claude Code](agent-launch.md) in a protected project |
| `secvelope check` | [Individual tool calls](any-agent.md) sent by an integrated executor |

On the tested Mac, launching Desktop inside the command-line sandbox made macOS
reject the renderer's own sandbox initialization (`forbidden-sandbox-reinit`).
The VM lets Electron start with its own security settings. Secvelope never
opens the host app as a fallback.

## Open the standalone launcher

Download and expand the entire source ZIP. Keep the extracted folder together.
Review [Claude-Desktop.command](../Claude-Desktop.command) and the
[personal-use license](../LICENSE). In Terminal, change to the extracted
folder and run the following command.

```sh
/bin/bash ./Claude-Desktop.command
```

This launcher uses Node's built-in modules. No npm install, global CLI update
or project hook is required. Press Return for the default VM folder or enter
an absolute path on a trusted APFS volume. Reuse the same folder each time.

* Choose **1** and download the macOS restore file from the Apple URL.
* Run the launcher again and choose **2** to install into a new folder.
  Allow space for the download and the VM. Keep external storage attached.
* Choose **3** to check the installation, then **4** for an offline sample.
  Finish Setup Assistant and open **Secvelope → Start Claude.command** in the guest.
* Use **5** for an offline guest without files. **6** opens the file picker.
  **7** and **8** explicitly opt into filtered HTTPS. Review the limits below.

All command examples below also work by replacing `secvelope run claude-desktop`
with `/bin/bash ./Claude-Desktop.command` inside the extracted folder.

## Prepare a guest once

Use native Node.js 22.14 or newer, Apple command line tools and the signed
Anthropic app in `/Applications/Claude.app`. Use a trusted local volume with
ownership enabled and encryption for any sensitive work. Plan for a large
restore download, a 48 GiB sparse disk and 5 GiB of guest memory. Keep several
GiB of free working space on the host for staging the app. The launcher uses
[Apple's Virtualization framework](https://developer.apple.com/documentation/virtualization/running-macos-in-a-virtual-machine-on-apple-silicon).

From this checkout, use `node packages/cli/bin/secvelope.cjs` in place of
`secvelope` if your installed CLI predates this preview.

1. Run `secvelope run claude-desktop --restore-url` to get Apple's compatible
   restore URL. Download the IPSW from Apple. Choose a **new** VM directory.
2. Run the following commands with your paths.

```sh
VM="$HOME/Library/Application Support/Secvelope/Desktop.vm"
secvelope run claude-desktop --install "$HOME/Downloads/restore.ipsw" --vm "$VM"
secvelope run claude-desktop --check --vm "$VM"
secvelope run claude-desktop --vm "$VM"
```

3. Complete Setup Assistant inside the **Secvelope** window. Use a fresh local
   test account, skip migration and iCloud, and leave the host account separate.
4. In the guest, open **Finder → Locations → Secvelope → Start Claude.command**.
   The read-only volume contains a signed copy of Claude and the launch script.
   Offline testing should reach the app's offline or sign-in screen. Chat requires
   network access. If the volume or app is missing, treat the launch as failed.
5. Shut down using the guest Apple menu. Reuse the same VM directory next time.
   After a failed install, preserve the partial directory and use a fresh path.

## Allow a specific read

The [Desktop privacy policy](../policies/desktop/README.md) starts with zero
host files. Use the file picker after you have finished first-time guest setup.

```sh
secvelope run claude-desktop --pick-files --vm "$VM"
```

Select individual documents on the host. A cancelled or invalid selection
stops before the guest starts. The guest can read snapshots under **Secvelope
→ Approved**. It cannot see later edits or write to host originals. A file
session uses a temporary APFS clone of the guest. Changes to the cloned guest
are discarded on normal shutdown. Use only trusted, encrypted APFS storage.
Do not grant real files on an unencrypted test VM. Temporary data may remain
after a crash. Any process inside the guest can read the snapshots.

For a **synthetic test**, run `secvelope run claude-desktop --test-reads --vm "$VM"`.
Only a harmless report is attached. The adjacent payroll sample stays on the
host. The guest launch script checks the read-only volume, the approved text,
the absence of later edits and the absence of the withheld file before it
starts Claude. This checks visibility in the guest. It does not inspect
Claude's internal behavior.

## Optional filtered network

```sh
secvelope run claude-desktop --online --vm "$VM"
```

Combine `--online` and `--pick-files` only if sending those documents to the
approved services is acceptable. The picker explicitly labels online sessions.

This mode builds a private network helper with Homebrew Go at
`/opt/homebrew/bin/go`. A first build can download the pinned Go toolchain
and modules on the host. A guest DHCP lease supplies a local address without
a DNS server or default router. A private link accepts HTTP CONNECT at
`192.0.2.1:8080`. The launcher configures that proxy for Chromium.
Secvelope permits only `claude.ai`, `api.claude.ai` and `api.anthropic.com` on
TCP 443. Its host-side proxy checks the resolved IP and TLS server name.
There is no bridged or NAT interface. Terminal output shows allowed tunnel
hosts and refusals. Traffic is encrypted end to end.

**Limits.** Sign-in, chat, browser redirects, integrations and updates remain
unverified. Additional domains and clients that ignore the proxy can fail.
Every process in the guest shares this network policy. Allowed connections
can carry telemetry and content. Never place sensitive material inside a test
guest. An offline guest can retain data and transmit it in a later online
session. Keep separate VMs for separate trust levels.

The guest receives no host folder, host Keychain, clipboard relay, camera or
microphone. The guest disk persists after shutdown. This preview does not
produce project tool receipts or inspect prompts. Nested virtualization and
Cowork are outside the tested scope.

## Verification

`--check` verifies host virtualization availability, the installed app signature
and presence of private VM files. It also mounts the sample image read-only on the host, checks its exact contents, and verifies rejection of a sample write. It does not boot the guest. Check the window,
the read-only volume and the running app separately. For a regression test,
place a harmless marker in the host Documents folder and confirm the guest
shows only its own Documents folder. Never use a real credential for this test.

```sh
node --test test/cli-help.test.js test/kernel-egress-proxy.test.js test/mac-profile.test.js
(cd packages/cli/native/desktop/network && go test ./...)
```

The automated tests use synthetic traffic. They cover a DHCP exchange, a private
TCP connection, a missing external route, proxy policy and CLI refusal cases.
An actual guest boot and signed-in session require separate checks.
