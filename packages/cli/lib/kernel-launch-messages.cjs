// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An entry code -> [message, next] here replaces the shared entry for that code in kernel-messages.cjs.
// This file holds data only, so loading the messages never loads the kernel runtime.
module.exports = { MESSAGES: new Map([
  ['KERNEL_LAUNCH_FAILED', ['The confined command failed to start or complete.', 'Check the selected backend, command arguments and confinement report before trying again.']],
  ['KERNEL_CREDENTIALS_POLICY_INVALID', ['The credential bindings are missing a required field or contain an invalid or duplicate name.', 'Check the binding IDs, upstream hosts, header names and environment variable names.']],
  ['KERNEL_CREDENTIALS_UNAVAILABLE', ['A required credential is unavailable to the host.', 'Check that the configured source variable is set on the host. Keep its value out of the command line.']],
  ['KERNEL_CREDENTIALS_VALUE_INVALID', ['A host credential has an invalid length or contains unsupported characters.', 'Check its length, surrounding whitespace and control characters without printing the value.']],
  ['KERNEL_CREDENTIALS_UNSUPPORTED', ['This backend cannot supply the requested credential bindings.', 'Use a backend with verified credential support or remove the bindings if the workload needs no credentials.']],
  ['KERNEL_EGRESS_CREDENTIAL_UNAVAILABLE', ['The proxy could not bind the requested upstream credential.', 'Check the host credential source and its binding to the permitted upstream host.']],
  ['KERNEL_EGRESS_DIR_UNSAFE', ['The proxy could not establish a private socket directory.', 'Use a short, private temporary directory owned by the current user with mode 0700.']],
  ['KERNEL_TTY_UNSUPPORTED', ['The selected backend cannot confine an interactive terminal.', 'Run the command without a terminal or choose a backend with verified terminal support.']],
  ['KERNEL_BUDGET_UNSUPPORTED', ['The requested resource limits cannot be enforced by this backend.', 'Choose supported limits that meet the policy or use another backend.']],
  ['KERNEL_POLICY_NOT_ENFORCED', ['The wrapper requires a policy in enforcement mode.', 'Review the policy, select enforce mode and try again.']],
  ['KERNEL_WSL2_REPORT_CHANNEL_UNAVAILABLE', ['The WSL2 guest has no verified channel for its confinement report.', 'Use a supported Linux environment until the guest can deliver a verified report.']],
  ['KERNEL_USERNS_REQUIRED', ['This run needs more denied-path masks than the container runtime fallback can apply (at most 64), or asks for a mask manifest this backend cannot apply. Nested user namespaces are required for that and are not available here.', 'Reduce the number of denied files and folders, or run on a host that allows nested user namespaces.']],
  ['KERNEL_EGRESS_POLICY_INVALID', ['The egress request is not acceptable: it needs one to 32 exact host names (no wildcards, no IP addresses) or a valid proxy socket and token.', 'List exact domain names only, or turn egress off; without it the run has no network.']],
  ['KERNEL_EGRESS_UNSUPPORTED', ['Egress through the confined proxy is not supported on this platform or build, so the run was refused instead of running with a different network setup.', 'Run without egress (the default, no network), or use Linux with a build that includes the egress proxy.']],
  ['KERNEL_EGRESS_BRIDGE_UNAVAILABLE', ['The in-sandbox loopback bridge for egress is not present in the private launcher state, so the run was refused.', 'Run secvelope setup again with a build that includes the bridge, or run without egress.']],
  ['KERNEL_EGRESS_PROXY_UNAVAILABLE', ['The host egress proxy could not be started, so the run was refused.', 'Run without egress, or check the proxy module and try again.']],
  ['KERNEL_EGRESS_PROXY_DIED', ['The host egress proxy stopped while the workload was running, so the workload was killed and the run failed closed.', 'Run again; if it repeats, run without egress.']],
  ['KERNEL_SANDBOX_ENV_INVALID', ['The generated sandbox environment input is not acceptable: it must be a fixed file of at most 4 KB with placeholder or plain settings only, and no raw credential values.', 'Pass only managed placeholders and plain settings, or run without the environment file; host variables are never passed through.']],
  ['KERNEL_MASK_INVALID', ['A denied-path mask is not a plain workspace-relative path the kernel can mask safely.', 'Rename the path, or remove it from the denied set.']]
]) };
