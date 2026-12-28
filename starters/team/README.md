# Team starter: shared repos, CI and containers

For engineering and platform teams. About 80% done: a shared policy to review, a manual-only
GitHub Actions workflow, the Docker/Kubernetes recipe from [`examples/kubernetes/`](../../examples/kubernetes/),
and a script that collects each project's verified action log.

## Quick start (under 1 minute)

In the team repository, from a clone of Secvelope:

```sh
sh /path/to/secvelope/scripts/install.sh --profile team --source /path/to/secvelope
export PATH="$HOME/.local/bin:$PATH"
sh .secvelope-starter/setup-team.sh
```

Or with the one-line installer:

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/secvelope/v0.6.1+secvelope/scripts/install.sh | sh -s -- --ref v0.6.1+secvelope --profile team
```

The installer builds the CLI from this repository. The npm package for the CLI is `@yadriworks/secvelope-cli`.

## What is in this folder

| File | What it is |
|---|---|
| `policy.json` | The shared baseline: the `claude-code@3` policy in enforce mode. |
| `setup-team.sh` | Initializes the checkout, writes `.secvelope-team/`, copies the workflow and container recipe, collects the action log. |
| `.github/workflows/secvelope-policy.yml` | CI template with `workflow_dispatch` only: no push, pull request or schedule trigger. Actions are pinned to commit SHAs. |
| `container/Dockerfile`, `container/job.yaml` | Agent image and Kubernetes Job from `examples/kubernetes/`. |
| `collect-action-log.sh` | Verifies the signed receipts, then writes `verify.json`, `sessions.json` and `decisions.ndjson` to `secvelope-action-log/`. |

## Sharing the policy

`.secvelope/` is local state that `secvelope init` writes, so the shared copy goes to
`.secvelope-team/policy.json`, which the team commits and reviews. To adopt it in a checkout, copy it
over `.secvelope/policy.json`, run `secvelope policy check`, then run `secvelope policy accept`
yourself in a terminal.

## Limits

There is no central policy, managed install or fleet inventory yet: each checkout runs its own gate,
and the collector gathers logs per project ([KNOWN-ISSUES.md](../../KNOWN-ISSUES.md), ENT-3).
