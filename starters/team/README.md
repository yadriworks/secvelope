# Team starter: shared repos, CI and containers

For engineering and platform teams. About 80% done: a shared policy to review, a manual-only
GitHub Actions workflow, the Docker/Kubernetes recipe from [`examples/kubernetes/`](../../examples/kubernetes/),
and a script that collects each project's verified action log.

## Quick start (under 1 minute)

In the team repository, from a clone of Ringwall:

```sh
sh /path/to/ringwall/scripts/install.sh --profile team --source /path/to/ringwall
export PATH="$HOME/.local/bin:$PATH"
sh .ringwall-starter/setup-team.sh
```

Or with the one-line installer, once the repository is public:

```sh
curl -fsSL https://raw.githubusercontent.com/yadriworks/ringwall/main/scripts/install.sh | sh -s -- --profile team
```

The installer builds the CLI from this repository. Never use `npx ringwall`: that name on npm
belongs to an unrelated package.

## What is in this folder

| File | What it is |
|---|---|
| `policy.json` | The shared baseline: the `claude-code@3` policy in enforce mode. |
| `setup-team.sh` | Initializes the checkout, writes `.ringwall-team/`, copies the workflow and container recipe, collects the action log. |
| `.github/workflows/ringwall-policy.yml` | CI template with `workflow_dispatch` only: no push, pull request or schedule trigger. Actions are pinned to commit SHAs. |
| `container/Dockerfile`, `container/job.yaml` | Agent image and Kubernetes Job from `examples/kubernetes/`. |
| `collect-action-log.sh` | Verifies the signed receipts, then writes `verify.json`, `sessions.json` and `decisions.ndjson` to `ringwall-action-log/`. |

## Sharing the policy

`.ringwall/` is local state that `ringwall init` writes, so the shared copy goes to
`.ringwall-team/policy.json`, which the team commits and reviews. To adopt it in a checkout, copy it
over `.ringwall/policy.json`, run `ringwall policy check`, then run `ringwall policy accept`
yourself in a terminal.

## Limits

There is no central policy, managed install or fleet inventory yet: each checkout runs its own gate,
and the collector gathers logs per project ([KNOWN-ISSUES.md](../../KNOWN-ISSUES.md), ENT-3).
