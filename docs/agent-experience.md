# From a plain-English request to a confined agent session

**Product design · Crawl, Walk, Run**
A developer should be able to tell Secvelope what an agent may do, check the consequences and run a supported agent through its familiar interface. The developer should never have to guess whether a rule is active or which processes it covers.

## What you can try today

In a disposable, initialised Claude Code project with a `src/` directory, try the built-in English grammar. The [drafting guide](policy-drafts.md) also covers optional local model assistance.

```sh
secvelope policy draft "Claude may read the project, edit only src/, and never read secrets"
secvelope policy audit
secvelope policy simulate
```

On the standard template, expect the following preview.

| Example | If enforced | Why |
| --- | --- | --- |
| Read README.md | Allow | The file is in the project. |
| Edit src/example.js | Allow | The edit stays in the approved folder. |
| Edit README.md | Deny | Only src/ is writable. |
| Read .env | Deny | The filename matches the secret rules. |
| Run pwd through Bash | Deny | This file-only draft disables shell tools. |

The examples simulate routed calls. They leave the active policy and project files alone. Filename rules cannot detect a password pasted into an ordinary source file. A human reviews the exact version before applying it with `secvelope policy apply`. Applying preserves the project mode. Check `secvelope status` for the mode and hook before relying on a block.

The [kernel preview](kernel.md) covers selected workloads started through Secvelope. A hook in an existing agent session checks routed calls. It does not place the entire agent in a virtual machine.

## The target conversation

**Developer**
“Let Claude edit src/ and run tests. Ask me before installing packages. Keep secrets private and never push without my approval.”

**Secvelope**
“Which test command should I allow? Which package registry do you trust? I can exclude named files and folders. Where are your credentials stored?”

**Developer**
“Use npm test. Only use our approved registry. Exclude .env files and credentials/. Keep network access off during tests.”

**Secvelope**
“I still need the registry address. Until you supply one, installs stay blocked. Tests may execute project code, including child processes. I’ll show you which files those processes can access. The agent can propose a push, and only you can approve the exact destination and commit.”

Secvelope should show the user what would change before asking for approval. If the selected runtime cannot enforce a requirement, it must identify the gap and refuse that launch. A narrower draft requires an explicit decision. A local model may propose structured rules. The validator determines what the selected backend can implement. No model output is itself permission.

## Crawl · Make the policy understandable

1. **Describe.** Start with one sentence or choose an offline example. Show which clause needs correction without repeating private text. Keep the last good draft available.
2. **Review.** Show the mode, affected files, blocked tools and actions that need another enforcement layer. Include an allowed and a denied example. Explain when a request would remove a tool the developer expects to use.
3. **Rehearse.** Compare current and proposed decisions locally. Let the owner revise, discard or approve one exact version. Repeat review if the policy changed.
4. **Check the machine.** Report the actual backend, what was tested and which controls are missing. If an agent session is unavailable, leave the user at the preview.

**Exit test** — A developer can correct a mixed request, predict the three file decisions and verify that an unsuccessful attempt leaves their active policy unchanged. A separate live workload check confirms the advertised isolation on the selected host.

## Walk · Complete a real job with one agent

The proposed command `secvelope start claude` would open the agent in the approved workspace. This is a design example. The current preview has no such command.

| Moment | What the developer should see | Evidence to keep |
| --- | --- | --- |
| Start | Agent, workspace, limits, effective policy and actual isolation | Approved policy version and verified launch |
| Work | Familiar terminal, working tests and an explanation for blocked access | Results of child-process and file checks |
| Request access | Registry, purpose and requested duration, with a safe decline option | Decision from the trusted host |
| Propose a push | Exact repository, remote, branch, commit and expiry | Single-use decision bound to the proposal |
| Stop | Exit reason, changed files, cleanup and any gaps in observation | Verifiable launch and exit records |

The host retains approval controls and credentials. A broker mediates supported requests. A missing broker closes that route. Direct pushes stay disabled. An agent cannot approve itself. Closing the terminal must end the whole session and clean up temporary state.

**Exit test** — A real, unmodified supported agent edits an allowed file and runs a test. A restricted read is refused for the agent and a child. A declined action stays blocked. An interrupt leaves no running descendants. A verifier can explain what happened and identify missing evidence.

## Run · Make support claims repeatable

- Repeat the same job with Claude Code, Codex CLI, Gemini CLI and a custom fixture. Document configuration, supported features and gaps per profile. Proposed shortcuts include `secvelope start codex` and `secvelope start gemini`.
- Offer a dedicated guest as an explicit option. Identify the actual boundary in both preview and receipt. A shared Linux VM hosting a container does not count as a dedicated guest. Refuse an unavailable isolation level.
- Measure first-use outcomes with held-out requests and consenting users. Track incorrect grants separately from unnecessary refusals. An apparently smooth interaction cannot compensate for an unexpected permission.
- Freeze a reproducible build. Show platform, architecture, backend, test counts, outstanding failures and unverified combinations. Supply the exact artifacts and evidence for [independent qualification](qualification.md).

**Exit test** — Each advertised configuration has a reproducible result. Unsupported combinations are visible before launch. A missing receipt, an untested platform or a skipped requirement remains open.

## Separate release decision

Implementation ends with a reviewable build and an honest gap report. Independent qualification evaluates that build separately. Keep kernel reports unqualified until the documented criteria are satisfied. Publication requires a separate owner decision.
