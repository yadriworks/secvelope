# Review a coding policy before applying it

For interactive setup, see [Design a policy before an agent starts](policy-designer.md).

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

## Verify the result

Start with the [browser demo](https://secvelope.yadriworks.ai/) to see signed examples without installing anything. It uses fictional requests. It cannot inspect your agent.

In a disposable project, check the folder, allowed tools and changed paths before approving the draft. Keep the draft inactive if any permission is unexpected. After approval, run `secvelope status` and check for enforce mode. In a second terminal in the same project, run `secvelope trustview`.

Request a read of a public README and then a read of a dummy `.env` through a connected tool. Check the allowed and blocked decisions. Run `secvelope verify` to verify the local decision receipts. A receipt records the decision. Check the tool output separately to establish whether a permitted action ran.

For agents without a native hook, [route every tool request through a trusted executor](any-agent.md). The [qualification guide](qualification.md) explains the limits of the kernel preview.
