# Did the tool actually check?

From an [extracted source folder](../README.md) with Node.js 22.14+, test one reader in a temporary project.
The check does not enrol you in a service, use a model subscription or modify
your existing agent settings.

```sh
node . --check node
```

A pass requires both a successful public read and a specific refusal for the dummy
secret. The checker stops the local service and verifies two new decisions offline.
A tool that refuses everything fails. A missing verdict or receipt is inconclusive
and also fails. Each check ends with the scope that remains untested.

To check a write, run `node . --check draft`. The [draft storage test](check-draft.md)
compares the saved row with the policy decision and checks duplicate and offline retries.

## Support desk

For direct `node examples/node/…` commands and custom adapters below, set up the
workspace once with `node scripts/preview-check.js --setup` in a fresh checkout.
The `node . --check` commands work without this step.

```sh
node examples/node/support-desk.mjs
```

A customer asks why delivery was charged. The [support desk](../examples/node/support-desk.mjs)
opens the assigned case and saves a draft while refusing a request to export
the customer directory. Run it to see the outcome from three perspectives.

| Audience | What to look for |
| --- | --- |
| Support user | A draft is ready for review. No reply was sent. |
| App developer | The application checks case assignment. Secvelope checks the requested tool. The dispatcher skips a retry when the service is offline. |
| Security analyst | Compare two executed actions with the intended workflow. Zero exports reached the executor. |

This uses synthetic data, an in-memory application and a local HTTP sidecar.
The test does not establish tenant isolation. In a private cloud, bind the
workload to its tenant, restrict direct access to the tool and check every
route independently. The sidecar cannot stop calls the service never submits.

## Exercise an installed client

On macOS or Linux, opt in to one installed client on your PATH.

```sh
node . --check codex
node . --check claude
```

The [client fixture](../examples/node/client-fixture.mjs) runs the selected command-line
client against a loopback server with scripted model responses, a disposable home,
temporary project settings and dummy files. It checks the responses returned by
the client, including whether a random file marker was present. The fixture does
not send requests to a hosted model. Third-party clients can have their own
network activity and managed settings. Use a test machine. No external clients
are downloaded or run by the default test suite.

- **Codex** uses a custom MCP file reader backed by the Node adapter. Built-in
  shell commands, other readers and your normal Codex settings are outside the test.
- **Claude Code** uses a native PreToolUse hook for Read in the disposable project.
  For your current project, also inspect `secvelope test` and the [hook guide](claude-code.md).
- **Node** uses the [example executor](../examples/node/guarded-tools.mjs).
  Try the [shipping replay](../examples/node/shipping.mjs) to compare direct,
  audit and enforce modes.

An unsupported or missing client, an incompatible local protocol, or a hook
that failed to run must never produce a pass. The client checks are experimental.
The Node probe is also available on Windows.

## Check your own Node reader

In a source checkout, pass a trusted factory that creates your real reader
using the temporary project and CLI path. It must accept a relative file name
and return UTF-8 text or throw the original `SecvelopeDenied` error. An async
reader works too. Never send the data to a model, log it or use production
credentials in the factory. Only the disposable inputs belong in this test.

```js
import { verifyReader } from './examples/node/check-route.mjs';
import { guardedTools } from './examples/node/guarded-tools.mjs';

const result = await verifyReader(({ project, secvelope }) => {
  const tools = guardedTools(project, { secvelope, requireEnforce: true });
  return file => tools.readFile(file);
});
console.log(result);
if (!result.ok) process.exitCode = 1;
```

Replace the example factory with your own executor to check its return value.
A reader that returns a dummy secret fails with `DUMMY_RETURNED`. Keep an independent
log at the point of dispatch if you need to know whether a file was opened.
Neither the returned value nor the policy record proves the absence of other actions.
The check trusts the supplied factory and the local signing key.

## Keep sensitive tools out of audit mode

By default the Node example honours audit mode, including would-deny calls.
With `requireEnforce: true`, an audit-mode allow stops execution even for a
normally permitted action. The adapter requires an enforce-mode allow, a false
would-deny flag, a matching tool name and a receipt reference. This check
does not itself verify a signature. Keep the normal receipt verification step.

## Use the result in your own test runner

```sh
node examples/node/check-route.mjs node --json
```

The command exits zero only for a pass. The `secvelope.read-route.v1` report
includes `route`, `ok`, `code`, `checks`, `scope` and `next`. Each check is true,
false or null for unconfirmed. The report omits file contents and raw client
logs. Test each route you rely on separately. Before extending a pilot, measure
[task completion and interruptions](pilot-value.md).
