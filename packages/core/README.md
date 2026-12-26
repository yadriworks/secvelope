# @yadriworks/secvelope-core

The library behind the Secvelope CLI: explicit policy loading and validation, canonical
paths, glob programs, the tool-call decision gate and receipt utilities. It has no
runtime dependencies and no agent-host integration of its own; for that, use
[@yadriworks/secvelope-cli](https://www.npmjs.com/package/@yadriworks/secvelope-cli),
which bundles this package.

**Using Secvelope at work?** [Contact us about a pilot, deployment support or commercial licensing](mailto:support@yadriworks.ai?subject=Secvelope%20for%20our%20team).
Tell us which agents you use and what calls you want to control. Unmodified internal use is free under the [published terms](https://github.com/yadriworks/secvelope/blob/main/COMMERCIAL-LICENSE.md).

## Install

```sh
npm install @yadriworks/secvelope-core
```

## Documentation

The main README: <https://github.com/yadriworks/secvelope#readme>

`analyzeBash(command)` exposes the same bounded static shell analysis used by the gate.
It reports parsed read/write paths or a refusal; it executes no command. Without a
caller-supplied context, environment expansions and globs remain unresolved. An analysis
result describes command effects and does not grant permission to run the command.

## License

AGPL-3.0-only. A commercial licence is available; see COMMERCIAL-LICENSE.md.

NOTICE and LICENSES/MIT-derived.txt name the portions that derive from MIT-licensed
source.
