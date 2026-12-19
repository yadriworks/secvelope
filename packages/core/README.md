# @yadriworks/ringwall-core

The library behind the Ringwall CLI: explicit policy loading and validation, canonical
paths, glob programs, the tool-call decision gate and receipt utilities. It has no
runtime dependencies and no agent-host integration of its own; for that, use
[@yadriworks/ringwall-cli](https://www.npmjs.com/package/@yadriworks/ringwall-cli),
which bundles this package.

## Install

```sh
npm install @yadriworks/ringwall-core
```

## Documentation

The main README: <https://github.com/yadriworks/ringwall#readme>

`analyzeBash(command)` exposes the same bounded static shell analysis used by the gate.
It reports parsed read/write paths or a refusal; it executes no command. Without a
caller-supplied context, environment expansions and globs remain unresolved. An analysis
result describes command effects and does not grant permission to run the command.

## License

AGPL-3.0-only. A commercial licence is available; see COMMERCIAL-LICENSE.md.

NOTICE and LICENSES/MIT-derived.txt name the portions that derive from MIT-licensed
source.
