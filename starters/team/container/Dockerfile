# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# An agent image with Secvelope's tool-call gate set up at build time (docs/kubernetes.md).
#
# Build context (one folder):
#   secvelope/  the CLI tarball, made in a Secvelope checkout with
#              `node scripts/pack-cli.js <this folder>/secvelope` (it carries the core package inside;
#              once the packages are published, `npm install -g @yadriworks/secvelope-cli` instead)
#   app/       the project the agent works in. If app/.secvelope exists (a policy a person reviewed
#              and accepted with `secvelope policy accept` on a desktop), it is baked as it is.
#
#   docker build -t agent-secvelope -f Dockerfile .
#   docker run --rm agent-secvelope
FROM node:22-slim

# The CLI, installed offline from the tarball: nothing else is fetched for it.
COPY secvelope/ /tmp/secvelope/
RUN npm install --global --offline --no-audit --no-fund /tmp/secvelope/yadriworks-secvelope-cli-*.tgz && rm -rf /tmp/secvelope && secvelope --version

# The project lives under /work so a Kubernetes pod can put /work on a writable volume
# and keep the root filesystem read-only (examples/kubernetes/job.yaml).
RUN mkdir -p /work && chown node:node /work
USER node
ENV HOME=/tmp
WORKDIR /work/app
# .secvelope must belong to the user that runs the agent (mode 0700/0600, as Secvelope wrote it).
COPY --chown=node:node app/ /work/app/

# Secvelope binds .secvelope to the absolute folder it was set up in. A .secvelope made on a desktop
# at another path is rebound here: inside the build the desktop path does not exist, so relocate
# accepts it as a move, records it as a signed event, rewrites the rules that named the old path
# and keeps the person's acceptance. A project without .secvelope skips this step.
RUN if [ -d .secvelope ] && ! grep -q '"project": "/work/app"' .secvelope/config.json; then secvelope relocate --project /work/app; fi

# Set up (or keep) the policy, start the gate once, then stop it and confirm .secvelope holds no
# runtime state (no runtime.json token, no service or receipt lock): safe to bake into a layer.
RUN secvelope init --project /work/app --mode enforce --no-hooks --for-image --json

# A smoke run: one tool call through the gate per line. Replace with your agent; it calls
# `secvelope check --project /work/app` before each tool call (docs/any-agent.md).
CMD ["sh", "-c", "echo '{\"tool\":\"read\",\"path\":\"README.md\"}' | secvelope check --project /work/app --json && echo '{\"tool\":\"read\",\"path\":\".env\"}' | secvelope check --project /work/app --json; secvelope verify --project /work/app --json"]
