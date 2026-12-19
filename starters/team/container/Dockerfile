# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# An agent image with Ringwall's tool-call gate set up at build time (docs/kubernetes.md).
#
# Build context (one folder):
#   ringwall/  the CLI tarball, made in a Ringwall checkout with
#              `node scripts/pack-cli.js <this folder>/ringwall` (it carries the core package inside;
#              once the packages are published, `npm install -g @yadriworks/ringwall-cli` instead)
#   app/       the project the agent works in. If app/.ringwall exists (a policy a person reviewed
#              and accepted with `ringwall policy accept` on a desktop), it is baked as it is.
#
#   docker build -t agent-ringwall -f Dockerfile .
#   docker run --rm agent-ringwall
FROM node:20-slim

# The CLI, installed offline from the tarball: nothing else is fetched for it.
COPY ringwall/ /tmp/ringwall/
RUN npm install --global --offline --no-audit --no-fund /tmp/ringwall/yadriworks-ringwall-cli-*.tgz && rm -rf /tmp/ringwall && ringwall --version

# The project lives under /work so a Kubernetes pod can put /work on a writable volume
# and keep the root filesystem read-only (examples/kubernetes/job.yaml).
RUN mkdir -p /work && chown node:node /work
USER node
ENV HOME=/tmp
WORKDIR /work/app
# .ringwall must belong to the user that runs the agent (mode 0700/0600, as Ringwall wrote it).
COPY --chown=node:node app/ /work/app/

# Ringwall binds .ringwall to the absolute folder it was set up in. A .ringwall made on a desktop
# at another path is rebound here: inside the build the desktop path does not exist, so relocate
# accepts it as a move, records it as a signed event, rewrites the rules that named the old path
# and keeps the person's acceptance. A project without .ringwall skips this step.
RUN if [ -d .ringwall ] && ! grep -q '"project": "/work/app"' .ringwall/config.json; then ringwall relocate --project /work/app; fi

# Set up (or keep) the policy, start the gate once, then stop it and confirm .ringwall holds no
# runtime state (no runtime.json token, no service or receipt lock): safe to bake into a layer.
RUN ringwall init --project /work/app --mode enforce --no-hooks --for-image --json

# A smoke run: one tool call through the gate per line. Replace with your agent; it calls
# `ringwall check --project /work/app` before each tool call (docs/any-agent.md).
CMD ["sh", "-c", "echo '{\"tool\":\"read\",\"path\":\"README.md\"}' | ringwall check --project /work/app --json && echo '{\"tool\":\"read\",\"path\":\".env\"}' | ringwall check --project /work/app --json; ringwall verify --project /work/app --json"]
