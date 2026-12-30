// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { gateFiles, readTextOrFail, sha256Hex, opaqueId, runCli } = require('./lib/scan-utils');
// Workflow changes require an explicit corresponding contract review. Exact
// bytes prevent an inactive job or a comment from standing in for a real gate.
const WORKFLOWS = Object.fromEntries([
  [
    "metr-weekly-redteam.yml",
    "41a276bde8d40ba0b44d5ddda8281761dd493499560905c5b8cc9491cab7124e"
  ],
  [
    "weekly-release-gate.yml",
    "d16ddc16730ea1669b9689361deea1588a9912ff5c0966febd99d39d0f60f640"
  ],
  [
    "ci.yml",
    "50f5a4efb6c7eff5d08829c69bb14b90d131934e3772742b40ced268031b91c9"
  ],
  [
    "license-header.yml",
    "170a966927f806093c4fc64a8a4b186cc338b7eb45e7d13423136072fdbac2d1"
  ],
  [
    "scrub-check.yml",
    "c0850a5b8add782bec08134b072e45a4f958e9361bce7548aa11c8e855ea19db"
  ],
  [
    "release-npm.yml",
    "c15e5620914cd471f4e54e11fb2846d49a6fedb0dfa43d86d30e03698d37e0d6"
  ],
  [
    "secret-scan.yml",
    "4e7ed05f2093dfa8cc137c7a98cfdfe79ccca8c167e0e6255f66ecd88ccc86f6"
  ]
]);
const REQUIRED = [
  ".github/CODEOWNERS",
  ".github/PULL_REQUEST_TEMPLATE.md",
  ".github/dependabot.yml",
  ".github/workflows/ci.yml",
  ".github/workflows/license-header.yml",
  ".github/workflows/scrub-check.yml",
  ".github/workflows/secret-scan.yml",
  ".gitattributes",
  ".gitignore",
  ".gitleaks.toml",
  ".npmrc",
  "CHANGELOG.md",
  "CLA.md",
  "CODE_OF_CONDUCT.md",
  "COMMERCIAL-LICENSE.md",
  "CONTRIBUTING.md",
  "LICENSE",
  "LICENSES/Apache-2.0.txt",
  "NOTICE",
  "PROVENANCE.md",
  "README.md",
  "SECURITY.md",
  "package-lock.json",
  "package.json",
  "scripts/check-headers.js",
  "scripts/check-identity.js",
  "scripts/check-no-leak.js",
  "scripts/run-tests.js",
  "scripts/lib/run-npm.js",
  "scripts/check-require-graph.js",
  "scripts/check-scaffold.js",
  "scripts/check-scrub.js",
  "scripts/check-secrets.js",
  "scripts/lib/scan-utils.js",
  "scripts/scrub-policy.json",
  "test/scaffold.test.js",
  "packages/core/package.json",
  "packages/core/index.js",
  "packages/core/src/policy/schema.json",
  "packages/core/NOTICE",
  "test/policy.test.js",
  "test/gate.test.js",
  "test/receipts.test.js",
  "examples/LICENSE",
  "policies/LICENSE"
];
const CORE_PACKAGE = {"name":"@yadriworks/secvelope-core","version":"0.5.1","private":true,"description":"Explicit policy loading, validation, canonical paths and glob programs","keywords":["secvelope","ai-agents","policy","guardrails","glob","receipts"],"type":"commonjs","main":"index.js","exports":{".":"./index.js","./schema.json":"./src/policy/schema.json"},"license":"SEE LICENSE IN LICENSE","repository":{"type":"git","url":"git+https://github.com/yadriworks/secvelope.git","directory":"packages/core"},"homepage":"https://github.com/yadriworks/secvelope#readme","bugs":{"url":"https://github.com/yadriworks/secvelope/issues"},"publishConfig":{"access":"public"},"engines":{"node":">=22.14.0"},"files":["index.js","src/policy","src/gate","src/receipts","src/store","LICENSE","LICENSES/MIT-derived.txt","NOTICE","COMMERCIAL-LICENSE.md","README.md"]};
const SCRIPTS = {"test":"node scripts/run-tests.js test/local-cli.test.js test/scaffold.test.js test/identity-gate.test.js test/policy.test.js test/gate.test.js test/gate/command-matching.test.js test/receipts.test.js test/receipts/segments.test.js test/receipts/honesty.test.js test/cli.test.js test/kernel-messages.test.js test/cli/kernel-errors.test.js test/messages.test.js test/cli/human.test.js test/cli/cli-ux.test.js test/cli-help.test.js test/claude-template.test.js test/mac-profile.test.js test/claude-gate.test.js test/claude-hook-install.test.js test/claude-init.test.js test/any-agent.test.js test/booking-host.test.js test/coding-agent.test.js test/agent-examples.test.js test/cli/runs.test.js test/cli/selftest.test.js test/standard.test.js test/standard-cli.test.js test/calibration/evasion.test.js test/calibration/corpus4.test.js test/cli/observe.test.js test/packaging/tarball-contents.test.js test/gate/compound-syntax.test.js test/gate/tamper-rules.test.js test/calibration/metamorphic.test.js test/fuzz/bash-grammar.test.js test/cli/policy-guard.test.js test/cli/hook-deadline.test.js test/supply-chain.test.js test/kernel-path-filter.test.js test/examples-fetch.test.js test/cli/first-run.test.js test/cli/serve-idle.test.js test/cli/container-init.test.js test/public-docs.test.js test/ai/budget.test.js test/ai/cost.test.js test/ci-kernel-job.test.js test/packaging/release-docs.test.js test/mcp-config.test.js test/mcp-keychain.test.js test/cli/connect-lock.test.js test/cli/connect-loopback.test.js test/mcp-proxy.test.js test/mcp-postgres.test.js test/mcp-pin.test.js test/mcp-cli.test.js test/first-run.test.js test/audit-default.test.js test/presence.test.js test/remote.test.js test/upload.test.js test/mvp2-integration.test.js test/allow.test.js test/policy-test-audit.test.js test/managed-cursor.test.js test/gate/hard-protect.test.js test/gate/audit-refusals.test.js test/gate/exceptions.test.js test/cli/stop-tally.test.js test/cli/hollow-policy.test.js test/lanes/mvp1-core.test.js test/lanes/mvp1-cli.test.js test/lanes/mvp1-mcp.test.js test/lanes/mvp2.test.js test/docs/honest-claims.test.js test/cli/upload-canary-e2e.test.js test/cli/policy-export-sentinel.test.js test/audit-evidence.test.js test/calibration/non-coding.test.js test/cli/retention.test.js test/gate/control-flow-usability.test.js test/otlp-exporter.test.js test/platform-windows.test.js test/release-sbom.test.js test/server-sidecar.test.js test/workflow-envelope.test.js test/workflow-project.test.js test/workflow-cli.test.js test/policy-compiler.test.js test/policy-draft.test.js test/policy-simulation.test.js test/policy-draft-cli.test.js test/policy-model.test.js test/policy-provider.test.js test/policy-conversation.test.js test/policy-chat.test.js test/workflow-model.test.js test/workflow-drafter.test.js test/workflow-preview.test.js test/workflow-bundle.test.js test/workflow-bundle-cli.test.js test/subfolder-discovery.test.js test/typed-tools-approval.test.js test/gate/detach-persistence.test.js test/gate/tmp-grant.test.js test/persona-pages.test.js","check:scrub":"node scripts/check-scrub.js","check:identity":"node scripts/check-identity.js","check:headers":"node scripts/check-headers.js","check:require-graph":"node scripts/check-require-graph.js","check:scaffold":"node scripts/check-scaffold.js","check:calibration":"node scripts/check-calibration.js","calibration:update":"node scripts/check-calibration.js --update","release:check":"node scripts/release-check.js"};
const CLI_PACKAGE = {"name":"@yadriworks/secvelope-cli","version":"0.5.1","private":true,"description":"Local policy control plane and kernel-confined process launcher","keywords":["secvelope","ai-agents","coding-agent","claude-code","pretooluse","hooks","policy","guardrails","landlock","cli"],"type":"commonjs","bin":{"secvelope":"bin/secvelope.cjs"},"license":"SEE LICENSE IN LICENSE","repository":{"type":"git","url":"git+https://github.com/yadriworks/secvelope.git","directory":"packages/cli"},"homepage":"https://github.com/yadriworks/secvelope#readme","bugs":{"url":"https://github.com/yadriworks/secvelope/issues"},"publishConfig":{"access":"public"},"engines":{"node":">=22.14.0"},"dependencies":{"@yadriworks/secvelope-core":"0.5.1"},"bundledDependencies":["@yadriworks/secvelope-core"],"files":["bin","lib","native","LICENSE","NOTICE","COMMERCIAL-LICENSE.md","README.md"]};
const MIT_NOTICE_SHA256 = "1448d6747e12b91c763637ccdcfd8eafe61fd450a8fd4db69eac68fb507d5cb3";
function checkScaffold(root) {
  const files = gateFiles(root), set = new Set(files), violations = [];
  const add = (rel, rule) => violations.push({ rule, fileId: opaqueId(rel) });
  for (const rel of REQUIRED) if (!set.has(rel)) add(rel, 'missing-required-file');
  for (const rel of files) {
    if (rel.split('/').includes('.gitleaksignore')) add(rel, 'forbidden-ignore');
    if (rel.startsWith('.github/workflows/') && !Object.hasOwn(WORKFLOWS, rel.slice('.github/workflows/'.length)))
      add(rel, 'unexpected-workflow');
    if (rel.endsWith('package.json') && !['launcher/package.json', 'package.json', 'packages/core/package.json', 'packages/cli/package.json'].includes(rel)) add(rel, 'unexpected-package');
  }
  for (const [name, digest] of Object.entries(WORKFLOWS)) {
    const rel = `.github/workflows/${name}`;
    if (!set.has(rel) || sha256Hex(readTextOrFail(root, rel)) !== digest) add(rel, 'workflow-contract');
  }
  if (readTextOrFail(root, '.gitleaks.toml') !== '[extend]\nuseDefault = true\n') add('.gitleaks.toml', 'scanner-policy');
  if (readTextOrFail(root, '.npmrc') !== 'engine-strict=true\nignore-scripts=true\nfund=false\naudit=false\n') add('.npmrc', 'npm-policy');
  if (sha256Hex(readTextOrFail(root, 'launcher/package.json')) !== '50334d5484c0bb465ce29f10b9d0b27a472cf54b2ee50df596f9ceadc1cb270d') add('launcher/package.json', 'launcher-contract');
  const pkg = JSON.parse(readTextOrFail(root, 'package.json'));
  if (pkg.name !== '@yadriworks/secvelope-workspace' || pkg.private !== true || pkg.version !== '0.0.0' ||
      pkg.license !== 'SEE LICENSE IN LICENSE' || pkg.engines?.node !== '>=22.14.0') add('package.json', 'package-identity');
  for (const key of ['bin', 'exports', 'optionalDependencies', 'peerDependencies', 'bundledDependencies'])
    if (Object.hasOwn(pkg, key)) add('package.json', 'unimplemented-package-surface');
  if (Object.keys(pkg.dependencies || {}).length || JSON.stringify(pkg.devDependencies) !== JSON.stringify({ acorn: '8.18.0', ajv: '8.20.0' }))
    add('package.json', 'dependency-contract');
  for (const key of Object.keys(pkg.scripts || {})) {
    if (/^(?:pre|post)?(?:install|publish|pack|prepare|version)$/.test(key)) add('package.json', 'lifecycle-script');
  }
  const lock = JSON.parse(readTextOrFail(root, 'package-lock.json'));
  if (lock.lockfileVersion !== 3 || lock.name !== pkg.name || lock.version !== pkg.version ||
      sha256Hex(readTextOrFail(root, 'package-lock.json')) !== 'bbdc07af7b3e5b99c65254537ecbbe64aacd8493aa99f87df41232ee124ea0a0') add('package-lock.json', 'lock-contract');
  const top = lock.packages?.[''], parser = lock.packages?.['node_modules/acorn'];
  if (top?.name !== pkg.name || top?.license !== pkg.license ||
      JSON.stringify(top?.devDependencies) !== JSON.stringify(pkg.devDependencies) ||
      Object.keys(top?.dependencies || {}).length || parser?.version !== '8.18.0' || parser?.dev !== true ||
      parser?.resolved !== 'https://registry.npmjs.org/acorn/-/acorn-8.18.0.tgz' ||
      parser?.integrity !== 'sha512-lGq+9yr1/GuAWaVYIHRjvvySG5/4VfKIvC8EWxStPdcDh/Ka7FG3twP6v4d5BkravUilhIAsG4Qj83t02LWUPQ==' ||
      Object.keys(parser?.dependencies || {}).length || parser?.hasInstallScript) add('package-lock.json', 'parser-lock-contract');
  if (JSON.stringify(pkg.workspaces) !== JSON.stringify(['packages/core', 'packages/cli']) ||
      JSON.stringify(pkg.scripts) !== JSON.stringify(SCRIPTS)) add('package.json', 'workspace-test-contract');
  const cli = JSON.parse(readTextOrFail(root, 'packages/cli/package.json'));
  if (JSON.stringify(cli) !== JSON.stringify(CLI_PACKAGE)) add('packages/cli/package.json', 'cli-package-contract');
  for (const rel of ['packages/cli/LICENSE', 'packages/cli/NOTICE', 'packages/cli/bin/secvelope.cjs']) if (!set.has(rel)) add(rel, 'missing-cli-file');
  if (readTextOrFail(root, 'packages/cli/LICENSE') !== readTextOrFail(root, 'LICENSE')) add('packages/cli/LICENSE', 'packed-cli-license-contract');
  const core = JSON.parse(readTextOrFail(root, 'packages/core/package.json'));
  if (JSON.stringify(core) !== JSON.stringify(CORE_PACKAGE)) add('packages/core/package.json', 'core-package-contract');
  for (const rel of ['LICENSES/MIT-derived.txt', 'packages/core/LICENSES/MIT-derived.txt'])
    if (sha256Hex(readTextOrFail(root, rel)) !== MIT_NOTICE_SHA256) add(rel, 'source-notice-contract');
  if (readTextOrFail(root, 'packages/core/LICENSE') !== readTextOrFail(root, 'LICENSE')) add('packages/core/LICENSE', 'packed-license-contract');
  // Each package ships the dual-licensing terms as a byte-identical copy of the root file,
  // and its own README.
  for (const dir of ['packages/cli', 'packages/core']) {
    const terms = `${dir}/COMMERCIAL-LICENSE.md`;
    if (!set.has(terms) || readTextOrFail(root, terms) !== readTextOrFail(root, 'COMMERCIAL-LICENSE.md')) add(terms, 'packed-commercial-license-contract');
    if (!set.has(`${dir}/README.md`)) add(`${dir}/README.md`, 'missing-package-readme');
  }
  if (!/kernel availability is checked at launch/i.test(readTextOrFail(root, 'README.md'))) add('README.md', 'kernel-scope-claim');
  return violations;
}
if (require.main === module) runCli('scaffold', checkScaffold);
module.exports = { checkScaffold };
