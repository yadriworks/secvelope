// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Builds the npm tarballs of packages/core and packages/cli from tracked files only.
// Each package is staged from `git ls-files` (the working-tree bytes of its tracked
// files), so an untracked .env, a .ringwall/ store, editor files or local build output in
// a package folder can never be packed. Every tarball is then checked entry by entry:
// anything missing, unexpected or forbidden deletes the tarballs and fails the pack.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {execFileSync} = require('node:child_process');
// Runs npm through node and npm's own CLI script, so Windows (where npm is npm.cmd) needs no shell.
function npmCli() {
  const candidates = [process.env.npm_execpath,
    path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(path.dirname(process.execPath), '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(path.dirname(process.execPath), '..', '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js')];
  for (const candidate of candidates) if (candidate && /npm-cli\.js$/.test(candidate) && fs.existsSync(candidate)) return candidate;
  return null;
}
function npmInvocation(args) {
  const cli = npmCli();
  return cli ? { file: process.execPath, args: [cli, ...args] } : { file: 'npm', args };
}
const ROOT = path.resolve(__dirname,'..');
const {git, plainPath} = require('./lib/scan-utils');

const PACKAGES = {
  core: {dir: 'packages/core', required: ['LICENSES/MIT-derived.txt']},
  cli: {dir: 'packages/cli', required: []},
};
// Every tarball carries the licence terms and a package README.
const LICENCE_FILES = ['package.json', 'LICENSE', 'NOTICE', 'COMMERCIAL-LICENSE.md', 'README.md'];
// The only untracked file a tarball may hold: the CLI's source-commit stamp.
const STAMP = 'lib/build-info.json';
// The CLI ships its exact core package here and nowhere else under node_modules.
const BUNDLED_CORE = 'node_modules/@yadriworks/ringwall-core/';
// Never packed, even when tracked: environment files, the .ringwall store, key and
// keystore files (PEM, ssh identities, PKCS#12, Java keystores, PuTTY keys), npm and
// netrc credential files, tests, .DS_Store and node_modules.
const FORBIDDEN = [/(?:^|\/)\.env/i, /(?:^|\/)\.ringwall(?:\/|$)/i, /\.pem$/i, /\.key$/i,
  /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)/i, /\.(?:p12|pfx|jks|keystore|ppk)$/i,
  /(?:^|\/)\.(?:netrc|npmrc)$/i,
  /(?:^|\/)tests?\//i, /(?:^|\/)\.DS_Store$/i, /(?:^|\/)node_modules(?:\/|$)/i];
// Private-key material, whatever the file is called: any PEM private-key BEGIN marker
// (plain, RSA, EC, DSA, OPENSSH, ENCRYPTED, PGP ... BLOCK), whatever follows it - a real
// newline, an escaped \n inside a JSON or .env string, spaces or a quote - or a PuTTY
// key file. Source that must recognise a key marker writes it as a regular expression
// (e.g. `-----(BEGIN|END) ...`), which does not spell out the marker and does not match.
const KEY_CONTENT = [
  /-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----/,
  /^PuTTY-User-Key-File-\d+:/m,
];

function fail(message) { throw new Error(`pack-cli: ${message}`); }
function forbidden(rel) { return FORBIDDEN.some(pattern => pattern.test(rel)); }
function holdsPrivateKey(buffer) {
  const text = buffer.toString('latin1');
  return KEY_CONTENT.some(pattern => pattern.test(text));
}
function npm(args,cwd) {
  const call=npmInvocation(args);return execFileSync(call.file,call.args,{cwd,encoding:'utf8',stdio:['ignore','pipe','pipe'],timeout:120000});
}
// The tracked regular files of one package directory, relative to it. Without a git
// checkout nothing can prove a file is tracked, so the pack refuses.
function trackedFiles(dir) {
  let top, rows;
  try {
    top = git(ROOT,['rev-parse','--show-toplevel']).toString('utf8').trim();
    rows = git(ROOT,['ls-files','-s','-z','--',dir]).toString('utf8').split('\0').filter(Boolean);
  } catch { fail('packages are built from tracked files only; run this in a git checkout'); }
  if (fs.realpathSync(top) !== fs.realpathSync(ROOT)) fail('packages are built from tracked files only; run this in a git checkout');
  const files = [];
  for (const row of rows) {
    const match = /^(?:100644|100755) [0-9a-f]{40,64} 0\t(.+)$/s.exec(row);
    if (!match || !match[1].startsWith(`${dir}/`)) fail(`${dir} has an index entry that is not a regular tracked file`);
    files.push(match[1].slice(dir.length + 1));
  }
  if (!files.length) fail(`${dir} has no tracked files`);
  return files.sort();
}
function stagePackage(dir, stage) {
  const files = trackedFiles(dir);
  for (const rel of files) {
    if (forbidden(rel)) fail(`refusing to pack ${dir}/${rel}`);
    let source;
    try { source = plainPath(ROOT, `${dir}/${rel}`); }
    catch { fail(`${dir}/${rel} is tracked but is not a regular file in the working tree`); }
    const content = fs.readFileSync(source);
    if (holdsPrivateKey(content)) fail(`refusing to pack ${dir}/${rel}: it holds a private key`);
    const destination = path.join(stage, ...rel.split('/'));
    fs.mkdirSync(path.dirname(destination), {recursive: true});
    fs.writeFileSync(destination, content, {mode: fs.statSync(source).mode & 0o777});
  }
  return files;
}
// What npm must pack: the tracked files named by the manifest's `files` allowlist, plus
// package.json and README.md, which npm always adds.
function expectedEntries(files, manifest) {
  if (!Array.isArray(manifest.files)) fail(`${manifest.name} has no files allowlist`);
  for (const entry of manifest.files)
    if (typeof entry !== 'string' || !entry || /[*?[\]{}!\\]/.test(entry) || entry.startsWith('/') || entry.endsWith('/'))
      fail(`${manifest.name} files entry ${JSON.stringify(entry)} is not a plain path`);
  const expected = new Set(['package.json', 'README.md']);
  for (const rel of files) if (manifest.files.some(entry => rel === entry || rel.startsWith(`${entry}/`))) expected.add(rel);
  return expected;
}
function verifyEntries(label, entries, expected, required) {
  const actual = new Set(entries), problems = [];
  for (const rel of actual) {
    if (forbidden(rel)) problems.push(`forbidden entry ${rel}`);
    else if (!expected.has(rel)) problems.push(`unexpected entry ${rel}`);
  }
  for (const rel of new Set([...expected, ...required])) if (!actual.has(rel)) problems.push(`missing entry ${rel}`);
  if (problems.length) fail(`${label} tarball: ${problems.join('; ')}`);
}
function packStage(stage, out, cache) {
  const packed = JSON.parse(npm(['pack','--json','--ignore-scripts','--cache',cache,'--pack-destination',out],stage)).at(0);
  return {tarball: path.join(out, packed.filename), entries: packed.files.map(file => file.path)};
}
// The commit the packed files came from, and whether the tracked files of the shipped
// packages differ from it. Untracked files are never packed, so they do not count.
function sourceIdentity() {
  try {
    const commit=git(ROOT,['rev-parse','--verify','HEAD']).toString('utf8').trim();
    if(!/^[0-9a-f]{40}$/.test(commit))return {commit:null,dirty:null};
    const changes=git(ROOT,['status','--porcelain','--untracked-files=no','--','packages/cli','packages/core']).toString('utf8');
    return {commit,dirty:changes.length>0};
  } catch {return {commit:null,dirty:null};}
}
function packCli(destination) {
  const out=path.resolve(destination);
  fs.mkdirSync(out,{recursive:true});
  const work=fs.mkdtempSync(path.join(os.tmpdir(),'ringwall-pack-'));
  const cache=path.join(work,'npm-cache'), produced=[];
  try {
    const coreStage=path.join(work,'core'), cliStage=path.join(work,'cli');
    const coreFiles=stagePackage(PACKAGES.core.dir,coreStage);
    const coreManifest=JSON.parse(fs.readFileSync(path.join(coreStage,'package.json'),'utf8'));
    const core=packStage(coreStage,out,cache);
    produced.push(core.tarball);
    verifyEntries('core',core.entries,expectedEntries(coreFiles,coreManifest),[...LICENCE_FILES,...PACKAGES.core.required]);

    const cliFiles=stagePackage(PACKAGES.cli.dir,cliStage);
    const original=fs.readFileSync(path.join(cliStage,'package.json'));
    const expected=expectedEntries(cliFiles,JSON.parse(original.toString('utf8')));
    const identity=sourceIdentity();
    if(identity.commit){fs.writeFileSync(path.join(cliStage,...STAMP.split('/')),JSON.stringify(identity)+'\n');expected.add(STAMP);}
    npm(['install','--ignore-scripts','--no-audit','--no-fund','--package-lock=false','--cache',cache,core.tarball],cliStage);
    // Restore exact declared dependency after staging the actual pinned package.
    fs.writeFileSync(path.join(cliStage,'package.json'),original);
    const cli=packStage(cliStage,out,cache);
    produced.push(cli.tarball);
    const own=cli.entries.filter(rel=>!rel.startsWith(BUNDLED_CORE));
    const bundled=cli.entries.filter(rel=>rel.startsWith(BUNDLED_CORE)).map(rel=>rel.slice(BUNDLED_CORE.length));
    verifyEntries('cli',own,expected,[...LICENCE_FILES,...PACKAGES.cli.required]);
    verifyEntries('cli bundled core',bundled,new Set(core.entries),[]);
    return {core:core.tarball,cli:cli.tarball,commit:identity.commit,dirty:identity.dirty};
  } catch (error) {
    for (const tarball of produced) fs.rmSync(tarball,{force:true});
    throw error;
  } finally {fs.rmSync(work,{recursive:true,force:true});}
}
if(require.main===module) {
  const destination=process.argv.at(2);
  if(!destination){console.error('Usage: node scripts/pack-cli.js OUTPUT_DIRECTORY');process.exitCode=1;}
  else {
    try {console.log(JSON.stringify(packCli(destination)));}
    catch (error) {console.error(error.message);process.exitCode=1;}
  }
}
module.exports={packCli,FORBIDDEN,KEY_CONTENT};
