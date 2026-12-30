// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { refuse } = require('./kernel-common.cjs');
const { MASK_SENTINEL, REPORT_FIFO } = require('./kernel-launch.cjs');
const { REPORT_LIMIT } = require('./kernel-guest.cjs');
// The private report pipe. On Linux the supervisor creates it (mode 0600) inside the state folder the container sees
// read-only, and holds it open for reading and writing so the launcher's open never blocks. Only the launcher writes to
// it, once, before it confines itself; the bytes that arrive go straight to the strict report check, never to a file.
function openReportPipe(state) {
  if (process.platform !== 'linux') refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED');
  const fifo = path.join(state,REPORT_FIFO);
  try { execFileSync('mkfifo',['-m','600',fifo],{stdio:'ignore',timeout:5000}); } catch (_) { refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED'); }
  const stat = fs.lstatSync(fifo);
  if (!stat.isFIFO() || stat.uid !== process.getuid()) refuse('KERNEL_REPORT_CHANNEL_UNSUPPORTED');
  return fs.openSync(fifo,fs.constants.O_RDWR | fs.constants.O_NONBLOCK);
}
// Reads at most one byte past the limit, so an oversized report reaches the check and is refused there. Nothing read
// means no report, so the run is not treated as confined.
function collectReport(fd) {
  const chunks = []; let total = 0;
  const buffer = Buffer.alloc(REPORT_LIMIT + 1);
  while (total <= REPORT_LIMIT) {
    let count;
    try { count = fs.readSync(fd,buffer,0,REPORT_LIMIT + 1 - total,null); } catch (error) { if (error && error.code === 'EAGAIN') break; throw error; }
    if (count <= 0) break;
    chunks.push(Buffer.from(buffer.subarray(0,count))); total += count;
  }
  return total === 0 ? undefined : Buffer.concat(chunks);
}
// The empty, mode 0000 file bound over denied files. It is created once in the private state folder and
// re-checked on every run; anything other than an empty, unreadable regular file of ours is refused.
function ensureMaskSentinel(state) {
  const file = path.join(state,MASK_SENTINEL);
  if (!fs.existsSync(file)) { fs.writeFileSync(file,'',{mode:0o000,flag:'wx'}); fs.chmodSync(file,0o000); }
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.size !== 0 || (stat.mode & 0o7777) !== 0 || stat.uid !== process.getuid() || stat.nlink !== 1) refuse('KERNEL_MASK_INVALID');
}
module.exports={ openReportPipe, collectReport, ensureMaskSentinel };
