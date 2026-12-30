// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Local human-approval store (.secvelope/approvals.json) for approval-required gate decisions.
// Supports recording pending approvals, approving them via `secvelope approve <id>` (issuing a
// single-use cryptographic approval token), verifying/consuming tokens on re-check, and optional
// best-effort webhook or command hook notification when configured in policy.approvals.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { spawn } = require('node:child_process');

const FILE_NAME = 'approvals.json';
const DEFAULT_TTL_SECONDS = 300;
const MAX_RECORDS = 500;

function failure(code) { const error = new Error(code); error.code = code; return error; }

function readStore(stateDir) {
  const file = path.join(stateDir, FILE_NAME);
  if (!fs.existsSync(file)) return { version: 1, items: [] };
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!raw || typeof raw !== 'object' || !Array.isArray(raw.items)) return { version: 1, items: [] };
    return { version: 1, items: raw.items };
  } catch {
    return { version: 1, items: [] };
  }
}

function writeStore(stateDir, store) {
  const file = path.join(stateDir, FILE_NAME);
  const trimmed = { version: 1, items: store.items.slice(-MAX_RECORDS) };
  const tmp = `${file}.${crypto.randomUUID()}.tmp`;
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
  try {
    fs.writeFileSync(fd, `${JSON.stringify(trimmed, null, 2)}\n`, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.renameSync(tmp, file);
  } finally {
    if (fs.existsSync(tmp)) { try { fs.unlinkSync(tmp); } catch { /* ignore */ } }
  }
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function recordPending(stateDir, { decisionId, gateTool, inputDigest, ruleId, reason, receipt, ttlSeconds } = {}) {
  const ttl = Number.isInteger(ttlSeconds) && ttlSeconds >= 10 ? ttlSeconds : DEFAULT_TTL_SECONDS;
  const now = Date.now();
  const approvalId = `apr-${crypto.randomBytes(6).toString('hex')}`;
  const expiresAt = new Date(now + ttl * 1000).toISOString();
  const store = readStore(stateDir);
  const active = store.items.filter(item => item && typeof item.expiresAt === 'string' && Date.parse(item.expiresAt) > now - 3600000);
  active.push({
    approvalId,
    status: 'pending',
    decisionId: decisionId || null,
    gateTool: gateTool || null,
    inputDigest: inputDigest || null,
    ruleId: ruleId || null,
    reason: reason || null,
    receipt: receipt || null,
    createdAt: new Date(now).toISOString(),
    expiresAt,
    tokenHash: null,
    approvedAt: null,
    consumedAt: null,
  });
  writeStore(stateDir, { version: 1, items: active });
  return { approvalId, expiresAt };
}

function approvePending(stateDir, approvalId) {
  if (typeof approvalId !== 'string' || !/^apr-[0-9a-f]{12}$/.test(approvalId)) throw failure('SECVELOPE_APPROVAL_INVALID');
  const store = readStore(stateDir);
  const now = Date.now();
  const entry = store.items.find(item => item && item.approvalId === approvalId);
  if (!entry) throw failure('SECVELOPE_APPROVAL_NOT_FOUND');
  if (Date.parse(entry.expiresAt) <= now) throw failure('SECVELOPE_APPROVAL_EXPIRED');
  if (entry.status === 'consumed') throw failure('SECVELOPE_APPROVAL_CONSUMED');
  const approvalToken = `rwa_${crypto.randomBytes(24).toString('hex')}`;
  entry.status = 'approved';
  entry.tokenHash = sha256Hex(approvalToken);
  entry.approvedAt = new Date(now).toISOString();
  writeStore(stateDir, store);
  return {
    approvalId: entry.approvalId,
    status: 'approved',
    approvalToken,
    gateTool: entry.gateTool,
    expiresAt: entry.expiresAt,
    approvedAt: entry.approvedAt,
  };
}

function verifyAndConsumeToken(stateDir, token, { gateTool, inputDigest } = {}) {
  if (typeof token !== 'string' || !/^rwa_[0-9a-f]{48}$/.test(token)) return { ok: false };
  const store = readStore(stateDir);
  const now = Date.now();
  const hash = sha256Hex(token);
  const entry = store.items.find(item => item && item.status === 'approved' && item.tokenHash === hash);
  if (!entry) return { ok: false };
  if (Date.parse(entry.expiresAt) <= now) return { ok: false };
  if (gateTool && entry.gateTool && entry.gateTool !== gateTool) return { ok: false };
  if (inputDigest && entry.inputDigest && entry.inputDigest !== inputDigest) return { ok: false };
  entry.status = 'consumed';
  entry.consumedAt = new Date(now).toISOString();
  writeStore(stateDir, store);
  return { ok: true, approvalId: entry.approvalId };
}

// Best-effort notification to an external human-approval webhook or local command hook.
// Never throws or blocks gate evaluation.
function notifyApprover(approvalsConfig, payload) {
  if (!approvalsConfig || typeof approvalsConfig !== 'object') return;
  if (typeof approvalsConfig.webhookUrl === 'string' && /^https?:\/\//.test(approvalsConfig.webhookUrl)) {
    try {
      const target = new URL(approvalsConfig.webhookUrl);
      const client = target.protocol === 'https:' ? https : http;
      const body = Buffer.from(JSON.stringify(payload), 'utf8');
      const req = client.request(target, { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': body.length }, timeout: 2500 }, res => { res.resume(); });
      req.on('error', () => { /* best effort */ });
      req.on('timeout', () => { req.destroy(); });
      req.end(body);
    } catch { /* best effort */ }
  }
  if (typeof approvalsConfig.command === 'string' && approvalsConfig.command.trim()) {
    try {
      const parts = approvalsConfig.command.trim().split(/\s+/);
      const child = spawn(parts[0], parts.slice(1), { stdio: ['pipe', 'ignore', 'ignore'], detached: true });
      child.on('error', () => { /* best effort */ });
      if (child.stdin) { child.stdin.on('error', () => {}); child.stdin.end(`${JSON.stringify(payload)}\n`); }
      child.unref();
    } catch { /* best effort */ }
  }
}

module.exports = { FILE_NAME, recordPending, approvePending, verifyAndConsumeToken, notifyApprover };
