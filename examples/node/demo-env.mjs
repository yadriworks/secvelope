// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Only call at a demo entry point. Node can inherit the native environment
// when spawning a subprocess, even if process.env was replaced with a copy.
export function disableDemoTracing() {
  delete process.env.SECVELOPE_OTLP_ENDPOINT;
  delete process.env.SECVELOPE_OTLP_HEADERS;
  delete process.env.SECVELOPE_OTLP_BEARER_TOKEN;
  delete process.env.SECVELOPE_OTLP_API_KEY;
  delete process.env.SECVELOPE_OTLP_BATCH_SIZE;
  delete process.env.SECVELOPE_OTLP_FLUSH_MS;
  delete process.env.SECVELOPE_OTLP_MAX_RETRIES;
}
