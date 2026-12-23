#!/usr/bin/env node
/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD Language Server (Phase 33) — minimal real LSP over
 * stdio (JSON-RPC with Content-Length framing), reusing the same
 * compiled engines as the Web/PWA and CLI (web/dist/devws.js).
 *
 * Supported: initialize, initialized, shutdown, exit,
 * textDocument/didOpen, didChange (full sync), didClose,
 * textDocument/publishDiagnostics (server -> client), and the
 * custom request safephone/scanWorkspace {files:[{name,text}]}.
 * Diagnostics come from the existing token-aware analyzer and
 * config engines — not AST analysis. No code is executed and no
 * network request is made. Verified only with the scripted LSP
 * client in tools/safephone-cli/test-cli.mjs; no specific editor
 * compatibility is claimed. */
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const distDir = resolve(here, "..", "..", "web", "dist");
if (!existsSync(join(distDir, "devws.js"))) {
  console.error("engines not built: run `node web/build.mjs` first");
  process.exit(3);
}
const devws = await import(join(distDir, "devws.js"));

const SEVERITY_TO_LSP = { CRITICAL: 1, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
const documents = new Map();
let shutdownRequested = false;

function send(message) {
  const body = JSON.stringify(message);
  process.stdout.write(
    `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
}

function nameFromUri(uri) {
  try {
    return decodeURIComponent(new URL(uri).pathname).split("/").pop()
      || "untitled";
  } catch {
    return "untitled";
  }
}

function publishDiagnostics(uri, text) {
  const file = devws.makeDevFile(nameFromUri(uri), text);
  const findings = devws.analyzeDevFile(file);
  send({
    jsonrpc: "2.0",
    method: "textDocument/publishDiagnostics",
    params: {
      uri,
      diagnostics: findings.map((f) => {
        const line = Math.max(0, (f.reference.line ?? 1) - 1);
        const character = Math.max(0, (f.reference.column ?? 1) - 1);
        return {
          range: {
            start: { line, character },
            end: { line, character: character + 1 },
          },
          severity: SEVERITY_TO_LSP[f.severity] ?? 3,
          code: f.ruleId ?? f.findingId,
          source: "SafePhone BD",
          message: `${f.explanation.en} (confidence ${f.confidence}%) `
            + `Remediation: ${f.remediation.en}`,
        };
      }),
    },
  });
}

function handle(message) {
  const { id, method, params } = message;
  const reply = (result) => {
    if (id !== undefined) send({ jsonrpc: "2.0", id, result });
  };
  const replyError = (code, text) => {
    if (id !== undefined) {
      send({ jsonrpc: "2.0", id, error: { code, message: text } });
    }
  };
  switch (method) {
    case "initialize":
      reply({
        capabilities: {
          textDocumentSync: 1, // full document sync
          diagnosticProvider: undefined,
        },
        serverInfo: { name: "SafePhone BD LSP", version: devws.DEVWS_VERSION },
      });
      break;
    case "initialized":
      break;
    case "shutdown":
      shutdownRequested = true;
      reply(null);
      break;
    case "exit":
      process.exit(shutdownRequested ? 0 : 1);
      break;
    case "textDocument/didOpen": {
      const doc = params?.textDocument;
      if (doc?.uri && typeof doc.text === "string") {
        documents.set(doc.uri, doc.text);
        publishDiagnostics(doc.uri, doc.text);
      }
      break;
    }
    case "textDocument/didChange": {
      const uri = params?.textDocument?.uri;
      const text = params?.contentChanges?.at(-1)?.text;
      if (uri && typeof text === "string") {
        documents.set(uri, text);
        publishDiagnostics(uri, text);
      }
      break;
    }
    case "textDocument/didClose": {
      const uri = params?.textDocument?.uri;
      if (uri) {
        documents.delete(uri);
        send({
          jsonrpc: "2.0",
          method: "textDocument/publishDiagnostics",
          params: { uri, diagnostics: [] },
        });
      }
      break;
    }
    case "safephone/scanWorkspace": {
      try {
        const sdk = new devws.SafePhoneSdk();
        const result = sdk.analyzeProject({
          project: params?.project ?? "workspace",
          files: params?.files ?? [],
        });
        reply({
          findings: result.findings,
          summary: result.summary,
          gate: result.gate,
        });
      } catch (err) {
        replyError(-32602, err instanceof Error ? err.message : "error");
      }
      break;
    }
    default:
      if (id !== undefined) replyError(-32601, `method not supported: ${method}`);
  }
}

let buffer = Buffer.alloc(0);
process.stdin.on("data", (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  for (;;) {
    const headerEnd = buffer.indexOf("\r\n\r\n");
    if (headerEnd === -1) return;
    const header = buffer.subarray(0, headerEnd).toString("utf8");
    const match = /Content-Length:\s*(\d+)/i.exec(header);
    if (!match) { buffer = buffer.subarray(headerEnd + 4); continue; }
    const length = Number(match[1]);
    const start = headerEnd + 4;
    if (buffer.length < start + length) return;
    const body = buffer.subarray(start, start + length).toString("utf8");
    buffer = buffer.subarray(start + length);
    try { handle(JSON.parse(body)); } catch { /* malformed frame: skip */ }
  }
});
