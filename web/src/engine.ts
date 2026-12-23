/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { findingText } from "./i18n.js";
import type { AnalysisResult, RustVerdict } from "./types.js";

/**
 * Loads the Rust shared core (WebAssembly) and adapts its verdict to the
 * shared result schema. Everything runs locally in the browser; the
 * checked text is never sent anywhere.
 */

interface WasmExports {
  memory: WebAssembly.Memory;
  sp_alloc(len: number): number;
  sp_free(ptr: number, len: number): void;
  sp_analyze(ptr: number, len: number): number;
  sp_analyze_schema?(ptr: number, len: number): number;
  sp_result_len(): number;
  sp_engine_version(): number;
}

let exportsPromise: Promise<WasmExports> | null = null;

declare global {
  interface Window {
    /** Set only in the single-file offline preview build. */
    __SP_WASM_B64__?: string;
  }
}

async function loadExports(): Promise<WasmExports> {
  let bytes: BufferSource;
  if (typeof window !== "undefined" && window.__SP_WASM_B64__) {
    const binary = atob(window.__SP_WASM_B64__);
    const buf = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) buf[i] = binary.charCodeAt(i);
    bytes = buf;
  } else {
    const response = await fetch("safephone_engine.wasm");
    if (!response.ok) throw new Error("wasm fetch failed");
    bytes = await response.arrayBuffer();
  }
  const { instance } = await WebAssembly.instantiate(bytes, {});
  return instance.exports as unknown as WasmExports;
}

export function engineReady(): Promise<number> {
  if (!exportsPromise) exportsPromise = loadExports();
  return exportsPromise.then((ex) => ex.sp_engine_version());
}

/** Map a raw Rust verdict to the shared schema (schema/result.schema.json). */
export function toSharedResult(verdict: RustVerdict, input: string): AnalysisResult {
  const referenceValue =
    verdict.canonicalUrls[0] ?? verdict.hosts[0] ?? input.slice(0, 512);
  return {
    schemaVersion: "1.0.0",
    scannerId: "rust-url",
    engineVersion: String(verdict.engineVersion),
    summary: {
      score: verdict.score,
      level: verdict.levelCode,
      classification: verdict.classification,
      findingCount: verdict.findings.length,
    },
    findings: verdict.findings.map((f) => {
      const text = findingText(f.code);
      return {
        findingId: f.id,
        scannerId: "rust-url",
        category: f.category,
        severity: f.severity,
        confidence: f.confidence,
        reference: { kind: "url", value: referenceValue },
        // Engine detail is a host/pattern description, never a secret.
        evidence: f.detail.slice(0, 1024),
        explanation: text.explanation,
        remediation: text.remediation,
        engineVersion: String(verdict.engineVersion),
        source: f.source,
        code: f.code,
      };
    }),
  };
}

// --- Web Worker path (Phase 09): analysis off the UI thread when the
// app is served over http(s). The single-file offline preview has no
// worker file and uses the direct path below; both run the same Rust
// WASM core and return the same shared-schema result.
let worker: Worker | null = null;
let workerSeq = 0;
const workerPending = new Map<
  number,
  { resolve: (json: string) => void; reject: (e: Error) => void }
>();

function analyzeViaWorker(text: string): Promise<string> {
  if (!worker) {
    worker = new Worker("worker.js", { type: "module" });
    worker.onmessage = (event: MessageEvent) => {
      const { id, json, error } = event.data as {
        id: number; json?: string; error?: string;
      };
      const pending = workerPending.get(id);
      if (!pending) return;
      workerPending.delete(id);
      if (error) pending.reject(new Error(error));
      else pending.resolve(json ?? "");
    };
    worker.onerror = () => {
      for (const pending of workerPending.values()) {
        pending.reject(new Error("worker failed"));
      }
      workerPending.clear();
      worker = null;
    };
  }
  const id = ++workerSeq;
  return new Promise<string>((resolve, reject) => {
    workerPending.set(id, { resolve, reject });
    setTimeout(() => {
      if (workerPending.delete(id)) reject(new Error("worker timeout"));
    }, 15000);
    worker?.postMessage({ id, text });
  });
}

function parseSchemaResult(json: string): AnalysisResult {
  const result = JSON.parse(json) as AnalysisResult;
  if (!result || result.schemaVersion !== "1.0.0" || !Array.isArray(result.findings)) {
    throw new Error("engine returned no verdict");
  }
  return result;
}

export async function analyzeUrl(text: string): Promise<AnalysisResult> {
  const input = new TextEncoder().encode(text);
  if (input.length > 64 * 1024) throw new Error("input too large");
  const canUseWorker =
    typeof Worker !== "undefined" &&
    typeof location !== "undefined" &&
    location.protocol.startsWith("http") &&
    !(typeof window !== "undefined" && window.__SP_WASM_B64__);
  if (canUseWorker) {
    try {
      return parseSchemaResult(await analyzeViaWorker(text));
    } catch {
      // Fall through to the direct path; the verdict is identical.
    }
  }
  if (!exportsPromise) exportsPromise = loadExports();
  const ex = await exportsPromise;
  const allocLen = Math.max(1, input.length);
  const ptr = ex.sp_alloc(allocLen);
  if (!ptr) throw new Error("engine allocation failed");
  try {
    new Uint8Array(ex.memory.buffer, ptr, input.length).set(input);
    if (ex.sp_analyze_schema) {
      const outPtr = ex.sp_analyze_schema(ptr, input.length);
      const outLen = ex.sp_result_len();
      const json = new TextDecoder().decode(
        new Uint8Array(ex.memory.buffer, outPtr, outLen),
      );
      return parseSchemaResult(json);
    }
    const outPtr = ex.sp_analyze(ptr, input.length);
    const outLen = ex.sp_result_len();
    const json = new TextDecoder().decode(
      new Uint8Array(ex.memory.buffer, outPtr, outLen),
    );
    const verdict = JSON.parse(json) as RustVerdict;
    if (!verdict || typeof verdict.score !== "number") {
      throw new Error("engine returned no verdict");
    }
    return toSharedResult(verdict, text);
  } finally {
    ex.sp_free(ptr, allocLen);
  }
}
