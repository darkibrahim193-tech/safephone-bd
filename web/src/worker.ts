/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/**
 * Web Worker running the Rust WASM core off the UI thread (Phase 09).
 * Receives {id, text}, replies {id, json} with the shared-schema
 * verdict, or {id, error}. The checked text never leaves the device.
 * In the single-file offline preview there is no worker file, so
 * engine.ts falls back to running the same WASM on the main thread.
 */

interface WasmExports {
  memory: WebAssembly.Memory;
  sp_alloc(len: number): number;
  sp_free(ptr: number, len: number): void;
  sp_analyze_schema(ptr: number, len: number): number;
  sp_result_len(): number;
  sp_engine_version(): number;
}

let exportsPromise: Promise<WasmExports> | null = null;

function loadExports(): Promise<WasmExports> {
  if (!exportsPromise) {
    exportsPromise = (async () => {
      const response = await fetch("safephone_engine.wasm");
      if (!response.ok) throw new Error("wasm fetch failed");
      const bytes = await response.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      return instance.exports as unknown as WasmExports;
    })();
  }
  return exportsPromise;
}

const scope = self as unknown as {
  onmessage: ((event: MessageEvent) => void) | null;
  postMessage(message: unknown): void;
};

scope.onmessage = (event: MessageEvent) => {
  const { id, text } = event.data as { id: number; text: string };
  void (async () => {
    try {
      const ex = await loadExports();
      const input = new TextEncoder().encode(text);
      if (input.length > 64 * 1024) throw new Error("input too large");
      const allocLen = Math.max(1, input.length);
      const ptr = ex.sp_alloc(allocLen);
      if (!ptr) throw new Error("engine allocation failed");
      try {
        new Uint8Array(ex.memory.buffer, ptr, input.length).set(input);
        const outPtr = ex.sp_analyze_schema(ptr, input.length);
        const outLen = ex.sp_result_len();
        const json = new TextDecoder().decode(
          new Uint8Array(ex.memory.buffer, outPtr, outLen),
        );
        scope.postMessage({ id, json });
      } finally {
        ex.sp_free(ptr, allocLen);
      }
    } catch (error) {
      scope.postMessage({
        id,
        error: error instanceof Error ? error.message : "engine failed",
      });
    }
  })();
};
