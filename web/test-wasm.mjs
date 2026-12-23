/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Node test: load the real Rust WASM module and run URL analysis.
// Usage: node web/test-wasm.mjs [path-to-wasm]
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const wasmPath = process.argv[2] || join(here, "public", "safephone_engine.wasm");
const bytes = readFileSync(wasmPath);
const { instance } = await WebAssembly.instantiate(bytes, {});
const ex = instance.exports;

function analyze(text) {
  const input = new TextEncoder().encode(text);
  const ptr = ex.sp_alloc(Math.max(1, input.length));
  if (!ptr) throw new Error("sp_alloc failed");
  new Uint8Array(ex.memory.buffer, ptr, input.length).set(input);
  const outPtr = ex.sp_analyze(ptr, input.length);
  const outLen = ex.sp_result_len();
  const json = new TextDecoder().decode(
    new Uint8Array(ex.memory.buffer, outPtr, outLen));
  ex.sp_free(ptr, Math.max(1, input.length));
  return JSON.parse(json);
}

let failed = 0;
function check(name, cond, extra) {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}${extra ? " — " + extra : ""}`);
  if (!cond) failed++;
}

check("engine version handshake", ex.sp_engine_version() === 2,
  `version=${ex.sp_engine_version()}`);

const fake = analyze("http://bkash-offer.xyz/login");
check("fake bKash link is high risk",
  fake.score >= 50 && fake.findings.length > 0,
  `score=${fake.score} class=${fake.classification} findings=${fake.findings.map(f => f.id).join(",")}`);

const real = analyze("https://www.bkash.com");
check("real bKash link is clean", real.score < 30,
  `score=${real.score} class=${real.classification}`);

const empty = analyze("");
check("empty input does not crash", typeof empty.score === "number",
  `score=${empty.score}`);

// Phase 09: shared-schema export + SHA-512 + benchmark (host numbers).
function callExport(fn, text) {
  const input = new TextEncoder().encode(text);
  const ptr = ex.sp_alloc(Math.max(1, input.length));
  if (!ptr) throw new Error("sp_alloc failed");
  new Uint8Array(ex.memory.buffer, ptr, input.length).set(input);
  const outPtr = fn(ptr, input.length);
  const outLen = ex.sp_result_len();
  const out = new TextDecoder().decode(
    new Uint8Array(ex.memory.buffer, outPtr, outLen));
  ex.sp_free(ptr, Math.max(1, input.length));
  return out;
}
const schema = JSON.parse(callExport(ex.sp_analyze_schema, "http://bkash-offer.xyz/login"));
check("schema export conforms (shape)",
  schema.schemaVersion === "1.0.0" && schema.scannerId === "rust-url" &&
  schema.findings.length > 0 &&
  schema.findings.every(f => f.findingId && f.explanation.bn && f.remediation.en),
  `findings=${schema.findings.length} score=${schema.summary.score}`);
const sha512 = callExport(ex.sp_sha512, "abc");
check("sha512 known answer",
  sha512 === "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
check("oversized alloc refused", ex.sp_alloc(64 * 1024 + 1) === 0);

const benchInput = "http://bkash-offer.xyz/login এখনই OTP দিন";
const iterations = 20000;
const t0 = performance.now();
for (let i = 0; i < iterations; i++) analyze(benchInput);
const ms = performance.now() - t0;
console.log(`wasm bench: ${iterations} analyses in ${ms.toFixed(1)}ms -> ${(ms * 1000 / iterations).toFixed(2)} us/analysis`);
const t1 = performance.now();
for (let i = 0; i < iterations; i++) callExport(ex.sp_analyze_schema, benchInput);
const ms1 = performance.now() - t1;
console.log(`wasm bench schema: ${iterations} in ${ms1.toFixed(1)}ms -> ${(ms1 * 1000 / iterations).toFixed(2)} us/analysis`);
console.log(`wasm memory pages: ${ex.memory.buffer.byteLength / 65536}`);

console.log(`wasm bytes: ${bytes.length}`);
process.exit(failed ? 1 : 0);
