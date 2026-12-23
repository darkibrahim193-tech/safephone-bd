# Rust Shared Security Core

Pure-std Rust (zero external crates): URL/phishing analysis, domain and
typosquat/homograph checks, risk scoring, SHA-256, threat-intel lists.
One engine, two bindings:

- **Android** — hand-written JNI in `src/lib.rs`, built by
  `./build-native.sh` into `app/src/main/jniLibs/` (arm64-v8a, x86_64).
- **Browser** — hand-written WASM ABI in `src/wasm.rs`
  (`sp_alloc`/`sp_analyze`/`sp_result_len`/`sp_engine_version`), built by
  `./build-wasm.sh` into `web/public/safephone_engine.wasm`.

Both return the same structured JSON verdict; the web layer maps it to
the shared schema in `schema/`. No LLM, no network access in this crate.

Tests: `cargo test`

## Phase 09 — shared core modules

- `core.rs` — version constants in one place (ABI 2, engine 1.0.0,
  schema 1.0.0).
- `input_validation.rs` — size caps for every adapter + evidence
  redaction (secrets are never echoed into reports).
- `result_schema.rs` — verdict → shared schema v1.0.0 JSON
  (`analyze_schema_json`, JNI `nativeAnalyzeSchema`, WASM
  `sp_analyze_schema`); legacy verdict JSON unchanged.
- `hashing.rs` — SHA-256 and SHA-512 (streaming, known-answer tested).
- `file_integrity.rs` — dual streaming hash + shared signature
  recognition; detailed ELF/PE/ZIP analysis stays in C++.
- Aliases: `hash_engine`, `security_scoring`, `threat_rules`,
  `platform_adapters` map the architecture names onto the existing
  tested modules without renaming files.
- Web: URL analysis runs in a Web Worker when served over http(s);
  the single-file offline preview falls back to the main thread.
