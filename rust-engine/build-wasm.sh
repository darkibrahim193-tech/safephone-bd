#!/bin/bash
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

# Build the Rust shared core for the browser (WebAssembly) and copy the
# module into web/public/. Same engine code as Android; only the binding
# differs (src/wasm.rs instead of JNI). Zero external crates.
set -euo pipefail
cd "$(dirname "$0")"
# Prefer the developer's local toolchain when it exists; on any other
# machine fall back to the cargo/rustup already on PATH.
if [ -d "$HOME/workspace/safephone-bd/toolchain/cargo" ]; then
  export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/workspace/safephone-bd/toolchain/rustup}"
  export CARGO_HOME="${CARGO_HOME:-$HOME/workspace/safephone-bd/toolchain/cargo}"
  export PATH="$CARGO_HOME/bin:$PATH"
fi

cargo build --release --offline --target wasm32-unknown-unknown
mkdir -p ../web/public
cp target/wasm32-unknown-unknown/release/safephone_engine.wasm \
   ../web/public/safephone_engine.wasm
ls -lh ../web/public/safephone_engine.wasm
gzip -c ../web/public/safephone_engine.wasm | wc -c | awk '{print "gzip bytes:", $1}'
