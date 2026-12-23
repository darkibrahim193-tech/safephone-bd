#!/bin/bash
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

# Build the Rust engine for Android and copy the .so files into jniLibs.
# Uses the NDK clang drivers directly as linkers (no cargo-ndk needed,
# because the crate has zero external dependencies).
# Usage: ./build-native.sh [ndk-dir]
set -euo pipefail
cd "$(dirname "$0")"
NDK="${1:-${ANDROID_NDK_HOME:-$HOME/workspace/safephone-bd/toolchain/android-ndk-r27d}}"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=26
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/workspace/safephone-bd/toolchain/rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/workspace/safephone-bd/toolchain/cargo}"
export PATH="$CARGO_HOME/bin:$PATH"

build_one() {
    local target="$1" abi="$2" clang_prefix="$3"
    echo "== $target ($abi) =="
    local var="CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER"
    env "$var=$BIN/${clang_prefix}${API}-clang" \
        cargo build --release --offline --target "$target"
    mkdir -p "../app/src/main/jniLibs/$abi"
    cp "target/$target/release/libsafephone_engine.so" \
       "../app/src/main/jniLibs/$abi/libsafephone_engine.so"
    "$BIN/llvm-strip" "../app/src/main/jniLibs/$abi/libsafephone_engine.so"
    ls -lh "../app/src/main/jniLibs/$abi/libsafephone_engine.so"
}

build_one aarch64-linux-android arm64-v8a aarch64-linux-android
build_one x86_64-linux-android x86_64 x86_64-linux-android
