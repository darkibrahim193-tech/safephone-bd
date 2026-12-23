#!/usr/bin/env bash
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

# Build the Go network engine as Android c-shared libraries.
# Requires: Go 1.23+, Android NDK (ANDROID_NDK_HOME or ANDROID_HOME/ndk/*).
# gomobile is intentionally not used: it would add a generated Java
# binding layer and its own toolchain; a minimal hand-written JNI
# surface (version + analyze) over c-shared keeps the interface small
# and identical in style to the Rust/C++ engines.
set -euo pipefail
cd "$(dirname "$0")"

NDK="${ANDROID_NDK_HOME:-}"
if [ -z "$NDK" ] && [ -n "${ANDROID_HOME:-}" ]; then
  NDK="$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort | tail -1 || true)"
fi
if [ -z "$NDK" ]; then
  echo "Set ANDROID_NDK_HOME to your Android NDK directory." >&2
  exit 1
fi
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
SYSROOT="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot"
export CGO_CFLAGS="-I$SYSROOT/usr/include"
# 16 KB page-size alignment for modern Android devices.
export CGO_LDFLAGS="-Wl,-z,max-page-size=16384"
export CGO_ENABLED=1 GOOS=android

GOARCH=arm64 CC="$BIN/aarch64-linux-android26-clang" \
  go build -buildmode=c-shared -ldflags='-s -w' \
  -o ../app/src/main/jniLibs/arm64-v8a/libsafephone_go.so .
GOARCH=amd64 CC="$BIN/x86_64-linux-android26-clang" \
  go build -buildmode=c-shared -ldflags='-s -w' \
  -o ../app/src/main/jniLibs/x86_64/libsafephone_go.so .
echo "Built libsafephone_go.so for arm64-v8a and x86_64."
