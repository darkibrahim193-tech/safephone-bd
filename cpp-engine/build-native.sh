#!/bin/bash
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

# Build the C++ binary inspection engine for Android and copy the .so
# files into jniLibs. Uses the NDK clang++ drivers directly; the same
# sources build through CMake (CMakeLists.txt) in Android Studio/CI
# when the safephone.cmake Gradle property is set.
# Usage: ./build-native.sh [ndk-dir]
set -euo pipefail
cd "$(dirname "$0")"
NDK="${1:-${ANDROID_NDK_HOME:-$HOME/workspace/safephone-bd/toolchain/android-ndk-r27d}}"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=26

build_one() {
    local abi="$1" clang_prefix="$2"
    echo "== $abi =="
    mkdir -p "../app/src/main/jniLibs/$abi"
    # Static libc++ so no extra runtime .so has to ship; exceptions stay
    # enabled (the JNI boundary catches everything).
    "$BIN/${clang_prefix}${API}-clang++" \
        -std=c++17 -Os -fPIC -fvisibility=hidden \
        -Wall -Wextra -Werror \
        -Iinclude \
        -shared -static-libstdc++ \
        -Wl,-z,max-page-size=16384 -Wl,--gc-sections \
        -Wl,--version-script=exports.map -Wl,--exclude-libs,ALL \
        src/binary_inspect.cpp src/jni_bridge.cpp \
        -o "../app/src/main/jniLibs/$abi/libsafephone_binary.so"
    "$BIN/llvm-strip" "../app/src/main/jniLibs/$abi/libsafephone_binary.so"
    ls -lh "../app/src/main/jniLibs/$abi/libsafephone_binary.so"
}

build_one arm64-v8a aarch64-linux-android
build_one x86_64 x86_64-linux-android
