/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Minimal JNI bridge for the C++ binary inspection engine.
// Two entry points only: version handshake + inspect. No exception
// crosses the JNI boundary; every failure returns null so Kotlin can
// report binary inspection as unavailable (hashing still works).
#include <jni.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "binary_inspect.h"

namespace {

using safephone::binary::kMaxHeadBytes;
using safephone::binary::kMaxTailBytes;

// RAII wrapper for GetStringUTFChars.
struct UtfChars {
    JNIEnv* env;
    jstring str;
    const char* chars;
    UtfChars(JNIEnv* e, jstring s)
        : env(e), str(s),
          chars(s != nullptr ? e->GetStringUTFChars(s, nullptr) : nullptr) {}
    ~UtfChars() {
        if (chars != nullptr) env->ReleaseStringUTFChars(str, chars);
    }
    UtfChars(const UtfChars&) = delete;
    UtfChars& operator=(const UtfChars&) = delete;
};

// Copy a bounded byte array out of the JVM. Returns false when the
// array is null or larger than the agreed window cap.
bool copyBounded(JNIEnv* env, jbyteArray array, std::size_t cap,
                 std::vector<std::uint8_t>& out) {
    out.clear();
    if (array == nullptr) return true;  // absent window = empty window
    const jsize length = env->GetArrayLength(array);
    if (length < 0 || static_cast<std::size_t>(length) > cap) return false;
    out.resize(static_cast<std::size_t>(length));
    if (length > 0) {
        env->GetByteArrayRegion(array, 0, length,
                                reinterpret_cast<jbyte*>(out.data()));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            out.clear();
            return false;
        }
    }
    return true;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL
Java_com_darkibrahim_safephone_BinaryEngine_nativeVersion(JNIEnv*, jobject) {
    return safephone::binary::kEngineVersion;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_darkibrahim_safephone_BinaryEngine_nativeInspect(
    JNIEnv* env, jobject, jbyteArray head, jbyteArray tail, jlong fileSize,
    jstring extension) {
    try {
        std::vector<std::uint8_t> headBytes;
        std::vector<std::uint8_t> tailBytes;
        if (!copyBounded(env, head, kMaxHeadBytes, headBytes) ||
            !copyBounded(env, tail, kMaxTailBytes, tailBytes)) {
            return nullptr;
        }
        UtfChars ext(env, extension);
        const std::string extText = ext.chars != nullptr ? ext.chars : "";
        const std::uint64_t size =
            fileSize < 0 ? 0 : static_cast<std::uint64_t>(fileSize);
        const auto result = safephone::binary::inspect(
            headBytes.data(), headBytes.size(), tailBytes.data(),
            tailBytes.size(), size, extText);
        const std::string json = safephone::binary::toJson(result);
        return env->NewStringUTF(json.c_str());
    } catch (...) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
}
