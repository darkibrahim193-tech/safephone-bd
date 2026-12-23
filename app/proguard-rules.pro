# SafePhone BD uses no reflection or serialization. The one JNI surface is
# the Rust native engine: its class and external method names must survive
# minification exactly, because the .so exports
# Java_com_darkibrahim_safephone_NativeEngine_native* symbols.
-keep class com.darkibrahim.safephone.NativeEngine {
    native <methods>;
}

# Same for the C++ binary engine (libsafephone_binary.so exports
# Java_com_darkibrahim_safephone_BinaryEngine_native* symbols).
-keep class com.darkibrahim.safephone.BinaryEngine {
    native <methods>;
}
