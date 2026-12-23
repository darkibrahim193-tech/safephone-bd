//go:build android

// Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
// Project: SafePhone BD.
// License: Proprietary - See LICENSE.
// Unauthorized redistribution and commercial use are prohibited.

package main

/*
#include <jni.h>
#include <stdlib.h>

static const char* sp_get_utf(JNIEnv* env, jstring s) {
	return (*env)->GetStringUTFChars(env, s, NULL);
}
static void sp_release_utf(JNIEnv* env, jstring s, const char* c) {
	(*env)->ReleaseStringUTFChars(env, s, c);
}
static jstring sp_new_utf(JNIEnv* env, const char* c) {
	return (*env)->NewStringUTF(env, c);
}
*/
import "C"

import "unsafe"

// Minimal JNI surface: version handshake + one analyze call returning
// JSON. Panics are recovered inside Analyze; a nil input is rejected.

//export Java_com_darkibrahim_safephone_GoEngine_nativeVersion
func Java_com_darkibrahim_safephone_GoEngine_nativeVersion(
	env *C.JNIEnv, thiz C.jobject) C.jint {
	return C.jint(EngineVersion)
}

//export Java_com_darkibrahim_safephone_GoEngine_nativeAnalyze
func Java_com_darkibrahim_safephone_GoEngine_nativeAnalyze(
	env *C.JNIEnv, thiz C.jobject, kind C.jint, input C.jstring) C.jstring {
	if unsafe.Pointer(input) == nil {
		out := C.CString(`{"ok":false,"kind":"unknown","error":"null_input","findings":[]}`)
		defer C.free(unsafe.Pointer(out))
		return C.sp_new_utf(env, out)
	}
	cstr := C.sp_get_utf(env, input)
	if cstr == nil {
		var empty C.jstring
		return empty
	}
	text := C.GoString(cstr)
	C.sp_release_utf(env, input, cstr)
	out := C.CString(AnalyzeJSON(int(kind), text))
	defer C.free(unsafe.Pointer(out))
	return C.sp_new_utf(env, out)
}
