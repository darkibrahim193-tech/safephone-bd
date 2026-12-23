/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release signing is read from keystore.properties (never committed) or from
// environment variables. No key is stored in this repository.
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) FileInputStream(keystorePropsFile).use { load(it) }
}
fun signingValue(prop: String, env: String): String? =
    keystoreProps.getProperty(prop) ?: System.getenv(env)
val hasReleaseSigning = signingValue("storeFile", "SAFEPHONE_STORE_FILE") != null

android {
    namespace = "com.darkibrahim.safephone"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "com.darkibrahim.safephone"
        minSdk = 26
        targetSdk = 36
        versionCode = 2
        versionName = "2.0.0"
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(signingValue("storeFile", "SAFEPHONE_STORE_FILE")!!)
                storePassword = signingValue("storePassword", "SAFEPHONE_STORE_PASSWORD")
                keyAlias = signingValue("keyAlias", "SAFEPHONE_KEY_ALIAS")
                keyPassword = signingValue("keyPassword", "SAFEPHONE_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    // Phase 05.5: C++ binary engine via CMake. The prebuilt .so files in
    // src/main/jniLibs are packaged by default (same arrangement as the
    // Rust engine, rebuilt by cpp-engine/build-native.sh). Set the
    // `safephone.cmake` project property to build the C++ engine from
    // source through the standard externalNativeBuild path instead;
    // that needs an SDK CMake + NDK install.
    if (providers.gradleProperty("safephone.cmake").isPresent) {
        System.getenv("ANDROID_NDK_HOME")?.let { ndkPath = it }
        externalNativeBuild {
            cmake {
                path = file("../cpp-engine/CMakeLists.txt")
            }
        }
        defaultConfig {
            externalNativeBuild {
                cmake {
                    cppFlags += listOf("-std=c++17")
                    arguments += listOf("-DANDROID_STL=c++_static")
                }
            }
            ndk {
                abiFilters += listOf("arm64-v8a", "x86_64")
            }
        }
    }

    // Per-ABI APK splits (2026-12-23): arm64-v8a is the primary target
    // (MD's Redmi 14C), x86_64 covers emulators, and a universal APK is
    // retained. Native engines ship per ABI, so a split APK carries only
    // its own .so set and is much smaller than the universal APK.
    splits {
        abi {
            // AAB bundles cannot be built with APK ABI splits enabled
            // (AGP buildReleasePreBundle failure); build the bundle
            // with -Psafephone.bundle to disable splits for that run.
            isEnable = !providers.gradleProperty("safephone.bundle").isPresent
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = true
        }
    }

    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    packaging {
        resources.excludes += setOf(
            "/META-INF/{AL2.0,LGPL2.1}",
            "META-INF/*.kotlin_module"
        )
    }
}

// versionCode offsets per ABI split (versionName "2.0.0"):
// base 2 => universal 2, arm64-v8a 1002, x86_64 2002.
// universal keeps the base code, each split gets base + abiIndex*1000 so
// a device always prefers its ABI split over the universal APK and
// updates stay monotonic. Base versionCode is defaultConfig.versionCode.
val abiVersionCodeOffsets = mapOf("arm64-v8a" to 1000, "x86_64" to 2000)
android.applicationVariants.all {
    val variant = this
    outputs.all {
        val abi = filters.find {
            it.filterType == com.android.build.OutputFile.ABI
        }?.identifier
        val offset = abiVersionCodeOffsets[abi] ?: 0
        if (offset != 0) {
            (this as com.android.build.gradle.internal.api.ApkVariantOutputImpl)
                .versionCodeOverride = variant.versionCode + offset
        }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    testImplementation("junit:junit:4.13.2")
}
