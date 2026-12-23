/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.provider.Settings
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * On-device scan. Reads only what Android exposes to a normal app:
 * installed package metadata, granted permissions, special-access state and
 * a small set of security settings. This scan itself never uses the
 * network; the app's INTERNET permission exists only for the separate
 * user-triggered live network check.
 */

data class Issue(
    val code: String,
    val points: Int,
    val certainty: Certainty,
    val action: String,
    val detail: String = ""
)

data class Report(
    val apps: List<AppRisk>,
    val issues: List<Issue>,
    val breakdown: ScoreBreakdown,
    val scannedCount: Int,
    val systemExcludedCount: Int,
    val scannedAtMillis: Long
) {
    val score: Int get() = breakdown.score
}

class ScanCancelledException : Exception("Scan cancelled by user")

fun scan(
    context: Context,
    isCancelled: () -> Boolean = { false },
    onProgress: (ScanProgress) -> Unit = {}
): Report {
    onProgress(ScanProgress(ScanCategory.PACKAGES))
    val pm = context.packageManager
    val packages = installedPackages(pm)

    val accessibilityPkgs = enabledComponentPackages(
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
    )
    val notificationListenerPkgs = enabledComponentPackages(
        Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners")
    )
    val deviceAdminPkgs = runCatching {
        context.getSystemService(DevicePolicyManager::class.java)
            ?.activeAdmins?.map { it.packageName }?.toSet().orEmpty()
    }.getOrDefault(emptySet())
    val appOps = context.getSystemService(AppOpsManager::class.java)

    var scanned = 0
    var systemExcluded = 0
    val apps = mutableListOf<AppRisk>()
    val total = packages.size
    var processed = 0
    // Phase 6: many apps share one signing certificate (e.g. Google
    // apps); parse each distinct certificate once per scan.
    val signingCache = HashMap<String, SigningInfo>()
    var lastProgressAt = 0L
    onProgress(ScanProgress(ScanCategory.APPS, 0, total))

    for (p in packages) {
        processed++
        // Time-throttled progress: at most ~10 UI updates per second,
        // however many packages the phone has.
        val now = System.currentTimeMillis()
        if (processed == total || now - lastProgressAt >= 100) {
            lastProgressAt = now
            onProgress(ScanProgress(ScanCategory.APPS, processed, total))
        }
        if (isCancelled()) throw ScanCancelledException()
        if (p.packageName == context.packageName) continue
        val info = p.applicationInfo ?: continue
        val isSystem = info.flags and ApplicationInfo.FLAG_SYSTEM != 0
        val isUpdatedSystem = info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0
        if (isSystem && !isUpdatedSystem) {
            systemExcluded++
            continue
        }
        scanned++

        val flags = p.requestedPermissionsFlags
        val granted = p.requestedPermissions.orEmpty().filterIndexed { i, name ->
            name in RiskEngine.watchedPermissions && flags != null &&
                i < flags.size && flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
        }.toSet()

        val special = mutableSetOf<String>()
        if (p.packageName in accessibilityPkgs) special += "accessibility"
        if (p.packageName in deviceAdminPkgs) special += "device_admin"
        if (p.packageName in notificationListenerPkgs) special += "notification_listener"
        if (appOps != null) {
            if (appOpAllowed(appOps, "android:system_alert_window", info.uid, p.packageName)) special += "overlay"
            if (appOpAllowed(appOps, "android:request_install_packages", info.uid, p.packageName)) special += "install_unknown"
            if (appOpAllowed(appOps, "android:get_usage_stats", info.uid, p.packageName)) special += "usage_stats"
        }

        val risk = RiskEngine.analyzeApp(
            AppRiskInput(
                name = runCatching { info.loadLabel(pm).toString() }.getOrDefault(p.packageName),
                pkg = p.packageName,
                grantedPermissions = granted,
                specialAccess = special,
                installer = installerOf(pm, p.packageName),
                isUpdatedSystemApp = isUpdatedSystem,
                debuggable = info.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
                targetSdk = info.targetSdkVersion,
                signing = signingInfoOf(p, signingCache),
                versionName = p.versionName,
                firstInstallMillis = p.firstInstallTime,
                lastUpdateMillis = p.lastUpdateTime
            )
        )
        if (risk.score > 0) apps += risk
    }

    val sortedApps = apps.sortedWith(compareByDescending<AppRisk> { it.score }.thenBy { it.name.lowercase() })
    onProgress(ScanProgress(ScanCategory.SETTINGS))
    val issues = settingsIssues(context, accessibilityPkgs, deviceAdminPkgs, notificationListenerPkgs)
    onProgress(ScanProgress(ScanCategory.SCORING))
    val breakdown = RiskEngine.deviceScore(sortedApps, issues.map { it.points })
    return Report(sortedApps, issues, breakdown, scanned, systemExcluded, System.currentTimeMillis())
}

private fun installedPackages(pm: PackageManager): List<PackageInfo> {
    val flags = PackageManager.GET_PERMISSIONS or
        if (ApiCompat.useSigningCertificates(Build.VERSION.SDK_INT)) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
    return if (ApiCompat.usePackageInfoFlags(Build.VERSION.SDK_INT)) {
        pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
    } else {
        @Suppress("DEPRECATION")
        pm.getInstalledPackages(flags)
    }
}

/**
 * Signing-certificate metadata for one package, as far as Android
 * exposes it. Any failure returns an unavailable [SigningInfo] rather
 * than guessed data. Fingerprints are SHA-256 of the certificate DER.
 */
private fun signingInfoOf(
    p: PackageInfo,
    cache: MutableMap<String, SigningInfo>
): SigningInfo = runCatching {
    val certBytes: List<ByteArray> =
        if (ApiCompat.useSigningCertificates(Build.VERSION.SDK_INT)) {
            val info = p.signingInfo ?: return@runCatching SigningInfo()
            val signers = if (info.hasMultipleSigners()) {
                info.apkContentsSigners
            } else {
                info.signingCertificateHistory
            }
            signers?.map { it.toByteArray() }.orEmpty()
        } else {
            @Suppress("DEPRECATION")
            p.signatures?.map { it.toByteArray() }.orEmpty()
        }
    if (certBytes.isEmpty()) return@runCatching SigningInfo()
    val digest0 = MessageDigest.getInstance("SHA-256")
    val fingerprints = certBytes.map { bytes ->
        digest0.digest(bytes).joinToString("") { "%02x".format(it) }
    }
    val cacheKey = fingerprints.joinToString(",")
    cache[cacheKey]?.let { return@runCatching it }
    val factory = CertificateFactory.getInstance("X.509")
    val certs = certBytes.mapNotNull { bytes ->
        runCatching {
            factory.generateCertificate(bytes.inputStream()) as? X509Certificate
        }.getOrNull()
    }
    val info = SigningInfo(
        signerCount = certBytes.size,
        fingerprintsSha256 = fingerprints,
        subjects = certs.map { it.subjectX500Principal.name },
        issuers = certs.map { it.issuerX500Principal.name },
        validFromMillis = certs.minOfOrNull { it.notBefore.time } ?: 0,
        validUntilMillis = certs.maxOfOrNull { it.notAfter.time } ?: 0,
        debugCertificate = certs.any {
            it.subjectX500Principal.name.contains("Android Debug", ignoreCase = true)
        },
        available = true
    )
    cache[cacheKey] = info
    info
}.getOrDefault(SigningInfo())

private fun installerOf(pm: PackageManager, pkg: String): String? = runCatching {
    if (ApiCompat.useInstallSourceInfo(Build.VERSION.SDK_INT)) {
        pm.getInstallSourceInfo(pkg).installingPackageName
    } else {
        @Suppress("DEPRECATION")
        pm.getInstallerPackageName(pkg)
    }
}.getOrNull()

private fun enabledComponentPackages(flattened: String?): Set<String> {
    if (flattened.isNullOrBlank()) return emptySet()
    return flattened.split(':').mapNotNull { entry ->
        ComponentName.unflattenFromString(entry.trim())?.packageName
    }.toSet()
}

private fun appOpAllowed(appOps: AppOpsManager, op: String, uid: Int, pkg: String): Boolean =
    runCatching {
        val mode = if (ApiCompat.useUnsafeCheckOp(Build.VERSION.SDK_INT)) {
            appOps.unsafeCheckOpNoThrow(op, uid, pkg)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(op, uid, pkg)
        }
        mode == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

private fun settingsIssues(
    context: Context,
    accessibilityPkgs: Set<String>,
    deviceAdminPkgs: Set<String>,
    notificationListenerPkgs: Set<String>
): List<Issue> {
    val issues = mutableListOf<Issue>()
    val cr = context.contentResolver

    val keyguard = context.getSystemService(KeyguardManager::class.java)
    if (keyguard != null && !keyguard.isDeviceSecure) {
        issues += Issue("no_screen_lock", 20, Certainty.DETECTED, Settings.ACTION_SECURITY_SETTINGS)
    }
    val lockTimeout = runCatching {
        Settings.Secure.getInt(cr, "lock_screen_lock_after_timeout", -1)
    }.getOrDefault(-1)
    if (lockTimeout > 300_000) {
        issues += Issue(
            "long_lock_timeout", 5, Certainty.SUSPECTED,
            Settings.ACTION_SECURITY_SETTINGS, (lockTimeout / 60_000).toString()
        )
    }
    if (Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1) {
        issues += Issue("dev_options", 5, Certainty.SUSPECTED, Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
    }
    if (Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1) {
        issues += Issue("usb_debug", 10, Certainty.SUSPECTED, Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
    }
    // Android's built-in app verifier (the setting Play Protect uses).
    if (Settings.Global.getInt(cr, "package_verifier_enable", 1) == 0) {
        issues += Issue("verifier_off", 15, Certainty.DETECTED, Settings.ACTION_SECURITY_SETTINGS)
    }
    @Suppress("DEPRECATION")
    if (Settings.Secure.getInt(cr, Settings.Secure.INSTALL_NON_MARKET_APPS, 0) == 1) {
        issues += Issue("unknown_sources", 10, Certainty.SUSPECTED, Settings.ACTION_SECURITY_SETTINGS)
    }

    val patch = Build.VERSION.SECURITY_PATCH
    val patchAgeDays = runCatching {
        ChronoUnit.DAYS.between(LocalDate.parse(patch), LocalDate.now())
    }.getOrNull()
    when (ApiCompat.patchAgeCategory(patchAgeDays)) {
        -1 -> issues += Issue("patch_unknown", 5, Certainty.SUSPECTED, Settings.ACTION_SETTINGS)
        2 -> issues += Issue("old_patch", 15, Certainty.DETECTED, Settings.ACTION_SETTINGS, patch)
        1 -> issues += Issue("old_patch", 10, Certainty.DETECTED, Settings.ACTION_SETTINGS, patch)
    }

    if (ApiCompat.isOldAndroid(Build.VERSION.SDK_INT)) {
        issues += Issue(
            "old_android", 10, Certainty.SUSPECTED,
            Settings.ACTION_SETTINGS, Build.VERSION.RELEASE ?: ""
        )
    }
    val userAccessibility = accessibilityPkgs - context.packageName
    if (userAccessibility.isNotEmpty()) {
        issues += Issue(
            "accessibility_on", 8, Certainty.SUSPECTED,
            Settings.ACTION_ACCESSIBILITY_SETTINGS, userAccessibility.size.toString()
        )
    }
    if (deviceAdminPkgs.isNotEmpty()) {
        issues += Issue(
            "device_admin_on", 8, Certainty.SUSPECTED,
            Settings.ACTION_SECURITY_SETTINGS, deviceAdminPkgs.size.toString()
        )
    }
    if (notificationListenerPkgs.isNotEmpty()) {
        issues += Issue(
            "notif_listener_on", 5, Certainty.SUSPECTED,
            "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS",
            notificationListenerPkgs.size.toString()
        )
    }
    return issues.sortedByDescending { it.points }
}

/** True when this process runs as the shell / ADB user; used only for tests of installer logic. */
internal fun isShellUid(): Boolean = Process.myUid() == Process.SHELL_UID
