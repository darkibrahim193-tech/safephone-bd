/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

/**
 * Pure, Android-free risk analysis so every rule can be unit-tested on the JVM.
 *
 * Design notes:
 * - Permissions are weighted, not just counted, so a dangerous combination
 *   (for example reading SMS + reading contacts) scores as high risk while a
 *   single ordinary permission stays low.
 * - Fine/coarse/background location are one capability and are counted once
 *   (the strongest one), never double-counted. The same applies to storage.
 * - Every point is explained by a [Reason] with a certainty label, so the UI
 *   can separate a detected fact from an unverified suspicion.
 * - Well-known package names are not declared "safe". They are labelled as
 *   known apps whose permissions are usually needed for their job, and their
 *   contribution to the device score is reduced to cut false alarms.
 */

enum class Certainty { DETECTED, SUSPECTED }

enum class RiskLevel { LOW, MEDIUM, HIGH }

data class Reason(
    val code: String,
    val points: Int,
    val certainty: Certainty,
    val detail: String = ""
)

data class AppRiskInput(
    val name: String,
    val pkg: String,
    val grantedPermissions: Set<String>,
    val specialAccess: Set<String> = emptySet(),
    val installer: String? = null,
    val isUpdatedSystemApp: Boolean = false,
    val debuggable: Boolean = false,
    val targetSdk: Int = 0,
    val signing: SigningInfo = SigningInfo(),
    val versionName: String? = null,
    val firstInstallMillis: Long = 0,
    val lastUpdateMillis: Long = 0
)

/**
 * Signing-certificate metadata as exposed by Android (Phase 4).
 * This is information only: without a trusted reference fingerprint
 * the app never claims an app is genuine or fake from signing data.
 */
data class SigningInfo(
    val signerCount: Int = 0,
    val fingerprintsSha256: List<String> = emptyList(),
    val subjects: List<String> = emptyList(),
    val issuers: List<String> = emptyList(),
    val validFromMillis: Long = 0,
    val validUntilMillis: Long = 0,
    val debugCertificate: Boolean = false,
    val available: Boolean = false
)

data class AppRisk(
    val name: String,
    val pkg: String,
    val score: Int,
    val level: RiskLevel,
    val reasons: List<Reason>,
    val permissionKeys: List<String>,
    val specialAccessKeys: List<String>,
    val installer: String?,
    val sideloaded: Boolean,
    val knownApp: Boolean,
    val debuggable: Boolean,
    val targetSdk: Int,
    val isUpdatedSystemApp: Boolean,
    /** Points this app deducts from the device score (already capped logic applied per app). */
    val contribution: Int,
    val signing: SigningInfo = SigningInfo(),
    val versionName: String? = null,
    val firstInstallMillis: Long = 0,
    val lastUpdateMillis: Long = 0
) {
    // Backwards-compatible helpers for the original v1.0.0 UI wording.
    val granted: List<String> get() = permissionKeys

    /**
     * Lowercase "name\npackage" computed once at scan time (Phase 6),
     * so search-as-you-type and name sorting never re-lowercase every
     * app on each keystroke/recomposition.
     */
    val searchKey: String = (name + "\n" + pkg).lowercase()
}

data class ScoreBreakdown(
    val score: Int,
    val issueDeduction: Int,
    val appDeduction: Int,
    val highRiskApps: Int,
    val mediumRiskApps: Int,
    val lowRiskApps: Int
) {
    val level: RiskLevel
        get() = when {
            score >= 85 -> RiskLevel.LOW
            score >= 65 -> RiskLevel.MEDIUM
            else -> RiskLevel.HIGH
        }

    /** Device-configuration score on its own: 100 minus settings deductions. */
    val configScore: Int get() = 100 - issueDeduction

    /** App-risk score on its own: 100 minus app deductions. */
    val appRiskScore: Int get() = 100 - appDeduction
}

/** Pure Android version-gating decisions, unit-tested without a device. */
object ApiCompat {
    fun usePackageInfoFlags(sdkInt: Int): Boolean = sdkInt >= 33
    fun useInstallSourceInfo(sdkInt: Int): Boolean = sdkInt >= 30
    fun useUnsafeCheckOp(sdkInt: Int): Boolean = sdkInt >= 29
    fun useSigningCertificates(sdkInt: Int): Boolean = sdkInt >= 28
    fun isOldAndroid(sdkInt: Int): Boolean = sdkInt < 30

    /** Security patch age category: 0 = recent, 1 = over 180 days, 2 = over a year. */
    fun patchAgeCategory(ageDays: Long?): Int = when {
        ageDays == null -> -1
        ageDays > 365 -> 2
        ageDays > 180 -> 1
        else -> 0
    }

    /** Target SDK category: 0 = current, 1 = old, 2 = very old. */
    fun targetSdkCategory(targetSdk: Int): Int = when {
        targetSdk in 1..22 -> 2
        targetSdk in 23..25 -> 1
        else -> 0
    }
}

object RiskEngine {

    /** Android permission name -> (stable UI key, weight). */
    val watchedPermissions: Map<String, Pair<String, Int>> = mapOf(
        "android.permission.READ_SMS" to ("read_sms" to 25),
        "android.permission.RECEIVE_SMS" to ("receive_sms" to 20),
        "android.permission.SEND_SMS" to ("send_sms" to 20),
        "android.permission.RECEIVE_MMS" to ("receive_mms" to 12),
        "android.permission.RECORD_AUDIO" to ("microphone" to 20),
        "android.permission.CAMERA" to ("camera" to 15),
        "android.permission.ACCESS_FINE_LOCATION" to ("fine_location" to 15),
        "android.permission.ACCESS_BACKGROUND_LOCATION" to ("background_location" to 18),
        "android.permission.ACCESS_COARSE_LOCATION" to ("coarse_location" to 8),
        "android.permission.READ_CONTACTS" to ("contacts" to 15),
        "android.permission.WRITE_CONTACTS" to ("write_contacts" to 10),
        "android.permission.READ_CALL_LOG" to ("call_log" to 15),
        "android.permission.WRITE_CALL_LOG" to ("write_call_log" to 8),
        "android.permission.CALL_PHONE" to ("call_phone" to 10),
        "android.permission.READ_PHONE_STATE" to ("phone_state" to 8),
        "android.permission.READ_PHONE_NUMBERS" to ("phone_numbers" to 10),
        "android.permission.PROCESS_OUTGOING_CALLS" to ("outgoing_calls" to 12),
        "android.permission.BODY_SENSORS" to ("body_sensors" to 12),
        "android.permission.ACTIVITY_RECOGNITION" to ("activity" to 6),
        "android.permission.READ_MEDIA_IMAGES" to ("media_images" to 10),
        "android.permission.READ_MEDIA_VIDEO" to ("media_video" to 10),
        "android.permission.READ_MEDIA_AUDIO" to ("media_audio" to 8),
        "android.permission.READ_EXTERNAL_STORAGE" to ("storage_read" to 10),
        "android.permission.WRITE_EXTERNAL_STORAGE" to ("storage_write" to 6),
        "android.permission.GET_ACCOUNTS" to ("accounts" to 10),
        "android.permission.BLUETOOTH_SCAN" to ("bluetooth_scan" to 8),
        "android.permission.BLUETOOTH_CONNECT" to ("bluetooth_connect" to 5),
        "android.permission.NEARBY_WIFI_DEVICES" to ("nearby_wifi" to 8),
        "android.permission.POST_NOTIFICATIONS" to ("notifications" to 3)
    )

    /** Special-access key -> weight. These are verified through Android APIs in DeviceScan. */
    val specialAccessWeights: Map<String, Int> = mapOf(
        "accessibility" to 40,
        "device_admin" to 35,
        "notification_listener" to 25,
        "overlay" to 20,
        "install_unknown" to 20,
        "usage_stats" to 10
    )

    private val locationKeys = setOf("fine_location", "background_location", "coarse_location")
    private val storageKeys = setOf("media_images", "media_video", "media_audio", "storage_read")

    /**
     * Widely used package names. Presence here only reduces score contribution
     * and adds an explanation; it is never presented as a safety guarantee,
     * because this app cannot verify an APK signature against a publisher.
     */
    val knownPackages: Set<String> = setOf(
        "com.whatsapp", "com.whatsapp.w4b", "com.facebook.katana", "com.facebook.orca",
        "com.facebook.lite", "org.telegram.messenger", "org.thoughtcrime.securesms",
        "com.bKash.customerapp", "com.konasl.nagad", "com.dbbl.mbs.apps.main",
        "bd.com.upay.customer", "com.daraz.android", "com.google.android.gm",
        "com.google.android.youtube", "com.android.chrome", "com.google.android.apps.maps",
        "com.google.android.apps.photos", "com.google.android.apps.docs",
        "com.google.android.apps.meetings", "com.microsoft.office.outlook",
        "com.microsoft.teams", "us.zoom.videomeetings", "com.instagram.android",
        "com.twitter.android", "com.zhiliaoapp.musically", "com.shopee.bd",
        "com.pathao.user", "com.chaldal.poached", "com.foodpanda.android",
        "com.bikroy", "com.imo.android.imoim", "com.skype.raider",
        "com.viber.voip", "com.truecaller", "com.discord"
    )

    private val trustedInstallers: Set<String> = setOf(
        "com.android.vending",                 // Google Play
        "com.sec.android.app.samsungapps",     // Galaxy Store
        "com.xiaomi.mipicks", "com.xiaomi.market",
        "com.huawei.appmarket", "com.oppo.market", "com.heytap.market",
        "com.vivo.appstore", "com.amazon.venezia", "org.fdroid.fdroid"
    )

    private val sideloadInstallers: Set<String> = setOf(
        "com.google.android.packageinstaller", "com.android.packageinstaller",
        "com.samsung.android.packageinstaller", "com.miui.packageinstaller",
        "com.android.shell", "com.android.adbkeyboard"
    )

    fun levelFor(score: Int): RiskLevel = when {
        score >= 40 -> RiskLevel.HIGH
        score >= 20 -> RiskLevel.MEDIUM
        else -> RiskLevel.LOW
    }

    fun analyzeApp(input: AppRiskInput): AppRisk {
        val reasons = mutableListOf<Reason>()
        val keys = input.grantedPermissions
            .mapNotNull { watchedPermissions[it] }
            .distinctBy { it.first }

        // Location and storage are single capabilities: count the strongest once.
        val location = keys.filter { it.first in locationKeys }.maxByOrNull { it.second }
        val storage = keys.filter { it.first in storageKeys }.maxByOrNull { it.second }
        val counted = keys.filter { it.first !in locationKeys && it.first !in storageKeys } +
            listOfNotNull(location, storage)

        for ((key, weight) in counted.sortedByDescending { it.second }) {
            reasons += Reason("perm_$key", weight, Certainty.DETECTED)
        }

        val keySet = keys.map { it.first }.toSet()
        fun combo(code: String, points: Int, vararg needed: String) {
            if (needed.all { it in keySet }) reasons += Reason(code, points, Certainty.SUSPECTED)
        }
        combo("combo_sms_contacts", 10, "read_sms", "contacts")
        combo("combo_sms_send_receive", 10, "send_sms", "receive_sms")
        combo("combo_camera_mic", 8, "camera", "microphone")
        combo("combo_contacts_calllog", 5, "contacts", "call_log")
        if ("microphone" in keySet && keySet.any { it in locationKeys }) {
            reasons += Reason("combo_mic_location", 8, Certainty.SUSPECTED)
        }
        if ("camera" in keySet && keySet.any { it in locationKeys }) {
            reasons += Reason("combo_camera_location", 5, Certainty.SUSPECTED)
        }

        val special = input.specialAccess.filter { it in specialAccessWeights }.sorted()
        for (key in special) {
            reasons += Reason("special_$key", specialAccessWeights.getValue(key), Certainty.DETECTED)
        }

        val installer = input.installer?.takeIf { it.isNotBlank() }
        val sideloaded = installer == null || installer in sideloadInstallers
        when {
            sideloaded -> reasons += Reason("sideloaded", 10, Certainty.SUSPECTED, installer ?: "")
            installer !in trustedInstallers ->
                reasons += Reason("other_installer", 5, Certainty.SUSPECTED, installer)
        }

        if (input.debuggable) reasons += Reason("debuggable", 15, Certainty.DETECTED)
        // Signing metadata (Phase 4): facts with modest weight. A debug
        // certificate on a distributed app is a real warning sign;
        // multiple signers and expiry are information, not proof.
        if (input.signing.available && input.signing.debugCertificate) {
            reasons += Reason("debug_signing", 15, Certainty.DETECTED)
        }
        if (input.signing.available && input.signing.signerCount > 1) {
            reasons += Reason(
                "multiple_signers", 0, Certainty.DETECTED,
                input.signing.signerCount.toString()
            )
        }
        if (input.signing.available && input.signing.validUntilMillis in 1 until System.currentTimeMillis()) {
            reasons += Reason("expired_signing_cert", 5, Certainty.SUSPECTED)
        }
        when {
            input.targetSdk in 1..22 -> reasons += Reason("very_old_target", 15, Certainty.DETECTED, input.targetSdk.toString())
            input.targetSdk in 23..25 -> reasons += Reason("old_target", 10, Certainty.DETECTED, input.targetSdk.toString())
        }

        val known = input.pkg in knownPackages
        if (known) reasons += Reason("known_app", 0, Certainty.SUSPECTED)

        val score = reasons.sumOf { it.points }.coerceIn(0, 100)
        val level = levelFor(score)
        val baseContribution = when (level) {
            RiskLevel.HIGH -> 6
            RiskLevel.MEDIUM -> 3
            RiskLevel.LOW -> if (score > 0) 1 else 0
        }
        val contribution = if (known) maxOf(if (score > 0) 1 else 0, baseContribution / 2) else baseContribution

        return AppRisk(
            name = input.name,
            pkg = input.pkg,
            score = score,
            level = level,
            reasons = reasons.sortedByDescending { it.points },
            permissionKeys = keys.map { it.first }.sorted(),
            specialAccessKeys = special,
            installer = installer,
            sideloaded = sideloaded,
            knownApp = known,
            debuggable = input.debuggable,
            targetSdk = input.targetSdk,
            isUpdatedSystemApp = input.isUpdatedSystemApp,
            contribution = contribution,
            signing = input.signing,
            versionName = input.versionName,
            firstInstallMillis = input.firstInstallMillis,
            lastUpdateMillis = input.lastUpdateMillis
        )
    }

    /**
     * Transparent device score: 100 minus capped setting-issue points
     * (max 60) minus capped per-app contributions (max 40).
     */
    fun deviceScore(apps: List<AppRisk>, issuePoints: List<Int>): ScoreBreakdown {
        val issueDeduction = issuePoints.sum().coerceIn(0, 60)
        var contribution = 0
        var high = 0
        var medium = 0
        var low = 0
        for (app in apps) {
            contribution += app.contribution
            when (app.level) {
                RiskLevel.HIGH -> high++
                RiskLevel.MEDIUM -> medium++
                RiskLevel.LOW -> if (app.score > 0) low++
            }
        }
        val appDeduction = contribution.coerceIn(0, 40)
        return ScoreBreakdown(
            score = (100 - issueDeduction - appDeduction).coerceIn(0, 100),
            issueDeduction = issueDeduction,
            appDeduction = appDeduction,
            highRiskApps = high,
            mediumRiskApps = medium,
            lowRiskApps = low
        )
    }

    /**
     * App-list search/filter/sort (Phase 6). Single pass; when sorting
     * by name each lowercase key is computed once instead of on every
     * comparison, which matters on a long list on a low-end phone.
     */
    fun filterApps(
        apps: List<AppRisk>,
        search: String,
        level: RiskLevel?,
        sideloadedOnly: Boolean,
        specialOnly: Boolean,
        sortByName: Boolean
    ): List<AppRisk> {
        val query = search.trim().lowercase()
        val filtered = ArrayList<AppRisk>(apps.size)
        for (app in apps) {
            if (level != null && app.level != level) continue
            if (sideloadedOnly && !app.sideloaded) continue
            if (specialOnly && app.specialAccessKeys.isEmpty()) continue
            if (query.isNotEmpty() && !app.searchKey.contains(query)) continue
            filtered += app
        }
        return if (sortByName) {
            // searchKey starts with the lowercase name, so it doubles
            // as the sort key (package name breaks ties).
            filtered.sortedBy { it.searchKey }
        } else {
            filtered.sortedByDescending { it.score }
        }
    }
}
