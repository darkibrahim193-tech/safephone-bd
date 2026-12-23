/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

/**
 * Unified structured security finding (Phase 4). Every detection in the
 * app — URL analysis, app audit, device settings and file integrity —
 * is presented with the same shape: stable ID, category, severity,
 * evidence, confidence, explanation and recommended action.
 *
 * Heuristic findings (the engine's own judgement) are labelled
 * differently from threat-intel findings (exact matches against a
 * local list), so a heuristic is never presented as verified intel.
 */

enum class Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

enum class FindingSource { HEURISTIC, THREAT_INTEL, ALLOWLIST, USER_LIST, DEVICE }

data class SecurityFinding(
    val id: String,
    val category: String,
    val severity: Severity,
    val evidence: String,
    val confidence: Int,
    val explanation: String,
    val recommendedAction: String,
    val source: FindingSource,
    val points: Int = 0
)

object FindingMeta {

    fun severityForPoints(points: Int): Severity = when {
        points >= 40 -> Severity.CRITICAL
        points >= 20 -> Severity.HIGH
        points >= 10 -> Severity.MEDIUM
        points >= 1 -> Severity.LOW
        else -> Severity.INFO
    }

    /** Stable ID + category for URL/message finding codes (mirrors Rust). */
    fun urlMeta(code: String): Pair<String, String> = when (code) {
        "dangerous_scheme" -> "URL-001" to "url_scheme"
        "unusual_scheme" -> "URL-002" to "url_scheme"
        "credentials_in_url" -> "URL-003" to "url_deception"
        "encoded_host" -> "URL-004" to "url_deception"
        "non_ascii_host" -> "URL-005" to "unicode_domain"
        "punycode_host" -> "URL-006" to "unicode_domain"
        "homograph_mixed_script" -> "URL-007" to "unicode_domain"
        "ip_host" -> "URL-008" to "ip_url"
        "encoded_ip_host" -> "URL-009" to "ip_url"
        "shortener" -> "URL-010" to "url_shortener"
        "risky_tld" -> "URL-011" to "domain_shape"
        "many_subdomains" -> "URL-012" to "domain_shape"
        "long_host" -> "URL-013" to "domain_shape"
        "messy_label" -> "URL-014" to "domain_shape"
        "unusual_port" -> "URL-015" to "url_structure"
        "executable_download" -> "URL-016" to "download"
        "very_long_url" -> "URL-017" to "url_structure"
        "http_not_encrypted" -> "URL-018" to "transport"
        "redirect_param" -> "URL-019" to "redirect"
        "double_encoding" -> "URL-020" to "url_deception"
        "brand_in_subdomain" -> "URL-021" to "brand_impersonation"
        "fake_brand_domain" -> "URL-022" to "brand_impersonation"
        "typosquat" -> "URL-023" to "brand_impersonation"
        "blocklist_match" -> "TI-001" to "threat_intel"
        "threat_blocklist_match" -> "TI-002" to "threat_intel"
        "user_blocklist_match" -> "TI-003" to "user_list"
        "allowlisted_official" -> "TI-004" to "allowlist"
        "user_allowlisted" -> "TI-005" to "user_list"
        "keyword_secret" -> "MSG-001" to "message"
        "keyword_prize" -> "MSG-002" to "message"
        "keyword_urgent" -> "MSG-003" to "message"
        "keyword_money" -> "MSG-004" to "message"
        "keyword_job" -> "MSG-005" to "message"
        else -> "GEN-000" to "general"
    }

    fun sourceFor(code: String): FindingSource = when (code) {
        "blocklist_match", "threat_blocklist_match" -> FindingSource.THREAT_INTEL
        "user_blocklist_match", "user_allowlisted" -> FindingSource.USER_LIST
        "allowlisted_official" -> FindingSource.ALLOWLIST
        else -> FindingSource.HEURISTIC
    }

    fun confidenceFor(code: String, certainty: Certainty): Int =
        when (sourceFor(code)) {
            FindingSource.THREAT_INTEL, FindingSource.USER_LIST -> 95
            FindingSource.ALLOWLIST -> 90
            else -> if (certainty == Certainty.DETECTED) 85 else 55
        }

    /** Recommended action for a URL/message finding, BN/EN. */
    fun urlAction(code: String, bengali: Boolean): String {
        fun t(bn: String, en: String) = if (bengali) bn else en
        return when (code) {
            "blocklist_match", "threat_blocklist_match", "user_blocklist_match" ->
                t("এই লিংকে চাপ দেবেন না। মেসেজটি মুছে ফেলুন।",
                  "Do not tap this link. Delete the message.")
            "dangerous_scheme" ->
                t("এতে চাপ দেবেন না, মেসেজটি মুছে ফেলুন।",
                  "Do not tap it; delete the message.")
            "fake_brand_domain", "brand_in_subdomain", "typosquat" ->
                t("অফিসিয়াল অ্যাপ বা নিজে টাইপ করা ঠিকানা ব্যবহার করুন।",
                  "Use the official app or type the address yourself.")
            "keyword_secret" ->
                t("OTP, PIN বা পাসওয়ার্ড কাউকে দেবেন না, ব্যাংকও চায় না।",
                  "Never share OTP, PIN or password; banks never ask for them.")
            "shortener", "redirect_param" ->
                t("আসল গন্তব্য না জেনে চাপ দেবেন না; প্রেরককে যাচাই করুন।",
                  "Do not tap without knowing the destination; verify the sender.")
            "executable_download" ->
                t("বাইরে থেকে অ্যাপ ইনস্টল করবেন না; Play Store ব্যবহার করুন।",
                  "Do not install apps from outside; use the Play Store.")
            "allowlisted_official", "user_allowlisted" ->
                t("তবু টাকা বা কোড দেওয়ার আগে নিজে যাচাই করুন।",
                  "Still verify yourself before sending money or codes.")
            else ->
                t("সন্দেহ হলে লিংকে না গিয়ে অফিসিয়াল অ্যাপ/নম্বরে যোগাযোগ করুন।",
                  "If in doubt, skip the link and contact the official app/number.")
        }
    }

    /** Convert a URL/message [Finding] to the unified shape. */
    fun fromUrlFinding(finding: Finding, bengali: Boolean): SecurityFinding {
        val (id, category) = urlMeta(finding.code)
        return SecurityFinding(
            id = id,
            category = category,
            severity = severityForPoints(finding.points),
            evidence = finding.detail,
            confidence = confidenceFor(finding.code, finding.certainty),
            explanation = ScamChecker.message(finding, bengali),
            recommendedAction = urlAction(finding.code, bengali),
            source = sourceFor(finding.code),
            points = finding.points
        )
    }

    /** Convert an app-audit [Reason] to the unified shape. */
    fun fromAppReason(reason: Reason, pkg: String, strings: Strings): SecurityFinding {
        val (id, category) = when {
            reason.code.startsWith("perm_") -> "APP-001" to "app_permission"
            reason.code.startsWith("combo_") -> "APP-002" to "permission_combination"
            reason.code.startsWith("special_") -> "APP-003" to "special_access"
            reason.code == "sideloaded" || reason.code == "other_installer" ->
                "APP-004" to "install_source"
            reason.code == "debuggable" -> "APP-005" to "app_build"
            reason.code == "old_target" || reason.code == "very_old_target" ->
                "APP-006" to "app_age"
            reason.code == "debug_signing" -> "APP-007" to "app_signing"
            reason.code == "multiple_signers" -> "APP-008" to "app_signing"
            reason.code == "expired_signing_cert" -> "APP-009" to "app_signing"
            reason.code == "known_app" -> "APP-010" to "app_identity"
            else -> "APP-000" to "app_audit"
        }
        val bengali = strings.lang == Lang.BN
        val action = when {
            reason.code.startsWith("special_") ->
                if (bengali) "চেনা না হলে সেটিংস থেকে এই বিশেষ অ্যাক্সেস বন্ধ করুন।"
                else "If you do not recognise it, turn this special access off in Settings."
            reason.code == "sideloaded" || reason.code == "debug_signing" ->
                if (bengali) "উৎস নিশ্চিত না হলে অ্যাপটি মুছে অফিসিয়াল জায়গা থেকে নিন।"
                else "If the source is unsure, remove it and get it from the official store."
            reason.code.startsWith("perm_") || reason.code.startsWith("combo_") ->
                if (bengali) "কাজে না লাগলে অ্যাপ সেটিংস থেকে পারমিশন বন্ধ করুন।"
                else "If it is not needed, revoke the permission in app settings."
            else ->
                if (bengali) "অ্যাপটি চেনা কিনা যাচাই করুন, আপডেট রাখুন।"
                else "Verify you recognise the app and keep it updated."
        }
        return SecurityFinding(
            id = id,
            category = category,
            severity = severityForPoints(reason.points),
            evidence = if (reason.detail.isNotBlank()) "$pkg · ${reason.detail}" else pkg,
            confidence = if (reason.certainty == Certainty.DETECTED) 90 else 55,
            explanation = strings.reasonText(reason),
            recommendedAction = action,
            source = FindingSource.DEVICE,
            points = reason.points
        )
    }

    /** Convert a device-settings [Issue] to the unified shape. */
    fun fromIssue(issue: Issue, strings: Strings): SecurityFinding {
        val bengali = strings.lang == Lang.BN
        return SecurityFinding(
            id = "DEV-" + issue.code.hashCode().mod(900).plus(100).toString(),
            category = "device_settings",
            severity = severityForPoints(issue.points),
            evidence = issue.detail,
            confidence = if (issue.certainty == Certainty.DETECTED) 95 else 60,
            explanation = strings.issueTitle(issue),
            recommendedAction = strings.issueAdvice(issue),
            source = FindingSource.DEVICE,
            points = issue.points
        ).let { if (bengali) it else it }
    }
}
