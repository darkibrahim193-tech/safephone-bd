/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

/**
 * Deterministic, rule-based explanation module.
 *
 * This is NOT an LLM and not an AI model: there is no model, no API key,
 * no network call and no generated text. Every sentence is a fixed
 * Bengali/English template filled only with the security engine's own
 * structured findings (codes, points, counts). The assistant never
 * declares anything malicious by itself — it explains what the engine
 * already detected or suspected, and the UI labels the explanation
 * separately from the verified findings.
 *
 * Untrusted values (host names, app names, pasted text) are sanitised
 * before being placed into a sentence: control characters are stripped,
 * whitespace is collapsed and length is capped, so a crafted app name or
 * link cannot inject instructions or fake UI text into the explanation.
 */
object SecurityAssistant {

    /** Strip control characters, collapse whitespace, cap length. */
    fun sanitizeUntrusted(value: String, maxLength: Int = 80): String {
        val cleaned = value
            .filter { !it.isISOControl() }
            .replace(Regex("\\s+"), " ")
            .trim()
        return if (cleaned.length > maxLength) {
            cleaned.take(maxLength).trimEnd() + "…"
        } else {
            cleaned
        }
    }

    private fun t(lang: Lang, bengali: String, english: String) =
        if (lang == Lang.BN) bengali else english

    /** Plain-language explanation of a link/message verdict. */
    fun explainVerdict(verdict: Verdict, lang: Lang): List<String> {
        val lines = mutableListOf<String>()
        val hostText = verdict.hosts.joinToString(", ") { sanitizeUntrusted(it) }

        lines += when (verdict.classification) {
            Classification.CONFIRMED_RISK_SIGNS -> t(
                lang,
                "ইঞ্জিন নিশ্চিত ক্ষতিকর লক্ষণ পেয়েছে" +
                    (if (hostText.isNotEmpty()) " ($hostText)" else "") +
                    "। এই লিংকে চাপ দেবেন না, কোনো তথ্য বা টাকা দেবেন না।",
                "The engine found confirmed risk signs" +
                    (if (hostText.isNotEmpty()) " ($hostText)" else "") +
                    ". Do not tap this link and do not send any information or money."
            )
            Classification.PROBABLY_DANGEROUS -> t(
                lang,
                "শক্তিশালী সতর্ক লক্ষণ পাওয়া গেছে, তবে নিশ্চিত প্রমাণ নেই। নিরাপদ ধরে নেবেন না — অফিসিয়াল অ্যাপ বা নম্বর দিয়ে নিজে যাচাই করুন।",
                "Strong warning signs were found, but there is no confirmed proof. Do not assume it is safe — verify through the official app or number."
            )
            Classification.SUSPICIOUS -> t(
                lang,
                "কিছু সন্দেহজনক লক্ষণ আছে। তাড়াহুড়ো না করে প্রেরককে আলাদা মাধ্যমে যাচাই করুন।",
                "There are some suspicious signs. Do not hurry; verify the sender through a separate channel."
            )
            Classification.FEW_SIGNS -> t(
                lang,
                "পরিচিত ঝুঁকির লক্ষণ কম পাওয়া গেছে। তবু এটি নিরাপদ হওয়ার নিশ্চয়তা নয় — গোপন কোড কাউকে দেবেন না।",
                "Few known risk signs were found. That is still not a guarantee of safety — never share secret codes."
            )
        }

        val codes = verdict.findings.map { it.code }.toSet()
        if ("keyword_secret" in codes) {
            lines += t(
                lang,
                "মনে রাখুন: ব্যাংক বা মোবাইল ব্যাংকিং কখনো OTP, PIN বা পাসওয়ার্ড চায় না।",
                "Remember: banks and mobile banking never ask for an OTP, PIN or password."
            )
        }
        if ("shortener" in codes) {
            lines += t(
                lang,
                "ছোট করা লিংকের আসল গন্তব্য এই অ্যাপ অফলাইনে যাচাই করতে পারে না, তাই এটিকে সন্দেহ হিসেবেই রাখা হয়েছে।",
                "This app cannot verify a shortened link's real destination offline, so it is reported as a suspicion only."
            )
        }
        if ("executable_download" in codes) {
            lines += t(
                lang,
                "লিংকটি সরাসরি অ্যাপ/প্রোগ্রাম ডাউনলোডের দিকে যাচ্ছে। Play Store-এর বাইরে থেকে অ্যাপ ইনস্টল করা ঝুঁকিপূর্ণ।",
                "The link points straight to an app/program download. Installing apps outside the Play Store is risky."
            )
        }
        if ("allowlisted_official" in codes && verdict.score == 0) {
            lines += t(
                lang,
                "ঠিকানাটি পরিচিত অফিসিয়াল ডোমেইনের তালিকায় আছে, তবু টাকা পাঠানোর আগে নিজে বানান মিলিয়ে নিন।",
                "The address is on the known official-domain list; still check the spelling yourself before sending money."
            )
        }
        return lines
    }

    /** Plain-language summary of a device scan plus next actions. */
    fun explainReport(report: Report, lang: Lang): List<String> {
        val lines = mutableListOf<String>()
        val breakdown = report.breakdown
        lines += t(
            lang,
            "আপনার ফোনের স্কোর ${report.score}/100 — সেটিংস স্কোর ${breakdown.configScore}/100, অ্যাপ ঝুঁকি স্কোর ${breakdown.appRiskScore}/100।",
            "Your phone scores ${report.score}/100 — settings score ${breakdown.configScore}/100, app risk score ${breakdown.appRiskScore}/100."
        )
        if (breakdown.highRiskApps > 0) {
            val worst = report.apps.maxByOrNull { it.score }
            val worstName = worst?.let { sanitizeUntrusted(it.name) }.orEmpty()
            lines += t(
                lang,
                "${breakdown.highRiskApps}টি অ্যাপ বেশি ঝুঁকির তালিকায় আছে" +
                    (if (worstName.isNotEmpty()) ", সবচেয়ে বেশি পয়েন্ট পেয়েছে \"$worstName\"" else "") +
                    "। অ্যাপ পেজে প্রতিটির কারণ দেখে অপ্রয়োজনীয় পারমিশন বন্ধ করুন।",
                "${breakdown.highRiskApps} app(s) are in the high-risk list" +
                    (if (worstName.isNotEmpty()) ", with the most points for \"$worstName\"" else "") +
                    ". Open the Apps page to see each reason and turn off permissions you do not need."
            )
        } else {
            lines += t(
                lang,
                "বেশি ঝুঁকির কোনো অ্যাপ পাওয়া যায়নি। মাঝারি ঝুঁকির অ্যাপগুলো মাঝে মাঝে যাচাই করে নিন।",
                "No high-risk apps were found. Review the medium-risk apps from time to time."
            )
        }
        if (report.issues.isNotEmpty()) {
            val s = Strings(lang)
            val top = report.issues.maxByOrNull { it.points }
            if (top != null) {
                lines += t(
                    lang,
                    "সেটিংসে ${report.issues.size}টি সমস্যা আছে। সবচেয়ে গুরুত্বপূর্ণ: ${s.issueTitle(top)} — সমাধান পেজ থেকে সেটিংস খুলে ঠিক করুন।",
                    "There are ${report.issues.size} settings issue(s). The most important is: ${s.issueTitle(top)} — fix it from the Solutions page."
                )
            }
        } else {
            lines += t(
                lang,
                "পরীক্ষিত সেটিংসে কোনো সমস্যা পাওয়া যায়নি।",
                "No problems were found in the checked settings."
            )
        }
        lines += t(
            lang,
            "এই স্কোর পরিচিত লক্ষণের উপর ভিত্তি করে একটি আনুমানিক হিসাব; এটি অ্যান্টিভাইরাসের ফলাফল নয়।",
            "This score is an approximate guide based on known signs; it is not an antivirus result."
        )
        return lines
    }

    /** Why one app received its risk points, in plain language. */
    fun explainApp(app: AppRisk, lang: Lang): List<String> {
        val s = Strings(lang)
        val lines = mutableListOf<String>()
        val name = sanitizeUntrusted(app.name)
        lines += t(
            lang,
            "\"$name\" ${app.score}/100 ঝুঁকি পয়েন্ট পেয়েছে (${s.riskLevel(app.level)})।",
            "\"$name\" received ${app.score}/100 risk points (${s.riskLevel(app.level)})."
        )
        val topReasons = app.reasons.filter { it.points > 0 }
            .sortedByDescending { it.points }.take(3)
        for (reason in topReasons) {
            lines += "• ${s.reasonText(reason)} (${reason.points} " +
                t(lang, "পয়েন্ট", "points") + ")"
        }
        if (app.knownApp) {
            lines += s.knownAppNote
        }
        if (app.sideloaded) {
            lines += t(
                lang,
                "এটি Play Store-এর বাইরে থেকে ইনস্টল হয়ে থাকতে পারে। উৎস নিশ্চিত না হলে অ্যাপটি সরিয়ে দেওয়ার কথা ভাবুন।",
                "It may have been installed outside the Play Store. If you are not sure of its source, consider removing it."
            )
        }
        lines += t(
            lang,
            "পারমিশন বন্ধ করতে নিচের বাটন থেকে অ্যাপ সেটিংস খুলুন — অ্যাপটি নিজে থেকে কিছু বদলাবে না।",
            "Use the button below to open app settings and turn permissions off — this app changes nothing by itself."
        )
        return lines
    }

    /** Short security-education notes shown in About. Fixed text only. */
    fun educationTips(lang: Lang): List<String> = listOf(
        t(
            lang,
            "OTP, PIN, পাসওয়ার্ড কাউকে দেবেন না — ব্যাংক বা bKash/Nagad কখনো এগুলো চায় না।",
            "Never share OTP, PIN or passwords — banks and bKash/Nagad never ask for them."
        ),
        t(
            lang,
            "টাকা পাঠানোর আগে লিংকের ডোমেইন বানান মিলিয়ে দেখুন; নকল সাইট দেখতে প্রায় একই হয়।",
            "Before sending money, check the domain spelling; fake sites look almost identical."
        ),
        t(
            lang,
            "Play Store-এর বাইরে থেকে APK ইনস্টল করা থেকে বিরত থাকুন।",
            "Avoid installing APK files from outside the Play Store."
        ),
        t(
            lang,
            "যে অ্যাপের ক্যামেরা/মাইক/SMS দরকার নেই, তার সেই পারমিশন বন্ধ রাখুন।",
            "Turn off camera/microphone/SMS permission for apps that do not need it."
        ),
        t(
            lang,
            "স্ক্রিন লক ও সিস্টেম আপডেট চালু রাখুন।",
            "Keep the screen lock and system updates on."
        )
    )
}
