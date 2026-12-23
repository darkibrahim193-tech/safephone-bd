/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

enum class Lang { BN, EN }

/** All user-facing text in Bengali (default) and English. */
class Strings(val lang: Lang) {
    private val bn get() = lang == Lang.BN
    private fun t(bengali: String, english: String) = if (bn) bengali else english

    val appName = "SafePhone BD"
    val byDeveloper = t("তৈরি করেছেন DARK IBRAHIM", "By DARK IBRAHIM")
    val tabHome = t("ড্যাশবোর্ড", "Dashboard")
    val tabApps = t("অ্যাপ", "Apps")
    val tabLink = t("লিংক চেক", "Link check")
    val tabSolutions = t("সমাধান", "Solutions")
    val tabAbout = t("পরিচিতি", "About")
    val tabFile = t("ফাইল", "File")
    val tabMore = t("আরো", "More")

    // Phase 4: file integrity
    val fileTitle = t("ফাইল যাচাই (SHA-256)", "File check (SHA-256)")
    val fileIntro = t(
        "ফাইল বেছে নিলে তার SHA-256 হ্যাশ বের হবে। বড় ফাইলও অংশে অংশে পড়া হয়, পুরোটা মেমোরিতে ওঠে না। হ্যাশ অজানা মানেই ফাইলটি ক্ষতিকর নয়।",
        "Pick a file to compute its SHA-256 hash. Large files are read in chunks, never loaded whole into memory. An unknown hash does not mean the file is harmful."
    )
    val pickFile = t("ফাইল বেছে নিন", "Pick a file")
    val hashing = t("হ্যাশ বের হচ্ছে…", "Hashing…")
    val hashCancelled = t("হ্যাশ বাতিল করা হয়েছে", "Hashing cancelled")
    val hashFailed = t("ফাইলটি পড়া যায়নি। ফাইলটি আছে কিনা যাচাই করে আবার চেষ্টা করুন।",
        "The file could not be read. Check it still exists and try again.")
    val expectedHashLabel = t("প্রত্যাশিত SHA-256 (ঐচ্ছিক)", "Expected SHA-256 (optional)")
    val copyHash = t("হ্যাশ কপি করুন", "Copy hash")
    val hashCopied = t("হ্যাশ কপি হয়েছে", "Hash copied")
    fun fileMetaLine(name: String, size: String, mime: String) =
        t("ফাইল: $name • আকার: $size • ধরন: $mime", "File: $name • Size: $size • Type: $mime")
    fun hashProgressLine(bytes: Long) = t("পড়া হয়েছে: $bytes byte", "Read so far: $bytes bytes")
    fun hashEngineLine(native: Boolean) = if (native) {
        t("হ্যাশ ইঞ্জিন: Rust native engine", "Hash engine: Rust native engine")
    } else {
        t("হ্যাশ ইঞ্জিন: Kotlin (native পাওয়া যায়নি)", "Hash engine: Kotlin (native unavailable)")
    }
    val unknownHashNote = t(
        "মনে রাখুন: হ্যাশ তালিকায় না থাকা মানেই ফাইল নিরাপদ বা ক্ষতিকর — কোনোটাই নয়।",
        "Remember: a hash missing from lists means neither safe nor harmful."
    )

    // Phase 4: threat lists + import
    val threatTitle = t("Threat তালিকা ও নিজের তালিকা", "Threat lists & your lists")
    fun threatStatusLine(version: Long, source: String, domains: Int, hashes: Int) =
        if (version > 0) {
            t("আমদানি করা threat data: সংস্করণ $version, উৎস $source, ${domains}টি ডোমেইন, ${hashes}টি হ্যাশ।",
              "Imported threat data: version $version, source $source, $domains domains, $hashes hashes.")
        } else {
            t("এখনো কোনো threat data আমদানি হয়নি। ভিতরে শুধু উদাহরণের ডোমেইন আছে, আসল তালিকা নয়।",
              "No threat data imported yet. Only example domains are built in, not a real list.")
        }
    val importThreat = t("Threat data ফাইল আমদানি করুন (JSON)", "Import threat data file (JSON)")
    val importConfirm = t("নিশ্চিত করে আমদানি করুন", "Confirm import")
    val importCancel = t("বাতিল", "Cancel")
    fun importPendingLine(summary: String) =
        t("আমদানির জন্য প্রস্তুত: $summary। নিশ্চিত করলে আগের data বদলে যাবে।",
          "Ready to import: $summary. Confirming replaces the current data.")
    val importDone = t("Threat data আমদানি হয়েছে।", "Threat data imported.")
    fun importRejectedLine(reason: String) =
        t("ফাইলটি গ্রহণ করা হয়নি ($reason)। আগের data-ই আছে।",
          "The file was rejected ($reason). Previous data is unchanged.")
    val listPolicyText = t(
        "নিয়ম: আপনার ব্লকলিস্ট সবার আগে, তারপর আপনার allowlist, তারপর আমদানি করা/ভিতরের ব্লকলিস্ট। Allowlist-এ থাকলেও keyword ও নকল ব্র্যান্ডের সতর্কতা থাকবে।",
        "Policy: your blocklist first, then your allowlist, then imported/built-in blocklists. Keyword and fake-brand warnings still apply to allowlisted domains."
    )
    val userAllowTitle = t("আমার allowlist (বিশ্বস্ত ডোমেইন)", "My allowlist (trusted domains)")
    val userBlockTitle = t("আমার ব্লকলিস্ট", "My blocklist")
    val domainInputLabel = t("ডোমেইন লিখুন, যেমন example.com", "Domain, e.g. example.com")
    val addDomain = t("যোগ করুন", "Add")
    val removeDomain = t("বাদ দিন", "Remove")
    val invalidDomain = t("সঠিক ডোমেইন লিখুন, যেমন example.com", "Enter a valid domain, e.g. example.com")
    val listEmpty = t("তালিকা খালি", "List is empty")

    // Phase 4: structured findings + canonical URL + signing
    fun severityText(severity: Severity): String = when (severity) {
        Severity.INFO -> t("তথ্য", "INFO")
        Severity.LOW -> t("কম", "LOW")
        Severity.MEDIUM -> t("মাঝারি", "MEDIUM")
        Severity.HIGH -> t("বেশি", "HIGH")
        Severity.CRITICAL -> t("গুরুতর", "CRITICAL")
    }
    fun sourceText(source: FindingSource): String = when (source) {
        FindingSource.HEURISTIC -> t("অনুমানভিত্তিক লক্ষণ", "Heuristic sign")
        FindingSource.THREAT_INTEL -> t("Threat তালিকার মিল", "Threat-list match")
        FindingSource.ALLOWLIST -> t("Allowlist", "Allowlist")
        FindingSource.USER_LIST -> t("আপনার তালিকা", "Your list")
        FindingSource.DEVICE -> t("ফোন থেকে যাচাই করা", "Verified on device")
    }
    fun confidenceLine(confidence: Int) = t("আস্থা $confidence%", "Confidence $confidence%")
    fun canonicalLine(urls: String) =
        t("আসল ঠিকানা (canonical): $urls", "Canonical address: $urls")
    fun signingLine(count: Int, fingerprint: String) =
        t("স্বাক্ষরকারী: $count • SHA-256: ${fingerprint.take(16)}…",
          "Signers: $count • SHA-256: ${fingerprint.take(16)}…")
    val signingUnavailable = t("স্বাক্ষরের তথ্য পাওয়া যায়নি", "Signing info unavailable")
    fun versionInstallLine(version: String, installed: String, updated: String) =
        t("সংস্করণ $version • ইনস্টল $installed • হালনাগাদ $updated",
          "Version $version • Installed $installed • Updated $updated")

    val scan = t("স্ক্যান করুন", "Scan now")
    val scanning = t("স্ক্যান চলছে…", "Scanning…")
    val scanDone = t("স্ক্যান শেষ", "Scan complete")
    val scanFailed = t("স্ক্যান ব্যর্থ হয়েছে, আবার চেষ্টা করুন", "Scan failed, please try again")
    val cancelScan = t("স্ক্যান বাতিল করুন", "Cancel scan")
    val scanCancelled = t("স্ক্যান বাতিল করা হয়েছে", "Scan cancelled")
    val scanFirst = t("আগে হোম থেকে স্ক্যান করুন", "Run a scan from Home first")
    val scoreTitle = t("নিরাপত্তা স্কোর", "Security score")
    val scoreGood = t("ভালো অবস্থা", "Good condition")
    val scoreCaution = t("সতর্ক থাকুন", "Needs attention")
    val scoreHigh = t("বেশি ঝুঁকি আছে", "High risk found")
    val offlineNote = t(
        "সব পরীক্ষা ফোনেই হয়, কোনো তথ্য বাইরে যায় না। স্কোরটি একটি আনুমানিক নির্দেশক।",
        "Every check runs on this phone; nothing is sent anywhere. The score is an approximate guide."
    )
    fun scannedApps(count: Int) = t("পরীক্ষা করা অ্যাপ: $count", "Apps checked: $count")
    fun systemExcluded(count: Int) = t(
        "সিস্টেম অ্যাপ বাদ দেওয়া হয়েছে: $count",
        "Built-in system apps excluded: $count"
    )
    fun deductionLine(issue: Int, app: Int) = t(
        "স্কোর কমেছে — সেটিংস সমস্যায় $issue, অ্যাপের ঝুঁকিতে $app",
        "Score reduced by $issue for settings issues and $app for app risks"
    )
    fun separateScores(config: Int, appRisk: Int) = t(
        "সেটিংস স্কোর $config/100 • অ্যাপ ঝুঁকি স্কোর $appRisk/100",
        "Settings score $config/100 • App risk score $appRisk/100"
    )
    fun classificationText(c: Classification): String = when (c) {
        Classification.CONFIRMED_RISK_SIGNS -> t("শ্রেণি: নিশ্চিত ক্ষতিকর লক্ষণ", "Class: confirmed risk signs")
        Classification.PROBABLY_DANGEROUS -> t("শ্রেণি: সম্ভাব্য বিপজ্জনক", "Class: probably dangerous")
        Classification.SUSPICIOUS -> t("শ্রেণি: সন্দেহজনক", "Class: suspicious")
        Classification.FEW_SIGNS -> t("শ্রেণি: পরিচিত লক্ষণ কম", "Class: few known signs")
    }
    fun riskCounts(high: Int, medium: Int, low: Int) = t(
        "বেশি ঝুঁকি $high • মাঝারি $medium • কম $low",
        "High risk $high • Medium $medium • Low $low"
    )

    val historyTitle = t("আগের স্ক্যান", "Scan history")
    val historyEmpty = t("এখনো কোনো স্ক্যান সংরক্ষিত নেই", "No saved scans yet")
    val clearHistory = t("ইতিহাস মুছুন", "Clear history")
    fun historyLine(score: Int, apps: Int, issues: Int) = t(
        "স্কোর $score/100 • ঝুঁকিপূর্ণ অ্যাপ $apps • সেটিংস সমস্যা $issues",
        "Score $score/100 • Risky apps $apps • Settings issues $issues"
    )

    val searchApps = t("অ্যাপ খুঁজুন", "Search apps")
    val filterAll = t("সব", "All")
    val filterHigh = t("বেশি ঝুঁকি", "High")
    val filterMedium = t("মাঝারি", "Medium")
    val filterLow = t("কম", "Low")
    val filterSideloaded = t("বাইরে থেকে ইনস্টল", "Sideloaded")
    val filterSpecial = t("বিশেষ অ্যাক্সেস", "Special access")
    val sortByScore = t("ঝুঁকি অনুযায়ী", "By risk")
    val sortByName = t("নাম অনুযায়ী", "By name")
    val noAppsFound = t("এই শর্তে কোনো অ্যাপ পাওয়া যায়নি", "No apps match this filter")
    val noRiskyApps = t("পরীক্ষিত অ্যাপে ঝুঁকির লক্ষণ পাওয়া যায়নি", "No risk signs found in checked apps")
    val openAppSettings = t("অ্যাপ সেটিংস খুলুন", "Open app settings")
    val settingsOpenFailed = t("সেটিংস খোলা যায়নি", "Could not open settings")
    fun appScore(score: Int) = t("ঝুঁকি স্কোর $score/100", "Risk score $score/100")
    fun installerLine(installer: String?) = t(
        "ইনস্টলার: ${installer ?: "জানা যায়নি (বাইরে থেকে ইনস্টল হতে পারে)"}",
        "Installer: ${installer ?: "unknown (may be sideloaded)"}"
    )
    fun targetSdkLine(sdk: Int) = t("টার্গেট Android API: $sdk", "Target Android API: $sdk")
    val knownAppNote = t(
        "পরিচিত অ্যাপ — এই পারমিশনগুলো সাধারণত কাজের জন্য লাগে, তবু নিজে যাচাই করে নিন।",
        "Well-known app — these permissions are usually needed for its job, but please verify yourself."
    )

    val linkInputLabel = t("লিংক বা মেসেজ পেস্ট করুন", "Paste a link or message")
    val check = t("পরীক্ষা করুন", "Check")
    val clear = t("মুছুন", "Clear")
    fun verdictScore(score: Int) = t("ঝুঁকির পয়েন্ট: $score/100", "Risk points: $score/100")
    val verdictLow = t("পরিচিত ঝুঁকির লক্ষণ কম", "Few known risk signs")
    val verdictSome = t("কিছু সতর্ক লক্ষণ আছে", "Some warning signs")
    val verdictMedium = t("সতর্ক থাকুন", "Be careful")
    val verdictHigh = t("বেশি ঝুঁকি", "High risk")
    val noSignsNotSafe = t(
        "লক্ষণ না পাওয়া মানে নিরাপদ নয়। টাকা বা গোপন কোড দেওয়ার আগে নিজে যাচাই করুন।",
        "No signs found does not mean safe. Verify yourself before sending money or secret codes."
    )
    fun checkedHosts(hosts: String) = t("পরীক্ষা করা ঠিকানা: $hosts", "Checked address: $hosts")

    val noIssues = t("পরীক্ষিত সেটিংসে কোনো সমস্যা পাওয়া যায়নি", "No problems found in checked settings")
    val openSettings = t("সেটিংস খুলুন", "Open settings")
    fun pointsLine(points: Int) = t("$points পয়েন্ট", "$points points")
    val detected = t("নিশ্চিত লক্ষণ", "Detected")
    val suspected = t("সন্দেহ / যাচাই হয়নি", "Suspected / unverified")

    val aboutTitle = t("পরিচিতি ও গোপনীয়তা", "About & privacy")
    val versionLine = t("সংস্করণ 2.0.0", "Version 2.0.0")
    val developerLine = t("ডেভেলপার: DARK IBRAHIM", "Developer: DARK IBRAHIM")
    val telegramLine = "Telegram: @Hunter_1B4H14"
    val copyrightLine = "Copyright (c) 2026 DARK IBRAHIM. All rights reserved."
    val watermarkLine = "© DARK IBRAHIM — All Rights Reserved."
    val licenseLine = t(
        "License: CUSTOM-PROPRIETARY — ব্যক্তিগত ব্যবহার ফ্রি। Commercial use, redistribution ও derivative distribution-এর জন্য DARK IBRAHIM-এর লিখিত অনুমতি লাগবে। Developer attribution সরানো যাবে না।",
        "License: CUSTOM-PROPRIETARY — free personal use. Commercial use, redistribution and derivative distributions require written permission from DARK IBRAHIM. Developer attribution must not be removed."
    )
    val officialWebsiteLine = "Website: darkibrahim193-tech.github.io"
    val officialGithubLine = "GitHub: github.com/darkibrahim193-tech"
    val privacyText = t(
        "ইনস্টল করা অ্যাপের তালিকা, তাদের পারমিশন ও কিছু নিরাপত্তা সেটিংস শুধু এই ফোনেই পরীক্ষা হয়। পেস্ট করা লেখা কোথাও পাঠানো বা সংরক্ষণ করা হয় না। ইন্টারনেট পারমিশন শুধু Live network পরীক্ষার জন্য — আপনি বোতাম চাপলে তবেই ওই domain-টি DNS ও সার্ভারের কাছে যায়, আর কিছু নয়। স্ক্যান ইতিহাসে শুধু সময়, স্কোর ও সংখ্যা থাকে।",
        "The installed-app list, their permissions and a few security settings are checked only on this phone. Pasted text is never sent or stored. The internet permission exists only for the live network check: when you tap it, that domain goes to DNS and its server, nothing else. Scan history keeps only time, score and counts."
    )
    val howScoreText = t(
        "স্কোর ১০০ থেকে শুরু হয়। সেটিংস সমস্যায় সর্বোচ্চ ৬০ ও অ্যাপের ঝুঁকিতে সর্বোচ্চ ৪০ পয়েন্ট কমতে পারে। প্রতিটি পয়েন্টের কারণ অ্যাপ ও সমাধান পেজে দেখানো হয়।",
        "The score starts at 100. Settings issues can deduct up to 60 and app risks up to 40. Every deducted point is explained on the Apps and Solutions pages."
    )
    val scopeText = t(
        "এই অ্যাপ অফলাইনে পরিচিত ঝুঁকির লক্ষণ খোঁজে। এটি অ্যান্টিভাইরাস নয় এবং কোনো অ্যাপ বা লিংককে সম্পূর্ণ নিরাপদ বলে নিশ্চয়তা দেয় না।",
        "This app looks for known risk signs offline. It is not an antivirus and never guarantees that an app or link is completely safe."
    )
    val assistantTitle = t("নিরাপত্তা সহায়ক ব্যাখ্যা", "Security assistant explanation")
    val assistantNote = t(
        "এই ব্যাখ্যা নিয়ম-ভিত্তিকভাবে ফোনেই তৈরি — এটি কোনো LLM বা AI মডেল নয়, আর কোনো তথ্য বাইরে যায় না। উপরের ফলাফলই যাচাই করা তথ্য; ব্যাখ্যাটি শুধু বুঝতে সাহায্য করে।",
        "This explanation is built on the phone from fixed rules — it is not an LLM or AI model, and nothing leaves the phone. The findings above are the verified facts; the explanation only helps you understand them."
    )
    val checking = t("পরীক্ষা চলছে…", "Checking…")
    fun engineUsedLine(usedNative: Boolean) = if (usedNative) {
        t("ইঞ্জিন: Rust native engine", "Engine: Rust native engine")
    } else {
        t("ইঞ্জিন: Kotlin engine (native পাওয়া যায়নি)", "Engine: Kotlin engine (native unavailable)")
    }
    fun engineStatusLine(available: Boolean, version: Int, initMillis: Long, lastMillis: Double) =
        if (available) {
            t(
                "Native Rust engine চালু আছে (সংস্করণ $version, শুরু হতে ${initMillis}ms" +
                    (if (lastMillis >= 0) ", শেষ লিংক পরীক্ষা ${"%.2f".format(lastMillis)}ms" else "") + ")।",
                "Native Rust engine is active (version $version, init ${initMillis}ms" +
                    (if (lastMillis >= 0) ", last link check ${"%.2f".format(lastMillis)}ms" else "") + ")."
            )
        } else {
            t(
                "Native Rust engine এই ফোনে চালু হয়নি; Kotlin engine দিয়ে সব পরীক্ষা চলছে।",
                "The native Rust engine did not start on this phone; all checks run on the Kotlin engine."
            )
        }
    // Phase 05.5: C++ binary inspection
    val binaryEngineLine = t(
        "গঠন পরীক্ষা: C++ native engine (শুধু ফাইলের শুরু/শেষের সীমিত অংশ পড়া হয়)",
        "Structure check: C++ native engine (only bounded head/tail windows are read)"
    )
    val binaryUnavailable = t(
        "C++ গঠন পরীক্ষা এই ফোনে চালু হয়নি; হ্যাশ পরীক্ষা আগের মতোই চলছে।",
        "The C++ structure check did not start on this phone; the hash check still runs."
    )
    fun detectedTypeLine(type: String, confidence: Int) = t(
        "আসল ধরন (signature অনুযায়ী): $type (আস্থা $confidence%)",
        "Detected type (by signature): $type (confidence $confidence%)"
    )
    fun signatureLine(hex: String) = t("Signature: $hex", "Signature: $hex")
    fun elfLine(elf: ElfMetadata) = t(
        "ELF ${elf.bits}-bit, ${if (elf.littleEndian) "little" else "big"}-endian, machine ${elf.machine}, type ${elf.type}, program header ${elf.programHeaders}টি, section header ${elf.sectionHeaders}টি" +
            if (elf.stripped) " (stripped)" else "",
        "ELF ${elf.bits}-bit, ${if (elf.littleEndian) "little" else "big"}-endian, machine ${elf.machine}, type ${elf.type}, ${elf.programHeaders} program headers, ${elf.sectionHeaders} section headers" +
            if (elf.stripped) " (stripped)" else ""
    )
    fun interpreterLine(path: String) = t("Interpreter: $path", "Interpreter: $path")
    fun zipLine(zip: ZipMetadata) = t(
        "ZIP entry: ${zip.entryCount}টি" +
            (if (zip.looksLikeApk) " • APK-এর মতো গঠন" else "") +
            (if (zip.looksLikeJar) " • JAR-এর মতো গঠন" else "") +
            (if (!zip.eocdFound) " • শেষের directory record পাওয়া যায়নি" else ""),
        "ZIP entries: ${zip.entryCount}" +
            (if (zip.looksLikeApk) " • looks like an APK" else "") +
            (if (zip.looksLikeJar) " • looks like a JAR" else "") +
            (if (!zip.eocdFound) " • end-of-directory record not found" else "")
    )
    fun peLine(pe: PeMetadata) = t(
        "PE machine ${pe.machine}, section ${pe.sectionCount}টি" +
            if (pe.isDll) " (DLL)" else "",
        "PE machine ${pe.machine}, ${pe.sectionCount} sections" +
            if (pe.isDll) " (DLL)" else ""
    )
    fun binaryEngineStatusLine(
        available: Boolean, version: Int, initMillis: Long, lastMillis: Double
    ) = if (available) {
        t(
            "C++ binary engine চালু আছে (সংস্করণ $version, শুরু হতে ${initMillis}ms" +
                (if (lastMillis >= 0) ", শেষ গঠন পরীক্ষা ${"%.2f".format(lastMillis)}ms" else "") + ")।",
            "C++ binary engine is active (version $version, init ${initMillis}ms" +
                (if (lastMillis >= 0) ", last structure check ${"%.2f".format(lastMillis)}ms" else "") + ")."
        )
    } else {
        t(
            "C++ binary engine এই ফোনে চালু হয়নি; ফাইলের গঠন পরীক্ষা বাদ যাবে, হ্যাশ পরীক্ষা চলবে।",
            "The C++ binary engine did not start on this phone; structure checks are skipped, hash checks still run."
        )
    }
    fun goEngineStatusLine(
        available: Boolean, version: Int, initMillis: Long, lastMillis: Double
    ) = if (available) {
        t(
            "Go network engine চালু আছে (সংস্করণ $version, শুরু হতে ${initMillis}ms" +
                (if (lastMillis >= 0) ", শেষ network পরীক্ষা ${"%.2f".format(lastMillis)}ms" else "") + ")।",
            "Go network engine is active (version $version, init ${initMillis}ms" +
                (if (lastMillis >= 0) ", last network check ${"%.2f".format(lastMillis)}ms" else "") + ")."
        )
    } else {
        t(
            "Go network engine এই ফোনে চালু হয়নি; network পরীক্ষার অংশটি বাদ যাবে, বাকি সব চলবে।",
            "The Go network engine did not start on this phone; the network section is skipped, everything else works."
        )
    }
    val educationTitle = t("নিরাপত্তা শিক্ষা", "Security education")


    // Phase 5: dashboard / scan / reports / settings
    val reportTitle = t("নিরাপত্তা রিপোর্ট", "Security report")
    val findingsTitle = t("ফলাফলসমূহ", "Findings")
    val lastScanLine = { millis: Long ->
        val fmt = java.text.DateFormat.getDateTimeInstance(
            java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT
        )
        t("শেষ স্ক্যান: ${fmt.format(java.util.Date(millis))}",
          "Last scan: ${fmt.format(java.util.Date(millis))}")
    }
    fun appsProgressLine(done: Int, total: Int) =
        t("${total}টি অ্যাপের মধ্যে ${done}টি পরীক্ষা হয়েছে", "Checked $done of $total apps")
    val copyText = t("লেখা কপি করুন", "Copy text")
    val textCopied = t("কপি হয়েছে", "Copied")
    val urlInputError = t("আগে লিংক বা মেসেজ লিখুন", "Enter a link or message first")
    val safeBrowsingTitle = t("নিরাপদ ব্রাউজিং পরামর্শ", "Safe browsing advice")
    val detailedReportNote = t(
        "বিস্তারিত রিপোর্ট সর্বশেষ স্ক্যান থেকেই তৈরি। পুরোনো স্ক্যানের শুধু সারাংশ সংরক্ষিত থাকে।",
        "The detailed report comes from the latest scan. Older scans keep only their summary."
    )
    val pdfNote = t(
        "PDF-তে সর্বশেষ স্ক্যানের আসল ফলাফলই যাবে। বাংলা PDF-এর লেখা ফোনের ফন্টের উপর নির্ভর করে।",
        "The PDF contains the latest scan's real findings. Bengali PDF text depends on the phone's fonts."
    )
    fun themeModeText(mode: ThemeMode): String = when (mode) {
        ThemeMode.SYSTEM -> t("সিস্টেম", "System")
        ThemeMode.DARK -> t("ডার্ক", "Dark")
        ThemeMode.LIGHT -> t("লাইট", "Light")
    }

    val languageToggle = if (bn) "EN" else "বাংলা"
    val themeDark = t("ডার্ক", "Dark")
    val themeLight = t("লাইট", "Light")

    fun riskLevel(level: RiskLevel): String = when (level) {
        RiskLevel.HIGH -> t("বেশি ঝুঁকি", "High risk")
        RiskLevel.MEDIUM -> t("মাঝারি ঝুঁকি", "Medium risk")
        RiskLevel.LOW -> t("কম ঝুঁকি", "Low risk")
    }

    fun permissionName(key: String): String = when (key) {
        "camera" -> t("ক্যামেরা", "Camera")
        "microphone" -> t("মাইক", "Microphone")
        "read_sms" -> t("SMS পড়া", "Read SMS")
        "receive_sms" -> t("SMS গ্রহণ", "Receive SMS")
        "send_sms" -> t("SMS পাঠানো", "Send SMS")
        "receive_mms" -> t("MMS গ্রহণ", "Receive MMS")
        "fine_location" -> t("সঠিক লোকেশন", "Precise location")
        "background_location" -> t("পেছনে লোকেশন", "Background location")
        "coarse_location" -> t("আনুমানিক লোকেশন", "Approximate location")
        "contacts" -> t("কন্টাক্ট পড়া", "Read contacts")
        "write_contacts" -> t("কন্টাক্ট বদলানো", "Modify contacts")
        "call_log" -> t("কল লগ পড়া", "Read call log")
        "write_call_log" -> t("কল লগ বদলানো", "Modify call log")
        "call_phone" -> t("সরাসরি কল", "Direct calls")
        "phone_state" -> t("ফোনের অবস্থা", "Phone state")
        "phone_numbers" -> t("ফোন নম্বর", "Phone numbers")
        "outgoing_calls" -> t("বহির্গামী কল দেখা", "Outgoing calls")
        "body_sensors" -> t("শরীরের সেন্সর", "Body sensors")
        "activity" -> t("শারীরিক কার্যকলাপ", "Physical activity")
        "media_images" -> t("ছবি পড়া", "Read photos")
        "media_video" -> t("ভিডিও পড়া", "Read videos")
        "media_audio" -> t("অডিও পড়া", "Read audio")
        "storage_read" -> t("স্টোরেজ পড়া", "Read storage")
        "storage_write" -> t("স্টোরেজে লেখা", "Write storage")
        "accounts" -> t("অ্যাকাউন্ট তালিকা", "Account list")
        "bluetooth_scan" -> t("ব্লুটুথ স্ক্যান", "Bluetooth scan")
        "bluetooth_connect" -> t("ব্লুটুথ সংযোগ", "Bluetooth connect")
        "nearby_wifi" -> t("কাছের Wi-Fi", "Nearby Wi-Fi")
        "notifications" -> t("নোটিফিকেশন পাঠানো", "Post notifications")
        else -> key
    }

    fun specialName(key: String): String = when (key) {
        "accessibility" -> t("Accessibility সেবা", "Accessibility service")
        "device_admin" -> t("Device Admin", "Device admin")
        "notification_listener" -> t("নোটিফিকেশন পড়া", "Notification listener")
        "overlay" -> t("অন্য অ্যাপের উপরে দেখানো", "Display over other apps")
        "install_unknown" -> t("অজানা অ্যাপ ইনস্টল", "Install unknown apps")
        "usage_stats" -> t("ব্যবহারের তথ্য দেখা", "Usage access")
        else -> key
    }

    fun reasonText(reason: Reason): String {
        val code = reason.code
        return when {
            code.startsWith("perm_") -> t(
                "পারমিশন নিয়েছে: ${permissionName(code.removePrefix("perm_"))}",
                "Granted permission: ${permissionName(code.removePrefix("perm_"))}"
            )
            code.startsWith("special_") -> t(
                "বিশেষ অ্যাক্সেস চালু: ${specialName(code.removePrefix("special_"))}",
                "Special access enabled: ${specialName(code.removePrefix("special_"))}"
            )
            code == "combo_sms_contacts" -> t("SMS ও কন্টাক্ট একসাথে থাকায় ঝুঁকি বেশি", "SMS plus contacts together raise the risk")
            code == "combo_sms_send_receive" -> t("SMS পাঠানো ও গ্রহণ দুটোই আছে", "Can both send and receive SMS")
            code == "combo_camera_mic" -> t("ক্যামেরা ও মাইক দুটোই আছে", "Has both camera and microphone")
            code == "combo_contacts_calllog" -> t("কন্টাক্ট ও কল লগ দুটোই আছে", "Has both contacts and call log")
            code == "combo_mic_location" -> t("মাইক ও লোকেশন একসাথে আছে", "Microphone plus location together")
            code == "combo_camera_location" -> t("ক্যামেরা ও লোকেশন একসাথে আছে", "Camera plus location together")
            code == "sideloaded" -> t("Play Store-এর বাইরে থেকে ইনস্টল হতে পারে", "May have been installed outside the Play Store")
            code == "other_installer" -> t("অপরিচিত ইনস্টলার থেকে এসেছে: ${reason.detail}", "Came from an unfamiliar installer: ${reason.detail}")
            code == "debuggable" -> t("ডিবাগ করা যায় এমন বিল্ড (debuggable)", "Debuggable build")
            code == "old_target" -> t("পুরোনো Android সংস্করণের জন্য বানানো (API ${reason.detail})", "Built for an old Android version (API ${reason.detail})")
            code == "very_old_target" -> t("অনেক পুরোনো Android সংস্করণের জন্য বানানো (API ${reason.detail})", "Built for a very old Android version (API ${reason.detail})")
            code == "debug_signing" -> t("ডিবাগ সার্টিফিকেট দিয়ে সই করা — বিতরণের অ্যাপে এটি সতর্ক লক্ষণ", "Signed with a debug certificate — a warning sign for a distributed app")
            code == "multiple_signers" -> t("একাধিক স্বাক্ষরকারী আছে (${reason.detail}টি)", "Multiple signers (${reason.detail})")
            code == "expired_signing_cert" -> t("স্বাক্ষর সার্টিফিকেটের মেয়াদ শেষ", "Signing certificate has expired")
            code == "known_app" -> knownAppNote
            else -> code
        }
    }

    fun issueTitle(issue: Issue): String = when (issue.code) {
        "no_screen_lock" -> t("স্ক্রিন লক নেই", "No screen lock")
        "long_lock_timeout" -> t("স্ক্রিন লক হতে দেরি হয়", "Screen locks too slowly")
        "dev_options" -> t("ডেভেলপার অপশন চালু", "Developer options on")
        "usb_debug" -> t("USB ডিবাগিং চালু", "USB debugging on")
        "verifier_off" -> t("অ্যাপ যাচাই বন্ধ", "App verification off")
        "unknown_sources" -> t("অজানা উৎস থেকে ইনস্টল চালু", "Install from unknown sources on")
        "old_patch" -> t("নিরাপত্তা আপডেট পুরোনো", "Security update is old")
        "patch_unknown" -> t("নিরাপত্তা আপডেটের তারিখ জানা যায়নি", "Security patch date unknown")
        "old_android" -> t("Android সংস্করণ পুরোনো", "Android version is old")
        "accessibility_on" -> t("Accessibility সেবা চালু আছে", "Accessibility service is on")
        "device_admin_on" -> t("Device Admin চালু আছে", "Device admin is on")
        "notif_listener_on" -> t("নোটিফিকেশন পড়ার অ্যাক্সেস চালু", "Notification access is on")
        else -> issue.code
    }

    fun issueAdvice(issue: Issue): String = when (issue.code) {
        "no_screen_lock" -> t("PIN, প্যাটার্ন বা পাসওয়ার্ড চালু করুন।", "Turn on a PIN, pattern or password.")
        "long_lock_timeout" -> t("স্ক্রিন বন্ধের ${issue.detail} মিনিট পর লক হয়। সময় কমিয়ে নিন।", "The screen locks ${issue.detail} minutes after it turns off. Shorten this.")
        "dev_options" -> t("দরকার না থাকলে বন্ধ করুন। ডেভেলপার হলে এটি স্বাভাবিক হতে পারে।", "Turn it off if you do not need it. This can be normal for developers.")
        "usb_debug" -> t("ডেভেলপার অপশন থেকে বন্ধ করুন, বিশেষ করে অন্যের কম্পিউটারে ফোন লাগানোর আগে।", "Turn it off in developer options, especially before connecting to someone else's computer.")
        "verifier_off" -> t("Play Protect / অ্যাপ যাচাই চালু করুন।", "Turn Play Protect / app verification back on.")
        "unknown_sources" -> t("দরকার না থাকলে বন্ধ করুন।", "Turn it off if you do not need it.")
        "old_patch" -> t("শেষ নিরাপত্তা আপডেট: ${issue.detail}। সেটিংস থেকে সিস্টেম আপডেট দেখুন।", "Last security patch: ${issue.detail}. Check for a system update in Settings.")
        "patch_unknown" -> t("সেটিংস থেকে সিস্টেম আপডেট দেখুন।", "Check for a system update in Settings.")
        "old_android" -> t("Android ${issue.detail} চলছে। আপডেট পাওয়া গেলে ইনস্টল করুন।", "Android ${issue.detail} is running. Install an update if one is available.")
        "accessibility_on" -> t("${issue.detail}টি অ্যাপের Accessibility চালু। যেটি চেনেন না, বন্ধ করুন।", "${issue.detail} app(s) have accessibility on. Turn off any you do not recognise.")
        "device_admin_on" -> t("${issue.detail}টি অ্যাপ Device Admin। যেটি চেনেন না, সরিয়ে দিন।", "${issue.detail} app(s) are device admins. Remove any you do not recognise.")
        "notif_listener_on" -> t("${issue.detail}টি অ্যাপ নোটিফিকেশন পড়তে পারে। যেটি চেনেন না, বন্ধ করুন।", "${issue.detail} app(s) can read notifications. Turn off any you do not recognise.")
        else -> ""
    }

    // Phase 6: privacy & data controls
    val privacyDataTitle = t("আমার ডেটা ও গোপনীয়তা", "My data & privacy")
    val privacyDataBody = t(
        "স্ক্যান ইতিহাস, আপনার তালিকা আর আমদানি করা threat data ফোনেই এনক্রিপ্ট করে রাখা হয় (Android Keystore)। কোনো তথ্য বাইরে পাঠানো হয় না।",
        "Scan history, your lists and imported threat data are stored encrypted on this phone (Android Keystore). Nothing is sent anywhere."
    )
    fun storedDataLine(history: Int, allow: Int, block: Int, threatVersion: Long) = t(
        "সংরক্ষিত: ইতিহাস ${history}টি • allowlist ${allow}টি • ব্লকলিস্ট ${block}টি • threat data সংস্করণ $threatVersion",
        "Stored: $history history entries • $allow allowlist • $block blocklist • threat data version $threatVersion"
    )
    val deleteHistory = t("স্ক্যান ইতিহাস মুছুন", "Delete scan history")
    val deleteLists = t("আমার তালিকা মুছুন", "Delete my lists")
    val deleteThreat = t("আমদানি করা threat data মুছুন", "Delete imported threat data")
    val deleteAllData = t("সব ডেটা মুছুন", "Delete all data")
    val deleteConfirmTitle = t("নিশ্চিত করুন", "Are you sure?")
    fun deleteConfirmBody(what: String) = t(
        "$what স্থায়ীভাবে মুছে যাবে। এটি ফেরানো যাবে না।",
        "$what will be permanently deleted. This cannot be undone."
    )
    val deleteConfirm = t("মুছে ফেলুন", "Delete")
    val deleteCancel = t("বাতিল", "Cancel")
    val dataDeleted = t("ডেটা মুছে ফেলা হয়েছে।", "Data deleted.")
    val dataResetNotice = t(
        "আগের সংরক্ষিত ডেটা আর পড়া যায়নি (এনক্রিপশন চাবি বদলে গেছে বা ডেটা নষ্ট হয়েছে), তাই সেটি মুছে নতুন করে শুরু করা হয়েছে।",
        "Previously stored data could no longer be read (encryption key changed or data corrupted), so it was discarded and storage started fresh."
    )
    val secureScreenTitle = t("স্ক্রিনশট আটকান", "Block screenshots")
    val secureScreenBody = t(
        "চালু থাকলে এই অ্যাপের স্ক্রিনশট ও স্ক্রিন রেকর্ডিং হবে না, সাম্প্রতিক অ্যাপের তালিকাতেও ছবি দেখাবে না। বন্ধ থাকলে আপনি নিজে স্ক্রিনশট পাঠাতে পারবেন।",
        "When on, screenshots and screen recording of this app are blocked and the recent-apps preview is hidden. When off, you can take screenshots yourself."
    )
    val pdfPrivacyNote = t(
        "PDF-এ থাকবে: স্কোর, স্ক্যানের সময়, প্রতিটি সতর্কতার বিবরণ ও সংশ্লিষ্ট অ্যাপের প্যাকেজ নাম। থাকবে না: আপনার পেস্ট করা লিংক/মেসেজ, ফাইলের হ্যাশ, স্ক্যান ইতিহাস। শেয়ার করলে ফাইলটি যাকে পাঠাবেন তার কাছেই যাবে।",
        "The PDF contains: score, scan time, each finding and the related app package names. It does not contain: links/messages you pasted, file hashes, or scan history. Sharing sends the file only to who you choose."
    )
}
