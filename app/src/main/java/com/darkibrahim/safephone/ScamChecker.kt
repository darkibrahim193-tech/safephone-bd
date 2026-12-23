/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import java.net.IDN
import java.net.URI

/**
 * Offline scam link / message checker. No network request is ever made, so a
 * short link's real destination cannot be resolved here; shorteners are
 * reported as an unverified suspicion, never as a confirmed scam.
 * Each finding carries transparent points and a certainty label.
 */

data class Finding(
    val code: String,
    val points: Int,
    val certainty: Certainty,
    val detail: String = ""
)

enum class Classification {
    /** Exact local blocklist match or verifiable brand impersonation. */
    CONFIRMED_RISK_SIGNS,
    /** Strong combined warning signs, but no confirmed evidence. */
    PROBABLY_DANGEROUS,
    /** Warning signs that need human judgement. */
    SUSPICIOUS,
    FEW_SIGNS
}

data class Verdict(
    /** Bengali level text, compatible with the original v1.0.0 API. */
    val level: String,
    /** Bengali reason lines, compatible with the original v1.0.0 API. */
    val reasons: List<String>,
    val score: Int = 0,
    val levelCode: RiskLevel = RiskLevel.LOW,
    val findings: List<Finding> = emptyList(),
    val hosts: List<String> = emptyList(),
    val canonicalUrls: List<String> = emptyList(),
    val classification: Classification = Classification.FEW_SIGNS
)

object ScamChecker {

    private data class Brand(
        val token: String,
        val official: Set<String>,
        val distinctive: Boolean = true
    )

    private val brands = listOf(
        Brand("bkash", setOf("bkash.com")),
        Brand("bikash", setOf("bkash.com")),
        Brand("nagad", setOf("nagad.com.bd")),
        Brand("upay", setOf("upaybd.com")),
        Brand("rocket", setOf("dutchbanglabank.com"), distinctive = false),
        Brand("dutchbangla", setOf("dutchbanglabank.com")),
        Brand("dbbl", setOf("dutchbanglabank.com"), distinctive = false),
        Brand("islamibank", setOf("islamibankbd.com")),
        Brand("bracbank", setOf("bracbank.com")),
        Brand("citybank", setOf("citybankplc.com", "thecitybank.com")),
        Brand("ebl", setOf("ebl.com.bd"), distinctive = false),
        Brand("easternbank", setOf("ebl.com.bd")),
        Brand("pubalibank", setOf("pubalibankbd.com")),
        Brand("sonalibank", setOf("sonalibank.com.bd")),
        Brand("agranibank", setOf("agranibank.org")),
        Brand("janatabank", setOf("jb.com.bd")),
        Brand("rupalibank", setOf("rupalibank.com.bd")),
        Brand("primebank", setOf("primebank.com.bd")),
        Brand("trustbank", setOf("trustbank.com.bd")),
        Brand("bankasia", setOf("bankasia-bd.com")),
        Brand("facebook", setOf("facebook.com", "fb.com", "messenger.com")),
        Brand("whatsapp", setOf("whatsapp.com", "wa.me")),
        Brand("daraz", setOf("daraz.com.bd")),
        Brand("bikroy", setOf("bikroy.com")),
        Brand("pathao", setOf("pathao.com")),
        Brand("chaldal", setOf("chaldal.com")),
        Brand("foodpanda", setOf("foodpanda.com.bd")),
        Brand("google", setOf("google.com", "google.com.bd", "gmail.com", "youtube.com")),
        Brand("telegram", setOf("telegram.org", "t.me")),
        Brand("imo", setOf("imo.im"), distinctive = false)
    )

    /**
     * Local allowlist: official domains of the brands above plus Bangladesh
     * government domains. Maintained in code by the developer; there is no
     * external threat-intelligence feed in this app, and allowlisting only
     * suppresses weak domain-shape warnings, never keyword warnings.
     */
    val allowlist: Set<String> =
        brands.flatMap { it.official }.toSet() + setOf("gov.bd", "bangladesh.gov.bd")

    /**
     * Local blocklist architecture: exact registrable-domain matches are the
     * only list-based "confirmed" signal. The shipped seed contains only
     * reserved example domains used by the unit tests, because this build has
     * no verified external feed to populate it honestly. Entries must be
     * added by the developer from a verified source before release use.
     */
    val blocklist: Set<String> = setOf(
        "phishing.example", "scam.example", "malware.example"
    )

    private val dangerousSchemes = setOf(
        "javascript", "data", "file", "vbscript", "intent", "content", "blob", "about", "view-source"
    )

    private val shorteners = setOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "t.co", "is.gd", "v.gd", "rb.gy",
        "s.id", "rebrand.ly", "bl.ink", "shorturl.at", "tiny.cc", "ow.ly",
        "buff.ly", "goo.gl", "qr.ae", "cutt.us", "x.co", "dub.sh", "short.io",
        "trib.al", "lnkd.in", "fb.watch", "youtu.be"
    )

    private val riskyTlds = setOf(
        "xyz", "top", "click", "live", "site", "online", "vip", "buzz", "icu",
        "work", "fun", "rest", "cam", "monster", "quest", "best", "loan", "men",
        "review", "trade", "party", "science", "stream", "download", "win",
        "bid", "date", "faith", "accountant", "cricket", "space", "website",
        "host", "press", "pw", "tk", "ml", "ga", "cf", "gq", "info", "shop",
        "club", "link", "today", "world", "life", "pro", "uno", "sbs", "cfd"
    )

    private val twoLevelSuffixes = setOf(
        "com.bd", "org.bd", "net.bd", "gov.bd", "ac.bd", "edu.bd", "mil.bd",
        "co.uk", "org.uk", "com.au", "co.in", "com.pk", "com.np"
    )

    private val linkRegex = Regex(
        """(?i)(https?://[^\s<>"']+|www\.[^\s<>"']+|\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\.(?:com|net|org|xyz|top|info|click|live|bd|ly|me|site|online|shop|vip|buzz|icu|work|app|io|co|gov|edu|pro|club|link|today|world|life|fun|rest|best|win|pw|tk|ml|ga|cf|gq|sbs|cfd)(?:/[^\s<>"']*)?)"""
    )

    fun check(text: String, lists: DomainLists = DomainLists()): Verdict {
        val findings = mutableListOf<Finding>()
        val hosts = mutableListOf<String>()
        fun add(code: String, points: Int, certainty: Certainty, detail: String = "") {
            if (findings.none { it.code == code && it.detail == detail }) {
                findings += Finding(code, points, certainty, detail)
            }
        }
        checkKeywords(text.lowercase(), ::add)
        checkDangerousSchemes(text, ::add)
        val canonicalUrls = mutableListOf<String>()
        for (match in linkRegex.findAll(text)) {
            val raw = trimLink(match.value)
            if (raw.isNotBlank()) {
                checkLink(raw, lists, hosts, ::add)
                canonicalize(raw)?.let {
                    if (it !in canonicalUrls) canonicalUrls += it
                }
            }
        }
        val score = findings.sumOf { it.points }.coerceIn(0, 100)
        val levelCode = when {
            score >= 40 -> RiskLevel.HIGH
            score >= 20 -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }
        val levelBn = when (levelCode) {
            RiskLevel.HIGH -> "বেশি ঝুঁকি"
            RiskLevel.MEDIUM -> "সতর্ক থাকুন"
            RiskLevel.LOW -> if (score == 0) "পরিচিত ঝুঁকির লক্ষণ কম" else "কিছু সতর্ক লক্ষণ আছে"
        }
        val sorted = findings.sortedByDescending { it.points }
        val classification = when {
            sorted.any {
                it.code == "blocklist_match" || it.code == "threat_blocklist_match" ||
                    it.code == "user_blocklist_match" || it.code == "dangerous_scheme" ||
                    it.code == "fake_brand_domain" || it.code == "brand_in_subdomain"
            } -> Classification.CONFIRMED_RISK_SIGNS
            score >= 40 -> Classification.PROBABLY_DANGEROUS
            score >= 20 -> Classification.SUSPICIOUS
            else -> Classification.FEW_SIGNS
        }
        return Verdict(
            levelBn, sorted.map { message(it, bengali = true) }, score, levelCode,
            sorted, hosts.distinct(), canonicalUrls, classification
        )
    }

    private fun checkDangerousSchemes(text: String, add: (String, Int, Certainty, String) -> Unit) {
        val schemeRegex = Regex("""(?i)\b([a-z][a-z0-9+.-]*):""")
        for (m in schemeRegex.findAll(text)) {
            val scheme = m.groupValues[1].lowercase()
            when {
                scheme in dangerousSchemes ->
                    add("dangerous_scheme", 50, Certainty.DETECTED, scheme)
                scheme == "ftp" ->
                    add("unusual_scheme", 15, Certainty.SUSPECTED, scheme)
            }
        }
    }

    private fun checkKeywords(low: String, add: (String, Int, Certainty, String) -> Unit) {
        fun present(words: List<String>): Boolean = words.any { w ->
            if (w.any { it.code > 127 } || ' ' in w) w in low
            else Regex("(?<![a-z])${Regex.escape(w)}(?![a-z])").containsMatchIn(low)
        }
        if (present(listOf("otp", "pin", "password", "cvv", "ওটিপি", "পিন", "পাসওয়ার্ড", "গোপন কোড")))
            add("keyword_secret", 20, Certainty.DETECTED, "")
        if (present(listOf("lottery", "winner", "prize", "jackpot", "লটারি", "পুরস্কার", "জিতেছেন", "উপহার পেয়েছেন")))
            add("keyword_prize", 20, Certainty.SUSPECTED, "")
        if (present(listOf("urgent", "blocked", "suspended", "verify now", "account locked", "জরুরি", "বন্ধ হয়ে", "এখনই", "অ্যাকাউন্ট বন্ধ")))
            add("keyword_urgent", 10, Certainty.SUSPECTED, "")
        if (present(listOf("double money", "investment profit", "guaranteed income", "টাকা দ্বিগুণ", "লাভের গ্যারান্টি", "বিনিয়োগে লাভ")))
            add("keyword_money", 15, Certainty.SUSPECTED, "")
        if (present(listOf("work from home", "part time job", "daily income", "ঘরে বসে আয়", "পার্ট টাইম কাজ")))
            add("keyword_job", 10, Certainty.SUSPECTED, "")
    }

    private fun checkLink(raw: String, lists: DomainLists, hosts: MutableList<String>, add: (String, Int, Certainty, String) -> Unit) {
        val withScheme = if (raw.contains("://")) raw else "https://$raw"
        val scheme = withScheme.substringBefore("://").lowercase()
        val afterScheme = withScheme.substringAfter("://")
        val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        val path = afterScheme.substringAfter('/', "").substringBefore('?').substringBefore('#')
        val query = afterScheme.substringAfter('?', "").substringBefore('#')
        val userInfo = authority.substringBeforeLast('@', "")
        val hostPort = authority.substringAfterLast('@')
        val isIpv6 = hostPort.startsWith("[")
        val hostRaw = if (isIpv6) hostPort.substringBefore(']').removePrefix("[") else hostPort.substringBefore(':')
        val port = if (isIpv6) hostPort.substringAfter("]:", "").toIntOrNull()
                   else hostPort.substringAfter(':', "").toIntOrNull()

        var host = hostRaw.trim().lowercase().removeSuffix(".")
        val hadNonAscii = host.any { it.code > 127 }
        if (hadNonAscii) host = runCatching { IDN.toASCII(host) }.getOrDefault(host)
        host = host.removePrefix("www.")
        if (host.isBlank()) return
        hosts += host
        runCatching { URI(withScheme) }

        if (scheme == "http") add("http_not_encrypted", 10, Certainty.SUSPECTED, host)
        if (userInfo.isNotEmpty()) add("credentials_in_url", 30, Certainty.DETECTED, host)
        if ('%' in hostRaw) add("encoded_host", 20, Certainty.SUSPECTED, host)
        if (hadNonAscii) add("non_ascii_host", 25, Certainty.SUSPECTED, host)

        val labels = host.split('.').filter { it.isNotEmpty() }
        if (labels.any { it.startsWith("xn--") }) add("punycode_host", 25, Certainty.SUSPECTED, host)
        val isIp = isIpv6 || host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))
        if (isIp) add("ip_host", 25, Certainty.SUSPECTED, host)

        val registrable = registrableDomain(labels)
        // List policy: user block > user allow > imported/built-in block
        // > built-in allow (see ThreatIntel docs).
        val userBlocked = !isIp && registrable in lists.userBlock
        val userAllowed = !isIp && !userBlocked && registrable in lists.userAllow
        val threatBlocked = !isIp && !userBlocked && !userAllowed &&
            registrable in lists.threatBlock
        when {
            userBlocked -> add("user_blocklist_match", 60, Certainty.DETECTED, registrable)
            userAllowed -> add("user_allowlisted", 0, Certainty.DETECTED, registrable)
            threatBlocked -> add("threat_blocklist_match", 60, Certainty.DETECTED, registrable)
            !isIp && registrable in blocklist ->
                add("blocklist_match", 60, Certainty.DETECTED, registrable)
        }
        val allowlisted = userAllowed || (!isIp &&
            (registrable in allowlist || labels.takeLast(2).joinToString(".") == "gov.bd"))
        if (!userBlocked && !userAllowed && !threatBlocked && allowlisted) {
            add("allowlisted_official", 0, Certainty.DETECTED, registrable)
        }
        if (!isIp && registrable in shorteners) add("shortener", 20, Certainty.SUSPECTED, registrable)
        val tld = labels.lastOrNull().orEmpty()
        if (!allowlisted && !isIp && tld in riskyTlds) add("risky_tld", 10, Certainty.SUSPECTED, host)

        val subLabels = labels.dropLast(registrable.split('.').size)
        if (!allowlisted && subLabels.size >= 3) add("many_subdomains", 10, Certainty.SUSPECTED, host)
        if (!allowlisted && host.length > 40) add("long_host", 5, Certainty.SUSPECTED, host)
        if (!allowlisted && labels.any { it.count { c -> c == '-' } >= 3 || (it.length >= 8 && it.count { c -> c.isDigit() } >= 4) })
            add("messy_label", 10, Certainty.SUSPECTED, host)
        if (port != null && port != 80 && port != 443) add("unusual_port", 15, Certainty.SUSPECTED, "$host:$port")
        val lowerPath = path.lowercase()
        if (listOf(".apk", ".exe", ".scr", ".bat", ".jar", ".msi").any { lowerPath.endsWith(it) })
            add("executable_download", 20, Certainty.SUSPECTED, host)
        if (raw.length > 140) add("very_long_url", 5, Certainty.SUSPECTED, host)

        if (!isIpv6) {
            decodeNumericIp(host)?.let { decoded ->
                add("encoded_ip_host", 30, Certainty.DETECTED, "$host|$decoded")
            }
        }
        redirectTargetHost(host, query)?.let { target ->
            add("redirect_param", 20, Certainty.SUSPECTED, "$host|$target")
        }
        if (hasDoubleEncoding(raw)) {
            add("double_encoding", 15, Certainty.SUSPECTED, host)
        }

        if (!isIp) checkBrands(host, labels, subLabels, registrable, add)
    }

    private val redirectKeys = setOf(
        "redirect", "redirect_uri", "redirect_url", "url", "next", "return",
        "returnurl", "return_url", "continue", "dest", "destination", "target",
        "goto", "link", "out", "ref_url", "callback"
    )

    internal fun percentDecode(input: String): String {
        val bytes = mutableListOf<Byte>()
        var i = 0
        while (i < input.length) {
            val c = input[i]
            if (c == '%' && i + 2 < input.length &&
                input[i + 1].isDigitOrHex() && input[i + 2].isDigitOrHex()
            ) {
                bytes += (input.substring(i + 1, i + 3).toInt(16)).toByte()
                i += 3
            } else {
                c.toString().toByteArray(Charsets.UTF_8).forEach { bytes += it }
                i++
            }
        }
        return String(bytes.toByteArray(), Charsets.UTF_8)
    }

    private fun Char.isDigitOrHex(): Boolean =
        this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

    private fun redirectTargetHost(host: String, query: String): String? {
        for (pair in query.split('&')) {
            val key = pair.substringBefore('=', "").lowercase()
            if (key !in redirectKeys || '=' !in pair) continue
            val decoded = percentDecode(percentDecode(pair.substringAfter('=')))
            val lower = decoded.lowercase()
            if (lower.startsWith("http://") || lower.startsWith("https://") ||
                lower.startsWith("//")
            ) {
                val candidate = if (lower.startsWith("//")) "https:$decoded" else decoded
                val targetAuthority = candidate.substringAfter("://")
                    .substringBefore('/').substringBefore('?').substringBefore('#')
                var targetHost = targetAuthority.substringAfterLast('@')
                    .substringBefore(':').lowercase().removeSuffix(".")
                    .removePrefix("www.")
                if (targetHost.any { it.code > 127 }) {
                    targetHost = runCatching { IDN.toASCII(targetHost) }
                        .getOrDefault(targetHost)
                }
                if (targetHost.isNotBlank() && targetHost != host) return targetHost
            }
        }
        return null
    }

    internal fun hasDoubleEncoding(raw: String): Boolean {
        var i = 0
        while (i + 4 < raw.length) {
            if (raw[i] == '%' && raw.substring(i + 1, i + 3) == "25" &&
                raw[i + 3].isDigitOrHex() && raw[i + 4].isDigitOrHex()
            ) {
                val inner = raw.substring(i + 3, i + 5).toInt(16).toChar()
                if (inner in "/@:.*?#\\") return true
            }
            i++
        }
        return false
    }

    /** Disguised numeric IP forms browsers accept (decimal/octal/hex). */
    internal fun decodeNumericIp(host: String): String? {
        fun parsePart(part: String): Long? {
            if (part.isEmpty() || part.length > 12) return null
            return when {
                part.startsWith("0x") || part.startsWith("0X") -> {
                    val hex = part.substring(2)
                    if (hex.isEmpty() || !hex.all { it.isDigitOrHex() }) null
                    else hex.toLongOrNull(16)
                }
                part.length > 1 && part.startsWith("0") -> {
                    if (!part.all { it in '0'..'7' }) null
                    else part.toLongOrNull(8)
                }
                else -> if (part.all { it.isDigit() }) part.toLongOrNull() else null
            }
        }
        val parts = host.split('.')
        if (parts.size > 4) return null
        val values = parts.map { parsePart(it) ?: return null }
        val plainQuad = parts.size == 4 &&
            parts.all { it.length == 1 || !it.startsWith("0") } &&
            values.all { it <= 255 }
        if (plainQuad) return null
        var addr = 0L
        for ((i, value) in values.withIndex()) {
            if (i == values.lastIndex) {
                val remaining = 4 - i
                if (value >= (1L shl (8 * remaining))) return null
                addr = addr or value
            } else {
                if (value > 255) return null
                addr = addr or (value shl (24 - 8 * i))
            }
        }
        return "${(addr shr 24) and 0xFF}.${(addr shr 16) and 0xFF}." +
            "${(addr shr 8) and 0xFF}.${addr and 0xFF}"
    }

    /**
     * Canonical form of one link: lowercase scheme/host, default port
     * removed, dot-segments resolved, fragment kept separate, and
     * credentials never included. Mirrors the Rust engine.
     */
    internal fun canonicalize(raw: String): String? {
        val withScheme = if (raw.contains("://")) raw else "https://$raw"
        val scheme = withScheme.substringBefore("://").lowercase()
        val afterScheme = withScheme.substringAfter("://")
        val authority = afterScheme.substringBefore('/').substringBefore('?')
            .substringBefore('#')
        val rest = afterScheme.substring(authority.length)
        val fragment = rest.substringAfter('#', "")
        val beforeFragment = rest.substringBefore('#')
        val query = beforeFragment.substringAfter('?', "")
        val pathPart = beforeFragment.substringBefore('?')
        val hostPort = authority.substringAfterLast('@')
        val isIpv6 = hostPort.startsWith("[")
        val hostRaw = if (isIpv6) hostPort.substringBefore(']').removePrefix("[")
            else hostPort.substringBefore(':')
        val port = if (isIpv6) hostPort.substringAfter("]:", "").toIntOrNull()
            else hostPort.substringAfter(':', "").toIntOrNull()
        var host = hostRaw.trim().lowercase().removeSuffix(".")
        if (host.any { it.code > 127 }) {
            host = runCatching { IDN.toASCII(host) }.getOrDefault(host)
        }
        host = host.removePrefix("www.")
        if (host.isBlank()) return null
        val defaultPort = when (scheme) {
            "http", "ws" -> 80
            "https", "wss" -> 443
            "ftp" -> 21
            else -> null
        }
        val out = StringBuilder()
        out.append(scheme).append("://")
        if (isIpv6) out.append('[').append(host).append(']') else out.append(host)
        if (port != null && port != defaultPort) out.append(':').append(port)
        out.append(resolveDotSegments(normalizePercent(pathPart.removePrefix("/"))))
        if (query.isNotEmpty()) out.append('?').append(normalizePercent(query))
        if (fragment.isNotEmpty()) out.append('#').append(fragment)
        return out.toString()
    }

    private fun normalizePercent(input: String): String {
        val out = StringBuilder()
        var i = 0
        while (i < input.length) {
            val c = input[i]
            if (c == '%' && i + 2 < input.length &&
                input[i + 1].isDigitOrHex() && input[i + 2].isDigitOrHex()
            ) {
                val byte = input.substring(i + 1, i + 3).toInt(16)
                val ch = byte.toChar()
                if (ch.isLetterOrDigit() && byte < 128 || ch in "-._~") {
                    out.append(ch)
                } else {
                    out.append('%').append("%02X".format(byte))
                }
                i += 3
            } else {
                out.append(c)
                i++
            }
        }
        return out.toString()
    }

    internal fun resolveDotSegments(path: String): String {
        val parts = mutableListOf<String>()
        for (segment in path.split('/')) {
            when (segment) {
                "", "." -> Unit
                ".." -> if (parts.isNotEmpty()) parts.removeAt(parts.lastIndex)
                else -> parts += segment
            }
        }
        var resolved = "/" + parts.joinToString("/")
        if ((path.endsWith("/") || path.endsWith("/.") || path.endsWith("/..")) &&
            !resolved.endsWith("/")
        ) resolved += "/"
        return resolved
    }

    private fun checkBrands(
        host: String, labels: List<String>, subLabels: List<String>,
        registrable: String, add: (String, Int, Certainty, String) -> Unit
    ) {
        val normalized = labels.map { leetNormalize(it) }
        val normalizedSub = subLabels.map { leetNormalize(it) }
        for (brand in brands) {
            if (registrable in brand.official) continue
            val token = brand.token
            fun matches(label: String): Boolean =
                if (brand.distinctive) token in label.replace("-", "")
                else label.split('-').any { it == token }
            when {
                normalizedSub.any { matches(it) } ->
                    add("brand_in_subdomain", 40, Certainty.DETECTED, "$token|$host")
                normalized.any { matches(it) } ->
                    add("fake_brand_domain", 40, Certainty.DETECTED, "$token|${brand.official.first()}|$host")
                brand.distinctive && token.length >= 5 &&
                    normalized.any { editDistance(it.replace("-", ""), token) == 1 } ->
                    add("typosquat", 35, Certainty.SUSPECTED, "$token|$host")
            }
        }
    }

    internal fun registrableDomain(labels: List<String>): String {
        if (labels.size <= 2) return labels.joinToString(".")
        val lastTwo = labels.takeLast(2).joinToString(".")
        return if (lastTwo in twoLevelSuffixes) labels.takeLast(3).joinToString(".") else lastTwo
    }

    internal fun leetNormalize(label: String): String {
        val mapped = label.lowercase().map { c ->
            when (c) {
                '0' -> 'o'; '1' -> 'l'; '3' -> 'e'; '4' -> 'a'
                '5' -> 's'; '7' -> 't'; '@' -> 'a'; '$' -> 's'
                else -> c
            }
        }.joinToString("")
        return mapped.replace("rn", "m").replace("vv", "w")
    }

    internal fun editDistance(a: String, b: String): Int {
        if (kotlin.math.abs(a.length - b.length) > 1) return 2
        val dp = Array(a.length + 1) { IntArray(b.length + 1) }
        for (i in 0..a.length) dp[i][0] = i
        for (j in 0..b.length) dp[0][j] = j
        for (i in 1..a.length) for (j in 1..b.length) {
            val cost = if (a[i - 1] == b[j - 1]) 0 else 1
            dp[i][j] = minOf(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                dp[i][j] = minOf(dp[i][j], dp[i - 2][j - 2] + 1)
        }
        return dp[a.length][b.length]
    }

    private fun trimLink(value: String): String {
        var result = value.trim()
        val trailing = charArrayOf('.', ',', ';', ':', '!', '?', '"', '\'', '”', '’', '।', '>', ']', '}')
        while (result.isNotEmpty() && result.last() in trailing) result = result.dropLast(1)
        while (result.endsWith(")") && result.count { it == '(' } < result.count { it == ')' })
            result = result.dropLast(1)
        return result
    }

    fun message(finding: Finding, bengali: Boolean): String {
        val p = finding.detail.split('|')
        fun g(i: Int) = p.getOrElse(i) { "" }
        return if (bengali) when (finding.code) {
            "dangerous_scheme" -> "বিপজ্জনক ধরনের লিংক (${finding.detail}:) — এতে চাপ দেবেন না।"
            "unusual_scheme" -> "অস্বাভাবিক ধরনের লিংক (${finding.detail}:), যাচাই করুন।"
            "blocklist_match" -> "এই ঠিকানা অ্যাপের স্থানীয় ব্লকলিস্টে আছে: ${finding.detail}"
            "allowlisted_official" -> "ঠিকানাটি পরিচিত অফিসিয়াল ডোমেইনের তালিকায় আছে: ${finding.detail} (তবু নিজে যাচাই করুন)"
            "keyword_secret" -> "গোপন কোড বা পাসওয়ার্ডের কথা আছে। এগুলো কাউকে দেবেন না।"
            "keyword_prize" -> "লটারি বা পুরস্কারের লোভ দেখানো হচ্ছে।"
            "keyword_urgent" -> "তাড়াহুড়ো বা ভয় দেখানো হচ্ছে।"
            "keyword_money" -> "অস্বাভাবিক লাভের প্রতিশ্রুতি দেওয়া হচ্ছে।"
            "keyword_job" -> "সহজ আয়ের কাজের প্রলোভন থাকতে পারে, যাচাই করুন।"
            "http_not_encrypted" -> "লিংকটি এনক্রিপ্টেড নয় (http): ${finding.detail}"
            "credentials_in_url" -> "লিংকে @ দিয়ে আসল ঠিকানা আড়াল করা হয়েছে: ${finding.detail}"
            "encoded_host" -> "ঠিকানায় এনকোড করা অক্ষর আছে: ${finding.detail}"
            "non_ascii_host" -> "ঠিকানায় নকল দেখতে অক্ষর থাকতে পারে: ${finding.detail}"
            "punycode_host" -> "ঠিকানায় punycode (xn--) আছে, নকল অক্ষর আড়াল হতে পারে: ${finding.detail}"
            "homograph_mixed_script" -> "ঠিকানার একটি অংশে একাধিক ভাষার অক্ষর মেশানো আছে, নকল দেখানোর কৌশল হতে পারে: ${finding.detail}"
            "ip_host" -> "নামের বদলে IP ঠিকানা ব্যবহার করা হয়েছে: ${finding.detail}"
            "shortener" -> "ছোট করা লিংক, আসল গন্তব্য এই অ্যাপে যাচাই হয়নি: ${finding.detail}"
            "risky_tld" -> "এই ধরনের ডোমেইন প্রায়ই স্ক্যামে ব্যবহৃত হয়: ${finding.detail}"
            "many_subdomains" -> "অনেকগুলো সাবডোমেইন দিয়ে আসল ঠিকানা বিভ্রান্ত করা হতে পারে: ${finding.detail}"
            "long_host" -> "ডোমেইন নাম অস্বাভাবিক লম্বা: ${finding.detail}"
            "messy_label" -> "ডোমেইনে এলোমেলো সংখ্যা/হাইফেন বেশি: ${finding.detail}"
            "unusual_port" -> "অস্বাভাবিক পোর্ট ব্যবহার করা হয়েছে: ${finding.detail}"
            "executable_download" -> "লিংকটি সরাসরি অ্যাপ/প্রোগ্রাম ডাউনলোডের দিকে যাচ্ছে: ${finding.detail}"
            "very_long_url" -> "লিংকটি অস্বাভাবিক লম্বা: ${finding.detail}"
            "brand_in_subdomain" -> "${g(0)} নাম সাবডোমেইনে আছে, কিন্তু মূল ডোমেইন অন্য কারো: ${g(1)}"
            "threat_blocklist_match" -> "এই ঠিকানা আপনার আমদানি করা threat তালিকায় আছে: ${finding.detail}"
            "user_blocklist_match" -> "এই ঠিকানা আপনার নিজের ব্লকলিস্টে আছে: ${finding.detail}"
            "user_allowlisted" -> "এই ঠিকানা আপনার নিজের allowlist-এ আছে: ${finding.detail} (তবু নিজে যাচাই করুন)"
            "encoded_ip_host" -> "IP ঠিকানা লুকানো সংখ্যার রূপে লেখা হয়েছে: ${g(0)} (আসলে ${g(1)})"
            "redirect_param" -> "লিংকটি অন্য ঠিকানায় পাঠিয়ে দিতে পারে: ${g(0)} → ${g(1)}"
            "double_encoding" -> "লিংকে দ্বিগুণ এনকোডিং আছে, আসল ঠিকানা লুকানো হতে পারে: ${finding.detail}"
            "fake_brand_domain" -> "${g(0)}-এর নাম আছে, কিন্তু ঠিকানাটি ${g(1)} নয়: ${g(2)}"
            "typosquat" -> "ঠিকানাটি ${g(0)}-এর মতো দেখতে, বানান মিলিয়ে দেখুন: ${g(1)}"
            else -> finding.code
        } else when (finding.code) {
            "dangerous_scheme" -> "Dangerous link type (${finding.detail}:) — do not tap it."
            "unusual_scheme" -> "Unusual link type (${finding.detail}:); verify first."
            "blocklist_match" -> "This address is on the app's local blocklist: ${finding.detail}"
            "allowlisted_official" -> "This address is on the known official-domain list: ${finding.detail} (still verify yourself)"
            "keyword_secret" -> "A secret code or password is mentioned. Never share these with anyone."
            "keyword_prize" -> "A lottery or prize is being used as bait."
            "keyword_urgent" -> "Urgency or fear is being used to pressure you."
            "keyword_money" -> "An unrealistic profit is being promised."
            "keyword_job" -> "An easy-income job offer may be bait; verify first."
            "http_not_encrypted" -> "The link is not encrypted (http): ${finding.detail}"
            "credentials_in_url" -> "An @ sign hides the real address in this link: ${finding.detail}"
            "encoded_host" -> "The address contains encoded characters: ${finding.detail}"
            "non_ascii_host" -> "The address may contain look-alike characters: ${finding.detail}"
            "punycode_host" -> "The address uses punycode (xn--), which can hide look-alike characters: ${finding.detail}"
            "homograph_mixed_script" -> "One part of the address mixes letters from different scripts, a look-alike trick: ${finding.detail}"
            "ip_host" -> "An IP address is used instead of a name: ${finding.detail}"
            "shortener" -> "Shortened link; its real destination is not verified in this app: ${finding.detail}"
            "risky_tld" -> "This kind of domain is often used in scams: ${finding.detail}"
            "many_subdomains" -> "Many subdomains may be confusing the real address: ${finding.detail}"
            "long_host" -> "The domain name is unusually long: ${finding.detail}"
            "messy_label" -> "The domain has many random digits/hyphens: ${finding.detail}"
            "unusual_port" -> "An unusual port is used: ${finding.detail}"
            "executable_download" -> "The link points straight to an app/program download: ${finding.detail}"
            "very_long_url" -> "The link is unusually long: ${finding.detail}"
            "brand_in_subdomain" -> "The name ${g(0)} is in a subdomain, but the main domain belongs to someone else: ${g(1)}"
            "threat_blocklist_match" -> "This address is in your imported threat list: ${finding.detail}"
            "user_blocklist_match" -> "This address is in your own blocklist: ${finding.detail}"
            "user_allowlisted" -> "This address is in your own allowlist: ${finding.detail} (still verify yourself)"
            "encoded_ip_host" -> "The IP address is written in a disguised numeric form: ${g(0)} (really ${g(1)})"
            "redirect_param" -> "This link may bounce you to another address: ${g(0)} → ${g(1)}"
            "double_encoding" -> "The link is double-encoded; the real address may be hidden: ${finding.detail}"
            "fake_brand_domain" -> "It uses the ${g(0)} name, but the address is not ${g(1)}: ${g(2)}"
            "typosquat" -> "The address looks like ${g(0)}; check the spelling: ${g(1)}"
            else -> finding.code
        }
    }
}
