/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

/**
 * Bridge to the Go network-analysis engine (go-engine/, c-shared .so,
 * hand-written JNI). Division of work (Phase 06.5): Kotlin = UI/Android,
 * Rust = URL analysis/scoring/hashing, C++ = binary file inspection,
 * Go = network-artifact analysis — offline certificate/header/DNS-record
 * text analysis plus a live DNS/TLS/HTTP check that runs only when the
 * user explicitly taps the button (the app's INTERNET permission exists
 * for that check only; no background or automatic network use).
 *
 * If the library cannot load, only this section is unavailable; the
 * rest of the app keeps working.
 */
object GoEngine {

    const val EXPECTED_VERSION = 1
    const val MAX_INPUT_BYTES = 256 * 1024

    const val KIND_CERTIFICATE = 1
    const val KIND_HEADERS = 2
    const val KIND_DNS_RECORDS = 3
    const val KIND_BATCH = 4
    const val KIND_LIVE = 5

    @Volatile private var loadAttempted = false
    @Volatile var available: Boolean = false
        private set
    @Volatile var nativeVersion: Int = -1
        private set
    @Volatile var initMillis: Long = -1
        private set
    @Volatile var lastAnalyzeMillis: Double = -1.0
        private set

    private external fun nativeVersion(): Int
    private external fun nativeAnalyze(kind: Int, input: String): String?

    @Synchronized
    fun ensureLoaded(): Boolean {
        if (loadAttempted) return available
        loadAttempted = true
        val started = System.nanoTime()
        available = try {
            System.loadLibrary("safephone_go")
            nativeVersion = nativeVersion()
            nativeVersion == EXPECTED_VERSION
        } catch (t: Throwable) {
            nativeVersion = -1
            false
        }
        initMillis = (System.nanoTime() - started) / 1_000_000
        return available
    }

    /** Run one analysis; null when the Go engine is unavailable.
     *  Call from a background dispatcher (live mode does network I/O). */
    fun analyze(kind: Int, input: String): GoResult? {
        if (!ensureLoaded()) return null
        if (input.toByteArray(Charsets.UTF_8).size > MAX_INPUT_BYTES) return null
        val started = System.nanoTime()
        val json = try {
            nativeAnalyze(kind, input)
        } catch (t: Throwable) {
            null
        }
        lastAnalyzeMillis = (System.nanoTime() - started) / 1_000_000.0
        return json?.let { GoResultParser.parse(it) }
    }
}

data class GoFinding(
    val id: String, val code: String, val severity: Severity,
    val evidence: String, val confidence: Int
)

data class GoResult(
    val ok: Boolean,
    val kind: String,
    val error: String?,
    val meta: Map<String, String>,
    val findings: List<GoFinding>
)

/** Parser for the Go engine's JSON; null on any malformed input. */
object GoResultParser {

    fun parse(json: String): GoResult? {
        return try {
            val root = MiniJson(json).readValue() as? Map<*, *> ?: return null
            val ok = root["ok"] as? Boolean ?: return null
            val kind = root["kind"] as? String ?: return null
            val meta = (root["meta"] as? Map<*, *>)?.entries?.mapNotNull { e ->
                val k = e.key as? String ?: return@mapNotNull null
                val v = e.value as? String ?: return@mapNotNull null
                k to v
            }?.toMap() ?: emptyMap()
            val findings = (root["findings"] as? List<*>)?.map { item ->
                val obj = item as? Map<*, *> ?: return null
                GoFinding(
                    id = obj["id"] as? String ?: return null,
                    code = obj["code"] as? String ?: return null,
                    severity = when (obj["severity"] as? String) {
                        "INFO" -> Severity.INFO
                        "LOW" -> Severity.LOW
                        "MEDIUM" -> Severity.MEDIUM
                        "HIGH" -> Severity.HIGH
                        "CRITICAL" -> Severity.CRITICAL
                        else -> return null
                    },
                    evidence = obj["evidence"] as? String ?: "",
                    confidence = (obj["confidence"] as? Number)?.toInt() ?: 50
                )
            } ?: return null
            GoResult(ok, kind, root["error"] as? String, meta, findings)
        } catch (e: Exception) {
            null
        }
    }
}

/** BN/EN explanation + action for every Go finding code. */
object GoFindingText {

    fun toSecurityFinding(f: GoFinding, bengali: Boolean): SecurityFinding {
        val (bnExp, enExp, bnAct, enAct) = textFor(f.code)
        return SecurityFinding(
            id = f.id,
            category = when {
                f.id.startsWith("CERT") -> "certificate"
                f.id.startsWith("HDR") -> "http_headers"
                f.id.startsWith("DNS") -> "dns_records"
                else -> "network"
            },
            severity = f.severity,
            evidence = f.evidence,
            confidence = f.confidence,
            explanation = if (bengali) bnExp else enExp,
            recommendedAction = if (bengali) bnAct else enAct,
            source = FindingSource.HEURISTIC
        )
    }

    private data class Text4(val bn: String, val en: String, val bnAct: String, val enAct: String)

    private fun textFor(code: String): Text4 = when (code) {
        "cert_expired" -> Text4("সার্টিফিকেটের মেয়াদ শেষ হয়ে গেছে।", "The certificate has expired.",
            "সাইটে লগইন বা পেমেন্ট করবেন না; মালিককে নবায়ন করতে বলুন।", "Do not log in or pay; ask the owner to renew it.")
        "cert_not_yet_valid" -> Text4("সার্টিফিকেট এখনো কার্যকর হয়নি।", "The certificate is not valid yet.",
            "ফোনের তারিখ ঠিক আছে কিনা দেখুন, নাহলে সাইট এড়িয়ে চলুন।", "Check the phone date; otherwise avoid the site.")
        "cert_expiring_soon" -> Text4("সার্টিফিকেটের মেয়াদ শীঘ্রই শেষ হবে।", "The certificate expires soon.",
            "মালিককে নবায়নের কথা জানান।", "Tell the owner to renew it.")
        "cert_self_signed" -> Text4("সার্টিফিকেটটি self-signed — কোনো বিশ্বস্ত কর্তৃপক্ষ যাচাই করেনি।",
            "The certificate is self-signed; no trusted authority verified it.",
            "অপরিচিত সাইট হলে তথ্য দেবেন না।", "Do not enter data on an unknown site.")
        "cert_weak_signature" -> Text4("সার্টিফিকেটে দুর্বল signature algorithm ব্যবহার হয়েছে।",
            "The certificate uses a weak signature algorithm.",
            "মালিককে শক্তিশালী algorithm দিয়ে নতুন সার্টিফিকেট নিতে বলুন।", "Ask the owner to reissue with a strong algorithm.")
        "cert_weak_key" -> Text4("সার্টিফিকেটের চাবি ছোট/দুর্বল।", "The certificate key is small/weak.",
            "কমপক্ষে RSA 2048-bit বা ECDSA P-256 ব্যবহার করা উচিত।", "Use at least RSA 2048-bit or ECDSA P-256.")
        "cert_no_san" -> Text4("সার্টিফিকেটে SAN (domain নামের তালিকা) নেই।",
            "The certificate has no SAN domain list.",
            "আধুনিক সার্টিফিকেটে SAN থাকা বাধ্যতামূলক।", "Modern certificates must carry SAN entries.")
        "cert_wildcard" -> Text4("Wildcard সার্টিফিকেট — সব subdomain-এ চলে।",
            "Wildcard certificate covering all subdomains.",
            "চাবি ফাঁস হলে সব subdomain ঝুঁকিতে পড়বে; যত্নে রাখুন।", "A leaked key endangers every subdomain; guard it.")
        "cert_long_validity" -> Text4("সার্টিফিকেটের মেয়াদ অস্বাভাবিক লম্বা।",
            "The certificate validity period is unusually long.",
            "স্বল্পমেয়াদি সার্টিফিকেট নিরাপদ।", "Short-lived certificates are safer.")
        "cert_is_ca" -> Text4("এটি CA সার্টিফিকেট — অন্য সার্টিফিকেট সই করতে পারে।",
            "This is a CA certificate; it can sign other certificates.",
            "অপরিচিত CA ফোনে install করবেন না।", "Never install an unknown CA on the phone.")
        "cert_no_weakness_found" -> Text4("পরীক্ষা করা বিষয়ে দুর্বলতা পাওয়া যায়নি; তবে offline-এ chain trust যাচাই হয়নি।",
            "No weakness in the checked properties; chain trust was not verified offline.",
            "তবু অপরিচিত লিংকে সতর্ক থাকুন।", "Still be careful with unknown links.")
        "hsts_missing" -> Text4("HSTS নেই — ব্রাউজারকে জোর করে HTTPS ব্যবহার করতে বলা হয় না।",
            "No HSTS; browsers are not forced to use HTTPS.",
            "সার্ভারে Strict-Transport-Security header যোগ করুন।", "Add the Strict-Transport-Security header.")
        "hsts_short" -> Text4("HSTS-এর max-age খুব কম।", "HSTS max-age is too short.",
            "কমপক্ষে ১৮০ দিন (15552000) রাখুন।", "Use at least 180 days (15552000).")
        "hsts_no_subdomains" -> Text4("HSTS-এ includeSubDomains নেই।", "HSTS lacks includeSubDomains.",
            "সব subdomain HTTPS হলে যোগ করুন।", "Add it if all subdomains support HTTPS.")
        "csp_missing" -> Text4("Content-Security-Policy নেই — XSS আক্রমণের ঝুঁকি বেশি।",
            "No Content-Security-Policy; higher XSS risk.",
            "CSP header যোগ করুন।", "Add a CSP header.")
        "csp_unsafe_inline" -> Text4("CSP-তে 'unsafe-inline' আছে — inline script চলতে পারে।",
            "CSP allows 'unsafe-inline' scripts.",
            "nonce/hash ভিত্তিক CSP ব্যবহার করুন।", "Use nonce/hash based CSP.")
        "csp_unsafe_eval" -> Text4("CSP-তে 'unsafe-eval' আছে।", "CSP allows 'unsafe-eval'.",
            "eval-নির্ভর code বাদ দিন।", "Remove eval-dependent code.")
        "csp_wildcard" -> Text4("CSP-তে wildcard (*) source আছে।", "CSP contains a wildcard source.",
            "নির্দিষ্ট domain-এর তালিকা দিন।", "List specific domains instead.")
        "clickjacking_unprotected" -> Text4("Clickjacking সুরক্ষা নেই (X-Frame-Options / frame-ancestors)।",
            "No clickjacking protection (X-Frame-Options / frame-ancestors).",
            "X-Frame-Options: DENY বা frame-ancestors যোগ করুন।", "Add X-Frame-Options: DENY or frame-ancestors.")
        "xfo_allow" -> Text4("X-Frame-Options ALLOW দেওয়া আছে।", "X-Frame-Options allows framing.",
            "প্রয়োজন না হলে DENY/SAMEORIGIN করুন।", "Use DENY/SAMEORIGIN unless needed.")
        "xcto_missing" -> Text4("X-Content-Type-Options: nosniff নেই।",
            "X-Content-Type-Options: nosniff is missing.",
            "header-টি যোগ করুন।", "Add the header.")
        "referrer_policy_missing" -> Text4("Referrer-Policy নেই — URL তথ্য ফাঁস হতে পারে।",
            "No Referrer-Policy; URL data may leak.",
            "Referrer-Policy যোগ করুন।", "Add a Referrer-Policy.")
        "permissions_policy_missing" -> Text4("Permissions-Policy নেই।", "No Permissions-Policy.",
            "camera/microphone জাতীয় অনুমতি সীমিত করুন।", "Restrict camera/microphone features.")
        "cookie_no_secure" -> Text4("Cookie-তে Secure flag নেই — HTTP-তেও যাবে।",
            "Cookie lacks the Secure flag; it can travel over HTTP.",
            "Secure flag যোগ করুন।", "Add the Secure flag.")
        "cookie_no_httponly" -> Text4("Cookie-তে HttpOnly নেই — JavaScript পড়তে পারে।",
            "Cookie lacks HttpOnly; JavaScript can read it.",
            "session cookie-তে HttpOnly যোগ করুন।", "Add HttpOnly to session cookies.")
        "cookie_no_samesite" -> Text4("Cookie-তে SameSite নেই।", "Cookie lacks SameSite.",
            "SameSite=Lax বা Strict দিন।", "Set SameSite=Lax or Strict.")
        "server_disclosure" -> Text4("Server header সফটওয়্যারের তথ্য প্রকাশ করছে।",
            "The Server header discloses software details.",
            "সম্ভব হলে header ছোট/বাদ করুন।", "Trim or remove the header if possible.")
        "powered_by_disclosure" -> Text4("X-Powered-By header প্রযুক্তির তথ্য প্রকাশ করছে।",
            "X-Powered-By discloses technology details.",
            "header-টি বাদ দিন।", "Remove the header.")
        "headers_no_weakness_found" -> Text4("পরীক্ষা করা security header-গুলো ঠিক আছে।",
            "The checked security headers look good.",
            "নিয়মিত যাচাই চালিয়ে যান।", "Keep checking regularly.")
        "spf_plus_all" -> Text4("SPF-এ +all — যেকোনো সার্ভার এই domain-এর নামে মেইল পাঠাতে পারে!",
            "SPF +all lets any server send mail as this domain!",
            "এখনই -all করে নির্দিষ্ট সার্ভারের তালিকা দিন।", "Change to -all with an explicit server list now.")
        "spf_neutral_all" -> Text4("SPF-এ ?all — কোনো সুরক্ষা দেয় না।", "SPF ?all gives no protection.",
            "-all ব্যবহার করুন।", "Use -all.")
        "spf_softfail" -> Text4("SPF-এ ~all (softfail)।", "SPF uses ~all (softfail).",
            "সব বৈধ সার্ভার তালিকায় থাকলে -all করুন।", "Move to -all once all senders are listed.")
        "spf_ptr" -> Text4("SPF-এ ptr mechanism — ধীর ও নিরুৎসাহিত।",
            "SPF ptr mechanism is slow and discouraged.",
            "ip4/include ব্যবহার করুন।", "Use ip4/include instead.")
        "spf_too_many_lookups" -> Text4("SPF-এ DNS lookup সীমা (১০) ছাড়িয়েছে — record অকার্যকর হতে পারে।",
            "SPF exceeds the 10 DNS-lookup limit; the record may fail.",
            "include কমিয়ে record ছোট করুন।", "Flatten the record.")
        "spf_no_all" -> Text4("SPF-এ all mechanism নেই।", "SPF has no all mechanism.",
            "-all যোগ করুন।", "Add -all.")
        "spf_missing" -> Text4("এই domain-এ SPF record পাওয়া যায়নি।",
            "No SPF record found for this domain.",
            "SPF record যোগ করুন যাতে ভুয়া মেইল ধরা পড়ে।", "Add an SPF record to stop spoofed mail.")
        "dmarc_no_policy" -> Text4("DMARC-এ p= policy নেই/ভুল।", "DMARC p= policy missing/invalid.",
            "p=quarantine বা p=reject দিন।", "Set p=quarantine or p=reject.")
        "dmarc_policy_none" -> Text4("DMARC p=none — শুধু পর্যবেক্ষণ, ভুয়া মেইল আটকায় না।",
            "DMARC p=none only monitors; spoofed mail is not blocked.",
            "ধাপে ধাপে p=reject-এ যান।", "Move gradually to p=reject.")
        "dmarc_policy_quarantine" -> Text4("DMARC p=quarantine।", "DMARC p=quarantine.",
            "p=reject আরও শক্তিশালী।", "p=reject is stronger.")
        "dmarc_partial_pct" -> Text4("DMARC pct কম — policy আংশিক মেইলে প্রযোজ্য হয়।",
            "DMARC pct is below 100; policy applies partially.",
            "pct=100 করুন।", "Set pct=100.")
        "dmarc_no_rua" -> Text4("DMARC-এ rua report ঠিকানা নেই।", "DMARC has no rua report address.",
            "rua=mailto: যোগ করুন।", "Add rua=mailto:.")
        "dmarc_subdomain_none" -> Text4("DMARC sp=none — subdomain অরক্ষিত।",
            "DMARC sp=none leaves subdomains unprotected.",
            "sp=reject দিন।", "Set sp=reject.")
        "dmarc_missing" -> Text4("এই domain-এ DMARC record পাওয়া যায়নি।",
            "No DMARC record found for this domain.",
            "_dmarc TXT record যোগ করুন।", "Add a _dmarc TXT record.")
        "dkim_key_revoked" -> Text4("DKIM চাবি বাতিল/খালি (p= খালি)।",
            "DKIM key is revoked/empty (empty p=).",
            "নতুন selector দিয়ে চাবি প্রকাশ করুন।", "Publish a key under a new selector.")
        "dkim_weak_key" -> Text4("DKIM চাবি ছোট — সম্ভবত 2048-bit-এর কম।",
            "DKIM key looks shorter than 2048-bit.",
            "2048-bit চাবি ব্যবহার করুন।", "Use a 2048-bit key.")
        "dkim_testing_mode" -> Text4("DKIM testing mode (t=y) চালু।", "DKIM testing mode (t=y) is on.",
            "পরীক্ষা শেষে t=y সরান।", "Remove t=y after testing.")
        "dns_unknown_record" -> Text4("চেনা যায়নি এমন record লাইন।", "Unrecognised record line.",
            "SPF/DMARC/DKIM record পুরোটা paste করুন।", "Paste the full SPF/DMARC/DKIM record.")
        "dns_no_weakness_found" -> Text4("Paste করা record-এ দুর্বলতা পাওয়া যায়নি।",
            "No weakness in the pasted record text.",
            "মেইল সার্ভার বদলালে record হালনাগাদ করুন।", "Update records when mail servers change.")
        "http_plain_scheme" -> Text4("লক্ষ্য plain HTTP — তথ্য encrypt হয় না।",
            "Target uses plain HTTP; data is not encrypted.",
            "HTTPS ব্যবহার করুন।", "Use HTTPS.")
        "dns_resolve_failed" -> Text4("Domain-টি resolve হয়নি।", "The domain did not resolve.",
            "নাম ঠিক আছে কিনা ও ইন্টারনেট সংযোগ দেখুন।", "Check the name and your connection.")
        "private_address_blocked" -> Text4("Host private/local address-এ নির্দেশ করে — সংযোগ আটকানো হয়েছে।",
            "Host points to a private/local address; connection refused.",
            "শুধু public সাইট পরীক্ষা করা যায়।", "Only public sites can be checked.")
        "dns_mixed_private" -> Text4("কিছু resolved address private — সেগুলোতে সংযোগ হবে না।",
            "Some resolved addresses are private and will be refused.",
            "DNS record যাচাই করুন।", "Review the DNS records.")
        "tls_handshake_failed" -> Text4("TLS handshake ব্যর্থ হয়েছে।", "TLS handshake failed.",
            "সার্ভারে HTTPS ঠিকমতো চালু আছে কিনা দেখুন।", "Check HTTPS is working on the server.")
        "tls_verify_failed" -> Text4("সার্টিফিকেট যাচাই ব্যর্থ — ব্রাউজার সতর্কবার্তা দেবে।",
            "Certificate verification failed; browsers will warn.",
            "এই সাইটে লগইন/পেমেন্ট করবেন না।", "Do not log in or pay on this site.")
        "tls_old_version" -> Text4("পুরনো TLS version ব্যবহার হচ্ছে।", "An old TLS version is in use.",
            "সার্ভারে TLS 1.2+ চালু করুন।", "Enable TLS 1.2+ on the server.")
        "tls_hostname_mismatch" -> Text4("সার্টিফিকেট এই domain-এর জন্য নয়।",
            "The certificate is not for this domain.",
            "সাইটে তথ্য দেবেন না।", "Do not enter data on this site.")
        "http_request_failed" -> Text4("HTTP অনুরোধ ব্যর্থ হয়েছে।", "The HTTP request failed.",
            "সংযোগ ও সাইট চালু আছে কিনা দেখুন।", "Check connection and whether the site is up.")
        "too_many_redirects" -> Text4("অনেক বেশি redirect হচ্ছে।", "Too many redirects.",
            "সার্ভারের redirect নিয়ম যাচাই করুন।", "Review the server redirect rules.")
        "http_redirects_to_https" -> Text4("HTTP থেকে HTTPS-এ redirect হয় — ভালো।",
            "HTTP redirects to HTTPS — good.",
            "HSTS যোগ করলে আরও ভালো।", "Adding HSTS makes it stronger.")
        "http_error_status" -> Text4("সার্ভার error status দিয়েছে।", "The server returned an error status.",
            "পেজ/সার্ভার যাচাই করুন।", "Check the page/server.")
        "batch_item_error" -> Text4("Batch-এর একটি item পরীক্ষা করা যায়নি।",
            "One batch item could not be analysed.",
            "item-টি আলাদা করে পরীক্ষা করুন।", "Check that item separately.")
        else -> Text4("Network পরীক্ষায় একটি বিষয় পাওয়া গেছে।",
            "A network check finding was reported.",
            "Evidence দেখে সিদ্ধান্ত নিন।", "Review the evidence before acting.")
    }
}
