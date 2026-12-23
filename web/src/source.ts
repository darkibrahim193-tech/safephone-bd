/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import {
  analyzeJavaSpecs, analyzeJavaDependencySpecs, analyzeJavaConfigSpecs,
  parseJavaDependencies, JAVA_RULES,
} from "./java.js";
import type { JavaOptions } from "./java.js";
import {
  analyzeKotlinSpecs, analyzeAndroidSpecs,
  analyzeKotlinDependencySpecs, KOTLIN_RULES,
} from "./kotlin.js";
import type { KotlinOptions } from "./kotlin.js";
import {
  analyzeJsSpecs, analyzeJsDependencySpecs, JSTS_RULES,
} from "./jsts.js";
import type { JsOptions } from "./jsts.js";
import {
  analyzePythonSpecs, analyzePythonDependencySpecs, isPythonManifest,
  PYTHON_RULES,
} from "./python.js";
import type { PyOptions } from "./python.js";
import {
  analyzePhpSpecs, analyzePhpDependencySpecs, isPhpManifest,
  isPhpConfigFile, PHP_RULES,
} from "./php.js";
import type { PhpOptions } from "./php.js";
import {
  analyzeGoSpecs, analyzeGoDependencySpecs, isGoManifest, GO_RULES,
} from "./go.js";
import type { GoOptions } from "./go.js";
import {
  analyzeCxxSpecs, analyzeCxxBuildSpecs, isCxxBuildFile,
  isCxxSourceFile, CXX_RULES,
} from "./cxx.js";
import type { CxxOptions } from "./cxx.js";
import {
  analyzeRustSpecs, analyzeRustDependencySpecs, isRustManifest,
  isRustSourceFile, parseRustDependencies, rustSourceDetails,
  RUST_RULES,
} from "./rust.js";
import type { RustOptions } from "./rust.js";
import {
  analyzeCsharpSpecs, analyzeCsharpDependencySpecs,
  analyzeCsharpConfigSpecs, isCsharpManifest, isCsharpConfigFile,
  isCsharpSourceFile, parseCsharpDependencies, csharpSourceDetails,
  CSHARP_RULES,
} from "./csharp.js";
import type { CsharpOptions } from "./csharp.js";
import {
  analyzeSwiftSpecs, analyzeSwiftDependencySpecs,
  analyzeSwiftConfigSpecs, isSwiftManifest, isSwiftConfigFile,
  isSwiftSourceFile, parseSwiftDependencies, swiftSourceDetails,
  SWIFT_RULES,
} from "./swift.js";
import type { SwiftOptions } from "./swift.js";
import {
  analyzeDartSpecs, analyzeDartDependencySpecs,
  analyzeDartConfigSpecs, isDartManifest, isDartConfigFile,
  isDartSourceFile, parseDartDependencies, dartSourceDetails,
  DART_RULES,
} from "./dart.js";
import type { DartOptions } from "./dart.js";
import {
  analyzeRubySpecs, analyzeRubyDependencySpecs,
  analyzeRubyConfigSpecs, isRubyManifest, isRubyConfigFile,
  isRubySourceFile, parseRubyDependencies, rubySourceDetails,
  RUBY_RULES,
} from "./ruby.js";
import type { RubyOptions } from "./ruby.js";
import {
  analyzeSqlSpecs, analyzeSqlConfigSpecs, correlateDatabaseFindings,
  isSqlSourceFile, isSqlConfigFile, sqlSourceDetails, SQL_RULES,
} from "./sql.js";
import type { SqlOptions } from "./sql.js";
import {
  analyzeBashSpecs, isBashSourceFile, bashSourceDetails,
  BASH_RULES,
} from "./bash.js";
import type { BashOptions } from "./bash.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Universal multi-language source security analyzer (Phase 10).
 *
 * Honest method label: Java (Phase 42), Kotlin/Android (Phase 43)
 * and JavaScript/TypeScript (Phase 44) use real lexer +
 * recursive-descent AST + taint engines in java.ts/kotlin.ts/
 * jsts.ts, Python (Phase 45) in python.ts, PHP (Phase 46) in php.ts,
 * Go (Phase 47) in go.ts, C/C++ (Phase 48) in cxx.ts,
 * Rust (Phase 49) in rust.ts, C#/.NET (Phase 50) in csharp.ts,
 * Swift (Phase 51) in swift.ts, Dart/Flutter (Phase 52) in
 * dart.ts, Ruby/Rails (Phase 53) in ruby.ts, SQL/database
 * (Phase 54) in sql.ts and Bash/POSIX Shell (Phase 55)
 * in bash.ts — all 16 languages now have AST engines.
 * Token-aware pattern rules remain only as a labelled
 * fallback when an AST parse fails. Pattern matches are
 * suspicion signs, not proven vulnerabilities. Submitted code is
 * NEVER executed. Evidence is
 * redacted. Each language is an independent plugin entry in
 * ANALYZER_REGISTRY; adding a language means adding rules + a
 * registry entry, not rewriting the engine. */

export const ANALYZER_VERSION = "2.0.0";

export type SourceLanguage =
  | "php" | "javascript" | "typescript" | "python" | "sql"
  | "java" | "kotlin" | "c" | "cpp" | "rust" | "go" | "ruby"
  | "csharp" | "swift" | "dart" | "bash" | "unknown";

export type ScanMode = "quick" | "deep" | "dependency";

export const ALL_LANGUAGES: SourceLanguage[] = [
  "python", "javascript", "typescript", "java", "kotlin", "c", "cpp",
  "rust", "go", "php", "ruby", "csharp", "swift", "dart", "sql", "bash",
];
export const SUPPORTED: SourceLanguage[] = [...ALL_LANGUAGES];

const EXT_MAP: Record<string, SourceLanguage> = {
  php: "php", js: "javascript", mjs: "javascript", cjs: "javascript",
  jsx: "javascript", ts: "typescript", tsx: "typescript", py: "python",
  sql: "sql", java: "java", kt: "kotlin", kts: "kotlin", c: "c", h: "c",
  cpp: "cpp", cc: "cpp", cxx: "cpp", hpp: "cpp", rs: "rust", go: "go",
  rb: "ruby", erb: "ruby", rake: "ruby", gemspec: "ruby",
  cs: "csharp", swift: "swift", dart: "dart",
  sh: "bash", bash: "bash", zsh: "bash",
};

export function detectLanguage(code: string, filename = ""): SourceLanguage {
  const base = filename.split("/").pop()?.toLowerCase() ?? "";
  if (base === "dockerfile" || base.endsWith(".sh")) return "bash";
  if (base === "gemfile" || base === "rakefile" ||
      base === "config.ru") return "ruby";
  const ext = base.split(".").pop() ?? "";
  if (EXT_MAP[ext] && base.includes(".")) return EXT_MAP[ext];
  const head = code.slice(0, 8192);
  if (/<\?php/.test(head)) return "php";
  if (/^#!.*\b(?:bash|sh|zsh)\b/m.test(head)) return "bash";
  if (/^#!.*\bpython/.test(head)) return "python";
  if (/^#!.*\bruby/.test(head)) return "ruby";
  if (/\bpackage\s+main\b/.test(head) && /\bfunc\s+\w+\s*\(/.test(head)) return "go";
  if (/\bfn\s+\w+\s*\(/.test(head) && /\blet\s+(?:mut\s+)?\w+/.test(head)) return "rust";
  if (/\bpublic\s+(?:final\s+)?class\s+\w+/.test(head)) return "java";
  if (/\bfun\s+\w+\s*\(/.test(head) && /\bval\s+\w+/.test(head)) return "kotlin";
  if (/#include\s*</.test(head)) return /\bstd::|namespace\s+\w+/.test(head) ? "cpp" : "c";
  if (/\busing\s+System\b/.test(head) || /\bnamespace\s+[\w.]+\s*\{/.test(head)) return "csharp";
  if (/\bimport\s+(?:Foundation|UIKit|SwiftUI|AppKit|WebKit|CryptoKit)\b/.test(head)) return "swift";
  if (/\bimport\s+'dart:/.test(head) || /\bvoid\s+main\s*\(\s*\)\s*\{/.test(head) && /\bvar\s+\w+\s*=/.test(head)) return "dart";
  if (/^\s*(?:def|class|import|from)\s+[\w.]+/m.test(head) && /:\s*$/m.test(head)) return "python";
  if (/\b(?:require|puts|attr_accessor)\b/.test(head) && /\bend\b/.test(head)) return "ruby";
  if (/\b(?:function|const|let|var|=>|require\(|console\.log)\b/.test(head)) return "javascript";
  if (/^\s*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)\b/im.test(head)) return "sql";
  return "unknown";
}

/* ---------------- category texts (BN/EN) ---------------- */
const Ls = (bn: string, en: string): LocalizedText => ({ bn, en });
const CATEGORY: Record<string, { explanation: LocalizedText; remediation: LocalizedText }> = {
  "hardcoded-secret": {
    explanation: Ls("Code-এর ভিতরে সরাসরি গোপন তথ্য (password/key) লেখা আছে বলে মনে হচ্ছে।", "Secret material (password/key) appears hardcoded in the source."),
    remediation: Ls("Secret environment variable বা secret manager-এ রাখুন; ফাঁস হয়ে থাকলে বদলে ফেলুন।", "Move secrets to environment variables or a secret manager; rotate if exposed."),
  },
  "sql-injection": {
    explanation: Ls("SQL query-তে বাইরের মান জোড়া দেওয়া হয়েছে বলে মনে হচ্ছে — SQL injection-এর ঝুঁকি।", "External values appear concatenated into an SQL query — SQL injection risk."),
    remediation: Ls("Prepared statement / parameterized query ব্যবহার করুন।", "Use prepared statements / parameterized queries."),
  },
  "command-injection": {
    explanation: Ls("Shell command-এ বাইরের মান যাচ্ছে বলে মনে হচ্ছে — command injection-এর ঝুঁকি।", "External values appear to reach a shell command — command injection risk."),
    remediation: Ls("Shell এড়িয়ে argument array/API ব্যবহার করুন, input allowlist দিয়ে যাচাই করুন।", "Avoid the shell; use argument arrays/APIs and allowlist validation."),
  },
  "code-injection": {
    explanation: Ls("Code চালানোর মতো বিপজ্জনক function (eval জাতীয়) আছে — input এলে সম্পূর্ণ দখলের ঝুঁকি।", "A code-execution sink (eval-like) is present — full compromise if input reaches it."),
    remediation: Ls("eval জাতীয় function বাদ দিন, নিরাপদ parsing ব্যবহার করুন।", "Remove eval-like functions; use safe parsing."),
  },
  "xss": {
    explanation: Ls("Escape/sanitize ছাড়া মান HTML-এ বসানো হচ্ছে বলে মনে হচ্ছে — XSS-এর ঝুঁকি।", "Values appear placed into HTML without escaping/sanitizing — XSS risk."),
    remediation: Ls("Context অনুযায়ী escape করুন বা textContent/বিশ্বস্ত sanitizer ব্যবহার করুন।", "Escape for the context, or use textContent / a trusted sanitizer."),
  },
  "path-traversal": {
    explanation: Ls("বাইরের মান দিয়ে ফাইলের পথ বানানো হচ্ছে — path traversal-এর ঝুঁকি।", "A file path appears built from external input — path traversal risk."),
    remediation: Ls("পথ normalize করে অনুমোদিত folder-এর ভিতরে আছে কিনা যাচাই করুন।", "Normalize the path and verify it stays inside the allowed directory."),
  },
  "weak-crypto": {
    explanation: Ls("দুর্বল crypto/hash/random ব্যবহারের চিহ্ন (MD5/SHA1/DES/অনুমানযোগ্য random)।", "Weak crypto/hash/randomness signs (MD5/SHA1/DES/predictable random)."),
    remediation: Ls("Password-এ bcrypt/Argon2, hash-এ SHA-256+, random-এ CSPRNG ব্যবহার করুন।", "Use bcrypt/Argon2 for passwords, SHA-256+ for hashing, CSPRNG for randomness."),
  },
  "unsafe-deserialization": {
    explanation: Ls("Unsafe deserialization — ক্ষতিকর data এলে code চলতে পারে।", "Unsafe deserialization — malicious data can execute code."),
    remediation: Ls("JSON জাতীয় নিরাপদ format ব্যবহার করুন; অজানা data deserialize করবেন না।", "Use safe formats like JSON; never deserialize untrusted data."),
  },
  "tls-verification": {
    explanation: Ls("TLS certificate যাচাই বন্ধ/দুর্বল করা হয়েছে — MITM আক্রমণের সুযোগ।", "TLS certificate verification is disabled/weakened — MITM opening."),
    remediation: Ls("যাচাই চালু রাখুন, সঠিক CA/certificate pinning ব্যবহার করুন।", "Keep verification on; use proper CA validation or pinning."),
  },
  "ssrf": {
    explanation: Ls("বাইরের দেওয়া URL-এ server থেকে request যাচ্ছে বলে মনে হচ্ছে — SSRF-এর ঝুঁকি।", "The server appears to request a user-supplied URL — SSRF risk."),
    remediation: Ls("Host allowlist, private IP block ও redirect সীমা রাখুন।", "Allowlist hosts, block private IPs, limit redirects."),
  },
  "unsafe-memory": {
    explanation: Ls("Buffer overflow-এর ঝুঁকিপূর্ণ unsafe memory function ব্যবহার হয়েছে।", "An unsafe memory function with buffer-overflow risk is used."),
    remediation: Ls("দৈর্ঘ্য-সীমিত বিকল্প (snprintf/strncpy জাতীয়) ও bounds check ব্যবহার করুন।", "Use length-bounded alternatives (snprintf/strncpy style) with bounds checks."),
  },
  "dangerous-shell": {
    explanation: Ls("বিপজ্জনক shell operation — ভুল হলে system/data নষ্ট হতে পারে।", "A dangerous shell operation — a mistake can destroy system/data."),
    remediation: Ls("Command যাচাই করুন, quote করুন, সর্বনিম্ন ক্ষমতায় চালান।", "Review the command, quote variables, run with least privilege."),
  },
  "weak-config": {
    explanation: Ls("দুর্বল/বিপজ্জনক configuration-এর চিহ্ন (debug, অতিরিক্ত ক্ষমতা, অনিরাপদ default)।", "Weak/dangerous configuration signs (debug, excess privilege, unsafe defaults)."),
    remediation: Ls("Production-এ debug বন্ধ ও সর্বনিম্ন ক্ষমতার নীতি মানুন।", "Disable debug in production and apply least privilege."),
  },
  "file-upload": {
    explanation: Ls("File upload আছে — ধরন/নাম যাচাই না থাকলে webshell উঠতে পারে। এটি সন্দেহের চিহ্ন মাত্র।", "A file upload exists — without type/name validation a webshell may be uploaded. Suspicion sign only."),
    remediation: Ls("Extension/MIME allowlist, random নাম, webroot-এর বাইরে সংরক্ষণ।", "Allowlist extension/MIME, random names, store outside webroot."),
  },
  "xxe": {
    explanation: Ls("XML parser-এ বাইরের entity (XXE) বন্ধ করা হয়নি বলে মনে হচ্ছে।", "The XML parser does not appear to disable external entities (XXE)."),
    remediation: Ls("DTD/external entity সম্পূর্ণ বন্ধ করুন।", "Disable DTDs and external entities entirely."),
  },
  "dependency": {
    explanation: Ls("Dependency-র version/উৎস ঝুঁকিপূর্ণ (unpinned, অজানা উৎস বা পরিচিত দুর্বল সংস্করণ)।", "A dependency version/source is risky (unpinned, untrusted source, or known-vulnerable version)."),
    remediation: Ls("Version pin করুন, lockfile রাখুন, হালনাগাদ করুন।", "Pin versions, keep a lockfile, and update."),
  },
  "taint-flow": {
    explanation: Ls("Deep scan: user input-এর উৎস থেকে বিপজ্জনক জায়গায় (sink) মান পৌঁছানোর পথ পাওয়া গেছে (taint-lite, প্রমাণ নয়)।", "Deep scan: a path from a user-input source to a dangerous sink was found (taint-lite, not proof)."),
    remediation: Ls("Sink-এর আগে validation/parameterization/escaping নিশ্চিত করুন।", "Ensure validation/parameterization/escaping before the sink."),
  },
  "cross-file": {
    explanation: Ls("একাধিক ফাইলে একই গোপন তথ্য/config ঝুঁকি ছড়িয়ে আছে।", "The same secret/config risk is spread across multiple files."),
    remediation: Ls("Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।", "Centralize the secret (secret manager) and rotate it."),
  },
};

/* ---------------- rule registry (plugin data) ---------------- */
export interface AnalyzerRule {
  id: string; category: string; severity: Severity; confidence: number;
  languages: SourceLanguage[] | "all";
  pattern: RegExp; title: LocalizedText; deepOnly?: boolean;
}

function R(
  id: string, languages: SourceLanguage[] | "all", category: string,
  severity: Severity, confidence: number, pattern: RegExp,
  en: string, bn: string,
): AnalyzerRule {
  return { id, languages, category, severity, confidence, pattern, title: Ls(bn, en) };
}

export const RULES: AnalyzerRule[] = [
  R("SRC-001", "all", "hardcoded-secret", "HIGH", 80,
    /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*['"][^'"]{6,}['"]/i,
    "Hardcoded secret assignment", "Hardcoded secret বসানো"),
  R("SRC-002", "all", "hardcoded-secret", "CRITICAL", 95,
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/,
    "Private/cloud key material in code", "Code-এ private/cloud key"),
  // PHP
  R("SRC-010", ["php"], "sql-injection", "HIGH", 75, /\b(?:mysql_query|mysqli_query|->query|->exec)\s*\([^)]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\.\s*\$|\{\$)/, "PHP SQL built from input", "PHP-তে input দিয়ে SQL"),
  R("SRC-011", ["php"], "command-injection", "HIGH", 75, /\b(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\([^)]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\.\s*\$)/, "PHP shell command from input", "PHP shell command-এ input"),
  R("SRC-012", ["php"], "code-injection", "CRITICAL", 85, /\b(?:eval|assert)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)|\bcreate_function\s*\(/, "PHP eval of input", "PHP eval-এ input"),
  R("SRC-014", ["php"], "unsafe-deserialization", "HIGH", 80, /\bunserialize\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)/, "PHP unserialize of input", "PHP unserialize-এ input"),
  R("SRC-015", ["php"], "xss", "HIGH", 70, /\b(?:echo|print)\b[^;]*\$_(?:GET|POST|REQUEST|COOKIE)/, "PHP unescaped echo of input", "PHP-তে escape ছাড়া echo"),
  R("SRC-016", ["php"], "file-upload", "HIGH", 70, /move_uploaded_file\s*\([^)]*\$_FILES/, "PHP file upload", "PHP file upload"),
  R("SRC-017", ["php"], "path-traversal", "HIGH", 75, /\b(?:include|require|include_once|require_once|fopen|readfile|file_get_contents)\s*\(?\s*[^;)]*\$_(?:GET|POST|REQUEST|COOKIE)/, "PHP file path from input", "PHP ফাইলের পথে input"),
  R("SRC-018", ["php"], "ssrf", "MEDIUM", 65, /\b(?:file_get_contents|curl_setopt)\s*\([^)]*\$_(?:GET|POST|REQUEST)/, "PHP server-side request to input URL", "PHP-তে input URL-এ request"),
  // JavaScript / TypeScript
  R("SRC-020", ["javascript", "typescript"], "code-injection", "HIGH", 80, /\beval\s*\(|\bnew\s+Function\s*\(/, "eval / new Function", "eval / new Function"),
  R("SRC-021", ["javascript", "typescript"], "xss", "HIGH", 75, /\.innerHTML\s*=\s*[^'"`;\s]|\bdocument\.write\s*\(|dangerouslySetInnerHTML/, "innerHTML assignment", "innerHTML-এ মান বসানো"),
  R("SRC-022", ["javascript", "typescript"], "sql-injection", "HIGH", 75, /\.(?:query|execute)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)/, "SQL string interpolation", "SQL-এ string জোড়া"),
  R("SRC-023", ["javascript", "typescript"], "command-injection", "HIGH", 75, /\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)/, "Shell command concatenation", "Shell command জোড়া দেওয়া"),
  R("SRC-024", ["javascript", "typescript"], "weak-crypto", "MEDIUM", 70, /Math\.random\s*\(\s*\)[^;\n]*(?:token|password|secret|otp|session)/i, "Math.random for token/password", "Token-এ Math.random"),
  R("SRC-025", ["javascript", "typescript"], "path-traversal", "MEDIUM", 65, /\bfs\.(?:readFile|createReadStream|sendFile)\w*\s*\([^)]*(?:req\.|request\.|params|query)/, "File path from request", "Request থেকে ফাইলের পথ"),
  R("SRC-026", ["javascript", "typescript"], "ssrf", "MEDIUM", 65, /\b(?:fetch|axios\.get|https?\.get)\s*\([^)]*(?:req\.|request\.|params|query)/, "Server fetch of user URL", "User URL-এ server fetch"),
  R("SRC-027", ["javascript", "typescript"], "weak-config", "HIGH", 80, /algorithms?\s*:\s*\[?\s*['"]none['"]|verify\s*:\s*false[^;\n]*jwt/i, "JWT none/verification off", "JWT none/যাচাই বন্ধ"),
  // Python
  R("SRC-030", ["python"], "sql-injection", "HIGH", 75, /\.execute\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*(?:%|\+)|\w+\s*%\s*\()/, "SQL f-string/format", "SQL-এ f-string/format"),
  R("SRC-031", ["python"], "command-injection", "HIGH", 80, /\b(?:os\.system|os\.popen)\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True/, "Shell command execution", "Shell দিয়ে command"),
  R("SRC-032", ["python"], "unsafe-deserialization", "HIGH", 85, /\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bmarshal\.loads?\s*\(/, "pickle/yaml.load", "pickle/yaml.load"),
  R("SRC-033", ["python"], "code-injection", "HIGH", 80, /\b(?:eval|exec)\s*\(\s*(?:input|request|sys\.argv|os\.environ)/, "eval/exec of input", "Input eval/exec"),
  R("SRC-035", ["python"], "weak-config", "MEDIUM", 85, /\bapp\.run\s*\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True/, "Debug mode enabled", "Debug mode চালু"),
  R("SRC-036", ["python"], "ssrf", "MEDIUM", 65, /\brequests\.(?:get|post)\s*\([^)]*(?:request\.|input|argv)/, "requests to user URL", "User URL-এ requests"),
  R("SRC-037", ["python"], "path-traversal", "MEDIUM", 65, /\bopen\s*\([^)]*(?:request\.|input\(|argv)/, "open() path from input", "open()-এর পথে input"),
  R("SRC-038", ["python"], "xss", "MEDIUM", 65, /\|\s*safe\b|Markup\s*\([^)]*(?:request|input)/, "Template |safe / Markup", "Template |safe / Markup"),
  // Shared weak crypto / TLS
  R("SRC-013", ["php", "javascript", "typescript", "python", "java", "kotlin", "csharp", "ruby", "go", "dart", "swift"], "weak-crypto", "MEDIUM", 85,
    /\b(?:md5|sha1)\s*\(\s*\$?(?:password|passwd|pwd)|\bhashlib\.(?:md5|sha1)\s*\(|createHash\(\s*['"](?:md5|sha1)['"]\)|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|Digest::(?:MD5|SHA1)|crypto\/(?:md5|sha1)|md5\.convert|sha1\.convert|CC_MD5|InsecureHashAlgorithm/i,
    "MD5/SHA1 usage", "MD5/SHA1 ব্যবহার"),
  R("SRC-034", ["python", "javascript", "typescript", "php", "go", "csharp", "dart", "java", "kotlin", "ruby", "swift"], "tls-verification", "MEDIUM", 90,
    /verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|InsecureSkipVerify\s*:\s*true|badCertificateCallback|ServerCertificateValidationCallback[^;\n]*=>\s*true|VERIFY_NONE|ssl_verify\s*[:=]\s*false/i,
    "TLS verification disabled", "TLS যাচাই বন্ধ"),
  // SQL
  R("SRC-040", ["sql"], "weak-config", "HIGH", 85, /\bDROP\s+(?:TABLE|DATABASE)\b|\bTRUNCATE\s+TABLE\b/i, "DROP/TRUNCATE", "DROP/TRUNCATE"),
  R("SRC-041", ["sql"], "weak-config", "MEDIUM", 80, /\bGRANT\s+ALL\b|\bINTO\s+OUTFILE\b|\bxp_cmdshell\b/i, "Excess privilege / shell SQL", "অতিরিক্ত ক্ষমতা/shell SQL"),
  R("SRC-042", ["sql"], "sql-injection", "MEDIUM", 65, /'\s*(?:OR|AND)\s+'?\d+'?\s*=\s*'?\d+|UNION\s+SELECT/i, "Injection-style SQL pattern", "Injection-জাতীয় SQL"),
  R("SRC-043", ["sql"], "weak-config", "MEDIUM", 70, /^\s*(?:DELETE\s+FROM|UPDATE)\s+\w+\s*;/i, "DELETE/UPDATE without WHERE", "WHERE ছাড়া DELETE/UPDATE"),
  // Java
  R("SRC-050", ["java"], "sql-injection", "HIGH", 75, /\b(?:executeQuery|executeUpdate|execute|prepareStatement)\s*\([^)]*(?:\+|String\.format)/, "Java SQL concatenation", "Java SQL জোড়া দেওয়া"),
  R("SRC-051", ["java"], "command-injection", "HIGH", 75, /Runtime\.getRuntime\(\)\.exec\s*\([^)]*(?:\+|getParameter)|new\s+ProcessBuilder\s*\([^)]*(?:\+|getParameter)/, "Java Runtime.exec from input", "Java Runtime.exec-এ input"),
  R("SRC-052", ["java"], "unsafe-deserialization", "HIGH", 85, /\bObjectInputStream\b|\breadObject\s*\(/, "Java native deserialization", "Java native deserialization"),
  R("SRC-053", ["java"], "xxe", "MEDIUM", 70, /DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|XMLReaderFactory/, "XML parser without visible XXE hardening", "XXE সুরক্ষা ছাড়া XML parser"),
  R("SRC-054", ["java"], "weak-crypto", "MEDIUM", 75, /Cipher\.getInstance\(\s*"(?:DES|RC4|AES\/ECB)|new\s+Random\s*\([^)]*\)[^;\n]*(?:token|password|otp)/i, "DES/ECB or weak Random", "DES/ECB বা দুর্বল Random"),
  R("SRC-055", ["java"], "tls-verification", "HIGH", 80, /HostnameVerifier|TrustManager|X509TrustManager/, "Custom TLS trust/hostname verifier — review", "Custom TLS verifier — যাচাই করুন"),
  R("SRC-056", ["java"], "path-traversal", "MEDIUM", 65, /new\s+File\s*\([^)]*(?:getParameter|getHeader|request)/, "File path from request", "Request থেকে File পথ"),
  R("SRC-058", ["java", "kotlin", "csharp"], "sql-injection", "HIGH", 75, /"(?:SELECT|INSERT INTO|UPDATE|DELETE FROM)[^"\n]*"\s*\+/i, "SQL string concatenation", "SQL string জোড়া দেওয়া"),
  R("SRC-057", ["java"], "xss", "MEDIUM", 65, /getWriter\(\)\.(?:print|write)\s*\([^)]*(?:getParameter|request)/, "Unescaped response write", "Escape ছাড়া response লেখা"),
  // Kotlin
  R("SRC-060", ["kotlin"], "sql-injection", "HIGH", 75, /\b(?:rawQuery|execSQL)\s*\([^)]*(?:\$|\+\s*\w)/, "Kotlin raw SQL interpolation", "Kotlin raw SQL-এ interpolation"),
  R("SRC-061", ["kotlin"], "command-injection", "HIGH", 75, /Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\(/, "Kotlin process execution", "Kotlin process চালানো"),
  R("SRC-062", ["kotlin"], "unsafe-deserialization", "HIGH", 85, /\bObjectInputStream\b|readObject\s*\(/, "Kotlin native deserialization", "Kotlin native deserialization"),
  R("SRC-063", ["kotlin"], "weak-crypto", "MEDIUM", 75, /Cipher\.getInstance\(\s*"(?:DES|RC4|AES\/ECB)|Random\.nextInt[^;\n]*(?:token|otp|password)/i, "DES/ECB or weak Random", "DES/ECB বা দুর্বল Random"),
  R("SRC-064", ["kotlin"], "weak-config", "MEDIUM", 70, /MODE_WORLD_(?:READABLE|WRITEABLE)|setJavaScriptEnabled\s*\(\s*true\s*\)/, "World-accessible storage / WebView JS", "World-accessible storage / WebView JS"),
  R("SRC-065", ["kotlin"], "path-traversal", "MEDIUM", 65, /\bFile\s*\([^)]*(?:intent|getStringExtra|request)/, "File path from intent/request", "Intent/request থেকে File পথ"),
  // C
  R("SRC-070", ["c", "cpp"], "unsafe-memory", "HIGH", 90, /\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(/, "Unsafe string function", "Unsafe string function"),
  R("SRC-071", ["c", "cpp"], "command-injection", "HIGH", 80, /\b(?:system|popen)\s*\([^)]*(?:argv|getenv|scanf|\+)/, "system() with external data", "system()-এ বাইরের data"),
  R("SRC-072", ["c", "cpp"], "unsafe-memory", "MEDIUM", 70, /\bscanf\s*\(\s*"%s"|scanf\s*\(\s*"[^"]*%s/, "scanf %s without width", "Width ছাড়া scanf %s"),
  R("SRC-073", ["c", "cpp"], "weak-crypto", "MEDIUM", 75, /\brand\s*\(\s*\)[^;\n]*(?:token|password|key|otp)|\bsrand\s*\(\s*time/i, "rand() for security value", "Security মানে rand()"),
  R("SRC-074", ["c", "cpp"], "weak-config", "MEDIUM", 80, /\bchmod\s*\([^)]*0?777|\bmktemp\s*\(|\btmpnam\s*\(/, "chmod 777 / unsafe temp file", "chmod 777 / unsafe temp"),
  R("SRC-075", ["cpp"], "command-injection", "HIGH", 75, /std::system\s*\([^)]*(?:\+|argv|getenv)/, "std::system with external data", "std::system-এ বাইরের data"),
  R("SRC-076", ["cpp"], "unsafe-memory", "MEDIUM", 65, /\bmemcpy\s*\([^)]*(?:strlen|sizeof\s*\(\s*\w+\s*\)\s*\))/, "memcpy size from strlen/sizeof pointer", "memcpy size-এ strlen/sizeof"),
  // Rust
  R("SRC-080", ["rust"], "unsafe-memory", "MEDIUM", 70, /\bunsafe\s*\{/, "unsafe block — review manually", "unsafe block — হাতে যাচাই করুন"),
  R("SRC-081", ["rust"], "command-injection", "HIGH", 80, /Command::new\(\s*"(?:sh|bash|cmd)"\s*\)[^;]*-c/, "Shell command via sh -c", "sh -c দিয়ে command"),
  R("SRC-082", ["rust"], "unsafe-memory", "HIGH", 85, /\btransmute\s*(?:::|<|\()|from_raw_parts|set_len\s*\(/, "transmute / raw parts", "transmute / raw parts"),
  R("SRC-083", ["rust"], "tls-verification", "HIGH", 90, /danger_accept_invalid_certs\s*\(\s*true\s*\)|danger_accept_invalid_hostnames/, "Invalid TLS certs accepted", "ভুল TLS cert গ্রহণ"),
  R("SRC-084", ["rust"], "sql-injection", "HIGH", 75, /\bformat!\s*\([^)]*(?:SELECT|INSERT|UPDATE|DELETE)[^)]*\{/i, "SQL built with format!", "format! দিয়ে SQL"),
  R("SRC-085", ["rust"], "weak-config", "LOW", 60, /\.unwrap\s*\(\s*\)|\.expect\s*\(/, "unwrap/expect can panic on bad input", "unwrap/expect-এ panic হতে পারে"),
  // Go
  R("SRC-090", ["go"], "sql-injection", "HIGH", 75, /\b(?:Query|QueryRow|Exec)\s*\(\s*fmt\.Sprintf|\bSprintf\s*\([^)]*(?:SELECT|INSERT|UPDATE|DELETE)/i, "SQL via fmt.Sprintf", "fmt.Sprintf দিয়ে SQL"),
  R("SRC-091", ["go"], "command-injection", "HIGH", 80, /exec\.Command\(\s*"(?:sh|bash|cmd)"\s*,\s*"-c"/, "Shell command via sh -c", "sh -c দিয়ে command"),
  R("SRC-092", ["go"], "weak-crypto", "MEDIUM", 75, /math\/rand|rand\.Intn[^;\n]*(?:token|otp|password)/i, "math/rand for security value", "Security মানে math/rand"),
  R("SRC-093", ["go"], "xss", "HIGH", 80, /template\.HTML\s*\(|text\/template/, "Unescaped HTML template", "Escape ছাড়া HTML template"),
  R("SRC-094", ["go"], "path-traversal", "MEDIUM", 65, /\b(?:os\.ReadFile|ioutil\.ReadFile|os\.Open)\s*\([^)]*(?:r\.|request|FormValue|URL\.Query)/, "File path from request", "Request থেকে ফাইলের পথ"),
  R("SRC-095", ["go"], "unsafe-deserialization", "MEDIUM", 65, /gob\.NewDecoder|xml\.Unmarshal[^;\n]*request/, "gob/XML decode of external data", "বাইরের data gob/XML decode"),
  // Ruby
  R("SRC-100", ["ruby"], "code-injection", "HIGH", 85, /\beval\s*\(|instance_eval|class_eval\s*\(/, "Ruby eval", "Ruby eval"),
  R("SRC-101", ["ruby"], "command-injection", "HIGH", 80, /\bsystem\s*\([^)]*#\{|`[^`]*#\{|\bexec\s*\([^)]*#\{/, "Shell command interpolation", "Shell command-এ interpolation"),
  R("SRC-102", ["ruby"], "sql-injection", "HIGH", 75, /\.(?:where|find_by_sql)\s*\(\s*"[^"]*#\{/, "ActiveRecord SQL interpolation", "ActiveRecord SQL interpolation"),
  R("SRC-103", ["ruby"], "unsafe-deserialization", "HIGH", 85, /Marshal\.load|YAML\.load\s*\(/, "Marshal/YAML load", "Marshal/YAML load"),
  R("SRC-104", ["ruby"], "xss", "MEDIUM", 70, /\.html_safe\b|\braw\s*\(/, "html_safe / raw output", "html_safe / raw output"),
  R("SRC-105", ["ruby"], "ssrf", "MEDIUM", 65, /\bopen\s*\([^)]*(?:params|request)|URI\.open\s*\([^)]*params/, "open() of user URL", "User URL open()"),
  // C#
  R("SRC-110", ["csharp"], "sql-injection", "HIGH", 75, /new\s+SqlCommand\s*\([^)]*(?:\+|\$")|CommandText\s*=\s*\$?"/, "SqlCommand concatenation", "SqlCommand জোড়া দেওয়া"),
  R("SRC-111", ["csharp"], "command-injection", "HIGH", 75, /Process\.Start\s*\([^)]*(?:\+|Request)/, "Process.Start from input", "Process.Start-এ input"),
  R("SRC-112", ["csharp"], "unsafe-deserialization", "HIGH", 90, /\bBinaryFormatter\b|NetDataContractSerializer|LosFormatter/, "BinaryFormatter deserialization", "BinaryFormatter deserialization"),
  R("SRC-113", ["csharp"], "weak-crypto", "MEDIUM", 80, /\b(?:MD5|SHA1|DES|RC2)\.Create\s*\(|new\s+Random\s*\([^)]*\)[^;\n]*(?:token|password|otp)/i, "Weak crypto/Random", "দুর্বল crypto/Random"),
  R("SRC-114", ["csharp"], "xss", "MEDIUM", 70, /Response\.Write\s*\([^)]*Request|@Html\.Raw\s*\(/, "Unescaped response / Html.Raw", "Escape ছাড়া response / Html.Raw"),
  R("SRC-115", ["csharp"], "xxe", "MEDIUM", 70, /XmlDocument|XmlReader\.Create/, "XML parser — check DTD settings", "XML parser — DTD যাচাই করুন"),
  // Swift
  R("SRC-120", ["swift"], "tls-verification", "HIGH", 80, /didReceive\s+challenge|serverTrust|SecTrustEvaluate/, "Custom TLS challenge handling — review", "Custom TLS handling — যাচাই করুন"),
  R("SRC-121", ["swift"], "code-injection", "MEDIUM", 70, /evaluateJavaScript\s*\([^)]*(?:\+|\\\()/, "evaluateJavaScript interpolation", "evaluateJavaScript interpolation"),
  R("SRC-122", ["swift"], "unsafe-deserialization", "MEDIUM", 70, /NSKeyedUnarchiver\.unarchiveObject|unarchivedObject\s*\(/, "NSKeyedUnarchiver", "NSKeyedUnarchiver"),
  R("SRC-123", ["swift"], "weak-crypto", "MEDIUM", 80, /CC_MD5|CC_SHA1|arc4random[^;\n]*(?:token|password|otp)/i, "MD5/SHA1 or weak random", "MD5/SHA1 বা দুর্বল random"),
  R("SRC-124", ["swift"], "weak-config", "MEDIUM", 70, /NSAllowsArbitraryLoads|allowsArbitraryLoads\s*=\s*true/, "Arbitrary loads allowed (ATS off)", "Arbitrary loads চালু (ATS বন্ধ)"),
  // Dart
  R("SRC-130", ["dart"], "command-injection", "HIGH", 80, /Process\.(?:run|start)\s*\([^)]*shell\s*:\s*true/, "Process with shell:true", "shell:true দিয়ে Process"),
  R("SRC-131", ["dart"], "sql-injection", "HIGH", 75, /\brawQuery\s*\([^)]*(?:\$|\+\s*\w)|rawInsert\s*\([^)]*\$/, "rawQuery interpolation", "rawQuery interpolation"),
  R("SRC-132", ["dart"], "tls-verification", "HIGH", 90, /badCertificateCallback\s*=\s*\([^)]*\)\s*=>\s*true/, "badCertificateCallback accepts all", "সব certificate গ্রহণ"),
  R("SRC-133", ["dart"], "weak-crypto", "MEDIUM", 75, /\bmd5\.convert|\bsha1\.convert|Random\s*\(\s*\)[^;\n]*(?:token|otp|password)/i, "MD5/SHA1 or weak Random", "MD5/SHA1 বা দুর্বল Random"),
  R("SRC-134", ["dart"], "xss", "MEDIUM", 65, /innerHtml\s*=|setInnerHtml\s*\(/, "innerHtml assignment", "innerHtml-এ মান"),
  // Bash / Shell
  R("SRC-140", ["bash"], "dangerous-shell", "CRITICAL", 90, /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash)\b/, "Pipe download into shell", "Download pipe করে shell-এ"),
  R("SRC-141", ["bash"], "dangerous-shell", "HIGH", 85, /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:\/|\$|\*|~)/, "Recursive force delete", "Recursive force delete"),
  R("SRC-142", ["bash"], "code-injection", "HIGH", 80, /\beval\s+["$]/, "eval in shell script", "Shell script-এ eval"),
  R("SRC-143", ["bash"], "weak-config", "MEDIUM", 85, /\bchmod\s+(?:-R\s+)?0?777\b/, "chmod 777", "chmod 777"),
  R("SRC-144", ["bash"], "dangerous-shell", "HIGH", 85, /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|\bdd\s+[^;\n]*of=\/dev\/|\bmkfs(?:\.\w+)?\s+\/dev\//, "Fork bomb / disk overwrite", "Fork bomb / disk overwrite"),
  R("SRC-145", ["bash"], "dangerous-shell", "MEDIUM", 70, /\b(?:curl|wget)\s+[^;\n]*http:\/\//, "Plain-HTTP download", "Plain HTTP download"),
  R("SRC-146", ["bash"], "command-injection", "MEDIUM", 65, /\b(?:nc|netcat)\b[^;\n]*\s-e\b|\bbash\s+-i\s+>&\s*\/dev\/tcp\//, "Reverse-shell pattern", "Reverse-shell pattern"),
];

export interface AnalyzerPlugin {
  languageId: SourceLanguage;
  extensions: string[];
  version: string;
  status: "implemented" | "experimental" | "unsupported";
  method: string;
  ruleCount: number;
}

const EXTENSIONS: Record<string, string[]> = {
  python: [".py"], javascript: [".js", ".mjs", ".cjs", ".jsx"],
  typescript: [".ts", ".tsx"], java: [".java"], kotlin: [".kt", ".kts"],
  c: [".c", ".h"], cpp: [".cpp", ".cc", ".cxx", ".hpp"], rust: [".rs"],
  go: [".go"], php: [".php"], ruby: [".rb", ".erb", ".rake", ".gemspec"], csharp: [".cs"],
  swift: [".swift"], dart: [".dart"], sql: [".sql"],
  bash: [".sh", ".bash", ".zsh"],
};

export const ANALYZER_REGISTRY: AnalyzerPlugin[] = ALL_LANGUAGES.map((languageId) => ({
  languageId,
  extensions: EXTENSIONS[languageId] ?? [],
  version: ANALYZER_VERSION,
  status: "implemented",
  method: languageId === "java"
    ? "Java lexer + recursive-descent AST + taint + Spring/dependency analysis (Phase 42)"
    : languageId === "kotlin"
      ? "Kotlin lexer + recursive-descent AST + taint + Android manifest/source analysis (Phase 43)"
      : languageId === "javascript" || languageId === "typescript"
        ? "JS/TS lexer + recursive-descent/Pratt AST + taint + framework/npm analysis (Phase 44)"
        : languageId === "python"
          ? "Python lexer + recursive-descent/Pratt AST + taint + Django/Flask/FastAPI/dependency analysis (Phase 45)"
          : languageId === "php"
            ? "PHP lexer + recursive-descent/Pratt AST + taint + Laravel/Symfony/WordPress/Composer analysis (Phase 46)"
            : languageId === "go"
              ? "Go lexer + recursive-descent/Pratt AST + flow-sensitive data-flow (SSA-like) + taint + net/http/Gin/Echo/Fiber/go.mod analysis (Phase 47)"
              : languageId === "c" || languageId === "cpp"
                ? "C/C++ lexer + bounded preprocessor + recursive-descent/Pratt AST + memory-lifecycle/buffer/taint data-flow + concurrency/JNI/build-hardening analysis (Phase 48); own parser, not Clang"
                : languageId === "rust"
                  ? "Rust lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow + unsafe/FFI/concurrency audit + framework/Cargo analysis (Phase 49); own parser, not rustc HIR/MIR"
                  : languageId === "csharp"
                    ? "C# lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow + ASP.NET Core/EF Core/ADO.NET/Dapper + NuGet/config analysis (Phase 50); own parser, not Roslyn"
                    : languageId === "swift"
                      ? "Swift lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow + iOS/macOS config (ATS/Keychain/WKWebView) + SPM/CocoaPods/Carthage/Xcode analysis (Phase 51); own parser, not SwiftSyntax/SourceKit"
                      : languageId === "dart"
                        ? "Dart lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow + Flutter platform config (AndroidManifest/Info.plist/WebView/channels/Firebase) + pub/Gradle/CocoaPods analysis (Phase 52); own parser, not Dart Analyzer"
                        : languageId === "ruby"
                          ? "Ruby lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow + Rails/Sinatra/Hanami/Grape/Roda/Rack + ERB template + Gemfile/Gemfile.lock/gemspec analysis (Phase 53); own parser, not Prism/Ripper/RubyVM"
                          : languageId === "sql"
                            ? "SQL lexer + recursive-descent/Pratt dialect-aware AST (PostgreSQL/MySQL/MariaDB-subset/SQLite/T-SQL/Oracle) + privilege/config/migration/backup analysis (Phase 54); own parser, not libpg_query/sqlglot/JSqlParser; SQL never executed, no database connection"
                            : languageId === "bash"
                              ? "Bash/POSIX lexer + recursive-descent AST with per-expansion quoting context + flow-sensitive variable/taint tracking + download/install/source inventory (Phase 55); own parser, not ShellCheck/tree-sitter-bash/mvdan-sh; scripts never executed"
                              : "token-aware pattern + taint-lite (deep); not full AST",
  ruleCount: languageId === "java"
    ? JAVA_RULES.length
    : languageId === "kotlin"
      ? KOTLIN_RULES.length
      : languageId === "javascript" || languageId === "typescript"
        ? JSTS_RULES.length
        : languageId === "python"
          ? PYTHON_RULES.length
          : languageId === "php"
            ? PHP_RULES.length
            : languageId === "go"
              ? GO_RULES.length
              : languageId === "c" || languageId === "cpp"
                ? CXX_RULES.length
                : languageId === "rust"
                  ? RUST_RULES.length
                  : languageId === "csharp"
                    ? CSHARP_RULES.length
                    : languageId === "swift"
                      ? SWIFT_RULES.length
                      : languageId === "dart"
                        ? DART_RULES.length
                        : languageId === "ruby"
                          ? RUBY_RULES.length
                          : languageId === "sql"
                            ? SQL_RULES.length
                            : languageId === "bash"
                              ? BASH_RULES.length
      : RULES.filter(
      (r) => r.languages === "all" || r.languages.includes(languageId),
    ).length,
}));

export const MAX_SOURCE_BYTES = 512 * 1024;
export const MAX_FILES = 200;
export const MAX_TOTAL_BYTES = 20 * 1024 * 1024;
const MAX_FINDINGS = 500;

/* ---------------- comment stripping (token-aware lite) ---------------- */
function stripComments(code: string, language: SourceLanguage): string {
  // Replace comment text with spaces, preserving line/column positions.
  // String literals are kept (secrets live there); this is a heuristic
  // tokenizer, not a full parser — documented as such.
  const hashComment = ["python", "ruby", "bash", "php"].includes(language);
  const lines = code.split("\n");
  let inBlock = false;
  return lines.map((line) => {
    let out = "";
    let i = 0;
    let quote = "";
    while (i < line.length) {
      const two = line.slice(i, i + 2);
      if (inBlock) {
        if (two === "*/") { inBlock = false; out += "  "; i += 2; }
        else { out += " "; i++; }
        continue;
      }
      const ch = line[i];
      if (quote) {
        out += ch;
        if (ch === "\\" && language !== "sql") { out += line[i + 1] ?? ""; i += 2; continue; }
        if (ch === quote) quote = "";
        i++; continue;
      }
      if (ch === "'" || ch === '"' || ch === "`") { quote = ch; out += ch; i++; continue; }
      if (two === "/*" && language !== "sql") { inBlock = true; out += "  "; i += 2; continue; }
      if (two === "//" && !["python", "ruby", "bash", "sql"].includes(language)) {
        out += " ".repeat(line.length - i); break;
      }
      if (ch === "#" && hashComment && (i === 0 || /\s/.test(line[i - 1]))) {
        out += " ".repeat(line.length - i); break;
      }
      if (two === "--" && language === "sql") { out += " ".repeat(line.length - i); break; }
      out += ch; i++;
    }
    return out;
  }).join("\n");
}

/* ---------------- taint-lite (Deep mode) ---------------- */
const TAINT_SOURCES: Partial<Record<SourceLanguage, RegExp>> = {
  php: /\$_(?:GET|POST|REQUEST|COOKIE|FILES)/,
  javascript: /\breq(?:uest)?\.(?:body|query|params|headers)\b/,
  typescript: /\breq(?:uest)?\.(?:body|query|params|headers)\b/,
  python: /\brequest\.(?:args|form|json|values|data)\b|\binput\s*\(/,
  java: /\bgetParameter\s*\(|\bgetHeader\s*\(/,
  kotlin: /\bgetStringExtra\s*\(|\bgetParameter\s*\(/,
  go: /\bFormValue\s*\(|\bURL\.Query\s*\(\)/,
  ruby: /\bparams\s*\[/,
  csharp: /\bRequest\.(?:Query|Form|Params)\b/,
  dart: /\brequest\.uri\.queryParameters\b/,
  bash: /\$\{?[1-9@*]\}?|\bread\s+\w+/,
};
const TAINT_SINKS: Partial<Record<SourceLanguage, RegExp>> = {
  php: /\b(?:mysql_query|mysqli_query|shell_exec|exec|system|eval|echo|unserialize)\b|->(?:query|exec)\s*\(/,
  javascript: /\b(?:eval|exec|execSync)\s*\(|\.innerHTML\s*=|\.(?:query|execute)\s*\(/,
  typescript: /\b(?:eval|exec|execSync)\s*\(|\.innerHTML\s*=|\.(?:query|execute)\s*\(/,
  python: /\b(?:eval|exec|os\.system)\s*\(|\.execute\s*\(/,
  java: /\b(?:executeQuery|executeUpdate|exec)\s*\(/,
  kotlin: /\b(?:rawQuery|execSQL|exec)\s*\(/,
  go: /\b(?:Query|Exec)\s*\(|exec\.Command\s*\(/,
  ruby: /\b(?:eval|system|exec)\s*\(|\.(?:where|find_by_sql)\s*\(\s*"[^"]*#\{/,
  csharp: /\bSqlCommand\b|Process\.Start\s*\(/,
  dart: /\brawQuery\s*\(|Process\.(?:run|start)\s*\(/,
  bash: /\beval\b|\brm\s+-[a-z]*r/,
};

function taintFindings(
  lines: string[], language: SourceLanguage, filename: string,
): FindingSpec[] {
  const source = TAINT_SOURCES[language];
  const sink = TAINT_SINKS[language];
  if (!source || !sink) return [];
  const tainted = new Map<string, number>();
  const specs: FindingSpec[] = [];
  lines.forEach((line, idx) => {
    const assign = line.match(/(?:^|[\s;{])(\$?\w+)\s*(?::=|=)\s*(.+)$/);
    if (assign && source.test(assign[2])) tainted.set(assign[1], idx + 1);
    else if (assign) {
      for (const name of tainted.keys()) {
        if (new RegExp(`\\b${name.replace("$", "\\$")}\\b`).test(assign[2])) {
          tainted.set(assign[1], tainted.get(name)!);
          break;
        }
      }
    }
    if (sink.test(line)) {
      if (source.test(line)) {
        specs.push(taintSpec(filename, language, idx + 1, line, idx + 1));
      } else {
        for (const [name, srcLine] of tainted) {
          if (new RegExp(`\\b${name.replace("$", "\\$")}\\b`).test(line)) {
            specs.push(taintSpec(filename, language, idx + 1, line, srcLine));
            break;
          }
        }
      }
    }
  });
  return specs;
}

function taintSpec(
  filename: string, language: SourceLanguage, line: number,
  text: string, sourceLine: number,
): FindingSpec {
  return {
    id: "SRC-TAINT", ruleId: "SRC-TAINT", category: "taint-flow",
    severity: "HIGH", confidence: 70, language,
    analyzerVersion: ANALYZER_VERSION,
    referenceValue: filename, line,
    column: Math.max(1, text.search(/\S/) + 1),
    evidence: redact(text.trim()).slice(0, 300),
    explanation: Ls(
      `${CATEGORY["taint-flow"].explanation.bn} (source লাইন ${sourceLine} → sink লাইন ${line})`,
      `${CATEGORY["taint-flow"].explanation.en} (source line ${sourceLine} -> sink line ${line})`,
    ),
    remediation: CATEGORY["taint-flow"].remediation,
  };
}

/* ---------------- single-file analysis ---------------- */
export interface SourceFileInput { name: string; text: string }

function analyzeOne(
  code: string, language: SourceLanguage, filename: string, mode: ScanMode,
  javaOptions: JavaOptions = {}, kotlinOptions: KotlinOptions = {},
  jsOptions: JsOptions = {}, pyOptions: PyOptions = {},
  phpOptions: PhpOptions = {}, goOptions: GoOptions = {},
  cxxOptions: CxxOptions = {}, rustOptions: RustOptions = {},
  csharpOptions: CsharpOptions = {}, swiftOptions: SwiftOptions = {},
  dartOptions: DartOptions = {},
  rubyOptions: RubyOptions = {},
  sqlOptions: SqlOptions = {}, bashOptions: BashOptions = {},
): FindingSpec[] {
  if (language === "bash") {
    const name = isBashSourceFile(filename) ? filename
      : filename + ".sh";
    const { specs, units } = analyzeBashSpecs(
      [{ filename: name, code }], bashOptions);
    const unit = units[0];
    const parseFailed = !!unit && unit.declarations === 0 &&
      unit.diagnostics.length > 0;
    if (!parseFailed) return specs;
    const covered = new Set(specs.map(
      (s) => `${s.ruleId}|${s.line}`));
    const fallback = analyzeTokenRules(code, language,
      filename, mode)
      .filter((f) => !covered.has(`${f.ruleId}|${f.line}`))
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "sql") {
    // Database config text (pg_hba.conf, my.cnf, compose...)
    // analyzed as config, never as SQL statements.
    if (isSqlConfigFile(filename) && !isSqlSourceFile(filename)) {
      return analyzeSqlConfigSpecs(
        [{ filename, code }], sqlOptions);
    }
    const name = isSqlSourceFile(filename) ? filename
      : filename + ".sql";
    const { specs, units } = analyzeSqlSpecs(
      [{ filename: name, code }], sqlOptions);
    const unit = units[0];
    const parseFailed = !!unit && unit.declarations === 0 &&
      unit.diagnostics.length > 0;
    if (!parseFailed) return specs;
    const covered = new Set(specs.map(
      (s) => `${s.ruleId}|${s.line}`));
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .filter((f) => !covered.has(`${f.ruleId}|${f.line}`))
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "ruby") {
    const name = isRubySourceFile(filename) ? filename
      : filename + ".rb";
    const { specs, units } = analyzeRubySpecs(
      [{ filename: name, code }], rubyOptions);
    const unit = units[0];
    const parseFailed = !!unit && unit.declarations === 0 &&
      unit.diagnostics.some((d) =>
        d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "dart") {
    const name = isDartSourceFile(filename) ? filename
      : filename + ".dart";
    const { specs, units } = analyzeDartSpecs(
      [{ filename: name, code }], dartOptions);
    const unit = units[0];
    const parseFailed = !!unit && unit.declarations === 0 &&
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "swift") {
    const name = isSwiftSourceFile(filename) ? filename
      : filename + ".swift";
    const { specs, units } = analyzeSwiftSpecs(
      [{ filename: name, code }], swiftOptions);
    const unit = units[0];
    const parseFailed = !!unit && unit.declarations === 0 &&
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "csharp") {
    const name = isCsharpSourceFile(filename) ? filename
      : filename + ".cs";
    const { specs, units } = analyzeCsharpSpecs(
      [{ filename: name, code }], csharpOptions);
    const unit = units[0];
    const parseFailed = !!unit && unit.declarations === 0 &&
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "rust") {
    const name = isRustSourceFile(filename) ? filename : filename + ".rs";
    const { specs, units } = analyzeRustSpecs(
      [{ filename: name, code }], rustOptions);
    const unit = units[0];
    const parseFailed = !!unit && unit.declarations === 0 &&
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "c" || language === "cpp") {
    const name = isCxxSourceFile(filename) ? filename
      : filename + (language === "c" ? ".c" : ".cpp");
    const { specs, units } = analyzeCxxSpecs(
      [{ name, text: code }], { ...cxxOptions, language });
    const unit = units[0];
    const parseFailed = !!unit && unit.functions.length === 0 &&
      unit.globals.length === 0 && unit.classes.length === 0 &&
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    const normalized = specs.map((f) => ({ ...f, language }));
    if (!parseFailed) return normalized;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...normalized, ...fallback];
  }
  if (language === "go") {
    const name = /\.go$/i.test(filename) ? filename : filename + ".go";
    const { specs, units } = analyzeGoSpecs(
      [{ name, text: code }], goOptions);
    const unit = units[0];
    const parseFailed = !!unit && unit.declarations === 0 &&
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "php") {
    const name = /\.(php|blade\.php|twig)$/i.test(filename) ||
        isPhpConfigFile(filename) ? filename : filename + ".php";
    const { specs, units } = analyzePhpSpecs(
      [{ name, text: code }], phpOptions);
    const unit = units[0];
    const parseFailed = !!unit &&
      unit.diagnostics.some((d) => d.message.includes("parser recovery")) &&
      unit.declarations === 0 && unit.program.children.length <= 1;
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "python") {
    const name = /\.py$/i.test(filename) ? filename : filename + ".py";
    const { specs, units } = analyzePythonSpecs(
      [{ name, text: code }], pyOptions);
    const unit = units[0];
    const parseFailed = !unit ||
      (unit.declarations === 0 && unit.program.children.length === 0) ||
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "javascript" || language === "typescript") {
    const name = /\.(mjs|cjs|jsx|tsx?|js)$/i.test(filename)
      ? filename
      : filename + (language === "typescript" ? ".ts" : ".js");
    const { specs, units } = analyzeJsSpecs(
      [{ name, text: code }], jsOptions);
    const unit = units[0];
    const parseFailed = !unit ||
      (unit.declarations === 0 && unit.program.children.length === 0) ||
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "kotlin") {
    const { specs, units } = analyzeKotlinSpecs(
      [{ name: filename, text: code }], kotlinOptions);
    const unit = units[0];
    const parseFailed = !unit ||
      (unit.declarations.length === 0 &&
        unit.diagnostics.some((d) => d.message.includes("parser recovery")));
    if (!parseFailed) return specs;
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  if (language === "java") {
    const { specs, units } = analyzeJavaSpecs(
      [{ name: filename, text: code }], javaOptions);
    const unit = units[0];
    const parseFailed = !unit || unit.types.length === 0 ||
      unit.diagnostics.some((d) => d.message.includes("parser recovery"));
    if (!parseFailed) return specs;
    // Clearly-labelled token-pattern fallback for unparseable files.
    const fallback = analyzeTokenRules(code, language, filename, mode)
      .map((f) => ({
        ...f,
        explanation: {
          bn: `[Token-pattern fallback — AST parse ব্যর্থ] ${f.explanation.bn}`,
          en: `[Token-pattern fallback — AST parse failed] ${f.explanation.en}`,
        },
      }));
    return [...specs, ...fallback];
  }
  return analyzeTokenRules(code, language, filename, mode);
}

function analyzeTokenRules(
  code: string, language: SourceLanguage, filename: string, mode: ScanMode,
): FindingSpec[] {
  const stripped = stripComments(code, language);
  const lines = stripped.split(/\r?\n/);
  const originalLines = code.split(/\r?\n/);
  const specs: FindingSpec[] = [];
  for (const rule of RULES) {
    if (rule.languages !== "all" && !rule.languages.includes(language)) continue;
    lines.forEach((line, idx) => {
      const match = rule.pattern.exec(line);
      if (!match) return;
      specs.push({
        id: rule.id, ruleId: rule.id, category: rule.category,
        severity: rule.severity, confidence: rule.confidence,
        language, analyzerVersion: ANALYZER_VERSION,
        referenceValue: filename, line: idx + 1,
        column: match.index + 1,
        evidence: redact((originalLines[idx] ?? line).trim()).slice(0, 300),
        explanation: Ls(
          `${rule.title.bn}। ${CATEGORY[rule.category].explanation.bn}`,
          `${rule.title.en}. ${CATEGORY[rule.category].explanation.en}`,
        ),
        remediation: CATEGORY[rule.category].remediation,
      });
    });
  }
  if (mode === "deep") specs.push(...taintFindings(lines, language, filename));
  return specs;
}

export function analyzeSource(
  code: string, language: SourceLanguage, filename = "pasted-code",
  mode: ScanMode = "deep", javaOptions: JavaOptions = {},
  kotlinOptions: KotlinOptions = {}, jsOptions: JsOptions = {},
  pyOptions: PyOptions = {}, phpOptions: PhpOptions = {},
  goOptions: GoOptions = {}, cxxOptions: CxxOptions = {},
  rustOptions: RustOptions = {}, csharpOptions: CsharpOptions = {},
  swiftOptions: SwiftOptions = {}, dartOptions: DartOptions = {},
  rubyOptions: RubyOptions = {}, sqlOptions: SqlOptions = {},
  bashOptions: BashOptions = {},
): AnalysisResult {
  if (!code.trim()) throw new Error("empty");
  if (new TextEncoder().encode(code).length > MAX_SOURCE_BYTES) throw new Error("too-large");
  if (!SUPPORTED.includes(language)) throw new Error("unsupported-language");
  if (mode === "dependency") {
    return analyzeDependencies([{ name: filename, text: code }]);
  }
  const specs = dedupe(analyzeOne(
    code, language, filename, mode, javaOptions, kotlinOptions, jsOptions,
    pyOptions, phpOptions, goOptions, cxxOptions, rustOptions,
    csharpOptions, swiftOptions, dartOptions, rubyOptions,
    sqlOptions, bashOptions));
  return makeResult("web-source", { kind: "source", value: filename }, specs, {
    language, mode,
    lineCount: String(code.split(/\r?\n/).length),
    method: language === "java"
      ? "Java AST + taint (Phase 42); CONFIRMED/POTENTIAL evidence"
      : language === "kotlin"
        ? "Kotlin AST + taint + Android analysis (Phase 43); CONFIRMED/POTENTIAL evidence"
        : language === "javascript" || language === "typescript"
          ? "JS/TS AST + taint + framework analysis (Phase 44); CONFIRMED/POTENTIAL evidence"
          : language === "python"
            ? "Python AST + taint + Django/Flask/FastAPI analysis (Phase 45); CONFIRMED/POTENTIAL evidence"
            : language === "php"
              ? "PHP AST + taint + Laravel/Symfony/WordPress analysis (Phase 46); CONFIRMED/POTENTIAL evidence"
              : language === "go"
                ? "Go AST + flow-sensitive data-flow (SSA-like) + taint + net/http/Gin/Echo/Fiber analysis (Phase 47); CONFIRMED/POTENTIAL evidence"
                : language === "c" || language === "cpp"
                  ? "C/C++ AST + memory-lifecycle/buffer/taint data-flow + concurrency/JNI/build-hardening analysis (Phase 48, own parser not Clang); CONFIRMED/POTENTIAL evidence"
                  : language === "rust"
                    ? "Rust AST + flow-sensitive AST data-flow + unsafe/FFI/concurrency audit + framework/Cargo analysis (Phase 49, own parser not rustc HIR/MIR); CONFIRMED/POTENTIAL evidence; unsafe presence alone is INFO inventory"
                    : language === "csharp"
                      ? "C# AST + flow-sensitive AST data-flow + ASP.NET Core/EF Core/ADO.NET/Dapper + NuGet/config analysis (Phase 50, own parser not Roslyn); CONFIRMED/POTENTIAL evidence"
                      : language === "swift"
                        ? "Swift AST + flow-sensitive AST data-flow + iOS/macOS config (ATS/Keychain/WKWebView/LocalAuthentication) + SPM/CocoaPods/Carthage/Xcode analysis (Phase 51, own parser not SwiftSyntax/SourceKit); CONFIRMED/POTENTIAL evidence"
                        : language === "dart"
                          ? "Dart AST + flow-sensitive AST data-flow + Flutter platform config (AndroidManifest/network config/Info.plist/entitlements/WebView/channels/Firebase) + pub/Gradle/CocoaPods analysis (Phase 52, own parser not Dart Analyzer); CONFIRMED/POTENTIAL evidence; Firebase public client config is INFO only"
                          : language === "ruby"
                            ? "Ruby AST + flow-sensitive AST data-flow + Rails/Sinatra/Hanami/Grape/Roda/Rack + ERB templates + gem supply chain (Phase 53, own parser not Prism/Ripper/RubyVM); CONFIRMED/POTENTIAL evidence; credentials.yml.enc is encrypted and safe, master.key is not"
                            : language === "sql"
                              ? "SQL dialect-aware AST (PostgreSQL/MySQL/MariaDB-subset/SQLite/T-SQL/Oracle) + privilege/config/migration/backup analysis (Phase 54, own parser not libpg_query/sqlglot/JSqlParser); CONFIRMED/POTENTIAL/OBSERVATION evidence; SQL never executed, no database connection"
                              : language === "bash"
                                ? "Bash/POSIX AST with per-expansion quoting context + flow-sensitive variable/taint tracking + download/install/source inventory (Phase 55, own parser not ShellCheck/tree-sitter-bash/mvdan-sh); CONFIRMED/POTENTIAL/OBSERVATION evidence; scripts never executed"
                                : "token-aware pattern + taint-lite (deep); not full AST",
    ...(language === "java" ? { javaRules: String(JAVA_RULES.length) } : {}),
    ...(language === "kotlin"
      ? { kotlinRules: String(KOTLIN_RULES.length) } : {}),
    ...(language === "javascript" || language === "typescript"
      ? { jstsRules: String(JSTS_RULES.length) } : {}),
    ...(language === "python"
      ? { pythonRules: String(PYTHON_RULES.length) } : {}),
    ...(language === "php"
      ? { phpRules: String(PHP_RULES.length) } : {}),
    ...(language === "go"
      ? { goRules: String(GO_RULES.length) } : {}),
    ...(language === "c" || language === "cpp"
      ? { cxxRules: String(CXX_RULES.length) } : {}),
    ...(language === "csharp"
      ? { csharpRules: String(CSHARP_RULES.length),
          ...csharpSourceDetails(code,
            isCsharpSourceFile(filename) ? filename : filename + ".cs",
            csharpOptions) }
      : {}),
    ...(language === "swift"
      ? { swiftRules: String(SWIFT_RULES.length),
          ...swiftSourceDetails(code,
            isSwiftSourceFile(filename) ? filename : filename + ".swift",
            swiftOptions) }
      : {}),
    ...(language === "dart"
      ? { dartRules: String(DART_RULES.length),
          ...dartSourceDetails(code,
            isDartSourceFile(filename) ? filename : filename + ".dart",
            dartOptions) }
      : {}),
    ...(language === "ruby"
      ? { rubyRules: String(RUBY_RULES.length),
          ...rubySourceDetails(code,
            isRubySourceFile(filename) ? filename : filename + ".rb",
            rubyOptions) }
      : {}),
    ...(language === "sql"
      ? { sqlRules: String(SQL_RULES.length),
          ...(isSqlConfigFile(filename) &&
              !isSqlSourceFile(filename)
            ? { sqlConfig: filename }
            : sqlSourceDetails(code,
                isSqlSourceFile(filename) ? filename
                  : filename + ".sql",
                sqlOptions)) }
      : {}),
    ...(language === "bash"
      ? { bashRules: String(BASH_RULES.length),
          ...bashSourceDetails(code,
            isBashSourceFile(filename) ? filename
              : filename + ".sh",
            bashOptions) }
      : {}),
    ...(language === "rust"
      ? { rustRules: String(RUST_RULES.length),
          ...rustSourceDetails(code,
            isRustSourceFile(filename) ? filename : filename + ".rs",
            rustOptions) }
      : {}),
    note: "pattern-suspicion-not-proof",
  });
}

function dedupe(specs: FindingSpec[]): FindingSpec[] {
  const seen = new Set<string>();
  const out: FindingSpec[] = [];
  for (const s of specs) {
    const key = `${s.ruleId}|${s.referenceValue}|${s.line}|${s.column}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(s);
    if (out.length >= MAX_FINDINGS) break;
  }
  return out.sort((a, b) =>
    String(a.referenceValue).localeCompare(String(b.referenceValue)) ||
    (a.line ?? 0) - (b.line ?? 0));
}

/* ---------------- dependency audit ---------------- */
export interface VulnDbEntry {
  name: string; affected: string; id: string; severity?: Severity;
}
export interface VulnDb { updatedAt?: string; entries: VulnDbEntry[] }
/** Built-in vulnerability DB is intentionally EMPTY — no invented
 * entries. Users may import their own JSON database. */
export const BUILTIN_VULN_DB: VulnDb = { entries: [] };

const MANIFEST_NAMES = new Set([
  "package.json", "package-lock.json", "npm-shrinkwrap.json",
  "yarn.lock", "pnpm-lock.yaml",
  "requirements.txt", "composer.json", "composer.lock", "go.mod",
  "go.sum", "go.work",
  "cargo.toml", "cargo.lock", "rust-toolchain.toml", "pubspec.yaml", "pubspec.lock", "podfile", "podfile.lock", "gemfile", "gemfile.lock", ".ruby-version", "pom.xml", "build.gradle", "libs.versions.toml",
  "build.gradle.kts", "package.swift", "pipfile", "pipfile.lock",
  "pyproject.toml", "poetry.lock", "uv.lock", "setup.py", "setup.cfg",
]);

export function isManifest(name: string): boolean {
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  return MANIFEST_NAMES.has(base) ||
    isPythonManifest(name) || isPhpManifest(name) || isGoManifest(name) ||
    isCxxBuildFile(name) || isRustManifest(name) ||
    isCsharpManifest(name) || isSwiftManifest(name) ||
    isDartManifest(name) || isRubyManifest(name);
}

interface Dep { name: string; version: string; line: number; file: string }

export function parseManifest(name: string, text: string): Dep[] {
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  const deps: Dep[] = [];
  const lines = text.split(/\r?\n/);
  const lineOf = (needle: string) =>
    Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
  if (base === "gemfile" || base === "gemfile.lock" ||
      base.endsWith(".gemspec")) {
    return parseRubyDependencies([{ filename: name, code: text }])
      .dependencies.map((d) => ({
        name: d.name, version: d.version, line: d.line,
        file: d.file,
      }));
  }
  if (base === "pom.xml" || base.startsWith("build.gradle")) {
    // Phase 42: real Maven/Gradle parsing (properties, scopes,
    // coordinates) shared with the Java analyzer — no duplication.
    return parseJavaDependencies([{ name, text }]).dependencies.map((d) => ({
      name: d.group ? `${d.group}:${d.artifact}` : d.artifact,
      version: d.version, line: d.line, file: d.file,
    }));
  }
  try {
    if (base === "package.json" || base === "composer.json") {
      const json = JSON.parse(text) as Record<string, unknown>;
      for (const section of ["dependencies", "devDependencies", "require", "require-dev"]) {
        const obj = json[section] as Record<string, string> | undefined;
        if (!obj || typeof obj !== "object") continue;
        for (const [dep, version] of Object.entries(obj)) {
          deps.push({ name: dep, version: String(version), line: lineOf(`"${dep}"`), file: name });
        }
      }
      return deps;
    }
  } catch { /* fall through to line parsing */ }
  let tomlSection = "";
  lines.forEach((line, idx) => {
    const t = line.trim();
    if (base === "cargo.toml") {
      const section = t.match(/^\[\[?([^\]]+)\]\]?$/);
      if (section) tomlSection = section[1].trim().toLowerCase();
    }
    let m: RegExpMatchArray | null = null;
    if (base === "requirements.txt" || base === "pipfile") {
      m = t.match(/^([A-Za-z0-9_.-]+)\s*(==|>=|<=|~=|>|<)?\s*([\w.*+!-]*)/);
      if (m && !t.startsWith("#") && !t.startsWith("-")) {
        deps.push({ name: m[1], version: (m[2] ?? "") + (m[3] ?? ""), line: idx + 1, file: name });
      }
    } else if (base === "go.mod") {
      m = t.match(/^(?:require\s+)?([\w./-]+)\s+(v[\w.+-]+)/);
      if (m) deps.push({ name: m[1], version: m[2], line: idx + 1, file: name });
    } else if (base === "cargo.toml") {
      // Only dependency sections count — [package]/[profile] fields
      // (description, license, panic, ...) are not dependencies
      // (Phase 22 fix, found generating our own SBOM).
      const inDeps = /(^|\.)(dev-|build-)?dependencies$/.test(tomlSection);
      m = inDeps
        ? t.match(/^([\w-]+)\s*=\s*(?:\{\s*version\s*=\s*)?"([^"]+)"/)
        : null;
      if (m) {
        deps.push({ name: m[1], version: m[2], line: idx + 1, file: name });
      }
    } else if (base === "pubspec.yaml") {
      // Match the raw line: dependency entries are indented, and the
      // trimmed line no longer carries that indentation.
      m = line.match(/^\s{2}([\w-]+):\s*\^?([\w.+-]+)\s*$/);
      if (m) deps.push({ name: m[1], version: m[2], line: idx + 1, file: name });
    } else if (base === "gemfile") {
      m = t.match(/^gem\s+['"]([\w-]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/);
      if (m) deps.push({ name: m[1], version: m[2] ?? "", line: idx + 1, file: name });
    } else if (base.endsWith(".csproj")) {
      m = t.match(/PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"/);
      if (m) deps.push({ name: m[1], version: m[2], line: idx + 1, file: name });
    } else if (base === "pom.xml") {
      m = t.match(/<artifactId>([^<]+)<\/artifactId>/);
      if (m) deps.push({ name: m[1], version: "", line: idx + 1, file: name });
    } else if (base.startsWith("build.gradle")) {
      m = t.match(/(?:implementation|api|compileOnly)\s*\(?\s*(?:platform\s*\(\s*)?['"]([\w.-]+:[\w.-]+):([\w.+-]+)['"]/);
      if (m) deps.push({ name: m[1], version: m[2], line: idx + 1, file: name });
    } else if (base === "package.swift") {
      m = t.match(/\.package\(\s*url:\s*"([^"]+)"(?:[^)]*?from:\s*"([^"]+)"|[^)]*)/);
      if (m) deps.push({ name: m[1], version: m[2] ?? "", line: idx + 1, file: name });
    }
  });
  return deps;
}

function cmpVersion(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}

export function versionAffected(version: string, affected: string): boolean {
  const clean = version.replace(/^[\^~=<> ]+/, "");
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = cmpVersion(clean, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      default: return cmp === 0;
    }
  });
}

export function analyzeDependencies(
  files: SourceFileInput[], db: VulnDb = BUILTIN_VULN_DB,
): AnalysisResult {
  const manifests = files.filter((f) => isManifest(f.name) ||
    (f.name.split("/").pop() ?? "").toLowerCase() === "build.rs");
  if (!manifests.length) throw new Error("no-manifest");
  const specs: FindingSpec[] = [];
  let depCount = 0;
  const hasPubspec = manifests.some((f) =>
    (f.name.split("/").pop() ?? "").toLowerCase() === "pubspec.yaml");
  const javaManifests = manifests.filter((f) =>
    /(pom\.xml|build\.gradle(\.kts)?|libs\.versions\.toml)$/.test(f.name.toLowerCase()) &&
    !(hasPubspec && /build\.gradle(\.kts)?$/.test(f.name.toLowerCase())));
  if (javaManifests.length) {
    const javaDep = analyzeJavaDependencySpecs(javaManifests, {
      intelEntries: db.entries,
      datasetFreshness: db.updatedAt,
    });
    specs.push(...javaDep.specs);
    depCount += javaDep.parse.dependencies.length;
  }
  const jsManifests = manifests.filter((f) =>
    /(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/
      .test(f.name.toLowerCase()));
  if (jsManifests.length) {
    const jsDep = analyzeJsDependencySpecs(jsManifests, {
      intelEntries: db.entries,
      datasetFreshness: db.updatedAt,
    });
    specs.push(...jsDep.specs);
    depCount += jsDep.dependencies;
  }
  const pyManifests = manifests.filter((f) => isPythonManifest(f.name));
  if (pyManifests.length) {
    const pyDep = analyzePythonDependencySpecs(pyManifests, {
      intelEntries: db.entries,
      datasetFreshness: db.updatedAt,
    });
    specs.push(...pyDep.specs);
    depCount += pyDep.dependencies;
  }
  const phpManifests = manifests.filter((f) => isPhpManifest(f.name));
  if (phpManifests.length) {
    const phpDep = analyzePhpDependencySpecs(phpManifests, {
      intelEntries: db.entries,
      datasetFreshness: db.updatedAt,
    });
    specs.push(...phpDep.specs);
    depCount += phpDep.dependencies;
  }
  const goManifests = manifests.filter((f) => isGoManifest(f.name));
  if (goManifests.length) {
    const goDep = analyzeGoDependencySpecs(goManifests, {
      intelEntries: db.entries,
      datasetFreshness: db.updatedAt,
    });
    specs.push(...goDep.specs);
    depCount += goDep.dependencies;
  }
  const cxxManifests = manifests.filter((f) => isCxxBuildFile(f.name));
  if (cxxManifests.length) {
    const cxxDep = analyzeCxxBuildSpecs(cxxManifests, {
      intelEntries: db.entries.map((e) => ({
        name: e.name, affected: e.affected, id: e.id,
        source: "imported intel", updatedAt: db.updatedAt,
      })),
    });
    specs.push(...cxxDep.specs);
    depCount += cxxDep.dependencies.length;
  }
  const rustManifests = manifests.filter((f) => isRustManifest(f.name) ||
    (f.name.split("/").pop() ?? "").toLowerCase() === "build.rs");
  if (rustManifests.length) {
    const rustDep = analyzeRustDependencySpecs(
      rustManifests.map((f) => ({ filename: f.name, code: f.text })), {
        intel: db.entries.map((e) => ({
          crate: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: db.updatedAt,
        })),
      });
    specs.push(...rustDep.specs);
    depCount += rustDep.dependencies;
  }
  const csharpManifests = manifests.filter((f) =>
    isCsharpManifest(f.name));
  if (csharpManifests.length) {
    const csDep = analyzeCsharpDependencySpecs(
      csharpManifests.map((f) => ({ filename: f.name, code: f.text })), {
        intel: db.entries.map((e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: db.updatedAt,
        })),
      });
    specs.push(...csDep.specs);
    depCount += csDep.dependencies;
  }
  const swiftManifests = manifests.filter((f) =>
    isSwiftManifest(f.name) &&
    !(hasPubspec && /podfile/.test(f.name.toLowerCase())));
  if (swiftManifests.length) {
    const swDep = analyzeSwiftDependencySpecs(
      swiftManifests.map((f) => ({ filename: f.name, code: f.text })), {
        intel: db.entries.map((e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: db.updatedAt,
        })),
      });
    specs.push(...swDep.specs);
    depCount += swDep.dependencies;
  }
  const dartManifests = manifests.filter((f) =>
    isDartManifest(f.name) ||
    (hasPubspec && /(podfile(\.lock)?|build\.gradle(\.kts)?)$/i
      .test(f.name)));
  if (dartManifests.length) {
    const dartDep = analyzeDartDependencySpecs(
      dartManifests.map((f) => ({ filename: f.name, code: f.text })), {
        intel: db.entries.map((e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: db.updatedAt,
        })),
      });
    specs.push(...dartDep.specs);
    depCount += dartDep.dependencies;
  }
  const rubyManifests = manifests.filter((f) =>
    isRubyManifest(f.name) &&
    !(hasPubspec && /podfile/.test(f.name.toLowerCase())));
  if (rubyManifests.length) {
    const rubyDep = analyzeRubyDependencySpecs(
      rubyManifests.map((f) => ({ filename: f.name, code: f.text })), {
        intel: db.entries.map((e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: db.updatedAt,
        })),
      });
    specs.push(...rubyDep.specs);
    depCount += rubyDep.dependencies;
  }
  for (const file of manifests.filter((f) =>
    !javaManifests.includes(f) && !jsManifests.includes(f) &&
    !pyManifests.includes(f) && !phpManifests.includes(f) &&
    !goManifests.includes(f) && !cxxManifests.includes(f) &&
    !rustManifests.includes(f) && !csharpManifests.includes(f) &&
    !swiftManifests.includes(f) && !dartManifests.includes(f) &&
    !rubyManifests.includes(f))) {
    for (const dep of parseManifest(file.name, file.text)) {
      depCount++;
      const base = {
        category: "dependency", language: "dependency",
        analyzerVersion: ANALYZER_VERSION, referenceValue: dep.file,
        line: dep.line, column: 1,
        evidence: redact(`${dep.name} ${dep.version || "(no version)"}`),
        explanation: CATEGORY["dependency"].explanation,
        remediation: CATEGORY["dependency"].remediation,
      };
      const v = dep.version.trim();
      if (!v || v === "*" || /latest/i.test(v)) {
        specs.push({ ...base, id: "DEP-001", ruleId: "DEP-001", severity: "MEDIUM", confidence: 85 });
      } else if (/^(?:git\+|https?:|file:)/.test(v)) {
        specs.push({ ...base, id: "DEP-002", ruleId: "DEP-002", severity: "MEDIUM", confidence: 80 });
      } else if (/^>=/.test(v) && !v.includes("<")) {
        specs.push({ ...base, id: "DEP-003", ruleId: "DEP-003", severity: "LOW", confidence: 75 });
      }
      for (const entry of db.entries) {
        if (entry.name.toLowerCase() === dep.name.toLowerCase() &&
            versionAffected(v, entry.affected)) {
          specs.push({
            ...base, id: entry.id, ruleId: entry.id,
            severity: entry.severity ?? "HIGH", confidence: 90,
            evidence: redact(`${dep.name} ${v} matches imported DB entry ${entry.id} (affected ${entry.affected})`),
          });
        }
      }
    }
  }
  return makeResult("web-dependency", { kind: "source", value: manifests[0].name },
    dedupe(specs), {
      manifests: manifests.map((m) => m.name).join(", "),
      dependencies: String(depCount),
      vulnDb: db.entries.length
        ? `imported, ${db.entries.length} entries, updated ${db.updatedAt ?? "unknown"}`
        : "built-in DB is empty (no invented entries); import a DB to match known vulnerabilities",
    });
}

/** Database config files the SQL engine owns in a mixed
 * project scan (Phase 54). Deliberately excludes files other
 * engines already claim: database.yml/.env (Ruby/PHP),
 * settings.py (Python), appsettings.json/web.config (C#). */
const SQL_OWNED_CONFIG = new Set([
  "postgresql.conf", "pg_hba.conf", "pg_ident.conf",
  "my.cnf", "mariadb.cnf", "mysql.cnf", "mysqld.cnf",
  "docker-compose.yml", "docker-compose.yaml",
  "compose.yml", "compose.yaml",
  "hibernate.cfg.xml", "hibernate.properties",
  "flyway.conf", "liquibase.properties",
  "schema.prisma", "prisma.schema",
]);
function isSqlOwnedConfig(name: string, text: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  const p = name.replace(/\\/g, "/").toLowerCase();
  if (SQL_OWNED_CONFIG.has(base)) return true;
  if (/(^|\/)(k8s|kubernetes|manifests|deploy)\/.*\.ya?ml$/i
      .test(p) && /^\s*apiVersion\s*:/m.test(text)) return true;
  // Backup script: only when it really contains a dump
  // command; other shell scripts stay with the Bash rules.
  if (/\.(sh|bash)$/i.test(base) &&
      /(backup|dump)/i.test(base) &&
      /\b(pg_dump|pg_dumpall|mysqldump|mariadb-dump|sqlite3|xtrabackup|mongodump)\b/
        .test(text)) return true;
  return false;
}

/* ---------------- project scan (multi-file) ---------------- */
export interface ProjectOptions {
  mode: ScanMode;
  vulnDb?: VulnDb;
  javaOptions?: JavaOptions;
  kotlinOptions?: KotlinOptions;
  jsOptions?: JsOptions;
  pyOptions?: PyOptions;
  phpOptions?: PhpOptions;
  goOptions?: GoOptions;
  cxxOptions?: CxxOptions;
  rustOptions?: RustOptions;
  csharpOptions?: CsharpOptions;
  swiftOptions?: SwiftOptions;
  dartOptions?: DartOptions;
  rubyOptions?: RubyOptions;
  sqlOptions?: SqlOptions;
  bashOptions?: BashOptions;
  shouldCancel?: () => boolean;
  onProgress?: (doneFiles: number, totalFiles: number, doneLines: number) => void;
  deadlineMs?: number;
}

export async function analyzeProject(
  files: SourceFileInput[], options: ProjectOptions,
): Promise<AnalysisResult> {
  if (!files.length) throw new Error("empty");
  if (files.length > MAX_FILES) throw new Error("too-many-files");
  const totalBytes = files.reduce(
    (n, f) => n + new TextEncoder().encode(f.text).length, 0);
  if (totalBytes > MAX_TOTAL_BYTES) throw new Error("too-large");
  const deadline = Date.now() + (options.deadlineMs ?? 15000);
  const specs: FindingSpec[] = [];
  const skipped: string[] = [];
  let doneLines = 0;
  const secretOwners = new Map<string, Set<string>>();
  const javaFiles: SourceFileInput[] = [];
  const javaConfigFiles: SourceFileInput[] = [];
  const kotlinFiles: SourceFileInput[] = [];
  const jsFiles: SourceFileInput[] = [];
  const pyFiles: SourceFileInput[] = [];
  const phpFiles: SourceFileInput[] = [];
  const goFiles: SourceFileInput[] = [];
  const cxxFiles: SourceFileInput[] = [];
  const rustFiles: SourceFileInput[] = [];
  const csharpFiles: SourceFileInput[] = [];
  const csharpConfigFiles: SourceFileInput[] = [];
  const swiftFiles: SourceFileInput[] = [];
  const swiftConfigFiles: SourceFileInput[] = [];
  const dartFiles: SourceFileInput[] = [];
  const dartConfigFiles: SourceFileInput[] = [];
  const rubyFiles: SourceFileInput[] = [];
  const rubyConfigFiles: SourceFileInput[] = [];
  const sqlFiles: SourceFileInput[] = [];
  const sqlConfigFiles: SourceFileInput[] = [];
  const bashFiles: SourceFileInput[] = [];
  const androidFiles: SourceFileInput[] = [];
  const projectHasDart = files.some((f) => isDartSourceFile(f.name));
  const projectHasSwift = files.some((f) => isSwiftSourceFile(f.name));
  for (let i = 0; i < files.length; i++) {
    if (Date.now() > deadline) throw new Error("timeout");
    const file = files[i];
    const safeName = file.name.replace(/[^\w./ -]/g, "_").slice(0, 300);
    if (options.shouldCancel?.()) throw new Error("cancelled");
    if (/(^|\/)vendor\//.test(safeName.replace(/\\/g, "/")) &&
        !options.phpOptions?.includeVendor &&
        !options.goOptions?.includeVendor &&
        !options.cxxOptions?.includeVendor) {
      skipped.push(`${safeName} (vendor/ excluded by default)`);
    } else if (isRubyConfigFile(safeName) &&
        !/\.rb$/i.test(safeName)) {
      rubyConfigFiles.push({ name: safeName, text: file.text });
    } else if (isSqlSourceFile(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop: dialect-aware AST
        // + privilege/migration analysis (Phase 54). SQL is
        // never executed and no database is connected to.
        sqlFiles.push({ name: safeName, text: file.text });
      }
    } else if (isSqlOwnedConfig(safeName, file.text)) {
      // Database config no other engine claims (pg_hba.conf,
      // my.cnf, compose, schema.prisma, k8s manifests, backup
      // scripts with dump commands). Files already owned by
      // Ruby/PHP/Python/C# engines (database.yml, .env,
      // settings.py, appsettings.json) stay with them here;
      // standalone analyzeSqlProject covers those fixtures.
      sqlConfigFiles.push({ name: safeName, text: file.text });
    } else if (isBashSourceFile(safeName) ||
        detectLanguage(file.text, safeName) === "bash") {
      if (new TextEncoder().encode(file.text).length >
          MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop: Bash/POSIX AST
        // + quoting/taint analysis (Phase 55). Scripts are
        // never executed. (Backup scripts with dump
        // commands were claimed by SQL config above.)
        bashFiles.push({ name: safeName, text: file.text });
      }
    } else if (isManifest(safeName)) {
      // Manifests are handled by dependency audit below.
    } else if (/\.(php|blade\.php|twig)$/i.test(safeName) ||
        isPhpConfigFile(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        phpFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*['"]([^'"]{8,})['"]/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (isCsharpConfigFile(safeName) &&
        !/androidmanifest\.xml$/i.test(safeName)) {
      csharpConfigFiles.push({ name: safeName, text: file.text });
    } else if (/(androidmanifest\.xml|network[_-]?security[^/]*\.xml|file[_-]?paths[^/]*\.xml|paths\.xml|strings\.xml|proguard[^/]*|consumer-rules\.pro)$/i.test(safeName)) {
      if (projectHasDart && isDartConfigFile(safeName)) {
        dartConfigFiles.push({ name: safeName, text: file.text });
      } else {
        androidFiles.push({ name: safeName, text: file.text });
      }
    } else if (/application.*\.(properties|ya?ml)$/.test(safeName.toLowerCase())) {
      javaConfigFiles.push({ name: safeName, text: file.text });
    } else if (/\.(kt|kts)$/i.test(safeName) &&
        !/(build\.gradle\.kts|settings\.gradle\.kts)$/i.test(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        kotlinFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*"([^"]{8,})"/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (/\.(mjs|cjs|jsx|tsx?|js)$/i.test(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop for cross-file summaries.
        jsFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*['"]([^'"]{8,})['"]/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (/\.py$/i.test(safeName) && !isPythonManifest(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop for cross-file summaries.
        pyFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*['"]([^'"]{8,})['"]/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (/\.go$/i.test(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop for cross-file summaries.
        goFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*"([^"]{8,})"/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (isCxxSourceFile(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        cxxFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*"([^"]{8,})"/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (isRustSourceFile(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop for cross-file summaries;
        // build.rs is analyzed as source here and statically as a
        // Cargo build script in dependency audit (never executed).
        rustFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*"([^"]{8,})"/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (/\.cs$/i.test(safeName) &&
        /(^|\/)(obj|bin)\//i.test(safeName.replace(/\\/g, "/"))) {
      skipped.push(`${safeName} (obj/bin excluded)`);
    } else if (isCsharpSourceFile(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop for cross-file summaries
        // and partial-class merging.
        csharpFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*"([^"]{8,})"/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (isSwiftConfigFile(safeName) &&
        !(projectHasDart && !projectHasSwift &&
          isDartConfigFile(safeName))) {
      swiftConfigFiles.push({ name: safeName, text: file.text });
    } else if (isSwiftSourceFile(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop for cross-file
        // summaries and code/config correlation.
        swiftFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*"([^"]{8,})"/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (isRubySourceFile(safeName) &&
        !/(^|\/)podfile$/i.test(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop for cross-file
        // summaries and ApplicationController correlation.
        rubyFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*['"]([^'"]{8,})['"]/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (isDartSourceFile(safeName)) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        dartFiles.push({ name: safeName, text: file.text });
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*['"]([^'"]{8,})['"]/gi)) {
          if (/^AIza[0-9A-Za-z_-]{10,}$/.test(m[1])) continue;
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    } else if (isDartConfigFile(safeName)) {
      dartConfigFiles.push({ name: safeName, text: file.text });
    } else if (safeName.toLowerCase().endsWith(".java")) {
      if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        // Analyzed together after the loop for inter-file summaries.
        javaFiles.push({ name: safeName, text: file.text });
      }
    } else {
      const language = detectLanguage(file.text, safeName);
      if (language === "unknown" || !SUPPORTED.includes(language)) {
        skipped.push(safeName);
      } else if (new TextEncoder().encode(file.text).length > MAX_SOURCE_BYTES) {
        skipped.push(`${safeName} (too large)`);
      } else {
        specs.push(...analyzeOne(file.text, language, safeName, options.mode));
        for (const m of file.text.matchAll(
          /\b(?:password|secret|api[_-]?key|token)\b\s*(?:(?::\s*|\s+)[A-Za-z_][\w<>\[\]?&*.]*?)?\s*[:=]=?\s*['"]([^'"]{8,})['"]/gi)) {
          const key = m[1];
          if (!secretOwners.has(key)) secretOwners.set(key, new Set());
          secretOwners.get(key)!.add(safeName);
        }
      }
    }
    doneLines += file.text.split(/\r?\n/).length;
    options.onProgress?.(i + 1, files.length, doneLines);
    if (i % 8 === 7) await new Promise((r) => setTimeout(r, 0));
  }
  if (javaFiles.length) {
    const javaOpts: JavaOptions = {
      ...options.javaOptions,
      intelEntries: options.javaOptions?.intelEntries ?? options.vulnDb?.entries,
      datasetFreshness: options.javaOptions?.datasetFreshness ?? options.vulnDb?.updatedAt,
      shouldCancel: options.shouldCancel,
    };
    specs.push(...analyzeJavaSpecs(javaFiles, javaOpts).specs);
  }
  if (javaConfigFiles.length) {
    specs.push(...analyzeJavaConfigSpecs(javaConfigFiles, options.javaOptions ?? {}));
  }
  let kotlinUnits: ReturnType<typeof analyzeKotlinSpecs>["units"] = [];
  if (kotlinFiles.length) {
    const kotlinOpts: KotlinOptions = {
      ...options.kotlinOptions,
      intelEntries: options.kotlinOptions?.intelEntries ??
        options.vulnDb?.entries,
      datasetFreshness: options.kotlinOptions?.datasetFreshness ??
        options.vulnDb?.updatedAt,
      shouldCancel: options.shouldCancel,
    };
    const kotlinResult = analyzeKotlinSpecs(kotlinFiles, kotlinOpts);
    kotlinUnits = kotlinResult.units;
    specs.push(...kotlinResult.specs);
  }
  if (jsFiles.length) {
    const jsOpts: JsOptions = {
      ...options.jsOptions,
      intelEntries: options.jsOptions?.intelEntries ??
        options.vulnDb?.entries,
      datasetFreshness: options.jsOptions?.datasetFreshness ??
        options.vulnDb?.updatedAt,
      shouldCancel: options.shouldCancel,
    };
    specs.push(...analyzeJsSpecs(jsFiles, jsOpts).specs);
  }
  let pyFrameworks: string[] = [];
  if (pyFiles.length) {
    const pyOpts: PyOptions = {
      ...options.pyOptions,
      intelEntries: options.pyOptions?.intelEntries ??
        options.vulnDb?.entries,
      datasetFreshness: options.pyOptions?.datasetFreshness ??
        options.vulnDb?.updatedAt,
      shouldCancel: options.shouldCancel,
    };
    const pyResult = analyzePythonSpecs(pyFiles, pyOpts);
    pyFrameworks = pyResult.frameworks;
    specs.push(...pyResult.specs);
  }
  let phpFrameworks: string[] = [];
  if (phpFiles.length) {
    const phpOpts: PhpOptions = {
      ...options.phpOptions,
      intelEntries: options.phpOptions?.intelEntries ??
        options.vulnDb?.entries,
      datasetFreshness: options.phpOptions?.datasetFreshness ??
        options.vulnDb?.updatedAt,
      shouldCancel: options.shouldCancel,
    };
    const phpResult = analyzePhpSpecs(phpFiles, phpOpts);
    phpFrameworks = phpResult.frameworks;
    specs.push(...phpResult.specs);
  }
  let goFrameworks: string[] = [];
  if (goFiles.length) {
    const goOpts: GoOptions = {
      ...options.goOptions,
      intelEntries: options.goOptions?.intelEntries ??
        options.vulnDb?.entries,
      datasetFreshness: options.goOptions?.datasetFreshness ??
        options.vulnDb?.updatedAt,
      shouldCancel: options.shouldCancel,
    };
    const goResult = analyzeGoSpecs(goFiles, goOpts);
    goFrameworks = goResult.frameworks;
    specs.push(...goResult.specs);
  }
  if (cxxFiles.length) {
    const cxxOpts: CxxOptions = {
      ...options.cxxOptions,
      intelEntries: options.cxxOptions?.intelEntries ?? options.vulnDb?.entries.map(
        (e) => ({
          name: e.name, affected: e.affected, id: e.id,
          source: "imported intel", updatedAt: options.vulnDb?.updatedAt,
        })),
      shouldCancel: options.shouldCancel,
    };
    specs.push(...analyzeCxxSpecs(cxxFiles, cxxOpts).specs);
  }
  let rustFrameworks: string[] = [];
  let rustUnsafe = "";
  if (rustFiles.length) {
    const cargoManifestFiles = files
      .filter((f) => isRustManifest(f.name))
      .map((f) => ({ filename: f.name, code: f.text }));
    const cargoParse = parseRustDependencies(cargoManifestFiles);
    const rustOpts: RustOptions = {
      ...options.rustOptions,
      cargoDeps: options.rustOptions?.cargoDeps ??
        cargoParse.dependencies.map((d) => d.package ?? d.name),
      edition: options.rustOptions?.edition ||
        cargoParse.edition || undefined,
      intel: options.rustOptions?.intel ?? options.vulnDb?.entries.map(
        (e) => ({
          crate: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: options.vulnDb?.updatedAt,
        })),
    };
    const rustResult = analyzeRustSpecs(
      rustFiles.map((f) => ({ filename: f.name, code: f.text })),
      rustOpts);
    rustFrameworks = rustResult.frameworks;
    rustUnsafe = `${rustResult.unsafeStats.sites} site(s), SAFETY comment ${rustResult.unsafeStats.withSafety}/${rustResult.unsafeStats.sites}, unsafe lines ${rustResult.unsafeStats.unsafeLines}/${rustResult.unsafeStats.totalLines} (${rustResult.unsafeStats.unsafePercent}%)`;
    specs.push(...rustResult.specs);
  }
  let csharpFrameworks: string[] = [];
  if (csharpFiles.length) {
    const manifestInputs = files
      .filter((f) => isCsharpManifest(f.name))
      .map((f) => ({ filename: f.name, code: f.text }));
    const depParse = parseCsharpDependencies(manifestInputs);
    const csOpts: CsharpOptions = {
      ...options.csharpOptions,
      nugetDeps: options.csharpOptions?.nugetDeps ??
        depParse.dependencies.map((d) => d.name),
      intel: options.csharpOptions?.intel ?? options.vulnDb?.entries.map(
        (e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: options.vulnDb?.updatedAt,
        })),
      shouldCancel: options.shouldCancel,
    };
    const csResult = analyzeCsharpSpecs(
      csharpFiles.map((f) => ({ filename: f.name, code: f.text })),
      csOpts);
    csharpFrameworks = csResult.frameworks;
    specs.push(...csResult.specs);
  }
  if (csharpConfigFiles.length) {
    specs.push(...analyzeCsharpConfigSpecs(
      csharpConfigFiles.map((f) => ({ filename: f.name, code: f.text })),
      options.csharpOptions ?? {}));
  }
  let swiftFrameworks: string[] = [];
  let swiftPlatforms: string[] = [];
  if (swiftFiles.length || swiftConfigFiles.length) {
    const manifestInputs = files
      .filter((f) => isSwiftManifest(f.name))
      .map((f) => ({ filename: f.name, code: f.text }));
    const depParse = parseSwiftDependencies(manifestInputs);
    const swOpts: SwiftOptions = {
      ...options.swiftOptions,
      deps: options.swiftOptions?.deps ??
        depParse.dependencies.map((d) => d.name),
      intel: options.swiftOptions?.intel ?? options.vulnDb?.entries.map(
        (e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: options.vulnDb?.updatedAt,
        })),
      shouldCancel: options.shouldCancel,
    };
    const swResult = analyzeSwiftSpecs(
      swiftFiles.map((f) => ({ filename: f.name, code: f.text })),
      swOpts);
    swiftFrameworks = swResult.frameworks;
    swiftPlatforms = [...new Set(
      swResult.units.flatMap((u) => u.platforms))];
    specs.push(...swResult.specs);
    if (swiftConfigFiles.length) {
      specs.push(...analyzeSwiftConfigSpecs(
        swiftConfigFiles.map((f) =>
          ({ filename: f.name, code: f.text })),
        swOpts, swResult.units));
    }
  }
  let dartFrameworks: string[] = [];
  let dartPlatforms: string[] = [];
  if (dartFiles.length || dartConfigFiles.length) {
    const manifestInputs = files
      .filter((f) => isDartManifest(f.name) ||
        /(podfile(\.lock)?|build\.gradle(\.kts)?)$/i.test(f.name))
      .map((f) => ({ filename: f.name, code: f.text }));
    const depParse = parseDartDependencies(manifestInputs);
    const dtOpts: DartOptions = {
      ...options.dartOptions,
      deps: options.dartOptions?.deps ??
        depParse.dependencies.map((d) => d.name),
      intel: options.dartOptions?.intel ?? options.vulnDb?.entries.map(
        (e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: options.vulnDb?.updatedAt,
        })),
      shouldCancel: options.shouldCancel,
    };
    const dtResult = analyzeDartSpecs(
      dartFiles.map((f) => ({ filename: f.name, code: f.text })),
      dtOpts);
    dartFrameworks = dtResult.frameworks;
    dartPlatforms = [...new Set([
      ...dtResult.units.flatMap((u) => u.platforms),
      ...(depParse.flutterDetected ? ["Flutter"] : []),
      ...(dartConfigFiles.some((f) =>
        /androidmanifest/i.test(f.name)) ? ["Android"] : []),
      ...(dartConfigFiles.some((f) =>
        /info\.plist|entitlements/i.test(f.name)) ? ["iOS"] : []),
    ])];
    specs.push(...dtResult.specs);
    if (dartConfigFiles.length) {
      specs.push(...analyzeDartConfigSpecs(
        dartConfigFiles.map((f) =>
          ({ filename: f.name, code: f.text })),
        dtOpts, dtResult.units));
    }
  }
  let rubyFrameworks: string[] = [];
  if (rubyFiles.length || rubyConfigFiles.length) {
    const manifestInputs = files
      .filter((f) => isRubyManifest(f.name))
      .map((f) => ({ filename: f.name, code: f.text }));
    const depParse = parseRubyDependencies(manifestInputs);
    const rbOpts: RubyOptions = {
      ...options.rubyOptions,
      deps: options.rubyOptions?.deps ??
        depParse.dependencies.map((d) => d.name),
      intel: options.rubyOptions?.intel ??
        options.vulnDb?.entries.map((e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: options.vulnDb?.updatedAt,
        })),
    };
    const rbResult = analyzeRubySpecs(
      rubyFiles.map((f) => ({ filename: f.name, code: f.text })),
      rbOpts);
    rubyFrameworks = rbResult.frameworks;
    specs.push(...rbResult.specs);
    if (rubyConfigFiles.length) {
      specs.push(...analyzeRubyConfigSpecs(
        rubyConfigFiles.map((f) =>
          ({ filename: f.name, code: f.text })),
        rbOpts, rbResult.units));
    }
  }
  let sqlDialects: string[] = [];
  if (sqlFiles.length || sqlConfigFiles.length) {
    const sqOpts: SqlOptions = {
      ...options.sqlOptions,
      intel: options.sqlOptions?.intel ??
        options.vulnDb?.entries.map((e) => ({
          product: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: options.vulnDb?.updatedAt,
        })),
      shouldCancel: options.shouldCancel,
    };
    const sqResult = analyzeSqlSpecs(
      sqlFiles.map((f) => ({ filename: f.name, code: f.text })),
      sqOpts);
    sqlDialects = [...new Set(
      sqResult.units.map((u) => u.dialect))];
    specs.push(...sqResult.specs);
    if (sqlConfigFiles.length) {
      specs.push(...analyzeSqlConfigSpecs(
        sqlConfigFiles.map((f) =>
          ({ filename: f.name, code: f.text })),
        sqOpts));
    }
  }
  let bashDialects: string[] = [];
  let bashInventory = "";
  if (bashFiles.length) {
    const shOpts: BashOptions = {
      ...options.bashOptions,
      intel: options.bashOptions?.intel ??
        options.vulnDb?.entries.map((e) => ({
          package: e.name, affected: e.affected, id: e.id,
          severity: e.severity, source: "imported intel",
          published: options.vulnDb?.updatedAt,
        })),
      shouldCancel: options.shouldCancel,
    };
    const shResult = analyzeBashSpecs(
      bashFiles.map((f) => ({ filename: f.name,
        code: f.text })), shOpts);
    bashDialects = [...new Set(
      shResult.units.map((u) => u.dialect))];
    bashInventory = [
      ...shResult.inventory.downloads.map((d) =>
        `download ${d.url}`),
      ...shResult.inventory.installs.map((i) =>
        `install ${i.manager}:${i.name}` +
        (i.version ? `@${i.version}` : " (unpinned)")),
      ...shResult.inventory.sourced.map((s) =>
        `source ${s.path}`),
    ].join("; ");
    specs.push(...shResult.specs);
  }
  if (androidFiles.length) {
    specs.push(...analyzeAndroidSpecs(
      androidFiles, options.kotlinOptions ?? {}, kotlinUnits));
  }
  if (options.mode === "deep") {
    for (const owners of secretOwners.values()) {
      if (owners.size > 1) {
        const list = [...owners];
        specs.push({
          id: "SRC-XFILE", ruleId: "SRC-XFILE", category: "cross-file",
          severity: "HIGH", confidence: 85, language: "multiple",
          analyzerVersion: ANALYZER_VERSION,
          referenceValue: list[0], line: 1, column: 1,
          evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
          explanation: CATEGORY["cross-file"].explanation,
          remediation: CATEGORY["cross-file"].remediation,
        });
      }
    }
  }
  const allManifests = files.filter((f) => isManifest(f.name) ||
    (f.name.split("/").pop() ?? "").toLowerCase() === "build.rs");
  const gradleManifests = allManifests.filter((f) =>
    /(build\.gradle(\.kts)?|libs\.versions\.toml)$/i.test(f.name));
  const manifests = kotlinFiles.length && !dartFiles.length
    ? allManifests.filter((f) => !gradleManifests.includes(f))
    : allManifests;
  let depDetails: Record<string, string> = {};
  if (kotlinFiles.length && gradleManifests.length &&
      !dartFiles.length) {
    const kotlinDep = analyzeKotlinDependencySpecs(gradleManifests, {
      ...options.kotlinOptions,
      intelEntries: options.kotlinOptions?.intelEntries ??
        options.vulnDb?.entries,
      datasetFreshness: options.kotlinOptions?.datasetFreshness ??
        options.vulnDb?.updatedAt,
    });
    specs.push(...kotlinDep.specs);
    depDetails = {
      kotlinDependencies: String(kotlinDep.dependencies),
    };
  }
  if (manifests.length) {
    const dep = analyzeDependencies(manifests, options.vulnDb ?? BUILTIN_VULN_DB);
    specs.push(...dep.findings.map((f) => ({
      id: f.findingId, ruleId: f.ruleId ?? f.findingId, category: f.category,
      severity: f.severity, confidence: f.confidence, evidence: f.evidence,
      explanation: f.explanation, remediation: f.remediation,
      referenceValue: f.reference.value, line: f.reference.line ?? 1,
      column: f.reference.column ?? 1, language: f.language,
      analyzerVersion: ANALYZER_VERSION,
    })));
    depDetails = { ...depDetails, ...(dep.details ?? {}) };
  }
  const languages = [...new Set(files.map((f) => detectLanguage(f.text, f.name)))];
  const finalSpecs = dedupe(specs);
  // Unified database view (Phase 54): SQL-file + config +
  // ORM CWE-89 findings from language engines, grouped by
  // CWE and deduplicated — language findings are reused,
  // never regenerated or double-counted.
  const dbCorrelation = (sqlFiles.length || sqlConfigFiles.length)
    ? correlateDatabaseFindings(finalSpecs)
    : null;
  return makeResult("web-source", { kind: "source", value: files[0].name },
    finalSpecs, {
      mode: options.mode,
      files: String(files.length),
      languages: languages.join(", "),
      lines: String(doneLines),
      method: javaFiles.length || kotlinFiles.length || jsFiles.length ||
          pyFiles.length || phpFiles.length || goFiles.length ||
          cxxFiles.length || rustFiles.length || csharpFiles.length ||
          swiftFiles.length || dartFiles.length || rubyFiles.length ||
          sqlFiles.length || sqlConfigFiles.length ||
          bashFiles.length
        ? "Java/Kotlin/JS-TS/Python/PHP/Go/C-C++/Rust/C#/Swift/Dart/Ruby/SQL/Bash-POSIX AST + taint (Phase 42-55); SQL and shell scripts never executed, no database connection; all 16 languages AST-based"
        : "token-aware pattern + taint-lite (deep); not full AST",
      ...(javaFiles.length ? {
        javaFiles: String(javaFiles.length),
        javaRules: String(JAVA_RULES.length),
      } : {}),
      ...(kotlinFiles.length ? {
        kotlinFiles: String(kotlinFiles.length),
        kotlinRules: String(KOTLIN_RULES.length),
      } : {}),
      ...(jsFiles.length ? {
        jsFiles: String(jsFiles.length),
        jstsRules: String(JSTS_RULES.length),
      } : {}),
      ...(pyFiles.length ? {
        pythonFiles: String(pyFiles.length),
        pythonRules: String(PYTHON_RULES.length),
        pythonFrameworks: pyFrameworks.join(", ") || "none detected",
      } : {}),
      ...(phpFiles.length ? {
        phpFiles: String(phpFiles.length),
        phpRules: String(PHP_RULES.length),
        phpFrameworks: phpFrameworks.join(", ") || "none detected",
      } : {}),
      ...(goFiles.length ? {
        goFiles: String(goFiles.length),
        goRules: String(GO_RULES.length),
        goFrameworks: goFrameworks.join(", ") || "none detected",
      } : {}),
      ...(cxxFiles.length ? {
        cxxFiles: String(cxxFiles.length),
        cxxRules: String(CXX_RULES.length),
      } : {}),
      ...(rustFiles.length ? {
        rustFiles: String(rustFiles.length),
        rustRules: String(RUST_RULES.length),
        rustFrameworks: rustFrameworks.join(", ") || "none detected",
        unsafeInventory: rustUnsafe,
      } : {}),
      ...(csharpFiles.length ? {
        csharpFiles: String(csharpFiles.length),
        csharpRules: String(CSHARP_RULES.length),
        csharpFrameworks: csharpFrameworks.join(", ") ||
          "none detected",
      } : {}),
      ...(swiftFiles.length ? {
        swiftFiles: String(swiftFiles.length),
        swiftRules: String(SWIFT_RULES.length),
        swiftFrameworks: swiftFrameworks.join(", ") ||
          "none detected",
        swiftPlatforms: swiftPlatforms.join(", ") ||
          "not detected",
      } : {}),
      ...(dartFiles.length ? {
        dartFiles: String(dartFiles.length),
        dartRules: String(DART_RULES.length),
        dartFrameworks: dartFrameworks.join(", ") ||
          "none detected",
        dartPlatforms: dartPlatforms.join(", ") ||
          "not detected",
      } : {}),
      ...(rubyFiles.length ? {
        rubyFiles: String(rubyFiles.length),
        rubyRules: String(RUBY_RULES.length),
        rubyFrameworks: rubyFrameworks.join(", ") ||
          "none detected",
      } : {}),
      ...(sqlFiles.length || sqlConfigFiles.length ? {
        sqlFiles: String(sqlFiles.length),
        sqlConfigFiles: String(sqlConfigFiles.length),
        sqlRules: String(SQL_RULES.length),
        sqlDialects: sqlDialects.join(", ") || "none detected",
        databaseGroups: dbCorrelation?.groups.map((g) =>
          `${g.cwe} x${g.count} [${g.ruleIds.join(",")}]`)
          .join("; ") || "none",
        ormFindings: String(dbCorrelation?.ormFindings ?? 0),
      } : {}),
      ...(bashFiles.length ? {
        bashFiles: String(bashFiles.length),
        bashRules: String(BASH_RULES.length),
        shellDialects: bashDialects.join(", ") ||
          "none detected",
        shellInventory: bashInventory || "none",
      } : {}),
      ...(androidFiles.length
        ? { androidFiles: String(androidFiles.length) } : {}),
      ...(skipped.length ? { skipped: skipped.slice(0, 20).join(", ") } : {}),
      ...depDetails,
    });
}
