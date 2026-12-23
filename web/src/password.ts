/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText } from "./types.js";

/** Offline password strength & privacy checker (Feature Expansion increment).
 *
 * Privacy contract: the password is analyzed in memory only. It is never
 * stored, never sent anywhere, and never appears in findings, evidence,
 * details or reports — evidence describes the pattern class only.
 * No breach-database lookup is performed (that would need a network call);
 * the UI states this honestly.
 *
 * Method: length/class analysis, a small built-in list of very common
 * passwords (public knowledge), l33t normalization, sequence / keyboard-
 * walk / repeat / date / BD-mobile-number pattern detection, and a
 * pool-based entropy estimate with pattern penalties. The entropy figure
 * is an estimate for guidance, not a guarantee. */

const Lp = (bn: string, en: string): LocalizedText => ({ bn, en });

/** Very common passwords (public top-lists). Exact/l33t/variant match only. */
const COMMON = new Set([
  "123456", "123456789", "12345678", "12345", "1234567", "1234567890",
  "111111", "123123", "654321", "123321", "112233", "121212", "123qwe",
  "password", "password1", "passw0rd", "p@ssw0rd", "qwerty", "qwerty123",
  "abc123", "abcd1234", "iloveyou", "princess", "rockyou", "nicole",
  "jessica", "anthony", "justin", "andrew", "joshua", "daniel", "michael",
  "ashley", "bailey", "pepper", "123456a", "sunshine", "master", "killer",
  "hockey", "george", "charlie", "aa123456", "donald", "freedom", "whatever",
  "qazwsx", "trustno1", "starwars", "football", "baseball", "dragon",
  "monkey", "shadow", "superman", "batman", "login", "admin", "welcome",
  "hello", "solo", "pass", "test", "guest", "user", "default", "secret",
  "computer", "internet", "samsung", "google", "facebook", "youtube",
  "bangladesh", "dhaka", "bengal", "tiger", "cricket", "sakib", "tamim",
  "allah", "islam", "muslim", "quran", "bismillah", "mohammad", "muhammad",
  "rahim", "karim", "hasan", "hossain", "ahmed", "islam123", "love",
  "lovely", "baby", "angel", "flower", "happy", "smile", "friend",
  "family", "mother", "father", "sister", "brother", "summer", "winter",
  "spring", "autumn", "orange", "banana", "apple", "mango", "strawberry",
  "chocolate", "coffee", "london", "paris", "india", "pakistan", "nepal",
  "killer123", "hunter", "charlie123", "jordan", "mickey", "buster",
  "soccer", "hockey123", "tennis", "golf", "racing", "harley", "ranger",
  "jennifer", "michelle", "samantha", "amanda", "nicole123", "jessica1",
  "zxcvbnm", "asdfgh", "asdf1234", "1q2w3e", "1q2w3e4r", "q1w2e3r4",
  "abcd", "aaaaaa", "000000", "999999", "7777777", "88888888", "123000",
  "654321a", "777777", "666666", "555555", "444444", "333333", "222222",
  "11223344", "102030", "123654", "147258", "159357", "456789", "789456",
  "987654321", "87654321", "7654321", "0123456789", "0987654321",
]);

const KEYBOARD_ROWS = [
  "1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
  "0987654321", "poiuytrewq", "lkjhgfdsa", "mnbvcxz",
];

function l33tNormalize(s: string): string {
  return s.toLowerCase()
    .replace(/@/g, "a").replace(/4/g, "a").replace(/8/g, "b")
    .replace(/3/g, "e").replace(/6/g, "g").replace(/1/g, "i")
    .replace(/!/g, "i").replace(/0/g, "o").replace(/\$/g, "s")
    .replace(/5/g, "s").replace(/7/g, "t").replace(/\+/g, "t")
    .replace(/2/g, "z");
}

function hasSequence(s: string, minLen = 4): boolean {
  const lower = s.toLowerCase();
  for (let i = 0; i + minLen <= lower.length; i++) {
    let asc = true, desc = true;
    for (let j = 1; j < minLen; j++) {
      const d = lower.charCodeAt(i + j) - lower.charCodeAt(i + j - 1);
      if (d !== 1) asc = false;
      if (d !== -1) desc = false;
    }
    if (asc || desc) return true;
  }
  return false;
}

function hasKeyboardWalk(s: string, minLen = 4): boolean {
  const lower = s.toLowerCase();
  return KEYBOARD_ROWS.some((row) => {
    for (let i = 0; i + minLen <= lower.length; i++) {
      if (row.includes(lower.slice(i, i + minLen))) return true;
    }
    return false;
  });
}

function hasRepeat(s: string): boolean {
  if (/(.)\1{2,}/.test(s)) return true; // same char 3+ times
  for (let unit = 2; unit <= Math.floor(s.length / 2); unit++) {
    if (s.length % unit === 0 && s.slice(0, unit).repeat(s.length / unit) === s) return true;
  }
  return false;
}

export interface PasswordAssessment {
  score: number;          // 0–100, explainable estimate
  entropyBits: number;    // pool-based estimate after pattern penalties
  level: "VERY_WEAK" | "WEAK" | "FAIR" | "STRONG" | "VERY_STRONG";
  length: number;
  classes: number;
}

export function analyzePassword(password: string): AnalysisResult {
  if (!password) throw new Error("empty");
  if (password.length > 256) throw new Error("too-large");

  const pw = password;
  const lower = pw.toLowerCase();
  const specs: FindingSpec[] = [];
  let penalty = 0;

  const hasLower = /[a-z]/.test(pw);
  const hasUpper = /[A-Z]/.test(pw);
  const hasDigit = /[0-9]/.test(pw);
  const hasSymbol = /[^A-Za-z0-9\s]/.test(pw);
  const hasSpace = /\s/.test(pw);
  const hasUnicode = /[^\x00-\x7F]/.test(pw);
  const classes = [hasLower, hasUpper, hasDigit, hasSymbol || hasUnicode].filter(Boolean).length;

  /* --- common-password checks (exact, l33t, common+trailing variant) --- */
  const stripped = lower.replace(/[^a-z]/g, "");
  const l33t = l33tNormalize(pw).replace(/[^a-z]/g, "");
  if (COMMON.has(lower)) {
    penalty += 60;
    specs.push({
      id: "PWD-001", category: "password", severity: "CRITICAL", confidence: 100,
      evidence: "password is in the built-in very-common-password list (value not shown)",
      explanation: Lp("এই password সবচেয়ে বেশি ব্যবহৃত password-এর তালিকায় আছে — আক্রমণকারীরা সবার আগে এগুলোই চেষ্টা করে।",
        "This password is on the very-common-password list — attackers try these first."),
      remediation: Lp("সম্পূর্ণ নতুন, লম্বা ও অনুমান-কঠিন password দিন। পুরনোটা অন্য কোথাও থাকলে সেখানেও বদলান।",
        "Choose a completely new, long, hard-to-guess password. Change it everywhere else it was used."),
    });
  } else if (COMMON.has(l33t) || COMMON.has(stripped)) {
    penalty += 45;
    specs.push({
      id: "PWD-002", category: "password", severity: "HIGH", confidence: 95,
      evidence: "password is a common word with letter/symbol substitution or added digits (value not shown)",
      explanation: Lp("সাধারণ শব্দের অক্ষর বদলে (যেমন a→@) বা শেষে সংখ্যা যোগ করলে password শক্ত হয় না — এই কৌশল সবার জানা।",
        "Substituting letters (like a→@) or adding digits to a common word does not make it strong — attackers know this trick."),
      remediation: Lp("অসাধারণ শব্দের বদলে লম্বা passphrase ব্যবহার করুন, যেমন ৪টি এলোমেলো শব্দ।",
        "Use a long passphrase of unrelated words instead of a decorated common word."),
    });
  }

  /* --- personal-data pattern: BD mobile number --- */
  if (/01[3-9]\d{8}/.test(pw.replace(/[\s-]/g, ""))) {
    penalty += 40;
    specs.push({
      id: "PWD-003", category: "password", severity: "HIGH", confidence: 90,
      evidence: "password contains a Bangladeshi mobile-number pattern (value not shown)",
      explanation: Lp("Password-এ মোবাইল নম্বরের মতো সংখ্যা আছে। নিজের বা পরিচিতের নম্বর হলে পরিচিত কেউ সহজে অনুমান করতে পারে।",
        "The password contains a mobile-number-like pattern. If it is yours or a known person's, it is easy to guess."),
      remediation: Lp("নম্বর, জন্মতারিখ, নাম — ব্যক্তিগত তথ্য password-এ রাখবেন না।",
        "Keep personal data — numbers, birthdates, names — out of passwords."),
    });
  }

  /* --- length --- */
  if (pw.length < 8) {
    penalty += 40;
    specs.push({
      id: "PWD-004", category: "password", severity: "CRITICAL", confidence: 100,
      evidence: `length is ${pw.length} characters (below 8)`,
      explanation: Lp("Password খুব ছোট। ছোট password কম্পিউটার দিয়ে দ্রুত ভাঙা যায়।",
        "The password is very short. Short passwords can be cracked quickly by computer."),
      remediation: Lp("কমপক্ষে ১২ অক্ষর, ভালো হয় ১৬+ অক্ষরের passphrase দিন।",
        "Use at least 12 characters; a 16+ character passphrase is better."),
    });
  } else if (pw.length < 12) {
    penalty += 18;
    specs.push({
      id: "PWD-005", category: "password", severity: "MEDIUM", confidence: 100,
      evidence: `length is ${pw.length} characters (below the recommended 12)`,
      explanation: Lp("Password-এর দৈর্ঘ্য সুপারিশের (১২+) চেয়ে কম। দৈর্ঘ্যই সবচেয়ে বড় সুরক্ষা।",
        "The password is shorter than the recommended 12+. Length is the biggest protection."),
      remediation: Lp("আরও লম্বা করুন — কয়েকটি শব্দ জুড়ে passphrase বানান।",
        "Make it longer — join several words into a passphrase."),
    });
  }

  /* --- character classes --- */
  if (classes === 1 && pw.length >= 8) {
    penalty += 20;
    specs.push({
      id: "PWD-006", category: "password", severity: "MEDIUM", confidence: 100,
      evidence: "only one character class is used",
      explanation: Lp("শুধু এক ধরনের অক্ষর ব্যবহার হয়েছে (যেমন শুধু সংখ্যা বা শুধু ছোট হাতের অক্ষর)।",
        "Only one character class is used (for example only digits or only lowercase letters)."),
      remediation: Lp("বড়-ছোট অক্ষর, সংখ্যা ও চিহ্ন মেশান, অথবা অনেক লম্বা passphrase দিন।",
        "Mix upper/lowercase, digits and symbols, or use a much longer passphrase."),
    });
  }

  /* --- patterns --- */
  if (hasKeyboardWalk(pw) && !COMMON.has(lower)) {
    penalty += 25;
    specs.push({
      id: "PWD-007", category: "password", severity: "HIGH", confidence: 90,
      evidence: "keyboard-walk pattern detected (value not shown)",
      explanation: Lp("কীবোর্ডের পাশাপাশি বোতাম চাপার ধরন (যেমন qwerty ধাঁচ) আছে — এগুলো আগেই চেষ্টা করা হয়।",
        "A keyboard-walk pattern (like the qwerty style) is present — these are tried early."),
      remediation: Lp("কীবোর্ডের ধারাবাহিক বোতাম এড়িয়ে চলুন।",
        "Avoid runs of neighbouring keyboard keys."),
    });
  } else if (hasSequence(pw)) {
    penalty += 18;
    specs.push({
      id: "PWD-008", category: "password", severity: "MEDIUM", confidence: 90,
      evidence: "ascending/descending sequence detected (value not shown)",
      explanation: Lp("পরপর সাজানো অক্ষর/সংখ্যার ধারা আছে (যেমন abcd বা 4321 ধাঁচ)।",
        "A straight sequence of letters/digits is present (like the abcd or 4321 style)."),
      remediation: Lp("ধারাবাহিক অক্ষর-সংখ্যা ভেঙে এলোমেলো করুন।",
        "Break up sequences with unrelated characters."),
    });
  }
  if (hasRepeat(pw)) {
    penalty += 15;
    specs.push({
      id: "PWD-009", category: "password", severity: "MEDIUM", confidence: 90,
      evidence: "repeated character or repeated pattern detected (value not shown)",
      explanation: Lp("একই অক্ষর বারবার বা একই অংশ ঘুরে ঘুরে এসেছে — এতে অনুমান সহজ হয়।",
        "A character repeats or the same block repeats — this makes guessing easier."),
      remediation: Lp("পুনরাবৃত্তি বাদ দিয়ে বৈচিত্র্য আনুন।",
        "Remove repetition and add variety."),
    });
  }
  if (/(19|20)\d{2}/.test(pw) && pw.length <= 12) {
    penalty += 10;
    specs.push({
      id: "PWD-010", category: "password", severity: "LOW", confidence: 70,
      evidence: "a year-like number is present (value not shown)",
      explanation: Lp("বছরের মতো সংখ্যা আছে — জন্মসাল হলে পরিচিতদের জন্য অনুমান সহজ।",
        "A year-like number is present — if it is a birth year, people who know you can guess it."),
      remediation: Lp("জন্মসাল বা স্মরণীয় সাল password-এ রাখবেন না।",
        "Do not put birth years or memorable years in passwords."),
    });
  }

  /* --- entropy estimate (pool-based, pattern-penalised) --- */
  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 33;
  if (hasSpace) pool += 1;
  if (hasUnicode) pool += 50;
  const rawEntropy = pool > 0 ? pw.length * Math.log2(pool) : 0;
  const entropyBits = Math.max(0, Math.round(rawEntropy - penalty));

  const score = Math.max(0, Math.min(100, Math.round(entropyBits * 1.1)));
  const level: PasswordAssessment["level"] =
    score < 25 ? "VERY_WEAK" : score < 45 ? "WEAK" : score < 65 ? "FAIR"
    : score < 85 ? "STRONG" : "VERY_STRONG";

  if (specs.length === 0) {
    specs.push({
      id: "PWD-000", category: "password", severity: "INFO", confidence: 85,
      evidence: `no common/pattern weakness found; length ${pw.length}, ${classes} character classes`,
      explanation: Lp("সাধারণ বা pattern-ভিত্তিক কোনো দুর্বলতা পাওয়া যায়নি। তবে এটি leak হয়েছে কিনা অফলাইনে যাচাই করা হয়নি।",
        "No common or pattern-based weakness was found. Whether it has leaked was not checked offline."),
      remediation: Lp("প্রতিটি account-এ আলাদা password রাখুন এবং two-step verification চালু করুন।",
        "Use a different password for every account and turn on two-step verification."),
    });
  }

  const result = makeResult(
    "web-password",
    { kind: "password", value: "[password not stored]" },
    specs,
    {
      score: `${score}/100`,
      level,
      entropyBitsEstimate: String(entropyBits),
      length: String(pw.length),
      characterClasses: String(classes),
      breachCheck: "not performed (offline tool — password never leaves this device)",
    },
  );
  result.summary = {
    findingCount: specs.length,
    level: result.summary?.level ?? "INFO",
    score,
    classification: level,
  };
  return result;
}
