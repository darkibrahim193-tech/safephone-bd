/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import type { Lang, LocalizedText } from "./types.js";

export const UI: Record<string, LocalizedText> = {
  tagline: {
    bn: "লিংক যাচাই করুন — আপনার ব্রাউজারের ভিতরেই, কোথাও পাঠানো ছাড়া।",
    en: "Check a link — inside your browser, sent nowhere.",
  },
  urlLabel: { bn: "সন্দেহজনক লিংক বা মেসেজ পেস্ট করুন", en: "Paste a suspicious link or message" },
  check: { bn: "যাচাই করুন", en: "Check" },
  checking: { bn: "যাচাই হচ্ছে…", en: "Checking…" },
  score: { bn: "ঝুঁকির স্কোর", en: "Risk score" },
  noFindings: {
    bn: "পরিচিত ঝুঁকির চিহ্ন পাওয়া যায়নি। তবু অপরিচিত লিংকে PIN/OTP দেবেন না।",
    en: "No known risk signs found. Still, never enter a PIN/OTP on an unfamiliar link.",
  },
  privacy: {
    bn: "এই যাচাই আপনার ডিভাইসেই হয় (Rust WebAssembly engine)। লিংকটি কোনো সার্ভারে পাঠানো হয় না।",
    en: "This check runs on your device (Rust WebAssembly engine). The link is not sent to any server.",
  },
  androidNote: {
    bn: "ব্রাউজার থেকে ফোনের অ্যাপ বা ডিভাইসের তথ্য পাওয়া যায় না — সেগুলোর জন্য Android অ্যাপ ব্যবহার করুন।",
    en: "A browser cannot read your phone's apps or device data — use the Android app for those checks.",
  },
  comingLater: {
    bn: "Source code scanner ও বাকি web feature পরের phase-এ আসবে। এখন শুধু URL checker চালু আছে।",
    en: "The source code scanner and other web features arrive in later phases. Only the URL checker is live now.",
  },
  evidence: { bn: "প্রমাণ", en: "Evidence" },
  action: { bn: "করণীয়", en: "What to do" },
  confidence: { bn: "আস্থা", en: "Confidence" },
  engineError: {
    bn: "Engine চালু করা যায়নি। আধুনিক ব্রাউজার ব্যবহার করুন।",
    en: "The engine could not start. Please use a modern browser.",
  },
  emptyInput: { bn: "আগে একটি লিংক পেস্ট করুন।", en: "Paste a link first." },
  developer: { bn: "Developer", en: "Developer" },
};

export function t(key: string, lang: Lang): string {
  const entry = UI[key];
  return entry ? entry[lang] : key;
}

const GENERIC: { explanation: LocalizedText; remediation: LocalizedText } = {
  explanation: {
    bn: "লিংকটিতে ঝুঁকির একটি চিহ্ন পাওয়া গেছে।",
    en: "A risk sign was found in this link.",
  },
  remediation: {
    bn: "নিশ্চিত না হয়ে লিংকটি খুলবেন না, PIN/OTP দেবেন না।",
    en: "Do not open it until sure, and never enter a PIN/OTP.",
  },
};

/** BN/EN explanation + remediation per Rust finding code. */
export const FINDING_TEXT: Record<
  string,
  { explanation: LocalizedText; remediation: LocalizedText }
> = {
  dangerous_scheme: {
    explanation: { bn: "লিংকটি বিপজ্জনক ধরনের (সাধারণ ওয়েব লিংক নয়)।", en: "The link uses a dangerous scheme, not a normal web link." },
    remediation: { bn: "লিংকটি খুলবেন না।", en: "Do not open this link." },
  },
  credentials_in_url: {
    explanation: { bn: "লিংকের ভিতরে পাসওয়ার্ড-জাতীয় তথ্য লুকানো আছে — প্রতারণার কৌশল।", en: "Credentials are hidden inside the URL — a deception trick." },
    remediation: { bn: "লিংকটি খুলবেন না।", en: "Do not open this link." },
  },
  encoded_host: {
    explanation: { bn: "আসল ঠিকানা কোড করে লুকানো হয়েছে।", en: "The real address is encoded to hide it." },
    remediation: { bn: "নিশ্চিত না হয়ে খুলবেন না।", en: "Do not open it until sure." },
  },
  non_ascii_host: {
    explanation: { bn: "ঠিকানায় অস্বাভাবিক অক্ষর আছে, দেখতে আসলের মতো নকল হতে পারে।", en: "The address has unusual characters and may imitate a real one." },
    remediation: { bn: "অফিসিয়াল অ্যাপ/ওয়েবসাইট নিজে টাইপ করে যান।", en: "Type the official app/site address yourself." },
  },
  punycode_host: {
    explanation: { bn: "ঠিকানাটি punycode আকারে — নকল নাম লুকানোর কৌশল হতে পারে।", en: "The address is punycode — it can hide a look-alike name." },
    remediation: { bn: "অফিসিয়াল ঠিকানা নিজে টাইপ করুন।", en: "Type the official address yourself." },
  },
  homograph_mixed_script: {
    explanation: { bn: "ঠিকানায় মিশ্র ভাষার অক্ষর — আসল নামের নকল হতে পারে।", en: "Mixed-script characters in the address — a possible look-alike." },
    remediation: { bn: "লিংকটি বিশ্বাস করবেন না।", en: "Do not trust this link." },
  },
  ip_host: {
    explanation: { bn: "নামের বদলে সরাসরি IP ঠিকানা ব্যবহার করা হয়েছে।", en: "A raw IP address is used instead of a name." },
    remediation: { bn: "ব্যাংক/মোবাইল ব্যাংকিংয়ের লিংক এমন হয় না — খুলবেন না।", en: "Banking links never look like this — do not open." },
  },
  encoded_ip_host: {
    explanation: { bn: "IP ঠিকানা কোড করে লুকানো হয়েছে।", en: "The IP address is encoded to hide it." },
    remediation: { bn: "লিংকটি খুলবেন না।", en: "Do not open this link." },
  },
  shortener: {
    explanation: { bn: "ছোট করা লিংক — আসল গন্তব্য দেখা যাচ্ছে না। অফলাইনে গন্তব্য জানা যায় না।", en: "A shortened link — the real destination is hidden and cannot be known offline." },
    remediation: { bn: "পাঠানো ব্যক্তিকে নিশ্চিত না করে খুলবেন না।", en: "Do not open until you trust the sender." },
  },
  risky_tld: {
    explanation: { bn: "এই ধরনের ডোমেইন প্রতারণায় বেশি ব্যবহৃত হয়।", en: "This domain type is commonly abused for scams." },
    remediation: { bn: "সতর্ক থাকুন, PIN/OTP দেবেন না।", en: "Be careful; never enter a PIN/OTP." },
  },
  many_subdomains: {
    explanation: { bn: "ঠিকানায় অনেকগুলো অংশ — আসল নাম লুকানোর কৌশল হতে পারে।", en: "Many subdomains — possibly hiding the real name." },
    remediation: { bn: "শেষের মূল ডোমেইনটি ভালো করে দেখুন।", en: "Check the main domain at the end carefully." },
  },
  unusual_port: {
    explanation: { bn: "অস্বাভাবিক পোর্ট ব্যবহার করা হয়েছে।", en: "An unusual port is used." },
    remediation: { bn: "নিশ্চিত না হয়ে খুলবেন না।", en: "Do not open until sure." },
  },
  executable_download: {
    explanation: { bn: "লিংকটি সরাসরি অ্যাপ/প্রোগ্রাম ডাউনলোডের দিকে যাচ্ছে।", en: "The link points to a direct app/program download." },
    remediation: { bn: "অপরিচিত উৎস থেকে অ্যাপ বসাবেন না।", en: "Do not install apps from unknown sources." },
  },
  http_not_encrypted: {
    explanation: { bn: "লিংকটি HTTPS নয় — তথ্য নিরাপদে যায় না।", en: "The link is not HTTPS — data is not encrypted." },
    remediation: { bn: "এখানে পাসওয়ার্ড/PIN দেবেন না।", en: "Never enter a password/PIN here." },
  },
  redirect_param: {
    explanation: { bn: "লিংকটি অন্য ঠিকানায় পাঠিয়ে দিতে পারে।", en: "The link may redirect to another address." },
    remediation: { bn: "গন্তব্য নিশ্চিত না হয়ে খুলবেন না।", en: "Do not open until the destination is sure." },
  },
  double_encoding: {
    explanation: { bn: "ঠিকানা দুইবার কোড করা — লুকানোর চেষ্টা।", en: "Double-encoded address — an attempt to hide it." },
    remediation: { bn: "লিংকটি বিশ্বাস করবেন না।", en: "Do not trust this link." },
  },
  brand_in_subdomain: {
    explanation: { bn: "ব্র্যান্ডের নাম ঠিকানার সামনের অংশে, কিন্তু মূল ডোমেইন অন্য কারো।", en: "The brand name is in a subdomain, but the main domain belongs to someone else." },
    remediation: { bn: "এটি অফিসিয়াল সাইট নয় — PIN/OTP দেবেন না।", en: "This is not the official site — never enter a PIN/OTP." },
  },
  fake_brand_domain: {
    explanation: { bn: "ব্র্যান্ডের নাম থাকলেও ডোমেইনটি অফিসিয়াল নয়।", en: "It uses a brand name but the domain is not official." },
    remediation: { bn: "লিংকটি খুলবেন না, PIN/OTP দেবেন না।", en: "Do not open it; never enter a PIN/OTP." },
  },
  typosquat: {
    explanation: { bn: "নামটি আসল ব্র্যান্ডের প্রায় একই রকম — বানান বদলে নকল করা।", en: "The name nearly matches a real brand — a spelling imitation." },
    remediation: { bn: "অফিসিয়াল ঠিকানা নিজে টাইপ করুন।", en: "Type the official address yourself." },
  },
  blocklist_match: {
    explanation: { bn: "ঠিকানাটি পরিচিত ক্ষতিকর তালিকায় আছে।", en: "The address is on a known-bad list." },
    remediation: { bn: "লিংকটি খুলবেন না।", en: "Do not open this link." },
  },
  threat_blocklist_match: {
    explanation: { bn: "ঠিকানাটি আমদানি করা threat তালিকায় আছে।", en: "The address matches the imported threat list." },
    remediation: { bn: "লিংকটি খুলবেন না।", en: "Do not open this link." },
  },
  user_blocklist_match: {
    explanation: { bn: "ঠিকানাটি আপনার নিজের block তালিকায় আছে।", en: "The address is on your own block list." },
    remediation: { bn: "লিংকটি খুলবেন না।", en: "Do not open this link." },
  },
  allowlisted_official: {
    explanation: { bn: "ঠিকানাটি পরিচিত অফিসিয়াল ডোমেইন।", en: "This is a known official domain." },
    remediation: { bn: "তবু পেজে PIN/OTP দেওয়ার আগে ঠিকানা মিলিয়ে নিন।", en: "Still verify the address before entering any PIN/OTP." },
  },
  keyword_secret: {
    explanation: { bn: "মেসেজে PIN/OTP/পাসওয়ার্ড চাওয়ার কথা আছে।", en: "The message asks for a PIN/OTP/password." },
    remediation: { bn: "কখনোই PIN/OTP কাউকে দেবেন না।", en: "Never share a PIN/OTP with anyone." },
  },
  keyword_prize: {
    explanation: { bn: "পুরস্কার/লটারির লোভ দেখানো হয়েছে।", en: "It promises a prize or lottery win." },
    remediation: { bn: "এ ধরনের মেসেজ সাধারণত প্রতারণা।", en: "Such messages are usually scams." },
  },
  keyword_urgent: {
    explanation: { bn: "তাড়াহুড়া করিয়ে সিদ্ধান্ত নেওয়ানোর চেষ্টা।", en: "It pressures you to act urgently." },
    remediation: { bn: "থামুন, অফিসিয়াল নম্বরে নিজে যোগাযোগ করুন।", en: "Stop and contact the official number yourself." },
  },
  keyword_money: {
    explanation: { bn: "টাকা পাঠানো/ফেরতের কথা বলা হয়েছে।", en: "It talks about sending or refunding money." },
    remediation: { bn: "অপরিচিত কাউকে টাকা পাঠাবেন না।", en: "Never send money to strangers." },
  },
  keyword_job: {
    explanation: { bn: "চাকরির প্রলোভন দেখানো হয়েছে।", en: "It offers an attractive job." },
    remediation: { bn: "আগে টাকা চাইলে প্রতারণা ধরে নিন।", en: "If money is asked first, treat it as a scam." },
  },
};

export function findingText(code: string): {
  explanation: LocalizedText;
  remediation: LocalizedText;
} {
  return FINDING_TEXT[code] ?? GENERIC;
}
