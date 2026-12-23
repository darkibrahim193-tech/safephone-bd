/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Minimal, bounded ASN.1 DER parser for X.509 certificates.
 * Runs fully in the browser. It reads metadata only; it does NOT verify
 * the chain of trust (that needs a root store and revocation data). */

const MAX_CERT_BYTES = 64 * 1024;

interface Tlv { tag: number; constructed: boolean; start: number; headerLen: number; length: number; end: number }

function readTlv(buf: Uint8Array, offset: number): Tlv {
  if (offset + 2 > buf.length) throw new Error("truncated");
  const first = buf[offset];
  const tag = first & 0x1f;
  const constructed = (first & 0x20) !== 0;
  const cls = first & 0xc0;
  let pos = offset + 1;
  if (tag === 0x1f) throw new Error("unsupported-tag");
  let length = buf[pos++];
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new Error("bad-length");
    if (pos + count > buf.length) throw new Error("truncated");
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + buf[pos++];
  }
  if (length < 0 || pos + length > buf.length) throw new Error("truncated");
  void cls;
  return { tag, constructed, start: offset, headerLen: pos - offset, length, end: pos + length };
}

function children(buf: Uint8Array, parent: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let pos = parent.start + parent.headerLen;
  while (pos < parent.end) {
    const child = readTlv(buf, pos);
    if (child.end > parent.end) throw new Error("overflow");
    out.push(child);
    pos = child.end;
    if (out.length > 512) throw new Error("too-many-elements");
  }
  if (pos !== parent.end) throw new Error("misaligned");
  return out;
}

function content(buf: Uint8Array, tlv: Tlv): Uint8Array {
  return buf.subarray(tlv.start + tlv.headerLen, tlv.end);
}

function decodeOid(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let value = 0;
  for (let i = 1; i < bytes.length; i++) {
    value = value * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) { parts.push(value); value = 0; }
  }
  return parts.join(".");
}

const OID_NAMES: Record<string, string> = {
  "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
  "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber",
  "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC",
  "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
  "1.2.840.113549.1.1.5": "SHA1withRSA", "1.2.840.113549.1.1.11": "SHA256withRSA",
  "1.2.840.113549.1.1.12": "SHA384withRSA", "1.2.840.113549.1.1.13": "SHA512withRSA",
  "1.2.840.113549.1.1.4": "MD5withRSA", "1.2.840.113549.1.1.14": "SHA224withRSA",
  "1.2.840.10045.4.3.2": "ECDSA-SHA256", "1.2.840.10045.4.3.3": "ECDSA-SHA384",
  "1.2.840.10045.4.1": "ECDSA-SHA1",
  "2.5.29.17": "subjectAltName", "2.5.29.19": "basicConstraints",
  "2.5.29.15": "keyUsage", "2.5.29.37": "extKeyUsage",
  "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
};

function decodeString(buf: Uint8Array, tlv: Tlv): string {
  const bytes = content(buf, tlv);
  if (tlv.tag === 30) { // BMPString UTF-16BE
    let s = "";
    for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode(bytes[i] * 256 + bytes[i + 1]);
    return s;
  }
  if (tlv.tag === 28) { // UniversalString UTF-32BE (rare)
    let s = "";
    for (let i = 0; i + 3 < bytes.length; i += 4) s += String.fromCodePoint(bytes[i + 2] * 256 + bytes[i + 3]);
    return s;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

function parseName(buf: Uint8Array, nameTlv: Tlv): string {
  const parts: string[] = [];
  for (const rdn of children(buf, nameTlv)) {
    for (const atv of children(buf, rdn)) {
      const pair = children(buf, atv);
      if (pair.length !== 2) continue;
      const oid = decodeOid(content(buf, pair[0]));
      const label = OID_NAMES[oid] ?? oid;
      parts.push(`${label}=${decodeString(buf, pair[1])}`);
    }
  }
  return parts.join(", ");
}

function parseTime(buf: Uint8Array, tlv: Tlv): Date {
  const s = new TextDecoder().decode(content(buf, tlv));
  let m: RegExpExecArray | null;
  if (tlv.tag === 23) { // UTCTime YYMMDDHHMMSSZ
    m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?/.exec(s);
    if (!m) throw new Error("bad-time");
    const year = Number(m[1]) < 50 ? 2000 + Number(m[1]) : 1900 + Number(m[1]);
    return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0)));
  }
  m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?/.exec(s); // GeneralizedTime
  if (!m) throw new Error("bad-time");
  return new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0)));
}

export function pemToDer(text: string): Uint8Array {
  const match = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(text);
  const body = (match ? match[1] : text).replace(/[^A-Za-z0-9+/=]/g, "");
  if (body.length < 16) throw new Error("not-a-certificate");
  let binary: string;
  try { binary = atob(body); } catch { throw new Error("not-a-certificate"); }
  if (binary.length > MAX_CERT_BYTES) throw new Error("too-large");
  const buf = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) buf[i] = binary.charCodeAt(i);
  return buf;
}

const Lc = (bn: string, en: string): LocalizedText => ({ bn, en });

export interface CertInfo {
  subject: string; issuer: string; serial: string;
  notBefore: string; notAfter: string;
  signatureAlgorithm: string; keyAlgorithm: string; keyBits: number | null;
  san: string[]; selfSigned: boolean; isCA: boolean | null;
}

export function parseCertificate(der: Uint8Array): CertInfo {
  if (der.length > MAX_CERT_BYTES) throw new Error("too-large");
  const root = readTlv(der, 0);
  if (root.tag !== 16 || !root.constructed) throw new Error("not-a-certificate");
  const top = children(der, root);
  if (top.length !== 3) throw new Error("not-a-certificate");
  const tbs = children(der, top[0]);
  let i = 0;
  if ((der[tbs[0].start] & 0xc0) === 0x80) i = 1; // [0] version
  const serialBytes = content(der, tbs[i]);
  const serial = [...serialBytes].map((b) => b.toString(16).padStart(2, "0")).join(":").toUpperCase();
  const sigAlgTlv = children(der, tbs[i + 1])[0];
  const signatureAlgorithm = OID_NAMES[decodeOid(content(der, sigAlgTlv))] ?? decodeOid(content(der, sigAlgTlv));
  const issuer = parseName(der, tbs[i + 2]);
  const validity = children(der, tbs[i + 3]);
  const notBefore = parseTime(der, validity[0]);
  const notAfter = parseTime(der, validity[1]);
  const subject = parseName(der, tbs[i + 4]);

  const spki = children(der, tbs[i + 5]);
  const keyAlgOid = decodeOid(content(der, children(der, spki[0])[0]));
  const keyAlgorithm = OID_NAMES[keyAlgOid] ?? keyAlgOid;
  let keyBits: number | null = null;
  if (keyAlgorithm === "RSA") {
    try {
      const bitString = content(der, spki[1]).subarray(1); // skip unused-bits byte
      const rsaSeq = readTlv(bitString, 0);
      const modulus = content(bitString, children(bitString, rsaSeq)[0]);
      const firstNonZero = modulus.findIndex((b) => b !== 0);
      const trimmed = firstNonZero >= 0 ? modulus.subarray(firstNonZero) : modulus;
      if (trimmed.length) {
        let bits = (trimmed.length - 1) * 8;
        let topByte = trimmed[0];
        while (topByte) { bits++; topByte >>= 1; }
        keyBits = bits;
      }
    } catch { keyBits = null; }
  } else if (keyAlgorithm === "EC") {
    const point = content(der, spki[1]).subarray(1);
    if (point.length > 1) keyBits = (point.length - 1) * 4; // uncompressed point: 2 coords
  } else if (keyAlgorithm === "Ed25519") keyBits = 256;

  const san: string[] = [];
  let isCA: boolean | null = null;
  for (let j = i + 6; j < tbs.length; j++) {
    if ((der[tbs[j].start] & 0xc0) !== 0x80 || (der[tbs[j].start] & 0x1f) !== 3) continue;
    const extSeq = children(der, tbs[j])[0];
    for (const ext of children(der, extSeq)) {
      const parts = children(der, ext);
      const oid = decodeOid(content(der, parts[0]));
      const valueTlv = parts[parts.length - 1];
      const valueBytes = content(der, valueTlv);
      try {
        if (oid === "2.5.29.17") {
          const seq = readTlv(valueBytes, 0);
          for (const gn of children(valueBytes, seq)) {
            const kind = gn.tag;
            const raw = content(valueBytes, gn);
            if (kind === 2) san.push(new TextDecoder().decode(raw));
            else if (kind === 7) san.push([...raw].join("."));
            else if (kind === 6) san.push(new TextDecoder().decode(raw));
            if (san.length > 64) break;
          }
        } else if (oid === "2.5.29.19") {
          const seq = readTlv(valueBytes, 0);
          const bc = children(valueBytes, seq);
          isCA = bc.length > 0 && bc[0].tag === 1 && content(valueBytes, bc[0])[0] !== 0;
        }
      } catch { /* extension parse is best-effort */ }
    }
  }

  return {
    subject, issuer, serial,
    notBefore: notBefore.toISOString(), notAfter: notAfter.toISOString(),
    signatureAlgorithm, keyAlgorithm, keyBits, san,
    selfSigned: subject !== "" && subject === issuer,
    isCA,
  };
}

export function analyzeCertificate(text: string, now: Date = new Date()): AnalysisResult {
  if (!text.trim()) throw new Error("empty");
  if (/PRIVATE KEY/.test(text)) throw new Error("private-key");
  const info = parseCertificate(pemToDer(text));
  const specs: Array<{
    id: string; category: string; severity: Severity; confidence: number;
    evidence: string; explanation: LocalizedText; remediation: LocalizedText;
  }> = [];
  const notAfter = new Date(info.notAfter);
  const notBefore = new Date(info.notBefore);
  const daysLeft = Math.floor((notAfter.getTime() - now.getTime()) / 86400000);

  if (now > notAfter) specs.push({
    id: "CERT-001", category: "certificate", severity: "HIGH", confidence: 100,
    evidence: `Expired ${info.notAfter}`,
    explanation: Lc("Certificate-এর মেয়াদ শেষ হয়ে গেছে।", "The certificate has expired."),
    remediation: Lc("নতুন certificate নিন; মেয়াদোত্তীর্ণ সাইটে তথ্য দেবেন না।", "Renew the certificate; do not submit data to an expired site."),
  });
  else if (daysLeft <= 30) specs.push({
    id: "CERT-002", category: "certificate", severity: "MEDIUM", confidence: 100,
    evidence: `Expires ${info.notAfter} (${daysLeft} days left)`,
    explanation: Lc(`Certificate-এর মেয়াদ আর মাত্র ${daysLeft} দিন।`, `The certificate expires in ${daysLeft} day(s).`),
    remediation: Lc("মেয়াদ শেষের আগেই renew করুন।", "Renew before it expires."),
  });
  if (now < notBefore) specs.push({
    id: "CERT-003", category: "certificate", severity: "MEDIUM", confidence: 100,
    evidence: `Not valid before ${info.notBefore}`,
    explanation: Lc("Certificate এখনো কার্যকর হয়নি।", "The certificate is not valid yet."),
    remediation: Lc("ডিভাইসের তারিখ ঠিক আছে কিনা দেখুন।", "Check the device date."),
  });
  if (info.selfSigned) specs.push({
    id: "CERT-004", category: "certificate", severity: "MEDIUM", confidence: 90,
    evidence: `Subject = Issuer (${info.subject})`,
    explanation: Lc(
      "Certificate self-signed মনে হচ্ছে — কোনো বিশ্বস্ত কর্তৃপক্ষ যাচাই করেনি। নিজের পরীক্ষার সার্ভার ছাড়া এটি সতর্কতার কারণ।",
      "The certificate appears self-signed — no trusted authority verified it. Outside your own test server this is a warning sign."),
    remediation: Lc("Public সাইট হলে বিশ্বস্ত CA থেকে certificate নিন।", "For a public site, use a certificate from a trusted CA."),
  });
  if (/MD5|SHA1/.test(info.signatureAlgorithm)) specs.push({
    id: "CERT-005", category: "certificate", severity: "HIGH", confidence: 100,
    evidence: `Signature algorithm: ${info.signatureAlgorithm}`,
    explanation: Lc("দুর্বল signature algorithm (MD5/SHA1) ব্যবহার করা হয়েছে।", "A weak signature algorithm (MD5/SHA1) is used."),
    remediation: Lc("SHA-256 বা তার বেশি দিয়ে নতুন certificate নিন।", "Reissue with SHA-256 or stronger."),
  });
  if (info.keyAlgorithm === "RSA" && info.keyBits !== null && info.keyBits < 2048) specs.push({
    id: "CERT-006", category: "certificate", severity: "HIGH", confidence: 100,
    evidence: `RSA key: ${info.keyBits} bits`,
    explanation: Lc(`RSA key মাত্র ${info.keyBits}-bit — ভাঙা সম্ভব।`, `The RSA key is only ${info.keyBits} bits — breakable.`),
    remediation: Lc("অন্তত 2048-bit key ব্যবহার করুন।", "Use at least a 2048-bit key."),
  });
  if (info.san.length === 0) specs.push({
    id: "CERT-007", category: "certificate", severity: "MEDIUM", confidence: 85,
    evidence: "No subjectAltName extension",
    explanation: Lc("SAN নেই — আধুনিক ব্রাউজার শুধু CN দেখে certificate মানে না।", "No SAN — modern browsers do not accept CN-only certificates."),
    remediation: Lc("Domain নাম SAN-এ দিয়ে certificate নিন।", "Reissue with the domain in SAN."),
  });
  if (info.isCA) specs.push({
    id: "CERT-008", category: "certificate", severity: "INFO", confidence: 95,
    evidence: "basicConstraints CA:TRUE",
    explanation: Lc("এটি CA certificate — অন্য certificate সই করতে পারে।", "This is a CA certificate — it can sign other certificates."),
    remediation: Lc("CA key অত্যন্ত সুরক্ষিত রাখুন।", "Protect the CA key carefully."),
  });

  return makeResult("web-certificate", { kind: "certificate", value: info.subject || "certificate" }, specs, {
    subject: info.subject,
    issuer: info.issuer,
    serial: info.serial,
    notBefore: info.notBefore,
    notAfter: info.notAfter,
    signatureAlgorithm: info.signatureAlgorithm,
    keyAlgorithm: info.keyAlgorithm,
    keyBits: info.keyBits === null ? "unknown" : String(info.keyBits),
    san: info.san.join(", ") || "none",
    selfSigned: String(info.selfSigned),
    chainTrust: "not-verified-offline",
  });
}
