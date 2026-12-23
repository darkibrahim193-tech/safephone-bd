/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { parseCertificate, pemToDer } from "./cert.js";
import type { CertInfo } from "./cert.js";
import { identityRoleCan } from "./identity.js";
import type { IdentityAction, IdentityRole } from "./identity.js";
import { makeResult, redact } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 27 — Network Defense, Zero Trust Networking & Secure
 * Communications. Everything here is offline analysis of data the
 * user supplies (manual assets, imported records/configs/certificates)
 * plus policy simulation. This module performs NO network access:
 * no scanning, no packet capture, no interception, no LAN discovery
 * (browsers cannot do those, and SafePhone BD does not fake them).
 * Active checks remain only the existing user-tapped live DNS/TLS/HTTP
 * flows and the Phase 17 allowlisted API tests. */

export const NETWORK_LIMITS = {
  maxAssets: 500,
  maxImportBytes: 512 * 1024,
  maxConfigBytes: 256 * 1024,
  maxDnsRecords: 2000,
  maxCertificates: 8,
  maxFindings: 1000,
  maxAuthorizations: 200,
};

const NL = (bn: string, en: string): LocalizedText => ({ bn, en });
const netClean = (v: unknown, max = 200): string =>
  typeof v === "string" ? v.trim().slice(0, max) : "";

export interface NetFinding {
  id: string;
  category: string;
  severity: Severity;
  confidence: number;
  evidence: string;
  explanation: LocalizedText;
  remediation: LocalizedText;
  assetId?: string;
  line?: number;
  /** CONFIRMED = directly observed in supplied data;
   * POTENTIAL = indicator that needs manual verification. */
  verification: "CONFIRMED" | "POTENTIAL";
}

function finding(
  id: string, category: string, severity: Severity, confidence: number,
  evidence: string, explanation: LocalizedText, remediation: LocalizedText,
  extra: Partial<NetFinding> = {},
): NetFinding {
  return {
    id, category, severity, confidence,
    evidence: redact(evidence)
      .replace(/((?:passphrase|psk|community|wifi[_-]?password)\s*[:=]\s*['"]?)[^\s'"]+/gi, "$1[redacted]")
      .slice(0, 512),
    explanation, remediation,
    verification: extra.verification ?? "CONFIRMED",
    ...(extra.assetId ? { assetId: extra.assetId } : {}),
    ...(extra.line ? { line: extra.line } : {}),
  };
}

export function netFindingsToResult(
  scannerId: string, referenceValue: string, findings: NetFinding[],
  details?: Record<string, string>,
): AnalysisResult {
  return makeResult(scannerId, { kind: "network", value: referenceValue },
    findings.map((f) => ({
      id: f.id, category: f.category, severity: f.severity,
      confidence: f.confidence, evidence: f.evidence,
      explanation: f.explanation, remediation: f.remediation,
      ruleId: f.id, verification: f.verification,
      ...(f.line ? { line: f.line } : {}),
    })), details);
}

/** Shape findings as Phase 24 SOC event inputs (no secrets, source
 * labelled). The caller ingests them into SocStore explicitly. */
export function netFindingsToSocEvents(
  findings: NetFinding[], assetLabel = "",
): Array<Record<string, unknown>> {
  return findings.map((f) => ({
    type: "network-finding",
    title: `${f.id}: ${f.explanation.en}`.slice(0, 200),
    severity: f.severity,
    sourceModule: "network-defense",
    assetId: f.assetId ?? "",
    assetLabel,
    evidenceRef: f.id,
    confidence: f.confidence,
    ruleId: f.id,
    detail: redact(f.evidence).slice(0, 500),
  }));
}

/* ---------------- IP / host classification & SSRF guards ---------------- */

export function parseIpv4(text: string): number[] | null {
  const parts = text.trim().split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    nums.push(n);
  }
  return nums;
}

export type IpClass = "public" | "private" | "loopback" | "link-local"
  | "metadata" | "reserved" | "multicast" | "unspecified" | "invalid";

export function classifyIpv4(text: string): IpClass {
  const ip = parseIpv4(text);
  if (!ip) return "invalid";
  const [a, b] = ip;
  const joined = ip.join(".");
  if (joined === "169.254.169.254" || joined === "100.100.100.200") {
    return "metadata";
  }
  if (a === 0 && b === 0 && ip[2] === 0 && ip[3] === 0) return "unspecified";
  if (a === 127) return "loopback";
  if (a === 10 || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) {
    return "private";
  }
  if (a === 169 && b === 254) return "link-local";
  if (a >= 224 && a <= 239) return "multicast";
  if (a === 0 || a >= 240 || (a === 192 && b === 0)
    || (a === 198 && (b === 18 || b === 19))
    || (a === 198 && b === 51) || (a === 203 && b === 0)
    || (a === 192 && b === 88)) {
    return "reserved";
  }
  return "public";
}

export function classifyIpv6(text: string): IpClass {
  const host = text.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "fd00:ec2::254") return "metadata";
  if (host === "::1") return "loopback";
  if (host === "::") return "unspecified";
  if (/^fe[89ab]/.test(host)) return "link-local";
  if (/^f[cd]/.test(host)) return "private";
  if (host.startsWith("ff")) return "multicast";
  if (host.startsWith("::ffff:")) {
    return classifyIpv4(host.slice(7));
  }
  if (!/^[0-9a-f:]+$/.test(host) || !host.includes(":")) return "invalid";
  return "public";
}

/** Detect non-standard IPv4 encodings (decimal, hex, octal) that some
 * resolvers accept and attackers use to bypass allowlists. */
export function isEncodedIpv4(host: string): boolean {
  const h = host.trim().toLowerCase();
  if (/^\d+$/.test(h) && Number(h) > 255) return true;
  if (/^0x[0-9a-f]+$/.test(h)) return true;
  const parts = h.split(".");
  return parts.length === 4 && parts.some((p) =>
    /^0x[0-9a-f]+$/.test(p) || /^0\d+$/.test(p));
}

export interface TargetCheck {
  allowed: boolean;
  host: string;
  kind: "domain" | "ipv4" | "ipv6" | "invalid";
  ipClass: IpClass | "n/a";
  reasons: string[];
}

/** SSRF guard for any user-directed target. Blocks by default:
 * non-http(s) schemes, embedded credentials, localhost/internal
 * names, private/loopback/link-local/reserved/metadata addresses and
 * encoded-IP tricks. A public domain name can still resolve to a
 * private address (DNS rebinding); that can only be checked at
 * connection time by the platform, which is stated, not faked. */
export function checkTargetSafety(raw: string): TargetCheck {
  const reasons: string[] = [];
  const text = netClean(raw, 2048);
  let host = text;
  let scheme = "";
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    try {
      const url = new URL(text);
      scheme = url.protocol.replace(":", "");
      host = url.hostname;
      if (url.username || url.password) {
        reasons.push("URL contains embedded credentials");
      }
    } catch {
      return { allowed: false, host: text, kind: "invalid",
        ipClass: "invalid", reasons: ["unparseable URL"] };
    }
    if (scheme !== "http" && scheme !== "https") {
      reasons.push(`scheme "${scheme}" is not http/https`);
    }
  } else {
    host = text.split("/")[0].split(":")[0];
  }
  host = host.toLowerCase().replace(/\.$/, "");
  if (!host) {
    return { allowed: false, host, kind: "invalid",
      ipClass: "invalid", reasons: ["empty host"] };
  }
  if (host === "localhost" || host.endsWith(".localhost")
    || host.endsWith(".local") || host.endsWith(".internal")
    || host.endsWith(".intranet") || host.endsWith(".home.arpa")) {
    reasons.push("local/internal hostname");
    return { allowed: false, host, kind: "domain",
      ipClass: "loopback", reasons };
  }
  if (isEncodedIpv4(host)) {
    reasons.push("encoded IP address form (possible allowlist bypass)");
    return { allowed: false, host, kind: "ipv4",
      ipClass: "reserved", reasons };
  }
  const v4 = parseIpv4(host);
  if (v4) {
    const cls = classifyIpv4(host);
    if (cls !== "public") reasons.push(`${cls} IPv4 address`);
    return { allowed: reasons.length === 0, host, kind: "ipv4",
      ipClass: cls, reasons };
  }
  if (host.includes(":") || host.startsWith("[")) {
    const cls = classifyIpv6(host);
    if (cls !== "public") reasons.push(`${cls} IPv6 address`);
    return { allowed: reasons.length === 0, host, kind: "ipv6",
      ipClass: cls, reasons };
  }
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/
    .test(host)) {
    reasons.push("not a valid public domain name");
    return { allowed: false, host, kind: "invalid",
      ipClass: "invalid", reasons };
  }
  return { allowed: reasons.length === 0, host, kind: "domain",
    ipClass: "n/a", reasons };
}

/** Validate a redirect chain: every hop must pass the SSRF guard and,
 * when an allowlist is given, stay on an allowlisted host. */
export function validateRedirectChain(
  urls: string[], allowlist: string[] = [],
): { ok: boolean; blockedAt: number; reasons: string[] } {
  const allowedHosts = new Set(allowlist.map((h) =>
    h.toLowerCase().replace(/\.$/, "")));
  for (let i = 0; i < urls.length; i++) {
    const check = checkTargetSafety(urls[i]);
    if (!check.allowed) {
      return { ok: false, blockedAt: i,
        reasons: [`hop ${i + 1} (${check.host}): ${check.reasons.join("; ")}`] };
    }
    if (allowedHosts.size && !allowedHosts.has(check.host)) {
      return { ok: false, blockedAt: i,
        reasons: [`hop ${i + 1} leaves the allowlist (${check.host})`] };
    }
  }
  return { ok: true, blockedAt: -1, reasons: [] };
}

export function hostnameMatches(pattern: string, hostname: string): boolean {
  const p = pattern.trim().toLowerCase().replace(/\.$/, "");
  const h = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!p || !h) return false;
  if (p === h) return true;
  if (p.startsWith("*.")) {
    const suffix = p.slice(1); // ".example.com"
    if (!h.endsWith(suffix)) return false;
    const left = h.slice(0, h.length - suffix.length);
    return left.length > 0 && !left.includes(".");
  }
  return false;
}

/* ---------------- authorized asset inventory ---------------- */

export type NetEnvironment = "production" | "staging" | "lab" | "personal";
export type NetExposure = "internet" | "internal" | "isolated";

export interface NetAsset {
  id: string;
  name: string;
  host: string;
  owner: string;
  environment: NetEnvironment;
  exposure: NetExposure;
  services: string[];
  zone: string;
  createdAt: string;
}

export interface NetAuthorization {
  id: string;
  target: string;
  authorizedBy: string;
  scope: string;
  grantedAt: string;
  expiresAt: string;
}

export class NetworkStore {
  assets: NetAsset[] = [];
  authorizations: NetAuthorization[] = [];
  findings: NetFinding[] = [];
  audit: Array<{ at: string; action: string; detail: string }> = [];
  private seq = 0;

  private log(action: string, detail: string): void {
    this.audit.push({ at: new Date().toISOString(), action,
      detail: redact(detail).slice(0, 300) });
    if (this.audit.length > 500) this.audit.splice(0, this.audit.length - 500);
  }

  addAsset(input: Partial<NetAsset>): NetAsset {
    if (this.assets.length >= NETWORK_LIMITS.maxAssets) {
      throw new Error("asset-limit");
    }
    const host = netClean(input.host, 255).toLowerCase();
    const name = netClean(input.name, 120) || host;
    if (!host) throw new Error("host-required");
    if (this.assets.some((a) => a.host === host)) {
      throw new Error("duplicate-asset");
    }
    const asset: NetAsset = {
      id: `net-asset-${++this.seq}`,
      name, host,
      owner: netClean(input.owner, 120),
      environment: (["production", "staging", "lab", "personal"]
        .includes(input.environment ?? "")
        ? input.environment : "personal") as NetEnvironment,
      exposure: (["internet", "internal", "isolated"]
        .includes(input.exposure ?? "")
        ? input.exposure : "internal") as NetExposure,
      services: Array.isArray(input.services)
        ? input.services.map((s) => netClean(s, 60)).filter(Boolean).slice(0, 32)
        : [],
      zone: netClean(input.zone, 60) || "default",
      createdAt: new Date().toISOString(),
    };
    this.assets.push(asset);
    this.log("asset.add", `${asset.host} (${asset.exposure})`);
    return asset;
  }

  removeAsset(id: string): boolean {
    const before = this.assets.length;
    this.assets = this.assets.filter((a) => a.id !== id);
    if (this.assets.length !== before) this.log("asset.remove", id);
    return this.assets.length !== before;
  }

  /** Import assets from JSON (array or {assets:[...]}) or CSV with a
   * header row containing at least host. Malformed rows are counted,
   * never silently turned into assets. */
  importAssets(text: string): { added: number; skipped: number } {
    if (text.length > NETWORK_LIMITS.maxImportBytes) {
      throw new Error("too-large");
    }
    let rows: Array<Record<string, unknown>> = [];
    const trimmed = text.trim();
    if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
      const parsed = JSON.parse(trimmed) as unknown;
      const list = Array.isArray(parsed) ? parsed
        : (parsed as { assets?: unknown }).assets;
      if (!Array.isArray(list)) throw new Error("bad-import");
      rows = list.filter((r) => r && typeof r === "object")
        .slice(0, NETWORK_LIMITS.maxAssets) as Array<Record<string, unknown>>;
    } else {
      const lines = trimmed.split(/\r?\n/).filter((l) => l.trim());
      if (lines.length < 2) throw new Error("bad-import");
      const header = lines[0].split(",").map((h) => h.trim().toLowerCase());
      if (!header.includes("host")) throw new Error("bad-import");
      rows = lines.slice(1, NETWORK_LIMITS.maxAssets + 1).map((line) => {
        const cells = line.split(",");
        const row: Record<string, unknown> = {};
        header.forEach((h, i) => { row[h] = (cells[i] ?? "").trim(); });
        if (typeof row.services === "string") {
          row.services = row.services.split(";").map((s) => s.trim());
        }
        return row;
      });
    }
    let added = 0; let skipped = 0;
    for (const row of rows) {
      try {
        this.addAsset(row as Partial<NetAsset>);
        added++;
      } catch { skipped++; }
    }
    this.log("asset.import", `added ${added}, skipped ${skipped}`);
    return { added, skipped };
  }

  recordFindings(findings: NetFinding[]): void {
    this.findings.push(...findings);
    if (this.findings.length > NETWORK_LIMITS.maxFindings) {
      this.findings.splice(0, this.findings.length - NETWORK_LIMITS.maxFindings);
    }
    this.log("findings.record", `${findings.length} finding(s)`);
  }

  /** Risk 0-100 from linked real findings + exposure only. No
   * findings means low measured risk, not a claim of safety. */
  assetRisk(asset: NetAsset): { score: number; band: string; factors: string[] } {
    const linked = this.findings.filter((f) => f.assetId === asset.id
      || f.evidence.toLowerCase().includes(asset.host));
    const weights: Record<Severity, number> = {
      INFO: 1, LOW: 4, MEDIUM: 10, HIGH: 22, CRITICAL: 40,
    };
    let score = 0;
    const factors: string[] = [];
    for (const f of linked) score += weights[f.severity];
    if (linked.length) factors.push(`${linked.length} linked finding(s)`);
    if (asset.exposure === "internet") { score += 10; factors.push("internet-exposed"); }
    if (asset.environment === "production") { score += 5; factors.push("production"); }
    const risky = asset.services.filter((s) =>
      /^(telnet|ftp|rdp|smb|vnc|snmp)/i.test(s));
    if (risky.length) {
      score += risky.length * 8;
      factors.push(`risky service(s): ${risky.join(", ")}`);
    }
    score = Math.min(100, score);
    const band = score >= 70 ? "critical" : score >= 45 ? "high"
      : score >= 20 ? "medium" : score > 0 ? "low" : "minimal-measured";
    return { score, band, factors };
  }

  addAuthorization(input: Partial<NetAuthorization>): NetAuthorization {
    if (this.authorizations.length >= NETWORK_LIMITS.maxAuthorizations) {
      throw new Error("authorization-limit");
    }
    const target = netClean(input.target, 255).toLowerCase();
    const authorizedBy = netClean(input.authorizedBy, 120);
    if (!target || !authorizedBy) throw new Error("authorization-fields");
    const now = new Date();
    const expires = input.expiresAt && !Number.isNaN(Date.parse(input.expiresAt))
      ? new Date(input.expiresAt).toISOString()
      : new Date(now.getTime() + 30 * 86400000).toISOString();
    const record: NetAuthorization = {
      id: `net-auth-${++this.seq}`, target, authorizedBy,
      scope: netClean(input.scope, 300) || "passive assessment",
      grantedAt: now.toISOString(), expiresAt: expires,
    };
    this.authorizations.push(record);
    this.log("authorization.add", `${target} by ${authorizedBy}`);
    return record;
  }

  /** A target is assessable only with an unexpired authorization
   * record AND a passing SSRF guard. Authorization never overrides
   * the metadata/private block for active checks. */
  checkAssessmentTarget(target: string, now = new Date()): {
    allowed: boolean; reasons: string[]; safety: TargetCheck;
  } {
    const safety = checkTargetSafety(target);
    const reasons: string[] = [];
    if (!safety.allowed) {
      reasons.push(`SSRF guard: ${safety.reasons.join("; ")}`);
    }
    const host = safety.host;
    const record = this.authorizations.find((a) =>
      (a.target === host || host.endsWith(`.${a.target}`))
      && Date.parse(a.expiresAt) > now.getTime());
    if (!record) reasons.push("no unexpired authorization record for target");
    return { allowed: reasons.length === 0, reasons, safety };
  }

  summary(): Record<string, number> {
    return {
      assets: this.assets.length,
      authorizations: this.authorizations.length,
      findings: this.findings.length,
      internetExposed: this.assets.filter((a) => a.exposure === "internet").length,
    };
  }
}

/** Recommendation-only segmentation guidance from the inventory. */
export function segmentationRecommendations(store: NetworkStore): string[] {
  const out: string[] = [];
  const zones = new Map<string, NetAsset[]>();
  for (const asset of store.assets) {
    zones.set(asset.zone, [...(zones.get(asset.zone) ?? []), asset]);
  }
  for (const [zone, assets] of zones) {
    const internet = assets.filter((a) => a.exposure === "internet");
    const internal = assets.filter((a) => a.exposure !== "internet");
    if (internet.length && internal.length) {
      out.push(`Zone "${zone}" mixes internet-exposed (${internet.map((a) => a.host).join(", ")}) and internal assets — separate them so a public compromise cannot reach internal systems directly.`);
    }
    const prod = assets.filter((a) => a.environment === "production");
    const lab = assets.filter((a) => a.environment === "lab");
    if (prod.length && lab.length) {
      out.push(`Zone "${zone}" mixes production and lab assets — isolate the lab; lab systems usually have weaker controls.`);
    }
  }
  for (const asset of store.assets) {
    if (asset.exposure === "internet"
      && asset.services.some((s) => /^(telnet|ftp|rdp|smb|vnc)/i.test(s))) {
      out.push(`${asset.host} exposes a risky service to the internet (${asset.services.join(", ")}) — put it behind a VPN/jump host or restrict by source IP.`);
    }
  }
  if (!out.length && store.assets.length) {
    out.push("No segmentation issue is visible from the supplied inventory. This is not proof the real network is segmented — verify switch/firewall rules.");
  }
  return out;
}

export function passiveChecklist(asset: NetAsset): string[] {
  return [
    `Confirm ownership/authorization for ${asset.host} is recorded and unexpired`,
    "Review DNS records (SPF/DKIM/DMARC/CAA/DNSSEC indicators) from supplied records",
    "Review TLS certificate (expiry, hostname, key size, chain) from supplied PEM",
    "Review exposed services against the authorized service list",
    "Check configuration exports for default credentials and unsafe protocols",
    "Record findings with evidence; do not probe beyond the authorized scope",
  ];
}

/* ---------------- DNS security analysis (offline) ---------------- */

export interface DnsRecord {
  name: string;
  type: string;
  ttl: number | null;
  value: string;
}

const DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA",
  "DS", "DNSKEY", "SRV", "PTR", "TLSA", "SSHFP", "NAPTR", "SVCB", "HTTPS"];

/** Parse supplied DNS records: JSON array, or zone-style lines
 * ("name ttl IN TYPE value", "name TYPE value", "TYPE value"). */
export function parseDnsRecords(text: string): {
  records: DnsRecord[]; malformed: number;
} {
  if (text.length > NETWORK_LIMITS.maxImportBytes) throw new Error("too-large");
  const trimmed = text.trim();
  if (!trimmed) return { records: [], malformed: 0 };
  if (trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!Array.isArray(parsed)) throw new Error("bad-import");
    const records: DnsRecord[] = [];
    let malformed = 0;
    for (const row of parsed.slice(0, NETWORK_LIMITS.maxDnsRecords)) {
      const r = row as Record<string, unknown>;
      const type = netClean(r?.type, 10).toUpperCase();
      const value = netClean(r?.value ?? r?.data, 1024);
      if (!DNS_TYPES.includes(type) || !value) { malformed++; continue; }
      records.push({
        name: netClean(r.name, 255).toLowerCase() || "@",
        type,
        ttl: typeof r.ttl === "number" && Number.isFinite(r.ttl) ? r.ttl : null,
        value,
      });
    }
    return { records, malformed };
  }
  const records: DnsRecord[] = [];
  let malformed = 0;
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith(";") || line.startsWith("#")) continue;
    if (records.length >= NETWORK_LIMITS.maxDnsRecords) break;
    const tokens = line.split(/\s+/);
    const typeIdx = tokens.findIndex((t) => DNS_TYPES.includes(t.toUpperCase()));
    if (typeIdx < 0 || typeIdx === tokens.length - 1) { malformed++; continue; }
    const before = tokens.slice(0, typeIdx);
    const ttlToken = before.find((t) => /^\d+$/.test(t));
    const nameToken = before.find((t) => !/^\d+$/.test(t)
      && t.toUpperCase() !== "IN");
    records.push({
      name: (nameToken ?? "@").toLowerCase().replace(/\.$/, ""),
      type: tokens[typeIdx].toUpperCase(),
      ttl: ttlToken ? Number(ttlToken) : null,
      value: tokens.slice(typeIdx + 1).join(" ").replace(/^"|"$/g, ""),
    });
  }
  return { records, malformed };
}

/** Suffixes of services where a dangling CNAME is a known subdomain-
 * takeover indicator. Presence is an indicator, never proof. */
const TAKEOVER_PRONE_SUFFIXES = [
  ".github.io", ".herokuapp.com", ".s3.amazonaws.com", ".azurewebsites.net",
  ".cloudapp.net", ".ghost.io", ".surge.sh", ".bitbucket.io",
  ".pantheonsite.io", ".zendesk.com", ".shopify.com", ".myshopify.com",
  ".tumblr.com", ".wordpress.com", ".fastly.net", ".netlify.app",
];

export function analyzeDnsZone(
  records: DnsRecord[], domain = "",
): { findings: NetFinding[]; details: Record<string, string> } {
  const findings: NetFinding[] = [];
  const of = (type: string) => records.filter((r) => r.type === type);
  const txt = of("TXT").map((r) => r.value);
  const spf = txt.find((v) => /^v=spf1/i.test(v));
  const dmarc = txt.find((v) => /^v=dmarc1/i.test(v));
  const dkim = txt.find((v) => /^v=dkim1/i.test(v))
    ?? records.find((r) => r.name.includes("_domainkey"))?.value;
  const hasMail = of("MX").length > 0;

  if (!spf) findings.push(finding("NET-DNS-001", "dns", hasMail ? "HIGH" : "MEDIUM", 95,
    "No SPF TXT record in supplied records",
    NL("SPF record নেই — অন্য কেউ এই domain-এর নামে মেইল পাঠাতে পারে।", "No SPF record — others can send mail claiming this domain."),
    NL("v=spf1 … -all record যোগ করুন।", "Publish an SPF record ending in -all.")));
  else if (/(?:^|\s)\+all\b/.test(spf)) findings.push(finding("NET-DNS-002", "dns", "HIGH", 98,
    spf,
    NL("SPF-এ +all — সবাইকে মেইল পাঠানোর অনুমতি দেওয়া হয়েছে।", "SPF +all authorizes everyone to send mail for the domain."),
    NL("-all ব্যবহার করুন।", "Use -all (hard fail).")));
  else if (/(?:^|\s)\?all\b/.test(spf)) findings.push(finding("NET-DNS-002", "dns", "MEDIUM", 95,
    spf,
    NL("SPF-এ ?all (neutral) — কার্যকর সুরক্ষা নেই।", "SPF ?all (neutral) gives no real protection."),
    NL("~all বা -all ব্যবহার করুন।", "Use ~all or -all.")));

  if (!dmarc) findings.push(finding("NET-DNS-003", "dns", hasMail ? "HIGH" : "MEDIUM", 95,
    "No DMARC TXT record in supplied records",
    NL("DMARC record নেই — ভুয়া মেইল আটকানোর নীতি নেই।", "No DMARC record — no policy against spoofed mail."),
    NL("_dmarc-এ v=DMARC1; p=quarantine যোগ করুন।", "Publish _dmarc TXT v=DMARC1 with p=quarantine or reject.")));
  else if (/p\s*=\s*none/i.test(dmarc)) findings.push(finding("NET-DNS-004", "dns", "MEDIUM", 98,
    dmarc,
    NL("DMARC p=none — শুধু পর্যবেক্ষণ, ভুয়া মেইল আটকায় না।", "DMARC p=none is monitoring only; spoofed mail is not blocked."),
    NL("রিপোর্ট দেখে p=quarantine/reject করুন।", "Move to p=quarantine, then p=reject.")));

  if (hasMail && !dkim) findings.push(finding("NET-DNS-005", "dns", "MEDIUM", 80,
    "MX present but no DKIM record in supplied records",
    NL("মেইল সার্ভার আছে কিন্তু DKIM record পাওয়া যায়নি (selector আলাদা হতে পারে)।", "Mail servers exist but no DKIM record was supplied (the selector may differ)."),
    NL("DKIM selector record যাচাই করে প্রকাশ করুন।", "Verify and publish the DKIM selector record."),
    { verification: "POTENTIAL" }));

  if (!of("CAA").length) findings.push(finding("NET-DNS-006", "dns", "LOW", 90,
    "No CAA record in supplied records",
    NL("CAA record নেই — যেকোনো CA এই domain-এর certificate দিতে পারে।", "No CAA record — any CA may issue certificates for this domain."),
    NL("CAA record দিয়ে অনুমোদিত CA সীমিত করুন।", "Restrict issuing CAs with a CAA record.")));

  for (const record of of("CNAME")) {
    const target = record.value.toLowerCase().replace(/\.$/, "");
    const prone = TAKEOVER_PRONE_SUFFIXES.some((s) => target.endsWith(s));
    if (prone) findings.push(finding("NET-DNS-007", "dns", "MEDIUM", 60,
      `${record.name} CNAME ${target}`,
      NL("CNAME এমন সার্ভিসের দিকে যেখানে দখল-ঝুঁকি (subdomain takeover) পরিচিত — সার্ভিসটি এখনো আপনার দখলে আছে কিনা যাচাই করুন। এটি প্রমাণ নয়, ইঙ্গিত।", "CNAME points at a service with known subdomain-takeover risk — verify you still control that resource. This is an indicator, not proof."),
      NL("ব্যবহার না হলে CNAME সরান; ব্যবহার হলে resource দখল নিশ্চিত করুন।", "Remove unused CNAMEs; confirm control of the target resource."),
      { verification: "POTENTIAL" }));
  }

  for (const record of records) {
    if (record.name === "*" || record.name.startsWith("*.")) findings.push(finding("NET-DNS-008", "dns", "LOW", 85,
      `${record.name} ${record.type} ${record.value}`,
      NL("Wildcard record আছে — সব subdomain একই জায়গায় যায়, ভুল কনফিগারেশনে ঝুঁকি বাড়ে।", "A wildcard record sends every subdomain to one place; misconfiguration risk is higher."),
      NL("প্রয়োজন না হলে wildcard সরিয়ে নির্দিষ্ট record দিন।", "Replace wildcards with explicit records where possible.")));
    if (record.ttl !== null && record.ttl < 60) findings.push(finding("NET-DNS-009", "dns", "LOW", 80,
      `${record.name} ${record.type} TTL ${record.ttl}`,
      NL("TTL খুব কম — DNS query বাড়ে এবং cache সুরক্ষা কমে।", "Very low TTL increases query load and reduces cache protection."),
      NL("সাধারণ record-এ TTL অন্তত ৩০০ রাখুন।", "Use TTL of at least 300 for stable records.")));
    if (record.type === "A" && classifyIpv4(record.value.trim()) === "private") {
      findings.push(finding("NET-DNS-010", "dns", "MEDIUM", 90,
        `${record.name} A ${record.value}`,
        NL("Public record-এ private IP প্রকাশ পেয়েছে — ভিতরের network গঠন ফাঁস হয়।", "A private IP is published in DNS — internal network structure leaks."),
        NL("Public zone থেকে private ঠিকানা সরান।", "Remove private addresses from the public zone.")));
    }
  }

  const ns = of("NS");
  if (records.length && ns.length === 1) findings.push(finding("NET-DNS-011", "dns", "LOW", 85,
    `Single NS record: ${ns[0].value}`,
    NL("মাত্র একটি nameserver — সেটি বন্ধ হলে পুরো domain বন্ধ।", "Only one nameserver — a single point of failure for the domain."),
    NL("অন্তত দুটি ভিন্ন network-এ nameserver রাখুন।", "Use at least two nameservers on different networks.")));

  const apex = domain.toLowerCase().replace(/\.$/, "");
  if (apex && of("CNAME").some((r) => r.name === apex || r.name === "@")) {
    findings.push(finding("NET-DNS-012", "dns", "MEDIUM", 90,
      `CNAME at zone apex (${apex})`,
      NL("Zone apex-এ CNAME — MX/NS record-এর সাথে সংঘর্ষ হয়, মেইল ভাঙতে পারে।", "CNAME at the zone apex conflicts with MX/NS records and can break mail."),
      NL("Apex-এ A/AAAA বা ALIAS/ANAME ব্যবহার করুন।", "Use A/AAAA or ALIAS/ANAME at the apex.")));
  }

  const dnssecPresent = of("DS").length > 0 || of("DNSKEY").length > 0;
  if (!dnssecPresent) findings.push(finding("NET-DNS-013", "dns", "LOW", 75,
    "No DS/DNSKEY record in supplied records",
    NL("DNSSEC-এর চিহ্ন পাওয়া যায়নি — DNS উত্তর জাল করা সহজতর।", "No DNSSEC indicators supplied — DNS answers are easier to forge."),
    NL("Registrar-এ DNSSEC চালু করে DS record প্রকাশ করুন।", "Enable DNSSEC at the registrar and publish the DS record."),
    { verification: "POTENTIAL" }));

  return {
    findings,
    details: {
      records: String(records.length),
      spf: spf ? "present" : "absent",
      dmarc: dmarc ? "present" : "absent",
      dkim: dkim ? "present" : "absent",
      caa: of("CAA").length ? "present" : "absent",
      // Presence of DS/DNSKEY is NOT validation. Validation needs a
      // validating resolver and chain checks we do not perform offline.
      dnssec: dnssecPresent ? "records-present-not-validated" : "absent",
      dnssecValidated: "false",
    },
  };
}

/** Documented resolver properties (not live measurements). */
export const RESOLVER_TABLE = [
  { name: "Cloudflare 1.1.1.1", doh: "https://cloudflare-dns.com/dns-query", dot: "one.one.one.one", dnssecValidation: "yes (documented)", logging: "limited (documented policy)" },
  { name: "Google 8.8.8.8", doh: "https://dns.google/dns-query", dot: "dns.google", dnssecValidation: "yes (documented)", logging: "per Google policy" },
  { name: "Quad9 9.9.9.9", doh: "https://dns.quad9.net/dns-query", dot: "dns.quad9.net", dnssecValidation: "yes (documented)", logging: "no-log claim (documented)", malwareBlocking: "yes (documented)" },
  { name: "ISP default resolver", doh: "usually none", dot: "usually none", dnssecValidation: "varies", logging: "varies" },
] as const;

/** Analyze a supplied resolver configuration (text). Reports what the
 * config says; never claims encrypted DNS is active on the device. */
export function analyzeResolverConfig(text: string): NetFinding[] {
  if (text.length > NETWORK_LIMITS.maxConfigBytes) throw new Error("too-large");
  const findings: NetFinding[] = [];
  const lower = text.toLowerCase();
  const hasDoh = /https:\/\/[^\s"']*dns-query|doh|dns-over-https/.test(lower);
  const hasDot = /dns-over-tls|\bdot\b|port\s*853|:853\b/.test(lower);
  const plainOnly = /nameserver\s+\d+\.\d+\.\d+\.\d+/.test(lower) && !hasDoh && !hasDot;
  if (plainOnly) findings.push(finding("NET-DNS-020", "dns", "MEDIUM", 85,
    "Plain DNS resolver configured, no DoH/DoT in supplied config",
    NL("সাধারণ DNS — query গুলো plain text-এ যায়, পথে কেউ দেখতে/বদলাতে পারে।", "Plain DNS — queries travel unencrypted and can be observed or altered on path."),
    NL("DoH বা DoT সমর্থনকারী resolver ব্যবহার করুন।", "Use a resolver with DNS-over-HTTPS or DNS-over-TLS.")));
  if (/doh[^\n]*http:\/\//.test(lower)) findings.push(finding("NET-DNS-021", "dns", "HIGH", 90,
    "DoH endpoint uses http:// in supplied config",
    NL("DoH ঠিকানা http — encryption নেই, নামেই শুধু DoH।", "The DoH endpoint is plain http — no encryption despite the name."),
    NL("https DoH endpoint ব্যবহার করুন।", "Use an https DoH endpoint.")));
  if (/dnssec[^\n]*(off|disabled|false|no)\b/.test(lower)) findings.push(finding("NET-DNS-022", "dns", "MEDIUM", 85,
    "DNSSEC validation disabled in supplied config",
    NL("Config-এ DNSSEC validation বন্ধ করা আছে।", "DNSSEC validation is disabled in the supplied config."),
    NL("Validating resolver-এ DNSSEC চালু রাখুন।", "Keep DNSSEC validation enabled on the resolver.")));
  return findings;
}

/* ---------------- TLS analysis (offline, supplied PEM/config) ---------------- */

export function parsePemChain(text: string): CertInfo[] {
  if (/PRIVATE KEY/.test(text)) throw new Error("private-key");
  const blocks = text.match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  if (!blocks.length) throw new Error("not-a-certificate");
  return blocks.slice(0, NETWORK_LIMITS.maxCertificates)
    .map((block) => parseCertificate(pemToDer(block)));
}

export function analyzeTlsCertificates(
  text: string, hostname = "", now = new Date(),
): { findings: NetFinding[]; details: Record<string, string> } {
  const chain = parsePemChain(text);
  const leaf = chain[0];
  const findings: NetFinding[] = [];
  const notAfter = new Date(leaf.notAfter);
  const notBefore = new Date(leaf.notBefore);
  const daysLeft = Math.floor((notAfter.getTime() - now.getTime()) / 86400000);
  const validityDays = Math.floor(
    (notAfter.getTime() - notBefore.getTime()) / 86400000);

  if (now > notAfter) findings.push(finding("NET-TLS-001", "tls", "HIGH", 100,
    `Leaf expired ${leaf.notAfter}`,
    NL("Certificate-এর মেয়াদ শেষ।", "The certificate has expired."),
    NL("নতুন certificate নিন।", "Renew the certificate.")));
  else if (daysLeft <= 30) findings.push(finding("NET-TLS-002", "tls", "MEDIUM", 100,
    `Leaf expires ${leaf.notAfter} (${daysLeft} days left)`,
    NL(`Certificate-এর মেয়াদ আর মাত্র ${daysLeft} দিন।`, `The certificate expires in ${daysLeft} day(s).`),
    NL("মেয়াদ শেষের আগেই renew করুন।", "Renew before expiry.")));
  if (now < notBefore) findings.push(finding("NET-TLS-003", "tls", "MEDIUM", 100,
    `Leaf not valid before ${leaf.notBefore}`,
    NL("Certificate এখনো কার্যকর হয়নি।", "The certificate is not valid yet."),
    NL("ডিভাইসের তারিখ ও certificate যাচাই করুন।", "Check device date and the certificate.")));

  const host = hostname.trim().toLowerCase();
  if (host) {
    const names = leaf.san.length ? leaf.san : [];
    const matched = names.some((name) => hostnameMatches(name, host));
    if (!matched) findings.push(finding("NET-TLS-004", "tls", "HIGH", 98,
      `Hostname ${host} not in SAN [${names.join(", ") || "none"}]`,
      NL("Certificate এই hostname-এর জন্য নয় — ভুল সাইট বা মাঝখানে আক্রমণের ইঙ্গিত।", "The certificate is not valid for this hostname — wrong site or possible interception."),
      NL("সঠিক hostname-এর certificate ব্যবহার করুন; সতর্কতা উপেক্ষা করবেন না।", "Use a certificate for the correct hostname; do not bypass the warning.")));
  }

  if (leaf.keyAlgorithm === "RSA" && leaf.keyBits !== null && leaf.keyBits < 2048) {
    findings.push(finding("NET-TLS-005", "tls", "HIGH", 100,
      `RSA key ${leaf.keyBits} bits`,
      NL(`RSA key মাত্র ${leaf.keyBits}-bit — ভাঙা সম্ভব।`, `RSA key is only ${leaf.keyBits} bits — breakable.`),
      NL("অন্তত 2048-bit RSA বা ECDSA P-256 ব্যবহার করুন।", "Use at least RSA-2048 or ECDSA P-256.")));
  }
  if (leaf.keyAlgorithm === "EC" && leaf.keyBits !== null && leaf.keyBits < 224) {
    findings.push(finding("NET-TLS-005", "tls", "HIGH", 95,
      `EC key ~${leaf.keyBits} bits`,
      NL("EC key খুব ছোট।", "The EC key is too small."),
      NL("ECDSA P-256 বা বেশি ব্যবহার করুন।", "Use ECDSA P-256 or stronger.")));
  }
  if (/MD5|SHA1/.test(leaf.signatureAlgorithm)) findings.push(finding(
    "NET-TLS-006", "tls", "HIGH", 100,
    `Signature algorithm ${leaf.signatureAlgorithm}`,
    NL("দুর্বল signature algorithm (MD5/SHA1)।", "Weak signature algorithm (MD5/SHA1)."),
    NL("SHA-256 বা বেশি দিয়ে reissue করুন।", "Reissue with SHA-256 or stronger.")));
  if (leaf.selfSigned) findings.push(finding("NET-TLS-007", "tls", "MEDIUM", 90,
    `Subject = Issuer (${leaf.subject})`,
    NL("Leaf self-signed — কোনো বিশ্বস্ত CA যাচাই করেনি।", "The leaf is self-signed — no trusted CA verified it."),
    NL("Public সার্ভিসে বিশ্বস্ত CA-র certificate ব্যবহার করুন।", "Use a trusted CA certificate for public services.")));
  if (!leaf.san.length) findings.push(finding("NET-TLS-008", "tls", "MEDIUM", 90,
    "No subjectAltName on leaf",
    NL("SAN নেই — আধুনিক client CN-only certificate মানে না।", "No SAN — modern clients reject CN-only certificates."),
    NL("Hostname SAN-এ দিয়ে reissue করুন।", "Reissue with hostnames in SAN.")));
  if (validityDays > 398) findings.push(finding("NET-TLS-009", "tls", "LOW", 90,
    `Validity ${validityDays} days`,
    NL("Certificate-এর মেয়াদ ৩৯৮ দিনের বেশি — আধুনিক browser নীতি অনুযায়ী গ্রহণযোগ্য নয়।", "Validity exceeds 398 days — not acceptable under modern browser policy."),
    NL("স্বল্পমেয়াদি certificate ও auto-renewal ব্যবহার করুন।", "Use short-lived certificates with automated renewal.")));
  if (leaf.isCA) findings.push(finding("NET-TLS-010", "tls", "MEDIUM", 90,
    "Leaf has basicConstraints CA:TRUE",
    NL("সার্ভার certificate CA হিসেবে চিহ্নিত — অপব্যবহারে অন্য certificate সই করা যায়।", "The server certificate is marked as a CA — misuse could sign other certificates."),
    NL("সার্ভারের জন্য CA:FALSE leaf ব্যবহার করুন।", "Use a CA:FALSE leaf for servers.")));

  // Chain completeness from the supplied chain only. This is not
  // trust validation: signatures and root trust are not verified here.
  let chainState = "single-self-signed";
  if (chain.length === 1 && !leaf.selfSigned) {
    chainState = "intermediate-missing-indicator";
    findings.push(finding("NET-TLS-011", "tls", "MEDIUM", 70,
      `Only leaf supplied; issuer ${leaf.issuer} not in chain`,
      NL("শুধু leaf certificate দেওয়া হয়েছে — intermediate না থাকলে কিছু client সংযোগ ব্যর্থ হতে পারে।", "Only the leaf was supplied — without intermediates some clients fail to build the chain."),
      NL("সার্ভারে পুরো chain (leaf + intermediate) পাঠান।", "Serve the full chain (leaf + intermediates)."),
      { verification: "POTENTIAL" }));
  } else if (chain.length > 1) {
    chainState = "supplied-chain-linked";
    for (let i = 0; i + 1 < chain.length; i++) {
      if (chain[i].issuer !== chain[i + 1].subject) {
        chainState = "supplied-chain-broken";
        findings.push(finding("NET-TLS-011", "tls", "HIGH", 95,
          `Cert ${i + 1} issuer "${chain[i].issuer}" != cert ${i + 2} subject "${chain[i + 1].subject}"`,
          NL("দেওয়া chain-এর ধাপ মেলে না — ভুল intermediate পাঠানো হচ্ছে।", "The supplied chain does not link — a wrong intermediate is being served."),
          NL("সঠিক intermediate certificate পাঠান।", "Serve the correct intermediate certificate.")));
        break;
      }
    }
  }

  return {
    findings,
    details: {
      subject: leaf.subject, issuer: leaf.issuer, serial: leaf.serial,
      notBefore: leaf.notBefore, notAfter: leaf.notAfter,
      signatureAlgorithm: leaf.signatureAlgorithm,
      keyAlgorithm: leaf.keyAlgorithm,
      keyBits: leaf.keyBits === null ? "unknown" : String(leaf.keyBits),
      san: leaf.san.join(", ") || "none",
      chainLength: String(chain.length),
      chainState,
      chainTrust: "not-verified-offline",
      ctChecked: "false",
      revocationChecked: "false",
    },
  };
}

/** TLS configuration assessment from supplied config text
 * (nginx/apache/openssl-style or generic). */
export function analyzeTlsConfig(text: string): NetFinding[] {
  if (text.length > NETWORK_LIMITS.maxConfigBytes) throw new Error("too-large");
  const findings: NetFinding[] = [];
  const lines = text.split(/\r?\n/);
  const lower = text.toLowerCase();
  const lineOf = (pattern: RegExp): number => {
    const idx = lines.findIndex((l) => pattern.test(l));
    return idx >= 0 ? idx + 1 : 0;
  };

  if (/\bsslv2\b|\bsslv3\b/.test(lower)) findings.push(finding(
    "NET-TLS-101", "tls-config", "CRITICAL", 95,
    "SSLv2/SSLv3 mentioned in supplied config",
    NL("SSLv2/SSLv3 চালু থাকলে সম্পূর্ণ ভাঙা encryption।", "SSLv2/SSLv3 are completely broken protocols."),
    NL("শুধু TLS 1.2+ রাখুন।", "Allow TLS 1.2+ only."),
    { line: lineOf(/sslv[23]/i) }));
  if (/\btlsv1\.0\b|\btls1\.0\b|\btlsv1\.1\b|\btls1\.1\b|tlsv1(?![\d.])/.test(lower)
    && !/[-!]\s*tlsv1(\.0|\.1)?\b/.test(lower)) findings.push(finding(
    "NET-TLS-102", "tls-config", "HIGH", 85,
    "TLS 1.0/1.1 appears enabled in supplied config",
    NL("TLS 1.0/1.1 পুরনো ও অনিরাপদ বলে বাতিল।", "TLS 1.0/1.1 are deprecated and insecure."),
    NL("TLS 1.2 ও 1.3 রাখুন।", "Keep TLS 1.2 and 1.3 only."),
    { line: lineOf(/tlsv1(\.0|\.1)?\b/i), verification: "POTENTIAL" }));
  const weakCiphers = ["rc4", "3des", "des-cbc", "null", "export", "anon",
    "md5", "idea", "seed"];
  const foundWeak = weakCiphers.filter((c) =>
    new RegExp(`\\b${c}\\b`, "i").test(lower)
    && !new RegExp(`[-!]\\s*${c}\\b`, "i").test(lower));
  if (foundWeak.length) findings.push(finding(
    "NET-TLS-103", "tls-config", "HIGH", 85,
    `Weak cipher tokens in config: ${foundWeak.join(", ")}`,
    NL("দুর্বল cipher চালু থাকতে পারে।", "Weak ciphers may be enabled."),
    NL("আধুনিক AEAD cipher suite ব্যবহার করুন (TLS 1.3 / ECDHE+AESGCM/CHACHA20)।", "Use modern AEAD suites (TLS 1.3, ECDHE+AESGCM/CHACHA20)."),
    { verification: "POTENTIAL" }));
  if (/rejectunauthorized\s*:\s*false|insecureskipverify\s*:\s*true|verify\s*=\s*false|curl[^\n]*\s-k\b|--insecure\b/.test(lower)) {
    findings.push(finding("NET-TLS-104", "tls-config", "CRITICAL", 98,
      "Certificate verification disabled in supplied config/code",
      NL("Certificate যাচাই বন্ধ — মাঝখানে আক্রমণকারী যেকোনো certificate দিলেই চলবে।", "Certificate verification is disabled — any intercepting certificate will be accepted."),
      NL("যাচাই সবসময় চালু রাখুন; সমস্যা হলে CA chain ঠিক করুন।", "Always verify; fix the CA chain instead of disabling checks."),
      { line: lineOf(/rejectunauthorized|insecureskipverify|verify\s*=\s*false|--insecure/i) }));
  }
  if (/ssl_protocols|sslprotocol/.test(lower)
    && !/tlsv1\.[23]/.test(lower)) findings.push(finding(
    "NET-TLS-105", "tls-config", "MEDIUM", 80,
    "Protocol directive present without TLS 1.2/1.3",
    NL("Config-এ TLS 1.2/1.3 উল্লেখ নেই।", "The config does not mention TLS 1.2/1.3."),
    NL("ssl_protocols TLSv1.2 TLSv1.3; দিন।", "Set ssl_protocols TLSv1.2 TLSv1.3;"),
    { verification: "POTENTIAL" }));
  if (/(server|listen\s+443|virtualhost)/i.test(text)
    && !/strict-transport-security|hsts/i.test(lower)) findings.push(finding(
    "NET-TLS-106", "tls-config", "LOW", 70,
    "No HSTS header in supplied web server config",
    NL("HSTS নেই — প্রথম সংযোগে downgrade আক্রমণ সম্ভব।", "No HSTS — first-connection downgrade remains possible."),
    NL("Strict-Transport-Security header যোগ করুন।", "Add a Strict-Transport-Security header."),
    { verification: "POTENTIAL" }));
  return findings;
}

/* ---------------- network configuration audit (supplied text) ---------------- */

interface CfgRule {
  id: string; severity: Severity; confidence: number;
  pattern: RegExp; evidence: string;
  explanation: LocalizedText; remediation: LocalizedText;
  verification?: "CONFIRMED" | "POTENTIAL";
}

const CFG_RULES: CfgRule[] = [
  { id: "NET-CFG-001", severity: "CRITICAL", confidence: 90,
    pattern: /(security|encryption|auth(?:entication)?)\s*[:=]\s*(none|open|disabled|off)\b|open\s+(wifi|network|ssid)/i,
    evidence: "Open Wi-Fi (no encryption) in supplied config",
    explanation: NL("Wi-Fi-তে encryption নেই — আশেপাশের যে কেউ যোগ দিতে ও ট্র্যাফিক দেখতে পারে।", "Wi-Fi has no encryption — anyone nearby can join and observe traffic."),
    remediation: NL("WPA2-AES বা WPA3 চালু করুন।", "Enable WPA2-AES or WPA3.") },
  { id: "NET-CFG-002", severity: "CRITICAL", confidence: 95,
    pattern: /\bwep\b/i,
    evidence: "WEP mentioned in supplied config",
    explanation: NL("WEP ভাঙা encryption — মিনিটে key বের করা যায়।", "WEP is broken — its key can be recovered in minutes."),
    remediation: NL("WPA2-AES/WPA3 ব্যবহার করুন।", "Use WPA2-AES or WPA3.") },
  { id: "NET-CFG-003", severity: "HIGH", confidence: 85,
    pattern: /\bwpa1\b|\btkip\b|wpa\s*[:=]\s*1\b/i,
    evidence: "WPA1/TKIP in supplied config",
    explanation: NL("WPA1/TKIP পুরনো ও দুর্বল।", "WPA1/TKIP is old and weak."),
    remediation: NL("WPA2-AES (CCMP) বা WPA3 ব্যবহার করুন।", "Use WPA2-AES (CCMP) or WPA3.") },
  { id: "NET-CFG-004", severity: "HIGH", confidence: 90,
    pattern: /wps\s*[:=]?\s*(enabled|on|true|1)\b|wps_enabled\s*=\s*1/i,
    evidence: "WPS enabled in supplied config",
    explanation: NL("WPS PIN আক্রমণে Wi-Fi password বের করা যায়।", "WPS PIN attacks can recover the Wi-Fi password."),
    remediation: NL("WPS বন্ধ করুন।", "Disable WPS.") },
  { id: "NET-CFG-005", severity: "CRITICAL", confidence: 85,
    pattern: /(password|passwd|admin[_-]?pass\w*)\s*[:=]\s*['"]?(admin|password|123456|1234|root|default|changeme)\b/i,
    evidence: "Default/weak admin credential in supplied config (value redacted)",
    explanation: NL("Default বা দুর্বল admin password — আক্রমণকারীরা প্রথমে এগুলোই চেষ্টা করে।", "Default or weak admin password — attackers try these first."),
    remediation: NL("শক্তিশালী অনন্য password দিন।", "Set a strong unique password.") },
  { id: "NET-CFG-006", severity: "HIGH", confidence: 90,
    pattern: /\btelnet\b\s*[:=]?\s*(enabled|on|true|1)?\b.*(enabled|on|true|1|listen|port\s*23|:23\b)/i,
    evidence: "Telnet service enabled in supplied config",
    explanation: NL("Telnet plain text — password সহ সব দেখা যায়।", "Telnet is plaintext — everything including passwords is visible."),
    remediation: NL("Telnet বন্ধ করে SSH ব্যবহার করুন।", "Disable Telnet; use SSH.") },
  { id: "NET-CFG-007", severity: "MEDIUM", confidence: 80,
    pattern: /\bftp\b\s*[:=]?\s*(enabled|on|true|1)\b/i,
    evidence: "FTP service enabled in supplied config",
    explanation: NL("FTP plain text — credential ও ফাইল অনিরাপদ।", "FTP is plaintext — credentials and files are exposed."),
    remediation: NL("SFTP/FTPS ব্যবহার করুন।", "Use SFTP or FTPS.") },
  { id: "NET-CFG-008", severity: "HIGH", confidence: 80,
    pattern: /(management|admin|web[_-]?ui|remote[_-]?admin)[^\n]*\bhttp\b(?!s)|http[_-]?management\s*[:=]\s*(enabled|on|true|1)/i,
    evidence: "HTTP (unencrypted) management interface in supplied config",
    explanation: NL("Admin panel HTTP-তে — login plain text-এ যায়।", "The admin panel is over HTTP — logins travel in plaintext."),
    remediation: NL("HTTPS management ব্যবহার করুন, WAN থেকে বন্ধ রাখুন।", "Use HTTPS management and keep it off the WAN.") },
  { id: "NET-CFG-009", severity: "MEDIUM", confidence: 85,
    pattern: /upnp\s*[:=]?\s*(enabled|on|true|1)\b/i,
    evidence: "UPnP enabled in supplied config",
    explanation: NL("UPnP নিজে থেকে port খুলে দিতে পারে — অজানা exposure তৈরি হয়।", "UPnP can open ports automatically — creating unknown exposure."),
    remediation: NL("প্রয়োজন না হলে UPnP বন্ধ করুন।", "Disable UPnP unless required.") },
  { id: "NET-CFG-010", severity: "HIGH", confidence: 85,
    pattern: /(port[_-]?forward|forwarding|nat)[^\n]*\b(22|23|3389|445|5900|3306|5432|6379|27017)\b/i,
    evidence: "Port forward to a sensitive internal service in supplied config",
    explanation: NL("সংবেদনশীল সার্ভিস (SSH/RDP/SMB/DB) internet-এ খোলা হতে পারে।", "A sensitive service (SSH/RDP/SMB/database) may be exposed to the internet."),
    remediation: NL("Forward সরান; VPN বা source-IP সীমা ব্যবহার করুন।", "Remove the forward; use a VPN or source-IP restriction.") },
  { id: "NET-CFG-011", severity: "CRITICAL", confidence: 85,
    pattern: /(allow|accept)\s+(all|any)\b|0\.0\.0\.0\/0[^\n]*(allow|accept)|firewall\s*[:=]\s*(off|disabled)\b/i,
    evidence: "Firewall allow-all / disabled in supplied config",
    explanation: NL("Firewall সব অনুমতি দিচ্ছে বা বন্ধ — network অরক্ষিত।", "The firewall allows everything or is disabled — the network is unprotected."),
    remediation: NL("Default-deny নীতি দিয়ে প্রয়োজনীয় port শুধু খুলুন।", "Use default-deny and open only required ports.") },
  { id: "NET-CFG-012", severity: "HIGH", confidence: 90,
    pattern: /snmp[^\n]*\b(public|private)\b|community\s*[:=]\s*['"]?(public|private)\b/i,
    evidence: "SNMP default community string in supplied config",
    explanation: NL("SNMP default community (public/private) — যে কেউ device তথ্য পড়তে/বদলাতে পারে।", "SNMP default community — anyone can read or change device data."),
    remediation: NL("SNMPv3 ব্যবহার করুন বা community বদলান।", "Use SNMPv3 or change the community.") },
  { id: "NET-CFG-013", severity: "HIGH", confidence: 85,
    pattern: /(remote[_-]?management|wan[_-]?management|remote[_-]?admin)\s*[:=]?\s*(enabled|on|true|1)\b/i,
    evidence: "Remote/WAN management enabled in supplied config",
    explanation: NL("Internet থেকে admin panel খোলা — brute force-এর লক্ষ্য।", "The admin panel is reachable from the internet — a brute-force target."),
    remediation: NL("WAN management বন্ধ করুন; VPN দিয়ে ঢুকুন।", "Disable WAN management; administer via VPN.") },
  { id: "NET-CFG-014", severity: "MEDIUM", confidence: 80,
    pattern: /dns[_-]?rebinding[_-]?protection\s*[:=]?\s*(off|disabled|false|0)\b/i,
    evidence: "DNS rebinding protection disabled in supplied config",
    explanation: NL("DNS rebinding সুরক্ষা বন্ধ — ওয়েবসাইট ভিতরের device-এ পৌঁছাতে পারে।", "DNS rebinding protection is off — websites may reach internal devices."),
    remediation: NL("Rebinding protection চালু রাখুন।", "Keep rebinding protection enabled.") },
];

export function analyzeNetworkConfig(text: string): NetFinding[] {
  if (text.length > NETWORK_LIMITS.maxConfigBytes) throw new Error("too-large");
  const lines = text.split(/\r?\n/);
  const findings: NetFinding[] = [];
  for (const rule of CFG_RULES) {
    const idx = lines.findIndex((l) => rule.pattern.test(l));
    if (idx >= 0) {
      findings.push(finding(rule.id, "network-config", rule.severity,
        rule.confidence,
        `${rule.evidence} (line ${idx + 1}: ${redact(lines[idx].trim()).slice(0, 160)})`,
        rule.explanation, rule.remediation,
        { line: idx + 1, verification: rule.verification ?? "CONFIRMED" }));
    }
  }
  // Short Wi-Fi passphrase (value never echoed).
  const passMatch = /(?:wpa[_-]?passphrase|wifi[_-]?password|psk)\s*[:=]\s*['"]?([^\s'"]{1,63})/i
    .exec(text);
  if (passMatch && passMatch[1].length < 12) {
    const passLine = lines.findIndex((l) =>
      /(?:wpa[_-]?passphrase|wifi[_-]?password|psk)\s*[:=]/i.test(l)) + 1;
    findings.push(finding("NET-CFG-015", "network-config", "HIGH", 90,
      `Wi-Fi passphrase is only ${passMatch[1].length} characters (value not shown)`,
      NL("Wi-Fi password ছোট — dictionary আক্রমণে ভাঙতে পারে।", "The Wi-Fi passphrase is short — vulnerable to dictionary attacks."),
      NL("অন্তত ১৬ অক্ষরের passphrase ব্যবহার করুন।", "Use a passphrase of at least 16 characters."),
      { line: passLine || undefined }));
  }
  return findings;
}

/* ---------------- Zero Trust network policy simulation ---------------- */

export interface NetPolicyInput {
  role: IdentityRole;
  action: IdentityAction;
  resourceSensitivity: "low" | "medium" | "high" | "critical";
  deviceTrust: "verified" | "known" | "unknown";
  sessionAgeMinutes: number;
  mfaVerified: boolean;
  zone: string;
  assetExposure: NetExposure;
}

export interface NetPolicyDecision {
  decision: "allow" | "deny" | "step-up";
  reasons: string[];
  simulationOnly: true;
}

/** Simulation only: evaluates the Phase 25 role model plus network
 * context and explains the outcome. It enforces nothing on any real
 * network — the browser has no such privilege, and claiming
 * system-wide Android enforcement would be false. */
export function simulateNetworkPolicy(input: NetPolicyInput): NetPolicyDecision {
  const reasons: string[] = [];
  if (!identityRoleCan(input.role, input.action)) {
    reasons.push(`role "${input.role}" has no permission for ${input.action} (deny by default)`);
    return { decision: "deny", reasons, simulationOnly: true };
  }
  reasons.push(`role "${input.role}" may perform ${input.action}`);
  const sensitive = input.resourceSensitivity === "high"
    || input.resourceSensitivity === "critical";
  if (sensitive && input.deviceTrust === "unknown") {
    reasons.push("sensitive resource from an unknown device — register/verify the device first");
    return { decision: "deny", reasons, simulationOnly: true };
  }
  if (sensitive && input.assetExposure === "internet"
    && input.zone.toLowerCase() === "untrusted") {
    reasons.push("sensitive internet-exposed resource requested from an untrusted zone");
    return { decision: "deny", reasons, simulationOnly: true };
  }
  if (sensitive && (input.sessionAgeMinutes > 10 || !input.mfaVerified)) {
    reasons.push(input.sessionAgeMinutes > 10
      ? `session is ${input.sessionAgeMinutes} min old — fresh step-up required for sensitive resources`
      : "MFA not verified in this session — step-up required");
    return { decision: "step-up", reasons, simulationOnly: true };
  }
  if (input.sessionAgeMinutes > 480) {
    reasons.push("session older than 8 hours — re-authentication required");
    return { decision: "step-up", reasons, simulationOnly: true };
  }
  reasons.push("identity, device, session and zone checks satisfied");
  return { decision: "allow", reasons, simulationOnly: true };
}

/* ---------------- secure communications guidance ---------------- */

export const PINNING_CHECKLIST: string[] = [
  "Pin only services you own/control; never pin third-party endpoints you cannot rotate",
  "Pin the SPKI (public key) hash, not the whole certificate, so reissuance with the same key keeps working",
  "Always ship a backup pin for the next key before rotating",
  "Set a pin expiry and a tested rotation procedure; a wrong pin locks users out",
  "Test pin failure behaviour — fail closed with a clear error, never silently fall back to unpinned",
  "Keep private keys for pinned services in managed key storage, never in the app bundle",
];

export const SECURE_DNS_GUIDANCE: string[] = [
  "Prefer DNS-over-HTTPS or DNS-over-TLS to a resolver you have chosen deliberately",
  "Encrypted DNS hides queries from the local network but concentrates trust in the resolver operator",
  "DNSSEC validation protects answer integrity; it does not encrypt queries — the two are complementary",
  "On managed networks, respect the organisation resolver policy instead of bypassing it",
];

export const NETWORK_LIMITATIONS: string[] = [
  "Browser build cannot discover LAN devices, read MAC addresses, capture packets or inspect raw TLS handshakes — analysis uses supplied/imported data only",
  "DNSSEC is reported as record presence only; validation is not performed offline",
  "Certificate chain trust, CT logs and revocation (CRL/OCSP) are not checked offline",
  "No active scanning or probing is added; active checks remain the existing user-tapped authorized flows",
  "Policy simulation enforces nothing on a real network or Android system",
  "No VPN is bundled; WireGuard evaluation is documented only",
  "Android network workspace and ARM64 on-device verification remain roadmap items (phone test pending)",
];

export function networkReportData(store: NetworkStore): unknown {
  return {
    tool: "SafePhone BD Network Defense",
    version: "2.0.0",
    generatedAt: new Date().toISOString(),
    summary: store.summary(),
    assets: store.assets.map((a) => ({ ...a, risk: store.assetRisk(a) })),
    authorizations: store.authorizations.map((a) => ({
      target: a.target, authorizedBy: a.authorizedBy, scope: a.scope,
      expiresAt: a.expiresAt,
    })),
    findings: store.findings.map((f) => ({
      id: f.id, category: f.category, severity: f.severity,
      confidence: f.confidence, evidence: redact(f.evidence),
      verification: f.verification,
    })),
    segmentation: segmentationRecommendations(store),
    limitations: NETWORK_LIMITATIONS,
  };
}

export function networkReportMarkdown(store: NetworkStore): string {
  const data = networkReportData(store) as {
    summary: Record<string, number>;
    findings: Array<{ id: string; severity: string; evidence: string }>;
    segmentation: string[];
  };
  const lines = [
    "# SafePhone BD — Network Defense Report",
    "",
    `Generated: ${new Date().toISOString()} · Version 2.0.0 · Local offline analysis of supplied data`,
    "",
    `Assets: ${data.summary.assets} · Authorizations: ${data.summary.authorizations} · Findings: ${data.summary.findings}`,
    "",
    "## Findings",
    ...(data.findings.length
      ? data.findings.map((f) => `- **${f.id}** (${f.severity}) ${f.evidence}`)
      : ["- None recorded."]),
    "",
    "## Segmentation recommendations",
    ...data.segmentation.map((s) => `- ${s}`),
    "",
    "## Limitations",
    ...NETWORK_LIMITATIONS.map((s) => `- ${s}`),
    "",
  ];
  return lines.join("\n");
}
