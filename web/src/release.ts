/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD Release Center (Phase 34) — web/PWA logic.
 *
 * Data-driven only: it imports a release manifest / gate report /
 * update manifest produced by the local release tooling and
 * verifies structure, checksums and (where WebCrypto supports it)
 * Ed25519 update signatures. It never installs anything, never
 * fetches updates, and shows honest empty states. The production
 * update signing key does not exist yet, so no update can be
 * trusted from this UI until the developer creates and publishes
 * his public key through a trusted channel. */

export const RELEASE_CENTER_VERSION = "1.0.0";
export const APP_VERSION = "2.0.0";
export const CHANNELS = ["stable", "beta", "preview", "development"] as const;

export interface VersionRow { component: string; version: string; note: string }
export const VERSION_ROWS: VersionRow[] = [
  { component: "Application / Android / Web / CLI", version: "2.0.0",
    note: "Set by the developer 2026-12-23; local only" },
  { component: "Android versionCode", version: "2 (arm64 1002, x86_64 2002)",
    note: "Per-ABI offsets" },
  { component: "TypeScript SDK / Python SDK", version: "1.0.0",
    note: "Independent contract" },
  { component: "Developer API / Plugin SDK / Result schema", version: "1.0.0",
    note: "Independent contracts" },
  { component: "Database schema", version: "1", note: "Local stores" },
];

export interface ReleaseArtifact {
  component: string; filename: string; platform: string;
  architecture: string; sha256: string; signature: string;
  minimumCompatibleVersion: string;
}
export interface ReleaseManifest {
  product: string; version: string; generatedAt: string;
  channel: string; artifacts: ReleaseArtifact[];
}
export interface GateCheck {
  id: string; scope: string; status: string; detail: string;
}
export interface GateReport {
  localVerdict: string; publicVerdict: string;
  blockers: string[]; checks: GateCheck[];
}

const REL_SHA256_RE = /^[0-9a-f]{64}$/;
const REL_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseSemverParts(v: string): number[] | null {
  if (!REL_SEMVER_RE.test(v)) return null;
  return v.split("-")[0].split(".").map(Number);
}
export function compareVersions(a: string, b: string): number {
  const pa = parseSemverParts(a); const pb = parseSemverParts(b);
  if (!pa || !pb) throw new Error(`invalid version: ${a} / ${b}`);
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  const preA = a.includes("-"); const preB = b.includes("-");
  if (preA === preB) return 0;
  return preA ? -1 : 1;
}

export function validateReleaseManifestData(
  m: unknown,
): { ok: boolean; errors: string[]; manifest?: ReleaseManifest } {
  const errors: string[] = [];
  if (!m || typeof m !== "object") return { ok: false, errors: ["not an object"] };
  const o = m as Record<string, unknown>;
  for (const f of ["product", "version", "generatedAt", "channel", "artifacts"]) {
    if (o[f] === undefined) errors.push(`missing field: ${f}`);
  }
  if (typeof o.version === "string" && !REL_SEMVER_RE.test(o.version)) {
    errors.push(`version is not semver: ${o.version}`);
  }
  if (typeof o.channel === "string"
    && !(CHANNELS as readonly string[]).includes(o.channel)) {
    errors.push(`unknown channel: ${o.channel}`);
  }
  if (!Array.isArray(o.artifacts) || o.artifacts.length === 0) {
    errors.push("artifacts must be a non-empty array");
  } else {
    o.artifacts.forEach((a: unknown, i: number) => {
      const art = (a ?? {}) as Record<string, unknown>;
      for (const f of ["component", "filename", "platform", "architecture",
        "sha256", "signature", "minimumCompatibleVersion"]) {
        if (art[f] === undefined) errors.push(`artifacts[${i}] missing ${f}`);
      }
      if (typeof art.sha256 === "string" && !REL_SHA256_RE.test(art.sha256)) {
        errors.push(`artifacts[${i}].sha256 is not a SHA-256 hex digest`);
      }
    });
  }
  return errors.length
    ? { ok: false, errors }
    : { ok: true, errors, manifest: m as ReleaseManifest };
}

export function validateGateReportData(
  g: unknown,
): { ok: boolean; errors: string[]; report?: GateReport } {
  const errors: string[] = [];
  if (!g || typeof g !== "object") return { ok: false, errors: ["not an object"] };
  const o = g as Record<string, unknown>;
  for (const f of ["localVerdict", "publicVerdict", "blockers", "checks"]) {
    if (o[f] === undefined) errors.push(`missing field: ${f}`);
  }
  if (!Array.isArray(o.checks)) errors.push("checks must be an array");
  return errors.length
    ? { ok: false, errors }
    : { ok: true, errors, report: g as GateReport };
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k])}`).join(",")}}`;
}

export interface UpdateCheck { check: string; ok: boolean; detail: string }

/** Verify an update manifest in the browser. Signature check uses
 * WebCrypto Ed25519 when available; when the browser does not
 * support it the result is an honest failure, never a pass. */
export async function verifyUpdateManifestWeb(
  manifest: Record<string, unknown>,
  publicKeySpkiBase64: string,
  currentVersion: string = APP_VERSION,
): Promise<{ ok: boolean; checks: UpdateCheck[] }> {
  const checks: UpdateCheck[] = [];
  const version = String(manifest.version ?? "");
  const channel = String(manifest.channel ?? "");
  checks.push({ check: "structure",
    ok: REL_SEMVER_RE.test(version)
      && (CHANNELS as readonly string[]).includes(channel)
      && Array.isArray(manifest.artifacts)
      && typeof manifest.signature === "string",
    detail: `version ${version || "?"}, channel ${channel || "?"}` });
  if (REL_SEMVER_RE.test(version)) {
    const cmp = compareVersions(version, currentVersion);
    checks.push({ check: "no-downgrade", ok: cmp > 0,
      detail: cmp > 0 ? `${version} is newer than ${currentVersion}`
        : cmp === 0 ? "same version — no update"
          : `DOWNGRADE BLOCKED: ${version} < ${currentVersion}` });
  }
  const { signature, ...unsigned } = manifest;
  try {
    const keyBytes = Uint8Array.from(atob(publicKeySpkiBase64),
      (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "spki", keyBytes, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = Uint8Array.from(atob(String(signature ?? "")),
      (c) => c.charCodeAt(0));
    const payload = new TextEncoder().encode(canonicalJson(unsigned));
    const ok = await crypto.subtle.verify(
      { name: "Ed25519" }, key, sigBytes, payload);
    checks.push({ check: "signature", ok,
      detail: ok ? "Ed25519 signature valid"
        : "Ed25519 signature INVALID — do not install" });
  } catch (e) {
    checks.push({ check: "signature", ok: false,
      detail: "Ed25519 verification unavailable or key invalid in this "
        + `browser (${e instanceof Error ? e.message : "error"}) — `
        + "use the CLI verifier; never install unverified" });
  }
  return { ok: checks.every((c) => c.ok), checks };
}

export async function sha256OfBytes(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function releaseSummary(
  manifest: ReleaseManifest | null, gates: GateReport | null,
): string[] {
  const lines: string[] = [];
  if (!manifest) {
    lines.push("No release manifest imported yet — import "
      + "release-manifest.json from the local release tooling.");
  } else {
    const unsigned = manifest.artifacts
      .filter((a) => a.signature === "unsigned").length;
    lines.push(`${manifest.product} ${manifest.version} `
      + `(${manifest.channel}), ${manifest.artifacts.length} artifacts, `
      + `${unsigned} unsigned.`);
    if (unsigned > 0) {
      lines.push("Unsigned artifacts must never be distributed as a "
        + "public release; signing needs the developer's own keystore.");
    }
  }
  if (!gates) {
    lines.push("No gate report imported yet.");
  } else {
    lines.push(`Local preparation gates: ${gates.localVerdict}. `
      + `Public release: ${gates.publicVerdict}`
      + (gates.blockers.length
        ? ` — blockers: ${gates.blockers.join(", ")}` : ""));
  }
  return lines;
}
