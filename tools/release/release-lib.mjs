/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD release engineering library (Phase 34).
 *
 * Local-only release tooling: version consistency, release/update
 * manifest validation, Ed25519 update-manifest verification,
 * checksum verification, downgrade protection, database migration
 * helpers, release quality gates, deterministic packaging and
 * workflow/PWA/Android configuration audits.
 *
 * No network use. No signing key is stored or generated for
 * production here: signing requires a private key supplied by the
 * developer at release time (tests use ephemeral keys only).
 * Nothing in this file publishes anything. */
import { createHash, sign as cryptoSign, verify as cryptoVerify }
  from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

export const RELEASE_LIB_VERSION = "1.0.0";
export const CHANNELS = ["stable", "beta", "preview", "development"];

/* ---------------- semantic versioning ---------------- */
const SEMVER_RE = new RegExp(
  "^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)"
  + "(?:-((?:0|[1-9]\\d*|\\d*[a-zA-Z-][0-9a-zA-Z-]*)"
  + "(?:\\.(?:0|[1-9]\\d*|\\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
  + "(?:\\+([0-9a-zA-Z-]+(?:\\.[0-9a-zA-Z-]+)*))?$");

export function parseSemver(v) {
  if (typeof v !== "string") return null;
  const m = SEMVER_RE.exec(v.trim());
  if (!m) return null;
  return {
    major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]),
    prerelease: m[4] ? m[4].split(".") : [],
    build: m[5] ?? "",
  };
}
export const isValidSemver = (v) => parseSemver(v) !== null;

export function compareSemver(a, b) {
  const pa = parseSemver(a); const pb = parseSemver(b);
  if (!pa || !pb) throw new Error(`invalid semver: ${a} / ${b}`);
  for (const k of ["major", "minor", "patch"]) {
    if (pa[k] !== pb[k]) return pa[k] < pb[k] ? -1 : 1;
  }
  if (!pa.prerelease.length && !pb.prerelease.length) return 0;
  if (!pa.prerelease.length) return 1;
  if (!pb.prerelease.length) return -1;
  const n = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < n; i++) {
    const x = pa.prerelease[i]; const y = pb.prerelease[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x); const yn = /^\d+$/.test(y);
    if (xn && yn) { if (Number(x) !== Number(y)) return Number(x) < Number(y) ? -1 : 1; }
    else if (xn !== yn) return xn ? -1 : 1;
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/* ---------------- canonical JSON + hashes ---------------- */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}
export function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}
export function verifyArtifactChecksum(data, expectedHex) {
  if (!/^[0-9a-f]{64}$/i.test(String(expectedHex ?? ""))) {
    return { ok: false, error: "expected checksum is not a SHA-256 hex digest" };
  }
  const actual = sha256Hex(data);
  return { ok: actual === expectedHex.toLowerCase(), actual,
    expected: expectedHex.toLowerCase() };
}

/* ---------------- version consistency ---------------- */
function readIf(root, rel) {
  const p = join(root, rel);
  return existsSync(p) ? readFileSync(p, "utf8") : null;
}
function grab(text, re) { const m = text && re.exec(text); return m ? m[1] : null; }

export function loadVersions(root) {
  const raw = readIf(root, "release/versions.json");
  if (!raw) throw new Error("release/versions.json not found");
  return JSON.parse(raw);
}

/** Compare every component's declared version against versions.json. */
export function checkVersionConsistency(root) {
  const v = loadVersions(root);
  const checks = [];
  const add = (component, expected, found) => checks.push({
    component, expected: String(expected), found: found ?? null,
    ok: String(expected) === String(found),
  });
  const gradle = readIf(root, "app/build.gradle.kts") ?? "";
  add("android.versionName", v.android.versionName,
    grab(gradle, /versionName\s*=\s*"([^"]+)"/));
  add("android.versionCode", v.android.versionCode,
    grab(gradle, /versionCode\s*=\s*(\d+)/));
  const webPkg = JSON.parse(readIf(root, "web/package.json") ?? "{}");
  add("web", v.web, webPkg.version);
  const cli = readIf(root, "tools/safephone-cli/safephone.mjs") ?? "";
  add("cli", v.cli, grab(cli, /SafePhone BD CLI v([0-9]+\.[0-9]+\.[0-9]+)/));
  const tsSdk = JSON.parse(readIf(root, "sdk/typescript/package.json") ?? "{}");
  add("sdk.typescript", v.sdk.typescript, tsSdk.version);
  const pySdk = readIf(root, "sdk/python/safephone_sdk/__init__.py") ?? "";
  add("sdk.python", v.sdk.python, grab(pySdk, /SDK version ([0-9]+\.[0-9]+\.[0-9]+)/));
  const plugins = readIf(root, "web/src/plugins.ts") ?? "";
  add("pluginSdk", v.pluginSdk,
    grab(plugins, /PLUGIN_SDK_VERSION\s*=\s*"([^"]+)"/));
  const schema = readIf(root, "schema/result.schema.json") ?? "";
  add("resultSchema", v.resultSchema,
    grab(schema, /result\/([0-9]+\.[0-9]+\.[0-9]+)/));
  // Compatibility rules from versions.json.
  const major = (s) => parseSemver(s)?.major;
  checks.push({ component: "compat.sdkApiMajor",
    expected: String(major(v.api)), found: String(major(v.sdk.typescript)),
    ok: major(v.api) === major(v.sdk.typescript) });
  checks.push({ component: "compat.pluginSchemaMajor",
    expected: String(major(v.resultSchema)), found: String(major(v.pluginSdk)),
    ok: major(v.resultSchema) === major(v.pluginSdk) });
  checks.push({ component: "compat.appEqualsWebCli",
    expected: v.application, found: `${v.web}/${v.cli}`,
    ok: v.application === v.web && v.application === v.cli
      && v.application === v.android.versionName });
  for (const c of checks) {
    if (c.component.startsWith("compat.")) continue;
    if (!/^\d+$/.test(c.expected) && !isValidSemver(c.expected)) c.ok = false;
  }
  return { ok: checks.every((c) => c.ok), versions: v, checks };
}

export function generateReleaseNotes(changelogText, version) {
  const lines = changelogText.split("\n");
  const start = lines.findIndex((l) =>
    l.startsWith("## [") && l.includes(version));
  const unreleased = lines.findIndex((l) => l.startsWith("## [Unreleased]"));
  // Notes for a version include the Unreleased section (work done
  // since the version was set) plus that version's own section.
  const from = unreleased >= 0 ? unreleased : start;
  if (from < 0) return null;
  const out = [];
  for (let i = from + 1; i < lines.length; i++) {
    if (lines[i].startsWith("## [") && i !== start) break;
    if (i !== start) out.push(lines[i]);
  }
  const body = out.join("\n").trim();
  return `# SafePhone BD ${version} release notes\n\n${body}\n`;
}

/* ---------------- release manifest ---------------- */
const SHA256_RE = /^[0-9a-f]{64}$/;
export function validateReleaseManifest(m) {
  const errors = [];
  if (!m || typeof m !== "object") return { ok: false, errors: ["not an object"] };
  for (const f of ["product", "version", "generatedAt", "channel", "artifacts"]) {
    if (m[f] === undefined) errors.push(`missing field: ${f}`);
  }
  if (m.version !== undefined && !isValidSemver(m.version)) {
    errors.push(`version is not semver: ${m.version}`);
  }
  if (m.channel !== undefined && !CHANNELS.includes(m.channel)) {
    errors.push(`unknown channel: ${m.channel}`);
  }
  if (!Array.isArray(m.artifacts) || m.artifacts.length === 0) {
    errors.push("artifacts must be a non-empty array");
  } else {
    m.artifacts.forEach((a, i) => {
      for (const f of ["component", "filename", "platform", "architecture",
        "sha256", "signature", "minimumCompatibleVersion"]) {
        if (a?.[f] === undefined) errors.push(`artifacts[${i}] missing ${f}`);
      }
      if (a?.sha256 !== undefined && !SHA256_RE.test(a.sha256)) {
        errors.push(`artifacts[${i}].sha256 is not a SHA-256 hex digest`);
      }
      if (a?.signature !== undefined
        && !["unsigned", "debug-signed"].includes(a.signature)
        && !String(a.signature).startsWith("signed:")) {
        errors.push(`artifacts[${i}].signature must be "unsigned", `
          + `"debug-signed" or "signed:<key-id>"`);
      }
      if (a?.minimumCompatibleVersion !== undefined
        && !isValidSemver(a.minimumCompatibleVersion)) {
        errors.push(`artifacts[${i}].minimumCompatibleVersion not semver`);
      }
    });
  }
  return { ok: errors.length === 0, errors };
}

/* ---------------- secure update manifest ---------------- */
/** Update manifest: {product, version, channel, releasedAt,
 * minimumSupportedVersion, artifacts:[{filename, sha256, size}],
 * releaseNotes, keyId, signature(base64 Ed25519 over canonical
 * JSON of the manifest without the signature field)}. */
export function validateUpdateManifest(m) {
  const errors = [];
  if (!m || typeof m !== "object") return { ok: false, errors: ["not an object"] };
  for (const f of ["product", "version", "channel", "releasedAt",
    "minimumSupportedVersion", "artifacts", "keyId", "signature"]) {
    if (m[f] === undefined) errors.push(`missing field: ${f}`);
  }
  if (m.version !== undefined && !isValidSemver(m.version)) {
    errors.push(`version is not semver: ${m.version}`);
  }
  if (m.minimumSupportedVersion !== undefined
    && !isValidSemver(m.minimumSupportedVersion)) {
    errors.push("minimumSupportedVersion is not semver");
  }
  if (m.channel !== undefined && !CHANNELS.includes(m.channel)) {
    errors.push(`unknown channel: ${m.channel}`);
  }
  if (!Array.isArray(m.artifacts) || m.artifacts.length === 0) {
    errors.push("artifacts must be a non-empty array");
  } else {
    m.artifacts.forEach((a, i) => {
      if (!a?.filename) errors.push(`artifacts[${i}] missing filename`);
      if (!SHA256_RE.test(a?.sha256 ?? "")) {
        errors.push(`artifacts[${i}].sha256 is not a SHA-256 hex digest`);
      }
    });
  }
  if (m.signature !== undefined
    && !/^[A-Za-z0-9+/]+={0,2}$/.test(String(m.signature))) {
    errors.push("signature is not base64");
  }
  return { ok: errors.length === 0, errors };
}

function unsignedPart(m) {
  const { signature, ...rest } = m;
  return rest;
}
/** Sign with a developer-supplied private key (PEM). The key is
 * never stored by this tool. Tests use ephemeral keys. */
export function signUpdateManifest(manifest, privateKeyPem) {
  const payload = Buffer.from(canonicalJson(unsignedPart(manifest)), "utf8");
  const signature = cryptoSign(null, payload, privateKeyPem)
    .toString("base64");
  return { ...manifest, signature };
}

/** Full verification: structure, Ed25519 signature, channel,
 * downgrade/rollback protection and minimum-version policy.
 * Installation is always user-controlled; this only verifies. */
export function verifyUpdateManifest(manifest, publicKeyPem, options = {}) {
  const checks = [];
  const structure = validateUpdateManifest(manifest);
  checks.push({ check: "structure", ok: structure.ok,
    detail: structure.errors.join("; ") || "valid" });
  if (!structure.ok) return { ok: false, checks };
  let sigOk = false; let sigDetail = "";
  try {
    const payload = Buffer.from(
      canonicalJson(unsignedPart(manifest)), "utf8");
    sigOk = cryptoVerify(null, payload, publicKeyPem,
      Buffer.from(manifest.signature, "base64"));
    sigDetail = sigOk ? `Ed25519 signature valid (keyId ${manifest.keyId})`
      : "Ed25519 signature INVALID — manifest tampered or wrong key";
  } catch (e) {
    sigDetail = `signature verification error: ${e.message}`;
  }
  checks.push({ check: "signature", ok: sigOk, detail: sigDetail });
  if (options.channel) {
    checks.push({ check: "channel",
      ok: manifest.channel === options.channel,
      detail: `manifest channel ${manifest.channel}, expected ${options.channel}` });
  }
  if (options.currentVersion) {
    const cmp = compareSemver(manifest.version, options.currentVersion);
    checks.push({ check: "no-downgrade", ok: cmp > 0,
      detail: cmp > 0
        ? `${manifest.version} is newer than ${options.currentVersion}`
        : cmp === 0
          ? `${manifest.version} equals installed version (no update)`
          : `DOWNGRADE BLOCKED: ${manifest.version} < ${options.currentVersion}` });
    const minCmp = compareSemver(
      options.currentVersion, manifest.minimumSupportedVersion);
    checks.push({ check: "minimum-supported", ok: minCmp >= 0,
      detail: minCmp >= 0
        ? `installed ${options.currentVersion} >= minimum ${manifest.minimumSupportedVersion}`
        : `installed ${options.currentVersion} is below minimum supported `
          + `${manifest.minimumSupportedVersion} — full reinstall required, `
          + `incremental update refused` });
  }
  return { ok: checks.every((c) => c.ok), checks };
}

/* ---------------- database migration ---------------- */
/** Versioned local store: {schemaVersion:number, data:object}.
 * Migrations: {fromVersion: (data)=>newData}. A backup copy is
 * taken before migrating; on any failure the original store is
 * returned untouched (user data is never deleted). An interrupted
 * migration is modelled with a journal flag and recovered by
 * restoring the backup. */
export function migrateStore(store, migrations, targetVersion) {
  if (!store || typeof store.schemaVersion !== "number" || !store.data) {
    return { ok: false, error: "invalid store", store };
  }
  if (store.schemaVersion > targetVersion) {
    return { ok: false, store,
      error: `store schema ${store.schemaVersion} is newer than `
        + `supported ${targetVersion} — downgrade refused, data untouched` };
  }
  const backup = JSON.parse(JSON.stringify(store));
  let current = JSON.parse(JSON.stringify(store));
  const applied = [];
  try {
    while (current.schemaVersion < targetVersion) {
      const step = migrations[current.schemaVersion];
      if (typeof step !== "function") {
        throw new Error(`no migration from schema ${current.schemaVersion}`);
      }
      current = { schemaVersion: current.schemaVersion + 1,
        data: step(current.data) };
      applied.push(current.schemaVersion);
    }
  } catch (e) {
    return { ok: false, error: e.message, store: backup, backup,
      recovered: true };
  }
  return { ok: true, store: current, backup, applied };
}
export function recoverInterruptedMigration(journal) {
  if (!journal || journal.state !== "migrating" || !journal.backup) {
    return { ok: false, error: "no interrupted migration journal" };
  }
  return { ok: true, store: journal.backup,
    detail: "restored pre-migration backup; no user data deleted" };
}

/* ---------------- release quality gates ---------------- */
/** checks: [{id, scope:"local"|"public", status, detail}]
 * status: PASS | FAIL | PARTIAL | NOT_ASSESSED.
 * Local-prep verdict: FAIL if any local check FAILs.
 * Public-release verdict: NOT READY unless every public check PASSes. */
export function evaluateGates(checks) {
  const local = checks.filter((c) => c.scope === "local");
  const pub = checks.filter((c) => c.scope === "public");
  const localVerdict = local.some((c) => c.status === "FAIL")
    ? "FAIL" : local.some((c) => c.status !== "PASS") ? "PARTIAL" : "PASS";
  const publicVerdict = pub.length > 0
    && pub.every((c) => c.status === "PASS") ? "READY" : "NOT READY";
  return { localVerdict, publicVerdict,
    blockers: pub.filter((c) => c.status !== "PASS").map((c) => c.id),
    checks };
}

/* ---------------- deterministic packaging ---------------- */
function tarHeader(name, size) {
  const buf = Buffer.alloc(512, 0);
  buf.write(name.slice(0, 100), 0, "utf8");
  buf.write("0000644\0", 100, "ascii");
  buf.write("0000000\0", 108, "ascii");
  buf.write("0000000\0", 116, "ascii");
  buf.write(size.toString(8).padStart(11, "0") + "\0", 124, "ascii");
  buf.write("00000000000\0", 136, "ascii"); // mtime 0: deterministic
  buf.write("        ", 148, "ascii");
  buf.write("0", 156, "ascii");
  buf.write("ustar\0", 257, "ascii");
  buf.write("00", 263, "ascii");
  let sum = 0;
  for (const b of buf) sum += b;
  buf.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, "ascii");
  return buf;
}
/** Deterministic .tar.gz: sorted names, zero mtimes/owners. */
export function deterministicTarGz(files) {
  const sorted = [...files].sort((a, b) => a.name.localeCompare(b.name));
  const parts = [];
  for (const f of sorted) {
    const data = Buffer.isBuffer(f.data) ? f.data : Buffer.from(f.data);
    parts.push(tarHeader(f.name, data.length), data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) parts.push(Buffer.alloc(pad, 0));
  }
  parts.push(Buffer.alloc(1024, 0));
  return gzipSync(Buffer.concat(parts), { level: 9, mtime: 0 });
}

/* ---------------- configuration audits ---------------- */
export function auditWorkflowYaml(text) {
  const issues = [];
  if (!/permissions:\s*\n\s+contents:\s*read/.test(text)
    && !/permissions:\s*\{\}/.test(text)) {
    issues.push("no least-privilege top-level permissions (contents: read)");
  }
  if (/write-all/.test(text)) issues.push("write-all permission present");
  if (/(password|secret|token)\s*[:=]\s*["'][^$][^"']{7,}["']/i.test(text)) {
    issues.push("possible hardcoded credential");
  }
  const uses = [...text.matchAll(/uses:\s*([^\s]+)/g)].map((m) => m[1]);
  const unpinned = uses.filter((u) => !/@[0-9a-f]{40}$/.test(u));
  return { ok: issues.length === 0, issues, actions: uses,
    shaPinned: unpinned.length === 0, tagPinnedOnly: unpinned };
}
export function auditPwaManifest(manifest) {
  const errors = [];
  for (const f of ["name", "short_name", "start_url", "display", "icons"]) {
    if (!manifest?.[f]) errors.push(`missing ${f}`);
  }
  const sizes = (manifest?.icons ?? []).map((i) => i.sizes);
  if (!sizes.includes("192x192")) errors.push("no 192x192 icon");
  if (!sizes.includes("512x512")) errors.push("no 512x512 icon");
  return { ok: errors.length === 0, errors };
}
export function auditAndroidConfig(gradleText, manifestXml) {
  const permissions = [...manifestXml
    .matchAll(/android\.permission\.([A-Z_]+)/g)].map((m) => m[1]);
  return {
    permissions,
    versionName: grab(gradleText, /versionName\s*=\s*"([^"]+)"/),
    versionCode: grab(gradleText, /versionCode\s*=\s*(\d+)/),
    signingFromEnvOrLocalFile: /SAFEPHONE_STORE_FILE/.test(gradleText)
      && /keystore\.properties/.test(gradleText),
    hardcodedPassword: /storePassword\s*=\s*"/.test(gradleText)
      || /keyPassword\s*=\s*"/.test(gradleText),
    minifyRelease: /isMinifyEnabled\s*=\s*true/.test(gradleText),
  };
}
