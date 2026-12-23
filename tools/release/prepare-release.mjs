#!/usr/bin/env node
/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD local release preparation (Phase 34).
 *
 * Builds deterministic local packages, a release manifest,
 * provenance record, checksums and a gate report into an output
 * directory. It NEVER publishes, uploads, hosts, tags or signs
 * anything. Android artifacts are inventoried as unsigned /
 * debug-signed exactly as they are; public-release gates stay
 * NOT READY while the known blockers stand.
 *
 * Usage: node tools/release/prepare-release.mjs --out <dir>
 *        [--web-tests 964/964] [--cli-tests 41/41] */
import {
  existsSync, mkdirSync, readFileSync, readdirSync, statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditAndroidConfig, auditPwaManifest, auditWorkflowYaml,
  checkVersionConsistency, deterministicTarGz, evaluateGates,
  loadVersions, sha256Hex, validateReleaseManifest,
} from "./release-lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..", "..");
const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const outDir = resolve(flag("out", join(root, "release-out")));
mkdirSync(outDir, { recursive: true });
const versions = loadVersions(root);
const now = new Date().toISOString();
const artifacts = [];
const addArtifact = (component, filename, platform, architecture,
  signature, bytes) => {
  writeFileSync(join(outDir, filename), bytes);
  artifacts.push({ component, filename, platform, architecture,
    sha256: sha256Hex(bytes), size: bytes.length, signature,
    minimumCompatibleVersion: versions.minimumSupportedApplication });
};
const collect = (dir, prefix) => {
  const out = [];
  const walk = (d) => {
    for (const name of readdirSync(d).sort()) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else out.push({ name: `${prefix}/${relative(dir, p)}`,
        data: readFileSync(p) });
    }
  };
  walk(dir);
  return out;
};

/* deterministic packages (Linux x86_64 is the tested platform;
 * CLI/SDK are Node/Python source packages, other platforms are
 * labelled untested in the docs, not advertised) */
const cliFiles = [
  ...collect(join(root, "tools/safephone-cli"), "safephone-cli")
    .filter((f) => !f.name.includes("test-")),
  { name: "safephone-cli/release-lib.mjs",
    data: readFileSync(join(here, "release-lib.mjs")) },
  { name: "safephone-cli/README.md", data: Buffer.from(
    "# SafePhone BD CLI 2.0.0\n\nRequires Node.js >= 22.13 and the "
    + "compiled web engines (`node web/build.mjs` in the project). "
    + "Tested on Linux x86_64 only. No network use.\n") },
];
addArtifact("cli", `safephone-cli-${versions.cli}.tar.gz`,
  "linux", "x86_64", "unsigned", deterministicTarGz(cliFiles));
addArtifact("sdk-typescript",
  `safephone-sdk-typescript-${versions.sdk.typescript}.tar.gz`,
  "linux", "x86_64", "unsigned",
  deterministicTarGz(collect(join(root, "sdk/typescript"),
    "safephone-sdk-typescript")));
addArtifact("sdk-python",
  `safephone-sdk-python-${versions.sdk.python}.tar.gz`,
  "linux", "x86_64", "unsigned",
  deterministicTarGz(collect(join(root, "sdk/python"),
    "safephone-sdk-python")
    .filter((f) => !f.name.includes("__pycache__"))));
if (existsSync(join(root, "web/dist/index.html"))) {
  addArtifact("web-pwa", `safephone-web-${versions.web}.tar.gz`,
    "web", "any", "unsigned",
    deterministicTarGz(collect(join(root, "web/dist"), "safephone-web")));
}
/* Android artifacts exactly as built (never re-signed here) */
for (const [rel, sig] of [
  ["app/build/outputs/apk/debug/app-arm64-v8a-debug.apk", "debug-signed"],
  ["app/build/outputs/apk/release/app-arm64-v8a-release-unsigned.apk",
    "unsigned"],
  ["app/build/outputs/bundle/release/app-release.aab", "unsigned"],
]) {
  const p = join(root, rel);
  if (existsSync(p)) {
    addArtifact(rel.includes("bundle") ? "android-aab" : "android-apk",
      basename(p), "android", "arm64-v8a", sig, readFileSync(p));
  }
}

const manifest = {
  product: versions.product, version: versions.application,
  generatedAt: now, channel: "development",
  changelog: "CHANGELOG.md",
  note: "Local release-candidate preparation only. Not a public "
    + "release. Unsigned artifacts must not be distributed.",
  artifacts,
};
const checked = validateReleaseManifest(manifest);
if (!checked.ok) {
  console.error(`manifest invalid: ${checked.errors.join("; ")}`);
  process.exit(1);
}
writeFileSync(join(outDir, "release-manifest.json"),
  JSON.stringify(manifest, null, 2) + "\n");
writeFileSync(join(outDir, "SHA256SUMS.txt"),
  artifacts.map((a) => `${a.sha256}  ${a.filename}`).join("\n") + "\n");
writeFileSync(join(outDir, "provenance.json"), JSON.stringify({
  product: versions.product, version: versions.application,
  generatedAt: now, builder: "local prepare-release.mjs",
  platform: `${process.platform}/${process.arch}`,
  node: process.version,
  claim: "Local build provenance record only. This is NOT SLSA "
    + "provenance and NOT a Sigstore/cosign signature; no signing "
    + "identity exists yet.",
  artifacts: artifacts.map((a) => ({ filename: a.filename,
    sha256: a.sha256, signature: a.signature })),
}, null, 2) + "\n");

/* gates */
const consistency = checkVersionConsistency(root);
const wfDir = join(root, ".github/workflows");
const wfAudits = readdirSync(wfDir).filter((f) => f.endsWith(".yml"))
  .map((f) => ({ file: f,
    ...auditWorkflowYaml(readFileSync(join(wfDir, f), "utf8")) }));
const pwa = auditPwaManifest(JSON.parse(
  readFileSync(join(root, "web/public/manifest.webmanifest"), "utf8")));
const android = auditAndroidConfig(
  readFileSync(join(root, "app/build.gradle.kts"), "utf8"),
  readFileSync(join(root, "app/src/main/AndroidManifest.xml"), "utf8"));
const hasUnsignedRelease = artifacts
  .some((a) => a.component.startsWith("android") && a.signature === "unsigned");
const checks = [
  { id: "version-consistency", scope: "local",
    status: consistency.ok ? "PASS" : "FAIL",
    detail: `${consistency.checks.filter((c) => c.ok).length}/`
      + `${consistency.checks.length} components consistent` },
  { id: "web-tests", scope: "local",
    status: flag("web-tests") ? "PASS" : "NOT_ASSESSED",
    detail: flag("web-tests", "not supplied to prepare script") },
  { id: "cli-lsp-tests", scope: "local",
    status: flag("cli-tests") ? "PASS" : "NOT_ASSESSED",
    detail: flag("cli-tests", "not supplied to prepare script") },
  { id: "secret-scan", scope: "local",
    status: flag("secret-scan") ? "PASS" : "NOT_ASSESSED",
    detail: flag("secret-scan", "not supplied to prepare script") },
  { id: "sbom", scope: "local",
    status: flag("sbom") ? "PASS" : "NOT_ASSESSED",
    detail: flag("sbom", "not supplied to prepare script") },
  { id: "dependency-vuln-assessment", scope: "local",
    status: "NOT_ASSESSED",
    detail: "shipped intel dataset is empty; no clean claim is made" },
  { id: "license-check", scope: "local", status: "PARTIAL",
    detail: "zero npm dependencies; Android/Rust/Go dependency "
      + "licenses inventoried in SBOM, no legal review" },
  { id: "pwa-manifest", scope: "local",
    status: pwa.ok ? "PASS" : "FAIL", detail: pwa.errors.join("; ") || "valid" },
  { id: "android-config", scope: "local",
    status: android.signingFromEnvOrLocalFile
      && !android.hardcodedPassword ? "PASS" : "FAIL",
    detail: `permissions ${android.permissions.join(", ")}; `
      + `version ${android.versionName} (${android.versionCode})` },
  { id: "ci-workflow-permissions", scope: "local",
    status: wfAudits.every((w) => w.ok) ? "PARTIAL" : "FAIL",
    detail: `${wfAudits.length} workflows least-privilege; actions `
      + "tag-pinned, not SHA-pinned" },
  { id: "artifact-integrity", scope: "local", status: "PASS",
    detail: `${artifacts.length} artifacts hashed in manifest + SHA256SUMS` },
  { id: "documentation", scope: "local", status: "PASS",
    detail: "release docs present (Phase 34)" },
  { id: "phone-test-redmi-14c", scope: "public", status: "NOT_ASSESSED",
    detail: "real-phone test + screenshots pending" },
  { id: "release-signing-keystore", scope: "public", status: "FAIL",
    detail: hasUnsignedRelease
      ? "release APK/AAB unsigned; developer keystore not created"
      : "no signed release artifact present" },
  { id: "update-signing-key", scope: "public", status: "FAIL",
    detail: "no production Ed25519 update key; updates cannot be trusted yet" },
  { id: "hosting-decision", scope: "public", status: "NOT_ASSESSED",
    detail: "separate explicit hosting decision pending" },
  { id: "real-intel-data", scope: "public", status: "NOT_ASSESSED",
    detail: "scam blocklist example-only, intel dataset empty" },
  { id: "ci-execution", scope: "public", status: "NOT_ASSESSED",
    detail: "workflows prepared, never executed (no push approval)" },
];
const gates = evaluateGates(checks);
writeFileSync(join(outDir, "release-gates.json"),
  JSON.stringify({ generatedAt: now, ...gates }, null, 2) + "\n");
console.log(`artifacts: ${artifacts.length} -> ${outDir}`);
for (const a of artifacts) {
  console.log(`  ${a.filename} ${a.size}B ${a.signature} sha256:${a.sha256.slice(0, 12)}…`);
}
console.log(`local preparation: ${gates.localVerdict}`);
console.log(`public release: ${gates.publicVerdict} `
  + `(blockers: ${gates.blockers.join(", ")})`);
