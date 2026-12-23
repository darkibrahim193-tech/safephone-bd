/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** Phase 34 release engineering tests. Ephemeral test keys only —
 * no production key exists or is created here. */
import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import {
  mkdtempSync, readFileSync, readdirSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditAndroidConfig, auditPwaManifest, auditWorkflowYaml,
  CHANNELS, checkVersionConsistency, compareSemver,
  deterministicTarGz, evaluateGates, generateReleaseNotes,
  isValidSemver, migrateStore, recoverInterruptedMigration,
  sha256Hex, signUpdateManifest, validateReleaseManifest,
  validateUpdateManifest, verifyArtifactChecksum, verifyUpdateManifest,
} from "./release-lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..", "..");
let passed = 0; let failed = 0;
const check = (name, cond) => {
  if (cond) { passed++; } else { failed++; console.log(`FAIL ${name}`); }
};

/* semver */
check("semver valid", isValidSemver("2.0.0") && isValidSemver("1.0.0-beta.1+build"));
check("semver invalid", !isValidSemver("2.0") && !isValidSemver("v2.0.0")
  && !isValidSemver("02.0.0"));
check("semver compare", compareSemver("2.0.0", "1.9.9") === 1
  && compareSemver("2.0.0-beta", "2.0.0") === -1
  && compareSemver("2.0.0", "2.0.0") === 0);
check("channels", CHANNELS.join() === "stable,beta,preview,development");

/* version consistency against the real repo */
const consistency = checkVersionConsistency(root);
check("version consistency PASS", consistency.ok);
check("application stays 2.0.0", consistency.versions.application === "2.0.0");

/* release notes from changelog */
const notes = generateReleaseNotes(
  readFileSync(join(root, "CHANGELOG.md"), "utf8"), "2.0.0");
check("release notes generated", !!notes && notes.includes("Phase 33"));

/* release manifest validation */
const goodManifest = { product: "SafePhone BD", version: "2.0.0",
  generatedAt: "2026-12-23T00:00:00Z", channel: "development",
  artifacts: [{ component: "cli", filename: "cli.tar.gz",
    platform: "linux", architecture: "x86_64",
    sha256: sha256Hex("x"), signature: "unsigned",
    minimumCompatibleVersion: "2.0.0" }] };
check("manifest valid", validateReleaseManifest(goodManifest).ok);
check("manifest bad sha rejected", !validateReleaseManifest({
  ...goodManifest,
  artifacts: [{ ...goodManifest.artifacts[0], sha256: "zz" }] }).ok);
check("manifest fake signature label rejected", !validateReleaseManifest({
  ...goodManifest,
  artifacts: [{ ...goodManifest.artifacts[0], signature: "trusted" }] }).ok);
check("manifest bad channel rejected", !validateReleaseManifest(
  { ...goodManifest, channel: "nightly" }).ok);

/* checksum verification + tamper */
check("checksum ok", verifyArtifactChecksum("hello", sha256Hex("hello")).ok);
check("checksum tampered rejected",
  !verifyArtifactChecksum("hell0", sha256Hex("hello")).ok);

/* update manifest signing (ephemeral test key) */
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pubPem = publicKey.export({ type: "spki", format: "pem" });
const privPem = privateKey.export({ type: "pkcs8", format: "pem" });
const update = { product: "SafePhone BD", version: "2.1.0",
  channel: "stable", releasedAt: "2026-12-24T00:00:00Z",
  minimumSupportedVersion: "2.0.0", keyId: "test-ephemeral",
  releaseNotes: "test",
  artifacts: [{ filename: "app.apk", sha256: sha256Hex("apk") }] };
const signed = signUpdateManifest(update, privPem);
check("update structure valid", validateUpdateManifest(signed).ok);
const verified = verifyUpdateManifest(signed, pubPem,
  { currentVersion: "2.0.0", channel: "stable" });
check("signed update verifies", verified.ok);
const tampered = { ...signed, version: "9.9.9" };
check("tampered update rejected",
  !verifyUpdateManifest(tampered, pubPem,
    { currentVersion: "2.0.0" }).ok);
const other = generateKeyPairSync("ed25519");
check("wrong key rejected", !verifyUpdateManifest(signed,
  other.publicKey.export({ type: "spki", format: "pem" }),
  { currentVersion: "2.0.0" }).ok);
const downgrade = signUpdateManifest({ ...update, version: "1.9.0" }, privPem);
const dg = verifyUpdateManifest(downgrade, pubPem,
  { currentVersion: "2.0.0" });
check("downgrade blocked", !dg.ok
  && dg.checks.some((c) => c.check === "no-downgrade" && !c.ok));
const same = signUpdateManifest({ ...update, version: "2.0.0" }, privPem);
check("same version is not an update",
  !verifyUpdateManifest(same, pubPem, { currentVersion: "2.0.0" }).ok);
check("channel mismatch rejected",
  !verifyUpdateManifest(signed, pubPem,
    { currentVersion: "2.0.0", channel: "beta" }).ok);
const minBlock = signUpdateManifest(
  { ...update, minimumSupportedVersion: "2.0.5" }, privPem);
check("below minimum supported refused",
  !verifyUpdateManifest(minBlock, pubPem,
    { currentVersion: "2.0.0" }).ok);

/* CLI update verify end-to-end (real command, temp files) */
const tmp = mkdtempSync(join(tmpdir(), "sp-release-"));
writeFileSync(join(tmp, "update.json"), JSON.stringify(signed));
writeFileSync(join(tmp, "pub.pem"), pubPem);
writeFileSync(join(tmp, "app.apk"), "apk");
const cli = join(root, "tools/safephone-cli/safephone.mjs");
const runCli = (argv) => {
  try {
    return { code: 0, out: execFileSync("node", [cli, ...argv],
      { encoding: "utf8" }) };
  } catch (e) { return { code: e.status, out: String(e.stdout ?? "") }; }
};
const cliOk = runCli(["update", "verify", join(tmp, "update.json"),
  "--key", join(tmp, "pub.pem"), "--current", "2.0.0",
  "--channel", "stable", "--artifact", join(tmp, "app.apk")]);
check("CLI update verify passes", cliOk.code === 0
  && cliOk.out.includes("VERIFIED"));
writeFileSync(join(tmp, "app.apk"), "tampered");
const cliBad = runCli(["update", "verify", join(tmp, "update.json"),
  "--key", join(tmp, "pub.pem"), "--current", "2.0.0",
  "--artifact", join(tmp, "app.apk")]);
check("CLI tampered artifact rejected", cliBad.code === 1
  && cliBad.out.includes("NOT VERIFIED"));
const cliCheck = runCli(["release", "check"]);
check("CLI release check passes", cliCheck.code === 0);

/* migration: success, failure rollback, downgrade, recovery */
const mig = migrateStore({ schemaVersion: 1, data: { items: [1] } },
  { 1: (d) => ({ items: d.items, migrated: true }) }, 2);
check("migration applies", mig.ok && mig.store.schemaVersion === 2
  && mig.store.data.migrated === true);
const migFail = migrateStore({ schemaVersion: 1, data: { items: [1] } },
  { 1: () => { throw new Error("boom"); } }, 2);
check("migration failure restores backup", !migFail.ok
  && migFail.store.schemaVersion === 1
  && migFail.store.data.items[0] === 1);
const migDown = migrateStore({ schemaVersion: 3, data: {} }, {}, 2);
check("schema downgrade refused, data untouched", !migDown.ok
  && migDown.store.schemaVersion === 3);
const rec = recoverInterruptedMigration({ state: "migrating",
  backup: { schemaVersion: 1, data: { a: 1 } } });
check("interrupted migration recovers", rec.ok
  && rec.store.data.a === 1);

/* gates */
const gates = evaluateGates([
  { id: "tests", scope: "local", status: "PASS", detail: "" },
  { id: "signing", scope: "public", status: "FAIL", detail: "" },
]);
check("gates local pass, public not ready",
  gates.localVerdict === "PASS" && gates.publicVerdict === "NOT READY"
  && gates.blockers.includes("signing"));
const gatesFail = evaluateGates([
  { id: "tests", scope: "local", status: "FAIL", detail: "" }]);
check("critical local failure blocks prep", gatesFail.localVerdict === "FAIL");

/* deterministic packaging */
const pkg1 = deterministicTarGz([{ name: "b.txt", data: "2" },
  { name: "a.txt", data: "1" }]);
const pkg2 = deterministicTarGz([{ name: "a.txt", data: "1" },
  { name: "b.txt", data: "2" }]);
check("tar.gz deterministic regardless of input order",
  sha256Hex(pkg1) === sha256Hex(pkg2));
check("tar.gz changes with content", sha256Hex(pkg1)
  !== sha256Hex(deterministicTarGz([{ name: "a.txt", data: "x" }])));

/* workflow / PWA / Android audits on real files */
const wfDir = join(root, ".github/workflows");
const wfFiles = readdirSync(wfDir).filter((f) => f.endsWith(".yml"));
check("workflows exist", wfFiles.length >= 6);
for (const f of wfFiles) {
  const audit = auditWorkflowYaml(readFileSync(join(wfDir, f), "utf8"));
  check(`workflow ${f} least-privilege, no hardcoded secret`, audit.ok);
}
const rc = readFileSync(join(wfDir, "release-candidate.yml"), "utf8");
check("release workflow manual + approval, no publish step",
  rc.includes("workflow_dispatch") && rc.includes("environment:")
  && !/gh release|npm publish|play|deploy-pages/.test(rc));
const pwa = auditPwaManifest(JSON.parse(readFileSync(
  join(root, "web/public/manifest.webmanifest"), "utf8")));
check("PWA manifest valid", pwa.ok);
const sw = readFileSync(join(root, "web/public/sw.js"), "utf8");
check("service worker present with cache versioning",
  /CACHE/.test(sw) && /caches\.delete|keys\(\)/.test(sw));
const android = auditAndroidConfig(
  readFileSync(join(root, "app/build.gradle.kts"), "utf8"),
  readFileSync(join(root, "app/src/main/AndroidManifest.xml"), "utf8"));
check("android signing from env/local file, no hardcoded password",
  android.signingFromEnvOrLocalFile && !android.hardcodedPassword);
check("android permissions are the known two",
  android.permissions.sort().join() === "INTERNET,QUERY_ALL_PACKAGES");
check("no keystore committed",
  !readdirSync(root).some((f) => /\.(jks|keystore)$/.test(f)));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
