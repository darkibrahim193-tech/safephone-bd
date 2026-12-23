/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Master copyright / proprietary license / ownership protection
// (Phase 60 completion) — tests.
// Embedded attribution record + tamper-evident status logic, LICENSE
// policy text, header coverage, manifest integrity, third-party
// notices, no key material, and Ed25519 manifest sign/verify with an
// ephemeral test key outside the repository (deleted afterwards).
// Run after `node build.mjs` (imports dist/).
import { execFileSync } from "node:child_process";
import {
  existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateKeyPairSync } from "node:crypto";
import {
  OWNERSHIP, OWNERSHIP_CHECKSUM, WATERMARK, ownershipCanonical,
  ownershipChecksum, ownershipMetadata, verifyOwnership,
} from "./dist/ownership.js";
import { runUniversalScan } from "./dist/universal.js";
import {
  universalReportHtml, universalReportJson, universalReportPdf,
  universalReportSarif,
} from "./dist/universal-report.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
let pass = 0, fail = 0;
const check = (name, cond, detail = "") => {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  cond ? pass++ : fail++;
};

/* --- embedded record --- */
check("owner is DARK IBRAHIM", OWNERSHIP.owner === "DARK IBRAHIM");
check("project/version/license id",
  OWNERSHIP.project === "SafePhone BD" && OWNERSHIP.version === "2.0.0" &&
  OWNERSHIP.licenseId === "CUSTOM-PROPRIETARY");
check("official links are the verified ones",
  OWNERSHIP.officialWebsite === "https://darkibrahim193-tech.github.io/" &&
  OWNERSHIP.officialGithub === "https://github.com/darkibrahim193-tech" &&
  OWNERSHIP.officialTelegram === "https://t.me/Hunter_1B4H14");
check("checksum matches canonical record",
  ownershipChecksum(ownershipCanonical(OWNERSHIP)) === OWNERSHIP_CHECKSUM);

/* --- tamper-evident status --- */
const intact = verifyOwnership();
check("genuine record: attribution intact", intact.attributionIntact);
check("genuine record without signature is NOT claimed official",
  intact.status === "ATTRIBUTION_INTACT_SIGNATURE_UNVERIFIED" &&
  intact.signatureVerified === false);
check("official only with intact attribution + verified signature",
  verifyOwnership(OWNERSHIP, true).status === "OFFICIAL_VERIFIED_RELEASE");
for (const [name, patch] of [
  ["owner replaced", { owner: "Someone Else" }],
  ["license relabelled MIT", { licenseId: "MIT" }],
  ["website swapped", { officialWebsite: "https://example.com/" }],
  ["github swapped", { officialGithub: "https://github.com/other" }],
  ["version altered", { version: "9.9.9" }],
  ["project renamed", { project: "OtherApp" }],
]) {
  const r = verifyOwnership({ ...OWNERSHIP, ...patch });
  check(`tamper detected: ${name}`,
    !r.attributionIntact && r.status === "MODIFIED_OR_UNVERIFIED_COPY");
  check(`tamper + signature claim still not official: ${name}`,
    verifyOwnership({ ...OWNERSHIP, ...patch }, true).status ===
      "MODIFIED_OR_UNVERIFIED_COPY");
}
check("missing attribution fields detected",
  verifyOwnership({}).status === "MODIFIED_OR_UNVERIFIED_COPY");
check("null record does not throw / not official",
  verifyOwnership(null).status === "MODIFIED_OR_UNVERIFIED_COPY");

/* --- LICENSE policy --- */
const license = readFileSync(join(root, "LICENSE"), "utf8");
for (const phrase of [
  "Copyright (c) 2026 DARK IBRAHIM. All rights reserved.",
  "CUSTOM-PROPRIETARY",
  "free of charge for your own personal, non-commercial purposes",
  "Commercial use",
  "prior written permission",
  "Redistribution is prohibited",
  "derivative works",
  "must not remove, replace, conceal or falsify developer",
  "present it as your own",
  "Disclaimer of warranties",
  "Limitation of liability",
  "qualified legal professional",
  "Developed by DARK IBRAHIM.",
]) {
  check(`LICENSE: ${phrase.slice(0, 44)}`, license.includes(phrase));
}
check("LICENSE not mislabelled as open-source",
  license.includes("It is NOT the MIT License") &&
  !license.includes("SPDX-License-Identifier:") &&
  !/^MIT License/m.test(license));

/* --- in-app attribution surfaces --- */
const html = readFileSync(join(here, "index.html"), "utf8");
check("web copyright & license panel in Developer view",
  html.includes('id="ownershipPanel"') &&
  html.includes('id="ownershipStatus"') &&
  html.includes('data-i18n2="ownLicenseName"'));
const i18n = readFileSync(join(here, "src/i18n-ui.ts"), "utf8");
for (const key of ["ownTitle", "ownCopyright", "ownLicenseName",
    "ownLicenseSummary", "ownVersion", "ownThirdParty",
    "ownStatusIntact", "ownStatusModified", "ownStatusOfficial"]) {
  check(`i18n BN+EN: ${key}`,
    new RegExp(`${key}: \\{ bn: "[^"]+", en: "[^"]+" \\}`).test(i18n));
}
check("honest status text never claims official for local build",
  i18n.includes("RELEASE SIGNATURE NOT VERIFIED"));
const android = readFileSync(join(root,
  "app/src/main/java/com/darkibrahim/safephone/Strings.kt"), "utf8");
check("Android copyright/license strings",
  android.includes("Copyright (c) 2026 DARK IBRAHIM") &&
  android.includes("CUSTOM-PROPRIETARY"));
const sw = readFileSync(join(here, "public/sw.js"), "utf8");
check("service worker precaches ownership.js", sw.includes('"ownership.js"'));

/* --- repo-level verification script (headers/manifest/keys) --- */
let verifyOut = "";
let verifyOk = true;
try {
  verifyOut = execFileSync("node",
    [join(root, "tools/ownership/verify-ownership.mjs")],
    { cwd: root, encoding: "utf8" });
} catch (e) {
  verifyOk = false;
  verifyOut = String(e.stdout ?? "") + String(e.stderr ?? "");
}
check("verify-ownership.mjs passes (headers, manifest, notices, keys)",
  verifyOk, verifyOut.trim().split("\n").pop() ?? "");

/* --- Ed25519 manifest sign/verify with ephemeral key outside repo --- */
const tmp = mkdtempSync(join(tmpdir(), "safephone-ownership-test-"));
try {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privPath = join(tmp, "test-key.pem");
  const pubPath = join(tmp, "test-key.pub.pem");
  writeFileSync(privPath,
    privateKey.export({ type: "pkcs8", format: "pem" }));
  writeFileSync(pubPath, publicKey.export({ type: "spki", format: "pem" }));
  const manifestCopy = join(tmp, "COPYRIGHT-MANIFEST.json");
  writeFileSync(manifestCopy,
    readFileSync(join(root, "COPYRIGHT-MANIFEST.json")));
  execFileSync("node", [join(root, "tools/ownership/sign-manifest.mjs"),
    "sign", manifestCopy, privPath], { encoding: "utf8" });
  check("manifest signature file created",
    existsSync(manifestCopy + ".sig.json"));
  const okOut = execFileSync("node",
    [join(root, "tools/ownership/sign-manifest.mjs"), "verify",
      manifestCopy, manifestCopy + ".sig.json", pubPath],
    { encoding: "utf8" });
  check("signed manifest verifies as official",
    okOut.includes("OFFICIAL VERIFIED RELEASE"));
  // Tamper with the manifest copy: verification must fail.
  const tampered = JSON.parse(readFileSync(manifestCopy, "utf8"));
  tampered.copyrightOwner = "Someone Else";
  writeFileSync(manifestCopy, JSON.stringify(tampered, null, 2) + "\n");
  let tamperRejected = false;
  try {
    execFileSync("node",
      [join(root, "tools/ownership/sign-manifest.mjs"), "verify",
        manifestCopy, manifestCopy + ".sig.json", pubPath],
      { encoding: "utf8" });
  } catch (e) {
    tamperRejected = String(e.stdout ?? "")
      .includes("MODIFIED OR UNVERIFIED COPY");
  }
  check("tampered manifest fails signature verification", tamperRejected);
  // Signing with a key inside the repository must be refused.
  let refused = false;
  try {
    execFileSync("node", [join(root, "tools/ownership/sign-manifest.mjs"),
      "sign", manifestCopy, join(root, "LICENSE")], { encoding: "utf8" });
  } catch (e) {
    refused = String(e.stderr ?? "").includes("outside the repository");
  }
  check("signing tool refuses private key inside repository", refused);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}


/* --- permanent watermark + embedded metadata --- */
check("watermark text exact",
  WATERMARK === "© DARK IBRAHIM — All Rights Reserved.");
const meta = ownershipMetadata();
check("ownership metadata complete",
  meta.project === "SafePhone BD" && meta.developer === "DARK IBRAHIM" &&
  meta.watermark === WATERMARK && meta.license === "CUSTOM-PROPRIETARY" &&
  meta.version === "2.0.0" &&
  meta.website === "https://darkibrahim193-tech.github.io/" &&
  meta.copyright.includes("Copyright (c) 2026 DARK IBRAHIM"));
check("watermark in footer/panel/meta surfaces",
  html.includes('class="footer-watermark"') &&
  html.includes('class="ownership-watermark"') &&
  html.includes('<meta name="author" content="DARK IBRAHIM">') &&
  html.includes('<meta name="copyright"'));
check("watermark strings BN+EN (footer/settings/panel)",
  i18n.includes(WATERMARK) && i18n.includes("ownWatermark"));
check("modified label UNVERIFIED / MODIFIED COPY",
  i18n.includes("UNVERIFIED / MODIFIED COPY"));
const pwa = JSON.parse(readFileSync(
  join(here, "public/manifest.webmanifest"), "utf8"));
check("PWA manifest author + license metadata",
  pwa.author === "DARK IBRAHIM" &&
  pwa.description.includes("CUSTOM-PROPRIETARY"));
check("Android watermark + manifest meta-data",
  android.includes(WATERMARK) &&
  readFileSync(join(root, "app/src/main/AndroidManifest.xml"), "utf8")
    .includes('android:name="copyright"'));
check("watermark in official docs",
  ["README.md", "SECURITY.md", "CONTRIBUTING.md",
   "docs/OWNERSHIP-AND-SIGNING.md"].every((f) =>
    readFileSync(join(root, f), "utf8").includes(WATERMARK)));

/* --- generated reports carry the watermark --- */
const scan = await runUniversalScan([
  { name: "app.js", text: "const x = eval(userInput);\n" },
]);
const reportJson = JSON.parse(universalReportJson(scan));
check("universal JSON report ownership metadata",
  reportJson.ownership?.watermark === WATERMARK &&
  reportJson.ownership?.developer === "DARK IBRAHIM" &&
  reportJson.ownership?.license === "CUSTOM-PROPRIETARY");
const reportHtml = universalReportHtml(scan);
check("universal HTML report watermark footer + meta",
  reportHtml.includes(WATERMARK) &&
  reportHtml.includes('<meta name="author" content="DARK IBRAHIM">'));
const sarif = JSON.parse(universalReportSarif(scan));
check("SARIF driver ownership metadata",
  sarif.runs[0].tool.driver.properties.ownership.watermark === WATERMARK);
const pdfText = new TextDecoder().decode(universalReportPdf(scan));
check("PDF report ASCII watermark",
  pdfText.includes("DARK IBRAHIM - All Rights Reserved."));
check("main HTML report template watermark",
  readFileSync(join(here, "src/main.ts"), "utf8")
    .includes("escapeHtml(WATERMARK)"));

/* --- release checksums: original, modified, missing, extra --- */
const tmp2 = mkdtempSync(join(tmpdir(), "safephone-checksums-test-"));
try {
  writeFileSync(join(tmp2, "artifact-a.txt"), "official artifact A\n");
  writeFileSync(join(tmp2, "artifact-b.txt"), "official artifact B\n");
  const sumsTool = join(root, "tools/ownership/release-checksums.mjs");
  execFileSync("node", [sumsTool, "create", tmp2], { encoding: "utf8" });
  const sumsText = readFileSync(join(tmp2, "SHA256SUMS.txt"), "utf8");
  check("SHA256SUMS carries watermark + both artifacts",
    sumsText.includes(WATERMARK) &&
    sumsText.includes("artifact-a.txt") &&
    sumsText.includes("artifact-b.txt"));
  const okOut = execFileSync("node", [sumsTool, "verify", tmp2],
    { encoding: "utf8" });
  check("original artifacts verify", okOut.includes("checksums verified"));
  const expectUnverified = (name, mutate) => {
    mutate();
    let rejected = false;
    try {
      execFileSync("node", [sumsTool, "verify", tmp2],
        { encoding: "utf8" });
    } catch (e) {
      rejected = String(e.stdout ?? "")
        .includes("UNVERIFIED / MODIFIED COPY");
    }
    check(name, rejected);
  };
  expectUnverified("modified artifact -> UNVERIFIED / MODIFIED COPY",
    () => writeFileSync(join(tmp2, "artifact-a.txt"), "tampered\n"));
  writeFileSync(join(tmp2, "artifact-a.txt"), "official artifact A\n");
  expectUnverified("extra unlisted file -> UNVERIFIED / MODIFIED COPY",
    () => writeFileSync(join(tmp2, "evil.txt"), "extra\n"));
  rmSync(join(tmp2, "evil.txt"));
  expectUnverified("missing artifact -> UNVERIFIED / MODIFIED COPY",
    () => rmSync(join(tmp2, "artifact-b.txt")));
} finally {
  rmSync(tmp2, { recursive: true, force: true });
}

console.log(`\nownership: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
