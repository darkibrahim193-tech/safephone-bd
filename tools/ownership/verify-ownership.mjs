/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Ownership verification for SafePhone BD. Checks, honestly and
// without network access:
//   1. LICENSE exists, carries the owner's policy, and is not
//      mislabelled as an open-source license.
//   2. Every first-party source file carries the copyright header.
//   3. COPYRIGHT-MANIFEST.json hashes match the actual files
//      (--write-manifest regenerates it deterministically first).
//   4. THIRD-PARTY-NOTICES.md exists and covers the declared deps.
//   5. No private key / keystore material in the tree or git history.
//   6. Developer attribution is embedded in Web/PWA and Android.
// Exit code 0 only when every check passes. A missing optional
// document is reported, never treated as a reason to break the app.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  HEADER_MARKER, REPO_ROOT, headerRequired, manifestText, repoFiles,
  sha256File,
} from "./ownership-lib.mjs";

let pass = 0;
let fail = 0;
const check = (name, ok, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " — " + detail : ""}`);
};
const read = (p) => readFileSync(join(REPO_ROOT, p), "utf8");

if (process.argv.includes("--write-manifest")) {
  writeFileSync(join(REPO_ROOT, "COPYRIGHT-MANIFEST.json"), manifestText());
  console.log("wrote COPYRIGHT-MANIFEST.json");
}

// 1. LICENSE
check("LICENSE exists", existsSync(join(REPO_ROOT, "LICENSE")));
const license = existsSync(join(REPO_ROOT, "LICENSE")) ? read("LICENSE") : "";
for (const phrase of [
  "Copyright (c) 2026 DARK IBRAHIM",
  "CUSTOM-PROPRIETARY",
  "free of charge for your own personal, non-commercial purposes",
  "Commercial use",
  "prior written permission",
  "Redistribution is prohibited",
  "derivative works",
  "must not remove, replace, conceal or falsify developer",
  "Disclaimer of warranties",
  "Limitation of liability",
  "reviewed by a qualified legal professional",
]) {
  check(`LICENSE contains: ${phrase.slice(0, 48)}`, license.includes(phrase));
}
check("LICENSE is not mislabelled open-source",
  license.includes("It is NOT the MIT License") &&
  !/^MIT License/m.test(license) &&
  !license.includes("SPDX-License-Identifier: MIT"));

// 2. Headers
const required = repoFiles().filter(headerRequired);
const missing = required.filter((p) =>
  !read(p).slice(0, 4096).includes(HEADER_MARKER));
check(`copyright headers present (${required.length} files required)`,
  missing.length === 0,
  missing.length ? `missing: ${missing.slice(0, 8).join(", ")}` : "");

// 3. Manifest integrity
const manifestPath = join(REPO_ROOT, "COPYRIGHT-MANIFEST.json");
check("COPYRIGHT-MANIFEST.json exists", existsSync(manifestPath));
if (existsSync(manifestPath)) {
  const manifest = JSON.parse(read("COPYRIGHT-MANIFEST.json"));
  check("manifest owner/license/version",
    manifest.copyrightOwner === "DARK IBRAHIM" &&
    manifest.license === "CUSTOM-PROPRIETARY" &&
    manifest.version === "2.0.0");
  let mismatched = 0;
  let absent = 0;
  for (const f of manifest.files) {
    if (!existsSync(join(REPO_ROOT, f.path))) { absent++; continue; }
    if (sha256File(f.path) !== f.sha256) mismatched++;
  }
  check(`manifest hashes match (${manifest.files.length} files)`,
    mismatched === 0 && absent === 0,
    mismatched || absent
      ? `${mismatched} hash mismatch, ${absent} missing — regenerate ` +
        "with --write-manifest after intentional changes"
      : "");
  check("manifest records no missing headers",
    manifest.files.every((f) => f.copyrightHeader !== "MISSING"));
}

// 4. Third-party notices
check("THIRD-PARTY-NOTICES.md exists",
  existsSync(join(REPO_ROOT, "THIRD-PARTY-NOTICES.md")));
const notices = existsSync(join(REPO_ROOT, "THIRD-PARTY-NOTICES.md"))
  ? read("THIRD-PARTY-NOTICES.md") : "";
for (const phrase of ["AndroidX", "Kotlin", "JUnit", "Gradle wrapper",
    "Rust standard library", "Go standard library",
    "No third-party fonts are bundled"]) {
  check(`third-party notices cover: ${phrase}`, notices.includes(phrase));
}

// 5. No key material in tree or history
const keyFile = /\.(jks|keystore|p12|pfx)$|(^|\/)id_(rsa|ed25519|ecdsa)(\.|$)/i;
const treeKeys = repoFiles().filter((p) => keyFile.test(p));
check("no keystore/private-key files in tree", treeKeys.length === 0,
  treeKeys.join(", "));
let historyKeys = [];
try {
  const names = execFileSync("git",
    ["log", "--all", "--pretty=format:", "--name-only"],
    { cwd: REPO_ROOT, encoding: "utf8" });
  historyKeys = [...new Set(names.split("\n").filter((p) => keyFile.test(p)))];
} catch { /* no history yet */ }
check("no keystore/private-key files in git history",
  historyKeys.length === 0, historyKeys.join(", "));
// A real PEM private key has a BEGIN line followed by long base64
// body lines. Synthetic analyzer-test dummies ("-----BEGIN PRIVATE
// KEY----- abc", "AAAA", short fragments, ${SECRET} placeholders)
// do not, so they are not key material.
const privateKeyHits = repoFiles().filter((p) => {
  if (/\.(png|jpg|jpeg|ico|so|jar|pyc)$/i.test(p)) return false;
  try {
    return /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----\s*\n[A-Za-z0-9+/=]{40,}/.test(read(p));
  } catch { return false; }
});
check("no PEM private keys in tracked text files (synthetic test dummies excluded)",
  privateKeyHits.length === 0, privateKeyHits.join(", "));

// 6. Embedded attribution
const indexHtml = read("web/index.html");
check("web/PWA shows Developed by DARK IBRAHIM credit",
  read("web/src/i18n-ui.ts").includes("Developed by DARK IBRAHIM") &&
  indexHtml.includes("devCredit"));
check("web/PWA copyright & license panel present",
  indexHtml.includes('id="ownershipPanel"') &&
  indexHtml.includes('data-i18n2="ownLicenseName"'));
check("ownership module embedded with checksum",
  read("web/src/ownership.ts").includes("OWNERSHIP_CHECKSUM = 0xf1f065cd"));
const androidStrings = read(
  "app/src/main/java/com/darkibrahim/safephone/Strings.kt");
check("Android attribution + copyright strings present",
  androidStrings.includes("DARK IBRAHIM") &&
  androidStrings.includes("Copyright (c) 2026 DARK IBRAHIM"));
check("README attribution + license section",
  read("README.md").includes("DARK IBRAHIM") &&
  read("README.md").includes("CUSTOM-PROPRIETARY"));

// 7. Permanent ownership watermark + embedded metadata
const WM = "© DARK IBRAHIM — All Rights Reserved.";
const i18nUi = read("web/src/i18n-ui.ts");
check("watermark in Web/PWA footer + settings About + panel strings",
  i18nUi.includes(WM) && i18nUi.includes("ownWatermark") &&
  i18nUi.includes("footerPowered") &&
  indexHtml.includes('class="footer-watermark"') &&
  indexHtml.includes('class="ownership-watermark"'));
check("watermark/metadata in HTML meta tags",
  indexHtml.includes('<meta name="author" content="DARK IBRAHIM">') &&
  indexHtml.includes('<meta name="copyright"') &&
  indexHtml.includes("CUSTOM-PROPRIETARY"));
check("watermark in generated reports (HTML + Universal JSON/SARIF/PDF)",
  read("web/src/main.ts").includes("WATERMARK") &&
  read("web/src/universal-report.ts").includes("ownershipMetadata()") &&
  read("web/src/universal-report.ts")
    .includes("(C) DARK IBRAHIM - All Rights Reserved."));
check("ownership module exports watermark + metadata",
  read("web/src/ownership.ts").includes(`export const WATERMARK = "${WM}"`) &&
  read("web/src/ownership.ts").includes("ownershipMetadata"));
check("Android watermark + manifest meta-data",
  androidStrings.includes(WM) &&
  read("app/src/main/AndroidManifest.xml").includes('android:name="copyright"') &&
  read("app/src/main/AndroidManifest.xml").includes('android:name="license"'));
const pwaManifest = JSON.parse(read("web/public/manifest.webmanifest"));
check("PWA manifest author/copyright metadata",
  pwaManifest.author === "DARK IBRAHIM" &&
  pwaManifest.description.includes("CUSTOM-PROPRIETARY"));
for (const pkg of ["web/package.json", "server/package.json",
    "sdk/typescript/package.json"]) {
  const d = JSON.parse(read(pkg));
  check(`package metadata author/license: ${pkg}`,
    d.author === "DARK IBRAHIM" && typeof d.license === "string" &&
    d.license.length > 0);
}
check("watermark in official documentation",
  ["README.md", "SECURITY.md", "CONTRIBUTING.md",
   "docs/OWNERSHIP-AND-SIGNING.md"].every((f) => read(f).includes(WM)));
check("modified-copy label is UNVERIFIED / MODIFIED COPY",
  i18nUi.includes("UNVERIFIED / MODIFIED COPY"));

console.log(`\nownership verification: ${pass} PASS, ${fail} FAIL`);
if (fail > 0) console.log("UNVERIFIED / MODIFIED COPY");
process.exit(fail === 0 ? 0 : 1);
