/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Sign or verify COPYRIGHT-MANIFEST.json with an Ed25519 key that
// lives OUTSIDE this repository. This tool refuses key paths inside
// the repository and never generates or stores the owner's key.
//
//   Sign:   node tools/ownership/sign-manifest.mjs sign \
//             COPYRIGHT-MANIFEST.json /path/outside/repo/release-key.pem
//   Verify: node tools/ownership/sign-manifest.mjs verify \
//             COPYRIGHT-MANIFEST.json COPYRIGHT-MANIFEST.json.sig.json \
//             /path/to/published-public-key.pem
//
// Verification is only meaningful against the public key DARK IBRAHIM
// publishes through official channels; a signature file that carries
// its own key proves nothing by itself. See
// docs/OWNERSHIP-AND-SIGNING.md for key generation, backup, rotation
// and Android APK signing verification.

import { createHash, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, sep } from "node:path";
import { REPO_ROOT } from "./ownership-lib.mjs";

const [mode, manifestArg, keyOrSigArg, pubArg] = process.argv.slice(2);
const die = (msg) => { console.error(msg); process.exit(2); };
if (!["sign", "verify"].includes(mode) || !manifestArg || !keyOrSigArg) {
  die("usage: sign-manifest.mjs sign|verify <manifest> <key-or-sig> [public-key]");
}
const manifestBytes = readFileSync(resolve(manifestArg));
const manifestSha256 = createHash("sha256").update(manifestBytes).digest("hex");

function readKeyOutsideRepo(path, what) {
  const full = resolve(path);
  if (full === REPO_ROOT || full.startsWith(REPO_ROOT + sep)) {
    die(`refusing: ${what} must be stored outside the repository`);
  }
  return readFileSync(full, "utf8");
}

if (mode === "sign") {
  const privateKey = readKeyOutsideRepo(keyOrSigArg, "private signing key");
  const signature = sign(null, manifestBytes, privateKey);
  const out = {
    algorithm: "Ed25519",
    project: "SafePhone BD",
    copyrightOwner: "DARK IBRAHIM",
    manifestFile: "COPYRIGHT-MANIFEST.json",
    manifestSha256,
    signatureBase64: signature.toString("base64"),
    note: "Verify against the public key published by DARK IBRAHIM " +
      "through official channels. This file alone does not prove " +
      "official origin.",
  };
  const outPath = resolve(manifestArg) + ".sig.json";
  writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n");
  console.log(`signed manifest sha256=${manifestSha256}`);
  console.log(`wrote ${outPath}`);
} else {
  if (!pubArg) die("verify needs the published public key path");
  const sig = JSON.parse(readFileSync(resolve(keyOrSigArg), "utf8"));
  const publicKey = readFileSync(resolve(pubArg), "utf8");
  const hashOk = sig.manifestSha256 === manifestSha256;
  const sigOk = sig.algorithm === "Ed25519" && verify(
    null, manifestBytes, publicKey,
    Buffer.from(sig.signatureBase64 ?? "", "base64"));
  console.log(`manifest sha256 match: ${hashOk ? "PASS" : "FAIL"}`);
  console.log(`Ed25519 signature: ${sigOk ? "PASS" : "FAIL"}`);
  console.log(hashOk && sigOk
    ? "OFFICIAL VERIFIED RELEASE manifest"
    : "MODIFIED OR UNVERIFIED COPY");
  process.exit(hashOk && sigOk ? 0 : 1);
}
