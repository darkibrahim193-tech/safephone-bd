/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/**
 * Embedded ownership record and tamper-evident attribution check.
 *
 * Honest limits: this check detects a missing or altered embedded
 * attribution record. It cannot stop anyone from copying or modifying
 * the software, and a modified copy can also modify this checker.
 * A copy is an OFFICIAL VERIFIED RELEASE only when its release
 * signature (Android APK signing / signed release manifest) has been
 * verified against the owner's published key and checksums — see
 * docs/OWNERSHIP-AND-SIGNING.md. This module never claims that on its
 * own: `signatureVerified` defaults to false and no caller may pass
 * true without an actual signature verification.
 */

export interface OwnershipRecord {
  project: string;
  owner: string;
  version: string;
  licenseId: string;
  licenseSummary: string;
  officialWebsite: string;
  officialGithub: string;
  officialTelegram: string;
  noticeVersion: number;
}

export const OWNERSHIP: OwnershipRecord = {
  project: "SafePhone BD",
  owner: "DARK IBRAHIM",
  version: "2.0.0",
  licenseId: "CUSTOM-PROPRIETARY",
  licenseSummary:
    "Free personal use. Commercial use, redistribution, republishing " +
    "and derivative distributions require prior written permission " +
    "from DARK IBRAHIM. See LICENSE.",
  officialWebsite: "https://darkibrahim193-tech.github.io/",
  officialGithub: "https://github.com/darkibrahim193-tech",
  officialTelegram: "https://t.me/Hunter_1B4H14",
  noticeVersion: 1,
};

/** Visible ownership watermark shown across the product. */
export const WATERMARK = "© DARK IBRAHIM — All Rights Reserved.";

/** Embedded ownership metadata for reports and app information. */
export function ownershipMetadata(): Record<string, string> {
  return {
    project: OWNERSHIP.project,
    developer: OWNERSHIP.owner,
    copyright: "Copyright (c) 2026 DARK IBRAHIM. All rights reserved.",
    watermark: WATERMARK,
    website: OWNERSHIP.officialWebsite,
    github: OWNERSHIP.officialGithub,
    license: OWNERSHIP.licenseId,
    version: OWNERSHIP.version,
  };
}

/** Canonical string covered by the attribution checksum. */
export function ownershipCanonical(r: OwnershipRecord): string {
  return [
    r.project, r.owner, r.version, r.licenseId,
    r.officialWebsite, r.officialGithub, r.officialTelegram,
  ].join("|");
}

/** FNV-1a 32-bit checksum over the UTF-8 bytes of the input. */
export function ownershipChecksum(text: string): number {
  let hash = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(text)) {
    hash ^= byte;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/** Checksum of the genuine embedded record above. */
export const OWNERSHIP_CHECKSUM = 0xf1f065cd;

export type OwnershipStatus =
  | "OFFICIAL_VERIFIED_RELEASE"
  | "ATTRIBUTION_INTACT_SIGNATURE_UNVERIFIED"
  | "MODIFIED_OR_UNVERIFIED_COPY";

export interface OwnershipVerification {
  attributionIntact: boolean;
  signatureVerified: boolean;
  status: OwnershipStatus;
  checksum: number;
}

/**
 * Verify the embedded attribution record.
 *
 * - Altered or missing attribution fields -> MODIFIED_OR_UNVERIFIED_COPY.
 * - Intact attribution but no verified release signature ->
 *   ATTRIBUTION_INTACT_SIGNATURE_UNVERIFIED (the normal state of a
 *   local build or single-file preview).
 * - OFFICIAL_VERIFIED_RELEASE only when attribution is intact AND the
 *   caller has genuinely verified the release signature.
 *
 * The result is informational only: it never blocks normal use of the
 * application.
 */
export function verifyOwnership(
  record: OwnershipRecord = OWNERSHIP,
  signatureVerified = false,
): OwnershipVerification {
  let checksum = 0;
  let intact = false;
  try {
    checksum = ownershipChecksum(ownershipCanonical(record));
    intact = checksum === OWNERSHIP_CHECKSUM &&
      record.owner === "DARK IBRAHIM" &&
      record.project === "SafePhone BD" &&
      record.licenseId === "CUSTOM-PROPRIETARY";
  } catch {
    intact = false;
  }
  const status: OwnershipStatus = !intact
    ? "MODIFIED_OR_UNVERIFIED_COPY"
    : signatureVerified
      ? "OFFICIAL_VERIFIED_RELEASE"
      : "ATTRIBUTION_INTACT_SIGNATURE_UNVERIFIED";
  return { attributionIntact: intact, signatureVerified, status, checksum };
}
