/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import type { AnalysisResult, Finding, LocalizedText, Severity } from "./types.js";
import { detectFileType, makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import { sha256Hex } from "./intel.js";

/** Phase 18 — Digital Forensics & Evidence Management (web).
 * Read-only static analysis of user-selected files. Originals are
 * never modified, suspicious files are never executed, evidence
 * bytes are never persisted or transmitted. Reports are
 * software-generated records, NOT legally certified evidence. */

const FL = (bn: string, en: string): LocalizedText => ({ bn, en });

export const FORENSICS_DISCLAIMER: LocalizedText = FL(
  "এটি software-তৈরি record — আইনগতভাবে প্রত্যয়িত প্রমাণ নয়, আদালতে গ্রহণযোগ্যতার দাবি করা হয় না।",
  "This is a software-generated record — not legally certified evidence; no claim of court admissibility is made.");

export const FORENSICS_LIMITS = {
  maxFileBytes: 64 * 1024 * 1024,
  maxCases: 50,
  maxEvidencePerCase: 200,
  maxArchiveEntries: 5000,
  maxTextScanBytes: 1024 * 1024,
};

/* ---------------- SHA-256 / SHA-512 over bytes (pure TS) ----------------
 * Offline-safe (crypto.subtle is unavailable in some file contexts).
 * Verified against FIPS 180-4 vectors in the test suite. */

const FX_SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

export function sha256Bytes(data: Uint8Array): string {
  const bitLen = data.length * 8;
  const padded = new Uint8Array(((data.length + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 4, bitLen >>> 0);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 2 ** 32));
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let block = 0; block < padded.length; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + s1 + ch + FX_SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((x) => x.toString(16).padStart(8, "0")).join("");
}

const FX_SHA512_K: bigint[] = [
  "428a2f98d728ae22", "7137449123ef65cd", "b5c0fbcfec4d3b2f", "e9b5dba58189dbbc",
  "3956c25bf348b538", "59f111f1b605d019", "923f82a4af194f9b", "ab1c5ed5da6d8118",
  "d807aa98a3030242", "12835b0145706fbe", "243185be4ee4b28c", "550c7dc3d5ffb4e2",
  "72be5d74f27b896f", "80deb1fe3b1696b1", "9bdc06a725c71235", "c19bf174cf692694",
  "e49b69c19ef14ad2", "efbe4786384f25e3", "0fc19dc68b8cd5b5", "240ca1cc77ac9c65",
  "2de92c6f592b0275", "4a7484aa6ea6e483", "5cb0a9dcbd41fbd4", "76f988da831153b5",
  "983e5152ee66dfab", "a831c66d2db43210", "b00327c898fb213f", "bf597fc7beef0ee4",
  "c6e00bf33da88fc2", "d5a79147930aa725", "06ca6351e003826f", "142929670a0e6e70",
  "27b70a8546d22ffc", "2e1b21385c26c926", "4d2c6dfc5ac42aed", "53380d139d95b3df",
  "650a73548baf63de", "766a0abb3c77b2a8", "81c2c92e47edaee6", "92722c851482353b",
  "a2bfe8a14cf10364", "a81a664bbc423001", "c24b8b70d0f89791", "c76c51a30654be30",
  "d192e819d6ef5218", "d69906245565a910", "f40e35855771202a", "106aa07032bbd1b8",
  "19a4c116b8d2d0c8", "1e376c085141ab53", "2748774cdf8eeb99", "34b0bcb5e19b48a8",
  "391c0cb3c5c95a63", "4ed8aa4ae3418acb", "5b9cca4f7763e373", "682e6ff3d6b2b8a3",
  "748f82ee5defb2fc", "78a5636f43172f60", "84c87814a1f0ab72", "8cc702081a6439ec",
  "90befffa23631e28", "a4506cebde82bde9", "bef9a3f7b2c67915", "c67178f2e372532b",
  "ca273eceea26619c", "d186b8c721c0c207", "eada7dd6cde0eb1e", "f57d4f7fee6ed178",
  "06f067aa72176fba", "0a637dc5a2c898a6", "113f9804bef90dae", "1b710b35131c471b",
  "28db77f523047d84", "32caab7b40c72493", "3c9ebe0a15c9bebc", "431d67c49c100d4c",
  "4cc5d4becb3e42b6", "597f299cfc657e2a", "5fcb6fab3ad6faec", "6c44198c4a475817",
].map((h) => BigInt(`0x${h}`));

const FX_MASK64 = (1n << 64n) - 1n;

export function sha512Bytes(data: Uint8Array): string {
  const padded = new Uint8Array(((data.length + 17 + 127) >> 7) << 7);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(padded.length - 8, BigInt(data.length) * 8n);
  let h = [
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn,
    0xa54ff53a5f1d36f1n, 0x510e527fade682d1n, 0x9b05688c2b3e6c1fn,
    0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
  ];
  const w: bigint[] = new Array(80).fill(0n);
  const rotr = (x: bigint, n: bigint) => ((x >> n) | (x << (64n - n))) & FX_MASK64;
  for (let block = 0; block < padded.length; block += 128) {
    for (let i = 0; i < 16; i++) w[i] = view.getBigUint64(block + i * 8);
    for (let i = 16; i < 80; i++) {
      const s0 = rotr(w[i - 15], 1n) ^ rotr(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr(w[i - 2], 19n) ^ rotr(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & FX_MASK64;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 80; i++) {
      const s1 = rotr(e, 14n) ^ rotr(e, 18n) ^ rotr(e, 41n);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + s1 + ch + FX_SHA512_K[i] + w[i]) & FX_MASK64;
      const s0 = rotr(a, 28n) ^ rotr(a, 34n) ^ rotr(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) & FX_MASK64;
      hh = g; g = f; f = e; e = (d + t1) & FX_MASK64;
      d = c; c = b; b = a; a = (t1 + t2) & FX_MASK64;
    }
    h = h.map((v, i) => (v + [a, b, c, d, e, f, g, hh][i]) & FX_MASK64);
  }
  return h.map((x) => x.toString(16).padStart(16, "0")).join("");
}

/* ---------------- entropy / timestamps ---------------- */

export function shannonEntropy(data: Uint8Array): number {
  if (!data.length) return 0;
  const counts = new Uint32Array(256);
  for (const b of data) counts[b]++;
  let entropy = 0;
  for (const n of counts) {
    if (!n) continue;
    const p = n / data.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

/** Normalize an epoch-ms or ISO timestamp to ISO UTC; null if invalid. */
export function normalizeUtc(input: number | string | null | undefined): string | null {
  if (input === null || input === undefined || input === "") return null;
  const ms = typeof input === "number" ? input : Date.parse(input);
  if (!Number.isFinite(ms) || ms <= 0) return null;
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function fxIsFutureUtc(iso: string, nowMs: number): boolean {
  const ms = Date.parse(iso);
  return Number.isFinite(ms) && ms > nowMs + 24 * 3600 * 1000;
}

/* ---------------- archive structure (listing only, no extraction) ---------------- */

export interface ArchiveEntryInfo {
  name: string; method: number; compressedSize: number;
  uncompressedSize: number; ratio: number; encrypted: boolean;
  modifiedUtc: string | null; traversal: boolean; nestedArchive: boolean;
}

export interface ArchiveInfo {
  entries: ArchiveEntryInfo[]; totalUncompressed: number;
  totalCompressed: number; comment: string; appendedBytes: number;
  truncated: boolean;
}

const FX_ARCHIVE_EXT = /\.(zip|jar|war|ear|tar|gz|tgz|bz2|xz|7z|rar|apk)$/i;

export function fxIsTraversalName(name: string): boolean {
  const clean = name.replace(/\\/g, "/");
  return clean.startsWith("/") || /^[a-zA-Z]:/.test(clean) ||
    clean.split("/").some((p) => p === "..") || clean.includes("\0");
}

function fxDosTime(date: number, time: number): string | null {
  if (!date) return null;
  const day = date & 0x1f, month = ((date >> 5) & 0x0f) - 1;
  const year = 1980 + ((date >> 9) & 0x7f);
  const sec = (time & 0x1f) * 2, min = (time >> 5) & 0x3f, hour = (time >> 11) & 0x1f;
  if (month < 0 || month > 11 || day < 1 || day > 31) return null;
  const ms = Date.UTC(year, month, day, hour, min, sec);
  return normalizeUtc(ms);
}

/** Parse ZIP central directory metadata only. Never extracts. */
export function parseArchiveStructure(data: Uint8Array): ArchiveInfo | null {
  if (data.length < 22) return null;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let eocd = -1;
  const start = Math.max(0, data.length - 65557);
  for (let i = data.length - 22; i >= start; i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  const count = view.getUint16(eocd + 10, true);
  const cdSize = view.getUint32(eocd + 12, true);
  const cdOffset = view.getUint32(eocd + 16, true);
  const commentLen = view.getUint16(eocd + 20, true);
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const comment = decoder.decode(
    data.subarray(eocd + 22, Math.min(data.length, eocd + 22 + commentLen))).slice(0, 256);
  const entries: ArchiveEntryInfo[] = [];
  let offset = cdOffset;
  let totalUncompressed = 0, totalCompressed = 0, truncated = false;
  const limit = Math.min(count, FORENSICS_LIMITS.maxArchiveEntries);
  for (let n = 0; n < limit; n++) {
    if (offset + 46 > data.length || view.getUint32(offset, true) !== 0x02014b50) {
      truncated = true; break;
    }
    const flags = view.getUint16(offset + 8, true);
    const method = view.getUint16(offset + 10, true);
    const modTime = view.getUint16(offset + 12, true);
    const modDate = view.getUint16(offset + 14, true);
    const comp = view.getUint32(offset + 20, true);
    const raw = view.getUint32(offset + 24, true);
    const nameLen = view.getUint16(offset + 28, true);
    const extraLen = view.getUint16(offset + 30, true);
    const entryCommentLen = view.getUint16(offset + 32, true);
    const name = decoder.decode(
      data.subarray(offset + 46, Math.min(data.length, offset + 46 + nameLen))).slice(0, 300);
    offset += 46 + nameLen + extraLen + entryCommentLen;
    totalUncompressed += raw;
    totalCompressed += comp;
    entries.push({
      name, method, compressedSize: comp, uncompressedSize: raw,
      ratio: comp > 0 ? Math.round((raw / comp) * 10) / 10 : 0,
      encrypted: (flags & 1) !== 0,
      modifiedUtc: fxDosTime(modDate, modTime),
      traversal: fxIsTraversalName(name),
      nestedArchive: FX_ARCHIVE_EXT.test(name),
    });
  }
  if (count > limit) truncated = true;
  const expectedEnd = eocd + 22 + commentLen;
  return {
    entries, totalUncompressed, totalCompressed, comment, truncated,
    appendedBytes: Math.max(0, data.length - expectedEnd),
    ...(cdOffset + cdSize > eocd ? { truncated: true } : {}),
  };
}

/* ---------------- EXIF (bounded JPEG/TIFF parser) ---------------- */

export interface ExifInfo {
  make?: string; model?: string; dateTime?: string;
  dateTimeOriginal?: string; software?: string; gpsPresent: boolean;
}

/** GPS coordinates are deliberately never returned — presence only. */
export function parseExif(data: Uint8Array): ExifInfo | null {
  if (data.length < 4 || data[0] !== 0xff || data[1] !== 0xd8) return null;
  let pos = 2;
  while (pos + 4 <= data.length) {
    if (data[pos] !== 0xff) return null;
    const marker = data[pos + 1];
    if (marker === 0xda || marker === 0xd9) break;
    const segLen = (data[pos + 2] << 8) | data[pos + 3];
    if (segLen < 2 || pos + 2 + segLen > data.length) return null;
    if (marker === 0xe1 && segLen > 8 &&
        data[pos + 4] === 0x45 && data[pos + 5] === 0x78 &&
        data[pos + 6] === 0x69 && data[pos + 7] === 0x66) {
      return fxParseTiff(data.subarray(pos + 10, pos + 2 + segLen));
    }
    pos += 2 + segLen;
  }
  return null;
}

function fxParseTiff(tiff: Uint8Array): ExifInfo | null {
  if (tiff.length < 8) return null;
  const little = tiff[0] === 0x49 && tiff[1] === 0x49;
  const big = tiff[0] === 0x4d && tiff[1] === 0x4d;
  if (!little && !big) return null;
  const view = new DataView(tiff.buffer, tiff.byteOffset, tiff.byteLength);
  const u16 = (o: number) => (o + 2 <= tiff.length ? view.getUint16(o, little) : 0);
  const u32 = (o: number) => (o + 4 <= tiff.length ? view.getUint32(o, little) : 0);
  if (u16(2) !== 42) return null;
  const info: ExifInfo = { gpsPresent: false };
  const typeSizes: Record<number, number> = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };
  const readAscii = (entryOff: number, count: number): string => {
    const total = count;
    const valueOff = total <= 4 ? entryOff + 8 : u32(entryOff + 8);
    if (valueOff + Math.min(total, 128) > tiff.length) return "";
    const bytes = tiff.subarray(valueOff, valueOff + Math.min(total, 128));
    return new TextDecoder("ascii", { fatal: false }).decode(bytes)
      .replace(/\0.*$/s, "").trim().slice(0, 100);
  };
  const walk = (ifdOff: number, depth: number): void => {
    if (depth > 3 || ifdOff <= 0 || ifdOff + 2 > tiff.length) return;
    const count = Math.min(u16(ifdOff), 256);
    for (let i = 0; i < count; i++) {
      const entry = ifdOff + 2 + i * 12;
      if (entry + 12 > tiff.length) return;
      const tag = u16(entry), type = u16(entry + 2), num = u32(entry + 4);
      if (!typeSizes[type] || num > 100000) continue;
      if (tag === 0x010f && type === 2) info.make = readAscii(entry, num);
      else if (tag === 0x0110 && type === 2) info.model = readAscii(entry, num);
      else if (tag === 0x0131 && type === 2) info.software = readAscii(entry, num);
      else if (tag === 0x0132 && type === 2) info.dateTime = readAscii(entry, num);
      else if (tag === 0x9003 && type === 2) info.dateTimeOriginal = readAscii(entry, num);
      else if (tag === 0x8769) walk(u32(entry + 8), depth + 1);
      else if (tag === 0x8825) {
        const gpsOff = u32(entry + 8);
        if (gpsOff > 0 && gpsOff + 2 <= tiff.length && u16(gpsOff) > 0) {
          info.gpsPresent = true;
        }
      }
    }
  };
  walk(u32(4), 0);
  return info;
}

/** EXIF "YYYY:MM:DD HH:MM:SS" (no timezone) → naive ISO, flagged unreliable. */
export function fxExifDateToIso(raw: string | undefined): string | null {
  if (!raw) return null;
  const m = raw.match(/^(\d{4}):(\d{2}):(\d{2})[ ](\d{2}):(\d{2}):(\d{2})$/);
  if (!m) return null;
  return normalizeUtc(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
}

/* ---------------- ELF / PE headers (header-only) ---------------- */

export interface ElfInfo {
  class: string; endian: string; type: string; machine: string;
  entryPoint: string; programHeaders: number; sectionHeaders: number;
}

const FX_ELF_MACHINES: Record<number, string> = {
  3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM",
  62: "x86-64", 183: "AArch64", 243: "RISC-V",
};

export function parseElfHeader(data: Uint8Array): ElfInfo | null {
  if (data.length < 52 || data[0] !== 0x7f || data[1] !== 0x45 ||
      data[2] !== 0x4c || data[3] !== 0x46) return null;
  const is64 = data[4] === 2;
  const little = data[5] !== 2;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const typeNum = view.getUint16(16, little);
  const machineNum = view.getUint16(18, little);
  const types: Record<number, string> = {
    1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core dump",
  };
  let entry = "0x0", phnum = 0, shnum = 0;
  if (is64 && data.length >= 64) {
    entry = `0x${view.getBigUint64(24, little).toString(16)}`;
    phnum = view.getUint16(56, little);
    shnum = view.getUint16(60, little);
  } else if (!is64) {
    entry = `0x${view.getUint32(24, little).toString(16)}`;
    phnum = view.getUint16(44, little);
    shnum = view.getUint16(48, little);
  }
  return {
    class: is64 ? "ELF64" : "ELF32",
    endian: little ? "little-endian" : "big-endian",
    type: types[typeNum] ?? `type ${typeNum}`,
    machine: FX_ELF_MACHINES[machineNum] ?? `machine ${machineNum}`,
    entryPoint: entry, programHeaders: phnum, sectionHeaders: shnum,
  };
}

export interface PeInfo {
  machine: string; sections: string[]; timestampUtc: string | null;
  characteristics: string[]; isDll: boolean; subsystem?: number;
}

const FX_PE_MACHINES: Record<number, string> = {
  0x14c: "x86", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "ARM64",
};

export function parsePeHeader(data: Uint8Array): PeInfo | null {
  if (data.length < 64 || data[0] !== 0x4d || data[1] !== 0x5a) return null;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const peOff = view.getUint32(0x3c, true);
  if (peOff + 24 > data.length || peOff > 1024 * 1024) return null;
  if (view.getUint32(peOff, true) !== 0x00004550) return null; // "PE\0\0"
  const machineNum = view.getUint16(peOff + 4, true);
  const sectionCount = Math.min(view.getUint16(peOff + 6, true), 96);
  const timestamp = view.getUint32(peOff + 8, true);
  const optSize = view.getUint16(peOff + 20, true);
  const characteristics = view.getUint16(peOff + 22, true);
  const sections: string[] = [];
  const sectionBase = peOff + 24 + optSize;
  for (let i = 0; i < sectionCount; i++) {
    const off = sectionBase + i * 40;
    if (off + 40 > data.length) break;
    const name = new TextDecoder("ascii", { fatal: false })
      .decode(data.subarray(off, off + 8)).replace(/\0.*$/s, "").trim();
    if (name) sections.push(name.slice(0, 16));
  }
  const chars: string[] = [];
  if (characteristics & 0x0002) chars.push("executable");
  if (characteristics & 0x2000) chars.push("DLL");
  if (characteristics & 0x0020) chars.push("large-address-aware");
  let subsystem: number | undefined;
  const optOff = peOff + 24;
  if (optSize >= 70 && optOff + 70 <= data.length) {
    const magic = view.getUint16(optOff, true);
    if (magic === 0x20b || magic === 0x10b) {
      subsystem = view.getUint16(optOff + 68, true);
    }
  }
  return {
    machine: FX_PE_MACHINES[machineNum] ?? `machine 0x${machineNum.toString(16)}`,
    sections,
    timestampUtc: timestamp > 0 ? normalizeUtc(timestamp * 1000) : null,
    characteristics: chars,
    isDll: (characteristics & 0x2000) !== 0,
    ...(subsystem !== undefined ? { subsystem } : {}),
  };
}

/* ---------------- PDF metadata (bounded, basic) ---------------- */

export interface PdfInfo {
  version: string; title?: string; author?: string; creator?: string;
  producer?: string; creationDate?: string; modDate?: string;
  activeContent: string[];
}

export function parsePdfInfo(data: Uint8Array): PdfInfo | null {
  const head = new TextDecoder("latin1").decode(data.subarray(0, 16));
  const versionMatch = head.match(/^%PDF-(\d+\.\d+)/);
  if (!versionMatch) return null;
  const scan = new TextDecoder("latin1").decode(
    data.subarray(0, Math.min(data.length, FORENSICS_LIMITS.maxTextScanBytes)));
  const field = (name: string): string | undefined => {
    const m = scan.match(new RegExp(`/${name}\\s*\\(([^)]{1,200})\\)`));
    return m ? redact(m[1].replace(/\\([()\\])/g, "$1")).slice(0, 120) : undefined;
  };
  const activeContent: string[] = [];
  for (const marker of ["/JavaScript", "/JS", "/OpenAction", "/AA",
    "/EmbeddedFile", "/Launch", "/RichMedia"]) {
    if (scan.includes(marker)) activeContent.push(marker);
  }
  const pdfDate = (raw: string | undefined): string | undefined => {
    if (!raw) return undefined;
    const m = raw.match(/D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?/);
    if (!m) return raw;
    return normalizeUtc(Date.UTC(+m[1], +(m[2] ?? 1) - 1, +(m[3] ?? 1),
      +(m[4] ?? 0), +(m[5] ?? 0), +(m[6] ?? 0))) ?? raw;
  };
  return {
    version: versionMatch[1],
    title: field("Title"), author: field("Author"),
    creator: field("Creator"), producer: field("Producer"),
    creationDate: pdfDate(field("CreationDate")),
    modDate: pdfDate(field("ModDate")),
    activeContent,
  };
}

/* ---------------- Android binary XML (AXML) — bounded real parser ----------------
 * Parses the string pool + start-element chunks of AndroidManifest.xml
 * inside an APK. Only explicit attribute values are reported; nothing
 * is guessed from raw strings. */

export interface AxmlManifest {
  packageName?: string; versionCode?: number; versionName?: string;
  minSdk?: number; targetSdk?: number;
  permissions: string[];
  debuggable?: boolean; allowBackup?: boolean;
  exportedComponents: string[];
  componentCount: number;
}

const FX_ANDROID_NS = "http://schemas.android.com/apk/res/android";

export function parseAxmlManifest(data: Uint8Array): AxmlManifest | null {
  if (data.length < 8) return null;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const u16 = (o: number) => (o + 2 <= data.length ? view.getUint16(o, true) : 0);
  const u32 = (o: number) => (o + 4 <= data.length ? view.getUint32(o, true) : 0);
  if (u16(0) !== 0x0003) return null; // RES_XML_TYPE
  const fileSize = Math.min(u32(4) || data.length, data.length);
  let strings: string[] = [];
  const result: AxmlManifest = {
    permissions: [], exportedComponents: [], componentCount: 0,
  };
  let pos = u16(2) || 8;
  let guard = 0;
  while (pos + 8 <= fileSize && guard++ < 20000) {
    const chunkType = u16(pos);
    const headerSize = u16(pos + 2);
    const chunkSize = u32(pos + 4);
    if (chunkSize < 8 || pos + chunkSize > fileSize + 8) break;
    if (chunkType === 0x0001) { // string pool
      strings = fxParseStringPool(data, pos, chunkSize);
    } else if (chunkType === 0x0102) { // start element
      fxReadAxmlElement(data, pos, strings, result);
    }
    pos += chunkSize;
    if (headerSize === 0 && chunkSize === 0) break;
  }
  return strings.length || result.packageName ? result : null;
}

function fxParseStringPool(
  data: Uint8Array, off: number, chunkSize: number,
): string[] {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const u16 = (o: number) => (o + 2 <= data.length ? view.getUint16(o, true) : 0);
  const u32 = (o: number) => (o + 4 <= data.length ? view.getUint32(o, true) : 0);
  const count = Math.min(u32(off + 8), 20000);
  const flags = u32(off + 16);
  const utf8 = (flags & 0x100) !== 0;
  const stringsStart = off + u32(off + 20);
  const out: string[] = [];
  for (let i = 0; i < count; i++) {
    const rel = u32(off + 28 + i * 4);
    let p = stringsStart + rel;
    if (p >= off + chunkSize || p >= data.length) { out.push(""); continue; }
    if (utf8) {
      // u8len (chars), u8len (bytes), then bytes; lengths may be 2-byte.
      const readLen = (): number => {
        let len = data[p++];
        if (len & 0x80) len = ((len & 0x7f) << 8) | data[p++];
        return len;
      };
      readLen();
      const byteLen = Math.min(readLen(), 1024);
      out.push(new TextDecoder("utf-8", { fatal: false })
        .decode(data.subarray(p, Math.min(data.length, p + byteLen))));
    } else {
      let len = u16(p); p += 2;
      if (len & 0x8000) { len = ((len & 0x7fff) << 16) | u16(p); p += 2; }
      len = Math.min(len, 1024);
      let s = "";
      for (let j = 0; j < len && p + j * 2 + 2 <= data.length; j++) {
        s += String.fromCharCode(u16(p + j * 2));
      }
      out.push(s);
    }
  }
  return out;
}

function fxReadAxmlElement(
  data: Uint8Array, off: number, strings: string[], result: AxmlManifest,
): void {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const u16 = (o: number) => (o + 2 <= data.length ? view.getUint16(o, true) : 0);
  const u32 = (o: number) => (o + 4 <= data.length ? view.getUint32(o, true) : 0);
  const str = (idx: number) =>
    idx === 0xffffffff || idx >= strings.length ? "" : strings[idx];
  // ResXMLTree_attrExt starts at off+16: ns, name, attributeStart,
  // attributeSize, attributeCount, idIndex, classIndex, styleIndex.
  const elementName = str(u32(off + 20));
  const attrStart = off + 16 + u16(off + 24);
  const attrSize = u16(off + 26) || 20;
  const attrCount = Math.min(u16(off + 28), 256);
  const attrs = new Map<string, { raw: string; type: number; data: number }>();
  for (let i = 0; i < attrCount; i++) {
    const a = attrStart + i * attrSize;
    if (a + 20 > data.length) break;
    const ns = str(u32(a));
    const name = str(u32(a + 4));
    const rawValue = str(u32(a + 8));
    const valueType = data[a + 15];
    const valueData = u32(a + 16);
    const key = ns === FX_ANDROID_NS || ns === "" ? name : `${ns}:${name}`;
    attrs.set(key, { raw: rawValue, type: valueType, data: valueData });
  }
  const strAttr = (name: string): string | undefined => {
    const attr = attrs.get(name);
    if (!attr) return undefined;
    if (attr.raw) return attr.raw;
    if (attr.type === 0x03) return str(attr.data); // TYPE_STRING
    return undefined;
  };
  const intAttr = (name: string): number | undefined => {
    const attr = attrs.get(name);
    if (!attr) return undefined;
    if (attr.type === 0x10 || attr.type === 0x11) return attr.data | 0;
    const parsed = Number.parseInt(attr.raw, 10);
    return Number.isFinite(parsed) ? parsed : undefined;
  };
  const boolAttr = (name: string): boolean | undefined => {
    const attr = attrs.get(name);
    if (!attr) return undefined;
    if (attr.type === 0x12) return attr.data !== 0; // TYPE_INT_BOOLEAN
    if (attr.raw === "true") return true;
    if (attr.raw === "false") return false;
    return undefined;
  };
  if (elementName === "manifest") {
    result.packageName = strAttr("package");
    result.versionCode = intAttr("versionCode");
    result.versionName = strAttr("versionName");
  } else if (elementName === "uses-sdk") {
    result.minSdk = intAttr("minSdkVersion");
    result.targetSdk = intAttr("targetSdkVersion");
  } else if (elementName === "uses-permission" ||
      elementName === "uses-permission-sdk-23") {
    const name = strAttr("name");
    if (name && result.permissions.length < 500) result.permissions.push(name);
  } else if (elementName === "application") {
    result.debuggable = boolAttr("debuggable");
    result.allowBackup = boolAttr("allowBackup");
  } else if (["activity", "activity-alias", "service", "receiver",
    "provider"].includes(elementName)) {
    result.componentCount++;
    if (boolAttr("exported") === true) {
      const name = strAttr("name") ?? "(unnamed)";
      if (result.exportedComponents.length < 200) {
        result.exportedComponents.push(`${elementName}: ${name}`);
      }
    }
  }
}

/* ---------------- APK forensics (static, ZIP-level + AXML) ---------------- */

export interface ApkInfo {
  entryCount: number; dexCount: number; nativeAbis: string[];
  hasManifest: boolean; hasResources: boolean;
  v1SignatureFiles: string[]; signingBlockV2OrV3: boolean;
  manifest: AxmlManifest | null; manifestParseFailed: boolean;
}

async function fxInflateEntry(
  data: Uint8Array, entryName: string, maxBytes: number,
): Promise<Uint8Array | null> {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let eocd = -1;
  const start = Math.max(0, data.length - 65557);
  for (let i = data.length - 22; i >= start; i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  const count = Math.min(view.getUint16(eocd + 10, true), 20000);
  let offset = view.getUint32(eocd + 16, true);
  const decoder = new TextDecoder("utf-8", { fatal: false });
  for (let n = 0; n < count; n++) {
    if (offset + 46 > data.length || view.getUint32(offset, true) !== 0x02014b50) {
      return null;
    }
    const method = view.getUint16(offset + 10, true);
    const compSize = view.getUint32(offset + 20, true);
    const rawSize = view.getUint32(offset + 24, true);
    const nameLen = view.getUint16(offset + 28, true);
    const extraLen = view.getUint16(offset + 30, true);
    const commentLen = view.getUint16(offset + 32, true);
    const localOffset = view.getUint32(offset + 42, true);
    const name = decoder.decode(data.subarray(offset + 46, offset + 46 + nameLen));
    offset += 46 + nameLen + extraLen + commentLen;
    if (name !== entryName) continue;
    if (rawSize > maxBytes) return null;
    if (localOffset + 30 > data.length ||
        view.getUint32(localOffset, true) !== 0x04034b50) return null;
    const lNameLen = view.getUint16(localOffset + 26, true);
    const lExtraLen = view.getUint16(localOffset + 28, true);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const comp = data.subarray(dataStart, dataStart + compSize);
    if (method === 0) return comp.slice();
    if (method !== 8) return null;
    const DS = (globalThis as { DecompressionStream?: unknown })
      .DecompressionStream as
      (new (format: string) => TransformStream<Uint8Array, Uint8Array>) | undefined;
    if (!DS) return null;
    try {
      const stream = new Blob([comp as BlobPart]).stream()
        .pipeThrough(new DS("deflate-raw"));
      const raw = new Uint8Array(await new Response(stream).arrayBuffer());
      return raw.length <= maxBytes ? raw : null;
    } catch { return null; }
  }
  return null;
}

export async function analyzeApk(data: Uint8Array): Promise<ApkInfo | null> {
  const archive = parseArchiveStructure(data);
  if (!archive) return null;
  const names = archive.entries.map((e) => e.name);
  const abis = new Set<string>();
  for (const name of names) {
    const m = name.match(/^lib\/([^/]+)\//);
    if (m) abis.add(m[1]);
  }
  // APK Signing Block sits immediately before the central directory;
  // its footer ends with the 16-byte magic "APK Sig Block 42".
  const magic = new TextEncoder().encode("APK Sig Block 42");
  let signingBlock = false;
  outer: for (let i = data.length - magic.length; i >= Math.max(0, data.length - 1024 * 1024); i--) {
    for (let j = 0; j < magic.length; j++) {
      if (data[i + j] !== magic[j]) continue outer;
    }
    signingBlock = true;
    break;
  }
  const hasManifest = names.includes("AndroidManifest.xml");
  let manifest: AxmlManifest | null = null;
  let manifestParseFailed = false;
  if (hasManifest) {
    const axml = await fxInflateEntry(data, "AndroidManifest.xml", 4 * 1024 * 1024);
    if (axml) {
      manifest = parseAxmlManifest(axml);
      manifestParseFailed = manifest === null;
    } else {
      manifestParseFailed = true;
    }
  }
  return {
    entryCount: archive.entries.length,
    dexCount: names.filter((n) => /^classes\d*\.dex$/.test(n)).length,
    nativeAbis: [...abis].sort(),
    hasManifest,
    hasResources: names.includes("resources.arsc"),
    v1SignatureFiles: names.filter((n) =>
      /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(n)).slice(0, 20),
    signingBlockV2OrV3: signingBlock,
    manifest, manifestParseFailed,
  };
}

/* ---------------- file / artifact analysis → FOR findings ---------------- */

export interface ForensicFileAnalysis {
  detectedType: string; entropy: number;
  details: Record<string, string>;
  specs: FindingSpec[];
  apk: ApkInfo | null;
  exif: ExifInfo | null;
  archive: ArchiveInfo | null;
}

function fxSpec(
  id: string, severity: Severity, confidence: number,
  evidence: string, explanation: LocalizedText, remediation: LocalizedText,
  verification: "CONFIRMED" | "POTENTIAL" = "CONFIRMED",
): FindingSpec {
  return {
    id, category: "forensics", severity, confidence,
    evidence: redact(evidence), explanation, remediation, verification,
  };
}

export async function analyzeForensicFile(
  name: string, data: Uint8Array,
  opts: { fileModifiedUtc?: string | null; nowMs?: number } = {},
): Promise<ForensicFileAnalysis> {
  const nowMs = opts.nowMs ?? Date.now();
  const head = data.subarray(0, 4096);
  const info = detectFileType(head);
  const ext = name.includes(".") ? (name.split(".").pop() ?? "").toLowerCase() : "";
  const entropy = shannonEntropy(data);
  const specs: FindingSpec[] = [];
  const details: Record<string, string> = {
    detectedType: info.type,
    sizeBytes: String(data.length),
    entropyBitsPerByte: String(entropy),
    extension: ext || "none",
  };
  if (opts.fileModifiedUtc) details.fileModifiedUtc = opts.fileModifiedUtc;

  if (ext && info.exts.length > 0 && !info.exts.includes(ext)) {
    specs.push(fxSpec("FOR-001", info.executable ? "HIGH" : "MEDIUM", 95,
      `${name}: signature says "${info.type}", extension is ".${ext}"`,
      FL(`নামের ধরন আর আসল ধরন মেলে না — আসলে ${info.type}। এটি সন্দেহজনক নির্দেশক, malware-এর প্রমাণ নয়।`,
        `Name/type mismatch — actually ${info.type}. A suspicious indicator, not proof of malware.`),
      FL("উৎস নিশ্চিত না করে খুলবেন/চালাবেন না।",
        "Do not open/run until the source is trusted.")));
  }
  const parts = name.toLowerCase().split(".");
  if (parts.length >= 3 && info.executable &&
      ["jpg", "jpeg", "png", "gif", "pdf", "txt", "doc", "mp4"]
        .includes(parts[parts.length - 2])) {
    specs.push(fxSpec("FOR-002", "HIGH", 90,
      `${name}: double extension hides an executable type`,
      FL("Double extension দিয়ে executable লুকানো হয়েছে।",
        "A double extension disguises an executable."),
      FL("ফাইলটি চালাবেন না।", "Do not run this file.")));
  }
  if (info.type === "Unknown binary") {
    specs.push(fxSpec("FOR-020", "INFO", 80,
      `${name}: type not recognized by signature`,
      FL("ফাইলের ধরন signature দিয়ে চেনা যায়নি — unsupported/unknown হিসেবে চিহ্নিত।",
        "File type not recognized by signature — marked unsupported/unknown."),
      FL("উৎস যাচাই করুন।", "Verify the source."), "POTENTIAL"));
  }
  if (data.length >= 4096 && entropy >= 7.5 && !info.type.includes("archive") &&
      !info.type.includes("image") && !info.type.includes("video") &&
      !info.type.includes("APK")) {
    specs.push(fxSpec("FOR-003", "LOW", 70,
      `${name}: entropy ${entropy} bits/byte`,
      FL("খুব বেশি entropy — packed/encrypted content হতে পারে। শুধু এটাই ক্ষতিকর প্রমাণ নয়।",
        "Very high entropy — possibly packed/encrypted content. Not proof of harm by itself."),
      FL("উৎস ও প্রত্যাশিত ধরন মিলিয়ে দেখুন।",
        "Check the source and expected type."), "POTENTIAL"));
  }

  // Appended data after logical end (JPEG EOI / PNG IEND / ZIP EOCD).
  let appended = 0;
  if (info.type === "JPEG image") {
    for (let i = data.length - 2; i >= 2; i--) {
      if (data[i] === 0xff && data[i + 1] === 0xd9) {
        appended = data.length - (i + 2); break;
      }
    }
  } else if (info.type === "PNG image" && data.length >= 12) {
    const iend = [0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
    outerPng: for (let i = data.length - 8; i >= 8; i--) {
      for (let j = 0; j < 8; j++) if (data[i + j] !== iend[j]) continue outerPng;
      appended = data.length - (i + 8);
      break;
    }
  }

  const archive = info.type.startsWith("ZIP") ? parseArchiveStructure(data) : null;
  if (archive) {
    details.archiveEntries = String(archive.entries.length);
    details.archiveUncompressedBytes = String(archive.totalUncompressed);
    if (archive.comment) details.archiveComment = redact(archive.comment);
    appended = Math.max(appended, archive.appendedBytes);
    const traversal = archive.entries.filter((e) => e.traversal);
    if (traversal.length) {
      specs.push(fxSpec("FOR-005", "HIGH", 95,
        `traversal entries: ${traversal.slice(0, 3).map((e) => e.name).join(", ")}`,
        FL("Archive-এ path-traversal নাম আছে — extract করলে নির্দিষ্ট folder-এর বাইরে ফাইল যেতে পারে।",
          "Archive contains path-traversal names — extraction could write outside the target folder."),
        FL("Extract করবেন না; নিরাপদ tool দিয়ে যাচাই করুন।",
          "Do not extract; inspect with a safe tool.")));
    }
    const bomb = archive.entries.filter((e) => e.ratio > 100 && e.uncompressedSize > 1024 * 1024);
    if (bomb.length) {
      specs.push(fxSpec("FOR-006", "MEDIUM", 85,
        `high-ratio entries: ${bomb.slice(0, 3).map((e) => `${e.name} (${e.ratio}x)`).join(", ")}`,
        FL("অস্বাভাবিক compression ratio — zip-bomb নির্দেশক হতে পারে।",
          "Abnormal compression ratio — possible zip-bomb indicator."),
        FL("Extract করার আগে আকার যাচাই করুন।",
          "Verify sizes before extracting."), "POTENTIAL"));
    }
    const nested = archive.entries.filter((e) => e.nestedArchive);
    if (nested.length) {
      specs.push(fxSpec("FOR-007", "LOW", 90,
        `nested archives: ${nested.slice(0, 3).map((e) => e.name).join(", ")}`,
        FL("Archive-এর ভিতরে আরেকটি archive আছে।",
          "The archive contains nested archives."),
        FL("প্রতিটি স্তর আলাদা যাচাই করুন।", "Inspect each layer separately."),
        "POTENTIAL"));
    }
    const encrypted = archive.entries.filter((e) => e.encrypted);
    if (encrypted.length) {
      specs.push(fxSpec("FOR-008", "INFO", 95,
        `${encrypted.length} encrypted entr${encrypted.length === 1 ? "y" : "ies"}`,
        FL("কিছু entry encrypted — ভিতরের content যাচাই করা যায়নি।",
          "Some entries are encrypted — their content could not be inspected."),
        FL("Password-এর উৎস যাচাই করুন।", "Verify where the password came from.")));
    }
    const futureEntries = archive.entries.filter(
      (e) => e.modifiedUtc && fxIsFutureUtc(e.modifiedUtc, nowMs));
    if (futureEntries.length) {
      specs.push(fxSpec("FOR-010", "LOW", 85,
        `future-dated entries: ${futureEntries.slice(0, 3).map((e) => e.name).join(", ")}`,
        FL("কিছু entry-র তারিখ ভবিষ্যতের — timestamp অবিশ্বস্ত হতে পারে।",
          "Some entries are future-dated — timestamps may be unreliable."),
        FL("তারিখের উপর ভরসা না করে অন্য প্রমাণ দেখুন।",
          "Do not rely on these dates alone."), "POTENTIAL"));
    }
  }
  if (appended > 0) {
    details.appendedBytes = String(appended);
    specs.push(fxSpec("FOR-004", "MEDIUM", 90,
      `${appended} bytes appended after logical end of ${info.type}`,
      FL("ফাইলের শেষের পরে অতিরিক্ত data জোড়া আছে — লুকানো content-এর নির্দেশক হতে পারে, প্রমাণ নয়।",
        "Extra data is appended after the file's logical end — a possible hidden-content indicator, not proof."),
      FL("উৎস যাচাই না করে ব্যবহার করবেন না।",
        "Do not use until the source is verified."), "POTENTIAL"));
  }

  const exif = info.type === "JPEG image" ? parseExif(data) : null;
  if (exif) {
    if (exif.make) details.exifMake = exif.make;
    if (exif.model) details.exifModel = exif.model;
    if (exif.software) details.exifSoftware = exif.software;
    const taken = fxExifDateToIso(exif.dateTimeOriginal ?? exif.dateTime);
    if (taken) details.exifDateTimeNaiveUtc = taken;
    if (exif.gpsPresent) {
      specs.push(fxSpec("FOR-009", "MEDIUM", 95,
        "EXIF GPS block present (coordinates not read or shown)",
        FL("ছবিতে GPS অবস্থানের তথ্য আছে — share করলে অবস্থান ফাঁস হতে পারে। Coordinate পড়া/দেখানো হয়নি।",
          "The image contains GPS location data — sharing may leak location. Coordinates were not read or shown."),
        FL("Share করার আগে EXIF মুছুন।", "Strip EXIF before sharing.")));
    }
    if (taken && opts.fileModifiedUtc) {
      const diffDays = Math.abs(Date.parse(taken) -
        Date.parse(opts.fileModifiedUtc)) / 86400000;
      if (diffDays > 365) {
        specs.push(fxSpec("FOR-010", "LOW", 70,
          `EXIF date ${taken} vs file modified ${opts.fileModifiedUtc}`,
          FL("EXIF তারিখ আর ফাইলের তারিখে বড় অমিল — timestamp অবিশ্বস্ত হতে পারে (EXIF-এ timezone থাকে না)।",
            "EXIF date and file date differ greatly — timestamps may be unreliable (EXIF has no timezone)."),
          FL("তারিখের উপর ভরসা না করে অন্য প্রমাণ দেখুন।",
            "Do not rely on these dates alone."), "POTENTIAL"));
      }
    }
  }

  const elf = parseElfHeader(data);
  if (elf) {
    details.elf = `${elf.class} ${elf.endian} ${elf.type} ${elf.machine} entry ${elf.entryPoint}`;
  }
  const pe = parsePeHeader(data);
  if (pe) {
    details.pe = `${pe.machine} sections ${pe.sections.join(",") || "none"}` +
      (pe.timestampUtc ? ` timestamp ${pe.timestampUtc}` : " timestamp none");
    if (pe.timestampUtc && fxIsFutureUtc(pe.timestampUtc, nowMs)) {
      specs.push(fxSpec("FOR-010", "LOW", 85,
        `PE timestamp ${pe.timestampUtc} is in the future`,
        FL("PE header-এর তারিখ ভবিষ্যতের — timestamp অবিশ্বস্ত।",
          "PE header timestamp is in the future — unreliable."),
        FL("তারিখের উপর ভরসা করবেন না।", "Do not rely on this date."),
        "POTENTIAL"));
    }
  }

  const pdf = parsePdfInfo(data);
  if (pdf) {
    details.pdfVersion = pdf.version;
    if (pdf.title) details.pdfTitle = pdf.title;
    if (pdf.author) details.pdfAuthor = pdf.author;
    if (pdf.creator) details.pdfCreator = pdf.creator;
    if (pdf.producer) details.pdfProducer = pdf.producer;
    if (pdf.creationDate) details.pdfCreationDate = pdf.creationDate;
    if (pdf.modDate) details.pdfModDate = pdf.modDate;
    if (pdf.activeContent.length) {
      specs.push(fxSpec("FOR-011", "MEDIUM", 85,
        `active-content markers: ${pdf.activeContent.join(", ")}`,
        FL("PDF-এ JavaScript/active content-এর চিহ্ন আছে — সন্দেহজনক নির্দেশক, malware প্রমাণ নয়।",
          "PDF contains JavaScript/active-content markers — a suspicious indicator, not proof of malware."),
        FL("বিশ্বস্ত reader-এ JavaScript বন্ধ রেখে খুলুন।",
          "Open with JavaScript disabled in a trusted reader."), "POTENTIAL"));
    }
  }

  let apk: ApkInfo | null = null;
  const looksApk = ext === "apk" ||
    (archive !== null && archive.entries.some((e) => e.name === "AndroidManifest.xml"));
  if (looksApk && archive) {
    apk = await analyzeApk(data);
    if (apk) {
      details.apkEntries = String(apk.entryCount);
      details.apkDexCount = String(apk.dexCount);
      details.apkNativeAbis = apk.nativeAbis.join(",") || "none";
      details.apkSignature = apk.signingBlockV2OrV3
        ? "v2/v3 signing block present"
        : apk.v1SignatureFiles.length ? "v1 (JAR) signature only" : "none found";
      const m = apk.manifest;
      if (m) {
        if (m.packageName) details.apkPackage = m.packageName;
        if (m.versionName) details.apkVersionName = m.versionName;
        if (m.versionCode !== undefined) details.apkVersionCode = String(m.versionCode);
        if (m.minSdk !== undefined) details.apkMinSdk = String(m.minSdk);
        if (m.targetSdk !== undefined) details.apkTargetSdk = String(m.targetSdk);
        details.apkPermissions = m.permissions.join(", ") || "none";
        details.apkComponents = String(m.componentCount);
        if (m.debuggable === true) {
          specs.push(fxSpec("FOR-012", "HIGH", 95,
            "AndroidManifest: android:debuggable=true",
            FL("APK debuggable — অন্য app/কম্পিউটার থেকে ভিতরের data পড়া সহজ হতে পারে।",
              "APK is debuggable — its data may be easier to read from another app/computer."),
            FL("Production-এ debuggable বন্ধ করুন।",
              "Disable debuggable in production builds.")));
        }
        if (m.allowBackup === true) {
          specs.push(fxSpec("FOR-013", "MEDIUM", 90,
            "AndroidManifest: android:allowBackup=true",
            FL("Backup অনুমোদিত — ADB backup দিয়ে app data বের হতে পারে।",
              "Backup is allowed — app data may be extractable via ADB backup."),
            FL("সংবেদনশীল app-এ allowBackup=false করুন।",
              "Set allowBackup=false for sensitive apps."), "POTENTIAL"));
        }
        if (m.exportedComponents.length) {
          specs.push(fxSpec("FOR-014", "MEDIUM", 85,
            `exported: ${m.exportedComponents.slice(0, 3).join(", ")}`,
            FL("কিছু component exported — অন্য app সেগুলো ডাকতে পারে; permission সুরক্ষা আছে কিনা হাতে যাচাই করুন।",
              "Some components are exported — other apps can invoke them; manually verify permission protection."),
            FL("Exported component-এ permission বাধ্যতামূলক করুন।",
              "Require permissions on exported components."), "POTENTIAL"));
        }
      } else if (apk.manifestParseFailed) {
        details.apkManifest = "present but AXML parse failed";
      }
      if (!apk.signingBlockV2OrV3 && apk.v1SignatureFiles.length === 0) {
        specs.push(fxSpec("FOR-015", "HIGH", 90,
          "no v1 signature files and no v2/v3 signing block found",
          FL("APK-তে signature পাওয়া যায়নি — unsigned বা বদলানো হতে পারে।",
            "No APK signature found — it may be unsigned or tampered."),
          FL("বিশ্বস্ত উৎস ছাড়া install করবেন না।",
            "Do not install except from a trusted source."), "POTENTIAL"));
      } else if (!apk.signingBlockV2OrV3 && apk.v1SignatureFiles.length > 0) {
        specs.push(fxSpec("FOR-016", "LOW", 80,
          "only v1 (JAR) signature; no v2/v3 signing block",
          FL("শুধু পুরনো v1 signature আছে — পুরনো Android-এ Janus-ধরনের ঝুঁকির নির্দেশক হতে পারে।",
            "Only legacy v1 signature — a possible Janus-class risk indicator on old Android."),
          FL("v2/v3 signature দিয়ে আবার sign করুন।",
            "Re-sign with v2/v3 signature scheme."), "POTENTIAL"));
      }
    }
  }

  return { detectedType: info.type, entropy, details, specs, apk, exif, archive };
}

/* ---------------- cases, evidence, chain of custody ---------------- */

export type CustodyEventType =
  "acquired" | "accessed" | "transferred" | "verified" |
  "verification-failed" | "note" | "status-changed";

export interface CustodyEvent {
  seq: number; evidenceId: string; type: CustodyEventType;
  atUtc: string; actor: string; detail: string;
  prevHash: string; hash: string;
}

export interface EvidenceItem {
  id: string; caseId: string; filename: string; size: number;
  detectedType: string; sha256: string; sha512: string;
  acquiredAtUtc: string; method: string; handler: string;
  description: string; status: string;
  fileModifiedUtc: string | null;
  details: Record<string, string>;
  findings: Finding[];
  custody: CustodyEvent[];
}

export interface ForensicCase {
  id: string; name: string; description: string;
  createdAtUtc: string; evidence: EvidenceItem[];
}

export interface AcquireInput {
  filename: string; data: Uint8Array; handler: string;
  description?: string; method?: string;
  fileModifiedMs?: number | null; nowMs?: number;
}

const FX_GENESIS = "0".repeat(64);

function fxCustodyHash(event: Omit<CustodyEvent, "hash">): string {
  return sha256Hex(JSON.stringify([
    event.seq, event.evidenceId, event.type, event.atUtc,
    event.actor, event.detail, event.prevHash,
  ]));
}

export class ForensicsStore {
  private cases = new Map<string, ForensicCase>();
  private caseCounter = 0;
  private evidenceCounter = 0;

  createCase(name: string, description = "", nowMs = Date.now()): ForensicCase {
    if (this.cases.size >= FORENSICS_LIMITS.maxCases) throw new Error("too-many-cases");
    const cleanName = redact(name).slice(0, 120) || "Untitled case";
    const forensicCase: ForensicCase = {
      id: `CASE-${String(++this.caseCounter).padStart(3, "0")}`,
      name: cleanName,
      description: redact(description).slice(0, 500),
      createdAtUtc: new Date(nowMs).toISOString(),
      evidence: [],
    };
    this.cases.set(forensicCase.id, forensicCase);
    return forensicCase;
  }

  listCases(): ForensicCase[] { return [...this.cases.values()]; }

  getCase(caseId: string): ForensicCase | null {
    return this.cases.get(caseId) ?? null;
  }

  /** Evidence lookup is case-scoped: isolation between cases. */
  getEvidence(caseId: string, evidenceId: string): EvidenceItem | null {
    return this.cases.get(caseId)?.evidence
      .find((e) => e.id === evidenceId) ?? null;
  }

  private appendCustody(
    item: EvidenceItem, type: CustodyEventType, actor: string,
    detail: string, nowMs: number,
  ): CustodyEvent {
    const prev = item.custody[item.custody.length - 1];
    const base: Omit<CustodyEvent, "hash"> = {
      seq: item.custody.length + 1,
      evidenceId: item.id,
      type,
      atUtc: new Date(nowMs).toISOString(),
      actor: redact(actor).slice(0, 80) || "unknown",
      detail: redact(detail).slice(0, 500),
      prevHash: prev ? prev.hash : FX_GENESIS,
    };
    const event: CustodyEvent = { ...base, hash: fxCustodyHash(base) };
    item.custody.push(event);
    return event;
  }

  async acquire(
    caseId: string, input: AcquireInput,
  ): Promise<{ item: EvidenceItem; result: AnalysisResult }> {
    const forensicCase = this.cases.get(caseId);
    if (!forensicCase) throw new Error("unknown-case");
    if (forensicCase.evidence.length >= FORENSICS_LIMITS.maxEvidencePerCase) {
      throw new Error("too-many-evidence");
    }
    if (input.data.length > FORENSICS_LIMITS.maxFileBytes) {
      throw new Error("evidence-too-large");
    }
    const nowMs = input.nowMs ?? Date.now();
    const filename = redact(input.filename).slice(0, 200) || "unnamed";
    const analysis = await analyzeForensicFile(filename, input.data, {
      fileModifiedUtc: normalizeUtc(input.fileModifiedMs ?? null),
      nowMs,
    });
    const item: EvidenceItem = {
      id: `EV-${String(++this.evidenceCounter).padStart(4, "0")}`,
      caseId,
      filename,
      size: input.data.length,
      detectedType: analysis.detectedType,
      sha256: sha256Bytes(input.data),
      sha512: sha512Bytes(input.data),
      acquiredAtUtc: new Date(nowMs).toISOString(),
      method: redact(input.method ?? "user-selected file (read-only, in-browser)")
        .slice(0, 120),
      handler: redact(input.handler).slice(0, 80) || "unknown",
      description: redact(input.description ?? "").slice(0, 500),
      status: "acquired",
      fileModifiedUtc: normalizeUtc(input.fileModifiedMs ?? null),
      details: analysis.details,
      findings: [],
      custody: [],
    };
    const result = makeResult("web-forensics",
      { kind: "evidence", value: `${item.id} ${filename}` },
      analysis.specs,
      { ...analysis.details, evidenceId: item.id, sha256: item.sha256 });
    item.findings = result.findings;
    this.appendCustody(item, "acquired", item.handler,
      `${filename} (${item.size} bytes, ${item.detectedType}) sha256=${item.sha256}`,
      nowMs);
    forensicCase.evidence.push(item);
    return { item, result };
  }

  addNote(caseId: string, evidenceId: string, actor: string,
    note: string, nowMs = Date.now()): CustodyEvent {
    const item = this.getEvidence(caseId, evidenceId);
    if (!item) throw new Error("unknown-evidence");
    return this.appendCustody(item, "note", actor, note, nowMs);
  }

  recordAccess(caseId: string, evidenceId: string, actor: string,
    detail: string, nowMs = Date.now()): CustodyEvent {
    const item = this.getEvidence(caseId, evidenceId);
    if (!item) throw new Error("unknown-evidence");
    return this.appendCustody(item, "accessed", actor, detail, nowMs);
  }

  transfer(caseId: string, evidenceId: string, from: string,
    to: string, nowMs = Date.now()): CustodyEvent {
    const item = this.getEvidence(caseId, evidenceId);
    if (!item) throw new Error("unknown-evidence");
    const event = this.appendCustody(item, "transferred", from,
      `handler ${from} -> ${to}`, nowMs);
    item.handler = redact(to).slice(0, 80) || item.handler;
    return event;
  }

  setStatus(caseId: string, evidenceId: string, actor: string,
    status: string, nowMs = Date.now()): CustodyEvent {
    const item = this.getEvidence(caseId, evidenceId);
    if (!item) throw new Error("unknown-evidence");
    const event = this.appendCustody(item, "status-changed", actor,
      `${item.status} -> ${status}`, nowMs);
    item.status = redact(status).slice(0, 40);
    return event;
  }

  /** Re-hash re-selected bytes; mismatch = tampering indicator. */
  verifyEvidence(caseId: string, evidenceId: string, data: Uint8Array,
    actor: string, nowMs = Date.now()):
    { status: "match" | "mismatch"; sha256: string; sha512: string;
      result: AnalysisResult } {
    const item = this.getEvidence(caseId, evidenceId);
    if (!item) throw new Error("unknown-evidence");
    const sha256 = sha256Bytes(data);
    const sha512 = sha512Bytes(data);
    const match = sha256 === item.sha256 && sha512 === item.sha512 &&
      data.length === item.size;
    const specs: FindingSpec[] = match ? [] : [fxSpec("FOR-017", "CRITICAL", 100,
      `${item.id}: re-selected file hash differs from acquisition hash`,
      FL("আবার বাছাই করা ফাইলের hash acquisition-এর hash-এর সাথে মেলে না — ফাইল বদলানো/নষ্ট হওয়ার নির্দেশক।",
        "The re-selected file's hash differs from the acquisition hash — a tampering/corruption indicator."),
      FL("মূল ফাইল অপরিবর্তিত রাখুন, ঘটনাটি custody-তে লিখুন।",
        "Preserve the original unchanged and record the event in custody."))];
    this.appendCustody(item, match ? "verified" : "verification-failed",
      actor, match ? `sha256 match ${sha256}` : `sha256 mismatch ${sha256}`,
      nowMs);
    if (match) item.status = "verified";
    const result = makeResult("web-forensics",
      { kind: "evidence", value: `${item.id} ${item.filename}` }, specs,
      { evidenceId: item.id, verification: match ? "match" : "mismatch" });
    return { status: match ? "match" : "mismatch", sha256, sha512, result };
  }

  batchVerify(caseId: string,
    files: Array<{ evidenceId: string; data: Uint8Array }>,
    actor: string, nowMs = Date.now()):
    Array<{ evidenceId: string; status: "match" | "mismatch" | "unknown" }> {
    return files.map((f) => {
      if (!this.getEvidence(caseId, f.evidenceId)) {
        return { evidenceId: f.evidenceId, status: "unknown" as const };
      }
      const outcome = this.verifyEvidence(caseId, f.evidenceId, f.data, actor, nowMs);
      return { evidenceId: f.evidenceId, status: outcome.status };
    });
  }

  /** Verify append-only hash chain; returns first broken seq or null. */
  verifyCustodyChain(caseId: string, evidenceId: string):
    { ok: boolean; brokenSeq: number | null; events: number } {
    const item = this.getEvidence(caseId, evidenceId);
    if (!item) throw new Error("unknown-evidence");
    let prevHash = FX_GENESIS;
    for (let i = 0; i < item.custody.length; i++) {
      const event = item.custody[i];
      if (event.seq !== i + 1 || event.prevHash !== prevHash ||
          event.hash !== fxCustodyHash(event)) {
        return { ok: false, brokenSeq: event.seq, events: item.custody.length };
      }
      prevHash = event.hash;
    }
    return { ok: true, brokenSeq: null, events: item.custody.length };
  }

  timeline(caseId: string): Array<{
    atUtc: string; kind: string; evidenceId: string; label: string;
    reliable: boolean;
  }> {
    const forensicCase = this.cases.get(caseId);
    if (!forensicCase) throw new Error("unknown-case");
    const events: Array<{
      atUtc: string; kind: string; evidenceId: string; label: string;
      reliable: boolean; order: number;
    }> = [];
    let order = 0;
    for (const item of forensicCase.evidence) {
      if (item.fileModifiedUtc) {
        events.push({
          atUtc: item.fileModifiedUtc, kind: "file-modified",
          evidenceId: item.id, label: `${item.filename} modified (file time)`,
          reliable: false, order: order++,
        });
      }
      const exifDate = item.details.exifDateTimeNaiveUtc;
      if (exifDate) {
        events.push({
          atUtc: exifDate, kind: "exif-datetime", evidenceId: item.id,
          label: `${item.filename} EXIF date (no timezone)`,
          reliable: false, order: order++,
        });
      }
      for (const event of item.custody) {
        events.push({
          atUtc: event.atUtc, kind: event.type, evidenceId: item.id,
          label: `${event.type} by ${event.actor}: ${event.detail}`,
          reliable: true, order: order++,
        });
      }
    }
    events.sort((a, b) =>
      a.atUtc.localeCompare(b.atUtc) || a.order - b.order);
    return events.map(({ order: _order, ...rest }) => rest);
  }

  hashManifest(caseId: string): { json: string; text: string } {
    const forensicCase = this.cases.get(caseId);
    if (!forensicCase) throw new Error("unknown-case");
    const entries = forensicCase.evidence.map((e) => ({
      evidenceId: e.id, filename: e.filename, size: e.size,
      sha256: e.sha256, sha512: e.sha512, acquiredAtUtc: e.acquiredAtUtc,
    }));
    const json = JSON.stringify({
      product: "SafePhone BD", kind: "hash-manifest", version: "2.0.0",
      caseId: forensicCase.id, caseName: forensicCase.name,
      generatedAtUtc: new Date().toISOString(),
      disclaimer: FORENSICS_DISCLAIMER.en, entries,
    }, null, 2);
    const text = [
      `# SafePhone BD hash manifest — ${forensicCase.id} ${forensicCase.name}`,
      `# ${FORENSICS_DISCLAIMER.en}`,
      ...entries.map((e) => `${e.sha256}  ${e.evidenceId}  ${e.filename}`),
      ...entries.map((e) => `${e.sha512}  ${e.evidenceId}  ${e.filename} (sha512)`),
    ].join("\n");
    return { json, text };
  }

  reportMarkdown(caseId: string): string {
    const forensicCase = this.cases.get(caseId);
    if (!forensicCase) throw new Error("unknown-case");
    const lines: string[] = [
      `# Digital Forensics Report — ${forensicCase.id} ${forensicCase.name}`,
      "",
      `Generated: ${new Date().toISOString()} · SafePhone BD v2.0.0 · Developer: DARK IBRAHIM`,
      "",
      `> ${FORENSICS_DISCLAIMER.en}`,
      `> ${FORENSICS_DISCLAIMER.bn}`,
      "",
      "## Evidence inventory",
      "",
      "| ID | File | Type | Size | SHA-256 | Status |",
      "|---|---|---|---|---|---|",
    ];
    for (const e of forensicCase.evidence) {
      lines.push(`| ${e.id} | ${e.filename.replace(/\|/g, "\\|")} | ${e.detectedType} | ${e.size} | \`${e.sha256}\` | ${e.status} |`);
    }
    lines.push("", "## Findings", "");
    let anyFinding = false;
    for (const e of forensicCase.evidence) {
      for (const f of e.findings) {
        anyFinding = true;
        lines.push(`- **${f.findingId}** (${f.severity}, ${f.verification ?? "CONFIRMED"}) ${e.id}: ${f.explanation.en} Evidence: ${f.evidence}`);
      }
    }
    if (!anyFinding) lines.push("- No findings recorded.");
    lines.push("", "## Chain of custody", "");
    for (const e of forensicCase.evidence) {
      const chain = this.verifyCustodyChain(caseId, e.id);
      lines.push(`### ${e.id} ${e.filename} — chain ${chain.ok ? "OK" : `BROKEN at seq ${chain.brokenSeq}`}`);
      for (const event of e.custody) {
        lines.push(`- #${event.seq} ${event.atUtc} ${event.type} by ${event.actor}: ${event.detail} (hash \`${event.hash.slice(0, 16)}…\`)`);
      }
      lines.push("");
    }
    lines.push("## Timeline (UTC)", "");
    for (const event of this.timeline(caseId)) {
      lines.push(`- ${event.atUtc} [${event.kind}] ${event.evidenceId} ${event.label}${event.reliable ? "" : " (unreliable timestamp)"}`);
    }
    lines.push("", "## Limitations", "",
      "- Static analysis only; suspicious files were never executed.",
      "- Evidence bytes are not stored; re-verification needs the file re-selected.",
      "- Suspicious indicators are not confirmed malware.",
      "- Android APK manifest analysis covers explicit attributes only.",
      `- ${FORENSICS_DISCLAIMER.en}`);
    return lines.join("\n");
  }

  reportJson(caseId: string): string {
    const forensicCase = this.cases.get(caseId);
    if (!forensicCase) throw new Error("unknown-case");
    return JSON.stringify({
      product: "SafePhone BD", kind: "forensics-report", version: "2.0.0",
      developer: "DARK IBRAHIM",
      generatedAtUtc: new Date().toISOString(),
      disclaimer: FORENSICS_DISCLAIMER,
      case: {
        id: forensicCase.id, name: forensicCase.name,
        description: forensicCase.description,
        createdAtUtc: forensicCase.createdAtUtc,
      },
      evidence: forensicCase.evidence.map((e) => ({
        ...e,
        custodyChain: this.verifyCustodyChain(caseId, e.id),
      })),
      timeline: this.timeline(caseId),
    }, null, 2);
  }

  serialize(): string {
    return JSON.stringify({
      version: 1, caseCounter: this.caseCounter,
      evidenceCounter: this.evidenceCounter,
      cases: [...this.cases.values()],
    });
  }

  static deserialize(raw: string): ForensicsStore {
    const store = new ForensicsStore();
    try {
      const parsed = JSON.parse(raw) as {
        caseCounter?: number; evidenceCounter?: number;
        cases?: ForensicCase[];
      };
      if (!Array.isArray(parsed.cases)) return store;
      for (const c of parsed.cases.slice(0, FORENSICS_LIMITS.maxCases)) {
        if (!c || typeof c.id !== "string" || !Array.isArray(c.evidence)) continue;
        c.evidence = c.evidence.slice(0, FORENSICS_LIMITS.maxEvidencePerCase)
          .filter((e) => e && typeof e.id === "string" &&
            typeof e.sha256 === "string" && Array.isArray(e.custody));
        store.cases.set(c.id, c);
      }
      store.caseCounter = parsed.caseCounter ?? store.cases.size;
      store.evidenceCounter = parsed.evidenceCounter ?? 0;
    } catch { /* corrupted storage starts empty, never crashes */ }
    return store;
  }
}
