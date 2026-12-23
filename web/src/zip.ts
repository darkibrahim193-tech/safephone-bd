/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** Safe in-browser ZIP reader for project uploads (Phase 10).
 * Archives are untrusted: entry count, total size and compression
 * ratio are capped, path-traversal entries and nested archives are
 * rejected, and nothing is written to disk. Only stored (0) and
 * deflate (8) entries are supported. */

export interface ZipEntry { name: string; text: string }
export interface ZipLimits {
  maxEntries: number; maxTotalBytes: number; maxEntryBytes: number;
  maxRatio: number;
}
export const ZIP_LIMITS: ZipLimits = {
  maxEntries: 200, maxTotalBytes: 20 * 1024 * 1024,
  maxEntryBytes: 2 * 1024 * 1024, maxRatio: 100,
};

const ARCHIVE_EXT = /\.(zip|jar|war|ear|tar|gz|tgz|bz2|xz|7z|rar)$/i;

export function sanitizeEntryName(name: string): string | null {
  const clean = name.replace(/\\/g, "/").replace(/^\/+/, "");
  if (!clean || clean.endsWith("/")) return null;
  const parts = clean.split("/");
  if (parts.some((p) => p === ".." || p === "" || p.includes("\0"))) return null;
  if (/^[a-zA-Z]:/.test(clean)) return null;
  return parts.join("/").slice(0, 300);
}

async function inflateRaw(data: Uint8Array): Promise<Uint8Array> {
  const DS = (globalThis as { DecompressionStream?: unknown }).DecompressionStream as
    (new (format: string) => TransformStream<Uint8Array, Uint8Array>) | undefined;
  if (!DS) throw new Error("zip-unsupported");
  const stream = new Blob([data as BlobPart]).stream()
    .pipeThrough(new DS("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export async function extractZip(
  buffer: ArrayBuffer, limits: ZipLimits = ZIP_LIMITS,
): Promise<{ entries: ZipEntry[]; rejected: string[] }> {
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  // Find End Of Central Directory (scan last 64 KiB).
  let eocd = -1;
  const start = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= start; i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("bad-zip");
  const count = view.getUint16(eocd + 10, true);
  if (count > limits.maxEntries) throw new Error("zip-too-many");
  let offset = view.getUint32(eocd + 16, true);
  const entries: ZipEntry[] = [];
  const rejected: string[] = [];
  let total = 0;
  const decoder = new TextDecoder("utf-8", { fatal: false });
  for (let n = 0; n < count; n++) {
    if (offset + 46 > bytes.length || view.getUint32(offset, true) !== 0x02014b50) {
      throw new Error("bad-zip");
    }
    const method = view.getUint16(offset + 10, true);
    const compSize = view.getUint32(offset + 20, true);
    const rawSize = view.getUint32(offset + 24, true);
    const nameLen = view.getUint16(offset + 28, true);
    const extraLen = view.getUint16(offset + 30, true);
    const commentLen = view.getUint16(offset + 32, true);
    const localOffset = view.getUint32(offset + 42, true);
    const rawName = decoder.decode(bytes.subarray(offset + 46, offset + 46 + nameLen));
    offset += 46 + nameLen + extraLen + commentLen;
    const name = sanitizeEntryName(rawName);
    if (!name) { if (!rawName.endsWith("/")) rejected.push(rawName.slice(0, 120)); continue; }
    if (ARCHIVE_EXT.test(name)) { rejected.push(`${name} (nested archive)`); continue; }
    if (rawSize > limits.maxEntryBytes) { rejected.push(`${name} (too large)`); continue; }
    if (compSize > 0 && rawSize / compSize > limits.maxRatio) {
      throw new Error("zip-bomb");
    }
    total += rawSize;
    if (total > limits.maxTotalBytes) throw new Error("zip-bomb");
    if (localOffset + 30 > bytes.length ||
        view.getUint32(localOffset, true) !== 0x04034b50) {
      rejected.push(`${name} (bad local header)`); continue;
    }
    const lNameLen = view.getUint16(localOffset + 26, true);
    const lExtraLen = view.getUint16(localOffset + 28, true);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const comp = bytes.subarray(dataStart, dataStart + compSize);
    let raw: Uint8Array;
    if (method === 0) raw = comp;
    else if (method === 8) raw = await inflateRaw(comp);
    else { rejected.push(`${name} (unsupported compression)`); continue; }
    if (raw.length > limits.maxEntryBytes) { rejected.push(`${name} (too large)`); continue; }
    entries.push({ name, text: decoder.decode(raw) });
  }
  return { entries, rejected };
}
