/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// SafePhone BD self-hosted server utilities (Phase 36).
// Node.js built-ins only. No custom cryptography: PBKDF2-HMAC-SHA256,
// SHA-256, HMAC-SHA256 and AES-256-GCM from node:crypto.
import {
  createCipheriv, createDecipheriv, createHash, createHmac,
  pbkdf2Sync, randomBytes, timingSafeEqual,
} from "node:crypto";

export const SERVER_VERSION = "2.0.0";
export const SCHEMA_VERSION = 2;

export const nowIso = () => new Date().toISOString();
export const newId = (prefix) =>
  `${prefix}_${randomBytes(12).toString("hex")}`;
export const sha256hex = (data) =>
  createHash("sha256").update(data).digest("hex");
export const randomToken = () => randomBytes(32).toString("base64url");

export function hashPassword(password, iterations = 310000) {
  const salt = randomBytes(16);
  const hash = pbkdf2Sync(password, salt, iterations, 32, "sha256");
  return `pbkdf2-sha256$${iterations}$${salt.toString("base64")}$${hash.toString("base64")}`;
}

export function verifyPassword(password, stored) {
  try {
    const [algo, iter, saltB64, hashB64] = String(stored).split("$");
    if (algo !== "pbkdf2-sha256") return false;
    const expected = Buffer.from(hashB64, "base64");
    const actual = pbkdf2Sync(
      password, Buffer.from(saltB64, "base64"), Number(iter), 32, "sha256");
    return expected.length === actual.length &&
      timingSafeEqual(expected, actual);
  } catch { return false; }
}

export function safeEqualHex(a, b) {
  const ba = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

export function hmacHex(secret, message) {
  return createHmac("sha256", secret).update(message).digest("hex");
}

/** Encrypt a Buffer with AES-256-GCM. Key is 32 bytes from env hex/base64. */
export function encryptBackup(plain, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const body = Buffer.concat([cipher.update(plain), cipher.final()]);
  return Buffer.concat([Buffer.from("SPB1"), iv, cipher.getAuthTag(), body]);
}

export function decryptBackup(blob, key) {
  if (blob.subarray(0, 4).toString() !== "SPB1") {
    throw new Error("not an encrypted SafePhone backup");
  }
  const iv = blob.subarray(4, 16);
  const tag = blob.subarray(16, 32);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([
    decipher.update(blob.subarray(32)), decipher.final()]);
}

export function backupKeyFromEnv(value) {
  if (!value) return null;
  let key = null;
  if (/^[0-9a-fA-F]{64}$/.test(value)) key = Buffer.from(value, "hex");
  else {
    try { key = Buffer.from(value, "base64"); } catch { key = null; }
  }
  if (!key || key.length !== 32) {
    throw new Error(
      "SAFEPHONE_BACKUP_KEY must be 32 bytes (64 hex chars or base64)");
  }
  return key;
}

const SECRET_KEY_RE =
  /(password|passwd|secret|token|api[-_]?key|private[-_]?key|authorization|credential)/i;

/** Deep-redact secret-looking values before logging/audit/export. */
export function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SECRET_KEY_RE.test(k) ? "[redacted]" : redact(v);
    }
    return out;
  }
  return value;
}

export class HttpError extends Error {
  constructor(status, code, message) {
    super(message); this.status = status; this.code = code;
  }
}
export const badRequest = (m) => new HttpError(400, "bad_request", m);
export const unauthorized = (m = "authentication required") =>
  new HttpError(401, "unauthorized", m);
export const forbidden = (m = "not permitted") =>
  new HttpError(403, "forbidden", m);
// Cross-tenant / unknown objects are indistinguishable: 404, no leak.
export const notFound = (m = "not found") =>
  new HttpError(404, "not_found", m);
export const conflict = (m) => new HttpError(409, "conflict", m);
export const tooMany = (m = "rate limit exceeded") =>
  new HttpError(429, "rate_limited", m);

export function requireString(body, field, { min = 1, max = 512 } = {}) {
  const v = body?.[field];
  if (typeof v !== "string" || v.trim().length < min || v.length > max) {
    throw badRequest(`field "${field}" must be a string (${min}-${max} chars)`);
  }
  return v.trim();
}

export function optionalString(body, field, max = 512) {
  const v = body?.[field];
  if (v === undefined || v === null || v === "") return null;
  if (typeof v !== "string" || v.length > max) {
    throw badRequest(`field "${field}" must be a string up to ${max} chars`);
  }
  return v.trim();
}
