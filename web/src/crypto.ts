/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** Phase 26 — Cryptography & Post-Quantum Readiness (web/PWA).
 *
 * Standards and platform APIs only: everything here is WebCrypto
 * (AES-256-GCM, HKDF, PBKDF2-HMAC-SHA256, ECDSA P-256, SHA-2,
 * HMAC; Ed25519 only when the platform genuinely supports it —
 * capability-detected, never faked). No custom primitives, no
 * custom protocols, no plaintext private keys stored, exported,
 * displayed or logged.
 *
 * Honest platform limits, stated plainly: ChaCha20-Poly1305,
 * Argon2id and the FIPS 203/204/205 post-quantum algorithms
 * (ML-KEM, ML-DSA, SLH-DSA) are NOT available in WebCrypto and no
 * audited offline library for them exists in this repository, so
 * they are NOT implemented in the browser build. This module
 * carries a standards-based readiness assessment (parameter sets
 * and sizes from FIPS 203/204/205, algorithm-agile envelope and
 * signature formats, hybrid design assessment, migration
 * roadmap) — the application is NOT quantum-safe and never
 * claims to be.
 *
 * Key storage: generated keys are non-extractable CryptoKey
 * objects. Where IndexedDB is available they are persisted as
 * CryptoKey objects (structured clone; key material is never
 * serialized by this code and never placed in localStorage).
 * Where IndexedDB is unavailable keys are session-only and the
 * UI says so. Browser-managed keys are NOT hardware-backed;
 * Android Keystore protection (Phase 06) is a separate platform
 * mechanism and is not claimed here. */

export const CRYPTO_LIMITS = {
  maxKeys: 100, maxAudit: 2000, maxTextBytes: 1_048_576,
  maxAuditInputChars: 200_000, maxManifestEntries: 10_000,
} as const;
export const ENVELOPE_VERSION = 1;
export const PBKDF2_MIN_ITERATIONS = 100_000;
export const PBKDF2_DEFAULT_ITERATIONS = 600_000;

/* ---------------- encoding / platform helpers ---------------- */

function subtle(): SubtleCrypto {
  const cryptoObj = (globalThis as { crypto?: Crypto }).crypto;
  if (!cryptoObj?.subtle) throw new Error("webcrypto-unavailable");
  return cryptoObj.subtle;
}
export function cryptoAvailable(): boolean {
  const cryptoObj = (globalThis as { crypto?: Crypto }).crypto;
  return Boolean(cryptoObj?.subtle && cryptoObj?.getRandomValues);
}
export function secureRandomBytes(count: number): Uint8Array {
  const cryptoObj = (globalThis as { crypto?: Crypto }).crypto;
  if (!cryptoObj?.getRandomValues) {
    throw new Error("secure-random-unavailable");
  }
  const bytes = new Uint8Array(count);
  cryptoObj.getRandomValues(bytes);
  return bytes;
}
export function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
export function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-f]*$/i.test(hex) || hex.length % 2) {
    throw new Error("invalid-hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}
export function base64ToBytes(text: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 === 1) {
    throw new Error("invalid-base64");
  }
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const fromUtf8 = (bytes: Uint8Array): string =>
  new TextDecoder("utf-8", { fatal: true }).decode(bytes);

/** Deterministic JSON (sorted keys) for signing payloads. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) =>
    `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

/* ---------------- hashing / KDF ---------------- */

export type HashAlgorithm = "SHA-256" | "SHA-384" | "SHA-512";
export async function hashBytes(
  algorithm: HashAlgorithm, data: Uint8Array,
): Promise<string> {
  const digest = await subtle().digest(
    algorithm, data as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}
export async function hashText(
  algorithm: HashAlgorithm, text: string,
): Promise<string> {
  return hashBytes(algorithm, utf8(text));
}

/** HKDF (RFC 5869) via WebCrypto. */
export async function hkdfBytes(opts: {
  ikm: Uint8Array; salt: Uint8Array; info: string | Uint8Array;
  length: number; hash?: "SHA-256" | "SHA-384" | "SHA-512";
}): Promise<Uint8Array> {
  if (opts.length < 1 || opts.length > 255 * 64) {
    throw new Error("hkdf-length-invalid");
  }
  const base = await subtle().importKey(
    "raw", opts.ikm as BufferSource, "HKDF", false, ["deriveBits"]);
  const bits = await subtle().deriveBits({
    name: "HKDF", hash: opts.hash ?? "SHA-256",
    salt: opts.salt as BufferSource,
    info: (typeof opts.info === "string" ? utf8(opts.info) : opts.info) as BufferSource,
  }, base, opts.length * 8);
  return new Uint8Array(bits);
}

/** PBKDF2-HMAC-SHA256 derived bytes (password-based keys). */
export async function pbkdf2Bytes(opts: {
  password: string; salt: Uint8Array; iterations: number;
  length?: number;
}): Promise<Uint8Array> {
  if (opts.iterations < PBKDF2_MIN_ITERATIONS) {
    throw new Error("pbkdf2-iterations-below-policy");
  }
  const base = await subtle().importKey(
    "raw", utf8(opts.password) as BufferSource, "PBKDF2", false,
    ["deriveBits"]);
  const bits = await subtle().deriveBits({
    name: "PBKDF2", hash: "SHA-256",
    salt: opts.salt as BufferSource, iterations: opts.iterations,
  }, base, (opts.length ?? 32) * 8);
  return new Uint8Array(bits);
}

/* ---------------- algorithm policy ---------------- */

export type AlgorithmStatus = "approved" | "deprecated" | "blocked"
  | "not-implemented";
export interface AlgorithmPolicyEntry {
  algorithm: string; status: AlgorithmStatus; note: string;
}
export const ALGORITHM_POLICY: AlgorithmPolicyEntry[] = [
  { algorithm: "AES-256-GCM", status: "approved",
    note: "Authenticated encryption; unique random 96-bit nonce per message." },
  { algorithm: "HKDF-SHA-256", status: "approved",
    note: "RFC 5869 key derivation." },
  { algorithm: "PBKDF2-HMAC-SHA256", status: "approved",
    note: `Password KDF; minimum ${PBKDF2_MIN_ITERATIONS} iterations, default ${PBKDF2_DEFAULT_ITERATIONS}.` },
  { algorithm: "ECDSA-P256-SHA256", status: "approved",
    note: "WebCrypto ECDSA over NIST P-256." },
  { algorithm: "Ed25519", status: "approved",
    note: "Only where the platform supports it (capability-detected)." },
  { algorithm: "SHA-256", status: "approved", note: "FIPS 180-4." },
  { algorithm: "SHA-384", status: "approved", note: "FIPS 180-4." },
  { algorithm: "SHA-512", status: "approved", note: "FIPS 180-4." },
  { algorithm: "ChaCha20-Poly1305", status: "not-implemented",
    note: "Not in WebCrypto; no audited offline library in this repo." },
  { algorithm: "Argon2id", status: "not-implemented",
    note: "Not in WebCrypto; PBKDF2-HMAC-SHA256 is used instead." },
  { algorithm: "ML-KEM", status: "not-implemented",
    note: "FIPS 203; readiness assessment only, not in browser build." },
  { algorithm: "ML-DSA", status: "not-implemented",
    note: "FIPS 204; readiness assessment only, not in browser build." },
  { algorithm: "SLH-DSA", status: "not-implemented",
    note: "FIPS 205; readiness assessment only, not in browser build." },
  { algorithm: "MD5", status: "blocked",
    note: "Broken collision resistance; never for new use." },
  { algorithm: "SHA-1", status: "blocked",
    note: "Deprecated; only legacy TOTP HMAC-SHA1 (RFC 6238) remains." },
  { algorithm: "DES", status: "blocked", note: "56-bit key; broken." },
  { algorithm: "3DES", status: "blocked", note: "Deprecated by NIST." },
  { algorithm: "RC4", status: "blocked", note: "Broken stream cipher." },
  { algorithm: "AES-ECB", status: "blocked",
    note: "Leaks plaintext structure; no authentication." },
  { algorithm: "RSA-1024", status: "blocked",
    note: "Below minimum key size (2048)." },
];
export function algorithmStatus(algorithm: string): AlgorithmStatus {
  const entry = ALGORITHM_POLICY.find((e) => e.algorithm === algorithm);
  return entry ? entry.status : "blocked";
}
export function assertAlgorithmApproved(algorithm: string): void {
  const status = algorithmStatus(algorithm);
  if (status !== "approved") {
    throw new Error(`algorithm-not-approved:${algorithm}:${status}`);
  }
}

/* ---------------- AES-256-GCM envelope ---------------- */

export interface CryptoEnvelope {
  product: "SafePhone BD";
  kind: "encrypted-envelope";
  version: number;
  alg: string;
  keyId: string;
  nonce: string;        // base64, 12 bytes, unique per message
  ciphertext: string;   // base64, includes GCM tag
  aad?: string;         // user additional authenticated data label
  kdf?: { name: "PBKDF2-HMAC-SHA256"; iterations: number; salt: string };
}
function envelopeAad(env: {
  version: number; alg: string; keyId: string; aad?: string;
}): Uint8Array {
  return utf8([
    "SafePhone BD", "encrypted-envelope", String(env.version),
    env.alg, env.keyId, env.aad ?? "",
  ].join("|"));
}
export async function generateAesKey(): Promise<CryptoKey> {
  return subtle().generateKey(
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
export async function aesGcmEncrypt(
  key: CryptoKey, keyId: string, plaintext: string,
  opts: { aad?: string } = {},
): Promise<CryptoEnvelope> {
  const data = utf8(plaintext);
  if (data.length > CRYPTO_LIMITS.maxTextBytes) {
    throw new Error("plaintext-too-large");
  }
  const nonce = secureRandomBytes(12);
  const env: CryptoEnvelope = {
    product: "SafePhone BD", kind: "encrypted-envelope",
    version: ENVELOPE_VERSION, alg: "AES-256-GCM", keyId,
    nonce: bytesToBase64(nonce), ciphertext: "",
    ...(opts.aad ? { aad: opts.aad } : {}),
  };
  const cipher = await subtle().encrypt({
    name: "AES-GCM", iv: nonce as BufferSource,
    additionalData: envelopeAad(env) as BufferSource,
  }, key, data as BufferSource);
  env.ciphertext = bytesToBase64(new Uint8Array(cipher));
  return env;
}
export function parseEnvelope(text: string): CryptoEnvelope {
  let raw: unknown;
  try { raw = JSON.parse(text); } catch {
    throw new Error("envelope-malformed-json");
  }
  if (!raw || typeof raw !== "object") {
    throw new Error("envelope-malformed");
  }
  const env = raw as Partial<CryptoEnvelope>;
  if (env.product !== "SafePhone BD"
    || env.kind !== "encrypted-envelope") {
    throw new Error("envelope-kind-mismatch");
  }
  if (env.version !== ENVELOPE_VERSION) {
    throw new Error(`envelope-version-unsupported:${String(env.version)}`);
  }
  // Downgrade protection: only approved algorithms are accepted.
  if (env.alg !== "AES-256-GCM"
    && env.alg !== "PBKDF2-HMAC-SHA256+AES-256-GCM") {
    throw new Error(`envelope-algorithm-rejected:${String(env.alg)}`);
  }
  if (typeof env.keyId !== "string" || !env.keyId
    || typeof env.nonce !== "string"
    || typeof env.ciphertext !== "string") {
    throw new Error("envelope-fields-missing");
  }
  const nonce = base64ToBytes(env.nonce);
  if (nonce.length !== 12) throw new Error("envelope-nonce-invalid");
  const ciphertext = base64ToBytes(env.ciphertext);
  if (ciphertext.length < 17
    || ciphertext.length > CRYPTO_LIMITS.maxTextBytes + 16) {
    throw new Error("envelope-ciphertext-invalid");
  }
  return env as CryptoEnvelope;
}
/** Decrypts or throws a clean error — never returns partial
 * plaintext; a tag failure reveals nothing about the content. */
export async function aesGcmDecrypt(
  key: CryptoKey, envelope: CryptoEnvelope,
): Promise<string> {
  if (envelope.alg !== "AES-256-GCM") {
    throw new Error(`envelope-algorithm-rejected:${envelope.alg}`);
  }
  let plain: ArrayBuffer;
  try {
    plain = await subtle().decrypt({
      name: "AES-GCM",
      iv: base64ToBytes(envelope.nonce) as BufferSource,
      additionalData: envelopeAad(envelope) as BufferSource,
    }, key, base64ToBytes(envelope.ciphertext) as BufferSource);
  } catch {
    throw new Error("decryption-failed");
  }
  return fromUtf8(new Uint8Array(plain));
}

/* ---------------- password-based encryption ---------------- */

export async function passwordEncrypt(
  password: string, plaintext: string,
  opts: { iterations?: number; aad?: string } = {},
): Promise<CryptoEnvelope> {
  if (password.length < 10) throw new Error("password-too-short");
  const iterations = opts.iterations ?? PBKDF2_DEFAULT_ITERATIONS;
  const salt = secureRandomBytes(16);
  const keyBytes = await pbkdf2Bytes({ password, salt, iterations });
  const key = await subtle().importKey(
    "raw", keyBytes as BufferSource, "AES-GCM", false,
    ["encrypt", "decrypt"]);
  if (utf8(plaintext).length > CRYPTO_LIMITS.maxTextBytes) {
    throw new Error("plaintext-too-large");
  }
  const nonce = secureRandomBytes(12);
  const env: CryptoEnvelope = {
    product: "SafePhone BD", kind: "encrypted-envelope",
    version: ENVELOPE_VERSION,
    alg: "PBKDF2-HMAC-SHA256+AES-256-GCM", keyId: "password",
    nonce: bytesToBase64(nonce), ciphertext: "",
    ...(opts.aad ? { aad: opts.aad } : {}),
    kdf: {
      name: "PBKDF2-HMAC-SHA256", iterations,
      salt: bytesToBase64(salt),
    },
  };
  const cipher = await subtle().encrypt({
    name: "AES-GCM", iv: nonce as BufferSource,
    additionalData: envelopeAad(env) as BufferSource,
  }, key, utf8(plaintext) as BufferSource);
  env.ciphertext = bytesToBase64(new Uint8Array(cipher));
  return env;
}
export async function passwordDecrypt(
  password: string, envelope: CryptoEnvelope,
): Promise<string> {
  if (envelope.alg !== "PBKDF2-HMAC-SHA256+AES-256-GCM"
    || !envelope.kdf || envelope.kdf.name !== "PBKDF2-HMAC-SHA256") {
    throw new Error("envelope-kdf-missing");
  }
  // Downgrade protection: weak KDF parameters are refused even if
  // the envelope was produced elsewhere.
  if (envelope.kdf.iterations < PBKDF2_MIN_ITERATIONS) {
    throw new Error("pbkdf2-iterations-below-policy");
  }
  const salt = base64ToBytes(envelope.kdf.salt);
  if (salt.length < 16) throw new Error("envelope-salt-invalid");
  const keyBytes = await pbkdf2Bytes({
    password, salt, iterations: envelope.kdf.iterations,
  });
  const key = await subtle().importKey(
    "raw", keyBytes as BufferSource, "AES-GCM", false,
    ["encrypt", "decrypt"]);
  let plain: ArrayBuffer;
  try {
    plain = await subtle().decrypt({
      name: "AES-GCM",
      iv: base64ToBytes(envelope.nonce) as BufferSource,
      additionalData: envelopeAad(envelope) as BufferSource,
    }, key, base64ToBytes(envelope.ciphertext) as BufferSource);
  } catch {
    throw new Error("decryption-failed");
  }
  return fromUtf8(new Uint8Array(plain));
}

/* ---------------- signatures (ECDSA P-256 / Ed25519) ---------------- */

export interface SigningKeyPair {
  privateKey: CryptoKey; publicKey: CryptoKey;
  algorithm: "ECDSA-P256-SHA256" | "Ed25519";
  publicKeySpki: string;      // base64 SPKI (public material only)
  fingerprint: string;        // SHA-256 hex of SPKI
}
async function describePublicKey(
  publicKey: CryptoKey,
  algorithm: SigningKeyPair["algorithm"],
  privateKey: CryptoKey,
): Promise<SigningKeyPair> {
  const spki = new Uint8Array(
    await subtle().exportKey("spki", publicKey));
  return {
    privateKey, publicKey, algorithm,
    publicKeySpki: bytesToBase64(spki),
    fingerprint: await hashBytes("SHA-256", spki),
  };
}
export async function generateEcdsaKeyPair(): Promise<SigningKeyPair> {
  const pair = await subtle().generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  return describePublicKey(pair.publicKey, "ECDSA-P256-SHA256",
    pair.privateKey);
}
let ed25519Probe: Promise<boolean> | null = null;
/** Real capability detection: tries an actual key generation. */
export function ed25519Supported(): Promise<boolean> {
  if (!ed25519Probe) {
    ed25519Probe = (async () => {
      try {
        await subtle().generateKey(
          { name: "Ed25519" }, false, ["sign", "verify"]);
        return true;
      } catch { return false; }
    })();
  }
  return ed25519Probe;
}
export async function generateEd25519KeyPair(): Promise<SigningKeyPair> {
  if (!(await ed25519Supported())) {
    throw new Error("ed25519-unsupported-on-this-platform");
  }
  const pair = await subtle().generateKey(
    { name: "Ed25519" }, false, ["sign", "verify"]);
  return describePublicKey(pair.publicKey, "Ed25519", pair.privateKey);
}
function signAlgorithm(
  algorithm: SigningKeyPair["algorithm"],
): AlgorithmIdentifier | EcdsaParams {
  return algorithm === "Ed25519"
    ? { name: "Ed25519" }
    : { name: "ECDSA", hash: "SHA-256" };
}
export async function signText(
  pair: SigningKeyPair, text: string,
): Promise<string> {
  const signature = await subtle().sign(
    signAlgorithm(pair.algorithm), pair.privateKey,
    utf8(text) as BufferSource);
  return bytesToBase64(new Uint8Array(signature));
}
export async function verifyTextWithSpki(opts: {
  algorithm: SigningKeyPair["algorithm"]; publicKeySpki: string;
  signature: string; text: string;
}): Promise<boolean> {
  try {
    const key = await subtle().importKey(
      "spki", base64ToBytes(opts.publicKeySpki) as BufferSource,
      opts.algorithm === "Ed25519"
        ? { name: "Ed25519" }
        : { name: "ECDSA", namedCurve: "P-256" },
      false, ["verify"]);
    return await subtle().verify(
      signAlgorithm(opts.algorithm), key,
      base64ToBytes(opts.signature) as BufferSource,
      utf8(opts.text) as BufferSource);
  } catch { return false; }
}
/** Phase 20 plugin format: raw 32-byte Ed25519 public key and
 * signature, both base64, over the canonical payload string. */
export async function verifyEd25519Raw(opts: {
  publicKey: string; signature: string; payload: string;
}): Promise<"verified" | "invalid" | "unsupported"> {
  if (!(await ed25519Supported())) return "unsupported";
  try {
    const key = await subtle().importKey(
      "raw", base64ToBytes(opts.publicKey) as BufferSource,
      { name: "Ed25519" }, false, ["verify"]);
    const ok = await subtle().verify(
      { name: "Ed25519" }, key,
      base64ToBytes(opts.signature) as BufferSource,
      utf8(opts.payload) as BufferSource);
    return ok ? "verified" : "invalid";
  } catch { return "invalid"; }
}

/* ---------------- key management ---------------- */

export type KeyPurpose = "encrypt" | "sign" | "auth";
export type KeyStatus = "active" | "rotated" | "revoked";
export interface KeyRecord {
  id: string; label: string; purpose: KeyPurpose;
  algorithm: string; version: number; status: KeyStatus;
  createdAt: string; expiresAt: string | null;
  usageCount: number; trusted: boolean;
  publicKeySpki: string | null; fingerprint: string | null;
  extractable: false;
}
interface StoredKey {
  record: KeyRecord;
  key: CryptoKey | null;          // AES key or private key
  publicKey: CryptoKey | null;
}
export interface CryptoAuditEntry {
  at: string; action: string; keyId: string; detail: string;
}

export class CryptoKeyStore {
  private keys = new Map<string, StoredKey>();
  audit: CryptoAuditEntry[] = [];
  policy = { rotationDays: 365, requireTrustedForVerify: false };
  /** "indexeddb" when keys were loaded/saved as CryptoKey objects,
   * otherwise "session" (keys vanish on reload — stated in UI). */
  storageMode: "indexeddb" | "session" = "session";

  private log(action: string, keyId: string, detail: string): void {
    this.audit.push({
      at: new Date().toISOString(), action, keyId, detail,
    });
    if (this.audit.length > CRYPTO_LIMITS.maxAudit) {
      this.audit.splice(0, this.audit.length - CRYPTO_LIMITS.maxAudit);
    }
  }
  list(): KeyRecord[] {
    return [...this.keys.values()].map((k) => ({ ...k.record }));
  }
  record(id: string): KeyRecord {
    const stored = this.keys.get(id);
    if (!stored) throw new Error("unknown-key");
    return { ...stored.record };
  }
  private stored(id: string): StoredKey {
    const stored = this.keys.get(id);
    if (!stored) throw new Error("unknown-key");
    return stored;
  }
  private newId(prefix: string): string {
    return `${prefix}-${bytesToHex(secureRandomBytes(6))}`;
  }
  private checkCapacity(): void {
    if (this.keys.size >= CRYPTO_LIMITS.maxKeys) {
      throw new Error("key-limit-reached");
    }
  }
  private expiry(opts: { expiresAt?: string | null }): string | null {
    if (opts.expiresAt !== undefined) return opts.expiresAt;
    return new Date(Date.now()
      + this.policy.rotationDays * 86_400_000).toISOString();
  }
  private assertUsable(
    stored: StoredKey, use: "encrypt" | "decrypt" | "sign",
    now = Date.now(),
  ): void {
    const { record } = stored;
    if (record.status === "revoked") throw new Error("key-revoked");
    if (record.status === "rotated" && use !== "decrypt") {
      throw new Error("key-rotated-decrypt-only");
    }
    if (record.expiresAt && Date.parse(record.expiresAt) <= now
      && use !== "decrypt") {
      throw new Error("key-expired");
    }
    if (!stored.key) throw new Error("key-material-unavailable");
  }

  async generateEncryptionKey(
    label: string, opts: { expiresAt?: string | null } = {},
  ): Promise<KeyRecord> {
    this.checkCapacity();
    const id = this.newId("enc");
    const record: KeyRecord = {
      id, label: label || id, purpose: "encrypt",
      algorithm: "AES-256-GCM", version: 1, status: "active",
      createdAt: new Date().toISOString(),
      expiresAt: this.expiry(opts), usageCount: 0, trusted: true,
      publicKeySpki: null, fingerprint: null, extractable: false,
    };
    this.keys.set(id, {
      record, key: await generateAesKey(), publicKey: null,
    });
    this.log("key-generated", id, "AES-256-GCM encryption key");
    return { ...record };
  }
  async generateSigningKey(
    label: string,
    opts: { algorithm?: "ECDSA-P256-SHA256" | "Ed25519";
      expiresAt?: string | null } = {},
  ): Promise<KeyRecord> {
    this.checkCapacity();
    const algorithm = opts.algorithm ?? "ECDSA-P256-SHA256";
    assertAlgorithmApproved(algorithm);
    const pair = algorithm === "Ed25519"
      ? await generateEd25519KeyPair()
      : await generateEcdsaKeyPair();
    const id = this.newId("sig");
    const record: KeyRecord = {
      id, label: label || id, purpose: "sign", algorithm,
      version: 1, status: "active",
      createdAt: new Date().toISOString(),
      expiresAt: this.expiry(opts), usageCount: 0, trusted: true,
      publicKeySpki: pair.publicKeySpki,
      fingerprint: pair.fingerprint, extractable: false,
    };
    this.keys.set(id, {
      record, key: pair.privateKey, publicKey: pair.publicKey,
    });
    this.log("key-generated", id, `${algorithm} signing key`);
    return { ...record };
  }
  /** Import a public key for verification/trust decisions only. */
  async importTrustedPublicKey(opts: {
    label: string; algorithm: "ECDSA-P256-SHA256" | "Ed25519";
    publicKeySpki: string;
  }): Promise<KeyRecord> {
    this.checkCapacity();
    const spki = base64ToBytes(opts.publicKeySpki);
    // Validate it really imports before recording trust.
    const publicKey = await subtle().importKey(
      "spki", spki as BufferSource,
      opts.algorithm === "Ed25519"
        ? { name: "Ed25519" }
        : { name: "ECDSA", namedCurve: "P-256" },
      false, ["verify"]);
    const id = this.newId("pub");
    const record: KeyRecord = {
      id, label: opts.label || id, purpose: "auth",
      algorithm: opts.algorithm, version: 1, status: "active",
      createdAt: new Date().toISOString(), expiresAt: null,
      usageCount: 0, trusted: true,
      publicKeySpki: opts.publicKeySpki,
      fingerprint: await hashBytes("SHA-256", spki),
      extractable: false,
    };
    this.keys.set(id, { record, key: null, publicKey });
    this.log("public-key-imported", id, opts.algorithm);
    return { ...record };
  }
  async encryptWithKey(
    id: string, plaintext: string, opts: { aad?: string } = {},
  ): Promise<CryptoEnvelope> {
    const stored = this.stored(id);
    if (stored.record.purpose !== "encrypt") {
      throw new Error("key-purpose-mismatch");
    }
    this.assertUsable(stored, "encrypt");
    const env = await aesGcmEncrypt(
      stored.key as CryptoKey, id, plaintext, opts);
    stored.record.usageCount++;
    this.log("encrypt", id, "AES-256-GCM envelope created");
    return env;
  }
  async decryptWithKey(
    id: string, envelope: CryptoEnvelope,
  ): Promise<string> {
    const stored = this.stored(id);
    if (envelope.keyId !== id) throw new Error("envelope-key-mismatch");
    this.assertUsable(stored, "decrypt");
    const plain = await aesGcmDecrypt(stored.key as CryptoKey, envelope);
    stored.record.usageCount++;
    this.log("decrypt", id, "AES-256-GCM envelope opened");
    return plain;
  }
  async signWithKey(id: string, text: string): Promise<string> {
    const stored = this.stored(id);
    if (stored.record.purpose !== "sign" || !stored.publicKey) {
      throw new Error("key-purpose-mismatch");
    }
    this.assertUsable(stored, "sign");
    const signature = await signText({
      privateKey: stored.key as CryptoKey,
      publicKey: stored.publicKey,
      algorithm: stored.record.algorithm as SigningKeyPair["algorithm"],
      publicKeySpki: stored.record.publicKeySpki ?? "",
      fingerprint: stored.record.fingerprint ?? "",
    }, text);
    stored.record.usageCount++;
    this.log("sign", id, stored.record.algorithm);
    return signature;
  }
  /** Rotation: new version for new work; old key decrypt-only
   * (encryption) or verify-only history (signing: status rotated,
   * signing blocked, past signatures still verify). */
  async rotateKey(id: string): Promise<KeyRecord> {
    const old = this.stored(id);
    if (old.record.status === "revoked") throw new Error("key-revoked");
    const fresh = old.record.purpose === "encrypt"
      ? await this.generateEncryptionKey(old.record.label)
      : await this.generateSigningKey(old.record.label, {
        algorithm: old.record.algorithm as
          "ECDSA-P256-SHA256" | "Ed25519",
      });
    const freshStored = this.stored(fresh.id);
    freshStored.record.version = old.record.version + 1;
    old.record.status = "rotated";
    this.log("key-rotated", id, `superseded by ${fresh.id}`);
    return { ...freshStored.record };
  }
  revokeKey(id: string): void {
    const stored = this.stored(id);
    stored.record.status = "revoked";
    this.log("key-revoked", id, "all use blocked");
  }
  deleteKey(id: string): void {
    this.stored(id);
    this.keys.delete(id);
    this.log("key-deleted", id, "key material dropped");
  }
  setTrusted(id: string, trusted: boolean): void {
    const stored = this.stored(id);
    stored.record.trusted = trusted;
    this.log(trusted ? "key-trusted" : "key-untrusted", id, "");
  }
  exportPublicKey(id: string): string {
    const stored = this.stored(id);
    if (!stored.record.publicKeySpki) {
      throw new Error("no-public-key-for-this-key");
    }
    return stored.record.publicKeySpki;
  }
  /** Private/symmetric key export is refused by design: keys are
   * non-extractable, so there is nothing safe to export. */
  exportPrivateKey(_id: string): never {
    throw new Error("private-key-export-refused-non-extractable");
  }
  isFingerprintTrusted(fingerprint: string | null): boolean {
    if (!fingerprint) return false;
    return [...this.keys.values()].some((k) =>
      k.record.fingerprint === fingerprint && k.record.trusted
      && k.record.status !== "revoked");
  }
  /** Metadata only — safe to serialize; contains no key material. */
  serializeMetadata(): string {
    return JSON.stringify({
      product: "SafePhone BD", kind: "crypto-key-registry",
      version: 1, keys: this.list(), policy: this.policy,
    });
  }
  summary(): {
    keys: number; active: number; rotated: number; revoked: number;
    storageMode: string;
  } {
    const all = this.list();
    return {
      keys: all.length,
      active: all.filter((k) => k.status === "active").length,
      rotated: all.filter((k) => k.status === "rotated").length,
      revoked: all.filter((k) => k.status === "revoked").length,
      storageMode: this.storageMode,
    };
  }

  /* IndexedDB persistence of CryptoKey objects (browser only).
   * Key material is never serialized by this code; the browser
   * stores the opaque CryptoKey. Unavailable -> session-only. */
  async persistToIndexedDb(): Promise<boolean> {
    if (typeof indexedDB === "undefined") return false;
    const entries = [...this.keys.entries()];
    await idbTransaction("readwrite", (store) => {
      store.clear();
      for (const [id, stored] of entries) {
        store.put({
          record: stored.record, key: stored.key,
          publicKey: stored.publicKey,
        }, id);
      }
    });
    this.storageMode = "indexeddb";
    this.log("keys-persisted", "", "IndexedDB CryptoKey storage");
    return true;
  }
  async loadFromIndexedDb(): Promise<boolean> {
    if (typeof indexedDB === "undefined") return false;
    const rows = await idbReadAll();
    for (const row of rows) {
      const stored = row as StoredKey;
      if (stored?.record?.id) this.keys.set(stored.record.id, stored);
    }
    if (rows.length) this.storageMode = "indexeddb";
    return rows.length > 0;
  }
}
function idbOpen(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("safephone-bd-crypto", 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore("keys");
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}
async function idbTransaction(
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => void,
): Promise<void> {
  const db = await idbOpen();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction("keys", mode);
    run(tx.objectStore("keys"));
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}
async function idbReadAll(): Promise<unknown[]> {
  const db = await idbOpen();
  const rows = await new Promise<unknown[]>((resolve, reject) => {
    const request = db.transaction("keys", "readonly")
      .objectStore("keys").getAll();
    request.onsuccess = () => resolve(request.result as unknown[]);
    request.onerror = () => reject(request.error);
  });
  db.close();
  return rows;
}

/* ---------------- signed manifests & verification ---------------- */

export interface SignedManifest {
  manifest: Record<string, unknown>;
  signature: {
    algorithm: string; keyId: string;
    publicKeySpki: string; fingerprint: string;
    value: string; signedAt: string;
  };
}
export interface SignatureVerdict {
  mathematicallyValid: boolean;
  keyTrusted: boolean;
  algorithm: string; keyId: string; fingerprint: string;
  reason: string;
}
export async function signManifest(
  store: CryptoKeyStore, keyId: string,
  manifest: Record<string, unknown>,
): Promise<SignedManifest> {
  const record = store.record(keyId);
  const payload = canonicalJson(manifest);
  const value = await store.signWithKey(keyId, payload);
  return {
    manifest,
    signature: {
      algorithm: record.algorithm, keyId,
      publicKeySpki: record.publicKeySpki ?? "",
      fingerprint: record.fingerprint ?? "",
      value, signedAt: new Date().toISOString(),
    },
  };
}
/** Mathematical validity and key trust are reported separately:
 * a valid signature from an untrusted key is NOT trusted. */
export async function verifySignedManifest(
  signed: SignedManifest, store?: CryptoKeyStore,
): Promise<SignatureVerdict> {
  const sig = signed?.signature;
  if (!signed || typeof signed.manifest !== "object" || !sig
    || typeof sig.value !== "string"
    || typeof sig.publicKeySpki !== "string") {
    return {
      mathematicallyValid: false, keyTrusted: false,
      algorithm: "", keyId: "", fingerprint: "",
      reason: "malformed-signed-manifest",
    };
  }
  if (sig.algorithm !== "ECDSA-P256-SHA256"
    && sig.algorithm !== "Ed25519") {
    return {
      mathematicallyValid: false, keyTrusted: false,
      algorithm: sig.algorithm, keyId: sig.keyId ?? "",
      fingerprint: sig.fingerprint ?? "",
      reason: "signature-algorithm-rejected",
    };
  }
  const fingerprint = await hashBytes(
    "SHA-256", base64ToBytes(sig.publicKeySpki)).catch(() => "");
  const mathematicallyValid = fingerprint !== ""
    && fingerprint === sig.fingerprint
    && await verifyTextWithSpki({
      algorithm: sig.algorithm, publicKeySpki: sig.publicKeySpki,
      signature: sig.value, text: canonicalJson(signed.manifest),
    });
  const keyTrusted = mathematicallyValid
    && (store ? store.isFingerprintTrusted(fingerprint) : false);
  return {
    mathematicallyValid, keyTrusted,
    algorithm: sig.algorithm, keyId: sig.keyId,
    fingerprint,
    reason: !mathematicallyValid
      ? "signature-invalid-or-manifest-tampered"
      : keyTrusted ? "valid-and-trusted" : "valid-but-key-not-trusted",
  };
}
/** Phase 18 evidence hash-manifest (JSON) signing. The original
 * evidence is never touched; only the manifest is signed. */
export async function signEvidenceManifest(
  store: CryptoKeyStore, keyId: string, manifestJson: string,
): Promise<SignedManifest> {
  let manifest: unknown;
  try { manifest = JSON.parse(manifestJson); } catch {
    throw new Error("evidence-manifest-malformed-json");
  }
  if (!manifest || typeof manifest !== "object"
    || (manifest as { kind?: string }).kind !== "hash-manifest") {
    throw new Error("evidence-manifest-kind-mismatch");
  }
  return signManifest(
    store, keyId, manifest as Record<string, unknown>);
}
/** SHA256SUMS-style release manifest parsing + signing. */
export function parseSha256Sums(
  text: string,
): { sha256: string; filename: string }[] {
  const entries: { sha256: string; filename: string }[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const match = /^([0-9a-f]{64})\s+\*?(.+)$/i.exec(trimmed);
    if (!match) throw new Error(`sha256sums-line-invalid:${trimmed.slice(0, 40)}`);
    entries.push({
      sha256: match[1].toLowerCase(), filename: match[2].trim(),
    });
    if (entries.length > CRYPTO_LIMITS.maxManifestEntries) {
      throw new Error("sha256sums-too-many-entries");
    }
  }
  if (!entries.length) throw new Error("sha256sums-empty");
  return entries;
}
export async function signReleaseManifest(
  store: CryptoKeyStore, keyId: string, sumsText: string,
): Promise<SignedManifest> {
  const entries = parseSha256Sums(sumsText);
  return signManifest(store, keyId, {
    product: "SafePhone BD", kind: "release-hash-manifest",
    version: "2.0.0", generatedAtUtc: new Date().toISOString(),
    entries,
  });
}
/** Phase 20 plugin package signature verification with trust
 * separation (payload = plugins.canonicalSignaturePayload). */
export async function verifyPluginSignature(opts: {
  payload: string; publicKey: string; signature: string;
  store?: CryptoKeyStore;
}): Promise<SignatureVerdict & { status: string }> {
  const status = await verifyEd25519Raw(opts);
  let fingerprint = "";
  try {
    fingerprint = await hashBytes(
      "SHA-256", base64ToBytes(opts.publicKey));
  } catch { /* malformed key: fingerprint stays empty */ }
  const mathematicallyValid = status === "verified";
  const keyTrusted = mathematicallyValid
    && (opts.store
      ? opts.store.isFingerprintTrusted(fingerprint) : false);
  return {
    status, mathematicallyValid, keyTrusted,
    algorithm: "Ed25519", keyId: "plugin", fingerprint,
    reason: status === "unsupported"
      ? "ed25519-unsupported-on-this-platform"
      : !mathematicallyValid ? "signature-invalid"
      : keyTrusted ? "valid-and-trusted" : "valid-but-key-not-trusted",
  };
}

/* ---------------- cryptographic audit engine ---------------- */

export interface CryptoAuditFinding {
  ruleId: string; severity: "critical" | "high" | "medium" | "low";
  confidence: "confirmed" | "heuristic";
  line: number; evidence: string; remediation: string;
}
function redactEvidence(line: string): string {
  return line.trim().slice(0, 120)
    .replace(/(["'])[^"']{8,}\1/g, "$1[redacted]$1");
}
const AUDIT_RULES: {
  ruleId: string; severity: CryptoAuditFinding["severity"];
  confidence: CryptoAuditFinding["confidence"];
  pattern: RegExp; remediation: string;
}[] = [
  { ruleId: "CRY-001", severity: "high", confidence: "confirmed",
    pattern: /\b(md5|createHash\(["']md5|MessageDigest\.getInstance\(["']MD5|hashlib\.md5)/i,
    remediation: "Replace MD5 with SHA-256 or stronger." },
  { ruleId: "CRY-002", severity: "medium", confidence: "confirmed",
    pattern: /\b(sha-?1|createHash\(["']sha1|hashlib\.sha1)/i,
    remediation: "Replace SHA-1 with SHA-256 (legacy TOTP HMAC-SHA1 excepted)." },
  { ruleId: "CRY-003", severity: "critical", confidence: "confirmed",
    pattern: /\b(DES|3DES|TripleDES|DESede)\b/,
    remediation: "Replace DES/3DES with AES-256-GCM." },
  { ruleId: "CRY-004", severity: "critical", confidence: "confirmed",
    pattern: /\bRC4\b|ARCFOUR/i,
    remediation: "Replace RC4 with AES-256-GCM." },
  { ruleId: "CRY-005", severity: "high", confidence: "confirmed",
    pattern: /ECB|AES\/ECB/i,
    remediation: "ECB leaks structure; use AES-256-GCM." },
  { ruleId: "CRY-006", severity: "high", confidence: "heuristic",
    pattern: /Math\.random\s*\(/,
    remediation: "Math.random is not cryptographic; use crypto.getRandomValues for security values." },
  { ruleId: "CRY-007", severity: "critical", confidence: "heuristic",
    pattern: /\b(password|passwd|secret|api[_-]?key|private[_-]?key|token)\s*[:=]\s*["'][^"']{8,}["']/i,
    remediation: "Possible hardcoded secret; move to platform secure storage and rotate it." },
  { ruleId: "CRY-008", severity: "high", confidence: "confirmed",
    pattern: /\b(RSA|rsa)[^\n]{0,40}\b(512|1024)\b|key_?size\s*[:=]\s*(512|1024)\b|modulusLength\s*:\s*(512|1024)\b/i,
    remediation: "RSA keys below 2048 bits are below policy minimum." },
  { ruleId: "CRY-010", severity: "medium", confidence: "heuristic",
    pattern: /AES\/CBC|aes-256-cbc|AES-CBC/i,
    remediation: "CBC has no authentication tag; prefer AES-256-GCM or add encrypt-then-MAC." },
  { ruleId: "CRY-011", severity: "high", confidence: "heuristic",
    pattern: /\b(iv|nonce)\s*[:=]\s*["'][0-9a-fA-F]{16,}["']|\b(iv|nonce)\s*[:=]\s*new Uint8Array\(\s*12\s*\)/,
    remediation: "Possible fixed/reused IV or nonce; generate a unique random nonce per message." },
  { ruleId: "CRY-012", severity: "critical", confidence: "confirmed",
    pattern: /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)/,
    remediation: "TLS certificate verification is disabled; enable it." },
  { ruleId: "CRY-013", severity: "critical", confidence: "confirmed",
    pattern: /\b(alg|algorithm)\s*[:=]\s*["']none["']/i,
    remediation: "JWT alg=none must be rejected." },
  { ruleId: "CRY-014", severity: "medium", confidence: "heuristic",
    pattern: /\bEC\b[^\n]{0,30}\b(secp192|prime192|secp224)\b|namedCurve\s*:\s*["']P-192["']/i,
    remediation: "Use P-256 or stronger curves." },
];
export function auditCryptoCode(text: string): CryptoAuditFinding[] {
  if (text.length > CRYPTO_LIMITS.maxAuditInputChars) {
    throw new Error("audit-input-too-large");
  }
  const findings: CryptoAuditFinding[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, index) => {
    for (const rule of AUDIT_RULES) {
      if (rule.pattern.test(line)) {
        findings.push({
          ruleId: rule.ruleId, severity: rule.severity,
          confidence: rule.confidence, line: index + 1,
          evidence: redactEvidence(line),
          remediation: rule.remediation,
        });
      }
    }
    // CRY-009: weak PBKDF2 iteration count near a pbkdf2 mention.
    if (/pbkdf2/i.test(line)) {
      const numbers = line.match(/\b\d{3,7}\b/g) ?? [];
      for (const raw of numbers) {
        const value = Number(raw);
        if (value >= 100 && value < PBKDF2_MIN_ITERATIONS) {
          findings.push({
            ruleId: "CRY-009", severity: "high",
            confidence: "heuristic", line: index + 1,
            evidence: redactEvidence(line),
            remediation: `PBKDF2 iterations below policy minimum ${PBKDF2_MIN_ITERATIONS}; use ${PBKDF2_DEFAULT_ITERATIONS}.`,
          });
          break;
        }
      }
    }
  });
  return findings;
}
/** Audit the store's own registry against policy. */
export function auditKeyRegistry(
  store: CryptoKeyStore, now = Date.now(),
): CryptoAuditFinding[] {
  const findings: CryptoAuditFinding[] = [];
  for (const record of store.list()) {
    if (algorithmStatus(record.algorithm) !== "approved") {
      findings.push({
        ruleId: "CRY-020", severity: "high", confidence: "confirmed",
        line: 0, evidence: `${record.id} ${record.algorithm}`,
        remediation: "Key uses a non-approved algorithm; rotate.",
      });
    }
    if (record.status === "active" && record.expiresAt
      && Date.parse(record.expiresAt) <= now) {
      findings.push({
        ruleId: "CRY-021", severity: "medium", confidence: "confirmed",
        line: 0, evidence: `${record.id} expired ${record.expiresAt}`,
        remediation: "Rotate the expired key.",
      });
    }
  }
  return findings;
}

/* ---------------- post-quantum readiness (assessment only) ---------------- */

export interface PqcParameterSet {
  name: string; publicKeyBytes: number; secretKeyBytes: number;
  outputBytes: number; outputLabel: string; category: string;
}
export interface PqcAlgorithm {
  algorithm: string; standard: string; kind: string;
  status: "not-implemented";
  parameterSets: PqcParameterSet[];
  libraryCandidates: string[]; notes: string;
}
/** Sizes are from FIPS 203/204/205. Nothing here is implemented in
 * the browser build; this is a migration-readiness assessment. */
export const PQC_READINESS: PqcAlgorithm[] = [
  {
    algorithm: "ML-KEM", standard: "FIPS 203",
    kind: "key encapsulation", status: "not-implemented",
    parameterSets: [
      { name: "ML-KEM-512", publicKeyBytes: 800,
        secretKeyBytes: 1632, outputBytes: 768,
        outputLabel: "ciphertext", category: "1" },
      { name: "ML-KEM-768", publicKeyBytes: 1184,
        secretKeyBytes: 2400, outputBytes: 1088,
        outputLabel: "ciphertext", category: "3" },
      { name: "ML-KEM-1024", publicKeyBytes: 1568,
        secretKeyBytes: 3168, outputBytes: 1568,
        outputLabel: "ciphertext", category: "5" },
    ],
    libraryCandidates: [
      "OpenSSL 3.5+ (ML-KEM)", "BoringSSL (X25519MLKEM768 TLS)",
      "liboqs", "RustCrypto ml-kem crate",
    ],
    notes: "WebCrypto has no ML-KEM. Hybrid X25519+ML-KEM-768 is "
      + "the deployed TLS pattern; adopting it here needs a "
      + "maintained library decision, not a custom protocol.",
  },
  {
    algorithm: "ML-DSA", standard: "FIPS 204",
    kind: "digital signature", status: "not-implemented",
    parameterSets: [
      { name: "ML-DSA-44", publicKeyBytes: 1312,
        secretKeyBytes: 2560, outputBytes: 2420,
        outputLabel: "signature", category: "2" },
      { name: "ML-DSA-65", publicKeyBytes: 1952,
        secretKeyBytes: 4032, outputBytes: 3309,
        outputLabel: "signature", category: "3" },
      { name: "ML-DSA-87", publicKeyBytes: 2592,
        secretKeyBytes: 4896, outputBytes: 4627,
        outputLabel: "signature", category: "5" },
    ],
    libraryCandidates: [
      "OpenSSL 3.5+ (ML-DSA)", "liboqs", "RustCrypto ml-dsa crate",
    ],
    notes: "Signatures are ~37-72x larger than Ed25519 (64 B); "
      + "manifest/plugin formats already carry algorithm + key "
      + "identifiers, so adding ML-DSA later is format-compatible.",
  },
  {
    algorithm: "SLH-DSA", standard: "FIPS 205",
    kind: "digital signature (hash-based)",
    status: "not-implemented",
    parameterSets: [
      { name: "SLH-DSA-128s", publicKeyBytes: 32,
        secretKeyBytes: 64, outputBytes: 7856,
        outputLabel: "signature", category: "1" },
      { name: "SLH-DSA-128f", publicKeyBytes: 32,
        secretKeyBytes: 64, outputBytes: 17088,
        outputLabel: "signature", category: "1" },
      { name: "SLH-DSA-192s", publicKeyBytes: 48,
        secretKeyBytes: 96, outputBytes: 16224,
        outputLabel: "signature", category: "3" },
      { name: "SLH-DSA-256s", publicKeyBytes: 64,
        secretKeyBytes: 128, outputBytes: 29792,
        outputLabel: "signature", category: "5" },
    ],
    libraryCandidates: ["OpenSSL 3.5+ (SLH-DSA)", "liboqs"],
    notes: "Conservative hash-based fallback; very large "
      + "signatures make it a poor fit for plugin packages.",
  },
];
export const PQC_MIGRATION_ROADMAP: string[] = [
  "Envelope and signature formats are algorithm-agile (alg + keyId + version) with downgrade rejection, so PQC algorithms can be added without breaking existing data.",
  "Do not invent a hybrid protocol: if hybrid key establishment is adopted, use a standardized construction (e.g. TLS X25519MLKEM768) through a maintained library.",
  "Candidate path: Rust core gains an audited ML-KEM/ML-DSA crate first (native + WASM), benchmarked on ARM64, before any web UI claims.",
  "Android: evaluate Conscrypt/BoringSSL PQC availability on the target device; no hardware attestation is claimed.",
  "Until then the application is not quantum-safe and must not be labelled as such.",
];

/* ---------------- benchmarks (host-measured) ---------------- */

export interface CryptoBenchmark {
  operation: string; milliseconds: number; detail: string;
}
/** Measured in the current runtime only — host/browser figures,
 * never ARM64 or phone claims. */
export async function benchmarkCrypto(): Promise<CryptoBenchmark[]> {
  const results: CryptoBenchmark[] = [];
  const measure = async (
    operation: string, detail: string,
    run: () => Promise<unknown>,
  ): Promise<void> => {
    const start = performance.now();
    await run();
    results.push({
      operation, detail,
      milliseconds: Math.round((performance.now() - start) * 100) / 100,
    });
  };
  const key = await generateAesKey();
  const oneKb = "a".repeat(1024);
  const oneMb = "a".repeat(1_048_576);
  let envKb: CryptoEnvelope | null = null;
  let envMb: CryptoEnvelope | null = null;
  await measure("AES-256-GCM encrypt", "1 KB", async () => {
    envKb = await aesGcmEncrypt(key, "bench", oneKb);
  });
  await measure("AES-256-GCM decrypt", "1 KB", async () => {
    await aesGcmDecrypt(key, envKb as CryptoEnvelope);
  });
  await measure("AES-256-GCM encrypt", "1 MB", async () => {
    envMb = await aesGcmEncrypt(key, "bench", oneMb);
  });
  await measure("AES-256-GCM decrypt", "1 MB", async () => {
    await aesGcmDecrypt(key, envMb as CryptoEnvelope);
  });
  await measure("SHA-256", "1 MB", async () => {
    await hashText("SHA-256", oneMb);
  });
  const pair = await generateEcdsaKeyPair();
  let signature = "";
  await measure("ECDSA P-256 sign", "20 iterations", async () => {
    for (let i = 0; i < 20; i++) {
      signature = await signText(pair, "benchmark payload");
    }
  });
  await measure("ECDSA P-256 verify", "20 iterations", async () => {
    for (let i = 0; i < 20; i++) {
      await verifyTextWithSpki({
        algorithm: pair.algorithm,
        publicKeySpki: pair.publicKeySpki, signature,
        text: "benchmark payload",
      });
    }
  });
  await measure("PBKDF2-HMAC-SHA256",
    `${PBKDF2_DEFAULT_ITERATIONS} iterations`, async () => {
      await pbkdf2Bytes({
        password: "benchmark-password",
        salt: secureRandomBytes(16),
        iterations: PBKDF2_DEFAULT_ITERATIONS,
      });
    });
  return results;
}

/* ---------------- report ---------------- */

export function cryptoReportData(
  store: CryptoKeyStore,
): Record<string, unknown> {
  return {
    product: "SafePhone BD", kind: "crypto-report", version: "2.0.0",
    generatedAtUtc: new Date().toISOString(),
    summary: store.summary(),
    keys: store.list().map((k) => ({
      id: k.id, label: k.label, purpose: k.purpose,
      algorithm: k.algorithm, version: k.version, status: k.status,
      createdAt: k.createdAt, expiresAt: k.expiresAt,
      usageCount: k.usageCount, trusted: k.trusted,
      fingerprint: k.fingerprint,
    })),
    algorithmPolicy: ALGORITHM_POLICY,
    pqcReadiness: PQC_READINESS.map((p) => ({
      algorithm: p.algorithm, standard: p.standard,
      status: p.status,
      parameterSets: p.parameterSets.map((s) => s.name),
    })),
    audit: store.audit.slice(-100),
    limitations: [
      "Browser-managed keys are not hardware-backed.",
      "ChaCha20-Poly1305, Argon2id and ML-KEM/ML-DSA/SLH-DSA are not implemented in the browser build.",
      "The application is not quantum-safe.",
      "Private keys are non-extractable and are never exported.",
    ],
  };
}
export function cryptoReportMarkdown(store: CryptoKeyStore): string {
  const data = cryptoReportData(store);
  const lines = [
    "# Cryptographic Security Report — SafePhone BD v2.0.0",
    "",
    `Generated: ${String(data.generatedAtUtc)} · Developer: DARK IBRAHIM`,
    "",
    "## Keys (metadata only, no key material)",
    "",
    ...store.list().map((k) =>
      `- ${k.id} ${k.label} ${k.purpose} ${k.algorithm} v${k.version} `
      + `${k.status} uses=${k.usageCount} trusted=${k.trusted}`),
    "",
    "## Algorithm policy",
    "",
    ...ALGORITHM_POLICY.map((e) =>
      `- ${e.algorithm}: ${e.status} — ${e.note}`),
    "",
    "## Post-quantum readiness (assessment only)",
    "",
    ...PQC_READINESS.map((p) =>
      `- ${p.algorithm} (${p.standard}): ${p.status}`),
    "",
    "## Limitations",
    "",
    ...(data.limitations as string[]).map((l) => `- ${l}`),
    "",
  ];
  return lines.join("\n");
}
export async function cryptoCapabilities(): Promise<{
  webCrypto: boolean; ed25519: boolean; indexedDb: boolean;
  aesGcm: boolean; ecdsaP256: boolean;
}> {
  const available = cryptoAvailable();
  return {
    webCrypto: available,
    ed25519: available ? await ed25519Supported() : false,
    indexedDb: typeof indexedDB !== "undefined",
    aesGcm: available, ecdsaP256: available,
  };
}
