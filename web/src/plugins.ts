/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { analyzeJwt } from "./api.js";
import { sha256Bytes, sha512Bytes } from "./forensics.js";
import { analyzeSource, detectLanguage } from "./source.js";
import { analyzeSupplyChain } from "./supply.js";
import { analyzeHeaders, compareHash, makeResult, redact } from "./tools.js";
import type { AnalysisResult, Finding, LocalizedText, Severity } from "./types.js";

/**
 * SafePhone BD Plugin SDK + sandboxed runtime (Phase 20).
 *
 * Security model (exact boundary, no stronger claim):
 * - First-party plugins are built into this bundle and reuse the
 *   already-verified engines. They run in-process because they are
 *   part of the app itself.
 * - Third-party plugin code NEVER runs in the main app context. It
 *   runs only inside a dedicated Web Worker created from a Blob,
 *   with a strict message protocol. The worker bootstrap removes
 *   network APIs (fetch / XMLHttpRequest / WebSocket / EventSource /
 *   importScripts / nested Worker / caches / indexedDB) before the
 *   plugin code, the page CSP restricts connect-src as a second
 *   layer, and the host enforces timeout (worker termination),
 *   input/output size caps, finding-schema validation, secret
 *   redaction and permission checks at the host boundary.
 * - This is browser Worker isolation, NOT an OS-level sandbox: a
 *   plugin can still burn CPU until the timeout kills it, and
 *   memory use cannot be hard-capped from the host. Plugins receive
 *   only the input their declared permissions allow.
 * - No silent install/update/permission expansion: unsigned or
 *   permission-expanding packages require explicit user review.
 */

export const PLUGIN_SDK_VERSION = "1.0.0";
export const PLUGIN_HOST_VERSION = "2.0.0";

export const PLUGIN_PERMISSIONS = [
  "read-input-text",
  "read-input-file",
  "report-findings",
  "storage-own",
  "log",
] as const;
export type PluginPermission = (typeof PLUGIN_PERMISSIONS)[number];

export const PLUGIN_CATEGORIES = [
  "security-scanner",
  "source-analyzer",
  "network-analyzer",
  "web-security",
  "file-analysis",
  "apk-analysis",
  "threat-intelligence",
  "developer-utility",
  "rule-pack",
  "report-export",
] as const;
export type PluginCategory = (typeof PLUGIN_CATEGORIES)[number];

export const PLUGIN_PLATFORMS = ["web", "pwa", "android", "windows", "linux", "macos"] as const;
export type PluginPlatform = (typeof PLUGIN_PLATFORMS)[number];

export const PLUGIN_LIMITS = {
  maxManifestBytes: 16 * 1024,
  maxCodeBytes: 512 * 1024,
  maxInputTextBytes: 1024 * 1024,
  maxInputFileBytes: 8 * 1024 * 1024,
  maxOutputBytes: 512 * 1024,
  maxFindings: 200,
  maxLogLines: 100,
  maxStorageValueBytes: 16 * 1024,
  defaultTimeoutMs: 10_000,
  maxTimeoutMs: 60_000,
  maxInstalled: 50,
  maxEvents: 200,
} as const;

export interface PluginManifest {
  id: string;
  name: string;
  description: string;
  author: string;
  version: string;
  category: PluginCategory;
  platforms: PluginPlatform[];
  minSafePhoneVersion: string;
  sdkVersion: string;
  permissions: PluginPermission[];
  dependencies?: Array<{ id: string; minVersion?: string }>;
  entry: string;
  /** "sha256:<hex>" of the plugin code bundle. */
  integrity: string;
  license: string;
  homepage?: string;
  /** Optional Ed25519 signature (base64) over the canonical
   * payload `id@version\nintegrity`, with the raw public key
   * (base64, 32 bytes). Verified where WebCrypto supports it. */
  signature?: string;
  publicKey?: string;
}

export interface PluginPackage {
  manifest: PluginManifest;
  code: string;
}

export interface PluginInput {
  text?: string;
  fileName?: string;
  /** Base64 file bytes; only delivered with read-input-file. */
  fileBase64?: string;
  config?: Record<string, string>;
}

export interface PluginHostApi {
  log(message: string): void;
  progress(percent: number, note?: string): void;
  storageGet(key: string): Promise<string | null>;
  storageSet(key: string, value: string): Promise<void>;
}

export interface FirstPartyPlugin {
  manifest: PluginManifest;
  run(input: PluginInput, host: PluginHostApi): Promise<AnalysisResult>;
}

/* ---------------- semver ---------------- */

export function parseSemver(v: unknown): [number, number, number] | null {
  if (typeof v !== "string") return null;
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(v.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function compareSemver(a: string, b: string): number | null {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  const preA = a.includes("-");
  const preB = b.includes("-");
  if (preA === preB) return 0;
  return preA ? -1 : 1;
}

/* ---------------- manifest validation ---------------- */

const ID_RE = /^[a-z][a-z0-9]*(\.[a-z][a-z0-9-]*)+$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

function isPluginRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export interface ManifestVerdict {
  ok: boolean;
  errors: string[];
  manifest?: PluginManifest;
}

/** Validate a manifest against the SDK contract and this host.
 * Rejects malformed or incompatible manifests; never guesses. */
export function validateManifest(raw: unknown): ManifestVerdict {
  const errors: string[] = [];
  if (!isPluginRecord(raw)) return { ok: false, errors: ["manifest-not-object"] };
  if (JSON.stringify(raw).length > PLUGIN_LIMITS.maxManifestBytes) {
    errors.push("manifest-too-large");
  }
  const str = (key: string, max: number): string => {
    const v = raw[key];
    if (typeof v !== "string" || !v.trim()) {
      errors.push(`missing-${key}`);
      return "";
    }
    if (v.length > max) errors.push(`${key}-too-long`);
    return v;
  };
  const id = str("id", 128);
  if (id && !ID_RE.test(id)) errors.push("bad-id");
  const name = str("name", 80);
  const description = str("description", 300);
  const author = str("author", 80);
  const version = str("version", 32);
  if (version && !parseSemver(version)) errors.push("bad-version");
  const category = str("category", 40);
  if (category && !(PLUGIN_CATEGORIES as readonly string[]).includes(category)) {
    errors.push("bad-category");
  }
  const platformsRaw = raw.platforms;
  const platforms: PluginPlatform[] = [];
  if (!Array.isArray(platformsRaw) || platformsRaw.length === 0) {
    errors.push("missing-platforms");
  } else {
    for (const p of platformsRaw) {
      if (typeof p === "string" && (PLUGIN_PLATFORMS as readonly string[]).includes(p)) {
        platforms.push(p as PluginPlatform);
      } else {
        errors.push("bad-platform");
      }
    }
    if (platforms.length && !platforms.includes("web") && !platforms.includes("pwa")) {
      errors.push("platform-incompatible");
    }
  }
  const minSafePhoneVersion = str("minSafePhoneVersion", 32);
  if (minSafePhoneVersion) {
    const cmp = compareSemver(minSafePhoneVersion, PLUGIN_HOST_VERSION);
    if (cmp === null) errors.push("bad-min-version");
    else if (cmp > 0) errors.push("host-too-old");
  }
  const sdkVersion = str("sdkVersion", 32);
  if (sdkVersion) {
    const parsed = parseSemver(sdkVersion);
    const host = parseSemver(PLUGIN_SDK_VERSION) as [number, number, number];
    if (!parsed) errors.push("bad-sdk-version");
    else if (parsed[0] !== host[0]) errors.push("sdk-incompatible");
  }
  const permissions: PluginPermission[] = [];
  if (!Array.isArray(raw.permissions)) {
    errors.push("missing-permissions");
  } else {
    for (const p of raw.permissions) {
      if (typeof p === "string" && (PLUGIN_PERMISSIONS as readonly string[]).includes(p)) {
        if (!permissions.includes(p as PluginPermission)) {
          permissions.push(p as PluginPermission);
        }
      } else {
        errors.push(`unknown-permission:${String(p).slice(0, 40)}`);
      }
    }
  }
  if (!permissions.includes("report-findings")) {
    errors.push("missing-report-findings-permission");
  }
  const dependencies: Array<{ id: string; minVersion?: string }> = [];
  if (raw.dependencies !== undefined) {
    if (!Array.isArray(raw.dependencies) || raw.dependencies.length > 20) {
      errors.push("bad-dependencies");
    } else {
      for (const d of raw.dependencies) {
        if (!isPluginRecord(d) || typeof d.id !== "string" || !ID_RE.test(d.id)) {
          errors.push("bad-dependency");
        } else if (d.minVersion !== undefined
          && (typeof d.minVersion !== "string" || !parseSemver(d.minVersion))) {
          errors.push("bad-dependency-version");
        } else {
          dependencies.push({
            id: d.id,
            ...(typeof d.minVersion === "string" ? { minVersion: d.minVersion } : {}),
          });
        }
      }
    }
  }
  const entry = str("entry", 128);
  if (entry && (entry.includes("..") || entry.startsWith("/") || entry.includes("\\"))) {
    errors.push("bad-entry");
  }
  const integrity = str("integrity", 80);
  if (integrity && !/^sha256:[0-9a-f]{64}$/.test(integrity)) {
    errors.push("bad-integrity");
  }
  const license = str("license", 60);
  const homepage = typeof raw.homepage === "string" ? raw.homepage.slice(0, 200) : undefined;
  const signature = typeof raw.signature === "string" ? raw.signature : undefined;
  const publicKey = typeof raw.publicKey === "string" ? raw.publicKey : undefined;
  if ((signature && !publicKey) || (!signature && publicKey)) {
    errors.push("signature-key-mismatch");
  }
  if (errors.length) return { ok: false, errors };
  return {
    ok: true,
    errors: [],
    manifest: {
      id, name, description, author, version,
      category: category as PluginCategory,
      platforms, minSafePhoneVersion, sdkVersion, permissions,
      ...(dependencies.length ? { dependencies } : {}),
      entry, integrity, license,
      ...(homepage ? { homepage } : {}),
      ...(signature ? { signature } : {}),
      ...(publicKey ? { publicKey } : {}),
    },
  };
}

/* ---------------- package integrity & signature ---------------- */

export function pluginCodeHash(code: string): string {
  return sha256Bytes(new TextEncoder().encode(code));
}

export interface PackageVerdict {
  ok: boolean;
  errors: string[];
  pkg?: PluginPackage;
}

export function validatePackage(raw: unknown): PackageVerdict {
  if (!isPluginRecord(raw)) return { ok: false, errors: ["package-not-object"] };
  const verdict = validateManifest(raw.manifest);
  if (!verdict.ok || !verdict.manifest) return { ok: false, errors: verdict.errors };
  if (typeof raw.code !== "string" || !raw.code.trim()) {
    return { ok: false, errors: ["missing-code"] };
  }
  if (new TextEncoder().encode(raw.code).length > PLUGIN_LIMITS.maxCodeBytes) {
    return { ok: false, errors: ["code-too-large"] };
  }
  if (!/\bfunction\s+run\s*\(|\brun\s*=\s*(?:async\s*)?\(|\bconst\s+run\b|\blet\s+run\b|\bvar\s+run\b/.test(raw.code)) {
    return { ok: false, errors: ["missing-run-entry"] };
  }
  const expected = verdict.manifest.integrity.slice("sha256:".length);
  if (pluginCodeHash(raw.code) !== expected) {
    return { ok: false, errors: ["integrity-mismatch"] };
  }
  return { ok: true, errors: [], pkg: { manifest: verdict.manifest, code: raw.code } };
}

export function canonicalSignaturePayload(manifest: PluginManifest): string {
  return `${manifest.id}@${manifest.version}\n${manifest.integrity}`;
}

function base64ToBytes(b64: string): Uint8Array | null {
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export type SignatureStatus = "unsigned" | "verified" | "invalid" | "unsupported";

/** Verify the optional Ed25519 signature via WebCrypto. Returns
 * "unsupported" (never a fake pass) where the platform lacks it. */
export async function verifyPackageSignature(
  manifest: PluginManifest,
): Promise<SignatureStatus> {
  if (!manifest.signature || !manifest.publicKey) return "unsigned";
  const subtle = (globalThis.crypto as Crypto | undefined)?.subtle;
  if (!subtle) return "unsupported";
  const sig = base64ToBytes(manifest.signature);
  const key = base64ToBytes(manifest.publicKey);
  if (!sig || !key || key.length !== 32) return "invalid";
  try {
    const cryptoKey = await subtle.importKey(
      "raw", key as BufferSource, { name: "Ed25519" }, false, ["verify"],
    );
    const ok = await subtle.verify(
      { name: "Ed25519" }, cryptoKey, sig as BufferSource,
      new TextEncoder().encode(canonicalSignaturePayload(manifest)) as BufferSource,
    );
    return ok ? "verified" : "invalid";
  } catch {
    return "unsupported";
  }
}

/* ---------------- permission enforcement ---------------- */

export interface GatedInput {
  input: PluginInput;
  denied: string[];
}

/** Strip every input field the manifest did not declare. This is the
 * host-side permission boundary: a plugin only ever receives data
 * its permissions allow. */
export function gatePluginInput(
  manifest: PluginManifest, raw: PluginInput,
): GatedInput {
  const denied: string[] = [];
  const input: PluginInput = {};
  if (raw.text !== undefined) {
    if (manifest.permissions.includes("read-input-text")) {
      if (new TextEncoder().encode(raw.text).length > PLUGIN_LIMITS.maxInputTextBytes) {
        throw new Error("plugin-input-too-large");
      }
      input.text = raw.text;
    } else {
      denied.push("read-input-text");
    }
  }
  if (raw.fileBase64 !== undefined || raw.fileName !== undefined) {
    if (manifest.permissions.includes("read-input-file")) {
      if (raw.fileBase64 !== undefined
        && raw.fileBase64.length > Math.ceil(PLUGIN_LIMITS.maxInputFileBytes * 4 / 3) + 4) {
        throw new Error("plugin-input-too-large");
      }
      input.fileName = (raw.fileName ?? "file").slice(0, 200);
      if (raw.fileBase64 !== undefined) input.fileBase64 = raw.fileBase64;
    } else {
      denied.push("read-input-file");
    }
  }
  if (raw.config) {
    const config: Record<string, string> = {};
    for (const [k, v] of Object.entries(raw.config).slice(0, 32)) {
      config[k.slice(0, 64)] = String(v).slice(0, 512);
    }
    input.config = config;
  }
  return { input, denied };
}

/* ---------------- output validation ---------------- */

const PLUGIN_SEVERITIES: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

function localized(v: unknown): LocalizedText | null {
  if (typeof v === "string" && v.trim()) {
    const text = redact(v).slice(0, 1000);
    return { bn: text, en: text };
  }
  if (isPluginRecord(v) && typeof v.bn === "string" && typeof v.en === "string"
    && v.bn.trim() && v.en.trim()) {
    return { bn: redact(v.bn).slice(0, 1000), en: redact(v.en).slice(0, 1000) };
  }
  return null;
}

/** Validate untrusted plugin output into the shared finding schema.
 * Invalid findings are dropped and counted; evidence is redacted;
 * scannerId/engineVersion are forced by the host, never trusted. */
export function validatePluginOutput(
  manifest: PluginManifest, raw: unknown,
): { result: AnalysisResult; dropped: number } {
  let rawFindings: unknown[] = [];
  let details: Record<string, string> | undefined;
  if (Array.isArray(raw)) {
    rawFindings = raw;
  } else if (isPluginRecord(raw) && Array.isArray(raw.findings)) {
    rawFindings = raw.findings;
    if (isPluginRecord(raw.details)) {
      details = {};
      for (const [k, v] of Object.entries(raw.details).slice(0, 32)) {
        details[k.slice(0, 64)] = redact(String(v)).slice(0, 512);
      }
    }
  } else {
    throw new Error("plugin-bad-output");
  }
  const findings: Finding[] = [];
  let dropped = 0;
  for (const item of rawFindings.slice(0, PLUGIN_LIMITS.maxFindings)) {
    if (!isPluginRecord(item)) { dropped++; continue; }
    const explanation = localized(item.explanation);
    const remediation = localized(item.remediation);
    const id = typeof item.id === "string" ? item.id
      : typeof item.findingId === "string" ? item.findingId : "";
    if (!/^[A-Z][A-Z0-9]{1,9}-[A-Z0-9]{1,12}$/.test(id)
      || typeof item.category !== "string" || !item.category.trim()
      || typeof item.severity !== "string"
      || !PLUGIN_SEVERITIES.includes(item.severity as Severity)
      || typeof item.confidence !== "number" || !Number.isFinite(item.confidence)
      || item.confidence < 0 || item.confidence > 100
      || typeof item.evidence !== "string"
      || !explanation || !remediation) {
      dropped++;
      continue;
    }
    findings.push({
      findingId: id,
      scannerId: manifest.id,
      category: item.category.slice(0, 64),
      severity: item.severity as Severity,
      confidence: Math.round(item.confidence),
      reference: {
        kind: "plugin",
        value: redact(typeof item.reference === "string"
          ? item.reference.slice(0, 200) : manifest.id),
      },
      evidence: redact(item.evidence),
      explanation,
      remediation,
      engineVersion: manifest.version,
      source: "plugin",
    });
  }
  dropped += Math.max(0, rawFindings.length - PLUGIN_LIMITS.maxFindings);
  const order = PLUGIN_SEVERITIES;
  const worst = findings.reduce<Severity>(
    (acc, f) => (order.indexOf(f.severity) > order.indexOf(acc) ? f.severity : acc),
    "INFO",
  );
  return {
    dropped,
    result: {
      schemaVersion: "1.0.0",
      scannerId: manifest.id,
      engineVersion: manifest.version,
      generatedAt: new Date().toISOString(),
      summary: { findingCount: findings.length, level: worst },
      ...(details ? { details } : {}),
      findings,
    },
  };
}

/* ---------------- worker sandbox runtime ---------------- */

/** Bootstrap prepended to third-party plugin code inside the worker.
 * Network/persistence APIs are removed (non-writable,
 * non-configurable) BEFORE plugin statements run. The plugin must
 * define `async function run(input, host)` returning findings. */
export function buildPluginWorkerSource(code: string): string {
  const bootstrap = `
"use strict";
const __post = self.postMessage.bind(self);
const __blocked = (name) => function () {
  throw new Error("blocked in plugin sandbox: " + name);
};
for (const __name of ["fetch", "XMLHttpRequest", "WebSocket",
  "EventSource", "importScripts", "Worker", "SharedWorker",
  "caches", "indexedDB"]) {
  try {
    Object.defineProperty(self, __name, {
      value: __name === "caches" || __name === "indexedDB"
        ? undefined : __blocked(__name),
      writable: false, configurable: false,
    });
  } catch (e) { /* host CSP + protocol remain the boundary */ }
}
const __pending = new Map();
let __seq = 0;
const __host = {
  log: (message) => __post({ type: "log", message: String(message).slice(0, 500) }),
  progress: (percent, note) => __post({
    type: "progress",
    percent: Math.max(0, Math.min(100, Number(percent) || 0)),
    note: note ? String(note).slice(0, 200) : "",
  }),
  storageGet: (key) => new Promise((resolve) => {
    const reqId = ++__seq;
    __pending.set(reqId, resolve);
    __post({ type: "storage-get", reqId, key: String(key).slice(0, 128) });
  }),
  storageSet: (key, value) => new Promise((resolve) => {
    const reqId = ++__seq;
    __pending.set(reqId, resolve);
    __post({ type: "storage-set", reqId, key: String(key).slice(0, 128),
      value: String(value).slice(0, ${PLUGIN_LIMITS.maxStorageValueBytes}) });
  }),
};
self.onmessage = async (event) => {
  const msg = event.data || {};
  if (msg.type === "storage-result") {
    const resolve = __pending.get(msg.reqId);
    if (resolve) { __pending.delete(msg.reqId); resolve(msg.value ?? null); }
    return;
  }
  if (msg.type !== "run") return;
  try {
    if (typeof run !== "function") throw new Error("plugin run() not defined");
    const output = await run(msg.input || {}, __host);
    __post({ type: "result", output });
  } catch (err) {
    __post({ type: "error",
      message: String(err && err.message ? err.message : err).slice(0, 500) });
  }
};
`;
  return `${bootstrap}\n/* ---- plugin code ---- */\n${code}\n`;
}

export interface PluginWorkerLike {
  postMessage(message: unknown): void;
  terminate(): void;
  onmessage: ((event: { data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
}

export interface PluginRunOptions {
  timeoutMs?: number;
  /** Injectable for tests (Node worker_threads harness). */
  createWorker?: (source: string) => PluginWorkerLike;
  onLog?: (message: string) => void;
  onProgress?: (percent: number, note: string) => void;
  storage?: {
    get(key: string): string | null;
    set(key: string, value: string): void;
  };
}

export interface PluginRunHandle {
  promise: Promise<{ result: AnalysisResult; dropped: number; denied: string[] }>;
  cancel(): void;
}

function browserWorkerFactory(source: string): PluginWorkerLike {
  if (typeof Worker === "undefined" || typeof Blob === "undefined"
    || typeof URL === "undefined" || !URL.createObjectURL) {
    throw new Error("plugin-worker-unavailable");
  }
  const url = URL.createObjectURL(
    new Blob([source], { type: "text/javascript" }),
  );
  try {
    const worker = new Worker(url);
    return {
      postMessage: (m) => worker.postMessage(m),
      terminate: () => { worker.terminate(); URL.revokeObjectURL(url); },
      set onmessage(fn) { worker.onmessage = fn as typeof worker.onmessage; },
      get onmessage() { return worker.onmessage as PluginWorkerLike["onmessage"]; },
      set onerror(fn) { worker.onerror = fn as typeof worker.onerror; },
      get onerror() { return worker.onerror as PluginWorkerLike["onerror"]; },
    } as PluginWorkerLike;
  } catch {
    URL.revokeObjectURL(url);
    throw new Error("plugin-worker-unavailable");
  }
}

/** Run a third-party plugin package in the worker sandbox. The
 * package must already have passed validatePackage; integrity is
 * re-checked here so a tampered in-memory copy cannot run. */
export function runPluginPackage(
  pkg: PluginPackage, rawInput: PluginInput, options: PluginRunOptions = {},
): PluginRunHandle {
  let worker: PluginWorkerLike | null = null;
  let settled = false;
  let cancelFn: () => void = () => undefined;
  const promise = new Promise<{ result: AnalysisResult; dropped: number; denied: string[] }>(
    (resolve, reject) => {
      const verdict = validatePackage(pkg);
      if (!verdict.ok || !verdict.pkg) {
        reject(new Error(`plugin-invalid:${verdict.errors.join(",")}`));
        return;
      }
      const manifest = verdict.pkg.manifest;
      let gated: GatedInput;
      try {
        gated = gatePluginInput(manifest, rawInput);
      } catch (err) {
        reject(err instanceof Error ? err : new Error("plugin-input-too-large"));
        return;
      }
      const timeoutMs = Math.min(
        Math.max(options.timeoutMs ?? PLUGIN_LIMITS.defaultTimeoutMs, 100),
        PLUGIN_LIMITS.maxTimeoutMs,
      );
      const factory = options.createWorker ?? browserWorkerFactory;
      try {
        worker = factory(buildPluginWorkerSource(verdict.pkg.code));
      } catch (err) {
        reject(err instanceof Error ? err : new Error("plugin-worker-unavailable"));
        return;
      }
      let logLines = 0;
      const finish = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { worker?.terminate(); } catch { /* already gone */ }
        fn();
      };
      const timer = setTimeout(() => {
        finish(() => reject(new Error("plugin-timeout")));
      }, timeoutMs);
      cancelFn = () => finish(() => reject(new Error("plugin-cancelled")));
      worker.onerror = () => {
        finish(() => reject(new Error("plugin-worker-error")));
      };
      worker.onmessage = (event) => {
        const msg = event.data;
        if (!isPluginRecord(msg) || typeof msg.type !== "string") return;
        if (msg.type === "log") {
          if (manifest.permissions.includes("log")
            && logLines < PLUGIN_LIMITS.maxLogLines) {
            logLines++;
            options.onLog?.(redact(String(msg.message ?? "")).slice(0, 500));
          }
          return;
        }
        if (msg.type === "progress") {
          options.onProgress?.(
            Math.max(0, Math.min(100, Number(msg.percent) || 0)),
            redact(String(msg.note ?? "")).slice(0, 200),
          );
          return;
        }
        if (msg.type === "storage-get" || msg.type === "storage-set") {
          const reqId = msg.reqId;
          let value: string | null = null;
          if (manifest.permissions.includes("storage-own") && options.storage) {
            const key = `${manifest.id}:${String(msg.key ?? "").slice(0, 128)}`;
            if (msg.type === "storage-get") {
              value = options.storage.get(key);
            } else {
              options.storage.set(
                key,
                String(msg.value ?? "").slice(0, PLUGIN_LIMITS.maxStorageValueBytes),
              );
            }
          }
          worker?.postMessage({ type: "storage-result", reqId, value });
          return;
        }
        if (msg.type === "error") {
          finish(() => reject(new Error(
            `plugin-error:${redact(String(msg.message ?? "")).slice(0, 300)}`,
          )));
          return;
        }
        if (msg.type === "result") {
          let serialized = "";
          try { serialized = JSON.stringify(msg.output ?? null); } catch { serialized = ""; }
          if (!serialized
            || serialized.length > PLUGIN_LIMITS.maxOutputBytes) {
            finish(() => reject(new Error("plugin-output-too-large")));
            return;
          }
          try {
            const { result, dropped } = validatePluginOutput(
              manifest, JSON.parse(serialized) as unknown,
            );
            finish(() => resolve({ result, dropped, denied: gated.denied }));
          } catch {
            finish(() => reject(new Error("plugin-bad-output")));
          }
        }
      };
      worker.postMessage({ type: "run", input: gated.input });
    },
  );
  return { promise, cancel: () => cancelFn() };
}

/* ---------------- installed-plugin registry ---------------- */

export interface PluginHistoryEntry {
  at: string;
  action: "install" | "enable" | "disable" | "update" | "rollback" | "remove";
  version: string;
}

export interface InstalledPlugin {
  manifest: PluginManifest;
  /** Absent for first-party plugins (built into the app). */
  code?: string;
  source: "first-party" | "local-file";
  signatureStatus: SignatureStatus;
  enabled: boolean;
  installedAt: string;
  history: PluginHistoryEntry[];
  previous?: { manifest: PluginManifest; code?: string };
}

export interface PluginSecurityEvent {
  at: string;
  pluginId: string;
  event: string;
  detail: string;
}

export class PluginStore {
  private installed = new Map<string, InstalledPlugin>();
  readonly events: PluginSecurityEvent[] = [];

  private logEvent(pluginId: string, event: string, detail: string): void {
    this.events.push({
      at: new Date().toISOString(), pluginId, event,
      detail: redact(detail).slice(0, 300),
    });
    if (this.events.length > PLUGIN_LIMITS.maxEvents) this.events.shift();
  }

  list(): InstalledPlugin[] {
    return [...this.installed.values()];
  }

  get(id: string): InstalledPlugin | undefined {
    return this.installed.get(id);
  }

  /** Install after explicit permission review. Third-party installs
   * without confirmed review are refused here, not just in the UI. */
  install(
    pkg: PluginPackage,
    opts: { permissionReviewConfirmed: boolean; signatureStatus: SignatureStatus },
  ): InstalledPlugin {
    const verdict = validatePackage(pkg);
    if (!verdict.ok || !verdict.pkg) {
      throw new Error(`plugin-invalid:${verdict.errors.join(",")}`);
    }
    if (opts.signatureStatus === "invalid") {
      this.logEvent(pkg.manifest.id, "install-rejected", "signature invalid");
      throw new Error("plugin-signature-invalid");
    }
    if (!opts.permissionReviewConfirmed) {
      throw new Error("plugin-review-required");
    }
    if (this.installed.has(pkg.manifest.id)) {
      throw new Error("plugin-already-installed");
    }
    if (this.installed.size >= PLUGIN_LIMITS.maxInstalled) {
      throw new Error("plugin-too-many");
    }
    this.checkDependencies(verdict.pkg.manifest);
    const record: InstalledPlugin = {
      manifest: verdict.pkg.manifest,
      code: verdict.pkg.code,
      source: "local-file",
      signatureStatus: opts.signatureStatus,
      enabled: true,
      installedAt: new Date().toISOString(),
      history: [{
        at: new Date().toISOString(), action: "install",
        version: verdict.pkg.manifest.version,
      }],
    };
    this.installed.set(record.manifest.id, record);
    this.logEvent(record.manifest.id, "installed",
      `${record.manifest.version} signature=${opts.signatureStatus} `
      + `permissions=${record.manifest.permissions.join(",")}`);
    return record;
  }

  installFirstParty(manifest: PluginManifest): InstalledPlugin {
    const existing = this.installed.get(manifest.id);
    if (existing) return existing;
    const record: InstalledPlugin = {
      manifest, source: "first-party", signatureStatus: "verified",
      enabled: true, installedAt: new Date().toISOString(),
      history: [{
        at: new Date().toISOString(), action: "install",
        version: manifest.version,
      }],
    };
    this.installed.set(manifest.id, record);
    this.logEvent(manifest.id, "installed", "first-party built-in");
    return record;
  }

  private checkDependencies(manifest: PluginManifest): void {
    for (const dep of manifest.dependencies ?? []) {
      const found = this.installed.get(dep.id)
        ?? (FIRST_PARTY_PLUGINS.some((p) => p.manifest.id === dep.id)
          ? { manifest: FIRST_PARTY_PLUGINS.find(
              (p) => p.manifest.id === dep.id)!.manifest }
          : undefined);
      if (!found) throw new Error(`plugin-dependency-missing:${dep.id}`);
      if (dep.minVersion) {
        const cmp = compareSemver(found.manifest.version, dep.minVersion);
        if (cmp === null || cmp < 0) {
          throw new Error(`plugin-dependency-version:${dep.id}`);
        }
      }
    }
  }

  setEnabled(id: string, enabled: boolean): void {
    const record = this.installed.get(id);
    if (!record) throw new Error("plugin-not-installed");
    record.enabled = enabled;
    record.history.push({
      at: new Date().toISOString(),
      action: enabled ? "enable" : "disable",
      version: record.manifest.version,
    });
    this.logEvent(id, enabled ? "enabled" : "disabled", record.manifest.version);
  }

  remove(id: string): void {
    const record = this.installed.get(id);
    if (!record) throw new Error("plugin-not-installed");
    this.installed.delete(id);
    this.logEvent(id, "removed", record.manifest.version);
  }

  /** Permission expansion relative to the installed version. */
  static permissionExpansion(
    current: PluginManifest, next: PluginManifest,
  ): PluginPermission[] {
    return next.permissions.filter((p) => !current.permissions.includes(p));
  }

  /** Update from a local package. Never silent: a newer version and
   * fresh review are required when permissions expand. The previous
   * verified version is kept for rollback. */
  update(
    pkg: PluginPackage,
    opts: { permissionReviewConfirmed: boolean; signatureStatus: SignatureStatus },
  ): InstalledPlugin {
    const record = this.installed.get(pkg.manifest.id);
    if (!record) throw new Error("plugin-not-installed");
    if (record.source === "first-party") throw new Error("plugin-first-party");
    const verdict = validatePackage(pkg);
    if (!verdict.ok || !verdict.pkg) {
      throw new Error(`plugin-invalid:${verdict.errors.join(",")}`);
    }
    if (opts.signatureStatus === "invalid") {
      this.logEvent(pkg.manifest.id, "update-rejected", "signature invalid");
      throw new Error("plugin-signature-invalid");
    }
    const cmp = compareSemver(
      verdict.pkg.manifest.version, record.manifest.version,
    );
    if (cmp === null || cmp <= 0) throw new Error("plugin-not-newer");
    const expansion = PluginStore.permissionExpansion(
      record.manifest, verdict.pkg.manifest,
    );
    if (expansion.length && !opts.permissionReviewConfirmed) {
      this.logEvent(pkg.manifest.id, "update-blocked",
        `permission expansion: ${expansion.join(",")}`);
      throw new Error(`plugin-permission-expansion:${expansion.join(",")}`);
    }
    this.checkDependencies(verdict.pkg.manifest);
    record.previous = { manifest: record.manifest, code: record.code };
    record.manifest = verdict.pkg.manifest;
    record.code = verdict.pkg.code;
    record.signatureStatus = opts.signatureStatus;
    record.history.push({
      at: new Date().toISOString(), action: "update",
      version: record.manifest.version,
    });
    this.logEvent(record.manifest.id, "updated", record.manifest.version);
    return record;
  }

  rollback(id: string): InstalledPlugin {
    const record = this.installed.get(id);
    if (!record?.previous) throw new Error("plugin-no-rollback");
    const current = { manifest: record.manifest, code: record.code };
    record.manifest = record.previous.manifest;
    record.code = record.previous.code;
    record.previous = current;
    record.history.push({
      at: new Date().toISOString(), action: "rollback",
      version: record.manifest.version,
    });
    this.logEvent(id, "rollback", record.manifest.version);
    return record;
  }

  /** Update availability against a local catalog only (no network). */
  checkUpdates(
    catalog: PluginManifest[],
  ): Array<{ id: string; current: string; available: string;
    permissionExpansion: PluginPermission[] }> {
    const out: Array<{ id: string; current: string; available: string;
      permissionExpansion: PluginPermission[] }> = [];
    for (const entry of catalog) {
      const record = this.installed.get(entry.id);
      if (!record) continue;
      const cmp = compareSemver(entry.version, record.manifest.version);
      if (cmp !== null && cmp > 0) {
        out.push({
          id: entry.id, current: record.manifest.version,
          available: entry.version,
          permissionExpansion: PluginStore.permissionExpansion(
            record.manifest, entry,
          ),
        });
      }
    }
    return out;
  }

  serialize(): string {
    return JSON.stringify({
      installed: [...this.installed.values()],
      events: this.events,
    });
  }

  static deserialize(json: string): PluginStore {
    const store = new PluginStore();
    try {
      const parsed = JSON.parse(json) as {
        installed?: InstalledPlugin[]; events?: PluginSecurityEvent[];
      };
      for (const record of (parsed.installed ?? []).slice(0, PLUGIN_LIMITS.maxInstalled)) {
        const verdict = validateManifest(record.manifest);
        if (!verdict.ok || !verdict.manifest) continue;
        if (record.source === "local-file") {
          const pkg = validatePackage({
            manifest: verdict.manifest, code: record.code ?? "",
          });
          if (!pkg.ok) continue; // tampered storage is dropped
        }
        store.installed.set(verdict.manifest.id, {
          ...record, manifest: verdict.manifest,
        });
      }
      for (const event of (parsed.events ?? []).slice(-PLUGIN_LIMITS.maxEvents)) {
        store.events.push(event);
      }
    } catch { /* corrupted storage starts empty, never crashes */ }
    return store;
  }
}

/* ---------------- first-party plugins ---------------- */

function firstPartyManifest(
  partial: Omit<PluginManifest, "author" | "version" | "platforms"
    | "minSafePhoneVersion" | "sdkVersion" | "entry" | "integrity" | "license">,
): PluginManifest {
  return {
    ...partial,
    author: "DARK IBRAHIM",
    version: "2.0.0",
    platforms: ["web", "pwa"],
    minSafePhoneVersion: "1.0.0",
    sdkVersion: PLUGIN_SDK_VERSION,
    entry: "built-in",
    integrity: `sha256:${"0".repeat(64)}`,
    license: "MIT",
  };
}

function retag(result: AnalysisResult, manifest: PluginManifest): AnalysisResult {
  return {
    ...result,
    scannerId: manifest.id,
    engineVersion: manifest.version,
    findings: result.findings.map((f) => ({
      ...f, scannerId: manifest.id, engineVersion: manifest.version,
      source: "plugin",
    })),
  };
}

const PL = (bn: string, en: string): LocalizedText => ({ bn, en });

export const FIRST_PARTY_PLUGINS: FirstPartyPlugin[] = [
  {
    manifest: firstPartyManifest({
      id: "bd.safephone.headers",
      name: "HTTP Security Header Analyzer",
      description: "Checks pasted HTTP response headers against the canonical HDR rule registry.",
      category: "web-security",
      permissions: ["read-input-text", "report-findings"],
    }),
    run: async (input) => retag(
      analyzeHeaders(input.text ?? ""),
      FIRST_PARTY_PLUGINS[0].manifest,
    ),
  },
  {
    manifest: firstPartyManifest({
      id: "bd.safephone.hash",
      name: "File Hash Verification",
      description: "Computes SHA-256/SHA-512 of a supplied file and compares an expected hash.",
      category: "file-analysis",
      permissions: ["read-input-file", "read-input-text", "report-findings"],
    }),
    run: async (input) => {
      const manifest = FIRST_PARTY_PLUGINS[1].manifest;
      let bytes: Uint8Array;
      if (input.fileBase64) {
        const decoded = base64ToBytes(input.fileBase64);
        if (!decoded) throw new Error("plugin-bad-file");
        bytes = decoded;
      } else {
        bytes = new TextEncoder().encode(input.text ?? "");
      }
      const sha256 = sha256Bytes(bytes);
      const sha512 = sha512Bytes(bytes);
      const expected = (input.config?.expectedHash ?? "").trim();
      const verdict = compareHash(sha256, expected);
      const specs = verdict === "mismatch"
        ? [{
            id: "HASH-001", category: "file-integrity", severity: "HIGH" as Severity,
            confidence: 100,
            evidence: `computed sha256 ${sha256} does not match the expected hash`,
            explanation: PL("ফাইলের hash প্রত্যাশিত hash-এর সঙ্গে মিলছে না — ফাইল বদলানো বা নষ্ট হতে পারে।",
              "The file hash does not match the expected hash — the file may have been altered or corrupted."),
            remediation: PL("বিশ্বস্ত উৎস থেকে আবার ফাইলটি নিন ও hash মিলিয়ে দেখুন।",
              "Re-download the file from a trusted source and compare the hash again."),
          }]
        : verdict === "malformed"
          ? [{
              id: "HASH-002", category: "file-integrity", severity: "LOW" as Severity,
              confidence: 100,
              evidence: "expected hash is not a valid SHA-256 hex value",
              explanation: PL("দেওয়া expected hash সঠিক SHA-256 আকারের নয়।",
                "The expected hash is not a valid SHA-256 value."),
              remediation: PL("64 অক্ষরের hex SHA-256 hash দিন।",
                "Provide the 64-character hex SHA-256 hash."),
            }]
          : [];
      return makeResult(manifest.id,
        { kind: "file", value: input.fileName ?? "input" }, specs,
        { sha256, sha512, bytes: String(bytes.length), verdict });
    },
  },
  {
    manifest: firstPartyManifest({
      id: "bd.safephone.jwt",
      name: "JWT Configuration Analyzer",
      description: "Inspects a pasted JWT for alg, expiry and claim problems. The token is never echoed.",
      category: "security-scanner",
      permissions: ["read-input-text", "report-findings"],
    }),
    run: async (input) => retag(
      analyzeJwt(input.text ?? ""),
      FIRST_PARTY_PLUGINS[2].manifest,
    ),
  },
  {
    manifest: firstPartyManifest({
      id: "bd.safephone.secrets",
      name: "Source Code Secret Detector",
      description: "Runs the source analyzer secret rules over pasted code; values are redacted.",
      category: "source-analyzer",
      permissions: ["read-input-text", "report-findings"],
    }),
    run: async (input) => {
      const manifest = FIRST_PARTY_PLUGINS[3].manifest;
      const name = input.config?.fileName || "pasted-code.js";
      const result = analyzeSource(
        input.text ?? "", detectLanguage(input.text ?? "", name), name, "deep",
      );
      const secrets = result.findings.filter(
        (f) => f.category === "hardcoded-secret",
      );
      return retag({
        ...result, findings: secrets,
        summary: {
          findingCount: secrets.length,
          level: secrets.length ? result.summary?.level : "INFO",
        },
      }, manifest);
    },
  },
  {
    manifest: firstPartyManifest({
      id: "bd.safephone.dependency-risk",
      name: "Dependency Risk Analyzer",
      description: "License, typosquat, pinning and integrity checks over a pasted manifest or lockfile.",
      category: "threat-intelligence",
      permissions: ["read-input-text", "report-findings"],
    }),
    run: async (input) => {
      const manifest = FIRST_PARTY_PLUGINS[4].manifest;
      const name = input.config?.fileName || "package-lock.json";
      // No intel dataset is exposed to plugins: vulnerability
      // correlation stays in the Threat Intelligence tool.
      const analysis = analyzeSupplyChain(
        [{ name, text: input.text ?? "" }], null,
      );
      return retag(analysis.result, manifest);
    },
  },
];

export function firstPartyCatalog(): PluginManifest[] {
  return FIRST_PARTY_PLUGINS.map((p) => p.manifest);
}

/** Run a first-party plugin through the same permission gate and
 * output validation as third-party plugins. */
export async function runFirstPartyPlugin(
  id: string, rawInput: PluginInput,
  host?: Partial<PluginHostApi>,
): Promise<{ result: AnalysisResult; denied: string[] }> {
  const plugin = FIRST_PARTY_PLUGINS.find((p) => p.manifest.id === id);
  if (!plugin) throw new Error("plugin-unknown");
  const gated = gatePluginInput(plugin.manifest, rawInput);
  const api: PluginHostApi = {
    log: host?.log ?? (() => undefined),
    progress: host?.progress ?? (() => undefined),
    storageGet: host?.storageGet ?? (async () => null),
    storageSet: host?.storageSet ?? (async () => undefined),
  };
  const raw = await plugin.run(gated.input, api);
  const { result } = validatePluginOutput(plugin.manifest, {
    findings: raw.findings.map((f) => ({
      id: f.findingId, category: f.category, severity: f.severity,
      confidence: f.confidence, evidence: f.evidence,
      explanation: f.explanation, remediation: f.remediation,
      reference: f.reference.value,
    })),
    details: raw.details,
  });
  return { result, denied: gated.denied };
}

export { HEX64_RE };
