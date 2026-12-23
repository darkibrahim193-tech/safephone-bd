/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { sha256Hex } from "./intel.js";
import { decodeJwt, verifyJwtHs256 } from "./api.js";

/** Phase 25 — Identity, Authentication & Zero Trust (local-first).
 *
 * Honest scope: there is NO backend. Identity is opt-in local
 * accounts stored in the browser profile; authorization is enforced
 * in this application layer on every sensitive action (deny by
 * default, policy decision log, step-up re-authentication), and is
 * explicitly NOT server-enforced — anyone with the unlocked browser
 * profile and devtools can tamper with local state. Existing tools
 * keep working when identity is not enabled, so enabling it can
 * never lock the owner out of existing data.
 *
 * Cryptography is standards-based only: WebCrypto
 * PBKDF2-HMAC-SHA256 password verifiers (600,000 iterations,
 * per-user 128-bit salt), RFC 6238 TOTP via HMAC-SHA1 (the RFC
 * default authenticator apps expect), SHA-256 hashed verifiers for
 * high-entropy recovery codes / session tokens / API keys, and
 * constant-time comparison. No plaintext password, recovery code,
 * session token or API key is ever stored or logged. The TOTP
 * shared secret itself must be stored to verify codes (as on any
 * verifier); web storage is not encrypted at rest — documented.
 * WebAuthn/passkeys and Android BiometricPrompt are NOT faked:
 * capability is detected and reported honestly (see
 * identityCapabilities); enrollment is roadmap until it can be
 * verified on real hardware/HTTPS. */

export const IDENTITY_LIMITS = {
  maxUsers: 50, maxSessionsPerUser: 20, maxDevices: 50,
  maxApiKeys: 100, maxAudit: 5000, maxAuthEvents: 2000,
  maxPolicyLog: 2000, recoveryCodeCount: 10,
} as const;
export const PBKDF2_ITERATIONS = 600_000;

export type IdentityRole = "administrator" | "analyst" | "investigator"
  | "developer" | "auditor" | "readonly";
export const IDENTITY_ROLES: IdentityRole[] = [
  "administrator", "analyst", "investigator", "developer",
  "auditor", "readonly",
];

export type IdentityAction =
  | "case.access" | "evidence.access" | "evidence.export"
  | "plugin.manage" | "config.manage" | "api.access"
  | "data.export" | "admin.users" | "admin.policy" | "audit.view";

export const IDENTITY_ACTIONS: IdentityAction[] = [
  "case.access", "evidence.access", "evidence.export",
  "plugin.manage", "config.manage", "api.access",
  "data.export", "admin.users", "admin.policy", "audit.view",
];

/** Actions that additionally require a fresh step-up authentication
 * (and MFA verification when the account has MFA enabled). */
export const SENSITIVE_ACTIONS: IdentityAction[] = [
  "evidence.export", "plugin.manage", "config.manage",
  "data.export", "admin.users", "admin.policy",
];

const IDENTITY_ROLE_PERMISSIONS: Record<IdentityRole, IdentityAction[]> = {
  administrator: [...IDENTITY_ACTIONS],
  analyst: ["case.access", "evidence.access", "api.access",
    "data.export", "audit.view"],
  investigator: ["case.access", "evidence.access", "evidence.export",
    "api.access", "audit.view"],
  developer: ["case.access", "plugin.manage", "config.manage",
    "api.access"],
  auditor: ["case.access", "evidence.access", "audit.view"],
  readonly: ["case.access"],
};

export function identityRoleCan(
  role: IdentityRole, action: IdentityAction,
): boolean {
  return IDENTITY_ROLE_PERMISSIONS[role]?.includes(action) ?? false;
}

/* ---------------- crypto helpers (standards only) ---------------- */

function idRandomBytes(count: number): Uint8Array {
  const cryptoObj = (globalThis as { crypto?: Crypto }).crypto;
  if (!cryptoObj?.getRandomValues) {
    throw new Error("secure-random-unavailable");
  }
  const bytes = new Uint8Array(count);
  cryptoObj.getRandomValues(bytes);
  return bytes;
}
export function idToHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
export function idFromHex(hex: string): Uint8Array {
  if (!/^[0-9a-f]*$/i.test(hex) || hex.length % 2) {
    throw new Error("invalid-hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
/** Constant-time equality for equal-length hex strings. */
export function idConstantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export function base32Encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}
export function base32Decode(text: string): Uint8Array {
  const clean = text.toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error("invalid-base32");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

function subtleCrypto(): SubtleCrypto {
  const subtle = (globalThis as { crypto?: Crypto }).crypto?.subtle;
  if (!subtle) throw new Error("webcrypto-unavailable");
  return subtle;
}

/** PBKDF2-HMAC-SHA256 verifier derivation via WebCrypto. */
export async function pbkdf2Hex(
  password: string, saltHex: string, iterations: number,
): Promise<string> {
  const enc = new TextEncoder();
  const key = await subtleCrypto().importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtleCrypto().deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: idFromHex(saltHex) as BufferSource,
      iterations },
    key, 256);
  return idToHex(new Uint8Array(bits));
}

/** RFC 6238 TOTP (HMAC-SHA1, 30 s step, 6 digits by default). */
export async function totpCode(
  secretBase32: string, timeMs: number, digits = 6,
): Promise<string> {
  const step = Math.floor(timeMs / 30_000);
  return hotpCode(secretBase32, step, digits);
}
export async function hotpCode(
  secretBase32: string, counter: number, digits = 6,
): Promise<string> {
  const key = await subtleCrypto().importKey(
    "raw", base32Decode(secretBase32) as BufferSource,
    { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new Uint8Array(8);
  let rest = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = rest & 0xff; rest = Math.floor(rest / 256); }
  const sig = new Uint8Array(
    await subtleCrypto().sign("HMAC", key, msg as BufferSource));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary = ((sig[offset] & 0x7f) << 24)
    | ((sig[offset + 1] & 0xff) << 16)
    | ((sig[offset + 2] & 0xff) << 8)
    | (sig[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

/** Verify a TOTP code within ±1 step. Returns the matched step or
 * null. Replay protection is the caller's job (lastTotpStep). */
export async function totpVerify(
  secretBase32: string, code: string, timeMs: number,
): Promise<number | null> {
  if (!/^\d{6}$/.test(code.trim())) return null;
  const step = Math.floor(timeMs / 30_000);
  for (const candidate of [step - 1, step, step + 1]) {
    const expected = await hotpCode(secretBase32, candidate);
    if (idConstantTimeEqual(expected, code.trim())) return candidate;
  }
  return null;
}

export function identityCapabilities(env?: {
  publicKeyCredential?: unknown; secureContext?: boolean;
  webCrypto?: boolean;
}): {
  webCrypto: boolean; secureContext: boolean;
  passkeyApiPresent: boolean; passkeyEnrollment: string;
  biometric: string; notes: string[];
} {
  const g = globalThis as {
    PublicKeyCredential?: unknown; isSecureContext?: boolean;
    crypto?: Crypto;
  };
  const webCrypto = env?.webCrypto ?? Boolean(g.crypto?.subtle);
  const secureContext = env?.secureContext ?? Boolean(g.isSecureContext);
  const passkeyApiPresent = env?.publicKeyCredential !== undefined
    ? Boolean(env.publicKeyCredential)
    : typeof g.PublicKeyCredential !== "undefined";
  return {
    webCrypto, secureContext, passkeyApiPresent,
    passkeyEnrollment: "not-implemented",
    biometric: "not-implemented (Android BiometricPrompt is roadmap; "
      + "no web equivalent is claimed)",
    notes: [
      passkeyApiPresent
        ? "WebAuthn API is present in this browser, but SafePhone BD "
          + "passkey enrollment is not implemented yet — no fake "
          + "enrollment is offered."
        : "WebAuthn API is not available in this context.",
      secureContext
        ? "Secure context: WebCrypto is available."
        : "Not a secure context (e.g. file:// preview in some "
          + "browsers): WebCrypto may be unavailable, so password/"
          + "TOTP operations will report webcrypto-unavailable "
          + "instead of falling back to weak crypto.",
    ],
  };
}

/* ---------------- records ---------------- */

export interface IdentityUser {
  username: string; role: IdentityRole; scopes: string[];
  saltHex: string; verifierHex: string; iterations: number;
  disabled: boolean; createdAt: string;
  failedAttempts: number; lockedUntil?: string;
  mfaEnabled: boolean; totpSecretBase32?: string;
  pendingTotpSecretBase32?: string; lastTotpStep: number;
  recoveryCodeHashes: string[];
}
export interface IdentitySession {
  id: string; tokenHash: string; username: string;
  deviceLabel: string; deviceId?: string;
  createdAt: string; lastSeenAt: string; expiresAt: string;
  authenticatedAt: string; mfaVerifiedAt?: string;
  revoked: boolean; flags: string[];
}
export interface IdentityDevice {
  id: string; username: string; label: string;
  registeredAt: string; revoked: boolean;
  signals: { name: string; value: string;
    kind: "verified" | "heuristic" }[];
}
export interface IdentityApiKey {
  id: string; username: string; label: string;
  keyHash: string; prefix: string; scopes: string[];
  createdAt: string; expiresAt?: string; revoked: boolean;
  lastUsedAt?: string;
}
export interface IdentityAuditEntry {
  at: string; actor: string; action: string; detail: string;
}
export interface IdentityAuthEvent {
  type: string; username: string; at: string; detail: string;
}
export interface PolicyDecision {
  at: string; username: string; action: IdentityAction;
  resourceScope?: string; allowed: boolean; reasons: string[];
}

export interface IdentityOptions {
  iterations?: number; sessionTtlMs?: number; idleMs?: number;
  stepUpMs?: number; lockoutThreshold?: number; lockoutMs?: number;
}

function idNow(nowMs?: number): string {
  return new Date(nowMs ?? Date.now()).toISOString();
}
function idClean(value: unknown, max: number): string {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}
function idIsRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{2,31}$/i;

export class IdentityStore {
  enabled = false;
  users: IdentityUser[] = [];
  sessions: IdentitySession[] = [];
  devices: IdentityDevice[] = [];
  apiKeys: IdentityApiKey[] = [];
  audit: IdentityAuditEntry[] = [];
  authEvents: IdentityAuthEvent[] = [];
  policyLog: PolicyDecision[] = [];
  private counters: Record<string, number> = {};
  private readonly iterations: number;
  private readonly sessionTtlMs: number;
  private readonly idleMs: number;
  private readonly stepUpMs: number;
  private readonly lockoutThreshold: number;
  private readonly lockoutMs: number;

  constructor(options: IdentityOptions = {}) {
    this.iterations = Math.max(1000,
      options.iterations ?? PBKDF2_ITERATIONS);
    this.sessionTtlMs = options.sessionTtlMs ?? 12 * 3600_000;
    this.idleMs = options.idleMs ?? 30 * 60_000;
    this.stepUpMs = options.stepUpMs ?? 5 * 60_000;
    this.lockoutThreshold = options.lockoutThreshold ?? 5;
    this.lockoutMs = options.lockoutMs ?? 15 * 60_000;
  }

  private nextId(prefix: string): string {
    this.counters[prefix] = (this.counters[prefix] ?? 0) + 1;
    return `${prefix}-${String(this.counters[prefix]).padStart(4, "0")}`;
  }
  private log(actor: string, action: string, detail: string,
    nowMs?: number): void {
    this.audit.push({ at: idNow(nowMs), actor, action,
      detail: detail.slice(0, 300) });
    if (this.audit.length > IDENTITY_LIMITS.maxAudit) {
      this.audit.splice(0, this.audit.length - IDENTITY_LIMITS.maxAudit);
    }
  }
  private emit(type: string, username: string, detail: string,
    nowMs?: number): void {
    // Auth events carry username + type only — never secrets/PII.
    this.authEvents.push({ type, username, at: idNow(nowMs),
      detail: detail.slice(0, 200) });
    if (this.authEvents.length > IDENTITY_LIMITS.maxAuthEvents) {
      this.authEvents.splice(0,
        this.authEvents.length - IDENTITY_LIMITS.maxAuthEvents);
    }
  }
  /** Drain pending auth events for the Phase 24 SOC engine. */
  drainAuthEvents(): IdentityAuthEvent[] {
    const out = this.authEvents;
    this.authEvents = [];
    return out;
  }

  user(username: string): IdentityUser | undefined {
    const wanted = username.trim().toLowerCase();
    return this.users.find((u) => u.username.toLowerCase() === wanted);
  }

  private checkPasswordPolicy(username: string, password: string): void {
    if (password.length < 10) throw new Error("password-too-short");
    if (password.toLowerCase() === username.toLowerCase()) {
      throw new Error("password-equals-username");
    }
  }
  private async makeVerifier(password: string): Promise<{
    saltHex: string; verifierHex: string; iterations: number;
  }> {
    const saltHex = idToHex(idRandomBytes(16));
    const verifierHex = await pbkdf2Hex(
      password, saltHex, this.iterations);
    return { saltHex, verifierHex, iterations: this.iterations };
  }
  private async passwordMatches(
    user: IdentityUser, password: string,
  ): Promise<boolean> {
    const candidate = await pbkdf2Hex(
      password, user.saltHex, user.iterations);
    return idConstantTimeEqual(candidate, user.verifierHex);
  }

  /** Opt-in first-run setup. No default credentials exist. */
  async enableIdentity(
    username: string, password: string, nowMs?: number,
  ): Promise<IdentityUser> {
    if (this.enabled) throw new Error("identity-already-enabled");
    const name = idClean(username, 32);
    if (!USERNAME_RE.test(name)) throw new Error("invalid-username");
    this.checkPasswordPolicy(name, password);
    const verifier = await this.makeVerifier(password);
    const user: IdentityUser = {
      username: name, role: "administrator", scopes: [],
      ...verifier, disabled: false, createdAt: idNow(nowMs),
      failedAttempts: 0, mfaEnabled: false, lastTotpStep: -1,
      recoveryCodeHashes: [],
    };
    this.users.push(user);
    this.enabled = true;
    this.log(name, "identity-enabled", "first administrator created",
      nowMs);
    this.emit("admin-action", name, "identity enabled", nowMs);
    return user;
  }

  private requireSession(
    token: string, nowMs?: number,
  ): { session: IdentitySession; user: IdentityUser } {
    const session = this.validateSession(token, nowMs);
    if (!session) throw new Error("invalid-session");
    const user = this.user(session.username);
    if (!user || user.disabled) throw new Error("invalid-session");
    return { session, user };
  }

  /** Zero-trust authorization: deny by default; role permission +
   * session validity + resource scope + (for sensitive actions)
   * fresh step-up and MFA-when-enrolled are all checked per action.
   * When identity is not enabled, existing tools keep working. */
  authorize(
    token: string, action: IdentityAction,
    options: { resourceScope?: string; nowMs?: number } = {},
  ): PolicyDecision {
    const nowMs = options.nowMs ?? Date.now();
    const reasons: string[] = [];
    let username = "";
    let allowed = false;
    if (!this.enabled) {
      allowed = true;
      reasons.push("identity-not-enabled: opt-in local identity is "
        + "off, existing tools keep working");
    } else {
      const session = this.validateSession(token, nowMs);
      if (!session) {
        reasons.push("no valid session");
      } else {
        username = session.username;
        const user = this.user(username);
        if (!user || user.disabled) {
          reasons.push("account disabled or missing");
        } else if (!identityRoleCan(user.role, action)) {
          reasons.push(`role ${user.role} lacks ${action}`);
        } else if (options.resourceScope
          && user.role !== "administrator"
          && !user.scopes.includes(options.resourceScope)
          && !user.scopes.includes("*")) {
          reasons.push(`no access to scope ${options.resourceScope}`);
        } else if (SENSITIVE_ACTIONS.includes(action)
          && nowMs - Date.parse(session.authenticatedAt)
            > this.stepUpMs) {
          reasons.push("step-up re-authentication required");
        } else if (SENSITIVE_ACTIONS.includes(action)
          && user.mfaEnabled
          && (!session.mfaVerifiedAt
            || nowMs - Date.parse(session.mfaVerifiedAt)
              > this.stepUpMs)) {
          reasons.push("MFA verification required for sensitive action");
        } else {
          allowed = true;
          reasons.push(`role ${user.role} permitted; session valid`
            + (options.resourceScope
              ? `; scope ${options.resourceScope} granted` : "")
            + (SENSITIVE_ACTIONS.includes(action)
              ? "; step-up fresh" : ""));
        }
      }
    }
    const decision: PolicyDecision = {
      at: idNow(nowMs), username, action,
      resourceScope: options.resourceScope, allowed, reasons,
    };
    this.policyLog.push(decision);
    if (this.policyLog.length > IDENTITY_LIMITS.maxPolicyLog) {
      this.policyLog.splice(0,
        this.policyLog.length - IDENTITY_LIMITS.maxPolicyLog);
    }
    return decision;
  }
  private requireAuthorized(
    token: string, action: IdentityAction,
    options: { resourceScope?: string; nowMs?: number } = {},
  ): { session: IdentitySession; user: IdentityUser } {
    const decision = this.authorize(token, action, options);
    if (!decision.allowed) {
      throw new Error(`permission-denied: ${decision.reasons.join("; ")}`);
    }
    return this.requireSession(token, options.nowMs);
  }

  async createUser(
    actorToken: string,
    input: { username: string; password: string;
      role: IdentityRole; scopes?: string[] },
    nowMs?: number,
  ): Promise<IdentityUser> {
    const { user: actor } = this.requireAuthorized(
      actorToken, "admin.users", { nowMs });
    const name = idClean(input.username, 32);
    if (!USERNAME_RE.test(name)) throw new Error("invalid-username");
    if (this.user(name)) throw new Error("username-taken");
    if (!IDENTITY_ROLES.includes(input.role)) {
      throw new Error("invalid-role");
    }
    if (this.users.length >= IDENTITY_LIMITS.maxUsers) {
      throw new Error("user-limit");
    }
    this.checkPasswordPolicy(name, input.password);
    const verifier = await this.makeVerifier(input.password);
    const user: IdentityUser = {
      username: name, role: input.role,
      scopes: (input.scopes ?? []).map((s) => idClean(s, 80))
        .filter(Boolean).slice(0, 50),
      ...verifier, disabled: false, createdAt: idNow(nowMs),
      failedAttempts: 0, mfaEnabled: false, lastTotpStep: -1,
      recoveryCodeHashes: [],
    };
    this.users.push(user);
    this.log(actor.username, "user-created",
      `${name} role=${input.role}`, nowMs);
    this.emit("admin-action", actor.username,
      `user created: ${name}`, nowMs);
    return user;
  }

  setUserRole(actorToken: string, username: string,
    role: IdentityRole, nowMs?: number): void {
    const { user: actor } = this.requireAuthorized(
      actorToken, "admin.users", { nowMs });
    const target = this.user(username);
    if (!target) throw new Error("unknown-user");
    if (!IDENTITY_ROLES.includes(role)) throw new Error("invalid-role");
    if (target.role === "administrator" && role !== "administrator"
      && this.users.filter((u) => u.role === "administrator"
        && !u.disabled).length <= 1) {
      throw new Error("last-administrator");
    }
    target.role = role;
    this.revokeAllSessions(target.username, nowMs);
    this.log(actor.username, "role-changed",
      `${target.username} -> ${role}`, nowMs);
    this.emit("permission-change", actor.username,
      `${target.username} role=${role}`, nowMs);
  }
  setUserScopes(actorToken: string, username: string,
    scopes: string[], nowMs?: number): void {
    const { user: actor } = this.requireAuthorized(
      actorToken, "admin.users", { nowMs });
    const target = this.user(username);
    if (!target) throw new Error("unknown-user");
    target.scopes = scopes.map((s) => idClean(s, 80))
      .filter(Boolean).slice(0, 50);
    this.log(actor.username, "scopes-changed",
      `${target.username} scopes=${target.scopes.join(",")}`, nowMs);
    this.emit("permission-change", actor.username,
      `${target.username} scopes updated`, nowMs);
  }
  setUserDisabled(actorToken: string, username: string,
    disabled: boolean, nowMs?: number): void {
    const { user: actor } = this.requireAuthorized(
      actorToken, "admin.users", { nowMs });
    const target = this.user(username);
    if (!target) throw new Error("unknown-user");
    if (disabled && target.username === actor.username) {
      throw new Error("cannot-disable-self");
    }
    target.disabled = disabled;
    if (disabled) this.revokeAllSessions(target.username, nowMs);
    this.log(actor.username,
      disabled ? "user-disabled" : "user-enabled",
      target.username, nowMs);
    this.emit("admin-action", actor.username,
      `${target.username} ${disabled ? "disabled" : "enabled"}`,
      nowMs);
  }
  deleteUser(actorToken: string, username: string,
    nowMs?: number): void {
    const { user: actor } = this.requireAuthorized(
      actorToken, "admin.users", { nowMs });
    const target = this.user(username);
    if (!target) throw new Error("unknown-user");
    if (target.username === actor.username) {
      throw new Error("cannot-delete-self");
    }
    this.revokeAllSessions(target.username, nowMs);
    this.users = this.users.filter((u) => u !== target);
    this.apiKeys = this.apiKeys.filter(
      (k) => k.username !== target.username);
    this.log(actor.username, "user-deleted", target.username, nowMs);
    this.emit("admin-action", actor.username,
      `user deleted: ${target.username}`, nowMs);
  }

  private newSession(user: IdentityUser, deviceLabel: string,
    mfaVerified: boolean, nowMs?: number,
    deviceId?: string): { token: string; session: IdentitySession } {
    const token = idToHex(idRandomBytes(32));
    const flags: string[] = [];
    const knownLabels = new Set(this.sessions
      .filter((s) => s.username === user.username)
      .map((s) => s.deviceLabel));
    if (knownLabels.size && !knownLabels.has(deviceLabel)) {
      flags.push("new-device-label: review");
    }
    if (user.failedAttempts >= 3) {
      flags.push("recent-failed-attempts: review");
    }
    const session: IdentitySession = {
      id: this.nextId("SES"), tokenHash: sha256Hex(token),
      username: user.username, deviceLabel, deviceId,
      createdAt: idNow(nowMs), lastSeenAt: idNow(nowMs),
      expiresAt: idNow((nowMs ?? Date.now()) + this.sessionTtlMs),
      authenticatedAt: idNow(nowMs),
      mfaVerifiedAt: mfaVerified ? idNow(nowMs) : undefined,
      revoked: false, flags,
    };
    this.sessions.push(session);
    const mine = this.sessions.filter(
      (s) => s.username === user.username && !s.revoked);
    if (mine.length > IDENTITY_LIMITS.maxSessionsPerUser) {
      mine.slice(0, mine.length - IDENTITY_LIMITS.maxSessionsPerUser)
        .forEach((s) => { s.revoked = true; });
    }
    this.emit("session-created", user.username,
      `session ${session.id}`, nowMs);
    return { token, session };
  }

  validateSession(token: string, nowMs?: number):
    IdentitySession | null {
    if (!token) return null;
    const hash = sha256Hex(token);
    const session = this.sessions.find(
      (s) => idConstantTimeEqual(s.tokenHash, hash));
    if (!session || session.revoked) return null;
    const now = nowMs ?? Date.now();
    if (now > Date.parse(session.expiresAt)) return null;
    if (now - Date.parse(session.lastSeenAt) > this.idleMs) {
      return null;
    }
    session.lastSeenAt = idNow(nowMs);
    return session;
  }
  listSessions(token: string, nowMs?: number): IdentitySession[] {
    const { user } = this.requireSession(token, nowMs);
    return this.sessions.filter((s) => s.username === user.username);
  }
  revokeSession(token: string, sessionId: string,
    nowMs?: number): void {
    const { user } = this.requireSession(token, nowMs);
    const session = this.sessions.find((s) => s.id === sessionId);
    if (!session) throw new Error("unknown-session");
    if (session.username !== user.username
      && user.role !== "administrator") {
      throw new Error("permission-denied: not your session");
    }
    session.revoked = true;
    this.log(user.username, "session-revoked", sessionId, nowMs);
    this.emit("session-revoked", user.username, sessionId, nowMs);
  }
  revokeAllSessions(username: string, nowMs?: number,
    exceptToken?: string): number {
    let count = 0;
    const exceptHash = exceptToken ? sha256Hex(exceptToken) : "";
    for (const session of this.sessions) {
      if (session.username === username && !session.revoked
        && session.tokenHash !== exceptHash) {
        session.revoked = true;
        count++;
      }
    }
    if (count) {
      this.emit("session-revoked", username,
        `${count} session(s) revoked`, nowMs);
    }
    return count;
  }
  logout(token: string, nowMs?: number): void {
    const session = this.validateSession(token, nowMs);
    if (session) {
      session.revoked = true;
      this.log(session.username, "logout", session.id, nowMs);
      this.emit("session-revoked", session.username,
        `logout ${session.id}`, nowMs);
    }
  }
  /** Rotate the session token (privilege change / periodic). */
  rotateSession(token: string, nowMs?: number):
    { token: string; session: IdentitySession } {
    const { session, user } = this.requireSession(token, nowMs);
    session.revoked = true;
    const fresh = this.newSession(user, session.deviceLabel,
      Boolean(session.mfaVerifiedAt), nowMs, session.deviceId);
    fresh.session.authenticatedAt = session.authenticatedAt;
    fresh.session.mfaVerifiedAt = session.mfaVerifiedAt;
    this.log(user.username, "session-rotated", fresh.session.id,
      nowMs);
    return fresh;
  }

  private async verifySecondFactor(
    user: IdentityUser,
    input: { totpCode?: string; recoveryCode?: string },
    nowMs?: number,
  ): Promise<boolean> {
    if (input.totpCode && user.totpSecretBase32) {
      const step = await totpVerify(
        user.totpSecretBase32, input.totpCode, nowMs ?? Date.now());
      if (step !== null && step > user.lastTotpStep) {
        user.lastTotpStep = step;
        return true;
      }
      return false;
    }
    if (input.recoveryCode) {
      const normalized = input.recoveryCode.toUpperCase()
        .replace(/[^A-Z0-9]/g, "");
      const hash = sha256Hex(normalized);
      const idx = user.recoveryCodeHashes.findIndex(
        (h) => idConstantTimeEqual(h, hash));
      if (idx >= 0) {
        user.recoveryCodeHashes.splice(idx, 1);
        this.emit("recovery", user.username,
          "recovery code used", nowMs);
        return true;
      }
    }
    return false;
  }

  async login(
    username: string, password: string,
    options: { totpCode?: string; recoveryCode?: string;
      deviceLabel?: string; deviceId?: string; nowMs?: number } = {},
  ): Promise<{ token: string; session: IdentitySession }> {
    if (!this.enabled) throw new Error("identity-not-enabled");
    const nowMs = options.nowMs ?? Date.now();
    const user = this.user(username);
    const fail = (reason: string): never => {
      if (user) {
        user.failedAttempts++;
        if (user.failedAttempts >= this.lockoutThreshold) {
          user.lockedUntil = idNow(nowMs + this.lockoutMs);
        }
      }
      this.emit("login-failed", idClean(username, 32), reason, nowMs);
      throw new Error(reason);
    };
    if (!user || user.disabled) fail("invalid-credentials");
    if (user!.lockedUntil
      && nowMs < Date.parse(user!.lockedUntil)) {
      this.emit("login-failed", user!.username, "locked-out", nowMs);
      throw new Error("locked-out");
    }
    if (!(await this.passwordMatches(user!, password))) {
      fail("invalid-credentials");
    }
    let mfaVerified = false;
    if (user!.mfaEnabled) {
      if (!options.totpCode && !options.recoveryCode) {
        this.emit("login-failed", user!.username,
          "mfa-required", nowMs);
        throw new Error("mfa-required");
      }
      mfaVerified = await this.verifySecondFactor(
        user!, options, nowMs);
      if (!mfaVerified) fail("invalid-mfa-code");
      this.emit("mfa-verified", user!.username, "login", nowMs);
    }
    user!.failedAttempts = 0;
    user!.lockedUntil = undefined;
    const result = this.newSession(user!,
      idClean(options.deviceLabel, 80) || "this device",
      mfaVerified, nowMs, options.deviceId);
    this.log(user!.username, "login", result.session.id, nowMs);
    this.emit("login-success", user!.username,
      result.session.id, nowMs);
    return result;
  }

  /** Step-up re-authentication for sensitive actions. */
  async stepUp(
    token: string,
    input: { password?: string; totpCode?: string;
      recoveryCode?: string },
    nowMs?: number,
  ): Promise<IdentitySession> {
    const { session, user } = this.requireSession(token, nowMs);
    let ok = false;
    if (input.password) {
      ok = await this.passwordMatches(user, input.password);
    }
    if (!ok && (input.totpCode || input.recoveryCode)
      && user.mfaEnabled) {
      ok = await this.verifySecondFactor(user, input, nowMs);
      if (ok) session.mfaVerifiedAt = idNow(nowMs);
    }
    if (!ok) {
      this.emit("login-failed", user.username,
        "step-up failed", nowMs);
      throw new Error("step-up-failed");
    }
    session.authenticatedAt = idNow(nowMs);
    if (user.mfaEnabled && input.totpCode) {
      session.mfaVerifiedAt = idNow(nowMs);
    }
    this.log(user.username, "step-up", session.id, nowMs);
    return session;
  }

  /* ---------------- MFA ---------------- */

  beginTotpEnrollment(token: string, nowMs?: number):
    { secretBase32: string; otpauthUri: string } {
    const { user } = this.requireSession(token, nowMs);
    const secretBase32 = base32Encode(idRandomBytes(20));
    user.pendingTotpSecretBase32 = secretBase32;
    const label = encodeURIComponent(
      `SafePhone BD:${user.username}`);
    const otpauthUri = `otpauth://totp/${label}`
      + `?secret=${secretBase32}&issuer=SafePhone%20BD`
      + "&algorithm=SHA1&digits=6&period=30";
    this.log(user.username, "mfa-enrollment-started", "", nowMs);
    return { secretBase32, otpauthUri };
  }
  private makeRecoveryCodes(user: IdentityUser): string[] {
    const codes: string[] = [];
    user.recoveryCodeHashes = [];
    for (let i = 0; i < IDENTITY_LIMITS.recoveryCodeCount; i++) {
      const raw = base32Encode(idRandomBytes(8)).slice(0, 12);
      const code = `${raw.slice(0, 4)}-${raw.slice(4, 8)}`
        + `-${raw.slice(8, 12)}`;
      codes.push(code);
      user.recoveryCodeHashes.push(
        sha256Hex(code.replace(/-/g, "")));
    }
    return codes;
  }
  /** MFA is enabled only after a correct code proves enrollment. */
  async confirmTotpEnrollment(
    token: string, code: string, nowMs?: number,
  ): Promise<{ recoveryCodes: string[] }> {
    const { session, user } = this.requireSession(token, nowMs);
    if (!user.pendingTotpSecretBase32) {
      throw new Error("no-pending-enrollment");
    }
    const step = await totpVerify(user.pendingTotpSecretBase32,
      code, nowMs ?? Date.now());
    if (step === null) throw new Error("invalid-mfa-code");
    user.totpSecretBase32 = user.pendingTotpSecretBase32;
    user.pendingTotpSecretBase32 = undefined;
    user.mfaEnabled = true;
    user.lastTotpStep = step;
    session.mfaVerifiedAt = idNow(nowMs);
    const recoveryCodes = this.makeRecoveryCodes(user);
    this.log(user.username, "mfa-enabled", "", nowMs);
    this.emit("mfa-enrolled", user.username, "", nowMs);
    return { recoveryCodes };
  }
  async disableMfa(
    token: string,
    input: { totpCode?: string; recoveryCode?: string },
    nowMs?: number,
  ): Promise<void> {
    const { user } = this.requireSession(token, nowMs);
    if (!user.mfaEnabled) throw new Error("mfa-not-enabled");
    if (!(await this.verifySecondFactor(user, input, nowMs))) {
      throw new Error("invalid-mfa-code");
    }
    user.mfaEnabled = false;
    user.totpSecretBase32 = undefined;
    user.recoveryCodeHashes = [];
    this.log(user.username, "mfa-disabled", "", nowMs);
    this.emit("mfa-verified", user.username, "mfa disabled", nowMs);
  }
  adminResetMfa(actorToken: string, username: string,
    nowMs?: number): void {
    const { user: actor } = this.requireAuthorized(
      actorToken, "admin.users", { nowMs });
    const target = this.user(username);
    if (!target) throw new Error("unknown-user");
    target.mfaEnabled = false;
    target.totpSecretBase32 = undefined;
    target.pendingTotpSecretBase32 = undefined;
    target.recoveryCodeHashes = [];
    this.revokeAllSessions(target.username, nowMs);
    this.log(actor.username, "mfa-reset", target.username, nowMs);
    this.emit("recovery", actor.username,
      `mfa reset for ${target.username}`, nowMs);
  }
  regenerateRecoveryCodes(token: string, nowMs?: number): string[] {
    const { session, user } = this.requireSession(token, nowMs);
    const now = nowMs ?? Date.now();
    if (now - Date.parse(session.authenticatedAt) > this.stepUpMs
      || (user.mfaEnabled && (!session.mfaVerifiedAt
        || now - Date.parse(session.mfaVerifiedAt)
          > this.stepUpMs))) {
      throw new Error("permission-denied: step-up required");
    }
    if (!user.mfaEnabled) throw new Error("mfa-not-enabled");
    const codes = this.makeRecoveryCodes(user);
    this.log(user.username, "recovery-codes-regenerated", "", nowMs);
    this.emit("recovery", user.username,
      "recovery codes regenerated", nowMs);
    return codes;
  }

  /* ---------------- password / recovery ---------------- */

  async changePassword(
    token: string, currentPassword: string, newPassword: string,
    nowMs?: number,
  ): Promise<void> {
    const { user } = this.requireSession(token, nowMs);
    if (!(await this.passwordMatches(user, currentPassword))) {
      throw new Error("invalid-credentials");
    }
    this.checkPasswordPolicy(user.username, newPassword);
    Object.assign(user, await this.makeVerifier(newPassword));
    this.revokeAllSessions(user.username, nowMs, token);
    this.log(user.username, "password-changed", "", nowMs);
    this.emit("admin-action", user.username,
      "password changed", nowMs);
  }
  async adminResetPassword(
    actorToken: string, username: string, newPassword: string,
    nowMs?: number,
  ): Promise<void> {
    const { user: actor } = this.requireAuthorized(
      actorToken, "admin.users", { nowMs });
    const target = this.user(username);
    if (!target) throw new Error("unknown-user");
    this.checkPasswordPolicy(target.username, newPassword);
    Object.assign(target, await this.makeVerifier(newPassword));
    target.failedAttempts = 0;
    target.lockedUntil = undefined;
    this.revokeAllSessions(target.username, nowMs);
    this.log(actor.username, "password-reset", target.username,
      nowMs);
    this.emit("recovery", actor.username,
      `password reset for ${target.username}`, nowMs);
  }

  /* ---------------- devices ---------------- */

  registerDevice(
    token: string, label: string,
    signals: { name: string; value: string;
      kind: "verified" | "heuristic" }[] = [],
    nowMs?: number,
  ): IdentityDevice {
    const { user } = this.requireSession(token, nowMs);
    if (this.devices.length >= IDENTITY_LIMITS.maxDevices) {
      throw new Error("device-limit");
    }
    const device: IdentityDevice = {
      id: this.nextId("DEV"), username: user.username,
      label: idClean(label, 80) || "this device",
      registeredAt: idNow(nowMs), revoked: false,
      signals: signals.slice(0, 20).map((s) => ({
        name: idClean(s.name, 60), value: idClean(s.value, 120),
        kind: s.kind === "verified" ? "verified" : "heuristic",
      })),
    };
    this.devices.push(device);
    this.log(user.username, "device-registered", device.id, nowMs);
    this.emit("device-registered", user.username, device.id, nowMs);
    return device;
  }
  revokeDevice(token: string, deviceId: string,
    nowMs?: number): void {
    const { user } = this.requireSession(token, nowMs);
    const device = this.devices.find((d) => d.id === deviceId);
    if (!device) throw new Error("unknown-device");
    if (device.username !== user.username
      && user.role !== "administrator") {
      throw new Error("permission-denied: not your device");
    }
    device.revoked = true;
    for (const session of this.sessions) {
      if (session.deviceId === deviceId) session.revoked = true;
    }
    this.log(user.username, "device-revoked", deviceId, nowMs);
  }

  /* ---------------- API keys ---------------- */

  createApiKey(
    token: string,
    input: { label: string; scopes?: string[];
      expiresDays?: number },
    nowMs?: number,
  ): { key: string; record: IdentityApiKey } {
    const { user } = this.requireAuthorized(
      token, "api.access", { nowMs });
    if (this.apiKeys.length >= IDENTITY_LIMITS.maxApiKeys) {
      throw new Error("api-key-limit");
    }
    const secret = idToHex(idRandomBytes(24));
    const key = `spk_${secret}`;
    const record: IdentityApiKey = {
      id: this.nextId("KEY"), username: user.username,
      label: idClean(input.label, 80) || "api key",
      keyHash: sha256Hex(key), prefix: key.slice(0, 12),
      scopes: (input.scopes ?? []).map((s) => idClean(s, 80))
        .filter(Boolean).slice(0, 20),
      createdAt: idNow(nowMs),
      expiresAt: input.expiresDays
        ? idNow((nowMs ?? Date.now())
          + input.expiresDays * 86400_000)
        : undefined,
      revoked: false,
    };
    this.apiKeys.push(record);
    this.log(user.username, "api-key-created", record.id, nowMs);
    this.emit("admin-action", user.username,
      `api key created ${record.id}`, nowMs);
    return { key, record };
  }
  verifyApiKey(key: string, requiredScope?: string,
    nowMs?: number): IdentityApiKey | null {
    const hash = sha256Hex(key.trim());
    const record = this.apiKeys.find(
      (k) => idConstantTimeEqual(k.keyHash, hash));
    if (!record || record.revoked) return null;
    if (record.expiresAt
      && (nowMs ?? Date.now()) > Date.parse(record.expiresAt)) {
      return null;
    }
    if (requiredScope && !record.scopes.includes(requiredScope)
      && !record.scopes.includes("*")) return null;
    record.lastUsedAt = idNow(nowMs);
    return record;
  }
  revokeApiKey(token: string, keyId: string, nowMs?: number): void {
    const { user } = this.requireSession(token, nowMs);
    const record = this.apiKeys.find((k) => k.id === keyId);
    if (!record) throw new Error("unknown-api-key");
    if (record.username !== user.username
      && user.role !== "administrator") {
      throw new Error("permission-denied: not your key");
    }
    record.revoked = true;
    this.log(user.username, "api-key-revoked", keyId, nowMs);
  }
  rotateApiKey(token: string, keyId: string, nowMs?: number):
    { key: string; record: IdentityApiKey } {
    const { user } = this.requireSession(token, nowMs);
    const old = this.apiKeys.find((k) => k.id === keyId);
    if (!old) throw new Error("unknown-api-key");
    if (old.username !== user.username
      && user.role !== "administrator") {
      throw new Error("permission-denied: not your key");
    }
    old.revoked = true;
    const fresh = this.createApiKey(token,
      { label: old.label, scopes: old.scopes }, nowMs);
    this.log(user.username, "api-key-rotated",
      `${keyId} -> ${fresh.record.id}`, nowMs);
    return fresh;
  }

  summary(): {
    enabled: boolean; users: number; mfaUsers: number;
    activeSessions: number; devices: number; apiKeys: number;
    policyDecisions: number; deniedDecisions: number;
  } {
    const now = Date.now();
    return {
      enabled: this.enabled, users: this.users.length,
      mfaUsers: this.users.filter((u) => u.mfaEnabled).length,
      activeSessions: this.sessions.filter((s) => !s.revoked
        && now <= Date.parse(s.expiresAt)).length,
      devices: this.devices.filter((d) => !d.revoked).length,
      apiKeys: this.apiKeys.filter((k) => !k.revoked).length,
      policyDecisions: this.policyLog.length,
      deniedDecisions: this.policyLog.filter((d) => !d.allowed)
        .length,
    };
  }

  serialize(): string {
    return JSON.stringify({
      enabled: this.enabled, users: this.users,
      sessions: this.sessions, devices: this.devices,
      apiKeys: this.apiKeys, audit: this.audit,
      authEvents: this.authEvents, policyLog: this.policyLog,
      counters: this.counters,
    });
  }
  static deserialize(text: string,
    options: IdentityOptions = {}): IdentityStore {
    const store = new IdentityStore(options);
    try {
      const raw = JSON.parse(text) as unknown;
      if (!idIsRecord(raw)) return store;
      store.enabled = raw.enabled === true;
      const list = <T,>(v: unknown): T[] =>
        Array.isArray(v) ? v as T[] : [];
      store.users = list<IdentityUser>(raw.users)
        .filter((u) => idIsRecord(u)
          && typeof u.username === "string"
          && typeof u.verifierHex === "string");
      store.sessions = list<IdentitySession>(raw.sessions);
      store.devices = list<IdentityDevice>(raw.devices);
      store.apiKeys = list<IdentityApiKey>(raw.apiKeys);
      store.audit = list<IdentityAuditEntry>(raw.audit);
      store.authEvents = list<IdentityAuthEvent>(raw.authEvents);
      store.policyLog = list<PolicyDecision>(raw.policyLog);
      if (idIsRecord(raw.counters)) {
        store.counters = raw.counters as Record<string, number>;
      }
      if (!store.users.length) store.enabled = false;
    } catch { /* corrupt state -> empty, identity disabled */ }
    return store;
  }
}

/** JWT claim validation reusing Phase 17 decoding/HS256 verify.
 * Signature is verified only when a secret is supplied; alg=none
 * is always rejected. Token values are never returned/logged. */
export async function validateJwtClaims(
  token: string,
  options: { issuer?: string; audience?: string; secret?: string;
    nowSeconds?: number } = {},
): Promise<{ valid: boolean; errors: string[];
  subject?: string; issuer?: string; expiresAt?: string;
  signatureVerified: boolean }> {
  const errors: string[] = [];
  let info;
  try {
    info = decodeJwt(token);
  } catch {
    return { valid: false, errors: ["malformed JWT"],
      signatureVerified: false };
  }
  const alg = String(info.header.alg ?? "");
  if (!alg || alg.toLowerCase() === "none") {
    errors.push("alg=none or missing alg is rejected");
  }
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const exp = typeof info.payload.exp === "number"
    ? info.payload.exp : undefined;
  const nbf = typeof info.payload.nbf === "number"
    ? info.payload.nbf : undefined;
  if (exp !== undefined && now >= exp) errors.push("token expired");
  if (nbf !== undefined && now < nbf) {
    errors.push("token not yet valid");
  }
  const iss = typeof info.payload.iss === "string"
    ? info.payload.iss : undefined;
  if (options.issuer && iss !== options.issuer) {
    errors.push("issuer mismatch");
  }
  if (options.audience) {
    const aud = info.payload.aud;
    const audiences = Array.isArray(aud) ? aud.map(String)
      : typeof aud === "string" ? [aud] : [];
    if (!audiences.includes(options.audience)) {
      errors.push("audience mismatch");
    }
  }
  let signatureVerified = false;
  if (options.secret) {
    signatureVerified = await verifyJwtHs256(token, options.secret);
    if (!signatureVerified) errors.push("signature verification failed");
  }
  return {
    valid: errors.length === 0, errors,
    subject: typeof info.payload.sub === "string"
      ? info.payload.sub : undefined,
    issuer: iss,
    expiresAt: exp ? new Date(exp * 1000).toISOString() : undefined,
    signatureVerified,
  };
}

export const IDENTITY_LIMITATIONS =
  "Local opt-in identity only: there is no backend, so authorization "
  + "is enforced in this application layer and is not "
  + "server-enforced. Web storage is not encrypted at rest; TOTP "
  + "secrets must be stored to verify codes. Passkey/WebAuthn "
  + "enrollment and Android BiometricPrompt are not implemented "
  + "(capability is reported honestly). No hardware attestation is "
  + "claimed. Passwords, recovery codes, session tokens and API "
  + "keys are stored only as verifiers/hashes and never logged.";

export function identityReportData(store: IdentityStore): unknown {
  const sum = store.summary();
  return {
    product: "SafePhone BD", version: "2.0.0",
    generatedAt: new Date().toISOString(),
    summary: sum,
    users: store.users.map((u) => ({
      username: u.username, role: u.role, scopes: u.scopes,
      disabled: u.disabled, mfaEnabled: u.mfaEnabled,
      recoveryCodesRemaining: u.recoveryCodeHashes.length,
      createdAt: u.createdAt,
    })),
    sessions: store.sessions.map((s) => ({
      id: s.id, username: s.username, deviceLabel: s.deviceLabel,
      createdAt: s.createdAt, expiresAt: s.expiresAt,
      revoked: s.revoked, flags: s.flags,
    })),
    devices: store.devices,
    apiKeys: store.apiKeys.map((k) => ({
      id: k.id, username: k.username, label: k.label,
      prefix: k.prefix, scopes: k.scopes,
      createdAt: k.createdAt, expiresAt: k.expiresAt,
      revoked: k.revoked, lastUsedAt: k.lastUsedAt,
    })),
    policyLog: store.policyLog.slice(-100),
    audit: store.audit.slice(-100),
    limitations: IDENTITY_LIMITATIONS,
  };
}
export function identityReportMarkdown(store: IdentityStore): string {
  const data = identityReportData(store) as {
    summary: ReturnType<IdentityStore["summary"]>;
    users: { username: string; role: string; mfaEnabled: boolean;
      disabled: boolean }[];
  };
  const lines = [
    "# SafePhone BD — Identity & Access Report",
    "",
    `Generated: ${new Date().toISOString()} · Version 2.0.0`,
    "",
    `- Identity enabled: ${data.summary.enabled}`,
    `- Users: ${data.summary.users} (MFA: ${data.summary.mfaUsers})`,
    `- Active sessions: ${data.summary.activeSessions}`,
    `- Devices: ${data.summary.devices} · API keys: `
      + `${data.summary.apiKeys}`,
    `- Policy decisions: ${data.summary.policyDecisions} `
      + `(denied ${data.summary.deniedDecisions})`,
    "",
    "## Users",
    "",
    ...(data.users.length
      ? data.users.map((u) => `- ${u.username} — ${u.role}`
        + `${u.mfaEnabled ? ", MFA on" : ""}`
        + `${u.disabled ? ", disabled" : ""}`)
      : ["- (none — identity not enabled)"]),
    "",
    "## Limitations",
    "",
    IDENTITY_LIMITATIONS,
    "",
  ];
  return lines.join("\n");
}
