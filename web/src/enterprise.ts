/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD Enterprise Administration (Phase 35) — local-first
 * organization, RBAC/ABAC and access-governance engine.
 *
 * HONEST LIMIT: SafePhone BD has NO backend/server. This is
 * application-layer local enforcement: one central authorization
 * service used by the Web UI, CLI and SDK, with tenant-scoped
 * local data namespaces. A person with device or browser-storage
 * access can bypass it by editing local data. It is NOT secure
 * cloud multi-tenancy and NOT backend-enforced authorization.
 * Real multi-tenant security requires a future backend that
 * resolves tenant context server-side (see
 * docs/DEPLOYMENT_REQUIREMENTS.md). No SSO/OIDC/SAML is claimed.
 * Authentication is reused from Phase 25 (identity.ts); this
 * module never stores passwords or session tokens. */

export const ENTERPRISE_VERSION = "1.0.0";
export const ENTERPRISE_SCHEMA_VERSION = 1;
export const ENTERPRISE_LIMITATIONS =
  "Local-first application-layer enforcement only: no backend, "
  + "no secure cloud multi-tenancy, no SSO/OIDC/SAML. Anyone with "
  + "device or browser-storage access can bypass local checks by "
  + "editing stored data. Personal/free local mode is unaffected "
  + "and never requires an organization.";

export type EntRole =
  | "platform-administrator" | "organization-owner"
  | "organization-administrator" | "security-manager"
  | "security-analyst" | "developer" | "auditor" | "read-only";

export const ENT_ROLES: EntRole[] = [
  "platform-administrator", "organization-owner",
  "organization-administrator", "security-manager",
  "security-analyst", "developer", "auditor", "read-only",
];

export const ENT_ROLE_RANK: Record<EntRole, number> = {
  "platform-administrator": 8, "organization-owner": 7,
  "organization-administrator": 6, "security-manager": 5,
  "security-analyst": 4, "developer": 3, "auditor": 2,
  "read-only": 1,
};

export type EntPermission =
  | "org:view" | "org:manage" | "members:view" | "members:invite"
  | "members:manage" | "teams:manage" | "projects:view"
  | "projects:create" | "projects:manage" | "findings:view"
  | "findings:create" | "findings:export" | "evidence:view"
  | "evidence:manage" | "policies:view" | "policies:manage"
  | "audit:view" | "audit:export" | "reviews:manage"
  | "approvals:decide" | "breakglass:request"
  | "breakglass:approve" | "integrations:manage" | "api:use"
  | "scans:run";

export const ENT_PERMISSIONS: EntPermission[] = [
  "org:view", "org:manage", "members:view", "members:invite",
  "members:manage", "teams:manage", "projects:view",
  "projects:create", "projects:manage", "findings:view",
  "findings:create", "findings:export", "evidence:view",
  "evidence:manage", "policies:view", "policies:manage",
  "audit:view", "audit:export", "reviews:manage",
  "approvals:decide", "breakglass:request", "breakglass:approve",
  "integrations:manage", "api:use", "scans:run",
];

/** Least-privilege permission matrix. Inheritance is explicit in
 * this table only — a role has exactly the listed permissions;
 * explicit per-member denies always override grants. */
export const ENT_ROLE_PERMISSIONS: Record<EntRole, EntPermission[]> = {
  "platform-administrator": [...ENT_PERMISSIONS],
  "organization-owner": [...ENT_PERMISSIONS],
  "organization-administrator": [
    "org:view", "org:manage", "members:view", "members:invite",
    "members:manage", "teams:manage", "projects:view",
    "projects:create", "projects:manage", "findings:view",
    "findings:export", "evidence:view", "policies:view",
    "policies:manage", "audit:view", "audit:export",
    "reviews:manage", "approvals:decide", "breakglass:request",
    "breakglass:approve", "integrations:manage", "api:use",
  ],
  "security-manager": [
    "org:view", "members:view", "teams:manage", "projects:view",
    "projects:create", "projects:manage", "findings:view",
    "findings:create", "findings:export", "evidence:view",
    "evidence:manage", "policies:view", "audit:view",
    "audit:export", "reviews:manage", "approvals:decide",
    "breakglass:request", "breakglass:approve", "api:use",
    "scans:run",
  ],
  "security-analyst": [
    "org:view", "members:view", "projects:view", "findings:view",
    "findings:create", "evidence:view", "evidence:manage",
    "policies:view", "breakglass:request", "api:use", "scans:run",
  ],
  "developer": [
    "org:view", "members:view", "projects:view",
    "projects:create", "findings:view", "findings:create",
    "breakglass:request", "api:use", "scans:run",
  ],
  "auditor": [
    "org:view", "members:view", "projects:view", "findings:view",
    "evidence:view", "policies:view", "audit:view", "audit:export",
  ],
  "read-only": ["org:view", "projects:view", "findings:view"],
};

export const KNOWN_MODULES = [
  "url", "headers", "cert", "dns", "source", "api", "forensics",
  "supply", "risk", "research", "soc", "identity", "crypto",
  "network", "malware", "cloud", "automation", "secintel", "lab",
  "devws", "release", "enterprise",
];

export interface TenantPolicy {
  enabledModules: string[];
  retentionDays: number;
  evidenceRetentionDays: number;
  exportAllowed: boolean;
  apiAllowed: boolean;
  rateLimitPerMinute: number;
  recordQuota: number;
  approvalRequiredForSensitiveGrants: boolean;
  scanPolicy: "manual" | "app-open" | "disabled";
}
export function defaultPolicy(): TenantPolicy {
  return {
    enabledModules: [...KNOWN_MODULES], retentionDays: 365,
    evidenceRetentionDays: 365, exportAllowed: true,
    apiAllowed: true, rateLimitPerMinute: 120, recordQuota: 10000,
    approvalRequiredForSensitiveGrants: true, scanPolicy: "manual",
  };
}
export function validatePolicy(p: TenantPolicy): string[] {
  const errors: string[] = [];
  if (!Array.isArray(p.enabledModules)
    || p.enabledModules.some((m) => !KNOWN_MODULES.includes(m))) {
    errors.push("enabledModules contains an unknown module");
  }
  for (const [k, v, lo, hi] of [
    ["retentionDays", p.retentionDays, 1, 3650],
    ["evidenceRetentionDays", p.evidenceRetentionDays, 1, 3650],
    ["rateLimitPerMinute", p.rateLimitPerMinute, 1, 100000],
    ["recordQuota", p.recordQuota, 1, 1000000],
  ] as const) {
    if (!Number.isFinite(v) || v < lo || v > hi) {
      errors.push(`${k} must be ${lo}-${hi}`);
    }
  }
  if (!["manual", "app-open", "disabled"].includes(p.scanPolicy)) {
    errors.push("scanPolicy invalid");
  }
  return errors;
}

export interface Organization {
  id: string; name: string; createdBy: string; createdAt: string;
  settings: Record<string, string>; policy: TenantPolicy;
}
export interface EntWorkspace {
  id: string; orgId: string; name: string; createdAt: string;
}
export interface EntTeam {
  id: string; orgId: string; name: string; createdAt: string;
}
export interface EntProject {
  id: string; orgId: string; workspaceId?: string; name: string;
  restricted: boolean;
  classification: "internal" | "confidential";
  createdAt: string;
}
export interface EntMember {
  orgId: string; username: string; role: EntRole;
  status: "active" | "suspended";
  deniedPermissions: EntPermission[];
  joinedAt: string; lastActiveAt: string;
}
export interface Invitation {
  id: string; orgId: string; username: string; role: EntRole;
  tokenHash: string; expiresAt: string; createdBy: string;
  usedAt?: string; revoked: boolean;
}
export type RecordKind = "finding" | "asset" | "evidence"
  | "report" | "credential-ref" | "policy" | "scan-result";
export interface TenantRecord {
  id: string; orgId: string; projectId?: string; kind: RecordKind;
  title: string; classification: "internal" | "confidential";
  createdBy: string; createdAt: string;
  data: Record<string, unknown>;
}
export interface EntAuditEntry {
  seq: number; at: string; actor: string; orgId: string;
  action: string; target: string; result: "ok" | "denied";
  reason: string; correlationId: string;
  before?: string; after?: string; prevHash: string; hash: string;
}
export interface MembershipEvent {
  at: string; orgId: string; username: string; event: string;
  actor: string; detail: string;
}
export interface AccessReviewItem {
  username: string; role: EntRole;
  decision: "pending" | "approved" | "revoked";
}
export interface AccessReview {
  id: string; orgId: string; createdBy: string; createdAt: string;
  privilegedOnly: boolean; items: AccessReviewItem[];
  status: "open" | "completed";
}
export interface ApprovalRequest {
  id: string; orgId: string; requestedBy: string; kind: string;
  targetUsername: string; role?: EntRole;
  permissions?: EntPermission[]; reason: string;
  status: "pending" | "approved" | "rejected";
  decidedBy?: string; createdAt: string;
}
export interface TempGrant {
  id: string; orgId: string; username: string;
  permissions: EntPermission[]; reason: string;
  approvedBy: string; expiresAt: string; revoked: boolean;
}
export interface SharedResource {
  id: string; kind: "threat-intel" | "vuln-db" | "rule-pack"
    | "standard";
  name: string; version: string; readOnly: true;
}
export interface JobContext {
  orgId: string; actor: string; projectId?: string;
  correlationId: string; createdAt: string;
}
export interface AuthDecision {
  allowed: boolean; reasons: string[]; role?: EntRole;
}

/* ---- synchronous SHA-256 (audit chain + invitation tokens) ---- */
const SHA_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b,
  0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
  0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
  0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152,
  0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
  0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
  0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
  0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
  0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
export function entSha256(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array(
    Math.ceil((bytes.length + 9) / 64) * 64);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 4, bitLen >>> 0);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 2 ** 32));
  const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18)
        ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19)
        ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + s1 + ch + SHA_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }
  return h.map((x) => x.toString(16).padStart(8, "0")).join("");
}

function entNowIso(nowMs?: number): string {
  return new Date(nowMs ?? Date.now()).toISOString();
}
function entClean(v: unknown, max = 120): string {
  return typeof v === "string" ? v.trim().slice(0, max) : "";
}
function entRandomToken(): string {
  const bytes = new Uint8Array(24);
  const c = (globalThis as { crypto?: Crypto }).crypto;
  // Phase 59: fail closed. A session/invite token must never be
  // minted from Math.random when WebCrypto is unavailable.
  if (!c?.getRandomValues) throw new Error("webcrypto-unavailable");
  c.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
const SECRET_RE = /(password|secret|token|private[-_ ]?key|api[-_ ]?key)/i;
export function redactEntValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactEntValue);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(
      value as Record<string, unknown>)) {
      out[k] = SECRET_RE.test(k) ? "[redacted]" : redactEntValue(v);
    }
    return out;
  }
  return value;
}

/** Structural view of the Phase 25 identity store — reused, never
 * duplicated. The host passes the real IdentityStore. */
export interface IdentityLike {
  validateSession(token: string, nowMs?: number):
    { username: string } | null;
  user(username: string): { disabled: boolean; role: string }
    | undefined;
  revokeAllSessions(username: string, nowMs?: number): void;
}
export function resolveActor(
  identity: IdentityLike, token: string, nowMs?: number,
): string {
  const session = identity.validateSession(token, nowMs);
  if (!session) throw new Error("invalid-session");
  const user = identity.user(session.username);
  if (!user || user.disabled) throw new Error("invalid-session");
  return session.username;
}

export class EnterpriseStore {
  schemaVersion = ENTERPRISE_SCHEMA_VERSION;
  organizations: Organization[] = [];
  workspaces: EntWorkspace[] = [];
  teams: EntTeam[] = [];
  projects: EntProject[] = [];
  members: EntMember[] = [];
  teamMembers: { teamId: string; username: string }[] = [];
  projectMembers: { projectId: string; username: string }[] = [];
  invitations: Invitation[] = [];
  records: TenantRecord[] = [];
  reviews: AccessReview[] = [];
  approvals: ApprovalRequest[] = [];
  tempGrants: TempGrant[] = [];
  audit: EntAuditEntry[] = [];
  membershipHistory: MembershipEvent[] = [];
  shared: SharedResource[] = [
    { id: "shared-intel", kind: "threat-intel",
      name: "Imported global threat intelligence (Phase 16)",
      version: "1.0.0", readOnly: true },
    { id: "shared-rules", kind: "rule-pack",
      name: "Built-in signed rule catalog (Phase 23)",
      version: "1.0.0", readOnly: true },
    { id: "shared-standards", kind: "standard",
      name: "OWASP/CIS framework references (Phase 21)",
      version: "1.0.0", readOnly: true },
  ];
  platformAdmins: string[] = [];
  private counters: Record<string, number> = {};
  private cache = new Map<string, unknown>();
  private rateBuckets = new Map<string, number[]>();
  /** Host hook: wire to IdentityStore.revokeAllSessions so
   * suspension/removal invalidates Phase 25 sessions. */
  onAccessRevoked: ((username: string) => void) | null = null;

  private nextId(prefix: string): string {
    this.counters[prefix] = (this.counters[prefix] ?? 0) + 1;
    return `${prefix}-${String(this.counters[prefix]).padStart(4, "0")}`;
  }
  org(orgId: string): Organization | undefined {
    return this.organizations.find((o) => o.id === orgId);
  }
  member(orgId: string, username: string): EntMember | undefined {
    const u = username.toLowerCase();
    return this.members.find((m) => m.orgId === orgId
      && m.username.toLowerCase() === u);
  }
  private logAudit(actor: string, orgId: string, action: string,
    target: string, result: "ok" | "denied", reason = "",
    before?: string, after?: string, nowMs?: number): void {
    const prevHash = this.audit.length
      ? this.audit[this.audit.length - 1].hash : "genesis";
    const entry: EntAuditEntry = {
      seq: this.audit.length + 1, at: entNowIso(nowMs), actor, orgId,
      action, target: entClean(target, 160), result,
      reason: entClean(reason, 200),
      correlationId: this.nextId("corr"),
      before: before ? entClean(before, 160) : undefined,
      after: after ? entClean(after, 160) : undefined,
      prevHash, hash: "",
    };
    entry.hash = entSha256(JSON.stringify(
      { ...entry, hash: undefined }));
    this.audit.push(entry);
  }
  verifyAuditChain(): boolean {
    let prev = "genesis";
    for (const e of this.audit) {
      if (e.prevHash !== prev) return false;
      if (entSha256(JSON.stringify({ ...e, hash: undefined }))
        !== e.hash) return false;
      prev = e.hash;
    }
    return true;
  }
  private history(orgId: string, username: string, event: string,
    actor: string, detail: string, nowMs?: number): void {
    this.membershipHistory.push({
      at: entNowIso(nowMs), orgId, username, event, actor,
      detail: entClean(detail, 200),
    });
  }

  /* ---------- central authorization (single code path) ---------- */
  authorize(actor: string, orgId: string,
    permission: EntPermission,
    opts: { projectId?: string;
      classification?: "internal" | "confidential";
      nowMs?: number } = {}): AuthDecision {
    const reasons: string[] = [];
    const org = this.org(orgId);
    if (!org) return { allowed: false, reasons: ["organization not found"] };
    const isPlatform = this.platformAdmins.includes(actor);
    const m = this.member(orgId, actor);
    // Membership is always validated against stored records; a
    // caller-supplied tenant ID alone grants nothing.
    if (!m && !isPlatform) {
      return { allowed: false,
        reasons: ["actor is not a member of this organization"] };
    }
    if (m && m.status !== "active" && !isPlatform) {
      return { allowed: false, reasons: ["membership suspended"],
        role: m.role };
    }
    const role: EntRole = isPlatform && !m
      ? "platform-administrator" : m!.role;
    if (m?.deniedPermissions.includes(permission)) {
      return { allowed: false, role,
        reasons: [`explicit deny: ${permission}`] };
    }
    let granted = ENT_ROLE_PERMISSIONS[role].includes(permission);
    if (!granted) {
      const now = opts.nowMs ?? Date.now();
      granted = this.tempGrants.some((g) => g.orgId === orgId
        && g.username === actor && !g.revoked
        && Date.parse(g.expiresAt) > now
        && g.permissions.includes(permission));
      if (granted) reasons.push("temporary break-glass grant");
    }
    if (!granted) {
      return { allowed: false, role,
        reasons: [`role ${role} lacks ${permission}`] };
    }
    // ABAC: restricted project requires project membership
    // (owners/admins/security managers exempt by role rank).
    if (opts.projectId) {
      const project = this.projects.find((p) => p.id === opts.projectId
        && p.orgId === orgId);
      if (!project) {
        return { allowed: false, role,
          reasons: ["project not in this organization"] };
      }
      if (project.restricted && ENT_ROLE_RANK[role] < 5
        && !this.projectMembers.some((pm) =>
          pm.projectId === project.id && pm.username === actor)) {
        return { allowed: false, role,
          reasons: ["restricted project: not a project member"] };
      }
      if (project.classification === "confidential"
        && ENT_ROLE_RANK[role] < 4) {
        return { allowed: false, role,
          reasons: ["confidential project requires analyst or above"] };
      }
    }
    if (opts.classification === "confidential"
      && ENT_ROLE_RANK[role] < 4) {
      return { allowed: false, role,
        reasons: ["confidential data requires analyst or above"] };
    }
    if (permission === "findings:export"
      && !org.policy.exportAllowed && ENT_ROLE_RANK[role] < 7) {
      return { allowed: false, role,
        reasons: ["tenant policy disables export"] };
    }
    if (permission === "api:use" && !org.policy.apiAllowed
      && ENT_ROLE_RANK[role] < 7) {
      return { allowed: false, role,
        reasons: ["tenant policy disables API access"] };
    }
    reasons.push(`role ${role} grants ${permission}`);
    return { allowed: true, reasons, role };
  }
  require(actor: string, orgId: string,
    permission: EntPermission,
    opts: { projectId?: string;
      classification?: "internal" | "confidential";
      nowMs?: number } = {}): AuthDecision {
    const decision = this.authorize(actor, orgId, permission, opts);
    if (!decision.allowed) {
      this.logAudit(actor, orgId, `authorize:${permission}`, orgId,
        "denied", decision.reasons.join("; "), undefined, undefined,
        opts.nowMs);
      throw new Error(`forbidden: ${decision.reasons.join("; ")}`);
    }
    const m = this.member(orgId, actor);
    if (m) m.lastActiveAt = entNowIso(opts.nowMs);
    return decision;
  }
  checkRateLimit(actor: string, orgId: string, action: string,
    nowMs?: number): void {
    const org = this.org(orgId);
    const limit = org?.policy.rateLimitPerMinute ?? 120;
    const key = `${orgId}:${actor}:${action}`;
    const now = nowMs ?? Date.now();
    const bucket = (this.rateBuckets.get(key) ?? [])
      .filter((t) => now - t < 60_000);
    if (bucket.length >= limit) {
      this.logAudit(actor, orgId, "rate-limit", action, "denied",
        `${limit}/min exceeded`, undefined, undefined, nowMs);
      throw new Error("rate-limit-exceeded");
    }
    bucket.push(now);
    this.rateBuckets.set(key, bucket);
  }

  /* ---------- organizations & membership ---------- */
  claimPlatformAdmin(actor: string, identityRole: string,
    nowMs?: number): void {
    if (this.platformAdmins.length) {
      throw new Error("platform-admin-already-claimed");
    }
    if (identityRole !== "administrator") {
      throw new Error("forbidden: identity administrator required");
    }
    this.platformAdmins.push(actor);
    this.logAudit(actor, "-", "platform-admin-claim", actor, "ok",
      "first claim by identity administrator", undefined, undefined,
      nowMs);
  }
  createOrganization(actor: string, name: string,
    nowMs?: number): Organization {
    const orgName = entClean(name, 80);
    if (!orgName) throw new Error("organization name required");
    const org: Organization = {
      id: this.nextId("org"), name: orgName, createdBy: actor,
      createdAt: entNowIso(nowMs), settings: {}, policy: defaultPolicy(),
    };
    this.organizations.push(org);
    this.members.push({
      orgId: org.id, username: actor, role: "organization-owner",
      status: "active", deniedPermissions: [],
      joinedAt: entNowIso(nowMs), lastActiveAt: entNowIso(nowMs),
    });
    this.history(org.id, actor, "organization-created", actor,
      orgName, nowMs);
    this.logAudit(actor, org.id, "org:create", org.id, "ok", orgName,
      undefined, undefined, nowMs);
    return org;
  }
  organizationsFor(actor: string): Organization[] {
    if (this.platformAdmins.includes(actor)) {
      return [...this.organizations];
    }
    const ids = new Set(this.members
      .filter((m) => m.username === actor && m.status === "active")
      .map((m) => m.orgId));
    return this.organizations.filter((o) => ids.has(o.id));
  }
  updateOrganization(actor: string, orgId: string,
    patch: { name?: string; settings?: Record<string, string> },
    nowMs?: number): Organization {
    this.require(actor, orgId, "org:manage", { nowMs });
    const org = this.org(orgId)!;
    const before = org.name;
    if (patch.name) org.name = entClean(patch.name, 80) || org.name;
    if (patch.settings) {
      org.settings = Object.fromEntries(Object.entries(patch.settings)
        .slice(0, 50).map(([k, v]) => [entClean(k, 60), entClean(v, 200)]));
    }
    this.logAudit(actor, orgId, "org:update", orgId, "ok", "",
      before, org.name, nowMs);
    return org;
  }
  setPolicy(actor: string, orgId: string, policy: TenantPolicy,
    nowMs?: number): TenantPolicy {
    this.require(actor, orgId, "policies:manage", { nowMs });
    const errors = validatePolicy(policy);
    if (errors.length) {
      throw new Error(`invalid-policy: ${errors.join("; ")}`);
    }
    const org = this.org(orgId)!;
    const before = JSON.stringify(org.policy).slice(0, 160);
    org.policy = { ...policy,
      enabledModules: [...policy.enabledModules] };
    this.logAudit(actor, orgId, "policy:update", orgId, "ok", "",
      before, JSON.stringify(org.policy).slice(0, 160), nowMs);
    return org.policy;
  }
  invite(actor: string, orgId: string, username: string,
    role: EntRole, ttlHours = 72, nowMs?: number):
    { invitation: Invitation; token: string } {
    const decision = this.require(actor, orgId, "members:invite",
      { nowMs });
    if (!ENT_ROLES.includes(role)
      || role === "platform-administrator") {
      throw new Error("invalid-role");
    }
    if (ENT_ROLE_RANK[role] > ENT_ROLE_RANK[decision.role!]) {
      throw new Error("forbidden: cannot invite above own role");
    }
    const name = entClean(username, 32);
    if (!name) throw new Error("username required");
    if (this.member(orgId, name)) {
      throw new Error("already-a-member");
    }
    const token = entRandomToken();
    const invitation: Invitation = {
      id: this.nextId("inv"), orgId, username: name, role,
      tokenHash: entSha256(token),
      expiresAt: entNowIso((nowMs ?? Date.now())
        + Math.min(Math.max(ttlHours, 1), 720) * 3600_000),
      createdBy: actor, revoked: false,
    };
    this.invitations.push(invitation);
    this.history(orgId, name, "invited", actor, role, nowMs);
    this.logAudit(actor, orgId, "member:invite", name, "ok", role,
      undefined, undefined, nowMs);
    // Token is returned once for local handoff — never emailed,
    // never stored in plaintext.
    return { invitation, token };
  }
  acceptInvitation(actor: string, token: string,
    nowMs?: number): EntMember {
    const hash = entSha256(entClean(token, 200));
    const inv = this.invitations.find((i) => i.tokenHash === hash);
    if (!inv || inv.revoked || inv.usedAt) {
      throw new Error("invitation-invalid");
    }
    if (Date.parse(inv.expiresAt) <= (nowMs ?? Date.now())) {
      throw new Error("invitation-expired");
    }
    if (inv.username.toLowerCase() !== actor.toLowerCase()) {
      throw new Error("invitation-username-mismatch");
    }
    if (this.member(inv.orgId, actor)) {
      throw new Error("already-a-member");
    }
    inv.usedAt = entNowIso(nowMs);
    const member: EntMember = {
      orgId: inv.orgId, username: actor, role: inv.role,
      status: "active", deniedPermissions: [],
      joinedAt: entNowIso(nowMs), lastActiveAt: entNowIso(nowMs),
    };
    this.members.push(member);
    this.history(inv.orgId, actor, "joined", actor, inv.role, nowMs);
    this.logAudit(actor, inv.orgId, "member:join", actor, "ok",
      inv.role, undefined, undefined, nowMs);
    return member;
  }
  revokeInvitation(actor: string, invitationId: string,
    nowMs?: number): void {
    const inv = this.invitations.find((i) => i.id === invitationId);
    if (!inv) throw new Error("not-found");
    this.require(actor, inv.orgId, "members:manage", { nowMs });
    inv.revoked = true;
    this.logAudit(actor, inv.orgId, "member:invite-revoke",
      inv.username, "ok", "", undefined, undefined, nowMs);
  }
  private guardMemberChange(actor: string, orgId: string,
    target: EntMember, nowMs?: number): AuthDecision {
    const decision = this.require(actor, orgId, "members:manage",
      { nowMs });
    if (ENT_ROLE_RANK[target.role] > ENT_ROLE_RANK[decision.role!]
      && actor !== target.username) {
      throw new Error("forbidden: target role above actor");
    }
    return decision;
  }
  private ownerCount(orgId: string): number {
    return this.members.filter((m) => m.orgId === orgId
      && m.role === "organization-owner"
      && m.status === "active").length;
  }
  setMemberRole(actor: string, orgId: string, username: string,
    role: EntRole, nowMs?: number): EntMember {
    const target = this.member(orgId, username);
    if (!target) throw new Error("not-found");
    const decision = this.guardMemberChange(actor, orgId, target,
      nowMs);
    if (!ENT_ROLES.includes(role)
      || role === "platform-administrator") {
      throw new Error("invalid-role");
    }
    if (ENT_ROLE_RANK[role] > ENT_ROLE_RANK[decision.role!]) {
      throw new Error("forbidden: cannot grant role above own");
    }
    if (target.role === "organization-owner"
      && role !== "organization-owner"
      && this.ownerCount(orgId) <= 1) {
      throw new Error("last-owner-protected");
    }
    const before = target.role;
    target.role = role;
    this.history(orgId, username, "role-changed", actor,
      `${before} -> ${role}`, nowMs);
    this.logAudit(actor, orgId, "member:role", username, "ok", "",
      before, role, nowMs);
    return target;
  }
  setMemberDenied(actor: string, orgId: string, username: string,
    denied: EntPermission[], nowMs?: number): EntMember {
    const target = this.member(orgId, username);
    if (!target) throw new Error("not-found");
    this.guardMemberChange(actor, orgId, target, nowMs);
    target.deniedPermissions = denied
      .filter((p) => ENT_PERMISSIONS.includes(p));
    this.logAudit(actor, orgId, "member:deny", username, "ok",
      target.deniedPermissions.join(","), undefined, undefined,
      nowMs);
    return target;
  }
  suspendMember(actor: string, orgId: string, username: string,
    suspended: boolean, nowMs?: number): EntMember {
    const target = this.member(orgId, username);
    if (!target) throw new Error("not-found");
    this.guardMemberChange(actor, orgId, target, nowMs);
    if (suspended && target.role === "organization-owner"
      && this.ownerCount(orgId) <= 1) {
      throw new Error("last-owner-protected");
    }
    target.status = suspended ? "suspended" : "active";
    if (suspended) this.onAccessRevoked?.(target.username);
    this.history(orgId, username,
      suspended ? "suspended" : "reactivated", actor, "", nowMs);
    this.logAudit(actor, orgId,
      suspended ? "member:suspend" : "member:reactivate",
      username, "ok", "", undefined, undefined, nowMs);
    return target;
  }
  removeMember(actor: string, orgId: string, username: string,
    nowMs?: number): void {
    const target = this.member(orgId, username);
    if (!target) throw new Error("not-found");
    this.guardMemberChange(actor, orgId, target, nowMs);
    if (target.role === "organization-owner"
      && this.ownerCount(orgId) <= 1) {
      throw new Error("last-owner-protected");
    }
    this.members = this.members.filter((m) => m !== target);
    this.teamMembers = this.teamMembers
      .filter((t) => t.username !== username
        || this.teams.find((x) => x.id === t.teamId)?.orgId !== orgId);
    this.projectMembers = this.projectMembers
      .filter((p) => p.username !== username
        || this.projects.find((x) => x.id === p.projectId)?.orgId
          !== orgId);
    this.onAccessRevoked?.(username);
    this.history(orgId, username, "removed", actor, "", nowMs);
    this.logAudit(actor, orgId, "member:remove", username, "ok", "",
      target.role, undefined, nowMs);
  }
  listMembers(actor: string, orgId: string, nowMs?: number):
    EntMember[] {
    this.require(actor, orgId, "members:view", { nowMs });
    return this.members.filter((m) => m.orgId === orgId);
  }

  /* ---------- workspaces, teams, projects ---------- */
  createWorkspace(actor: string, orgId: string, name: string,
    nowMs?: number): EntWorkspace {
    this.require(actor, orgId, "projects:create", { nowMs });
    const ws: EntWorkspace = { id: this.nextId("ws"), orgId,
      name: entClean(name, 80) || "workspace", createdAt: entNowIso(nowMs) };
    this.workspaces.push(ws);
    this.logAudit(actor, orgId, "workspace:create", ws.id, "ok",
      ws.name, undefined, undefined, nowMs);
    return ws;
  }
  createTeam(actor: string, orgId: string, name: string,
    nowMs?: number): EntTeam {
    this.require(actor, orgId, "teams:manage", { nowMs });
    const team: EntTeam = { id: this.nextId("team"), orgId,
      name: entClean(name, 80) || "team", createdAt: entNowIso(nowMs) };
    this.teams.push(team);
    this.logAudit(actor, orgId, "team:create", team.id, "ok",
      team.name, undefined, undefined, nowMs);
    return team;
  }
  addTeamMember(actor: string, teamId: string, username: string,
    nowMs?: number): void {
    const team = this.teams.find((t) => t.id === teamId);
    if (!team) throw new Error("not-found");
    this.require(actor, team.orgId, "teams:manage", { nowMs });
    if (!this.member(team.orgId, username)) {
      throw new Error("not-an-organization-member");
    }
    if (!this.teamMembers.some((t) => t.teamId === teamId
      && t.username === username)) {
      this.teamMembers.push({ teamId, username });
    }
    this.logAudit(actor, team.orgId, "team:add-member", username,
      "ok", teamId, undefined, undefined, nowMs);
  }
  createProject(actor: string, orgId: string, name: string,
    opts: { workspaceId?: string; restricted?: boolean;
      classification?: "internal" | "confidential" } = {},
    nowMs?: number): EntProject {
    this.require(actor, orgId, "projects:create", { nowMs });
    if (opts.workspaceId && !this.workspaces.some(
      (w) => w.id === opts.workspaceId && w.orgId === orgId)) {
      throw new Error("workspace-not-in-organization");
    }
    const project: EntProject = {
      id: this.nextId("proj"), orgId,
      workspaceId: opts.workspaceId,
      name: entClean(name, 80) || "project",
      restricted: opts.restricted === true,
      classification: opts.classification ?? "internal",
      createdAt: entNowIso(nowMs),
    };
    this.projects.push(project);
    this.projectMembers.push({ projectId: project.id,
      username: actor });
    this.logAudit(actor, orgId, "project:create", project.id, "ok",
      project.name, undefined, undefined, nowMs);
    return project;
  }
  addProjectMember(actor: string, projectId: string,
    username: string, nowMs?: number): void {
    const project = this.projects.find((p) => p.id === projectId);
    if (!project) throw new Error("not-found");
    this.require(actor, project.orgId, "projects:manage",
      { projectId, nowMs });
    if (!this.member(project.orgId, username)) {
      throw new Error("not-an-organization-member");
    }
    if (!this.projectMembers.some((p) => p.projectId === projectId
      && p.username === username)) {
      this.projectMembers.push({ projectId, username });
    }
    this.logAudit(actor, project.orgId, "project:add-member",
      username, "ok", projectId, undefined, undefined, nowMs);
  }

  /* ---------- tenant-scoped records (findings/evidence/…) ---- */
  addRecord(actor: string, orgId: string,
    input: { kind: RecordKind; title: string; projectId?: string;
      classification?: "internal" | "confidential";
      data?: Record<string, unknown> }, nowMs?: number):
    TenantRecord {
    this.checkRateLimit(actor, orgId, "records:add", nowMs);
    this.require(actor, orgId,
      input.kind === "evidence" ? "evidence:manage"
        : "findings:create",
      { projectId: input.projectId,
        classification: input.classification, nowMs });
    const org = this.org(orgId)!;
    const count = this.records.filter((r) => r.orgId === orgId).length;
    if (count >= org.policy.recordQuota) {
      throw new Error("record-quota-exceeded");
    }
    const record: TenantRecord = {
      id: this.nextId("rec"), orgId, projectId: input.projectId,
      kind: input.kind, title: entClean(input.title, 160) || "record",
      classification: input.classification ?? "internal",
      createdBy: actor, createdAt: entNowIso(nowMs),
      data: redactEntValue(input.data ?? {}) as
        Record<string, unknown>,
    };
    this.records.push(record);
    this.logAudit(actor, orgId, "record:add", record.id, "ok",
      record.kind, undefined, undefined, nowMs);
    return record;
  }
  /** Object-level authorization: a record from another tenant is
   * indistinguishable from a missing one (no existence leak). */
  getRecord(actor: string, orgId: string, recordId: string,
    nowMs?: number): TenantRecord {
    const record = this.records.find((r) => r.id === recordId
      && r.orgId === orgId);
    if (!record) throw new Error("not-found");
    this.require(actor, orgId,
      record.kind === "evidence" ? "evidence:view" : "findings:view",
      { projectId: record.projectId,
        classification: record.classification, nowMs });
    return record;
  }
  listRecords(actor: string, orgId: string,
    opts: { kind?: RecordKind; projectId?: string; query?: string;
      limit?: number; offset?: number } = {}, nowMs?: number):
    { total: number; items: TenantRecord[] } {
    this.checkRateLimit(actor, orgId, "records:list", nowMs);
    this.require(actor, orgId, "findings:view",
      { projectId: opts.projectId, nowMs });
    const q = entClean(opts.query, 80).toLowerCase();
    const visible = this.records.filter((r) => r.orgId === orgId
      && (!opts.kind || r.kind === opts.kind)
      && (!opts.projectId || r.projectId === opts.projectId)
      && (!q || r.title.toLowerCase().includes(q))
      && this.authorize(actor, orgId, "findings:view",
        { projectId: r.projectId,
          classification: r.classification, nowMs }).allowed);
    const limit = Math.min(Math.max(opts.limit ?? 50, 1), 500);
    const offset = Math.max(opts.offset ?? 0, 0);
    return { total: visible.length,
      items: visible.slice(offset, offset + limit) };
  }
  exportRecords(actor: string, orgId: string,
    nowMs?: number): TenantRecord[] {
    this.require(actor, orgId, "findings:export", { nowMs });
    const items = this.listRecords(actor, orgId,
      { limit: 500 }, nowMs).items;
    this.logAudit(actor, orgId, "records:export", orgId, "ok",
      `${items.length} records`, undefined, undefined, nowMs);
    return items;
  }
  /* Tenant-prefixed cache: keys can never collide across tenants. */
  cacheSet(orgId: string, key: string, value: unknown): void {
    this.cache.set(`${orgId}::${entClean(key, 120)}`, value);
  }
  cacheGet(actor: string, orgId: string, key: string,
    nowMs?: number): unknown {
    this.require(actor, orgId, "org:view", { nowMs });
    return this.cache.get(`${orgId}::${entClean(key, 120)}`);
  }
  /* Shared resources are read-only for tenants. */
  listShared(actor: string, orgId: string, nowMs?: number):
    SharedResource[] {
    this.require(actor, orgId, "org:view", { nowMs });
    return [...this.shared];
  }
  putShared(actor: string, resource: SharedResource,
    nowMs?: number): void {
    if (!this.platformAdmins.includes(actor)) {
      throw new Error("forbidden: platform administrator only");
    }
    this.shared = this.shared.filter((s) => s.id !== resource.id);
    this.shared.push({ ...resource, readOnly: true });
    this.logAudit(actor, "-", "shared:put", resource.id, "ok",
      resource.kind, undefined, undefined, nowMs);
  }

  /* ---------- governance ---------- */
  dormantMembers(actor: string, orgId: string, days: number,
    nowMs?: number): EntMember[] {
    this.require(actor, orgId, "reviews:manage", { nowMs });
    const cutoff = (nowMs ?? Date.now()) - days * 86400_000;
    return this.members.filter((m) => m.orgId === orgId
      && Date.parse(m.lastActiveAt) < cutoff);
  }
  createAccessReview(actor: string, orgId: string,
    privilegedOnly = false, nowMs?: number): AccessReview {
    this.require(actor, orgId, "reviews:manage", { nowMs });
    const items = this.members
      .filter((m) => m.orgId === orgId
        && (!privilegedOnly || ENT_ROLE_RANK[m.role] >= 5))
      .map((m) => ({ username: m.username, role: m.role,
        decision: "pending" as const }));
    const review: AccessReview = {
      id: this.nextId("review"), orgId, createdBy: actor,
      createdAt: entNowIso(nowMs), privilegedOnly, items,
      status: "open",
    };
    this.reviews.push(review);
    this.logAudit(actor, orgId, "review:create", review.id, "ok",
      `${items.length} members`, undefined, undefined, nowMs);
    return review;
  }
  decideReviewItem(actor: string, reviewId: string,
    username: string, decision: "approved" | "revoked",
    nowMs?: number): AccessReview {
    const review = this.reviews.find((r) => r.id === reviewId);
    if (!review) throw new Error("not-found");
    this.require(actor, review.orgId, "reviews:manage", { nowMs });
    const item = review.items.find((i) => i.username === username);
    if (!item) throw new Error("not-found");
    item.decision = decision;
    if (decision === "revoked"
      && this.member(review.orgId, username)) {
      this.removeMember(actor, review.orgId, username, nowMs);
    }
    if (review.items.every((i) => i.decision !== "pending")) {
      review.status = "completed";
    }
    this.logAudit(actor, review.orgId, "review:decide", username,
      "ok", decision, undefined, undefined, nowMs);
    return review;
  }
  requestApproval(actor: string, orgId: string,
    input: { kind: string; targetUsername: string; role?: EntRole;
      permissions?: EntPermission[]; reason: string },
    nowMs?: number): ApprovalRequest {
    this.require(actor, orgId, "org:view", { nowMs });
    const req: ApprovalRequest = {
      id: this.nextId("appr"), orgId, requestedBy: actor,
      kind: entClean(input.kind, 60), targetUsername:
        entClean(input.targetUsername, 32), role: input.role,
      permissions: input.permissions,
      reason: entClean(input.reason, 300), status: "pending",
      createdAt: entNowIso(nowMs),
    };
    this.approvals.push(req);
    this.logAudit(actor, orgId, "approval:request", req.id, "ok",
      req.kind, undefined, undefined, nowMs);
    return req;
  }
  /** Separation of duties: requester can never approve own request. */
  decideApproval(actor: string, approvalId: string,
    approve: boolean, nowMs?: number): ApprovalRequest {
    const req = this.approvals.find((a) => a.id === approvalId);
    if (!req) throw new Error("not-found");
    if (req.requestedBy === actor) {
      throw new Error("separation-of-duties: requester cannot decide");
    }
    this.require(actor, req.orgId, "approvals:decide", { nowMs });
    if (req.status !== "pending") throw new Error("already-decided");
    req.status = approve ? "approved" : "rejected";
    req.decidedBy = actor;
    if (approve && req.kind === "role-grant" && req.role) {
      this.setMemberRole(actor, req.orgId, req.targetUsername,
        req.role, nowMs);
    }
    if (approve && req.kind === "break-glass" && req.permissions) {
      this.grantTemp(actor, req.orgId, req.targetUsername,
        req.permissions, req.reason, 4, nowMs);
    }
    this.logAudit(actor, req.orgId, "approval:decide", req.id, "ok",
      req.status, undefined, undefined, nowMs);
    return req;
  }
  private grantTemp(approvedBy: string, orgId: string,
    username: string, permissions: EntPermission[], reason: string,
    hours: number, nowMs?: number): TempGrant {
    const grant: TempGrant = {
      id: this.nextId("grant"), orgId, username,
      permissions: permissions
        .filter((p) => ENT_PERMISSIONS.includes(p)),
      reason: entClean(reason, 300), approvedBy,
      expiresAt: entNowIso((nowMs ?? Date.now())
        + Math.min(Math.max(hours, 1), 72) * 3600_000),
      revoked: false,
    };
    this.tempGrants.push(grant);
    this.logAudit(approvedBy, orgId, "breakglass:grant", username,
      "ok", grant.permissions.join(","), undefined,
      grant.expiresAt, nowMs);
    return grant;
  }
  /** Break-glass: request by the user, approval by someone else
   * with breakglass:approve; auto-expires (checked in authorize). */
  requestBreakGlass(actor: string, orgId: string,
    permissions: EntPermission[], reason: string,
    nowMs?: number): ApprovalRequest {
    this.require(actor, orgId, "breakglass:request", { nowMs });
    return this.requestApproval(actor, orgId, {
      kind: "break-glass", targetUsername: actor, permissions,
      reason,
    }, nowMs);
  }
  purgeExpiredGrants(nowMs?: number): number {
    const now = nowMs ?? Date.now();
    let purged = 0;
    for (const g of this.tempGrants) {
      if (!g.revoked && Date.parse(g.expiresAt) <= now) {
        g.revoked = true; purged++;
        this.logAudit("system", g.orgId, "breakglass:expired",
          g.username, "ok", g.id, undefined, undefined, nowMs);
      }
    }
    return purged;
  }

  /* ---------- audit, jobs, usage ---------- */
  searchAudit(actor: string, orgId: string, query = "",
    nowMs?: number): EntAuditEntry[] {
    this.require(actor, orgId, "audit:view", { nowMs });
    const q = entClean(query, 80).toLowerCase();
    return this.audit.filter((e) => e.orgId === orgId
      && (!q || `${e.actor} ${e.action} ${e.target}`
        .toLowerCase().includes(q)));
  }
  exportAudit(actor: string, orgId: string,
    nowMs?: number): EntAuditEntry[] {
    this.require(actor, orgId, "audit:export", { nowMs });
    const items = this.searchAudit(actor, orgId, "", nowMs);
    this.logAudit(actor, orgId, "audit:export", orgId, "ok",
      `${items.length} entries`, undefined, undefined, nowMs);
    return items;
  }
  /** Phase 30 job tenant-context propagation: context is created
   * only after membership validation and re-validated at run. */
  createJobContext(actor: string, orgId: string,
    projectId?: string, nowMs?: number): JobContext {
    this.require(actor, orgId, "api:use", { projectId, nowMs });
    return { orgId, actor, projectId,
      correlationId: this.nextId("corr"),
      createdAt: entNowIso(nowMs) };
  }
  runJob<T>(ctx: JobContext, permission: EntPermission,
    fn: () => T, nowMs?: number): T {
    // Re-validate: revocation/suspension after queueing blocks run.
    this.require(ctx.actor, ctx.orgId, permission,
      { projectId: ctx.projectId, nowMs });
    return fn();
  }
  usage(actor: string, orgId: string, nowMs?: number):
    Record<string, number> {
    this.require(actor, orgId, "org:view", { nowMs });
    return {
      members: this.members.filter((m) => m.orgId === orgId).length,
      teams: this.teams.filter((t) => t.orgId === orgId).length,
      projects: this.projects.filter((p) => p.orgId === orgId).length,
      workspaces: this.workspaces
        .filter((w) => w.orgId === orgId).length,
      records: this.records.filter((r) => r.orgId === orgId).length,
      auditEntries: this.audit.filter((e) => e.orgId === orgId).length,
      openReviews: this.reviews.filter((r) => r.orgId === orgId
        && r.status === "open").length,
      pendingApprovals: this.approvals
        .filter((a) => a.orgId === orgId && a.status === "pending")
        .length,
    };
  }
  summary(actor: string, orgId: string, nowMs?: number):
    Record<string, unknown> {
    const org = this.org(orgId);
    if (!org) throw new Error("not-found");
    this.require(actor, orgId, "org:view", { nowMs });
    return {
      organization: { id: org.id, name: org.name,
        createdBy: org.createdBy, createdAt: org.createdAt },
      policy: org.policy, usage: this.usage(actor, orgId, nowMs),
      limitations: ENTERPRISE_LIMITATIONS,
    };
  }

  /* ---------- persistence & migration ---------- */
  serialize(): string {
    return JSON.stringify({
      schemaVersion: this.schemaVersion,
      organizations: this.organizations,
      workspaces: this.workspaces, teams: this.teams,
      projects: this.projects, members: this.members,
      teamMembers: this.teamMembers,
      projectMembers: this.projectMembers,
      invitations: this.invitations, records: this.records,
      reviews: this.reviews, approvals: this.approvals,
      tempGrants: this.tempGrants, audit: this.audit,
      membershipHistory: this.membershipHistory,
      shared: this.shared, platformAdmins: this.platformAdmins,
      counters: this.counters,
    });
  }
  /** Versioned, non-destructive migration: unknown/legacy shapes
   * load what is valid and never delete personal-mode data (which
   * lives in other stores and is untouched here). */
  static deserialize(text: string): EnterpriseStore {
    const store = new EnterpriseStore();
    try {
      const raw = JSON.parse(text) as Record<string, unknown>;
      const list = <T,>(v: unknown): T[] =>
        Array.isArray(v) ? v as T[] : [];
      store.organizations = list<Organization>(raw.organizations)
        .filter((o) => o && typeof o.id === "string")
        .map((o) => ({ ...o,
          policy: { ...defaultPolicy(), ...(o.policy ?? {}) },
          settings: o.settings ?? {} }));
      store.workspaces = list(raw.workspaces);
      store.teams = list(raw.teams);
      store.projects = list(raw.projects);
      store.members = list<EntMember>(raw.members)
        .map((m) => ({ ...m,
          deniedPermissions: m.deniedPermissions ?? [],
          status: m.status ?? "active" }));
      store.teamMembers = list(raw.teamMembers);
      store.projectMembers = list(raw.projectMembers);
      store.invitations = list(raw.invitations);
      store.records = list(raw.records);
      store.reviews = list(raw.reviews);
      store.approvals = list(raw.approvals);
      store.tempGrants = list(raw.tempGrants);
      store.audit = list(raw.audit);
      store.membershipHistory = list(raw.membershipHistory);
      if (Array.isArray(raw.shared) && raw.shared.length) {
        store.shared = list(raw.shared);
      }
      store.platformAdmins = list<string>(raw.platformAdmins);
      if (raw.counters && typeof raw.counters === "object") {
        store.counters = raw.counters as Record<string, number>;
      }
      store.schemaVersion = ENTERPRISE_SCHEMA_VERSION;
    } catch { /* corrupt -> empty enterprise store, personal data safe */ }
    return store;
  }
  backup(): string { return this.serialize(); }
  static restore(text: string): EnterpriseStore {
    return EnterpriseStore.deserialize(text);
  }
}

export function enterpriseReportMarkdown(store: EnterpriseStore,
  actor: string, orgId: string): string {
  const s = store.summary(actor, orgId);
  const usage = s.usage as Record<string, number>;
  const lines = [
    "# Enterprise Administration Report (local)",
    "", `Organization: ${orgId}`,
    `Members: ${usage.members} · Teams: ${usage.teams} · `
      + `Projects: ${usage.projects} · Records: ${usage.records}`,
    `Audit entries: ${usage.auditEntries} · `
      + `Chain valid: ${store.verifyAuditChain()}`,
    "", `> ${ENTERPRISE_LIMITATIONS}`,
  ];
  return lines.join("\n");
}
