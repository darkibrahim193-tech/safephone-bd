/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Deployment & Fleet client (Phase 36).
// Talks to a user-entered self-hosted SafePhone server only when
// the user explicitly connects. No network on load, no fake
// servers: disconnected state shows honest empty guidance.
// The session token is kept in memory only, never persisted.

export const FLEET_VERSION = "1.0.0";
export const FLEET_LIMITATIONS =
  "Connects only to a SafePhone server you run yourself. " +
  "Nothing is shown until you connect and log in; there is no " +
  "hosted SafePhone cloud and no simulated fleet data.";

export interface FleetDevice {
  id: string; name: string; platform: string; status: string;
  agentVersion: string | null; compliance: string;
  lastSeenAt: string | null;
}

export interface FleetSummary {
  organizations: number;
  devices: number;
  activeDevices: number;
  staleDevices: number;
  queuedJobs: number;
  version: string;
}

export function validateServerUrl(input: string): string {
  const trimmed = input.trim().replace(/\/+$/, "");
  let url: URL;
  try { url = new URL(trimmed); } catch {
    throw new Error("invalid server URL");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("server URL must start with https:// (or http:// for localhost)");
  }
  const local = ["localhost", "127.0.0.1", "::1"].includes(url.hostname);
  if (url.protocol === "http:" && !local) {
    throw new Error(
      "refusing plain http to a remote server — use https so your " +
      "password and token are encrypted");
  }
  if (url.username || url.password) {
    throw new Error("do not put credentials in the server URL");
  }
  return trimmed;
}

export function summarizeFleet(
  orgs: unknown[], devices: FleetDevice[],
  jobs: { status: string }[], version: string,
  nowMs: number, staleDays = 7,
): FleetSummary {
  const cutoff = nowMs - staleDays * 86400e3;
  return {
    organizations: orgs.length,
    devices: devices.length,
    activeDevices: devices.filter((d) => d.status === "active").length,
    staleDevices: devices.filter((d) =>
      d.status === "active" &&
      (!d.lastSeenAt || Date.parse(d.lastSeenAt) < cutoff)).length,
    queuedJobs: jobs.filter((j) => j.status === "queued").length,
    version,
  };
}

type FetchFn = (url: string, init?: RequestInit) => Promise<Response>;

export class FleetClient {
  baseUrl: string;
  private token: string | null = null;
  private fetchFn: FetchFn;

  constructor(baseUrl: string, fetchFn?: FetchFn) {
    this.baseUrl = validateServerUrl(baseUrl);
    this.fetchFn = fetchFn ?? ((u, i) => fetch(u, i));
  }

  get connected(): boolean { return this.token !== null; }

  private async request(path: string, init: RequestInit = {}):
      Promise<Record<string, unknown>> {
    const res = await this.fetchFn(this.baseUrl + path, {
      ...init,
      headers: {
        "content-type": "application/json",
        ...(this.token
          ? { authorization: `Bearer ${this.token}` } : {}),
        ...(init.headers || {}),
      },
    });
    const data = await res.json().catch(() => ({})) as
      Record<string, unknown>;
    if (!res.ok) {
      const err = data.error as { message?: string } | undefined;
      throw new Error(err?.message || `server error ${res.status}`);
    }
    return data;
  }

  async health(): Promise<Record<string, unknown>> {
    return this.request("/health");
  }

  async login(username: string, password: string): Promise<void> {
    const data = await this.request("/api/auth/login", {
      method: "POST", body: JSON.stringify({ username, password }),
    });
    this.token = String(data.token || "");
    if (!this.token) throw new Error("server did not return a token");
  }

  disconnect(): void { this.token = null; }

  async organizations(): Promise<{ id: string; name: string }[]> {
    const data = await this.request("/api/orgs");
    return (data.organizations as { id: string; name: string }[]) || [];
  }

  async devices(orgId: string): Promise<FleetDevice[]> {
    const data = await this.request(
      `/api/orgs/${encodeURIComponent(orgId)}/devices`);
    return (data.devices as FleetDevice[]) || [];
  }

  async jobs(orgId: string): Promise<{ status: string }[]> {
    const data = await this.request(
      `/api/orgs/${encodeURIComponent(orgId)}/jobs`);
    return (data.jobs as { status: string }[]) || [];
  }

  async orgMetrics(orgId: string): Promise<Record<string, unknown>> {
    return this.request(
      `/api/orgs/${encodeURIComponent(orgId)}/metrics`);
  }

  async audit(orgId: string): Promise<unknown[]> {
    const data = await this.request(
      `/api/orgs/${encodeURIComponent(orgId)}/audit`);
    return (data.audit as unknown[]) || [];
  }
}
