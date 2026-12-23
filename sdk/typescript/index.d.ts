/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD TypeScript SDK types (SDK v1.0.0).
 * Source of truth: web/src/devws.ts. Breaking changes bump major. */
import type { Finding, Severity } from "../../web/src/types.js";
export type { Finding, Severity };
export interface AnalyzeFileRequest { name: string; text: string }
export interface AnalyzeProjectRequest {
  project: string;
  files: AnalyzeFileRequest[];
  rules?: unknown[];
  config?: Partial<DevConfig>;
}
export interface DevConfig {
  failOn: Severity;
  maxFindings: number;
  exclude: string[];
  rulesFile?: string;
  allowlist: string[];
}
export interface GateResult {
  passed: boolean; failOn: Severity; blocking: number;
  total: number; reason: string;
}
export interface AnalyzeProjectResponse {
  sdkVersion: string;
  project: string;
  findings: Finding[];
  summary: Record<string, unknown>;
  gate: GateResult;
  report: Record<string, unknown>;
}
export declare class SafePhoneSdk {
  readonly version: string;
  readonly toolVersion: string;
  analyzeFile(request: AnalyzeFileRequest): Finding[];
  analyzeProject(request: AnalyzeProjectRequest): AnalyzeProjectResponse;
  validateRule(input: unknown): { ok: boolean; errors: string[] };
  testRule(rule: unknown): { passed: number; failed: number; failures: string[] };
  validateConfig(input: unknown): { ok: boolean; errors: string[]; config: DevConfig };
  report(response: AnalyzeProjectResponse,
    format: "json" | "csv" | "sarif" | "html" | "markdown"): string;
}
export declare const SDK_VERSION: string;
export declare const DEVWS_VERSION: string;
export declare function localApiOpenApi(): Record<string, unknown>;
/* Phase 35 enterprise administration (local-first; no backend,
 * not secure cloud multi-tenancy — see ENTERPRISE_LIMITATIONS). */
export declare const ENTERPRISE_VERSION: string;
export declare const ENTERPRISE_LIMITATIONS: string;
export declare const ENT_ROLES: string[];
export declare const ENT_PERMISSIONS: string[];
export declare const ROLE_PERMISSIONS: Record<string, string[]>;
export declare class EnterpriseStore {
  createOrganization(actor: string, name: string): { id: string; name: string };
  authorize(actor: string, orgId: string, permission: string,
    opts?: Record<string, unknown>): { allowed: boolean; reasons: string[] };
  listRecords(actor: string, orgId: string,
    opts?: Record<string, unknown>): { total: number; items: unknown[] };
  serialize(): string;
  static deserialize(text: string): EnterpriseStore;
}
