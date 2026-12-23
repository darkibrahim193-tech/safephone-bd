/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** Shared result types — mirror of schema/result.schema.json (v1.0.0). */

export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Lang = "bn" | "en";

export interface LocalizedText {
  bn: string;
  en: string;
}

export interface Finding {
  findingId: string;
  scannerId: string;
  category: string;
  severity: Severity;
  confidence: number;
  reference: { kind: string; value: string; line?: number; column?: number };
  evidence: string;
  explanation: LocalizedText;
  remediation: LocalizedText;
  engineVersion: string;
  source?: string;
  code?: string;
  ruleId?: string;
  language?: string;
  analyzerVersion?: string;
  /** Optional Risk Prioritization extension (backward-compatible;
   * see schema/result.schema.json). Present only on queue exports. */
  priority?: {
    score: number;
    rank: number;
    effort: "quick" | "moderate" | "deeper";
    occurrences: number;
    why: LocalizedText;
  };
  /** Optional Threat Intelligence annotation (Phase 16,
   * backward-compatible; see schema/result.schema.json). Present
   * only when a finding matched an imported dataset record. */
  /** Phase 17 API annotation: CONFIRMED = spec/response evidence,
   * POTENTIAL = needs manual verification. */
  verification?: "CONFIRMED" | "POTENTIAL";
  /** Optional detection timestamps (Phase 22, backward-compatible). */
  firstDetectedAt?: string;
  lastDetectedAt?: string;
  cwe?: string;
  intel?: {
    cveId?: string;
    cvssScore?: number;
    knownExploited?: boolean;
    dataset?: string;
  };
}

export interface AnalysisResult {
  schemaVersion: string;
  scannerId: string;
  engineVersion: string;
  summary?: {
    score?: number;
    level?: string;
    classification?: string;
    findingCount?: number;
  };
  findings: Finding[];
  generatedAt?: string;
  details?: Record<string, string>;
}

/** Raw verdict JSON returned by the Rust engine (Android + WASM). */
export interface RustVerdict {
  engine: string;
  engineVersion: number;
  score: number;
  levelCode: string;
  classification: string;
  inputSha256: string;
  hosts: string[];
  canonicalUrls: string[];
  findings: Array<{
    id: string;
    category: string;
    severity: Severity;
    confidence: number;
    source: string;
    code: string;
    points: number;
    certainty: string;
    detail: string;
  }>;
}
