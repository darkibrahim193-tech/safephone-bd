/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/**
 * SafePhone BD language-analyzer extension interface (Phase 07).
 *
 * Analyzers are implemented in later approved phases. This file defines
 * the contract only — there are no fake analyzers in this repository.
 *
 * Hard rules for every analyzer:
 * - Submitted source code is untrusted text. It is NEVER executed,
 *   compiled-and-run, or passed to an interpreter.
 * - No language runtime is bundled into the Android APK or the web app;
 *   analyzer logic lives in the Rust shared core or TypeScript.
 * - Input is bounded (see AnalyzerLimits) before any parsing.
 * - Evidence is redacted: a secret value must never appear in a finding.
 * - Findings use the shared result schema (schema/result.schema.json).
 */

export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface LocalizedText {
  bn: string;
  en: string;
}

export interface Finding {
  findingId: string; // e.g. "SRC-001" — stable, never reused
  scannerId: string; // e.g. "analyzer-php"
  category: string;
  severity: Severity;
  confidence: number; // 0..100, display aid, not a probability claim
  reference: { kind: "source"; value: string; line?: number };
  evidence: string; // REDACTED — never a secret value
  explanation: LocalizedText;
  remediation: LocalizedText;
  engineVersion: string;
}

export interface AnalysisResult {
  schemaVersion: string; // "1.0.0"
  scannerId: string;
  engineVersion: string;
  findings: Finding[];
}

export interface AnalyzerLimits {
  maxFileBytes: number; // default 2 MiB
  maxTotalBytes: number; // default 20 MiB
  maxFiles: number; // default 200
  maxMillis: number; // wall-clock budget per run
}

export const DEFAULT_LIMITS: AnalyzerLimits = {
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 20 * 1024 * 1024,
  maxFiles: 200,
  maxMillis: 10_000,
};

export interface SourceFile {
  /** Display name only; never used as a filesystem path. */
  name: string;
  /** File content as text. Binary files are rejected by the host. */
  text: string;
}

export interface LanguageAnalyzer {
  /** Stable language id, e.g. "php", "javascript", "bash". */
  readonly languageId: string;
  /** File extensions this analyzer claims, e.g. [".php"]. */
  readonly extensions: readonly string[];
  readonly version: string;
  /**
   * Analyse source text and return shared-schema findings.
   * Must not execute the input, must respect limits, must redact evidence.
   */
  analyze(files: SourceFile[], limits: AnalyzerLimits): AnalysisResult;
}
