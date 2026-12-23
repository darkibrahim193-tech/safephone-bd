/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD TypeScript SDK entry (Phase 33).
 * Re-exports the real compiled engines from web/dist (build with
 * `node web/build.mjs`). No duplicated detection logic. */
export {
  SafePhoneSdk, DevWorkspace, analyzeDevFile, classifyFile,
  validateCustomRule, testCustomRule, exampleCustomRule,
  validateConfig, evaluateGate, buildDevReport, devReportCsv,
  devReportSarif, devReportHtml, devReportMarkdown,
  localApiOpenApi, highlightLine, contentHash,
  SDK_VERSION, DEVWS_VERSION, DEVWS_LIMITATIONS,
} from "../../web/dist/devws.js";
export {
  EnterpriseStore, ENTERPRISE_VERSION, ENTERPRISE_LIMITATIONS,
  ENT_ROLES, ENT_PERMISSIONS,
  ENT_ROLE_PERMISSIONS as ROLE_PERMISSIONS, resolveActor,
  enterpriseReportMarkdown,
} from "../../web/dist/enterprise.js";
