/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { analyzeUrl, engineReady } from "./engine.js";
import { t } from "./i18n.js";
import { t2 } from "./i18n-ui.js";
import { verifyOwnership, WATERMARK } from "./ownership.js";
import { analyzeHeaders, analyzeDnsRecords, analyzeFileMetadata, clearSafePhoneLocalData, compareHash, makeResult } from "./tools.js";
import { analyzeCertificate } from "./cert.js";
import { analyzePassword } from "./password.js";
import { buildRiskQueue, queueToResult } from "./priority.js";
import type { Effort, RiskQueue } from "./priority.js";
import { analyzeSource, analyzeProject, detectLanguage, SUPPORTED, ALL_LANGUAGES, ANALYZER_REGISTRY } from "./source.js";
import type { ScanMode, SourceFileInput, SourceLanguage, VulnDb } from "./source.js";
import { extractZip } from "./zip.js";
import {
  pushRecent, sanitizeToolIds, toggleFavorite, toolMatchesView,
} from "./toolcenter.js";
import type { ToolViewFilter } from "./toolcenter.js";
import {
  IntelStore, correlateDomain, correlateHash, correlateManifests,
  parseDataset, verifyDatasetIntegrity,
} from "./intel.js";
import { generateSbom } from "./sbom.js";
import {
  analyzeApiSpec, analyzeGraphql, analyzeJwt, apiReportMarkdown,
  buildRequests, diffSpecs, exportPostmanCollection, inspectResponse,
  parseApiSpec, runActiveTest, verifyJwtHs256,
} from "./api.js";
import type { ApiInventory } from "./api.js";
import { ForensicsStore } from "./forensics.js";
import {
  analyzeSupplyChain, componentKeyOf, diffInventories,
  generateSupplySbom, inventoryCsv, supplyReportMarkdown,
} from "./supply.js";
import type { SupplyAnalysis, SupplyComponent } from "./supply.js";
import {
  FIRST_PARTY_PLUGINS, PluginStore, canonicalSignaturePayload,
  firstPartyCatalog,
  runFirstPartyPlugin, runPluginPackage, validatePackage,
  verifyPackageSignature,
} from "./plugins.js";
import type {
  InstalledPlugin, PluginPackage, SignatureStatus,
} from "./plugins.js";
import {
  FRAMEWORKS, RiskStore, controlsForFinding, riskReportData,
  riskReportMarkdown,
} from "./risk.js";
import type {
  AssetType, EntryStatus, Exposure, Importance, ManualAssessment,
  RiskReportKind, Role,
} from "./risk.js";
import {
  ResearchStore, baselineDrift, builtinRuleCatalog, compareSnapshots,
  exportRulePack, researchReportData, researchReportMarkdown, runRules,
} from "./research.js";
import type {
  AutomationKind, ResearchReportKind, SampleKind,
} from "./research.js";
import {
  SOC_INCIDENT_FLOW, SocStore, socReportData, socReportMarkdown,
} from "./soc.js";
import type { SocReportKind, SocRole } from "./soc.js";
import {
  IdentityStore, identityCapabilities, identityReportData,
  identityReportMarkdown,
} from "./identity.js";
import type { IdentityAction, IdentityRole } from "./identity.js";
import {
  ALGORITHM_POLICY, CryptoKeyStore, PQC_MIGRATION_ROADMAP,
  PQC_READINESS, auditCryptoCode, auditKeyRegistry, benchmarkCrypto,
  cryptoCapabilities, cryptoReportData, cryptoReportMarkdown,
  hashText, parseEnvelope, passwordDecrypt, passwordEncrypt,
  signEvidenceManifest, signManifest, signReleaseManifest,
  verifyPluginSignature, verifySignedManifest,
} from "./crypto.js";
import {
  NetworkStore, analyzeDnsZone, analyzeNetworkConfig,
  analyzeResolverConfig, analyzeTlsCertificates, analyzeTlsConfig,
  netFindingsToResult, networkReportData, networkReportMarkdown,
  parseDnsRecords, segmentationRecommendations, simulateNetworkPolicy,
} from "./network.js";
import {
  EXAMPLE_YARA_RULES, ThreatHuntStore, analyzeMalwareFile,
  malFindingsToResult, malwareReportData, malwareReportMarkdown,
  parseYaraSubset,
} from "./malware.js";
import type { MalAnalysis } from "./malware.js";
import {
  CloudStore, analyzeCloudText, analyzeImageArchive,
  cloudFindingsToResult, cloudReportData, cloudReportMarkdown,
} from "./cloud.js";
import type { CloudAssessment } from "./cloud.js";
import {
  analyzeInfraText, infraReportCsv, infraReportHtml, infraReportJson,
  infraReportPdf, infraReportSarif,
} from "./infra.js";
import {
  runUniversalScan, UniversalScanCache,
} from "./universal.js";
import type {
  UniversalScanMode, UniversalScanResult,
} from "./universal.js";
import {
  universalExecutiveSummary, universalReportCsv,
  universalReportHtml, universalReportJson, universalReportPdf,
  universalReportSarif,
} from "./universal-report.js";
import {
  ACTION_CATALOG, AutomationStore, automationReportData,
  automationReportMarkdown, exportWorkflow, importWorkflow,
} from "./automation.js";
import type {
  AutomationActor, WorkflowRun, WorkflowStep,
} from "./automation.js";
import {
  SecurityIntelligenceStore, siReportData, siReportMarkdown,
} from "./secintel.js";
import type { SiRole } from "./secintel.js";
import {
  LAB_CATEGORIES, LabStore, labReportCsv, labReportData,
  labReportMarkdown, syntheticFixture,
} from "./lab.js";
import type { LabCategory, LabRole } from "./lab.js";
import {
  DevWorkspace, buildDevReport, devReportCsv, devReportSarif,
  evaluateGate, exampleCustomRule, highlightLine, severityRank,
  validateCustomRule,
} from "./devws.js";
import type { DevReport } from "./devws.js";
import {
  VERSION_ROWS, releaseSummary, validateGateReportData,
  validateReleaseManifestData, verifyUpdateManifestWeb,
} from "./release.js";
import type { GateReport, ReleaseManifest } from "./release.js";
import {
  ENTERPRISE_LIMITATIONS, EnterpriseStore, resolveActor,
} from "./enterprise.js";
import type { EntRole } from "./enterprise.js";
import {
  FLEET_LIMITATIONS, FleetClient, summarizeFleet,
} from "./fleet.js";
import { DR_LIMITATIONS, DrClient } from "./dr.js";
import {
  INTEL_SYNC_SOURCES, OFFLINE_FEATURES, connectivityState, formatBytes,
  gateOnlineOperation, historyExportJson, intelFreshness,
  offlineClassCounts, parseHistory, serializeHistory, storageUsageBytes,
  syncIntelSource,
} from "./offline.js";
import type { HistoryEntry as OfflineHistoryEntry } from "./offline.js";
import type { AnalysisResult, Lang } from "./types.js";

/** SafePhone BD web app (Phase 08). All user data is rendered with
 * textContent only — never innerHTML — so pasted content cannot inject
 * markup. The only network call is the user-triggered live DNS lookup. */

let lang: Lang = (localStorage.getItem("sp-lang") as Lang) || "bn";
if (lang !== "bn" && lang !== "en") lang = "bn";
const sessionResults: AnalysisResult[] = [];
let lastResult: AnalysisResult | null = null;
let projectFiles: SourceFileInput[] = [];
let importedVulnDb: VulnDb | undefined;
let universalCache = new UniversalScanCache();
try {
  const savedCache = localStorage.getItem("sp-universal-cache");
  if (savedCache) universalCache = UniversalScanCache.deserialize(savedCache);
} catch { /* private mode: in-memory cache only */ }
let universalLast: UniversalScanResult | null = null;
let universalCancelRequested = false;

const TOOLS = [
  { id: "url", title: "toolUrl", desc: "toolUrlDesc" },
  { id: "headers", title: "toolHeaders", desc: "toolHeadersDesc" },
  { id: "cert", title: "toolCert", desc: "toolCertDesc" },
  { id: "dns", title: "toolDns", desc: "toolDnsDesc" },
  { id: "source", title: "toolSource", desc: "toolSourceDesc" },
  { id: "hash", title: "toolHash", desc: "toolHashDesc" },
  { id: "file", title: "toolFile", desc: "toolFileDesc" },
  { id: "password", title: "toolPassword", desc: "toolPasswordDesc" },
  { id: "priority", title: "toolPriority", desc: "toolPriorityDesc" },
  { id: "intel", title: "toolIntel", desc: "toolIntelDesc" },
  { id: "api", title: "toolApi", desc: "toolApiDesc" },
  { id: "forensics", title: "toolForensics", desc: "toolForensicsDesc" },
  { id: "supply", title: "toolSupply", desc: "toolSupplyDesc" },
  { id: "plugins", title: "toolPlugins", desc: "toolPluginsDesc" },
  { id: "risk", title: "toolRisk", desc: "toolRiskDesc" },
  { id: "research", title: "toolResearch", desc: "toolResearchDesc" },
  { id: "soc", title: "toolSoc", desc: "toolSocDesc" },
  { id: "identity", title: "toolIdentity", desc: "toolIdentityDesc" },
  { id: "crypto", title: "toolCrypto", desc: "toolCryptoDesc" },
  { id: "network", title: "toolNetwork", desc: "toolNetworkDesc" },
  { id: "malware", title: "toolMalware", desc: "toolMalwareDesc" },
  { id: "cloud", title: "toolCloud", desc: "toolCloudDesc" },
  { id: "automation", title: "toolAutomation", desc: "toolAutomationDesc" },
  { id: "secintel", title: "toolSecIntel", desc: "toolSecIntelDesc" },
  { id: "lab", title: "toolLab", desc: "toolLabDesc" },
  { id: "devws", title: "toolDevws", desc: "toolDevwsDesc" },
  { id: "release", title: "toolRelease", desc: "toolReleaseDesc" },
  { id: "enterprise", title: "toolEnterprise", desc: "toolEnterpriseDesc" },
  { id: "fleet", title: "toolFleet", desc: "toolFleetDesc" },
  { id: "dr", title: "toolDr", desc: "toolDrDesc" },
  { id: "report", title: "toolReport", desc: "toolReportDesc" },
] as const;

/* Phase 38: product areas + honest implementation status per tool.
   "partial" = real but platform/data-limited (see phase reports). */
const TOOL_AREAS: Record<string, string> = {
  priority: "areaOverview", report: "areaOverview",
  url: "areaWeb", headers: "areaWeb", cert: "areaWeb", dns: "areaWeb",
  api: "areaWeb", network: "areaWeb", cloud: "areaWeb",
  source: "areaSource", supply: "areaSource", plugins: "areaSource",
  devws: "areaSource",
  hash: "areaFile", file: "areaFile", forensics: "areaFile",
  malware: "areaFile",
  intel: "areaIntel", research: "areaIntel", secintel: "areaIntel",
  risk: "areaSoc", soc: "areaSoc", automation: "areaSoc", lab: "areaSoc",
  release: "areaEnterprise", enterprise: "areaEnterprise",
  fleet: "areaEnterprise", dr: "areaEnterprise",
  password: "areaIdentity", identity: "areaIdentity", crypto: "areaIdentity",
};
const AREA_ORDER = ["areaOverview", "areaWeb", "areaSource", "areaFile",
  "areaIntel", "areaSoc", "areaEnterprise", "areaIdentity"];
const PARTIAL_TOOLS = new Set(["intel", "identity", "crypto", "network",
  "malware", "cloud", "automation", "secintel", "lab", "release",
  "enterprise", "fleet", "dr"]);

/* Phase 40: distinctive workspace group per module (composition +
   workflow strip + honesty note differ per group, not one repeated
   dashboard card). */
const TOOL_GROUPS: Record<string, string> = {
  url: "web", headers: "web", cert: "web", dns: "web", api: "web",
  network: "web", cloud: "web",
  source: "source", supply: "source", plugins: "source", devws: "source",
  hash: "file", file: "file", malware: "file",
  intel: "intel", research: "intel", secintel: "intel",
  forensics: "forensics",
  priority: "soc", risk: "soc", soc: "soc", automation: "soc",
  lab: "soc",
  enterprise: "enterprise", fleet: "enterprise", dr: "enterprise",
  release: "enterprise",
  identity: "identity", crypto: "identity", password: "identity",
  report: "generic",
};
const GROUP_FLOW: Record<string, string[]> = {
  web: ["flowTarget", "flowConfigure", "flowRun", "flowFindings"],
  source: ["flowSelect", "flowConfigure", "flowRun", "flowEvidence"],
  file: ["flowSelect", "flowHash", "flowStatic", "flowEvidence"],
  intel: ["flowImport", "flowSearch", "flowCorrelate", "flowReview"],
  forensics: ["flowInventory", "flowHash", "flowCustody", "flowReport"],
  soc: ["flowEvents", "flowAlerts", "flowIncident", "flowPlaybook"],
  enterprise: ["flowOrg", "flowRoles", "flowPolicy", "flowAudit"],
  identity: ["flowAuth", "flowSession", "flowPolicy", "flowAudit"],
  generic: ["flowInput", "flowConfigure", "flowRun", "flowReview"],
};
const GROUP_NOTE: Record<string, string> = {
  web: "noteWeb", source: "noteSource", file: "noteFile",
  intel: "noteIntel", forensics: "noteForensics", soc: "noteSoc",
  enterprise: "noteEnterprise", identity: "noteIdentity",
  generic: "noteGeneric",
};
const GROUP_ICONS: Record<string, string> = {
  web: "i-globe", source: "i-code", file: "i-file", intel: "i-radar",
  forensics: "i-search", soc: "i-soc", enterprise: "i-building",
  identity: "i-key", generic: "i-shield",
};
/* Tools Center state (Phase 40): favorites + recently used persist
   locally as tool ids only. */
const TOOL_IDS = new Set(TOOLS.map((x) => x.id as string));
function loadToolIds(key: string, max: number): string[] {
  try {
    return sanitizeToolIds(JSON.parse(localStorage.getItem(key) || "[]"),
      TOOL_IDS, max);
  } catch { return []; }
}
let favoriteTools: string[] = loadToolIds("sp-favorites", 31);
let recentTools: string[] = loadToolIds("sp-recent-tools", 8);
let toolViewFilter: ToolViewFilter = "all";
let toolAreaFilter = "all";
function saveToolIds(key: string, ids: string[]): void {
  try { localStorage.setItem(key, JSON.stringify(ids)); } catch { /* private */ }
}

/* Severity badge: shape icon + text label, never color alone (Phase 38).
   Original inline SVG paths, one stroke weight. */
const SEV_SHAPES: Record<string, Array<[string, Record<string, string>]>> = {
  CRITICAL: [["path", { d: "M6 1.5 11 10.5H1Z" }],
    ["path", { d: "M6 5v2.6" }]],
  HIGH: [["path", { d: "M6 1.5 10.5 6 6 10.5 1.5 6Z" }]],
  MEDIUM: [["rect", { x: "2", y: "2", width: "8", height: "8", rx: "1" }]],
  LOW: [["circle", { cx: "6", cy: "6", r: "4.2" }]],
  INFO: [["circle", { cx: "6", cy: "6", r: "4.2" }],
    ["path", { d: "M6 5.4v3" }]],
  UNKNOWN: [["circle", { cx: "6", cy: "6", r: "4.2" }],
    ["path", { d: "M4.6 4.6a1.5 1.5 0 1 1 2 1.4c-.4.2-.6.5-.6 1" }]],
};
function severityBadge(severity: string): HTMLElement {
  const badge = el("span", `sev sev-${severity.toLowerCase()}`);
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 12 12");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.4");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  for (const [tag, attrs] of SEV_SHAPES[severity] ?? SEV_SHAPES.UNKNOWN) {
    const node = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    svg.append(node);
  }
  badge.append(svg);
  badge.append(document.createTextNode(severity));
  return badge;
}

let toastTimer: number | undefined;
function showToast(message: string): void {
  const toast = $("toast");
  toast.textContent = message;
  toast.hidden = false;
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => { toast.hidden = true; }, 3200);
}

const $ = (id: string): HTMLElement => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing #${id}`);
  return el;
};

function el(tag: string, className: string, text?: string): HTMLElement {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/* ---------- history (time/tool/count only) ---------- */
type HistoryEntry = OfflineHistoryEntry;
let historyWasCorrupted = false;
function loadHistory(): HistoryEntry[] {
  try {
    const parsed = parseHistory(localStorage.getItem("sp-history"));
    if (parsed.corrupted) historyWasCorrupted = true;
    if (parsed.migrated || parsed.corrupted) {
      // Persist the v2 schema (or the safe reset) once, so the
      // migration/corruption path does not repeat every load.
      try {
        localStorage.setItem("sp-history", serializeHistory(parsed.entries));
      } catch { /* private mode */ }
    }
    return parsed.entries;
  } catch { return []; }
}
function recordHistory(tool: string, findings: number): void {
  const entries = [{ at: new Date().toISOString(), tool, findings }, ...loadHistory()];
  try { localStorage.setItem("sp-history", serializeHistory(entries)); } catch { /* private mode */ }
  renderHistory();
}
let historyPage = 0;
function renderHistory(): void {
  const box = $("historyBox");
  box.replaceChildren();
  const entries = loadHistory();
  if (!entries.length) {
    box.append(el("p", "note", t2("historyEmpty", lang)));
    return;
  }
  const pageSize = 5;
  const pages = Math.max(1, Math.ceil(entries.length / pageSize));
  if (historyPage >= pages) historyPage = pages - 1;
  const list = el("ul", "history-list");
  for (const entry of entries.slice(historyPage * pageSize, (historyPage + 1) * pageSize)) {
    const tool = TOOLS.find((x) => x.id === entry.tool);
    const label = tool ? t2(tool.title, lang) : entry.tool;
    list.append(el("li", "", `${new Date(entry.at).toLocaleString()} · ${label} · ${entry.findings} ${t2("findingsCount", lang)}`));
  }
  box.append(list);
  if (pages > 1) {
    const nav = el("nav", "pagination");
    nav.setAttribute("aria-label", t2("historyTitle", lang));
    const prev = el("button", "ghost", t2("pagePrev", lang)) as HTMLButtonElement;
    prev.type = "button";
    prev.disabled = historyPage === 0;
    prev.addEventListener("click", () => { historyPage--; renderHistory(); });
    const next = el("button", "ghost", t2("pageNext", lang)) as HTMLButtonElement;
    next.type = "button";
    next.disabled = historyPage >= pages - 1;
    next.addEventListener("click", () => { historyPage++; renderHistory(); });
    nav.append(prev);
    nav.append(el("span", "page-status",
      `${t2("pageOf", lang)} ${historyPage + 1} / ${pages}`));
    nav.append(next);
    box.append(nav);
  }
}

function renderSessionSummary(): void {
  const box = $("sessionSummary");
  box.replaceChildren();
  const total = sessionResults.reduce((n, r) => n + r.findings.length, 0);
  if (!sessionResults.length) {
    box.append(el("p", "note", t2("noSessionFindings", lang)));
  } else {
    const bySev = new Map<string, number>();
    for (const r of sessionResults) for (const f of r.findings) {
      bySev.set(f.severity, (bySev.get(f.severity) ?? 0) + 1);
    }
    const parts = [...bySev.entries()].map(([sev, n]) => `${sev}: ${n}`).join(" · ");
    box.append(el("p", "", `${total} ${t2("findingsCount", lang)}${parts ? " · " + parts : ""}`));
  }
  const reportBox = $("reportSummary");
  reportBox.replaceChildren();
  if (!sessionResults.length) {
    reportBox.append(el("p", "note", t2("noSessionFindings", lang)));
  } else {
    const card = el("div", `report-done ${total === 0 ? "is-clean" : "has-findings"}`);
    const ring = el("div", "report-ring");
    ring.append(iconUse(total === 0 ? "i-check" : "i-warn"));
    card.append(ring);
    card.append(el("h3", "report-done-title", t2("reportCompleted", lang)));
    card.append(el("p", total === 0 ? "report-clean-note" : "report-findings-note",
      total === 0 ? t2("reportNoThreats", lang)
        : `${total} ${t2("findingsCount", lang)} · ${t2("reportFindingsFound", lang)}`));
    const meta = el("dl", "report-meta");
    const last = sessionResults[sessionResults.length - 1];
    for (const [k, v] of [
      [t2("reportScanType", lang), `${sessionResults.length} ${t2("reportChecks", lang)}`],
      [t2("reportDate", lang), new Date().toLocaleString()],
    ] as Array<[string, string]>) {
      const row = el("div", "report-meta-row");
      row.append(el("dt", "", k), el("dd", "", v));
      meta.append(row);
    }
    void last;
    card.append(meta);
    const actions = el("div", "report-actions");
    const detailsBtn = el("button", "btn btn-hero-ghost", t2("reportViewDetails", lang)) as HTMLButtonElement;
    detailsBtn.type = "button";
    detailsBtn.addEventListener("click", () => showTool("priority"));
    const shareBtn = el("button", "btn ghost", t2("reportShare", lang)) as HTMLButtonElement;
    shareBtn.type = "button";
    shareBtn.addEventListener("click", () => {
      const text = `SafePhone BD · ${sessionResults.length} ${t2("reportChecks", lang)} · ${total} ${t2("findingsCount", lang)}`;
      const nav = navigator as Navigator & { share?: (d: { text: string }) => Promise<void> };
      if (nav.share) void nav.share({ text }).catch(() => undefined);
      else void navigator.clipboard?.writeText(text).then(() => showToast(t2("reportShared", lang)));
    });
    const exportBtn = el("button", "btn ghost", t2("reportExport", lang)) as HTMLButtonElement;
    exportBtn.type = "button";
    exportBtn.addEventListener("click", () => ($("reportJsonBtn") as HTMLButtonElement).click());
    actions.append(detailsBtn, shareBtn, exportBtn);
    card.append(actions);
    reportBox.append(card);
  }
  renderQueueSummary();
  if (!$("panel-priority").hidden) renderQueue();
  $("contextTitle").textContent = t2("navDashboard", lang);
  renderCommandCenter();
}

/* ---------- risk prioritization queue ---------- */
function effortLabel(effort: Effort): string {
  return t2(effort === "quick" ? "effortQuick"
    : effort === "moderate" ? "effortModerate" : "effortDeeper", lang);
}

function currentQueue(): RiskQueue {
  return buildRiskQueue(sessionResults);
}

function renderQueueSummary(): void {
  const box = $("queueSummary");
  box.replaceChildren();
  const queue = currentQueue();
  if (!queue.items.length) {
    box.append(el("p", "note", t2("priorityEmpty", lang)));
    return;
  }
  box.append(el("p", "",
    `${queue.stats.actionable} ${t2("findingsCount", lang)} · ` +
    `${queue.stats.groupCount} ${t2("groupedFindings", lang)}`));
  const list = el("ol", "queue-top");
  for (const group of queue.groups.slice(0, 3)) {
    const top = group.items[0];
    list.append(el("li", "",
      `#${group.rank} [${group.score}] ${top.finding.findingId} ` +
      `${top.finding.severity} — ${group.remediation[lang]}`));
  }
  box.append(list);
}

function renderQueue(): void {
  const box = $("queueBox");
  box.replaceChildren();
  const queue = currentQueue();
  if (!queue.items.length) {
    box.append(el("p", "note", t2("priorityEmpty", lang)));
    return;
  }
  box.append(el("p", "note",
    `${t2("queueStats", lang)}: ${queue.stats.accepted} ${t2("findingsCount", lang)} · ` +
    `${queue.stats.duplicatesRemoved} duplicate · ${queue.stats.groupCount} group`));
  const sevFilter = ($("queueSeverityFilter") as HTMLSelectElement).value;
  const bandFilter = ($("queueBandFilter") as HTMLSelectElement).value;
  const inBand = (score: number) => bandFilter === "ALL"
    || (bandFilter === "NOW" && score >= 80)
    || (bandFilter === "SOON" && score >= 60 && score < 80)
    || (bandFilter === "LATER" && score < 60);
  let shown = 0;
  for (const group of queue.groups) {
    if (!inBand(group.score)) continue;
    const items = group.items.filter(
      (i) => sevFilter === "ALL" || i.finding.severity === sevFilter);
    if (!items.length) continue;
    shown++;
    const card = el("article", "finding queue-group");
    const top = el("div", "finding-top");
    top.append(el("span", "queue-rank", `#${group.rank}`));
    card.dataset.severity = items[0].finding.severity;
    top.append(severityBadge(items[0].finding.severity));
    top.append(el("span", "finding-id",
      `${t2("priorityScore", lang)} ${group.score} · ` +
      `${t2("effortEstimate", lang)}: ${effortLabel(group.effort)}` +
      (group.items.length > 1
        ? ` · ${group.items.length} ${t2("groupedFindings", lang)}` : "")));
    card.append(top);
    card.append(el("p", "action", `${t("action", lang)}: ${group.remediation[lang]}`));
    card.append(el("p", "evidence", `${t2("whyFirst", lang)}: ${group.why[lang]}`));
    for (const item of items) {
      const f = item.finding;
      const lineInfo = f.reference.line
        ? ` · ${f.reference.value}:${f.reference.line}` : ` · ${f.reference.value}`;
      card.append(el("p", "",
        `${f.findingId} · ${f.severity} · ${t("confidence", lang)} ${f.confidence}%${lineInfo}` +
        (item.priority.occurrences > 1
          ? ` · ${item.priority.occurrences} ${t2("occurrences", lang)}` : "")));
      card.append(el("p", "", f.explanation[lang]));
      card.append(el("p", "evidence", `${t("evidence", lang)}: ${f.evidence}`));
    }
    box.append(card);
  }
  if (!shown) box.append(el("p", "note", t2("noFindingsGeneric", lang)));
}

/* ---------- threat intelligence (Phase 16) ---------- */
/* Import-only, offline. Persisted in localStorage (existing storage
 * pattern) when it fits; larger datasets stay session-only and the
 * status panel says so. Nothing is downloaded automatically. */
let intelStore = new IntelStore();
let intelPersisted = true;
try {
  const saved = localStorage.getItem("sp-intel");
  if (saved) intelStore = IntelStore.deserialize(saved) ?? intelStore;
} catch { /* private mode: session-only */ }

function saveIntelStore(): void {
  try {
    localStorage.setItem("sp-intel", intelStore.serialize());
    intelPersisted = true;
  } catch {
    intelPersisted = false; // too large for localStorage: session-only
  }
}

let intelTab: "imported" | "kev" | "advisories" = "imported";
function renderIntelTabs(): void {
  const box = document.getElementById("intelTabsBox");
  if (!box) return;
  box.replaceChildren();
  const stats = intelStore.stats();
  const tabs = el("div", "intel-tabs");
  tabs.setAttribute("role", "tablist");
  for (const [id, key] of [["imported", "intelTabImported"],
    ["kev", "intelTabKev"], ["advisories", "intelTabAdvisories"]] as const) {
    const btn = el("button", `intel-tab${intelTab === id ? " is-active" : ""}`,
      t2(key, lang)) as HTMLButtonElement;
    btn.type = "button";
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", String(intelTab === id));
    btn.addEventListener("click", () => { intelTab = id; renderIntelTabs(); });
    tabs.append(btn);
  }
  box.append(tabs);
  const list = el("div", "intel-rows");
  const row = (title: string, sub: string, pill: string, pillCls: string) => {
    const r = el("div", "intel-row");
    const main = el("div", "intel-row-main");
    main.append(el("strong", "", title), el("span", "", sub));
    r.append(main, el("span", `sev-pill ${pillCls}`, pill));
    list.append(r);
  };
  if (intelTab === "kev") {
    for (const rec of intelStore.knownExploited().slice(0, 20)) {
      row(rec.id, rec.title ?? "", rec.severity,
        `sev-${rec.severity.toLowerCase()}`);
    }
  } else {
    for (const ds of [...stats.datasets].reverse()) {
      row(ds.name, `${ds.importedAt.slice(0, 10)} · v${ds.version} · ${ds.recordCount} records`,
        ds.format, "sev-info");
    }
  }
  if (!list.childElementCount) {
    const empty = el("div", "intel-empty");
    empty.append(el("p", "note", t2("intelTabEmpty", lang)));
    const btn = el("button", "btn btn-hero-primary", t2("intelImportAction", lang)) as HTMLButtonElement;
    btn.type = "button";
    btn.addEventListener("click", () => $("intelFile").focus());
    empty.append(btn);
    list.append(empty);
  }
  box.append(list);
}
function renderIntelStatus(): void {
  renderIntelTabs();
  const stats = intelStore.stats();
  const summary = $("intelSummary");
  summary.replaceChildren();
  const box = $("intelStatus");
  box.replaceChildren();
  if (!stats.datasets.length) {
    summary.append(el("p", "note", t2("intelEmpty", lang)));
    box.append(el("p", "note", t2("intelEmpty", lang)));
    return;
  }
  const line = `${stats.recordCount} ${t2("intelRecords", lang)} · ` +
    `${stats.kevCount} ${t2("intelKev", lang)} · ` +
    `${stats.indicatorCount} ${t2("intelIndicators", lang)}`;
  summary.append(el("p", "", line));
  box.append(el("p", "", line));
  if (stats.stale) {
    summary.append(el("p", "note warn", t2("intelStale", lang)));
    box.append(el("p", "note warn", t2("intelStale", lang)));
  }
  if (!intelPersisted) {
    box.append(el("p", "note warn", lang === "bn"
      ? "Dataset বড় হওয়ায় শুধু এই session-এ থাকবে (browser storage-এ জায়গা হয়নি)।"
      : "Dataset is large, so it stays for this session only (browser storage full)."));
  }
  const kev = intelStore.knownExploited().slice(0, 5);
  if (kev.length) {
    box.append(el("h3", "", t2("intelKev", lang)));
    const list = el("ul", "history-list");
    for (const record of kev) {
      list.append(el("li", "",
        `${record.id} · ${record.severity}` +
        (record.cvssScore !== undefined ? ` · CVSS ${record.cvssScore}` : "") +
        (record.title ? ` · ${record.title}` : "")));
    }
    box.append(list);
  }
  box.append(el("h3", "", t2("intelHistory", lang)));
  const history = el("ul", "history-list");
  for (const dataset of [...stats.datasets].reverse()) {
    history.append(el("li", "",
      `${dataset.importedAt.slice(0, 10)} · ${dataset.name} (${dataset.format}) ` +
      `v${dataset.version} · ${dataset.recordCount} records · ` +
      `${dataset.indicatorCount} indicators · rejected ${dataset.rejected} · ` +
      `SHA-256 ${dataset.sha256.slice(0, 12)}…`));
  }
  box.append(history);
}

/* ---------- SBOM export (CycloneDX / SPDX) ---------- */
/* Built from the manifest pasted in the intel panel, or the project
 * files chosen in the Source tool. Only parsed components are
 * exported; matched vulnerabilities come from the imported dataset. */
function sbomFiles(): SourceFileInput[] {
  const text = inputValue("intelManifest");
  if (text.trim()) {
    return [{ name: inputValue("intelManifestName").trim() || "package.json", text }];
  }
  return projectFiles;
}

function renderSbomStatus(): void {
  const box = $("sbomStatus");
  box.replaceChildren();
  const cycloneBtn = $("sbomCycloneDxBtn") as HTMLButtonElement;
  const spdxBtn = $("sbomSpdxBtn") as HTMLButtonElement;
  let count = 0;
  let vulns = 0;
  try {
    const sbom = generateSbom(sbomFiles(), intelStore);
    count = sbom.components.length;
    vulns = new Set(sbom.matches.map((m) => m.record.id)).size;
  } catch { count = 0; }
  if (!count) {
    box.append(el("p", "note", t2("sbomEmpty", lang)));
    cycloneBtn.disabled = true;
    spdxBtn.disabled = true;
    return;
  }
  box.append(el("p", "",
    `${count} ${t2("sbomComponents", lang)} · ` +
    `${vulns} ${t2("sbomVulns", lang)}`));
  cycloneBtn.disabled = false;
  spdxBtn.disabled = false;
}

/* ---------- API security workspace (Phase 17) ---------- */
let apiInventory: ApiInventory | null = null;
let apiLastResult: AnalysisResult | null = null;
const apiTestHistory: string[] = [];

function renderApiSummary(): void {
  const box = $("apiSummary");
  box.replaceChildren();
  box.append(el("p", apiInventory ? "" : "note", apiInventory
    ? `${apiInventory.title} · ${apiInventory.endpoints.length} endpoints · ` +
      `${apiInventory.docCoverage.percent}% documented`
    : t2("apiEmpty", lang)));
}

function renderApiInventory(): void {
  const box = $("apiInventory");
  box.replaceChildren();
  renderApiSummary();
  if (!apiInventory) {
    box.append(el("p", "note", t2("apiEmpty", lang)));
    return;
  }
  box.append(el("p", "",
    `${apiInventory.title} ${apiInventory.version} · OpenAPI ${apiInventory.specVersion} · ` +
    `${apiInventory.endpoints.length} endpoints · ` +
    Object.entries(apiInventory.methodCounts).map(([m, n]) => `${m}:${n}`).join(" ")));
  const list = el("ul", "history-list");
  for (const ep of apiInventory.endpoints.slice(0, 100)) {
    list.append(el("li", "",
      `${ep.method} ${ep.path} · auth: ${(ep.security ?? []).join(", ") || "none"}` +
      (ep.tags.length ? ` · ${ep.tags.join(", ")}` : "")));
  }
  box.append(list);
  if (apiInventory.endpoints.length > 100) {
    box.append(el("p", "note", `+${apiInventory.endpoints.length - 100} more`));
  }
}

function renderApiHistory(): void {
  const box = $("apiHistory");
  box.replaceChildren();
  if (!apiTestHistory.length) {
    box.append(el("p", "note", t2("historyEmpty", lang)));
    return;
  }
  const list = el("ul", "history-list");
  for (const entry of apiTestHistory) list.append(el("li", "", entry));
  box.append(list);
}

/* ---------- supply chain workspace (Phase 19) ---------- */
let supplyAnalysis: SupplyAnalysis | null = null;
let supplySnapshot: SupplyComponent[] | null = null;

function renderSupplySummary(): void {
  const box = $("supplySummary");
  box.replaceChildren();
  box.append(el("p", supplyAnalysis ? "" : "note", supplyAnalysis
    ? `${supplyAnalysis.inventory.components.length} components · ` +
      `${supplyAnalysis.graph.direct.length} direct · ` +
      `${supplyAnalysis.graph.transitive.length} transitive · ` +
      `${supplyAnalysis.matches.length} vulnerable`
    : t2("supplyEmpty", lang)));
}

function renderSupply(): void {
  renderSupplySummary();
  const box = $("supplyInventory");
  box.replaceChildren();
  const diffBox = $("supplyDiff");
  diffBox.replaceChildren();
  if (!supplyAnalysis) {
    box.append(el("p", "note", t2("supplyEmpty", lang)));
    diffBox.append(el("p", "note", t2("supplyEmpty", lang)));
    return;
  }
  const { inventory, graph } = supplyAnalysis;
  box.append(el("p", "",
    `${inventory.components.length} components · ` +
    `${graph.direct.length} direct · ${graph.transitive.length} transitive · ` +
    `${graph.duplicates.length} duplicate-version groups`));
  const list = el("ul", "history-list");
  for (const c of inventory.components.slice(0, 100)) {
    const deps = graph.edges.get(componentKeyOf(c)) ?? [];
    list.append(el("li", "",
      `${c.ecosystem} · ${c.sourceName}@${c.pinnedVersion ?? c.versionSpec ?? "?"} · ` +
      `${c.direct === null ? "direct?" : c.direct ? "direct" : "transitive"}` +
      (c.licenses.length ? ` · ${c.licenses.join(", ")}` : "") +
      (deps.length ? ` · -> ${deps.length} deps` : "")));
  }
  box.append(list);
  if (inventory.components.length > 100) {
    box.append(el("p", "note", `+${inventory.components.length - 100} more`));
  }
  if (!supplySnapshot) {
    diffBox.append(el("p", "note", t2("supplyEmpty", lang)));
    return;
  }
  const diff = diffInventories(supplySnapshot, inventory.components);
  const lines = [
    ...diff.added.map((c) => `+ ${c.sourceName}@${c.pinnedVersion ?? c.versionSpec}`),
    ...diff.removed.map((c) => `- ${c.sourceName}@${c.pinnedVersion ?? c.versionSpec}`),
    ...diff.upgraded.map((d) =>
      `^ ${d.after.sourceName} ${d.before.pinnedVersion} -> ${d.after.pinnedVersion}`),
    ...diff.downgraded.map((d) =>
      `v ${d.after.sourceName} ${d.before.pinnedVersion} -> ${d.after.pinnedVersion}`),
  ];
  diffBox.append(el("p", "",
    `${diff.added.length} added · ${diff.removed.length} removed · ` +
    `${diff.upgraded.length} upgraded · ${diff.downgraded.length} downgraded · ` +
    `${diff.unchanged} unchanged`));
  if (lines.length) {
    const ul = el("ul", "history-list");
    for (const line of lines.slice(0, 100)) ul.append(el("li", "", line));
    diffBox.append(ul);
  }
}

/* ---------- result rendering ---------- */
function render(result: AnalysisResult): void {
  lastResult = result;
  const box = $("result");
  box.hidden = false;
  box.replaceChildren();

  if (typeof result.summary?.score === "number") {
    const head = el("div", "score-row");
    const ring = el("div", "score-ring", String(result.summary.score));
    ring.style.setProperty("--pct", String(result.summary.score));
    const meta = el("div", "");
    meta.append(el("div", "score-label", t("score", lang)));
    meta.append(el("div", "classification",
      `${result.summary.level ?? ""} · ${result.summary.classification ?? ""}`));
    head.append(ring, meta);
    box.append(head);
  }

  if (result.details && Object.keys(result.details).length) {
    box.append(el("h3", "", t2("details", lang)));
    const dl = el("dl", "details-list");
    for (const [key, value] of Object.entries(result.details)) {
      dl.append(el("dt", "", key), el("dd", "", value));
    }
    box.append(dl);
  }

  if (result.findings.length === 0) {
    box.append(el("p", "ok-note", t2("noFindingsGeneric", lang)));
    return;
  }
  const sevFilter = ($("severityFilter") as HTMLSelectElement | null)?.value ?? "ALL";
  const shown = result.findings.filter((f) => sevFilter === "ALL" || f.severity === sevFilter);
  if (!shown.length) box.append(el("p", "note", t2("noFindingsGeneric", lang)));
  for (const f of shown) {
    const card = el("article", "finding");
    card.dataset.severity = f.severity;
    const top = el("div", "finding-top");
    top.append(severityBadge(f.severity));
    const lineInfo = f.reference.line
      ? ` · ${f.reference.value}:${f.reference.line}${f.reference.column ? ":" + f.reference.column : ""}` : "";
    top.append(el("span", "finding-id",
      `${f.findingId} · ${t("confidence", lang)} ${f.confidence}%${lineInfo}`));
    card.append(top);
    card.append(el("p", "", f.explanation[lang]));
    card.append(el("p", "evidence", `${t("evidence", lang)}: ${f.evidence}`));
    card.append(el("p", "action", `${t("action", lang)}: ${f.remediation[lang]}`));
    box.append(card);
  }
}

/* ---------- digital forensics workspace (Phase 18) ---------- */
let forensicsStore: ForensicsStore = (() => {
  try {
    const raw = localStorage.getItem("sp-forensics");
    if (raw) return ForensicsStore.deserialize(raw);
  } catch { /* private mode */ }
  return new ForensicsStore();
})();

function persistForensics(): void {
  try {
    localStorage.setItem("sp-forensics", forensicsStore.serialize());
  } catch { /* storage full/private: session-only, UI note covers it */ }
}

function currentForensicsCaseId(): string {
  return ($("forensicsCaseSelect") as HTMLSelectElement).value;
}
function currentForensicsEvidenceId(): string {
  return ($("forensicsEvidenceSelect") as HTMLSelectElement).value;
}

function renderForensicsSummary(): void {
  const box = $("forensicsSummary");
  box.replaceChildren();
  const cases = forensicsStore.listCases();
  const evidence = cases.reduce((n, c) => n + c.evidence.length, 0);
  box.append(el("p", cases.length ? "" : "note", cases.length
    ? `${cases.length} case(s) · ${evidence} evidence`
    : t2("forensicsEmpty", lang)));
}

function renderForensics(): void {
  renderForensicsSummary();
  const caseSelect = $("forensicsCaseSelect") as HTMLSelectElement;
  const previousCase = caseSelect.value;
  caseSelect.replaceChildren();
  for (const c of forensicsStore.listCases()) {
    const opt = document.createElement("option");
    opt.value = c.id;
    opt.textContent = `${c.id} — ${c.name} (${c.evidence.length})`;
    caseSelect.append(opt);
  }
  if (previousCase && forensicsStore.getCase(previousCase)) {
    caseSelect.value = previousCase;
  }
  const forensicCase = forensicsStore.getCase(caseSelect.value);
  const inventory = $("forensicsInventory");
  inventory.replaceChildren();
  const evidenceSelect = $("forensicsEvidenceSelect") as HTMLSelectElement;
  const previousEvidence = evidenceSelect.value;
  evidenceSelect.replaceChildren();
  if (!forensicCase || !forensicCase.evidence.length) {
    inventory.append(el("p", "note", t2("forensicsEmpty", lang)));
  } else {
    const list = el("ul", "history-list");
    for (const item of forensicCase.evidence) {
      list.append(el("li", "",
        `${item.id} · ${item.filename} · ${item.detectedType} · ` +
        `${item.size} B · ${item.status} · sha256 ${item.sha256.slice(0, 16)}…`));
      const opt = document.createElement("option");
      opt.value = item.id;
      opt.textContent = `${item.id} — ${item.filename}`;
      evidenceSelect.append(opt);
    }
    inventory.append(list);
    if (previousEvidence &&
        forensicCase.evidence.some((e) => e.id === previousEvidence)) {
      evidenceSelect.value = previousEvidence;
    }
  }
  const custodyBox = $("forensicsCustody");
  custodyBox.replaceChildren();
  const timelineBox = $("forensicsTimeline");
  timelineBox.replaceChildren();
  if (forensicCase && evidenceSelect.value) {
    const item = forensicsStore.getEvidence(forensicCase.id, evidenceSelect.value);
    const chain = forensicsStore.verifyCustodyChain(
      forensicCase.id, evidenceSelect.value);
    custodyBox.append(el("p", chain.ok ? "" : "note warn",
      `chain ${chain.ok ? "OK" : `BROKEN at #${chain.brokenSeq}`} · ${chain.events} events`));
    if (item) {
      const list = el("ul", "history-list");
      for (const event of item.custody) {
        list.append(el("li", "",
          `#${event.seq} ${event.atUtc} ${event.type} · ${event.actor} · ${event.detail}`));
      }
      custodyBox.append(list);
    }
    const tlist = el("ul", "history-list");
    for (const event of forensicsStore.timeline(forensicCase.id)) {
      tlist.append(el("li", "",
        `${event.atUtc} (${new Date(event.atUtc).toLocaleString()}) ` +
        `[${event.kind}] ${event.evidenceId} ${event.label}` +
        (event.reliable ? "" : " (unreliable)")));
    }
    timelineBox.append(tlist);
  }
}


/* ---------- plugin marketplace (Phase 20) ---------- */
let pluginStore = new PluginStore();
try {
  const saved = localStorage.getItem("sp-plugins");
  if (saved) pluginStore = PluginStore.deserialize(saved);
} catch { /* session-only */ }
let reviewedPackage: { pkg: PluginPackage; signature: SignatureStatus } | null = null;
let pluginRunCancel: (() => void) | null = null;

function persistPlugins(): void {
  try {
    localStorage.setItem("sp-plugins", pluginStore.serialize());
  } catch { /* quota: session-only, UI still works */ }
}

function pluginStorage() {
  return {
    get: (key: string): string | null => {
      try { return localStorage.getItem(`sp-plugin-data:${key}`); }
      catch { return null; }
    },
    set: (key: string, value: string): void => {
      try { localStorage.setItem(`sp-plugin-data:${key}`, value); }
      catch { /* ignore */ }
    },
  };
}

function renderPluginsSummary(): void {
  const box = $("pluginsSummary");
  box.replaceChildren();
  const installed = pluginStore.list();
  box.append(el("p", installed.length ? "" : "note", installed.length
    ? `${installed.length} installed · ${installed.filter((p) => p.enabled).length} enabled · ${FIRST_PARTY_PLUGINS.length} first-party available`
    : t2("pluginsNone", lang)));
}

/* ---------- risk & compliance center (Phase 21) ---------- */
let riskStore = new RiskStore();
try {
  const saved = localStorage.getItem("sp-risk");
  if (saved) riskStore = RiskStore.deserialize(saved);
} catch { /* session-only */ }
let riskRole: Role = "admin";
try {
  const savedRole = localStorage.getItem("sp-risk-role");
  if (savedRole === "admin" || savedRole === "analyst" || savedRole === "viewer") {
    riskRole = savedRole;
  }
} catch { /* ignore */ }

function persistRisk(): void {
  try {
    localStorage.setItem("sp-risk", riskStore.serialize());
  } catch { /* quota: session-only, UI still works */ }
}

function riskSummaryText(): string {
  const s = riskStore.summary();
  if (!s.totalEntries && !s.assets) return t2("riskEmpty", lang);
  return `${s.totalEntries} entries · open CRITICAL ${s.openBySeverity.CRITICAL}` +
    ` / HIGH ${s.openBySeverity.HIGH} / MEDIUM ${s.openBySeverity.MEDIUM}` +
    ` · assets ${s.assets} · tasks ${s.tasks} · overdue ${s.overdue}` +
    ` · updated ${new Date(s.lastUpdatedAt).toLocaleString()}`;
}

function renderRiskSummary(): void {
  const box = $("riskSummary");
  box.replaceChildren();
  box.append(el("p", riskStore.entries.length ? "" : "note", riskSummaryText()));
}

function riskAction(fn: () => string): void {
  try {
    const message = fn();
    persistRisk();
    renderRisk();
    $("riskActionResult").textContent = message;
    $("status").textContent = "";
  } catch {
    $("riskActionResult").textContent = t2("errRisk", lang);
  }
}

function renderRisk(): void {
  renderRiskSummary();
  renderSocSummary();
  renderResearchSummary();
  ($("riskRole") as HTMLSelectElement).value = riskRole;
  const dash = $("riskDashboard");
  dash.replaceChildren();
  dash.append(el("p", "", riskSummaryText()));
  const frameworks = FRAMEWORKS.map((f) => {
    const c = riskStore.frameworkSummary(f.id);
    return `${f.name}: non-compliant ${c["non-compliant"]}, partial ` +
      `${c["partially-compliant"]}, compliant ${c.compliant}, ` +
      `not assessed ${c["not-assessed"]}, N/A ${c["not-applicable"]}`;
  });
  for (const line of frameworks) dash.append(el("div", "note", line));
  if (riskStore.snapshots.length) {
    const last = riskStore.snapshots[riskStore.snapshots.length - 1];
    dash.append(el("div", "note",
      `snapshots: ${riskStore.snapshots.length} · last ${new Date(last.at).toLocaleString()}`));
  }

  const assetSelect = $("riskAssetForImport") as HTMLSelectElement;
  const previousAsset = assetSelect.value;
  assetSelect.replaceChildren();
  const none = document.createElement("option");
  none.value = "";
  none.textContent = t2("riskNoAsset", lang);
  assetSelect.append(none);
  for (const asset of riskStore.assets) {
    const opt = document.createElement("option");
    opt.value = asset.id;
    opt.textContent = asset.name;
    assetSelect.append(opt);
  }
  assetSelect.value = previousAsset;

  const assetsBox = $("riskAssets");
  assetsBox.replaceChildren();
  if (!riskStore.assets.length) assetsBox.append(el("p", "note", t2("riskEmpty", lang)));
  const assetList = el("ul", "history-list");
  for (const asset of riskStore.assets) {
    const posture = riskStore.assetPosture(asset.id);
    assetList.append(el("li", "",
      `${asset.name} (${asset.type}, ${asset.environment}, ${asset.importance}, ` +
      `${asset.exposure}) · owner ${asset.owner || "-"} · findings ${posture.total}` +
      ` · worst open ${posture.worstOpen ?? "none"}`));
  }
  assetsBox.append(assetList);

  const register = $("riskRegister");
  register.replaceChildren();
  const prioritized = riskStore.prioritized();
  if (!prioritized.length) register.append(el("p", "note", t2("riskEmpty", lang)));
  const list = el("ul", "history-list");
  for (const { entry, risk } of prioritized.slice(0, 100)) {
    const item = el("li", "");
    item.append(el("strong", "",
      `${entry.finding.findingId} [${entry.finding.severity}] score ${risk.score} (${risk.band})`));
    item.append(el("div", "note",
      `${entry.finding.reference.value} · status ${entry.status} · x${entry.occurrences}` +
      ` · controls ${controlsForFinding(entry.finding).join(", ") || "-"}`));
    item.append(el("div", "note",
      risk.factors.map((f) => `${f.factor} ${f.points >= 0 ? "+" : ""}${f.points}`).join(" · ")));
    const select = document.createElement("select");
    for (const status of ["open", "in-progress", "pending-verification",
      "resolved", "accepted-risk", "false-positive"] as EntryStatus[]) {
      const opt = document.createElement("option");
      opt.value = status;
      opt.textContent = status;
      select.append(opt);
    }
    select.value = entry.status;
    const apply = el("button", "ghost", t2("riskApplyStatus", lang)) as HTMLButtonElement;
    apply.type = "button";
    apply.addEventListener("click", () => riskAction(() => {
      riskStore.setEntryStatus(riskRole, entry.id,
        select.value as EntryStatus,
        ($("riskStatusReason") as HTMLInputElement).value);
      return `${entry.finding.findingId} -> ${select.value}`;
    }));
    const task = el("button", "ghost", t2("riskCreateTask", lang)) as HTMLButtonElement;
    task.type = "button";
    task.addEventListener("click", () => riskAction(() => {
      const created = riskStore.createTask(riskRole, entry.id);
      return `task due ${created.targetDate}`;
    }));
    item.append(select, apply, task);
    list.append(item);
  }
  register.append(list);

  const frameworkSelect = $("riskFramework") as HTMLSelectElement;
  if (!frameworkSelect.options.length) {
    for (const framework of FRAMEWORKS) {
      const opt = document.createElement("option");
      opt.value = framework.id;
      opt.textContent = framework.name;
      frameworkSelect.append(opt);
    }
  }
  const compliance = $("riskCompliance");
  compliance.replaceChildren();
  const framework = FRAMEWORKS.find((f) => f.id === frameworkSelect.value)
    ?? FRAMEWORKS[0];
  const controlList = el("ul", "history-list");
  for (const control of framework.controls) {
    const status = riskStore.controlStatus(control.id);
    controlList.append(el("li", "",
      `${control.id} ${control.title} — ${status.status}` +
      (status.openFindings ? ` (${status.openFindings} open)` : "")));
  }
  compliance.append(controlList);

  const tasksBox = $("riskTasks");
  tasksBox.replaceChildren();
  if (!riskStore.tasks.length) tasksBox.append(el("p", "note", t2("riskEmpty", lang)));
  const overdueIds = new Set(riskStore.overdueTasks().map((t) => t.id));
  const taskList = el("ul", "history-list");
  for (const task of riskStore.tasks) {
    const item = el("li", "",
      `${task.title} · owner ${task.owner} · priority ${task.priority} · ` +
      `due ${task.targetDate}${overdueIds.has(task.id) ? " · OVERDUE" : ""} · ${task.status}`);
    const select = document.createElement("select");
    for (const status of ["open", "in-progress", "pending-verification",
      "resolved", "accepted-risk", "false-positive"] as EntryStatus[]) {
      const opt = document.createElement("option");
      opt.value = status;
      opt.textContent = status;
      select.append(opt);
    }
    select.value = task.status;
    const apply = el("button", "ghost", t2("riskApplyStatus", lang)) as HTMLButtonElement;
    apply.type = "button";
    apply.addEventListener("click", () => riskAction(() => {
      riskStore.updateTask(riskRole, task.id, {
        status: select.value as EntryStatus,
        reason: ($("riskStatusReason") as HTMLInputElement).value,
      });
      return `${task.title} -> ${select.value}`;
    }));
    item.append(select, apply);
    taskList.append(item);
  }
  tasksBox.append(taskList);

  ($("riskSlaCritical") as HTMLInputElement).value =
    String(riskStore.policies.slaDays.CRITICAL);
  ($("riskSlaHigh") as HTMLInputElement).value =
    String(riskStore.policies.slaDays.HIGH);
  ($("riskRetention") as HTMLInputElement).value =
    String(riskStore.policies.retentionDays);

  const auditBox = $("riskAudit");
  auditBox.replaceChildren();
  const auditList = el("ul", "history-list");
  for (const event of riskStore.audit.slice(-20).reverse()) {
    auditList.append(el("li", "",
      `${new Date(event.at).toLocaleString()} · ${event.actor} · ${event.action} · ${event.detail}`));
  }
  auditBox.append(auditList);
}

function pluginLine(record: InstalledPlugin): HTMLElement {
  const m = record.manifest;
  const item = el("li", "");
  item.append(el("strong", "", `${m.name} ${m.version}`));
  item.append(el("div", "note",
    `${m.id} · ${m.category} · ${record.source} · signature: ${record.signatureStatus}`));
  item.append(el("div", "note",
    `permissions: ${m.permissions.join(", ")} · ${record.enabled ? "enabled" : "disabled"}`));
  if (record.previous) {
    item.append(el("div", "note", `rollback available: ${record.previous.manifest.version}`));
  }
  const toggle = el("button", "ghost",
    record.enabled ? "Disable" : "Enable") as HTMLButtonElement;
  toggle.type = "button";
  toggle.addEventListener("click", () => {
    pluginStore.setEnabled(m.id, !record.enabled);
    persistPlugins();
    renderPlugins();
  });
  item.append(toggle);
  if (record.previous) {
    const rollback = el("button", "ghost", "Rollback") as HTMLButtonElement;
    rollback.type = "button";
    rollback.addEventListener("click", () => {
      pluginStore.rollback(m.id);
      persistPlugins();
      renderPlugins();
    });
    item.append(rollback);
  }
  const remove = el("button", "ghost", "Remove") as HTMLButtonElement;
  remove.type = "button";
  remove.addEventListener("click", () => {
    pluginStore.remove(m.id);
    persistPlugins();
    renderPlugins();
  });
  item.append(remove);
  return item;
}

function renderPlugins(): void {
  renderPluginsSummary();
  const catalog = $("pluginCatalog");
  catalog.replaceChildren();
  const updates = pluginStore.checkUpdates(firstPartyCatalog());
  const list = el("ul", "history-list");
  for (const plugin of FIRST_PARTY_PLUGINS) {
    const m = plugin.manifest;
    const item = el("li", "");
    item.append(el("strong", "", `${m.name} ${m.version}`));
    item.append(el("div", "note", m.description));
    item.append(el("div", "note",
      `${m.category} · permissions: ${m.permissions.join(", ")}`));
    const installed = pluginStore.get(m.id);
    if (!installed) {
      const btn = el("button", "ghost", "Install") as HTMLButtonElement;
      btn.type = "button";
      btn.addEventListener("click", () => {
        pluginStore.installFirstParty(m);
        persistPlugins();
        renderPlugins();
      });
      item.append(btn);
    } else {
      item.append(el("span", "sev sev-low", "installed"));
    }
    list.append(item);
  }
  catalog.append(list);
  if (updates.length) {
    catalog.append(el("p", "note",
      `updates available: ${updates.map((u) => `${u.id} ${u.available}`).join(", ")}`));
  }
  const installedBox = $("pluginInstalled");
  installedBox.replaceChildren();
  const installed = pluginStore.list();
  if (!installed.length) {
    installedBox.append(el("p", "note", t2("pluginsNone", lang)));
  } else {
    const ul = el("ul", "history-list");
    for (const record of installed) ul.append(pluginLine(record));
    installedBox.append(ul);
  }
  const select = $("pluginSelect") as HTMLSelectElement;
  const current = select.value;
  select.replaceChildren();
  for (const record of installed.filter((p) => p.enabled)) {
    const opt = document.createElement("option");
    opt.value = record.manifest.id;
    opt.textContent = `${record.manifest.name} ${record.manifest.version}`;
    select.append(opt);
  }
  if (current) select.value = current;
  const events = $("pluginEvents");
  events.replaceChildren();
  if (!pluginStore.events.length) {
    events.append(el("p", "note", "—"));
  } else {
    const ul = el("ul", "history-list");
    for (const event of pluginStore.events.slice(-20).reverse()) {
      ul.append(el("li", "",
        `${event.at} · ${event.pluginId} · ${event.event} · ${event.detail}`));
    }
    events.append(ul);
  }
}

async function readReviewedPackage(): Promise<void> {
  const box = $("pluginReview");
  box.replaceChildren();
  reviewedPackage = null;
  let text = inputValue("pluginPaste").trim();
  const file = ($("pluginFile") as HTMLInputElement).files?.[0];
  if (file) text = await file.text();
  if (!text) throw new Error("empty");
  let parsed: unknown;
  try { parsed = JSON.parse(text) as unknown; }
  catch { throw new Error("plugin-bad-json"); }
  const verdict = validatePackage(parsed);
  if (!verdict.ok || !verdict.pkg) {
    box.append(el("p", "note warn",
      `invalid package: ${verdict.errors.join(", ")}`));
    throw new Error("plugin-invalid");
  }
  const signature = await verifyPackageSignature(verdict.pkg.manifest);
  reviewedPackage = { pkg: verdict.pkg, signature };
  const m = verdict.pkg.manifest;
  const existing = pluginStore.get(m.id);
  const expansion = existing
    ? PluginStore.permissionExpansion(existing.manifest, m) : [];
  box.append(el("p", "", `${m.name} ${m.version} · ${m.author} · ${m.category}`));
  box.append(el("p", "note", m.description));
  box.append(el("p", "note", `permissions: ${m.permissions.join(", ")}`));
  if (expansion.length) {
    box.append(el("p", "note warn",
      `new permissions in this update: ${expansion.join(", ")}`));
  }
  box.append(el("p", signature === "verified" ? "note" : "note warn",
    signature === "verified" ? t2("pluginsSigned", lang)
      : signature === "unsupported" ? t2("pluginsSigUnsupported", lang)
        : t2("pluginsUnsigned", lang)));
}

/* ---------- security research & continuous validation (Phase 23) ---------- */
let researchStore = new ResearchStore();
try {
  const savedResearch = localStorage.getItem("sp-research");
  if (savedResearch) researchStore = ResearchStore.deserialize(savedResearch);
} catch { /* session-only */ }

function persistResearch(): void {
  try {
    localStorage.setItem("sp-research", researchStore.serialize());
  } catch { /* quota: session-only, UI still works */ }
}
function currentResearchProjectId(): string {
  return ($("researchProjectSelect") as HTMLSelectElement).value;
}
function researchSummaryText(): string {
  const s = researchStore.summary();
  if (!s.projects) return t2("researchEmpty", lang);
  return `${s.projects} project(s) · ${s.rules} custom rule(s) · `
    + `${s.vulns} vuln record(s) · ${s.snapshots} snapshot(s) · `
    + `${s.baselines} baseline(s) · ${s.jobs} job(s)`;
}
function renderResearchSummary(): void {
  const box = $("researchSummary");
  box.replaceChildren();
  box.append(el("p", researchStore.projects.length ? "" : "note",
    researchSummaryText()));
}
function researchAction(fn: () => string): void {
  try {
    const message = fn();
    persistResearch();
    renderResearch();
    $("researchActionResult").textContent = message;
    $("status").textContent = "";
  } catch (err) {
    $("researchActionResult").textContent =
      `${t2("errResearch", lang)} ${err instanceof Error ? err.message : ""}`;
  }
}
function researchList(boxId: string, lines: string[], emptyKey: string): void {
  const box = $(boxId);
  box.replaceChildren();
  if (!lines.length) {
    box.append(el("p", "note", t2(emptyKey, lang)));
    return;
  }
  const list = el("ul", "history-list");
  for (const line of lines.slice(0, 100)) list.append(el("li", "", line));
  box.append(list);
}
function parseBaselineItems(text: string): Record<string, string> {
  const items: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const at = line.indexOf("=");
    if (at > 0) items[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  }
  return items;
}
function renderResearch(): void {
  renderResearchSummary();
  const select = $("researchProjectSelect") as HTMLSelectElement;
  const current = select.value;
  select.replaceChildren();
  for (const project of researchStore.projects) {
    const opt = document.createElement("option");
    opt.value = project.id;
    opt.textContent = project.name;
    select.append(opt);
  }
  if (current && researchStore.projects.some((p) => p.id === current)) {
    select.value = current;
  }
  researchList("researchProjects",
    researchStore.projects.map((p) =>
      `${p.name} · rules ${p.rules.length} · vulns ${p.vulns.length} · `
      + `snapshots ${p.snapshots.length} · baselines ${p.baselines.length}`),
    "researchEmpty");
  researchList("researchCatalog",
    builtinRuleCatalog().map((f) =>
      `${f.family} (${f.category}): ${f.count} — ${f.note}`),
    "researchEmpty");
  const project = researchStore.projects
    .find((p) => p.id === select.value);
  researchList("researchRules",
    (project?.rules ?? []).map((r) =>
      `${r.id} v${r.version} [${r.severity}] ${r.title} `
      + `(${r.status}${r.enabled ? "" : ", disabled"})`),
    "researchEmpty");
  researchList("researchVulns",
    (project?.vulns ?? []).map((v) =>
      `${v.id}: ${v.product} ${v.affectedVersion} · ${v.category} · `
      + `reproduction ${v.reproductionStatus} · disclosure ${v.disclosureStatus}`
      + (v.cveId ? ` · ${v.cveId} (${v.cveStatus})` : " · no CVE id")),
    "researchEmpty");
  researchList("researchNotes", [
    ...(project?.notes ?? []).map((n) => `note: ${n.title} — ${n.body}`),
    ...(project?.evidence ?? []).map((e) =>
      `evidence: ${e.label} sha256 ${e.sha256.slice(0, 16)}…`),
    ...(project?.experiments ?? []).map((e) =>
      `experiment: ${e.title} (${e.status})`),
  ], "researchEmpty");
  researchList("researchRegression", [
    ...(project?.snapshots ?? []).map((s) =>
      `snapshot: ${s.label} · ${s.findings.length} findings · `
      + new Date(s.at).toLocaleString()),
    ...(project?.baselines ?? []).map((b) =>
      `baseline: ${b.label} (${b.targetType}) · `
      + `${Object.keys(b.items).length} items`),
  ], "researchEmpty");
  const jobsBox = $("researchJobs");
  jobsBox.replaceChildren();
  if (!researchStore.jobs.length) {
    jobsBox.append(el("p", "note", t2("researchEmpty", lang)));
  } else {
    const list = el("ul", "history-list");
    for (const job of researchStore.jobs.slice(-20).reverse()) {
      const item = el("li", "",
        `${job.kind} · ${job.status} · ${job.progress}`
        + (job.result ? ` · ${job.result.slice(0, 200)}` : ""));
      if (job.status === "running" || job.status === "queued"
        || job.status === "paused") {
        const cancel = el("button", "ghost", "Cancel") as HTMLButtonElement;
        cancel.type = "button";
        cancel.addEventListener("click", () => {
          researchStore.cancelJob(job.id);
          persistResearch();
          renderResearch();
        });
        item.append(cancel);
      }
      list.append(item);
    }
    jobsBox.append(list);
  }
  researchList("researchHistory",
    (project?.history ?? []).slice(-20).reverse().map((h) =>
      `${new Date(h.at).toLocaleString()} · ${h.actor} · ${h.action} · ${h.detail}`),
    "researchEmpty");
}

function errorText(err: unknown): string {
  const msg = err instanceof Error ? err.message : "";
  const map: Record<string, string> = {
    "empty": "errEmpty", "too-large": "errTooLarge", "no-headers": "errNoHeaders",
    "no-dns-record": "errNoDns", "private-key": "errPrivateKey",
    "unsupported-language": "errUnsupported", "not-a-certificate": "errCert",
    "bad-zip": "errZip", "zip-bomb": "errZip", "zip-too-many": "errZip",
    "zip-unsupported": "errZip", "no-manifest": "errNoManifest",
    "timeout": "errTimeout", "too-many-files": "errTooLarge",
    "dataset-too-large": "errTooLarge", "dataset-invalid-json": "errDataset",
    "spec-invalid-json": "errSpec", "spec-invalid": "errSpec",
    "spec-not-openapi": "errSpec", "yaml-syntax": "errSpec",
    "yaml-anchor-abuse": "errSpec", "yaml-merge-key": "errSpec",
    "yaml-tag": "errSpec", "yaml-tab": "errSpec", "too-deep": "errSpec",
    "jwt-invalid": "errJwt",
    "unknown-case": "errForensics", "unknown-evidence": "errForensics",
    "too-many-cases": "errForensics", "too-many-evidence": "errForensics",
    "evidence-too-large": "errTooLarge",
    "no-supply-input": "errSupply",
    "truncated": "errCert", "bad-time": "errCert", "bad-length": "errCert",
    "overflow": "errCert", "misaligned": "errCert",
  };
  if (msg.startsWith("plugin-")) return t2("errPlugin", lang);
  return t2(map[msg] ?? "errGeneric", lang);
}

async function runTool(
  tool: string, button: HTMLButtonElement,
  work: () => Promise<AnalysisResult>,
): Promise<void> {
  const status = $("status");
  button.disabled = true;
  status.textContent = t2("running", lang);
  try {
    const result = await work();
    status.textContent = "";
    sessionResults.push(result);
    recordHistory(tool, result.findings.length);
    renderSessionSummary();
    render(result);
  } catch (err) {
    status.textContent = errorText(err);
  } finally {
    button.disabled = false;
  }
}

const inputValue = (id: string) =>
  ($(id) as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement).value;

/* ---------- live DNS (DNS-over-HTTPS, user-triggered only) ---------- */
async function liveDns(domain: string, provider: string): Promise<AnalysisResult> {
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(domain)) {
    throw new Error("bad-domain");
  }
  const base = provider === "google"
    ? "https://dns.google/resolve"
    : "https://cloudflare-dns.com/dns-query";
  const query = async (name: string, type: string): Promise<string[]> => {
    const url = `${base}?name=${encodeURIComponent(name)}&type=${type}`;
    const res = await fetch(url, { headers: { accept: "application/dns-json" } });
    if (!res.ok) throw new Error("network");
    const data = (await res.json()) as { Answer?: Array<{ data: string }> };
    return (data.Answer ?? []).map((a) => a.data.replace(/^"|"$/g, ""));
  };
  const [a, aaaa, mx, txt, dmarc] = await Promise.all([
    query(domain, "A"), query(domain, "AAAA"), query(domain, "MX"),
    query(domain, "TXT"), query(`_dmarc.${domain}`, "TXT"),
  ]);
  const recordText = [
    ...txt.filter((r) => /v=spf1/i.test(r)),
    ...dmarc.filter((r) => /v=dmarc1/i.test(r)),
  ].join("\n");
  let recordResult: AnalysisResult | null = null;
  try {
    if (recordText) recordResult = analyzeDnsRecords(recordText);
  } catch { recordResult = null; }
  const findings = recordResult ? [...recordResult.findings] : [];
  const details: Record<string, string> = {
    domain,
    A: a.join(", ") || "—",
    AAAA: aaaa.join(", ") || "—",
    MX: mx.join(", ") || "—",
    TXT: txt.join(" | ") || "—",
    DMARC: dmarc.join(" | ") || "—",
    provider,
  };
  const result = makeResult("web-dns-live", { kind: "domain", value: domain }, [], details);
  result.findings = findings;
  result.summary = { findingCount: findings.length, level: recordResult?.summary?.level ?? "INFO" };
  return result;
}

/* ---------- report ---------- */
function download(name: string, content: string | Uint8Array, type: string): void {
  const blob = new Blob([content as BlobPart], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c] as string));
}

function reportHtml(): string {
  const queue = currentQueue();
  const queueRows = queue.groups.map((g) => {
    const top = g.items[0];
    return `<tr><td>#${g.rank}</td><td>${g.score}</td>` +
      `<td>${escapeHtml(top.finding.severity)}</td>` +
      `<td>${escapeHtml(g.items.map((i) => i.finding.findingId).join(", "))}</td>` +
      `<td>${escapeHtml(effortLabel(g.effort))} (estimate)</td>` +
      `<td>${escapeHtml(g.why[lang])}</td>` +
      `<td>${escapeHtml(g.remediation[lang])}</td></tr>`;
  }).join("\n");
  const queueSection = queue.items.length
    ? `<h2>${escapeHtml(t2("priorityTitle", lang))}</h2>` +
      `<table><thead><tr><th>Rank</th><th>Score</th><th>Severity</th><th>IDs</th>` +
      `<th>Effort</th><th>Why</th><th>Fix</th></tr></thead><tbody>${queueRows}</tbody></table>`
    : "";
  const rows = sessionResults.flatMap((r) => r.findings.map((f) =>
    `<tr><td>${escapeHtml(f.findingId)}</td><td>${escapeHtml(f.severity)}</td>` +
    `<td>${escapeHtml(f.reference.value)}${f.reference.line ? ":" + f.reference.line : ""}</td>` +
    `<td>${escapeHtml(f.explanation[lang])}</td><td>${escapeHtml(f.evidence)}</td>` +
    `<td>${escapeHtml(f.remediation[lang])}</td></tr>`)).join("\n");
  return `<!DOCTYPE html><html lang="${lang}"><head><meta charset="utf-8">` +
    `<meta name="author" content="DARK IBRAHIM">` +
    `<meta name="copyright" content="Copyright (c) 2026 DARK IBRAHIM. All rights reserved. License: CUSTOM-PROPRIETARY.">` +
    `<title>SafePhone BD Report</title><style>body{font-family:system-ui,sans-serif;background:#0a0a0b;color:#f2f2f2;padding:24px}` +
    `table{border-collapse:collapse;width:100%}td,th{border:1px solid #2a2a2e;padding:8px;text-align:left;vertical-align:top}` +
    `h1{border-bottom:2px solid #b71c1c;padding-bottom:8px}</style></head><body>` +
    `<h1>SafePhone BD — Security Report</h1>` +
    `<p>Developer: DARK IBRAHIM · ${escapeHtml(new Date().toISOString())}</p>` +
    queueSection +
    `<h2>Findings</h2>` +
    `<table><thead><tr><th>ID</th><th>Severity</th><th>Reference</th><th>Explanation</th><th>Evidence</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table>` +
    `<footer style="margin-top:24px;border-top:1px solid #2a2a2e;padding-top:10px;color:#9a9aa2;font-size:12px">` +
    `${escapeHtml(WATERMARK)} SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY · https://darkibrahim193-tech.github.io/</footer>` +
    `</body></html>`;
}

/* ---------- SOC & incident response (Phase 24) ---------- */
let socStore = new SocStore();
try {
  const savedSoc = localStorage.getItem("sp-soc");
  if (savedSoc) socStore = SocStore.deserialize(savedSoc);
} catch { /* private mode */ }
let socRole: SocRole = "administrator";
try {
  const savedSocRole = localStorage.getItem("sp-soc-role");
  if (savedSocRole === "administrator" || savedSocRole === "analyst"
    || savedSocRole === "investigator" || savedSocRole === "auditor") {
    socRole = savedSocRole;
  }
} catch { /* private mode */ }
function persistSoc(): void {
  try { localStorage.setItem("sp-soc", socStore.serialize()); }
  catch { /* storage full/private: session-only, UI still works */ }
}
function socSummaryText(): string {
  const sum = socStore.summary();
  if (!sum.events && !sum.incidents) return t2("socEmpty", lang);
  return `events ${sum.events} · active alerts ${sum.activeAlerts} · `
    + `open incidents ${sum.openIncidents} · correlations `
    + `${sum.correlations} · unread notifications `
    + `${sum.unreadNotifications}`
    + (sum.lastEventAt ? ` · last event ${sum.lastEventAt}` : "");
}
function renderSocSummary(): void {
  const box = $("socSummary");
  box.replaceChildren();
  box.append(el("p", socStore.events.length ? "" : "note",
    socSummaryText()));
}
function socAction(fn: () => string): void {
  try {
    const message = fn();
    persistSoc();
    renderSoc();
    $("socActionResult").textContent = message;
  } catch (err) {
    $("socActionResult").textContent =
      `${t2("errSoc", lang)} ${err instanceof Error ? err.message : ""}`;
  }
}
function socList(boxId: string, lines: string[]): void {
  const box = $(boxId);
  box.replaceChildren();
  if (!lines.length) {
    box.append(el("p", "note", t2("socEmpty", lang)));
    return;
  }
  const list = el("ul", "history-list");
  for (const line of lines.slice(0, 100)) list.append(el("li", "", line));
  box.append(list);
}
function currentSocIncidentId(): string {
  return ($("socIncidentSelect") as HTMLSelectElement).value;
}
function renderSoc(): void {
  renderSocSummary();
  ($("socRole") as HTMLSelectElement).value = socRole;
  const sum = socStore.summary();
  const assetLines = riskStore.assets.map((asset) => {
    const posture = riskStore.assetPosture(asset.id);
    const openCount = Object.values(posture.openBySeverity)
      .reduce((n, v) => n + v, 0);
    return `${asset.name}: open findings ${openCount}`
      + ` (critical ${posture.openBySeverity.CRITICAL},`
      + ` high ${posture.openBySeverity.HIGH})`;
  });
  socList("socOverview", [
    socSummaryText(),
    `severity CRITICAL ${sum.bySeverity.CRITICAL} · HIGH `
      + `${sum.bySeverity.HIGH} · MEDIUM ${sum.bySeverity.MEDIUM} · `
      + `LOW ${sum.bySeverity.LOW} · INFO ${sum.bySeverity.INFO}`,
    ...Object.entries(sum.bySource).map(([k, v]) => `source ${k}: ${v}`),
    ...assetLines,
    ...socStore.events.slice(-10).reverse().map((e) =>
      `${e.timestamp} [${e.severity}] ${e.id} ${e.ruleId ?? e.type} `
      + `(${e.sourceKind}/${e.sourceModule}) x${e.occurrences}`),
  ]);
  const alertsBox = $("socAlerts");
  alertsBox.replaceChildren();
  if (!socStore.alerts.length) {
    alertsBox.append(el("p", "note", t2("socEmpty", lang)));
  }
  for (const alert of [...socStore.alerts].reverse().slice(0, 50)) {
    const row = el("div", "finding");
    row.append(el("p", "",
      `${alert.id} [${alert.severity}] ${alert.category} `
      + `status=${alert.status} events=${alert.eventIds.length} `
      + `occurrences=${alert.occurrences}`
      + (alert.assignee ? ` assignee=${alert.assignee}` : "")));
    const mk = (label: string, fn: () => string) => {
      const btn = el("button", "ghost", label) as HTMLButtonElement;
      btn.type = "button";
      btn.addEventListener("click", () => socAction(fn));
      row.append(btn);
    };
    mk("Acknowledge", () => {
      socStore.acknowledgeAlert(socRole, alert.id);
      return `${alert.id} acknowledged`;
    });
    mk("Escalate", () => {
      socStore.escalateAlert(socRole, alert.id,
        inputValue("socAlertReason"));
      return `${alert.id} escalated`;
    });
    mk("Suppress 7d", () => {
      socStore.suppressAlert(socRole, alert.id,
        inputValue("socAlertReason"),
        new Date(Date.now() + 7 * 86400_000).toISOString());
      return `${alert.id} suppressed`;
    });
    mk("Close", () => {
      socStore.closeAlert(socRole, alert.id, inputValue("socAlertReason"));
      return `${alert.id} closed`;
    });
    mk("Incident", () => {
      const incident = socStore.createIncident(socRole, {
        title: `Incident from ${alert.id}`,
        alertIds: [alert.id],
      });
      return `${incident.id} created`;
    });
    alertsBox.append(row);
  }
  socList("socCorrelations", socStore.correlations.map((c) =>
    `${c.id} ${c.label} confidence=${c.confidence} `
    + `events=${c.eventIds.join(",")} — ${c.explanation}`));
  socList("socIncidents", socStore.incidents.map((i) =>
    `${i.id} [${i.severity}] ${i.title} status=${i.status} `
    + `alerts=${i.alertIds.length} evidence=${i.evidenceLinks.length}`));
  const incidentSelect = $("socIncidentSelect") as HTMLSelectElement;
  const currentIncident = incidentSelect.value;
  incidentSelect.replaceChildren();
  for (const incident of socStore.incidents) {
    const opt = document.createElement("option");
    opt.value = incident.id;
    opt.textContent = `${incident.id} ${incident.title}`;
    incidentSelect.append(opt);
  }
  if (socStore.incidents.some((i) => i.id === currentIncident)) {
    incidentSelect.value = currentIncident;
  }
  socList("socPlaybooks", socStore.playbooks().map((pb) =>
    `${pb.id} ${pb.name} (${pb.steps.length} steps, `
    + `${pb.builtin ? "built-in" : "custom"})`));
  const playbookSelect = $("socPlaybookSelect") as HTMLSelectElement;
  const currentPlaybook = playbookSelect.value;
  playbookSelect.replaceChildren();
  for (const pb of socStore.playbooks()) {
    const opt = document.createElement("option");
    opt.value = pb.id;
    opt.textContent = `${pb.id} ${pb.name}`;
    playbookSelect.append(opt);
  }
  if (socStore.playbooks().some((pb) => pb.id === currentPlaybook)) {
    playbookSelect.value = currentPlaybook;
  }
  const runsBox = $("socPlaybookRuns");
  runsBox.replaceChildren();
  for (const run of [...socStore.playbookRuns].reverse().slice(0, 20)) {
    const playbook = socStore.playbook(run.playbookId);
    if (!playbook) continue;
    const progress = socStore.playbookProgress(run.id);
    const row = el("div", "finding");
    row.append(el("p", "",
      `${run.id} ${run.playbookId} on ${run.incidentId}: `
      + `${progress.done}/${progress.total} steps`));
    for (const step of playbook.steps) {
      const done = Boolean(run.completedSteps[step.id]);
      const btn = el("button", "ghost",
        `${done ? "✓ " : ""}${step.id}${step.sensitive ? " (approval)" : ""}`,
      ) as HTMLButtonElement;
      btn.type = "button";
      btn.disabled = done;
      btn.addEventListener("click", () => socAction(() => {
        if (step.sensitive
          && !run.approvals.some((a) => a.stepId === step.id)) {
          socStore.approvePlaybookStep(socRole, run.id, step.id,
            inputValue("socIncidentNote") || "approved in SOC panel");
        }
        socStore.completePlaybookStep(socRole, run.id, step.id,
          inputValue("socIncidentNote"));
        return `${run.id}/${step.id} completed`;
      }));
      row.append(btn);
    }
    runsBox.append(row);
  }
  socList("socNotifications", [...socStore.notifications].reverse()
    .slice(0, 30).map((n) =>
      `${n.at} [${n.severity}] ${n.text}${n.read ? " (read)" : ""}`
      + `${n.suppressedByQuietHours ? " (quiet hours)" : ""}`));
  socList("socAudit", [...socStore.audit].reverse().slice(0, 30)
    .map((a) => `${a.at} ${a.actor} ${a.action} ${a.detail}`));
}


/* ---------- Identity & Zero Trust (Phase 25) ---------- */
let identityStore = new IdentityStore();
try {
  const savedIdentity = localStorage.getItem("sp-identity");
  if (savedIdentity) {
    identityStore = IdentityStore.deserialize(savedIdentity);
  }
} catch { /* private mode */ }
let identityToken = "";
try {
  identityToken = sessionStorage.getItem("sp-identity-token") || "";
} catch { /* private mode */ }
function persistIdentity(): void {
  try {
    localStorage.setItem("sp-identity", identityStore.serialize());
  } catch { /* quota/private mode: session-only, UI still works */ }
  try {
    if (identityToken) {
      sessionStorage.setItem("sp-identity-token", identityToken);
    } else {
      sessionStorage.removeItem("sp-identity-token");
    }
  } catch { /* private mode */ }
  // Auth events go to the Phase 24 SOC engine (no secrets in them).
  for (const event of identityStore.drainAuthEvents()) {
    try {
      socStore.addManualEvent("analyst", {
        title: `identity: ${event.type}`,
        type: "identity",
        severity: event.type === "login-failed" ? "MEDIUM" : "INFO",
        sourceModule: "identity",
        assetLabel: event.username || undefined,
        confidence: 100,
        detail: event.detail,
        timestamp: event.at,
      });
    } catch { /* SOC ingest must never break identity actions */ }
  }
  persistSoc();
}
function identitySummaryText(): string {
  const sum = identityStore.summary();
  if (!sum.enabled) return t2("identityEmpty", lang);
  const session = identityStore.validateSession(identityToken);
  return `users ${sum.users} · MFA ${sum.mfaUsers} · `
    + `active sessions ${sum.activeSessions} · devices ${sum.devices}`
    + ` · API keys ${sum.apiKeys}`
    + (session ? ` · signed in: ${session.username}` : " · signed out");
}
function renderIdentitySummary(): void {
  const box = $("identitySummary");
  box.replaceChildren();
  box.append(el("p", identityStore.enabled ? "" : "note",
    identitySummaryText()));
}
async function identityAction(
  fn: () => Promise<string> | string,
): Promise<void> {
  try {
    const message = await fn();
    persistIdentity();
    renderIdentity();
    renderSocSummary();
    $("identityActionResult").textContent = message;
  } catch (err) {
    persistIdentity();
    renderIdentity();
    $("identityActionResult").textContent =
      `${t2("errIdentity", lang)} `
      + `${err instanceof Error ? err.message : ""}`;
  }
}
function identityList(boxId: string, lines: string[]): void {
  const box = $(boxId);
  box.replaceChildren();
  if (!lines.length) {
    box.append(el("p", "note", t2("identityEmpty", lang)));
    return;
  }
  for (const line of lines) box.append(el("div", "finding", line));
}
function renderIdentity(): void {
  renderIdentitySummary();
  identityList("identityOverview", [identitySummaryText()]);
  identityList("identityUsers", identityStore.users.map((u) =>
    `${u.username} — ${u.role}`
    + `${u.mfaEnabled ? " · MFA on" : ""}`
    + `${u.disabled ? " · disabled" : ""}`
    + (u.scopes.length ? ` · scopes: ${u.scopes.join(", ")}` : "")));
  const sessionsBox = $("identitySessions");
  sessionsBox.replaceChildren();
  const session = identityStore.validateSession(identityToken);
  if (!session) {
    sessionsBox.append(el("p", "note", t2("identityEmpty", lang)));
  } else {
    for (const item of identityStore.listSessions(identityToken)
      .filter((x) => !x.revoked).slice(-20)) {
      const row = el("div", "finding",
        `${item.id} ${item.username} · ${item.deviceLabel} · `
        + `expires ${item.expiresAt}`
        + (item.flags.length ? ` · ${item.flags.join("; ")}` : ""));
      const btn = el("button", "ghost", "revoke") as HTMLButtonElement;
      btn.type = "button";
      btn.addEventListener("click", () => {
        void identityAction(() => {
          identityStore.revokeSession(identityToken, item.id);
          if (!identityStore.validateSession(identityToken)) {
            identityToken = "";
          }
          return `${item.id} revoked`;
        });
      });
      row.append(btn);
      sessionsBox.append(row);
    }
  }
  identityList("identityDevices", identityStore.devices
    .filter((d) => !d.revoked).map((d) =>
      `${d.id} ${d.label} (${d.username}) · `
      + d.signals.map((x) => `${x.name}=${x.value} [${x.kind}]`)
        .join(", ")));
  identityList("identityApiKeys", identityStore.apiKeys
    .filter((k) => !k.revoked).map((k) =>
      `${k.id} ${k.label} · ${k.prefix}… · scopes: `
      + `${k.scopes.join(", ") || "(none)"}`
      + (k.expiresAt ? ` · expires ${k.expiresAt}` : "")));
  identityList("identityPolicyLog", identityStore.policyLog
    .slice(-20).reverse().map((d) =>
      `${d.at} ${d.username || "-"} ${d.action} -> `
      + `${d.allowed ? "ALLOW" : "DENY"} (${d.reasons.join("; ")})`));
  const caps = identityCapabilities();
  identityList("identityPasskey", [
    `WebCrypto: ${caps.webCrypto} · secure context: `
      + `${caps.secureContext} · WebAuthn API present: `
      + `${caps.passkeyApiPresent}`,
    `passkey enrollment: ${caps.passkeyEnrollment}`,
    `biometric: ${caps.biometric}`,
    ...caps.notes,
  ]);
  identityList("identityAudit", identityStore.audit.slice(-30)
    .reverse().map((a) => `${a.at} ${a.actor} ${a.action} ${a.detail}`));
}

/* ---------- Cryptography & PQC readiness (Phase 26) ---------- */
const cryptoStore = new CryptoKeyStore();
let cryptoCapsText = "";
void cryptoStore.loadFromIndexedDb()
  .then(() => { renderCryptoSummary(); })
  .catch(() => { /* session-only keys; UI states the mode */ });
void cryptoCapabilities().then((caps) => {
  cryptoCapsText = `WebCrypto: ${caps.webCrypto} · AES-256-GCM: `
    + `${caps.aesGcm} · ECDSA P-256: ${caps.ecdsaP256} · Ed25519: `
    + `${caps.ed25519} · IndexedDB: ${caps.indexedDb} · `
    + `ChaCha20-Poly1305/Argon2id/ML-KEM/ML-DSA/SLH-DSA: `
    + `not-implemented (not quantum-safe)`;
  if (!$("panel-crypto").hidden) renderCrypto();
}).catch(() => { cryptoCapsText = "WebCrypto: unavailable"; });
function cryptoSummaryText(): string {
  const sum = cryptoStore.summary();
  if (!sum.keys) return t2("cryptoEmpty", lang);
  return `keys ${sum.keys} · active ${sum.active} · rotated `
    + `${sum.rotated} · revoked ${sum.revoked} · storage `
    + `${sum.storageMode}`;
}
function renderCryptoSummary(): void {
  const box = $("cryptoSummary");
  box.replaceChildren();
  box.append(el("p", cryptoStore.list().length ? "" : "note",
    cryptoSummaryText()));
}
async function persistCrypto(): Promise<void> {
  try { await cryptoStore.persistToIndexedDb(); } catch {
    /* session-only; summary states the mode */
  }
}
async function cryptoAction(
  fn: () => Promise<string> | string,
): Promise<void> {
  try {
    const message = await fn();
    await persistCrypto();
    renderCrypto();
    $("cryptoActionResult").textContent = message;
  } catch (err) {
    renderCrypto();
    $("cryptoActionResult").textContent =
      `${t2("errCrypto", lang)} `
      + `${err instanceof Error ? err.message : ""}`;
  }
}
function cryptoList(boxId: string, lines: string[]): void {
  const box = $(boxId);
  box.replaceChildren();
  if (!lines.length) {
    box.append(el("p", "note", t2("cryptoEmpty", lang)));
    return;
  }
  for (const line of lines) box.append(el("div", "finding", line));
}
function renderCrypto(): void {
  renderCryptoSummary();
  cryptoList("cryptoOverview",
    [cryptoSummaryText(), cryptoCapsText].filter(Boolean));
  const keysBox = $("cryptoKeys");
  keysBox.replaceChildren();
  if (!cryptoStore.list().length) {
    keysBox.append(el("p", "note", t2("cryptoEmpty", lang)));
  }
  for (const record of cryptoStore.list()) {
    const row = el("div", "finding",
      `${record.id} ${record.label} · ${record.purpose} · `
      + `${record.algorithm} v${record.version} · ${record.status} · `
      + `uses ${record.usageCount} · trusted ${record.trusted}`
      + (record.fingerprint
        ? ` · fingerprint ${record.fingerprint.slice(0, 16)}…` : "")
      + (record.expiresAt ? ` · expires ${record.expiresAt}` : ""));
    for (const [label, run] of [
      ["use", () => {
        ($("cryptoKeyId") as HTMLInputElement).value = record.id;
        return `${record.id} selected`;
      }],
      ["rotate", async () =>
        `rotated: ${(await cryptoStore.rotateKey(record.id)).id}`],
      ["revoke", () => {
        cryptoStore.revokeKey(record.id);
        return `${record.id} revoked`;
      }],
      ["trust", () => {
        cryptoStore.setTrusted(record.id, !record.trusted);
        return `${record.id} trusted=${!record.trusted}`;
      }],
      ["delete", () => {
        cryptoStore.deleteKey(record.id);
        return `${record.id} deleted`;
      }],
    ] as [string, () => Promise<string> | string][]) {
      const btn = el("button", "ghost", label) as HTMLButtonElement;
      btn.type = "button";
      btn.addEventListener("click", () => {
        void cryptoAction(run);
      });
      row.append(btn);
    }
    keysBox.append(row);
  }
  cryptoList("cryptoPolicy", ALGORITHM_POLICY.map((e) =>
    `${e.algorithm}: ${e.status} — ${e.note}`));
  cryptoList("cryptoPqc", [
    ...PQC_READINESS.flatMap((p) => [
      `${p.algorithm} (${p.standard}, ${p.kind}): ${p.status}`,
      ...p.parameterSets.map((s) =>
        `  ${s.name}: public ${s.publicKeyBytes} B, secret `
        + `${s.secretKeyBytes} B, ${s.outputLabel} ${s.outputBytes} B`),
      `  ${p.notes}`,
    ]),
    ...PQC_MIGRATION_ROADMAP,
  ]);
  cryptoList("cryptoAuditHistory", cryptoStore.audit.slice(-30)
    .reverse().map((a) => `${a.at} ${a.action} ${a.keyId} ${a.detail}`));
}


/* ---------- Network Defense (Phase 27) ---------- */
const networkStore = new NetworkStore();
function networkSummaryText(): string {
  const sum = networkStore.summary();
  if (!sum.assets && !sum.findings) return t2("networkEmpty", lang);
  return `${sum.assets} assets · ${sum.internetExposed} internet · `
    + `${sum.findings} ${t2("findingsCount", lang)}`;
}
function renderNetworkSummary(): void {
  const box = $("networkSummary");
  box.replaceChildren(el("p", "", networkSummaryText()));
}
function renderNetwork(): void {
  renderNetworkSummary();
  const assetsBox = $("networkAssets");
  assetsBox.replaceChildren();
  if (!networkStore.assets.length) {
    assetsBox.append(el("p", "note", t2("networkEmpty", lang)));
  } else {
    for (const asset of networkStore.assets) {
      const risk = networkStore.assetRisk(asset);
      assetsBox.append(el("p", "",
        `${asset.host} · ${asset.exposure} · ${asset.environment} · `
        + `risk ${risk.score} (${risk.band})`
        + (asset.services.length ? ` · ${asset.services.join(", ")}` : "")));
    }
    for (const rec of segmentationRecommendations(networkStore)) {
      assetsBox.append(el("p", "note", rec));
    }
  }
  const findingsBox = $("networkFindings");
  findingsBox.replaceChildren();
  if (!networkStore.findings.length) {
    findingsBox.append(el("p", "note", t2("networkEmpty", lang)));
  } else {
    for (const f of networkStore.findings.slice(-60).reverse()) {
      findingsBox.append(el("p", "",
        `${f.id} [${f.severity}] ${f.explanation[lang]} — ${f.evidence}`));
    }
  }
}
function networkAction(action: () => string): void {
  try {
    const message = action();
    renderNetwork();
    $("networkActionResult").textContent = message;
  } catch (err) {
    renderNetwork();
    $("networkActionResult").textContent =
      `${t2("errNetDefense", lang)} (${err instanceof Error ? err.message : "error"})`;
  }
}
function networkRecord(
  scannerId: string, reference: string,
  findings: ReturnType<typeof analyzeNetworkConfig>,
  details?: Record<string, string>,
): string {
  networkStore.recordFindings(findings);
  const result = netFindingsToResult(scannerId, reference, findings, details);
  sessionResults.push(result);
  recordHistory("network", findings.length);
  return `${findings.length} ${t2("findingsCount", lang)}`;
}

/* ---------- Malware Analysis & Threat Hunting (Phase 28) ---------- */
let threatHuntStore = new ThreatHuntStore();
try {
  const savedMalware = localStorage.getItem("sp-malware");
  if (savedMalware) threatHuntStore = ThreatHuntStore.deserialize(savedMalware);
} catch { /* private mode */ }
let lastMalwareAnalysis: MalAnalysis | null = null;
function persistMalware(): void {
  try {
    localStorage.setItem("sp-malware", threatHuntStore.serialize());
  } catch { /* too large: session-only */ }
}
function renderMalwareSummary(): void {
  const sum = threatHuntStore.summary();
  const box = $("malwareSummary");
  box.replaceChildren(el("p", "", sum.total
    ? `${sum.total} investigation(s) · CLEAN ${sum.CLEAN} · `
      + `SUSPICIOUS ${sum.SUSPICIOUS} · MALICIOUS ${sum.MALICIOUS} · `
      + `UNKNOWN ${sum.UNKNOWN}`
    : t2("malwareEmpty", lang)));
}
function renderMalware(): void {
  renderMalwareSummary();
  const resultBox = $("malwareResult");
  resultBox.replaceChildren();
  if (lastMalwareAnalysis) {
    const a = lastMalwareAnalysis;
    resultBox.append(el("p", "",
      `${a.name} · ${a.format.format} · ${a.size} bytes · `
      + `${a.classification.classification} (score ${a.classification.score})`));
    resultBox.append(el("p", "note", `SHA-256 ${a.sha256}`));
    resultBox.append(el("p", "note",
      `intel: ${a.intel.status} (${a.intel.datasets})`));
    for (const reason of a.classification.reasons) {
      resultBox.append(el("p", "note", reason));
    }
    for (const f of a.findings) {
      resultBox.append(el("p", "",
        `${f.id} [${f.severity}/${f.confidence}] ${f.name} — ${f.evidence}`));
    }
    for (const obs of a.observations) {
      resultBox.append(el("p", "note", obs));
    }
  } else {
    resultBox.append(el("p", "note", t2("malwareEmpty", lang)));
  }
  const historyBox = $("malwareHistory");
  historyBox.replaceChildren();
  if (!threatHuntStore.investigations.length) {
    historyBox.append(el("p", "note", t2("malwareEmpty", lang)));
  } else {
    for (const inv of threatHuntStore.investigations.slice(-30).reverse()) {
      historyBox.append(el("p", "",
        `${inv.at} · ${inv.name} · ${inv.format} · ${inv.classification} `
        + `(score ${inv.score}) · ${inv.findingIds.join(", ") || "no findings"}`));
    }
  }
}
async function malwareAnalyzeAction(): Promise<void> {
  try {
    const file = selectedFile("malwareFile");
    const data = new Uint8Array(await file.arrayBuffer());
    const yaraText = inputValue("malwareYaraInput").trim();
    threatHuntStore.customYaraText = yaraText;
    const analysis = await analyzeMalwareFile(file.name, data, {
      intelStore,
      yaraRulesText: yaraText || undefined,
    });
    lastMalwareAnalysis = analysis;
    threatHuntStore.record(analysis);
    persistMalware();
    sessionResults.push(malFindingsToResult(analysis));
    recordHistory("malware", analysis.findings.length);
    renderMalware();
    $("malwareActionResult").textContent =
      `${analysis.classification.classification} · `
      + `${analysis.findings.length} ${t2("findingsCount", lang)}`;
  } catch (err) {
    renderMalware();
    $("malwareActionResult").textContent =
      `${t2("errMalware", lang)} (${err instanceof Error ? err.message : "error"})`;
  }
}

/* ---------- Cloud, Container & Kubernetes Security (Phase 29) ---------- */
let cloudStore = new CloudStore();
try {
  const savedCloud = localStorage.getItem("sp-cloud");
  if (savedCloud) cloudStore = CloudStore.deserialize(savedCloud);
} catch { /* private mode */ }
let lastCloudAssessment: CloudAssessment | null = null;
function persistCloud(): void {
  try {
    localStorage.setItem("sp-cloud", cloudStore.serialize());
  } catch { /* too large: session-only */ }
}
function renderCloudSummary(): void {
  const sum = cloudStore.summary();
  const box = $("cloudSummary");
  box.replaceChildren(el("p", "", sum.total
    ? `${sum.total} assessment(s) · ${sum.findings} finding(s) · `
      + `CRITICAL ${sum.bySeverity.CRITICAL} · HIGH ${sum.bySeverity.HIGH}`
    : t2("cloudEmpty", lang)));
}
function renderCloud(): void {
  renderCloudSummary();
  const resultBox = $("cloudResult");
  resultBox.replaceChildren();
  if (lastCloudAssessment) {
    const a = lastCloudAssessment;
    resultBox.append(el("p", "",
      `${a.name} · ${a.format} · ${a.findings.length} `
      + `${t2("findingsCount", lang)} `
      + `(CRITICAL ${a.riskCounts.CRITICAL}, HIGH ${a.riskCounts.HIGH}, `
      + `MEDIUM ${a.riskCounts.MEDIUM}, LOW ${a.riskCounts.LOW}, `
      + `INFO ${a.riskCounts.INFO})`));
    for (const item of a.inventory) {
      resultBox.append(el("p", "note", item));
    }
    const sevFilter = (() => {
      try { return inputValue("cloudSeverityFilter") || "ALL"; }
      catch { return "ALL"; }
    })();
    for (const f of a.findings) {
      if (sevFilter !== "ALL" && f.severity !== sevFilter) continue;
      resultBox.append(el("p", "",
        `${f.id} [${f.severity}/${f.verification}] ${f.name}`
        + `${f.line ? ` · line ${f.line}` : ""}`
        + `${f.cwe ? ` · ${f.cwe}` : ""} — ${f.evidence}`));
      resultBox.append(el("p", "note",
        `${f.resource} · ${lang === "bn" ? f.remediation.bn : f.remediation.en}`));
    }
    for (const na of a.notAssessed) {
      resultBox.append(el("p", "note", `NOT_ASSESSED: ${na}`));
    }
    for (const note of a.notes) {
      resultBox.append(el("p", "note", note));
    }
  } else {
    resultBox.append(el("p", "note", t2("cloudEmpty", lang)));
  }
  const historyBox = $("cloudHistory");
  historyBox.replaceChildren();
  if (!cloudStore.assessments.length) {
    historyBox.append(el("p", "note", t2("cloudEmpty", lang)));
  } else {
    for (const a of cloudStore.assessments.slice(-30).reverse()) {
      historyBox.append(el("p", "",
        `${a.at} · ${a.name} · ${a.format} · `
        + `${a.findingIds.length} finding(s)`));
    }
  }
}
function recordCloudAssessment(assessment: CloudAssessment): void {
  lastCloudAssessment = assessment;
  cloudStore.record(assessment);
  persistCloud();
  sessionResults.push(cloudFindingsToResult(assessment));
  recordHistory("cloud", assessment.findings.length);
  renderCloud();
  $("cloudActionResult").textContent =
    `${assessment.format} · ${assessment.findings.length} `
    + `${t2("findingsCount", lang)}`;
}
function cloudAnalyzeAction(): void {
  try {
    const name = inputValue("cloudName").trim() || "configuration";
    const text = inputValue("cloudText");
    if (!text.trim()) throw new Error("empty");
    recordCloudAssessment(analyzeInfraText(name, text, intelStore));
  } catch (err) {
    renderCloud();
    $("cloudActionResult").textContent =
      `${t2("errCloud", lang)} (${err instanceof Error ? err.message : "error"})`;
  }
}
async function cloudFileAction(): Promise<void> {
  try {
    const file = selectedFile("cloudFile");
    const data = new Uint8Array(await file.arrayBuffer());
    const isTar = /\.tar$/i.test(file.name)
      || (data.length > 265
        && new TextDecoder().decode(data.subarray(257, 262)) === "ustar");
    recordCloudAssessment(isTar
      ? analyzeImageArchive(file.name, data)
      : analyzeInfraText(file.name, new TextDecoder().decode(data),
        intelStore));
  } catch (err) {
    renderCloud();
    $("cloudActionResult").textContent =
      `${t2("errCloud", lang)} (${err instanceof Error ? err.message : "error"})`;
  }
}

/* ---------- Security Intelligence (Phase 31) ---------- */
let secIntelStore = new SecurityIntelligenceStore();
try {
  const savedSecIntel = localStorage.getItem("sp-secintel");
  if (savedSecIntel) {
    secIntelStore = SecurityIntelligenceStore.deserialize(savedSecIntel);
  }
} catch { /* private mode */ }
function persistSecIntel(): void {
  try {
    localStorage.setItem("sp-secintel", secIntelStore.serialize());
  } catch { /* quota/private mode: session-only, UI still works */ }
}
function secIntelRole(): SiRole {
  return inputValue("secIntelRole") as SiRole;
}
function renderSecIntelSummary(): void {
  const box = $("secIntelSummary");
  box.replaceChildren();
  const sum = secIntelStore.summary();
  box.append(el("p", sum.records ? "" : "note", sum.records
    ? `${sum.records} records · ${sum.correlations} correlations · ${sum.modelVersion}`
    : t2("secIntelEmpty", lang)));
}
function renderSecIntel(): void {
  renderSecIntelSummary();
  const dash = secIntelStore.dashboard();
  const box = $("secIntelDashboard");
  box.replaceChildren();
  if (dash.empty) {
    box.append(el("p", "note", t2("secIntelEmpty", lang)));
  } else {
    box.append(el("p", "",
      `${dash.totalRecords} records · open CRITICAL ${dash.openCritical} · open HIGH ${dash.openHigh} · correlations ${dash.correlations} · potential paths ${dash.potentialPaths} · exposed ${dash.exposedAssets}`));
    box.append(el("p", "note",
      `intel: ${dash.intelStatus}`
      + (dash.intelFreshnessDays !== null
        ? ` (${dash.intelFreshnessDays}d)` : "")
      + ` · open ${dash.remediation.open} · resolved ${dash.remediation.resolved}`
      + ` · model ${dash.modelVersion}`));
    const trend = secIntelStore.trends(30);
    box.append(el("p", "note",
      `30d completeness ${trend.completeness.withTimestamps}/${trend.completeness.total}`
      + ` · repeated failures ${trend.repeatedFailures}`
      + ` · aging >90d ${trend.aging.over90d}`));
    const forecast = secIntelStore.forecast(30);
    box.append(el("p", "note", forecast.status === "OK"
      ? `forecast next 7d: ${forecast.projectionNext7Days?.join(", ")} (+/- ${forecast.uncertaintyHalfWidth})`
      : `forecast: INSUFFICIENT_DATA (${forecast.points} points, ${forecast.totalEvents} events)`));
    const list = el("ul", "history-list");
    for (const item of dash.topPriorities) {
      list.append(el("li", "",
        `#${item.rank} [${item.rawSeverity}] ${item.title} — priority ${item.priorityScore} (risk ${item.score})`));
    }
    if (dash.topPriorities.length) box.append(list);
    for (const asset of dash.criticalAssets.slice(0, 5)) {
      box.append(el("p", "note",
        `asset risk: ${asset.title} — ${asset.score} (${asset.band})`));
    }
  }
  const explorer = $("secIntelExplorer");
  explorer.replaceChildren();
  const query = ($("secIntelSearch") as HTMLInputElement).value;
  const found = secIntelStore.searchRecords(query, undefined, 30);
  if (!found.length) {
    explorer.append(el("p", "note", t2("secIntelEmpty", lang)));
  }
  const recList = el("ul", "history-list");
  for (const record of found) {
    const detail = secIntelStore.recordDetail(record.id);
    recList.append(el("li", "",
      `${record.id} [${record.kind}/${record.severity}] ${record.title}`
      + ` · ${record.sourceModule} · x${record.occurrences}`
      + ` · provenance: ${detail?.provenance ?? record.provenance}`
      + ` · fresh ${detail?.freshnessDays ?? "?"}d`));
  }
  if (found.length) explorer.append(recList);
  for (const corr of secIntelStore.correlations.slice(0, 20)) {
    explorer.append(el("p", "note",
      `${corr.id} ${corr.rule} (${corr.confidence}%): ${corr.explanation}`));
  }
  for (const path of secIntelStore.attackPaths().slice(0, 10)) {
    explorer.append(el("p", "note",
      `potential path: ${path.titles.join(" -> ")} (potential, not confirmed)`));
  }
  const graph = secIntelStore.exposureGraph();
  if (graph.nodes.length) {
    const shown = graph.nodes.slice(0, 40);
    const shownIds = new Set(shown.map((n) => n.id));
    const svg = document.createElementNS(
      "http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 320 220");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label",
      "Exposure graph from verified stored relationships");
    const pos = new Map(shown.map((node, i) => {
      const angle = (i / Math.max(1, shown.length)) * Math.PI * 2;
      return [node.id, {
        x: 160 + Math.cos(angle) * 130,
        y: 110 + Math.sin(angle) * 85,
      }];
    }));
    for (const edge of graph.edges) {
      if (!shownIds.has(edge.fromId) || !shownIds.has(edge.toId)) continue;
      const a = pos.get(edge.fromId); const b = pos.get(edge.toId);
      if (!a || !b) continue;
      const line = document.createElementNS(
        "http://www.w3.org/2000/svg", "line");
      line.setAttribute("x1", String(a.x));
      line.setAttribute("y1", String(a.y));
      line.setAttribute("x2", String(b.x));
      line.setAttribute("y2", String(b.y));
      line.setAttribute("stroke", "currentColor");
      line.setAttribute("stroke-opacity", "0.35");
      svg.append(line);
    }
    for (const node of shown) {
      const p = pos.get(node.id);
      if (!p) continue;
      const circle = document.createElementNS(
        "http://www.w3.org/2000/svg", "circle");
      circle.setAttribute("cx", String(p.x));
      circle.setAttribute("cy", String(p.y));
      circle.setAttribute("r", "5");
      circle.setAttribute("fill", "currentColor");
      const title = document.createElementNS(
        "http://www.w3.org/2000/svg", "title");
      title.textContent = `${node.kind}: ${node.title}`;
      circle.append(title);
      svg.append(circle);
    }
    explorer.append(svg);
    if (graph.truncated || graph.nodes.length > shown.length) {
      explorer.append(el("p", "note",
        `graph capped for low-memory devices: showing ${shown.length}/${graph.nodes.length} nodes`));
    }
  }
  const timeline = secIntelStore.timeline(10);
  if (timeline.length) {
    const tl = el("ul", "history-list");
    for (const record of timeline) {
      tl.append(el("li", "",
        `${record.detectedAt.slice(0, 10)} · ${record.kind} · ${record.title}`));
    }
    explorer.append(tl);
  }
}
function secIntelAction(fn: () => string): void {
  try {
    const message = fn();
    persistSecIntel();
    renderSecIntel();
    $("secIntelActionResult").textContent = message;
  } catch (err) {
    renderSecIntel();
    $("secIntelActionResult").textContent =
      `${t2("errSecIntel", lang)} (${err instanceof Error ? err.message : "error"})`;
  }
}


/* ---------- Release Center (Phase 34) ---------- */
let releaseManifest: ReleaseManifest | null = null;
let releaseGates: GateReport | null = null;
function renderRelease(): void {
  const vbox = $("releaseVersions");
  vbox.replaceChildren();
  for (const row of VERSION_ROWS) {
    vbox.append(el("p", "note",
      `${row.component}: ${row.version} — ${row.note}`));
  }
  const box = $("releaseSummary");
  box.replaceChildren();
  for (const line of releaseSummary(releaseManifest, releaseGates)) {
    box.append(el("p", "", line));
  }
  if (releaseManifest) {
    for (const a of releaseManifest.artifacts) {
      box.append(el("p", "note",
        `${a.component} · ${a.filename} · ${a.platform}/${a.architecture}`
        + ` · sha256 ${a.sha256.slice(0, 16)}… · ${a.signature}`));
    }
  }
  if (releaseGates) {
    for (const c of releaseGates.checks) {
      box.append(el("p", "note",
        `[${c.scope}] ${c.id}: ${c.status} — ${c.detail}`));
    }
  }
  const dash = $("releaseDashSummary");
  dash.replaceChildren();
  dash.append(el("p", releaseGates ? "" : "note", releaseGates
    ? `local gates ${releaseGates.localVerdict} · public release `
      + `${releaseGates.publicVerdict}`
    : "v2.0.0 local only — public release NOT READY "
      + "(phone test, keystore, hosting, real data, CI)"));
}

/* ---------- Enterprise Administration (Phase 35, local) ---------- */
let enterpriseStore = new EnterpriseStore();
try {
  const savedEnt = localStorage.getItem("sp-enterprise");
  if (savedEnt) enterpriseStore = EnterpriseStore.deserialize(savedEnt);
} catch { /* private mode */ }
enterpriseStore.onAccessRevoked = (username) => {
  identityStore.revokeAllSessions(username);
  persistIdentity();
};
let enterpriseOrgId = "";
function persistEnterprise(): void {
  try {
    localStorage.setItem("sp-enterprise", enterpriseStore.serialize());
  } catch { /* quota/private mode */ }
}
function enterpriseActor(): string {
  return resolveActor(identityStore, identityToken);
}
function enterpriseAction(fn: () => string): void {
  try {
    $("enterpriseActionResult").textContent = fn();
    persistEnterprise();
  } catch (err) {
    $("enterpriseActionResult").textContent =
      `error: ${err instanceof Error ? err.message : "unknown"}`;
  }
  renderEnterprise();
}
function renderEnterprise(): void {
  const box = $("enterpriseSummary");
  const lists = $("enterpriseLists");
  box.replaceChildren(); lists.replaceChildren();
  let actor = "";
  try { actor = enterpriseActor(); } catch { /* not logged in */ }
  const orgs = actor ? enterpriseStore.organizationsFor(actor) : [];
  if (!enterpriseOrgId && orgs.length) enterpriseOrgId = orgs[0].id;
  const dash = $("enterpriseDashSummary");
  dash.replaceChildren(el("p", orgs.length ? "" : "note", orgs.length
    ? `${orgs.length} organization(s) local · ${ENTERPRISE_LIMITATIONS}`
    : t2("enterpriseEmpty", lang)));
  if (!actor) {
    // Phase 40: the static enterpriseNote in index.html already states
    // the local-enforcement limit; do not render it twice.
    return;
  }
  box.append(el("p", "", `actor: ${actor} (Phase 25 session)`));
  if (!orgs.length) {
    box.append(el("p", "note", t2("enterpriseEmpty", lang)));
    return;
  }
  const org = orgs.find((o) => o.id === enterpriseOrgId) ?? orgs[0];
  enterpriseOrgId = org.id;
  try {
    const usage = enterpriseStore.usage(actor, org.id);
    box.append(el("p", "", `${org.name} (${org.id}) · members `
      + `${usage.members} · teams ${usage.teams} · projects `
      + `${usage.projects} · records ${usage.records} · audit `
      + `${usage.auditEntries} · chain `
      + `${enterpriseStore.verifyAuditChain() ? "valid" : "BROKEN"}`));
    for (const m of enterpriseStore.listMembers(actor, org.id)) {
      lists.append(el("p", "note",
        `member ${m.username} · ${m.role} · ${m.status}`));
    }
    for (const r of enterpriseStore.listRecords(actor, org.id).items) {
      lists.append(el("p", "note",
        `record ${r.id} · ${r.kind} · ${r.title}`));
    }
    for (const e of enterpriseStore.searchAudit(actor, org.id)
      .slice(-10)) {
      lists.append(el("p", "note",
        `audit #${e.seq} ${e.actor} ${e.action} ${e.result}`));
    }
  } catch (err) {
    box.append(el("p", "note",
      `error: ${err instanceof Error ? err.message : "unknown"}`));
  }
}

/* ---------- Developer Security Workspace (Phase 33) ---------- */
const devws = new DevWorkspace("My project");
let devwsCurrentFile = "";
let devwsHighlightLine = 0;
let devwsLastReport: DevReport | null = null;
function devwsAction(fn: () => string): void {
  try {
    $("devwsActionResult").textContent = fn();
  } catch (err) {
    $("devwsActionResult").textContent =
      `error: ${err instanceof Error ? err.message : "unknown"}`;
  }
  renderDevws();
}
function renderDevwsSummary(): void {
  const box = $("devwsDashSummary");
  box.replaceChildren();
  box.append(el("p", devws.files.size ? "" : "note", devws.files.size
    ? `${devws.projectName} · ${devws.files.size} files`
      + (devws.lastScanAt ? ` · last scan ${devws.lastScanAt}` : "")
    : t2("devwsEmpty", lang)));
}
function renderDevwsViewer(): void {
  const box = $("devwsViewer");
  box.replaceChildren();
  const file = devws.files.get(devwsCurrentFile);
  if (!file) return;
  file.text.split(/\r?\n/).slice(0, 400).forEach((line, idx) => {
    const row = el("div",
      idx + 1 === devwsHighlightLine ? "code-line code-line-hit" : "code-line");
    row.append(el("span", "code-lineno", String(idx + 1)));
    const code = el("span", "code-text");
    for (const tok of highlightLine(line)) {
      code.append(el("span", tok.cls, tok.text));
    }
    row.append(code);
    box.append(row);
  });
}
function renderDevws(): void {
  renderDevwsSummary();
  const filesBox = $("devwsFiles");
  filesBox.replaceChildren();
  const query = ($("devwsSearch") as HTMLInputElement).value;
  const files = devws.searchFiles(query);
  if (!files.length) {
    filesBox.append(el("p", "note", t2("devwsEmpty", lang)));
  }
  for (const file of files) {
    const btn = el("button", "ghost",
      `${file.name} [${file.kind}/${file.language}] ${file.lines} lines`) as HTMLButtonElement;
    btn.type = "button";
    btn.addEventListener("click", () => {
      devwsCurrentFile = file.name;
      devwsHighlightLine = 0;
      ($("devwsFileName") as HTMLInputElement).value = file.name;
      ($("devwsCode") as HTMLTextAreaElement).value = file.text;
      renderDevwsViewer();
    });
    filesBox.append(btn);
  }
  renderDevwsViewer();
  const depsBox = $("devwsDeps");
  depsBox.replaceChildren();
  const deps = devws.dependencies();
  if (deps.length) {
    depsBox.append(el("p", "",
      `dependencies (${deps.length}): `
      + deps.slice(0, 30).map((d) => `${d.name}@${d.spec}`).join(", ")));
  }
}
function devwsScan(): void {
  devws.projectName = inputValue("devwsProject").trim() || "My project";
  const { findings, summary } = devws.scan();
  devwsLastReport = buildDevReport(devws, findings, summary);
  const gate = evaluateGate(findings, {
    failOn: inputValue("devwsFailOn") as "MEDIUM" | "HIGH" | "CRITICAL",
    maxFindings: 5000, exclude: [], allowlist: [],
  });
  const minRank = severityRank(
    inputValue("devwsSeverity") as "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL");
  const shown = findings.filter((f) => severityRank(f.severity) >= minRank);
  const box = $("devwsSummary");
  box.replaceChildren();
  box.append(el("p", "",
    `${summary.findings} findings · ${summary.files} files `
    + `(scanned ${summary.scannedFiles}, cached ${summary.cachedFiles}, `
    + `suppressed ${summary.suppressed}) · gate `
    + `${gate.passed ? "PASS" : "FAIL"} (${gate.reason})`));
  const list = $("devwsFindings");
  list.replaceChildren();
  for (const f of shown.slice(0, 100)) {
    const btn = el("button", "ghost",
      `[${f.severity}] ${f.ruleId ?? f.findingId} `
      + `${f.reference.value}:${f.reference.line ?? ""} — ${f.evidence}`) as HTMLButtonElement;
    btn.type = "button";
    btn.addEventListener("click", () => {
      devwsCurrentFile = f.reference.value;
      devwsHighlightLine = f.reference.line ?? 0;
      const file = devws.files.get(devwsCurrentFile);
      if (file) {
        ($("devwsFileName") as HTMLInputElement).value = file.name;
        ($("devwsCode") as HTMLTextAreaElement).value = file.text;
      }
      renderDevwsViewer();
    });
    list.append(btn);
  }
  recordHistory("devws", summary.findings);
}

/* ---------- Security Testing Laboratory (Phase 32) ---------- */
let labStore = new LabStore();
try {
  const savedLab = localStorage.getItem("sp-lab");
  if (savedLab) labStore = LabStore.deserialize(savedLab);
} catch { /* private mode */ }
let labWorkspaceId = labStore.workspaces[0]?.id ?? "";
let labAuthorizationId = "";
function persistLab(): void {
  try {
    localStorage.setItem("sp-lab", labStore.serialize());
  } catch { /* quota/private mode: session-only, UI still works */ }
}
function labRole(): LabRole {
  return inputValue("labRole") as LabRole;
}
function renderLabSummary(): void {
  const box = $("labSummary");
  box.replaceChildren();
  const sum = labStore.summary();
  box.append(el("p", sum.empty ? "note" : "", sum.empty
    ? t2("labEmpty", lang)
    : `${sum.workspaces} workspaces · ${sum.executions} executions`
      + ` · verified ${sum.verifiedFindings}`
      + ` · regressions ${sum.regressions}`
      + ` · pending approvals ${sum.pendingApprovals}`));
}
function renderLab(): void {
  renderLabSummary();
  const box = $("labDashboard");
  box.replaceChildren();
  const sum = labStore.summary();
  if (sum.empty) {
    box.append(el("p", "note", t2("labEmpty", lang)));
    return;
  }
  box.append(el("p", "",
    `${sum.testCases} test cases · ${sum.executions} executions`
    + ` · failed ${sum.failed} · blocked ${sum.blocked}`
    + ` · datasets ${sum.datasets} (${sum.datasetBytes} B)`
    + ` · active requests ${sum.requestsUsed}`));
  for (const ws of labStore.workspaces) {
    box.append(el("p", "note",
      `${ws.name} [${ws.lifecycle}] validations ${ws.validations.length}`
      + ` · baselines ${ws.baselines.length}`
      + ` · allowlist ${ws.allowlist.join(", ") || "none"}`
      + " · application-layer separation (not OS isolation)"));
    const list = el("ul", "history-list");
    for (const v of ws.validations.slice(-10)) {
      list.append(el("li", "",
        `${v.testId} [${v.category}] ${v.status} — ${v.method}`));
    }
    if (ws.validations.length) box.append(list);
  }
}
function labAction(fn: () => string): void {
  try {
    const message = fn();
    persistLab();
    renderLab();
    $("labActionResult").textContent = message;
  } catch (err) {
    renderLab();
    $("labActionResult").textContent =
      `${t2("errLab", lang)} (${err instanceof Error ? err.message : "error"})`;
  }
}
function labCurrentWorkspace(): string {
  if (!labWorkspaceId
    || !labStore.workspaces.some((w) => w.id === labWorkspaceId)) {
    labWorkspaceId = labStore.workspaces[0]?.id ?? "";
  }
  if (!labWorkspaceId) throw new Error("create-workspace-first");
  return labWorkspaceId;
}

/* ---------- Security Automation & Orchestration (Phase 30) ---------- */
const automationContext = {
  get intelStore() { return intelStore; },
  get socStore() { return socStore; },
  get riskStore() { return riskStore; },
  get networkStore() { return networkStore; },
  get secIntelStore() { return secIntelStore; },
  get labStore() { return labStore; },
  pluginInfo: (pluginId: string) => {
    const installed = pluginStore.get(pluginId);
    if (installed) {
      return { permissions: [...installed.manifest.permissions],
        signatureStatus: installed.signatureStatus,
        version: installed.manifest.version };
    }
    const firstParty = FIRST_PARTY_PLUGINS.find(
      (p) => p.manifest.id === pluginId);
    if (firstParty) {
      return { permissions: [...firstParty.manifest.permissions],
        signatureStatus: "verified" as const,
        version: firstParty.manifest.version };
    }
    return null;
  },
  pluginExecutor: async (req: { pluginId: string; input: unknown }) => {
    const input = (typeof req.input === "object" && req.input !== null
      ? req.input : {}) as { text?: string; fileName?: string;
        fileBase64?: string };
    const installed = pluginStore.get(req.pluginId);
    if (installed && installed.source !== "first-party") {
      if (!installed.enabled) throw new Error("plugin-disabled");
      if (!installed.code) throw new Error("plugin-invalid");
      const handle = runPluginPackage(
        { manifest: installed.manifest, code: installed.code }, input, {});
      const { result, dropped } = await handle.promise;
      return { findingCount: result.findings.length, dropped,
        findings: result.findings.map((f) => ({
          id: f.ruleId ?? f.findingId, severity: f.severity })) };
    }
    const { result, denied } = await runFirstPartyPlugin(
      req.pluginId, input);
    return { findingCount: result.findings.length, denied,
      findings: result.findings.map((f) => ({
        id: f.ruleId ?? f.findingId, severity: f.severity })) };
  },
};
let automationStore = new AutomationStore(automationContext);
try {
  const savedAutomation = localStorage.getItem("sp-automation");
  if (savedAutomation) {
    automationStore = AutomationStore.deserialize(
      savedAutomation, automationContext);
  }
} catch { /* private mode */ }
let lastAutomationRun: WorkflowRun | null = null;
const automationBuilderSteps: WorkflowStep[] = [];
function persistAutomation(): void {
  try {
    localStorage.setItem("sp-automation", automationStore.serialize());
  } catch { /* too large: session-only */ }
}
function automationActor(): AutomationActor {
  return { id: "local-user",
    role: inputValue("automationRole") as AutomationActor["role"] };
}
function renderAutomationSummary(): void {
  const sum = automationStore.summary();
  const box = $("automationSummary");
  box.replaceChildren(el("p", "", sum.runs
    ? `${sum.workflows} workflow(s) · ${sum.runs} run(s) · `
      + `completed ${sum.completedRuns} · failed ${sum.failedRuns} · `
      + `pending approvals ${sum.pendingApprovals} · `
      + `events ${sum.events}`
    : t2("automationEmpty", lang)));
}
function renderAutomation(): void {
  renderAutomationSummary();
  const select = $("automationWorkflow") as HTMLSelectElement;
  const current = select.value;
  select.replaceChildren();
  for (const wf of automationStore.workflows) {
    const opt = document.createElement("option");
    opt.value = wf.id;
    opt.textContent = `${wf.name} (v${wf.version})`;
    select.append(opt);
  }
  if (current && automationStore.workflow(current)) {
    select.value = current;
  }
  const actionSelect = $("automationBuilderAction") as HTMLSelectElement;
  if (!actionSelect.options.length) {
    for (const def of ACTION_CATALOG) {
      const opt = document.createElement("option");
      opt.value = def.id;
      opt.textContent = `${def.id} — ${def.name}`;
      actionSelect.append(opt);
    }
  }
  const resultBox = $("automationResult");
  resultBox.replaceChildren();
  if (lastAutomationRun) {
    const run = lastAutomationRun;
    resultBox.append(el("p", "",
      `${run.id} · ${run.workflowId} · ${run.status}`
      + (run.error ? ` · ${run.error}` : "")));
    for (const s of run.steps) {
      resultBox.append(el("p", "note",
        `${s.stepId} (${s.action}): ${s.status}`
        + (s.error ? ` — ${s.error}` : "")
        + (s.skipReason ? ` — ${s.skipReason}` : "")));
    }
  } else {
    resultBox.append(el("p", "note", t2("automationEmpty", lang)));
  }
  const approvalsBox = $("automationApprovals");
  approvalsBox.replaceChildren();
  const pending = automationStore.approvals.filter(
    (a) => a.status === "pending");
  if (!pending.length) {
    approvalsBox.append(el("p", "note", t2("automationEmpty", lang)));
  }
  for (const approval of pending) {
    const row = el("p", "",
      `${approval.id} · ${approval.runId}/${approval.stepId} · `
      + `${approval.message} (${approval.approverRoles.join(", ")})`);
    const approveBtn = el("button", "ghost",
      t2("automationApproveBtn", lang)) as HTMLButtonElement;
    approveBtn.type = "button";
    approveBtn.addEventListener("click", () => {
      void automationDecideAction(approval.id, "approved");
    });
    const rejectBtn = el("button", "ghost",
      t2("automationRejectBtn", lang)) as HTMLButtonElement;
    rejectBtn.type = "button";
    rejectBtn.addEventListener("click", () => {
      void automationDecideAction(approval.id, "rejected");
    });
    row.append(approveBtn, rejectBtn);
    approvalsBox.append(row);
  }
  const builderBox = $("automationBuilderSteps");
  builderBox.replaceChildren();
  automationBuilderSteps.forEach((step, i) => {
    builderBox.append(el("p", "note",
      `${i + 1}. ${step.id} -> ${step.action}`
      + (step.dependsOn?.length
        ? ` (after ${step.dependsOn.join(", ")})` : "")));
  });
  const historyBox = $("automationHistory");
  historyBox.replaceChildren();
  if (!automationStore.runs.length && !automationStore.queue.length) {
    historyBox.append(el("p", "note", t2("automationEmpty", lang)));
  }
  for (const run of automationStore.runs.slice(-20).reverse()) {
    historyBox.append(el("p", "",
      `${run.startedAt} · ${run.id} · ${run.workflowId} · ${run.status}`));
  }
  for (const item of automationStore.queue.slice(-10).reverse()) {
    historyBox.append(el("p", "note",
      `queue ${item.id} · ${item.workflowId} · ${item.status}`
      + ` · priority ${item.priority}`));
  }
  const eventsBox = $("automationEvents");
  eventsBox.replaceChildren();
  if (!automationStore.events.length) {
    eventsBox.append(el("p", "note", t2("automationEmpty", lang)));
  }
  for (const event of automationStore.events.slice(-20).reverse()) {
    eventsBox.append(el("p", "",
      `${event.timestamp} · ${event.type} · ${event.severity}`
      + ` · x${event.occurrences}`));
  }
}
async function automationInput(): Promise<unknown> {
  const fileInput = $("automationFile") as HTMLInputElement;
  const file = fileInput.files?.[0];
  if (file) {
    const data = new Uint8Array(await file.arrayBuffer());
    let binary = "";
    for (let i = 0; i < data.length; i += 8192) {
      binary += String.fromCharCode(...data.subarray(i, i + 8192));
    }
    return { name: file.name, dataBase64: btoa(binary) };
  }
  const text = inputValue("automationInput").trim();
  return text ? JSON.parse(text) as unknown : {};
}
async function automationRunAction(queue: boolean): Promise<void> {
  try {
    const workflowId = inputValue("automationWorkflow");
    const input = await automationInput();
    const actor = automationActor();
    automationStore.evaluateSchedules(actor);
    if (queue) {
      automationStore.enqueue(actor, workflowId, input,
        { priority: 5, maxAttempts: 2 });
      const items = await automationStore.processQueue(2);
      const item = items.at(-1);
      lastAutomationRun = item?.runId
        ? automationStore.run(item.runId) : null;
    } else {
      lastAutomationRun = await automationStore.runWorkflow(
        actor, workflowId, input,
        { idempotencyKey: `${workflowId}:${Date.now()}` });
    }
    persistAutomation();
    recordHistory("automation",
      lastAutomationRun?.steps.filter(
        (s) => s.status === "completed").length ?? 0);
    renderAutomation();
    $("automationActionResult").textContent = lastAutomationRun
      ? `${lastAutomationRun.id}: ${lastAutomationRun.status}` : "";
  } catch (err) {
    renderAutomation();
    $("automationActionResult").textContent =
      `${t2("errAutomation", lang)} (${err instanceof Error ? err.message : "error"})`;
  }
}
async function automationDecideAction(
  approvalId: string, decision: "approved" | "rejected",
): Promise<void> {
  try {
    lastAutomationRun = await automationStore.decideApproval(
      automationActor(), approvalId, decision);
    persistAutomation();
    renderAutomation();
    $("automationActionResult").textContent =
      `${lastAutomationRun.id}: ${lastAutomationRun.status}`;
  } catch (err) {
    renderAutomation();
    $("automationActionResult").textContent =
      `${t2("errAutomation", lang)} (${err instanceof Error ? err.message : "error"})`;
  }
}


/* ---------- deployment & fleet (Phase 36) ---------- */
let fleetClient: FleetClient | null = null;
function renderFleet(): void {
  const box = $("fleetSummary");
  box.replaceChildren();
  if (!fleetClient || !fleetClient.connected) {
    box.append(el("p", "note", t2("fleetEmpty", lang)));
    box.append(el("p", "note", FLEET_LIMITATIONS));
  }
}
async function fleetConnect(): Promise<void> {
  const box = $("fleetSummary");
  try {
    fleetClient = new FleetClient(inputValue("fleetUrl"));
    const health = await fleetClient.health();
    await fleetClient.login(inputValue("fleetUser"),
      inputValue("fleetPass"));
    const orgs = await fleetClient.organizations();
    box.replaceChildren();
    box.append(el("p", "",
      `connected: ${fleetClient.baseUrl} `
      + `(server v${String(health.version || "?")}, `
      + `${orgs.length} organization(s))`));
    for (const org of orgs) {
      const devices = await fleetClient.devices(org.id);
      const jobs = await fleetClient.jobs(org.id);
      const summary = summarizeFleet(orgs, devices, jobs,
        String(health.version || "?"), Date.now());
      box.append(el("h3", "", org.name));
      box.append(el("p", "",
        `devices ${summary.devices} (active ${summary.activeDevices}, `
        + `stale ${summary.staleDevices}) · queued jobs `
        + `${summary.queuedJobs}`));
      for (const d of devices) {
        box.append(el("p", "note",
          `${d.name} · ${d.platform} · ${d.status} · `
          + `agent ${d.agentVersion || "?"} · ${d.compliance} · `
          + `last seen ${d.lastSeenAt || "never"}`));
      }
      if (!devices.length) {
        box.append(el("p", "note",
          "no devices enrolled in this organization yet"));
      }
    }
    if (!orgs.length) {
      box.append(el("p", "note",
        "logged in, but this account belongs to no organization yet"));
    }
  } catch (err) {
    fleetClient = null;
    box.replaceChildren(el("p", "note",
      `error: ${err instanceof Error ? err.message : "unknown"}`));
  }
}

/* ---------- disaster recovery (Phase 37) ---------- */
let drClient: DrClient | null = null;
function renderDr(): void {
  const box = $("drSummary");
  if (!drClient || !drClient.connected) {
    box.replaceChildren(
      el("p", "note", t2("drEmpty", lang)),
      el("p", "note", DR_LIMITATIONS));
  }
}
function renderDrStatus(status: Record<string, unknown>): void {
  const box = $("drSummary");
  box.replaceChildren();
  const summary = status.summary as Record<string, unknown>;
  const arch = status.architecture as Record<string, unknown>;
  box.append(el("p", "",
    `connected: ${drClient?.baseUrl} · profile ${String(arch.profile)} `
    + `· HA ${String(arch.highAvailability)}`));
  box.append(el("p", "",
    `backups ${String(summary.backups)} (encrypted `
    + `${String(summary.encryptedBackups)}) · latest `
    + `${String(summary.latestBackupAt || "none")} · drills `
    + `${String(summary.successfulDrills)}/${String(summary.drills)} `
    + `succeeded`));
  box.append(el("p", "",
    `measured RTO ${summary.measuredRtoMs === null
      ? "not measured yet (run a drill)"
      : `${String(summary.measuredRtoMs)} ms (slowest drill)`} · `
    + `recovery-point age ${summary.measuredRpoHours === null
      ? "no backup" : `${Number(summary.measuredRpoHours).toFixed(1)}h`}`));
  const readiness = summary.readiness as
    { check: string; ok: boolean; detail: string }[];
  box.append(el("h3", "", "Recovery readiness (real checks)"));
  for (const r of readiness) {
    box.append(el("p", "note",
      `${r.ok ? "PASS" : "FAIL"} · ${r.check} — ${r.detail}`));
  }
  const incidents = status.incidents as
    { kind: string; severity: string; status: string;
      summary: string }[];
  box.append(el("h3", "", `Incidents (${incidents.length})`));
  for (const i of incidents.slice(0, 10)) {
    box.append(el("p", "note",
      `${i.status} · ${i.severity} · ${i.kind} — ${i.summary}`));
  }
  if (!incidents.length) {
    box.append(el("p", "note", "no incidents recorded"));
  }
  box.append(el("p", "note", DR_LIMITATIONS));
}
async function drConnect(): Promise<void> {
  const box = $("drSummary");
  try {
    drClient = new DrClient(inputValue("drUrl"));
    await drClient.login(inputValue("drUser"), inputValue("drPass"));
    renderDrStatus(await drClient.status());
  } catch (err) {
    drClient = null;
    box.replaceChildren(el("p", "note",
      `error: ${err instanceof Error ? err.message : "unknown"}`));
  }
}
async function drAction(
  fn: (c: DrClient) => Promise<Record<string, unknown>>,
): Promise<void> {
  const box = $("drSummary");
  if (!drClient || !drClient.connected) {
    box.replaceChildren(el("p", "note", t2("drEmpty", lang)));
    return;
  }
  try {
    const out = await fn(drClient);
    box.replaceChildren(el("p", "",
      `done: ${JSON.stringify(out).slice(0, 300)}`));
    renderDrStatus(await drClient.status());
  } catch (err) {
    box.replaceChildren(el("p", "note",
      `error: ${err instanceof Error ? err.message : "unknown"}`));
  }
}


/* ---------- Phase 38 premium shell: sidebar, topbar, command center ----------
   Every control is wired to real local data: global search over the 31
   tools + session findings, notifications from SOC records, profile from
   the Phase 25 local session, organization context from Phase 35 local
   organizations. Nothing here invents metrics or activity. */
const AREA_ICONS: Record<string, string> = {
  areaOverview: "i-shield", areaWeb: "i-globe", areaSource: "i-code",
  areaFile: "i-file", areaIntel: "i-radar", areaSoc: "i-soc",
  areaEnterprise: "i-building", areaIdentity: "i-key",
};
function iconUse(name: string): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", `#${name}`);
  svg.append(use);
  return svg;
}
function renderSideAreas(): void {
  const box = $("sideAreas");
  box.replaceChildren();
  for (const area of AREA_ORDER) {
    const count = TOOLS.filter((tool) => TOOL_AREAS[tool.id] === area).length;
    const btn = el("button", "side-item side-area") as HTMLButtonElement;
    btn.type = "button";
    btn.dataset.areaLink = area;
    btn.setAttribute("aria-label", `${t2(area, lang)} (${count})`);
    btn.append(iconUse(AREA_ICONS[area] ?? "i-shield"));
    btn.append(el("span", `status-dot ${TOOLS.some((x) =>
      TOOL_AREAS[x.id] === area && PARTIAL_TOOLS.has(x.id))
      ? "dot-warn" : "dot-ok"}`, ""));
    btn.append(el("span", "side-label", t2(area, lang)));
    btn.append(el("span", "side-count", String(count)));
    btn.addEventListener("click", () => {
      showDashboard();
      closeDrawer();
      document.getElementById(`area-${area}`)
        ?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    box.append(btn);
  }
}
function closeDrawer(): void {
  $("shell").classList.remove("drawer-open");
  $("drawerScrim").hidden = true;
  $("menuBtn").setAttribute("aria-expanded", "false");
}
function notificationItems(): Array<{ label: string; tool: string }> {
  const items: Array<{ label: string; tool: string }> = [];
  try {
    const sum = socStore.summary();
    if (sum.openIncidents > 0) items.push({
      label: `${sum.openIncidents} ${t2("notifOpenIncidents", lang)}`, tool: "soc" });
    if (sum.activeAlerts > 0) items.push({
      label: `${sum.activeAlerts} ${t2("notifActiveAlerts", lang)}`, tool: "soc" });
    if (sum.unreadNotifications > 0) items.push({
      label: `${sum.unreadNotifications} ${t2("notifUnread", lang)}`, tool: "soc" });
  } catch { /* SOC store unavailable: honest empty */ }
  return items;
}
function renderNotifications(): void {
  const items = notificationItems();
  const badge = $("notifBadge");
  badge.hidden = items.length === 0;
  badge.textContent = String(items.length);
  const menu = $("notifMenu");
  menu.replaceChildren();
  menu.append(el("p", "menu-title", t2("notifications", lang)));
  if (!items.length) {
    menu.append(el("p", "note menu-empty", t2("notificationsEmpty", lang)));
    return;
  }
  for (const item of items) {
    const btn = el("button", "menu-item", item.label) as HTMLButtonElement;
    btn.type = "button";
    btn.setAttribute("role", "menuitem");
    btn.addEventListener("click", () => { toggleMenu("notifMenu", "notifBtn", false); showTool(item.tool); });
    menu.append(btn);
  }
}
function renderProfileMenu(): void {
  const menu = $("profileMenu");
  menu.replaceChildren();
  let username = "";
  try { username = identityStore.validateSession(identityToken)?.username ?? ""; }
  catch { username = ""; }
  menu.append(el("p", "menu-title", t2("profile", lang)));
  menu.append(el("p", "note menu-empty", username
    ? `${t2("signedInAs", lang)}: ${username}` : t2("signedOut", lang)));
  for (const [label, tool] of [[t2("openAuth", lang), "__auth"],
    [t2("openSettings", lang), "__settings"],
    [t2("devTitle", lang), "__developer"],
    [t2("openIdentity", lang), "identity"],
    [t2("openEnterprise", lang), "enterprise"]] as Array<[string, string]>) {
    const btn = el("button", "menu-item", label) as HTMLButtonElement;
    btn.type = "button";
    btn.setAttribute("role", "menuitem");
    btn.addEventListener("click", () => {
      toggleMenu("profileMenu", "profileBtn", false);
      if (tool === "__auth") showAuth();
      else if (tool === "__settings") showSettings();
      else if (tool === "__developer") showDeveloper();
      else showTool(tool);
    });
    menu.append(btn);
  }
}
function renderOrgSelector(): void {
  const select = $("orgSelector") as HTMLSelectElement;
  let orgs: Array<{ id: string; name: string }> = [];
  try {
    const actor = enterpriseActor();
    orgs = actor ? enterpriseStore.organizationsFor(actor) : [];
  } catch { orgs = []; }
  const saved = (() => { try { return localStorage.getItem("sp-org-context") || ""; } catch { return ""; } })();
  select.replaceChildren();
  if (!orgs.length) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = t2("orgNone", lang);
    select.append(opt);
    select.disabled = true;
    return;
  }
  select.disabled = false;
  for (const org of orgs) {
    const opt = document.createElement("option");
    opt.value = org.id;
    opt.textContent = org.name;
    select.append(opt);
  }
  select.value = orgs.some((o) => o.id === saved) ? saved : orgs[0].id;
  enterpriseOrgId = select.value;
}
function toggleMenu(menuId: string, btnId: string, force?: boolean): void {
  const menu = $(menuId);
  const open = force ?? menu.hidden;
  for (const other of ["notifMenu", "profileMenu"]) {
    if (other !== menuId) $(other).hidden = true;
  }
  menu.hidden = !open;
  $(btnId).setAttribute("aria-expanded", String(open));
}
interface SearchHit { label: string; hint: string; tool: string }
function globalSearchHits(query: string): SearchHit[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const hits: SearchHit[] = [];
  for (const tool of TOOLS) {
    if (t2(tool.title, "en").toLowerCase().includes(q) ||
        t2(tool.title, "bn").toLowerCase().includes(q) ||
        tool.id.includes(q) ||
        t2(tool.desc, "en").toLowerCase().includes(q)) {
      hits.push({ label: t2(tool.title, lang),
        hint: t2(TOOL_AREAS[tool.id] ?? "areaOverview", lang), tool: tool.id });
    }
  }
  for (const result of sessionResults) {
    for (const f of result.findings) {
      if (f.findingId.toLowerCase().includes(q) ||
          f.explanation.en.toLowerCase().includes(q) ||
          f.explanation.bn.toLowerCase().includes(q)) {
        hits.push({ label: `${f.findingId} · ${f.severity}`,
          hint: t2("shellSearchFinding", lang), tool: "priority" });
      }
    }
  }
  return hits.slice(0, 12);
}
function renderGlobalSearch(): void {
  const input = $("globalSearch") as HTMLInputElement;
  const box = $("globalSearchResults");
  const hits = globalSearchHits(input.value);
  box.replaceChildren();
  if (!input.value.trim()) {
    box.hidden = true;
    input.setAttribute("aria-expanded", "false");
    return;
  }
  box.hidden = false;
  input.setAttribute("aria-expanded", "true");
  if (!hits.length) {
    box.append(el("p", "note menu-empty", t2("shellSearchEmpty", lang)));
    return;
  }
  hits.forEach((hit, index) => {
    const btn = el("button", "menu-item search-hit") as HTMLButtonElement;
    btn.type = "button";
    btn.setAttribute("role", "option");
    btn.id = `search-hit-${index}`;
    btn.append(el("span", "search-hit-label", hit.label));
    btn.append(el("span", "search-hit-hint", hit.hint));
    btn.addEventListener("click", () => {
      box.hidden = true;
      input.value = "";
      showTool(hit.tool);
    });
    box.append(btn);
  });
}
/* Command center (critical redesign): posture ring, severity donut,
   activity trend + timeline, findings register, operational rail —
   every number from real session/history/SOC/intel records. */
let sevFilter = "all";
const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const SEV_WEIGHT: Record<string, number> = {
  CRITICAL: 25, HIGH: 15, MEDIUM: 7, LOW: 3, INFO: 1 };
function svgEl(tag: string, attrs: Record<string, string>): SVGElement {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}
/* Phase 39D: smooth curve path (Catmull-Rom -> cubic bezier). */
function smoothPath(coords: ReadonlyArray<readonly [number, number]>): string {
  if (coords.length < 3) return coords.map(([x, y], i) =>
    `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  let d = `M${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
  for (let i = 0; i < coords.length - 1; i++) {
    const p0 = coords[Math.max(i - 1, 0)], p1 = coords[i];
    const p2 = coords[i + 1], p3 = coords[Math.min(i + 2, coords.length - 1)];
    const c1x = p1[0] + (p2[0] - p0[0]) / 6, c1y = p1[1] + (p2[1] - p0[1]) / 6;
    const c2x = p2[0] - (p3[0] - p1[0]) / 6, c2y = p2[1] - (p3[1] - p1[1]) / 6;
    d += ` C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
  }
  return d;
}
function svgTitle(parent: SVGElement, text: string): void {
  const t = svgEl("title", {}); t.textContent = text; parent.append(t);
}
/* Premium honest empty state: glowing icon + text + real action. */
function dashEmpty(icon: string, text: string, actionLabel?: string): HTMLElement {
  const box = el("div", "dash-empty");
  const badge = el("span", "dash-empty-icon");
  badge.append(iconUse(icon));
  box.append(badge, el("p", "dash-empty-text", text));
  if (actionLabel) {
    const btn = el("button", "dash-empty-btn", actionLabel) as HTMLButtonElement;
    btn.type = "button";
    btn.addEventListener("click", () => showTool("url"));
    box.append(btn);
  }
  return box;
}
function renderCommandCenter(): void {
  const findings = sessionResults.flatMap((r) => r.findings);
  const total = findings.length;
  const critHigh = findings.filter((f) =>
    f.severity === "CRITICAL" || f.severity === "HIGH").length;
  const counts = new Map<string, number>(SEV_ORDER.map((s) => [s, 0]));
  for (const f of findings) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);

  /* Posture ring: transparent weighted session estimate. */
  const ring = $("postureRing");
  ring.replaceChildren();
  const verdict = $("postureVerdict");
  const hasData = sessionResults.length > 0;
  const score = hasData ? Math.max(0, 100 - findings.reduce(
    (n, f) => n + (SEV_WEIGHT[f.severity] ?? 0), 0)) : 0;
  const R = 52, CIRC = 2 * Math.PI * R;
  const svg = svgEl("svg", { viewBox: "0 0 128 128", class: "ring-svg",
    "aria-hidden": "true" });
  const ringTone = score >= 80 ? "good" : score >= 50 ? "warn" : "bad";
  const defs = svgEl("defs", {});
  const grad = svgEl("linearGradient", { id: "ringGrad", x1: "0", y1: "1",
    x2: "1", y2: "0" });
  grad.append(svgEl("stop", { offset: "0%", class: `ring-stop-a ring-stop-${ringTone}` }));
  grad.append(svgEl("stop", { offset: "100%", class: `ring-stop-b ring-stop-${ringTone}` }));
  defs.append(grad); svg.append(defs);
  svg.append(svgEl("circle", { cx: "64", cy: "64", r: String(R),
    class: hasData ? "ring-track" : "ring-track ring-track-empty" }));
  if (hasData) {
    const arc = svgEl("circle", { cx: "64", cy: "64", r: String(R),
      class: `ring-arc ring-${ringTone}`,
      "stroke-dasharray": `${(score / 100) * CIRC} ${CIRC}`,
      transform: "rotate(-90 64 64)" });
    svg.append(arc);
    const ang = (score / 100) * Math.PI * 2 - Math.PI / 2;
    svg.append(svgEl("circle", {
      cx: String(64 + R * Math.cos(ang)), cy: String(64 + R * Math.sin(ang)),
      r: "5.5", class: `ring-end ring-end-${ringTone}` }));
  }
  const center = el("div", "ring-center");
  center.append(el("span", "ring-score", hasData ? String(score) : "—"));
  center.append(el("span", "ring-label", t2("postureScoreLabel", lang)));
  ring.append(svg, center);
  ring.setAttribute("aria-label", hasData
    ? `${t2("postureScoreLabel", lang)}: ${score}/100`
    : t2("postureNoData", lang));
  verdict.textContent = !hasData ? t2("postureNoData", lang)
    : score >= 80 ? t2("postureGood", lang)
    : score >= 50 ? t2("postureAttention", lang)
    : t2("postureCritical", lang);
  verdict.className = `posture-verdict ${!hasData ? "" :
    score >= 80 ? "verdict-good" : score >= 50 ? "verdict-warn" : "verdict-bad"}`;

  const strip = $("metricStrip");
  strip.replaceChildren();
  const histNow = loadHistory();
  const spark = (values: number[], cls: string): SVGElement => {
    const svg = svgEl("svg", { viewBox: "0 0 96 32", class: `spark ${cls}`,
      "aria-hidden": "true" });
    if (!values.some((v) => v > 0)) return svg;
    const max = Math.max(...values, 1);
    const coords = values.map((v, i) => [
      (i / Math.max(values.length - 1, 1)) * 92 + 2,
      28 - (v / max) * 24] as const);
    const d = smoothPath(coords);
    svg.append(svgEl("path", { class: "spark-area",
      d: `${d} L${coords[coords.length - 1][0].toFixed(1)},31 L${coords[0][0].toFixed(1)},31 Z` }));
    svg.append(svgEl("path", { d, class: "spark-line" }));
    const last = coords[coords.length - 1];
    svg.append(svgEl("circle", { cx: String(last[0]), cy: String(last[1]),
      r: "2.6", class: "spark-dot" }));
    return svg;
  };
  const sevSeries = SEV_ORDER.map((sev) => counts.get(sev) ?? 0);
  const histSeries = histNow.slice(0, 8).reverse().map((x) => x.findings);
  const readyCount = TOOLS.length - PARTIAL_TOOLS.size;
  const metrics: Array<{ icon: string; tone: string; label: string;
    value: string; sub: string; series: number[] }> = [
    { icon: "i-shield", tone: !hasData ? "tone-neutral" : score >= 80 ? "tone-ok" : score >= 50 ? "tone-warn" : "tone-accent", label: t2("postureTitle", lang),
      value: hasData ? `${score}/100` : "—",
      sub: verdict.textContent ?? "", series: sevSeries },
    { icon: "i-radar", tone: "tone-neutral", label: t2("metricTools", lang),
      value: String(TOOLS.length),
      sub: `${readyCount} ${t2("statusReady", lang)} · ${PARTIAL_TOOLS.size} ${t2("statusPartial", lang)}`,
      series: [readyCount, PARTIAL_TOOLS.size] },
    { icon: "i-warn", tone: "tone-accent", label: t2("metricFindings", lang),
      value: String(total), sub: t2("metricThisSession", lang),
      series: histSeries.length >= 2 ? histSeries : sevSeries },
    { icon: "i-bug", tone: "tone-neutral", label: t2("metricCriticalHigh", lang),
      value: String(critHigh),
      sub: critHigh > 0 ? t2("metricFixFirst", lang) : t2("metricThisSession", lang),
      series: sevSeries },
  ];
  for (const m of metrics) {
    const card = el("div", `metric-card ${m.tone}`);
    const badge = el("span", "metric-badge");
    badge.append(iconUse(m.icon));
    const body = el("div", "metric-body");
    body.append(el("span", "metric-label", m.label));
    body.append(el("span", "metric-value", m.value));
    body.append(el("span", "metric-sub", m.sub));
    card.append(badge, body, spark(m.series, m.tone));
    strip.append(card);
  }
  const heroUpdated = document.getElementById("heroUpdated");
  if (heroUpdated) {
    heroUpdated.textContent = histNow.length
      ? new Date(histNow[0].at).toLocaleString()
      : t2("heroNoCheck", lang);
  }

  /* Severity donut with legend rows (label + count + share). */
  const chart = $("riskChart");
  chart.replaceChildren();
  if (!total) {
    chart.append(dashEmpty("i-radar", t2("riskChartEmpty", lang),
      t2("startScan", lang)));
    chart.removeAttribute("role"); chart.removeAttribute("aria-label");
  } else {
    const summary = SEV_ORDER.map((s) => `${s}: ${counts.get(s) ?? 0}`).join(", ");
    chart.setAttribute("role", "img");
    chart.setAttribute("aria-label", `${t2("riskDistribution", lang)} — ${summary}`);
    const DR = 44, DC = 2 * Math.PI * DR;
    const donut = svgEl("svg", { viewBox: "0 0 112 112", class: "donut-svg",
      "aria-hidden": "true" });
    donut.append(svgEl("circle", { cx: "56", cy: "56", r: String(DR),
      class: "donut-track" }));
    let offset = 0;
    for (const sev of SEV_ORDER) {
      const n = counts.get(sev) ?? 0;
      if (!n) continue;
      const frac = n / total;
      const seg = svgEl("circle", { cx: "56", cy: "56", r: String(DR),
        class: `donut-seg donut-${sev.toLowerCase()}`,
        "stroke-dasharray": `${Math.max(frac * DC - 3.5, 0.5)} ${DC}`,
        "stroke-dashoffset": String(-offset * DC),
        transform: "rotate(-90 56 56)" });
      svgTitle(seg, `${sev}: ${n} (${Math.round(frac * 100)}%)`);
      donut.append(seg);
      offset += frac;
    }
    const donutWrap = el("div", "donut-chart");
    const donutCenter = el("div", "donut-center");
    donutCenter.append(el("span", "donut-total", String(total)));
    donutCenter.append(el("span", "donut-caption", t2("findingsCount", lang)));
    donutWrap.append(donut, donutCenter);
    const legend = el("ul", "donut-legend");
    for (const sev of SEV_ORDER) {
      const n = counts.get(sev) ?? 0;
      const li = el("li", `legend-row${n ? "" : " legend-zero"}`);
      li.append(el("span", `legend-dot legend-dot-${sev.toLowerCase()}`));
      li.append(el("span", "legend-label", sev));
      li.append(el("span", "legend-count", String(n)));
      li.append(el("span", "legend-share",
        `${Math.round((n / total) * 100)}%`));
      legend.append(li);
    }
    chart.append(donutWrap, legend);
    chart.append(el("p", "note chart-summary", summary));
  }

  /* Findings register: dense table, severity-filterable. */
  const tableBox = $("findingsTableBox");
  tableBox.replaceChildren();
  const rank = (s: string) => SEV_ORDER.indexOf(s);
  const visible = findings
    .filter((f) => sevFilter === "all" ? true
      : sevFilter === "crit" ? rank(f.severity) <= 1
      : sevFilter === "med" ? f.severity === "MEDIUM"
      : rank(f.severity) >= 3)
    .slice().sort((a, b) => rank(a.severity) - rank(b.severity))
    .slice(0, 12);
  if (!visible.length) {
    tableBox.append(dashEmpty("i-shield", t2("noSessionFindings", lang),
      t2("startScan", lang)));
  } else {
    const wrap = el("div", "table-wrap");
    const table = el("table", "findings-table");
    const thead = el("thead", "");
    const hrow = el("tr", "");
    for (const key of ["colSeverity", "colFinding", "colConfidence"]) {
      hrow.append(el("th", "", t2(key, lang)));
    }
    thead.append(hrow);
    const tbody = el("tbody", "");
    for (const f of visible) {
      const row = el("tr", "");
      const sevCell = el("td", "");
      sevCell.append(severityBadge(f.severity));
      const nameCell = el("td", "finding-cell");
      nameCell.append(el("span", "finding-name",
        f.explanation[lang] || f.findingId));
      nameCell.append(el("span", "finding-meta mono",
        `${f.findingId} · ${f.scannerId}`));
      row.append(sevCell, nameCell,
        el("td", "confidence-cell", `${Math.round(f.confidence > 1 ? f.confidence : f.confidence * 100)}%`));
      tbody.append(row);
    }
    table.append(thead, tbody);
    wrap.append(table);
    tableBox.append(wrap);
  }
  for (const btn of document.querySelectorAll<HTMLElement>("[data-sev-filter]")) {
    btn.setAttribute("aria-pressed",
      String(btn.dataset.sevFilter === sevFilter));
  }

  /* Activity: trend line from stored history + timeline rows. */
  const history = loadHistory();
  const trend = $("trendBox");
  trend.replaceChildren();
  if (history.length < 2 && total > 0) {
    const W = 320, H = 120, PAD = 22;
    const maxV = Math.max(...SEV_ORDER.map((sev) => counts.get(sev) ?? 0), 1);
    const coords = SEV_ORDER.map((sev, i) => [
      PAD + (i / (SEV_ORDER.length - 1)) * (W - PAD * 2),
      H - 24 - ((counts.get(sev) ?? 0) / maxV) * (H - 52),
    ] as const);
    const tsvg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "trend-svg trend-sev",
      role: "img",
      "aria-label": `${t2("severityByLevel", lang)}: ${SEV_ORDER.map((sev) => `${sev} ${counts.get(sev) ?? 0}`).join(", ")}` });
    const tdefs = svgEl("defs", {});
    const tgrad = svgEl("linearGradient", { id: "trendGrad", x1: "0", y1: "0",
      x2: "0", y2: "1" });
    tgrad.append(svgEl("stop", { offset: "0%", class: "trend-stop-a" }));
    tgrad.append(svgEl("stop", { offset: "100%", class: "trend-stop-b" }));
    tdefs.append(tgrad); tsvg.append(tdefs);
    for (let g = 0; g <= 2; g++) {
      const y = 14 + g * ((H - 52) / 2);
      tsvg.append(svgEl("line", { x1: String(PAD), x2: String(W - PAD),
        y1: String(y), y2: String(y), class: "trend-grid" }));
      const gl = svgEl("text", { x: String(PAD - 5), y: String(y + 3),
        class: "trend-axis", "text-anchor": "end" });
      gl.textContent = String(Math.round(maxV * (1 - g / 2)));
      tsvg.append(gl);
    }
    const curve = smoothPath(coords);
    tsvg.append(svgEl("path", { class: "trend-area",
      d: `${curve} L${W - PAD},${H - 24} L${PAD},${H - 24} Z` }));
    tsvg.append(svgEl("path", { class: "trend-line", d: curve }));
    coords.forEach(([x, y], i) => {
      const dot = svgEl("circle", { cx: String(x), cy: String(y), r: "4.5",
        class: "trend-dot" });
      svgTitle(dot, `${SEV_ORDER[i]}: ${counts.get(SEV_ORDER[i]) ?? 0}`);
      tsvg.append(dot);
      const val = svgEl("text", { x: String(x), y: String(y - 9),
        class: "trend-val", "text-anchor": "middle" });
      val.textContent = String(counts.get(SEV_ORDER[i]) ?? 0);
      tsvg.append(val);
      const lab = svgEl("text", { x: String(x), y: String(H - 6),
        class: "trend-lab", "text-anchor": "middle" });
      lab.textContent = SEV_ORDER[i].slice(0, 4);
      tsvg.append(lab);
    });
    trend.append(el("p", "trend-caption",
      `${t2("severityByLevel", lang)} — ${total} ${t2("findingsCount", lang)} · ${t2("metricThisSession", lang)}`));
    trend.append(tsvg);
  } else if (history.length < 2) {
    trend.append(dashEmpty("i-bolt", t2("riskChartEmpty", lang),
      t2("startScan", lang)));
  }
  if (history.length >= 2) {
    const pts = history.slice(0, 12).reverse();
    const maxF = Math.max(...pts.map((h) => h.findings), 1);
    const W = 320, H = 120, PAD = 26;
    const coords = pts.map((h, i) => [
      PAD + (i / (pts.length - 1)) * (W - PAD * 2),
      H - 24 - (h.findings / maxF) * (H - 52),
    ] as const);
    const tsvg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "trend-svg",
      role: "img",
      "aria-label": `${t2("trendTitle", lang)}: ${pts.map((h) => h.findings).join(", ")}` });
    const hdefs = svgEl("defs", {});
    const hgrad = svgEl("linearGradient", { id: "trendGradH", x1: "0", y1: "0",
      x2: "0", y2: "1" });
    hgrad.append(svgEl("stop", { offset: "0%", class: "trend-stop-a" }));
    hgrad.append(svgEl("stop", { offset: "100%", class: "trend-stop-b" }));
    hdefs.append(hgrad); tsvg.append(hdefs);
    for (let g = 0; g <= 2; g++) {
      const y = 14 + g * ((H - 52) / 2);
      tsvg.append(svgEl("line", { x1: String(PAD), x2: String(W - PAD),
        y1: String(y), y2: String(y), class: "trend-grid" }));
      const gl = svgEl("text", { x: String(PAD - 5), y: String(y + 3),
        class: "trend-axis", "text-anchor": "end" });
      gl.textContent = String(Math.round(maxF * (1 - g / 2)));
      tsvg.append(gl);
    }
    const curve = smoothPath(coords);
    tsvg.append(svgEl("path", { class: "trend-area trend-area-h",
      d: `${curve} L${W - PAD},${H - 24} L${PAD},${H - 24} Z` }));
    tsvg.append(svgEl("path", { class: "trend-line", d: curve }));
    coords.forEach(([x, y], i) => {
      const dot = svgEl("circle", { cx: String(x), cy: String(y), r: "4",
        class: "trend-dot" });
      svgTitle(dot, `${new Date(pts[i].at).toLocaleString()} · ${pts[i].findings}`);
      tsvg.append(dot);
      if (i === 0 || i === coords.length - 1) {
        const lab = svgEl("text", { x: String(x), y: String(H - 6),
          class: "trend-lab", "text-anchor": "middle" });
        lab.textContent = new Date(pts[i].at).toLocaleDateString(
          lang === "bn" ? "bn-BD" : "en-GB",
          { day: "numeric", month: "short" });
        tsvg.append(lab);
      }
    });
    trend.append(el("p", "trend-caption",
      `${t2("trendTitle", lang)} — ${t2("trendNote", lang)}`));
    trend.append(tsvg);
  }
  const activity = $("activityBox");
  activity.replaceChildren();
  if (!history.length) {
    activity.append(dashEmpty("i-report", t2("historyEmpty", lang),
      t2("startScan", lang)));
  } else {
    const list = el("ul", "timeline");
    for (const entry of history.slice(0, 6)) {
      const tool = TOOLS.find((x) => x.id === entry.tool);
      const li = el("li", "timeline-row");
      const actIcon = el("span",
        `activity-icon ${entry.findings > 0 ? "tone-red" : "tone-green"}`);
      actIcon.append(iconUse(entry.findings > 0 ? "i-warn" : "i-shield"));
      li.append(actIcon);
      const body = el("span", "timeline-body");
      body.append(el("span", "timeline-tool",
        tool ? t2(tool.title, lang) : entry.tool));
      body.append(el("span", "timeline-meta",
        `${new Date(entry.at).toLocaleString()} · ${entry.findings} ${t2("findingsCount", lang)}`));
      li.append(body);
      list.append(li);
    }
    activity.append(list);
  }

  /* Operational rail: health rows with status dots + SOC events. */
  const eventsBox = $("recentEventsBox");
  eventsBox.replaceChildren();
  let events: Array<{ title: string; severity: string; timestamp: string }> = [];
  try { events = socStore.events.slice(-5).reverse(); } catch { events = []; }
  if (!events.length) {
    eventsBox.append(dashEmpty("i-soc", t2("recentEventsEmpty", lang)));
  } else {
    const list = el("ul", "timeline");
    for (const event of events) {
      const li = el("li", "timeline-row");
      li.append(el("span", "timeline-dot dot-event", ""));
      const body = el("span", "timeline-body");
      body.append(el("span", "timeline-tool", event.title));
      body.append(el("span", "timeline-meta",
        `${new Date(event.timestamp).toLocaleString()} · ${event.severity}`));
      li.append(body);
      list.append(li);
    }
    eventsBox.append(list);
  }
  const health = $("healthBox");
  health.replaceChildren();
  const ready = TOOLS.length - PARTIAL_TOOLS.size;
  let intelText = t2("healthIntelEmpty", lang);
  let intelOk = false;
  try {
    const stats = intelStore.stats();
    const records = stats.recordCount ?? 0;
    if (records > 0) { intelText = `${records} record(s)`; intelOk = true; }
  } catch { /* keep honest empty */ }
  let socCount = 0;
  try { socCount = socStore.events.length; } catch { socCount = 0; }
  const healthRows: Array<[string, string, string, string]> = [
    ["i-shield", lang === "bn" ? "লোকাল মোড" : "Local Mode", t2("healthActive", lang), "pill-ok"],
    ["i-radar", lang === "bn" ? "থ্রেট ইন্টেলিজেন্স" : "Threat Intelligence", intelText,
      intelOk ? "pill-ok" : "pill-warn"],
    ["i-soc", t2("healthSoc", lang),
      socCount > 0 ? String(socCount) : (lang === "bn" ? "ইভেন্ট নেই" : "No events"),
      socCount > 0 ? "pill-info" : "pill-muted"],
    ["i-tools", lang === "bn" ? "টুল প্রস্তুত / আংশিক" : "Tools Ready / Partial",
      `${ready} ${t2("statusReady", lang)} / ${PARTIAL_TOOLS.size} ${t2("statusPartial", lang)}`, "pill-ok"],
    ["i-file", t2("healthStorage", lang), t2("healthStorageValue", lang),
      "pill-muted"],
  ];
  const healthList = el("ul", "health-list");
  for (const [icon, label, value, pill] of healthRows) {
    const li = el("li", "health-row");
    const hic = el("span", "health-icon");
    hic.append(iconUse(icon));
    li.append(hic);
    li.append(el("span", "health-label", label));
    li.append(el("span", `health-pill ${pill}`, value));
    healthList.append(li);
  }
  health.append(healthList);
  const pulse = el("div", "health-pulse");
  pulse.setAttribute("role", "img");
  pulse.setAttribute("aria-label", t2("healthPulseLabel", lang));
  const ecg = svgEl("svg", { viewBox: "0 0 220 44", class: "ecg-svg", "aria-hidden": "true" });
  ecg.append(svgEl("polyline", { points: "0,22 34,22 44,22 52,8 62,36 70,22 104,22 114,22 122,6 132,38 140,22 174,22 184,22 192,10 200,32 206,22 220,22", class: "ecg-line" }));
  pulse.append(ecg, el("span", "health-pulse-label", t2("healthPulseLabel", lang)));
  health.append(pulse);
  renderNotifications();
}
/* Module header pattern: purpose + honest status on every tool panel. */
function renderModuleHeaders(): void {
  const tones = ["green", "blue", "purple", "orange", "red", "cyan",
    "amber", "pink"];
  TOOLS.forEach((tool, idx) => {
    const panel = $(`panel-${tool.id}`);
    const group = TOOL_GROUPS[tool.id] ?? "generic";
    const tone = tones[idx % tones.length];
    panel.dataset.group = group;
    panel.className = panel.className.replace(/\btone-\w+/g, "").trim() +
      ` tone-${tone}`;
    panel.querySelector(".module-head")?.remove();
    panel.querySelector(".module-flow")?.remove();
    const head = el("div", `module-head group-${group}`);
    const motif = el("span", `module-motif motif-${group}`);
    motif.setAttribute("aria-hidden", "true");
    motif.append(iconUse(GROUP_ICONS[group] ?? "i-shield"));
    head.append(motif);
    const mIcon = el("span", `module-icon tone-${tone}`);
    mIcon.setAttribute("aria-hidden", "true");
    mIcon.append(iconUse(GROUP_ICONS[group] ?? "i-shield"));
    head.append(mIcon);
    const headMain = el("div", "module-head-main");
    headMain.append(el("p", "module-purpose", t2(tool.desc, lang)));
    headMain.append(el("p", "module-honesty", t2(GROUP_NOTE[group], lang)));
    head.append(headMain);
    const partial = PARTIAL_TOOLS.has(tool.id);
    head.append(el("span", partial ? "badge badge-partial" : "badge badge-ready",
      t2(partial ? "statusPartial" : "statusReady", lang)));
    const flow = el("ol", `module-flow flow-${group}`);
    (GROUP_FLOW[group] ?? GROUP_FLOW.generic).forEach((key, step) => {
      const item = el("li", "flow-step");
      item.append(el("span", "flow-num", String(step + 1)));
      item.append(el("span", "flow-label", t2(key, lang)));
      flow.append(item);
    });
    const title = panel.querySelector("h2");
    if (title) { title.after(head); head.after(flow); }
    else { panel.prepend(flow); panel.prepend(head); }
  });
}

/* Phase 39E: every status-board card gets a glowing icon badge,
   semantic tone, honest Ready/Partial pill and styled Open button.
   Re-run on language change (i18n resets button text first). */
const STATUS_CARD_META: Record<string, [string, string, string]> = {
  openQueueBtn: ["priority", "i-bolt", "red"],
  openIntelBtn: ["intel", "i-radar", "cyan"],
  openApiBtn: ["api", "i-globe", "blue"],
  openForensicsBtn: ["forensics", "i-search", "purple"],
  openSupplyBtn: ["supply", "i-file", "amber"],
  openPluginsBtn: ["plugins", "i-gear", "pink"],
  openRiskBtn: ["risk", "i-warn", "orange"],
  openResearchBtn: ["research", "i-radar", "cyan"],
  openSocBtn: ["soc", "i-soc", "red"],
  openIdentityBtn: ["identity", "i-user", "green"],
  openCryptoBtn: ["crypto", "i-key", "purple"],
  openNetworkBtn: ["network", "i-wifi", "blue"],
  openMalwareBtn: ["malware", "i-bug", "red"],
  openCloudBtn: ["cloud", "i-globe", "cyan"],
  openAutomationBtn: ["automation", "i-bolt", "amber"],
  openSecIntelBtn: ["secintel", "i-radar", "pink"],
  openLabBtn: ["lab", "i-shield", "green"],
  openDevwsBtn: ["devws", "i-code", "blue"],
  openReleaseBtn: ["release", "i-report", "amber"],
  openEnterpriseBtn: ["enterprise", "i-building", "purple"],
};
function decorateStatusBoard(): void {
  for (const row of document.querySelectorAll<HTMLElement>(".status-row")) {
    const btn = row.querySelector<HTMLButtonElement>("button");
    const meta = btn ? STATUS_CARD_META[btn.id] : undefined;
    if (!btn || !meta) continue;
    const [toolId, icon, tone] = meta;
    row.className = `status-row tone-${tone}`;
    row.querySelector(".status-icon")?.remove();
    row.querySelector(".status-pill")?.remove();
    const badge = el("span", `status-icon tone-${tone}`);
    badge.setAttribute("aria-hidden", "true");
    badge.append(iconUse(icon));
    row.prepend(badge);
    const partial = PARTIAL_TOOLS.has(toolId);
    const pill = el("span",
      `status-pill ${partial ? "badge-partial" : "badge-ready"}`,
      t2(partial ? "statusPartial" : "statusReady", lang));
    const summary = row.querySelector("div");
    if (summary) { summary.classList.add("status-summary"); summary.before(pill); }
    btn.classList.add("status-open");
    btn.querySelector("svg")?.remove();
    btn.append(iconUse("i-chev"));
  }
}

/* Phase 60: analyzer overview from the live registry (real rule
   counts, honest PARTIALLY SUPPORTED status, no invented data). */
function renderAnalyzerTable(): void {
  const box = document.getElementById("analyzerTable");
  if (!box) return;
  const table = el("table", "analyzer-table");
  const thead = document.createElement("thead");
  const hr = document.createElement("tr");
  for (const key of ["colLanguage", "colParser", "colRules", "colStatus", "openAnalyzer"]) {
    const th = document.createElement("th");
    th.scope = "col"; th.textContent = t2(key, lang); hr.append(th);
  }
  thead.append(hr); table.append(thead);
  const tbody = document.createElement("tbody");
  for (const a of ANALYZER_REGISTRY) {
    const tr = document.createElement("tr");
    const name = document.createElement("th"); name.scope = "row";
    name.textContent = a.languageId;
    const method = el("td", "analyzer-method", a.method);
    const rules = el("td", "analyzer-rules", String(a.ruleCount));
    const status = document.createElement("td");
    status.append(el("span", "badge badge-partial", t2("partiallySupported", lang)));
    const action = document.createElement("td");
    const btn = el("button", "ghost analyzer-open", t2("openAnalyzer", lang)) as HTMLButtonElement;
    btn.type = "button";
    btn.setAttribute("aria-label", `${t2("openAnalyzer", lang)}: ${a.languageId}`);
    btn.addEventListener("click", () => {
      showTool("source");
      const sel = document.getElementById("sourceLang") as HTMLSelectElement | null;
      if (sel) sel.value = a.languageId;
    });
    action.append(btn);
    tr.append(name, method, rules, status, action);
    tbody.append(tr);
  }
  table.append(tbody);
  box.replaceChildren(table);
}
function renderShell(): void {
  renderSideAreas();
  renderNotifications();
  renderProfileMenu();
  renderOrgSelector();
  renderModuleHeaders();
  decorateStatusBoard();
  renderAnalyzerTable();
  ($("globalSearch") as HTMLInputElement).placeholder =
    t2("shellSearchPlaceholder", lang);
}

/* ---------- offline-first: connectivity, gating, intel sync ---------- */
let intelSyncing = false;
function isOnline(): boolean {
  return typeof navigator === "undefined" || navigator.onLine !== false;
}
function currentConnectivity() {
  return connectivityState({
    online: isOnline(), syncing: intelSyncing,
    intel: intelFreshness(intelStore.stats().datasets).state,
  });
}
const ONLINE_OP_BUTTONS = ["liveDnsBtn", "apiSendBtn", "labActiveBtn",
  "fleetConnectBtn", "drConnectBtn", "intelSyncKevBtn",
  "offlineSyncKevBtn"];
function renderConnectivity(): void {
  const state = currentConnectivity();
  const label = document.getElementById("connLabel");
  if (label) label.textContent = t2(state.labelKey, lang);
  const dot = document.getElementById("connDot");
  if (dot) {
    dot.className = "status-dot " + (state.tone === "warn" ? "dot-warn"
      : state.tone === "busy" ? "dot-busy"
      : state.tone === "ok" ? "dot-ok" : "dot-neutral");
  }
  const side = document.getElementById("sideConnState");
  if (side) side.textContent = state.primary === "offline" ? "OFF"
    : state.primary === "syncing" ? "SYNC" : "ON";
  const connLine = document.getElementById("offlineConnState");
  if (connLine) {
    connLine.textContent = t2(state.labelKey, lang);
  }
  // Online-only operations are disabled offline with an honest
  // NOT CHECKED state; every local operation stays enabled.
  for (const id of ONLINE_OP_BUTTONS) {
    const btn = document.getElementById(id) as HTMLButtonElement | null;
    if (!btn) continue;
    const gate = gateOnlineOperation(isOnline() && !intelSyncing);
    btn.disabled = !gate.allowed;
    btn.title = gate.allowed ? "" : t2("connNotChecked", lang);
    btn.setAttribute("aria-disabled", String(!gate.allowed));
  }
}
function intelFreshnessText(): string {
  const fresh = intelFreshness(intelStore.stats().datasets);
  if (fresh.state === "empty") return t2("offlineIntelEmpty", lang);
  const parts = [
    t2(fresh.state === "fresh" ? "offlineIntelFresh" : "offlineIntelStale", lang),
  ];
  if (fresh.lastImportedAt) {
    parts.push(`${t2("offlineIntelLastSync", lang)}: ${fresh.lastImportedAt.slice(0, 10)}`);
  }
  if (fresh.ageDays !== undefined) {
    parts.push(`${t2("offlineIntelAge", lang)}: ${fresh.ageDays}`);
  }
  return parts.join(" · ");
}
function renderIntelSyncBoxes(): void {
  for (const id of ["intelSyncBox", "offlineIntelBox"]) {
    const box = document.getElementById(id);
    if (!box) continue;
    box.replaceChildren();
    box.append(el("p", intelFreshness(intelStore.stats().datasets).state === "fresh" ? "" : "note warn",
      intelFreshnessText()));
    const list = el("ul", "history-list");
    for (const source of INTEL_SYNC_SOURCES) {
      list.append(el("li", "",
        `${source.name} — ${source.mode === "fetch"
          ? t2("offlineIntelSyncKev", lang)
          : t2("offlineIntelImportOnly", lang)}: ${source.reason[lang]}`));
    }
    box.append(list);
  }
}
async function runIntelSyncKev(resultIds: string[]): Promise<void> {
  const source = INTEL_SYNC_SOURCES.find((x) => x.id === "kev");
  if (!source || intelSyncing) return;
  intelSyncing = true;
  renderConnectivity();
  try {
    const result = await syncIntelSource(
      source, intelStore,
      (url, init) => fetch(url, init as RequestInit) as never,
      { online: isOnline() });
    if (result.status === "ok") saveIntelStore();
    const text = result.status === "offline"
      ? t2("connNotChecked", lang)
      : `${result.sourceId.toUpperCase()} sync: ${result.status} · ${result.detail}`
        + (result.sha256 ? ` · SHA-256 ${result.sha256.slice(0, 12)}…` : "");
    for (const id of resultIds) {
      const note = document.getElementById(id);
      if (note) note.textContent = text;
    }
  } finally {
    intelSyncing = false;
    renderIntelStatus();
    renderIntelSyncBoxes();
    renderConnectivity();
    if (!document.getElementById("view-offline")?.hidden) renderOffline();
  }
}
function clearIntelDatabase(): void {
  intelStore = new IntelStore();
  try { localStorage.removeItem("sp-intel"); } catch { /* private */ }
  intelPersisted = true;
  renderIntelStatus();
  renderIntelSyncBoxes();
  renderConnectivity();
  for (const id of ["intelSyncResult", "offlineSyncResult"]) {
    const note = document.getElementById(id);
    if (note) note.textContent = t2("offlineIntelCleared", lang);
  }
  if (!document.getElementById("view-offline")?.hidden) renderOffline();
}
function localStoragePairs(): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (key && key.startsWith("sp-")) {
        pairs.push([key, localStorage.getItem(key) ?? ""]);
      }
    }
  } catch { /* private mode */ }
  return pairs;
}
function renderOffline(): void {
  renderConnectivity();
  renderIntelSyncBoxes();
  const counts = offlineClassCounts();
  const countsBox = $("offlineCounts");
  countsBox.replaceChildren();
  const classKeys = {
    VERIFIED_OFFLINE: "offlineClassVerified",
    PARTIALLY_OFFLINE: "offlineClassPartial",
    ONLINE_REQUIRED: "offlineClassOnline",
    NOT_IMPLEMENTED: "offlineClassNotImpl",
    BLOCKED: "offlineClassBlocked",
  } as const;
  for (const [cls, key] of Object.entries(classKeys)) {
    countsBox.append(el("span", "offline-count",
      `${t2(key, lang)}: ${counts[cls as keyof typeof counts]}`));
  }
  const usage = $("offlineStorageUsage");
  const pairs = localStoragePairs();
  usage.textContent = `${t2("offlineStorageUsage", lang)}: `
    + `${formatBytes(storageUsageBytes(pairs))} · ${pairs.length} keys`;
  const corruptNote = $("offlineHistoryNote") as HTMLElement;
  corruptNote.hidden = !historyWasCorrupted;
  if (historyWasCorrupted) {
    corruptNote.textContent = t2("offlineHistoryCorrupt", lang);
  }
  const matrix = $("offlineMatrix");
  matrix.replaceChildren();
  const wrap = el("div", "offline-table-wrap");
  const table = el("table", "offline-table");
  const thead = el("thead", "");
  const headRow = el("tr", "");
  for (const key of ["offlineMatrixTitle", "colStatus", "analyzerNote"]) {
    headRow.append(el("th", "", key === "offlineMatrixTitle"
      ? t2("navTools", lang) : t2(key, lang)));
  }
  thead.append(headRow);
  table.append(thead);
  const tbody = el("tbody", "");
  const chipClass = {
    VERIFIED_OFFLINE: "offline-chip-verified",
    PARTIALLY_OFFLINE: "offline-chip-partial",
    ONLINE_REQUIRED: "offline-chip-online",
    NOT_IMPLEMENTED: "",
    BLOCKED: "offline-chip-blocked",
  } as const;
  for (const feature of OFFLINE_FEATURES) {
    const tr = el("tr", "");
    tr.dataset.featureId = feature.id;
    tr.dataset.offlineClass = feature.status;
    const nameCell = el("td", "");
    nameCell.append(el("strong", "", feature.name[lang]));
    const statusCell = el("td", "");
    statusCell.append(el("span",
      `offline-chip ${chipClass[feature.status]}`,
      t2(classKeys[feature.status], lang)));
    tr.append(nameCell, statusCell,
      el("td", "offline-note", feature.note[lang]));
    tbody.append(tr);
  }
  table.append(tbody);
  wrap.append(table);
  matrix.append(wrap);
}
function showOffline(): void {
  hideAllViews();
  $("view-offline").hidden = false;
  $("contextTitle").textContent = t2("offlineTitle", lang);
  const btn = document.getElementById("sideOfflineBtn");
  if (btn) btn.setAttribute("aria-current", "page");
  renderOffline();
  closeDrawer();
  window.scrollTo({ top: 0 });
}

/* ---------- navigation / language ---------- */
function hideAllViews(): void {
  document.getElementById("sideDeveloperBtn")?.removeAttribute("aria-current");
  document.getElementById("sideOfflineBtn")?.removeAttribute("aria-current");
  for (const id of ["view-dashboard", "view-tool", "view-settings", "view-auth", "view-developer", "view-offline"]) {
    const v = document.getElementById(id);
    if (v) v.hidden = true;
  }
}
function renderSettings(): void {
  const box = $("settingsList");
  box.replaceChildren();
  const rows: Array<[string, string, string, string, () => void]> = [
    ["i-gear", "settingsGeneral", "settingsGeneralSub", "tone-blue", () => {
      showDashboard();
      document.getElementById("toolsIndex")?.scrollIntoView({ behavior: "smooth" });
    }],
    ["i-shield", "settingsSecurity", "settingsSecuritySub", "tone-green",
      () => showAuth()],
    ["i-globe", "settingsLanguage", "settingsLanguageSub", "tone-cyan", () => {
      lang = lang === "bn" ? "en" : "bn";
      try { localStorage.setItem("sp-lang", lang); } catch { /* ignore */ }
      applyLang(); renderSettings();
    }],
    ["i-lock", "settingsPrivacy", "settingsPrivacySub", "tone-purple", () => {
      showDashboard();
      window.scrollTo({ top: document.body.scrollHeight, behavior: "smooth" });
    }],
    ["i-shield", "settingsOffline", "settingsOfflineSub", "tone-cyan", () => {
      showOffline();
    }],
    ["i-info", "settingsAbout", "settingsAboutSub", "tone-amber", () => {
      showDeveloper();
    }],
  ];
  for (const [icon, titleKey, subKey, tone, action] of rows) {
    const btn = el("button", "settings-row") as HTMLButtonElement;
    btn.type = "button";
    const badge = el("span", `tool-icon-badge ${tone}`);
    badge.append(iconUse(icon));
    const main = el("span", "settings-row-main");
    main.append(el("strong", "", t2(titleKey, lang)),
      el("span", "", t2(subKey, lang)));
    btn.append(badge, main, iconUse("i-chev"));
    btn.setAttribute("aria-label", t2(titleKey, lang));
    btn.addEventListener("click", action);
    box.append(btn);
  }
}
function renderOwnershipStatus(): void {
  const box = document.getElementById("ownershipStatus");
  if (!box) return;
  const result = verifyOwnership();
  box.textContent = t2(
    result.status === "OFFICIAL_VERIFIED_RELEASE" ? "ownStatusOfficial"
      : result.status === "MODIFIED_OR_UNVERIFIED_COPY"
        ? "ownStatusModified" : "ownStatusIntact", lang);
  box.dataset.status = result.status;
}
function showDeveloper(): void {
  renderOwnershipStatus();
  hideAllViews();
  $("view-developer").hidden = false;
  $("contextTitle").textContent = t2("devTitle", lang);
  const btn = document.getElementById("sideDeveloperBtn");
  if (btn) btn.setAttribute("aria-current", "page");
  closeDrawer();
  window.scrollTo({ top: 0 });
}
function showSettings(): void {
  hideAllViews();
  $("view-settings").hidden = false;
  $("contextTitle").textContent = t2("settingsTitle", lang);
  renderSettings();
  closeDrawer();
  window.scrollTo({ top: 0 });
}
function renderAuthStatus(): void {
  let username = "";
  try { username = identityStore.validateSession(identityToken)?.username ?? ""; }
  catch { username = ""; }
  $("authStatus").textContent = username
    ? `${t2("signedInAs", lang)}: ${username}` : t2("signedOut", lang);
}
function showAuth(): void {
  hideAllViews();
  $("view-auth").hidden = false;
  $("contextTitle").textContent = t2("authTitle", lang);
  renderAuthStatus();
  closeDrawer();
  window.scrollTo({ top: 0 });
}
function showDashboard(): void {
  hideAllViews();
  $("view-dashboard").hidden = false;
  for (const btn of document.querySelectorAll<HTMLElement>("[data-nav]")) {
    if (btn.dataset.nav === "dashboard") btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  }
  for (const btn of document.querySelectorAll<HTMLElement>("[data-bottom-tool]")) {
    btn.removeAttribute("aria-current");
  }
  renderCommandCenter();
}
function showTool(id: string): void {
  if (TOOL_IDS.has(id)) {
    recentTools = pushRecent(recentTools, id);
    saveToolIds("sp-recent-tools", recentTools);
    renderToolCenterControls();
  }
  hideAllViews();
  $("view-tool").hidden = false;
  for (const tool of TOOLS) {
    $(`panel-${tool.id}`).hidden = tool.id !== id;
  }
  if (id === "priority") renderQueue();
  if (id === "intel") { renderIntelStatus(); renderSbomStatus(); }
  if (id === "api") { renderApiInventory(); renderApiHistory(); }
  if (id === "forensics") renderForensics();
  if (id === "supply") renderSupply();
  if (id === "plugins") renderPlugins();
  if (id === "risk") renderRisk();
  if (id === "research") renderResearch();
  if (id === "soc") renderSoc();
  if (id === "identity") renderIdentity();
  if (id === "crypto") renderCrypto();
  if (id === "network") renderNetwork();
  if (id === "malware") renderMalware();
  if (id === "cloud") renderCloud();
  if (id === "automation") renderAutomation();
  if (id === "secintel") renderSecIntel();
  if (id === "lab") renderLab();
  if (id === "devws") renderDevws();
  if (id === "release") renderRelease();
  if (id === "enterprise") renderEnterprise();
  if (id === "fleet") renderFleet();
  if (id === "dr") renderDr();
  const tool = TOOLS.find((x) => x.id === id);
  $("breadcrumbArea").textContent = t2(TOOL_AREAS[id] ?? "areaOverview", lang);
  $("breadcrumbTool").textContent = tool ? t2(tool.title, lang) : id;
  $("contextTitle").textContent = tool ? t2(tool.title, lang) : id;
  for (const btn of document.querySelectorAll<HTMLElement>("[data-nav]")) {
    btn.removeAttribute("aria-current");
  }
  for (const btn of document.querySelectorAll<HTMLElement>("[data-bottom-tool]")) {
    if (btn.dataset.bottomTool === id) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  }
  closeDrawer();
  $("result").hidden = true;
  $("status").textContent = "";
  window.scrollTo({ top: 0 });
}

function renderToolCenterControls(): void {
  const views: Array<[ToolViewFilter, string]> = [
    ["all", "filterAll"], ["favorites", "filterFavorites"],
    ["recent", "filterRecent"], ["ready", "filterReady"],
    ["partial", "filterPartial"],
  ];
  const viewBox = $("toolViewChips");
  viewBox.replaceChildren();
  for (const [view, key] of views) {
    const chip = el("button", "tool-chip") as HTMLButtonElement;
    chip.type = "button";
    chip.dataset.viewFilter = view;
    chip.setAttribute("aria-pressed", String(toolViewFilter === view));
    if (toolViewFilter === view) chip.classList.add("is-active");
    const count = view === "all" ? TOOLS.length
      : view === "favorites" ? favoriteTools.length
      : view === "recent" ? recentTools.length
      : view === "ready" ? TOOLS.length - PARTIAL_TOOLS.size
      : PARTIAL_TOOLS.size;
    chip.append(el("span", "", t2(key, lang)),
      el("span", "chip-count", String(count)));
    chip.addEventListener("click", () => {
      toolViewFilter = view;
      renderToolCenterControls();
      renderToolGrid();
    });
    viewBox.append(chip);
  }
  const areaBox = $("toolAreaChips");
  areaBox.replaceChildren();
  const areaChip = (value: string, label: string): void => {
    const chip = el("button", "tool-chip tool-chip-area") as HTMLButtonElement;
    chip.type = "button";
    chip.dataset.areaFilter = value;
    chip.setAttribute("aria-pressed", String(toolAreaFilter === value));
    if (toolAreaFilter === value) chip.classList.add("is-active");
    chip.textContent = label;
    chip.addEventListener("click", () => {
      toolAreaFilter = value;
      renderToolCenterControls();
      renderToolGrid();
    });
    areaBox.append(chip);
  };
  areaChip("all", `${t2("categoryLabel", lang)}: ${t2("filterAll", lang)}`);
  for (const area of AREA_ORDER) areaChip(area, t2(area, lang));
  const stats = $("toolCenterStats");
  stats.replaceChildren();
  const stat = (value: string, label: string, tone: string): void => {
    const card = el("div", `center-stat tone-${tone}`);
    card.append(el("strong", "", value), el("span", "", label));
    stats.append(card);
  };
  stat(String(TOOLS.length), t2("filterAll", lang), "red");
  stat(String(TOOLS.length - PARTIAL_TOOLS.size), t2("statusReady", lang), "green");
  stat(String(PARTIAL_TOOLS.size), t2("statusPartial", lang), "amber");
  stat(String(favoriteTools.length), t2("filterFavorites", lang), "pink");
  renderToolPinned();
}
function renderToolPinned(): void {
  const box = document.getElementById("toolPinned");
  if (!box) return;
  box.replaceChildren();
  const row = (titleKey: string, ids: string[], emptyKey: string,
      tone: string): void => {
    const section = el("section", `pinned-row tone-${tone}`);
    section.append(el("h4", "pinned-title", t2(titleKey, lang)));
    if (!ids.length) {
      section.append(el("p", "pinned-empty", t2(emptyKey, lang)));
    } else {
      const list = el("div", "pinned-list");
      for (const id of ids) {
        const tool = TOOLS.find((x) => x.id === id);
        if (!tool) continue;
        const btn = el("button", "pinned-tool") as HTMLButtonElement;
        btn.type = "button";
        btn.append(iconUse(GROUP_ICONS[TOOL_GROUPS[id] ?? "generic"] ??
          "i-shield"), el("span", "", t2(tool.title, lang)));
        btn.setAttribute("aria-label",
          `${t2("open", lang)}: ${t2(tool.title, lang)}`);
        btn.addEventListener("click", () => showTool(id));
        list.append(btn);
      }
      section.append(list);
    }
    box.append(section);
  };
  row("favoritesTitle", favoriteTools, "noFavorites", "pink");
  row("recentToolsTitle", recentTools, "noRecentTools", "cyan");
}
function renderToolGrid(): void {
  const grid = $("toolGrid");
  grid.replaceChildren();
  const query = (($("toolSearch") as HTMLInputElement | null)?.value ?? "")
    .trim().toLowerCase();
  let shown = 0;
  for (const area of AREA_ORDER) {
    if (toolAreaFilter !== "all" && toolAreaFilter !== area) continue;
    const tools = TOOLS.filter((tool) => TOOL_AREAS[tool.id] === area &&
      toolMatchesView(tool.id, toolViewFilter, favoriteTools, recentTools,
        PARTIAL_TOOLS) &&
      (!query || t2(tool.title, "en").toLowerCase().includes(query) ||
        t2(tool.title, "bn").toLowerCase().includes(query) ||
        t2(tool.desc, "en").toLowerCase().includes(query) ||
        t2(tool.desc, "bn").toLowerCase().includes(query) ||
        tool.id.includes(query)));
    if (!tools.length) continue;
    const heading = el("h3", "area-heading", t2(area, lang));
    heading.id = `area-${area}`;
    grid.append(heading);
    const section = el("div", "tool-list");
    for (const tool of tools) {
      shown++;
      const card = el("article", `tool-card tool-row tone-${["green","blue","purple","orange","red","cyan","amber","pink"][AREA_ORDER.indexOf(area) % 8]}`);
      const partial = PARTIAL_TOOLS.has(tool.id);
      const areaIdx = AREA_ORDER.indexOf(area);
      const badgeIcon = el("span", `tool-icon-badge tone-${["green","blue","purple","orange","red","cyan","amber","pink"][areaIdx % 8]}`);
      badgeIcon.append(iconUse(AREA_ICONS[area] ?? "i-shield"));
      card.append(badgeIcon);
      card.append(el("span",
        `status-dot ${partial ? "dot-warn" : "dot-ok"}`, ""));
      const main = el("div", "tool-row-main");
      main.append(el("h4", "", t2(tool.title, lang)));
      main.append(el("p", "", t2(tool.desc, lang)));
      card.append(main);
      card.append(el("span",
        partial ? "badge badge-partial" : "badge badge-ready",
        t2(partial ? "statusPartial" : "statusReady", lang)));
      const isFav = favoriteTools.includes(tool.id);
      const fav = el("button",
        `tool-fav${isFav ? " is-fav" : ""}`) as HTMLButtonElement;
      fav.type = "button";
      fav.dataset.favTool = tool.id;
      fav.setAttribute("aria-pressed", String(isFav));
      fav.setAttribute("aria-label",
        `${t2(isFav ? "favoriteRemove" : "favoriteAdd", lang)}: ${t2(tool.title, lang)}`);
      fav.title = t2(isFav ? "favoriteRemove" : "favoriteAdd", lang);
      fav.append(iconUse("i-star"));
      fav.addEventListener("click", () => {
        favoriteTools = toggleFavorite(favoriteTools, tool.id);
        saveToolIds("sp-favorites", favoriteTools);
        renderToolCenterControls();
        renderToolGrid();
      });
      card.append(fav);
      const btn = el("button", "ghost tool-open") as HTMLButtonElement;
      btn.append(el("span", "", t2("open", lang)), iconUse("i-chev"));
      btn.type = "button";
      btn.dataset.openTool = tool.id;
      btn.setAttribute("aria-label", `${t2("open", lang)}: ${t2(tool.title, lang)}`);
      btn.addEventListener("click", () => showTool(tool.id));
      card.append(btn);
      section.append(card);
    }
    grid.append(section);
  }
  $("toolNoResults").hidden = shown > 0;
  const stats = document.getElementById("toolCenterStats");
  if (stats) stats.dataset.shown = `${shown} ${t2("toolsShowing", lang)}`;
}

function renderLanguageOptions(): void {
  const select = $("sourceLang") as HTMLSelectElement;
  const current = select.value || "auto";
  select.replaceChildren();
  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = t2("autoDetect", lang);
  select.append(auto);
  for (const language of ALL_LANGUAGES) {
    const opt = document.createElement("option");
    opt.value = language;
    opt.textContent = SUPPORTED.includes(language)
      ? language
      : `${language} (unsupported)`;
    select.append(opt);
  }
  select.value = current;
}

function applyLang(): void {
  document.documentElement.lang = lang;
  for (const node of document.querySelectorAll<HTMLElement>("[data-i18n]")) {
    node.textContent = t(node.dataset.i18n ?? "", lang);
  }
  for (const node of document.querySelectorAll<HTMLElement>("[data-i18n2]")) {
    node.textContent = t2(node.dataset.i18n2 ?? "", lang);
  }
  ($("langToggle") as HTMLButtonElement).textContent = lang === "bn" ? "English" : "বাংলা";
  for (const node of document.querySelectorAll<HTMLElement>("[data-i18n2-aria]")) {
    node.setAttribute("aria-label", t2(node.dataset.i18n2Aria ?? "", lang));
    node.title = t2(node.dataset.i18n2Aria ?? "", lang);
  }
  renderShell();
  renderToolCenterControls();
  renderToolGrid();
  if (!document.getElementById("view-settings")?.hidden) renderSettings();
  if (!document.getElementById("view-auth")?.hidden) renderAuthStatus();
  renderLanguageOptions();
  renderHistory();
  renderSessionSummary();
  renderIntelStatus();
  renderSbomStatus();
  renderApiSummary();
  renderForensicsSummary();
  renderSupplySummary();
  renderPluginsSummary();
  renderRiskSummary();
  if (!$("panel-forensics").hidden) renderForensics();
  if (!$("panel-supply").hidden) renderSupply();
  if (!$("panel-plugins").hidden) renderPlugins();
  if (!$("panel-risk").hidden) renderRisk();
  if (!$("panel-research").hidden) renderResearch();
  if (!$("panel-soc").hidden) renderSoc();
  renderIdentitySummary();
  if (!$("panel-identity").hidden) renderIdentity();
  renderCryptoSummary();
  if (!$("panel-crypto").hidden) renderCrypto();
  renderNetworkSummary();
  if (!$("panel-network").hidden) renderNetwork();
  renderMalwareSummary();
  if (!$("panel-malware").hidden) renderMalware();
  renderCloudSummary();
  if (!$("panel-cloud").hidden) renderCloud();
  renderAutomationSummary();
  if (!$("panel-automation").hidden) renderAutomation();
  renderSecIntelSummary();
  if (!$("panel-secintel").hidden) renderSecIntel();
  renderLabSummary();
  if (!$("panel-lab").hidden) renderLab();
  renderRelease();
  renderEnterprise();
  if (!$("panel-priority").hidden) renderQueue();
  if (lastResult && !$("result").hidden) render(lastResult);
  renderConnectivity();
  renderIntelSyncBoxes();
  if (!document.getElementById("view-offline")?.hidden) {
    $("contextTitle").textContent = t2("offlineTitle", lang);
    renderOffline();
  } else if (!document.getElementById("view-developer")?.hidden)
    $("contextTitle").textContent = t2("devTitle", lang);
  else if (!document.getElementById("view-settings")?.hidden)
    $("contextTitle").textContent = t2("settingsTitle", lang);
  else if (!document.getElementById("view-auth")?.hidden)
    $("contextTitle").textContent = t2("authTitle", lang);
}

function selectedFile(id: string): File {
  const file = ($(id) as HTMLInputElement).files?.[0];
  if (!file) throw new Error("empty");
  return file;
}

function init(): void {
  $("langToggle").addEventListener("click", () => {
    lang = lang === "bn" ? "en" : "bn";
    try { localStorage.setItem("sp-lang", lang); } catch { /* ignore */ }
    applyLang();
    showToast(t2("toastLanguage", lang));
  });
  $("toolSearch").addEventListener("input", renderToolGrid);
  for (const btn of document.querySelectorAll<HTMLElement>("[data-sev-filter]")) {
    btn.addEventListener("click", () => {
      sevFilter = btn.dataset.sevFilter ?? "all";
      renderCommandCenter();
    });
  }
  /* Phase 38 premium shell wiring */
  try {
    if (localStorage.getItem("sp-sidebar") === "collapsed") {
      $("shell").classList.add("sidebar-collapsed");
      $("sidebarToggle").setAttribute("aria-expanded", "false");
    }
  } catch { /* private mode */ }
  $("sidebarToggle").addEventListener("click", () => {
    const collapsed = $("shell").classList.toggle("sidebar-collapsed");
    $("sidebarToggle").setAttribute("aria-expanded", String(!collapsed));
    try { localStorage.setItem("sp-sidebar", collapsed ? "collapsed" : "expanded"); }
    catch { /* private mode */ }
  });
  $("menuBtn").addEventListener("click", () => {
    const open = $("shell").classList.toggle("drawer-open");
    $("drawerScrim").hidden = !open;
    $("menuBtn").setAttribute("aria-expanded", String(open));
  });
  $("drawerScrim").addEventListener("click", closeDrawer);
  $("notifBtn").addEventListener("click", () => {
    renderNotifications();
    toggleMenu("notifMenu", "notifBtn");
  });
  $("profileBtn").addEventListener("click", () => {
    renderProfileMenu();
    toggleMenu("profileMenu", "profileBtn");
  });
  document.addEventListener("click", (event) => {
    const target = event.target as HTMLElement;
    if (!target.closest(".menu-wrap")) {
      toggleMenu("notifMenu", "notifBtn", false);
      toggleMenu("profileMenu", "profileBtn", false);
    }
    if (!target.closest(".global-search")) {
      $("globalSearchResults").hidden = true;
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      toggleMenu("notifMenu", "notifBtn", false);
      toggleMenu("profileMenu", "profileBtn", false);
      $("globalSearchResults").hidden = true;
      closeDrawer();
    }
  });
  $("searchToggle").addEventListener("click", () => {
    const topbar = document.querySelector(".topbar");
    const open = topbar?.classList.toggle("search-open") ?? false;
    $("searchToggle").setAttribute("aria-expanded", String(open));
    if (open) ($("globalSearch") as HTMLInputElement).focus();
  });
  const searchInput = $("globalSearch") as HTMLInputElement;
  searchInput.addEventListener("input", renderGlobalSearch);
  searchInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      const first = document.querySelector<HTMLButtonElement>(".search-hit");
      if (first) { event.preventDefault(); first.click(); }
    } else if (event.key === "ArrowDown") {
      const first = document.querySelector<HTMLButtonElement>(".search-hit");
      if (first) { event.preventDefault(); first.focus(); }
    }
  });
  $("orgSelector").addEventListener("change", () => {
    const value = ($("orgSelector") as HTMLSelectElement).value;
    enterpriseOrgId = value;
    try { localStorage.setItem("sp-org-context", value); } catch { /* private */ }
    renderEnterprise();
  });
  document.getElementById("bottomMoreBtn")?.addEventListener("click", () => {
    const shell = $("shell");
    const open = !shell.classList.contains("drawer-open");
    shell.classList.toggle("drawer-open", open);
    $("drawerScrim").hidden = !open;
    document.getElementById("bottomMoreBtn")
      ?.setAttribute("aria-expanded", String(open));
  });
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      const input = $("globalSearch") as HTMLInputElement;
      document.querySelector(".topbar")?.classList.add("search-open");
      input.focus();
    }
  });
  for (const btn of document.querySelectorAll<HTMLElement>("[data-primary-tool]")) {
    btn.addEventListener("click", () => showTool(btn.dataset.primaryTool ?? "source"));
  }
  for (const btn of document.querySelectorAll<HTMLElement>("[data-scroll-target]")) {
    btn.addEventListener("click", () => {
      showDashboard(); closeDrawer();
      document.getElementById(btn.dataset.scrollTarget ?? "")
        ?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }
  for (const btn of document.querySelectorAll<HTMLElement>("[data-bottom-tool]")) {
    btn.addEventListener("click", () => showTool(btn.dataset.bottomTool ?? "priority"));
  }
  for (const btn of document.querySelectorAll<HTMLElement>("[data-quick]")) {
    btn.addEventListener("click", () => showTool(btn.dataset.quick ?? "url"));
  }
  for (const btn of document.querySelectorAll<HTMLElement>("[data-nav]")) {
    btn.addEventListener("click", () => {
      showDashboard();
      if (btn.dataset.nav === "tools") {
        $("toolGrid").scrollIntoView({ behavior: "smooth" });
      }
    });
  }
  $("backBtn").addEventListener("click", showDashboard);
  document.getElementById("sideOfflineBtn")
    ?.addEventListener("click", () => showOffline());
  document.getElementById("connPill")
    ?.addEventListener("click", () => showOffline());
  window.addEventListener("online", () => {
    renderConnectivity();
    if (!document.getElementById("view-offline")?.hidden) renderOffline();
  });
  window.addEventListener("offline", () => {
    renderConnectivity();
    if (!document.getElementById("view-offline")?.hidden) renderOffline();
  });
  $("intelSyncKevBtn").addEventListener("click", () => {
    void runIntelSyncKev(["intelSyncResult", "offlineSyncResult"]);
  });
  $("offlineSyncKevBtn").addEventListener("click", () => {
    void runIntelSyncKev(["offlineSyncResult", "intelSyncResult"]);
  });
  $("intelClearBtn").addEventListener("click", clearIntelDatabase);
  $("offlineIntelClearBtn").addEventListener("click", clearIntelDatabase);
  $("offlineIntelImportBtn").addEventListener("click", () => {
    showTool("intel");
    $("intelFile").focus();
  });
  $("offlineHistoryExportBtn").addEventListener("click", () => {
    download("safephone-bd-scan-history.json",
      historyExportJson(loadHistory(), new Date().toISOString()),
      "application/json");
  });
  $("offlineClearAllBtn").addEventListener("click", () => {
    ($("clearAllDataBtn") as HTMLButtonElement).click();
  });
  renderConnectivity();
  renderIntelSyncBoxes();
  document.getElementById("sideSettingsBtn")
    ?.addEventListener("click", showSettings);
  document.getElementById("sideDeveloperBtn")
    ?.addEventListener("click", showDeveloper);
  document.getElementById("footerDeveloperBtn")
    ?.addEventListener("click", showDeveloper);
  document.getElementById("devDocsBtn")
    ?.addEventListener("click", () => showTool("release"));
  document.getElementById("sideAuthBtn")
    ?.addEventListener("click", showAuth);
  document.getElementById("footerPrivacyBtn")
    ?.addEventListener("click", showSettings);
  $("authFullBtn").addEventListener("click", () => showTool("identity"));
  $("authLoginBtn").addEventListener("click", () => {
    void (async () => {
      try {
        const login = await identityStore.login(
          inputValue("authUsername"), inputValue("authPassword"),
          { deviceLabel: "this device" });
        identityToken = login.token;
        persistIdentity(); renderAuthStatus(); renderProfileMenu();
        $("authResult").textContent =
          `${t2("signedInAs", lang)}: ${login.session.username}`;
      } catch (err) {
        $("authResult").textContent =
          `${t2("errIdentity", lang)} ${err instanceof Error ? err.message : ""}`;
      }
    })();
  });
  $("authRegisterBtn").addEventListener("click", () => {
    void (async () => {
      try {
        if (identityStore.enabled) { showTool("identity"); return; }
        const user = await identityStore.enableIdentity(
          inputValue("authUsername"), inputValue("authPassword"));
        const login = await identityStore.login(user.username,
          inputValue("authPassword"), { deviceLabel: "this device" });
        identityToken = login.token;
        persistIdentity(); renderAuthStatus(); renderProfileMenu();
        $("authResult").textContent =
          `${t2("signedInAs", lang)}: ${user.username}`;
      } catch (err) {
        $("authResult").textContent =
          `${t2("errIdentity", lang)} ${err instanceof Error ? err.message : ""}`;
      }
    })();
  });
  $("clearHistoryBtn").addEventListener("click", () => {
    try { localStorage.removeItem("sp-history"); } catch { /* ignore */ }
    renderHistory();
  });
  $("clearAllDataBtn").addEventListener("click", () => {
    // Phase 38: destructive action needs explicit confirmation.
    const dialog = $("confirmDialog") as HTMLDialogElement;
    $("confirmTitle").textContent = t2("confirmClearTitle", lang);
    $("confirmBody").textContent = t2("confirmClearBody", lang);
    if (typeof dialog.showModal === "function") { dialog.showModal(); return; }
    doClearAllData();
  });
  $("confirmCancel").addEventListener("click", () =>
    ($("confirmDialog") as HTMLDialogElement).close());
  $("confirmOk").addEventListener("click", () => {
    ($("confirmDialog") as HTMLDialogElement).close();
    doClearAllData();
  });
  function doClearAllData(): void {
    // Privacy control (Phase 22, completed Phase 59): remove every
    // SafePhone BD datum this origin stored — localStorage and
    // sessionStorage sp-* keys (identity token), service-worker
    // caches, and the crypto IndexedDB — and drop in-memory copies
    // so a later scan cannot re-persist cleared findings/cache.
    void clearSafePhoneLocalData().then(() => {
      identityToken = "";
      universalCache = new UniversalScanCache();
      universalLast = null;
      intelStore = new IntelStore();
      renderIntelStatus();
      renderIntelSyncBoxes();
      renderConnectivity();
      if (!document.getElementById("view-offline")?.hidden) renderOffline();
      $("clearAllDataNote").textContent = t2("clearAllDataDone", lang);
      renderHistory();
      renderAuthStatus();
    });
  }

  $("urlBtn").addEventListener("click", (e) => void runTool("url", e.currentTarget as HTMLButtonElement, async () => {
    const input = inputValue("urlInput").trim();
    if (!input) throw new Error("empty");
    return analyzeUrl(input);
  }));
  $("headersBtn").addEventListener("click", (e) => void runTool("headers", e.currentTarget as HTMLButtonElement, async () =>
    analyzeHeaders(inputValue("headersInput"))));
  $("certBtn").addEventListener("click", (e) => void runTool("cert", e.currentTarget as HTMLButtonElement, async () =>
    analyzeCertificate(inputValue("certInput"))));
  $("dnsBtn").addEventListener("click", (e) => void runTool("dns", e.currentTarget as HTMLButtonElement, async () =>
    analyzeDnsRecords(inputValue("dnsInput"))));
  $("liveDnsBtn").addEventListener("click", (e) => void runTool("dns", e.currentTarget as HTMLButtonElement, async () => {
    if (!gateOnlineOperation(isOnline()).allowed) {
      $("status").textContent = t2("connNotChecked", lang);
      throw new Error("handled");
    }
    try {
      return await liveDns(inputValue("domainInput").trim().toLowerCase(), inputValue("dohProvider"));
    } catch (err) {
      if (err instanceof Error && err.message === "bad-domain") {
        $("status").textContent = t2("errDomain", lang);
        throw new Error("handled");
      }
      $("status").textContent = t2("errNetDefense", lang);
      throw new Error("handled");
    }
  }));
  const noteFiles = () => {
    renderSbomStatus();
    $("sourceFilesNote").textContent = projectFiles.length
      ? `${projectFiles.length} ${t2("filesSelected", lang)}: ${projectFiles.slice(0, 8).map((f) => f.name).join(", ")}`
      : "";
  };
  $("sourceFile").addEventListener("change", () => {
    const files = [...(($("sourceFile") as HTMLInputElement).files ?? [])];
    if (!files.length) return;
    if (files.length > 200) { $("status").textContent = t2("errTooLarge", lang); return; }
    void Promise.all(files.map(async (file) => ({
      name: file.name, text: await file.text(),
    }))).then((loaded) => {
      projectFiles = loaded;
      if (loaded.length === 1) {
        ($("sourceInput") as HTMLTextAreaElement).value = loaded[0].text;
        const detected = detectLanguage(loaded[0].text, loaded[0].name);
        ($("sourceLang") as HTMLSelectElement).value = detected === "unknown" ? "auto" : detected;
      }
      noteFiles();
    }).catch(() => { $("status").textContent = t2("errGeneric", lang); });
  });
  $("sourceZip").addEventListener("change", () => {
    const file = ($("sourceZip") as HTMLInputElement).files?.[0];
    if (!file) return;
    void file.arrayBuffer().then((buf) => extractZip(buf)).then(({ entries, rejected }) => {
      projectFiles = entries;
      noteFiles();
      if (rejected.length) {
        $("status").textContent = `${rejected.length} rejected: ${rejected.slice(0, 5).join(", ")}`;
      }
    }).catch(() => { $("status").textContent = t2("errZip", lang); });
  });
  $("vulnDbFile").addEventListener("change", () => {
    const file = ($("vulnDbFile") as HTMLInputElement).files?.[0];
    if (!file) return;
    void file.text().then((text) => {
      const parsed = JSON.parse(text) as VulnDb;
      if (!Array.isArray(parsed.entries)) throw new Error("bad-db");
      importedVulnDb = parsed;
      $("status").textContent = `Vuln DB: ${parsed.entries.length} entries, updated ${parsed.updatedAt ?? "unknown"}`;
    }).catch(() => { $("status").textContent = t2("errGeneric", lang); });
  });
  $("severityFilter").addEventListener("change", () => {
    if (lastResult) render(lastResult);
  });
  $("sourceBtn").addEventListener("click", (e) => void runTool("source", e.currentTarget as HTMLButtonElement, async () => {
    const mode = inputValue("scanMode") as ScanMode;
    const progress = $("scanProgress") as HTMLProgressElement;
    if (projectFiles.length > 1 || mode === "dependency") {
      const files = projectFiles.length ? projectFiles
        : [{ name: "pasted-code", text: inputValue("sourceInput") }];
      progress.hidden = false; progress.value = 0;
      try {
        return await analyzeProject(files, {
          mode, vulnDb: importedVulnDb,
          onProgress: (done, total) => { progress.value = Math.round((done / total) * 100); },
        });
      } finally { progress.hidden = true; }
    }
    const code = inputValue("sourceInput");
    const chosen = inputValue("sourceLang");
    const filename = projectFiles[0]?.name ?? "pasted-code";
    const language = (chosen === "auto" ? detectLanguage(code, filename) : chosen) as SourceLanguage;
    return analyzeSource(code, language, filename, mode);
  }));
  function renderUniversal(result: UniversalScanResult): void {
    const box = $("universalResult");
    box.replaceChildren();
    const summary = el("article", "finding");
    summary.append(el("p", "",
      universalExecutiveSummary(result).join(" ")));
    summary.append(el("p", "evidence",
      `${lang === "bn" ? "Project" : "Projects"}: `
      + (result.projects.length
        ? result.projects.map((pr) =>
          `${pr.type} (${pr.evidenceFiles.join(", ")})`).join(" · ")
        : "—")));
    summary.append(el("p", "evidence",
      result.languageCoverage.map((c) =>
        `${c.language}: ${c.files} file/${c.loc} LOC/${c.findings} finding`)
        .join(" · ") || "—"));
    summary.append(el("p", "evidence",
      result.analyzers.map((a) =>
        `${a.id}: ${a.status} (${a.files} file, ${a.findings} finding`
        + `${a.reason ? `, ${a.reason}` : ""})`).join(" · ")));
    summary.append(el("p", "evidence",
      `Risk ${result.risk.score}/100 (${result.risk.level}) — `
      + result.risk.factors.map((f) =>
        `${f.factor}: ${f.points}`).join(" · ")));
    if (result.duplicates.merged) {
      summary.append(el("p", "evidence",
        `Duplicates merged: ${result.duplicates.merged} `
        + `(${result.duplicates.beforeMerge} -> `
        + `${result.duplicates.afterMerge}). `
        + result.duplicates.explanations.slice(0, 3).join(" ")));
    }
    if (result.skipped.length) {
      summary.append(el("p", "evidence",
        `Skipped: ${result.skipped.slice(0, 8)
          .map((sk) => `${sk.name} (${sk.reason})`).join(" · ")}`));
    }
    box.append(summary);
    const severity = inputValue("universalSeverity") || "ALL";
    const query = (document.getElementById("universalSearch") as HTMLInputElement | null)?.value.trim().toLowerCase() ?? "";
    const sortBy = (document.getElementById("universalSort") as HTMLSelectElement | null)?.value ?? "severity";
    const sevRank: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    const shown = result.findings
      .filter((f) => severity === "ALL" || f.severity === severity)
      .filter((f) => !query || `${f.ruleId} ${f.file} ${f.cwe ?? ""} ${f.category} ${f.analyzer}`.toLowerCase().includes(query))
      .sort((a, b) => sortBy === "file" ? a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0)
        : sortBy === "confidence" ? b.confidence - a.confidence
        : (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9) || b.confidence - a.confidence)
      .slice(0, 100);
    for (const f of shown) {
      const card = el("article", "finding");
      const top = el("div", "finding-top");
      top.append(el("span", `sev sev-${f.severity.toLowerCase()}`,
        f.severity));
      const valKey = f.validationStatus === "CONFIRMED" ? "validationConfirmed"
        : f.validationStatus === "POTENTIAL" ? "validationPotential" : "validationObservation";
      top.append(el("span", `validation-chip validation-${f.validationStatus.toLowerCase()}`,
        `${t2(valKey, lang)} · ${f.confidence}%`));
      top.append(el("span", "finding-id",
        `${f.ruleId} · ${f.file}${f.line ? `:${f.line}${f.column ? `:${f.column}` : ""}` : ""} · `
        + `${f.analyzer} · ${f.category}`
        + `${f.cwe ? ` · ${f.cwe}` : ""}${f.owasp ? ` · ${f.owasp}` : ""}`
        + `${f.affectedResource ? ` · ${f.affectedResource}` : ""}`
        + `${f.intel?.id ? ` · ${f.intel.id}` : ""}`
        + `${f.cached ? " · cached" : ""}`));
      card.append(top);
      card.append(el("p", "evidence", f.evidence));
      card.append(el("p", "",
        lang === "bn" ? f.description.bn : f.description.en));
      card.append(el("p", "finding-remediation",
        lang === "bn" ? f.remediation.bn : f.remediation.en));
      if (f.references.length) {
        card.append(el("p", "evidence finding-refs", f.references.join(" · ")));
      }
      if (f.mergeExplanation) {
        card.append(el("p", "evidence",
          `Merged: ${f.mergeExplanation} `
          + `[${f.contributingAnalyzers.join(", ")}]`));
      }
      box.append(card);
    }
    if (result.findings.length > shown.length) {
      box.append(el("p", "note",
        `${shown.length}/${result.findings.length} `
        + (lang === "bn"
          ? "finding দেখানো হচ্ছে — পুরোটা report export-এ"
          : "findings shown — full set in report export")));
    }
  }
  $("universalSeverity").addEventListener("change", () => {
    if (universalLast) renderUniversal(universalLast);
  });
  document.getElementById("universalSearch")?.addEventListener("input", () => {
    if (universalLast) renderUniversal(universalLast);
  });
  document.getElementById("universalSort")?.addEventListener("change", () => {
    if (universalLast) renderUniversal(universalLast);
  });
  $("universalCancelBtn").addEventListener("click", () => {
    universalCancelRequested = true;
  });
  $("universalBtn").addEventListener("click", () => {
    void (async () => {
      const pasted = inputValue("sourceInput");
      const chosenLang = inputValue("sourceLang");
      const pastedLang = chosenLang === "auto"
        ? detectLanguage(pasted, "pasted-code") : chosenLang;
      const pastedExt: Record<string, string> = {
        python: "py", javascript: "js", typescript: "ts", java: "java",
        kotlin: "kt", c: "c", cpp: "cpp", rust: "rs", go: "go",
        php: "php", ruby: "rb", csharp: "cs", swift: "swift",
        dart: "dart", sql: "sql", bash: "sh",
      };
      const files = projectFiles.length ? projectFiles
        : pasted.trim()
          ? [{ name: `pasted-code.${pastedExt[pastedLang] ?? "txt"}`,
              text: pasted }]
          : [];
      if (!files.length) {
        $("universalProgress").textContent = t2("universalEmpty", lang);
        return;
      }
      universalCancelRequested = false;
      const cancelBtn = $("universalCancelBtn") as HTMLButtonElement;
      const runBtn = $("universalBtn") as HTMLButtonElement;
      cancelBtn.hidden = false;
      runBtn.disabled = true;
      try {
        const mode = inputValue("universalMode") as UniversalScanMode;
        const language = inputValue("universalLanguage").trim()
          .toLowerCase();
        universalLast = await runUniversalScan(files, {
          mode,
          directory: inputValue("universalDirectory").trim() || undefined,
          languages: language ? [language] : undefined,
          cache: universalCache,
          vulnDb: importedVulnDb,
          shouldCancel: () => universalCancelRequested,
          onProgress: (progress) => {
            $("universalProgress").textContent =
              `${progress.filesDone}/${progress.totalFiles} file · `
              + `${progress.analyzersDone}/${progress.totalAnalyzers} `
              + `analyzer · ${progress.current}`;
          },
        });
        try {
          localStorage.setItem("sp-universal-cache",
            universalCache.serialize());
        } catch { /* storage full/private: cache stays in memory */ }
        renderUniversal(universalLast);
        recordHistory("source", universalLast.findings.length);
      } catch (err) {
        $("universalProgress").textContent = errorText(err);
      } finally {
        cancelBtn.hidden = true;
        runBtn.disabled = false;
      }
    })();
  });
  const universalExport = (
    name: string, make: (r: UniversalScanResult) => string | Uint8Array,
    type: string,
  ) => () => {
    if (!universalLast) {
      $("universalProgress").textContent = t2("universalEmpty", lang);
      return;
    }
    download(name, make(universalLast), type);
  };
  $("universalJsonBtn").addEventListener("click",
    universalExport("safephone-bd-universal.json",
      universalReportJson, "application/json"));
  $("universalSarifBtn").addEventListener("click",
    universalExport("safephone-bd-universal.sarif",
      universalReportSarif, "application/json"));
  $("universalCsvBtn").addEventListener("click",
    universalExport("safephone-bd-universal.csv",
      universalReportCsv, "text/csv"));
  $("universalHtmlBtn").addEventListener("click",
    universalExport("safephone-bd-universal.html",
      universalReportHtml, "text/html"));
  $("universalPdfBtn").addEventListener("click",
    universalExport("safephone-bd-universal.pdf",
      universalReportPdf, "application/pdf"));
  $("hashBtn").addEventListener("click", (e) => void runTool("hash", e.currentTarget as HTMLButtonElement, async () => {
    const file = selectedFile("hashFile");
    if (file.size > 256 * 1024 * 1024) throw new Error("too-large");
    const buf = await file.arrayBuffer();
    const details: Record<string, string> = { file: file.name, sizeBytes: String(file.size) };
    for (const algo of ["SHA-256", "SHA-384", "SHA-512", "SHA-1"]) {
      const digest = await crypto.subtle.digest(algo, buf);
      details[algo] = [...new Uint8Array(digest)]
        .map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    const expected = inputValue("expectedHash");
    const compare = compareHash(details["SHA-256"], expected);
    if (compare !== "none") {
      details.compare = compare === "match" ? t2("hashMatch", lang)
        : compare === "mismatch" ? t2("hashMismatch", lang)
        : t2("hashMalformed", lang);
    }
    const result = makeResult("web-hash", { kind: "file", value: file.name }, [], details);
    if (compare === "mismatch") {
      result.findings.push({
        findingId: "HASH-001", scannerId: "web-hash", category: "integrity",
        severity: "HIGH", confidence: 100,
        reference: { kind: "file", value: file.name },
        evidence: "SHA-256 does not match the expected hash",
        explanation: {
          bn: "ফাইলের hash প্রত্যাশিত hash-এর সাথে মেলেনি — ফাইল বদলানো বা নষ্ট হতে পারে।",
          en: "The file hash does not match the expected hash — it may be altered or corrupted.",
        },
        remediation: {
          bn: "বিশ্বস্ত উৎস থেকে আবার ডাউনলোড করুন, ফাইলটি চালাবেন না।",
          en: "Re-download from a trusted source; do not run this file.",
        },
        engineVersion: "2.0.0", source: "web-local",
      });
      result.summary = { findingCount: 1, level: "HIGH" };
    }
    return result;
  }));
  $("metaBtn").addEventListener("click", (e) => void runTool("file", e.currentTarget as HTMLButtonElement, async () => {
    const file = selectedFile("metaFile");
    const head = new Uint8Array(await file.slice(0, 4096).arrayBuffer());
    return analyzeFileMetadata(file.name, file.size, file.type, head);
  }));
  $("passwordBtn").addEventListener("click", (e) => void runTool("password", e.currentTarget as HTMLButtonElement, async () => {
    const field = $("passwordInput") as HTMLInputElement;
    const value = field.value;
    field.value = ""; // privacy: clear immediately, never keep the password in the page
    return analyzePassword(value);
  }));
  const downloadReportJson = () => {
    download("safephone-bd-report.json", JSON.stringify({
      product: "SafePhone BD", developer: "DARK IBRAHIM", version: "2.0.0",
      generatedAt: new Date().toISOString(), results: sessionResults,
      prioritizedQueue: queueToResult(currentQueue()),
    }, null, 2), "application/json");
  };
  const downloadReportHtml = () => {
    download("safephone-bd-report.html", reportHtml(), "text/html");
  };
  $("reportJsonBtn").addEventListener("click", downloadReportJson);
  $("reportHtmlBtn").addEventListener("click", downloadReportHtml);
  $("queueJsonBtn").addEventListener("click", downloadReportJson);
  $("queueHtmlBtn").addEventListener("click", downloadReportHtml);
  $("openQueueBtn").addEventListener("click", () => showTool("priority"));
  $("openIntelBtn").addEventListener("click", () => showTool("intel"));
  $("intelImportBtn").addEventListener("click", (e) => {
    const button = e.currentTarget as HTMLButtonElement;
    const file = ($("intelFile") as HTMLInputElement).files?.[0];
    const note = $("intelImportResult");
    if (!file) { note.textContent = t2("errEmpty", lang); return; }
    button.disabled = true;
    void file.text().then((text) => {
      const expected = inputValue("intelExpectedHash").trim();
      if (expected && verifyDatasetIntegrity(text, expected) !== "match") {
        note.textContent = t2("errDatasetHash", lang);
        return;
      }
      const name = inputValue("intelName").trim() || file.name;
      const parsed = parseDataset(text, name);
      if (parsed.format === "unknown") {
        note.textContent = `${t2("errDataset", lang)} ${parsed.rejectionSamples[0] ?? ""}`;
        return;
      }
      const merge = intelStore.merge(parsed, name);
      saveIntelStore();
      renderIntelStatus();
      note.textContent =
        `${name} (${parsed.format}) v${parsed.datasetVersion}: ` +
        `+${merge.added} new, ${merge.updated} updated, ` +
        `${merge.kevEnriched} KEV-enriched, ` +
        `+${merge.indicatorsAdded} indicators, ` +
        `rejected ${parsed.rejected}, duplicates ${parsed.duplicates}, ` +
        `SHA-256 ${parsed.sha256.slice(0, 16)}…`;
    }).catch((err) => {
      note.textContent = errorText(err);
    }).finally(() => { button.disabled = false; });
  });
  $("intelLookupBtn").addEventListener("click", () => {
    const box = $("intelLookupResult");
    box.replaceChildren();
    const query = inputValue("intelLookup").trim();
    if (!query) { box.append(el("p", "note", t2("errEmpty", lang))); return; }
    const record = intelStore.lookup(query)
      ?? intelStore.search(query, 1)[0] ?? null;
    if (!record) {
      box.append(el("p", "note", t2("intelNotFound", lang)));
      return;
    }
    const card = el("article", "finding");
    const top = el("div", "finding-top");
    top.append(el("span", `sev sev-${record.severity.toLowerCase()}`, record.severity));
    top.append(el("span", "finding-id",
      record.id + (record.cvssScore !== undefined ? ` · CVSS ${record.cvssScore}` : "")
      + (record.knownExploited ? " · KEV" : "")));
    card.append(top);
    if (record.title) card.append(el("p", "", record.title));
    if (record.description) card.append(el("p", "", record.description));
    card.append(el("p", "evidence",
      `${record.source} · ${record.status}` +
      (record.cwes.length ? ` · ${record.cwes.join(", ")}` : "") +
      (record.publishedAt ? ` · published ${record.publishedAt.slice(0, 10)}` : "") +
      (record.modifiedAt ? ` · modified ${record.modifiedAt.slice(0, 10)}` : "")));
    for (const pkg of record.affected) {
      card.append(el("p", "evidence",
        `${pkg.ecosystem}/${pkg.name}: ` +
        (pkg.ranges.length
          ? pkg.ranges.map((r) =>
            `${r.introduced ? ">= " + r.introduced : ""}${r.fixed ? " < " + r.fixed : ""}${r.lastAffected ? " <= " + r.lastAffected : ""}`).join(" | ")
          : "no version range in dataset")));
    }
    box.append(card);
  });
  $("intelDomainBtn").addEventListener("click", (e) => void runTool("intel", e.currentTarget as HTMLButtonElement, async () => {
    const domain = inputValue("intelDomain").trim();
    if (!domain) throw new Error("empty");
    return correlateDomain(domain, intelStore);
  }));
  $("intelHashBtn").addEventListener("click", (e) => void runTool("intel", e.currentTarget as HTMLButtonElement, async () => {
    const hash = inputValue("intelHash").trim();
    if (!hash) throw new Error("empty");
    return correlateHash(hash, intelStore);
  }));
  $("intelCorrelateBtn").addEventListener("click", (e) => void runTool("intel", e.currentTarget as HTMLButtonElement, async () => {
    const text = inputValue("intelManifest");
    const files = text.trim()
      ? [{ name: inputValue("intelManifestName").trim() || "package.json", text }]
      : projectFiles;
    if (!files.length) throw new Error("empty");
    return correlateManifests(files, intelStore);
  }));
  $("intelManifest").addEventListener("input", renderSbomStatus);
  $("intelManifestName").addEventListener("input", renderSbomStatus);
  $("sbomCycloneDxBtn").addEventListener("click", () => {
    try {
      const sbom = generateSbom(sbomFiles(), intelStore);
      download("safephone-bd-sbom.cyclonedx.json",
        JSON.stringify(sbom.cyclonedx, null, 2), "application/json");
    } catch { $("status").textContent = t2("sbomEmpty", lang); }
  });
  $("sbomSpdxBtn").addEventListener("click", () => {
    try {
      const sbom = generateSbom(sbomFiles(), intelStore);
      download("safephone-bd-sbom.spdx.json",
        JSON.stringify(sbom.spdx, null, 2), "application/json");
    } catch { $("status").textContent = t2("sbomEmpty", lang); }
  });

  $("openApiBtn").addEventListener("click", () => showTool("api"));
  $("apiSpecFile").addEventListener("change", () => {
    const file = ($("apiSpecFile") as HTMLInputElement).files?.[0];
    if (!file) return;
    void file.text().then((text) => {
      ($("apiSpec") as HTMLTextAreaElement).value = text;
    }).catch(() => { $("status").textContent = t2("errSpec", lang); });
  });
  $("apiAnalyzeBtn").addEventListener("click", (e) =>
    void runTool("api", e.currentTarget as HTMLButtonElement, async () => {
      apiInventory = parseApiSpec(inputValue("apiSpec"));
      renderApiInventory();
      apiLastResult = analyzeApiSpec(apiInventory);
      return apiLastResult;
    }));
  $("apiDiffBtn").addEventListener("click", () => {
    const box = $("apiDiffResult");
    box.replaceChildren();
    try {
      const before = parseApiSpec(inputValue("apiSpec"));
      const after = parseApiSpec(inputValue("apiSpec2"));
      const diff = diffSpecs(before, after);
      box.append(el("p", "",
        `+${diff.added.length} added · -${diff.removed.length} removed · ` +
        `${diff.changed.length} changed`));
      const list = el("ul", "history-list");
      for (const a of diff.added) list.append(el("li", "", `+ ${a}`));
      for (const r of diff.removed) list.append(el("li", "", `- ${r}`));
      for (const c of diff.changed) {
        list.append(el("li", "", `~ ${c.endpoint}: ${c.changes.join("; ")}`));
      }
      box.append(list);
    } catch (err) { box.append(el("p", "note warn", errorText(err))); }
  });
  $("apiJwtBtn").addEventListener("click", (e) =>
    void runTool("api", e.currentTarget as HTMLButtonElement, async () => {
      const field = $("apiJwt") as HTMLInputElement;
      const token = field.value;
      field.value = ""; // token value never kept in the page
      const keyField = $("apiJwtKey") as HTMLInputElement;
      const key = keyField.value;
      keyField.value = "";
      const result = analyzeJwt(token);
      if (key) {
        const ok = await verifyJwtHs256(token, key).catch(() => false);
        if (result.details) {
          result.details.signature = ok
            ? "HS256 verified locally with supplied key"
            : "HS256 NOT verified with supplied key";
        }
      }
      apiLastResult = result;
      return result;
    }));
  $("apiGraphqlBtn").addEventListener("click", (e) =>
    void runTool("api", e.currentTarget as HTMLButtonElement, async () => {
      apiLastResult = analyzeGraphql(inputValue("apiGraphql"));
      return apiLastResult;
    }));
  $("apiInspectBtn").addEventListener("click", (e) =>
    void runTool("api", e.currentTarget as HTMLButtonElement, async () => {
      apiLastResult = inspectResponse(
        inputValue("apiRespHeaders"), inputValue("apiRespBody"), apiInventory ?? undefined);
      return apiLastResult;
    }));
  $("apiCollectionBtn").addEventListener("click", () => {
    if (!apiInventory) { $("status").textContent = t2("apiEmpty", lang); return; }
    download("safephone-bd-api-collection.json", JSON.stringify(
      exportPostmanCollection(apiInventory, inputValue("apiBaseUrl").trim() || "https://api.example.com"),
      null, 2), "application/json");
  });
  $("apiMdBtn").addEventListener("click", () => {
    if (!apiInventory || !apiLastResult) {
      $("status").textContent = t2("apiEmpty", lang); return;
    }
    download("safephone-bd-api-report.md",
      apiReportMarkdown(apiInventory, apiLastResult, lang), "text/markdown");
  });
  $("apiSendBtn").addEventListener("click", (e) => {
    const button = e.currentTarget as HTMLButtonElement;
    const box = $("apiActiveResult");
    if (!gateOnlineOperation(isOnline()).allowed) {
      box.replaceChildren(el("p", "note warn", t2("connNotChecked", lang)));
      return;
    }
    box.replaceChildren();
    if (!apiInventory) { box.append(el("p", "note warn", t2("apiEmpty", lang))); return; }
    const base = inputValue("apiBaseUrl").trim();
    const requests = buildRequests(apiInventory, base);
    const first = requests.find((r) => r.method === "GET") ?? requests[0];
    if (!first) { box.append(el("p", "note warn", t2("apiEmpty", lang))); return; }
    const allowlist = inputValue("apiAllowlist").split(/\r?\n/)
      .map((x) => x.trim()).filter(Boolean);
    button.disabled = true;
    void runActiveTest(first, {
      allowlist,
      authorized: ($("apiAuthorized") as HTMLInputElement).checked,
      destructiveAuthorized: ($("apiDestructive") as HTMLInputElement).checked,
      localTestingEnabled: ($("apiLocal") as HTMLInputElement).checked,
    }, fetch as never).then((res) => {
      const line = `${first.method} ${first.url} -> ${res.status} ` +
        `(${res.durationMs} ms user-measured)`;
      apiTestHistory.unshift(line);
      renderApiHistory();
      box.append(el("p", "", line));
      box.append(el("p", "evidence", res.bodySnippet.slice(0, 500)));
    }).catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : "blocked";
      apiTestHistory.unshift(`${first.method} ${first.url} -> ${msg}`);
      renderApiHistory();
      box.append(el("p", "note warn", msg));
    }).finally(() => { button.disabled = false; });
  });
  $("openForensicsBtn").addEventListener("click", () => showTool("forensics"));
  $("forensicsCreateCaseBtn").addEventListener("click", () => {
    try {
      const created = forensicsStore.createCase(
        inputValue("forensicsCaseName").trim() || "Untitled case");
      persistForensics();
      renderForensics();
      ($("forensicsCaseSelect") as HTMLSelectElement).value = created.id;
      renderForensics();
      $("status").textContent = "";
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("forensicsCaseSelect").addEventListener("change", renderForensics);
  $("forensicsEvidenceSelect").addEventListener("change", renderForensics);
  $("forensicsAcquireBtn").addEventListener("click", (e) =>
    void runTool("forensics", e.currentTarget as HTMLButtonElement, async () => {
      const caseId = currentForensicsCaseId();
      if (!caseId) throw new Error("unknown-case");
      const files = [...(($("forensicsFiles") as HTMLInputElement).files ?? [])];
      if (!files.length) throw new Error("empty");
      const handler = inputValue("forensicsHandler").trim() || "unknown";
      const description = inputValue("forensicsDescription").trim();
      let last: AnalysisResult | null = null;
      for (const file of files) {
        const data = new Uint8Array(await file.arrayBuffer());
        const outcome = await forensicsStore.acquire(caseId, {
          filename: file.name, data, handler, description,
          fileModifiedMs: file.lastModified || null,
        });
        last = outcome.result;
      }
      persistForensics();
      renderForensics();
      if (!last) throw new Error("empty");
      return last;
    }));
  $("forensicsVerifyBtn").addEventListener("click", (e) =>
    void runTool("forensics", e.currentTarget as HTMLButtonElement, async () => {
      const file = selectedFile("forensicsVerifyFile");
      const data = new Uint8Array(await file.arrayBuffer());
      const outcome = forensicsStore.verifyEvidence(
        currentForensicsCaseId(), currentForensicsEvidenceId(), data,
        inputValue("forensicsHandler").trim() || "unknown");
      persistForensics();
      renderForensics();
      return outcome.result;
    }));
  $("forensicsAddNoteBtn").addEventListener("click", () => {
    try {
      forensicsStore.addNote(currentForensicsCaseId(),
        currentForensicsEvidenceId(),
        inputValue("forensicsHandler").trim() || "unknown",
        inputValue("forensicsNoteInput").trim());
      ($("forensicsNoteInput") as HTMLInputElement).value = "";
      persistForensics();
      renderForensics();
      $("status").textContent = "";
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("forensicsTransferBtn").addEventListener("click", () => {
    try {
      forensicsStore.transfer(currentForensicsCaseId(),
        currentForensicsEvidenceId(),
        inputValue("forensicsHandler").trim() || "unknown",
        inputValue("forensicsTransferInput").trim());
      persistForensics();
      renderForensics();
      $("status").textContent = "";
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("forensicsManifestBtn").addEventListener("click", () => {
    try {
      const manifest = forensicsStore.hashManifest(currentForensicsCaseId());
      download("safephone-bd-hash-manifest.txt", manifest.text, "text/plain");
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("forensicsMdBtn").addEventListener("click", () => {
    try {
      download("safephone-bd-forensics-report.md",
        forensicsStore.reportMarkdown(currentForensicsCaseId()),
        "text/markdown");
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("forensicsJsonBtn").addEventListener("click", () => {
    try {
      download("safephone-bd-forensics-report.json",
        forensicsStore.reportJson(currentForensicsCaseId()),
        "application/json");
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("openSupplyBtn").addEventListener("click", () => showTool("supply"));
  $("supplyAnalyzeBtn").addEventListener("click", (e) =>
    void runTool("supply", e.currentTarget as HTMLButtonElement, async () => {
      const files: SourceFileInput[] = [];
      const chosen = ($("supplyFiles") as HTMLInputElement).files;
      if (chosen) {
        for (const file of Array.from(chosen)) {
          files.push({ name: file.name, text: await file.text() });
        }
      }
      const paste = inputValue("supplyPaste");
      if (paste.trim()) {
        files.push({
          name: inputValue("supplyPasteName").trim() || "package-lock.json",
          text: paste,
        });
      }
      if (!files.length) throw new Error("empty");
      supplyAnalysis = analyzeSupplyChain(files, intelStore, supplySnapshot ?? undefined);
      renderSupply();
      return supplyAnalysis.result;
    }));
  $("supplySnapshotBtn").addEventListener("click", () => {
    if (!supplyAnalysis) {
      $("status").textContent = t2("supplyEmpty", lang);
      return;
    }
    supplySnapshot = supplyAnalysis.inventory.components;
    renderSupply();
  });
  const supplyDownload = (kind: string) => {
    if (!supplyAnalysis) {
      $("status").textContent = t2("supplyEmpty", lang);
      return;
    }
    const { inventory, matches } = supplyAnalysis;
    if (kind === "csv") {
      download("safephone-bd-inventory.csv",
        inventoryCsv(inventory.components), "text/csv");
    } else if (kind === "md") {
      download("safephone-bd-supply-chain-report.md",
        supplyReportMarkdown(supplyAnalysis), "text/markdown");
    } else if (kind === "json") {
      download("safephone-bd-supply-chain-report.json", JSON.stringify({
        result: supplyAnalysis.result,
        components: inventory.components,
      }, null, 2), "application/json");
    } else {
      const sbom = generateSupplySbom(inventory.components, matches, {
        datasetLabel: supplyAnalysis.result.details?.datasets,
      });
      download(
        kind === "cyclonedx"
          ? "safephone-bd-sbom.cyclonedx.json" : "safephone-bd-sbom.spdx.json",
        JSON.stringify(kind === "cyclonedx" ? sbom.cyclonedx : sbom.spdx, null, 2),
        "application/json");
    }
  };
  $("supplyCycloneDxBtn").addEventListener("click", () => supplyDownload("cyclonedx"));
  $("supplySpdxBtn").addEventListener("click", () => supplyDownload("spdx"));
  $("supplyCsvBtn").addEventListener("click", () => supplyDownload("csv"));
  $("supplyMdBtn").addEventListener("click", () => supplyDownload("md"));
  $("supplyJsonBtn").addEventListener("click", () => supplyDownload("json"));

  $("openPluginsBtn").addEventListener("click", () => showTool("plugins"));
  $("pluginCancelBtn").addEventListener("click", () => pluginRunCancel?.());
  $("pluginReviewBtn").addEventListener("click", () => {
    void readReviewedPackage().catch((err: unknown) => {
      $("status").textContent = errorText(err);
    });
  });
  $("pluginInstallBtn").addEventListener("click", () => {
    void (async () => {
      try {
        if (!reviewedPackage) await readReviewedPackage();
        if (!reviewedPackage) throw new Error("plugin-invalid");
        const confirmed = ($("pluginConfirm") as HTMLInputElement).checked;
        const { pkg, signature } = reviewedPackage;
        if (pluginStore.get(pkg.manifest.id)) {
          pluginStore.update(pkg, {
            permissionReviewConfirmed: confirmed, signatureStatus: signature,
          });
        } else {
          pluginStore.install(pkg, {
            permissionReviewConfirmed: confirmed, signatureStatus: signature,
          });
        }
        reviewedPackage = null;
        ($("pluginConfirm") as HTMLInputElement).checked = false;
        persistPlugins();
        renderPlugins();
        $("status").textContent = "";
      } catch (err) {
        $("status").textContent = errorText(err);
      }
    })();
  });
  $("pluginRunBtn").addEventListener("click", (e) =>
    void runTool("plugins", e.currentTarget as HTMLButtonElement, async () => {
      const id = inputValue("pluginSelect");
      const record = pluginStore.get(id);
      if (!record || !record.enabled) throw new Error("plugin-not-installed");
      const input = {
        text: inputValue("pluginInput"),
        config: {
          fileName: inputValue("pluginFileName").trim(),
          expectedHash: inputValue("pluginExpected").trim(),
        },
      };
      if (record.source === "first-party") {
        const { result } = await runFirstPartyPlugin(id, input);
        return result;
      }
      if (!record.code) throw new Error("plugin-invalid");
      const handle = runPluginPackage(
        { manifest: record.manifest, code: record.code }, input,
        { storage: pluginStorage() },
      );
      pluginRunCancel = handle.cancel;
      try {
        const { result } = await handle.promise;
        return result;
      } finally {
        pluginRunCancel = null;
      }
    }));
  $("openRiskBtn").addEventListener("click", () => showTool("risk"));
  $("riskRole").addEventListener("change", () => {
    riskRole = ($("riskRole") as HTMLSelectElement).value as Role;
    try { localStorage.setItem("sp-risk-role", riskRole); } catch { /* ignore */ }
    renderRisk();
  });
  $("riskImportSessionBtn").addEventListener("click", () => riskAction(() => {
    const assetId = ($("riskAssetForImport") as HTMLSelectElement).value || undefined;
    const result = riskStore.ingest(riskRole, sessionResults,
      { assetId, sourceLabel: "session" });
    return `+${result.added} new, ${result.duplicates} duplicate, ${result.rejected} rejected`;
  }));
  $("riskImportBtn").addEventListener("click", () => riskAction(() => {
    const assetId = ($("riskAssetForImport") as HTMLSelectElement).value || undefined;
    const result = riskStore.importJson(riskRole,
      ($("riskImportText") as HTMLTextAreaElement).value,
      { assetId, sourceLabel: "json-import" });
    return `+${result.added} new, ${result.duplicates} duplicate, ${result.rejected} rejected`;
  }));
  $("riskAddAssetBtn").addEventListener("click", () => riskAction(() => {
    const asset = riskStore.addAsset(riskRole, {
      name: ($("riskAssetName") as HTMLInputElement).value,
      type: ($("riskAssetType") as HTMLSelectElement).value as AssetType,
      owner: ($("riskAssetOwner") as HTMLInputElement).value,
      environment: ($("riskAssetEnv") as HTMLInputElement).value,
      importance: ($("riskAssetImportance") as HTMLSelectElement).value as Importance,
      exposure: ($("riskAssetExposure") as HTMLSelectElement).value as Exposure,
    });
    return asset.name;
  }));
  $("riskFramework").addEventListener("change", renderRisk);
  $("riskAssessBtn").addEventListener("click", () => riskAction(() => {
    const record = riskStore.assessControl(riskRole, {
      controlId: ($("riskControlId") as HTMLInputElement).value.trim(),
      status: ($("riskAssessStatus") as HTMLSelectElement).value as ManualAssessment["status"],
      evidence: ($("riskEvidence") as HTMLInputElement).value,
    });
    return `${record.controlId}: ${record.status}`;
  }));
  $("riskSavePoliciesBtn").addEventListener("click", () => riskAction(() => {
    riskStore.updatePolicies(riskRole, {
      slaDays: {
        ...riskStore.policies.slaDays,
        CRITICAL: Number(($("riskSlaCritical") as HTMLInputElement).value),
        HIGH: Number(($("riskSlaHigh") as HTMLInputElement).value),
      },
      retentionDays: Number(($("riskRetention") as HTMLInputElement).value),
    });
    return "policies saved";
  }));
  $("riskSnapshotBtn").addEventListener("click", () => riskAction(() => {
    const snap = riskStore.takeSnapshot(riskRole);
    return `snapshot: ${snap.totalEntries} entries`;
  }));
  $("riskReportMdBtn").addEventListener("click", () => {
    const kind = ($("riskReportKind") as HTMLSelectElement).value as RiskReportKind;
    download(`safephone-bd-risk-${kind}-report.md`,
      riskReportMarkdown(riskStore, kind), "text/markdown");
  });
  $("riskReportJsonBtn").addEventListener("click", () => {
    const kind = ($("riskReportKind") as HTMLSelectElement).value as RiskReportKind;
    download(`safephone-bd-risk-${kind}-report.json`,
      JSON.stringify(riskReportData(riskStore, kind), null, 2),
      "application/json");
  });
  $("openResearchBtn").addEventListener("click", () => showTool("research"));
  $("researchProjectSelect").addEventListener("change", renderResearch);
  $("researchCreateProjectBtn").addEventListener("click", () =>
    researchAction(() => {
      const project = researchStore.createProject(riskRole,
        inputValue("researchProjectName"), inputValue("researchProjectDesc"));
      renderResearch();
      ($("researchProjectSelect") as HTMLSelectElement).value = project.id;
      return project.name;
    }));
  $("researchSaveRuleBtn").addEventListener("click", () =>
    researchAction(() => {
      const parsed = JSON.parse(inputValue("researchRuleJson")) as
        Record<string, unknown>;
      const rule = researchStore.upsertRule(riskRole,
        currentResearchProjectId(), parsed);
      return `${rule.id} v${rule.version}`;
    }));
  $("researchRunRulesBtn").addEventListener("click", (e) =>
    void runTool("research", e.currentTarget as HTMLButtonElement, async () => {
      const project = researchStore.project(currentResearchProjectId());
      return runRules(project.rules, {
        kind: inputValue("researchSampleKind") as SampleKind,
        text: inputValue("researchSample"),
      }, project.suppressions);
    }));
  $("researchExportPackBtn").addEventListener("click", () => {
    try {
      const project = researchStore.project(currentResearchProjectId());
      download("safephone-bd-rule-pack.json",
        JSON.stringify(exportRulePack(project.rules), null, 2),
        "application/json");
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("researchImportPackBtn").addEventListener("click", () =>
    researchAction(() => {
      const result = researchStore.importPack(riskRole,
        currentResearchProjectId(), inputValue("researchImportPack"));
      return `${result.imported} imported, ${result.rejected} rejected, `
        + `integrity ${result.integrity}`;
    }));
  $("researchAddVulnBtn").addEventListener("click", () =>
    researchAction(() => {
      const record = researchStore.addVuln(riskRole,
        currentResearchProjectId(), {
          product: inputValue("researchVulnProduct"),
          affectedVersion: inputValue("researchVulnVersion"),
          category: inputValue("researchVulnCategory"),
          description: inputValue("researchVulnDesc"),
          evidence: "", reproductionStatus: "not-attempted", impact: "",
          cwe: inputValue("researchVulnCwe") || undefined,
          cveId: inputValue("researchVulnCve") || undefined,
          remediation: "", disclosureStatus: "private",
        }, intelStore);
      return `${record.id} cve=${record.cveStatus}`;
    }));
  $("researchAddNoteBtn").addEventListener("click", () =>
    researchAction(() => researchStore.addNote(riskRole,
      currentResearchProjectId(), inputValue("researchNoteTitle"),
      inputValue("researchNoteBody")).title));
  $("researchAddEvidenceBtn").addEventListener("click", () =>
    researchAction(() => {
      const item = researchStore.addEvidence(riskRole,
        currentResearchProjectId(), inputValue("researchEvidenceLabel"),
        inputValue("researchEvidenceContent"));
      return `${item.label} sha256 ${item.sha256.slice(0, 16)}…`;
    }));
  $("researchSnapshotBtn").addEventListener("click", () =>
    researchAction(() => {
      const findings = sessionResults.flatMap((r) => r.findings);
      const snap = researchStore.addSnapshot(riskRole,
        currentResearchProjectId(),
        inputValue("researchSnapshotLabel") || "session", "session", findings);
      return `${snap.label}: ${snap.findings.length} findings`;
    }));
  $("researchCompareBtn").addEventListener("click", () =>
    researchAction(() => {
      const snaps = researchStore.project(currentResearchProjectId()).snapshots;
      if (snaps.length < 2) return "need at least two snapshots";
      const diff = compareSnapshots(snaps[snaps.length - 2],
        snaps[snaps.length - 1], snaps[snaps.length - 3]);
      return `new ${diff.newFindings.length}, fixed ${diff.fixedFindings.length}, `
        + `still open ${diff.stillOpen.length}, `
        + `reintroduced ${diff.reintroduced.length}`;
    }));
  $("researchAddBaselineBtn").addEventListener("click", () =>
    researchAction(() => researchStore.addBaseline(riskRole,
      currentResearchProjectId(), {
        label: inputValue("researchBaselineLabel") || "baseline",
        targetType: "config", target: "manual",
        items: parseBaselineItems(inputValue("researchBaselineItems")),
        findings: sessionResults.flatMap((r) => r.findings),
      }).label));
  $("researchDriftBtn").addEventListener("click", () =>
    researchAction(() => {
      const project = researchStore.project(currentResearchProjectId());
      const baseline = project.baselines[project.baselines.length - 1];
      if (!baseline) return "no baseline yet";
      const drift = baselineDrift(baseline,
        parseBaselineItems(inputValue("researchBaselineItems")),
        sessionResults.flatMap((r) => r.findings));
      return `added ${drift.addedItems.length}, removed `
        + `${drift.removedItems.length}, changed ${drift.changedItems.length}, `
        + `new findings ${drift.findings.newFindings.length}`;
    }));
  $("researchQueueJobBtn").addEventListener("click", () => {
    try {
      const job = researchStore.queueJob(riskRole,
        currentResearchProjectId(),
        inputValue("researchJobKind") as AutomationKind,
        inputValue("researchSample"));
      persistResearch();
      renderResearch();
      void researchStore.runJob(job.id, intelStore).then(() => {
        persistResearch();
        renderResearch();
      });
    } catch (err) {
      $("researchActionResult").textContent =
        `${t2("errResearch", lang)} ${err instanceof Error ? err.message : ""}`;
    }
  });
  $("researchReportMdBtn").addEventListener("click", () => {
    try {
      const kind = inputValue("researchReportKind") as ResearchReportKind;
      download(`safephone-bd-research-${kind}-report.md`,
        researchReportMarkdown(researchStore, currentResearchProjectId(),
          kind, intelStore), "text/markdown");
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("researchReportJsonBtn").addEventListener("click", () => {
    try {
      const kind = inputValue("researchReportKind") as ResearchReportKind;
      download(`safephone-bd-research-${kind}-report.json`,
        JSON.stringify(researchReportData(researchStore,
          currentResearchProjectId(), kind, intelStore), null, 2),
        "application/json");
    } catch (err) { $("status").textContent = errorText(err); }
  });

  $("openSocBtn").addEventListener("click", () => showTool("soc"));
  $("socRole").addEventListener("change", () => {
    socRole = ($("socRole") as HTMLSelectElement).value as SocRole;
    try { localStorage.setItem("sp-soc-role", socRole); } catch { /* ignore */ }
    renderSoc();
  });
  $("socIngestSessionBtn").addEventListener("click", () =>
    socAction(() => {
      const r = socStore.ingestFindings(socRole, sessionResults);
      return `added ${r.added}, duplicates ${r.duplicates}, `
        + `rejected ${r.rejected}, alerts +${r.alertsCreated}`;
    }));
  $("socImportBtn").addEventListener("click", () => socAction(() => {
    const r = socStore.importJson(socRole, inputValue("socImportText"));
    return `added ${r.added}, duplicates ${r.duplicates}, `
      + `rejected ${r.rejected}, alerts +${r.alertsCreated}`;
  }));
  $("socAddEventBtn").addEventListener("click", () => socAction(() => {
    const event = socStore.addManualEvent(socRole, {
      title: inputValue("socEventTitle"),
      type: inputValue("socEventType") || "manual",
      severity: inputValue("socEventSeverity"),
      sourceModule: "manual-entry",
      assetLabel: inputValue("socEventAsset") || undefined,
      confidence: 50,
    });
    return `${event.id} added`;
  }));
  $("socCorrelateBtn").addEventListener("click", () => socAction(() => {
    const created = socStore.correlate(socRole);
    return `${created.length} new correlation group(s)`;
  }));
  $("socCreateIncidentBtn").addEventListener("click", () =>
    socAction(() => {
      const incident = socStore.createIncident(socRole, {
        title: inputValue("socIncidentTitle"),
        description: inputValue("socIncidentDesc"),
      });
      return `${incident.id} created`;
    }));
  $("socAddNoteBtn").addEventListener("click", () => socAction(() => {
    socStore.addIncidentNote(socRole, currentSocIncidentId(),
      inputValue("socIncidentNote"));
    return "note added";
  }));
  $("socAdvanceIncidentBtn").addEventListener("click", () =>
    socAction(() => {
      const incident = socStore.incident(currentSocIncidentId());
      if (!incident) throw new Error("unknown-incident");
      const idx = SOC_INCIDENT_FLOW.indexOf(incident.status);
      const next = incident.status === "closed"
        ? "investigation" : SOC_INCIDENT_FLOW[idx + 1];
      if (!next) throw new Error("no-next-stage");
      socStore.transitionIncident(socRole, incident.id, next,
        inputValue("socIncidentNote"));
      return `${incident.id} -> ${next}`;
    }));
  $("socLinkEvidenceBtn").addEventListener("click", () =>
    socAction(() => {
      const link = socStore.linkEvidence(socRole,
        currentSocIncidentId(), {
          evidenceId: inputValue("socEvidenceId"),
          sha256: inputValue("socEvidenceHash"),
          custodyRef: inputValue("socEvidenceCustody") || undefined,
        });
      return `${link.evidenceId} linked`;
    }));
  $("socStartPlaybookBtn").addEventListener("click", () =>
    socAction(() => {
      const run = socStore.startPlaybook(socRole,
        currentSocIncidentId(), inputValue("socPlaybookSelect"));
      return `${run.id} started`;
    }));
  $("socMarkReadBtn").addEventListener("click", () => socAction(() =>
    `${socStore.markNotificationsRead(socRole)} marked read`));
  $("socReportMdBtn").addEventListener("click", () => {
    try {
      const kind = inputValue("socReportKind") as SocReportKind;
      download(`safephone-bd-soc-${kind}-report.md`,
        socReportMarkdown(socStore, kind,
          { incidentId: currentSocIncidentId() || undefined }),
        "text/markdown");
    } catch (err) { $("status").textContent = errorText(err); }
  });
  $("socReportJsonBtn").addEventListener("click", () => {
    try {
      const kind = inputValue("socReportKind") as SocReportKind;
      download(`safephone-bd-soc-${kind}-report.json`,
        JSON.stringify(socReportData(socStore, kind,
          { incidentId: currentSocIncidentId() || undefined }), null, 2),
        "application/json");
    } catch (err) { $("status").textContent = errorText(err); }
  });

  $("openIdentityBtn").addEventListener("click",
    () => showTool("identity"));
  $("identityEnableBtn").addEventListener("click", () => {
    void identityAction(async () => {
      const user = await identityStore.enableIdentity(
        inputValue("identityUsername"),
        inputValue("identityPassword"));
      const login = await identityStore.login(user.username,
        inputValue("identityPassword"),
        { deviceLabel: inputValue("identityDeviceLabel")
          || "this device" });
      identityToken = login.token;
      return `identity enabled; signed in as ${user.username}`;
    });
  });
  $("identityLoginBtn").addEventListener("click", () => {
    void identityAction(async () => {
      const login = await identityStore.login(
        inputValue("identityUsername"),
        inputValue("identityPassword"), {
          totpCode: inputValue("identityTotpCode") || undefined,
          recoveryCode: inputValue("identityRecoveryCode")
            || undefined,
          deviceLabel: inputValue("identityDeviceLabel")
            || "this device",
        });
      identityToken = login.token;
      return `signed in as ${login.session.username}`
        + (login.session.flags.length
          ? ` (${login.session.flags.join("; ")})` : "");
    });
  });
  $("identityLogoutBtn").addEventListener("click", () => {
    void identityAction(() => {
      identityStore.logout(identityToken);
      identityToken = "";
      return "signed out";
    });
  });
  $("identityStepUpBtn").addEventListener("click", () => {
    void identityAction(async () => {
      await identityStore.stepUp(identityToken, {
        password: inputValue("identityPassword") || undefined,
        totpCode: inputValue("identityTotpCode") || undefined,
        recoveryCode: inputValue("identityRecoveryCode") || undefined,
      });
      return "step-up verified";
    });
  });
  $("identityCreateUserBtn").addEventListener("click", () => {
    void identityAction(async () => {
      const user = await identityStore.createUser(identityToken, {
        username: inputValue("identityNewUsername"),
        password: inputValue("identityNewPassword"),
        role: inputValue("identityRole") as IdentityRole,
        scopes: inputValue("identityScopes").split(",")
          .map((x) => x.trim()).filter(Boolean),
      });
      return `user ${user.username} created (${user.role})`;
    });
  });
  $("identityMfaBeginBtn").addEventListener("click", () => {
    void identityAction(() => {
      const enrollment = identityStore.beginTotpEnrollment(
        identityToken);
      const box = $("identityMfaSecret");
      box.replaceChildren();
      box.append(el("p", "note",
        "Add this secret to your authenticator app, then confirm "
        + "with a code. MFA is NOT on until confirmation succeeds."));
      box.append(el("p", "", enrollment.secretBase32));
      box.append(el("p", "note", enrollment.otpauthUri));
      return "enrollment started (not enabled yet)";
    });
  });
  $("identityMfaConfirmBtn").addEventListener("click", () => {
    void identityAction(async () => {
      const result = await identityStore.confirmTotpEnrollment(
        identityToken, inputValue("identityTotpCode"));
      const box = $("identityMfaSecret");
      box.replaceChildren();
      box.append(el("p", "note",
        "MFA enabled. Save these recovery codes now — shown once, "
        + "stored only as hashes:"));
      for (const code of result.recoveryCodes) {
        box.append(el("p", "", code));
      }
      return "MFA enabled";
    });
  });
  $("identityMfaDisableBtn").addEventListener("click", () => {
    void identityAction(async () => {
      await identityStore.disableMfa(identityToken, {
        totpCode: inputValue("identityTotpCode") || undefined,
        recoveryCode: inputValue("identityRecoveryCode") || undefined,
      });
      return "MFA disabled";
    });
  });
  $("identityRecoveryRegenBtn").addEventListener("click", () => {
    void identityAction(() => {
      const codes = identityStore.regenerateRecoveryCodes(
        identityToken);
      const box = $("identityMfaSecret");
      box.replaceChildren();
      box.append(el("p", "note",
        "New recovery codes — shown once, old codes no longer work:"));
      for (const code of codes) box.append(el("p", "", code));
      return "recovery codes regenerated";
    });
  });
  $("identityRegisterDeviceBtn").addEventListener("click", () => {
    void identityAction(() => {
      const caps = identityCapabilities();
      const device = identityStore.registerDevice(identityToken,
        inputValue("identityDeviceLabel") || "this device", [
          { name: "app-version", value: "2.0.0", kind: "verified" },
          { name: "secure-context",
            value: String(caps.secureContext), kind: "verified" },
          { name: "webcrypto", value: String(caps.webCrypto),
            kind: "verified" },
          { name: "webauthn-api",
            value: String(caps.passkeyApiPresent),
            kind: "heuristic" },
        ]);
      return `device ${device.id} registered`;
    });
  });
  $("identityCheckPolicyBtn").addEventListener("click", () => {
    void identityAction(() => {
      const decision = identityStore.authorize(identityToken,
        inputValue("identityAction") as IdentityAction, {
          resourceScope: inputValue("identityResourceScope")
            || undefined,
        });
      return `${decision.action}: `
        + `${decision.allowed ? "ALLOW" : "DENY"} — `
        + decision.reasons.join("; ");
    });
  });
  $("identityCreateApiKeyBtn").addEventListener("click", () => {
    void identityAction(() => {
      const created = identityStore.createApiKey(identityToken, {
        label: inputValue("identityApiKeyLabel"),
        scopes: inputValue("identityScopes").split(",")
          .map((x) => x.trim()).filter(Boolean),
      });
      return `API key (shown once): ${created.key}`;
    });
  });
  $("identityReportMdBtn").addEventListener("click", () => {
    download("safephone-bd-identity-report.md",
      identityReportMarkdown(identityStore), "text/markdown");
  });
  $("identityReportJsonBtn").addEventListener("click", () => {
    download("safephone-bd-identity-report.json",
      JSON.stringify(identityReportData(identityStore), null, 2),
      "application/json");
  });
  $("openCryptoBtn").addEventListener("click",
    () => showTool("crypto"));
  $("cryptoGenEncKeyBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const record = await cryptoStore.generateEncryptionKey(
        inputValue("cryptoKeyLabel"));
      ($("cryptoKeyId") as HTMLInputElement).value = record.id;
      return `encryption key created: ${record.id}`;
    });
  });
  $("cryptoGenSignKeyBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const record = await cryptoStore.generateSigningKey(
        inputValue("cryptoKeyLabel"));
      ($("cryptoKeyId") as HTMLInputElement).value = record.id;
      return `signing key created: ${record.id} `
        + `fingerprint ${record.fingerprint?.slice(0, 16)}…`;
    });
  });
  $("cryptoGenEdKeyBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const record = await cryptoStore.generateSigningKey(
        inputValue("cryptoKeyLabel"), { algorithm: "Ed25519" });
      ($("cryptoKeyId") as HTMLInputElement).value = record.id;
      return `Ed25519 signing key created: ${record.id}`;
    });
  });
  $("cryptoEncryptKeyBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const env = await cryptoStore.encryptWithKey(
        inputValue("cryptoKeyId").trim(),
        inputValue("cryptoPlaintext"));
      ($("cryptoEnvelope") as HTMLTextAreaElement).value =
        JSON.stringify(env, null, 2);
      return "encrypted with key (AES-256-GCM)";
    });
  });
  $("cryptoEncryptPasswordBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const env = await passwordEncrypt(
        inputValue("cryptoPassword"), inputValue("cryptoPlaintext"));
      ($("cryptoEnvelope") as HTMLTextAreaElement).value =
        JSON.stringify(env, null, 2);
      return "encrypted with password (PBKDF2 + AES-256-GCM)";
    });
  });
  $("cryptoDecryptBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const env = parseEnvelope(inputValue("cryptoEnvelope"));
      const plain = env.kdf
        ? await passwordDecrypt(inputValue("cryptoPassword"), env)
        : await cryptoStore.decryptWithKey(env.keyId, env);
      ($("cryptoPlaintext") as HTMLTextAreaElement).value = plain;
      return "decrypted";
    });
  });
  $("cryptoHashBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const text = inputValue("cryptoPlaintext");
      cryptoList("cryptoHashResult", [
        `SHA-256: ${await hashText("SHA-256", text)}`,
        `SHA-512: ${await hashText("SHA-512", text)}`,
      ]);
      return "hash computed";
    });
  });
  $("cryptoSignManifestBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const keyId = inputValue("cryptoKeyId").trim();
      const text = inputValue("cryptoManifest");
      let signed;
      try {
        signed = await signEvidenceManifest(cryptoStore, keyId, text);
      } catch {
        signed = await signManifest(cryptoStore, keyId,
          JSON.parse(text) as Record<string, unknown>);
      }
      ($("cryptoManifest") as HTMLTextAreaElement).value =
        JSON.stringify(signed, null, 2);
      return "manifest signed";
    });
  });
  $("cryptoSignSumsBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const signed = await signReleaseManifest(cryptoStore,
        inputValue("cryptoKeyId").trim(),
        inputValue("cryptoManifest"));
      ($("cryptoManifest") as HTMLTextAreaElement).value =
        JSON.stringify(signed, null, 2);
      return "release hash manifest signed";
    });
  });
  $("cryptoVerifyManifestBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const verdict = await verifySignedManifest(
        JSON.parse(inputValue("cryptoManifest")), cryptoStore);
      return `valid=${verdict.mathematicallyValid} `
        + `trusted=${verdict.keyTrusted} (${verdict.reason})`;
    });
  });
  $("cryptoVerifyPluginBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const manifest = JSON.parse(inputValue("cryptoManifest")) as {
        signature?: string; publicKey?: string;
      };
      if (!manifest.signature || !manifest.publicKey) {
        return "plugin manifest is unsigned";
      }
      const verdict = await verifyPluginSignature({
        payload: canonicalSignaturePayload(
          manifest as never),
        publicKey: manifest.publicKey,
        signature: manifest.signature,
        store: cryptoStore,
      });
      return `plugin signature ${verdict.status} `
        + `trusted=${verdict.keyTrusted} (${verdict.reason})`;
    });
  });
  $("cryptoAuditBtn").addEventListener("click", () => {
    void cryptoAction(() => {
      const findings = [
        ...auditCryptoCode(inputValue("cryptoAuditInput")),
        ...auditKeyRegistry(cryptoStore),
      ];
      cryptoList("cryptoAuditResult", findings.length
        ? findings.map((f) =>
          `${f.ruleId} ${f.severity}/${f.confidence} `
          + `${f.line ? `line ${f.line} ` : ""}${f.evidence} — `
          + f.remediation)
        : ["no crypto audit findings"]);
      return `crypto audit: ${findings.length} finding(s)`;
    });
  });
  $("cryptoBenchBtn").addEventListener("click", () => {
    void cryptoAction(async () => {
      const results = await benchmarkCrypto();
      cryptoList("cryptoBenchResult", results.map((r) =>
        `${r.operation} (${r.detail}): ${r.milliseconds} ms `
        + "(measured on this device)"));
      return "benchmark complete (this device only)";
    });
  });
  $("cryptoReportMdBtn").addEventListener("click", () => {
    download("safephone-bd-crypto-report.md",
      cryptoReportMarkdown(cryptoStore), "text/markdown");
  });
  $("cryptoReportJsonBtn").addEventListener("click", () => {
    download("safephone-bd-crypto-report.json",
      JSON.stringify(cryptoReportData(cryptoStore), null, 2),
      "application/json");
  });
  $("openNetworkBtn").addEventListener("click",
    () => showTool("network"));
  $("networkAddAssetBtn").addEventListener("click", () => {
    networkAction(() => {
      const asset = networkStore.addAsset({
        host: inputValue("networkAssetHost"),
        owner: inputValue("networkAssetOwner"),
        exposure: inputValue("networkAssetExposure") as never,
        services: inputValue("networkAssetServices").split(",")
          .map((x) => x.trim()).filter(Boolean),
      });
      return `asset added: ${asset.host}`;
    });
  });
  $("networkImportBtn").addEventListener("click", () => {
    networkAction(() => {
      const res = networkStore.importAssets(inputValue("networkImport"));
      return `imported ${res.added}, skipped ${res.skipped}`;
    });
  });
  $("networkDnsBtn").addEventListener("click", () => {
    networkAction(() => {
      const text = inputValue("networkDnsInput");
      const domain = inputValue("networkDnsDomain");
      const parsed = parseDnsRecords(text);
      const zone = analyzeDnsZone(parsed.records, domain);
      const resolver = analyzeResolverConfig(text);
      return networkRecord("web-network-dns", domain || "dns-records",
        [...zone.findings, ...resolver],
        { ...zone.details, malformed: String(parsed.malformed) });
    });
  });
  $("networkTlsBtn").addEventListener("click", () => {
    networkAction(() => {
      const host = inputValue("networkTlsHost");
      const res = analyzeTlsCertificates(inputValue("networkTlsInput"), host);
      return networkRecord("web-network-tls", host || "certificate",
        res.findings, res.details);
    });
  });
  $("networkConfigBtn").addEventListener("click", () => {
    networkAction(() => {
      const text = inputValue("networkConfigInput");
      return networkRecord("web-network-config", "network-config",
        [...analyzeNetworkConfig(text), ...analyzeTlsConfig(text)]);
    });
  });
  $("networkPolicyBtn").addEventListener("click", () => {
    networkAction(() => {
      const decision = simulateNetworkPolicy({
        role: "analyst", action: "evidence.access",
        resourceSensitivity: "high", deviceTrust: "unknown",
        sessionAgeMinutes: 30, mfaVerified: false,
        zone: "untrusted", assetExposure: "internet",
      });
      const box = $("networkPolicyResult");
      box.replaceChildren(el("p", "",
        `simulation: ${decision.decision} — ${decision.reasons.join("; ")}`));
      return `policy simulation: ${decision.decision} (simulation only)`;
    });
  });
  $("networkAuthBtn").addEventListener("click", () => {
    networkAction(() => {
      const record = networkStore.addAuthorization({
        target: inputValue("networkAssetHost"),
        authorizedBy: inputValue("networkAuthBy"),
        scope: "passive assessment",
      });
      return `authorization recorded for ${record.target} until ${record.expiresAt}`;
    });
  });
  $("networkCheckBtn").addEventListener("click", () => {
    networkAction(() => {
      const check = networkStore.checkAssessmentTarget(
        inputValue("networkAssetHost"));
      return check.allowed
        ? `target allowed: ${check.safety.host}`
        : `target blocked: ${check.reasons.join("; ")}`;
    });
  });
  $("networkReportMdBtn").addEventListener("click", () => {
    download("safephone-bd-network-report.md",
      networkReportMarkdown(networkStore), "text/markdown");
  });
  $("networkReportJsonBtn").addEventListener("click", () => {
    download("safephone-bd-network-report.json",
      JSON.stringify(networkReportData(networkStore), null, 2),
      "application/json");
  });
  $("openMalwareBtn").addEventListener("click",
    () => showTool("malware"));
  $("malwareAnalyzeBtn").addEventListener("click", () => {
    void malwareAnalyzeAction();
  });
  $("malwareYaraExampleBtn").addEventListener("click", () => {
    ($("malwareYaraInput") as HTMLTextAreaElement).value = EXAMPLE_YARA_RULES;
    $("malwareActionResult").textContent = "example YARA-subset rules loaded";
  });
  $("malwareYaraValidateBtn").addEventListener("click", () => {
    const parsed = parseYaraSubset(inputValue("malwareYaraInput"));
    $("malwareActionResult").textContent = parsed.errors.length
      ? parsed.errors.join("; ")
      : `${parsed.rules.length} YARA-subset rule(s) valid`;
  });
  $("malwareSearchBtn").addEventListener("click", () => {
    const hits = threatHuntStore.searchIoc(inputValue("malwareSearchInput"));
    const box = $("malwareSearchResult");
    box.replaceChildren();
    if (!hits.length) {
      box.append(el("p", "note", t2("malwareEmpty", lang)));
    } else {
      for (const inv of hits) {
        box.append(el("p", "",
          `${inv.name} · ${inv.classification} · sha256 ${inv.sha256.slice(0, 16)}…`));
      }
    }
  });
  $("malwareReportMdBtn").addEventListener("click", () => {
    download("safephone-bd-malware-report.md",
      malwareReportMarkdown(threatHuntStore, lastMalwareAnalysis),
      "text/markdown");
  });
  $("openCloudBtn").addEventListener("click",
    () => showTool("cloud"));
  $("cloudAnalyzeBtn").addEventListener("click", cloudAnalyzeAction);
  $("cloudFileBtn").addEventListener("click", () => {
    void cloudFileAction();
  });
  $("cloudReportMdBtn").addEventListener("click", () => {
    download("safephone-bd-cloud-report.md",
      cloudReportMarkdown(cloudStore, lastCloudAssessment),
      "text/markdown");
  });
  $("cloudReportJsonBtn").addEventListener("click", () => {
    download("safephone-bd-cloud-report.json",
      lastCloudAssessment
        ? infraReportJson(lastCloudAssessment.name, lastCloudAssessment)
        : JSON.stringify(cloudReportData(cloudStore, lastCloudAssessment),
          null, 2),
      "application/json");
  });
  $("cloudSeverityFilter").addEventListener("change", renderCloud);
  $("cloudReportSarifBtn").addEventListener("click", () => {
    if (!lastCloudAssessment) return;
    download("safephone-bd-infra-report.sarif",
      infraReportSarif(lastCloudAssessment.name, lastCloudAssessment),
      "application/sarif+json");
  });
  $("cloudReportCsvBtn").addEventListener("click", () => {
    if (!lastCloudAssessment) return;
    download("safephone-bd-infra-report.csv",
      infraReportCsv(lastCloudAssessment), "text/csv");
  });
  $("cloudReportHtmlBtn").addEventListener("click", () => {
    if (!lastCloudAssessment) return;
    download("safephone-bd-infra-report.html",
      infraReportHtml(lastCloudAssessment.name, lastCloudAssessment),
      "text/html");
  });
  $("cloudReportPdfBtn").addEventListener("click", () => {
    if (!lastCloudAssessment) return;
    download("safephone-bd-infra-report.pdf",
      infraReportPdf(lastCloudAssessment.name, lastCloudAssessment),
      "application/pdf");
  });
  $("openAutomationBtn").addEventListener("click",
    () => showTool("automation"));
  $("automationRunBtn").addEventListener("click", () => {
    void automationRunAction(false);
  });
  $("automationQueueBtn").addEventListener("click", () => {
    void automationRunAction(true);
  });
  $("automationAddStepBtn").addEventListener("click", () => {
    const action = inputValue("automationBuilderAction");
    const stepId = `step-${automationBuilderSteps.length + 1}`;
    const prev = automationBuilderSteps.at(-1);
    automationBuilderSteps.push({
      id: stepId, action,
      dependsOn: prev ? [prev.id] : undefined,
      input: {},
    });
    renderAutomation();
  });
  $("automationSaveWorkflowBtn").addEventListener("click", () => {
    try {
      const name = inputValue("automationBuilderName").trim()
        || "My workflow";
      const id = name.toLowerCase().replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "").slice(0, 60) || "my-workflow";
      const existing = automationStore.workflow(id);
      automationStore.registerWorkflow(automationActor(), {
        id, name, version: (existing?.version ?? 0) + 1,
        description: "Built with the step builder",
        steps: automationBuilderSteps,
        trigger: { type: "manual" }, enabled: true,
      });
      automationBuilderSteps.length = 0;
      persistAutomation();
      renderAutomation();
      ($("automationWorkflow") as HTMLSelectElement).value = id;
      $("automationActionResult").textContent = `${id} saved`;
    } catch (err) {
      $("automationActionResult").textContent =
        `${t2("errAutomation", lang)} (${err instanceof Error ? err.message : "error"})`;
    }
  });
  $("automationImportBtn").addEventListener("click", () => {
    try {
      const wf = importWorkflow(inputValue("automationImport"));
      const existing = automationStore.workflow(wf.id);
      automationStore.registerWorkflow(automationActor(), {
        ...wf, version: Math.max(wf.version,
          (existing?.version ?? 0) + 1),
      });
      persistAutomation();
      renderAutomation();
      $("automationActionResult").textContent = `${wf.id} imported`;
    } catch (err) {
      $("automationActionResult").textContent =
        `${t2("errAutomation", lang)} (${err instanceof Error ? err.message : "error"})`;
    }
  });
  $("automationExportBtn").addEventListener("click", () => {
    const wf = automationStore.workflow(
      inputValue("automationWorkflow"));
    if (wf) {
      ($("automationImport") as HTMLTextAreaElement).value =
        exportWorkflow(wf);
    }
  });
  $("automationReportMdBtn").addEventListener("click", () => {
    download("safephone-bd-automation-report.md",
      automationReportMarkdown(automationStore), "text/markdown");
  });
  $("automationReportJsonBtn").addEventListener("click", () => {
    download("safephone-bd-automation-report.json",
      JSON.stringify(automationReportData(automationStore), null, 2),
      "application/json");
  });
  $("openSecIntelBtn").addEventListener("click",
    () => showTool("secintel"));
  $("secIntelImportSessionBtn").addEventListener("click", () => {
    secIntelAction(() => {
      const stats = secIntelStore.importAnalysisResults(
        secIntelRole(), sessionResults);
      recordHistory("secintel", stats.added);
      return `session import: +${stats.added}, duplicates ${stats.duplicates}`;
    });
  });
  $("secIntelImportRiskBtn").addEventListener("click", () => {
    secIntelAction(() => {
      const stats = secIntelStore.importRiskStore(
        secIntelRole(), riskStore);
      return `risk import: +${stats.added}, duplicates ${stats.duplicates}`;
    });
  });
  $("secIntelImportSocBtn").addEventListener("click", () => {
    secIntelAction(() => {
      const stats = secIntelStore.importSocStore(
        secIntelRole(), socStore);
      return `SOC import: +${stats.added}, duplicates ${stats.duplicates}`;
    });
  });
  $("secIntelImportIntelBtn").addEventListener("click", () => {
    secIntelAction(() => {
      const stats = secIntelStore.importIntelStore(
        secIntelRole(), intelStore);
      return `intel import (${stats.intelStatus}): +${stats.added}, duplicates ${stats.duplicates}`;
    });
  });
  $("secIntelImportJsonBtn").addEventListener("click", () => {
    secIntelAction(() => {
      const stats = secIntelStore.importJson(
        secIntelRole(), inputValue("secIntelJson"));
      return `JSON import: +${stats.added}, duplicates ${stats.duplicates}, rejected ${stats.rejected}`;
    });
  });
  $("secIntelCorrelateBtn").addEventListener("click", () => {
    secIntelAction(() => {
      const correlations = secIntelStore.correlate(secIntelRole());
      return `${correlations.length} correlations from verified shared keys`;
    });
  });
  $("secIntelRecalcBtn").addEventListener("click", () => {
    secIntelAction(() => {
      const result = secIntelStore.recalculate(secIntelRole());
      return `scored ${result.scored} records, top ${result.topScore} (${result.modelVersion})`;
    });
  });
  $("secIntelSearchBtn").addEventListener("click", renderSecIntel);
  $("secIntelReportMdBtn").addEventListener("click", () => {
    download("safephone-bd-security-intelligence-report.md",
      siReportMarkdown(secIntelStore), "text/markdown");
  });
  $("secIntelReportJsonBtn").addEventListener("click", () => {
    download("safephone-bd-security-intelligence-report.json",
      JSON.stringify(siReportData(secIntelStore), null, 2),
      "application/json");
  });


  $("openDevwsBtn").addEventListener("click", () => showTool("devws"));
  ($("devwsRule") as HTMLTextAreaElement).value =
    JSON.stringify(exampleCustomRule(), null, 2);
  $("devwsAddBtn").addEventListener("click", () => devwsAction(() => {
    const file = devws.addFile(
      inputValue("devwsFileName").trim() || "untitled.txt",
      inputValue("devwsCode"));
    devwsCurrentFile = file.name;
    return `added ${file.name} [${file.kind}/${file.language}]`;
  }));
  $("devwsSampleBtn").addEventListener("click", () => devwsAction(() => {
    devws.addFile("app.js",
      "const DEBUG = true;\nfunction run(userInput) {\n"
      + "  return eval(userInput);\n}\n");
    devws.addFile("package.json", JSON.stringify({
      name: "sample", dependencies: { lodash: "*" },
    }, null, 2));
    devws.addFile("Dockerfile", "FROM node:latest\nUSER root\n");
    devwsCurrentFile = "app.js";
    return "sample project loaded: app.js, package.json, Dockerfile";
  }));
  $("devwsFileInput").addEventListener("change", () => {
    const input = $("devwsFileInput") as HTMLInputElement;
    void (async () => {
      for (const file of [...(input.files ?? [])].slice(0, 100)) {
        devws.addFile(file.name, await file.text());
      }
      devwsAction(() => `${devws.files.size} files in workspace`);
    })();
  });
  $("devwsSearch").addEventListener("input", renderDevws);
  $("devwsSaveBtn").addEventListener("click", () => devwsAction(() => {
    const name = inputValue("devwsFileName").trim();
    devws.editFile(name, inputValue("devwsCode"));
    devwsCurrentFile = name;
    devwsScan();
    return `saved ${name} and re-scanned (incremental cache)`;
  }));
  $("devwsScanBtn").addEventListener("click", () => devwsAction(() => {
    devwsScan();
    return "scan complete";
  }));
  $("devwsRuleBtn").addEventListener("click", () => devwsAction(() => {
    const checked = validateCustomRule(
      JSON.parse(inputValue("devwsRule")) as unknown);
    if (!checked.ok || !checked.rule) {
      throw new Error(checked.errors.join("; "));
    }
    devws.rules.push(checked.rule);
    return `rule ${checked.rule.id} added (${devws.rules.length} custom rules)`;
  }));
  $("devwsSarifBtn").addEventListener("click", () => {
    if (!devwsLastReport) devwsScan();
    if (devwsLastReport) download("safephone-bd.sarif.json",
      JSON.stringify(devReportSarif(devwsLastReport), null, 2),
      "application/json");
  });
  $("devwsJsonBtn").addEventListener("click", () => {
    if (!devwsLastReport) devwsScan();
    if (devwsLastReport) download("safephone-bd-devws-report.json",
      JSON.stringify(devwsLastReport, null, 2), "application/json");
  });
  $("devwsCsvBtn").addEventListener("click", () => {
    if (!devwsLastReport) devwsScan();
    if (devwsLastReport) download("safephone-bd-devws-report.csv",
      devReportCsv(devwsLastReport), "text/csv");
  });

  $("openReleaseBtn").addEventListener("click", () => showTool("release"));
  $("releaseImportBtn").addEventListener("click", () => {
    try {
      const mText = inputValue("releaseManifest").trim();
      const gText = inputValue("releaseGates").trim();
      const notes: string[] = [];
      if (mText) {
        const checked = validateReleaseManifestData(JSON.parse(mText));
        if (!checked.ok || !checked.manifest) {
          throw new Error(`manifest: ${checked.errors.join("; ")}`);
        }
        releaseManifest = checked.manifest;
        notes.push(`manifest OK (${checked.manifest.artifacts.length} artifacts)`);
      }
      if (gText) {
        const checked = validateGateReportData(JSON.parse(gText));
        if (!checked.ok || !checked.report) {
          throw new Error(`gates: ${checked.errors.join("; ")}`);
        }
        releaseGates = checked.report;
        notes.push(`gates OK (public: ${checked.report.publicVerdict})`);
      }
      $("releaseActionResult").textContent =
        notes.join(" · ") || "nothing to import";
    } catch (err) {
      $("releaseActionResult").textContent =
        `error: ${err instanceof Error ? err.message : "unknown"}`;
    }
    renderRelease();
  });
  $("releaseVerifyBtn").addEventListener("click", () => {
    void (async () => {
      const box = $("releaseVerifyResult");
      try {
        const manifest = JSON.parse(inputValue("releaseUpdate")) as
          Record<string, unknown>;
        const result = await verifyUpdateManifestWeb(
          manifest, inputValue("releasePubKey").trim());
        box.replaceChildren();
        for (const c of result.checks) {
          box.append(el("p", "", `${c.ok ? "PASS" : "FAIL"} ${c.check}: ${c.detail}`));
        }
        box.append(el("p", "", result.ok
          ? "VERIFIED — installation is still your manual decision"
          : "NOT VERIFIED — do not install"));
      } catch (err) {
        box.replaceChildren(el("p", "",
          `error: ${err instanceof Error ? err.message : "unknown"}`));
      }
    })();
  });

  $("fleetConnectBtn").addEventListener("click", () => {
    if (!gateOnlineOperation(isOnline()).allowed) {
      $("fleetSummary").replaceChildren(
        el("p", "note warn", t2("connNotChecked", lang)));
      return;
    }
    void fleetConnect();
  });
  $("fleetDisconnectBtn").addEventListener("click", () => {
    fleetClient?.disconnect();
    fleetClient = null;
    renderFleet();
  });
  $("drConnectBtn").addEventListener("click", () => {
    if (!gateOnlineOperation(isOnline()).allowed) {
      $("drSummary").replaceChildren(
        el("p", "note warn", t2("connNotChecked", lang)));
      return;
    }
    void drConnect();
  });
  $("drBackupBtn").addEventListener("click", () => {
    void drAction((c) => c.createBackup());
  });
  $("drDrillBtn").addEventListener("click", () => {
    void drAction((c) => c.runDrill());
  });
  $("drDisconnectBtn").addEventListener("click", () => {
    drClient?.disconnect();
    drClient = null;
    renderDr();
  });
  $("openEnterpriseBtn").addEventListener("click",
    () => showTool("enterprise"));
  $("enterpriseCreateBtn").addEventListener("click", () => {
    enterpriseAction(() => {
      const org = enterpriseStore.createOrganization(
        enterpriseActor(), inputValue("enterpriseOrgName"));
      enterpriseOrgId = org.id;
      return `organization created: ${org.name} (${org.id})`;
    });
  });
  $("enterpriseInviteBtn").addEventListener("click", () => {
    enterpriseAction(() => {
      const { token } = enterpriseStore.invite(enterpriseActor(),
        enterpriseOrgId, inputValue("enterpriseInviteUser"),
        inputValue("enterpriseInviteRole").trim() as EntRole);
      return `invitation token (give it to the member yourself, `
        + `shown once): ${token}`;
    });
  });
  $("enterpriseAcceptBtn").addEventListener("click", () => {
    enterpriseAction(() => {
      const m = enterpriseStore.acceptInvitation(enterpriseActor(),
        inputValue("enterpriseAcceptToken"));
      enterpriseOrgId = m.orgId;
      return `joined ${m.orgId} as ${m.role}`;
    });
  });
  $("enterpriseRecordBtn").addEventListener("click", () => {
    enterpriseAction(() => {
      const r = enterpriseStore.addRecord(enterpriseActor(),
        enterpriseOrgId, { kind: "finding",
          title: inputValue("enterpriseRecordTitle") });
      return `record added: ${r.id}`;
    });
  });
  $("enterpriseReviewBtn").addEventListener("click", () => {
    enterpriseAction(() => {
      const review = enterpriseStore.createAccessReview(
        enterpriseActor(), enterpriseOrgId);
      return `access review ${review.id}: `
        + `${review.items.length} members to review`;
    });
  });
  $("enterpriseExportBtn").addEventListener("click", () => {
    enterpriseAction(() => {
      const actor = enterpriseActor();
      download("safephone-bd-enterprise-export.json",
        JSON.stringify({
          records: enterpriseStore.exportRecords(actor,
            enterpriseOrgId),
          audit: enterpriseStore.exportAudit(actor, enterpriseOrgId),
          limitations: ENTERPRISE_LIMITATIONS,
        }, null, 2), "application/json");
      return "export downloaded (tenant-scoped, authorized)";
    });
  });

  $("openLabBtn").addEventListener("click", () => showTool("lab"));
  $("labCreateBtn").addEventListener("click", () => {
    labAction(() => {
      const ws = labStore.createWorkspace(labRole(), {
        name: inputValue("labWorkspaceName"),
        objective: inputValue("labObjective"),
        environment: { platform: "web-pwa", isolation: "application-layer" },
      });
      labWorkspaceId = ws.id;
      recordHistory("lab", 0);
      return `workspace created: ${ws.name} (${ws.id})`;
    });
  });
  $("labSyntheticBtn").addEventListener("click", () => {
    const fixture = syntheticFixture("weak-headers");
    ($("labInput") as HTMLTextAreaElement).value = fixture.text;
    ($("labCategory") as HTMLSelectElement).value = "headers";
    $("labActionResult").textContent =
      `synthetic fixture loaded: ${fixture.name} (labelled synthetic)`;
  });
  $("labValidateBtn").addEventListener("click", () => {
    labAction(() => {
      const category = inputValue("labCategory") as LabCategory;
      if (!LAB_CATEGORIES.includes(category)) {
        throw new Error("invalid-category");
      }
      const validation = labStore.validate(
        labRole(), labCurrentWorkspace(), {
          category, text: inputValue("labInput"),
          findingRef: inputValue("labFindingRef") || undefined,
        });
      recordHistory("lab", validation.findingCount);
      return `${validation.testId}: ${validation.status}`
        + ` (${validation.findingCount} findings, evidence `
        + `${validation.evidenceHash.slice(0, 12)})`;
    });
  });
  $("labBaselineBtn").addEventListener("click", () => {
    labAction(() => {
      const ref = inputValue("labFindingRef");
      if (!ref) throw new Error("finding-ref-required");
      const baseline = labStore.addBaseline(
        labRole(), labCurrentWorkspace(), {
          findingRef: ref,
          category: inputValue("labCategory") as LabCategory,
          evidence: inputValue("labInput"),
        });
      return `baseline added: ${baseline.findingRef} (${baseline.id})`;
    });
  });
  $("labRegressionBtn").addEventListener("click", () => {
    labAction(() => {
      const category = inputValue("labCategory") as LabCategory;
      const results = labStore.runRegression(
        labRole(), labCurrentWorkspace(),
        { [category]: inputValue("labInput") });
      return results.length
        ? results.map((r) => `${r.findingRef}: ${r.outcome}`).join("; ")
        : "no baselines to revalidate";
    });
  });
  $("labAuthorizeBtn").addEventListener("click", () => {
    labAction(() => {
      const origin = inputValue("labOrigin");
      const wsId = labCurrentWorkspace();
      labStore.addAllowlistOrigin(labRole(), wsId, origin);
      const auth = labStore.addAuthorization(labRole(), wsId, {
        targetOrigin: origin,
        scope: "Safe GET/HEAD header check from SafePhone BD lab",
        authorizedBy: "workspace owner (recorded in app)",
        expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      });
      labAuthorizationId = auth.id;
      return `allowlisted + authorized for 24h: ${auth.targetOrigin}`;
    });
  });
  $("labActiveBtn").addEventListener("click", () => {
    if (!gateOnlineOperation(isOnline()).allowed) {
      $("labActionResult").textContent = t2("connNotChecked", lang);
      return;
    }
    void (async () => {
      try {
        const { execution, result } = await labStore.runActiveTest(
          labRole(), labCurrentWorkspace(), {
            url: inputValue("labOrigin"), method: "GET",
            authorizationId: labAuthorizationId || undefined,
            fetchImpl: (url, init) => fetch(url, init as RequestInit),
          });
        persistLab();
        renderLab();
        $("labActionResult").textContent = result
          ? `active check: HTTP ${result.status}, validation `
            + result.validation.status
          : `active check ${execution.status}: ${execution.detail}`;
      } catch (err) {
        renderLab();
        $("labActionResult").textContent =
          `${t2("errLab", lang)} (${err instanceof Error ? err.message : "error"})`;
      }
    })();
  });
  $("labReportMdBtn").addEventListener("click", () => {
    download("safephone-bd-lab-report.md",
      labReportMarkdown(labStore), "text/markdown");
  });
  $("labReportJsonBtn").addEventListener("click", () => {
    download("safephone-bd-lab-report.json",
      JSON.stringify(labReportData(labStore), null, 2),
      "application/json");
  });
  $("labReportCsvBtn").addEventListener("click", () => {
    download("safephone-bd-lab-report.csv",
      labReportCsv(labStore), "text/csv");
  });
  $("malwareReportJsonBtn").addEventListener("click", () => {
    download("safephone-bd-malware-report.json",
      JSON.stringify(
        malwareReportData(threatHuntStore, lastMalwareAnalysis), null, 2),
      "application/json");
  });
  $("queueSeverityFilter").addEventListener("change", renderQueue);
  $("queueBandFilter").addEventListener("change", renderQueue);

  applyLang();
  renderDevwsSummary();
  engineReady().catch(() => { /* URL tool will surface the error on use */ });

  let deferredInstall: { prompt(): Promise<void> } | null = null;
  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    deferredInstall = event as unknown as { prompt(): Promise<void> };
    ($("installBtn") as HTMLButtonElement).hidden = false;
  });
  $("installBtn").addEventListener("click", () => { void deferredInstall?.prompt(); });

  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    navigator.serviceWorker.register("sw.js").then((registration) => {
      registration.addEventListener("updatefound", () => {
        const note = $("updateNote");
        note.textContent = t2("updateReady", lang);
        note.hidden = false;
      });
    }).catch(() => undefined);
  }
}

document.addEventListener("DOMContentLoaded", init);
