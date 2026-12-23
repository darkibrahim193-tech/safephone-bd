/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { isManifest, parseManifest } from "./source.js";
import type { SourceFileInput } from "./source.js";
import {
  compareVersions, ecosystemForManifest, matchDependencies, pinnedVersion,
} from "./intel.js";
import type { DependencyMatch, IntelStore } from "./intel.js";
import { buildPurl, CYCLONEDX_SPEC_VERSION, SBOM_TOOL_NAME, SBOM_TOOL_VERSION, SPDX_SPEC_VERSION } from "./sbom.js";
import { parseYamlSubset } from "./api.js";
import { sha256Bytes, sha512Bytes } from "./forensics.js";
import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 19 — SBOM & Software Supply Chain Security.
 *
 * Builds on the SBOM export increment (CycloneDX 1.5 / SPDX 2.3 from
 * declared manifests), Phase 16 intel correlation and the risk queue.
 * Adds lockfile parsing + dependency graph, SBOM import, license
 * compliance indicators, supply-chain risk indicators, package
 * integrity checks and GitHub Actions workflow analysis.
 *
 * Honesty rules: only data actually present in the supplied files is
 * reported. Unknown license/hash/supplier stays unknown/NOASSERTION.
 * License and typosquat results are indicators for manual review —
 * never legal verdicts, never "malicious" on a name alone. No
 * network, no code execution, no invented CVEs. */

export const SUPPLY_MAX_FILE_BYTES = 8 * 1024 * 1024;
export const SUPPLY_MAX_COMPONENTS = 20000;

export interface SupplyDepRef { name: string; spec: string }

export interface SupplyComponent {
  name: string;
  group?: string;
  ecosystem: string;
  sourceName: string;
  versionSpec: string;
  pinnedVersion: string | null;
  purl: string | null;
  manifests: string[];
  licenses: string[];
  /** Integrity hashes exactly as declared, keyed by algorithm label
   * (sha256/sha512/sha1/go-h1/…). Values are never invented. */
  hashes: Record<string, string>;
  resolvedUrl?: string;
  /** true = direct, false = transitive, null = unknown. */
  direct: boolean | null;
  dev?: boolean;
  dependencies: SupplyDepRef[];
  source: "manifest" | "lockfile" | "sbom-import";
}

export const SUPPORTED_LOCKFILES = [
  "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock",
  "go.sum", "Pipfile.lock", "poetry.lock", "composer.lock",
  "Gemfile.lock", "pubspec.lock",
] as const;

const LOCKFILE_ECOSYSTEM: Record<string, string> = {
  "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
  "cargo.lock": "crates.io", "go.sum": "Go", "pipfile.lock": "PyPI",
  "poetry.lock": "PyPI", "composer.lock": "Packagist",
  "gemfile.lock": "RubyGems", "pubspec.lock": "Pub",
};

export function isLockfile(name: string): boolean {
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  return base in LOCKFILE_ECOSYSTEM;
}

export function isWorkflowFile(name: string): boolean {
  const lower = name.toLowerCase().replace(/\\/g, "/");
  return /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(lower) ||
    /(^|\/)workflows?\/[^/]+\.ya?ml$/.test(lower);
}

const LS = (bn: string, en: string): LocalizedText => ({ bn, en });

function baseName(name: string): string {
  return name.split("/").pop()?.toLowerCase() ?? "";
}

function guardSize(name: string, text: string): void {
  if (text.length > SUPPLY_MAX_FILE_BYTES) {
    throw new Error(`supply-file-too-large:${name}`);
  }
}

function safeJson(text: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed as Record<string, unknown> : null;
  } catch { return null; }
}

function supStr(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function splitGroup(ecosystem: string, sourceName: string):
  { name: string; group?: string } {
  if (ecosystem === "npm" && sourceName.startsWith("@")) {
    const slash = sourceName.indexOf("/");
    if (slash > 1) {
      return { group: sourceName.slice(0, slash), name: sourceName.slice(slash + 1) };
    }
  }
  if ((ecosystem === "Maven" || ecosystem === "Packagist") &&
      /[:/]/.test(sourceName)) {
    const idx = Math.max(sourceName.indexOf(":"), sourceName.indexOf("/"));
    return { group: sourceName.slice(0, idx), name: sourceName.slice(idx + 1) };
  }
  return { name: sourceName };
}

function makeComponent(
  ecosystem: string, sourceName: string, versionSpec: string,
  file: string, source: SupplyComponent["source"],
  extra: Partial<SupplyComponent> = {},
): SupplyComponent {
  const pinned = extra.pinnedVersion !== undefined
    ? extra.pinnedVersion : pinnedVersion(versionSpec);
  const { name, group } = splitGroup(ecosystem, sourceName);
  return {
    name, group, ecosystem, sourceName,
    versionSpec: versionSpec.trim(),
    pinnedVersion: pinned,
    purl: buildPurl(ecosystem, sourceName, pinned),
    manifests: [file],
    licenses: [], hashes: {}, direct: null, dependencies: [],
    source, ...extra,
  };
}

export function componentKeyOf(c: SupplyComponent): string {
  return `${c.ecosystem}|${c.sourceName.toLowerCase()}|` +
    `${c.pinnedVersion ?? c.versionSpec.trim()}`;
}

function licenseList(raw: unknown): string[] {
  if (typeof raw === "string" && raw.trim()) return [raw.trim()];
  if (Array.isArray(raw)) {
    return raw.flatMap((x) => licenseList(
      typeof x === "object" && x !== null
        ? (x as Record<string, unknown>).type ?? (x as Record<string, unknown>).name
        : x));
  }
  if (raw && typeof raw === "object") {
    const t = (raw as Record<string, unknown>).type;
    return typeof t === "string" && t.trim() ? [t.trim()] : [];
  }
  return [];
}

function integrityHash(integrity: string): Record<string, string> {
  const m = integrity.trim().match(/^(sha1|sha256|sha384|sha512)-(.+)$/);
  return m ? { [m[1]]: m[2] } : {};
}

/* ---------------- lockfile parsers ---------------- */

function parsePackageLock(name: string, text: string): SupplyComponent[] {
  const json = safeJson(text);
  if (!json) return [];
  const out: SupplyComponent[] = [];
  const packages = json.packages as Record<string, Record<string, unknown>> | undefined;
  if (packages && typeof packages === "object") {
    const root = packages[""] ?? {};
    const directNames = new Set<string>([
      ...Object.keys((root.dependencies as object) ?? {}),
      ...Object.keys((root.devDependencies as object) ?? {}),
      ...Object.keys((root.optionalDependencies as object) ?? {}),
    ]);
    for (const [path, info] of Object.entries(packages)) {
      if (!path || !info || typeof info !== "object") continue;
      const marker = "node_modules/";
      const idx = path.lastIndexOf(marker);
      if (idx < 0) continue;
      const depName = path.slice(idx + marker.length);
      if (!depName || depName.includes("__proto__")) continue;
      const version = supStr(info.version);
      const deps = (info.dependencies as Record<string, string>) ?? {};
      out.push(makeComponent("npm", depName, version, name, "lockfile", {
        pinnedVersion: version || null,
        licenses: licenseList(info.license ?? info.licenses),
        hashes: integrityHash(supStr(info.integrity)),
        resolvedUrl: supStr(info.resolved) || undefined,
        direct: path === `node_modules/${depName}` && directNames.has(depName),
        dev: info.dev === true,
        dependencies: Object.entries(deps).map(([n, s]) =>
          ({ name: n, spec: String(s) })),
      }));
    }
    return out;
  }
  // lockfileVersion 1: nested dependencies tree.
  const walk = (deps: Record<string, Record<string, unknown>>, depth: number) => {
    for (const [depName, info] of Object.entries(deps)) {
      if (!info || typeof info !== "object" || depName === "__proto__") continue;
      const version = supStr(info.version);
      out.push(makeComponent("npm", depName, version, name, "lockfile", {
        pinnedVersion: version || null,
        hashes: integrityHash(supStr(info.integrity)),
        resolvedUrl: supStr(info.resolved) || undefined,
        direct: depth === 0,
        dev: info.dev === true,
        dependencies: Object.keys(
          (info.requires as object) ?? {}).map((n) => ({ name: n, spec: "" })),
      }));
      const nested = info.dependencies as Record<string, Record<string, unknown>>;
      if (nested && depth < 32) walk(nested, depth + 1);
    }
  };
  walk((json.dependencies as Record<string, Record<string, unknown>>) ?? {}, 0);
  return out;
}

function parseYarnLock(name: string, text: string): SupplyComponent[] {
  const out: SupplyComponent[] = [];
  const blocks = text.split(/\n(?=\S)/);
  for (const block of blocks) {
    const lines = block.split(/\r?\n/);
    const header = (lines[0] ?? "").trim();
    if (!header || header.startsWith("#") || !header.endsWith(":")) continue;
    const firstKey = header.replace(/:$/, "").split(",")[0].trim()
      .replace(/^"|"$/g, "");
    const at = firstKey.lastIndexOf("@");
    if (at <= 0) continue;
    const depName = firstKey.slice(0, at);
    let version = "", resolved = "", integrity = "";
    const dependencies: SupplyDepRef[] = [];
    let inDeps = false;
    for (const line of lines.slice(1)) {
      const depLine = line.match(/^\s{4}"?([^"\s]+)"?\s+"?([^"\s]+)"?\s*$/);
      if (inDeps && depLine) {
        dependencies.push({ name: depLine[1], spec: depLine[2] });
        continue;
      }
      inDeps = /^\s{2}dependencies:\s*$/.test(line);
      const m = line.match(/^\s{2}(version|resolved|integrity)\s+"?([^"\s]+)"?\s*$/);
      if (m) {
        if (m[1] === "version") version = m[2];
        if (m[1] === "resolved") resolved = m[2];
        if (m[1] === "integrity") integrity = m[2];
      }
    }
    if (!version) continue;
    out.push(makeComponent("npm", depName, version, name, "lockfile", {
      pinnedVersion: version,
      hashes: integrityHash(integrity),
      resolvedUrl: resolved || undefined,
      dependencies,
    }));
  }
  return out;
}

function parsePnpmLock(name: string, text: string): SupplyComponent[] {
  let doc: unknown;
  try { doc = parseYamlSubset(text); } catch { return []; }
  if (!doc || typeof doc !== "object") return [];
  const root = doc as Record<string, unknown>;
  const out: SupplyComponent[] = [];
  const directNames = new Set<string>();
  const importers = root.importers as Record<string, Record<string, unknown>>;
  if (importers && typeof importers === "object") {
    for (const importer of Object.values(importers)) {
      for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
        const deps = importer?.[section] as Record<string, unknown>;
        if (deps && typeof deps === "object") {
          for (const depName of Object.keys(deps)) directNames.add(depName);
        }
      }
    }
  }
  const sections = ["packages", "snapshots"];
  const seen = new Set<string>();
  for (const section of sections) {
    const pkgs = root[section] as Record<string, Record<string, unknown>>;
    if (!pkgs || typeof pkgs !== "object") continue;
    for (const [key, info] of Object.entries(pkgs)) {
      // Keys look like /lodash@4.17.21, lodash@4.17.21, /@scope/name@1.0.0
      const cleaned = key.replace(/^\//, "").replace(/\(.*\)$/, "");
      const at = cleaned.lastIndexOf("@");
      if (at <= 0) continue;
      const depName = cleaned.slice(0, at);
      const version = cleaned.slice(at + 1);
      const dedupKey = `${depName}@${version}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      const resolution = (info?.resolution as Record<string, unknown>) ?? {};
      const deps = (info?.dependencies as Record<string, unknown>) ?? {};
      out.push(makeComponent("npm", depName, version, name, "lockfile", {
        pinnedVersion: version,
        hashes: integrityHash(supStr(resolution.integrity)),
        direct: directNames.size ? directNames.has(depName) : null,
        dev: info?.dev === true,
        dependencies: Object.entries(deps).map(([n, s]) =>
          ({ name: n, spec: String(s) })),
      }));
    }
  }
  return out;
}

function tomlPackages(text: string): Array<Record<string, string>> {
  const out: Array<Record<string, string>> = [];
  let current: Record<string, string> | null = null;
  let inDeps = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === "[[package]]") {
      current = { dependencies: "" };
      out.push(current);
      inDeps = false;
      continue;
    }
    if (/^\[.*\]$/.test(line)) { inDeps = false; continue; }
    if (!current) continue;
    if (/^dependencies\s*=\s*\[/.test(line)) {
      inDeps = true;
      const inline = line.match(/\[([^\]]*)\]/);
      if (inline) {
        current.dependencies = [...inline[1].matchAll(/"([^"]+)"/g)]
          .map((m) => m[1]).join("\n");
        inDeps = false;
      }
      continue;
    }
    if (inDeps) {
      const m = line.match(/^"([^"]+)"/);
      if (m) current.dependencies += (current.dependencies ? "\n" : "") + m[1];
      if (line.includes("]")) inDeps = false;
      continue;
    }
    const kv = line.match(/^([\w-]+)\s*=\s*"([^"]*)"/);
    if (kv) current[kv[1]] = kv[2];
  }
  return out;
}

function parseCargoLock(name: string, text: string): SupplyComponent[] {
  return tomlPackages(text)
    .filter((p) => p.name && p.version)
    .map((p) => makeComponent("crates.io", p.name, p.version, name, "lockfile", {
      pinnedVersion: p.version,
      hashes: p.checksum ? { sha256: p.checksum } : {},
      resolvedUrl: p.source && !p.source.startsWith("registry+")
        ? p.source : undefined,
      dependencies: (p.dependencies ? p.dependencies.split("\n") : [])
        .map((d) => {
          const parts = d.trim().split(/\s+/);
          return { name: parts[0], spec: parts[1] ?? "" };
        }).filter((d) => d.name),
    }));
}

function parsePoetryLock(name: string, text: string): SupplyComponent[] {
  return tomlPackages(text)
    .filter((p) => p.name && p.version)
    .map((p) => makeComponent("PyPI", p.name, p.version, name, "lockfile", {
      pinnedVersion: p.version,
      dependencies: (p.dependencies ? p.dependencies.split("\n") : [])
        .map((d) => ({ name: d.trim().split(/\s+/)[0], spec: "" }))
        .filter((d) => d.name),
    }));
}

function parseGoSum(name: string, text: string): SupplyComponent[] {
  const byKey = new Map<string, SupplyComponent>();
  for (const line of text.split(/\r?\n/)) {
    const m = line.trim().match(/^(\S+)\s+(v[\w.+-]+?)(\/go\.mod)?\s+(h1:\S+)$/);
    if (!m) continue;
    const key = `${m[1]}@${m[2]}`;
    const existing = byKey.get(key);
    if (existing) {
      if (!m[3]) existing.hashes["go-h1"] = m[4];
      continue;
    }
    byKey.set(key, makeComponent("Go", m[1], m[2], name, "lockfile", {
      pinnedVersion: pinnedVersion(m[2]),
      hashes: m[3] ? {} : { "go-h1": m[4] },
    }));
  }
  return [...byKey.values()];
}

function parsePipfileLock(name: string, text: string): SupplyComponent[] {
  const json = safeJson(text);
  if (!json) return [];
  const out: SupplyComponent[] = [];
  for (const [section, dev] of [["default", false], ["develop", true]] as const) {
    const pkgs = json[section] as Record<string, Record<string, unknown>>;
    if (!pkgs || typeof pkgs !== "object") continue;
    for (const [depName, info] of Object.entries(pkgs)) {
      if (!info || typeof info !== "object") continue;
      const version = supStr(info.version).replace(/^==/, "");
      const hashes = Array.isArray(info.hashes)
        ? (info.hashes as string[]).find((h) => /^sha256:/.test(h)) : undefined;
      out.push(makeComponent("PyPI", depName, version, name, "lockfile", {
        pinnedVersion: version || null,
        hashes: hashes ? { sha256: hashes.slice(7) } : {},
        direct: true, dev,
      }));
    }
  }
  return out;
}

function parseComposerLock(name: string, text: string): SupplyComponent[] {
  const json = safeJson(text);
  if (!json) return [];
  const out: SupplyComponent[] = [];
  for (const [section, dev] of [["packages", false], ["packages-dev", true]] as const) {
    const pkgs = json[section] as Array<Record<string, unknown>>;
    if (!Array.isArray(pkgs)) continue;
    for (const info of pkgs) {
      const depName = supStr(info.name);
      const version = supStr(info.version).replace(/^v/, "");
      if (!depName) continue;
      const dist = (info.dist as Record<string, unknown>) ?? {};
      const require = (info.require as Record<string, string>) ?? {};
      out.push(makeComponent("Packagist", depName, version, name, "lockfile", {
        pinnedVersion: version || null,
        licenses: licenseList(info.license),
        hashes: supStr(dist.shasum) ? { sha1: supStr(dist.shasum) } : {},
        resolvedUrl: supStr(dist.url) || undefined,
        dev,
        dependencies: Object.entries(require)
          .filter(([n]) => n.includes("/"))
          .map(([n, s]) => ({ name: n, spec: String(s) })),
      }));
    }
  }
  return out;
}

function parseGemfileLock(name: string, text: string): SupplyComponent[] {
  const out: SupplyComponent[] = [];
  const directNames = new Set<string>();
  let section = "";
  let current: SupplyComponent | null = null;
  for (const rawLine of text.split(/\r?\n/)) {
    if (/^[A-Z][A-Z ]*$/.test(rawLine.trim()) && !rawLine.startsWith(" ")) {
      section = rawLine.trim();
      current = null;
      continue;
    }
    if (section === "DEPENDENCIES") {
      const m = rawLine.match(/^ {2}([\w-]+)/);
      if (m) directNames.add(m[1]);
      continue;
    }
    if (section !== "GEM" && section !== "GIT" && section !== "PATH") continue;
    const gem = rawLine.match(/^ {4}([\w-]+) \(([^)]+)\)\s*$/);
    if (gem) {
      current = makeComponent("RubyGems", gem[1], gem[2], name, "lockfile", {
        pinnedVersion: gem[2],
      });
      out.push(current);
      continue;
    }
    const dep = rawLine.match(/^ {6}([\w-]+)(?: \(([^)]+)\))?\s*$/);
    if (dep && current) {
      current.dependencies.push({ name: dep[1], spec: dep[2] ?? "" });
    }
  }
  for (const c of out) c.direct = directNames.size ? directNames.has(c.name) : null;
  return out;
}

function parsePubspecLock(name: string, text: string): SupplyComponent[] {
  let doc: unknown;
  try { doc = parseYamlSubset(text); } catch { return []; }
  const packages = (doc as Record<string, unknown>)?.packages as
    Record<string, Record<string, unknown>>;
  if (!packages || typeof packages !== "object") return [];
  const out: SupplyComponent[] = [];
  for (const [depName, info] of Object.entries(packages)) {
    if (!info || typeof info !== "object") continue;
    const version = supStr(info.version);
    const dependency = supStr(info.dependency);
    const description = info.description as Record<string, unknown> | string;
    const sha = typeof description === "object" && description
      ? supStr(description.sha256) : "";
    out.push(makeComponent("Pub", depName, version, name, "lockfile", {
      pinnedVersion: version || null,
      hashes: sha ? { sha256: sha } : {},
      direct: dependency.startsWith("direct"),
      dev: dependency.includes("dev"),
    }));
  }
  return out;
}

/** Parse a supported lockfile. Returns null for unsupported names. */
export function parseLockfile(
  name: string, text: string,
): SupplyComponent[] | null {
  guardSize(name, text);
  switch (baseName(name)) {
    case "package-lock.json": return parsePackageLock(name, text);
    case "yarn.lock": return parseYarnLock(name, text);
    case "pnpm-lock.yaml": return parsePnpmLock(name, text);
    case "cargo.lock": return parseCargoLock(name, text);
    case "poetry.lock": return parsePoetryLock(name, text);
    case "go.sum": return parseGoSum(name, text);
    case "pipfile.lock": return parsePipfileLock(name, text);
    case "composer.lock": return parseComposerLock(name, text);
    case "gemfile.lock": return parseGemfileLock(name, text);
    case "pubspec.lock": return parsePubspecLock(name, text);
    default: return null;
  }
}

/* ---------------- inventory collection / merge ---------------- */

export interface SupplyInventory {
  components: SupplyComponent[];
  manifests: string[];
  lockfiles: string[];
  workflows: string[];
  sbomImports: string[];
  warnings: string[];
}

function manifestLicenses(name: string, text: string): string[] {
  const base = baseName(name);
  if (base === "package.json" || base === "composer.json") {
    const json = safeJson(text);
    return json ? licenseList(json.license ?? json.licenses) : [];
  }
  if (base === "cargo.toml") {
    const m = text.match(/^\s*license\s*=\s*"([^"]+)"/m);
    return m ? [m[1]] : [];
  }
  return [];
}

function mergeInto(target: SupplyComponent, incoming: SupplyComponent): void {
  for (const m of incoming.manifests) {
    if (!target.manifests.includes(m)) target.manifests.push(m);
  }
  for (const lic of incoming.licenses) {
    if (!target.licenses.includes(lic)) target.licenses.push(lic);
  }
  Object.assign(target.hashes, incoming.hashes);
  if (!target.resolvedUrl && incoming.resolvedUrl) {
    target.resolvedUrl = incoming.resolvedUrl;
  }
  if (target.direct === null) target.direct = incoming.direct;
  if (incoming.direct === true) target.direct = true;
  if (target.dev === undefined) target.dev = incoming.dev;
  for (const dep of incoming.dependencies) {
    if (!target.dependencies.some((d) =>
      d.name.toLowerCase() === dep.name.toLowerCase() && d.spec === dep.spec)) {
      target.dependencies.push(dep);
    }
  }
  if (incoming.source === "lockfile") target.source = "lockfile";
  target.purl = buildPurl(target.ecosystem, target.sourceName, target.pinnedVersion);
}

/** Collect components from manifests + lockfiles + imported SBOMs.
 * Manifest entries merge into the matching lockfile entry (same
 * ecosystem+name) so direct/transitive and integrity data combine.
 * Throws "no-supply-input" when nothing usable was supplied. */
export function collectSupplyComponents(
  files: SourceFileInput[],
): SupplyInventory {
  const manifests: string[] = [];
  const lockfiles: string[] = [];
  const workflows: string[] = [];
  const sbomImports: string[] = [];
  const warnings: string[] = [];
  const byKey = new Map<string, SupplyComponent>();
  const manifestDeps: SupplyComponent[] = [];

  const add = (component: SupplyComponent) => {
    if (byKey.size >= SUPPLY_MAX_COMPONENTS) {
      warnings.push("component cap reached; extra components skipped");
      return;
    }
    const key = componentKeyOf(component);
    const existing = byKey.get(key);
    if (existing) mergeInto(existing, component);
    else byKey.set(key, component);
  };

  for (const file of files) {
    guardSize(file.name, file.text);
    if (isWorkflowFile(file.name)) { workflows.push(file.name); continue; }
    if (isLockfile(file.name)) {
      lockfiles.push(file.name);
      const parsed = parseLockfile(file.name, file.text) ?? [];
      if (!parsed.length) warnings.push(`${file.name}: no packages parsed`);
      for (const c of parsed) add(c);
      continue;
    }
    if (isManifest(file.name)) {
      manifests.push(file.name);
      const ecosystem = ecosystemForManifest(file.name);
      const ownLicenses = manifestLicenses(file.name, file.text);
      for (const dep of parseManifest(file.name, file.text)) {
        manifestDeps.push(makeComponent(
          ecosystem, dep.name, dep.version, dep.file, "manifest",
          { direct: true }));
      }
      void ownLicenses; // project license is not a dependency license
      continue;
    }
    const imported = tryParseSbomImport(file.name, file.text);
    if (imported) {
      sbomImports.push(file.name);
      for (const note of imported.notes) warnings.push(`${file.name}: ${note}`);
      for (const c of imported.components) add(c);
      continue;
    }
    warnings.push(`${file.name}: unsupported file type, skipped`);
  }

  // Merge manifest declarations into lockfile entries when possible.
  for (const dep of manifestDeps) {
    const sameName = [...byKey.values()].filter((c) =>
      c.ecosystem === dep.ecosystem &&
      c.sourceName.toLowerCase() === dep.sourceName.toLowerCase());
    const exact = sameName.find((c) =>
      dep.pinnedVersion && c.pinnedVersion === dep.pinnedVersion);
    const target = exact ?? (sameName.length === 1 ? sameName[0] : undefined);
    if (target) {
      target.direct = true;
      for (const m of dep.manifests) {
        if (!target.manifests.includes(m)) target.manifests.push(m);
      }
      // Keep the declared spec visible when the lockfile pinned it.
      if (!target.versionSpec || target.versionSpec === target.pinnedVersion) {
        target.versionSpec = dep.versionSpec;
      }
    } else {
      add(dep);
    }
  }

  const components = [...byKey.values()].sort((a, b) =>
    a.ecosystem.localeCompare(b.ecosystem) ||
    a.sourceName.toLowerCase().localeCompare(b.sourceName.toLowerCase()) ||
    (a.pinnedVersion ?? a.versionSpec)
      .localeCompare(b.pinnedVersion ?? b.versionSpec));
  for (const c of components) c.manifests.sort();
  if (!components.length && !workflows.length) {
    throw new Error("no-supply-input");
  }
  return {
    components,
    manifests: [...new Set(manifests)].sort(),
    lockfiles: [...new Set(lockfiles)].sort(),
    workflows: [...new Set(workflows)].sort(),
    sbomImports: [...new Set(sbomImports)].sort(),
    warnings,
  };
}

/* ---------------- dependency graph ---------------- */

export interface SupplyGraph {
  /** componentKey -> resolved dependency componentKeys */
  edges: Map<string, string[]>;
  direct: SupplyComponent[];
  transitive: SupplyComponent[];
  duplicates: Array<{ ecosystem: string; name: string; versions: string[] }>;
  /** Shortest path of componentKeys from a direct root to target. */
  parentPath: (targetKey: string) => string[] | null;
}

export function buildGraph(components: SupplyComponent[]): SupplyGraph {
  const byKey = new Map(components.map((c) => [componentKeyOf(c), c]));
  const byName = new Map<string, SupplyComponent[]>();
  for (const c of components) {
    const key = `${c.ecosystem}|${c.sourceName.toLowerCase()}`;
    byName.set(key, [...(byName.get(key) ?? []), c]);
  }
  const edges = new Map<string, string[]>();
  for (const c of components) {
    const resolved: string[] = [];
    for (const dep of c.dependencies) {
      const candidates = byName.get(
        `${c.ecosystem}|${dep.name.toLowerCase()}`) ?? [];
      const specPinned = pinnedVersion(dep.spec);
      const chosen = candidates.find((x) =>
        specPinned && x.pinnedVersion === specPinned) ?? candidates[0];
      if (chosen && componentKeyOf(chosen) !== componentKeyOf(c)) {
        const key = componentKeyOf(chosen);
        if (!resolved.includes(key)) resolved.push(key);
      }
    }
    edges.set(componentKeyOf(c), resolved);
  }
  const direct = components.filter((c) => c.direct === true);
  const reachable = new Set<string>();
  const queue = direct.map(componentKeyOf);
  while (queue.length) {
    const key = queue.shift() as string;
    if (reachable.has(key)) continue;
    reachable.add(key);
    for (const next of edges.get(key) ?? []) queue.push(next);
  }
  const transitive = components.filter((c) =>
    c.direct !== true && (c.direct === false || reachable.has(componentKeyOf(c))));
  const duplicates: SupplyGraph["duplicates"] = [];
  for (const [key, list] of byName) {
    const versions = [...new Set(list.map((c) =>
      c.pinnedVersion ?? c.versionSpec).filter(Boolean))];
    if (versions.length > 1) {
      const [ecosystem, name] = key.split("|");
      duplicates.push({ ecosystem, name, versions: versions.sort() });
    }
  }
  const parentPath = (targetKey: string): string[] | null => {
    if (!byKey.has(targetKey)) return null;
    const prev = new Map<string, string | null>();
    const bfs = direct.map(componentKeyOf);
    for (const key of bfs) prev.set(key, null);
    while (bfs.length) {
      const key = bfs.shift() as string;
      if (key === targetKey) break;
      for (const next of edges.get(key) ?? []) {
        if (!prev.has(next)) { prev.set(next, key); bfs.push(next); }
      }
    }
    if (!prev.has(targetKey)) return null;
    const path: string[] = [];
    let cursor: string | null = targetKey;
    while (cursor) { path.unshift(cursor); cursor = prev.get(cursor) ?? null; }
    return path;
  };
  return { edges, direct, transitive, duplicates, parentPath };
}

export interface InventoryDiff {
  added: SupplyComponent[];
  removed: SupplyComponent[];
  upgraded: Array<{ before: SupplyComponent; after: SupplyComponent }>;
  downgraded: Array<{ before: SupplyComponent; after: SupplyComponent }>;
  unchanged: number;
}

export function diffInventories(
  before: SupplyComponent[], after: SupplyComponent[],
): InventoryDiff {
  const keyOf = (c: SupplyComponent) =>
    `${c.ecosystem}|${c.sourceName.toLowerCase()}`;
  const beforeMap = new Map<string, SupplyComponent[]>();
  const afterMap = new Map<string, SupplyComponent[]>();
  for (const c of before) beforeMap.set(keyOf(c), [...(beforeMap.get(keyOf(c)) ?? []), c]);
  for (const c of after) afterMap.set(keyOf(c), [...(afterMap.get(keyOf(c)) ?? []), c]);
  const diff: InventoryDiff = {
    added: [], removed: [], upgraded: [], downgraded: [], unchanged: 0,
  };
  for (const [key, afterList] of afterMap) {
    const beforeList = beforeMap.get(key);
    if (!beforeList) { diff.added.push(...afterList); continue; }
    const beforeVersions = new Set(beforeList.map((c) => c.pinnedVersion ?? c.versionSpec));
    for (const c of afterList) {
      const version = c.pinnedVersion ?? c.versionSpec;
      if (beforeVersions.has(version)) { diff.unchanged++; continue; }
      const beforeOne = beforeList[0];
      if (beforeOne.pinnedVersion && c.pinnedVersion) {
        const cmp = compareVersions(c.pinnedVersion, beforeOne.pinnedVersion);
        if (cmp > 0) diff.upgraded.push({ before: beforeOne, after: c });
        else if (cmp < 0) diff.downgraded.push({ before: beforeOne, after: c });
        else diff.unchanged++;
      } else {
        diff.added.push(c);
      }
    }
  }
  for (const [key, beforeList] of beforeMap) {
    if (!afterMap.has(key)) diff.removed.push(...beforeList);
  }
  return diff;
}

/* ---------------- SBOM import ---------------- */

const PURL_ECOSYSTEM: Record<string, string> = {
  npm: "npm", pypi: "PyPI", maven: "Maven", composer: "Packagist",
  golang: "Go", cargo: "crates.io", pub: "Pub", gem: "RubyGems",
  nuget: "NuGet", swift: "SwiftURL",
};

function parsePurl(purl: string):
  { ecosystem: string; sourceName: string; version: string } | null {
  const m = purl.match(/^pkg:([a-z][a-z0-9.+-]*)\/(.+)$/i);
  if (!m) return null;
  const ecosystem = PURL_ECOSYSTEM[m[1].toLowerCase()] ?? m[1];
  let rest = m[2].split("?")[0].split("#")[0];
  let version = "";
  const at = rest.lastIndexOf("@");
  if (at > 0) { version = decodeURIComponent(rest.slice(at + 1)); rest = rest.slice(0, at); }
  const segments = rest.split("/").map((s) => decodeURIComponent(s));
  let sourceName = segments.join("/");
  if (ecosystem === "Maven" && segments.length >= 2) {
    sourceName = `${segments.slice(0, -1).join(".")}:${segments[segments.length - 1]}`;
  }
  return { ecosystem, sourceName, version };
}

export interface SbomImport {
  format: "cyclonedx" | "spdx";
  components: SupplyComponent[];
  notes: string[];
}

export function tryParseSbomImport(
  name: string, text: string,
): SbomImport | null {
  guardSize(name, text);
  const json = safeJson(text);
  if (!json) return null;
  if (json.bomFormat === "CycloneDX" && Array.isArray(json.components)) {
    const notes: string[] = [];
    const components: SupplyComponent[] = [];
    const refToKey = new Map<string, SupplyComponent>();
    for (const raw of json.components as Array<Record<string, unknown>>) {
      if (!raw || typeof raw !== "object") continue;
      const compName = supStr(raw.name);
      if (!compName) continue;
      const purl = supStr(raw.purl);
      const parsed = purl ? parsePurl(purl) : null;
      const group = supStr(raw.group);
      const ecosystem = parsed?.ecosystem ?? "generic";
      const sourceName = parsed?.sourceName ??
        (group ? `${group}/${compName}` : compName);
      const version = supStr(raw.version) || parsed?.version || "";
      const licenses: string[] = [];
      for (const entry of (raw.licenses as Array<Record<string, unknown>>) ?? []) {
        const lic = entry?.license as Record<string, unknown> | undefined;
        const id = supStr(lic?.id) || supStr(lic?.name) || supStr(entry?.expression);
        if (id) licenses.push(id);
      }
      const hashes: Record<string, string> = {};
      for (const h of (raw.hashes as Array<Record<string, unknown>>) ?? []) {
        const alg = supStr(h?.alg).toLowerCase().replace("-", "");
        if (alg && supStr(h?.content)) hashes[alg] = supStr(h.content);
      }
      const component = makeComponent(ecosystem, sourceName, version, name,
        "sbom-import", {
          pinnedVersion: version || null, licenses, hashes,
        });
      components.push(component);
      if (supStr(raw["bom-ref"])) refToKey.set(supStr(raw["bom-ref"]), component);
    }
    const deps = json.dependencies as Array<Record<string, unknown>>;
    if (Array.isArray(deps)) {
      for (const entry of deps) {
        const from = refToKey.get(supStr(entry?.ref));
        if (!from) continue;
        for (const ref of (entry.dependsOn as string[]) ?? []) {
          const to = refToKey.get(ref);
          if (to) from.dependencies.push({ name: to.sourceName, spec: to.pinnedVersion ?? "" });
        }
      }
    } else {
      notes.push("no dependencies section; graph edges unknown");
    }
    if (Array.isArray(json.vulnerabilities) && json.vulnerabilities.length) {
      notes.push("imported vulnerability section is not trusted as-is; " +
        "re-correlate against an imported intel dataset");
    }
    return { format: "cyclonedx", components, notes };
  }
  if (typeof json.spdxVersion === "string" && Array.isArray(json.packages)) {
    const notes: string[] = [];
    const components: SupplyComponent[] = [];
    const idToComponent = new Map<string, SupplyComponent>();
    for (const raw of json.packages as Array<Record<string, unknown>>) {
      if (!raw || typeof raw !== "object") continue;
      const compName = supStr(raw.name);
      if (!compName) continue;
      let purl = "";
      for (const ref of (raw.externalRefs as Array<Record<string, unknown>>) ?? []) {
        if (ref?.referenceType === "purl") purl = supStr(ref.referenceLocator);
      }
      const parsed = purl ? parsePurl(purl) : null;
      const ecosystem = parsed?.ecosystem ?? "generic";
      const sourceName = parsed?.sourceName ?? compName;
      const version = supStr(raw.versionInfo) || parsed?.version || "";
      const declared = supStr(raw.licenseDeclared);
      const licenses = declared && declared !== "NOASSERTION" && declared !== "NONE"
        ? [declared] : [];
      const hashes: Record<string, string> = {};
      for (const sum of (raw.checksums as Array<Record<string, unknown>>) ?? []) {
        const alg = supStr(sum?.algorithm).toLowerCase().replace("-", "");
        if (alg && supStr(sum?.checksumValue)) hashes[alg] = supStr(sum.checksumValue);
      }
      const component = makeComponent(ecosystem, sourceName, version, name,
        "sbom-import", {
          pinnedVersion: version || null, licenses, hashes,
          resolvedUrl: supStr(raw.downloadLocation) &&
            supStr(raw.downloadLocation) !== "NOASSERTION"
            ? supStr(raw.downloadLocation) : undefined,
        });
      components.push(component);
      if (supStr(raw.SPDXID)) idToComponent.set(supStr(raw.SPDXID), component);
    }
    const relationships = json.relationships as Array<Record<string, unknown>>;
    if (Array.isArray(relationships)) {
      for (const rel of relationships) {
        if (rel?.relationshipType !== "DEPENDS_ON") continue;
        const from = idToComponent.get(supStr(rel.spdxElementId));
        const to = idToComponent.get(supStr(rel.relatedSpdxElement));
        if (from && to) {
          from.dependencies.push({ name: to.sourceName, spec: to.pinnedVersion ?? "" });
        }
      }
    } else {
      notes.push("no relationships; graph edges unknown");
    }
    return { format: "spdx", components, notes };
  }
  return null;
}

/* ---------------- license compliance (indicators only) ---------------- */

export type LicenseClass =
  "permissive" | "weak-copyleft" | "strong-copyleft" | "unknown";

const LICENSE_CLASSES: Record<string, LicenseClass> = {
  "mit": "permissive", "mit-0": "permissive", "apache-2.0": "permissive",
  "bsd-2-clause": "permissive", "bsd-3-clause": "permissive",
  "bsd": "permissive", "isc": "permissive", "unlicense": "permissive",
  "cc0-1.0": "permissive", "zlib": "permissive", "python-2.0": "permissive",
  "mpl-2.0": "weak-copyleft", "epl-1.0": "weak-copyleft",
  "epl-2.0": "weak-copyleft", "lgpl-2.0": "weak-copyleft",
  "lgpl-2.1": "weak-copyleft", "lgpl-3.0": "weak-copyleft",
  "lgpl-2.0-only": "weak-copyleft", "lgpl-2.1-only": "weak-copyleft",
  "lgpl-3.0-only": "weak-copyleft", "lgpl-3.0-or-later": "weak-copyleft",
  "gpl-2.0": "strong-copyleft", "gpl-3.0": "strong-copyleft",
  "gpl-2.0-only": "strong-copyleft", "gpl-3.0-only": "strong-copyleft",
  "gpl-2.0-or-later": "strong-copyleft", "gpl-3.0-or-later": "strong-copyleft",
  "agpl-3.0": "strong-copyleft", "agpl-3.0-only": "strong-copyleft",
  "agpl-3.0-or-later": "strong-copyleft",
};

/** Classify a declared license string. Expressions are split on
 * AND/OR/WITH; the strongest class wins. Unknown stays unknown. */
export function classifyLicense(raw: string): LicenseClass {
  const parts = raw.split(/\s+(?:AND|OR|WITH)\s+|[()]/i)
    .map((p) => p.trim().toLowerCase()).filter(Boolean);
  if (!parts.length) return "unknown";
  const order: LicenseClass[] =
    ["permissive", "weak-copyleft", "strong-copyleft", "unknown"];
  let result: LicenseClass = "permissive";
  let anyKnown = false;
  for (const part of parts) {
    const cls = LICENSE_CLASSES[part];
    if (!cls) continue;
    anyKnown = true;
    if (order.indexOf(cls) > order.indexOf(result)) result = cls;
  }
  return anyKnown ? result : "unknown";
}

/* ---------------- typosquat indicators ---------------- */

const WELL_KNOWN: Record<string, string[]> = {
  npm: ["react", "react-dom", "lodash", "express", "axios", "chalk",
    "commander", "debug", "typescript", "webpack", "eslint", "prettier",
    "vue", "angular", "next", "jest", "mocha", "moment", "underscore",
    "request", "async", "colors", "yargs", "inquirer", "fs-extra",
    "glob", "minimist", "semver", "uuid", "dotenv", "cors", "mongoose",
    "socket.io", "three", "jquery", "bootstrap", "tailwindcss"],
  PyPI: ["requests", "numpy", "pandas", "django", "flask", "pytest",
    "setuptools", "pip", "wheel", "pillow", "cryptography", "pyyaml",
    "sqlalchemy", "beautifulsoup4", "scipy", "matplotlib", "tensorflow",
    "torch", "urllib3", "certifi", "click", "jinja2", "werkzeug"],
  "crates.io": ["serde", "tokio", "rand", "regex", "clap", "anyhow",
    "thiserror", "reqwest", "log", "env_logger", "chrono", "uuid",
    "itertools", "lazy_static", "syn", "quote", "proc-macro2"],
  RubyGems: ["rails", "rake", "bundler", "rspec", "devise", "puma",
    "sidekiq", "nokogiri", "activerecord", "sinatra", "json", "minitest"],
  Packagist: ["laravel/framework", "symfony/console", "guzzlehttp/guzzle",
    "phpunit/phpunit", "monolog/monolog", "nesbot/carbon"],
  Go: ["github.com/spf13/cobra", "github.com/gin-gonic/gin",
    "github.com/stretchr/testify", "golang.org/x/crypto"],
  Maven: ["org.apache.logging.log4j:log4j-core", "com.google.guava:guava",
    "org.springframework:spring-core", "junit:junit",
    "com.fasterxml.jackson.core:jackson-databind"],
};

/** Levenshtein distance with early exit: returns maxDistance + 1 as
 * soon as the distance provably exceeds maxDistance (Phase 22 perf:
 * typosquat checks run per component against the well-known list). */
function editDistance(a: string, b: string, maxDistance: number): number {
  if (Math.abs(a.length - b.length) > maxDistance) return maxDistance + 1;
  const cols = b.length + 1;
  let prev = Array.from({ length: cols }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j < cols; j++) {
      cur[j] = Math.min(
        prev[j] + 1, cur[j - 1] + 1,
        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (cur[j] < rowMin) rowMin = cur[j];
    }
    if (rowMin > maxDistance) return maxDistance + 1;
    prev = cur;
  }
  return prev[cols - 1];
}

/** Returns the well-known name this package closely resembles, or
 * null. Indicator only — resemblance is not proof of malice. */
const typosquatTargets = new Map<string, Array<{
  candidate: string; target: string; stripped: string; threshold: number;
}>>();

export function typosquatCandidate(
  ecosystem: string, sourceName: string,
): string | null {
  const known = WELL_KNOWN[ecosystem];
  if (!known) return null;
  const name = sourceName.toLowerCase();
  if (known.includes(name)) return null;
  const bare = name.startsWith("@") ? name.split("/").slice(1).join("/") : name;
  const fullName = ecosystem === "Maven" || ecosystem === "Go" ||
    ecosystem === "Packagist";
  const compare = fullName ? name : bare;
  const compareStripped = compare.replace(/[-_.]/g, "");
  let targets = typosquatTargets.get(ecosystem);
  if (!targets) {
    targets = known.map((candidate) => {
      const target = fullName ? candidate
        : candidate.includes(":") ? candidate.split(":")[1]
        : candidate.split("/").pop() ?? candidate;
      return {
        candidate, target,
        stripped: target.replace(/[-_.]/g, ""),
        threshold: target.length >= 8 ? 2 : 1,
      };
    });
    typosquatTargets.set(ecosystem, targets);
  }
  for (const { candidate, target, stripped, threshold } of targets) {
    if (compare === target) continue;
    const separatorSwap = compareStripped === stripped;
    if (separatorSwap ||
        (Math.abs(compare.length - target.length) <= 2 &&
          editDistance(compare, target, threshold) <= threshold)) {
      return candidate;
    }
  }
  return null;
}

/* ---------------- findings ---------------- */

const SUP_TEXT: Record<string, { explanation: LocalizedText; remediation: LocalizedText }> = {
  "SUP-001": {
    explanation: LS("এই dependency-র license তথ্য ফাইলে পাওয়া যায়নি। License অজানা থাকলে ব্যবহারের শর্ত নিশ্চিত করা যায় না — হাতে যাচাই করুন।", "No license information was found for this dependency in the supplied files. Without it, usage terms cannot be confirmed — review manually."),
    remediation: LS("Package-এর অফিসিয়াল license দেখে নিন এবং manifest/lockfile-এ license তথ্য রাখুন।", "Check the package's official license and keep license metadata in the manifest/lockfile."),
  },
  "SUP-002": {
    explanation: LS("ঘোষিত license চেনা SPDX তালিকায় নেই, তাই শ্রেণি নির্ধারণ করা যায়নি — হাতে যাচাই করুন।", "The declared license is not a recognized SPDX identifier, so it could not be classified — review manually."),
    remediation: LS("সঠিক SPDX license ID ব্যবহার করুন (যেমন MIT, Apache-2.0)।", "Use a correct SPDX license identifier (for example MIT, Apache-2.0)."),
  },
  "SUP-003": {
    explanation: LS("এই dependency-তে copyleft (GPL/AGPL ধরনের) license আছে। বাণিজ্যিক/বন্ধ-সোর্স ব্যবহারে শর্ত প্রযোজ্য হতে পারে — এটি আইনি সিদ্ধান্ত নয়, হাতে যাচাই করুন।", "This dependency declares a copyleft (GPL/AGPL-style) license. Conditions may apply for commercial/closed-source use — this is not a legal conclusion; review manually."),
    remediation: LS("License-এর শর্ত পড়ুন; প্রয়োজনে বিকল্প package বা আইনি পরামর্শ নিন।", "Read the license terms; consider an alternative package or legal advice if needed."),
  },
  "SUP-004": {
    explanation: LS("একই package-এর বিভিন্ন entry-তে ভিন্ন license তথ্য আছে — metadata অসঙ্গত।", "Different entries for the same package declare different licenses — inconsistent metadata."),
    remediation: LS("কোন licenseটি সঠিক তা অফিসিয়াল উৎস থেকে যাচাই করুন।", "Verify which license is correct from the official source."),
  },
  "SUP-005": {
    explanation: LS("Package-এর নাম একটি পরিচিত package-এর নামের খুব কাছাকাছি (typosquatting-এর ইঙ্গিত হতে পারে)। নাম মিললেই ক্ষতিকর নয় — উৎস যাচাই করুন।", "This package name closely resembles a well-known package (a possible typosquatting indicator). Resemblance alone is not proof of malice — verify the source."),
    remediation: LS("নাম, publisher ও download সংখ্যা অফিসিয়াল registry-তে মিলিয়ে দেখুন; ভুল হলে সঠিক package নিন।", "Compare name, publisher and downloads on the official registry; switch to the intended package if this is a mistake."),
  },
  "SUP-006": {
    explanation: LS("নামটি internal/private ধরনের মনে হলেও public registry থেকে এসেছে — dependency confusion-এর ইঙ্গিত হতে পারে।", "The name looks internal/private yet resolves from a public registry — a possible dependency-confusion indicator."),
    remediation: LS("Internal package হলে private registry/scope ব্যবহার করুন এবং public নামটি reserve/block করুন।", "For internal packages use a private registry/scope and reserve or block the public name."),
  },
  "SUP-007": {
    explanation: LS("Version নির্দিষ্ট করে pin করা নেই (range/unpinned), ফলে অপ্রত্যাশিত নতুন version ঢুকে যেতে পারে।", "The version is not pinned to one concrete release (range/unpinned), so an unexpected new version can enter."),
    remediation: LS("Lockfile ব্যবহার করুন এবং version pin করে রাখুন।", "Use a lockfile and pin versions."),
  },
  "SUP-008": {
    explanation: LS("Lockfile entry-তে integrity hash নেই, তাই download করা package বদলানো হয়েছে কিনা যাচাই করা যায় না।", "The lockfile entry has no integrity hash, so a tampered download cannot be detected."),
    remediation: LS("Integrity hashসহ lockfile আবার তৈরি করুন।", "Regenerate the lockfile with integrity hashes."),
  },
  "SUP-009": {
    explanation: LS("Dependency registry-র বাইরের উৎস (git/URL/file) থেকে আসছে — যাচাই কঠিন এবং বদলে যেতে পারে।", "This dependency comes from a non-registry source (git/URL/file) — harder to verify and can change."),
    remediation: LS("সম্ভব হলে registry সংস্করণ ও নির্দিষ্ট commit/hash pin ব্যবহার করুন।", "Prefer a registry release, or pin an exact commit/hash."),
  },
  "SUP-010": {
    explanation: LS("একই package-এর একাধিক version একসাথে আছে — conflict ও বাড়তি আক্রমণ-পৃষ্ঠ তৈরি হয়।", "Multiple versions of the same package are present — conflicts and extra attack surface."),
    remediation: LS("Version একটিতে মেলানোর চেষ্টা করুন (dedupe/upgrade)।", "Try to converge on one version (dedupe/upgrade)."),
  },
  "SUP-011": {
    explanation: LS("Manifest-এ ঘোষিত version আর lockfile-এর version মিলছে না — lockfile পুরনো বা হাতে বদলানো হতে পারে।", "The manifest-declared version does not match the lockfile — the lockfile may be stale or hand-edited."),
    remediation: LS("Lockfile আবার তৈরি করে commit করুন।", "Regenerate and commit the lockfile."),
  },
  "SUP-012": {
    explanation: LS("Integrity hash-এর format ঠিক মনে হচ্ছে না — lockfile নষ্ট বা বদলানো হতে পারে।", "The integrity hash format looks malformed — the lockfile may be corrupt or tampered with."),
    remediation: LS("Lockfile আবার তৈরি করুন এবং পার্থক্য যাচাই করুন।", "Regenerate the lockfile and review the difference."),
  },
  "SUP-013": {
    explanation: LS("আগের scan-এর তুলনায় অপ্রত্যাশিত পরিবর্তন (downgrade বা নতুন non-registry dependency)।", "Unexpected change versus the previous scan (downgrade or new non-registry dependency)."),
    remediation: LS("পরিবর্তনটি ইচ্ছাকৃত কিনা যাচাই করুন।", "Verify the change was intentional."),
  },
  "SUP-014": {
    explanation: LS("দুর্বল packageটি সরাসরি নয়, অন্য dependency-র মাধ্যমে (transitive) এসেছে।", "The vulnerable package arrived transitively through another dependency, not directly."),
    remediation: LS("মূল (parent) dependency update করুন বা override/resolution দিয়ে fixed version বাধ্য করুন।", "Update the parent dependency, or force the fixed version with an override/resolution."),
  },
  "SUP-015": {
    explanation: LS("Package ফাইলের hash lockfile-এর integrity hash-এর সঙ্গে মিলছে না — ফাইল বদলানো হয়ে থাকতে পারে।", "The package file hash does not match the lockfile integrity hash — the file may have been altered."),
    remediation: LS("ফাইলটি ব্যবহার করবেন না; বিশ্বস্ত registry থেকে আবার নিন।", "Do not use the file; re-download from a trusted registry."),
  },
};

function supSpec(
  id: string, severity: Severity, confidence: number,
  evidence: string, referenceValue: string,
  verification: "CONFIRMED" | "POTENTIAL" = "POTENTIAL",
): FindingSpec {
  const text = SUP_TEXT[id];
  return {
    id, ruleId: id, category: "supply-chain", severity, confidence,
    evidence: redact(evidence), referenceValue,
    explanation: text.explanation, remediation: text.remediation,
    verification,
  };
}

const HASH_FORMATS: Record<string, RegExp> = {
  sha1: /^[0-9a-f]{40}$/i,
  sha256: /^[0-9a-f]{64}$/i,
  sha512: /^(?:[0-9a-f]{128}|[A-Za-z0-9+/]{86}==)$/i,
  sha384: /^(?:[0-9a-f]{96}|[A-Za-z0-9+/]{64})$/i,
};

export interface SupplyAnalysis {
  inventory: SupplyInventory;
  graph: SupplyGraph;
  matches: DependencyMatch[];
  result: AnalysisResult;
}

/** Full supply-chain analysis over supplied files. Vulnerability
 * matching reuses the Phase 16 intel store; with no dataset imported
 * there are zero vulnerability findings (honest empty state). */
export function analyzeSupplyChain(
  files: SourceFileInput[], store?: IntelStore | null,
  previous?: SupplyComponent[],
): SupplyAnalysis {
  const inventory = collectSupplyComponents(files);
  const { components } = inventory;
  const graph = buildGraph(components);
  const specs: FindingSpec[] = [];
  const refOf = (c: SupplyComponent) => c.manifests[0] ?? c.sourceName;
  const label = (c: SupplyComponent) =>
    `${c.sourceName}@${c.pinnedVersion ?? c.versionSpec ?? "?"}`;

  // License compliance indicators.
  const licensesByName = new Map<string, Set<string>>();
  for (const c of components) {
    const key = `${c.ecosystem}|${c.sourceName.toLowerCase()}`;
    const set = licensesByName.get(key) ?? new Set<string>();
    for (const lic of c.licenses) set.add(lic);
    licensesByName.set(key, set);
    if (!c.licenses.length) {
      specs.push(supSpec("SUP-001", "LOW", 70,
        `${label(c)} (${c.ecosystem}) declares no license in the supplied files`,
        refOf(c)));
    } else {
      for (const lic of c.licenses) {
        const cls = classifyLicense(lic);
        if (cls === "unknown") {
          specs.push(supSpec("SUP-002", "LOW", 75,
            `${label(c)} declares unrecognized license "${lic}"`, refOf(c)));
        } else if (cls === "strong-copyleft") {
          specs.push(supSpec("SUP-003", "MEDIUM", 80,
            `${label(c)} declares copyleft license "${lic}" — manual review`,
            refOf(c)));
        }
      }
    }
  }
  for (const [key, set] of licensesByName) {
    if (set.size > 1) {
      specs.push(supSpec("SUP-004", "LOW", 80,
        `${key.split("|")[1]} has inconsistent licenses: ${[...set].join(", ")}`,
        key.split("|")[1]));
    }
  }

  // Supply-chain risk indicators.
  const lockfileEcosystems = new Set(
    inventory.lockfiles.map((f) => LOCKFILE_ECOSYSTEM[baseName(f)]));
  for (const c of components) {
    const typo = typosquatCandidate(c.ecosystem, c.sourceName);
    if (typo) {
      specs.push(supSpec("SUP-005", "MEDIUM", 55,
        `${label(c)} closely resembles well-known "${typo}" (${c.ecosystem}) — indicator only`,
        refOf(c)));
    }
    if (/(^|[-_/@])(internal|private|corp|intranet|inhouse)([-_/@]|$)/i
        .test(c.sourceName) &&
        c.resolvedUrl && /registry\.(npmjs|yarnpkg)\.com|pypi\.org|crates\.io|rubygems\.org/i
          .test(c.resolvedUrl)) {
      specs.push(supSpec("SUP-006", "MEDIUM", 60,
        `${label(c)} looks internal but resolved from a public registry`,
        refOf(c)));
    }
    if (!c.pinnedVersion) {
      specs.push(supSpec("SUP-007", "LOW", 85,
        `${c.sourceName} version spec "${c.versionSpec || "(none)"}" is not pinned`,
        refOf(c), "CONFIRMED"));
    }
    if (c.source === "lockfile" && lockfileEcosystems.has(c.ecosystem) &&
        ["npm", "crates.io", "Packagist", "Pub"].includes(c.ecosystem) &&
        !Object.keys(c.hashes).length) {
      specs.push(supSpec("SUP-008", "LOW", 80,
        `${label(c)} lockfile entry has no integrity hash`, refOf(c), "CONFIRMED"));
    }
    const specText = `${c.versionSpec} ${c.resolvedUrl ?? ""}`;
    if (/^(?:git\+|https?:|file:)/.test(c.versionSpec.trim()) ||
        (c.resolvedUrl && /github\.com|gitlab\.com|bitbucket\.org/i.test(c.resolvedUrl) &&
         !/registry/i.test(c.resolvedUrl))) {
      specs.push(supSpec("SUP-009", "MEDIUM", 75,
        `${label(c)} comes from a non-registry source: ${specText.trim().slice(0, 160)}`,
        refOf(c), "CONFIRMED"));
    }
    for (const [alg, value] of Object.entries(c.hashes)) {
      const format = HASH_FORMATS[alg];
      if (format && !format.test(value)) {
        specs.push(supSpec("SUP-012", "MEDIUM", 85,
          `${label(c)} ${alg} integrity hash is malformed`, refOf(c), "CONFIRMED"));
      }
    }
  }
  for (const dup of graph.duplicates) {
    specs.push(supSpec("SUP-010", "LOW", 90,
      `${dup.name} (${dup.ecosystem}) present in versions ${dup.versions.join(", ")}`,
      dup.name, "CONFIRMED"));
  }

  // Manifest vs lockfile consistency.
  const manifestDeps: Array<{ name: string; spec: string; ecosystem: string; file: string }> = [];
  for (const file of files) {
    if (!isManifest(file.name)) continue;
    const ecosystem = ecosystemForManifest(file.name);
    for (const dep of parseManifest(file.name, file.text)) {
      manifestDeps.push({ name: dep.name, spec: dep.version, ecosystem, file: dep.file });
    }
  }
  for (const dep of manifestDeps) {
    const declared = pinnedVersion(dep.spec);
    if (!declared) continue;
    const locked = components.filter((c) =>
      c.source === "lockfile" && c.ecosystem === dep.ecosystem &&
      c.sourceName.toLowerCase() === dep.name.toLowerCase());
    if (locked.length && !locked.some((c) => c.pinnedVersion === declared)) {
      specs.push(supSpec("SUP-011", "MEDIUM", 90,
        `${dep.name} manifest pins ${declared} but lockfile has ` +
        locked.map((c) => c.pinnedVersion ?? "?").join(", "),
        dep.file, "CONFIRMED"));
    }
  }

  // Unexpected changes versus a previous inventory.
  if (previous?.length) {
    const diff = diffInventories(previous, components);
    for (const d of diff.downgraded) {
      specs.push(supSpec("SUP-013", "MEDIUM", 85,
        `${d.after.sourceName} downgraded ${d.before.pinnedVersion} -> ${d.after.pinnedVersion}`,
        refOf(d.after), "CONFIRMED"));
    }
    for (const c of diff.added) {
      if (c.resolvedUrl && /github\.com|gitlab\.com/i.test(c.resolvedUrl)) {
        specs.push(supSpec("SUP-013", "MEDIUM", 70,
          `new non-registry dependency ${label(c)} since previous scan`,
          refOf(c)));
      }
    }
  }

  // Vulnerability correlation via Phase 16 intel (evidence-backed).
  let matches: DependencyMatch[] = [];
  let datasetLabel = "no dataset imported";
  if (store && store.stats().datasets.length) {
    datasetLabel = store.stats().datasets
      .map((d) => `${d.name} ${d.version}`).join(", ");
    matches = matchDependencies(components.map((c) => ({
      name: c.sourceName, version: c.pinnedVersion ?? c.versionSpec,
      ecosystem: c.ecosystem, file: c.manifests[0],
    })), store);
    const byKey = new Map(components.map((c) => [componentKeyOf(c), c]));
    for (const match of matches) {
      const record = match.record;
      const fixed = record.affected.flatMap((p) =>
        p.ranges.map((r) => r.fixed).filter(Boolean))[0];
      const target = components.find((c) =>
        c.ecosystem === (match.dep.ecosystem ?? "generic") &&
        c.sourceName.toLowerCase() === match.dep.name.toLowerCase() &&
        c.pinnedVersion === match.pinned);
      const path = target ? graph.parentPath(componentKeyOf(target)) : null;
      const via = path && path.length > 1
        ? `; introduced via ${path.map((k) => byKey.get(k)?.sourceName ?? k).join(" -> ")}`
        : "";
      specs.push({
        id: "INT-001", ruleId: "INT-001", category: "dependency",
        severity: record.severity,
        confidence: match.ecosystemExact ? 95 : 85,
        referenceValue: match.dep.file ?? match.dep.name,
        evidence: redact(
          `${match.dep.name} ${match.pinned} matches ${record.id}` +
          (record.aliases.length ? ` (${record.aliases.join(", ")})` : "") + " " +
          `affected ${match.matchedRange} (dataset: ${datasetLabel})` +
          (record.cvssScore !== undefined ? `; CVSS ${record.cvssScore}` : "") +
          (record.knownExploited ? "; CISA KEV known-exploited" : "") +
          (fixed ? `; fixed in ${fixed}` : "") + via),
        explanation: LS(
          "এই dependency-র সংস্করণ আমদানি করা vulnerability dataset-এর পরিচিত দুর্বল range-এর মধ্যে পড়ে।",
          "This dependency version falls inside a known-vulnerable range from the imported vulnerability dataset."),
        remediation: LS(
          "Dataset-এ উল্লেখিত fixed সংস্করণ বা তার পরের সংস্করণে update করুন।",
          "Update to the fixed version named in the dataset (or later)."),
        verification: "CONFIRMED",
        cwe: record.cwes[0],
        intel: {
          cveId: record.id.startsWith("CVE-") ? record.id : undefined,
          cvssScore: record.cvssScore,
          knownExploited: Boolean(record.knownExploited),
          dataset: datasetLabel,
        },
      });
      if (target && target.direct !== true && path && path.length > 1) {
        specs.push(supSpec("SUP-014", "MEDIUM", 85,
          `${match.dep.name} ${match.pinned} (${record.id}) introduced via ` +
          path.map((k) => byKey.get(k)?.sourceName ?? k).join(" -> "),
          refOf(target), "CONFIRMED"));
      }
    }
  }

  // GitHub Actions workflow analysis.
  for (const file of files) {
    if (isWorkflowFile(file.name)) {
      specs.push(...workflowSpecs(file.name, file.text,
        files.map((f) => f.name)));
    }
  }

  const stats = store?.stats();
  const result = makeResult("web-supply-chain",
    { kind: "source", value: inventory.manifests[0] ??
      inventory.lockfiles[0] ?? inventory.sbomImports[0] ??
      inventory.workflows[0] ?? "supply-chain" },
    specs, {
      components: String(components.length),
      direct: String(graph.direct.length),
      transitive: String(graph.transitive.length),
      duplicates: String(graph.duplicates.length),
      manifests: inventory.manifests.join(", ") || "none",
      lockfiles: inventory.lockfiles.join(", ") || "none",
      workflows: inventory.workflows.join(", ") || "none",
      sbomImports: inventory.sbomImports.join(", ") || "none",
      vulnerableMatches: String(matches.length),
      datasets: datasetLabel,
      datasetFreshness: stats?.datasets.length
        ? (stats.stale ? "stale — dataset may be outdated" : "current")
        : "no dataset imported; vulnerability matching not performed",
      warnings: inventory.warnings.join(" | ") || "none",
    });
  return { inventory, graph, matches, result };
}

/** Verify a user-supplied package file against a component's declared
 * integrity hash. Returns null when no comparable hash exists. */
export function verifyPackageIntegrity(
  component: SupplyComponent, data: Uint8Array,
): { algorithm: string; match: boolean; expected: string; actual: string } | null {
  const sha512 = component.hashes.sha512;
  if (sha512) {
    const hex = sha512Bytes(data);
    const bytes = new Uint8Array(hex.match(/../g)?.map((h) =>
      parseInt(h, 16)) ?? []);
    let binary = "";
    for (const b of bytes) binary += String.fromCharCode(b);
    const base64 = btoa(binary);
    const match = /^[0-9a-f]{128}$/i.test(sha512)
      ? hex.toLowerCase() === sha512.toLowerCase() : base64 === sha512;
    return { algorithm: "sha512", match, expected: sha512, actual: base64 };
  }
  const sha256 = component.hashes.sha256;
  if (sha256 && /^[0-9a-f]{64}$/i.test(sha256)) {
    const actual = sha256Bytes(data);
    return {
      algorithm: "sha256",
      match: actual.toLowerCase() === sha256.toLowerCase(),
      expected: sha256, actual,
    };
  }
  return null;
}

/* ---------------- GitHub Actions workflow security ---------------- */

const CICD_TEXT: Record<string, { explanation: LocalizedText; remediation: LocalizedText }> = {
  "CICD-001": {
    explanation: LS("Third-party action নির্দিষ্ট commit SHA দিয়ে pin করা নেই (tag/branch বদলে যেতে পারে)।", "A third-party action is not pinned to a full commit SHA (tags/branches can move)."),
    remediation: LS("Action-কে পূর্ণ 40-অক্ষরের commit SHA দিয়ে pin করুন।", "Pin the action to a full 40-character commit SHA."),
  },
  "CICD-002": {
    explanation: LS("Workflow-এ অতিরিক্ত permission (write-all বা অপ্রয়োজনীয় write) দেওয়া আছে।", "The workflow grants excessive permissions (write-all or unneeded write access)."),
    remediation: LS("permissions: contents: read দিয়ে শুরু করুন, দরকারি write আলাদা করে দিন।", "Start from permissions: contents: read and grant only the writes actually needed."),
  },
  "CICD-003": {
    explanation: LS("pull_request_target-এর সঙ্গে PR-এর code checkout করা হয়েছে — fork থেকে আসা code secretসহ চলতে পারে।", "pull_request_target combined with checking out the PR head — fork code can run with secrets available."),
    remediation: LS("PR head checkout বাদ দিন, অথবা pull_request trigger ব্যবহার করুন।", "Remove the PR-head checkout, or use the pull_request trigger instead."),
  },
  "CICD-004": {
    explanation: LS("Secret log-এ ছাপা বা env-তে ফাঁস হওয়ার ধরন দেখা গেছে (মান redacted)।", "A pattern that can leak secrets into logs/env was found (values redacted)."),
    remediation: LS("Secret কখনো echo/print করবেন না; masked env হিসেবে ব্যবহার করুন।", "Never echo/print secrets; pass them as masked environment values."),
  },
  "CICD-005": {
    explanation: LS("Internet থেকে script নামিয়ে সরাসরি shell-এ চালানো হচ্ছে (curl | bash ধরন) — যাচাই ছাড়া code চলছে।", "A script is downloaded and piped straight into a shell (curl | bash pattern) — unverified code execution."),
    remediation: LS("Script নামিয়ে hash যাচাই করে তারপর চালান, অথবা package manager ব্যবহার করুন।", "Download, verify the hash, then run — or use a package manager."),
  },
  "CICD-006": {
    explanation: LS("Workflow-এ কোনো permissions সীমা ঘোষণা করা নেই — default token permission বেশি হতে পারে।", "The workflow declares no permissions limit — the default token permissions may be broader than needed."),
    remediation: LS("শীর্ষে permissions: contents: read যোগ করুন।", "Add permissions: contents: read at the top level."),
  },
  "CICD-007": {
    explanation: LS("Dependency review ধাপ দেখা যায়নি — নতুন dependency যাচাই ছাড়া ঢুকতে পারে (তথ্যমূলক)।", "No dependency-review step was found — new dependencies can enter unreviewed (informational)."),
    remediation: LS("actions/dependency-review-action যোগ করার কথা ভাবুন।", "Consider adding actions/dependency-review-action."),
  },
  "CICD-008": {
    explanation: LS("Action-এর উৎস যাচাইযোগ্য নয় (local path বা অজানা reference)।", "An action reference cannot be verified (local path or unknown reference)."),
    remediation: LS("পরিচিত publisher-এর action SHA দিয়ে pin করে ব্যবহার করুন।", "Use actions from known publishers, pinned by SHA."),
  },
};

function cicdSpec(
  id: string, severity: Severity, confidence: number,
  evidence: string, file: string,
  verification: "CONFIRMED" | "POTENTIAL" = "CONFIRMED",
): FindingSpec {
  const text = CICD_TEXT[id];
  return {
    id, ruleId: id, category: "ci-cd", severity, confidence,
    evidence: redact(evidence), referenceValue: file,
    explanation: text.explanation, remediation: text.remediation,
    verification,
  };
}

/** Static GitHub Actions workflow analysis (safe YAML subset). */
export function workflowSpecs(
  name: string, text: string, allFileNames: string[] = [],
): FindingSpec[] {
  guardSize(name, text);
  const specs: FindingSpec[] = [];
  let doc: Record<string, unknown> | null = null;
  try {
    const parsed = parseYamlSubset(text);
    if (parsed && typeof parsed === "object") {
      doc = parsed as Record<string, unknown>;
    }
  } catch { doc = null; }
  const lines = text.split(/\r?\n/);
  const lineOf = (needle: string) =>
    Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);

  // Action pinning (line-based: reliable even when YAML subset fails).
  let hasDependencyReview = false;
  for (const line of lines) {
    const m = line.match(/^\s*-?\s*uses:\s*["']?([^\s"']+)["']?\s*$/);
    if (!m) continue;
    const ref = m[1];
    if (/dependency-review/i.test(ref)) hasDependencyReview = true;
    if (ref.startsWith("./") || ref.startsWith("docker://")) {
      specs.push({ ...cicdSpec("CICD-008", "LOW", 70,
        `${name}:${lineOf(ref)} uses unverifiable action reference ${ref}`, name),
        line: lineOf(ref) });
      continue;
    }
    const at = ref.lastIndexOf("@");
    const pin = at > 0 ? ref.slice(at + 1) : "";
    if (!/^[0-9a-f]{40}$/i.test(pin)) {
      specs.push({ ...cicdSpec("CICD-001", "MEDIUM", 90,
        `${name}:${lineOf(ref)} action ${ref} is not pinned to a full commit SHA`,
        name), line: lineOf(ref) });
    }
  }

  // Permissions.
  const permissions = doc?.permissions;
  if (permissions === undefined) {
    specs.push(cicdSpec("CICD-006", "LOW", 85,
      `${name} declares no top-level permissions limit`, name));
  } else if (permissions === "write-all") {
    specs.push(cicdSpec("CICD-002", "HIGH", 95,
      `${name} grants permissions: write-all`, name));
  } else if (permissions && typeof permissions === "object") {
    const writes = Object.entries(permissions as Record<string, unknown>)
      .filter(([, v]) => v === "write").map(([k]) => k);
    if (writes.length > 1) {
      specs.push(cicdSpec("CICD-002", "MEDIUM", 75,
        `${name} grants write to ${writes.join(", ")}`, name, "POTENTIAL"));
    }
  }

  // pull_request_target + PR head checkout.
  const triggers = doc?.on ?? doc?.["true"];
  const triggerText = JSON.stringify(triggers ?? "");
  const hasPrTarget = /pull_request_target/.test(triggerText) ||
    /pull_request_target/.test(text);
  const checksOutPrHead =
    /ref:\s*["']?\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)/.test(text) ||
    /ref:\s*["']?\$\{\{\s*github\.head_ref/.test(text);
  if (hasPrTarget && checksOutPrHead) {
    specs.push(cicdSpec("CICD-003", "CRITICAL", 90,
      `${name} uses pull_request_target and checks out the PR head`, name));
  }

  // Secret leakage + curl|bash patterns in run scripts (redacted).
  lines.forEach((line, idx) => {
    if (/\becho\b.*\$\{\{\s*secrets\./.test(line) ||
        /\bprintenv\b/.test(line) && /secret/i.test(line)) {
      specs.push({ ...cicdSpec("CICD-004", "HIGH", 85,
        `${name}:${idx + 1} possible secret printed to log (value redacted)`,
        name), line: idx + 1 });
    }
    if (/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b/.test(line)) {
      specs.push({ ...cicdSpec("CICD-005", "HIGH", 90,
        `${name}:${idx + 1} downloads a script and pipes it into a shell`,
        name), line: idx + 1 });
    }
  });

  if (!hasDependencyReview) {
    specs.push(cicdSpec("CICD-007", "INFO", 60,
      `${name} has no dependency-review step` +
      (allFileNames.some((f) => /codeowners$/i.test(f))
        ? "" : "; no CODEOWNERS file was supplied either"),
      name, "POTENTIAL"));
  }
  return specs;
}

export function analyzeWorkflow(
  name: string, text: string, allFileNames: string[] = [],
): AnalysisResult {
  return makeResult("web-supply-chain", { kind: "source", value: name },
    workflowSpecs(name, text, allFileNames), { workflow: name });
}

/* ---------------- upgraded SBOM generation ---------------- */

export interface SupplySbomResult {
  cyclonedx: Record<string, unknown>;
  spdx: Record<string, unknown>;
}

function bomRefOf(c: SupplyComponent): string {
  if (c.purl) return c.purl;
  const spec = c.pinnedVersion ?? c.versionSpec;
  return `safephone:component:${encodeURIComponent(c.ecosystem)}:` +
    `${encodeURIComponent(c.sourceName)}${spec ? "@" + encodeURIComponent(spec) : ""}`;
}

const CDX_HASH_ALG: Record<string, string> = {
  sha1: "SHA-1", sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512",
};

/** CycloneDX 1.5 + SPDX 2.3 with dependency relationships, and
 * licenses/hashes only where the source data actually declared
 * them. Vulnerabilities only from evidence-backed intel matches. */
export function generateSupplySbom(
  components: SupplyComponent[], matches: DependencyMatch[] = [],
  options: { timestamp?: string; uuid?: string; datasetLabel?: string } = {},
): SupplySbomResult {
  const timestamp = options.timestamp ?? new Date().toISOString();
  const uuid = options.uuid ??
    (globalThis as { crypto?: { randomUUID?: () => string } })
      .crypto?.randomUUID?.() ??
    "00000000-4000-4000-a000-000000000000";
  const graph = buildGraph(components);
  const byKey = new Map(components.map((c) => [componentKeyOf(c), c]));

  const cyclonedx: Record<string, unknown> = {
    bomFormat: "CycloneDX",
    specVersion: CYCLONEDX_SPEC_VERSION,
    serialNumber: `urn:uuid:${uuid}`,
    version: 1,
    metadata: {
      timestamp,
      tools: [{ vendor: "DARK IBRAHIM", name: SBOM_TOOL_NAME, version: SBOM_TOOL_VERSION }],
      properties: [{
        name: "safephone:note",
        value: "Generated from manifests/lockfiles/imported SBOMs. " +
          "Licenses and hashes appear only where the source data declared them.",
      }],
    },
    components: components.map((c) => {
      const component: Record<string, unknown> = {
        type: "library", "bom-ref": bomRefOf(c), name: c.name,
      };
      if (c.group) component.group = c.group;
      if (c.pinnedVersion) component.version = c.pinnedVersion;
      if (c.purl) component.purl = c.purl;
      if (c.licenses.length) {
        component.licenses = c.licenses.map((lic) =>
          /^[A-Za-z0-9.+-]+$/.test(lic) && classifyLicense(lic) !== "unknown"
            ? { license: { id: lic } }
            : { expression: lic });
      }
      const hashes = Object.entries(c.hashes)
        .filter(([alg, value]) => CDX_HASH_ALG[alg] &&
          /^[0-9a-f]+$/i.test(value))
        .map(([alg, value]) => ({ alg: CDX_HASH_ALG[alg], content: value.toLowerCase() }));
      if (hashes.length) component.hashes = hashes;
      const properties = [
        { name: "safephone:ecosystem", value: c.ecosystem },
        { name: "safephone:source", value: c.manifests.join(", ") },
      ];
      if (c.direct !== null) {
        properties.push({
          name: "safephone:direct", value: c.direct ? "direct" : "transitive",
        });
      }
      if (!c.pinnedVersion) {
        properties.push({
          name: "safephone:version-spec",
          value: c.versionSpec || "(none declared)",
        });
      }
      component.properties = properties;
      return component;
    }),
    dependencies: components.map((c) => ({
      ref: bomRefOf(c),
      dependsOn: (graph.edges.get(componentKeyOf(c)) ?? [])
        .map((key) => byKey.get(key))
        .filter((x): x is SupplyComponent => Boolean(x))
        .map(bomRefOf),
    })).filter((d) => d.dependsOn.length),
  };
  if (matches.length) {
    const byRecord = new Map<string, DependencyMatch[]>();
    for (const match of matches) {
      byRecord.set(match.record.id,
        [...(byRecord.get(match.record.id) ?? []), match]);
    }
    cyclonedx.vulnerabilities = [...byRecord.entries()].map(([id, list]) => {
      const record = list[0].record;
      const vuln: Record<string, unknown> = {
        "bom-ref": `vuln:${encodeURIComponent(id)}`,
        id, source: { name: record.source },
        affects: list.map((m) => {
          const target = components.find((c) =>
            c.ecosystem === (m.dep.ecosystem ?? "generic") &&
            c.sourceName.toLowerCase() === m.dep.name.toLowerCase() &&
            c.pinnedVersion === m.pinned);
          return {
            ref: target ? bomRefOf(target) : `safephone:component:${encodeURIComponent(m.dep.name)}`,
            versions: [{ version: m.pinned, status: "affected" }],
          };
        }),
        properties: [{
          name: "safephone:dataset",
          value: options.datasetLabel ?? "imported dataset",
        }],
      };
      if (record.cvssScore !== undefined) {
        vuln.ratings = [{
          score: record.cvssScore,
          severity: record.severity.toLowerCase(),
          method: record.cvssVector?.startsWith("CVSS:3") ? "CVSSv3" : "other",
          ...(record.cvssVector ? { vector: record.cvssVector } : {}),
        }];
      }
      const cwes = record.cwes.map((c) => Number(c.replace(/^CWE-/i, "")))
        .filter((n) => Number.isInteger(n) && n > 0);
      if (cwes.length) vuln.cwes = cwes;
      const fixed = record.affected.flatMap((p) =>
        p.ranges.map((r) => r.fixed).filter(Boolean))[0];
      if (fixed) vuln.recommendation = `Update to ${fixed} or later.`;
      return vuln;
    });
  }

  const spdxIdOf = new Map(components.map((c, i) =>
    [componentKeyOf(c), `SPDXRef-Package-${i + 1}`]));
  const packages = components.map((c) => {
    const pkg: Record<string, unknown> = {
      SPDXID: spdxIdOf.get(componentKeyOf(c)),
      name: c.group ? `${c.group}/${c.name}` : c.name,
      downloadLocation: c.resolvedUrl ?? "NOASSERTION",
      filesAnalyzed: false,
      supplier: "NOASSERTION",
      licenseConcluded: "NOASSERTION",
      licenseDeclared: c.licenses.length ? c.licenses.join(" AND ") : "NOASSERTION",
      copyrightText: "NOASSERTION",
    };
    if (c.pinnedVersion) pkg.versionInfo = c.pinnedVersion;
    const checksums = Object.entries(c.hashes)
      .filter(([alg, value]) => CDX_HASH_ALG[alg] && /^[0-9a-f]+$/i.test(value))
      .map(([alg, value]) => ({
        algorithm: CDX_HASH_ALG[alg].replace("-", ""),
        checksumValue: value.toLowerCase(),
      }));
    if (checksums.length) pkg.checksums = checksums;
    if (c.purl) {
      pkg.externalRefs = [{
        referenceCategory: "PACKAGE-MANAGER",
        referenceType: "purl",
        referenceLocator: c.purl,
      }];
    }
    pkg.comment = `Ecosystem: ${c.ecosystem}; source: ${c.manifests.join(", ")}` +
      (c.direct !== null ? `; ${c.direct ? "direct" : "transitive"}` : "") +
      (!c.pinnedVersion
        ? `; version spec: ${c.versionSpec || "(none declared)"}` : "");
    return pkg;
  });
  const relationships: Array<Record<string, string>> = packages.map((p) => ({
    spdxElementId: "SPDXRef-DOCUMENT",
    relationshipType: "CONTAINS",
    relatedSpdxElement: p.SPDXID as string,
  }));
  for (const c of components) {
    for (const key of graph.edges.get(componentKeyOf(c)) ?? []) {
      relationships.push({
        spdxElementId: spdxIdOf.get(componentKeyOf(c)) as string,
        relationshipType: "DEPENDS_ON",
        relatedSpdxElement: spdxIdOf.get(key) as string,
      });
    }
  }
  const spdx: Record<string, unknown> = {
    spdxVersion: SPDX_SPEC_VERSION,
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: "SafePhone BD SBOM",
    documentNamespace: `https://safephone-bd.invalid/spdx/${uuid}`,
    creationInfo: {
      created: timestamp,
      creators: [`Tool: ${SBOM_TOOL_NAME}-${SBOM_TOOL_VERSION}`],
    },
    comment: "Licenses/checksums appear only where source data declared them; " +
      "otherwise NOASSERTION.",
    packages,
    relationships,
  };
  return { cyclonedx, spdx };
}

/* ---------------- reports / exports ---------------- */

export function inventoryCsv(components: SupplyComponent[]): string {
  const cell = (v: string) => `"${v.replace(/"/g, '""')}"`;
  const rows = [[
    "ecosystem", "name", "version", "version_spec", "direct",
    "licenses", "purl", "source_files",
  ].join(",")];
  for (const c of components) {
    rows.push([
      c.ecosystem, c.sourceName, c.pinnedVersion ?? "", c.versionSpec,
      c.direct === null ? "unknown" : c.direct ? "direct" : "transitive",
      c.licenses.join(" AND "), c.purl ?? "", c.manifests.join("; "),
    ].map(cell).join(","));
  }
  return rows.join("\n") + "\n";
}

export function supplyReportMarkdown(analysis: SupplyAnalysis): string {
  const { inventory, graph, matches, result } = analysis;
  const lines = [
    "# SafePhone BD — Supply Chain Security Report",
    "",
    `Generated: ${new Date().toISOString()} · Tool: SafePhone BD v2.0.0 (DARK IBRAHIM)`,
    "",
    "License and typosquat entries are indicators for manual review, " +
      "not legal conclusions and not proof that a package is malicious.",
    "",
    "## Inventory",
    "",
    `- Components: ${inventory.components.length} ` +
      `(direct ${graph.direct.length}, transitive ${graph.transitive.length})`,
    `- Manifests: ${inventory.manifests.join(", ") || "none"}`,
    `- Lockfiles: ${inventory.lockfiles.join(", ") || "none"}`,
    `- Imported SBOMs: ${inventory.sbomImports.join(", ") || "none"}`,
    `- Workflows: ${inventory.workflows.join(", ") || "none"}`,
    `- Vulnerability matches: ${matches.length} ` +
      `(${result.details?.datasets ?? "no dataset imported"})`,
    "",
    "## Components",
    "",
    "| Ecosystem | Package | Version | Direct | Licenses |",
    "|---|---|---|---|---|",
    ...inventory.components.map((c) =>
      `| ${c.ecosystem} | ${c.sourceName} | ` +
      `${c.pinnedVersion ?? c.versionSpec ?? ""} | ` +
      `${c.direct === null ? "unknown" : c.direct ? "direct" : "transitive"} | ` +
      `${c.licenses.join(", ") || "unknown"} |`),
    "",
    "## Findings",
    "",
  ];
  if (!result.findings.length) lines.push("No findings.");
  for (const f of result.findings) {
    lines.push(
      `- **${f.findingId}** [${f.severity}, confidence ${f.confidence}%` +
      `${f.verification ? `, ${f.verification}` : ""}] ${f.evidence}`,
      `  - ${f.explanation.en}`,
      `  - Remediation: ${f.remediation.en}`);
  }
  lines.push("", "## Limitations", "",
    "- Declared/locked dependencies only; installed trees are not scanned.",
    "- Vulnerability matching needs an imported NVD/OSV/KEV dataset; " +
      "no dataset means no vulnerability claims.",
    "- License classification is an indicator, not legal advice.", "");
  return lines.join("\n");
}
