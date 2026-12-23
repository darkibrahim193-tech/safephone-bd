/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { isManifest, parseManifest } from "./source.js";
import type { SourceFileInput } from "./source.js";
import {
  ecosystemForManifest, matchDependencies, pinnedVersion, sha256Hex,
} from "./intel.js";
import type { DependencyMatch, IntelStore } from "./intel.js";

/** SBOM export (roadmap increment 3): CycloneDX 1.5 JSON + SPDX 2.3
 * JSON generated from the existing dependency-audit manifest parsing.
 *
 * Honesty rules (never invent component data):
 * - Only components the manifest parser actually found are listed.
 * - License, supplier, hashes and copyright are unknown from a
 *   manifest, so they are omitted (CycloneDX) or NOASSERTION (SPDX).
 * - A version is emitted only when the manifest pins one concrete
 *   version. Range/unpinned specs keep the component versionless and
 *   carry the raw spec in a property/comment — never a guessed
 *   exact version.
 * - A purl is emitted only when ecosystem + name (+ pinned version)
 *   construct one honestly; e.g. a pom.xml artifactId without a
 *   groupId gets no purl.
 * - Scope (direct/transitive, prod/dev) is not known from these
 *   manifests, so it is omitted.
 * - Vulnerabilities appear only for evidence-backed Phase 16 intel
 *   matches (imported dataset, package + version-range match).
 *   No dataset / no match → no vulnerability section at all. */

export const SBOM_TOOL_NAME = "SafePhone BD";
export const SBOM_TOOL_VERSION = "2.0.0";
export const CYCLONEDX_SPEC_VERSION = "1.5";
export const SPDX_SPEC_VERSION = "SPDX-2.3";

export interface SbomComponent {
  /** Display name (artifact/package name; group split out where known). */
  name: string;
  /** npm scope / Maven groupId / Composer vendor, when actually parsed. */
  group?: string;
  /** Ecosystem label from the manifest (npm, PyPI, Maven, …). */
  ecosystem: string;
  /** Original dependency name as written in the manifest. */
  sourceName: string;
  /** Raw version spec as written in the manifest ("" when absent). */
  versionSpec: string;
  /** Concrete pinned version, or null for range/unpinned/URL specs. */
  pinnedVersion: string | null;
  /** Package URL, or null when one cannot be built honestly. */
  purl: string | null;
  /** Manifest files this component was declared in (deduped). */
  manifests: string[];
  /** Source URL when the manifest itself declares one (Swift). */
  externalUrl?: string;
}

export interface SbomOptions {
  /** ISO timestamp; defaults to now. Injectable for deterministic tests. */
  timestamp?: string;
  /** UUID for serialNumber/documentNamespace; defaults to random. */
  uuid?: string;
}

export interface SbomResult {
  components: SbomComponent[];
  matches: DependencyMatch[];
  manifests: string[];
  cyclonedx: Record<string, unknown>;
  spdx: Record<string, unknown>;
}

const enc = (segment: string): string => encodeURIComponent(segment);

/** Build a purl, or null when ecosystem/name do not allow an honest one. */
export function buildPurl(
  ecosystem: string, sourceName: string, pinned: string | null,
): string | null {
  const version = pinned ? `@${enc(pinned)}` : "";
  switch (ecosystem) {
    case "npm": {
      if (sourceName.startsWith("@")) {
        const slash = sourceName.indexOf("/");
        if (slash < 2 || slash === sourceName.length - 1) return null;
        return `pkg:npm/${enc(sourceName.slice(0, slash))}/` +
          `${enc(sourceName.slice(slash + 1))}${version}`;
      }
      return sourceName ? `pkg:npm/${enc(sourceName)}${version}` : null;
    }
    case "PyPI": {
      // purl spec: PyPI names are lowercased, runs of -_. become -.
      const normalized = sourceName.toLowerCase().replace(/[-_.]+/g, "-");
      return normalized ? `pkg:pypi/${enc(normalized)}${version}` : null;
    }
    case "Maven": {
      const parts = sourceName.split(":");
      if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
      return `pkg:maven/${enc(parts[0])}/${enc(parts[1])}${version}`;
    }
    case "Packagist": {
      const parts = sourceName.split("/");
      if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
      return `pkg:composer/${enc(parts[0])}/${enc(parts[1])}${version}`;
    }
    case "Go": {
      if (!sourceName.includes(".")) return null;
      const path = sourceName.split("/").map(enc).join("/");
      // Go module versions carry the v prefix in purls (v1.8.0);
      // pinnedVersion() normalized it away, so restore it here.
      const goVersion = pinned
        ? `@${enc(/^v/i.test(pinned) ? pinned : `v${pinned}`)}` : "";
      return `pkg:golang/${path}${goVersion}`;
    }
    case "crates.io":
      return sourceName ? `pkg:cargo/${enc(sourceName)}${version}` : null;
    case "Pub":
      return sourceName ? `pkg:pub/${enc(sourceName)}${version}` : null;
    case "RubyGems":
      return sourceName ? `pkg:gem/${enc(sourceName)}${version}` : null;
    case "NuGet":
      return sourceName ? `pkg:nuget/${enc(sourceName)}${version}` : null;
    case "CocoaPods":
      return sourceName
        ? `pkg:cocoapods/${enc(sourceName)}${version}` : null;
    case "SwiftURL": {
      const m = sourceName.match(
        /^https?:\/\/([^/]+)\/(.+?)(?:\.git)?\/?$/i);
      if (!m) return null;
      const path = m[2].split("/").map(enc).join("/");
      return `pkg:swift/${enc(m[1].toLowerCase())}/${path}${version}`;
    }
    default:
      return null;
  }
}

function splitName(
  ecosystem: string, sourceName: string,
): { name: string; group?: string; externalUrl?: string } {
  if (ecosystem === "npm" && sourceName.startsWith("@")) {
    const slash = sourceName.indexOf("/");
    if (slash > 1) {
      return { group: sourceName.slice(0, slash), name: sourceName.slice(slash + 1) };
    }
  }
  if (ecosystem === "Maven" && sourceName.includes(":")) {
    const [group, ...rest] = sourceName.split(":");
    return { group, name: rest.join(":") };
  }
  if (ecosystem === "Packagist" && sourceName.includes("/")) {
    const [group, ...rest] = sourceName.split("/");
    return { group, name: rest.join("/") };
  }
  if (ecosystem === "SwiftURL" && /^https?:\/\//i.test(sourceName)) {
    const repo = sourceName.replace(/\/+$/, "").split("/").pop() ?? sourceName;
    return {
      name: repo.replace(/\.git$/i, ""),
      externalUrl: sourceName,
    };
  }
  return { name: sourceName };
}

/** Parse manifest files into deduped, deterministically ordered
 * SBOM components. Throws "no-manifest" when no supported manifest
 * is present (same contract as the dependency audit). */
export function collectSbomComponents(
  files: SourceFileInput[],
): { components: SbomComponent[]; manifests: string[] } {
  const manifests = files.filter((f) => isManifest(f.name));
  if (!manifests.length) throw new Error("no-manifest");
  const byKey = new Map<string, SbomComponent>();
  for (const file of manifests) {
    const ecosystem = ecosystemForManifest(file.name);
    for (const dep of parseManifest(file.name, file.text)) {
      const pinned = pinnedVersion(dep.version);
      const key = `${ecosystem}|${dep.name.toLowerCase()}|` +
        `${pinned ?? dep.version.trim()}`;
      const existing = byKey.get(key);
      if (existing) {
        if (!existing.manifests.includes(dep.file)) {
          existing.manifests.push(dep.file);
        }
        continue;
      }
      const { name, group, externalUrl } = splitName(ecosystem, dep.name);
      byKey.set(key, {
        name, group, ecosystem,
        sourceName: dep.name,
        versionSpec: dep.version.trim(),
        pinnedVersion: pinned,
        purl: buildPurl(ecosystem, dep.name, pinned),
        manifests: [dep.file],
        externalUrl,
      });
    }
  }
  const components = [...byKey.values()].sort((a, b) =>
    a.ecosystem.localeCompare(b.ecosystem) ||
    a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
    (a.group ?? "").localeCompare(b.group ?? "") ||
    (a.pinnedVersion ?? a.versionSpec)
      .localeCompare(b.pinnedVersion ?? b.versionSpec));
  for (const c of components) c.manifests.sort();
  return {
    components,
    manifests: [...new Set(manifests.map((m) => m.name))].sort(),
  };
}

function bomRef(component: SbomComponent): string {
  if (component.purl) return component.purl;
  const spec = component.pinnedVersion ?? component.versionSpec;
  return `safephone:component:${enc(component.ecosystem)}:` +
    `${enc(component.sourceName)}${spec ? "@" + enc(spec) : ""}`;
}

function componentKey(
  ecosystem: string, sourceName: string, versionSpec: string,
): string {
  const pinned = pinnedVersion(versionSpec);
  return `${ecosystem}|${sourceName.toLowerCase()}|` +
    `${pinned ?? versionSpec.trim()}`;
}

function newUuid(seed: string): string {
  const random = (globalThis as { crypto?: { randomUUID?: () => string } })
    .crypto?.randomUUID?.();
  if (random) return random;
  // Fallback: hash of a seed that contains no user data.
  const hex = sha256Hex(seed);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-` +
    `a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

const CDX_SEVERITY: Record<string, string> = {
  CRITICAL: "critical", HIGH: "high", MEDIUM: "medium",
  LOW: "low", INFO: "info",
};

function cyclonedxDocument(
  components: SbomComponent[], matches: DependencyMatch[],
  manifests: string[], datasetLabel: string,
  timestamp: string, uuid: string,
): Record<string, unknown> {
  const doc: Record<string, unknown> = {
    bomFormat: "CycloneDX",
    specVersion: CYCLONEDX_SPEC_VERSION,
    serialNumber: `urn:uuid:${uuid}`,
    version: 1,
    metadata: {
      timestamp,
      tools: [{
        vendor: "DARK IBRAHIM",
        name: SBOM_TOOL_NAME,
        version: SBOM_TOOL_VERSION,
      }],
      properties: [
        { name: "safephone:manifests", value: manifests.join(", ") },
        {
          name: "safephone:note",
          value: "Components parsed from dependency manifests only; " +
            "license/supplier/hashes unknown and omitted; unpinned " +
            "specs carry safephone:version-spec and no version.",
        },
      ],
    },
    components: components.map((c) => {
      const component: Record<string, unknown> = {
        type: "library",
        "bom-ref": bomRef(c),
        name: c.name,
      };
      if (c.group) component.group = c.group;
      if (c.pinnedVersion) component.version = c.pinnedVersion;
      if (c.purl) component.purl = c.purl;
      if (c.externalUrl) {
        component.externalReferences = [{ type: "vcs", url: c.externalUrl }];
      }
      const properties = [
        { name: "safephone:ecosystem", value: c.ecosystem },
        { name: "safephone:manifest", value: c.manifests.join(", ") },
      ];
      if (!c.pinnedVersion) {
        properties.push({
          name: "safephone:version-spec",
          value: c.versionSpec || "(none declared)",
        });
      }
      component.properties = properties;
      return component;
    }),
  };
  if (matches.length) {
    const byRecord = new Map<string, DependencyMatch[]>();
    for (const match of matches) {
      const list = byRecord.get(match.record.id) ?? [];
      list.push(match);
      byRecord.set(match.record.id, list);
    }
    const refByKey = new Map(components.map((c) => [
      componentKey(c.ecosystem, c.sourceName, c.versionSpec), bomRef(c),
    ]));
    doc.vulnerabilities = [...byRecord.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([id, recordMatches]) => {
        const record = recordMatches[0].record;
        const vuln: Record<string, unknown> = {
          "bom-ref": `vuln:${enc(id)}`,
          id,
          source: { name: record.source },
        };
        if (record.aliases.length) {
          vuln.references = record.aliases.map((alias) => ({
            id: alias, source: { name: record.source },
          }));
        }
        if (record.cvssScore !== undefined) {
          const rating: Record<string, unknown> = {
            score: record.cvssScore,
            severity: CDX_SEVERITY[record.severity] ?? "unknown",
            method: record.cvssVector?.startsWith("CVSS:3")
              ? "CVSSv3" : "other",
          };
          if (record.cvssVector) rating.vector = record.cvssVector;
          vuln.ratings = [rating];
        }
        const cwes = record.cwes
          .map((cwe) => Number(cwe.replace(/^CWE-/i, "")))
          .filter((n) => Number.isInteger(n) && n > 0);
        if (cwes.length) vuln.cwes = cwes;
        if (record.description) vuln.description = record.description;
        else if (record.title) vuln.description = record.title;
        const fixed = recordMatches
          .flatMap((m) => m.record.affected.flatMap((p) =>
            p.ranges.map((r) => r.fixed).filter(Boolean)))[0];
        if (fixed) {
          vuln.recommendation =
            `Update to ${fixed} or later (first fixed version in dataset).`;
        }
        vuln.affects = recordMatches.map((m) => ({
          ref: refByKey.get(componentKey(
            m.dep.ecosystem ?? "generic", m.dep.name, m.dep.version))
            ?? bomRef({
              name: m.dep.name, ecosystem: m.dep.ecosystem ?? "generic",
              sourceName: m.dep.name, versionSpec: m.dep.version,
              pinnedVersion: m.pinned,
              purl: buildPurl(m.dep.ecosystem ?? "generic", m.dep.name, m.pinned),
              manifests: [],
            }),
          versions: [{ version: m.pinned, status: "affected" }],
        }));
        const properties = [
          { name: "safephone:dataset", value: datasetLabel },
          {
            name: "safephone:matched-range",
            value: [...new Set(recordMatches.map((m) => m.matchedRange))]
              .join(" | "),
          },
        ];
        if (record.knownExploited) {
          properties.push({
            name: "safephone:known-exploited",
            value: `CISA KEV since ${record.knownExploited.dateAdded.slice(0, 10)}`,
          });
        }
        vuln.properties = properties;
        return vuln;
      });
  }
  return doc;
}

function spdxDocument(
  components: SbomComponent[], matches: DependencyMatch[],
  manifests: string[], datasetLabel: string,
  timestamp: string, uuid: string,
): Record<string, unknown> {
  const idByKey = new Map<string, string>();
  const packages = components.map((c, index) => {
    const spdxId = `SPDXRef-Package-${index + 1}`;
    idByKey.set(componentKey(c.ecosystem, c.sourceName, c.versionSpec), spdxId);
    const pkg: Record<string, unknown> = {
      SPDXID: spdxId,
      name: c.group ? `${c.group}/${c.name}` : c.name,
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      supplier: "NOASSERTION",
      licenseConcluded: "NOASSERTION",
      licenseDeclared: "NOASSERTION",
      copyrightText: "NOASSERTION",
    };
    if (c.pinnedVersion) pkg.versionInfo = c.pinnedVersion;
    const notes = [
      `Ecosystem: ${c.ecosystem}`,
      `Declared in: ${c.manifests.join(", ")}`,
    ];
    if (!c.pinnedVersion) {
      notes.push(
        `Version spec in manifest: ${c.versionSpec || "(none declared)"} ` +
        "(not pinned; no exact version asserted)");
    }
    if (c.externalUrl) notes.push(`Source: ${c.externalUrl}`);
    pkg.comment = notes.join("; ");
    if (c.purl) {
      pkg.externalRefs = [{
        referenceCategory: "PACKAGE-MANAGER",
        referenceType: "purl",
        referenceLocator: c.purl,
      }];
    }
    return pkg;
  });
  // Evidence-backed intel matches become SPDX annotations (SPDX 2.3
  // has no vulnerability section). No match → no annotations.
  for (const match of matches) {
    const spdxId = idByKey.get(componentKey(
      match.dep.ecosystem ?? "generic", match.dep.name, match.dep.version));
    if (!spdxId) continue;
    const pkg = packages.find((p) => p.SPDXID === spdxId);
    if (!pkg) continue;
    const record = match.record;
    const parts = [
      `Vulnerability ${record.id}` +
        (record.aliases.length ? ` (${record.aliases.join(", ")})` : ""),
      `matched range ${match.matchedRange}`,
      `dataset: ${datasetLabel}`,
    ];
    if (record.cvssScore !== undefined) parts.push(`CVSS ${record.cvssScore}`);
    if (record.knownExploited) {
      parts.push(
        `CISA KEV known-exploited since ${record.knownExploited.dateAdded.slice(0, 10)}`);
    }
    const annotations = (pkg.annotations as unknown[] | undefined) ?? [];
    annotations.push({
      annotationType: "OTHER",
      annotator: `Tool: ${SBOM_TOOL_NAME}-${SBOM_TOOL_VERSION}`,
      annotationDate: timestamp,
      comment: parts.join("; "),
    });
    pkg.annotations = annotations;
  }
  return {
    spdxVersion: SPDX_SPEC_VERSION,
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: "SafePhone BD SBOM",
    documentNamespace: `https://safephone-bd.invalid/spdx/${uuid}`,
    creationInfo: {
      created: timestamp,
      creators: [`Tool: ${SBOM_TOOL_NAME}-${SBOM_TOOL_VERSION}`],
    },
    comment:
      `Generated from dependency manifests: ${manifests.join(", ")}. ` +
      "License/supplier/copyright unknown from manifests (NOASSERTION); " +
      "unpinned specs assert no exact version.",
    packages,
    relationships: packages.map((p) => ({
      spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "CONTAINS",
      relatedSpdxElement: p.SPDXID,
    })),
  };
}

/** Generate CycloneDX + SPDX SBOMs from manifest files. When an intel
 * store with imported datasets is given, evidence-backed dependency
 * matches are included; otherwise no vulnerability data is emitted. */
export function generateSbom(
  files: SourceFileInput[], store?: IntelStore | null,
  options: SbomOptions = {},
): SbomResult {
  const { components, manifests } = collectSbomComponents(files);
  const timestamp = options.timestamp ?? new Date().toISOString();
  const uuid = options.uuid ?? newUuid(`safephone-sbom|${timestamp}`);
  let matches: DependencyMatch[] = [];
  let datasetLabel = "no dataset imported";
  if (store) {
    const stats = store.stats();
    if (stats.datasets.length) {
      datasetLabel = stats.datasets
        .map((d) => `${d.name} ${d.version}`).join(", ");
      matches = matchDependencies(components.map((c) => ({
        name: c.sourceName, version: c.versionSpec,
        ecosystem: c.ecosystem, file: c.manifests[0],
      })), store);
    }
  }
  return {
    components, matches, manifests,
    cyclonedx: cyclonedxDocument(
      components, matches, manifests, datasetLabel, timestamp, uuid),
    spdx: spdxDocument(
      components, matches, manifests, datasetLabel, timestamp, uuid),
  };
}

/* ---------------- structural self-validation ----------------
 * Required-field / uniqueness / purl-shape checks only. This is NOT
 * official CycloneDX/SPDX schema validation (no validator is bundled
 * offline) and must not be claimed as such. */

const PURL_RE = /^pkg:[a-z][a-z0-9.+-]*\/[^\s]+$/;

export function validateCycloneDx(doc: unknown): string[] {
  const errors: string[] = [];
  const d = doc as Record<string, unknown> | null;
  if (!d || typeof d !== "object") return ["document is not an object"];
  if (d.bomFormat !== "CycloneDX") errors.push("bomFormat must be CycloneDX");
  if (d.specVersion !== CYCLONEDX_SPEC_VERSION) {
    errors.push(`specVersion must be ${CYCLONEDX_SPEC_VERSION}`);
  }
  if (typeof d.serialNumber !== "string" ||
      !/^urn:uuid:[0-9a-f-]{36}$/i.test(d.serialNumber)) {
    errors.push("serialNumber must be urn:uuid:<uuid>");
  }
  if (typeof d.version !== "number") errors.push("version must be a number");
  const metadata = d.metadata as Record<string, unknown> | undefined;
  if (!metadata || typeof metadata.timestamp !== "string") {
    errors.push("metadata.timestamp missing");
  }
  const tools = metadata?.tools as Array<Record<string, unknown>> | undefined;
  if (!tools?.length || tools[0].name !== SBOM_TOOL_NAME ||
      tools[0].version !== SBOM_TOOL_VERSION) {
    errors.push(`metadata.tools must name SafePhone BD ${SBOM_TOOL_VERSION}`);
  }
  const components = d.components as Array<Record<string, unknown>> | undefined;
  if (!Array.isArray(components)) {
    errors.push("components must be an array");
    return errors;
  }
  const refs = new Set<string>();
  for (const c of components) {
    if (c.type !== "library") errors.push(`component ${String(c.name)}: type must be library`);
    if (typeof c.name !== "string" || !c.name) errors.push("component name missing");
    const ref = c["bom-ref"];
    if (typeof ref !== "string" || !ref) {
      errors.push(`component ${String(c.name)}: bom-ref missing`);
    } else if (refs.has(ref)) {
      errors.push(`duplicate bom-ref ${ref}`);
    } else refs.add(ref);
    if (c.purl !== undefined &&
        (typeof c.purl !== "string" || !PURL_RE.test(c.purl))) {
      errors.push(`component ${String(c.name)}: malformed purl`);
    }
    if (c.supplier !== undefined) {
      errors.push(`component ${String(c.name)}: invented supplier present`);
    }
    // Licenses/hashes are allowed only in well-formed shape (Phase 19:
    // they appear when lockfile/SBOM source data declared them).
    if (c.licenses !== undefined) {
      const licenses = c.licenses as Array<Record<string, unknown>>;
      if (!Array.isArray(licenses) || licenses.some((entry) => {
        const lic = entry?.license as Record<string, unknown> | undefined;
        return !(typeof entry?.expression === "string" && entry.expression) &&
          !(lic && (typeof lic.id === "string" || typeof lic.name === "string"));
      })) {
        errors.push(`component ${String(c.name)}: malformed licenses`);
      }
    }
    if (c.hashes !== undefined) {
      const hashes = c.hashes as Array<Record<string, unknown>>;
      if (!Array.isArray(hashes) || hashes.some((h) =>
        typeof h?.alg !== "string" ||
        typeof h?.content !== "string" || !/^[0-9a-f]+$/i.test(h.content))) {
        errors.push(`component ${String(c.name)}: malformed hashes`);
      }
    }
  }
  const dependencies = d.dependencies as
    Array<Record<string, unknown>> | undefined;
  for (const dep of dependencies ?? []) {
    if (typeof dep.ref !== "string" || !refs.has(dep.ref)) {
      errors.push("dependency ref is not a component");
    }
    for (const ref of (dep.dependsOn as string[]) ?? []) {
      if (!refs.has(ref)) errors.push("dependsOn ref is not a component");
    }
  }
  const vulns = d.vulnerabilities as
    Array<Record<string, unknown>> | undefined;
  if (vulns !== undefined) {
    if (!Array.isArray(vulns) || !vulns.length) {
      errors.push("vulnerabilities must be omitted when empty");
    } else {
      for (const v of vulns) {
        if (typeof v.id !== "string" || !v.id) errors.push("vulnerability id missing");
        const affects = v.affects as Array<Record<string, unknown>> | undefined;
        if (!affects?.length) errors.push(`vulnerability ${String(v.id)}: affects missing`);
        for (const a of affects ?? []) {
          if (typeof a.ref !== "string" || !refs.has(a.ref)) {
            errors.push(`vulnerability ${String(v.id)}: affects ref not a component`);
          }
        }
      }
    }
  }
  return errors;
}

export function validateSpdx(doc: unknown): string[] {
  const errors: string[] = [];
  const d = doc as Record<string, unknown> | null;
  if (!d || typeof d !== "object") return ["document is not an object"];
  if (d.spdxVersion !== SPDX_SPEC_VERSION) {
    errors.push(`spdxVersion must be ${SPDX_SPEC_VERSION}`);
  }
  if (d.dataLicense !== "CC0-1.0") errors.push("dataLicense must be CC0-1.0");
  if (d.SPDXID !== "SPDXRef-DOCUMENT") errors.push("SPDXID must be SPDXRef-DOCUMENT");
  if (typeof d.name !== "string" || !d.name) errors.push("name missing");
  if (typeof d.documentNamespace !== "string" ||
      !d.documentNamespace.includes("://")) {
    errors.push("documentNamespace must be a URI");
  }
  const creation = d.creationInfo as Record<string, unknown> | undefined;
  if (!creation || typeof creation.created !== "string" ||
      !Array.isArray(creation.creators) || !creation.creators.length) {
    errors.push("creationInfo.created/creators missing");
  }
  const packages = d.packages as Array<Record<string, unknown>> | undefined;
  if (!Array.isArray(packages)) {
    errors.push("packages must be an array");
    return errors;
  }
  const ids = new Set<string>();
  for (const p of packages) {
    const id = p.SPDXID;
    if (typeof id !== "string" || !/^SPDXRef-[A-Za-z0-9.-]+$/.test(id)) {
      errors.push(`package ${String(p.name)}: malformed SPDXID`);
    } else if (ids.has(id)) {
      errors.push(`duplicate SPDXID ${id}`);
    } else ids.add(id);
    if (typeof p.name !== "string" || !p.name) errors.push("package name missing");
    if (typeof p.downloadLocation !== "string" || !p.downloadLocation) {
      errors.push(`package ${String(p.name)}: downloadLocation missing`);
    }
    if (p.filesAnalyzed !== false) {
      errors.push(`package ${String(p.name)}: filesAnalyzed must be false`);
    }
    // licenseDeclared may carry a real declared license (Phase 19);
    // concluded/copyright stay NOASSERTION (never inferred).
    for (const field of ["licenseConcluded", "copyrightText"]) {
      if (p[field] !== "NOASSERTION") {
        errors.push(`package ${String(p.name)}: ${field} must be NOASSERTION`);
      }
    }
    if (typeof p.licenseDeclared !== "string" || !p.licenseDeclared) {
      errors.push(`package ${String(p.name)}: licenseDeclared missing`);
    }
    const checksums = p.checksums as Array<Record<string, unknown>> | undefined;
    for (const sum of checksums ?? []) {
      if (typeof sum?.algorithm !== "string" ||
          typeof sum?.checksumValue !== "string" ||
          !/^[0-9a-f]+$/i.test(sum.checksumValue)) {
        errors.push(`package ${String(p.name)}: malformed checksum`);
      }
    }
    const refs = p.externalRefs as Array<Record<string, unknown>> | undefined;
    for (const ref of refs ?? []) {
      if (ref.referenceType === "purl" &&
          (typeof ref.referenceLocator !== "string" ||
           !PURL_RE.test(ref.referenceLocator))) {
        errors.push(`package ${String(p.name)}: malformed purl externalRef`);
      }
    }
  }
  const relationships = d.relationships as
    Array<Record<string, unknown>> | undefined;
  for (const rel of relationships ?? []) {
    if (typeof rel.relatedSpdxElement !== "string" ||
        !ids.has(rel.relatedSpdxElement)) {
      errors.push("relationship points at unknown package");
    }
    if (rel.relationshipType === "DEPENDS_ON" &&
        (typeof rel.spdxElementId !== "string" || !ids.has(rel.spdxElementId))) {
      errors.push("DEPENDS_ON relationship starts at unknown package");
    }
  }
  return errors;
}
