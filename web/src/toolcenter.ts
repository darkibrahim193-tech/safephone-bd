/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/* Phase 40: Security Tools Center pure logic — favorites, recently
   used tools and view filtering. Kept DOM-free so it is unit-tested
   directly; main.ts owns localStorage persistence (sp-favorites /
   sp-recent-tools, tool ids only — never user input). */

export type ToolViewFilter = "all" | "favorites" | "recent" | "ready" |
  "partial";

/** Keep only known tool ids, de-duplicated, order preserved. */
export function sanitizeToolIds(raw: unknown, valid: Set<string>,
    max = 31): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item === "string" && valid.has(item) &&
        !out.includes(item)) out.push(item);
    if (out.length >= max) break;
  }
  return out;
}

export function toggleFavorite(favorites: string[], id: string): string[] {
  return favorites.includes(id)
    ? favorites.filter((x) => x !== id)
    : [...favorites, id];
}

/** Most-recent-first, unique, capped. */
export function pushRecent(recent: string[], id: string, max = 8): string[] {
  return [id, ...recent.filter((x) => x !== id)].slice(0, max);
}

export function toolMatchesView(id: string, view: ToolViewFilter,
    favorites: string[], recent: string[], partial: Set<string>): boolean {
  switch (view) {
    case "favorites": return favorites.includes(id);
    case "recent": return recent.includes(id);
    case "ready": return !partial.has(id);
    case "partial": return partial.has(id);
    default: return true;
  }
}
