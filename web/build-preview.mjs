/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Build ONE self-contained HTML preview (WASM + JS + CSS + logo embedded)
// so it can be opened offline on a phone. Output path is argv[2].
// The hosted/PWA build is build.mjs -> dist/; this preview is only for
// reviewing before any hosting decision.
import { stripTypeScriptTypes } from "node:module";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const out = process.argv[2] || join(here, "web-preview.html");

const wasmB64 = readFileSync(join(here, "public", "safephone_engine.wasm"))
  .toString("base64");
const iconB64 = readFileSync(join(here, "public", "icons", "icon-192.png"))
  .toString("base64");
const css = readFileSync(join(here, "src", "styles.css"), "utf8");

// Inline the ES modules: drop import/export lines, wrap each module
// in its own scope (engines reuse helper names like chainOf/CLEAN —
// plain concatenation redeclares consts and kills the whole script),
// then publish its top-level names on globalThis so later modules
// resolve cross-module references exactly like the import graph.
function inlineModule(name) {
  const src = readFileSync(join(here, "src", `${name}.ts`), "utf8");
  // Only exported names cross module boundaries (import semantics);
  // collecting every top-level-looking name would also catch
  // declarations inside template strings (e.g. plugin worker code).
  const names = [...src.matchAll(
    /^export\s+(?:async\s+)?(?:function|class|const|let|var)\s+([A-Za-z_$][\w$]*)/gm,
  )].map((m) => m[1]);
  const body = stripTypeScriptTypes(src)
    .replace(/^import[\s\S]*?;$/gm, "")
    .replace(/^export\s+/gm, "");
  return `(function () {\n${body}\nObject.assign(globalThis, { ${[...new Set(names)].join(", ")} });\n})();`;
}
const js = ["types", "i18n", "i18n-ui", "tools", "cert", "password", "priority", "java", "kotlin", "jsts", "python", "php", "go", "cxx", "rust", "csharp", "swift", "dart", "ruby", "sql", "bash", "source", "intel", "sbom", "api", "forensics", "supply", "plugins", "risk", "research", "soc", "identity", "crypto", "network", "malware", "cloud", "infra", "universal", "universal-report", "automation", "secintel", "lab", "devws", "release", "enterprise", "fleet", "dr", "zip", "toolcenter", "offline", "ownership", "engine", "main"].map(inlineModule).join("\n");

let html = readFileSync(join(here, "index.html"), "utf8");
html = html
  .replace("script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self';",
    "script-src 'unsafe-inline' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'unsafe-inline';")
  .replace('<link rel="manifest" href="manifest.webmanifest">\n', "")
  .replace(/<link rel="icon"[^>]*>\n/g, "")
  .replace('<link rel="apple-touch-icon" sizes="180x180" href="icons/apple-touch-icon.png">',
    () => `<link rel="icon" href="data:image/png;base64,${iconB64}">`)
  // Replacer functions everywhere file content is inserted:
  // a plain replacement string would expand $&/$'/$` patterns
  // found inside the JS/CSS (Phase 54 sql.ts contains "$&",
  // which corrupted the preview script).
  .replace('<link rel="stylesheet" href="styles.css">',
    () => `<style>\n${css}\n</style>`)
  .replaceAll('src="icons/icon-192.png"',
    () => `src="data:image/png;base64,${iconB64}"`)
  .replace('<script type="module" src="main.js"></script>',
    () => `<script>window.__SP_WASM_B64__="${wasmB64}";</script>\n<script>\n${js}\n</script>`);

writeFileSync(out, html);
console.log(`preview: ${out} (${html.length} bytes)`);
