#!/usr/bin/env node
/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD CLI (Phase 33) — unified developer command line.
 *
 * Every command performs a genuine operation by importing the same
 * compiled engines the Web/PWA uses (web/dist/*.js, built by
 * `node web/build.mjs`). No detection logic is duplicated here.
 * No project code is executed, no shell commands are constructed,
 * and no network request is made: active checks are not exposed
 * in the CLI at all (they stay in the Phase 32 lab behind
 * allowlist + authorization). Requires Node.js >= 22.13.
 *
 * Exit codes: 0 success / gate passed · 1 quality gate failed or
 * validation failed · 2 usage error · 3 runtime error. */
import {
  existsSync, readdirSync, readFileSync, statSync, writeFileSync,
} from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(here, "..", "..");
const distDir = join(projectRoot, "web", "dist");

const EXIT = { OK: 0, GATE: 1, USAGE: 2, ERROR: 3 };
let cancelled = false;
process.on("SIGINT", () => {
  cancelled = true;
  console.error("cancelled by user");
  process.exit(130);
});

async function loadEngines() {
  if (!existsSync(join(distDir, "devws.js"))) {
    throw new Error(
      "engines not built: run `node web/build.mjs` from the project root first");
  }
  const [devws, automation, plugins, research, source] = await Promise.all([
    import(join(distDir, "devws.js")),
    import(join(distDir, "automation.js")),
    import(join(distDir, "plugins.js")),
    import(join(distDir, "research.js")),
    import(join(distDir, "source.js")),
  ]);
  return { devws, automation, plugins, research, source };
}

/* ---------------- argument parsing (no shell, no eval) ---------------- */
export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") { positional.push(...argv.slice(i + 1)); break; }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq > 2) flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        flags[arg.slice(2)] = argv[++i];
      } else flags[arg.slice(2)] = true;
    } else positional.push(arg);
  }
  return { positional, flags };
}

const HELP = `SafePhone BD CLI v2.0.0 (SDK v1.0.0) — local developer security tools

Usage: safephone <command> [options]

Commands:
  version                       Print tool and SDK versions
  doctor                        Check runtime, engines and workspace health
  status [path]                 Project status (files, kinds, config)
  scan file <path>              Scan one file (source/config/manifest/…)
  scan project <path>           Scan a project directory (incremental cache)
  scan dependencies <path>      Dependency / lockfile audit
  scan api <path>               OpenAPI/Swagger spec audit (local file)
  scan network <path>           DNS/TLS/network config audit (local file)
  scan container <path>         Dockerfile / Compose audit
  scan kubernetes <path>        Kubernetes manifest audit
  scan cloud <path>             Cloud/IaC config audit
  analyze <path>                Alias of scan file/project (auto-detect)
  findings <path>               Scan and list findings only
  report <path>                 Scan and write a report file
  workflow list                 List Phase 30 automation actions
  workflow run <file.json>      Register and run a local workflow
  plugin list                   List first-party plugins
  plugin run <id> --input file  Run a first-party plugin on local input
  rules list                    List built-in rule families + custom rules
  rules init [file]             Write an example declarative rule
  rules validate <file>         Validate a declarative custom rule
  rules test <file>             Run a rule's positive/negative fixtures
  rules package <file> [out]    Package validated rules with integrity hash
  config show [path]            Show effective configuration
  config validate <file>        Validate a configuration file
  test                          Run the CLI self-test on synthetic fixtures
  release check                 Version consistency vs release/versions.json
  release notes                 Release notes from CHANGELOG.md
  release manifest <file>       Validate a release manifest JSON
  release gates <file>          Evaluate a gate report JSON
  enterprise <sub>              Local enterprise administration
                                (Phase 35; no backend — application-
                                layer enforcement only, not cloud
                                multi-tenancy). Subcommands:
                                init-org <name> | orgs |
                                invite <org> <user> <role> |
                                accept <token> | members <org> |
                                add-record <org> <title> |
                                records <org> | check <org> <perm> |
                                audit <org> | export <org> |
                                review <org>
                                Requires --actor <username>;
                                state in --state <file>
                                (default ./safephone-enterprise.json)
  update verify <manifest>      Verify signed update manifest
                                (--key pub.pem --current 2.0.0
                                 [--channel stable] [--artifact file])

Options:
  --format human|json|csv|sarif|html|markdown   Output format (default human)
  --out <file>                  Write output/report to a file
  --config <file>               safephone.config.json (failOn, exclude, …)
  --rules <file>                Declarative custom rules JSON (array)
  --fail-on SEVERITY            Quality gate threshold (default from config)
  --allow <origin>              Record an allowlisted origin in config checks
                                (CLI never makes network requests)
  --quiet                       Suppress progress lines

Exit codes: 0 ok/gate passed · 1 gate or validation failed ·
            2 usage error · 3 runtime error · 130 cancelled (Ctrl+C)
All analysis is local. No project code is executed. No network use.`;

const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", ".gradle", "__pycache__",
  "target", ".idea", "vendor",
]);
const TEXT_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|py|php|java|kt|kts|c|h|cpp|cc|hpp|rs|go|rb|cs|swift|dart|sql|sh|bash|json|ya?ml|toml|xml|conf|config|txt|pem|crt|zone|gradle|properties|env)$/i;

export function collectFiles(root, exclude = [], limit = 500) {
  const out = [];
  const walk = (dir) => {
    if (cancelled || out.length >= limit) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (out.length >= limit) return;
      const full = join(dir, entry.name);
      const rel = relative(root, full).replace(/\\/g, "/");
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(full);
      } else if (entry.isFile()) {
        if (exclude.some((x) => rel.includes(x))) continue;
        const base = entry.name.toLowerCase();
        if (!TEXT_EXT.test(base) && base !== "dockerfile"
          && !base.startsWith("dockerfile.") && base !== "gemfile"
          && base !== "jenkinsfile" && base !== "pipfile") continue;
        try {
          if (statSync(full).size > 512 * 1024) continue;
          out.push({ name: rel, text: readFileSync(full, "utf8") });
        } catch { /* unreadable file: skip, never crash the scan */ }
      }
    }
  };
  walk(root);
  return out;
}

function loadConfig(devws, flags, searchFrom) {
  let raw = {};
  let source = "defaults";
  const candidates = flags.config
    ? [resolve(String(flags.config))]
    : [join(searchFrom ?? process.cwd(), "safephone.config.json"),
       join(process.cwd(), "safephone.config.json")];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      raw = JSON.parse(readFileSync(candidate, "utf8"));
      source = candidate;
      break;
    }
    if (flags.config) throw new Error(`config not found: ${candidate}`);
  }
  const { ok, errors, config } = devws.validateConfig(raw);
  if (!ok) throw new Error(`invalid config: ${errors.join("; ")}`);
  if (flags["fail-on"]) {
    const sev = String(flags["fail-on"]).toUpperCase();
    if (!devws.SEVERITY_ORDER.includes(sev)) {
      throw new Error(`invalid --fail-on severity: ${sev}`);
    }
    config.failOn = sev;
  }
  return { config, source };
}

function loadRules(devws, flags, config) {
  const file = flags.rules ?? config.rulesFile;
  if (!file) return [];
  const raw = JSON.parse(readFileSync(resolve(String(file)), "utf8"));
  const list = Array.isArray(raw) ? raw : (raw.rules ?? [raw]);
  if (!Array.isArray(list)) throw new Error("rules file must be a JSON array");
  return list.map((entry) => {
    const checked = devws.validateCustomRule(entry);
    if (!checked.ok || !checked.rule) {
      throw new Error(`invalid rule: ${checked.errors.join("; ")}`);
    }
    return checked.rule;
  });
}

function printFindings(findings, format, report, devws) {
  if (format === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else if (format === "csv") {
    process.stdout.write(devws.devReportCsv(report));
  } else if (format === "sarif") {
    console.log(JSON.stringify(devws.devReportSarif(report), null, 2));
  } else if (format === "html") {
    console.log(devws.devReportHtml(report));
  } else if (format === "markdown") {
    console.log(devws.devReportMarkdown(report));
  } else {
    for (const f of findings) {
      console.log(`[${f.severity}] ${f.ruleId ?? f.findingId} `
        + `${f.reference.value}:${f.reference.line ?? "-"} `
        + `(${f.confidence}%) ${f.evidence}`);
    }
    if (!findings.length) console.log("No findings.");
  }
}

async function scanPath(engines, target, flags, kindFilter) {
  const { devws } = engines;
  const abs = resolve(target);
  if (!existsSync(abs)) throw new Error(`path not found: ${target}`);
  const isDir = statSync(abs).isDirectory();
  const { config, source: configSource } = loadConfig(
    devws, flags, isDir ? abs : dirname(abs));
  const rules = loadRules(devws, flags, config);
  const ws = new devws.DevWorkspace(basename(abs) || "project");
  ws.rules = rules;
  let files;
  if (isDir) {
    files = collectFiles(abs, config.exclude);
    if (kindFilter) {
      files = files.filter((f) =>
        devws.classifyFile(f.name, f.text) === kindFilter
        || (kindFilter === "dependencies"
          && ["manifest", "lockfile"].includes(
            devws.classifyFile(f.name, f.text))));
    }
  } else {
    files = [{ name: basename(abs), text: readFileSync(abs, "utf8") }];
  }
  if (!files.length) throw new Error("no analyzable files found");
  for (const f of files) {
    try { ws.addFile(f.name, f.text); } catch { /* oversize: skip */ }
  }
  const started = Date.now();
  const { findings, summary } = ws.scan((done, total) => {
    if (!flags.quiet && total > 20 && done % 50 === 0) {
      console.error(`scanning ${done}/${total} files…`);
    }
  });
  const gate = devws.evaluateGate(findings, config);
  const report = devws.buildDevReport(ws, findings, summary,
    isDir ? `project directory ${abs}` : `file ${abs}`);
  return {
    ws, findings, summary, gate, report, config, configSource,
    elapsedMs: Date.now() - started,
  };
}

const SCAN_KINDS = {
  dependencies: "dependencies", api: "api", network: "network",
  container: "docker", kubernetes: "kubernetes", cloud: "cloud",
};

export const COMMANDS = [
  "version", "doctor", "status", "scan", "analyze", "findings",
  "report", "workflow", "plugin", "rules", "config", "test", "help",
  "release", "update", "enterprise",
];

async function main(argv) {
  const { positional, flags } = parseArgs(argv);
  const [command, sub, arg] = positional;
  const format = String(flags.format ?? "human").toLowerCase();
  if (!["human", "json", "csv", "sarif", "html", "markdown"].includes(format)) {
    console.error(`unknown --format: ${format}`);
    return EXIT.USAGE;
  }
  if (!command || command === "help" || flags.help) {
    console.log(HELP);
    return command ? EXIT.OK : EXIT.USAGE;
  }
  if (!COMMANDS.includes(command)) {
    console.error(`unknown command: ${command}\n\n${HELP}`);
    return EXIT.USAGE;
  }
  if (command === "release" || command === "update") {
    const rel = await import("../release/release-lib.mjs");
    if (command === "release" && sub === "check") {
      const result = rel.checkVersionConsistency(projectRoot);
      if (format === "json") console.log(JSON.stringify(result, null, 2));
      else {
        for (const c of result.checks) {
          console.log(`${c.ok ? "OK  " : "FAIL"} ${c.component}: `
            + `expected ${c.expected}, found ${c.found}`);
        }
        console.log(result.ok ? "version consistency: PASS"
          : "version consistency: FAIL");
      }
      return result.ok ? EXIT.OK : EXIT.GATE;
    }
    if (command === "release" && sub === "notes") {
      const changelog = readFileSync(join(projectRoot, "CHANGELOG.md"), "utf8");
      const notes = rel.generateReleaseNotes(changelog,
        rel.loadVersions(projectRoot).application);
      if (!notes) throw new Error("no changelog section found");
      console.log(notes);
      return EXIT.OK;
    }
    if (command === "release" && sub === "manifest" && arg) {
      const m = JSON.parse(readFileSync(resolve(arg), "utf8"));
      const checked = rel.validateReleaseManifest(m);
      console.log(checked.ok
        ? `OK release manifest: ${m.product} ${m.version} `
          + `(${m.artifacts.length} artifacts, channel ${m.channel})`
        : `invalid: ${checked.errors.join("; ")}`);
      return checked.ok ? EXIT.OK : EXIT.GATE;
    }
    if (command === "release" && sub === "gates" && arg) {
      const g = JSON.parse(readFileSync(resolve(arg), "utf8"));
      const verdict = rel.evaluateGates(g.checks ?? []);
      if (format === "json") console.log(JSON.stringify(verdict, null, 2));
      else {
        for (const c of verdict.checks) {
          console.log(`[${c.scope}] ${c.id}: ${c.status} — ${c.detail}`);
        }
        console.log(`local preparation: ${verdict.localVerdict}`);
        console.log(`public release: ${verdict.publicVerdict}`
          + (verdict.blockers.length
            ? ` (blockers: ${verdict.blockers.join(", ")})` : ""));
      }
      return verdict.localVerdict === "FAIL" ? EXIT.GATE : EXIT.OK;
    }
    if (command === "update" && sub === "verify" && arg) {
      if (!flags.key) {
        console.error("usage: safephone update verify <manifest> "
          + "--key <public-key.pem> --current <version>");
        return EXIT.USAGE;
      }
      const manifest = JSON.parse(readFileSync(resolve(arg), "utf8"));
      const publicKey = readFileSync(resolve(String(flags.key)), "utf8");
      const result = rel.verifyUpdateManifest(manifest, publicKey, {
        currentVersion: flags.current ? String(flags.current) : undefined,
        channel: flags.channel ? String(flags.channel) : undefined,
      });
      let ok = result.ok;
      if (format === "json") console.log(JSON.stringify(result, null, 2));
      else for (const c of result.checks) {
        console.log(`${c.ok ? "PASS" : "FAIL"} ${c.check}: ${c.detail}`);
      }
      if (flags.artifact) {
        const bytes = readFileSync(resolve(String(flags.artifact)));
        const name = basename(String(flags.artifact));
        const entry = (manifest.artifacts ?? [])
          .find((a) => a.filename === name) ?? manifest.artifacts?.[0];
        const sum = rel.verifyArtifactChecksum(bytes, entry?.sha256);
        console.log(`${sum.ok ? "PASS" : "FAIL"} artifact checksum: `
          + `${name} sha256 ${sum.actual ?? sum.error}`);
        ok = ok && sum.ok;
      }
      console.log(ok
        ? "VERIFIED — installation remains your manual decision; "
          + "nothing was installed"
        : "NOT VERIFIED — do not install");
      return ok ? EXIT.OK : EXIT.GATE;
    }
    console.error(HELP);
    return EXIT.USAGE;
  }
  if (command === "enterprise") {
    // Same central authorization engine as Web/SDK — no CLI-only
    // checks. Local state file only; no backend is contacted.
    const ent = await import(join(distDir, "enterprise.js"));
    const statePath = resolve(String(
      flags.state ?? "safephone-enterprise.json"));
    const store = existsSync(statePath)
      ? ent.EnterpriseStore.deserialize(
        readFileSync(statePath, "utf8"))
      : new ent.EnterpriseStore();
    const actor = flags.actor ? String(flags.actor) : "";
    if (!actor) {
      console.error("usage: safephone enterprise <sub> "
        + "--actor <username> [--state <file>]");
      return EXIT.USAGE;
    }
    const save = () => writeFileSync(statePath, store.serialize());
    const extra = positional[3];
    try {
      if (sub === "init-org" && arg) {
        const org = store.createOrganization(actor, arg);
        save();
        console.log(`organization created: ${org.name} (${org.id})`);
        return EXIT.OK;
      }
      if (sub === "orgs") {
        for (const o of store.organizationsFor(actor)) {
          console.log(`${o.id}  ${o.name}`);
        }
        return EXIT.OK;
      }
      if (sub === "invite" && arg && extra && positional[4]) {
        const { token } = store.invite(actor, arg, extra,
          positional[4]);
        save();
        console.log(`invitation token (hand it over yourself, `
          + `shown once): ${token}`);
        return EXIT.OK;
      }
      if (sub === "accept" && arg) {
        const m = store.acceptInvitation(actor, arg);
        save();
        console.log(`joined ${m.orgId} as ${m.role}`);
        return EXIT.OK;
      }
      if (sub === "members" && arg) {
        for (const m of store.listMembers(actor, arg)) {
          console.log(`${m.username}  ${m.role}  ${m.status}`);
        }
        return EXIT.OK;
      }
      if (sub === "add-record" && arg && extra) {
        const r = store.addRecord(actor, arg,
          { kind: "finding", title: extra });
        save();
        console.log(`record added: ${r.id}`);
        return EXIT.OK;
      }
      if (sub === "records" && arg) {
        const out = store.listRecords(actor, arg);
        if (format === "json") {
          console.log(JSON.stringify(out, null, 2));
        } else for (const r of out.items) {
          console.log(`${r.id}  ${r.kind}  ${r.title}`);
        }
        return EXIT.OK;
      }
      if (sub === "check" && arg && extra) {
        const d = store.authorize(actor, arg, extra);
        console.log(`${d.allowed ? "ALLOW" : "DENY"} ${extra}: `
          + d.reasons.join("; "));
        return d.allowed ? EXIT.OK : EXIT.GATE;
      }
      if (sub === "audit" && arg) {
        for (const e of store.searchAudit(actor, arg)) {
          console.log(`#${e.seq} ${e.at} ${e.actor} ${e.action} `
            + `${e.result}`);
        }
        console.log(`audit chain valid: ${store.verifyAuditChain()}`);
        return EXIT.OK;
      }
      if (sub === "export" && arg) {
        console.log(JSON.stringify({
          records: store.exportRecords(actor, arg),
          audit: store.exportAudit(actor, arg),
          limitations: ent.ENTERPRISE_LIMITATIONS,
        }, null, 2));
        save();
        return EXIT.OK;
      }
      if (sub === "review" && arg) {
        const review = store.createAccessReview(actor, arg);
        save();
        console.log(`access review ${review.id}: `
          + `${review.items.length} members`);
        return EXIT.OK;
      }
    } catch (err) {
      console.error(`error: ${err instanceof Error
        ? err.message : "unknown"}`);
      return EXIT.GATE;
    }
    console.error(HELP);
    return EXIT.USAGE;
  }
  const engines = await loadEngines();
  const { devws, automation, plugins, research, source } = engines;

  if (command === "version") {
    const out = {
      tool: "SafePhone BD CLI", version: devws.DEVWS_VERSION,
      sdkVersion: devws.SDK_VERSION, node: process.version,
    };
    console.log(format === "json" ? JSON.stringify(out, null, 2)
      : `SafePhone BD CLI v${out.version} (SDK v${out.sdkVersion}, Node ${out.node})`);
    return EXIT.OK;
  }

  if (command === "doctor") {
    const checks = [];
    const nodeMajor = Number(process.versions.node.split(".")[0]);
    checks.push({ check: "Node.js >= 22.13", ok: nodeMajor >= 22,
      detail: process.version });
    checks.push({ check: "compiled engines (web/dist)", ok: true,
      detail: distDir });
    checks.push({ check: "source languages", ok: true,
      detail: `${source.ALL_LANGUAGES.length} languages, `
        + `${source.RULES.length} built-in source rules (Java/Kotlin/JS-TS/Python/PHP/Go/C-C++/Rust/C#/Swift/Dart/Ruby AST + taint; others token-aware)` });
    checks.push({ check: "automation actions", ok: true,
      detail: `${automation.ACTION_CATALOG.length} actions` });
    checks.push({ check: "first-party plugins", ok: true,
      detail: `${plugins.FIRST_PARTY_PLUGINS.length} plugins` });
    checks.push({ check: "network use", ok: true,
      detail: "none — CLI never makes network requests" });
    const ok = checks.every((c) => c.ok);
    if (format === "json") console.log(JSON.stringify({ ok, checks }, null, 2));
    else for (const c of checks) {
      console.log(`${c.ok ? "OK  " : "FAIL"} ${c.check}: ${c.detail}`);
    }
    return ok ? EXIT.OK : EXIT.GATE;
  }

  if (command === "status") {
    const target = resolve(sub ?? ".");
    if (!existsSync(target)) throw new Error(`path not found: ${sub}`);
    const files = statSync(target).isDirectory()
      ? collectFiles(target) : [{ name: basename(target),
          text: readFileSync(target, "utf8") }];
    const byKind = {};
    for (const f of files) {
      const kind = devws.classifyFile(f.name, f.text);
      byKind[kind] = (byKind[kind] ?? 0) + 1;
    }
    const { config, source: configSource } = loadConfig(devws, flags, target);
    const out = {
      path: target, files: files.length, byKind,
      configSource, failOn: config.failOn,
      version: devws.DEVWS_VERSION,
    };
    console.log(format === "json" ? JSON.stringify(out, null, 2)
      : `${out.path}\nfiles: ${out.files} `
        + `(${Object.entries(byKind).map(([k, v]) => `${k} ${v}`).join(", ")})\n`
        + `config: ${configSource} (failOn ${config.failOn})`);
    return EXIT.OK;
  }

  if (command === "scan" || command === "analyze"
    || command === "findings" || command === "report") {
    let target;
    let kindFilter = null;
    if (command === "scan") {
      if (!sub || !arg) {
        console.error("usage: safephone scan <file|project|dependencies|"
          + "api|network|container|kubernetes|cloud> <path>");
        return EXIT.USAGE;
      }
      if (sub !== "file" && sub !== "project" && !(sub in SCAN_KINDS)) {
        console.error(`unknown scan type: ${sub}`);
        return EXIT.USAGE;
      }
      kindFilter = SCAN_KINDS[sub] ?? null;
      target = arg;
    } else {
      if (!sub) {
        console.error(`usage: safephone ${command} <path>`);
        return EXIT.USAGE;
      }
      target = sub;
    }
    const result = await scanPath(engines, target, flags, kindFilter);
    if (command === "report") {
      const outFormat = format === "human" ? "markdown" : format;
      const content = outFormat === "json"
        ? JSON.stringify(result.report, null, 2)
        : outFormat === "csv" ? devws.devReportCsv(result.report)
        : outFormat === "sarif"
          ? JSON.stringify(devws.devReportSarif(result.report), null, 2)
          : outFormat === "html" ? devws.devReportHtml(result.report)
          : devws.devReportMarkdown(result.report);
      const outFile = flags.out
        ? resolve(String(flags.out))
        : resolve(`safephone-report.${outFormat === "markdown" ? "md" : outFormat}`);
      writeFileSync(outFile, content);
      console.log(`report written: ${outFile} `
        + `(${result.summary.findings} findings, gate `
        + `${result.gate.passed ? "PASS" : "FAIL"})`);
    } else if (command === "findings" && format === "human") {
      printFindings(result.findings, "human", result.report, devws);
    } else {
      printFindings(result.findings, format, result.report, devws);
      if (format === "human") {
        console.log(`\n${result.summary.findings} findings in `
          + `${result.summary.files} files (${result.elapsedMs} ms, `
          + `cached ${result.summary.cachedFiles}) · gate `
          + `${result.gate.passed ? "PASS" : "FAIL"}: ${result.gate.reason}`);
      }
    }
    if (flags.out && command !== "report") {
      writeFileSync(resolve(String(flags.out)),
        JSON.stringify(result.report, null, 2));
    }
    return result.gate.passed ? EXIT.OK : EXIT.GATE;
  }

  if (command === "workflow") {
    if (sub === "list") {
      const actions = automation.ACTION_CATALOG.map((a) => ({
        id: a.id, module: a.module, readOnly: a.readOnly,
        description: a.description,
      }));
      if (format === "json") console.log(JSON.stringify(actions, null, 2));
      else for (const a of actions) {
        console.log(`${a.id} [${a.module}] ${a.description}`);
      }
      return EXIT.OK;
    }
    if (sub === "run" && arg) {
      const raw = JSON.parse(readFileSync(resolve(arg), "utf8"));
      const store = new automation.AutomationStore({});
      const actor = { id: "cli", role: "administrator" };
      const wf = store.registerWorkflow(actor, raw);
      const run = await store.runWorkflow(actor, wf.id, {});
      console.log(format === "json" ? JSON.stringify(run, null, 2)
        : `workflow ${wf.id}: ${run.status} `
          + `(${run.steps.map((s) => `${s.action}=${s.status}`).join(", ")})`);
      return run.status === "completed" ? EXIT.OK : EXIT.GATE;
    }
    console.error("usage: safephone workflow <list|run file.json>");
    return EXIT.USAGE;
  }

  if (command === "plugin") {
    if (sub === "list") {
      const list = plugins.FIRST_PARTY_PLUGINS.map((p) => ({
        id: p.manifest.id, name: p.manifest.name,
        version: p.manifest.version,
        permissions: p.manifest.permissions,
      }));
      if (format === "json") console.log(JSON.stringify(list, null, 2));
      else for (const p of list) {
        console.log(`${p.id} v${p.version} — ${p.name} `
          + `[${p.permissions.join(", ")}]`);
      }
      return EXIT.OK;
    }
    if (sub === "run" && arg) {
      const input = flags.input
        ? JSON.parse(readFileSync(resolve(String(flags.input)), "utf8"))
        : {};
      const { result, denied } = await plugins.runFirstPartyPlugin(arg, input);
      console.log(format === "json"
        ? JSON.stringify({ result, denied }, null, 2)
        : `${result.findings.length} findings`
          + (denied.length ? ` · denied: ${denied.join(", ")}` : ""));
      return EXIT.OK;
    }
    console.error("usage: safephone plugin <list|run id --input file.json>");
    return EXIT.USAGE;
  }

  if (command === "rules") {
    if (sub === "list") {
      const families = research.builtinRuleCatalog();
      const out = {
        sourceRules: source.RULES.length,
        languages: source.ALL_LANGUAGES,
        researchFamilies: families,
        note: "Java/Kotlin/JS-TS/Python/PHP/Go/C-C++/Rust/C#/Swift/Dart/Ruby AST + taint; other languages token-aware + taint-lite",
      };
      if (format === "json") console.log(JSON.stringify(out, null, 2));
      else {
        console.log(`source rules: ${out.sourceRules} across `
          + `${out.languages.length} languages (${out.note})`);
        for (const f of families) {
          console.log(`${f.id ?? f.family ?? "family"}: `
            + `${f.count ?? f.rules ?? ""} ${f.description ?? ""}`.trim());
        }
      }
      return EXIT.OK;
    }
    if (sub === "init") {
      const outFile = resolve(arg ?? "custom-rule.json");
      writeFileSync(outFile,
        JSON.stringify(devws.exampleCustomRule(), null, 2) + "\n");
      console.log(`example rule written: ${outFile}`);
      return EXIT.OK;
    }
    if ((sub === "validate" || sub === "test" || sub === "package") && arg) {
      const raw = JSON.parse(readFileSync(resolve(arg), "utf8"));
      const list = Array.isArray(raw) ? raw : [raw];
      let allOk = true;
      const validated = [];
      for (const entry of list) {
        const checked = devws.validateCustomRule(entry);
        if (!checked.ok || !checked.rule) {
          allOk = false;
          console.error(`invalid rule: ${checked.errors.join("; ")}`);
          continue;
        }
        validated.push(checked.rule);
        if (sub === "validate") console.log(`OK ${checked.rule.id} v${checked.rule.version}`);
        if (sub === "test") {
          const result = devws.testCustomRule(checked.rule);
          console.log(`${checked.rule.id}: ${result.passed} passed, `
            + `${result.failed} failed`);
          for (const failure of result.failures) console.error(`  ${failure}`);
          if (result.failed) allOk = false;
        }
      }
      if (sub === "package" && allOk) {
        const { createHash } = await import("node:crypto");
        const body = JSON.stringify(validated, null, 2);
        const pack = {
          format: "safephone-rule-pack", version: 1,
          createdAt: new Date().toISOString(),
          rules: validated,
          sha256: createHash("sha256").update(body).digest("hex"),
        };
        const outFile = resolve(positional[3] ?? "rule-pack.json");
        writeFileSync(outFile, JSON.stringify(pack, null, 2) + "\n");
        console.log(`rule pack written: ${outFile} `
          + `(${validated.length} rules, sha256 ${pack.sha256.slice(0, 16)}…)`);
      }
      return allOk ? EXIT.OK : EXIT.GATE;
    }
    console.error("usage: safephone rules <list|init|validate|test|package> [file]");
    return EXIT.USAGE;
  }

  if (command === "config") {
    if (sub === "show") {
      const { config, source: configSource } = loadConfig(
        devws, flags, sub && arg ? resolve(arg) : process.cwd());
      const allow = flags.allow ? [String(flags.allow)] : config.allowlist;
      console.log(JSON.stringify(
        { ...config, allowlist: allow, source: configSource }, null, 2));
      return EXIT.OK;
    }
    if (sub === "validate" && arg) {
      const raw = JSON.parse(readFileSync(resolve(arg), "utf8"));
      const { ok, errors, config } = devws.validateConfig(raw);
      console.log(ok ? `OK config (failOn ${config.failOn})`
        : `invalid: ${errors.join("; ")}`);
      return ok ? EXIT.OK : EXIT.GATE;
    }
    console.error("usage: safephone config <show|validate file>");
    return EXIT.USAGE;
  }

  if (command === "test") {
    const sdk = new devws.SafePhoneSdk();
    const checks = [];
    const vuln = sdk.analyzeProject({
      project: "self-test",
      files: [{ name: "app.js", text: "eval(userInput);\n" }],
    });
    checks.push(["detects eval() in synthetic fixture",
      vuln.findings.some((f) => f.ruleId === "SRC-020")]);
    const clean = sdk.analyzeProject({
      project: "self-test",
      files: [{ name: "ok.js", text: "const x = 1 + 2;\n" }],
    });
    checks.push(["clean fixture has no HIGH findings",
      !clean.findings.some((f) => f.severity === "HIGH"
        || f.severity === "CRITICAL")]);
    checks.push(["example rule fixtures pass",
      devws.testCustomRule(devws.exampleCustomRule()).failed === 0]);
    checks.push(["SARIF structure valid",
      JSON.parse(sdk.report(vuln, "sarif")).version === "2.1.0"]);
    let failed = 0;
    for (const [name, ok] of checks) {
      console.log(`${ok ? "PASS" : "FAIL"} ${name}`);
      if (!ok) failed++;
    }
    console.log(`${checks.length - failed}/${checks.length} self-tests passed`);
    return failed ? EXIT.GATE : EXIT.OK;
  }

  console.error(HELP);
  return EXIT.USAGE;
}

const isMain = process.argv[1]
  && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (err) => {
      console.error(`error: ${err instanceof Error ? err.message : err}`);
      process.exitCode = EXIT.ERROR;
    });
}
