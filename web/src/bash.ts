/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 55 — Professional Bash & POSIX Shell Security
 * Analyzer, plus the language-coverage audit/expansion
 * evaluation (see docs/LANGUAGE-SUPPORT-MATRIX.md).
 *
 * Genuine shell lexer + recursive-descent parser in
 * TypeScript producing a real AST: simple commands,
 * pipelines, and-or lists, redirections, heredocs and
 * herestrings, if/for/while/until/case, functions, groups,
 * subshells, arithmetic commands (( )), conditional
 * commands [[ ]], assignments (scalar/array/assoc via
 * declare), and word structure with quoting context tracked
 * per expansion segment (single-quoted = no expansion,
 * double-quoted = no word splitting/glob, unquoted = both)
 * — the distinction shell security analysis lives on.
 * Flow-sensitive variable/taint tracking over commands in
 * document order (positional params, read, environment,
 * download/file command substitution are sources; eval,
 * bash -c, source, destructive file commands are sinks;
 * quoting, printf %q, regex/case allowlist validation and
 * ${VAR:?} guards are recognized sanitizers/guards).
 * Dialect is detected from the shebang (bash / POSIX sh /
 * zsh-labelled) and bashisms in a #!/bin/sh script are
 * reported. Runs fully offline (browser PWA + CLI on
 * ARM64). Scanned scripts are NEVER executed, sourced
 * files are never loaded, and no package is installed.
 * No LLM, no paid APIs. Evidence secrets are redacted.
 *
 * Honest limits: ShellCheck, tree-sitter-bash and mvdan/sh
 * need native/Go runtimes and cannot run in the offline
 * phone PWA, so none is used. This is a syntax AST with
 * name-based variable tracking, not a semantic model:
 * dynamic command names, aliases, functions defined in
 * sourced files that were not supplied, and exact runtime
 * values cannot be proven from supplied text, so findings
 * are labelled CONFIRMED (dangerous literal/configuration
 * in the supplied text), POTENTIAL (static indicator,
 * manual review) or OBSERVATION (hardening note).
 * Unsupported syntax is a labelled partial-parse
 * observation, never silently misread. Shell has no
 * manifest ecosystem: dependency analysis is a static
 * inventory of package installs, download URLs and sourced
 * files found in the script; advisory correlation uses
 * imported intel only (shipped dataset empty; no version
 * or CVE is ever fabricated). */

export const BASH_ANALYZER_VERSION = "2.0.0";
export const BASH_RULE_VERSION = "1.0.0";
/** ShellCheck/tree-sitter-bash/mvdan-sh are not used. */
export const BASH_PARSER_VERSION = "not used";

const shLs = (bn: string, en: string): LocalizedText => ({ bn, en });

export type ShellDialect = "bash" | "posix" | "zsh" | "unknown";

/** Stronger redaction for shell evidence: assignments,
 * -p<pass>, sshpass/htpasswd, Bearer headers, URL
 * credentials, chpasswd lines, export secrets. */
export function bashRedact(text: string): string {
  return redact(text)
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)[^@\s/]+@/gi,
      "$1[redacted]@")
    .replace(/((?:password|passwd|secret(?:[_-]?key)?|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key|token|credential)\w*\s*=\s*['"]?)[^\s'";]{3,}/gi,
      "$1[redacted]")
    .replace(/(Authorization:\s*(?:Bearer|Basic|Token)\s+)[^\s'"]+/gi,
      "$1[redacted]")
    .replace(/(\bsshpass\s+-p\s*)(\S+)/gi, "$1[redacted]")
    .replace(/(\bhtpasswd\s+(?:-\w+\s+)*\S+\s+)(\S+)/gi,
      "$1[redacted]")
    .replace(/(\bchpasswd\b[^\n]*)/gi, "chpasswd [redacted]")
    .replace(/(echo\s+['"]?[\w.-]+:)[^'"\s|]+/gi, "$1[redacted]")
    .replace(/(\s-p)(?=[^\s-])\S+/g, "$1[redacted]")
    .replace(/(--password[= ])\S+/gi, "$1[redacted]")
    .slice(0, 400);
}

/* ============================ lexer ============================ */
export type ShQuote = "none" | "single" | "double";
export interface ShSegment {
  kind: "lit" | "exp" | "cmdsub" | "arith" | "procsub";
  /** literal text, or raw source of the expansion */
  text: string;
  quoted: ShQuote;
  /** variable name for $name / ${name...} expansions */
  varName?: string;
  /** inner script source for $(...) / `...` / <(...) */
  inner?: string;
}
export interface ShWord {
  raw: string; line: number; col: number;
  segments: ShSegment[];
}
export interface ShHeredoc {
  delim: string; quoted: boolean; body: string;
  line: number; stripTabs: boolean;
}
export interface ShRedirect {
  op: string; fd: string; target?: ShWord;
  heredoc?: ShHeredoc; line: number; col: number;
}
export interface ShAssign {
  name: string; word: ShWord; append: boolean;
  line: number; col: number;
}
export interface ShCommand {
  kind: "simple" | "pipeline" | "andor" | "if" | "for"
    | "while" | "until" | "case" | "function" | "group"
    | "subshell" | "arith" | "cond" | "list";
  line: number; col: number;
  words: ShWord[];
  assigns: ShAssign[];
  redirects: ShRedirect[];
  children: ShCommand[];
  extra?: Record<string, unknown>;
}
export interface ShDiagnostic {
  line: number; col: number; message: string;
}
export interface ShUnit {
  filename: string; code: string;
  dialect: ShellDialect; shebang: string;
  commands: ShCommand[];
  diagnostics: ShDiagnostic[];
  declarations: number;
  functions: string[];
  sourced: { path: string; line: number }[];
  setOptions: string[];
  heredocs: ShHeredoc[];
}

interface ShToken {
  type: "word" | "op" | "newline" | "eof";
  value: string; word?: ShWord; line: number; col: number;
}

const SH_MAX_TOKENS = 400000;

/** Extract heredoc bodies first (line based): body lines are
 * blanked so the main lexer never misreads them as code.
 * Returns the blanked source plus heredocs in order. */
function extractHeredocs(src: string): {
  code: string; heredocs: ShHeredoc[];
  diagnostics: ShDiagnostic[];
} {
  const lines = src.split("\n");
  const heredocs: ShHeredoc[] = [];
  const diagnostics: ShDiagnostic[] = [];
  const out = [...lines];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // skip arithmetic shift (( a << b )) and herestrings <<<
    const re = /<<(-)?[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/g;
    let m: RegExpExecArray | null;
    let found: { delim: string; quoted: boolean;
      stripTabs: boolean } | null = null;
    while ((m = re.exec(line)) !== null) {
      const before = line.slice(0, m.index);
      if (before.includes("((") && !before.includes("))")) continue;
      if (line[m.index + 2] === "<") continue; // herestring
      // crude quote check: odd number of ' or " before match
      const sq = (before.match(/'/g) ?? []).length;
      const dq = (before.match(/"/g) ?? []).length;
      if (sq % 2 === 1 || dq % 2 === 1) continue;
      found = { delim: m[3], quoted: !!m[2],
        stripTabs: !!m[1] };
      break;
    }
    if (!found) continue;
    const body: string[] = [];
    let j = i + 1;
    let closed = false;
    for (; j < lines.length; j++) {
      const cmp = found.stripTabs
        ? lines[j].replace(/^\t+/, "") : lines[j];
      if (cmp.trim() === found.delim) { closed = true; break; }
      body.push(lines[j]);
      out[j] = "";
    }
    if (!closed) {
      diagnostics.push({ line: i + 1, col: 1,
        message: `unsupported syntax: unterminated heredoc ${found.delim} (partial parse)` });
    } else {
      out[j] = "";
    }
    heredocs.push({ delim: found.delim, quoted: found.quoted,
      body: body.join("\n"), line: i + 1,
      stripTabs: found.stripTabs });
    i = j;
  }
  return { code: out.join("\n"), heredocs, diagnostics };
}

class ShLexer {
  private i = 0;
  private line = 1;
  private lineStart = 0;
  diagnostics: ShDiagnostic[] = [];
  private src: string;
  constructor(src: string) { this.src = src; }
  private col(): number { return this.i - this.lineStart + 1; }
  private peek(off = 0): string {
    return this.src[this.i + off] ?? "";
  }
  private adv(n = 1): string {
    let s = "";
    for (let k = 0; k < n && this.i < this.src.length; k++) {
      const ch = this.src[this.i];
      if (ch === "\n") { this.line++; this.lineStart = this.i + 1; }
      s += ch; this.i++;
    }
    return s;
  }

  /** Read a balanced (...) group; this.i is just after '('.
   * Returns inner source. Quote aware. */
  private readBalanced(open: string, close: string): string {
    let depth = 1;
    let out = "";
    while (this.i < this.src.length && depth > 0) {
      const ch = this.peek();
      if (ch === "'" && open === "(") {
        out += this.adv();
        while (this.i < this.src.length && this.peek() !== "'") {
          out += this.adv();
        }
        if (this.peek() === "'") out += this.adv();
        continue;
      }
      if (ch === '"' && open === "(") {
        out += this.adv();
        while (this.i < this.src.length && this.peek() !== '"') {
          if (this.peek() === "\\") out += this.adv(2);
          else out += this.adv();
        }
        if (this.peek() === '"') out += this.adv();
        continue;
      }
      if (ch === "\\") { out += this.adv(2); continue; }
      if (ch === open) depth++;
      else if (ch === close) {
        depth--;
        if (depth === 0) { this.adv(); break; }
      }
      out += this.adv();
    }
    if (depth > 0) {
      this.diagnostics.push({ line: this.line, col: this.col(),
        message: "unsupported syntax: unterminated expansion (partial parse)" });
    }
    return out;
  }

  /** Parse one expansion starting at '$'. Quoting context is
   * recorded on the segment. */
  private readExpansion(quoted: ShQuote): ShSegment[] {
    const start = this.i;
    this.adv(); // $
    const ch = this.peek();
    if (ch === "(") {
      if (this.peek(1) === "(") {
        this.adv(2);
        const inner = this.readBalanced("(", ")");
        // consume the second closing paren of $((...))
        if (this.peek() === ")") this.adv();
        return [{ kind: "arith",
          text: this.src.slice(start, this.i), quoted, inner }];
      }
      this.adv();
      const inner = this.readBalanced("(", ")");
      return [{ kind: "cmdsub",
        text: this.src.slice(start, this.i), quoted, inner }];
    }
    if (ch === "{") {
      this.adv();
      const inner = this.readBalanced("{", "}");
      const nameMatch = inner.match(
        /^[!#]?([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!_-])/);
      return [{ kind: "exp",
        text: this.src.slice(start, this.i), quoted,
        varName: nameMatch?.[1] ?? "" }];
    }
    if (ch === "'") {
      // $'...' ANSI-C quoting: literal, no expansion
      this.adv();
      let text = "";
      while (this.i < this.src.length && this.peek() !== "'") {
        if (this.peek() === "\\") {
          const esc = this.peek(1);
          const map: Record<string, string> = {
            n: "\n", t: "\t", r: "\r", "\\": "\\", "'": "'",
          };
          text += map[esc] ?? esc;
          this.adv(2);
        } else text += this.adv();
      }
      if (this.peek() === "'") this.adv();
      return [{ kind: "lit", text, quoted: "single" }];
    }
    if (ch === '"') {
      // $"..." locale string: treat as double-quoted
      return this.readDoubleQuoted();
    }
    const nameMatch = this.src.slice(this.i).match(
      /^([A-Za-z_][A-Za-z0-9_]*|[0-9]|[@*#?$!_-])/);
    if (nameMatch) {
      this.adv(nameMatch[1].length);
      return [{ kind: "exp",
        text: this.src.slice(start, this.i), quoted,
        varName: nameMatch[1] }];
    }
    return [{ kind: "lit", text: "$", quoted }];
  }

  private readDoubleQuoted(): ShSegment[] {
    // this.i at opening "
    this.adv();
    const segments: ShSegment[] = [];
    let lit = "";
    const flush = () => {
      if (lit) {
        segments.push({ kind: "lit", text: lit,
          quoted: "double" });
        lit = "";
      }
    };
    while (this.i < this.src.length && this.peek() !== '"') {
      const ch = this.peek();
      if (ch === "\\" && /[$`"\\\n]/.test(this.peek(1))) {
        if (this.peek(1) !== "\n") lit += this.peek(1);
        this.adv(2);
        continue;
      }
      if (ch === "$") {
        flush();
        segments.push(...this.readExpansion("double"));
        continue;
      }
      if (ch === "`") {
        flush();
        segments.push(this.readBacktick("double"));
        continue;
      }
      lit += this.adv();
    }
    if (this.peek() === '"') this.adv();
    else {
      this.diagnostics.push({ line: this.line, col: this.col(),
        message: "unsupported syntax: unterminated double quote (partial parse)" });
    }
    flush();
    if (!segments.length) {
      segments.push({ kind: "lit", text: "", quoted: "double" });
    }
    return segments;
  }

  private readBacktick(quoted: ShQuote): ShSegment {
    const start = this.i;
    this.adv(); // `
    let inner = "";
    while (this.i < this.src.length && this.peek() !== "`") {
      if (this.peek() === "\\" && this.peek(1) === "`") {
        inner += "`"; this.adv(2);
      } else inner += this.adv();
    }
    if (this.peek() === "`") this.adv();
    else {
      this.diagnostics.push({ line: this.line, col: this.col(),
        message: "unsupported syntax: unterminated backtick (partial parse)" });
    }
    return { kind: "cmdsub",
      text: this.src.slice(start, this.i), quoted, inner };
  }

  /** Read one shell word with segment/quoting structure. */
  readWord(): ShWord {
    const line = this.line;
    const col = this.col();
    const start = this.i;
    const segments: ShSegment[] = [];
    let lit = "";
    const flush = () => {
      if (lit) {
        segments.push({ kind: "lit", text: lit, quoted: "none" });
        lit = "";
      }
    };
    while (this.i < this.src.length) {
      const ch = this.peek();
      if (/[ \t\n]/.test(ch)) break;
      if ("|&;()<>".includes(ch)) {
        // process substitution <(...) / >(...) inside a word
        if ((ch === "<" || ch === ">") && this.peek(1) === "(") {
          flush();
          const segStart = this.i;
          this.adv(2);
          const inner = this.readBalanced("(", ")");
          segments.push({ kind: "procsub",
            text: this.src.slice(segStart, this.i),
            quoted: "none", inner });
          continue;
        }
        break;
      }
      if (ch === "'") {
        flush();
        this.adv();
        let text = "";
        while (this.i < this.src.length && this.peek() !== "'") {
          text += this.adv();
        }
        if (this.peek() === "'") this.adv();
        else {
          this.diagnostics.push({ line, col,
            message: "unsupported syntax: unterminated single quote (partial parse)" });
        }
        segments.push({ kind: "lit", text, quoted: "single" });
        continue;
      }
      if (ch === '"') {
        flush();
        segments.push(...this.readDoubleQuoted());
        continue;
      }
      if (ch === "$") {
        flush();
        segments.push(...this.readExpansion("none"));
        continue;
      }
      if (ch === "`") {
        flush();
        segments.push(this.readBacktick("none"));
        continue;
      }
      if (ch === "\\") {
        if (this.peek(1) === "\n") { this.adv(2); continue; }
        lit += this.peek(1);
        this.adv(2);
        continue;
      }
      lit += this.adv();
    }
    flush();
    return { raw: this.src.slice(start, this.i), line, col,
      segments };
  }

  tokenize(): ShToken[] {
    const tokens: ShToken[] = [];
    const push = (type: ShToken["type"], value: string,
      line: number, col: number, word?: ShWord) => {
      tokens.push({ type, value, line, col, word });
    };
    while (this.i < this.src.length &&
        tokens.length < SH_MAX_TOKENS) {
      const ch = this.peek();
      if (ch === " " || ch === "\t" || ch === "\r") {
        this.adv(); continue;
      }
      if (ch === "\\" && this.peek(1) === "\n") {
        this.adv(2); continue;
      }
      const line = this.line;
      const col = this.col();
      if (ch === "\n") {
        this.adv();
        push("newline", "\n", line, col);
        continue;
      }
      if (ch === "#") {
        // comment (only reached at token boundary)
        while (this.i < this.src.length && this.peek() !== "\n") {
          this.adv();
        }
        continue;
      }
      const rest = this.src.slice(this.i);
      // fd redirects: 2> 2>> 2>&1 >&2 <&0 &> &>>
      const fdMatch = rest.match(
        /^(\d*)(>>|>&|<&|>\||<>|>|<)(&?\d+|-)?(?=[\s;|&<>()]|$)/);
      const opMatch = rest.match(
        /^(;;&|;&|;;|&&|\|\||\|&|<<<|<<-|<<|>>|>&|<&|&>>|&>|\[\[|\]\]|\(\(|\)\)|[|;&()<>])/);
      // [[ and ]] only as standalone operators
      if (opMatch && (opMatch[1] === "[[" || opMatch[1] === "]]") &&
          !/[\s;|&]/.test(rest[2] ?? " ")) {
        // fall through to word
      } else if (fdMatch && (fdMatch[1] !== "" ||
          fdMatch[2] === ">&" || fdMatch[2] === "<&") &&
          !rest.startsWith("<<")) {
        this.adv(fdMatch[0].length);
        push("op", fdMatch[0], line, col);
        continue;
      } else if (opMatch) {
        this.adv(opMatch[1].length);
        push("op", opMatch[1], line, col);
        continue;
      }
      // { } are operators only standalone
      if ((ch === "{" || ch === "}") &&
          /[\s;]/.test(this.peek(1) || " ")) {
        this.adv();
        push("op", ch, line, col);
        continue;
      }
      const word = this.readWord();
      if (word.raw === "") { this.adv(); continue; }
      push("word", word.raw, word.line, word.col, word);
    }
    push("eof", "", this.line, this.col());
    return tokens;
  }
}

export function lexShell(code: string): {
  tokens: ShToken[]; diagnostics: ShDiagnostic[];
  heredocs: ShHeredoc[];
} {
  const src = code.replace(/^﻿/, "").replace(/\r\n?/g, "\n");
  const { code: blanked, heredocs, diagnostics } =
    extractHeredocs(src);
  const lexer = new ShLexer(blanked);
  const tokens = lexer.tokenize();
  return { tokens,
    diagnostics: [...diagnostics, ...lexer.diagnostics],
    heredocs };
}

/* word helpers */
export function shWordText(w: ShWord): string {
  return w.segments.map((s) => s.kind === "lit"
    ? s.text : s.text).join("");
}
export function shLiteral(w: ShWord): string | null {
  if (w.segments.every((s) => s.kind === "lit")) {
    return w.segments.map((s) => s.text).join("");
  }
  return null;
}
export interface ShVarUse {
  name: string; quoted: ShQuote; raw: string;
  guarded: boolean; defaulted: boolean;
}
export function shVarUses(w: ShWord): ShVarUse[] {
  const out: ShVarUse[] = [];
  for (const s of w.segments) {
    if (s.kind === "exp" && s.varName) {
      out.push({ name: s.varName, quoted: s.quoted,
        raw: s.text,
        guarded: /\$\{[^}]*:\?/.test(s.text),
        defaulted: /\$\{[^}]*:[-=+?]/.test(s.text) });
    }
    if (s.kind === "arith" && s.inner) {
      for (const m of s.inner.matchAll(
        /\$?([A-Za-z_][A-Za-z0-9_]*)/g)) {
        out.push({ name: m[1], quoted: "double",
          raw: s.text, guarded: false, defaulted: false });
      }
    }
  }
  return out;
}

/* ============================ parser ============================ */
const SH_REDIRECT_OPS =
  /^(?:\d*(?:>>|>&|<&|>\||<>|>|<)(?:&?\d+|-)?|<<<|<<-|<<|&>>|&>)$/;
const SH_ASSIGN_RE =
  /^([A-Za-z_][A-Za-z0-9_]*)(\+?=)([\s\S]*)$/;

class ShParser {
  private pos = 0;
  diagnostics: ShDiagnostic[] = [];
  private heredocQueue: ShHeredoc[];
  private tokens: ShToken[];
  constructor(tokens: ShToken[], heredocs: ShHeredoc[]) {
    this.tokens = tokens;
    this.heredocQueue = [...heredocs];
  }
  private peek(off = 0): ShToken {
    return this.tokens[Math.min(this.pos + off,
      this.tokens.length - 1)];
  }
  private next(): ShToken {
    const t = this.peek();
    if (this.pos < this.tokens.length - 1) this.pos++;
    return t;
  }
  private isOp(v: string, off = 0): boolean {
    const t = this.peek(off);
    return t.type === "op" && t.value === v;
  }
  private isWord(v?: string, off = 0): boolean {
    const t = this.peek(off);
    return t.type === "word" &&
      (v === undefined || t.value === v);
  }
  private skipNewlines(): void {
    while (this.peek().type === "newline" || this.isOp(";")) {
      this.next();
    }
  }
  private expectWord(v: string): boolean {
    if (this.isWord(v)) { this.next(); return true; }
    const t = this.peek();
    this.diagnostics.push({ line: t.line, col: t.col,
      message: `unsupported syntax: expected ${v} (partial parse)` });
    return false;
  }

  parseScript(stopWords: string[] = [],
    stopOps: string[] = []): ShCommand[] {
    const out: ShCommand[] = [];
    for (;;) {
      this.skipNewlines();
      const t = this.peek();
      if (t.type === "eof") break;
      if (t.type === "word" && stopWords.includes(t.value)) break;
      if (t.type === "op" && stopOps.includes(t.value)) break;
      const before = this.pos;
      const cmd = this.parseAndOr();
      if (cmd) out.push(cmd);
      // separators / background
      if (this.isOp("&")) {
        this.next();
        if (cmd) cmd.extra = { ...(cmd.extra ?? {}),
          background: true };
      }
      if (this.pos === before) {
        // recovery: skip one token, label partial parse once
        const bad = this.next();
        if (bad.type !== "eof") {
          this.diagnostics.push({ line: bad.line,
            col: bad.col,
            message: `unsupported syntax near ${bad.value.slice(0, 24)} (partial parse)` });
        }
      }
    }
    return out;
  }

  private parseAndOr(): ShCommand | null {
    const first = this.parsePipeline();
    if (!first) return null;
    if (!this.isOp("&&") && !this.isOp("||")) return first;
    const children = [first];
    const ops: string[] = [];
    while (this.isOp("&&") || this.isOp("||")) {
      ops.push(this.next().value);
      while (this.peek().type === "newline") this.next();
      const rhs = this.parsePipeline();
      if (rhs) children.push(rhs);
    }
    return { kind: "andor", line: first.line, col: first.col,
      words: [], assigns: [], redirects: [], children,
      extra: { ops } };
  }

  private parsePipeline(): ShCommand | null {
    let negated = false;
    if (this.isWord("!")) { this.next(); negated = true; }
    if (this.isWord("time")) this.next();
    const first = this.parseCommand();
    if (!first) return null;
    if (!this.isOp("|") && !this.isOp("|&")) {
      if (negated) {
        first.extra = { ...(first.extra ?? {}), negated };
      }
      return first;
    }
    const stages = [first];
    while (this.isOp("|") || this.isOp("|&")) {
      this.next();
      while (this.peek().type === "newline") this.next();
      const stage = this.parseCommand();
      if (stage) stages.push(stage);
    }
    return { kind: "pipeline", line: first.line,
      col: first.col, words: [], assigns: [], redirects: [],
      children: stages, extra: { negated } };
  }

  private parseRedirects(into: ShRedirect[]): void {
    for (;;) {
      const t = this.peek();
      if (t.type !== "op" || !SH_REDIRECT_OPS.test(t.value)) {
        return;
      }
      this.next();
      const fdMatch = t.value.match(/^(\d*)(.*)$/);
      const redir: ShRedirect = {
        op: fdMatch?.[2] ?? t.value, fd: fdMatch?.[1] ?? "",
        line: t.line, col: t.col,
      };
      // fd duplication already carries its target (2>&1)
      if (/&(\d+|-)$/.test(t.value) &&
          (redir.op.startsWith(">&") ||
           redir.op.startsWith("<&"))) {
        redir.target = { raw: t.value, line: t.line,
          col: t.col,
          segments: [{ kind: "lit", text: t.value,
            quoted: "none" }] };
        into.push(redir);
        continue;
      }
      if (this.peek().type === "word") {
        redir.target = this.next().word;
      }
      if (redir.op === "<<" || redir.op === "<<-") {
        const hd = this.heredocQueue.shift();
        if (hd) redir.heredoc = hd;
      }
      into.push(redir);
    }
  }

  private parseCommand(): ShCommand | null {
    const t = this.peek();
    if (t.type === "op") {
      if (t.value === "(") {
        this.next();
        const children = this.parseScript([], [")"]);
        if (this.isOp(")")) this.next();
        const cmd: ShCommand = { kind: "subshell",
          line: t.line, col: t.col, words: [], assigns: [],
          redirects: [], children };
        this.parseRedirects(cmd.redirects);
        return cmd;
      }
      if (t.value === "{") {
        this.next();
        const children = this.parseScript([], ["}"]);
        if (this.isOp("}")) this.next();
        const cmd: ShCommand = { kind: "group",
          line: t.line, col: t.col, words: [], assigns: [],
          redirects: [], children };
        this.parseRedirects(cmd.redirects);
        return cmd;
      }
      if (t.value === "((") {
        this.next();
        const words: ShWord[] = [];
        while (!this.isOp("))") && this.peek().type !== "eof") {
          const tk = this.next();
          if (tk.word) words.push(tk.word);
          else if (tk.type === "op") {
            words.push({ raw: tk.value, line: tk.line,
              col: tk.col, segments: [{ kind: "lit",
                text: tk.value, quoted: "none" }] });
          }
        }
        if (this.isOp("))")) this.next();
        const cmd: ShCommand = { kind: "arith",
          line: t.line, col: t.col, words, assigns: [],
          redirects: [], children: [] };
        this.parseRedirects(cmd.redirects);
        return cmd;
      }
      if (t.value === "[[") {
        this.next();
        const words: ShWord[] = [];
        const ops: string[] = [];
        while (!this.isOp("]]") && this.peek().type !== "eof") {
          const tk = this.next();
          if (tk.word) words.push(tk.word);
          else if (tk.type === "op") ops.push(tk.value);
        }
        if (this.isOp("]]")) this.next();
        const cmd: ShCommand = { kind: "cond",
          line: t.line, col: t.col, words, assigns: [],
          redirects: [], children: [], extra: { ops } };
        this.parseRedirects(cmd.redirects);
        return cmd;
      }
      if (SH_REDIRECT_OPS.test(t.value)) {
        // redirect-only command, e.g. > file
        const cmd: ShCommand = { kind: "simple",
          line: t.line, col: t.col, words: [], assigns: [],
          redirects: [], children: [] };
        this.parseRedirects(cmd.redirects);
        return cmd;
      }
      return null;
    }
    if (t.type !== "word") return null;
    switch (t.value) {
      case "if": return this.parseIf();
      case "for": return this.parseFor();
      case "while": case "until": return this.parseWhile();
      case "case": return this.parseCase();
      case "function": return this.parseFunctionKw();
      case "select": return this.parseFor();
      default: break;
    }
    // function definition: name ( ) body
    if (/^[A-Za-z_][A-Za-z0-9_-]*$/.test(t.value) &&
        this.isOp("(", 1) && this.isOp(")", 2)) {
      const nameTok = this.next();
      this.next(); this.next();
      while (this.peek().type === "newline") this.next();
      const body = this.parseCommand();
      return { kind: "function", line: nameTok.line,
        col: nameTok.col, words: [], assigns: [],
        redirects: body?.redirects ?? [],
        children: body ? [body] : [],
        extra: { name: nameTok.value } };
    }
    return this.parseSimple();
  }

  private parseIf(): ShCommand {
    const start = this.next(); // if
    const children: ShCommand[] = [];
    const cond = this.parseScript(["then"]);
    children.push(...cond);
    this.expectWord("then");
    children.push(...this.parseScript(
      ["elif", "else", "fi"]));
    while (this.isWord("elif")) {
      this.next();
      children.push(...this.parseScript(["then"]));
      this.expectWord("then");
      children.push(...this.parseScript(
        ["elif", "else", "fi"]));
    }
    if (this.isWord("else")) {
      this.next();
      children.push(...this.parseScript(["fi"]));
    }
    this.expectWord("fi");
    const cmd: ShCommand = { kind: "if", line: start.line,
      col: start.col, words: [], assigns: [], redirects: [],
      children };
    this.parseRedirects(cmd.redirects);
    return cmd;
  }

  private parseFor(): ShCommand {
    const start = this.next(); // for/select
    const words: ShWord[] = [];
    if (this.isOp("((")) {
      // C-style for ((i=0;i<n;i++))
      const arith = this.parseCommand();
      if (arith) words.push(...arith.words);
    } else if (this.peek().type === "word") {
      words.push(this.next().word!);
      if (this.isWord("in")) {
        this.next();
        while (this.peek().type === "word" &&
            !this.isWord("do")) {
          words.push(this.next().word!);
        }
      }
    }
    this.skipNewlines();
    this.expectWord("do");
    const children = this.parseScript(["done"]);
    this.expectWord("done");
    const cmd: ShCommand = { kind: "for", line: start.line,
      col: start.col, words, assigns: [], redirects: [],
      children };
    this.parseRedirects(cmd.redirects);
    return cmd;
  }

  private parseWhile(): ShCommand {
    const start = this.next();
    const children = this.parseScript(["do"]);
    this.expectWord("do");
    children.push(...this.parseScript(["done"]));
    this.expectWord("done");
    const cmd: ShCommand = {
      kind: start.value === "until" ? "until" : "while",
      line: start.line, col: start.col, words: [],
      assigns: [], redirects: [], children };
    this.parseRedirects(cmd.redirects);
    return cmd;
  }

  private parseCase(): ShCommand {
    const start = this.next(); // case
    const words: ShWord[] = [];
    if (this.peek().type === "word") {
      words.push(this.next().word!);
    }
    this.skipNewlines();
    if (this.isWord("in")) this.next();
    const children: ShCommand[] = [];
    const patterns: string[] = [];
    for (;;) {
      this.skipNewlines();
      if (this.isWord("esac") || this.peek().type === "eof") {
        break;
      }
      if (this.isOp("(")) this.next();
      // pattern tokens until ')'
      let pat = "";
      while (!this.isOp(")") && this.peek().type !== "eof") {
        pat += this.next().value;
      }
      patterns.push(pat);
      if (this.isOp(")")) this.next();
      children.push(...this.parseScript(["esac"],
        [";;", ";&", ";;&"]));
      if (this.isOp(";;") || this.isOp(";&") ||
          this.isOp(";;&")) {
        this.next();
      }
    }
    this.expectWord("esac");
    const cmd: ShCommand = { kind: "case", line: start.line,
      col: start.col, words, assigns: [], redirects: [],
      children, extra: { patterns } };
    this.parseRedirects(cmd.redirects);
    return cmd;
  }

  private parseFunctionKw(): ShCommand {
    const start = this.next(); // function
    let name = "";
    if (this.peek().type === "word") name = this.next().value;
    if (this.isOp("(") && this.isOp(")", 1)) {
      this.next(); this.next();
    }
    while (this.peek().type === "newline") this.next();
    const body = this.parseCommand();
    return { kind: "function", line: start.line,
      col: start.col, words: [], assigns: [],
      redirects: body?.redirects ?? [],
      children: body ? [body] : [], extra: { name } };
  }

  private parseSimple(): ShCommand {
    const first = this.peek();
    const cmd: ShCommand = { kind: "simple",
      line: first.line, col: first.col, words: [],
      assigns: [], redirects: [], children: [] };
    let seenName = false;
    for (;;) {
      const t = this.peek();
      if (t.type === "op" && SH_REDIRECT_OPS.test(t.value)) {
        this.parseRedirects(cmd.redirects);
        continue;
      }
      if (t.type !== "word") break;
      const assignMatch = !seenName
        ? t.value.match(SH_ASSIGN_RE) : null;
      if (assignMatch && t.word) {
        this.next();
        let word = t.word;
        // array assignment name=(a b c)
        if (assignMatch[3] === "" && this.isOp("(")) {
          this.next();
          const elems: ShWord[] = [];
          while (!this.isOp(")") &&
              this.peek().type !== "eof") {
            const tk = this.next();
            if (tk.word) elems.push(tk.word);
          }
          if (this.isOp(")")) this.next();
          word = { raw: `${assignMatch[1]}=(${elems.map(
              (e) => e.raw).join(" ")})`,
            line: t.line, col: t.col,
            segments: elems.flatMap((e) => e.segments) };
          cmd.extra = { ...(cmd.extra ?? {}),
            arrayAssign: assignMatch[1] };
        }
        cmd.assigns.push({ name: assignMatch[1], word,
          append: assignMatch[2] === "+=",
          line: t.line, col: t.col });
        continue;
      }
      seenName = true;
      cmd.words.push(this.next().word!);
    }
    return cmd;
  }
}

export function detectShellDialect(code: string,
  filename = ""): { dialect: ShellDialect; shebang: string } {
  const first = code.split("\n", 1)[0] ?? "";
  const shebang = first.startsWith("#!") ? first.trim() : "";
  const base = filename.split("/").pop()?.toLowerCase() ?? "";
  if (/\bzsh\b/.test(shebang) || base.endsWith(".zsh")) {
    return { dialect: "zsh", shebang };
  }
  if (/\bbash\b/.test(shebang) || base.endsWith(".bash")) {
    return { dialect: "bash", shebang };
  }
  if (/\b(?:sh|dash|ash)\b/.test(shebang)) {
    return { dialect: "posix", shebang };
  }
  if (base === "dockerfile") return { dialect: "posix",
    shebang };
  return { dialect: "unknown", shebang };
}

export function isBashSourceFile(name: string): boolean {
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  return /\.(sh|bash|zsh)$/.test(base) ||
    base === "dockerfile" ||
    ["bashrc", ".bashrc", ".bash_profile", ".profile",
     ".zshrc", "install.sh", "setup.sh"].includes(base);
}

export function parseShell(code: string,
  filename = "input.sh"): ShUnit {
  const src = code.replace(/^﻿/, "").replace(/\r\n?/g, "\n");
  const { dialect, shebang } = detectShellDialect(src, filename);
  const { tokens, diagnostics, heredocs } = lexShell(src);
  const parser = new ShParser(tokens, heredocs);
  const commands = parser.parseScript();
  const functions: string[] = [];
  const sourced: { path: string; line: number }[] = [];
  const setOptions: string[] = [];
  let declarations = 0;
  const walk = (cmds: ShCommand[]) => {
    for (const c of cmds) {
      declarations++;
      if (c.kind === "function") {
        functions.push(String(c.extra?.name ?? ""));
      }
      if (c.kind === "simple" && c.words.length) {
        const name = shLiteral(c.words[0]) ?? "";
        if ((name === "source" || name === ".") &&
            c.words[1]) {
          sourced.push({ path: shWordText(c.words[1]),
            line: c.line });
        }
        if (name === "set") {
          for (const w of c.words.slice(1)) {
            const lit = shLiteral(w);
            if (lit) setOptions.push(lit);
          }
        }
      }
      walk(c.children);
      // command substitutions contain nested scripts
      for (const w of c.words) {
        for (const s of w.segments) {
          if ((s.kind === "cmdsub" || s.kind === "procsub") &&
              s.inner) {
            const inner = parseShell(s.inner, filename);
            declarations += inner.declarations;
            functions.push(...inner.functions);
          }
        }
      }
    }
  };
  walk(commands);
  return { filename, code: src, dialect, shebang, commands,
    diagnostics: [...diagnostics, ...parser.diagnostics],
    declarations, functions, sourced, setOptions, heredocs };
}

export function walkShell(cmds: ShCommand[],
  fn: (c: ShCommand, parent?: ShCommand) => void,
  parent?: ShCommand): void {
  for (const c of cmds) {
    fn(c, parent);
    walkShell(c.children, fn, c);
  }
}

/** Flatten to simple/cond/arith commands in document order,
 * expanding command substitutions recursively (depth-capped)
 * so nested commands are analyzed too. */
export interface ShFlat {
  cmd: ShCommand;
  pipeline?: ShCommand;
  stage: number;
  inFunction: boolean;
}
export function flattenShell(unit: ShUnit): ShFlat[] {
  const out: ShFlat[] = [];
  const visit = (cmds: ShCommand[], inFunction: boolean,
    depth: number) => {
    for (const c of cmds) {
      if (c.kind === "pipeline") {
        c.children.forEach((stage, idx) => {
          if (stage.kind === "simple" ||
              stage.kind === "cond" || stage.kind === "arith") {
            out.push({ cmd: stage, pipeline: c, stage: idx,
              inFunction });
            expandSubs(stage, inFunction, depth);
          } else {
            visit([stage], inFunction, depth);
          }
        });
        continue;
      }
      if (c.kind === "simple" || c.kind === "cond" ||
          c.kind === "arith" || c.kind === "for" ||
          c.kind === "case") {
        out.push({ cmd: c, stage: 0, inFunction });
        expandSubs(c, inFunction, depth);
      }
      visit(c.children,
        inFunction || c.kind === "function", depth);
    }
  };
  const expandSubs = (c: ShCommand, inFunction: boolean,
    depth: number) => {
    if (depth >= 4) return;
    const words = [...c.words,
      ...c.assigns.map((a) => a.word),
      ...c.redirects.flatMap((r) =>
        r.target ? [r.target] : [])];
    for (const w of words) {
      for (const s of w.segments) {
        if ((s.kind === "cmdsub" || s.kind === "procsub") &&
            s.inner && s.inner.trim()) {
          const inner = parseShell(s.inner, unit.filename);
          // shift inner lines to the substitution's line
          const shift = w.line - 1;
          if (shift > 0) {
            walkShell(inner.commands, (ic) => {
              ic.line += shift;
              for (const iw of ic.words) iw.line += shift;
            });
          }
          visit(inner.commands, inFunction, depth + 1);
        }
      }
    }
  };
  visit(unit.commands, false, 0);
  return out;
}

/* ============================ rules ============================ */
export interface BashRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; references: string; version: string;
}
const OA01 = "OWASP A01:2021 Broken Access Control";
const OA02 = "OWASP A02:2021 Cryptographic Failures";
const OA03 = "OWASP A03:2021 Injection";
const OA04 = "OWASP A04:2021 Insecure Design";
const OA05 = "OWASP A05:2021 Security Misconfiguration";
const OA06 = "OWASP A06:2021 Vulnerable and Outdated Components";
const OA07 = "OWASP A07:2021 Identification and Authentication Failures";
const OA08 = "OWASP A08:2021 Software and Data Integrity Failures";
const OA09 = "OWASP A09:2021 Security Logging and Monitoring Failures";

const SH_FIX: Record<string, LocalizedText> = {
  injection: shLs("Input সরাসরি shell command-এ বসাবেন না; argument আলাদা করে দিন, allowlist/regex দিয়ে যাচাই করুন, eval/bash -c string এড়িয়ে চলুন।",
    "Never place input directly into a shell command; pass arguments separately, validate with allowlists/regex, and avoid eval/bash -c strings."),
  quoting: shLs("সব expansion double-quote করুন (\"$var\", \"$@\", \"${arr[@]}\") যাতে word splitting ও glob expansion না ঘটে।",
    "Double-quote every expansion (\"$var\", \"$@\", \"${arr[@]}\") so word splitting and glob expansion cannot occur."),
  download: shLs("Download HTTPS-এ করুন, TLS verification বন্ধ করবেন না, pipe-to-shell এড়িয়ে file নামিয়ে checksum/signature যাচাই করে তারপর চালান।",
    "Download over HTTPS, never disable TLS verification, avoid pipe-to-shell: save the file, verify checksum/signature, then run it."),
  temp: shLs("Temp file mktemp দিয়ে তৈরি করুন এবং trap দিয়ে cleanup করুন; অনুমানযোগ্য /tmp নাম ব্যবহার করবেন না।",
    "Create temp files with mktemp and clean up via trap; never use predictable /tmp names."),
  permission: shLs("সর্বনিম্ন permission দিন: file 600/644, directory 700/755; 777/setuid/umask 000 এড়িয়ে চলুন।",
    "Use least-privilege permissions: files 600/644, directories 700/755; avoid 777, setuid and umask 000."),
  credential: shLs("Secret script/command line-এ রাখবেন না; environment/secret manager/stdin দিয়ে দিন এবং প্রকাশিত মান rotate করুন।",
    "Never put secrets in scripts or on the command line; pass them via environment/secret manager/stdin and rotate exposed values."),
  privilege: shLs("Root ক্ষমতা সীমিত রাখুন: sudoers/PATH/LD_PRELOAD/cron/systemd পরিবর্তন যাচাই করে, নির্দিষ্ট command-এর জন্য করুন।",
    "Limit root power: make sudoers/PATH/LD_PRELOAD/cron/systemd changes deliberately and scoped to specific commands."),
  tls: shLs("TLS/host-key verification চালু রাখুন; -k/--insecure/StrictHostKeyChecking=no ব্যবহার করবেন না, প্রয়োজনে CA/pinned key দিন।",
    "Keep TLS and host-key verification on; never use -k/--insecure/StrictHostKeyChecking=no — supply a CA or pinned key instead."),
  archive: shLs("Archive extract-এর আগে তালিকা যাচাই করুন, নির্দিষ্ট directory-তে extract করুন, absolute path/.. entry প্রত্যাখ্যান করুন।",
    "List archive contents before extracting, extract into a dedicated directory, and reject absolute/.. entries."),
  "supply-chain": shLs("Package version pin করুন, signature verification চালু রাখুন, trusted=yes/apt-key/অচেনা PPA এড়িয়ে চলুন।",
    "Pin package versions, keep signature verification on, and avoid trusted=yes, apt-key and unknown PPAs."),
  destructive: shLs("Destructive command-এর আগে target যাচাই করুন: ${VAR:?} guard, literal path, backup; খালি variable যেন / হয়ে না যায়।",
    "Verify the target before destructive commands: ${VAR:?} guards, literal paths, backups; an empty variable must never become /."),
  exposure: shLs("Secret log/echo/environment dump-এ প্রকাশ করবেন না; set -x সাবধানে, sensitive output redact করুন।",
    "Never expose secrets in logs/echo/environment dumps; use set -x carefully and redact sensitive output."),
  config: shLs("Script-এর শুরুতে set -euo pipefail রাখুন, shebang অনুযায়ী POSIX/Bash syntax মেলান, password read-এ -s ব্যবহার করুন।",
    "Start scripts with set -euo pipefail, match syntax to the shebang (POSIX vs Bash), and use read -s for passwords."),
  crypto: shLs("Token/key-এর জন্য /dev/urandom বা openssl rand ব্যবহার করুন; $RANDOM, DES/RC4, MD5/SHA1 password hashing এড়িয়ে চলুন।",
    "Use /dev/urandom or openssl rand for tokens/keys; avoid $RANDOM, DES/RC4 and MD5/SHA1 password hashing."),
  file: shLs("System/sensitive file-এ লেখার আগে target ও মালিকানা যাচাই করুন; untrusted file bin/config জায়গায় বসাবেন না।",
    "Verify target and ownership before writing system/sensitive files; never install untrusted files into bin/config locations."),
  network: shLs("Plaintext protocol (http/ftp/telnet) এড়িয়ে HTTPS/SFTP/SSH ব্যবহার করুন; credential শুধু বিশ্বস্ত host-এ পাঠান।",
    "Avoid plaintext protocols (http/ftp/telnet); use HTTPS/SFTP/SSH and send credentials only to trusted hosts."),
};
const SH_OWASP: Record<string, string> = {
  injection: OA03, quoting: OA03, download: OA08, temp: OA05,
  permission: OA01, credential: OA07, privilege: OA01,
  tls: OA02, archive: OA01, "supply-chain": OA06,
  destructive: OA04, exposure: OA09, config: OA05,
  crypto: OA02, file: OA01, network: OA02,
};

type ShRuleRow = [string, string, Severity, string, string, string];
const BASH_RULE_ROWS: ShRuleRow[] = [
  ["SRC-001", "credential", "HIGH", "CWE-798",
    "Hardcoded secret assigned in shell script (value redacted)",
    "Shell script-এ hardcoded secret বসানো (মান লুকানো)"],
  ["SRC-002", "credential", "CRITICAL", "CWE-798",
    "Private key / cloud key material in shell script (redacted)",
    "Shell script-এ private/cloud key (লুকানো)"],
  ["SRC-140", "download", "CRITICAL", "CWE-494",
    "Download piped directly into a shell (curl|bash)",
    "Download সরাসরি shell-এ pipe করা (curl|bash)"],
  ["SRC-141", "destructive", "HIGH", "CWE-73",
    "Recursive force delete of a dangerous target (/, ~, *, unguarded variable)",
    "বিপজ্জনক target recursive force delete (/, ~, *, guard-ছাড়া variable)"],
  ["SRC-142", "injection", "HIGH", "CWE-78",
    "eval executes a variable/tainted string as shell code",
    "eval variable/tainted string shell code হিসেবে চালায়"],
  ["SRC-143", "permission", "MEDIUM", "CWE-732",
    "chmod 777/666 makes files world-writable",
    "chmod 777/666 file world-writable করে"],
  ["SRC-144", "destructive", "CRITICAL", "CWE-73",
    "Fork bomb, dd to a block device, or mkfs on a device",
    "Fork bomb, block device-এ dd, বা device-এ mkfs"],
  ["SRC-145", "download", "MEDIUM", "CWE-319",
    "Plain-HTTP download with curl/wget",
    "curl/wget দিয়ে plain-HTTP download"],
  ["SRC-146", "injection", "HIGH", "CWE-78",
    "Reverse-shell pattern (nc -e / bash -i over /dev/tcp)",
    "Reverse-shell pattern (nc -e / /dev/tcp দিয়ে bash -i)"],
  ["SH-101", "quoting", "HIGH", "CWE-88",
    "Unquoted expansion in a file-mutating command argument (word splitting/glob)",
    "File-বদলানো command argument-এ unquoted expansion (word splitting/glob)"],
  ["SH-102", "quoting", "MEDIUM", "CWE-88",
    "Unquoted expansion inside [ ] test (splitting breaks the test)",
    "[ ] test-এর ভিতরে unquoted expansion (splitting-এ test ভাঙে)"],
  ["SH-103", "quoting", "MEDIUM", "CWE-88",
    "Unquoted $@/$* splits arguments (use \"$@\")",
    "Unquoted $@/$* argument ভেঙে দেয় (\"$@\" ব্যবহার করুন)"],
  ["SH-104", "injection", "HIGH", "CWE-78",
    "bash -c/sh -c executes a tainted or interpolated command string",
    "bash -c/sh -c tainted/interpolated command string চালায়"],
  ["SH-105", "privilege", "HIGH", "CWE-78",
    "sudo executes a tainted command or tainted bash -c string as root",
    "sudo tainted command বা tainted bash -c string root হিসেবে চালায়"],
  ["SH-106", "temp", "HIGH", "CWE-377",
    "Predictable temporary file path in /tmp (fixed name or $$)",
    "/tmp-তে অনুমানযোগ্য temporary file path (fixed নাম বা $$)"],
  ["SH-107", "temp", "LOW", "CWE-377",
    "mktemp file without trap cleanup — observation",
    "Trap cleanup ছাড়া mktemp file — observation"],
  ["SH-108", "permission", "HIGH", "CWE-732",
    "chmod setuid/setgid bit (+s) creates a privileged binary",
    "chmod setuid/setgid bit (+s) privileged binary তৈরি করে"],
  ["SH-109", "permission", "MEDIUM", "CWE-732",
    "umask 000 makes new files world-writable",
    "umask 000 নতুন file world-writable করে"],
  ["SH-110", "permission", "HIGH", "CWE-732",
    "install/mkdir with mode 777/666",
    "Mode 777/666 দিয়ে install/mkdir"],
  ["SH-111", "credential", "HIGH", "CWE-359",
    "Literal credentials in curl/wget URL or -u user:pass (redacted)",
    "curl/wget URL বা -u user:pass-এ literal credential (লুকানো)"],
  ["SH-112", "credential", "MEDIUM", "CWE-214",
    "Database password on the command line (-p<pass>, visible in ps)",
    "Command line-এ database password (-p<pass>, ps-এ দেখা যায়)"],
  ["SH-113", "credential", "HIGH", "CWE-798",
    "sshpass with a literal password (redacted)",
    "Literal password দিয়ে sshpass (লুকানো)"],
  ["SH-114", "credential", "HIGH", "CWE-798",
    "Literal user:password piped to chpasswd (redacted)",
    "chpasswd-এ literal user:password pipe করা (লুকানো)"],
  ["SH-115", "injection", "HIGH", "CWE-78",
    "eval of command-substitution output (remote/dynamic code)",
    "Command-substitution output eval করা (remote/dynamic code)"],
  ["SH-116", "tls", "HIGH", "CWE-295",
    "curl -k/--insecure disables TLS certificate verification",
    "curl -k/--insecure TLS certificate verification বন্ধ করে"],
  ["SH-117", "tls", "HIGH", "CWE-295",
    "wget --no-check-certificate disables TLS verification",
    "wget --no-check-certificate TLS verification বন্ধ করে"],
  ["SH-118", "download", "HIGH", "CWE-494",
    "Downloaded file executed without checksum/signature verification",
    "Checksum/signature যাচাই ছাড়া downloaded file চালানো"],
  ["SH-119", "download", "MEDIUM", "CWE-494",
    "Script executed from a freshly cloned repository without a pinned commit",
    "Pinned commit ছাড়া সদ্য clone করা repository-র script চালানো"],
  ["SH-120", "destructive", "HIGH", "CWE-73",
    "rm -rf with a quoted but unguarded variable path (empty value deletes /)",
    "Quoted কিন্তু guard-ছাড়া variable path দিয়ে rm -rf (খালি মান / মুছে দেয়)"],
  ["SH-121", "destructive", "MEDIUM", "CWE-73",
    "kill -9 -1 / broad pkill kills unrelated processes",
    "kill -9 -1 / ব্যাপক pkill অসম্পর্কিত process মারে"],
  ["SH-122", "exposure", "HIGH", "CWE-532",
    "Secret echoed/printed or set -x tracing in a script holding secrets",
    "Secret echo/print করা বা secret-ওয়ালা script-এ set -x tracing"],
  ["SH-123", "exposure", "MEDIUM", "CWE-359",
    "Full environment dump (env/printenv/set without arguments)",
    "পুরো environment dump (argument ছাড়া env/printenv/set)"],
  ["SH-124", "privilege", "HIGH", "CWE-426",
    "PATH includes . or a world-writable directory (command hijack)",
    "PATH-এ . বা world-writable directory (command hijack)"],
  ["SH-125", "privilege", "HIGH", "CWE-426",
    "LD_PRELOAD set/exported (library injection into processes)",
    "LD_PRELOAD set/export করা (process-এ library injection)"],
  ["SH-126", "privilege", "CRITICAL", "CWE-732",
    "Script writes sudoers configuration (especially NOPASSWD: ALL)",
    "Script sudoers configuration লেখে (বিশেষ করে NOPASSWD: ALL)"],
  ["SH-127", "privilege", "HIGH", "CWE-250",
    "Script installs cron/systemd persistence entries",
    "Script cron/systemd persistence entry বসায়"],
  ["SH-128", "privilege", "MEDIUM", "CWE-250",
    "Interactive root shell requested (sudo -i/sudo su/sudo bash)",
    "Interactive root shell চাওয়া (sudo -i/sudo su/sudo bash)"],
  ["SH-129", "tls", "HIGH", "CWE-295",
    "git TLS verification disabled (http.sslVerify false / GIT_SSL_NO_VERIFY)",
    "git TLS verification বন্ধ (http.sslVerify false / GIT_SSL_NO_VERIFY)"],
  ["SH-130", "tls", "HIGH", "CWE-295",
    "Runtime TLS verification disabled via environment (NODE_TLS_REJECT_UNAUTHORIZED=0 etc.)",
    "Environment দিয়ে runtime TLS verification বন্ধ (NODE_TLS_REJECT_UNAUTHORIZED=0 ইত্যাদি)"],
  ["SH-131", "tls", "HIGH", "CWE-295",
    "SSH host-key checking disabled (StrictHostKeyChecking=no)",
    "SSH host-key checking বন্ধ (StrictHostKeyChecking=no)"],
  ["SH-132", "archive", "HIGH", "CWE-22",
    "tar extraction with --absolute-names/-P (path traversal out of target dir)",
    "--absolute-names/-P দিয়ে tar extraction (target dir-এর বাইরে path traversal)"],
  ["SH-133", "archive", "HIGH", "CWE-78",
    "tar --checkpoint-action=exec runs a command during extraction",
    "tar --checkpoint-action=exec extraction-এর সময় command চালায়"],
  ["SH-134", "privilege", "HIGH", "CWE-732",
    "Script appends to SSH authorized_keys (access persistence)",
    "Script SSH authorized_keys-এ append করে (access persistence)"],
  ["SH-135", "file", "MEDIUM", "CWE-494",
    "Untrusted/tainted file installed into a bin or system config location",
    "Untrusted/tainted file bin বা system config জায়গায় বসানো"],
  ["SH-136", "crypto", "MEDIUM", "CWE-338",
    "$RANDOM used to generate a token/password/secret",
    "Token/password/secret তৈরিতে $RANDOM ব্যবহার"],
  ["SH-137", "crypto", "MEDIUM", "CWE-327",
    "Weak crypto: openssl DES/RC4 or MD5/SHA1 for passwords",
    "দুর্বল crypto: openssl DES/RC4 বা password-এর জন্য MD5/SHA1"],
  ["SH-138", "injection", "HIGH", "CWE-78",
    "find -exec sh -c with {} inside the shell string (filename injection)",
    "Shell string-এর ভিতরে {} দিয়ে find -exec sh -c (filename injection)"],
  ["SH-139", "injection", "HIGH", "CWE-78",
    "xargs sh -c with {} substituted into the shell string",
    "Shell string-এ {} বসিয়ে xargs sh -c"],
  ["SH-140", "injection", "MEDIUM", "CWE-78",
    "awk system() executes a tainted/interpolated command",
    "awk system() tainted/interpolated command চালায়"],
  ["SH-141", "injection", "MEDIUM", "CWE-78",
    "Interpreter -e/-c code built from tainted interpolation (perl/ruby/python)",
    "Tainted interpolation দিয়ে বানানো interpreter -e/-c code (perl/ruby/python)"],
  ["SH-142", "config", "LOW", "CWE-693",
    "Install/root script without set -e (failures silently continue) — observation",
    "set -e ছাড়া install/root script (ব্যর্থতা নীরবে এগিয়ে যায়) — observation"],
  ["SH-143", "quoting", "MEDIUM", "CWE-88",
    "IFS changed then unquoted splitting relied on without restore",
    "IFS বদলে restore ছাড়া unquoted splitting-এর উপর নির্ভর"],
  ["SH-144", "injection", "HIGH", "CWE-78",
    "source/. executes a downloaded, tainted or writable file",
    "source/. downloaded, tainted বা writable file চালায়"],
  ["SH-145", "supply-chain", "HIGH", "CWE-494",
    "apt source with [trusted=yes] disables package signature checks",
    "[trusted=yes] apt source package signature check বন্ধ করে"],
  ["SH-146", "supply-chain", "MEDIUM", "CWE-494",
    "apt-key trusts a repository key for all packages (deprecated)",
    "apt-key সব package-এর জন্য repository key বিশ্বাস করে (deprecated)"],
  ["SH-147", "supply-chain", "MEDIUM", "CWE-494",
    "pip install without a pinned version or from a URL/VCS",
    "Pinned version ছাড়া বা URL/VCS থেকে pip install"],
  ["SH-148", "supply-chain", "MEDIUM", "CWE-494",
    "Global npm/gem install without a pinned version",
    "Pinned version ছাড়া global npm/gem install"],
  ["SH-149", "supply-chain", "HIGH", "CWE-494",
    "apt-get --allow-unauthenticated installs unverified packages",
    "apt-get --allow-unauthenticated অযাচাইকৃত package বসায়"],
  ["SH-150", "supply-chain", "MEDIUM", "CWE-494",
    "Third-party PPA/repository added (add-apt-repository)",
    "Third-party PPA/repository যোগ করা (add-apt-repository)"],
  ["SH-151", "injection", "HIGH", "CWE-78",
    "Command name itself comes from tainted input",
    "Command নামটাই tainted input থেকে আসে"],
  ["SH-152", "destructive", "MEDIUM", "CWE-73",
    "cd without error check before relative destructive operations",
    "Relative destructive operation-এর আগে error check ছাড়া cd"],
  ["SH-153", "exposure", "MEDIUM", "CWE-532",
    "Unquoted heredoc expands secrets into a written file",
    "Unquoted heredoc secret expand করে লেখা file-এ বসায়"],
  ["SH-154", "privilege", "HIGH", "CWE-250",
    "Account given UID 0 or sudo/wheel group from tainted input",
    "Account-কে UID 0 বা tainted input থেকে sudo/wheel group দেওয়া"],
  ["SH-155", "network", "MEDIUM", "CWE-319",
    "Plaintext protocol client (ftp/telnet)",
    "Plaintext protocol client (ftp/telnet)"],
  ["SH-156", "exposure", "HIGH", "CWE-359",
    "Credential header sent to a tainted URL (secret exfiltration risk)",
    "Tainted URL-এ credential header পাঠানো (secret exfiltration ঝুঁকি)"],
  ["SH-157", "permission", "HIGH", "CWE-732",
    "Private key / credential file made readable (chmod 644+)",
    "Private key / credential file readable করা (chmod 644+)"],
  ["SH-158", "config", "MEDIUM", "CWE-697",
    "[[ == ]] with unquoted right side is pattern matching, not equality",
    "Unquoted right side দিয়ে [[ == ]] pattern matching, equality নয়"],
  ["SH-159", "credential", "MEDIUM", "CWE-359",
    "Password read without -s (echoed to terminal)",
    "-s ছাড়া password read (terminal-এ দেখা যায়)"],
  ["SH-160", "config", "MEDIUM", "CWE-693",
    "Bashism in a #!/bin/sh (POSIX) script — may fail open under dash",
    "#!/bin/sh (POSIX) script-এ bashism — dash-এ fail open হতে পারে"],
  ["SH-161", "injection", "HIGH", "CWE-134",
    "printf format string comes from tainted input",
    "printf format string tainted input থেকে আসে"],
  ["SH-162", "temp", "MEDIUM", "CWE-367",
    "Check-then-write race on a predictable /tmp path (TOCTOU)",
    "অনুমানযোগ্য /tmp path-এ check-then-write race (TOCTOU)"],
  ["SH-163", "credential", "HIGH", "CWE-798",
    "Literal Authorization header credential in curl/wget (redacted)",
    "curl/wget-এ literal Authorization header credential (লুকানো)"],
  ["SH-164", "download", "HIGH", "CWE-494",
    "Downloaded content appended to shell startup file (persistence)",
    "Downloaded content shell startup file-এ append (persistence)"],
  ["SH-165", "privilege", "MEDIUM", "CWE-426",
    "User PATH preserved into sudo (sudo env PATH=$PATH)",
    "User PATH sudo-তে preserve করা (sudo env PATH=$PATH)"],
  ["SH-166", "destructive", "HIGH", "CWE-73",
    "rsync --delete with an unguarded variable source",
    "Guard-ছাড়া variable source দিয়ে rsync --delete"],
  ["SH-167", "destructive", "HIGH", "CWE-73",
    "shred/wipefs/blkdiscard applied to a block device",
    "Block device-এ shred/wipefs/blkdiscard প্রয়োগ"],
  ["SH-168", "tls", "MEDIUM", "CWE-295",
    "openssl s_client without -verify_return_error — observation",
    "-verify_return_error ছাড়া openssl s_client — observation"],
  ["SH-169", "credential", "MEDIUM", "CWE-214",
    "docker login -p / literal secret in docker run -e (redacted)",
    "docker login -p / docker run -e-তে literal secret (লুকানো)"],
  ["SH-170", "injection", "HIGH", "CWE-506",
    "Obfuscated payload decoded and executed (base64 -d | bash)",
    "Obfuscated payload decode করে চালানো (base64 -d | bash)"],
  ["SH-171", "injection", "HIGH", "CWE-78",
    "Command stored in a string variable and executed unquoted ($cmd)",
    "String variable-এ রাখা command unquoted চালানো ($cmd)"],
  ["SH-172", "quoting", "MEDIUM", "CWE-88",
    "Unquoted array expansion ${arr[@]} / ${arr[*]} splits elements",
    "Unquoted array expansion ${arr[@]} / ${arr[*]} element ভেঙে দেয়"],
  ["SH-173", "config", "LOW", "CWE-693",
    "set +e/+u disables fail-fast safety — observation",
    "set +e/+u fail-fast safety বন্ধ করে — observation"],
  ["SH-174", "permission", "MEDIUM", "CWE-732",
    "Recursive chown of a system directory tree",
    "System directory tree recursive chown করা"],
  ["SH-175", "credential", "MEDIUM", "CWE-214",
    "htpasswd -b puts the password on the command line (redacted)",
    "htpasswd -b password command line-এ রাখে (লুকানো)"],
  ["SH-176", "network", "MEDIUM", "CWE-200",
    "HTTP server exposing a sensitive directory on all interfaces",
    "সব interface-এ sensitive directory প্রকাশ করে HTTP server"],
  ["SH-177", "privilege", "MEDIUM", "CWE-506",
    "Alias redefines a privileged/trusted command (sudo/rm/ssh)",
    "Alias privileged/trusted command নতুন করে define করে (sudo/rm/ssh)"],
  ["SH-178", "temp", "MEDIUM", "CWE-377",
    "mktemp -u prints a predictable name without creating the file (race)",
    "mktemp -u file তৈরি না করে অনুমানযোগ্য নাম দেয় (race)"],
  ["SH-179", "config", "LOW", "CWE-693",
    "Unsupported/partially parsed shell syntax — manual review observation",
    "Unsupported/আংশিক parse হওয়া shell syntax — manual review observation"],
  ["SH-180", "supply-chain", "HIGH", "CWE-1395",
    "Pinned package version matches imported advisory intel",
    "Pinned package version imported advisory intel-এর সাথে মেলে"],
];

function shRule(row: ShRuleRow): BashRuleMeta {
  const [id, category, severity, cwe, en, bn] = row;
  return {
    id,
    name: shLs(bn, en),
    description: shLs(bn, en),
    severity, cwe,
    owasp: SH_OWASP[category] ?? OA05,
    category,
    remediation: SH_FIX[category] ?? SH_FIX.config,
    falsePositives:
      "Static shell analysis: runtime values, aliases and " +
      "sourced files not supplied cannot be proven; " +
      "POTENTIAL/OBSERVATION findings need manual review. " +
      "Quoted/guarded/verified forms are recognized safe.",
    evidenceRequirement:
      "AST command/word evidence with quoting context and " +
      "taint/guard state at the finding line; secrets redacted.",
    references:
      "CWE " + cwe.replace("CWE-", "") +
      "; OWASP OS Command Injection Defense Cheat Sheet; " +
      "ShellCheck wiki (SC2086 quoting, SC2164 cd, SC2181); " +
      "POSIX Shell Command Language",
    version: BASH_RULE_VERSION,
  };
}
export const BASH_RULES: BashRuleMeta[] =
  BASH_RULE_ROWS.map(shRule);
export const BASH_RULE_MAP = new Map(
  BASH_RULES.map((r) => [r.id, r]));

/* ---- Phase 55 candidate evaluation (scored, documented) ---- */
export interface CandidateScore {
  language: string;
  relevance: number; demand: number; parser: number;
  ruleMaturity: number; dependencyIntel: number;
  arm64: number; cost: number; // 1..5, cost 5 = cheapest
  decision: "implemented" | "next-candidate" | "deferred"
    | "not-justified";
  reason: string;
}
export const CANDIDATE_EVALUATION: CandidateScore[] = [
  { language: "Bash / POSIX Shell", relevance: 5, demand: 5,
    parser: 4, ruleMaturity: 5, dependencyIntel: 2,
    arm64: 5, cost: 4, decision: "implemented",
    reason: "Last token-aware language of the original 16; " +
      "install scripts, curl|bash and privilege escalation " +
      "are core to the owner's Kali/NetHunter world; " +
      "quoting-aware AST is feasible in TypeScript offline." },
  { language: "PowerShell", relevance: 4, demand: 3,
    parser: 3, ruleMaturity: 4, dependencyIntel: 2,
    arm64: 5, cost: 3, decision: "next-candidate",
    reason: "High Windows-admin relevance (Invoke-Expression, " +
      "download cradles, credential handling) but a separate " +
      "grammar/object pipeline; recommended next, not " +
      "half-built in this phase." },
  { language: "Lua", relevance: 3, demand: 2, parser: 4,
    ruleMaturity: 2, dependencyIntel: 1, arm64: 5, cost: 4,
    decision: "deferred",
    reason: "Embedded/game/Neovim configs; small grammar but " +
      "low demonstrated demand and thin dependency intel." },
  { language: "Perl", relevance: 3, demand: 2, parser: 2,
    ruleMaturity: 3, dependencyIntel: 2, arm64: 5, cost: 2,
    decision: "deferred",
    reason: "Legacy sysadmin/CGI relevance; grammar is " +
      "notoriously context-sensitive, high parser cost." },
  { language: "R", relevance: 2, demand: 1, parser: 3,
    ruleMaturity: 2, dependencyIntel: 2, arm64: 5, cost: 3,
    decision: "deferred",
    reason: "Data-analysis niche; low application-security " +
      "demand for this product's users." },
  { language: "Scala", relevance: 3, demand: 2, parser: 2,
    ruleMaturity: 3, dependencyIntel: 3, arm64: 5, cost: 2,
    decision: "deferred",
    reason: "JVM ecosystem partially covered by Java/Kotlin " +
      "engines; full Scala grammar cost is high." },
  { language: "Elixir", relevance: 2, demand: 1, parser: 3,
    ruleMaturity: 2, dependencyIntel: 2, arm64: 5, cost: 3,
    decision: "deferred",
    reason: "Phoenix/BEAM niche; no demonstrated demand." },
  { language: "Erlang", relevance: 2, demand: 1, parser: 3,
    ruleMaturity: 2, dependencyIntel: 1, arm64: 5, cost: 3,
    decision: "deferred",
    reason: "Telecom/BEAM niche; no demonstrated demand." },
  { language: "Objective-C", relevance: 3, demand: 2,
    parser: 2, ruleMaturity: 3, dependencyIntel: 2,
    arm64: 5, cost: 2, decision: "deferred",
    reason: "iOS config surface already covered by the Swift " +
      "engine (ATS/Keychain/WKWebView/entitlements); " +
      "Objective-C source analysis itself is NOT " +
      "IMPLEMENTED and is not claimed." },
  { language: "Solidity", relevance: 3, demand: 1,
    parser: 2, ruleMaturity: 4, dependencyIntel: 2,
    arm64: 5, cost: 1, decision: "not-justified",
    reason: "Reentrancy/delegatecall/oracle risks are real, " +
      "but there is no evidence of user demand, established " +
      "tooling needs the solc compiler frontend, and " +
      "maintenance cost is the highest of all candidates. " +
      "Not justified now; no contract is ever deployed or " +
      "interacted with." },
  { language: "Dart ecosystem improvements", relevance: 3,
    demand: 2, parser: 5, ruleMaturity: 4,
    dependencyIntel: 3, arm64: 5, cost: 5,
    decision: "deferred",
    reason: "Already implemented in Phase 52 (113 rules); " +
      "remaining gaps are incremental (more Flutter plugin " +
      "patterns), not a new analyzer." },
];

/* ============================ analyzer ============================ */
export type BashClassification =
  "CONFIRMED" | "POTENTIAL" | "OBSERVATION";
export interface BashIntelEntry {
  package: string;
  affected?: string;
  id?: string;
  title?: string;
  severity?: Severity;
  source?: string;
  published?: string;
  fixedVersion?: string;
}
export interface BashCustomRule {
  id: string; name?: string; severity?: Severity; cwe?: string;
  pattern: string; message?: string;
}
export interface BashOptions {
  dialect?: ShellDialect;
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: BashCustomRule[];
  intel?: BashIntelEntry[];
  suppressions?: { ruleId: string; file?: string; line?: number;
    justification: string }[];
  shouldCancel?: () => boolean;
}
export interface BashFileInput { filename: string; code: string }
export interface BashInstall {
  manager: string; name: string; version?: string;
  pinned: boolean; line: number; file: string;
}
export interface BashInventory {
  installs: BashInstall[];
  downloads: { url: string; file?: string; line: number;
    sourceFile: string }[];
  sourced: { path: string; line: number; file: string }[];
  sbom: string[];
}

const SH_PLACEHOLDER =
  /^(example|test|dummy|sample|changeme|placeholder|your[-_ ]|xxx+|\*+|redacted|none|null|todo|insert|replace|\$\{|<|env|secret|vault|password|letmein)/i;
const SH_KEY_MATERIAL =
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/;
const SH_SECRET_NAME =
  /(password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|dsn|connection[_-]?string)/i;
const SH_KNOWN_SAFE_VARS = new Set([
  "HOME", "PATH", "PWD", "OLDPWD", "USER", "LOGNAME", "SHELL",
  "TERM", "LANG", "LC_ALL", "HOSTNAME", "UID", "EUID", "PPID",
  "SECONDS", "LINENO", "IFS", "OPTIND", "OPTARG", "REPLY",
  "BASH_VERSION", "BASH_SOURCE", "OSTYPE", "MACHTYPE",
  "HOSTTYPE", "EDITOR", "VISUAL", "DISPLAY", "XDG_CONFIG_HOME",
  "XDG_DATA_HOME", "TMPDIR", "TZ", "COLUMNS", "LINES",
  "HISTFILE", "HISTSIZE", "PS1", "PS2", "MAIL", "HOST",
]);
const SH_MUTATING = new Set([
  "rm", "cp", "mv", "chmod", "chown", "chgrp", "ln",
  "install", "dd", "tar", "unzip", "rsync", "mkdir",
  "rmdir", "touch", "shred", "tee", "truncate",
]);

interface ShVarState {
  tainted: boolean; source: string;
  literal?: string; sanitized?: boolean;
}
interface ShEmitCtx {
  specs: FindingSpec[]; options: BashOptions;
  lines: string[]; filename: string;
}
function shEmit(ctx: ShEmitCtx, ruleId: string, line: number,
  col: number, note: string,
  classification: BashClassification = "POTENTIAL",
  evidenceOverride?: string): void {
  const { options } = ctx;
  if (options.disabledRules?.includes(ruleId)) return;
  if (options.enabledOnly && !options.enabledOnly.includes(ruleId)) {
    return;
  }
  if (options.suppressions?.some((s) => s.ruleId === ruleId &&
      (!s.file || s.file === ctx.filename) &&
      (s.line === undefined || s.line === line))) return;
  const meta = BASH_RULE_MAP.get(ruleId);
  if (!meta) return;
  if (ctx.specs.some((s) => s.ruleId === ruleId &&
      s.referenceValue === ctx.filename && s.line === line)) {
    return;
  }
  const evidence = evidenceOverride ??
    (ctx.lines[line - 1] ?? "").trim();
  ctx.specs.push({
    id: ruleId, ruleId, category: meta.category,
    severity: meta.severity,
    confidence: classification === "CONFIRMED" ? 90 :
      classification === "POTENTIAL" ? 70 : 55,
    language: "bash", analyzerVersion: BASH_ANALYZER_VERSION,
    referenceValue: ctx.filename, line, column: col,
    evidence: bashRedact(evidence),
    explanation: shLs(
      `${meta.description.bn} [${classification}] ${note}`,
      `${meta.description.en} [${classification}] ${note}`),
    remediation: meta.remediation,
    verification: classification === "CONFIRMED"
      ? "CONFIRMED" : "POTENTIAL",
    cwe: meta.cwe,
  });
}

function assignValue(a: ShAssign): {
  literal: string | null; segments: ShSegment[];
} {
  const segs = a.word.segments;
  const prefix = new RegExp(
    `^${a.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\+?=`);
  const out: ShSegment[] = [];
  let stripped = false;
  for (const s of segs) {
    if (!stripped && s.kind === "lit" && prefix.test(s.text)) {
      const rest = s.text.replace(prefix, "");
      if (rest) out.push({ ...s, text: rest });
      stripped = true;
    } else {
      out.push(s);
    }
  }
  const literal = out.every((s) => s.kind === "lit")
    ? out.map((s) => s.text).join("") : null;
  return { literal, segments: out };
}

interface ShEffective {
  name: string; nameWord?: ShWord; args: ShWord[];
  sudo: boolean; envAssigns: ShAssign[];
  wrappers: string[];
}
function effectiveCommand(cmd: ShCommand): ShEffective {
  const words = [...cmd.words];
  const envAssigns: ShAssign[] = [...cmd.assigns];
  const wrappers: string[] = [];
  let sudo = false;
  const lit = (w?: ShWord) => w ? shLiteral(w) : null;
  const base = (s: string) => s.split("/").pop() ?? s;
  for (;;) {
    const first = lit(words[0]);
    if (!first) break;
    const name = base(first);
    if (name === "sudo" || name === "doas") {
      sudo = true; wrappers.push(name); words.shift();
      // skip sudo flags; -u/-g/-h/-p/-C/-T take an argument
      while (words.length) {
        const f = lit(words[0]);
        if (!f || !f.startsWith("-") || f === "-") break;
        words.shift();
        if (/^-[ughpCT]$/.test(f) && words.length) words.shift();
        if (f === "--") break;
      }
      continue;
    }
    if (name === "env") {
      // bare `env` / `env FOO=bar` dumps the environment:
      // keep env as the effective name (SH-123)
      let probe = 1;
      while (probe < words.length) {
        const pw = words[probe];
        if (pw.raw.match(SH_ASSIGN_RE) ||
            (lit(pw) ?? "").startsWith("-")) probe++;
        else break;
      }
      if (probe >= words.length) break;
      wrappers.push(name); words.shift();
      while (words.length) {
        const w = words[0];
        const m = w.raw.match(SH_ASSIGN_RE);
        if (m) {
          envAssigns.push({ name: m[1], word: w,
            append: m[2] === "+=", line: w.line, col: w.col });
          words.shift();
        } else if ((lit(w) ?? "").startsWith("-")) {
          words.shift();
        } else break;
      }
      continue;
    }
    if (["command", "builtin", "exec", "nohup", "nice",
      "stdbuf", "time", "xargs"].includes(name) &&
        name !== "xargs") {
      // command -v/-V is a lookup, not execution
      const second = lit(words[1]);
      if (name === "command" &&
          (second === "-v" || second === "-V")) break;
      wrappers.push(name); words.shift();
      while (words.length &&
          (lit(words[0]) ?? "").startsWith("-")) {
        words.shift();
      }
      continue;
    }
    break;
  }
  const nameWord = words[0];
  const rawName = nameWord ? shLiteral(nameWord) : null;
  return {
    name: rawName ? base(rawName) : "",
    nameWord,
    args: words.slice(1),
    sudo, envAssigns, wrappers,
  };
}

function flagSet(args: ShWord[]): {
  flags: Set<string>; positional: ShWord[];
  values: Map<string, ShWord>;
} {
  const flags = new Set<string>();
  const positional: ShWord[] = [];
  const values = new Map<string, ShWord>();
  let noMore = false;
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    const lit = shLiteral(w);
    if (!noMore && lit === "--") { noMore = true; continue; }
    if (!noMore && lit && lit.startsWith("--") &&
        lit.length > 2) {
      const [k, v] = lit.split("=", 2);
      flags.add(k);
      if (v !== undefined) {
        values.set(k, { raw: v, line: w.line, col: w.col,
          segments: [{ kind: "lit", text: v,
            quoted: "none" }] });
      } else if (args[i + 1] &&
          !(shLiteral(args[i + 1]) ?? "").startsWith("-")) {
        values.set(k, args[i + 1]);
      }
      continue;
    }
    if (!noMore && lit && /^-[A-Za-z]+$/.test(lit)) {
      flags.add(lit);
      for (const ch of lit.slice(1)) flags.add("-" + ch);
      continue;
    }
    if (!noMore && lit && /^-[A-Za-z0-9][\w-]*$/.test(lit) &&
        lit !== "-") {
      // -9, -1, -verify_return_error, -k2 style flags
      flags.add(lit);
      continue;
    }
    positional.push(w);
  }
  return { flags, positional, values };
}

interface ShUnitState {
  vars: Map<string, ShVarState>;
  checked: Set<string>;
  downloads: Map<string, { url: string; line: number;
    verified: boolean }>;
  clonedDirs: Map<string, { line: number; pinned: boolean }>;
  cwd: string;
  cdUnchecked: { line: number; col: number } | null;
  tmpChecked: Set<string>;
  mktempLines: { line: number; col: number }[];
  hasTrap: boolean;
  secretPresent: boolean;
  ifsLine: number;
  inventory: BashInventory;
}

function wordTaint(w: ShWord, st: ShUnitState,
  externalEnv = false): { tainted: boolean; source: string } {
  for (const s of w.segments) {
    if (s.kind === "exp" && s.varName) {
      const name = s.varName;
      if (/^[0-9@*]$/.test(name)) {
        return { tainted: true,
          source: `positional parameter $${name}` };
      }
      const v = st.vars.get(name);
      if (v?.tainted && !v.sanitized) {
        return { tainted: true, source: v.source };
      }
      if (!v && externalEnv &&
          /^[A-Z][A-Z0-9_]*$/.test(name) &&
          !SH_KNOWN_SAFE_VARS.has(name)) {
        return { tainted: true,
          source: `environment variable $${name} (not set in script)` };
      }
    }
    if (s.kind === "cmdsub" && s.inner &&
        /\b(curl|wget|cat|head|tail|read)\b/.test(s.inner)) {
      return { tainted: true,
        source: "command substitution of download/file content" };
    }
  }
  return { tainted: false, source: "" };
}
function anyTainted(words: ShWord[], st: ShUnitState,
  externalEnv = false): { tainted: boolean; source: string;
    word?: ShWord } {
  for (const w of words) {
    const t = wordTaint(w, st, externalEnv);
    if (t.tainted) return { ...t, word: w };
  }
  return { tainted: false, source: "" };
}
function hasUnquotedVar(w: ShWord): ShVarUse | undefined {
  return shVarUses(w).find((u) => u.quoted === "none" &&
    !u.guarded);
}
function isSecretLiteral(value: string | null): boolean {
  return !!value && value.length >= 4 &&
    !SH_PLACEHOLDER.test(value) &&
    !/^\$\{?[A-Za-z_]/.test(value);
}

function recordAssign(ctx: ShEmitCtx, st: ShUnitState,
  a: ShAssign, exported: boolean): void {
  const { literal, segments } = assignValue(a);
  const valueWord: ShWord = { raw: a.word.raw, line: a.line,
    col: a.col, segments };
  const taint = wordTaint(valueWord, st, true);
  const sanitized =
    segments.some((s) => s.kind === "cmdsub" && s.inner &&
      /printf\s+[^|]*%q/.test(s.inner)) ||
    segments.some((s) => s.kind === "exp" &&
      /\/\/\[\^/.test(s.text));
  st.vars.set(a.name, {
    tainted: taint.tainted && !sanitized,
    source: taint.source || `assignment at line ${a.line}`,
    literal: literal ?? undefined,
    sanitized,
  });
  if (SH_SECRET_NAME.test(a.name) &&
      !/(_FILE|_PATH|_DIR|_URL|_ENDPOINT)$/i.test(a.name) &&
      isSecretLiteral(literal)) {
    st.secretPresent = true;
    shEmit(ctx, "SRC-001", a.line, a.col,
      `${exported ? "Exported" : "Assigned"} secret variable ` +
      `${a.name} has a literal value (redacted).`,
      "CONFIRMED");
  }
  // PATH hijack
  if (a.name === "PATH") {
    const text = shWordText(valueWord);
    const parts = text.split(":");
    if (parts.some((p) => p === "." || p === "" ||
        p === "/tmp" || p.startsWith("/tmp/") ||
        (p && !p.startsWith("/") && !p.startsWith("$") &&
         !p.startsWith("~")))) {
      shEmit(ctx, "SH-124", a.line, a.col,
        "PATH contains . / an empty entry / /tmp / a " +
        "relative directory — a planted executable there " +
        "hijacks later commands.", "POTENTIAL");
    }
  }
  if (a.name === "LD_PRELOAD" && literal !== "") {
    shEmit(ctx, "SH-125", a.line, a.col,
      "LD_PRELOAD injects a shared library into every " +
      "dynamically linked process started from here.",
      "POTENTIAL");
  }
  if ((a.name === "NODE_TLS_REJECT_UNAUTHORIZED" &&
        literal === "0") ||
      (a.name === "PYTHONHTTPSVERIFY" && literal === "0") ||
      (a.name === "GIT_SSL_NO_VERIFY" &&
        /^(1|true|yes)$/i.test(literal ?? ""))) {
    shEmit(ctx, "SH-130", a.line, a.col,
      `${a.name} disables TLS certificate verification ` +
      "for processes started from this script.", "CONFIRMED");
  }
  if (a.name === "IFS" && literal !== null &&
      literal !== " \t\n") {
    st.ifsLine = a.line;
  }
  // predictable temp assignment
  if (/(tmp|temp)/i.test(a.name) && literal &&
      /^\/tmp\/[^/]+$/.test(literal)) {
    shEmit(ctx, "SH-106", a.line, a.col,
      `Predictable temp path ${literal} can be pre-created ` +
      "as a symlink by another local user; use mktemp.",
      "POTENTIAL");
  }
  if (segments.some((s) => s.kind === "exp" &&
        s.varName === "RANDOM") &&
      /(token|pass|secret|key|otp|pin|session)/i
        .test(a.name)) {
    shEmit(ctx, "SH-136", a.line, a.col,
      "$RANDOM is a 15-bit non-cryptographic PRNG; use " +
      "openssl rand or /dev/urandom for secrets.",
      "POTENTIAL");
  }
}

function analyzeBashUnit(unit: ShUnit, options: BashOptions,
  specs: FindingSpec[], inventory: BashInventory): void {
  const ctx: ShEmitCtx = { specs, options,
    lines: unit.code.split("\n"), filename: unit.filename };
  const st: ShUnitState = {
    vars: new Map(), checked: new Set(),
    downloads: new Map(), clonedDirs: new Map(), cwd: "",
    cdUnchecked: null, tmpChecked: new Set(),
    mktempLines: [], hasTrap: false, secretPresent: false,
    ifsLine: 0, inventory,
  };
  const flat = flattenShell(unit);
  const emit = (id: string, line: number, col: number,
    note: string, cls: BashClassification = "POTENTIAL",
    evidence?: string) =>
    shEmit(ctx, id, line, col, note, cls, evidence);

  // key material anywhere (comments too)
  unit.code.split("\n").forEach((lineText, idx) => {
    if (SH_KEY_MATERIAL.test(lineText)) {
      st.secretPresent = true;
      emit("SRC-002", idx + 1, 1,
        "Key material must never be stored in a shell script.",
        "CONFIRMED", "[redacted key material]");
    }
    if (/:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/.test(
        lineText)) {
      emit("SRC-144", idx + 1, 1,
        "Fork bomb definition and invocation.", "CONFIRMED");
    }
  });
  // secret presence pre-scan for set -x judgement
  if (new RegExp(
      `\\b(?:${SH_SECRET_NAME.source})\\w*\\s*=\\s*['"][^'"]{4,}['"]`,
      "i").test(unit.code)) {
    st.secretPresent = true;
  }
  // cd lines guarded by || in an and-or list
  const guardedCdLines = new Set<number>();
  walkShell(unit.commands, (c) => {
    if (c.kind === "andor" &&
        (c.extra?.ops as string[] | undefined)?.includes("||")) {
      const first = c.children[0];
      const target = first?.kind === "pipeline"
        ? first.children[0] : first;
      if (target?.kind === "simple" && target.words.length > 0 &&
          shLiteral(target.words[0]) === "cd") {
        guardedCdLines.add(target.line);
      }
    }
  });
  const hasSetE = unit.setOptions.some((o) =>
    /^-[a-z]*e/.test(o) || o === "errexit");
  const installCmd = flat.some(({ cmd }) => {
    if (cmd.kind !== "simple") return false;
    const eff = effectiveCommand(cmd);
    return eff.sudo ||
      ["apt", "apt-get", "dnf", "yum", "pacman", "apk",
       "brew", "pip", "pip3", "npm", "gem", "cargo"]
        .includes(eff.name) &&
        eff.args.some((a) => shLiteral(a) === "install");
  });

  for (const { cmd, pipeline, stage } of flat) {
    if (options.shouldCancel?.()) break;
    const line = cmd.line;
    const col = cmd.col;

    /* ---- cond [[ ... ]] ---- */
    if (cmd.kind === "cond") {
      const texts = cmd.words.map((w) => shWordText(w));
      // [[ -n $X ]] / [[ -n "$X" ]] guard
      for (let i = 0; i < cmd.words.length; i++) {
        if (texts[i] === "-n" && cmd.words[i + 1]) {
          for (const u of shVarUses(cmd.words[i + 1])) {
            st.checked.add(u.name);
          }
        }
        // [[ $x =~ ^[...]+$ ]] anchored validation sanitizes
        if (texts[i] === "=~" && cmd.words[i - 1] &&
            cmd.words[i + 1]) {
          const pat = shWordText(cmd.words[i + 1]);
          if (/^\^\[[^\]]+\]\+\$$/.test(pat) ||
              /^\^\[0-9\]\+\$$/.test(pat)) {
            for (const u of shVarUses(cmd.words[i - 1])) {
              const v = st.vars.get(u.name);
              if (v) v.sanitized = true;
              st.checked.add(u.name);
            }
          }
        }
        // [[ == ]] unquoted RHS pattern matching
        if ((texts[i] === "==" || texts[i] === "=") &&
            cmd.words[i + 1]) {
          const rhs = cmd.words[i + 1];
          const unq = shVarUses(rhs).find(
            (u) => u.quoted === "none");
          const globLit = rhs.segments.some((s) =>
            s.kind === "lit" && s.quoted === "none" &&
            /[*?[]/.test(s.text));
          if (unq || globLit) {
            emit("SH-158", line, col,
              "Unquoted right side of [[ == ]] is a glob " +
              "pattern: an attacker-controlled pattern can " +
              "match values equality would reject. Quote it " +
              "for literal comparison.", "POTENTIAL");
          }
        }
        // [[ ! -e /tmp/x ]] TOCTOU record
        if ((texts[i] === "-e" || texts[i] === "-f") &&
            cmd.words[i + 1]) {
          const p = shLiteral(cmd.words[i + 1]);
          if (p && p.startsWith("/tmp/")) st.tmpChecked.add(p);
        }
      }
      checkBashism(ctx, unit, cmd, "[[ ]] conditional");
      continue;
    }
    if (cmd.kind === "arith") {
      checkBashism(ctx, unit, cmd, "(( )) arithmetic command");
      continue;
    }
    if (cmd.kind === "for") {
      const loopVar = cmd.words[0]
        ? shLiteral(cmd.words[0]) : null;
      const iterable = cmd.words.slice(1).filter(
        (w) => shLiteral(w) !== "in");
      const t = anyTainted(iterable, st, true);
      const glob = iterable.some((w) => w.segments.some(
        (s) => s.kind === "lit" && s.quoted === "none" &&
          /[*?]/.test(s.text)));
      if (loopVar && /^[A-Za-z_]\w*$/.test(loopVar)) {
        st.vars.set(loopVar, {
          tainted: t.tainted || glob,
          source: t.source || "glob/iteration values",
        });
      }
      for (const w of iterable) {
        if (shVarUses(w).some((u) =>
            (u.name === "@" || u.name === "*") &&
            u.quoted === "none")) {
          emit("SH-103", w.line, w.col,
            "Unquoted $@/$* in the for list splits " +
            "arguments containing spaces; use \"$@\".",
            "POTENTIAL");
        }
      }
      if (st.ifsLine && iterable.some((w) =>
          hasUnquotedVar(w))) {
        emit("SH-143", line, col,
          `IFS was changed at line ${st.ifsLine} and this ` +
          "loop relies on unquoted splitting; restore IFS " +
          "or read into an array instead.", "POTENTIAL");
      }
      continue;
    }
    if (cmd.kind === "case") {
      const subject = cmd.words[0];
      const patterns = (cmd.extra?.patterns as string[]) ?? [];
      const hasExit = cmd.children.some((c) =>
        c.kind === "simple" && c.words.length > 0 &&
        ["exit", "return"].includes(
          shLiteral(c.words[0]) ?? ""));
      const allowlist = patterns.some((p) => {
        const t = p.trim();
        return t !== "*" &&
          (/^\[.*\]\*?$/.test(t) || !/[*?]/.test(t));
      });
      if (subject && hasExit && allowlist &&
          patterns.some((p) => p.trim() === "*")) {
        for (const u of shVarUses(subject)) {
          const v = st.vars.get(u.name);
          if (v) v.sanitized = true;
          st.checked.add(u.name);
        }
      }
      continue;
    }
    if (cmd.kind !== "simple") continue;

    const eff = effectiveCommand(cmd);
    const name = eff.name;
    const args = eff.args;
    const argLits = args.map((a) => shLiteral(a));
    const { flags, positional, values } = flagSet(args);

    // prefix/env assignments (credential/TLS/PATH checks)
    for (const a of eff.envAssigns) {
      if (cmd.words.length) {
        // env for this command only: check, don't persist
        const keep = st.vars.get(a.name);
        recordAssign(ctx, st, a, false);
        if (keep) st.vars.set(a.name, keep);
        else st.vars.delete(a.name);
      } else {
        recordAssign(ctx, st, a, false);
      }
    }
    if (!cmd.words.length) {
      checkRedirects(ctx, st, cmd, eff);
      continue;
    }

    // declare/local/export/readonly/typeset assignments
    if (["declare", "local", "export", "readonly",
      "typeset"].includes(name)) {
      if (name === "declare" || name === "local") {
        checkBashism(ctx, unit, cmd,
          `${name} builtin`);
      }
      for (const w of args) {
        const m = w.raw.match(SH_ASSIGN_RE);
        if (m) {
          recordAssign(ctx, st,
            { name: m[1], word: w, append: m[2] === "+=",
              line: w.line, col: w.col },
            name === "export");
        }
      }
      continue;
    }

    /* generic quoting checks */
    for (const w of args) {
      if (shVarUses(w).some((u) =>
          (u.name === "@" || u.name === "*") &&
          u.quoted === "none")) {
        emit("SH-103", w.line, w.col,
          "Unquoted $@/$* splits arguments containing " +
          "spaces and expands globs; use \"$@\".",
          "POTENTIAL");
      }
      if (/\$\{[A-Za-z_]\w*\[[@*]\]\}/.test(w.raw) &&
          shVarUses(w).some((u) => u.quoted === "none")) {
        emit("SH-172", w.line, w.col,
          "Unquoted array expansion splits elements " +
          "containing spaces; use \"${arr[@]}\".",
          "POTENTIAL");
      }
    }
    if (SH_MUTATING.has(name)) {
      for (const w of positional) {
        const unq = hasUnquotedVar(w);
        if (unq && !/^[0-9@*#?$!_-]$/.test(unq.name)) {
          // rm -rf $VAR already reported as SRC-141
          const rmRf = name === "rm" &&
            [...flags].some((f) => /^-[a-z]*r/.test(f)) &&
            [...flags].some((f) => /^-[a-z]*f/.test(f));
          if (!rmRf) {
            emit("SH-101", w.line, w.col,
              `Unquoted $${unq.name} in ${name} argument: ` +
              "word splitting and glob expansion can turn " +
              "one path into many. Quote it.", "POTENTIAL");
          }
        }
      }
    }
    // cd-unchecked then relative destructive op
    if (st.cdUnchecked && SH_MUTATING.has(name) &&
        positional.some((w) => {
          const lit = shLiteral(w);
          return lit !== null && !lit.startsWith("/") &&
            !lit.startsWith("~") && lit !== ".";
        })) {
      emit("SH-152", st.cdUnchecked.line,
        st.cdUnchecked.col,
        "cd without || exit: if it fails, later relative " +
        "file operations run in the wrong directory.",
        "POTENTIAL");
      st.cdUnchecked = null;
    }

    checkRedirects(ctx, st, cmd, eff);
    dispatchCommand(ctx, st, unit, cmd, eff, pipeline, stage,
      guardedCdLines, hasSetE);
    void argLits; void values;
  }

  /* unit-level observations */
  if (unit.shebang && installCmd && !hasSetE) {
    emit("SH-142", 1, 1,
      "Install/root script has no set -e: a failed step " +
      "does not stop the script, so later steps can run " +
      "in a half-configured state. Add set -euo pipefail.",
      "OBSERVATION", unit.shebang);
  }
  if (st.mktempLines.length && !st.hasTrap) {
    const first = st.mktempLines[0];
    emit("SH-107", first.line, first.col,
      "mktemp file(s) created but no trap cleanup found; " +
      "temp files with sensitive content may be left behind.",
      "OBSERVATION");
  }
  for (const d of unit.diagnostics) {
    if (/unsupported syntax/.test(d.message)) {
      emit("SH-179", d.line, d.col,
        `${d.message}. Dialect detected: ${unit.dialect}. ` +
        "The construct was not silently misread; review " +
        "it manually.", "OBSERVATION");
    }
  }
  // custom declarative rules (pattern only, never executed)
  for (const rule of options.customRules ?? []) {
    let re: RegExp;
    try { re = new RegExp(rule.pattern, "i"); }
    catch { continue; }
    unit.code.split("\n").forEach((lineText, idx) => {
      if (re.test(lineText)) {
        specs.push({
          id: rule.id, ruleId: rule.id, category: "custom",
          severity: rule.severity ?? "MEDIUM", confidence: 60,
          language: "bash",
          analyzerVersion: BASH_ANALYZER_VERSION,
          referenceValue: unit.filename, line: idx + 1,
          column: 1, evidence: bashRedact(lineText.trim()),
          explanation: shLs(
            rule.message ?? rule.name ??
              "Custom shell rule matched.",
            rule.message ?? rule.name ??
              "Custom shell rule matched."),
          remediation: SH_FIX.config,
          verification: "POTENTIAL", cwe: rule.cwe ?? "CWE-20",
        });
      }
    });
  }
}

function checkBashism(ctx: ShEmitCtx, unit: ShUnit,
  cmd: ShCommand, what: string): void {
  if (unit.dialect !== "posix") return;
  shEmit(ctx, "SH-160", cmd.line, cmd.col,
    `${what} is a Bash extension but the shebang is ` +
    `${unit.shebang || "#!/bin/sh"}; under dash this can ` +
    "fail or be skipped, potentially failing open. Use " +
    "#!/bin/bash or POSIX syntax.", "POTENTIAL");
}

function checkRedirects(ctx: ShEmitCtx, st: ShUnitState,
  cmd: ShCommand, eff: ShEffective): void {
  const emit = (id: string, line: number, col: number,
    note: string, cls: BashClassification = "POTENTIAL") =>
    shEmit(ctx, id, line, col, note, cls);
  for (const r of cmd.redirects) {
    const target = r.target ? shWordText(r.target) : "";
    const targetLit = r.target ? shLiteral(r.target) : null;
    const writing = [">", ">>", ">|", "&>", "&>>"]
      .includes(r.op);
    if (writing && targetLit) {
      if (/^\/dev\/(sd[a-z]|nvme\d|hd[a-z]|mmcblk\d)/.test(
          targetLit)) {
        emit("SRC-144", r.line, r.col,
          `Redirection overwrites block device ${targetLit}.`,
          "CONFIRMED");
      }
      if (/\/etc\/sudoers(\.d\/|$)/.test(targetLit) ||
          targetLit === "/etc/sudoers") {
        emit("SH-126", r.line, r.col,
          "Script writes sudoers configuration; a syntax " +
          "error or over-broad rule breaks or bypasses " +
          "sudo policy. Use visudo-checked fragments.",
          "POTENTIAL");
      }
      if (/\/etc\/cron|crontab$|\/var\/spool\/cron/.test(
          targetLit) ||
          /\/etc\/systemd\/system\/[^/]+\.service$/.test(
            targetLit)) {
        emit("SH-127", r.line, r.col,
          `Script installs a persistence entry at ` +
          `${targetLit} (cron/systemd).`, "POTENTIAL");
      }
      if (/authorized_keys$/.test(targetLit)) {
        emit("SH-134", r.line, r.col,
          "Script writes SSH authorized_keys, granting " +
          "persistent remote access to the added key.",
          "POTENTIAL");
      }
      if (["curl", "wget"].includes(eff.name) &&
          /(^|\/)\.(bashrc|zshrc|profile|bash_profile)$/
            .test(targetLit)) {
        emit("SH-164", r.line, r.col,
          "Downloaded content is written into a shell " +
          "startup file and will run on every login.",
          "POTENTIAL");
      }
      if (/^\/tmp\/[^/]+$/.test(targetLit)) {
        if (st.tmpChecked.has(targetLit)) {
          emit("SH-162", r.line, r.col,
            `Existence check then write on predictable ` +
            `${targetLit}: another local user can win the ` +
            "race with a symlink. Use mktemp.", "POTENTIAL");
        } else if (!target.includes("$$")) {
          emit("SH-106", r.line, r.col,
            `Predictable temp path ${targetLit} can be ` +
            "pre-created as a symlink by another local " +
            "user; use mktemp.", "POTENTIAL");
        }
      }
      if (target.includes("$$") &&
          target.startsWith("/tmp/")) {
        emit("SH-106", r.line, r.col,
          "Temp path built with $$ (PID) is predictable; " +
          "use mktemp.", "POTENTIAL");
      }
    }
    if (r.heredoc && !r.heredoc.quoted) {
      const secretVar = [...st.vars.entries()].find(
        ([n, v]) => SH_SECRET_NAME.test(n) &&
          r.heredoc!.body.includes("$" + n) &&
          (v.literal || v.tainted));
      const named = r.heredoc.body.match(
        /\$\{?([A-Za-z_]*(?:PASSWORD|SECRET|TOKEN|API_KEY)[A-Za-z_]*)\}?/i);
      if (secretVar || named) {
        emit("SH-153", r.line, r.col,
          "Unquoted heredoc delimiter expands secret " +
          "variables into the written file; quote the " +
          "delimiter (<<'EOF') or keep secrets out.",
          "POTENTIAL");
      }
    }
    if (r.op === "<<<" && r.target &&
        eff.name === "chpasswd") {
      const lit = shLiteral(r.target);
      if (lit && /^[^:\s]+:[^:\s]+$/.test(lit) &&
          !SH_PLACEHOLDER.test(lit.split(":")[1])) {
        emit("SH-114", r.line, r.col,
          "Literal user:password fed to chpasswd " +
          "(redacted); use a secret manager / prompt.",
          "CONFIRMED");
      }
    }
  }
}

function dispatchCommand(ctx: ShEmitCtx, st: ShUnitState,
  unit: ShUnit, cmd: ShCommand, eff: ShEffective,
  pipeline: ShCommand | undefined, stage: number,
  guardedCdLines: Set<number>, hasSetE: boolean): void {
  const emit = (id: string, line: number, col: number,
    note: string, cls: BashClassification = "POTENTIAL") =>
    shEmit(ctx, id, line, col, note, cls);
  const name = eff.name;
  const args = eff.args;
  const { flags, positional, values } = flagSet(args);
  const lits = args.map((a) => shLiteral(a));
  const line = cmd.line;
  const col = cmd.col;
  const prevNames = pipeline
    ? pipeline.children.slice(0, stage).map(
        (c) => effectiveCommand(c).name)
    : [];
  const rawJoin = cmd.words.map((w) => w.raw).join(" ");
  void hasSetE;

  /* pipe-to-shell / decoded payload */
  if (stage > 0 && ["sh", "bash", "zsh", "dash"].includes(name)) {
    if (prevNames.some((n) => n === "curl" || n === "wget")) {
      emit("SRC-140", line, col,
        "Downloaded content is piped straight into a shell " +
        "with no chance to inspect or verify it. Download " +
        "to a file, verify checksum/signature, review, " +
        "then run.", "CONFIRMED");
    } else if (prevNames.includes("base64") ||
        prevNames.includes("xxd") ||
        prevNames.includes("openssl")) {
      emit("SH-170", line, col,
        "Encoded payload is decoded and executed in one " +
        "pipeline — a classic obfuscation pattern. Decode " +
        "to a file and review it first.", "POTENTIAL");
    }
  }
  if (name === "trap") st.hasTrap = true;
  if (name === "set") {
    if (lits.some((l) => l && /^\+[a-z]*e/.test(l))) {
      emit("SH-173", line, col,
        "set +e disables fail-fast: later failures no " +
        "longer stop the script.", "OBSERVATION");
    }
    if (lits.some((l) => l && /^-[a-z]*x/.test(l)) &&
        st.secretPresent) {
      emit("SH-122", line, col,
        "set -x traces every command with expansions; " +
        "this script holds secrets, so they will land " +
        "in logs. Disable tracing around secret use.",
        "POTENTIAL");
    }
    return;
  }
  if (name === "cd") {
    const target = positional[0];
    if (target && hasUnquotedVar(target)) {
      emit("SH-101", target.line, target.col,
        "Unquoted expansion in cd argument: splitting " +
        "can cd to the wrong directory. Quote it.",
        "POTENTIAL");
    }
    const lit = target ? shLiteral(target) : null;
    if (lit) st.cwd = lit;
    if (!guardedCdLines.has(line)) {
      st.cdUnchecked = { line, col };
    } else {
      st.cdUnchecked = null;
    }
    return;
  }
  if (name === "read") {
    const vars: string[] = [];
    let silent = false;
    let prompt = "";
    for (let i = 0; i < args.length; i++) {
      const lit = lits[i];
      if (lit && /^-[a-zA-Z]+$/.test(lit)) {
        if (lit.includes("s")) silent = true;
        if (lit.includes("p") && args[i + 1]) {
          prompt = shLiteral(args[i + 1]) ?? "";
          i++;
        } else if (/[ntudNa]$/.test(lit) && args[i + 1]) {
          if (lit.endsWith("a")) {
            const arr = shLiteral(args[i + 1]);
            if (arr) vars.push(arr);
          }
          i++;
        }
        continue;
      }
      if (lit && /^[A-Za-z_]\w*$/.test(lit)) vars.push(lit);
    }
    for (const v of vars) {
      st.vars.set(v, { tainted: true,
        source: `read input at line ${line}` });
      if (!silent &&
          (/pass|secret|pin|token/i.test(v) ||
           /pass|secret|pin/i.test(prompt))) {
        emit("SH-159", line, col,
          `Password read into ${v} without -s: it is ` +
          "echoed to the terminal and may be logged.",
          "POTENTIAL");
      }
    }
    return;
  }
  if (name === "eval") {
    const t = anyTainted(args, st, true);
    const cmdsub = args.some((a) => a.segments.some(
      (s) => s.kind === "cmdsub" || s.kind === "procsub"));
    if (cmdsub) {
      emit("SH-115", line, col,
        "eval executes command-substitution output; if " +
        "that output is remote or attacker-influenced, " +
        "it is arbitrary code execution.", "POTENTIAL");
    } else if (t.tainted ||
        args.some((a) => shVarUses(a).some((u) => {
          const v = st.vars.get(u.name);
          return !v?.sanitized && v?.literal === undefined;
        }))) {
      emit("SRC-142", line, col,
        `eval executes a string containing expansions` +
        `${t.source ? ` (${t.source})` : ""} as shell ` +
        "code. Use arrays/functions instead.", "POTENTIAL");
    }
    return;
  }
  if (name === "source" || name === ".") {
    if (name === "source") {
      checkBashism(ctx, unit, cmd, "source builtin");
    }
    const target = positional[0];
    if (target) {
      const t = wordTaint(target, st, true);
      const lit = shLiteral(target);
      const base = (lit ?? shWordText(target))
        .split("/").pop() ?? "";
      const procsub = target.segments.some(
        (s) => s.kind === "procsub" && s.inner &&
          /\b(curl|wget)\b/.test(s.inner));
      if (t.tainted || procsub ||
          (lit && lit.startsWith("/tmp/")) ||
          st.downloads.has(base)) {
        emit("SH-144", line, col,
          "Sourced file is downloaded, tainted or in a " +
          "writable location; sourcing executes it with " +
          "the script's privileges.", "POTENTIAL");
      }
    }
    return;
  }
  /* bash -c / sh -c */
  if (["bash", "sh", "zsh", "dash"].includes(name)) {
    const cIdx = lits.indexOf("-c");
    if (cIdx >= 0 && args[cIdx + 1]) {
      const codeWord = args[cIdx + 1];
      const t = wordTaint(codeWord, st, true);
      const interpolated = shVarUses(codeWord).some((u) => {
        if (u.quoted !== "double") return false;
        const v = st.vars.get(u.name);
        return !v?.sanitized && v?.literal === undefined;
      });
      const unquotedVar = hasUnquotedVar(codeWord);
      if (t.tainted || interpolated || unquotedVar) {
        emit("SH-104", line, col,
          `${name} -c string contains expansions` +
          `${t.source ? ` (${t.source})` : ""}; values ` +
          "are re-parsed as code. Use a single-quoted " +
          "script with positional parameters: " +
          `${name} -c '...' _ \"$arg\".`, "POTENTIAL");
        if (eff.sudo) {
          emit("SH-105", line, col,
            "The tainted shell string runs as root via " +
            "sudo — full privilege escalation if the " +
            "value is attacker-controlled.", "POTENTIAL");
        }
      }
    } else if (positional[0]) {
      const base = (shLiteral(positional[0]) ??
        shWordText(positional[0])).split("/").pop() ?? "";
      const dl = st.downloads.get(base);
      if (dl && !dl.verified) {
        emit("SH-118", line, col,
          `${base} was downloaded at line ${dl.line} and ` +
          "is executed with no checksum/signature " +
          "verification in between.", "POTENTIAL");
      }
      checkClonedExec(ctx, st, positional[0], line, col);
    }
    if (eff.sudo && cIdx < 0 && !positional.length) {
      emit("SH-128", line, col,
        "Interactive root shell requested; prefer " +
        "running specific commands with sudo.",
        "POTENTIAL");
    }
    return;
  }
  if (eff.sudo && (!name ||
      ["su", "zsh", "fish"].includes(name)) &&
      !positional.length) {
    emit("SH-128", line, col,
      "Interactive root shell requested; prefer running " +
      "specific commands with sudo.", "POTENTIAL");
  }
  if (eff.sudo && /\bsudo\s+(?:-\w+\s+)*env\s+PATH=.*\$PATH/
      .test(rawJoin)) {
    emit("SH-165", line, col,
      "User PATH is preserved into the root context; a " +
      "writable directory in it hijacks root commands.",
      "POTENTIAL");
  }
  /* command name from input / string command */
  if (eff.nameWord && !name) {
    const uses = shVarUses(eff.nameWord);
    const t = wordTaint(eff.nameWord, st, true);
    const varState = uses[0]
      ? st.vars.get(uses[0].name) : undefined;
    if (varState?.literal &&
        /\s/.test(varState.literal.trim()) &&
        uses[0]?.quoted === "none") {
      emit("SH-171", line, col,
        `Command stored in $${uses[0].name} as a string ` +
        "and executed unquoted: word splitting decides " +
        "the argv. Use an array: cmd=(...); " +
        "\"${cmd[@]}\".", "POTENTIAL");
    } else if (t.tainted) {
      emit("SH-151", line, col,
        `Command name comes from ${t.source}; validate ` +
        "against an allowlist (case statement) first.",
        "POTENTIAL");
      if (eff.sudo) {
        emit("SH-105", line, col,
          "Tainted command name executed via sudo as root.",
          "POTENTIAL");
      }
    }
  }
  /* executing a downloaded / cloned file directly */
  if (name && eff.nameWord &&
      /[/]/.test(shWordText(eff.nameWord))) {
    const base = shWordText(eff.nameWord).split("/").pop()
      ?? "";
    const dl = st.downloads.get(base);
    if (dl && !dl.verified) {
      emit("SH-118", line, col,
        `${base} was downloaded at line ${dl.line} and ` +
        "is executed with no checksum/signature " +
        "verification in between.", "POTENTIAL");
    }
    checkClonedExec(ctx, st, eff.nameWord, line, col);
  }
  /* checksum / signature verification marks downloads */
  if ((["sha256sum", "sha512sum", "sha1sum", "md5sum",
      "shasum"].includes(name) &&
      (flags.has("-c") || flags.has("--check"))) ||
      (name === "gpg" && flags.has("--verify")) ||
      (name === "cosign" && lits.includes("verify")) ||
      (name === "signify" && flags.has("-V"))) {
    for (const dl of st.downloads.values()) dl.verified = true;
  }
  if (["md5sum", "sha1sum"].includes(name) && stage > 0) {
    const prev = pipeline!.children[stage - 1];
    const prevEff = effectiveCommand(prev);
    const secretArg = prevEff.args.some((a) =>
      shVarUses(a).some((u) => SH_SECRET_NAME.test(u.name)));
    if (secretArg) {
      emit("SH-137", line, col,
        "Fast unsalted hash (MD5/SHA1) applied to a " +
        "password/secret; use a password KDF (argon2/" +
        "bcrypt/PBKDF2).", "POTENTIAL");
    }
  }

  switch (name) {
    case "curl": case "wget":
      handleDownload(ctx, st, cmd, eff); return;
    case "git":
      handleGit(ctx, st, cmd, eff); return;
    case "apt": case "apt-get": case "dnf": case "yum":
    case "pacman": case "apk": case "brew":
    case "pip": case "pip3": case "npm": case "yarn":
    case "gem": case "cargo": case "go":
      handleInstall(ctx, st, cmd, eff); return;
    case "add-apt-repository":
      emit("SH-150", line, col,
        "Third-party repository/PPA added: its packages " +
        "gain the same trust as the distribution. Verify " +
        "the publisher and prefer signed-by keyrings.",
        "POTENTIAL");
      return;
    case "apt-key":
      emit("SH-146", line, col,
        "apt-key trusts the key for ALL repositories; " +
        "use a per-repository signed-by keyring instead.",
        "POTENTIAL");
      return;
    case "echo": case "printf": {
      if (name === "printf") {
        const vIdx = lits.indexOf("-v");
        const targetVar = vIdx >= 0 ? lits[vIdx + 1] : null;
        const format = vIdx >= 0 ? lits[vIdx + 2] : null;
        if (targetVar && /^[A-Za-z_]\w*$/.test(targetVar)) {
          const quoted = !!format && format.includes("%q");
          const t = anyTainted(args.slice(vIdx + 3), st,
            true);
          st.vars.set(targetVar, {
            tainted: t.tainted && !quoted,
            sanitized: quoted,
            source: t.source ||
              `printf -v at line ${line}`,
          });
        }
      }
      const secretArg = args.find((a) => shVarUses(a).some(
        (u) => SH_SECRET_NAME.test(u.name) &&
          u.name !== "HOME"));
      if (secretArg && name === "echo") {
        emit("SH-122", line, col,
          "Secret variable echoed to stdout/logs; remove " +
          "the output or redact it.", "POTENTIAL");
      }
      if (name === "printf" && positional[0]) {
        const t = wordTaint(positional[0], st, true);
        if (t.tainted) {
          emit("SH-161", line, col,
            `printf format string comes from ${t.source}; ` +
            "use a fixed format: printf '%s' \"$value\".",
            "POTENTIAL");
        }
      }
      if (lits.some((l) => l && /trusted=yes/.test(l))) {
        emit("SH-145", line, col,
          "apt source line with [trusted=yes] disables " +
          "package signature verification for that repo.",
          "CONFIRMED");
      }
      return;
    }
    case "env": case "printenv": {
      // env as effective name means no wrapped command ran
      if (!args.length ||
          (name === "printenv" && !positional.length)) {
        emit("SH-123", line, col,
          "Full environment dump can leak tokens/passwords " +
          "into logs; print specific variables instead.",
          "POTENTIAL");
      }
      return;
    }
    case "mktemp": {
      if (flags.has("-u") || flags.has("--dry-run")) {
        emit("SH-178", line, col,
          "mktemp -u only prints a name: the file is not " +
          "created, so another user can pre-create it as " +
          "a symlink. Let mktemp create it.", "POTENTIAL");
      } else {
        st.mktempLines.push({ line, col });
      }
      return;
    }
    case "rm": {
      const recursive = flags.has("-r") || flags.has("-R") ||
        flags.has("--recursive") ||
        [...flags].some((f) => /^-[a-zA-Z]*[rR]/.test(f));
      const force = flags.has("-f") || flags.has("--force") ||
        [...flags].some((f) => /^-[a-zA-Z]*f/.test(f));
      if (recursive && force) {
        for (const w of positional) {
          const lit = shLiteral(w);
          const uses = shVarUses(w);
          if (lit !== null &&
              ["/", "/*", "~", "~/", "*", ".", ".."]
                .includes(lit)) {
            emit("SRC-141", w.line, w.col,
              `rm -rf ${lit} destroys the system or the ` +
              "whole working tree.", "CONFIRMED");
          } else if (uses.length &&
              uses.some((u) => !u.guarded &&
                !st.checked.has(u.name) &&
                u.name !== "HOME" &&
                !st.vars.get(u.name)?.literal)) {
            const unquoted = uses.some(
              (u) => u.quoted === "none");
            if (unquoted) {
              emit("SRC-141", w.line, w.col,
                "rm -rf with an unguarded unquoted variable: " +
                "splitting/globbing or an empty value can " +
                "delete far more than intended. Quote and " +
                "guard: rm -rf \"${DIR:?}/...\".",
                "POTENTIAL");
            } else {
              emit("SH-120", w.line, w.col,
                "rm -rf path starts with a quoted but " +
                "unguarded variable: if it is empty the " +
                "target becomes /. Use \"${VAR:?}/...\".",
                "POTENTIAL");
            }
          }
        }
      }
      return;
    }
    case "dd": {
      const of = args.find((a) =>
        (shLiteral(a) ?? "").startsWith("of="));
      const ofVal = of ? (shLiteral(of) ?? "").slice(3) : "";
      if (/^\/dev\/(sd|nvme|hd|mmcblk|vd|xvd)/.test(ofVal)) {
        emit("SRC-144", line, col,
          `dd overwrites block device ${ofVal} directly.`,
          "CONFIRMED");
      }
      return;
    }
    case "chmod": {
      const mode = positional[0]
        ? shLiteral(positional[0]) : null;
      const targets = positional.slice(1);
      if (mode) {
        if (/^0?(777|666)$/.test(mode) ||
            /a\+rwx|o\+w|o\+rw|ugo\+w/.test(mode)) {
          emit("SRC-143", line, col,
            `chmod ${mode} makes the target world-writable; ` +
            "any local user can modify it.", "CONFIRMED");
        }
        if (/\+s$|^[ug]\+s|^[ugoa]*\+s/.test(mode) ||
            /^0?[24][0-7]{3}$/.test(mode) ||
            /^0?7[0-7]{3}$/.test(mode)) {
          emit("SH-108", line, col,
            `chmod ${mode} sets setuid/setgid: the binary ` +
            "runs with its owner's privileges. Avoid " +
            "unless audited and necessary.", "POTENTIAL");
        }
        if (/^0?(644|664|666|755|777)$/.test(mode) &&
            targets.some((t) =>
              /(id_rsa|id_ed25519|id_ecdsa|\.pem$|\.key$|credentials|\.env$|private)/i
                .test(shWordText(t)))) {
          emit("SH-157", line, col,
            `chmod ${mode} makes a private key/credential ` +
            "file readable by other local users; use 600.",
            "POTENTIAL");
        }
      }
      return;
    }
    case "chown": case "chgrp": {
      const recursive = flags.has("-R") ||
        flags.has("--recursive");
      if (recursive && positional.some((w) => {
        const lit = shLiteral(w) ?? "";
        return /^\/(etc|usr|var|bin|sbin|boot|root)(\/|$)/
          .test(lit);
      })) {
        emit("SH-174", line, col,
          "Recursive chown of a system directory tree can " +
          "break setuid binaries and service ownership.",
          "POTENTIAL");
      }
      return;
    }
    case "umask": {
      const mode = positional[0]
        ? shLiteral(positional[0]) : null;
      if (mode && /^0+$/.test(mode)) {
        emit("SH-109", line, col,
          "umask 000: every new file is world-writable.",
          "CONFIRMED");
      }
      return;
    }
    case "install": case "mkdir": {
      let mode: string | null = null;
      for (let i = 0; i < args.length; i++) {
        const lit = lits[i];
        if (!lit) continue;
        if (lit === "-m" || lit === "--mode") {
          mode = lits[i + 1] ?? null;
        } else if (/^-m[0-7]+$/.test(lit)) mode = lit.slice(2);
        else if (lit.startsWith("--mode=")) {
          mode = lit.slice(7);
        }
      }
      if (mode && /^0?(777|666)$/.test(mode)) {
        emit("SH-110", line, col,
          `${name} -m ${mode} creates a world-writable ` +
          "path.", "CONFIRMED");
      }
      checkInstallDest(ctx, st, cmd, eff, positional);
      return;
    }
    case "cp": case "mv": case "ln": {
      checkInstallDest(ctx, st, cmd, eff, positional);
      return;
    }
    case "rsync": {
      if (flags.has("--delete") && positional[0]) {
        const uses = shVarUses(positional[0]);
        if (uses.some((u) => !u.guarded &&
            !st.checked.has(u.name) &&
            !st.vars.get(u.name)?.literal)) {
          emit("SH-166", line, col,
            "rsync --delete with an unguarded variable " +
            "source: an empty/wrong value mirrors the " +
            "wrong tree and deletes the destination. " +
            "Guard with ${SRC:?} and --dry-run first.",
            "POTENTIAL");
        }
      }
      checkSshOptions(ctx, cmd, eff);
      return;
    }
    case "tar": {
      if (flags.has("--absolute-names") || flags.has("-P") ||
          [...flags].some((f) => /^-[a-zA-Z]*P/.test(f))) {
        emit("SH-132", line, col,
          "tar --absolute-names/-P extracts absolute paths " +
          "outside the target directory; a crafted archive " +
          "overwrites system files.", "POTENTIAL");
      }
      if (lits.some((l) => l &&
          l.startsWith("--checkpoint-action=exec"))) {
        emit("SH-133", line, col,
          "tar --checkpoint-action=exec runs a command " +
          "during extraction; never combine it with " +
          "untrusted archives.", "POTENTIAL");
      }
      return;
    }
    case "kill": {
      if (lits.includes("-1") &&
          (flags.has("-9") || flags.has("-KILL") ||
           lits.includes("-s"))) {
        emit("SH-121", line, col,
          "kill -9 -1 signals every process the user may " +
          "kill, including unrelated services.",
          "POTENTIAL");
      }
      return;
    }
    case "shred": case "wipefs": case "blkdiscard": {
      if (positional.some((w) =>
          /^\/dev\//.test(shLiteral(w) ?? ""))) {
        emit("SH-167", line, col,
          `${name} applied to a block device destroys the ` +
          "filesystem/partition table.", "CONFIRMED");
      }
      return;
    }
    case "ssh": case "scp": case "sftp":
      checkSshOptions(ctx, cmd, eff); return;
    case "sshpass": {
      const pIdx = lits.indexOf("-p");
      if (pIdx >= 0 && args[pIdx + 1] &&
          isSecretLiteral(shLiteral(args[pIdx + 1]))) {
        emit("SH-113", line, col,
          "sshpass password is literal in the script and " +
          "visible in the process list (redacted). Use " +
          "key authentication.", "CONFIRMED");
      }
      return;
    }
    case "htpasswd": {
      if ([...flags].some((f) => /^-[a-zA-Z]*b/.test(f))) {
        emit("SH-175", line, col,
          "htpasswd -b puts the password on the command " +
          "line (visible in ps/history, redacted). Let it " +
          "prompt instead.", "CONFIRMED");
      }
      return;
    }
    case "mysql": case "mariadb": case "mysqldump":
    case "mariadb-dump": {
      const attached = args.find((a) => {
        const lit = shLiteral(a);
        return !!lit && /^-p[^-\s]/.test(lit) &&
          lit.length > 2;
      });
      const longPw = lits.some((l) => l &&
        l.startsWith("--password=") && l.length > 11);
      if (attached || longPw) {
        emit("SH-112", line, col,
          "Database password attached to -p is visible in " +
          "the process list (redacted). Use a defaults " +
          "file with 600 permissions or prompt.",
          "CONFIRMED");
      }
      return;
    }
    case "chpasswd": {
      const prev = stage > 0
        ? pipeline!.children[stage - 1] : null;
      if (prev) {
        const prevEff = effectiveCommand(prev);
        if (prevEff.name === "echo" ||
            prevEff.name === "printf") {
          const litArg = prevEff.args
            .map((a) => shLiteral(a))
            .find((l) => l && !l.includes("%") &&
              /^[^:\s]+:[^:\s]+$/.test(l));
          if (litArg &&
              !SH_PLACEHOLDER.test(litArg.split(":")[1])) {
            emit("SH-114", line, col,
              "Literal user:password piped to chpasswd " +
              "(redacted) is stored in the script/history. " +
              "Generate it from a secret manager.",
              "CONFIRMED");
          }
        }
      }
      return;
    }
    case "docker": {
      const sub = lits.find((l) => l && !l.startsWith("-"));
      if (sub === "login" &&
          (flags.has("-p") || flags.has("--password"))) {
        emit("SH-169", line, col,
          "docker login password on the command line " +
          "(redacted); use --password-stdin.", "CONFIRMED");
      }
      if (sub === "run") {
        for (let i = 0; i < args.length; i++) {
          if ((lits[i] === "-e" || lits[i] === "--env") &&
              args[i + 1]) {
            const m = (shLiteral(args[i + 1]) ?? "")
              .match(/^([A-Za-z_]\w*)=(.+)$/);
            if (m && SH_SECRET_NAME.test(m[1]) &&
                isSecretLiteral(m[2])) {
              emit("SH-169", line, col,
                `Literal secret ${m[1]} passed via docker ` +
                "run -e (redacted, visible in inspect/ps).",
                "CONFIRMED");
            }
          }
        }
      }
      return;
    }
    case "openssl": {
      const sub = lits.find((l) => l && !l.startsWith("-"));
      if (sub === "enc" &&
          lits.some((l) => l &&
            /^-(des|des3|rc4|bf|cast|seed)/.test(l))) {
        emit("SH-137", line, col,
          "openssl enc with DES/3DES/RC4 is broken/weak " +
          "encryption; use AES-256 with -pbkdf2 or age.",
          "POTENTIAL");
      }
      if (sub === "s_client" &&
          !flags.has("-verify_return_error")) {
        emit("SH-168", line, col,
          "openssl s_client without -verify_return_error " +
          "does not fail on certificate errors; scripts " +
          "using it as a TLS check pass bad certs.",
          "OBSERVATION");
      }
      return;
    }
    case "find": {
      const execIdx = lits.findIndex((l) =>
        l === "-exec" || l === "-execdir");
      if (execIdx >= 0) {
        const rest = args.slice(execIdx + 1);
        const restLits = rest.map((a) => shLiteral(a));
        const shIdx = restLits.findIndex((l) =>
          l === "sh" || l === "bash" || l === "dash");
        if (shIdx >= 0 && restLits[shIdx + 1] === "-c" &&
            rest[shIdx + 2] &&
            (shLiteral(rest[shIdx + 2]) ?? "")
              .includes("{}")) {
          emit("SH-138", line, col,
            "find -exec sh -c with {} inside the shell " +
            "string: a crafted filename breaks out as " +
            "code. Pass it as a positional parameter: " +
            "-exec sh -c '...' _ {} +.", "POTENTIAL");
        }
      }
      return;
    }
    case "xargs": {
      const shIdx = lits.findIndex((l) =>
        l === "sh" || l === "bash" || l === "dash");
      const replace = lits.some((l) => l &&
        (l.startsWith("-I") || l.startsWith("--replace")));
      if (shIdx >= 0 && lits[shIdx + 1] === "-c" &&
          (replace ||
           (args[shIdx + 2] &&
            (shLiteral(args[shIdx + 2]) ?? "")
              .includes("{}")))) {
        emit("SH-139", line, col,
          "xargs substitutes input into a sh -c string; " +
          "crafted input becomes code. Use xargs -0 with " +
          "a direct command or positional parameters.",
          "POTENTIAL");
      }
      return;
    }
    case "awk": case "gawk": case "mawk": {
      const program = positional.find((w) => {
        const l = shLiteral(w);
        return l !== null && !/^[A-Za-z_]\w*=/.test(l);
      }) ?? positional[0];
      const progLit = program ? shLiteral(program) : null;
      if (progLit && /system\s*\(/.test(progLit)) {
        const t = anyTainted(args, st, true);
        const interp = args.some((a) =>
          a.segments.some((s) => s.kind === "exp"));
        if (t.tainted || interp) {
          emit("SH-140", line, col,
            "awk system() command is built from variable/" +
            "tainted values; pass data via -v and keep " +
            "the command fixed, or avoid system().",
            "POTENTIAL");
        }
      }
      return;
    }
    case "perl": case "ruby": case "python": case "python3":
    case "node": case "php": {
      if ((name === "python" || name === "python3") &&
          lits.includes("-m") &&
          lits.includes("http.server")) {
        const bindIdx = lits.indexOf("--bind");
        const bind = bindIdx >= 0 ? lits[bindIdx + 1] : null;
        if (bind === "0.0.0.0" || bind === "::" ||
            (!bind && ["/", "~", "$HOME"].includes(st.cwd))) {
          emit("SH-176", line, col,
            "python http.server exposes the current/" +
            "sensitive directory on all interfaces with " +
            "no authentication. Bind 127.0.0.1 and serve " +
            "a dedicated public directory.", "POTENTIAL");
        }
        return;
      }
      const eIdx = lits.findIndex((l) =>
        l === "-e" || l === "-c" || l === "-r");
      if (eIdx >= 0 && args[eIdx + 1]) {
        const codeWord = args[eIdx + 1];
        const t = wordTaint(codeWord, st, true);
        const interp = codeWord.segments.some(
          (s) => s.kind === "exp" && s.quoted === "double");
        if (t.tainted || interp) {
          emit("SH-141", line, col,
            `${name} code string contains shell expansions` +
            `${t.source ? ` (${t.source})` : ""}; input ` +
            "is re-parsed as code. Pass values via argv/" +
            "environment instead.", "POTENTIAL");
        }
      }
      return;
    }
    case "alias": {
      for (const lit of lits) {
        if (lit && /^(sudo|rm|ssh)=/.test(lit)) {
          emit("SH-177", line, col,
            `Alias redefines ${lit.split("=")[0]}: later ` +
            "interactive use silently runs something else " +
            "(privilege/credential interception).",
            "POTENTIAL");
        }
      }
      return;
    }
    case "usermod": case "useradd": case "adduser": {
      const uidZero = lits.some((l, i) =>
        (l === "-u" || l === "--uid") &&
        lits[i + 1] === "0");
      const groupIdx = lits.findIndex((l) =>
        l === "-aG" || l === "-G" || l === "--groups");
      const privGroup = groupIdx >= 0 &&
        /(^|,)(sudo|wheel|admin)(,|$)/.test(
          lits[groupIdx + 1] ?? "");
      const userTainted = positional.length > 0 &&
        wordTaint(positional[positional.length - 1], st,
          true).tainted;
      if (uidZero || (privGroup && userTainted)) {
        emit("SH-154", line, col,
          uidZero
            ? "Account created/modified with UID 0 is a " +
              "second root account."
            : "Tainted username added to a privileged " +
              "group (sudo/wheel/admin).",
          uidZero ? "CONFIRMED" : "POTENTIAL");
      }
      return;
    }
    case "ftp": case "telnet": {
      emit("SH-155", line, col,
        `${name} sends credentials and data in plaintext; ` +
        "use SFTP/SSH instead.", "POTENTIAL");
      return;
    }
    case "nc": case "netcat": case "ncat": {
      if (flags.has("-e") || flags.has("-c") ||
          lits.includes("--exec")) {
        emit("SRC-146", line, col,
          "netcat with -e/-c attaches a shell to a network " +
          "connection (reverse/bind shell).", "CONFIRMED");
      }
      return;
    }
    case "socat": {
      if (lits.some((l) => l &&
          /^(EXEC|SYSTEM):/i.test(l))) {
        emit("SRC-146", line, col,
          "socat EXEC/SYSTEM attaches a command/shell to " +
          "a network connection.", "POTENTIAL");
      }
      return;
    }
    case "[": case "test": {
      for (const w of args) {
        if (hasUnquotedVar(w)) {
          emit("SH-102", w.line, w.col,
            "Unquoted expansion in [ ] test: empty or " +
            "space-containing values break the test and " +
            "can flip the branch. Quote it or use [[ ]].",
            "POTENTIAL");
        }
      }
      for (let i = 0; i < args.length; i++) {
        if (lits[i] === "-n" && args[i + 1]) {
          for (const u of shVarUses(args[i + 1])) {
            st.checked.add(u.name);
          }
        }
        if ((lits[i] === "-e" || lits[i] === "-f") &&
            args[i + 1]) {
          const p = shLiteral(args[i + 1]);
          if (p && p.startsWith("/tmp/")) {
            st.tmpChecked.add(p);
          }
        }
      }
      if (unit.dialect === "posix" &&
          lits.includes("==")) {
        checkBashism(ctx, unit, cmd, "[ == ] comparison");
      }
      return;
    }
    case "crontab": {
      if (!flags.has("-l") && !flags.has("-r") &&
          positional.length) {
        emit("SH-127", line, col,
          "Script installs a crontab (persistence / " +
          "scheduled execution). Review the entries.",
          "POTENTIAL");
      }
      return;
    }
    default:
      break;
  }
  if (/^mkfs/.test(name) &&
      positional.some((w) =>
        /^\/dev\//.test(shLiteral(w) ?? ""))) {
    emit("SRC-144", line, col,
      `${name} formats a block device, destroying its ` +
      "filesystem.", "CONFIRMED");
  }
  // bashisms in POSIX scripts (simple-command level)
  if (unit.dialect === "posix") {
    if (cmd.extra?.arrayAssign) {
      checkBashism(ctx, unit, cmd, "array assignment");
    }
    for (const w of cmd.words) {
      if (w.segments.some((s) => s.kind === "procsub")) {
        checkBashism(ctx, unit, cmd,
          "process substitution");
        break;
      }
      if (w.segments.some((s) => s.kind === "exp" &&
          /\$\{[^}]*(\/\/|\^\^|,,)/.test(s.text))) {
        checkBashism(ctx, unit, cmd,
          "bash parameter expansion");
        break;
      }
    }
  }
}

function checkClonedExec(ctx: ShEmitCtx, st: ShUnitState,
  word: ShWord, line: number, col: number): void {
  const text = shWordText(word);
  for (const [dir, info] of st.clonedDirs) {
    if (info.pinned) continue;
    if (st.cwd === dir || st.cwd.endsWith("/" + dir) ||
        text.startsWith(dir + "/") ||
        text.startsWith("./" + dir + "/")) {
      shEmit(ctx, "SH-119", line, col,
        `Executing a script from freshly cloned ${dir} ` +
        `(cloned at line ${info.line}) with no pinned ` +
        "commit/tag checked out: whatever HEAD contains " +
        "runs with your privileges. Pin and review first.",
        "POTENTIAL");
      return;
    }
  }
}

function checkInstallDest(ctx: ShEmitCtx, st: ShUnitState,
  cmd: ShCommand, eff: ShEffective,
  positional: ShWord[]): void {
  if (positional.length < 2) return;
  const dest = positional[positional.length - 1];
  const destText = shWordText(dest);
  const isBin = /(^|\/)(usr\/local\/bin|usr\/bin|bin|sbin|\.local\/bin)(\/|$)/.test(destText) ||
    destText.startsWith("/etc/");
  if (!isBin) return;
  const sources = positional.slice(0, -1);
  const t = anyTainted(sources, st, true);
  const downloaded = sources.some((w) =>
    st.downloads.has(
      shWordText(w).split("/").pop() ?? ""));
  if (t.tainted || downloaded) {
    shEmit(ctx, "SH-135", cmd.line, cmd.col,
      `${eff.name} installs a ${downloaded
        ? "downloaded" : "tainted"} file into ${destText}; ` +
      "verify its origin/checksum before it becomes a " +
      "trusted command/config.", "POTENTIAL");
  }
}

function checkSshOptions(ctx: ShEmitCtx, cmd: ShCommand,
  eff: ShEffective): void {
  const joined = cmd.words.map((w) => shWordText(w)).join(" ");
  if (/StrictHostKeyChecking\s*=\s*(no|off|false)/i
        .test(joined) ||
      /UserKnownHostsFile\s*=\s*\/dev\/null/i.test(joined)) {
    shEmit(ctx, "SH-131", cmd.line, cmd.col,
      `${eff.name} with host-key checking disabled accepts ` +
      "any server key — trivial man-in-the-middle. " +
      "Provision known_hosts or use accept-new with a " +
      "verified fingerprint.", "CONFIRMED");
  }
}

function handleDownload(ctx: ShEmitCtx, st: ShUnitState,
  cmd: ShCommand, eff: ShEffective): void {
  const emit = (id: string, line: number, col: number,
    note: string, cls: BashClassification = "POTENTIAL") =>
    shEmit(ctx, id, line, col, note, cls);
  const name = eff.name;
  const args = eff.args;
  const lits = args.map((a) => shLiteral(a));
  const { flags } = flagSet(args);
  const line = cmd.line;
  const col = cmd.col;
  if (name === "curl" &&
      (flags.has("-k") || flags.has("--insecure"))) {
    emit("SH-116", line, col,
      "curl -k/--insecure accepts any TLS certificate; " +
      "a network attacker can serve arbitrary content. " +
      "Use --cacert/--pinnedpubkey if needed.", "CONFIRMED");
  }
  if (name === "wget" &&
      flags.has("--no-check-certificate")) {
    emit("SH-117", line, col,
      "wget --no-check-certificate accepts any TLS " +
      "certificate; a network attacker can serve " +
      "arbitrary content.", "CONFIRMED");
  }
  // output file
  let outFile: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const lit = lits[i];
    if (!lit) continue;
    if ((lit === "-o" || lit === "--output" ||
         lit === "-O" && name === "wget" ||
         lit === "--output-document") && args[i + 1]) {
      outFile = shLiteral(args[i + 1]) ?? undefined;
    } else if (/^-o.+/.test(lit) && name === "curl") {
      outFile = lit.slice(2);
    } else if (lit.startsWith("--output=")) {
      outFile = lit.slice(9);
    }
  }
  const redirect = cmd.redirects.find((r) =>
    [">", ">>"].includes(r.op) && r.target);
  if (!outFile && redirect?.target) {
    outFile = shLiteral(redirect.target) ?? undefined;
  }
  // URL + credentials
  let url = "";
  let urlTainted = false;
  for (const w of args) {
    const lit = shLiteral(w);
    if (lit && /^[a-z][a-z0-9+.-]*:\/\//i.test(lit)) {
      url = lit;
      if (/^http:\/\//i.test(lit)) {
        emit("SRC-145", w.line, w.col,
          "Plain-HTTP download: content and any credentials " +
          "cross the network unencrypted and can be " +
          "modified in transit. Use HTTPS.", "POTENTIAL");
      }
      if (/^[a-z][a-z0-9+.-]*:\/\/[^/@\s]+:[^/@\s]+@/i
          .test(lit)) {
        emit("SH-111", w.line, w.col,
          "Credentials embedded in the download URL " +
          "(redacted) leak via history, logs and ps. Use " +
          "a header from a secret store or netrc 600.",
          "CONFIRMED");
      }
    } else if (wordTaint(w, st, true).tainted &&
        shVarUses(w).length &&
        !args.some((a, ai) => ai < args.indexOf(w) &&
          ["-H", "--header", "-u", "--user", "-d",
           "--data", "--data-raw", "-o", "--output",
           "-A", "--user-agent", "-e", "--referer"]
            .includes(lits[ai] ?? "") &&
          ai === args.indexOf(w) - 1)) {
      urlTainted = true;
    }
  }
  for (let i = 0; i < args.length; i++) {
    const lit = lits[i];
    if ((lit === "-u" || lit === "--user") && args[i + 1]) {
      const cred = shLiteral(args[i + 1]);
      if (cred && /^[^:\s]+:[^:\s]+$/.test(cred) &&
          !SH_PLACEHOLDER.test(cred.split(":")[1])) {
        emit("SH-111", line, col,
          "Literal user:password for curl/wget (redacted) " +
          "is stored in the script and process list.",
          "CONFIRMED");
      }
    }
    if ((lit === "-H" || lit === "--header") && args[i + 1]) {
      const header = shWordText(args[i + 1]);
      const litHeader = shLiteral(args[i + 1]);
      if (/authorization\s*:/i.test(header)) {
        if (litHeader &&
            /authorization\s*:\s*(bearer|basic|token)\s+\S+/i
              .test(litHeader) &&
            !litHeader.includes("$")) {
          emit("SH-163", line, col,
            "Literal Authorization credential in the " +
            "script (redacted); load it from a secret " +
            "store and rotate the exposed value.",
            "CONFIRMED");
        } else if (urlTainted) {
          emit("SH-156", line, col,
            "Authorization header is sent to a URL built " +
            "from tainted input; an attacker-chosen host " +
            "receives the credential. Allowlist the host.",
            "POTENTIAL");
        }
      }
    }
  }
  if (flags.has("-O") && name === "curl" && url) {
    outFile = url.split("/").pop()?.split("?")[0];
  }
  if (url || outFile) {
    st.inventory.downloads.push({ url: url || "(dynamic)",
      file: outFile, line, sourceFile: ctx.filename });
  }
  if (outFile && outFile !== "-" && outFile !== "/dev/null") {
    const base = outFile.split("/").pop() ?? outFile;
    st.downloads.set(base, { url, line, verified: false });
  }
}

function handleGit(ctx: ShEmitCtx, st: ShUnitState,
  cmd: ShCommand, eff: ShEffective): void {
  const emit = (id: string, line: number, col: number,
    note: string, cls: BashClassification = "POTENTIAL") =>
    shEmit(ctx, id, line, col, note, cls);
  const args = eff.args;
  const lits = args.map((a) => shLiteral(a));
  const sub = lits.find((l) => l && !l.startsWith("-"));
  const joined = cmd.words.map((w) => shWordText(w)).join(" ");
  if (/http\.sslVerify\s+(false|no|0)/i.test(joined) ||
      /GIT_SSL_NO_VERIFY/.test(joined)) {
    emit("SH-129", cmd.line, cmd.col,
      "git TLS verification disabled: clone/fetch can be " +
      "man-in-the-middled with a forged repository.",
      "CONFIRMED");
  }
  checkSshOptions(ctx, cmd, eff);
  if (sub === "clone") {
    const positional = args.filter((a, i) => {
      const lit = lits[i];
      return lit !== null && !lit.startsWith("-") &&
        lit !== "clone";
    }).map((a) => shLiteral(a)!);
    const url = positional.find((p) =>
      /(:\/\/|@.*:|\.git$)/.test(p)) ?? positional[0] ?? "";
    if (/^http:\/\//i.test(url)) {
      emit("SRC-145", cmd.line, cmd.col,
        "git clone over plain HTTP: repository content " +
        "can be modified in transit. Use HTTPS/SSH.",
        "POTENTIAL");
    }
    const dirArg = positional.find((p) => p !== url);
    const dir = dirArg ??
      (url.split("/").pop() ?? "").replace(/\.git$/, "");
    const branchIdx = lits.findIndex((l) =>
      l === "--branch" || l === "-b");
    const branch = branchIdx >= 0
      ? lits[branchIdx + 1] : null;
    const pinned = !!branch &&
      /^(v?\d+\.\d+(\.\d+)?|[0-9a-f]{7,40})$/.test(branch);
    if (dir) {
      st.clonedDirs.set(dir, { line: cmd.line, pinned });
    }
    if (url) {
      st.inventory.downloads.push({ url,
        file: dir || undefined, line: cmd.line,
        sourceFile: ctx.filename });
    }
  }
  if (sub === "checkout" || sub === "switch") {
    const ref = lits.find((l) => l &&
      /^([0-9a-f]{40}|v?\d+\.\d+\.\d+)$/.test(l));
    if (ref) {
      for (const info of st.clonedDirs.values()) {
        info.pinned = true;
      }
    }
  }
}

export function bashVersionAffected(version: string,
  affected: string): boolean {
  const parse = (v: string) => v.replace(/^v/, "")
    .split(/[.-]/).map((p) => parseInt(p, 10) || 0);
  const cmp = (a: string, b: string) => {
    const pa = parse(a);
    const pb = parse(b);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const d = (pa[i] ?? 0) - (pb[i] ?? 0);
      if (d) return d;
    }
    return 0;
  };
  return affected.split(",").every((part) => {
    const p = part.trim();
    const m = p.match(/^(<=|>=|<|>|==|=|\^|~)?\s*(.+)$/);
    if (!m) return false;
    const op = m[1] ?? "=";
    const target = m[2].trim();
    const c = cmp(version, target);
    switch (op) {
      case "<": return c < 0;
      case "<=": return c <= 0;
      case ">": return c > 0;
      case ">=": return c >= 0;
      case "^": return c >= 0 &&
        parse(version)[0] === parse(target)[0];
      case "~": return c >= 0 &&
        parse(version)[0] === parse(target)[0] &&
        parse(version)[1] === parse(target)[1];
      default: return c === 0;
    }
  });
}

function recordInstall(ctx: ShEmitCtx, st: ShUnitState,
  manager: string, name: string, version: string | undefined,
  pinned: boolean, line: number, col: number): void {
  const clean = name.replace(/['"]/g, "");
  if (!clean || clean.startsWith("-")) return;
  st.inventory.installs.push({ manager, name: clean,
    version, pinned, line, file: ctx.filename });
  const eco: Record<string, string> = {
    pip: "pypi", npm: "npm", gem: "gem",
    apt: "deb/debian", cargo: "cargo", go: "golang",
    brew: "brew",
  };
  const purl = `pkg:${eco[manager] ?? "generic"}/${clean}` +
    (version ? `@${version}` : "");
  if (!st.inventory.sbom.includes(purl)) {
    st.inventory.sbom.push(purl);
  }
  if (pinned && version) {
    for (const intel of ctx.options.intel ?? []) {
      if (intel.package.toLowerCase() ===
            clean.toLowerCase() &&
          intel.affected &&
          bashVersionAffected(version, intel.affected)) {
        shEmit(ctx, "SH-180", line, col,
          `${clean}@${version} matches imported advisory ` +
          `${intel.id ?? "(no id)"}` +
          `${intel.title ? `: ${intel.title}` : ""} ` +
          `(source: ${intel.source ?? "imported intel"}` +
          `${intel.published
            ? `, published ${intel.published}` : ""}` +
          `${intel.fixedVersion
            ? `; fixed in ${intel.fixedVersion}` : ""}).`,
          "POTENTIAL");
      }
    }
  }
}

function handleInstall(ctx: ShEmitCtx, st: ShUnitState,
  cmd: ShCommand, eff: ShEffective): void {
  const emit = (id: string, line: number, col: number,
    note: string, cls: BashClassification = "POTENTIAL") =>
    shEmit(ctx, id, line, col, note, cls);
  const name = eff.name;
  const args = eff.args;
  const lits = args.map((a) => shLiteral(a));
  const { flags, positional } = flagSet(args);
  const line = cmd.line;
  const col = cmd.col;
  const subIdx = lits.findIndex((l) =>
    ["install", "add", "i", "global"].includes(l ?? ""));
  const isInstall = subIdx >= 0 ||
    name === "pacman" || name === "apk";
  if (!isInstall) return;
  const pkgs = positional
    .map((w) => shLiteral(w))
    .filter((l): l is string => !!l &&
      !["install", "add", "i", "global"].includes(l));

  if (["apt", "apt-get", "dnf", "yum", "pacman", "apk",
      "brew"].includes(name)) {
    if (flags.has("--allow-unauthenticated")) {
      emit("SH-149", line, col,
        "--allow-unauthenticated installs packages whose " +
        "signatures cannot be verified — repository " +
        "compromise becomes root code execution.",
        "CONFIRMED");
    }
    for (const p of pkgs) {
      const [pkg, ver] = p.split("=", 2);
      recordInstall(ctx, st,
        name === "brew" ? "brew" : "apt", pkg,
        ver || undefined, !!ver, line, col);
    }
    return;
  }
  if (name === "pip" || name === "pip3") {
    if (flags.has("-r") || flags.has("--requirement")) {
      return; // requirements file: pinned there, not here
    }
    for (const p of pkgs) {
      const m = p.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==(.+)$/);
      if (m) {
        recordInstall(ctx, st, "pip", m[1], m[2], true,
          line, col);
      } else if (/^(https?:|git\+|ssh:)/.test(p) ||
          p.includes("://")) {
        emit("SH-147", line, col,
          `pip installs directly from ${p.split("@")[0]} ` +
          "without hash pinning; use a pinned version " +
          "from PyPI with --require-hashes.", "POTENTIAL");
        recordInstall(ctx, st, "pip",
          p.split("/").pop() ?? p, undefined, false,
          line, col);
      } else if (!p.startsWith(".") && !p.startsWith("/")) {
        const bare = p.split(/[<>=!~]/)[0];
        emit("SH-147", line, col,
          `pip install ${bare} is unpinned: a future or ` +
          "compromised release runs at install time. Pin " +
          `${bare}==<version> (ideally with hashes).`,
          "POTENTIAL");
        recordInstall(ctx, st, "pip", bare, undefined,
          false, line, col);
      }
    }
    return;
  }
  if (name === "npm" || name === "yarn") {
    const global = flags.has("-g") || flags.has("--global") ||
      lits.includes("global");
    for (const p of pkgs) {
      const at = p.lastIndexOf("@");
      const pinned = at > 0 && p.slice(at + 1) !== "latest";
      const pkg = pinned ? p.slice(0, at) : p;
      const ver = pinned ? p.slice(at + 1) : undefined;
      if (global && !pinned) {
        emit("SH-148", line, col,
          `Global npm install of unpinned ${pkg}: install ` +
          "scripts run with your privileges and the " +
          "version floats. Pin pkg@<version>.",
          "POTENTIAL");
      }
      recordInstall(ctx, st, "npm", pkg, ver, pinned,
        line, col);
    }
    return;
  }
  if (name === "gem") {
    const vIdx = lits.findIndex((l) =>
      l === "-v" || l === "--version");
    const ver = vIdx >= 0 ? lits[vIdx + 1] ?? undefined
      : undefined;
    for (const p of pkgs) {
      if (!ver) {
        emit("SH-148", line, col,
          `gem install ${p} is unpinned: native extension ` +
          "build scripts run at install time and the " +
          "version floats. Pin with -v <version>.",
          "POTENTIAL");
      }
      recordInstall(ctx, st, "gem", p, ver, !!ver,
        line, col);
    }
    return;
  }
  if (name === "cargo") {
    const vIdx = lits.findIndex((l) => l === "--version");
    const ver = vIdx >= 0 ? lits[vIdx + 1] ?? undefined
      : undefined;
    for (const p of pkgs) {
      recordInstall(ctx, st, "cargo", p, ver, !!ver,
        line, col);
    }
    return;
  }
  if (name === "go") {
    for (const p of pkgs) {
      const at = p.lastIndexOf("@");
      const pinned = at > 0 && p.slice(at + 1) !== "latest";
      recordInstall(ctx, st, "go",
        pinned ? p.slice(0, at) : p,
        pinned ? p.slice(at + 1) : undefined, pinned,
        line, col);
    }
  }
}

export function analyzeBashSpecs(files: BashFileInput[],
  options: BashOptions = {}): {
    specs: FindingSpec[]; units: ShUnit[];
    inventory: BashInventory;
  } {
  const specs: FindingSpec[] = [];
  const units: ShUnit[] = [];
  const inventory: BashInventory = {
    installs: [], downloads: [], sourced: [], sbom: [],
  };
  for (const f of files) {
    if (options.shouldCancel?.()) break;
    const unit = parseShell(f.code, f.filename);
    if (options.dialect) unit.dialect = options.dialect;
    units.push(unit);
    for (const s of unit.sourced) {
      inventory.sourced.push({ ...s, file: f.filename });
    }
    analyzeBashUnit(unit, options, specs, inventory);
  }
  return { specs, units, inventory };
}

const SH_LIMITATIONS =
  "Own TypeScript parser (not ShellCheck/tree-sitter-bash/" +
  "mvdan-sh): syntax AST + name-based variable/taint " +
  "tracking in document order, no semantic model. " +
  "Dynamic command names, aliases, functions from " +
  "sourced files not supplied, and runtime values " +
  "cannot be proven; CONFIRMED = dangerous literal/" +
  "configuration in supplied text, POTENTIAL = static " +
  "indicator for manual review, OBSERVATION = hardening " +
  "note. Scripts are never executed and sourced files " +
  "never loaded. Shell has no manifest ecosystem: " +
  "dependency data is a static inventory of installs/" +
  "downloads/sources in the script; advisory correlation " +
  "uses imported intel only (shipped dataset empty).";

export function bashSourceDetails(code: string,
  filename = "input.sh", options: BashOptions = {},
): Record<string, string> {
  const { units, inventory } = analyzeBashSpecs(
    [{ filename, code }], options);
  const unit = units[0];
  return {
    shellDialect: unit?.dialect ?? "unknown",
    shebang: unit?.shebang || "none (dialect from filename/" +
      "syntax; POSIX vs Bash labelled, not assumed)",
    bashRules: String(BASH_RULES.length),
    commands: String(unit?.declarations ?? 0),
    functions: unit?.functions.join(", ") || "none",
    sourcedFiles: unit?.sourced.map((s) => s.path)
      .join(", ") || "none",
    setOptions: unit?.setOptions.join(" ") || "none",
    downloads: inventory.downloads.map((d) =>
      d.url + (d.file ? ` -> ${d.file}` : ""))
      .join("; ") || "none",
    installs: inventory.installs.map((i) =>
      `${i.manager}:${i.name}` +
      (i.version ? `@${i.version}` : " (unpinned)"))
      .join(", ") || "none",
    sbom: inventory.sbom.join(", ") || "none identified",
    shellParser:
      "not used (ShellCheck/tree-sitter-bash/mvdan-sh need " +
      "native/Go runtimes; own TypeScript parser, no " +
      "semantic proof claim)",
  };
}

export function analyzeBash(code: string,
  filename = "input.sh", options: BashOptions = {},
): AnalysisResult {
  const { specs, units } = analyzeBashSpecs(
    [{ filename, code }], options);
  const unit = units[0];
  return makeResult("web-source",
    { kind: "source", value: filename }, specs, {
      language: "bash",
      method: "Bash/POSIX lexer + recursive-descent AST " +
        "with per-expansion quoting context + flow-" +
        "sensitive variable/taint tracking + download/" +
        "install/source inventory (Phase 55, own parser " +
        "not ShellCheck/tree-sitter-bash/mvdan-sh); " +
        "scanned scripts never executed",
      ...bashSourceDetails(code, filename, options),
      parseDiagnostics: unit?.diagnostics.length
        ? unit.diagnostics.map((d) =>
            `${d.line}:${d.col} ${d.message}`).join("; ")
            .slice(0, 500)
        : "none",
      lineCount: String(code.split(/\r?\n/).length),
      limitations: SH_LIMITATIONS,
      note: "CONFIRMED = dangerous literal/configuration " +
        "in supplied text; POTENTIAL = static indicator, " +
        "manual review; OBSERVATION = hardening note, " +
        "not a proven vulnerability",
    });
}

export function analyzeBashProject(files: BashFileInput[],
  options: BashOptions = {}): AnalysisResult {
  const { specs, units, inventory } =
    analyzeBashSpecs(files, options);
  const dialects = [...new Set(units.map((u) => u.dialect))];
  return makeResult("web-source",
    { kind: "source",
      value: files[0]?.filename ?? "shell-project" },
    specs, {
      language: "bash",
      method: "Bash/POSIX AST + quoting/taint analysis + " +
        "download/install/source inventory + imported-" +
        "intel advisory matching (Phase 55, own parser); " +
        "scripts never executed, nothing installed",
      bashRules: String(BASH_RULES.length),
      shellFiles: String(files.length),
      dialects: dialects.join(", ") || "none detected",
      functions: units.flatMap((u) => u.functions)
        .join(", ") || "none",
      sourcedFiles: inventory.sourced.map((s) =>
        `${s.path} (${s.file}:${s.line})`).join("; ") ||
        "none",
      downloads: inventory.downloads.map((d) =>
        `${d.url}${d.file ? ` -> ${d.file}` : ""} ` +
        `(${d.sourceFile}:${d.line})`).join("; ") || "none",
      installs: inventory.installs.map((i) =>
        `${i.manager}:${i.name}` +
        (i.version ? `@${i.version}` : " (unpinned)"))
        .join(", ") || "none",
      sbom: inventory.sbom.join(", ") ||
        "none identified (versions only when pinned in " +
        "the script; never fabricated)",
      advisorySources: options.intel?.length
        ? `imported intel (${options.intel.length} ` +
          "entries; source/freshness cited per finding)"
        : "built-in advisory dataset is empty (no " +
          "invented entries); import OSV/NVD/GitHub " +
          "Advisory intel to match pinned versions",
      limitations: SH_LIMITATIONS,
      note: "CONFIRMED = dangerous literal/configuration; " +
        "POTENTIAL = static indicator; OBSERVATION = " +
        "hardening note",
    });
}

function shSeveritySummary(result: AnalysisResult): string {
  const counts: Record<string, number> = {};
  for (const f of result.findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .filter((s) => counts[s])
    .map((s) => `${s} ${counts[s]}`).join(", ") ||
    "no findings";
}
export function bashReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD Bash & POSIX Shell Security Report",
    analyzerVersion: BASH_ANALYZER_VERSION,
    ruleVersion: BASH_RULE_VERSION,
    shellParserVersion: BASH_PARSER_VERSION,
    generatedAt: new Date().toISOString(),
    summary: shSeveritySummary(result),
    limitations: SH_LIMITATIONS,
    candidateEvaluation: CANDIDATE_EVALUATION,
    result,
  }, null, 2);
}
export function bashReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) =>
    [f.ruleId ?? f.findingId, f])).entries()]
    .map(([id, f]) => {
      const meta = BASH_RULE_MAP.get(id);
      return {
        id,
        name: id.replace(/[^A-Za-z0-9]/g, ""),
        shortDescription: { text: (meta?.name.en ??
          f.explanation.en).slice(0, 200) },
        fullDescription: { text: meta?.description.en ??
          f.explanation.en },
        help: { text: f.remediation.en },
        properties: { cwe: f.cwe ?? meta?.cwe ?? "",
          severity: f.severity,
          tags: ["security", "bash", "shell"] },
      };
    });
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "SafePhone BD Bash & POSIX Shell Analyzer",
        version: BASH_ANALYZER_VERSION,
        informationUri: "https://darkibrahim193-tech.github.io/",
        rules,
      } },
      results: result.findings.map((f) => ({
        ruleId: f.ruleId ?? f.findingId,
        level: f.severity === "CRITICAL" ||
            f.severity === "HIGH"
          ? "error" : f.severity === "MEDIUM"
            ? "warning" : "note",
        message: { text: f.explanation.en },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: f.reference.value },
          region: {
            startLine: f.reference.line ?? 1,
            startColumn: f.reference.column ?? 1,
            snippet: { text: f.evidence },
          },
        } }],
        properties: {
          cwe: f.cwe ?? "", confidence: f.confidence,
          verification: f.verification ?? "",
        },
      })),
    }],
  }, null, 2);
}
export function bashReportCsv(result: AnalysisResult): string {
  const esc = (s: string) => `"${s.replace(/"/g, '""')}"`;
  const rows = [["ruleId", "severity", "cwe", "verification",
    "file", "line", "column", "evidence", "explanation",
    "remediation"].join(",")];
  for (const f of result.findings) {
    rows.push([
      f.ruleId ?? f.findingId, f.severity, f.cwe ?? "",
      f.verification ?? "", f.reference.value,
      String(f.reference.line ?? 1),
      String(f.reference.column ?? 1),
      esc(f.evidence), esc(f.explanation.en),
      esc(f.remediation.en),
    ].join(","));
  }
  return rows.join("\n");
}
export function bashReportHtml(result: AnalysisResult): string {
  const esc = (s: string) => s.replace(/&/g, "&amp;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = result.findings.map((f) =>
    `<tr><td>${esc(f.ruleId ?? f.findingId)}</td>` +
    `<td>${f.severity}</td><td>${esc(f.cwe ?? "")}</td>` +
    `<td>${esc(f.reference.value)}:${f.reference.line ?? 1}</td>` +
    `<td><code>${esc(f.evidence)}</code></td>` +
    `<td>${esc(f.explanation.en)}</td>` +
    `<td>${esc(f.remediation.en)}</td></tr>`).join("\n");
  const details = Object.entries(result.details ?? {})
    .map(([k, v]) => `<li><b>${esc(k)}</b>: ${esc(v)}</li>`)
    .join("\n");
  return `<!DOCTYPE html><html lang="en"><head>` +
    `<meta charset="utf-8"><title>SafePhone BD Bash &amp; ` +
    `POSIX Shell Report</title></head><body>` +
    `<h1>SafePhone BD — Bash &amp; POSIX Shell Security ` +
    `Report</h1><h2>Executive summary</h2><p>Analyzer ` +
    `${BASH_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} ` +
    `findings (${shSeveritySummary(result)}). Scanned ` +
    `scripts were never executed and sourced files were ` +
    `never loaded. Known limitations: ` +
    `${esc(SH_LIMITATIONS)}</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6">` +
    `<thead><tr><th>Rule</th><th>Severity</th><th>CWE</th>` +
    `<th>Location</th><th>Evidence</th><th>Explanation</th>` +
    `<th>Remediation</th></tr></thead><tbody>${rows}</tbody>` +
    `</table></body></html>`;
}
/** Real zero-dependency PDF 1.4 generation (same engine as
 * Phase 45-54, paginated text report with computed xref). */
export function bashReportPdf(result: AnalysisResult): Uint8Array {
  const wrap = (text: string, width = 96): string[] => {
    const words = text.replace(/[^\x20-\x7E]/g, "?")
      .split(/\s+/);
    const lines: string[] = [];
    let cur = "";
    for (const w of words) {
      if ((cur + " " + w).trim().length > width) {
        lines.push(cur.trim()); cur = w;
      } else cur += " " + w;
    }
    if (cur.trim()) lines.push(cur.trim());
    return lines.length ? lines : [""];
  };
  const lines: string[] = [
    "SafePhone BD - Bash & POSIX Shell Security Report",
    `Analyzer ${BASH_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${shSeveritySummary(result)})`,
    "Scanned scripts were never executed; sourced files never loaded.",
    "Own TypeScript parser, NOT ShellCheck/tree-sitter-bash/mvdan-sh.",
    "",
  ];
  for (const [k, v] of Object.entries(result.details ?? {})) {
    lines.push(...wrap(`${k}: ${v}`));
  }
  lines.push("");
  for (const f of result.findings) {
    lines.push(...wrap(
      `[${f.severity}] ${f.ruleId ?? f.findingId} ${f.cwe ?? ""} ` +
      `${f.reference.value}:${f.reference.line ?? 1}`));
    lines.push(...wrap(`  Evidence: ${f.evidence}`));
    lines.push(...wrap(`  ${f.explanation.en}`));
    lines.push(...wrap(`  Fix: ${f.remediation.en}`));
    lines.push("");
  }
  const perPage = 46;
  const pages: string[][] = [];
  for (let i = 0; i < lines.length; i += perPage) {
    pages.push(lines.slice(i, i + perPage));
  }
  if (!pages.length) pages.push(["No findings."]);
  const escPdf = (s: string) =>
    s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(")
      .replace(/\)/g, "\\)");
  const objects: string[] = [];
  const pageIds = pages.map((_, i) => 4 + i * 2);
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${pageIds.map((id) =>
    `${id} 0 R`).join(" ")}] /Count ${pages.length} >>`;
  objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>";
  pages.forEach((pageLines, i) => {
    const contentId = 5 + i * 2;
    objects[pageIds[i]] =
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] ` +
      `/Contents ${contentId} 0 R /Resources << /Font << /F1 3 0 R >> >> >>`;
    const stream = ["BT /F1 9 Tf 36 756 Td 13 TL",
      ...pageLines.map((l) => `(${escPdf(l)}) Tj T*`),
      "ET"].join("\n");
    objects[contentId] =
      `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  });
  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (let id = 1; id < objects.length; id++) {
    offsets[id] = pdf.length;
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }
  const xrefAt = pdf.length;
  pdf += `xref\n0 ${objects.length}\n0000000000 65535 f \n`;
  for (let id = 1; id < objects.length; id++) {
    pdf += `${String(offsets[id]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\n` +
    `startxref\n${xrefAt}\n%%EOF\n`;
  return new TextEncoder().encode(pdf);
}
export function benchmarkBash(files: BashFileInput[]): {
  files: number; loc: number; parseMs: number;
  analyzeMs: number; findings: number;
} {
  const loc = files.reduce(
    (n, f) => n + f.code.split(/\r?\n/).length, 0);
  const t0 = performance.now();
  for (const f of files) parseShell(f.code, f.filename);
  const t1 = performance.now();
  const result = analyzeBashProject(files);
  const t2 = performance.now();
  return {
    files: files.length, loc,
    parseMs: Math.round((t1 - t0) * 10) / 10,
    analyzeMs: Math.round((t2 - t1) * 10) / 10,
    findings: result.findings.length,
  };
}
