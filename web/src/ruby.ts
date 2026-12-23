/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 53 — Professional Ruby & Ruby on Rails Source Code
 * Security Analyzer.
 *
 * Genuine Ruby lexer + recursive-descent/Pratt parser in
 * TypeScript producing a real AST (classes/modules/singleton
 * classes, methods incl. endless and operator methods, blocks,
 * lambdas/procs, mixins, metaprogramming calls, dynamic
 * invocation, exceptions/rescue/ensure, constants/globals/
 * instance/class variables, symbols, string interpolation with
 * parsed holes, heredocs, %w/%i/%q/%r/%x literals, regex
 * literals, ranges, pattern matching case/in with pin and
 * rightward assignment, safe navigation, numbered block
 * parameters, argument forwarding, kwargs/splat/block-pass,
 * reflection/eval, Thread/Fiber/Ractor/Process), practical
 * flow-sensitive AST data-flow with interprocedural/cross-file
 * summaries, ERB template analysis (escaped vs raw output),
 * Rails/Sinatra/Hanami/Grape/Roda/Rack framework analysis and
 * static Gemfile/Gemfile.lock/gemspec/.ruby-version/
 * .bundle/config dependency intelligence. Runs fully offline
 * (browser PWA + CLI on ARM64); scanned Ruby/Rails code is
 * NEVER executed, untrusted gems are never loaded, bundle
 * install/update, Gemfile code, gem build scripts and project
 * scripts never run, source is never uploaded, and no Ruby
 * runtime is bundled into Android/Web. No LLM, no paid APIs.
 * Evidence secrets are always redacted. Rails
 * credentials.yml.enc (encrypted) is recognized as safe;
 * a committed master.key is a critical finding.
 *
 * Honest limits: Prism, Ripper and RubyVM AST need a Ruby
 * runtime (Prism's non-Ruby bindings are not available offline
 * in the browser bundle without new dependencies), so none of
 * them is used and no semantic analysis is claimed from syntax
 * parsing. Resolution is name-based within supplied files.
 * Metaprogramming is partial: define_method bodies are
 * analyzed, but dynamically generated methods/attributes are
 * not fully resolved and method_missing dispatch is not
 * modeled. Absence findings (missing authentication/CSRF/
 * authorization) are POTENTIAL/manual-review judged against
 * the supplied files only. Advisory correlation uses imported
 * intel only (shipped dataset empty; no CVE/GHSA fabricated).
 * Syntax fixtures cover Ruby 2.6 endless ranges, 2.7 pattern
 * matching/numbered block parameters, 3.0 endless methods/
 * Ractor/rightward assignment, 3.1 hash shorthand/pin operator
 * and 3.2 Data class syntax as genuinely parsed. */

export const RUBY_ANALYZER_VERSION = "2.0.0";
export const RUBY_RULE_VERSION = "1.0.0";
/** Prism/Ripper/RubyVM are not used (need a Ruby runtime). */
export const RUBY_PARSER_VERSION = "not used";

const rbLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface RbToken {
  type: "id" | "const" | "ivar" | "cvar" | "gvar" | "str" | "sym" |
    "num" | "regex" | "cmdstr" | "op" | "nl" | "eof";
  value: string; line: number; col: number;
  decoded?: string;
  interp?: { parts: string[]; holes: string[] };
}
export interface RbDiagnostic { line: number; col: number; message: string }
export interface RbComment { line: number; endLine: number; text: string }

const RB_MAX_TOKENS = 800000;
const RB_KEYWORDS = new Set([
  "alias", "and", "begin", "BEGIN", "break", "case", "class", "def",
  "defined?", "do", "else", "elsif", "end", "END", "ensure", "false",
  "for", "if", "in", "module", "next", "nil", "not", "or", "redo",
  "rescue", "retry", "return", "self", "super", "then", "true",
  "undef", "unless", "until", "when", "while", "yield",
]);
const RB_OPS = [
  "<=>", "===", "**=", "<<=", ">>=", "...", "..", "<=", ">=", "==",
  "!=", "=~", "!~", "&&", "||", "**", "<<", ">>", "+=", "-=", "*=",
  "/=", "%=", "&=", "|=", "^=", "&.", "::", "=>", "->", "?.",
  "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "=", "<", ">",
  "(", ")", "[", "]", "{", "}", ",", ":", ";", ".", "?", "@",
];

export function lexRuby(code: string): {
  tokens: RbToken[]; diagnostics: RbDiagnostic[];
  comments: RbComment[];
} {
  const tokens: RbToken[] = [];
  const diagnostics: RbDiagnostic[] = [];
  const comments: RbComment[] = [];
  const src = code.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  const atLineStart = () => src.slice(lineStart, i).trim() === "";
  const pendingHeredocs: {
    token: RbToken; ident: string; interp: boolean; squiggly: boolean;
  }[] = [];

  const readInterpString = (
    quote: string, interp: boolean, startLine: number,
    startCol: number, type: RbToken["type"],
  ): RbToken => {
    adv(1);
    const parts: string[] = [];
    const holes: string[] = [];
    let cur = "";
    let closed = false;
    while (i < src.length) {
      const c = src[i];
      if (c === quote) { adv(1); closed = true; break; }
      if (c === "\n" && quote !== "`") {
        // Ruby strings may span lines; keep going but record.
        cur += c; adv(1); continue;
      }
      if (c === "\\") {
        const n = src[i + 1] ?? "";
        if (!interp && n !== quote && n !== "\\") {
          cur += c; adv(1); continue;
        }
        cur += n === "n" ? "\n" : n === "t" ? "\t" : n;
        adv(2); continue;
      }
      if (interp && c === "#" && src[i + 1] === "{") {
        parts.push(cur); cur = "";
        adv(2);
        let depth = 1;
        let hole = "";
        while (i < src.length && depth > 0) {
          const h = src[i];
          if (h === "'" || h === '"' || h === "`") {
            hole += h; adv(1);
            while (i < src.length && src[i] !== h) {
              if (src[i] === "\\") { hole += src.slice(i, i + 2); adv(2); }
              else { hole += src[i]; adv(1); }
            }
            if (i < src.length) { hole += h; adv(1); }
            continue;
          }
          if (h === "{") depth++;
          if (h === "}") {
            depth--;
            if (depth === 0) { adv(1); break; }
          }
          hole += h; adv(1);
        }
        holes.push(hole);
        continue;
      }
      if (interp && c === "#" &&
          (src[i + 1] === "@" || src[i + 1] === "$")) {
        // #@ivar / #$global interpolation shorthand.
        parts.push(cur); cur = "";
        let hole = "";
        adv(1);
        while (i < src.length && /[@$\w]/.test(src[i])) {
          hole += src[i]; adv(1);
        }
        holes.push(hole);
        continue;
      }
      cur += c; adv(1);
    }
    if (!closed) {
      diagnostics.push({ line: startLine, col: startCol,
        message: "unterminated string literal" });
    }
    parts.push(cur);
    return {
      type, value: parts.join(""), decoded: parts.join(""),
      line: startLine, col: startCol,
      interp: holes.length ? { parts, holes } : undefined,
    };
  };

  const readPercent = (
    startLine: number, startCol: number,
  ): RbToken | null => {
    const m = src.slice(i).match(/^%([wWiIqQrx])?([^A-Za-z0-9\s])/);
    if (!m) return null;
    const kind = m[1] ?? "Q";
    const open = m[2];
    const close = open === "(" ? ")" : open === "[" ? "]" :
      open === "{" ? "}" : open === "<" ? ">" : open;
    const interp = "W IQrx".replace(" ", "").includes(kind);
    adv(m[0].length);
    const parts: string[] = [];
    const holes: string[] = [];
    let cur = "";
    let depth = 1;
    while (i < src.length && depth > 0) {
      const c = src[i];
      if (c === "\\") { cur += src[i + 1] ?? ""; adv(2); continue; }
      if (interp && c === "#" && src[i + 1] === "{") {
        parts.push(cur); cur = "";
        adv(2);
        let d = 1; let hole = "";
        while (i < src.length && d > 0) {
          const h = src[i];
          if (h === "{") d++;
          if (h === "}") { d--; if (d === 0) { adv(1); break; } }
          hole += h; adv(1);
        }
        holes.push(hole);
        continue;
      }
      if (c === open && open !== close) depth++;
      if (c === close) {
        depth--;
        if (depth === 0) { adv(1); break; }
      }
      cur += c; adv(1);
    }
    parts.push(cur);
    const type: RbToken["type"] = kind === "r" ? "regex" :
      kind === "x" ? "cmdstr" : "str";
    const value = "wWiI".includes(kind)
      ? cur.trim().split(/\s+/).filter(Boolean).join(" ")
      : parts.join("");
    return {
      type, value, decoded: value, line: startLine, col: startCol,
      interp: holes.length ? { parts, holes } : undefined,
    };
  };

  const consumeHeredocs = () => {
    while (pendingHeredocs.length) {
      const hd = pendingHeredocs.shift()!;
      const bodyLines: string[] = [];
      while (i < src.length) {
        const nl = src.indexOf("\n", i);
        const text = nl === -1 ? src.slice(i) : src.slice(i, nl);
        const trimmed = hd.squiggly ? text.trim() : text.trimStart();
        adv((nl === -1 ? src.length : nl + 1) - i);
        if (trimmed === hd.ident) break;
        bodyLines.push(text);
        if (nl === -1) break;
      }
      const body = bodyLines.join("\n");
      const holes: string[] = [];
      const parts: string[] = [];
      if (hd.interp) {
        let rest = body;
        for (;;) {
          const at = rest.indexOf("#{");
          if (at === -1) { parts.push(rest); break; }
          parts.push(rest.slice(0, at));
          let depth = 1;
          let j = at + 2;
          while (j < rest.length && depth > 0) {
            if (rest[j] === "{") depth++;
            if (rest[j] === "}") depth--;
            j++;
          }
          holes.push(rest.slice(at + 2, j - 1));
          rest = rest.slice(j);
        }
      } else {
        parts.push(body);
      }
      hd.token.value = parts.join("");
      hd.token.decoded = parts.join("");
      if (holes.length) hd.token.interp = { parts, holes };
    }
  };

  const prevSignificant = (): RbToken | undefined => {
    for (let k = tokens.length - 1; k >= 0; k--) {
      if (tokens[k].type !== "nl") return tokens[k];
    }
    return undefined;
  };
  const valueContext = (): boolean => {
    // True when a value just ended (so / is division, << is shift,
    // ? is ternary). Keywords that take arguments are not values.
    const p = prevSignificant();
    if (!p) return false;
    if (["num", "str", "sym", "regex", "cmdstr", "ivar", "cvar",
      "gvar", "const"].includes(p.type)) return true;
    if (p.type === "id") {
      return !RB_KEYWORDS.has(p.value) || ["self", "nil", "true",
        "false", "end"].includes(p.value);
    }
    return [")", "]", "}"].includes(p.value);
  };

  while (i < src.length) {
    if (tokens.length > RB_MAX_TOKENS) {
      diagnostics.push({ line, col: col(),
        message: "token limit exceeded (oversized file)" });
      break;
    }
    const c = src[i];
    const startLine = line;
    const startCol = col();
    if (c === " " || c === "\t" || c === "\f" || c === "\v") {
      adv(1); continue;
    }
    if (c === "\\" && src[i + 1] === "\n") { adv(2); continue; }
    if (c === "\n") {
      adv(1);
      tokens.push({ type: "nl", value: "\n",
        line: startLine, col: startCol });
      if (pendingHeredocs.length) consumeHeredocs();
      continue;
    }
    if (atLineStart() && src.startsWith("=begin", i) &&
        /[\s\n]/.test(src[i + 6] ?? "\n")) {
      const start = line;
      let text = "";
      while (i < src.length) {
        const nl = src.indexOf("\n", i);
        const textLine = nl === -1 ? src.slice(i) : src.slice(i, nl);
        text += textLine + "\n";
        adv((nl === -1 ? src.length : nl + 1) - i);
        if (textLine.startsWith("=end")) break;
        if (nl === -1) break;
      }
      comments.push({ line: start, endLine: line - 1, text });
      tokens.push({ type: "nl", value: "\n", line: start, col: 1 });
      continue;
    }
    if (atLineStart() && src.startsWith("__END__", i) &&
        /[\s\n]/.test(src[i + 7] ?? "\n")) {
      break;
    }
    if (c === "#") {
      const nl = src.indexOf("\n", i);
      const text = nl === -1 ? src.slice(i) : src.slice(i, nl);
      comments.push({ line: startLine, endLine: startLine, text });
      adv(text.length);
      continue;
    }
    // Heredoc start.
    if (c === "<" && src[i + 1] === "<" &&
        (src[i + 2] === "~" || src[i + 2] === "-" ||
          !valueContext())) {
      const m = src.slice(i).match(
        /^<<([~-])?(?:"([^"]+)"|'([^']+)'|([A-Za-z_]\w*))/);
      if (m) {
        const token: RbToken = { type: "str", value: "",
          decoded: "", line: startLine, col: startCol };
        tokens.push(token);
        pendingHeredocs.push({
          token,
          ident: m[2] ?? m[3] ?? m[4],
          interp: !m[3],
          squiggly: m[1] === "~" || m[1] === "-",
        });
        adv(m[0].length);
        continue;
      }
    }
    if (c === "'" || c === '"') {
      tokens.push(readInterpString(c, c === '"',
        startLine, startCol, "str"));
      continue;
    }
    if (c === "`") {
      tokens.push(readInterpString("`", true,
        startLine, startCol, "cmdstr"));
      continue;
    }
    if (c === "%" && !valueContext()) {
      const pct = readPercent(startLine, startCol);
      if (pct) { tokens.push(pct); continue; }
    }
    if (c === "/" && !valueContext()) {
      // Regex literal.
      adv(1);
      const parts: string[] = [];
      const holes: string[] = [];
      let cur = "";
      let inClass = false;
      while (i < src.length) {
        const ch = src[i];
        if (ch === "\\") { cur += src.slice(i, i + 2); adv(2); continue; }
        if (ch === "[") inClass = true;
        if (ch === "]") inClass = false;
        if (ch === "/" && !inClass) { adv(1); break; }
        if (ch === "\n") break;
        if (ch === "#" && src[i + 1] === "{") {
          parts.push(cur); cur = "";
          adv(2);
          let depth = 1; let hole = "";
          while (i < src.length && depth > 0) {
            const h = src[i];
            if (h === "{") depth++;
            if (h === "}") {
              depth--;
              if (depth === 0) { adv(1); break; }
            }
            hole += h; adv(1);
          }
          holes.push(hole);
          continue;
        }
        cur += ch; adv(1);
      }
      let flags = "";
      while (i < src.length && /[imxounes]/.test(src[i])) {
        flags += src[i]; adv(1);
      }
      parts.push(cur);
      tokens.push({
        type: "regex", value: parts.join("") + "/" + flags,
        decoded: parts.join(""), line: startLine, col: startCol,
        interp: holes.length ? { parts, holes } : undefined,
      });
      continue;
    }
    if (c === ":" && src[i + 1] !== ":") {
      const n = src[i + 1] ?? "";
      if (n === '"' || n === "'") {
        const t = readInterpStringAt(src, i + 1);
        if (t) {
          // Re-lex through the main string reader for interp.
          adv(1);
          const s = readInterpString(n, n === '"',
            startLine, startCol, "sym");
          tokens.push(s);
          continue;
        }
      }
      const m = src.slice(i).match(
        /^:([A-Za-z_]\w*[?!=]?|@?[A-Za-z_]\w*|@@[A-Za-z_]\w*|\$[A-Za-z_]\w*|\+@?|-@?|\*\*|<<|>>|<=|>=|==|===|!=|=~|!~|<=>|\[\]=?)/);
      if (m && !valueContext() || m && prevSignificant()?.value === "(" ||
          m && prevSignificant()?.value === ",") {
        if (m) {
          tokens.push({ type: "sym", value: m[1],
            line: startLine, col: startCol });
          adv(m[0].length);
          continue;
        }
      }
      if (m && /[\s(\[,{=<>!&|?:;]/.test(src[i - 1] ?? " ")) {
        tokens.push({ type: "sym", value: m[1],
          line: startLine, col: startCol });
        adv(m[0].length);
        continue;
      }
    }
    if (c === "?" && !valueContext() &&
        /[A-Za-z0-9_]/.test(src[i + 1] ?? "") &&
        !/[A-Za-z0-9_]/.test(src[i + 2] ?? " ")) {
      tokens.push({ type: "str", value: src[i + 1],
        decoded: src[i + 1], line: startLine, col: startCol });
      adv(2);
      continue;
    }
    if (c === "@") {
      const m = src.slice(i).match(/^(@@?)([A-Za-z_]\w*)/);
      if (m) {
        tokens.push({
          type: m[1] === "@@" ? "cvar" : "ivar", value: m[0],
          line: startLine, col: startCol,
        });
        adv(m[0].length);
        continue;
      }
    }
    if (c === "$") {
      const m = src.slice(i).match(
        /^\$(?:[A-Za-z_]\w*|[0-9]+|[!@&`+'~=\/\\,;.<>_*$?:"]|-.)/);
      if (m) {
        tokens.push({ type: "gvar", value: m[0],
          line: startLine, col: startCol });
        adv(m[0].length);
        continue;
      }
    }
    if (/[0-9]/.test(c)) {
      const m = src.slice(i).match(
        /^(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?[ri]?)/);
      if (m) {
        tokens.push({ type: "num", value: m[0],
          line: startLine, col: startCol });
        adv(m[0].length);
        continue;
      }
    }
    if (/[A-Z]/.test(c)) {
      const m = src.slice(i).match(/^[A-Z][A-Za-z0-9_]*/)!;
      tokens.push({ type: "const", value: m[0],
        line: startLine, col: startCol });
      adv(m[0].length);
      continue;
    }
    if (/[a-z_]/.test(c)) {
      const m = src.slice(i).match(/^[a-z_][A-Za-z0-9_]*/)![0];
      let name = m;
      const after = src[i + m.length] ?? "";
      const after2 = src[i + m.length + 1] ?? "";
      if ((after === "?" || after === "!") &&
          !RB_KEYWORDS.has(m)) {
        name += after;
      } else if (after === "=" && after2 !== "=" &&
          after2 !== ">" && after2 !== "~" && !RB_KEYWORDS.has(m) &&
          valueContext() === false &&
          (prevSignificant()?.value === "." ||
            prevSignificant()?.value === "&." ||
            prevSignificant()?.value === "def")) {
        name += "=";
      }
      if (m === "defined" && after === "?") name = "defined?";
      tokens.push({ type: "id", value: name,
        line: startLine, col: startCol });
      adv(name.length);
      continue;
    }
    const op = RB_OPS.find((o) => src.startsWith(o, i));
    if (op) {
      tokens.push({ type: "op", value: op,
        line: startLine, col: startCol });
      adv(op.length);
      continue;
    }
    adv(1);
  }
  tokens.push({ type: "eof", value: "", line, col: col() });
  return { tokens, diagnostics, comments };
}

function readInterpStringAt(src: string, at: number): boolean {
  return src[at] === '"' || src[at] === "'";
}

/* ============================ AST ============================ */
export interface RbNode {
  kind: string;
  name?: string;
  value?: string;
  line: number; col: number;
  children: RbNode[];
  extra?: Record<string, unknown>;
}
export interface RbUnit {
  filename: string;
  code: string;
  lines: string[];
  program: RbNode;
  requires: string[];
  types: RbNode[];
  functions: RbNode[];
  declarations: number;
  diagnostics: RbDiagnostic[];
  comments: RbComment[];
  languageHints: string[];
  frameworks: string[];
}
export function walkRuby(n: RbNode, visit: (n: RbNode) => void): void {
  visit(n);
  for (const c of n.children) walkRuby(c, visit);
}

const RB_BIN_PREC: Record<string, number> = {
  "or": 1, "and": 2, "..": 3, "...": 3, "||": 4, "&&": 5,
  "==": 6, "!=": 6, "===": 6, "=~": 6, "!~": 6, "<=>": 6,
  "<": 7, ">": 7, "<=": 7, ">=": 7, "|": 8, "^": 8, "&": 9,
  "<<": 10, ">>": 10, "+": 11, "-": 11, "*": 12, "/": 12,
  "%": 12, "**": 13,
};
const RB_ASSIGN_OPS = new Set([
  "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=",
  ">>=", "**=", "&&=", "||=",
]);

class RubyParser {
  toks: RbToken[];
  pos = 0;
  diagnostics: RbDiagnostic[] = [];
  requires: string[] = [];
  types: RbNode[] = [];
  functions: RbNode[] = [];
  hints = new Set<string>();
  depth = 0;
  noCommand = 0;
  argDepth = 0;

  constructor(toks: RbToken[]) { this.toks = toks; }
  peek(k = 0): RbToken {
    return this.toks[Math.min(this.pos + k, this.toks.length - 1)];
  }
  next(): RbToken {
    const t = this.peek();
    if (this.pos < this.toks.length - 1) this.pos++;
    return t;
  }
  at(value: string): boolean {
    const t = this.peek();
    return t.value === value && t.type !== "str" &&
      t.type !== "sym" && t.type !== "num";
  }
  atType(type: RbToken["type"]): boolean {
    return this.peek().type === type;
  }
  eat(value: string): boolean {
    if (this.at(value)) { this.next(); return true; }
    return false;
  }
  skipNl(): void {
    while (this.peek().type === "nl" || this.at(";")) this.next();
  }
  node(kind: string, t: RbToken, children: RbNode[] = [],
       extra?: Record<string, unknown>): RbNode {
    return { kind, line: t.line, col: t.col, children, extra };
  }

  parseProgram(): RbNode {
    const t = this.peek();
    const body = this.parseStatements(new Set());
    return this.node("program", t, body);
  }

  parseStatements(endWords: Set<string>): RbNode[] {
    const out: RbNode[] = [];
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (t.type === "eof" || endWords.has(t.value) ||
          t.value === "}" || t.value === ")" || t.value === "]") {
        break;
      }
      const before = this.pos;
      try {
        out.push(this.parseStatement());
      } catch (err) {
        this.diagnostics.push({
          line: t.line, col: t.col,
          message: `parser recovery: ${String(err).slice(0, 120)}`,
        });
        while (this.peek().type !== "nl" &&
               this.peek().type !== "eof" &&
               !endWords.has(this.peek().value)) {
          this.next();
        }
      }
      if (this.pos === before) this.next();
    }
    return out;
  }

  parseBody(endWords: Set<string>): RbNode[] {
    // Body that may carry rescue/else/ensure (def/class/block).
    const body = this.parseStatements(
      new Set([...endWords, "rescue", "else", "ensure"]));
    const extra: RbNode[] = [];
    for (;;) {
      this.skipNl();
      if (this.at("rescue")) {
        extra.push(this.parseRescueClause());
        continue;
      }
      if (this.at("else")) {
        const t = this.next();
        const elseBody = this.parseStatements(
          new Set([...endWords, "ensure"]));
        extra.push(this.node("else", t, elseBody));
        continue;
      }
      if (this.at("ensure")) {
        const t = this.next();
        const ensureBody = this.parseStatements(endWords);
        extra.push(this.node("ensure", t, ensureBody));
        continue;
      }
      break;
    }
    return [...body, ...extra];
  }

  parseRescueClause(): RbNode {
    const t = this.next(); // rescue
    const header: RbNode[] = [];
    if (this.at("=>")) {
      this.next();
      const v = this.next();
      header.push({ kind: "name", name: v.value,
        line: v.line, col: v.col, children: [] });
    } else if (this.peek().type !== "nl" && !this.at("then") &&
        !this.at(";")) {
      header.push(this.parseExpression());
      while (this.eat(",")) header.push(this.parseExpression());
      if (this.eat("=>")) {
        const v = this.next();
        header.push({ kind: "name", name: v.value,
          line: v.line, col: v.col, children: [] });
      }
    }
    this.eat("then");
    const body = this.parseStatements(
      new Set(["rescue", "else", "ensure", "end"]));
    return this.node("rescue", t, [...header, ...body],
      { headerCount: header.length });
  }

  parseStatement(): RbNode {
    const t = this.peek();
    let stmt: RbNode;
    if (t.type === "id") {
      switch (t.value) {
        case "class": stmt = this.parseClass("class"); break;
        case "module": stmt = this.parseClass("module"); break;
        case "def": stmt = this.parseDef(); break;
        case "if": case "unless": stmt = this.parseIf(); break;
        case "while": case "until": stmt = this.parseWhile(); break;
        case "case": stmt = this.parseCase(); break;
        case "for": stmt = this.parseFor(); break;
        case "begin": stmt = this.parseBegin(); break;
        case "return": case "break": case "next": case "redo":
        case "retry": case "yield": {
          this.next();
          const args: RbNode[] = [];
          if (this.peek().type !== "nl" && this.peek().type !== "eof" &&
              !this.at(";") && !this.at("end") && !this.at("}") &&
              t.value !== "redo" && t.value !== "retry") {
            args.push(...this.parseArgList(false));
          }
          stmt = this.node(t.value, t, args);
          break;
        }
        case "alias": case "undef": {
          this.next();
          const args: RbNode[] = [];
          while (this.peek().type !== "nl" &&
                 this.peek().type !== "eof" && !this.at(";")) {
            const a = this.next();
            args.push({ kind: "symbol", name: a.value.replace(/^:/, ""),
              line: a.line, col: a.col, children: [] });
            this.eat(",");
          }
          stmt = this.node(t.value, t, args);
          break;
        }
        default:
          stmt = this.parseAssignOrExpr();
      }
    } else {
      stmt = this.parseAssignOrExpr();
    }
    // Modifier if/unless/while/until/rescue on the same line.
    const m = this.peek();
    if (m.type === "id" &&
        ["if", "unless", "while", "until", "rescue"].includes(m.value) &&
        m.line === this.toks[Math.max(0, this.pos - 1)].line &&
        !["if", "unless", "while", "until", "case", "begin",
          "class", "module", "def", "for"].includes(stmt.kind)) {
      this.next();
      const cond = m.value === "rescue"
        ? this.parseAssignOrExpr() : this.parseExpression();
      stmt = this.node("modifier", m, [stmt, cond],
        { op: m.value });
    }
    return stmt;
  }

  parseClass(kind: string): RbNode {
    const t = this.next();
    let name = "";
    const children: RbNode[] = [];
    if (this.at("<<")) {
      this.next();
      const target = this.parseExpression();
      name = `<< ${rubyExprText(target)}`;
      children.push(target);
      this.hints.add("singleton class");
    } else {
      const nameNode = this.parseConstPath();
      name = rubyExprText(nameNode);
      children.push(nameNode);
      if (this.eat("<")) children.push(this.parseExpression());
    }
    this.skipNl();
    const body = this.parseBody(new Set(["end"]));
    this.eat("end");
    const node = this.node(kind, t, [...children, ...body],
      { name, headerCount: children.length });
    node.name = name;
    this.types.push(node);
    return node;
  }

  parseConstPath(): RbNode {
    let node = this.parsePrimary();
    while (this.at("::")) {
      const t = this.next();
      const part = this.next();
      const member: RbNode = {
        kind: "member", name: part.value, line: t.line, col: t.col,
        children: [node], extra: { constPath: true },
      };
      node = member;
    }
    return node;
  }

  parseParams(): { params: string[]; defaults: RbNode[] } {
    const params: string[] = [];
    const defaults: RbNode[] = [];
    const paren = this.eat("(");
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (t.type === "eof" || t.value === ")" ||
          t.type === "nl" && !paren) break;
      if (!paren && (t.value === "=" || t.value === "end")) break;
      if (this.at("...")) {
        this.next();
        params.push("...");
        this.hints.add("argument forwarding (Ruby 3.0+)");
      } else if (this.at("*") || this.at("**") || this.at("&")) {
        const op = this.next().value;
        const n = this.peek();
        if (n.type === "id" || n.type === "const") {
          params.push(op + this.next().value);
        } else {
          params.push(op);
          if (op === "**" && this.at("nil")) this.next();
        }
      } else if (this.at("(")) {
        this.next();
        const inner = this.parseParamsInner();
        params.push(...inner.params);
        defaults.push(...inner.defaults);
        this.eat(")");
      } else if (t.type === "id" || t.type === "const") {
        const nameTok = this.next();
        if (this.at(":") && this.peek(1).value !== ":") {
          // Keyword parameter, optional default.
          this.next();
          params.push(nameTok.value + ":");
          if (this.peek().type !== "nl" && !this.at(",") &&
              !this.at(")")) {
            defaults.push(this.parseExpression());
          }
        } else {
          params.push(nameTok.value);
          if (this.at("=")) {
            this.next();
            defaults.push(this.parseExpression());
          }
        }
      } else {
        this.next();
      }
      this.skipNl();
      if (!this.eat(",")) break;
    }
    if (paren) this.eat(")");
    return { params, defaults };
  }
  parseParamsInner(): { params: string[]; defaults: RbNode[] } {
    const params: string[] = [];
    const defaults: RbNode[] = [];
    for (;;) {
      const t = this.peek();
      if (t.type === "eof" || t.value === ")") break;
      if (t.type === "id" || t.type === "const") {
        params.push(this.next().value);
        if (this.at("=")) {
          this.next();
          defaults.push(this.parseExpression());
        }
      } else if (this.at("*")) {
        this.next();
        const n = this.peek();
        params.push("*" + (n.type === "id" ? this.next().value : ""));
      } else {
        this.next();
      }
      if (!this.eat(",")) break;
    }
    return { params, defaults };
  }

  parseDef(): RbNode {
    const t = this.next(); // def
    let receiver: RbNode | undefined;
    let nameTok = this.peek();
    // def self.foo / def obj.foo / def Const.foo
    if ((nameTok.type === "id" || nameTok.type === "const" ||
         nameTok.type === "ivar" || nameTok.type === "gvar") &&
        (this.peek(1).value === "." ||
         (this.peek(1).value === "::" &&
          this.peek(2).type === "id"))) {
      receiver = this.parsePrimary();
      this.next(); // . or ::
      nameTok = this.peek();
    }
    let name: string;
    if (this.at("[")) {
      this.next();
      this.eat("]");
      name = this.eat("=") ? "[]=" : "[]";
    } else if (nameTok.type === "op") {
      name = this.next().value;
      if (name === "<" && this.at("=")) { this.next(); name = "<="; }
      if (name === ">" && this.at("=")) { this.next(); name = ">="; }
      if (name === "=" && this.at("=")) {
        this.next();
        name = this.eat("=") ? "===" : "==";
      }
    } else {
      name = this.next().value;
      // Setter def foo=(v) lexed as foo then = ( when paren follows.
      if (this.at("=") && this.peek(1).value === "(") {
        this.next();
        name += "=";
      }
    }
    let params: string[] = [];
    let defaults: RbNode[] = [];
    if (this.at("(") ||
        (this.peek().type === "id" &&
         !RB_KEYWORDS.has(this.peek().value) &&
         this.peek().line === nameTok.line) ||
        this.at("*") || this.at("**") || this.at("&")) {
      const parsed = this.parseParams();
      params = parsed.params;
      defaults = parsed.defaults;
    }
    let body: RbNode[];
    let endless = false;
    if (this.at("=") &&
        this.peek().line === nameTok.line) {
      // Endless method: def foo(x) = expr
      this.next();
      endless = true;
      this.hints.add("endless method (Ruby 3.0+)");
      body = [this.parseAssignOrExpr()];
    } else {
      this.skipNl();
      body = this.parseBody(new Set(["end"]));
      this.eat("end");
    }
    const node = this.node("method", t,
      [...(receiver ? [receiver] : []), ...defaults, ...body],
      { name, params, endless,
        receiver: receiver ? rubyExprText(receiver) : undefined });
    node.name = name;
    this.functions.push(node);
    return node;
  }

  parseIf(): RbNode {
    const t = this.next();
    const cond = this.parseExpression();
    this.eat("then");
    this.skipNl();
    const children: RbNode[] = [cond];
    children.push(...this.parseStatements(
      new Set(["elsif", "else", "end"])));
    while (this.at("elsif")) {
      const et = this.next();
      const econd = this.parseExpression();
      this.eat("then");
      this.skipNl();
      const ebody = this.parseStatements(
        new Set(["elsif", "else", "end"]));
      children.push(this.node("elsif", et, [econd, ...ebody]));
    }
    if (this.at("else")) {
      const et = this.next();
      this.skipNl();
      children.push(this.node("else", et,
        this.parseStatements(new Set(["end"]))));
    }
    this.eat("end");
    return this.node(t.value, t, children);
  }

  parseWhile(): RbNode {
    const t = this.next();
    const cond = this.parseExpression();
    this.eat("do");
    this.skipNl();
    const body = this.parseStatements(new Set(["end"]));
    this.eat("end");
    return this.node(t.value, t, [cond, ...body]);
  }

  parseFor(): RbNode {
    const t = this.next();
    const vars: RbNode[] = [];
    while (!this.at("in") && this.peek().type !== "eof") {
      const v = this.next();
      if (v.type === "id") {
        vars.push({ kind: "name", name: v.value,
          line: v.line, col: v.col, children: [] });
      }
    }
    this.eat("in");
    const iter = this.parseExpression();
    this.eat("do");
    this.skipNl();
    const body = this.parseStatements(new Set(["end"]));
    this.eat("end");
    return this.node("for", t, [...vars, iter, ...body]);
  }

  parseBegin(): RbNode {
    const t = this.next();
    this.skipNl();
    const body = this.parseBody(new Set(["end"]));
    this.eat("end");
    return this.node("begin", t, body);
  }

  parseCase(): RbNode {
    const t = this.next();
    const children: RbNode[] = [];
    if (this.peek().type !== "nl" && !this.at("when") &&
        !this.at("in")) {
      children.push(this.parseExpression());
    }
    this.skipNl();
    for (;;) {
      if (this.at("when")) {
        const wt = this.next();
        const args = this.parseArgList(false);
        this.eat("then");
        this.skipNl();
        const body = this.parseStatements(
          new Set(["when", "in", "else", "end"]));
        children.push(this.node("when", wt, [...args, ...body],
          { argCount: args.length }));
        continue;
      }
      if (this.at("in")) {
        const wt = this.next();
        this.hints.add("pattern matching (Ruby 2.7+)");
        const pattern = this.parsePattern();
        let guard: RbNode | undefined;
        if (this.at("if") || this.at("unless")) {
          this.next();
          guard = this.parseExpression();
        }
        this.eat("then");
        this.skipNl();
        const body = this.parseStatements(
          new Set(["when", "in", "else", "end"]));
        children.push(this.node("in", wt,
          [pattern, ...(guard ? [guard] : []), ...body]));
        continue;
      }
      if (this.at("else")) {
        const et = this.next();
        this.skipNl();
        children.push(this.node("else", et,
          this.parseStatements(new Set(["end"]))));
        continue;
      }
      break;
    }
    this.eat("end");
    return this.node("case", t, children);
  }

  parsePattern(): RbNode {
    const t = this.peek();
    const names: RbNode[] = [];
    let depth = 0;
    while (this.peek().type !== "eof") {
      const tok = this.peek();
      if (depth === 0 && (tok.type === "nl" || tok.value === "then" ||
          tok.value === "if" || tok.value === "unless")) break;
      if (["[", "{", "("].includes(tok.value)) depth++;
      if (["]", "}", ")"].includes(tok.value)) {
        if (depth === 0) break;
        depth--;
      }
      if (tok.value === "^") this.hints.add("pin operator (Ruby 3.1+)");
      if (tok.type === "id" && !RB_KEYWORDS.has(tok.value)) {
        names.push({ kind: "name", name: tok.value,
          line: tok.line, col: tok.col, children: [] });
      }
      this.next();
    }
    return this.node("pattern", t, names);
  }

  parseAssignOrExpr(): RbNode {
    const startPos = this.pos;
    const left = this.parseExpression();
    // Multiple assignment: a, b = ... (not inside an arg list,
    // where commas separate arguments).
    if (this.at(",") && this.argDepth === 0) {
      const targets = [left];
      let ok = true;
      while (this.eat(",")) {
        if (this.at("=")) break;
        const before = this.pos;
        try {
          targets.push(this.parseExpression());
        } catch {
          ok = false;
          break;
        }
        if (this.pos === before) { ok = false; break; }
      }
      if (ok && RB_ASSIGN_OPS.has(this.peek().value)) {
        const op = this.next();
        const values = this.parseArgList(false);
        return this.node("assign", op,
          [...targets, ...values],
          { op: op.value, targetCount: targets.length });
      }
      // Not an assignment — comma list (e.g. return a, b handled
      // by caller arg lists); represent as array-ish node.
      return this.node("list", left as unknown as RbToken, targets);
    }
    if (RB_ASSIGN_OPS.has(this.peek().value) &&
        this.peek().type === "op") {
      const op = this.next();
      const value = this.parseAssignOrExpr();
      return this.node("assign", op, [left, value],
        { op: op.value, targetCount: 1 });
    }
    if (this.at("=>")) {
      const op = this.next();
      this.hints.add("rightward assignment (Ruby 3.0+)");
      const pattern = this.parsePattern();
      return this.node("assign", op, [pattern, left],
        { op: "=>", targetCount: 1 });
    }
    void startPos;
    return left;
  }

  parseExpression(minPrec = 0): RbNode {
    let left = this.parseUnary();
    for (;;) {
      // Continuation dot on next line: foo\n  .bar
      if (this.peek().type === "nl" &&
          (this.peek(1).value === "." ||
           this.peek(1).value === "&.")) {
        this.next();
        left = this.parsePostfix(left);
        continue;
      }
      const t = this.peek();
      if (t.value === "?" && minPrec === 0 &&
          t.type === "op") {
        // Ternary — but `foo ? bar : baz` vs predicate methods is
        // resolved by the lexer (? only standalone here).
        const save = this.pos;
        this.next();
        try {
          const thenE = this.parseExpression();
          if (!this.eat(":")) throw new Error("ternary");
          const elseE = this.parseExpression();
          left = this.node("ternary", t, [left, thenE, elseE]);
          continue;
        } catch {
          this.pos = save;
          break;
        }
      }
      const op = t.value;
      const prec = RB_BIN_PREC[op];
      if (prec === undefined || prec < minPrec) break;
      if (t.type !== "op" && op !== "and" && op !== "or") break;
      this.next();
      this.skipNl();
      // Beginless/endless range hints.
      if ((op === ".." || op === "...") &&
          (this.peek().type === "nl" || this.at(")") ||
           this.at("]") || this.at(","))) {
        this.hints.add("endless range (Ruby 2.6+)");
        left = this.node("range", t, [left], { op });
        continue;
      }
      const right = this.parseExpression(
        op === "**" ? prec : prec + 1);
      left = this.node(
        op === ".." || op === "..." ? "range" : "binary",
        t, [left, right], { op });
    }
    return left;
  }

  parseUnary(): RbNode {
    const t = this.peek();
    if (["!", "~", "-", "+", "not"].includes(t.value) &&
        (t.type === "op" || t.value === "not")) {
      // `not` without parens has low precedence; treat as unary
      // of the following expression for analysis purposes.
      this.next();
      if (t.value === "not" && this.at("(")) {
        const inner = this.parsePrimary();
        return this.node("unary", t, [this.parsePostfix(inner)],
          { op: "not" });
      }
      const operand = this.parseUnary();
      return this.node("unary", t, [operand], { op: t.value });
    }
    if (this.at("..") || this.at("...")) {
      const op = this.next();
      this.hints.add("beginless range (Ruby 2.6+)");
      const right = this.parseUnary();
      return this.node("range", op, [right], { op: op.value });
    }
    const primary = this.parsePrimary();
    return this.parsePostfix(primary);
  }

  parsePostfix(node: RbNode): RbNode {
    let left = node;
    for (;;) {
      const t = this.peek();
      if ((t.value === "." || t.value === "&.") &&
          t.type === "op") {
        this.next();
        if (t.value === "&.") {
          this.hints.add("safe navigation operator");
        }
        const nameTok = this.peek();
        let name: string;
        if (this.at("(")) {
          name = "call";
        } else {
          name = this.next().value;
          if (this.at("=") && this.peek(1).value === "(") {
            this.next();
            name += "=";
          }
        }
        left = this.finishCall(left, name, t,
          t.value === "&.");
        continue;
      }
      if (t.value === "::" && this.peek(1).type === "id") {
        this.next();
        const name = this.next().value;
        left = this.finishCall(left, name, t, false);
        continue;
      }
      if (t.value === "::" && this.peek(1).type === "const") {
        this.next();
        const part = this.next();
        left = {
          kind: "member", name: part.value, line: t.line,
          col: t.col, children: [left],
          extra: { constPath: true },
        };
        continue;
      }
      if (left.kind === "member" && left.extra?.constPath &&
          (this.at("(") ||
           (this.noCommand === 0 && this.isArgStart() &&
            this.peek().line === left.line &&
            this.peek().type !== "id"))) {
        // Nokogiri::XML(xml) / Foo::Bar arg — const-path call.
        const receiver = left.children[0];
        left = this.finishCall(receiver, left.name ?? "", t,
          false);
        continue;
      }
      if (t.value === "[" && t.type === "op" &&
          t.line === this.toks[Math.max(0, this.pos - 1)].line) {
        this.next();
        const args = this.parseArgList(true);
        this.eat("]");
        left = this.node("index", t, [left, ...args]);
        left = this.maybeBlock(left);
        continue;
      }
      break;
    }
    return this.maybeBlock(left);
  }

  finishCall(receiver: RbNode, name: string, t: RbToken,
             safeNav: boolean): RbNode {
    let args: RbNode[] = [];
    if (this.at("(")) {
      this.next();
      this.skipNl();
      if (!this.at(")")) args = this.parseArgList(true);
      this.skipNl();
      this.eat(")");
    } else if (this.noCommand === 0 && this.isArgStart() &&
               this.peek().line === t.line &&
               !(this.peek().value === "[" &&
                 this.peek().col === t.col + 1 + name.length)) {
      args = this.parseArgList(false);
    }
    const call = this.node("call", t, [receiver, ...args],
      { name, hasReceiver: true, safeNav, argCount: args.length });
    call.name = name;
    return this.maybeBlock(call);
  }

  maybeBlock(node: RbNode): RbNode {
    if (node.kind !== "call" && node.kind !== "index" &&
        node.kind !== "name") {
      return node;
    }
    const t = this.peek();
    if (node.kind === "name" &&
        ((t.value === "do" && t.type === "id") ||
         (t.value === "{" && t.type === "op"))) {
      const call = this.node("call",
        { type: "id", value: node.name ?? "", line: node.line,
          col: node.col },
        [], { name: node.name, hasReceiver: false, argCount: 0 });
      call.name = node.name;
      node = call;
    }
    if (t.value === "do" && t.type === "id") {
      // `while cond do ... end` is handled by parseWhile; a do
      // after a call binds as a block.
      const block = this.parseBlock("do");
      node.children.push(block);
      node.extra = { ...(node.extra ?? {}), hasBlock: true };
      return node;
    }
    if (t.value === "{" && t.type === "op" &&
        t.line === this.toks[Math.max(0, this.pos - 1)].line &&
        node.kind === "call") {
      const block = this.parseBlock("{");
      node.children.push(block);
      node.extra = { ...(node.extra ?? {}), hasBlock: true };
      return node;
    }
    return node;
  }

  parseBlock(kind: string): RbNode {
    const t = this.next(); // do or {
    const params: string[] = [];
    this.skipNl();
    if (this.eat("|")) {
      for (;;) {
        const p = this.peek();
        if (p.value === "|" || p.type === "eof") break;
        if (p.type === "id" || p.type === "const") {
          params.push(this.next().value);
          if (this.at(":")) {
            this.next();
            if (!this.at(",") && !this.at("|")) {
              this.parseExpression();
            }
          } else if (this.at("=")) {
            this.next();
            this.parseExpression();
          }
        } else if (this.at("*") || this.at("**") ||
                   this.at("&")) {
          const op = this.next().value;
          const n = this.peek();
          params.push(op +
            (n.type === "id" ? this.next().value : ""));
        } else if (this.at("(")) {
          this.next();
          const inner = this.parseParamsInner();
          params.push(...inner.params);
          this.eat(")");
        } else {
          this.next();
        }
        if (!this.eat(",")) break;
        this.skipNl();
      }
      this.eat("|");
    }
    const body = kind === "do"
      ? this.parseBody(new Set(["end"]))
      : this.parseStatements(new Set(["}"]));
    if (kind === "do") this.eat("end");
    else this.eat("}");
    const text = body.map((b) => rubyExprText(b)).join(" ");
    if (/\b_[1-9]\b/.test(text) ||
        body.some((b) => this.subtreeHasNumbered(b))) {
      this.hints.add("numbered block parameters (Ruby 2.7+)");
    }
    return this.node("block", t, body, { params });
  }
  subtreeHasNumbered(n: RbNode): boolean {
    if (n.kind === "name" && /^_[1-9]$/.test(n.name ?? "")) {
      return true;
    }
    return n.children.some((c) => this.subtreeHasNumbered(c));
  }

  isArgStart(): boolean {
    const t = this.peek();
    if (["str", "sym", "num", "regex", "cmdstr", "const",
      "ivar", "cvar", "gvar"].includes(t.type)) return true;
    if (t.value === "[" || t.value === ":" ||
        t.value === "->") return true;
    if ((t.value === "-" || t.value === "!" ||
         t.value === "~") &&
        this.peek(1).type === "num" &&
        this.peek(1).col === t.col + 1) return true;
    if (t.value === "*" || t.value === "**" || t.value === "&") {
      return true;
    }
    if (t.type === "id") {
      if (RB_KEYWORDS.has(t.value)) {
        return ["self", "nil", "true", "false"].includes(t.value);
      }
      return true;
    }
    return false;
  }

  parseArgList(inParens: boolean): RbNode[] {
    const args: RbNode[] = [];
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (t.type === "eof" || t.value === ")" || t.value === "]" ||
          t.value === "}" || (!inParens && t.type === "nl")) {
        break;
      }
      this.argDepth++;
      try { args.push(this.parseArg()); }
      finally { this.argDepth--; }
      this.skipNl();
      if (!this.eat(",")) break;
      // Trailing comma before close.
      this.skipNl();
      if (this.at(")") || this.at("]")) break;
    }
    return args;
  }

  parseArg(): RbNode {
    const t = this.peek();
    if (this.at("...")) {
      this.next();
      this.hints.add("argument forwarding (Ruby 3.0+)");
      return this.node("splat", t, [], { op: "..." });
    }
    if (this.at("**")) {
      this.next();
      if (this.at("nil")) {
        const n = this.next();
        return this.node("splat", t,
          [{ kind: "literal", name: "nil", value: "nil",
             line: n.line, col: n.col, children: [] }],
          { op: "**" });
      }
      return this.node("splat", t, [this.parseAssignOrExpr()],
        { op: "**" });
    }
    if (this.at("*") || this.at("&")) {
      const op = this.next();
      // &:symbol block-pass.
      if (op.value === "&" && this.peek().type === "sym") {
        const s = this.next();
        return this.node("splat", op,
          [{ kind: "symbol", name: s.value, line: s.line,
             col: s.col, children: [] }], { op: "&" });
      }
      if (op.value === "&" && this.at(":")) {
        this.next();
        const s = this.next();
        return this.node("splat", op,
          [{ kind: "symbol", name: s.value, line: s.line,
             col: s.col, children: [] }], { op: "&" });
      }
      return this.node("splat", op, [this.parseAssignOrExpr()],
        { op: op.value });
    }
    // Label pair: name: value (hash/kwargs), incl. shorthand.
    if ((t.type === "id" || t.type === "const") &&
        this.peek(1).value === ":" &&
        this.peek(2).value !== ":" &&
        !RB_KEYWORDS.has(t.value)) {
      // Distinguish from ternary/symbol contexts: label only
      // when followed by space-ish value start or , ) } (shorthand).
      const after = this.peek(2);
      if (after.type !== "nl" || true) {
        this.next();
        this.next(); // :
        const key: RbNode = { kind: "symbol", name: t.value,
          line: t.line, col: t.col, children: [] };
        if (this.at(",") || this.at(")") || this.at("}") ||
            this.peek().type === "nl") {
          this.hints.add("hash shorthand (Ruby 3.1+)");
          const val: RbNode = { kind: "name", name: t.value,
            line: t.line, col: t.col, children: [] };
          return this.node("pair", t, [key, val],
            { key: t.value, shorthand: true });
        }
        const val = this.parseAssignOrExpr();
        return this.node("pair", t, [key, val], { key: t.value });
      }
    }
    const expr = this.parseAssignOrExpr();
    if (this.at("=>")) {
      const op = this.next();
      const val = this.parseAssignOrExpr();
      const keyName = expr.kind === "symbol" ? expr.name :
        expr.kind === "literal" ? expr.value : rubyExprText(expr);
      return this.node("pair", op, [expr, val], { key: keyName });
    }
    return expr;
  }

  parsePrimary(): RbNode {
    const t = this.peek();
    this.depth++;
    if (this.depth > 400) {
      this.depth--;
      throw new Error("nesting too deep");
    }
    try {
      return this.parsePrimaryInner(t);
    } finally {
      this.depth--;
    }
  }

  parsePrimaryInner(t: RbToken): RbNode {
    if (t.type === "str" || t.type === "cmdstr" ||
        t.type === "regex") {
      this.next();
      const children = (t.interp?.holes ?? []).map((hole) =>
        this.parseHole(hole, t.line));
      // Adjacent string concatenation "a" "b".
      let value = t.value;
      while (this.peek().type === "str" &&
             this.peek().line === t.line) {
        const n = this.next();
        value += n.value;
        children.push(...(n.interp?.holes ?? []).map((hole) =>
          this.parseHole(hole, n.line)));
      }
      return this.node(
        t.type === "cmdstr" ? "cmdstr" :
          t.type === "regex" ? "regex" : "literal",
        t, children,
        { literalKind: t.type === "str" ? "str" : t.type,
          value, interp: !!t.interp });
    }
    if (t.type === "sym") {
      this.next();
      const children = (t.interp?.holes ?? []).map((hole) =>
        this.parseHole(hole, t.line));
      const node = this.node("symbol", t, children,
        { interp: !!t.interp });
      node.name = t.value;
      return node;
    }
    if (t.type === "num") {
      this.next();
      return this.node("literal", t, [],
        { literalKind: "num", value: t.value });
    }
    if (t.type === "ivar" || t.type === "cvar" ||
        t.type === "gvar") {
      this.next();
      const node = this.node("name", t, [], { varKind: t.type });
      node.name = t.value;
      return node;
    }
    if (t.type === "const") {
      this.next();
      const node = this.node("name", t, [], { varKind: "const" });
      node.name = t.value;
      // Const call: Foo(1) conversion, Foo::Bar handled in postfix,
      // command form Foo bar is rare — only paren calls.
      if (this.at("(")) {
        this.next();
        this.skipNl();
        const args = this.at(")") ? [] : this.parseArgList(true);
        this.skipNl();
        this.eat(")");
        const call = this.node("call", t, [node, ...args],
          { name: t.value, hasReceiver: false,
            constCall: true, argCount: args.length });
        call.name = t.value;
        return call;
      }
      return node;
    }
    if (t.value === "(") {
      this.next();
      this.skipNl();
      if (this.at(")")) {
        this.next();
        return this.node("literal", t, [],
          { literalKind: "nil", value: "nil" });
      }
      const inner = this.parseStatements(new Set([")"]));
      this.eat(")");
      return this.node("paren", t, inner);
    }
    if (t.value === "[") {
      this.next();
      this.skipNl();
      const elems = this.at("]") ? [] : this.parseArgList(true);
      this.skipNl();
      this.eat("]");
      return this.node("array", t, elems);
    }
    if (t.value === "{") {
      this.next();
      this.skipNl();
      const pairs = this.at("}") ? [] : this.parseArgList(true);
      this.skipNl();
      this.eat("}");
      return this.node("hash", t, pairs);
    }
    if (t.value === "->") {
      this.next();
      let params: string[] = [];
      if (this.at("(")) {
        const parsed = this.parseParams();
        params = parsed.params;
      }
      let body: RbNode[] = [];
      if (this.at("{")) {
        const block = this.parseBlock("{");
        body = block.children;
        if (!params.length) {
          params = (block.extra?.params as string[]) ?? [];
        }
      } else if (this.at("do")) {
        const block = this.parseBlock("do");
        body = block.children;
      }
      this.hints.add("stabby lambda");
      return this.node("lambda", t, body, { params });
    }
    if (t.value === "::") {
      // ::Const top-level constant.
      this.next();
      const part = this.next();
      const node = this.node("name", t, [],
        { varKind: "const", topLevel: true });
      node.name = part.value;
      return node;
    }
    if (t.value === ":") {
      // Symbol written with space after colon in some contexts,
      // or ternary colon reached by error — consume defensively.
      this.next();
      const part = this.peek();
      if (part.type === "id" || part.type === "const") {
        this.next();
        const node = this.node("symbol", t, []);
        node.name = part.value;
        return node;
      }
      return this.node("literal", t, [],
        { literalKind: "nil", value: "nil" });
    }
    if (t.type === "id") {
      switch (t.value) {
        case "true": case "false": case "nil": case "self":
          this.next();
          return this.node("literal", t, [],
            { literalKind: t.value, value: t.value });
        case "if": case "unless":
          return this.parseIf();
        case "case":
          return this.parseCase();
        case "begin":
          return this.parseBegin();
        case "while": case "until":
          return this.parseWhile();
        case "class": case "module":
          return this.parseClass(t.value);
        case "def":
          return this.parseDef();
        case "defined?": {
          this.next();
          const args = this.at("(")
            ? (this.next(), this.skipNl(),
               this.parseArgList(true))
            : [this.parseUnary()];
          this.eat(")");
          const call = this.node("call", t, args,
            { name: "defined?", hasReceiver: false,
              argCount: args.length });
          call.name = "defined?";
          return call;
        }
        case "super": {
          this.next();
          let args: RbNode[] = [];
          if (this.at("(")) {
            this.next();
            this.skipNl();
            args = this.at(")") ? [] : this.parseArgList(true);
            this.skipNl();
            this.eat(")");
          } else if (this.noCommand === 0 && this.isArgStart() &&
                     this.peek().line === t.line) {
            args = this.parseArgList(false);
          }
          const call = this.node("call", t, args,
            { name: "super", hasReceiver: false,
              argCount: args.length });
          call.name = "super";
          return this.maybeBlock(call);
        }
        case "yield": {
          this.next();
          let args: RbNode[] = [];
          if (this.at("(")) {
            this.next();
            this.skipNl();
            args = this.at(")") ? [] : this.parseArgList(true);
            this.skipNl();
            this.eat(")");
          } else if (this.isArgStart() &&
                     this.peek().line === t.line) {
            args = this.parseArgList(false);
          }
          return this.node("yield", t, args);
        }
        case "return": case "break": case "next":
          return this.parseStatement();
        default:
          break;
      }
      // Bare name / method call.
      this.next();
      const name = t.value;
      if (name === "require" || name === "require_relative" ||
          name === "load") {
        // Recorded after args are parsed below via call node.
      }
      if (this.at("(")) {
        this.next();
        this.skipNl();
        const args = this.at(")") ? [] : this.parseArgList(true);
        this.skipNl();
        this.eat(")");
        const call = this.node("call", t, args,
          { name, hasReceiver: false, argCount: args.length });
        call.name = name;
        if ((name === "require" || name === "require_relative") &&
            args[0]?.extra?.value) {
          this.requires.push(String(args[0].extra.value));
        }
        return call;
      }
      if (this.noCommand === 0 && this.isArgStart() &&
          this.peek().line === t.line &&
          !this.at("do") &&
          !(this.peek().value === "[" &&
            this.peek().col === t.col + name.length)) {
        // Command call without parentheses: puts x, gem 'rails'.
        // Guard: `foo = bar` never reaches here (assign handled
        // by caller after primary returns name... but command
        // detection would swallow `bar` in `x = foo bar` which
        // is genuinely foo(bar) in Ruby — correct).
        const args = this.parseArgList(false);
        const call = this.node("call", t, args,
          { name, hasReceiver: false, argCount: args.length,
            command: true });
        call.name = name;
        if ((name === "require" || name === "require_relative") &&
            args[0]?.extra?.value) {
          this.requires.push(String(args[0].extra.value));
        }
        return call;
      }
      const node = this.node("name", t, [], { varKind: "local" });
      node.name = name;
      return node;
    }
    // Unexpected token — consume and return a placeholder so the
    // parser always makes progress (error recovery).
    this.next();
    this.diagnostics.push({
      line: t.line, col: t.col,
      message: `parser recovery: unexpected '${t.value}'`,
    });
    return this.node("literal", t, [],
      { literalKind: "nil", value: "nil" });
  }

  parseHole(hole: string, line: number): RbNode {
    const padded = "\n".repeat(Math.max(0, line - 1)) + hole;
    const sub = new RubyParser(lexRuby(padded).tokens);
    sub.hints = this.hints;
    while (sub.peek().type === "nl") sub.next();
    try {
      return sub.parseAssignOrExpr();
    } catch {
      return { kind: "name", name: hole.trim().slice(0, 60),
        line, col: 1, children: [] };
    }
  }
}

export function parseRuby(code: string,
                          filename = "input.rb"): RbUnit {
  if (/\.erb$/i.test(filename)) return parseErb(code, filename);
  const lexed = lexRuby(code);
  const parser = new RubyParser(lexed.tokens);
  const program = parser.parseProgram();
  const hints = [...parser.hints];
  if (lexed.comments.some((c) =>
      /frozen_string_literal:\s*true/.test(c.text))) {
    hints.push("frozen_string_literal magic comment");
  }
  if (/\bRactor\b/.test(code)) hints.push("Ractor (Ruby 3.0+)");
  if (/\bData\.define\b/.test(code)) {
    hints.push("Data class (Ruby 3.2+)");
  }
  const unit: RbUnit = {
    filename, code,
    lines: code.split("\n"),
    program,
    requires: parser.requires,
    types: parser.types,
    functions: parser.functions,
    declarations: parser.types.length + parser.functions.length,
    diagnostics: [...lexed.diagnostics, ...parser.diagnostics],
    comments: lexed.comments,
    languageHints: hints,
    frameworks: [],
  };
  unit.frameworks = detectRubyFrameworks([unit], []);
  return unit;
}

export function parseErb(code: string,
                         filename = "view.html.erb"): RbUnit {
  const children: RbNode[] = [];
  const diagnostics: RbDiagnostic[] = [];
  const tagRe = /<%(==|=|#|-)?([\s\S]*?)-?%>/g;
  let m: RegExpExecArray | null;
  const lineAt = (idx: number) =>
    code.slice(0, idx).split("\n").length;
  while ((m = tagRe.exec(code)) !== null) {
    const marker = m[1] ?? "";
    if (marker === "#") continue;
    const line = lineAt(m.index);
    const inner = m[2];
    const padded = "\n".repeat(line - 1) + inner;
    const sub = new RubyParser(lexRuby(padded).tokens);
    try {
      if (marker === "=" || marker === "==") {
        const expr = sub.parseAssignOrExpr();
        children.push({
          kind: "erbOutput", line, col: 1, children: [expr],
          extra: { raw: marker === "==" },
        });
      } else {
        children.push(...sub.parseStatements(new Set()));
      }
    } catch (err) {
      diagnostics.push({ line, col: 1,
        message: `parser recovery: ERB tag ${String(err).slice(0, 80)}` });
    }
  }
  const program: RbNode = { kind: "program", line: 1, col: 1,
    children };
  const unit: RbUnit = {
    filename, code, lines: code.split("\n"), program,
    requires: [], types: [], functions: [],
    declarations: children.length,
    diagnostics, comments: [],
    languageHints: ["ERB template"],
    frameworks: ["Rails"],
  };
  return unit;
}

export function isRubySourceFile(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return base.endsWith(".rb") || base.endsWith(".erb") ||
    base.endsWith(".rake") || base.endsWith(".gemspec") ||
    base === "gemfile" || base === "rakefile" ||
    base === "config.ru" || base === "podfile";
}
export function isRubyManifest(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return ["gemfile", "gemfile.lock", ".ruby-version",
    ".bundle/config"].includes(base) ||
    base.endsWith(".gemspec") ||
    /(^|\/)\.bundle\/config$/i.test(name);
}
export function isRubyConfigFile(name: string): boolean {
  const lower = name.toLowerCase();
  const base = (lower.split("/").pop() ?? "");
  return base === "master.key" ||
    base === "credentials.yml.enc" ||
    base === "secrets.yml" || base === "database.yml" ||
    base === "cable.yml" || base === ".env" ||
    /(^|\/)config\/environments\/\w+\.rb$/.test(lower) ||
    /(^|\/)config\/initializers\/[^/]+\.rb$/.test(lower) ||
    /(^|\/)config\/routes\.rb$/.test(lower);
}

export function detectRubyFrameworks(
  units: RbUnit[], deps: string[] = [],
): string[] {
  const text = units.map((u) =>
    u.filename + "\n" + u.requires.join("\n") + "\n" +
    u.code.slice(0, 200000)).join("\n");
  const depText = deps.join("\n");
  const found: string[] = [];
  const has = (re: RegExp) => re.test(text) || re.test(depText);
  if (has(/ApplicationController|ActionController|Rails\.application|config\/routes|ActiveRecord::Base|ApplicationRecord/) ||
      /(^|\n)rails(\n|$)/.test(depText)) found.push("Rails");
  if (has(/Sinatra::Base|require\s+['"]sinatra['"]|class\s+\w+\s*<\s*Sinatra/)) {
    found.push("Sinatra");
  }
  if (has(/Hanami::|require\s+['"]hanami['"]/)) found.push("Hanami");
  if (has(/Grape::API|require\s+['"]grape['"]/)) found.push("Grape");
  if (has(/class\s+\w+\s*<\s*Roda\b|require\s+['"]roda['"]|plugin\s+:csrf/)) {
    found.push("Roda");
  }
  if (has(/Rack::|require\s+['"]rack['"]|config\.ru/)) {
    found.push("Rack");
  }
  if (has(/ActiveRecord|ApplicationRecord/)) {
    found.push("ActiveRecord");
  }
  if (has(/ActiveStorage|has_one_attached|has_many_attached/)) {
    found.push("ActiveStorage");
  }
  if (has(/Sidekiq|perform_async|perform_in/)) {
    found.push("Sidekiq");
  }
  if (has(/Devise|devise_for|authenticate_user!/)) {
    found.push("Devise");
  }
  if (has(/CarrierWave|mount_uploader/)) found.push("CarrierWave");
  if (has(/Shrine|Attacher/)) found.push("Shrine");
  if (has(/Faraday/)) found.push("Faraday");
  if (has(/HTTParty/)) found.push("HTTParty");
  if (has(/Nokogiri/)) found.push("Nokogiri");
  if (has(/Sequel::|DB\[/)) found.push("Sequel");
  return found;
}

export function rubyExprText(n: RbNode | undefined): string {
  if (!n) return "";
  switch (n.kind) {
    case "literal": {
      if (n.extra?.literalKind !== "str") {
        return String(n.extra?.value ?? n.value ?? "");
      }
      const holes = n.children.map((c) =>
        `#{${rubyExprText(c)}}`).join("");
      return JSON.stringify(
        String(n.extra?.value ?? "") + holes);
    }
    case "cmdstr":
      return "`" + String(n.extra?.value ?? "") +
        n.children.map((c) => `#{${rubyExprText(c)}}`).join("") +
        "`";
    case "regex":
      return "/" + String(n.extra?.value ?? "") + "/";
    case "symbol": return ":" + (n.name ?? "");
    case "name": return n.name ?? "";
    case "member":
      return `${rubyExprText(n.children[0])}::${n.name}`;
    case "call": {
      const hasRecv = !!n.extra?.hasReceiver;
      const recv = hasRecv ? rubyExprText(n.children[0]) + "." : "";
      const args = n.children
        .slice(hasRecv ? 1 : 0)
        .filter((a) => a.kind !== "block")
        .map(rubyExprText).join(", ");
      return args ? `${recv}${n.name}(${args})`
        : `${recv}${n.name}`;
    }
    case "pair":
      return `${String(n.extra?.key ?? "")}: ` +
        rubyExprText(n.children[1]);
    case "binary": case "assign": case "range":
      return `${rubyExprText(n.children[0])} ` +
        `${String(n.extra?.op ?? "")} ` +
        `${rubyExprText(n.children[1])}`;
    case "index":
      return `${rubyExprText(n.children[0])}[` +
        `${n.children.slice(1).map(rubyExprText).join(", ")}]`;
    case "unary":
      return `${String(n.extra?.op ?? "")}` +
        rubyExprText(n.children[0]);
    case "splat":
      return `${String(n.extra?.op ?? "")}` +
        rubyExprText(n.children[0]);
    case "array":
      return `[${n.children.map(rubyExprText).join(", ")}]`;
    case "hash":
      return `{${n.children.map(rubyExprText).join(", ")}}`;
    case "paren":
      return `(${n.children.map(rubyExprText).join("; ")})`;
    case "ternary":
      return `${rubyExprText(n.children[0])} ? ` +
        `${rubyExprText(n.children[1])} : ` +
        rubyExprText(n.children[2]);
    case "lambda": return "-> { ... }";
    case "block": return "{ ... }";
    case "erbOutput":
      return `<%= ${rubyExprText(n.children[0])} %>`;
    default:
      return n.name ?? n.kind;
  }
}

/* ============================ rules ============================ */
export interface RubyRuleMeta {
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
const OA10 = "OWASP A10:2021 Server-Side Request Forgery";

const RB_FIX: Record<string, LocalizedText> = {
  core: rbLs("Secret code থেকে সরিয়ে Rails credentials/ENV/secret manager-এ রাখুন এবং প্রকাশিত মান rotate করুন।",
    "Move secrets out of code into Rails credentials/ENV/a secret manager and rotate exposed values."),
  injection: rbLs("Input কখনো query/command/template string-এ জোড়া দেবেন না; bound parameter, argument array ও allowlist ব্যবহার করুন।",
    "Never interpolate input into query/command/template strings; use bound parameters, argument arrays and allowlists."),
  deserialization: rbLs("অবিশ্বস্ত data-তে Marshal/YAML.load/unsafe loader ব্যবহার করবেন না; JSON বা YAML.safe_load (permitted classes সীমিত) ব্যবহার করুন।",
    "Never use Marshal/YAML.load/unsafe loaders on untrusted data; use JSON or YAML.safe_load with limited permitted classes."),
  crypto: rbLs("আধুনিক algorithm ব্যবহার করুন: password-এ bcrypt/Argon2, hash-এ SHA-256+, encryption-এ AES-GCM/ChaCha20-Poly1305, random-এ SecureRandom।",
    "Use modern algorithms: bcrypt/Argon2 for passwords, SHA-256+ for hashing, AES-GCM/ChaCha20-Poly1305 for encryption, SecureRandom for randomness."),
  network: rbLs("HTTPS ব্যবহার করুন, TLS certificate verification চালু রাখুন এবং server-side request-এর host allowlist দিয়ে যাচাই করুন।",
    "Use HTTPS, keep TLS certificate verification on, and allowlist hosts for server-side requests."),
  auth: rbLs("প্রতিটি sensitive action-এ authentication ও authorization যাচাই করুন; token তুলনায় secure_compare ব্যবহার করুন।",
    "Verify authentication and authorization on every sensitive action; compare tokens with secure_compare."),
  session: rbLs("Session cookie-তে httponly, secure ও same_site সেট করুন; login-এর পর reset_session করুন; secret শক্তিশালী ও গোপন রাখুন।",
    "Set httponly, secure and same_site on session cookies; reset_session after login; keep secrets strong and private."),
  xss: rbLs("Output escape করুন (ERB <%= %> default); html_safe/raw শুধু sanitize করা বিশ্বস্ত HTML-এ ব্যবহার করুন।",
    "Escape output (ERB <%= %> default); use html_safe/raw only on sanitized trusted HTML."),
  filesystem: rbLs("Path normalize করে অনুমোদিত directory-র ভিতরে আছে কিনা যাচাই করুন; upload-এর নাম নিজে তৈরি করুন, extension allowlist রাখুন।",
    "Normalize paths and verify they stay inside the allowed directory; generate upload names yourself and allowlist extensions."),
  reflection: rbLs("User input দিয়ে method/class/eval চালাবেন না; allowlist mapping দিয়ে নির্দিষ্ট operation বেছে নিন।",
    "Never dispatch methods/classes/eval from user input; select operations through an allowlist mapping."),
  rails: rbLs("Strong Parameters (require/permit), scoped query (current_user দিয়ে), authorize ও bound parameter ব্যবহার করুন।",
    "Use Strong Parameters (require/permit), scoped queries (through current_user), authorization checks and bound parameters."),
  "rails-config": rbLs("Production config কঠোর রাখুন: force_ssl, secret credentials-এ, CORS সীমিত origin, filter_parameters-এ sensitive field।",
    "Harden production config: force_ssl, secrets in credentials, limited CORS origins, sensitive fields in filter_parameters."),
  upload: rbLs("Upload-এ content-type/extension allowlist, size limit ও private storage ব্যবহার করুন; সরাসরি public URL দেবেন না।",
    "Allowlist upload content types/extensions, enforce size limits, use private storage and avoid direct public URLs."),
  framework: rbLs("Framework-এর নিরাপদ default চালু রাখুন: session secret শক্তিশালী, CSRF protection, escape_html ও parameter validation।",
    "Keep framework secure defaults on: strong session secret, CSRF protection, escape_html and parameter validation."),
  dependency: rbLs("Gem version pin করুন, Gemfile.lock রাখুন, বিশ্বস্ত source (rubygems.org) ব্যবহার করুন এবং advisory অনুযায়ী update করুন।",
    "Pin gem versions, keep Gemfile.lock, use trusted sources (rubygems.org) and update per advisories."),
  config: rbLs("Configuration-এ secret/debug/অতিরিক্ত ক্ষমতা রাখবেন না; environment অনুযায়ী কঠোর setting ব্যবহার করুন।",
    "Keep secrets/debug/excess privilege out of configuration; use strict per-environment settings."),
  logging: rbLs("Password/token/secret কখনো log করবেন না; Rails filter_parameters দিয়ে sensitive field ঢাকুন।",
    "Never log passwords/tokens/secrets; mask sensitive fields with Rails filter_parameters."),
  process: rbLs("Shell ছাড়া argument array দিয়ে process চালান; input allowlist দিয়ে যাচাই করুন।",
    "Run processes with argument arrays instead of a shell; validate input with an allowlist."),
};
const RB_OWASP: Record<string, string> = {
  core: OA02, injection: OA03, deserialization: OA08,
  crypto: OA02, network: OA10, auth: OA07, session: OA07,
  xss: OA03, filesystem: OA01, reflection: OA03, rails: OA01,
  "rails-config": OA05, upload: OA04, framework: OA05,
  dependency: OA06, config: OA05, logging: OA09, process: OA03,
};

type RbRuleRow = [string, string, Severity, string, string, string];
const RUBY_RULE_ROWS: RbRuleRow[] = [
  ["SRC-001", "core", "HIGH", "CWE-798",
    "Hardcoded secret in Ruby source (value redacted)",
    "Ruby source-এ hardcoded secret (মান লুকানো)"],
  ["SRC-002", "core", "CRITICAL", "CWE-798",
    "Private key / cloud key material in Ruby source (redacted)",
    "Ruby source-এ private/cloud key (লুকানো)"],
  ["SRC-013", "crypto", "MEDIUM", "CWE-327",
    "MD5/SHA1 hash usage (Digest::MD5/SHA1)",
    "MD5/SHA1 hash ব্যবহার (Digest::MD5/SHA1)"],
  ["SRC-034", "network", "HIGH", "CWE-295",
    "TLS certificate verification disabled (VERIFY_NONE)",
    "TLS certificate verification বন্ধ (VERIFY_NONE)"],
  ["SRC-100", "reflection", "HIGH", "CWE-95",
    "Ruby eval / instance_eval with a string",
    "String দিয়ে Ruby eval / instance_eval"],
  ["SRC-101", "process", "HIGH", "CWE-78",
    "Shell command interpolation (system/exec/backticks with #{})",
    "Shell command-এ interpolation (system/exec/backtick-এ #{})"],
  ["SRC-102", "injection", "HIGH", "CWE-89",
    "ActiveRecord SQL interpolation in where/find_by_sql",
    "where/find_by_sql-এ ActiveRecord SQL interpolation"],
  ["SRC-103", "deserialization", "HIGH", "CWE-502",
    "Marshal.load / YAML.load unsafe deserialization",
    "Marshal.load / YAML.load unsafe deserialization"],
  ["SRC-104", "xss", "MEDIUM", "CWE-79",
    "html_safe / raw unescaped HTML output",
    "html_safe / raw দিয়ে escape ছাড়া HTML output"],
  ["SRC-105", "network", "HIGH", "CWE-918",
    "open / URI.open of a user-controlled URL (SSRF)",
    "User-নিয়ন্ত্রিত URL open / URI.open (SSRF)"],
  ["RB-101", "deserialization", "HIGH", "CWE-502",
    "Unsafe JSON/Oj deserialization (JSON.load, Oj.load object mode)",
    "Unsafe JSON/Oj deserialization (JSON.load, Oj.load object mode)"],
  ["RB-102", "reflection", "HIGH", "CWE-470",
    "constantize on user-controlled class name",
    "User-নিয়ন্ত্রিত class name-এ constantize"],
  ["RB-103", "reflection", "HIGH", "CWE-470",
    "send/public_send/__send__ with user-controlled method name",
    "User-নিয়ন্ত্রিত method name দিয়ে send/public_send/__send__"],
  ["RB-104", "reflection", "HIGH", "CWE-470",
    "const_get with user-controlled constant name",
    "User-নিয়ন্ত্রিত constant name দিয়ে const_get"],
  ["RB-105", "reflection", "MEDIUM", "CWE-470",
    "instance_variable_set/class_variable_set with user-controlled name",
    "User-নিয়ন্ত্রিত নামে instance_variable_set/class_variable_set"],
  ["RB-106", "injection", "HIGH", "CWE-1336",
    "ERB.new with user-controlled template (template injection)",
    "User-নিয়ন্ত্রিত template দিয়ে ERB.new (template injection)"],
  ["RB-107", "injection", "HIGH", "CWE-1336",
    "render inline: with user-controlled template string",
    "User-নিয়ন্ত্রিত template string দিয়ে render inline:"],
  ["RB-108", "filesystem", "HIGH", "CWE-22",
    "File read with user-controlled path (path traversal)",
    "User-নিয়ন্ত্রিত path দিয়ে file পড়া (path traversal)"],
  ["RB-109", "filesystem", "HIGH", "CWE-73",
    "File write/delete/rename with user-controlled path",
    "User-নিয়ন্ত্রিত path দিয়ে file লেখা/মোছা/rename"],
  ["RB-110", "filesystem", "MEDIUM", "CWE-732",
    "World-writable file permissions (chmod 0777)",
    "সবার জন্য লেখার permission (chmod 0777)"],
  ["RB-111", "filesystem", "MEDIUM", "CWE-732",
    "File.umask(0) removes default permission protection",
    "File.umask(0) default permission সুরক্ষা তুলে দেয়"],
  ["RB-112", "network", "HIGH", "CWE-918",
    "HTTP client request to user-controlled URL (SSRF)",
    "User-নিয়ন্ত্রিত URL-এ HTTP client request (SSRF)"],
  ["RB-113", "network", "MEDIUM", "CWE-601",
    "Open redirect via user-controlled Location header",
    "User-নিয়ন্ত্রিত Location header দিয়ে open redirect"],
  ["RB-114", "xss", "HIGH", "CWE-79",
    "link_to/content_tag with javascript: or user-controlled href",
    "javascript: বা user-নিয়ন্ত্রিত href দিয়ে link_to/content_tag"],
  ["RB-115", "injection", "HIGH", "CWE-611",
    "XML external entities enabled (Nokogiri NOENT/DTDLOAD, REXML)",
    "XML external entity চালু (Nokogiri NOENT/DTDLOAD, REXML)"],
  ["RB-116", "crypto", "HIGH", "CWE-327",
    "Weak cipher (DES/RC4/ECB mode) in OpenSSL::Cipher",
    "দুর্বল cipher (DES/RC4/ECB mode) OpenSSL::Cipher-এ"],
  ["RB-117", "crypto", "HIGH", "CWE-329",
    "Static IV/salt literal assigned to cipher",
    "Cipher-এ static IV/salt literal বসানো"],
  ["RB-118", "crypto", "HIGH", "CWE-916",
    "Fast hash (SHA-256) used for password hashing",
    "Password hashing-এ fast hash (SHA-256) ব্যবহার"],
  ["RB-119", "crypto", "MEDIUM", "CWE-338",
    "Weak randomness (rand/Kernel.rand) for token/security value",
    "Token/security মানে দুর্বল randomness (rand/Kernel.rand)"],
  ["RB-120", "crypto", "HIGH", "CWE-321",
    "Hardcoded encryption key assigned to cipher",
    "Cipher-এ hardcoded encryption key বসানো"],
  ["RB-121", "crypto", "MEDIUM", "CWE-347",
    "Signature/HMAC compared with == instead of secure_compare",
    "secure_compare-এর বদলে == দিয়ে signature/HMAC তুলনা"],
  ["RB-122", "auth", "MEDIUM", "CWE-208",
    "Token compared with == (timing attack); use secure_compare",
    "== দিয়ে token তুলনা (timing attack); secure_compare ব্যবহার করুন"],
  ["RB-123", "logging", "MEDIUM", "CWE-532",
    "Sensitive data (password/token/secret) written to log/output",
    "Sensitive data (password/token/secret) log/output-এ লেখা"],
  ["RB-124", "network", "MEDIUM", "CWE-319",
    "Cleartext http:// URL for a non-local host",
    "Non-local host-এর জন্য cleartext http:// URL"],
  ["RB-125", "network", "HIGH", "CWE-295",
    "TLS verification disabled in HTTP client options (verify: false)",
    "HTTP client option-এ TLS verification বন্ধ (verify: false)"],
  ["RB-126", "process", "HIGH", "CWE-78",
    "Process.spawn with user-controlled shell string",
    "User-নিয়ন্ত্রিত shell string দিয়ে Process.spawn"],
  ["RB-127", "process", "HIGH", "CWE-78",
    "Open3 shell command with user-controlled string",
    "User-নিয়ন্ত্রিত string দিয়ে Open3 shell command"],
  ["RB-128", "process", "HIGH", "CWE-78",
    "system/exec/Kernel.system with user-controlled command string",
    "User-নিয়ন্ত্রিত command string দিয়ে system/exec/Kernel.system"],
  ["RB-129", "reflection", "HIGH", "CWE-95",
    "class_eval/module_eval with a string (code injection surface)",
    "String দিয়ে class_eval/module_eval (code injection surface)"],
  ["RB-130", "reflection", "HIGH", "CWE-426",
    "require/load with user-controlled path (dynamic code loading)",
    "User-নিয়ন্ত্রিত path দিয়ে require/load (dynamic code loading)"],
  ["RB-131", "injection", "MEDIUM", "CWE-1333",
    "Regexp.new built from user input (ReDoS / regex injection)",
    "User input দিয়ে Regexp.new (ReDoS / regex injection)"],
  ["RB-132", "session", "HIGH", "CWE-798",
    "Hardcoded or short session cookie secret",
    "Hardcoded বা ছোট session cookie secret"],
  ["RB-133", "auth", "HIGH", "CWE-256",
    "Plaintext password comparison (stored password == input)",
    "Plaintext password তুলনা (সংরক্ষিত password == input)"],
  ["RB-134", "auth", "CRITICAL", "CWE-347",
    "JWT decoded without signature verification (verify false / alg none)",
    "Signature verification ছাড়া JWT decode (verify false / alg none)"],
  ["RB-135", "session", "MEDIUM", "CWE-1004",
    "Cookie set with httponly: false or secure: false",
    "httponly: false বা secure: false দিয়ে cookie সেট"],
  ["RB-136", "filesystem", "HIGH", "CWE-22",
    "Uploaded file original_filename used in a filesystem path",
    "Filesystem path-এ uploaded file-এর original_filename ব্যবহার"],
  ["RB-137", "filesystem", "MEDIUM", "CWE-377",
    "Predictable temporary file path under /tmp",
    "/tmp-এর নিচে অনুমানযোগ্য temporary file path"],
  ["RB-138", "config", "LOW", "CWE-396",
    "Broad rescue Exception swallows interrupts/system errors",
    "Broad rescue Exception interrupt/system error গিলে ফেলে"],
  ["RB-139", "crypto", "MEDIUM", "CWE-338",
    "SecureRandom output too short for a token (hex/bytes < 16)",
    "Token-এর জন্য SecureRandom output খুব ছোট (hex/bytes < 16)"],
  ["RB-140", "crypto", "MEDIUM", "CWE-311",
    "Base64 encoding treated as protection for password/secret",
    "Password/secret-এর সুরক্ষা হিসেবে Base64 encoding"],
  ["RB-141", "crypto", "HIGH", "CWE-326",
    "RSA key size below 2048 bits",
    "RSA key size 2048 bit-এর নিচে"],
  ["RB-142", "core", "HIGH", "CWE-798",
    "Credentials embedded in a URL literal (user:pass@host)",
    "URL literal-এ credentials বসানো (user:pass@host)"],
  ["RB-143", "config", "MEDIUM", "CWE-942",
    "Rack::Cors allows any origin (origins '*')",
    "Rack::Cors সব origin অনুমোদন করে (origins '*')"],
  ["RB-144", "config", "MEDIUM", "CWE-79",
    "Content Security Policy allows unsafe-inline scripts",
    "Content Security Policy unsafe-inline script অনুমোদন করে"],
  ["RB-145", "config", "LOW", "CWE-489",
    "Interactive debugger left in code (binding.pry/byebug/debugger)",
    "Code-এ interactive debugger রয়ে গেছে (binding.pry/byebug/debugger)"],
  ["RB-146", "core", "HIGH", "CWE-798",
    "Hardcoded fallback secret for ENV lookup",
    "ENV lookup-এর জন্য hardcoded fallback secret"],
  ["RB-147", "auth", "MEDIUM", "CWE-362",
    "Mutable class/global variable holds auth/session state (thread-unsafe)",
    "Mutable class/global variable-এ auth/session state (thread-unsafe)"],
  ["RB-148", "network", "HIGH", "CWE-295",
    "TLS hostname verification disabled (verify_hostname: false)",
    "TLS hostname verification বন্ধ (verify_hostname: false)"],
  ["RB-149", "crypto", "MEDIUM", "CWE-916",
    "BCrypt cost factor set too low (< 10)",
    "BCrypt cost factor খুব কম সেট করা (< 10)"],
  ["RB-150", "crypto", "MEDIUM", "CWE-916",
    "PBKDF2 iteration count too low (< 100000)",
    "PBKDF2 iteration সংখ্যা খুব কম (< 100000)"],
  ["RB-151", "framework", "HIGH", "CWE-798",
    "Sinatra session secret hardcoded / sessions without secret",
    "Sinatra session secret hardcoded / secret ছাড়া session"],
  ["RB-152", "framework", "HIGH", "CWE-79",
    "Sinatra ERB escape_html disabled",
    "Sinatra ERB escape_html বন্ধ"],
  ["RB-153", "framework", "MEDIUM", "CWE-359",
    "Grape entity exposes sensitive field / endpoint without param validation",
    "Grape entity sensitive field প্রকাশ করে / param validation ছাড়া endpoint"],
  ["RB-154", "framework", "MEDIUM", "CWE-352",
    "Roda app handles POST without csrf plugin / r.redirect to user input",
    "csrf plugin ছাড়া Roda app-এ POST / user input-এ r.redirect"],
  ["RB-155", "framework", "MEDIUM", "CWE-22",
    "Rack::Static serves a broad root (path exposure surface)",
    "Rack::Static বিস্তৃত root serve করে (path exposure surface)"],
  ["RB-156", "framework", "MEDIUM", "CWE-20",
    "Hanami action reads params without a params validation block",
    "Params validation block ছাড়া Hanami action params পড়ে"],
  ["RAILS-201", "rails", "CRITICAL", "CWE-915",
    "params.permit! allows mass assignment of every attribute",
    "params.permit! সব attribute-এর mass assignment অনুমোদন করে"],
  ["RAILS-202", "rails", "HIGH", "CWE-915",
    "Strong Parameters permit sensitive attribute (admin/role/…)",
    "Strong Parameters sensitive attribute permit করে (admin/role/…)"],
  ["RAILS-203", "rails", "HIGH", "CWE-915",
    "Mass assignment from params without Strong Parameters permit",
    "Strong Parameters permit ছাড়া params থেকে mass assignment"],
  ["RAILS-204", "injection", "HIGH", "CWE-89",
    "order() with user-controlled column/direction (SQL injection)",
    "User-নিয়ন্ত্রিত column/direction দিয়ে order() (SQL injection)"],
  ["RAILS-205", "injection", "HIGH", "CWE-89",
    "Arel.sql with interpolation/user input bypasses sanitization",
    "Interpolation/user input দিয়ে Arel.sql sanitization এড়ায়"],
  ["RAILS-206", "injection", "HIGH", "CWE-89",
    "Raw SQL execution with interpolation (connection.execute/select_all/update_all/delete_all)",
    "Interpolation দিয়ে raw SQL execution (connection.execute/select_all/update_all/delete_all)"],
  ["RAILS-207", "rails", "HIGH", "CWE-352",
    "CSRF protection skipped (skip_before_action verify_authenticity_token)",
    "CSRF protection skip করা (skip_before_action verify_authenticity_token)"],
  ["RAILS-208", "rails", "MEDIUM", "CWE-352",
    "protect_from_forgery weakened (null_session) or absent in ApplicationController",
    "protect_from_forgery দুর্বল (null_session) বা ApplicationController-এ অনুপস্থিত"],
  ["RAILS-209", "auth", "MEDIUM", "CWE-862",
    "Controller actions without visible authentication (manual review)",
    "দৃশ্যমান authentication ছাড়া controller action (manual review)"],
  ["RAILS-210", "network", "MEDIUM", "CWE-601",
    "redirect_to user-controlled URL / allow_other_host: true",
    "User-নিয়ন্ত্রিত URL-এ redirect_to / allow_other_host: true"],
  ["RAILS-211", "xss", "HIGH", "CWE-79",
    "render html: with user-controlled/unescaped content",
    "User-নিয়ন্ত্রিত/escape-ছাড়া content দিয়ে render html:"],
  ["RAILS-212", "upload", "MEDIUM", "CWE-359",
    "Active Storage blob exposed via public URL / signed_id from params",
    "Public URL / params-এর signed_id দিয়ে Active Storage blob প্রকাশ"],
  ["RAILS-213", "upload", "MEDIUM", "CWE-434",
    "has_one_attached/has_many_attached without content-type validation (manual review)",
    "Content-type validation ছাড়া has_one_attached/has_many_attached (manual review)"],
  ["RAILS-214", "core", "CRITICAL", "CWE-798",
    "secret_key_base hardcoded in config/secrets.yml",
    "Config/secrets.yml-এ secret_key_base hardcoded"],
  ["RAILS-215", "core", "CRITICAL", "CWE-798",
    "Rails master.key supplied/committed — decrypts all credentials",
    "Rails master.key সরবরাহ/committed — সব credentials decrypt করে"],
  ["RAILS-216", "core", "HIGH", "CWE-798",
    "Database password hardcoded in database.yml (value redacted)",
    "database.yml-এ database password hardcoded (মান লুকানো)"],
  ["RAILS-217", "rails-config", "HIGH", "CWE-319",
    "config.force_ssl disabled in production environment",
    "Production environment-এ config.force_ssl বন্ধ"],
  ["RAILS-218", "session", "MEDIUM", "CWE-614",
    "Session cookie store with secure/httponly disabled or same_site: :none",
    "Secure/httponly বন্ধ বা same_site: :none দিয়ে session cookie store"],
  ["RAILS-219", "rails-config", "HIGH", "CWE-942",
    "CORS allows any origin together with credentials",
    "Credentials-সহ CORS সব origin অনুমোদন করে"],
  ["RAILS-220", "logging", "MEDIUM", "CWE-532",
    "filter_parameters does not cover password/token (initializer supplied)",
    "filter_parameters password/token ঢাকে না (initializer সরবরাহ করা)"],
  ["RAILS-221", "rails", "MEDIUM", "CWE-359",
    "Sensitive argument passed to background job (Sidekiq perform_async)",
    "Background job-এ sensitive argument পাঠানো (Sidekiq perform_async)"],
  ["RAILS-222", "reflection", "HIGH", "CWE-470",
    "Background job class/perform resolved from user input (constantize)",
    "User input থেকে background job class/perform নির্ধারণ (constantize)"],
  ["RAILS-223", "rails", "MEDIUM", "CWE-359",
    "API renders model/sensitive fields (password_digest/token) as JSON",
    "API model/sensitive field (password_digest/token) JSON হিসেবে render করে"],
  ["RAILS-224", "rails-config", "MEDIUM", "CWE-862",
    "Route matches all HTTP verbs (match via: :all)",
    "Route সব HTTP verb match করে (match via: :all)"],
  ["RAILS-225", "rails-config", "LOW", "CWE-862",
    "Wildcard route catches arbitrary paths (manual review)",
    "Wildcard route যেকোনো path ধরে (manual review)"],
  ["RAILS-226", "auth", "MEDIUM", "CWE-862",
    "Admin namespace routes without an authenticate constraint (manual review)",
    "Authenticate constraint ছাড়া admin namespace route (manual review)"],
  ["RAILS-227", "auth", "MEDIUM", "CWE-916",
    "Model references password_digest without has_secure_password (manual review)",
    "has_secure_password ছাড়া model-এ password_digest (manual review)"],
  ["RAILS-228", "rails", "MEDIUM", "CWE-352",
    "Devise sign-out via GET (CSRF logout)",
    "GET দিয়ে Devise sign-out (CSRF logout)"],
  ["RAILS-229", "core", "HIGH", "CWE-321",
    "Active Record encryption key hardcoded in config",
    "Config-এ Active Record encryption key hardcoded"],
  ["RAILS-230", "rails-config", "MEDIUM", "CWE-942",
    "Host authorization disabled (config.hosts cleared / '*')",
    "Host authorization বন্ধ (config.hosts clear / '*')"],
  ["RAILS-231", "rails-config", "LOW", "CWE-489",
    "Production eager_load/cache_classes disabled (development-like config)",
    "Production-এ eager_load/cache_classes বন্ধ (development-জাতীয় config)"],
  ["RAILS-232", "filesystem", "HIGH", "CWE-22",
    "send_file/send_data with user-controlled path/filename",
    "User-নিয়ন্ত্রিত path/filename দিয়ে send_file/send_data"],
  ["RAILS-233", "xss", "MEDIUM", "CWE-79",
    "link_to with user-controlled href in view/helper",
    "View/helper-এ user-নিয়ন্ত্রিত href দিয়ে link_to"],
  ["RAILS-234", "rails", "HIGH", "CWE-352",
    "Form rendered with authenticity_token: false",
    "authenticity_token: false দিয়ে form render"],
  ["RAILS-235", "session", "MEDIUM", "CWE-922",
    "Sensitive token stored in permanent cookie",
    "Permanent cookie-তে sensitive token সংরক্ষণ"],
  ["RAILS-236", "session", "MEDIUM", "CWE-384",
    "Login sets session without reset_session (session fixation, manual review)",
    "reset_session ছাড়া login session সেট করে (session fixation, manual review)"],
  ["RAILS-237", "auth", "MEDIUM", "CWE-862",
    "Record found by params id without authorization/owner scope (IDOR, manual review)",
    "Authorization/owner scope ছাড়া params id দিয়ে record খোঁজা (IDOR, manual review)"],
  ["RAILS-238", "injection", "HIGH", "CWE-89",
    "default_scope/scope with interpolated raw SQL",
    "Interpolated raw SQL দিয়ে default_scope/scope"],
  ["RAILS-239", "injection", "HIGH", "CWE-89",
    "where() given user-controlled hash/keys (query manipulation)",
    "where()-এ user-নিয়ন্ত্রিত hash/key (query manipulation)"],
  ["RAILS-240", "xss", "HIGH", "CWE-79",
    "sanitize() allowlist includes script/event-handler content",
    "sanitize() allowlist-এ script/event-handler content আছে"],
  ["GEM-301", "dependency", "MEDIUM", "CWE-494",
    "Git gem dependency not pinned to a commit/tag (branch or no ref)",
    "Git gem dependency commit/tag-এ pin করা নয় (branch বা ref নেই)"],
  ["GEM-302", "dependency", "LOW", "CWE-494",
    "Path gem dependency (local provenance, observation)",
    "Path gem dependency (local provenance, observation)"],
  ["GEM-303", "dependency", "MEDIUM", "CWE-494",
    "Gem source is not rubygems.org (custom source provenance)",
    "Gem source rubygems.org নয় (custom source provenance)"],
  ["GEM-304", "dependency", "MEDIUM", "CWE-1104",
    "Gem declared without a version constraint",
    "Version constraint ছাড়া gem ঘোষণা"],
  ["GEM-305", "dependency", "LOW", "CWE-1104",
    "Open-ended gem version constraint (>= without upper bound)",
    "Open-ended gem version constraint (upper bound ছাড়া >=)"],
  ["GEM-306", "dependency", "LOW", "CWE-1104",
    "Gemfile supplied without Gemfile.lock (resolution not reproducible)",
    "Gemfile.lock ছাড়া Gemfile সরবরাহ (resolution reproducible নয়)"],
  ["GEM-307", "dependency", "MEDIUM", "CWE-494",
    "Gemfile.lock GIT revision missing or not a full commit SHA",
    "Gemfile.lock GIT revision অনুপস্থিত বা পূর্ণ commit SHA নয়"],
  ["GEM-308", "dependency", "LOW", "CWE-494",
    "Gemspec declares native extensions (build-time code, observation)",
    "Gemspec native extension ঘোষণা করে (build-time code, observation)"],
  ["GEM-309", "dependency", "MEDIUM", "CWE-1104",
    "Ruby version is end-of-life (< 3.1) in .ruby-version/Gemfile",
    ".ruby-version/Gemfile-এ Ruby version end-of-life (< 3.1)"],
  ["GEM-310", "dependency", "HIGH", "CWE-798",
    ".bundle/config contains credentials or cleartext mirror (redacted)",
    ".bundle/config-এ credentials বা cleartext mirror (লুকানো)"],
  ["GEM-311", "dependency", "MEDIUM", "CWE-427",
    "Multiple gem sources with unscoped gems (dependency confusion surface)",
    "Unscoped gem-সহ একাধিক gem source (dependency confusion surface)"],
  ["GEM-312", "dependency", "HIGH", "CWE-1035",
    "Gem version matches imported advisory intel (OSV/NVD/GitHub Advisory)",
    "Gem version imported advisory intel-এর সাথে মেলে (OSV/NVD/GitHub Advisory)"],
  ["GEM-313", "dependency", "LOW", "CWE-1104",
    "Gem outdated versus imported latest-version intel",
    "Imported latest-version intel অনুযায়ী gem outdated"],
  ["GEM-314", "dependency", "LOW", "CWE-1104",
    "Gemspec dependency without bounded version constraint",
    "Bounded version constraint ছাড়া gemspec dependency"],
  ["GEM-315", "dependency", "LOW", "CWE-1104",
    "No Ruby version declared (Gemfile ruby directive / .ruby-version absent)",
    "Ruby version ঘোষণা নেই (Gemfile ruby directive / .ruby-version অনুপস্থিত)"],
  ["GEM-316", "dependency", "LOW", "CWE-494",
    "Gemfile.lock has no CHECKSUMS section (observation)",
    "Gemfile.lock-এ CHECKSUMS section নেই (observation)"],
  ["GEM-317", "dependency", "LOW", "CWE-1104",
    "Gemspec does not declare required_ruby_version (observation)",
    "Gemspec required_ruby_version ঘোষণা করে না (observation)"],
  ["GEM-318", "dependency", "HIGH", "CWE-319",
    "Gem fetched over cleartext http (git/source URL)",
    "Cleartext http দিয়ে gem আনা (git/source URL)"],
  ["GEM-319", "dependency", "LOW", "CWE-1104",
    "Pre-release gem version constraint (alpha/beta/rc/dev)",
    "Pre-release gem version constraint (alpha/beta/rc/dev)"],
  ["GEM-320", "dependency", "MEDIUM", "CWE-494",
    "eval_gemfile dynamically loads another Gemfile (observation)",
    "eval_gemfile dynamically আরেকটি Gemfile load করে (observation)"],
];

function rbRule(row: RbRuleRow): RubyRuleMeta {
  const [id, category, severity, cwe, en, bn] = row;
  return {
    id,
    name: rbLs(bn, en),
    description: rbLs(bn, en),
    severity, cwe,
    owasp: RB_OWASP[category] ?? OA04,
    category,
    remediation: RB_FIX[category] ?? RB_FIX.config,
    falsePositives:
      "Evidence-based: taint/constant/config context is required; " +
      "absence findings are POTENTIAL/manual-review and safe APIs " +
      "(bound parameters, safe_load, SecureRandom, Strong " +
      "Parameters, escaped ERB output) are recognized.",
    evidenceRequirement:
      "File, line, column, redacted source evidence and, for " +
      "taint rules, the proven source-to-sink path.",
    references:
      "OWASP Ruby on Rails Cheat Sheet; Rails Security Guide; " +
      "Ruby security documentation; OSV/NVD/GitHub Advisory " +
      "data (imported intel only).",
    version: RUBY_RULE_VERSION,
  };
}
export const RUBY_RULES: RubyRuleMeta[] = RUBY_RULE_ROWS.map(rbRule);
export const RUBY_RULE_MAP =
  new Map(RUBY_RULES.map((r) => [r.id, r]));

/* ============================ analyzer ============================ */
export type RubyClassification =
  "CONFIRMED" | "POTENTIAL" | "OBSERVATION";
export interface RubyIntelEntry {
  package: string;
  affected?: string;
  id?: string;
  title?: string;
  severity?: Severity;
  source?: string;
  published?: string;
  fixedVersion?: string;
  latestVersion?: string;
}
export interface RubyCustomRule {
  id: string; name?: string; severity?: Severity; cwe?: string;
  pattern: string; message?: string;
}
export interface RubyOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: RubyCustomRule[];
  intel?: RubyIntelEntry[];
  deps?: string[];
  suppressions?: { ruleId: string; file?: string; line?: number;
    justification: string }[];
  shouldCancel?: () => boolean;
}
export interface RubyFileInput { filename: string; code: string }

interface ValInfo {
  tainted?: string;
  constStr?: string;
  constNum?: number;
  dynamic?: boolean;
  sanitized?: boolean;
  numeric?: boolean;
  secret?: boolean;
  weakRandom?: boolean;
  interpTainted?: boolean;
  fromParams?: boolean;
  uploadedName?: boolean;
}
type Env = Map<string, ValInfo>;
interface MethodSummary {
  name: string;
  returnsParamTaint: Set<number>;
  returnsSourceTaint: boolean;
  sinkParams: { index: number; ruleId: string; line: number;
    file: string }[];
}
const RB_SECRET_NAME =
  /pass(word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|credential|server[_-]?key|master[_-]?key/i;
const RB_PLACEHOLDER =
  /^(example|test|dummy|sample|changeme|placeholder|your[-_ ]|xxx+|\*+|redacted|none|null|todo|development|localhost|insert|replace|env\[|rails\.application)/i;
const RB_KEY_MATERIAL =
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/;
const RB_SQL_TEXT =
  /\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|CREATE\s+TABLE)\b/i;
const RB_SENSITIVE_ATTR =
  /^(admin|is_admin|role|roles|superuser|is_superuser|account_id|user_id|owner_id|confirmed_at|approved|verified|balance|credit|permission|permissions)$/i;

interface RbCtx {
  unit: RbUnit;
  funcName: string;
  enclosingType: string;
  superClass: string;
  params: string[];
  returnVals: ValInfo[];
  summaryMode: boolean;
  summary?: MethodSummary;
  inRescue: boolean;
}

function rbCalleeName(n: RbNode | undefined): string {
  if (!n) return "";
  if (n.kind === "call") return n.name ?? "";
  if (n.kind === "name") return n.name ?? "";
  if (n.kind === "member") return n.name ?? "";
  return "";
}
function rbReceiver(n: RbNode): RbNode | undefined {
  return n.extra?.hasReceiver ? n.children[0] : undefined;
}
function rbArgs(n: RbNode): RbNode[] {
  const start = n.extra?.hasReceiver ? 1 : 0;
  return n.children.slice(start)
    .filter((c) => c.kind !== "block");
}
function rbBlock(n: RbNode): RbNode | undefined {
  return n.children.find((c) => c.kind === "block");
}
function rbPairValue(n: RbNode, key: string): RbNode | undefined {
  for (const a of rbArgs(n)) {
    if (a.kind === "pair" && a.extra?.key === key) {
      return a.children[1];
    }
    if (a.kind === "hash") {
      for (const p of a.children) {
        if (p.kind === "pair" && p.extra?.key === key) {
          return p.children[1];
        }
      }
    }
  }
  return undefined;
}
function rbHashPairs(n: RbNode | undefined): RbNode[] {
  if (!n) return [];
  if (n.kind === "hash") return n.children;
  if (n.kind === "pair") return [n];
  return [];
}
function rbSubtreeHas(n: RbNode,
                      pred: (n: RbNode) => boolean): boolean {
  if (pred(n)) return true;
  return n.children.some((c) => rbSubtreeHas(c, pred));
}
function rbIsSensitiveName(name: string): boolean {
  return RB_SECRET_NAME.test(name) ||
    /(^|_)token(_|$)|token$|password|passwd|otp/i.test(name);
}

interface RbClassInfo {
  name: string; superClass: string; unit: RbUnit; node: RbNode;
  methods: RbNode[]; classCalls: RbNode[]; text: string;
}

class RubyAnalyzer {
  specs: FindingSpec[] = [];
  units: RbUnit[];
  options: RubyOptions;
  frameworks: string[];
  summaries = new Map<string, MethodSummary>();
  classes: RbClassInfo[] = [];
  appControllerAuth = false;
  depth = 0;

  constructor(units: RbUnit[], options: RubyOptions,
              frameworks: string[]) {
    this.units = units;
    this.options = options;
    this.frameworks = frameworks;
    for (const unit of units) {
      for (const type of unit.types) {
        const header = Number(type.extra?.headerCount ?? 1);
        const superNode = header > 1 ? type.children[1] : undefined;
        const info: RbClassInfo = {
          name: type.name ?? "",
          superClass: superNode ? rubyExprText(superNode) : "",
          unit, node: type,
          methods: type.children.filter((c) => c.kind === "method"),
          classCalls: type.children.filter((c) => c.kind === "call"),
          text: unit.lines.slice(type.line - 1,
            type.line + 400).join("\n"),
        };
        this.classes.push(info);
        if (info.name === "ApplicationController" &&
            /before_action\s+:(authenticate|require_login|authorize)/.test(unit.code)) {
          this.appControllerAuth = true;
        }
      }
    }
  }

  emit(ruleId: string, ctx: RbCtx, node: RbNode,
       classification: RubyClassification, confidence: number,
       note: string, trace?: string): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly &&
        !this.options.enabledOnly.includes(ruleId)) return;
    if (ctx.summaryMode) {
      const m = (trace ?? note).match(/param:(\d+)/);
      if (m && ctx.summary) {
        ctx.summary.sinkParams.push({
          index: Number(m[1]), ruleId, line: node.line,
          file: ctx.unit.filename,
        });
      }
      return;
    }
    const suppressed = this.options.suppressions?.some((s) =>
      s.ruleId === ruleId &&
      (!s.file || s.file === ctx.unit.filename) &&
      (s.line === undefined || s.line === node.line));
    if (suppressed) return;
    const meta = RUBY_RULE_MAP.get(ruleId);
    if (!meta) return;
    const lineText =
      (ctx.unit.lines[node.line - 1] ?? "").trim();
    const evidence = redact(
      lineText || rubyExprText(node)).slice(0, 300);
    const traceText = trace
      ? ` Source-to-sink: ${trace} -> line ${node.line}.` : "";
    const traceBn = trace
      ? ` Source-to-sink: ${trace} -> লাইন ${node.line}।` : "";
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: meta.severity, confidence,
      language: "ruby", analyzerVersion: RUBY_ANALYZER_VERSION,
      referenceValue: ctx.unit.filename,
      line: node.line, column: node.col,
      evidence,
      explanation: rbLs(
        `${meta.description.bn} [${classification}] ${note}${traceBn}`,
        `${meta.description.en} [${classification}] ${note}${traceText}`),
      remediation: meta.remediation,
      verification: classification === "CONFIRMED"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }

  analyze(): FindingSpec[] {
    // Pass 1: interprocedural summaries.
    for (const info of this.classes) {
      for (const method of info.methods) {
        this.analyzeMethod(method, info.unit, info, true);
      }
    }
    for (const unit of this.units) {
      for (const fn of unit.functions) {
        if (!this.classes.some((c) => c.methods.includes(fn))) {
          this.analyzeMethod(fn, unit, undefined, true);
        }
      }
    }
    // Pass 2: main analysis.
    for (const unit of this.units) {
      if (this.options.shouldCancel?.()) break;
      const ctx: RbCtx = {
        unit, funcName: "", enclosingType: "", superClass: "",
        params: [], returnVals: [], summaryMode: false,
        inRescue: false,
      };
      this.execStatements(unit.program.children, new Map(), ctx);
      this.unitLevelChecks(unit, ctx);
    }
    for (const info of this.classes) this.classLevelChecks(info);
    this.customRuleChecks();
    const seen = new Set<string>();
    return this.specs.filter((s) => {
      const key = `${s.ruleId}|${s.referenceValue}|${s.line}|${s.column}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  customRuleChecks(): void {
    for (const rule of this.options.customRules ?? []) {
      let re: RegExp;
      try {
        re = new RegExp(rule.pattern);
      } catch {
        continue;
      }
      for (const unit of this.units) {
        unit.lines.forEach((line, idx) => {
          if (!re.test(line)) return;
          if (this.options.disabledRules?.includes(rule.id)) return;
          this.specs.push({
            id: rule.id, ruleId: rule.id, category: "custom",
            severity: rule.severity ?? "MEDIUM", confidence: 70,
            language: "ruby",
            analyzerVersion: RUBY_ANALYZER_VERSION,
            referenceValue: unit.filename, line: idx + 1,
            column: 1, evidence: redact(line.trim()).slice(0, 300),
            explanation: rbLs(
              rule.message ?? `Custom rule ${rule.id} matched.`,
              rule.message ?? `Custom rule ${rule.id} matched.`),
            remediation: RB_FIX.config,
            verification: "POTENTIAL",
            cwe: rule.cwe ?? "CWE-20",
          });
        });
      }
    }
  }

  analyzeMethod(method: RbNode, unit: RbUnit,
                info: RbClassInfo | undefined,
                summaryMode: boolean): void {
    const params = (method.extra?.params as string[] | undefined) ??
      [];
    const cleanParams = params.map((p) =>
      p.replace(/^[*&]+/, "").replace(/:$/, ""));
    const summary: MethodSummary = {
      name: method.name ?? "",
      returnsParamTaint: new Set(),
      returnsSourceTaint: false,
      sinkParams: [],
    };
    const ctx: RbCtx = {
      unit, funcName: method.name ?? "",
      enclosingType: info?.name ?? "",
      superClass: info?.superClass ?? "",
      params: cleanParams, returnVals: [], summaryMode,
      summary: summaryMode ? summary : undefined,
      inRescue: false,
    };
    const env: Env = new Map();
    cleanParams.forEach((p, idx) => {
      if (p && p !== "...") {
        env.set(p, summaryMode
          ? { tainted: `parameter '${p}' (param:${idx})`,
              dynamic: true }
          : { dynamic: true });
      }
    });
    const bodyStart = method.extra?.receiver ? 1 : 0;
    this.execStatements(
      method.children.slice(bodyStart), env, ctx);
    if (summaryMode) {
      for (const rv of ctx.returnVals) {
        const m = rv.tainted?.match(/param:(\d+)/);
        if (m) summary.returnsParamTaint.add(Number(m[1]));
        else if (rv.tainted) summary.returnsSourceTaint = true;
      }
      const existing = this.summaries.get(summary.name);
      if (existing) {
        summary.returnsParamTaint.forEach((i) =>
          existing.returnsParamTaint.add(i));
        existing.returnsSourceTaint ||=
          summary.returnsSourceTaint;
        existing.sinkParams.push(...summary.sinkParams);
      } else if (summary.name) {
        this.summaries.set(summary.name, summary);
      }
    } else {
      this.methodLevelChecks(method, unit, info, ctx);
    }
  }

  methodLevelChecks(method: RbNode, unit: RbUnit,
                    info: RbClassInfo | undefined,
                    ctx: RbCtx): void {
    const name = method.name ?? "";
    const bodyText = unit.lines.slice(method.line - 1,
      method.line + 120).join("\n");
    const isController = !!info &&
      (/Controller$/.test(info.name) ||
       /ApplicationController|ActionController/.test(
         info.superClass));
    // IDOR: find by params id in member actions without
    // authorization or owner scope.
    if (isController &&
        ["show", "edit", "update", "destroy"].includes(name)) {
      let idorNode: RbNode | undefined;
      walkRuby(method, (n) => {
        if (idorNode || n.kind !== "call") return;
        if (!["find", "find_by", "find_by!"].includes(n.name ?? "")) {
          return;
        }
        const text = rubyExprText(n);
        const recv = rbReceiver(n);
        const recvText = recv ? rubyExprText(recv) : "";
        if (/params/.test(text) &&
            !/current_user|current_account|authorize|policy_scope/.test(recvText)) {
          idorNode = n;
        }
      });
      if (idorNode &&
          !/\bauthorize\b|policy_scope|current_user|current_account/.test(bodyText)) {
        this.emit("RAILS-237", ctx, idorNode, "POTENTIAL", 65,
          "Record is loaded by params id with no visible authorization or owner scope in this action.");
      }
    }
    // Session fixation.
    if (/^(create|login|authenticate|sign_in)$/.test(name) &&
        /session\s*\[\s*:(user_id|account_id|id)\s*\]\s*=/.test(bodyText) &&
        !/reset_session/.test(bodyText)) {
      this.emit("RAILS-236", ctx, method, "POTENTIAL", 65,
        "Login action sets the session identity without reset_session.");
    }
  }

  classLevelChecks(info: RbClassInfo): void {
    const ctx: RbCtx = {
      unit: info.unit, funcName: "",
      enclosingType: info.name, superClass: info.superClass,
      params: [], returnVals: [], summaryMode: false,
      inRescue: false,
    };
    const text = info.text;
    const callNames = info.classCalls.map((c) => c.name ?? "");
    const isController = /Controller$/.test(info.name) ||
      /ApplicationController|ActionController/.test(
        info.superClass);
    if (isController && info.name !== "ApplicationController") {
      const hasAuth = info.classCalls.some((c) =>
        (c.name === "before_action" ||
         c.name === "before_filter") &&
        /authenticate|require_login|authorize|verify_/.test(
          rubyExprText(c)));
      const actions = info.methods.filter((m) =>
        !["initialize"].includes(m.name ?? ""));
      if (!hasAuth && !this.appControllerAuth &&
          actions.length &&
          !/skip_before_action\s+:authenticate/.test(text)) {
        this.emit("RAILS-209", ctx, info.node, "POTENTIAL", 55,
          "No authentication before_action is visible in this controller or a supplied ApplicationController; verify the effective configuration.");
      }
    }
    if (info.name === "ApplicationController" &&
        /ActionController::Base/.test(info.superClass) &&
        !/protect_from_forgery/.test(text)) {
      this.emit("RAILS-208", ctx, info.node, "POTENTIAL", 60,
        "ApplicationController does not call protect_from_forgery in the supplied file.");
    }
    // Active Storage attachment validation.
    const attachCall = info.classCalls.find((c) =>
      c.name === "has_one_attached" ||
      c.name === "has_many_attached");
    if (attachCall &&
        !/content_type|acceptable_types|validates.*attached/.test(text)) {
      this.emit("RAILS-213", ctx, attachCall, "POTENTIAL", 55,
        "Attachment declared with no visible content-type validation in this model.");
    }
    if (/password_digest/.test(text) &&
        !/has_secure_password/.test(text) &&
        /ApplicationRecord|ActiveRecord/.test(info.superClass)) {
      this.emit("RAILS-227", ctx, info.node, "POTENTIAL", 55,
        "Model references password_digest but has_secure_password is not visible.");
    }
    // Sinatra sessions without secret.
    if (/Sinatra/.test(info.superClass) &&
        /enable\s+:sessions/.test(text) &&
        !/session_secret/.test(text)) {
      this.emit("RB-151", ctx, info.node, "POTENTIAL", 65,
        "Sinatra sessions enabled with no session_secret configured in the supplied files.");
    }
    // Grape endpoint without params validation.
    if (/Grape::API/.test(info.superClass) &&
        /\bparams\s*\[/.test(text) &&
        !/^\s*params\s+do\b/m.test(text)) {
      this.emit("RB-153", ctx, info.node, "POTENTIAL", 55,
        "Grape endpoint reads params with no params validation block visible.");
    }
    // Roda POST without csrf plugin.
    if (/\bRoda\b/.test(info.superClass) &&
        /\br\.post\b/.test(text) &&
        !/plugin\s+:csrf/.test(text)) {
      this.emit("RB-154", ctx, info.node, "POTENTIAL", 60,
        "Roda app handles POST with no csrf plugin visible.");
    }
    // Hanami action params without validation.
    if (/Hanami::Action/.test(info.superClass) &&
        /\bparams\s*\[/.test(text) &&
        !/params\s+do\b|def\s+params\b/.test(text)) {
      this.emit("RB-156", ctx, info.node, "POTENTIAL", 55,
        "Hanami action reads params with no params validation block visible.");
    }
    void callNames;
  }

  unitLevelChecks(unit: RbUnit, ctx: RbCtx): void {
    // Top-level Sinatra/Rack style checks that are not tied to a
    // class body are handled during call evaluation.
    void unit;
    void ctx;
  }

  execStatements(list: RbNode[], env: Env, ctx: RbCtx): void {
    for (const stmt of list) {
      if (this.options.shouldCancel?.()) return;
      this.execStatement(stmt, env, ctx);
    }
  }

  cloneEnv(env: Env): Env {
    return new Map(env);
  }
  mergeEnv(env: Env, other: Env): void {
    for (const [k, v] of other) {
      const cur = env.get(k);
      if (!cur || (v.tainted && !cur.tainted)) env.set(k, v);
    }
  }

  execStatement(node: RbNode, env: Env, ctx: RbCtx): void {
    switch (node.kind) {
      case "class": case "module": {
        const header = Number(node.extra?.headerCount ?? 1);
        const superNode = header > 1 ? node.children[1] : undefined;
        const info = this.classes.find((c) => c.node === node);
        const subCtx: RbCtx = {
          ...ctx,
          enclosingType: node.name ?? ctx.enclosingType,
          superClass: superNode
            ? rubyExprText(superNode) : ctx.superClass,
          funcName: "",
        };
        for (const child of node.children.slice(header)) {
          if (child.kind === "method") {
            if (!ctx.summaryMode) {
              this.analyzeMethod(child, ctx.unit, info, false);
            }
          } else {
            this.execStatement(child, env, subCtx);
          }
        }
        return;
      }
      case "method": {
        if (!ctx.summaryMode) {
          this.analyzeMethod(node, ctx.unit, undefined, false);
        }
        return;
      }
      case "if": case "unless": case "elsif": {
        this.evalExpr(node.children[0], env, ctx);
        const branchEnv = this.cloneEnv(env);
        this.execStatements(node.children.slice(1), branchEnv, ctx);
        this.mergeEnv(env, branchEnv);
        return;
      }
      case "while": case "until": {
        this.evalExpr(node.children[0], env, ctx);
        const branchEnv = this.cloneEnv(env);
        this.execStatements(node.children.slice(1), branchEnv, ctx);
        this.mergeEnv(env, branchEnv);
        return;
      }
      case "case": {
        for (const child of node.children) {
          if (child.kind === "when" || child.kind === "in" ||
              child.kind === "else") {
            const branchEnv = this.cloneEnv(env);
            const start = child.kind === "when"
              ? Number(child.extra?.argCount ?? 0) : 0;
            for (const a of child.children.slice(0, start)) {
              this.evalExpr(a, env, ctx);
            }
            this.execStatements(
              child.children.slice(start), branchEnv, ctx);
            this.mergeEnv(env, branchEnv);
          } else {
            this.evalExpr(child, env, ctx);
          }
        }
        return;
      }
      case "for": {
        const iterVal = this.evalExpr(
          node.children[node.children.length -
            (node.children.length > 1 ? 1 : 0)] ?? node,
          env, ctx);
        void iterVal;
        this.execStatements(node.children, env, ctx);
        return;
      }
      case "begin": case "else": case "ensure": {
        this.execStatements(node.children, env, ctx);
        return;
      }
      case "rescue": {
        const header = Number(node.extra?.headerCount ?? 0);
        const headerText = node.children.slice(0, header)
          .map(rubyExprText).join(", ");
        if (/\bException\b/.test(headerText)) {
          this.emit("RB-138", ctx, node, "OBSERVATION", 70,
            "rescue Exception also catches interrupts and system errors; rescue StandardError instead.");
        }
        const subCtx = { ...ctx, inRescue: true };
        this.execStatements(
          node.children.slice(header), env, subCtx);
        return;
      }
      case "modifier": {
        const op = String(node.extra?.op ?? "");
        if (op === "rescue") {
          this.evalExpr(node.children[0], env, ctx);
          this.evalExpr(node.children[1], env, ctx);
        } else {
          this.evalExpr(node.children[1], env, ctx);
          const branchEnv = this.cloneEnv(env);
          this.execStatement(node.children[0], branchEnv, ctx);
          this.mergeEnv(env, branchEnv);
        }
        return;
      }
      case "return": {
        for (const child of node.children) {
          ctx.returnVals.push(this.evalExpr(child, env, ctx));
        }
        if (!node.children.length) ctx.returnVals.push({});
        return;
      }
      case "erbOutput": {
        const val = this.evalExpr(node.children[0], env, ctx);
        if (node.extra?.raw && !val.sanitized &&
            (val.tainted || val.dynamic ||
             node.children[0].kind !== "literal")) {
          this.emit("SRC-104", ctx, node, "CONFIRMED", 85,
            "ERB raw output tag <%== %> bypasses HTML escaping.",
            val.tainted);
        }
        return;
      }
      case "assign": {
        this.evalAssign(node, env, ctx);
        return;
      }
      default: {
        const val = this.evalExpr(node, env, ctx);
        if (ctx.funcName && node.kind !== "call") {
          void val;
        }
        return;
      }
    }
  }

  evalAssign(node: RbNode, env: Env, ctx: RbCtx): ValInfo {
    const targetCount = Number(node.extra?.targetCount ?? 1);
    const targets = node.children.slice(0, targetCount);
    const valueNode = node.children[targetCount];
    const val = valueNode
      ? this.evalExpr(valueNode, env, ctx) : {};
    const op = String(node.extra?.op ?? "=");
    for (const target of targets) {
      const targetText = rubyExprText(target);
      const targetName = target.name ?? targetText;
      // Secret assignment.
      if (val.constStr && val.constStr.length >= 6 &&
          !RB_PLACEHOLDER.test(val.constStr) &&
          rbIsSensitiveName(targetName) &&
          !/public|publishable/i.test(targetName)) {
        this.emit("SRC-001", ctx, node, "CONFIRMED", 85,
          `Hardcoded secret assigned to '${targetName}' (value redacted).`);
      }
      // Cipher key / IV / salt literals.
      if (val.constStr && /\.key$/.test(targetText) &&
          /cipher|encrypt|decrypt/i.test(targetText)) {
        this.emit("RB-120", ctx, node, "CONFIRMED", 85,
          "Encryption key is a hardcoded literal.");
      }
      if (val.constStr && /\.(iv|salt)$/.test(targetText)) {
        this.emit("RB-117", ctx, node, "CONFIRMED", 85,
          `Static ${targetText.endsWith(".iv") ? "IV" : "salt"} literal; generate a fresh random value per message/password.`);
      }
      // Weak random into a token-like variable.
      if (val.weakRandom && rbIsSensitiveName(targetName)) {
        this.emit("RB-119", ctx, node, "CONFIRMED", 85,
          `Weak randomness assigned to '${targetName}'; use SecureRandom.`);
      }
      // Class/global auth state.
      if (/^(@@|\$)(\w*(current_user|current_account|session|auth)\w*)$/i
          .test(targetName)) {
        this.emit("RB-147", ctx, node, "POTENTIAL", 60,
          "Auth/session state in a class/global variable is shared across threads/requests.");
      }
      // TLS verification disabled by assignment.
      if (valueNode && /VERIFY_NONE/.test(rubyExprText(valueNode))) {
        this.emit("SRC-034", ctx, node, "CONFIRMED", 90,
          "OpenSSL::SSL::VERIFY_NONE disables certificate verification.");
      }
      if (/verify_hostname$/.test(targetText) &&
          val.constStr === "false") {
        this.emit("RB-148", ctx, node, "CONFIRMED", 90,
          "TLS hostname verification disabled.");
      }
      // Rails config assignments.
      this.configAssignChecks(node, targetText, val, ctx);
      // Cookie assignment checks.
      this.cookieAssignChecks(node, target, valueNode, val, ctx);
      // Location header open redirect.
      if (/headers\s*\[\s*['"]Location['"]\s*\]/i.test(targetText) &&
          val.tainted) {
        this.emit("RB-113", ctx, node, "CONFIRMED", 85,
          "Location header set from user input.", val.tainted);
      }
      if (target.kind === "name" && target.name) {
        if (op === "=" || op === "=>") {
          env.set(target.name, val);
        } else {
          const prev = env.get(target.name) ?? {};
          env.set(target.name, {
            ...prev,
            tainted: val.tainted ?? prev.tainted,
            interpTainted: val.interpTainted ||
              prev.interpTainted || !!val.tainted,
            constStr: undefined,
          });
        }
      } else if (target.kind === "index") {
        this.evalExpr(target.children[0], env, ctx);
        for (const a of target.children.slice(1)) {
          this.evalExpr(a, env, ctx);
        }
      } else if (target.kind === "call" ||
                 target.kind === "member") {
        const recv = rbReceiver(target);
        if (recv) this.evalExpr(recv, env, ctx);
      }
    }
    return val;
  }

  configAssignChecks(node: RbNode, targetText: string,
                     val: ValInfo, ctx: RbCtx): void {
    const file = ctx.unit.filename.toLowerCase();
    const isProduction = /environments\/production\.rb$/.test(file);
    if (/\.force_ssl$/.test(targetText) &&
        val.constStr === "false") {
      this.emit("RAILS-217", ctx, node, "CONFIRMED", 90,
        "config.force_ssl = false disables HTTPS enforcement" +
        (isProduction ? " in production." : "."));
    }
    if (isProduction &&
        /\.(eager_load|cache_classes)$/.test(targetText) &&
        val.constStr === "false") {
      this.emit("RAILS-231", ctx, node, "OBSERVATION", 70,
        "Production config disables eager loading/class caching (development-like).");
    }
    if (/secret_key_base$/.test(targetText) && val.constStr &&
        val.constStr.length >= 8 &&
        !RB_PLACEHOLDER.test(val.constStr)) {
      this.emit("RAILS-214", ctx, node, "CONFIRMED", 90,
        "secret_key_base is hardcoded (value redacted).");
    }
    if (/active_record\.encryption\.\w*key$/.test(targetText) &&
        val.constStr && val.constStr.length >= 8) {
      this.emit("RAILS-229", ctx, node, "CONFIRMED", 90,
        "Active Record encryption key is hardcoded (value redacted).");
    }
    if (/\.sign_out_via$/.test(targetText) &&
        val.constStr === "get") {
      this.emit("RAILS-228", ctx, node, "CONFIRMED", 85,
        "Devise sign_out_via = :get allows CSRF logout.");
    }
    if (/BCrypt::Engine\.cost$/.test(targetText) &&
        val.constNum !== undefined && val.constNum < 10) {
      this.emit("RB-149", ctx, node, "CONFIRMED", 85,
        `BCrypt cost ${val.constNum} is below the recommended minimum of 10-12.`);
    }
    if (/\.session_secret$/.test(targetText) && val.constStr) {
      this.emit("RB-151", ctx, node, "CONFIRMED", 85,
        "Sinatra session_secret is hardcoded (value redacted).");
    }
    // filter_parameters coverage.
    if (/filter_parameters/.test(targetText)) {
      const text = rubyExprText(node);
      if (!/password/.test(text) || !/token/.test(text)) {
        this.emit("RAILS-220", ctx, node, "POTENTIAL", 65,
          "filter_parameters list does not visibly include both password and token fields.");
      }
    }
  }

  cookieAssignChecks(node: RbNode, target: RbNode,
                     valueNode: RbNode | undefined,
                     val: ValInfo, ctx: RbCtx): void {
    const targetText = rubyExprText(target);
    const valueText = valueNode ? rubyExprText(valueNode) : "";
    if (/cookies/.test(targetText) &&
        /(httponly|secure):\s*false/.test(valueText)) {
      this.emit("RB-135", ctx, node, "CONFIRMED", 85,
        "Cookie explicitly disables httponly/secure protection.");
    }
    if (/cookies\.permanent/.test(targetText) &&
        (rbIsSensitiveName(targetText) || val.secret ||
         /token|session|auth/i.test(valueText))) {
      this.emit("RAILS-235", ctx, node, "POTENTIAL", 70,
        "Sensitive value stored in a permanent (20-year) cookie.");
    }
    void val;
  }

  evalExpr(node: RbNode | undefined, env: Env,
           ctx: RbCtx): ValInfo {
    if (!node) return {};
    switch (node.kind) {
      case "literal": {
        const value = String(node.extra?.value ?? "");
        const holeVals = node.children.map((c) =>
          this.evalExpr(c, env, ctx));
        const taintedHole = holeVals.find((v) => v.tainted);
        if (node.extra?.literalKind === "str") {
          if (RB_KEY_MATERIAL.test(value)) {
            this.emit("SRC-002", ctx, node, "CONFIRMED", 95,
              "Private/cloud key material appears in a string literal (redacted).");
          }
          const urlCred = value.match(
            /^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]+)@/i);
          if (urlCred && !RB_PLACEHOLDER.test(urlCred[1])) {
            this.emit("RB-142", ctx, node, "CONFIRMED", 90,
              "URL literal embeds credentials (password redacted).");
          }
          const http = value.match(/^http:\/\/([^/\s]+)/i);
          if (http &&
              !/^(localhost|127\.0\.0\.1|\[::1\]|example\.(com|org|net)|schemas\.|www\.w3\.org)/i
                .test(http[1])) {
            this.emit("RB-124", ctx, node, "POTENTIAL", 70,
              `Cleartext http:// URL for host '${http[1]}'.`);
          }
          if (/^\/tmp\/[^/]*$/.test(value) &&
              node.extra?.interp) {
            this.emit("RB-137", ctx, node, "POTENTIAL", 70,
              "Temporary file path is predictable/interpolated under /tmp; use Tempfile.");
          }
        }
        return {
          constStr: node.extra?.literalKind === "num"
            ? undefined : value,
          constNum: node.extra?.literalKind === "num"
            ? Number(value.replace(/_/g, "")) : undefined,
          tainted: taintedHole?.tainted,
          interpTainted: !!taintedHole,
          fromParams: holeVals.some((v) => v.fromParams),
          sanitized: node.children.length > 0 &&
            holeVals.every((v) => v.sanitized || v.numeric ||
              (v.constStr !== undefined && !v.tainted)),
        };
      }
      case "symbol": {
        const holeVals = node.children.map((c) =>
          this.evalExpr(c, env, ctx));
        const taintedHole = holeVals.find((v) => v.tainted);
        return {
          constStr: node.name ?? "",
          tainted: taintedHole?.tainted,
          interpTainted: !!taintedHole,
          dynamic: !!node.extra?.interp,
        };
      }
      case "cmdstr": {
        const holeVals = node.children.map((c) =>
          this.evalExpr(c, env, ctx));
        const taintedHole = holeVals.find((v) => v.tainted);
        if (node.children.length &&
            !holeVals.every((v) => v.sanitized || v.numeric)) {
          this.emit("SRC-101", ctx, node, "CONFIRMED", 90,
            "Backtick/%x shell command contains interpolation.",
            taintedHole?.tainted);
        }
        return { dynamic: true, tainted: taintedHole?.tainted };
      }
      case "regex": {
        const holeVals = node.children.map((c) =>
          this.evalExpr(c, env, ctx));
        const taintedHole = holeVals.find((v) => v.tainted);
        if (taintedHole) {
          this.emit("RB-131", ctx, node, "CONFIRMED", 80,
            "Regex literal interpolates user input.",
            taintedHole.tainted);
        }
        return { dynamic: true };
      }
      case "name": {
        const name = node.name ?? "";
        const known = env.get(name);
        if (known) return known;
        if (name === "params") {
          return { tainted: "HTTP params", fromParams: true,
            dynamic: true };
        }
        if (name === "cookies" || name === "headers") {
          return { tainted: `request ${name}`, dynamic: true };
        }
        if (name === "ENV" || name === "ARGV") {
          return { tainted: name, dynamic: true };
        }
        if (name === "request") return { dynamic: true };
        if (/^[A-Z]/.test(name)) return { dynamic: true };
        return { dynamic: true };
      }
      case "member": {
        const recvVal = this.evalExpr(node.children[0], env, ctx);
        const recvText = rubyExprText(node.children[0]);
        if (recvText === "request" &&
            ["params", "headers", "cookies", "query_parameters",
             "request_parameters", "env", "body", "referer",
             "referrer", "user_agent", "remote_ip", "host",
             "original_url", "fullpath"].includes(node.name ?? "")) {
          return { tainted: `request.${node.name}`,
            fromParams: node.name === "params", dynamic: true };
        }
        if (node.name === "original_filename") {
          return { tainted: "uploaded file original_filename",
            uploadedName: true, dynamic: true };
        }
        if (node.name === "body" && recvVal.tainted) {
          return { tainted: "external API response body",
            dynamic: true };
        }
        return {
          tainted: recvVal.tainted, dynamic: true,
          secret: rbIsSensitiveName(node.name ?? ""),
        };
      }
      case "index": {
        const recvVal = this.evalExpr(node.children[0], env, ctx);
        const argVals = node.children.slice(1).map((a) =>
          this.evalExpr(a, env, ctx));
        const recvText = rubyExprText(node.children[0]);
        if (recvText === "params" ||
            recvText.endsWith(".params")) {
          return { tainted: "HTTP params", fromParams: true,
            dynamic: true };
        }
        if (recvText === "cookies" || recvText === "headers" ||
            recvText === "ENV" || recvText === "ARGV") {
          return { tainted: recvText, dynamic: true };
        }
        if (recvText === "session") return { dynamic: true };
        return {
          tainted: recvVal.tainted ??
            argVals.find((v) => v.tainted)?.tainted,
          fromParams: recvVal.fromParams,
          dynamic: true,
        };
      }
      case "array": {
        const vals = node.children.map((c) =>
          this.evalExpr(c, env, ctx));
        return {
          tainted: vals.find((v) => v.tainted)?.tainted,
          dynamic: true,
        };
      }
      case "hash": case "pair": {
        const vals = node.children.map((c) =>
          this.evalExpr(c, env, ctx));
        if (node.kind === "pair") {
          const key = String(node.extra?.key ?? "");
          const val = vals[1] ?? {};
          if (val.constStr && val.constStr.length >= 6 &&
              rbIsSensitiveName(key) &&
              !RB_PLACEHOLDER.test(val.constStr) &&
              !/public|publishable/i.test(key)) {
            this.emit("SRC-001", ctx, node, "CONFIRMED", 80,
              `Hardcoded secret for '${key}' (value redacted).`);
          }
          return val;
        }
        return {
          tainted: vals.find((v) => v.tainted)?.tainted,
          fromParams: vals.some((v) => v.fromParams),
          dynamic: true,
        };
      }
      case "binary": case "range": {
        const op = String(node.extra?.op ?? "");
        const left = this.evalExpr(node.children[0], env, ctx);
        const right = node.children[1]
          ? this.evalExpr(node.children[1], env, ctx) : {};
        if (op === "==" || op === "===") {
          this.comparisonChecks(node, left, right, ctx);
          return { dynamic: true };
        }
        if (op === "||") {
          // ENV['SECRET'] || 'hardcoded' fallback.
          const leftText = rubyExprText(node.children[0]);
          if (/ENV\s*\[/.test(leftText) && right.constStr &&
              right.constStr.length >= 6 &&
              /secret|key|token|password/i.test(leftText)) {
            this.emit("RB-146", ctx, node, "CONFIRMED", 85,
              "Hardcoded fallback secret used when the ENV variable is absent (value redacted).");
          }
          return {
            tainted: left.tainted ?? right.tainted,
            constStr: left.constStr ?? right.constStr,
            dynamic: true,
          };
        }
        if (op === "+") {
          return {
            tainted: left.tainted ?? right.tainted,
            interpTainted: !!(left.tainted || right.tainted) &&
              !!(left.constStr || right.constStr ||
                 left.interpTainted || right.interpTainted),
            constStr: left.constStr && right.constStr
              ? left.constStr + right.constStr : undefined,
            fromParams: left.fromParams || right.fromParams,
            dynamic: true,
          };
        }
        if (op === "%") {
          return {
            tainted: left.tainted ?? right.tainted,
            interpTainted: !!(left.tainted || right.tainted),
            dynamic: true,
          };
        }
        if (op === "<<") {
          const leftText = rubyExprText(node.children[0]);
          if (/config\.hosts$/.test(leftText) &&
              right.constStr === "*") {
            this.emit("RAILS-230", ctx, node, "CONFIRMED", 85,
              "config.hosts << '*' disables host authorization.");
          }
          return {
            tainted: left.tainted ?? right.tainted,
            dynamic: true,
          };
        }
        return {
          tainted: left.tainted ?? right.tainted,
          numeric: ["-", "*", "/", "%", "**"].includes(op),
          dynamic: true,
        };
      }
      case "unary": {
        const val = this.evalExpr(node.children[0], env, ctx);
        return { ...val, constStr: undefined };
      }
      case "splat": {
        return this.evalExpr(node.children[0], env, ctx);
      }
      case "ternary": {
        this.evalExpr(node.children[0], env, ctx);
        const a = this.evalExpr(node.children[1], env, ctx);
        const b = this.evalExpr(node.children[2], env, ctx);
        return {
          tainted: a.tainted ?? b.tainted,
          constStr: a.constStr === b.constStr
            ? a.constStr : undefined,
          dynamic: true,
        };
      }
      case "paren": {
        let val: ValInfo = {};
        for (const child of node.children) {
          val = this.evalExpr(child, env, ctx);
        }
        return val;
      }
      case "assign": {
        return this.evalAssign(node, env, ctx);
      }
      case "lambda": {
        const params = (node.extra?.params as string[]) ?? [];
        const subEnv = this.cloneEnv(env);
        for (const p of params) {
          subEnv.set(p.replace(/^[*&]+/, "").replace(/:$/, ""),
            { dynamic: true });
        }
        this.execStatements(node.children, subEnv, ctx);
        return { dynamic: true };
      }
      case "block": {
        const params = (node.extra?.params as string[]) ?? [];
        const subEnv = this.cloneEnv(env);
        for (const p of params) {
          subEnv.set(p.replace(/^[*&]+/, "").replace(/:$/, ""),
            { dynamic: true });
        }
        this.execStatements(node.children, subEnv, ctx);
        return { dynamic: true };
      }
      case "call": {
        return this.checkCall(node, env, ctx);
      }
      case "erbOutput": {
        const val = this.evalExpr(node.children[0], env, ctx);
        if (node.extra?.raw &&
            (val.tainted || val.dynamic ||
             node.children[0].kind !== "literal")) {
          this.emit("SRC-104", ctx, node, "CONFIRMED", 85,
            "ERB raw output tag <%== %> bypasses HTML escaping.",
            val.tainted);
        }
        return val;
      }
      case "if": case "unless": case "case": case "begin":
      case "while": case "until": {
        this.execStatement(node, env, ctx);
        return { dynamic: true };
      }
      default: {
        let val: ValInfo = { dynamic: true };
        for (const child of node.children) {
          const v = this.evalExpr(child, env, ctx);
          if (v.tainted && !val.tainted) val = { ...val, ...v };
        }
        return val;
      }
    }
  }

  comparisonChecks(node: RbNode, left: ValInfo, right: ValInfo,
                   ctx: RbCtx): void {
    const lt = rubyExprText(node.children[0]);
    const rt = rubyExprText(node.children[1]);
    const both = `${lt} == ${rt}`;
    if (/signature|hmac|digest/i.test(both) &&
        (left.tainted || right.tainted ||
         /params|headers|request/.test(both))) {
      this.emit("RB-121", ctx, node, "POTENTIAL", 75,
        "Signature/HMAC value compared with ==; use ActiveSupport::SecurityUtils.secure_compare.");
      return;
    }
    if (/\.password\b|password\s*==|==\s*\w*\.?password\b/.test(both) &&
        !/password_digest|password_confirmation/.test(both) &&
        (left.tainted || right.tainted ||
         /params/.test(both))) {
      this.emit("RB-133", ctx, node, "CONFIRMED", 85,
        "Stored password compared in plaintext; use has_secure_password/authenticate with a password hash.");
      return;
    }
    if (/token/i.test(both) &&
        (left.tainted || right.tainted || /params/.test(both)) &&
        !/secure_compare/.test(both)) {
      this.emit("RB-122", ctx, node, "POTENTIAL", 70,
        "Token compared with == (timing side channel); use secure_compare.");
    }
  }

  execBlock(block: RbNode | undefined, env: Env, ctx: RbCtx,
            paramVal?: ValInfo): void {
    if (!block || this.depth > 60) return;
    this.depth++;
    try {
      const params = (block.extra?.params as string[]) ?? [];
      const subEnv = this.cloneEnv(env);
      params.forEach((p, idx) => {
        subEnv.set(p.replace(/^[*&]+/, "").replace(/:$/, ""),
          idx === 0 && paramVal ? paramVal : { dynamic: true });
      });
      this.execStatements(block.children, subEnv, ctx);
      this.mergeEnv(env, subEnv);
    } finally {
      this.depth--;
    }
  }

  checkCall(node: RbNode, env: Env, ctx: RbCtx): ValInfo {
    const name = node.name ?? "";
    const recv = rbReceiver(node);
    const recvText = recv ? rubyExprText(recv) : "";
    const recvVal = recv ? this.evalExpr(recv, env, ctx) : {};
    const args = rbArgs(node);
    const argVals = args.map((a) => this.evalExpr(a, env, ctx));
    const block = rbBlock(node);
    const arg0 = argVals[0] ?? {};
    const anyTainted = argVals.find((v) => v.tainted);
    const text = rubyExprText(node);
    const file = ctx.unit.filename.toLowerCase();
    const isRoutes = /config\/routes\.rb$/.test(file) ||
      file.endsWith("routes.rb");
    let result: ValInfo = {
      tainted: recvVal.tainted ?? anyTainted?.tainted,
      fromParams: recvVal.fromParams ||
        argVals.some((v) => v.fromParams),
      dynamic: true,
    };

    const pairVal = (key: string): ValInfo | undefined => {
      const p = rbPairValue(node, key);
      if (!p) return undefined;
      const idx = args.findIndex((a) =>
        a.kind === "pair" && a.extra?.key === key);
      if (idx >= 0) return argVals[idx];
      return this.evalExpr(p, env, ctx);
    };
    const pairNode = (key: string) => rbPairValue(node, key);

    /* ---- sources ---- */
    if (["gets", "readline"].includes(name) && !recv) {
      result = { tainted: "STDIN input", dynamic: true };
    }
    if (recvText === "STDIN" &&
        ["gets", "read", "readline"].includes(name)) {
      result = { tainted: "STDIN input", dynamic: true };
    }
    if (name === "fetch" && recvText === "ENV") {
      const fallback = argVals[1];
      const keyText = args[0] ? rubyExprText(args[0]) : "";
      if (fallback?.constStr && fallback.constStr.length >= 6 &&
          /secret|key|token|password/i.test(keyText)) {
        this.emit("RB-146", ctx, node, "CONFIRMED", 85,
          "Hardcoded fallback secret in ENV.fetch (value redacted).");
      }
      result = { tainted: "ENV", dynamic: true };
    }

    /* ---- sanitizers ---- */
    if (["html_escape", "h", "escape_html"].includes(name) ||
        /ERB::Util|CGI/.test(recvText) &&
        ["html_escape", "escapeHTML", "escape"].includes(name)) {
      result = { sanitized: true, dynamic: true };
    }
    if (name === "sanitize") {
      const tagsNode = pairNode("tags");
      const tagsText = tagsNode ? rubyExprText(tagsNode) : "";
      const tagWords = tagsText.toLowerCase()
        .split(/[^a-z0-9_]+/).filter(Boolean);
      if (tagWords.some((w) =>
          ["script", "iframe", "object", "embed"].includes(w) ||
          /^on[a-z]+$/.test(w))) {
        this.emit("RAILS-240", ctx, node, "CONFIRMED", 85,
          "sanitize() allowlist permits script/iframe/event-handler content.");
      }
      result = { sanitized: true, dynamic: true };
    }
    if (["escape", "shellescape"].includes(name) &&
        /Shellwords/.test(recvText)) {
      result = { sanitized: true, dynamic: true };
    }
    if (["Integer", "Float"].includes(name) && !recv) {
      result = { numeric: true, sanitized: true, dynamic: true };
    }
    if (["to_i", "to_f", "to_d"].includes(name)) {
      result = { numeric: true, sanitized: true, dynamic: true };
    }
    if (name === "encode_www_form_component" ||
        name === "url_encode" || name === "escape") {
      if (/URI|ERB::Util|CGI/.test(recvText)) {
        result = { sanitized: true, dynamic: true };
      }
    }
    if (/sanitize_sql/.test(name)) {
      result = { sanitized: true, dynamic: true };
    }
    if (name === "basename" && recvText === "File") {
      result = { sanitized: true, dynamic: true,
        tainted: arg0.tainted };
    }
    if (name === "expand_path" && recvText === "File") {
      result = { dynamic: true, tainted: arg0.tainted };
    }

    /* ---- interprocedural summaries ---- */
    const summary = this.summaries.get(name);
    if (summary && !ctx.summaryMode) {
      for (const sink of summary.sinkParams) {
        const v = argVals[sink.index];
        if (v?.tainted) {
          this.emit(sink.ruleId, ctx, node, "CONFIRMED", 80,
            `Tainted argument reaches ${name}() which passes it to a sink at ${sink.file}:${sink.line}.`,
            v.tainted);
        }
      }
      if (summary.returnsSourceTaint) {
        result = { ...result, tainted: `${name}() return value` };
      } else {
        for (const idx of summary.returnsParamTaint) {
          if (argVals[idx]?.tainted) {
            result = { ...result,
              tainted: argVals[idx].tainted };
          }
        }
      }
    }

    /* ---- secrets in hash/config arguments ---- */
    for (const a of args) {
      for (const p of rbHashPairs(a)) {
        if (p.kind !== "pair") continue;
        const key = String(p.extra?.key ?? "");
        const v = this.evalExpr(p.children[1], env, ctx);
        if (v.constStr && v.constStr.length >= 6 &&
            rbIsSensitiveName(key) &&
            !RB_PLACEHOLDER.test(v.constStr) &&
            !/public|publishable/i.test(key) &&
            !["secret", "session_secret"].includes(key)) {
          this.emit("SRC-001", ctx, p, "CONFIRMED", 80,
            `Hardcoded secret for '${key}' (value redacted).`);
        }
      }
    }

    /* ---- eval / reflection ---- */
    if ((name === "eval" || name === "instance_eval") &&
        args.length && !block) {
      this.emit("SRC-100", ctx, node,
        arg0.tainted ? "CONFIRMED" : "POTENTIAL",
        arg0.tainted ? 95 : 75,
        arg0.tainted
          ? "User input is evaluated as Ruby code."
          : "eval/instance_eval with a string is a code-injection surface.",
        arg0.tainted);
    }
    if ((name === "class_eval" || name === "module_eval") &&
        args.length && !block) {
      this.emit("RB-129", ctx, node,
        arg0.tainted ? "CONFIRMED" : "POTENTIAL",
        arg0.tainted ? 95 : 75,
        "class_eval/module_eval with a string evaluates code; use the block form.",
        arg0.tainted);
    }
    if (name === "constantize" && recvVal.tainted) {
      this.emit("RB-102", ctx, node, "CONFIRMED", 90,
        "Class name from user input is constantized.",
        recvVal.tainted);
    }
    if (["send", "public_send", "__send__"].includes(name) &&
        arg0.tainted) {
      this.emit("RB-103", ctx, node, "CONFIRMED", 90,
        "Method name from user input is dispatched with send.",
        arg0.tainted);
    }
    if (name === "const_get" && arg0.tainted) {
      this.emit("RB-104", ctx, node, "CONFIRMED", 90,
        "Constant name from user input is resolved with const_get.",
        arg0.tainted);
    }
    if (["instance_variable_set", "class_variable_set"]
        .includes(name) && arg0.tainted) {
      this.emit("RB-105", ctx, node, "CONFIRMED", 85,
        "Variable name from user input is set dynamically.",
        arg0.tainted);
    }
    if (["require", "require_relative", "load"].includes(name) &&
        (!recv || recvText === "Kernel") && arg0.tainted) {
      this.emit("RB-130", ctx, node, "CONFIRMED", 90,
        "Code is loaded from a user-controlled path.",
        arg0.tainted);
    }
    if (name === "new" && recvText === "Regexp" && arg0.tainted) {
      this.emit("RB-131", ctx, node, "CONFIRMED", 80,
        "Regexp built from user input (ReDoS/regex injection).",
        arg0.tainted);
    }
    if (["binding"].includes(name) ||
        ["pry", "byebug", "debugger"].includes(name) &&
        (recvText === "binding" || !recv)) {
      if (name === "pry" || name === "byebug" ||
          name === "debugger") {
        this.emit("RB-145", ctx, node, "OBSERVATION", 85,
          "Interactive debugger call left in code.");
      }
    }

    /* ---- deserialization ---- */
    if (name === "load" && recvText === "Marshal") {
      this.emit("SRC-103", ctx, node,
        arg0.tainted ? "CONFIRMED" : "POTENTIAL",
        arg0.tainted ? 95 : 80,
        "Marshal.load can instantiate arbitrary objects from crafted data.",
        arg0.tainted);
    }
    if (recvText === "YAML" || recvText === "Psych") {
      if (name === "unsafe_load") {
        this.emit("SRC-103", ctx, node, "CONFIRMED", 90,
          "YAML.unsafe_load instantiates arbitrary Ruby objects.",
          arg0.tainted);
      } else if (name === "load" &&
                 !pairNode("permitted_classes")) {
        this.emit("SRC-103", ctx, node,
          arg0.tainted ? "CONFIRMED" : "POTENTIAL",
          arg0.tainted ? 90 : 70,
          "YAML.load without permitted_classes; use YAML.safe_load.",
          arg0.tainted);
      }
    }
    if (name === "load" && recvText === "JSON") {
      this.emit("RB-101", ctx, node, "POTENTIAL", 75,
        "JSON.load can instantiate Ruby objects via create_additions; use JSON.parse.",
        arg0.tainted);
    }
    if (name === "load" && recvText === "Oj") {
      const mode = pairVal("mode");
      if (mode?.constStr === "object" ||
          /mode:\s*:object/.test(text)) {
        this.emit("RB-101", ctx, node, "CONFIRMED", 85,
          "Oj.load with mode: :object instantiates arbitrary Ruby objects.",
          arg0.tainted);
      }
    }
    if (name === "new" && recvText === "ERB" && arg0.tainted) {
      this.emit("RB-106", ctx, node, "CONFIRMED", 90,
        "ERB template string comes from user input.",
        arg0.tainted);
    }

    /* ---- SQL ---- */
    const sqlArg = argVals[0] ?? {};
    const sqlInterp = !!(sqlArg.interpTainted ||
      (sqlArg.tainted && args[0]?.kind === "literal") ||
      (args[0]?.kind === "literal" &&
       args[0].children.length > 0));
    if (["where", "find_by_sql"].includes(name) && sqlInterp &&
        !sqlArg.sanitized) {
      const inScope = /default_scope|scope/.test(
        ctx.funcName) || this.inScopeBlock(node, ctx);
      this.emit("SRC-102", ctx, node, "CONFIRMED", 90,
        "SQL string interpolation in ActiveRecord query; use bound parameters (? placeholders / named binds).",
        sqlArg.tainted);
      if (inScope) {
        this.emit("RAILS-238", ctx, node, "CONFIRMED", 85,
          "Scope/default_scope builds SQL by interpolation.",
          sqlArg.tainted);
      }
    }
    const staticKeyHash = args[0]?.kind === "pair" ||
      (args[0]?.kind === "hash" &&
       args[0].children.every((c) => c.kind === "pair" &&
         typeof c.extra?.key === "string"));
    if (name === "where" && arg0.fromParams &&
        !staticKeyHash && args[0]?.kind !== "literal" &&
        !/permit|require/.test(
          args[0] ? rubyExprText(args[0]) : "")) {
      this.emit("RAILS-239", ctx, node, "CONFIRMED", 85,
        "where() receives a user-controlled hash/keys; allowlist columns explicitly.",
        arg0.tainted);
    }
    if (name === "order" &&
        (sqlArg.tainted || sqlArg.interpTainted ||
         (args[0]?.kind === "literal" &&
          args[0].children.length > 0)) &&
        !sqlArg.numeric && !sqlArg.sanitized) {
      this.emit("RAILS-204", ctx, node, "CONFIRMED", 90,
        "order() column/direction from user input is SQL injection; allowlist sortable columns.",
        sqlArg.tainted);
    }
    if (name === "sql" && recvText === "Arel" &&
        !sqlArg.sanitized &&
        (sqlArg.tainted || sqlArg.interpTainted ||
         (args[0]?.kind === "literal" &&
          args[0].children.length > 0))) {
      this.emit("RAILS-205", ctx, node, "CONFIRMED", 90,
        "Arel.sql with interpolation bypasses ActiveRecord sanitization.",
        sqlArg.tainted);
    }
    if (["execute", "select_all", "select_one", "select_value",
         "update_all", "delete_all", "exec_query",
         "execute_query"].includes(name) &&
        (sqlInterp || sqlArg.tainted) &&
        (/connection/.test(recvText) ||
         ["update_all", "delete_all"].includes(name))) {
      this.emit("RAILS-206", ctx, node, "CONFIRMED", 90,
        "Raw SQL executed with interpolation/user input; use bound parameters.",
        sqlArg.tainted);
    }
    if (["default_scope", "scope"].includes(name) && block) {
      let scopeSql: RbNode | undefined;
      walkRuby(block, (n) => {
        if (!scopeSql && n.kind === "call" &&
            n.name === "where") {
          const a = rbArgs(n)[0];
          if (a?.kind === "literal" && a.children.length) {
            scopeSql = n;
          }
        }
      });
      if (scopeSql) {
        this.emit("RAILS-238", ctx, scopeSql, "CONFIRMED", 85,
          "Scope/default_scope builds SQL by interpolation.");
      }
    }

    /* ---- command execution ---- */
    if (["system", "exec"].includes(name)) {
      const singleString = args.length === 1 ||
        (args.length > 1 && args[0]?.kind === "hash");
      if (!sqlArg.sanitized && (sqlArg.interpTainted ||
          (args[0]?.kind === "literal" &&
           args[0].children.length > 0))) {
        this.emit("SRC-101", ctx, node, "CONFIRMED", 90,
          "Shell command string contains interpolation.",
          sqlArg.tainted);
      } else if (singleString && arg0.tainted) {
        this.emit("RB-128", ctx, node, "CONFIRMED", 90,
          "Shell command string comes from user input; use the argument-array form.",
          arg0.tainted);
      }
    }
    if (name === "spawn" && recvText === "Process" &&
        args.length === 1 && arg0.tainted) {
      this.emit("RB-126", ctx, node, "CONFIRMED", 90,
        "Process.spawn shell string comes from user input; use the argument-array form.",
        arg0.tainted);
    }
    if (recvText === "Open3" &&
        ["capture3", "capture2", "capture2e", "popen3",
         "pipeline"].includes(name) &&
        args.length === 1 && arg0.tainted) {
      this.emit("RB-127", ctx, node, "CONFIRMED", 90,
        "Open3 shell command string comes from user input; use the argument-array form.",
        arg0.tainted);
    }

    /* ---- filesystem ---- */
    if (recvText === "File" || recvText === "IO" ||
        recvText === "FileUtils") {
      if (["read", "open", "binread", "readlines", "foreach"]
          .includes(name) && arg0.tainted &&
          !arg0.sanitized) {
        this.emit("RB-108", ctx, node, "CONFIRMED", 85,
          "File path from user input without containment validation.",
          arg0.tainted);
      }
      if (["write", "binwrite", "delete", "unlink", "rename",
           "mkdir", "rm", "rm_rf", "mv", "cp", "touch"]
          .includes(name) && arg0.tainted && !arg0.sanitized) {
        this.emit("RB-109", ctx, node, "CONFIRMED", 85,
          "Filesystem mutation path from user input.",
          arg0.tainted);
      }
      if (["chmod", "chmod_R"].includes(name)) {
        const mode = argVals[0]?.constNum;
        if (mode === 0o777 || mode === 511 || mode === 777) {
          this.emit("RB-110", ctx, node, "CONFIRMED", 90,
            "chmod 0777 makes the file world-writable.");
        }
      }
      if (name === "umask" && argVals[0]?.constNum === 0) {
        this.emit("RB-111", ctx, node, "CONFIRMED", 85,
          "File.umask(0) removes default permission protection.");
      }
      if (name === "join") {
        if (argVals.some((v) => v.uploadedName) ||
            /original_filename/.test(text)) {
          this.emit("RB-136", ctx, node, "CONFIRMED", 85,
            "Uploaded original_filename is used in a filesystem path; generate a random name and allowlist extensions.");
        }
        if (arg0.constStr && /^\/tmp(\/|$)/.test(arg0.constStr) &&
            argVals.slice(1).some((v) => v.tainted || v.dynamic)) {
          this.emit("RB-137", ctx, node, "POTENTIAL", 70,
            "Predictable temporary path under /tmp; use Tempfile.");
        }
      }
    }
    if (["send_file"].includes(name) && arg0.tainted) {
      this.emit("RAILS-232", ctx, node, "CONFIRMED", 90,
        "send_file path from user input (path traversal).",
        arg0.tainted);
    }
    if (name === "send_data") {
      const fn = pairVal("filename");
      if (fn?.tainted) {
        this.emit("RAILS-232", ctx, node, "CONFIRMED", 80,
          "send_data filename from user input (header/path injection).",
          fn.tainted);
      }
    }

    /* ---- network / SSRF / TLS ---- */
    if ((name === "open" && (!recv || recvText === "URI" ||
         recvText === "Kernel")) && arg0.tainted) {
      this.emit("SRC-105", ctx, node, "CONFIRMED", 85,
        "URL/path from user input is opened server-side (SSRF/path traversal); allowlist hosts.",
        arg0.tainted);
    }
    if (["Faraday", "HTTParty", "RestClient"].includes(recvText) &&
        ["get", "post", "put", "patch", "delete", "head",
         "new", "execute"].includes(name) && arg0.tainted) {
      this.emit("RB-112", ctx, node, "CONFIRMED", 85,
        "HTTP request URL from user input (SSRF); allowlist hosts and block private addresses.",
        arg0.tainted);
      result = { tainted: "external API response", dynamic: true };
    }
    if (recvText === "Net::HTTP" &&
        ["get", "get_response", "post", "start"].includes(name) &&
        arg0.tainted) {
      this.emit("RB-112", ctx, node, "CONFIRMED", 85,
        "Net::HTTP request target from user input (SSRF).",
        arg0.tainted);
      result = { tainted: "external API response", dynamic: true };
    }
    if (/verify(_mode)?\s*[:=]\s*(false|OpenSSL::SSL::VERIFY_NONE)/.test(text) ||
        /VERIFY_NONE/.test(text)) {
      if (/VERIFY_NONE/.test(text)) {
        this.emit("SRC-034", ctx, node, "CONFIRMED", 90,
          "OpenSSL::SSL::VERIFY_NONE disables certificate verification.");
      } else {
        this.emit("RB-125", ctx, node, "CONFIRMED", 90,
          "HTTP client TLS verification disabled (verify: false).");
      }
    }
    if (/verify_hostname\s*[:=]\s*false/.test(text)) {
      this.emit("RB-148", ctx, node, "CONFIRMED", 90,
        "TLS hostname verification disabled.");
    }
    if (name === "redirect_to") {
      const allowOther = pairVal("allow_other_host");
      if (allowOther?.constStr === "true") {
        this.emit("RAILS-210", ctx, node, "POTENTIAL", 75,
          "redirect_to with allow_other_host: true permits open redirects.");
      } else if (arg0.tainted &&
                 allowOther?.constStr !== "false") {
        this.emit("RAILS-210", ctx, node, "CONFIRMED", 85,
          "redirect_to target from user input (open redirect); use allow_other_host: false or an allowlist.",
          arg0.tainted);
      }
    }
    if (name === "redirect" && !recv && arg0.tainted) {
      this.emit("RB-113", ctx, node, "CONFIRMED", 85,
        "Redirect target from user input (open redirect).",
        arg0.tainted);
    }
    if (name === "redirect" && recvText === "r" && arg0.tainted) {
      this.emit("RB-154", ctx, node, "CONFIRMED", 85,
        "Roda r.redirect target from user input (open redirect).",
        arg0.tainted);
    }

    /* ---- XSS / rendering ---- */
    if (name === "html_safe") {
      if (!recvVal.sanitized &&
          (recvVal.tainted || recvVal.interpTainted ||
           (recv && recv.kind !== "literal" &&
            recv.kind !== "name"))) {
        this.emit("SRC-104", ctx, node, "CONFIRMED", 85,
          "html_safe marks dynamic/user content as safe HTML.",
          recvVal.tainted);
      } else if (recv && recv.kind === "name" &&
                 env.get(recv.name ?? "")?.tainted) {
        this.emit("SRC-104", ctx, node, "CONFIRMED", 85,
          "html_safe marks user content as safe HTML.",
          env.get(recv.name ?? "")?.tainted);
      }
      result = { ...result, sanitized: false };
    }
    if (name === "raw" && !arg0.sanitized &&
        (arg0.tainted || arg0.interpTainted ||
         (args[0] && args[0].kind !== "literal"))) {
      this.emit("SRC-104", ctx, node, "CONFIRMED", 85,
        "raw() outputs unescaped HTML.",
        arg0.tainted);
    }
    if (name === "render") {
      const inline = pairVal("inline");
      if (inline?.tainted || inline?.interpTainted) {
        this.emit("RB-107", ctx, node, "CONFIRMED", 90,
          "render inline: template from user input.",
          inline.tainted);
      }
      const html = pairVal("html");
      if (html?.tainted || html?.interpTainted) {
        this.emit("RAILS-211", ctx, node, "CONFIRMED", 85,
          "render html: with user-controlled content bypasses escaping.",
          html.tainted);
      }
      const jsonNode = pairNode("json");
      if (jsonNode) {
        const jsonText = rubyExprText(jsonNode);
        if (/password_digest|password|secret|token|api_key/.test(jsonText) ||
            /^@?\w*(user|account|admin)\w*$/.test(
              jsonText.trim())) {
          this.emit("RAILS-223", ctx, node, "POTENTIAL", 65,
            "API renders a model/sensitive fields as JSON; serialize an explicit allowlist of fields.");
        }
      }
    }
    if (name === "link_to") {
      const hrefNode = args[1];
      const hrefVal = argVals[1] ?? {};
      if (hrefVal.constStr &&
          /^javascript:/i.test(hrefVal.constStr)) {
        this.emit("RB-114", ctx, node, "CONFIRMED", 90,
          "link_to href uses a javascript: URL.");
      } else if (hrefVal.tainted) {
        this.emit("RAILS-233", ctx, node, "POTENTIAL", 70,
          "link_to href from user input; validate scheme/host (javascript: and open-redirect risk).",
          hrefVal.tainted);
      }
      void hrefNode;
    }
    if (name === "content_tag") {
      const href = pairVal("href");
      if (href?.constStr && /^javascript:/i.test(href.constStr)) {
        this.emit("RB-114", ctx, node, "CONFIRMED", 90,
          "content_tag href uses a javascript: URL.");
      } else if (href?.tainted) {
        this.emit("RB-114", ctx, node, "POTENTIAL", 70,
          "content_tag href from user input; validate scheme/host.",
          href.tainted);
      }
    }
    if (["form_with", "form_tag", "form_for"].includes(name)) {
      const tok = pairVal("authenticity_token");
      if (tok?.constStr === "false") {
        this.emit("RAILS-234", ctx, node, "CONFIRMED", 85,
          "Form rendered without an authenticity token (CSRF).");
      }
    }

    /* ---- crypto ---- */
    if (/^Digest::(MD5|SHA1)$/.test(recvText) ||
        (name === "md5" || name === "sha1") &&
        /Digest/.test(recvText)) {
      this.emit("SRC-013", ctx, node, "CONFIRMED", 85,
        "MD5/SHA1 are broken for security purposes; use SHA-256+ or a password KDF.");
    }
    if (recvText === "Digest::SHA256" &&
        ["hexdigest", "digest", "base64digest"].includes(name) &&
        /password|passwd|pwd/i.test(
          args[0] ? rubyExprText(args[0]) : "")) {
      this.emit("RB-118", ctx, node, "CONFIRMED", 85,
        "SHA-256 is too fast for password hashing; use bcrypt/Argon2 (has_secure_password).");
    }
    if (name === "new" && recvText === "OpenSSL::Cipher" &&
        arg0.constStr &&
        /\b(des|rc4|rc2|bf|cast|idea)\b|ecb/i.test(arg0.constStr)) {
      this.emit("RB-116", ctx, node, "CONFIRMED", 90,
        `Weak cipher '${arg0.constStr}'; use AES-256-GCM or ChaCha20-Poly1305.`);
    }
    if (name === "rand" && (!recv || recvText === "Kernel" ||
        /Random/.test(recvText))) {
      result = { ...result, weakRandom: true };
    }
    if (name === "srand") {
      result = { ...result, weakRandom: true };
    }
    if (recvText === "SecureRandom" &&
        ["hex", "bytes", "base64", "urlsafe_base64", "uuid"]
          .includes(name)) {
      const n = argVals[0]?.constNum;
      if (n !== undefined && n < 16 && name !== "uuid") {
        this.emit("RB-139", ctx, node, "POTENTIAL", 75,
          `SecureRandom.${name}(${n}) is too short for a security token; use at least 16 bytes.`);
      }
      result = { dynamic: true };
    }
    if (recvText === "Base64" &&
        ["encode64", "strict_encode64", "urlsafe_encode64"]
          .includes(name) &&
        /password|secret|token|credential/i.test(
          args[0] ? rubyExprText(args[0]) : "")) {
      this.emit("RB-140", ctx, node, "POTENTIAL", 75,
        "Base64 is encoding, not encryption; do not store secrets Base64-encoded.");
    }
    if (name === "new" &&
        /OpenSSL::PKey::RSA/.test(recvText) &&
        argVals[0]?.constNum !== undefined &&
        (argVals[0].constNum ?? 0) < 2048) {
      this.emit("RB-141", ctx, node, "CONFIRMED", 90,
        `RSA key size ${argVals[0].constNum} is below 2048 bits.`);
    }
    if (name === "create" && /BCrypt::Password/.test(recvText)) {
      const cost = pairVal("cost");
      if (cost?.constNum !== undefined && cost.constNum < 10) {
        this.emit("RB-149", ctx, node, "CONFIRMED", 85,
          `BCrypt cost ${cost.constNum} is below the recommended minimum of 10-12.`);
      }
    }
    if (/pbkdf2/i.test(name) || /KeyGenerator/.test(recvText)) {
      const iter = pairVal("iterations") ??
        argVals.find((v) => v.constNum !== undefined &&
          v.constNum >= 100);
      if (iter?.constNum !== undefined &&
          iter.constNum < 100000) {
        this.emit("RB-150", ctx, node, "POTENTIAL", 75,
          `PBKDF2 iterations ${iter.constNum} are below current guidance (>= 100000, prefer 600000 for SHA-256).`);
      }
    }
    if (name === "decode" && recvText === "JWT") {
      const verifyArg = argVals[2];
      const alg = pairVal("algorithm");
      if (verifyArg?.constStr === "false" ||
          alg?.constStr === "none" ||
          /algorithm:\s*['"]none['"]/.test(text) ||
          /verify:\s*false/.test(text)) {
        this.emit("RB-134", ctx, node, "CONFIRMED", 95,
          "JWT signature verification is disabled.");
      }
    }

    /* ---- logging ---- */
    if (["info", "debug", "warn", "error", "fatal", "puts",
         "print", "p", "pp"].includes(name) &&
        (/logger/.test(recvText) || !recv ||
         recvText === "Rails.logger")) {
      const argText = args.map(rubyExprText).join(" ");
      if (/password|passwd|secret|api_key|access_token|auth_token|private_key/i
          .test(argText) ||
          argVals.some((v) => v.secret)) {
        this.emit("RB-123", ctx, node, "POTENTIAL", 75,
          "Sensitive value appears in log/output; mask it and configure filter_parameters.");
      }
    }

    /* ---- XML / XXE ---- */
    if ((recvText === "Nokogiri" || recvText === "Nokogiri::XML") &&
        ["XML", "parse", "HTML"].includes(name)) {
      const blockText = block
        ? ctx.unit.lines.slice(block.line - 1,
            block.line + 10).join("\n") : "";
      if (/\.noent\b|NOENT|DTDLOAD|dtdload/.test(text + blockText)) {
        this.emit("RB-115", ctx, node, "CONFIRMED", 90,
          "Nokogiri external entity/DTD loading is enabled (XXE).");
      }
    }
    if (name === "new" && recvText === "REXML::Document" &&
        arg0.tainted) {
      this.emit("RB-115", ctx, node, "POTENTIAL", 60,
        "REXML parses user XML; verify entity expansion is disabled for untrusted documents.",
        arg0.tainted);
    }

    /* ---- Rails strong params / mass assignment ---- */
    if (name === "permit!" && recvVal.fromParams) {
      this.emit("RAILS-201", ctx, node, "CONFIRMED", 95,
        "params.permit! whitelists every attribute for mass assignment.");
      result = { ...result, fromParams: true };
    }
    if (name === "permit") {
      const attrs = args.map((a) =>
        a.kind === "symbol" ? a.name ?? "" :
        a.kind === "pair" ? String(a.extra?.key ?? "") : "");
      const sensitive = attrs.filter((a) =>
        RB_SENSITIVE_ATTR.test(a));
      if (sensitive.length) {
        this.emit("RAILS-202", ctx, node, "POTENTIAL", 75,
          `Strong Parameters permit sensitive attribute(s): ${sensitive.join(", ")}.`);
      }
      result = { ...result, fromParams: false };
    }
    if (["create", "create!", "update", "update!",
         "assign_attributes", "new", "build"].includes(name) &&
        args.length) {
      const a0 = args[0];
      const a0Text = rubyExprText(a0);
      const permitted = /permit|require/.test(a0Text) ||
        /_params\b/.test(a0Text) ||
        a0.kind === "hash" || a0.kind === "pair";
      if (arg0.fromParams && !permitted &&
          a0.kind !== "hash") {
        this.emit("RAILS-203", ctx, node, "CONFIRMED", 85,
          "Mass assignment directly from params without Strong Parameters permit.",
          arg0.tainted);
      }
    }
    if (["skip_before_action", "skip_before_filter"]
        .includes(name) &&
        /verify_authenticity_token/.test(text)) {
      this.emit("RAILS-207", ctx, node, "CONFIRMED", 90,
        "CSRF token verification is skipped for this controller/action.");
    }
    if (name === "skip_forgery_protection") {
      this.emit("RAILS-207", ctx, node, "CONFIRMED", 90,
        "CSRF forgery protection is skipped.");
    }
    if (name === "protect_from_forgery") {
      const withVal = pairVal("with");
      if (withVal?.constStr === "null_session") {
        this.emit("RAILS-208", ctx, node, "POTENTIAL", 70,
          "protect_from_forgery with: :null_session silently empties the session instead of rejecting forged requests; prefer :exception for browser apps.");
      }
    }

    /* ---- Active Storage / jobs ---- */
    if (["rails_blob_url", "rails_blob_path", "service_url",
         "url"].includes(name) &&
        /blob|avatar|attachment|file/.test(recvText + text) &&
        (name !== "url" || /blob/.test(recvText))) {
      this.emit("RAILS-212", ctx, node, "OBSERVATION", 55,
        "Active Storage blob URL exposure; ensure authorization/expiry for private files.");
    }
    if (name === "find_signed" && arg0.tainted) {
      this.emit("RAILS-212", ctx, node, "POTENTIAL", 65,
        "Blob located by a user-supplied signed_id; verify purpose/expiry and authorization.",
        arg0.tainted);
    }
    if (["perform_async", "perform_in", "perform_at",
         "perform_later"].includes(name)) {
      const argText = args.map(rubyExprText).join(" ");
      if (/password|secret|token|api_key/i.test(argText) ||
          argVals.some((v) => v.secret)) {
        this.emit("RAILS-221", ctx, node, "POTENTIAL", 75,
          "Sensitive value passed as a background-job argument (stored in Redis/logs).");
      }
      if (recv && rbSubtreeHas(recv, (n) =>
          n.kind === "call" && n.name === "constantize")) {
        this.emit("RAILS-222", ctx, node, "CONFIRMED", 85,
          "Background job class is resolved from user input via constantize.");
      }
    }

    /* ---- config DSL ---- */
    if (name === "session_store") {
      const secret = pairVal("secret");
      if (secret?.constStr) {
        this.emit("RB-132", ctx, node, "CONFIRMED", 85,
          "Session cookie secret is hardcoded (value redacted).");
      }
      if (/secure:\s*false|httponly:\s*false|same_site:\s*:none/
          .test(text)) {
        this.emit("RAILS-218", ctx, node, "CONFIRMED", 85,
          "Session cookie store disables secure/httponly or uses same_site: :none.");
      }
    }
    if (name === "use" && /Rack::Session::Cookie/.test(text)) {
      const secret = pairVal("secret");
      if (secret?.constStr) {
        this.emit("RB-132", ctx, node, "CONFIRMED", 85,
          "Rack session cookie secret is hardcoded (value redacted).");
      } else if (!pairNode("secret")) {
        this.emit("RB-132", ctx, node, "POTENTIAL", 65,
          "Rack::Session::Cookie without a secret allows session forgery.");
      }
    }
    if (name === "origins" &&
        argVals.some((v) => v.constStr === "*")) {
      const unitText = ctx.unit.code;
      if (/credentials:\s*true/.test(unitText)) {
        this.emit("RAILS-219", ctx, node, "CONFIRMED", 90,
          "CORS origins '*' combined with credentials: true exposes authenticated responses to any site.");
      } else {
        this.emit("RB-143", ctx, node, "POTENTIAL", 70,
          "CORS origins '*' allows any website to read responses; restrict to trusted origins.");
      }
    }
    if (name === "script_src" &&
        /unsafe_inline/.test(text)) {
      this.emit("RB-144", ctx, node, "POTENTIAL", 70,
        "CSP script_src allows 'unsafe-inline', defeating XSS protection.");
    }
    if (name === "clear" && /config\.hosts$/.test(recvText)) {
      this.emit("RAILS-230", ctx, node, "CONFIRMED", 85,
        "config.hosts.clear disables Host authorization.");
    }
    if (name === "set_cookie" &&
        /httponly:\s*false|secure:\s*false/.test(text)) {
      this.emit("RB-135", ctx, node, "CONFIRMED", 85,
        "Cookie explicitly disables httponly/secure protection.");
    }

    /* ---- routes ---- */
    if (isRoutes) {
      if (name === "match") {
        const via = pairVal("via");
        const viaText = pairNode("via")
          ? rubyExprText(pairNode("via")!) : "";
        if (via?.constStr === "all" || /:all\b/.test(viaText)) {
          this.emit("RAILS-224", ctx, node, "POTENTIAL", 70,
            "Route matches all HTTP verbs, including unsafe methods on a GET-intended endpoint.");
        }
      }
      if (["get", "post", "put", "patch", "delete", "match",
           "root"].includes(name) &&
          arg0.constStr && /^\*[^/]*$/.test(arg0.constStr)) {
        this.emit("RAILS-225", ctx, node, "OBSERVATION", 55,
          "Wildcard route catches arbitrary paths; verify it cannot shadow admin/API routes.");
      }
      if (name === "namespace" &&
          arg0.constStr === "admin" && block) {
        const blockText = ctx.unit.lines.slice(block.line - 1,
          block.line + 40).join("\n");
        if (!/authenticate|constraints/.test(blockText)) {
          this.emit("RAILS-226", ctx, node, "POTENTIAL", 60,
            "Admin namespace routes have no visible authenticate constraint.");
        }
      }
      if (name === "devise_for") {
        const sov = pairVal("sign_out_via");
        if (sov?.constStr === "get") {
          this.emit("RAILS-228", ctx, node, "CONFIRMED", 85,
            "Devise sign_out_via: :get allows CSRF logout.");
        }
      }
    }

    /* ---- framework DSL ---- */
    if (name === "set" && arg0.constStr === "session_secret") {
      const v = argVals[1];
      if (v?.constStr) {
        this.emit("RB-151", ctx, node, "CONFIRMED", 85,
          "Sinatra session_secret is hardcoded (value redacted).");
      }
    }
    if (name === "set" && arg0.constStr === "erb" &&
        /escape_html:\s*false|:escape_html\s*=>\s*false/.test(text)) {
      this.emit("RB-152", ctx, node, "CONFIRMED", 90,
        "Sinatra ERB escape_html is disabled; user content renders unescaped.");
    }
    if (name === "expose") {
      const fields = args.map((a) =>
        a.kind === "symbol" ? a.name ?? "" : "");
      const sensitive = fields.filter((f) =>
        /password|secret|token|api_key|digest/i.test(f));
      if (sensitive.length) {
        this.emit("RB-153", ctx, node, "CONFIRMED", 85,
          `Grape entity exposes sensitive field(s): ${sensitive.join(", ")}.`);
      }
    }
    if (name === "use" && /Rack::Static/.test(text)) {
      const urls = pairNode("urls");
      const root = pairVal("root");
      const urlsText = urls ? rubyExprText(urls) : "";
      if (/["']\/["']/.test(urlsText) ||
          root?.constStr === "." || root?.constStr === "/") {
        this.emit("RB-155", ctx, node, "POTENTIAL", 65,
          "Rack::Static serves a broad root; restrict urls/root to public assets only.");
      }
    }
    if (name === "define" && recvText === "Data") {
      ctx.unit.languageHints.includes("Data class (Ruby 3.2+)") ||
        ctx.unit.languageHints.push("Data class (Ruby 3.2+)");
    }

    if (recvVal.weakRandom &&
        ["to_s", "to_i", "to_f", "hex", "to_str"].includes(name)) {
      result = { ...result, weakRandom: true };
    }

    /* ---- block execution (DSL bodies, iterators) ---- */
    if (block) {
      const paramVal: ValInfo = recvVal.tainted
        ? { tainted: recvVal.tainted, dynamic: true }
        : { dynamic: true };
      this.execBlock(block, env, ctx, paramVal);
    }
    return result;
  }

  inScopeBlock(node: RbNode, ctx: RbCtx): boolean {
    void node;
    void ctx;
    return false;
  }
}

export function analyzeRubySpecs(
  files: RubyFileInput[], options: RubyOptions = {},
): { specs: FindingSpec[]; units: RbUnit[];
     frameworks: string[] } {
  const units = files.map((f) => parseRuby(f.code, f.filename));
  const frameworks = detectRubyFrameworks(units, options.deps ?? []);
  for (const u of units) u.frameworks = frameworks;
  const analyzer = new RubyAnalyzer(units, options, frameworks);
  const specs = analyzer.analyze();
  const secretOwners = new Map<string, Set<string>>();
  for (const f of files) {
    for (const m of f.code.matchAll(
      /\b(?:password|secret|api[_-]?key|token)\b\s*[:=]\s*['"]([^'"]{8,})['"]/gi)) {
      if (!secretOwners.has(m[1])) secretOwners.set(m[1], new Set());
      secretOwners.get(m[1])!.add(f.filename);
    }
  }
  for (const owners of secretOwners.values()) {
    if (owners.size > 1) {
      const list = [...owners];
      specs.push({
        id: "SRC-XFILE", ruleId: "SRC-XFILE", category: "cross-file",
        severity: "HIGH", confidence: 85, language: "ruby",
        analyzerVersion: RUBY_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: rbLs(
          "একাধিক Ruby ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple Ruby files."),
        remediation: RB_FIX.core,
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units, frameworks };
}

export function rubySourceDetails(
  code: string, filename = "input.rb", options: RubyOptions = {},
): Record<string, string> {
  const unit = parseRuby(code, filename);
  const frameworks = detectRubyFrameworks([unit],
    options.deps ?? []);
  return {
    rubyFrameworks: frameworks.join(", ") || "none detected",
    rails: frameworks.includes("Rails")
      ? "detected" : "not detected",
    languageVersion: unit.languageHints.length
      ? `syntax hints: ${unit.languageHints.join("; ")}`
      : "no version-specific syntax detected (.ruby-version/Gemfile ruby directive wins when supplied)",
    types: String(unit.types.length),
    functions: String(unit.functions.length),
    requires: unit.requires.join(", ") || "none",
    rubyParser:
      "not used (Prism/Ripper/RubyVM need a Ruby runtime; own TypeScript parser, no semantic proof claim)",
  };
}

const RB_LIMITATIONS =
  "Own TypeScript Ruby parser, NOT Prism/Ripper/RubyVM: no " +
  "semantic analysis, name-based resolution within supplied " +
  "files, metaprogramming is partial (define_method bodies " +
  "are analyzed; dynamically generated methods and " +
  "method_missing dispatch are not fully resolved), absence " +
  "findings (authentication/CSRF/authorization) are " +
  "POTENTIAL/manual-review judged against supplied files " +
  "only, and advisory correlation uses imported intel only " +
  "(shipped dataset is empty; no CVE/GHSA is fabricated). " +
  "Scanned Ruby/Rails code is never executed, untrusted gems " +
  "are never loaded, bundle install/update, Gemfile code, gem " +
  "build scripts and project scripts never run. Rails " +
  "credentials.yml.enc is encrypted and safe to commit; " +
  "master.key is not.";

export function analyzeRuby(
  code: string, filename = "input.rb",
  options: RubyOptions = {},
): AnalysisResult {
  const { specs, units, frameworks } = analyzeRubySpecs(
    [{ filename, code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename },
    specs, {
      language: "ruby",
      method: "Ruby lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow with interprocedural summaries (own TypeScript parser, NOT Prism/Ripper/RubyVM — no semantic proof) + Rails/Sinatra/Hanami/Grape/Roda/Rack analysis + ERB templates + static Gemfile/Gemfile.lock/gemspec analysis (Phase 53); scanned code never executed, bundle/Gemfile/gem scripts never run, no Ruby runtime bundled",
      rubyRules: String(RUBY_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      ...rubySourceDetails(code, filename, options),
      parseDiagnostics: unit?.diagnostics.length
        ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`)
            .join("; ").slice(0, 500)
        : "none",
      lineCount: String(code.split(/\r?\n/).length),
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; OBSERVATION = hardening note, not a proven vulnerability",
    });
}

/* ============ dependency / project / config ============ */
export interface RubyDependency {
  name: string; version: string; line: number; file: string;
  kind: "gemfile" | "lock" | "gemspec";
  source: string;
  purl: string;
  constraint?: string;
  direct?: boolean;
  gitUrl?: string;
  gitRef?: string;
  path?: string;
}
export interface RubyDependencyParse {
  dependencies: RubyDependency[];
  rubyVersion: string;
  hasGemfile: boolean;
  hasLockfile: boolean;
  railsDetected: boolean;
  sources: string[];
}

function rbCmpVersion(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.-]/)
    .map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[.-]/)
    .map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) {
      return (pa[i] ?? 0) - (pb[i] ?? 0);
    }
  }
  return 0;
}
export function rubyVersionAffected(version: string,
                                    affected: string): boolean {
  const clean = version.replace(/^[~>=< ]+/, "");
  if (!clean) return false;
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=|~>)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = rbCmpVersion(clean, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      case "~>": {
        const seg = m[2].split(".").map((x) =>
          parseInt(x, 10) || 0);
        const upper = seg.length >= 3
          ? `${seg[0]}.${seg[1] + 1}.0`
          : `${seg[0] + 1}.0.0`;
        return cmp >= 0 && rbCmpVersion(clean, upper) < 0;
      }
      default: return cmp === 0;
    }
  });
}

function rbEmitSpec(
  specs: FindingSpec[], ruleId: string, file: string,
  line: number, evidence: string, note: string,
  classification: RubyClassification = "POTENTIAL",
  options: RubyOptions = {},
): void {
  if (options.disabledRules?.includes(ruleId)) return;
  if (options.enabledOnly && !options.enabledOnly.includes(ruleId)) {
    return;
  }
  const suppressed = options.suppressions?.some((s) =>
    s.ruleId === ruleId && (!s.file || s.file === file) &&
    (s.line === undefined || s.line === line));
  if (suppressed) return;
  const meta = RUBY_RULE_MAP.get(ruleId);
  if (!meta) return;
  specs.push({
    id: ruleId, ruleId, category: meta.category,
    severity: meta.severity,
    confidence: classification === "CONFIRMED" ? 90 :
      classification === "POTENTIAL" ? 70 : 60,
    language: "ruby", analyzerVersion: RUBY_ANALYZER_VERSION,
    referenceValue: file, line, column: 1,
    evidence: redact(evidence).slice(0, 300),
    explanation: rbLs(
      `${meta.description.bn} [${classification}] ${note}`,
      `${meta.description.en} [${classification}] ${note}`),
    remediation: meta.remediation,
    verification: classification === "CONFIRMED"
      ? "CONFIRMED" : "POTENTIAL",
    cwe: meta.cwe,
  });
}

interface GemDecl {
  name: string; constraints: string[]; line: number;
  gitUrl?: string; gitRef?: string; github?: string;
  path?: string; source?: string; groups: string[];
}

function parseGemfileDecls(code: string): {
  gems: GemDecl[]; sources: { url: string; line: number }[];
  rubyVersion: string; evalGemfileLine: number;
} {
  // Declarative parse with the Ruby AST — Gemfile code is
  // never executed.
  const unit = parseRuby(code, "Gemfile");
  const gems: GemDecl[] = [];
  const sources: { url: string; line: number }[] = [];
  let rubyVersion = "";
  let evalGemfileLine = 0;
  const constStr = (n: RbNode | undefined): string =>
    n?.kind === "literal" ? String(n.extra?.value ?? "") :
    n?.kind === "symbol" ? n.name ?? "" : "";
  const walkDecls = (node: RbNode, sourceCtx: string,
                     groups: string[]) => {
    if (node.kind === "call") {
      const args = rbArgs(node);
      if (node.name === "source" && args[0]) {
        const url = constStr(args[0]);
        sources.push({ url, line: node.line });
        const block = rbBlock(node);
        if (block) {
          for (const child of block.children) {
            walkDecls(child, url, groups);
          }
        }
        return;
      }
      if (node.name === "ruby" && args[0]) {
        rubyVersion = constStr(args[0]);
        return;
      }
      if (node.name === "eval_gemfile") {
        evalGemfileLine = node.line;
        return;
      }
      if (node.name === "group") {
        const names = args.map(constStr).filter(Boolean);
        const block = rbBlock(node);
        if (block) {
          for (const child of block.children) {
            walkDecls(child, sourceCtx, [...groups, ...names]);
          }
        }
        return;
      }
      if (node.name === "gem" && args[0]) {
        const decl: GemDecl = {
          name: constStr(args[0]),
          constraints: [],
          line: node.line,
          source: sourceCtx || undefined,
          groups,
        };
        for (const a of args.slice(1)) {
          if (a.kind === "literal") {
            decl.constraints.push(constStr(a));
          } else if (a.kind === "pair") {
            const key = String(a.extra?.key ?? "");
            const val = constStr(a.children[1]);
            if (key === "git") decl.gitUrl = val;
            if (key === "github") {
              decl.github = val;
              decl.gitUrl = `https://github.com/${val}.git`;
            }
            if (key === "ref" || key === "branch" ||
                key === "tag") {
              decl.gitRef = key === "branch"
                ? `branch:${val}` : val;
            }
            if (key === "path") decl.path = val;
            if (key === "source") decl.source = val;
          } else if (a.kind === "hash") {
            for (const p of a.children) {
              if (p.kind !== "pair") continue;
              const key = String(p.extra?.key ?? "");
              const val = constStr(p.children[1]);
              if (key === "git") decl.gitUrl = val;
              if (key === "github") {
                decl.github = val;
                decl.gitUrl = `https://github.com/${val}.git`;
              }
              if (key === "ref" || key === "branch" ||
                  key === "tag") {
                decl.gitRef = key === "branch"
                  ? `branch:${val}` : val;
              }
              if (key === "path") decl.path = val;
              if (key === "source") decl.source = val;
            }
          }
        }
        if (decl.name) gems.push(decl);
        return;
      }
    }
    for (const child of node.children) {
      walkDecls(child, sourceCtx, groups);
    }
  };
  walkDecls(unit.program, "", []);
  return { gems, sources, rubyVersion, evalGemfileLine };
}

function parseGemfileLock(code: string): {
  deps: RubyDependency[]; hasChecksums: boolean;
  gitRevisions: { line: number; revision: string }[];
  rubyVersion: string;
} {
  const deps: RubyDependency[] = [];
  const gitRevisions: { line: number; revision: string }[] = [];
  let hasChecksums = false;
  let rubyVersion = "";
  let section = "";
  let inSpecs = false;
  let currentSource = "https://rubygems.org";
  const lines = code.split(/\r?\n/);
  lines.forEach((line, idx) => {
    if (/^CHECKSUMS/.test(line)) hasChecksums = true;
    const sectionMatch = line.match(
      /^(GIT|PATH|GEM|PLATFORMS|DEPENDENCIES|RUBY VERSION|BUNDLED WITH|CHECKSUMS)\s*$/);
    if (sectionMatch) {
      section = sectionMatch[1];
      inSpecs = false;
      currentSource = section === "GIT" ? "git" :
        section === "PATH" ? "path" : "https://rubygems.org";
      return;
    }
    if (/^\s+remote:\s*(.+)$/.test(line)) {
      currentSource = line.match(/remote:\s*(.+)$/)![1].trim();
      return;
    }
    const rev = line.match(/^\s+revision:\s*(\S+)\s*$/);
    if (rev && section === "GIT") {
      gitRevisions.push({ line: idx + 1, revision: rev[1] });
      return;
    }
    if (/^\s+specs:\s*$/.test(line)) {
      inSpecs = true;
      return;
    }
    if (section === "RUBY VERSION") {
      const m = line.match(/ruby\s+([\d.]+)/);
      if (m) rubyVersion = m[1];
      return;
    }
    if (inSpecs) {
      // Top-level spec entries are indented by 4 spaces;
      // transitive constraints by 6.
      const m = line.match(/^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)/);
      if (m) {
        deps.push({
          name: m[1], version: m[2], line: idx + 1,
          file: "Gemfile.lock", kind: "lock",
          source: currentSource,
          purl: `pkg:gem/${encodeURIComponent(m[1])}@${encodeURIComponent(m[2])}`,
          direct: false,
        });
      }
    }
    if (section === "DEPENDENCIES") {
      const m = line.match(/^ {2}([A-Za-z0-9_.-]+)(?: \(([^)]+)\))?!?\s*$/);
      if (m) {
        const existing = deps.find((d) => d.name === m[1]);
        if (existing) existing.direct = true;
      }
    }
  });
  return { deps, hasChecksums, gitRevisions, rubyVersion };
}

export function parseRubyDependencies(
  files: RubyFileInput[],
): RubyDependencyParse {
  const dependencies: RubyDependency[] = [];
  let rubyVersion = "";
  let hasGemfile = false;
  let hasLockfile = false;
  const sources: string[] = [];
  for (const f of files) {
    const base = (f.filename.split("/").pop() ?? "").toLowerCase();
    if (base === "gemfile") {
      hasGemfile = true;
      const parsed = parseGemfileDecls(f.code);
      if (parsed.rubyVersion) rubyVersion = parsed.rubyVersion;
      for (const s of parsed.sources) sources.push(s.url);
      for (const g of parsed.gems) {
        const constraint = g.constraints.join(", ");
        const pinned = constraint.match(/^=?\s*([\d.]+)$/)?.[1] ??
          constraint.match(/~>\s*([\d.]+)/)?.[1] ?? "";
        dependencies.push({
          name: g.name,
          version: pinned,
          line: g.line, file: f.filename, kind: "gemfile",
          source: g.gitUrl ?? g.path ?? g.source ??
            "https://rubygems.org",
          purl: `pkg:gem/${encodeURIComponent(g.name)}` +
            (pinned ? `@${encodeURIComponent(pinned)}` : ""),
          constraint, direct: true,
          gitUrl: g.gitUrl, gitRef: g.gitRef, path: g.path,
        });
      }
    } else if (base === "gemfile.lock") {
      hasLockfile = true;
      const parsed = parseGemfileLock(f.code);
      if (parsed.rubyVersion && !rubyVersion) {
        rubyVersion = parsed.rubyVersion;
      }
      for (const d of parsed.deps) {
        dependencies.push({ ...d, file: f.filename });
      }
    } else if (base.endsWith(".gemspec")) {
      const unit = parseRuby(f.code, f.filename);
      walkRuby(unit.program, (n) => {
        if (n.kind !== "call") return;
        if (!["add_dependency", "add_runtime_dependency",
              "add_development_dependency"].includes(n.name ?? "")) {
          return;
        }
        const args = rbArgs(n);
        const name = args[0]?.kind === "literal"
          ? String(args[0].extra?.value ?? "") : "";
        if (!name) return;
        const constraints = args.slice(1)
          .filter((a) => a.kind === "literal")
          .map((a) => String(a.extra?.value ?? ""));
        dependencies.push({
          name,
          version: constraints[0]?.replace(/^[~>=< ]+/, "") ?? "",
          line: n.line, file: f.filename, kind: "gemspec",
          source: "https://rubygems.org",
          purl: `pkg:gem/${encodeURIComponent(name)}`,
          constraint: constraints.join(", "), direct: true,
        });
      });
    } else if (base === ".ruby-version") {
      rubyVersion = f.code.trim().replace(/^ruby-/, "");
    }
  }
  return {
    dependencies, rubyVersion, hasGemfile, hasLockfile,
    railsDetected: dependencies.some((d) => d.name === "rails"),
    sources,
  };
}

export function analyzeRubyDependencySpecs(
  files: RubyFileInput[], options: RubyOptions = {},
): { specs: FindingSpec[]; dependencies: number;
     parse: RubyDependencyParse } {
  const specs: FindingSpec[] = [];
  const parse = parseRubyDependencies(files);
  const gemfile = files.find((f) =>
    (f.filename.split("/").pop() ?? "").toLowerCase() ===
    "gemfile");
  const lockFile = files.find((f) =>
    (f.filename.split("/").pop() ?? "").toLowerCase() ===
    "gemfile.lock");
  const rubyVersionFile = files.find((f) =>
    (f.filename.split("/").pop() ?? "").toLowerCase() ===
    ".ruby-version");
  const bundleConfig = files.find((f) =>
    /\.bundle\/config$/i.test(f.filename));

  if (gemfile) {
    const parsed = parseGemfileDecls(gemfile.code);
    const lines = gemfile.code.split(/\r?\n/);
    for (const s of parsed.sources) {
      if (/^http:\/\//i.test(s.url)) {
        rbEmitSpec(specs, "GEM-318", gemfile.filename, s.line,
          `source '${s.url}'`,
          "Gem source is fetched over cleartext http.",
          "CONFIRMED", options);
      } else if (!/rubygems\.org/i.test(s.url)) {
        rbEmitSpec(specs, "GEM-303", gemfile.filename, s.line,
          `source '${s.url}'`,
          "Custom gem source; verify provenance and TLS.",
          "POTENTIAL", options);
      }
    }
    if (parsed.sources.length > 1 &&
        parsed.gems.some((g) => !g.source && !g.gitUrl &&
          !g.path)) {
      rbEmitSpec(specs, "GEM-311", gemfile.filename,
        parsed.sources[1].line,
        parsed.sources.map((s) => s.url).join(", "),
        "Multiple sources with unscoped gems allow dependency confusion; scope gems to their source block.",
        "POTENTIAL", options);
    }
    if (parsed.evalGemfileLine) {
      rbEmitSpec(specs, "GEM-320", gemfile.filename,
        parsed.evalGemfileLine, "eval_gemfile",
        "eval_gemfile dynamically loads another Gemfile; audit that file too.",
        "OBSERVATION", options);
    }
    for (const g of parsed.gems) {
      const evidence = (lines[g.line - 1] ??
        `gem '${g.name}'`).trim();
      if (g.gitUrl) {
        if (/^http:\/\//i.test(g.gitUrl)) {
          rbEmitSpec(specs, "GEM-318", gemfile.filename, g.line,
            evidence,
            `Git gem '${g.name}' fetched over cleartext http.`,
            "CONFIRMED", options);
        }
        const pinned = g.gitRef &&
          (/^[0-9a-f]{40}$/i.test(g.gitRef) ||
           /^v?\d+\.\d+/.test(g.gitRef));
        if (!pinned) {
          rbEmitSpec(specs, "GEM-301", gemfile.filename, g.line,
            evidence,
            `Git gem '${g.name}' ref '${g.gitRef ?? "(none)"}' is not pinned to a commit/tag.`,
            "POTENTIAL", options);
        }
      }
      if (g.path) {
        rbEmitSpec(specs, "GEM-302", gemfile.filename, g.line,
          evidence,
          `Path gem '${g.name}' -> ${g.path} (local provenance).`,
          "OBSERVATION", options);
      }
      if (g.source && !/rubygems\.org/i.test(g.source) &&
          !g.gitUrl && !g.path) {
        rbEmitSpec(specs, "GEM-303", gemfile.filename, g.line,
          evidence,
          `Gem '${g.name}' comes from custom source ${g.source}.`,
          "POTENTIAL", options);
      }
      const constraint = g.constraints.join(", ");
      if (!g.gitUrl && !g.path && !constraint) {
        rbEmitSpec(specs, "GEM-304", gemfile.filename, g.line,
          evidence,
          `Gem '${g.name}' has no version constraint.`,
          "POTENTIAL", options);
      }
      if (/^>=\s*[\d.]+$/.test(constraint.trim())) {
        rbEmitSpec(specs, "GEM-305", gemfile.filename, g.line,
          evidence,
          `Gem '${g.name}' constraint '${constraint}' has no upper bound.`,
          "POTENTIAL", options);
      }
      if (/-(alpha|beta|rc|dev|pre)\b|\.(alpha|beta|rc)\d*/i
          .test(constraint)) {
        rbEmitSpec(specs, "GEM-319", gemfile.filename, g.line,
          evidence,
          `Gem '${g.name}' uses a pre-release constraint '${constraint}'.`,
          "OBSERVATION", options);
      }
    }
    if (!parse.hasLockfile) {
      rbEmitSpec(specs, "GEM-306", gemfile.filename, 1,
        "Gemfile",
        "Gemfile supplied without Gemfile.lock (resolution not reproducible from supplied files).",
        "OBSERVATION", options);
    }
    if (!parsed.rubyVersion && !rubyVersionFile) {
      rbEmitSpec(specs, "GEM-315", gemfile.filename, 1,
        "Gemfile",
        "No ruby directive in Gemfile and no .ruby-version supplied.",
        "OBSERVATION", options);
    }
  }
  if (lockFile) {
    const parsed = parseGemfileLock(lockFile.code);
    for (const rev of parsed.gitRevisions) {
      if (!/^[0-9a-f]{40}$/i.test(rev.revision)) {
        rbEmitSpec(specs, "GEM-307", lockFile.filename, rev.line,
          `revision: ${rev.revision}`,
          "GIT revision in Gemfile.lock is not a full commit SHA.",
          "POTENTIAL", options);
      }
    }
    if (!parsed.hasChecksums && parsed.deps.length) {
      rbEmitSpec(specs, "GEM-316", lockFile.filename, 1,
        "Gemfile.lock",
        "Gemfile.lock has no CHECKSUMS section (older Bundler); regenerate with a current Bundler for integrity checks.",
        "OBSERVATION", options);
    }
  }
  for (const f of files) {
    const base = (f.filename.split("/").pop() ?? "").toLowerCase();
    if (base.endsWith(".gemspec")) {
      const lines = f.code.split(/\r?\n/);
      const extLine = lines.findIndex((l) =>
        /\.extensions\s*=/.test(l));
      if (extLine >= 0) {
        rbEmitSpec(specs, "GEM-308", f.filename, extLine + 1,
          lines[extLine].trim(),
          "Gemspec declares native extensions; build-time code runs on install (never executed by this analyzer).",
          "OBSERVATION", options);
      }
      if (!/required_ruby_version/.test(f.code)) {
        rbEmitSpec(specs, "GEM-317", f.filename, 1,
          base,
          "Gemspec does not declare required_ruby_version.",
          "OBSERVATION", options);
      }
      const unit = parseRuby(f.code, f.filename);
      walkRuby(unit.program, (n) => {
        if (n.kind !== "call") return;
        if (!["add_dependency", "add_runtime_dependency"]
            .includes(n.name ?? "")) return;
        const args = rbArgs(n);
        const constraints = args.slice(1)
          .filter((a) => a.kind === "literal")
          .map((a) => String(a.extra?.value ?? ""));
        const name = args[0]?.kind === "literal"
          ? String(args[0].extra?.value ?? "") : "";
        if (!constraints.length ||
            constraints.every((c) => /^>=/.test(c.trim()))) {
          rbEmitSpec(specs, "GEM-314", f.filename, n.line,
            (lines[n.line - 1] ?? "").trim(),
            `Gemspec dependency '${name}' has no bounded version constraint.`,
            "POTENTIAL", options);
        }
      });
    }
  }
  if (bundleConfig) {
    const lines = bundleConfig.code.split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (/BUNDLE_[A-Z_]*__[A-Z_]*:\s*\S+:\S+@/.test(line) ||
          /https?:\/\/[^/\s:]+:[^/\s@]+@/.test(line) ||
          /BUNDLE_MIRROR.*http:\/\//i.test(line)) {
        rbEmitSpec(specs, "GEM-310", bundleConfig.filename,
          idx + 1, line.trim(),
          ".bundle/config contains embedded credentials or a cleartext mirror (value redacted).",
          "CONFIRMED", options);
      }
    });
  }
  // Ruby version EOL.
  const rv = parse.rubyVersion;
  if (rv && rbCmpVersion(rv.replace(/[^0-9.]/g, ""), "3.1") < 0 &&
      /\d/.test(rv)) {
    const file = rubyVersionFile?.filename ??
      gemfile?.filename ?? ".ruby-version";
    rbEmitSpec(specs, "GEM-309", file, 1,
      `ruby ${rv}`,
      `Ruby ${rv} is end-of-life (security fixes ended); upgrade to a supported Ruby (>= 3.1, preferably current).`,
      "POTENTIAL", options);
  }
  // Imported advisory / outdated intel only.
  for (const dep of parse.dependencies) {
    if (!dep.version) continue;
    for (const entry of options.intel ?? []) {
      if (entry.package.toLowerCase() !== dep.name.toLowerCase()) {
        continue;
      }
      if (entry.affected &&
          rubyVersionAffected(dep.version, entry.affected)) {
        rbEmitSpec(specs, "GEM-312", dep.file, dep.line,
          `${dep.name} ${dep.version} (${dep.purl})`,
          `Matches imported advisory ${entry.id ?? "(no id)"}` +
          `${entry.title ? ` — ${entry.title}` : ""}` +
          ` (affected ${entry.affected}` +
          `${entry.fixedVersion ? `, fixed in ${entry.fixedVersion}` : ""}` +
          `; source ${entry.source ?? "imported intel"}` +
          `${entry.published ? `, published ${entry.published}` : ""}).`,
          "CONFIRMED", options);
        const spec = specs[specs.length - 1];
        if (spec && entry.severity) spec.severity = entry.severity;
      }
      if (entry.latestVersion &&
          rbCmpVersion(dep.version, entry.latestVersion) < 0) {
        rbEmitSpec(specs, "GEM-313", dep.file, dep.line,
          `${dep.name} ${dep.version} (${dep.purl})`,
          `Outdated versus imported latest version ${entry.latestVersion} (source ${entry.source ?? "imported intel"}${entry.published ? `, ${entry.published}` : ""}).`,
          "OBSERVATION", options);
      }
    }
  }
  const seen = new Set<string>();
  const deduped = specs.filter((s) => {
    const key = `${s.ruleId}|${s.referenceValue}|${s.line}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return {
    specs: deduped,
    dependencies: parse.dependencies.length,
    parse,
  };
}

export function analyzeRubyConfigSpecs(
  files: RubyFileInput[], options: RubyOptions = {},
  units: RbUnit[] = [],
): FindingSpec[] {
  const specs: FindingSpec[] = [];
  void units;
  for (const f of files) {
    const base = (f.filename.split("/").pop() ?? "").toLowerCase();
    const lines = f.code.split(/\r?\n/);
    if (base === "master.key") {
      rbEmitSpec(specs, "RAILS-215", f.filename, 1,
        "config/master.key (contents redacted)",
        "master.key decrypts credentials.yml.enc; remove it from the repository, rotate credentials, and inject it via RAILS_MASTER_KEY/secret manager.",
        "CONFIRMED", options);
      continue;
    }
    if (base === "credentials.yml.enc") {
      // Encrypted credentials are safe to commit — no finding.
      continue;
    }
    if (base === "secrets.yml") {
      lines.forEach((line, idx) => {
        const m = line.match(
          /secret_key_base:\s*['"]?([^\s'"]{8,})/);
        if (m && !/<%|ENV|credentials/i.test(m[1]) &&
            !RB_PLACEHOLDER.test(m[1])) {
          rbEmitSpec(specs, "RAILS-214", f.filename, idx + 1,
            "secret_key_base: [redacted]",
            "secret_key_base is hardcoded in secrets.yml (value redacted).",
            "CONFIRMED", options);
        }
      });
      continue;
    }
    if (base === "database.yml" || base === "cable.yml") {
      lines.forEach((line, idx) => {
        const m = line.match(/password:\s*['"]?([^\s'"]{4,})/i);
        if (m && !/<%|ENV|credentials/i.test(m[1]) &&
            !RB_PLACEHOLDER.test(m[1])) {
          rbEmitSpec(specs, "RAILS-216", f.filename, idx + 1,
            "password: [redacted]",
            "Database password is hardcoded in YAML config; use ENV/Rails credentials (value redacted).",
            "CONFIRMED", options);
        }
        const url = line.match(
          /url:\s*['"]?[a-z]+:\/\/[^/\s:@]+:([^/\s@]+)@/i);
        if (url && !/<%|ENV/i.test(url[1])) {
          rbEmitSpec(specs, "RAILS-216", f.filename, idx + 1,
            "url: [credentials redacted]",
            "Database URL embeds a password in YAML config (value redacted).",
            "CONFIRMED", options);
        }
      });
      continue;
    }
    if (base === ".env") {
      lines.forEach((line, idx) => {
        const m = line.match(
          /^([A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY)[A-Z0-9_]*)=(.{8,})$/i);
        if (m && !RB_PLACEHOLDER.test(m[2])) {
          rbEmitSpec(specs, "SRC-001", f.filename, idx + 1,
            `${m[1]}=[redacted]`,
            ".env file contains a secret value; ensure it is not committed and rotate if exposed.",
            "POTENTIAL", options);
        }
      });
      continue;
    }
    // Ruby config files (environments/initializers/routes) are
    // analyzed as Ruby source through the AST engine.
    if (base.endsWith(".rb")) {
      const { specs: rbSpecs } = analyzeRubySpecs([f], options);
      specs.push(...rbSpecs);
    }
  }
  const seen = new Set<string>();
  return specs.filter((s) => {
    const key = `${s.ruleId}|${s.referenceValue}|${s.line}|${s.column}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function analyzeRubyProject(
  files: RubyFileInput[], options: RubyOptions = {},
): AnalysisResult {
  const sourceFiles = files.filter((f) =>
    isRubySourceFile(f.filename) && !isRubyManifest(f.filename));
  const manifestFiles = files.filter((f) =>
    isRubyManifest(f.filename));
  const configFiles = files.filter((f) =>
    isRubyConfigFile(f.filename) &&
    !sourceFiles.includes(f));
  const depParse = parseRubyDependencies(manifestFiles);
  const opts: RubyOptions = {
    ...options,
    deps: options.deps ??
      depParse.dependencies.map((d) => d.name),
  };
  const { specs, units, frameworks } = analyzeRubySpecs(
    sourceFiles, opts);
  const dep = analyzeRubyDependencySpecs(manifestFiles, opts);
  const configSpecs = analyzeRubyConfigSpecs(
    configFiles, opts, units);
  const allSpecs = [...specs, ...dep.specs, ...configSpecs];
  const hints = [...new Set(
    units.flatMap((u) => u.languageHints))];
  return makeResult("web-source",
    { kind: "source", value: files[0]?.filename ?? "ruby-project" },
    allSpecs, {
      language: "ruby",
      method: "Ruby AST + flow-sensitive AST data-flow + Rails/Sinatra/Hanami/Grape/Roda/Rack + ERB templates + static Gemfile/Gemfile.lock/gemspec analysis (Phase 53, own parser not Prism/Ripper/RubyVM); scanned code never executed, bundle/Gemfile/gem scripts never run, gems never loaded",
      rubyRules: String(RUBY_RULES.length),
      rubyFiles: String(sourceFiles.length),
      frameworks: frameworks.join(", ") || "none detected",
      rails: frameworks.includes("Rails") || depParse.railsDetected
        ? "detected" : "not detected",
      languageVersion: hints.length
        ? `syntax hints: ${hints.join("; ")}`
        : depParse.rubyVersion
          ? `declared Ruby ${depParse.rubyVersion}`
          : "no version-specific syntax detected",
      dependencies: String(dep.dependencies),
      dependencyPurls: depParse.dependencies
        .map((d) => d.purl).slice(0, 20).join(", ") || "none",
      configFiles: configFiles.map((f) => f.filename)
        .join(", ") || "none supplied",
      advisorySources: (options.intel?.length
        ? `imported intel (${options.intel.length} entries; source/freshness cited per finding)`
        : "built-in advisory dataset is empty (no invented entries); import OSV/NVD/GitHub Advisory intel to match"),
      limitations: RB_LIMITATIONS,
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; OBSERVATION = hardening note; credentials.yml.enc is encrypted and safe, master.key is not",
    });
}

/* ============================ reports ============================ */
function rbSeveritySummary(result: AnalysisResult): string {
  const counts: Record<string, number> = {};
  for (const f of result.findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .filter((s) => counts[s])
    .map((s) => `${s} ${counts[s]}`).join(", ") || "no findings";
}
export function rubyReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD Ruby & Rails Security Report",
    analyzerVersion: RUBY_ANALYZER_VERSION,
    ruleVersion: RUBY_RULE_VERSION,
    rubyParserVersion: RUBY_PARSER_VERSION,
    generatedAt: new Date().toISOString(),
    summary: rbSeveritySummary(result),
    limitations: RB_LIMITATIONS,
    result,
  }, null, 2);
}
export function rubyReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) =>
    [f.ruleId ?? f.findingId, f])).entries()]
    .map(([id, f]) => {
      const meta = RUBY_RULE_MAP.get(id);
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
          tags: ["security", "ruby", "rails"] },
      };
    });
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "SafePhone BD Ruby & Rails Analyzer",
        version: RUBY_ANALYZER_VERSION,
        informationUri: "https://darkibrahim193-tech.github.io/",
        rules,
      } },
      results: result.findings.map((f) => ({
        ruleId: f.ruleId ?? f.findingId,
        level: f.severity === "CRITICAL" || f.severity === "HIGH"
          ? "error" : f.severity === "MEDIUM" ? "warning" : "note",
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
export function rubyReportCsv(result: AnalysisResult): string {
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
export function rubyReportHtml(result: AnalysisResult): string {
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
    `<meta charset="utf-8"><title>SafePhone BD Ruby &amp; ` +
    `Rails Report</title></head><body>` +
    `<h1>SafePhone BD — Ruby &amp; Rails Security Report</h1>` +
    `<h2>Executive summary</h2><p>Analyzer ` +
    `${RUBY_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} ` +
    `findings (${rbSeveritySummary(result)}). Scanned code ` +
    `was never executed or uploaded; bundle/Gemfile/gem ` +
    `scripts never ran and gems were never loaded. Known ` +
    `limitations: ${esc(RB_LIMITATIONS)}</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6">` +
    `<thead><tr><th>Rule</th><th>Severity</th><th>CWE</th>` +
    `<th>Location</th><th>Evidence</th><th>Explanation</th>` +
    `<th>Remediation</th></tr></thead><tbody>${rows}</tbody>` +
    `</table></body></html>`;
}
/** Real zero-dependency PDF 1.4 generation (same engine as
 * Phase 45-52, paginated text report with computed xref). */
export function rubyReportPdf(result: AnalysisResult): Uint8Array {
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
    "SafePhone BD - Ruby & Rails Security Report",
    `Analyzer ${RUBY_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${rbSeveritySummary(result)})`,
    "Scanned code was never executed; bundle/Gemfile/gem scripts never ran.",
    "Own TypeScript parser, NOT Prism/Ripper/RubyVM (no semantic claim).",
    "credentials.yml.enc is encrypted and safe; master.key is not.",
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
export function benchmarkRuby(files: RubyFileInput[]): {
  files: number; loc: number; parseMs: number;
  analyzeMs: number; dependencyMs: number; findings: number;
} {
  const loc = files.reduce(
    (n, f) => n + f.code.split(/\r?\n/).length, 0);
  const t0 = performance.now();
  for (const f of files) {
    if (isRubySourceFile(f.filename)) {
      parseRuby(f.code, f.filename);
    }
  }
  const t1 = performance.now();
  const projectResult = analyzeRubyProject(files);
  const t2 = performance.now();
  analyzeRubyDependencySpecs(
    files.filter((f) => isRubyManifest(f.filename)));
  const t3 = performance.now();
  return {
    files: files.length, loc,
    parseMs: Math.round((t1 - t0) * 10) / 10,
    analyzeMs: Math.round((t2 - t1) * 10) / 10,
    dependencyMs: Math.round((t3 - t2) * 10) / 10,
    findings: projectResult.findings.length,
  };
}
