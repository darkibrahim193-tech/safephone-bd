/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 49 — Professional Rust Source Code Security Analyzer.
 *
 * Genuine Rust lexer + recursive-descent/Pratt parser in
 * TypeScript producing a real AST (modules/crates, structs,
 * enums, unions, traits/impls incl. unsafe impl, generics +
 * lifetimes + where clauses, ownership/borrow syntax, pattern
 * matching, closures, async/await, declarative macros parsed as
 * token trees with known macro invocations parsed structurally,
 * attributes, unsafe blocks/fns/traits, extern FFI blocks,
 * cfg conditional-compilation awareness), practical flow-
 * sensitive AST data-flow with interprocedural/cross-file
 * summaries (this is NOT rustc HIR/MIR and not a borrow
 * checker — no semantic compiler claim), unsafe-code auditing
 * (inventory + SAFETY contracts + invariant-violation evidence;
 * unsafe presence alone is INFO inventory, never a
 * vulnerability), ownership/lifetime/concurrency/async checks
 * focused on unsafe boundaries and logical errors in code that
 * can compile, framework-context rules (std::net/tokio/hyper/
 * reqwest/rustls, Actix/Axum/Rocket/Warp/Poem only where
 * dedicated rules + fixtures exist) and static Cargo.toml /
 * Cargo.lock / workspace / .cargo/config analysis. Runs fully
 * offline (browser PWA + CLI); scanned Rust projects, build.rs,
 * procedural macros and tests are NEVER executed, dependencies
 * are never installed, source is never uploaded, and no Rust
 * toolchain/runtime is bundled into Android/Web. The existing
 * Rust shared security core (Phase 09, WASM + JNI) is untouched
 * and not duplicated. No LLM, no paid APIs. Evidence secrets
 * are always redacted.
 *
 * Honest limits: rustc parser/HIR/MIR, rust-analyzer, syn/
 * quote/proc-macro2 and Clippy need the Rust toolchain/native
 * execution (proc-macros execute code), unavailable in the
 * offline browser PWA on the phone — so they are intentionally
 * not used. Macro invocations are analyzed at source level,
 * never expanded; declarative macro bodies are token trees.
 * Name-based resolution within supplied files; documented
 * syntax recovery for malformed files with labelled token
 * fallback. Edition syntax fixtures cover Rust 2018
 * (async/await, dyn Trait), 2021 (disjoint closure captures,
 * panic payloads) and 2024 (gen blocks, unsafe extern blocks,
 * let chains) as genuinely parsed. Concurrency findings are
 * potential/manual-review unless evidence is concrete — no
 * race-detector or borrow-checker proof claim. Ordinary safe
 * code the compiler would reject is not reported as an
 * exploitable vulnerability. */

export const RUST_ANALYZER_VERSION = "2.0.0";
export const RUST_RULE_VERSION = "1.0.0";

const rsLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface RustToken {
  type: "id" | "str" | "char" | "num" | "sym" | "lifetime" | "eof";
  value: string; line: number; col: number;
  /** decoded string literal value when type==="str" */
  decoded?: string;
}
export interface RustDiagnostic { line: number; col: number; message: string }
export interface RustComment { line: number; endLine: number; text: string }

const RUST_MAX_TOKENS = 800000;
const RUST_OPS = [
  "..=", "...", "<<=", ">>=", "::", "->", "=>", "..", "&&", "||",
  "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "&=",
  "|=", "^=", "<<", ">>",
  "+", "-", "*", "/", "%", "&", "|", "^", "!", "=", "<", ">",
  "(", ")", "[", "]", "{", "}", ",", ";", ":", ".", "#", "?",
  "@", "$", "~",
];

function decodeRustString(raw: string): string {
  return raw.replace(/\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)/g,
    (_m, esc: string) => {
      switch (esc) {
        case "n": return "\n"; case "t": return "\t";
        case "r": return "\r"; case "\\": return "\\";
        case '"': return '"'; case "'": return "'";
        case "0": return "\0";
        default:
          if (esc.startsWith("x")) {
            return String.fromCharCode(parseInt(esc.slice(1), 16));
          }
          if (esc.startsWith("u{")) {
            const cp = parseInt(esc.slice(2, -1).replace(/_/g, ""), 16);
            return Number.isFinite(cp) ? String.fromCodePoint(cp) : esc;
          }
          return esc;
      }
    });
}

export function lexRust(code: string): {
  tokens: RustToken[]; diagnostics: RustDiagnostic[];
  comments: RustComment[];
} {
  const tokens: RustToken[] = [];
  const diagnostics: RustDiagnostic[] = [];
  const comments: RustComment[] = [];
  const src = code.replace(/\r\n?/g, "\n");
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  const push = (t: RustToken) => tokens.push(t);
  const isIdStart = (c: string) => /[A-Za-z_\u0080-\uffff]/.test(c);
  const isIdChar = (c: string) => /[A-Za-z0-9_\u0080-\uffff]/.test(c);

  while (i < src.length && tokens.length < RUST_MAX_TOKENS) {
    const ch = src[i];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\f") {
      adv(1); continue;
    }
    const startLine = line, startCol = col();
    // comments (nested block comments are Rust-specific)
    if (src.startsWith("//", i)) {
      let text = "";
      while (i < src.length && src[i] !== "\n") { text += src[i]; adv(1); }
      comments.push({ line: startLine, endLine: startLine, text });
      continue;
    }
    if (src.startsWith("/*", i)) {
      let depth = 0;
      let text = "";
      while (i < src.length) {
        if (src.startsWith("/*", i)) { depth++; text += "/*"; adv(2); }
        else if (src.startsWith("*/", i)) {
          depth--; text += "*/"; adv(2);
          if (depth === 0) break;
        } else { text += src[i]; adv(1); }
      }
      if (depth > 0) {
        diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated block comment" });
      }
      comments.push({ line: startLine, endLine: line, text });
      continue;
    }
    // raw identifiers r#fn, raw/byte strings r#".."#, b"..", br#".."#
    if (isIdStart(ch)) {
      let word = "";
      let j = i;
      while (j < src.length && isIdChar(src[j])) { word += src[j]; j++; }
      const after = src[j] ?? "";
      if ((word === "r" || word === "br") && (after === '"' || after === "#")) {
        // raw string: r".." r#".."# br#".."#
        let hashes = 0;
        let k = j;
        while (src[k] === "#") { hashes++; k++; }
        if (src[k] === '"') {
          adv(k - i + 1);
          const closer = '"' + "#".repeat(hashes);
          const end = src.indexOf(closer, i);
          let raw: string;
          if (end < 0) {
            raw = src.slice(i);
            diagnostics.push({ line: startLine, col: startCol,
              message: "unterminated raw string literal" });
            adv(src.length - i);
          } else {
            raw = src.slice(i, end);
            adv(end - i + closer.length);
          }
          push({ type: "str", value: raw, decoded: raw,
            line: startLine, col: startCol });
          continue;
        }
      }
      if (word === "r" && after === "#" && isIdStart(src[j + 1] ?? "")) {
        adv(j - i + 1); // consume r#
        let raw = "";
        while (i < src.length && isIdChar(src[i])) { raw += src[i]; adv(1); }
        push({ type: "id", value: raw, line: startLine, col: startCol });
        continue;
      }
      if ((word === "b" || word === "c") && after === '"') {
        adv(1); // prefix; string handled below by falling through
        // consume the string literal now
        adv(1);
        let raw = "";
        let closed = false;
        while (i < src.length) {
          const c = src[i];
          if (c === "\\") { raw += src.slice(i, i + 2); adv(2); continue; }
          if (c === '"') { adv(1); closed = true; break; }
          if (c === "\n") break;
          raw += c; adv(1);
        }
        if (!closed) diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated string literal" });
        push({ type: "str", value: raw, decoded: decodeRustString(raw),
          line: startLine, col: startCol });
        continue;
      }
      if (word === "b" && after === "'") {
        // byte char b'x'
        adv(2);
        let raw = "";
        while (i < src.length && src[i] !== "'" && src[i] !== "\n") {
          if (src[i] === "\\") { raw += src.slice(i, i + 2); adv(2); }
          else { raw += src[i]; adv(1); }
        }
        if (src[i] === "'") adv(1);
        push({ type: "char", value: raw, decoded: decodeRustString(raw),
          line: startLine, col: startCol });
        continue;
      }
      adv(word.length);
      push({ type: "id", value: word, line: startLine, col: startCol });
      continue;
    }
    if (ch === '"') {
      adv(1);
      let raw = "";
      let closed = false;
      while (i < src.length) {
        const c = src[i];
        if (c === "\\") {
          // string continuation \<newline> and escapes
          raw += src.slice(i, i + 2); adv(2); continue;
        }
        if (c === '"') { adv(1); closed = true; break; }
        if (c === "\n") break;
        raw += c; adv(1);
      }
      if (!closed) diagnostics.push({ line: startLine, col: startCol,
        message: "unterminated string literal" });
      push({ type: "str", value: raw, decoded: decodeRustString(raw),
        line: startLine, col: startCol });
      continue;
    }
    if (ch === "'") {
      // lifetime 'a / 'static vs char literal 'x' / '\n' / '\u{..}'
      const rest = src.slice(i, i + 12);
      const life = rest.match(/^'([A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_'])/);
      const isChar = /^'(\\.|[^'\\])'/.test(rest) ||
        /^'\\u\{[0-9a-fA-F_]+\}'/.test(rest);
      if (life && !isChar) {
        adv(1 + life[1].length);
        push({ type: "lifetime", value: "'" + life[1],
          line: startLine, col: startCol });
        continue;
      }
      adv(1);
      let raw = "";
      while (i < src.length && src[i] !== "'" && src[i] !== "\n") {
        if (src[i] === "\\") { raw += src.slice(i, i + 2); adv(2); }
        else { raw += src[i]; adv(1); }
      }
      if (src[i] === "'") adv(1);
      else diagnostics.push({ line: startLine, col: startCol,
        message: "unterminated char literal" });
      push({ type: "char", value: raw, decoded: decodeRustString(raw),
        line: startLine, col: startCol });
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let raw = "";
      while (i < src.length && /[0-9a-fA-FxXoObBeE._]/.test(src[i])) {
        if (src[i] === "." && src[i + 1] === ".") break;
        if (src[i] === "." && !/[0-9]/.test(src[i + 1] ?? "")) break;
        raw += src[i]; adv(1);
        if (/[eE]$/.test(raw) && (src[i] === "+" || src[i] === "-")) {
          raw += src[i]; adv(1);
        }
      }
      // type suffix (u8, usize, f64, ...)
      let suffix = "";
      while (i < src.length && /[A-Za-z0-9]/.test(src[i])) {
        suffix += src[i]; adv(1);
      }
      push({ type: "num", value: raw + suffix,
        line: startLine, col: startCol });
      continue;
    }
    let matched = "";
    for (const op of RUST_OPS) {
      if (src.startsWith(op, i)) { matched = op; break; }
    }
    if (matched) {
      push({ type: "sym", value: matched, line: startLine, col: startCol });
      adv(matched.length);
      continue;
    }
    diagnostics.push({ line: startLine, col: startCol,
      message: `unexpected character ${JSON.stringify(ch)}` });
    adv(1);
  }
  push({ type: "eof", value: "", line, col: col() });
  return { tokens, diagnostics, comments };
}

/* ============================ AST ============================ */
export interface RustNode {
  kind: string; name?: string; value?: string;
  line: number; col: number; endLine?: number;
  children: RustNode[];
  extra?: Record<string, unknown>;
}
export interface RustImport { path: string; alias: string; line: number }
export interface UnsafeSite {
  kind: "block" | "fn" | "trait" | "impl" | "extern-block";
  line: number; col: number; endLine: number;
  hasSafetyComment: boolean; context: string;
}
export interface RustUnit {
  filename: string;
  program: RustNode;
  diagnostics: RustDiagnostic[];
  declarations: number;
  imports: RustImport[];
  modules: string[];
  structs: RustNode[];
  enums: RustNode[];
  traits: RustNode[];
  impls: RustNode[];
  functions: RustNode[];
  unsafeSites: UnsafeSite[];
  unsafeLines: number;
  totalLines: number;
  editionHints: string[];
  comments: RustComment[];
  lines: string[];
}

function node(kind: string, tok: RustToken,
  extra?: Record<string, unknown>): RustNode {
  return { kind, line: tok.line, col: tok.col, children: [],
    ...(extra ? { extra } : {}) };
}

/* ============================ parser ============================ */
const RUST_KEYWORDS = new Set([
  "as", "async", "await", "break", "const", "continue", "crate", "dyn",
  "else", "enum", "extern", "false", "fn", "for", "gen", "if", "impl",
  "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
  "return", "self", "Self", "static", "struct", "super", "trait",
  "true", "type", "unsafe", "use", "where", "while", "yield",
  "abstract", "become", "box", "do", "final", "macro", "override",
  "priv", "typeof", "unsized", "virtual", "try", "union",
]);

class RustParser {
  toks: RustToken[];
  pos = 0;
  diags: RustDiagnostic[] = [];
  constructor(toks: RustToken[], diags: RustDiagnostic[]) {
    this.toks = toks;
    this.diags = diags;
  }
  peek(off = 0): RustToken {
    return this.toks[Math.min(this.pos + off, this.toks.length - 1)];
  }
  next(): RustToken {
    const t = this.toks[this.pos];
    if (this.pos < this.toks.length - 1) this.pos++;
    return t;
  }
  at(value: string): boolean { return this.peek().value === value; }
  atId(name: string): boolean {
    const t = this.peek();
    return t.type === "id" && t.value === name;
  }
  eat(value: string): boolean {
    if (this.at(value)) { this.next(); return true; }
    return false;
  }
  eatId(name: string): boolean {
    if (this.atId(name)) { this.next(); return true; }
    return false;
  }
  recovery(tok: RustToken, what: string): void {
    this.diags.push({ line: tok.line, col: tok.col,
      message: `parser recovery: ${what} near ${JSON.stringify(tok.value)}` });
  }
  /** skip a balanced delimiter group; current token is the opener */
  skipBalanced(): RustToken[] {
    const open = this.next();
    const pairs: Record<string, string> = { "(": ")", "[": "]", "{": "}" };
    const close = pairs[open.value] ?? ")";
    const inner: RustToken[] = [];
    let depth = 1;
    while (this.peek().type !== "eof" && depth > 0) {
      const t = this.next();
      if (t.value === open.value) depth++;
      else if (t.value === close) {
        depth--;
        if (depth === 0) break;
      }
      inner.push(t);
    }
    if (depth > 0) this.recovery(open, `unclosed ${open.value}`);
    return inner;
  }
  /** consume <...> generics (current token '<'); returns inner text */
  parseAngleGenerics(): string {
    if (!this.at("<")) return "";
    this.next();
    let depth = 1;
    const parts: string[] = [];
    while (this.peek().type !== "eof" && depth > 0) {
      const t = this.next();
      if (t.value === "<" || t.value === "<<") depth += t.value.length;
      else if (t.value === ">" || t.value === ">>" ||
          t.value === ">=" || t.value === ">>=") {
        const closes = t.value.startsWith(">>") ? 2 : 1;
        depth -= closes;
        if (depth <= 0) {
          // push back excess > as separate tokens is complex; the
          // common cases (>> closing two generics) end exactly here.
          break;
        }
        parts.push(t.value);
        continue;
      }
      parts.push(t.value);
    }
    if (depth > 0) this.recovery(this.peek(), "unclosed generics");
    return parts.join(" ");
  }
  parseAttrs(): string[] {
    const attrs: string[] = [];
    while (this.at("#")) {
      const start = this.peek();
      this.next();
      this.eat("!");
      if (this.at("[")) {
        const inner = this.skipBalanced();
        attrs.push(inner.map((t) =>
          t.type === "str" ? JSON.stringify(t.decoded ?? t.value) : t.value,
        ).join(" "));
      } else {
        this.recovery(start, "attribute without brackets");
        break;
      }
    }
    return attrs;
  }
  parseVisibility(): string {
    if (!this.eatId("pub")) return "";
    if (this.at("(")) {
      const inner = this.skipBalanced();
      return `pub(${inner.map((t) => t.value).join("")})`;
    }
    return "pub";
  }
  /** parse a type; returns its source text (best effort) */
  parseType(): string {
    const parts: string[] = [];
    const take = () => { parts.push(this.next().value); };
    // leading qualifiers
    for (;;) {
      if (this.at("&")) {
        take();
        if (this.peek().type === "lifetime") take();
        if (this.atId("mut")) take();
        continue;
      }
      if (this.at("*")) {
        take();
        if (this.atId("const") || this.atId("mut")) take();
        continue;
      }
      if (this.atId("dyn") || this.atId("impl")) { take(); continue; }
      if (this.atId("unsafe") || this.atId("extern")) {
        take();
        if (this.peek().type === "str") take();
        continue;
      }
      if (this.atId("mut")) { take(); continue; }
      break;
    }
    const t = this.peek();
    if (t.value === "(") {
      // tuple / unit / parenthesized; fn pointer handled by caller path
      this.next(); parts.push("(");
      while (!this.at(")") && this.peek().type !== "eof") {
        parts.push(this.parseType());
        if (this.eat(",")) parts.push(",");
        else break;
      }
      if (this.eat(")")) parts.push(")");
    } else if (t.value === "[") {
      this.next(); parts.push("[");
      parts.push(this.parseType());
      if (this.eat(";")) {
        parts.push(";");
        // length expr: consume until ]
        let depth = 0;
        while (this.peek().type !== "eof" &&
            !(depth === 0 && this.at("]"))) {
          const x = this.next();
          if ("([{".includes(x.value)) depth++;
          if (")]}".includes(x.value)) depth--;
          parts.push(x.value);
        }
      }
      if (this.eat("]")) parts.push("]");
    } else if (t.value === "!") {
      take();
    } else if (t.type === "id" || t.type === "lifetime") {
      // path with :: segments and generics; fn(...) type
      for (;;) {
        if (this.peek().type === "id" || this.peek().type === "lifetime") {
          take();
        } else break;
        if (this.at("<")) {
          parts.push("<" + this.parseAngleGenerics() + ">");
        }
        if (this.at("(")) {
          const inner = this.skipBalanced();
          parts.push("(" + inner.map((x) => x.value).join(" ") + ")");
          if (this.eat("->")) { parts.push("->"); parts.push(this.parseType()); }
        }
        if (this.at("::")) {
          // ::<turbofish> in type position or ::segment
          if (this.peek(1).value === "<") {
            take();
            parts.push("<" + this.parseAngleGenerics() + ">");
            continue;
          }
          take();
          continue;
        }
        break;
      }
    } else if (t.value === "_") {
      take();
    }
    // bounds: + Trait + 'a
    while (this.at("+")) {
      take();
      if (this.peek().type === "lifetime") take();
      else parts.push(this.parseType());
    }
    return parts.join(" ").replace(/\s+::\s+/g, "::")
      .replace(/\s+</g, "<").replace(/>\s+/g, "> ");
  }
  parseWhereClause(): void {
    if (!this.atId("where")) return;
    this.next();
    let depth = 0;
    while (this.peek().type !== "eof") {
      const t = this.peek();
      if (depth === 0 && (t.value === "{" || t.value === ";")) break;
      if ("([{<".includes(t.value)) depth++;
      if (")]}>".includes(t.value)) depth = Math.max(0, depth - 1);
      this.next();
    }
  }
  parsePattern(): RustNode {
    const start = this.peek();
    const n = node("pattern", start);
    const bindings: string[] = [];
    const parseOne = (): void => {
      // or-patterns and range handled by caller loop below
      if (this.eatId("ref")) { /* binding modifier */ }
      if (this.eatId("mut")) { /* binding modifier */ }
      if (this.eatId("box")) { parseOne(); return; }
      if (this.at("&")) {
        this.next();
        this.eatId("mut");
        parseOne();
        return;
      }
      const t = this.peek();
      if (t.type === "str" || t.type === "char" || t.type === "num") {
        this.next();
        n.children.push({ ...node("literal", t), value: t.decoded ?? t.value });
        return;
      }
      if (t.value === "-" && this.peek(1).type === "num") {
        this.next(); this.next(); return;
      }
      if (t.value === "(") {
        this.next();
        while (!this.at(")") && this.peek().type !== "eof") {
          parseOne();
          if (!this.eat(",")) break;
        }
        this.eat(")");
        return;
      }
      if (t.value === "[") {
        this.next();
        while (!this.at("]") && this.peek().type !== "eof") {
          if (this.at("..")) { this.next(); }
          else parseOne();
          if (!this.eat(",")) break;
        }
        this.eat("]");
        return;
      }
      if (t.value === "..") { this.next(); return; }
      if (t.type === "id") {
        // path pattern: a::b::Variant(..) / Variant { fields } / binding
        const segs: string[] = [];
        while (this.peek().type === "id") {
          segs.push(this.next().value);
          if (this.at("::")) { this.next(); continue; }
          break;
        }
        if (this.at("@")) {
          this.next();
          if (segs.length === 1) bindings.push(segs[0]);
          parseOne();
          return;
        }
        if (this.at("(")) {
          this.next();
          while (!this.at(")") && this.peek().type !== "eof") {
            parseOne();
            if (!this.eat(",")) break;
          }
          this.eat(")");
          return;
        }
        if (this.at("{")) {
          this.next();
          while (!this.at("}") && this.peek().type !== "eof") {
            if (this.at("..")) { this.next(); }
            else if (this.peek().type === "id") {
              const field = this.next().value;
              if (this.eat(":")) parseOne();
              else if (!/^[A-Z]/.test(field)) bindings.push(field);
            } else this.next();
            if (!this.eat(",")) break;
          }
          this.eat("}");
          return;
        }
        // plain binding (lowercase / _) vs constant/variant (uppercase)
        if (segs.length === 1 && segs[0] !== "_" &&
            !/^[A-Z]/.test(segs[0]) &&
            !["true", "false", "None"].includes(segs[0])) {
          bindings.push(segs[0]);
        }
        return;
      }
      // unknown pattern token: consume to guarantee progress
      this.recovery(t, "pattern");
      this.next();
    };
    parseOne();
    // range patterns a..=b / a..b and or-patterns a | b
    while (this.at("..=") || this.at("..") || this.at("|")) {
      this.next();
      parseOne();
    }
    n.extra = { bindings };
    n.name = bindings[0];
    return n;
  }
  /* ---------- expressions ---------- */
  parsePath(): RustNode {
    const start = this.peek();
    const segs: string[] = [];
    // leading :: or <Type as Trait>:: qualified path
    if (this.at("::")) { segs.push(""); this.next(); }
    if (this.at("<")) {
      const inner = this.parseAngleGenerics();
      segs.push(`<${inner}>`);
      if (this.eat("::")) { /* continue below */ }
    }
    for (;;) {
      const t = this.peek();
      if (t.type === "id") {
        segs.push(this.next().value);
      } else break;
      if (this.at("::")) {
        if (this.peek(1).value === "<") {
          this.next();
          const gen = this.parseAngleGenerics();
          segs[segs.length - 1] += `::<${gen}>`;
          if (this.at("::")) { this.next(); continue; }
          break;
        }
        this.next();
        continue;
      }
      break;
    }
    const n = node("path", start);
    n.name = segs.join("::");
    n.extra = { segments: segs };
    return n;
  }
  looksLikeStructLit(): boolean {
    // Path { field: .. } — only when last segment is capitalized
    // and the brace content starts with ident ':' or '..'
    let i = this.pos;
    let last = "";
    while (this.toks[i]?.type === "id") {
      last = this.toks[i].value;
      i++;
      if (this.toks[i]?.value === "::" &&
          this.toks[i + 1]?.type === "id") { i++; continue; }
      break;
    }
    if (!/^[A-Z]/.test(last)) return false;
    if (this.toks[i]?.value !== "{") return false;
    const a = this.toks[i + 1];
    const b = this.toks[i + 2];
    if (a?.value === "..") return true;
    if (a?.value === "}") return true;
    return a?.type === "id" && (b?.value === ":" || b?.value === "," ||
      b?.value === "}");
  }
  parseMacroCall(pathNode: RustNode): RustNode {
    const bang = this.next(); // !
    const n = node("macroCall", bang);
    n.name = pathNode.name;
    n.children.push(pathNode);
    const open = this.peek();
    if (["(", "[", "{"].includes(open.value)) {
      const inner = this.skipBalanced();
      n.extra = {
        raw: inner.map((t) =>
          t.type === "str" ? JSON.stringify(t.decoded ?? t.value) : t.value,
        ).join(" "),
        rawTokens: inner,
      };
      // best-effort: parse comma-separated expressions inside
      const sub = new RustParser(
        [...inner, { type: "eof", value: "", line: bang.line, col: bang.col }],
        []);
      const exprs: RustNode[] = [];
      let ok = true;
      let guard = 0;
      while (sub.peek().type !== "eof" && guard++ < 200) {
        const before = sub.pos;
        // format-string style named args: name = expr
        if (sub.peek().type === "id" && sub.peek(1).value === "=") {
          sub.next(); sub.next();
        }
        const e = sub.parseExpr(0);
        if (sub.pos === before) { ok = false; break; }
        exprs.push(e);
        if (!sub.eat(",")) break;
      }
      if (ok && exprs.length) n.children.push(...exprs);
    }
    n.endLine = this.peek().line;
    return n;
  }
  parseClosure(): RustNode {
    const start = this.peek();
    const n = node("closure", start);
    const bindings: string[] = [];
    if (this.at("||")) {
      this.next();
    } else if (this.eat("|")) {
      while (!this.at("|") && this.peek().type !== "eof") {
        const pat = this.parsePattern();
        bindings.push(...((pat.extra?.bindings as string[]) ?? []));
        if (this.eat(":")) this.parseType();
        if (!this.eat(",")) break;
      }
      this.eat("|");
    }
    if (this.eat("->")) this.parseType();
    const body = this.parseExpr(0);
    n.children.push(body);
    n.extra = { bindings, params: bindings };
    n.endLine = body.endLine ?? body.line;
    return n;
  }
  parseBlock(): RustNode {
    const start = this.peek();
    const n = node("block", start);
    if (!this.eat("{")) {
      this.recovery(start, "expected block");
      return n;
    }
    let guard = 0;
    while (!this.at("}") && this.peek().type !== "eof" && guard++ < 100000) {
      const before = this.pos;
      const stmt = this.parseStmt();
      if (stmt) n.children.push(stmt);
      if (this.pos === before) {
        this.recovery(this.peek(), "statement");
        this.next();
      }
    }
    const end = this.peek();
    this.eat("}");
    n.endLine = end.line;
    return n;
  }
  isItemStart(): boolean {
    const t = this.peek();
    if (t.value === "#") {
      // attribute: look past #[...] groups
      let i = this.pos;
      while (this.toks[i]?.value === "#") {
        i++;
        if (this.toks[i]?.value === "!") i++;
        if (this.toks[i]?.value !== "[") return false;
        let depth = 0;
        while (i < this.toks.length) {
          if (this.toks[i].value === "[") depth++;
          if (this.toks[i].value === "]") { depth--; if (!depth) { i++; break; } }
          i++;
        }
      }
      const kw = this.toks[i]?.value ?? "";
      return ["fn", "struct", "enum", "trait", "impl", "mod", "use",
        "const", "static", "type", "unsafe", "async", "pub", "extern",
        "union", "macro_rules"].includes(kw);
    }
    if (t.type !== "id") return false;
    if (["struct", "enum", "trait", "impl", "mod", "use", "type",
      "union", "macro_rules"].includes(t.value)) return true;
    if (t.value === "fn") return true;
    if (t.value === "pub" || t.value === "async" || t.value === "unsafe" ||
        t.value === "extern" || t.value === "default") {
      // qualifier followed by item keyword (not unsafe { / async {)
      let i = this.pos + 1;
      while (["async", "unsafe", "const", "default", "extern", "pub"]
        .includes(this.toks[i]?.value ?? "")) i++;
      if (this.toks[i]?.type === "str") i++; // extern "C"
      return ["fn", "struct", "enum", "trait", "impl", "mod", "const",
        "static", "type", "union", "{"].includes(this.toks[i]?.value ?? "") &&
        !(t.value === "unsafe" && this.toks[i]?.value === "{") &&
        !(t.value === "async" && this.toks[i]?.value === "{");
    }
    if (t.value === "const" || t.value === "static") {
      // const NAME / static NAME / static mut NAME vs const { } block
      const n1 = this.toks[this.pos + 1];
      return n1?.type === "id" && n1.value !== "fn" ? true :
        n1?.value === "fn" || n1?.value === "mut";
    }
    return false;
  }
  parseStmt(): RustNode | null {
    if (this.eat(";")) return null;
    const attrs = this.parseAttrs();
    if (this.at("}") || this.peek().type === "eof") return null;
    if (this.isItemStart()) {
      const item = this.parseItem(attrs);
      return item;
    }
    if (this.atId("let")) {
      const start = this.next();
      const n = node("let", start, { attrs });
      const pat = this.parsePattern();
      n.children.push(pat);
      n.name = pat.name;
      if (this.eat(":")) {
        n.extra = { ...n.extra, type: this.parseType() };
      }
      if (this.eat("=")) {
        n.children.push(this.parseExpr(0));
      }
      if (this.eatId("else")) {
        n.children.push(this.parseBlock());
      }
      this.eat(";");
      n.endLine = this.peek().line;
      return n;
    }
    const expr = this.parseExpr(0);
    const hadSemi = this.eat(";");
    const n = node("exprStmt", { type: "sym", value: "",
      line: expr.line, col: expr.col },
      { attrs, trailing: !hadSemi });
    n.children.push(expr);
    n.endLine = expr.endLine ?? expr.line;
    return n;
  }
  parseCondExpr(): RustNode {
    // if/while condition: let-chains (2024) or plain expr, no struct lit
    if (this.atId("let")) {
      const start = this.next();
      const n = node("letCond", start);
      n.children.push(this.parsePattern());
      if (this.eat("=")) n.children.push(this.parseExpr(0, true));
      while (this.at("&&") || this.at("||")) {
        const op = this.next();
        const rhs = this.atId("let")
          ? this.parseCondExpr() : this.parseExpr(0, true);
        const b = node("binary", op, { op: op.value });
        b.children.push(n, rhs);
        return b;
      }
      return n;
    }
    return this.parseExpr(0, true);
  }
  parsePrimary(noStructLit = false): RustNode {
    const t = this.peek();
    if (t.type === "str" || t.type === "char" || t.type === "num") {
      this.next();
      const n = node("literal", t,
        { literalKind: t.type });
      n.value = t.decoded ?? t.value;
      return n;
    }
    if (t.value === "(") {
      this.next();
      if (this.eat(")")) return node("unit", t);
      const first = this.parseExpr(0);
      if (this.eat(",")) {
        const tup = node("tuple", t);
        tup.children.push(first);
        while (!this.at(")") && this.peek().type !== "eof") {
          tup.children.push(this.parseExpr(0));
          if (!this.eat(",")) break;
        }
        this.eat(")");
        return tup;
      }
      this.eat(")");
      const paren = node("paren", t);
      paren.children.push(first);
      return paren;
    }
    if (t.value === "[") {
      this.next();
      const arr = node("array", t);
      while (!this.at("]") && this.peek().type !== "eof") {
        arr.children.push(this.parseExpr(0));
        if (this.eat(";")) {
          arr.extra = { repeat: true };
          arr.children.push(this.parseExpr(0));
          break;
        }
        if (!this.eat(",")) break;
      }
      this.eat("]");
      return arr;
    }
    if (t.value === "{") return this.parseBlock();
    if (t.value === "|" || t.value === "||") return this.parseClosure();
    if (t.type === "id") {
      switch (t.value) {
        case "true": case "false": {
          this.next();
          const n = node("literal", t, { literalKind: "bool" });
          n.value = t.value;
          return n;
        }
        case "if": {
          this.next();
          const n = node("if", t);
          n.children.push(this.parseCondExpr());
          n.children.push(this.parseBlock());
          if (this.eatId("else")) {
            if (this.atId("if")) n.children.push(this.parsePrimary());
            else n.children.push(this.parseBlock());
          }
          n.endLine = this.peek().line;
          return n;
        }
        case "match": {
          this.next();
          const n = node("match", t);
          n.children.push(this.parseExpr(0, true));
          if (this.eat("{")) {
            let guard = 0;
            while (!this.at("}") && this.peek().type !== "eof" &&
                guard++ < 10000) {
              const armStart = this.peek();
              const arm = node("arm", armStart);
              this.parseAttrs();
              arm.children.push(this.parsePattern());
              if (this.eatId("if")) arm.children.push(this.parseExpr(0, true));
              if (!this.eat("=>")) {
                this.recovery(this.peek(), "match arm");
                break;
              }
              arm.children.push(this.parseExpr(0));
              this.eat(",");
              arm.endLine = this.peek().line;
              n.children.push(arm);
            }
            this.eat("}");
          }
          n.endLine = this.peek().line;
          return n;
        }
        case "for": {
          this.next();
          const n = node("for", t);
          n.children.push(this.parsePattern());
          this.eatId("in");
          n.children.push(this.parseExpr(0, true));
          n.children.push(this.parseBlock());
          n.endLine = this.peek().line;
          return n;
        }
        case "while": {
          this.next();
          const n = node("while", t);
          n.children.push(this.parseCondExpr());
          n.children.push(this.parseBlock());
          n.endLine = this.peek().line;
          return n;
        }
        case "loop": {
          this.next();
          const n = node("loop", t);
          n.children.push(this.parseBlock());
          n.endLine = this.peek().line;
          return n;
        }
        case "return": case "break": case "continue": case "yield": {
          this.next();
          const n = node(t.value, t);
          // optional label 'a
          if (this.peek().type === "lifetime") this.next();
          const nx = this.peek();
          if (nx.value !== ";" && nx.value !== "}" &&
              nx.value !== "," && nx.value !== ")" &&
              nx.value !== "]" && nx.type !== "eof" &&
              t.value !== "continue") {
            n.children.push(this.parseExpr(0));
          }
          return n;
        }
        case "move": {
          this.next();
          if (this.at("|") || this.at("||")) {
            const c = this.parseClosure();
            c.extra = { ...c.extra, move: true };
            return c;
          }
          if (this.atId("async")) {
            const inner = this.parsePrimary();
            inner.extra = { ...inner.extra, move: true };
            return inner;
          }
          const n = node("name", t);
          n.name = "move";
          return n;
        }
        case "async": {
          this.next();
          const n = node("asyncBlock", t);
          if (this.eatId("move")) n.extra = { move: true };
          if (this.at("|") || this.at("||")) {
            n.children.push(this.parseClosure());
          } else {
            n.children.push(this.parseBlock());
          }
          n.endLine = this.peek().line;
          return n;
        }
        case "unsafe": {
          this.next();
          const n = node("unsafe", t);
          n.children.push(this.parseBlock());
          n.endLine = this.peek().line;
          return n;
        }
        case "gen": {
          // Rust 2024 gen blocks (also `gen` as plain identifier)
          if (this.peek(1).value === "{" ||
              (this.peek(1).value === "move" &&
               this.peek(2).value === "{")) {
            this.next();
            const n = node("genBlock", t, { edition2024: true });
            this.eatId("move");
            n.children.push(this.parseBlock());
            n.endLine = this.peek().line;
            return n;
          }
          break;
        }
        case "const": {
          if (this.peek(1).value === "{") {
            this.next();
            const n = node("constBlock", t);
            n.children.push(this.parseBlock());
            return n;
          }
          break;
        }
        case "await": {
          // .await is postfix; bare await is not an expression start
          break;
        }
      }
      // label: 'a: loop/for/while/block
      // path / name / macro / struct literal
      if (!noStructLit && this.looksLikeStructLit()) {
        const path = this.parsePath();
        const n = node("structLit", t);
        n.name = path.name;
        n.children.push(path);
        this.eat("{");
        while (!this.at("}") && this.peek().type !== "eof") {
          if (this.eat("..")) {
            n.children.push(this.parseExpr(0));
          } else if (this.peek().type === "id") {
            const fieldTok = this.next();
            const f = node("fieldInit", fieldTok);
            f.name = fieldTok.value;
            if (this.eat(":")) f.children.push(this.parseExpr(0));
            else {
              const nm = node("name", fieldTok);
              nm.name = fieldTok.value;
              f.children.push(nm);
            }
            n.children.push(f);
          } else {
            this.recovery(this.peek(), "struct literal field");
            this.next();
          }
          if (!this.eat(",")) break;
        }
        this.eat("}");
        n.endLine = this.peek().line;
        return n;
      }
      const path = this.parsePath();
      if (this.at("!") &&
          ["(", "[", "{"].includes(this.peek(1).value)) {
        return this.parseMacroCall(path);
      }
      if ((path.extra?.segments as string[] | undefined)?.length === 1) {
        const n = node("name", t);
        n.name = path.name;
        return n;
      }
      return path;
    }
    if (t.type === "lifetime" && this.peek(1).value === ":") {
      // labeled loop/block: 'a: loop { ... }
      this.next(); this.next();
      const inner = this.parsePrimary(noStructLit);
      inner.extra = { ...inner.extra, label: t.value };
      return inner;
    }
    this.recovery(t, "expression");
    this.next();
    const n = node("error", t);
    n.value = t.value;
    return n;
  }
  parsePostfix(noStructLit = false): RustNode {
    let expr = this.parsePrimary(noStructLit);
    for (;;) {
      const t = this.peek();
      if (t.value === ".") {
        // .await / .method::<T>(args) / .field / .0
        const n1 = this.peek(1);
        if (n1.type === "id" && n1.value === "await") {
          this.next(); this.next();
          const n = node("await", t);
          n.children.push(expr);
          expr = n;
          continue;
        }
        if (n1.type === "num" && /^\d+$/.test(n1.value)) {
          this.next();
          const f = this.next();
          const n = node("fieldAccess", t);
          n.name = f.value;
          n.children.push(expr);
          expr = n;
          continue;
        }
        if (n1.type === "id") {
          this.next();
          const nameTok = this.next();
          let turbofish = "";
          if (this.at("::") && this.peek(1).value === "<") {
            this.next();
            turbofish = this.parseAngleGenerics();
          }
          if (this.at("(")) {
            this.next();
            const n = node("methodCall", nameTok,
              turbofish ? { turbofish } : undefined);
            n.name = nameTok.value;
            n.children.push(expr);
            while (!this.at(")") && this.peek().type !== "eof") {
              n.children.push(this.parseExpr(0));
              if (!this.eat(",")) break;
            }
            this.eat(")");
            n.endLine = this.peek().line;
            expr = n;
          } else {
            const n = node("fieldAccess", nameTok);
            n.name = nameTok.value;
            n.children.push(expr);
            expr = n;
          }
          continue;
        }
        break;
      }
      if (t.value === "(") {
        this.next();
        const n = node("call", t);
        n.children.push(expr);
        while (!this.at(")") && this.peek().type !== "eof") {
          n.children.push(this.parseExpr(0));
          if (!this.eat(",")) break;
        }
        this.eat(")");
        n.endLine = this.peek().line;
        expr = n;
        continue;
      }
      if (t.value === "[") {
        this.next();
        const n = node("index", t);
        n.children.push(expr);
        if (!this.at("]")) n.children.push(this.parseExpr(0));
        this.eat("]");
        expr = n;
        continue;
      }
      if (t.value === "?") {
        this.next();
        const n = node("try", t);
        n.children.push(expr);
        expr = n;
        continue;
      }
      break;
    }
    return expr;
  }
  parseUnary(noStructLit = false): RustNode {
    const t = this.peek();
    if (t.value === "&") {
      this.next();
      const n = node("ref", t);
      let raw = false;
      if (this.atId("raw")) {
        this.next(); raw = true;
        if (this.atId("const") || this.atId("mut")) this.next();
      } else if (this.eatId("mut")) {
        n.extra = { mutable: true };
      }
      if (raw) n.extra = { ...n.extra, raw: true, edition2024: true };
      n.children.push(this.parseUnary(noStructLit));
      return n;
    }
    if (t.value === "*" || t.value === "-" || t.value === "!") {
      this.next();
      const n = node(t.value === "*" ? "deref" : "unary", t,
        { op: t.value });
      n.children.push(this.parseUnary(noStructLit));
      return n;
    }
    if (t.value === ".." || t.value === "..=") {
      this.next();
      const n = node("range", t, { op: t.value });
      const nx = this.peek();
      if (![";", ",", ")", "]", "}"].includes(nx.value) &&
          nx.type !== "eof") {
        n.children.push(this.parseUnary(noStructLit));
      }
      return n;
    }
    return this.parsePostfix(noStructLit);
  }
  parseExpr(minPrec: number, noStructLit = false): RustNode {
    let left = this.parseUnary(noStructLit);
    const BIN: Record<string, number> = {
      "=": 1, "+=": 1, "-=": 1, "*=": 1, "/=": 1, "%=": 1,
      "&=": 1, "|=": 1, "^=": 1, "<<=": 1, ">>=": 1,
      "..": 2, "..=": 2, "||": 3, "&&": 4,
      "==": 5, "!=": 5, "<": 5, ">": 5, "<=": 5, ">=": 5,
      "|": 6, "^": 7, "&": 8, "<<": 9, ">>": 9,
      "+": 10, "-": 10, "*": 11, "/": 11, "%": 11,
    };
    for (;;) {
      const t = this.peek();
      if (t.type === "id" && t.value === "as" && minPrec <= 12) {
        this.next();
        const n = node("cast", t);
        n.children.push(left);
        n.extra = { type: this.parseType() };
        left = n;
        continue;
      }
      const prec = BIN[t.value];
      if (prec === undefined || prec < minPrec) break;
      // '<' after a path in type-ish position is handled by
      // turbofish; in expression position it is comparison.
      this.next();
      const isAssign = prec === 1;
      const right = (t.value === ".." || t.value === "..=") &&
          [";", ",", ")", "]", "}"].includes(this.peek().value)
        ? null
        : this.parseExpr(isAssign ? prec : prec + 1, noStructLit);
      const n = node(isAssign ? "assign" : "binary", t, { op: t.value });
      n.children.push(left);
      if (right) n.children.push(right);
      n.endLine = this.peek().line;
      left = n;
    }
    return left;
  }
  /* ---------- items ---------- */
  parseFnRest(start: RustToken, attrs: string[],
    qual: Record<string, unknown>): RustNode {
    const diagBefore = this.diags.length;
    const n = node("fn", start, { attrs, ...qual });
    if (this.peek().type === "id") n.name = this.next().value;
    if (this.at("<")) {
      n.extra = { ...n.extra, generics: this.parseAngleGenerics() };
    }
    const params: RustNode[] = [];
    if (this.eat("(")) {
      while (!this.at(")") && this.peek().type !== "eof") {
        const pStart = this.peek();
        const pAttrs = this.parseAttrs();
        const p = node("param", pStart, { attrs: pAttrs });
        // self variants: &self, &mut self, self, self: Type, mut self
        let save = this.pos;
        if (this.at("&")) {
          this.next();
          if (this.peek().type === "lifetime") this.next();
          this.eatId("mut");
        }
        this.eatId("mut");
        if (this.atId("self") &&
            [",", ")", ":"].includes(this.peek(1).value)) {
          this.next();
          p.name = "self";
          p.extra = { ...p.extra, self: true, bindings: ["self"] };
          if (this.eat(":")) {
            p.extra = { ...p.extra, type: this.parseType() };
          }
          params.push(p);
        } else {
          this.pos = save;
          const pat = this.parsePattern();
          p.children.push(pat);
          p.name = pat.name;
          p.extra = { ...p.extra,
            bindings: pat.extra?.bindings ?? [] };
          if (this.eat(":")) {
            p.extra = { ...p.extra, type: this.parseType() };
          }
          params.push(p);
        }
        if (!this.eat(",")) break;
      }
      if (!this.eat(")")) {
        n.extra = { ...n.extra, malformed: true };
        this.recovery(this.peek(), "unclosed parameter list");
      }
    }
    if (this.eat("->")) {
      n.extra = { ...n.extra, returnType: this.parseType() };
    }
    this.parseWhereClause();
    n.children.push(...params);
    if (this.at("{")) {
      n.children.push(this.parseBlock());
    } else {
      this.eat(";");
      n.extra = { ...n.extra, declarationOnly: true };
      if (this.diags.length > diagBefore) {
        n.extra = { ...n.extra, malformed: true };
      }
    }
    n.endLine = this.peek().line;
    return n;
  }
  parseFields(): RustNode[] {
    const fields: RustNode[] = [];
    if (!this.eat("{")) return fields;
    while (!this.at("}") && this.peek().type !== "eof") {
      const attrs = this.parseAttrs();
      const vis = this.parseVisibility();
      const t = this.peek();
      if (t.type !== "id") { this.next(); continue; }
      const f = node("field", t, { attrs, visibility: vis });
      f.name = this.next().value;
      if (this.eat(":")) f.extra = { ...f.extra, type: this.parseType() };
      fields.push(f);
      if (!this.eat(",")) break;
    }
    this.eat("}");
    return fields;
  }
  parseItem(attrsIn: string[] = []): RustNode {
    const start = this.peek();
    const attrs = [...attrsIn, ...this.parseAttrs()];
    const vis = this.parseVisibility();
    const qual: Record<string, unknown> = { visibility: vis };
    // qualifiers (order varies: pub async unsafe fn, const fn,
    // unsafe extern "C" fn, default fn, async unsafe fn)
    for (;;) {
      if (this.atId("async") && this.peek(1).value === "fn") {
        this.next(); qual.async = true; continue;
      }
      if (this.atId("unsafe") &&
          ["fn", "trait", "impl", "extern"].includes(this.peek(1).value)) {
        this.next(); qual.unsafe = true; continue;
      }
      if (this.atId("const") && this.peek(1).value === "fn") {
        this.next(); qual.constFn = true; continue;
      }
      if (this.atId("default") &&
          ["fn", "type", "const"].includes(this.peek(1).value)) {
        this.next(); qual.default = true; continue;
      }
      if (this.atId("extern") &&
          (this.peek(1).type === "str" || this.peek(1).value === "fn" ||
           this.peek(1).value === "{")) {
        this.next();
        qual.extern = true;
        if (this.peek().type === "str") {
          qual.abi = this.next().decoded ?? "C";
        }
        continue;
      }
      break;
    }
    const t = this.peek();
    if (qual.extern && this.at("{")) {
      const n = node("externBlock", start, { attrs, ...qual });
      this.next();
      let guard = 0;
      while (!this.at("}") && this.peek().type !== "eof" &&
          guard++ < 100000) {
        const before = this.pos;
        const item = this.parseItem();
        item.extra = { ...item.extra, inExternBlock: true };
        n.children.push(item);
        if (this.pos === before) this.next();
      }
      this.eat("}");
      n.endLine = this.peek().line;
      return n;
    }
    const kw = t.type === "id" ? t.value : "";
    switch (kw) {
      case "fn": {
        this.next();
        return this.parseFnRest(start, attrs, qual);
      }
      case "use": {
        this.next();
        const n = node("use", start, { attrs, ...qual });
        const parts: string[] = [];
        let depth = 0;
        while (this.peek().type !== "eof" &&
            !(depth === 0 && this.at(";"))) {
          const x = this.next();
          if (x.value === "{") depth++;
          if (x.value === "}") depth--;
          parts.push(x.type === "str" ? JSON.stringify(x.value) : x.value);
        }
        this.eat(";");
        n.value = parts.join("");
        n.name = n.value;
        n.endLine = this.peek().line;
        return n;
      }
      case "mod": {
        this.next();
        const n = node("mod", start, { attrs, ...qual });
        if (this.peek().type === "id") n.name = this.next().value;
        if (this.at("{")) {
          this.next();
          let guard = 0;
          while (!this.at("}") && this.peek().type !== "eof" &&
              guard++ < 100000) {
            const before = this.pos;
            n.children.push(this.parseItem());
            if (this.pos === before) this.next();
          }
          this.eat("}");
        } else this.eat(";");
        n.endLine = this.peek().line;
        return n;
      }
      case "struct": case "union": {
        this.next();
        const n = node(kw, start, { attrs, ...qual });
        if (this.peek().type === "id") n.name = this.next().value;
        if (this.at("<")) {
          n.extra = { ...n.extra, generics: this.parseAngleGenerics() };
        }
        this.parseWhereClause();
        if (this.at("{")) {
          n.children.push(...this.parseFields());
        } else if (this.at("(")) {
          this.next();
          let idx = 0;
          while (!this.at(")") && this.peek().type !== "eof") {
            const fAttrs = this.parseAttrs();
            const fVis = this.parseVisibility();
            const f = node("field", this.peek(),
              { attrs: fAttrs, visibility: fVis, tupleIndex: idx++ });
            f.name = String(idx - 1);
            f.extra = { ...f.extra, type: this.parseType() };
            n.children.push(f);
            if (!this.eat(",")) break;
          }
          this.eat(")");
          this.eat(";");
        } else this.eat(";");
        n.endLine = this.peek().line;
        return n;
      }
      case "enum": {
        this.next();
        const n = node("enum", start, { attrs, ...qual });
        if (this.peek().type === "id") n.name = this.next().value;
        if (this.at("<")) {
          n.extra = { ...n.extra, generics: this.parseAngleGenerics() };
        }
        this.parseWhereClause();
        if (this.eat("{")) {
          while (!this.at("}") && this.peek().type !== "eof") {
            const vAttrs = this.parseAttrs();
            const vt = this.peek();
            if (vt.type !== "id") { this.next(); continue; }
            const v = node("variant", vt, { attrs: vAttrs });
            v.name = this.next().value;
            if (this.at("(")) {
              const inner = this.skipBalanced();
              v.extra = { ...v.extra,
                tupleTypes: inner.map((x) => x.value).join(" ") };
            } else if (this.at("{")) {
              v.children.push(...this.parseFields());
            }
            if (this.eat("=")) {
              v.children.push(this.parseExpr(0));
            }
            n.children.push(v);
            if (!this.eat(",")) break;
          }
          this.eat("}");
        }
        n.endLine = this.peek().line;
        return n;
      }
      case "trait": {
        this.next();
        const n = node("trait", start, { attrs, ...qual });
        if (this.peek().type === "id") n.name = this.next().value;
        if (this.at("<")) {
          n.extra = { ...n.extra, generics: this.parseAngleGenerics() };
        }
        if (this.eat(":")) {
          // supertrait bounds until { or where
          const bounds: string[] = [];
          while (!this.at("{") && !this.atId("where") &&
              this.peek().type !== "eof") {
            bounds.push(this.parseType());
            if (!this.eat("+")) break;
          }
          n.extra = { ...n.extra, bounds: bounds.join(" + ") };
        }
        this.parseWhereClause();
        if (this.eat("{")) {
          let guard = 0;
          while (!this.at("}") && this.peek().type !== "eof" &&
              guard++ < 100000) {
            const before = this.pos;
            n.children.push(this.parseItem());
            if (this.pos === before) this.next();
          }
          this.eat("}");
        }
        n.endLine = this.peek().line;
        return n;
      }
      case "impl": {
        this.next();
        const n = node("impl", start, { attrs, ...qual });
        if (this.at("<")) {
          n.extra = { ...n.extra, generics: this.parseAngleGenerics() };
        }
        if (this.eat("!")) n.extra = { ...n.extra, negative: true };
        const first = this.parseType();
        if (this.eatId("for")) {
          n.extra = { ...n.extra, trait: first,
            selfType: this.parseType() };
          n.name = `${first} for ${String(n.extra.selfType)}`;
        } else {
          n.extra = { ...n.extra, selfType: first };
          n.name = first;
        }
        this.parseWhereClause();
        if (this.eat("{")) {
          let guard = 0;
          while (!this.at("}") && this.peek().type !== "eof" &&
              guard++ < 100000) {
            const before = this.pos;
            const item = this.parseItem();
            // tag methods with impl self type for summaries
            if (item.kind === "fn") {
              item.extra = { ...item.extra,
                implType: String(n.extra?.selfType ?? ""),
                implTrait: String(n.extra?.trait ?? "") };
            }
            n.children.push(item);
            if (this.pos === before) this.next();
          }
          this.eat("}");
        }
        n.endLine = this.peek().line;
        return n;
      }
      case "const": case "static": {
        // const fn already handled by qualifiers; here const/static item
        // (static mut NAME, const NAME: T = ..; trait const NAME: T;)
        this.next();
        const n = node(kw, start, { attrs, ...qual });
        if (kw === "static" && this.eatId("mut")) {
          n.extra = { ...n.extra, mutable: true };
        }
        if (this.peek().type === "id") n.name = this.next().value;
        if (this.at("<")) this.parseAngleGenerics();
        if (this.eat(":")) {
          n.extra = { ...n.extra, type: this.parseType() };
        }
        if (this.eat("=")) n.children.push(this.parseExpr(0));
        this.eat(";");
        n.endLine = this.peek().line;
        return n;
      }
      case "type": {
        this.next();
        const n = node("typealias", start, { attrs, ...qual });
        if (this.peek().type === "id") n.name = this.next().value;
        if (this.at("<")) {
          n.extra = { ...n.extra, generics: this.parseAngleGenerics() };
        }
        if (this.eat(":")) {
          const bounds: string[] = [];
          while (!this.at(";") && !this.at("=") &&
              this.peek().type !== "eof") {
            bounds.push(this.parseType());
            if (!this.eat("+")) break;
          }
          n.extra = { ...n.extra, bounds: bounds.join(" + ") };
        }
        this.parseWhereClause();
        if (this.eat("=")) {
          n.extra = { ...n.extra, type: this.parseType() };
        }
        this.eat(";");
        n.endLine = this.peek().line;
        return n;
      }
      case "extern": {
        // extern block (qualifier loop consumed `extern "C"` only
        // when followed by fn/{/str; bare `extern {` lands here)
        this.next();
        const n = node("externBlock", start, { attrs, ...qual });
        if (this.peek().type === "str") {
          n.extra = { ...n.extra, abi: this.next().decoded ?? "C" };
        }
        if (this.eat("{")) {
          let guard = 0;
          while (!this.at("}") && this.peek().type !== "eof" &&
              guard++ < 100000) {
            const before = this.pos;
            const item = this.parseItem();
            item.extra = { ...item.extra, inExternBlock: true };
            n.children.push(item);
            if (this.pos === before) this.next();
          }
          this.eat("}");
        }
        n.endLine = this.peek().line;
        return n;
      }
      case "macro_rules": {
        this.next();
        const n = node("macroRules", start, { attrs, ...qual });
        this.eat("!");
        if (this.peek().type === "id") n.name = this.next().value;
        const open = this.peek();
        if (["(", "[", "{"].includes(open.value)) {
          const inner = this.skipBalanced();
          n.extra = { ...n.extra,
            raw: inner.map((x) => x.value).join(" ") };
        }
        this.eat(";");
        n.endLine = this.peek().line;
        return n;
      }
      default: {
        // macro invocation item: path!(...); or recovery
        const save = this.pos;
        if (t.type === "id") {
          const path = this.parsePath();
          if (this.at("!") &&
              ["(", "[", "{"].includes(this.peek(1).value)) {
            const m = this.parseMacroCall(path);
            m.extra = { ...m.extra, attrs };
            this.eat(";");
            return m;
          }
          this.pos = save;
        }
        this.recovery(t, "item");
        // skip to next ; or balanced block
        let depth = 0;
        while (this.peek().type !== "eof") {
          const x = this.next();
          if (x.value === "{") depth++;
          else if (x.value === "}") {
            depth--;
            if (depth <= 0) break;
          } else if (x.value === ";" && depth === 0) break;
        }
        const n = node("error", start, { attrs });
        n.value = t.value;
        return n;
      }
    }
  }
  parseProgram(): RustNode {
    const start = this.peek();
    const prog = node("program", start);
    let guard = 0;
    while (this.peek().type !== "eof" && guard++ < 100000) {
      if (this.eat(";")) continue;
      const before = this.pos;
      const item = this.parseItem();
      prog.children.push(item);
      if (this.pos === before) {
        this.recovery(this.peek(), "top-level item");
        this.next();
      }
    }
    prog.endLine = this.peek().line;
    return prog;
  }
}

export function walkRust(n: RustNode, visit: (n: RustNode) => void): void {
  visit(n);
  for (const c of n.children) walkRust(c, visit);
}

function collectRust(unit: Omit<RustUnit, "unsafeSites" | "unsafeLines">):
  { unsafeSites: UnsafeSite[]; unsafeLines: number } {
  const sites: UnsafeSite[] = [];
  let unsafeLines = 0;
  const hasSafety = (line: number, endLine: number): boolean =>
    unit.comments.some((c) =>
      /SAFETY\s*:/i.test(c.text) &&
      ((c.line >= line - 2 && c.line <= line) ||
       (c.line >= line && c.line <= Math.min(endLine, line + 2))));
  const visit = (n: RustNode, ctx: string): void => {
    const name = n.name ?? "";
    const nextCtx = ["fn", "impl", "trait", "mod", "struct", "enum"]
      .includes(n.kind) && name ? name : ctx;
    if (n.kind === "unsafe") {
      const end = n.endLine ?? n.line;
      sites.push({ kind: "block", line: n.line, col: n.col,
        endLine: end, hasSafetyComment: hasSafety(n.line, end),
        context: ctx });
      unsafeLines += Math.max(1, end - n.line + 1);
    }
    if (n.kind === "fn" && n.extra?.unsafe) {
      sites.push({ kind: "fn", line: n.line, col: n.col,
        endLine: n.endLine ?? n.line,
        hasSafetyComment: hasSafety(n.line, n.line + 2) ||
          (n.extra?.attrs as string[] | undefined ?? [])
            .some((a) => /doc.*SAFETY/i.test(a)),
        context: name || ctx });
    }
    if (n.kind === "trait" && n.extra?.unsafe) {
      sites.push({ kind: "trait", line: n.line, col: n.col,
        endLine: n.endLine ?? n.line,
        hasSafetyComment: hasSafety(n.line, n.line + 2),
        context: name || ctx });
    }
    if (n.kind === "impl" && n.extra?.unsafe) {
      sites.push({ kind: "impl", line: n.line, col: n.col,
        endLine: n.endLine ?? n.line,
        hasSafetyComment: hasSafety(n.line, n.line + 2),
        context: name || ctx });
    }
    if (n.kind === "externBlock") {
      sites.push({ kind: "extern-block", line: n.line, col: n.col,
        endLine: n.endLine ?? n.line,
        hasSafetyComment: hasSafety(n.line, n.line + 2),
        context: ctx });
    }
    for (const c of n.children) visit(c, nextCtx);
  };
  visit(unit.program, unit.filename);
  return { unsafeSites: sites, unsafeLines };
}

export function parseRust(code: string, filename = "input.rs"): RustUnit {
  const { tokens, diagnostics, comments } = lexRust(code);
  const parser = new RustParser(tokens, [...diagnostics]);
  const program = parser.parseProgram();
  const lines = code.split(/\r?\n/);
  const imports: RustImport[] = [];
  const modules: string[] = [];
  const structs: RustNode[] = [];
  const enums: RustNode[] = [];
  const traits: RustNode[] = [];
  const impls: RustNode[] = [];
  const functions: RustNode[] = [];
  let declarations = 0;
  const editionHints = new Set<string>();
  walkRust(program, (n) => {
    switch (n.kind) {
      case "use": {
        declarations++;
        const raw = n.value ?? "";
        // expand use a::{b, c as d}; use a::b as c; use a::*;
        const brace = raw.match(/^(.*)::\{([^}]*)\}$/);
        const expand = (path: string) => {
          const aliasM = path.match(/^(.*)\s+as\s+(\w+)$/);
          const p = (aliasM ? aliasM[1] : path).trim();
          const alias = aliasM ? aliasM[2]
            : (p.split("::").pop() ?? p);
          imports.push({ path: p, alias, line: n.line });
        };
        if (brace) {
          for (const part of brace[2].split(",")) {
            const p = part.trim();
            if (p) expand(p === "self" ? brace[1] : `${brace[1]}::${p}`);
          }
        } else if (raw) expand(raw);
        break;
      }
      case "mod": declarations++; if (n.name) modules.push(n.name); break;
      case "struct": case "union": declarations++; structs.push(n); break;
      case "enum": declarations++; enums.push(n); break;
      case "trait": declarations++; traits.push(n); break;
      case "impl": declarations++; impls.push(n); break;
      case "fn":
        if (!n.extra?.malformed) { declarations++; functions.push(n); }
        break;
      case "const": case "static": case "typealias": case "macroRules":
        declarations++; break;
      case "asyncBlock": case "await":
        editionHints.add("2018 async/await"); break;
      case "genBlock":
        editionHints.add("2024 gen blocks"); break;
      case "letCond":
        editionHints.add("2024 let chains (or if-let)"); break;
      case "ref":
        if (n.extra?.raw) editionHints.add("2024 &raw pointers");
        break;
    }
    if (n.kind === "fn" && n.extra?.extern && n.extra?.unsafe) {
      editionHints.add("2024 unsafe extern fn (or unsafe extern block)");
    }
  });
  const base: Omit<RustUnit, "unsafeSites" | "unsafeLines"> = {
    filename, program, diagnostics: parser.diags, declarations,
    imports, modules, structs, enums, traits, impls, functions,
    totalLines: lines.length, editionHints: [...editionHints],
    comments, lines,
  };
  const { unsafeSites, unsafeLines } = collectRust(base);
  return { ...base, unsafeSites, unsafeLines };
}

export function detectRustFrameworks(
  units: RustUnit[], cargoDeps: string[] = [],
): string[] {
  const found = new Set<string>();
  const hay = [
    ...units.flatMap((u) => u.imports.map((i) => i.path)),
    ...cargoDeps,
  ].join(" ");
  const map: [RegExp, string][] = [
    [/\bactix_web\b/, "actix-web"], [/\baxum\b/, "axum"],
    [/\brocket\b/, "rocket"], [/\bwarp\b/, "warp"],
    [/\bpoem\b/, "poem"], [/\btokio\b/, "tokio"],
    [/\bhyper\b/, "hyper"], [/\breqwest\b/, "reqwest"],
    [/\brustls\b/, "rustls"], [/\bsqlx\b/, "sqlx"],
    [/\bdiesel\b/, "diesel"], [/\brusqlite\b/, "rusqlite"],
  ];
  for (const [re, name] of map) if (re.test(hay)) found.add(name);
  return [...found];
}

/* ============================ rule registry ============================ */
export interface RustRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; references: string; version: string;
}
const RA01 = "OWASP Top 10 2021 A01 Broken Access Control";
const RA02 = "OWASP Top 10 2021 A02 Cryptographic Failures";
const RA03 = "OWASP Top 10 2021 A03 Injection";
const RA04 = "OWASP Top 10 2021 A04 Insecure Design";
const RA05 = "OWASP Top 10 2021 A05 Security Misconfiguration";
const RA06 = "OWASP Top 10 2021 A06 Vulnerable and Outdated Components";
const RA07 = "OWASP Top 10 2021 A07 Identification and Authentication Failures";
const RA08 = "OWASP Top 10 2021 A08 Software and Data Integrity Failures";
const RA09 = "OWASP Top 10 2021 A09 Security Logging and Monitoring Failures";
const RA10 = "OWASP Top 10 2021 A10 Server-Side Request Forgery";

type RustRuleRow = [string, string, Severity, string, string,
  string, string, string, string];
const RUST_RULE_ROWS: RustRuleRow[] = [
  ["SRC-001", "secrets", "CRITICAL", "CWE-798", RA07,
    "Hardcoded secret in Rust source (value redacted)",
    "Rust source-এ hardcoded secret (মান লুকানো)",
    "Move secrets to environment/secret storage; rotate the exposed value.",
    "Secret environment/secret storage-এ রাখুন; প্রকাশিত মান rotate করুন।"],
  ["SRC-002", "secrets", "CRITICAL", "CWE-798", RA07,
    "Private key / cloud credential material in Rust source (redacted)",
    "Rust source-এ private key / cloud credential (লুকানো)",
    "Remove key material from source, rotate it, load from a secret manager.",
    "Source থেকে key সরান, rotate করুন, secret manager থেকে load করুন।"],
  ["SRC-080", "unsafe", "INFO", "CWE-119", RA04,
    "Unsafe block/fn/impl/trait without a SAFETY contract comment (inventory observation, not a vulnerability)",
    "SAFETY contract comment ছাড়া unsafe block/fn/impl/trait (inventory observation, vulnerability নয়)",
    "Document the invariants with a // SAFETY: comment at every unsafe site; keep unsafe minimal and audited.",
    "প্রতিটা unsafe জায়গায় // SAFETY: comment-এ invariant লিখুন; unsafe কম ও audited রাখুন।"],
  ["SRC-081", "injection", "CRITICAL", "CWE-78", RA03,
    "Shell command execution via sh -c / bash -c (command injection risk)",
    "sh -c / bash -c দিয়ে shell command (command injection ঝুঁকি)",
    "Run a fixed program with an argument array; never build a shell string from input.",
    "Fixed program argument array দিয়ে চালান; input দিয়ে shell string বানাবেন না।"],
  ["SRC-082", "unsafe", "HIGH", "CWE-843", RA04,
    "transmute / raw-parts conversion without SAFETY justification (type confusion / invalid value risk)",
    "SAFETY যুক্তি ছাড়া transmute / raw-parts conversion (type confusion ঝুঁকি)",
    "Prefer safe conversions (From/TryFrom, bytemuck checked casts); justify size/layout/invariants in a SAFETY comment.",
    "Safe conversion (From/TryFrom, checked cast) ব্যবহার করুন; size/layout/invariant SAFETY comment-এ যুক্তি দিন।"],
  ["SRC-083", "network", "HIGH", "CWE-295", RA02,
    "TLS certificate validation disabled (danger_accept_invalid_certs / verify off)",
    "TLS certificate validation বন্ধ (danger_accept_invalid_certs / verify off)",
    "Keep certificate and hostname verification on; pin or add the private CA instead of disabling checks.",
    "Certificate ও hostname verification চালু রাখুন; check বন্ধ না করে private CA যোগ/pin করুন।"],
  ["SRC-084", "injection", "HIGH", "CWE-89", RA03,
    "SQL query built with format! string interpolation",
    "format! string interpolation দিয়ে SQL query তৈরি",
    "Use bind parameters (sqlx bind/query! macros, diesel DSL, rusqlite params) instead of formatting values into SQL.",
    "SQL-এ মান format না করে bind parameter (sqlx bind/query!, diesel DSL, rusqlite params) ব্যবহার করুন।"],
  ["SRC-085", "reliability", "MEDIUM", "CWE-248", RA04,
    "unwrap/expect on request-derived or untrusted input (panic / DoS risk)",
    "Request-এর বা অবিশ্বস্ত input-এ unwrap/expect (panic / DoS ঝুঁকি)",
    "Handle the error with ? / match and return a proper error response instead of panicking on input.",
    "Input-এ panic না করে ? / match দিয়ে error handle করে সঠিক error response দিন।"],
  ["RS-101", "unsafe", "HIGH", "CWE-476", RA04,
    "Raw pointer dereference without null-check evidence",
    "Null-check প্রমাণ ছাড়া raw pointer dereference",
    "Check ptr.is_null() (and alignment/provenance) before dereferencing, or use NonNull/Option<&T>.",
    "Dereference-এর আগে ptr.is_null() (ও alignment/provenance) যাচাই করুন, বা NonNull/Option<&T> ব্যবহার করুন।"],
  ["RS-102", "unsafe", "HIGH", "CWE-125", RA04,
    "Pointer offset/add/sub with tainted or unchecked length",
    "Tainted বা যাচাইহীন length দিয়ে pointer offset/add/sub",
    "Bounds-check the offset against the allocation length (checked_add, slice indexing) before pointer arithmetic.",
    "Pointer arithmetic-এর আগে allocation length-এর সঙ্গে offset bounds-check করুন (checked_add, slice indexing)।"],
  ["RS-103", "unsafe", "HIGH", "CWE-125", RA04,
    "get_unchecked / get_unchecked_mut with tainted index",
    "Tainted index দিয়ে get_unchecked / get_unchecked_mut",
    "Use get()/get_mut() and handle None, or prove the index in-bounds before get_unchecked.",
    "get()/get_mut() ব্যবহার করে None handle করুন, বা get_unchecked-এর আগে index in-bounds প্রমাণ করুন।"],
  ["RS-104", "unsafe", "HIGH", "CWE-20", RA04,
    "from_utf8_unchecked on tainted/untrusted bytes (invalid UTF-8 UB)",
    "Tainted/untrusted byte-এ from_utf8_unchecked (invalid UTF-8 UB)",
    "Use std::str::from_utf8 and handle the error; unchecked conversion requires proven UTF-8.",
    "std::str::from_utf8 ব্যবহার করে error handle করুন; unchecked conversion-এ প্রমাণিত UTF-8 লাগে।"],
  ["RS-105", "unsafe", "HIGH", "CWE-119", RA04,
    "Vec::set_len with non-constant or tainted length (uninitialized memory exposure)",
    "Non-constant/tainted length দিয়ে Vec::set_len (uninitialized memory)",
    "Only set_len to the number of initialized elements; prefer resize/spare_capacity_mut with MaybeUninit writes.",
    "শুধু initialized element সংখ্যায় set_len করুন; MaybeUninit write সহ resize/spare_capacity_mut পছন্দ করুন।"],
  ["RS-106", "unsafe", "HIGH", "CWE-908", RA04,
    "MaybeUninit::assume_init without prior write evidence (uninitialized read)",
    "আগে write প্রমাণ ছাড়া MaybeUninit::assume_init (uninitialized read)",
    "Write/initialize the value first (MaybeUninit::write, assume_init after full init) and document it.",
    "আগে মান write/initialize করুন (MaybeUninit::write, পূর্ণ init-এর পর assume_init) ও লিখে রাখুন।"],
  ["RS-107", "memory", "CRITICAL", "CWE-415", RA04,
    "Box::from_raw reuse / double-free / use-after-free pattern at unsafe boundary",
    "Unsafe boundary-তে Box::from_raw পুনঃব্যবহার / double-free / use-after-free",
    "Reconstruct ownership exactly once; null the pointer after from_raw and never use it again.",
    "Ownership ঠিক একবার reconstruct করুন; from_raw-এর পর pointer null করুন, আর ব্যবহার নয়।"],
  ["RS-108", "memory", "CRITICAL", "CWE-416", RA04,
    "libc::free followed by use or double free",
    "libc::free-এর পর ব্যবহার বা double free",
    "Free exactly once and never touch the pointer afterwards; prefer RAII/Box ownership.",
    "ঠিক একবার free করুন, পরে pointer ছোঁবেন না; RAII/Box ownership পছন্দ করুন।"],
  ["RS-109", "integer", "HIGH", "CWE-190", RA04,
    "Allocation size integer overflow (tainted multiplication in capacity calculation)",
    "Allocation size integer overflow (capacity হিসাবে tainted গুণ)",
    "Use checked_mul/checked_add and cap the allocation; reject oversized lengths before allocating.",
    "checked_mul/checked_add ব্যবহার করুন, allocation cap করুন; বড় length allocate-এর আগেই বাতিল করুন।"],
  ["RS-110", "unsafe", "HIGH", "CWE-125", RA04,
    "slice::from_raw_parts with tainted length (out-of-bounds slice)",
    "Tainted length দিয়ে slice::from_raw_parts (out-of-bounds slice)",
    "Validate pointer non-null, alignment and length against the real allocation before from_raw_parts.",
    "from_raw_parts-এর আগে pointer non-null, alignment ও length আসল allocation-এর সঙ্গে যাচাই করুন।"],
  ["RS-111", "unsafe", "HIGH", "CWE-843", RA04,
    "transmute to a reference / &'static lifetime extension",
    "Reference-এ transmute / &'static lifetime বাড়ানো",
    "Never extend lifetimes with transmute; restructure ownership (Arc, owned data) instead.",
    "Transmute দিয়ে lifetime বাড়াবেন না; ownership restructure করুন (Arc, owned data)।"],
  ["RS-112", "concurrency", "HIGH", "CWE-366", RA04,
    "unsafe Send/Sync impl for a type containing raw pointer / RefCell / Cell (potential data race)",
    "Raw pointer / RefCell / Cell থাকা type-এ unsafe Send/Sync impl (সম্ভাব্য data race)",
    "Only impl Send/Sync when the type is genuinely thread-safe; wrap interior mutability in Mutex/atomics.",
    "Type সত্যিই thread-safe হলেই Send/Sync impl করুন; interior mutability Mutex/atomic-এ মুড়ুন।"],
  ["RS-113", "concurrency", "MEDIUM", "CWE-366", RA04,
    "static mut access (unsynchronized shared mutable state)",
    "static mut access (unsynchronized shared mutable state)",
    "Use OnceLock/Mutex/atomics instead of static mut; edition 2024 makes static mut references an error for good reason.",
    "static mut-এর বদলে OnceLock/Mutex/atomic ব্যবহার করুন।"],
  ["RS-114", "ownership", "MEDIUM", "CWE-667", RA04,
    "Overlapping RefCell borrow/borrow_mut pattern (runtime panic risk)",
    "Overlapping RefCell borrow/borrow_mut pattern (runtime panic ঝুঁকি)",
    "Scope borrows so they do not overlap, or use try_borrow and handle the error.",
    "Borrow overlap না হয় এমন scope রাখুন, বা try_borrow ব্যবহার করে error handle করুন।"],
  ["RS-115", "unsafe", "MEDIUM", "CWE-119", RA04,
    "Pin::new_unchecked without SAFETY justification (pinning invariant)",
    "SAFETY যুক্তি ছাড়া Pin::new_unchecked (pinning invariant)",
    "Use Box::pin / pin! macro, or document why the value will never move after pinning.",
    "Box::pin / pin! macro ব্যবহার করুন, বা pin-এর পর মান move হবে না কেন লিখুন।"],
  ["RS-116", "unsafe", "MEDIUM", "CWE-119", RA04,
    "Custom GlobalAlloc unsafe impl without SAFETY justification",
    "SAFETY যুক্তি ছাড়া custom GlobalAlloc unsafe impl",
    "Document allocator invariants (alignment, null on failure, layout matching) or use the system allocator.",
    "Allocator invariant (alignment, ব্যর্থতায় null, layout মিল) লিখুন বা system allocator ব্যবহার করুন।"],
  ["FFI-201", "ffi", "HIGH", "CWE-248", RA04,
    "Panic path (panic!/unwrap/expect/assert) inside extern \"C\" function (unwinding across FFI is UB/abort)",
    "extern \"C\" function-এ panic path (panic!/unwrap/assert) — FFI পেরিয়ে unwind UB/abort",
    "Catch panics with catch_unwind at the boundary and return an error code; never panic across FFI.",
    "Boundary-তে catch_unwind দিয়ে panic ধরুন, error code ফেরত দিন; FFI পেরিয়ে panic নয়।"],
  ["FFI-202", "ffi", "HIGH", "CWE-476", RA04,
    "CString::new(...).unwrap() or CStr::from_ptr without null check",
    "Null check ছাড়া CString::new(...).unwrap() বা CStr::from_ptr",
    "Handle interior-NUL errors and check C pointers for null before CStr::from_ptr.",
    "Interior-NUL error handle করুন, CStr::from_ptr-এর আগে C pointer null যাচাই করুন।"],
  ["FFI-203", "ffi", "LOW", "CWE-401", RA04,
    "Box::into_raw ownership transfer with no matching from_raw in the supplied project (leak observation)",
    "Supplied project-এ matching from_raw ছাড়া Box::into_raw (leak observation)",
    "Pair every into_raw with a documented from_raw/free function on the other side of the boundary.",
    "প্রতিটা into_raw-এর সঙ্গে boundary-র অপর পাশে documented from_raw/free জোড়া রাখুন।"],
  ["FFI-204", "ffi", "HIGH", "CWE-119", RA04,
    "JNI raw pointer boundary risk (get_raw/from_raw without validity evidence)",
    "JNI raw pointer boundary ঝুঁকি (validity প্রমাণ ছাড়া get_raw/from_raw)",
    "Use the safe jni crate API (JString/JObject handles); validate raw pointers before reconstructing.",
    "Safe jni crate API (JString/JObject handle) ব্যবহার করুন; reconstruct-এর আগে raw pointer যাচাই করুন।"],
  ["RS-121", "concurrency", "MEDIUM", "CWE-667", RA04,
    "Lock guard held across .await (deadlock / !Send future risk)",
    ".await পেরিয়ে lock guard ধরা (deadlock / !Send future ঝুঁকি)",
    "Drop the guard before awaiting, or use tokio::sync::Mutex when the guard must cross await points.",
    "Await-এর আগে guard drop করুন, বা guard await পেরোতেই হলে tokio::sync::Mutex ব্যবহার করুন।"],
  ["RS-122", "concurrency", "MEDIUM", "CWE-400", RA04,
    "Blocking call (std::thread::sleep / std::fs / blocking client) inside async fn",
    "Async fn-এর ভিতরে blocking call (thread::sleep / std::fs / blocking client)",
    "Use tokio::time::sleep, tokio::fs, async clients, or spawn_blocking for blocking work.",
    "tokio::time::sleep, tokio::fs, async client ব্যবহার করুন, বা blocking কাজে spawn_blocking।"],
  ["RS-123", "concurrency", "LOW", "CWE-667", RA04,
    "Mutex lock().unwrap() — poisoned mutex will panic (observation)",
    "Mutex lock().unwrap() — poisoned mutex panic করবে (observation)",
    "Handle PoisonError explicitly in long-running services instead of unwrapping every lock.",
    "Long-running service-এ প্রতিটা lock unwrap না করে PoisonError স্পষ্টভাবে handle করুন।"],
  ["RS-124", "concurrency", "MEDIUM", "CWE-366", RA04,
    "Ordering::Relaxed used for a synchronization flag (potential visibility bug)",
    "Synchronization flag-এ Ordering::Relaxed (সম্ভাব্য visibility bug)",
    "Use Acquire/Release (or SeqCst) for flag hand-off between threads; Relaxed gives no ordering guarantee.",
    "Thread-এর মধ্যে flag hand-off-এ Acquire/Release (বা SeqCst) ব্যবহার করুন; Relaxed ordering দেয় না।"],
  ["RS-125", "concurrency", "LOW", "CWE-400", RA04,
    "Detached spawn: JoinHandle dropped, task result/panic unobserved (observation)",
    "Detached spawn: JoinHandle ফেলা, task ফল/panic অদেখা (observation)",
    "Keep and await the JoinHandle, or supervise tasks (JoinSet) so failures are observed.",
    "JoinHandle রেখে await করুন, বা JoinSet দিয়ে task supervise করুন যাতে ব্যর্থতা দেখা যায়।"],
  ["RS-126", "concurrency", "LOW", "CWE-667", RA04,
    "tokio::select! with a cancellation-unsafe operation (observation)",
    "Cancellation-unsafe operation সহ tokio::select! (observation)",
    "Check cancellation safety of futures used in select! (read_exact/read_line can lose data); pin and reuse the future.",
    "select!-এ ব্যবহৃত future-এর cancellation safety যাচাই করুন; future pin করে reuse করুন।"],
  ["RS-127", "concurrency", "MEDIUM", "CWE-833", RA04,
    "Inconsistent lock ordering across functions (potential deadlock)",
    "Function জুড়ে অসঙ্গত lock ordering (সম্ভাব্য deadlock)",
    "Acquire multiple locks in one global order everywhere, or merge the mutexes.",
    "সব জায়গায় একই global order-এ lock নিন, বা mutex একত্র করুন।"],
  ["RS-128", "concurrency", "LOW", "CWE-400", RA04,
    "Unbounded channel (memory exhaustion under load, observation)",
    "Unbounded channel (load-এ memory শেষ, observation)",
    "Prefer bounded channels with backpressure; unbounded queues grow without limit under a fast producer.",
    "Backpressure সহ bounded channel পছন্দ করুন; unbounded queue সীমা ছাড়া বাড়ে।"],
  ["RS-129", "network", "HIGH", "CWE-918", RA10,
    "SSRF: HTTP request to a tainted/user-supplied URL",
    "SSRF: tainted/user-এর দেওয়া URL-এ HTTP request",
    "Allowlist hosts/schemes, block private/metadata addresses, limit redirects and set timeouts.",
    "Host/scheme allowlist করুন, private/metadata ঠিকানা block করুন, redirect সীমা ও timeout রাখুন।"],
  ["RS-130", "network", "MEDIUM", "CWE-319", RA02,
    "Cleartext http:// URL for a remote endpoint",
    "Remote endpoint-এর জন্য cleartext http:// URL",
    "Use https:// so traffic is encrypted and authenticated; http is only for localhost development.",
    "Traffic encrypted ও authenticated রাখতে https:// ব্যবহার করুন; http শুধু localhost development-এ।"],
  ["RS-131", "network", "MEDIUM", "CWE-601", RA01,
    "Open redirect to a tainted URL",
    "Tainted URL-এ open redirect",
    "Redirect only to allowlisted local paths; validate the target host before redirecting.",
    "শুধু allowlisted local পথে redirect করুন; redirect-এর আগে target host যাচাই করুন।"],
  ["RS-132", "network", "HIGH", "CWE-942", RA05,
    "Permissive CORS: any-origin combined with credentials (or mirror-origin)",
    "Permissive CORS: any-origin সহ credentials (বা mirror-origin)",
    "Allow only specific trusted origins; never combine allow_any_origin/mirror with credentials.",
    "শুধু নির্দিষ্ট trusted origin allow করুন; allow_any_origin/mirror-এর সঙ্গে credentials কখনো নয়।"],
  ["RS-133", "network", "LOW", "CWE-400", RA05,
    "No request body size limit configured in framework setup (observation)",
    "Framework setup-এ request body size limit নেই (observation)",
    "Set a body limit (DefaultBodyLimit/PayloadConfig/Data limit) to bound memory per request.",
    "প্রতি request-এ memory সীমায় body limit (DefaultBodyLimit/PayloadConfig) রাখুন।"],
  ["RS-134", "filesystem", "HIGH", "CWE-434", RA01,
    "File upload saved under client-supplied filename (path traversal / overwrite)",
    "Client-এর দেওয়া filename-এ file upload save (path traversal / overwrite)",
    "Generate a server-side filename, validate extension/content type, and store outside the web root.",
    "Server-side filename বানান, extension/content type যাচাই করুন, web root-এর বাইরে রাখুন।"],
  ["RS-135", "network", "MEDIUM", "CWE-614", RA05,
    "Session/auth cookie missing HttpOnly and/or Secure flag",
    "Session/auth cookie-তে HttpOnly এবং/বা Secure flag নেই",
    "Set HttpOnly, Secure and SameSite on session/auth cookies.",
    "Session/auth cookie-তে HttpOnly, Secure ও SameSite রাখুন।"],
  ["RS-136", "secrets", "MEDIUM", "CWE-532", RA09,
    "Secret/password/token written to log or response",
    "Secret/password/token log বা response-এ লেখা",
    "Never log or return secrets; redact sensitive fields (custom Debug, tracing skip).",
    "Secret কখনো log/return করবেন না; sensitive field redact করুন (custom Debug, tracing skip)।"],
  ["RS-137", "network", "MEDIUM", "CWE-113", RA03,
    "Header injection: tainted value placed into a response header",
    "Header injection: tainted মান response header-এ",
    "Validate/allowlist header values; reject CR/LF in user-derived header data.",
    "Header মান validate/allowlist করুন; user-এর header data-তে CR/LF বাতিল করুন।"],
  ["RS-138", "authentication", "MEDIUM", "CWE-862", RA01,
    "Sensitive route without visible auth middleware/guard/filter (potential — manual review)",
    "দৃশ্যমান auth middleware/guard/filter ছাড়া sensitive route (সম্ভাব্য — manual review)",
    "Protect sensitive routes with auth middleware/guards and verify authorization per object.",
    "Sensitive route auth middleware/guard দিয়ে রক্ষা করুন, প্রতি object-এ authorization যাচাই করুন।"],
  ["RS-139", "crypto", "MEDIUM", "CWE-327", RA02,
    "Weak hash (MD5/SHA1) used in a security context",
    "Security context-এ দুর্বল hash (MD5/SHA1)",
    "Use SHA-256+ for integrity and argon2/bcrypt for passwords; MD5/SHA1 only for non-security checksums.",
    "Integrity-তে SHA-256+, password-এ argon2/bcrypt ব্যবহার করুন; MD5/SHA1 শুধু non-security checksum-এ।"],
  ["RS-140", "crypto", "HIGH", "CWE-338", RA02,
    "Weak RNG (thread_rng/SmallRng/fastrand) used for token/password/OTP generation",
    "Token/password/OTP তৈরিতে দুর্বল RNG (thread_rng/SmallRng/fastrand)",
    "Use OsRng/getrandom (rand::rngs::OsRng) for security tokens; thread_rng is not a CSPRNG guarantee.",
    "Security token-এ OsRng/getrandom ব্যবহার করুন; thread_rng CSPRNG নিশ্চয়তা নয়।"],
  ["RS-141", "crypto", "HIGH", "CWE-916", RA02,
    "Weak password hashing (plain SHA-256/MD5 of password, or bcrypt cost below 10)",
    "দুর্বল password hashing (password-এর plain SHA-256/MD5, বা bcrypt cost 10-এর নিচে)",
    "Hash passwords with argon2id or bcrypt (cost >= 12) with per-password salt.",
    "প্রতি password-এ salt সহ argon2id বা bcrypt (cost >= 12) দিয়ে hash করুন।"],
  ["RS-142", "crypto", "HIGH", "CWE-347", RA07,
    "Signature verification result ignored",
    "Signature verification-এর ফল উপেক্ষা",
    "Check the verify result and reject on failure; never proceed on an ignored verification.",
    "Verify ফল যাচাই করে ব্যর্থতায় বাতিল করুন; উপেক্ষিত verification-এ এগোবেন না।"],
  ["RS-143", "authentication", "HIGH", "CWE-347", RA07,
    "JWT misuse: insecure decode / algorithm confusion / signature validation disabled",
    "JWT-এর ভুল: insecure decode / algorithm confusion / signature validation বন্ধ",
    "Verify signature with the expected algorithm and key (jsonwebtoken decode with Validation); never dangerous_unsafe_decode.",
    "Expected algorithm ও key দিয়ে signature যাচাই করুন; dangerous_unsafe_decode কখনো নয়।"],
  ["RS-144", "crypto", "MEDIUM", "CWE-208", RA02,
    "Secret/token compared with == (timing side channel)",
    "Secret/token == দিয়ে তুলনা (timing side channel)",
    "Compare secrets in constant time (subtle::ConstantTimeEq) after hashing to equal length.",
    "সমান length-এ hash করে constant time-এ তুলনা করুন (subtle::ConstantTimeEq)।"],
  ["RS-145", "network", "HIGH", "CWE-295", RA02,
    "OpenSSL/native TLS peer verification disabled (SslVerifyMode::NONE)",
    "OpenSSL/native TLS peer verification বন্ধ (SslVerifyMode::NONE)",
    "Enable peer verification with proper CA roots; never SslVerifyMode::NONE in production.",
    "সঠিক CA root সহ peer verification চালু করুন; production-এ SslVerifyMode::NONE কখনো নয়।"],
  ["RS-146", "secrets", "HIGH", "CWE-321", RA02,
    "Hardcoded cryptographic key material (byte array / hex key in source)",
    "Hardcoded cryptographic key (source-এ byte array / hex key)",
    "Load keys from a secret manager/KMS; rotate any key that was committed to source.",
    "Key secret manager/KMS থেকে load করুন; source-এ যাওয়া key rotate করুন।"],
  ["RS-147", "injection", "CRITICAL", "CWE-89", RA03,
    "Tainted SQL executed without bind parameters",
    "Bind parameter ছাড়া tainted SQL execution",
    "Use bind parameters/prepared statements; never interpolate request data into SQL text.",
    "Bind parameter/prepared statement ব্যবহার করুন; request data SQL text-এ মেশাবেন না।"],
  ["RS-148", "injection", "HIGH", "CWE-78", RA03,
    "Command::new with tainted program name",
    "Tainted program নাম দিয়ে Command::new",
    "Fix the program name in code and pass user data only as separate arguments after validation.",
    "Program নাম code-এ fixed রাখুন, user data শুধু যাচাইয়ের পর আলাদা argument হিসেবে দিন।"],
  ["RS-149", "filesystem", "HIGH", "CWE-22", RA01,
    "Path traversal: tainted path used in filesystem operation",
    "Path traversal: filesystem operation-এ tainted পথ",
    "Canonicalize and prefix-check against an allowed base directory; reject .. and absolute paths.",
    "Canonicalize করে allowed base directory-র prefix যাচাই করুন; .. ও absolute পথ বাতিল করুন।"],
  ["RS-150", "injection", "HIGH", "CWE-79", RA03,
    "Template injection / XSS: tainted template text or autoescape disabled",
    "Template injection / XSS: tainted template text বা autoescape বন্ধ",
    "Keep autoescape on, render fixed templates with escaped context values only.",
    "Autoescape চালু রাখুন, fixed template-এ শুধু escaped context মান render করুন।"],
  ["RS-151", "deserialization", "MEDIUM", "CWE-502", RA08,
    "Unsafe deserialization of tainted data (bincode/postcard/MessagePack observation)",
    "Tainted data-র unsafe deserialization (bincode/postcard observation)",
    "Deserialize only authenticated/trusted payloads; enforce size limits and validate decoded structures.",
    "শুধু authenticated/trusted payload deserialize করুন; size limit ও decoded structure যাচাই করুন।"],
  ["RS-152", "injection", "HIGH", "CWE-427", RA08,
    "Dynamic library loading from a tainted path (libloading)",
    "Tainted পথ থেকে dynamic library loading (libloading)",
    "Load only fixed library names from trusted directories; never from user-controlled paths.",
    "শুধু trusted directory থেকে fixed library নাম load করুন; user-নিয়ন্ত্রিত পথ থেকে কখনো নয়।"],
  ["RS-153", "injection", "HIGH", "CWE-90", RA03,
    "LDAP filter injection via formatted tainted value",
    "Formatted tainted মান দিয়ে LDAP filter injection",
    "Escape LDAP filter metacharacters or use parameterized search APIs.",
    "LDAP filter metacharacter escape করুন বা parameterized search API ব্যবহার করুন।"],
  ["RS-154", "integer", "MEDIUM", "CWE-197", RA04,
    "Truncating cast (as u8/u16/u32) of a tainted/length value",
    "Tainted/length মানের truncating cast (as u8/u16/u32)",
    "Use TryFrom/try_into and handle overflow instead of truncating with as.",
    "as দিয়ে truncate না করে TryFrom/try_into ব্যবহার করে overflow handle করুন।"],
  ["RS-155", "reliability", "MEDIUM", "CWE-129", RA04,
    "Unchecked indexing with a tainted index (panic / DoS risk)",
    "Tainted index দিয়ে unchecked indexing (panic / DoS ঝুঁকি)",
    "Use .get() and handle None, or bounds-check the index before indexing.",
    ".get() ব্যবহার করে None handle করুন, বা index-এর আগে bounds-check করুন।"],
  ["RS-156", "reliability", "MEDIUM", "CWE-248", RA04,
    "panic!/todo!/unimplemented! reachable from a request handler",
    "Request handler থেকে পৌঁছানো panic!/todo!/unimplemented!",
    "Return proper error responses from handlers; remove todo/unimplemented from production paths.",
    "Handler থেকে সঠিক error response দিন; production পথ থেকে todo/unimplemented সরান।"],
  ["RS-157", "secrets", "MEDIUM", "CWE-532", RA09,
    "#[derive(Debug)] on a struct with password/secret/token fields",
    "Password/secret/token field থাকা struct-এ #[derive(Debug)]",
    "Implement Debug manually with redacted secret fields, or wrap secrets in a redacting newtype.",
    "Secret field redact করে manually Debug লিখুন, বা secret redacting newtype-এ মুড়ুন।"],
  ["RS-158", "secrets", "MEDIUM", "CWE-532", RA09,
    "dbg! of a secret/tainted sensitive value",
    "Secret/tainted sensitive মানের dbg!",
    "Remove dbg! from production code; never print secrets to stderr/logs.",
    "Production code থেকে dbg! সরান; secret stderr/log-এ কখনো ছাপবেন না।"],
  ["RS-159", "memory", "MEDIUM", "CWE-401", RA04,
    "Resource leak: mem::forget of a guard/file or into_raw_fd without close pairing",
    "Resource leak: guard/file-এর mem::forget বা close pairing ছাড়া into_raw_fd",
    "Let RAII drop guards/files; pair into_raw_fd with from_raw_fd/close on every path.",
    "RAII-কে guard/file drop করতে দিন; into_raw_fd-এর সঙ্গে সব পথে from_raw_fd/close জোড়া রাখুন।"],
  ["CARGO-301", "supply-chain", "MEDIUM", "CWE-1104", RA06,
    "Git dependency without a pinned rev (moving target)",
    "Pinned rev ছাড়া git dependency (moving target)",
    "Pin git dependencies to a full rev hash so builds are reproducible and reviewable.",
    "Git dependency পূর্ণ rev hash-এ pin করুন যাতে build reproducible ও reviewable হয়।"],
  ["CARGO-302", "supply-chain", "MEDIUM", "CWE-1357", RA08,
    "Path dependency outside the workspace / absolute path (provenance observation)",
    "Workspace-এর বাইরে / absolute path dependency (provenance observation)",
    "Vendor or publish the dependency, or keep it inside the workspace with reviewed provenance.",
    "Dependency vendor/publish করুন, বা reviewed provenance সহ workspace-এর ভিতরে রাখুন।"],
  ["CARGO-303", "supply-chain", "MEDIUM", "CWE-1104", RA06,
    "Wildcard dependency version \"*\" (unpinned)",
    "Wildcard dependency version \"*\" (unpinned)",
    "Specify a real version requirement and commit Cargo.lock for reproducible builds.",
    "আসল version requirement দিন, reproducible build-এর জন্য Cargo.lock commit করুন।"],
  ["CARGO-304", "supply-chain", "HIGH", "CWE-829", RA08,
    "build.rs performs network/process activity (static observation — never executed here)",
    "build.rs network/process কাজ করে (static observation — এখানে কখনো execute নয়)",
    "Audit build scripts: they run with full user privileges at build time; remove network/process use where possible.",
    "Build script audit করুন: build সময় পূর্ণ user privilege-এ চলে; সম্ভব হলে network/process বাদ দিন।"],
  ["CARGO-305", "supply-chain", "HIGH", "CWE-1357", RA08,
    "Cargo source replacement or non-HTTPS registry in .cargo/config.toml",
    ".cargo/config.toml-এ source replacement বা non-HTTPS registry",
    "Use the official crates.io registry over HTTPS; review any source replacement provenance carefully.",
    "HTTPS-এ official crates.io registry ব্যবহার করুন; source replacement-এর উৎস যত্নে review করুন।"],
  ["CARGO-306", "supply-chain", "LOW", "CWE-190", RA05,
    "Release profile disables overflow-checks (observation — wrapping arithmetic in release)",
    "Release profile-এ overflow-checks বন্ধ (observation — release-এ wrapping arithmetic)",
    "Consider overflow-checks = true for security-sensitive parsing, or use checked arithmetic at trust boundaries.",
    "Security-sensitive parsing-এ overflow-checks = true ভাবুন, বা trust boundary-তে checked arithmetic ব্যবহার করুন।"],
  ["CARGO-307", "supply-chain", "HIGH", "CWE-1395", RA06,
    "Cargo dependency matches an imported RustSec/OSV/NVD advisory",
    "Cargo dependency আমদানি করা RustSec/OSV/NVD advisory-র সঙ্গে মেলে",
    "Upgrade to a fixed version from the advisory; verify the advisory source and freshness.",
    "Advisory-র fixed version-এ upgrade করুন; advisory উৎস ও freshness যাচাই করুন।"],
  ["CARGO-308", "supply-chain", "MEDIUM", "CWE-1104", RA06,
    "Cargo.toml / Cargo.lock inconsistency (declared dependency missing or version mismatch in lock)",
    "Cargo.toml / Cargo.lock অসঙ্গতি (declared dependency lock-এ নেই বা version মেলে না)",
    "Regenerate Cargo.lock with cargo update in a trusted environment and commit it.",
    "Trusted environment-এ cargo update দিয়ে Cargo.lock regenerate করে commit করুন।"],
  ["CARGO-309", "supply-chain", "MEDIUM", "CWE-1357", RA08,
    "[patch] redirects a crates-io dependency to git/path (provenance observation)",
    "[patch] crates-io dependency git/path-এ পাঠায় (provenance observation)",
    "Review patched source provenance; prefer upstream releases for shipped builds.",
    "Patched source-এর উৎস review করুন; shipped build-এ upstream release পছন্দ করুন।"],
  ["CARGO-310", "supply-chain", "LOW", "CWE-1104", RA06,
    "Old Rust edition 2015 declared (observation — migrate to 2021/2024)",
    "পুরনো Rust edition 2015 (observation — 2021/2024-এ migrate করুন)",
    "Migrate to edition 2021 or 2024 for current safety defaults (e.g. disjoint captures, unsafe extern).",
    "বর্তমান safety default-এর জন্য edition 2021 বা 2024-এ migrate করুন।"],
];
function rustRule(row: RustRuleRow): RustRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: rsLs(bn, en),
    description: rsLs(
      `${bn} — AST/unsafe/data-flow প্রমাণসহ চিহ্নিত; unsafe উপস্থিতি (INFO inventory) আর invariant ভাঙা (finding) আলাদা।`,
      `${en} — flagged with AST/unsafe/data-flow evidence; unsafe presence (INFO inventory) is distinguished from an invariant violation (finding).`),
    remediation: rsLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (unsafe block with " +
      "SAFETY comment + bounds check, get() instead of " +
      "get_unchecked, sqlx bind parameters, fixed Command with " +
      "argument array, OsRng, argon2/bcrypt, TLS verification on, " +
      "specific CORS origin, lock dropped before await, correct " +
      "Box ownership, canonicalize + prefix check) are not " +
      "flagged. This is a syntax-AST analyzer, not rustc: no " +
      "borrow-checker/HIR/MIR proof, macro expansion is not " +
      "performed, and aliasing through unscanned code can still " +
      "matter — potential findings need manual review.",
    evidenceRequirement:
      "AST node + line/column + redacted source evidence; " +
      "taint findings carry source-to-sink evidence; unsafe " +
      "findings carry the unsafe-operation evidence and SAFETY " +
      "comment status.",
    references:
      "Rust Reference (unsafe, FFI, editions); Rustonomicon; " +
      "CWE database; OWASP Top 10 2021; RustSec advisory DB " +
      "(imported intel only); Cargo book (manifest/lockfile).",
    version: RUST_RULE_VERSION,
  };
}
export const RUST_RULES: RustRuleMeta[] = RUST_RULE_ROWS.map(rustRule);
export const RUST_RULE_MAP = new Map(RUST_RULES.map((r) => [r.id, r]));

export type RustClassification =
  "CONFIRMED" | "POTENTIAL" | "OBSERVATION";
export interface RustIntelEntry {
  crate: string;
  affected?: string;
  id?: string;
  title?: string;
  severity?: Severity;
  source?: string;
  published?: string;
  fixedVersion?: string;
}
export interface RustCustomRule {
  id: string;
  name?: string;
  severity?: Severity;
  cwe?: string;
  pattern: string;
  message?: string;
}
export interface RustOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: RustCustomRule[];
  intel?: RustIntelEntry[];
  cargoDeps?: string[];
  /** edition declared in Cargo.toml when known (display + hints) */
  edition?: string;
  suppressions?: { ruleId: string; file?: string; line?: number;
    justification: string }[];
}
export interface RustFileInput { filename: string; code: string }

/* ============================ analyzer ============================ */
interface ValInfo {
  tainted?: string;
  constStr?: string;
  dynamic?: boolean;
  sanitized?: boolean;
  canonical?: boolean;
  rawPtr?: boolean;
  freed?: boolean;
  consumed?: boolean;
  lockGuard?: string;
  asyncGuard?: boolean;
  weakRng?: boolean;
  commandProgram?: string;
  written?: boolean;
  secret?: boolean;
  response?: boolean;
  uploadName?: boolean;
  numeric?: boolean;
  checked?: boolean;
}
type Env = Map<string, ValInfo>;
interface FnCtx {
  fnName: string;
  inUnsafe: boolean;
  inAsync: boolean;
  inHandler: boolean;
  inExternC: boolean;
  inCatchUnwind: boolean;
  returnType: string;
}
interface FnSummary {
  name: string;
  returnsParamTaint: boolean;
  sinkParams: { index: number; ruleId: string; line: number;
    file: string }[];
}
const SECRET_NAME =
  /pass(word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret/i;
const PLACEHOLDER =
  /^(example|test|dummy|sample|changeme|placeholder|your[-_ ]|xxx+|\*+|redacted|none|null|todo)/i;

export function rustExprText(n: RustNode | undefined): string {
  if (!n) return "";
  switch (n.kind) {
    case "literal":
      return n.extra?.literalKind === "str"
        ? JSON.stringify(n.value ?? "") : (n.value ?? "");
    case "name": case "path": return n.name ?? "";
    case "fieldAccess": return `${rustExprText(n.children[0])}.${n.name}`;
    case "methodCall":
      return `${rustExprText(n.children[0])}.${n.name}(${
        n.children.slice(1).map(rustExprText).join(", ")})`;
    case "call":
      return `${rustExprText(n.children[0])}(${
        n.children.slice(1).map(rustExprText).join(", ")})`;
    case "macroCall":
      return `${n.name}!(${String(n.extra?.raw ?? "")})`;
    case "binary": case "assign":
      return `${rustExprText(n.children[0])} ${String(n.extra?.op ?? "")} ${
        rustExprText(n.children[1])}`;
    case "ref": return `&${rustExprText(n.children[0])}`;
    case "deref": return `*${rustExprText(n.children[0])}`;
    case "await": return `${rustExprText(n.children[0])}.await`;
    case "try": return `${rustExprText(n.children[0])}?`;
    case "index":
      return `${rustExprText(n.children[0])}[${rustExprText(n.children[1])}]`;
    case "cast":
      return `${rustExprText(n.children[0])} as ${String(n.extra?.type ?? "")}`;
    case "structLit": return `${n.name} { ... }`;
    case "closure": return "|..| { ... }";
    case "paren": return `(${rustExprText(n.children[0])})`;
    default:
      return n.children.map(rustExprText).filter(Boolean).join(" ");
  }
}
function rootName(n: RustNode | undefined): string {
  let cur = n;
  while (cur) {
    if (cur.kind === "name") return cur.name ?? "";
    if (cur.kind === "path") {
      return (cur.name ?? "").split("::").pop() ?? "";
    }
    if (["methodCall", "fieldAccess", "index", "ref", "deref",
      "await", "try", "paren", "cast"].includes(cur.kind)) {
      cur = cur.children[0];
      continue;
    }
    return "";
  }
  return "";
}
function chainMethods(n: RustNode | undefined): string[] {
  const out: string[] = [];
  let cur = n;
  while (cur?.kind === "methodCall") {
    out.push(cur.name ?? "");
    cur = cur.children[0];
  }
  return out;
}
function mergeVal(a: ValInfo | undefined, b: ValInfo | undefined): ValInfo {
  if (!a) return { ...(b ?? {}) };
  if (!b) return { ...a };
  return {
    tainted: a.tainted ?? b.tainted,
    constStr: a.constStr !== undefined && a.constStr === b.constStr
      ? a.constStr : undefined,
    dynamic: a.dynamic || b.dynamic,
    sanitized: Boolean(a.sanitized && b.sanitized),
    canonical: Boolean(a.canonical && b.canonical),
    rawPtr: a.rawPtr || b.rawPtr,
    freed: a.freed || b.freed,
    consumed: a.consumed || b.consumed,
    lockGuard: a.lockGuard ?? b.lockGuard,
    asyncGuard: a.asyncGuard || b.asyncGuard,
    weakRng: a.weakRng || b.weakRng,
    commandProgram: a.commandProgram ?? b.commandProgram,
    written: Boolean(a.written && b.written),
    secret: a.secret || b.secret,
    response: a.response || b.response,
    uploadName: a.uploadName || b.uploadName,
    numeric: a.numeric || b.numeric,
    checked: Boolean((a.checked || b.checked) &&
      (a.checked || !a.tainted) && (b.checked || !b.tainted)),
  };
}
function cloneEnv(env: Env): Env {
  return new Map([...env].map(([k, v]) => [k, { ...v }]));
}
function mergeEnvInto(target: Env, a: Env, b: Env): void {
  const keys = new Set([...a.keys(), ...b.keys()]);
  target.clear();
  for (const k of keys) target.set(k, mergeVal(a.get(k), b.get(k)));
}

class RustAnalyzer {
  unit: RustUnit;
  options: RustOptions;
  frameworks: string[];
  summaries: Map<string, FnSummary>;
  specs: FindingSpec[] = [];
  seen = new Set<string>();
  structFields = new Map<string, RustNode[]>();
  staticMuts = new Set<string>();
  lockSequences: { fnName: string; order: string[]; line: number;
    file: string }[] = [];
  intoRawSites: { line: number; col: number; file: string }[] = [];
  hasFromRaw = false;
  summaryMode: FnSummary | null = null;
  currentFn: RustNode | null = null;
  checkedNull = new Map<string, number>();
  checkedIndex = new Set<string>();
  activeBorrows = new Map<string, { kind: string; varName: string }>();
  nameUseLines = new Map<string, number[]>();
  nameUsePos = new Map<string, { line: number; col: number }[]>();

  constructor(unit: RustUnit, options: RustOptions,
    frameworks: string[], summaries: Map<string, FnSummary>) {
    this.unit = unit;
    this.options = options;
    this.frameworks = frameworks;
    this.summaries = summaries;
    for (const s of unit.structs) {
      if (s.name) this.structFields.set(s.name, s.children);
    }
    walkRust(unit.program, (n) => {
      if (n.kind === "static" && n.extra?.mutable && n.name) {
        this.staticMuts.add(n.name);
      }
      if (n.kind === "name" && n.name) {
        const arr = this.nameUseLines.get(n.name) ?? [];
        arr.push(n.line);
        this.nameUseLines.set(n.name, arr);
        const pos = this.nameUsePos.get(n.name) ?? [];
        pos.push({ line: n.line, col: n.col });
        this.nameUsePos.set(n.name, pos);
      }
    });
  }
  lineText(line: number): string {
    let text = (this.unit.lines[line - 1] ?? "").trim();
    if (SECRET_NAME.test(text) ||
        /BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}/.test(text)) {
      text = text.replace(/"[^"]{4,}"/g, '"[redacted]"')
        .replace(/\[[0-9a-fA-Fx, ]{16,}\]/g, "[redacted]");
      return text.slice(0, 220);
    }
    return redact(text).slice(0, 220);
  }
  hasSafetyNear(line: number): boolean {
    return this.unit.comments.some((c) =>
      /SAFETY\s*:/i.test(c.text) && c.line >= line - 4 && c.line <= line + 1);
  }
  emit(ruleId: string, at: RustNode, cls: RustClassification,
    extraEvidence = "", severityOverride?: Severity): void {
    if (this.summaryMode) {
      // record sink-param hits instead of emitting
      return;
    }
    const meta = RUST_RULE_MAP.get(ruleId);
    if (!meta) return;
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly &&
        !this.options.enabledOnly.includes(ruleId)) return;
    const suppressed = (this.options.suppressions ?? []).some((s) =>
      s.ruleId === ruleId && s.justification?.trim() &&
      (!s.file || s.file === this.unit.filename) &&
      (!s.line || s.line === at.line));
    if (suppressed) return;
    const key = `${ruleId}|${this.unit.filename}|${at.line}|${extraEvidence}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    const confidence = cls === "CONFIRMED" ? 90
      : cls === "POTENTIAL" ? 65 : 55;
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severityOverride ?? meta.severity, confidence,
      language: "rust", analyzerVersion: RUST_ANALYZER_VERSION,
      referenceValue: this.unit.filename,
      line: at.line, column: at.col,
      evidence: redact(
        `${this.unit.filename}:${at.line} ${this.lineText(at.line)}` +
        (extraEvidence ? ` | ${extraEvidence}` : "")).slice(0, 600),
      explanation: meta.description,
      remediation: meta.remediation,
      verification: cls === "CONFIRMED" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }
  /** sink hit that may come from a summary-mode param */
  sink(ruleId: string, at: RustNode, cls: RustClassification,
    val: ValInfo, extraEvidence = ""): void {
    if (this.summaryMode && val.tainted?.startsWith("param:")) {
      const idx = parseInt(val.tainted.slice(6), 10);
      if (!Number.isNaN(idx) &&
          !this.summaryMode.sinkParams.some((s) =>
            s.index === idx && s.ruleId === ruleId)) {
        this.summaryMode.sinkParams.push({
          index: idx, ruleId, line: at.line, file: this.unit.filename });
      }
      return;
    }
    this.emit(ruleId, at, cls,
      extraEvidence ||
      (val.tainted ? `source-to-sink: ${val.tainted}` : ""));
  }
  isHandlerFn(fn: RustNode): boolean {
    const attrs = ((fn.extra?.attrs as string[]) ?? []).join(" ");
    if (/\b(get|post|put|delete|patch|head|options|route)\s*\(/.test(attrs)) {
      return true;
    }
    const fw = this.frameworks.some((f) =>
      ["actix-web", "axum", "rocket", "warp", "poem"].includes(f));
    if (!fw) return false;
    const paramTypes = fn.children
      .filter((c) => c.kind === "param")
      .map((c) => String(c.extra?.type ?? "")).join(" ");
    return /\b(Json|Form|Query|Path|Multipart|HttpRequest|Request|Payload|web :: Data|State|Extension)\b/
      .test(paramTypes) ||
      /Responder|IntoResponse|HttpResponse/.test(
        String(fn.extra?.returnType ?? ""));
  }
  analyze(): FindingSpec[] {
    this.scanItems();
    this.scanUnsafeInventory();
    this.scanSecrets();
    this.scanFrameworkSetup();
    for (const fn of this.unit.functions) this.analyzeFn(fn, false);
    this.scanCustomRules();
    return this.specs;
  }
  scanUnsafeInventory(): void {
    for (const site of this.unit.unsafeSites) {
      if (site.hasSafetyComment) continue;
      const at: RustNode = { kind: "unsafe", line: site.line,
        col: site.col, children: [] };
      this.emit("SRC-080", at, "OBSERVATION",
        `unsafe ${site.kind} in ${site.context}; no // SAFETY: contract comment (inventory only — unsafe presence alone is not a vulnerability)`);
    }
    // declarative macro generating unsafe code
    walkRust(this.unit.program, (n) => {
      if (n.kind === "macroRules" &&
          /\bunsafe\b/.test(String(n.extra?.raw ?? ""))) {
        this.emit("SRC-080", n, "OBSERVATION",
          `macro_rules! ${n.name ?? ""} generates unsafe code at call sites (source-level inventory; macro never expanded)`);
      }
    });
  }
  scanItems(): void {
    walkRust(this.unit.program, (n) => {
      if (n.kind === "struct") {
        const attrs = ((n.extra?.attrs as string[]) ?? []).join(" ");
        const secretField = n.children.find((f) =>
          SECRET_NAME.test(f.name ?? ""));
        if (/derive\s*\([^)]*\bDebug\b/.test(attrs) && secretField) {
          this.emit("RS-157", n, "POTENTIAL",
            `struct ${n.name} derives Debug with secret field ${secretField.name} (value redacted in evidence)`);
        }
      }
      if (n.kind === "impl" && n.extra?.unsafe) {
        const trait = String(n.extra?.trait ?? "");
        const selfType = String(n.extra?.selfType ?? "");
        if (/\b(Send|Sync)\b/.test(trait)) {
          const base = selfType.replace(/<.*>/, "").trim()
            .split("::").pop() ?? "";
          const fields = this.structFields.get(base) ?? [];
          const risky = fields.find((f) =>
            /\*\s*(const|mut)|RefCell|Cell\s*<|UnsafeCell/.test(
              String(f.extra?.type ?? "")));
          if (risky) {
            this.emit("RS-112", n, "POTENTIAL",
              `unsafe impl ${trait} for ${selfType}; field ${risky.name}: ${String(risky.extra?.type)} is not thread-safe by itself`);
          }
        }
        if (/GlobalAlloc/.test(trait) && !this.hasSafetyNear(n.line)) {
          this.emit("RS-116", n, "POTENTIAL",
            `unsafe impl GlobalAlloc for ${selfType} without SAFETY justification`);
        }
      }
    });
  }
  scanSecrets(): void {
    const checkLiteral = (name: string, lit: RustNode,
      at: RustNode): void => {
      const value = lit.value ?? "";
      if (/BEGIN [A-Z ]*PRIVATE KEY/.test(value) ||
          /\bAKIA[0-9A-Z]{16}\b/.test(value) ||
          /\bghp_[A-Za-z0-9]{20,}\b/.test(value) ||
          /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/.test(value) ||
          /\bsk-[A-Za-z0-9]{20,}\b/.test(value)) {
        this.emit("SRC-002", at, "CONFIRMED",
          `credential material assigned to ${name} (value redacted)`);
        return;
      }
      if (/key/i.test(name) && /^[0-9a-fA-F]{32,}$/.test(value) &&
          value.length % 2 === 0) {
        this.emit("RS-146", at, "CONFIRMED",
          `hardcoded hex key material assigned to ${name} (value redacted)`);
        return;
      }
      if (SECRET_NAME.test(name) && value.length >= 8 &&
          !PLACEHOLDER.test(value) && !value.includes("${")) {
        this.emit("SRC-001", at, "CONFIRMED",
          `hardcoded secret assigned to ${name} (value redacted)`);
      }
    };
    walkRust(this.unit.program, (n) => {
      if ((n.kind === "let" || n.kind === "const" ||
          n.kind === "static") && n.name) {
        const init = n.children.find((c) => c.kind !== "pattern");
        if (init?.kind === "literal" &&
            init.extra?.literalKind === "str") {
          checkLiteral(n.name, init, n);
        }
        // byte-array key: let KEY: [u8; 16] = [0x01, ...]
        if (/key/i.test(n.name) && init?.kind === "array" &&
            init.children.length >= 8 &&
            init.children.every((c) => c.kind === "literal")) {
          this.emit("RS-146", n, "CONFIRMED",
            `hardcoded key byte array assigned to ${n.name} (values redacted)`);
        }
      }
      if (n.kind === "fieldInit" && n.name) {
        const init = n.children[0];
        if (init?.kind === "literal" &&
            init.extra?.literalKind === "str") {
          checkLiteral(n.name, init, n);
        }
      }
      if (n.kind === "assign" && n.children[1]?.kind === "literal" &&
          n.children[1].extra?.literalKind === "str") {
        const lhs = rustExprText(n.children[0]);
        const name = lhs.split(".").pop() ?? lhs;
        checkLiteral(name, n.children[1], n);
      }
      // bare credential literal anywhere (e.g. argument)
      if (n.kind === "literal" && n.extra?.literalKind === "str") {
        const value = n.value ?? "";
        if (/BEGIN [A-Z ]*PRIVATE KEY/.test(value) ||
            /\bAKIA[0-9A-Z]{16}\b/.test(value)) {
          this.emit("SRC-002", n, "CONFIRMED",
            "credential material in string literal (value redacted)");
        }
      }
      // cleartext http URL literal
      if (n.kind === "literal" && n.extra?.literalKind === "str") {
        const value = n.value ?? "";
        const m = value.match(/http:\/\/([A-Za-z0-9.-]+)/);
        if (m && !["localhost", "127.0.0.1", "::1"].includes(m[1]) &&
            !value.includes("www.w3.org") &&
            !value.includes("schemas.")) {
          this.emit("RS-130", n, "POTENTIAL",
            `cleartext http endpoint host ${m[1]}`);
        }
      }
    });
  }
  scanCustomRules(): void {
    for (const rule of this.options.customRules ?? []) {
      let re: RegExp;
      try { re = new RegExp(rule.pattern); } catch { continue; }
      this.unit.lines.forEach((line, i) => {
        if (re.test(line)) {
          const at: RustNode = { kind: "custom", line: i + 1, col: 1,
            children: [] };
          // declarative custom rule: pattern only, never executed
          if (this.options.disabledRules?.includes(rule.id)) return;
          const key = `${rule.id}|${this.unit.filename}|${i + 1}`;
          if (this.seen.has(key)) return;
          this.seen.add(key);
          this.specs.push({
            id: rule.id, ruleId: rule.id, category: "custom",
            severity: rule.severity ?? "MEDIUM", confidence: 60,
            language: "rust", analyzerVersion: RUST_ANALYZER_VERSION,
            referenceValue: this.unit.filename, line: i + 1, column: 1,
            evidence: redact(
              `${this.unit.filename}:${i + 1} ${line.trim()}`).slice(0, 400),
            explanation: rsLs(
              rule.message ?? rule.name ?? "Custom rule matched",
              rule.message ?? rule.name ?? "Custom rule matched"),
            remediation: rsLs(
              "Custom rule অনুযায়ী review করুন।",
              "Review according to the custom rule."),
            verification: "POTENTIAL", cwe: rule.cwe ?? "CWE-710",
          });
        }
      });
    }
  }
  scanFrameworkSetup(): void {
    const fw = this.frameworks;
    const text = this.unit.lines.join("\n");
    const hasFw = fw.some((f) =>
      ["actix-web", "axum", "rocket", "warp", "poem"].includes(f));
    this.scanCors();
    if (!hasFw) return;
    // body limit observation (actix/axum app construction)
    const appNode = (() => {
      let found: RustNode | null = null;
      walkRust(this.unit.program, (n) => {
        if (found) return;
        const t = n.kind === "call" ? rustExprText(n.children[0]) : "";
        if (/(Router|App|HttpServer)::new$/.test(t) ||
            (n.kind === "methodCall" && n.name === "route")) {
          found = n;
        }
      });
      return found as RustNode | null;
    })();
    if (appNode &&
        !/DefaultBodyLimit|PayloadConfig|ContentLengthLimit|JsonConfig|body_limit|limit\s*\(/.test(text)) {
      this.emit("RS-133", appNode, "OBSERVATION",
        "framework app/router constructed without a visible request body size limit");
    }
    this.scanAuthRoutes(text);
  }
  scanCors(): void {
    // CORS any-origin + credentials (file-level chain evidence)
    let anyOriginNode: RustNode | null = null;
    let credentials = false;
    walkRust(this.unit.program, (n) => {
      if (n.kind === "methodCall") {
        if (n.name === "allow_any_origin" ||
            n.name === "allow_origin" &&
            rustExprText(n.children[1]).includes('"*"') ||
            n.name === "allow_origin" &&
            /\bAny\b|mirror/.test(rustExprText(n.children[1]))) {
          anyOriginNode = n;
        }
        if ((n.name === "supports_credentials" ||
            n.name === "allow_credentials") &&
            rustExprText(n.children[1]) === "true") {
          credentials = true;
        }
      }
      if (n.kind === "call" &&
          /Cors::permissive$/.test(rustExprText(n.children[0]))) {
        anyOriginNode = n;
        credentials = true; // permissive() enables credentials
      }
    });
    if (anyOriginNode && credentials) {
      this.emit("RS-132", anyOriginNode, "CONFIRMED",
        "CORS allows any/mirrored origin together with credentials");
    }
  }
  scanAuthRoutes(text: string): void {
    const sensitive = /\/(admin|delete|users|settings|billing|internal|manage)/;
    const hasAuth = /require_auth|auth_middleware|AuthMiddleware|authenticate|authorization|from_fn\s*\([^)]*auth|\.wrap\s*\([^)]*[Aa]uth|guard|AdminUser|AuthUser|CurrentUser/.test(text);
    if (hasAuth) return;
    // axum/poem route registration with sensitive path literal
    walkRust(this.unit.program, (n) => {
      if (n.kind === "methodCall" &&
          (n.name === "route" || n.name === "at")) {
        const pathLit = n.children[1];
        if (pathLit?.kind === "literal" &&
            sensitive.test(pathLit.value ?? "")) {
          this.emit("RS-138", n, "POTENTIAL",
            `sensitive route ${pathLit.value} registered without visible auth middleware/guard/filter in supplied files`);
        }
      }
      // actix/rocket attribute routes on handlers
      if (n.kind === "fn") {
        const attrs = ((n.extra?.attrs as string[]) ?? []).join(" ");
        const m = attrs.match(
          /\b(?:get|post|put|delete|patch|route)\s*\(\s*"([^"]+)"/);
        if (m && sensitive.test(m[1])) {
          const paramTypes = n.children
            .filter((c) => c.kind === "param")
            .map((c) => String(c.extra?.type ?? "")).join(" ");
          if (!/Admin|Auth|User|Guard/.test(paramTypes)) {
            this.emit("RS-138", n, "POTENTIAL",
              `sensitive handler route ${m[1]} without visible auth middleware/guard in supplied files`);
          }
        }
      }
      // warp path filter
      if (n.kind === "call" &&
          /warp::path$/.test(rustExprText(n.children[0]))) {
        const seg = n.children[1];
        if (seg?.kind === "literal" &&
            sensitive.test("/" + (seg.value ?? ""))) {
          this.emit("RS-138", n, "POTENTIAL",
            `sensitive warp path "${seg.value}" without visible auth filter in supplied files`);
        }
      }
    });
  }

  analyzeFn(fn: RustNode, summaryMode: boolean): FnSummary | null {
    const prevFn = this.currentFn;
    this.currentFn = fn;
    const handler = this.isHandlerFn(fn);
    const ctx: FnCtx = {
      fnName: fn.name ?? "",
      inUnsafe: Boolean(fn.extra?.unsafe),
      inAsync: Boolean(fn.extra?.async),
      inHandler: handler,
      inExternC: Boolean(fn.extra?.extern) &&
        (fn.extra?.abi === "C" || fn.extra?.abi === undefined),
      inCatchUnwind: false,
      returnType: String(fn.extra?.returnType ?? ""),
    };
    // per-fn evidence sets: null checks, bounds checks
    this.checkedNull = new Map();
    this.checkedIndex = new Set();
    walkRust(fn, (n) => {
      if (n.kind === "methodCall" && n.name === "is_null") {
        const root = rootName(n.children[0]);
        if (root && !this.checkedNull.has(root)) {
          this.checkedNull.set(root, n.line);
        }
      }
      if (n.kind === "binary" && n.extra?.op === "<") {
        const lhs = rootName(n.children[0]);
        const rhsText = rustExprText(n.children[1]);
        if (lhs && /\.len\(\)|\.capacity\(\)/.test(rhsText)) {
          this.checkedIndex.add(lhs);
        }
      }
      if (n.kind === "call" &&
          /from_raw$/.test(rustExprText(n.children[0]))) {
        this.hasFromRaw = true;
      }
    });
    const env: Env = new Map();
    const params = fn.children.filter((c) => c.kind === "param");
    params.forEach((p, idx) => {
      const type = String(p.extra?.type ?? "");
      const bindings = (p.extra?.bindings as string[]) ?? [];
      const isState = /State|Extension|Pool|Db|Database|Arc\s*</.test(type);
      for (const b of bindings) {
        if (b === "self") {
          env.set(b, {});
          continue;
        }
        const val: ValInfo = {};
        if (/\*\s*(const|mut)/.test(type)) val.rawPtr = true;
        if (summaryMode) val.tainted = `param:${idx}`;
        else if (handler && !isState) {
          val.tainted = `request parameter ${b} in ${ctx.fnName}()`;
        } else if (/Json|Form|Query|Path|Multipart/.test(type)) {
          val.tainted = `framework extractor ${type} parameter ${b}`;
        }
        if (SECRET_NAME.test(b)) val.secret = true;
        env.set(b, val);
      }
    });
    const summary: FnSummary | null = summaryMode
      ? { name: fn.name ?? "", returnsParamTaint: false, sinkParams: [] }
      : null;
    const prevSummary = this.summaryMode;
    if (summaryMode) this.summaryMode = summary;
    const body = fn.children.find((c) => c.kind === "block");
    let returnVal: ValInfo = {};
    if (body) returnVal = this.execBlock(body, env, ctx);
    if (summary) {
      summary.returnsParamTaint =
        Boolean(returnVal.tainted?.startsWith("param:"));
    }
    this.summaryMode = prevSummary;
    // lock sequence for RS-127 (order of first lock acquisitions)
    if (!summaryMode) {
      const order: string[] = [];
      let firstLine = fn.line;
      walkRust(fn, (n) => {
        if (n.kind === "methodCall" && n.name === "lock") {
          const root = rootName(n.children[0]);
          if (root && !order.includes(root)) {
            if (!order.length) firstLine = n.line;
            order.push(root);
          }
        }
      });
      if (order.length >= 2) {
        this.lockSequences.push({ fnName: ctx.fnName, order,
          line: firstLine, file: this.unit.filename });
      }
    }
    this.currentFn = prevFn;
    return summary;
  }
  bindPattern(pat: RustNode, val: ValInfo, env: Env,
    declared: string[]): void {
    const bindings = (pat.extra?.bindings as string[]) ?? [];
    for (const b of bindings) {
      env.set(b, { ...val, secret: val.secret || SECRET_NAME.test(b) });
      declared.push(b);
    }
  }
  execBlock(block: RustNode, env: Env, ctx: FnCtx): ValInfo {
    const declared: string[] = [];
    let last: ValInfo = {};
    for (const stmt of block.children) {
      last = this.execStmt(stmt, env, ctx, declared);
    }
    // scope cleanup: block-local bindings leave scope (guards drop)
    for (const name of declared) {
      env.delete(name);
      for (const [root, borrow] of this.activeBorrows) {
        if (borrow.varName === name) this.activeBorrows.delete(root);
      }
    }
    return last;
  }
  execStmt(stmt: RustNode, env: Env, ctx: FnCtx,
    declared: string[]): ValInfo {
    switch (stmt.kind) {
      case "let": {
        const pat = stmt.children.find((c) => c.kind === "pattern");
        const init = stmt.children.find((c) => c.kind !== "pattern" &&
          c.kind !== "block");
        const elseBlock = stmt.children.find((c) => c.kind === "block");
        let val: ValInfo = {};
        if (init) {
          val = this.evalExpr(init, env, ctx);
          // verify-result ignored via let _ = ...
          const bindings = (pat?.extra?.bindings as string[]) ?? [];
          if (!bindings.length && this.isVerifyCall(init)) {
            this.emit("RS-142", stmt, "POTENTIAL",
              "signature verification result bound to _ and ignored");
          }
          // spawn handle never used
          if (this.isSpawnCall(init) && bindings.length === 1) {
            const uses = this.nameUseLines.get(bindings[0]) ?? [];
            if (uses.length === 0) {
              this.emit("RS-125", stmt, "OBSERVATION",
                `spawn JoinHandle ${bindings[0]} never awaited/joined`);
            }
          }
          // into_raw_fd without close pairing in fn
          if (/into_raw_fd/.test(rustExprText(init)) &&
              !this.fnTextHas(/from_raw_fd|close\s*\(|libc::close/)) {
            this.emit("RS-159", stmt, "POTENTIAL",
              "into_raw_fd result kept without from_raw_fd/close pairing in the function");
          }
          // weak RNG assigned to security-named variable
          if (val.weakRng && bindings.some((b) =>
              /token|password|otp|secret|session|reset|nonce/i.test(b))) {
            this.emit("RS-140", stmt, "POTENTIAL",
              `weak RNG result assigned to security variable ${bindings[0]}`);
          }
        }
        const type = String(stmt.extra?.type ?? "");
        if (/\*\s*(const|mut)/.test(type)) val = { ...val, rawPtr: true };
        if (init) {
          let cur: RustNode | undefined = init;
          while (cur && ["try", "ref", "paren"].includes(cur.kind)) {
            cur = cur.children[0];
          }
          if (cur?.kind === "methodCall" &&
              (cur.name === "borrow" || cur.name === "borrow_mut")) {
            const root = rootName(cur.children[0]);
            const bindings = (pat?.extra?.bindings as string[]) ?? [];
            if (root && bindings.length) {
              this.activeBorrows.set(root,
                { kind: cur.name, varName: bindings[0] });
            }
          }
        }
        if (pat) this.bindPattern(pat, val, env, declared);
        if (elseBlock) this.execBlock(elseBlock, env, ctx);
        return {};
      }
      case "exprStmt": {
        const expr = stmt.children[0];
        const val = expr ? this.evalExpr(expr, env, ctx) : {};
        if (expr && !stmt.extra?.trailing) {
          if (this.isSpawnCall(expr)) {
            this.emit("RS-125", stmt, "OBSERVATION",
              "spawn result dropped: JoinHandle unobserved (detached task)");
          }
          if (this.isVerifyCall(expr)) {
            this.emit("RS-142", stmt, "POTENTIAL",
              "signature verification result ignored as a statement");
          }
        }
        return stmt.extra?.trailing ? val : {};
      }
      case "fn": case "struct": case "enum": case "impl":
      case "trait": case "mod": case "use": case "const":
      case "static": case "typealias": case "macroRules":
      case "externBlock": {
        // nested items are analyzed via unit.functions / item scans
        if (stmt.kind === "const" || stmt.kind === "static") {
          const init = stmt.children[0];
          if (init) this.evalExpr(init, env, ctx);
        }
        return {};
      }
      default: {
        return this.evalExpr(stmt, env, ctx);
      }
    }
  }
  fnTextHas(re: RegExp): boolean {
    if (!this.currentFn) return false;
    const start = this.currentFn.line;
    const end = this.currentFn.endLine ?? start;
    return re.test(this.unit.lines.slice(start - 1, end).join("\n"));
  }
  isSpawnCall(n: RustNode): boolean {
    let cur = n;
    if (cur.kind === "await") cur = cur.children[0];
    if (cur.kind === "call") {
      return /(^|::)(tokio::spawn|task::spawn|thread::spawn|spawn)$/
        .test(rustExprText(cur.children[0]).replace(/\s/g, "")) ||
        /::spawn$/.test(rustExprText(cur.children[0]));
    }
    if (cur.kind === "methodCall") return cur.name === "spawn";
    return false;
  }
  isVerifyCall(n: RustNode): boolean {
    let cur = n;
    if (cur.kind === "try") return false; // error propagated = handled
    if (cur.kind === "await") cur = cur.children[0];
    if (cur.kind === "try") return false;
    if (cur.kind === "methodCall") {
      return /^(verify|verify_signature|verify_strict)$/.test(cur.name ?? "");
    }
    if (cur.kind === "call") {
      return /verify/.test(rustExprText(cur.children[0]));
    }
    return false;
  }

  evalExpr(n: RustNode, env: Env, ctx: FnCtx): ValInfo {
    switch (n.kind) {
      case "literal": {
        if (n.extra?.literalKind === "str") {
          return { constStr: n.value ?? "" };
        }
        if (n.extra?.literalKind === "num") return { numeric: true };
        return {};
      }
      case "name": {
        const name = n.name ?? "";
        const val = env.get(name) ?? {};
        if (this.staticMuts.has(name) && ctx.inUnsafe) {
          this.emit("RS-113", n, "POTENTIAL",
            `static mut ${name} accessed inside unsafe block (unsynchronized shared mutable state)`);
        }
        if (val.freed) {
          this.emit("RS-108", n, "CONFIRMED",
            `${name} used after libc::free (use-after-free)`);
        }
        if (val.consumed) {
          this.emit("RS-107", n, "CONFIRMED",
            `${name} used after Box::from_raw consumed it (use-after-free/double-free risk)`);
        }
        return { ...val, secret: val.secret || SECRET_NAME.test(name) };
      }
      case "path": {
        const text = n.name ?? "";
        if (/SslVerifyMode::NONE$/.test(text)) {
          this.emit("RS-145", n, "CONFIRMED",
            "SslVerifyMode::NONE disables TLS peer verification");
        }
        if (/Ordering::Relaxed$/.test(text)) return { dynamic: true };
        return {};
      }
      case "paren": case "try": {
        return this.evalExpr(n.children[0], env, ctx);
      }
      case "await": {
        // lock guard held across await
        for (const [name, val] of env) {
          if (val.lockGuard && !val.asyncGuard) {
            this.emit("RS-121", n, "POTENTIAL",
              `std lock guard ${name} (${val.lockGuard}) held across .await in ${ctx.fnName}()`);
          }
        }
        const awaited = this.evalExpr(n.children[0], env, ctx);
        if (n.children[0]?.kind === "methodCall" &&
            n.children[0].name === "lock") {
          return { ...awaited, asyncGuard: true };
        }
        return awaited;
      }
      case "ref": {
        const inner = this.evalExpr(n.children[0], env, ctx);
        return { ...inner, constStr: inner.constStr };
      }
      case "deref": {
        const innerNode = n.children[0];
        const inner = this.evalExpr(innerNode, env, ctx);
        const root = rootName(innerNode);
        const isRaw = inner.rawPtr ||
          /as_ptr|as_mut_ptr|from_raw/.test(rustExprText(innerNode));
        if (isRaw) {
          const checkedAt = root ? this.checkedNull.get(root) : undefined;
          if (checkedAt === undefined || checkedAt > n.line) {
            this.emit("RS-101", n, "POTENTIAL",
              `raw pointer ${root || rustExprText(innerNode)} dereferenced without prior is_null() check evidence`);
          }
        }
        return { ...inner, rawPtr: false };
      }
      case "unary": {
        return this.evalExpr(n.children[0], env, ctx);
      }
      case "cast": {
        const inner = this.evalExpr(n.children[0], env, ctx);
        const type = String(n.extra?.type ?? "").trim();
        if (/^(u8|u16|u32|i8|i16|i32)$/.test(type)) {
          const srcText = rustExprText(n.children[0]);
          if (inner.tainted ||
              /\b(len|size|count|capacity|length)\b/.test(srcText) ||
              /\.len\(\)/.test(srcText)) {
            this.sink("RS-154", n, "POTENTIAL", inner,
              `truncating cast as ${type} of ${inner.tainted ? "tainted" : "length"} value ${srcText}`);
          }
        }
        return { ...inner, constStr: undefined, numeric: true };
      }
      case "binary": {
        const op = String(n.extra?.op ?? "");
        const left = this.evalExpr(n.children[0], env, ctx);
        const right = n.children[1]
          ? this.evalExpr(n.children[1], env, ctx) : {};
        if ((op === "==" || op === "!=")) {
          const lt = rustExprText(n.children[0]);
          const rt = rustExprText(n.children[1]);
          const secretSide = (t: string, v: ValInfo) =>
            v.secret || /(token|secret|password|api_key|signature|hmac|otp)/i.test(t);
          const trivial = (t: string) =>
            /^(""|None|0|true|false)$/.test(t.trim());
          if ((secretSide(lt, left) || secretSide(rt, right)) &&
              !trivial(lt) && !trivial(rt)) {
            this.emit("RS-144", n, "POTENTIAL",
              "secret/token compared with == (timing side channel); use subtle::ConstantTimeEq");
          }
          return {};
        }
        if (op === "+" && left.constStr !== undefined &&
            right.constStr !== undefined) {
          return { constStr: left.constStr + right.constStr };
        }
        return mergeVal(
          { ...left, constStr: undefined },
          { ...right, constStr: undefined });
      }
      case "assign": {
        const op = String(n.extra?.op ?? "=");
        const rhs = this.evalExpr(n.children[1], env, ctx);
        const lhs = n.children[0];
        // deref assignment *ptr = v
        if (lhs.kind === "deref") {
          this.evalExpr(lhs, env, ctx);
        } else if (lhs.kind === "name") {
          const name = lhs.name ?? "";
          if (this.staticMuts.has(name) && ctx.inUnsafe) {
            this.emit("RS-113", n, "POTENTIAL",
              `static mut ${name} written inside unsafe block`);
          }
          const prev = env.get(name) ?? {};
          env.set(name, op === "=" ? { ...rhs }
            : mergeVal(prev, { ...rhs, constStr: undefined }));
        } else {
          this.evalExpr(lhs, env, ctx);
        }
        return {};
      }
      case "index": {
        const recv = this.evalExpr(n.children[0], env, ctx);
        const idx = n.children[1]
          ? this.evalExpr(n.children[1], env, ctx) : {};
        if (idx.tainted) {
          this.sink("RS-155", n, "POTENTIAL", idx,
            `unchecked indexing with tainted index (${idx.tainted}); use .get()`);
        }
        return { ...recv, constStr: undefined };
      }
      case "fieldAccess": {
        const recv = this.evalExpr(n.children[0], env, ctx);
        return { ...recv, constStr: undefined,
          secret: recv.secret || SECRET_NAME.test(n.name ?? "") };
      }
      case "tuple": case "array": {
        let out: ValInfo = {};
        for (const c of n.children) {
          out = mergeVal(out, this.evalExpr(c, env, ctx));
        }
        return { ...out, constStr: undefined };
      }
      case "structLit": {
        let out: ValInfo = {};
        for (const c of n.children.slice(1)) {
          out = mergeVal(out, this.evalExpr(c, env, ctx));
        }
        return { ...out, constStr: undefined };
      }
      case "fieldInit": {
        const v = this.evalExpr(n.children[0], env, ctx);
        return { ...v, secret: v.secret || SECRET_NAME.test(n.name ?? "") };
      }
      case "block": {
        return this.execBlock(n, env, ctx);
      }
      case "unsafe": {
        const inner = n.children[0];
        return inner
          ? this.execBlock(inner, env, { ...ctx, inUnsafe: true })
          : {};
      }
      case "asyncBlock": case "genBlock": case "constBlock": {
        const inner = n.children[0];
        if (!inner) return {};
        if (inner.kind === "closure") return this.evalExpr(inner, env, ctx);
        return this.execBlock(inner, cloneEnv(env),
          { ...ctx, inAsync: n.kind === "asyncBlock" ? true : ctx.inAsync });
      }
      case "closure": {
        const bindings = (n.extra?.bindings as string[]) ?? [];
        const innerEnv = cloneEnv(env);
        for (const b of bindings) innerEnv.set(b, {});
        const body = n.children[0];
        return body ? this.evalExpr(body, innerEnv, ctx) : {};
      }
      case "if": {
        const condEnv = cloneEnv(env);
        this.evalCond(n.children[0], condEnv, ctx);
        const thenEnv = cloneEnv(condEnv);
        const thenVal = n.children[1]
          ? this.execBlock(n.children[1], thenEnv, ctx) : {};
        const elseEnv = cloneEnv(condEnv);
        let elseVal: ValInfo = {};
        if (n.children[2]) {
          elseVal = n.children[2].kind === "block"
            ? this.execBlock(n.children[2], elseEnv, ctx)
            : this.evalExpr(n.children[2], elseEnv, ctx);
        }
        mergeEnvInto(env, thenEnv, elseEnv);
        return mergeVal(thenVal, elseVal);
      }
      case "match": {
        const scrut = this.evalExpr(n.children[0], env, ctx);
        let out: ValInfo = {};
        const merged = cloneEnv(env);
        for (const arm of n.children.slice(1)) {
          const armEnv = cloneEnv(env);
          const pat = arm.children.find((c) => c.kind === "pattern");
          const declared: string[] = [];
          if (pat) this.bindPattern(pat, scrut, armEnv, declared);
          const guard = arm.children.length > 2 ? arm.children[1] : null;
          if (guard) this.evalExpr(guard, armEnv, ctx);
          const body = arm.children[arm.children.length - 1];
          const v = body && body.kind !== "pattern"
            ? this.evalExpr(body, armEnv, ctx) : {};
          out = mergeVal(out, v);
          for (const [k, val] of armEnv) {
            merged.set(k, mergeVal(merged.get(k), val));
          }
        }
        mergeEnvInto(env, merged, env);
        return out;
      }
      case "for": {
        const pat = n.children.find((c) => c.kind === "pattern");
        const iterVal = this.evalExpr(n.children[1], env, ctx);
        const bodyEnv = cloneEnv(env);
        const declared: string[] = [];
        if (pat) this.bindPattern(pat, iterVal, bodyEnv, declared);
        const body = n.children[2];
        if (body) {
          this.execBlock(body, bodyEnv, ctx);
          // second pass for loop-carried taint (dedupe prevents repeats)
          this.execBlock(body, bodyEnv, ctx);
        }
        mergeEnvInto(env, env, bodyEnv);
        return {};
      }
      case "while": {
        const bodyEnv = cloneEnv(env);
        this.evalCond(n.children[0], bodyEnv, ctx);
        if (n.children[1]) {
          this.execBlock(n.children[1], bodyEnv, ctx);
          this.execBlock(n.children[1], bodyEnv, ctx);
        }
        mergeEnvInto(env, env, bodyEnv);
        return {};
      }
      case "loop": {
        const bodyEnv = cloneEnv(env);
        if (n.children[0]) {
          this.execBlock(n.children[0], bodyEnv, ctx);
          this.execBlock(n.children[0], bodyEnv, ctx);
        }
        mergeEnvInto(env, env, bodyEnv);
        return {};
      }
      case "return": case "break": case "yield": {
        return n.children[0]
          ? this.evalExpr(n.children[0], env, ctx) : {};
      }
      case "letCond": {
        return this.evalCond(n, env, ctx);
      }
      case "macroCall": {
        return this.evalMacro(n, env, ctx);
      }
      case "call": case "methodCall": {
        return this.evalCall(n, env, ctx);
      }
      default: {
        let out: ValInfo = {};
        for (const c of n.children) {
          out = mergeVal(out, this.evalExpr(c, env, ctx));
        }
        return out;
      }
    }
  }
  evalCond(n: RustNode | undefined, env: Env, ctx: FnCtx): ValInfo {
    if (!n) return {};
    if (n.kind === "letCond") {
      const pat = n.children.find((c) => c.kind === "pattern");
      const scrut = n.children[1]
        ? this.evalExpr(n.children[1], env, ctx) : {};
      const declared: string[] = [];
      if (pat) this.bindPattern(pat, scrut, env, declared);
      return scrut;
    }
    if (n.kind === "binary" &&
        (n.extra?.op === "&&" || n.extra?.op === "||")) {
      this.evalCond(n.children[0], env, ctx);
      return this.evalCond(n.children[1], env, ctx);
    }
    return this.evalExpr(n, env, ctx);
  }
  evalMacro(n: RustNode, env: Env, ctx: FnCtx): ValInfo {
    const name = (n.name ?? "").split("::").pop() ?? "";
    const raw = String(n.extra?.raw ?? "");
    const argVals = n.children.slice(1).map((c) => this.evalExpr(c, env, ctx));
    const anyTaint = argVals.find((v) => v.tainted);
    const anySecret = argVals.some((v) => v.secret) ||
      n.children.slice(1).some((c) =>
        /(password|secret|token|api_key)/i.test(rustExprText(c)));
    switch (name) {
      case "format": {
        const fmt = n.children[1];
        const fmtStr = fmt?.kind === "literal" ? (fmt.value ?? "") : "";
        const dynamic = n.children.length > 2 || /\{[^}]*\}/.test(fmtStr);
        if (/\b(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b/i.test(fmtStr) &&
            dynamic) {
          this.emit("SRC-084", n, anyTaint ? "CONFIRMED" : "POTENTIAL",
            "SQL text built with format! interpolation instead of bind parameters");
        }
        if (/\(\s*&?\s*\(\s*\w+\s*=/.test(fmtStr) && anyTaint) {
          this.sink("RS-153", n, "POTENTIAL", anyTaint,
            "LDAP filter built with format! from tainted value");
        }
        return {
          tainted: anyTaint?.tainted,
          uploadName: argVals.some((v) => v.uploadName),
          dynamic,
          constStr: !dynamic && fmtStr ? fmtStr : undefined,
          secret: anySecret,
        };
      }
      case "println": case "eprintln": case "print": case "eprint":
      case "info": case "debug": case "warn": case "error": case "trace": {
        if (anySecret) {
          this.emit("RS-136", n, "POTENTIAL",
            `${name}! writes a secret/password/token value to log/output (value redacted)`);
        }
        return {};
      }
      case "dbg": {
        if (anySecret || anyTaint) {
          this.emit("RS-158", n, "POTENTIAL",
            "dbg! prints a secret/tainted sensitive value to stderr");
        }
        return argVals[0] ?? {};
      }
      case "panic": case "todo": case "unimplemented": case "assert":
      case "assert_eq": case "assert_ne": case "unreachable": {
        if (ctx.inExternC && !ctx.inCatchUnwind) {
          this.emit("FFI-201", n, "CONFIRMED",
            `${name}! inside extern "C" fn ${ctx.fnName}() can unwind across the FFI boundary`);
        } else if (ctx.inHandler &&
            ["panic", "todo", "unimplemented"].includes(name)) {
          this.emit("RS-156", n, "POTENTIAL",
            `${name}! reachable from request handler ${ctx.fnName}()`);
        }
        return {};
      }
      case "select": {
        if (/read_exact|read_line|read_buf|read_to_end|read_to_string/
            .test(raw)) {
          this.emit("RS-126", n, "OBSERVATION",
            "tokio::select! branch uses a cancellation-unsafe read operation");
        }
        return {};
      }
      case "vec": {
        return mergeVal(argVals[0], argVals[1]);
      }
      case "write": case "writeln": {
        return {};
      }
      default: {
        let out: ValInfo = {};
        for (const v of argVals) out = mergeVal(out, v);
        return { ...out, constStr: undefined, dynamic: true };
      }
    }
  }
  evalCall(n: RustNode, env: Env, ctx: FnCtx): ValInfo {
    const isMethod = n.kind === "methodCall";
    const method = isMethod ? (n.name ?? "") : "";
    const calleeNode = isMethod ? undefined : n.children[0];
    const calleeText = isMethod ? method : rustExprText(calleeNode);
    const lastSeg = (calleeText.replace(/::<[\s\S]*>$/, "")
      .split("::").pop() ?? calleeText);
    const recvNode = isMethod ? n.children[0] : undefined;
    const argNodes = n.children.slice(1);
    const recvVal: ValInfo = recvNode
      ? this.evalExpr(recvNode, env, ctx) : {};
    const recvRoot = rootName(recvNode);
    // special closure contexts (never executed; analyzed statically)
    const isCatch = /catch_unwind$/.test(calleeText);
    const isSpawn = this.isSpawnCall(n);
    const argVals = argNodes.map((a) => {
      if (isCatch && a.kind === "closure") {
        return this.evalExpr(a, env, { ...ctx, inCatchUnwind: true });
      }
      if (isSpawn && a.kind === "closure" &&
          /tokio|task/.test(calleeText)) {
        return this.evalExpr(a, env, { ...ctx, inAsync: true });
      }
      return this.evalExpr(a, env, ctx);
    });
    const arg = (i: number): ValInfo => argVals[i] ?? {};
    const argText = (i: number): string => rustExprText(argNodes[i]);
    const anyArgTaint = argVals.find((v) => v.tainted);
    const safety = this.hasSafetyNear(n.line);

    /* ---- sources ---- */
    if (!isMethod && /(^|::)env::(args|args_os)$/.test(calleeText)) {
      return { tainted: "CLI arguments (env::args)", dynamic: true };
    }
    if (!isMethod && /(^|::)env::(var|var_os)$/.test(calleeText)) {
      return { tainted: "environment variable (env::var)", dynamic: true };
    }
    if (isMethod && (method === "read_line" || method === "read_to_string") &&
        (recvRoot === "stdin" || recvVal.tainted)) {
      const bufRoot = rootName(argNodes[0]);
      if (bufRoot && env.has(bufRoot)) {
        env.set(bufRoot, { ...env.get(bufRoot),
          tainted: "stdin input", dynamic: true });
      }
      return {};
    }
    if (isMethod && method === "file_name" &&
        /field|file|upload|multipart/i.test(recvRoot)) {
      return { tainted: "uploaded file name", uploadName: true,
        dynamic: true };
    }
    if (isMethod && (method === "text" || method === "json" ||
        method === "bytes") &&
        (recvVal.response || /^(resp|response)$/.test(recvRoot))) {
      return { tainted: "network response body", dynamic: true };
    }
    if (isMethod && method === "next_field") {
      return { tainted: "multipart upload field", dynamic: true };
    }

    /* ---- unsafe / memory ---- */
    if (!isMethod && lastSeg === "transmute") {
      const turbo = calleeText.match(/::<(.+)>$/)?.[1] ?? "";
      const target = turbo.split(",").pop() ?? "";
      if (/&|'static/.test(target)) {
        this.emit("RS-111", n, "CONFIRMED",
          `transmute to reference/lifetime-extended type ${target.trim()}`);
      } else if (!safety) {
        this.emit("SRC-082", n, "POTENTIAL",
          "transmute without a // SAFETY: justification (size/layout/invariants undocumented)");
      }
      return { ...arg(0), constStr: undefined };
    }
    if (!isMethod && /^from_raw_parts(_mut)?$/.test(lastSeg)) {
      const len = arg(1);
      if (len.tainted) {
        this.sink("RS-110", n, "CONFIRMED", len,
          `slice::from_raw_parts length from ${len.tainted}`);
      } else if (len.dynamic && !safety) {
        this.emit("SRC-082", n, "POTENTIAL",
          "from_raw_parts with dynamic length and no SAFETY justification");
      }
      return { rawPtr: false, tainted: len.tainted };
    }
    if (isMethod && /^get_unchecked(_mut)?$/.test(method)) {
      const idx = arg(0);
      const idxRoot = rootName(argNodes[0]);
      if (idx.tainted) {
        this.sink("RS-103", n, "CONFIRMED", idx,
          `get_unchecked index from ${idx.tainted} without bounds check`);
      } else if (idx.dynamic && idxRoot &&
          !this.checkedIndex.has(idxRoot)) {
        this.emit("RS-103", n, "POTENTIAL",
          `get_unchecked with dynamic index ${idxRoot} and no bounds-check evidence`);
      }
      return { ...recvVal, constStr: undefined };
    }
    if (!isMethod && lastSeg === "from_utf8_unchecked") {
      const v = arg(0);
      if (v.tainted) {
        this.sink("RS-104", n, "CONFIRMED", v,
          `from_utf8_unchecked on ${v.tainted} (invalid UTF-8 is UB)`);
      } else if (v.dynamic && !safety) {
        this.emit("RS-104", n, "POTENTIAL",
          "from_utf8_unchecked on dynamic bytes without SAFETY justification");
      }
      return { ...v, constStr: undefined };
    }
    if (isMethod && method === "set_len") {
      const v = arg(0);
      const isConst = argNodes[0]?.kind === "literal";
      if (v.tainted) {
        this.sink("RS-105", n, "CONFIRMED", v,
          `set_len length from ${v.tainted} (uninitialized memory exposure)`);
      } else if (!isConst && v.dynamic &&
          !/init|written|filled|count_valid/i.test(argText(0))) {
        this.emit("RS-105", n, "POTENTIAL",
          "set_len with dynamic length; only initialized-element counts are sound");
      }
      return {};
    }
    if (isMethod && /^assume_init(_ref|_mut)?$/.test(method)) {
      const written = (recvRoot && env.get(recvRoot)?.written) ||
        /MaybeUninit::(new|zeroed)/.test(rustExprText(recvNode));
      if (!written) {
        this.emit("RS-106", n, "POTENTIAL",
          `assume_init on ${recvRoot || "MaybeUninit"} without prior write/initialization evidence`);
      }
      return { ...recvVal, constStr: undefined };
    }
    if (isMethod && method === "write" && recvRoot &&
        env.has(recvRoot)) {
      env.set(recvRoot, { ...env.get(recvRoot), written: true });
      return {};
    }
    if (!isMethod && /ptr::write$/.test(calleeText)) {
      const root = rootName(argNodes[0]);
      if (root && env.has(root)) {
        env.set(root, { ...env.get(root), written: true });
      }
      return {};
    }
    if (!isMethod && lastSeg === "from_raw") {
      if (/JNIEnv|jni/i.test(calleeText)) {
        this.emit("FFI-204", n, "POTENTIAL",
          `${calleeText} reconstructs a JNI handle from a raw pointer without validity evidence`);
        return {};
      }
      this.hasFromRaw = true;
      const root = rootName(argNodes[0]);
      if (root && env.has(root)) {
        if (env.get(root)?.consumed && argNodes[0]?.kind !== "name") {
          this.emit("RS-107", n, "CONFIRMED",
            `Box::from_raw(${root}) called again after ownership was already reconstructed (double-free)`);
        }
        env.set(root, { ...env.get(root), consumed: true });
      }
      return { ...arg(0), rawPtr: false };
    }
    if (isMethod && method === "get_raw") {
      this.emit("FFI-204", n, "POTENTIAL",
        "get_raw() exposes a raw JNI pointer; validity/lifetime must be proven at the boundary");
      return { rawPtr: true };
    }
    if (!isMethod && lastSeg === "into_raw" &&
        /Box::into_raw$/.test(calleeText)) {
      this.intoRawSites.push({ line: n.line, col: n.col,
        file: this.unit.filename });
      return { rawPtr: true };
    }
    if (!isMethod && (/(^|::)libc::free$/.test(calleeText) ||
        calleeText === "free")) {
      const root = rootName(argNodes[0]);
      if (root && env.has(root)) {
        if (env.get(root)?.freed && argNodes[0]?.kind !== "name") {
          this.emit("RS-108", n, "CONFIRMED",
            `libc::free(${root}) called twice (double-free)`);
        }
        env.set(root, { ...env.get(root), freed: true });
      }
      return {};
    }
    if ((isMethod && /^(with_capacity|reserve|reserve_exact)$/.test(method)) ||
        (!isMethod && /with_capacity/.test(lastSeg))) {
      const v = arg(0);
      const checked = v.checked ||
        /checked_mul|checked_add|\.min\(|clamp/.test(argText(0));
      if (v.tainted && !checked) {
        const isMul = argNodes[0]?.kind === "binary" &&
          argNodes[0].extra?.op === "*";
        this.sink("RS-109", n, isMul ? "CONFIRMED" : "POTENTIAL", v,
          `allocation capacity from ${v.tainted}${isMul ? " via unchecked multiplication (overflow)" : ""}`);
      }
      return {};
    }
    if (isMethod && /^(offset|add|sub|wrapping_add|wrapping_sub|byte_add|byte_sub)$/
        .test(method) &&
        (recvVal.rawPtr || /as_ptr|as_mut_ptr/.test(rustExprText(recvNode)))) {
      const v = arg(0);
      if (v.tainted) {
        this.sink("RS-102", n, "CONFIRMED", v,
          `pointer ${method} offset from ${v.tainted} without bounds evidence`);
      } else if (v.dynamic && !safety) {
        this.emit("RS-102", n, "POTENTIAL",
          `pointer ${method} with dynamic offset and no bounds/SAFETY evidence`);
      }
      return { rawPtr: true, tainted: v.tainted };
    }
    if (!isMethod && /Pin::new_unchecked$/.test(calleeText)) {
      if (!safety) {
        this.emit("RS-115", n, "POTENTIAL",
          "Pin::new_unchecked without SAFETY justification (value must never move)");
      }
      return { ...arg(0) };
    }
    if (!isMethod && /(^|::)(mem::)?forget$/.test(calleeText)) {
      const root = rootName(argNodes[0]);
      if (arg(0).lockGuard ||
          /guard|lock|file|socket|conn|mutex/i.test(root)) {
        this.emit("RS-159", n, "POTENTIAL",
          `mem::forget(${root}) leaks a guard/file resource (Drop never runs)`);
      }
      return {};
    }
    if (isMethod && (method === "as_ptr" || method === "as_mut_ptr")) {
      return { rawPtr: true, tainted: recvVal.tainted };
    }

    /* ---- FFI ---- */
    if (!isMethod && /CStr::from_ptr$/.test(calleeText)) {
      const root = rootName(argNodes[0]);
      const checkedAt = root ? this.checkedNull.get(root) : undefined;
      if (checkedAt === undefined || checkedAt > n.line) {
        this.emit("FFI-202", n, "POTENTIAL",
          `CStr::from_ptr(${root || argText(0)}) without prior null check`);
      }
      return {};
    }
    if (isMethod && (method === "unwrap" || method === "expect")) {
      const recvText = rustExprText(recvNode);
      if (/CString::new/.test(recvText)) {
        this.emit("FFI-202", n, "POTENTIAL",
          "CString::new(...).unwrap() panics on interior NUL bytes from input");
      } else if (ctx.inExternC && !ctx.inCatchUnwind) {
        this.emit("FFI-201", n, "CONFIRMED",
          `${method}() inside extern "C" fn ${ctx.fnName}() can panic across the FFI boundary`);
      } else if (recvVal.tainted) {
        this.sink("SRC-085", n, "POTENTIAL", recvVal,
          `${method}() on ${recvVal.tainted} (panic on untrusted input)`);
      }
      if (recvNode?.kind === "methodCall" &&
          recvNode.name === "lock" && (ctx.inAsync || ctx.inHandler)) {
        this.emit("RS-123", n, "OBSERVATION",
          "lock().unwrap() in async/handler context: a poisoned mutex panics the handler");
      }
      return { ...recvVal };
    }
    if (!isMethod && lastSeg === "drop") {
      const root = rootName(argNodes[0]);
      if (root && env.has(root)) {
        env.set(root, { ...env.get(root), lockGuard: undefined });
      }
      for (const [r, borrow] of this.activeBorrows) {
        if (borrow.varName === root) this.activeBorrows.delete(r);
      }
      return {};
    }

    /* ---- concurrency ---- */
    if (isMethod && (method === "lock" || method === "try_lock" ||
        ((method === "read" || method === "write") &&
         /mutex|rwlock|lock|shared|state/i.test(recvRoot)))) {
      return { lockGuard: recvRoot || "mutex" };
    }
    if (isMethod && (method === "borrow" || method === "borrow_mut")) {
      const active = this.activeBorrows.get(recvRoot);
      if (active && (method === "borrow_mut" ||
          active.kind === "borrow_mut")) {
        const guardUses = this.nameUsePos.get(active.varName) ?? [];
        if (guardUses.some((u) => u.line > n.line ||
            (u.line === n.line && u.col > n.col))) {
          this.emit("RS-114", n, "POTENTIAL",
            `RefCell ${method} on ${recvRoot} while ${active.kind} guard ${active.varName} is still in use (runtime panic)`);
        }
      }
      return { ...recvVal, constStr: undefined };
    }
    if (isMethod && /^(store|load|swap|compare_exchange|fetch_add|fetch_sub|fetch_or|fetch_and)$/
        .test(method) &&
        argNodes.some((a) => /Ordering::Relaxed/.test(rustExprText(a))) &&
        /flag|ready|done|shutdown|running|stop|signal|complete/i
          .test(recvRoot)) {
      this.emit("RS-124", n, "POTENTIAL",
        `Ordering::Relaxed on synchronization flag ${recvRoot} (no happens-before guarantee)`);
      return {};
    }
    if (!isMethod && lastSeg === "unbounded_channel") {
      this.emit("RS-128", n, "OBSERVATION",
        "unbounded_channel: queue grows without limit under a fast producer");
      return {};
    }
    if (ctx.inAsync && !isMethod &&
        /(^|::)thread::sleep$/.test(calleeText)) {
      this.emit("RS-122", n, "CONFIRMED",
        `blocking std::thread::sleep inside async fn ${ctx.fnName}() stalls the executor`);
      return {};
    }
    if (ctx.inAsync && /blocking/.test(calleeText) &&
        /reqwest|Client/.test(calleeText)) {
      this.emit("RS-122", n, "POTENTIAL",
        `blocking HTTP client used inside async fn ${ctx.fnName}()`);
    }
    return this.evalCallRest(n, env, ctx, {
      isMethod, method, calleeText, lastSeg, recvNode, recvVal,
      recvRoot, argNodes, argVals, anyArgTaint, safety,
    });
  }

  evalCallRest(n: RustNode, env: Env, ctx: FnCtx, c: {
    isMethod: boolean; method: string; calleeText: string;
    lastSeg: string; recvNode?: RustNode; recvVal: ValInfo;
    recvRoot: string; argNodes: RustNode[]; argVals: ValInfo[];
    anyArgTaint?: ValInfo; safety: boolean;
  }): ValInfo {
    const { isMethod, method, calleeText, lastSeg, recvNode, recvVal,
      recvRoot, argNodes, argVals } = c;
    const arg = (i: number): ValInfo => argVals[i] ?? {};
    const argText = (i: number): string => rustExprText(argNodes[i]);

    /* ---- network / TLS / CORS helpers ---- */
    if (isMethod && /^danger_accept_invalid_(certs|hostnames)$/.test(method) &&
        argText(0) === "true") {
      this.emit("SRC-083", n, "CONFIRMED",
        `${method}(true) disables TLS certificate validation`);
      return { ...recvVal };
    }
    if (isMethod && method === "header") {
      const name = (arg(0).constStr ?? "").toLowerCase();
      const value = arg(1);
      if (name === "location" && value.tainted && !value.sanitized) {
        this.sink("RS-131", n, "CONFIRMED", value,
          `redirect Location header from ${value.tainted}`);
      } else if (name === "set-cookie" && value.constStr &&
          /session|auth|token/i.test(value.constStr) &&
          !/httponly/i.test(value.constStr)) {
        this.emit("RS-135", n, "POTENTIAL",
          "Set-Cookie session cookie without HttpOnly/Secure flags");
      } else if (value.tainted && !value.sanitized && name !== "location") {
        this.sink("RS-137", n, "POTENTIAL", value,
          `response header ${name || "?"} value from ${value.tainted} (CRLF injection risk)`);
      }
      return { ...recvVal };
    }
    if (!isMethod && /HeaderValue::from_str$/.test(calleeText) &&
        arg(0).tainted && !arg(0).sanitized) {
      this.sink("RS-137", n, "POTENTIAL", arg(0),
        `HeaderValue::from_str from ${arg(0).tainted}`);
      return {};
    }
    if (!isMethod && /Redirect::(to|temporary|permanent|found)$/
        .test(calleeText)) {
      if (arg(0).tainted && !arg(0).sanitized) {
        this.sink("RS-131", n, "CONFIRMED", arg(0),
          `open redirect target from ${arg(0).tainted}`);
      }
      return {};
    }
    if (isMethod && method === "finish") {
      // cookie builder chain: Cookie::build("session", v)...finish()
      const chain: RustNode[] = [];
      let cur: RustNode | undefined = recvNode;
      while (cur?.kind === "methodCall") {
        chain.push(cur);
        cur = cur.children[0];
      }
      const baseText = cur ? rustExprText(cur) : "";
      if (/Cookie::build/.test(baseText) && cur?.kind === "call") {
        const nameNode = cur.children[1]?.kind === "tuple"
          ? cur.children[1].children[0] : cur.children[1];
        const cookieName = nameNode?.kind === "literal"
          ? (nameNode.value ?? "") : "";
        if (/session|auth|token/i.test(cookieName)) {
          const hasFlag = (flag: string) => chain.some((m) =>
            m.name === flag &&
            rustExprText(m.children[1]) === "true");
          if (!hasFlag("http_only") || !hasFlag("secure")) {
            this.emit("RS-135", n, "POTENTIAL",
              `session cookie "${cookieName}" built without HttpOnly and/or Secure`);
          }
        }
      }
      return { ...recvVal };
    }
    if (!isMethod && /Cookie::new$/.test(calleeText)) {
      const cookieName = arg(0).constStr ?? "";
      if (/session|auth|token/i.test(cookieName)) {
        this.emit("RS-135", n, "POTENTIAL",
          `session cookie "${cookieName}" created with Cookie::new (no HttpOnly/Secure by default)`);
      }
      return {};
    }
    // SSRF: reqwest::get(tainted), client.get(tainted), TcpStream::connect
    const isHttpClientCall =
      (!isMethod && /(^|::)reqwest::(get|post|put|delete|head|patch)$/
        .test(calleeText)) ||
      (isMethod && /^(get|post|put|delete|head|patch|request)$/.test(method) &&
       /client|http|reqwest|agent/i.test(recvRoot)) ||
      (!isMethod && /TcpStream::connect$/.test(calleeText));
    if (isHttpClientCall) {
      const url = arg(0);
      if (url.tainted && !url.sanitized) {
        this.sink("RS-129", n, "CONFIRMED", url,
          `HTTP request URL from ${url.tainted} (SSRF)`);
      }
      return { response: true, dynamic: true };
    }

    /* ---- crypto / auth ---- */
    if (!isMethod && /(Md5|Sha1)::(new|digest)$/.test(calleeText) ||
        (!isMethod && /(^|::)(md5|sha1)::(compute|digest)$/.test(calleeText))) {
      const securityCtx = /password|token|auth|sign|credential|secret/i
        .test(ctx.fnName + " " + argText(0));
      const checksumCtx = /checksum|etag|cache|fingerprint/i
        .test(ctx.fnName + " " + argText(0));
      if (securityCtx && !checksumCtx) {
        this.emit("RS-139", n, "POTENTIAL",
          `${calleeText} weak hash used in a security context`);
      }
      if (/password/i.test(argText(0))) {
        this.emit("RS-141", n, "CONFIRMED",
          "password hashed with MD5/SHA1 instead of argon2/bcrypt");
      }
      return { dynamic: true };
    }
    if (!isMethod && /(Sha256|Sha512)::digest$/.test(calleeText) &&
        /password/i.test(argText(0))) {
      this.emit("RS-141", n, "CONFIRMED",
        "password hashed with plain SHA-256/512 (fast hash, no salt/KDF)");
      return { dynamic: true };
    }
    if (!isMethod && /(^|::)bcrypt::hash$/.test(calleeText)) {
      const cost = argNodes[1]?.kind === "literal"
        ? parseInt(argNodes[1].value ?? "0", 10) : NaN;
      if (!Number.isNaN(cost) && cost < 10) {
        this.emit("RS-141", n, "POTENTIAL",
          `bcrypt cost ${cost} is below the minimum recommended 10-12`);
      }
      return { dynamic: true };
    }
    if (!isMethod && /(^|::)(thread_rng|random)$/.test(calleeText) ||
        (!isMethod && /SmallRng::(from_entropy|from_seed|seed_from_u64)$/
          .test(calleeText)) ||
        (!isMethod && /(^|::)fastrand::/.test(calleeText))) {
      return { weakRng: true, dynamic: true };
    }
    if (isMethod && /^(gen|gen_range|sample|sample_iter|gen_bool|fill)$/
        .test(method) && recvVal.weakRng) {
      return { weakRng: true, dynamic: true };
    }
    if (/dangerous_(unsafe|insecure)_decode|insecure_disable_signature_validation/
        .test(calleeText) ||
        argNodes.some((a) =>
          /insecure_disable_signature_validation/.test(rustExprText(a)))) {
      this.emit("RS-143", n, "CONFIRMED",
        "JWT decoded without signature verification / validation disabled");
      return { dynamic: true };
    }

    /* ---- injection sinks ---- */
    const sqlMethod = isMethod &&
      /^(query|query_as|query_scalar|execute|fetch_one|fetch_all|fetch_optional|prepare)$/
        .test(method) &&
      /db|pool|conn|database|tx|sqlite|mysql|pg/i.test(recvRoot);
    const sqlPath = !isMethod &&
      /(sqlx::query|sqlx::query_as|diesel::sql_query|sql_query)$/
        .test(calleeText);
    if (sqlMethod || sqlPath) {
      const q = arg(0);
      if (q.tainted && !q.sanitized) {
        this.sink("RS-147", n, "CONFIRMED", q,
          `SQL executed from ${q.tainted} without bind parameters`);
      } else if (q.dynamic && !q.constStr &&
          /format!/.test(argText(0))) {
        this.emit("RS-147", n, "POTENTIAL",
          "SQL text built dynamically with format! instead of bind parameters");
      }
      return { dynamic: true };
    }
    if (!isMethod && /Command::new$/.test(calleeText)) {
      const prog = arg(0);
      if (prog.tainted && !prog.sanitized) {
        this.sink("RS-148", n, "CONFIRMED", prog,
          `Command::new program name from ${prog.tainted}`);
        return { dynamic: true };
      }
      return { commandProgram: prog.constStr ?? "", dynamic: true };
    }
    if (isMethod && (method === "arg" || method === "args") &&
        recvVal.commandProgram !== undefined) {
      const prog = recvVal.commandProgram;
      const isShell = /^(sh|bash|zsh|cmd|cmd\.exe|powershell)$/
        .test(prog.split("/").pop() ?? prog);
      const argTexts = method === "args" &&
          argNodes[0]?.kind === "array"
        ? argNodes[0].children.map((x) => rustExprText(x))
        : [argText(0)];
      if (isShell && argTexts.some((t) =>
          t === '"-c"' || t === '"/C"' || t === '"-Command"')) {
        this.emit("SRC-081", n, "CONFIRMED",
          `${prog} invoked with -c shell string (command injection surface); use a fixed program with an argument array`);
      }
      return { ...recvVal };
    }
    const fsPath = !isMethod &&
      /(^|::)fs::(read|read_to_string|write|remove_file|remove_dir_all|copy|rename|metadata|canonicalize)$/
        .test(calleeText);
    const fsOpen = !isMethod &&
      /(File::(open|create)|NamedFile::open)$/.test(calleeText);
    const openMethod = isMethod && method === "open" &&
      /OpenOptions/.test(rustExprText(recvNode));
    const persistMethod = isMethod && method === "persist";
    if (fsPath || fsOpen || openMethod || persistMethod) {
      const p = arg(0);
      const isCanonicalize = /canonicalize$/.test(calleeText);
      if (ctx.inAsync && /(^|::)fs::/.test(calleeText)) {
        this.emit("RS-122", n, "POTENTIAL",
          `blocking std::fs call inside async fn ${ctx.fnName}() (use tokio::fs)`);
      }
      if (!isCanonicalize && p.tainted && !p.sanitized) {
        if (p.uploadName || /file_name/.test(argText(0))) {
          this.sink("RS-134", n, "CONFIRMED", p,
            `uploaded file saved under client-supplied name (${p.tainted})`);
        } else if (p.canonical && this.fnTextHas(/starts_with/)) {
          // canonicalize + prefix check: safe
        } else if (p.canonical) {
          this.sink("RS-149", n, "POTENTIAL", p,
            "canonicalized tainted path used without a prefix (starts_with) check");
        } else {
          this.sink("RS-149", n, "CONFIRMED", p,
            `filesystem path from ${p.tainted} without canonicalize + prefix check`);
        }
      }
      if (isCanonicalize) {
        return { ...p, canonical: true, constStr: undefined };
      }
      return { dynamic: true, tainted: p.tainted };
    }
    if (isMethod && method === "canonicalize") {
      return { ...recvVal, canonical: true, constStr: undefined };
    }
    if (isMethod && method === "join") {
      // Path::join with tainted segment keeps taint for the fs sink
      return { tainted: arg(0).tainted ?? recvVal.tainted,
        uploadName: arg(0).uploadName, dynamic: true,
        canonical: recvVal.canonical };
    }
    if (!isMethod && /Tera::one_off$/.test(calleeText)) {
      if (arg(0).tainted) {
        this.sink("RS-150", n, "CONFIRMED", arg(0),
          `template text from ${arg(0).tainted} (template injection)`);
      }
      return { dynamic: true };
    }
    if (isMethod && /^(autoescape|set_autoescape)$/.test(method) &&
        argText(0) === "false") {
      this.emit("RS-150", n, "POTENTIAL",
        "template autoescape disabled (XSS risk for rendered values)");
      return { ...recvVal };
    }
    if (isMethod && method === "render" && arg(0).tainted) {
      this.sink("RS-150", n, "POTENTIAL", arg(0),
        `template name from ${arg(0).tainted}`);
      return { dynamic: true };
    }
    if (!isMethod && /(^|::)Html$/.test(calleeText)) {
      const v = arg(0);
      if (v.tainted && v.dynamic && !v.sanitized) {
        this.sink("RS-150", n, "POTENTIAL", v,
          `Html response built from ${v.tainted} without escaping`);
      }
      return {};
    }
    if (!isMethod &&
        /(bincode::deserialize|bincode::deserialize_from|postcard::from_bytes|rmp_serde::from_slice|rmp_serde::from_read)$/
          .test(calleeText)) {
      if (arg(0).tainted) {
        this.sink("RS-151", n, "POTENTIAL", arg(0),
          `${calleeText} deserializes ${arg(0).tainted} (binary format, no schema/authentication)`);
      }
      return { dynamic: true, tainted: arg(0).tainted };
    }
    if (!isMethod && /Library::new$/.test(calleeText)) {
      if (arg(0).tainted && !arg(0).sanitized) {
        this.sink("RS-152", n, "CONFIRMED", arg(0),
          `dynamic library loaded from ${arg(0).tainted}`);
      }
      return { dynamic: true };
    }
    if (isMethod && /^(search|search_ext)$/.test(method) &&
        /ldap/i.test(recvRoot)) {
      const v = argVals.find((x) => x.tainted && x.dynamic);
      if (v) {
        this.sink("RS-153", n, "POTENTIAL", v,
          "LDAP filter built with format! from tainted value");
      }
      return { dynamic: true };
    }

    /* ---- sanitizers ---- */
    if (isMethod && method === "parse") {
      const turbo = String(n.extra?.turbofish ?? "");
      if (!turbo || /\b(u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64|bool)\b/
          .test(turbo)) {
        return { numeric: true, sanitized: true, dynamic: true,
          tainted: recvVal.tainted };
      }
      return { ...recvVal, constStr: undefined };
    }
    if (/escape|sanitize|validate|encode_text|ldap_escape|html_escape/i
        .test(calleeText)) {
      const src = isMethod ? recvVal : arg(0);
      return { sanitized: true, dynamic: true,
        tainted: undefined, secret: src.secret };
    }
    if (isMethod && /^(starts_with|ends_with|contains|is_empty|is_some|is_none|is_ok|is_err|len|is_null)$/
        .test(method)) {
      return { numeric: method === "len",
        tainted: method === "len" ? recvVal.tainted : undefined };
    }
    if (isMethod && method === "bind") {
      return { ...recvVal };
    }
    if (isMethod && /^(checked_mul|checked_add|checked_sub|min|max|clamp)$/
        .test(method)) {
      return { ...recvVal, checked: true, constStr: undefined };
    }

    /* ---- interprocedural summaries ---- */
    const summary = this.summaries.get(lastSeg);
    if (summary && !this.summaryMode) {
      for (const sinkParam of summary.sinkParams) {
        const v = arg(sinkParam.index);
        if (v.tainted) {
          this.emit(sinkParam.ruleId, n, "CONFIRMED",
            `source-to-sink: ${v.tainted} passed to ${lastSeg}() parameter ${sinkParam.index + 1}, sink at ${sinkParam.file}:${sinkParam.line}`);
        }
      }
      if (summary.returnsParamTaint && c.anyArgTaint) {
        return { tainted: c.anyArgTaint.tainted, dynamic: true };
      }
    }

    /* ---- generic propagation ---- */
    let out: ValInfo = { ...recvVal };
    for (const v of argVals) out = mergeVal(out, v);
    if (isMethod && /^(to_string|to_owned|clone|as_str|as_ref|borrow|into)$/
        .test(method)) {
      return { ...recvVal, dynamic: recvVal.dynamic };
    }
    return { ...out, constStr: undefined, dynamic: true,
      lockGuard: undefined, commandProgram: undefined };
  }
}

export interface RustUnsafeStats {
  sites: number; blocks: number; fns: number; impls: number;
  traits: number; externBlocks: number; withSafety: number;
  withoutSafety: number; unsafeLines: number; totalLines: number;
  unsafePercent: number;
}
export function rustUnsafeStats(units: RustUnit[]): RustUnsafeStats {
  const all = units.flatMap((u) => u.unsafeSites);
  const totalLines = units.reduce((n, u) => n + u.totalLines, 0);
  const unsafeLines = units.reduce((n, u) => n + u.unsafeLines, 0);
  return {
    sites: all.length,
    blocks: all.filter((s) => s.kind === "block").length,
    fns: all.filter((s) => s.kind === "fn").length,
    impls: all.filter((s) => s.kind === "impl").length,
    traits: all.filter((s) => s.kind === "trait").length,
    externBlocks: all.filter((s) => s.kind === "extern-block").length,
    withSafety: all.filter((s) => s.hasSafetyComment).length,
    withoutSafety: all.filter((s) => !s.hasSafetyComment).length,
    unsafeLines, totalLines,
    unsafePercent: totalLines
      ? Math.round((unsafeLines / totalLines) * 1000) / 10 : 0,
  };
}
function rustSummaries(units: RustUnit[], options: RustOptions,
  frameworks: string[]): Map<string, FnSummary> {
  const summaries = new Map<string, FnSummary>();
  for (const unit of units) {
    const probe = new RustAnalyzer(unit, options, frameworks, summaries);
    for (const fn of unit.functions) {
      if (!fn.name || fn.name === "main") continue;
      if (!fn.children.some((c) => c.kind === "block")) continue;
      const summary = probe.analyzeFn(fn, true);
      if (summary && (summary.returnsParamTaint ||
          summary.sinkParams.length)) {
        summaries.set(fn.name, summary);
      }
    }
  }
  return summaries;
}
export function analyzeRustSpecs(
  files: RustFileInput[], options: RustOptions = {},
): { specs: FindingSpec[]; units: RustUnit[]; frameworks: string[];
     unsafeStats: RustUnsafeStats } {
  const units = files.map((f) => parseRust(f.code, f.filename));
  const frameworks = detectRustFrameworks(units, options.cargoDeps ?? []);
  const summaries = rustSummaries(units, options, frameworks);
  const specs: FindingSpec[] = [];
  const analyzers: RustAnalyzer[] = [];
  for (const unit of units) {
    const analyzer = new RustAnalyzer(unit, options, frameworks, summaries);
    specs.push(...analyzer.analyze());
    analyzers.push(analyzer);
  }
  // inconsistent lock ordering across functions (potential deadlock)
  const sequences = analyzers.flatMap((a) => a.lockSequences);
  for (let i = 0; i < sequences.length; i++) {
    for (let j = i + 1; j < sequences.length; j++) {
      const a = sequences[i];
      const b = sequences[j];
      const shared = a.order.filter((x) => b.order.includes(x));
      if (shared.length < 2) continue;
      const aOrder = a.order.filter((x) => shared.includes(x));
      const bOrder = b.order.filter((x) => shared.includes(x));
      if (aOrder.join(",") !== bOrder.join(",")) {
        const meta = RUST_RULE_MAP.get("RS-127")!;
        if (!options.disabledRules?.includes("RS-127")) {
          specs.push({
            id: "RS-127", ruleId: "RS-127", category: meta.category,
            severity: meta.severity, confidence: 60, language: "rust",
            analyzerVersion: RUST_ANALYZER_VERSION,
            referenceValue: b.file, line: b.line, column: 1,
            evidence: `${b.file}:${b.line} ${b.fnName}() locks ${b.order.join(" -> ")} but ${a.fnName}() locks ${a.order.join(" -> ")} (potential deadlock)`,
            explanation: meta.description,
            remediation: meta.remediation,
            verification: "POTENTIAL", cwe: meta.cwe,
          });
        }
      }
    }
  }
  // Box::into_raw without matching from_raw in supplied project
  const intoRaw = analyzers.flatMap((a) => a.intoRawSites);
  const anyFromRaw = analyzers.some((a) => a.hasFromRaw);
  if (intoRaw.length && !anyFromRaw &&
      !options.disabledRules?.includes("FFI-203")) {
    const meta = RUST_RULE_MAP.get("FFI-203")!;
    for (const site of intoRaw) {
      specs.push({
        id: "FFI-203", ruleId: "FFI-203", category: meta.category,
        severity: meta.severity, confidence: 55, language: "rust",
        analyzerVersion: RUST_ANALYZER_VERSION,
        referenceValue: site.file, line: site.line, column: site.col,
        evidence: `${site.file}:${site.line} Box::into_raw transfers ownership; no Box::from_raw found in the supplied project (leak observation)`,
        explanation: meta.description, remediation: meta.remediation,
        verification: "POTENTIAL", cwe: meta.cwe,
      });
    }
  }
  // same hardcoded secret in multiple files (value never in evidence)
  const secretOwners = new Map<string, Set<string>>();
  for (const f of files) {
    for (const m of f.code.matchAll(
      /\b(?:password|secret|api[_-]?key|token)\b\s*[:=]\s*"([^"]{8,})"/gi)) {
      if (!secretOwners.has(m[1])) secretOwners.set(m[1], new Set());
      secretOwners.get(m[1])!.add(f.filename);
    }
  }
  for (const owners of secretOwners.values()) {
    if (owners.size > 1) {
      const list = [...owners];
      specs.push({
        id: "SRC-XFILE", ruleId: "SRC-XFILE", category: "cross-file",
        severity: "HIGH", confidence: 85, language: "rust",
        analyzerVersion: RUST_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: rsLs(
          "একাধিক Rust ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple Rust files."),
        remediation: rsLs(
          "Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units, frameworks,
    unsafeStats: rustUnsafeStats(units) };
}
export function analyzeRust(
  code: string, filename = "input.rs", options: RustOptions = {},
): AnalysisResult {
  const { specs, units, frameworks, unsafeStats } = analyzeRustSpecs(
    [{ filename, code }], options);
  const unit = units[0];
  const inventory = (unit?.unsafeSites ?? []).slice(0, 20)
    .map((s) => `${s.kind}@${s.line}${s.hasSafetyComment ? " (SAFETY)" : " (no SAFETY)"}`)
    .join(", ") || "none";
  return makeResult("web-source", { kind: "source", value: filename },
    specs, {
      language: "rust",
      method: "Rust lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow with interprocedural summaries (not rustc HIR/MIR, not a borrow checker) + unsafe/FFI/concurrency audit + framework rules (Phase 49); macros never expanded, code/build.rs/proc-macros never executed, no Rust toolchain bundled",
      rustRules: String(RUST_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      edition: options.edition ||
        (unit?.editionHints.length
          ? `syntax hints: ${unit.editionHints.join("; ")}`
          : "not declared (Cargo.toml edition wins when supplied)"),
      unsafeInventory: `${unsafeStats.sites} site(s): ${unsafeStats.blocks} block, ${unsafeStats.fns} fn, ${unsafeStats.impls} impl, ${unsafeStats.traits} trait, ${unsafeStats.externBlocks} extern block; SAFETY comment ${unsafeStats.withSafety}/${unsafeStats.sites}; unsafe lines ${unsafeStats.unsafeLines}/${unsafeStats.totalLines} (${unsafeStats.unsafePercent}%)`,
      unsafeSites: inventory,
      modules: unit?.modules.join(", ") || "none",
      imports: String(unit?.imports.length ?? 0),
      parseDiagnostics: unit?.diagnostics.length
        ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`)
            .join("; ").slice(0, 500)
        : "none",
      lineCount: String(code.split(/\r?\n/).length),
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; unsafe presence alone is INFO inventory, not a vulnerability",
    });
}

/* ============================ Cargo intelligence ============================ */
export interface RustDependency {
  name: string; versionReq: string; line: number; file: string;
  kind: "normal" | "dev" | "build";
  git?: string; rev?: string; branch?: string; tag?: string;
  path?: string; registry?: string; features: string[];
  optional: boolean; package?: string;
}
export interface RustLockPackage {
  name: string; version: string; source?: string; checksum?: string;
  dependencies: string[]; line: number;
}
export interface CargoParse {
  packageName: string; packageVersion: string; edition: string;
  dependencies: RustDependency[];
  lockPackages: RustLockPackage[];
  workspaceMembers: string[];
  patchDeps: { name: string; line: number; file: string;
    git?: string; path?: string }[];
  profileOverflowChecks: boolean | null;
  panicAbort: boolean;
  unsafeCodeLint: string;
  procMacro: boolean;
  buildScript: string;
  configIssues: { line: number; file: string; detail: string }[];
  toolchain: string;
}
export function isRustManifest(name: string): boolean {
  const norm = name.replace(/\\/g, "/");
  const base = (norm.split("/").pop() ?? "").toLowerCase();
  return base === "cargo.toml" || base === "cargo.lock" ||
    base === "rust-toolchain.toml" ||
    /(^|\/)\.cargo\/config(\.toml)?$/.test(norm.toLowerCase());
}
export function isRustSourceFile(name: string): boolean {
  return /\.rs$/i.test(name);
}
type TomlValue = string | number | boolean | TomlValue[] |
  { [k: string]: TomlValue };
interface TomlEntry { value: TomlValue; line: number }
function parseTomlValue(raw: string): TomlValue {
  const s = raw.trim();
  if (s.startsWith('"') && s.endsWith('"')) {
    try { return JSON.parse(s) as string; } catch { return s.slice(1, -1); }
  }
  if (s.startsWith("'") && s.endsWith("'")) return s.slice(1, -1);
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return parseInt(s, 10);
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const parts: string[] = [];
    let depth = 0; let cur = ""; let inStr = false;
    for (const ch of inner) {
      if (ch === '"') inStr = !inStr;
      if (!inStr && "[{".includes(ch)) depth++;
      if (!inStr && "]}".includes(ch)) depth--;
      if (ch === "," && depth === 0 && !inStr) {
        parts.push(cur); cur = "";
      } else cur += ch;
    }
    if (cur.trim()) parts.push(cur);
    return parts.map((p) => parseTomlValue(p));
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    const inner = s.slice(1, -1).trim();
    const obj: { [k: string]: TomlValue } = {};
    if (!inner) return obj;
    const parts: string[] = [];
    let depth = 0; let cur = ""; let inStr = false;
    for (const ch of inner) {
      if (ch === '"') inStr = !inStr;
      if (!inStr && "[{".includes(ch)) depth++;
      if (!inStr && "]}".includes(ch)) depth--;
      if (ch === "," && depth === 0 && !inStr) {
        parts.push(cur); cur = "";
      } else cur += ch;
    }
    if (cur.trim()) parts.push(cur);
    for (const part of parts) {
      const eq = part.indexOf("=");
      if (eq > 0) {
        obj[part.slice(0, eq).trim().replace(/^"|"$/g, "")] =
          parseTomlValue(part.slice(eq + 1));
      }
    }
    return obj;
  }
  return s;
}
/** Static TOML subset parser (sections, key=value, arrays, inline
 * tables, [[array-of-tables]]). Never executes anything. */
export function parseToml(text: string):
  Map<string, Map<string, TomlEntry>> {
  const sections = new Map<string, Map<string, TomlEntry>>();
  const rawLines = text.split(/\r?\n/);
  let section = "";
  let arrayIndex = -1;
  const ensure = (name: string) => {
    if (!sections.has(name)) sections.set(name, new Map());
    return sections.get(name)!;
  };
  for (let i = 0; i < rawLines.length; i++) {
    let line = rawLines[i].trim();
    if (!line || line.startsWith("#")) continue;
    const arrayHead = line.match(/^\[\[(.+)\]\]$/);
    if (arrayHead) {
      arrayIndex++;
      section = `${arrayHead[1].trim()}#${arrayIndex}`;
      ensure(section);
      continue;
    }
    const head = line.match(/^\[(.+)\]$/);
    if (head) {
      section = head[1].trim();
      ensure(section);
      continue;
    }
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim().replace(/^"|"$/g, "");
    let valueText = line.slice(eq + 1).trim();
    // join multiline arrays / inline tables
    const balance = (s: string) => {
      let d = 0; let inStr = false;
      for (const ch of s) {
        if (ch === '"') inStr = !inStr;
        if (!inStr && "[{".includes(ch)) d++;
        if (!inStr && "]}".includes(ch)) d--;
      }
      return d;
    };
    while (balance(valueText) > 0 && i + 1 < rawLines.length) {
      i++;
      valueText += " " + rawLines[i].trim();
    }
    // strip trailing comment outside strings
    if (!valueText.startsWith('"')) {
      valueText = valueText.replace(/\s+#.*$/, "");
    }
    ensure(section).set(key,
      { value: parseTomlValue(valueText), line: i + 1 });
  }
  return sections;
}
function tomlStr(v: TomlValue | undefined): string {
  return typeof v === "string" ? v : "";
}
export function parseRustDependencies(
  files: RustFileInput[],
): CargoParse {
  const result: CargoParse = {
    packageName: "", packageVersion: "", edition: "",
    dependencies: [], lockPackages: [], workspaceMembers: [],
    patchDeps: [], profileOverflowChecks: null, panicAbort: false,
    unsafeCodeLint: "", procMacro: false, buildScript: "",
    configIssues: [], toolchain: "",
  };
  for (const file of files) {
    const norm = file.filename.replace(/\\/g, "/");
    const base = (norm.split("/").pop() ?? "").toLowerCase();
    if (base === "cargo.lock") {
      const sections = parseToml(file.code);
      for (const [section, entries] of sections) {
        if (!section.startsWith("package#")) continue;
        const deps = entries.get("dependencies")?.value;
        result.lockPackages.push({
          name: tomlStr(entries.get("name")?.value),
          version: tomlStr(entries.get("version")?.value),
          source: tomlStr(entries.get("source")?.value) || undefined,
          checksum: tomlStr(entries.get("checksum")?.value) || undefined,
          dependencies: Array.isArray(deps)
            ? deps.map((d) => String(d)) : [],
          line: entries.get("name")?.line ?? 1,
        });
      }
      continue;
    }
    if (base === "rust-toolchain.toml") {
      const sections = parseToml(file.code);
      result.toolchain = tomlStr(
        sections.get("toolchain")?.get("channel")?.value);
      continue;
    }
    if (/(^|\/)\.cargo\/config(\.toml)?$/.test(norm.toLowerCase())) {
      const sections = parseToml(file.code);
      for (const [section, entries] of sections) {
        if (section.startsWith("source.") &&
            entries.has("replace-with")) {
          result.configIssues.push({
            line: entries.get("replace-with")!.line, file: file.filename,
            detail: `[${section}] replace-with = "${tomlStr(entries.get("replace-with")!.value)}" redirects the crates.io source`,
          });
        }
        const registry = tomlStr(entries.get("registry")?.value);
        if (registry.startsWith("http://")) {
          result.configIssues.push({
            line: entries.get("registry")!.line, file: file.filename,
            detail: `non-HTTPS registry ${registry}`,
          });
        }
        const index = tomlStr(entries.get("index")?.value);
        if (index.startsWith("http://")) {
          result.configIssues.push({
            line: entries.get("index")!.line, file: file.filename,
            detail: `non-HTTPS registry index ${index}`,
          });
        }
      }
      continue;
    }
    if (base !== "cargo.toml") continue;
    const sections = parseToml(file.code);
    const pkg = sections.get("package");
    if (pkg) {
      result.packageName = tomlStr(pkg.get("name")?.value) ||
        result.packageName;
      result.packageVersion = tomlStr(pkg.get("version")?.value) ||
        result.packageVersion;
      result.edition = tomlStr(pkg.get("edition")?.value) ||
        result.edition;
      result.buildScript = tomlStr(pkg.get("build")?.value) ||
        result.buildScript;
    }
    const lib = sections.get("lib");
    if (lib?.get("proc-macro")?.value === true) result.procMacro = true;
    const workspace = sections.get("workspace");
    const members = workspace?.get("members")?.value;
    if (Array.isArray(members)) {
      result.workspaceMembers.push(...members.map((m) => String(m)));
    }
    const profile = sections.get("profile.release");
    if (profile) {
      const oc = profile.get("overflow-checks")?.value;
      if (typeof oc === "boolean") result.profileOverflowChecks = oc;
      if (tomlStr(profile.get("panic")?.value) === "abort") {
        result.panicAbort = true;
      }
    }
    const lints = sections.get("lints.rust");
    if (lints) {
      result.unsafeCodeLint = tomlStr(lints.get("unsafe_code")?.value);
    }
    for (const [section, entries] of sections) {
      const depKind = section === "dependencies" ||
          section.endsWith(".dependencies") &&
          !section.includes("dev-") && !section.includes("build-")
        ? "normal"
        : section.includes("dev-dependencies") ? "dev"
        : section.includes("build-dependencies") ? "build" : null;
      if (depKind && !section.startsWith("patch.")) {
        for (const [name, entry] of entries) {
          const dep: RustDependency = {
            name, versionReq: "", line: entry.line, file: file.filename,
            kind: depKind as RustDependency["kind"],
            features: [], optional: false,
          };
          if (typeof entry.value === "string") {
            dep.versionReq = entry.value;
          } else if (entry.value && typeof entry.value === "object" &&
              !Array.isArray(entry.value)) {
            const o = entry.value as { [k: string]: TomlValue };
            dep.versionReq = tomlStr(o.version);
            dep.git = tomlStr(o.git) || undefined;
            dep.rev = tomlStr(o.rev) || undefined;
            dep.branch = tomlStr(o.branch) || undefined;
            dep.tag = tomlStr(o.tag) || undefined;
            dep.path = tomlStr(o.path) || undefined;
            dep.registry = tomlStr(o.registry) || undefined;
            dep.package = tomlStr(o.package) || undefined;
            dep.optional = o.optional === true;
            if (Array.isArray(o.features)) {
              dep.features = o.features.map((f) => String(f));
            }
          }
          result.dependencies.push(dep);
        }
      }
      if (section.startsWith("patch.")) {
        for (const [name, entry] of entries) {
          const o = (entry.value && typeof entry.value === "object" &&
            !Array.isArray(entry.value))
            ? entry.value as { [k: string]: TomlValue } : {};
          result.patchDeps.push({
            name, line: entry.line, file: file.filename,
            git: tomlStr(o.git) || undefined,
            path: tomlStr(o.path) || undefined,
          });
        }
      }
    }
  }
  return result;
}
function cmpSemver(a: string, b: string): number {
  const parse = (v: string) => v.replace(/^v/, "")
    .split(/[-+]/)[0].split(".").map((x) => parseInt(x, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  const aPre = /-/.test(a) ? 0 : 1;
  const bPre = /-/.test(b) ? 0 : 1;
  return aPre - bPre;
}
/** Semver range check for imported RustSec/OSV affected ranges:
 * comma = AND, || = OR, comparators < <= > >= = ^ ~ and 1.x wildcards. */
export function rustVersionAffected(
  version: string, affected: string,
): boolean {
  if (!version || !affected) return false;
  return affected.split("||").some((group) =>
    group.split(",").every((part) => {
      const m = part.trim().match(/^(<=|>=|<|>|=|\^|~)?\s*([\w.+-]+)$/);
      if (!m) return false;
      const op = m[1] ?? "=";
      const target = m[2];
      if (/x|\*/i.test(target)) {
        const prefix = target.split(".")
          .filter((p) => !/x|\*/i.test(p)).join(".");
        return version === prefix || version.startsWith(prefix + ".");
      }
      const cmp = cmpSemver(version, target);
      switch (op) {
        case "<": return cmp < 0;
        case "<=": return cmp <= 0;
        case ">": return cmp > 0;
        case ">=": return cmp >= 0;
        case "^": {
          const major = parseInt(target.split(".")[0], 10) || 0;
          const vMajor = parseInt(version.split(".")[0], 10) || 0;
          return cmp >= 0 && (major > 0
            ? vMajor === major
            : vMajor === 0 &&
              (parseInt(version.split(".")[1] ?? "0", 10) || 0) ===
              (parseInt(target.split(".")[1] ?? "0", 10) || 0));
        }
        case "~": {
          const [tMaj, tMin] = target.split(".")
            .map((x) => parseInt(x, 10) || 0);
          const [vMaj, vMin] = version.split(".")
            .map((x) => parseInt(x, 10) || 0);
          return cmp >= 0 && vMaj === tMaj && vMin === tMin;
        }
        default: return cmp === 0;
      }
    }));
}
function cargoSpec(ruleId: string, file: string, line: number,
  cls: RustClassification, evidence: string,
  options: RustOptions): FindingSpec | null {
  if (options.disabledRules?.includes(ruleId)) return null;
  if (options.enabledOnly && !options.enabledOnly.includes(ruleId)) {
    return null;
  }
  const meta = RUST_RULE_MAP.get(ruleId)!;
  return {
    id: ruleId, ruleId, category: meta.category,
    severity: meta.severity,
    confidence: cls === "CONFIRMED" ? 90 : cls === "POTENTIAL" ? 65 : 55,
    language: "rust", analyzerVersion: RUST_ANALYZER_VERSION,
    referenceValue: file, line, column: 1,
    evidence: redact(evidence).slice(0, 600),
    explanation: meta.description, remediation: meta.remediation,
    verification: cls === "CONFIRMED" ? "CONFIRMED" : "POTENTIAL",
    cwe: meta.cwe,
  };
}
export function analyzeRustDependencySpecs(
  files: RustFileInput[], options: RustOptions = {},
): { specs: FindingSpec[]; parse: CargoParse; dependencies: number } {
  const parse = parseRustDependencies(files);
  const specs: FindingSpec[] = [];
  const push = (s: FindingSpec | null) => { if (s) specs.push(s); };
  const lockByName = new Map(parse.lockPackages.map((p) => [p.name, p]));
  const hasLock = parse.lockPackages.length > 0;
  for (const dep of parse.dependencies) {
    if (dep.git && !dep.rev) {
      push(cargoSpec("CARGO-301", dep.file, dep.line, "POTENTIAL",
        `${dep.file}:${dep.line} dependency ${dep.name} from git ${dep.git} without a pinned rev${dep.branch ? ` (branch ${dep.branch})` : dep.tag ? ` (tag ${dep.tag})` : ""}`,
        options));
    }
    if (dep.path && (/^([a-zA-Z]:[\\/]|\/)/.test(dep.path) ||
        dep.path.startsWith("../../"))) {
      push(cargoSpec("CARGO-302", dep.file, dep.line, "POTENTIAL",
        `${dep.file}:${dep.line} dependency ${dep.name} path "${dep.path}" is absolute or escapes the workspace`,
        options));
    }
    if (dep.versionReq.trim() === "*") {
      push(cargoSpec("CARGO-303", dep.file, dep.line, "CONFIRMED",
        `${dep.file}:${dep.line} dependency ${dep.name} = "*" wildcard version`,
        options));
    }
    if (hasLock && !dep.path) {
      const lockName = dep.package ?? dep.name;
      const locked = lockByName.get(lockName);
      if (!locked) {
        push(cargoSpec("CARGO-308", dep.file, dep.line, "POTENTIAL",
          `${dep.file}:${dep.line} dependency ${dep.name} declared in Cargo.toml but absent from Cargo.lock`,
          options));
      } else if (dep.versionReq && dep.versionReq.trim() !== "*" &&
          !rustVersionAffected(locked.version,
            dep.versionReq.startsWith("^") || dep.versionReq.startsWith("~") ||
            /[<>=]/.test(dep.versionReq)
              ? dep.versionReq : `^${dep.versionReq}`)) {
        push(cargoSpec("CARGO-308", dep.file, dep.line, "POTENTIAL",
          `${dep.file}:${dep.line} dependency ${dep.name} requires "${dep.versionReq}" but Cargo.lock pins ${locked.version}`,
          options));
      }
    }
    // imported advisory correlation only — never fabricated
    for (const intel of options.intel ?? []) {
      if (intel.crate !== (dep.package ?? dep.name)) continue;
      const version = lockByName.get(dep.package ?? dep.name)?.version ||
        dep.versionReq.replace(/^[\^~=<> ]+/, "");
      if (version && intel.affected &&
          rustVersionAffected(version, intel.affected)) {
        const s = cargoSpec("CARGO-307", dep.file, dep.line, "CONFIRMED",
          `${dep.file}:${dep.line} dependency ${dep.name} ${version} matches imported advisory ${intel.id ?? "(no id)"} affected "${intel.affected}" (source: ${intel.source ?? "imported intel"}${intel.published ? `, published ${intel.published}` : ""}${intel.fixedVersion ? `, fixed in ${intel.fixedVersion}` : ""})`,
          options);
        if (s && intel.severity) s.severity = intel.severity;
        push(s);
      }
    }
  }
  for (const patch of parse.patchDeps) {
    push(cargoSpec("CARGO-309", patch.file, patch.line, "POTENTIAL",
      `${patch.file}:${patch.line} [patch] redirects ${patch.name} to ${patch.git ? `git ${patch.git}` : `path ${patch.path ?? "?"}`}`,
      options));
  }
  for (const issue of parse.configIssues) {
    push(cargoSpec("CARGO-305", issue.file, issue.line, "CONFIRMED",
      `${issue.file}:${issue.line} ${issue.detail}`, options));
  }
  const tomlFile = files.find((f) =>
    (f.filename.split("/").pop() ?? "").toLowerCase() === "cargo.toml");
  if (tomlFile && parse.profileOverflowChecks === false) {
    push(cargoSpec("CARGO-306", tomlFile.filename, 1, "OBSERVATION",
      `${tomlFile.filename} [profile.release] overflow-checks = false (wrapping arithmetic in release builds)`,
      options));
  }
  if (tomlFile && parse.packageName &&
      (parse.edition === "2015" || parse.edition === "")) {
    push(cargoSpec("CARGO-310", tomlFile.filename, 1, "OBSERVATION",
      parse.edition === "2015"
        ? `${tomlFile.filename} package ${parse.packageName} declares edition 2015`
        : `${tomlFile.filename} package ${parse.packageName} declares no edition (Cargo defaults to 2015)`,
      options));
  }
  // build.rs static observation — never executed
  for (const file of files) {
    const base = (file.filename.split("/").pop() ?? "").toLowerCase();
    if (base !== "build.rs") continue;
    const lines = file.code.split(/\r?\n/);
    lines.forEach((line, i) => {
      if (/reqwest|TcpStream|UdpSocket|Command::new|std::process|ureq|curl|wget|https?:\/\//
          .test(line) && !line.trim().startsWith("//")) {
        push(cargoSpec("CARGO-304", file.filename, i + 1, "POTENTIAL",
          `${file.filename}:${i + 1} build.rs network/process activity (static observation, never executed): ${line.trim().slice(0, 160)}`,
          options));
      }
    });
  }
  return { specs, parse, dependencies: parse.dependencies.length };
}
export function analyzeRustProject(
  files: RustFileInput[], options: RustOptions = {},
): AnalysisResult {
  const sourceFiles = files.filter((f) => isRustSourceFile(f.filename));
  const depFiles = files.filter((f) =>
    isRustManifest(f.filename) ||
    (f.filename.split("/").pop() ?? "").toLowerCase() === "build.rs");
  const depParse = parseRustDependencies(depFiles);
  const cargoDeps = depParse.dependencies.map((d) => d.package ?? d.name);
  const { specs, units, frameworks, unsafeStats } = analyzeRustSpecs(
    sourceFiles, { ...options, cargoDeps,
      edition: options.edition || depParse.edition || undefined });
  let depCount = 0;
  if (depFiles.length) {
    const dep = analyzeRustDependencySpecs(depFiles, options);
    specs.push(...dep.specs);
    depCount = dep.dependencies;
  }
  const crates = [...new Set([
    depParse.packageName,
    ...depParse.workspaceMembers,
  ].filter(Boolean))];
  const modules = [...new Set(units.flatMap((u) => u.modules))];
  return makeResult("web-source",
    { kind: "source", value: files[0]?.filename ?? "project" }, specs, {
      language: "rust",
      method: "Rust AST + flow-sensitive AST data-flow (not rustc HIR/MIR) + unsafe/FFI/concurrency audit + framework rules + static Cargo.toml/Cargo.lock/workspace/.cargo/config analysis (Phase 49); cargo/build.rs/proc-macros/tests never executed, dependencies never installed, no Rust toolchain bundled",
      rustRules: String(RUST_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      edition: depParse.edition || "not declared (Cargo defaults to 2015)",
      crates: crates.join(", ") || "unknown",
      modules: modules.join(", ") || "none",
      files: String(files.length),
      dependencies: String(depCount),
      lockPackages: String(depParse.lockPackages.length),
      unsafeInventory: `${unsafeStats.sites} site(s), SAFETY comment ${unsafeStats.withSafety}/${unsafeStats.sites}, unsafe lines ${unsafeStats.unsafeLines}/${unsafeStats.totalLines} (${unsafeStats.unsafePercent}%)`,
      unsafeCodeLint: depParse.unsafeCodeLint
        ? `unsafe_code = "${depParse.unsafeCodeLint}" (positive: compiler-enforced)`
        : "not configured",
      procMacroCrate: depParse.procMacro
        ? "yes (proc-macro code runs at build time on the build machine; inventoried, never executed here)"
        : "no",
      intel: options.intel?.length
        ? `imported, ${options.intel.length} entries (RustSec/OSV/NVD correlation only from imported data)`
        : "shipped dataset empty; import RustSec/OSV/NVD intel to match advisories (none invented)",
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; unsafe presence alone is INFO inventory, not a vulnerability",
    });
}

/* ============================ reports ============================ */
function rustSeveritySummary(result: AnalysisResult): string {
  const counts = new Map<string, number>();
  for (const f of result.findings) {
    counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .map((s) => `${s}: ${counts.get(s) ?? 0}`).join(" · ");
}
export function rustReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD Rust Security Report",
    analyzerVersion: RUST_ANALYZER_VERSION,
    ruleVersion: RUST_RULE_VERSION,
    generatedAt: new Date().toISOString(),
    summary: rustSeveritySummary(result),
    limitations: "Own TypeScript Rust parser (not rustc HIR/MIR, not a borrow checker); macros analyzed at source level, never expanded; scanned code/build.rs/proc-macros never executed; shipped advisory dataset empty (imported RustSec/OSV/NVD intel only).",
    result,
  }, null, 2);
}
export function rustReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) =>
    [f.ruleId ?? f.findingId, f])).entries()]
    .map(([id, f]) => ({
      id,
      name: id.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: f.explanation.en.slice(0, 200) },
      fullDescription: { text: f.explanation.en },
      help: { text: f.remediation.en },
      properties: { cwe: f.cwe ?? "", severity: f.severity,
        tags: ["security", "rust"] },
    }));
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "SafePhone BD Rust Analyzer",
        version: RUST_ANALYZER_VERSION,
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
export function rustReportCsv(result: AnalysisResult): string {
  const esc = (s: string) => `"${s.replace(/"/g, '""')}"`;
  const rows = [["ruleId", "severity", "cwe", "verification", "file",
    "line", "column", "evidence", "explanation", "remediation"].join(",")];
  for (const f of result.findings) {
    rows.push([
      f.ruleId ?? f.findingId, f.severity, f.cwe ?? "",
      f.verification ?? "", f.reference.value,
      String(f.reference.line ?? 1), String(f.reference.column ?? 1),
      esc(f.evidence), esc(f.explanation.en), esc(f.remediation.en),
    ].join(","));
  }
  return rows.join("\n");
}
export function rustReportHtml(result: AnalysisResult): string {
  const esc = (s: string) => s.replace(/&/g, "&amp;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = result.findings.map((f) =>
    `<tr><td>${esc(f.ruleId ?? f.findingId)}</td><td>${f.severity}</td>` +
    `<td>${esc(f.cwe ?? "")}</td><td>${esc(f.reference.value)}:${f.reference.line ?? 1}</td>` +
    `<td><code>${esc(f.evidence)}</code></td>` +
    `<td>${esc(f.explanation.en)}</td><td>${esc(f.remediation.en)}</td></tr>`)
    .join("\n");
  const details = Object.entries(result.details ?? {})
    .map(([k, v]) => `<li><b>${esc(k)}</b>: ${esc(v)}</li>`).join("\n");
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">` +
    `<title>SafePhone BD Rust Report</title></head><body>` +
    `<h1>SafePhone BD — Rust Security Report</h1>` +
    `<h2>Executive summary</h2>` +
    `<p>Analyzer ${RUST_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} findings ` +
    `(${rustSeveritySummary(result)}). Analyzed code was never executed ` +
    `or uploaded; build.rs and proc-macros were never run. Unsafe ` +
    `presence alone is INFO inventory, not a vulnerability. Known ` +
    `limitations: own TypeScript parser (not rustc HIR/MIR, not a ` +
    `borrow checker), macros not expanded, shipped intel dataset ` +
    `empty.</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6"><thead><tr>` +
    `<th>Rule</th><th>Severity</th><th>CWE</th><th>Location</th>` +
    `<th>Evidence</th><th>Explanation</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table></body></html>`;
}
/** Real zero-dependency PDF 1.4 generation (same engine as
 * Phase 45-48, paginated text report with computed xref table). */
export function rustReportPdf(result: AnalysisResult): Uint8Array {
  const wrap = (text: string, width = 96): string[] => {
    const words = text.replace(/[^\x20-\x7E]/g, "?").split(/\s+/);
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
    "SafePhone BD - Rust Security Report",
    `Analyzer ${RUST_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${rustSeveritySummary(result)})`,
    "Analyzed code/build.rs/proc-macros were never executed or uploaded.",
    "Unsafe presence alone is INFO inventory, not a vulnerability.",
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
    s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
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
export function benchmarkRust(files: RustFileInput[]): {
  files: number; loc: number; parseMs: number; analyzeMs: number;
  dependencyMs: number; findings: number;
} {
  const loc = files.reduce((n, f) => n + f.code.split(/\r?\n/).length, 0);
  const t0 = performance.now();
  for (const f of files) {
    if (isRustSourceFile(f.filename)) parseRust(f.code, f.filename);
  }
  const t1 = performance.now();
  const projectResult = analyzeRustProject(files);
  const t2 = performance.now();
  analyzeRustDependencySpecs(files.filter((f) => isRustManifest(f.filename)));
  const t3 = performance.now();
  return {
    files: files.length, loc,
    parseMs: Math.round((t1 - t0) * 10) / 10,
    analyzeMs: Math.round((t2 - t1) * 10) / 10,
    dependencyMs: Math.round((t3 - t2) * 10) / 10,
    findings: projectResult.findings.length,
  };
}

/** UI detail fields for single-file Rust scans (edition, frameworks,
 * unsafe inventory) — parse-only, no findings recomputed. */
export function rustSourceDetails(
  code: string, filename = "input.rs", options: RustOptions = {},
): Record<string, string> {
  const unit = parseRust(code, filename);
  const stats = rustUnsafeStats([unit]);
  const frameworks = detectRustFrameworks([unit], options.cargoDeps ?? []);
  return {
    edition: options.edition ||
      (unit.editionHints.length
        ? `syntax hints: ${unit.editionHints.join("; ")}`
        : "not declared (Cargo.toml edition wins when supplied)"),
    rustFrameworks: frameworks.join(", ") || "none detected",
    unsafeInventory: `${stats.sites} site(s): ${stats.blocks} block, ${stats.fns} fn, ${stats.impls} impl, ${stats.traits} trait, ${stats.externBlocks} extern block; SAFETY comment ${stats.withSafety}/${stats.sites}; unsafe lines ${stats.unsafeLines}/${stats.totalLines} (${stats.unsafePercent}%)`,
    unsafeSites: unit.unsafeSites.slice(0, 20)
      .map((s) => `${s.kind}@${s.line}${s.hasSafetyComment ? " (SAFETY)" : " (no SAFETY)"}`)
      .join(", ") || "none",
  };
}
