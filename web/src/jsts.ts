/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 44 — Professional JavaScript & TypeScript Security Analyzer.
 *
 * Genuine JS/TS lexer + recursive-descent/Pratt parser in TypeScript
 * producing an ESTree-like AST (ES modules + CommonJS, classes,
 * async/await, dynamic import, template literals, destructuring,
 * JSX/TSX, TS interfaces/types/generics/enums/namespaces/decorators/
 * assertions, .d.ts), scope + import/export analysis, source-to-sink
 * taint with sanitizers, basic interprocedural/cross-file summaries,
 * framework-context rules (React/Next/Express/Vue/Angular, limited
 * Nest/Fastify/Koa route patterns) and npm/yarn/pnpm dependency
 * analysis. Runs fully offline (browser PWA + CLI); analyzed code
 * and install/project scripts are NEVER executed or uploaded.
 *
 * Honest limits: TypeScript Compiler API / Babel are external
 * dependencies that would break the zero-dependency offline bundle
 * on the phone, so they are intentionally not used. This is not a
 * full TS compiler: no complete type checking (annotations + known
 * framework APIs only), name-based resolution, documented syntax
 * recovery for malformed files with labelled token fallback. */

export const JSTS_ANALYZER_VERSION = "2.0.0";
export const JSTS_RULE_VERSION = "1.0.0";

const jsLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface JsToken {
  type: "id" | "str" | "template" | "num" | "regex" | "sym";
  value: string; line: number; col: number;
  /** identifiers interpolated into a template literal */
  vars?: string[];
}
export interface JsDiagnostic { line: number; col: number; message: string }

const JS_MAX_TOKENS = 600000;

function templateVars(raw: string): string[] {
  const vars: string[] = [];
  let i = 0;
  while (i < raw.length) {
    const start = raw.indexOf("${", i);
    if (start < 0) break;
    let depth = 1, j = start + 2;
    while (j < raw.length && depth > 0) {
      if (raw[j] === "{") depth++;
      else if (raw[j] === "}") depth--;
      j++;
    }
    const inner = raw.slice(start + 2, j - 1);
    for (const m of inner.matchAll(/[A-Za-z_$][\w$]*/g)) vars.push(m[0]);
    i = j;
  }
  return vars;
}

export function lexJs(code: string): {
  tokens: JsToken[]; diagnostics: JsDiagnostic[];
} {
  const tokens: JsToken[] = [];
  const diagnostics: JsDiagnostic[] = [];
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const push = (type: JsToken["type"], value: string, l: number, c: number,
    vars?: string[]) => tokens.push({ type, value, line: l, col: c, vars });
  if (code.startsWith("#!")) { while (i < code.length && code[i] !== "\n") i++; }
  const regexAllowed = () => {
    const prev = tokens[tokens.length - 1];
    if (!prev) return true;
    if (prev.type === "num" || prev.type === "str" ||
        prev.type === "template" || prev.type === "regex") return false;
    if (prev.type === "id") {
      return ["return", "typeof", "case", "delete", "void", "in",
        "instanceof", "new", "yield", "await", "else", "do"]
        .includes(prev.value);
    }
    return !([")", "]", "}", "++", "--"].includes(prev.value));
  };
  while (i < code.length && tokens.length < JS_MAX_TOKENS) {
    const ch = code[i];
    if (ch === "\n") { line++; i++; lineStart = i; continue; }
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\f" ||
        ch === "\v" || ch === " ") { i++; continue; }
    if (ch === "/" && code[i + 1] === "/") {
      while (i < code.length && code[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && code[i + 1] === "*") {
      const sl = line, sc = col();
      i += 2;
      let closed = false;
      while (i < code.length) {
        if (code[i] === "*" && code[i + 1] === "/") { i += 2; closed = true; break; }
        if (code[i] === "\n") { line++; i++; lineStart = i; } else i++;
      }
      if (!closed) diagnostics.push({ line: sl, col: sc, message: "unterminated block comment" });
      continue;
    }
    const l = line, c = col();
    if (ch === '"' || ch === "'") {
      let j = i + 1, value = "", closed = false;
      while (j < code.length) {
        const d = code[j];
        if (d === "\\") { value += code[j + 1] ?? ""; j += 2; continue; }
        if (d === ch) { closed = true; j++; break; }
        if (d === "\n") break;
        value += d; j++;
      }
      if (!closed) diagnostics.push({ line: l, col: c, message: "unterminated string" });
      push("str", value, l, c);
      i = j; continue;
    }
    if (ch === "`") {
      let j = i + 1, raw = "", closed = false;
      while (j < code.length) {
        const d = code[j];
        if (d === "\\") { raw += code.slice(j, j + 2); j += 2; continue; }
        if (d === "`") { closed = true; j++; break; }
        if (d === "$" && code[j + 1] === "{") {
          let depth = 1, k = j + 2;
          while (k < code.length && depth > 0) {
            if (code[k] === "{") depth++;
            else if (code[k] === "}") depth--;
            else if (code[k] === "`") {
              // nested template: skip to its close (approximation)
              k++;
              while (k < code.length && code[k] !== "`") {
                if (code[k] === "\\") k++;
                k++;
              }
            }
            k++;
          }
          const seg = code.slice(j, k);
          raw += seg;
          for (const nl of seg.matchAll(/\n/g)) { void nl; line++; }
          const lastNl = seg.lastIndexOf("\n");
          if (lastNl >= 0) lineStart = j + lastNl + 1;
          j = k; continue;
        }
        if (d === "\n") { line++; lineStart = j + 1; }
        raw += d; j++;
      }
      if (!closed) diagnostics.push({ line: l, col: c, message: "unterminated template literal" });
      push("template", raw, l, c, templateVars(raw));
      i = j; continue;
    }
    if (ch === "/" && /^\/[A-Za-z][\w.-]*>/.test(code.slice(i, i + 64)) &&
        tokens[tokens.length - 1]?.value === "<") {
      // JSX closing tag </name> — not a regex literal
      push("sym", "/", l, c); i++; continue;
    }
    if (ch === "/" && regexAllowed() && code[i + 1] !== "=") {
      let j = i + 1, inClass = false, closed = false;
      while (j < code.length) {
        const d = code[j];
        if (d === "\\") { j += 2; continue; }
        if (d === "[") inClass = true;
        else if (d === "]") inClass = false;
        else if (d === "/" && !inClass) { closed = true; j++; break; }
        else if (d === "\n") break;
        j++;
      }
      if (closed) {
        const pattern = code.slice(i + 1, j - 1);
        while (j < code.length && /[a-z]/i.test(code[j])) j++;
        push("regex", pattern, l, c);
        i = j; continue;
      }
      // fall through: division operator
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(code[i + 1] ?? ""))) {
      let j = i;
      while (j < code.length && /[0-9a-fA-FxXbBoOeE._]/.test(code[j])) {
        if ((code[j] === "e" || code[j] === "E") &&
            (code[j + 1] === "+" || code[j + 1] === "-")) j++;
        j++;
      }
      if (code[j] === "n") j++;
      push("num", code.slice(i, j), l, c);
      i = j; continue;
    }
    if (/[A-Za-z_$]/.test(ch) || ch.charCodeAt(0) > 127 ||
        (ch === "#" && /[A-Za-z_$]/.test(code[i + 1] ?? ""))) {
      let j = i;
      if (code[j] === "#") j++;
      while (j < code.length &&
          (/[A-Za-z0-9_$]/.test(code[j]) || code[j].charCodeAt(0) > 127)) j++;
      push("id", code.slice(i, j), l, c);
      i = j; continue;
    }
    const four = code.slice(i, i + 4), three = code.slice(i, i + 3),
      two = code.slice(i, i + 2);
    if (four === ">>>= ") { /* unreachable guard */ }
    if (["**=", "&&=", "||=", "??=", "...", "===", "!==", ">>>",
      "<<=", ">>="].includes(three)) {
      push("sym", three, l, c); i += 3; continue;
    }
    if (["=>", "?.", "??", "++", "--", "+=", "-=", "*=", "/=", "%=",
      "==", "!=", ">=", "<=", "&&", "||", "**", "<<", "&=", "|=",
      "^="].includes(two)) {
      // `?.` followed by a digit is a conditional, not optional chain
      if (two === "?." && /[0-9]/.test(code[i + 2] ?? "")) {
        push("sym", "?", l, c); i++; continue;
      }
      push("sym", two, l, c); i += 2; continue;
    }
    push("sym", ch, l, c); i++;
  }
  return { tokens, diagnostics };
}

/* ============================ AST ============================ */
export interface JsProp {
  key: string; node: JsNode | null; line: number; col: number;
}
export interface JsNode {
  kind: string; name?: string; value?: string;
  line: number; col: number;
  children: JsNode[];
  target?: JsNode; args?: JsNode[]; props?: JsProp[];
  vars?: string[];
  extra?: Record<string, string | boolean>;
}
export interface JsUnit {
  filename: string; language: "javascript" | "typescript";
  program: JsNode; diagnostics: JsDiagnostic[]; lines: string[];
  imports: string[]; directives: string[];
  declarations: number;
}

function node(kind: string, t: { line: number; col: number },
  extra: Partial<JsNode> = {}): JsNode {
  return { kind, line: t.line, col: t.col, children: [], ...extra };
}

const BIN_PREC: Record<string, number> = {
  "??": 3, "||": 4, "&&": 5, "|": 6, "^": 7, "&": 8,
  "==": 9, "!=": 9, "===": 9, "!==": 9,
  "<": 10, ">": 10, "<=": 10, ">=": 10, "in": 10, "instanceof": 10,
  "<<": 11, ">>": 11, ">>>": 11,
  "+": 12, "-": 12, "*": 13, "/": 13, "%": 13, "**": 14,
};
const ASSIGN_OPS = new Set(["=", "+=", "-=", "*=", "/=", "%=", "**=",
  "<<=", ">>=", "&=", "|=", "^=", "&&=", "||=", "??="]);
const MODIFIERS = new Set(["public", "private", "protected", "readonly",
  "abstract", "static", "async", "declare", "override", "accessor"]);

class JsParser {
  private toks: JsToken[]; private pos = 0;
  diagnostics: JsDiagnostic[] = [];
  imports: string[] = []; directives: string[] = [];
  declarations = 0;
  private tsx: boolean; private ts: boolean;
  constructor(code: string, filename: string) {
    const { tokens, diagnostics } = lexJs(code);
    this.toks = tokens; this.diagnostics = diagnostics;
    this.tsx = /\.tsx$/i.test(filename) || /\.jsx$/i.test(filename);
    this.ts = /\.tsx?$/i.test(filename);
  }
  peek(k = 0): JsToken | undefined { return this.toks[this.pos + k]; }
  next(): JsToken | undefined { return this.toks[this.pos++]; }
  at(value: string): boolean { return this.peek()?.value === value; }
  atId(value: string): boolean {
    const t = this.peek(); return !!t && t.type === "id" && t.value === value;
  }
  eat(value: string): JsToken | undefined {
    if (this.at(value)) return this.next();
    return undefined;
  }
  expect(value: string): void {
    if (!this.eat(value)) {
      const t = this.peek() ?? { line: 1, col: 1, value: "<eof>" };
      this.diagnostics.push({
        line: t.line, col: t.col,
        message: `parser recovery: expected '${value}' near '${t.value}'`,
      });
    }
  }
  private recover(): void {
    // skip to a statement boundary
    let depth = 0;
    while (this.pos < this.toks.length) {
      const v = this.peek()!.value;
      if (depth === 0 && (v === ";" || v === "}")) {
        if (v === ";") this.next();
        return;
      }
      if (v === "{" || v === "(" || v === "[") depth++;
      if (v === "}" || v === ")" || v === "]") depth = Math.max(0, depth - 1);
      this.next();
    }
  }

  parseProgram(): JsNode {
    const start = this.peek() ?? { line: 1, col: 1 };
    const prog = node("program", start);
    while (this.pos < this.toks.length) {
      const before = this.pos;
      try {
        const stmt = this.parseStatement();
        if (stmt) prog.children.push(stmt);
      } catch {
        this.diagnostics.push({
          line: this.peek()?.line ?? 1, col: this.peek()?.col ?? 1,
          message: "parser recovery: statement skipped",
        });
        this.recover();
      }
      if (this.pos === before) this.next(); // progress guarantee
    }
    return prog;
  }

  private parseBlock(): JsNode {
    const open = this.next() ?? { line: 1, col: 1 }; // {
    const blk = node("block", open);
    while (this.pos < this.toks.length && !this.at("}")) {
      const before = this.pos;
      try {
        const stmt = this.parseStatement();
        if (stmt) blk.children.push(stmt);
      } catch {
        this.diagnostics.push({
          line: this.peek()?.line ?? 1, col: this.peek()?.col ?? 1,
          message: "parser recovery: statement skipped",
        });
        this.recover();
      }
      if (this.pos === before) this.next();
    }
    this.eat("}");
    return blk;
  }

  /** Skip a TS type annotation (already past ':'). */
  private skipType(stopAtBrace = false): void {
    let depth = 0;
    let consumed = 0;
    while (this.pos < this.toks.length) {
      const t = this.peek()!;
      const v = t.value;
      if (depth === 0 && consumed > 0) {
        if (["=", ";", ",", ")", "]", "=>"].includes(v)) return;
        if (v === "{" && stopAtBrace) return;
        if (v === "}" ) return;
        // a new statement keyword at depth 0 ends a bare type
        if (t.type === "id" && ["const", "let", "var", "function",
          "class", "return", "if", "for", "while", "export", "import"]
          .includes(v) && consumed > 0) return;
      }
      if (v === "<" || v === "(" || v === "[" || v === "{") depth++;
      else if (v === ">" || v === ")" || v === "]" || v === "}") {
        if (depth === 0) return;
        depth--;
      }
      // conditional type / union / intersection continue
      this.next(); consumed++;
      if (depth === 0) {
        const n = this.peek();
        if (!n) return;
        if (!["|", "&", "?", ":", "[", ".", "<", "=>"].includes(n.value) &&
            !(n.type === "id" && ["extends", "infer", "keyof", "typeof",
              "readonly", "is", "asserts"].includes(n.value))) {
          // single primary type consumed; array suffix handled by '['
          if (consumed >= 1 && n.value !== "[") {
            // allow `Type[]` chains only
            if (!(v === "]" && n.value === "[")) return;
          }
        }
      }
    }
  }
  private skipGenerics(): void {
    if (!this.at("<")) return;
    let depth = 0;
    while (this.pos < this.toks.length) {
      const v = this.next()!.value;
      if (v === "<") depth++;
      else if (v === ">") { depth--; if (depth === 0) return; }
      else if (v === ">>" || v === ">>>") {
        depth -= v.length; if (depth <= 0) return;
      } else if (v === ">=") { depth--; if (depth <= 0) return; }
      else if (v === "{" || v === ";" || v === "=") {
        if (depth <= 1) { this.pos--; return; }
      }
    }
  }
  private trySkipCallGenerics(): boolean {
    // foo<T>(...) — only skip if a '(' follows the matching '>'
    if (!this.at("<")) return false;
    let depth = 0, j = this.pos;
    while (j < this.toks.length) {
      const v = this.toks[j].value;
      if (v === "<") depth++;
      else if (v === ">") { depth--; if (depth === 0) { j++; break; } }
      else if (v === ";" || v === "{" || v === "}") return false;
      j++;
      if (j - this.pos > 200) return false;
    }
    if (this.toks[j]?.value === "(") { this.pos = j; return true; }
    return false;
  }

  parseStatement(): JsNode | null {
    const t = this.peek();
    if (!t) return null;
    if (t.value === ";") { this.next(); return null; }
    if (t.value === "{") return this.parseBlock();
    if (t.type === "str" && ["use server", "use client", "use strict"]
        .includes(t.value)) {
      this.directives.push(t.value);
      this.next(); this.eat(";");
      return node("directive", t, { value: t.value });
    }
    if (t.type === "id") {
      switch (t.value) {
        case "import": return this.parseImport();
        case "export": return this.parseExport();
        case "const": case "let": case "var": return this.parseVarDecl();
        case "function": return this.parseFunction(true);
        case "async":
          if (this.peek(1)?.value === "function") return this.parseFunction(true);
          break;
        case "class": return this.parseClass(true);
        case "abstract":
          if (this.peek(1)?.value === "class") { this.next(); return this.parseClass(true); }
          break;
        case "interface": case "type": case "enum": case "namespace":
        case "declare": case "module":
          return this.parseTypeDecl();
        case "if": {
          this.next(); this.expect("(");
          const cond = this.parseExpr(); this.expect(")");
          const n = node("if", t, { children: [cond] });
          const then = this.parseStatement(); if (then) n.children.push(then);
          if (this.atId("else")) {
            this.next();
            const els = this.parseStatement(); if (els) n.children.push(els);
          }
          return n;
        }
        case "for": return this.parseFor();
        case "while": {
          this.next(); this.expect("(");
          const cond = this.parseExpr(); this.expect(")");
          const n = node("while", t, { children: [cond] });
          const body = this.parseStatement(); if (body) n.children.push(body);
          return n;
        }
        case "do": {
          this.next();
          const n = node("dowhile", t);
          const body = this.parseStatement(); if (body) n.children.push(body);
          if (this.atId("while")) {
            this.next(); this.expect("(");
            n.children.push(this.parseExpr()); this.expect(")");
          }
          this.eat(";");
          return n;
        }
        case "switch": {
          this.next(); this.expect("(");
          const n = node("switch", t, { children: [this.parseExpr()] });
          this.expect(")"); this.expect("{");
          while (this.pos < this.toks.length && !this.at("}")) {
            if (this.atId("case")) {
              this.next();
              n.children.push(this.parseExpr()); this.expect(":");
            } else if (this.atId("default")) {
              this.next(); this.expect(":");
            } else {
              const s = this.parseStatement(); if (s) n.children.push(s);
            }
          }
          this.eat("}");
          return n;
        }
        case "try": {
          this.next();
          const n = node("try", t);
          if (this.at("{")) n.children.push(this.parseBlock());
          if (this.atId("catch")) {
            this.next();
            if (this.at("(")) { this.next(); this.parsePattern(); this.expect(")"); }
            if (this.at("{")) n.children.push(this.parseBlock());
          }
          if (this.atId("finally")) {
            this.next();
            if (this.at("{")) n.children.push(this.parseBlock());
          }
          return n;
        }
        case "return": case "throw": {
          this.next();
          const n = node(t.value, t);
          const nt = this.peek();
          if (nt && nt.value !== ";" && nt.value !== "}" &&
              nt.line === t.line) {
            n.children.push(this.parseExpr());
          }
          this.eat(";");
          return n;
        }
        case "break": case "continue": {
          this.next();
          if (this.peek()?.type === "id" && this.peek()!.line === t.line) this.next();
          this.eat(";");
          return node(t.value, t);
        }
        case "debugger": this.next(); this.eat(";"); return node("debugger", t);
        case "with": {
          this.next(); this.expect("(");
          const n = node("with", t, { children: [this.parseExpr()] });
          this.expect(")");
          const body = this.parseStatement(); if (body) n.children.push(body);
          return n;
        }
        default: {
          // label:
          if (this.peek(1)?.value === ":") {
            this.next(); this.next();
            return this.parseStatement();
          }
        }
      }
    }
    if (t.value === "@") {
      // decorated declaration
      const decs = this.parseDecorators();
      const inner = this.parseStatement();
      if (inner) { inner.children.push(...decs); return inner; }
      return node("decorated", t, { children: decs });
    }
    const expr = this.parseExpr();
    this.eat(";");
    return node("exprstmt", t, { children: [expr] });
  }

  private parseDecorators(): JsNode[] {
    const out: JsNode[] = [];
    while (this.at("@")) {
      const at = this.next()!;
      const expr = this.parsePostfix(this.parsePrimary());
      out.push(node("decorator", at, { children: [expr],
        name: expr.kind === "call" ? calleeName(expr) : expr.name }));
    }
    return out;
  }

  private parseImport(): JsNode {
    const t = this.next()!; // import
    const n = node("import", t);
    if (this.at("(")) { // dynamic import as statement
      this.pos--;
      const expr = this.parseExpr(); this.eat(";");
      return node("exprstmt", t, { children: [expr] });
    }
    if (this.peek()?.type === "str") {
      const src = this.next()!;
      n.value = src.value; this.imports.push(src.value);
      this.eat(";");
      return n;
    }
    // bindings until 'from'
    const bindings: string[] = [];
    let guard = 0;
    while (this.pos < this.toks.length && !this.atId("from") &&
           this.peek()?.type !== "str" && guard++ < 200) {
      const tok = this.next()!;
      if (tok.type === "id" && tok.value !== "as" && tok.value !== "type") {
        // local name is after 'as' when present
        if (this.atId("as")) { this.next(); const local = this.next(); if (local) bindings.push(local.value); }
        else bindings.push(tok.value);
      }
      if (tok.value === ";") break;
    }
    if (this.atId("from")) this.next();
    if (this.peek()?.type === "str") {
      const src = this.next()!;
      n.value = src.value; this.imports.push(src.value);
    }
    n.extra = { bindings: bindings.join(",") };
    // import assertions
    if (this.atId("assert") || this.atId("with")) {
      this.next();
      if (this.at("{")) this.skipBalanced();
    }
    this.eat(";");
    return n;
  }
  private skipBalanced(): void {
    let depth = 0;
    while (this.pos < this.toks.length) {
      const v = this.next()!.value;
      if (v === "{" || v === "(" || v === "[") depth++;
      else if (v === "}" || v === ")" || v === "]") {
        depth--; if (depth === 0) return;
      }
    }
  }
  private parseExport(): JsNode {
    const t = this.next()!; // export
    const n = node("export", t);
    if (this.atId("default")) {
      this.next();
      n.extra = { default: true };
      if (this.atId("function") || this.atId("class") ||
          (this.atId("async") && this.peek(1)?.value === "function") ||
          (this.atId("abstract") && this.peek(1)?.value === "class")) {
        const inner = this.parseStatement();
        if (inner) n.children.push(inner);
      } else {
        n.children.push(this.parseExpr());
        this.eat(";");
      }
      return n;
    }
    if (this.at("*")) {
      this.next();
      if (this.atId("as")) { this.next(); this.next(); }
      if (this.atId("from")) this.next();
      if (this.peek()?.type === "str") {
        const src = this.next()!;
        n.value = src.value; this.imports.push(src.value);
      }
      this.eat(";");
      return n;
    }
    if (this.at("{")) {
      this.skipBalanced();
      if (this.atId("from")) {
        this.next();
        if (this.peek()?.type === "str") {
          const src = this.next()!;
          n.value = src.value; this.imports.push(src.value);
        }
      }
      this.eat(";");
      return n;
    }
    if (this.atId("type") && this.peek(1)?.value === "{") {
      this.next(); return this.parseExportRest(n);
    }
    const inner = this.parseStatement();
    if (inner) n.children.push(inner);
    return n;
  }
  private parseExportRest(n: JsNode): JsNode {
    if (this.at("{")) this.skipBalanced();
    this.eat(";");
    return n;
  }
  private parseTypeDecl(): JsNode {
    const t = this.next()!;
    const n = node("typedecl", t, { value: t.value });
    if (t.value === "declare" || t.value === "module") {
      // declare const/function/class/module "x" { ... }
      if (this.peek()?.type === "str") this.next();
      if (this.at("{")) { n.children.push(this.parseBlock()); return n; }
      const inner = this.parseStatement();
      if (inner) n.children.push(inner);
      return n;
    }
    if (this.peek()?.type === "id" || this.peek()?.type === "str") {
      n.name = this.next()!.value;
    }
    this.skipGenerics();
    if (t.value === "type") {
      if (this.at("=")) { this.next(); this.skipType(); }
      this.eat(";");
      return n;
    }
    if (this.atId("extends")) { this.next(); this.skipType(true); }
    if (this.atId("implements")) { this.next(); this.skipType(true); }
    if (this.at("{")) {
      if (t.value === "enum") {
        // enum members may have initializers with real expressions
        this.next();
        while (this.pos < this.toks.length && !this.at("}")) {
          const m = this.next()!;
          if (m.value === "=") {
            n.children.push(node("enuminit", m,
              { children: [this.parseAssign()] }));
          }
          this.eat(",");
        }
        this.eat("}");
      } else if (t.value === "namespace") {
        n.children.push(this.parseBlock());
      } else {
        this.skipBalanced(); // interface body: types only
      }
    }
    this.eat(";");
    return n;
  }

  private parseVarDecl(): JsNode {
    const t = this.next()!; // const/let/var
    const n = node("var", t, { value: t.value });
    for (;;) {
      const pat = this.parsePattern();
      const decl = node("decl", pat, { children: [pat], name: pat.name });
      if (this.at(":")) { this.next(); this.skipType(); }
      if (this.at("=")) {
        this.next();
        decl.children.push(this.parseAssign());
      }
      n.children.push(decl);
      this.declarations++;
      if (!this.eat(",")) break;
    }
    this.eat(";");
    return n;
  }
  parsePattern(): JsNode {
    const t = this.peek() ?? { line: 1, col: 1, value: "" };
    if (this.at("{")) {
      this.next();
      const n = node("objpattern", t);
      while (this.pos < this.toks.length && !this.at("}")) {
        if (this.at("...")) {
          this.next();
          const rest = this.parsePattern();
          n.props = n.props ?? [];
          n.props.push({ key: "...", node: rest, line: rest.line, col: rest.col });
        } else {
          const keyTok = this.next()!;
          let key = keyTok.value;
          if (keyTok.value === "[") {
            const k = this.parseExpr(); this.expect("]");
            key = k.value ?? k.name ?? "computed";
          }
          let val: JsNode;
          if (this.at(":")) { this.next(); val = this.parsePattern(); }
          else val = node("id", keyTok, { name: key });
          if (this.at("=")) {
            this.next();
            const def = this.parseAssign();
            val = node("default", val, { children: [val, def], name: val.name });
          }
          n.props = n.props ?? [];
          n.props.push({ key, node: val, line: keyTok.line, col: keyTok.col });
          n.children.push(val);
        }
        if (!this.eat(",")) break;
      }
      this.expect("}");
      return n;
    }
    if (this.at("[")) {
      this.next();
      const n = node("arrpattern", t);
      while (this.pos < this.toks.length && !this.at("]")) {
        if (this.at(",")) { this.next(); continue; }
        if (this.at("...")) this.next();
        let el = this.parsePattern();
        if (this.at("=")) {
          this.next();
          el = node("default", el, { children: [el, this.parseAssign()], name: el.name });
        }
        n.children.push(el);
        if (!this.eat(",")) break;
      }
      this.expect("]");
      return n;
    }
    const id = this.next();
    return node("id", id ?? t, { name: id?.value ?? "" });
  }
  private parseParams(): JsNode[] {
    const params: JsNode[] = [];
    this.expect("(");
    while (this.pos < this.toks.length && !this.at(")")) {
      // parameter decorators + modifiers (TS parameter properties)
      while (this.at("@")) this.parseDecorators();
      while (this.peek()?.type === "id" && MODIFIERS.has(this.peek()!.value) &&
             this.peek(1)?.value !== ":" && this.peek(1)?.value !== "," &&
             this.peek(1)?.value !== ")" && this.peek(1)?.value !== "=") {
        this.next();
      }
      if (this.at("...")) this.next();
      const pat = this.parsePattern();
      if (this.at("?")) this.next();
      if (this.at(":")) { this.next(); this.skipType(); }
      const param = node("param", pat, { children: [pat], name: pat.name });
      if (this.at("=")) {
        this.next();
        param.children.push(this.parseAssign());
      }
      params.push(param);
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return params;
  }
  parseFunction(declaration: boolean): JsNode {
    const start = this.peek()!;
    let isAsync = false;
    if (this.atId("async")) { isAsync = true; this.next(); }
    this.expect("function");
    if (this.at("*")) this.next();
    let name: string | undefined;
    if (this.peek()?.type === "id") name = this.next()!.value;
    this.skipGenerics();
    const params = this.parseParams();
    if (this.at(":")) { this.next(); this.skipType(true); }
    const fn = node("func", start, {
      name, args: params, extra: { async: isAsync, declaration },
    });
    this.declarations++;
    if (this.at("{")) fn.children.push(this.parseBlock());
    else this.eat(";"); // overload / ambient signature
    return fn;
  }
  private parseClass(declaration: boolean): JsNode {
    const start = this.peek()!;
    this.expect("class");
    let name: string | undefined;
    if (this.peek()?.type === "id" && !this.atId("extends")) {
      name = this.next()!.value;
    }
    this.skipGenerics();
    const cls = node("class", start, { name, extra: { declaration } });
    this.declarations++;
    if (this.atId("extends")) {
      this.next();
      cls.target = this.parsePostfix(this.parsePrimary());
    }
    if (this.atId("implements")) { this.next(); this.skipType(true); }
    if (!this.at("{")) return cls;
    this.next();
    while (this.pos < this.toks.length && !this.at("}")) {
      if (this.eat(";")) continue;
      const before = this.pos;
      try {
        const member = this.parseClassMember();
        if (member) cls.children.push(member);
      } catch {
        this.diagnostics.push({
          line: this.peek()?.line ?? 1, col: this.peek()?.col ?? 1,
          message: "parser recovery: class member skipped",
        });
        this.recover();
      }
      if (this.pos === before) this.next();
    }
    this.eat("}");
    return cls;
  }
  private parseClassMember(): JsNode | null {
    const start = this.peek()!;
    const decs = this.at("@") ? this.parseDecorators() : [];
    const mods: string[] = [];
    for (;;) {
      const t = this.peek();
      if (!t || t.type !== "id") break;
      if (MODIFIERS.has(t.value) || t.value === "get" || t.value === "set") {
        // only a modifier if a member name follows
        const after = this.peek(1);
        if (after && (after.type === "id" || after.type === "str" ||
            after.value === "[" || after.value === "#" || after.value === "*")) {
          mods.push(t.value); this.next(); continue;
        }
      }
      break;
    }
    if (this.atId("static") && this.peek(1)?.value === "{") {
      this.next();
      return node("staticblock", start, { children: [this.parseBlock()] });
    }
    if (this.at("*")) this.next();
    // index signature [key: string]: T
    if (this.at("[") && this.peek(1)?.type === "id" &&
        this.peek(2)?.value === ":") {
      this.skipBalanced();
      if (this.at(":")) { this.next(); this.skipType(); }
      this.eat(";");
      return null;
    }
    let nameTok = this.next();
    if (!nameTok) return null;
    let name = nameTok.value;
    if (nameTok.value === "[") {
      const k = this.parseExpr(); this.expect("]");
      name = k.value ?? k.name ?? "computed";
    }
    if (this.at("?") || this.at("!")) this.next();
    this.skipGenerics();
    if (this.at("(")) {
      const params = this.parseParams();
      if (this.at(":")) { this.next(); this.skipType(true); }
      const method = node("method", start, {
        name, args: params,
        extra: { modifiers: mods.join(" ") },
      });
      method.children.push(...decs);
      if (this.at("{")) method.children.push(this.parseBlock());
      else this.eat(";");
      return method;
    }
    const prop = node("property", start, {
      name, extra: { modifiers: mods.join(" ") },
    });
    prop.children.push(...decs);
    if (this.at(":")) { this.next(); this.skipType(); }
    if (this.at("=")) {
      this.next();
      prop.children.push(this.parseAssign());
    }
    this.eat(";");
    return prop;
  }
  private parseFor(): JsNode {
    const t = this.next()!; // for
    if (this.atId("await")) this.next();
    this.expect("(");
    const n = node("for", t);
    if (!this.at(";")) {
      if (this.atId("const") || this.atId("let") || this.atId("var")) {
        const kw = this.next()!;
        const pat = this.parsePattern();
        if (this.at(":")) { this.next(); this.skipType(); }
        const decl = node("decl", pat, { children: [pat], name: pat.name });
        if (this.at("=")) { this.next(); decl.children.push(this.parseAssign()); }
        n.children.push(node("var", kw, { children: [decl], value: kw.value }));
      } else {
        n.children.push(this.parseExpr());
      }
    }
    if (this.atId("of") || this.atId("in")) {
      n.value = this.next()!.value;
      n.children.push(this.parseAssign());
    } else {
      this.expect(";");
      if (!this.at(";")) n.children.push(this.parseExpr());
      this.expect(";");
      if (!this.at(")")) n.children.push(this.parseExpr());
    }
    this.expect(")");
    const body = this.parseStatement();
    if (body) n.children.push(body);
    return n;
  }

  /* -------- expressions (Pratt) -------- */
  parseExpr(): JsNode {
    let expr = this.parseAssign();
    while (this.at(",")) {
      const comma = this.next()!;
      expr = node("seq", comma, { children: [expr, this.parseAssign()] });
    }
    return expr;
  }
  parseAssign(): JsNode {
    // arrow functions
    const arrow = this.tryParseArrow();
    if (arrow) return arrow;
    const left = this.parseConditional();
    const t = this.peek();
    if (t && ASSIGN_OPS.has(t.value)) {
      this.next();
      const right = this.parseAssign();
      return node("assign", left, {
        value: t.value, target: left, children: [right],
      });
    }
    return left;
  }
  private tryParseArrow(): JsNode | null {
    const start = this.peek();
    if (!start) return null;
    // x => ...
    if (start.type === "id" && this.peek(1)?.value === "=>") {
      this.next(); this.next();
      const param = node("param", start, {
        name: start.value,
        children: [node("id", start, { name: start.value })],
      });
      return this.finishArrow(start, [param], false);
    }
    // async x => ... / async ( ... ) => ...
    const isAsync = start.type === "id" && start.value === "async" &&
      (this.peek(1)?.value === "(" ||
        (this.peek(1)?.type === "id" && this.peek(2)?.value === "=>"));
    // async <T,>(...) => ... (TSX generic async arrow)
    if (start.type === "id" && start.value === "async" &&
        this.peek(1)?.value === "<") {
      const save = this.pos;
      this.next(); this.skipGenerics();
      const arrow = this.tryParseArrow();
      if (arrow) {
        arrow.extra = { ...(arrow.extra ?? {}), async: true };
        return arrow;
      }
      this.pos = save;
      return null;
    }
    const parenIdx = isAsync ? this.pos + 1
      : start.value === "(" ? this.pos : -1;
    if (start.type === "id" && start.value === "async" &&
        this.peek(1)?.type === "id" && this.peek(2)?.value === "=>") {
      this.next();
      const p = this.next()!;
      this.next(); // =>
      const param = node("param", p, {
        name: p.value, children: [node("id", p, { name: p.value })],
      });
      return this.finishArrow(start, [param], true);
    }
    if (parenIdx < 0) return null;
    // scan to matching ')' then optional ': Type' then '=>'
    let depth = 0, j = parenIdx, ok = false;
    while (j < this.toks.length) {
      const v = this.toks[j].value;
      if (v === "(" || v === "[" || v === "{") depth++;
      else if (v === ")" || v === "]" || v === "}") {
        depth--;
        if (depth === 0) { j++; break; }
      }
      j++;
      if (j - parenIdx > 2000) return null;
    }
    let k = j;
    if (this.toks[k]?.value === ":") {
      // skip return type until => at depth 0 (bounded)
      k++;
      let d = 0, guard = 0;
      while (k < this.toks.length && guard++ < 200) {
        const v = this.toks[k].value;
        if (d === 0 && v === "=>") break;
        if (v === "<" || v === "(" || v === "[" || v === "{") d++;
        else if (v === ">" || v === ")" || v === "]" || v === "}") d--;
        else if (d === 0 && (v === ";" || v === "=")) break;
        k++;
      }
    }
    ok = this.toks[k]?.value === "=>";
    if (!ok) return null;
    if (isAsync) this.next();
    // generics on arrow <T,>(...) handled in primary-less form below
    const params = this.parseParams();
    if (this.at(":")) { this.next(); this.skipType(true); }
    this.expect("=>");
    return this.finishArrow(start, params, isAsync);
  }
  private finishArrow(start: JsToken, params: JsNode[],
    isAsync: boolean): JsNode {
    const fn = node("func", start, {
      args: params, extra: { async: isAsync, arrow: true },
    });
    if (this.at("{")) fn.children.push(this.parseBlock());
    else fn.children.push(this.parseAssign());
    return fn;
  }
  private parseConditional(): JsNode {
    const cond = this.parseBinary(1);
    if (this.at("?")) {
      const q = this.next()!;
      const then = this.parseAssign();
      this.expect(":");
      const els = this.parseAssign();
      return node("cond", q, { children: [cond, then, els] });
    }
    return cond;
  }
  private parseBinary(minPrec: number): JsNode {
    let left = this.parseUnary();
    for (;;) {
      const t = this.peek();
      if (!t) break;
      // TS assertions: x as T / x satisfies T
      if (t.type === "id" && (t.value === "as" || t.value === "satisfies") &&
          minPrec <= 10) {
        this.next();
        this.skipType();
        left = node("assert", t, { value: t.value, children: [left] });
        continue;
      }
      let op = t.value;
      // combine > > into >> and > > > into >>>
      if (op === ">" && this.peek(1)?.value === ">" &&
          this.peek(1)!.col === t.col + 1) {
        op = this.peek(2)?.value === ">" &&
          this.peek(2)!.col === t.col + 2 ? ">>>" : ">>";
      }
      const prec = BIN_PREC[op];
      if (prec === undefined || prec < minPrec) break;
      // 'in'/'instanceof' only as operators
      if ((op === "in" || op === "instanceof") && t.type !== "id") break;
      this.next();
      if (op === ">>" || op === ">>>") {
        this.next();
        if (op === ">>>") this.next();
      }
      const right = this.parseBinary(op === "**" ? prec : prec + 1);
      left = node("binary", t, { value: op, children: [left, right] });
    }
    return left;
  }
  private parseUnary(): JsNode {
    const t = this.peek();
    if (!t) return node("lit", { line: 1, col: 1 }, { value: "" });
    if (["!", "~", "-", "+", "++", "--"].includes(t.value) ||
        (t.type === "id" && ["typeof", "void", "delete", "await", "yield"]
          .includes(t.value))) {
      this.next();
      if (t.value === "yield" && this.at("*")) this.next();
      const operand = this.parseUnary();
      return node("unary", t, { value: t.value, children: [operand] });
    }
    if (t.type === "id" && t.value === "new") {
      this.next();
      if (this.at(".")) { // new.target
        this.next(); this.next();
        return node("lit", t, { value: "new.target" });
      }
      const callee = this.parsePostfix(this.parsePrimary(), true);
      let args: JsNode[] = [];
      if (this.at("(")) args = this.parseArgs();
      return this.parsePostfix(node("new", t, { target: callee, args }));
    }
    // TS angle assertion <Type>expr (not in .tsx)
    if (t.value === "<" && this.ts && !this.tsx) {
      const save = this.pos;
      this.skipGenerics();
      const nt = this.peek();
      if (nt && (nt.type === "id" || nt.value === "(" || nt.value === "{")) {
        return node("assert", t, { children: [this.parseUnary()] });
      }
      this.pos = save;
    }
    // generic arrow <T,>(x) => ...
    if (t.value === "<") {
      const save = this.pos;
      this.skipGenerics();
      const arrow = this.tryParseArrow();
      if (arrow) return arrow;
      this.pos = save;
    }
    return this.parsePostfix(this.parsePrimary());
  }
  private parseArgs(): JsNode[] {
    const args: JsNode[] = [];
    this.expect("(");
    while (this.pos < this.toks.length && !this.at(")")) {
      if (this.at("...")) {
        const sp = this.next()!;
        args.push(node("spread", sp, { children: [this.parseAssign()] }));
      } else {
        args.push(this.parseAssign());
      }
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return args;
  }
  parsePostfix(expr: JsNode, noCall = false): JsNode {
    for (;;) {
      const t = this.peek();
      if (!t) break;
      if (t.value === "." || t.value === "?.") {
        if (t.value === "?." && this.peek(1)?.value === "(") {
          this.next();
          const args = this.parseArgs();
          expr = node("call", t, { target: expr, args });
          continue;
        }
        if (t.value === "?." && this.peek(1)?.value === "[") {
          this.next(); this.next();
          const idx = this.parseExpr(); this.expect("]");
          expr = node("member", t, {
            target: expr, children: [idx], extra: { computed: true },
          });
          continue;
        }
        this.next();
        const prop = this.next();
        expr = node("member", t, {
          target: expr, name: prop?.value ?? "",
          extra: { optional: t.value === "?." },
        });
        continue;
      }
      if (t.value === "[") {
        this.next();
        const idx = this.parseExpr(); this.expect("]");
        expr = node("member", t, {
          target: expr, children: [idx], extra: { computed: true },
        });
        continue;
      }
      if (t.value === "(" && !noCall) {
        const args = this.parseArgs();
        expr = node("call", t, { target: expr, args });
        continue;
      }
      if (t.type === "template") {
        // tagged template
        this.next();
        const tpl = node("template", t, { value: t.value, vars: t.vars });
        expr = node("tagged", t, { target: expr, args: [tpl] });
        continue;
      }
      if (t.value === "<" && this.trySkipCallGenerics()) {
        continue; // call follows; loop handles '('
      }
      if (t.value === "++" || t.value === "--") {
        this.next();
        expr = node("update", t, { value: t.value, children: [expr] });
        continue;
      }
      if (t.value === "!" && this.ts) {
        this.next();
        expr = node("assert", t, { value: "!", children: [expr] });
        continue;
      }
      break;
    }
    return expr;
  }
  parsePrimary(): JsNode {
    const t = this.peek();
    if (!t) return node("lit", { line: 1, col: 1 }, { value: "" });
    if (t.type === "num") {
      this.next();
      return node("lit", t, { value: t.value, extra: { num: true } });
    }
    if (t.type === "str") {
      this.next();
      return node("lit", t, { value: t.value, extra: { str: true } });
    }
    if (t.type === "template") {
      this.next();
      return node("template", t, { value: t.value, vars: t.vars });
    }
    if (t.type === "regex") {
      this.next();
      return node("regex", t, { value: t.value });
    }
    if (t.value === "(") {
      this.next();
      const inner = this.parseExpr();
      this.expect(")");
      return inner;
    }
    if (t.value === "[") {
      this.next();
      const arr = node("array", t);
      while (this.pos < this.toks.length && !this.at("]")) {
        if (this.at(",")) { this.next(); continue; }
        if (this.at("...")) {
          const sp = this.next()!;
          arr.children.push(node("spread", sp,
            { children: [this.parseAssign()] }));
        } else {
          arr.children.push(this.parseAssign());
        }
        if (!this.eat(",")) break;
      }
      this.expect("]");
      return arr;
    }
    if (t.value === "{") return this.parseObjectLiteral();
    if (t.value === "<") {
      const jsx = this.tryParseJsx();
      if (jsx) return jsx;
      // not JSX: comparison starting an expression is invalid;
      // consume to guarantee progress
      this.next();
      return node("lit", t, { value: "<" });
    }
    if (t.type === "id") {
      switch (t.value) {
        case "function": return this.parseFunction(false);
        case "class": return this.parseClass(false);
        case "async":
          if (this.peek(1)?.value === "function") return this.parseFunction(false);
          break;
        case "import": {
          this.next();
          if (this.at(".")) {
            this.next();
            const prop = this.next();
            return node("member", t, {
              target: node("id", t, { name: "import" }),
              name: prop?.value ?? "meta",
            });
          }
          // dynamic import(...) — represented as call to `import`
          const args = this.at("(") ? this.parseArgs() : [];
          if (args[0]?.kind === "lit") this.imports.push(args[0].value ?? "");
          return node("call", t, {
            target: node("id", t, { name: "import" }), args,
          });
        }
        case "true": case "false": case "null": case "undefined":
        case "this": case "super":
          this.next();
          return node(t.value === "this" || t.value === "super" ? "id" : "lit",
            t, { name: t.value, value: t.value });
        default:
          this.next();
          return node("id", t, { name: t.value });
      }
    }
    // unknown token: consume for progress, record recovery once in a while
    this.next();
    return node("lit", t, { value: t.value });
  }
  private parseObjectLiteral(): JsNode {
    const open = this.next()!; // {
    const obj = node("object", open, { props: [] });
    while (this.pos < this.toks.length && !this.at("}")) {
      if (this.at("...")) {
        const sp = this.next()!;
        const val = this.parseAssign();
        obj.props!.push({ key: "...", node: val, line: sp.line, col: sp.col });
        obj.children.push(val);
      } else {
        const keyTok = this.peek()!;
        // method modifiers: get/set/async/*
        let isMethod = false;
        if (keyTok.type === "id" && ["get", "set", "async"].includes(keyTok.value) &&
            this.peek(1) && (this.peek(1)!.type === "id" ||
              this.peek(1)!.type === "str" || this.peek(1)!.value === "[")) {
          this.next();
        }
        if (this.at("*")) this.next();
        const kt = this.next()!;
        let key = kt.value;
        if (kt.value === "[") {
          const k = this.parseExpr(); this.expect("]");
          key = k.value ?? k.name ?? "computed";
          obj.children.push(k);
        }
        this.skipGenerics();
        let val: JsNode | null = null;
        if (this.at("(")) {
          isMethod = true;
          const params = this.parseParams();
          if (this.at(":")) { this.next(); this.skipType(true); }
          val = node("func", kt, { name: key, args: params });
          if (this.at("{")) val.children.push(this.parseBlock());
        } else if (this.at(":")) {
          this.next();
          val = this.parseAssign();
        } else if (this.at("=")) {
          this.next();
          val = node("default", kt, {
            children: [node("id", kt, { name: key }), this.parseAssign()],
            name: key,
          });
        } else {
          val = node("id", kt, { name: key });
        }
        void isMethod;
        obj.props!.push({ key, node: val, line: kt.line, col: kt.col });
        if (val) obj.children.push(val);
      }
      if (!this.eat(",")) break;
    }
    this.expect("}");
    return obj;
  }
  private tryParseJsx(): JsNode | null {
    // <Tag attr="v" attr={expr} {...spread}>children</Tag> | <Tag/> | <>
    const lt = this.peek()!;
    const after = this.peek(1);
    if (!after) return null;
    const isFragment = after.value === ">";
    if (!isFragment && after.type !== "id") return null;
    // Heuristic: in .ts (non-tsx) `<T>` is a generic/assertion, and
    // `a < b` never reaches primary. JSX requires tag-like shape:
    // next-next token is attr id, '>', '/>' start, or '.'/'-'.
    if (!isFragment) {
      const nn = this.peek(2);
      if (nn && !(nn.type === "id" || nn.value === ">" || nn.value === "/" ||
          nn.value === "." || nn.value === "-" || nn.value === "{")) {
        return null;
      }
    }
    this.next(); // <
    const jsx = node("jsx", lt, { props: [] });
    if (isFragment) {
      this.next(); // >
      jsx.name = "";
    } else {
      let tag = this.next()!.value;
      while (this.at(".") || this.at("-")) {
        const sep = this.next()!.value;
        tag += sep + (this.next()?.value ?? "");
      }
      jsx.name = tag;
      // attributes
      while (this.pos < this.toks.length && !this.at(">") &&
             !(this.at("/") && this.peek(1)?.value === ">")) {
        if (this.at("{")) {
          this.next();
          if (this.at("...")) this.next();
          const val = this.parseExpr();
          this.expect("}");
          jsx.props!.push({ key: "...", node: val, line: val.line, col: val.col });
          jsx.children.push(val);
          continue;
        }
        const attrTok = this.next();
        if (!attrTok) break;
        let attr = attrTok.value;
        while (this.at("-") || this.at(":")) {
          attr += this.next()!.value + (this.next()?.value ?? "");
        }
        let val: JsNode | null = null;
        if (this.at("=")) {
          this.next();
          const vt = this.peek();
          if (vt?.type === "str") {
            this.next();
            val = node("lit", vt, { value: vt.value, extra: { str: true } });
          } else if (this.at("{")) {
            this.next();
            val = this.parseExpr();
            this.expect("}");
          } else if (vt) {
            val = this.parsePrimary();
          }
        }
        jsx.props!.push({ key: attr, node: val, line: attrTok.line, col: attrTok.col });
        if (val) jsx.children.push(val);
      }
      if (this.at("/") && this.peek(1)?.value === ">") {
        this.next(); this.next();
        return jsx;
      }
      this.expect(">");
    }
    // children: text tokens, {expr}, nested elements
    let guard = 0;
    while (this.pos < this.toks.length && guard++ < 100000) {
      if (this.at("<") && this.peek(1)?.value === "/") {
        this.next(); this.next();
        // closing tag name (may be empty for fragment)
        while (this.pos < this.toks.length && !this.at(">")) this.next();
        this.eat(">");
        return jsx;
      }
      if (this.at("{")) {
        this.next();
        if (!this.at("}")) jsx.children.push(this.parseExpr());
        this.expect("}");
        continue;
      }
      if (this.at("<")) {
        const child = this.tryParseJsx();
        if (child) { jsx.children.push(child); continue; }
        this.next();
        continue;
      }
      this.next(); // JSX text token
    }
    this.diagnostics.push({
      line: lt.line, col: lt.col,
      message: "parser recovery: unclosed JSX element",
    });
    return jsx;
  }
}

export function parseJs(code: string, filename = "input.js"): JsUnit {
  const parser = new JsParser(code, filename);
  const program = parser.parseProgram();
  return {
    filename,
    language: /\.tsx?$/i.test(filename) ? "typescript" : "javascript",
    program,
    diagnostics: parser.diagnostics,
    lines: code.split(/\r?\n/),
    imports: parser.imports,
    directives: parser.directives,
    declarations: parser.declarations,
  };
}

export function walkJs(n: JsNode, visit: (n: JsNode) => void): void {
  visit(n);
  if (n.target) walkJs(n.target, visit);
  for (const a of n.args ?? []) walkJs(a, visit);
  for (const c of n.children) walkJs(c, visit);
}
function calleeName(call: JsNode): string {
  const t = call.target;
  if (!t) return "";
  if (t.kind === "id") return t.name ?? "";
  if (t.kind === "member") return t.name ?? "";
  return "";
}
function memberChain(n: JsNode | undefined): string {
  if (!n) return "";
  if (n.kind === "id") return n.name ?? "";
  if (n.kind === "member") {
    const base = memberChain(n.target);
    const prop = n.extra?.computed
      ? (n.children[0]?.value ?? n.children[0]?.name ?? "")
      : (n.name ?? "");
    return base ? `${base}.${prop}` : prop;
  }
  if (n.kind === "call") return memberChain(n.target);
  return "";
}

/* ============================ rule registry ============================ */
export type JsClassification =
  "confirmed" | "potential" | "informational" | "manual-review";

export interface JsRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; version: string;
}

const A01 = "OWASP Top 10 2021 A01 Broken Access Control";
const A02 = "OWASP Top 10 2021 A02 Cryptographic Failures";
const A03 = "OWASP Top 10 2021 A03 Injection";
const A04 = "OWASP Top 10 2021 A04 Insecure Design";
const A05 = "OWASP Top 10 2021 A05 Security Misconfiguration";
const A06 = "OWASP Top 10 2021 A06 Vulnerable and Outdated Components";
const A07 = "OWASP Top 10 2021 A07 Identification and Authentication Failures";
const A08 = "OWASP Top 10 2021 A08 Software and Data Integrity Failures";
const A09 = "OWASP Top 10 2021 A09 Security Logging and Monitoring Failures";
const A10 = "OWASP Top 10 2021 A10 SSRF";

type JsRuleRow = [string, string, Severity, string, string, string, string, string, string];
function jsRule(row: JsRuleRow): JsRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: jsLs(bn, en),
    description: jsLs(
      `${bn} — AST/taint প্রমাণসহ চিহ্নিত; নিশ্চিত বনাম সম্ভাব্য আলাদা করে দেখানো হয়।`,
      `${en} — flagged with AST/taint evidence; confirmed vs potential is distinguished.`),
    remediation: jsLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (textContent, DOMPurify, " +
      "parameterized queries, execFile argument arrays, helmet + CORS " +
      "allowlist, httpOnly/secure/sameSite cookies, jwt.verify with " +
      "algorithms allowlist) are not flagged; context in unscanned " +
      "files can still matter.",
    evidenceRequirement:
      "AST call/assignment/JSX/config node with tainted, constant or " +
      "configuration evidence at the reported line (secrets redacted).",
    version: JSTS_RULE_VERSION,
  };
}

const JS_RULE_ROWS: JsRuleRow[] = [
  // upgraded existing SRC IDs (stable)
  ["SRC-001", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "Hardcoded credential/secret", "Hardcoded credential/secret",
    "Load secrets from environment/secret manager; rotate the exposed value.",
    "Secret environment/secret manager থেকে নিন; ফাঁস হওয়া মান rotate করুন।"],
  ["SRC-002", "hardcoded-secret", "CRITICAL", "CWE-798", A07,
    "Private/cloud key material in code", "Code-এ private/cloud key",
    "Remove and rotate the key immediately; never ship key material in a bundle.",
    "Key এখনই সরিয়ে rotate করুন; bundle-এ key material কখনো পাঠাবেন না।"],
  ["SRC-013", "weak-crypto", "MEDIUM", "CWE-327", A02,
    "Weak hash algorithm (MD5/SHA-1)", "দুর্বল hash algorithm (MD5/SHA-1)",
    "Use SHA-256+ for integrity and bcrypt/Argon2 for passwords.",
    "Integrity-তে SHA-256+, password-এ bcrypt/Argon2 ব্যবহার করুন।"],
  ["SRC-020", "code-injection", "HIGH", "CWE-95", A03,
    "Unsafe dynamic evaluation (eval/Function/vm)", "Unsafe dynamic evaluation (eval/Function/vm)",
    "Remove eval-like execution; parse data with JSON.parse and explicit logic.",
    "eval-জাতীয় execution বাদ দিন; JSON.parse ও স্পষ্ট logic দিয়ে data পড়ুন।"],
  ["SRC-021", "xss", "HIGH", "CWE-79", A03,
    "Unsafe DOM HTML sink (innerHTML/document.write)", "Unsafe DOM HTML sink (innerHTML/document.write)",
    "Use textContent, or sanitize with DOMPurify before inserting HTML.",
    "textContent ব্যবহার করুন, অথবা HTML বসানোর আগে DOMPurify দিয়ে sanitize করুন।"],
  ["SRC-022", "sql-injection", "HIGH", "CWE-89", A03,
    "SQL injection via string construction", "String বানিয়ে SQL injection",
    "Use parameterized queries/placeholders; never concatenate input into SQL.",
    "Parameterized query/placeholder ব্যবহার করুন; input SQL-এ জোড়া দেবেন না।"],
  ["SRC-023", "command-injection", "HIGH", "CWE-78", A03,
    "OS command injection via shell string", "Shell string দিয়ে OS command injection",
    "Use execFile/spawn with an argument array and no shell; allowlist values.",
    "Shell ছাড়া argument array সহ execFile/spawn ব্যবহার করুন; মান allowlist করুন।"],
  ["SRC-024", "weak-crypto", "MEDIUM", "CWE-338", A02,
    "Math.random used for a security value", "Security মানে Math.random ব্যবহার",
    "Use crypto.randomBytes / crypto.getRandomValues for tokens and OTPs.",
    "Token/OTP-তে crypto.randomBytes / crypto.getRandomValues ব্যবহার করুন।"],
  ["SRC-025", "path-traversal", "HIGH", "CWE-22", A01,
    "Path traversal via user-controlled file path", "User-নিয়ন্ত্রিত ফাইলের পথ দিয়ে path traversal",
    "Resolve the path and verify containment inside the allowed directory.",
    "পথ resolve করে অনুমোদিত folder-এর ভিতরে আছে কিনা যাচাই করুন।"],
  ["SRC-026", "ssrf", "HIGH", "CWE-918", A10,
    "SSRF: server request to user-controlled URL", "SSRF: user-নিয়ন্ত্রিত URL-এ server request",
    "Allowlist hosts/schemes, block private IPs, limit redirects and timeouts.",
    "Host/scheme allowlist করুন, private IP block করুন, redirect ও timeout সীমিত রাখুন।"],
  ["SRC-027", "weak-auth", "HIGH", "CWE-347", A07,
    "JWT algorithm none / verification disabled", "JWT algorithm none / যাচাই বন্ধ",
    "Verify with a strong key and an explicit algorithms allowlist; reject alg=none.",
    "শক্তিশালী key ও স্পষ্ট algorithms allowlist দিয়ে যাচাই করুন; alg=none বাতিল করুন।"],
  ["SRC-034", "tls-verification", "MEDIUM", "CWE-295", A02,
    "TLS verification disabled (rejectUnauthorized:false)", "TLS যাচাই বন্ধ (rejectUnauthorized:false)",
    "Keep certificate verification on; pin or use a proper CA for internal services.",
    "Certificate যাচাই চালু রাখুন; internal service-এ pinning বা সঠিক CA ব্যবহার করুন।"],
  // JS/TS language + web appsec
  ["JS-101", "nosql-injection", "HIGH", "CWE-943", A03,
    "NoSQL injection (operator/$where from input)", "NoSQL injection (input থেকে operator/$where)",
    "Cast/validate input to scalars; never pass req.body objects directly into queries; disable $where.",
    "Input scalar হিসেবে cast/যাচাই করুন; req.body সরাসরি query-তে দেবেন না; $where বন্ধ রাখুন।"],
  ["JS-102", "ldap-injection", "HIGH", "CWE-90", A03,
    "LDAP injection", "LDAP injection",
    "Escape LDAP filter metacharacters or use parameterized directory APIs.",
    "LDAP filter metacharacter escape করুন বা parameterized API ব্যবহার করুন।"],
  ["JS-103", "xpath-injection", "HIGH", "CWE-643", A03,
    "XPath injection", "XPath injection",
    "Use XPath variables instead of concatenating input into expressions.",
    "Input জোড়া না দিয়ে XPath variable ব্যবহার করুন।"],
  ["JS-104", "template-injection", "HIGH", "CWE-1336", A03,
    "Server-side template injection (template from input)", "Server-side template injection (input থেকে template)",
    "Render fixed templates with data bindings; never compile user input as a template.",
    "Data binding সহ নির্দিষ্ট template render করুন; user input template হিসেবে compile করবেন না।"],
  ["JS-105", "prototype-pollution", "HIGH", "CWE-1321", A08,
    "Prototype pollution via unsafe merge/set of input", "Input-এর unsafe merge/set দিয়ে prototype pollution",
    "Block __proto__/constructor/prototype keys, use Object.create(null)/Map, or a pollution-safe merge.",
    "__proto__/constructor/prototype key block করুন, Object.create(null)/Map বা নিরাপদ merge ব্যবহার করুন।"],
  ["JS-106", "open-redirect", "MEDIUM", "CWE-601", A01,
    "Open redirect to user-controlled URL", "User-নিয়ন্ত্রিত URL-এ open redirect",
    "Allowlist redirect destinations (relative paths / known hosts).",
    "Redirect গন্তব্য allowlist করুন (relative path / জানা host)।"],
  ["JS-107", "weak-config", "HIGH", "CWE-942", A05,
    "Insecure CORS (wildcard/reflected origin with credentials)", "অনিরাপদ CORS (credentials সহ wildcard/reflected origin)",
    "Allowlist exact origins; never combine origin:* or reflected Origin with credentials:true.",
    "নির্দিষ্ট origin allowlist করুন; credentials:true-এর সাথে origin:* বা reflected Origin কখনো নয়।"],
  ["JS-108", "weak-auth", "MEDIUM", "CWE-352", A01,
    "Possible CSRF weakness (state-changing route, cookie auth, no token)", "সম্ভাব্য CSRF দুর্বলতা (state-changing route, cookie auth, token নেই)",
    "Use SameSite cookies plus anti-CSRF tokens for cookie-authenticated state-changing routes.",
    "Cookie-auth state-changing route-এ SameSite cookie ও anti-CSRF token ব্যবহার করুন।"],
  ["JS-109", "weak-config", "MEDIUM", "CWE-614", A05,
    "Insecure cookie configuration (missing httpOnly/secure/sameSite)", "অনিরাপদ cookie configuration (httpOnly/secure/sameSite নেই)",
    "Set httpOnly:true, secure:true (HTTPS), sameSite:'lax'/'strict' and a bounded maxAge.",
    "httpOnly:true, secure:true (HTTPS), sameSite:'lax'/'strict' ও সীমিত maxAge রাখুন।"],
  ["JS-110", "weak-config", "LOW", "CWE-693", A05,
    "Missing security headers middleware (helmet) — observation", "Security headers middleware (helmet) নেই — পর্যবেক্ষণ",
    "Add helmet (or equivalent headers: CSP, X-Content-Type-Options, frame protection).",
    "Helmet বা সমমানের headers যোগ করুন (CSP, X-Content-Type-Options, frame protection)।"],
  ["JS-111", "weak-auth", "MEDIUM", "CWE-613", A07,
    "Insecure session configuration", "অনিরাপদ session configuration",
    "Configure session cookie secure/httpOnly/sameSite, bounded lifetime, and a strong env-loaded secret.",
    "Session cookie secure/httpOnly/sameSite, সীমিত lifetime ও env থেকে শক্তিশালী secret রাখুন।"],
  ["JS-112", "weak-auth", "HIGH", "CWE-347", A07,
    "Weak JWT validation (decode-as-verify / no algorithms / weak secret)", "দুর্বল JWT যাচাই (decode-কে verify ধরা / algorithms নেই / দুর্বল secret)",
    "Use jwt.verify with a strong key and algorithms allowlist; never trust jwt.decode for auth.",
    "শক্তিশালী key ও algorithms allowlist সহ jwt.verify ব্যবহার করুন; auth-এ jwt.decode বিশ্বাস করবেন না।"],
  ["JS-113", "insecure-storage", "MEDIUM", "CWE-922", A04,
    "Auth token stored in localStorage/sessionStorage", "localStorage/sessionStorage-এ auth token সংরক্ষণ",
    "Prefer httpOnly secure cookies for session tokens; localStorage tokens are XSS-readable.",
    "Session token-এ httpOnly secure cookie ভালো; localStorage token XSS দিয়ে পড়া যায়।"],
  ["JS-114", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Route handler without visible authorization check — potential", "দৃশ্যমান authorization check ছাড়া route handler — সম্ভাব্য",
    "Add authentication/authorization middleware or an explicit session/role check in the handler.",
    "Authentication/authorization middleware অথবা handler-এ স্পষ্ট session/role check যোগ করুন।"],
  ["JS-115", "info-exposure", "MEDIUM", "CWE-532", A09,
    "Sensitive data in logs", "Log-এ sensitive data",
    "Never log passwords/tokens/PII; redact before logging.",
    "Password/token/PII কখনো log করবেন না; log-এর আগে redact করুন।"],
  ["JS-116", "weak-auth", "HIGH", "CWE-256", A07,
    "Plaintext password comparison/storage or fast password hash", "Plaintext password তুলনা/সংরক্ষণ বা fast password hash",
    "Hash passwords with bcrypt/Argon2 and compare with the library verify function.",
    "Bcrypt/Argon2 দিয়ে password hash করুন, library-র verify দিয়ে তুলনা করুন।"],
  ["JS-117", "weak-crypto", "HIGH", "CWE-321", A02,
    "Hardcoded cryptographic key/IV", "Hardcoded cryptographic key/IV",
    "Load keys from env/KMS; generate a random IV per message.",
    "Key env/KMS থেকে নিন; প্রতি message-এ random IV বানান।"],
  ["JS-118", "weak-crypto", "HIGH", "CWE-327", A02,
    "Weak cipher (DES/RC4/ECB) or deprecated createCipher", "দুর্বল cipher (DES/RC4/ECB) বা deprecated createCipher",
    "Use AES-256-GCM (createCipheriv) with random IV and authenticated tags.",
    "Random IV ও authenticated tag সহ AES-256-GCM (createCipheriv) ব্যবহার করুন।"],
  ["JS-119", "command-injection", "HIGH", "CWE-78", A03,
    "child_process with shell:true / unsafe spawn", "shell:true সহ child_process / unsafe spawn",
    "Spawn without a shell using an argument array; allowlist the program and arguments.",
    "Argument array দিয়ে shell ছাড়া spawn করুন; program ও argument allowlist করুন।"],
  ["JS-120", "insecure-storage", "MEDIUM", "CWE-377", A05,
    "Insecure temporary file handling", "অনিরাপদ temporary ফাইল ব্যবহার",
    "Use fs.mkdtemp in a private directory with restrictive permissions; avoid predictable /tmp names.",
    "Private folder-এ restrictive permission সহ fs.mkdtemp ব্যবহার করুন; অনুমানযোগ্য /tmp নাম এড়ান।"],
  ["JS-121", "unsafe-deserialization", "HIGH", "CWE-502", A08,
    "Unsafe deserialization (node-serialize / unsafe yaml.load)", "Unsafe deserialization (node-serialize / unsafe yaml.load)",
    "Use JSON.parse or yaml.load with a safe schema; never unserialize untrusted data.",
    "JSON.parse বা safe schema সহ yaml.load ব্যবহার করুন; অবিশ্বস্ত data unserialize করবেন না।"],
  ["JS-122", "weak-config", "HIGH", "CWE-346", A05,
    "postMessage without origin validation / wildcard targetOrigin", "Origin যাচাই ছাড়া postMessage / wildcard targetOrigin",
    "Validate event.origin against an allowlist; post with an exact targetOrigin, never '*'.",
    "Event.origin allowlist দিয়ে যাচাই করুন; নির্দিষ্ট targetOrigin-এ post করুন, '*' কখনো নয়।"],
  ["JS-123", "xss", "HIGH", "CWE-79", A03,
    "javascript:/data: URL navigation or href from input", "javascript:/data: URL navigation বা input থেকে href",
    "Allowlist http/https (and relative) URLs; reject javascript:/data: schemes from input.",
    "http/https (ও relative) URL allowlist করুন; input-এর javascript:/data: scheme বাতিল করুন।"],
  ["JS-124", "weak-config", "MEDIUM", "CWE-1021", A05,
    "iframe without sandbox / unsafe sandbox combination", "Sandbox ছাড়া iframe / অনিরাপদ sandbox combination",
    "Add a restrictive sandbox attribute; avoid allow-scripts + allow-same-origin together for untrusted content.",
    "Restrictive sandbox attribute দিন; অবিশ্বস্ত content-এ allow-scripts + allow-same-origin একসাথে এড়ান।"],
  ["JS-125", "hardcoded-secret", "HIGH", "CWE-798", A05,
    "Secret exposed via public env var (NEXT_PUBLIC_/VITE_/REACT_APP_)", "Public env var দিয়ে secret উন্মুক্ত (NEXT_PUBLIC_/VITE_/REACT_APP_)",
    "Public-prefixed env vars ship to the browser; keep secrets server-only without the public prefix.",
    "Public prefix-এর env var browser-এ যায়; secret server-only রাখুন, public prefix ছাড়া।"],
  ["JS-126", "weak-config", "MEDIUM", "CWE-319", A02,
    "Cleartext HTTP communication", "Cleartext HTTP যোগাযোগ",
    "Use https:// for external communication and API endpoints.",
    "বাইরের যোগাযোগ ও API endpoint-এ https:// ব্যবহার করুন।"],
  ["JS-127", "info-exposure", "MEDIUM", "CWE-209", A05,
    "Error/stack information leaked to client", "Client-এর কাছে error/stack তথ্য ফাঁস",
    "Return generic errors to clients; log details server-side only.",
    "Client-কে generic error দিন; বিস্তারিত শুধু server-side log করুন।"],
  ["JS-128", "weak-config", "LOW", "CWE-770", A05,
    "Request body parser without size limit — observation", "Size limit ছাড়া request body parser — পর্যবেক্ষণ",
    "Set a body limit (express.json({ limit: '100kb' })) appropriate to the API.",
    "API অনুযায়ী body limit রাখুন (express.json({ limit: '100kb' }))।"],
  ["JS-129", "weak-config", "LOW", "CWE-799", A04,
    "No rate limiting visible on auth/API routes — observation", "Auth/API route-এ rate limiting দেখা যাচ্ছে না — পর্যবেক্ষণ",
    "Add rate limiting (e.g. express-rate-limit) on login and sensitive API routes.",
    "Login ও sensitive API route-এ rate limiting যোগ করুন (যেমন express-rate-limit)।"],
  ["JS-130", "path-traversal", "HIGH", "CWE-73", A01,
    "User-controlled file write/delete path", "User-নিয়ন্ত্রিত ফাইল write/delete পথ",
    "Resolve and containment-check paths before writing/deleting; use generated names.",
    "Write/delete-এর আগে পথ resolve ও containment যাচাই করুন; generated নাম ব্যবহার করুন।"],
  ["JS-131", "weak-config", "MEDIUM", "CWE-1333", A04,
    "RegExp constructed from user input (ReDoS/injection)", "User input দিয়ে RegExp বানানো (ReDoS/injection)",
    "Avoid compiling user input as a regex; escape it and bound input length.",
    "User input regex হিসেবে compile করা এড়ান; escape করুন, input দৈর্ঘ্য সীমিত রাখুন।"],
  ["JS-132", "info-exposure", "MEDIUM", "CWE-598", A04,
    "Sensitive data in URL query string", "URL query string-এ sensitive data",
    "Send secrets/tokens in headers or POST bodies, never in URLs (logs/history leak them).",
    "Secret/token header বা POST body-তে পাঠান, URL-এ কখনো নয় (log/history-তে ফাঁস হয়)।"],
  // framework-specific (context-detected, individually tested)
  ["FW-201", "xss", "HIGH", "CWE-79", A03,
    "React dangerouslySetInnerHTML with tainted data", "Tainted data সহ React dangerouslySetInnerHTML",
    "Render text normally, or sanitize with DOMPurify before __html.",
    "সাধারণ text render করুন, অথবা __html-এর আগে DOMPurify দিয়ে sanitize করুন।"],
  ["FW-202", "xss", "HIGH", "CWE-79", A03,
    "React unsafe href/src URL from input", "Input থেকে React unsafe href/src URL",
    "Validate URLs against http/https allowlist before rendering href/src.",
    "Href/src render-এর আগে http/https allowlist দিয়ে URL যাচাই করুন।"],
  ["FW-203", "weak-auth", "LOW", "CWE-862", A01,
    "Client-side-only authorization assumption — observation", "শুধু client-side authorization ধারণা — পর্যবেক্ষণ",
    "Enforce authorization on the server/API; hiding UI is not access control.",
    "Server/API-তে authorization প্রয়োগ করুন; UI লুকানো access control নয়।"],
  ["FW-204", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Next.js Server Action without visible auth check — potential", "দৃশ্যমান auth check ছাড়া Next.js Server Action — সম্ভাব্য",
    "Authenticate and authorize inside every Server Action; they are public POST endpoints.",
    "প্রতিটা Server Action-এর ভিতরে authenticate ও authorize করুন; এগুলো public POST endpoint।"],
  ["FW-205", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Next.js API route without visible auth/validation — potential", "দৃশ্যমান auth/validation ছাড়া Next.js API route — সম্ভাব্য",
    "Validate input and check session/authorization in the route handler.",
    "Route handler-এ input যাচাই ও session/authorization check করুন।"],
  ["FW-206", "weak-auth", "LOW", "CWE-862", A01,
    "Next.js middleware matcher may miss protected routes — observation", "Next.js middleware matcher protected route বাদ দিতে পারে — পর্যবেক্ষণ",
    "Ensure the matcher covers all protected paths, and still authorize in handlers (defense in depth).",
    "Matcher সব protected path ধরছে কিনা নিশ্চিত করুন, handler-এও authorize করুন।"],
  ["FW-207", "open-redirect", "MEDIUM", "CWE-601", A01,
    "Next.js redirect to user-controlled URL", "User-নিয়ন্ত্রিত URL-এ Next.js redirect",
    "Allowlist redirect destinations before calling redirect()/NextResponse.redirect.",
    "Redirect()/NextResponse.redirect-এর আগে গন্তব্য allowlist করুন।"],
  ["FW-208", "info-exposure", "MEDIUM", "CWE-524", A04,
    "Next.js cache isolation risk (authenticated response force-cached)", "Next.js cache isolation ঝুঁকি (authenticated response force-cache)",
    "Do not force-cache authenticated/per-user responses; use no-store for private data.",
    "Authenticated/per-user response force-cache করবেন না; private data-তে no-store ব্যবহার করুন।"],
  ["FW-209", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Express routes registered before auth middleware — potential", "Auth middleware-এর আগে Express route নিবন্ধিত — সম্ভাব্য",
    "Register authentication middleware before protected routes, or guard each route.",
    "Protected route-এর আগে authentication middleware বসান, অথবা প্রতি route guard করুন।"],
  ["FW-210", "xss", "HIGH", "CWE-79", A03,
    "Vue v-html with tainted data", "Tainted data সহ Vue v-html",
    "Use text interpolation {{ }} or sanitize with DOMPurify before v-html.",
    "Text interpolation {{ }} ব্যবহার করুন অথবা v-html-এর আগে DOMPurify দিয়ে sanitize করুন।"],
  ["FW-211", "xss", "HIGH", "CWE-79", A03,
    "Vue unsafe href/src binding from input", "Input থেকে Vue unsafe href/src binding",
    "Validate bound URLs against an http/https allowlist.",
    "Bound URL http/https allowlist দিয়ে যাচাই করুন।"],
  ["FW-212", "xss", "HIGH", "CWE-79", A03,
    "Angular sanitizer bypass (bypassSecurityTrust*)", "Angular sanitizer bypass (bypassSecurityTrust*)",
    "Avoid bypassSecurityTrust*; let Angular sanitize, or sanitize with DOMPurify first.",
    "BypassSecurityTrust* এড়ান; Angular-কে sanitize করতে দিন, অথবা আগে DOMPurify ব্যবহার করুন।"],
  ["FW-213", "xss", "HIGH", "CWE-79", A03,
    "Angular [innerHTML] binding of unsanitized data", "Unsanitized data-র Angular [innerHTML] binding",
    "Use text interpolation, or bind only DOMPurify-sanitized HTML.",
    "Text interpolation ব্যবহার করুন, অথবা শুধু DOMPurify-sanitized HTML bind করুন।"],
  ["FW-214", "weak-auth", "MEDIUM", "CWE-862", A01,
    "NestJS controller without guard — potential", "Guard ছাড়া NestJS controller — সম্ভাব্য",
    "Protect controllers/handlers with @UseGuards(AuthGuard) or a global guard.",
    "@UseGuards(AuthGuard) বা global guard দিয়ে controller/handler রক্ষা করুন।"],
  ["FW-215", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Fastify/Koa route without visible auth hook — potential", "দৃশ্যমান auth hook ছাড়া Fastify/Koa route — সম্ভাব্য",
    "Add an authentication hook/middleware (preHandler/onRequest) for protected routes.",
    "Protected route-এ authentication hook/middleware (preHandler/onRequest) যোগ করুন।"],
  // dependencies
  ["JS-301", "dependency", "MEDIUM", "CWE-1104", A06,
    "Dynamic/unpinned dependency version", "Dynamic/unpinned dependency version",
    "Pin versions and commit the lockfile; avoid *, latest and open ranges.",
    "Version pin করে lockfile commit করুন; *, latest ও open range এড়ান।"],
  ["JS-302", "dependency", "MEDIUM", "CWE-506", A08,
    "Install script in package.json (pre/postinstall) — observation", "package.json-এ install script (pre/postinstall) — পর্যবেক্ষণ",
    "Review install scripts; they execute on every install. Prefer none, or pin and audit them.",
    "Install script যাচাই করুন; প্রতিবার install-এ চলে। না রাখাই ভালো, রাখলে pin ও audit করুন।"],
  ["JS-303", "dependency", "LOW", "CWE-1104", A06,
    "Lockfile inconsistency (manifest vs lockfile)", "Lockfile অসঙ্গতি (manifest বনাম lockfile)",
    "Regenerate and commit the lockfile so manifest and lockfile agree.",
    "Lockfile আবার বানিয়ে commit করুন যাতে manifest ও lockfile মিলে।"],
  ["JS-304", "dependency", "HIGH", "CWE-1104", A06,
    "Known-vulnerable dependency (imported intel)", "পরিচিত দুর্বল dependency (imported intel)",
    "Upgrade to a fixed version named in the advisory.",
    "Advisory-তে বলা fixed version-এ upgrade করুন।"],
  ["JS-305", "dependency", "MEDIUM", "CWE-1357", A08,
    "Possible typosquat / dependency-confusion indicator — potential", "সম্ভাব্য typosquat / dependency-confusion চিহ্ন — সম্ভাব্য",
    "Verify the package name/scope and registry; internal packages must resolve from your private registry.",
    "Package নাম/scope ও registry যাচাই করুন; internal package private registry থেকে আসতে হবে।"],
  ["JS-306", "dependency", "MEDIUM", "CWE-829", A08,
    "Risky dependency source (git/http/file URL)", "ঝুঁকিপূর্ণ dependency source (git/http/file URL)",
    "Depend on pinned registry versions with integrity hashes instead of URLs/local paths.",
    "URL/local path-এর বদলে integrity hash সহ pinned registry version ব্যবহার করুন।"],
  ["JS-307", "dependency", "LOW", "CWE-1104", A06,
    "Deprecated dependency (imported intel)", "Deprecated dependency (imported intel)",
    "Replace the deprecated package with a maintained alternative.",
    "Deprecated package বদলে maintained বিকল্প নিন।"],
];

export const JSTS_RULES: JsRuleMeta[] = JS_RULE_ROWS.map(jsRule);
export const JSTS_RULE_MAP = new Map(JSTS_RULES.map((r) => [r.id, r]));

export interface JsIntelEntry {
  name: string; affected: string; id: string; severity?: Severity;
  source?: string; dataset?: string; updatedAt?: string;
  deprecated?: boolean;
}
export interface JsCustomRule {
  id: string;
  /** Declarative only — matched against AST call names. No code runs. */
  sinkMethod?: string;
  stringContains?: string;
  severity?: Severity;
  message?: string;
}
export interface JsOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: JsCustomRule[];
  intelEntries?: JsIntelEntry[];
  datasetFreshness?: string;
  shouldCancel?: () => boolean;
  maxFiles?: number;
  /** finding ids (ruleId|file|line) suppressed with justification */
  suppressions?: { key: string; justification: string }[];
}

/* ============================ analysis helpers ============================ */
const SECRET_NAME =
  /(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|credential)/i;
const PLACEHOLDER =
  /^(example|changeme|placeholder|test|dummy|sample|your[-_ ]|xxx+|\*+|null|none|empty|redacted)/i;
const SANITIZERS = new Set([
  "sanitize", "sanitizeHtml", "escape", "escapeHtml", "encodeURIComponent",
  "encodeURI", "Number", "parseInt", "parseFloat", "Boolean", "isValid",
  "validate", "assertValid", "clean", "purify",
]);
const SOURCE_MEMBER =
  /(^|\.)(req|request)\.(body|query|params|headers|cookies|url|path|hostname|ip)$|(^|\.)(ctx|context)\.(request|query|params|body|headers|cookies)$|location\.(search|hash|href|pathname)$|document\.(referrer|URL|cookie|documentURI)$/;
interface Binding { tainted: boolean; constStr?: string; fromFetch?: boolean }
type Scope = Map<string, Binding>;

interface Summary { paramToReturn: boolean[]; returnsTainted: boolean }

function collectFunctions(units: JsUnit[]): Map<string, JsNode> {
  const fns = new Map<string, JsNode>();
  for (const unit of units) {
    walkJs(unit.program, (n) => {
      if ((n.kind === "func" || n.kind === "method") && n.name) {
        if (!fns.has(n.name)) fns.set(n.name, n);
      }
      if (n.kind === "decl" && n.name) {
        const init = n.children[1];
        if (init && init.kind === "func") fns.set(n.name, init);
      }
    });
  }
  return fns;
}
function summariesOf(units: JsUnit[]): Map<string, Summary> {
  const out = new Map<string, Summary>();
  for (const [name, fn] of collectFunctions(units)) {
    const params = (fn.args ?? []).map((p) => p.name ?? "");
    const paramToReturn = params.map(() => false);
    let returnsTainted = false;
    const visit = (n: JsNode, nested: boolean) => {
      if (n !== fn && (n.kind === "func" || n.kind === "method") && nested) return;
      if (n.kind === "return" || (fn.extra?.arrow && n === fn.children[0])) {
        const expr = n.kind === "return" ? n.children[0] : n;
        if (expr) {
          walkJs(expr, (m) => {
            if (m.kind === "id" && m.name) {
              const idx = params.indexOf(m.name);
              if (idx >= 0) paramToReturn[idx] = true;
            }
            if (m.kind === "member" && SOURCE_MEMBER.test(memberChain(m))) {
              returnsTainted = true;
            }
          });
        }
      }
      if (n.target) visit(n.target, true);
      for (const a of n.args ?? []) visit(a, true);
      for (const c of n.children) visit(c, true);
    };
    visit(fn, false);
    out.set(name, { paramToReturn, returnsTainted });
  }
  return out;
}

interface UnitCtx {
  imports: Set<string>;
  server: boolean; react: boolean; next: boolean; express: boolean;
  vue: boolean; angular: boolean; nest: boolean; fastify: boolean;
  koa: boolean; useServer: boolean; isRouteFile: boolean;
  isMiddleware: boolean;
}
function unitContext(unit: JsUnit): UnitCtx {
  const imports = new Set(unit.imports);
  const has = (re: RegExp) => [...imports].some((i) => re.test(i));
  const file = unit.filename.replace(/\\/g, "/");
  return {
    imports,
    server: has(/^(express|next|fastify|koa|@nestjs|http|https|fs|child_process|node:)/) ||
      /(^|\/)(api|server)\//.test(file) || /route\.[tj]sx?$/.test(file),
    react: has(/^react/) || /\.jsx$|\.tsx$/.test(file),
    next: has(/^next/) || /(^|\/)(app|pages)\//.test(file),
    express: has(/^express/),
    vue: has(/^vue/) || /\.vue$/.test(file),
    angular: has(/^@angular/),
    nest: has(/^@nestjs/),
    fastify: has(/^fastify/),
    koa: has(/^(koa|@koa)/),
    useServer: unit.directives.includes("use server"),
    isRouteFile: /\/route\.[tj]sx?$/.test(file) || /pages\/api\//.test(file),
    isMiddleware: /middleware\.[tj]sx?$/.test(file),
  };
}
function bodyIdentifiers(fn: JsNode): Set<string> {
  const ids = new Set<string>();
  walkJs(fn, (n) => {
    if (n.kind === "id" && n.name) ids.add(n.name);
    if (n.kind === "member" && n.name) ids.add(n.name);
    if (n.kind === "call") ids.add(calleeName(n));
  });
  return ids;
}
const AUTH_ID = /^(auth|authenticate|authorize|requireAuth|requireLogin|ensureAuth|isAuthenticated|getServerSession|getSession|verifyToken|checkAuth|guard|session|currentUser|requireUser|withAuth|protect)$/i;
function hasAuthCheck(fn: JsNode): boolean {
  for (const id of bodyIdentifiers(fn)) if (AUTH_ID.test(id)) return true;
  return false;
}
function hasValidation(fn: JsNode): boolean {
  for (const id of bodyIdentifiers(fn)) {
    if (/^(parse|safeParse|validate|zod|schema|isValid|assertValid)$/i.test(id)) return true;
  }
  return false;
}

class JsAnalyzer {
  specs: FindingSpec[] = [];
  private unit: JsUnit;
  private options: JsOptions;
  private summaries: Map<string, Summary>;
  private ctx: UnitCtx;
  private emitted = new Set<string>();
  private scopes: Scope[] = [new Map()];
  private validated: Set<string>[] = [new Set()];
  private routes: { node: JsNode; method: string; path: string; guarded: boolean }[] = [];
  private expressAppNode: JsNode | null = null;
  private usesHelmet = false;
  private usesCsrf = false;
  private usesSession = false;
  private usesRateLimit = false;
  private corsCredentialHeader = false;
  private corsWildcardHeader: JsNode | null = null;
  constructor(unit: JsUnit, options: JsOptions,
    summaries: Map<string, Summary>) {
    this.unit = unit; this.options = options;
    this.summaries = summaries; this.ctx = unitContext(unit);
    this.usesHelmet = [...this.ctx.imports].some((i) => /helmet/.test(i));
    this.usesCsrf = [...this.ctx.imports].some((i) => /csrf/i.test(i));
    this.usesRateLimit = [...this.ctx.imports].some((i) => /rate-limit|ratelimit/i.test(i));
  }
  emit(ruleId: string, node: { line: number; col: number },
    classification: JsClassification, confidence: number,
    severity?: Severity, note?: string): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly?.length &&
        !this.options.enabledOnly.includes(ruleId)) return;
    const meta = JSTS_RULE_MAP.get(ruleId);
    if (!meta) return;
    const key = `${ruleId}|${node.line}|${node.col}`;
    if (this.emitted.has(key)) return;
    this.emitted.add(key);
    const evidence = redact(
      (this.unit.lines[node.line - 1] ?? "").trim()).slice(0, 300);
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence,
      language: this.unit.language,
      analyzerVersion: JSTS_ANALYZER_VERSION,
      referenceValue: this.unit.filename,
      line: node.line, column: node.col,
      evidence: note ? `${evidence} [${note}]` : evidence,
      explanation: jsLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}; ${meta.owasp}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}; ${meta.owasp}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }
  private lookup(name: string): Binding | undefined {
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const b = this.scopes[i].get(name);
      if (b) return b;
    }
    return undefined;
  }
  private bind(name: string, binding: Binding): void {
    if (name) this.scopes[this.scopes.length - 1].set(name, binding);
  }
  private isValidated(name: string): boolean {
    return this.validated.some((s) => s.has(name));
  }

  constStr(n: JsNode | undefined): string | undefined {
    if (!n) return undefined;
    if (n.kind === "lit" && n.extra?.str) return n.value;
    if (n.kind === "template" && !(n.vars?.length)) {
      return (n.value ?? "").replace(/\$\{[^}]*\}/g, "");
    }
    if (n.kind === "id" && n.name) return this.lookup(n.name)?.constStr;
    if (n.kind === "binary" && n.value === "+") {
      const a = this.constStr(n.children[0]);
      const b = this.constStr(n.children[1]);
      if (a !== undefined && b !== undefined) return a + b;
    }
    if (n.kind === "assert") return this.constStr(n.children[0]);
    return undefined;
  }
  /** String shape with interpolation markers, for SQL/template checks. */
  stringShape(n: JsNode | undefined): string | undefined {
    if (!n) return undefined;
    const c = this.constStr(n);
    if (c !== undefined) return c;
    if (n.kind === "template") return n.value;
    if (n.kind === "binary" && n.value === "+") {
      const a = this.stringShape(n.children[0]) ?? "?";
      const b = this.stringShape(n.children[1]) ?? "?";
      return a + b;
    }
    return undefined;
  }
  isBuiltString(n: JsNode | undefined): boolean {
    if (!n) return false;
    if (n.kind === "template") return (n.vars?.length ?? 0) > 0;
    if (n.kind === "binary" && n.value === "+") return true;
    if (n.kind === "id" && n.name) {
      const b = this.lookup(n.name);
      return !!b?.tainted;
    }
    return false;
  }
  tainted(n: JsNode | undefined): boolean {
    if (!n) return false;
    switch (n.kind) {
      case "id": {
        if (!n.name) return false;
        if (this.isValidated(n.name)) return false;
        return !!this.lookup(n.name)?.tainted;
      }
      case "member": {
        const chain = memberChain(n);
        if (SOURCE_MEMBER.test(chain)) return true;
        if (/^(localStorage|sessionStorage)$/.test(chain)) return false;
        if (n.target?.kind === "call") {
          const cn = calleeName(n.target);
          if (cn === "getElementById" || cn === "querySelector") {
            return n.name === "value";
          }
          if (this.tainted(n.target)) return true;
        }
        if (n.target && this.tainted(n.target)) return true;
        if (n.extra?.computed && this.tainted(n.children[0])) return true;
        return false;
      }
      case "call": {
        const name = calleeName(n);
        const chain = memberChain(n.target);
        if (SANITIZERS.has(name) || /sanitize|escape|purify/i.test(name)) return false;
        if (chain === "DOMPurify.sanitize") return false;
        if (name === "parse" && /schema|zod/i.test(chain)) return false;
        if (name === "safeParse") return false;
        if (["get", "getItem"].includes(name) &&
            /searchParams|headers|cookies|localStorage|sessionStorage|URLSearchParams/.test(chain)) {
          return true;
        }
        if (name === "json" || name === "text") {
          // response body of a fetch/axios call
          const recv = n.target?.target;
          if (recv && (this.tainted(recv) ||
              (recv.kind === "id" && this.lookup(recv.name ?? "")?.fromFetch))) {
            return true;
          }
        }
        const summary = this.summaries.get(name);
        if (summary) {
          if (summary.returnsTainted) return true;
          return (n.args ?? []).some((a, i) =>
            summary.paramToReturn[i] && this.tainted(a));
        }
        // unknown call: taint flows through arguments (conservative),
        // except known pure constructors
        if (["String", "JSON.stringify", "encodeURIComponent"].includes(chain)) {
          return chain === "String" && this.tainted(n.args?.[0]);
        }
        return (n.args ?? []).some((a) => this.tainted(a)) ||
          (!!n.target && n.target.kind === "member" && this.tainted(n.target));
      }
      case "template":
        if (/\$\{[^}]*\b(req|request)\.(body|query|params|headers|cookies)\b/.test(n.value ?? "") ||
            /\$\{[^}]*\b(location\.(search|hash|href)|document\.(referrer|cookie))\b/.test(n.value ?? "")) {
          return true;
        }
        return (n.vars ?? []).some((v) =>
          !this.isValidated(v) && !!this.lookup(v)?.tainted);
      case "binary": case "cond": case "seq":
        return n.children.some((c) => this.tainted(c));
      case "unary": case "assert": case "spread": case "await":
        return this.tainted(n.children[0]);
      case "assign":
        return this.tainted(n.children[0]);
      case "object":
        return (n.props ?? []).some((p) => this.tainted(p.node ?? undefined));
      case "array":
        return n.children.some((c) => this.tainted(c));
      case "tagged":
        return this.tainted(n.args?.[0]);
      default:
        return false;
    }
  }
  private fromFetch(n: JsNode | undefined): boolean {
    if (!n) return false;
    if (n.kind === "unary" && n.value === "await") return this.fromFetch(n.children[0]);
    if (n.kind === "call") {
      const chain = memberChain(n.target);
      return chain === "fetch" || /^axios(\.|$)/.test(chain);
    }
    return false;
  }

  analyze(): FindingSpec[] {
    // key-material line scan (SRC-002)
    this.unit.lines.forEach((line, idx) => {
      if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/.test(line)) {
        this.emit("SRC-002", { line: idx + 1, col: 1 }, "confirmed", 95);
      }
    });
    this.process(this.unit.program);
    this.unitLevelChecks();
    // declarative custom rules (no code execution)
    for (const rule of this.options.customRules ?? []) {
      walkJs(this.unit.program, (n) => {
        if (rule.sinkMethod && n.kind === "call" &&
            calleeName(n) === rule.sinkMethod) {
          this.specs.push(this.customSpec(rule, n));
        } else if (rule.stringContains &&
            (n.kind === "lit" || n.kind === "template") &&
            (n.value ?? "").includes(rule.stringContains)) {
          this.specs.push(this.customSpec(rule, n));
        }
      });
    }
    const suppressions = new Map(
      (this.options.suppressions ?? [])
        .filter((s) => s.justification?.trim())
        .map((s) => [s.key, s.justification]));
    return this.specs.filter((s) =>
      !suppressions.has(`${s.ruleId}|${s.referenceValue}|${s.line}`));
  }
  private customSpec(rule: JsCustomRule, n: JsNode): FindingSpec {
    return {
      id: rule.id, ruleId: rule.id, category: "custom",
      severity: rule.severity ?? "MEDIUM", confidence: 70,
      language: this.unit.language,
      analyzerVersion: JSTS_ANALYZER_VERSION,
      referenceValue: this.unit.filename, line: n.line, column: n.col,
      evidence: redact((this.unit.lines[n.line - 1] ?? "").trim()).slice(0, 300),
      explanation: jsLs(
        rule.message ?? "Custom declarative rule matched.",
        rule.message ?? "Custom declarative rule matched."),
      remediation: jsLs("নিজের rule অনুযায়ী ঠিক করুন।", "Fix per your custom rule."),
      verification: "POTENTIAL", cwe: "CWE-0",
    };
  }

  private bindPattern(pat: JsNode, init: JsNode | undefined): void {
    const taint = this.tainted(init);
    const cstr = this.constStr(init);
    const fetchy = this.fromFetch(init);
    const walkPat = (p: JsNode, t: boolean) => {
      if (p.kind === "id" && p.name) {
        this.bind(p.name, { tainted: t, constStr: cstr, fromFetch: fetchy });
      } else if (p.kind === "default") {
        walkPat(p.children[0], t);
      } else {
        for (const prop of p.props ?? []) {
          if (prop.node) walkPat(prop.node, t);
        }
        for (const c of p.children) {
          if (c.kind !== "id" || p.kind === "arrpattern") walkPat(c, t);
        }
      }
    };
    walkPat(pat, taint);
  }
  private processFunction(fn: JsNode): void {
    this.scopes.push(new Map());
    this.validated.push(new Set());
    for (const param of fn.args ?? []) {
      const pat = param.children[0];
      if (pat) {
        // handler params named req/request/ctx/event are sources via
        // member-chain rules; other params start untainted.
        this.bindPattern(pat, undefined);
      }
      if (param.children[1]) this.process(param.children[1]);
    }
    // containment/allowlist validation inside this function
    walkJs(fn, (n) => {
      if (n.kind === "call" && calleeName(n) === "startsWith") {
        const recv = n.target?.target;
        if (recv?.kind === "id" && recv.name) {
          this.validated[this.validated.length - 1].add(recv.name);
        }
      }
      if (n.kind === "call" && calleeName(n) === "includes") {
        const arg = n.args?.[0];
        if (arg?.kind === "id" && arg.name) {
          this.validated[this.validated.length - 1].add(arg.name);
        }
      }
    });
    for (const child of fn.children) this.process(child);
    this.scopes.pop();
    this.validated.pop();
  }
  process(n: JsNode | undefined): void {
    if (!n) return;
    switch (n.kind) {
      case "func": case "method":
        this.checkFunctionContext(n);
        this.processFunction(n);
        return;
      case "var":
        for (const decl of n.children) {
          const init = decl.children[1];
          if (init) this.process(init);
          this.bindPattern(decl.children[0], init);
          this.checkDeclaration(decl, init);
        }
        return;
      case "class": {
        if (n.target) this.process(n.target);
        this.checkNestClass(n);
        for (const child of n.children) this.process(child);
        return;
      }
      case "property": {
        for (const child of n.children) this.process(child);
        const init = n.children.find((c) => c.kind !== "decorator");
        if (n.name && SECRET_NAME.test(n.name)) {
          const v = this.constStr(init);
          if (v && v.length >= 6 && !PLACEHOLDER.test(v)) {
            this.emit("SRC-001", n, "confirmed", 80);
          }
        }
        return;
      }
      case "export": {
        for (const child of n.children) {
          this.checkExportedHandler(n, child);
          this.process(child);
        }
        return;
      }
      case "call":
        if (n.target) this.process(n.target);
        for (const a of n.args ?? []) this.process(a);
        this.checkCall(n);
        return;
      case "assign": {
        this.process(n.children[0]);
        this.checkAssign(n);
        const target = n.target;
        if (target?.kind === "id" && target.name) {
          this.bind(target.name, {
            tainted: this.tainted(n.children[0]),
            constStr: this.constStr(n.children[0]),
            fromFetch: this.fromFetch(n.children[0]),
          });
        }
        if (target) this.process(target);
        return;
      }
      case "jsx":
        for (const c of n.children) this.process(c);
        this.checkJsx(n);
        return;
      case "object":
        for (const c of n.children) this.process(c);
        this.checkObject(n);
        return;
      case "member":
        if (n.target) this.process(n.target);
        for (const c of n.children) this.process(c);
        this.checkMember(n);
        return;
      case "lit": case "template":
        this.checkLiteral(n);
        return;
      case "binary":
        for (const c of n.children) this.process(c);
        this.checkBinary(n);
        return;
      case "new":
        if (n.target) this.process(n.target);
        for (const a of n.args ?? []) this.process(a);
        this.checkNew(n);
        return;
      case "tagged":
        if (n.target) this.process(n.target);
        for (const a of n.args ?? []) this.process(a);
        this.checkTagged(n);
        return;
      default:
        if (n.target) this.process(n.target);
        for (const a of n.args ?? []) this.process(a);
        for (const c of n.children) this.process(c);
        return;
    }
  }
  private checkDeclaration(decl: JsNode, init: JsNode | undefined): void {
    const name = decl.name ?? "";
    if (!init) return;
    const v = this.constStr(init);
    if (name && SECRET_NAME.test(name) && v && v.length >= 6 &&
        !PLACEHOLDER.test(v)) {
      this.emit("SRC-001", decl, "confirmed", 80);
    }
    if (name && /(key|iv)$/i.test(name) && v && v.length >= 16 &&
        !PLACEHOLDER.test(v) && !/^(https?:|\/)/.test(v)) {
      this.emit("JS-117", decl, "potential", 70);
    }
    let hasMathRandom = false;
    walkJs(init, (m) => {
      if (m.kind === "call" && memberChain(m.target) === "Math.random") {
        hasMathRandom = true;
      }
    });
    if (hasMathRandom && /(token|password|secret|otp|session|nonce|code)/i.test(name)) {
      this.emit("SRC-024", decl, "confirmed", 75);
    }
    // SQL string built into a query-named variable
    const shape = this.stringShape(init);
    if (shape && /\b(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b/i.test(shape) &&
        this.isBuiltString(init) && this.tainted(init)) {
      this.emit("SRC-022", decl, "potential", 70);
    }
    if (name && /^(app|server)$/.test(name) && init.kind === "call" &&
        calleeName(init) === "express") {
      this.expressAppNode = decl;
    }
  }
  private checkFunctionContext(fn: JsNode): void {
    // 'use server' inside function body (Next.js Server Action)
    const first = fn.children[0]?.children?.[0];
    const inlineUseServer = first?.kind === "directive" &&
      first.value === "use server";
    if ((this.ctx.useServer || inlineUseServer) && fn.name &&
        !hasAuthCheck(fn)) {
      this.emit("FW-204", fn, "potential", 65);
    }
  }
  private checkExportedHandler(exp: JsNode, child: JsNode): void {
    if (!this.ctx.next) return;
    const name = child.name ?? "";
    if (this.ctx.isRouteFile &&
        ["GET", "POST", "PUT", "PATCH", "DELETE"].includes(name) &&
        (child.kind === "func" || child.kind === "method")) {
      if (!hasAuthCheck(child) && !hasValidation(child)) {
        this.emit("FW-205", child, "potential", 60);
      }
    }
    if (this.ctx.useServer && child.kind === "func" && name &&
        !hasAuthCheck(child)) {
      this.emit("FW-204", child, "potential", 65);
    }
    void exp;
  }
  private checkNestClass(cls: JsNode): void {
    if (!this.ctx.nest) return;
    const decNames: string[] = [];
    walkJs(cls, (n) => {
      if (n.kind === "decorator" && n.name) decNames.push(n.name);
    });
    const isController = decNames.includes("Controller");
    const hasRoute = decNames.some((d) =>
      ["Get", "Post", "Put", "Patch", "Delete"].includes(d));
    if (isController && hasRoute && !decNames.includes("UseGuards")) {
      this.emit("FW-214", cls, "potential", 60);
    }
  }
  private checkMember(n: JsNode): void {
    const chain = memberChain(n);
    const m = chain.match(/^process\.env\.((?:NEXT_PUBLIC_|VITE_|REACT_APP_)\w+)$/);
    if (m && /(SECRET|TOKEN|PASSWORD|PRIVATE|API_KEY|KEY)$/i.test(m[1]) &&
        !/(URL|HOST|NAME|ID)$/i.test(m[1])) {
      this.emit("JS-125", n, "confirmed", 85);
    }
    if (chain === "process.env.NODE_TLS_REJECT_UNAUTHORIZED") {
      // assignment handled in checkAssign
    }
  }
  private checkLiteral(n: JsNode): void {
    const v = n.value ?? "";
    if (/^http:\/\/(?!localhost|127\.0\.0\.1)/.test(v)) {
      this.emit("JS-126", n, "potential", 65);
    }
    if (this.ctx.vue && /v-html\s*=/.test(v)) {
      const m = v.match(/v-html\s*=\s*"([^"]+)"/);
      const expr = m?.[1] ?? "";
      if (!/sanitiz|purify/i.test(expr)) {
        this.emit("FW-210", n, "potential", 70);
      }
    }
    if (this.ctx.vue && /:(href|src)\s*=/.test(v)) {
      const m = v.match(/:(?:href|src)\s*=\s*"([^"]+)"/);
      if (m && !/safe|valid/i.test(m[1])) {
        this.emit("FW-211", n, "potential", 60);
      }
    }
    if (this.ctx.angular && /\[innerHTML\]\s*=/.test(v)) {
      const m = v.match(/\[innerHTML\]\s*=\s*"([^"]+)"/);
      if (m && !/sanitiz|purify/i.test(m[1])) {
        this.emit("FW-213", n, "potential", 70);
      }
    }
    if (/[?&](token|password|secret|api_key|access_token)=/i.test(v)) {
      this.emit("JS-132", n, "potential", 70);
    }
  }
  private checkBinary(n: JsNode): void {
    if (!["==", "===", "!=", "!=="].includes(n.value ?? "")) return;
    const [a, b] = n.children;
    const nameOf = (x: JsNode) => memberChain(x) || x.name || "";
    const aName = nameOf(a), bName = nameOf(b);
    const aConst = this.constStr(a), bConst = this.constStr(b);
    if ((/password|passwd|pwd/i.test(aName) && bConst !== undefined) ||
        (/password|passwd|pwd/i.test(bName) && aConst !== undefined) ||
        (/password/i.test(aName) && /password/i.test(bName) &&
         !/hash/i.test(aName + bName))) {
      this.emit("JS-116", n, "potential", 75);
    }
    // client-side-only authz observation
    if (this.ctx.react &&
        (/role|isAdmin/i.test(aName + bName)) &&
        (aConst === "admin" || bConst === "admin")) {
      this.emit("FW-203", n, "informational", 50, "LOW");
    }
  }
  private checkObject(n: JsNode): void {
    for (const prop of n.props ?? []) {
      if (!prop.node) continue;
      if (SECRET_NAME.test(prop.key)) {
        const v = this.constStr(prop.node);
        if (v && v.length >= 6 && !PLACEHOLDER.test(v)) {
          this.emit("SRC-001", { line: prop.line, col: prop.col },
            "confirmed", 80);
        }
      }
      if (prop.key === "rejectUnauthorized" &&
          prop.node.kind === "lit" && prop.node.value === "false") {
        this.emit("SRC-034", { line: prop.line, col: prop.col },
          "confirmed", 90);
      }
      if (prop.key === "__proto__" && this.tainted(prop.node)) {
        this.emit("JS-105", { line: prop.line, col: prop.col },
          "confirmed", 85);
      }
      if (prop.key === "dangerouslySetInnerHTML" &&
          prop.node.kind === "object") {
        const html = prop.node.props?.find((p) => p.key === "__html");
        if (html?.node && this.tainted(html.node)) {
          this.emit(this.ctx.react ? "FW-201" : "SRC-021",
            { line: prop.line, col: prop.col }, "confirmed", 85);
        } else if (html?.node && html.node.kind !== "lit" &&
            !/sanitize|purify/i.test(memberChain(html.node.target) +
              calleeName(html.node))) {
          this.emit(this.ctx.react ? "FW-201" : "SRC-021",
            { line: prop.line, col: prop.col }, "potential", 65);
        }
      }
    }
  }
  private checkAssign(n: JsNode): void {
    const target = n.target;
    const value = n.children[0];
    if (!target || !value) return;
    const chain = memberChain(target);
    const prop = target.kind === "member" ? target.name ?? "" : "";
    if (["innerHTML", "outerHTML"].includes(prop)) {
      if (this.tainted(value)) {
        this.emit("SRC-021", n, "confirmed", 85);
      } else if ((["call", "member", "template", "binary"].includes(value.kind) ||
          (value.kind === "id" && value.name &&
           this.lookup(value.name) === undefined)) &&
          !/sanitize|purify/i.test(calleeName(value))) {
        this.emit("SRC-021", n, "potential", 65);
      }
    }
    if (prop === "__proto__" || chain.endsWith(".__proto__") ||
        chain.includes("constructor.prototype")) {
      this.emit("JS-105", n, "confirmed", 85);
    }
    if (/(^|\.)location(\.href)?$/.test(chain) || chain === "window.location") {
      const v = this.constStr(value);
      if (v && /^(javascript|data):/i.test(v)) {
        this.emit("JS-123", n, "confirmed", 90);
      } else if (this.tainted(value)) {
        this.emit("JS-106", n, "potential", 70);
      }
    }
    if (prop === "href" || prop === "src") {
      const v = this.constStr(value);
      if (v && /^(javascript|data:text\/html)/i.test(v)) {
        this.emit("JS-123", n, "confirmed", 90);
      } else if (this.tainted(value)) {
        this.emit("JS-123", n, "potential", 65);
      }
    }
    if (chain === "process.env.NODE_TLS_REJECT_UNAUTHORIZED" &&
        this.constStr(value) === "0") {
      this.emit("SRC-034", n, "confirmed", 90);
    }
    if (target.kind === "id" && target.name &&
        SECRET_NAME.test(target.name)) {
      const v = this.constStr(value);
      if (v && v.length >= 6 && !PLACEHOLDER.test(v)) {
        this.emit("SRC-001", n, "confirmed", 80);
      }
    }
    if (/password/i.test(prop) && this.constStr(value)) {
      this.emit("JS-116", n, "potential", 70);
    }
    // Math.random assigned to security-named member/id
    let hasMathRandom = false;
    walkJs(value, (m) => {
      if (m.kind === "call" && memberChain(m.target) === "Math.random") {
        hasMathRandom = true;
      }
    });
    if (hasMathRandom && /(token|password|secret|otp|session|nonce)/i.test(chain)) {
      this.emit("SRC-024", n, "confirmed", 75);
    }
  }
  private checkJsx(n: JsNode): void {
    const tag = n.name ?? "";
    for (const prop of n.props ?? []) {
      if (!prop.node) continue;
      if (prop.key === "dangerouslySetInnerHTML" &&
          prop.node.kind === "object") {
        const html = prop.node.props?.find((p) => p.key === "__html");
        if (html?.node && this.tainted(html.node)) {
          this.emit("FW-201", { line: prop.line, col: prop.col },
            "confirmed", 85);
        } else if (html?.node && html.node.kind !== "lit" &&
            !/sanitize|purify/i.test(calleeName(html.node))) {
          this.emit("FW-201", { line: prop.line, col: prop.col },
            "potential", 65);
        }
      }
      if (["href", "src", "action"].includes(prop.key)) {
        const v = this.constStr(prop.node);
        if (v && /^(javascript|data:text\/html)/i.test(v)) {
          this.emit(this.ctx.react ? "FW-202" : "JS-123",
            { line: prop.line, col: prop.col }, "confirmed", 90);
        } else if (this.tainted(prop.node)) {
          this.emit(this.ctx.react ? "FW-202" : "JS-123",
            { line: prop.line, col: prop.col }, "potential", 70);
        }
      }
    }
    if (tag === "iframe") {
      const sandbox = n.props?.find((p) => p.key === "sandbox");
      const src = n.props?.find((p) => p.key === "src");
      if (!sandbox && src?.node &&
          (this.tainted(src.node) || src.node.kind !== "lit" ||
           /^https?:/.test(this.constStr(src.node) ?? ""))) {
        this.emit("JS-124", n, "potential", 65);
      } else if (sandbox?.node) {
        const v = this.constStr(sandbox.node) ?? "";
        if (v.includes("allow-scripts") && v.includes("allow-same-origin")) {
          this.emit("JS-124", n, "potential", 70);
        }
      }
    }
  }
  private checkNew(n: JsNode): void {
    const name = memberChain(n.target) || calleeName(n);
    if (name === "Function" || name.endsWith(".Function")) {
      const arg = n.args?.[n.args.length - 1];
      this.emit("SRC-020", n, this.tainted(arg) ? "confirmed" : "potential",
        this.tainted(arg) ? 90 : 70);
    }
    if (name === "RegExp" && this.tainted(n.args?.[0])) {
      this.emit("JS-131", n, "potential", 70);
    }
  }
  private checkTagged(n: JsNode): void {
    const chain = memberChain(n.target);
    const tpl = n.args?.[0];
    if (/sql|query/i.test(chain) && !/prisma/i.test(chain) &&
        tpl && this.tainted(tpl)) {
      this.emit("SRC-022", n, "potential", 70);
    }
    // prisma.$queryRaw`...${x}` is parameterized — safe, no finding.
  }

  private objProp(obj: JsNode | undefined, key: string): JsNode | undefined {
    if (!obj || obj.kind !== "object") return undefined;
    return obj.props?.find((p) => p.key === key)?.node ?? undefined;
  }
  private checkCall(n: JsNode): void {
    const name = calleeName(n);
    const chain = memberChain(n.target);
    const args = n.args ?? [];
    const arg0 = args[0];
    const t0 = this.tainted(arg0);
    const shape0 = this.stringShape(arg0);
    const built0 = this.isBuiltString(arg0);

    // --- code evaluation ---
    if (name === "eval" || chain === "vm.runInNewContext" ||
        chain === "vm.runInThisContext" || chain === "vm.runInContext" ||
        name === "runInNewContext") {
      this.emit("SRC-020", n, t0 ? "confirmed" : "potential", t0 ? 95 : 75);
    }
    if (name === "setTimeout" || name === "setInterval") {
      if (arg0?.kind === "lit" || arg0?.kind === "template" || t0) {
        this.emit("SRC-020", n, t0 ? "confirmed" : "potential", 70);
      }
    }
    // --- DOM XSS ---
    if (chain === "document.write" || chain === "document.writeln") {
      this.emit("SRC-021", n, t0 ? "confirmed" : "potential", t0 ? 90 : 70);
    }
    if (name === "insertAdjacentHTML" && this.tainted(args[1])) {
      this.emit("SRC-021", n, "confirmed", 85);
    }
    // --- SQL ---
    if (["query", "execute", "raw", "$queryRawUnsafe", "queryRawUnsafe"]
        .includes(name)) {
      const parameterized = args.length > 1 &&
        (args[1].kind === "array" || args[1].kind === "object") &&
        !!shape0 && /(\?|\$\d+|:\w+)/.test(shape0) && !built0;
      if (!parameterized && (t0 || (built0 && shape0 &&
          /\b(SELECT|INSERT|UPDATE|DELETE|WHERE)\b/i.test(shape0)))) {
        this.emit("SRC-022", n, t0 ? "confirmed" : "potential", 85);
      }
    }
    // --- NoSQL ---
    if (["find", "findOne", "findOneAndUpdate", "updateOne", "updateMany",
      "deleteOne", "deleteMany", "aggregate", "countDocuments"]
      .includes(name) && arg0) {
      const wholeObjectTainted = arg0.kind !== "object" && t0;
      const hasWhere = arg0.kind === "object" &&
        (arg0.props ?? []).some((p) => p.key === "$where");
      const spreadTainted = arg0.kind === "object" &&
        (arg0.props ?? []).some((p) => p.key === "..." &&
          this.tainted(p.node ?? undefined));
      const operatorFromInput = arg0.kind === "object" &&
        (arg0.props ?? []).some((p) =>
          p.node?.kind === "object" &&
          (p.node.props ?? []).some((q) => q.key.startsWith("$")) &&
          this.tainted(p.node));
      if (wholeObjectTainted || hasWhere || spreadTainted ||
          operatorFromInput) {
        this.emit("JS-101", n, "confirmed", 85);
      }
    }
    // --- LDAP / XPath ---
    if ((name === "search" && /ldap/i.test(chain + [...this.ctx.imports].join(" "))) ||
        name === "searchAsync" && /ldap/i.test(chain)) {
      const filter = args.find((a) => {
        const s = this.stringShape(a);
        return s !== undefined && s.includes("(");
      }) ?? args[1];
      if (this.tainted(filter) || this.isBuiltString(filter)) {
        this.emit("JS-102", n, "confirmed", 80);
      }
    }
    if (["select", "evaluate", "compile"].includes(name) &&
        (/xpath/i.test(chain) || (shape0 ?? "").startsWith("//"))) {
      if (t0 || built0) this.emit("JS-103", n, "confirmed", 80);
    }
    // --- template injection ---
    if (["render", "compile", "renderString", "template"].includes(name) &&
        /ejs|pug|handlebars|nunjucks|lodash|underscore|mustache/i
          .test(chain + [...this.ctx.imports].join(" "))) {
      const isFileRender = /renderFile/.test(chain) ||
        (name === "render" && args.length > 1 && !t0);
      if (t0 && !isFileRender) this.emit("JS-104", n, "confirmed", 85);
      else if (name === "compile" && t0) this.emit("JS-104", n, "confirmed", 85);
      else if (name === "renderString" && t0) this.emit("JS-104", n, "confirmed", 85);
    }
    // --- prototype pollution ---
    if ((name === "merge" || name === "deepmerge" || name === "assign" ||
        name === "defaultsDeep") && args.length > 1) {
      const srcTainted = args.slice(1).some((a) => this.tainted(a));
      const targetIsProto = /prototype|__proto__/.test(memberChain(args[0]));
      if (srcTainted || targetIsProto) {
        this.emit("JS-105", n, srcTainted ? "confirmed" : "potential", 80);
      }
    }
    if ((name === "set" || name === "setWith") && args.length > 1) {
      const keyStr = this.constStr(args[1]);
      if (this.tainted(args[1]) ||
          (keyStr && /__proto__|constructor\.prototype/.test(keyStr))) {
        this.emit("JS-105", n, "confirmed", 85);
      }
    }
    // --- command execution ---
    if (["exec", "execSync"].includes(name)) {
      if (t0 || built0) {
        this.emit("SRC-023", n, t0 ? "confirmed" : "potential", 85);
      }
    }
    if (["spawn", "spawnSync", "execFile", "execFileSync", "fork"]
        .includes(name)) {
      const opts = args.find((a) => a.kind === "object");
      const shell = this.objProp(opts, "shell");
      if (shell && !(shell.kind === "lit" && shell.value === "false")) {
        this.emit("JS-119", n, t0 ? "confirmed" : "potential", 80);
      } else if (t0 && name !== "fork") {
        this.emit("SRC-023", n, "potential", 70);
      }
    }
    // --- filesystem ---
    if (["readFile", "readFileSync", "createReadStream", "sendFile",
      "readdir", "stat", "access", "open", "openSync"].includes(name) &&
        (/(^|\.)fs$|fs\./.test(chain) || name === "sendFile")) {
      if (t0 && !(arg0?.kind === "id" && this.isValidated(arg0.name ?? ""))) {
        this.emit("SRC-025", n, "confirmed", 80);
      }
    }
    if (["writeFile", "writeFileSync", "unlink", "unlinkSync", "rm",
      "rmSync", "rename", "createWriteStream", "appendFile", "mkdir"]
      .includes(name) && /(^|\.)fs$|fs\./.test(chain)) {
      if (t0 && !(arg0?.kind === "id" && this.isValidated(arg0.name ?? ""))) {
        this.emit("JS-130", n, "confirmed", 80);
      }
      const s = shape0 ?? "";
      if (/^\/tmp\//.test(s) && built0) {
        this.emit("JS-120", n, "potential", 70);
      }
    }
    if (name === "tmpName" || name === "tmpNameSync" ||
        (name === "join" && /tmpdir/.test(memberChain(args[0])) &&
         args.slice(1).some((a) => this.tainted(a)))) {
      this.emit("JS-120", n, "potential", 65);
    }
    // --- SSRF / outbound request ---
    if (this.ctx.server &&
        (chain === "fetch" || /^axios(\.|$)/.test(chain) ||
         /^(https?|got|request|node-fetch)\./.test(chain) ||
         name === "get" && /https?$/.test(chain))) {
      if (t0) this.emit("SRC-026", n, "confirmed", 80);
    }
    if ((chain === "fetch" || /^axios/.test(chain)) && shape0 &&
        /[?&](token|password|secret|api_key)=/i.test(shape0)) {
      this.emit("JS-132", n, "potential", 70);
    }
    // Next cache isolation
    if (this.ctx.next && chain === "fetch" && args[1]?.kind === "object") {
      const opts = args[1];
      const cache = this.constStr(this.objProp(opts, "cache"));
      const nextOpts = this.objProp(opts, "next");
      const revalidate = nextOpts ? this.objProp(nextOpts, "revalidate") : undefined;
      const headers = this.objProp(opts, "headers");
      const hasAuthHeader = headers?.kind === "object" &&
        (headers.props ?? []).some((p) => /authorization|cookie/i.test(p.key));
      if (hasAuthHeader && (cache === "force-cache" || revalidate)) {
        this.emit("FW-208", n, "potential", 75);
      }
    }
    // --- redirect ---
    if (name === "redirect" || chain.endsWith(".redirect")) {
      if (t0) {
        this.emit(this.ctx.next ? "FW-207" : "JS-106", n, "confirmed", 80);
      }
    }
    if (name === "open" && chain.startsWith("window")) {
      const v = this.constStr(arg0);
      if (v && /^(javascript|data):/i.test(v)) {
        this.emit("JS-123", n, "confirmed", 90);
      } else if (t0) {
        this.emit("JS-123", n, "potential", 60);
      }
    }
    // --- CORS / headers / body / session / cookie ---
    if (name === "cors") {
      const opts = arg0?.kind === "object" ? arg0 : undefined;
      const origin = opts ? this.objProp(opts, "origin") : undefined;
      const credentials = opts ? this.objProp(opts, "credentials") : undefined;
      const credTrue = credentials?.kind === "lit" &&
        credentials.value === "true";
      const originStr = this.constStr(origin);
      const reflected = origin?.kind === "lit" && origin.value === "true";
      if ((originStr === "*" || reflected) && credTrue) {
        this.emit("JS-107", n, "confirmed", 90);
      } else if (originStr === "*" && this.ctx.server) {
        this.emit("JS-107", n, "potential", 60);
      }
    }
    if (name === "setHeader" || name === "header" || name === "set") {
      const headerName = (this.constStr(arg0) ?? "").toLowerCase();
      const headerVal = this.constStr(args[1]);
      if (headerName === "access-control-allow-origin" && headerVal === "*") {
        this.corsWildcardHeader = n;
      }
      if (headerName === "access-control-allow-credentials" &&
          headerVal === "true") {
        this.corsCredentialHeader = true;
      }
    }
    if (name === "json" && /express|bodyParser/.test(chain)) {
      const limit = arg0?.kind === "object"
        ? this.objProp(arg0, "limit") : undefined;
      if (!limit) this.emit("JS-128", n, "informational", 55, "LOW");
    }
    if (name === "urlencoded" && /express|bodyParser/.test(chain)) {
      const limit = arg0?.kind === "object"
        ? this.objProp(arg0, "limit") : undefined;
      if (!limit) this.emit("JS-128", n, "informational", 55, "LOW");
    }
    if (name === "session" || chain.endsWith("express-session")) {
      this.usesSession = true;
      const opts = arg0?.kind === "object" ? arg0 : undefined;
      const cookie = opts ? this.objProp(opts, "cookie") : undefined;
      const secure = cookie ? this.objProp(cookie, "secure") : undefined;
      const httpOnly = cookie ? this.objProp(cookie, "httpOnly") : undefined;
      if (!cookie || secure?.value === "false" ||
          httpOnly?.value === "false") {
        this.emit("JS-111", n, "potential", 70);
      }
    }
    if (name === "cookie" && /\bres\b|response/.test(chain)) {
      const opts = args.find((a) => a.kind === "object");
      const has = (k: string) => {
        const v = opts ? this.objProp(opts, k) : undefined;
        return !!v && v.value !== "false";
      };
      const cookieName = this.constStr(arg0) ?? "";
      if (/session|token|auth|jwt/i.test(cookieName) &&
          !(has("httpOnly") && has("secure") && has("sameSite"))) {
        this.emit("JS-109", n, "potential", 75);
      } else if (!opts && /session|token|auth/i.test(cookieName)) {
        this.emit("JS-109", n, "potential", 75);
      }
    }
    if (name === "serialize" && /cookie/i.test(chain)) {
      const opts = args.find((a) => a.kind === "object");
      const has = (k: string) => !!opts && !!this.objProp(opts, k);
      if (!(has("httpOnly") && has("secure"))) {
        this.emit("JS-109", n, "potential", 65);
      }
    }
    // --- JWT ---
    if (["sign", "verify", "decode"].includes(name) &&
        /jwt|jsonwebtoken|jose/i.test(chain + [...this.ctx.imports].join(" "))) {
      const opts = args.find((a) => a.kind === "object");
      const alg = opts ? this.objProp(opts, "algorithm") : undefined;
      const algs = opts ? this.objProp(opts, "algorithms") : undefined;
      const algStr = this.constStr(alg);
      const algArr = algs?.kind === "array"
        ? algs.children.map((c) => this.constStr(c)) : [];
      if (algStr === "none" || algArr.includes("none")) {
        this.emit("SRC-027", n, "confirmed", 95);
      } else if (name === "verify" && !algs) {
        this.emit("JS-112", n, "potential", 70);
      } else if (name === "decode") {
        this.emit("JS-112", n, "potential", 75);
      }
      const secret = args[1];
      const secretStr = this.constStr(secret);
      if (secretStr !== undefined && secretStr.length < 32) {
        this.emit("JS-112", n, "potential", 75);
      }
    }
    // --- storage ---
    if ((name === "setItem") &&
        /localStorage|sessionStorage/.test(chain)) {
      const key = this.constStr(arg0) ?? "";
      if (/token|jwt|auth|session|password/i.test(key)) {
        this.emit("JS-113", n, "potential", 75);
      }
    }
    // --- logging ---
    if ((/^(console|logger|log|winston|pino)\./.test(chain) ||
        ["info", "warn", "error", "debug", "log"].includes(name) &&
        /logger|log/.test(chain))) {
      const sensitive = args.some((a) => {
        let found = false;
        walkJs(a, (m) => {
          const c = memberChain(m);
          if (/(password|passwd|token|secret|authorization|cookie)/i.test(c) ||
              SOURCE_MEMBER.test(c)) found = true;
        });
        return found;
      });
      if (sensitive) this.emit("JS-115", n, "potential", 75);
    }
    // --- crypto ---
    if (name === "createHash") {
      const alg = (this.constStr(arg0) ?? "").toLowerCase();
      if (["md5", "sha1", "sha-1"].includes(alg)) {
        this.emit("SRC-013", n, "confirmed", 85);
      }
    }
    if (name === "update" && /createHash/.test(chain) === false) {
      // hash.update(password) with fast hash: receiver chain unknown;
      // handled via variable naming below in unit scan if needed
    }
    if (name === "createCipher") {
      this.emit("JS-118", n, "confirmed", 85);
    }
    if (name === "createCipheriv" || name === "createDecipheriv") {
      const alg = (this.constStr(arg0) ?? "").toLowerCase();
      if (/des|rc4|ecb/.test(alg)) this.emit("JS-118", n, "confirmed", 90);
      const keyStr = this.constStr(args[1]);
      const ivStr = this.constStr(args[2]);
      if ((keyStr && keyStr.length >= 8) || (ivStr && ivStr.length >= 8)) {
        this.emit("JS-117", n, "confirmed", 85);
      }
    }
    if (name === "randomBytes" || name === "getRandomValues") {
      // safe CSPRNG — no finding
    }
    // --- deserialization ---
    if (name === "unserialize" || chain.endsWith(".unserialize")) {
      this.emit("JS-121", n, "confirmed", 90);
    }
    if (name === "load" && /yaml/i.test(chain + [...this.ctx.imports].join(" "))) {
      const opts = args.find((a) => a.kind === "object");
      const schema = opts ? this.objProp(opts, "schema") : undefined;
      const schemaChain = memberChain(schema);
      if (/FULL|UNSAFE/i.test(schemaChain)) {
        this.emit("JS-121", n, "confirmed", 85);
      } else if (!schema && t0) {
        this.emit("JS-121", n, "potential", 65);
      }
    }
    // --- postMessage ---
    if (name === "postMessage") {
      const target = this.constStr(args[1]) ??
        this.constStr(this.objProp(args[1], "targetOrigin"));
      if (target === "*") this.emit("JS-122", n, "confirmed", 85);
    }
    if (name === "addEventListener" &&
        this.constStr(arg0) === "message") {
      const handler = args[1];
      if (handler && (handler.kind === "func")) {
        const ids = bodyIdentifiers(handler);
        if (!ids.has("origin")) {
          this.emit("JS-122", n, "confirmed", 85);
        }
      }
    }
    // --- reflected XSS via response write ---
    if (["send", "write", "end"].includes(name) &&
        /\bres\b|response/.test(chain) && t0) {
      this.emit("SRC-021", n, "confirmed", 80);
    }
    // --- error leakage ---
    if (["send", "json", "end", "write"].includes(name) &&
        /\bres\b|response/.test(chain)) {
      const leaks = args.some((a) => {
        let found = false;
        walkJs(a, (m) => {
          if (m.kind === "member" && m.name === "stack") found = true;
        });
        return found;
      });
      if (leaks) this.emit("JS-127", n, "potential", 80);
    }
    // --- Angular bypass ---
    if (/^bypassSecurityTrust/.test(name)) {
      this.emit("FW-212", n, t0 ? "confirmed" : "potential", 85);
    }
    // --- routes (express/fastify/koa) ---
    this.checkRoute(n, name, chain, args);
    // --- custom sink names handled in analyze() ---
  }
  private checkRoute(n: JsNode, name: string, chain: string,
    args: JsNode[]): void {
    const methods = ["get", "post", "put", "patch", "delete", "all", "use"];
    if (!methods.includes(name)) return;
    const recv = chain.split(".")[0];
    const isAppLike = /^(app|router|server|fastify|koa|api)$/i.test(recv) ||
      this.ctx.express || this.ctx.fastify || this.ctx.koa;
    if (!isAppLike) return;
    const path = this.constStr(args[0]);
    if (name === "use") {
      const mwNames = args.map((a) => calleeName(a) || memberChain(a)).join(" ");
      if (/auth|session|passport|guard/i.test(mwNames)) {
        this.routes.push({ node: n, method: "use-auth", path: path ?? "", guarded: true });
      }
      if (/helmet/.test(mwNames)) this.usesHelmet = true;
      if (/csrf/i.test(mwNames)) this.usesCsrf = true;
      if (/rateLimit|limiter/i.test(mwNames)) this.usesRateLimit = true;
      if (/session|cookieParser/i.test(mwNames)) this.usesSession = true;
      return;
    }
    if (path === undefined) return;
    const handler = args[args.length - 1];
    const middleware = args.slice(1, -1);
    const guarded = middleware.some((m) =>
      AUTH_ID.test(calleeName(m)) || /auth|guard|protect|limiter|rateLimit/i
        .test(calleeName(m) + memberChain(m)) ||
      (m.kind === "object" &&
        !!(this.objProp(m, "preHandler") ?? this.objProp(m, "onRequest"))));
    const handlerAuth = handler?.kind === "func" && hasAuthCheck(handler);
    this.routes.push({ node: n, method: name, path, guarded: guarded || handlerAuth });
    const sensitive = /\/(admin|account|profile|dashboard|settings|private|users?|orders?|billing)/i.test(path);
    if (sensitive && !guarded && !handlerAuth) {
      if (this.ctx.fastify || this.ctx.koa) {
        this.emit("FW-215", n, "potential", 65);
      } else {
        this.emit("JS-114", n, "potential", 65);
      }
    }
    if (/\/(login|signin|auth|register|password)/i.test(path) &&
        name === "post" && !this.usesRateLimit && !guarded) {
      this.emit("JS-129", n, "informational", 55, "LOW");
    }
  }
  private unitLevelChecks(): void {
    if (this.corsWildcardHeader && this.corsCredentialHeader) {
      this.emit("JS-107", this.corsWildcardHeader, "confirmed", 90);
    }
    const hasRoutes = this.routes.some((r) => r.method !== "use-auth");
    if (this.ctx.express && hasRoutes && !this.usesHelmet) {
      const at = this.expressAppNode ?? this.routes[0].node;
      this.emit("JS-110", at, "informational", 55, "LOW");
    }
    // CSRF: cookie session + mutating route + no csrf middleware
    const mutating = this.routes.find((r) =>
      ["post", "put", "patch", "delete"].includes(r.method));
    if (this.ctx.express && this.usesSession && mutating && !this.usesCsrf) {
      this.emit("JS-108", mutating.node, "potential", 60);
    }
    // Express middleware order: sensitive route before auth use()
    if (this.ctx.express) {
      const authIdx = this.routes.findIndex((r) => r.method === "use-auth");
      if (authIdx > 0) {
        const early = this.routes.slice(0, authIdx).find((r) =>
          r.method !== "use-auth" && !r.guarded &&
          /\/(admin|account|profile|dashboard|settings|private)/i.test(r.path));
        if (early) this.emit("FW-209", early.node, "potential", 70);
      }
    }
    // Next middleware matcher observation
    if (this.ctx.isMiddleware) {
      walkJs(this.unit.program, (n) => {
        if (n.kind === "object") {
          const matcher = this.objProp(n, "matcher");
          if (matcher?.kind === "array") {
            const patterns = matcher.children
              .map((c) => this.constStr(c) ?? "");
            const broad = patterns.some((p) =>
              p.includes(".*") || p.includes(":path*") && patterns.length > 2);
            if (!broad && patterns.length === 1 &&
                /^\/[\w-]+\/:path\*$/.test(patterns[0])) {
              this.emit("FW-206", n, "informational", 55, "LOW");
            }
          }
        }
      });
    }
    // fast password hash: createHash(...).update(password)
    walkJs(this.unit.program, (n) => {
      if (n.kind === "call" && calleeName(n) === "update") {
        const recv = n.target?.target;
        const recvChain = memberChain(recv);
        const argName = memberChain(n.args?.[0]) || n.args?.[0]?.name || "";
        if (/password/i.test(argName) &&
            (recv?.kind === "call" && calleeName(recv) === "createHash" ||
             /hash/i.test(recvChain))) {
          this.emit("JS-116", n, "potential", 75);
        }
      }
    });
  }
}

/* ============================ public API ============================ */
export interface JsFileInput { name: string; text: string }

export function analyzeJsSpecs(
  files: JsFileInput[], options: JsOptions = {},
): { specs: FindingSpec[]; units: JsUnit[] } {
  const units = files.map((f) => parseJs(f.text, f.name));
  const summaries = summariesOf(units);
  const specs: FindingSpec[] = [];
  for (const unit of units) {
    if (options.shouldCancel?.()) break;
    if (/\.d\.ts$/i.test(unit.filename)) continue; // types only
    specs.push(...new JsAnalyzer(unit, options, summaries).analyze());
  }
  // cross-file shared secret
  const secretOwners = new Map<string, Set<string>>();
  for (const f of files) {
    for (const m of f.text.matchAll(
      /\b(?:password|secret|api[_-]?key|token)\b\s*[:=]\s*['"]([^'"]{8,})['"]/gi)) {
      if (!secretOwners.has(m[1])) secretOwners.set(m[1], new Set());
      secretOwners.get(m[1])!.add(f.name);
    }
  }
  for (const owners of secretOwners.values()) {
    if (owners.size > 1) {
      const list = [...owners];
      specs.push({
        id: "SRC-XFILE", ruleId: "SRC-XFILE", category: "cross-file",
        severity: "HIGH", confidence: 85, language: "javascript",
        analyzerVersion: JSTS_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: jsLs(
          "একাধিক JS/TS ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple JS/TS files."),
        remediation: jsLs(
          "Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units };
}

export function analyzeJs(
  code: string, filename = "input.js", options: JsOptions = {},
): AnalysisResult {
  const { specs, units } = analyzeJsSpecs([{ name: filename, text: code }], options);
  const unit = units[0];
  const ctx = unitContext(unit);
  const frameworks = [
    ctx.react && "React", ctx.next && "Next.js", ctx.express && "Express",
    ctx.vue && "Vue", ctx.angular && "Angular", ctx.nest && "NestJS",
    ctx.fastify && "Fastify", ctx.koa && "Koa",
  ].filter(Boolean).join(", ") || "none detected";
  return makeResult("web-source", { kind: "source", value: filename }, specs, {
    language: unit.language,
    method: "JS/TS lexer + recursive-descent/Pratt AST + taint + framework rules (Phase 44); no TS compiler, code never executed",
    jstsRules: String(JSTS_RULES.length),
    frameworks,
    parseDiagnostics: unit.diagnostics.length
      ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`).join("; ").slice(0, 500)
      : "none",
    imports: String(unit.imports.length),
    lineCount: String(code.split(/\r?\n/).length),
    note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
  });
}

/* ============================ dependencies ============================ */
export interface JsDependency {
  name: string; version: string; line: number; file: string;
  direct: boolean;
}
const POPULAR_PACKAGES = [
  "react", "react-dom", "express", "lodash", "axios", "typescript",
  "webpack", "babel", "eslint", "prettier", "jest", "mocha", "chalk",
  "commander", "debug", "moment", "request", "underscore", "vue",
  "angular", "next", "mongoose", "jsonwebtoken", "bcrypt", "dotenv",
  "cors", "helmet", "socket.io", "redis", "pg", "mysql", "sequelize",
];
function editDistance(a: string, b: string): number {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1, dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return dp[a.length][b.length];
}
function cmpSemver(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}
export function jsVersionAffected(version: string, affected: string): boolean {
  const clean = version.replace(/^[\^~=<> ]+/, "");
  if (!clean || /[*x]/i.test(clean)) return false;
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = cmpSemver(clean, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      default: return cmp === 0;
    }
  });
}

export function parseJsDependencies(files: JsFileInput[]): {
  dependencies: JsDependency[];
  scripts: { name: string; file: string; line: number }[];
  workspaces: string[];
  lockNames: Set<string>;
  manifestNames: Set<string>;
} {
  const dependencies: JsDependency[] = [];
  const scripts: { name: string; file: string; line: number }[] = [];
  const workspaces: string[] = [];
  const lockNames = new Set<string>();
  const manifestNames = new Set<string>();
  for (const file of files) {
    const base = file.name.split("/").pop()?.toLowerCase() ?? "";
    const lines = file.text.split(/\r?\n/);
    const lineOf = (needle: string) =>
      Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    if (base === "package.json") {
      try {
        const json = JSON.parse(file.text) as Record<string, unknown>;
        for (const section of ["dependencies", "devDependencies",
          "peerDependencies", "optionalDependencies"]) {
          const obj = json[section] as Record<string, string> | undefined;
          if (!obj || typeof obj !== "object") continue;
          for (const [name, version] of Object.entries(obj)) {
            dependencies.push({
              name, version: String(version), file: file.name,
              line: lineOf(`"${name}"`), direct: true,
            });
            manifestNames.add(name);
          }
        }
        const scr = json.scripts as Record<string, string> | undefined;
        if (scr) {
          for (const name of Object.keys(scr)) {
            if (["preinstall", "install", "postinstall", "prepare"]
                .includes(name)) {
              scripts.push({ name, file: file.name, line: lineOf(`"${name}"`) });
            }
          }
        }
        const ws = json.workspaces as string[] | { packages?: string[] } | undefined;
        if (Array.isArray(ws)) workspaces.push(...ws);
        else if (ws?.packages) workspaces.push(...ws.packages);
      } catch { /* malformed manifest: no deps, no crash */ }
    } else if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
      try {
        const json = JSON.parse(file.text) as Record<string, unknown>;
        const packages = json.packages as
          Record<string, { version?: string }> | undefined;
        if (packages) {
          for (const [path, info] of Object.entries(packages)) {
            if (!path) continue;
            const name = path.split("node_modules/").pop() ?? path;
            lockNames.add(name);
            dependencies.push({
              name, version: info.version ?? "", file: file.name,
              line: lineOf(`"${path}"`),
              direct: !path.slice("node_modules/".length).includes("node_modules/"),
            });
          }
        }
        const deps = json.dependencies as
          Record<string, { version?: string }> | undefined;
        if (deps && !packages) {
          for (const [name, info] of Object.entries(deps)) {
            lockNames.add(name);
            dependencies.push({
              name, version: info.version ?? "", file: file.name,
              line: lineOf(`"${name}"`), direct: true,
            });
          }
        }
      } catch { /* malformed lockfile */ }
    } else if (base === "yarn.lock") {
      let current: string[] = [];
      lines.forEach((line, idx) => {
        const header = line.match(/^"?((?:@[\w.-]+\/)?[\w.-]+)@/);
        if (header && !line.startsWith(" ")) {
          current = [header[1]];
          lockNames.add(header[1]);
        }
        const ver = line.match(/^\s+version:?\s+"?([\w.+-]+)"?/);
        if (ver && current.length) {
          dependencies.push({
            name: current[0], version: ver[1], file: file.name,
            line: idx + 1, direct: false,
          });
          current = [];
        }
      });
    } else if (base === "pnpm-lock.yaml") {
      lines.forEach((line, idx) => {
        const m = line.match(/^\s{2}\/?((?:@[\w.-]+\/)?[\w.-]+)@([\w.+-]+):/);
        if (m) {
          lockNames.add(m[1]);
          dependencies.push({
            name: m[1], version: m[2], file: file.name,
            line: idx + 1, direct: false,
          });
        }
        const spec = line.match(/^\s+specifier:\s+(.+)$/);
        void spec;
      });
    }
  }
  return { dependencies, scripts, workspaces, lockNames, manifestNames };
}

export function analyzeJsDependencySpecs(
  files: JsFileInput[], options: JsOptions = {},
): { specs: FindingSpec[]; dependencies: number; workspaces: string[] } {
  const parsed = parseJsDependencies(files);
  const specs: FindingSpec[] = [];
  const emit = (ruleId: string, file: string, line: number,
    evidence: string, classification: JsClassification, confidence: number,
    severity?: Severity) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly?.length &&
        !options.enabledOnly.includes(ruleId)) return;
    const meta = JSTS_RULE_MAP.get(ruleId);
    if (!meta) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence,
      language: "javascript", analyzerVersion: JSTS_ANALYZER_VERSION,
      referenceValue: file, line, column: 1,
      evidence: redact(evidence).slice(0, 300),
      explanation: jsLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}; ${meta.owasp}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}; ${meta.owasp}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  for (const script of parsed.scripts) {
    emit("JS-302", script.file, script.line,
      `install script "${script.name}" in package.json (never executed by analyzer)`,
      "informational", 80, "LOW");
  }
  const seen = new Set<string>();
  for (const dep of parsed.dependencies) {
    const key = `${dep.name}@${dep.version}|${dep.file}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const v = dep.version.trim();
    if (dep.direct && (!v || v === "*" || /latest/i.test(v) ||
        /^>=/.test(v) && !v.includes("<"))) {
      emit("JS-301", dep.file, dep.line,
        `${dep.name} ${v || "(no version)"}`, "confirmed", 85);
    }
    if (/^(git\+|https?:|file:|link:|portal:)/.test(v)) {
      emit("JS-306", dep.file, dep.line,
        `${dep.name} ${v}`, "confirmed", 80);
    }
    // typosquat indicator: near-name of a popular package (potential)
    if (dep.direct && !dep.name.startsWith("@") &&
        !POPULAR_PACKAGES.includes(dep.name)) {
      const near = POPULAR_PACKAGES.find((p) =>
        Math.abs(p.length - dep.name.length) <= 2 &&
        editDistance(p, dep.name) === 1);
      if (near) {
        emit("JS-305", dep.file, dep.line,
          `${dep.name} is one edit from popular package "${near}" — verify this is intended`,
          "potential", 60);
      }
    }
    for (const entry of options.intelEntries ?? []) {
      if (entry.name.toLowerCase() !== dep.name.toLowerCase()) continue;
      if (entry.deprecated) {
        emit("JS-307", dep.file, dep.line,
          `${dep.name} ${v} deprecated per imported intel ${entry.id}` +
          (entry.source ? ` (source: ${entry.source})` : "") +
          (options.datasetFreshness
            ? ` (dataset: ${options.datasetFreshness})` : ""),
          "potential", 80, entry.severity ?? "LOW");
      } else if (jsVersionAffected(v, entry.affected)) {
        emit("JS-304", dep.file, dep.line,
          `${dep.name} ${v} matches imported advisory ${entry.id} ` +
          `(affected ${entry.affected})` +
          (entry.source ? ` (source: ${entry.source})` : "") +
          (options.datasetFreshness
            ? ` (dataset: ${options.datasetFreshness})` : ""),
          "confirmed", 90, entry.severity ?? "HIGH");
      }
    }
  }
  // lockfile inconsistency: manifest dep missing from lockfile
  const hasLock = files.some((f) =>
    /(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/
      .test(f.name.toLowerCase()));
  if (hasLock && parsed.lockNames.size) {
    for (const name of parsed.manifestNames) {
      if (!parsed.lockNames.has(name)) {
        const manifest = files.find((f) =>
          f.name.toLowerCase().endsWith("package.json"));
        emit("JS-303", manifest?.name ?? "package.json", 1,
          `"${name}" is in package.json but missing from the lockfile`,
          "potential", 75);
      }
    }
  }
  return {
    specs, dependencies: parsed.dependencies.length,
    workspaces: parsed.workspaces,
  };
}

export function analyzeJsProject(
  files: JsFileInput[], options: JsOptions = {},
): AnalysisResult {
  const sourceFiles = files.filter((f) => /\.(mjs|cjs|jsx|tsx?|js)$/i.test(f.name));
  const depFiles = files.filter((f) =>
    /(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/i
      .test(f.name));
  const { specs } = analyzeJsSpecs(sourceFiles, options);
  let depCount = 0;
  if (depFiles.length) {
    const dep = analyzeJsDependencySpecs(depFiles, options);
    specs.push(...dep.specs);
    depCount = dep.dependencies;
  }
  return makeResult("web-source",
    { kind: "source", value: files[0]?.name ?? "project" }, specs, {
      language: "javascript/typescript",
      method: "JS/TS AST + taint + framework + npm dependency analysis (Phase 44); code/scripts never executed",
      jstsRules: String(JSTS_RULES.length),
      files: String(files.length),
      dependencies: String(depCount),
      intel: (options.intelEntries?.length)
        ? `imported, ${options.intelEntries.length} entries, dataset ${options.datasetFreshness ?? "unknown"}`
        : "shipped dataset empty; import OSV/intel data to match advisories (none invented)",
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
    });
}

/* ============================ reports ============================ */
export function jstsReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) => [f.ruleId ?? f.findingId, f])).entries()]
    .map(([id, f]) => ({
      id,
      name: id.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: f.explanation.en.slice(0, 200) },
      fullDescription: { text: f.explanation.en },
      help: { text: f.remediation.en },
      properties: { cwe: f.cwe ?? "", severity: f.severity },
    }));
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "SafePhone BD JS/TS Analyzer",
        version: JSTS_ANALYZER_VERSION,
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
export function jstsReportCsv(result: AnalysisResult): string {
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
export function jstsReportHtml(result: AnalysisResult): string {
  const esc = (s: string) => s.replace(/&/g, "&amp;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = result.findings.map((f) =>
    `<tr><td>${esc(f.ruleId ?? f.findingId)}</td><td>${f.severity}</td>` +
    `<td>${esc(f.cwe ?? "")}</td><td>${esc(f.reference.value)}:${f.reference.line ?? 1}</td>` +
    `<td><code>${esc(f.evidence)}</code></td>` +
    `<td>${esc(f.explanation.en)}</td><td>${esc(f.remediation.en)}</td></tr>`)
    .join("\n");
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">` +
    `<title>SafePhone BD JS/TS Report</title></head><body>` +
    `<h1>SafePhone BD — JavaScript/TypeScript Security Report</h1>` +
    `<p>Analyzer ${JSTS_ANALYZER_VERSION} · ${result.findings.length} findings · ` +
    `code was never executed or uploaded.</p>` +
    `<table border="1" cellspacing="0" cellpadding="6"><thead><tr>` +
    `<th>Rule</th><th>Severity</th><th>CWE</th><th>Location</th>` +
    `<th>Evidence</th><th>Explanation</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table></body></html>`;
}
export function jstsReportJson(result: AnalysisResult): string {
  return JSON.stringify(result, null, 2);
}
export function benchmarkJs(files: JsFileInput[]): {
  files: number; loc: number; ms: number; findings: number;
} {
  const loc = files.reduce((n, f) => n + f.text.split(/\r?\n/).length, 0);
  const start = performance.now();
  const { specs } = analyzeJsSpecs(files);
  const ms = performance.now() - start;
  return { files: files.length, loc, ms: Math.round(ms * 10) / 10, findings: specs.length };
}
