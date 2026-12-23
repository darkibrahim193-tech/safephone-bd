/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 45 — Professional Python Source Code Security Analyzer.
 *
 * Genuine Python lexer (indentation INDENT/DEDENT, string prefixes,
 * f-strings) + recursive-descent/Pratt parser in TypeScript producing
 * a real AST (modules/packages, imports incl. dynamic import,
 * classes/functions async+decorators+annotations, comprehensions,
 * with/try/except, lambda, walrus, match, type annotations),
 * scope/symbol tracking, source-to-sink taint with sanitizers,
 * basic interprocedural/cross-file summaries, framework-context
 * rules (Django/Flask/FastAPI/SQLAlchemy) and Python dependency
 * analysis. Runs fully offline (browser PWA + CLI); analyzed code
 * and setup.py are NEVER executed, packages never installed,
 * source never uploaded. No LLM, no paid APIs.
 *
 * Honest limits: CPython's built-in `ast` module and LibCST need a
 * Python runtime, unavailable in the offline browser PWA on the
 * phone, and a server would violate local-first privacy — so they
 * are intentionally not used. This is not the full CPython
 * grammar/type system: name-based resolution, documented syntax
 * recovery for malformed files with labelled token fallback.
 * Syntax fixtures cover Python 3.8 (walrus, positional-only),
 * 3.9/3.10 (match, X|Y annotations), 3.11 (except*), 3.12
 * (type parameters, nested-quote f-strings). */

export const PYTHON_ANALYZER_VERSION = "2.0.0";
export const PYTHON_RULE_VERSION = "1.0.0";

const pyLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface PyToken {
  type: "id" | "str" | "fstr" | "num" | "sym" | "nl" | "indent" | "dedent" | "eof";
  value: string; line: number; col: number;
  /** identifiers interpolated into an f-string */
  vars?: string[];
  /** raw inner expressions of an f-string */
  exprs?: string[];
}
export interface PyDiagnostic { line: number; col: number; message: string }

const PY_MAX_TOKENS = 600000;
const OPS = [
  "**=", "//=", "<<=", ">>=", "...", ":=", "->", "==", "!=", "<=", ">=",
  "**", "//", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
  "@=", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "~", "@",
  "(", ")", "[", "]", "{", "}", ",", ":", ";", ".", "=", "!",
];

function fstringParts(raw: string): { vars: string[]; exprs: string[] } {
  const vars: string[] = []; const exprs: string[] = [];
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === "{" && raw[i + 1] === "{") { i += 2; continue; }
    if (raw[i] === "}") { i += raw[i + 1] === "}" ? 2 : 1; continue; }
    if (raw[i] !== "{") { i++; continue; }
    let depth = 1, j = i + 1, quote = "";
    while (j < raw.length && depth > 0) {
      const d = raw[j];
      if (quote) { if (d === quote) quote = ""; j++; continue; }
      if (d === "'" || d === '"') quote = d;
      else if (d === "{") depth++;
      else if (d === "}") depth--;
      j++;
    }
    const inner = raw.slice(i + 1, j - 1);
    // strip format spec / conversion for the expression part
    const expr = inner.split(/![rsa]|:|=/)[0].trim();
    if (expr) {
      exprs.push(expr);
      for (const m of expr.matchAll(/[A-Za-z_]\w*/g)) vars.push(m[0]);
    }
    i = j;
  }
  return { vars, exprs };
}

export function lexPython(code: string): {
  tokens: PyToken[]; diagnostics: PyDiagnostic[];
} {
  const tokens: PyToken[] = [];
  const diagnostics: PyDiagnostic[] = [];
  const indents = [0];
  let i = 0, line = 1, lineStart = 0, depth = 0, atLineStart = true;
  const col = () => i - lineStart + 1;
  const push = (type: PyToken["type"], value: string, l: number, c: number,
    vars?: string[], exprs?: string[]) =>
    tokens.push({ type, value, line: l, col: c, vars, exprs });
  if (code.startsWith("#!")) { while (i < code.length && code[i] !== "\n") i++; }
  const src = code.replace(/\r\n?/g, "\n");
  while (i < src.length && tokens.length < PY_MAX_TOKENS) {
    if (atLineStart && depth === 0) {
      // measure indentation of this physical line
      let j = i, width = 0;
      while (j < src.length && (src[j] === " " || src[j] === "\t" || src[j] === "\f")) {
        width += src[j] === "\t" ? 8 - (width % 8) : 1; j++;
      }
      if (src[j] === "\n" || src[j] === "#" || j >= src.length) {
        // blank / comment-only line: no indent change, no NEWLINE
        i = j;
        while (i < src.length && src[i] !== "\n") i++;
        if (i < src.length) { i++; line++; lineStart = i; }
        continue;
      }
      const cur = indents[indents.length - 1];
      if (width > cur) {
        indents.push(width);
        push("indent", "", line, 1);
      } else if (width < cur) {
        while (indents.length > 1 && indents[indents.length - 1] > width) {
          indents.pop(); push("dedent", "", line, 1);
        }
        if (indents[indents.length - 1] !== width) {
          diagnostics.push({ line, col: 1,
            message: "inconsistent indentation (parser recovery)" });
          indents.push(width);
        }
      }
      i = j; atLineStart = false; continue;
    }
    const ch = src[i];
    if (ch === "\n") {
      i++; line++; lineStart = i; atLineStart = true;
      if (depth === 0) {
        const prev = tokens[tokens.length - 1];
        if (prev && prev.type !== "nl" && prev.type !== "indent") {
          push("nl", "", line - 1, 1);
        }
      }
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\f") { i++; continue; }
    if (ch === "\\" && src[i + 1] === "\n") {
      i += 2; line++; lineStart = i; continue; // line continuation
    }
    if (ch === "#") { while (i < src.length && src[i] !== "\n") i++; continue; }
    const l = line, c = col();
    // string with optional prefix
    const prefixMatch = src.slice(i, i + 3).match(/^(rb|br|rf|fr|r|b|f|u)?('''|"""|'|")/i);
    const isIdStart = /[A-Za-z_]/.test(ch) || ch.charCodeAt(0) > 127;
    if (prefixMatch && (prefixMatch[1] || ch === "'" || ch === '"')) {
      const prefix = (prefixMatch[1] ?? "").toLowerCase();
      const quote = prefixMatch[2];
      let j = i + prefixMatch[0].length, value = "", closed = false;
      const rawMode = prefix.includes("r");
      while (j < src.length) {
        if (!rawMode && src[j] === "\\") { value += src[j + 1] ?? ""; j += 2; continue; }
        if (src.startsWith(quote, j)) { closed = true; j += quote.length; break; }
        if (src[j] === "\n" && quote.length === 1) break;
        if (src[j] === "\n") { line++; lineStart = j + 1; }
        value += src[j]; j++;
      }
      if (!closed) diagnostics.push({ line: l, col: c, message: "unterminated string" });
      if (prefix.includes("f")) {
        const { vars, exprs } = fstringParts(value);
        push("fstr", value, l, c, vars, exprs);
      } else {
        push("str", value, l, c);
      }
      i = j; continue;
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      let j = i;
      while (j < src.length && /[\w.]/.test(src[j])) j++;
      push("num", src.slice(i, j), l, c); i = j; continue;
    }
    if (isIdStart) {
      let j = i;
      while (j < src.length && (/[\w]/.test(src[j]) || src[j].charCodeAt(0) > 127)) j++;
      push("id", src.slice(i, j), l, c); i = j; continue;
    }
    let matched = "";
    for (const op of OPS) if (src.startsWith(op, i)) { matched = op; break; }
    if (matched) {
      if ("([{".includes(matched)) depth++;
      if (")]}".includes(matched)) depth = Math.max(0, depth - 1);
      push("sym", matched, l, c); i += matched.length; continue;
    }
    diagnostics.push({ line: l, col: c,
      message: `unexpected character ${JSON.stringify(ch)} (parser recovery)` });
    i++;
  }
  const prev = tokens[tokens.length - 1];
  if (prev && prev.type !== "nl" && prev.type !== "indent") {
    push("nl", "", line, 1);
  }
  while (indents.length > 1) { indents.pop(); push("dedent", "", line, 1); }
  push("eof", "", line, 1);
  return { tokens, diagnostics };
}

/* ============================ AST ============================ */
export interface PyNode {
  kind: string;
  name?: string;
  value?: string;
  line: number; col: number; endLine?: number;
  children: PyNode[];
  args?: PyNode[];               // function parameters
  decorators?: PyNode[];
  extra?: Record<string, unknown>;
}
export interface PyUnit {
  filename: string;
  program: PyNode;
  diagnostics: PyDiagnostic[];
  imports: { module: string; alias: string; line: number }[];
  declarations: number;
  frameworks: string[];
}

const node = (kind: string, line: number, col: number,
  partial: Partial<PyNode> = {}): PyNode =>
  ({ kind, line, col, children: [], ...partial });

class PyParser {
  private pos = 0;
  diagnostics: PyDiagnostic[] = [];
  private tokens: PyToken[];
  constructor(tokens: PyToken[]) { this.tokens = tokens; }
  peek(k = 0): PyToken {
    return this.tokens[Math.min(this.pos + k, this.tokens.length - 1)];
  }
  next(): PyToken { return this.tokens[this.pos++]; }
  at(value: string): boolean {
    const t = this.peek();
    return (t.type === "id" || t.type === "sym") && t.value === value;
  }
  eat(value: string): boolean {
    if (this.at(value)) { this.pos++; return true; } return false;
  }
  expect(value: string): PyToken {
    if (this.at(value)) return this.next();
    const t = this.peek();
    this.diagnostics.push({ line: t.line, col: t.col,
      message: `expected '${value}' but found '${t.value || t.type}' (parser recovery)` });
    return t;
  }
  skipNl(): void { while (this.peek().type === "nl") this.pos++; }

  parseModule(): PyNode {
    const body = this.parseStatements(true);
    return node("module", 1, 1, { children: body });
  }
  parseStatements(top = false): PyNode[] {
    const out: PyNode[] = [];
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (t.type === "eof" || t.type === "dedent") break;
      if (!top && t.type === "indent") { this.pos++; continue; }
      const before = this.pos;
      try {
        out.push(...this.parseStatement());
      } catch {
        this.diagnostics.push({ line: t.line, col: t.col,
          message: "parser recovery: skipped malformed statement" });
        while (this.peek().type !== "nl" && this.peek().type !== "eof" &&
               this.peek().type !== "dedent") this.pos++;
      }
      if (this.pos === before) this.pos++; // always make progress
    }
    return out;
  }
  /** suite after ':' — indented block or same-line simple statements */
  parseSuite(): PyNode[] {
    if (this.peek().type === "nl") {
      this.pos++;
      if (this.peek().type === "indent") {
        this.pos++;
        const body = this.parseStatements();
        if (this.peek().type === "dedent") this.pos++;
        return body;
      }
      this.diagnostics.push({ line: this.peek().line, col: 1,
        message: "expected indented block (parser recovery)" });
      return [];
    }
    const body = this.parseSimpleStatements();
    return body;
  }
  parseSimpleStatements(): PyNode[] {
    const out: PyNode[] = [];
    for (;;) {
      out.push(this.parseSimpleStatement());
      if (!this.eat(";")) break;
      if (this.peek().type === "nl" || this.peek().type === "eof") break;
    }
    if (this.peek().type === "nl") this.pos++;
    return out;
  }
  parseStatement(): PyNode[] {
    const decorators: PyNode[] = [];
    while (this.at("@")) {
      const at = this.next();
      const expr = this.parseExpression();
      decorators.push(node("decorator", at.line, at.col, { children: [expr] }));
      if (this.peek().type === "nl") this.pos++;
    }
    const t = this.peek();
    if (t.type === "id") {
      switch (t.value) {
        case "def": return [this.parseFunction(decorators, false)];
        case "class": return [this.parseClass(decorators)];
        case "async":
          if (this.peek(1).value === "def") {
            this.pos++; return [this.parseFunction(decorators, true)];
          }
          if (this.peek(1).value === "for" || this.peek(1).value === "with") {
            this.pos++; return [this.parseCompound()];
          }
          break;
        case "if": case "for": case "while": case "try":
        case "with": case "match":
          return [this.parseCompound()];
      }
    }
    const stmts = this.parseSimpleStatements();
    if (decorators.length && stmts.length) {
      stmts[0].decorators = decorators;
    }
    return stmts;
  }
  parseCompound(): PyNode {
    const t = this.next();
    const kw = t.value;
    if (kw === "if" || kw === "while") {
      const test = this.parseExpression();
      this.expect(":");
      const body = this.parseSuite();
      const children = [test, ...body];
      let elseBody: PyNode[] = [];
      if (kw === "if") {
        while (this.at("elif")) {
          const e = this.next();
          const et = this.parseExpression();
          this.expect(":");
          children.push(node("elif", e.line, e.col,
            { children: [et, ...this.parseSuite()] }));
        }
      }
      if (this.at("else")) {
        this.pos++; this.expect(":");
        elseBody = this.parseSuite();
      }
      return node(kw, t.line, t.col, { children, extra: { elseBody } });
    }
    if (kw === "for") {
      const target = this.parseTargetList();
      this.expect("in");
      const iter = this.parseExpression();
      this.expect(":");
      const body = this.parseSuite();
      let elseBody: PyNode[] = [];
      if (this.at("else")) { this.pos++; this.expect(":"); elseBody = this.parseSuite(); }
      return node("for", t.line, t.col,
        { children: [target, iter, ...body], extra: { elseBody } });
    }
    if (kw === "with") {
      const items: PyNode[] = [];
      for (;;) {
        const expr = this.parseExpression();
        let alias: PyNode | undefined;
        if (this.eat("as")) alias = this.parseTargetList();
        items.push(node("withitem", expr.line, expr.col,
          { children: alias ? [expr, alias] : [expr] }));
        if (!this.eat(",")) break;
      }
      this.expect(":");
      return node("with", t.line, t.col,
        { children: [...items, ...this.parseSuite()] });
    }
    if (kw === "try") {
      this.expect(":");
      const children = [...this.parseSuite()];
      const handlers: PyNode[] = [];
      while (this.at("except")) {
        const e = this.next();
        this.eat("*"); // except* (3.11)
        const parts: PyNode[] = [];
        if (!this.at(":")) {
          parts.push(this.parseExpression());
          if (this.eat("as")) parts.push(this.parseTargetList());
        }
        this.expect(":");
        handlers.push(node("except", e.line, e.col,
          { children: [...parts, ...this.parseSuite()] }));
      }
      let elseBody: PyNode[] = []; let finallyBody: PyNode[] = [];
      if (this.at("else")) { this.pos++; this.expect(":"); elseBody = this.parseSuite(); }
      if (this.at("finally")) { this.pos++; this.expect(":"); finallyBody = this.parseSuite(); }
      return node("try", t.line, t.col,
        { children, extra: { handlers, elseBody, finallyBody } });
    }
    if (kw === "match") {
      const subject = this.parseExpression();
      this.expect(":");
      const cases: PyNode[] = [];
      if (this.peek().type === "nl") {
        this.pos++;
        if (this.peek().type === "indent") {
          this.pos++;
          while (this.at("case")) {
            const c = this.next();
            const pattern = this.parsePattern();
            let guard: PyNode | undefined;
            if (this.eat("if")) guard = this.parseExpression();
            this.expect(":");
            cases.push(node("case", c.line, c.col,
              { children: [pattern, ...(guard ? [guard] : []),
                ...this.parseSuite()] }));
            this.skipNl();
          }
          if (this.peek().type === "dedent") this.pos++;
        }
      }
      return node("match", t.line, t.col, { children: [subject, ...cases] });
    }
    return node("exprstmt", t.line, t.col, { children: [] });
  }
  parsePattern(): PyNode {
    // capture pattern loosely as an expression (names bind)
    const start = this.peek();
    const parts: PyNode[] = [];
    let depth = 0;
    while (this.peek().type !== "eof") {
      const tk = this.peek();
      if (depth === 0 && (tk.value === ":" || tk.value === "if") &&
          tk.type !== "str") break;
      if ("([{".includes(tk.value)) depth++;
      if (")]}".includes(tk.value)) depth--;
      if (tk.type === "id" && tk.value !== "_") {
        parts.push(node("name", tk.line, tk.col, { name: tk.value }));
      }
      this.pos++;
    }
    return node("pattern", start.line, start.col, { children: parts });
  }
  parseParams(): PyNode[] {
    const params: PyNode[] = [];
    this.expect("(");
    while (!this.at(")") && this.peek().type !== "eof") {
      if (this.eat(",") || this.eat("/") ) continue;
      const t = this.peek();
      if (this.eat("**") || this.eat("*")) {
        if (this.peek().type === "id") {
          const n = this.next();
          params.push(node("param", n.line, n.col, { name: n.value }));
        }
        continue;
      }
      if (t.type === "id") {
        this.pos++;
        const param = node("param", t.line, t.col, { name: t.value });
        if (this.eat(":")) param.children.push(this.parseExpression());
        if (this.eat("=")) param.children.push(this.parseExpression());
        params.push(param);
      } else {
        this.pos++; // recovery
      }
    }
    this.expect(")");
    return params;
  }
  parseFunction(decorators: PyNode[], isAsync: boolean): PyNode {
    const t = this.expect("def");
    const nameTok = this.peek().type === "id" ? this.next() : t;
    if (this.at("[")) this.skipBalanced(); // 3.12 type parameters
    const params = this.parseParams();
    if (this.eat("->")) this.parseExpression(); // return annotation
    this.expect(":");
    const body = this.parseSuite();
    return node("func", t.line, t.col, {
      name: nameTok.value, args: params, decorators,
      children: body, extra: { async: isAsync },
      endLine: body.length ? body[body.length - 1].line : t.line,
    });
  }
  parseClass(decorators: PyNode[]): PyNode {
    const t = this.expect("class");
    const nameTok = this.peek().type === "id" ? this.next() : t;
    if (this.at("[")) this.skipBalanced();
    const bases: PyNode[] = [];
    if (this.eat("(")) {
      while (!this.at(")") && this.peek().type !== "eof") {
        if (this.eat(",")) continue;
        bases.push(this.parseExpression());
        if (this.eat("=")) bases.push(this.parseExpression());
      }
      this.expect(")");
    }
    this.expect(":");
    const body = this.parseSuite();
    return node("class", t.line, t.col, {
      name: nameTok.value, decorators, children: body,
      extra: { bases },
      endLine: body.length ? body[body.length - 1].line : t.line,
    });
  }
  skipBalanced(): void {
    let depth = 0;
    do {
      const t = this.next();
      if ("([{".includes(t.value)) depth++;
      if (")]}".includes(t.value)) depth--;
    } while (depth > 0 && this.peek().type !== "eof");
  }
  parseTargetList(): PyNode {
    const first = this.parsePostfix(this.parseAtom());
    if (!this.at(",")) return first;
    const items = [first];
    while (this.eat(",")) {
      if (this.at("in") || this.at(":") || this.at("=") ||
          this.peek().type === "nl") break;
      items.push(this.parsePostfix(this.parseAtom()));
    }
    return node("tuple", first.line, first.col, { children: items });
  }
  parseSimpleStatement(): PyNode {
    const t = this.peek();
    if (t.type === "id") {
      if (t.value === "import" || t.value === "from") return this.parseImport();
      if (t.value === "return") {
        this.pos++;
        const children = (this.peek().type === "nl" || this.at(";") ||
          this.peek().type === "eof") ? [] : [this.parseExpressionList()];
        return node("return", t.line, t.col, { children });
      }
      if (t.value === "raise") {
        this.pos++;
        const children = (this.peek().type === "nl" || this.at(";"))
          ? [] : [this.parseExpression()];
        if (this.eat("from")) children.push(this.parseExpression());
        return node("raise", t.line, t.col, { children });
      }
      if (t.value === "assert") {
        this.pos++;
        const children = [this.parseExpression()];
        if (this.eat(",")) children.push(this.parseExpression());
        return node("assert", t.line, t.col, { children });
      }
      if (t.value === "del") {
        this.pos++;
        return node("del", t.line, t.col, { children: [this.parseTargetList()] });
      }
      if (["pass", "break", "continue", "global", "nonlocal"].includes(t.value)) {
        this.pos++;
        while (this.peek().type === "id" || this.at(",")) this.pos++;
        return node(t.value, t.line, t.col);
      }
      if (t.value === "yield") {
        const expr = this.parseExpression();
        return node("exprstmt", t.line, t.col, { children: [expr] });
      }
    }
    // expression / assignment
    const first = this.parseExpressionList();
    const op = this.peek();
    if (op.type === "sym" && ["=", "+=", "-=", "*=", "/=", "//=", "%=",
        "**=", "&=", "|=", "^=", "<<=", ">>=", "@="].includes(op.value)) {
      this.pos++;
      const value = this.parseExpressionList();
      // chained assignment a = b = v
      let result = value;
      while (this.at("=")) {
        this.pos++;
        result = node("assign", t.line, t.col,
          { children: [result, this.parseExpressionList()],
            extra: { op: "=" } });
      }
      return node(op.value === "=" ? "assign" : "augassign", t.line, t.col,
        { children: [first, result], extra: { op: op.value } });
    }
    if (this.at(":") && (first.kind === "name" || first.kind === "attr" ||
        first.kind === "subscript")) {
      // annotated assignment
      this.pos++;
      const annotation = this.parseExpression();
      let value: PyNode | undefined;
      if (this.eat("=")) value = this.parseExpressionList();
      return node("annassign", t.line, t.col,
        { children: value ? [first, annotation, value] : [first, annotation] });
    }
    return node("exprstmt", t.line, t.col, { children: [first] });
  }
  parseImport(): PyNode {
    const t = this.next();
    const children: PyNode[] = [];
    if (t.value === "from") {
      let module = "";
      while (this.at(".")) { module += "."; this.pos++; }
      if (this.peek().type === "id" && this.peek().value !== "import") {
        module += this.next().value;
        while (this.eat(".")) {
          module += "." + (this.peek().type === "id" ? this.next().value : "");
        }
      }
      this.expect("import");
      const paren = this.eat("(");
      for (;;) {
        if (this.at("*")) {
          this.pos++;
          children.push(node("importname", t.line, t.col,
            { name: "*", extra: { module, alias: "*" } }));
        } else if (this.peek().type === "id") {
          const n = this.next();
          let alias = n.value;
          if (this.eat("as") && this.peek().type === "id") alias = this.next().value;
          children.push(node("importname", n.line, n.col,
            { name: n.value, extra: { module, alias } }));
        } else break;
        if (!this.eat(",")) break;
        if (paren && this.at(")")) break;
      }
      if (paren) this.expect(")");
      return node("import", t.line, t.col,
        { name: module, children, extra: { from: true } });
    }
    for (;;) {
      let module = "";
      if (this.peek().type === "id") {
        module = this.next().value;
        while (this.eat(".")) {
          module += "." + (this.peek().type === "id" ? this.next().value : "");
        }
      }
      let alias = module.split(".")[0];
      if (this.eat("as") && this.peek().type === "id") alias = this.next().value;
      children.push(node("importname", t.line, t.col,
        { name: module, extra: { module, alias } }));
      if (!this.eat(",")) break;
    }
    return node("import", t.line, t.col, { children });
  }
  parseExpressionList(): PyNode {
    const first = this.parseExpression();
    if (!this.at(",")) return first;
    const items = [first];
    while (this.eat(",")) {
      if (this.peek().type === "nl" || this.at(";") || this.at(")") ||
          this.at("]") || this.at("=")) break;
      items.push(this.parseExpression());
    }
    return node("tuple", first.line, first.col, { children: items });
  }
  parseExpression(): PyNode {
    if (this.at("lambda")) {
      const t = this.next();
      const params: PyNode[] = [];
      while (!this.at(":") && this.peek().type !== "eof") {
        if (this.peek().type === "id") {
          const n = this.next();
          const p = node("param", n.line, n.col, { name: n.value });
          if (this.eat("=")) p.children.push(this.parseExpression());
          params.push(p);
        } else this.pos++;
        this.eat(",");
      }
      this.expect(":");
      const body = this.parseExpression();
      return node("lambda", t.line, t.col, { args: params, children: [body] });
    }
    if (this.at("yield")) {
      const t = this.next();
      this.eat("from");
      const children = (this.peek().type === "nl" || this.at(")") ||
        this.at(",") || this.at(";")) ? [] : [this.parseExpression()];
      return node("yield", t.line, t.col, { children });
    }
    let expr = this.parseOr();
    if (this.at("if")) {
      const t = this.next();
      const test = this.parseOr();
      this.expect("else");
      const orelse = this.parseExpression();
      expr = node("ifexp", t.line, t.col, { children: [test, expr, orelse] });
    }
    if (this.at(":=") && expr.kind === "name") {
      const t = this.next();
      const value = this.parseExpression();
      expr = node("walrus", t.line, t.col, { children: [expr, value] });
    }
    return expr;
  }
  private parseOr(): PyNode {
    let left = this.parseAnd();
    while (this.at("or")) {
      const t = this.next();
      left = node("boolop", t.line, t.col,
        { children: [left, this.parseAnd()], extra: { op: "or" } });
    }
    return left;
  }
  private parseAnd(): PyNode {
    let left = this.parseNot();
    while (this.at("and")) {
      const t = this.next();
      left = node("boolop", t.line, t.col,
        { children: [left, this.parseNot()], extra: { op: "and" } });
    }
    return left;
  }
  private parseNot(): PyNode {
    if (this.at("not")) {
      const t = this.next();
      return node("unary", t.line, t.col,
        { children: [this.parseNot()], extra: { op: "not" } });
    }
    return this.parseComparison();
  }
  private parseComparison(): PyNode {
    let left = this.parseBitOr();
    for (;;) {
      const t = this.peek();
      let op = "";
      if (t.type === "sym" && ["==", "!=", "<", ">", "<=", ">="].includes(t.value)) {
        op = t.value; this.pos++;
      } else if (t.type === "id" && t.value === "in") { op = "in"; this.pos++; }
      else if (t.type === "id" && t.value === "is") {
        this.pos++; op = this.eat("not") ? "is not" : "is";
      } else if (t.type === "id" && t.value === "not" &&
                 this.peek(1).value === "in") {
        this.pos += 2; op = "not in";
      } else break;
      left = node("compare", t.line, t.col,
        { children: [left, this.parseBitOr()], extra: { op } });
    }
    return left;
  }
  private binaryLevel(next: () => PyNode, ops: string[]): PyNode {
    let left = next();
    for (;;) {
      const t = this.peek();
      if (t.type === "sym" && ops.includes(t.value)) {
        this.pos++;
        left = node("binop", t.line, t.col,
          { children: [left, next()], extra: { op: t.value } });
      } else break;
    }
    return left;
  }
  private parseBitOr(): PyNode {
    return this.binaryLevel(() => this.parseBitXor(), ["|"]);
  }
  private parseBitXor(): PyNode {
    return this.binaryLevel(() => this.parseBitAnd(), ["^"]);
  }
  private parseBitAnd(): PyNode {
    return this.binaryLevel(() => this.parseShift(), ["&"]);
  }
  private parseShift(): PyNode {
    return this.binaryLevel(() => this.parseArith(), ["<<", ">>"]);
  }
  private parseArith(): PyNode {
    return this.binaryLevel(() => this.parseTerm(), ["+", "-"]);
  }
  private parseTerm(): PyNode {
    return this.binaryLevel(() => this.parseUnary(), ["*", "/", "//", "%", "@"]);
  }
  private parseUnary(): PyNode {
    const t = this.peek();
    if (t.type === "sym" && ["+", "-", "~"].includes(t.value)) {
      this.pos++;
      return node("unary", t.line, t.col,
        { children: [this.parseUnary()], extra: { op: t.value } });
    }
    if (t.type === "id" && t.value === "await") {
      this.pos++;
      return node("await", t.line, t.col, { children: [this.parseUnary()] });
    }
    if (t.type === "sym" && t.value === "*") {
      this.pos++;
      return node("star", t.line, t.col, { children: [this.parseUnary()] });
    }
    return this.parsePower();
  }
  private parsePower(): PyNode {
    let base = this.parsePostfix(this.parseAtom());
    if (this.at("**")) {
      const t = this.next();
      base = node("binop", t.line, t.col,
        { children: [base, this.parseUnary()], extra: { op: "**" } });
    }
    return base;
  }
  parsePostfix(expr: PyNode): PyNode {
    for (;;) {
      const t = this.peek();
      if (this.at(".")) {
        this.pos++;
        const n = this.peek().type === "id" ? this.next() : t;
        expr = node("attr", t.line, t.col, { name: n.value, children: [expr] });
      } else if (this.at("(")) {
        expr = this.parseCall(expr);
      } else if (this.at("[")) {
        this.pos++;
        const parts: PyNode[] = [];
        for (;;) {
          if (this.at(":")) {
            parts.push(node("slice", t.line, t.col, { children: [] }));
          } else {
            const first = this.parseExpression();
            if (this.at(":")) {
              this.pos++;
              const upper = (this.at("]") || this.at(":") || this.at(","))
                ? undefined : this.parseExpression();
              if (this.at(":")) {
                this.pos++;
                if (!this.at("]") && !this.at(",")) this.parseExpression();
              }
              parts.push(node("slice", t.line, t.col,
                { children: upper ? [first, upper] : [first] }));
            } else parts.push(first);
          }
          if (!this.eat(",")) break;
          if (this.at("]")) break;
        }
        this.expect("]");
        expr = node("subscript", t.line, t.col, { children: [expr, ...parts] });
      } else break;
    }
    return expr;
  }
  private parseCall(func: PyNode): PyNode {
    const t = this.expect("(");
    const args: PyNode[] = [];
    while (!this.at(")") && this.peek().type !== "eof") {
      if (this.eat(",")) continue;
      if (this.at("**")) {
        const s = this.next();
        args.push(node("kwstar", s.line, s.col,
          { children: [this.parseExpression()] }));
        continue;
      }
      if (this.at("*")) {
        const s = this.next();
        args.push(node("star", s.line, s.col,
          { children: [this.parseExpression()] }));
        continue;
      }
      if (this.peek().type === "id" && this.peek(1).value === "=") {
        const n = this.next(); this.pos++; // name =
        args.push(node("kwarg", n.line, n.col,
          { name: n.value, children: [this.parseExpression()] }));
        continue;
      }
      let arg = this.parseExpression();
      if (this.at("for")) arg = this.parseComprehensionTail(arg, "genexp");
      args.push(arg);
    }
    this.expect(")");
    return node("call", t.line, t.col, { children: [func, ...args] });
  }
  private parseComprehensionTail(first: PyNode, kind: string): PyNode {
    const clauses: PyNode[] = [];
    while (this.at("for") || this.at("if")) {
      const t = this.next();
      if (t.value === "for") {
        const target = this.parseTargetList();
        this.expect("in");
        // 'or' test only, so a following 'if' is the comp clause
        const iter = this.parseOr();
        clauses.push(node("compfor", t.line, t.col, { children: [target, iter] }));
      } else {
        clauses.push(node("compif", t.line, t.col,
          { children: [this.parseOr()] }));
      }
    }
    return node(kind, first.line, first.col, { children: [first, ...clauses] });
  }
  parseAtom(): PyNode {
    const t = this.peek();
    if (t.type === "id") {
      this.pos++;
      if (["True", "False", "None"].includes(t.value)) {
        return node("const", t.line, t.col,
          { value: t.value, extra: { constType: t.value } });
      }
      return node("name", t.line, t.col, { name: t.value });
    }
    if (t.type === "str" || t.type === "fstr") {
      // adjacent string concatenation
      let value = ""; const vars: string[] = []; const exprs: string[] = [];
      let isF = false;
      while (this.peek().type === "str" || this.peek().type === "fstr") {
        const s = this.next();
        value += s.value;
        if (s.type === "fstr") {
          isF = true; vars.push(...(s.vars ?? [])); exprs.push(...(s.exprs ?? []));
        }
      }
      return node(isF ? "fstring" : "const", t.line, t.col,
        { value, extra: { constType: "str", vars, exprs } });
    }
    if (t.type === "num") {
      this.pos++;
      return node("const", t.line, t.col,
        { value: t.value, extra: { constType: "num" } });
    }
    if (this.at("(")) {
      this.pos++;
      if (this.eat(")")) return node("tuple", t.line, t.col, { children: [] });
      let inner = this.parseExpression();
      if (this.at("for")) inner = this.parseComprehensionTail(inner, "genexp");
      if (this.at(",")) {
        const items = [inner];
        while (this.eat(",")) {
          if (this.at(")")) break;
          items.push(this.parseExpression());
        }
        this.expect(")");
        return node("tuple", t.line, t.col, { children: items });
      }
      this.expect(")");
      return inner;
    }
    if (this.at("[")) {
      this.pos++;
      if (this.eat("]")) return node("list", t.line, t.col, { children: [] });
      let first = this.parseExpression();
      if (this.at("for")) {
        const comp = this.parseComprehensionTail(first, "listcomp");
        this.expect("]");
        return comp;
      }
      const items = [first];
      while (this.eat(",")) {
        if (this.at("]")) break;
        items.push(this.parseExpression());
      }
      this.expect("]");
      return node("list", t.line, t.col, { children: items });
    }
    if (this.at("{")) {
      this.pos++;
      if (this.eat("}")) return node("dict", t.line, t.col, { children: [] });
      if (this.at("**")) {
        this.pos++;
        const v = this.parseExpression();
        const items = [node("dictitem", t.line, t.col, { children: [v] })];
        while (this.eat(",")) {
          if (this.at("}")) break;
          items.push(this.parseDictItem());
        }
        this.expect("}");
        return node("dict", t.line, t.col, { children: items });
      }
      const first = this.parseExpression();
      if (this.at(":")) {
        this.pos++;
        const v = this.parseExpression();
        if (this.at("for")) {
          const comp = this.parseComprehensionTail(
            node("dictitem", t.line, t.col, { children: [first, v] }),
            "dictcomp");
          this.expect("}");
          return comp;
        }
        const items = [node("dictitem", t.line, t.col, { children: [first, v] })];
        while (this.eat(",")) {
          if (this.at("}")) break;
          items.push(this.parseDictItem());
        }
        this.expect("}");
        return node("dict", t.line, t.col, { children: items });
      }
      if (this.at("for")) {
        const comp = this.parseComprehensionTail(first, "setcomp");
        this.expect("}");
        return comp;
      }
      const items = [first];
      while (this.eat(",")) {
        if (this.at("}")) break;
        items.push(this.parseExpression());
      }
      this.expect("}");
      return node("set", t.line, t.col, { children: items });
    }
    if (this.at("...")) {
      this.pos++;
      return node("const", t.line, t.col,
        { value: "...", extra: { constType: "ellipsis" } });
    }
    this.diagnostics.push({ line: t.line, col: t.col,
      message: `unexpected token '${t.value || t.type}' (parser recovery)` });
    this.pos++;
    return node("name", t.line, t.col, { name: "_recovery" });
  }
  private parseDictItem(): PyNode {
    const t = this.peek();
    if (this.eat("**")) {
      return node("dictitem", t.line, t.col,
        { children: [this.parseExpression()] });
    }
    const k = this.parseExpression();
    this.expect(":");
    const v = this.parseExpression();
    return node("dictitem", t.line, t.col, { children: [k, v] });
  }
}

export function parsePython(code: string, filename = "input.py"): PyUnit {
  const { tokens, diagnostics } = lexPython(code);
  const parser = new PyParser(tokens);
  const program = parser.parseModule();
  const imports: PyUnit["imports"] = [];
  let declarations = 0;
  walkPython(program, (n) => {
    if (n.kind === "importname") {
      imports.push({
        module: String(n.extra?.module ?? n.name ?? ""),
        alias: String(n.extra?.alias ?? n.name ?? ""),
        line: n.line,
      });
    }
    if (n.kind === "func" || n.kind === "class") declarations++;
  });
  const mods = imports.map((x) => x.module).join(" ");
  const frameworks: string[] = [];
  if (/(^| )django/.test(mods) || /settings\.py$/.test(filename)) frameworks.push("Django");
  if (/(^| )flask/.test(mods)) frameworks.push("Flask");
  if (/(^| )fastapi/.test(mods)) frameworks.push("FastAPI");
  if (/(^| )sqlalchemy/.test(mods)) frameworks.push("SQLAlchemy");
  if (/(^| )jinja2/.test(mods)) frameworks.push("Jinja2");
  return {
    filename, program,
    diagnostics: [...diagnostics, ...parser.diagnostics],
    imports, declarations, frameworks,
  };
}

export function walkPython(n: PyNode, visit: (n: PyNode) => void): void {
  visit(n);
  for (const d of n.decorators ?? []) walkPython(d, visit);
  for (const a of n.args ?? []) walkPython(a, visit);
  for (const c of n.children) walkPython(c, visit);
  const extra = n.extra ?? {};
  for (const key of ["elseBody", "finallyBody", "handlers", "bases"]) {
    const v = extra[key];
    if (Array.isArray(v)) for (const c of v as PyNode[]) walkPython(c, visit);
  }
}

/* ============================ rule registry ============================ */
export type PyClassification =
  "confirmed" | "potential" | "informational" | "manual-review";

export interface PyRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; references: string; version: string;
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

type PyRuleRow = [string, string, Severity, string, string, string, string, string, string];
function pyRule(row: PyRuleRow): PyRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: pyLs(bn, en),
    description: pyLs(
      `${bn} — AST/taint প্রমাণসহ চিহ্নিত; নিশ্চিত বনাম সম্ভাব্য আলাদা করে দেখানো হয়।`,
      `${en} — flagged with AST/taint evidence; confirmed vs potential is distinguished.`),
    remediation: pyLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (parameterized SQL, " +
      "subprocess argument lists without shell, yaml.safe_load, " +
      "secrets module, verify=True, secure_filename, DEBUG=False " +
      "with secure cookies, auth dependencies/decorators) are not " +
      "flagged; context in unscanned files can still matter.",
    evidenceRequirement:
      "AST call/assignment/config node with tainted, constant or " +
      "configuration evidence at the reported line (secrets redacted, " +
      "taint source->sink path recorded where applicable).",
    references: `${cwe} · ${owasp}`,
    version: PYTHON_RULE_VERSION,
  };
}

const PY_RULE_ROWS: PyRuleRow[] = [
  // upgraded existing SRC IDs (stable)
  ["SRC-001", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "Hardcoded credential/secret", "Hardcoded credential/secret",
    "Load secrets from environment/secret manager; rotate the exposed value.",
    "Secret environment/secret manager থেকে নিন; ফাঁস হওয়া মান rotate করুন।"],
  ["SRC-002", "hardcoded-secret", "CRITICAL", "CWE-798", A07,
    "Private/cloud key material in code", "Code-এ private/cloud key",
    "Remove and rotate the key immediately; never commit key material.",
    "Key এখনই সরিয়ে rotate করুন; key material কখনো commit করবেন না।"],
  ["SRC-013", "weak-crypto", "MEDIUM", "CWE-327", A02,
    "Weak hash algorithm (MD5/SHA-1)", "দুর্বল hash algorithm (MD5/SHA-1)",
    "Use SHA-256+ for integrity and bcrypt/Argon2/pbkdf2 for passwords.",
    "Integrity-তে SHA-256+, password-এ bcrypt/Argon2/pbkdf2 ব্যবহার করুন।"],
  ["SRC-030", "sql-injection", "HIGH", "CWE-89", A03,
    "SQL injection via string construction", "String বানিয়ে SQL injection",
    "Use parameterized queries (%s placeholders with a params tuple); never format input into SQL.",
    "Parameterized query (%s placeholder + params tuple) ব্যবহার করুন; input SQL-এ format করবেন না।"],
  ["SRC-031", "command-injection", "HIGH", "CWE-78", A03,
    "OS command execution via shell (os.system / shell=True)",
    "Shell দিয়ে OS command (os.system / shell=True)",
    "Use subprocess with an argument list and shell=False; allowlist values.",
    "Argument list সহ subprocess, shell=False ব্যবহার করুন; মান allowlist করুন।"],
  ["SRC-032", "unsafe-deserialization", "HIGH", "CWE-502", A08,
    "Unsafe deserialization (pickle / yaml.load)", "Unsafe deserialization (pickle / yaml.load)",
    "Use JSON or yaml.safe_load; never unpickle untrusted data.",
    "JSON বা yaml.safe_load ব্যবহার করুন; অবিশ্বস্ত data unpickle করবেন না।"],
  ["SRC-033", "code-injection", "CRITICAL", "CWE-95", A03,
    "eval/exec of untrusted input", "অবিশ্বস্ত input eval/exec",
    "Remove eval/exec; parse data with json/ast.literal_eval and explicit logic.",
    "Eval/exec বাদ দিন; json/ast.literal_eval ও স্পষ্ট logic দিয়ে data পড়ুন।"],
  ["SRC-034", "tls-verification", "MEDIUM", "CWE-295", A02,
    "TLS verification disabled (verify=False)", "TLS যাচাই বন্ধ (verify=False)",
    "Keep verify=True; pass a proper CA bundle for internal services.",
    "Verify=True রাখুন; internal service-এ সঠিক CA bundle দিন।"],
  ["SRC-035", "weak-config", "MEDIUM", "CWE-489", A05,
    "Debug mode enabled", "Debug mode চালু",
    "Disable debug in production (DEBUG=False / app.run(debug=False)).",
    "Production-এ debug বন্ধ করুন (DEBUG=False / app.run(debug=False))।"],
  ["SRC-036", "ssrf", "HIGH", "CWE-918", A10,
    "SSRF: server request to user-controlled URL", "SSRF: user-নিয়ন্ত্রিত URL-এ server request",
    "Allowlist hosts/schemes, block private IPs, limit redirects and timeouts.",
    "Host/scheme allowlist করুন, private IP block করুন, redirect ও timeout সীমিত রাখুন।"],
  ["SRC-037", "path-traversal", "HIGH", "CWE-22", A01,
    "Path traversal via user-controlled file path", "User-নিয়ন্ত্রিত ফাইলের পথ দিয়ে path traversal",
    "Resolve the path and verify containment inside the allowed directory; use secure_filename for uploads.",
    "পথ resolve করে অনুমোদিত folder-এর ভিতরে আছে কিনা যাচাই করুন; upload-এ secure_filename ব্যবহার করুন।"],
  ["SRC-038", "xss", "HIGH", "CWE-79", A03,
    "Unescaped HTML rendering (|safe / Markup / mark_safe)",
    "Escape ছাড়া HTML rendering (|safe / Markup / mark_safe)",
    "Let the template autoescape; escape with html.escape/markupsafe.escape before marking safe.",
    "Template autoescape-কে কাজ করতে দিন; safe করার আগে html.escape/markupsafe.escape করুন।"],
  // Python language + web appsec
  ["PY-101", "ldap-injection", "HIGH", "CWE-90", A03,
    "LDAP injection", "LDAP injection",
    "Escape LDAP filter metacharacters (ldap.filter.escape_filter_chars) or use parameterized APIs.",
    "LDAP filter metacharacter escape করুন (ldap.filter.escape_filter_chars) বা parameterized API ব্যবহার করুন।"],
  ["PY-102", "xpath-injection", "HIGH", "CWE-643", A03,
    "XPath injection", "XPath injection",
    "Use XPath variables instead of formatting input into expressions.",
    "Input format না করে XPath variable ব্যবহার করুন।"],
  ["PY-103", "template-injection", "HIGH", "CWE-1336", A03,
    "Server-side template injection (template from input)",
    "Server-side template injection (input থেকে template)",
    "Render fixed templates with data bindings; never compile user input as a template.",
    "Data binding সহ নির্দিষ্ট template render করুন; user input template হিসেবে compile করবেন না।"],
  ["PY-104", "code-injection", "HIGH", "CWE-470", A08,
    "Dynamic import / getattr with user-controlled name",
    "User-নিয়ন্ত্রিত নাম দিয়ে dynamic import / getattr",
    "Allowlist importable modules/attributes; never import names from request data.",
    "Importযোগ্য module/attribute allowlist করুন; request data থেকে নাম import করবেন না।"],
  ["PY-105", "weak-config", "MEDIUM", "CWE-319", A02,
    "Cleartext HTTP communication", "Cleartext HTTP যোগাযোগ",
    "Use https:// for external communication and API endpoints.",
    "বাইরের যোগাযোগ ও API endpoint-এ https:// ব্যবহার করুন।"],
  ["PY-106", "open-redirect", "MEDIUM", "CWE-601", A01,
    "Open redirect to user-controlled URL", "User-নিয়ন্ত্রিত URL-এ open redirect",
    "Allowlist redirect destinations (relative paths / known hosts, url_has_allowed_host_and_scheme).",
    "Redirect গন্তব্য allowlist করুন (relative path / জানা host, url_has_allowed_host_and_scheme)।"],
  ["PY-107", "weak-config", "HIGH", "CWE-942", A05,
    "Insecure CORS (wildcard origin with credentials)",
    "অনিরাপদ CORS (credentials সহ wildcard origin)",
    "Allowlist exact origins; never combine allow_origins=['*'] with allow_credentials=True.",
    "নির্দিষ্ট origin allowlist করুন; allow_credentials=True-এর সাথে allow_origins=['*'] কখনো নয়।"],
  ["PY-108", "weak-config", "LOW", "CWE-693", A05,
    "Missing security headers middleware — observation",
    "Security headers middleware নেই — পর্যবেক্ষণ",
    "Add security headers (Django SecurityMiddleware / Flask-Talisman / secure headers middleware).",
    "Security headers যোগ করুন (Django SecurityMiddleware / Flask-Talisman / secure headers middleware)।"],
  ["PY-109", "insecure-storage", "MEDIUM", "CWE-377", A05,
    "Insecure temporary file (tempfile.mktemp / predictable name)",
    "অনিরাপদ temporary ফাইল (tempfile.mktemp / অনুমানযোগ্য নাম)",
    "Use tempfile.NamedTemporaryFile/mkstemp with restrictive permissions.",
    "Restrictive permission সহ tempfile.NamedTemporaryFile/mkstemp ব্যবহার করুন।"],
  ["PY-110", "weak-config", "MEDIUM", "CWE-732", A05,
    "World-writable permissions (chmod 0o777)", "World-writable permission (chmod 0o777)",
    "Use least-privilege modes (0o600 files, 0o700 directories).",
    "সর্বনিম্ন ক্ষমতার mode ব্যবহার করুন (ফাইল 0o600, folder 0o700)।"],
  ["PY-111", "path-traversal", "HIGH", "CWE-22", A01,
    "Unsafe archive extraction (extractall without filter)",
    "Unsafe archive extraction (filter ছাড়া extractall)",
    "Use tarfile data filter (filter='data') / validate member paths stay inside the destination.",
    "Tarfile data filter (filter='data') ব্যবহার করুন / member পথ গন্তব্যের ভিতরে যাচাই করুন।"],
  ["PY-112", "weak-crypto", "MEDIUM", "CWE-338", A02,
    "random module used for a security value", "Security মানে random module ব্যবহার",
    "Use the secrets module (secrets.token_urlsafe) for tokens, OTPs and passwords.",
    "Token/OTP/password-এ secrets module (secrets.token_urlsafe) ব্যবহার করুন।"],
  ["PY-113", "weak-crypto", "HIGH", "CWE-321", A02,
    "Hardcoded cryptographic key/IV", "Hardcoded cryptographic key/IV",
    "Load keys from env/KMS; generate a random IV/nonce per message.",
    "Key env/KMS থেকে নিন; প্রতি message-এ random IV/nonce বানান।"],
  ["PY-114", "weak-crypto", "HIGH", "CWE-327", A02,
    "Weak cipher (DES/RC4/ECB mode)", "দুর্বল cipher (DES/RC4/ECB mode)",
    "Use AES-GCM or ChaCha20-Poly1305 with random nonces.",
    "Random nonce সহ AES-GCM বা ChaCha20-Poly1305 ব্যবহার করুন।"],
  ["PY-115", "weak-auth", "HIGH", "CWE-916", A07,
    "Weak password hashing / plaintext password comparison",
    "দুর্বল password hashing / plaintext password তুলনা",
    "Hash passwords with bcrypt/Argon2/pbkdf2_hmac and compare with hmac.compare_digest.",
    "Bcrypt/Argon2/pbkdf2_hmac দিয়ে password hash করুন, hmac.compare_digest দিয়ে তুলনা করুন।"],
  ["PY-116", "info-exposure", "MEDIUM", "CWE-532", A09,
    "Sensitive data in logs", "Log-এ sensitive data",
    "Never log passwords/tokens/PII; redact before logging.",
    "Password/token/PII কখনো log করবেন না; log-এর আগে redact করুন।"],
  ["PY-117", "weak-auth", "HIGH", "CWE-347", A07,
    "Weak JWT validation (verify off / alg none / decode-as-verify)",
    "দুর্বল JWT যাচাই (verify বন্ধ / alg none / decode-কে verify ধরা)",
    "Use jwt.decode with verify_signature and an algorithms allowlist; never trust unverified claims.",
    "Verify_signature ও algorithms allowlist সহ jwt.decode ব্যবহার করুন; unverified claim বিশ্বাস করবেন না।"],
  ["PY-118", "weak-auth", "MEDIUM", "CWE-352", A01,
    "CSRF protection disabled/exempted", "CSRF সুরক্ষা বন্ধ/exempt",
    "Keep CSRF middleware/tokens on cookie-authenticated state-changing views; exempt only token APIs.",
    "Cookie-auth state-changing view-তে CSRF middleware/token রাখুন; শুধু token API exempt করুন।"],
  ["PY-119", "weak-config", "MEDIUM", "CWE-614", A05,
    "Insecure cookie configuration (missing secure/httponly/samesite)",
    "অনিরাপদ cookie configuration (secure/httponly/samesite নেই)",
    "Set secure=True (HTTPS), httponly=True, samesite='Lax'/'Strict' on session cookies.",
    "Session cookie-তে secure=True (HTTPS), httponly=True, samesite='Lax'/'Strict' রাখুন।"],
  ["PY-120", "weak-auth", "MEDIUM", "CWE-613", A07,
    "Insecure session configuration", "অনিরাপদ session configuration",
    "Use a strong env-loaded secret, secure cookie flags and a bounded session lifetime.",
    "Env থেকে শক্তিশালী secret, secure cookie flag ও সীমিত session lifetime রাখুন।"],
  ["PY-121", "unsafe-deserialization", "HIGH", "CWE-502", A08,
    "Unsafe deserialization (marshal/shelve/dill/cloudpickle)",
    "Unsafe deserialization (marshal/shelve/dill/cloudpickle)",
    "Use JSON or signed, schema-validated formats; never load untrusted serialized objects.",
    "JSON বা signed, schema-validated format ব্যবহার করুন; অবিশ্বস্ত serialized object load করবেন না।"],
  ["PY-122", "command-injection", "HIGH", "CWE-88", A03,
    "Argument injection into subprocess from input",
    "Input থেকে subprocess-এ argument injection",
    "Allowlist program/arguments; use '--' before user values and validate options.",
    "Program/argument allowlist করুন; user মানের আগে '--' দিন, option যাচাই করুন।"],
  ["PY-123", "xxe", "HIGH", "CWE-611", A05,
    "XXE: XML parser with external entities enabled",
    "XXE: external entity চালু XML parser",
    "Parse with defusedxml or disable DTD/external entities (resolve_entities=False, no_network=True).",
    "Defusedxml দিয়ে parse করুন অথবা DTD/external entity বন্ধ করুন (resolve_entities=False, no_network=True)।"],
  ["PY-124", "weak-auth", "MEDIUM", "CWE-617", A04,
    "assert used for security/authorization checks",
    "Security/authorization check-এ assert ব্যবহার",
    "Use explicit if checks raising PermissionDenied/HTTPException; asserts vanish under python -O.",
    "PermissionDenied/HTTPException সহ স্পষ্ট if check ব্যবহার করুন; python -O-তে assert মুছে যায়।"],
  ["PY-125", "tls-verification", "HIGH", "CWE-326", A02,
    "Weak TLS configuration (old protocol / CERT_NONE)",
    "দুর্বল TLS configuration (পুরনো protocol / CERT_NONE)",
    "Use ssl.create_default_context() (TLS 1.2+, CERT_REQUIRED, hostname checks).",
    "Ssl.create_default_context() ব্যবহার করুন (TLS 1.2+, CERT_REQUIRED, hostname check)।"],
  ["PY-126", "info-exposure", "MEDIUM", "CWE-209", A05,
    "Error/stack information leaked to client", "Client-এর কাছে error/stack তথ্য ফাঁস",
    "Return generic errors to clients; log tracebacks server-side only.",
    "Client-কে generic error দিন; traceback শুধু server-side log করুন।"],
  ["PY-127", "weak-config", "LOW", "CWE-770", A05,
    "HTTP request without timeout — observation", "Timeout ছাড়া HTTP request — পর্যবেক্ষণ",
    "Set an explicit timeout on outbound requests to avoid hanging workers.",
    "Worker আটকে যাওয়া এড়াতে outbound request-এ স্পষ্ট timeout রাখুন।"],
  ["PY-128", "path-traversal", "MEDIUM", "CWE-59", A01,
    "Symlink-unsafe file operation from input", "Input থেকে symlink-unsafe ফাইল operation",
    "Resolve realpath and containment-check before following links from user paths.",
    "User পথের link অনুসরণের আগে realpath resolve ও containment যাচাই করুন।"],
  // Django
  ["DJ-201", "weak-config", "HIGH", "CWE-942", A05,
    "Django ALLOWED_HOSTS wildcard", "Django ALLOWED_HOSTS wildcard",
    "List exact production hostnames in ALLOWED_HOSTS; never ['*'] in production.",
    "ALLOWED_HOSTS-এ নির্দিষ্ট production hostname রাখুন; production-এ ['*'] কখনো নয়।"],
  ["DJ-202", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "Django SECRET_KEY hardcoded", "Django SECRET_KEY hardcoded",
    "Load SECRET_KEY from the environment; rotate it if committed.",
    "SECRET_KEY environment থেকে নিন; commit হয়ে থাকলে rotate করুন।"],
  ["DJ-203", "weak-config", "MEDIUM", "CWE-614", A05,
    "Django CSRF cookie not secure / CSRF middleware missing",
    "Django CSRF cookie secure নয় / CSRF middleware নেই",
    "Set CSRF_COOKIE_SECURE=True and keep CsrfViewMiddleware enabled.",
    "CSRF_COOKIE_SECURE=True রাখুন, CsrfViewMiddleware চালু রাখুন।"],
  ["DJ-204", "weak-config", "MEDIUM", "CWE-614", A05,
    "Django session cookie not secure", "Django session cookie secure নয়",
    "Set SESSION_COOKIE_SECURE=True and SESSION_COOKIE_HTTPONLY=True behind HTTPS.",
    "HTTPS-এর পেছনে SESSION_COOKIE_SECURE=True ও SESSION_COOKIE_HTTPONLY=True রাখুন।"],
  ["DJ-205", "sql-injection", "HIGH", "CWE-89", A03,
    "Django raw SQL / extra() with formatted input",
    "Formatted input সহ Django raw SQL / extra()",
    "Use the ORM or raw() with params=[...]; never format input into SQL.",
    "ORM অথবা params=[...] সহ raw() ব্যবহার করুন; input SQL-এ format করবেন না।"],
  ["DJ-206", "xss", "HIGH", "CWE-79", A03,
    "Django mark_safe/format_html with tainted data",
    "Tainted data সহ Django mark_safe/format_html",
    "Use format_html with escaped args or escape() before mark_safe.",
    "Escaped arg সহ format_html অথবা mark_safe-এর আগে escape() ব্যবহার করুন।"],
  ["DJ-207", "file-upload", "HIGH", "CWE-434", A04,
    "Django file upload without validation", "Validation ছাড়া Django file upload",
    "Validate extension/content type/size; store outside webroot with generated names.",
    "Extension/content type/size যাচাই করুন; generated নামে webroot-এর বাইরে রাখুন।"],
  ["DJ-208", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Django view without visible permission check — potential",
    "দৃশ্যমান permission check ছাড়া Django view — সম্ভাব্য",
    "Add @login_required/@permission_required or DRF permission_classes to sensitive views.",
    "Sensitive view-তে @login_required/@permission_required বা DRF permission_classes যোগ করুন।"],
  ["DJ-209", "weak-config", "LOW", "CWE-693", A05,
    "Django SecurityMiddleware missing — observation",
    "Django SecurityMiddleware নেই — পর্যবেক্ষণ",
    "Enable SecurityMiddleware and SECURE_* settings (SSL redirect, HSTS, nosniff).",
    "SecurityMiddleware ও SECURE_* settings চালু করুন (SSL redirect, HSTS, nosniff)।"],
  ["DJ-210", "weak-config", "MEDIUM", "CWE-319", A02,
    "Django SECURE_SSL_REDIRECT disabled", "Django SECURE_SSL_REDIRECT বন্ধ",
    "Set SECURE_SSL_REDIRECT=True behind HTTPS (with proxy header configured correctly).",
    "HTTPS-এর পেছনে SECURE_SSL_REDIRECT=True রাখুন (proxy header ঠিকমতো সেট করে)।"],
  // Flask
  ["FL-211", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "Flask secret_key hardcoded", "Flask secret_key hardcoded",
    "Load app.secret_key from the environment; rotate if committed.",
    "App.secret_key environment থেকে নিন; commit হয়ে থাকলে rotate করুন।"],
  ["FL-212", "weak-config", "MEDIUM", "CWE-614", A05,
    "Flask session cookie not secure", "Flask session cookie secure নয়",
    "Set SESSION_COOKIE_SECURE/HTTPONLY/SAMESITE in app.config behind HTTPS.",
    "HTTPS-এর পেছনে app.config-এ SESSION_COOKIE_SECURE/HTTPONLY/SAMESITE রাখুন।"],
  ["FL-213", "template-injection", "HIGH", "CWE-1336", A03,
    "Flask render_template_string with tainted template",
    "Tainted template সহ Flask render_template_string",
    "Render fixed template files with data bindings; never build templates from input.",
    "Data binding সহ নির্দিষ্ট template file render করুন; input দিয়ে template বানাবেন না।"],
  ["FL-214", "file-upload", "HIGH", "CWE-434", A04,
    "Flask upload saved without secure_filename/validation",
    "Secure_filename/validation ছাড়া Flask upload সংরক্ষণ",
    "Use werkzeug secure_filename, extension allowlist, and store outside webroot.",
    "Werkzeug secure_filename, extension allowlist ব্যবহার করুন, webroot-এর বাইরে রাখুন।"],
  ["FL-215", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Flask route without visible auth check — potential",
    "দৃশ্যমান auth check ছাড়া Flask route — সম্ভাব্য",
    "Add @login_required or an explicit session/role check to sensitive routes.",
    "Sensitive route-এ @login_required বা স্পষ্ট session/role check যোগ করুন।"],
  // FastAPI
  ["FA-216", "weak-auth", "MEDIUM", "CWE-862", A01,
    "FastAPI endpoint without auth dependency — potential",
    "Auth dependency ছাড়া FastAPI endpoint — সম্ভাব্য",
    "Add Depends(get_current_user) (or router-level dependencies) to sensitive endpoints.",
    "Sensitive endpoint-এ Depends(get_current_user) (বা router-level dependencies) যোগ করুন।"],
  ["FA-217", "weak-config", "HIGH", "CWE-942", A05,
    "FastAPI/Starlette CORS wildcard with credentials",
    "Credentials সহ FastAPI/Starlette CORS wildcard",
    "Allowlist exact origins in CORSMiddleware; never ['*'] with allow_credentials=True.",
    "CORSMiddleware-এ নির্দিষ্ট origin allowlist করুন; allow_credentials=True-এর সাথে ['*'] কখনো নয়।"],
  ["FA-218", "file-upload", "HIGH", "CWE-434", A04,
    "FastAPI UploadFile saved without validation",
    "Validation ছাড়া FastAPI UploadFile সংরক্ষণ",
    "Validate content type/extension/size; save with a generated name outside webroot.",
    "Content type/extension/size যাচাই করুন; generated নামে webroot-এর বাইরে রাখুন।"],
  ["FA-219", "info-exposure", "MEDIUM", "CWE-359", A04,
    "Sensitive fields exposed in API response — potential",
    "API response-এ sensitive field উন্মুক্ত — সম্ভাব্য",
    "Use a response_model that excludes password/hash/token fields.",
    "Password/hash/token field বাদ দেওয়া response_model ব্যবহার করুন।"],
  ["FA-220", "weak-config", "LOW", "CWE-200", A05,
    "FastAPI docs/debug exposure — observation",
    "FastAPI docs/debug উন্মুক্ত — পর্যবেক্ষণ",
    "Disable docs_url/redoc_url (or protect them) in production if the API is private.",
    "API private হলে production-এ docs_url/redoc_url বন্ধ বা সুরক্ষিত করুন।"],
  // dependencies
  ["PY-301", "dependency", "MEDIUM", "CWE-1104", A06,
    "Unpinned dependency (no version constraint)", "Unpinned dependency (version constraint নেই)",
    "Pin versions (==) and commit a lockfile for reproducible installs.",
    "Version pin (==) করে lockfile commit করুন, reproducible install-এর জন্য।"],
  ["PY-302", "dependency", "LOW", "CWE-1104", A06,
    "Open-ended dependency range", "Open-ended dependency range",
    "Bound ranges above (<next-major) or pin exact versions with a lockfile.",
    "Range উপরে সীমিত করুন (<next-major) অথবা lockfile সহ exact version pin করুন।"],
  ["PY-303", "dependency", "HIGH", "CWE-1104", A06,
    "Known-vulnerable dependency (imported intel)",
    "পরিচিত দুর্বল dependency (imported intel)",
    "Upgrade to a fixed version named in the advisory.",
    "Advisory-তে বলা fixed version-এ upgrade করুন।"],
  ["PY-304", "dependency", "MEDIUM", "CWE-829", A08,
    "Risky dependency source (git/http/index URL)",
    "ঝুঁকিপূর্ণ dependency source (git/http/index URL)",
    "Depend on pinned PyPI versions with hashes; avoid http indexes and unpinned VCS refs.",
    "Hash সহ pinned PyPI version ব্যবহার করুন; http index ও unpinned VCS ref এড়ান।"],
  ["PY-305", "dependency", "LOW", "CWE-1104", A06,
    "Lockfile inconsistency (manifest vs lockfile)",
    "Lockfile অসঙ্গতি (manifest বনাম lockfile)",
    "Regenerate and commit the lockfile so manifest and lockfile agree.",
    "Lockfile আবার বানিয়ে commit করুন যাতে manifest ও lockfile মিলে।"],
  ["PY-306", "dependency", "LOW", "CWE-1104", A06,
    "Deprecated dependency (imported intel)", "Deprecated dependency (imported intel)",
    "Replace the deprecated package with a maintained alternative.",
    "Deprecated package বদলে maintained বিকল্প নিন।"],
];

export const PYTHON_RULES: PyRuleMeta[] = PY_RULE_ROWS.map(pyRule);
export const PYTHON_RULE_MAP = new Map(PYTHON_RULES.map((r) => [r.id, r]));

export interface PyIntelEntry {
  name: string; affected: string; id: string; severity?: Severity;
  source?: string; dataset?: string; updatedAt?: string;
  deprecated?: boolean;
}
export interface PyCustomRule {
  id: string;
  /** Declarative only — matched against AST call names. No code runs. */
  sinkMethod?: string;
  stringContains?: string;
  severity?: Severity;
  message?: string;
}
export interface PyOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: PyCustomRule[];
  intelEntries?: PyIntelEntry[];
  datasetFreshness?: string;
  shouldCancel?: () => boolean;
  maxFiles?: number;
  suppressions?: { key: string; justification: string }[];
}

/* ============================ analysis helpers ============================ */
const SECRET_NAME =
  /(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|credential)/i;
const PLACEHOLDER =
  /^(example|changeme|placeholder|test|dummy|sample|your[-_ ]|xxx+|\*+|null|none|empty|redacted)/i;
const SANITIZERS = new Set([
  "escape", "secure_filename", "quote", "clean", "sanitize", "bleach",
  "int", "float", "bool", "len", "validate", "is_valid", "allowlist",
  "url_has_allowed_host_and_scheme", "escape_filter_chars",
  "compare_digest", "check_password", "checkpw", "verify",
]);
interface Binding {
  tainted: boolean; src?: string; constStr?: string; dynamic?: boolean;
}
type Env = Map<string, Binding>;
interface Summary { paramToReturn: boolean[]; returnsTainted: boolean }

function chainOf(n: PyNode | undefined): string {
  if (!n) return "";
  if (n.kind === "name") return n.name ?? "";
  if (n.kind === "attr") {
    const base = chainOf(n.children[0]);
    return base ? `${base}.${n.name ?? ""}` : (n.name ?? "");
  }
  if (n.kind === "call") return chainOf(n.children[0]);
  if (n.kind === "subscript") return chainOf(n.children[0]);
  return "";
}
function lastOf(chain: string): string {
  return chain.split(".").pop() ?? "";
}
function aliasesOf(unit: PyUnit): Map<string, string> {
  const map = new Map<string, string>();
  for (const imp of unit.imports) {
    if (!imp.alias || imp.alias === "*") continue;
    // from X import Y as Z -> Z = X.Y ; import X.Y as Z -> Z = X.Y
    const isFrom = unit.program.children.some((s) =>
      s.kind === "import" && s.extra?.from &&
      s.children.some((c) => c.extra?.alias === imp.alias));
    map.set(imp.alias, isFrom && imp.module && !imp.module.startsWith(".")
      ? `${imp.module}.${impModuleName(unit, imp.alias)}`
      : imp.module);
  }
  return map;
}
function impModuleName(unit: PyUnit, alias: string): string {
  for (const s of unit.program.children) {
    if (s.kind !== "import") continue;
    for (const c of s.children) {
      if (c.extra?.alias === alias) return c.name ?? alias;
    }
  }
  return alias;
}
function resolveChain(chain: string, aliases: Map<string, string>): string {
  if (!chain) return chain;
  const [root, ...rest] = chain.split(".");
  const base = aliases.get(root);
  return base ? [base, ...rest].join(".") : chain;
}
const SOURCE_CHAIN =
  /(^|\.)request\.(args|form|json|values|data|headers|cookies|files|GET|POST|FILES|query_params|path_params|body|url|full_path|META|session)($|\.)|(^|\.)(sys\.argv|os\.environ|environ)($|\.)/;
function isSourceCall(chain: string, resolved: string): boolean {
  const last = lastOf(chain);
  if (last === "input" && !chain.includes(".")) return true;
  if (/(^|\.)(getenv|environ\.get)$/.test(resolved)) return true;
  if (/(^|\.)request\.(get_json|get_data|getlist)$/.test(chain)) return true;
  return false;
}

interface TaintInfo { tainted: boolean; src?: string }
const CLEAN: TaintInfo = { tainted: false };

class PyAnalyzer {
  specs: FindingSpec[] = [];
  private seen = new Set<string>();
  private aliases: Map<string, string>;
  private lines: string[];
  private frameworks: Set<string>;
  private unit: PyUnit;
  private options: PyOptions;
  private summaries: Map<string, Summary>;
  private text: string;
  constructor(
    unit: PyUnit,
    options: PyOptions,
    summaries: Map<string, Summary>,
    text: string,
    projectFrameworks: string[] = [],
  ) {
    this.unit = unit; this.options = options;
    this.summaries = summaries; this.text = text;
    this.aliases = aliasesOf(unit);
    this.lines = text.split(/\r?\n/);
    this.frameworks = new Set([...unit.frameworks, ...projectFrameworks]);
    if (/settings\.py$/.test(unit.filename)) this.frameworks.add("Django");
  }
  private emit(ruleId: string, n: PyNode, classification: PyClassification,
    confidence: number, extraEvidence = "", taintSrc?: string,
    severity?: Severity): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly?.length &&
        !this.options.enabledOnly.includes(ruleId)) return;
    const meta = PYTHON_RULE_MAP.get(ruleId);
    if (!meta) return;
    const key = `${ruleId}|${this.unit.filename}|${n.line}|${n.col}`;
    if (this.seen.has(key)) return;
    if (this.options.suppressions?.some((s) =>
      s.key === `${ruleId}|${this.unit.filename}|${n.line}` &&
      s.justification.trim())) return;
    this.seen.add(key);
    const evidence = redact(
      (this.lines[n.line - 1] ?? "").trim() + extraEvidence).slice(0, 300);
    const flow = taintSrc
      ? ` Taint flow: ${taintSrc} -> sink line ${n.line}.` : "";
    const flowBn = taintSrc
      ? ` Taint flow: ${taintSrc} -> sink লাইন ${n.line}।` : "";
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence,
      language: "python", analyzerVersion: PYTHON_ANALYZER_VERSION,
      referenceValue: this.unit.filename, line: n.line, column: n.col,
      evidence,
      explanation: pyLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}; ${meta.owasp}]${flowBn}`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}; ${meta.owasp}]${flow}`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }

  /* ---------- expression helpers ---------- */
  private constStr(n: PyNode | undefined, env: Env): string | undefined {
    if (!n) return undefined;
    if (n.kind === "const" && n.extra?.constType === "str") return n.value ?? "";
    if (n.kind === "fstring" && !(n.extra?.vars as string[] | undefined)?.length) {
      return n.value ?? "";
    }
    if (n.kind === "name") return env.get(n.name ?? "")?.constStr;
    if (n.kind === "binop" && n.extra?.op === "+") {
      const a = this.constStr(n.children[0], env);
      const b = this.constStr(n.children[1], env);
      if (a !== undefined && b !== undefined) return a + b;
    }
    return undefined;
  }
  private isDynamic(n: PyNode | undefined, env: Env): boolean {
    if (!n) return false;
    if (n.kind === "fstring") {
      return ((n.extra?.vars as string[] | undefined)?.length ?? 0) > 0;
    }
    if (n.kind === "name") return !!env.get(n.name ?? "")?.dynamic;
    if (n.kind === "binop" && ["+", "%"].includes(String(n.extra?.op))) {
      return this.constStr(n, env) === undefined &&
        (this.isDynamic(n.children[0], env) ||
         this.isDynamic(n.children[1], env) ||
         this.constStr(n.children[0], env) !== undefined ||
         this.constStr(n.children[1], env) !== undefined);
    }
    if (n.kind === "call") {
      const last = lastOf(chainOf(n.children[0]));
      if (["format", "format_map", "join"].includes(last)) return true;
    }
    return false;
  }
  private taint(n: PyNode | undefined, env: Env): TaintInfo {
    if (!n) return CLEAN;
    switch (n.kind) {
      case "const": return CLEAN;
      case "name": {
        const b = env.get(n.name ?? "");
        return b?.tainted ? { tainted: true, src: b.src ?? n.name } : CLEAN;
      }
      case "fstring": {
        for (const v of (n.extra?.vars as string[] | undefined) ?? []) {
          const b = env.get(v);
          if (b?.tainted) return { tainted: true, src: b.src ?? v };
          if (v === "request") return { tainted: true, src: "request (f-string)" };
        }
        return CLEAN;
      }
      case "attr":
      case "subscript": {
        const chain = chainOf(n);
        if (SOURCE_CHAIN.test(chain)) {
          return { tainted: true, src: `${chain} (line ${n.line})` };
        }
        const base = this.taint(n.children[0], env);
        if (base.tainted) return base;
        for (const c of n.children.slice(1)) {
          const t = this.taint(c, env);
          if (t.tainted) return t;
        }
        return CLEAN;
      }
      case "call": {
        const chain = chainOf(n.children[0]);
        const resolved = resolveChain(chain, this.aliases);
        const last = lastOf(chain);
        if (SANITIZERS.has(last) ||
            /(^|\.)(escape|secure_filename|quote|clean)$/.test(resolved)) {
          // int()/float() etc. sanitize; escape() sanitizes HTML context
          return CLEAN;
        }
        if (isSourceCall(chain, resolved)) {
          return { tainted: true, src: `${chain}() (line ${n.line})` };
        }
        if (SOURCE_CHAIN.test(chain)) {
          return { tainted: true, src: `${chain} (line ${n.line})` };
        }
        const summary = this.summaries.get(last);
        if (summary) {
          if (summary.returnsTainted) {
            return { tainted: true, src: `${last}() returns source data` };
          }
          const args = n.children.slice(1);
          for (let i = 0; i < args.length; i++) {
            const argNode = args[i].kind === "kwarg"
              ? args[i].children[0] : args[i];
            if (summary.paramToReturn[i]) {
              const t = this.taint(argNode, env);
              if (t.tainted) return t;
            }
          }
          return CLEAN;
        }
        // method call on tainted base / tainted arguments propagate
        const baseTaint = n.children[0].kind === "attr"
          ? this.taint(n.children[0].children[0], env) : CLEAN;
        if (baseTaint.tainted) return baseTaint;
        for (const a of n.children.slice(1)) {
          const t = this.taint(a.kind === "kwarg" ? a.children[0] : a, env);
          if (t.tainted) return t;
        }
        return CLEAN;
      }
      case "compare": return CLEAN;
      case "walrus": return this.taint(n.children[1], env);
      default: {
        for (const c of n.children) {
          const t = this.taint(c, env);
          if (t.tainted) return t;
        }
        return CLEAN;
      }
    }
  }
  private kwargs(n: PyNode): Map<string, PyNode> {
    const map = new Map<string, PyNode>();
    for (const a of n.children.slice(1)) {
      if (a.kind === "kwarg" && a.name) map.set(a.name, a.children[0]);
    }
    return map;
  }
  private positional(n: PyNode): PyNode[] {
    return n.children.slice(1).filter((a) => a.kind !== "kwarg");
  }
  private isConstTrue(n: PyNode | undefined): boolean {
    return n?.kind === "const" && n.value === "True";
  }
  private isConstFalse(n: PyNode | undefined): boolean {
    return n?.kind === "const" && n.value === "False";
  }

  analyze(): FindingSpec[] {
    const env: Env = new Map();
    this.execBlock(this.unit.program.children, env, {});
    this.unitLevelChecks();
    return this.specs;
  }

  private unitLevelChecks(): void {
    const text = this.text;
    // Flask app without security-headers middleware — observation
    if (this.frameworks.has("Flask") &&
        /\bFlask\s*\(/.test(text) &&
        !/(Talisman|secure_headers|SecureHeaders|after_request)/.test(text)) {
      const line = this.lines.findIndex((l) => /\bFlask\s*\(/.test(l)) + 1;
      this.emit("PY-108", node("call", Math.max(1, line), 1),
        "informational", 55);
    }
    // Django CORS allow-all + credentials across assignments
    if (/CORS_ALLOW_ALL_ORIGINS\s*=\s*True/.test(text) &&
        /CORS_ALLOW_CREDENTIALS\s*=\s*True/.test(text)) {
      const line = this.lines.findIndex((l) =>
        /CORS_ALLOW_CREDENTIALS\s*=\s*True/.test(l)) + 1;
      this.emit("PY-107", node("assign", Math.max(1, line), 1),
        "confirmed", 85);
    }
  }

  private mergeInto(target: Env, branch: Env): void {
    for (const [k, v] of branch) {
      const cur = target.get(k);
      if (!cur) { target.set(k, v); continue; }
      target.set(k, {
        tainted: cur.tainted || v.tainted,
        src: cur.src ?? v.src,
        constStr: cur.constStr === v.constStr ? cur.constStr : undefined,
        dynamic: cur.dynamic || v.dynamic,
      });
    }
  }
  private bindTarget(target: PyNode, value: PyNode, env: Env): void {
    const t = this.taint(value, env);
    const binding: Binding = {
      tainted: t.tainted, src: t.src,
      constStr: this.constStr(value, env),
      dynamic: this.isDynamic(value, env),
    };
    if (target.kind === "name" && target.name) {
      env.set(target.name, binding);
    } else if (target.kind === "tuple" || target.kind === "list") {
      const values = (value.kind === "tuple" || value.kind === "list")
        ? value.children : [];
      target.children.forEach((c, i) => {
        if (values[i]) this.bindTarget(c, values[i], env);
        else if (c.kind === "name" && c.name) env.set(c.name, binding);
        else if (c.kind === "star" && c.children[0]?.name) {
          env.set(c.children[0].name, binding);
        }
      });
    } else if (target.kind === "star" && target.children[0]?.name) {
      env.set(target.children[0].name, binding);
    }
  }

  private execBlock(stmts: PyNode[], env: Env,
    ctx: { func?: PyNode; containment?: boolean }): void {
    for (const s of stmts) {
      if (this.options.shouldCancel?.()) return;
      this.execStmt(s, env, ctx);
    }
  }
  private execStmt(s: PyNode, env: Env,
    ctx: { func?: PyNode; containment?: boolean }): void {
    for (const d of s.decorators ?? []) this.checkExpr(d, env, ctx);
    switch (s.kind) {
      case "import": return;
      case "func": return this.execFunction(s, env, ctx);
      case "class": {
        for (const b of (s.extra?.bases as PyNode[] | undefined) ?? []) {
          this.checkExpr(b, env, ctx);
        }
        this.execBlock(s.children, new Map(env), ctx);
        return;
      }
      case "assign":
      case "annassign": {
        const target = s.children[0];
        const value = s.kind === "assign" ? s.children[1] : s.children[2];
        if (value) {
          this.checkAssign(s, target, value, env, ctx);
          this.checkExpr(value, env, ctx);
          this.bindTarget(target, value, env);
        }
        return;
      }
      case "augassign": {
        const target = s.children[0]; const value = s.children[1];
        this.checkExpr(value, env, ctx);
        if (target.kind === "name" && target.name) {
          const cur = env.get(target.name) ?? { tainted: false };
          const t = this.taint(value, env);
          env.set(target.name, {
            tainted: cur.tainted || t.tainted, src: cur.src ?? t.src,
            dynamic: true,
          });
        }
        return;
      }
      case "if":
      case "while": {
        this.checkExpr(s.children[0], env, ctx);
        const bodyEnv = new Map(env);
        this.execBlock(s.children.slice(1), bodyEnv, ctx);
        if (s.kind === "while") this.execBlock(s.children.slice(1), bodyEnv, ctx);
        this.mergeInto(env, bodyEnv);
        for (const e of (s.extra?.elseBody as PyNode[] | undefined) ?? []) {
          this.execStmt(e, env, ctx);
        }
        return;
      }
      case "for": {
        const [target, iter, ...body] = s.children;
        this.checkExpr(iter, env, ctx);
        const bodyEnv = new Map(env);
        this.bindTarget(target, iter, bodyEnv);
        this.execBlock(body, bodyEnv, ctx);
        this.execBlock(body, bodyEnv, ctx);
        this.mergeInto(env, bodyEnv);
        return;
      }
      case "with": {
        const bodyEnv = new Map(env);
        for (const item of s.children) {
          if (item.kind === "withitem") {
            this.checkExpr(item.children[0], env, ctx);
            if (item.children[1]) {
              this.bindTarget(item.children[1], item.children[0], bodyEnv);
            }
          } else this.execStmt(item, bodyEnv, ctx);
        }
        this.mergeInto(env, bodyEnv);
        return;
      }
      case "try": {
        const bodyEnv = new Map(env);
        this.execBlock(s.children, bodyEnv, ctx);
        for (const h of (s.extra?.handlers as PyNode[] | undefined) ?? []) {
          this.execBlock(h.children, bodyEnv, ctx);
        }
        for (const b of (s.extra?.elseBody as PyNode[] | undefined) ?? []) {
          this.execStmt(b, bodyEnv, ctx);
        }
        for (const b of (s.extra?.finallyBody as PyNode[] | undefined) ?? []) {
          this.execStmt(b, bodyEnv, ctx);
        }
        this.mergeInto(env, bodyEnv);
        return;
      }
      case "match": {
        this.checkExpr(s.children[0], env, ctx);
        for (const c of s.children.slice(1)) {
          const caseEnv = new Map(env);
          const t = this.taint(s.children[0], env);
          walkPython(c.children[0], (p) => {
            if (p.kind === "name" && p.name && p.name !== "_") {
              caseEnv.set(p.name, { tainted: t.tainted, src: t.src });
            }
          });
          this.execBlock(c.children.slice(1), caseEnv, ctx);
          this.mergeInto(env, caseEnv);
        }
        return;
      }
      case "assert": {
        const testText = this.lines[s.line - 1] ?? "";
        if (/(is_authenticated|is_admin|is_staff|permission|authorized|current_user|has_perm)/i
            .test(testText)) {
          this.emit("PY-124", s, "potential", 70);
        }
        for (const c of s.children) this.checkExpr(c, env, ctx);
        return;
      }
      case "return": {
        for (const c of s.children) this.checkExpr(c, env, ctx);
        if (ctx.func && this.frameworks.has("FastAPI")) {
          const ret = s.children[0];
          if (ret?.kind === "dict") {
            const keys = ret.children.map((item) =>
              item.children[0]?.value ?? item.children[0]?.name ?? "");
            if (keys.some((k) => /(password|passwd|hash|token|secret)/i.test(k))) {
              this.emit("FA-219", s, "potential", 75);
            }
          }
          if (ret?.kind === "attr" &&
              /(password|passwd|hash|token|secret)/i.test(ret.name ?? "")) {
            this.emit("FA-219", s, "potential", 70);
          }
        }
        return;
      }
      default: {
        for (const c of s.children) this.checkExpr(c, env, ctx);
        return;
      }
    }
  }

  private decoratorChains(fn: PyNode): string[] {
    return (fn.decorators ?? []).map((d) =>
      chainOf(d.children[0]?.kind === "call" ? d.children[0].children[0]
        : d.children[0]));
  }
  private execFunction(fn: PyNode, env: Env,
    ctx: { func?: PyNode; containment?: boolean }): void {
    const decors = this.decoratorChains(fn);
    const bodyText = fn.children.map((c) =>
      this.lines.slice(c.line - 1, (c.endLine ?? c.line)).join("\n")).join("\n");
    const wholeText = this.lines.slice(fn.line - 1,
      (fn.endLine ?? fn.line)).join("\n");
    if (decors.some((d) => lastOf(d) === "csrf_exempt")) {
      this.emit("PY-118", fn, "potential", 75);
    }
    const isRoute = decors.some((d) =>
      /(^|\.)(route|get|post|put|delete|patch|api_route|websocket)$/.test(d));
    const routePath = (fn.decorators ?? []).map((d) => {
      const call = d.children[0];
      if (call?.kind === "call") {
        const first = this.positional(call)[0];
        return first ? this.constStr(first, env) ?? "" : "";
      }
      return "";
    }).join(" ");
    const sensitivePath =
      /(admin|delete|transfer|settings|users|account|payment|billing)/i
        .test(routePath) || /(admin|delete|transfer|settings)/i.test(fn.name ?? "");
    const mutating = decors.some((d) =>
      /\.(post|put|delete|patch)$/.test(d)) ||
      /methods\s*=\s*\[[^\]]*'(POST|PUT|DELETE|PATCH)'/.test(wholeText);
    const hasAuth = decors.some((d) =>
      /(login_required|permission_required|user_passes_test|staff_member_required|requires_auth|authenticated)/.test(d)) ||
      /(is_authenticated|current_user|get_current_user|has_perm|permission_classes|Depends\s*\([^)]*(auth|user|token|permission))/i
        .test(wholeText);
    if (isRoute && (sensitivePath || mutating) && !hasAuth) {
      if (this.frameworks.has("Flask")) {
        this.emit("FL-215", fn, "potential", 65);
      } else if (this.frameworks.has("FastAPI")) {
        this.emit("FA-216", fn, "potential", 65);
      }
    }
    const params = fn.args ?? [];
    const isDjangoView = this.frameworks.has("Django") &&
      params[0]?.name === "request" &&
      /(admin|delete|update|transfer|settings|edit)/i.test(fn.name ?? "");
    if (isDjangoView && !hasAuth &&
        !decors.some((d) => /(login_required|permission_required)/.test(d))) {
      this.emit("DJ-208", fn, "potential", 65);
    }
    const fnEnv: Env = new Map(env);
    for (const p of params) {
      if (!p.name) continue;
      const isRequest = p.name === "request" || p.name === "self" ||
        p.name === "cls";
      const hasDependsDefault = p.children.some((c) =>
        c.kind === "call" && lastOf(chainOf(c.children[0])) === "Depends");
      fnEnv.set(p.name, {
        tainted: isRoute && !isRequest && !hasDependsDefault,
        src: isRoute ? `route parameter ${p.name} (line ${fn.line})` : undefined,
      });
      for (const c of p.children) this.checkExpr(c, env, ctx);
    }
    const containment =
      /(realpath|resolve\(\)|commonpath|abspath)/.test(wholeText) &&
      /startswith/.test(wholeText);
    void bodyText;
    this.execBlock(fn.children, fnEnv, { func: fn, containment });
  }

  private checkAssign(s: PyNode, target: PyNode, value: PyNode, env: Env,
    ctx: { func?: PyNode; containment?: boolean }): void {
    const targetName = target.kind === "name" ? target.name ?? ""
      : target.kind === "attr" ? target.name ?? ""
      : target.kind === "subscript"
        ? String(target.children[1]?.value ?? "") : "";
    const constVal = this.constStr(value, env);
    const chain = chainOf(target);
    // Django / Flask settings
    if (targetName === "DEBUG" && this.isConstTrue(value)) {
      this.emit("SRC-035", s, "confirmed", 90);
    }
    if (targetName === "SECRET_KEY" && constVal && constVal.length >= 8 &&
        !PLACEHOLDER.test(constVal)) {
      this.emit("DJ-202", s, "confirmed", 90);
    }
    if (targetName === "secret_key" && constVal && constVal.length >= 6 &&
        !PLACEHOLDER.test(constVal) &&
        (chain.includes("app") || this.frameworks.has("Flask"))) {
      this.emit("FL-211", s, "confirmed", 90);
    }
    if (targetName === "ALLOWED_HOSTS" && value.kind === "list" &&
        value.children.some((c) => this.constStr(c, env) === "*")) {
      this.emit("DJ-201", s, "confirmed", 90);
    }
    if (targetName === "CSRF_COOKIE_SECURE" && this.isConstFalse(value)) {
      this.emit("DJ-203", s, "confirmed", 85);
    }
    if (targetName === "SESSION_COOKIE_SECURE" && this.isConstFalse(value)) {
      this.emit(this.frameworks.has("Flask") && !this.frameworks.has("Django")
        ? "FL-212"
        : this.frameworks.has("Django") ? "DJ-204" : "PY-120",
        s, "confirmed", 85);
    }
    if (/^(SESSION_COOKIE_HTTPONLY|SESSION_COOKIE_SAMESITE)$/.test(targetName) &&
        this.isConstFalse(value) && !this.frameworks.size) {
      this.emit("PY-120", s, "potential", 70);
    }
    if (targetName === "SECURE_SSL_REDIRECT" && this.isConstFalse(value)) {
      this.emit("DJ-210", s, "confirmed", 80);
    }
    if (targetName === "MIDDLEWARE" && value.kind === "list" &&
        (this.frameworks.has("Django") || /settings\.py$/.test(this.unit.filename))) {
      const entries = value.children.map((c) => this.constStr(c, env) ?? "");
      if (entries.length && !entries.some((e) => e.includes("CsrfViewMiddleware"))) {
        this.emit("DJ-203", s, "potential", 70);
      }
      if (entries.length && !entries.some((e) => e.includes("SecurityMiddleware"))) {
        this.emit("DJ-209", s, "informational", 65);
      }
    }
    if (targetName === "CORS_ALLOW_ALL_ORIGINS" && this.isConstTrue(value) &&
        !/CORS_ALLOW_CREDENTIALS\s*=\s*True/.test(this.text)) {
      this.emit("PY-107", s, "potential", 65);
    }
    // hardcoded secret (skip framework settings already reported)
    if (SECRET_NAME.test(targetName) && constVal && constVal.length >= 6 &&
        !PLACEHOLDER.test(constVal) &&
        !["SECRET_KEY", "secret_key"].includes(targetName)) {
      this.emit("SRC-001", s, "confirmed", 85);
    }
    // hardcoded crypto key/IV
    if (/(^|_)(key|iv|nonce|salt)$/i.test(targetName) &&
        !/secret[_-]?key/i.test(targetName) && constVal &&
        constVal.length >= 8 && !PLACEHOLDER.test(constVal) &&
        /(key|iv)/i.test(targetName)) {
      this.emit("PY-113", s, "potential", 70);
    }
    // weak random for security value
    if (/(token|otp|password|secret|session|code)/i.test(targetName)) {
      let usesRandom = false;
      walkPython(value, (n) => {
        if (n.kind === "call") {
          const resolved = resolveChain(chainOf(n.children[0]), this.aliases);
          if (/^random\./.test(resolved)) usesRandom = true;
        }
      });
      if (usesRandom) this.emit("PY-112", s, "confirmed", 85);
    }
    // weak password hash assigned
    if (/(password|passwd)/i.test(targetName) && value.kind === "call") {
      const resolved = resolveChain(chainOf(value.children[0]), this.aliases);
      if (/hashlib\.(md5|sha1|sha256|sha512)$/.test(resolved)) {
        this.emit("PY-115", s, "confirmed", 85);
      }
    }
    void ctx;
  }

  private checkExpr(n: PyNode | undefined, env: Env,
    ctx: { func?: PyNode; containment?: boolean }): void {
    if (!n) return;
    if (n.kind === "const" && n.extra?.constType === "str") {
      const v = n.value ?? "";
      if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/.test(v)) {
        this.emit("SRC-002", n, "confirmed", 95);
      }
      if (/\|\s*safe\b/.test(v) && /\{\{/.test(v)) {
        this.emit("SRC-038", n, "potential", 65);
      }
      return;
    }
    if (n.kind === "call") {
      this.callRules(n, env, ctx);
      // still inspect arguments for nested calls
      for (const c of n.children.slice(1)) {
        this.checkExpr(c.kind === "kwarg" ? c.children[0] : c, env, ctx);
      }
      if (n.children[0].kind === "attr") {
        this.checkExpr(n.children[0].children[0], env, ctx);
      }
      return;
    }
    if (n.kind === "compare" && n.extra?.op === "==") {
      const [a, b] = n.children;
      const aName = chainOf(a); const bName = chainOf(b);
      if (/(password|passwd)/i.test(aName) || /(password|passwd)/i.test(bName)) {
        this.emit("PY-115", n, "potential", 70);
      }
    }
    if (n.kind === "walrus" && n.children[0].name) {
      this.checkExpr(n.children[1], env, ctx);
      this.bindTarget(n.children[0], n.children[1], env);
      return;
    }
    if (n.kind === "lambda") {
      const lambdaEnv: Env = new Map(env);
      for (const p of n.args ?? []) {
        if (p.name) lambdaEnv.set(p.name, { tainted: false });
      }
      for (const c of n.children) this.checkExpr(c, lambdaEnv, ctx);
      return;
    }
    if (n.kind === "dict") {
      for (const item of n.children) {
        const key = item.children[0]?.value ?? "";
        const val = item.children[1];
        if (val && SECRET_NAME.test(key)) {
          const cv = this.constStr(val, env);
          if (cv && cv.length >= 6 && !PLACEHOLDER.test(cv)) {
            this.emit("SRC-001", item, "confirmed", 85);
          }
        }
      }
    }
    for (const c of n.children) this.checkExpr(c, env, ctx);
    for (const d of n.decorators ?? []) this.checkExpr(d, env, ctx);
  }

  private callRules(n: PyNode, env: Env,
    ctx: { func?: PyNode; containment?: boolean }): void {
    const func = n.children[0];
    const chain = chainOf(func);
    const resolved = resolveChain(chain, this.aliases);
    const last = lastOf(chain);
    const args = this.positional(n);
    const kw = this.kwargs(n);
    const arg0 = args[0];
    const t0 = this.taint(arg0, env);
    const dyn0 = this.isDynamic(arg0, env);
    const const0 = this.constStr(arg0, env);
    const anyTainted = args.some((a) => this.taint(a, env).tainted) ||
      [...kw.values()].some((a) => this.taint(a, env).tainted);
    const taintSrc = t0.src ??
      args.map((a) => this.taint(a, env).src).find(Boolean);

    // custom declarative rules
    for (const custom of this.options.customRules ?? []) {
      if ((custom.sinkMethod && last === custom.sinkMethod) ||
          (custom.stringContains && const0?.includes(custom.stringContains))) {
        this.specs.push({
          id: custom.id, ruleId: custom.id, category: "custom",
          severity: custom.severity ?? "MEDIUM", confidence: 70,
          language: "python", analyzerVersion: PYTHON_ANALYZER_VERSION,
          referenceValue: this.unit.filename, line: n.line, column: n.col,
          evidence: redact((this.lines[n.line - 1] ?? "").trim()).slice(0, 300),
          explanation: pyLs(custom.message ?? "Custom rule matched.",
            custom.message ?? "Custom rule matched."),
          remediation: pyLs("Custom rule অনুযায়ী যাচাই করুন।",
            "Review per the custom rule."),
          verification: "POTENTIAL",
        });
      }
    }

    // TLS verify=False anywhere
    if (this.isConstFalse(kw.get("verify"))) {
      this.emit("SRC-034", n, "confirmed", 90);
    }
    // hardcoded secret kwarg
    for (const [k, v] of kw) {
      if (SECRET_NAME.test(k)) {
        const cv = this.constStr(v, env);
        if (cv && cv.length >= 6 && !PLACEHOLDER.test(cv)) {
          this.emit("SRC-001", n, "confirmed", 85);
        }
      }
    }

    // eval / exec / compile
    if (["eval", "exec", "compile"].includes(last) &&
        !chain.includes(".")) {
      if (t0.tainted || dyn0) {
        this.emit("SRC-033", n, "confirmed", 90, "", taintSrc);
      } else if (arg0 && const0 === undefined) {
        this.emit("SRC-033", n, "potential", 65);
      }
      return;
    }
    // dynamic import / getattr
    if (last === "__import__" || resolved === "importlib.import_module" ||
        last === "import_module") {
      if (t0.tainted || dyn0) this.emit("PY-104", n, "confirmed", 85, "", taintSrc);
      else if (arg0 && const0 === undefined) this.emit("PY-104", n, "potential", 60);
      return;
    }
    if (last === "getattr" && args[1] && this.taint(args[1], env).tainted) {
      this.emit("PY-104", n, "confirmed", 80, "", taintSrc);
      return;
    }
    // shell command execution
    if (/^(os\.(system|popen)|commands\.getoutput|subprocess\.getoutput|subprocess\.getstatusoutput)$/.test(resolved) ||
        ["system", "popen"].includes(last) && /^os\./.test(resolved)) {
      this.emit("SRC-031", n, t0.tainted || dyn0 ? "confirmed" : "potential",
        t0.tainted || dyn0 ? 90 : 65, "", taintSrc);
      return;
    }
    if (/^subprocess\.(run|Popen|call|check_call|check_output)$/.test(resolved) ||
        ["run", "Popen", "check_output"].includes(last) &&
        /subprocess/.test(resolved)) {
      if (this.isConstTrue(kw.get("shell"))) {
        this.emit("SRC-031", n, t0.tainted || dyn0 ? "confirmed" : "potential",
          t0.tainted || dyn0 ? 90 : 70, "", taintSrc);
      } else if (arg0?.kind === "list" || arg0?.kind === "tuple") {
        const elems = arg0.children;
        const hasDashDash = elems.some((e) => this.constStr(e, env) === "--");
        const taintedElem = elems.find((e) => this.taint(e, env).tainted);
        if (taintedElem && !hasDashDash) {
          this.emit("PY-122", n, "potential", 65, "",
            this.taint(taintedElem, env).src);
        }
      } else if (t0.tainted) {
        this.emit("PY-122", n, "confirmed", 80, "", taintSrc);
      }
      return;
    }
    // SQL sinks
    const isSqlSink = ["execute", "executemany", "executescript"].includes(last) ||
      (last === "raw" && /(objects|_default_manager|connection)/.test(chain)) ||
      last === "extra" ||
      (last === "text" && /(sqlalchemy|text)/.test(resolved));
    if (isSqlSink && arg0) {
      const parameterized = args.length > 1 || kw.has("params");
      if ((dyn0 || t0.tainted) && !parameterized) {
        const rule = (last === "raw" || last === "extra") &&
          this.frameworks.has("Django") ? "DJ-205" : "SRC-030";
        this.emit(rule, n, "confirmed", 90, "", taintSrc);
      } else if (dyn0 && parameterized) {
        this.emit("SRC-030", n, "potential", 65, "", taintSrc);
      }
      return;
    }
    // LDAP / XPath
    if (["search_s", "search", "search_ext_s"].includes(last) &&
        /(ldap|conn)/i.test(resolved + chain)) {
      const filterArg = args.find((a) => this.isDynamic(a, env) ||
        this.taint(a, env).tainted);
      if (filterArg) this.emit("PY-101", n, "confirmed", 85, "", taintSrc);
      return;
    }
    if (["xpath", "findall", "find", "evaluate"].includes(last) &&
        /(etree|tree|doc|root|element)/i.test(chain) && (dyn0 || t0.tainted)) {
      this.emit("PY-102", n, "confirmed", 85, "", taintSrc);
      return;
    }
    // deserialization
    if (/^(pickle|cPickle)\.(load|loads)$/.test(resolved) ||
        (["load", "loads"].includes(last) && /pickle/.test(resolved))) {
      this.emit("SRC-032", n, t0.tainted ? "confirmed" : "potential",
        t0.tainted ? 95 : 80, "", taintSrc);
      return;
    }
    if (/^(marshal|dill|cloudpickle)\.(load|loads)$/.test(resolved) ||
        /^shelve\.open$/.test(resolved)) {
      this.emit("PY-121", n, t0.tainted ? "confirmed" : "potential",
        t0.tainted ? 90 : 75, "", taintSrc);
      return;
    }
    if (/^yaml\.(load|unsafe_load)$/.test(resolved) || last === "unsafe_load") {
      const loader = kw.get("Loader") ?? args[1];
      const loaderChain = loader ? chainOf(loader) : "";
      if (!/SafeLoader/.test(loaderChain)) {
        this.emit("SRC-032", n, "confirmed", 90, "", taintSrc);
      }
      return;
    }
    // template injection / XSS rendering
    if (last === "render_template_string" || last === "from_string" ||
        (last === "Template" && /jinja/i.test(resolved + chain))) {
      if (t0.tainted || dyn0) {
        this.emit(this.frameworks.has("Flask") && last === "render_template_string"
          ? "FL-213" : "PY-103", n, "confirmed", 90, "", taintSrc);
      }
      return;
    }
    if (["Markup", "mark_safe"].includes(last)) {
      if (t0.tainted || dyn0) {
        this.emit(last === "mark_safe" && this.frameworks.has("Django")
          ? "DJ-206" : "SRC-038", n, "confirmed", 85, "", taintSrc);
      }
      return;
    }
    if (last === "format_html" && (dyn0 || t0.tainted) && args.length <= 1) {
      this.emit("DJ-206", n, "confirmed", 85, "", taintSrc);
      return;
    }
    // network requests: SSRF / cleartext / timeout
    const isHttpCall =
      /^(requests|httpx|aiohttp|urllib\.request|urllib3)\./.test(resolved) ||
      ["urlopen", "urlretrieve"].includes(last) ||
      (["get", "post", "put", "delete", "request", "head"].includes(last) &&
       /(requests|httpx|session|client)/i.test(chain));
    if (isHttpCall) {
      const urlArg = kw.get("url") ?? arg0;
      const urlTaint = this.taint(urlArg, env);
      const urlConst = this.constStr(urlArg, env);
      if (urlTaint.tainted) {
        this.emit("SRC-036", n, "confirmed", 85, "", urlTaint.src);
      }
      if (urlConst?.startsWith("http://") &&
          !/^http:\/\/(localhost|127\.0\.0\.1)/.test(urlConst)) {
        this.emit("PY-105", n, "potential", 70);
      }
      if (/^requests\./.test(resolved) && !kw.has("timeout")) {
        this.emit("PY-127", n, "informational", 55);
      }
      return;
    }
    // redirect
    if (["redirect", "RedirectResponse", "HttpResponseRedirect",
         "HttpResponsePermanentRedirect"].includes(last)) {
      const urlArg = kw.get("url") ?? arg0;
      const t = this.taint(urlArg, env);
      if (t.tainted) this.emit("PY-106", n, "confirmed", 85, "", t.src);
      return;
    }
    // file path sinks
    if (["open", "send_file", "FileResponse", "send_from_directory"].includes(last) &&
        (last === "open" ? !chain.includes(".") || /^io\.open$/.test(resolved)
          : true)) {
      const pathArg = last === "send_from_directory" ? args[1] : arg0;
      const t = this.taint(pathArg, env);
      const isUploadName = pathArg?.kind === "attr" &&
        pathArg.name === "filename";
      if (t.tainted && !ctx.containment) {
        this.emit("SRC-037", n, "confirmed", 85, "", t.src);
        if (isUploadName && this.frameworks.has("FastAPI")) {
          this.emit("FA-218", n, "potential", 75, "", t.src);
        }
      }
      return;
    }
    if (last === "save" && t0.tainted) {
      // upload save with user-controlled destination/name
      if (this.frameworks.has("Flask")) {
        this.emit("FL-214", n, "confirmed", 85, "", taintSrc);
      } else if (this.frameworks.has("Django")) {
        this.emit("DJ-207", n, "confirmed", 85, "", taintSrc);
      } else if (this.frameworks.has("FastAPI")) {
        this.emit("FA-218", n, "confirmed", 85, "", taintSrc);
      } else {
        this.emit("SRC-037", n, "confirmed", 80, "", taintSrc);
      }
      return;
    }
    // weak hash
    if (/^hashlib\.(md5|sha1)$/.test(resolved)) {
      this.emit("SRC-013", n, "potential", 80);
      const argText = arg0 ? chainOf(arg0) : "";
      if (/(password|passwd)/i.test(argText)) {
        this.emit("PY-115", n, "confirmed", 85);
      }
      return;
    }
    if (/^hashlib\.(sha256|sha512)$/.test(resolved) && arg0 &&
        /(password|passwd)/i.test(chainOf(arg0))) {
      this.emit("PY-115", n, "potential", 75);
      return;
    }
    // weak cipher / hardcoded key in cipher call
    if (/\.(DES|ARC4|DES3)\.new$/.test(resolved) ||
        (last === "new" && /(DES|ARC4|Blowfish)/.test(chain)) ||
        [...kw.values()].some((v) => /MODE_ECB/.test(chainOf(v))) ||
        args.some((a) => /MODE_ECB/.test(chainOf(a)))) {
      this.emit("PY-114", n, "confirmed", 85);
      return;
    }
    if (last === "new" && /(AES|ChaCha20|Fernet)/.test(chain + resolved)) {
      const keyConst = this.constStr(arg0, env);
      const ivConst = this.constStr(kw.get("iv") ?? kw.get("nonce"), env);
      if ((keyConst && keyConst.length >= 8) ||
          (ivConst && ivConst.length >= 8)) {
        this.emit("PY-113", n, "confirmed", 85);
      }
      return;
    }
    // JWT
    if (/^jwt\.decode$/.test(resolved) || (last === "decode" && /jwt/i.test(chain))) {
      const options = kw.get("options");
      const optionsText = options
        ? this.lines[options.line - 1] ?? "" : "";
      const algorithms = kw.get("algorithms");
      const algText = algorithms
        ? (this.lines[algorithms.line - 1] ?? "") : "";
      if (/verify_signature['"]?\s*:\s*False/.test(optionsText) ||
          this.isConstFalse(kw.get("verify")) ||
          /['"]none['"]/i.test(algText)) {
        this.emit("PY-117", n, "confirmed", 90);
      } else if (!algorithms && args.length < 3) {
        this.emit("PY-117", n, "potential", 70);
      }
      return;
    }
    // logging secrets
    if (/(^|\.)(debug|info|warning|error|critical|exception|log|print)$/.test(chain) &&
        (/(log|logger|logging)/i.test(chain) || last === "print")) {
      const secretArg = args.find((a) =>
        SECRET_NAME.test(chainOf(a)) ||
        /(^|\.)(token|password|passwd|secret|api_key)$/i.test(chainOf(a)) ||
        (a.kind === "fstring" &&
         ((a.extra?.vars as string[] | undefined) ?? [])
           .some((v) => SECRET_NAME.test(v))) ||
        (a.kind === "name" && SECRET_NAME.test(a.name ?? "")));
      if (secretArg) this.emit("PY-116", n, "potential", 75);
      return;
    }
    if (this.isConstFalse(kw.get("SESSION_COOKIE_SECURE")) ||
        this.isConstFalse(kw.get("session_cookie_secure"))) {
      this.emit("PY-120", n, "confirmed", 80);
    }
    // cookies
    if (last === "set_cookie") {
      const secure = kw.get("secure");
      const httponly = kw.get("httponly");
      if (!this.isConstTrue(secure) || !this.isConstTrue(httponly)) {
        this.emit("PY-119", n, "potential", 70);
      }
      return;
    }
    // CORS middleware
    if (last === "CORSMiddleware" || last === "CORS" ||
        (last === "add_middleware" &&
         /(CORSMiddleware|CORS)/.test(chainOf(arg0)))) {
      const origins = kw.get("allow_origins") ?? kw.get("origins");
      const credentials = kw.get("allow_credentials") ??
        kw.get("supports_credentials");
      const originsText = origins
        ? (this.lines[origins.line - 1] ?? "") : "";
      const wildcard = origins?.kind === "list"
        ? origins.children.some((c) => this.constStr(c, env) === "*")
        : this.constStr(origins, env) === "*" || /['"]\*['"]/.test(originsText);
      if (wildcard && this.isConstTrue(credentials)) {
        this.emit(this.frameworks.has("FastAPI") ? "FA-217" : "PY-107",
          n, "confirmed", 90);
      }
      return;
    }
    // temp files / permissions / archives / symlink
    if (/^tempfile\.mktemp$/.test(resolved)) {
      this.emit("PY-109", n, "potential", 80); return;
    }
    if (/^os\.chmod$/.test(resolved) && args[1]) {
      const mode = args[1].value ?? "";
      if (/^0o?777$/.test(mode) || mode === "511") {
        this.emit("PY-110", n, "confirmed", 85);
      }
      return;
    }
    if (last === "extractall") {
      if (!kw.has("filter")) {
        this.emit("PY-111", n, t0.tainted ? "confirmed" : "potential",
          t0.tainted ? 90 : 75, "", taintSrc);
      }
      return;
    }
    if (/^os\.symlink$/.test(resolved) && t0.tainted) {
      this.emit("PY-128", n, "potential", 70, "", taintSrc);
      return;
    }
    // XXE
    if (/(^|\.)(XMLParser|parse|fromstring)$/.test(chain) &&
        /(lxml|etree)/.test(resolved + chain) &&
        !/defusedxml/.test(resolved)) {
      const resolveEntities = kw.get("resolve_entities");
      if (this.isConstTrue(resolveEntities) ||
          (last === "XMLParser" && !kw.has("resolve_entities"))) {
        this.emit("PY-123", n, "potential", 75);
      }
      return;
    }
    // weak TLS context
    if (/ssl\._create_unverified_context$/.test(resolved) ||
        /CERT_NONE/.test(chain) ||
        args.some((a) => /PROTOCOL_(TLSv1|SSLv23|TLSv1_1)$/.test(chainOf(a))) ||
        [...kw.values()].some((v) => /CERT_NONE/.test(chainOf(v)))) {
      this.emit("PY-125", n, "confirmed", 85);
      return;
    }
    // Flask/Django/FastAPI app construction + run
    if (last === "run" && chain.includes("app")) {
      if (this.isConstTrue(kw.get("debug"))) {
        this.emit("SRC-035", n, "confirmed", 90);
      }
      return;
    }
    if (last === "FastAPI") {
      if (this.isConstTrue(kw.get("debug"))) {
        this.emit("FA-220", n, "potential", 70);
      }
      return;
    }
    // error leakage: return/response with traceback/exception text
    if (["JSONResponse", "Response", "HttpResponse", "jsonify"].includes(last)) {
      const leak = [...args, ...kw.values()].find((a) =>
        /(traceback|format_exc|str\(e\)|repr\(e\))/.test(
          this.lines[a.line - 1] ?? "") && a.kind === "call");
      if (leak) this.emit("PY-126", n, "potential", 70);
      return;
    }
    void anyTainted;
  }
}

/* ============================ summaries / public API ============================ */
function collectPyFunctions(units: PyUnit[]): Map<string, PyNode> {
  const fns = new Map<string, PyNode>();
  for (const unit of units) {
    walkPython(unit.program, (n) => {
      if (n.kind === "func" && n.name && !fns.has(n.name)) {
        fns.set(n.name, n);
      }
    });
  }
  return fns;
}
function pySummaries(units: PyUnit[]): Map<string, Summary> {
  const out = new Map<string, Summary>();
  // lightweight analyzer instance for taint evaluation of returns
  for (const [name, fn] of collectPyFunctions(units)) {
    const params = (fn.args ?? []).map((p) => p.name ?? "");
    const paramToReturn = params.map(() => false);
    let returnsTainted = false;
    const returns: PyNode[] = [];
    const visit = (n: PyNode, nested: boolean) => {
      if (n !== fn && n.kind === "func" && nested) return;
      if (n.kind === "return" && n.children[0]) returns.push(n.children[0]);
      for (const c of n.children) visit(c, true);
      for (const key of ["elseBody", "finallyBody", "handlers"]) {
        const v = n.extra?.[key];
        if (Array.isArray(v)) for (const c of v as PyNode[]) visit(c, true);
      }
    };
    visit(fn, false);
    // names assigned from sources inside the function
    const sourceNames = new Set<string>();
    walkPython(fn, (n) => {
      if (n.kind === "assign" && n.children[0].kind === "name") {
        const rhs = n.children[1];
        const rhsChain = rhs.kind === "call" ? chainOf(rhs.children[0])
          : chainOf(rhs);
        if (SOURCE_CHAIN.test(rhsChain) ||
            (rhs.kind === "call" && lastOf(rhsChain) === "input")) {
          sourceNames.add(n.children[0].name ?? "");
        }
      }
    });
    const mentions = (expr: PyNode, names: Set<string>): boolean => {
      let found = false;
      walkPython(expr, (n) => {
        if (n.kind === "name" && names.has(n.name ?? "")) found = true;
        if (n.kind === "fstring" &&
            ((n.extra?.vars as string[] | undefined) ?? [])
              .some((v) => names.has(v))) found = true;
        if ((n.kind === "attr" || n.kind === "subscript") &&
            SOURCE_CHAIN.test(chainOf(n))) found = true;
      });
      return found;
    };
    params.forEach((p, i) => {
      if (returns.some((r) => mentions(r, new Set([p])))) {
        paramToReturn[i] = true;
      }
    });
    if (returns.some((r) => mentions(r, sourceNames))) {
      returnsTainted = true;
    }
    out.set(name, { paramToReturn, returnsTainted });
  }
  return out;
}

export interface PyFileInput { name: string; text: string }

export function analyzePythonSpecs(
  files: PyFileInput[], options: PyOptions = {},
): { specs: FindingSpec[]; units: PyUnit[]; frameworks: string[] } {
  const units = files.map((f) => parsePython(f.text, f.name));
  const frameworks = [...new Set(units.flatMap((u) => u.frameworks))];
  const summaries = pySummaries(units);
  const specs: FindingSpec[] = [];
  units.forEach((unit, i) => {
    if (options.shouldCancel?.()) return;
    specs.push(...new PyAnalyzer(
      unit, options, summaries, files[i].text, frameworks).analyze());
  });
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
        severity: "HIGH", confidence: 85, language: "python",
        analyzerVersion: PYTHON_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: pyLs(
          "একাধিক Python ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple Python files."),
        remediation: pyLs(
          "Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units, frameworks };
}

export function analyzePython(
  code: string, filename = "input.py", options: PyOptions = {},
): AnalysisResult {
  const { specs, units, frameworks } = analyzePythonSpecs(
    [{ name: filename, text: code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename }, specs, {
    language: "python",
    method: "Python lexer + recursive-descent/Pratt AST + taint + framework rules (Phase 45); no CPython ast/LibCST, code never executed",
    pythonRules: String(PYTHON_RULES.length),
    frameworks: frameworks.join(", ") || "none detected",
    parseDiagnostics: unit.diagnostics.length
      ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`).join("; ").slice(0, 500)
      : "none",
    imports: String(unit.imports.length),
    lineCount: String(code.split(/\r?\n/).length),
    note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
  });
}

/* ============================ dependencies ============================ */
export interface PyDependency {
  name: string; version: string; line: number; file: string;
  direct: boolean; source?: string;
}
export function normalizePyName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}
function cmpPyVersion(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.!+]/)
    .map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[.!+]/)
    .map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}
export function pyVersionAffected(version: string, affected: string): boolean {
  const clean = version.replace(/^[=<>!~ ]+/, "").split(",")[0].trim();
  if (!clean || /[*]/.test(clean)) return false;
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|==|!=|<|>|=|~=)?\s*v?([\w.!+]+)$/);
    if (!m) return false;
    const cmp = cmpPyVersion(clean, m[2]);
    switch (m[1] ?? "==") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      case "!=": return cmp !== 0;
      default: return cmp === 0;
    }
  });
}
const PY_MANIFEST_RE =
  /(requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|pipfile(\.lock)?|uv\.lock|setup\.py|setup\.cfg)$/i;
export function isPythonManifest(name: string): boolean {
  return PY_MANIFEST_RE.test(name.split("/").pop() ?? "");
}

export function parsePythonDependencies(files: PyFileInput[]): {
  dependencies: PyDependency[];
  manifestNames: Set<string>; lockNames: Set<string>;
  riskySources: { file: string; line: number; evidence: string }[];
} {
  const dependencies: PyDependency[] = [];
  const manifestNames = new Set<string>();
  const lockNames = new Set<string>();
  const riskySources: { file: string; line: number; evidence: string }[] = [];
  const add = (d: PyDependency, lock = false) => {
    dependencies.push(d);
    (lock ? lockNames : manifestNames).add(normalizePyName(d.name));
  };
  for (const file of files) {
    const base = (file.name.split("/").pop() ?? "").toLowerCase();
    const lines = file.text.split(/\r?\n/);
    if (/^requirements.*\.txt$/.test(base)) {
      lines.forEach((raw, idx) => {
        const line = raw.split("#")[0].trim();
        if (!line) return;
        if (/^--(index-url|extra-index-url)\s+http:\/\//.test(line) ||
            /^-i\s+http:\/\//.test(line)) {
          riskySources.push({ file: file.name, line: idx + 1,
            evidence: `plain-HTTP package index: ${line}` });
          return;
        }
        if (line.startsWith("-")) return;
        const urlMatch = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*@\s*(\S+)/);
        if (urlMatch) {
          add({ name: urlMatch[1], version: urlMatch[2], line: idx + 1,
            file: file.name, direct: true, source: urlMatch[2] });
          return;
        }
        const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$/);
        if (m) {
          const spec = m[2].split(";")[0].trim();
          add({ name: m[1], version: spec, line: idx + 1,
            file: file.name, direct: true });
        }
      });
    } else if (base === "pyproject.toml") {
      let section = "";
      let inDepsArray = false;
      lines.forEach((raw, idx) => {
        const line = raw.trim();
        const sec = line.match(/^\[([^\]]+)\]/);
        if (sec) { section = sec[1].toLowerCase(); inDepsArray = false; return; }
        if (/^(dependencies|requires)\s*=\s*\[/.test(line) &&
            /(project|build-system)/.test(section)) {
          inDepsArray = true;
        }
        if (inDepsArray) {
          for (const m of line.matchAll(/"([^"]+)"|'([^']+)'/g)) {
            const spec = m[1] ?? m[2];
            const dm = spec.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$/);
            if (dm && !/^(python)$/i.test(dm[1])) {
              add({ name: dm[1], version: dm[2].split(";")[0].trim(),
                line: idx + 1, file: file.name, direct: true });
            }
          }
          if (line.includes("]")) inDepsArray = false;
          return;
        }
        if (/tool\.poetry\.(dependencies|group\..*\.dependencies|dev-dependencies)/.test(section)) {
          const m = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
          if (m && m[1].toLowerCase() !== "python") {
            const ver = m[2].match(/version\s*=\s*"([^"]+)"/)?.[1] ??
              m[2].match(/^"([^"]+)"/)?.[1] ?? "";
            const git = m[2].match(/git\s*=\s*"([^"]+)"/)?.[1];
            add({ name: m[1], version: git ?? ver, line: idx + 1,
              file: file.name, direct: true, source: git });
          }
        }
      });
    } else if (base === "poetry.lock" || base === "uv.lock") {
      let current: { name?: string; version?: string; line: number } | null = null;
      const flush = () => {
        if (current?.name) {
          add({ name: current.name, version: current.version ?? "",
            line: current.line, file: file.name, direct: false }, true);
        }
        current = null;
      };
      lines.forEach((raw, idx) => {
        const line = raw.trim();
        if (line === "[[package]]") { flush(); current = { line: idx + 1 }; return; }
        if (!current) return;
        const nm = line.match(/^name\s*=\s*"([^"]+)"/);
        if (nm && !current.name) current.name = nm[1];
        const vm = line.match(/^version\s*=\s*"([^"]+)"/);
        if (vm && !current.version) current.version = vm[1];
      });
      flush();
    } else if (base === "pipfile") {
      let section = "";
      lines.forEach((raw, idx) => {
        const line = raw.trim();
        const sec = line.match(/^\[([^\]]+)\]/);
        if (sec) { section = sec[1].toLowerCase(); return; }
        if (section === "packages" || section === "dev-packages") {
          const m = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
          if (m) {
            const ver = m[2].match(/version\s*=\s*"([^"]+)"/)?.[1] ??
              m[2].match(/^"([^"]+)"/)?.[1] ?? "";
            const git = m[2].match(/git\s*=\s*"([^"]+)"/)?.[1];
            add({ name: m[1], version: git ?? ver, line: idx + 1,
              file: file.name, direct: true, source: git });
          }
        }
        if (/url\s*=\s*"http:\/\//.test(line)) {
          riskySources.push({ file: file.name, line: idx + 1,
            evidence: `plain-HTTP package source: ${line}` });
        }
      });
    } else if (base === "pipfile.lock") {
      try {
        const json = JSON.parse(file.text) as Record<string, unknown>;
        for (const section of ["default", "develop"]) {
          const obj = json[section] as
            Record<string, { version?: string; git?: string }> | undefined;
          if (!obj) continue;
          for (const [name, info] of Object.entries(obj)) {
            add({ name, version: info.git ?? info.version ?? "",
              line: Math.max(1, lines.findIndex((l) =>
                l.includes(`"${name}"`)) + 1),
              file: file.name, direct: section === "default",
              source: info.git }, true);
          }
        }
      } catch { /* malformed lockfile: no deps, no crash */ }
    } else if (base === "setup.py") {
      // AST parse only — setup.py is NEVER executed.
      const unit = parsePython(file.text, file.name);
      walkPython(unit.program, (n) => {
        if (n.kind !== "call") return;
        const last = lastOf(chainOf(n.children[0]));
        if (last !== "setup") return;
        for (const a of n.children.slice(1)) {
          if (a.kind !== "kwarg") continue;
          if (!["install_requires", "extras_require", "setup_requires"]
              .includes(a.name ?? "")) continue;
          walkPython(a.children[0], (item) => {
            if (item.kind === "const" && item.extra?.constType === "str") {
              const spec = item.value ?? "";
              const dm = spec.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$/);
              if (dm) {
                add({ name: dm[1], version: dm[2].trim(),
                  line: item.line, file: file.name, direct: true });
              }
            }
          });
        }
      });
    } else if (base === "setup.cfg") {
      let inRequires = false;
      lines.forEach((raw, idx) => {
        const line = raw.trim();
        if (/^\[/.test(line)) { inRequires = false; return; }
        if (/^install_requires\s*=/.test(line)) {
          inRequires = true;
          const rest = line.split("=").slice(1).join("=").trim();
          if (rest) {
            const dm = rest.match(/^([A-Za-z0-9_.-]+)\s*(.*)$/);
            if (dm) add({ name: dm[1], version: dm[2].trim(),
              line: idx + 1, file: file.name, direct: true });
          }
          return;
        }
        if (inRequires && line &&
            (/^[A-Za-z0-9_.-]+\s*(==|>=|<=|~=|!=|>|<)/.test(line) ||
             !line.includes("="))) {
          const dm = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$/);
          if (dm) add({ name: dm[1], version: dm[2].trim(),
            line: idx + 1, file: file.name, direct: true });
        } else if (inRequires && line.includes("=") &&
                   !/^[A-Za-z0-9_.-]+\s*(==|>=|<=|~=|!=|>|<)/.test(line)) {
          inRequires = false;
        }
      });
    }
  }
  return { dependencies, manifestNames, lockNames, riskySources };
}

export function analyzePythonDependencySpecs(
  files: PyFileInput[], options: PyOptions = {},
): { specs: FindingSpec[]; dependencies: number } {
  const parsed = parsePythonDependencies(files);
  const specs: FindingSpec[] = [];
  const emit = (ruleId: string, file: string, line: number,
    evidence: string, classification: PyClassification, confidence: number,
    severity?: Severity) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly?.length &&
        !options.enabledOnly.includes(ruleId)) return;
    const meta = PYTHON_RULE_MAP.get(ruleId);
    if (!meta) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence,
      language: "python", analyzerVersion: PYTHON_ANALYZER_VERSION,
      referenceValue: file, line, column: 1,
      evidence: redact(evidence).slice(0, 300),
      explanation: pyLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}; ${meta.owasp}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}; ${meta.owasp}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  for (const risky of parsed.riskySources) {
    emit("PY-304", risky.file, risky.line, risky.evidence, "potential", 80);
  }
  const hasLock = parsed.lockNames.size > 0;
  for (const dep of parsed.dependencies) {
    const v = dep.version.trim();
    const isUrl = /^(git\+|https?:|file:)/.test(v) || !!dep.source;
    if (isUrl) {
      emit("PY-304", dep.file, dep.line,
        `${dep.name} from ${dep.source ?? v} (unpinned/risky source)`,
        "potential", 80);
    } else if (dep.direct && (!v || v === "*")) {
      emit("PY-301", dep.file, dep.line,
        `${dep.name} ${v || "(no version constraint)"}`, "potential", 85);
    } else if (dep.direct && v && !v.startsWith("==") &&
               !/^[0-9]/.test(v)) {
      // range constraint: open-ended if no upper bound
      if (!v.includes("<")) {
        emit("PY-302", dep.file, dep.line,
          `${dep.name} ${v} (open-ended range)`, "informational", 70);
      }
    }
    for (const entry of options.intelEntries ?? []) {
      if (normalizePyName(entry.name) !== normalizePyName(dep.name)) continue;
      if (entry.deprecated) {
        emit("PY-306", dep.file, dep.line,
          `${dep.name} ${v} deprecated per imported intel ${entry.id}` +
          ` (source ${entry.source ?? entry.dataset ?? "imported"}, ` +
          `updated ${entry.updatedAt ?? options.datasetFreshness ?? "unknown"})`,
          "potential", 80);
      } else if (pyVersionAffected(v, entry.affected)) {
        emit("PY-303", dep.file, dep.line,
          `${dep.name} ${v} matches imported advisory ${entry.id} ` +
          `(affected ${entry.affected}, source ` +
          `${entry.source ?? entry.dataset ?? "imported intel"}, ` +
          `updated ${entry.updatedAt ?? options.datasetFreshness ?? "unknown"})`,
          "confirmed", 90, entry.severity);
      }
    }
  }
  if (hasLock) {
    for (const dep of parsed.dependencies) {
      if (dep.direct && !parsed.lockNames.has(normalizePyName(dep.name))) {
        emit("PY-305", dep.file, dep.line,
          `${dep.name} in manifest but absent from lockfile`,
          "potential", 70);
      }
    }
  }
  return { specs, dependencies: parsed.dependencies.length };
}

export function analyzePythonProject(
  files: PyFileInput[], options: PyOptions = {},
): AnalysisResult {
  const sourceFiles = files.filter((f) => /\.py$/i.test(f.name) &&
    !isPythonManifest(f.name));
  const depFiles = files.filter((f) => isPythonManifest(f.name));
  const { specs, frameworks } = analyzePythonSpecs(sourceFiles, options);
  let depCount = 0;
  if (depFiles.length) {
    const dep = analyzePythonDependencySpecs(depFiles, options);
    specs.push(...dep.specs);
    depCount = dep.dependencies;
  }
  return makeResult("web-source",
    { kind: "source", value: files[0]?.name ?? "project" }, specs, {
      language: "python",
      method: "Python AST + taint + framework + dependency analysis (Phase 45); code/setup.py never executed",
      pythonRules: String(PYTHON_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      files: String(files.length),
      dependencies: String(depCount),
      intel: (options.intelEntries?.length)
        ? `imported, ${options.intelEntries.length} entries, dataset ${options.datasetFreshness ?? "unknown"}`
        : "shipped dataset empty; import OSV/intel data to match advisories (none invented)",
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
    });
}

/* ============================ reports ============================ */
export function pythonReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) =>
    [f.ruleId ?? f.findingId, f])).entries()]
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
        name: "SafePhone BD Python Analyzer",
        version: PYTHON_ANALYZER_VERSION,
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
export function pythonReportCsv(result: AnalysisResult): string {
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
function severitySummary(result: AnalysisResult): string {
  const counts = new Map<string, number>();
  for (const f of result.findings) {
    counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .map((s) => `${s}: ${counts.get(s) ?? 0}`).join(" · ");
}
export function pythonReportHtml(result: AnalysisResult): string {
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
    `<title>SafePhone BD Python Report</title></head><body>` +
    `<h1>SafePhone BD — Python Security Report</h1>` +
    `<h2>Executive summary</h2>` +
    `<p>Analyzer ${PYTHON_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} findings ` +
    `(${severitySummary(result)}). Analyzed code was never executed ` +
    `or uploaded.</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6"><thead><tr>` +
    `<th>Rule</th><th>Severity</th><th>CWE</th><th>Location</th>` +
    `<th>Evidence</th><th>Explanation</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table></body></html>`;
}
export function pythonReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD Python Security Report",
    analyzerVersion: PYTHON_ANALYZER_VERSION,
    generatedAt: new Date().toISOString(),
    summary: severitySummary(result),
    result,
  }, null, 2);
}
/** Real zero-dependency PDF 1.4 generation (text report, paginated,
 * computed xref table). Returns raw PDF bytes. */
export function pythonReportPdf(result: AnalysisResult): Uint8Array {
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
    "SafePhone BD - Python Security Report",
    `Analyzer ${PYTHON_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${severitySummary(result)})`,
    "Analyzed code was never executed or uploaded.",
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
  // 1 catalog, 2 pages, 3 font, then page/content pairs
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
export function benchmarkPython(files: PyFileInput[]): {
  files: number; loc: number; ms: number; findings: number;
} {
  const loc = files.reduce((n, f) => n + f.text.split(/\r?\n/).length, 0);
  const start = performance.now();
  const { specs } = analyzePythonSpecs(files);
  const ms = performance.now() - start;
  return { files: files.length, loc, ms: Math.round(ms * 10) / 10,
    findings: specs.length };
}
