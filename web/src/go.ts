/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 47 — Professional Go (Golang) Source Code Security Analyzer.
 *
 * Genuine Go lexer (semicolon insertion, raw/interpreted strings,
 * rune literals, build tags) + recursive-descent/Pratt parser in
 * TypeScript producing a real AST (packages/imports with aliases,
 * functions/methods with receivers, interfaces/structs with tags,
 * generics, goroutine/defer/select/channel, composite literals,
 * type assertions/switches, closures, variadic and multiple
 * returns, const/var blocks with iota), flow-sensitive data-flow
 * with SSA-LIKE versioned definitions and phi-like branch merges
 * (def-use chains recorded; this is NOT golang.org/x/tools/go/ssa
 * and not a complete type checker — type-aware only where types
 * are declared or stdlib/framework signatures are known),
 * source-to-sink taint with sanitizers, interprocedural/cross-file
 * summaries, framework-context rules (net/http, Gin, Echo, Fiber)
 * and go.mod/go.sum/go.work dependency analysis. Runs fully
 * offline (browser PWA + CLI); analyzed Go programs, build
 * scripts and module init code are NEVER executed, dependencies
 * are never installed, source is never uploaded, and no Go
 * runtime is bundled into Android/Web. No LLM, no paid APIs.
 * Evidence secrets are always redacted.
 *
 * Honest limits: go/parser + go/ast + go/types + x/tools/ssa need
 * the Go toolchain/runtime, unavailable in the offline browser
 * PWA on the phone, and a server would violate local-first
 * privacy — so they are intentionally not used. Name-based
 * resolution within supplied files; documented syntax recovery
 * for malformed files with labelled token fallback. Syntax
 * fixtures cover Go 1.18 (generics), 1.21 (min/max/clear
 * builtins), 1.22 (range-over-int) and 1.23 (range-over-func
 * shape) as genuinely parsed. Data-race findings are
 * potential/manual-review only — no race-detector claim. */

export const GO_ANALYZER_VERSION = "2.0.0";
export const GO_RULE_VERSION = "1.0.0";

const goLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface GoToken {
  type: "id" | "str" | "char" | "num" | "sym" | "semi" | "eof";
  value: string; line: number; col: number;
}
export interface GoDiagnostic { line: number; col: number; message: string }

const GO_MAX_TOKENS = 600000;
const GO_KEYWORDS = new Set([
  "break", "case", "chan", "const", "continue", "default", "defer",
  "else", "fallthrough", "for", "func", "go", "goto", "if", "import",
  "interface", "map", "package", "range", "return", "select",
  "struct", "switch", "type", "var",
]);
const GO_OPS = [
  "~",
  "<<=", ">>=", "&^=", "...", ":=", "==", "!=", "<=", ">=", "&&",
  "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
  "<<", ">>", "&^", "<-", "+", "-", "*", "/", "%", "&", "|", "^",
  "!", "=", "<", ">", "(", ")", "[", "]", "{", "}", ",", ";", ":",
  ".",
];

function decodeGoString(raw: string): string {
  return raw.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g,
    (_m, esc: string) => {
      switch (esc) {
        case "n": return "\n"; case "t": return "\t";
        case "r": return "\r"; case "\\": return "\\";
        case '"': return '"'; case "'": return "'";
        case "`": return "`";
        default:
          if (esc.startsWith("x") || esc.startsWith("u")) {
            return String.fromCharCode(parseInt(esc.slice(1), 16));
          }
          return esc;
      }
    });
}

export function lexGo(code: string): {
  tokens: GoToken[]; diagnostics: GoDiagnostic[]; buildTags: string[];
} {
  const tokens: GoToken[] = [];
  const diagnostics: GoDiagnostic[] = [];
  const buildTags: string[] = [];
  const src = code.replace(/\r\n?/g, "\n");
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  const push = (type: GoToken["type"], value: string,
    l: number, c: number) => tokens.push({ type, value, line: l, col: c });
  const canEndStmt = (): boolean => {
    const prev = tokens[tokens.length - 1];
    if (!prev || prev.type === "semi") return false;
    if (prev.type === "str" || prev.type === "char" ||
        prev.type === "num") return true;
    if (prev.type === "id") {
      return !GO_KEYWORDS.has(prev.value) ||
        ["break", "continue", "fallthrough", "return"].includes(prev.value);
    }
    return [")", "]", "}", "++", "--"].includes(prev.value);
  };
  while (i < src.length && tokens.length < GO_MAX_TOKENS) {
    const ch = src[i];
    if (ch === "\n") {
      const l = line, c = col();
      adv(1);
      if (canEndStmt()) push("semi", ";", l, c);
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\f" || ch === "\v") {
      adv(1); continue;
    }
    if (src.startsWith("//", i)) {
      const startLine = line;
      let text = "";
      while (i < src.length && src[i] !== "\n") { text += src[i]; adv(1); }
      if (/^\/\/go:build\s/.test(text) || /^\/\/ \+build\s/.test(text)) {
        buildTags.push(text.trim());
      }
      void startLine;
      continue;
    }
    if (src.startsWith("/*", i)) {
      const startLine = line;
      let hasNewline = false;
      adv(2);
      while (i < src.length && !src.startsWith("*/", i)) {
        if (src[i] === "\n") hasNewline = true;
        adv(1);
      }
      if (i >= src.length) {
        diagnostics.push({ line: startLine, col: 1,
          message: "unterminated block comment" });
      } else adv(2);
      if (hasNewline && canEndStmt()) push("semi", ";", line, col());
      continue;
    }
    const startLine = line, startCol = col();
    if (ch === '"' || ch === "`" || ch === "'") {
      const quote = ch;
      adv(1);
      let raw = "";
      let closed = false;
      while (i < src.length) {
        const c = src[i];
        if (quote !== "`" && c === "\\") {
          raw += src.slice(i, i + 2); adv(2); continue;
        }
        if (c === quote) { adv(1); closed = true; break; }
        if (c === "\n" && quote !== "`") break;
        raw += c; adv(1);
      }
      if (!closed) {
        diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated string/rune literal" });
      }
      push(quote === "'" ? "char" : "str",
        quote === "`" ? raw : decodeGoString(raw), startLine, startCol);
      continue;
    }
    if (/[0-9]/.test(ch) ||
        (ch === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      let raw = "";
      while (i < src.length && /[0-9a-fA-FxXoObBeEpP._+-]/.test(src[i])) {
        // stop +/- unless exponent
        if ((src[i] === "+" || src[i] === "-") &&
            !/[eEpP]$/.test(raw)) break;
        raw += src[i]; adv(1);
      }
      push("num", raw, startLine, startCol);
      continue;
    }
    if (/[A-Za-z_\u0080-\uffff]/.test(ch)) {
      let raw = "";
      while (i < src.length && /[A-Za-z0-9_\u0080-\uffff]/.test(src[i])) {
        raw += src[i]; adv(1);
      }
      push("id", raw, startLine, startCol);
      continue;
    }
    let matched = "";
    for (const op of GO_OPS) {
      if (src.startsWith(op, i)) { matched = op; break; }
    }
    if (matched) {
      push(matched === ";" ? "semi" : "sym", matched, startLine, startCol);
      adv(matched.length);
      continue;
    }
    diagnostics.push({ line: startLine, col: startCol,
      message: `unexpected character ${JSON.stringify(ch)}` });
    adv(1);
  }
  push("eof", "", line, col());
  return { tokens, diagnostics, buildTags };
}

/* ============================ AST ============================ */
export interface GoNode {
  kind: string; name?: string; value?: string;
  line: number; col: number; endLine?: number;
  children: GoNode[];
  extra?: Record<string, unknown>;
}
export interface GoImport { alias: string; path: string; line: number }
export interface GoUnit {
  filename: string;
  program: GoNode;
  diagnostics: GoDiagnostic[];
  declarations: number;
  imports: GoImport[];
  packageName: string;
  frameworks: string[];
  buildTags: string[];
  /** SSA-like dataflow statistics (versioned defs + phi merges). */
  dataflow: { definitions: number; phiMerges: number; defUseEdges: number };
}
function gnode(kind: string, line: number, col: number,
  children: GoNode[] = [], extra?: Record<string, unknown>): GoNode {
  return { kind, line, col, children, extra };
}

const TYPE_START_ID = new Set([
  "map", "chan", "func", "interface", "struct",
]);

class GoParser {
  private toks: GoToken[];
  private pos = 0;
  diagnostics: GoDiagnostic[] = [];
  declarations = 0;
  imports: GoImport[] = [];
  packageName = "";
  private noComposite = 0;
  constructor(tokens: GoToken[], diagnostics: GoDiagnostic[]) {
    this.toks = tokens;
    this.diagnostics = diagnostics;
  }
  private peek(offset = 0): GoToken {
    return this.toks[Math.min(this.pos + offset, this.toks.length - 1)];
  }
  private next(): GoToken {
    const t = this.toks[this.pos];
    if (this.pos < this.toks.length - 1) this.pos++;
    return t;
  }
  private at(value: string): boolean {
    const t = this.peek();
    return t.value === value && t.type !== "str" && t.type !== "char";
  }
  private atType(type: GoToken["type"]): boolean {
    return this.peek().type === type;
  }
  private eat(value: string): boolean {
    if (this.at(value)) { this.next(); return true; }
    return false;
  }
  private skipSemis(): void {
    while (this.peek().type === "semi") this.next();
  }
  private expect(value: string): boolean {
    if (this.eat(value)) return true;
    const t = this.peek();
    this.diagnostics.push({ line: t.line, col: t.col,
      message: `parser recovery: expected ${value}, found ${t.value || "EOF"}` });
    return false;
  }
  private sync(): void {
    while (!this.atType("eof") && this.peek().type !== "semi" &&
        !this.at("}")) this.next();
    this.skipSemis();
  }

  parseProgram(): GoNode {
    const start = this.peek();
    const children: GoNode[] = [];
    this.skipSemis();
    if (this.at("package")) {
      this.next();
      const nameTok = this.next();
      this.packageName = nameTok.value;
      children.push(gnode("package", start.line, start.col, [],
        { name: this.packageName }));
      this.skipSemis();
    }
    while (!this.atType("eof")) {
      this.skipSemis();
      if (this.atType("eof")) break;
      const before = this.pos;
      const decl = this.parseDecl();
      if (decl) children.push(decl);
      if (this.pos === before) {
        const t = this.peek();
        this.diagnostics.push({ line: t.line, col: t.col,
          message: `parser recovery: unexpected ${t.value || "EOF"}` });
        this.next();
        this.sync();
      }
      this.skipSemis();
    }
    return gnode("program", start.line, start.col, children);
  }

  private parseDecl(): GoNode | undefined {
    const t = this.peek();
    if (this.at("import")) return this.parseImport();
    if (this.at("func")) return this.parseFuncDecl();
    if (this.at("type")) return this.parseTypeDecl();
    if (this.at("var") || this.at("const")) return this.parseVarDecl();
    if (!this.packageName) {
      // pasted snippet without package clause: accept statements
      return this.parseStmt();
    }
    void t;
    return undefined;
  }

  private parseImport(): GoNode {
    const start = this.next(); // import
    const children: GoNode[] = [];
    const one = () => {
      this.skipSemis();
      let alias = "";
      if (this.atType("id") || this.at(".")) {
        alias = this.next().value;
      }
      const pathTok = this.peek();
      if (pathTok.type === "str") {
        this.next();
        const path = pathTok.value;
        const derived = alias ||
          path.split("/").pop()?.replace(/[-.]v?\d.*$/, "") || path;
        this.imports.push({ alias: derived, path, line: pathTok.line });
        children.push(gnode("import-spec", pathTok.line, pathTok.col, [],
          { alias: derived, path }));
      } else {
        this.diagnostics.push({ line: pathTok.line, col: pathTok.col,
          message: "parser recovery: import path must be a string" });
        this.sync();
      }
      this.skipSemis();
    };
    if (this.eat("(")) {
      while (!this.at(")") && !this.atType("eof")) one();
      this.expect(")");
    } else {
      one();
    }
    return gnode("import", start.line, start.col, children);
  }

  /** Consume [ ... ] type parameter / argument list, return names. */
  private consumeBrackets(): string[] {
    const names: string[] = [];
    if (!this.at("[")) return names;
    let depth = 0;
    while (!this.atType("eof")) {
      const t = this.next();
      if (t.value === "[") depth++;
      else if (t.value === "]") {
        depth--;
        if (depth === 0) break;
      } else if (t.type === "id" && depth === 1 &&
          !GO_KEYWORDS.has(t.value)) {
        names.push(t.value);
      }
    }
    return names;
  }

  private parseFuncDecl(): GoNode {
    const start = this.next(); // func
    this.declarations++;
    let receiver = "";
    let name = "";
    // method receiver: func (r *T) Name(...)
    if (this.at("(")) {
      const save = this.pos;
      const params = this.parseParams();
      if (this.atType("id") && !GO_KEYWORDS.has(this.peek().value)) {
        receiver = params.map((p) =>
          String(p.extra?.typeName ?? "")).join(",");
        name = this.next().value;
      } else {
        // not a method — rewind (should not happen at top level)
        this.pos = save;
      }
    }
    if (!name && this.atType("id")) name = this.next().value;
    let typeParams: string[] = [];
    if (this.at("[")) typeParams = this.consumeBrackets();
    const params = this.at("(") ? this.parseParams() : [];
    if (!this.at("(") && !name) {
      const t = this.peek();
      this.diagnostics.push({ line: t.line, col: t.col,
        message: "parser recovery: function name/parameters expected" });
    }
    const results = this.parseResults();
    this.skipSemis();
    let body: GoNode | undefined;
    if (this.at("{")) body = this.parseBlock();
    const node = gnode("func", start.line, start.col,
      [...params, ...results, ...(body ? [body] : [])],
      { receiver, typeParams });
    node.name = name;
    node.endLine = body?.endLine ?? start.line;
    return node;
  }

  private parseParams(): GoNode[] {
    const params: GoNode[] = [];
    this.expect("(");
    this.skipSemis();
    while (!this.at(")") && !this.atType("eof")) {
      // lookahead: name list followed by type?
      const names: GoToken[] = [];
      let scan = this.pos;
      const tokAt = (i: number) =>
        this.toks[Math.min(i, this.toks.length - 1)];
      while (tokAt(scan).type === "id" &&
          !GO_KEYWORDS.has(tokAt(scan).value) &&
          tokAt(scan + 1).value === ",") {
        names.push(tokAt(scan));
        scan += 2;
      }
      const afterNames = tokAt(scan);
      const typeFollows = names.length > 0 &&
        afterNames.type === "id" &&
        !GO_KEYWORDS.has(afterNames.value) &&
        (tokAt(scan + 1).value !== "," && tokAt(scan + 1).value !== ")") ||
        (names.length > 0 && ["*", "[", "...", "<-"].includes(afterNames.value)) ||
        (names.length > 0 && TYPE_START_ID.has(afterNames.value));
      if (typeFollows) {
        // names are parameter names; last id before type is also a name
        // when followed by a type start that is not , or )
        const lastName = this.toks[scan];
        const afterLast = tokAt(scan + 1);
        if (afterLast.value !== "," && afterLast.value !== ")") {
          names.push(lastName);
          scan++;
        }
        this.pos = scan;
        const typeNode = this.parseType();
        for (const n of names) {
          const p = gnode("param", n.line, n.col,
            typeNode ? [typeNode] : [],
            { typeName: typeNode?.name ?? "" });
          p.name = n.value;
          params.push(p);
        }
      } else if (this.atType("id") &&
          !GO_KEYWORDS.has(this.peek().value) &&
          this.peek(1).value !== "," && this.peek(1).value !== ")" &&
          this.peek(1).type !== "semi") {
        // single name + type (type may be qualified pkg.Name etc.)
        const nameTok = this.next();
        const typeNode = this.parseType();
        const p = gnode("param", nameTok.line, nameTok.col,
          typeNode ? [typeNode] : [], { typeName: typeNode?.name ?? "" });
        p.name = nameTok.value;
        params.push(p);
      } else {
        // unnamed parameter: a type only
        const startTok = this.peek();
        const typeNode = this.parseType();
        if (!typeNode) {
          this.diagnostics.push({ line: startTok.line, col: startTok.col,
            message: "parser recovery: parameter expected" });
          this.next();
        } else {
          params.push(gnode("param", startTok.line, startTok.col,
            [typeNode], { typeName: typeNode.name ?? "" }));
        }
      }
      this.skipSemis();
      if (!this.eat(",")) break;
      this.skipSemis();
    }
    this.expect(")");
    return params;
  }

  private parseResults(): GoNode[] {
    if (this.at("(")) return this.parseParams();
    if (this.at("{") || this.peek().type === "semi" ||
        this.atType("eof")) return [];
    const typeNode = this.parseType();
    return typeNode ? [gnode("param", typeNode.line, typeNode.col,
      [typeNode], { typeName: typeNode.name ?? "", result: true })] : [];
  }

  private parseTypeDecl(): GoNode {
    const start = this.next(); // type
    this.declarations++;
    const children: GoNode[] = [];
    const spec = () => {
      this.skipSemis();
      const nameTok = this.peek();
      if (!this.atType("id")) { this.sync(); return; }
      this.next();
      let typeParams: string[] = [];
      if (this.at("[")) typeParams = this.consumeBrackets();
      this.eat("=");
      const typeNode = this.parseType();
      const decl = gnode("type-decl", nameTok.line, nameTok.col,
        typeNode ? [typeNode] : [], { typeParams });
      decl.name = nameTok.value;
      children.push(decl);
      this.skipSemis();
    };
    if (this.eat("(")) {
      while (!this.at(")") && !this.atType("eof")) spec();
      this.expect(")");
    } else spec();
    return gnode("type-group", start.line, start.col, children);
  }

  private parseVarDecl(): GoNode {
    const start = this.next(); // var | const
    const isConst = start.value === "const";
    this.declarations++;
    const children: GoNode[] = [];
    const spec = () => {
      this.skipSemis();
      const names: string[] = [];
      const nameToks: GoToken[] = [];
      while (this.atType("id")) {
        nameToks.push(this.next());
        names.push(nameToks[nameToks.length - 1].value);
        if (!this.eat(",")) break;
      }
      let typeNode: GoNode | undefined;
      if (!this.at("=") && this.peek().type !== "semi" &&
          !this.at(")") && !this.atType("eof")) {
        typeNode = this.parseType();
      }
      const values: GoNode[] = [];
      if (this.eat("=")) {
        values.push(...this.parseExprList());
      }
      const decl = gnode(isConst ? "const-decl" : "var-decl",
        start.line, start.col,
        [...(typeNode ? [typeNode] : []), ...values],
        { names, typeName: typeNode?.name ?? "",
          valueCount: values.length });
      decl.name = names[0] ?? "";
      children.push(decl);
      this.skipSemis();
    };
    if (this.eat("(")) {
      while (!this.at(")") && !this.atType("eof")) spec();
      this.expect(")");
    } else spec();
    return gnode(isConst ? "const-group" : "var-group",
      start.line, start.col, children);
  }

  /** Parse a type; returns node with .name = textual type. */
  parseType(): GoNode | undefined {
    const t = this.peek();
    const mk = (name: string, children: GoNode[] = [],
      extra?: Record<string, unknown>): GoNode => {
      const n = gnode("type", t.line, t.col, children, extra);
      n.name = name;
      return n;
    };
    if (this.eat("*")) {
      const inner = this.parseType();
      return mk("*" + (inner?.name ?? ""), inner ? [inner] : []);
    }
    if (this.eat("...")) {
      const inner = this.parseType();
      return mk("..." + (inner?.name ?? ""), inner ? [inner] : [],
        { variadic: true });
    }
    if (this.eat("<-")) {
      this.eat("chan");
      const inner = this.parseType();
      return mk("<-chan " + (inner?.name ?? ""), inner ? [inner] : []);
    }
    if (this.at("chan")) {
      this.next();
      if (this.eat("<-")) {
        const inner = this.parseType();
        return mk("chan<- " + (inner?.name ?? ""), inner ? [inner] : []);
      }
      const inner = this.parseType();
      return mk("chan " + (inner?.name ?? ""), inner ? [inner] : []);
    }
    if (this.at("[")) {
      this.next();
      let len = "";
      if (!this.at("]")) {
        const lenExpr = this.parseExpr();
        len = lenExpr?.value ?? lenExpr?.name ?? "n";
      }
      this.expect("]");
      const inner = this.parseType();
      return mk(`[${len}]${inner?.name ?? ""}`, inner ? [inner] : []);
    }
    if (this.at("map")) {
      this.next();
      this.expect("[");
      const key = this.parseType();
      this.expect("]");
      const val = this.parseType();
      return mk(`map[${key?.name ?? ""}]${val?.name ?? ""}`,
        [key, val].filter(Boolean) as GoNode[]);
    }
    if (this.at("struct")) {
      this.next();
      this.expect("{");
      const fields: GoNode[] = [];
      this.skipSemis();
      while (!this.at("}") && !this.atType("eof")) {
        const fieldStart = this.peek();
        // field names then type, or embedded type
        const names: string[] = [];
        let scan = this.pos;
        const tokAt = (i: number) =>
          this.toks[Math.min(i, this.toks.length - 1)];
        while (tokAt(scan).type === "id" &&
            tokAt(scan + 1).value === ",") {
          names.push(tokAt(scan).value);
          scan += 2;
        }
        if (names.length && tokAt(scan).type === "id" &&
            tokAt(scan + 1).value !== "," &&
            tokAt(scan + 1).type !== "semi" &&
            tokAt(scan + 1).value !== "}" &&
            tokAt(scan + 1).type !== "str") {
          names.push(tokAt(scan).value);
          scan++;
          this.pos = scan;
        } else if (this.atType("id") &&
            this.peek(1).value !== "," &&
            this.peek(1).type !== "semi" && !this.at("}") &&
            this.peek(1).type !== "str" &&
            !(this.peek(1).value === "." &&
              this.peek(3).type === "semi")) {
          // single field name + type, unless embedded pkg.Type
          const isEmbeddedQualified = this.peek(1).value === "." &&
            (this.peek(3).type === "semi" || this.peek(3).value === "}" ||
             this.peek(3).type === "str");
          if (!isEmbeddedQualified) names.push(this.next().value);
        }
        const typeNode = this.parseType();
        let tag = "";
        if (this.atType("str")) tag = this.next().value;
        const field = gnode("field", fieldStart.line, fieldStart.col,
          typeNode ? [typeNode] : [],
          { names, typeName: typeNode?.name ?? "", tag });
        field.name = names[0] ?? typeNode?.name ?? "";
        fields.push(field);
        this.skipSemis();
      }
      this.expect("}");
      return mk("struct", fields, { struct: true });
    }
    if (this.at("interface")) {
      this.next();
      if (!this.at("{")) return mk("interface{}");
      this.next();
      const members: GoNode[] = [];
      this.skipSemis();
      while (!this.at("}") && !this.atType("eof")) {
        const memberStart = this.peek();
        this.eat("~");
        if (this.atType("id") && this.peek(1).value === "(") {
          const nameTok = this.next();
          const params = this.parseParams();
          const results = this.parseResults();
          const m = gnode("method-sig", nameTok.line, nameTok.col,
            [...params, ...results]);
          m.name = nameTok.value;
          members.push(m);
        } else {
          // embedded type / constraint union
          let typeNode = this.parseType();
          while (this.eat("|")) {
            this.eat("~");
            const rhs = this.parseType();
            if (typeNode && rhs) {
              typeNode = mk(`${typeNode.name}|${rhs.name}`,
                [typeNode, rhs]);
            }
          }
          if (typeNode) members.push(typeNode);
          else {
            this.diagnostics.push({ line: memberStart.line,
              col: memberStart.col,
              message: "parser recovery: interface member expected" });
            this.next();
          }
        }
        this.skipSemis();
      }
      this.expect("}");
      return mk("interface", members, { interface: true });
    }
    if (this.at("func")) {
      this.next();
      let typeParams: string[] = [];
      if (this.at("[")) typeParams = this.consumeBrackets();
      const params = this.at("(") ? this.parseParams() : [];
      const results = this.parseResults();
      return mk("func", [...params, ...results], { typeParams });
    }
    if (this.eat("(")) {
      const inner = this.parseType();
      this.expect(")");
      return inner ?? mk("");
    }
    if (this.atType("id")) {
      let name = this.next().value;
      // qualified pkg.Name
      while (this.at(".") && this.peek(1).type === "id") {
        this.next();
        name += "." + this.next().value;
      }
      // generic instantiation Name[T, U]
      if (this.at("[")) {
        const args = this.consumeBrackets();
        name += `[${args.join(",")}]`;
      }
      return mk(name);
    }
    return undefined;
  }

  private parseBlock(): GoNode {
    const start = this.peek();
    this.expect("{");
    const children: GoNode[] = [];
    this.skipSemis();
    while (!this.at("}") && !this.atType("eof")) {
      const before = this.pos;
      const stmt = this.parseStmt();
      if (stmt) children.push(stmt);
      if (this.pos === before) {
        const t = this.peek();
        this.diagnostics.push({ line: t.line, col: t.col,
          message: `parser recovery: unexpected ${t.value || "EOF"}` });
        this.next();
        this.sync();
      }
      this.skipSemis();
    }
    const end = this.peek();
    this.expect("}");
    const block = gnode("block", start.line, start.col, children);
    block.endLine = end.line;
    return block;
  }

  private parseExprList(): GoNode[] {
    const list: GoNode[] = [];
    const first = this.parseExpr();
    if (first) list.push(first);
    while (this.eat(",")) {
      const e = this.parseExpr();
      if (e) list.push(e);
    }
    return list;
  }

  /** Simple statement: expr / assign / define / send / inc-dec. */
  private parseSimpleStmt(): GoNode | undefined {
    const start = this.peek();
    const lhs = this.parseExprList();
    if (!lhs.length) return undefined;
    if (this.at("<-")) {
      this.next();
      const value = this.parseExpr();
      return gnode("send", start.line, start.col,
        [...lhs, ...(value ? [value] : [])]);
    }
    const assignOps = [":=", "=", "+=", "-=", "*=", "/=", "%=", "&=",
      "|=", "^=", "<<=", ">>=", "&^="];
    if (assignOps.includes(this.peek().value)) {
      const op = this.next().value;
      const rhs = this.parseExprList();
      return gnode("assign", start.line, start.col, [...lhs, ...rhs],
        { op, targetCount: lhs.length });
    }
    if (this.at("++") || this.at("--")) {
      const op = this.next().value;
      return gnode("incdec", start.line, start.col, lhs, { op });
    }
    if (lhs.length === 1) return lhs[0];
    return gnode("expr-list", start.line, start.col, lhs);
  }

  parseStmt(): GoNode | undefined {
    const t = this.peek();
    this.skipSemis();
    if (this.at("{")) return this.parseBlock();
    if (this.at("if")) return this.parseIf();
    if (this.at("for")) return this.parseFor();
    if (this.at("switch")) return this.parseSwitch();
    if (this.at("select")) return this.parseSelect();
    if (this.at("go") || this.at("defer")) {
      const kw = this.next();
      const expr = this.parseExpr();
      return gnode(kw.value, kw.line, kw.col,
        expr ? [expr] : []);
    }
    if (this.at("return")) {
      const kw = this.next();
      const values = (this.peek().type === "semi" || this.at("}") ||
        this.atType("eof")) ? [] : this.parseExprList();
      return gnode("return", kw.line, kw.col, values);
    }
    if (this.at("break") || this.at("continue") || this.at("goto")) {
      const kw = this.next();
      const label = this.atType("id") ? this.next().value : "";
      const n = gnode(kw.value, kw.line, kw.col);
      n.name = label;
      return n;
    }
    if (this.at("fallthrough")) {
      const kw = this.next();
      return gnode("fallthrough", kw.line, kw.col);
    }
    if (this.at("var") || this.at("const")) return this.parseVarDecl();
    if (this.at("type")) return this.parseTypeDecl();
    if (this.at("func") && this.peek(1).type === "id") {
      return this.parseFuncDecl();
    }
    // labeled statement
    if (this.atType("id") && this.peek(1).value === ":" &&
        !GO_KEYWORDS.has(t.value)) {
      const label = this.next();
      this.next(); // :
      const inner = this.parseStmt();
      const n = gnode("label", label.line, label.col,
        inner ? [inner] : []);
      n.name = label.value;
      return n;
    }
    return this.parseSimpleStmt();
  }

  private parseIf(): GoNode {
    const start = this.next(); // if
    this.noComposite++;
    let init: GoNode | undefined;
    let cond: GoNode | undefined;
    const simple = this.parseSimpleStmt();
    if (this.eat(";") || this.peek().type === "semi" && this.at("{") === false && false) {
      init = simple;
      cond = this.parseExpr();
    } else if (this.peek().type === "semi") {
      // inserted semi only if cond ended line before { — treat simple
      // as condition when next non-semi is {
      let scan = this.pos;
      while (this.toks[scan]?.type === "semi") scan++;
      if (this.toks[scan]?.value === "{") {
        cond = simple;
      } else {
        init = simple;
        this.skipSemis();
        cond = this.parseExpr();
      }
    } else {
      cond = simple;
    }
    this.noComposite--;
    this.skipSemis();
    const thenBlock = this.at("{") ? this.parseBlock() : undefined;
    if (!thenBlock) {
      const bad = this.peek();
      this.diagnostics.push({ line: bad.line, col: bad.col,
        message: "parser recovery: if body block expected" });
    }
    this.skipSemis();
    let elseNode: GoNode | undefined;
    if (this.eat("else")) {
      this.skipSemis();
      elseNode = this.at("if") ? this.parseIf()
        : this.at("{") ? this.parseBlock() : this.parseStmt();
    }
    return gnode("if", start.line, start.col,
      [init, cond, thenBlock, elseNode].filter(Boolean) as GoNode[],
      { hasInit: !!init, hasElse: !!elseNode });
  }

  private parseFor(): GoNode {
    const start = this.next(); // for
    this.skipSemis();
    if (this.at("{")) {
      const body = this.parseBlock();
      return gnode("for", start.line, start.col, [body],
        { form: "infinite" });
    }
    this.noComposite++;
    // Range expression: composite literals only for []T{...}/map
    // forms — a plain name followed by { is the loop body, not a
    // composite literal (Go grammar restriction in headers).
    const parseRangeExpr = (): GoNode | undefined => {
      if (this.at("[") || this.at("map")) {
        this.noComposite--;
        const expr = this.parseExpr();
        this.noComposite++;
        return expr;
      }
      return this.parseExpr();
    };
    // range form: for k, v := range expr / for range expr / for range 10
    // Lookahead first: parseSimpleStmt would otherwise consume
    // "range" as the RHS of the := assignment.
    let rangeAssign = false;
    {
      let depth = 0;
      for (let i = this.pos; i < this.toks.length; i++) {
        const tok = this.toks[i];
        if (["(", "[", "{"].includes(tok.value)) depth++;
        else if ([")", "]", "}"].includes(tok.value)) {
          if (depth === 0) break;
          depth--;
        } else if (depth === 0 && tok.value === "range" &&
            [":=", "="].includes(this.toks[i - 1]?.value ?? "")) {
          rangeAssign = true;
          break;
        } else if (depth === 0 &&
            (tok.value === ";" || tok.type === "semi")) break;
      }
    }
    if (this.at("range") || rangeAssign) {
      let lhs: GoNode[] = [];
      if (rangeAssign) {
        lhs = this.parseExprList();
        this.next(); // := or =
      }
      this.expect("range");
      const rangeExpr = parseRangeExpr();
      this.noComposite--;
      this.skipSemis();
      const body = this.at("{") ? this.parseBlock() : undefined;
      const vars = lhs.map((n) => n.name ?? "").filter(Boolean);
      return gnode("for", start.line, start.col,
        [...lhs, rangeExpr, body].filter(Boolean) as GoNode[],
        { form: "range", rangeVars: vars });
    }
    const first = this.parseSimpleStmt();
    if (this.eat(";")) {
      const cond = this.at(";") ? undefined : this.parseExpr();
      this.eat(";");
      const post = this.at("{") ? undefined : this.parseSimpleStmt();
      this.noComposite--;
      this.skipSemis();
      const body = this.at("{") ? this.parseBlock() : undefined;
      return gnode("for", start.line, start.col,
        [first, cond, post, body].filter(Boolean) as GoNode[],
        { form: "clause" });
    }
    this.noComposite--;
    this.skipSemis();
    const body = this.at("{") ? this.parseBlock() : undefined;
    return gnode("for", start.line, start.col,
      [first, body].filter(Boolean) as GoNode[], { form: "condition" });
  }

  private parseCaseBody(): GoNode[] {
    const stmts: GoNode[] = [];
    this.skipSemis();
    while (!this.at("case") && !this.at("default") && !this.at("}") &&
        !this.atType("eof")) {
      const before = this.pos;
      const stmt = this.parseStmt();
      if (stmt) stmts.push(stmt);
      if (this.pos === before) { this.next(); this.sync(); }
      this.skipSemis();
    }
    return stmts;
  }

  private parseSwitch(): GoNode {
    const start = this.next(); // switch
    this.noComposite++;
    let init: GoNode | undefined;
    let tag: GoNode | undefined;
    if (!this.at("{")) {
      const simple = this.parseSimpleStmt();
      if (this.eat(";")) {
        init = simple;
        if (!this.at("{")) tag = this.parseExpr();
      } else {
        tag = simple;
      }
    }
    this.noComposite--;
    this.skipSemis();
    const cases: GoNode[] = [];
    this.expect("{");
    this.skipSemis();
    while (!this.at("}") && !this.atType("eof")) {
      if (this.eat("case")) {
        const caseStart = this.toks[this.pos - 1];
        const exprs = this.parseExprList();
        this.expect(":");
        const body = this.parseCaseBody();
        cases.push(gnode("case", caseStart.line, caseStart.col,
          [...exprs, ...body], { exprCount: exprs.length }));
      } else if (this.eat("default")) {
        const caseStart = this.toks[this.pos - 1];
        this.expect(":");
        const body = this.parseCaseBody();
        cases.push(gnode("default", caseStart.line, caseStart.col, body,
          { exprCount: 0 }));
      } else {
        const bad = this.peek();
        this.diagnostics.push({ line: bad.line, col: bad.col,
          message: "parser recovery: case/default expected in switch" });
        this.next();
        this.sync();
      }
      this.skipSemis();
    }
    this.expect("}");
    const isTypeSwitch = !!tag && JSON.stringify(tag).includes(
      '"type-assert"');
    return gnode("switch", start.line, start.col,
      [init, tag, ...cases].filter(Boolean) as GoNode[],
      { hasInit: !!init, typeSwitch: isTypeSwitch });
  }

  private parseSelect(): GoNode {
    const start = this.next(); // select
    this.skipSemis();
    const cases: GoNode[] = [];
    this.expect("{");
    this.skipSemis();
    while (!this.at("}") && !this.atType("eof")) {
      if (this.eat("case")) {
        const caseStart = this.toks[this.pos - 1];
        this.noComposite++;
        const comm = this.parseSimpleStmt();
        this.noComposite--;
        this.expect(":");
        const body = this.parseCaseBody();
        cases.push(gnode("case", caseStart.line, caseStart.col,
          [comm, ...body].filter(Boolean) as GoNode[],
          { exprCount: comm ? 1 : 0, comm: true }));
      } else if (this.eat("default")) {
        const caseStart = this.toks[this.pos - 1];
        this.expect(":");
        const body = this.parseCaseBody();
        cases.push(gnode("default", caseStart.line, caseStart.col, body,
          { exprCount: 0 }));
      } else {
        const bad = this.peek();
        this.diagnostics.push({ line: bad.line, col: bad.col,
          message: "parser recovery: case/default expected in select" });
        this.next();
        this.sync();
      }
      this.skipSemis();
    }
    this.expect("}");
    return gnode("select", start.line, start.col, cases);
  }

  /* ---------- expressions (Pratt) ---------- */
  parseExpr(minPrec = 0): GoNode | undefined {
    let left = this.parseUnary();
    if (!left) return undefined;
    const prec: Record<string, number> = {
      "||": 1, "&&": 2,
      "==": 3, "!=": 3, "<": 3, "<=": 3, ">": 3, ">=": 3,
      "+": 4, "-": 4, "|": 4, "^": 4,
      "*": 5, "/": 5, "%": 5, "<<": 5, ">>": 5, "&": 5, "&^": 5,
    };
    while (true) {
      const op = this.peek().value;
      const p = prec[op];
      if (p === undefined || p < minPrec ||
          this.peek().type === "str") break;
      // '<' may start generics in type context — expression context
      // treats it as comparison (Go grammar does the same here).
      const opTok = this.next();
      const right = this.parseExpr(p + 1);
      if (!right) {
        this.diagnostics.push({ line: opTok.line, col: opTok.col,
          message: `parser recovery: operand expected after ${op}` });
        break;
      }
      left = gnode("binary", left.line, left.col, [left, right],
        { op });
    }
    return left;
  }

  private parseUnary(): GoNode | undefined {
    const t = this.peek();
    if (["!", "-", "+", "^", "*", "&", "<-"].includes(t.value) &&
        t.type === "sym") {
      this.next();
      const operand = this.parseUnary();
      if (!operand) {
        this.diagnostics.push({ line: t.line, col: t.col,
          message: `parser recovery: operand expected after ${t.value}` });
        return gnode("unary", t.line, t.col, [], { op: t.value });
      }
      return gnode("unary", t.line, t.col, [operand], { op: t.value });
    }
    return this.parsePostfix(this.parsePrimary());
  }

  private parsePostfix(expr: GoNode | undefined): GoNode | undefined {
    let node = expr;
    if (!node) return undefined;
    while (true) {
      if (this.at(".")) {
        const dot = this.next();
        if (this.eat("(")) {
          // type assertion x.(T) / x.(type)
          if (this.at("type")) {
            this.next();
            this.expect(")");
            node = gnode("type-assert", dot.line, dot.col, [node],
              { assertedType: "type" });
          } else {
            const typeNode = this.parseType();
            this.expect(")");
            node = gnode("type-assert", dot.line, dot.col,
              [node, ...(typeNode ? [typeNode] : [])],
              { assertedType: typeNode?.name ?? "" });
          }
          continue;
        }
        const nameTok = this.peek();
        if (this.atType("id")) {
          this.next();
          const sel = gnode("selector", node.line, node.col, [node]);
          sel.name = nameTok.value;
          node = sel;
          continue;
        }
        this.diagnostics.push({ line: dot.line, col: dot.col,
          message: "parser recovery: selector name expected" });
        break;
      }
      if (this.at("[")) {
        const bracket = this.next();
        // index / slice / generic instantiation
        const parts: GoNode[] = [];
        let isSlice = false;
        this.skipSemis();
        if (!this.at(":") && !this.at("]")) {
          const first = this.parseExpr();
          if (first) parts.push(first);
          // generic type argument list f[T, U] — commas inside []
          while (this.eat(",")) {
            const arg = this.parseExpr() ?? this.parseType();
            if (arg) parts.push(arg);
          }
        }
        while (this.eat(":")) {
          isSlice = true;
          if (!this.at(":") && !this.at("]")) {
            const part = this.parseExpr();
            if (part) parts.push(part);
          }
        }
        this.skipSemis();
        this.expect("]");
        node = gnode(isSlice ? "slice" : "index",
          bracket.line, bracket.col, [node, ...parts]);
        continue;
      }
      if (this.at("(")) {
        const paren = this.next();
        const args: GoNode[] = [];
        this.skipSemis();
        while (!this.at(")") && !this.atType("eof")) {
          const arg = this.parseExpr();
          if (arg) args.push(arg);
          else {
            const bad = this.peek();
            this.diagnostics.push({ line: bad.line, col: bad.col,
              message: "parser recovery: argument expected" });
            this.next();
          }
          this.eat("...");
          this.skipSemis();
          if (!this.eat(",")) break;
          this.skipSemis();
        }
        this.expect(")");
        node = gnode("call", node.line, node.col, [node, ...args]);
        void paren;
        continue;
      }
      break;
    }
    return node;
  }

  private tryComposite(): GoNode | undefined {
    if (this.noComposite > 0) return undefined;
    const save = this.pos;
    const diagLen = this.diagnostics.length;
    const typeNode = this.parseType();
    if (typeNode && this.at("{") &&
        (typeNode.name !== "" || typeNode.extra?.struct ||
         typeNode.extra?.interface)) {
      const brace = this.next();
      const elements: GoNode[] = [];
      this.skipSemis();
      while (!this.at("}") && !this.atType("eof")) {
        const elemStart = this.peek();
        let elem: GoNode | undefined;
        if (this.at("{")) {
          // elided element type { ... }
          elem = this.tryCompositeBare();
        } else {
          const first = this.parseExpr();
          if (first && this.eat(":")) {
            const value = this.at("{")
              ? this.tryCompositeBare() : this.parseExpr();
            elem = gnode("key-value", elemStart.line, elemStart.col,
              [first, ...(value ? [value] : [])],
              { key: first.name ?? first.value ?? "" });
          } else {
            elem = first;
          }
        }
        if (elem) elements.push(elem);
        else {
          const bad = this.peek();
          this.diagnostics.push({ line: bad.line, col: bad.col,
            message: "parser recovery: composite literal element expected" });
          this.next();
        }
        this.skipSemis();
        if (!this.eat(",")) {
          this.skipSemis();
          if (!this.at("}")) {
            // newline-separated elements already consumed semis
            if (this.peek().type !== "semi") break;
          }
        }
        this.skipSemis();
      }
      this.expect("}");
      return gnode("composite", typeNode.line, typeNode.col,
        [typeNode, ...elements],
        { typeName: typeNode.name ?? "" });
      void brace;
    }
    this.pos = save;
    this.diagnostics.length = diagLen;
    return undefined;
  }

  private tryCompositeBare(): GoNode {
    const start = this.peek();
    this.expect("{");
    const elements: GoNode[] = [];
    this.skipSemis();
    while (!this.at("}") && !this.atType("eof")) {
      const elemStart = this.peek();
      const first = this.at("{")
        ? this.tryCompositeBare() : this.parseExpr();
      let elem = first;
      if (first && this.eat(":")) {
        const value = this.at("{")
          ? this.tryCompositeBare() : this.parseExpr();
        elem = gnode("key-value", elemStart.line, elemStart.col,
          [first, ...(value ? [value] : [])],
          { key: first.name ?? first.value ?? "" });
      }
      if (elem) elements.push(elem);
      this.skipSemis();
      if (!this.eat(",")) { this.skipSemis(); }
      this.skipSemis();
    }
    this.expect("}");
    return gnode("composite", start.line, start.col, elements,
      { typeName: "" });
  }

  private parsePrimary(): GoNode | undefined {
    const t = this.peek();
    if (t.type === "str" || t.type === "char") {
      this.next();
      const n = gnode("const", t.line, t.col, [],
        { constType: t.type === "str" ? "str" : "char" });
      n.value = t.value;
      return n;
    }
    if (t.type === "num") {
      this.next();
      const n = gnode("const", t.line, t.col, [], { constType: "num" });
      n.value = t.value;
      return n;
    }
    if (this.at("func")) {
      // function literal
      const start = this.next();
      const params = this.at("(") ? this.parseParams() : [];
      const results = this.parseResults();
      this.skipSemis();
      const body = this.at("{") ? this.parseBlock() : undefined;
      const n = gnode("func-lit", start.line, start.col,
        [...params, ...results, ...(body ? [body] : [])]);
      n.endLine = body?.endLine ?? start.line;
      return n;
    }
    if (this.at("(")) {
      // parenthesized expression or conversion (Type)(x) handled by
      // postfix call on the inner node
      this.next();
      this.skipSemis();
      const inner = this.parseExpr() ?? this.parseType();
      this.skipSemis();
      this.expect(")");
      return inner;
    }
    if (this.at("{")) return this.tryCompositeBare();
    // composite literal / conversion starting with a type
    const composite = this.tryComposite();
    if (composite) return composite;
    if (TYPE_START_ID.has(t.value) || t.value === "[") {
      // type as argument (make(chan int), new([]byte)) or conversion
      const typeNode = this.parseType();
      if (typeNode) return typeNode;
    }
    if (t.type === "id") {
      this.next();
      const n = gnode("name", t.line, t.col);
      n.name = t.value;
      return n;
    }
    // type conversion []byte(x), map[...]... handled via type parse
    if (["[", "*", "map", "chan", "interface", "struct", "<-"]
        .includes(t.value)) {
      const save = this.pos;
      const typeNode = this.parseType();
      if (typeNode && this.at("(")) {
        const conv = gnode("type", typeNode.line, typeNode.col,
          [typeNode], { conversion: true });
        conv.name = typeNode.name;
        return conv;
      }
      this.pos = save;
    }
    return undefined;
  }
}

export function detectGoFrameworks(
  filename: string, text: string, imports: GoImport[] = [],
): string[] {
  const found = new Set<string>();
  const paths = imports.map((i) => i.path).join("\n");
  const hay = paths + "\n" + text.slice(0, 20000);
  if (/"net\/http"|net\/http/.test(hay)) found.add("net/http");
  if (/gin-gonic\/gin/.test(hay)) found.add("Gin");
  if (/labstack\/echo/.test(hay)) found.add("Echo");
  if (/gofiber\/fiber/.test(hay)) found.add("Fiber");
  void filename;
  return [...found];
}

export function parseGo(code: string, filename = "input.go"): GoUnit {
  const { tokens, diagnostics, buildTags } = lexGo(code);
  const parser = new GoParser(tokens, diagnostics);
  const program = parser.parseProgram();
  return {
    filename,
    program,
    diagnostics: parser.diagnostics,
    declarations: parser.declarations,
    imports: parser.imports,
    packageName: parser.packageName,
    frameworks: detectGoFrameworks(filename, code, parser.imports),
    buildTags,
    dataflow: { definitions: 0, phiMerges: 0, defUseEdges: 0 },
  };
}

export function walkGo(n: GoNode, visit: (n: GoNode) => void): void {
  visit(n);
  for (const c of n.children) walkGo(c, visit);
}

/* ============================ rule registry ============================ */
export type GoClassification =
  "confirmed" | "potential" | "informational" | "manual-review";

export interface GoRuleMeta {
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

type GoRuleRow = [string, string, Severity, string, string, string, string, string, string];
function goRule(row: GoRuleRow): GoRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: goLs(bn, en),
    description: goLs(
      `${bn} — AST/data-flow প্রমাণসহ চিহ্নিত; নিশ্চিত বনাম সম্ভাব্য আলাদা করে দেখানো হয়।`,
      `${en} — flagged with AST/data-flow evidence; confirmed vs potential is distinguished.`),
    remediation: goLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (parameterized SQL " +
      "placeholders, exec.Command argument arrays without a shell, " +
      "html/template autoescaping, TLS verification left on, bcrypt/" +
      "argon2 password hashing, crypto/rand, cookie flags set, " +
      "http.Server timeouts, mutex-protected shared state, deferred " +
      "Body/file/rows Close, zip-slip prefix checks, auth " +
      "middleware on sensitive routes) are not flagged; context in " +
      "unscanned files can still matter.",
    evidenceRequirement:
      "AST call/assignment/composite-literal/config node with " +
      "tainted, constant or configuration evidence at the reported " +
      "line (secrets redacted, source->sink path recorded where " +
      "applicable). Sensitive function/package presence alone is " +
      "never a finding.",
    references: `${cwe} · ${owasp}`,
    version: GO_RULE_VERSION,
  };
}

const GO_RULE_ROWS: GoRuleRow[] = [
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
    "Use crypto/sha256 for integrity and bcrypt/argon2 for passwords.",
    "Integrity-তে crypto/sha256, password-এ bcrypt/argon2 ব্যবহার করুন।"],
  ["SRC-034", "tls-verification", "HIGH", "CWE-295", A02,
    "TLS certificate verification disabled (InsecureSkipVerify)",
    "TLS certificate যাচাই বন্ধ (InsecureSkipVerify)",
    "Remove InsecureSkipVerify; configure RootCAs/pinning for private CAs.",
    "InsecureSkipVerify বাদ দিন; private CA-র জন্য RootCAs/pinning সেট করুন।"],
  ["SRC-090", "sql-injection", "HIGH", "CWE-89", A03,
    "SQL injection via string construction", "String বানিয়ে SQL injection",
    "Use parameterized queries with placeholders (db.Query(q, args...)); never fmt.Sprintf/concatenate input into SQL.",
    "Placeholder সহ parameterized query ব্যবহার করুন (db.Query(q, args...)); input SQL-এ জোড়া দেবেন না।"],
  ["SRC-091", "command-injection", "HIGH", "CWE-78", A03,
    "OS command execution through a shell / tainted command",
    "Shell দিয়ে / tainted command চালানো",
    "Use exec.Command with a fixed program and separate argument array; never sh -c with input.",
    "Fixed program ও আলাদা argument array দিয়ে exec.Command ব্যবহার করুন; input সহ sh -c নয়।"],
  ["SRC-092", "weak-crypto", "MEDIUM", "CWE-338", A02,
    "math/rand used for a security value", "Security মানে math/rand",
    "Use crypto/rand for tokens, OTPs, passwords and session IDs.",
    "Token, OTP, password ও session ID-তে crypto/rand ব্যবহার করুন।"],
  ["SRC-093", "xss", "HIGH", "CWE-79", A03,
    "Unescaped HTML rendering (text/template or template.HTML cast)",
    "Escape ছাড়া HTML rendering (text/template / template.HTML cast)",
    "Use html/template autoescaping; never cast untrusted data to template.HTML.",
    "Html/template autoescaping ব্যবহার করুন; অবিশ্বস্ত data template.HTML cast করবেন না।"],
  ["SRC-094", "path-traversal", "HIGH", "CWE-22", A01,
    "File path from user input (path traversal)",
    "User input থেকে ফাইলের পথ (path traversal)",
    "filepath.Clean the joined path and verify the allowed-directory prefix before opening.",
    "Join করা পথ filepath.Clean করে অনুমোদিত folder-এর prefix যাচাই করে তারপর খুলুন।"],
  ["SRC-095", "unsafe-deserialization", "HIGH", "CWE-502", A08,
    "gob/XML decoding of untrusted data",
    "অবিশ্বস্ত data gob/XML decode",
    "Decode only trusted, authenticated data; prefer JSON with explicit schemas for untrusted input.",
    "শুধু বিশ্বস্ত, authenticated data decode করুন; অবিশ্বস্ত input-এ schema সহ JSON ব্যবহার করুন।"],
  // core GO rules
  ["GO-101", "injection", "HIGH", "CWE-90", A03,
    "LDAP injection via filter construction", "Filter বানিয়ে LDAP injection",
    "Escape filter values with ldap.EscapeFilter; never concatenate input into LDAP filters.",
    "Ldap.EscapeFilter দিয়ে মান escape করুন; input LDAP filter-এ জোড়া দেবেন না।"],
  ["GO-102", "injection", "HIGH", "CWE-643", A03,
    "XPath injection via query construction", "Query বানিয়ে XPath injection",
    "Use parameterized XPath variables or allowlist validation; never concatenate input.",
    "Parameterized XPath variable বা allowlist যাচাই ব্যবহার করুন; input জোড়া দেবেন না।"],
  ["GO-103", "injection", "HIGH", "CWE-1336", A03,
    "Template injection: template parsed from untrusted input",
    "Template injection: অবিশ্বস্ত input থেকে template parse",
    "Parse only fixed template files/strings; pass user data as template data, never as template text.",
    "শুধু fixed template file/string parse করুন; user data template data হিসেবে দিন, template text হিসেবে নয়।"],
  ["GO-104", "injection", "MEDIUM", "CWE-113", A03,
    "HTTP header injection (CRLF) via tainted header value",
    "Tainted header মান দিয়ে HTTP header injection (CRLF)",
    "Validate/strip CR and LF from header values, or use fixed header values.",
    "Header মান থেকে CR/LF যাচাই/বাদ দিন, অথবা fixed header মান ব্যবহার করুন।"],
  ["GO-105", "injection", "LOW", "CWE-117", A09,
    "Log injection: untrusted input written to logs",
    "Log injection: অবিশ্বস্ত input log-এ লেখা",
    "Sanitize newlines/control characters before logging user input, or log identifiers only.",
    "User input log করার আগে newline/control character sanitize করুন, অথবা শুধু identifier log করুন।"],
  ["GO-106", "ssrf", "HIGH", "CWE-918", A10,
    "SSRF: server request to a user-supplied URL",
    "SSRF: user-এর দেওয়া URL-এ server request",
    "Allowlist hosts/schemes, block private/metadata IPs, limit redirects and set timeouts.",
    "Host/scheme allowlist করুন, private/metadata IP block করুন, redirect সীমা ও timeout রাখুন।"],
  ["GO-107", "network", "MEDIUM", "CWE-319", A02,
    "Cleartext HTTP request", "Cleartext HTTP request",
    "Use https:// endpoints so credentials and data are encrypted in transit.",
    "Https:// endpoint ব্যবহার করুন যাতে credential ও data transit-এ encrypted থাকে।"],
  ["GO-108", "tls-verification", "MEDIUM", "CWE-326", A02,
    "Weak TLS configuration (old MinVersion or weak cipher suites)",
    "দুর্বল TLS configuration (পুরনো MinVersion / weak cipher)",
    "Set MinVersion to tls.VersionTLS12 or higher and remove RC4/DES cipher suites.",
    "MinVersion tls.VersionTLS12 বা বেশি রাখুন, RC4/DES cipher suite বাদ দিন।"],
  ["GO-109", "web", "MEDIUM", "CWE-601", A01,
    "Open redirect to a user-supplied URL", "User-এর দেওয়া URL-এ open redirect",
    "Redirect only to fixed paths or an allowlist of hosts.",
    "শুধু fixed পথ বা host allowlist-এ redirect করুন।"],
  ["GO-110", "web", "HIGH", "CWE-942", A05,
    "CORS wildcard origin combined with credentials",
    "CORS wildcard origin-এর সঙ্গে credentials",
    "Reflect only allowlisted origins when credentials are allowed; never combine * with credentials.",
    "Credentials থাকলে শুধু allowlist origin reflect করুন; * ও credentials একসঙ্গে নয়।"],
  ["GO-111", "authentication", "HIGH", "CWE-347", A07,
    "JWT verification misuse (unverified parse / alg confusion)",
    "JWT যাচাইয়ের ভুল (unverified parse / alg confusion)",
    "Use jwt.Parse with a keyfunc that pins the expected signing method; never ParseUnverified for auth decisions.",
    "Expected signing method pin করা keyfunc সহ jwt.Parse ব্যবহার করুন; auth সিদ্ধান্তে ParseUnverified নয়।"],
  ["GO-112", "web", "MEDIUM", "CWE-614", A05,
    "Cookie set without HttpOnly/Secure flags",
    "HttpOnly/Secure flag ছাড়া cookie",
    "Set HttpOnly, Secure and SameSite on session/auth cookies.",
    "Session/auth cookie-তে HttpOnly, Secure ও SameSite সেট করুন।"],
  ["GO-113", "authentication", "MEDIUM", "CWE-916", A02,
    "Weak password hashing cost (bcrypt cost too low)",
    "দুর্বল password hashing cost (bcrypt cost খুব কম)",
    "Use bcrypt.DefaultCost or higher (or argon2id with current parameters).",
    "Bcrypt.DefaultCost বা বেশি ব্যবহার করুন (অথবা বর্তমান parameter সহ argon2id)।"],
  ["GO-114", "authentication", "MEDIUM", "CWE-208", A07,
    "Secret/token compared with == (timing side channel)",
    "Secret/token == দিয়ে তুলনা (timing side channel)",
    "Compare secrets with subtle.ConstantTimeCompare (on equal-length hashes).",
    "Secret subtle.ConstantTimeCompare দিয়ে তুলনা করুন (সমান দৈর্ঘ্যের hash-এ)।"],
  ["GO-115", "crypto", "HIGH", "CWE-321", A02,
    "Hardcoded cryptographic key", "Hardcoded cryptographic key",
    "Load keys from environment/KMS; rotate the exposed key.",
    "Key environment/KMS থেকে নিন; ফাঁস হওয়া key rotate করুন।"],
  ["GO-116", "crypto", "HIGH", "CWE-323", A02,
    "Fixed/reused GCM nonce", "Fixed/reused GCM nonce",
    "Generate a fresh random nonce per message with crypto/rand and prepend it to the ciphertext.",
    "প্রতি message-এ crypto/rand দিয়ে নতুন nonce বানিয়ে ciphertext-এর আগে রাখুন।"],
  ["GO-117", "crypto", "MEDIUM", "CWE-327", A02,
    "Weak cipher (DES/RC4)", "দুর্বল cipher (DES/RC4)",
    "Use AES-GCM or ChaCha20-Poly1305 from crypto/cipher AEAD constructions.",
    "Crypto/cipher AEAD দিয়ে AES-GCM বা ChaCha20-Poly1305 ব্যবহার করুন।"],
  ["GO-118", "filesystem", "MEDIUM", "CWE-732", A05,
    "Overly permissive file permissions (0777/0666)",
    "অতিরিক্ত খোলা file permission (0777/0666)",
    "Use least-privilege modes such as 0600 for files and 0700 for directories.",
    "File-এ 0600, directory-তে 0700 জাতীয় সর্বনিম্ন permission ব্যবহার করুন।"],
  ["GO-119", "filesystem", "MEDIUM", "CWE-377", A05,
    "Predictable temporary file name", "অনুমানযোগ্য temporary file-এর নাম",
    "Use os.CreateTemp/os.MkdirTemp which create files atomically with random names.",
    "Os.CreateTemp/os.MkdirTemp ব্যবহার করুন — random নামে atomic ভাবে তৈরি হয়।"],
  ["GO-120", "filesystem", "HIGH", "CWE-22", A01,
    "Archive extraction without zip-slip path check",
    "Zip-slip পথ যাচাই ছাড়া archive extraction",
    "Clean each entry path and verify it stays inside the destination directory before writing.",
    "প্রতিটা entry-র পথ Clean করে destination-এর ভিতরে আছে কিনা যাচাই করে লিখুন।"],
  ["GO-121", "concurrency", "MEDIUM", "CWE-362", A04,
    "Shared map/slice mutated from goroutines without synchronization (manual review)",
    "Synchronization ছাড়া goroutine থেকে shared map/slice বদল (manual review)",
    "Guard shared state with sync.Mutex/RWMutex or confine it to one goroutine via channels.",
    "Shared state sync.Mutex/RWMutex দিয়ে guard করুন অথবা channel দিয়ে এক goroutine-এ সীমাবদ্ধ রাখুন।"],
  ["GO-122", "concurrency", "LOW", "CWE-400", A04,
    "Context cancel function discarded / never called (goroutine leak risk)",
    "Context cancel function ফেলে দেওয়া / কখনো call হয়নি (goroutine leak ঝুঁকি)",
    "Keep the cancel function and defer cancel() so child goroutines stop.",
    "Cancel function রেখে defer cancel() করুন যাতে child goroutine থামে।"],
  ["GO-123", "resource", "LOW", "CWE-404", A04,
    "Response body/file/rows not closed (resource leak)",
    "Response body/file/rows close হয়নি (resource leak)",
    "defer resp.Body.Close() / file.Close() / rows.Close() immediately after the error check.",
    "Error check-এর পরপরই defer resp.Body.Close() / file.Close() / rows.Close() করুন।"],
  ["GO-124", "memory", "MEDIUM", "CWE-119", A04,
    "unsafe.Pointer arithmetic/conversion (manual review)",
    "unsafe.Pointer arithmetic/conversion (manual review)",
    "Avoid unsafe pointer arithmetic; if unavoidable, document invariants and bounds-check lengths.",
    "Unsafe pointer arithmetic এড়ান; বাধ্য হলে invariant লিখে দৈর্ঘ্য bounds-check করুন।"],
  ["GO-125", "injection", "HIGH", "CWE-470", A03,
    "Reflection method invocation with untrusted method name",
    "অবিশ্বস্ত method নাম দিয়ে reflection invocation",
    "Dispatch through an explicit allowlist map of functions instead of reflect MethodByName on input.",
    "Input-এ reflect MethodByName না করে function-এর স্পষ্ট allowlist map দিয়ে dispatch করুন।"],
  ["GO-126", "injection", "HIGH", "CWE-470", A08,
    "plugin.Open with untrusted path", "অবিশ্বস্ত পথ দিয়ে plugin.Open",
    "Load plugins only from fixed, integrity-checked paths.",
    "শুধু fixed, integrity-যাচাই করা পথ থেকে plugin load করুন।"],
  ["GO-127", "web", "LOW", "CWE-611", A05,
    "XML decoder strict mode disabled (entity-expansion observation)",
    "XML decoder strict mode বন্ধ (entity-expansion observation)",
    "Keep xml.Decoder.Strict enabled (default) for untrusted XML and cap input size.",
    "অবিশ্বস্ত XML-এ xml.Decoder.Strict চালু (default) রাখুন ও input size সীমা রাখুন।"],
  ["GO-128", "web", "MEDIUM", "CWE-215", A05,
    "Debug endpoints exposed (net/http/pprof or expvar)",
    "Debug endpoint খোলা (net/http/pprof / expvar)",
    "Do not import net/http/pprof/expvar in production, or mount them behind admin auth on a separate listener.",
    "Production-এ net/http/pprof/expvar import করবেন না, অথবা admin auth-এর পেছনে আলাদা listener-এ রাখুন।"],
  ["GO-129", "web", "LOW", "CWE-400", A05,
    "http.Server without timeouts (Slowloris observation)",
    "Timeout ছাড়া http.Server (Slowloris observation)",
    "Set ReadHeaderTimeout/ReadTimeout/WriteTimeout/IdleTimeout on http.Server.",
    "Http.Server-এ ReadHeaderTimeout/ReadTimeout/WriteTimeout/IdleTimeout সেট করুন।"],
  ["GO-130", "web", "MEDIUM", "CWE-400", A04,
    "Request body read without a size limit",
    "Size limit ছাড়া request body পড়া",
    "Wrap r.Body with http.MaxBytesReader (or io.LimitReader) before reading.",
    "পড়ার আগে r.Body http.MaxBytesReader (বা io.LimitReader) দিয়ে মুড়ুন।"],
  // net/http framework
  ["HTTP-201", "authorization", "MEDIUM", "CWE-862", A01,
    "Sensitive net/http route without visible authorization (manual review)",
    "দৃশ্যমান authorization ছাড়া sensitive net/http route (manual review)",
    "Wrap sensitive handlers with authentication/authorization middleware and verify it in tests.",
    "Sensitive handler authentication/authorization middleware দিয়ে মুড়ুন ও test-এ যাচাই করুন।"],
  ["HTTP-202", "web", "LOW", "CWE-693", A05,
    "net/http handler without security headers (observation)",
    "Security header ছাড়া net/http handler (observation)",
    "Set X-Content-Type-Options, X-Frame-Options/frame-ancestors and Referrer-Policy (middleware).",
    "X-Content-Type-Options, X-Frame-Options/frame-ancestors ও Referrer-Policy সেট করুন (middleware)।"],
  ["HTTP-203", "web", "HIGH", "CWE-942", A05,
    "net/http CORS wildcard origin with credentials",
    "Net/http CORS wildcard origin-এর সঙ্গে credentials",
    "Reflect only allowlisted origins when Access-Control-Allow-Credentials is true.",
    "Access-Control-Allow-Credentials true থাকলে শুধু allowlist origin reflect করুন।"],
  ["HTTP-204", "filesystem", "HIGH", "CWE-434", A04,
    "net/http file upload stored without validation",
    "Validation ছাড়া net/http file upload সংরক্ষণ",
    "Validate extension/MIME/size, generate a random name, store outside the web root.",
    "Extension/MIME/size যাচাই করুন, random নাম দিন, web root-এর বাইরে রাখুন।"],
  // Gin framework
  ["GIN-211", "authorization", "MEDIUM", "CWE-862", A01,
    "Sensitive Gin route without auth middleware (manual review)",
    "Auth middleware ছাড়া sensitive Gin route (manual review)",
    "Attach authentication/authorization middleware to the route or group.",
    "Route বা group-এ authentication/authorization middleware যোগ করুন।"],
  ["GIN-212", "web", "HIGH", "CWE-942", A05,
    "Gin CORS allows all origins with credentials",
    "Gin CORS সব origin ও credentials অনুমোদন করে",
    "Use AllowOrigins with an explicit allowlist when AllowCredentials is true.",
    "AllowCredentials true থাকলে স্পষ্ট allowlist সহ AllowOrigins ব্যবহার করুন।"],
  ["GIN-213", "filesystem", "HIGH", "CWE-434", A04,
    "Gin upload saved without validation / with client filename",
    "Validation ছাড়া / client filename দিয়ে Gin upload সংরক্ষণ",
    "Validate extension/MIME/size and save under a generated name outside the web root.",
    "Extension/MIME/size যাচাই করে generated নামে web root-এর বাইরে সংরক্ষণ করুন।"],
  ["GIN-214", "web", "MEDIUM", "CWE-601", A01,
    "Gin redirect to a user-supplied URL", "User-এর দেওয়া URL-এ Gin redirect",
    "Redirect only to fixed paths or allowlisted hosts.",
    "শুধু fixed পথ বা allowlist host-এ redirect করুন।"],
  ["GIN-215", "web", "LOW", "CWE-20", A04,
    "Gin binding without validation tags/checks (manual review)",
    "Validation tag/check ছাড়া Gin binding (manual review)",
    "Add binding:\"required,...\" tags or explicit validator checks after ShouldBind.",
    "Binding:\"required,...\" tag যোগ করুন অথবা ShouldBind-এর পর স্পষ্ট validator check করুন।"],
  // Echo framework
  ["ECHO-221", "authorization", "MEDIUM", "CWE-862", A01,
    "Sensitive Echo route without auth middleware (manual review)",
    "Auth middleware ছাড়া sensitive Echo route (manual review)",
    "Attach authentication/authorization middleware to the route or group.",
    "Route বা group-এ authentication/authorization middleware যোগ করুন।"],
  ["ECHO-222", "web", "HIGH", "CWE-942", A05,
    "Echo CORS wildcard origin with credentials",
    "Echo CORS wildcard origin-এর সঙ্গে credentials",
    "Use an explicit AllowOrigins allowlist when AllowCredentials is true.",
    "AllowCredentials true থাকলে স্পষ্ট AllowOrigins allowlist ব্যবহার করুন।"],
  ["ECHO-223", "filesystem", "HIGH", "CWE-434", A04,
    "Echo upload stored without validation / with client filename",
    "Validation ছাড়া / client filename দিয়ে Echo upload সংরক্ষণ",
    "Validate extension/MIME/size and store under a generated name outside the web root.",
    "Extension/MIME/size যাচাই করে generated নামে web root-এর বাইরে রাখুন।"],
  ["ECHO-224", "web", "MEDIUM", "CWE-601", A01,
    "Echo redirect to a user-supplied URL", "User-এর দেওয়া URL-এ Echo redirect",
    "Redirect only to fixed paths or allowlisted hosts.",
    "শুধু fixed পথ বা allowlist host-এ redirect করুন।"],
  ["ECHO-225", "web", "LOW", "CWE-693", A05,
    "Echo app without Secure headers middleware (observation)",
    "Secure headers middleware ছাড়া Echo app (observation)",
    "Add middleware.Secure() (and CSRF middleware for cookie-auth apps).",
    "Middleware.Secure() যোগ করুন (cookie-auth app-এ CSRF middleware-ও)।"],
  // Fiber framework
  ["FIBER-231", "authorization", "MEDIUM", "CWE-862", A01,
    "Sensitive Fiber route without auth middleware (manual review)",
    "Auth middleware ছাড়া sensitive Fiber route (manual review)",
    "Attach authentication/authorization middleware to the route or group.",
    "Route বা group-এ authentication/authorization middleware যোগ করুন।"],
  ["FIBER-232", "web", "HIGH", "CWE-942", A05,
    "Fiber CORS wildcard origin with credentials",
    "Fiber CORS wildcard origin-এর সঙ্গে credentials",
    "Use an explicit AllowOrigins allowlist when AllowCredentials is true.",
    "AllowCredentials true থাকলে স্পষ্ট AllowOrigins allowlist ব্যবহার করুন।"],
  ["FIBER-233", "web", "MEDIUM", "CWE-614", A05,
    "Fiber cookie without HTTPOnly/Secure flags",
    "HTTPOnly/Secure flag ছাড়া Fiber cookie",
    "Set HTTPOnly, Secure and SameSite on session/auth cookies.",
    "Session/auth cookie-তে HTTPOnly, Secure ও SameSite সেট করুন।"],
  ["FIBER-234", "filesystem", "HIGH", "CWE-434", A04,
    "Fiber upload saved without validation / with client filename",
    "Validation ছাড়া / client filename দিয়ে Fiber upload সংরক্ষণ",
    "Validate extension/MIME/size and save under a generated name outside the web root.",
    "Extension/MIME/size যাচাই করে generated নামে web root-এর বাইরে সংরক্ষণ করুন।"],
  ["FIBER-235", "web", "MEDIUM", "CWE-601", A01,
    "Fiber redirect to a user-supplied URL", "User-এর দেওয়া URL-এ Fiber redirect",
    "Redirect only to fixed paths or allowlisted hosts.",
    "শুধু fixed পথ বা allowlist host-এ redirect করুন।"],
  // dependency rules
  ["GO-301", "dependency", "LOW", "CWE-1104", A06,
    "Replace directive points to a local path",
    "Replace directive local পথে নির্দেশ করে",
    "Remove local-path replace directives before release; publish or vendor the module intentionally.",
    "Release-এর আগে local-path replace সরান; module ইচ্ছাকৃতভাবে publish/vendor করুন।"],
  ["GO-302", "dependency", "MEDIUM", "CWE-1104", A06,
    "go.mod requirement missing from go.sum (integrity mismatch)",
    "Go.mod requirement go.sum-এ নেই (integrity mismatch)",
    "Run go mod tidy in your own environment and commit the updated go.sum; verify module hashes.",
    "নিজের environment-এ go mod tidy চালিয়ে হালনাগাদ go.sum commit করুন; module hash যাচাই করুন।"],
  ["GO-303", "dependency", "HIGH", "CWE-1035", A06,
    "Dependency matches an imported vulnerability advisory",
    "Dependency imported vulnerability advisory-র সঙ্গে মিলেছে",
    "Upgrade to a fixed version from the advisory; re-check with govulncheck/OSV data you trust.",
    "Advisory-র fixed version-এ upgrade করুন; বিশ্বস্ত govulncheck/OSV data দিয়ে আবার যাচাই করুন।"],
  ["GO-304", "dependency", "LOW", "CWE-1104", A06,
    "Pseudo-version dependency (unreleased commit pin)",
    "Pseudo-version dependency (unreleased commit pin)",
    "Prefer a tagged release version; if a commit pin is required, document why and review it regularly.",
    "Tagged release version পছন্দ করুন; commit pin বাধ্য হলে কারণ লিখে নিয়মিত review করুন।"],
  ["GO-305", "dependency", "HIGH", "CWE-1104", A06,
    "Required version is retracted by the module author",
    "Required version module author retract করেছেন",
    "Move to a non-retracted version; retracted versions may contain serious defects.",
    "Retract হয়নি এমন version-এ যান; retracted version-এ গুরুতর ত্রুটি থাকতে পারে।"],
  ["GO-306", "dependency", "MEDIUM", "CWE-1357", A08,
    "Replace directive redirects a module to a different module (fork)",
    "Replace directive module-কে অন্য module-এ (fork) পাঠায়",
    "Review the fork's provenance and diff; prefer the upstream module or a pinned, audited fork.",
    "Fork-এর উৎস ও diff review করুন; upstream module বা pinned, audited fork পছন্দ করুন।"],
  ["GO-307", "dependency", "LOW", "CWE-1104", A06,
    "Old go directive version in go.mod (observation)",
    "Go.mod-এ পুরনো go directive version (observation)",
    "Update the go directive/toolchain to a supported Go release and re-run tests.",
    "Go directive/toolchain সমর্থিত Go release-এ হালনাগাদ করে test আবার চালান।"],
];

export const GO_RULES: GoRuleMeta[] = GO_RULE_ROWS.map(goRule);
export const GO_RULE_MAP = new Map(GO_RULES.map((r) => [r.id, r]));

export interface GoIntelEntry {
  name: string; affected: string; id: string; severity?: Severity;
  source?: string; dataset?: string; updatedAt?: string;
  deprecated?: boolean;
}
export interface GoCustomRule {
  id: string;
  /** Declarative only — matched against AST call names. No code runs. */
  sinkMethod?: string;
  stringContains?: string;
  severity?: Severity;
  message?: string;
}
export interface GoOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: GoCustomRule[];
  intelEntries?: GoIntelEntry[];
  datasetFreshness?: string;
  shouldCancel?: () => boolean;
  maxFiles?: number;
  suppressions?: { key: string; justification: string }[];
  /** exclude vendor/ by default in project scans (documented) */
  includeVendor?: boolean;
}

/* ============================ analysis helpers ============================ */
const SECRET_NAME =
  /(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|credential|signing[_-]?key|jwt[_-]?secret)/i;
const PLACEHOLDER =
  /^(example|changeme|placeholder|test|dummy|sample|your[-_ ]|xxx+|\*+|null|none|empty|redacted|put your)/i;
const SANITIZER_CALLS = new Set([
  "EscapeString", "QueryEscape", "PathEscape", "EscapeFilter",
  "Atoi", "ParseInt", "ParseUint", "ParseFloat", "Quote",
  "GenerateFromPassword", "HashPassword",
]);
interface Binding {
  tainted: boolean; src?: string; confirmed?: boolean;
  constStr?: string; dynamic?: boolean; sanitized?: boolean;
  note?: string; version: number;
}
type Env = Map<string, Binding>;
interface Summary { paramToReturn: boolean[]; returnsTainted: boolean }
interface TaintInfo { tainted: boolean; src?: string; confirmed?: boolean }
const CLEAN: TaintInfo = { tainted: false };
interface FlowStats { definitions: number; phiMerges: number; defUseEdges: number }
interface TaintCtx {
  summaries: Map<string, Summary>;
  importPaths: Map<string, string>;
  stats: FlowStats;
}

function chainOf(n: GoNode | undefined): string {
  if (!n) return "";
  if (n.kind === "name") return n.name ?? "";
  if (n.kind === "selector") {
    const base = chainOf(n.children[0]);
    return base ? `${base}.${n.name ?? ""}` : (n.name ?? "");
  }
  if (n.kind === "call" || n.kind === "index" || n.kind === "slice") {
    return chainOf(n.children[0]);
  }
  if (n.kind === "unary") return chainOf(n.children[0]);
  if (n.kind === "type") return n.name ?? "";
  return "";
}
function lastOf(chain: string): string {
  return chain.split(".").pop() ?? "";
}
function rootOf(chain: string): string {
  return chain.split(".")[0] ?? "";
}
function resolvedChain(chain: string, ctx: TaintCtx): string {
  const root = rootOf(chain);
  const path = ctx.importPaths.get(root);
  if (!path) return chain;
  return path + chain.slice(root.length);
}
function maskEvidence(line: string): string {
  let out = line;
  if (SECRET_NAME.test(out)) {
    out = out.replace(/(['"`])[^'"`]{4,}\1/g, "$1[redacted]$1");
  }
  return redact(out).slice(0, 300);
}
function isSanitizerCall(n: GoNode | undefined): boolean {
  if (!n || n.kind !== "call") return false;
  return SANITIZER_CALLS.has(lastOf(chainOf(n.children[0])));
}
function constStrOf(n: GoNode | undefined, env: Env): string | undefined {
  if (!n) return undefined;
  if (n.kind === "const" && n.extra?.constType === "str") {
    return n.value ?? "";
  }
  if (n.kind === "name") return env.get(n.name ?? "")?.constStr;
  if (n.kind === "binary" && n.extra?.op === "+") {
    const a = constStrOf(n.children[0], env);
    const b = constStrOf(n.children[1], env);
    if (a !== undefined && b !== undefined) return a + b;
  }
  if (n.kind === "call") {
    const chain = chainOf(n.children[0]);
    if (lastOf(chain) === "Sprintf") {
      const format = constStrOf(n.children[1], env);
      if (format !== undefined &&
          n.children.slice(2).every((a) =>
            constStrOf(a, env) !== undefined ||
            (a.kind === "const" && a.extra?.constType === "num"))) {
        return format;
      }
    }
    // string(const) / []byte(const) conversions keep constness
    if ((chain === "string" || chain === "[]byte") &&
        n.children[1]) {
      return constStrOf(n.children[1], env);
    }
  }
  return undefined;
}
function dynamicOf(n: GoNode | undefined, env: Env): boolean {
  if (!n) return false;
  if (constStrOf(n, env) !== undefined) return false;
  if (n.kind === "name") {
    const b = env.get(n.name ?? "");
    if (b?.sanitized) return false;
    if (["true", "false", "nil", "iota"].includes(n.name ?? "")) {
      return false;
    }
    // Unbound identifier (pasted snippet / other file): unknown
    // value, treated as dynamic for sink checks.
    return b ? !!b.dynamic : true;
  }
  if (n.kind === "binary" && n.extra?.op === "+") {
    const parts = [n.children[0], n.children[1]];
    return parts.some((part) =>
      constStrOf(part, env) === undefined &&
      !isSanitizerCall(part) &&
      !(part.kind === "name" && env.get(part.name ?? "")?.sanitized));
  }
  if (n.kind === "call") {
    const last = lastOf(chainOf(n.children[0]));
    if (["Sprintf", "Join", "Concat"].includes(last)) {
      return n.children.slice(1).some((a) =>
        constStrOf(a, env) === undefined && !isSanitizerCall(a) &&
        !(a.kind === "name" && env.get(a.name ?? "")?.sanitized) &&
        !(a.kind === "const"));
    }
  }
  return false;
}

const SOURCE_CALLS = new Set([
  "FormValue", "PostFormValue", "QueryParam", "QueryParams",
  "Param", "Params", "Query", "GetHeader", "Cookie", "FormFile",
  "MultipartForm", "GetQuery", "GetPostForm", "DefaultQuery",
  "DefaultPostForm",
]);
function taintOf(n: GoNode | undefined, env: Env, ctx: TaintCtx): TaintInfo {
  if (!n) return CLEAN;
  switch (n.kind) {
    case "const":
      return CLEAN;
    case "name": {
      const b = env.get(n.name ?? "");
      if (b?.tainted) {
        ctx.stats.defUseEdges++;
        return { tainted: true, src: b.src ?? n.name,
          confirmed: b.confirmed };
      }
      return CLEAN;
    }
    case "selector": {
      const chain = chainOf(n);
      if (chain === "os.Args") {
        return { tainted: true, confirmed: true,
          src: `os.Args (line ${n.line})` };
      }
      if (/\.(Body|Header|Form|PostForm|MultipartForm)$/.test(chain) &&
          /(^|\.)(r|req|request)$/.test(chain.split(".").slice(0, -1).join(".")) ||
          /\b(r|req|request)\.(Body|Header)$/.test(chain)) {
        return { tainted: true, confirmed: true,
          src: `${chain} (line ${n.line})` };
      }
      if (/\.(Filename)$/.test(chain)) {
        const base = taintOf(n.children[0], env, ctx);
        if (base.tainted) return base;
        return { tainted: true, confirmed: true,
          src: `uploaded filename ${chain} (line ${n.line})` };
      }
      return taintOf(n.children[0], env, ctx);
    }
    case "index": case "slice": {
      const base = taintOf(n.children[0], env, ctx);
      if (base.tainted) return base;
      for (const c of n.children.slice(1)) {
        const t = taintOf(c, env, ctx);
        if (t.tainted) return t;
      }
      return CLEAN;
    }
    case "call": {
      const chain = chainOf(n.children[0]);
      const resolved = resolvedChain(chain, ctx);
      const last = lastOf(chain);
      if (isSanitizerCall(n)) return CLEAN;
      if (SOURCE_CALLS.has(last) &&
          !/^(fmt|strings|strconv|filepath|path|url|html|template)\./.test(chain)) {
        // r.URL.Query() returns Values; .Get on it is also a source.
        // Plain map/config Get is not: require request-ish receiver
        // or known framework source names.
        const receiver = chain.split(".").slice(0, -1).join(".");
        if (["FormValue", "PostFormValue", "QueryParam", "Param",
             "Params", "FormFile", "GetQuery", "GetPostForm",
             "DefaultQuery", "DefaultPostForm"].includes(last) ||
            /(^|\.)(r|req|request|c|ctx|context)$/.test(receiver) ||
            /URL$/.test(receiver) || /Header$/.test(receiver) ||
            /Query\(\)$/.test(receiver)) {
          return { tainted: true, confirmed: true,
            src: `${chain}() (line ${n.line})` };
        }
      }
      if (last === "Get" && n.children[0].kind === "call") {
        const inner = chainOf(n.children[0].children[0]);
        if (/(Query|Header)$/.test(inner)) {
          return { tainted: true, confirmed: true,
            src: `${inner}().Get() (line ${n.line})` };
        }
      }
      if ((resolved === "io.ReadAll" || resolved === "ioutil.ReadAll" ||
           chain === "io.ReadAll" || chain === "ioutil.ReadAll") &&
          n.children[1] && /\.Body$/.test(chainOf(n.children[1]))) {
        return { tainted: true, confirmed: true,
          src: `request body (line ${n.line})` };
      }
      if (resolved === "os.Getenv" || chain === "os.Getenv" ||
          chain === "os.LookupEnv") {
        return { tainted: true, confirmed: false,
          src: `environment variable (line ${n.line})` };
      }
      if (chain === "flag.Arg" || chain === "flag.Args") {
        return { tainted: true, confirmed: true,
          src: `command-line flag (line ${n.line})` };
      }
      const summary = ctx.summaries.get(last);
      if (summary && !chain.includes(".")) {
        if (summary.returnsTainted) {
          return { tainted: true, confirmed: true,
            src: `${last}() returns source data` };
        }
        const args = n.children.slice(1);
        for (let i = 0; i < args.length; i++) {
          if (summary.paramToReturn[i]) {
            const t = taintOf(args[i], env, ctx);
            if (t.tainted) return t;
          }
        }
        return CLEAN;
      }
      // receiver taint (method on tainted value) and arg propagation
      if (n.children[0].kind === "selector") {
        const base = taintOf(n.children[0].children[0], env, ctx);
        if (base.tainted && !SOURCE_CALLS.has(last)) return base;
      }
      for (const a of n.children.slice(1)) {
        const t = taintOf(a, env, ctx);
        if (t.tainted) return t;
      }
      return CLEAN;
    }
    case "binary": {
      const op = String(n.extra?.op ?? "");
      if (["==", "!=", "<", ">", "<=", ">=", "&&", "||"]
          .includes(op)) return CLEAN;
      const a = taintOf(n.children[0], env, ctx);
      return a.tainted ? a : taintOf(n.children[1], env, ctx);
    }
    case "unary": {
      return taintOf(n.children[0], env, ctx);
    }
    case "composite": case "key-value": {
      for (const c of n.children.slice(1)) {
        const t = taintOf(c, env, ctx);
        if (t.tainted) return t;
      }
      return CLEAN;
    }
    case "type-assert":
      return taintOf(n.children[0], env, ctx);
    case "func-lit": case "func": case "type":
      return CLEAN;
    default: {
      for (const c of n.children) {
        const t = taintOf(c, env, ctx);
        if (t.tainted) return t;
      }
      return CLEAN;
    }
  }
}

function cloneEnv(env: Env): Env {
  return new Map([...env.entries()].map(([k, v]) => [k, { ...v }]));
}
function mergeEnv(target: Env, a: Env, b: Env, stats: FlowStats): void {
  const keys = new Set([...a.keys(), ...b.keys()]);
  for (const key of keys) {
    const av = a.get(key);
    const bv = b.get(key);
    if (!av || !bv) {
      const only = av ?? bv;
      if (only) target.set(key, { ...only });
      continue;
    }
    const differs = av.tainted !== bv.tainted ||
      av.constStr !== bv.constStr || av.dynamic !== bv.dynamic;
    if (differs) stats.phiMerges++;
    target.set(key, {
      tainted: av.tainted || bv.tainted,
      src: av.tainted ? av.src : bv.src,
      confirmed: av.tainted ? av.confirmed : bv.confirmed,
      constStr: av.constStr === bv.constStr ? av.constStr : undefined,
      dynamic: av.dynamic || bv.dynamic,
      sanitized: av.sanitized && bv.sanitized,
      note: av.note ?? bv.note,
      version: Math.max(av.version, bv.version) + (differs ? 1 : 0),
    });
  }
}

function goSummaries(units: GoUnit[]): Map<string, Summary> {
  const summaries = new Map<string, Summary>();
  const stats: FlowStats = { definitions: 0, phiMerges: 0, defUseEdges: 0 };
  for (const unit of units) {
    const importPaths = new Map(
      unit.imports.map((i) => [i.alias, i.path]));
    walkGo(unit.program, (fn) => {
      if (fn.kind !== "func" || !fn.name) return;
      const params = fn.children.filter((c) => c.kind === "param" &&
        !c.extra?.result);
      const env: Env = new Map();
      params.forEach((p) => {
        if (p.name) {
          env.set(p.name, { tainted: true, confirmed: false,
            src: `parameter ${p.name} (line ${p.line})`, version: 1 });
        }
      });
      const ctx: TaintCtx = { summaries, importPaths, stats };
      const paramToReturn = params.map(() => false);
      let returnsTainted = false;
      const body = fn.children.find((c) => c.kind === "block");
      if (!body) return;
      const ordered: GoNode[] = [];
      walkGo(body, (n) => {
        if (n.kind === "assign" || n.kind === "return" ||
            n.kind === "var-decl") ordered.push(n);
      });
      for (const stmt of ordered) {
        if (stmt.kind === "assign") {
          const targetCount = Number(stmt.extra?.targetCount ?? 0);
          const values = stmt.children.slice(targetCount);
          stmt.children.slice(0, targetCount).forEach((target, i) => {
            if (target.kind === "name" && target.name) {
              const value = values[Math.min(i, values.length - 1)];
              const t = value ? taintOf(value, env, ctx) : CLEAN;
              env.set(target.name, {
                tainted: t.tainted, src: t.src, confirmed: t.confirmed,
                constStr: value ? constStrOf(value, env) : undefined,
                dynamic: value ? dynamicOf(value, env) : false,
                version: (env.get(target.name)?.version ?? 0) + 1,
              });
            }
          });
        } else if (stmt.kind === "var-decl") {
          const names = (stmt.extra?.names as string[] | undefined) ?? [];
          const valueCount = Number(stmt.extra?.valueCount ?? 0);
          const values = stmt.children.slice(
            stmt.children.length - valueCount);
          names.forEach((name, i) => {
            const value = values[Math.min(i, values.length - 1)];
            if (!value) return;
            const t = taintOf(value, env, ctx);
            env.set(name, {
              tainted: t.tainted, src: t.src, confirmed: t.confirmed,
              constStr: constStrOf(value, env),
              dynamic: dynamicOf(value, env), version: 1,
            });
          });
        } else if (stmt.kind === "return") {
          for (const value of stmt.children) {
            const t = taintOf(value, env, ctx);
            if (!t.tainted) continue;
            if (t.confirmed) returnsTainted = true;
            params.forEach((p, i) => {
              if (p.name && t.src?.includes(`parameter ${p.name}`)) {
                paramToReturn[i] = true;
              }
            });
          }
        }
      }
      summaries.set(fn.name, { paramToReturn, returnsTainted });
    });
  }
  return summaries;
}

/* ============================ analyzer ============================ */
interface FuncCtx {
  node: GoNode;
  closeNames: Set<string>;
  cancelCalls: Set<string>;
  nonceFilled: Set<string>;
  hasPrefixCheck: boolean;
  hasExtCheck: boolean;
  hasAuthEvidence: boolean;
  sharedMaps: Set<string>;
}
class GoAnalyzer {
  specs: FindingSpec[] = [];
  private seen = new Set<string>();
  private lines: string[];
  private frameworks: Set<string>;
  private unit: GoUnit;
  private options: GoOptions;
  private ctx: TaintCtx;
  private text: string;
  private funcStack: FuncCtx[] = [];
  private packageMaps = new Set<string>();
  constructor(
    unit: GoUnit,
    options: GoOptions,
    summaries: Map<string, Summary>,
    text: string,
    projectFrameworks: string[] = [],
    stats: FlowStats = { definitions: 0, phiMerges: 0, defUseEdges: 0 },
  ) {
    this.unit = unit; this.options = options; this.text = text;
    this.lines = text.split(/\r?\n/);
    this.frameworks = new Set([...unit.frameworks, ...projectFrameworks]);
    this.ctx = {
      summaries,
      importPaths: new Map(unit.imports.map((i) => [i.alias, i.path])),
      stats,
    };
  }
  get stats(): FlowStats { return this.ctx.stats; }
  emit(ruleId: string, line: number, col: number,
    classification: GoClassification, confidence: number,
    taintSrc?: string, severity?: Severity): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly?.length &&
        !this.options.enabledOnly.includes(ruleId)) return;
    const meta = GO_RULE_MAP.get(ruleId);
    if (!meta) return;
    const key = `${ruleId}|${this.unit.filename}|${line}|${col}`;
    if (this.seen.has(key)) return;
    if (this.options.suppressions?.some((s) =>
      s.key === `${ruleId}|${this.unit.filename}|${line}` &&
      s.justification.trim())) return;
    this.seen.add(key);
    const evidence = maskEvidence((this.lines[line - 1] ?? "").trim());
    const flow = taintSrc
      ? ` Taint flow: ${taintSrc} -> sink line ${line}.` : "";
    const flowBn = taintSrc
      ? ` Taint flow: ${taintSrc} -> sink লাইন ${line}।` : "";
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence,
      language: "go", analyzerVersion: GO_ANALYZER_VERSION,
      referenceValue: this.unit.filename, line, column: col,
      evidence,
      explanation: goLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}; ${meta.owasp}]${flowBn}`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}; ${meta.owasp}]${flow}`),
      remediation: meta.remediation,
      verification: classification === "confirmed"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }
  private emitNode(ruleId: string, n: GoNode,
    classification: GoClassification, confidence: number,
    taintSrc?: string, severity?: Severity): void {
    this.emit(ruleId, n.line, n.col, classification, confidence,
      taintSrc, severity);
  }
  private classOf(t: TaintInfo): GoClassification {
    return t.confirmed ? "confirmed" : "potential";
  }
  private importPath(root: string): string {
    return this.ctx.importPaths.get(root) ?? "";
  }
  private funcCtx(): FuncCtx | undefined {
    return this.funcStack[this.funcStack.length - 1];
  }

  analyze(): FindingSpec[] {
    const env: Env = new Map();
    for (const decl of this.unit.program.children) {
      this.execDecl(decl, env);
    }
    this.unitLevelChecks();
    // custom declarative rules (sink method / string contains)
    for (const rule of this.options.customRules ?? []) {
      walkGo(this.unit.program, (n) => {
        if (n.kind !== "call") return;
        const chain = chainOf(n.children[0]);
        if (rule.sinkMethod && lastOf(chain) !== rule.sinkMethod) return;
        if (rule.stringContains &&
            !(this.lines[n.line - 1] ?? "").includes(rule.stringContains)) {
          return;
        }
        if (!rule.sinkMethod && !rule.stringContains) return;
        const key = `${rule.id}|${this.unit.filename}|${n.line}`;
        if (this.seen.has(key)) return;
        this.seen.add(key);
        this.specs.push({
          id: rule.id, ruleId: rule.id, category: "custom",
          severity: rule.severity ?? "MEDIUM", confidence: 60,
          language: "go", analyzerVersion: GO_ANALYZER_VERSION,
          referenceValue: this.unit.filename, line: n.line,
          column: n.col,
          evidence: maskEvidence((this.lines[n.line - 1] ?? "").trim()),
          explanation: goLs(
            rule.message ?? `Custom rule ${rule.id} matched ${chain}()`,
            rule.message ?? `Custom rule ${rule.id} matched ${chain}()`),
          remediation: goLs(
            "Custom rule-এর নির্দেশনা অনুসরণ করুন।",
            "Follow the custom rule guidance."),
          verification: "POTENTIAL", cwe: "CWE-20",
        });
      });
    }
    return this.specs;
  }

  private unitLevelChecks(): void {
    const text = this.text;
    for (const imp of this.unit.imports) {
      if (imp.path === "net/http/pprof" || imp.path === "expvar") {
        this.emit("GO-128", imp.line, 1, "potential", 70);
      }
    }
    if (/Access-Control-Allow-Origin["']?\s*,\s*"\*"/.test(text) &&
        /Access-Control-Allow-Credentials["']?\s*,\s*"true"/.test(text)) {
      const line = this.lines.findIndex((l) =>
        /Access-Control-Allow-Credentials/.test(l)) + 1;
      this.emit("HTTP-203", Math.max(1, line), 1, "confirmed", 85);
    }
    if (this.frameworks.has("Echo") &&
        /echo\.New\(\)/.test(text) &&
        !/middleware\.Secure/.test(text)) {
      const line = this.lines.findIndex((l) =>
        /echo\.New\(\)/.test(l)) + 1;
      this.emit("ECHO-225", Math.max(1, line), 1, "informational", 55);
    }
    if (this.frameworks.has("net/http") &&
        /(http\.)?(HandleFunc|Handle)\s*\(/.test(text) &&
        !/X-Content-Type-Options|SecureHeaders|secureHeaders/.test(text)) {
      const line = this.lines.findIndex((l) =>
        /(HandleFunc|Handle)\s*\(/.test(l)) + 1;
      this.emit("HTTP-202", Math.max(1, line), 1, "informational", 50);
    }
  }

  private execDecl(decl: GoNode, env: Env): void {
    switch (decl.kind) {
      case "func":
        this.execFunction(decl, env);
        return;
      case "var-group": case "const-group":
        for (const spec of decl.children) this.execVarDecl(spec, env, true);
        return;
      case "type-group":
        for (const spec of decl.children) {
          for (const c of spec.children) this.checkExpr(c, env);
        }
        return;
      case "package": case "import":
        return;
      default:
        this.execStmt(decl, env);
    }
  }

  private makeFuncCtx(fn: GoNode): FuncCtx {
    const closeNames = new Set<string>();
    const cancelCalls = new Set<string>();
    const nonceFilled = new Set<string>();
    const sharedMaps = new Set<string>(this.packageMaps);
    let hasPrefixCheck = false;
    let hasExtCheck = false;
    let hasAuthEvidence = false;
    walkGo(fn, (n) => {
      if (n.kind === "call") {
        const chain = chainOf(n.children[0]);
        const last = lastOf(chain);
        if (last === "Close") closeNames.add(rootOf(chain));
        if (/cancel/i.test(last) && !chain.includes(".")) {
          cancelCalls.add(last);
        }
        if ((last === "Read" || last === "ReadFull") &&
            n.children.slice(1).some((a) => a.kind === "name")) {
          for (const a of n.children.slice(1)) {
            if (a.kind === "name" && a.name) nonceFilled.add(a.name);
          }
        }
        if (chain === "strings.HasPrefix") hasPrefixCheck = true;
        if (chain === "filepath.Ext" ||
            /DetectContentType|Content-Type/.test(chain)) {
          hasExtCheck = true;
        }
        if (/(auth|session|jwt|token|currentUser|authorize|permission)/i
            .test(chain)) hasAuthEvidence = true;
      }
      if (n.kind === "assign" || n.kind === "var-decl") {
        const values = n.kind === "assign"
          ? n.children.slice(Number(n.extra?.targetCount ?? 0))
          : n.children.slice(n.children.length -
              Number(n.extra?.valueCount ?? 0));
        const targets = n.kind === "assign"
          ? n.children.slice(0, Number(n.extra?.targetCount ?? 0))
              .map((t) => t.name ?? "")
          : ((n.extra?.names as string[] | undefined) ?? []);
        values.forEach((value, i) => {
          const isMap = (value.kind === "call" &&
              chainOf(value.children[0]) === "make" &&
              (value.children[1]?.name ?? "").startsWith("map[")) ||
            (value.kind === "composite" &&
              String(value.extra?.typeName ?? "").startsWith("map["));
          if (isMap && targets[i]) sharedMaps.add(targets[i]);
        });
      }
    });
    const fnText = this.lines.slice(fn.line - 1,
      (fn.endLine ?? fn.line) + 1).join("\n");
    if (/(Authorization|authMiddleware|RequireAuth|IsAuthenticated|currentUser|session\.Get|jwt\.Parse)/i
        .test(fnText)) hasAuthEvidence = true;
    if (/filepath\.Ext|DetectContentType|allowedExt|Content-Type/.test(fnText)) {
      hasExtCheck = true;
    }
    if (/strings\.HasPrefix/.test(fnText)) hasPrefixCheck = true;
    return { node: fn, closeNames, cancelCalls, nonceFilled,
      hasPrefixCheck, hasExtCheck, hasAuthEvidence, sharedMaps };
  }

  private execFunction(fn: GoNode, outerEnv: Env): void {
    const env = cloneEnv(outerEnv);
    const params = fn.children.filter((c) => c.kind === "param" &&
      !c.extra?.result);
    for (const p of params) {
      if (p.name && p.name !== "_") {
        const typeName = String(p.extra?.typeName ?? "");
        const isRequest = /Request|Context/.test(typeName);
        env.set(p.name, {
          tainted: !isRequest, confirmed: false,
          src: `parameter ${p.name} (line ${p.line})`, version: 1,
        });
        this.ctx.stats.definitions++;
      }
    }
    const body = fn.children.find((c) => c.kind === "block");
    if (!body) return;
    this.funcStack.push(this.makeFuncCtx(fn));
    this.execBlock(body.children, env);
    this.funcStack.pop();
  }

  private bindValue(
    target: GoNode, value: GoNode | undefined, env: Env,
  ): void {
    if (!value) return;
    const t = taintOf(value, env, this.ctx);
    const sanitized = isSanitizerCall(value);
    let note: string | undefined;
    const valueChain = value.kind === "call"
      ? chainOf(value.children[0]) : "";
    if (valueChain === "make" &&
        (value.children[1]?.name ?? "") === "[]byte") {
      note = "zero-nonce";
    } else if ((value.kind === "call" &&
        chainOf(value.children[0]) === "make" &&
        (value.children[1]?.name ?? "").startsWith("map[")) ||
        (value.kind === "composite" &&
          String(value.extra?.typeName ?? "").startsWith("map["))) {
      note = "map";
    } else if (valueChain.endsWith("template.New") ||
        valueChain === "template.New") {
      note = "template";
    } else if (valueChain === "gob.NewDecoder") {
      note = "gob-decoder";
    } else if (valueChain === "xml.NewDecoder") {
      note = "xml-decoder";
    }
    const binding: Binding = {
      tainted: sanitized ? false : t.tainted,
      src: t.src, confirmed: t.confirmed,
      constStr: constStrOf(value, env),
      dynamic: sanitized ? false : dynamicOf(value, env),
      sanitized, note, version: 1,
    };
    if (target.kind === "name" && target.name && target.name !== "_") {
      binding.version = (env.get(target.name)?.version ?? 0) + 1;
      env.set(target.name, binding);
      this.ctx.stats.definitions++;
      if (note === "map") this.funcCtx()?.sharedMaps.add(target.name);
    } else if ((target.kind === "selector" || target.kind === "index") &&
        target.children[0].kind === "name") {
      const name = target.children[0].name ?? "";
      const cur = env.get(name);
      env.set(name, {
        tainted: (cur?.tainted ?? false) || binding.tainted,
        src: cur?.src ?? binding.src,
        confirmed: cur?.confirmed ?? binding.confirmed,
        dynamic: (cur?.dynamic ?? false) || binding.dynamic,
        note: cur?.note, version: (cur?.version ?? 0) + 1,
      });
      this.ctx.stats.definitions++;
    }
  }

  private secretCheck(
    name: string, value: GoNode | undefined, node: GoNode, env: Env,
  ): void {
    if (!value) return;
    const cs = constStrOf(value, env);
    if (cs && /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/.test(cs)) {
      this.emitNode("SRC-002", node, "confirmed", 95);
      return;
    }
    if (SECRET_NAME.test(name) && cs && cs.length >= 6 &&
        !PLACEHOLDER.test(cs)) {
      this.emitNode("SRC-001", node, "confirmed", 85);
    }
  }

  private execVarDecl(spec: GoNode, env: Env, topLevel = false): void {
    const names = (spec.extra?.names as string[] | undefined) ?? [];
    const valueCount = Number(spec.extra?.valueCount ?? 0);
    const values = spec.children.slice(spec.children.length - valueCount);
    values.forEach((value, i) => {
      this.checkExpr(value, env);
      const name = names[Math.min(i, names.length - 1)] ?? "";
      this.secretCheck(name, value, spec, env);
      const target = gnode("name", spec.line, spec.col);
      target.name = name;
      this.bindValue(target, value, env);
      if (topLevel && env.get(name)?.note === "map") {
        this.packageMaps.add(name);
      }
    });
    // typed var without value: var m map[string]int
    if (!values.length && topLevel) {
      const typeName = String(spec.extra?.typeName ?? "");
      if (typeName.startsWith("map[")) {
        for (const name of names) this.packageMaps.add(name);
      }
    }
  }

  private execBlock(stmts: GoNode[], env: Env): void {
    for (const stmt of stmts) this.execStmt(stmt, env);
  }

  private execStmt(stmt: GoNode, env: Env): void {
    switch (stmt.kind) {
      case "block":
        this.execBlock(stmt.children, env);
        return;
      case "func":
        this.execFunction(stmt, env);
        return;
      case "var-group": case "const-group":
        for (const spec of stmt.children) this.execVarDecl(spec, env);
        return;
      case "type-group":
        return;
      case "if": {
        const hasInit = !!stmt.extra?.hasInit;
        const hasElse = !!stmt.extra?.hasElse;
        let idx = 0;
        if (hasInit) this.execStmt(stmt.children[idx++], env);
        const cond = stmt.children[idx++];
        if (cond) this.checkExpr(cond, env);
        const thenBlock = stmt.children[idx++];
        const elseNode = hasElse ? stmt.children[idx] : undefined;
        const thenEnv = cloneEnv(env);
        if (thenBlock) {
          if (thenBlock.kind === "block") {
            this.execBlock(thenBlock.children, thenEnv);
          } else this.execStmt(thenBlock, thenEnv);
        }
        const elseEnv = cloneEnv(env);
        if (elseNode) this.execStmt(elseNode, elseEnv);
        mergeEnv(env, thenEnv, elseEnv, this.ctx.stats);
        return;
      }
      case "for": {
        const form = String(stmt.extra?.form ?? "");
        const body = stmt.children[stmt.children.length - 1];
        const bodyEnv = cloneEnv(env);
        if (form === "range") {
          const rangeVars =
            (stmt.extra?.rangeVars as string[] | undefined) ?? [];
          const rangeExpr = stmt.children[stmt.children.length - 2];
          if (rangeExpr) this.checkExpr(rangeExpr, env);
          const t = rangeExpr
            ? taintOf(rangeExpr, env, this.ctx) : CLEAN;
          for (const name of rangeVars) {
            if (name && name !== "_") {
              bodyEnv.set(name, {
                tainted: t.tainted, src: t.src,
                confirmed: t.confirmed, version: 1,
              });
            }
          }
          // archive entries: for _, f := range reader.File
          if (rangeExpr && /\.File$/.test(chainOf(rangeExpr))) {
            for (const name of rangeVars) {
              const cur = bodyEnv.get(name);
              if (cur) cur.note = "archive-entry";
            }
          }
        } else {
          for (const child of stmt.children.slice(0, -1)) {
            this.execStmt(child, bodyEnv);
          }
        }
        if (body?.kind === "block") {
          this.execBlock(body.children, bodyEnv);
        }
        mergeEnv(env, env, bodyEnv, this.ctx.stats);
        return;
      }
      case "switch": case "select": {
        const caseEnvs: Env[] = [];
        for (const child of stmt.children) {
          if (child.kind === "case" || child.kind === "default") {
            const caseEnv = cloneEnv(env);
            const exprCount = Number(child.extra?.exprCount ?? 0);
            child.children.forEach((c, i) => {
              if (child.extra?.comm && i === 0) {
                this.execStmt(c, caseEnv);
              } else if (i < exprCount) {
                this.checkExpr(c, caseEnv);
              } else {
                this.execStmt(c, caseEnv);
              }
            });
            caseEnvs.push(caseEnv);
          } else {
            this.execStmt(child, env);
          }
        }
        for (const caseEnv of caseEnvs) {
          mergeEnv(env, env, caseEnv, this.ctx.stats);
        }
        return;
      }
      case "go": case "defer": {
        const expr = stmt.children[0];
        if (!expr) return;
        if (stmt.kind === "go") this.sharedMapCheck(expr, stmt);
        if (expr.kind === "call" &&
            expr.children[0].kind === "func-lit") {
          const fn = expr.children[0];
          for (const arg of expr.children.slice(1)) {
            this.checkExpr(arg, env);
          }
          this.execFunction(fn, env);
        } else {
          this.checkExpr(expr, env);
        }
        return;
      }
      case "return":
        for (const value of stmt.children) this.checkExpr(value, env);
        return;
      case "assign":
        this.execAssign(stmt, env);
        return;
      case "label":
        if (stmt.children[0]) this.execStmt(stmt.children[0], env);
        return;
      case "send":
        for (const c of stmt.children) this.checkExpr(c, env);
        return;
      default:
        this.checkExpr(stmt, env);
    }
  }

  private sharedMapCheck(expr: GoNode, stmt: GoNode): void {
    const fctx = this.funcCtx();
    if (!fctx || !fctx.sharedMaps.size) return;
    if (/sync\.Mutex|sync\.RWMutex|\.Lock\(\)|\.RLock\(\)/.test(this.text)) {
      return;
    }
    let mutated = "";
    walkGo(expr, (n) => {
      if (n.kind === "assign") {
        const targetCount = Number(n.extra?.targetCount ?? 0);
        for (const target of n.children.slice(0, targetCount)) {
          if (target.kind === "index" &&
              target.children[0].kind === "name" &&
              fctx.sharedMaps.has(target.children[0].name ?? "")) {
            mutated = target.children[0].name ?? "";
          }
        }
      }
      if (n.kind === "call") {
        const chain = chainOf(n.children[0]);
        if (["append", "delete"].includes(lastOf(chain)) &&
            n.children[1]?.kind === "name" &&
            fctx.sharedMaps.has(n.children[1].name ?? "")) {
          mutated = n.children[1].name ?? "";
        }
      }
    });
    if (mutated) {
      this.emitNode("GO-121", stmt, "potential", 55);
    }
  }

  private execAssign(stmt: GoNode, env: Env): void {
    const targetCount = Number(stmt.extra?.targetCount ?? 0);
    const op = String(stmt.extra?.op ?? "=");
    const targets = stmt.children.slice(0, targetCount);
    const values = stmt.children.slice(targetCount);
    for (const value of values) this.checkExpr(value, env);
    for (const target of targets) {
      if (target.kind === "selector" || target.kind === "index") {
        this.checkExpr(target, env);
        // xml decoder Strict=false
        if (target.kind === "selector" && target.name === "Strict" &&
            values[0]?.kind === "name" && values[0].name === "false") {
          const baseName = target.children[0].name ?? "";
          if (env.get(baseName)?.note === "xml-decoder" ||
              /decoder/i.test(baseName)) {
            this.emitNode("GO-127", stmt, "potential", 60);
          }
        }
        // secret struct field assignment
        if (target.kind === "selector" && target.name) {
          this.secretCheck(target.name, values[0], stmt, env);
        }
      }
    }
    // resource leak + cancel + math/rand token context
    const fctx = this.funcCtx();
    values.forEach((value, i) => {
      const target = targets[Math.min(i, targets.length - 1)];
      if (!target || value.kind !== "call") return;
      const chain = chainOf(value.children[0]);
      const resolved = resolvedChain(chain, this.ctx);
      const last = lastOf(chain);
      const targetName = target.kind === "name" ? target.name ?? "" : "";
      const isResource =
        ["http.Get", "http.Post", "http.Head"].includes(chain) ||
        resolved.startsWith("net/http.") &&
          ["Get", "Post", "Head"].includes(last) ||
        ["os.Open", "os.Create", "os.OpenFile"].includes(chain) ||
        (last === "Query" || last === "QueryContext") &&
          /(^|\.)(db|tx|conn|database)$/i.test(
            chain.split(".").slice(0, -1).join("."));
      if (isResource && targetName && targetName !== "_" &&
          fctx && !fctx.closeNames.has(targetName) &&
          !fctx.closeNames.has("Body")) {
        // resp.Body.Close() closes via root resp
        this.emitNode("GO-123", stmt, "potential", 60);
      }
      if (["context.WithCancel", "context.WithTimeout",
           "context.WithDeadline"].includes(chain) ||
          resolved.startsWith("context.With")) {
        const cancelTarget = targets[1];
        const cancelName = cancelTarget?.kind === "name"
          ? cancelTarget.name ?? "" : "";
        if (i === 0 && fctx &&
            (!cancelName || cancelName === "_" ||
             !fctx.cancelCalls.has(cancelName))) {
          this.emitNode("GO-122", stmt, "potential", 60);
        }
      }
      const randPath = this.importPath(rootOf(chain));
      if ((randPath === "math/rand" || randPath === "math/rand/v2" ||
           (!randPath && rootOf(chain) === "rand" &&
            !this.unit.imports.some((imp) =>
              imp.path === "crypto/rand"))) &&
          ["Intn", "Int", "Int31", "Int63", "Float64", "Read",
           "Uint32", "Uint64", "Perm", "Shuffle"].includes(last) &&
          SECRET_NAME.test(targetName) ||
          (randPath.startsWith("math/rand") &&
           /(token|otp|password|secret|session)/i.test(targetName))) {
        this.emitNode("SRC-092", stmt, "potential", 70);
      }
    });
    targets.forEach((target, i) => {
      const value = values[Math.min(i, values.length - 1)];
      if (op !== "=" && op !== ":=" && target.kind === "name" &&
          target.name) {
        // compound assign keeps prior taint
        const prior = env.get(target.name);
        this.bindValue(target, value, env);
        const now = env.get(target.name);
        if (prior?.tainted && now && !now.tainted) {
          now.tainted = true; now.src = prior.src;
          now.confirmed = prior.confirmed;
        }
      } else {
        this.bindValue(target, value, env);
      }
      if (target.kind === "name" && target.name) {
        this.secretCheck(target.name, value, stmt, env);
      }
    });
  }

  /* ---------- expression checks ---------- */
  private checkExpr(n: GoNode | undefined, env: Env): void {
    if (!n) return;
    switch (n.kind) {
      case "call":
        this.checkCall(n, env);
        // recurse into callee receiver + args for nested sinks,
        // but not into a func literal callee twice
        if (n.children[0].kind === "selector") {
          this.checkExpr(n.children[0].children[0], env);
        }
        for (const arg of n.children.slice(1)) this.checkExpr(arg, env);
        return;
      case "composite":
        this.checkComposite(n, env);
        for (const c of n.children.slice(1)) this.checkExpr(c, env);
        return;
      case "func-lit":
        this.execFunction(n, env);
        return;
      case "binary": {
        const op = String(n.extra?.op ?? "");
        if (op === "==" || op === "!=") this.tokenCompareCheck(n, env);
        this.checkExpr(n.children[0], env);
        this.checkExpr(n.children[1], env);
        return;
      }
      case "assign":
        this.execAssign(n, env);
        return;
      default:
        for (const c of n.children) this.checkExpr(c, env);
    }
  }

  private tokenCompareCheck(n: GoNode, env: Env): void {
    const [a, b] = n.children;
    const nameOf = (x: GoNode | undefined): string =>
      x?.kind === "name" ? x.name ?? "" :
      x?.kind === "selector" ? x.name ?? "" : "";
    const secretSide = [a, b].find((x) =>
      /(token|secret|api[_-]?key|password|passwd|auth[_-]?key)/i
        .test(nameOf(x)));
    const other = secretSide === a ? b : a;
    if (secretSide && other && constStrOf(other, env) === undefined &&
        other.kind !== "const") {
      this.emitNode("GO-114", n, "potential", 55);
    }
  }

  private fieldsOf(n: GoNode): Map<string, GoNode> {
    const fields = new Map<string, GoNode>();
    for (const elem of n.children.slice(1)) {
      if (elem.kind === "key-value") {
        const key = String(elem.extra?.key ?? "");
        if (key && elem.children[1]) fields.set(key, elem.children[1]);
      }
    }
    return fields;
  }
  private isTrue(n: GoNode | undefined): boolean {
    return n?.kind === "name" && n.name === "true";
  }
  private isFalse(n: GoNode | undefined): boolean {
    return n?.kind === "name" && n.name === "false";
  }

  private checkComposite(n: GoNode, env: Env): void {
    const typeName = String(n.extra?.typeName ?? "");
    const fields = this.fieldsOf(n);
    // secret fields with constant values
    for (const [key, value] of fields) {
      this.secretCheck(key, value, n, env);
    }
    if (/(^|\.)Config$/.test(typeName) &&
        (typeName.startsWith("tls.") ||
         this.importPath(rootOf(typeName)) === "crypto/tls")) {
      if (this.isTrue(fields.get("InsecureSkipVerify"))) {
        this.emitNode("SRC-034", n, "confirmed", 90);
      }
      const minVersion = fields.get("MinVersion");
      if (minVersion && /Version(SSL30|TLS10|TLS11)$/
          .test(chainOf(minVersion))) {
        this.emitNode("GO-108", n, "confirmed", 85);
      }
      const suites = fields.get("CipherSuites");
      if (suites && /RC4|DES|3DES/i.test(
          this.lines.slice(n.line - 1, n.line + 6).join("\n"))) {
        this.emitNode("GO-108", n, "potential", 70);
      }
    }
    if (typeName === "http.Server" || typeName === "Server" &&
        this.frameworks.has("net/http")) {
      if (!fields.has("ReadHeaderTimeout") &&
          !fields.has("ReadTimeout")) {
        this.emitNode("GO-129", n, "informational", 55);
      }
    }
    if (typeName === "http.Cookie" || typeName === "fiber.Cookie" ||
        /(^|\.)Cookie$/.test(typeName)) {
      const httpOnly = fields.get("HttpOnly") ?? fields.get("HTTPOnly");
      const secure = fields.get("Secure");
      if (!this.isTrue(httpOnly) || !this.isTrue(secure)) {
        const rule = typeName.startsWith("fiber.") ||
            (this.frameworks.has("Fiber") && typeName === "Cookie")
          ? "FIBER-233" : "GO-112";
        this.emitNode(rule, n, "potential", 65);
      }
    }
    // CORS configs
    const allowAll = this.isTrue(fields.get("AllowAllOrigins"));
    const origins = fields.get("AllowOrigins") ??
      fields.get("AllowedOrigins");
    const wildcardOrigin = !!origins &&
      ((origins.kind === "const" && origins.value === "*") ||
       origins.children.slice(1).some((e) =>
        (e.kind === "const" && e.value === "*") ||
        (e.kind === "key-value" && e.children[1]?.value === "*")));
    const credentials = this.isTrue(fields.get("AllowCredentials"));
    if (credentials && (allowAll || wildcardOrigin)) {
      let rule = "GO-110";
      if (fields.has("AllowedOrigins")) rule = "GO-110";
      else if (this.frameworks.has("Gin")) rule = "GIN-212";
      else if (this.frameworks.has("Echo")) rule = "ECHO-222";
      else if (this.frameworks.has("Fiber")) rule = "FIBER-232";
      this.emitNode(rule, n, "confirmed", 85);
    }
    void env;
  }

  private routeCheck(n: GoNode, env: Env, chain: string): boolean {
    const last = lastOf(chain);
    const routeMethods = ["GET", "POST", "PUT", "DELETE", "PATCH",
      "HEAD", "OPTIONS", "Handle", "HandleFunc", "Any", "All",
      "Get", "Post", "Put", "Delete", "Patch"];
    if (!routeMethods.includes(last)) return false;
    const args = n.children.slice(1);
    const path = constStrOf(args[0], env) ?? "";
    if (!path.startsWith("/")) return false;
    const sensitive =
      /(admin|delete|settings|dashboard|private|account|users|internal)/i
        .test(path);
    if (!sensitive) return true;
    const argsText = args.slice(1).map((a) =>
      this.lines.slice(a.line - 1, (a.endLine ?? a.line)).join("\n") +
      chainOf(a.kind === "call" ? a.children[0] : a)).join("\n");
    const fileAuth = /(Use|Group)\s*\([^)]*(auth|Auth|JWT|jwt|RequireAuth|middleware\.BasicAuth|middleware\.JWT)/.test(this.text) ||
      /authMiddleware|RequireAuth|AuthRequired/.test(argsText);
    const handlerAuth = this.funcCtx()?.hasAuthEvidence &&
      /func\s*\(/.test(argsText);
    if (fileAuth || handlerAuth ||
        /(auth|Auth|JWT|jwt|session|authorize|permission)/i.test(argsText)) {
      return true;
    }
    if (!this.frameworks.size) return true;
    let rule = "HTTP-201";
    if (last === "Handle" || last === "HandleFunc") rule = "HTTP-201";
    else if (this.frameworks.has("Gin")) rule = "GIN-211";
    else if (this.frameworks.has("Echo")) rule = "ECHO-221";
    else if (this.frameworks.has("Fiber")) rule = "FIBER-231";
    this.emitNode(rule, n, "potential", 50);
    return true;
  }

  private checkCall(n: GoNode, env: Env): void {
    const callee = n.children[0];
    const chain = chainOf(callee);
    const resolved = resolvedChain(chain, this.ctx);
    const last = lastOf(chain);
    const args = n.children.slice(1);
    const argTaint = (i: number) =>
      args[i] ? taintOf(args[i], env, this.ctx) : CLEAN;
    const argConst = (i: number) =>
      args[i] ? constStrOf(args[i], env) : undefined;
    const argDynamic = (i: number) =>
      args[i] ? dynamicOf(args[i], env) : false;
    const fctx = this.funcCtx();

    if (this.routeCheck(n, env, chain)) return;

    // secret material in any string argument
    for (const arg of args) {
      const cs = constStrOf(arg, env);
      if (cs && /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(cs)) {
        this.emitNode("SRC-002", n, "confirmed", 95);
      }
    }

    // weak hash / cipher constructors
    if (["md5.Sum", "md5.New", "sha1.Sum", "sha1.New"].includes(chain) ||
        /crypto\/(md5|sha1)\.(Sum|New)$/.test(resolved)) {
      this.emitNode("SRC-013", n, "potential", 75);
      return;
    }
    if (["des.NewCipher", "des.NewTripleDESCipher",
         "rc4.NewCipher"].includes(chain) ||
        /crypto\/(des|rc4)\./.test(resolved)) {
      this.emitNode("GO-117", n, "potential", 80);
      return;
    }
    if (chain === "aes.NewCipher" || resolved === "crypto/aes.NewCipher") {
      const keyConst = argConst(0);
      if (keyConst !== undefined && keyConst.length >= 8 &&
          !PLACEHOLDER.test(keyConst)) {
        this.emitNode("GO-115", n, "confirmed", 85);
      }
      return;
    }
    if (last === "Seal" && args.length >= 2) {
      const nonce = args[1];
      const nonceConst = constStrOf(nonce, env);
      const nonceName = nonce.kind === "name" ? nonce.name ?? "" : "";
      const zeroNonce = nonceName &&
        env.get(nonceName)?.note === "zero-nonce" &&
        !(fctx?.nonceFilled.has(nonceName));
      if ((nonceConst !== undefined && nonceConst.length >= 8) ||
          zeroNonce) {
        this.emitNode("GO-116", n, "potential", 75);
      }
      return;
    }
    if (last === "GenerateFromPassword" &&
        /bcrypt/.test(chain + resolved)) {
      const cost = args[1];
      if (cost?.kind === "const" &&
          Number(cost.value) > 0 && Number(cost.value) < 10) {
        this.emitNode("GO-113", n, "potential", 70);
      }
      return;
    }
    // template.HTML cast of untrusted data
    if (chain === "template.HTML" || resolved === "html/template.HTML") {
      const t = argTaint(0);
      if (t.tainted || argDynamic(0)) {
        this.emitNode("SRC-093", n, this.classOf(t), 80, t.src);
      }
      return;
    }
    // text/template Execute (no autoescaping) into a response
    if (last === "Execute" || last === "ExecuteTemplate") {
      const receiverName = callee.kind === "selector"
        ? rootOf(chain) : "";
      const receiverNote = env.get(receiverName)?.note;
      const textTemplate = this.unit.imports.some((i) =>
        i.path === "text/template" && i.alias === "template");
      if (textTemplate) {
        this.emitNode("SRC-093", n, "potential", 65);
      }
      void receiverNote;
      return;
    }
    if (last === "Parse" && args.length >= 1) {
      const receiverName = callee.kind === "selector"
        ? rootOf(chain) : "";
      const isTemplate = /template/.test(chain) ||
        env.get(receiverName)?.note === "template" ||
        this.unit.imports.some((i) =>
          /(text|html)\/template$/.test(i.path));
      const t = argTaint(0);
      if (isTemplate && (t.tainted ||
          (argDynamic(0) && argConst(0) === undefined))) {
        this.emitNode("GO-103", n, this.classOf(t), 75, t.src);
      }
      return;
    }
    // SQL sinks
    if (["Query", "QueryRow", "Exec", "Prepare", "QueryContext",
         "ExecContext", "QueryRowContext", "MustExec", "NamedExec",
         "Select", "Get"].includes(last) &&
        args.length >= 1 &&
        (argDynamic(0) || argTaint(0).tainted) &&
        !/xpath/i.test(chain)) {
      const queryConst = argConst(0);
      const looksSql = queryConst === undefined ||
        /\b(SELECT|INSERT|UPDATE|DELETE|WHERE|FROM)\b/i.test(queryConst) ||
        argDynamic(0);
      // receiver must look like a DB handle, or query text is SQL
      const receiver = chain.split(".").slice(0, -1).join(".");
      const strongSql = !["Get", "Select"].includes(last);
      if (looksSql &&
          (/(^|\.)(db|tx|conn|database|sqlDB|store|repo)$/i.test(receiver) ||
           (queryConst !== undefined &&
            /\b(SELECT|INSERT|UPDATE|DELETE)\b/i.test(queryConst)) ||
           (strongSql && argTaint(0).tainted &&
            !/^(http|c|ctx|context|header|values|query)$/i
              .test(rootOf(chain))))) {
        const t = argTaint(0);
        this.emitNode("SRC-090", n,
          t.tainted ? this.classOf(t) : "potential",
          t.tainted ? 85 : 65, t.src);
        return;
      }
    }
    // LDAP / XPath
    if (last === "NewSearchRequest" && /ldap/i.test(chain + resolved)) {
      const filterArg = args.find((a) =>
        dynamicOf(a, env) || taintOf(a, env, this.ctx).tainted);
      if (filterArg && /\(uid=|\(cn=|\(mail=/.test(
          this.lines[n.line - 1] ?? "")) {
        const t = taintOf(filterArg, env, this.ctx);
        this.emitNode("GO-101", n, this.classOf(t), 80, t.src);
        return;
      }
    }
    if (last === "Search" && args.length >= 2 &&
        (/ldap/i.test(chain + resolved) ||
         /^\(/.test(argConst(1) ?? "") || argDynamic(1))) {
      const t = argTaint(1);
      if (t.tainted || argDynamic(1)) {
        if (/ldap/i.test(chain + resolved) ||
            /\(uid=|\(cn=|\(mail=/.test(
              this.lines[n.line - 1] ?? "")) {
          this.emitNode("GO-101", n, this.classOf(t), 80, t.src);
          return;
        }
      }
    }
    if ((/xpath/i.test(chain + resolved)) &&
        ["Query", "Compile", "Find", "FindOne"].includes(last)) {
      const qi = args.length >= 2 ? 1 : 0;
      const t = argTaint(qi);
      if (t.tainted || argDynamic(qi)) {
        this.emitNode("GO-102", n, this.classOf(t), 80, t.src);
        return;
      }
    }
    // command execution
    if (chain === "exec.Command" || chain === "exec.CommandContext" ||
        resolved === "os/exec.Command" ||
        resolved === "os/exec.CommandContext" ||
        chain === "syscall.Exec") {
      const cmdIndex = chain === "exec.CommandContext" ||
        resolved.endsWith("CommandContext") ? 1 : 0;
      const program = argConst(cmdIndex);
      const programTaint = argTaint(cmdIndex);
      const shellFlag = argConst(cmdIndex + 1);
      const shellArgTaint = argTaint(cmdIndex + 2);
      if (program && ["sh", "bash", "cmd", "/bin/sh", "/bin/bash"]
            .includes(program) &&
          (shellFlag === "-c" || shellFlag === "/C") &&
          (shellArgTaint.tainted || argDynamic(cmdIndex + 2))) {
        this.emitNode("SRC-091", n, this.classOf(shellArgTaint), 90,
          shellArgTaint.src);
      } else if (programTaint.tainted ||
          (program === undefined && argDynamic(cmdIndex))) {
        this.emitNode("SRC-091", n, this.classOf(programTaint), 80,
          programTaint.src);
      }
      return;
    }
    // SSRF / cleartext HTTP / redirect / header / log
    if (["http.Get", "http.Post", "http.Head", "http.PostForm"]
          .includes(chain) ||
        (["Get", "Post", "Head"].includes(last) &&
         /(client|httpClient)$/i.test(rootOf(chain)))) {
      const t = argTaint(0);
      const urlConst = argConst(0);
      if (t.tainted) {
        this.emitNode("GO-106", n, this.classOf(t), 80, t.src);
      } else if (urlConst?.startsWith("http://")) {
        this.emitNode("GO-107", n, "potential", 70);
      }
      return;
    }
    if (chain === "http.NewRequest" ||
        chain === "http.NewRequestWithContext") {
      const urlIndex = chain.endsWith("WithContext") ? 2 : 1;
      const t = argTaint(urlIndex);
      const urlConst = argConst(urlIndex);
      if (t.tainted) {
        this.emitNode("GO-106", n, this.classOf(t), 75, t.src);
      } else if (urlConst?.startsWith("http://")) {
        this.emitNode("GO-107", n, "potential", 70);
      }
      return;
    }
    if (last === "Do" && args.length >= 1 && argTaint(0).tainted &&
        /(client|httpClient)$/i.test(rootOf(chain))) {
      const t = argTaint(0);
      this.emitNode("GO-106", n, this.classOf(t), 75, t.src);
      return;
    }
    if (chain === "http.Redirect" && args.length >= 3) {
      const t = argTaint(2);
      if (t.tainted) {
        this.emitNode("GO-109", n, this.classOf(t), 80, t.src);
      }
      return;
    }
    if (last === "Redirect" && args.length >= 1 &&
        callee.kind === "selector") {
      // framework c.Redirect(code, url) / c.Redirect(url)
      const urlArg = args.length >= 2 ? args[1] : args[0];
      const t = taintOf(urlArg, env, this.ctx);
      if (t.tainted) {
        let rule = "GO-109";
        if (this.frameworks.has("Gin")) rule = "GIN-214";
        else if (this.frameworks.has("Echo")) rule = "ECHO-224";
        else if (this.frameworks.has("Fiber")) rule = "FIBER-235";
        this.emitNode(rule, n, this.classOf(t), 80, t.src);
      }
      return;
    }
    if (((last === "Set" || last === "Add") &&
        /Header$/.test(chain.split(".").slice(0, -1).join("."))) ||
        (last === "Header" && args.length >= 2 &&
         callee.kind === "selector")) {
      const valueIndex = last === "Header" ? 1 : 1;
      const t = argTaint(valueIndex);
      const headerName = argConst(0) ?? "";
      if (t.tainted && !/Access-Control/.test(headerName)) {
        this.emitNode("GO-104", n, this.classOf(t), 70, t.src);
      }
      return;
    }
    if ((rootOf(chain) === "log" || rootOf(chain) === "slog" ||
         /logger$/i.test(rootOf(chain))) &&
        ["Print", "Printf", "Println", "Fatal", "Fatalf", "Panic",
         "Panicf", "Info", "Warn", "Error", "Debug"].includes(last)) {
      for (let i = 0; i < args.length; i++) {
        const t = argTaint(i);
        if (t.tainted && t.confirmed) {
          this.emitNode("GO-105", n, "potential", 50, t.src);
          break;
        }
      }
      return;
    }
    // JWT
    if (last === "ParseUnverified" && /jwt/i.test(chain + resolved)) {
      this.emitNode("GO-111", n, "confirmed", 90);
      return;
    }
    if ((last === "Parse" || last === "ParseWithClaims") &&
        /jwt/i.test(chain + resolved)) {
      const keyfunc = args.find((a) => a.kind === "func-lit");
      const lineText = this.lines.slice(n.line - 1,
        (keyfunc?.endLine ?? n.line) + 1).join("\n");
      const algNone = args.some((a) => argConst(args.indexOf(a)) === "none");
      if (algNone || (keyfunc && !/SigningMethod/.test(lineText))) {
        this.emitNode("GO-111", n, "potential", 65);
      }
      return;
    }
    // uploads (framework) before generic path sink
    if (last === "SaveUploadedFile" && args.length >= 2) {
      const t = argTaint(1);
      if (t.tainted || !fctx?.hasExtCheck) {
        this.emitNode("GIN-213", n,
          t.tainted ? this.classOf(t) : "potential", 70, t.src);
      }
      return;
    }
    if (last === "SaveFile" && args.length >= 2 &&
        this.frameworks.has("Fiber")) {
      const t = argTaint(1);
      if (t.tainted || !fctx?.hasExtCheck) {
        this.emitNode("FIBER-234", n,
          t.tainted ? this.classOf(t) : "potential", 70, t.src);
      }
      return;
    }
    if (["ShouldBindJSON", "ShouldBind", "BindJSON", "ShouldBindQuery"]
          .includes(last) && this.frameworks.has("Gin")) {
      if (!/binding:/.test(this.text) &&
          !/validator|Validate\(/.test(this.text)) {
        this.emitNode("GIN-215", n, "potential", 50);
      }
      return;
    }
    // file path sinks + permissions + temp + archive
    const pathSinks: Record<string, number> = {
      "os.Open": 0, "os.OpenFile": 0, "os.ReadFile": 0,
      "os.WriteFile": 0, "os.Create": 0, "os.Remove": 0,
      "os.ReadDir": 0, "ioutil.ReadFile": 0, "ioutil.WriteFile": 0,
      "http.ServeFile": 2,
    };
    if (chain in pathSinks) {
      const pathIndex = pathSinks[chain];
      const t = argTaint(pathIndex);
      const pathConst = argConst(pathIndex);
      const isUploadName = args[pathIndex] &&
        /\.Filename$/.test(chainOf(args[pathIndex])) ||
        (args[pathIndex] && JSON.stringify(args[pathIndex])
          .includes('"Filename"'));
      if (isUploadName && !fctx?.hasExtCheck &&
          (this.frameworks.has("Echo") ||
           this.frameworks.has("net/http"))) {
        this.emitNode(
          this.frameworks.has("Echo") ? "ECHO-223" : "HTTP-204",
          n, "potential", 70, t.src);
      } else if (t.tainted &&
          !(fctx?.hasPrefixCheck &&
            args[pathIndex]?.kind === "name" &&
            env.get(args[pathIndex].name ?? "")?.sanitized !== true &&
            /filepath\.Clean/.test(this.text))) {
        // Clean+prefix check in the same function sanitizes the
        // cleaned variable; taintOf already treats Clean as
        // propagation, so require both evidences to suppress.
        const cleanedVar = args[pathIndex]?.kind === "name" &&
          /filepath\.Clean/.test(this.text);
        if (!(fctx?.hasPrefixCheck && cleanedVar)) {
          this.emitNode("SRC-094", n, this.classOf(t), 80, t.src);
        }
      }
      if ((chain === "os.Create" || chain === "os.OpenFile") &&
          ((pathConst?.startsWith("/tmp/") && argDynamic(pathIndex)) ||
           (argDynamic(pathIndex) &&
            /\/tmp\//.test(this.lines[n.line - 1] ?? "")))) {
        this.emitNode("GO-119", n, "potential", 65);
      }
      const permIndex = chain === "os.WriteFile" ||
          chain === "ioutil.WriteFile" ? 2
        : chain === "os.OpenFile" ? 3 : -1;
      if (permIndex >= 0) this.permCheck(n, args[permIndex]);
      return;
    }
    if (["os.Mkdir", "os.MkdirAll", "os.Chmod"].includes(chain)) {
      this.permCheck(n, args[1]);
      const t = argTaint(0);
      if (t.tainted && chain !== "os.Chmod") {
        this.emitNode("SRC-094", n, this.classOf(t), 70, t.src);
      }
      return;
    }
    if (chain === "filepath.Join" && args.length >= 2) {
      const entryArg = args.find((a) =>
        /\.Name$/.test(chainOf(a)) ||
        (a.kind === "name" &&
          env.get(a.name ?? "")?.note === "archive-entry"));
      const hasEntryName = args.some((a) =>
        JSON.stringify(a).includes('"Name"') &&
        a.kind === "selector");
      if ((entryArg || hasEntryName) && !fctx?.hasPrefixCheck) {
        this.emitNode("GO-120", n, "potential", 70);
      }
      return;
    }
    // deserialization
    if (last === "Decode" && callee.kind === "selector") {
      const receiverName = rootOf(chain);
      if (env.get(receiverName)?.note === "gob-decoder" ||
          /gob\.NewDecoder/.test(this.lines[n.line - 1] ?? "")) {
        this.emitNode("SRC-095", n, "potential", 70);
      }
      return;
    }
    if (chain === "xml.Unmarshal" || resolved === "encoding/xml.Unmarshal") {
      const t = argTaint(0);
      if (t.tainted) {
        this.emitNode("SRC-095", n, this.classOf(t), 70, t.src);
      }
      return;
    }
    // reflection / plugin / unsafe
    if (last === "MethodByName" && args.length >= 1) {
      const t = argTaint(0);
      if (t.tainted || argDynamic(0)) {
        this.emitNode("GO-125", n, this.classOf(t), 80, t.src);
      }
      return;
    }
    if (chain === "plugin.Open" || resolved === "plugin.Open") {
      const t = argTaint(0);
      if (t.tainted || argDynamic(0)) {
        this.emitNode("GO-126", n, this.classOf(t), 80, t.src);
      }
      return;
    }
    if (chain === "unsafe.Pointer" || resolved === "unsafe.Pointer") {
      const arg = args[0];
      const arithmetic = arg && (arg.kind === "binary" ||
        (arg.kind === "call" && chainOf(arg.children[0]) === "uintptr" &&
         arg.children[1]?.kind === "binary"));
      if (arithmetic) {
        this.emitNode("GO-124", n, "potential", 55);
      }
      return;
    }
    // request body size limit
    if ((chain === "io.ReadAll" || chain === "ioutil.ReadAll") &&
        args[0] && /\.Body$/.test(chainOf(args[0]))) {
      if (!/MaxBytesReader|LimitReader/.test(this.text)) {
        this.emitNode("GO-130", n, "potential", 55);
      }
      return;
    }
    // math/rand direct return/argument token context is handled in
    // assign; import presence alone is never a finding.
  }

  private permCheck(n: GoNode, perm: GoNode | undefined): void {
    if (!perm || perm.kind !== "const") return;
    const raw = (perm.value ?? "").replace(/_/g, "");
    let value = NaN;
    if (/^0o[0-7]+$/i.test(raw)) value = parseInt(raw.slice(2), 8);
    else if (/^0[0-7]+$/.test(raw)) value = parseInt(raw, 8);
    else if (/^\d+$/.test(raw)) value = parseInt(raw, 10);
    if (!Number.isNaN(value) && (value & 0o002) !== 0) {
      this.emitNode("GO-118", n, "potential", 75);
    }
  }
}

/* ============================ main entry ============================ */
export interface GoFileInput { name: string; text: string }

export function analyzeGoSpecs(
  files: GoFileInput[], options: GoOptions = {},
): { specs: FindingSpec[]; units: GoUnit[]; frameworks: string[];
     stats: FlowStats } {
  const units = files.map((f) => parseGo(f.text, f.name));
  const frameworks = [...new Set(units.flatMap((u) => u.frameworks))];
  const summaries = goSummaries(units);
  const stats: FlowStats = { definitions: 0, phiMerges: 0, defUseEdges: 0 };
  const specs: FindingSpec[] = [];
  units.forEach((unit, i) => {
    if (options.shouldCancel?.()) return;
    const analyzer = new GoAnalyzer(
      unit, options, summaries, files[i].text, frameworks, stats);
    specs.push(...analyzer.analyze());
    unit.dataflow = { ...stats };
  });
  // cross-file shared secret (value never included in evidence)
  const secretOwners = new Map<string, Set<string>>();
  for (const f of files) {
    for (const m of f.text.matchAll(
      /\b(?:password|secret|api[_-]?key|token)\b\s*[:=]\s*"([^"]{8,})"/gi)) {
      if (!secretOwners.has(m[1])) secretOwners.set(m[1], new Set());
      secretOwners.get(m[1])!.add(f.name);
    }
  }
  for (const owners of secretOwners.values()) {
    if (owners.size > 1) {
      const list = [...owners];
      specs.push({
        id: "SRC-XFILE", ruleId: "SRC-XFILE", category: "cross-file",
        severity: "HIGH", confidence: 85, language: "go",
        analyzerVersion: GO_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: goLs(
          "একাধিক Go ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple Go files."),
        remediation: goLs(
          "Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units, frameworks, stats };
}

export function analyzeGo(
  code: string, filename = "input.go", options: GoOptions = {},
): AnalysisResult {
  const { specs, units, frameworks, stats } = analyzeGoSpecs(
    [{ name: filename, text: code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename }, specs, {
    language: "go",
    method: "Go lexer + recursive-descent/Pratt AST + flow-sensitive data-flow (SSA-like versioned definitions + phi-like merges, not x/tools/ssa) + taint + net/http/Gin/Echo/Fiber analysis (Phase 47); no go/parser runtime, code never executed",
    goRules: String(GO_RULES.length),
    frameworks: frameworks.join(", ") || "none detected",
    package: unit?.packageName || "unknown",
    buildTags: unit?.buildTags.join("; ") || "none",
    dataflow: `definitions ${stats.definitions}, phi-like merges ${stats.phiMerges}, def-use edges ${stats.defUseEdges}`,
    parseDiagnostics: unit?.diagnostics.length
      ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`).join("; ").slice(0, 500)
      : "none",
    imports: String(unit?.imports.length ?? 0),
    lineCount: String(code.split(/\r?\n/).length),
    note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
  });
}

/* ============================ Go module dependencies ============================ */
export interface GoDependency {
  name: string; version: string; line: number; file: string;
  direct: boolean; indirect: boolean;
}
export interface GoModuleParse {
  moduleName: string;
  goVersion: string;
  dependencies: GoDependency[];
  replaces: { from: string; to: string; toVersion: string;
    line: number; file: string }[];
  retracts: { version: string; line: number; file: string }[];
  sums: Set<string>;
  workspaceUses: string[];
}
export function isGoManifest(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return base === "go.mod" || base === "go.sum" || base === "go.work";
}
function cmpGoVersion(a: string, b: string): number {
  const parse = (v: string) => v.replace(/^v/, "")
    .split(/[-+]/)[0].split(".").map((x) => parseInt(x, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  // pseudo-version / prerelease sorts before the release
  const aPre = /-/.test(a) ? 0 : 1;
  const bPre = /-/.test(b) ? 0 : 1;
  return aPre - bPre;
}
export function goVersionAffected(version: string, affected: string): boolean {
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*(v?[\w.+-]+)$/);
    if (!m) return false;
    const cmp = cmpGoVersion(version, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      default: return cmp === 0;
    }
  });
}

export function parseGoDependencies(
  files: GoFileInput[],
): GoModuleParse {
  const result: GoModuleParse = {
    moduleName: "", goVersion: "", dependencies: [],
    replaces: [], retracts: [], sums: new Set(), workspaceUses: [],
  };
  for (const file of files) {
    const base = (file.name.split("/").pop() ?? "").toLowerCase();
    const lines = file.text.split(/\r?\n/);
    if (base === "go.sum") {
      for (const line of lines) {
        const m = line.trim().match(/^(\S+)\s+(v\S+?)(?:\/go\.mod)?\s+h1:/);
        if (m) result.sums.add(`${m[1]}@${m[2]}`);
      }
      continue;
    }
    let block = "";
    lines.forEach((raw, idx) => {
      const line = raw.replace(/\/\/.*$/, "").trim();
      const lineNo = idx + 1;
      if (!line) return;
      if (line === ")") { block = ""; return; }
      const blockStart = line.match(/^(require|replace|retract|use|exclude)\s*\($/);
      if (blockStart) { block = blockStart[1]; return; }
      const directive = block ||
        (line.match(/^(module|go|toolchain|require|replace|retract|use|exclude)\b/)?.[1] ?? "");
      const rest = block ? line
        : line.replace(/^(module|go|toolchain|require|replace|retract|use|exclude)\s+/, "");
      if (directive === "module") {
        result.moduleName = rest.split(/\s+/)[0] ?? "";
      } else if (directive === "go") {
        result.goVersion = rest.split(/\s+/)[0] ?? "";
      } else if (directive === "require") {
        const m = rest.match(/^(\S+)\s+(v\S+)$/);
        if (m) {
          const indirect = /\/\/\s*indirect/.test(raw);
          result.dependencies.push({
            name: m[1], version: m[2], line: lineNo, file: file.name,
            direct: !indirect, indirect,
          });
        }
      } else if (directive === "replace") {
        const m = rest.match(/^(\S+)(?:\s+v\S+)?\s*=>\s*(\S+)(?:\s+(v\S+))?$/);
        if (m) {
          result.replaces.push({
            from: m[1], to: m[2], toVersion: m[3] ?? "",
            line: lineNo, file: file.name,
          });
        }
      } else if (directive === "retract") {
        const m = rest.match(/^(v\S+)$/) ??
          rest.match(/^\[(v\S+),\s*(v\S+)\]$/);
        if (m) {
          result.retracts.push({
            version: m[1], line: lineNo, file: file.name,
          });
          if (m[2]) {
            result.retracts.push({
              version: m[2], line: lineNo, file: file.name,
            });
          }
        }
      } else if (directive === "use") {
        result.workspaceUses.push(rest.split(/\s+/)[0] ?? "");
      }
    });
  }
  return result;
}

export function analyzeGoDependencySpecs(
  files: GoFileInput[], options: GoOptions = {},
): { specs: FindingSpec[]; dependencies: number;
     parse: GoModuleParse } {
  const parse = parseGoDependencies(files);
  const specs: FindingSpec[] = [];
  const linesByFile = new Map(files.map((f) =>
    [f.name, f.text.split(/\r?\n/)]));
  const emit = (ruleId: string, file: string, line: number,
    classification: GoClassification, confidence: number,
    evidence: string) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly?.length &&
        !options.enabledOnly.includes(ruleId)) return;
    const meta = GO_RULE_MAP.get(ruleId);
    if (!meta) return;
    if (specs.some((s) => s.ruleId === ruleId &&
        s.referenceValue === file && s.line === line)) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: meta.severity, confidence, language: "go",
      analyzerVersion: GO_ANALYZER_VERSION,
      referenceValue: file, line, column: 1,
      evidence: maskEvidence(evidence ||
        (linesByFile.get(file)?.[line - 1] ?? "").trim()),
      explanation: goLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  const hasSum = files.some((f) =>
    (f.name.split("/").pop() ?? "").toLowerCase() === "go.sum");
  const modFile = files.find((f) =>
    (f.name.split("/").pop() ?? "").toLowerCase() === "go.mod");
  for (const dep of parse.dependencies) {
    if (/^v\d+\.\d+\.\d+-\d{14}-[0-9a-f]{12}/.test(dep.version) ||
        /^v0\.0\.0-\d{14}-/.test(dep.version)) {
      emit("GO-304", dep.file, dep.line, "potential", 60,
        `${dep.name} ${dep.version} (pseudo-version)`);
    }
    if (hasSum && !parse.sums.has(`${dep.name}@${dep.version}`)) {
      emit("GO-302", dep.file, dep.line, "potential", 70,
        `${dep.name} ${dep.version} has no go.sum hash entry`);
    }
    if (parse.retracts.some((r) => r.version === dep.version)) {
      emit("GO-305", dep.file, dep.line, "confirmed", 85,
        `${dep.name} ${dep.version} is retracted`);
    }
    for (const entry of options.intelEntries ?? []) {
      if (entry.name.toLowerCase() === dep.name.toLowerCase() &&
          goVersionAffected(dep.version, entry.affected)) {
        emit("GO-303", dep.file, dep.line, "confirmed", 90,
          `${dep.name} ${dep.version} matches imported advisory ` +
          `${entry.id} (affected ${entry.affected}; source ` +
          `${entry.source ?? entry.dataset ?? "imported intel"}; ` +
          `updated ${entry.updatedAt ?? options.datasetFreshness ?? "unknown"})`);
      }
    }
  }
  for (const replace of parse.replaces) {
    if (/^(\.|\/)/.test(replace.to)) {
      emit("GO-301", replace.file, replace.line, "potential", 65,
        `replace ${replace.from} => ${replace.to} (local path)`);
    } else if (replace.to !== replace.from) {
      emit("GO-306", replace.file, replace.line, "potential", 65,
        `replace ${replace.from} => ${replace.to} ${replace.toVersion} (fork)`);
    }
  }
  if (parse.goVersion && modFile) {
    const [major, minor] = parse.goVersion.split(".")
      .map((x) => parseInt(x, 10) || 0);
    if (major === 1 && minor > 0 && minor < 21) {
      const line = (linesByFile.get(modFile.name) ?? [])
        .findIndex((l) => /^go\s+/.test(l.trim())) + 1;
      emit("GO-307", modFile.name, Math.max(1, line),
        "informational", 60,
        `go ${parse.goVersion} directive (old Go release)`);
    }
  }
  return { specs, dependencies: parse.dependencies.length, parse };
}

export function analyzeGoProject(
  files: GoFileInput[], options: GoOptions = {},
): AnalysisResult {
  const kept = options.includeVendor
    ? files
    : files.filter((f) => !/(^|\/)vendor\//.test(f.name.replace(/\\/g, "/")));
  const sourceFiles = kept.filter((f) => /\.go$/i.test(f.name));
  const depFiles = kept.filter((f) => isGoManifest(f.name));
  const { specs, units, frameworks, stats } =
    analyzeGoSpecs(sourceFiles, options);
  let depCount = 0;
  let goVersion = "";
  let moduleName = "";
  if (depFiles.length) {
    const dep = analyzeGoDependencySpecs(depFiles, options);
    specs.push(...dep.specs);
    depCount = dep.dependencies;
    goVersion = dep.parse.goVersion;
    moduleName = dep.parse.moduleName;
  }
  const packages = [...new Set(units.map((u) =>
    `${u.filename.split("/").slice(0, -1).join("/") || "."}:${u.packageName}`))];
  return makeResult("web-source",
    { kind: "source", value: files[0]?.name ?? "project" }, specs, {
      language: "go",
      method: "Go AST + flow-sensitive data-flow (SSA-like versioned definitions + phi-like merges, not x/tools/ssa) + taint + net/http/Gin/Echo/Fiber + go.mod analysis (Phase 47); code/build scripts/module init never executed; vendor/ excluded by default; no Go runtime bundled",
      goRules: String(GO_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      ...(moduleName ? { module: moduleName } : {}),
      ...(goVersion ? { goVersion } : {}),
      packages: packages.join(", ") || "none",
      files: String(kept.length),
      dependencies: String(depCount),
      dataflow: `definitions ${stats.definitions}, phi-like merges ${stats.phiMerges}, def-use edges ${stats.defUseEdges}`,
      intel: (options.intelEntries?.length)
        ? `imported, ${options.intelEntries.length} entries, dataset ${options.datasetFreshness ?? "unknown"}`
        : "shipped dataset empty; import OSV/Go vuln DB/intel data to match advisories (none invented)",
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
    });
}

/* ============================ reports ============================ */
export function goReportSarif(result: AnalysisResult): string {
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
        name: "SafePhone BD Go Analyzer",
        version: GO_ANALYZER_VERSION,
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
export function goReportCsv(result: AnalysisResult): string {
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
function goSeveritySummary(result: AnalysisResult): string {
  const counts = new Map<string, number>();
  for (const f of result.findings) {
    counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .map((s) => `${s}: ${counts.get(s) ?? 0}`).join(" · ");
}
export function goReportHtml(result: AnalysisResult): string {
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
    `<title>SafePhone BD Go Report</title></head><body>` +
    `<h1>SafePhone BD — Go Security Report</h1>` +
    `<h2>Executive summary</h2>` +
    `<p>Analyzer ${GO_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} findings ` +
    `(${goSeveritySummary(result)}). Analyzed code was never executed ` +
    `or uploaded. Known limitations: own TypeScript parser (not ` +
    `go/parser), SSA-like data-flow (not x/tools/ssa), no complete ` +
    `type checking, shipped intel dataset empty.</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6"><thead><tr>` +
    `<th>Rule</th><th>Severity</th><th>CWE</th><th>Location</th>` +
    `<th>Evidence</th><th>Explanation</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table></body></html>`;
}
export function goReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD Go Security Report",
    analyzerVersion: GO_ANALYZER_VERSION,
    generatedAt: new Date().toISOString(),
    summary: goSeveritySummary(result),
    result,
  }, null, 2);
}
/** Real zero-dependency PDF 1.4 generation (same engine as
 * Phase 45/46, paginated text report with computed xref table). */
export function goReportPdf(result: AnalysisResult): Uint8Array {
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
    "SafePhone BD - Go Security Report",
    `Analyzer ${GO_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${goSeveritySummary(result)})`,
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
export function benchmarkGo(files: GoFileInput[]): {
  files: number; loc: number; ms: number; findings: number;
} {
  const loc = files.reduce((n, f) => n + f.text.split(/\r?\n/).length, 0);
  const start = performance.now();
  const { specs } = analyzeGoSpecs(files);
  const ms = performance.now() - start;
  return { files: files.length, loc, ms: Math.round(ms * 10) / 10,
    findings: specs.length };
}
