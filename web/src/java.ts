/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 42 — Professional Java Source Code Security Analyzer.
 *
 * A genuine Java lexer + recursive-descent parser written in
 * TypeScript, producing a real AST (compilation unit, package,
 * imports, type/member declarations, annotations, generics,
 * lambdas, statements, expressions, invocations) with error
 * recovery, plus intra-procedural taint tracking and basic
 * inter-file summaries. It runs fully offline in the browser/PWA
 * and CLI — no JVM, no external service, analyzed code is NEVER
 * executed and never uploaded.
 *
 * Honest limits: this is not a full JLS-compliant compiler
 * front-end. There is no classpath symbol resolution or type
 * inference beyond declared types/names, generics are parsed but
 * not type-checked, and overload resolution is name-based.
 * JavaParser/Eclipse JDT/Spoon are JVM libraries and cannot run
 * in the offline PWA or on the phone without a server, so they
 * are intentionally not used. Findings are evidence-based:
 * CONFIRMED = dangerous pattern with tainted/constant evidence,
 * POTENTIAL = needs manual review. */

export const JAVA_ANALYZER_VERSION = "2.0.0";
export const JAVA_RULE_VERSION = "1.0.0";

const jvLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface JavaToken {
  type: "id" | "str" | "char" | "num" | "sym";
  value: string; line: number; col: number;
}
export interface JavaDiagnostic { line: number; col: number; message: string }

const JV_MAX_TOKENS = 400000;

export function lexJava(code: string): { tokens: JavaToken[]; diagnostics: JavaDiagnostic[] } {
  const tokens: JavaToken[] = [];
  const diagnostics: JavaDiagnostic[] = [];
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const push = (type: JavaToken["type"], value: string, l: number, c: number) =>
    tokens.push({ type, value, line: l, col: c });
  while (i < code.length && tokens.length < JV_MAX_TOKENS) {
    const ch = code[i];
    if (ch === "\n") { line++; i++; lineStart = i; continue; }
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\f") { i++; continue; }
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
    // Text block (Java 15+)
    if (ch === '"' && code.startsWith('"""', i)) {
      let j = i + 3;
      while (j < code.length && !code.startsWith('"""', j)) {
        if (code[j] === "\n") { line++; lineStart = j + 1; }
        j++;
      }
      const raw = code.slice(i + 3, j);
      push("str", raw, l, c);
      i = Math.min(code.length, j + 3);
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1, value = "";
      let closed = false;
      while (j < code.length) {
        const d = code[j];
        if (d === "\\") { value += code[j + 1] ?? ""; j += 2; continue; }
        if (d === quote) { closed = true; j++; break; }
        if (d === "\n") break;
        value += d; j++;
      }
      if (!closed) diagnostics.push({ line: l, col: c, message: "unterminated literal" });
      push(quote === '"' ? "str" : "char", value, l, c);
      i = j;
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(code[i + 1] ?? ""))) {
      let j = i;
      while (j < code.length && /[0-9a-fA-FxXbBeE._+-]/.test(code[j])) {
        // stop +/- unless exponent
        if ((code[j] === "+" || code[j] === "-") && !/[eE]/.test(code[j - 1])) break;
        j++;
      }
      while (j < code.length && /[lLfFdD]/.test(code[j])) j++;
      push("num", code.slice(i, j), l, c);
      i = j;
      continue;
    }
    if (/[A-Za-z_$]/.test(ch) || ch.charCodeAt(0) > 127) {
      let j = i;
      while (j < code.length && (/[A-Za-z0-9_$]/.test(code[j]) || code[j].charCodeAt(0) > 127)) j++;
      push("id", code.slice(i, j), l, c);
      i = j;
      continue;
    }
    const three = code.slice(i, i + 3), two = code.slice(i, i + 2);
    if (["...", ">>>=", ">>=", "<<="].includes(three) || three === ">>>") {
      push("sym", three, l, c); i += 3; continue;
    }
    if (["->", "::", "==", "!=", ">=", "<=", "&&", "||", "++", "--",
      "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>"].includes(two)) {
      push("sym", two, l, c); i += 2; continue;
    }
    push("sym", ch, l, c);
    i++;
  }
  if (tokens.length >= JV_MAX_TOKENS) {
    diagnostics.push({ line, col: 1, message: "token limit reached; file truncated for analysis" });
  }
  return { tokens, diagnostics };
}

/* ============================ AST ============================ */
export interface JavaNode {
  kind: string;
  name?: string;
  value?: string;
  typeName?: string;
  line: number; col: number;
  children: JavaNode[];
  annotations?: JavaNode[];
  modifiers?: string[];
  params?: JavaParam[];
  args?: JavaNode[];
  target?: JavaNode;
  extra?: string;
}
export interface JavaParam {
  name: string; typeName: string; annotations: string[]; line: number;
}
export interface JavaUnit {
  filename: string;
  packageName: string;
  imports: string[];
  types: JavaNode[];
  diagnostics: JavaDiagnostic[];
  lines: string[];
  tokenCount: number;
}

const JV_MODIFIERS = new Set(["public", "private", "protected", "static",
  "final", "abstract", "synchronized", "volatile", "transient", "native",
  "strictfp", "sealed", "non-sealed", "default"]);
const JV_PRIMITIVES = new Set(["boolean", "byte", "short", "int", "long",
  "float", "double", "char", "void", "var"]);

class JavaParser {
  private pos = 0;
  private depth = 0;
  diagnostics: JavaDiagnostic[] = [];
  private tokens: JavaToken[];
  constructor(tokens: JavaToken[]) { this.tokens = tokens; }
  peek(k = 0): JavaToken | undefined { return this.tokens[this.pos + k]; }
  next(): JavaToken | undefined { return this.tokens[this.pos++]; }
  at(value: string): boolean { return this.peek()?.value === value; }
  eat(value: string): boolean {
    if (this.at(value)) { this.pos++; return true; }
    return false;
  }
  expect(value: string): boolean {
    if (this.eat(value)) return true;
    const t = this.peek();
    if (this.diagnostics.length < 50) {
      this.diagnostics.push({
        line: t?.line ?? 1, col: t?.col ?? 1,
        message: `expected '${value}' but found '${t?.value ?? "end of file"}'`,
      });
    }
    return false;
  }
  node(kind: string, t?: JavaToken): JavaNode {
    return { kind, line: t?.line ?? this.peek()?.line ?? 1,
      col: t?.col ?? this.peek()?.col ?? 1, children: [] };
  }
  /** Skip to a recovery point: ';' consumed, '}' left in place. */
  recover(): void {
    let brace = 0;
    while (this.peek()) {
      const v = this.peek()!.value;
      if (v === "{") brace++;
      else if (v === "}") { if (brace === 0) return; brace--; }
      else if (v === ";" && brace === 0) { this.pos++; return; }
      this.pos++;
    }
  }
  skipBalanced(open: string, close: string): void {
    if (!this.eat(open)) return;
    let d = 1;
    while (this.peek() && d > 0) {
      const v = this.next()!.value;
      if (v === open) d++;
      else if (v === close) d--;
    }
  }
  skipAngles(): void {
    if (!this.at("<")) return;
    let d = 0;
    while (this.peek()) {
      const v = this.next()!.value;
      if (v === "<") d++;
      else if (v === ">") { d--; if (d === 0) return; }
      else if (v === ">>") { d -= 2; if (d <= 0) return; }
      else if (v === ">>>") { d -= 3; if (d <= 0) return; }
      else if (v === ";" || v === "{" || v === "}") { this.pos--; return; }
    }
  }

  parseUnit(filename: string, lines: string[]): JavaUnit {
    const unit: JavaUnit = {
      filename, packageName: "", imports: [], types: [],
      diagnostics: this.diagnostics, lines, tokenCount: this.tokens.length,
    };
    // package / module / imports
    while (this.peek()) {
      if (this.at("package")) {
        this.next();
        unit.packageName = this.parseQualifiedName();
        this.eat(";");
      } else if (this.at("import")) {
        this.next();
        this.eat("static");
        let name = this.parseQualifiedName();
        if (this.eat(".")) { this.eat("*"); name += ".*"; }
        unit.imports.push(name);
        this.eat(";");
      } else if (this.at("module") || this.at("open")) {
        this.recover();
        if (this.at("{")) this.skipBalanced("{", "}");
      } else break;
    }
    while (this.peek()) {
      const before = this.pos;
      const t = this.parseTypeDecl();
      if (t) unit.types.push(t);
      if (this.pos === before) { this.recover(); if (this.at("}")) this.next(); }
    }
    return unit;
  }

  parseQualifiedName(): string {
    const parts: string[] = [];
    while (this.peek()?.type === "id") {
      parts.push(this.next()!.value);
      if (!this.eat(".")) break;
      if (this.peek()?.type !== "id") break;
    }
    return parts.join(".");
  }

  parseAnnotations(): JavaNode[] {
    const anns: JavaNode[] = [];
    while (this.at("@") && this.peek(1)?.type === "id" &&
           this.peek(1)?.value !== "interface") {
      const at = this.next()!;
      const n = this.node("annotation", at);
      n.name = this.parseQualifiedName().split(".").pop();
      if (this.at("(")) {
        this.next();
        while (this.peek() && !this.at(")")) {
          // named element: value = expr  |  expr
          if (this.peek()?.type === "id" && this.peek(1)?.value === "=") {
            const el = this.node("annotationElement", this.peek());
            el.name = this.next()!.value;
            this.next();
            el.children.push(this.parseAnnotationValue());
            n.children.push(el);
          } else {
            n.children.push(this.parseAnnotationValue());
          }
          if (!this.eat(",")) break;
        }
        this.expect(")");
      }
      anns.push(n);
    }
    return anns;
  }
  parseAnnotationValue(): JavaNode {
    if (this.at("{")) {
      const arr = this.node("arrayInit", this.next());
      while (this.peek() && !this.at("}")) {
        arr.children.push(this.parseAnnotationValue());
        if (!this.eat(",")) break;
      }
      this.expect("}");
      return arr;
    }
    return this.parseExpression();
  }

  parseModifiers(): string[] {
    const mods: string[] = [];
    for (;;) {
      const v = this.peek()?.value ?? "";
      if (JV_MODIFIERS.has(v)) { mods.push(v); this.next(); continue; }
      if (v === "non" && this.peek(1)?.value === "-" &&
          this.peek(2)?.value === "sealed") {
        mods.push("non-sealed"); this.pos += 3; continue;
      }
      return mods;
    }
  }

  /** Parse a type reference; returns simple type name. */
  parseType(): string {
    this.parseAnnotations();
    let name = "";
    const t = this.peek();
    if (!t) return "";
    if (JV_PRIMITIVES.has(t.value)) { name = t.value; this.next(); }
    else if (t.type === "id") {
      name = this.parseQualifiedName().split(".").pop() ?? "";
    } else return "";
    this.skipAngles();
    // qualified inner type after generics: Map.Entry handled by name chain;
    // array brackets + varargs
    for (;;) {
      this.parseAnnotations();
      if (this.at("[") && this.peek(1)?.value === "]") { this.pos += 2; name += "[]"; continue; }
      if (this.eat("...")) { name += "..."; continue; }
      break;
    }
    return name;
  }

  parseTypeDecl(): JavaNode | null {
    const annotations = this.parseAnnotations();
    const modifiers = this.parseModifiers();
    const kw = this.peek()?.value ?? "";
    let kind = "";
    if (kw === "class" || kw === "interface" || kw === "enum" || kw === "record") {
      kind = kw; this.next();
    } else if (kw === "@" && this.peek(1)?.value === "interface") {
      kind = "annotation"; this.pos += 2;
    } else if (this.eat(";")) {
      return null;
    } else {
      // Top-level fragment (pasted snippet): parse as synthetic method body
      // holder so rules still see statements/invocations.
      const frag = this.node("fragment", this.peek());
      frag.name = "(fragment)";
      frag.annotations = annotations; frag.modifiers = modifiers;
      const m = this.node("method", this.peek());
      m.name = "(fragment)"; m.params = [];
      const body = this.node("block", this.peek());
      let guard = 0;
      while (this.peek() && guard++ < 10000) {
        const before = this.pos;
        const stmt = this.parseStatement();
        if (stmt) body.children.push(stmt);
        if (this.pos === before) { this.recover(); if (this.at("}")) this.next(); }
        // stop fragment if a real type declaration begins
        const v = this.peek()?.value ?? "";
        if (["class", "interface", "enum", "record"].includes(v)) break;
      }
      m.children.push(body);
      frag.children.push(m);
      return frag;
    }
    const decl = this.node("type", this.peek());
    decl.extra = kind;
    decl.name = this.peek()?.type === "id" ? this.next()!.value : "(anonymous)";
    decl.annotations = annotations;
    decl.modifiers = modifiers;
    this.skipAngles(); // type parameters
    if (kind === "record" && this.at("(")) {
      // record components become fields
      this.next();
      while (this.peek() && !this.at(")")) {
        const anns = this.parseAnnotations();
        const typeName = this.parseType();
        const fname = this.peek()?.type === "id" ? this.next()!.value : "?";
        const f = this.node("field", this.peek());
        f.name = fname; f.typeName = typeName; f.annotations = anns;
        decl.children.push(f);
        if (!this.eat(",")) break;
      }
      this.expect(")");
    }
    // extends / implements / permits
    decl.value = "";
    while (["extends", "implements", "permits"].includes(this.peek()?.value ?? "")) {
      const rel = this.next()!.value;
      for (;;) {
        const sup = this.parseType();
        if (sup) decl.value += `${rel}:${sup} `;
        if (!this.eat(",")) break;
      }
    }
    if (!this.eat("{")) { this.recover(); return decl; }
    if (kind === "enum") this.parseEnumConstants(decl);
    let guard = 0;
    while (this.peek() && !this.at("}") && guard++ < 20000) {
      const before = this.pos;
      const member = this.parseMember(decl.name ?? "");
      if (member) decl.children.push(member);
      if (this.pos === before) { this.recover(); if (this.at("}")) break; }
    }
    this.expect("}");
    return decl;
  }

  parseEnumConstants(decl: JavaNode): void {
    // Constants until ';' or first member-like token sequence.
    let guard = 0;
    while (this.peek() && guard++ < 5000) {
      this.parseAnnotations();
      const t = this.peek();
      if (!t || t.value === "}" || t.value === ";") { this.eat(";"); return; }
      // A modifier or type keyword means members have started.
      if (JV_MODIFIERS.has(t.value) ||
          ["class", "interface", "enum", "record"].includes(t.value)) return;
      if (t.type === "id" && (this.peek(1)?.value === "," ||
          this.peek(1)?.value === "(" || this.peek(1)?.value === "{" ||
          this.peek(1)?.value === ";" || this.peek(1)?.value === "}")) {
        const c = this.node("enumConstant", this.next());
        c.name = t.value;
        if (this.at("(")) {
          this.next();
          c.args = this.parseArgList();
        }
        if (this.at("{")) this.skipBalanced("{", "}");
        decl.children.push(c);
        if (this.eat(",")) continue;
        this.eat(";");
        return;
      }
      return;
    }
  }

  parseMember(className: string): JavaNode | null {
    if (this.eat(";")) return null;
    const annotations = this.parseAnnotations();
    const modifiers = this.parseModifiers();
    const v = this.peek()?.value ?? "";
    if (["class", "interface", "enum", "record"].includes(v) ||
        (v === "@" && this.peek(1)?.value === "interface")) {
      // rewind annotations/modifiers handling: parseTypeDecl re-reads
      // its own; we already consumed them, so attach afterwards.
      const nested = this.parseTypeDecl();
      if (nested) {
        nested.annotations = [...annotations, ...(nested.annotations ?? [])];
        nested.modifiers = [...modifiers, ...(nested.modifiers ?? [])];
      }
      return nested;
    }
    if (v === "{") { // instance/static initializer
      const init = this.parseBlock();
      init.kind = "initializer";
      init.annotations = annotations; init.modifiers = modifiers;
      return init;
    }
    if (v === "<") this.skipAngles(); // generic method type params
    const startTok = this.peek();
    // Constructor: Name '(' with Name == className, or any single id + '('
    // where the id is capitalized and next-next is not a type pattern.
    if (this.peek()?.type === "id" && this.peek(1)?.value === "(" &&
        (this.peek()!.value === className || /^[A-Z]/.test(this.peek()!.value))) {
      const m = this.node("method", startTok);
      m.name = this.next()!.value;
      m.typeName = m.name; // constructor
      m.annotations = annotations; m.modifiers = modifiers;
      m.params = this.parseParams();
      this.parseThrows();
      if (this.at("{")) m.children.push(this.parseBlock());
      else this.eat(";");
      return m;
    }
    const typeName = this.parseType();
    if (!typeName) { this.recover(); return null; }
    const nameTok = this.peek();
    if (nameTok?.type !== "id") { this.recover(); return null; }
    const name = this.next()!.value;
    // array brackets after name
    while (this.at("[") && this.peek(1)?.value === "]") this.pos += 2;
    if (this.at("(")) {
      const m = this.node("method", startTok);
      m.name = name; m.typeName = typeName;
      m.annotations = annotations; m.modifiers = modifiers;
      m.params = this.parseParams();
      // annotation element default / array return brackets
      while (this.at("[") && this.peek(1)?.value === "]") this.pos += 2;
      this.parseThrows();
      if (this.eat("default")) { m.children.push(this.parseAnnotationValue()); this.eat(";"); }
      else if (this.at("{")) m.children.push(this.parseBlock());
      else this.eat(";");
      return m;
    }
    // field(s)
    const first = this.node("field", startTok);
    first.name = name; first.typeName = typeName;
    first.annotations = annotations; first.modifiers = modifiers;
    const fields = [first];
    let current = first;
    for (;;) {
      if (this.eat("=")) current.children.push(this.parseExpression());
      if (this.eat(",")) {
        const nt = this.peek();
        const nf = this.node("field", nt);
        nf.typeName = typeName; nf.annotations = annotations;
        nf.modifiers = modifiers;
        nf.name = nt?.type === "id" ? this.next()!.value : "?";
        while (this.at("[") && this.peek(1)?.value === "]") this.pos += 2;
        fields.push(nf);
        current = nf;
        continue;
      }
      break;
    }
    this.eat(";");
    if (fields.length === 1) return first;
    const group = this.node("fieldGroup", startTok);
    group.children = fields;
    return group;
  }

  parseThrows(): void {
    if (this.eat("throws")) {
      for (;;) {
        this.parseType();
        if (!this.eat(",")) break;
      }
    }
  }

  parseParams(): JavaParam[] {
    const params: JavaParam[] = [];
    this.expect("(");
    while (this.peek() && !this.at(")")) {
      const anns = this.parseAnnotations();
      this.eat("final");
      const line = this.peek()?.line ?? 1;
      const typeName = this.parseType();
      const name = this.peek()?.type === "id" ? this.next()!.value : "?";
      while (this.at("[") && this.peek(1)?.value === "]") this.pos += 2;
      params.push({
        name, typeName, line,
        annotations: anns.map((a) => a.name ?? ""),
      });
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return params;
  }

  parseBlock(): JavaNode {
    const block = this.node("block", this.peek());
    this.expect("{");
    let guard = 0;
    while (this.peek() && !this.at("}") && guard++ < 20000) {
      const before = this.pos;
      const stmt = this.parseStatement();
      if (stmt) block.children.push(stmt);
      if (this.pos === before) { this.recover(); if (this.at("}")) break; }
    }
    this.expect("}");
    return block;
  }

  /** Lookahead: does this start a local variable declaration? */
  looksLikeVarDecl(): boolean {
    let i = this.pos;
    const tok = (k: number) => this.tokens[k];
    while (tok(i)?.value === "@") { // annotations
      i++;
      while (tok(i)?.type === "id" || tok(i)?.value === ".") i++;
      if (tok(i)?.value === "(") {
        let d = 0;
        while (tok(i)) {
          if (tok(i)!.value === "(") d++;
          else if (tok(i)!.value === ")") { d--; if (!d) { i++; break; } }
          i++;
        }
      }
    }
    if (tok(i)?.value === "final") i++;
    const t = tok(i);
    if (!t || t.type !== "id") return false;
    i++;
    while (tok(i)?.value === "." && tok(i + 1)?.type === "id") i += 2;
    if (tok(i)?.value === "<") {
      let d = 0;
      while (tok(i)) {
        const v = tok(i)!.value;
        if (v === "<") d++;
        else if (v === ">") { d--; if (!d) { i++; break; } }
        else if (v === ">>") { d -= 2; if (d <= 0) { i++; break; } }
        else if (v === ";" || v === "(" || v === ")") return false;
        i++;
      }
    }
    while (tok(i)?.value === "[" && tok(i + 1)?.value === "]") i += 2;
    if (tok(i)?.value === "...") i++;
    // type name — but a single capitalized name followed by name is a decl;
    // single lowercase name followed by name is also a decl (String x).
    return tok(i)?.type === "id" &&
      ["=", ";", ",", ":", ")", "["].includes(tok(i + 1)?.value ?? "");
  }

  parseStatement(): JavaNode | null {
    if (++this.depth > 300) { this.depth--; this.recover(); return null; }
    try {
      return this.parseStatementInner();
    } finally { this.depth--; }
  }

  parseStatementInner(): JavaNode | null {
    const t = this.peek();
    if (!t) return null;
    const v = t.value;
    if (v === "{") return this.parseBlock();
    if (v === ";") { this.next(); return null; }
    if (v === "if" || v === "while" || v === "switch" || v === "synchronized") {
      const n = this.node(v, this.next());
      if (this.eat("(")) {
        // condition may be a declaration (pattern matching / resource)
        if (this.looksLikeVarDecl()) n.children.push(this.parseVarDecl(false));
        else n.children.push(this.parseExpression());
        this.expect(")");
      }
      const body = this.parseStatement();
      if (body) n.children.push(body);
      if (v === "if" && this.eat("else")) {
        const els = this.parseStatement();
        if (els) n.children.push(els);
      }
      if (v === "switch") {
        // switch block already parsed as block statement; case labels
        // inside are handled by parseStatement case branch.
      }
      return n;
    }
    if (v === "do") {
      const n = this.node("do", this.next());
      const body = this.parseStatement();
      if (body) n.children.push(body);
      this.eat("while");
      if (this.eat("(")) { n.children.push(this.parseExpression()); this.expect(")"); }
      this.eat(";");
      return n;
    }
    if (v === "for") {
      const n = this.node("for", this.next());
      this.expect("(");
      if (!this.at(";")) {
        if (this.looksLikeVarDecl()) n.children.push(this.parseVarDecl(false));
        else {
          n.children.push(this.parseExpression());
          while (this.eat(",")) n.children.push(this.parseExpression());
        }
      }
      if (this.eat(":")) { // enhanced for
        n.children.push(this.parseExpression());
      } else {
        this.eat(";");
        if (!this.at(";")) n.children.push(this.parseExpression());
        this.eat(";");
        while (this.peek() && !this.at(")")) {
          n.children.push(this.parseExpression());
          if (!this.eat(",")) break;
        }
      }
      this.expect(")");
      const body = this.parseStatement();
      if (body) n.children.push(body);
      return n;
    }
    if (v === "try") {
      const n = this.node("try", this.next());
      if (this.eat("(")) { // try-with-resources
        while (this.peek() && !this.at(")")) {
          if (this.looksLikeVarDecl()) n.children.push(this.parseVarDecl(false));
          else n.children.push(this.parseExpression());
          if (!this.eat(";")) break;
        }
        this.expect(")");
      }
      if (this.at("{")) n.children.push(this.parseBlock());
      while (this.at("catch")) {
        const c = this.node("catch", this.next());
        if (this.eat("(")) {
          this.eat("final");
          c.typeName = this.parseType();
          while (this.eat("|")) c.typeName += "|" + this.parseType();
          c.name = this.peek()?.type === "id" ? this.next()!.value : "e";
          this.expect(")");
        }
        if (this.at("{")) c.children.push(this.parseBlock());
        n.children.push(c);
      }
      if (this.eat("finally") && this.at("{")) n.children.push(this.parseBlock());
      return n;
    }
    if (v === "return" || v === "throw" || v === "yield") {
      const n = this.node(v, this.next());
      if (!this.at(";")) n.children.push(this.parseExpression());
      this.eat(";");
      return n;
    }
    if (v === "break" || v === "continue") {
      const n = this.node(v, this.next());
      if (this.peek()?.type === "id") n.name = this.next()!.value;
      this.eat(";");
      return n;
    }
    if (v === "case" || v === "default") {
      const n = this.node("case", this.next());
      if (v === "case") {
        n.children.push(this.parseExpression());
        while (this.eat(",")) n.children.push(this.parseExpression());
      }
      if (this.eat("->")) {
        const body = this.at("{") ? this.parseBlock() : this.parseStatement();
        if (body) n.children.push(body);
      } else this.eat(":");
      return n;
    }
    if (v === "assert") {
      const n = this.node("assert", this.next());
      n.children.push(this.parseExpression());
      if (this.eat(":")) n.children.push(this.parseExpression());
      this.eat(";");
      return n;
    }
    // labeled statement
    if (t.type === "id" && this.peek(1)?.value === ":" &&
        !["case", "default"].includes(v)) {
      this.pos += 2;
      return this.parseStatement();
    }
    // local class/interface/record declaration
    {
      const save = this.pos;
      this.parseAnnotations();
      this.parseModifiers();
      const kw = this.peek()?.value ?? "";
      if (["class", "interface", "enum", "record"].includes(kw)) {
        this.pos = save;
        return this.parseTypeDecl();
      }
      this.pos = save;
    }
    if (this.looksLikeVarDecl()) return this.parseVarDecl(true);
    const n = this.node("exprStmt", t);
    n.children.push(this.parseExpression());
    this.eat(";");
    return n;
  }

  parseVarDecl(consumeSemi: boolean): JavaNode {
    const annotations = this.parseAnnotations();
    const modifiers = this.parseModifiers();
    const start = this.peek();
    const typeName = this.parseType();
    const decl = this.node("varDecl", start);
    decl.typeName = typeName;
    decl.annotations = annotations;
    decl.modifiers = modifiers;
    for (;;) {
      const nt = this.peek();
      const item = this.node("var", nt);
      item.name = nt?.type === "id" ? this.next()!.value : "?";
      item.typeName = typeName;
      while (this.at("[") && this.peek(1)?.value === "]") this.pos += 2;
      if (this.eat("=")) item.children.push(this.parseExpression());
      decl.children.push(item);
      if (!this.eat(",")) break;
    }
    if (consumeSemi) this.eat(";");
    return decl;
  }

  parseArgList(): JavaNode[] {
    const args: JavaNode[] = [];
    while (this.peek() && !this.at(")")) {
      args.push(this.parseExpression());
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return args;
  }

  parseExpression(): JavaNode { return this.parseAssign(); }

  parseAssign(): JavaNode {
    const left = this.parseTernary();
    const v = this.peek()?.value ?? "";
    if (["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
      "<<=", ">>=", ">>>="].includes(v)) {
      const n = this.node("assign", this.next());
      n.value = v;
      n.children = [left, this.parseAssign()];
      return n;
    }
    return left;
  }

  parseTernary(): JavaNode {
    const cond = this.parseBinary(0);
    if (this.eat("?")) {
      const n = this.node("ternary", this.peek());
      n.children = [cond, this.parseExpression()];
      this.expect(":");
      n.children.push(this.parseTernary());
      return n;
    }
    return cond;
  }

  parseBinary(level: number): JavaNode {
    const levels: string[][] = [
      ["||"], ["&&"], ["|"], ["^"], ["&"],
      ["==", "!="], ["<", ">", "<=", ">=", "instanceof"],
      ["<<", ">>", ">>>"], ["+", "-"], ["*", "/", "%"],
    ];
    if (level >= levels.length) return this.parseUnary();
    let left = this.parseBinary(level + 1);
    for (;;) {
      const v = this.peek()?.value ?? "";
      if (!levels[level].includes(v)) return left;
      // '<' may start generics in a call — only treat as operator when
      // the right side cannot be a type-argument list ending in '('.
      const op = this.next()!;
      const n = this.node("binary", op);
      n.value = v;
      if (v === "instanceof") {
        const typeName = this.parseType();
        const rhs = this.node("typeRef", op);
        rhs.name = typeName;
        // pattern variable (Java 16+)
        if (this.peek()?.type === "id") rhs.value = this.next()!.value;
        n.children = [left, rhs];
      } else {
        n.children = [left, this.parseBinary(level + 1)];
      }
      left = n;
    }
  }

  parseUnary(): JavaNode {
    const v = this.peek()?.value ?? "";
    if (["!", "~", "-", "+", "++", "--"].includes(v)) {
      const n = this.node("unary", this.next());
      n.value = v;
      n.children = [this.parseUnary()];
      return n;
    }
    // cast: '(' Type ')' unary — only when inside looks like a type and
    // the token after ')' can start a unary expression.
    if (v === "(") {
      const save = this.pos;
      this.next();
      const typeName = this.parseType();
      if (typeName && this.at(")") &&
          ![";", ",", ")", "]", "}", ":", "?"].includes(this.peek(1)?.value ?? ";")) {
        this.next();
        const n = this.node("cast", this.peek());
        n.typeName = typeName;
        n.children = [this.parseUnary()];
        return n;
      }
      this.pos = save;
    }
    return this.parsePostfix();
  }

  parsePostfix(): JavaNode {
    let expr = this.parsePrimary();
    for (;;) {
      const v = this.peek()?.value ?? "";
      if (v === "." || v === "::") {
        const dot = this.next()!;
        // explicit type arguments: obj.<T>method(...)
        if (this.at("<")) this.skipAngles();
        if (this.eat("new")) { // outer.new Inner()
          const n = this.node("new", dot);
          n.typeName = this.peek()?.type === "id" ? this.next()!.value : "?";
          n.target = expr;
          if (this.at("(")) { this.next(); n.args = this.parseArgList(); }
          expr = n;
          continue;
        }
        const nameTok = this.peek();
        const name = nameTok?.type === "id" ? this.next()!.value : "?";
        if (v === "::") {
          const n = this.node("methodRef", dot);
          n.name = name; n.target = expr;
          expr = n;
          continue;
        }
        if (this.at("(")) {
          this.next();
          const n = this.node("call", nameTok);
          n.name = name; n.target = expr;
          n.args = this.parseArgList();
          expr = n;
          continue;
        }
        const n = this.node("field", nameTok);
        n.name = name; n.target = expr;
        expr = n;
        continue;
      }
      if (v === "[") {
        const n = this.node("index", this.next());
        n.target = expr;
        n.children = [this.parseExpression()];
        this.expect("]");
        expr = n;
        continue;
      }
      if (v === "++" || v === "--") {
        const n = this.node("unary", this.next());
        n.value = v; n.extra = "postfix";
        n.children = [expr];
        expr = n;
        continue;
      }
      return expr;
    }
  }

  parsePrimary(): JavaNode {
    const t = this.peek();
    if (!t) return this.node("missing");
    if (t.type === "str") {
      const n = this.node("string", this.next());
      n.value = t.value;
      return n;
    }
    if (t.type === "char" || t.type === "num") {
      const n = this.node("literal", this.next());
      n.value = t.value;
      return n;
    }
    if (t.value === "(") {
      // lambda: '(' params ')' '->'  |  parenthesized
      const save = this.pos;
      const lambda = this.tryParseLambda();
      if (lambda) return lambda;
      this.pos = save;
      this.next();
      const inner = this.parseExpression();
      this.expect(")");
      return inner;
    }
    if (t.value === "{") { // array initializer
      const n = this.node("arrayInit", this.next());
      while (this.peek() && !this.at("}")) {
        n.children.push(this.parseExpression());
        if (!this.eat(",")) break;
      }
      this.expect("}");
      return n;
    }
    if (t.value === "new") {
      const n = this.node("new", this.next());
      n.typeName = this.parseType();
      if (this.at("[")) { // array creation
        while (this.at("[")) {
          this.next();
          if (!this.at("]")) n.children.push(this.parseExpression());
          this.expect("]");
        }
        if (this.at("{")) n.children.push(this.parsePrimary());
        return n;
      }
      if (this.at("(")) { this.next(); n.args = this.parseArgList(); }
      if (this.at("{") && (n.typeName ?? "").endsWith("[]")) {
        n.children.push(this.parsePrimary()); // array initializer
        return n;
      }
      if (this.at("{")) { // anonymous class body
        this.next();
        let guard = 0;
        while (this.peek() && !this.at("}") && guard++ < 5000) {
          const before = this.pos;
          const member = this.parseMember(n.typeName ?? "");
          if (member) n.children.push(member);
          if (this.pos === before) { this.recover(); if (this.at("}")) break; }
        }
        this.expect("}");
      }
      return n;
    }
    if (t.value === "switch") {
      const n = this.node("switchExpr", this.next());
      if (this.eat("(")) { n.children.push(this.parseExpression()); this.expect(")"); }
      if (this.at("{")) n.children.push(this.parseBlock());
      return n;
    }
    if (t.type === "id") {
      // single-param lambda: x -> ...
      if (this.peek(1)?.value === "->") {
        const n = this.node("lambda", t);
        n.params = [{ name: t.value, typeName: "", annotations: [], line: t.line }];
        this.pos += 2;
        n.children.push(this.at("{") ? this.parseBlock() : this.parseExpression());
        return n;
      }
      const nameTok = this.next()!;
      // explicit type arguments before call: <T>method(...)
      if (this.at("<")) {
        const save = this.pos;
        this.skipAngles();
        if (!this.at("(")) this.pos = save;
      }
      if (this.at("(")) {
        this.next();
        const n = this.node("call", nameTok);
        n.name = nameTok.value;
        n.args = this.parseArgList();
        return n;
      }
      const n = this.node("name", nameTok);
      n.name = nameTok.value;
      return n;
    }
    // unknown token: consume to guarantee progress
    const n = this.node("unknown", this.next());
    n.value = t.value;
    return n;
  }

  tryParseLambda(): JavaNode | null {
    const start = this.peek();
    this.next(); // '('
    const params: JavaParam[] = [];
    if (this.at(")")) {
      this.next();
    } else {
      let guard = 0;
      while (this.peek() && guard++ < 100) {
        const anns = this.parseAnnotations();
        this.eat("final");
        const line = this.peek()?.line ?? 1;
        // typed or inferred param
        const save = this.pos;
        let typeName = "";
        if (this.peek()?.type === "id" && this.peek(1)?.type === "id") {
          typeName = this.parseType();
        } else if (this.peek()?.type === "id" &&
                   [",", ")"].includes(this.peek(1)?.value ?? "")) {
          // inferred single name
        } else if (this.looksLikeVarDecl()) {
          typeName = this.parseType();
        } else {
          this.pos = save;
          return null;
        }
        const name = this.peek()?.type === "id" ? this.next()!.value : null;
        if (!name) return null;
        params.push({ name, typeName, line, annotations: anns.map((a) => a.name ?? "") });
        if (this.eat(",")) continue;
        break;
      }
      if (!this.eat(")")) return null;
    }
    if (!this.eat("->")) return null;
    const n = this.node("lambda", start);
    n.params = params;
    n.children.push(this.at("{") ? this.parseBlock() : this.parseExpression());
    return n;
  }
}

export function parseJava(code: string, filename = "Main.java"): JavaUnit {
  const { tokens, diagnostics } = lexJava(code);
  const parser = new JavaParser(tokens);
  const lines = code.split(/\r?\n/);
  let unit: JavaUnit;
  try {
    unit = parser.parseUnit(filename, lines);
  } catch {
    // Parser must never crash the analyzer on malformed input.
    unit = {
      filename, packageName: "", imports: [], types: [],
      diagnostics: [...diagnostics,
        { line: 1, col: 1, message: "parser recovery: file could not be fully parsed" }],
      lines, tokenCount: tokens.length,
    };
    return unit;
  }
  unit.diagnostics = [...diagnostics, ...unit.diagnostics].slice(0, 50);
  return unit;
}

/** Walk every node in an AST subtree (pre-order). */
export function walkJava(node: JavaNode, visit: (n: JavaNode) => void): void {
  const stack: JavaNode[] = [node];
  let guard = 0;
  while (stack.length && guard++ < 500000) {
    const n = stack.pop()!;
    visit(n);
    for (const a of n.annotations ?? []) stack.push(a);
    if (n.target) stack.push(n.target);
    for (const a of n.args ?? []) stack.push(a);
    for (let i = n.children.length - 1; i >= 0; i--) stack.push(n.children[i]);
  }
}

/* ============================ rule registry ============================ */
export type JavaClassification =
  "confirmed" | "potential" | "informational" | "manual-review";

export interface JavaRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; version: string;
}

function jvRule(
  id: string, category: string, severity: Severity, cwe: string,
  owasp: string, en: string, bn: string,
  descEn: string, descBn: string, fixEn: string, fixBn: string,
  fp: string, evidence: string,
): JavaRuleMeta {
  return {
    id, category, severity, cwe, owasp,
    name: jvLs(bn, en), description: jvLs(descBn, descEn),
    remediation: jvLs(fixBn, fixEn), falsePositives: fp,
    evidenceRequirement: evidence, version: JAVA_RULE_VERSION,
  };
}

const JV_A03 = "OWASP Top 10 2021 A03 Injection";
const JV_A01 = "OWASP Top 10 2021 A01 Broken Access Control";
const JV_A02 = "OWASP Top 10 2021 A02 Cryptographic Failures";
const JV_A05 = "OWASP Top 10 2021 A05 Security Misconfiguration";
const JV_A07 = "OWASP Top 10 2021 A07 Identification and Authentication Failures";
const JV_A08 = "OWASP Top 10 2021 A08 Software and Data Integrity Failures";
const JV_A10 = "OWASP Top 10 2021 A10 SSRF";

export const JAVA_RULES: JavaRuleMeta[] = [
  jvRule("SRC-050", "sql-injection", "HIGH", "CWE-89", JV_A03,
    "SQL injection via concatenated/tainted query", "জোড়া দেওয়া/tainted query দিয়ে SQL injection",
    "Tainted or concatenated data reaches a SQL execution sink.",
    "Tainted বা জোড়া দেওয়া data SQL চালানোর জায়গায় পৌঁছেছে।",
    "Use PreparedStatement with ? placeholders and bind parameters.",
    "PreparedStatement-এ ? placeholder দিয়ে parameter bind করুন।",
    "Constant-only concatenation of fixed fragments is not flagged as confirmed.",
    "Sink call with tainted or non-constant concatenated argument."),
  jvRule("SRC-058", "sql-injection", "HIGH", "CWE-89", JV_A03,
    "SQL string built by concatenation", "Concatenation দিয়ে SQL string বানানো",
    "A SQL statement string is assembled with + concatenation of variables.",
    "SQL statement string variable জোড়া দিয়ে বানানো হয়েছে।",
    "Use parameterized queries instead of building SQL strings.",
    "SQL string না বানিয়ে parameterized query ব্যবহার করুন।",
    "Concatenating only string literals/constants is ignored.",
    "SQL keyword literal concatenated with a non-constant expression."),
  jvRule("SRC-051", "command-injection", "HIGH", "CWE-78", JV_A03,
    "OS command injection", "OS command injection",
    "Tainted data reaches Runtime.exec/ProcessBuilder, or a shell is invoked with built strings.",
    "Tainted data Runtime.exec/ProcessBuilder-এ পৌঁছেছে, বা shell জোড়া দেওয়া string দিয়ে ডাকা হয়েছে।",
    "Use argument arrays without a shell and allowlist-validate input.",
    "Shell ছাড়া argument array ব্যবহার করুন, input allowlist দিয়ে যাচাই করুন।",
    "Fixed command with fixed arguments is not flagged.",
    "Exec sink argument tainted, concatenated, or shell -c with built string."),
  jvRule("SRC-052", "unsafe-deserialization", "HIGH", "CWE-502", JV_A08,
    "Unsafe Java native deserialization", "Unsafe Java native deserialization",
    "ObjectInputStream/readObject deserializes data; untrusted bytes can lead to remote code execution via gadget chains.",
    "ObjectInputStream/readObject data deserialize করে; অবিশ্বস্ত bytes gadget chain দিয়ে code চালাতে পারে।",
    "Use JSON or another data-only format; if native serialization is unavoidable, use ObjectInputFilter allowlists.",
    "JSON বা data-only format ব্যবহার করুন; native serialization লাগলেই ObjectInputFilter allowlist দিন।",
    "Reading only trusted local files lowers risk but the pattern is still reported for review.",
    "ObjectInputStream construction or readObject/readResolve usage."),
  jvRule("SRC-053", "xxe", "MEDIUM", "CWE-611", JV_A05,
    "XXE: XML parser without external-entity hardening", "XXE: external-entity সুরক্ষা ছাড়া XML parser",
    "An XML parser factory is created without disabling DTDs/external entities in the same scope.",
    "একই scope-এ DTD/external entity বন্ধ না করে XML parser factory বানানো হয়েছে।",
    "Set disallow-doctype-decl or disable external general/parameter entities and XInclude.",
    "disallow-doctype-decl চালু করুন অথবা external entity ও XInclude বন্ধ করুন।",
    "Hardening in a helper method in another file may not be seen; reported as potential.",
    "Parser factory creation with no hardening call in the enclosing scope/file."),
  jvRule("SRC-054", "weak-crypto", "MEDIUM", "CWE-327", JV_A02,
    "Weak cipher (DES/RC4/ECB)", "দুর্বল cipher (DES/RC4/ECB)",
    "DES, RC4 or ECB mode does not provide adequate confidentiality.",
    "DES, RC4 বা ECB mode যথেষ্ট গোপনীয়তা দেয় না।",
    "Use AES-GCM (or ChaCha20-Poly1305) with a random IV/nonce.",
    "Random IV/nonce সহ AES-GCM (বা ChaCha20-Poly1305) ব্যবহার করুন।",
    "Legacy interoperability decryption may be intentional; still review.",
    "Cipher.getInstance with DES/RC4/ECB transformation string."),
  jvRule("SRC-055", "tls-verification", "HIGH", "CWE-295", JV_A02,
    "Permissive TLS trust manager / hostname verifier", "সব গ্রহণকারী TLS trust manager / hostname verifier",
    "A trust manager or hostname verifier accepts all certificates/hosts, enabling MITM attacks.",
    "Trust manager বা hostname verifier সব certificate/host গ্রহণ করে — MITM আক্রমণের সুযোগ।",
    "Use the platform default trust manager and hostname verification.",
    "Platform-এর default trust manager ও hostname যাচাই ব্যবহার করুন।",
    "A verifier that performs real checks is not flagged; unknown bodies are manual-review.",
    "Empty checkServerTrusted, verify() returning true, or ALLOW_ALL_* verifier."),
  jvRule("SRC-056", "path-traversal", "MEDIUM", "CWE-22", JV_A01,
    "Path traversal via tainted file path", "Tainted ফাইলের পথ দিয়ে path traversal",
    "User-controlled data is used as a file path without normalization/containment checks.",
    "Normalize/containment যাচাই ছাড়া user data ফাইলের পথ হিসেবে ব্যবহৃত হয়েছে।",
    "Normalize the resolved path and verify it stays inside the allowed base directory.",
    "পথ normalize করে অনুমোদিত base folder-এর ভিতরে আছে কিনা যাচাই করুন।",
    "Paths validated by a containment helper in the same scope are not flagged.",
    "File/Path/Files sink argument tainted or concatenated with input."),
  jvRule("SRC-057", "xss", "MEDIUM", "CWE-79", JV_A03,
    "Cross-site scripting via unescaped response output", "Escape ছাড়া response output দিয়ে XSS",
    "Tainted data is written to the HTTP response without HTML encoding.",
    "HTML encoding ছাড়া tainted data HTTP response-এ লেখা হয়েছে।",
    "Encode for HTML context (e.g. OWASP Java Encoder) or use a templating engine with auto-escaping.",
    "HTML context অনুযায়ী encode করুন (যেমন OWASP Java Encoder) বা auto-escaping template engine ব্যবহার করুন।",
    "Values passed through an encoder/sanitizer are not flagged.",
    "Response writer print/write/printf with tainted, unencoded argument."),
  jvRule("SRC-001", "hardcoded-secret", "HIGH", "CWE-798", JV_A07,
    "Hardcoded credential/secret", "Hardcoded credential/secret",
    "A password, key or token literal is embedded in source code.",
    "Password, key বা token সরাসরি source code-এ লেখা আছে।",
    "Load secrets from environment/secret manager and rotate the exposed value.",
    "Secret environment/secret manager থেকে নিন এবং ফাঁস হওয়া মান বদলে ফেলুন।",
    "Obvious placeholders (example, changeme, test) in test code may be false positives.",
    "Secret-named variable/field or credential API assigned a string literal (value redacted)."),
  jvRule("SRC-002", "hardcoded-secret", "CRITICAL", "CWE-798", JV_A07,
    "Private/cloud key material in code", "Code-এ private/cloud key",
    "Private key or cloud access key material appears in source.",
    "Source-এ private key বা cloud access key আছে।",
    "Remove and rotate the key immediately; use a secret manager.",
    "Key এখনই সরিয়ে rotate করুন; secret manager ব্যবহার করুন।",
    "Documentation examples with fake keys can match; verify manually.",
    "PEM private-key header or known cloud key format (value redacted)."),
  jvRule("SRC-013", "weak-crypto", "MEDIUM", "CWE-327", JV_A02,
    "Weak hash algorithm (MD5/SHA-1)", "দুর্বল hash algorithm (MD5/SHA-1)",
    "MD5/SHA-1 are collision-broken and unsuitable for security purposes.",
    "MD5/SHA-1 collision-ভাঙা, security কাজে উপযুক্ত নয়।",
    "Use SHA-256+ for integrity and bcrypt/Argon2/PBKDF2 for passwords.",
    "Integrity-তে SHA-256+, password-এ bcrypt/Argon2/PBKDF2 ব্যবহার করুন।",
    "Non-security checksums (cache keys) may be acceptable; review context.",
    "MessageDigest.getInstance(\"MD5\"/\"SHA-1\") or DigestUtils md5/sha1."),
  jvRule("JAVA-101", "ldap-injection", "HIGH", "CWE-90", JV_A03,
    "LDAP injection", "LDAP injection",
    "Tainted data is concatenated into an LDAP search filter.",
    "Tainted data LDAP search filter-এ জোড়া দেওয়া হয়েছে।",
    "Escape LDAP filter metacharacters or use parameterized directory APIs.",
    "LDAP filter metacharacter escape করুন বা parameterized API ব্যবহার করুন।",
    "Constant filters are not flagged.",
    "DirContext.search / LdapTemplate search with tainted/concatenated filter."),
  jvRule("JAVA-102", "xpath-injection", "HIGH", "CWE-643", JV_A03,
    "XPath injection", "XPath injection",
    "Tainted data is concatenated into an XPath expression.",
    "Tainted data XPath expression-এ জোড়া দেওয়া হয়েছে।",
    "Use XPath variables (XPathVariableResolver) instead of concatenation.",
    "Concatenation-এর বদলে XPath variable ব্যবহার করুন।",
    "Constant expressions are not flagged.",
    "XPath compile/evaluate with tainted/concatenated argument."),
  jvRule("JAVA-103", "code-injection", "CRITICAL", "CWE-917", JV_A03,
    "Unsafe expression evaluation (SpEL/OGNL/MVEL/EL)", "Unsafe expression evaluation (SpEL/OGNL/MVEL/EL)",
    "User-controlled text is evaluated as an expression language program.",
    "User-নিয়ন্ত্রিত text expression language program হিসেবে চালানো হচ্ছে।",
    "Never evaluate user input as expressions; use SimpleEvaluationContext with restricted access if SpEL is required.",
    "User input কখনো expression হিসেবে চালাবেন না; SpEL লাগলে সীমিত SimpleEvaluationContext ব্যবহার করুন।",
    "Constant developer-written expressions are lower risk and reported as potential only when tainted.",
    "Expression parser parseExpression/eval with tainted argument."),
  jvRule("JAVA-104", "code-injection", "HIGH", "CWE-1336", JV_A03,
    "Server-side template injection pattern", "Server-side template injection pattern",
    "Tainted data is used as a template (not as a template variable).",
    "Tainted data template হিসেবে ব্যবহৃত হয়েছে (variable হিসেবে নয়)।",
    "Keep templates developer-controlled; pass user data only as escaped variables.",
    "Template developer-নিয়ন্ত্রণে রাখুন; user data শুধু escaped variable হিসেবে দিন।",
    "Rendering a fixed template name with a model is safe and not flagged.",
    "Template engine process/evaluate/render with tainted template text/name."),
  jvRule("JAVA-105", "weak-config", "MEDIUM", "CWE-377", JV_A05,
    "Insecure temporary file handling", "অনিরাপদ temporary ফাইল ব্যবহার",
    "Predictable temp file names/paths in shared directories allow symlink attacks.",
    "Shared folder-এ অনুমানযোগ্য temp ফাইলের নাম symlink আক্রমণের সুযোগ দেয়।",
    "Use Files.createTempFile with restrictive permissions in a private directory.",
    "Private folder-এ সীমিত permission সহ Files.createTempFile ব্যবহার করুন।",
    "Files.createTempFile itself is safe; only predictable/manual patterns flag.",
    "Manual /tmp path construction or createTempFile with tainted prefix/suffix."),
  jvRule("JAVA-106", "weak-auth", "MEDIUM", "CWE-208", JV_A07,
    "Plaintext password comparison", "Plaintext password তুলনা",
    "Passwords are compared as plaintext (equals/==), implying reversible/plain storage.",
    "Password plaintext হিসেবে তুলনা হচ্ছে — মানে plain/reversible সংরক্ষণের ইঙ্গিত।",
    "Store a salted slow hash (bcrypt/Argon2) and verify with the encoder's matches().",
    "Salted slow hash (bcrypt/Argon2) রাখুন, encoder-এর matches() দিয়ে যাচাই করুন।",
    "Comparing non-password tokens with MessageDigest.isEqual is safe.",
    "password-named value compared with equals/== to another value."),
  jvRule("JAVA-107", "weak-auth", "MEDIUM", "CWE-614", JV_A07,
    "Insecure session/cookie configuration", "অনিরাপদ session/cookie configuration",
    "Cookies without Secure/HttpOnly or sessions that never expire weaken session protection.",
    "Secure/HttpOnly ছাড়া cookie বা কখনো শেষ না হওয়া session সুরক্ষা দুর্বল করে।",
    "Set Secure + HttpOnly (+ SameSite) on session cookies and a finite session timeout.",
    "Session cookie-তে Secure + HttpOnly (+ SameSite) ও নির্দিষ্ট timeout দিন।",
    "Non-session preference cookies may not need HttpOnly; review.",
    "setSecure(false)/setHttpOnly(false) or setMaxInactiveInterval(-1/0)."),
  jvRule("JAVA-108", "weak-auth", "HIGH", "CWE-256", JV_A07,
    "Unsafe password storage", "অনিরাপদ password সংরক্ষণ",
    "A raw password is set/persisted without a password encoder in the same scope.",
    "একই scope-এ password encoder ছাড়া raw password set/save হচ্ছে।",
    "Encode with BCryptPasswordEncoder/Argon2 before persisting.",
    "Save করার আগে BCryptPasswordEncoder/Argon2 দিয়ে encode করুন।",
    "Encoding in a service layer in another file may not be seen; potential only.",
    "setPassword(raw/tainted) with no encode() call in scope."),
  jvRule("JAVA-109", "weak-crypto", "HIGH", "CWE-916", JV_A02,
    "Fast hash used for passwords", "Password-এ fast hash ব্যবহার",
    "SHA-256/MD5-style fast hashing of passwords allows rapid offline cracking.",
    "Password-এ SHA-256/MD5 জাতীয় fast hash offline cracking সহজ করে।",
    "Use bcrypt, Argon2id or PBKDF2 with a per-password salt.",
    "Per-password salt সহ bcrypt, Argon2id বা PBKDF2 ব্যবহার করুন।",
    "Hashing non-password data with SHA-256 is fine.",
    "Digest of a password-named value without a password KDF."),
  jvRule("JAVA-110", "weak-crypto", "HIGH", "CWE-321", JV_A02,
    "Hardcoded cryptographic key/IV", "Hardcoded cryptographic key/IV",
    "A literal key or IV is embedded in code; anyone with the code can decrypt.",
    "Literal key/IV code-এ আছে; code পেলেই decrypt করা যাবে।",
    "Generate keys with KeyGenerator and store them in a KMS/secret manager; random IV per message.",
    "KeyGenerator দিয়ে key বানিয়ে KMS/secret manager-এ রাখুন; প্রতি message-এ random IV।",
    "Test vectors in unit tests may be intentional.",
    "SecretKeySpec/IvParameterSpec built from a string/byte literal."),
  jvRule("JAVA-111", "weak-crypto", "MEDIUM", "CWE-338", JV_A02,
    "Insecure randomness for security values", "Security মানে অনিরাপদ randomness",
    "java.util.Random/Math.random are predictable and must not generate tokens/OTPs/keys.",
    "java.util.Random/Math.random অনুমানযোগ্য — token/OTP/key বানানো যাবে না।",
    "Use SecureRandom for all security-sensitive values.",
    "Security-সংবেদনশীল সব মানে SecureRandom ব্যবহার করুন।",
    "Random for games/shuffling is fine; only security contexts flag.",
    "Random/Math.random feeding a token/password/otp/session/key value."),
  jvRule("JAVA-112", "tls-verification", "MEDIUM", "CWE-327", JV_A02,
    "Weak TLS protocol version", "দুর্বল TLS protocol version",
    "SSLv3/TLS 1.0/1.1 are deprecated and vulnerable.",
    "SSLv3/TLS 1.0/1.1 পুরনো ও ঝুঁকিপূর্ণ।",
    "Require TLS 1.2 or newer (SSLContext.getInstance(\"TLSv1.3\") / \"TLS\").",
    "TLS 1.2 বা নতুন বাধ্যতামূলক করুন।",
    "Explicitly listing TLSv1.2+ alongside is safe.",
    "SSLContext/setEnabledProtocols naming SSL/TLSv1/TLSv1.1 only."),
  jvRule("JAVA-113", "code-injection", "HIGH", "CWE-470", JV_A08,
    "Reflection with user-controlled class/method", "User-নিয়ন্ত্রিত class/method দিয়ে reflection",
    "Class.forName/Method.invoke with tainted names lets attackers reach unintended code.",
    "Tainted নাম দিয়ে Class.forName/Method.invoke অনাকাঙ্ক্ষিত code-এ পৌঁছাতে দেয়।",
    "Allowlist class/method names; avoid reflection on user input.",
    "Class/method নাম allowlist করুন; user input-এ reflection এড়ান।",
    "Reflection over fixed developer classes is not flagged.",
    "Class.forName/getMethod/invoke with tainted argument."),
  jvRule("JAVA-114", "code-injection", "HIGH", "CWE-470", JV_A08,
    "Unsafe dynamic class loading", "Unsafe dynamic class loading",
    "Loading classes from user-controlled URLs/bytes executes untrusted code.",
    "User-নিয়ন্ত্রিত URL/bytes থেকে class load মানে অবিশ্বস্ত code চালানো।",
    "Load only signed, allowlisted artifacts from trusted repositories.",
    "শুধু signed, allowlisted artifact বিশ্বস্ত repository থেকে load করুন।",
    "URLClassLoader over fixed trusted paths is potential only.",
    "URLClassLoader/defineClass with tainted URL or bytes."),
  jvRule("JAVA-115", "ldap-injection", "HIGH", "CWE-74", JV_A03,
    "JNDI injection", "JNDI injection",
    "Tainted data in JNDI lookup can trigger remote codebase loading (Log4Shell class).",
    "JNDI lookup-এ tainted data remote codebase load করাতে পারে (Log4Shell জাতীয়)।",
    "Never pass user input to JNDI lookups; disable remote codebase loading.",
    "User input JNDI lookup-এ দেবেন না; remote codebase loading বন্ধ রাখুন।",
    "Constant lookup names are safe.",
    "InitialContext/DirContext lookup with tainted argument."),
  jvRule("JAVA-116", "unsafe-deserialization", "LOW", "CWE-359", JV_A08,
    "Serializable class with sensitive fields", "Sensitive field সহ Serializable class",
    "Serializable classes carrying passwords/secrets can leak them via serialized bytes.",
    "Password/secret বহনকারী Serializable class serialized bytes দিয়ে তা ফাঁস করতে পারে।",
    "Mark sensitive fields transient and avoid Java serialization for secrets.",
    "Sensitive field transient করুন, secret-এ Java serialization এড়ান।",
    "DTOs without sensitive fields are not flagged.",
    "implements Serializable + password/secret/token field not transient."),
  jvRule("JAVA-117", "open-redirect", "MEDIUM", "CWE-601", JV_A01,
    "Open redirect", "Open redirect",
    "Redirecting to a user-controlled URL enables phishing.",
    "User-নিয়ন্ত্রিত URL-এ redirect phishing-এর সুযোগ দেয়।",
    "Allowlist redirect targets or use relative paths only.",
    "Redirect target allowlist করুন বা শুধু relative path ব্যবহার করুন।",
    "Redirects to constant paths are safe.",
    "sendRedirect/redirect: with tainted value."),
  jvRule("JAVA-118", "ssrf", "HIGH", "CWE-918", JV_A10,
    "Server-side request forgery (SSRF)", "Server-side request forgery (SSRF)",
    "The server fetches a user-controlled URL, reaching internal services.",
    "Server user-নিয়ন্ত্রিত URL fetch করে — ভিতরের service-এ পৌঁছাতে পারে।",
    "Allowlist hosts, block private/link-local IPs, disable redirects to internal addresses.",
    "Host allowlist করুন, private IP block করুন, internal redirect বন্ধ রাখুন।",
    "Fetching fixed developer URLs is safe.",
    "URL/HttpClient/RestTemplate fetch of tainted URL."),
  jvRule("JAVA-119", "info-exposure", "LOW", "CWE-209", JV_A05,
    "Information exposure via stack trace/error detail", "Stack trace/error detail দিয়ে তথ্য ফাঁস",
    "Stack traces or internal errors returned to users aid attackers.",
    "User-কে stack trace/internal error দিলে আক্রমণকারীর সুবিধা হয়।",
    "Log details server-side; return a generic error message.",
    "Detail server-এ log করুন; user-কে সাধারণ error message দিন।",
    "printStackTrace to server logs only is lower risk (informational).",
    "printStackTrace or exception message written to response."),
  jvRule("JAVA-120", "info-exposure", "MEDIUM", "CWE-532", JV_A05,
    "Sensitive data in logs", "Log-এ sensitive data",
    "Passwords/tokens/secrets written to logs are exposed to log readers.",
    "Log-এ লেখা password/token/secret log পাঠকের কাছে ফাঁস হয়।",
    "Never log secrets; mask identifiers.",
    "Secret কখনো log করবেন না; identifier mask করুন।",
    "Logging that an event happened (without the value) is safe.",
    "Logger/System.out call containing a password/token/secret value."),
  jvRule("JAVA-121", "weak-config", "MEDIUM", "CWE-319", JV_A02,
    "Cleartext HTTP communication", "Cleartext HTTP যোগাযোগ",
    "Plain http:// endpoints expose data to network attackers.",
    "Plain http:// endpoint network আক্রমণকারীর কাছে data ফাঁস করে।",
    "Use https:// for all external communication.",
    "সব বাইরের যোগাযোগে https:// ব্যবহার করুন।",
    "localhost/test URLs are informational only.",
    "http:// literal used as a request/base URL."),
  jvRule("JAVA-122", "weak-config", "MEDIUM", "CWE-470", JV_A05,
    "Reflection access-control bypass (setAccessible)", "Reflection দিয়ে access-control bypass (setAccessible)",
    "setAccessible(true) breaks encapsulation and can reach private internals.",
    "setAccessible(true) encapsulation ভেঙে private ভিতরে পৌঁছাতে পারে।",
    "Avoid setAccessible; use public APIs or proper module opens.",
    "setAccessible এড়ান; public API বা সঠিক module opens ব্যবহার করুন।",
    "Frameworks/tests sometimes need it; review context.",
    "setAccessible(true) call."),
  jvRule("JAVA-124", "path-traversal", "HIGH", "CWE-22", JV_A01,
    "Zip Slip (archive entry path traversal)", "Zip Slip (archive entry path traversal)",
    "Archive entry names used as paths without containment checks write outside the target directory.",
    "Containment যাচাই ছাড়া archive entry নাম পথ হিসেবে ব্যবহারে target folder-এর বাইরে লেখা যায়।",
    "Normalize each entry path and verify containment before writing.",
    "লেখার আগে প্রতিটা entry পথ normalize করে containment যাচাই করুন।",
    "Entries checked with startsWith(base) in scope are not flagged.",
    "ZipEntry.getName() flowing into File/Path without containment check."),
  jvRule("JAVA-125", "unsafe-deserialization", "HIGH", "CWE-502", JV_A08,
    "Unsafe YAML/XML/XStream deserialization", "Unsafe YAML/XML/XStream deserialization",
    "SnakeYAML load(), XMLDecoder or XStream fromXML on untrusted data can instantiate arbitrary types.",
    "অবিশ্বস্ত data-তে SnakeYAML load(), XMLDecoder বা XStream fromXML যেকোনো type বানাতে পারে।",
    "Use SafeConstructor/LoaderOptions with restricted types, or JSON.",
    "সীমিত type সহ SafeConstructor/LoaderOptions, বা JSON ব্যবহার করুন।",
    "SafeConstructor usage is not flagged.",
    "new Yaml().load / XMLDecoder / XStream.fromXML pattern."),
  jvRule("JAVA-126", "weak-auth", "HIGH", "CWE-347", JV_A07,
    "JWT verification weakness", "JWT যাচাই দুর্বলতা",
    "Parsing JWTs without signature verification or with a weak/hardcoded secret allows forgery.",
    "Signature যাচাই ছাড়া বা দুর্বল/hardcoded secret দিয়ে JWT parse জালিয়াতির সুযোগ দেয়।",
    "Verify signatures with a strong key from a secret manager; reject alg=none.",
    "Secret manager-এর শক্তিশালী key দিয়ে signature যাচাই করুন; alg=none বাতিল করুন।",
    "Decoding claims only for display (not authorization) is lower risk.",
    "parseClaimsJwt/alg none/short literal signing secret."),
  /* ---- Spring ---- */
  jvRule("JAVA-201", "weak-auth", "HIGH", "CWE-862", JV_A01,
    "Spring Security permitAll on sensitive path", "Sensitive path-এ Spring Security permitAll",
    "Sensitive endpoints (admin/actuator/api/internal) are permitted without authentication.",
    "Sensitive endpoint (admin/actuator/api/internal) authentication ছাড়া খোলা।",
    "Require authentication/roles for sensitive paths; permitAll only for truly public resources.",
    "Sensitive path-এ authentication/role বাধ্যতামূলক করুন; permitAll শুধু সত্যিকারের public resource-এ।",
    "Public assets/login/health permitAll is normal and not flagged.",
    "requestMatchers(sensitive).permitAll() chain."),
  jvRule("JAVA-202", "weak-auth", "MEDIUM", "CWE-352", JV_A01,
    "Spring CSRF protection disabled", "Spring CSRF সুরক্ষা বন্ধ",
    "CSRF disabled: dangerous with cookie/session auth; usually acceptable for stateless token APIs — context decides.",
    "CSRF বন্ধ: cookie/session auth-এ বিপজ্জনক; stateless token API-তে সাধারণত চলতে পারে — context-ই সিদ্ধান্ত।",
    "Keep CSRF enabled for browser/session apps; for stateless APIs document the token model.",
    "Browser/session app-এ CSRF চালু রাখুন; stateless API হলে token model document করুন।",
    "Stateless JWT APIs are reported informational/manual-review, not vulnerable.",
    "csrf disable/customizer in SecurityFilterChain scope."),
  jvRule("JAVA-203", "weak-config", "HIGH", "CWE-942", JV_A05,
    "CORS wildcard with credentials", "Credentials সহ CORS wildcard",
    "allowedOrigins(\"*\") with allowCredentials(true) exposes authenticated responses to any site.",
    "allowCredentials(true) সহ allowedOrigins(\"*\") যেকোনো site-কে authenticated response দেয়।",
    "List explicit trusted origins when credentials are allowed.",
    "Credentials অনুমতি থাকলে নির্দিষ্ট বিশ্বস্ত origin তালিকা দিন।",
    "Wildcard without credentials is lower severity (potential).",
    "CORS config combining * origin and credentials."),
  jvRule("JAVA-204", "weak-auth", "HIGH", "CWE-916", JV_A07,
    "NoOp/plaintext password encoder", "NoOp/plaintext password encoder",
    "NoOpPasswordEncoder stores/compares passwords in plaintext.",
    "NoOpPasswordEncoder password plaintext-এ রাখে/তুলনা করে।",
    "Use BCryptPasswordEncoder (or Argon2) via PasswordEncoderFactories.",
    "PasswordEncoderFactories দিয়ে BCryptPasswordEncoder (বা Argon2) ব্যবহার করুন।",
    "Test-only in-memory users may use it; still remove before production.",
    "NoOpPasswordEncoder reference."),
  jvRule("JAVA-205", "weak-config", "HIGH", "CWE-200", JV_A05,
    "Spring Actuator endpoints exposed", "Spring Actuator endpoint উন্মুক্ত",
    "Exposing all actuator endpoints (env/heapdump/threaddump) leaks internals and secrets.",
    "সব actuator endpoint (env/heapdump) খোলা থাকলে ভিতরের তথ্য/secret ফাঁস হয়।",
    "Expose only health/info and protect actuator with authentication.",
    "শুধু health/info খুলুন, actuator authentication দিয়ে সুরক্ষিত রাখুন।",
    "health-only exposure is safe.",
    "management.endpoints.web.exposure.include=* or sensitive endpoints."),
  jvRule("JAVA-206", "weak-auth", "MEDIUM", "CWE-862", JV_A01,
    "Missing method-level authorization on sensitive controller", "Sensitive controller-এ method-level authorization নেই",
    "Sensitive controller methods lack @PreAuthorize/@Secured; URL rules may still protect them — verify.",
    "Sensitive controller method-এ @PreAuthorize/@Secured নেই; URL rule হয়তো সুরক্ষা দিচ্ছে — যাচাই করুন।",
    "Add @PreAuthorize role checks (defense in depth) on sensitive operations.",
    "Sensitive কাজে @PreAuthorize role check যোগ করুন (defense in depth)।",
    "URL-based authorization in SecurityFilterChain can fully cover this; potential only.",
    "Sensitive mapping without method security annotation."),
  jvRule("JAVA-207", "weak-auth", "CRITICAL", "CWE-862", JV_A01,
    "Spring Security anyRequest permitAll", "Spring Security anyRequest permitAll",
    "anyRequest().permitAll() disables authentication for the whole application.",
    "anyRequest().permitAll() পুরো application-এর authentication বন্ধ করে দেয়।",
    "Use anyRequest().authenticated() and permit only public paths explicitly.",
    "anyRequest().authenticated() ব্যবহার করুন, শুধু public path আলাদা করে permit করুন।",
    "Fully public read-only sites may intend this; confirm intent.",
    "anyRequest().permitAll() chain."),
  jvRule("JAVA-208", "weak-config", "MEDIUM", "CWE-693", JV_A05,
    "Spring Security headers disabled", "Spring Security header বন্ধ",
    "Disabling security headers/frame options removes clickjacking and sniffing protections.",
    "Security header/frame options বন্ধ করলে clickjacking/sniffing সুরক্ষা থাকে না।",
    "Keep default headers; relax frameOptions only for specific embed needs (sameOrigin).",
    "Default header রাখুন; embed দরকারে শুধু sameOrigin frameOptions শিথিল করুন।",
    "sameOrigin frame options is acceptable and not flagged as confirmed.",
    "headers().disable() or frameOptions().disable()."),
  jvRule("JAVA-209", "hardcoded-secret", "HIGH", "CWE-798", JV_A07,
    "Hardcoded remember-me / signing key", "Hardcoded remember-me / signing key",
    "A literal remember-me or signing key lets anyone forge persistent-login cookies/tokens.",
    "Literal remember-me/signing key দিয়ে যে কেউ persistent-login cookie/token জাল করতে পারে।",
    "Load the key from a secret manager and rotate it.",
    "Key secret manager থেকে নিন এবং rotate করুন।",
    "Keys loaded from configuration properties are not flagged.",
    "rememberMe().key(\"literal\") or signing key literal."),
  /* ---- Dependencies ---- */
  jvRule("JAVA-301", "dependency", "MEDIUM", "CWE-1104", JV_A08,
    "Dynamic/unpinned dependency version", "Dynamic/unpinned dependency version",
    "Versions like +, latest or ranges make builds non-reproducible and can pull compromised releases.",
    "+, latest বা range version build অনিশ্চিত করে, ক্ষতিগ্রস্ত release টানতে পারে।",
    "Pin exact versions and use a lockfile/dependency verification.",
    "নির্দিষ্ট version pin করুন, lockfile/dependency verification ব্যবহার করুন।",
    "SNAPSHOT in internal development is informational.",
    "Dependency version containing +/latest/range."),
  jvRule("JAVA-302", "dependency", "HIGH", "CWE-319", JV_A08,
    "Plain-HTTP dependency repository", "Plain-HTTP dependency repository",
    "Artifacts fetched over http:// can be tampered with in transit.",
    "http:// দিয়ে আনা artifact পথে বদলানো যায়।",
    "Use https:// repositories with checksum/signature verification.",
    "Checksum/signature যাচাই সহ https:// repository ব্যবহার করুন।",
    "Internal mirrors on isolated networks are lower risk; still migrate to HTTPS.",
    "Repository URL starting with http://."),
  jvRule("JAVA-303", "dependency", "HIGH", "CWE-1104", JV_A08,
    "Known-vulnerable dependency (imported intel)", "পরিচিত দুর্বল dependency (imported intel)",
    "A dependency version matches an advisory in the imported threat-intelligence dataset.",
    "Dependency version imported threat-intelligence dataset-এর advisory-র সাথে মিলেছে।",
    "Upgrade to a fixed version named in the advisory.",
    "Advisory-তে বলা fixed version-এ upgrade করুন।",
    "Matches come only from user-imported intel; the shipped dataset is empty.",
    "Dependency coordinates+version inside an imported advisory range."),
  jvRule("JAVA-304", "dependency", "LOW", "CWE-1104", JV_A08,
    "Dependency without a resolvable version", "Version বোঝা যায় না এমন dependency",
    "No version and no parent/BOM management found; the resolved version is unpredictable.",
    "Version নেই, parent/BOM management-ও পাওয়া যায়নি; কোন version আসবে অনিশ্চিত।",
    "Declare a version or manage it via parent/BOM dependencyManagement.",
    "Version ঘোষণা করুন অথবা parent/BOM dependencyManagement দিয়ে পরিচালনা করুন।",
    "Versions managed in an unscanned parent POM may exist; informational.",
    "Dependency declaration with empty/unresolved version."),
  jvRule("JAVA-305", "dependency", "MEDIUM", "CWE-1104", JV_A08,
    "Risky dependency scope/source (system/file)", "ঝুঁকিপূর্ণ dependency scope/source (system/file)",
    "System-scope or file-path dependencies bypass repository integrity checks.",
    "System-scope বা file-path dependency repository integrity যাচাই এড়িয়ে যায়।",
    "Publish artifacts to a trusted repository and depend on pinned coordinates.",
    "Artifact বিশ্বস্ত repository-তে প্রকাশ করে pinned coordinate ব্যবহার করুন।",
    "Local development jars may be temporary; remove before release.",
    "scope=system or systemPath/file dependency."),
];

export const JAVA_RULE_MAP = new Map(JAVA_RULES.map((r) => [r.id, r]));

/* ============================ options ============================ */
export interface JavaIntelEntry {
  name: string; affected: string; id: string; severity?: Severity;
  source?: string; dataset?: string; updatedAt?: string;
}
export interface JavaCustomRule {
  id: string;
  /** Declarative only — matched against AST call names. No code runs. */
  sinkMethod?: string;
  annotation?: string;
  stringContains?: string;
  severity?: Severity;
  message?: string;
}
export interface JavaOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: JavaCustomRule[];
  intelEntries?: JavaIntelEntry[];
  datasetFreshness?: string;
  shouldCancel?: () => boolean;
  maxFiles?: number;
}

/* ============================ analysis helpers ============================ */
function jvWalkOrdered(node: JavaNode, visit: (n: JavaNode) => void): void {
  visit(node);
  for (const a of node.annotations ?? []) jvWalkOrdered(a, visit);
  if (node.target) jvWalkOrdered(node.target, visit);
  for (const a of node.args ?? []) jvWalkOrdered(a, visit);
  for (const c of node.children) jvWalkOrdered(c, visit);
}
function jvCollect(root: JavaNode, kind: string): JavaNode[] {
  const out: JavaNode[] = [];
  jvWalkOrdered(root, (n) => { if (n.kind === kind) out.push(n); });
  return out;
}
function jvAnnNames(n: JavaNode): string[] {
  return (n.annotations ?? []).map((a) => a.name ?? "");
}
function jvStringArgs(n: JavaNode): string[] {
  const out: string[] = [];
  const collect = (x: JavaNode) => {
    if (x.kind === "string" && x.value !== undefined) out.push(x.value);
    for (const c of x.children) collect(c);
    for (const a of x.args ?? []) collect(a);
  };
  for (const a of n.args ?? []) collect(a);
  for (const c of n.children) collect(c);
  return out;
}

interface JvScope {
  node: JavaNode;           // method / field / initializer / fragment
  classNode?: JavaNode;
  name: string;
}
interface JvMethodSummary {
  returnsTaintedParam: boolean;
  returnsSource: boolean;
  sanitizes: boolean;
}

const JV_SOURCE_CALLS = new Set([
  "getParameter", "getParameterValues", "getParameterMap", "getHeader",
  "getHeaders", "getQueryString", "getRequestURI", "getRequestURL",
  "getPathInfo", "getCookies", "getInputStream", "getReader",
  "nextLine", "next", "readLine", "getenv", "getProperty",
]);
const JV_SANITIZER_CALLS = new Set([
  "encodeForHTML", "encodeForHtml", "forHtml", "forHtmlAttribute",
  "forJavaScript", "escapeHtml", "escapeHtml4",
  "escapeXml", "sanitize", "clean", "encode", "quote", "escapeSql",
  "parseInt", "parseLong", "parseDouble", "parseFloat", "valueOf",
  "fromString", "escapeLDAPSearchFilter", "escapeLDAPDN",
]);
const JV_TAINT_ANNOTATIONS = new Set([
  "RequestParam", "PathVariable", "RequestBody", "RequestHeader",
  "CookieValue", "ModelAttribute", "RequestPart",
]);

class JvAnalyzer {
  specs: FindingSpec[] = [];
  private seen = new Set<string>();
  private unit: JavaUnit;
  private options: JavaOptions;
  private summaries: Map<string, JvMethodSummary>;
  private constants: Map<string, string>;
  constructor(
    unit: JavaUnit, options: JavaOptions,
    summaries: Map<string, JvMethodSummary>,
    constants: Map<string, string>,
  ) {
    this.unit = unit; this.options = options;
    this.summaries = summaries; this.constants = constants;
  }

  emit(
    ruleId: string, node: JavaNode, classification: JavaClassification,
    confidence: number, detailEn = "", detailBn = "",
    severityOverride?: Severity,
  ): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly && !this.options.enabledOnly.includes(ruleId)) return;
    const meta = JAVA_RULE_MAP.get(ruleId);
    if (!meta) return;
    const key = `${ruleId}|${this.unit.filename}|${node.line}|${node.col}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    const rawLine = this.unit.lines[node.line - 1] ?? "";
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severityOverride ?? meta.severity,
      confidence, language: "java",
      analyzerVersion: JAVA_ANALYZER_VERSION,
      referenceValue: this.unit.filename,
      line: node.line, column: node.col,
      evidence: redact(rawLine.trim()).slice(0, 300),
      explanation: jvLs(
        `${meta.name.bn}। ${meta.description.bn}${detailBn ? " " + detailBn : ""} [${classification}; ${meta.cwe}]`,
        `${meta.name.en}. ${meta.description.en}${detailEn ? " " + detailEn : ""} [${classification}; ${meta.cwe}]`,
      ),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }

  /* ---- expression facts ---- */
  stringValue(e: JavaNode | undefined): string | null {
    if (!e) return null;
    if (e.kind === "string") return e.value ?? "";
    if (e.kind === "name") return this.constants.get(e.name ?? "") ?? null;
    if (e.kind === "field") return this.constants.get(e.name ?? "") ?? null;
    if (e.kind === "binary" && e.value === "+") {
      const a = this.stringValue(e.children[0]);
      const b = this.stringValue(e.children[1]);
      if (a !== null && b !== null) return a + b;
      return null;
    }
    if (e.kind === "cast") return this.stringValue(e.children[0]);
    return null;
  }
  /** Literal text fragments inside an expression (for SQL/http checks). */
  literalText(e: JavaNode | undefined): string {
    if (!e) return "";
    let out = "";
    jvWalkOrdered(e, (n) => {
      if (n.kind === "string") out += (n.value ?? "") + " ";
      if (n.kind === "name" || n.kind === "field") {
        const c = this.constants.get(n.name ?? "");
        if (c) out += c + " ";
      }
    });
    return out;
  }
  hasConcat(e: JavaNode | undefined): boolean {
    if (!e) return false;
    let found = false;
    jvWalkOrdered(e, (n) => {
      if (n.kind === "binary" && n.value === "+" &&
          this.stringValue(n) === null) found = true;
      if (n.kind === "call" && (n.name === "format" || n.name === "formatted")) found = true;
      if (n.kind === "call" && n.name === "append") found = true;
    });
    return found;
  }
  isTainted(e: JavaNode | undefined, env: Set<string>): boolean {
    if (!e) return false;
    let tainted = false;
    const visit = (n: JavaNode) => {
      if (tainted) return;
      if (n.kind === "name" && env.has(n.name ?? "")) { tainted = true; return; }
      if (n.kind === "call") {
        const name = n.name ?? "";
        if (JV_SOURCE_CALLS.has(name)) { tainted = true; return; }
        if (JV_SANITIZER_CALLS.has(name)) return; // sanitized subtree
        const summary = this.summaries.get(name);
        if (summary?.returnsSource) { tainted = true; return; }
        if (summary?.returnsTaintedParam &&
            (n.args ?? []).some((a) => this.isTainted(a, env))) {
          tainted = true; return;
        }
        if (summary?.sanitizes) return;
      }
      if (n.target) visit(n.target);
      for (const a of n.args ?? []) visit(a);
      for (const c of n.children) visit(c);
    };
    visit(e);
    return tainted;
  }
  exprNames(e: JavaNode | undefined): string[] {
    const names: string[] = [];
    if (e) jvWalkOrdered(e, (n) => {
      if (n.kind === "name" || n.kind === "field") names.push(n.name ?? "");
    });
    return names;
  }

  /* ---- scopes ---- */
  analyze(): FindingSpec[] {
    const scopes: JvScope[] = [];
    const types: JavaNode[] = [];
    const collectTypes = (n: JavaNode) => {
      if (n.kind === "type" || n.kind === "fragment") types.push(n);
      for (const c of n.children) collectTypes(c);
    };
    for (const t of this.unit.types) collectTypes(t);

    for (const type of types) {
      this.typeLevelRules(type);
      for (const member of type.children) {
        if (member.kind === "method" || member.kind === "initializer") {
          scopes.push({ node: member, classNode: type, name: member.name ?? "" });
        } else if (member.kind === "field" || member.kind === "fieldGroup") {
          scopes.push({ node: member, classNode: type, name: member.name ?? "" });
        }
      }
    }
    for (const scope of scopes) {
      if (this.options.shouldCancel?.()) break;
      this.analyzeScope(scope);
    }
    this.customRules(types);
    return this.specs;
  }

  typeLevelRules(type: JavaNode): void {
    const fields = type.children.flatMap((c) =>
      c.kind === "fieldGroup" ? c.children : c.kind === "field" ? [c] : []);
    // JAVA-116 Serializable + sensitive field
    if ((type.value ?? "").includes("Serializable")) {
      for (const f of fields) {
        if (/(password|secret|token|credential)/i.test(f.name ?? "") &&
            !(f.modifiers ?? []).includes("transient")) {
          this.emit("JAVA-116", f, "potential", 65);
        }
      }
    }
    // Hardcoded secret fields
    for (const f of fields) this.secretAssignment(f.name ?? "", f.children[0], f);
    // JAVA-206 sensitive controller without method security
    const anns = jvAnnNames(type);
    const isController = anns.includes("RestController") || anns.includes("Controller");
    if (isController) {
      const classPaths = (type.annotations ?? [])
        .filter((a) => a.name === "RequestMapping")
        .flatMap((a) => jvStringArgs(a)).join(" ");
      for (const m of type.children.filter((c) => c.kind === "method")) {
        const mAnns = jvAnnNames(m);
        const mapping = (m.annotations ?? []).filter((a) =>
          /Mapping$/.test(a.name ?? ""));
        if (!mapping.length) continue;
        const paths = classPaths + " " +
          mapping.flatMap((a) => jvStringArgs(a)).join(" ");
        const sensitive = /(admin|internal|actuator|manage|delete|config|users?\/)/i.test(paths);
        const secured = mAnns.some((a) =>
          ["PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed"].includes(a)) ||
          anns.some((a) => ["PreAuthorize", "Secured"].includes(a));
        if (sensitive && !secured) {
          this.emit("JAVA-206", m, "potential", 55,
            `Sensitive mapping '${paths.trim()}' has no method-level authorization.`,
            `Sensitive mapping '${paths.trim()}'-এ method-level authorization নেই।`);
        }
      }
    }
  }

  secretAssignment(name: string, init: JavaNode | undefined, node: JavaNode): void {
    if (!init) return;
    const value = this.stringValue(init);
    const text = this.literalText(init);
    if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(text) ||
        /\bAKIA[0-9A-Z]{16}\b/.test(text) || /\bgh[pousr]_[A-Za-z0-9]{20,}\b/.test(text)) {
      this.emit("SRC-002", node, "confirmed", 95);
      return;
    }
    if (value !== null && value.length >= 6 &&
        /(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|credential)/i.test(name) &&
        !/^(example|changeme|placeholder|test|dummy|redacted|\$\{|<)/i.test(value) &&
        !/(example|placeholder|changeme)/i.test(value)) {
      this.emit("SRC-001", node, "confirmed", 85,
        "Value redacted in evidence.", "Evidence-তে মান ঢাকা আছে।");
    }
  }

  analyzeScope(scope: JvScope): void {
    const root = scope.node;
    const env = new Set<string>();          // tainted variables
    const varTypes = new Map<string, string>();
    const builderTaint = new Set<string>(); // StringBuilder vars
    const concatVars = new Set<string>();
    const classAnns = scope.classNode ? jvAnnNames(scope.classNode) : [];
    const isController = classAnns.includes("RestController") ||
      classAnns.includes("Controller");

    for (const p of root.params ?? []) {
      varTypes.set(p.name, p.typeName);
      if (p.annotations.some((a) => JV_TAINT_ANNOTATIONS.has(a)) ||
          (isController && !/^(HttpServletRequest|HttpServletResponse|Model|Principal|Authentication|BindingResult)$/.test(p.typeName))) {
        env.add(p.name);
      }
    }
    // Ordered assignments build the taint environment.
    jvWalkOrdered(root, (n) => {
      if (n.kind === "var" && n.name) {
        varTypes.set(n.name, n.typeName ?? "");
        const init = n.children[0];
        if (init && this.isTainted(init, env)) env.add(n.name);
        if (init?.kind === "new" && /StringBuilder|StringBuffer/.test(init.typeName ?? "")) {
          if ((init.args ?? []).some((a) => this.isTainted(a, env))) {
            builderTaint.add(n.name); env.add(n.name);
          }
        }
        if (init && this.hasConcat(init)) concatVars.add(n.name);
        this.secretAssignment(n.name, init, n);
        // SRC-058 SQL concatenation at assignment
        if (init && this.hasConcat(init) &&
            /\b(SELECT|INSERT INTO|UPDATE|DELETE FROM|DROP TABLE)\b/i.test(this.literalText(init))) {
          this.emit("SRC-058", n, "potential", 75);
        }
      }
      if (n.kind === "assign") {
        const [lhs, rhs] = n.children;
        const lhsName = lhs?.kind === "name" || lhs?.kind === "field"
          ? lhs.name ?? "" : "";
        if (lhsName && rhs && this.isTainted(rhs, env)) env.add(lhsName);
        if (lhsName && n.value === "+=" && rhs && this.isTainted(rhs, env)) {
          env.add(lhsName);
        }
        if (lhsName && rhs && this.hasConcat(rhs)) concatVars.add(lhsName);
        if (lhsName) this.secretAssignment(lhsName, rhs, n);
        if (rhs && this.hasConcat(rhs) &&
            /\b(SELECT|INSERT INTO|UPDATE|DELETE FROM|DROP TABLE)\b/i.test(this.literalText(rhs))) {
          this.emit("SRC-058", n, "potential", 75);
        }
      }
      if (n.kind === "call" && n.name === "append") {
        const targetName = n.target?.kind === "name" ? n.target.name ?? "" : "";
        if (targetName && (n.args ?? []).some((a) => this.isTainted(a, env))) {
          builderTaint.add(targetName); env.add(targetName);
        }
      }
    });

    const calls = jvCollect(root, "call");
    const news = jvCollect(root, "new");
    const callNames = new Set(calls.map((c) => c.name ?? ""));
    const scopeText = this.unit.lines
      .slice(Math.max(0, root.line - 1), root.line + 400).join("\n");
    const ctx = { env, varTypes, callNames, scope, scopeText, builderTaint, concatVars };
    for (const call of calls) this.callRules(call, ctx);
    for (const nw of news) this.newRules(nw, ctx);
    this.springRules(calls, ctx);
    this.scopeRules(root, calls, ctx);
  }

  private argTaint(call: JavaNode, env: Set<string>): boolean {
    return (call.args ?? []).some((a) => this.isTainted(a, env));
  }
  private argConcat(call: JavaNode, concatVars?: Set<string>): boolean {
    return (call.args ?? []).some((a) => this.hasConcat(a) ||
      this.exprNames(a).some((n) => concatVars?.has(n)));
  }
  private targetType(call: JavaNode, varTypes: Map<string, string>): string {
    const t = call.target;
    if (!t) return "";
    if (t.kind === "name") return varTypes.get(t.name ?? "") ?? t.name ?? "";
    if (t.kind === "field") return t.name ?? "";
    if (t.kind === "call") return t.name ?? "";
    if (t.kind === "new") return t.typeName ?? "";
    return "";
  }
  private chainNames(call: JavaNode): string[] {
    const names: string[] = [];
    let cur: JavaNode | undefined = call;
    while (cur) {
      if (cur.kind === "call") names.push(cur.name ?? "");
      cur = cur.target;
    }
    return names;
  }
  private chainStringArgs(call: JavaNode): string[] {
    const out: string[] = [];
    let cur: JavaNode | undefined = call;
    while (cur) {
      if (cur.kind === "call") out.push(...jvStringArgs(cur));
      cur = cur.target;
    }
    return out;
  }

  callRules(
    call: JavaNode,
    ctx: { env: Set<string>; varTypes: Map<string, string>;
      callNames: Set<string>; scope: JvScope; scopeText: string;
      builderTaint: Set<string>; concatVars: Set<string> },
  ): void {
    const name = call.name ?? "";
    const tainted = this.argTaint(call, ctx.env);
    const concat = this.argConcat(call, ctx.concatVars);
    const argText = (call.args ?? []).map((a) => this.literalText(a)).join(" ");
    const targetType = this.targetType(call, ctx.varTypes);

    // SQL sinks
    if (["executeQuery", "executeUpdate", "execute", "executeLargeUpdate",
      "prepareStatement", "prepareCall", "nativeQuery", "createQuery",
      "createNativeQuery", "query", "queryForObject", "queryForList",
      "update", "batchUpdate"].includes(name)) {
      const sqlish = /\b(SELECT|INSERT|UPDATE|DELETE|DROP|WHERE|FROM)\b/i.test(argText) ||
        ["executeQuery", "executeUpdate", "prepareStatement", "createNativeQuery"].includes(name);
      if (sqlish && (tainted || concat)) {
        this.emit("SRC-050", call, tainted ? "confirmed" : "potential",
          tainted ? 90 : 75);
      }
    }
    // Command execution
    if ((name === "exec" && /Runtime/.test(targetType + this.chainNames(call).join(" "))) ||
        name === "exec") {
      if (tainted || concat) {
        this.emit("SRC-051", call, tainted ? "confirmed" : "potential", 85);
      } else if ((call.args ?? []).length &&
          /^(sh|bash|cmd)/.test(this.stringValue(call.args![0]) ?? "")) {
        this.emit("SRC-051", call, "potential", 65);
      }
    }
    if (name === "start" && /ProcessBuilder/.test(targetType)) {
      // handled at new ProcessBuilder
    }
    // Deserialization
    if (name === "readObject" || name === "readResolve") {
      this.emit("SRC-052", call, "potential", 80);
    }
    if (name === "load" && /Yaml/.test(targetType) &&
        !/SafeConstructor/.test(ctx.scopeText)) {
      this.emit("JAVA-125", call, tainted ? "confirmed" : "potential", 80);
    }
    if (name === "fromXML") this.emit("JAVA-125", call, "potential", 75);
    if (name === "readObject" && /XMLDecoder/.test(targetType)) {
      this.emit("JAVA-125", call, "potential", 80);
    }
    // XXE factories
    if (name === "newInstance" &&
        /DocumentBuilderFactory|SAXParserFactory|SAXTransformerFactory|TransformerFactory|XMLInputFactory|SchemaFactory|Validator/.test(targetType)) {
      const hardened = /disallow-doctype-decl|external-general-entities|external-parameter-entities|FEATURE_SECURE_PROCESSING|setXIncludeAware\s*\(\s*false|setExpandEntityReferences\s*\(\s*false|IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD/.test(ctx.scopeText);
      if (!hardened) this.emit("SRC-053", call, "potential", 70);
    }
    if (name === "newSAXParser" || name === "newDocumentBuilder") {
      const hardened = /disallow-doctype-decl|external-general-entities/.test(ctx.scopeText);
      if (!hardened) this.emit("SRC-053", call, "potential", 60);
    }
    // Crypto
    if (name === "getInstance" && /Cipher/.test(targetType)) {
      const algo = this.stringValue(call.args?.[0]) ?? argText;
      if (/\b(DES|DESede|RC4|ARCFOUR)\b/i.test(algo) || /\/ECB\//i.test(algo) ||
          /^AES$/i.test(algo.trim())) {
        this.emit("SRC-054", call, "confirmed", 85,
          `Transformation: ${algo.trim()}`, `Transformation: ${algo.trim()}`);
      }
    }
    if (name === "getInstance" && /MessageDigest/.test(targetType)) {
      const algo = (this.stringValue(call.args?.[0]) ?? "").toUpperCase();
      if (algo === "MD5" || algo === "SHA1" || algo === "SHA-1") {
        this.emit("SRC-013", call, "confirmed", 85);
      }
    }
    if ((name === "md5" || name === "sha1") && /DigestUtils/.test(targetType)) {
      this.emit("SRC-013", call, "confirmed", 85);
    }
    if (name === "digest" || name === "md5Hex" || name === "sha256Hex") {
      const names = (call.args ?? []).flatMap((a) => this.exprNames(a));
      if (names.some((n) => /password|passwd|pwd/i.test(n))) {
        this.emit("JAVA-109", call, "potential", 75);
      }
    }
    if (name === "getInstance" && /SSLContext/.test(targetType)) {
      const proto = this.stringValue(call.args?.[0]) ?? "";
      if (/^(SSL|SSLv3|TLSv1|TLSv1\.1|TLS1)$/i.test(proto.trim())) {
        this.emit("JAVA-112", call, "confirmed", 85);
      }
    }
    if (name === "setEnabledProtocols") {
      if (/SSLv3|TLSv1(?!\.[23])|TLSv1\.1/.test(argText) &&
          !/TLSv1\.[23]/.test(argText)) {
        this.emit("JAVA-112", call, "potential", 75);
      }
    }
    // Random
    if (name === "random" && /Math/.test(targetType)) {
      const lineText = this.unit.lines[call.line - 1] ?? "";
      if (/(token|password|otp|session|key|secret)/i.test(lineText)) {
        this.emit("JAVA-111", call, "potential", 75);
      }
    }
    // LDAP / JNDI / XPath / expression / template
    if (name === "search" && (tainted || concat) &&
        /DirContext|Ldap|InitialDirContext/.test(targetType + ctx.scopeText.slice(0, 200))) {
      this.emit("JAVA-101", call, tainted ? "confirmed" : "potential", 80);
    }
    if (name === "lookup" && tainted) {
      this.emit("JAVA-115", call, "confirmed", 85);
    }
    if ((name === "compile" || name === "evaluate") && /XPath/.test(targetType) &&
        (tainted || concat)) {
      this.emit("JAVA-102", call, tainted ? "confirmed" : "potential", 80);
    }
    if (["parseExpression", "parse", "eval", "evaluateExpression"].includes(name) &&
        /ExpressionParser|Spel|OGNL|MVEL|ExpressionFactory|ScriptEngine/.test(targetType) &&
        tainted) {
      this.emit("JAVA-103", call, "confirmed", 90);
    }
    if (name === "eval" && /ScriptEngine/.test(targetType) && tainted) {
      this.emit("JAVA-103", call, "confirmed", 90);
    }
    if (["process", "render", "evaluate", "getTemplate"].includes(name) &&
        /TemplateEngine|Velocity|FreeMarker|Configuration|Template/.test(targetType) &&
        tainted) {
      this.emit("JAVA-104", call, "potential", 75);
    }
    // Reflection / class loading
    if (name === "forName" && tainted) this.emit("JAVA-113", call, "confirmed", 85);
    if ((name === "getMethod" || name === "getDeclaredMethod" ||
         name === "invoke") && tainted) {
      this.emit("JAVA-113", call, "potential", 70);
    }
    if (name === "defineClass") {
      this.emit("JAVA-114", call, tainted ? "confirmed" : "potential", 75);
    }
    if (name === "setAccessible") {
      const v = call.args?.[0];
      if (v?.kind === "name" && v.name === "true") {
        this.emit("JAVA-122", call, "potential", 65);
      }
    }
    // Path / file sinks
    if (["readAllBytes", "readString", "readAllLines", "newInputStream",
      "newOutputStream", "copy", "move", "delete", "write", "createFile",
      "get", "resolve"].includes(name) &&
        /Files|Paths|Path/.test(targetType) && tainted &&
        !/normalize|startsWith/.test(ctx.scopeText)) {
      this.emit("SRC-056", call, "potential", 75);
    }
    if (name === "createTempFile") {
      if (tainted) this.emit("JAVA-105", call, "potential", 70);
    }
    if (name === "getName" && /ZipEntry|JarEntry/.test(targetType + " " + ctx.scopeText.slice(0, 300))) {
      // Zip slip decided in scopeRules (needs flow context)
    }
    // XSS / redirect / SSRF
    if (["print", "println", "printf", "write"].includes(name) &&
        /Writer|PrintWriter|getWriter/.test(targetType + this.chainNames(call).join(" ")) &&
        tainted) {
      this.emit("SRC-057", call, "potential", 75);
    }
    if (name === "sendRedirect" && tainted) {
      this.emit("JAVA-117", call, "potential", 80);
    }
    if (["openConnection", "openStream", "getForObject", "getForEntity",
      "postForObject", "exchange", "send", "sendAsync"].includes(name) &&
        tainted &&
        /URL|HttpClient|RestTemplate|WebClient|URI/.test(targetType + argText)) {
      this.emit("JAVA-118", call, "potential", 80);
    }
    if (name === "create" && /URI/.test(targetType) && tainted &&
        /HttpRequest|send/.test(ctx.scopeText)) {
      this.emit("JAVA-118", call, "potential", 65);
    }
    // Logging / exposure
    if (["info", "debug", "warn", "error", "trace", "println", "printf"].includes(name) &&
        /log|Logger|System/.test(targetType)) {
      const names = (call.args ?? []).flatMap((a) => this.exprNames(a));
      if (names.some((n) => /(password|passwd|token|secret|apiKey|credential)/i.test(n)) ||
          /(password|token|secret)\s*[:=]/i.test(argText)) {
        this.emit("JAVA-120", call, "potential", 75);
      }
    }
    if (name === "printStackTrace") {
      const toResponse = /getWriter|response/.test(ctx.scopeText);
      this.emit("JAVA-119", call, toResponse ? "potential" : "informational",
        toResponse ? 70 : 50, "", "", toResponse ? undefined : "INFO");
    }
    // Session/cookie
    if ((name === "setSecure" || name === "setHttpOnly") &&
        call.args?.[0]?.kind === "name" && call.args[0].name === "false") {
      this.emit("JAVA-107", call, "potential", 75);
    }
    if (name === "setMaxInactiveInterval") {
      const v = call.args?.[0];
      const num = v?.kind === "unary" ? -1 : Number(v?.value ?? NaN);
      if (num <= 0) this.emit("JAVA-107", call, "potential", 70);
    }
    // Password handling
    if (name === "setPassword") {
      const arg = call.args?.[0];
      const literal = arg ? this.stringValue(arg) : null;
      if (literal !== null && literal.length >= 4) {
        this.emit("SRC-001", call, "confirmed", 85);
      } else if (!ctx.callNames.has("encode")) {
        this.emit("JAVA-108", call, "potential", 60);
      }
    }
    if (name === "getConnection" && /DriverManager/.test(targetType)) {
      const passArg = call.args?.[2];
      if (passArg && this.stringValue(passArg) !== null) {
        this.emit("SRC-001", call, "confirmed", 90);
      }
    }
    if (name === "equals") {
      const targetNames = this.exprNames(call.target);
      const argNames = (call.args ?? []).flatMap((a) => this.exprNames(a));
      if ([...targetNames, ...argNames].some((n) => /password|passwd|pwd/i.test(n))) {
        this.emit("JAVA-106", call, "potential", 65);
      }
    }
    // JWT
    if (name === "parseClaimsJwt" || name === "parsePlaintextJws") {
      this.emit("JAVA-126", call, "confirmed", 85);
    }
    if (name === "signWith") {
      const literal = (call.args ?? []).map((a) => this.stringValue(a))
        .find((v) => v !== null);
      if (literal !== undefined && literal !== null && literal.length < 32) {
        this.emit("JAVA-126", call, "potential", 75);
      }
    }
    // Cleartext HTTP literal in URL-ish call
    if (/^http:\/\/(?!localhost|127\.0\.0\.1)/.test(argText.trim())) {
      this.emit("JAVA-121", call, "potential", 65);
    }
    // Custom declarative rules
    for (const rule of this.options.customRules ?? []) {
      if (rule.sinkMethod && rule.sinkMethod === name) {
        this.emitCustom(rule, call);
      }
    }
  }

  emitCustom(rule: JavaCustomRule, node: JavaNode): void {
    if (!/^[A-Za-z][\w-]{2,40}$/.test(rule.id)) return;
    const key = `${rule.id}|${this.unit.filename}|${node.line}|${node.col}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.specs.push({
      id: rule.id, ruleId: rule.id, category: "custom",
      severity: rule.severity ?? "MEDIUM", confidence: 70,
      language: "java", analyzerVersion: JAVA_ANALYZER_VERSION,
      referenceValue: this.unit.filename, line: node.line, column: node.col,
      evidence: redact((this.unit.lines[node.line - 1] ?? "").trim()).slice(0, 300),
      explanation: jvLs(rule.message ?? "Custom declarative rule matched.",
        rule.message ?? "Custom declarative rule matched."),
      remediation: jvLs("নিজের নিয়ম অনুযায়ী যাচাই করুন।", "Review per your custom rule."),
      verification: "POTENTIAL",
    });
  }

  newRules(
    nw: JavaNode,
    ctx: { env: Set<string>; varTypes: Map<string, string>;
      callNames: Set<string>; scope: JvScope; scopeText: string;
      builderTaint: Set<string>; concatVars: Set<string> },
  ): void {
    const type = (nw.typeName ?? "").replace(/\[\]$/, "");
    const tainted = (nw.args ?? []).some((a) => this.isTainted(a, ctx.env));
    const concat = (nw.args ?? []).some((a) => this.hasConcat(a));
    const argText = (nw.args ?? []).map((a) => this.literalText(a)).join(" ");

    if (type === "ObjectInputStream") this.emit("SRC-052", nw, "potential", 85);
    if (type === "XMLDecoder") this.emit("JAVA-125", nw, "potential", 80);
    if (type === "ProcessBuilder") {
      const first = nw.args?.[0];
      const shell = first && /^(sh|bash|cmd|cmd\.exe)$/.test(this.stringValue(first) ?? "");
      if (tainted || concat || shell) {
        this.emit("SRC-051", nw, tainted ? "confirmed" : "potential", 85);
      }
    }
    if (["File", "FileInputStream", "FileOutputStream", "RandomAccessFile"].includes(type)) {
      if (tainted && !/normalize|startsWith/.test(ctx.scopeText)) {
        this.emit("SRC-056", nw, "potential", 75);
      }
      if (/^\/tmp\//.test(argText.trim()) && concat) {
        this.emit("JAVA-105", nw, "potential", 70);
      }
    }
    if (type === "URL" && tainted) {
      // SSRF confirmed at openConnection; construction alone is potential
      if (/openConnection|openStream/.test(ctx.scopeText)) {
        this.emit("JAVA-118", nw, "potential", 75);
      }
    }
    if (type === "URLClassLoader") {
      if (tainted) this.emit("JAVA-114", nw, "confirmed", 85);
      else if (/http:\/\//.test(argText)) {
        this.emit("JAVA-114", nw, "potential", 75);
      }
    }
    if (type === "SecretKeySpec" || type === "IvParameterSpec") {
      const literal = (nw.args ?? []).some((a) =>
        this.stringValue(a) !== null || a.kind === "arrayInit" ||
        (a.kind === "call" && a.name === "getBytes" &&
         this.stringValue(a.target) !== null));
      if (literal) this.emit("JAVA-110", nw, "confirmed", 85);
    }
    if (type === "Random") {
      const lineText = this.unit.lines[nw.line - 1] ?? "";
      const scopeNames = [...ctx.varTypes.keys()].join(" ");
      if (/(token|password|otp|session|key|secret)/i.test(lineText) ||
          /(token|otp)/i.test(scopeNames)) {
        this.emit("JAVA-111", nw, "potential", 75);
      }
    }
    if (type === "Yaml" && !/SafeConstructor/.test(ctx.scopeText)) {
      // flag at load() call; construction alone noted if load present
      if (ctx.callNames.has("load")) this.emit("JAVA-125", nw, "potential", 70);
    }
  }

  springRules(
    calls: JavaNode[],
    ctx: { env: Set<string>; varTypes: Map<string, string>;
      callNames: Set<string>; scope: JvScope; scopeText: string;
      builderTaint: Set<string>; concatVars: Set<string> },
  ): void {
    const text = ctx.scopeText;
    const isSpringScope = /SecurityFilterChain|HttpSecurity|authorizeHttpRequests|requestMatchers|antMatchers/.test(text) ||
      this.unit.imports.some((i) => i.startsWith("org.springframework.security"));
    if (isSpringScope) {
      for (const call of calls) {
        if (call.name === "permitAll") {
          const chain = this.chainNames(call);
          const paths = this.chainStringArgs(call).join(" ");
          if (chain.includes("anyRequest")) {
            this.emit("JAVA-207", call, "confirmed", 90);
          } else if (/(admin|actuator|internal|manage|api\/private|config)/i.test(paths)) {
            this.emit("JAVA-201", call, "confirmed", 85,
              `Permit-all path: ${paths}`, `Permit-all path: ${paths}`);
          }
        }
        if (call.name === "disable" && this.chainNames(call).includes("csrf") ||
            (call.name === "csrf" && /disable/.test(
              (call.args ?? []).map((a) => this.literalText(a)).join(" ") +
              text.slice(Math.max(0, text.indexOf("csrf")), text.indexOf("csrf") + 120)))) {
          const stateless = /STATELESS|SessionCreationPolicy\.STATELESS|oauth2ResourceServer|jwt/i.test(text);
          const sessionAuth = /formLogin|httpBasic|sessionManagement(?!.*STATELESS)/i.test(text) && !stateless;
          if (sessionAuth) {
            this.emit("JAVA-202", call, "potential", 80,
              "CSRF disabled while session/form authentication appears in use.",
              "Session/form authentication থাকা অবস্থায় CSRF বন্ধ।");
          } else if (stateless) {
            this.emit("JAVA-202", call, "informational", 60,
              "CSRF disabled with stateless/token indicators — usually acceptable; manual review.",
              "Stateless/token ইঙ্গিতসহ CSRF বন্ধ — সাধারণত চলতে পারে; হাতে যাচাই করুন।",
              "INFO");
          } else {
            this.emit("JAVA-202", call, "manual-review", 55,
              "Authentication model not visible in this scope; verify before judging.",
              "এই scope-এ authentication model দেখা যাচ্ছে না; সিদ্ধান্তের আগে যাচাই করুন।");
          }
        }
        if (call.name === "disable" &&
            (this.chainNames(call).includes("headers") ||
             /headers\s*\([^;]*disable\s*\(/.test(text))) {
          this.emit("JAVA-208", call, "potential", 75);
        }
        if (call.name === "disable" &&
            (this.chainNames(call).includes("frameOptions") ||
             /frameOptions\s*\([^;]*disable\s*\(/.test(text))) {
          this.emit("JAVA-208", call, "potential", 70);
        }
        if (call.name === "key" &&
            (this.chainNames(call).includes("rememberMe") ||
             /rememberMe\s*\(/.test(text))) {
          const literal = this.stringValue(call.args?.[0]);
          if (literal !== null) this.emit("JAVA-209", call, "confirmed", 85);
        }
      }
    }
    // CORS (any scope with CorsConfiguration)
    if (/CorsConfiguration|allowedOrigins|allowCredentials/.test(text)) {
      const wildcard = /allowedOrigins?\s*\([^)]*"\*"|allowedOriginPatterns\s*\([^)]*"\*"/.test(text) ||
        calls.some((c) => /allowedOrigins?/i.test(c.name ?? "") &&
          jvStringArgs(c).includes("*"));
      const credentials = /allowCredentials\s*\(\s*true\s*\)/.test(text) ||
        calls.some((c) => /allowCredentials/i.test(c.name ?? "") &&
          c.args?.[0]?.name === "true");
      if (wildcard && credentials) {
        const node = calls.find((c) => /allowedOrigins?/i.test(c.name ?? "")) ??
          ctx.scope.node;
        this.emit("JAVA-203", node, "confirmed", 90);
      } else if (wildcard) {
        const node = calls.find((c) => /allowedOrigins?/i.test(c.name ?? "")) ??
          ctx.scope.node;
        this.emit("JAVA-203", node, "potential", 55, "", "", "LOW");
      }
    }
    if (/NoOpPasswordEncoder/.test(text)) {
      const node = calls.find((c) => /NoOp/.test(this.literalText(c))) ??
        ctx.scope.node;
      // find a node on the line mentioning it for accurate location
      let located = node;
      jvWalkOrdered(ctx.scope.node, (n) => {
        if ((n.name ?? "").includes("NoOpPasswordEncoder") ||
            (n.typeName ?? "").includes("NoOpPasswordEncoder")) located = n;
      });
      this.emit("JAVA-204", located, "confirmed", 90);
    }
  }

  scopeRules(
    root: JavaNode, calls: JavaNode[],
    ctx: { env: Set<string>; varTypes: Map<string, string>;
      callNames: Set<string>; scope: JvScope; scopeText: string;
      builderTaint: Set<string>; concatVars: Set<string> },
  ): void {
    // TLS permissive verifier bodies (anonymous class / lambda / method)
    const text = ctx.scopeText;
    if (/X509TrustManager|HostnameVerifier|TrustManager/.test(text) ||
        /checkServerTrusted|verify\s*\(/.test(text)) {
      const permissive =
        /checkServerTrusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{\s*\}/.test(text) ||
        /checkClientTrusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{\s*\}/.test(text) ||
        /boolean\s+verify\s*\([^)]*\)\s*\{\s*return\s+true\s*;/.test(text) ||
        /ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier/.test(text) ||
        /verify\s*=\s*\([^)]*\)\s*->\s*true/.test(text);
      if (permissive) {
        let located: JavaNode = root;
        jvWalkOrdered(root, (n) => {
          if (n.name === "checkServerTrusted" || n.name === "verify") located = n;
        });
        this.emit("SRC-055", located, "confirmed", 90);
      }
    }
    // Zip slip flow
    if (/ZipInputStream|ZipEntry|JarInputStream/.test(text) &&
        /getName\s*\(\)/.test(text) &&
        !/normalize|startsWith\s*\(/.test(text)) {
      const sink = calls.find((c) => ["resolve", "copy", "write"].includes(c.name ?? "")) ??
        jvCollect(root, "new").find((n) => n.typeName === "File");
      if (sink) this.emit("JAVA-124", sink, "potential", 75);
    }
    // Custom annotation / string rules
    for (const rule of this.options.customRules ?? []) {
      if (rule.annotation) {
        jvWalkOrdered(root, (n) => {
          if (jvAnnNames(n).includes(rule.annotation!)) this.emitCustom(rule, n);
        });
      }
      if (rule.stringContains) {
        jvWalkOrdered(root, (n) => {
          if (n.kind === "string" && (n.value ?? "").includes(rule.stringContains!)) {
            this.emitCustom(rule, n);
          }
        });
      }
    }
  }

  customRules(types: JavaNode[]): void {
    void types;
  }
}

/* ============================ entry points ============================ */
function jvConstants(units: JavaUnit[]): Map<string, string> {
  const constants = new Map<string, string>();
  for (const unit of units) {
    for (const type of unit.types) {
      jvWalkOrdered(type, (n) => {
        if ((n.kind === "field" || n.kind === "var") && n.name &&
            n.children[0]?.kind === "string") {
          constants.set(n.name, n.children[0].value ?? "");
        }
      });
    }
  }
  return constants;
}

function jvSummaries(units: JavaUnit[]): Map<string, JvMethodSummary> {
  const summaries = new Map<string, JvMethodSummary>();
  for (const unit of units) {
    for (const type of unit.types) {
      for (const m of jvCollect(type, "method")) {
        if (!m.name || m.name === "(fragment)") continue;
        const paramNames = new Set((m.params ?? []).map((p) => p.name));
        let returnsTaintedParam = false;
        let returnsSource = false;
        jvWalkOrdered(m, (n) => {
          if (n.kind !== "return") return;
          const expr = n.children[0];
          if (!expr) return;
          jvWalkOrdered(expr, (x) => {
            if (x.kind === "name" && paramNames.has(x.name ?? "")) {
              returnsTaintedParam = true;
            }
            if (x.kind === "call" && JV_SOURCE_CALLS.has(x.name ?? "")) {
              returnsSource = true;
            }
          });
        });
        const sanitizes = /^(sanitize|escape|encode|clean|validate)/i.test(m.name);
        const prev = summaries.get(m.name);
        summaries.set(m.name, {
          returnsTaintedParam: returnsTaintedParam || (prev?.returnsTaintedParam ?? false),
          returnsSource: returnsSource || (prev?.returnsSource ?? false),
          sanitizes: sanitizes || (prev?.sanitizes ?? false),
        });
      }
    }
  }
  return summaries;
}

export interface JavaFileInput { name: string; text: string }

export function analyzeJavaSpecs(
  files: JavaFileInput[], options: JavaOptions = {},
): { specs: FindingSpec[]; units: JavaUnit[] } {
  const units = files.map((f) => parseJava(f.text, f.name));
  const constants = jvConstants(units);
  const summaries = jvSummaries(units);
  const specs: FindingSpec[] = [];
  for (const unit of units) {
    if (options.shouldCancel?.()) break;
    specs.push(...new JvAnalyzer(unit, options, summaries, constants).analyze());
  }
  // Cross-file shared hardcoded secret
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
        severity: "HIGH", confidence: 85, language: "java",
        analyzerVersion: JAVA_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: jvLs(
          "একাধিক Java ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple Java files."),
        remediation: jvLs(
          "Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units };
}

export function analyzeJava(
  code: string, filename = "Main.java", options: JavaOptions = {},
): AnalysisResult {
  const { specs, units } = analyzeJavaSpecs([{ name: filename, text: code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename }, specs, {
    language: "java",
    method: "Java lexer + recursive-descent AST + intra-procedural taint (Phase 42); no JVM, code never executed",
    javaRules: String(JAVA_RULES.length),
    parseDiagnostics: unit.diagnostics.length
      ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`).join("; ").slice(0, 500)
      : "none",
    package: unit.packageName || "(none)",
    imports: String(unit.imports.length),
    types: unit.types.map((t) => t.name ?? "?").join(", ").slice(0, 300),
    lineCount: String(code.split(/\r?\n/).length),
    note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
  });
}

/* ============================ config files ============================ */
export function analyzeJavaConfigSpecs(
  files: JavaFileInput[], options: JavaOptions = {},
): FindingSpec[] {
  const specs: FindingSpec[] = [];
  const emitCfg = (
    ruleId: string, file: string, line: number, evidence: string,
    classification: JavaClassification, confidence: number,
    severity?: Severity,
  ) => {
    if (options.disabledRules?.includes(ruleId)) return;
    const meta = JAVA_RULE_MAP.get(ruleId);
    if (!meta) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence, language: "java",
      analyzerVersion: JAVA_ANALYZER_VERSION, referenceValue: file,
      line, column: 1, evidence: redact(evidence.trim()).slice(0, 300),
      explanation: jvLs(`${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  for (const file of files) {
    const base = file.name.split("/").pop()?.toLowerCase() ?? "";
    if (!/application.*\.(properties|ya?ml)$/.test(base) &&
        base !== "application.properties") continue;
    const lines = file.text.split(/\r?\n/);
    lines.forEach((raw, idx) => {
      const line = raw.trim();
      if (!line || line.startsWith("#")) return;
      const kv = line.match(/^([\w.-]+)\s*[:=]\s*(.+)$/);
      const key = (kv?.[1] ?? "").toLowerCase();
      const value = (kv?.[2] ?? "").trim().replace(/^["']|["']$/g, "");
      if (key.includes("management.endpoints.web.exposure.include") ||
          key === "include" && /actuator|management/.test(file.text.slice(0, file.text.indexOf(raw)).slice(-200))) {
        if (value === "*" || /(env|heapdump|threaddump|configprops|beans)/.test(value)) {
          emitCfg("JAVA-205", file.name, idx + 1, raw, "confirmed", 90);
        }
      }
      if (key.includes("management.endpoint.health.show-details") &&
          value === "always") {
        emitCfg("JAVA-205", file.name, idx + 1, raw, "potential", 65, "MEDIUM");
      }
      if (/(password|secret|api[-.]?key|token)/.test(key) &&
          value.length >= 6 && !/^\$\{/.test(value) &&
          !/(example|changeme|placeholder)/i.test(value)) {
        emitCfg("SRC-001", file.name, idx + 1, raw, "confirmed", 85);
      }
      if (key.includes("server.ssl.enabled") && value === "false") {
        emitCfg("JAVA-121", file.name, idx + 1, raw, "potential", 65);
      }
    });
  }
  return specs;
}

/* ============================ dependencies ============================ */
export interface JavaDependency {
  group: string; artifact: string; version: string;
  scope: string; line: number; file: string;
}
export interface JavaDepParse {
  dependencies: JavaDependency[];
  repositories: Array<{ url: string; line: number; file: string }>;
  managedArtifacts: Set<string>;
  hasParentOrBom: boolean;
}

function jvLineOf(lines: string[], index: number): number {
  let upto = 0;
  for (let i = 0; i < lines.length; i++) {
    upto += lines[i].length + 1;
    if (index < upto) return i + 1;
  }
  return lines.length;
}

export function parseJavaDependencies(
  files: JavaFileInput[],
): JavaDepParse {
  const out: JavaDepParse = {
    dependencies: [], repositories: [],
    managedArtifacts: new Set(), hasParentOrBom: false,
  };
  // version catalogs first (libs.versions.toml)
  const catalog = new Map<string, string>();
  const catalogLibs = new Map<string, string>();
  for (const f of files) {
    if (!f.name.endsWith(".versions.toml")) continue;
    let section = "";
    for (const raw of f.text.split(/\r?\n/)) {
      const t = raw.trim();
      const sec = t.match(/^\[(\w+)\]/);
      if (sec) { section = sec[1]; continue; }
      const kv = t.match(/^([\w.-]+)\s*=\s*(.+)$/);
      if (!kv) continue;
      if (section === "versions") {
        catalog.set(kv[1], kv[2].replace(/^["']|["']$/g, ""));
      } else if (section === "libraries") {
        const mod = kv[2].match(/module\s*=\s*"([^"]+)"/) ??
          kv[2].match(/group\s*=\s*"([^"]+)"[^}]*name\s*=\s*"([^"]+)"/);
        const verRef = kv[2].match(/version\.ref\s*=\s*"([^"]+)"/);
        const ver = kv[2].match(/version\s*=\s*"([^"]+)"/);
        if (mod) {
          const coords = mod[2] ? `${mod[1]}:${mod[2]}` : mod[1];
          const version = ver?.[1] ??
            (verRef ? catalog.get(verRef[1]) ?? "" : "");
          catalogLibs.set(kv[1].replace(/-/g, "."), `${coords}:${version}`);
        }
      }
    }
  }

  for (const file of files) {
    const base = file.name.split("/").pop()?.toLowerCase() ?? "";
    const lines = file.text.split(/\r?\n/);
    if (base === "pom.xml") {
      const text = file.text;
      const props = new Map<string, string>();
      const propsBlock = text.match(/<properties>([\s\S]*?)<\/properties>/)?.[1] ?? "";
      for (const m of propsBlock.matchAll(/<([\w.-]+)>([^<]+)<\/\1>/g)) {
        props.set(m[1], m[2].trim());
      }
      if (/<parent>/.test(text)) out.hasParentOrBom = true;
      const resolve = (v: string) =>
        v.replace(/\$\{([\w.-]+)\}/g, (_, k: string) => props.get(k) ?? "");
      const managedBlock =
        text.match(/<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/)?.[1] ?? "";
      if (managedBlock) out.hasParentOrBom = true;
      const depRe = /<dependency>([\s\S]*?)<\/dependency>/g;
      let m: RegExpExecArray | null;
      while ((m = depRe.exec(text)) !== null) {
        const body = m[1];
        const tag = (name: string) =>
          body.match(new RegExp(`<${name}>([^<]+)</${name}>`))?.[1]?.trim() ?? "";
        const group = resolve(tag("groupId"));
        const artifact = resolve(tag("artifactId"));
        if (!artifact) continue;
        const inManaged = managedBlock.includes(body);
        if (inManaged) {
          out.managedArtifacts.add(`${group}:${artifact}`);
          continue;
        }
        out.dependencies.push({
          group, artifact,
          version: resolve(tag("version")),
          scope: tag("scope") || (tag("systemPath") ? "system" : "compile"),
          line: jvLineOf(lines, m.index), file: file.name,
        });
        if (tag("systemPath")) {
          out.dependencies[out.dependencies.length - 1].scope = "system";
        }
      }
      for (const r of text.matchAll(/<url>(https?:[^<]+)<\/url>/g)) {
        out.repositories.push({
          url: r[1].trim(), line: jvLineOf(lines, r.index ?? 0), file: file.name,
        });
      }
    } else if (base === "build.gradle" || base === "build.gradle.kts") {
      const text = file.text;
      const gradleProps = new Map<string, string>();
      for (const m of text.matchAll(/(?:val|def|ext\.)?\s*(\w*[Vv]ersion\w*)\s*=\s*["']([^"']+)["']/g)) {
        gradleProps.set(m[1], m[2]);
      }
      const resolveG = (v: string) => v
        .replace(/\$\{?(\w+)\}?/g, (_, k: string) => gradleProps.get(k) ?? v);
      // string notation: implementation("g:a:v") / implementation 'g:a:v'
      for (const m of text.matchAll(
        /\b(implementation|api|compileOnly|runtimeOnly|testImplementation|annotationProcessor|kapt|classpath)\s*\(?\s*(?:platform\s*\(\s*)?["']([\w.-]+):([\w.-]+)(?::([^"']+))?["']/g)) {
        out.dependencies.push({
          group: m[2], artifact: m[3],
          version: resolveG(m[4] ?? ""), scope: m[1],
          line: jvLineOf(lines, m.index ?? 0), file: file.name,
        });
      }
      // map notation
      for (const m of text.matchAll(
        /group\s*[:=]\s*["']([\w.-]+)["'][^)\n]*name\s*[:=]\s*["']([\w.-]+)["'](?:[^)\n]*version\s*[:=]\s*["']([^"']+)["'])?/g)) {
        out.dependencies.push({
          group: m[1], artifact: m[2], version: m[3] ?? "",
          scope: "compile", line: jvLineOf(lines, m.index ?? 0), file: file.name,
        });
      }
      // version catalog accessors: implementation(libs.foo.bar)
      for (const m of text.matchAll(
        /\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(\s*libs\.([\w.]+)\s*\)/g)) {
        const coords = catalogLibs.get(m[1]);
        if (coords) {
          const [g, a, v] = coords.split(":");
          out.dependencies.push({
            group: g, artifact: a, version: v ?? "", scope: "compile",
            line: jvLineOf(lines, m.index ?? 0), file: file.name,
          });
        }
      }
      for (const r of text.matchAll(/url\s*=?\s*(?:uri\s*\(\s*)?["'](https?:[^"']+)["']/g)) {
        out.repositories.push({
          url: r[1], line: jvLineOf(lines, r.index ?? 0), file: file.name,
        });
      }
      if (/platform\s*\(|enforcedPlatform|spring-boot-dependencies|dependencyManagement/.test(text)) {
        out.hasParentOrBom = true;
      }
      // file/system dependencies
      for (const m of text.matchAll(/\bfiles\s*\(\s*["']([^"']+\.jar)["']/g)) {
        out.dependencies.push({
          group: "(file)", artifact: m[1], version: "", scope: "system",
          line: jvLineOf(lines, m.index ?? 0), file: file.name,
        });
      }
    }
  }
  return out;
}

function jvCmpVersion(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}
export function javaVersionAffected(version: string, affected: string): boolean {
  const clean = version.replace(/^[\^~=<> ]+/, "");
  if (!clean) return false;
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = jvCmpVersion(clean, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      default: return cmp === 0;
    }
  });
}

export function analyzeJavaDependencySpecs(
  files: JavaFileInput[], options: JavaOptions = {},
): { specs: FindingSpec[]; parse: JavaDepParse } {
  const parse = parseJavaDependencies(files);
  const specs: FindingSpec[] = [];
  const emit = (
    ruleId: string, dep: JavaDependency, classification: JavaClassification,
    confidence: number, evidence: string, severity?: Severity,
  ) => {
    if (options.disabledRules?.includes(ruleId)) return;
    const meta = JAVA_RULE_MAP.get(ruleId);
    if (!meta) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence, language: "java",
      analyzerVersion: JAVA_ANALYZER_VERSION, referenceValue: dep.file,
      line: dep.line, column: 1, evidence: redact(evidence).slice(0, 300),
      explanation: jvLs(`${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  for (const dep of parse.dependencies) {
    const coords = `${dep.group}:${dep.artifact}:${dep.version || "(no version)"}`;
    const v = dep.version.trim();
    if (/\+|latest/i.test(v) || /^\[.*\]$/.test(v) || /\(.*,.*\)/.test(v)) {
      emit("JAVA-301", dep, "potential", 85, coords);
    } else if (/SNAPSHOT/i.test(v)) {
      emit("JAVA-301", dep, "informational", 60, coords, "INFO");
    }
    if (!v && !parse.hasParentOrBom &&
        !parse.managedArtifacts.has(`${dep.group}:${dep.artifact}`)) {
      emit("JAVA-304", dep, "informational", 55, coords, "INFO");
    }
    if (dep.scope === "system") {
      emit("JAVA-305", dep, "potential", 80, coords);
    }
    for (const entry of options.intelEntries ?? []) {
      const entryName = entry.name.toLowerCase();
      if ((entryName === `${dep.group}:${dep.artifact}`.toLowerCase() ||
           entryName === dep.artifact.toLowerCase()) &&
          javaVersionAffected(v, entry.affected)) {
        emit("JAVA-303", dep, "confirmed", 90,
          `${coords} matches advisory ${entry.id} (affected ${entry.affected}` +
          `${entry.source ? `, source ${entry.source}` : ""}` +
          `${entry.dataset ? `, dataset ${entry.dataset}` : ""}` +
          `${entry.updatedAt ? `, updated ${entry.updatedAt}` : ""}` +
          `${options.datasetFreshness ? `, freshness ${options.datasetFreshness}` : ""})`,
          entry.severity ?? "HIGH");
      }
    }
  }
  for (const repo of parse.repositories) {
    if (/^http:\/\//.test(repo.url)) {
      emit("JAVA-302",
        { group: "", artifact: "", version: "", scope: "",
          line: repo.line, file: repo.file },
        "potential", 85, `Repository: ${repo.url}`);
    }
  }
  return { specs, parse };
}

/* ============================ project ============================ */
export function analyzeJavaProject(
  files: JavaFileInput[], options: JavaOptions = {},
): AnalysisResult {
  const javaFiles = files.filter((f) => f.name.toLowerCase().endsWith(".java"));
  const manifestFiles = files.filter((f) =>
    /(pom\.xml|build\.gradle(\.kts)?|libs\.versions\.toml)$/.test(f.name.toLowerCase()));
  const configFiles = files.filter((f) =>
    /application.*\.(properties|ya?ml)$/.test(f.name.toLowerCase()));
  const { specs, units } = analyzeJavaSpecs(javaFiles, options);
  const dep = analyzeJavaDependencySpecs(manifestFiles, options);
  const cfg = analyzeJavaConfigSpecs(configFiles, options);
  const all = [...specs, ...dep.specs, ...cfg];
  const typeCount = units.reduce((n, u) => n + u.types.length, 0);
  const methodCount = units.reduce(
    (n, u) => n + u.types.reduce((k, t) => k + jvCollect(t, "method").length, 0), 0);
  return makeResult("web-source",
    { kind: "source", value: files[0]?.name ?? "java-project" }, all, {
      language: "java",
      method: "Java lexer + recursive-descent AST + taint + inter-file summaries (Phase 42)",
      javaFiles: String(javaFiles.length),
      types: String(typeCount),
      methods: String(methodCount),
      javaRules: String(JAVA_RULES.length),
      dependencies: String(dep.parse.dependencies.length),
      intel: (options.intelEntries?.length ?? 0)
        ? `imported dataset: ${options.intelEntries!.length} entries` +
          (options.datasetFreshness ? `, freshness ${options.datasetFreshness}` : "")
        : "shipped intel dataset is empty; import real advisory data to match CVEs (none invented)",
      parseDiagnostics: String(
        units.reduce((n, u) => n + u.diagnostics.length, 0)),
    });
}

/* ============================ reports ============================ */
function jvEscapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function jvCsvCell(s: string): string {
  return `"${s.replace(/"/g, '""')}"`;
}

export function javaReportSarif(result: AnalysisResult): string {
  const ruleIds = [...new Set(result.findings.map((f) => f.ruleId ?? f.findingId))];
  const level = (sev: Severity) =>
    sev === "CRITICAL" || sev === "HIGH" ? "error"
      : sev === "MEDIUM" ? "warning" : "note";
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "SafePhone BD Java Analyzer",
          version: JAVA_ANALYZER_VERSION,
          informationUri: "https://darkibrahim193-tech.github.io/",
          rules: ruleIds.map((id) => {
            const meta = JAVA_RULE_MAP.get(id);
            return {
              id,
              name: id.replace(/[^A-Za-z0-9]/g, ""),
              shortDescription: { text: meta?.name.en ?? id },
              fullDescription: { text: meta?.description.en ?? id },
              help: { text: meta?.remediation.en ?? "" },
              properties: {
                cwe: meta?.cwe ?? "", owasp: meta?.owasp ?? "",
                severity: meta?.severity ?? "MEDIUM",
                ruleVersion: meta?.version ?? JAVA_RULE_VERSION,
              },
            };
          }),
        },
      },
      results: result.findings.map((f) => ({
        ruleId: f.ruleId ?? f.findingId,
        level: level(f.severity),
        message: { text: f.explanation.en },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.reference.value },
            region: {
              startLine: f.reference.line ?? 1,
              startColumn: f.reference.column ?? 1,
              snippet: { text: f.evidence },
            },
          },
        }],
        partialFingerprints: {
          safephone: `${f.ruleId ?? f.findingId}:${f.reference.value}:${f.reference.line ?? 1}`,
        },
        properties: {
          severity: f.severity, confidence: f.confidence,
          cwe: f.cwe ?? "", verification: f.verification ?? "",
        },
      })),
    }],
  };
  return JSON.stringify(sarif, null, 2);
}

export function javaReportCsv(result: AnalysisResult): string {
  const rows = [[
    "ruleId", "severity", "confidence", "cwe", "verification",
    "file", "line", "column", "evidence", "explanation", "remediation",
  ].join(",")];
  for (const f of result.findings) {
    rows.push([
      f.ruleId ?? f.findingId, f.severity, String(f.confidence),
      f.cwe ?? "", f.verification ?? "", f.reference.value,
      String(f.reference.line ?? ""), String(f.reference.column ?? ""),
      f.evidence, f.explanation.en, f.remediation.en,
    ].map(jvCsvCell).join(","));
  }
  return rows.join("\n");
}

export function javaReportHtml(result: AnalysisResult): string {
  const rows = result.findings.map((f) => `<tr>
<td>${jvEscapeHtml(f.ruleId ?? f.findingId)}</td>
<td>${jvEscapeHtml(f.severity)}</td>
<td>${jvEscapeHtml(f.cwe ?? "")}</td>
<td>${jvEscapeHtml(f.reference.value)}:${f.reference.line ?? 1}</td>
<td><code>${jvEscapeHtml(f.evidence)}</code></td>
<td>${jvEscapeHtml(f.explanation.en)}</td>
<td>${jvEscapeHtml(f.remediation.en)}</td></tr>`).join("\n");
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>SafePhone BD Java Security Report</title>
<style>body{font-family:system-ui,sans-serif;background:#111214;color:#eee}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #333;
padding:6px;vertical-align:top}code{color:#ffb3ba}</style></head>
<body><h1>SafePhone BD — Java Security Report (DARK IBRAHIM)</h1>
<p>Analyzer ${JAVA_ANALYZER_VERSION} · Findings: ${result.findings.length} ·
Generated: ${jvEscapeHtml(result.generatedAt ?? "")}</p>
<table><thead><tr><th>Rule</th><th>Severity</th><th>CWE</th>
<th>Location</th><th>Evidence</th><th>Explanation</th>
<th>Remediation</th></tr></thead><tbody>
${rows}
</tbody></table></body></html>`;
}

export function javaReportJson(result: AnalysisResult): string {
  return JSON.stringify(result, null, 2);
}

/** Measured benchmark helper — returns actual timings, never estimates. */
export function benchmarkJava(files: JavaFileInput[]): {
  files: number; loc: number; ms: number; findings: number;
} {
  const loc = files.reduce((n, f) => n + f.text.split(/\r?\n/).length, 0);
  const start = performance.now();
  const result = analyzeJavaProject(files);
  return {
    files: files.length, loc,
    ms: Math.round((performance.now() - start) * 10) / 10,
    findings: result.findings.length,
  };
}
