/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import { parseJavaDependencies, javaVersionAffected } from "./java.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 43 — Professional Kotlin + Android Security Analyzer.
 *
 * Genuine Kotlin lexer + recursive-descent parser in TypeScript
 * producing a real AST (package/imports, class/interface/data/sealed/
 * enum/annotation/value classes, object/companion, extension and
 * suspend functions, lambdas incl. trailing lambda, null-safety,
 * generics, annotations, delegated properties, when/if/try
 * expressions, string templates, DSL builder calls), with error
 * recovery, intra-procedural taint, basic inter-file method summaries,
 * AndroidManifest/network-security/FileProvider XML analysis with
 * manifest+source correlation, and Gradle dependency analysis.
 * Runs fully offline (browser PWA + CLI); analyzed code and build
 * scripts are NEVER executed and never uploaded.
 *
 * Honest limits: Kotlin compiler PSI / Analysis API are JVM libraries
 * and cannot run in the offline PWA or on the phone without a server,
 * so they are intentionally not used. This is not a full Kotlin
 * compiler front-end: no classpath symbol resolution, no complete
 * type inference (declared types + known Android/framework API names
 * only), overload resolution is name-based, and race-condition
 * detection is NOT claimed (coroutine findings are evidence-based
 * potential/manual-review only). */

export const KOTLIN_ANALYZER_VERSION = "2.0.0";
export const KOTLIN_RULE_VERSION = "1.0.0";

const ktLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface KotlinToken {
  type: "id" | "str" | "char" | "num" | "sym";
  value: string; line: number; col: number;
  /** identifiers interpolated into a string template ($name / ${...}) */
  vars?: string[];
}
export interface KotlinDiagnostic { line: number; col: number; message: string }

const KT_MAX_TOKENS = 400000;

function ktTemplateVars(raw: string): string[] {
  const vars: string[] = [];
  for (const m of raw.matchAll(/\$\{\s*([A-Za-z_]\w*)/g)) vars.push(m[1]);
  for (const m of raw.matchAll(/\$([A-Za-z_]\w*)/g)) vars.push(m[1]);
  return vars;
}

export function lexKotlin(code: string): {
  tokens: KotlinToken[]; diagnostics: KotlinDiagnostic[];
} {
  const tokens: KotlinToken[] = [];
  const diagnostics: KotlinDiagnostic[] = [];
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const push = (type: KotlinToken["type"], value: string, l: number, c: number,
    vars?: string[]) => tokens.push({ type, value, line: l, col: c, vars });
  while (i < code.length && tokens.length < KT_MAX_TOKENS) {
    const ch = code[i];
    if (ch === "\n") { line++; i++; lineStart = i; continue; }
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\f") { i++; continue; }
    if (ch === "/" && code[i + 1] === "/") {
      while (i < code.length && code[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && code[i + 1] === "*") {
      // Kotlin block comments nest.
      const sl = line, sc = col();
      let depth = 0;
      while (i < code.length) {
        if (code[i] === "/" && code[i + 1] === "*") { depth++; i += 2; continue; }
        if (code[i] === "*" && code[i + 1] === "/") {
          depth--; i += 2;
          if (depth === 0) break;
          continue;
        }
        if (code[i] === "\n") { line++; i++; lineStart = i; } else i++;
      }
      if (depth > 0) {
        diagnostics.push({ line: sl, col: sc, message: "unterminated block comment" });
      }
      continue;
    }
    const l = line, c = col();
    if (ch === '"' && code.startsWith('"""', i)) {
      let j = i + 3;
      while (j < code.length && !code.startsWith('"""', j)) {
        if (code[j] === "\n") { line++; lineStart = j + 1; }
        j++;
      }
      const raw = code.slice(i + 3, j);
      push("str", raw, l, c, ktTemplateVars(raw));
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
      push(quote === '"' ? "str" : "char", value, l, c,
        quote === '"' ? ktTemplateVars(value) : undefined);
      i = j;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let j = i;
      while (j < code.length && /[0-9a-fA-FxXbBeE._]/.test(code[j])) {
        if (code[j] === "." && code[j + 1] === ".") break;
        j++;
      }
      while (j < code.length && /[lLfFuU]/.test(code[j])) j++;
      push("num", code.slice(i, j), l, c);
      i = j;
      continue;
    }
    if (ch === "`") {
      const end = code.indexOf("`", i + 1);
      if (end > i) {
        push("id", code.slice(i + 1, end), l, c);
        i = end + 1;
        continue;
      }
    }
    if (/[A-Za-z_]/.test(ch) || ch.charCodeAt(0) > 127) {
      let j = i;
      while (j < code.length &&
        (/[A-Za-z0-9_]/.test(code[j]) || code[j].charCodeAt(0) > 127)) j++;
      push("id", code.slice(i, j), l, c);
      i = j;
      continue;
    }
    const three = code.slice(i, i + 3), two = code.slice(i, i + 2);
    if ([".. <", "..<", "===", "!==", "?.", "?:", "::", "->", "..",
      "==", "!=", ">=", "<=", "&&", "||", "++", "--", "+=", "-=",
      "*=", "/=", "%=", "!!", "!in", "!is"].includes(three.trim()) ||
        [".. <", "===", "!=="].includes(three)) {
      const v = three.trim();
      push("sym", v === ".. <" ? "..<" : v, l, c); i += 3; continue;
    }
    if (["?.", "?:", "::", "->", "..", "==", "!=", ">=", "<=", "&&",
      "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "!!"].includes(two)) {
      push("sym", two, l, c); i += 2; continue;
    }
    push("sym", ch, l, c);
    i++;
  }
  if (tokens.length >= KT_MAX_TOKENS) {
    diagnostics.push({
      line, col: 1,
      message: "token limit reached; file truncated for analysis",
    });
  }
  return { tokens, diagnostics };
}

/* ============================ AST ============================ */
export interface KotlinNode {
  kind: string;
  name?: string;
  value?: string;
  typeName?: string;
  line: number; col: number;
  children: KotlinNode[];
  annotations?: KotlinNode[];
  modifiers?: string[];
  params?: KotlinParam[];
  args?: KotlinNode[];
  target?: KotlinNode;
  extra?: string;
  vars?: string[];
}
export interface KotlinParam {
  name: string; typeName: string; annotations: string[]; line: number;
}
export interface KotlinUnit {
  filename: string;
  packageName: string;
  imports: string[];
  types: KotlinNode[];
  /** top-level functions/properties/script statements */
  declarations: KotlinNode[];
  diagnostics: KotlinDiagnostic[];
  lines: string[];
  tokenCount: number;
  sourceSet: string;
}

const KT_MODIFIERS = new Set([
  "public", "private", "protected", "internal", "open", "final",
  "abstract", "sealed", "data", "value", "inner", "lateinit", "const",
  "override", "suspend", "inline", "noinline", "crossinline", "reified",
  "operator", "infix", "external", "tailrec", "vararg", "enum",
  "annotation", "companion", "expect", "actual", "out", "in",
]);
const KT_DECL_START = new Set([
  "class", "interface", "object", "fun", "val", "var", "typealias",
  "constructor", "init", "companion", "enum",
]);

class KotlinParser {
  private pos = 0;
  private depth = 0;
  diagnostics: KotlinDiagnostic[] = [];
  private tokens: KotlinToken[];
  constructor(tokens: KotlinToken[]) { this.tokens = tokens; }
  peek(k = 0): KotlinToken | undefined { return this.tokens[this.pos + k]; }
  next(): KotlinToken | undefined { return this.tokens[this.pos++]; }
  at(value: string): boolean { return this.peek()?.value === value; }
  eat(value: string): boolean {
    if (this.at(value)) { this.pos++; return true; }
    return false;
  }
  node(kind: string, t?: KotlinToken): KotlinNode {
    return {
      kind, line: t?.line ?? this.peek()?.line ?? 1,
      col: t?.col ?? this.peek()?.col ?? 1, children: [],
    };
  }
  recover(): void {
    let brace = 0;
    while (this.peek()) {
      const v = this.peek()!.value;
      if (v === "{") brace++;
      else if (v === "}") { if (brace === 0) return; brace--; }
      else if (brace === 0 && KT_DECL_START.has(v)) return;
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
  skipAngles(): boolean {
    if (!this.at("<")) return false;
    let d = 0;
    const save = this.pos;
    while (this.peek()) {
      const v = this.next()!.value;
      if (v === "<") d++;
      else if (v === ">") { d--; if (d === 0) return true; }
      else if (v === ">>") { d -= 2; if (d <= 0) return true; }
      else if (v === ";" || v === "{" || v === "}") break;
      if (this.pos - save > 200) break;
    }
    this.pos = save;
    return false;
  }

  parseUnit(filename: string, lines: string[]): KotlinUnit {
    const unit: KotlinUnit = {
      filename, packageName: "", imports: [], types: [],
      declarations: [], diagnostics: this.diagnostics, lines,
      tokenCount: this.tokens.length,
      sourceSet: ktSourceSet(filename),
    };
    // file annotations / shebang-ish leftovers
    while (this.at("@") && this.peek(1)?.value === "file") {
      this.parseAnnotations();
    }
    if (this.eat("package")) {
      unit.packageName = this.parseQualifiedName();
    }
    while (this.at("import")) {
      this.next();
      let imp = this.parseQualifiedName(true);
      if (this.eat("as")) imp += " as " + (this.next()?.value ?? "");
      unit.imports.push(imp);
      this.eat(";");
    }
    while (this.peek()) {
      const before = this.pos;
      try {
        const decl = this.parseDeclaration(true);
        if (decl) {
          if (["class", "interface", "object", "enum"].includes(decl.kind)) {
            unit.types.push(decl);
          }
          unit.declarations.push(decl);
        }
      } catch {
        this.recover();
      }
      if (this.pos === before) this.pos++;
      this.eat(";");
    }
    return unit;
  }

  parseQualifiedName(allowStar = false): string {
    const parts: string[] = [];
    while (this.peek()?.type === "id") {
      parts.push(this.next()!.value);
      if (this.at(".") && (this.peek(1)?.type === "id" ||
          (allowStar && this.peek(1)?.value === "*"))) {
        this.next();
        if (allowStar && this.eat("*")) { parts.push("*"); break; }
        continue;
      }
      break;
    }
    return parts.join(".");
  }

  parseAnnotations(): KotlinNode[] {
    const anns: KotlinNode[] = [];
    while (this.at("@")) {
      const at = this.next()!;
      // use-site target: @get:Inject, @file:JvmName
      if (this.peek()?.type === "id" && this.peek(1)?.value === ":") {
        this.next(); this.next();
      }
      const n = this.node("annotation", at);
      n.name = this.parseQualifiedName();
      if (this.at("(")) n.args = this.parseArgs();
      else if (this.at("[")) {
        // @[A B] annotation list — flatten names
        this.next();
        while (this.peek() && !this.at("]")) {
          const inner = this.node("annotation");
          inner.name = this.parseQualifiedName();
          if (this.at("(")) inner.args = this.parseArgs();
          anns.push(inner);
        }
        this.eat("]");
        continue;
      }
      anns.push(n);
    }
    return anns;
  }

  parseModifiers(): { modifiers: string[]; annotations: KotlinNode[] } {
    const modifiers: string[] = [];
    let annotations: KotlinNode[] = [];
    for (;;) {
      if (this.at("@")) { annotations = [...annotations, ...this.parseAnnotations()]; continue; }
      const v = this.peek()?.value ?? "";
      if (KT_MODIFIERS.has(v) &&
          !(v === "in" && this.peek(1)?.value === "(")) {
        // "data"/"sealed"/"value"/"enum"/"annotation" only modifiers
        // when a class/object/interface follows (or companion object)
        if (["data", "sealed", "value", "enum", "annotation", "inner"]
            .includes(v) &&
            !["class", "interface", "object"].includes(this.peek(1)?.value ?? "")) {
          break;
        }
        if (v === "companion" && this.peek(1)?.value !== "object") break;
        modifiers.push(v);
        this.next();
        continue;
      }
      break;
    }
    return { modifiers, annotations };
  }

  /** Parse a type reference, returning its textual name. */
  parseType(): string {
    let prefix = "";
    if (this.eat("suspend")) prefix = "suspend ";
    const anns = this.parseAnnotations();
    void anns;
    let name = "";
    if (this.at("(")) {
      // function type or parenthesized type
      this.next();
      const parts: string[] = [];
      while (this.peek() && !this.at(")")) {
        if (this.peek()?.type === "id" && this.peek(1)?.value === ":") {
          this.next(); this.next();
        }
        parts.push(this.parseType());
        if (!this.eat(",")) break;
      }
      this.eat(")");
      name = `(${parts.join(",")})`;
      if (this.eat("->")) name += "->" + this.parseType();
    } else {
      name = this.parseQualifiedName();
      if (this.at("<")) {
        const save = this.pos;
        if (this.skipAngles()) {
          // re-read generic args textually is unnecessary; keep marker
          name += "<...>";
        } else this.pos = save;
      }
      // nested qualified after generics: Outer<T>.Inner
      while (this.at(".") && this.peek(1)?.type === "id") {
        this.next();
        name += "." + this.next()!.value;
        if (this.at("<")) this.skipAngles();
      }
      if (this.at("->")) { this.next(); name += "->" + this.parseType(); }
    }
    while (this.eat("?")) name += "?";
    return prefix + name;
  }

  parseParams(): KotlinParam[] {
    const params: KotlinParam[] = [];
    if (!this.eat("(")) return params;
    while (this.peek() && !this.at(")")) {
      const anns = this.parseAnnotations().map((a) => a.name ?? "");
      // constructor property modifiers
      while (this.peek() && KT_MODIFIERS.has(this.peek()!.value) &&
             this.peek()!.value !== "in") this.next();
      this.eat("val"); this.eat("var");
      const nameTok = this.peek();
      if (nameTok?.type !== "id") { this.recoverParam(); continue; }
      this.next();
      let typeName = "";
      if (this.eat(":")) typeName = this.parseType();
      if (this.eat("=")) this.parseExpression();
      params.push({
        name: nameTok.value, typeName, annotations: anns,
        line: nameTok.line,
      });
      if (!this.eat(",")) break;
    }
    this.eat(")");
    return params;
  }
  recoverParam(): void {
    let d = 0;
    while (this.peek()) {
      const v = this.peek()!.value;
      if (v === "(" || v === "[") d++;
      else if (v === ")" || v === "]") { if (d === 0) return; d--; }
      else if (v === "," && d === 0) return;
      this.next();
    }
  }

  parseDeclaration(topLevel = false): KotlinNode | null {
    const { modifiers, annotations } = this.parseModifiers();
    const t = this.peek();
    if (!t) return null;
    let decl: KotlinNode | null = null;
    if (t.value === "class" || t.value === "interface") {
      decl = this.parseClass(modifiers);
    } else if (t.value === "object" ||
        (modifiers.includes("companion") && t.value === "object")) {
      decl = this.parseObject(modifiers);
    } else if (t.value === "fun") {
      decl = this.parseFunction(modifiers);
    } else if (t.value === "val" || t.value === "var") {
      decl = this.parseProperty(modifiers);
    } else if (t.value === "typealias") {
      this.next();
      decl = this.node("typealias", t);
      decl.name = this.next()?.value;
      if (this.at("<")) this.skipAngles();
      if (this.eat("=")) decl.typeName = this.parseType();
    } else if (t.value === "constructor") {
      this.next();
      decl = this.node("constructor", t);
      decl.params = this.parseParams();
      if (this.eat(":")) {
        decl.children.push(this.parseExpression());
      }
      if (this.at("{")) decl.children.push(this.parseBlock());
    } else if (t.value === "init") {
      this.next();
      decl = this.node("init", t);
      if (this.at("{")) decl.children.push(this.parseBlock());
    } else if (topLevel) {
      // script statement (.kts / Gradle DSL)
      decl = this.parseStatement();
    } else {
      return null;
    }
    if (decl) {
      decl.modifiers = [...(decl.modifiers ?? []), ...modifiers];
      decl.annotations = [...annotations, ...(decl.annotations ?? [])];
    }
    return decl;
  }

  parseClass(modifiers: string[]): KotlinNode {
    const kw = this.next()!;
    const n = this.node(kw.value === "interface" ? "interface" : "class", kw);
    n.modifiers = modifiers;
    if (this.peek()?.type === "id") n.name = this.next()!.value;
    if (this.at("<")) this.skipAngles();
    // primary constructor (possibly with constructor keyword/annotations)
    this.parseAnnotations();
    if (this.eat("constructor")) this.parseAnnotations();
    if (this.at("(")) n.params = this.parseParams();
    if (this.eat(":")) {
      // supertypes: Type(args), Interface, ...
      for (;;) {
        const anns = this.parseAnnotations();
        void anns;
        const typeName = this.parseType();
        const sup = this.node("supertype");
        sup.name = typeName;
        if (this.at("(")) sup.args = this.parseArgs();
        n.children.push(sup);
        if (!this.eat(",")) break;
      }
    }
    if (this.eat("where")) {
      // type constraints until body
      while (this.peek() && !this.at("{")) this.next();
    }
    if (this.at("{")) {
      this.next();
      const isEnum = modifiers.includes("enum");
      while (this.peek() && !this.at("}")) {
        const before = this.pos;
        if (isEnum && this.peek()?.type === "id" &&
            !KT_DECL_START.has(this.peek()!.value) &&
            !KT_MODIFIERS.has(this.peek()!.value) && !this.at("@")) {
          const entry = this.node("enumEntry");
          entry.name = this.next()!.value;
          if (this.at("(")) entry.args = this.parseArgs();
          if (this.at("{")) entry.children.push(this.parseClassBody());
          n.children.push(entry);
          this.eat(","); this.eat(";");
          continue;
        }
        try {
          const member = this.parseDeclaration(false);
          if (member) n.children.push(member);
          else this.recover();
        } catch { this.recover(); }
        if (this.pos === before) this.pos++;
        this.eat(";");
      }
      this.eat("}");
    }
    return n;
  }
  parseClassBody(): KotlinNode {
    const n = this.node("classBody");
    this.next(); // {
    while (this.peek() && !this.at("}")) {
      const before = this.pos;
      try {
        const member = this.parseDeclaration(false);
        if (member) n.children.push(member);
        else this.recover();
      } catch { this.recover(); }
      if (this.pos === before) this.pos++;
      this.eat(";");
    }
    this.eat("}");
    return n;
  }

  parseObject(modifiers: string[]): KotlinNode {
    const kw = this.next()!; // object
    const n = this.node("object", kw);
    n.modifiers = modifiers;
    if (this.peek()?.type === "id" && this.peek(1)?.value !== "(") {
      n.name = this.next()!.value;
    }
    if (this.eat(":")) {
      for (;;) {
        const sup = this.node("supertype");
        sup.name = this.parseType();
        if (this.at("(")) sup.args = this.parseArgs();
        n.children.push(sup);
        if (!this.eat(",")) break;
      }
    }
    if (this.at("{")) n.children.push(this.parseClassBody());
    return n;
  }

  /** Lookahead: extension receiver `Type.name(` / `a.b.C.name(` */
  receiverAhead(): boolean {
    let k = 0;
    // skip type params handled by caller
    if (this.peek(k)?.type !== "id") return false;
    let sawDot = false;
    while (this.peek(k)?.type === "id" && this.peek(k + 1)?.value === "." &&
           this.peek(k + 2)?.type === "id") {
      sawDot = true;
      k += 2;
    }
    if (!sawDot) return false;
    const after = this.peek(k + 1)?.value;
    return after === "(" || after === "<" || after === ":";
  }

  parseFunction(modifiers: string[]): KotlinNode {
    const kw = this.next()!; // fun
    const n = this.node("function", kw);
    n.modifiers = modifiers;
    if (this.at("<")) this.skipAngles();
    if (this.receiverAhead()) {
      // receiver type: qualified name up to last dot
      let recv = this.next()!.value;
      while (this.at(".") && this.peek(1)?.type === "id" &&
             this.peek(2)?.value === ".") {
        this.next();
        recv += "." + this.next()!.value;
      }
      if (this.at("<")) this.skipAngles();
      this.eat(".");
      n.extra = recv;
    }
    if (this.peek()?.type === "id") n.name = this.next()!.value;
    if (this.at("<")) this.skipAngles();
    n.params = this.parseParams();
    if (this.eat(":")) n.typeName = this.parseType();
    if (this.eat("where")) {
      while (this.peek() && !this.at("{") && !this.at("=")) this.next();
    }
    if (this.eat("=")) {
      n.children.push(this.parseExpression());
    } else if (this.at("{")) {
      n.children.push(this.parseBlock());
    }
    return n;
  }

  parseProperty(modifiers: string[]): KotlinNode {
    const kw = this.next()!; // val/var
    const n = this.node("property", kw);
    n.modifiers = modifiers;
    n.extra = kw.value;
    if (this.at("<")) this.skipAngles();
    if (this.receiverAhead()) {
      let recv = this.next()!.value;
      while (this.at(".") && this.peek(1)?.type === "id" &&
             this.peek(2)?.value === ".") {
        this.next();
        recv += "." + this.next()!.value;
      }
      this.eat(".");
      n.value = recv; // receiver type
    }
    if (this.at("(")) {
      // destructuring
      this.next();
      const names: string[] = [];
      while (this.peek() && !this.at(")")) {
        if (this.peek()?.type === "id") names.push(this.next()!.value);
        else this.next();
        this.eat(",");
      }
      this.eat(")");
      n.name = names.join(",");
    } else if (this.peek()?.type === "id") {
      n.name = this.next()!.value;
    }
    if (this.eat(":")) n.typeName = this.parseType();
    if (this.eat("by")) {
      const del = this.node("delegate");
      del.children.push(this.parseExpression());
      n.children.push(del);
    } else if (this.eat("=")) {
      n.children.push(this.parseExpression());
    }
    // accessors: get() = ... / set(v) { ... } / get(): T { ... }
    for (;;) {
      const v = this.peek()?.value;
      if ((v === "get" || v === "set") &&
          ["(", ":", "="].includes(this.peek(1)?.value ?? "")) {
        const acc = this.node("accessor", this.next());
        acc.name = v;
        if (this.at("(")) acc.params = this.parseParams();
        if (this.eat(":")) acc.typeName = this.parseType();
        if (this.eat("=")) acc.children.push(this.parseExpression());
        else if (this.at("{")) acc.children.push(this.parseBlock());
        n.children.push(acc);
        continue;
      }
      break;
    }
    return n;
  }

  parseBlock(): KotlinNode {
    const n = this.node("block");
    this.next(); // {
    while (this.peek() && !this.at("}")) {
      const before = this.pos;
      try {
        const stmt = this.parseStatement();
        if (stmt) n.children.push(stmt);
      } catch { this.recover(); }
      if (this.pos === before) this.pos++;
      this.eat(";");
    }
    this.eat("}");
    return n;
  }

  parseStatement(): KotlinNode | null {
    const { modifiers, annotations } = this.parseModifiers();
    const v = this.peek()?.value ?? "";
    if (KT_DECL_START.has(v) || modifiers.length || annotations.length) {
      // rewind-free: parseDeclaration re-reads modifiers, so handle here
      let decl: KotlinNode | null = null;
      if (v === "class" || v === "interface") decl = this.parseClass(modifiers);
      else if (v === "object") decl = this.parseObject(modifiers);
      else if (v === "fun") decl = this.parseFunction(modifiers);
      else if (v === "val" || v === "var") decl = this.parseProperty(modifiers);
      else if (v === "init") {
        decl = this.node("init", this.next());
        if (this.at("{")) decl.children.push(this.parseBlock());
      } else if (v === "constructor") {
        decl = this.node("constructor", this.next());
        decl.params = this.parseParams();
        if (this.eat(":")) decl.children.push(this.parseExpression());
        if (this.at("{")) decl.children.push(this.parseBlock());
      } else if (v === "typealias") {
        decl = this.node("typealias", this.next());
        decl.name = this.next()?.value;
        if (this.eat("=")) decl.typeName = this.parseType();
      }
      if (decl) {
        decl.modifiers = [...(decl.modifiers ?? []), ...modifiers];
        decl.annotations = [...annotations, ...(decl.annotations ?? [])];
        return decl;
      }
      if (modifiers.length || annotations.length) {
        // modifiers before an expression (rare) — fall through
      }
    }
    return this.parseExpression();
  }

  parseArgs(): KotlinNode[] {
    const args: KotlinNode[] = [];
    if (!this.eat("(")) return args;
    while (this.peek() && !this.at(")")) {
      this.eat("*");
      // named argument name = value (but == is different token)
      let argName: string | undefined;
      if (this.peek()?.type === "id" && this.peek(1)?.value === "=") {
        argName = this.next()!.value;
        this.next();
      }
      const arg = this.parseExpression();
      if (argName) arg.extra = `named:${argName}`;
      args.push(arg);
      if (!this.eat(",")) break;
    }
    this.eat(")");
    return args;
  }

  parseLambda(): KotlinNode {
    const n = this.node("lambda");
    this.next(); // {
    // parameter list detection: scan for -> at depth 0
    let k = 0, depth = 0, hasParams = false;
    while (this.peek(k)) {
      const v = this.peek(k)!.value;
      if (v === "{" || v === "(" || v === "[") depth++;
      else if (v === "}" || v === ")" || v === "]") {
        if (depth === 0) break;
        depth--;
      } else if (v === "->" && depth === 0) { hasParams = true; break; }
      k++;
      if (k > 60) break;
    }
    n.params = [];
    if (hasParams) {
      while (this.peek() && !this.at("->")) {
        if (this.at("(")) {
          this.next();
          const names: string[] = [];
          while (this.peek() && !this.at(")")) {
            if (this.peek()?.type === "id") names.push(this.next()!.value);
            else this.next();
            this.eat(",");
          }
          this.eat(")");
          for (const nm of names) {
            n.params.push({ name: nm, typeName: "", annotations: [], line: n.line });
          }
        } else if (this.peek()?.type === "id") {
          const p = this.next()!;
          let typeName = "";
          if (this.eat(":")) typeName = this.parseType();
          n.params.push({ name: p.value, typeName, annotations: [], line: p.line });
        } else this.next();
        this.eat(",");
      }
      this.eat("->");
    }
    while (this.peek() && !this.at("}")) {
      const before = this.pos;
      try {
        const stmt = this.parseStatement();
        if (stmt) n.children.push(stmt);
      } catch { this.recover(); }
      if (this.pos === before) this.pos++;
      this.eat(";");
    }
    this.eat("}");
    return n;
  }

  /* -------- expressions (precedence climbing) -------- */
  parseExpression(): KotlinNode {
    if (++this.depth > 300) {
      this.depth--;
      const n = this.node("error");
      this.recover();
      return n;
    }
    try {
      return this.parseAssignment();
    } finally {
      this.depth--;
    }
  }
  parseAssignment(): KotlinNode {
    const left = this.parseElvis();
    const op = this.peek()?.value ?? "";
    if (["=", "+=", "-=", "*=", "/=", "%="].includes(op)) {
      const n = this.node("assign", this.next());
      n.value = op;
      n.target = left;
      n.children.push(this.parseAssignment());
      return n;
    }
    return left;
  }
  parseElvis(): KotlinNode {
    let left = this.parseOr();
    while (this.at("?:")) {
      const n = this.node("binary", this.next());
      n.value = "?:";
      n.target = left;
      n.children.push(this.parseOr());
      left = n;
    }
    return left;
  }
  parseOr(): KotlinNode { return this.parseBinary(["||"], () => this.parseAnd()); }
  parseAnd(): KotlinNode { return this.parseBinary(["&&"], () => this.parseEquality()); }
  parseEquality(): KotlinNode {
    return this.parseBinary(["==", "!=", "===", "!=="], () => this.parseComparison());
  }
  parseComparison(): KotlinNode {
    let left = this.parseRange();
    for (;;) {
      const v = this.peek()?.value ?? "";
      if (["<", ">", "<=", ">="].includes(v)) {
        const n = this.node("binary", this.next());
        n.value = v; n.target = left;
        n.children.push(this.parseRange());
        left = n;
      } else if (v === "in" || v === "!in") {
        const n = this.node("binary", this.next());
        n.value = v; n.target = left;
        n.children.push(this.parseRange());
        left = n;
      } else if (v === "is" || v === "!is") {
        const n = this.node("isCheck", this.next());
        n.value = v; n.target = left;
        n.typeName = this.parseType();
        left = n;
      } else if (v === "as" || v === "as?") {
        const n = this.node("cast", this.next());
        n.value = v; n.target = left;
        n.typeName = this.parseType();
        left = n;
      } else break;
    }
    return left;
  }
  parseRange(): KotlinNode {
    return this.parseBinary(["..", "..<"], () => this.parseAdditive());
  }
  parseAdditive(): KotlinNode {
    return this.parseBinary(["+", "-"], () => this.parseMultiplicative());
  }
  parseMultiplicative(): KotlinNode {
    return this.parseBinary(["*", "/", "%"], () => this.parseUnary());
  }
  parseBinary(ops: string[], next: () => KotlinNode): KotlinNode {
    let left = next();
    for (;;) {
      const v = this.peek()?.value ?? "";
      if (ops.includes(v)) {
        const n = this.node("binary", this.next());
        n.value = v; n.target = left;
        n.children.push(next());
        left = n;
        continue;
      }
      // known infix functions
      if (this.peek()?.type === "id" &&
          ["to", "until", "downTo", "step", "shl", "shr", "ushr",
           "and", "or", "xor"].includes(v) &&
          this.peek(1) && this.peek(1)!.value !== "=") {
        const n = this.node("binary", this.next());
        n.value = v; n.target = left;
        n.children.push(next());
        left = n;
        continue;
      }
      break;
    }
    return left;
  }
  parseUnary(): KotlinNode {
    const v = this.peek()?.value ?? "";
    if (["-", "+", "!", "++", "--"].includes(v)) {
      const n = this.node("unary", this.next());
      n.value = v;
      n.children.push(this.parseUnary());
      return n;
    }
    return this.parsePostfix();
  }
  parsePostfix(): KotlinNode {
    let expr = this.parsePrimary();
    for (;;) {
      const v = this.peek()?.value ?? "";
      if (v === "." || v === "?.") {
        this.next();
        const member = this.peek();
        if (member?.type !== "id") break;
        this.next();
        const n = this.node("member", member);
        n.name = member.value;
        n.value = v;
        n.target = expr;
        expr = n;
        continue;
      }
      if (v === "::") {
        this.next();
        const member = this.peek();
        const n = this.node("reference", member);
        n.name = member?.value;
        if (member) this.next();
        n.target = expr;
        expr = n;
        continue;
      }
      if (v === "!!") {
        const n = this.node("notNull", this.next());
        n.target = expr;
        expr = n;
        continue;
      }
      if (v === "++" || v === "--") {
        const n = this.node("unary", this.next());
        n.value = v + "post";
        n.target = expr;
        expr = n;
        continue;
      }
      if (v === "[") {
        const n = this.node("index", this.next());
        n.target = expr;
        while (this.peek() && !this.at("]")) {
          n.args = [...(n.args ?? []), this.parseExpression()];
          if (!this.eat(",")) break;
        }
        this.eat("]");
        expr = n;
        continue;
      }
      if (v === "<" && (expr.kind === "id" || expr.kind === "member")) {
        // generic call foo<T>(...) — only if balanced and '(' follows
        const save = this.pos;
        if (this.skipAngles() && (this.at("(") || this.at("{"))) {
          continue;
        }
        this.pos = save;
        break;
      }
      if (v === "(") {
        const n = this.node("call", this.peek());
        n.target = expr;
        n.name = expr.kind === "member" || expr.kind === "id"
          ? expr.name : undefined;
        n.args = this.parseArgs();
        expr = n;
        continue;
      }
      if (v === "{" && ["id", "member", "call"].includes(expr.kind)) {
        // trailing lambda
        const lambda = this.parseLambda();
        if (expr.kind === "call") {
          expr.args = [...(expr.args ?? []), lambda];
        } else {
          const n = this.node("call", this.peek());
          n.target = expr;
          n.name = expr.name;
          n.args = [lambda];
          expr = n;
        }
        continue;
      }
      break;
    }
    return expr;
  }

  parsePrimary(): KotlinNode {
    const t = this.peek();
    if (!t) return this.node("error");
    if (t.type === "str") {
      this.next();
      const n = this.node("string", t);
      n.value = t.value;
      n.vars = t.vars ?? [];
      return n;
    }
    if (t.type === "char" || t.type === "num") {
      this.next();
      const n = this.node("literal", t);
      n.value = t.value;
      return n;
    }
    const v = t.value;
    if (v === "(") {
      this.next();
      const inner = this.parseExpression();
      this.eat(")");
      return inner;
    }
    if (v === "{") return this.parseLambda();
    if (v === "[") {
      // collection literal / annotation use in expression position
      const n = this.node("collection", this.next());
      while (this.peek() && !this.at("]")) {
        n.children.push(this.parseExpression());
        if (!this.eat(",")) break;
      }
      this.eat("]");
      return n;
    }
    if (v === "if") {
      const n = this.node("if", this.next());
      if (this.eat("(")) {
        n.children.push(this.parseExpression());
        this.eat(")");
      }
      n.children.push(this.at("{") ? this.parseBlock() : this.parseStatement()!);
      if (this.eat("else")) {
        n.children.push(this.at("{") ? this.parseBlock() : this.parseStatement()!);
      }
      return n;
    }
    if (v === "when") {
      const n = this.node("when", this.next());
      if (this.eat("(")) {
        // subject may be val declaration
        if (this.at("val") || this.at("var")) {
          n.children.push(this.parseProperty([]));
        } else n.children.push(this.parseExpression());
        this.eat(")");
      }
      if (this.eat("{")) {
        while (this.peek() && !this.at("}")) {
          const entry = this.node("whenEntry");
          // conditions until ->
          let guard = 0;
          while (this.peek() && !this.at("->") && !this.at("}") && guard++ < 40) {
            if (this.eat("else")) { entry.extra = "else"; continue; }
            if (this.eat("is") || this.eat("!is")) {
              const chk = this.node("isCheck");
              chk.typeName = this.parseType();
              entry.children.push(chk);
            } else if (this.eat("in") || this.eat("!in")) {
              entry.children.push(this.parseExpression());
            } else {
              entry.children.push(this.parseExpression());
            }
            if (!this.eat(",")) break;
          }
          this.eat("->");
          const body = this.at("{") ? this.parseBlock() : this.parseStatement();
          if (body) entry.children.push(body);
          n.children.push(entry);
          this.eat(";");
        }
        this.eat("}");
      }
      return n;
    }
    if (v === "for") {
      const n = this.node("for", this.next());
      if (this.eat("(")) {
        // loop variable(s) in iterable
        const names: string[] = [];
        if (this.at("(")) {
          this.next();
          while (this.peek() && !this.at(")")) {
            if (this.peek()?.type === "id") names.push(this.next()!.value);
            else this.next();
            this.eat(",");
          }
          this.eat(")");
        } else if (this.peek()?.type === "id") {
          names.push(this.next()!.value);
          if (this.eat(":")) this.parseType();
        }
        n.extra = names.join(",");
        this.eat("in");
        n.children.push(this.parseExpression());
        this.eat(")");
      }
      const body = this.at("{") ? this.parseBlock() : this.parseStatement();
      if (body) n.children.push(body);
      return n;
    }
    if (v === "while") {
      const n = this.node("while", this.next());
      if (this.eat("(")) {
        n.children.push(this.parseExpression());
        this.eat(")");
      }
      const body = this.at("{") ? this.parseBlock() : this.parseStatement();
      if (body) n.children.push(body);
      return n;
    }
    if (v === "do") {
      const n = this.node("doWhile", this.next());
      const body = this.at("{") ? this.parseBlock() : this.parseStatement();
      if (body) n.children.push(body);
      if (this.eat("while") && this.eat("(")) {
        n.children.push(this.parseExpression());
        this.eat(")");
      }
      return n;
    }
    if (v === "try") {
      const n = this.node("try", this.next());
      if (this.at("{")) n.children.push(this.parseBlock());
      while (this.at("catch")) {
        const c = this.node("catch", this.next());
        if (this.eat("(")) {
          c.params = [];
          if (this.peek()?.type === "id") {
            const p = this.next()!;
            let typeName = "";
            if (this.eat(":")) typeName = this.parseType();
            c.params.push({ name: p.value, typeName, annotations: [], line: p.line });
          }
          this.eat(")");
        }
        if (this.at("{")) c.children.push(this.parseBlock());
        n.children.push(c);
      }
      if (this.eat("finally") && this.at("{")) {
        n.children.push(this.parseBlock());
      }
      return n;
    }
    if (v === "return" || v === "throw" || v === "break" || v === "continue") {
      const n = this.node(v, this.next());
      if (this.at("@")) {
        this.next();
        n.extra = this.next()?.value;
      }
      const nextTok = this.peek();
      if (nextTok && nextTok.line === t.line &&
          !["}", ")", "]", ",", ";"].includes(nextTok.value)) {
        n.children.push(this.parseExpression());
      }
      return n;
    }
    if (v === "object") {
      // anonymous object expression
      const n = this.parseObject([]);
      n.kind = "objectExpr";
      return n;
    }
    if (v === "fun") {
      // anonymous function
      const n = this.node("function", this.next());
      if (this.at("<")) this.skipAngles();
      n.params = this.parseParams();
      if (this.eat(":")) n.typeName = this.parseType();
      if (this.eat("=")) n.children.push(this.parseExpression());
      else if (this.at("{")) n.children.push(this.parseBlock());
      return n;
    }
    if (t.type === "id") {
      this.next();
      const n = this.node("id", t);
      n.name = t.value;
      return n;
    }
    // unknown token: consume to guarantee progress
    this.next();
    const n = this.node("error", t);
    n.value = t.value;
    if (this.diagnostics.length < 50 && !["}", ")", "]", ",", ";"].includes(v)) {
      this.diagnostics.push({
        line: t.line, col: t.col,
        message: `parser recovery: unexpected '${v}'`,
      });
    }
    return n;
  }
}

function ktSourceSet(filename: string): string {
  const m = filename.match(
    /(commonMain|androidMain|iosMain|jvmMain|jsMain|nativeMain|commonTest|androidTest|test|main)\//);
  return m ? m[1] : "";
}

export function parseKotlin(code: string, filename = "Main.kt"): KotlinUnit {
  const { tokens, diagnostics } = lexKotlin(code);
  const parser = new KotlinParser(tokens);
  const lines = code.split(/\r?\n/);
  let unit: KotlinUnit;
  try {
    unit = parser.parseUnit(filename, lines);
  } catch {
    unit = {
      filename, packageName: "", imports: [], types: [],
      declarations: [],
      diagnostics: [...diagnostics,
        { line: 1, col: 1, message: "parser recovery: file could not be fully parsed" }],
      lines, tokenCount: tokens.length, sourceSet: ktSourceSet(filename),
    };
    return unit;
  }
  unit.diagnostics = [...diagnostics, ...unit.diagnostics].slice(0, 50);
  return unit;
}

export function walkKotlin(node: KotlinNode, visit: (n: KotlinNode) => void): void {
  const stack: KotlinNode[] = [node];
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
function ktWalkOrdered(node: KotlinNode, visit: (n: KotlinNode) => void): void {
  visit(node);
  for (const a of node.annotations ?? []) ktWalkOrdered(a, visit);
  if (node.target) ktWalkOrdered(node.target, visit);
  for (const a of node.args ?? []) ktWalkOrdered(a, visit);
  for (const c of node.children) ktWalkOrdered(c, visit);
}

/* ============================ rule registry ============================ */
export type KotlinClassification =
  "confirmed" | "potential" | "informational" | "manual-review";

export interface KotlinRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; version: string;
}

const KT_A01 = "OWASP Top 10 2021 A01 Broken Access Control";
const KT_A02 = "OWASP Top 10 2021 A02 Cryptographic Failures";
const KT_A03 = "OWASP Top 10 2021 A03 Injection";
const KT_A05 = "OWASP Top 10 2021 A05 Security Misconfiguration";
const KT_A07 = "OWASP Top 10 2021 A07 Identification and Authentication Failures";
const KT_A08 = "OWASP Top 10 2021 A08 Software and Data Integrity Failures";
const KT_A10 = "OWASP Top 10 2021 A10 SSRF";
const KT_M1 = "OWASP MASVS-STORAGE";
const KT_M2 = "OWASP MASVS-CRYPTO";
const KT_M3 = "OWASP MASVS-AUTH";
const KT_M4 = "OWASP MASVS-NETWORK";
const KT_M5 = "OWASP MASVS-PLATFORM";
const KT_M6 = "OWASP MASVS-CODE";
const KT_M7 = "OWASP MASVS-RESILIENCE";

type KtRuleRow = [string, string, Severity, string, string, string, string, string, string];
function ktRule(row: KtRuleRow): KotlinRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: ktLs(bn, en),
    description: ktLs(
      `${bn} — AST/taint প্রমাণসহ চিহ্নিত; নিশ্চিত বনাম সম্ভাব্য আলাদা করে দেখানো হয়।`,
      `${en} — flagged with AST/taint evidence; confirmed vs potential is distinguished.`),
    remediation: ktLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (parameterized queries, " +
      "Keystore/EncryptedSharedPreferences, exported=false, " +
      "FLAG_IMMUTABLE, WebView JS off, SecureRandom, platform TLS) " +
      "are not flagged; context in unscanned files can still matter.",
    evidenceRequirement:
      "AST call/assignment/manifest node with tainted, constant or " +
      "configuration evidence at the reported line (secrets redacted).",
    version: KOTLIN_RULE_VERSION,
  };
}

const KT_RULE_ROWS: KtRuleRow[] = [
  // upgraded existing SRC IDs (stable)
  ["SRC-001", "hardcoded-secret", "HIGH", "CWE-798", KT_A07,
    "Hardcoded credential/secret", "Hardcoded credential/secret",
    "Load secrets from BuildConfig injected at build time, environment or a secret manager; rotate the exposed value.",
    "Secret build-time BuildConfig, environment বা secret manager থেকে নিন; ফাঁস হওয়া মান rotate করুন।"],
  ["SRC-002", "hardcoded-secret", "CRITICAL", "CWE-798", KT_A07,
    "Private/cloud key material in code", "Code-এ private/cloud key",
    "Remove and rotate the key immediately; never ship key material in an APK.",
    "Key এখনই সরিয়ে rotate করুন; APK-তে key material কখনো পাঠাবেন না।"],
  ["SRC-013", "weak-crypto", "MEDIUM", "CWE-327", KT_M2,
    "Weak hash algorithm (MD5/SHA-1)", "দুর্বল hash algorithm (MD5/SHA-1)",
    "Use SHA-256+ for integrity and bcrypt/Argon2/PBKDF2 for passwords.",
    "Integrity-তে SHA-256+, password-এ bcrypt/Argon2/PBKDF2 ব্যবহার করুন।"],
  ["SRC-034", "tls-verification", "MEDIUM", "CWE-295", KT_M4,
    "TLS verification disabled", "TLS যাচাই বন্ধ",
    "Keep platform TLS verification on; pin certificates for sensitive APIs.",
    "Platform TLS যাচাই চালু রাখুন; sensitive API-তে certificate pinning করুন।"],
  ["SRC-058", "sql-injection", "HIGH", "CWE-89", KT_A03,
    "SQL string built by concatenation/template", "Concatenation/template দিয়ে SQL string বানানো",
    "Use parameterized queries (Room @Query with :params, bind arguments).",
    "Parameterized query ব্যবহার করুন (Room @Query-তে :params, bind argument)।"],
  ["SRC-060", "sql-injection", "HIGH", "CWE-89", KT_A03,
    "Kotlin raw SQL with interpolation/taint", "Interpolation/taint সহ Kotlin raw SQL",
    "Use rawQuery/execSQL with ? placeholders and selection arguments, or Room.",
    "? placeholder ও selection argument সহ rawQuery/execSQL, অথবা Room ব্যবহার করুন।"],
  ["SRC-061", "command-injection", "HIGH", "CWE-78", KT_A03,
    "OS command execution with tainted/built input", "Tainted/জোড়া দেওয়া input দিয়ে OS command চালানো",
    "Avoid shell/process execution on Android; use argument arrays and allowlists if unavoidable.",
    "Android-এ shell/process চালানো এড়ান; লাগলেই argument array ও allowlist ব্যবহার করুন।"],
  ["SRC-062", "unsafe-deserialization", "HIGH", "CWE-502", KT_A08,
    "Unsafe Java native deserialization", "Unsafe Java native deserialization",
    "Use JSON/protobuf data-only formats; never deserialize untrusted bytes with ObjectInputStream.",
    "JSON/protobuf data-only format ব্যবহার করুন; অবিশ্বস্ত bytes ObjectInputStream দিয়ে deserialize করবেন না।"],
  ["SRC-063", "weak-crypto", "MEDIUM", "CWE-327", KT_M2,
    "Weak cipher (DES/RC4/ECB) or insecure Random", "দুর্বল cipher (DES/RC4/ECB) বা অনিরাপদ Random",
    "Use AES-GCM with Keystore keys and SecureRandom for security values.",
    "Keystore key সহ AES-GCM এবং security মানে SecureRandom ব্যবহার করুন।"],
  ["SRC-064", "weak-config", "MEDIUM", "CWE-276", KT_M1,
    "World-accessible storage / WebView JavaScript enabled", "World-accessible storage / WebView JavaScript চালু",
    "Use MODE_PRIVATE; enable WebView JavaScript only for trusted content.",
    "MODE_PRIVATE ব্যবহার করুন; শুধু বিশ্বস্ত content-এ WebView JavaScript চালু করুন।"],
  ["SRC-065", "path-traversal", "MEDIUM", "CWE-22", KT_A01,
    "Path traversal via tainted file path", "Tainted ফাইলের পথ দিয়ে path traversal",
    "Normalize the resolved path and verify containment inside the app-private directory.",
    "পথ normalize করে app-private folder-এর ভিতরে আছে কিনা যাচাই করুন।"],
  // Kotlin language / appsec
  ["KOTLIN-101", "ldap-injection", "HIGH", "CWE-90", KT_A03,
    "LDAP injection", "LDAP injection",
    "Escape LDAP filter metacharacters or use parameterized directory APIs.",
    "LDAP filter metacharacter escape করুন বা parameterized API ব্যবহার করুন।"],
  ["KOTLIN-102", "xpath-injection", "HIGH", "CWE-643", KT_A03,
    "XPath injection", "XPath injection",
    "Use XPath variables instead of concatenating input into expressions.",
    "Input জোড়া না দিয়ে XPath variable ব্যবহার করুন।"],
  ["KOTLIN-103", "code-injection", "CRITICAL", "CWE-917", KT_A03,
    "Unsafe expression/script evaluation", "Unsafe expression/script evaluation",
    "Never evaluate user input as SpEL/OGNL/MVEL/script; remove script engines from the app.",
    "User input কখনো SpEL/OGNL/MVEL/script হিসেবে চালাবেন না; app থেকে script engine বাদ দিন।"],
  ["KOTLIN-104", "sql-injection", "HIGH", "CWE-89", KT_A03,
    "Unsafe dynamic query construction (Room/SQLite)", "Unsafe dynamic query বানানো (Room/SQLite)",
    "Use @Query with bound parameters; for dynamic ORDER BY use an allowlist of column names.",
    "Bound parameter সহ @Query ব্যবহার করুন; dynamic ORDER BY-তে column নামের allowlist রাখুন।"],
  ["KOTLIN-105", "info-exposure", "MEDIUM", "CWE-532", KT_M1,
    "Sensitive data in logs (Logcat)", "Log-এ (Logcat) sensitive data",
    "Never log passwords/tokens/PII; strip verbose logs in release builds.",
    "Password/token/PII কখনো log করবেন না; release build-এ verbose log সরান।"],
  ["KOTLIN-106", "insecure-storage", "HIGH", "CWE-312", KT_M1,
    "Secrets in plaintext local storage", "Plaintext local storage-এ secret",
    "Use EncryptedSharedPreferences / EncryptedFile with Android Keystore keys.",
    "Android Keystore key সহ EncryptedSharedPreferences / EncryptedFile ব্যবহার করুন।"],
  ["KOTLIN-107", "unsafe-deserialization", "MEDIUM", "CWE-502", KT_A08,
    "Unsafe serialization of sensitive data", "Sensitive data-র unsafe serialization",
    "Do not serialize secrets into Intent extras/files; use data-only formats with @Transient for secrets.",
    "Secret Intent extra/file-এ serialize করবেন না; data-only format-এ secret @Transient রাখুন।"],
  ["KOTLIN-108", "weak-crypto", "HIGH", "CWE-321", KT_M2,
    "Hardcoded cryptographic key/IV", "Hardcoded cryptographic key/IV",
    "Generate keys in Android Keystore; random IV per message.",
    "Android Keystore-এ key বানান; প্রতি message-এ random IV।"],
  ["KOTLIN-109", "weak-crypto", "HIGH", "CWE-916", KT_M2,
    "Fast hash used for passwords", "Password-এ fast hash ব্যবহার",
    "Use bcrypt/Argon2/PBKDF2 with a per-password salt (server-side preferred).",
    "Per-password salt সহ bcrypt/Argon2/PBKDF2 ব্যবহার করুন (server-side ভালো)।"],
  ["KOTLIN-110", "tls-verification", "HIGH", "CWE-295", KT_M4,
    "Permissive TLS trust manager / hostname verifier", "সব গ্রহণকারী TLS trust manager / hostname verifier",
    "Use platform default trust manager and hostname verification; pin if needed.",
    "Platform default trust manager ও hostname যাচাই ব্যবহার করুন; দরকারে pinning করুন।"],
  ["KOTLIN-111", "ssrf", "HIGH", "CWE-918", KT_A10,
    "Request to user-controlled URL (SSRF/open fetch)", "User-নিয়ন্ত্রিত URL-এ request (SSRF/open fetch)",
    "Allowlist hosts/schemes before fetching; never fetch arbitrary deep-link URLs with credentials.",
    "Fetch-এর আগে host/scheme allowlist করুন; credential সহ যেকোনো deep-link URL fetch করবেন না।"],
  ["KOTLIN-112", "open-redirect", "MEDIUM", "CWE-601", KT_A01,
    "Open redirect / unvalidated deep-link navigation", "Open redirect / যাচাইহীন deep-link navigation",
    "Allowlist redirect/deep-link destinations and validate host+path parameters.",
    "Redirect/deep-link গন্তব্য allowlist করুন, host+path parameter যাচাই করুন।"],
  ["KOTLIN-113", "weak-config", "MEDIUM", "CWE-319", KT_M4,
    "Cleartext HTTP communication", "Cleartext HTTP যোগাযোগ",
    "Use https:// for all external communication.",
    "সব বাইরের যোগাযোগে https:// ব্যবহার করুন।"],
  ["KOTLIN-114", "code-injection", "HIGH", "CWE-470", KT_M6,
    "Reflection with user-controlled class/method", "User-নিয়ন্ত্রিত class/method দিয়ে reflection",
    "Allowlist class/method names; avoid reflection on external input.",
    "Class/method নাম allowlist করুন; বাইরের input-এ reflection এড়ান।"],
  ["KOTLIN-115", "code-injection", "HIGH", "CWE-470", KT_M6,
    "Dynamic code loading (DexClassLoader/reflection loading)", "Dynamic code loading (DexClassLoader)",
    "Do not load code from writable/external storage; ship code in the signed APK/AAB only.",
    "Writable/external storage থেকে code load করবেন না; code শুধু signed APK/AAB-তেই রাখুন।"],
  ["KOTLIN-116", "weak-auth", "MEDIUM", "CWE-476", KT_M6,
    "Unsafe !! on security-relevant nullable data", "Security-সংবেদনশীল nullable data-তে unsafe !!",
    "Validate external/auth data with safe calls and explicit checks instead of !!.",
    "!!-এর বদলে safe call ও স্পষ্ট যাচাই দিয়ে বাইরের/auth data পরীক্ষা করুন।"],
  ["KOTLIN-117", "weak-config", "MEDIUM", "CWE-362", KT_M6,
    "GlobalScope / unstructured coroutine with sensitive operation", "Sensitive কাজে GlobalScope / unstructured coroutine",
    "Use lifecycle-aware scopes (viewModelScope/lifecycleScope) so auth/sensitive work cancels with the UI.",
    "Lifecycle-aware scope (viewModelScope/lifecycleScope) ব্যবহার করুন যাতে auth/sensitive কাজ UI-র সাথে cancel হয়।"],
  ["KOTLIN-118", "weak-auth", "MEDIUM", "CWE-362", KT_M3,
    "Shared mutable authentication/session state", "Shared mutable authentication/session state",
    "Guard session state with synchronization/StateFlow and clear it on logout; avoid global mutable tokens.",
    "Session state synchronization/StateFlow দিয়ে রক্ষা করুন, logout-এ মুছুন; global mutable token এড়ান।"],
  ["KOTLIN-119", "info-exposure", "MEDIUM", "CWE-359", KT_M1,
    "Sensitive data crossing unsafe coroutine/context boundary", "Sensitive data অনিরাপদ coroutine/context সীমানা পার হওয়া",
    "Keep secrets in the owning scope; do not pass tokens into GlobalScope/async work that outlives logout.",
    "Secret নিজের scope-এ রাখুন; logout-এর পরেও বেঁচে থাকা GlobalScope/async কাজে token পাঠাবেন না।"],
  ["KOTLIN-120", "insecure-storage", "MEDIUM", "CWE-377", KT_M1,
    "Insecure temporary/external file handling", "অনিরাপদ temporary/external ফাইল ব্যবহার",
    "Use app-private cache/files dirs (createTempFile there); never put secrets on external storage.",
    "App-private cache/files folder ব্যবহার করুন; secret কখনো external storage-এ রাখবেন না।"],
  ["KOTLIN-121", "path-traversal", "HIGH", "CWE-22", KT_A01,
    "Zip Slip (archive entry path traversal)", "Zip Slip (archive entry path traversal)",
    "Normalize each entry path and verify containment before writing.",
    "লেখার আগে প্রতিটা entry পথ normalize করে containment যাচাই করুন।"],
  ["KOTLIN-122", "xxe", "MEDIUM", "CWE-611", KT_A05,
    "XXE: XML parser without external-entity hardening", "XXE: external-entity সুরক্ষা ছাড়া XML parser",
    "Disable DTDs/external entities (disallow-doctype-decl) on XML parser factories.",
    "XML parser factory-তে DTD/external entity বন্ধ করুন (disallow-doctype-decl)।"],
  ["KOTLIN-123", "weak-auth", "HIGH", "CWE-347", KT_M3,
    "JWT verification weakness", "JWT যাচাই দুর্বলতা",
    "Verify JWT signatures server-side with a strong key; reject alg=none; do not trust client-side claims for authorization.",
    "শক্তিশালী key দিয়ে server-side JWT signature যাচাই করুন; alg=none বাতিল করুন; authorization-এ client claim বিশ্বাস করবেন না।"],
  ["KOTLIN-124", "weak-auth", "MEDIUM", "CWE-256", KT_M3,
    "Plaintext password comparison/storage", "Plaintext password তুলনা/সংরক্ষণ",
    "Compare/store only salted slow hashes; verify with the encoder's matches().",
    "শুধু salted slow hash তুলনা/সংরক্ষণ করুন; encoder-এর matches() দিয়ে যাচাই করুন।"],
  ["KOTLIN-125", "info-exposure", "MEDIUM", "CWE-359", KT_M1,
    "Sensitive data leakage via clipboard/share/intent", "Clipboard/share/intent দিয়ে sensitive data ফাঁস",
    "Do not place secrets on the clipboard or in implicit share intents; use explicit intents and clear clipboard data.",
    "Secret clipboard বা implicit share intent-এ রাখবেন না; explicit intent ব্যবহার করুন, clipboard মুছুন।"],
  // Android platform
  ["ANDROID-201", "weak-config", "HIGH", "CWE-926", KT_M5,
    "Exported component without permission protection", "Permission সুরক্ষা ছাড়া exported component",
    "Set android:exported=false unless required; protect exported components with a signature permission and validate all input.",
    "দরকার না হলে android:exported=false রাখুন; exported component signature permission দিয়ে রক্ষা করুন, সব input যাচাই করুন।"],
  ["ANDROID-202", "weak-config", "HIGH", "CWE-926", KT_M5,
    "Exported content provider without permission", "Permission ছাড়া exported content provider",
    "Set exported=false or require read/write permissions; use grantUriPermissions narrowly.",
    "exported=false রাখুন অথবা read/write permission বাধ্যতামূলক করুন; grantUriPermissions সীমিত রাখুন।"],
  ["ANDROID-203", "weak-config", "HIGH", "CWE-927", KT_M5,
    "Intent redirection (launching attacker-supplied intent)", "Intent redirection (আক্রমণকারীর intent চালানো)",
    "Never startActivity() an intent received from extras; rebuild explicit intents with allowlisted components.",
    "Extra থেকে পাওয়া intent কখনো startActivity() করবেন না; allowlisted component দিয়ে explicit intent আবার বানান।"],
  ["ANDROID-204", "weak-config", "MEDIUM", "CWE-927", KT_M5,
    "Mutable/implicit PendingIntent", "Mutable/implicit PendingIntent",
    "Use explicit intents with FLAG_IMMUTABLE (add FLAG_UPDATE_CURRENT only as needed).",
    "FLAG_IMMUTABLE সহ explicit intent ব্যবহার করুন।"],
  ["ANDROID-205", "weak-config", "MEDIUM", "CWE-939", KT_M5,
    "Deep link / App Link without verification or validation", "যাচাই/validation ছাড়া deep link / App Link",
    "Use verified App Links (autoVerify + assetlinks) and validate every deep-link parameter before use.",
    "Verified App Links (autoVerify + assetlinks) ব্যবহার করুন, প্রতিটা deep-link parameter যাচাই করুন।"],
  ["ANDROID-206", "xss", "HIGH", "CWE-749", KT_M5,
    "WebView JavaScript interface exposure", "WebView JavaScript interface উন্মুক্ত",
    "Expose @JavascriptInterface only to trusted first-party content; remove it before loading untrusted URLs.",
    "শুধু বিশ্বস্ত first-party content-এ @JavascriptInterface দিন; অবিশ্বস্ত URL load-এর আগে সরান।"],
  ["ANDROID-207", "weak-config", "MEDIUM", "CWE-200", KT_M5,
    "WebView file/content access enabled", "WebView file/content access চালু",
    "Disable allowFileAccess/allowContentAccess/allowFileAccessFromFileURLs unless strictly required.",
    "একান্ত দরকার না হলে allowFileAccess/allowContentAccess বন্ধ রাখুন।"],
  ["ANDROID-208", "xss", "HIGH", "CWE-79", KT_M5,
    "WebView loads tainted URL / proceeds on SSL errors", "WebView tainted URL load করে / SSL error-এ এগিয়ে যায়",
    "Allowlist WebView URLs; in onReceivedSslError always cancel, never proceed().",
    "WebView URL allowlist করুন; onReceivedSslError-এ সবসময় cancel করুন, proceed() নয়।"],
  ["ANDROID-209", "weak-config", "MEDIUM", "CWE-200", KT_M5,
    "FileProvider exposes overly broad paths", "FileProvider অতিরিক্ত বিস্তৃত পথ উন্মুক্ত করে",
    "Scope FileProvider paths to the narrowest subdirectory; never root/external root.",
    "FileProvider পথ সবচেয়ে সংকীর্ণ subdirectory-তে সীমিত রাখুন; root/external root নয়।"],
  ["ANDROID-210", "weak-config", "MEDIUM", "CWE-862", KT_M5,
    "Dangerous permission used without runtime check/request", "Runtime check/request ছাড়া dangerous permission ব্যবহার",
    "Check ContextCompat.checkSelfPermission and request at runtime before using dangerous permissions/APIs.",
    "Dangerous permission/API ব্যবহারের আগে checkSelfPermission যাচাই ও runtime request করুন।"],
  ["ANDROID-211", "weak-config", "MEDIUM", "CWE-312", KT_M1,
    "android:allowBackup enabled", "android:allowBackup চালু",
    "Set android:allowBackup=false or define strict backup rules excluding secrets.",
    "android:allowBackup=false রাখুন অথবা secret বাদ দিয়ে কঠোর backup rules দিন।"],
  ["ANDROID-212", "weak-config", "MEDIUM", "CWE-319", KT_M4,
    "Cleartext traffic permitted (manifest/network config)", "Cleartext traffic অনুমোদিত (manifest/network config)",
    "Disable cleartext (usesCleartextTraffic=false, cleartextTrafficPermitted=false); use HTTPS everywhere.",
    "Cleartext বন্ধ করুন (usesCleartextTraffic=false); সব জায়গায় HTTPS ব্যবহার করুন।"],
  ["ANDROID-213", "tls-verification", "MEDIUM", "CWE-295", KT_M4,
    "Network config trusts user-added CAs", "Network config user-added CA বিশ্বাস করে",
    "Trust system CAs only in release; user CA trust belongs in debug-only configs.",
    "Release-এ শুধু system CA বিশ্বাস করুন; user CA শুধু debug config-এ।"],
  ["ANDROID-214", "weak-config", "HIGH", "CWE-489", KT_M7,
    "android:debuggable enabled", "android:debuggable চালু",
    "Never ship debuggable=true; let the release build type set it false.",
    "debuggable=true কখনো ship করবেন না; release build type-এ false থাকুক।"],
  ["ANDROID-215", "weak-auth", "MEDIUM", "CWE-287", KT_M3,
    "Biometric authentication without CryptoObject for sensitive operation", "Sensitive কাজে CryptoObject ছাড়া biometric authentication",
    "Bind biometric success to a Keystore CryptoObject for sensitive operations; do not trust a boolean callback alone.",
    "Sensitive কাজে biometric সাফল্য Keystore CryptoObject-এর সাথে বাঁধুন; শুধু boolean callback বিশ্বাস করবেন না।"],
  ["ANDROID-216", "info-exposure", "MEDIUM", "CWE-927", KT_M5,
    "Insecure IPC: implicit intent/broadcast with sensitive data", "অনিরাপদ IPC: sensitive data সহ implicit intent/broadcast",
    "Use explicit intents and signature-permission-protected broadcasts for sensitive data.",
    "Sensitive data-তে explicit intent ও signature-permission সুরক্ষিত broadcast ব্যবহার করুন।"],
  ["ANDROID-217", "insecure-storage", "HIGH", "CWE-312", KT_M1,
    "Sensitive data written to external/shared storage", "External/shared storage-এ sensitive data লেখা",
    "Keep secrets in app-private storage encrypted with Keystore-backed keys.",
    "Secret Keystore-backed key দিয়ে encrypt করে app-private storage-এ রাখুন।"],
  ["ANDROID-218", "weak-config", "LOW", "CWE-693", KT_M7,
    "Weak ProGuard/R8 configuration", "দুর্বল ProGuard/R8 configuration",
    "Enable R8 minification/obfuscation for release; avoid blanket -keep rules and -dontobfuscate.",
    "Release-এ R8 minification/obfuscation চালু রাখুন; blanket -keep ও -dontobfuscate এড়ান।"],
  // Gradle / dependencies
  ["KOTLIN-301", "dependency", "MEDIUM", "CWE-1104", KT_A08,
    "Dynamic/unpinned dependency version", "Dynamic/unpinned dependency version",
    "Pin exact versions (version catalog) and use Gradle dependency verification/lockfiles.",
    "নির্দিষ্ট version pin করুন (version catalog), Gradle dependency verification/lockfile ব্যবহার করুন।"],
  ["KOTLIN-302", "dependency", "HIGH", "CWE-319", KT_A08,
    "Plain-HTTP dependency repository", "Plain-HTTP dependency repository",
    "Use https:// repositories with dependency verification metadata.",
    "Dependency verification metadata সহ https:// repository ব্যবহার করুন।"],
  ["KOTLIN-303", "dependency", "HIGH", "CWE-1104", KT_A08,
    "Known-vulnerable dependency (imported intel)", "পরিচিত দুর্বল dependency (imported intel)",
    "Upgrade to a fixed version named in the advisory.",
    "Advisory-তে বলা fixed version-এ upgrade করুন।"],
  ["KOTLIN-304", "dependency", "LOW", "CWE-1104", KT_A08,
    "Dependency without a resolvable version / version inconsistency", "Version বোঝা যায় না / version অসঙ্গতি",
    "Declare versions in the version catalog; keep one version per artifact across modules.",
    "Version catalog-এ version ঘোষণা করুন; প্রতি artifact-এ একটাই version রাখুন।"],
  ["KOTLIN-305", "dependency", "MEDIUM", "CWE-1104", KT_A08,
    "Risky dependency source (file/flatDir/system)", "ঝুঁকিপূর্ণ dependency source (file/flatDir/system)",
    "Depend on pinned coordinates from trusted repositories, not local jars/flatDir.",
    "Local jar/flatDir নয়, বিশ্বস্ত repository-র pinned coordinate ব্যবহার করুন।"],
  ["KOTLIN-306", "dependency", "LOW", "CWE-1104", KT_A08,
    "Outdated Kotlin/Android Gradle plugin configuration", "পুরনো Kotlin/Android Gradle plugin configuration",
    "Keep Kotlin and Android Gradle Plugin versions current and consistent across modules.",
    "Kotlin ও Android Gradle Plugin version হালনাগাদ ও সব module-এ এক রাখুন।"],
];

export const KOTLIN_RULES: KotlinRuleMeta[] = KT_RULE_ROWS.map(ktRule);
export const KOTLIN_RULE_MAP = new Map(KOTLIN_RULES.map((r) => [r.id, r]));

export interface KotlinIntelEntry {
  name: string; affected: string; id: string; severity?: Severity;
  source?: string; dataset?: string; updatedAt?: string;
}
export interface KotlinCustomRule {
  id: string;
  /** Declarative only — matched against AST call names. No code runs. */
  sinkMethod?: string;
  annotation?: string;
  stringContains?: string;
  severity?: Severity;
  message?: string;
}
export interface KotlinOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: KotlinCustomRule[];
  intelEntries?: KotlinIntelEntry[];
  datasetFreshness?: string;
  shouldCancel?: () => boolean;
  maxFiles?: number;
}

/* ============================ analysis helpers ============================ */
const KT_SECRET_NAME =
  /(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token|credential)/i;
const KT_PLACEHOLDER =
  /^(example|changeme|placeholder|test|dummy|sample|your[-_ ]|xxx+|\*+|null|none|empty)/i;
const KT_SOURCE_CALLS = new Set([
  "getStringExtra", "getIntExtra", "getLongExtra", "getBooleanExtra",
  "getParcelableExtra", "getSerializableExtra", "getCharSequenceExtra",
  "getParameter", "getHeader", "getQueryParameter", "readLine",
  "getString", "getCharSequence", "getDataString",
]);
const KT_SANITIZERS = new Set([
  "encode", "encodeForHTML", "htmlEncode", "sanitize", "escape",
  "escapeHtml", "validate", "requireValid", "parseInt", "parseLong",
  "toIntOrNull", "toLongOrNull", "toDoubleOrNull", "fromString",
  "bindString", "bindLong", "bindInt", "quote", "isValid",
]);

function ktChain(node: KotlinNode | undefined): string[] {
  if (!node) return [];
  if (node.kind === "id") return [node.name ?? ""];
  if (node.kind === "member") return [...ktChain(node.target), node.name ?? ""];
  if (node.kind === "call") return ktChain(node.target);
  if (node.kind === "notNull") return ktChain(node.target);
  if (node.kind === "cast") return ktChain(node.target);
  return [];
}
function ktCallName(node: KotlinNode): string {
  if (node.kind !== "call") return "";
  return node.name ?? ktChain(node.target).pop() ?? "";
}
function ktReceiverChain(node: KotlinNode): string[] {
  const chain = ktChain(node.target);
  return chain.slice(0, -1);
}
function ktExprIds(node: KotlinNode | undefined, out = new Set<string>()): Set<string> {
  if (!node) return out;
  ktWalkOrdered(node, (n) => {
    if (n.kind === "id" && n.name) out.add(n.name);
    if (n.kind === "member" && n.name) out.add(n.name);
    for (const v of n.vars ?? []) out.add(v);
  });
  return out;
}
function ktStringValue(
  node: KotlinNode | undefined, constants: Map<string, string>,
): string | null {
  if (!node) return null;
  if (node.kind === "string") {
    return (node.vars?.length ?? 0) === 0 ? node.value ?? "" : null;
  }
  if (node.kind === "id" && node.name) return constants.get(node.name) ?? null;
  if (node.kind === "binary" && node.value === "+") {
    const a = ktStringValue(node.target, constants);
    const b = ktStringValue(node.children[0], constants);
    return a !== null && b !== null ? a + b : null;
  }
  if (node.kind === "member" && node.name) {
    return constants.get(node.name) ?? null;
  }
  return null;
}
function ktIsConcatOrTemplate(
  node: KotlinNode | undefined, constants: Map<string, string>,
): boolean {
  if (!node) return false;
  if (node.kind === "string") return (node.vars?.length ?? 0) > 0;
  if (node.kind === "binary" && node.value === "+") {
    return ktStringValue(node, constants) === null;
  }
  if (node.kind === "call" && ["format", "buildString"].includes(ktCallName(node))) {
    return (node.args ?? []).some((a) => ktStringValue(a, constants) === null);
  }
  if (node.kind === "id" && node.name) return !constants.has(node.name);
  return false;
}
function ktCollect(node: KotlinNode, kind: string): KotlinNode[] {
  const out: KotlinNode[] = [];
  ktWalkOrdered(node, (n) => { if (n.kind === kind) out.push(n); });
  return out;
}

interface KtSummary { params: Set<number>; source: boolean }
function ktSummaries(units: KotlinUnit[]): Map<string, KtSummary> {
  const summaries = new Map<string, KtSummary>();
  for (const unit of units) {
    for (const decl of unit.declarations) {
      for (const fn of ktCollect(decl, "function")) {
        if (!fn.name) continue;
        const summary: KtSummary = { params: new Set(), source: false };
        const returns: KotlinNode[] = [];
        for (const child of fn.children) {
          if (child.kind === "block") {
            for (const r of ktCollect(child, "return")) {
              if (r.children[0]) returns.push(r.children[0]);
            }
          } else returns.push(child);
        }
        for (const ret of returns) {
          const ids = ktExprIds(ret);
          (fn.params ?? []).forEach((p, idx) => {
            if (ids.has(p.name)) summary.params.add(idx);
          });
          ktWalkOrdered(ret, (n) => {
            if (n.kind === "call" && KT_SOURCE_CALLS.has(ktCallName(n))) {
              summary.source = true;
            }
          });
        }
        if (summary.params.size || summary.source) {
          summaries.set(fn.name, summary);
        }
      }
    }
  }
  return summaries;
}
function ktConstants(units: KotlinUnit[]): Map<string, string> {
  const constants = new Map<string, string>();
  for (const unit of units) {
    for (const decl of unit.declarations) {
      for (const prop of ktCollect(decl, "property")) {
        const init = prop.children.find((c) => c.kind !== "delegate" &&
          c.kind !== "accessor");
        if (prop.name && init?.kind === "string" &&
            (init.vars?.length ?? 0) === 0) {
          constants.set(prop.name, init.value ?? "");
        }
      }
    }
  }
  return constants;
}

interface KtScopeCtx {
  functionName: string;
  className: string;
  validated: Set<string>;
  encryptedPrefs: Set<string>;
  implicitSensitiveIntents: Set<string>;
  extraIntentVars: Set<string>;
  safeVars: Set<string>;
  containmentCheck: boolean;
  inGlobalScope: boolean;
}

class KtAnalyzer {
  specs: FindingSpec[] = [];
  private unit: KotlinUnit;
  private options: KotlinOptions;
  private summaries: Map<string, KtSummary>;
  private constants: Map<string, string>;
  private emitted = new Set<string>();
  constructor(
    unit: KotlinUnit, options: KotlinOptions,
    summaries: Map<string, KtSummary>, constants: Map<string, string>,
  ) {
    this.unit = unit;
    this.options = options;
    this.summaries = summaries;
    this.constants = constants;
  }
  emit(
    ruleId: string, node: { line: number; col: number },
    classification: KotlinClassification, confidence: number,
    severity?: Severity, note?: string,
  ): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly?.length &&
        !this.options.enabledOnly.includes(ruleId)) return;
    const meta = KOTLIN_RULE_MAP.get(ruleId);
    if (!meta) return;
    const key = `${ruleId}|${node.line}|${node.col}`;
    if (this.emitted.has(key)) return;
    this.emitted.add(key);
    const evidence = redact(
      (this.unit.lines[node.line - 1] ?? "").trim()).slice(0, 300);
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence,
      language: "kotlin", analyzerVersion: KOTLIN_ANALYZER_VERSION,
      referenceValue: this.unit.filename,
      line: node.line, column: node.col,
      evidence: note ? `${evidence} [${note}]` : evidence,
      explanation: ktLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}; ${meta.owasp}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}; ${meta.owasp}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }

  isSource(node: KotlinNode): boolean {
    if (node.kind === "call") {
      const name = ktCallName(node);
      if (KT_SOURCE_CALLS.has(name)) {
        // arguments?.getString / bundle getString is external input;
        // plain resources getString(R.string.x) is not.
        if (name === "getString" || name === "getCharSequence") {
          const recv = ktReceiverChain(node).join(".");
          const argText = (node.args ?? []).map((a) => ktChain(a).join(".")).join(",");
          if (/R\.string/.test(argText) && !/argument|bundle|intent|extra/i.test(recv)) {
            return false;
          }
          return /argument|bundle|intent|extra|savedInstanceState/i.test(recv) ||
            (node.args?.[0]?.kind === "string");
        }
        return true;
      }
      if (name === "toString") {
        const recv = ktChain(node.target).join(".");
        if (/\.text$/.test(recv) || /edit|input|field/i.test(recv)) return true;
      }
      if (["readText", "readBytes", "bufferedReader"].includes(name)) {
        const recv = ktChain(node.target).join(".");
        if (/input|socket|connection|response|stream/i.test(recv)) return true;
      }
    }
    if (node.kind === "member") {
      const chain = ktChain(node).join(".");
      if (/(^|\.)intent\.(data|extras|dataString)$/.test(chain)) return true;
      if (/clipboard.*primaryClip|primaryClip.*text/i.test(chain)) return true;
      if (/\.text$/.test(chain) &&
          /edit|input|field|search/i.test(chain)) return true;
    }
    return false;
  }

  isTainted(
    node: KotlinNode | undefined, taint: Set<string>, ctx: KtScopeCtx,
  ): boolean {
    if (!node) return false;
    if (this.isSource(node)) return true;
    switch (node.kind) {
      case "id":
        return !!node.name && taint.has(node.name) &&
          !ctx.validated.has(node.name);
      case "string":
        return (node.vars ?? []).some((v) => taint.has(v) &&
          !ctx.validated.has(v));
      case "member": {
        if (node.name && taint.has(node.name) &&
            !ctx.validated.has(node.name)) return true;
        return this.isTainted(node.target, taint, ctx);
      }
      case "call": {
        const name = ktCallName(node);
        if (KT_SANITIZERS.has(name)) return false;
        if (["matches", "contains", "startsWith", "equals", "isEmpty",
             "isNotEmpty", "isBlank", "isNotBlank", "length"].includes(name)) {
          return false;
        }
        const summary = this.summaries.get(name);
        if (summary) {
          if (summary.source) return true;
          for (const idx of summary.params) {
            if (this.isTainted(node.args?.[idx], taint, ctx)) return true;
          }
        }
        if (this.isTainted(node.target, taint, ctx)) return true;
        return (node.args ?? []).some((a) => a.kind !== "lambda" &&
          this.isTainted(a, taint, ctx));
      }
      case "binary":
      case "assign":
        return this.isTainted(node.target, taint, ctx) ||
          node.children.some((c) => this.isTainted(c, taint, ctx));
      case "notNull":
      case "cast":
      case "unary":
      case "index":
        return this.isTainted(node.target, taint, ctx) ||
          (node.args ?? []).some((a) => this.isTainted(a, taint, ctx));
      default:
        return node.children.some((c) => this.isTainted(c, taint, ctx));
    }
  }

  analyze(): FindingSpec[] {
    this.fileLevelChecks();
    // scopes: every function/accessor/init + top-level declarations
    const scopes: Array<{ node: KotlinNode; className: string }> = [];
    const collectScopes = (node: KotlinNode, className: string) => {
      for (const child of node.children) {
        const cn = ["class", "interface", "object", "objectExpr"].includes(child.kind)
          ? child.name ?? className : className;
        if (["function", "accessor", "init", "constructor"].includes(child.kind)) {
          scopes.push({ node: child, className });
        }
        collectScopes(child, cn);
      }
    };
    for (const decl of this.unit.declarations) {
      if (["function", "init"].includes(decl.kind)) {
        scopes.push({ node: decl, className: "" });
      } else if (decl.kind === "property") {
        scopes.push({ node: decl, className: "" });
      } else if (!["class", "interface", "object"].includes(decl.kind)) {
        scopes.push({ node: decl, className: "" });
      }
      collectScopes(decl, decl.name ?? "");
    }
    for (const scope of scopes) this.analyzeScope(scope.node, scope.className);
    this.customRuleChecks();
    return this.specs;
  }

  fileLevelChecks(): void {
    const text = this.unit.lines.join("\n");
    // key material anywhere (redacted evidence)
    this.unit.lines.forEach((line, idx) => {
      if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/.test(line)) {
        this.emit("SRC-002", { line: idx + 1, col: 1 }, "confirmed", 95);
      }
    });
    for (const decl of this.unit.declarations) {
      ktWalkOrdered(decl, (n) => {
        if (n.kind === "property") this.checkPropertyDecl(n, "");
        if (["class", "object", "objectExpr"].includes(n.kind)) {
          this.checkClassDecl(n);
        }
        if (n.kind === "annotation" &&
            /(^|\.)Query$/.test(n.name ?? "")) {
          const arg = n.args?.[0];
          if (arg && ktIsConcatOrTemplate(arg, this.constants) &&
              ktStringValue(arg, this.constants) === null &&
              arg.kind !== "string") {
            this.emit("KOTLIN-104", n, "potential", 70);
          }
        }
      });
    }
    // XXE factories without hardening anywhere in file
    if (!/disallow-doctype-decl|setFeature|XMLConstants\.ACCESS_EXTERNAL|setXIncludeAware\s*\(\s*false/.test(text)) {
      for (const decl of this.unit.declarations) {
        for (const call of ktCollect(decl, "call")) {
          const recv = ktChain(call.target).join(".");
          if (ktCallName(call) === "newInstance" &&
              /(DocumentBuilderFactory|SAXParserFactory|SAXTransformerFactory|TransformerFactory|XMLInputFactory)/.test(recv)) {
            this.emit("KOTLIN-122", call, "potential", 70);
          }
        }
      }
    }
    // dangerous API without runtime permission handling in file
    const hasPermHandling =
      /checkSelfPermission|requestPermissions|RequestPermission|ActivityResultContracts/.test(text);
    if (!hasPermHandling) {
      for (const decl of this.unit.declarations) {
        for (const call of ktCollect(decl, "call")) {
          const name = ktCallName(call);
          if (["getLastKnownLocation", "requestLocationUpdates",
               "startRecording", "openCamera", "getDeviceId",
               "getSubscriberId"].includes(name)) {
            this.emit("ANDROID-210", call, "potential", 65);
          }
        }
      }
    }
  }

  checkPropertyDecl(n: KotlinNode, className: string): void {
    void className;
    const init = n.children.find((c) => c.kind !== "delegate" &&
      c.kind !== "accessor");
    const name = n.name ?? "";
    if (init && KT_SECRET_NAME.test(name)) {
      const value = ktStringValue(init, this.constants);
      if (value !== null && value.length >= 6 &&
          !KT_PLACEHOLDER.test(value)) {
        this.emit("SRC-001", n, "confirmed", 85);
      }
    }
    // shared mutable auth state in object/companion/top-level handled
    // by caller context via modifiers/extra; here: var token/session
    if (n.extra === "var" && /(token|session|auth|password)/i.test(name) &&
        (n.modifiers ?? []).length >= 0) {
      // only when declared inside object/companion — marked by walker
      if ((n as KotlinNode & { __shared?: boolean }).__shared) {
        this.emit("KOTLIN-118", n, "potential", 65);
      }
    }
  }

  checkClassDecl(n: KotlinNode): void {
    const supers = n.children.filter((c) => c.kind === "supertype")
      .map((c) => c.name ?? "");
    const isSerializable = supers.some((s) => /Serializable/.test(s)) ||
      (n.annotations ?? []).some((a) => /Serializable/.test(a.name ?? ""));
    if (isSerializable) {
      for (const member of n.children) {
        if (member.kind === "property" &&
            KT_SECRET_NAME.test(member.name ?? "") &&
            !(member.annotations ?? []).some((a) => /Transient/.test(a.name ?? "")) &&
            !(member.modifiers ?? []).includes("transient")) {
          this.emit("KOTLIN-107", member, "potential", 70);
        }
      }
      for (const p of n.params ?? []) {
        if (KT_SECRET_NAME.test(p.name) &&
            !p.annotations.some((a) => /Transient/.test(a))) {
          this.emit("KOTLIN-107", n, "potential", 70);
        }
      }
    }
    // trust manager with empty check methods
    const isTrustManager = supers.some((s) => /X509TrustManager|TrustManager/.test(s)) ||
      /TrustManager/.test(n.name ?? "");
    if (isTrustManager) {
      for (const member of n.children) {
        if (member.kind === "function" &&
            ["checkClientTrusted", "checkServerTrusted"].includes(member.name ?? "")) {
          const body = member.children.find((c) => c.kind === "block");
          if (body && body.children.length === 0) {
            this.emit("SRC-034", member, "confirmed", 90);
          }
        }
      }
    }
    // shared mutable auth state inside object/companion
    if (n.kind === "object" || (n.modifiers ?? []).includes("companion")) {
      for (const member of n.children) {
        const members = member.kind === "classBody" ? member.children : [member];
        for (const m of members) {
          if (m.kind === "property" && m.extra === "var" &&
              /(token|session|auth|password)/i.test(m.name ?? "")) {
            this.emit("KOTLIN-118", m, "potential", 65);
          }
          if (m.kind === "object" ||
              (m.modifiers ?? []).includes("companion")) {
            this.checkClassDecl(m);
          }
        }
      }
    }
  }

  customRuleChecks(): void {
    for (const rule of this.options.customRules ?? []) {
      for (const decl of this.unit.declarations) {
        ktWalkOrdered(decl, (n) => {
          const hit =
            (rule.sinkMethod && n.kind === "call" &&
              ktCallName(n) === rule.sinkMethod) ||
            (rule.annotation && n.kind === "annotation" &&
              (n.name ?? "").endsWith(rule.annotation)) ||
            (rule.stringContains && n.kind === "string" &&
              (n.value ?? "").includes(rule.stringContains));
          if (hit) {
            this.specs.push({
              id: rule.id, ruleId: rule.id, category: "custom",
              severity: rule.severity ?? "MEDIUM", confidence: 70,
              language: "kotlin",
              analyzerVersion: KOTLIN_ANALYZER_VERSION,
              referenceValue: this.unit.filename,
              line: n.line, column: n.col,
              evidence: redact(
                (this.unit.lines[n.line - 1] ?? "").trim()).slice(0, 300),
              explanation: ktLs(
                rule.message ?? "Custom declarative rule matched.",
                rule.message ?? "Custom declarative rule matched."),
              remediation: ktLs("Rule-এর নির্দেশনা অনুসরণ করুন।",
                "Follow the custom rule guidance."),
              verification: "POTENTIAL", cwe: "CWE-0",
            });
          }
        });
      }
    }
  }

  analyzeScope(scope: KotlinNode, className: string): void {
    const taint = new Set<string>();
    const ctx: KtScopeCtx = {
      functionName: scope.name ?? "",
      className,
      validated: new Set(),
      encryptedPrefs: new Set(),
      implicitSensitiveIntents: new Set(),
      extraIntentVars: new Set(),
      safeVars: new Set(),
      containmentCheck: false,
      inGlobalScope: false,
    };
    // controller-style params are input
    for (const p of scope.params ?? []) {
      if (p.annotations.some((a) =>
          /RequestParam|PathVariable|RequestBody|RequestHeader/.test(a))) {
        taint.add(p.name);
      }
    }
    // pre-scan validations / containment checks in this scope
    ktWalkOrdered(scope, (n) => {
      if (n.kind === "binary" && n.value === "in") {
        for (const id of ktExprIds(n.target)) ctx.validated.add(id);
      }
      if (n.kind === "call" &&
          ["contains", "startsWith", "require", "check"].includes(ktCallName(n))) {
        for (const a of n.args ?? []) {
          for (const id of ktExprIds(a)) ctx.validated.add(id);
        }
        if (ktCallName(n) === "startsWith") {
          for (const id of ktExprIds(n.target)) ctx.validated.add(id);
          ctx.containmentCheck = true;
        }
      }
    });
    if (["function", "accessor", "init", "constructor", "property"]
        .includes(scope.kind)) {
      for (const child of scope.children) {
        this.processNode(child, taint, ctx);
      }
    } else {
      // top-level script statement (.kts / fragment)
      this.processNode(scope, taint, ctx);
    }
  }

  processNode(node: KotlinNode, taint: Set<string>, ctx: KtScopeCtx): void {
    switch (node.kind) {
      case "function":
      case "class":
      case "interface":
      case "object":
      case "objectExpr":
        // separate scopes; still check annotations' args
        for (const a of node.annotations ?? []) {
          for (const arg of a.args ?? []) this.processNode(arg, taint, ctx);
        }
        return;
      case "property": {
        for (const child of node.children) {
          if (child.kind === "accessor") continue;
          this.processNode(child, taint, ctx);
        }
        const init = node.children.find((c) => c.kind !== "delegate" &&
          c.kind !== "accessor");
        const delegate = node.children.find((c) => c.kind === "delegate");
        const valueNode = init ?? delegate?.children[0];
        if (node.name && valueNode) {
          if (this.isTainted(valueNode, taint, ctx) ||
              this.isSource(valueNode)) {
            for (const nm of node.name.split(",")) taint.add(nm.trim());
          }
          if (valueNode.kind === "call" &&
              /EncryptedSharedPreferences/.test(ktChain(valueNode.target).join("."))) {
            ctx.encryptedPrefs.add(node.name);
          }
          if (this.isImplicitIntent(valueNode)) {
            ctx.implicitSensitiveIntents.add(node.name);
          }
          if (ktCollect(valueNode, "call").some((c) =>
              KT_SANITIZERS.has(ktCallName(c))) &&
              !this.isTainted(valueNode, taint, ctx)) {
            ctx.safeVars.add(node.name);
          }
          if (ktCollect(valueNode, "call").some((c) =>
              ["getParcelableExtra", "getSerializableExtra"]
                .includes(ktCallName(c)))) {
            ctx.extraIntentVars.add(node.name);
          }
        }
        return;
      }
      case "assign": {
        const value = node.children[0];
        if (value) this.processNode(value, taint, ctx);
        this.checkAssignment(node, taint, ctx);
        const targetName = node.target?.kind === "id"
          ? node.target.name
          : node.target?.kind === "member" ? node.target.name : undefined;
        if (targetName && value) {
          if (node.value === "+=" || this.isTainted(value, taint, ctx) ||
              this.isSource(value)) {
            if (node.value !== "+=" || taint.has(targetName) ||
                this.isTainted(value, taint, ctx)) {
              taint.add(targetName);
            }
          }
          if (value.kind === "call" &&
              /EncryptedSharedPreferences/.test(ktChain(value.target).join("."))) {
            ctx.encryptedPrefs.add(targetName);
          }
          if (this.isImplicitIntent(value)) {
            ctx.implicitSensitiveIntents.add(targetName);
          }
          if (ktCollect(value, "call").some((c) =>
              ["getParcelableExtra", "getSerializableExtra"]
                .includes(ktCallName(c)))) {
            ctx.extraIntentVars.add(targetName);
          }
        }
        return;
      }
      case "call": {
        // process receiver + args first (nested calls), lambda last
        if (node.target) this.processNode(node.target, taint, ctx);
        for (const arg of node.args ?? []) {
          if (arg.kind !== "lambda") this.processNode(arg, taint, ctx);
        }
        this.checkCall(node, taint, ctx);
        for (const arg of node.args ?? []) {
          if (arg.kind === "lambda") {
            const name = ktCallName(node);
            const recvTainted = this.isTainted(node.target, taint, ctx);
            const added: string[] = [];
            if (recvTainted && ["let", "run", "apply", "also", "with"]
                .includes(name)) {
              for (const p of ["it", "this"]) {
                if (!taint.has(p)) { taint.add(p); added.push(p); }
              }
            }
            const wasGlobal = ctx.inGlobalScope;
            if (ktChain(node.target).join(".").includes("GlobalScope")) {
              ctx.inGlobalScope = true;
            }
            this.processLambda(arg, taint, ctx);
            ctx.inGlobalScope = wasGlobal;
            for (const p of added) taint.delete(p);
          }
        }
        return;
      }
      case "lambda":
        this.processLambda(node, taint, ctx);
        return;
      case "for": {
        for (const child of node.children) this.processNode(child, taint, ctx);
        return;
      }
      default: {
        if (node.target) this.processNode(node.target, taint, ctx);
        for (const arg of node.args ?? []) this.processNode(arg, taint, ctx);
        for (const child of node.children) this.processNode(child, taint, ctx);
        this.checkNode(node, taint, ctx);
      }
    }
  }

  processLambda(lambda: KotlinNode, taint: Set<string>, ctx: KtScopeCtx): void {
    for (const child of lambda.children) this.processNode(child, taint, ctx);
  }

  isImplicitIntent(node: KotlinNode): boolean {
    if (node.kind !== "call" || ktCallName(node) !== "Intent") return false;
    const first = node.args?.[0];
    if (!first) return false;
    const chain = ktChain(first).join(".");
    const value = ktStringValue(first, this.constants);
    // Intent(action) / Intent("...") is implicit; Intent(ctx, Cls::class.java) explicit
    return (node.args?.length ?? 0) === 1 &&
      (/ACTION_/.test(chain) || value !== null);
  }

  checkNode(node: KotlinNode, taint: Set<string>, ctx: KtScopeCtx): void {
    if (node.kind === "notNull") {
      const chain = ktChain(node.target).join(".");
      const ids = ktExprIds(node.target);
      const sensitive = [...ids].some((id) => KT_SECRET_NAME.test(id)) ||
        /intent|extra|token|password|auth|session/i.test(chain) ||
        this.isTainted(node.target, taint, ctx);
      if (sensitive) this.emit("KOTLIN-116", node, "potential", 65);
    }
    if (node.kind === "binary" && ["==", "!="].includes(node.value ?? "")) {
      const ids = new Set([
        ...ktExprIds(node.target),
        ...ktExprIds(node.children[0]),
      ]);
      if ([...ids].some((id) => /password|passwd/i.test(id))) {
        this.emit("KOTLIN-124", node, "potential", 70);
      }
    }
    if (node.kind === "string") {
      const value = node.value ?? "";
      if (/^http:\/\//.test(value) &&
          !/^http:\/\/(localhost|127\.0\.0\.1|10\.0\.2\.2)/.test(value)) {
        this.emit("KOTLIN-113", node, "potential", 70);
      }
      if (/\b(?:SELECT|INSERT INTO|UPDATE|DELETE FROM)\b/i.test(value) &&
          (node.vars ?? []).some((v) => !ctx.safeVars.has(v) &&
            !this.constants.has(v))) {
        this.emit("SRC-058", node, "potential", 75);
      }
    }
    if (node.kind === "binary" && node.value === "+") {
      const left = ktStringValue(node.target, this.constants);
      const right = ktStringValue(node.children[0], this.constants);
      const sql = [left, right].some((s) => s !== null &&
        /\b(?:SELECT|INSERT INTO|UPDATE|DELETE FROM)\b/i.test(s));
      if (sql && ktStringValue(node, this.constants) === null) {
        this.emit("SRC-058", node, "potential", 75);
      }
    }
  }

  checkAssignment(node: KotlinNode, taint: Set<string>, ctx: KtScopeCtx): void {
    const chain = ktChain(node.target);
    const last = chain[chain.length - 1] ?? "";
    const value = node.children[0];
    const boolTrue = value?.kind === "id" && value.name === "true";
    if (last === "javaScriptEnabled" && boolTrue) {
      this.emit("SRC-064", node, "potential", 75);
    }
    if (["allowFileAccess", "allowContentAccess",
         "allowFileAccessFromFileURLs",
         "allowUniversalAccessFromFileURLs"].includes(last) && boolTrue) {
      this.emit("ANDROID-207", node, "potential", 75);
    }
    if (KT_SECRET_NAME.test(last) && value) {
      const literal = ktStringValue(value, this.constants);
      if (literal !== null && literal.length >= 6 &&
          !KT_PLACEHOLDER.test(literal)) {
        this.emit("SRC-001", node, "confirmed", 85);
      }
    }
    void taint; void ctx;
  }

  isBuiltUnsafe(
    node: KotlinNode | undefined, taint: Set<string>, ctx: KtScopeCtx,
  ): boolean {
    if (!node) return false;
    if (node.kind === "string") {
      return (node.vars ?? []).some((v) =>
        !ctx.safeVars.has(v) && !this.constants.has(v));
    }
    if (node.kind === "binary" && node.value === "+") {
      return this.isBuiltUnsafe(node.target, taint, ctx) ||
        this.isBuiltUnsafe(node.children[0], taint, ctx) ||
        this.isTainted(node, taint, ctx);
    }
    if (node.kind === "id") {
      return !!node.name && !ctx.safeVars.has(node.name) &&
        !this.constants.has(node.name) && taint.has(node.name);
    }
    return ktIsConcatOrTemplate(node, this.constants) &&
      ktStringValue(node, this.constants) === null &&
      this.isTainted(node, taint, ctx);
  }

  checkCall(node: KotlinNode, taint: Set<string>, ctx: KtScopeCtx): void {
    const name = ktCallName(node);
    const recvChain = ktReceiverChain(node);
    const recv = recvChain.join(".");
    const args = node.args ?? [];
    const arg0 = args[0];
    const tainted0 = this.isTainted(arg0, taint, ctx);
    const anyTainted = args.some((a) => a.kind !== "lambda" &&
      this.isTainted(a, taint, ctx));
    const built0 = this.isBuiltUnsafe(arg0, taint, ctx);
    const const0 = ktStringValue(arg0, this.constants);
    const idsInArgs = new Set<string>();
    for (const a of args) for (const id of ktExprIds(a)) idsInArgs.add(id);
    const secretInArgs = [...idsInArgs].some((id) => KT_SECRET_NAME.test(id));

    // --- injection sinks ---
    if (["rawQuery", "execSQL"].includes(name) && (tainted0 || built0)) {
      this.emit("SRC-060", node, tainted0 ? "confirmed" : "potential", 85);
    }
    if (name === "query" && (tainted0 || built0) &&
        /db|database|sqlite|room|dao/i.test(recv)) {
      this.emit("KOTLIN-104", node, "potential", 75);
    }
    if (name === "SimpleSQLiteQuery" && (tainted0 || built0)) {
      this.emit("KOTLIN-104", node, tainted0 ? "confirmed" : "potential", 85);
    }
    if ((name === "exec" && /Runtime/.test(recv)) ||
        name === "ProcessBuilder") {
      const shell = args.some((a) => {
        const v = ktStringValue(a, this.constants);
        return v !== null && /(^|\/)(sh|bash|su)$/.test(v.trim());
      });
      if (anyTainted || built0 || shell) {
        this.emit("SRC-061", node, anyTainted ? "confirmed" : "potential", 85);
      }
    }
    if (["search", "searchControls"].includes(name) &&
        (this.isTainted(args[1] ?? arg0, taint, ctx) ||
          this.isBuiltUnsafe(args[1] ?? arg0, taint, ctx)) &&
        /dir|ldap|ctx|context/i.test(recv)) {
      this.emit("KOTLIN-101", node, "potential", 80);
    }
    if (["compile", "evaluate"].includes(name) && (tainted0 || built0) &&
        /xpath/i.test(recv + ctx.functionName)) {
      this.emit("KOTLIN-102", node, "potential", 80);
    }
    if ((name === "eval" && /script|engine/i.test(recv)) ||
        (name === "evaluate" && /groovy|shell/i.test(recv)) ||
        name === "parseExpression" && tainted0 ||
        (name === "eval" && /MVEL|OGNL/i.test(recv))) {
      if (tainted0 || built0) {
        this.emit("KOTLIN-103", node, tainted0 ? "confirmed" : "potential", 85);
      }
    }
    // --- deserialization / serialization ---
    if (name === "ObjectInputStream" || name === "readObject" ||
        name === "readResolve") {
      this.emit("SRC-062", node, "potential", 85);
    }
    if ((name === "writeObject" && secretInArgs) ||
        (name === "toJson" && secretInArgs) ||
        (name === "putExtra" && secretInArgs &&
          args.some((a) => /Serializable/.test(ktChain(a).join("."))))) {
      this.emit("KOTLIN-107", node, "potential", 70);
    }
    // --- crypto ---
    if (name === "getInstance" && const0 !== null) {
      if (/^(DES|DESede|RC4|ARCFOUR)/i.test(const0) || /\/ECB\//i.test(const0)) {
        this.emit("SRC-063", node, "confirmed", 85);
      }
      if (/^(MD5|SHA-?1)$/i.test(const0)) {
        this.emit("SRC-013", node, "confirmed", 85);
      }
      if (/^SSL|^TLSv1(\.1)?$/i.test(const0)) {
        this.emit("KOTLIN-110", node, "potential", 70);
      }
    }
    if (name === "digest" && [...ktExprIds(node.target), ...idsInArgs]
        .some((id) => /password|passwd/i.test(id))) {
      this.emit("KOTLIN-109", node, "potential", 80);
    }
    if ((name === "nextInt" || name === "nextLong" || name === "random") &&
        /Random/.test(recv) && !/SecureRandom/.test(recv) &&
        (secretInArgs || /token|otp|password|session/i.test(ctx.functionName))) {
      this.emit("SRC-063", node, "potential", 75);
    }
    if (["SecretKeySpec", "IvParameterSpec"].includes(name)) {
      const literalArg = args.some((a) =>
        ktStringValue(a, this.constants) !== null ||
        (a.kind === "call" && ktCallName(a) === "toByteArray" &&
          ktStringValue(a.target, this.constants) !== null) ||
        a.kind === "collection");
      if (literalArg) this.emit("KOTLIN-108", node, "confirmed", 85);
    }
    if (name === "setPassword" && arg0 &&
        !args.some((a) => ktCollect(a, "call").some((c) =>
          /encode|hash/i.test(ktCallName(c))))) {
      this.emit("KOTLIN-124", node, "potential", 70);
    }
    // --- TLS ---
    if (name === "hostnameVerifier" || name === "setHostnameVerifier") {
      const lambda = args.find((a) => a.kind === "lambda");
      const returnsTrue = lambda?.children.some((c) =>
        c.kind === "id" && c.name === "true");
      if (returnsTrue || /ALLOW_ALL|NoopHostnameVerifier/i.test(recv)) {
        this.emit("KOTLIN-110", node, "confirmed", 90);
      }
    }
    // --- logging / leakage ---
    if ((["d", "e", "w", "i", "v", "wtf"].includes(name) &&
          /(^|\.)Log$|Timber/.test(recv)) ||
        name === "println" || name === "printStackTrace") {
      if (secretInArgs || (anyTainted && secretInArgs)) {
        this.emit("KOTLIN-105", node, "potential", 80);
      } else if (args.some((a) => a.kind === "string" &&
          (a.vars ?? []).some((v) => KT_SECRET_NAME.test(v)))) {
        this.emit("KOTLIN-105", node, "potential", 80);
      }
    }
    if (name === "newPlainText" && secretInArgs) {
      this.emit("KOTLIN-125", node, "potential", 75);
    }
    if (name === "putExtra" && secretInArgs &&
        ctx.implicitSensitiveIntents.size > 0) {
      this.emit("KOTLIN-125", node, "potential", 70);
    }
    // --- storage ---
    if (["putString", "putStringSet"].includes(name)) {
      const key = const0 ?? "";
      const recvName = recvChain[recvChain.length - 1] ?? "";
      const encrypted = recvChain.some((r) => ctx.encryptedPrefs.has(r)) ||
        /encrypted/i.test(recv);
      if ((KT_SECRET_NAME.test(key) || secretInArgs) && !encrypted &&
          /pref|editor|shared/i.test(recv + recvName)) {
        this.emit("KOTLIN-106", node, "potential", 80);
      }
    }
    if (name === "getSharedPreferences" &&
        args.some((a) => /MODE_WORLD/.test(ktChain(a).join(".")))) {
      this.emit("SRC-064", node, "confirmed", 90);
    }
    if (["getExternalFilesDir", "getExternalStorageDirectory",
         "getExternalStoragePublicDirectory"].includes(name)) {
      if (secretInArgs || /secret|token|password|key/i.test(ctx.functionName)) {
        this.emit("ANDROID-217", node, "potential", 75);
      } else {
        this.emit("KOTLIN-120", node, "potential", 60, "LOW");
      }
    }
    if (name === "createTempFile" && args.some((a) =>
        /external|sdcard/i.test(ktStringValue(a, this.constants) ?? ""))) {
      this.emit("KOTLIN-120", node, "potential", 70);
    }
    if (name === "File" || name === "FileInputStream" ||
        name === "FileOutputStream") {
      const pathText = const0 ?? "";
      const zipEntry = [...idsInArgs].some((id) => /entry|zip/i.test(id));
      const externalArg = args.some((a) =>
        ktCollect(a, "call").some((c) =>
          /getExternal/.test(ktCallName(c))));
      const secretPath = secretInArgs || args.some((a) =>
        KT_SECRET_NAME.test(ktStringValue(a, this.constants) ?? ""));
      if (/^\/sdcard|^\/storage\/emulated/.test(pathText) ||
          (externalArg && secretPath)) {
        this.emit(secretPath ? "ANDROID-217" : "KOTLIN-120",
          node, "potential", 70);
      } else if (!ctx.containmentCheck &&
          (zipEntry || tainted0 || (built0 && anyTainted) ||
            args.some((a) => this.isTainted(a, taint, ctx)))) {
        this.emit(zipEntry ? "KOTLIN-121" : "SRC-065",
          node, "potential", 75);
      }
    }
    if (name === "get" && /Paths/.test(recv) && tainted0) {
      this.emit("SRC-065", node, "potential", 75);
    }
    // --- WebView ---
    if (name === "setJavaScriptEnabled" &&
        arg0?.kind === "id" && arg0.name === "true") {
      this.emit("SRC-064", node, "potential", 75);
    }
    if (name === "addJavascriptInterface") {
      this.emit("ANDROID-206", node, "potential", 85);
    }
    if (["setAllowFileAccess", "setAllowContentAccess",
         "setAllowFileAccessFromFileURLs",
         "setAllowUniversalAccessFromFileURLs"].includes(name) &&
        arg0?.kind === "id" && arg0.name === "true") {
      this.emit("ANDROID-207", node, "potential", 75);
    }
    if (["loadUrl", "loadDataWithBaseURL", "evaluateJavascript"]
        .includes(name)) {
      if (tainted0 || built0 ||
          (const0 !== null && /^javascript:/i.test(const0))) {
        this.emit("ANDROID-208", node, tainted0 ? "confirmed" : "potential", 85);
      }
    }
    if (name === "proceed" && /ssl|handler/i.test(recv + ctx.functionName)) {
      this.emit("ANDROID-208", node, "confirmed", 90);
    }
    if (name === "onReceivedSslError") {
      // handled via proceed() inside; nothing here
    }
    // --- intents / IPC ---
    if (["startActivity", "startActivityForResult"].includes(name)) {
      const argIds = ktExprIds(arg0);
      const fromExtra = arg0 && ktCollect(arg0, "call").some((c) =>
        /getParcelableExtra|getSerializableExtra|getStringExtra/.test(ktCallName(c)));
      if (fromExtra || [...argIds].some((id) =>
            ctx.extraIntentVars.has(id)) ||
          (tainted0 && [...argIds].some((id) => /intent/i.test(id)))) {
        this.emit("ANDROID-203", node, "potential", 85);
      } else if (arg0 && this.isImplicitIntent(arg0) && secretInArgs) {
        this.emit("ANDROID-216", node, "potential", 75);
      }
    }
    if (["sendBroadcast", "sendOrderedBroadcast"].includes(name)) {
      const argName = arg0?.kind === "id" ? arg0.name ?? "" : "";
      if ((arg0 && this.isImplicitIntent(arg0)) ||
          ctx.implicitSensitiveIntents.has(argName) || secretInArgs) {
        this.emit("ANDROID-216", node, "potential", 75);
      }
    }
    if (["getActivity", "getBroadcast", "getService"].includes(name) &&
        /PendingIntent/.test(recv)) {
      const flagText = args.map((a) => ktChain(a).join(".")).join(" ");
      if (/FLAG_MUTABLE/.test(flagText) ||
          !/FLAG_IMMUTABLE/.test(flagText)) {
        this.emit("ANDROID-204", node, "potential", 75);
      }
    }
    if (name === "parse" && /Uri/.test(recv) && tainted0) {
      // deep-link param flowing onward is judged at sinks; record
      // only when directly used for navigation below
    }
    if (name === "sendRedirect" && tainted0) {
      this.emit("KOTLIN-112", node, "confirmed", 85);
    }
    if (name === "Intent" && args.some((a) =>
        /ACTION_VIEW/.test(ktChain(a).join("."))) && anyTainted) {
      this.emit("KOTLIN-112", node, "potential", 75);
    }
    // --- network ---
    if ((name === "url" && /Builder|Request/.test(recv) && tainted0) ||
        (name === "openStream" && this.isTainted(node.target, taint, ctx)) ||
        (name === "URL" && tainted0)) {
      this.emit("KOTLIN-111", node, "potential", 80);
    }
    // --- reflection / dynamic loading ---
    if ((name === "forName" && /Class/.test(recv) && tainted0) ||
        (["getMethod", "getDeclaredMethod", "getField"].includes(name) &&
          tainted0)) {
      this.emit("KOTLIN-114", node, "potential", 85);
    }
    if (["DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader",
         "URLClassLoader"].includes(name)) {
      this.emit("KOTLIN-115", node, anyTainted ? "confirmed" : "potential", 85);
    }
    // --- coroutines ---
    if (["launch", "async"].includes(name) &&
        /GlobalScope/.test(recv)) {
      const lambda = args.find((a) => a.kind === "lambda");
      const bodyIds = lambda ? ktExprIds(lambda) : new Set<string>();
      const sensitive = [...bodyIds].some((id) =>
        /token|password|auth|session|payment|delete|secret|api/i.test(id));
      if (sensitive) this.emit("KOTLIN-117", node, "potential", 70);
      if ([...bodyIds].some((id) => KT_SECRET_NAME.test(id))) {
        this.emit("KOTLIN-119", node, "potential", 65);
      }
    }
    if (["launch", "async", "withContext"].includes(name) &&
        ctx.inGlobalScope && secretInArgs) {
      this.emit("KOTLIN-119", node, "potential", 65);
    }
    // --- biometric ---
    if (name === "authenticate" && /biometric/i.test(recv + ctx.className)) {
      const hasCrypto = args.some((a) =>
        /CryptoObject|cryptoObject/.test(ktChain(a).join(".")) ||
        ktCollect(a, "call").some((c) => ktCallName(c) === "CryptoObject"));
      if (!hasCrypto) this.emit("ANDROID-215", node, "potential", 65);
    }
    // --- JWT ---
    if ((name === "decode" && /JWT/.test(recv)) ||
        (name === "none" && /Algorithm/.test(recv)) ||
        (name === "parseClaimsJwt")) {
      this.emit("KOTLIN-123", node, "potential", 80);
    }
    // hardcoded secret passed to credential APIs
    if (["login", "authenticate", "setPassword", "signIn"].includes(name) &&
        const0 !== null && const0.length >= 6 &&
        !KT_PLACEHOLDER.test(const0) &&
        /password|secret|token/i.test(name + recv)) {
      this.emit("SRC-001", node, "potential", 75);
    }
  }
}

/* ============================ public API ============================ */
export interface KotlinFileInput { name: string; text: string }

export function analyzeKotlinSpecs(
  files: KotlinFileInput[], options: KotlinOptions = {},
): { specs: FindingSpec[]; units: KotlinUnit[] } {
  const units = files.map((f) => parseKotlin(f.text, f.name));
  const constants = ktConstants(units);
  const summaries = ktSummaries(units);
  const specs: FindingSpec[] = [];
  for (const unit of units) {
    if (options.shouldCancel?.()) break;
    specs.push(...new KtAnalyzer(unit, options, summaries, constants).analyze());
  }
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
        severity: "HIGH", confidence: 85, language: "kotlin",
        analyzerVersion: KOTLIN_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: ktLs(
          "একাধিক Kotlin ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple Kotlin files."),
        remediation: ktLs(
          "Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units };
}

export function analyzeKotlin(
  code: string, filename = "Main.kt", options: KotlinOptions = {},
): AnalysisResult {
  const { specs, units } = analyzeKotlinSpecs(
    [{ name: filename, text: code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename }, specs, {
    language: "kotlin",
    method: "Kotlin lexer + recursive-descent AST + taint + Android analysis (Phase 43); no JVM PSI, code never executed",
    kotlinRules: String(KOTLIN_RULES.length),
    parseDiagnostics: unit.diagnostics.length
      ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`).join("; ").slice(0, 500)
      : "none",
    package: unit.packageName || "(none)",
    imports: String(unit.imports.length),
    types: unit.types.map((t) => t.name ?? "?").join(", ").slice(0, 300),
    sourceSet: unit.sourceSet || "(none)",
    lineCount: String(code.split(/\r?\n/).length),
    note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
  });
}

/* ============================ Android XML ============================ */
interface KtXmlTag {
  tag: string; attrs: Map<string, string>; line: number; raw: string;
  children: KtXmlTag[];
}
function ktParseXml(text: string): KtXmlTag[] {
  const tags: KtXmlTag[] = [];
  const stack: KtXmlTag[] = [];
  const lines = text.split(/\r?\n/);
  const lineOf = (index: number) => {
    let upto = 0;
    for (let i = 0; i < lines.length; i++) {
      upto += lines[i].length + 1;
      if (index < upto) return i + 1;
    }
    return lines.length;
  };
  const re = /<(\/?)([A-Za-z][\w.-]*)((?:\s+[\w:.-]+\s*=\s*"[^"]*")*)\s*(\/?)>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const [, closing, tag, attrText, selfClose] = m;
    if (closing) {
      const idx = stack.map((s) => s.tag).lastIndexOf(tag);
      if (idx >= 0) stack.length = idx;
      continue;
    }
    const attrs = new Map<string, string>();
    for (const a of attrText.matchAll(/([\w:.-]+)\s*=\s*"([^"]*)"/g)) {
      attrs.set(a[1].replace(/^android:/, ""), a[2]);
    }
    const node: KtXmlTag = {
      tag, attrs, line: lineOf(m.index), raw: m[0].slice(0, 300),
      children: [],
    };
    if (stack.length) stack[stack.length - 1].children.push(node);
    tags.push(node);
    if (!selfClose) stack.push(node);
  }
  return tags;
}
function ktXmlDescendants(tag: KtXmlTag, name: string): KtXmlTag[] {
  const out: KtXmlTag[] = [];
  const walk = (t: KtXmlTag) => {
    for (const c of t.children) {
      if (c.tag === name) out.push(c);
      walk(c);
    }
  };
  walk(tag);
  return out;
}

export function analyzeAndroidSpecs(
  files: KotlinFileInput[], options: KotlinOptions = {},
  kotlinUnits: KotlinUnit[] = [],
): FindingSpec[] {
  const specs: FindingSpec[] = [];
  const emit = (
    ruleId: string, file: string, line: number, evidence: string,
    classification: KotlinClassification, confidence: number,
    severity?: Severity,
  ) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly?.length &&
        !options.enabledOnly.includes(ruleId)) return;
    const meta = KOTLIN_RULE_MAP.get(ruleId);
    if (!meta) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence, language: "kotlin",
      analyzerVersion: KOTLIN_ANALYZER_VERSION, referenceValue: file,
      line, column: 1, evidence: redact(evidence.trim()).slice(0, 300),
      explanation: ktLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}; ${meta.owasp}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}; ${meta.owasp}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  // class-name -> sensitive handling evidence in Kotlin sources
  const sensitiveClasses = new Map<string, boolean>();
  for (const unit of kotlinUnits) {
    for (const decl of unit.declarations) {
      for (const cls of ktCollect(decl, "class")) {
        if (!cls.name) continue;
        let sensitive = false;
        ktWalkOrdered(cls, (n) => {
          if (n.kind === "call" &&
              ["getStringExtra", "getParcelableExtra", "loadUrl",
               "rawQuery", "execSQL", "startActivity", "File"]
                .includes(ktCallName(n))) sensitive = true;
        });
        sensitiveClasses.set(cls.name, sensitive);
      }
    }
  }
  const dangerousPermissions = new Set([
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_CONTACTS", "android.permission.READ_SMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_PHONE_STATE",
  ]);
  for (const file of files) {
    const base = file.name.split("/").pop()?.toLowerCase() ?? "";
    const lines = file.text.split(/\r?\n/);
    if (base.endsWith(".pro") || base.includes("proguard") ||
        base === "consumer-rules.pro") {
      lines.forEach((raw, idx) => {
        if (/^-dontobfuscate\b/.test(raw.trim()) ||
            /^-keep\s+class\s+\*\*/.test(raw.trim()) ||
            /^-keep\s+class\s+\*\s*\{/.test(raw.trim())) {
          emit("ANDROID-218", file.name, idx + 1, raw, "potential", 70);
        }
      });
      continue;
    }
    if (!base.endsWith(".xml")) continue;
    const tags = ktParseXml(file.text);
    const isManifest = base === "androidmanifest.xml";
    for (const tag of tags) {
      if (isManifest && tag.tag === "application") {
        if (tag.attrs.get("allowBackup") === "true") {
          emit("ANDROID-211", file.name, tag.line, tag.raw, "potential", 80);
        }
        if (tag.attrs.get("debuggable") === "true") {
          emit("ANDROID-214", file.name, tag.line, tag.raw, "confirmed", 95);
        }
        if (tag.attrs.get("usesCleartextTraffic") === "true") {
          emit("ANDROID-212", file.name, tag.line, tag.raw, "potential", 85);
        }
      }
      if (isManifest &&
          ["activity", "activity-alias", "service", "receiver", "provider"]
            .includes(tag.tag)) {
        const filters = ktXmlDescendants(tag, "intent-filter");
        const exportedAttr = tag.attrs.get("exported");
        const exported = exportedAttr === "true" ||
          (exportedAttr === undefined && filters.length > 0 &&
            tag.tag !== "provider");
        const permission = tag.attrs.get("permission") ??
          tag.attrs.get("readPermission") ?? tag.attrs.get("writePermission");
        const name = (tag.attrs.get("name") ?? "").split(".").pop() ?? "";
        const isLauncher = filters.some((f) =>
          ktXmlDescendants(f, "category").some((c) =>
            (c.attrs.get("name") ?? "").endsWith("LAUNCHER")));
        const sensitive = sensitiveClasses.get(name) ?? false;
        if (exported && !permission && !isLauncher) {
          if (tag.tag === "provider") {
            emit("ANDROID-202", file.name, tag.line, tag.raw,
              "potential", 85);
          } else if (sensitive || filters.length > 0) {
            emit("ANDROID-201", file.name, tag.line, tag.raw,
              sensitive ? "confirmed" : "potential",
              sensitive ? 85 : 70);
          }
        }
        // deep links
        for (const filter of filters) {
          const autoVerify = filter.attrs.get("autoVerify") === "true";
          for (const data of ktXmlDescendants(filter, "data")) {
            const scheme = data.attrs.get("scheme") ?? "";
            if ((scheme === "http" || scheme === "https") && !autoVerify) {
              emit("ANDROID-205", file.name, data.line, data.raw,
                "potential", 70);
            } else if (scheme && scheme !== "https" &&
                sensitive) {
              emit("ANDROID-205", file.name, data.line, data.raw,
                "potential", 65);
            }
          }
        }
      }
      if (tag.tag === "base-config" || tag.tag === "domain-config") {
        if (tag.attrs.get("cleartextTrafficPermitted") === "true") {
          emit("ANDROID-212", file.name, tag.line, tag.raw, "potential", 85);
        }
      }
      if (tag.tag === "certificates" &&
          tag.attrs.get("src") === "user") {
        emit("ANDROID-213", file.name, tag.line, tag.raw, "potential", 80);
      }
      if (["root-path", "external-path", "external-files-path",
           "files-path", "cache-path"].includes(tag.tag)) {
        const path = tag.attrs.get("path") ?? "";
        if (tag.tag === "root-path" ||
            (path === "." || path === "/" || path === "") &&
              tag.tag.startsWith("external")) {
          emit("ANDROID-209", file.name, tag.line, tag.raw, "potential", 80);
        }
      }
      if (isManifest && tag.tag === "uses-permission") {
        const perm = tag.attrs.get("name") ?? "";
        if (dangerousPermissions.has(perm)) {
          // observation only when no runtime handling in sources
          const handled = kotlinUnits.some((u) =>
            /checkSelfPermission|requestPermissions|RequestPermission/
              .test(u.lines.join("\n")));
          if (kotlinUnits.length && !handled) {
            emit("ANDROID-210", file.name, tag.line, tag.raw,
              "informational", 55, "INFO");
          }
        }
      }
      if (tag.tag === "string") {
        const name = tag.attrs.get("name") ?? "";
        if (KT_SECRET_NAME.test(name)) {
          emit("SRC-001", file.name, tag.line,
            `<string name="${name}">(value redacted)`, "potential", 70);
        }
      }
    }
  }
  return specs;
}

/* ============================ Gradle dependencies ============================ */
export function analyzeKotlinDependencySpecs(
  files: KotlinFileInput[], options: KotlinOptions = {},
): { specs: FindingSpec[]; dependencies: number } {
  const parse = parseJavaDependencies(files);
  const specs: FindingSpec[] = [];
  const emit = (
    ruleId: string, file: string, line: number, evidence: string,
    classification: KotlinClassification, confidence: number,
    severity?: Severity,
  ) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly?.length &&
        !options.enabledOnly.includes(ruleId)) return;
    const meta = KOTLIN_RULE_MAP.get(ruleId);
    if (!meta) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence, language: "kotlin",
      analyzerVersion: KOTLIN_ANALYZER_VERSION, referenceValue: file,
      line, column: 1, evidence: redact(evidence).slice(0, 300),
      explanation: ktLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  const versionsByArtifact = new Map<string, Set<string>>();
  for (const dep of parse.dependencies) {
    const coords = `${dep.group}:${dep.artifact}:${dep.version || "(no version)"}`;
    const v = dep.version.trim();
    if (v) {
      const key = `${dep.group}:${dep.artifact}`;
      if (!versionsByArtifact.has(key)) versionsByArtifact.set(key, new Set());
      versionsByArtifact.get(key)!.add(v);
    }
    if (/\+|latest/i.test(v) || /^\[.*\]$/.test(v) || /\(.*,.*\)/.test(v)) {
      emit("KOTLIN-301", dep.file, dep.line, coords, "potential", 85);
    } else if (/SNAPSHOT/i.test(v)) {
      emit("KOTLIN-301", dep.file, dep.line, coords, "informational", 60, "INFO");
    }
    if (!v && !parse.hasParentOrBom &&
        !parse.managedArtifacts.has(`${dep.group}:${dep.artifact}`)) {
      emit("KOTLIN-304", dep.file, dep.line, coords, "informational", 55, "INFO");
    }
    if (dep.scope === "system" || dep.group === "(file)") {
      emit("KOTLIN-305", dep.file, dep.line, coords, "potential", 80);
    }
    for (const entry of options.intelEntries ?? []) {
      const entryName = entry.name.toLowerCase();
      if ((entryName === `${dep.group}:${dep.artifact}`.toLowerCase() ||
           entryName === dep.artifact.toLowerCase()) &&
          javaVersionAffected(v, entry.affected)) {
        emit("KOTLIN-303", dep.file, dep.line,
          `${coords} matches advisory ${entry.id} (affected ${entry.affected}` +
          `${entry.source ? `, source ${entry.source}` : ""}` +
          `${entry.dataset ? `, dataset ${entry.dataset}` : ""}` +
          `${entry.updatedAt ? `, updated ${entry.updatedAt}` : ""}` +
          `${options.datasetFreshness ? `, freshness ${options.datasetFreshness}` : ""})`,
          "confirmed", 90, entry.severity ?? "HIGH");
      }
    }
  }
  for (const [artifact, versions] of versionsByArtifact) {
    if (versions.size > 1) {
      const dep = parse.dependencies.find((d) =>
        `${d.group}:${d.artifact}` === artifact);
      emit("KOTLIN-304", dep?.file ?? files[0]?.name ?? "build.gradle.kts",
        dep?.line ?? 1,
        `${artifact} declared with multiple versions: ${[...versions].join(", ")}`,
        "potential", 75, "MEDIUM");
    }
  }
  for (const repo of parse.repositories) {
    if (/^http:\/\//.test(repo.url)) {
      emit("KOTLIN-302", repo.file, repo.line,
        `Repository: ${repo.url}`, "potential", 85);
    }
  }
  // Kotlin/Android plugin configuration (declarative scan only)
  const kotlinVersions = new Set<string>();
  for (const file of files) {
    const lines = file.text.split(/\r?\n/);
    lines.forEach((raw, idx) => {
      const plugin = raw.match(
        /(?:kotlin\s*\(\s*"(?:android|jvm|multiplatform)"\s*\)|id\s*\(\s*"org\.jetbrains\.kotlin\.[^"]+"\s*\)|org\.jetbrains\.kotlin[^\n]*?)\s*(?:version\s*)?["']?([\d.]+)["']?/);
      const versioned = raw.match(
        /(?:kotlin|android)[^\n]*version\s*["']([\d.]+)["']/i);
      const version = versioned?.[1] ?? plugin?.[1];
      if (version && /kotlin/i.test(raw)) {
        kotlinVersions.add(version);
        const major = parseInt(version.split(".")[0], 10);
        const minor = parseInt(version.split(".")[1] ?? "0", 10);
        if (major < 1 || (major === 1 && minor < 8)) {
          emit("KOTLIN-306", file.name, idx + 1, raw.trim(),
            "informational", 65, "LOW");
        }
      }
      if (/flatDir\s*\{/.test(raw)) {
        emit("KOTLIN-305", file.name, idx + 1, raw.trim(), "potential", 75);
      }
    });
    if (file.name.endsWith("gradle.lockfile")) {
      lines.forEach((raw, idx) => {
        if (/=.*(?:\+|latest)/i.test(raw)) {
          emit("KOTLIN-301", file.name, idx + 1, raw.trim(),
            "potential", 80);
        }
      });
    }
  }
  if (kotlinVersions.size > 1) {
    emit("KOTLIN-306", files[0]?.name ?? "build.gradle.kts", 1,
      `Multiple Kotlin plugin versions declared: ${[...kotlinVersions].join(", ")}`,
      "potential", 75, "MEDIUM");
  }
  return { specs, dependencies: parse.dependencies.length };
}

/* ============================ project ============================ */
export function analyzeKotlinProject(
  files: KotlinFileInput[], options: KotlinOptions = {},
): AnalysisResult {
  const kotlinFiles = files.filter((f) =>
    /\.(kt|kts)$/i.test(f.name) &&
    !/(build\.gradle\.kts|settings\.gradle\.kts)$/i.test(f.name));
  const androidFiles = files.filter((f) =>
    /(AndroidManifest\.xml|network[_-]?security[^/]*\.xml|file[_-]?paths[^/]*\.xml|paths\.xml|strings\.xml|proguard[^/]*|consumer-rules\.pro)$/i
      .test(f.name));
  const manifestFiles = files.filter((f) =>
    /(build\.gradle(\.kts)?|settings\.gradle(\.kts)?|libs\.versions\.toml|gradle\.lockfile)$/i
      .test(f.name));
  const { specs, units } = analyzeKotlinSpecs(kotlinFiles, options);
  const android = analyzeAndroidSpecs(androidFiles, options, units);
  const dep = analyzeKotlinDependencySpecs(manifestFiles, options);
  const typeCount = units.reduce((n, u) => n + u.types.length, 0);
  const functionCount = units.reduce((n, u) =>
    n + u.declarations.reduce((k, d) => k + ktCollect(d, "function").length, 0), 0);
  const sourceSets = [...new Set(units.map((u) => u.sourceSet).filter(Boolean))];
  return makeResult("web-source",
    { kind: "source", value: files[0]?.name ?? "kotlin-project" },
    [...specs, ...android, ...dep.specs], {
      language: "kotlin",
      method: "Kotlin lexer + recursive-descent AST + taint + Android manifest/source correlation (Phase 43)",
      kotlinFiles: String(kotlinFiles.length),
      androidFiles: String(androidFiles.length),
      types: String(typeCount),
      functions: String(functionCount),
      kotlinRules: String(KOTLIN_RULES.length),
      dependencies: String(dep.dependencies),
      sourceSets: sourceSets.join(", ") || "(none detected)",
      intel: (options.intelEntries?.length ?? 0)
        ? `imported dataset: ${options.intelEntries!.length} entries` +
          (options.datasetFreshness ? `, freshness ${options.datasetFreshness}` : "")
        : "shipped intel dataset is empty; import real advisory data to match CVEs (none invented)",
      parseDiagnostics: String(
        units.reduce((n, u) => n + u.diagnostics.length, 0)),
    });
}

/* ============================ reports ============================ */
function ktEscapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function ktCsvCell(s: string): string {
  return `"${s.replace(/"/g, '""')}"`;
}

export function kotlinReportSarif(result: AnalysisResult): string {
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
          name: "SafePhone BD Kotlin/Android Analyzer",
          version: KOTLIN_ANALYZER_VERSION,
          informationUri: "https://darkibrahim193-tech.github.io/",
          rules: ruleIds.map((id) => {
            const meta = KOTLIN_RULE_MAP.get(id);
            return {
              id,
              name: id.replace(/[^A-Za-z0-9]/g, ""),
              shortDescription: { text: meta?.name.en ?? id },
              fullDescription: { text: meta?.description.en ?? id },
              help: { text: meta?.remediation.en ?? "" },
              properties: {
                cwe: meta?.cwe ?? "", owasp: meta?.owasp ?? "",
                severity: meta?.severity ?? "MEDIUM",
                ruleVersion: meta?.version ?? KOTLIN_RULE_VERSION,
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

export function kotlinReportCsv(result: AnalysisResult): string {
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
    ].map(ktCsvCell).join(","));
  }
  return rows.join("\n");
}

export function kotlinReportHtml(result: AnalysisResult): string {
  const rows = result.findings.map((f) => `<tr>
<td>${ktEscapeHtml(f.ruleId ?? f.findingId)}</td>
<td>${ktEscapeHtml(f.severity)}</td>
<td>${ktEscapeHtml(f.cwe ?? "")}</td>
<td>${ktEscapeHtml(f.reference.value)}:${f.reference.line ?? 1}</td>
<td><code>${ktEscapeHtml(f.evidence)}</code></td>
<td>${ktEscapeHtml(f.explanation.en)}</td>
<td>${ktEscapeHtml(f.remediation.en)}</td></tr>`).join("\n");
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>SafePhone BD Kotlin/Android Security Report</title>
<style>body{font-family:system-ui,sans-serif;background:#111214;color:#eee}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #333;
padding:6px;vertical-align:top}code{color:#ffb3ba}</style></head>
<body><h1>SafePhone BD — Kotlin/Android Security Report (DARK IBRAHIM)</h1>
<p>Analyzer ${KOTLIN_ANALYZER_VERSION} · Findings: ${result.findings.length} ·
Generated: ${ktEscapeHtml(result.generatedAt ?? "")}</p>
<table><thead><tr><th>Rule</th><th>Severity</th><th>CWE</th>
<th>Location</th><th>Evidence</th><th>Explanation</th>
<th>Remediation</th></tr></thead><tbody>
${rows}
</tbody></table></body></html>`;
}

export function kotlinReportJson(result: AnalysisResult): string {
  return JSON.stringify(result, null, 2);
}

/** Measured benchmark helper — returns actual timings, never estimates. */
export function benchmarkKotlin(files: KotlinFileInput[]): {
  files: number; loc: number; ms: number; findings: number;
} {
  const loc = files.reduce((n, f) => n + f.text.split(/\r?\n/).length, 0);
  const start = performance.now();
  const result = analyzeKotlinProject(files);
  return {
    files: files.length, loc,
    ms: Math.round((performance.now() - start) * 10) / 10,
    findings: result.findings.length,
  };
}
