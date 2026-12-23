/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 50 — Professional C# / .NET Source Code Security Analyzer.
 *
 * Genuine C# lexer + recursive-descent/Pratt parser in TypeScript
 * producing a real AST (namespaces block + file-scoped, classes/
 * structs/records/interfaces/enums/delegates, generics, extension
 * methods, attributes, properties/indexers, pattern matching,
 * nullable reference types, async/await, LINQ query + method
 * chains, lambdas/expression trees, partial classes merged across
 * files, preprocessor/conditional-compilation awareness, top-level
 * statements, primary constructors, collection expressions, raw
 * and interpolated strings), practical flow-sensitive AST data-flow
 * with interprocedural/cross-file summaries, ASP.NET Core
 * (controllers + Minimal APIs, middleware order, effective
 * authorization configuration), Entity Framework Core/ADO.NET/
 * Dapper, serialization/XML, desktop (WinForms/WPF) and .NET MAUI
 * checks only where dedicated rules + fixtures exist, and static
 * .csproj/.sln/.slnx/Directory.Build props/targets, global.json/NuGet.config/
 * packages.lock.json/Directory.Packages.props/packages.config +
 * appsettings/web.config/launchSettings analysis. Runs fully
 * offline (browser PWA + CLI on ARM64); analyzed applications,
 * project code, MSBuild targets, source generators and NuGet
 * package scripts are NEVER executed, packages are never
 * restored, source is never uploaded, and no .NET runtime/SDK is
 * bundled into Android/Web. No LLM, no paid APIs. Evidence
 * secrets are always redacted.
 *
 * Honest limits: Roslyn (Microsoft.CodeAnalysis.CSharp syntax
 * trees, semantic models, CFG/data-flow, IOperation) needs the
 * .NET runtime, unavailable in the offline browser PWA on the
 * phone, and bundling .NET into Android is unjustified size — so
 * Roslyn is intentionally NOT used (no Roslyn version to report)
 * and no compiler-grade semantic claim is made from syntax
 * parsing. Resolution is name-based with declared-type tracking
 * within supplied files; source generators are static metadata
 * only (analyzer references in .csproj), never executed.
 * Conditional-compilation branches are analyzed with #if symbol
 * awareness documented in the unit; both branches are kept when
 * the symbol set is unknown. Authorization absence is judged
 * against the effective configuration (global fallback policy,
 * AllowAnonymous, controller vs action) and reported as
 * POTENTIAL/manual-review where unprovable — never an automatic
 * vulnerability from a missing attribute alone. Language syntax
 * fixtures cover C# 8 (nullable reference types, switch
 * expressions, using declarations), 9 (records, top-level
 * statements, target-typed new), 10 (file-scoped namespaces,
 * global usings, record structs), 11 (raw string literals, list
 * patterns, required members), 12 (primary constructors,
 * collection expressions) and 13 (params collections) as
 * genuinely parsed. */

export const CSHARP_ANALYZER_VERSION = "2.0.0";
export const CSHARP_RULE_VERSION = "1.0.0";
/** Roslyn is not used (needs .NET runtime; see header). */
export const CSHARP_ROSLYN_VERSION = "not used";

const csLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface CsToken {
  type: "id" | "str" | "char" | "num" | "sym" | "eof";
  value: string; line: number; col: number;
  /** decoded string literal value when type==="str" */
  decoded?: string;
  /** interpolated string: literal parts + raw hole sources */
  interp?: { parts: string[]; holes: string[] };
}
export interface CsDiagnostic { line: number; col: number; message: string }
export interface CsComment { line: number; endLine: number; text: string }

const CS_MAX_TOKENS = 800000;
const CS_OPS = [
  "??=", ">>>=", "...", "<<=", ">>=", ">>>", "?.", "?[", "::", "=>",
  "..", "??", "==", "!=", "<=", ">=", "&&", "||", "++", "--",
  "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>",
  "+", "-", "*", "/", "%", "&", "|", "^", "!", "=", "<", ">",
  "(", ")", "[", "]", "{", "}", ",", ";", ":", ".", "?", "~",
];

function decodeCsString(raw: string): string {
  return raw.replace(/\\(x[0-9a-fA-F]{1,4}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)/g,
    (_m, esc: string) => {
      switch (esc) {
        case "n": return "\n"; case "t": return "\t";
        case "r": return "\r"; case "\\": return "\\";
        case '"': return '"'; case "'": return "'";
        case "0": return "\0"; case "a": return "\x07";
        case "b": return "\b"; case "f": return "\f";
        case "v": return "\v";
        default:
          if (esc.startsWith("x") || esc.startsWith("u") ||
              esc.startsWith("U")) {
            const cp = parseInt(esc.slice(1), 16);
            return Number.isFinite(cp) ? String.fromCodePoint(cp) : esc;
          }
          return esc;
      }
    });
}

export function lexCsharp(code: string): {
  tokens: CsToken[]; diagnostics: CsDiagnostic[];
  comments: CsComment[]; directives: { line: number; text: string }[];
} {
  const tokens: CsToken[] = [];
  const diagnostics: CsDiagnostic[] = [];
  const comments: CsComment[] = [];
  const directives: { line: number; text: string }[] = [];
  const src = code.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  const isIdStart = (c: string) => /[A-Za-z_\u0080-\uffff]/.test(c);
  const isIdChar = (c: string) => /[A-Za-z0-9_\u0080-\uffff]/.test(c);
  let atLineStart = true;

  // Read a string body starting at the opening quote run.
  // kind: normal | verbatim | raw; dollars = interpolation $ count.
  const readString = (
    dollars: number, verbatim: boolean, quoteCount: number,
    startLine: number, startCol: number,
  ): CsToken => {
    adv(quoteCount);
    const parts: string[] = [];
    const holes: string[] = [];
    let cur = "";
    const holeOpen = "{".repeat(Math.max(1, dollars));
    const holeClose = "}".repeat(Math.max(1, dollars));
    while (i < src.length) {
      if (quoteCount >= 3) {
        // raw string: ends with at least quoteCount quotes
        if (src[i] === '"') {
          let q = 0;
          while (src[i + q] === '"') q++;
          if (q >= quoteCount) {
            adv(quoteCount);
            if (q > quoteCount) cur += '"'.repeat(q - quoteCount);
            break;
          }
          cur += '"'.repeat(q); adv(q); continue;
        }
      } else if (src[i] === '"') {
        if (verbatim && src[i + 1] === '"') {
          cur += '"'; adv(2); continue;
        }
        adv(1); break;
      } else if (!verbatim && src[i] === "\\") {
        cur += src.slice(i, i + 2); adv(2); continue;
      } else if (src[i] === "\n" && !verbatim && quoteCount < 3) {
        diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated string literal" });
        break;
      }
      if (dollars > 0 && src.startsWith(holeOpen, i) &&
          !(dollars === 1 && src[i + 1] === "{")) {
        // interpolation hole: capture balanced source
        parts.push(cur); cur = "";
        adv(holeOpen.length);
        let depth = 1;
        let hole = "";
        while (i < src.length && depth > 0) {
          if (depth === 1 && src.startsWith(holeClose, i) &&
              !(dollars === 1 && src[i + 1] === "}")) {
            adv(holeClose.length); depth = 0; break;
          }
          const c = src[i];
          if (c === "{") depth++;
          if (c === "}") depth--;
          if (depth > 0) { hole += c; adv(1); }
        }
        // strip alignment/format suffix at top level: {expr,10:fmt}
        let d = 0, cut = hole.length;
        for (let k = 0; k < hole.length; k++) {
          const c = hole[k];
          if ("([{".includes(c)) d++;
          else if (")]}".includes(c)) d--;
          else if (d === 0 && (c === "," || c === ":")) { cut = k; break; }
        }
        holes.push(hole.slice(0, cut).trim());
        continue;
      }
      if (dollars === 1 && (src.startsWith("{{", i) ||
          src.startsWith("}}", i))) {
        cur += src[i]; adv(2); continue;
      }
      cur += src[i]; adv(1);
    }
    parts.push(cur);
    const decoded = verbatim || quoteCount >= 3
      ? parts.join("") : decodeCsString(parts.join(""));
    return {
      type: "str", value: decoded, decoded,
      line: startLine, col: startCol,
      ...(dollars > 0 ? { interp: { parts, holes } } : {}),
    };
  };

  while (i < src.length && tokens.length < CS_MAX_TOKENS) {
    const ch = src[i];
    if (ch === " " || ch === "\t" || ch === "\f") { adv(1); continue; }
    if (ch === "\n") { adv(1); atLineStart = true; continue; }
    const startLine = line, startCol = col();
    // preprocessor directive (#if/#define/#region/...)
    if (ch === "#" && atLineStart) {
      let text = "";
      while (i < src.length && src[i] !== "\n") { text += src[i]; adv(1); }
      directives.push({ line: startLine, text: text.trim() });
      continue;
    }
    atLineStart = false;
    if (src.startsWith("//", i)) {
      let text = "";
      while (i < src.length && src[i] !== "\n") { text += src[i]; adv(1); }
      comments.push({ line: startLine, endLine: startLine, text });
      continue;
    }
    if (src.startsWith("/*", i)) {
      let text = "";
      adv(2);
      while (i < src.length && !src.startsWith("*/", i)) {
        text += src[i]; adv(1);
      }
      adv(Math.min(2, src.length - i));
      comments.push({ line: startLine, endLine: line, text });
      continue;
    }
    // string prefixes: $ @ in any order, then quote run
    {
      let j = i, dollars = 0, verbatim = false;
      while (src[j] === "$" || src[j] === "@") {
        if (src[j] === "$") dollars++;
        else verbatim = true;
        j++;
      }
      if (src[j] === '"' && (j > i || true)) {
        let quotes = 0;
        while (src[j + quotes] === '"') quotes++;
        // "" empty / """ raw start; a run of 4+ quotes with no
        // prefix is ambiguous — treat >=3 as raw opener.
        if (quotes !== 2 || j > i) {
          adv(j - i);
          tokens.push(readString(dollars, verbatim,
            quotes >= 3 ? quotes : 1, startLine, startCol));
          continue;
        }
        // exactly "" plain empty string
        adv(2);
        tokens.push({ type: "str", value: "", decoded: "",
          line: startLine, col: startCol });
        continue;
      }
      if (j > i && src[j] !== '"') {
        // @identifier (verbatim identifier) or stray $
        if (verbatim && dollars === 0 && isIdStart(src[j] ?? "")) {
          adv(1);
          let name = "";
          while (i < src.length && isIdChar(src[i])) {
            name += src[i]; adv(1);
          }
          tokens.push({ type: "id", value: name,
            line: startLine, col: startCol });
          continue;
        }
      }
    }
    if (ch === "'") {
      adv(1);
      let val = "";
      while (i < src.length && src[i] !== "'" && src[i] !== "\n") {
        if (src[i] === "\\") { val += src.slice(i, i + 2); adv(2); }
        else { val += src[i]; adv(1); }
      }
      if (src[i] === "'") adv(1);
      else diagnostics.push({ line: startLine, col: startCol,
        message: "unterminated char literal" });
      tokens.push({ type: "char", value: decodeCsString(val),
        line: startLine, col: startCol });
      continue;
    }
    if (/[0-9]/.test(ch) ||
        (ch === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      let num = "";
      if (src.startsWith("0x", i) || src.startsWith("0X", i) ||
          src.startsWith("0b", i) || src.startsWith("0B", i)) {
        num += src.slice(i, i + 2); adv(2);
        while (i < src.length && /[0-9a-fA-F_]/.test(src[i])) {
          num += src[i]; adv(1);
        }
      } else {
        while (i < src.length && /[0-9_]/.test(src[i])) {
          num += src[i]; adv(1);
        }
        if (src[i] === "." && /[0-9]/.test(src[i + 1] ?? "")) {
          num += "."; adv(1);
          while (i < src.length && /[0-9_]/.test(src[i])) {
            num += src[i]; adv(1);
          }
        }
        if (src[i] === "e" || src[i] === "E") {
          let k = i + 1;
          if (src[k] === "+" || src[k] === "-") k++;
          if (/[0-9]/.test(src[k] ?? "")) {
            num += src.slice(i, k); adv(k - i);
            while (i < src.length && /[0-9_]/.test(src[i])) {
              num += src[i]; adv(1);
            }
          }
        }
      }
      while (i < src.length && /[fFdDmMuUlL]/.test(src[i])) {
        num += src[i]; adv(1);
      }
      tokens.push({ type: "num", value: num,
        line: startLine, col: startCol });
      continue;
    }
    if (isIdStart(ch)) {
      let name = "";
      while (i < src.length && isIdChar(src[i])) {
        name += src[i]; adv(1);
      }
      tokens.push({ type: "id", value: name,
        line: startLine, col: startCol });
      continue;
    }
    let matched = "";
    for (const op of CS_OPS) {
      if (src.startsWith(op, i)) { matched = op; break; }
    }
    if (matched) {
      adv(matched.length);
      tokens.push({ type: "sym", value: matched,
        line: startLine, col: startCol });
      continue;
    }
    diagnostics.push({ line: startLine, col: startCol,
      message: `unexpected character ${JSON.stringify(ch)}` });
    adv(1);
  }
  tokens.push({ type: "eof", value: "", line, col: col() });
  return { tokens, diagnostics, comments, directives };
}

/* ============================ AST ============================ */
export interface CsNode {
  kind: string; name?: string; value?: string;
  line: number; col: number; children: CsNode[];
  extra?: Record<string, unknown>;
}
export interface CsParam {
  name: string; type: string; attrs: string[];
  isThis: boolean; line: number;
}
export interface CsUnit {
  filename: string; code: string; lines: string[];
  usings: string[]; namespaces: string[];
  types: CsNode[]; methods: CsNode[]; topLevel: CsNode | null;
  diagnostics: CsDiagnostic[]; comments: CsComment[];
  directives: { line: number; text: string }[];
  declarations: number; languageHints: string[];
}
function node(
  kind: string, tok: CsToken, children: CsNode[] = [],
  extra?: Record<string, unknown>, name?: string, value?: string,
): CsNode {
  return { kind, line: tok.line, col: tok.col, children,
    ...(extra ? { extra } : {}),
    ...(name !== undefined ? { name } : {}),
    ...(value !== undefined ? { value } : {}) };
}
export function walkCsharp(n: CsNode, visit: (n: CsNode) => void): void {
  visit(n);
  for (const c of n.children) walkCsharp(c, visit);
}

/* ============================ parser ============================ */
const CS_MODIFIERS = new Set([
  "public", "private", "protected", "internal", "static", "async",
  "virtual", "override", "abstract", "sealed", "readonly", "volatile",
  "extern", "unsafe", "partial", "new", "ref", "required", "const",
  "fixed", "transient", "file", "scoped",
]);
const CS_TYPE_KEYWORDS = new Set([
  "class", "struct", "record", "interface", "enum", "delegate",
]);
interface CsAttr { name: string; args: CsNode[]; line: number }

class CsParser {
  pos = 0;
  diagnostics: CsDiagnostic[] = [];
  hints = new Set<string>();
  usings: string[] = [];
  namespaces: string[] = [];
  types: CsNode[] = [];
  methods: CsNode[] = [];
  declarations = 0;
  readonly toks: CsToken[];
  readonly filename: string;
  constructor(toks: CsToken[], filename: string) {
    this.toks = toks;
    this.filename = filename;
  }
  peek(k = 0): CsToken {
    return this.toks[Math.min(this.pos + k, this.toks.length - 1)];
  }
  next(): CsToken { return this.toks[this.pos++]; }
  at(value: string): boolean { return this.peek().value === value; }
  atEof(): boolean { return this.peek().type === "eof"; }
  eat(value: string): boolean {
    if (this.at(value)) { this.pos++; return true; }
    return false;
  }
  expect(value: string): CsToken {
    const t = this.peek();
    if (t.value !== value) {
      throw new Error(`expected '${value}' got '${t.value || "EOF"}'`);
    }
    return this.next();
  }
  expectGt(): void {
    const t = this.peek();
    if (t.value === ">") { this.pos++; return; }
    if (t.value === ">>" || t.value === ">>>" || t.value === ">>=") {
      // split >> into > + > (nested generics)
      t.value = t.value.slice(1);
      return;
    }
    throw new Error(`expected '>' got '${t.value}'`);
  }
  recover(context: string, err: unknown): void {
    const t = this.peek();
    this.diagnostics.push({ line: t.line, col: t.col,
      message: `parser recovery (${context}): ${
        err instanceof Error ? err.message : String(err)}` });
    let depth = 0;
    while (!this.atEof()) {
      const v = this.peek().value;
      if (depth === 0 && (v === ";" || v === "}")) {
        if (v === ";") this.pos++;
        return;
      }
      if (v === "{" || v === "(" || v === "[") depth++;
      if (v === "}" || v === ")" || v === "]") {
        if (depth === 0) return;
        depth--;
      }
      this.pos++;
    }
  }

  parseUnit(): { topLevel: CsNode | null } {
    const topStmts: CsNode[] = [];
    while (!this.atEof()) {
      const before = this.pos;
      try {
        if (this.at(";")) { this.pos++; continue; }
        if (this.tryUsing()) continue;
        if (this.at("namespace")) { this.parseNamespace(topStmts); continue; }
        if (this.isTypeDeclStart()) { this.parseTypeDecl(""); continue; }
        // top-level statement (C# 9+)
        this.hints.add("top-level statements (C# 9)");
        topStmts.push(this.parseStatement());
      } catch (err) {
        this.recover("unit", err);
      }
      if (this.pos === before) this.pos++;
    }
    let topLevel: CsNode | null = null;
    if (topStmts.length) {
      const first = topStmts[0];
      topLevel = {
        kind: "methodDecl", name: "<top-level>",
        line: first.line, col: first.col,
        children: [{ kind: "block", line: first.line, col: first.col,
          children: topStmts }],
        extra: { modifiers: ["static"], attrs: [], returnType: "void",
          params: [], containingType: "<Program>" },
      };
      this.methods.push(topLevel);
    }
    return { topLevel };
  }

  tryUsing(): boolean {
    const save = this.pos;
    let global = false;
    if (this.at("global") && this.peek(1).value === "using") {
      global = true; this.pos++;
      this.hints.add("global usings (C# 10)");
    }
    if (!this.at("using")) { this.pos = save; return false; }
    // using declaration at top level vs using statement: a using
    // directive has no '(' and no '=' before ';' except alias.
    const after = this.peek(1);
    if (after.value === "(" || after.value === "var" ||
        after.value === "await") { this.pos = save; return false; }
    this.pos++; // using
    this.eat("static");
    let name = "";
    // alias: X = Some.Type;
    if (this.peek().type === "id" && this.peek(1).value === "=") {
      name = this.next().value;
      this.pos++; // =
      const target = this.parseTypeName();
      this.usings.push(`${name} = ${target}`);
    } else {
      name = this.parseTypeName();
      this.usings.push((global ? "global " : "") + name);
    }
    this.expect(";");
    return true;
  }
  parseTypeName(): string {
    let name = "";
    if (this.at("global") && this.peek(1).value === "::") this.pos += 2;
    while (this.peek().type === "id") {
      name += (name ? "." : "") + this.next().value;
      if (this.at(".") || this.at("::")) { this.pos++; continue; }
      break;
    }
    return name;
  }
  parseNamespace(topStmts: CsNode[]): void {
    this.expect("namespace");
    const name = this.parseTypeName();
    this.namespaces.push(name);
    if (this.eat(";")) {
      this.hints.add("file-scoped namespace (C# 10)");
      return; // rest of file parsed by unit loop
    }
    this.expect("{");
    while (!this.at("}") && !this.atEof()) {
      const before = this.pos;
      try {
        if (this.tryUsing()) continue;
        if (this.at("namespace")) { this.parseNamespace(topStmts); continue; }
        if (this.isTypeDeclStart()) { this.parseTypeDecl(name); continue; }
        topStmts.push(this.parseStatement());
      } catch (err) { this.recover("namespace", err); }
      if (this.pos === before) this.pos++;
    }
    this.expect("}");
  }
  isTypeDeclStart(): boolean {
    let k = 0;
    // skip attributes
    while (this.peek(k).value === "[") {
      let depth = 0;
      do {
        const v = this.peek(k).value;
        if (v === "[") depth++;
        if (v === "]") depth--;
        k++;
      } while (depth > 0 && this.peek(k).type !== "eof");
    }
    while (CS_MODIFIERS.has(this.peek(k).value)) k++;
    return CS_TYPE_KEYWORDS.has(this.peek(k).value);
  }
  parseAttributes(): CsAttr[] {
    const attrs: CsAttr[] = [];
    while (this.at("[")) {
      const open = this.next();
      // attribute target: [assembly: ...], [return: ...], [param: ...]
      if (this.peek().type === "id" && this.peek(1).value === ":") {
        this.pos += 2;
      }
      while (!this.at("]") && !this.atEof()) {
        const nameTok = this.peek();
        const full = this.parseTypeName();
        const name = full.split(".").pop() ?? full;
        const args: CsNode[] = [];
        if (this.eat("(")) {
          while (!this.at(")") && !this.atEof()) {
            // named argument Name = expr / Name: expr
            if (this.peek().type === "id" &&
                (this.peek(1).value === "=" ||
                 this.peek(1).value === ":")) {
              const argName = this.next().value;
              this.pos++;
              const val = this.parseExpression();
              args.push({ kind: "namedArg", name: argName,
                line: val.line, col: val.col, children: [val] });
            } else {
              args.push(this.parseExpression());
            }
            if (!this.eat(",")) break;
          }
          this.expect(")");
        }
        attrs.push({ name, args, line: nameTok.line });
        if (!this.eat(",")) break;
      }
      this.expect("]");
      void open;
    }
    return attrs;
  }
  parseModifiers(): string[] {
    const mods: string[] = [];
    while (CS_MODIFIERS.has(this.peek().value)) {
      const m = this.next().value;
      if (m === "required") this.hints.add("required members (C# 11)");
      mods.push(m);
    }
    return mods;
  }
  parseType(): string {
    let text = "";
    if (this.at("(")) {
      // tuple type
      this.pos++;
      const parts: string[] = [];
      while (!this.at(")") && !this.atEof()) {
        let part = this.parseType();
        if (this.peek().type === "id" &&
            !["?", "[", "]", ",", ")"].includes(this.peek(1).value) ||
            this.peek().type === "id" &&
            [",", ")"].includes(this.peek(1).value)) {
          part += " " + this.next().value;
        }
        parts.push(part);
        if (!this.eat(",")) break;
      }
      this.expect(")");
      text = `(${parts.join(", ")})`;
    } else {
      if (this.at("global") && this.peek(1).value === "::") this.pos += 2;
      if (this.peek().type !== "id") {
        throw new Error(`expected type, got '${this.peek().value}'`);
      }
      text = this.next().value;
      for (;;) {
        if (this.at("<")) {
          // generic arguments (only if plausible: next is type-ish)
          const save = this.pos;
          try {
            this.pos++;
            const args: string[] = [];
            for (;;) {
              if (this.at(",")) { args.push(""); this.pos++; continue; }
              args.push(this.parseType());
              if (this.eat(",")) continue;
              break;
            }
            this.expectGt();
            text += `<${args.join(", ")}>`;
          } catch {
            this.pos = save;
            break;
          }
          continue;
        }
        if ((this.at(".") || this.at("::")) &&
            this.peek(1).type === "id") {
          this.pos++;
          text += "." + this.next().value;
          continue;
        }
        break;
      }
    }
    for (;;) {
      if (this.at("?")) {
        this.pos++; text += "?";
        this.hints.add("nullable reference types (C# 8)");
        continue;
      }
      if (this.at("[")) {
        // array rank only when [] / [,] shape (not new byte[n])
        let k = this.pos + 1;
        while (this.toks[k]?.value === ",") k++;
        if (this.toks[k]?.value !== "]") break;
        let rank = "[";
        this.pos++;
        while (this.at(",")) { rank += ","; this.pos++; }
        this.expect("]");
        text += rank + "]";
        continue;
      }
      if (this.at("*")) { this.pos++; text += "*"; continue; }
      break;
    }
    return text;
  }
  parseParams(): CsParam[] {
    this.expect("(");
    const params: CsParam[] = [];
    while (!this.at(")") && !this.atEof()) {
      const attrs = this.parseAttributes().map((a) => a.name);
      let isThis = false;
      for (;;) {
        const v = this.peek().value;
        if (v === "this") { isThis = true; this.pos++; continue; }
        if (["ref", "out", "in", "params", "scoped", "readonly"]
            .includes(v)) {
          if (v === "params") {
            // params collection type follows (C# 13 allows
            // params IEnumerable<T> / params ReadOnlySpan<T>)
          }
          this.pos++; continue;
        }
        break;
      }
      const line = this.peek().line;
      const type = this.parseType();
      if (type.includes("<") && params.length === 0) { /* generic */ }
      let name = "";
      if (this.peek().type === "id") name = this.next().value;
      if (this.eat("=")) this.parseExpression(); // default value
      params.push({ name, type, attrs, isThis, line });
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return params;
  }
  skipWhereClauses(): void {
    while (this.at("where")) {
      this.pos++;
      let depth = 0;
      while (!this.atEof()) {
        const v = this.peek().value;
        if (depth === 0 && (v === "{" || v === "=>" || v === ";" ||
            v === "where")) break;
        if (v === "(" || v === "<" || v === "[") depth++;
        if (v === ")" || v === ">" || v === "]") depth--;
        this.pos++;
      }
    }
  }
  parseTypeDecl(namespace: string): CsNode {
    const attrs = this.parseAttributes();
    const modifiers = this.parseModifiers();
    const kw = this.next();
    let typeKind = kw.value;
    if (typeKind === "record") {
      this.hints.add("records (C# 9)");
      if (this.at("class") || this.at("struct")) {
        typeKind = `record ${this.next().value}`;
        this.hints.add("record structs (C# 10)");
      }
    }
    if (typeKind === "delegate") {
      const returnType = this.parseType();
      const nameTok = this.peek();
      const name = this.next().value;
      if (this.at("<")) this.parseTypeParams();
      const params = this.parseParams();
      this.skipWhereClauses();
      this.expect(";");
      const decl = node("typeDecl", nameTok, [], {
        typeKind, modifiers, attrs, bases: [], namespace,
        returnType, params,
      }, name);
      this.types.push(decl);
      this.declarations++;
      return decl;
    }
    const nameTok = this.peek();
    const name = this.next().value;
    if (this.at("<")) this.parseTypeParams();
    let primaryParams: CsParam[] = [];
    if ((typeKind.startsWith("record") || typeKind === "class" ||
         typeKind === "struct") && this.at("(")) {
      primaryParams = this.parseParams();
      if (typeKind === "class" || typeKind === "struct") {
        this.hints.add("primary constructors (C# 12)");
      }
    }
    const bases: string[] = [];
    const baseCalls: CsNode[] = [];
    if (this.eat(":")) {
      for (;;) {
        if (typeKind === "enum") {
          bases.push(this.parseType());
          break;
        }
        const save = this.pos;
        try {
          const baseType = this.parseType();
          bases.push(baseType);
          if (this.at("(")) {
            const args = this.parseArgs();
            baseCalls.push(node("call", nameTok,
              [node("name", nameTok, [], undefined, baseType), ...args.nodes],
              { argNames: args.names }));
          }
        } catch {
          this.pos = save;
          bases.push(this.next().value);
        }
        if (!this.eat(",")) break;
      }
    }
    this.skipWhereClauses();
    const decl = node("typeDecl", nameTok, [...baseCalls], {
      typeKind, modifiers, attrs, bases, namespace, primaryParams,
    }, name);
    this.types.push(decl);
    this.declarations++;
    if (this.eat(";")) return decl;
    this.expect("{");
    if (typeKind === "enum") {
      while (!this.at("}") && !this.atEof()) {
        this.parseAttributes();
        if (this.peek().type === "id") {
          const memberTok = this.next();
          const children: CsNode[] = [];
          if (this.eat("=")) children.push(this.parseExpression());
          decl.children.push(node("enumMember", memberTok, children,
            undefined, memberTok.value));
        }
        if (!this.eat(",")) break;
      }
      this.expect("}");
      return decl;
    }
    while (!this.at("}") && !this.atEof()) {
      const before = this.pos;
      try {
        const member = this.parseMember(name);
        if (member) decl.children.push(member);
      } catch (err) {
        this.recover("member", err);
      }
      if (this.pos === before) this.pos++;
    }
    this.expect("}");
    return decl;
  }
  parseTypeParams(): void {
    this.expect("<");
    let depth = 1;
    while (depth > 0 && !this.atEof()) {
      const v = this.next().value;
      if (v === "<") depth++;
      if (v === ">" || v === ">>") depth -= v.length;
    }
  }
  parseMember(containingType: string): CsNode | null {
    if (this.at(";")) { this.pos++; return null; }
    if (this.isTypeDeclStart()) return this.parseTypeDecl("");
    const attrs = this.parseAttributes();
    const modifiers = this.parseModifiers();
    if (CS_TYPE_KEYWORDS.has(this.peek().value)) {
      // nested type with attrs/modifiers already consumed:
      // rewind is complex; parse via a fresh decl path by
      // putting modifiers back is not possible — handle inline.
      this.pos -= modifiers.length;
      // attributes already consumed are lost for nested type;
      // acceptable (nested type attrs rarely security-relevant)
      return this.parseTypeDecl("");
    }
    const startTok = this.peek();
    // destructor
    if (this.at("~")) {
      this.pos++;
      const name = this.next().value;
      const params = this.parseParams();
      const body = this.parseMethodBody();
      return this.registerMethod(startTok, `~${name}`, "void",
        params, modifiers, attrs, containingType, body);
    }
    // event
    if (this.at("event")) {
      this.pos++;
      const type = this.parseType();
      const name = this.next().value;
      const children: CsNode[] = [];
      if (this.at("{")) children.push(...this.parseAccessors());
      else if (this.eat("=")) {
        children.push(this.parseExpression());
        this.expect(";");
      } else this.expect(";");
      this.declarations++;
      return node("fieldDecl", startTok, children,
        { modifiers, attrs, type, containingType }, name);
    }
    // constructor: Name(...) where Name == containing type
    if (this.peek().type === "id" &&
        this.peek().value === containingType &&
        this.peek(1).value === "(") {
      const name = this.next().value;
      const params = this.parseParams();
      if (this.eat(":")) {
        // : base(...) / : this(...)
        this.next();
        if (this.at("(")) this.parseArgs();
      }
      const body = this.parseMethodBody();
      return this.registerMethod(startTok, name, containingType,
        params, modifiers, attrs, containingType, body);
    }
    // conversion / operator
    if (this.at("implicit") || this.at("explicit") ||
        (this.peek().type === "id" && this.peek(1).value === "operator")) {
      while (!this.at("operator") && !this.atEof()) this.pos++;
      this.pos++; // operator
      let opName = "operator";
      if (this.peek().type === "id") opName += " " + this.parseType();
      else opName += " " + this.next().value;
      const params = this.parseParams();
      const body = this.parseMethodBody();
      return this.registerMethod(startTok, opName, "operator",
        params, modifiers, attrs, containingType, body);
    }
    const type = this.parseType();
    // explicit interface implementation / indexer / name
    let name = "";
    if (this.at("this")) {
      this.pos++;
      name = "this";
      this.expect("[");
      const indexParams: CsParam[] = [];
      while (!this.at("]") && !this.atEof()) {
        const pType = this.parseType();
        const pName = this.peek().type === "id" ? this.next().value : "";
        indexParams.push({ name: pName, type: pType, attrs: [],
          isThis: false, line: startTok.line });
        if (!this.eat(",")) break;
      }
      this.expect("]");
      const children = this.at("{")
        ? this.parseAccessors()
        : [this.parseExpressionBody()];
      this.declarations++;
      return node("propertyDecl", startTok, children,
        { modifiers, attrs, type, containingType,
          params: indexParams }, name);
    }
    if (this.peek().type === "id") {
      name = this.next().value;
      // explicit interface: IFoo.Bar(...) — type was IFoo, name Bar
      while (this.at(".") && this.peek(1).type === "id" &&
             this.peek(2).value === "(") {
        this.pos++;
        name = this.next().value;
      }
    } else if (this.at("(") && type.includes(".")) {
      name = type.split(".").pop() ?? type;
    } else {
      throw new Error(`expected member name, got '${this.peek().value}'`);
    }
    if (this.at("<")) this.parseTypeParams();
    if (this.at("(")) {
      const params = this.parseParams();
      this.skipWhereClauses();
      if (this.eat(":")) { // ctor initializer on record/class member
        this.next();
        if (this.at("(")) this.parseArgs();
      }
      const body = this.parseMethodBody();
      return this.registerMethod(startTok, name, type, params,
        modifiers, attrs, containingType, body);
    }
    if (this.at("{")) {
      const children = this.parseAccessors();
      if (this.eat("=")) {
        children.push(this.parseExpression());
        this.expect(";");
      }
      this.declarations++;
      return node("propertyDecl", startTok, children,
        { modifiers, attrs, type, containingType }, name);
    }
    if (this.at("=>")) {
      const children = [this.parseExpressionBody()];
      this.declarations++;
      return node("propertyDecl", startTok, children,
        { modifiers, attrs, type, containingType }, name);
    }
    // field(s)
    const children: CsNode[] = [];
    let fieldName = name;
    for (;;) {
      if (this.eat("=")) {
        const init = this.parseExpression();
        children.push(node("fieldInit", startTok, [init],
          undefined, fieldName));
      }
      if (this.eat(",")) {
        fieldName = this.next().value;
        continue;
      }
      break;
    }
    this.expect(";");
    this.declarations++;
    return node("fieldDecl", startTok, children,
      { modifiers, attrs, type, containingType }, name);
  }
  registerMethod(
    tok: CsToken, name: string, returnType: string,
    params: CsParam[], modifiers: string[], attrs: CsAttr[],
    containingType: string, body: CsNode[],
  ): CsNode {
    const method = node("methodDecl", tok, body, {
      modifiers, attrs, returnType, params, containingType,
    }, name);
    this.methods.push(method);
    this.declarations++;
    return method;
  }
  parseMethodBody(): CsNode[] {
    if (this.at("{")) return [this.parseBlock()];
    if (this.at("=>")) return [this.parseExpressionBody()];
    this.expect(";");
    return [];
  }
  parseExpressionBody(): CsNode {
    const tok = this.expect("=>");
    const expr = this.parseExpression();
    this.eat(";");
    return node("exprBody", tok, [expr]);
  }
  parseAccessors(): CsNode[] {
    this.expect("{");
    const accessors: CsNode[] = [];
    while (!this.at("}") && !this.atEof()) {
      const attrs = this.parseAttributes();
      const modifiers = this.parseModifiers();
      const tok = this.peek();
      const name = this.next().value; // get/set/init/add/remove
      const children: CsNode[] = [];
      if (this.at("{")) children.push(this.parseBlock());
      else if (this.at("=>")) children.push(this.parseExpressionBody());
      else this.expect(";");
      accessors.push(node("accessor", tok, children,
        { modifiers, attrs }, name));
    }
    this.expect("}");
    return accessors;
  }
  parseBlock(): CsNode {
    const tok = this.expect("{");
    const stmts: CsNode[] = [];
    while (!this.at("}") && !this.atEof()) {
      const before = this.pos;
      try {
        stmts.push(this.parseStatement());
      } catch (err) {
        this.recover("statement", err);
      }
      if (this.pos === before) this.pos++;
    }
    this.expect("}");
    return node("block", tok, stmts);
  }
  parseStatement(): CsNode {
    const tok = this.peek();
    const v = tok.value;
    if (v === "{") return this.parseBlock();
    if (v === ";") { this.pos++; return node("empty", tok); }
    if (v === "if") {
      this.pos++;
      this.expect("(");
      const cond = this.parseExpression();
      this.expect(")");
      const then = this.parseStatement();
      const children = [cond, then];
      if (this.eat("else")) children.push(this.parseStatement());
      return node("if", tok, children);
    }
    if (v === "switch") {
      this.pos++;
      this.expect("(");
      const expr = this.parseExpression();
      this.expect(")");
      this.expect("{");
      const children = [expr];
      while (!this.at("}") && !this.atEof()) {
        if (this.eat("case")) {
          const pattern = this.parsePattern();
          let guard: CsNode | null = null;
          if (this.eat("when")) guard = this.parseExpression();
          this.expect(":");
          const stmts: CsNode[] = [];
          while (!this.at("case") && !this.at("default") &&
                 !this.at("}") && !this.atEof()) {
            stmts.push(this.parseStatement());
          }
          children.push(node("case", tok,
            [pattern, ...(guard ? [guard] : []), ...stmts]));
        } else if (this.eat("default")) {
          this.expect(":");
          const stmts: CsNode[] = [];
          while (!this.at("case") && !this.at("default") &&
                 !this.at("}") && !this.atEof()) {
            stmts.push(this.parseStatement());
          }
          children.push(node("default", tok, stmts));
        } else {
          this.pos++;
        }
      }
      this.expect("}");
      return node("switch", tok, children);
    }
    if (v === "while") {
      this.pos++;
      this.expect("(");
      const cond = this.parseExpression();
      this.expect(")");
      return node("while", tok, [cond, this.parseStatement()]);
    }
    if (v === "do") {
      this.pos++;
      const body = this.parseStatement();
      this.expect("while");
      this.expect("(");
      const cond = this.parseExpression();
      this.expect(")");
      this.expect(";");
      return node("doWhile", tok, [body, cond]);
    }
    if (v === "for") {
      this.pos++;
      this.expect("(");
      const children: CsNode[] = [];
      if (!this.at(";")) {
        children.push(this.tryLocalDecl(false) ??
          this.parseExpressionList());
      }
      this.expect(";");
      if (!this.at(";")) children.push(this.parseExpression());
      this.expect(";");
      if (!this.at(")")) children.push(this.parseExpressionList());
      this.expect(")");
      children.push(this.parseStatement());
      return node("for", tok, children);
    }
    if (v === "foreach" ||
        (v === "await" && this.peek(1).value === "foreach")) {
      if (v === "await") this.pos++;
      this.pos++;
      this.expect("(");
      // deconstruction or Type name in expr
      let varName = "";
      let varType = "var";
      if (this.at("(")) {
        // foreach (var (a, b) in ...) / foreach ((a, b) in ...)
        let depth = 0;
        const names: string[] = [];
        do {
          const t = this.next();
          if (t.value === "(") depth++;
          if (t.value === ")") depth--;
          if (t.type === "id" && t.value !== "var") names.push(t.value);
        } while (depth > 0 && !this.atEof());
        varName = names.join(",");
      } else {
        const save = this.pos;
        try {
          varType = this.parseType();
          if (this.peek().type === "id") varName = this.next().value;
          else { this.pos = save; varName = this.next().value; }
        } catch {
          this.pos = save;
          varName = this.next().value;
        }
      }
      this.expect("in");
      const source = this.parseExpression();
      this.expect(")");
      const body = this.parseStatement();
      return node("foreach", tok, [source, body],
        { varName, varType });
    }
    if (v === "try") {
      this.pos++;
      const children: CsNode[] = [this.parseBlock()];
      while (this.at("catch")) {
        const catchTok = this.next();
        let catchType = "";
        let catchVar = "";
        const catchChildren: CsNode[] = [];
        if (this.eat("(")) {
          catchType = this.parseType();
          if (this.peek().type === "id") catchVar = this.next().value;
          this.expect(")");
        }
        if (this.eat("when")) {
          this.expect("(");
          catchChildren.push(this.parseExpression());
          this.expect(")");
        }
        catchChildren.push(this.parseBlock());
        children.push(node("catch", catchTok, catchChildren,
          { catchType, catchVar }));
      }
      if (this.eat("finally")) {
        children.push(node("finally", tok, [this.parseBlock()]));
      }
      return node("try", tok, children);
    }
    if (v === "using" ||
        (v === "await" && this.peek(1).value === "using")) {
      if (v === "await") this.pos++;
      this.pos++;
      this.hints.add("using declarations (C# 8)");
      if (this.eat("(")) {
        const inner = this.tryLocalDecl(false) ??
          this.parseExpression();
        this.expect(")");
        const body = this.parseStatement();
        return node("usingStmt", tok, [inner, body]);
      }
      const decl = this.tryLocalDecl(true);
      if (decl) return node("usingDecl", tok, [decl]);
      throw new Error("expected using declaration");
    }
    if (v === "lock") {
      this.pos++;
      this.expect("(");
      const expr = this.parseExpression();
      this.expect(")");
      return node("lock", tok, [expr, this.parseStatement()]);
    }
    if (v === "unsafe" || v === "checked" || v === "unchecked") {
      this.pos++;
      if (this.at("{")) {
        return node("block", tok, [this.parseBlock()],
          { modifier: v });
      }
      // checked(expr) is an expression
      this.pos--;
      return this.parseExpressionStatement();
    }
    if (v === "fixed") {
      this.pos++;
      this.expect("(");
      const inner = this.tryLocalDecl(false) ?? this.parseExpression();
      this.expect(")");
      return node("fixed", tok, [inner, this.parseStatement()]);
    }
    if (v === "return" || v === "throw" || v === "yield") {
      this.pos++;
      if (v === "yield") this.eat("return") || this.eat("break");
      const children: CsNode[] = [];
      if (!this.at(";")) children.push(this.parseExpression());
      this.expect(";");
      return node(v, tok, children);
    }
    if (v === "break" || v === "continue") {
      this.pos++;
      this.expect(";");
      return node(v, tok);
    }
    if (v === "goto") {
      this.pos++;
      if (this.at("case") || this.at("default")) {
        this.pos++;
        if (!this.at(";")) this.parsePattern();
      } else {
        this.next();
      }
      this.expect(";");
      return node("goto", tok);
    }
    // label: name: statement
    if (tok.type === "id" && this.peek(1).value === ":" &&
        this.peek(2).value !== ":") {
      this.pos += 2;
      return node("label", tok, [this.parseStatement()], undefined, v);
    }
    const localFn = this.tryLocalFunction();
    if (localFn) return localFn;
    const decl = this.tryLocalDecl(true);
    if (decl) return decl;
    return this.parseExpressionStatement();
  }
  parseExpressionStatement(): CsNode {
    const tok = this.peek();
    const expr = this.parseExpression();
    this.expect(";");
    return node("exprStmt", tok, [expr]);
  }
  parseExpressionList(): CsNode {
    const tok = this.peek();
    const items = [this.parseExpression()];
    while (this.eat(",")) items.push(this.parseExpression());
    return node("exprList", tok, items);
  }
  tryLocalFunction(): CsNode | null {
    const save = this.pos;
    try {
      const attrs = this.parseAttributes();
      const modifiers = this.parseModifiers();
      const tok = this.peek();
      const returnType = this.parseType();
      if (this.peek().type !== "id") throw new Error("not local fn");
      const name = this.next().value;
      if (this.at("<")) this.parseTypeParams();
      if (!this.at("(")) throw new Error("not local fn");
      const params = this.parseParams();
      this.skipWhereClauses();
      if (!this.at("{") && !this.at("=>")) throw new Error("not local fn");
      const body = this.parseMethodBody();
      const method = node("methodDecl", tok, body, {
        modifiers, attrs, returnType, params,
        containingType: "<local>", localFunction: true,
      }, name);
      this.methods.push(method);
      this.declarations++;
      return method;
    } catch {
      this.pos = save;
      return null;
    }
  }
  tryLocalDecl(needSemi: boolean): CsNode | null {
    const save = this.pos;
    try {
      const tok = this.peek();
      const modifiers: string[] = [];
      while (["const", "ref", "readonly", "scoped"]
          .includes(this.peek().value)) {
        modifiers.push(this.next().value);
      }
      const type = this.parseType();
      // deconstruction: var (a, b) = ...
      if (this.at("(")) {
        let depth = 0;
        const names: string[] = [];
        do {
          const t = this.next();
          if (t.value === "(") depth++;
          if (t.value === ")") depth--;
          if (t.type === "id" && t.value !== "var") names.push(t.value);
        } while (depth > 0 && !this.atEof());
        if (!this.at("=")) throw new Error("not deconstruction");
        this.pos++;
        const init = this.parseExpression();
        if (needSemi) this.expect(";");
        return node("localDecl", tok, [init],
          { type, modifiers, names }, names[0] ?? "");
      }
      if (this.peek().type !== "id") throw new Error("not local decl");
      const name = this.next().value;
      if (!["=", ";", ","].includes(this.peek().value)) {
        throw new Error("not local decl");
      }
      const children: CsNode[] = [];
      const names = [name];
      let current = name;
      for (;;) {
        if (this.eat("=")) {
          const init = this.parseExpression();
          children.push(node("fieldInit", tok, [init],
            undefined, current));
        }
        if (this.eat(",")) {
          current = this.next().value;
          names.push(current);
          continue;
        }
        break;
      }
      if (needSemi) this.expect(";");
      return node("localDecl", tok, children,
        { type, modifiers, names }, name);
    } catch {
      this.pos = save;
      return null;
    }
  }
  parsePattern(): CsNode {
    const tok = this.peek();
    const children: CsNode[] = [];
    const parseOne = (): void => {
      const t = this.peek();
      if (["<", "<=", ">", ">="].includes(t.value)) {
        this.pos++;
        children.push(this.parseUnary());
        return;
      }
      if (t.value === "not") {
        this.pos++;
        parseOne();
        return;
      }
      if (t.value === "{") {
        this.pos++;
        while (!this.at("}") && !this.atEof()) {
          // Prop: pattern  |  Type pattern
          if (this.peek().type === "id" &&
              this.peek(1).value === ":") {
            this.pos += 2;
          }
          parseOne();
          if (!this.eat(",")) break;
        }
        this.expect("}");
        return;
      }
      if (t.value === "[") {
        this.hints.add("list patterns (C# 11)");
        this.pos++;
        while (!this.at("]") && !this.atEof()) {
          if (this.eat("..")) {
            if (!this.at("]") && !this.at(",")) parseOne();
          } else parseOne();
          if (!this.eat(",")) break;
        }
        this.expect("]");
        return;
      }
      if (t.value === "(") {
        this.pos++;
        while (!this.at(")") && !this.atEof()) {
          if (this.peek().type === "id" &&
              this.peek(1).value === ":") this.pos += 2;
          parseOne();
          if (!this.eat(",")) break;
        }
        this.expect(")");
        return;
      }
      if (t.type === "str" || t.type === "num" || t.type === "char" ||
          ["true", "false", "null", "_"].includes(t.value)) {
        // consume directly: parsePrimary would read `_ => ...`
        // as a lambda instead of a discard pattern
        this.pos++;
        children.push(node("literal", t, [],
          { literalKind: t.type }, undefined, t.value));
        return;
      }
      // type pattern / declaration pattern / constant name
      const save = this.pos;
      try {
        this.parseType();
      } catch {
        this.pos = save;
        this.next();
        return;
      }
      if (this.at("{")) { parseOne(); return; }
      if (this.at("(")) {
        // positional pattern Type(a, b)
        this.pos++;
        while (!this.at(")") && !this.atEof()) {
          parseOne();
          if (!this.eat(",")) break;
        }
        this.expect(")");
        return;
      }
      // optional variable name
      if (this.peek().type === "id" &&
          ["and", "or", "when", ",", "}", ")", "]", "=>", ":"]
            .includes(this.peek(1).value)) {
        this.pos++;
      }
    };
    parseOne();
    while (this.at("and") || this.at("or")) {
      this.pos++;
      parseOne();
    }
    return node("pattern", tok, children);
  }
  parseArgs(): { nodes: CsNode[]; names: (string | null)[] } {
    this.expect("(");
    const nodes: CsNode[] = [];
    const names: (string | null)[] = [];
    while (!this.at(")") && !this.atEof()) {
      let argName: string | null = null;
      if (this.peek().type === "id" && this.peek(1).value === ":") {
        argName = this.next().value;
        this.pos++;
      }
      if (["ref", "out", "in"].includes(this.peek().value) &&
          this.peek(1).value !== "(") {
        const mod = this.next().value;
        // out var x / out Type x / out _
        const save = this.pos;
        try {
          const type = this.parseType();
          if (this.peek().type === "id" &&
              [",", ")"].includes(this.peek(1).value)) {
            const varName = this.next().value;
            nodes.push(node("outVar", this.peek(), [],
              { type, modifier: mod }, varName));
            names.push(argName);
            if (!this.eat(",")) break;
            continue;
          }
          throw new Error("not out var");
        } catch {
          this.pos = save;
        }
      }
      nodes.push(this.parseExpression());
      names.push(argName);
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return { nodes, names };
  }
  parseExpression(): CsNode {
    return this.parseAssign();
  }
  parseAssign(): CsNode {
    const left = this.parseConditional();
    const op = this.peek().value;
    if (["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
         "<<=", ">>=", ">>>=", "??="].includes(op)) {
      const tok = this.next();
      const right = this.parseAssign();
      // throw expression on RHS: x ?? throw ...
      return node("assign", tok, [left, right], { op });
    }
    return left;
  }
  parseConditional(): CsNode {
    const cond = this.parseBinary(1);
    if (this.at("?")) {
      const tok = this.next();
      const then = this.parseExpression();
      this.expect(":");
      const els = this.parseConditional();
      return node("conditional", tok, [cond, then, els]);
    }
    return cond;
  }
  parseBinary(minBp: number): CsNode {
    const BP: Record<string, number> = {
      "??": 2, "||": 3, "&&": 4, "|": 5, "^": 6, "&": 7,
      "==": 8, "!=": 8, "<": 9, ">": 9, "<=": 9, ">=": 9,
      "is": 9, "as": 9, "<<": 10, ">>": 10, ">>>": 10,
      "+": 11, "-": 11, "*": 12, "/": 12, "%": 12, "..": 13,
    };
    let left = this.parseUnary();
    for (;;) {
      const op = this.peek().value;
      const bp = BP[op];
      if (bp === undefined || bp < minBp) break;
      const tok = this.next();
      if (op === "is") {
        const pattern = this.parsePattern();
        left = node("binary", tok, [left, pattern], { op });
        continue;
      }
      if (op === "as") {
        const type = this.parseType();
        left = node("cast", tok, [left], { type, asCast: true });
        continue;
      }
      const right = op === "??"
        ? (this.at("throw")
          ? this.parseThrowExpr()
          : this.parseBinary(bp))
        : this.parseBinary(bp + 1);
      left = node("binary", tok, [left, right], { op });
    }
    return left;
  }
  parseThrowExpr(): CsNode {
    const tok = this.expect("throw");
    return node("throwExpr", tok, [this.parseUnary()]);
  }
  parseUnary(): CsNode {
    const tok = this.peek();
    const v = tok.value;
    if (v === "throw") return this.parseThrowExpr();
    if (["!", "-", "+", "~", "++", "--", "&", "*", "^"]
        .includes(v)) {
      this.pos++;
      return node("unary", tok, [this.parseUnary()], { op: v });
    }
    if (v === "await") {
      this.pos++;
      return node("await", tok, [this.parseUnary()]);
    }
    if (v === "checked" || v === "unchecked" || v === "unsafe") {
      this.pos++;
      if (this.eat("(")) {
        const inner = this.parseExpression();
        this.expect(")");
        return node("unary", tok, [inner], { op: v });
      }
      return node("unary", tok, [this.parseUnary()], { op: v });
    }
    if (v === "ref") {
      this.pos++;
      if (this.at("readonly")) this.pos++;
      return node("unary", tok, [this.parseUnary()], { op: "ref" });
    }
    // cast: (Type)expr — only when parenthesized content is a
    // plausible type and what follows can start a unary expr
    if (v === "(") {
      const save = this.pos;
      try {
        this.pos++;
        const type = this.parseType();
        this.expect(")");
        const nextTok = this.peek();
        const canStart = nextTok.type === "id" ||
          nextTok.type === "str" || nextTok.type === "num" ||
          ["(", "!", "-", "+", "~", "new", "await", "++", "--",
           "true", "false", "null", "this", "base", "typeof"]
            .includes(nextTok.value);
        const typePlausible = /^[A-Z]/.test(type) ||
          /^(string|int|long|short|byte|sbyte|uint|ulong|ushort|float|double|decimal|bool|char|object|dynamic|var)\b/
            .test(type) || type.includes(".") ||
          type.includes("<") || type.endsWith("[]") ||
          type.endsWith("?") || type.startsWith("(");
        if (canStart && typePlausible) {
          return node("cast", tok, [this.parseUnary()], { type });
        }
        throw new Error("not cast");
      } catch {
        this.pos = save;
      }
    }
    return this.parsePostfix(this.parsePrimary());
  }
  parsePostfix(expr: CsNode): CsNode {
    for (;;) {
      const tok = this.peek();
      if (tok.value === "." || tok.value === "?." ||
          tok.value === "::") {
        this.pos++;
        if (this.peek().type !== "id") {
          throw new Error(`expected member name after '${tok.value}'`);
        }
        const member = this.next().value;
        expr = node("member", tok, [expr],
          { nullConditional: tok.value === "?." }, member);
        continue;
      }
      if (tok.value === "?[") {
        this.pos++;
        const idx = [this.parseExpression()];
        while (this.eat(",")) idx.push(this.parseExpression());
        this.expect("]");
        expr = node("index", tok, [expr, ...idx],
          { nullConditional: true });
        continue;
      }
      if (tok.value === "[") {
        this.pos++;
        const idx = [this.parseExpression()];
        while (this.eat(",")) idx.push(this.parseExpression());
        this.expect("]");
        expr = node("index", tok, [expr, ...idx]);
        continue;
      }
      if (tok.value === "<") {
        // generic method call Foo<T>(...)
        const save = this.pos;
        try {
          this.pos++;
          const args: string[] = [];
          for (;;) {
            args.push(this.parseType());
            if (this.eat(",")) continue;
            break;
          }
          this.expectGt();
          if (!this.at("(")) throw new Error("not generic call");
          expr = node("generic", tok, [expr],
            { typeArgs: args }, expr.name);
          continue;
        } catch {
          this.pos = save;
          break;
        }
      }
      if (tok.value === "(") {
        const args = this.parseArgs();
        expr = node("call", tok, [expr, ...args.nodes],
          { argNames: args.names });
        continue;
      }
      if (tok.value === "++" || tok.value === "--") {
        this.pos++;
        expr = node("unary", tok, [expr],
          { op: tok.value, postfix: true });
        continue;
      }
      if (tok.value === "!") {
        // null-forgiving operator (only when not != — lexer
        // already tokenizes != separately)
        this.pos++;
        expr = node("unary", tok, [expr], { op: "!" });
        continue;
      }
      if (tok.value === "switch") {
        this.hints.add("switch expressions (C# 8)");
        this.pos++;
        this.expect("{");
        const arms: CsNode[] = [expr];
        while (!this.at("}") && !this.atEof()) {
          const pattern = this.parsePattern();
          let guard: CsNode | null = null;
          if (this.eat("when")) guard = this.parseExpression();
          this.expect("=>");
          const value = this.parseExpression();
          arms.push(node("switchArm", tok,
            [pattern, ...(guard ? [guard] : []), value]));
          if (!this.eat(",")) break;
        }
        this.expect("}");
        expr = node("switchExpr", tok, arms);
        continue;
      }
      break;
    }
    return expr;
  }
  parsePrimary(): CsNode {
    const tok = this.peek();
    if (tok.type === "str") {
      this.pos++;
      const children: CsNode[] = [];
      if (tok.interp) {
        for (const hole of tok.interp.holes) {
          const sub = new CsParser(
            lexCsharp(hole).tokens, this.filename);
          try {
            children.push(sub.parseExpression());
          } catch { /* hole parse is best-effort */ }
        }
      }
      return node("literal", tok, children, {
        literalKind: "str",
        interpParts: tok.interp?.parts ?? null,
      }, undefined, tok.decoded ?? tok.value);
    }
    if (tok.type === "num" || tok.type === "char") {
      this.pos++;
      return node("literal", tok, [],
        { literalKind: tok.type }, undefined, tok.value);
    }
    const v = tok.value;
    if (["true", "false", "null", "this", "base", "default"]
        .includes(v)) {
      this.pos++;
      if (v === "default" && this.at("(")) {
        this.pos++;
        const type = this.parseType();
        this.expect(")");
        return node("default", tok, [], { type });
      }
      return node(v === "this" || v === "base" ? "name" : "literal",
        tok, [], { literalKind: v }, v, v);
    }
    if (v === "typeof" || v === "nameof" || v === "sizeof") {
      this.pos++;
      this.expect("(");
      let type = "";
      const children: CsNode[] = [];
      if (v === "nameof") {
        children.push(this.parseExpression());
      } else {
        type = this.parseType();
      }
      this.expect(")");
      return node(v, tok, children, { type });
    }
    if (v === "new") return this.parseNew();
    if (v === "stackalloc") {
      this.pos++;
      const type = this.parseType();
      const children: CsNode[] = [];
      if (this.at("[")) {
        this.pos++;
        if (!this.at("]")) children.push(this.parseExpression());
        this.expect("]");
      }
      if (this.at("{")) children.push(this.parseInitializer());
      return node("stackalloc", tok, children, { type });
    }
    if (v === "from") return this.parseLinqQuery();
    if (v === "[") {
      // collection expression (C# 12)
      this.hints.add("collection expressions (C# 12)");
      this.pos++;
      const elements: CsNode[] = [];
      while (!this.at("]") && !this.atEof()) {
        if (this.eat("..")) {
          elements.push(node("spread", tok,
            [this.parseExpression()]));
        } else {
          elements.push(this.parseExpression());
        }
        if (!this.eat(",")) break;
      }
      this.expect("]");
      return node("collection", tok, elements);
    }
    if (v === "(") {
      // lambda (params) => body | tuple | parenthesized
      const save = this.pos;
      let depth = 0, k = this.pos;
      do {
        const t = this.toks[k];
        if (!t || t.type === "eof") break;
        if (t.value === "(") depth++;
        if (t.value === ")") depth--;
        k++;
      } while (depth > 0);
      if (this.toks[k]?.value === "=>") {
        return this.parseLambda();
      }
      this.pos++;
      const first = this.parseExpression();
      if (this.eat(",")) {
        const items = [first];
        // tuple element names: (name: expr, ...)
        while (!this.at(")") && !this.atEof()) {
          if (this.peek().type === "id" &&
              this.peek(1).value === ":") this.pos += 2;
          items.push(this.parseExpression());
          if (!this.eat(",")) break;
        }
        this.expect(")");
        void save;
        return node("tuple", tok, items);
      }
      this.expect(")");
      return node("paren", tok, [first]);
    }
    if (v === "async" || v === "static") {
      // async lambda / static lambda
      const save = this.pos;
      this.pos++;
      if (this.at("(") ||
          (this.peek().type === "id" && this.peek(1).value === "=>")) {
        const lambda = this.parseLambda();
        lambda.extra = { ...(lambda.extra ?? {}),
          async: v === "async" };
        return lambda;
      }
      this.pos = save;
    }
    if (tok.type === "id") {
      if (this.peek(1).value === "=>") return this.parseLambda();
      this.pos++;
      return node("name", tok, [], undefined, v);
    }
    throw new Error(`unexpected token '${v || "EOF"}' in expression`);
  }
  parseLambda(): CsNode {
    const tok = this.peek();
    const paramNames: string[] = [];
    if (this.at("(")) {
      // could be typed params (string x, int y) or untyped (x, y)
      this.pos++;
      while (!this.at(")") && !this.atEof()) {
        this.parseAttributes();
        while (["ref", "out", "in", "params", "scoped"]
            .includes(this.peek().value)) this.pos++;
        const save = this.pos;
        try {
          const type = this.parseType();
          if (this.peek().type === "id") {
            paramNames.push(this.next().value);
            void type;
          } else if (/^[a-z_]/.test(type) && !type.includes(".")) {
            paramNames.push(type);
          } else {
            throw new Error("lambda param");
          }
        } catch {
          this.pos = save;
          if (this.peek().type === "id") {
            paramNames.push(this.next().value);
          } else break;
        }
        if (this.eat("=")) this.parseExpression();
        if (!this.eat(",")) break;
      }
      this.expect(")");
    } else {
      paramNames.push(this.next().value);
    }
    this.expect("=>");
    const body = this.at("{")
      ? this.parseBlock()
      : this.parseExpression();
    return node("lambda", tok, [body], { params: paramNames });
  }
  parseNew(): CsNode {
    const tok = this.expect("new");
    // target-typed new() / new { ... } anonymous / new[] { ... }
    if (this.at("(")) {
      this.hints.add("target-typed new (C# 9)");
      const args = this.parseArgs();
      const children = [...args.nodes];
      if (this.at("{")) children.push(this.parseInitializer());
      return node("new", tok, children,
        { type: "", argNames: args.names }, "");
    }
    if (this.at("{")) {
      const init = this.parseInitializer();
      return node("new", tok, [init], { type: "anonymous" },
        "anonymous");
    }
    if (this.at("[")) {
      // new[] { ... } implicitly typed array
      this.pos++;
      while (this.at(",")) this.pos++;
      this.expect("]");
      const children: CsNode[] = [];
      if (this.at("{")) children.push(this.parseInitializer());
      return node("new", tok, children, { type: "[]" }, "[]");
    }
    const type = this.parseType();
    const children: CsNode[] = [];
    let argNames: (string | null)[] = [];
    if (this.at("(")) {
      const args = this.parseArgs();
      children.push(...args.nodes);
      argNames = args.names;
    } else if (this.at("[")) {
      // new int[10] / new string[n]
      this.pos++;
      while (!this.at("]") && !this.atEof()) {
        children.push(this.parseExpression());
        if (!this.eat(",")) break;
      }
      this.expect("]");
    }
    if (this.at("{")) children.push(this.parseInitializer());
    return node("new", tok, children, { type, argNames }, type);
  }
  parseInitializer(): CsNode {
    const tok = this.expect("{");
    const items: CsNode[] = [];
    while (!this.at("}") && !this.atEof()) {
      // Name = expr | [key] = expr | expr
      if (this.peek().type === "id" && this.peek(1).value === "=") {
        const nameTok = this.next();
        this.pos++;
        const value = this.parseExpression();
        items.push(node("assign", nameTok,
          [node("name", nameTok, [], undefined, nameTok.value), value],
          { op: "=", initializer: true }));
      } else if (this.at("[")) {
        this.pos++;
        const key = this.parseExpression();
        this.expect("]");
        this.expect("=");
        const value = this.parseExpression();
        items.push(node("assign", tok,
          [node("index", tok, [key]), value],
          { op: "=", initializer: true }));
      } else {
        items.push(this.parseExpression());
      }
      if (!this.eat(",")) break;
    }
    this.expect("}");
    return node("initializer", tok, items);
  }
  parseLinqQuery(): CsNode {
    const tok = this.expect("from");
    const children: CsNode[] = [];
    // from x in source (join/let/where/orderby/group/select)*
    for (;;) {
      const clauseKw = this.peek().value;
      if (!["where", "orderby", "let", "join", "group", "select"]
          .includes(clauseKw)) {
        if (this.peek().type === "id") this.pos++; // range variable
        if (this.eat("in")) children.push(this.parseExpression());
      }
      const kw = this.peek().value;
      if (kw === "where" || kw === "orderby" || kw === "let") {
        this.pos++;
        if (kw === "let" && this.peek().type === "id") this.pos++;
        if (this.eat("=")) { /* let x = expr */ }
        children.push(this.parseExpression());
        while (this.eat(",")) children.push(this.parseExpression());
        continue;
      }
      if (kw === "join") {
        this.pos++;
        if (this.peek().type === "id") this.pos++;
        if (this.eat("in")) children.push(this.parseExpression());
        if (this.eat("on")) children.push(this.parseExpression());
        if (this.eat("equals")) children.push(this.parseExpression());
        if (this.eat("into") && this.peek().type === "id") this.pos++;
        continue;
      }
      if (kw === "group") {
        this.pos++;
        children.push(this.parseExpression());
        if (this.eat("by")) children.push(this.parseExpression());
        if (this.eat("into") && this.peek().type === "id") this.pos++;
        continue;
      }
      if (kw === "select") {
        this.pos++;
        children.push(this.parseExpression());
        if (this.eat("into") && this.peek().type === "id") {
          this.pos++;
          continue;
        }
        break;
      }
      if (kw === "from") {
        this.pos++;
        continue;
      }
      break;
    }
    return node("linqQuery", tok, children);
  }
}

export function parseCsharp(code: string, filename = "input.cs"): CsUnit {
  const lexed = lexCsharp(code);
  const parser = new CsParser(lexed.tokens, filename);
  const { topLevel } = parser.parseUnit();
  // raw string / params-collection hints from source shape
  if (/"""/.test(code)) parser.hints.add("raw string literals (C# 11)");
  if (/\bparams\s+(?:System\.Collections\.Generic\.)?(?:IEnumerable|List|ReadOnlySpan|Span)</.test(code)) {
    parser.hints.add("params collections (C# 13)");
  }
  return {
    filename, code, lines: code.split("\n"),
    usings: parser.usings, namespaces: parser.namespaces,
    types: parser.types, methods: parser.methods, topLevel,
    diagnostics: [...lexed.diagnostics, ...parser.diagnostics],
    comments: lexed.comments, directives: lexed.directives,
    declarations: parser.declarations,
    languageHints: [...parser.hints],
  };
}
export function isCsharpSourceFile(name: string): boolean {
  return /\.cs$/i.test(name) &&
    !/(^|\/)(obj|bin)\//i.test(name.replace(/\\/g, "/"));
}
export function detectCsharpFrameworks(
  units: CsUnit[], nugetDeps: string[] = [],
): string[] {
  const text = units.map((u) =>
    u.usings.join("\n") + "\n" + u.code.slice(0, 200000)).join("\n");
  const deps = nugetDeps.join("\n");
  const found: string[] = [];
  const has = (re: RegExp) => re.test(text) || re.test(deps);
  if (has(/Microsoft\.AspNetCore|WebApplication|ControllerBase|MapGet|MapPost/)) {
    found.push("ASP.NET Core");
  }
  if (has(/Microsoft\.EntityFrameworkCore|DbContext|DbSet</)) {
    found.push("Entity Framework Core");
  }
  if (has(/\bDapper\b|QueryAsync|ExecuteAsync\(.*Sql/)) found.push("Dapper");
  if (has(/System\.Data\.SqlClient|Microsoft\.Data\.SqlClient|SqlCommand/)) {
    found.push("ADO.NET");
  }
  if (has(/Newtonsoft\.Json|JsonConvert/)) found.push("Newtonsoft.Json");
  if (has(/Microsoft\.Maui|SecureStorage|ContentPage|Shell\.Current/)) {
    found.push(".NET MAUI");
  }
  if (has(/System\.Windows\.Forms|Form\b.*InitializeComponent/)) {
    found.push("Windows Forms");
  }
  if (has(/System\.Windows\b|Window\b.*InitializeComponent|RoutedEvent/)) {
    found.push("WPF");
  }
  if (has(/MongoDB\.Driver|IMongoCollection/)) found.push("MongoDB");
  if (has(/Microsoft\.AspNetCore\.Identity|UserManager|SignInManager/)) {
    found.push("ASP.NET Core Identity");
  }
  if (has(/JwtBearer|TokenValidationParameters|JwtSecurityToken/)) {
    found.push("JWT Bearer");
  }
  if (has(/Microsoft\.AspNetCore\.Authentication\.OpenIdConnect|AddOpenIdConnect/)) {
    found.push("OpenID Connect");
  }
  return found;
}

/* ============================ rules ============================ */
export interface CsharpRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; references: string; version: string;
}
const OA01 = "OWASP Top 10 2021 A01 Broken Access Control";
const OA02 = "OWASP Top 10 2021 A02 Cryptographic Failures";
const OA03 = "OWASP Top 10 2021 A03 Injection";
const OA04 = "OWASP Top 10 2021 A04 Insecure Design";
const OA05 = "OWASP Top 10 2021 A05 Security Misconfiguration";
const OA06 = "OWASP Top 10 2021 A06 Vulnerable and Outdated Components";
const OA07 = "OWASP Top 10 2021 A07 Identification and Authentication Failures";
const OA08 = "OWASP Top 10 2021 A08 Software and Data Integrity Failures";
const OA09 = "OWASP Top 10 2021 A09 Security Logging and Monitoring Failures";
const OA10 = "OWASP Top 10 2021 A10 Server-Side Request Forgery";

type CsRuleRow = [string, string, Severity, string, string,
  string, string, string, string];
const CSHARP_RULE_ROWS: CsRuleRow[] = [
  ["SRC-001", "data-protection", "CRITICAL", "CWE-798", OA07,
    "Hardcoded secret in C# source (value redacted)",
    "C# source-এ hardcoded secret (মান লুকানো)",
    "Move secrets to environment/secret storage (user-secrets, Key Vault); rotate the exposed value.",
    "Secret environment/secret storage-এ রাখুন (user-secrets, Key Vault); প্রকাশিত মান rotate করুন।"],
  ["SRC-002", "data-protection", "CRITICAL", "CWE-798", OA07,
    "Private key / cloud credential material in C# source (redacted)",
    "C# source-এ private key / cloud credential (লুকানো)",
    "Remove key material from source, rotate it, load from a secret manager or certificate store.",
    "Source থেকে key সরান, rotate করুন, secret manager/certificate store থেকে load করুন।"],
  ["SRC-013", "cryptography", "MEDIUM", "CWE-327", OA02,
    "MD5/SHA1 hash usage (weak for security purposes)",
    "MD5/SHA1 hash ব্যবহার (security কাজে দুর্বল)",
    "Use SHA-256+ for integrity and PBKDF2/Argon2/bcrypt for passwords.",
    "Integrity-তে SHA-256+, password-এ PBKDF2/Argon2/bcrypt ব্যবহার করুন।"],
  ["SRC-034", "cryptography", "HIGH", "CWE-295", OA02,
    "TLS certificate validation disabled / always-true validation callback",
    "TLS certificate validation বন্ধ / always-true callback",
    "Keep certificate validation on; trust the private CA or pin instead of accepting every certificate.",
    "Certificate validation চালু রাখুন; সব গ্রহণ না করে private CA trust/pin করুন।"],
  ["SRC-058", "injection", "HIGH", "CWE-89", OA03,
    "SQL string built by concatenation/interpolation with dynamic values",
    "Dynamic মান জোড়া/interpolation দিয়ে SQL string তৈরি",
    "Use parameterized queries (SqlParameter, EF parameters, Dapper anonymous-object parameters).",
    "Parameterized query ব্যবহার করুন (SqlParameter, EF parameter, Dapper parameter)।"],
  ["SRC-110", "injection", "HIGH", "CWE-89", OA03,
    "SqlCommand text built from dynamic/tainted values (SQL injection)",
    "Dynamic/tainted মান দিয়ে SqlCommand text (SQL injection)",
    "Use a constant command text with SqlParameter parameters for every value.",
    "Constant command text-এর সঙ্গে প্রতিটা মানের জন্য SqlParameter ব্যবহার করুন।"],
  ["SRC-111", "process", "HIGH", "CWE-78", OA03,
    "Process.Start with dynamic/tainted program or arguments",
    "Dynamic/tainted program/argument দিয়ে Process.Start",
    "Start a fixed program and pass values via ArgumentList; allowlist-validate input.",
    "Fixed program চালান, মান ArgumentList দিয়ে দিন; input allowlist যাচাই করুন।"],
  ["SRC-112", "serialization", "CRITICAL", "CWE-502", OA08,
    "BinaryFormatter / LosFormatter / NetDataContractSerializer deserialization (unsafe)",
    "BinaryFormatter / LosFormatter / NetDataContractSerializer deserialization (unsafe)",
    "Replace with System.Text.Json or another safe format; never deserialize untrusted data with BinaryFormatter.",
    "System.Text.Json বা নিরাপদ format ব্যবহার করুন; BinaryFormatter দিয়ে অবিশ্বস্ত data নয়।"],
  ["SRC-113", "cryptography", "MEDIUM", "CWE-327", OA02,
    "Weak crypto (MD5/SHA1/DES/RC2 Create) or System.Random for a security value",
    "দুর্বল crypto (MD5/SHA1/DES/RC2) বা security মানে System.Random",
    "Use AES-GCM/ChaCha20-Poly1305, SHA-256+, and RandomNumberGenerator for security values.",
    "AES-GCM/ChaCha20-Poly1305, SHA-256+, security মানে RandomNumberGenerator ব্যবহার করুন।"],
  ["SRC-114", "web", "HIGH", "CWE-79", OA03,
    "Unescaped output (Html.Raw / Response.Write / text/html Content) with dynamic/tainted data",
    "Dynamic/tainted data escape ছাড়া output (Html.Raw / Response.Write)",
    "Let Razor encode by default; use HtmlEncoder.Encode for values that must be embedded.",
    "Razor-এর default encoding রাখুন; প্রয়োজনে HtmlEncoder.Encode ব্যবহার করুন।"],
  ["SRC-115", "xml", "MEDIUM", "CWE-611", OA05,
    "XML parser (XmlDocument/XmlReader) without visible XXE hardening",
    "XXE সুরক্ষা ছাড়া XML parser (XmlDocument/XmlReader)",
    "Set DtdProcessing.Prohibit and XmlResolver = null on XmlReaderSettings.",
    "XmlReaderSettings-এ DtdProcessing.Prohibit ও XmlResolver = null রাখুন।"],
  ["CS-101", "process", "CRITICAL", "CWE-78", OA03,
    "Command injection: tainted value reaches Process program/arguments",
    "Command injection: tainted মান Process program/argument-এ পৌঁছেছে",
    "Fixed program + ArgumentList; never build a command line string from input.",
    "Fixed program + ArgumentList; input দিয়ে command line string বানাবেন না।"],
  ["CS-102", "injection", "HIGH", "CWE-90", OA03,
    "LDAP injection: tainted value in DirectorySearcher filter / LDAP search",
    "LDAP injection: DirectorySearcher filter-এ tainted মান",
    "Escape LDAP filter metacharacters (RFC 4515) and allowlist-validate input.",
    "LDAP filter metacharacter escape করুন (RFC 4515), input allowlist যাচাই করুন।"],
  ["CS-103", "injection", "HIGH", "CWE-643", OA03,
    "XPath injection: tainted value in SelectNodes/SelectSingleNode/XPathEvaluate",
    "XPath injection: SelectNodes/XPathEvaluate-এ tainted মান",
    "Use XPath variables (XsltArgumentList / XPathNavigator with compiled expression variables).",
    "XPath variable ব্যবহার করুন (compiled expression-এ variable বাঁধুন)।"],
  ["CS-104", "injection", "HIGH", "CWE-943", OA03,
    "NoSQL injection: tainted JSON/filter parsed into a MongoDB query",
    "NoSQL injection: tainted JSON/filter MongoDB query-তে parse",
    "Build filters with Builders<T>.Filter.Eq on typed fields; never parse user JSON as a query.",
    "Typed field-এ Builders<T>.Filter.Eq দিয়ে filter বানান; user JSON query হিসেবে parse নয়।"],
  ["CS-105", "injection", "HIGH", "CWE-1336", OA03,
    "Template injection: tainted template source compiled/rendered (Scriban/RazorEngine/Fluid)",
    "Template injection: tainted template source compile/render",
    "Templates must be developer-controlled; pass user data only as model values with auto-encoding.",
    "Template developer-এর নিয়ন্ত্রণে রাখুন; user data শুধু model মান হিসেবে দিন।"],
  ["CS-106", "injection", "HIGH", "CWE-917", OA03,
    "Expression injection: tainted string parsed as Dynamic LINQ / NCalc expression",
    "Expression injection: tainted string Dynamic LINQ/NCalc expression হিসেবে parse",
    "Allowlist property/operator names; never parse user strings as query expressions.",
    "Property/operator নাম allowlist করুন; user string expression হিসেবে parse নয়।"],
  ["CS-107", "web", "MEDIUM", "CWE-113", OA03,
    "Header injection: tainted value written to a response header",
    "Header injection: response header-এ tainted মান",
    "Validate header values against an allowlist and reject CR/LF.",
    "Header মান allowlist যাচাই করুন, CR/LF বাতিল করুন।"],
  ["CS-108", "data-protection", "MEDIUM", "CWE-117", OA09,
    "Log forging: tainted value concatenated into a log message",
    "Log forging: log message-এ tainted মান জোড়া দেওয়া",
    "Use structured logging placeholders ({Name}) so values are encoded as data, not message text.",
    "Structured logging placeholder ({Name}) ব্যবহার করুন যাতে মান data হিসেবে encode হয়।"],
  ["CS-109", "web", "HIGH", "CWE-918", OA10,
    "SSRF: tainted URL requested by HttpClient/WebClient",
    "SSRF: HttpClient/WebClient tainted URL-এ request করে",
    "Allowlist hosts/schemes, block private IPs, limit redirects before requesting a user URL.",
    "User URL-এর আগে host/scheme allowlist, private IP block, redirect সীমা রাখুন।"],
  ["CS-110", "web", "MEDIUM", "CWE-601", OA01,
    "Open redirect: Redirect/Response.Redirect to a tainted URL",
    "Open redirect: tainted URL-এ Redirect",
    "Use LocalRedirect or verify Url.IsLocalUrl(url) before redirecting.",
    "LocalRedirect ব্যবহার করুন বা Url.IsLocalUrl(url) যাচাই করে redirect করুন।"],
  ["CS-111", "filesystem", "HIGH", "CWE-22", OA01,
    "Path traversal: tainted value used as a filesystem path",
    "Path traversal: tainted মান ফাইলের পথ হিসেবে ব্যবহার",
    "Path.GetFileName the input, combine under a fixed root, GetFullPath and verify the prefix.",
    "Input-এ Path.GetFileName, fixed root-এর নিচে combine, GetFullPath করে prefix যাচাই করুন।"],
  ["CS-112", "filesystem", "HIGH", "CWE-434", OA04,
    "Unsafe file upload: client file name / webroot path used when saving an upload",
    "Unsafe file upload: client file name/webroot পথে upload সংরক্ষণ",
    "Random server-side name, extension+content allowlist, store outside webroot, enforce size limits.",
    "Random server-side নাম, extension+content allowlist, webroot-এর বাইরে সংরক্ষণ, size সীমা।"],
  ["CS-113", "filesystem", "HIGH", "CWE-73", OA01,
    "Insecure file download: tainted path served via File/PhysicalFile/SendFile",
    "Insecure download: tainted পথ File/PhysicalFile দিয়ে পাঠানো",
    "Map an opaque ID to a server-side path; canonicalize and verify it stays under the download root.",
    "Opaque ID থেকে server-side পথ বের করুন; canonicalize করে download root-এর ভিতরে যাচাই করুন।"],
  ["CS-114", "serialization", "CRITICAL", "CWE-502", OA08,
    "Newtonsoft.Json TypeNameHandling All/Auto/Objects (polymorphic deserialization RCE risk)",
    "Newtonsoft.Json TypeNameHandling All/Auto/Objects (deserialization RCE ঝুঁকি)",
    "Keep TypeNameHandling.None (default); use explicit DTO types and a SerializationBinder allowlist if polymorphism is required.",
    "TypeNameHandling.None রাখুন; explicit DTO ও প্রয়োজনে binder allowlist ব্যবহার করুন।"],
  ["CS-115", "serialization", "HIGH", "CWE-502", OA08,
    "System.Text.Json deserialization into dynamic/object from tainted data",
    "Tainted data System.Text.Json দিয়ে dynamic/object-এ deserialize",
    "Deserialize into a concrete DTO with validated properties; avoid polymorphic/dynamic targets for untrusted JSON.",
    "Concrete DTO-তে deserialize করুন; অবিশ্বস্ত JSON-এ dynamic/polymorphic target নয়।"],
  ["CS-116", "serialization", "HIGH", "CWE-502", OA08,
    "XmlSerializer deserialization of tainted/untrusted data",
    "Tainted/অবিশ্বস্ত data XmlSerializer দিয়ে deserialize",
    "Prefer System.Text.Json DTOs; if XML is required, harden XmlReader (DTD prohibit) and validate the schema.",
    "System.Text.Json DTO পছন্দ করুন; XML লাগলে XmlReader harden (DTD prohibit) ও schema যাচাই।"],
  ["CS-117", "serialization", "HIGH", "CWE-502", OA08,
    "JavaScriptSerializer / SoapFormatter deserialization of untrusted data",
    "JavaScriptSerializer / SoapFormatter দিয়ে অবিশ্বস্ত data deserialize",
    "Migrate to System.Text.Json with concrete DTO types.",
    "Concrete DTO সহ System.Text.Json-এ migrate করুন।"],
  ["CS-118", "xml", "HIGH", "CWE-611", OA05,
    "XXE: DtdProcessing.Parse and/or a non-null XmlResolver enables external entities",
    "XXE: DtdProcessing.Parse / non-null XmlResolver external entity চালু করে",
    "DtdProcessing.Prohibit (or Ignore) and XmlResolver = null unless external entities are strictly required.",
    "DtdProcessing.Prohibit ও XmlResolver = null রাখুন, external entity একান্ত দরকার না হলে।"],
  ["CS-119", "cryptography", "HIGH", "CWE-327", OA02,
    "Weak/broken cipher: DES, TripleDES, RC2 or RC4",
    "দুর্বল cipher: DES, TripleDES, RC2 বা RC4",
    "Use AES-GCM (AesGcm) or ChaCha20-Poly1305 with a random nonce per message.",
    "AES-GCM (AesGcm) বা ChaCha20-Poly1305, প্রতিটা message-এ random nonce।"],
  ["CS-120", "cryptography", "HIGH", "CWE-327", OA02,
    "ECB mode or static/hardcoded IV/salt in symmetric encryption",
    "Symmetric encryption-এ ECB mode বা static/hardcoded IV/salt",
    "Use an AEAD mode (AES-GCM) with a fresh random nonce/IV per message; never reuse a static IV.",
    "AEAD mode (AES-GCM) ও প্রতিবার নতুন random nonce/IV; static IV পুনঃব্যবহার নয়।"],
  ["CS-121", "cryptography", "MEDIUM", "CWE-338", OA02,
    "System.Random used for a token/OTP/password/code value",
    "Token/OTP/password/code মানে System.Random",
    "Use RandomNumberGenerator.GetBytes/GetInt32 for security values.",
    "Security মানে RandomNumberGenerator.GetBytes/GetInt32 ব্যবহার করুন।"],
  ["CS-122", "cryptography", "HIGH", "CWE-916", OA02,
    "Weak password hashing: fast hash (MD5/SHA-256) applied to a password",
    "দুর্বল password hashing: password-এ fast hash (MD5/SHA-256)",
    "Use PBKDF2 (Rfc2898DeriveBytes.Pbkdf2), Argon2id, bcrypt or ASP.NET Core PasswordHasher with a unique salt.",
    "PBKDF2/Argon2id/bcrypt বা PasswordHasher, unique salt সহ ব্যবহার করুন।"],
  ["CS-123", "cryptography", "HIGH", "CWE-295", OA02,
    "TLS validation callback accepts every certificate (DangerousAcceptAny / always-true)",
    "TLS callback সব certificate গ্রহণ করে (DangerousAcceptAny/always-true)",
    "Remove the permissive callback; trust the private CA or pin the certificate thumbprint.",
    "Permissive callback সরান; private CA trust বা certificate pin করুন।"],
  ["CS-124", "cryptography", "HIGH", "CWE-347", OA02,
    "Signature verification result ignored",
    "Signature verification-এর ফল উপেক্ষা করা হয়েছে",
    "Check the verify result and reject on failure; never proceed on an ignored verification.",
    "Verify ফল যাচাই করে ব্যর্থতায় বাতিল করুন।"],
  ["CS-125", "cryptography", "HIGH", "CWE-798", OA02,
    "Hardcoded cryptographic key/IV bytes in source (value redacted)",
    "Source-এ hardcoded cryptographic key/IV (মান লুকানো)",
    "Load keys from a secret manager/KMS; generate IVs randomly per message.",
    "Key secret manager/KMS থেকে load করুন; IV প্রতিবার random বানান।"],
  ["CS-126", "process", "HIGH", "CWE-470", OA08,
    "Unsafe reflection: tainted assembly/type name loaded or instantiated",
    "Unsafe reflection: tainted assembly/type নাম load/instantiate",
    "Allowlist type/assembly names; never load code named by user input.",
    "Type/assembly নাম allowlist করুন; user input-এর নামে code load নয়।"],
  ["CS-127", "process", "CRITICAL", "CWE-94", OA03,
    "Dynamic code compilation/evaluation of tainted source (CSharpScript/CodeDom)",
    "Tainted source dynamic compile/evaluate (CSharpScript/CodeDom)",
    "Remove runtime compilation of user input; use a safe expression/rule engine with an allowlist.",
    "User input runtime compile বাদ দিন; allowlist সহ নিরাপদ rule engine ব্যবহার করুন।"],
  ["CS-128", "filesystem", "MEDIUM", "CWE-377", OA05,
    "Insecure temporary file: Path.GetTempFileName (predictable name, race)",
    "Insecure temp file: Path.GetTempFileName (অনুমানযোগ্য নাম, race)",
    "Use Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()) and create with FileMode.CreateNew.",
    "Path.GetRandomFileName() দিয়ে নাম বানিয়ে FileMode.CreateNew-এ তৈরি করুন।"],
  ["CS-129", "process", "HIGH", "CWE-78", OA03,
    "Shell execution: UseShellExecute=true or cmd/powershell with dynamic arguments",
    "Shell execution: UseShellExecute=true বা dynamic argument সহ cmd/powershell",
    "UseShellExecute=false with a fixed program and ArgumentList entries.",
    "UseShellExecute=false, fixed program ও ArgumentList ব্যবহার করুন।"],
  ["CS-130", "data-protection", "MEDIUM", "CWE-209", OA05,
    "Sensitive error detail (exception message/stack) returned to the client",
    "Client-কে exception message/stack-এর মতো সংবেদনশীল error detail",
    "Return a generic error to clients; log details server-side with a correlation ID.",
    "Client-কে generic error দিন; detail server-side log-এ correlation ID সহ রাখুন।"],
  ["CS-131", "web", "MEDIUM", "CWE-400", OA04,
    "Resource exhaustion: unbounded read/allocation from request/upload data",
    "Resource exhaustion: request/upload data থেকে সীমাহীন read/allocation",
    "Enforce size limits (RequestSizeLimit, stream copy with a cap, file.Length check) before reading.",
    "পড়ার আগে size সীমা রাখুন (RequestSizeLimit, cap সহ copy, file.Length যাচাই)।"],
  ["CS-132", "authentication", "MEDIUM", "CWE-390", OA07,
    "Empty catch block around authentication/security verification",
    "Authentication/security verification-এর চারপাশে খালি catch block",
    "Log and fail closed on verification errors; never swallow authentication exceptions silently.",
    "Verification error log করে fail-closed করুন; authentication exception চুপচাপ গিলবেন না।"],
  ["CS-133", "data-protection", "HIGH", "CWE-798", OA07,
    "Hardcoded credentials in a connection string literal (value redacted)",
    "Connection string literal-এ hardcoded credential (মান লুকানো)",
    "Move connection strings to configuration/secret storage; use integrated/managed identity where possible.",
    "Connection string configuration/secret storage-এ রাখুন; সম্ভব হলে managed identity।"],
  ["CS-134", "authentication", "HIGH", "CWE-798", OA07,
    "JWT symmetric signing key hardcoded or too short (value redacted)",
    "JWT symmetric signing key hardcoded বা খুব ছোট (মান লুকানো)",
    "Use a >=256-bit key from secret storage, or asymmetric signing (RS256/ES256) with key rotation.",
    "Secret storage থেকে >=256-bit key, বা asymmetric signing (RS256/ES256) ও rotation।"],
  ["CS-135", "authentication", "CRITICAL", "CWE-347", OA07,
    "JWT validation weakened: issuer/audience/lifetime/signature validation disabled or alg=none",
    "JWT validation দুর্বল: issuer/audience/lifetime/signature যাচাই বন্ধ বা alg=none",
    "Validate issuer, audience, lifetime and signing key; pin ValidAlgorithms to the expected algorithm.",
    "Issuer, audience, lifetime, signing key যাচাই করুন; ValidAlgorithms নির্দিষ্ট রাখুন।"],
  ["CS-136", "authentication", "MEDIUM", "CWE-1004", OA05,
    "Cookie flags weakened: HttpOnly=false, Secure=false, or SameSite=None without Secure",
    "Cookie flag দুর্বল: HttpOnly=false, Secure=false, বা Secure ছাড়া SameSite=None",
    "HttpOnly=true, Secure=true (SecurePolicy.Always), SameSite=Lax/Strict unless cross-site is required with Secure.",
    "HttpOnly=true, Secure=true, SameSite=Lax/Strict; cross-site লাগলে Secure সহ।"],
  ["CS-137", "authentication", "MEDIUM", "CWE-613", OA07,
    "Insecure session configuration: very long idle timeout or non-secure session cookie",
    "Insecure session config: খুব লম্বা idle timeout বা non-secure session cookie",
    "Short idle timeout for sensitive apps; session cookie HttpOnly + Secure + SameSite.",
    "সংবেদনশীল app-এ ছোট idle timeout; session cookie HttpOnly+Secure+SameSite।"],
  ["CS-138", "authorization", "HIGH", "CWE-862", OA01,
    "Improper role/identity check: role from user input or hardcoded admin identity comparison",
    "ভুল role/identity check: user input থেকে role বা hardcoded admin তুলনা",
    "Authorize against server-side claims/policies ([Authorize(Policy=...)]); never trust a client-supplied role.",
    "Server-side claim/policy দিয়ে authorize করুন; client-এর দেওয়া role বিশ্বাস নয়।"],
  ["CS-139", "authentication", "HIGH", "CWE-798", OA07,
    "Plaintext password comparison (== / Equals) instead of hash verification",
    "Hash verification-এর বদলে plaintext password তুলনা (== / Equals)",
    "Store a PBKDF2/Argon2 hash and verify with PasswordHasher/FixedTimeEquals on hashes.",
    "PBKDF2/Argon2 hash সংরক্ষণ করে PasswordHasher দিয়ে verify করুন।"],
  ["CS-140", "data-protection", "HIGH", "CWE-532", OA09,
    "Secret (password/token/key) written to logs",
    "Secret (password/token/key) log-এ লেখা হয়েছে",
    "Never log secrets; log an opaque ID and redact sensitive properties.",
    "Secret কখনো log নয়; opaque ID log করুন, সংবেদনশীল property redact করুন।"],
];
const CSHARP_RULE_ROWS_2: CsRuleRow[] = [
  ["ASP-201", "authorization", "MEDIUM", "CWE-862", OA01,
    "Controller action without effective authorization (no [Authorize], no global fallback policy) — manual review",
    "Effective authorization ছাড়া controller action ([Authorize] নেই, global fallback নেই) — manual review",
    "Add [Authorize] (or a policy) to the controller/action, or configure a global FallbackPolicy; mark truly public endpoints [AllowAnonymous] explicitly.",
    "Controller/action-এ [Authorize]/policy দিন বা global FallbackPolicy রাখুন; সত্যিকারের public endpoint-এ [AllowAnonymous] স্পষ্ট করুন।"],
  ["ASP-202", "authorization", "HIGH", "CWE-862", OA01,
    "[AllowAnonymous] on a sensitive-looking action (admin/delete/manage) — manual review",
    "সংবেদনশীল action-এ (admin/delete/manage) [AllowAnonymous] — manual review",
    "Remove AllowAnonymous from sensitive actions and require an authorization policy.",
    "সংবেদনশীল action থেকে AllowAnonymous সরিয়ে authorization policy বাধ্যতামূলক করুন।"],
  ["ASP-203", "aspnet", "HIGH", "CWE-942", OA05,
    "CORS AllowAnyOrigin combined with AllowCredentials (any site can call with credentials)",
    "CORS AllowAnyOrigin + AllowCredentials (যেকোনো site credential সহ ডাকতে পারে)",
    "Use WithOrigins(specific origins) when credentials are allowed; never combine any-origin with credentials.",
    "Credential থাকলে WithOrigins(নির্দিষ্ট origin); any-origin + credentials কখনো নয়।"],
  ["ASP-204", "aspnet", "MEDIUM", "CWE-942", OA05,
    "CORS AllowAnyOrigin (any website can read responses) — manual review",
    "CORS AllowAnyOrigin (যেকোনো website response পড়তে পারে) — manual review",
    "Restrict to WithOrigins(known origins) unless the API is intentionally public and credential-free.",
    "WithOrigins(পরিচিত origin) সীমাবদ্ধ করুন, API ইচ্ছাকৃতভাবে public না হলে।"],
  ["ASP-205", "web", "HIGH", "CWE-352", OA01,
    "CSRF weakness: IgnoreAntiforgeryToken, or cookie-auth POST action without antiforgery validation",
    "CSRF দুর্বলতা: IgnoreAntiforgeryToken, বা antiforgery ছাড়া cookie-auth POST action",
    "Keep antiforgery validation on state-changing cookie-authenticated requests (AutoValidateAntiforgeryTokenAttribute).",
    "Cookie-auth state-changing request-এ antiforgery validation চালু রাখুন।"],
  ["ASP-206", "aspnet", "HIGH", "CWE-862", OA05,
    "Middleware ordering: UseAuthorization before UseAuthentication (or authentication middleware missing)",
    "Middleware ক্রম ভুল: UseAuthentication-এর আগে UseAuthorization",
    "Order: UseRouting -> UseAuthentication -> UseAuthorization -> endpoints.",
    "ক্রম: UseRouting -> UseAuthentication -> UseAuthorization -> endpoints।"],
  ["ASP-207", "aspnet", "MEDIUM", "CWE-319", OA02,
    "ASP.NET Core app without HTTPS redirection/HSTS middleware — observation",
    "HTTPS redirection/HSTS middleware ছাড়া ASP.NET Core app — observation",
    "app.UseHttpsRedirection() and app.UseHsts() in production (behind a TLS-terminating proxy, configure forwarded headers).",
    "Production-এ UseHttpsRedirection() ও UseHsts() (proxy থাকলে forwarded headers)।"],
  ["ASP-208", "aspnet", "LOW", "CWE-693", OA05,
    "No security-headers middleware visible (X-Content-Type-Options, frame protection) — observation",
    "Security-headers middleware দেখা যাচ্ছে না — observation",
    "Add security headers middleware (X-Content-Type-Options: nosniff, frame-ancestors/X-Frame-Options, Referrer-Policy).",
    "Security headers middleware যোগ করুন (nosniff, frame protection, Referrer-Policy)।"],
  ["ASP-209", "authentication", "MEDIUM", "CWE-307", OA07,
    "Authentication endpoint without rate limiting — observation (credential stuffing)",
    "Rate limiting ছাড়া authentication endpoint — observation",
    "AddRateLimiter and RequireRateLimiting on login/token endpoints; add lockout/backoff in Identity.",
    "Login/token endpoint-এ AddRateLimiter + RequireRateLimiting; Identity-তে lockout।"],
  ["ASP-210", "aspnet", "MEDIUM", "CWE-400", OA04,
    "Request size limit disabled/unbounded (DisableRequestSizeLimit / MaxRequestBodySize null or MaxValue)",
    "Request size limit বন্ধ/সীমাহীন (DisableRequestSizeLimit / MaxRequestBodySize)",
    "Set a finite MaxRequestBodySize / RequestSizeLimit appropriate to the endpoint.",
    "Endpoint অনুযায়ী নির্দিষ্ট MaxRequestBodySize / RequestSizeLimit রাখুন।"],
  ["ASP-211", "authorization", "HIGH", "CWE-862", OA01,
    "Sensitive Minimal API route (admin/manage) without RequireAuthorization — manual review",
    "RequireAuthorization ছাড়া সংবেদনশীল Minimal API route (admin/manage) — manual review",
    "Chain .RequireAuthorization(policy) on sensitive endpoints or groups.",
    "সংবেদনশীল endpoint/group-এ .RequireAuthorization(policy) যোগ করুন।"],
  ["ASP-212", "authentication", "HIGH", "CWE-295", OA07,
    "OpenID Connect RequireHttpsMetadata=false (discovery over plain HTTP)",
    "OpenID Connect RequireHttpsMetadata=false (plain HTTP-তে discovery)",
    "Keep RequireHttpsMetadata=true outside local development; use an https Authority.",
    "Local dev-এর বাইরে RequireHttpsMetadata=true ও https Authority রাখুন।"],
  ["ASP-213", "authentication", "MEDIUM", "CWE-613", OA07,
    "Cookie authentication with a very long ExpireTimeSpan (>30 days) — observation",
    "খুব লম্বা ExpireTimeSpan (>30 দিন) সহ cookie authentication — observation",
    "Shorten ExpireTimeSpan and rely on sliding expiration + re-authentication for sensitive actions.",
    "ExpireTimeSpan কমান; sliding expiration ও সংবেদনশীল কাজে re-authentication।"],
  ["ASP-214", "authentication", "HIGH", "CWE-319", OA07,
    "JWT bearer Authority over http:// or RequireHttpsMetadata=false",
    "JWT bearer Authority http:// বা RequireHttpsMetadata=false",
    "Use an https Authority and keep RequireHttpsMetadata=true so signing keys are fetched over TLS.",
    "https Authority ও RequireHttpsMetadata=true রাখুন যাতে signing key TLS-এ আসে।"],
  ["EF-301", "ef", "HIGH", "CWE-89", OA03,
    "EF Core FromSqlRaw with interpolated/concatenated dynamic SQL",
    "Interpolated/concatenated dynamic SQL সহ EF Core FromSqlRaw",
    "Use FromSqlInterpolated (parameterized) or FromSqlRaw with SqlParameter placeholders.",
    "FromSqlInterpolated (parameterized) বা placeholder সহ FromSqlRaw ব্যবহার করুন।"],
  ["EF-302", "ef", "HIGH", "CWE-89", OA03,
    "EF Core ExecuteSqlRaw with interpolated/concatenated dynamic SQL",
    "Interpolated/concatenated dynamic SQL সহ ExecuteSqlRaw",
    "Use ExecuteSqlInterpolated or parameters; never format values into raw SQL.",
    "ExecuteSqlInterpolated বা parameter ব্যবহার করুন; raw SQL-এ মান format নয়।"],
  ["EF-303", "ef", "HIGH", "CWE-89", OA03,
    "ADO.NET dynamic SQL via SqlDataAdapter / CommandText append with dynamic values",
    "SqlDataAdapter / CommandText append-এ dynamic SQL",
    "Constant command text + SqlParameter for every value.",
    "Constant command text + প্রতিটা মানে SqlParameter।"],
  ["EF-304", "ef", "HIGH", "CWE-89", OA03,
    "Dapper Query/Execute with interpolated/concatenated SQL",
    "Interpolated/concatenated SQL সহ Dapper Query/Execute",
    "Pass values as Dapper parameters (anonymous object), keep SQL constant.",
    "মান Dapper parameter (anonymous object) হিসেবে দিন, SQL constant রাখুন।"],
  ["EF-305", "ef", "HIGH", "CWE-798", OA07,
    "Database connection string with embedded password in code (value redacted)",
    "Code-এ password সহ database connection string (মান লুকানো)",
    "Connection strings belong in configuration/secret storage; prefer managed/integrated identity.",
    "Connection string configuration/secret storage-এ; managed/integrated identity পছন্দ করুন।"],
  ["EF-306", "ef", "MEDIUM", "CWE-532", OA09,
    "EF Core EnableSensitiveDataLogging enabled without a development-environment guard",
    "Development guard ছাড়া EF Core EnableSensitiveDataLogging চালু",
    "Enable sensitive data logging only when builder.Environment.IsDevelopment().",
    "শুধু IsDevelopment() হলে sensitive data logging চালু করুন।"],
  ["EF-307", "ef", "HIGH", "CWE-89", OA03,
    "Stored-procedure command text built from dynamic values",
    "Dynamic মান দিয়ে stored-procedure command text তৈরি",
    "Constant procedure name + SqlParameter (CommandType.StoredProcedure) for arguments.",
    "Constant procedure নাম + argument-এর জন্য SqlParameter।"],
  ["EF-308", "ef", "HIGH", "CWE-89", OA03,
    "Legacy EF raw SQL (ExecuteSqlCommand/FromSql/SqlQuery) with dynamic SQL",
    "Dynamic SQL সহ legacy EF raw SQL (ExecuteSqlCommand/FromSql)",
    "Migrate to parameterized FromSqlInterpolated/ExecuteSqlInterpolated or parameters.",
    "Parameterized FromSqlInterpolated/ExecuteSqlInterpolated-এ migrate করুন।"],
  ["EF-309", "ef", "MEDIUM", "CWE-295", OA02,
    "Connection string trusts any server certificate / disables encryption (TrustServerCertificate/Encrypt=false)",
    "Connection string যেকোনো server certificate বিশ্বাস করে / encryption বন্ধ",
    "Encrypt=True with a valid server certificate; TrustServerCertificate only for local dev with a pinned cert.",
    "Encrypt=True ও বৈধ server certificate; TrustServerCertificate শুধু local dev-এ।"],
  ["NUGET-401", "dependency", "MEDIUM", "CWE-1104", OA06,
    "NuGet floating version (*, 1.*, x) — build is not reproducible",
    "NuGet floating version (*, 1.*, x) — build reproducible নয়",
    "Pin an exact version and commit packages.lock.json (RestorePackagesWithLockFile).",
    "Exact version pin করুন ও packages.lock.json commit করুন।"],
  ["NUGET-402", "dependency", "HIGH", "CWE-494", OA08,
    "NuGet package source over plain http:// (package tampering)",
    "Plain http:// NuGet package source (package tampering)",
    "Use https package sources only; enable signature validation.",
    "শুধু https package source; signature validation চালু করুন।"],
  ["NUGET-403", "dependency", "MEDIUM", "CWE-1357", OA08,
    "Custom/unknown NuGet feed source — provenance observation",
    "Custom/অজানা NuGet feed source — provenance observation",
    "Verify feed ownership; add package source mapping so internal packages cannot come from public feeds.",
    "Feed মালিকানা যাচাই করুন; package source mapping যোগ করুন।"],
  ["NUGET-404", "dependency", "HIGH", "CWE-427", OA08,
    "Public + private NuGet feeds without package source mapping (dependency confusion)",
    "Package source mapping ছাড়া public + private feed (dependency confusion)",
    "Add <packageSourceMapping> pinning internal package patterns to the private feed.",
    "Internal package pattern private feed-এ pin করে <packageSourceMapping> যোগ করুন।"],
  ["NUGET-405", "dependency", "MEDIUM", "CWE-1104", OA06,
    "packages.lock.json inconsistency (declared package missing or version mismatch in lock)",
    "packages.lock.json অসঙ্গতি (declared package lock-এ নেই বা version মেলে না)",
    "Restore in a trusted environment to regenerate the lock file and commit it.",
    "Trusted environment-এ restore করে lock file regenerate ও commit করুন।"],
  ["NUGET-406", "dependency", "HIGH", "CWE-1395", OA06,
    "NuGet package matches an imported OSV/NVD/GitHub Advisory entry",
    "NuGet package আমদানি করা OSV/NVD/GitHub Advisory-র সঙ্গে মেলে",
    "Upgrade to the fixed version from the advisory; verify advisory source and freshness.",
    "Advisory-র fixed version-এ upgrade করুন; উৎস ও freshness যাচাই করুন।"],
  ["NUGET-407", "dependency", "LOW", "CWE-1104", OA06,
    "Legacy packages.config (no lock file / transitive restore guarantees) — observation",
    "Legacy packages.config (lock file নেই) — observation",
    "Migrate to PackageReference with central package management and a lock file.",
    "PackageReference + central package management + lock file-এ migrate করুন।"],
  ["NUGET-408", "dependency", "MEDIUM", "CWE-1104", OA06,
    "Central package management floating version (Directory.Packages.props / VersionOverride)",
    "Central package management-এ floating version",
    "Pin exact versions in Directory.Packages.props; avoid VersionOverride floating ranges.",
    "Directory.Packages.props-এ exact version pin করুন।"],
  ["NUGET-409", "dependency", "HIGH", "CWE-798", OA07,
    "NuGet.config contains clear-text feed credentials (value redacted)",
    "NuGet.config-এ clear-text feed credential (মান লুকানো)",
    "Use environment-variable credentials / credential providers; rotate the exposed password.",
    "Environment-variable credential/credential provider ব্যবহার করুন; password rotate করুন।"],
  ["NUGET-410", "dependency", "HIGH", "CWE-494", OA08,
    "RestoreSources / RestoreAdditionalProjectSources over plain http:// in project file",
    "Project file-এ plain http:// RestoreSources",
    "Restore only from https sources declared in a reviewed NuGet.config.",
    "Review করা NuGet.config-এর https source থেকেই restore করুন।"],
  ["NUGET-411", "dependency", "MEDIUM", "CWE-1104", OA06,
    "NuGet open version range / missing version (unpinned dependency)",
    "NuGet open version range / version নেই (unpinned dependency)",
    "Pin an exact version (central package management) and commit the lock file.",
    "Exact version pin করুন (central package management) ও lock file commit করুন।"],
  ["NUGET-412", "dependency", "MEDIUM", "CWE-1357", OA08,
    "Custom MSBuild target in Directory.Build.targets/props (build-time code execution surface — never executed here)",
    "Directory.Build.targets/props-এ custom MSBuild target (build-time code — এখানে কখনো execute নয়)",
    "Review custom targets like code: they run on every build machine with developer privileges.",
    "Custom target code-এর মতো review করুন: প্রতিটা build machine-এ developer privilege-এ চলে।"],
  ["NUGET-413", "dependency", "LOW", "CWE-1104", OA06,
    "Outdated NuGet package according to imported metadata (newer version available)",
    "আমদানি করা metadata অনুযায়ী পুরনো NuGet package",
    "Plan an upgrade and re-test; outdated status comes only from imported metadata, never guessed.",
    "Upgrade পরিকল্পনা করে re-test করুন; outdated শুধু imported metadata থেকে।"],
  ["CFG-501", "configuration", "HIGH", "CWE-798", OA07,
    "Secret value in appsettings configuration (value redacted)",
    "appsettings configuration-এ secret মান (লুকানো)",
    "Move secrets to user-secrets/environment/Key Vault; appsettings keeps only non-secret settings.",
    "Secret user-secrets/environment/Key Vault-এ রাখুন; appsettings-এ শুধু non-secret।"],
  ["CFG-502", "configuration", "HIGH", "CWE-798", OA07,
    "Connection string with embedded password in configuration (value redacted)",
    "Configuration-এ password সহ connection string (মান লুকানো)",
    "Inject connection strings from secret storage or use managed identity without passwords.",
    "Secret storage থেকে connection string দিন বা password ছাড়া managed identity।"],
  ["CFG-503", "configuration", "MEDIUM", "CWE-209", OA05,
    "DetailedErrors enabled outside a Development settings file",
    "Development settings-এর বাইরে DetailedErrors চালু",
    "Detailed errors only in appsettings.Development.json; generic errors in production.",
    "Detailed error শুধু appsettings.Development.json-এ; production-এ generic।"],
  ["CFG-504", "configuration", "HIGH", "CWE-489", OA05,
    "web.config compilation debug=\"true\" (debug build in production configuration)",
    "web.config-এ compilation debug=\"true\"",
    "Set debug=\"false\" for production; debug builds leak detail and skip optimizations/timeouts.",
    "Production-এ debug=\"false\" রাখুন।"],
  ["CFG-505", "configuration", "MEDIUM", "CWE-209", OA05,
    "web.config customErrors mode=\"Off\" and/or trace enabled (error detail exposure)",
    "web.config customErrors mode=\"Off\" / trace চালু (error detail প্রকাশ)",
    "customErrors mode=\"On\"/\"RemoteOnly\" and trace enabled=\"false\" in production.",
    "Production-এ customErrors On/RemoteOnly ও trace বন্ধ রাখুন।"],
  ["CFG-506", "configuration", "LOW", "CWE-532", OA09,
    "Excessive logging level (Trace/Debug) in non-Development appsettings — observation",
    "Non-Development appsettings-এ অতিরিক্ত logging level (Trace/Debug) — observation",
    "Default log level Information/Warning in production; Debug only in Development settings.",
    "Production-এ Information/Warning; Debug শুধু Development settings-এ।"],
  ["CFG-507", "configuration", "MEDIUM", "CWE-942", OA05,
    "Wildcard host/CORS origin (*) in configuration",
    "Configuration-এ wildcard host/CORS origin (*)",
    "List explicit AllowedHosts and CORS origins for the deployment.",
    "Deployment-এর জন্য নির্দিষ্ট AllowedHosts ও CORS origin তালিকা করুন।"],
  ["CFG-508", "configuration", "LOW", "CWE-319", OA02,
    "launchSettings profile serves plain http:// — development-only observation",
    "launchSettings profile plain http:// — শুধু development observation",
    "Prefer https profiles locally so secure-cookie/HSTS behavior matches production; never deploy launchSettings.",
    "Local-এ https profile পছন্দ করুন; launchSettings কখনো deploy নয়।"],
  ["CFG-509", "configuration", "HIGH", "CWE-798", OA07,
    "Weak/short signing key in configuration (<32 characters, value redacted)",
    "Configuration-এ দুর্বল/ছোট signing key (<32 অক্ষর, মান লুকানো)",
    "Use a >=256-bit random signing key from secret storage with rotation.",
    "Secret storage থেকে >=256-bit random signing key ও rotation।"],
  ["CFG-510", "configuration", "HIGH", "CWE-295", OA02,
    "Certificate validation disabled in configuration",
    "Configuration-এ certificate validation বন্ধ",
    "Remove the disable flag; trust the private CA properly in every environment.",
    "Disable flag সরান; সব environment-এ private CA সঠিকভাবে trust করুন।"],
  ["CS-601", "desktop", "MEDIUM", "CWE-862", OA01,
    "Named pipe server without PipeSecurity ACL (any local user may connect) — observation",
    "PipeSecurity ACL ছাড়া named pipe server — observation",
    "Create the pipe with a PipeSecurity ACL limited to the intended user/service identity.",
    "উদ্দিষ্ট user/service identity-তে সীমাবদ্ধ PipeSecurity ACL দিয়ে pipe বানান।"],
  ["CS-602", "desktop", "HIGH", "CWE-312", OA02,
    "Credential stored in plain text (file/settings) on desktop",
    "Desktop-এ plain text-এ credential সংরক্ষণ (file/settings)",
    "Use DPAPI (ProtectedData, CurrentUser) or Windows Credential Manager for stored secrets.",
    "সংরক্ষিত secret-এ DPAPI (ProtectedData) বা Windows Credential Manager ব্যবহার করুন।"],
  ["CS-603", "mobile", "HIGH", "CWE-312", OA02,
    ".NET MAUI token/secret stored in Preferences instead of SecureStorage",
    ".NET MAUI token/secret SecureStorage-এর বদলে Preferences-এ",
    "Store tokens/secrets with SecureStorage.SetAsync; Preferences is plain key-value storage.",
    "Token/secret SecureStorage.SetAsync দিয়ে রাখুন; Preferences plain storage।"],
  ["CS-604", "mobile", "HIGH", "CWE-939", OA01,
    "Deep link / app-link URI used without host/path validation (MAUI/Android)",
    "Host/path যাচাই ছাড়া deep link URI ব্যবহার (MAUI/Android)",
    "Validate scheme/host/path against an allowlist before navigating or acting on deep-link data.",
    "Deep-link data-তে কাজের আগে scheme/host/path allowlist যাচাই করুন।"],
  ["CS-605", "mobile", "HIGH", "CWE-79", OA03,
    "WebView source / JavaScript evaluation with tainted data (MAUI/desktop)",
    "Tainted data দিয়ে WebView source / JavaScript evaluation",
    "Load only allowlisted https URLs; never evaluate JavaScript built from untrusted data.",
    "শুধু allowlisted https URL load করুন; অবিশ্বস্ত data দিয়ে JavaScript নয়।"],
  ["CS-606", "mobile", "HIGH", "CWE-926", OA01,
    "AndroidManifest: exported component without permission and/or cleartext traffic allowed",
    "AndroidManifest: permission ছাড়া exported component / cleartext traffic চালু",
    "android:exported=\"false\" unless required (then guard with a permission); usesCleartextTraffic=\"false\".",
    "দরকার না হলে exported=\"false\" (লাগলে permission); usesCleartextTraffic=\"false\"।"],
  ["CS-607", "desktop", "HIGH", "CWE-319", OA02,
    "WCF binding security mode None (unencrypted/unauthenticated IPC) — observation",
    "WCF binding security mode None (unencrypted IPC) — observation",
    "Use Transport/Message security with certificates for WCF endpoints.",
    "WCF endpoint-এ certificate সহ Transport/Message security ব্যবহার করুন।"],
  ["CS-608", "desktop", "MEDIUM", "CWE-359", OA04,
    "Secret copied to the clipboard (any local app can read it)",
    "Secret clipboard-এ copy (যেকোনো local app পড়তে পারে)",
    "Avoid placing secrets on the clipboard; if unavoidable, clear it promptly and warn the user.",
    "Secret clipboard-এ রাখবেন না; একান্ত লাগলে দ্রুত clear করে user-কে জানান।"],
];

function csharpRule(row: CsRuleRow): CsharpRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: csLs(bn, en),
    description: csLs(
      `${bn} — AST/data-flow প্রমাণসহ চিহ্নিত; শুধু sensitive API থাকলেই vulnerability বলা হয় না, input-এর উৎস ও validation দেখা হয়।`,
      `${en} — flagged with AST/data-flow evidence; a sensitive API alone is not reported without input-origin/validation context.`),
    remediation: csLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (parameterized " +
      "SqlCommand/FromSqlInterpolated/Dapper parameters, " +
      "LocalRedirect/Url.IsLocalUrl guard, HtmlEncoder, PBKDF2/" +
      "PasswordHasher, RandomNumberGenerator, full JWT validation, " +
      "specific CORS origins, [Authorize]/global fallback policy, " +
      "XmlReader DtdProcessing.Prohibit, Newtonsoft " +
      "TypeNameHandling.None, canonicalize + prefix path check, " +
      "random upload names outside webroot, SecureStorage, DPAPI) " +
      "are not flagged. This is a syntax-AST analyzer, not " +
      "Roslyn: no semantic model/type resolution proof, " +
      "name-based resolution within supplied files, and " +
      "authorization/configuration absence findings are " +
      "POTENTIAL/manual-review where the effective configuration " +
      "cannot be proven from the supplied files.",
    evidenceRequirement:
      "AST node + line/column + redacted source evidence; " +
      "taint findings carry source-to-sink evidence; " +
      "configuration/dependency findings cite the static file " +
      "and key/package with secret values redacted.",
    references:
      "Microsoft .NET / ASP.NET Core security documentation; " +
      "OWASP Top 10 2021 + .NET Security Cheat Sheet; CWE " +
      "database; NuGet package source mapping documentation; " +
      "OSV/NVD/GitHub Advisory data (imported intel only).",
    version: CSHARP_RULE_VERSION,
  };
}
export const CSHARP_RULES: CsharpRuleMeta[] =
  [...CSHARP_RULE_ROWS, ...CSHARP_RULE_ROWS_2].map(csharpRule);
export const CSHARP_RULE_MAP =
  new Map(CSHARP_RULES.map((r) => [r.id, r]));

/* ============================ analyzer ============================ */
export type CsharpClassification =
  "CONFIRMED" | "POTENTIAL" | "OBSERVATION";
export interface CsharpIntelEntry {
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
export interface CsharpCustomRule {
  id: string; name?: string; severity?: Severity; cwe?: string;
  pattern: string; message?: string;
}
export interface CsharpOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: CsharpCustomRule[];
  intel?: CsharpIntelEntry[];
  nugetDeps?: string[];
  suppressions?: { ruleId: string; file?: string; line?: number;
    justification: string }[];
  shouldCancel?: () => boolean;
}
export interface CsharpFileInput { filename: string; code: string }

interface ValInfo {
  tainted?: string;
  constStr?: string;
  dynamic?: boolean;
  sanitized?: boolean;
  canonical?: boolean;
  typeName?: string;
  secret?: boolean;
  uploadName?: boolean;
  exceptionDetail?: boolean;
  weakRandom?: boolean;
  numeric?: boolean;
}
type Env = Map<string, ValInfo>;
interface MethodSummary {
  name: string;
  returnsParamTaint: Set<number>;
  returnsSourceTaint: boolean;
  sinkParams: { index: number; ruleId: string; line: number;
    file: string }[];
}
const CS_SECRET_NAME =
  /pass(word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|(?<![A-Za-z])token(?![A-Za-z])|private[_-]?key|client[_-]?secret|signing[_-]?key/i;
const CS_PLACEHOLDER =
  /^(example|test|dummy|sample|changeme|placeholder|your[-_ ]|xxx+|\*+|redacted|none|null|todo|development|localhost)/i;
const CS_SQL_TEXT =
  /\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|EXEC(?:UTE)?\s+\w+|MERGE\s+INTO)\b/i;

export function csharpExprText(n: CsNode | undefined): string {
  if (!n) return "";
  switch (n.kind) {
    case "literal":
      return n.extra?.literalKind === "str"
        ? JSON.stringify(n.value ?? "") : (n.value ?? "");
    case "name": return n.name ?? "";
    case "member": return `${csharpExprText(n.children[0])}.${n.name}`;
    case "generic": return csharpExprText(n.children[0]);
    case "call":
      return `${csharpExprText(n.children[0])}(${
        n.children.slice(1).map(csharpExprText).join(", ")})`;
    case "new": return `new ${n.name}(${n.children
      .filter((c) => c.kind !== "initializer")
      .map(csharpExprText).join(", ")})`;
    case "binary": case "assign":
      return `${csharpExprText(n.children[0])} ${
        String(n.extra?.op ?? "")} ${csharpExprText(n.children[1])}`;
    case "index":
      return `${csharpExprText(n.children[0])}[${
        n.children.slice(1).map(csharpExprText).join(", ")}]`;
    case "await": return `await ${csharpExprText(n.children[0])}`;
    case "cast": return `(${String(n.extra?.type ?? "")})${
      csharpExprText(n.children[0])}`;
    case "paren": return `(${csharpExprText(n.children[0])})`;
    case "unary": return `${String(n.extra?.op ?? "")}${
      csharpExprText(n.children[0])}`;
    case "conditional":
      return `${csharpExprText(n.children[0])} ? ${
        csharpExprText(n.children[1])} : ${
        csharpExprText(n.children[2])}`;
    case "lambda": return "(...) => ...";
    default:
      return n.children.map(csharpExprText).filter(Boolean).join(" ");
  }
}
function csRootName(n: CsNode | undefined): string {
  let cur = n;
  while (cur) {
    if (cur.kind === "name") return cur.name ?? "";
    if (cur.kind === "member" || cur.kind === "generic" ||
        cur.kind === "index" || cur.kind === "call" ||
        cur.kind === "await" || cur.kind === "paren" ||
        cur.kind === "cast" || cur.kind === "unary") {
      cur = cur.children[0];
      continue;
    }
    return "";
  }
  return "";
}
function csLastSegment(type: string): string {
  return (type.split(".").pop() ?? type).replace(/<.*>$/, "")
    .replace(/[?[\]*]+$/, "");
}
function csAttrs(n: CsNode): CsAttr[] {
  return (n.extra?.attrs as CsAttr[] | undefined) ?? [];
}
function csAttrNames(n: CsNode): string[] {
  return csAttrs(n).map((a) => a.name.replace(/Attribute$/, ""));
}
function csModifiers(n: CsNode): string[] {
  return (n.extra?.modifiers as string[] | undefined) ?? [];
}
function csParams(n: CsNode): CsParam[] {
  return (n.extra?.params as CsParam[] | undefined) ?? [];
}

interface CsMethodCtx {
  unit: CsUnit;
  method: CsNode;
  typeNode: CsNode | null;
  returnVals: ValInfo[];
  corsAnyOrigin: CsNode | null;
  corsCredentials: boolean;
  shellExecuteTrue: CsNode | null;
  dynamicProcessArgs: boolean;
  uploadSizeChecked: boolean;
  callStack: string[];
  conditionStack: string[];
  inCatch: boolean;
  summaryMode: boolean;
  dynamicCommandText: boolean;
  storedProcedureNode: CsNode | null;
  suppressSqlInterp: boolean;
}

class CsharpAnalyzer {
  specs: FindingSpec[] = [];
  summaries = new Map<string, MethodSummary>();
  callSequence: { name: string; node: CsNode; unit: CsUnit;
    route?: string }[] = [];
  authorizedMapNodes = new Set<CsNode>();
  rateLimitedMapNodes = new Set<CsNode>();
  globalFallbackAuth = false;
  globalAntiforgery = false;
  hasRateLimiter = false;
  readonly units: CsUnit[];
  readonly options: CsharpOptions;
  readonly frameworks: string[];
  constructor(
    units: CsUnit[], options: CsharpOptions, frameworks: string[],
  ) {
    this.units = units;
    this.options = options;
    this.frameworks = frameworks;
    const allCode = units.map((u) => u.code).join("\n");
    this.globalFallbackAuth =
      /FallbackPolicy/.test(allCode) &&
      /RequireAuthenticatedUser|AuthorizeFilter/.test(allCode) ||
      /AuthorizeFilter\s*\(/.test(allCode);
    this.globalAntiforgery =
      /AutoValidateAntiforgeryToken/.test(allCode);
    this.hasRateLimiter = /AddRateLimiter/.test(allCode);
  }
  hasFramework(name: string): boolean {
    return this.frameworks.includes(name);
  }
  emit(
    ruleId: string, unit: CsUnit, node: CsNode, note: string,
    classification: CsharpClassification = "POTENTIAL",
    confidence?: number,
  ): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly &&
        !this.options.enabledOnly.includes(ruleId)) return;
    const meta = CSHARP_RULE_MAP.get(ruleId);
    if (!meta) return;
    // comment suppression: // safephone:suppress RULE reason
    const suppressed = unit.comments.some((c) =>
      (c.line === node.line || c.line === node.line - 1) &&
      new RegExp(`safephone:suppress\\s+${ruleId}\\b`).test(c.text)) ||
      (this.options.suppressions ?? []).some((s) =>
        s.ruleId === ruleId &&
        (!s.file || s.file === unit.filename) &&
        (s.line === undefined || s.line === node.line));
    if (suppressed) return;
    const lineText = (unit.lines[node.line - 1] ?? "").trim();
    let evidence = `${unit.filename}:${node.line} ${lineText}`;
    if (CS_SECRET_NAME.test(lineText) ||
        /connectionstring|signingkey|password|secret/i.test(note)) {
      evidence = evidence.replace(/"[^"]{4,}"/g, '"[redacted]"');
    }
    evidence = `${redact(evidence).slice(0, 320)} — ${note}`;
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: meta.severity,
      confidence: confidence ??
        (classification === "CONFIRMED" ? 90
          : classification === "POTENTIAL" ? 65 : 50),
      language: "csharp", analyzerVersion: CSHARP_ANALYZER_VERSION,
      referenceValue: unit.filename, line: node.line, column: node.col,
      evidence,
      explanation: csLs(
        `${meta.description.bn} [${classification}] ${note}`,
        `${meta.description.en} [${classification}] ${note}`),
      remediation: meta.remediation,
      verification: classification === "CONFIRMED"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }
  classificationFor(val: ValInfo): CsharpClassification {
    if (!val.tainted) return "POTENTIAL";
    return /^(HTTP|upload|environment|configuration|external|command-line|deep-link)/
      .test(val.tainted) ? "CONFIRMED" : "POTENTIAL";
  }
  emitTaint(
    ruleId: string, ctx: CsMethodCtx, node: CsNode, val: ValInfo,
    sinkDesc: string, requireTaint = true,
  ): boolean {
    if (val.sanitized) return false;
    if (val.tainted) {
      if (ctx.summaryMode) {
        const m = /^parameter (\w+)$/.exec(val.tainted);
        if (m) {
          const params = csParams(ctx.method);
          const index = params.findIndex((p) => p.name === m[1]);
          if (index >= 0) {
            const summary = this.summaries.get(ctx.method.name ?? "");
            summary?.sinkParams.push({ index, ruleId,
              line: node.line, file: ctx.unit.filename });
          }
        }
        return true;
      }
      this.emit(ruleId, ctx.unit, node,
        `source-to-sink: ${val.tainted} -> ${sinkDesc}`,
        this.classificationFor(val));
      return true;
    }
    if (!requireTaint && val.dynamic && val.constStr === undefined) {
      if (!ctx.summaryMode) {
        this.emit(ruleId, ctx.unit, node,
          `dynamic value -> ${sinkDesc} (no constant/parameter evidence)`,
          "POTENTIAL", 60);
      }
      return true;
    }
    return false;
  }

  analyze(): FindingSpec[] {
    // pass 1: interprocedural summaries (findings suppressed)
    for (const unit of this.units) {
      for (const method of unit.methods) {
        const name = method.name ?? "";
        if (!this.summaries.has(name)) {
          this.summaries.set(name, { name,
            returnsParamTaint: new Set(),
            returnsSourceTaint: false, sinkParams: [] });
        }
      }
    }
    for (const unit of this.units) {
      for (const method of unit.methods) {
        this.analyzeMethod(unit, method, true);
      }
    }
    // pass 2: real findings
    for (const unit of this.units) {
      this.analyzeTypeLevel(unit);
      for (const method of unit.methods) {
        if (this.options.shouldCancel?.()) break;
        this.analyzeMethod(unit, method, false);
      }
    }
    this.structuralChecks();
    this.customRuleChecks();
    // dedupe identical rule+location
    const seen = new Set<string>();
    return this.specs.filter((s) => {
      const key = `${s.ruleId}|${s.referenceValue}|${s.line}|${s.column}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }
  typeOfMethod(unit: CsUnit, method: CsNode): CsNode | null {
    const containing = String(method.extra?.containingType ?? "");
    return unit.types.find((t) => t.name === containing) ??
      this.units.flatMap((u) => u.types)
        .find((t) => t.name === containing) ?? null;
  }
  analyzeTypeLevel(unit: CsUnit): void {
    for (const type of unit.types) {
      for (const member of type.children) {
        if (member.kind !== "fieldDecl" &&
            member.kind !== "propertyDecl") continue;
        const memberType = String(member.extra?.type ?? "");
        const last = csLastSegment(memberType);
        if (["BinaryFormatter", "LosFormatter",
             "NetDataContractSerializer"].includes(last)) {
          this.emit("SRC-112", unit, member,
            `${last} field/property declared`, "CONFIRMED", 90);
        }
        const ctx = this.newCtx(unit, member, type, false);
        const env: Env = new Map();
        for (const child of member.children) {
          if (child.kind === "fieldInit") {
            const val = this.evalExpr(child.children[0], env, ctx);
            this.checkSecretAssignment(ctx, child,
              child.name ?? member.name ?? "", val,
              child.children[0]);
          } else if (child.kind === "accessor") {
            this.walkChildren(child, env, ctx);
          } else {
            const val = this.evalExpr(child, env, ctx);
            this.checkSecretAssignment(ctx, member,
              member.name ?? "", val, child);
          }
        }
        // property initializer expression-bodied etc. already eval'd
        if (CS_SECRET_NAME.test(member.name ?? "") &&
            member.children.length === 0 &&
            csModifiers(member).includes("const")) {
          // const without initializer cannot happen; ignore
        }
      }
      // primary-constructor / base-call arguments
      for (const child of type.children) {
        if (child.kind === "call") {
          const ctx = this.newCtx(unit, type, type, false);
          this.evalExpr(child, new Map(), ctx);
        }
      }
    }
  }
  newCtx(
    unit: CsUnit, method: CsNode, typeNode: CsNode | null,
    summaryMode: boolean,
  ): CsMethodCtx {
    return {
      unit, method, typeNode, returnVals: [],
      corsAnyOrigin: null, corsCredentials: false,
      shellExecuteTrue: null, dynamicProcessArgs: false,
      uploadSizeChecked: false, callStack: [],
      conditionStack: [], inCatch: false, summaryMode,
      dynamicCommandText: false, storedProcedureNode: null,
      suppressSqlInterp: false,
    };
  }
  analyzeMethod(
    unit: CsUnit, method: CsNode, summaryMode: boolean,
  ): void {
    const typeNode = this.typeOfMethod(unit, method);
    const ctx = this.newCtx(unit, method, typeNode, summaryMode);
    const env: Env = new Map();
    const isController = !!typeNode && this.isControllerType(typeNode);
    for (const param of csParams(method)) {
      if (!param.name) continue;
      const attrs = param.attrs.map((a) =>
        a.replace(/Attribute$/, ""));
      let tainted: string | undefined;
      if (attrs.includes("FromQuery")) tainted = "HTTP query parameter";
      else if (attrs.includes("FromBody")) tainted = "HTTP request body";
      else if (attrs.includes("FromRoute")) tainted = "HTTP route parameter";
      else if (attrs.includes("FromHeader")) tainted = "HTTP header";
      else if (attrs.includes("FromForm")) tainted = "HTTP form field";
      else if (attrs.includes("FromCookie")) tainted = "HTTP cookie";
      else if (/IFormFile/.test(param.type)) tainted = "upload file";
      else if (/HttpRequest/.test(param.type)) tainted = "HTTP request";
      else if (method.name === "Main" &&
               /string\[\]/.test(param.type)) {
        tainted = "command-line arguments";
      } else if (method.name === "OnAppLinkRequestReceived" &&
                 /Uri/.test(param.type)) {
        tainted = "deep-link URI";
      } else if (isController &&
                 csModifiers(method).includes("public")) {
        tainted = `HTTP action parameter ${param.name}`;
      } else {
        tainted = `parameter ${param.name}`;
      }
      env.set(param.name, {
        tainted, dynamic: true, typeName: param.type,
        uploadName: /IFormFile/.test(param.type),
        secret: CS_SECRET_NAME.test(param.name),
      });
    }
    for (const child of method.children) {
      this.walkStatement(child, env, ctx);
    }
    if (summaryMode) {
      const summary = this.summaries.get(method.name ?? "");
      if (summary) {
        const params = csParams(method);
        for (const val of ctx.returnVals) {
          if (!val.tainted) continue;
          const m = /^parameter (\w+)$/.exec(val.tainted);
          if (m) {
            const index = params.findIndex((p) => p.name === m[1]);
            if (index >= 0) summary.returnsParamTaint.add(index);
          } else if (!/^HTTP action parameter/.test(val.tainted)) {
            summary.returnsSourceTaint = true;
          }
        }
      }
      return;
    }
    // CORS combination within one method/lambda scope
    if (ctx.corsAnyOrigin && ctx.corsCredentials) {
      this.emit("ASP-203", unit, ctx.corsAnyOrigin,
        "AllowAnyOrigin and AllowCredentials in the same CORS policy",
        "CONFIRMED", 90);
    } else if (ctx.corsAnyOrigin) {
      this.emit("ASP-204", unit, ctx.corsAnyOrigin,
        "AllowAnyOrigin CORS policy", "POTENTIAL", 60);
    }
    if (ctx.storedProcedureNode && ctx.dynamicCommandText) {
      this.emit("EF-307", unit, ctx.storedProcedureNode,
        "stored procedure command with dynamically built command text",
        "POTENTIAL", 75);
    }
    if (ctx.shellExecuteTrue && ctx.dynamicProcessArgs) {
      this.emit("CS-129", unit, ctx.shellExecuteTrue,
        "UseShellExecute=true with dynamic process arguments",
        "POTENTIAL", 75);
    }
  }
  isControllerType(type: CsNode): boolean {
    const bases = (type.extra?.bases as string[] | undefined) ?? [];
    const attrs = csAttrNames(type);
    return bases.some((b) =>
      /ControllerBase|Controller|ApiController/.test(b)) ||
      attrs.includes("ApiController") ||
      (attrs.includes("Route") && /Controller$/.test(type.name ?? ""));
  }
  cloneEnv(env: Env): Env {
    return new Map([...env].map(([k, v]) => [k, { ...v }]));
  }
  mergeInto(env: Env, other: Env): void {
    for (const [k, v] of other) {
      const cur = env.get(k);
      if (!cur) { env.set(k, { ...v }); continue; }
      env.set(k, {
        tainted: cur.tainted ?? v.tainted,
        constStr: cur.constStr === v.constStr ? cur.constStr : undefined,
        dynamic: cur.dynamic || v.dynamic,
        sanitized: cur.sanitized && v.sanitized,
        canonical: cur.canonical && v.canonical,
        typeName: cur.typeName ?? v.typeName,
        secret: cur.secret || v.secret,
        uploadName: cur.uploadName || v.uploadName,
        exceptionDetail: cur.exceptionDetail || v.exceptionDetail,
        weakRandom: cur.weakRandom || v.weakRandom,
        numeric: cur.numeric && v.numeric,
      });
    }
  }
  guardSanitizedVars(cond: CsNode): Set<string> {
    const text = csharpExprText(cond);
    const vars = new Set<string>();
    for (const re of [
      /IsLocalUrl\((\w+)\)/g,
      /(\w+)\.StartsWith\(/g,
      /\.Contains\((\w+)\)/g,
      /IsMatch\((\w+)[,)]/g,
      /(\w+)\.EndsWith\(/g,
    ]) {
      for (const m of text.matchAll(re)) vars.add(m[1]);
    }
    // host allowlist: uri.Host == "example.com" / Host.Equals /
    // allowedHosts.Contains(uri.Host)
    const hostMatch = /(\w+)\.Host\s*(?:==|!=|\.Equals)/.exec(text) ??
      /\.Contains\((\w+)\.Host\)/.exec(text);
    if (hostMatch) vars.add(hostMatch[1]);
    return vars;
  }
  isNegated(cond: CsNode): boolean {
    // host allowlist guard: if (uri.Host != "example.com") return;
    // -> after the guard the host IS allowlisted (negated predicate)
    if (cond.kind === "binary" && cond.extra?.op === "!=" &&
        /\.Host\b/.test(csharpExprText(cond.children[0]))) {
      return true;
    }
    return cond.kind === "unary" && cond.extra?.op === "!" ||
      (cond.kind === "binary" && cond.extra?.op === "==" &&
       cond.children[1]?.value === "false");
  }
  walkChildren(n: CsNode, env: Env, ctx: CsMethodCtx): void {
    for (const child of n.children) this.walkStatement(child, env, ctx);
  }
  walkStatement(n: CsNode, env: Env, ctx: CsMethodCtx): void {
    switch (n.kind) {
      case "block": {
        for (const stmt of n.children) {
          this.walkStatement(stmt, env, ctx);
          // guard clause: if (!guard(x)) return; -> x sanitized after
          if (stmt.kind === "if" && stmt.children.length >= 2 &&
              this.isNegated(stmt.children[0])) {
            const then = stmt.children[1];
            const thenText = JSON.stringify(then);
            if (/"kind":"(return|throw)"/.test(thenText)) {
              for (const name of this.guardSanitizedVars(
                  stmt.children[0])) {
                const cur = env.get(name);
                if (cur) env.set(name, { ...cur, sanitized: true,
                  canonical: true });
              }
            }
          }
          if (stmt.kind === "if" && stmt.children.length >= 2 &&
              !this.isNegated(stmt.children[0])) {
            // if (file.Length > limit) return; -> upload size checked
            const condText = csharpExprText(stmt.children[0]);
            if (/\.Length\s*>/.test(condText)) {
              ctx.uploadSizeChecked = true;
            }
          }
        }
        return;
      }
      case "exprStmt": {
        const child = n.children[0];
        this.evalExpr(child, env, ctx);
        if (child?.kind === "call" && child.extra?.verifyCall &&
            !ctx.summaryMode) {
          this.emit("CS-124", ctx.unit, child,
            "signature verification call result discarded as a statement",
            "POTENTIAL", 85);
        }
        return;
      }
      case "exprBody": {
        const val = this.evalExpr(n.children[0], env, ctx);
        ctx.returnVals.push(val);
        return;
      }
      case "localDecl": {
        for (const child of n.children) {
          if (child.kind === "fieldInit") {
            const val = this.evalExpr(child.children[0], env, ctx);
            const name = child.name ?? "";
            if (name === "_" &&
                child.children[0]?.kind === "call" &&
                child.children[0].extra?.verifyCall &&
                !ctx.summaryMode) {
              this.emit("CS-124", ctx.unit, child,
                "signature verification result assigned to discard _",
                "POTENTIAL", 85);
            }
            const declType = String(n.extra?.type ?? "");
            env.set(name, {
              ...val,
              typeName: declType !== "var" ? declType : val.typeName,
              secret: val.secret || CS_SECRET_NAME.test(name),
            });
            this.checkSecretAssignment(ctx, child, name, val,
              child.children[0]);
            if (val.weakRandom &&
                /token|otp|password|code|secret/i.test(name)) {
              this.emit("CS-121", ctx.unit, child,
                `System.Random value assigned to '${name}'`,
                "POTENTIAL", 75);
              this.emit("SRC-113", ctx.unit, child,
                `System.Random used for security value '${name}'`,
                "POTENTIAL", 75);
            }
          } else {
            this.evalExpr(child, env, ctx);
          }
        }
        return;
      }
      case "if": {
        const cond = n.children[0];
        this.evalExpr(cond, env, ctx);
        const condText = csharpExprText(cond);
        if (/\.Length\s*(?:>|>=)/.test(condText)) {
          // size check present in this method
          ctx.uploadSizeChecked = true;
        }
        const negated = this.isNegated(cond);
        const guardVars = this.guardSanitizedVars(cond);
        const thenEnv = this.cloneEnv(env);
        if (!negated) {
          for (const name of guardVars) {
            const cur = thenEnv.get(name);
            if (cur) thenEnv.set(name, { ...cur, sanitized: true,
              canonical: true });
          }
        }
        ctx.conditionStack.push(condText);
        this.walkStatement(n.children[1], thenEnv, ctx);
        const elseEnv = this.cloneEnv(env);
        if (negated) {
          for (const name of guardVars) {
            const cur = elseEnv.get(name);
            if (cur) elseEnv.set(name, { ...cur, sanitized: true,
              canonical: true });
          }
        }
        if (n.children[2]) this.walkStatement(n.children[2], elseEnv, ctx);
        ctx.conditionStack.pop();
        this.mergeInto(env, thenEnv);
        this.mergeInto(env, elseEnv);
        return;
      }
      case "switch": {
        this.evalExpr(n.children[0], env, ctx);
        for (const child of n.children.slice(1)) {
          const branchEnv = this.cloneEnv(env);
          for (const stmt of child.children) {
            if (stmt.kind === "pattern") continue;
            this.walkStatement(stmt, branchEnv, ctx);
          }
          this.mergeInto(env, branchEnv);
        }
        return;
      }
      case "while": case "doWhile": {
        for (const child of n.children) {
          if (child.kind === "block" || child.kind === "exprStmt" ||
              child.kind === "if") {
            const loopEnv = this.cloneEnv(env);
            this.walkStatement(child, loopEnv, ctx);
            this.mergeInto(env, loopEnv);
          } else {
            this.evalExpr(child, env, ctx);
          }
        }
        return;
      }
      case "for": {
        for (const child of n.children) {
          if (child.kind === "block") {
            const loopEnv = this.cloneEnv(env);
            this.walkStatement(child, loopEnv, ctx);
            this.mergeInto(env, loopEnv);
          } else if (child.kind === "localDecl" ||
                     child.kind === "exprStmt") {
            this.walkStatement(child, env, ctx);
          } else {
            this.evalExpr(child, env, ctx);
          }
        }
        return;
      }
      case "foreach": {
        const sourceVal = this.evalExpr(n.children[0], env, ctx);
        const loopEnv = this.cloneEnv(env);
        const varName = String(n.extra?.varName ?? "");
        for (const name of varName.split(",").filter(Boolean)) {
          loopEnv.set(name, { ...sourceVal,
            typeName: String(n.extra?.varType ?? "") });
        }
        this.walkStatement(n.children[1], loopEnv, ctx);
        this.mergeInto(env, loopEnv);
        return;
      }
      case "try": {
        for (const child of n.children) {
          if (child.kind === "catch") {
            const catchEnv = this.cloneEnv(env);
            const catchVar = String(child.extra?.catchVar ?? "");
            if (catchVar) {
              catchEnv.set(catchVar, { dynamic: true,
                typeName: String(child.extra?.catchType ?? "Exception") });
            }
            const wasInCatch = ctx.inCatch;
            ctx.inCatch = true;
            for (const stmt of child.children) {
              this.walkStatement(stmt, catchEnv, ctx);
            }
            ctx.inCatch = wasInCatch;
            // empty catch around security code
            const block = child.children.find((c) => c.kind === "block");
            const tryBlock = n.children[0];
            const tryText = csharpExprText(tryBlock) +
              JSON.stringify(tryBlock).slice(0, 4000);
            const methodName = ctx.method.name ?? "";
            if (block && block.children.length === 0 &&
                (/auth|login|token|password|verify|credential/i
                  .test(methodName) ||
                 /Authenticate|Verify|Login|Token|Password|SignIn/
                  .test(tryText))) {
              if (!ctx.summaryMode) {
                this.emit("CS-132", ctx.unit, child,
                  "empty catch swallows authentication/security errors",
                  "POTENTIAL", 70);
              }
            }
            this.mergeInto(env, catchEnv);
          } else if (child.kind === "finally") {
            this.walkChildren(child, env, ctx);
          } else {
            this.walkStatement(child, env, ctx);
          }
        }
        return;
      }
      case "usingStmt": case "usingDecl": case "lock":
      case "fixed": case "label": {
        for (const child of n.children) {
          if (child.kind === "block" || child.kind === "localDecl" ||
              child.kind === "exprStmt" || child.kind === "if" ||
              child.kind === "return") {
            this.walkStatement(child, env, ctx);
          } else {
            this.evalExpr(child, env, ctx);
          }
        }
        return;
      }
      case "return": case "throw": case "yield": {
        if (n.children[0]) {
          const val = this.evalExpr(n.children[0], env, ctx);
          if (n.kind === "return") ctx.returnVals.push(val);
        }
        return;
      }
      case "methodDecl":
        // local function: analyzed as its own method entry
        return;
      case "accessor":
        this.walkChildren(n, env, ctx);
        return;
      default: {
        // generic: evaluate expression children, walk statements
        for (const child of n.children) {
          if (["block", "exprStmt", "localDecl", "if", "try",
               "switch", "foreach", "for", "while", "return"]
              .includes(child.kind)) {
            this.walkStatement(child, env, ctx);
          } else {
            this.evalExpr(child, env, ctx);
          }
        }
        return;
      }
    }
  }
  checkSecretAssignment(
    ctx: CsMethodCtx, node: CsNode, name: string, val: ValInfo,
    initNode: CsNode | undefined,
  ): void {
    if (ctx.summaryMode || !initNode) return;
    if (initNode.kind === "literal" &&
        initNode.extra?.literalKind === "str") {
      const literal = initNode.value ?? "";
      if (CS_SECRET_NAME.test(name) && literal.length >= 6 &&
          !CS_PLACEHOLDER.test(literal)) {
        this.emit("SRC-001", ctx.unit, node,
          `hardcoded secret assigned to '${name}' (value redacted)`,
          "CONFIRMED", 90);
      }
      if (/(?:password|pwd)\s*=\s*[^;\s]{3,}/i.test(literal) &&
          /(?:server|data source|host|database|initial catalog)\s*=/i
            .test(literal)) {
        this.emit("CS-133", ctx.unit, node,
          "connection string literal embeds a password (value redacted)",
          "CONFIRMED", 90);
      }
      if (/TrustServerCertificate\s*=\s*true|Encrypt\s*=\s*false/i
          .test(literal) &&
          /(?:server|data source|database)\s*=/i.test(literal)) {
        this.emit("EF-309", ctx.unit, node,
          "connection string disables certificate validation/encryption",
          "POTENTIAL", 75);
      }
    }
    void val;
  }
  evalExpr(n: CsNode | undefined, env: Env, ctx: CsMethodCtx): ValInfo {
    if (!n) return {};
    switch (n.kind) {
      case "literal": {
        const kind = String(n.extra?.literalKind ?? "");
        if (kind === "str") {
          const value = n.value ?? "";
          const holeVals = n.children.map((c) =>
            this.evalExpr(c, env, ctx));
          const tainted = holeVals.find((v) => v.tainted)?.tainted;
          if (!ctx.summaryMode &&
              (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/
                .test(value) ||
               /\bAKIA[0-9A-Z]{16}\b/.test(value) ||
               /\bgh[pousr]_[A-Za-z0-9]{20,}\b/.test(value) ||
               /\bsk-[A-Za-z0-9]{20,}\b/.test(value))) {
            this.emit("SRC-002", ctx.unit, n,
              "private/cloud key material in a string literal (redacted)",
              "CONFIRMED", 95);
          }
          const parts = n.extra?.interpParts as string[] | null;
          if (parts && holeVals.length && !ctx.suppressSqlInterp &&
              CS_SQL_TEXT.test(parts.join(" ")) &&
              holeVals.some((v) => v.dynamic || v.tainted) &&
              !ctx.summaryMode) {
            this.emit("SRC-058", ctx.unit, n,
              "interpolated SQL string with dynamic values",
              tainted ? this.classificationFor({ tainted }) : "POTENTIAL",
              80);
          }
          return {
            constStr: holeVals.length ? undefined : value,
            dynamic: holeVals.length > 0,
            tainted,
            typeName: "string",
          };
        }
        if (kind === "num") {
          return { constStr: n.value, numeric: true, typeName: "number" };
        }
        return { constStr: n.value, typeName: kind };
      }
      case "name": {
        const name = n.name ?? "";
        const known = env.get(name);
        if (known) return { ...known };
        if (name === "Request") {
          return { tainted: "HTTP request", dynamic: true,
            typeName: "HttpRequest" };
        }
        return { dynamic: true, typeName: name,
          secret: CS_SECRET_NAME.test(name) };
      }
      case "member": {
        const receiver = n.children[0];
        const recvVal = this.evalExpr(receiver, env, ctx);
        const member = n.name ?? "";
        const recvText = csharpExprText(receiver);
        // HTTP request sources
        if (/(?:^|\.)Request$/.test(recvText) &&
            ["Query", "Form", "Headers", "Cookies", "RouteValues",
             "Body", "QueryString", "Path"].includes(member)) {
          return { tainted: `HTTP request ${member.toLowerCase()}`,
            dynamic: true, typeName: member };
        }
        if (member === "FileName" &&
            (recvVal.uploadName || /IFormFile/.test(recvVal.typeName ?? "") ||
             /file|upload/i.test(recvText))) {
          return { tainted: "upload file name", dynamic: true,
            uploadName: true, typeName: "string" };
        }
        if (["Message", "StackTrace", "InnerException"].includes(member) &&
            (ctx.inCatch || /exception|ex$/i.test(recvText) ||
             /Exception/.test(recvVal.typeName ?? ""))) {
          return { dynamic: true, exceptionDetail: true,
            typeName: "string" };
        }
        if (member === "Length" || member === "Count") {
          return { dynamic: true, numeric: true, typeName: "int" };
        }
        return {
          tainted: recvVal.tainted,
          dynamic: true,
          sanitized: recvVal.sanitized,
          typeName: member,
          secret: CS_SECRET_NAME.test(member) || recvVal.secret,
          uploadName: recvVal.uploadName,
        };
      }
      case "index": {
        const recvVal = this.evalExpr(n.children[0], env, ctx);
        for (const idx of n.children.slice(1)) {
          this.evalExpr(idx, env, ctx);
        }
        const recvText = csharpExprText(n.children[0]);
        if (/Request\.(Query|Form|Headers|Cookies|RouteValues)/
            .test(recvText)) {
          return { tainted: "HTTP request value", dynamic: true };
        }
        if (/Configuration|_config|config/i.test(recvText) &&
            !/Request/.test(recvText)) {
          return { tainted: "configuration value", dynamic: true };
        }
        return { tainted: recvVal.tainted, dynamic: true,
          sanitized: recvVal.sanitized };
      }
      case "paren": case "await": case "cast": {
        const val = this.evalExpr(n.children[0], env, ctx);
        if (n.kind === "cast") {
          return { ...val,
            typeName: String(n.extra?.type ?? val.typeName) };
        }
        return val;
      }
      case "unary": {
        const val = this.evalExpr(n.children[0], env, ctx);
        if (n.extra?.op === "!") return { dynamic: true, typeName: "bool" };
        return { ...val, dynamic: true };
      }
      case "binary": {
        const op = String(n.extra?.op ?? "");
        const left = this.evalExpr(n.children[0], env, ctx);
        const right = n.children[1]?.kind === "pattern"
          ? {} : this.evalExpr(n.children[1], env, ctx);
        if (!ctx.summaryMode && op === "+") {
          const sqlSide = (left.constStr && CS_SQL_TEXT.test(left.constStr) &&
              (right.dynamic || right.tainted)) ||
            (right.constStr && CS_SQL_TEXT.test(right.constStr) &&
              (left.dynamic || left.tainted));
          if (sqlSide) {
            this.emit("SRC-058", ctx.unit, n,
              "SQL literal concatenated with a dynamic value",
              left.tainted || right.tainted
                ? this.classificationFor(
                    { tainted: left.tainted ?? right.tainted })
                : "POTENTIAL", 80);
          }
        }
        if (!ctx.summaryMode && (op === "==" || op === "!=")) {
          const leftText = csharpExprText(n.children[0]);
          const rightText = csharpExprText(n.children[1]);
          const passwordCompare =
            (/password/i.test(leftText) && right.dynamic &&
             !/hash/i.test(leftText + rightText)) ||
            (/password/i.test(rightText) && left.dynamic &&
             !/hash/i.test(leftText + rightText));
          if (passwordCompare &&
              (left.tainted || right.tainted ||
               /stored|db|user|entity|record/i.test(leftText + rightText))) {
            this.emit("CS-139", ctx.unit, n,
              "plaintext password compared with ==/!=",
              "POTENTIAL", 75);
          }
          if (/Identity\.Name|User\.Identity/.test(leftText + rightText) &&
              (left.constStr === "admin" || right.constStr === "admin" ||
               left.constStr === "administrator" ||
               right.constStr === "administrator")) {
            this.emit("CS-138", ctx.unit, n,
              "hardcoded admin identity comparison instead of a policy/role check",
              "POTENTIAL", 75);
          }
          if (/role/i.test(leftText) && right.tainted ||
              /role/i.test(rightText) && left.tainted) {
            this.emit("CS-138", ctx.unit, n,
              "role value compared against user-controlled input",
              this.classificationFor(
                { tainted: left.tainted ?? right.tainted }), 80);
          }
        }
        if (op === "is" || op === "as") {
          return { dynamic: true, typeName: "bool" };
        }
        const constStr = op === "+" &&
            left.constStr !== undefined && right.constStr !== undefined
          ? left.constStr + right.constStr : undefined;
        return {
          tainted: left.sanitized && right.sanitized
            ? undefined : (left.tainted ?? right.tainted),
          constStr,
          dynamic: constStr === undefined,
          sanitized: !!(left.sanitized && right.sanitized) ||
            (op === "+" && !!left.sanitized && right.constStr !== undefined) ||
            (op === "+" && !!right.sanitized && left.constStr !== undefined),
          secret: left.secret || right.secret,
          uploadName: left.uploadName || right.uploadName,
          exceptionDetail: left.exceptionDetail || right.exceptionDetail,
          numeric: left.numeric && right.numeric,
          typeName: left.typeName ?? right.typeName,
        };
      }
      case "conditional": {
        this.evalExpr(n.children[0], env, ctx);
        const thenVal = this.evalExpr(n.children[1], env, ctx);
        const elseVal = this.evalExpr(n.children[2], env, ctx);
        return {
          tainted: thenVal.tainted ?? elseVal.tainted,
          constStr: thenVal.constStr === elseVal.constStr
            ? thenVal.constStr : undefined,
          dynamic: true,
          sanitized: !!(thenVal.sanitized && elseVal.sanitized),
          typeName: thenVal.typeName ?? elseVal.typeName,
        };
      }
      case "assign": {
        const target = n.children[0];
        const value = this.evalExpr(n.children[1], env, ctx);
        const op = String(n.extra?.op ?? "=");
        if (target.kind === "name") {
          const name = target.name ?? "";
          const prev = env.get(name);
          const merged: ValInfo = op === "="
            ? { ...value, secret: value.secret ||
                CS_SECRET_NAME.test(name) }
            : {
              tainted: prev?.tainted ?? value.tainted,
              dynamic: true,
              sanitized: !!(prev?.sanitized && value.sanitized),
              typeName: prev?.typeName ?? value.typeName,
              secret: prev?.secret || value.secret ||
                CS_SECRET_NAME.test(name),
              uploadName: prev?.uploadName || value.uploadName,
            };
          env.set(name, merged);
          this.checkSecretAssignment(ctx, n, name, value,
            n.children[1]);
          if (value.weakRandom &&
              /token|otp|password|code|secret/i.test(name) &&
              !ctx.summaryMode) {
            this.emit("CS-121", ctx.unit, n,
              `System.Random value assigned to '${name}'`,
              "POTENTIAL", 75);
            this.emit("SRC-113", ctx.unit, n,
              `System.Random used for security value '${name}'`,
              "POTENTIAL", 75);
          }
          return merged;
        }
        if (target.kind === "member") {
          const recvVal = this.evalExpr(target.children[0], env, ctx);
          this.checkPropertyAssign(ctx, n, target, value, recvVal,
            op);
          return value;
        }
        if (target.kind === "index") {
          const recvText = target.children[0]
      ? csharpExprText(target.children[0]) : "";
          for (const idx of target.children.slice(1)) {
            this.evalExpr(idx, env, ctx);
          }
          if (/Headers/.test(recvText) && value.tainted &&
              !value.sanitized && !ctx.summaryMode) {
            this.emitTaint("CS-107", ctx, n, value,
              "response header value");
          }
          return value;
        }
        if (target.kind === "tuple") {
          for (const item of target.children) {
            if (item.kind === "name" && item.name) {
              env.set(item.name, { ...value });
            }
          }
          return value;
        }
        return value;
      }
      case "new": {
        const type = String(n.extra?.type ?? n.name ?? "");
        const last = csLastSegment(type);
        const argNodes = n.children.filter(
          (c) => c.kind !== "initializer");
        const argVals = argNodes.map((c) =>
          this.evalExpr(c, env, ctx));
        const init = n.children.find((c) => c.kind === "initializer");
        if (init) {
          const siblings = new Map<string, CsNode>();
          for (const item of init.children) {
            if (item.kind === "assign" &&
                item.children[0]?.kind === "name") {
              siblings.set(item.children[0].name ?? "",
                item.children[1]);
            }
          }
          for (const item of init.children) {
            if (item.kind === "assign" &&
                item.children[0]?.kind === "name") {
              const val = this.evalExpr(item.children[1], env, ctx);
              const target: CsNode = {
                kind: "member", name: item.children[0].name,
                line: item.line, col: item.col,
                children: [{ kind: "name", name: last,
                  line: item.line, col: item.col, children: [] }],
              };
              this.checkPropertyAssign(ctx, item, target, val,
                { typeName: type }, "=", siblings);
            } else {
              this.evalExpr(item, env, ctx);
            }
          }
        }
        if (!ctx.summaryMode) {
          this.checkNew(ctx, n, last, type, argNodes, argVals, init);
        }
        return { dynamic: true, typeName: type,
          weakRandom: last === "Random",
          tainted: argVals.find((v) => v.tainted &&
            ["string", "Uri", "StringBuilder", "StreamReader",
             "BinaryReader", "StringReader"].includes(last))?.tainted };
      }
      case "call":
        return this.evalCall(n, env, ctx);
      case "lambda": {
        const lambdaEnv = this.cloneEnv(env);
        const params = (n.extra?.params as string[] | undefined) ?? [];
        for (const p of params) {
          if (!lambdaEnv.has(p)) {
            lambdaEnv.set(p, { dynamic: true, typeName: p });
          }
        }
        const body = n.children[0];
        if (body?.kind === "block") {
          this.walkStatement(body, lambdaEnv, ctx);
          return { dynamic: true, typeName: "delegate" };
        }
        const val = body ? this.evalExpr(body, lambdaEnv, ctx) : {};
        return { ...val, typeName: "delegate" };
      }
      case "collection": case "tuple": case "initializer": {
        const vals = n.children.map((c) => this.evalExpr(c, env, ctx));
        return { dynamic: true,
          tainted: vals.find((v) => v.tainted)?.tainted };
      }
      case "spread":
        return this.evalExpr(n.children[0], env, ctx);
      case "switchExpr": {
        const vals = n.children.map((c) => {
          if (c.kind === "switchArm") {
            return this.evalExpr(c.children[c.children.length - 1],
              env, ctx);
          }
          return this.evalExpr(c, env, ctx);
        });
        return { dynamic: true,
          tainted: vals.find((v) => v.tainted)?.tainted };
      }
      case "linqQuery": {
        const vals = n.children.map((c) => this.evalExpr(c, env, ctx));
        return { dynamic: true,
          tainted: vals.find((v) => v.tainted)?.tainted };
      }
      case "outVar": {
        const name = n.name ?? "";
        if (name && name !== "_") {
          env.set(name, { dynamic: true,
            typeName: String(n.extra?.type ?? "") });
        }
        return { dynamic: true };
      }
      case "typeof": case "nameof": case "sizeof": case "default":
        for (const c of n.children) this.evalExpr(c, env, ctx);
        return { dynamic: true, typeName: String(n.extra?.type ?? "") };
      case "throwExpr":
        this.evalExpr(n.children[0], env, ctx);
        return { dynamic: true };
      case "generic":
        return this.evalExpr(n.children[0], env, ctx);
      default: {
        const vals = n.children.map((c) => {
          if (["block", "exprStmt", "localDecl", "if", "try"]
              .includes(c.kind)) {
            this.walkStatement(c, env, ctx);
            return {};
          }
          return this.evalExpr(c, env, ctx);
        });
        return { dynamic: true,
          tainted: vals.find((v) => v.tainted)?.tainted };
      }
    }
  }
  checkNew(
    ctx: CsMethodCtx, n: CsNode, last: string, type: string,
    argNodes: CsNode[], argVals: ValInfo[], init: CsNode | undefined,
  ): void {
    const arg0 = argVals[0] ?? {};
    if (["BinaryFormatter", "LosFormatter",
         "NetDataContractSerializer"].includes(last)) {
      this.emit("SRC-112", ctx.unit, n,
        `${last} instantiated`, "CONFIRMED", 90);
    }
    if (last === "SqlCommand") {
      if (arg0.tainted || (arg0.dynamic && arg0.constStr === undefined)) {
        this.emitTaint("SRC-110", ctx, n, arg0,
          "SqlCommand command text", false);
      }
      // stored procedure with dynamic text handled at CommandType
    }
    if (last === "SqlDataAdapter" &&
        (arg0.tainted || (arg0.dynamic && arg0.constStr === undefined))) {
      this.emitTaint("EF-303", ctx, n, arg0,
        "SqlDataAdapter command text", false);
    }
    if (last === "SqlConnection" && argNodes[0]?.kind === "literal") {
      this.checkSecretAssignment(ctx, n, "connectionString", arg0,
        argNodes[0]);
    }
    if (last === "ProcessStartInfo") {
      if (arg0.tainted) {
        this.emitTaint("CS-101", ctx, n, arg0,
          "ProcessStartInfo program");
        this.emitTaint("SRC-111", ctx, n, arg0,
          "ProcessStartInfo program");
      }
      if (argVals[1]?.tainted) {
        this.emitTaint("CS-101", ctx, n, argVals[1],
          "ProcessStartInfo arguments");
        ctx.dynamicProcessArgs = true;
      }
      if (arg0.constStr &&
          /^(cmd|powershell|pwsh|bash|sh)(\.exe)?$/i.test(arg0.constStr) &&
          argVals[1]?.dynamic) {
        this.emit("CS-129", ctx.unit, n,
          `shell program ${arg0.constStr} with dynamic arguments`,
          "POTENTIAL", 80);
      }
    }
    if (last === "HttpRequestMessage" && argVals[1]?.tainted) {
      this.emitTaint("CS-109", ctx, n, argVals[1],
        "HttpRequestMessage URI");
    }
    if (last === "Uri" && arg0.tainted) {
      // Uri construction alone is not SSRF; sink is the request.
    }
    if (last === "DirectorySearcher" && arg0.tainted) {
      this.emitTaint("CS-102", ctx, n, arg0, "LDAP search filter");
    }
    if (last === "XmlSerializer" || last === "JavaScriptSerializer" ||
        last === "SoapFormatter") {
      // instantiation alone is not the finding; Deserialize sink is.
    }
    if (last === "NamedPipeServerStream") {
      const hasSecurity = argVals.some((v) =>
        /PipeSecurity/.test(v.typeName ?? "")) ||
        (init ? JSON.stringify(init).includes("PipeSecurity") : false) ||
        argNodes.some((a) => /security/i.test(csharpExprText(a)));
      if (!hasSecurity &&
          (this.hasFramework("Windows Forms") ||
           this.hasFramework("WPF") ||
           ctx.unit.usings.some((u) => u.includes("System.IO.Pipes")))) {
        this.emit("CS-601", ctx.unit, n,
          "NamedPipeServerStream created without a PipeSecurity ACL argument",
          "POTENTIAL", 60);
      }
    }
    if (last === "Random") {
      // weakRandom marker; CS-121 fires when assigned to a
      // security-named variable or used for a token value.
    }
    if (["DESCryptoServiceProvider", "TripleDESCryptoServiceProvider",
         "RC2CryptoServiceProvider"].includes(last)) {
      this.emit("CS-119", ctx.unit, n,
        `${last} instantiated`, "CONFIRMED", 90);
    }
    if (["MD5CryptoServiceProvider", "SHA1CryptoServiceProvider",
         "SHA1Managed", "MD5Cng", "SHA1Cng"].includes(last)) {
      this.emit("SRC-113", ctx.unit, n,
        `${last} instantiated`, "CONFIRMED", 85);
    }
    if (last === "Expression" &&
        ctx.unit.usings.some((u) => /NCalc/.test(u)) && arg0.tainted) {
      this.emitTaint("CS-106", ctx, n, arg0, "NCalc expression");
    }
    if (last === "FileStream" && arg0.tainted &&
        !arg0.sanitized && !arg0.canonical) {
      this.emitTaint("CS-111", ctx, n, arg0, "FileStream path");
      if (arg0.uploadName) {
        this.emitTaint("CS-112", ctx, n, arg0,
          "upload saved under the client-supplied file name");
      }
    }
    if (last === "SymmetricSecurityKey") {
      const argText = argNodes[0] ? csharpExprText(argNodes[0]) : "";
      const literal = /GetBytes\("([^"]*)"\)/.exec(argText) ??
        /FromBase64String\("([^"]*)"\)/.exec(argText);
      if (literal) {
        this.emit("CS-134", ctx.unit, n,
          `JWT symmetric signing key hardcoded in source (${literal[1].length} chars, value redacted)`,
          "CONFIRMED", 90);
      } else if (arg0.constStr !== undefined &&
                 arg0.constStr.length < 32) {
        this.emit("CS-134", ctx.unit, n,
          "JWT symmetric signing key shorter than 32 characters (value redacted)",
          "POTENTIAL", 80);
      }
    }
    if (last === "SigningCredentials" &&
        argNodes.some((a) => /SecurityAlgorithms\.None/.test(
          csharpExprText(a)))) {
      this.emit("CS-135", ctx.unit, n,
        "SigningCredentials with SecurityAlgorithms.None (alg=none)",
        "CONFIRMED", 95);
    }
    if (["byte", "char"].includes(last) && argNodes.length &&
        /Length|ContentLength/.test(csharpExprText(argNodes[0])) &&
        (arg0.tainted ||
         /Request|input|file|upload|content/i.test(
           csharpExprText(argNodes[0])))) {
      this.emit("CS-131", ctx.unit, n,
        `new ${last}[...] sized by external length without a cap`,
        "POTENTIAL", 65);
    }
    if (/WebViewSource$/.test(last) && init) {
      for (const item of init.children) {
        if (item.kind === "assign" &&
            item.children[0]?.name === "Url") {
          // value already evaluated in initializer walk; re-check
          // via stored env is unavailable — text-based taint check
          const text = csharpExprText(item.children[1]);
          if (!/^"/.test(text)) {
            this.emit("CS-605", ctx.unit, n,
              "WebView source URL from a dynamic value",
              "POTENTIAL", 65);
          }
        }
      }
    }
    void type;
  }
  checkPropertyAssign(
    ctx: CsMethodCtx, n: CsNode, target: CsNode, value: ValInfo,
    recvVal: ValInfo, op: string,
    siblings?: Map<string, CsNode>,
  ): void {
    if (ctx.summaryMode) {
      // still record sink-param summaries for tainted sinks below
    }
    const prop = target.name ?? "";
    const recvText = csharpExprText(target.children[0]);
    const valueNode = n.children[1];
    const valueText = csharpExprText(valueNode);
    const memberValue = valueNode.kind === "member"
      ? valueNode.name ?? "" : "";
    const emit = (
      ruleId: string, note: string,
      cls: CsharpClassification = "POTENTIAL", conf = 80,
    ) => {
      if (!ctx.summaryMode) this.emit(ruleId, ctx.unit, n, note, cls, conf);
    };
    if (prop === "CommandText") {
      if (value.tainted || (value.dynamic &&
          value.constStr === undefined)) {
        ctx.dynamicCommandText = true;
        if (op === "+=") {
          this.emitTaint("EF-303", ctx, n, value,
            "CommandText append");
        } else {
          this.emitTaint("SRC-110", ctx, n, value,
            "SqlCommand.CommandText", false);
        }
      }
      return;
    }
    if (prop === "CommandType" && memberValue === "StoredProcedure") {
      ctx.storedProcedureNode = n;
      return;
    }
    if (prop === "Filter" &&
        (/DirectorySearcher/.test(recvVal.typeName ?? "") ||
         /searcher|directory/i.test(recvText))) {
      this.emitTaint("CS-102", ctx, n, value, "LDAP filter", false);
      return;
    }
    if (prop === "TypeNameHandling" &&
        ["All", "Auto", "Objects", "Arrays"].includes(memberValue)) {
      emit("CS-114",
        `TypeNameHandling.${memberValue} enables polymorphic deserialization`,
        "CONFIRMED", 90);
      return;
    }
    if (prop === "DtdProcessing" && memberValue === "Parse") {
      emit("CS-118", "DtdProcessing.Parse enables DTD/external entities",
        "CONFIRMED", 90);
      return;
    }
    if (prop === "XmlResolver" &&
        valueNode.kind !== "literal") {
      emit("CS-118",
        "non-null XmlResolver allows external entity resolution",
        "POTENTIAL", 80);
      return;
    }
    if (prop === "Mode" && memberValue === "ECB") {
      emit("CS-120", "CipherMode.ECB leaks plaintext patterns",
        "CONFIRMED", 90);
      return;
    }
    if (prop === "IV" &&
        (valueNode.kind === "new" || value.constStr !== undefined ||
         /GetBytes\("|FromBase64String\("/.test(valueText))) {
      emit("CS-120", "static/hardcoded IV assigned", "POTENTIAL", 80);
      return;
    }
    if (prop === "Key" &&
        (/GetBytes\("/.test(valueText) ||
         /FromBase64String\("/.test(valueText) ||
         valueNode.kind === "collection")) {
      emit("CS-125", "hardcoded key bytes assigned (value redacted)",
        "CONFIRMED", 85);
      return;
    }
    if (["ValidateIssuer", "ValidateAudience", "ValidateLifetime",
         "ValidateIssuerSigningKey", "RequireSignedTokens",
         "ValidateActor", "ValidateTokenReplay"].includes(prop) &&
        value.constStr === "false") {
      emit("CS-135", `${prop}=false weakens JWT validation`,
        "CONFIRMED", 95);
      return;
    }
    if (prop === "ValidAlgorithms" &&
        /none/i.test(valueText)) {
      emit("CS-135", "ValidAlgorithms includes alg=none",
        "CONFIRMED", 95);
      return;
    }
    if (prop === "HttpOnly" && value.constStr === "false") {
      emit("CS-136", "cookie HttpOnly=false", "CONFIRMED", 85);
      return;
    }
    if (prop === "Secure" && value.constStr === "false" &&
        /cookie/i.test(recvText + (recvVal.typeName ?? ""))) {
      emit("CS-136", "cookie Secure=false", "CONFIRMED", 85);
      return;
    }
    if (prop === "SameSite" && memberValue === "None") {
      const secureSibling = siblings?.get("Secure");
      if (secureSibling?.value === "true") return;
      emit("CS-136",
        "cookie SameSite=None (requires Secure; cross-site exposure)",
        "POTENTIAL", 65);
      return;
    }
    if (prop === "SecurePolicy" && memberValue === "None") {
      emit(/session/i.test(recvText) ? "CS-137" : "CS-136",
        "cookie SecurePolicy=None", "CONFIRMED", 85);
      return;
    }
    if (prop === "IdleTimeout" || prop === "ExpireTimeSpan") {
      const days = /FromDays\((\d+(?:\.\d+)?)\)/.exec(valueText);
      const hours = /FromHours\((\d+(?:\.\d+)?)\)/.exec(valueText);
      const totalDays = days ? parseFloat(days[1])
        : hours ? parseFloat(hours[1]) / 24 : 0;
      if (prop === "IdleTimeout" && totalDays > 7) {
        emit("CS-137", `session IdleTimeout of ${totalDays} days`,
          "POTENTIAL", 70);
      }
      if (prop === "ExpireTimeSpan" && totalDays > 30) {
        emit("ASP-213", `cookie ExpireTimeSpan of ${totalDays} days`,
          "POTENTIAL", 70);
      }
      return;
    }
    if (prop === "RequireHttpsMetadata" &&
        value.constStr === "false") {
      const stack = ctx.callStack.join(" ");
      emit(/OpenIdConnect/.test(stack) ? "ASP-212" : "ASP-214",
        "RequireHttpsMetadata=false", "CONFIRMED", 90);
      return;
    }
    if (prop === "Authority" && value.constStr?.startsWith("http://")) {
      const stack = ctx.callStack.join(" ");
      emit(/OpenIdConnect/.test(stack) ? "ASP-212" : "ASP-214",
        "Authority over plain http://", "CONFIRMED", 90);
      return;
    }
    if (prop === "UseShellExecute" && value.constStr === "true") {
      ctx.shellExecuteTrue = n;
      return;
    }
    if ((prop === "FileName" || prop === "Arguments") &&
        /ProcessStartInfo|startInfo|psi/i.test(
          recvText + (recvVal.typeName ?? ""))) {
      if (value.tainted) {
        this.emitTaint("CS-101", ctx, n, value,
          `ProcessStartInfo.${prop}`);
      }
      if (value.dynamic && value.constStr === undefined) {
        ctx.dynamicProcessArgs = true;
      }
      return;
    }
    if (prop === "Source" && value.tainted &&
        (/WebView/.test(recvVal.typeName ?? "") ||
         /webview/i.test(recvText))) {
      this.emitTaint("CS-605", ctx, n, value, "WebView.Source");
      return;
    }
    if (prop === "Mode" && memberValue === "None" &&
        /Security|binding/i.test(recvText)) {
      emit("CS-607", "WCF binding Security.Mode=None",
        "POTENTIAL", 80);
      return;
    }
    if (prop === "MaxRequestBodySize" &&
        (value.constStr === "null" ||
         /long\.MaxValue|int\.MaxValue/.test(valueText))) {
      emit("ASP-210", "MaxRequestBodySize unbounded", "POTENTIAL", 80);
      return;
    }
    if (/CertificateValidationCallback|ServerCertificateCustomValidationCallback/
        .test(prop)) {
      if (/DangerousAcceptAny/.test(valueText) ||
          (valueNode.kind === "lambda" &&
           valueNode.children[0]?.kind === "literal" &&
           String(valueNode.children[0]?.value) === "true") ||
          /=>\s*true\s*$/.test(valueText.trim()) ||
          valueText.trim() === "true") {
        emit("SRC-034",
          "TLS certificate validation callback accepts every certificate",
          "CONFIRMED", 95);
        emit("CS-123",
          "TLS certificate validation callback accepts every certificate",
          "CONFIRMED", 95);
      }
      return;
    }
    if (CS_SECRET_NAME.test(prop) &&
        valueNode.kind === "literal" &&
        valueNode.extra?.literalKind === "str" &&
        (valueNode.value ?? "").length >= 6 &&
        !CS_PLACEHOLDER.test(valueNode.value ?? "")) {
      emit("SRC-001",
        `hardcoded secret assigned to property '${prop}' (value redacted)`,
        "CONFIRMED", 90);
      return;
    }
    if (prop === "ConnectionString" &&
        valueNode.kind === "literal") {
      this.checkSecretAssignment(ctx, n, "connectionString", value,
        valueNode);
    }
  }
  evalCall(n: CsNode, env: Env, ctx: CsMethodCtx): ValInfo {
    const callee = n.children[0];
    const argNodes = n.children.slice(1);
    // callee name / receiver
    let name = "";
    let receiver: CsNode | undefined;
    let genericTypeArgs: string[] = [];
    let calleeNode = callee;
    if (calleeNode.kind === "generic") {
      genericTypeArgs =
        (calleeNode.extra?.typeArgs as string[] | undefined) ?? [];
      calleeNode = calleeNode.children[0];
    }
    if (calleeNode.kind === "member") {
      name = calleeNode.name ?? "";
      receiver = calleeNode.children[0];
    } else if (calleeNode.kind === "name") {
      name = calleeNode.name ?? "";
    } else {
      this.evalExpr(callee, env, ctx);
      name = csRootName(callee);
    }
    const recvVal = receiver ? this.evalExpr(receiver, env, ctx) : {};
    const recvText = receiver ? csharpExprText(receiver) : "";
    const recvType = recvVal.typeName ?? "";
    ctx.callStack.push(name);
    const suppressSql = ["FromSqlInterpolated",
      "ExecuteSqlInterpolated"].includes(name);
    if (suppressSql) ctx.suppressSqlInterp = true;
    // Minimal API lambda handlers: params are HTTP inputs
    const argVals: ValInfo[] = [];
    for (const arg of argNodes) {
      if (arg.kind === "lambda" &&
          /^Map(Get|Post|Put|Delete|Patch|Methods)$/.test(name)) {
        const lambdaEnv = this.cloneEnv(env);
        const params =
          (arg.extra?.params as string[] | undefined) ?? [];
        for (const p of params) {
          lambdaEnv.set(p, {
            tainted: `HTTP minimal-API parameter ${p}`,
            dynamic: true, typeName: p,
            uploadName: /file/i.test(p),
          });
        }
        const body = arg.children[0];
        if (body?.kind === "block") {
          this.walkStatement(body, lambdaEnv, ctx);
          argVals.push({ dynamic: true });
        } else if (body) {
          argVals.push(this.evalExpr(body, lambdaEnv, ctx));
        } else argVals.push({});
        continue;
      }
      argVals.push(this.evalExpr(arg, env, ctx));
    }
    ctx.callStack.pop();
    if (suppressSql) ctx.suppressSqlInterp = false;
    const arg0 = argVals[0] ?? {};
    const emit = (
      ruleId: string, note: string,
      cls: CsharpClassification = "POTENTIAL", conf = 80,
    ) => {
      if (!ctx.summaryMode) this.emit(ruleId, ctx.unit, n, note, cls, conf);
    };
    const taint = (
      ruleId: string, val: ValInfo, sink: string,
      requireTaint = true,
    ) => this.emitTaint(ruleId, ctx, n, val, sink, requireTaint);

    if (!ctx.summaryMode) {
      this.callSequence.push({ name, node: n, unit: ctx.unit,
        route: arg0.constStr });
      if (name === "RequireAuthorization" && receiver) {
        // mark inner Map* call authorized
        walkCsharp(receiver, (inner) => {
          if (inner.kind === "call") this.authorizedMapNodes.add(inner);
        });
      }
      if (name === "RequireRateLimiting" && receiver) {
        walkCsharp(receiver, (inner) => {
          if (inner.kind === "call") this.rateLimitedMapNodes.add(inner);
        });
      }
    }

    /* ---- sources ---- */
    if (name === "GetEnvironmentVariable" &&
        /Environment/.test(recvText)) {
      return { tainted: "environment variable", dynamic: true,
        typeName: "string" };
    }
    if (name === "GetCommandLineArgs") {
      return { tainted: "command-line arguments", dynamic: true };
    }
    if (name === "ReadLine" && /Console/.test(recvText)) {
      return { tainted: "external console input", dynamic: true,
        typeName: "string" };
    }
    if (["GetStringAsync", "ReadAsStringAsync", "DownloadString",
         "DownloadStringAsync", "GetByteArrayAsync"].includes(name) &&
        /HttpClient|WebClient|client|response|content/i
          .test(recvText + recvType)) {
      // still check SSRF below for URL-taking variants
      if (arg0.tainted && name !== "ReadAsStringAsync") {
        taint("CS-109", arg0, `${name} URL`);
      }
      return { tainted: "external API response", dynamic: true,
        typeName: "string" };
    }
    if (name === "GetConnectionString" || name === "GetSection" ||
        name === "GetValue") {
      return { tainted: "configuration value", dynamic: true };
    }

    /* ---- sanitizers ---- */
    if (["Encode"].includes(name) &&
        /HtmlEncoder|Encoder|AntiXss/.test(recvText + recvType) ||
        ["HtmlEncode", "UrlEncode"].includes(name)) {
      return { ...arg0, sanitized: true, tainted: arg0.tainted };
    }
    if (/^(Escape|Sanitize)/.test(name)) {
      return { ...arg0, sanitized: true };
    }
    if (name === "EscapeDataString" || name === "EscapeUriString") {
      return { ...arg0, sanitized: true };
    }
    if (name === "GetFileName" && /Path/.test(recvText)) {
      return { ...arg0, sanitized: true, canonical: true,
        uploadName: false };
    }
    if (name === "GetFullPath" && /Path/.test(recvText)) {
      return { ...arg0, canonical: true };
    }
    if (["Parse", "TryParse"].includes(name) &&
        /^(int|long|Guid|DateTime|decimal|double|float|bool|short|byte|uint|ulong)/i
          .test(recvText)) {
      // TryParse(x, out var n): mark out var numeric/sanitized
      const outArg = argNodes.find((a) => a.kind === "outVar");
      if (outArg?.name) {
        env.set(outArg.name, { dynamic: true, numeric: true,
          sanitized: true, typeName: String(outArg.extra?.type ?? "") });
      }
      return { dynamic: true, numeric: true, sanitized: true };
    }
    if (["ToInt32", "ToInt64", "ToDecimal", "ToDouble"].includes(name) &&
        /Convert/.test(recvText)) {
      return { dynamic: true, numeric: true, sanitized: true };
    }
    if (name === "ToBase64String") {
      return { dynamic: true, sanitized: true, typeName: "string" };
    }
    if (name === "GetRandomFileName" || name === "NewGuid") {
      return { dynamic: true, sanitized: true, canonical: true,
        typeName: "string" };
    }
    if (name === "Combine" && /Path/.test(recvText)) {
      const taintedArg = argVals.find((v) => v.tainted &&
        !v.sanitized && !v.canonical);
      return {
        tainted: taintedArg?.tainted,
        dynamic: true,
        sanitized: argVals.every((v) =>
          v.sanitized || v.canonical || v.constStr !== undefined),
        canonical: argVals.some((v) => v.canonical),
        uploadName: argVals.some((v) => v.uploadName),
        typeName: "string",
      };
    }

    /* ---- crypto ---- */
    if (name === "Create" &&
        /^(MD5|SHA1|DES|RC2)$/.test(recvText.split(".").pop() ?? "")) {
      emit("SRC-113", `${recvText}.Create() weak crypto`,
        "CONFIRMED", 90);
      if (/^(DES|RC2)$/.test(recvText.split(".").pop() ?? "")) {
        emit("CS-119", `${recvText}.Create() broken cipher`,
          "CONFIRMED", 90);
      }
      return { dynamic: true, typeName: recvText };
    }
    if (name === "Create" && /TripleDES/.test(recvText)) {
      emit("CS-119", "TripleDES.Create() weak cipher", "CONFIRMED", 90);
      return { dynamic: true, typeName: recvText };
    }
    if (["ComputeHash", "HashData", "TryHashData"].includes(name)) {
      const weakAlgo = /MD5|SHA1|SHA256|SHA384|SHA512/
        .test(recvText + recvType);
      const passwordArg = argNodes.some((a) =>
        /password/i.test(csharpExprText(a))) ||
        argVals.some((v) => v.secret);
      if (weakAlgo && passwordArg) {
        emit("CS-122",
          `fast hash (${recvText || recvType}) applied to a password`,
          "POTENTIAL", 85);
      } else if (/MD5|SHA1/.test(recvText + recvType)) {
        emit("SRC-013", `${recvText || recvType} weak hash`,
          "POTENTIAL", 75);
      }
      return { dynamic: true, sanitized: true };
    }
    if (name === "Pbkdf2" || name === "HashPassword" ||
        /Rfc2898DeriveBytes|PasswordHasher|BCrypt/.test(recvText)) {
      return { dynamic: true, sanitized: true, typeName: "string" };
    }
    if (["VerifyData", "VerifyHash", "VerifySignature",
         "VerifyHashedPassword"].includes(name)) {
      // result-ignored detection: parent is exprStmt — handled by
      // checking call stack context is unavailable; use a marker:
      // if this call is a direct statement it is checked in
      // walkStatement via exprStmt (see below through node flag).
      (n.extra ??= {}).verifyCall = true;
      return { dynamic: true, typeName: "bool" };
    }
    if (name === "Next" || name === "NextInt64" ||
        name === "NextDouble") {
      if (/Random/.test(recvText + recvType) &&
          !/RandomNumberGenerator/.test(recvText)) {
        return { dynamic: true, numeric: true, weakRandom: true };
      }
    }
    if (name === "GetBytes" && /Encoding/.test(recvText) &&
        argNodes[0]?.kind === "literal" &&
        (arg0.constStr ?? "").length >= 8) {
      // key material from a literal — flagged at assignment/use
      // sites (SymmetricSecurityKey, Key=) to avoid noise here.
      return { dynamic: true, typeName: "byte[]",
        constStr: arg0.constStr };
    }
    if (name === "SymmetricSecurityKey" ||
        (name === "GetBytes" && false)) {
      // handled in checkNew-like path below via type name
    }

    /* ---- SQL / EF / Dapper ---- */
    if (["FromSqlRaw", "ExecuteSqlRaw"].includes(name)) {
      const rule = name === "FromSqlRaw" ? "EF-301" : "EF-302";
      if (arg0.tainted || (arg0.dynamic &&
          arg0.constStr === undefined)) {
        taint(rule, arg0, `${name} SQL`, false);
      }
      return { dynamic: true };
    }
    if (["FromSqlInterpolated", "ExecuteSqlInterpolated"]
        .includes(name)) {
      return { dynamic: true }; // parameterized by design
    }
    if (["ExecuteSqlCommand", "FromSql", "SqlQuery"].includes(name)) {
      if (arg0.tainted || (arg0.dynamic &&
          arg0.constStr === undefined)) {
        taint("EF-308", arg0, `${name} SQL`, false);
      }
      return { dynamic: true };
    }
    if (["Query", "QueryAsync", "QueryFirst", "QueryFirstOrDefault",
         "QuerySingle", "Execute", "ExecuteAsync", "ExecuteScalar"]
        .includes(name) &&
        (this.hasFramework("Dapper") ||
         /IDbConnection|SqlConnection|DbConnection/.test(recvType) ||
         (arg0.constStr !== undefined && CS_SQL_TEXT.test(arg0.constStr)) ||
         (argNodes[0]?.kind === "literal" &&
          CS_SQL_TEXT.test(
            ((argNodes[0].extra?.interpParts as string[] | null) ?? [])
              .join(" "))))) {
      if (arg0.tainted || (arg0.dynamic &&
          arg0.constStr === undefined)) {
        taint("EF-304", arg0, `Dapper ${name} SQL`, false);
      }
      return { dynamic: true };
    }
    if (name === "EnableSensitiveDataLogging") {
      const guarded = ctx.conditionStack.some((c) =>
        /IsDevelopment/.test(c));
      if (!guarded) {
        emit("EF-306",
          "EnableSensitiveDataLogging without IsDevelopment guard",
          "POTENTIAL", 80);
      }
      return { dynamic: true };
    }
    if (["UseSqlServer", "UseNpgsql", "UseMySql", "UseSqlite",
         "UseOracle"].includes(name)) {
      if (argNodes[0]?.kind === "literal") {
        const literal = arg0.constStr ?? "";
        if (/(?:password|pwd)\s*=\s*[^;\s]{3,}/i.test(literal)) {
          emit("EF-305",
            `${name} connection string embeds a password (redacted)`,
            "CONFIRMED", 90);
        }
        if (/TrustServerCertificate\s*=\s*true|Encrypt\s*=\s*false/i
            .test(literal)) {
          emit("EF-309",
            `${name} connection string trusts any certificate / no encryption`,
            "POTENTIAL", 80);
        }
      }
      return { dynamic: true };
    }
    if (name === "Format" && /string|String/.test(recvText)) {
      const formatText = arg0.constStr ?? "";
      const dynamicArg = argVals.slice(1).some((v) =>
        v.tainted || v.dynamic);
      if (CS_SQL_TEXT.test(formatText) && dynamicArg) {
        emit("SRC-058", "string.Format builds SQL with dynamic values",
          argVals.some((v) => v.tainted) ? "CONFIRMED" : "POTENTIAL",
          85);
      }
      return {
        tainted: argVals.find((v) => v.tainted)?.tainted,
        dynamic: true, typeName: "string",
        constStr: argVals.every((v) => v.constStr !== undefined)
          ? formatText : undefined,
      };
    }

    /* ---- process ---- */
    if (name === "Start" && /Process/.test(recvText + recvType)) {
      if (/ProcessStartInfo/.test(arg0.typeName ?? "")) {
        return { dynamic: true };
      }
      if (arg0.tainted || (arg0.dynamic &&
          arg0.constStr === undefined)) {
        taint("SRC-111", arg0, "Process.Start program", false);
        if (arg0.tainted) taint("CS-101", arg0, "Process.Start program");
      }
      if (argVals[1]?.tainted) {
        taint("CS-101", argVals[1], "Process.Start arguments");
        taint("SRC-111", argVals[1], "Process.Start arguments");
        ctx.dynamicProcessArgs = true;
      }
      if (arg0.constStr &&
          /^(cmd|powershell|pwsh|bash|sh)(\.exe)?$/i.test(arg0.constStr) &&
          argVals[1]?.dynamic) {
        emit("CS-129",
          `shell program ${arg0.constStr} with dynamic arguments`,
          "POTENTIAL", 80);
      }
      return { dynamic: true };
    }

    /* ---- web sinks ---- */
    if (name === "Raw" && /Html/.test(recvText)) {
      if (arg0.tainted || (arg0.dynamic &&
          arg0.constStr === undefined && !arg0.sanitized)) {
        taint("SRC-114", arg0, "Html.Raw output", false);
      }
      return { dynamic: true };
    }
    if (["Write", "WriteAsync"].includes(name) &&
        /Response/.test(recvText)) {
      if (arg0.tainted && !arg0.sanitized) {
        taint("SRC-114", arg0, "Response.Write output");
      }
      return { dynamic: true };
    }
    if (name === "Content" &&
        argVals[1]?.constStr?.includes("text/html") &&
        arg0.tainted && !arg0.sanitized) {
      taint("SRC-114", arg0, "Content(text/html) response");
      return { dynamic: true };
    }
    if (["Redirect", "RedirectPermanent", "RedirectPreserveMethod"]
        .includes(name)) {
      if (arg0.tainted && !arg0.sanitized) {
        taint("CS-110", arg0, `${name} URL`);
      }
      return { dynamic: true };
    }
    if (name === "LocalRedirect") return { dynamic: true };
    if (["GetAsync", "PostAsync", "PutAsync", "DeleteAsync",
         "SendAsync", "GetStreamAsync"].includes(name) &&
        /HttpClient|client/i.test(recvText + recvType)) {
      if (arg0.tainted && !arg0.sanitized) {
        taint("CS-109", arg0, `${name} URL`);
      }
      return { dynamic: true, typeName: "HttpResponseMessage" };
    }
    if (["DownloadString", "DownloadData", "DownloadFile"]
        .includes(name) && /WebClient/.test(recvText + recvType)) {
      if (arg0.tainted && !arg0.sanitized) {
        taint("CS-109", arg0, `${name} URL`);
      }
      return { tainted: "external API response", dynamic: true };
    }
    if (name === "Add" && /Headers/.test(recvText)) {
      const val = argVals[1] ?? arg0;
      if (val.tainted && !val.sanitized) {
        taint("CS-107", val, "response header value");
      }
      return { dynamic: true };
    }
    if (name === "TryAddWithoutValidation" && /Headers/.test(recvText)) {
      const val = argVals[1] ?? arg0;
      if (val.tainted && !val.sanitized) {
        taint("CS-107", val, "response header value");
      }
      return { dynamic: true };
    }
    if (["Append"].includes(name) && /Cookies/.test(recvText)) {
      // cookie options object evaluated already; flags checked at
      // property assignment. Nothing extra here.
      return { dynamic: true };
    }

    /* ---- filesystem / upload / download ---- */
    if (["ReadAllText", "ReadAllBytes", "WriteAllText",
         "WriteAllBytes", "OpenRead", "OpenWrite", "Delete",
         "GetFiles", "GetDirectories", "ReadAllLines",
         "AppendAllText"].includes(name) &&
        /^(File|Directory)$/.test(recvText.split(".").pop() ?? "")) {
      if (arg0.tainted && !arg0.sanitized && !arg0.canonical) {
        taint("CS-111", arg0, `${recvText}.${name} path`);
        if (arg0.uploadName &&
            ["WriteAllBytes", "WriteAllText", "OpenWrite"]
              .includes(name)) {
          taint("CS-112", arg0,
            "upload saved under the client-supplied file name");
        }
      }
      if ((name === "WriteAllText" || name === "AppendAllText") &&
          argVals[1]?.secret &&
          (this.hasFramework("Windows Forms") ||
           this.hasFramework("WPF") ||
           this.hasFramework(".NET MAUI"))) {
        emit("CS-602",
          "secret written to a plain-text file",
          "POTENTIAL", 80);
      }
      return { dynamic: true,
        tainted: name.startsWith("Read")
          ? "external file content" : undefined };
    }
    if (["CopyToAsync", "CopyTo"].includes(name) &&
        (recvVal.uploadName || /IFormFile/.test(recvType) ||
         /file|upload/i.test(recvText))) {
      const destText = argNodes[0]
        ? csharpExprText(argNodes[0]) : "";
      if (/wwwroot|WebRootPath/.test(ctx.unit.code) &&
          !ctx.summaryMode) {
        this.emit("CS-112", ctx.unit, n,
          "upload copied into a webroot path (web-accessible storage)",
          "POTENTIAL", 70);
      }
      if (!ctx.uploadSizeChecked) {
        emit("CS-131",
          "upload copied without a visible file.Length size check",
          "POTENTIAL", 60);
      }
      void destText;
      return { dynamic: true };
    }
    if (name === "File" || name === "PhysicalFile" ||
        name === "SendFileAsync") {
      if (arg0.tainted && !arg0.sanitized && !arg0.canonical &&
          (name !== "File" || arg0.uploadName ||
           arg0.typeName === "string" || /path|file|name/i.test(
            csharpExprText(argNodes[0])))) {
        taint("CS-113", arg0, `${name} download path`);
      }
      return { dynamic: true };
    }
    if (name === "GetTempFileName" && /Path/.test(recvText)) {
      emit("CS-128", "Path.GetTempFileName predictable temp file",
        "POTENTIAL", 80);
      return { dynamic: true, typeName: "string" };
    }
    if (name === "ReadToEndAsync" || name === "ReadToEnd") {
      if (/Request\.Body|Body/.test(recvText) ||
          recvVal.tainted) {
        emit("CS-131",
          "unbounded ReadToEnd on request/external stream",
          "POTENTIAL", 65);
      }
      return { tainted: recvVal.tainted ?? "external stream content",
        dynamic: true, typeName: "string" };
    }

    /* ---- injection family ---- */
    if (["SelectNodes", "SelectSingleNode", "XPathEvaluate",
         "Select"].includes(name) &&
        /Xml|XPath|Navigator|Document/i.test(recvText + recvType)) {
      if (arg0.tainted || (arg0.dynamic &&
          arg0.constStr === undefined)) {
        taint("CS-103", arg0, `${name} XPath`, false);
      }
      return { dynamic: true };
    }
    if (name === "Parse" && /BsonDocument/.test(recvText)) {
      if (arg0.tainted) taint("CS-104", arg0, "BsonDocument.Parse query");
      return { dynamic: true, typeName: "BsonDocument" };
    }
    if (["Find", "FindAsync", "CountDocuments"].includes(name) &&
        /Mongo|Collection/i.test(recvText + recvType) &&
        arg0.tainted) {
      taint("CS-104", arg0, `MongoDB ${name} filter`);
      return { dynamic: true };
    }
    if (["Parse", "TryParse"].includes(name) &&
        /Template|Fluid/.test(recvText) && arg0.tainted) {
      taint("CS-105", arg0, "template source");
      return { dynamic: true };
    }
    if (["RunCompile", "Compile", "RenderAsync"].includes(name) &&
        /RazorEngine|Template|Fluid|Scriban/i.test(recvText + recvType) &&
        arg0.tainted) {
      taint("CS-105", arg0, "template source");
      return { dynamic: true };
    }
    if (name === "Where" &&
        ctx.unit.usings.some((u) => /Linq\.Dynamic|Dynamic\.Linq/.test(u)) &&
        arg0.tainted) {
      taint("CS-106", arg0, "Dynamic LINQ Where expression");
      return { dynamic: true };
    }
    if (name === "ParseLambda" && arg0.tainted) {
      taint("CS-106", arg0, "DynamicExpressionParser lambda");
      return { dynamic: true };
    }
    if (["EvaluateAsync", "RunAsync", "Evaluate"].includes(name) &&
        /CSharpScript|Scripting/.test(recvText + recvType)) {
      if (arg0.tainted) {
        taint("CS-127", arg0, "CSharpScript evaluation");
      } else if (arg0.dynamic && arg0.constStr === undefined) {
        taint("CS-127", arg0, "CSharpScript evaluation", false);
      }
      return { dynamic: true };
    }
    if (["CompileAssemblyFromSource", "CompileAssemblyFromFile"]
        .includes(name) && argVals.some((v) => v.tainted)) {
      const val = argVals.find((v) => v.tainted)!;
      taint("CS-127", val, "CodeDom compilation source");
      return { dynamic: true };
    }
    if (["Load", "LoadFrom", "LoadFile"].includes(name) &&
        /Assembly/.test(recvText) && arg0.tainted) {
      taint("CS-126", arg0, `Assembly.${name} path/name`);
      return { dynamic: true };
    }
    if (name === "GetType" && /Type/.test(recvText) && arg0.tainted) {
      taint("CS-126", arg0, "Type.GetType name");
      return { dynamic: true, typeName: "Type" };
    }
    if (name === "CreateInstance" && /Activator/.test(recvText) &&
        argVals.some((v) => v.tainted)) {
      const val = argVals.find((v) => v.tainted)!;
      taint("CS-126", val, "Activator.CreateInstance type");
      return { dynamic: true };
    }

    /* ---- deserialization / XML ---- */
    if (name === "Deserialize" || name === "DeserializeObject") {
      const recvLast = csLastSegment(recvType || recvText);
      if (["BinaryFormatter", "LosFormatter",
           "NetDataContractSerializer"].includes(recvLast)) {
        emit("SRC-112", `${recvLast}.Deserialize`, "CONFIRMED", 95);
      } else if (recvLast === "XmlSerializer") {
        if (arg0.tainted || /Request|Body|stream/i.test(
            csharpExprText(argNodes[0]))) {
          taint("CS-116", arg0.tainted ? arg0
            : { tainted: "external XML stream", dynamic: true },
            "XmlSerializer.Deserialize input");
        }
      } else if (recvLast === "JavaScriptSerializer" ||
                 recvLast === "SoapFormatter") {
        if (arg0.tainted) {
          taint("CS-117", arg0, `${recvLast}.Deserialize input`);
        } else {
          emit("CS-117", `${recvLast}.Deserialize of external data`,
            "POTENTIAL", 70);
        }
      } else if (/JsonSerializer/.test(recvText)) {
        const target = genericTypeArgs[0] ?? "";
        if (/^(dynamic|object)$/.test(target) && arg0.tainted) {
          taint("CS-115", arg0,
            `JsonSerializer.Deserialize<${target}> input`);
        }
      } else if (/JsonConvert/.test(recvText)) {
        // TypeNameHandling checked at settings assignment;
        // DeserializeObject with settings arg is covered there.
      }
      return { dynamic: true,
        typeName: genericTypeArgs[0] ?? "object" };
    }
    if (name === "Create" && /XmlReader/.test(recvText)) {
      const hasSettings = argVals.some((v) =>
        /XmlReaderSettings/.test(v.typeName ?? "")) ||
        argNodes.some((a) => /settings/i.test(csharpExprText(a)));
      if (!hasSettings) {
        emit("SRC-115",
          "XmlReader.Create without XmlReaderSettings (DTD defaults vary by framework)",
          "POTENTIAL", 60);
      }
      return { dynamic: true, typeName: "XmlReader" };
    }
    if (name === "Load" && /XmlDocument|XDocument/.test(recvText + recvType)) {
      if (arg0.tainted) {
        emit("SRC-115",
          `${recvText}.Load of external XML without visible XXE hardening`,
          "POTENTIAL", 65);
      }
      return { dynamic: true };
    }

    /* ---- auth / JWT / CORS / ASP.NET ---- */
    if (name === "AllowAnyOrigin") {
      ctx.corsAnyOrigin = n;
      return { dynamic: true };
    }
    if (name === "AllowCredentials") {
      ctx.corsCredentials = true;
      return { dynamic: true };
    }
    if (name === "WithOrigins" || name === "SetIsOriginAllowed") {
      if (argVals.some((v) => v.constStr === "*")) {
        ctx.corsAnyOrigin = n;
      }
      return { dynamic: true };
    }
    if (name === "IsInRole" && arg0.tainted) {
      taint("CS-138", arg0, "IsInRole role name");
      return { dynamic: true, typeName: "bool" };
    }
    if (["BadRequest", "StatusCode", "Content", "Json",
         "Problem"].includes(name) &&
        argVals.some((v) => v.exceptionDetail)) {
      emit("CS-130",
        `exception detail returned via ${name}()`,
        "POTENTIAL", 80);
      return { dynamic: true };
    }
    if (name === "DisableRequestSizeLimit" ||
        (name === "RequestSizeLimit" &&
         /long\.MaxValue|int\.MaxValue/.test(
           csharpExprText(argNodes[0])))) {
      emit("ASP-210", `${name} removes the request size limit`,
        "POTENTIAL", 80);
      return { dynamic: true };
    }

    /* ---- logging ---- */
    if (/^Log(Trace|Debug|Information|Warning|Error|Critical)?$/
        .test(name) && /log/i.test(recvText + recvType)) {
      const secretArg = argNodes.findIndex((a, i) =>
        a.kind !== "literal" &&
        (argVals[i]?.secret || CS_SECRET_NAME.test(csharpExprText(a))));
      if (secretArg >= 0) {
        emit("CS-140",
          `secret value passed to ${name} (value redacted)`,
          "POTENTIAL", 85);
      } else if (arg0.tainted && !arg0.sanitized &&
                 !(arg0.constStr?.includes("{"))) {
        // concatenated / direct tainted message (structured
        // placeholders with separate args are safe)
        taint("CS-108", arg0, `${name} message`);
      }
      return { dynamic: true };
    }

    /* ---- desktop / MAUI ---- */
    if (name === "Set" && /Preferences/.test(recvText)) {
      const keyText = arg0.constStr ?? csharpExprText(argNodes[0]);
      if (CS_SECRET_NAME.test(keyText) ||
          argVals[1]?.secret) {
        emit("CS-603",
          "token/secret stored via MAUI Preferences (plain storage)",
          "POTENTIAL", 85);
      }
      return { dynamic: true };
    }
    if (name === "SetText" && /Clipboard/.test(recvText) &&
        (arg0.secret || CS_SECRET_NAME.test(
          csharpExprText(argNodes[0])))) {
      emit("CS-608", "secret copied to clipboard", "POTENTIAL", 80);
      return { dynamic: true };
    }
    if (["EvaluateJavaScriptAsync", "EvaluateJavaScript"]
        .includes(name) && arg0.tainted) {
      taint("CS-605", arg0, `${name} script`);
      return { dynamic: true };
    }
    if (["GoToAsync", "PushAsync", "Navigate"].includes(name) &&
        arg0.tainted && /deep-link/.test(arg0.tainted)) {
      taint("CS-604", arg0, `${name} deep-link target`);
      return { dynamic: true };
    }

    /* ---- interprocedural summaries ---- */
    const summary = this.summaries.get(name);
    if (summary && !ctx.summaryMode) {
      for (const sink of summary.sinkParams) {
        const val = argVals[sink.index];
        if (val?.tainted && !val.sanitized) {
          this.emit(sink.ruleId, ctx.unit, n,
            `interprocedural: ${val.tainted} -> ${name}() parameter ${
              sink.index + 1} reaches a sink at ${sink.file}:${sink.line}`,
            this.classificationFor(val), 85);
        }
      }
    }
    const result: ValInfo = { dynamic: true,
      weakRandom: recvVal.weakRandom,
      typeName: genericTypeArgs[0] ?? name };
    if (summary) {
      for (const index of summary.returnsParamTaint) {
        if (argVals[index]?.tainted) {
          result.tainted = argVals[index].tainted;
        }
      }
      if (summary.returnsSourceTaint) {
        result.tainted = result.tainted ?? "external data (helper return)";
      }
    }
    // chained fluent calls keep receiver taint for builders
    if (recvVal.tainted && /Builder|Query|Where|Select|OrderBy/
        .test(name + recvType)) {
      result.tainted = result.tainted ?? recvVal.tainted;
    }
    return result;
  }
  structuralChecks(): void {
    if (this.specs.length && this.options.enabledOnly) {
      // structural rules still respect enabledOnly via emit()
    }
    const aspNet = this.hasFramework("ASP.NET Core");
    for (const unit of this.units) {
      // attribute-driven checks
      for (const method of unit.methods) {
        const attrs = csAttrNames(method);
        const typeNode = this.typeOfMethod(unit, method);
        const typeAttrs = typeNode ? csAttrNames(typeNode) : [];
        if (attrs.includes("IgnoreAntiforgeryToken") ||
            typeAttrs.includes("IgnoreAntiforgeryToken")) {
          this.emit("ASP-205", unit, method,
            "IgnoreAntiforgeryToken disables CSRF validation",
            "POTENTIAL", 80);
        }
        if (attrs.includes("DisableRequestSizeLimit")) {
          this.emit("ASP-210", unit, method,
            "[DisableRequestSizeLimit] removes the request size limit",
            "POTENTIAL", 80);
        }
        const sensitiveName =
          /admin|delete|manage|settings|users|remove|purge/i
            .test(method.name ?? "") ||
          csAttrs(method).some((a) =>
            a.args.some((arg) => arg.kind === "literal" &&
              /admin|delete|manage/i.test(arg.value ?? "")));
        if ((attrs.includes("AllowAnonymous") ||
             typeAttrs.includes("AllowAnonymous")) && sensitiveName &&
            aspNet) {
          this.emit("ASP-202", unit, method,
            `[AllowAnonymous] on sensitive action ${method.name}()`,
            "POTENTIAL", 75);
        }
        // controller authorization (effective configuration)
        if (aspNet && typeNode && this.isControllerType(typeNode) &&
            csModifiers(method).includes("public") &&
            !attrs.includes("NonAction") &&
            method.name !== typeNode.name &&
            !method.extra?.localFunction) {
          const hasAuthorize = attrs.includes("Authorize") ||
            typeAttrs.includes("Authorize");
          const hasAllowAnonymous =
            attrs.includes("AllowAnonymous") ||
            typeAttrs.includes("AllowAnonymous");
          if (!hasAuthorize && !hasAllowAnonymous &&
              !this.globalFallbackAuth) {
            this.emit("ASP-201", unit, method,
              `action ${method.name}() has no [Authorize] and no global fallback policy was found in the supplied files`,
              "POTENTIAL", 55);
          }
          // CSRF: MVC (non-API) POST without antiforgery
          const bases = (typeNode.extra?.bases as string[] | undefined) ?? [];
          const isApi = typeAttrs.includes("ApiController") ||
            bases.some((b) => /ControllerBase/.test(b));
          const isPost = attrs.includes("HttpPost") ||
            /^Post/.test(method.name ?? "");
          const hasToken = attrs.includes("ValidateAntiForgeryToken") ||
            typeAttrs.includes("ValidateAntiForgeryToken") ||
            this.globalAntiforgery;
          if (!isApi && isPost && !hasToken &&
              !attrs.includes("IgnoreAntiforgeryToken")) {
            this.emit("ASP-205", unit, method,
              `MVC POST action ${method.name}() without antiforgery validation (cookie-auth CSRF surface)`,
              "POTENTIAL", 60);
          }
        }
      }
      // program / middleware checks
      const unitCalls = this.callSequence.filter((c) => c.unit === unit);
      const names = unitCalls.map((c) => c.name);
      const isProgram = names.includes("CreateBuilder") ||
        names.includes("CreateDefaultBuilder") ||
        (names.includes("Run") && names.some((n) =>
          n.startsWith("Map") || n.startsWith("Use")));
      if (aspNet && isProgram) {
        const authIdx = names.indexOf("UseAuthentication");
        const authzIdx = names.indexOf("UseAuthorization");
        if (authzIdx >= 0 && (authIdx < 0 || authzIdx < authIdx) &&
            (names.includes("AddAuthentication") ||
             names.includes("AddAuthorization") || authIdx >= 0)) {
          this.emit("ASP-206", unit, unitCalls[authzIdx].node,
            authIdx < 0
              ? "UseAuthorization without UseAuthentication middleware"
              : "UseAuthorization runs before UseAuthentication",
            "POTENTIAL", 80);
        }
        const hasEndpoints = names.some((n) =>
          /^Map(Controllers|Get|Post|Put|Delete|Patch|RazorPages)$/
            .test(n));
        if (hasEndpoints &&
            !names.includes("UseHttpsRedirection") &&
            !names.includes("UseHsts")) {
          const anchor = unitCalls.find((c) =>
            /^Map/.test(c.name)) ?? unitCalls[0];
          if (anchor) {
            this.emit("ASP-207", unit, anchor.node,
              "no UseHttpsRedirection/UseHsts middleware in the supplied program",
              "OBSERVATION", 50);
          }
        }
        if (hasEndpoints &&
            !/X-Content-Type-Options|UseSecurityHeaders|frame-ancestors|X-Frame-Options/
              .test(unit.code)) {
          const anchor = unitCalls.find((c) =>
            /^Map/.test(c.name)) ?? unitCalls[0];
          if (anchor) {
            this.emit("ASP-208", unit, anchor.node,
              "no security-headers middleware visible in the supplied program",
              "OBSERVATION", 45);
          }
        }
      }
      // Minimal API sensitive routes + auth rate limiting
      for (const call of unitCalls) {
        if (!/^Map(Get|Post|Put|Delete|Patch|Methods)$/
            .test(call.name)) continue;
        const route = call.route ?? "";
        if (/admin|manage|internal|settings/i.test(route) &&
            !this.authorizedMapNodes.has(call.node) &&
            !this.globalFallbackAuth) {
          this.emit("ASP-211", unit, call.node,
            `sensitive Minimal API route ${route} without RequireAuthorization`,
            "POTENTIAL", 65);
        }
        if (/login|auth|token|password|signin/i.test(route) &&
            call.name === "MapPost" &&
            !this.hasRateLimiter &&
            !this.rateLimitedMapNodes.has(call.node)) {
          this.emit("ASP-209", unit, call.node,
            `authentication endpoint ${route} without rate limiting`,
            "OBSERVATION", 55);
        }
      }
    }
  }
  customRuleChecks(): void {
    for (const rule of this.options.customRules ?? []) {
      let pattern: RegExp;
      try {
        pattern = new RegExp(rule.pattern);
      } catch {
        continue;
      }
      for (const unit of this.units) {
        unit.lines.forEach((lineText, idx) => {
          if (!pattern.test(lineText)) return;
          if (this.options.disabledRules?.includes(rule.id)) return;
          this.specs.push({
            id: rule.id, ruleId: rule.id, category: "custom",
            severity: rule.severity ?? "MEDIUM", confidence: 60,
            language: "csharp",
            analyzerVersion: CSHARP_ANALYZER_VERSION,
            referenceValue: unit.filename, line: idx + 1, column: 1,
            evidence: redact(
              `${unit.filename}:${idx + 1} ${lineText.trim()}`)
              .slice(0, 320),
            explanation: csLs(
              rule.message ?? `Custom rule ${rule.id} matched.`,
              rule.message ?? `Custom rule ${rule.id} matched.`),
            remediation: csLs(
              "Custom rule-এর নির্দেশনা অনুসরণ করুন।",
              "Follow the custom rule guidance."),
            verification: "POTENTIAL",
            cwe: rule.cwe ?? "CWE-710",
          });
        });
      }
    }
  }
}

export function analyzeCsharpSpecs(
  files: CsharpFileInput[], options: CsharpOptions = {},
): { specs: FindingSpec[]; units: CsUnit[]; frameworks: string[] } {
  const units = files.map((f) => parseCsharp(f.code, f.filename));
  const frameworks = detectCsharpFrameworks(units, options.nugetDeps ?? []);
  const analyzer = new CsharpAnalyzer(units, options, frameworks);
  const specs = analyzer.analyze();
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
        severity: "HIGH", confidence: 85, language: "csharp",
        analyzerVersion: CSHARP_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: csLs(
          "একাধিক C# ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple C# files."),
        remediation: csLs(
          "Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units, frameworks };
}

export function csharpSourceDetails(
  code: string, filename = "input.cs", options: CsharpOptions = {},
): Record<string, string> {
  const unit = parseCsharp(code, filename);
  const frameworks = detectCsharpFrameworks([unit],
    options.nugetDeps ?? []);
  const controllers = unit.types.filter((t) =>
    ((t.extra?.bases as string[] | undefined) ?? [])
      .some((b) => /Controller/.test(b))).length;
  return {
    csharpFrameworks: frameworks.join(", ") || "none detected",
    aspNetCore: frameworks.includes("ASP.NET Core")
      ? "detected" : "not detected",
    entityFramework: frameworks.includes("Entity Framework Core")
      ? "detected" : "not detected",
    languageVersion: unit.languageHints.length
      ? `syntax hints: ${unit.languageHints.join("; ")}`
      : "no version-specific syntax detected (LangVersion from .csproj wins when supplied)",
    namespaces: unit.namespaces.join(", ") || "none (global/top-level)",
    types: String(unit.types.length),
    methods: String(unit.methods.length),
    controllers: String(controllers),
    usings: String(unit.usings.length),
    preprocessorDirectives: unit.directives.length
      ? unit.directives.map((d) => d.text).slice(0, 10).join("; ")
      : "none",
    roslyn: "not used (needs .NET runtime; own TypeScript parser, no semantic model claim)",
  };
}

export function analyzeCsharp(
  code: string, filename = "input.cs", options: CsharpOptions = {},
): AnalysisResult {
  const { specs, units, frameworks } = analyzeCsharpSpecs(
    [{ filename, code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename },
    specs, {
      language: "csharp",
      method: "C# lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow with interprocedural summaries (own TypeScript parser, NOT Roslyn — no semantic model) + ASP.NET Core/EF Core/ADO.NET/Dapper + serialization/XML + desktop/MAUI context rules (Phase 50); analyzed apps/MSBuild/source generators/NuGet scripts never executed, packages never restored, no .NET runtime bundled",
      csharpRules: String(CSHARP_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      ...csharpSourceDetails(code, filename, options),
      parseDiagnostics: unit?.diagnostics.length
        ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`)
            .join("; ").slice(0, 500)
        : "none",
      lineCount: String(code.split(/\r?\n/).length),
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; missing [Authorize] is judged against effective configuration and never auto-labelled exploitable",
    });
}

/* ===================== NuGet / project / config ===================== */
export interface CsharpDependency {
  name: string; version: string; line: number; file: string;
  kind: "direct" | "transitive" | "central" | "legacy";
  purl: string;
}
export interface CsharpProjectInfo {
  name: string; file: string;
  targetFrameworks: string[]; langVersion: string;
  nullable: string; sdk: string;
  projectReferences: string[]; analyzerReferences: string[];
}
export interface CsharpDependencyParse {
  dependencies: CsharpDependency[];
  projects: CsharpProjectInfo[];
  solutionProjects: string[];
  sources: { key: string; value: string; line: number; file: string }[];
  hasSourceMapping: boolean;
  sdkVersion: string;
}
export function isCsharpManifest(name: string): boolean {
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  return base.endsWith(".csproj") || base.endsWith(".sln") ||
    base.endsWith(".slnx") ||
    ["directory.build.props", "directory.build.targets",
     "directory.packages.props", "global.json", "nuget.config",
     "packages.lock.json", "packages.config"].includes(base);
}
export function isCsharpConfigFile(name: string): boolean {
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  return /^appsettings(\..+)?\.json$/.test(base) ||
    base === "web.config" || base === "launchsettings.json" ||
    base === "androidmanifest.xml";
}
function xmlAttr(tag: string, attr: string): string {
  const m = new RegExp(`${attr}\\s*=\\s*"([^"]*)"`, "i").exec(tag) ??
    new RegExp(`${attr}\\s*=\\s*'([^']*)'`, "i").exec(tag);
  return m?.[1] ?? "";
}
function lineOfText(lines: string[], index: number): number {
  let count = 1;
  // index is a character offset into the joined text
  return count + index; // replaced by caller-computed lines
}
export function parseCsharpDependencies(
  files: CsharpFileInput[],
): CsharpDependencyParse {
  const dependencies: CsharpDependency[] = [];
  const projects: CsharpProjectInfo[] = [];
  const solutionProjects: string[] = [];
  const sources: CsharpDependencyParse["sources"] = [];
  let hasSourceMapping = false;
  let sdkVersion = "";
  const centralVersions = new Map<string, string>();
  // central versions first (Directory.Packages.props)
  for (const file of files) {
    const base = file.filename.split("/").pop()?.toLowerCase() ?? "";
    if (base !== "directory.packages.props") continue;
    const lines = file.code.split("\n");
    lines.forEach((lineText, idx) => {
      for (const m of lineText.matchAll(
          /<PackageVersion\b[^>]*>/gi)) {
      const name = xmlAttr(m[0], "Include") || xmlAttr(m[0], "Update");
      const version = xmlAttr(m[0], "Version");
      if (name) {
        centralVersions.set(name.toLowerCase(), version);
        dependencies.push({ name, version, line: idx + 1,
          file: file.filename, kind: "central",
          purl: `pkg:nuget/${name}${version ? `@${version}` : ""}` });
      }
      }
    });
  }
  for (const file of files) {
    const base = file.filename.split("/").pop()?.toLowerCase() ?? "";
    const lines = file.code.split("\n");
    if (base.endsWith(".csproj")) {
      const info: CsharpProjectInfo = {
        name: file.filename.split("/").pop() ?? file.filename,
        file: file.filename, targetFrameworks: [],
        langVersion: "", nullable: "",
        sdk: xmlAttr(file.code.match(/<Project\b[^>]*>/i)?.[0] ?? "",
          "Sdk"),
        projectReferences: [], analyzerReferences: [],
      };
      lines.forEach((lineText, idx) => {
        const tfm = /<TargetFrameworks?>([^<]+)<\/TargetFrameworks?>/
          .exec(lineText);
        if (tfm) {
          info.targetFrameworks.push(
            ...tfm[1].split(";").map((s) => s.trim()).filter(Boolean));
        }
        const lang = /<LangVersion>([^<]+)<\/LangVersion>/.exec(lineText);
        if (lang) info.langVersion = lang[1].trim();
        const nullable = /<Nullable>([^<]+)<\/Nullable>/.exec(lineText);
        if (nullable) info.nullable = nullable[1].trim();
        for (const pkg of lineText.matchAll(
            /<PackageReference\b[^>]*>/gi)) {
          const name = xmlAttr(pkg[0], "Include") ||
            xmlAttr(pkg[0], "Update");
          let version = xmlAttr(pkg[0], "Version") ||
            xmlAttr(pkg[0], "VersionOverride");
          const outputType = xmlAttr(pkg[0], "OutputItemType");
          if (name && /Analyzer/i.test(outputType)) {
            info.analyzerReferences.push(name);
          }
          if (name && !version) {
            version = centralVersions.get(name.toLowerCase()) ?? "";
          }
          if (name) {
            dependencies.push({ name, version, line: idx + 1,
              file: file.filename, kind: "direct",
              purl: `pkg:nuget/${name}${version ? `@${version}` : ""}` });
          }
        }
        for (const projRef of lineText.matchAll(
            /<ProjectReference\b[^>]*>/gi)) {
          const ref = xmlAttr(projRef[0], "Include");
          if (ref) info.projectReferences.push(ref);
        }
      });
      projects.push(info);
    } else if (base === "packages.config") {
      lines.forEach((lineText, idx) => {
        for (const m of lineText.matchAll(/<package\b[^>]*>/gi)) {
        const name = xmlAttr(m[0], "id");
        const version = xmlAttr(m[0], "version");
        if (name) {
          dependencies.push({ name, version, line: idx + 1,
            file: file.filename, kind: "legacy",
            purl: `pkg:nuget/${name}${version ? `@${version}` : ""}` });
        }
        }
      });
    } else if (base === "packages.lock.json") {
      try {
        const json = JSON.parse(file.code) as {
          dependencies?: Record<string, Record<string, {
            type?: string; resolved?: string;
          }>>;
        };
        for (const tfmDeps of Object.values(json.dependencies ?? {})) {
          for (const [name, entry] of Object.entries(tfmDeps)) {
            const version = entry.resolved ?? "";
            const line = Math.max(1, lines.findIndex((l) =>
              l.includes(`"${name}"`)) + 1);
            dependencies.push({ name, version, line,
              file: file.filename,
              kind: /transitive/i.test(entry.type ?? "")
                ? "transitive" : "direct",
              purl: `pkg:nuget/${name}${version ? `@${version}` : ""}` });
          }
        }
      } catch { /* malformed lock file: no deps, config rule reports */ }
    } else if (base === "nuget.config") {
      if (/packageSourceMapping/i.test(file.code)) {
        hasSourceMapping = true;
      }
      lines.forEach((lineText, idx) => {
        for (const m of lineText.matchAll(/<add\b[^>]*>/gi)) {
        if (/key\s*=/i.test(m[0]) && /value\s*=/i.test(m[0]) &&
            /https?:\/\//i.test(xmlAttr(m[0], "value"))) {
          sources.push({ key: xmlAttr(m[0], "key"),
            value: xmlAttr(m[0], "value"), line: idx + 1,
            file: file.filename });
        }
        }
      });
    } else if (base === "global.json") {
      try {
        const json = JSON.parse(file.code) as {
          sdk?: { version?: string };
        };
        sdkVersion = json.sdk?.version ?? "";
      } catch { /* malformed */ }
    } else if (base.endsWith(".sln")) {
      for (const m of file.code.matchAll(
          /Project\("[^"]+"\)\s*=\s*"([^"]+)",\s*"([^"]+)"/g)) {
        solutionProjects.push(m[2]);
      }
    } else if (base.endsWith(".slnx")) {
      for (const m of file.code.matchAll(/<Project\b[^>]*>/gi)) {
        const path = xmlAttr(m[0], "Path");
        if (path) solutionProjects.push(path);
      }
    }
  }
  void lineOfText;
  return { dependencies, projects, solutionProjects, sources,
    hasSourceMapping, sdkVersion };
}
function csCmpVersion(a: string, b: string): number {
  const parse = (v: string) => v.replace(/^v/i, "")
    .split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pa = parse(a), pb = parse(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) {
      return (pa[i] ?? 0) - (pb[i] ?? 0);
    }
  }
  return 0;
}
export function csharpVersionAffected(
  version: string, affected: string,
): boolean {
  const clean = version.replace(/^[\^~=<>[\] ]+/, "").split(",")[0];
  if (!clean) return false;
  // NuGet interval notation [1.0,2.0) / (,2.0] etc.
  const interval = /^([[(])\s*([^,]*)\s*,\s*([^)\]]*)\s*([)\]])$/
    .exec(affected.trim());
  if (interval) {
    const [, open, low, high, close] = interval;
    if (low) {
      const cmp = csCmpVersion(clean, low);
      if (open === "[" ? cmp < 0 : cmp <= 0) return false;
    }
    if (high) {
      const cmp = csCmpVersion(clean, high);
      if (close === "]" ? cmp > 0 : cmp >= 0) return false;
    }
    return true;
  }
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = csCmpVersion(clean, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      default: return cmp === 0;
    }
  });
}
function depSpec(
  ruleId: string, file: string, line: number, evidence: string,
  note: string, classification: CsharpClassification = "POTENTIAL",
  severityOverride?: Severity,
): FindingSpec {
  const meta = CSHARP_RULE_MAP.get(ruleId)!;
  return {
    id: ruleId, ruleId, category: meta.category,
    severity: severityOverride ?? meta.severity,
    confidence: classification === "CONFIRMED" ? 90 : 65,
    language: "csharp", analyzerVersion: CSHARP_ANALYZER_VERSION,
    referenceValue: file, line, column: 1,
    evidence: `${redact(evidence).slice(0, 300)} — ${note}`,
    explanation: csLs(
      `${meta.description.bn} [${classification}] ${note}`,
      `${meta.description.en} [${classification}] ${note}`),
    remediation: meta.remediation,
    verification: classification === "CONFIRMED"
      ? "CONFIRMED" : "POTENTIAL",
    cwe: meta.cwe,
  };
}
export function analyzeCsharpDependencySpecs(
  files: CsharpFileInput[], options: CsharpOptions = {},
): { specs: FindingSpec[]; dependencies: number;
     parse: CsharpDependencyParse } {
  const parse = parseCsharpDependencies(files);
  const specs: FindingSpec[] = [];
  const disabled = (id: string) =>
    options.disabledRules?.includes(id) ||
    (options.enabledOnly && !options.enabledOnly.includes(id));
  const push = (spec: FindingSpec) => {
    if (!disabled(spec.ruleId ?? "")) specs.push(spec);
  };
  for (const dep of parse.dependencies) {
    const version = dep.version.trim();
    if (/^(\*|x|X)$/.test(version) || /\.\*$/.test(version) ||
        /\.x$/i.test(version)) {
      push(depSpec(dep.kind === "central" ? "NUGET-408" : "NUGET-401",
        dep.file, dep.line, `${dep.name} ${version}`,
        "floating version range", "CONFIRMED"));
    } else if (!version || /^\[.*,\s*\)$/.test(version) ||
               /^>=/.test(version) || /^\[.*,\s*\]$/.test(version) &&
               version.includes(",")) {
      push(depSpec("NUGET-411", dep.file, dep.line,
        `${dep.name} ${version || "(no version)"}`,
        "unpinned/open version range", "POTENTIAL"));
    }
    for (const entry of options.intel ?? []) {
      if (entry.package.toLowerCase() !== dep.name.toLowerCase()) {
        continue;
      }
      if (entry.affected && version &&
          csharpVersionAffected(version, entry.affected)) {
        push(depSpec("NUGET-406", dep.file, dep.line,
          `${dep.name} ${version} matches imported advisory ${
            entry.id ?? "(no id)"} (affected ${entry.affected}${
            entry.fixedVersion ? `, fixed ${entry.fixedVersion}` : ""}, source ${
            entry.source ?? "imported intel"}${
            entry.published ? `, published ${entry.published}` : ""})`,
          "imported OSV/NVD/GitHub Advisory correlation only; shipped dataset is empty",
          "CONFIRMED", entry.severity));
      } else if (entry.latestVersion && version &&
                 csCmpVersion(version, entry.latestVersion) < 0) {
        push(depSpec("NUGET-413", dep.file, dep.line,
          `${dep.name} ${version} (imported metadata latest ${
            entry.latestVersion}, source ${
            entry.source ?? "imported intel"})`,
          "outdated according to imported metadata only",
          "OBSERVATION"));
      }
    }
  }
  // package sources
  let hasPublic = false;
  let hasPrivate = false;
  for (const source of parse.sources) {
    if (/^http:\/\//i.test(source.value)) {
      push(depSpec("NUGET-402", source.file, source.line,
        `${source.key} = ${source.value}`,
        "plain-http package source", "CONFIRMED"));
    }
    if (/nuget\.org/i.test(source.value)) hasPublic = true;
    else {
      hasPrivate = true;
      if (/^https:\/\//i.test(source.value)) {
        push(depSpec("NUGET-403", source.file, source.line,
          `${source.key} = ${source.value}`,
          "custom feed provenance observation", "OBSERVATION"));
      }
    }
  }
  if (hasPublic && hasPrivate && !parse.hasSourceMapping &&
      parse.sources.length) {
    const first = parse.sources[0];
    push(depSpec("NUGET-404", first.file, first.line,
      "public nuget.org + private feed without packageSourceMapping",
      "dependency-confusion surface", "POTENTIAL"));
  }
  for (const file of files) {
    const base = file.filename.split("/").pop()?.toLowerCase() ?? "";
    const lines = file.code.split("\n");
    if (base === "nuget.config") {
      lines.forEach((lineText, idx) => {
        if (/ClearTextPassword/i.test(lineText)) {
          push(depSpec("NUGET-409", file.filename, idx + 1,
            "ClearTextPassword present in NuGet.config (value redacted)",
            "clear-text feed credential", "CONFIRMED"));
        }
      });
    }
    if (base.endsWith(".csproj") || base.startsWith("directory.build")) {
      lines.forEach((lineText, idx) => {
        if (/<RestoreSources>|<RestoreAdditionalProjectSources>/
            .test(lineText) && /http:\/\//i.test(lineText)) {
          push(depSpec("NUGET-410", file.filename, idx + 1,
            lineText.trim(), "http restore source", "CONFIRMED"));
        }
        if (base.startsWith("directory.build") &&
            /<Target\b[^>]*\bName\s*=/i.test(lineText)) {
          push(depSpec("NUGET-412", file.filename, idx + 1,
            lineText.trim(),
            "custom MSBuild target (static observation; never executed here)",
            "OBSERVATION"));
        }
      });
    }
    if (base === "packages.config") {
      push(depSpec("NUGET-407", file.filename, 1,
        "packages.config legacy dependency file",
        "no lock file / transitive guarantees", "OBSERVATION"));
    }
  }
  // lockfile consistency
  const lockDeps = parse.dependencies.filter((d) =>
    d.file.toLowerCase().endsWith("packages.lock.json"));
  const declared = parse.dependencies.filter((d) =>
    d.kind === "direct" &&
    d.file.toLowerCase().endsWith(".csproj"));
  if (lockDeps.length && declared.length) {
    const lockByName = new Map(lockDeps.map((d) =>
      [d.name.toLowerCase(), d]));
    for (const dep of declared) {
      const locked = lockByName.get(dep.name.toLowerCase());
      if (!locked) {
        push(depSpec("NUGET-405", dep.file, dep.line,
          `${dep.name} ${dep.version} declared but absent from packages.lock.json`,
          "lockfile inconsistency", "POTENTIAL"));
      } else if (dep.version && locked.version &&
                 csCmpVersion(dep.version, locked.version) !== 0 &&
                 !/[*x]/i.test(dep.version)) {
        push(depSpec("NUGET-405", dep.file, dep.line,
          `${dep.name} declared ${dep.version} but lock resolves ${locked.version}`,
          "lockfile inconsistency", "POTENTIAL"));
      }
    }
  }
  return { specs, dependencies: parse.dependencies.length, parse };
}

export function analyzeCsharpConfigSpecs(
  files: CsharpFileInput[], options: CsharpOptions = {},
): FindingSpec[] {
  const specs: FindingSpec[] = [];
  const disabled = (id: string) =>
    options.disabledRules?.includes(id) ||
    (options.enabledOnly && !options.enabledOnly.includes(id));
  const push = (spec: FindingSpec) => {
    if (!disabled(spec.ruleId ?? "")) specs.push(spec);
  };
  const flatten = (
    obj: unknown, prefix: string,
    out: { key: string; value: unknown }[],
  ): void => {
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      for (const [k, v] of Object.entries(
          obj as Record<string, unknown>)) {
        flatten(v, prefix ? `${prefix}:${k}` : k, out);
      }
    } else if (Array.isArray(obj)) {
      obj.forEach((v, i) => flatten(v, `${prefix}:${i}`, out));
      if (obj.length && obj.every((v) => typeof v === "string")) {
        out.push({ key: prefix, value: obj.join(",") });
      }
    } else {
      out.push({ key: prefix, value: obj });
    }
  };
  for (const file of files) {
    const base = file.filename.split("/").pop()?.toLowerCase() ?? "";
    const lines = file.code.split("\n");
    const lineOfKey = (key: string) => {
      const leaf = key.split(":").pop() ?? key;
      const idx = lines.findIndex((l) => l.includes(`"${leaf}"`));
      return idx >= 0 ? idx + 1 : 1;
    };
    if (/^appsettings(\..+)?\.json$/.test(base)) {
      const isDev = /development/i.test(base);
      let json: unknown = null;
      try { json = JSON.parse(file.code); } catch { /* malformed */ }
      const entries: { key: string; value: unknown }[] = [];
      if (json) flatten(json, "", entries);
      for (const { key, value } of entries) {
        const text = typeof value === "string" ? value : "";
        const line = lineOfKey(key);
        if (/^ConnectionStrings:/i.test(key) && text &&
            /(?:password|pwd)\s*=\s*[^;\s]{3,}/i.test(text)) {
          push(depSpec("CFG-502", file.filename, line,
            `${key} embeds a password (value redacted)`,
            "connection string secret in configuration", "CONFIRMED"));
          continue;
        }
        if (/(signingkey|jwt.*key|secretkey)/i.test(key) && text &&
            !CS_PLACEHOLDER.test(text)) {
          if (text.length < 32) {
            push(depSpec("CFG-509", file.filename, line,
              `${key} is ${text.length} characters (value redacted)`,
              "weak/short signing key", "CONFIRMED"));
          } else {
            push(depSpec("CFG-501", file.filename, line,
              `${key} present in configuration (value redacted)`,
              "secret in appsettings", "POTENTIAL"));
          }
          continue;
        }
        if (/(password|secret|api[_-]?key|access[_-]?token|private[_-]?key)/i
            .test(key) && text && text.length >= 6 &&
            !CS_PLACEHOLDER.test(text) &&
            !/^ConnectionStrings:/i.test(key)) {
          push(depSpec("CFG-501", file.filename, line,
            `${key} present in configuration (value redacted)`,
            "secret in appsettings", "CONFIRMED"));
          continue;
        }
        if (/DetailedErrors$/i.test(key) && value === true && !isDev) {
          push(depSpec("CFG-503", file.filename, line,
            `${key}=true outside Development settings`,
            "detailed errors exposed", "POTENTIAL"));
        }
        if (/Logging:LogLevel:/i.test(key) &&
            /^(Trace|Debug)$/i.test(text) && !isDev) {
          push(depSpec("CFG-506", file.filename, line,
            `${key}=${text} outside Development settings`,
            "excessive logging observation", "OBSERVATION"));
        }
        if (/(AllowedHosts|Cors.*Origins|AllowedOrigins)/i.test(key) &&
            (text === "*" || text.split(",").includes("*"))) {
          push(depSpec("CFG-507", file.filename, line,
            `${key} contains wildcard *`,
            "wildcard host/CORS origin", "POTENTIAL"));
        }
        if (/(ValidateCertificate|CertificateValidation|VerifyCertificate)/i
            .test(key) && (value === false ||
            /^(false|none|off)$/i.test(text))) {
          push(depSpec("CFG-510", file.filename, line,
            `${key} disables certificate validation`,
            "certificate validation off in configuration", "CONFIRMED"));
        }
      }
    } else if (base === "web.config") {
      lines.forEach((lineText, idx) => {
        if (/<compilation\b[^>]*\bdebug\s*=\s*"true"/i.test(lineText)) {
          push(depSpec("CFG-504", file.filename, idx + 1,
            lineText.trim(), "debug build configuration", "CONFIRMED"));
        }
        if (/<customErrors\b[^>]*\bmode\s*=\s*"Off"/i.test(lineText) ||
            /<trace\b[^>]*\benabled\s*=\s*"true"/i.test(lineText)) {
          push(depSpec("CFG-505", file.filename, idx + 1,
            lineText.trim(), "error detail exposure", "POTENTIAL"));
        }
        if (/(?:password|pwd)\s*=\s*[^;\s"]{3,}/i.test(lineText) &&
            /connectionString/i.test(lineText)) {
          push(depSpec("CFG-502", file.filename, idx + 1,
            "connectionString embeds a password (value redacted)",
            "connection string secret in web.config", "CONFIRMED"));
        }
      });
    } else if (base === "launchsettings.json") {
      lines.forEach((lineText, idx) => {
        if (/"applicationUrl"\s*:\s*"http:\/\//i.test(lineText)) {
          push(depSpec("CFG-508", file.filename, idx + 1,
            lineText.trim(),
            "development-only http profile observation", "OBSERVATION"));
        }
      });
    } else if (base === "androidmanifest.xml") {
      const cleartext = /usesCleartextTraffic\s*=\s*"true"/i
        .test(file.code);
      lines.forEach((lineText, idx) => {
        const exported = /android:exported\s*=\s*"true"/i.test(lineText);
        const hasPermission = /android:permission\s*=/.test(lineText);
        const isComponent = /<(activity|service|receiver|provider)\b/i
          .test(lineText);
        if (isComponent && exported && !hasPermission) {
          push(depSpec("CS-606", file.filename, idx + 1,
            lineText.trim(),
            "exported component without a permission guard",
            "POTENTIAL"));
        }
      });
      if (cleartext) {
        const idx = lines.findIndex((l) =>
          /usesCleartextTraffic/i.test(l));
        push(depSpec("CS-606", file.filename, idx + 1,
          "android:usesCleartextTraffic=\"true\"",
          "cleartext traffic allowed", "POTENTIAL"));
      }
    }
  }
  return specs;
}

export function analyzeCsharpProject(
  files: CsharpFileInput[], options: CsharpOptions = {},
): AnalysisResult {
  const sourceFiles = files.filter((f) => isCsharpSourceFile(f.filename));
  const manifestFiles = files.filter((f) =>
    isCsharpManifest(f.filename));
  const configFiles = files.filter((f) =>
    isCsharpConfigFile(f.filename));
  const depParse = parseCsharpDependencies(manifestFiles);
  const nugetDeps = depParse.dependencies.map((d) => d.name);
  const { specs, units, frameworks } = analyzeCsharpSpecs(
    sourceFiles, { ...options,
      nugetDeps: options.nugetDeps ?? nugetDeps });
  let depCount = 0;
  if (manifestFiles.length) {
    const dep = analyzeCsharpDependencySpecs(manifestFiles, options);
    specs.push(...dep.specs);
    depCount = dep.dependencies;
  }
  if (configFiles.length) {
    specs.push(...analyzeCsharpConfigSpecs(configFiles, options));
  }
  const tfms = [...new Set(depParse.projects.flatMap(
    (p) => p.targetFrameworks))];
  const langVersions = [...new Set(depParse.projects
    .map((p) => p.langVersion).filter(Boolean))];
  return makeResult("web-source",
    { kind: "source", value: files[0]?.filename ?? "project" }, specs, {
      language: "csharp",
      method: "C# AST + flow-sensitive AST data-flow with interprocedural summaries (own TypeScript parser, NOT Roslyn — no semantic model) + ASP.NET Core/EF Core/ADO.NET/Dapper + static .csproj/.sln/NuGet/appsettings analysis (Phase 50); MSBuild/source generators/NuGet scripts never executed, packages never restored, no .NET runtime bundled; local browser analysis only (no backend full-solution analysis exists)",
      csharpRules: String(CSHARP_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      aspNetCore: frameworks.includes("ASP.NET Core")
        ? "detected" : "not detected",
      entityFramework: frameworks.includes("Entity Framework Core")
        ? "detected" : "not detected",
      solutionProjects: depParse.solutionProjects.join(", ") ||
        "no solution file supplied",
      projects: depParse.projects.map((p) => p.name).join(", ") ||
        "no .csproj supplied",
      targetFrameworks: tfms.join(", ") || "not declared in supplied files",
      languageVersion: langVersions.join(", ") ||
        (units.flatMap((u) => u.languageHints).length
          ? `syntax hints: ${[...new Set(units.flatMap(
              (u) => u.languageHints))].join("; ")}`
          : "not declared"),
      sdkVersion: depParse.sdkVersion || "not declared (no global.json)",
      files: String(files.length),
      sourceFiles: String(sourceFiles.length),
      dependencies: String(depCount),
      sbomPurls: depParse.dependencies.slice(0, 20)
        .map((d) => d.purl).join(", ") || "none",
      analyzerReferences: depParse.projects
        .flatMap((p) => p.analyzerReferences).join(", ") ||
        "none (source generators are static metadata only, never executed)",
      roslyn: "not used (needs .NET runtime; own TypeScript parser, no semantic model claim)",
      intel: options.intel?.length
        ? `imported, ${options.intel.length} entries (OSV/NVD/GitHub Advisory correlation only from imported data)`
        : "shipped dataset empty; import OSV/NVD/GitHub Advisory intel to match advisories (none invented)",
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; missing [Authorize] judged against effective configuration",
    });
}

/* ============================ reports ============================ */
function csSeveritySummary(result: AnalysisResult): string {
  const counts = new Map<string, number>();
  for (const f of result.findings) {
    counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .map((s) => `${s}: ${counts.get(s) ?? 0}`).join(" · ");
}
const CS_LIMITATIONS =
  "Own TypeScript C# parser (NOT Roslyn — Roslyn needs the .NET " +
  "runtime, unavailable in the offline phone PWA; no semantic " +
  "model/type-resolution proof, name-based resolution within " +
  "supplied files). Analyzed applications, MSBuild targets, " +
  "source generators and NuGet scripts were never executed and " +
  "packages were never restored. Authorization/configuration " +
  "absence findings are POTENTIAL/manual-review where the " +
  "effective configuration cannot be proven. Shipped advisory " +
  "dataset is empty (imported OSV/NVD/GitHub Advisory intel " +
  "only). SARIF is structurally validated locally; the official " +
  "SARIF validator is unavailable offline.";
export function csharpReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD C# / .NET Security Report",
    analyzerVersion: CSHARP_ANALYZER_VERSION,
    ruleVersion: CSHARP_RULE_VERSION,
    roslynVersion: CSHARP_ROSLYN_VERSION,
    generatedAt: new Date().toISOString(),
    summary: csSeveritySummary(result),
    limitations: CS_LIMITATIONS,
    result,
  }, null, 2);
}
export function csharpReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) =>
    [f.ruleId ?? f.findingId, f])).entries()]
    .map(([id, f]) => {
      const meta = CSHARP_RULE_MAP.get(id);
      return {
        id,
        name: id.replace(/[^A-Za-z0-9]/g, ""),
        shortDescription: { text: (meta?.name.en ?? f.explanation.en)
          .slice(0, 200) },
        fullDescription: { text: meta?.description.en ??
          f.explanation.en },
        help: { text: f.remediation.en },
        properties: { cwe: f.cwe ?? meta?.cwe ?? "",
          severity: f.severity, tags: ["security", "csharp", "dotnet"] },
      };
    });
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "SafePhone BD C# Analyzer",
        version: CSHARP_ANALYZER_VERSION,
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
export function csharpReportCsv(result: AnalysisResult): string {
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
export function csharpReportHtml(result: AnalysisResult): string {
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
    `<title>SafePhone BD C# Report</title></head><body>` +
    `<h1>SafePhone BD — C# / .NET Security Report</h1>` +
    `<h2>Executive summary</h2>` +
    `<p>Analyzer ${CSHARP_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} findings ` +
    `(${csSeveritySummary(result)}). Analyzed code was never executed ` +
    `or uploaded; MSBuild, source generators and NuGet scripts were ` +
    `never run and packages were never restored. Known limitations: ` +
    `${esc(CS_LIMITATIONS)}</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6"><thead><tr>` +
    `<th>Rule</th><th>Severity</th><th>CWE</th><th>Location</th>` +
    `<th>Evidence</th><th>Explanation</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table></body></html>`;
}
/** Real zero-dependency PDF 1.4 generation (same engine as
 * Phase 45-49, paginated text report with computed xref table). */
export function csharpReportPdf(result: AnalysisResult): Uint8Array {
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
    "SafePhone BD - C# / .NET Security Report",
    `Analyzer ${CSHARP_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${csSeveritySummary(result)})`,
    "Analyzed code/MSBuild/source generators/NuGet scripts were never executed.",
    "Own TypeScript parser, NOT Roslyn (no semantic model claim).",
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
export function benchmarkCsharp(files: CsharpFileInput[]): {
  files: number; loc: number; parseMs: number; analyzeMs: number;
  dependencyMs: number; findings: number;
} {
  const loc = files.reduce((n, f) => n + f.code.split(/\r?\n/).length, 0);
  const t0 = performance.now();
  for (const f of files) {
    if (isCsharpSourceFile(f.filename)) parseCsharp(f.code, f.filename);
  }
  const t1 = performance.now();
  const projectResult = analyzeCsharpProject(files);
  const t2 = performance.now();
  analyzeCsharpDependencySpecs(
    files.filter((f) => isCsharpManifest(f.filename)));
  const t3 = performance.now();
  return {
    files: files.length, loc,
    parseMs: Math.round((t1 - t0) * 10) / 10,
    analyzeMs: Math.round((t2 - t1) * 10) / 10,
    dependencyMs: Math.round((t3 - t2) * 10) / 10,
    findings: projectResult.findings.length,
  };
}
