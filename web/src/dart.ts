/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 52 — Professional Dart & Flutter Source Code Security
 * Analyzer.
 *
 * Genuine Dart lexer + recursive-descent/Pratt parser in
 * TypeScript producing a real AST (classes/mixins/extensions/
 * enhanced enums, generics, async/await/Futures, Streams,
 * isolates, null safety, annotations, imports/exports/part,
 * Dart 3 records/patterns/sealed classes/class modifiers,
 * cascades, spread/collection-if/for, string interpolation with
 * parsed holes, named/optional parameters, getters/setters,
 * operators, typedefs, platform channels, dart:ffi), practical
 * flow-sensitive AST data-flow with interprocedural/cross-file
 * summaries, Flutter platform configuration analysis
 * (AndroidManifest, network security config, Info.plist,
 * entitlements, privacy manifests, Firestore rules, Firebase
 * config) and static pub/Gradle/CocoaPods dependency analysis.
 * Runs fully offline (browser PWA + CLI on ARM64); scanned
 * Dart/Flutter code is NEVER executed, pub get / flutter build /
 * project or dependency scripts never run, packages are never
 * installed, source is never uploaded, and no Dart/Flutter SDK
 * is bundled into Android/Web. No LLM, no paid APIs/cloud.
 * Evidence secrets are always redacted. Firebase public client
 * configuration (apiKey/projectId/appId) is distinguished from
 * actual secret credentials (service-account private keys,
 * server keys) — the former is an INFO observation, never a
 * hardcoded-secret finding.
 *
 * Honest limits: the Dart Analyzer package, Analysis Server and
 * element/type analysis need the Dart SDK runtime, unavailable
 * in the offline browser PWA on the phone — so none of them is
 * used and no semantic/element analysis is claimed from syntax
 * parsing. Resolution is name-based with declared-type tracking
 * within supplied files. Configuration inspection does not
 * prove runtime exploitation; absence findings are
 * POTENTIAL/OBSERVATION. A desktop/optional remote Dart
 * Analyzer service is a possible future option only (it would
 * need a separate hosting decision); none is built. Syntax
 * fixtures cover Dart 2.12 null safety, 2.17 super parameters
 * and enhanced enums, and Dart 3.0 records/patterns/sealed
 * classes/class modifiers as genuinely parsed; Flutter support
 * means framework API patterns with dedicated fixtures, not an
 * SDK version claim. Confirmed weaknesses are distinguished
 * from suspicious patterns (POTENTIAL/OBSERVATION). */

export const DART_ANALYZER_VERSION = "2.0.0";
export const DART_RULE_VERSION = "1.0.0";
/** Dart Analyzer package is not used (needs Dart SDK runtime). */
export const DART_ANALYZER_PACKAGE_VERSION = "not used";

const dtLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface DtToken {
  type: "id" | "str" | "num" | "sym" | "eof";
  value: string; line: number; col: number;
  decoded?: string;
  interp?: { parts: string[]; holes: string[] };
}
export interface DtDiagnostic { line: number; col: number; message: string }
export interface DtComment { line: number; endLine: number; text: string }

const DT_MAX_TOKENS = 800000;
const DT_OPS = [
  "?..", "...?", "...", "??=", ">>=", "<<=", "~/=", "=>", "?.",
  "??", "..", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=",
  "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "~/", "++",
  "--", "+", "-", "*", "/", "%", "&", "|", "^", "!", "=", "<",
  ">", "(", ")", "[", "]", "{", "}", ",", ":", ".", "?", "~",
  "@", "#", ";",
];

export function lexDart(code: string): {
  tokens: DtToken[]; diagnostics: DtDiagnostic[];
  comments: DtComment[];
} {
  const tokens: DtToken[] = [];
  const diagnostics: DtDiagnostic[] = [];
  const comments: DtComment[] = [];
  const src = code.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  const isIdStart = (c: string) => /[A-Za-z_$\u0080-\uffff]/.test(c);
  const isIdChar = (c: string) => /[A-Za-z0-9_$\u0080-\uffff]/.test(c);

  const readString = (
    raw: boolean, quote: string, triple: boolean,
    startLine: number, startCol: number,
  ): DtToken => {
    adv((raw ? 1 : 0) + (triple ? 3 : 1));
    const parts: string[] = [];
    const holes: string[] = [];
    let cur = "";
    const endMark = triple ? quote.repeat(3) : quote;
    while (i < src.length) {
      if (src.startsWith(endMark, i)) { adv(endMark.length); break; }
      const c = src[i];
      if (c === "\n" && !triple) {
        diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated string literal" });
        break;
      }
      if (!raw && c === "$") {
        if (src[i + 1] === "{") {
          parts.push(cur); cur = "";
          adv(2);
          let depth = 1;
          let hole = "";
          while (i < src.length && depth > 0) {
            const h = src[i];
            if (h === "'" || h === '"') {
              hole += h; adv(1);
              while (i < src.length && src[i] !== h) {
                if (src[i] === "\\") {
                  hole += src.slice(i, i + 2); adv(2);
                } else { hole += src[i]; adv(1); }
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
        if (/[A-Za-z_]/.test(src[i + 1] ?? "")) {
          parts.push(cur); cur = "";
          let j = i + 1;
          while (j < src.length && /[A-Za-z0-9_]/.test(src[j])) j++;
          holes.push(src.slice(i + 1, j));
          adv(j - i);
          continue;
        }
      }
      if (!raw && c === "\\") {
        const esc = src[i + 1] ?? "";
        const map: Record<string, string> = {
          n: "\n", t: "\t", r: "\r", "\\": "\\", "'": "'",
          '"': '"', "$": "$", b: "\b", f: "\f", v: "\v", "0": "\0",
        };
        if (esc === "u" && src[i + 2] === "{") {
          const close = src.indexOf("}", i + 3);
          if (close > 0) {
            const cp = parseInt(src.slice(i + 3, close), 16);
            cur += Number.isFinite(cp) ? String.fromCodePoint(cp) : "";
            adv(close - i + 1);
            continue;
          }
        }
        if (esc === "x") {
          const cp = parseInt(src.slice(i + 2, i + 4), 16);
          cur += Number.isFinite(cp) ? String.fromCharCode(cp) : "";
          adv(4);
          continue;
        }
        cur += map[esc] ?? esc;
        adv(2);
        continue;
      }
      cur += c;
      adv(1);
    }
    parts.push(cur);
    const decoded = parts.join("");
    return {
      type: "str", value: decoded, decoded,
      line: startLine, col: startCol,
      ...(holes.length ? { interp: { parts, holes } } : {}),
    };
  };

  while (i < src.length) {
    const c = src[i];
    if (c === " " || c === "\t" || c === "\n") { adv(1); continue; }
    const startLine = line, startCol = col();
    if (src.startsWith("//", i)) {
      const end = src.indexOf("\n", i);
      const text = src.slice(i, end < 0 ? src.length : end);
      comments.push({ line: startLine, endLine: startLine, text });
      adv(text.length);
      continue;
    }
    if (src.startsWith("/*", i)) {
      let depth = 0;
      const from = i;
      while (i < src.length) {
        if (src.startsWith("/*", i)) { depth++; adv(2); }
        else if (src.startsWith("*/", i)) {
          depth--; adv(2);
          if (depth === 0) break;
        } else adv(1);
      }
      comments.push({ line: startLine, endLine: line,
        text: src.slice(from, i) });
      continue;
    }
    // raw string r'...' / r"..." (also triple)
    if (c === "r" && (src[i + 1] === "'" || src[i + 1] === '"')) {
      const q = src[i + 1];
      const triple = src.startsWith(q.repeat(3), i + 1);
      tokens.push(readString(true, q, triple, startLine, startCol));
      if (tokens.length > DT_MAX_TOKENS) break;
      continue;
    }
    if (c === "'" || c === '"') {
      const triple = src.startsWith(c.repeat(3), i);
      tokens.push(readString(false, c, triple, startLine, startCol));
      if (tokens.length > DT_MAX_TOKENS) break;
      continue;
    }
    if (/[0-9]/.test(c) ||
        (c === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      let j = i;
      if (src.startsWith("0x", i) || src.startsWith("0X", i)) {
        j = i + 2;
        while (j < src.length && /[0-9a-fA-F_]/.test(src[j])) j++;
      } else {
        while (j < src.length && /[0-9_]/.test(src[j])) j++;
        if (src[j] === "." && /[0-9]/.test(src[j + 1] ?? "")) {
          j++;
          while (j < src.length && /[0-9_]/.test(src[j])) j++;
        }
        if (src[j] === "e" || src[j] === "E") {
          let k = j + 1;
          if (src[k] === "+" || src[k] === "-") k++;
          if (/[0-9]/.test(src[k] ?? "")) {
            j = k;
            while (j < src.length && /[0-9_]/.test(src[j])) j++;
          }
        }
      }
      tokens.push({ type: "num", value: src.slice(i, j),
        line: startLine, col: startCol });
      adv(j - i);
      continue;
    }
    if (isIdStart(c)) {
      let j = i;
      while (j < src.length && isIdChar(src[j])) j++;
      tokens.push({ type: "id", value: src.slice(i, j),
        line: startLine, col: startCol });
      adv(j - i);
      continue;
    }
    const op = DT_OPS.find((o) => src.startsWith(o, i));
    if (op) {
      tokens.push({ type: "sym", value: op,
        line: startLine, col: startCol });
      adv(op.length);
      continue;
    }
    adv(1);
  }
  tokens.push({ type: "eof", value: "", line, col: col() });
  return { tokens, diagnostics, comments };
}

/* ============================ AST ============================ */
export interface DtNode {
  kind: string;
  name?: string;
  value?: string;
  line: number; col: number;
  children: DtNode[];
  extra?: Record<string, unknown>;
}
export interface DtParam {
  name: string; type: string; named: boolean; required: boolean;
  line: number;
}
export interface DtUnit {
  filename: string;
  code: string;
  lines: string[];
  program: DtNode;
  imports: string[];
  types: DtNode[];
  functions: DtNode[];
  fields: DtNode[];
  declarations: number;
  diagnostics: DtDiagnostic[];
  comments: DtComment[];
  languageHints: string[];
  platforms: string[];
}
export function walkDart(n: DtNode, visit: (n: DtNode) => void): void {
  visit(n);
  for (const c of n.children) walkDart(c, visit);
}

const DT_MODIFIERS = new Set([
  "abstract", "sealed", "base", "interface", "final", "mixin",
  "static", "late", "const", "external", "override", "covariant",
  "required", "factory", "get", "set", "operator", "async",
  "sync", "await", "yield", "extension", "typedef", "enum",
  "class", "void", "dynamic", "never", "var", "final",
]);
const DT_BIN_PREC: Record<string, number> = {
  "??": 1, "||": 2, "&&": 3, "==": 4, "!=": 4,
  "<": 5, ">": 5, "<=": 5, ">=": 5, "is": 5, "as": 5,
  "|": 6, "^": 7, "&": 8, "<<": 9, ">>": 9,
  "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "~/": 11,
};
const DT_ASSIGN_OPS = new Set([
  "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=",
  ">>=", "~/=", "??=",
]);

class DartParser {
  toks: DtToken[];
  pos = 0;
  diagnostics: DtDiagnostic[] = [];
  imports: string[] = [];
  types: DtNode[] = [];
  functions: DtNode[] = [];
  fields: DtNode[] = [];
  hints = new Set<string>();
  depth = 0;

  constructor(toks: DtToken[]) { this.toks = toks; }
  peek(k = 0): DtToken {
    return this.toks[Math.min(this.pos + k, this.toks.length - 1)];
  }
  next(): DtToken {
    const t = this.peek();
    if (this.pos < this.toks.length - 1) this.pos++;
    return t;
  }
  at(v: string): boolean { return this.peek().value === v; }
  eat(v: string): boolean {
    if (this.at(v)) { this.next(); return true; }
    return false;
  }
  expect(v: string): boolean {
    if (this.eat(v)) return true;
    const t = this.peek();
    this.diagnostics.push({ line: t.line, col: t.col,
      message: `parser recovery: expected '${v}'` });
    return false;
  }
  node(kind: string, t: DtToken | DtNode, children: DtNode[] = [],
       name?: string, value?: string,
       extra?: Record<string, unknown>): DtNode {
    return { kind, line: t.line, col: t.col, children,
      ...(name !== undefined ? { name } : {}),
      ...(value !== undefined ? { value } : {}),
      ...(extra ? { extra } : {}) };
  }

  parseUnit(): DtNode {
    const start = this.peek();
    const children: DtNode[] = [];
    let guard = 0;
    while (this.peek().type !== "eof" && guard++ < 200000) {
      const before = this.pos;
      const decl = this.parseTopLevel();
      if (decl) children.push(decl);
      if (this.pos === before) {
        const t = this.next();
        this.diagnostics.push({ line: t.line, col: t.col,
          message: "parser recovery: skipped token" });
      }
    }
    return this.node("program", start, children);
  }

  skipBalanced(open: string, close: string): DtToken[] {
    const out: DtToken[] = [];
    if (!this.eat(open)) return out;
    let depth = 1;
    while (this.peek().type !== "eof" && depth > 0) {
      const t = this.next();
      if (t.value === open) depth++;
      else if (t.value === close) {
        depth--;
        if (depth === 0) break;
      }
      out.push(t);
    }
    return out;
  }
  /** Skip a <...> generic argument/parameter list if present. */
  skipGenerics(): string {
    if (!this.at("<")) return "";
    // Heuristic: generics end before '(' '{' '=' ';' at depth 0.
    let depth = 0;
    let parenDepth = 0;
    const parts: string[] = [];
    const save = this.pos;
    while (this.peek().type !== "eof") {
      const t = this.peek();
      if (t.value === "(") parenDepth++;
      else if (t.value === ")") parenDepth--;
      if (t.value === "<" && parenDepth === 0) depth++;
      else if (t.value === ">" && parenDepth === 0) {
        depth--;
        this.next();
        if (depth === 0) return parts.join(" ");
        continue;
      } else if (t.value === ">>") {
        depth -= 2;
        this.next();
        if (depth <= 0) return parts.join(" ");
        continue;
      } else if (depth === 1 && parenDepth === 0 &&
          ["{", "=", ";", "=>"].includes(t.value)) {
        break;
      }
      parts.push(t.value);
      this.next();
      if (parts.length > 200) break;
    }
    this.pos = save;
    return "";
  }
  /** Consume a type if one is present; returns its text or "". */
  tryType(): string {
    const save = this.pos;
    const parts: string[] = [];
    // record type / function type starting with '('
    if (this.at("(")) {
      const inner = this.skipBalanced("(", ")");
      parts.push(`(${inner.map((t) => t.value).join(" ")})`);
      if (this.at("?")) { this.next(); parts.push("?"); }
      return parts.join("");
    }
    const t = this.peek();
    if (t.type !== "id") return "";
    parts.push(this.next().value);
    // qualified name a.b.C (only when followed by more type-ish)
    while (this.at(".") && this.peek(1).type === "id" &&
           this.peek(2).value !== "(") {
      // could be member access in expression; only treat as type
      // when next-next suggests declaration context
      const after = this.peek(2).value;
      if (["<", "?", "(", "{", "[", ",", ")", ";", "=", "extends",
           "implements", "with", "on"].includes(after) ||
          this.peek(2).type === "id") {
        this.next();
        parts.push(".", this.next().value);
      } else break;
    }
    const gen = this.skipGenerics();
    if (gen) parts.push(`<${gen}>`);
    if (this.at("?")) { this.next(); parts.push("?"); }
    // function type: ReturnType Function(params)
    if (this.at("Function")) {
      parts.push(" ", this.next().value);
      this.skipGenerics();
      if (this.at("(")) {
        const inner = this.skipBalanced("(", ")");
        parts.push(`(${inner.map((x) => x.value).join(" ")})`);
      }
      if (this.at("?")) { this.next(); parts.push("?"); }
    }
    if (!parts.length) { this.pos = save; return ""; }
    return parts.join("");
  }

  parseAnnotations(): string[] {
    const attrs: string[] = [];
    while (this.at("@")) {
      this.next();
      let name = "";
      while (this.peek().type === "id") {
        name += (name ? "." : "") + this.next().value;
        if (!this.eat(".")) break;
      }
      attrs.push(name);
      if (this.at("(")) this.skipBalanced("(", ")");
    }
    return attrs;
  }
  parseModifiers(): string[] {
    const mods: string[] = [];
    for (;;) {
      const v = this.peek().value;
      if (["abstract", "sealed", "base", "interface", "final",
           "static", "late", "external", "factory", "covariant",
           "const"].includes(v) &&
          // 'final'/'const' can start a variable declaration;
          // still a modifier here, caller decides
          !(v === "const" && this.peek(1).value === "(")) {
        // class modifiers (Dart 3)
        if (["sealed", "base", "interface"].includes(v)) {
          this.hints.add("Dart 3.0 class modifiers (sealed/base/interface)");
        }
        mods.push(this.next().value);
        continue;
      }
      if (v === "mixin" && this.peek(1).value === "class") {
        this.hints.add("Dart 3.0 mixin class");
        mods.push(this.next().value);
        continue;
      }
      break;
    }
    return mods;
  }

  parseTopLevel(): DtNode | null {
    const attrs = this.parseAnnotations();
    const t = this.peek();
    if (t.type === "eof") return null;
    if (["import", "export", "part", "library"].includes(t.value)) {
      return this.parseDirective();
    }
    const mods = this.parseModifiers();
    const kw = this.peek().value;
    if (kw === "class" || kw === "mixin" || kw === "extension" ||
        kw === "enum") {
      return this.parseTypeDecl(attrs, mods, "");
    }
    if (kw === "typedef") return this.parseTypedef(attrs, mods);
    // Pasted snippets may contain top-level statements (not valid
    // Dart compilation units, but common in the Source tool).
    // Parse them into a synthetic function so data-flow still runs.
    if (this.looksLikeTopLevelStatement()) {
      const stmt = this.parseStatement();
      if (stmt) {
        const fn = this.node("function", t,
          [this.node("block", t, [stmt])], "<top-level>",
          undefined, { attrs, modifiers: mods, enclosing: "",
            params: [], returnType: "" });
        this.functions.push(fn);
        return fn;
      }
    }
    return this.parseMember(attrs, mods, "");
  }

  looksLikeTopLevelStatement(): boolean {
    const t = this.peek();
    if (["await", "return", "if", "for", "while", "do", "try",
         "switch", "throw", "assert", "yield"].includes(t.value)) {
      return true;
    }
    if (t.type !== "id") return false;
    // name(...)  ;  -> call statement (name(...) { } is a decl)
    // name.member = ... ; -> assignment statement
    // name.member(...) ; -> method call statement
    let depth = 0;
    for (let k = this.pos + 1; k < this.toks.length; k++) {
      const v = this.toks[k].value;
      if (v === "(" || v === "[" || v === "{") {
        if (v === "{" && depth === 0) return false;
        depth++;
      } else if (v === ")" || v === "]" || v === "}") {
        depth--;
        if (depth < 0) return false;
        if (depth === 0 && v === ")") {
          const after = this.toks[k + 1]?.value;
          return after === ";" || after === "." ||
            after === "?." || after === "..";
        }
      } else if (depth === 0 && v === "=") {
        return true;
      } else if (depth === 0 &&
          (v === ";" || v === "=>")) {
        return v === ";";
      }
    }
    return false;
  }

  parseDirective(): DtNode {
    const t = this.next();
    const kind = t.value;
    let uri = "";
    const children: DtNode[] = [];
    if (this.peek().type === "str") {
      uri = this.next().decoded ?? "";
      if (kind === "import" || kind === "export") {
        this.imports.push(uri);
      }
    } else if (this.peek().type === "id") {
      // library name / part of name
      const parts: string[] = [];
      while (this.peek().type === "id" || this.at(".")) {
        parts.push(this.next().value);
      }
      uri = parts.join("");
      if (kind === "part") this.hints.add("part/part of libraries");
    }
    // as / show / hide / deferred / if (...) config imports
    while (!this.at(";") && this.peek().type !== "eof") {
      if (this.at("(")) { this.skipBalanced("(", ")"); continue; }
      const tok = this.next();
      if (tok.value === "deferred") {
        this.hints.add("deferred import");
      }
      children.push(this.node("directivePart", tok, [], tok.value));
    }
    this.eat(";");
    return this.node("directive", t, children, kind, uri);
  }

  parseTypedef(attrs: string[], mods: string[]): DtNode {
    const t = this.next(); // typedef
    const nameTok = this.peek();
    const name = nameTok.type === "id" ? this.next().value : "";
    this.skipGenerics();
    if (this.eat("=")) {
      // alias target: type or function type
      this.tryType();
      if (this.at("(")) this.skipBalanced("(", ")");
    } else if (this.at("(")) {
      this.skipBalanced("(", ")");
    }
    this.eat(";");
    const n = this.node("typedef", t, [], name, undefined,
      { attrs, modifiers: mods });
    this.types.push(n);
    return n;
  }

  parseTypeDecl(attrs: string[], mods: string[],
                enclosing: string): DtNode {
    const kwTok = this.next();
    const kw = kwTok.value;
    let name = "";
    // extension on Type / extension Name on Type
    if (kw === "extension") {
      if (this.peek().type === "id" && this.peek().value !== "on") {
        name = this.next().value;
      }
      this.skipGenerics();
      if (this.eat("on")) this.tryType();
    } else {
      if (this.peek().type === "id") name = this.next().value;
      this.skipGenerics();
    }
    const bases: string[] = [];
    // extends / with / implements / on clauses
    for (;;) {
      const v = this.peek().value;
      if (["extends", "with", "implements", "on"].includes(v)) {
        this.next();
        for (;;) {
          const bt = this.tryType();
          if (bt) bases.push(bt);
          if (!this.eat(",")) break;
        }
        continue;
      }
      break;
    }
    const children: DtNode[] = [];
    if (this.eat("{")) {
      if (kw === "enum") {
        // enum values (enhanced enums may have args/fields/methods)
        let guard = 0;
        while (!this.at("}") && this.peek().type !== "eof" &&
               guard++ < 5000) {
          const before = this.pos;
          const a2 = this.parseAnnotations();
          if (this.peek().type === "id" &&
              [",", "(", ";", "}"].includes(this.peek(1).value) &&
              !["final", "const", "static", "void", "get", "set"]
                .includes(this.peek().value)) {
            const vt = this.next();
            const args: DtNode[] = [];
            if (this.at("(")) args.push(...this.parseArgs());
            children.push(this.node("enumValue", vt, args, vt.value,
              undefined, { attrs: a2 }));
            if (this.eat(";")) {
              this.hints.add("Dart 2.17 enhanced enums");
              break;
            }
            this.eat(",");
            continue;
          }
          if (this.pos === before) break;
          // fall through to members after ';'
          break;
        }
      }
      let guard = 0;
      while (!this.at("}") && this.peek().type !== "eof" &&
             guard++ < 100000) {
        const before = this.pos;
        const a2 = this.parseAnnotations();
        const m2 = this.parseModifiers();
        const kw2 = this.peek().value;
        let member: DtNode | null;
        if (["class", "mixin", "extension", "enum"].includes(kw2)) {
          member = this.parseTypeDecl(a2, m2, name);
        } else if (kw2 === "typedef") {
          member = this.parseTypedef(a2, m2);
        } else {
          member = this.parseMember(a2, m2, name);
        }
        if (member) children.push(member);
        if (this.pos === before) {
          const bad = this.next();
          this.diagnostics.push({ line: bad.line, col: bad.col,
            message: "parser recovery: skipped token in type body" });
        }
      }
      this.expect("}");
    } else {
      this.eat(";");
    }
    const n = this.node(kw, kwTok, children, name, undefined,
      { attrs, modifiers: mods, bases, enclosing });
    this.types.push(n);
    return n;
  }

  parseParams(): DtParam[] {
    const params: DtParam[] = [];
    if (!this.eat("(")) return params;
    let named = false;
    let guard = 0;
    while (!this.at(")") && this.peek().type !== "eof" &&
           guard++ < 10000) {
      if (this.eat("{")) { named = true; continue; }
      if (this.eat("[")) { continue; }
      if (this.at("}") || this.at("]")) { this.next(); continue; }
      if (this.eat(",")) continue;
      const startTok = this.peek();
      this.parseAnnotations();
      let required = false;
      if (this.at("required")) {
        required = true;
        this.next();
        this.hints.add("Dart 2.12 null safety (required named parameters)");
      }
      if (this.at("covariant")) this.next();
      // this.x / super.x formal parameters
      if ((this.at("this") || this.at("super")) &&
          this.peek(1).value === ".") {
        const formalKw = this.peek().value;
        this.next(); this.next();
        const nm = this.peek().type === "id" ? this.next().value : "";
        if (formalKw === "super") {
          this.hints.add("Dart 2.17 super parameters");
        }
        this.skipGenerics();
        if (this.at("(")) this.skipBalanced("(", ")");
        params.push({ name: nm, type: "", named, required,
          line: startTok.line });
      } else {
        const save = this.pos;
        const typeText = this.tryType();
        let nm = "";
        if (this.peek().type === "id") {
          nm = this.next().value;
        } else if (typeText && !typeText.includes(" ") &&
                   !typeText.includes("<") && !typeText.includes(".")) {
          // single identifier was the parameter name, no type
          nm = typeText;
        } else {
          this.pos = save;
          if (this.peek().type === "id") nm = this.next().value;
        }
        // function-typed parameter name(params)
        if (this.at("(")) this.skipBalanced("(", ")");
        params.push({ name: nm, type: nm === typeText ? "" : typeText,
          named, required, line: startTok.line });
      }
      if (this.eat("=") || this.eat(":")) {
        this.parseExpression();
      }
      this.eat(",");
    }
    this.expect(")");
    return params;
  }

  /** Parse a member: constructor, method, getter/setter, field,
   * top-level function or variable. */
  parseMember(attrs: string[], mods: string[],
              enclosing: string): DtNode | null {
    const start = this.peek();
    if (start.type === "eof" || start.value === "}") return null;
    const isConst = mods.includes("const");
    const isFinal = mods.includes("final");
    // var/final/late/const variable declaration
    if (["var", "final", "late"].includes(start.value) ||
        (isConst && this.peek().type === "id")) {
      return this.parseVarDecl(attrs, mods, enclosing, true);
    }
    // typed getter: String get shout => ...
    if (start.type === "id" && this.peek(1).value === "get" &&
        this.peek(2).type === "id") {
      const returnType = this.next().value;
      this.next(); // get
      const nameTok = this.next();
      const body = this.parseFunctionBody();
      const fn = this.node("function", start,
        body ? [body] : [], nameTok.value, undefined,
        { attrs, modifiers: mods, enclosing, params: [],
          returnType, isGetter: true });
      this.functions.push(fn);
      return fn;
    }
    // getter / setter / operator
    if (start.value === "get" && this.peek(1).type === "id") {
      this.next();
      const nameTok = this.next();
      const body = this.parseFunctionBody();
      const fn = this.node("function", start,
        body ? [body] : [], nameTok.value, undefined,
        { attrs, modifiers: mods, enclosing, params: [],
          returnType: "", isGetter: true });
      this.functions.push(fn);
      return fn;
    }
    if (start.value === "set" && this.peek(1).type === "id") {
      this.next();
      const nameTok = this.next();
      const params = this.parseParams();
      const body = this.parseFunctionBody();
      const fn = this.node("function", start,
        body ? [body] : [], nameTok.value, undefined,
        { attrs, modifiers: mods, enclosing, params,
          returnType: "void", isSetter: true });
      this.functions.push(fn);
      return fn;
    }
    if (start.value === "operator") {
      this.next();
      const opTok = this.next();
      const params = this.parseParams();
      const body = this.parseFunctionBody();
      const fn = this.node("function", start,
        body ? [body] : [], `operator${opTok.value}`, undefined,
        { attrs, modifiers: mods, enclosing, params,
          returnType: "" });
      this.functions.push(fn);
      return fn;
    }
    // Lookahead: [type] name (  => function/constructor
    //            name (          => function/constructor
    //            name . name (  => named constructor
    const save = this.pos;
    let returnType = "";
    let name = "";
    let nameTok = start;
    const typeText = this.tryType();
    if (this.peek().type === "id" && this.peek(1).value === "(") {
      returnType = typeText;
      nameTok = this.next();
      name = nameTok.value;
    } else if (typeText && this.at("(") &&
               !typeText.includes(" ") && !typeText.includes("<") &&
               !typeText.includes("?")) {
      name = typeText;
      nameTok = start;
    } else if (typeText && this.at(".") &&
               this.peek(1).type === "id" &&
               this.peek(2).value === "(") {
      // named constructor Class.name(...) or factory
      name = typeText;
      nameTok = start;
      this.next();
      name = `${typeText}.${this.next().value}`;
    } else if (typeText && (this.at("get") || this.at("set")) &&
               this.peek(1).type === "id") {
      // Type get name => ...
      returnType = typeText;
      const kindTok = this.next();
      nameTok = this.next();
      name = nameTok.value;
      const params = kindTok.value === "set" ? this.parseParams() : [];
      const body = this.parseFunctionBody();
      const fn = this.node("function", start,
        body ? [body] : [], name, undefined,
        { attrs, modifiers: mods, enclosing, params,
          returnType, isGetter: kindTok.value === "get",
          isSetter: kindTok.value === "set" });
      this.functions.push(fn);
      return fn;
    } else {
      this.pos = save;
      return this.parseVarDecl(attrs, mods, enclosing, false);
    }
    this.skipGenerics();
    const params = this.parseParams();
    // constructor initializers : super(...), this.x = ...
    const initChildren: DtNode[] = [];
    if (this.eat(":")) {
      let guard = 0;
      while (!this.at("{") && !this.at(";") && !this.at("=>") &&
             this.peek().type !== "eof" && guard++ < 1000) {
        initChildren.push(this.parseExpression());
        if (!this.eat(",")) break;
      }
    }
    // async / async* / sync* markers
    if (this.at("async") || this.at("sync")) {
      this.next();
      this.eat("*");
    }
    const body = this.parseFunctionBody();
    const isCtor = enclosing !== "" &&
      (name === enclosing || name.startsWith(`${enclosing}.`));
    const fn = this.node("function", nameTok,
      [...initChildren, ...(body ? [body] : [])], name, undefined,
      { attrs, modifiers: mods, enclosing, params, returnType,
        isConstructor: isCtor });
    this.functions.push(fn);
    return fn;
  }

  parseFunctionBody(): DtNode | null {
    if (this.eat("=>")) {
      const expr = this.parseExpression();
      this.eat(";");
      const wrap = this.node("block", expr, [
        this.node("return", expr, [expr]),
      ]);
      return wrap;
    }
    if (this.at("{")) return this.parseBlock();
    this.eat(";");
    return null;
  }

  parseVarDecl(attrs: string[], mods: string[], enclosing: string,
               explicitKeyword: boolean): DtNode | null {
    const start = this.peek();
    let declKind = "";
    if (["var", "final", "late", "const"].includes(start.value)) {
      declKind = this.next().value;
      if (declKind === "late") {
        this.hints.add("Dart 2.12 null safety (late)");
        if (this.at("final")) { this.next(); declKind = "late final"; }
      }
    }
    // optional type after var/final/late/const, or leading type
    let typeText = "";
    const save = this.pos;
    const maybeType = this.tryType();
    if (maybeType && this.peek().type === "id") {
      typeText = maybeType;
    } else if (maybeType && this.at("(") && declKind) {
      // record destructuring var (a, b) = ...
      this.pos = save;
    } else if (!explicitKeyword && maybeType &&
               (this.at("=") || this.at(";") || this.at(","))) {
      // single identifier field: name = ... / name;
      // handled below by rewinding
      this.pos = save;
    } else if (explicitKeyword && maybeType) {
      // var name = ... : maybeType was actually the name
      this.pos = save;
    } else if (!explicitKeyword) {
      this.pos = save;
      typeText = this.tryType();
      if (typeText && this.peek().type !== "id" &&
          !this.at("(")) {
        // not a declaration we understand; expression statement
        this.pos = save;
        const expr = this.parseExpression();
        this.eat(";");
        return this.node("exprStmt", start, [expr]);
      }
      if (typeText && this.at("(")) {
        // record pattern or function-like; rewind
        this.pos = save;
        typeText = "";
      }
    }
    const children: DtNode[] = [];
    // record destructuring pattern
    if (this.at("(")) {
      const inner = this.skipBalanced("(", ")");
      const names = inner.filter((t) => t.type === "id")
        .map((t) => t.value);
      this.hints.add("Dart 3.0 records/patterns");
      let init: DtNode | undefined;
      if (this.eat("=")) init = this.parseExpression();
      this.eat(";");
      const field = this.node("field", start,
        init ? [init] : [], names.join(","), undefined,
        { attrs, modifiers: mods, enclosing, type: typeText,
          declKind, patternNames: names });
      this.fields.push(field);
      return field;
    }
    let firstName = "";
    let guard = 0;
    while (guard++ < 100) {
      const nameTok = this.peek();
      if (nameTok.type !== "id") break;
      this.next();
      if (!firstName) firstName = nameTok.value;
      let init: DtNode | undefined;
      if (this.eat("=")) init = this.parseExpression();
      const field = this.node("field", nameTok,
        init ? [init] : [], nameTok.value, undefined,
        { attrs, modifiers: mods, enclosing, type: typeText,
          declKind });
      this.fields.push(field);
      children.push(field);
      if (!this.eat(",")) break;
    }
    this.eat(";");
    if (!children.length) {
      // recovery: parse as expression statement
      const expr = this.parseExpression();
      this.eat(";");
      return this.node("exprStmt", start, [expr]);
    }
    if (children.length === 1) return children[0];
    return this.node("fieldGroup", start, children, firstName,
      undefined, { attrs, modifiers: mods, enclosing });
  }

  parseBlock(): DtNode {
    const start = this.peek();
    this.expect("{");
    const children: DtNode[] = [];
    let guard = 0;
    while (!this.at("}") && this.peek().type !== "eof" &&
           guard++ < 100000) {
      const before = this.pos;
      const stmt = this.parseStatement();
      if (stmt) children.push(stmt);
      if (this.pos === before) {
        const bad = this.next();
        this.diagnostics.push({ line: bad.line, col: bad.col,
          message: "parser recovery: skipped token in block" });
      }
    }
    this.expect("}");
    return this.node("block", start, children);
  }

  parseStatement(): DtNode | null {
    const t = this.peek();
    if (t.value === "{") return this.parseBlock();
    if (t.value === ";") { this.next(); return null; }
    if (t.value === "if") return this.parseIf();
    if (t.value === "for") return this.parseFor();
    if (t.value === "while") {
      this.next();
      const cond = this.parseParenExpr();
      const body = this.parseStatement();
      return this.node("while", t,
        [cond, ...(body ? [body] : [])]);
    }
    if (t.value === "do") {
      this.next();
      const body = this.parseStatement();
      const children: DtNode[] = body ? [body] : [];
      if (this.eat("while")) children.push(this.parseParenExpr());
      this.eat(";");
      return this.node("doWhile", t, children);
    }
    if (t.value === "switch") return this.parseSwitch();
    if (t.value === "try") return this.parseTry();
    if (t.value === "return" || t.value === "yield") {
      this.next();
      if (this.at("*")) this.next();
      const children: DtNode[] = [];
      if (!this.at(";") && !this.at("}")) {
        children.push(this.parseExpression());
      }
      this.eat(";");
      return this.node(t.value, t, children);
    }
    if (t.value === "throw" || t.value === "rethrow") {
      this.next();
      const children: DtNode[] = [];
      if (!this.at(";") && !this.at("}")) {
        children.push(this.parseExpression());
      }
      this.eat(";");
      return this.node("throw", t, children);
    }
    if (t.value === "break" || t.value === "continue") {
      this.next();
      if (this.peek().type === "id") this.next();
      this.eat(";");
      return this.node(t.value, t, []);
    }
    if (t.value === "assert") {
      this.next();
      const args = this.at("(") ? this.parseArgs() : [];
      this.eat(";");
      return this.node("assert", t, args);
    }
    // local function declaration: [type] name(params) body
    // (only when body follows, to avoid eating calls)
    {
      const save = this.pos;
      const attrs = this.parseAnnotations();
      const mods = this.parseModifiers();
      const kw = this.peek().value;
      if (["class", "mixin", "extension", "enum"].includes(kw)) {
        return this.parseTypeDecl(attrs, mods, "");
      }
      // variable declaration keywords
      if (["var", "final", "late", "const"].includes(this.peek().value)) {
        return this.parseVarDecl(attrs, mods, "", true);
      }
      // typed local declaration lookahead:
      // Type name (=|;|,) or Type name ( params ) { / =>
      const typeSave = this.pos;
      const typeText = this.tryType();
      if (typeText && this.peek().type === "id") {
        const afterName = this.peek(1).value;
        if (["=", ";", ","].includes(afterName)) {
          this.pos = typeSave;
          return this.parseVarDecl(attrs, mods, "", false);
        }
        if (afterName === "(") {
          // could be local function; check for body after params
          const fnSave = this.pos;
          const nameTok = this.next();
          this.skipGenerics();
          const params = this.parseParams();
          if (this.at("async") || this.at("sync")) {
            this.next(); this.eat("*");
          }
          if (this.at("{") || this.at("=>")) {
            const body = this.parseFunctionBody();
            const fn = this.node("function", nameTok,
              body ? [body] : [], nameTok.value, undefined,
              { attrs, modifiers: mods, enclosing: "", params,
                returnType: typeText, isLocal: true });
            this.functions.push(fn);
            return fn;
          }
          this.pos = fnSave;
        }
      }
      this.pos = save;
    }
    const expr = this.parseExpression();
    this.eat(";");
    return this.node("exprStmt", t, [expr]);
  }

  parseParenExpr(): DtNode {
    const start = this.peek();
    this.expect("(");
    // declaration in condition: if (var x = ...) / if-case
    let expr: DtNode;
    if (["var", "final"].includes(this.peek().value)) {
      const decl = this.parseVarDecl([], [], "", true);
      expr = decl ?? this.node("literal", start, [], undefined, "true");
      // parseVarDecl eats ';' if present; condition ends at ')'
    } else {
      expr = this.parseExpression();
    }
    if (this.at("case")) {
      // if-case pattern: skip pattern tokens to matching ')'
      this.hints.add("Dart 3.0 patterns (if-case)");
      let depth = 0;
      while (this.peek().type !== "eof") {
        const tok = this.peek();
        if (tok.value === "(" || tok.value === "[" ||
            tok.value === "{") depth++;
        else if (tok.value === ")" && depth === 0) break;
        else if (tok.value === ")" || tok.value === "]" ||
                 tok.value === "}") depth--;
        this.next();
      }
    }
    // for-loop style remnants inside parens are handled by caller
    this.expect(")");
    return expr;
  }

  parseIf(): DtNode {
    const t = this.next();
    const cond = this.parseParenExpr();
    const then = this.parseStatement();
    const children: DtNode[] = [cond, ...(then ? [then] : [])];
    if (this.eat("else")) {
      const els = this.parseStatement();
      if (els) children.push(els);
    }
    return this.node("if", t, children);
  }

  parseFor(): DtNode {
    const t = this.next();
    if (this.at("await")) this.next();
    this.expect("(");
    const children: DtNode[] = [];
    // init: declaration or expression, possibly `x in iterable`
    if (!this.at(";")) {
      if (["var", "final", "late", "const"].includes(this.peek().value)) {
        // parse declarator without consuming the for ';' logic:
        // reuse var decl but it stops at ';' or 'in' expression
        const save = this.pos;
        const declKind = this.next().value;
        const typeSave = this.pos;
        const typeText = this.tryType();
        let nameTok = this.peek();
        if (!(typeText && nameTok.type === "id")) {
          this.pos = typeSave;
          nameTok = this.peek();
          if (nameTok.type === "id") this.next();
        } else {
          this.next();
        }
        const field = this.node("field", nameTok, [],
          nameTok.value, undefined,
          { attrs: [], modifiers: [], enclosing: "",
            type: typeText, declKind });
        this.fields.push(field);
        children.push(field);
        void save;
      } else {
        // typed declaration Type name ... or plain expression
        const save = this.pos;
        const typeText = this.tryType();
        if (typeText && this.peek().type === "id" &&
            ["in", "=", ";"].includes(this.peek(1).value)) {
          const nameTok = this.next();
          const field = this.node("field", nameTok, [],
            nameTok.value, undefined,
            { attrs: [], modifiers: [], enclosing: "",
              type: typeText, declKind: "" });
          this.fields.push(field);
          children.push(field);
        } else {
          this.pos = save;
          children.push(this.parseExpression());
        }
      }
    }
    if (this.eat("in")) {
      children.push(this.parseExpression());
    } else {
      // classic for: init already parsed (may include assignment);
      // consume ; cond ; update
      if (this.at("=")) {
        // init was `var x` handled above without initializer
        this.next();
        children.push(this.parseExpression());
      }
      this.eat(";");
      if (!this.at(";")) children.push(this.parseExpression());
      this.eat(";");
      while (!this.at(")") && this.peek().type !== "eof") {
        children.push(this.parseExpression());
        if (!this.eat(",")) break;
      }
    }
    this.expect(")");
    const body = this.parseStatement();
    if (body) children.push(body);
    return this.node("for", t, children);
  }

  parseSwitch(): DtNode {
    const t = this.next();
    const subject = this.parseParenExpr();
    const children: DtNode[] = [subject];
    this.expect("{");
    let guard = 0;
    while (!this.at("}") && this.peek().type !== "eof" &&
           guard++ < 100000) {
      if (this.at("case") || this.at("default")) {
        const caseTok = this.next();
        // pattern / expression until ':' or 'when' guard or '=>'
        const caseChildren: DtNode[] = [];
        if (caseTok.value === "case") {
          // pattern tokens: parse expression-ish, tolerant
          const save = this.pos;
          try {
            caseChildren.push(this.parseExpression());
          } catch {
            this.pos = save;
          }
          if (this.at("when")) {
            this.hints.add("Dart 3.0 patterns (when guard)");
            this.next();
            caseChildren.push(this.parseExpression());
          }
        }
        if (this.eat("=>")) {
          caseChildren.push(this.parseExpression());
          this.eat(",");
          children.push(this.node("case", caseTok, caseChildren));
          continue;
        }
        this.expect(":");
        const stmts: DtNode[] = [];
        let inner = 0;
        while (!this.at("case") && !this.at("default") &&
               !this.at("}") && this.peek().type !== "eof" &&
               inner++ < 100000) {
          const before = this.pos;
          const stmt = this.parseStatement();
          if (stmt) stmts.push(stmt);
          if (this.pos === before) this.next();
        }
        children.push(this.node("case", caseTok,
          [...caseChildren, ...stmts]));
        continue;
      }
      const before = this.pos;
      const stmt = this.parseStatement();
      if (stmt) children.push(stmt);
      if (this.pos === before) this.next();
    }
    this.expect("}");
    return this.node("switch", t, children);
  }

  parseTry(): DtNode {
    const t = this.next();
    const children: DtNode[] = [];
    if (this.at("{")) children.push(this.parseBlock());
    for (;;) {
      if (this.at("on")) {
        this.next();
        this.tryType();
        if (this.at("catch")) {
          this.next();
          if (this.at("(")) {
            const inner = this.skipBalanced("(", ")");
            const names = inner.filter((x) => x.type === "id")
              .map((x) => x.value);
            const catchTok = inner[0] ?? t;
            const body = this.at("{") ? this.parseBlock()
              : this.node("block", t, []);
            children.push(this.node("catch", catchTok, [body],
              names[0] ?? "", undefined, { catchNames: names }));
            continue;
          }
        }
        const body = this.at("{") ? this.parseBlock()
          : this.node("block", t, []);
        children.push(this.node("catch", t, [body], ""));
        continue;
      }
      if (this.at("catch")) {
        const catchTok = this.next();
        let names: string[] = [];
        if (this.at("(")) {
          const inner = this.skipBalanced("(", ")");
          names = inner.filter((x) => x.type === "id")
            .map((x) => x.value);
        }
        const body = this.at("{") ? this.parseBlock()
          : this.node("block", t, []);
        children.push(this.node("catch", catchTok, [body],
          names[0] ?? "", undefined, { catchNames: names }));
        continue;
      }
      break;
    }
    if (this.eat("finally")) {
      if (this.at("{")) {
        children.push(this.node("finally", t, [this.parseBlock()]));
      }
    }
    return this.node("try", t, children);
  }

  parseArgs(): DtNode[] {
    const args: DtNode[] = [];
    this.expect("(");
    let guard = 0;
    while (!this.at(")") && this.peek().type !== "eof" &&
           guard++ < 10000) {
      const start = this.peek();
      let label = "";
      if (start.type === "id" && this.peek(1).value === ":") {
        label = this.next().value;
        this.next(); // ':'
      }
      const expr = this.parseExpression();
      args.push(this.node("arg", start, [expr], label || undefined,
        undefined, label ? { label } : {}));
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return args;
  }

  parseExpression(minPrec = 0): DtNode {
    if (this.depth > 400) {
      const t = this.next();
      return this.node("literal", t, [], undefined, "");
    }
    this.depth++;
    try {
      return this.parseExpressionInner(minPrec);
    } finally {
      this.depth--;
    }
  }

  parseExpressionInner(minPrec: number): DtNode {
    let left = this.parseUnary();
    for (;;) {
      const t = this.peek();
      // ternary
      if (t.value === "?" && minPrec === 0) {
        // distinguish from nullable type in other contexts: in
        // expression position '?' starts a ternary when a ':'
        // follows the then-branch; parse and see
        const save = this.pos;
        this.next();
        const thenE = this.parseExpression();
        if (this.eat(":")) {
          const elseE = this.parseExpression();
          left = this.node("ternary", t, [left, thenE, elseE]);
          continue;
        }
        this.pos = save;
        break;
      }
      if (DT_ASSIGN_OPS.has(t.value) && minPrec === 0) {
        this.next();
        const right = this.parseExpression();
        left = this.node("assign", t, [left, right], undefined,
          undefined, { op: t.value });
        continue;
      }
      if (t.value === "=>") break;
      const opName = t.type === "id" && (t.value === "is" ||
        t.value === "as") ? t.value : t.value;
      const prec = DT_BIN_PREC[opName];
      if (prec === undefined || prec < minPrec) break;
      this.next();
      if (opName === "is") {
        if (this.at("!")) this.next();
        const typeText = this.tryType();
        const rhs = this.node("typeRef", t, [], typeText);
        left = this.node("binary", t, [left, rhs], undefined,
          undefined, { op: "is" });
        continue;
      }
      if (opName === "as") {
        const typeText = this.tryType();
        const rhs = this.node("typeRef", t, [], typeText);
        left = this.node("cast", t, [left, rhs], typeText);
        continue;
      }
      const right = this.parseExpression(prec + 1);
      left = this.node("binary", t, [left, right], undefined,
        undefined, { op: opName });
    }
    return left;
  }

  parseUnary(): DtNode {
    const t = this.peek();
    if (["!", "-", "~", "++", "--"].includes(t.value)) {
      this.next();
      const operand = this.parseUnary();
      return this.node("unary", t, [operand], undefined, undefined,
        { op: t.value, prefix: true });
    }
    if (t.value === "await") {
      this.next();
      const operand = this.parseUnary();
      return this.node("await", t, [operand]);
    }
    if (t.value === "const" || t.value === "new") {
      this.next();
      const operand = this.parseUnary();
      return this.node("unary", t, [operand], undefined, undefined,
        { op: t.value, prefix: true });
    }
    let expr = this.parsePrimary();
    // postfix: member, index, call, cascade, !, ++/--
    for (;;) {
      const p = this.peek();
      if (p.value === "." || p.value === "?.") {
        this.next();
        const memberTok = this.peek();
        let memberName = "";
        if (memberTok.type === "id") {
          memberName = this.next().value;
        } else if (memberTok.value === "class") {
          memberName = this.next().value;
        }
        expr = this.node("member", memberTok, [expr], memberName,
          undefined, { optional: p.value === "?." });
        continue;
      }
      if (p.value === ".." || p.value === "?..") {
        this.next();
        // cascade section: member (args)? / [index] = / member = 
        const memberTok = this.peek();
        let section: DtNode;
        if (memberTok.value === "[") {
          this.next();
          const idx = this.parseExpression();
          this.expect("]");
          section = this.node("index", memberTok, [expr, idx]);
        } else {
          let memberName = "";
          if (memberTok.type === "id") {
            memberName = this.next().value;
          }
          section = this.node("member", memberTok, [expr],
            memberName, undefined, { cascade: true });
          this.skipGenerics();
          if (this.at("(")) {
            const args = this.parseArgs();
            section = this.node("call", memberTok,
              [section, ...args], undefined, undefined,
              { cascade: true });
          }
        }
        if (DT_ASSIGN_OPS.has(this.peek().value)) {
          const opTok = this.next();
          const right = this.parseExpression();
          section = this.node("assign", opTok, [section, right],
            undefined, undefined, { op: opTok.value, cascade: true });
        }
        expr = this.node("cascade", p, [expr, section]);
        continue;
      }
      if (p.value === "[") {
        this.next();
        const idx = this.parseExpression();
        this.expect("]");
        expr = this.node("index", p, [expr, idx]);
        continue;
      }
      if (p.value === "<") {
        // generic call Foo<T>(...) — only if a '(' follows the >
        const save = this.pos;
        const gen = this.skipGenerics();
        if (gen && this.at("(")) {
          const args = this.parseArgs();
          expr = this.node("call", p, [expr, ...args]);
          continue;
        }
        if (gen && (this.at(".") || this.at("?."))) {
          // Foo<T>.named(...) named constructor
          continue;
        }
        this.pos = save;
        break;
      }
      if (p.value === "(") {
        const args = this.parseArgs();
        expr = this.node("call", p, [expr, ...args]);
        continue;
      }
      if (p.value === "!") {
        // null assertion (not !=, lexer separates)
        this.next();
        this.hints.add("Dart 2.12 null safety (! assertion)");
        expr = this.node("nullAssert", p, [expr]);
        continue;
      }
      if (p.value === "++" || p.value === "--") {
        this.next();
        expr = this.node("unary", p, [expr], undefined, undefined,
          { op: p.value, prefix: false });
        continue;
      }
      break;
    }
    return expr;
  }

  parsePrimary(): DtNode {
    const t = this.peek();
    if (t.type === "str") {
      this.next();
      let node = this.stringNode(t);
      // adjacent string literals concatenate
      while (this.peek().type === "str") {
        const nt = this.next();
        const rhs = this.stringNode(nt);
        node = this.node("binary", nt, [node, rhs], undefined,
          undefined, { op: "+" });
      }
      return node;
    }
    if (t.type === "num") {
      this.next();
      return this.node("literal", t, [], undefined, t.value,
        { literalKind: "num" });
    }
    if (t.value === "(") {
      // parenthesized, record literal, or closure parameters
      const save = this.pos;
      const params = this.tryClosureParams();
      if (params) {
        if (this.at("async") || this.at("sync")) {
          this.next(); this.eat("*");
        }
        if (this.eat("=>")) {
          const bodyExpr = this.parseExpression();
          const body = this.node("block", t, [
            this.node("return", bodyExpr, [bodyExpr])]);
          return this.node("closure", t, [body], undefined,
            undefined, { params });
        }
        if (this.at("{")) {
          const body = this.parseBlock();
          return this.node("closure", t, [body], undefined,
            undefined, { params });
        }
        this.pos = save;
      }
      this.next();
      // record literal: (a, b) / (name: a, b) / empty ()
      if (this.at(")")) {
        this.next();
        this.hints.add("Dart 3.0 records/patterns");
        return this.node("record", t, []);
      }
      const first = this.parseRecordField();
      if (this.at(",")) {
        const fields = [first];
        while (this.eat(",")) {
          if (this.at(")")) break;
          fields.push(this.parseRecordField());
        }
        this.expect(")");
        this.hints.add("Dart 3.0 records/patterns");
        return this.node("record", t, fields);
      }
      this.expect(")");
      return this.node("paren", t, [first]);
    }
    if (t.value === "[") return this.parseListLiteral();
    if (t.value === "{") return this.parseMapOrSetLiteral();
    if (t.value === "<") {
      // typed literal <T>[...] / <K,V>{...}
      const save = this.pos;
      const gen = this.skipGenerics();
      if (gen && (this.at("[") || this.at("{"))) {
        return this.at("[") ? this.parseListLiteral()
          : this.parseMapOrSetLiteral();
      }
      this.pos = save;
    }
    if (t.type === "id") {
      if (t.value === "true" || t.value === "false" ||
          t.value === "null") {
        this.next();
        return this.node("literal", t, [], undefined, t.value,
          { literalKind: t.value === "null" ? "null" : "bool" });
      }
      if (t.value === "switch") {
        // switch expression (Dart 3)
        this.next();
        const subject = this.parseParenExpr();
        const children: DtNode[] = [subject];
        this.expect("{");
        let guard = 0;
        while (!this.at("}") && this.peek().type !== "eof" &&
               guard++ < 10000) {
          const caseTok = this.peek();
          // pattern until => (tolerant expression parse)
          const pat = this.parseExpression();
          if (this.at("when")) {
            this.next();
            this.parseExpression();
          }
          this.expect("=>");
          const value = this.parseExpression();
          children.push(this.node("case", caseTok, [pat, value]));
          this.eat(",");
        }
        this.expect("}");
        this.hints.add("Dart 3.0 switch expressions");
        return this.node("switchExpr", t, children);
      }
      if (t.value === "if" || t.value === "for") {
        // collection-if/for outside literal (recovery)
        this.next();
        const cond = this.parseParenExpr();
        const body = this.parseExpression();
        return this.node("collectionIf", t, [cond, body]);
      }
      this.next();
      return this.node("name", t, [], t.value);
    }
    // recovery
    this.next();
    this.diagnostics.push({ line: t.line, col: t.col,
      message: "parser recovery: unexpected token in expression" });
    return this.node("literal", t, [], undefined, "",
      { literalKind: "unknown" });
  }

  parseRecordField(): DtNode {
    const start = this.peek();
    if (start.type === "id" && this.peek(1).value === ":") {
      const label = this.next().value;
      this.next();
      const expr = this.parseExpression();
      return this.node("arg", start, [expr], label, undefined,
        { label });
    }
    return this.parseExpression();
  }

  tryClosureParams(): DtParam[] | null {
    // At '('; decide closure vs parenthesized by what follows the
    // matching ')': '=>' or '{' (with optional async) => closure.
    let depth = 0;
    let j = this.pos;
    while (j < this.toks.length) {
      const v = this.toks[j].value;
      if (v === "(" || v === "[" || v === "{") depth++;
      else if (v === ")" || v === "]" || v === "}") {
        depth--;
        if (depth === 0) break;
      }
      j++;
    }
    if (j >= this.toks.length) return null;
    let k = j + 1;
    if (this.toks[k]?.value === "async" ||
        this.toks[k]?.value === "sync") {
      k++;
      if (this.toks[k]?.value === "*") k++;
    }
    const after = this.toks[k]?.value;
    if (after !== "=>" && after !== "{") return null;
    // Heuristic guard: `(a + b) {` is not valid Dart anyway;
    // `(x) => ...` closure. But `if (x) {` never reaches here
    // (statement level). Widget constructor args ending with
    // closure are handled because args parse expressions.
    return this.parseParams();
  }

  stringNode(t: DtToken): DtNode {
    const children: DtNode[] = [];
    if (t.interp) {
      for (const hole of t.interp.holes) {
        const sub = lexDart(hole);
        const subParser = new DartParser(sub.tokens);
        const expr = subParser.parseExpression();
        // shift line numbers to the string's line (approximation:
        // holes on the same line in the common case)
        walkDart(expr, (n) => { n.line += t.line - 1; });
        children.push(expr);
      }
    }
    return this.node("literal", t, children, undefined,
      t.decoded ?? "", { literalKind: "str",
        interpParts: t.interp?.parts ?? [t.decoded ?? ""],
        hasInterp: !!t.interp });
  }

  parseListLiteral(): DtNode {
    const t = this.next(); // [
    const children: DtNode[] = [];
    let guard = 0;
    while (!this.at("]") && this.peek().type !== "eof" &&
           guard++ < 100000) {
      children.push(this.parseCollectionElement());
      if (!this.eat(",")) break;
    }
    this.expect("]");
    return this.node("list", t, children);
  }
  parseMapOrSetLiteral(): DtNode {
    const t = this.next(); // {
    const children: DtNode[] = [];
    let guard = 0;
    while (!this.at("}") && this.peek().type !== "eof" &&
           guard++ < 100000) {
      const start = this.peek();
      if (this.at("...") || this.at("...?") || this.at("if") ||
          this.at("for")) {
        children.push(this.parseCollectionElement());
      } else {
        const key = this.parseExpression();
        if (this.eat(":")) {
          const value = this.parseExpression();
          children.push(this.node("mapEntry", start, [key, value]));
        } else {
          children.push(key);
        }
      }
      if (!this.eat(",")) break;
    }
    this.expect("}");
    const isMap = children.some((c) => c.kind === "mapEntry");
    return this.node(isMap ? "map" : "set", t, children);
  }
  parseCollectionElement(): DtNode {
    const t = this.peek();
    if (t.value === "..." || t.value === "...?") {
      this.next();
      const expr = this.parseExpression();
      return this.node("spread", t, [expr]);
    }
    if (t.value === "if") {
      this.next();
      const cond = this.parseParenExpr();
      const then = this.parseCollectionElement();
      const children = [cond, then];
      if (this.eat("else")) {
        children.push(this.parseCollectionElement());
      }
      return this.node("collectionIf", t, children);
    }
    if (t.value === "for") {
      this.next();
      if (this.at("await")) this.next();
      this.expect("(");
      const children: DtNode[] = [];
      // classic: for (var i = 0; i < n; i++) element
      {
        let depth = 0;
        let classic = false;
        for (let k = this.pos; k < this.toks.length; k++) {
          const v = this.toks[k].value;
          if (v === "(" || v === "[" || v === "{") depth++;
          else if (v === ")" || v === "]" || v === "}") {
            if (depth === 0) break;
            depth--;
          } else if (v === ";" && depth === 0) { classic = true; break; }
          else if (v === "in" && depth === 0) break;
        }
        if (classic) {
          if (["var", "final"].includes(this.peek().value)) {
            const initDecl = this.parseVarDecl([], [], "", false);
            if (initDecl) children.push(initDecl);
          } else if (!this.at(";")) {
            children.push(this.parseExpression());
          }
          this.eat(";");
          if (!this.at(";")) children.push(this.parseExpression());
          this.eat(";");
          if (!this.at(")")) children.push(this.parseExpression());
          this.expect(")");
          children.push(this.parseCollectionElement());
          return this.node("collectionFor", t, children);
        }
      }
      // for (var x in xs) / for (final x in xs) / for (x in xs)
      if (["var", "final"].includes(this.peek().value)) this.next();
      const save = this.pos;
      const typeText = this.tryType();
      if (typeText && this.peek().type === "id" &&
          this.peek(1).value === "in") {
        const nameTok = this.next();
        const field = this.node("field", nameTok, [],
          nameTok.value, undefined,
          { attrs: [], modifiers: [], enclosing: "",
            type: typeText, declKind: "var" });
        this.fields.push(field);
        children.push(field);
      } else if (typeText && this.at("in")) {
        const field = this.node("field", t, [], typeText, undefined,
          { attrs: [], modifiers: [], enclosing: "", type: "",
            declKind: "var" });
        this.fields.push(field);
        children.push(field);
      } else {
        this.pos = save;
        children.push(this.parseExpression());
      }
      if (this.eat("in")) children.push(this.parseExpression());
      this.expect(")");
      children.push(this.parseCollectionElement());
      return this.node("collectionFor", t, children);
    }
    return this.parseExpression();
  }
}

export function parseDart(code: string,
                          filename = "input.dart"): DtUnit {
  const lexed = lexDart(code);
  const parser = new DartParser(lexed.tokens);
  const program = parser.parseUnit();
  const platforms: string[] = [];
  const importText = parser.imports.join("\n");
  if (/package:flutter\//.test(importText) ||
      /\bStatelessWidget\b|\bStatefulWidget\b|\bMaterialApp\b/
        .test(code)) {
    platforms.push("Flutter");
  }
  if (/dart:io/.test(importText)) platforms.push("dart:io");
  if (/dart:html|package:web\//.test(importText)) {
    platforms.push("web");
  }
  if (/dart:ffi/.test(importText)) platforms.push("FFI");
  const declarations = parser.types.length +
    parser.functions.length + parser.fields.length;
  return {
    filename, code,
    lines: code.split("\n"),
    program,
    imports: parser.imports,
    types: parser.types,
    functions: parser.functions,
    fields: parser.fields,
    declarations,
    diagnostics: [...lexed.diagnostics, ...parser.diagnostics],
    comments: lexed.comments,
    languageHints: [...parser.hints],
    platforms,
  };
}
export function isDartSourceFile(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return base.endsWith(".dart");
}
export function detectDartFrameworks(
  units: DtUnit[], deps: string[] = [],
): string[] {
  const text = units.map((u) =>
    u.imports.join("\n") + "\n" + u.code.slice(0, 200000)).join("\n");
  const depText = deps.join("\n");
  const found: string[] = [];
  const has = (re: RegExp) => re.test(text) || re.test(depText);
  if (has(/package:flutter\/|StatelessWidget|StatefulWidget|MaterialApp/)) {
    found.push("Flutter");
  }
  if (has(/\bDio\b|package:dio\//)) found.push("Dio");
  if (has(/package:http\/|http\.(get|post|put|delete)\b/)) {
    found.push("http");
  }
  if (has(/sqflite|openDatabase|rawQuery/)) found.push("sqflite");
  if (has(/\bdrift\b|customStatement/)) found.push("drift");
  if (has(/shared_preferences|SharedPreferences/)) {
    found.push("SharedPreferences");
  }
  if (has(/flutter_secure_storage|FlutterSecureStorage/)) {
    found.push("flutter_secure_storage");
  }
  if (has(/\bhive\b|Hive\.openBox/i)) found.push("Hive");
  if (has(/webview_flutter|WebViewController|InAppWebView/)) {
    found.push("WebView");
  }
  if (has(/firebase|Firebase|Firestore/)) found.push("Firebase");
  if (has(/local_auth|LocalAuthentication/)) found.push("local_auth");
  if (has(/MethodChannel|EventChannel/)) {
    found.push("platform channels");
  }
  if (has(/go_router|GoRouter/)) found.push("go_router");
  if (has(/file_picker|FilePicker/)) found.push("file_picker");
  if (has(/permission_handler|Permission\./)) {
    found.push("permission_handler");
  }
  if (has(/dart:ffi|DynamicLibrary/)) found.push("dart:ffi");
  if (has(/package:crypto\/|package:encrypt\/|pointycastle/)) {
    found.push("crypto");
  }
  return found;
}
export function dartExprText(n: DtNode | undefined): string {
  if (!n) return "";
  switch (n.kind) {
    case "literal": {
      if (n.extra?.literalKind !== "str") return n.value ?? "";
      const holes = n.children.map((c) =>
        "${" + dartExprText(c) + "}").join("");
      return JSON.stringify((n.value ?? "") + holes);
    }
    case "name": return n.name ?? "";
    case "member":
      return `${dartExprText(n.children[0])}${n.extra?.optional ? "?." : "."}${n.name}`;
    case "call":
      return `${dartExprText(n.children[0])}(${n.children.slice(1)
        .map((a) => `${a.extra?.label ? `${a.extra.label}: ` : ""}${dartExprText(a.children[0])}`)
        .join(", ")})`;
    case "arg": return dartExprText(n.children[0]);
    case "binary": case "assign":
      return `${dartExprText(n.children[0])} ${String(n.extra?.op ?? "")} ${dartExprText(n.children[1])}`;
    case "index":
      return `${dartExprText(n.children[0])}[${n.children.slice(1).map(dartExprText).join(", ")}]`;
    case "nullAssert": return `${dartExprText(n.children[0])}!`;
    case "unary":
      return n.extra?.prefix
        ? `${String(n.extra?.op ?? "")}${dartExprText(n.children[0])}`
        : `${dartExprText(n.children[0])}${String(n.extra?.op ?? "")}`;
    case "await": return `await ${dartExprText(n.children[0])}`;
    case "paren": return `(${dartExprText(n.children[0])})`;
    case "cast":
      return `${dartExprText(n.children[0])} as ${n.name ?? ""}`;
    case "list":
      return `[${n.children.map(dartExprText).join(", ")}]`;
    case "map":
      return `{${n.children.map((e) =>
        e.kind === "mapEntry"
          ? `${dartExprText(e.children[0])}: ${dartExprText(e.children[1])}`
          : dartExprText(e)).join(", ")}}`;
    case "set":
      return `{${n.children.map(dartExprText).join(", ")}}`;
    case "record":
      return `(${n.children.map(dartExprText).join(", ")})`;
    case "closure": return "(closure)";
    case "cascade":
      return `${dartExprText(n.children[0])}..${dartExprText(n.children[1])}`;
    case "ternary":
      return `${dartExprText(n.children[0])} ? ${dartExprText(n.children[1])} : ${dartExprText(n.children[2])}`;
    case "typeRef": return n.name ?? "";
    default:
      return n.name ?? n.kind;
  }
}

/* ============================ rules ============================ */
export interface DartRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; references: string; version: string;
}
const MV_STORAGE = "OWASP MASVS-STORAGE";
const MV_CRYPTO = "OWASP MASVS-CRYPTO";
const MV_AUTH = "OWASP MASVS-AUTH";
const MV_NETWORK = "OWASP MASVS-NETWORK";
const MV_PLATFORM = "OWASP MASVS-PLATFORM";
const MV_CODE = "OWASP MASVS-CODE";
const MV_PRIVACY = "OWASP MASVS-PRIVACY";
const MV_RESILIENCE = "OWASP MASVS-RESILIENCE";

type DtRuleRow = [string, string, Severity, string, string,
  string, string, string, string];
const DART_RULE_ROWS: DtRuleRow[] = [
  ["SRC-001", "core", "CRITICAL", "CWE-798", MV_STORAGE,
    "Hardcoded secret in Dart source (value redacted; Firebase public client config excluded)",
    "Dart source-এ hardcoded secret (মান লুকানো; Firebase public client config বাদ)",
    "Load secrets from a backend/secret manager at runtime; rotate the exposed value. Client apps cannot hide secrets.",
    "Secret runtime-এ backend/secret manager থেকে load করুন; প্রকাশিত মান rotate করুন। Client app-এ secret লুকানো যায় না।"],
  ["SRC-002", "core", "CRITICAL", "CWE-798", MV_STORAGE,
    "Private key / service-account / server-key material in Dart source (redacted)",
    "Dart source-এ private key / service-account / server-key (লুকানো)",
    "Remove key material from the client, rotate it, and keep privileged keys only on a server.",
    "Client থেকে key সরান, rotate করুন, privileged key শুধু server-এ রাখুন।"],
  ["SRC-013", "crypto", "MEDIUM", "CWE-327", MV_CRYPTO,
    "MD5/SHA1 hash usage (crypto package md5/sha1 convert)",
    "MD5/SHA1 hash ব্যবহার (crypto package md5/sha1 convert)",
    "Use SHA-256+ for integrity and a KDF (PBKDF2/scrypt/Argon2) for passwords.",
    "Integrity-তে SHA-256+, password-এ KDF (PBKDF2/scrypt/Argon2) ব্যবহার করুন।"],
  ["SRC-034", "network", "HIGH", "CWE-295", MV_NETWORK,
    "Certificate/status validation disabled (onBadCertificate, validateStatus always true, pinning disabled)",
    "Certificate/status validation বন্ধ (onBadCertificate, validateStatus সবসময় true, pinning বন্ধ)",
    "Keep system TLS validation and status checks; pin the real certificate/CA instead of accepting everything.",
    "System TLS validation ও status check রাখুন; সব গ্রহণ না করে আসল certificate/CA pin করুন।"],
  ["SRC-130", "command", "HIGH", "CWE-78", MV_CODE,
    "Process execution through a shell (runInShell/shell: true) or tainted shell command",
    "Shell দিয়ে Process চালানো (runInShell/shell: true) বা tainted shell command",
    "Run the executable directly with an argument list; never build shell strings from input.",
    "Executable সরাসরি argument list দিয়ে চালান; input দিয়ে shell string বানাবেন না।"],
  ["SRC-131", "sql", "HIGH", "CWE-89", MV_CODE,
    "sqflite rawQuery/rawInsert with interpolated or tainted SQL",
    "sqflite rawQuery/rawInsert-এ interpolation বা tainted SQL",
    "Use ? placeholders with whereArgs/arguments so values are bound, not interpolated.",
    "? placeholder ও whereArgs/arguments ব্যবহার করুন যাতে মান bind হয়, interpolation নয়।"],
  ["SRC-132", "network", "HIGH", "CWE-295", MV_NETWORK,
    "HttpClient badCertificateCallback accepts every certificate",
    "HttpClient badCertificateCallback সব certificate গ্রহণ করে",
    "Return false (system validation) or verify the presented certificate against a pin/private CA.",
    "false ফেরত দিন (system validation) অথবা pin/private CA দিয়ে certificate যাচাই করুন।"],
  ["SRC-133", "crypto", "MEDIUM", "CWE-338", MV_CRYPTO,
    "Weak Random() used for token/OTP/password/security value",
    "Token/OTP/password/security মানে দুর্বল Random() ব্যবহার",
    "Use Random.secure() for tokens, OTPs, keys and session identifiers.",
    "Token, OTP, key ও session identifier-এ Random.secure() ব্যবহার করুন।"],
  ["SRC-134", "code", "MEDIUM", "CWE-79", MV_CODE,
    "innerHtml assignment with dynamic/tainted HTML (dart:html XSS)",
    "Dynamic/tainted HTML দিয়ে innerHtml assignment (dart:html XSS)",
    "Set text content instead, or sanitize with a trusted HTML sanitizer before insertion.",
    "Text content বসান, অথবা trusted HTML sanitizer দিয়ে পরিষ্কার করে বসান।"],
  ["DART-101", "sql", "HIGH", "CWE-89", MV_CODE,
    "Raw SQL execution with interpolated/tainted text (execute/customStatement/rawUpdate/query where)",
    "Interpolation/tainted text দিয়ে raw SQL (execute/customStatement/rawUpdate/query where)",
    "Bind values with ? placeholders and whereArgs/Variable parameters; never interpolate into SQL text.",
    "? placeholder ও whereArgs/Variable দিয়ে মান bind করুন; SQL text-এ interpolation নয়।"],
  ["DART-102", "command", "HIGH", "CWE-78", MV_CODE,
    "Process.run/start with tainted executable or arguments",
    "Tainted executable/argument দিয়ে Process.run/start",
    "Allowlist the executable and arguments; pass arguments as a list without a shell.",
    "Executable ও argument allowlist করুন; shell ছাড়া argument list পাঠান।"],
  ["DART-103", "path", "HIGH", "CWE-22", MV_CODE,
    "File/Directory path built from tainted input (path traversal)",
    "Tainted input দিয়ে File/Directory path (path traversal)",
    "Canonicalize the path and verify it stays under the intended base directory; use basename for names.",
    "Path canonicalize করে যাচাই করুন তা নির্ধারিত base directory-র ভিতরে আছে; নামে basename ব্যবহার করুন।"],
  ["DART-104", "network", "HIGH", "CWE-918", MV_NETWORK,
    "HTTP request to a tainted URL (SSRF / open request)",
    "Tainted URL-এ HTTP request (SSRF / open request)",
    "Allowlist scheme and host before requesting; never fetch arbitrary user-supplied URLs from a trusted context.",
    "Request-এর আগে scheme ও host allowlist করুন; বিশ্বস্ত context থেকে যেকোনো user URL fetch নয়।"],
  ["DART-105", "network", "MEDIUM", "CWE-601", MV_PLATFORM,
    "launchUrl/open with tainted URL (open redirect / scheme abuse)",
    "Tainted URL দিয়ে launchUrl/open (open redirect / scheme অপব্যবহার)",
    "Validate scheme (https) and host against an allowlist before launching.",
    "Launch-এর আগে scheme (https) ও host allowlist দিয়ে যাচাই করুন।"],
  ["DART-106", "network", "MEDIUM", "CWE-319", MV_NETWORK,
    "Cleartext http:// (or ws://) URL literal",
    "Cleartext http:// (বা ws://) URL literal",
    "Use https:// (wss://) everywhere; remove cleartext exceptions.",
    "সবখানে https:// (wss://) ব্যবহার করুন; cleartext exception সরান।"],
  ["DART-107", "crypto", "MEDIUM", "CWE-327", MV_CRYPTO,
    "AES in ECB mode (encrypt package AESMode.ecb)",
    "ECB mode-এ AES (encrypt package AESMode.ecb)",
    "Use an authenticated mode (AES-GCM/ChaCha20-Poly1305) with a random nonce per message.",
    "Authenticated mode (AES-GCM/ChaCha20-Poly1305) ও প্রতি message-এ random nonce ব্যবহার করুন।"],
  ["DART-108", "crypto", "MEDIUM", "CWE-329", MV_CRYPTO,
    "Static/zero IV (IV.fromUtf8 literal, IV.fromLength, fixed IV bytes)",
    "Static/zero IV (IV.fromUtf8 literal, IV.fromLength, fixed IV bytes)",
    "Generate a fresh random IV/nonce per encryption and store it with the ciphertext.",
    "প্রতি encryption-এ নতুন random IV/nonce বানিয়ে ciphertext-এর সঙ্গে রাখুন।"],
  ["DART-109", "crypto", "HIGH", "CWE-327", MV_CRYPTO,
    "Broken cipher: DES/RC4 (encrypt DES, pointycastle DES/RC4 engines)",
    "ভাঙা cipher: DES/RC4 (encrypt DES, pointycastle DES/RC4 engine)",
    "Replace DES/RC4 with AES-GCM or ChaCha20-Poly1305 from a maintained library.",
    "DES/RC4 বদলে maintained library-র AES-GCM বা ChaCha20-Poly1305 ব্যবহার করুন।"],
  ["DART-110", "crypto", "MEDIUM", "CWE-916", MV_CRYPTO,
    "Plain SHA-256/SHA-512 used to hash a password (no KDF)",
    "Password hash-এ plain SHA-256/SHA-512 (KDF নেই)",
    "Hash passwords server-side with Argon2id/bcrypt/scrypt/PBKDF2 with a per-user salt.",
    "Password server-side Argon2id/bcrypt/scrypt/PBKDF2 ও per-user salt দিয়ে hash করুন।"],
  ["DART-111", "crypto", "CRITICAL", "CWE-798", MV_CRYPTO,
    "Hardcoded symmetric encryption key (Key.fromUtf8/fromBase64 literal)",
    "Hardcoded symmetric encryption key (Key.fromUtf8/fromBase64 literal)",
    "Derive keys from a user secret with a KDF or fetch them from a backend; a key shipped in the app is public.",
    "User secret থেকে KDF দিয়ে key বানান বা backend থেকে আনুন; app-এ পাঠানো key public।"],
  ["DART-112", "storage", "HIGH", "CWE-312", MV_STORAGE,
    "Sensitive value (token/password/secret) stored in SharedPreferences (plaintext)",
    "Sensitive মান (token/password/secret) SharedPreferences-এ (plaintext)",
    "Store secrets in flutter_secure_storage (Keychain/Keystore); SharedPreferences is plaintext XML/plist.",
    "Secret flutter_secure_storage-এ (Keychain/Keystore) রাখুন; SharedPreferences plaintext XML/plist।"],
  ["DART-113", "storage", "MEDIUM", "CWE-312", MV_STORAGE,
    "Sensitive value stored in Hive box opened without encryptionCipher",
    "encryptionCipher ছাড়া খোলা Hive box-এ sensitive মান",
    "Open the box with HiveAesCipher whose key lives in flutter_secure_storage, or use secure storage directly.",
    "flutter_secure_storage-এ key রেখে HiveAesCipher দিয়ে box খুলুন, অথবা সরাসরি secure storage ব্যবহার করুন।"],
  ["DART-114", "storage", "MEDIUM", "CWE-359", MV_STORAGE,
    "Sensitive column (password/token) inserted into plaintext sqflite database",
    "Plaintext sqflite database-এ sensitive column (password/token) insert",
    "Do not persist passwords/tokens in a plain database; use secure storage or SQLCipher with a protected key.",
    "Plain database-এ password/token রাখবেন না; secure storage বা protected keyসহ SQLCipher ব্যবহার করুন।"],
  ["DART-115", "privacy", "MEDIUM", "CWE-532", MV_PRIVACY,
    "Sensitive data written to log (print/debugPrint/log) without kDebugMode guard",
    "kDebugMode guard ছাড়া log-এ sensitive data (print/debugPrint/log)",
    "Never log tokens/passwords/keys; guard debug logs with kDebugMode and redact values.",
    "Token/password/key কখনো log নয়; debug log kDebugMode দিয়ে guard করে মান redact করুন।"],
  ["DART-116", "privacy", "MEDIUM", "CWE-359", MV_PRIVACY,
    "Sensitive data copied to clipboard or shared (Clipboard.setData / Share)",
    "Sensitive data clipboard-এ copy বা share (Clipboard.setData / Share)",
    "Avoid placing secrets on the shared clipboard/share sheet; if unavoidable, warn and clear promptly.",
    "Secret shared clipboard/share sheet-এ রাখবেন না; অনিবার্য হলে সতর্ক করে দ্রুত মুছুন।"],
  ["DART-117", "deserialization", "MEDIUM", "CWE-502", MV_CODE,
    "jsonDecode of untrusted data cast/used without validation",
    "Validation ছাড়া untrusted data-র jsonDecode cast/ব্যবহার",
    "Validate decoded structure and types field-by-field before trusting values; handle FormatException.",
    "মান বিশ্বাসের আগে decoded structure ও type field অনুযায়ী যাচাই করুন; FormatException handle করুন।"],
  ["DART-118", "code", "MEDIUM", "CWE-470", MV_CODE,
    "dart:mirrors reflection (unavailable in Flutter, dynamic invocation risk)",
    "dart:mirrors reflection (Flutter-এ নেই, dynamic invocation ঝুঁকি)",
    "Replace mirrors with code generation or explicit dispatch; never reflect over untrusted names.",
    "Mirrors বদলে code generation বা explicit dispatch ব্যবহার করুন; untrusted নামে reflect নয়।"],
  ["DART-119", "code", "HIGH", "CWE-94", MV_CODE,
    "Function.apply with tainted/dynamic function or arguments",
    "Tainted/dynamic function/argument দিয়ে Function.apply",
    "Dispatch through an explicit allowlist of functions instead of applying dynamic values.",
    "Dynamic মান apply না করে explicit allowlist দিয়ে dispatch করুন।"],
  ["DART-120", "code", "HIGH", "CWE-94", MV_CODE,
    "Isolate.spawnUri with tainted URI (remote code loading)",
    "Tainted URI দিয়ে Isolate.spawnUri (remote code loading)",
    "Spawn only bundled, integrity-checked code; never load code from a user-controlled URI.",
    "শুধু bundled, integrity-checked code spawn করুন; user-controlled URI থেকে code load নয়।"],
  ["DART-121", "ffi", "HIGH", "CWE-426", MV_CODE,
    "DynamicLibrary.open with tainted library path",
    "Tainted library path দিয়ে DynamicLibrary.open",
    "Load only bundled libraries by fixed name/path; validate any external path against an allowlist.",
    "শুধু bundled library fixed নাম/path-এ load করুন; বাইরের path allowlist দিয়ে যাচাই করুন।"],
  ["DART-122", "ffi", "MEDIUM", "CWE-119", MV_CODE,
    "Pointer.fromAddress / raw FFI pointer construction (manual review)",
    "Pointer.fromAddress / raw FFI pointer তৈরি (হাতে যাচাই করুন)",
    "Prefer typed FFI allocations with explicit lifetime management; validate address/length before use.",
    "Explicit lifetimeসহ typed FFI allocation ব্যবহার করুন; ব্যবহারের আগে address/length যাচাই করুন।"],
  ["DART-123", "code", "LOW", "CWE-390", MV_CODE,
    "Empty catch block swallowing auth/crypto errors",
    "Auth/crypto error গিলে ফেলা empty catch block",
    "Handle or rethrow security-relevant errors; never silently continue after auth/crypto failure.",
    "Security-relevant error handle বা rethrow করুন; auth/crypto ব্যর্থতার পর নীরবে এগোবেন না।"],
  ["DART-124", "privacy", "LOW", "CWE-209", MV_PRIVACY,
    "Exception details shown in UI (Text/SnackBar/dialog interpolation)",
    "UI-তে exception-এর বিবরণ দেখানো (Text/SnackBar/dialog interpolation)",
    "Show a generic error message to users; log details privately with redaction.",
    "User-কে generic error message দেখান; বিবরণ redact করে private log-এ রাখুন।"],
  ["DART-125", "auth", "HIGH", "CWE-347", MV_AUTH,
    "JWT decoded without signature verification (JwtDecoder.decode/decodeJwt)",
    "Signature verification ছাড়া JWT decode (JwtDecoder.decode/decodeJwt)",
    "Verify the signature and claims (exp/iss/aud) on the server; client-side decode is display-only.",
    "Server-এ signature ও claim (exp/iss/aud) যাচাই করুন; client-side decode শুধু দেখানোর জন্য।"],
  ["DART-126", "auth", "HIGH", "CWE-347", MV_AUTH,
    "JWT verified with empty/short hardcoded secret",
    "খালি/ছোট hardcoded secret দিয়ে JWT verify",
    "Verify JWTs server-side with a strong, secret-manager-held key; never ship the signing secret in the app.",
    "শক্তিশালী, secret-manager-এ রাখা key দিয়ে server-side JWT verify করুন; signing secret app-এ পাঠাবেন না।"],
  ["DART-127", "storage", "MEDIUM", "CWE-377", MV_STORAGE,
    "Predictable temporary file path (fixed name under /tmp or systemTemp)",
    "অনুমেয় temporary file path (/tmp বা systemTemp-এ fixed নাম)",
    "Use a randomly named file in the app-private directory (getTemporaryDirectory + Random.secure suffix).",
    "App-private directory-তে random নামের file ব্যবহার করুন (getTemporaryDirectory + Random.secure suffix)।"],
  ["DART-128", "crypto", "MEDIUM", "CWE-338", MV_CRYPTO,
    "Random seeded predictably (literal seed or current time)",
    "অনুমেয় seed দিয়ে Random (literal seed বা বর্তমান সময়)",
    "Use Random.secure() without a seed for anything security-relevant.",
    "Security-relevant সবকিছুতে seed ছাড়া Random.secure() ব্যবহার করুন।"],
  ["DART-129", "crypto", "MEDIUM", "CWE-327", MV_CRYPTO,
    "AES-CBC without authentication (malleable ciphertext, observation)",
    "Authentication ছাড়া AES-CBC (malleable ciphertext, observation)",
    "Prefer AES-GCM/ChaCha20-Poly1305; if CBC is required, add encrypt-then-MAC with an independent key.",
    "AES-GCM/ChaCha20-Poly1305 ব্যবহার করুন; CBC লাগলে independent key দিয়ে encrypt-then-MAC যোগ করুন।"],
  ["DART-130", "network", "MEDIUM", "CWE-532", MV_PRIVACY,
    "Dio LogInterceptor logging request/response bodies or headers",
    "Dio LogInterceptor request/response body বা header log করছে",
    "Disable body/header logging in release; redact Authorization and sensitive fields.",
    "Release-এ body/header logging বন্ধ করুন; Authorization ও sensitive field redact করুন।"],
  ["DART-131", "auth", "HIGH", "CWE-798", MV_AUTH,
    "Hardcoded Authorization header / bearer token literal",
    "Hardcoded Authorization header / bearer token literal",
    "Obtain tokens at runtime from the auth flow and store them in secure storage; rotate the exposed token.",
    "Token runtime-এ auth flow থেকে নিয়ে secure storage-এ রাখুন; প্রকাশিত token rotate করুন।"],
  ["DART-132", "config", "LOW", "CWE-798", MV_STORAGE,
    "Secret read via String.fromEnvironment (compile-time value embedded in the app, observation)",
    "String.fromEnvironment দিয়ে secret (compile-time মান app-এ embedded, observation)",
    "--dart-define values are extractable from the binary; fetch real secrets from a backend at runtime.",
    "--dart-define মান binary থেকে বের করা যায়; আসল secret runtime-এ backend থেকে আনুন।"],
  ["DART-133", "auth", "MEDIUM", "CWE-862", MV_AUTH,
    "Security check only inside assert() (stripped in release builds)",
    "Security check শুধু assert()-এর ভিতরে (release build-এ বাদ যায়)",
    "Enforce authorization with real control flow (and server-side checks), not assert.",
    "Assert নয়, আসল control flow (ও server-side check) দিয়ে authorization enforce করুন।"],
  ["DART-134", "xml", "MEDIUM", "CWE-611", MV_CODE,
    "XML parsed from tainted input (entity-expansion / XXE-style risk, potential)",
    "Tainted input থেকে XML parse (entity-expansion / XXE-ধাঁচের ঝুঁকি, potential)",
    "Limit input size, reject DOCTYPE/entities, and validate the parsed structure before use.",
    "Input size সীমিত করুন, DOCTYPE/entity প্রত্যাখ্যান করুন, ব্যবহারের আগে structure যাচাই করুন।"],
  ["DART-135", "path", "HIGH", "CWE-22", MV_CODE,
    "Archive extraction writes entry names to disk without path validation (zip slip)",
    "Path validation ছাড়া archive entry নাম disk-এ লেখা (zip slip)",
    "Canonicalize each entry path and reject entries escaping the destination directory.",
    "প্রতি entry path canonicalize করে destination-এর বাইরে যাওয়া entry প্রত্যাখ্যান করুন।"],
  ["DART-136", "auth", "MEDIUM", "CWE-208", MV_AUTH,
    "Plaintext password/token comparison with == (timing + plaintext storage sign)",
    "== দিয়ে plaintext password/token তুলনা (timing + plaintext storage-এর লক্ষণ)",
    "Compare secrets server-side against a salted KDF hash using constant-time comparison.",
    "Salted KDF hash-এর সঙ্গে server-side constant-time তুলনা করুন।"],
  ["DART-137", "privacy", "MEDIUM", "CWE-359", MV_PRIVACY,
    "Sensitive value placed in URL query parameters (logged by proxies/servers)",
    "Sensitive মান URL query parameter-এ (proxy/server log করে)",
    "Send tokens/passwords in headers or request bodies over HTTPS, never in the URL.",
    "Token/password HTTPS-এ header বা request body-তে পাঠান, URL-এ কখনো নয়।"],
  ["DART-138", "network", "MEDIUM", "CWE-614", MV_NETWORK,
    "Cookie created with secure=false or httpOnly=false",
    "secure=false বা httpOnly=false দিয়ে Cookie তৈরি",
    "Set secure=true and httpOnly=true on session cookies (and SameSite where applicable).",
    "Session cookie-তে secure=true ও httpOnly=true দিন (প্রযোজ্য হলে SameSite-ও)।"],
  ["DART-139", "network", "MEDIUM", "CWE-942", MV_NETWORK,
    "CORS wildcard origin combined with credentials",
    "Credentials-সহ CORS wildcard origin",
    "Reflect an allowlisted origin when credentials are allowed; never combine * with credentials.",
    "Credentials অনুমোদিত হলে allowlisted origin reflect করুন; * ও credentials একসঙ্গে নয়।"],
  ["DART-140", "crypto", "MEDIUM", "CWE-916", MV_CRYPTO,
    "PBKDF2 iteration count below 100,000",
    "PBKDF2 iteration count 100,000-এর নিচে",
    "Use at least 600,000 PBKDF2-HMAC-SHA256 iterations (OWASP) or Argon2id/scrypt with a random salt.",
    "কমপক্ষে 600,000 PBKDF2-HMAC-SHA256 iteration (OWASP) বা random saltসহ Argon2id/scrypt ব্যবহার করুন।"],
  ["DART-141", "crypto", "MEDIUM", "CWE-326", MV_CRYPTO,
    "RSA key size below 2048 bits",
    "RSA key size 2048 bit-এর নিচে",
    "Generate RSA keys of at least 2048 bits (prefer 3072) or use modern elliptic curves.",
    "কমপক্ষে 2048 bit (ভালো 3072) RSA key বানান বা আধুনিক elliptic curve ব্যবহার করুন।"],
  ["DART-142", "storage", "HIGH", "CWE-312", MV_STORAGE,
    "Sensitive value written to a plain file (writeAsString/writeAsBytes)",
    "Plain file-এ sensitive মান লেখা (writeAsString/writeAsBytes)",
    "Keep secrets in flutter_secure_storage; if a file is required, encrypt it with a protected key.",
    "Secret flutter_secure_storage-এ রাখুন; file লাগলে protected key দিয়ে encrypt করুন।"],
  ["DART-143", "privacy", "LOW", "CWE-489", MV_PRIVACY,
    "print() logging left in production code (observation)",
    "Production code-এ print() logging রয়ে গেছে (observation)",
    "Remove print() or guard it with kDebugMode; use a redacting logger for diagnostics.",
    "print() সরান বা kDebugMode দিয়ে guard করুন; diagnostics-এ redacting logger ব্যবহার করুন।"],
  ["DART-144", "auth", "MEDIUM", "CWE-862", MV_AUTH,
    "Authentication/authorization bypassed in debug mode (kDebugMode return true)",
    "Debug mode-এ authentication/authorization bypass (kDebugMode return true)",
    "Remove debug auth bypasses before release; gate test accounts server-side instead.",
    "Release-এর আগে debug auth bypass সরান; test account server-side gate করুন।"],
];
const DART_RULE_ROWS_2: DtRuleRow[] = [
  ["FLUTTER-201", "flutter-config", "HIGH", "CWE-319", MV_NETWORK,
    "AndroidManifest usesCleartextTraffic=true (cleartext HTTP allowed app-wide)",
    "AndroidManifest usesCleartextTraffic=true (app জুড়ে cleartext HTTP অনুমোদিত)",
    "Remove usesCleartextTraffic; use HTTPS and a narrow network security config for any legacy domain.",
    "usesCleartextTraffic সরান; HTTPS ব্যবহার করুন, legacy domain-এর জন্য সংকীর্ণ network security config দিন।"],
  ["FLUTTER-202", "flutter-config", "HIGH", "CWE-489", MV_RESILIENCE,
    "AndroidManifest android:debuggable=true",
    "AndroidManifest android:debuggable=true",
    "Never ship debuggable=true; release builds must set debuggable=false.",
    "Debuggable=true কখনো ship নয়; release build-এ debuggable=false থাকতে হবে।"],
  ["FLUTTER-203", "flutter-config", "MEDIUM", "CWE-312", MV_STORAGE,
    "AndroidManifest android:allowBackup=true (app data in cloud/USB backups)",
    "AndroidManifest android:allowBackup=true (app data cloud/USB backup-এ)",
    "Set allowBackup=false or define strict backup rules excluding secrets/tokens.",
    "allowBackup=false দিন অথবা secret/token বাদ দিয়ে কঠোর backup rule নির্ধারণ করুন।"],
  ["FLUTTER-204", "flutter-config", "MEDIUM", "CWE-926", MV_PLATFORM,
    "Exported Android component with intent-filter (other apps can invoke it)",
    "Intent-filterসহ exported Android component (অন্য app ডাকতে পারে)",
    "Set exported=false unless required; validate all intent extras/deep-link data in exported components.",
    "প্রয়োজন না হলে exported=false দিন; exported component-এ সব intent extra/deep-link data যাচাই করুন।"],
  ["FLUTTER-205", "flutter-config", "MEDIUM", "CWE-939", MV_PLATFORM,
    "Deep-link intent-filter without autoVerify or with custom scheme (link hijacking, potential)",
    "autoVerify ছাড়া বা custom schemeসহ deep-link intent-filter (link hijacking, potential)",
    "Use verified App Links (autoVerify + assetlinks.json) over https; treat custom-scheme data as untrusted.",
    "https-এ verified App Links (autoVerify + assetlinks.json) ব্যবহার করুন; custom-scheme data untrusted ধরুন।"],
  ["FLUTTER-206", "flutter-config", "LOW", "CWE-272", MV_PRIVACY,
    "Dangerous Android permission declared (least-privilege review, observation)",
    "Dangerous Android permission ঘোষণা (least-privilege যাচাই, observation)",
    "Request only permissions the feature needs, at point of use, with a clear rationale.",
    "শুধু feature-এর প্রয়োজনীয় permission, ব্যবহারের সময়, স্পষ্ট কারণসহ চান।"],
  ["FLUTTER-207", "flutter-config", "HIGH", "CWE-319", MV_NETWORK,
    "Network security config permits cleartext traffic",
    "Network security config cleartext traffic অনুমোদন করে",
    "Set cleartextTrafficPermitted=false; scope any exception to a single legacy domain.",
    "cleartextTrafficPermitted=false দিন; exception থাকলে এক legacy domain-এ সীমাবদ্ধ রাখুন।"],
  ["FLUTTER-208", "flutter-config", "HIGH", "CWE-295", MV_NETWORK,
    "Network security config trusts user-added CA certificates",
    "Network security config user-added CA certificate trust করে",
    "Trust system CAs only in release (remove <certificates src=\"user\"/>); pin for sensitive APIs.",
    "Release-এ শুধু system CA trust করুন (<certificates src=\"user\"/> সরান); sensitive API-তে pin করুন।"],
  ["FLUTTER-209", "flutter-config", "HIGH", "CWE-319", MV_NETWORK,
    "Info.plist ATS allows arbitrary loads (NSAllowsArbitraryLoads)",
    "Info.plist ATS arbitrary loads অনুমোদন করে (NSAllowsArbitraryLoads)",
    "Remove NSAllowsArbitraryLoads; add narrow NSExceptionDomains only for legacy HTTPS-incompatible hosts.",
    "NSAllowsArbitraryLoads সরান; legacy host-এর জন্য শুধু সংকীর্ণ NSExceptionDomains যোগ করুন।"],
  ["FLUTTER-210", "flutter-config", "LOW", "CWE-939", MV_PLATFORM,
    "Info.plist custom URL scheme registered (scheme hijacking, observation)",
    "Info.plist-এ custom URL scheme নিবন্ধিত (scheme hijacking, observation)",
    "Prefer Universal Links (associated domains); validate all custom-scheme URL data as untrusted.",
    "Universal Links (associated domains) ব্যবহার করুন; custom-scheme URL data untrusted ধরে যাচাই করুন।"],
  ["FLUTTER-211", "flutter-config", "HIGH", "CWE-489", MV_RESILIENCE,
    "Entitlements get-task-allow=true (debugger attach allowed)",
    "Entitlements get-task-allow=true (debugger attach অনুমোদিত)",
    "Release entitlements must not include get-task-allow; use a separate debug entitlements file.",
    "Release entitlements-এ get-task-allow থাকবে না; আলাদা debug entitlements file ব্যবহার করুন।"],
  ["FLUTTER-212", "flutter-config", "LOW", "CWE-359", MV_PRIVACY,
    "Sensitive API/plugin used without matching iOS usage-description key (potential)",
    "মিল থাকা iOS usage-description key ছাড়া sensitive API/plugin ব্যবহার (potential)",
    "Add the NSCameraUsageDescription/NSLocationWhenInUseUsageDescription/etc. key with an honest purpose string.",
    "সৎ উদ্দেশ্যের লেখাসহ NSCameraUsageDescription/NSLocationWhenInUseUsageDescription ইত্যাদি key যোগ করুন।"],
  ["FLUTTER-213", "webview", "HIGH", "CWE-749", MV_PLATFORM,
    "WebView JavaScriptMode.unrestricted",
    "WebView JavaScriptMode.unrestricted",
    "Disable JavaScript unless required; if required, load only trusted first-party content and validate navigation.",
    "প্রয়োজন না হলে JavaScript বন্ধ রাখুন; লাগলে শুধু trusted first-party content load করে navigation যাচাই করুন।"],
  ["FLUTTER-214", "webview", "MEDIUM", "CWE-749", MV_PLATFORM,
    "WebView JavaScript channel bridge exposed to page content",
    "Page content-এর কাছে WebView JavaScript channel bridge উন্মুক্ত",
    "Expose the smallest possible bridge, validate message origin/shape, and never expose tokens/native actions directly.",
    "যত ছোট সম্ভব bridge উন্মুক্ত করুন, message origin/shape যাচাই করুন, token/native action সরাসরি নয়।"],
  ["FLUTTER-215", "webview", "HIGH", "CWE-601", MV_PLATFORM,
    "WebView loads a tainted URL (loadRequest/loadUrl/initialUrl)",
    "WebView tainted URL load করে (loadRequest/loadUrl/initialUrl)",
    "Allowlist scheme/host before loading; block javascript:/file: URLs from untrusted input.",
    "Load-এর আগে scheme/host allowlist করুন; untrusted input থেকে javascript:/file: URL block করুন।"],
  ["FLUTTER-216", "webview", "HIGH", "CWE-295", MV_NETWORK,
    "InAppWebView accepts server trust challenge (onReceivedServerTrustAuthRequest proceed)",
    "InAppWebView server trust challenge গ্রহণ করে (onReceivedServerTrustAuthRequest proceed)",
    "Cancel on trust failure or verify against a pin; never PROCEED unconditionally.",
    "Trust ব্যর্থ হলে cancel করুন বা pin দিয়ে যাচাই করুন; শর্তহীন PROCEED কখনো নয়।"],
  ["FLUTTER-217", "webview", "HIGH", "CWE-79", MV_PLATFORM,
    "evaluateJavascript/runJavaScript with tainted/interpolated script",
    "Tainted/interpolated script দিয়ে evaluateJavascript/runJavaScript",
    "Pass data via a structured bridge with JSON encoding; never interpolate input into JavaScript source.",
    "JSON encodingসহ structured bridge দিয়ে data পাঠান; JavaScript source-এ input interpolation নয়।"],
  ["FLUTTER-218", "storage", "MEDIUM", "CWE-312", MV_STORAGE,
    "flutter_secure_storage AndroidOptions encryptedSharedPreferences=false",
    "flutter_secure_storage AndroidOptions encryptedSharedPreferences=false",
    "Keep encryptedSharedPreferences=true (or the Keystore-backed default) for secret storage.",
    "Secret storage-এ encryptedSharedPreferences=true (বা Keystore-backed default) রাখুন।"],
  ["FLUTTER-219", "auth", "MEDIUM", "CWE-308", MV_AUTH,
    "local_auth authenticate with biometricOnly=false (device PIN fallback for sensitive action, potential)",
    "biometricOnly=false দিয়ে local_auth authenticate (sensitive কাজে device PIN fallback, potential)",
    "For high-value actions require biometricOnly=true and re-authenticate server-side for critical operations.",
    "High-value কাজে biometricOnly=true চান এবং critical operation-এ server-side re-authenticate করুন।"],
  ["FLUTTER-220", "upload", "MEDIUM", "CWE-434", MV_CODE,
    "File upload validated by extension only (allowedExtensions without content check, potential)",
    "শুধু extension দিয়ে file upload validation (content check ছাড়া allowedExtensions, potential)",
    "Validate content type/magic bytes and size on the server; extension checks are cosmetic.",
    "Server-এ content type/magic bytes ও size যাচাই করুন; extension check শুধু বাহ্যিক।"],
  ["FLUTTER-221", "firebase", "CRITICAL", "CWE-798", MV_STORAGE,
    "Firebase service-account/private-key/server-key material in config (redacted)",
    "Config-এ Firebase service-account/private-key/server-key (লুকানো)",
    "Remove privileged Firebase keys from the client/repo, rotate them, and use them only on a server.",
    "Client/repo থেকে privileged Firebase key সরিয়ে rotate করুন, শুধু server-এ ব্যবহার করুন।"],
  ["FLUTTER-222", "firebase", "HIGH", "CWE-862", MV_AUTH,
    "Firestore/Storage rules allow read/write if true (public database)",
    "Firestore/Storage rules allow read/write if true (public database)",
    "Require authentication and per-user authorization in rules (request.auth.uid checks); test with the rules simulator.",
    "Rules-এ authentication ও per-user authorization চান (request.auth.uid check); rules simulator দিয়ে test করুন।"],
  ["FLUTTER-223", "firebase", "INFO", "CWE-200", MV_PLATFORM,
    "Firebase public client configuration present (apiKey/projectId/appId — not a secret, observation)",
    "Firebase public client configuration আছে (apiKey/projectId/appId — secret নয়, observation)",
    "This is public by design; protect data with Firestore/Storage rules, App Check and API-key restrictions, not secrecy.",
    "এটি design অনুযায়ী public; data রক্ষা করুন Firestore/Storage rules, App Check ও API-key restriction দিয়ে, গোপনীয়তা দিয়ে নয়।"],
  ["FLUTTER-224", "navigation", "MEDIUM", "CWE-359", MV_PRIVACY,
    "Sensitive value or tainted route passed through navigation (route arguments/name)",
    "Navigation দিয়ে sensitive মান বা tainted route পাঠানো (route arguments/name)",
    "Keep tokens out of route arguments; allowlist route names and validate deep-link parameters.",
    "Token route argument-এ রাখবেন না; route name allowlist করে deep-link parameter যাচাই করুন।"],
  ["FLUTTER-225", "navigation", "MEDIUM", "CWE-862", MV_AUTH,
    "go_router redirect without authentication check for protected routes (potential)",
    "Protected route-এর জন্য authentication check ছাড়া go_router redirect (potential)",
    "Check auth state in redirect for protected locations and enforce authorization server-side as well.",
    "Protected location-এর redirect-এ auth state যাচাই করুন এবং server-side-ও authorization enforce করুন।"],
  ["FLUTTER-226", "permission", "MEDIUM", "CWE-272", MV_PRIVACY,
    "Sensitive permission requested in code (locationAlways/sms/microphone/storage, observation)",
    "Code-এ sensitive permission চাওয়া (locationAlways/sms/microphone/storage, observation)",
    "Request the least-privilege permission at point of use (e.g. locationWhenInUse, not locationAlways).",
    "ব্যবহারের সময় least-privilege permission চান (যেমন locationAlways নয়, locationWhenInUse)।"],
  ["FLUTTER-227", "channel", "MEDIUM", "CWE-749", MV_PLATFORM,
    "MethodChannel handler without method/argument validation (trust boundary, potential)",
    "Method/argument validation ছাড়া MethodChannel handler (trust boundary, potential)",
    "Allowlist method names and validate argument types/values on both sides of the channel.",
    "Channel-এর দুই পাশেই method name allowlist করে argument type/মান যাচাই করুন।"],
  ["FLUTTER-228", "channel", "LOW", "CWE-359", MV_PRIVACY,
    "Sensitive/tainted data sent over platform channel / AndroidIntent (observation)",
    "Platform channel / AndroidIntent দিয়ে sensitive/tainted data পাঠানো (observation)",
    "Minimize secrets crossing the platform boundary; validate intent action/data and prefer explicit intents.",
    "Platform boundary পার হওয়া secret কমান; intent action/data যাচাই করে explicit intent ব্যবহার করুন।"],
  ["FLUTTER-229", "navigation", "HIGH", "CWE-601", MV_PLATFORM,
    "Deep-link URI used for navigation without validation (uni_links/app_links)",
    "Validation ছাড়া deep-link URI দিয়ে navigation (uni_links/app_links)",
    "Parse and allowlist deep-link host/path/parameters before navigating; treat links as attacker-controlled.",
    "Navigate-এর আগে deep-link host/path/parameter allowlist করুন; link attacker-controlled ধরুন।"],
  ["FLUTTER-230", "navigation", "MEDIUM", "CWE-862", MV_AUTH,
    "onGenerateRoute serves protected routes without an auth check (potential)",
    "Auth check ছাড়া onGenerateRoute protected route দেয় (potential)",
    "Check authentication in onGenerateRoute for protected route names and enforce it server-side too.",
    "Protected route name-এর জন্য onGenerateRoute-এ authentication যাচাই করুন, server-side-ও enforce করুন।"],
  ["FLUTTER-231", "webview", "HIGH", "CWE-79", MV_PLATFORM,
    "WebView loads a javascript: URL",
    "WebView javascript: URL load করে",
    "Never load javascript: URLs; use a structured JS bridge with encoded data instead.",
    "javascript: URL কখনো load নয়; encoded dataসহ structured JS bridge ব্যবহার করুন।"],
  ["FLUTTER-232", "webview", "MEDIUM", "CWE-749", MV_PLATFORM,
    "InAppWebView allows file access / universal access from file URLs",
    "InAppWebView file access / file URL থেকে universal access অনুমোদন করে",
    "Disable allowFileAccess and allowUniversalAccessFromFileURLs unless a reviewed offline feature needs them.",
    "Reviewed offline feature না লাগলে allowFileAccess ও allowUniversalAccessFromFileURLs বন্ধ রাখুন।"],
  ["FLUTTER-233", "webview", "MEDIUM", "CWE-319", MV_NETWORK,
    "WebView mixed content always allowed (HTTPS page loading HTTP resources)",
    "WebView mixed content সবসময় অনুমোদিত (HTTPS page HTTP resource load করে)",
    "Use MIXED_CONTENT_NEVER_ALLOW and serve all subresources over HTTPS.",
    "MIXED_CONTENT_NEVER_ALLOW ব্যবহার করুন এবং সব subresource HTTPS-এ দিন।"],
  ["FLUTTER-234", "flutter-config", "LOW", "CWE-359", MV_PRIVACY,
    "Privacy manifest missing required-reason declaration for used API (potential)",
    "ব্যবহৃত API-র জন্য privacy manifest-এ required-reason declaration নেই (potential)",
    "Declare NSPrivacyAccessedAPITypes with approved reasons for UserDefaults/file-timestamp/etc. APIs you use.",
    "ব্যবহৃত UserDefaults/file-timestamp ইত্যাদি API-র জন্য approved reasonসহ NSPrivacyAccessedAPITypes ঘোষণা করুন।"],
  ["FLUTTER-235", "firebase", "MEDIUM", "CWE-489", MV_RESILIENCE,
    "Firebase emulator endpoints used in app code (potential release leak)",
    "App code-এ Firebase emulator endpoint ব্যবহার (potential release leak)",
    "Gate emulator use behind kDebugMode/a debug flavor so release builds talk to production with real rules.",
    "Emulator ব্যবহার kDebugMode/debug flavor দিয়ে gate করুন যাতে release build আসল rulesসহ production-এ যায়।"],
  ["FLUTTER-236", "firebase", "MEDIUM", "CWE-20", MV_CODE,
    "Firestore document/collection path built from tainted input",
    "Tainted input দিয়ে Firestore document/collection path তৈরি",
    "Validate IDs against an allowlist/format and enforce per-user access in Firestore rules.",
    "ID allowlist/format দিয়ে যাচাই করুন এবং Firestore rules-এ per-user access enforce করুন।"],
  ["FLUTTER-237", "lifecycle", "LOW", "CWE-359", MV_PRIVACY,
    "Sensitive content shown without app-lifecycle background protection (observation)",
    "App-lifecycle background protection ছাড়া sensitive content দেখানো (observation)",
    "Blur/hide sensitive screens on AppLifecycleState.inactive/paused and consider FLAG_SECURE for high-value screens.",
    "AppLifecycleState.inactive/paused-এ sensitive screen blur/hide করুন, high-value screen-এ FLAG_SECURE ভাবুন।"],
  ["FLUTTER-238", "storage", "MEDIUM", "CWE-312", MV_STORAGE,
    "Sensitive value placed in WorkManager/background task inputData (persisted plaintext)",
    "WorkManager/background task inputData-তে sensitive মান (persisted plaintext)",
    "Pass an opaque ID to background work and fetch secrets from secure storage inside the task.",
    "Background work-এ opaque ID পাঠিয়ে task-এর ভিতরে secure storage থেকে secret আনুন।"],
  ["FLUTTER-239", "flutter-config", "MEDIUM", "CWE-939", MV_PLATFORM,
    "Entitlements associated-domains wildcard (applinks:*)",
    "Entitlements associated-domains wildcard (applinks:*)",
    "List exact associated domains; wildcards let any matching host claim your links.",
    "Exact associated domain তালিকাভুক্ত করুন; wildcard-এ যেকোনো মিল থাকা host link দাবি করতে পারে।"],
  ["FLUTTER-240", "flutter-config", "MEDIUM", "CWE-359", MV_PRIVACY,
    "AndroidManifest requestLegacyExternalStorage=true (broad file access)",
    "AndroidManifest requestLegacyExternalStorage=true (ব্যাপক file access)",
    "Migrate to scoped storage/MediaStore and remove requestLegacyExternalStorage.",
    "Scoped storage/MediaStore-এ migrate করে requestLegacyExternalStorage সরান।"],
];
const DART_RULE_ROWS_3: DtRuleRow[] = [
  ["DEP-301", "dependency", "MEDIUM", "CWE-829", MV_CODE,
    "pub git dependency without a pinned ref (branch/main moves)",
    "Pinned ref ছাড়া pub git dependency (branch/main বদলায়)",
    "Pin git dependencies to a full commit SHA ref and review updates deliberately.",
    "Git dependency full commit SHA ref-এ pin করে update সচেতনভাবে review করুন।"],
  ["DEP-302", "dependency", "LOW", "CWE-829", MV_CODE,
    "pub path dependency (local code, provenance observation)",
    "pub path dependency (local code, provenance observation)",
    "Path dependencies are fine for monorepos; publish or pin them for reproducible release builds.",
    "Monorepo-তে path dependency ঠিক আছে; reproducible release build-এর জন্য publish/pin করুন।"],
  ["DEP-303", "dependency", "LOW", "CWE-829", MV_CODE,
    "dependency_overrides present (forced versions, observation)",
    "dependency_overrides আছে (forced version, observation)",
    "Review every override; remove overrides that mask vulnerable or incompatible versions.",
    "প্রতি override review করুন; vulnerable/incompatible version ঢাকা override সরান।"],
  ["DEP-304", "dependency", "MEDIUM", "CWE-829", MV_CODE,
    "pub hosted dependency from a custom (non-pub.dev) server",
    "Custom (pub.dev নয়) server থেকে pub hosted dependency",
    "Verify the custom host is trusted and pinned; dependency-confusion risk rises with look-alike package names.",
    "Custom host trusted ও pinned কিনা যাচাই করুন; একই নামের package-এ dependency-confusion ঝুঁকি বাড়ে।"],
  ["DEP-305", "dependency", "MEDIUM", "CWE-1104", MV_CODE,
    "pub version constraint is any/unbounded (unpinned dependency)",
    "pub version constraint any/unbounded (unpinned dependency)",
    "Use a caret constraint with an upper bound and commit pubspec.lock for apps.",
    "Upper boundসহ caret constraint ব্যবহার করুন এবং app-এর জন্য pubspec.lock commit করুন।"],
  ["DEP-306", "dependency", "LOW", "CWE-1104", MV_CODE,
    "pubspec.yaml supplied without pubspec.lock (unreproducible resolution, observation)",
    "pubspec.lock ছাড়া pubspec.yaml (unreproducible resolution, observation)",
    "Commit pubspec.lock for applications so builds resolve identical versions.",
    "Application-এর জন্য pubspec.lock commit করুন যাতে build-এ একই version resolve হয়।"],
  ["DEP-307", "dependency", "LOW", "CWE-829", MV_CODE,
    "pubspec.lock hosted package without sha256 content hash",
    "pubspec.lock hosted package-এ sha256 content hash নেই",
    "Regenerate the lockfile with a current pub so hosted packages carry sha256 hashes; verify before release.",
    "বর্তমান pub দিয়ে lockfile regenerate করুন যাতে hosted package-এ sha256 hash থাকে; release-এর আগে যাচাই করুন।"],
  ["DEP-308", "dependency", "LOW", "CWE-829", MV_CODE,
    "pubspec.lock resolves a package from git/path source (provenance observation)",
    "pubspec.lock git/path source থেকে package resolve করে (provenance observation)",
    "Review git/path-sourced packages in the lockfile, including transitive ones, and pin their refs.",
    "Transitiveসহ lockfile-এর git/path-sourced package review করে ref pin করুন।"],
  ["DEP-309", "dependency", "MEDIUM", "CWE-1104", MV_CODE,
    "Dart SDK constraint allows pre-null-safety versions (<2.12)",
    "Dart SDK constraint pre-null-safety version অনুমোদন করে (<2.12)",
    "Raise the SDK lower bound to a maintained null-safe Dart (>=3.0) and update dependencies.",
    "SDK lower bound maintained null-safe Dart-এ (>=3.0) তুলে dependency update করুন।"],
  ["DEP-310", "dependency", "MEDIUM", "CWE-1104", MV_CODE,
    "Android Gradle dependency with dynamic version (+/latest)",
    "Dynamic versionসহ Android Gradle dependency (+/latest)",
    "Pin exact Gradle dependency versions (or a version catalog) for reproducible builds.",
    "Reproducible build-এর জন্য exact Gradle dependency version (বা version catalog) pin করুন।"],
  ["DEP-311", "dependency", "MEDIUM", "CWE-829", MV_CODE,
    "Podfile git pod without a pinned commit",
    "Pinned commit ছাড়া Podfile git pod",
    "Pin git pods to a full :commit SHA and commit Podfile.lock.",
    "Git pod full :commit SHA-তে pin করে Podfile.lock commit করুন।"],
  ["DEP-312", "dependency", "HIGH", "CWE-1104", MV_CODE,
    "Dependency matches imported advisory intel (OSV/NVD/GitHub Advisory)",
    "Dependency imported advisory intel-এর সঙ্গে মেলে (OSV/NVD/GitHub Advisory)",
    "Upgrade to the fixed version named in the advisory; verify the affected range against your lockfile.",
    "Advisory-তে বলা fixed version-এ upgrade করুন; lockfile-এর সঙ্গে affected range যাচাই করুন।"],
  ["DEP-313", "dependency", "LOW", "CWE-1104", MV_CODE,
    "Dependency older than imported latest-version metadata (outdated, observation)",
    "Dependency imported latest-version metadata-র চেয়ে পুরনো (outdated, observation)",
    "Plan an upgrade and re-test; outdated alone is not a vulnerability without an advisory.",
    "Upgrade পরিকল্পনা করে re-test করুন; advisory ছাড়া শুধু outdated মানেই vulnerability নয়।"],
  ["DEP-314", "dependency", "MEDIUM", "CWE-1104", MV_CODE,
    "pubspec.lock version does not satisfy the pubspec.yaml constraint (lockfile inconsistency)",
    "pubspec.lock version pubspec.yaml constraint মানে না (lockfile inconsistency)",
    "Re-run pub get in a trusted environment and commit the consistent lockfile; investigate unexpected changes.",
    "Trusted environment-এ pub get চালিয়ে consistent lockfile commit করুন; অপ্রত্যাশিত বদল তদন্ত করুন।"],
  ["DEP-315", "dependency", "HIGH", "CWE-319", MV_NETWORK,
    "pub git dependency fetched over cleartext http://",
    "Cleartext http:// দিয়ে pub git dependency আনা",
    "Fetch git dependencies over https/ssh with a pinned commit ref.",
    "Pinned commit refসহ https/ssh দিয়ে git dependency আনুন।"],
  ["DEP-316", "dependency", "HIGH", "CWE-319", MV_NETWORK,
    "Android Gradle Maven repository over cleartext http://",
    "Cleartext http:// দিয়ে Android Gradle Maven repository",
    "Use https Maven repositories only; cleartext repos allow artifact tampering.",
    "শুধু https Maven repository ব্যবহার করুন; cleartext repo-তে artifact tampering সম্ভব।"],
  ["DEP-317", "dependency", "HIGH", "CWE-798", MV_STORAGE,
    ".env file bundled as a Flutter asset (secrets ship inside the app)",
    "Flutter asset হিসেবে .env file bundled (secret app-এর ভিতরে যায়)",
    "Never bundle .env/secrets as assets; fetch secrets from a backend at runtime and rotate exposed values.",
    ".env/secret কখনো asset হিসেবে bundle নয়; runtime-এ backend থেকে secret আনুন ও প্রকাশিত মান rotate করুন।"],
  ["DEP-318", "dependency", "LOW", "CWE-1104", MV_CODE,
    "Podfile supplied without Podfile.lock (unreproducible pods, observation)",
    "Podfile.lock ছাড়া Podfile (unreproducible pods, observation)",
    "Commit Podfile.lock so iOS builds resolve identical pod versions.",
    "Podfile.lock commit করুন যাতে iOS build-এ একই pod version resolve হয়।"],
  ["DEP-319", "dependency", "LOW", "CWE-1104", MV_CODE,
    "Pre-release dependency version (-dev/-beta/-alpha) in production constraints",
    "Production constraint-এ pre-release dependency version (-dev/-beta/-alpha)",
    "Prefer stable releases for production; pin and review any required pre-release deliberately.",
    "Production-এ stable release ব্যবহার করুন; প্রয়োজনীয় pre-release pin করে সচেতনভাবে review করুন।"],
  ["DEP-320", "dependency", "MEDIUM", "CWE-829", MV_CODE,
    "pubspec.lock hosted package resolved from a non-pub.dev URL",
    "pubspec.lock hosted package non-pub.dev URL থেকে resolved",
    "Verify the custom host and package provenance; unexpected hosts can indicate dependency confusion/tampering.",
    "Custom host ও package provenance যাচাই করুন; অপ্রত্যাশিত host dependency confusion/tampering-এর লক্ষণ হতে পারে।"],
];
function dartRule(row: DtRuleRow): DartRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, remEn, remBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: dtLs(bn, en),
    description: dtLs(
      `${bn} — AST/data-flow প্রমাণসহ চিহ্নিত; শুধু sensitive API থাকলেই vulnerability বলা হয় না, input-এর উৎস ও validation দেখা হয়।`,
      `${en} — flagged with AST/data-flow evidence; a sensitive API alone is not called a vulnerability, input origin and validation are considered.`),
    remediation: dtLs(remBn, remEn),
    falsePositives:
      "Name-based resolution within supplied files; framework " +
      "wrappers, generated code and runtime configuration can " +
      "change the verdict — POTENTIAL/OBSERVATION findings need " +
      "manual review, CONFIRMED ones carry taint/constant evidence.",
    evidenceRequirement:
      "File, line, column, redacted source evidence and, for " +
      "taint rules, the source-to-sink path.",
    references:
      "OWASP MASVS; Dart/Flutter security documentation; " +
      "pub.dev package publishing/security guidance; " +
      "OSV/NVD/GitHub Advisory data (imported intel only).",
    version: DART_RULE_VERSION,
  };
}
export const DART_RULES: DartRuleMeta[] =
  [...DART_RULE_ROWS, ...DART_RULE_ROWS_2, ...DART_RULE_ROWS_3]
    .map(dartRule);
export const DART_RULE_MAP =
  new Map(DART_RULES.map((r) => [r.id, r]));

/* ============================ analyzer ============================ */
export type DartClassification =
  "CONFIRMED" | "POTENTIAL" | "OBSERVATION";
export interface DartIntelEntry {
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
export interface DartCustomRule {
  id: string; name?: string; severity?: Severity; cwe?: string;
  pattern: string; message?: string;
}
export interface DartOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: DartCustomRule[];
  intel?: DartIntelEntry[];
  deps?: string[];
  suppressions?: { ruleId: string; file?: string; line?: number;
    justification: string }[];
  shouldCancel?: () => boolean;
}
export interface DartFileInput { filename: string; code: string }

interface ValInfo {
  tainted?: string;
  constStr?: string;
  constNum?: number;
  dynamic?: boolean;
  sanitized?: boolean;
  canonical?: boolean;
  typeName?: string;
  secret?: boolean;
  weakRandom?: boolean;
  numeric?: boolean;
  boolConst?: boolean;
  fromSource?: boolean;
  interpTainted?: boolean;
}
type Env = Map<string, ValInfo>;
interface MethodSummary {
  name: string;
  returnsParamTaint: Set<number>;
  returnsSourceTaint: boolean;
  sinkParams: { index: number; ruleId: string; line: number;
    file: string }[];
}
const DT_SECRET_NAME =
  /pass(word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|credential|server[_-]?key/i;
const DT_TOKEN_NAME = /(^|[_-])token([_-]|$)|token$/i;
const DT_PLACEHOLDER =
  /^(example|test|dummy|sample|changeme|placeholder|your[-_ ]|xxx+|\*+|redacted|none|null|todo|development|localhost|insert|replace)/i;
const DT_SQL_TEXT =
  /\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|CREATE\s+TABLE)\b/i;
const DT_KEY_MATERIAL =
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b|\"private_key\"\s*:|service_account|AAAA[A-Za-z0-9_-]{100,}:[A-Za-z0-9_-]{100,}/;
/** Firebase public client config keys — NOT secrets. */
const DT_FIREBASE_PUBLIC_KEY =
  /^(apiKey|api_key|projectId|project_id|appId|app_id|messagingSenderId|storageBucket|authDomain|databaseURL|measurementId|iosBundleId|androidPackageName)$/i;

interface DtCtx {
  unit: DtUnit;
  funcName: string;
  enclosingType: string;
  attrs: string[];
  modifiers: string[];
  params: DtParam[];
  returnVals: ValInfo[];
  summaryMode: boolean;
  summary?: MethodSummary;
  debugGuarded: boolean;
  inCatch: string[];
  closureDepth: number;
}

function dtCalleeName(n: DtNode | undefined): string {
  if (!n) return "";
  if (n.kind === "name") return n.name ?? "";
  if (n.kind === "member") return n.name ?? "";
  if (n.kind === "paren") return dtCalleeName(n.children[0]);
  if (n.kind === "unary") return dtCalleeName(n.children[0]);
  return "";
}
function dtReceiverText(n: DtNode | undefined): string {
  if (!n) return "";
  if (n.kind === "member") return dartExprText(n.children[0]);
  return "";
}
function dtArg(call: DtNode, label: string): DtNode | undefined {
  return call.children.slice(1).find(
    (a) => a.extra?.label === label)?.children[0];
}
function dtPosArgs(call: DtNode): DtNode[] {
  return call.children.slice(1)
    .filter((a) => !a.extra?.label)
    .map((a) => a.children[0]);
}
function dtAllArgs(call: DtNode): DtNode[] {
  return call.children.slice(1).map((a) => a.children[0]);
}
function dtSubtreeHas(n: DtNode, pred: (n: DtNode) => boolean): boolean {
  if (pred(n)) return true;
  return n.children.some((c) => dtSubtreeHas(c, pred));
}
function dtNamesIn(n: DtNode): string[] {
  const names: string[] = [];
  walkDart(n, (x) => {
    if (x.kind === "name" && x.name) names.push(x.name);
    if (x.kind === "member" && x.name) names.push(x.name);
  });
  return names;
}
function dtIsSensitiveName(name: string): boolean {
  return DT_SECRET_NAME.test(name) || DT_TOKEN_NAME.test(name) ||
    /^(password|passwd|pwd|otp|pin|authToken|accessToken|refreshToken|idToken|sessionToken|apiKey|secret|privateKey)$/i
      .test(name);
}

class DartAnalyzer {
  specs: FindingSpec[] = [];
  summaries = new Map<string, MethodSummary>();
  globalEnv: Env = new Map();
  units: DtUnit[];
  options: DartOptions;
  frameworks: string[];
  constructor(units: DtUnit[], options: DartOptions,
              frameworks: string[]) {
    this.units = units;
    this.options = options;
    this.frameworks = frameworks;
  }

  emit(
    ruleId: string, unit: DtUnit, node: DtNode, note: string,
    classification: DartClassification = "POTENTIAL",
    confidence?: number,
  ): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly &&
        !this.options.enabledOnly.includes(ruleId)) return;
    if (this.options.suppressions?.some((s) =>
      s.ruleId === ruleId &&
      (!s.file || s.file === unit.filename) &&
      (s.line === undefined || s.line === node.line))) return;
    const meta = DART_RULE_MAP.get(ruleId);
    if (!meta) return;
    const evidence = redact(
      (unit.lines[node.line - 1] ?? dartExprText(node)).trim())
      .slice(0, 300);
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: meta.severity,
      confidence: confidence ??
        (classification === "CONFIRMED" ? 90
          : classification === "POTENTIAL" ? 65 : 50),
      language: "dart", analyzerVersion: DART_ANALYZER_VERSION,
      referenceValue: unit.filename, line: node.line,
      column: node.col,
      evidence: `${evidence} — ${note}`.slice(0, 400),
      explanation: dtLs(
        `${meta.description.bn} [${classification}] ${note}`,
        `${meta.description.en} [${classification}] ${note}`),
      remediation: meta.remediation,
      verification: classification === "CONFIRMED"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }

  classificationFor(val: ValInfo): DartClassification {
    if (!val.tainted) return "POTENTIAL";
    return /parameter|deep link|platform channel|network|WebView|environment|clipboard|route/i
      .test(val.tainted) ? "CONFIRMED" : "POTENTIAL";
  }
  risky(val: ValInfo): boolean {
    return !val.sanitized && !val.numeric &&
      (!!val.tainted || !!val.interpTainted ||
       (!!val.dynamic && val.constStr === undefined));
  }
  taintSink(
    ruleId: string, ctx: DtCtx, node: DtNode, val: ValInfo,
    sinkName: string,
  ): boolean {
    if (!this.risky(val)) return false;
    if (ctx.summaryMode && ctx.summary && val.tainted) {
      const m = val.tainted.match(/param#(\d+)/);
      if (m) {
        ctx.summary.sinkParams.push({
          index: Number(m[1]), ruleId, line: node.line,
          file: ctx.unit.filename,
        });
      }
      return true;
    }
    if (ctx.summaryMode) return true;
    this.emit(ruleId, ctx.unit, node,
      `source-to-sink: ${val.tainted ?? "dynamic value"} -> ${sinkName}`,
      this.classificationFor(val));
    return true;
  }

  analyze(): FindingSpec[] {
    for (const unit of this.units) {
      for (const fn of unit.functions) {
        const summary: MethodSummary = {
          name: fn.name ?? "",
          returnsParamTaint: new Set(),
          returnsSourceTaint: false,
          sinkParams: [],
        };
        if (summary.name && !this.summaries.has(summary.name)) {
          this.summaries.set(summary.name, summary);
        }
        const ctx = this.funcCtx(unit, fn, true, summary);
        const env = this.paramEnv(fn, true);
        const body = fn.children.find((c) => c.kind === "block");
        if (body) this.walkStatement(body, env, ctx);
        for (const rv of ctx.returnVals) {
          const m = rv.tainted?.match(/param#(\d+)/);
          if (m) summary.returnsParamTaint.add(Number(m[1]));
          else if (rv.tainted) summary.returnsSourceTaint = true;
        }
      }
    }
    for (const unit of this.units) {
      if (this.options.shouldCancel?.()) break;
      this.analyzeUnit(unit);
    }
    this.applyCustomRules();
    const seen = new Set<string>();
    return this.specs.filter((s) => {
      const key = `${s.ruleId}|${s.referenceValue}|${s.line}|${s.column}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  applyCustomRules(): void {
    for (const rule of this.options.customRules ?? []) {
      let re: RegExp;
      try { re = new RegExp(rule.pattern); } catch { continue; }
      for (const unit of this.units) {
        unit.lines.forEach((line, idx) => {
          if (!re.test(line)) return;
          this.specs.push({
            id: rule.id, ruleId: rule.id, category: "custom",
            severity: rule.severity ?? "MEDIUM", confidence: 60,
            language: "dart",
            analyzerVersion: DART_ANALYZER_VERSION,
            referenceValue: unit.filename, line: idx + 1, column: 1,
            evidence: redact(line.trim()).slice(0, 300),
            explanation: dtLs(
              rule.message ?? rule.name ?? "Custom rule match",
              rule.message ?? rule.name ?? "Custom rule match"),
            remediation: dtLs(
              "Custom rule অনুযায়ী যাচাই করুন।",
              "Review against the custom rule."),
            verification: "POTENTIAL",
            cwe: rule.cwe ?? "CWE-20",
          });
        });
      }
    }
  }

  funcCtx(unit: DtUnit, fn: DtNode, summaryMode: boolean,
          summary?: MethodSummary): DtCtx {
    return {
      unit,
      funcName: fn.name ?? "",
      enclosingType: String(fn.extra?.enclosing ?? ""),
      attrs: (fn.extra?.attrs as string[] | undefined) ?? [],
      modifiers: (fn.extra?.modifiers as string[] | undefined) ?? [],
      params: (fn.extra?.params as DtParam[] | undefined) ?? [],
      returnVals: [],
      summaryMode,
      summary,
      debugGuarded: false,
      inCatch: [],
      closureDepth: 0,
    };
  }
  paramEnv(fn: DtNode, summaryMode: boolean): Env {
    const env: Env = new Map(this.globalEnv);
    const params = (fn.extra?.params as DtParam[] | undefined) ?? [];
    params.forEach((p, idx) => {
      const numeric =
        /^(int|double|num|bool|Duration)\??$/.test(p.type.trim());
      const trusted = /^(BuildContext|Widget|Key|Color|TextStyle|ThemeData)$/
        .test(p.type.trim()) || p.name === "context";
      env.set(p.name, {
        tainted: trusted ? undefined : summaryMode
          ? `param#${idx}`
          : `parameter '${p.name}' (user-controlled boundary)`,
        dynamic: !numeric && !trusted,
        numeric,
        typeName: p.type,
        secret: dtIsSensitiveName(p.name),
      });
    });
    return env;
  }

  analyzeUnit(unit: DtUnit): void {
    const topCtx: DtCtx = {
      unit, funcName: "", enclosingType: "", attrs: [],
      modifiers: [], params: [], returnVals: [],
      summaryMode: false, debugGuarded: false, inCatch: [],
      closureDepth: 0,
    };
    if (unit.imports.some((i) => i === "dart:mirrors")) {
      const line = unit.lines.findIndex(
        (l) => l.includes("dart:mirrors")) + 1;
      this.emit("DART-118", unit,
        { kind: "directive", line: Math.max(1, line), col: 1,
          children: [] },
        "dart:mirrors imported (reflection; unavailable in Flutter)",
        "POTENTIAL", 80);
    }
    // fields outside function bodies (class/top-level)
    const localFields = new Set<DtNode>();
    for (const fn of unit.functions) {
      walkDart(fn, (n) => {
        if (n.kind === "field") localFields.add(n);
      });
    }
    const env: Env = new Map();
    for (const field of unit.fields) {
      if (localFields.has(field)) continue;
      const ctx: DtCtx = { ...topCtx,
        enclosingType: String(field.extra?.enclosing ?? "") };
      this.walkField(field, env, ctx);
    }
    this.globalEnv = new Map(env);
    for (const fn of unit.functions) {
      const ctx = this.funcCtx(unit, fn, false);
      const fenv = this.paramEnv(fn, false);
      for (const child of fn.children) {
        if (child.kind === "block") {
          this.walkStatement(child, fenv, ctx);
        } else {
          this.evalExpr(child, fenv, ctx);
        }
      }
    }
    // top-level statements / enum value arguments
    for (const child of unit.program.children) {
      if (child.kind === "exprStmt") {
        this.walkStatement(child, new Map(env), topCtx);
      }
    }
    for (const type of unit.types) {
      for (const child of type.children) {
        if (child.kind === "enumValue") {
          for (const arg of child.children) {
            this.evalExpr(arg, new Map(env), topCtx);
          }
        }
      }
    }
    this.lifecycleCheck(unit, topCtx);
    this.firebasePublicCheck(unit, topCtx);
  }

  lifecycleCheck(unit: DtUnit, ctx: DtCtx): void {
    if (/didChangeAppLifecycleState|AppLifecycleState|FLAG_SECURE|flutter_windowmanager/
        .test(unit.code)) return;
    let reported = false;
    walkDart(unit.program, (n) => {
      if (reported || n.kind !== "call") return;
      const callee = dtCalleeName(n.children[0]);
      if (callee !== "Text" && callee !== "SelectableText") return;
      const names = n.children.slice(1)
        .flatMap((a) => dtNamesIn(a));
      if (names.some((x) => dtIsSensitiveName(x))) {
        reported = true;
        this.emit("FLUTTER-237", unit, n,
          "sensitive value displayed; no app-lifecycle background protection found in supplied file",
          "OBSERVATION", 45);
      }
    });
    void ctx;
  }
  firebasePublicCheck(unit: DtUnit, ctx: DtCtx): void {
    const isFirebaseOptions =
      /firebase_options\.dart$/i.test(unit.filename) ||
      /FirebaseOptions/.test(unit.code);
    if (!isFirebaseOptions) return;
    const m = unit.code.match(/\bapiKey\s*[:=]\s*['"](AIza[0-9A-Za-z_-]{10,})['"]/);
    if (!m) return;
    const line = unit.code.slice(0, m.index ?? 0)
      .split("\n").length;
    this.emit("FLUTTER-223", unit,
      { kind: "field", line, col: 1, children: [] },
      "Firebase public client apiKey present (public by design, not a secret; protect with rules/App Check/API-key restrictions)",
      "OBSERVATION", 90);
    void ctx;
  }

  walkField(field: DtNode, env: Env, ctx: DtCtx): void {
    const name = field.name ?? "";
    const init = field.children[0];
    let val: ValInfo = { dynamic: true,
      typeName: String(field.extra?.type ?? "") };
    if (init) {
      val = this.evalExpr(init, env, ctx, name);
      this.secretCheck(name, val, field, ctx);
    }
    const patternNames =
      (field.extra?.patternNames as string[] | undefined) ?? [];
    for (const pn of patternNames) {
      env.set(pn, { ...val, secret: dtIsSensitiveName(pn) });
    }
    if (name && !patternNames.length) {
      env.set(name, { ...val,
        secret: val.secret || dtIsSensitiveName(name),
        typeName: String(field.extra?.type ?? val.typeName ?? "") });
    }
  }

  secretCheck(name: string, val: ValInfo, node: DtNode,
              ctx: DtCtx): void {
    if (val.constStr === undefined) return;
    const value = val.constStr;
    if (DT_KEY_MATERIAL.test(value)) {
      this.emit("SRC-002", ctx.unit, node,
        `private key / service-account / server-key material assigned to '${name}' (value redacted)`,
        "CONFIRMED", 95);
      return;
    }
    if (!dtIsSensitiveName(name)) return;
    if (value.length < 8 || DT_PLACEHOLDER.test(value)) return;
    // Firebase public client config is NOT a secret.
    if (DT_FIREBASE_PUBLIC_KEY.test(name) &&
        (/^AIza[0-9A-Za-z_-]{10,}$/.test(value) ||
         /firebase_options\.dart$/i.test(ctx.unit.filename) ||
         /FirebaseOptions/.test(ctx.unit.code))) {
      return;
    }
    if (/^(https?:\/\/|package:|dart:)/.test(value)) return;
    this.emit("SRC-001", ctx.unit, node,
      `hardcoded secret assigned to '${name}' (value redacted)`,
      "CONFIRMED", 90);
  }

  walkStatement(node: DtNode, env: Env, ctx: DtCtx): void {
    switch (node.kind) {
      case "block": {
        const inner: Env = new Map(env);
        for (const child of node.children) {
          this.walkStatement(child, inner, ctx);
        }
        // propagate assignments to outer names
        for (const [k, v] of inner) {
          if (env.has(k)) env.set(k, v);
        }
        return;
      }
      case "if": {
        const cond = node.children[0];
        const condVal = cond ? this.evalExpr(cond, env, ctx) : {};
        void condVal;
        const condText = cond ? dartExprText(cond) : "";
        const debugPositive = /\bkDebugMode\b/.test(condText) &&
          !/!\s*kDebugMode|kDebugMode\s*==\s*false/.test(condText);
        const thenNode = node.children[1];
        const elseNode = node.children[2];
        if (debugPositive && thenNode &&
            /auth|login|permission|admin|isLoggedIn|verify/i
              .test(ctx.funcName) &&
            dtSubtreeHas(thenNode, (n) =>
              n.kind === "return" &&
              n.children[0]?.value === "true")) {
          this.emit("DART-144", ctx.unit, node,
            `kDebugMode bypass returns true in '${ctx.funcName}'`,
            "POTENTIAL", 75);
        }
        if (thenNode) {
          this.walkStatement(thenNode, new Map(env),
            { ...ctx, debugGuarded: ctx.debugGuarded || debugPositive });
        }
        if (elseNode) this.walkStatement(elseNode, new Map(env), ctx);
        return;
      }
      case "for": case "while": case "doWhile": {
        const inner: Env = new Map(env);
        for (const child of node.children) {
          if (child.kind === "field") {
            // loop variable inherits iterable taint (last child
            // before body is iterable in for-in shape)
            const iterable = node.children[node.children.length - 2];
            const ival = iterable && iterable !== child
              ? this.evalExpr(iterable, inner, ctx) : {};
            inner.set(child.name ?? "", {
              tainted: ival.tainted, dynamic: true,
              secret: dtIsSensitiveName(child.name ?? ""),
            });
          } else if (child.kind === "block" ||
                     child.kind === "exprStmt" ||
                     child.kind === "if" || child.kind === "for" ||
                     child.kind === "try" || child.kind === "switch") {
            this.walkStatement(child, inner, ctx);
          } else {
            this.evalExpr(child, inner, ctx);
          }
        }
        return;
      }
      case "switch": {
        for (const child of node.children) {
          if (child.kind === "case") {
            for (const c of child.children) {
              if (["block", "exprStmt", "if", "for", "try",
                   "return", "throw", "switch"].includes(c.kind)) {
                this.walkStatement(c, new Map(env), ctx);
              } else {
                this.evalExpr(c, env, ctx);
              }
            }
          } else {
            this.evalExpr(child, env, ctx);
          }
        }
        return;
      }
      case "try": {
        const tryBlock = node.children[0];
        const tryText = tryBlock
          ? ctx.unit.lines.slice(tryBlock.line - 1,
              tryBlock.line + 30).join("\n") : "";
        for (const child of node.children) {
          if (child.kind === "catch") {
            const body = child.children[0];
            const names =
              (child.extra?.catchNames as string[] | undefined) ?? [];
            if (body && body.children.length === 0 &&
                /auth|login|token|crypto|decrypt|encrypt|verify|password|signIn/i
                  .test(tryText)) {
              this.emit("DART-123", ctx.unit, child,
                "empty catch swallows an auth/crypto error",
                "POTENTIAL", 70);
            }
            const cenv: Env = new Map(env);
            for (const nm of names) {
              cenv.set(nm, { dynamic: true, typeName: "Object" });
            }
            if (body) {
              this.walkStatement(body, cenv,
                { ...ctx, inCatch: [...ctx.inCatch, ...names] });
            }
          } else if (child.kind === "finally") {
            if (child.children[0]) {
              this.walkStatement(child.children[0],
                new Map(env), ctx);
            }
          } else {
            this.walkStatement(child, new Map(env), ctx);
          }
        }
        return;
      }
      case "return": case "yield": {
        if (node.children[0]) {
          const val = this.evalExpr(node.children[0], env, ctx);
          ctx.returnVals.push(val);
        }
        return;
      }
      case "throw": {
        if (node.children[0]) {
          this.evalExpr(node.children[0], env, ctx);
        }
        return;
      }
      case "assert": {
        const names = node.children.flatMap((c) => dtNamesIn(c));
        const text = node.children.map(dartExprText).join(" ");
        if (names.some((n) =>
              /admin|auth|permission|isLoggedIn|hasAccess|token/i
                .test(n)) ||
            /admin|auth|permission|isLoggedIn/i.test(text)) {
          this.emit("DART-133", ctx.unit, node,
            "security condition enforced only by assert (stripped in release)",
            "POTENTIAL", 75);
        }
        for (const c of node.children) {
          this.evalExpr(c.children[0] ?? c, env, ctx);
        }
        return;
      }
      case "field": {
        this.walkField(node, env, ctx);
        return;
      }
      case "fieldGroup": {
        for (const c of node.children) this.walkField(c, env, ctx);
        return;
      }
      case "function": {
        const fctx = this.funcCtx(ctx.unit, node, ctx.summaryMode,
          ctx.summary);
        const fenv = this.paramEnv(node, ctx.summaryMode);
        for (const child of node.children) {
          if (child.kind === "block") {
            this.walkStatement(child, fenv, fctx);
          }
        }
        return;
      }
      case "exprStmt": {
        if (node.children[0]) {
          this.evalExpr(node.children[0], env, ctx);
        }
        return;
      }
      default: {
        this.evalExpr(node, env, ctx);
        return;
      }
    }
  }

  mergeVals(vals: ValInfo[]): ValInfo {
    const out: ValInfo = {};
    for (const v of vals) {
      if (v.tainted && !out.tainted) out.tainted = v.tainted;
      if (v.dynamic) out.dynamic = true;
      if (v.secret) out.secret = true;
      if (v.interpTainted) out.interpTainted = true;
      if (v.weakRandom) out.weakRandom = true;
    }
    return out;
  }

  evalExpr(node: DtNode, env: Env, ctx: DtCtx,
           targetName = ""): ValInfo {
    switch (node.kind) {
      case "literal": {
        const kind = String(node.extra?.literalKind ?? "");
        if (kind === "str") {
          const parts =
            (node.extra?.interpParts as string[] | undefined) ?? [];
          const holeVals = node.children.map((c) =>
            this.evalExpr(c, env, ctx));
          const joined = parts.join("${}");
          if (DT_KEY_MATERIAL.test(joined)) {
            this.emit("SRC-002", ctx.unit, node,
              "private key / service-account / server-key material in string literal (redacted)",
              "CONFIRMED", 95);
          }
          const httpMatch = joined.match(
            /^(https?):\/\/([^/\s'"]+)/i) ??
            joined.match(/^(wss?):\/\/([^/\s'"]+)/i);
          if (httpMatch &&
              (httpMatch[1].toLowerCase() === "http" ||
               httpMatch[1].toLowerCase() === "ws") &&
              !/^(localhost|127\.0\.0\.1|10\.0\.2\.2|schemas\.|www\.w3\.org|ns\.adobe\.com|purl\.org)/i
                .test(httpMatch[2])) {
            this.emit("DART-106", ctx.unit, node,
              `cleartext ${httpMatch[1].toLowerCase()}:// URL literal (host ${httpMatch[2]})`,
              "CONFIRMED", 85);
          }
          const merged = this.mergeVals(holeVals);
          return {
            constStr: node.extra?.hasInterp ? joined
              : (node.value ?? ""),
            tainted: merged.tainted,
            dynamic: holeVals.some((v) => v.dynamic),
            interpTainted: holeVals.some((v) =>
              !!v.tainted || (v.dynamic && v.constStr === undefined)),
            secret: merged.secret,
          };
        }
        if (kind === "num") {
          const num = Number((node.value ?? "").replace(/_/g, ""));
          return { constNum: Number.isFinite(num) ? num : undefined,
            numeric: true, constStr: node.value };
        }
        if (kind === "bool") {
          return { boolConst: node.value === "true",
            constStr: node.value };
        }
        return { constStr: node.value ?? "" };
      }
      case "name": {
        const name = node.name ?? "";
        const known = env.get(name);
        if (known) return { ...known };
        if (name === "stdin") {
          return { tainted: "stdin input", dynamic: true };
        }
        return { dynamic: true,
          secret: dtIsSensitiveName(name) };
      }
      case "member": {
        const receiver = node.children[0];
        const recvVal = receiver
          ? this.evalExpr(receiver, env, ctx) : {};
        const member = node.name ?? "";
        const recvText = receiver ? dartExprText(receiver) : "";
        if (member === "unrestricted" &&
            /JavaScriptMode/.test(recvText)) {
          this.emit("FLUTTER-213", ctx.unit, node,
            "JavaScriptMode.unrestricted enables unrestricted JavaScript in WebView",
            "CONFIRMED", 85);
        }
        if (member === "arguments" &&
            /settings|route|call|methodCall/i.test(recvText)) {
          return { tainted: /call/i.test(recvText)
              ? "platform channel arguments"
              : "route arguments",
            dynamic: true, fromSource: true };
        }
        if (member === "queryParameters" ||
            member === "queryParameterAll") {
          return { tainted: "deep link query parameters",
            dynamic: true, fromSource: true };
        }
        if ((member === "body" || member === "data") &&
            /response|resp|result/i.test(recvText)) {
          return { tainted: "network response", dynamic: true,
            fromSource: true };
        }
        if (member === "environment" && recvText === "Platform") {
          return { tainted: "environment variables", dynamic: true,
            fromSource: true };
        }
        if (member === "path" &&
            /file|picked|result|image|directory|dir/i.test(recvText)) {
          return { dynamic: false, canonical: recvVal.canonical,
            constStr: recvVal.constStr
              ? `${recvVal.constStr}/file` : undefined };
        }
        if (member === "path" && recvVal.canonical) {
          return { canonical: true, dynamic: false,
            constStr: recvVal.constStr };
        }
        if (recvText === "Directory" && member === "systemTemp") {
          return { constStr: "/tmp", canonical: true };
        }
        return {
          tainted: recvVal.tainted,
          dynamic: recvVal.constStr === undefined,
          secret: recvVal.secret || dtIsSensitiveName(member),
          weakRandom: recvVal.weakRandom,
          canonical: recvVal.canonical,
          typeName: recvVal.typeName,
        };
      }
      case "index": {
        const base = this.evalExpr(node.children[0], env, ctx);
        const idx = node.children[1]
          ? this.evalExpr(node.children[1], env, ctx) : {};
        if (base.tainted?.includes("environment")) {
          return { tainted: "environment variables", dynamic: true,
            secret: idx.constStr
              ? dtIsSensitiveName(idx.constStr) : false };
        }
        return { tainted: base.tainted ?? idx.tainted,
          dynamic: true, secret: base.secret };
      }
      case "binary": {
        const op = String(node.extra?.op ?? "");
        const left = this.evalExpr(node.children[0], env, ctx);
        const right = this.evalExpr(node.children[1], env, ctx);
        if ((op === "==" || op === "!=") &&
            this.passwordCompareCheck(node, left, right, ctx)) {
          // emitted inside
        }
        if (op === "+") {
          const constStr =
            left.constStr !== undefined &&
            right.constStr !== undefined
              ? left.constStr + right.constStr : undefined;
          return {
            constStr,
            tainted: left.tainted ?? right.tainted,
            dynamic: left.dynamic || right.dynamic,
            interpTainted: left.interpTainted ||
              right.interpTainted ||
              (!!left.tainted && right.constStr !== undefined) ||
              (!!right.tainted && left.constStr !== undefined),
            secret: left.secret || right.secret,
            canonical: (left.canonical && !this.risky(right)) ||
              (right.canonical && !this.risky(left)),
            sanitized: left.sanitized && right.sanitized,
          };
        }
        if (["<", ">", "<=", ">=", "==", "!=", "&&", "||", "is"]
            .includes(op)) {
          return { numeric: true, dynamic: false };
        }
        return this.mergeVals([left, right]);
      }
      case "assign": {
        const leftNode = node.children[0];
        const rightNode = node.children[1];
        const leftName = leftNode?.kind === "name"
          ? (leftNode.name ?? "")
          : leftNode?.kind === "member" ? (leftNode.name ?? "") : "";
        const right = rightNode
          ? this.evalExpr(rightNode, env, ctx, leftName) : {};
        if (leftNode?.kind === "member") {
          const recvText = dartExprText(leftNode.children[0]);
          if (leftName === "badCertificateCallback" &&
              this.closureReturnsTrue(rightNode)) {
            this.emit("SRC-132", ctx.unit, node,
              "badCertificateCallback returns true for every certificate",
              "CONFIRMED", 95);
          }
          if (leftName === "onBadCertificate" &&
              this.closureReturnsTrue(rightNode)) {
            this.emit("SRC-034", ctx.unit, node,
              "onBadCertificate accepts every certificate",
              "CONFIRMED", 90);
          }
          if (/pinning/i.test(leftName) &&
              right.boolConst === false) {
            this.emit("SRC-034", ctx.unit, node,
              `certificate pinning disabled via '${leftName} = false'`,
              "POTENTIAL", 75);
          }
          if (leftName === "innerHtml" && this.risky(right)) {
            this.emit("SRC-134", ctx.unit, node,
              `innerHtml assigned ${right.tainted ?? "dynamic HTML"}`,
              this.classificationFor(right));
          }
          if ((leftName === "secure" || leftName === "httpOnly") &&
              right.boolConst === false &&
              /cookie/i.test(recvText)) {
            this.emit("DART-138", ctx.unit, node,
              `Cookie.${leftName} set to false`,
              "CONFIRMED", 85);
          }
          this.evalExpr(leftNode.children[0], env, ctx);
        }
        if (leftNode?.kind === "name" && leftName) {
          this.secretCheck(leftName, right, node, ctx);
          env.set(leftName, { ...right,
            secret: right.secret || dtIsSensitiveName(leftName) });
        }
        if (leftNode?.kind === "index") {
          this.evalExpr(leftNode, env, ctx);
        }
        return right;
      }
      case "ternary": {
        this.evalExpr(node.children[0], env, ctx);
        const a = this.evalExpr(node.children[1], env, ctx);
        const b = this.evalExpr(node.children[2], env, ctx);
        return this.mergeVals([a, b]);
      }
      case "unary": {
        const operand = this.evalExpr(node.children[0], env, ctx,
          targetName);
        if (node.extra?.op === "const" || node.extra?.op === "new") {
          return operand;
        }
        if (node.extra?.op === "!") return { numeric: true };
        return operand;
      }
      case "await": {
        return this.evalExpr(node.children[0], env, ctx, targetName);
      }
      case "paren": {
        return this.evalExpr(node.children[0], env, ctx, targetName);
      }
      case "cast": {
        const operand = this.evalExpr(node.children[0], env, ctx);
        return { ...operand, typeName: node.name ?? "",
          dynamic: operand.dynamic ||
            (node.name ?? "") === "dynamic" };
      }
      case "nullAssert": {
        return this.evalExpr(node.children[0], env, ctx);
      }
      case "list": case "set": case "record": {
        const vals = node.children.map((c) =>
          this.evalExpr(c.kind === "arg" ? c.children[0] : c,
            env, ctx));
        return this.mergeVals(vals);
      }
      case "map": {
        const vals: ValInfo[] = [];
        let corsWildcard = false;
        let corsCredentials = false;
        for (const entry of node.children) {
          if (entry.kind === "mapEntry") {
            const keyVal = this.evalExpr(entry.children[0], env, ctx);
            const valueNode = entry.children[1];
            const valueVal = this.evalExpr(valueNode, env, ctx);
            vals.push(valueVal);
            const key = keyVal.constStr ?? "";
            if (/^authorization$/i.test(key) &&
                valueVal.constStr &&
                /^(Bearer|Basic)\s+\S{8,}/i.test(valueVal.constStr) &&
                !DT_PLACEHOLDER.test(
                  valueVal.constStr.replace(/^(Bearer|Basic)\s+/i, ""))) {
              this.emit("DART-131", ctx.unit, entry,
                "hardcoded Authorization header literal (value redacted)",
                "CONFIRMED", 90);
            }
            if (DT_KEY_MATERIAL.test(valueVal.constStr ?? "") ||
                /private_key|service_account/i.test(key)) {
              this.emit("SRC-002", ctx.unit, entry,
                `private key / service-account material under key '${key}' (redacted)`,
                "CONFIRMED", 95);
            } else if (dtIsSensitiveName(key) &&
                !DT_FIREBASE_PUBLIC_KEY.test(key) &&
                valueVal.constStr &&
                valueVal.constStr.length >= 8 &&
                !DT_PLACEHOLDER.test(valueVal.constStr) &&
                !/^AIza[0-9A-Za-z_-]{10,}$/.test(valueVal.constStr)) {
              this.emit("SRC-001", ctx.unit, entry,
                `hardcoded secret under key '${key}' (value redacted)`,
                "CONFIRMED", 90);
            }
            if (/access-control-allow-origin/i.test(key) &&
                valueVal.constStr === "*") corsWildcard = true;
            if (/access-control-allow-credentials/i.test(key) &&
                /true/i.test(valueVal.constStr ?? "")) {
              corsCredentials = true;
            }
          } else {
            vals.push(this.evalExpr(entry, env, ctx));
          }
        }
        if (corsWildcard && corsCredentials) {
          this.emit("DART-139", ctx.unit, node,
            "CORS Access-Control-Allow-Origin: * combined with Allow-Credentials: true",
            "CONFIRMED", 90);
        }
        return this.mergeVals(vals);
      }
      case "mapEntry": {
        return this.evalExpr(node.children[1], env, ctx);
      }
      case "spread": {
        return this.evalExpr(node.children[0], env, ctx);
      }
      case "collectionIf": case "collectionFor": {
        const vals = node.children.map((c) =>
          c.kind === "field"
            ? (this.walkField(c, env, ctx), {} as ValInfo)
            : this.evalExpr(c, env, ctx));
        return this.mergeVals(vals);
      }
      case "switchExpr": {
        const vals = node.children.map((c) =>
          c.kind === "case"
            ? this.mergeVals(c.children.map((x) =>
                this.evalExpr(x, env, ctx)))
            : this.evalExpr(c, env, ctx));
        return this.mergeVals(vals);
      }
      case "cascade": {
        const base = this.evalExpr(node.children[0], env, ctx,
          targetName);
        if (node.children[1]) {
          this.evalExpr(node.children[1], env, ctx);
        }
        return base;
      }
      case "closure": {
        const params =
          (node.extra?.params as DtParam[] | undefined) ?? [];
        const cenv: Env = new Map(env);
        params.forEach((p) => {
          const sourceLabel =
            /^(call|methodCall)$/i.test(p.name) ||
            /MethodCall/.test(p.type)
              ? "platform channel arguments"
              : /^(uri|link|url)$/i.test(p.name)
                ? "deep link URI"
                : /message/i.test(p.name)
                  ? "WebView JS message"
                  : undefined;
          cenv.set(p.name, {
            tainted: sourceLabel,
            dynamic: p.name !== "context",
            secret: dtIsSensitiveName(p.name),
            typeName: p.type,
          });
        });
        const cctx: DtCtx = { ...ctx,
          closureDepth: ctx.closureDepth + 1, returnVals: [] };
        const body = node.children[0];
        if (body) this.walkStatement(body, cenv, cctx);
        return { dynamic: true,
          tainted: cctx.returnVals.find((v) => v.tainted)?.tainted };
      }
      case "call": {
        return this.evalCall(node, env, ctx, targetName);
      }
      case "arg": {
        return this.evalExpr(node.children[0], env, ctx);
      }
      default: {
        const vals = node.children.map((c) =>
          this.evalExpr(c, env, ctx));
        return this.mergeVals(vals);
      }
    }
  }

  closureReturnsTrue(node: DtNode | undefined): boolean {
    if (!node) return false;
    if (node.kind === "literal") return node.value === "true";
    if (node.kind !== "closure") return false;
    const body = node.children[0];
    if (!body) return false;
    if (dtSubtreeHas(body, (n) => n.kind === "if")) return false;
    return dtSubtreeHas(body, (n) =>
      n.kind === "return" && n.children[0]?.value === "true");
  }
  passwordCompareCheck(node: DtNode, left: ValInfo,
                       right: ValInfo, ctx: DtCtx): boolean {
    const leftNode = node.children[0];
    const rightNode = node.children[1];
    const nameOf = (n: DtNode | undefined): string =>
      n?.kind === "name" ? (n.name ?? "")
        : n?.kind === "member" ? (n.name ?? "") : "";
    const ln = nameOf(leftNode);
    const rn = nameOf(rightNode);
    const sensitive = (s: string) =>
      /password|passwd|pwd|token|secret/i.test(s);
    const stored = (s: string) =>
      /stored|saved|expected|hash|correct|real/i.test(s);
    const hit =
      (sensitive(ln) && (stored(rn) ||
        (right.constStr !== undefined &&
         right.constStr.length >= 4))) ||
      (sensitive(rn) && (stored(ln) ||
        (left.constStr !== undefined &&
         left.constStr.length >= 4)));
    if (hit) {
      this.emit("DART-136", ctx.unit, node,
        "plaintext password/token compared with == (use server-side KDF verification)",
        "POTENTIAL", 70);
      return true;
    }
    return false;
  }

  evalCall(node: DtNode, env: Env, ctx: DtCtx,
           targetName = ""): ValInfo {
    const calleeNode = node.children[0];
    const callee = dtCalleeName(calleeNode);
    const receiverText = dtReceiverText(calleeNode);
    const receiverNode = calleeNode?.kind === "member"
      ? calleeNode.children[0] : undefined;
    const recvVal = receiverNode
      ? this.evalExpr(receiverNode, env, ctx) : {};
    const argNodes = dtAllArgs(node);
    const posNodes = dtPosArgs(node);
    const argVals = argNodes.map((a) => this.evalExpr(a, env, ctx));
    const posVals = posNodes.map((a) => {
      const idx = argNodes.indexOf(a);
      return argVals[idx] ?? {};
    });
    const labelVal = (label: string): ValInfo | undefined => {
      const argNode = dtArg(node, label);
      if (!argNode) return undefined;
      const idx = argNodes.indexOf(argNode);
      return argVals[idx];
    };
    const labelNode = (label: string) => dtArg(node, label);
    const first = posVals[0] ?? {};
    const firstNode = posNodes[0];
    const allText = node.children.map(dartExprText).join(" ");
    const unitCode = ctx.unit.code;
    const sensitiveContext =
      dtIsSensitiveName(targetName) ||
      /token|otp|password|secret|session|nonce|salt|key/i
        .test(ctx.funcName);

    /* ---- sources / sanitizers / safe constructors ---- */
    if (callee === "getData" && /Clipboard/.test(receiverText)) {
      return { tainted: "clipboard content", dynamic: true,
        fromSource: true };
    }
    if (["getInitialLink", "getInitialUri", "initialLink"]
        .includes(callee)) {
      return { tainted: "deep link URI", dynamic: true,
        fromSource: true };
    }
    if (callee === "fromEnvironment" &&
        /^(String|int|bool|double)$/.test(receiverText)) {
      const nameArg = first.constStr ?? "";
      if (nameArg && dtIsSensitiveName(nameArg)) {
        this.emit("DART-132", ctx.unit, node,
          `secret '${nameArg}' read via String.fromEnvironment (embedded in binary)`,
          "OBSERVATION", 70);
      }
      return { dynamic: true, secret: dtIsSensitiveName(nameArg) };
    }
    if (["parse"].includes(callee) &&
        /^(int|double|num)$/.test(receiverText)) {
      return { numeric: true, sanitized: true, dynamic: false };
    }
    if (["encodeComponent", "encodeQueryComponent",
         "encodeFull"].includes(callee) && receiverText === "Uri") {
      return { sanitized: true, dynamic: true,
        tainted: first.tainted };
    }
    if (callee === "basename" || callee === "basenameWithoutExtension") {
      return { sanitized: true, canonical: true, dynamic: true,
        tainted: first.tainted };
    }
    if (callee === "join" && argVals.length &&
        argVals[0].canonical &&
        !argVals.slice(1).some((v) => this.risky(v) &&
          !v.sanitized)) {
      return { canonical: true, dynamic: false };
    }
    if (/^(sanitize|escape|validate|canonicalize)/i.test(callee)) {
      return { sanitized: true, canonical: true, dynamic: true,
        tainted: first.tainted };
    }
    if (callee === "convert" && /HtmlEscape/.test(receiverText)) {
      return { sanitized: true, dynamic: true,
        tainted: first.tainted };
    }
    if ((callee === "https" || callee === "http") &&
        receiverText === "Uri") {
      // Uri.https(authority, path, query): host is first arg
      if (first.constStr !== undefined && !this.risky(first)) {
        return { constStr: `https://${first.constStr}/`,
          dynamic: false };
      }
      return { tainted: first.tainted, dynamic: true };
    }
    if (callee === "parse" && receiverText === "Uri") {
      return { tainted: first.tainted, dynamic: true,
        constStr: first.constStr, interpTainted: first.interpTainted };
    }
    if (["getTemporaryDirectory", "getApplicationDocumentsDirectory",
         "getApplicationSupportDirectory",
         "getExternalStorageDirectory", "getDownloadsDirectory"]
        .includes(callee)) {
      return { canonical: true, dynamic: false,
        constStr: "/app-private" };
    }
    if (callee === "secure" && receiverText === "Random") {
      return { dynamic: false, typeName: "Random" };
    }
    if (callee === "Random" && !receiverText) {
      const seed = posNodes[0];
      if (seed) {
        const seedText = dartExprText(seed);
        if (posVals[0]?.constNum !== undefined ||
            /DateTime\.now|millisecondsSinceEpoch|microsecondsSinceEpoch/
              .test(seedText)) {
          this.emit("DART-128", ctx.unit, node,
            `Random seeded predictably (${seedText.slice(0, 60)})`,
            "CONFIRMED", 85);
        }
      }
      return { weakRandom: true, dynamic: false, typeName: "Random" };
    }
    if (["nextInt", "nextDouble", "nextBool"].includes(callee) &&
        (recvVal.weakRandom ||
         (/Random\s*\(\s*\)/.test(receiverText) &&
          !/Random\.secure/.test(receiverText)))) {
      if (sensitiveContext) {
        this.emit("SRC-133", ctx.unit, node,
          `weak Random() value used in security context '${targetName || ctx.funcName}'`,
          "CONFIRMED", 85);
      }
      return { dynamic: true, numeric: true, weakRandom: true };
    }

    /* ---- crypto ---- */
    if (callee === "convert" &&
        /^(md5|sha1)$/.test(receiverText)) {
      this.emit("SRC-013", ctx.unit, node,
        `${receiverText}.convert weak hash usage`,
        "CONFIRMED", 90);
      return { dynamic: true };
    }
    if (callee === "convert" &&
        /^(sha256|sha512|sha224|sha384)$/.test(receiverText)) {
      const argText = firstNode ? dartExprText(firstNode) : "";
      if (/password|passwd|pwd/i.test(argText) ||
          /password|passwd/i.test(targetName)) {
        this.emit("DART-110", ctx.unit, node,
          `${receiverText}.convert used directly on a password (no KDF/salt)`,
          "POTENTIAL", 80);
      }
      return { dynamic: true };
    }
    if (callee === "AES") {
      const modeNode = labelNode("mode");
      const modeText = modeNode ? dartExprText(modeNode) : "";
      if (/AESMode\.ecb/.test(modeText)) {
        this.emit("DART-107", ctx.unit, node,
          "AES configured with AESMode.ecb (pattern-leaking, unauthenticated)",
          "CONFIRMED", 90);
      } else if (/AESMode\.cbc/.test(modeText)) {
        this.emit("DART-129", ctx.unit, node,
          "AES-CBC without authentication (observation; prefer AES-GCM)",
          "OBSERVATION", 60);
      }
    }
    if ((callee === "fromUtf8" || callee === "fromBase64" ||
         callee === "fromLength") && receiverText === "IV") {
      if (callee === "fromLength" || first.constStr !== undefined) {
        this.emit("DART-108", ctx.unit, node,
          `static/zero IV via IV.${callee} (reuse leaks plaintext patterns)`,
          "CONFIRMED", 85);
      }
    }
    if (callee === "DES" || callee === "DESEngine" ||
        callee === "RC4Engine") {
      this.emit("DART-109", ctx.unit, node,
        `broken cipher ${callee} instantiated`,
        "CONFIRMED", 90);
    }
    if ((callee === "fromUtf8" || callee === "fromBase64") &&
        receiverText === "Key") {
      if (first.constStr !== undefined &&
          first.constStr.length >= 8 &&
          !DT_PLACEHOLDER.test(first.constStr)) {
        this.emit("DART-111", ctx.unit, node,
          `hardcoded symmetric key via Key.${callee} (value redacted)`,
          "CONFIRMED", 95);
      }
    }
    if (callee === "Pbkdf2" || callee === "PBKDF2KeyDerivator" ||
        callee === "Pbkdf2Parameters") {
      const iterVal = labelVal("iterations") ??
        labelVal("iterationCount") ??
        (callee === "Pbkdf2Parameters" ? posVals[1] : undefined);
      if (iterVal?.constNum !== undefined &&
          iterVal.constNum < 100000) {
        this.emit("DART-140", ctx.unit, node,
          `PBKDF2 iterations ${iterVal.constNum} (< 100,000)`,
          "CONFIRMED", 85);
      }
    }
    if (/generateKeyPair|RSAKeyGeneratorParameters|RsaKeyPair/
        .test(callee) || callee === "RSAKeyGeneratorParameters") {
      const sizeVal = labelVal("bitStrength") ??
        labelVal("keySize") ?? labelVal("modulusLength") ??
        posVals.find((v) => v.constNum !== undefined &&
          [512, 1024, 2048, 3072, 4096].includes(v.constNum));
      if (sizeVal?.constNum !== undefined &&
          sizeVal.constNum < 2048) {
        this.emit("DART-141", ctx.unit, node,
          `RSA key size ${sizeVal.constNum} bits (< 2048)`,
          "CONFIRMED", 90);
      }
    }

    /* ---- SQL ---- */
    const sqlArg = first;
    const sqlText = firstNode ? dartExprText(firstNode) : "";
    if (callee === "rawQuery" || callee === "rawInsert") {
      if (this.risky(sqlArg) ||
          (sqlArg.interpTainted) ||
          (DT_SQL_TEXT.test(sqlArg.constStr ?? "") &&
           (sqlArg.constStr ?? "").includes("${}"))) {
        this.taintSink("SRC-131", ctx, node,
          { ...sqlArg, dynamic: true }, `${callee} SQL`);
      }
    } else if (["rawUpdate", "rawDelete", "customStatement",
                "customSelect", "customUpdate", "customInsert"]
               .includes(callee) ||
               (callee === "execute" &&
                (/db|database|sqlite/i.test(receiverText) ||
                 DT_SQL_TEXT.test(sqlArg.constStr ?? "")))) {
      if (this.risky(sqlArg) || sqlArg.interpTainted ||
          (sqlArg.constStr ?? "").includes("${}")) {
        this.taintSink("DART-101", ctx, node,
          { ...sqlArg, dynamic: true }, `${callee} SQL`);
      }
    }
    if (callee === "query" || callee === "update" ||
        callee === "delete") {
      const whereVal = labelVal("where");
      if (whereVal && (this.risky(whereVal) ||
          whereVal.interpTainted ||
          (whereVal.constStr ?? "").includes("${}"))) {
        this.taintSink("DART-101", ctx, node,
          { ...whereVal, dynamic: true }, `${callee} where clause`);
      }
    }
    if (callee === "insert" &&
        /db|database|sqlite/i.test(receiverText)) {
      const mapNode = posNodes[1];
      if (mapNode?.kind === "map") {
        for (const entry of mapNode.children) {
          if (entry.kind !== "mapEntry") continue;
          const keyNode = entry.children[0];
          const key = keyNode?.kind === "literal"
            ? (keyNode.value ?? "") : "";
          if (/password|passwd|token|secret/i.test(key)) {
            this.emit("DART-114", ctx.unit, entry,
              `sensitive column '${key}' inserted into plaintext sqflite database`,
              "POTENTIAL", 75);
          }
        }
      }
    }

    /* ---- command / process ---- */
    if ((callee === "run" || callee === "start") &&
        receiverText === "Process") {
      const shellVal = labelVal("runInShell") ?? labelVal("shell");
      const exeVal = first;
      const argsVal = posVals[1] ?? {};
      if (shellVal?.boolConst === true) {
        this.emit("SRC-130", ctx.unit, node,
          "Process executed with runInShell/shell: true",
          this.risky(exeVal) || this.risky(argsVal)
            ? "CONFIRMED" : "POTENTIAL", 85);
      } else if (this.risky(exeVal) || exeVal.tainted ||
                 argsVal.tainted) {
        this.taintSink("DART-102", ctx, node,
          exeVal.tainted ? exeVal : argsVal,
          "Process executable/arguments");
      }
    }

    /* ---- filesystem ---- */
    if (["File", "Directory", "Link"].includes(callee) &&
        !receiverText) {
      const pathVal = first;
      const pathText = firstNode ? dartExprText(firstNode) : "";
      if (pathVal.constStr &&
          /^\/tmp\//.test(pathVal.constStr) &&
          !/Random|secure|uuid|Uuid/.test(pathText)) {
        this.emit("DART-127", ctx.unit, node,
          `predictable temporary path '${pathVal.constStr.slice(0, 60)}'`,
          "POTENTIAL", 75);
      } else if (/\.name\b/.test(pathText) &&
                 /entry|archive/i.test(pathText) &&
                 /archive/i.test(unitCode)) {
        if (!/canonicalize|startsWith\(.*(dest|target|base|dir)/i
            .test(unitCode)) {
          this.emit("DART-135", ctx.unit, node,
            "archive entry name used as file path without canonical destination check (zip slip)",
            "POTENTIAL", 80);
        }
      } else if (this.risky(pathVal) && !pathVal.canonical) {
        this.taintSink("DART-103", ctx, node, pathVal,
          `${callee} path`);
      }
      return { dynamic: true, typeName: callee,
        canonical: pathVal.canonical,
        constStr: pathVal.constStr };
    }
    if (callee === "file" && receiverText === "Uri") {
      if (this.risky(first) && !first.canonical) {
        this.taintSink("DART-103", ctx, node, first, "Uri.file path");
      }
      return { dynamic: true, tainted: first.tainted };
    }
    if (callee === "open" && /OpenFile/.test(receiverText)) {
      if (this.risky(first) && !first.canonical) {
        this.taintSink("DART-103", ctx, node, first,
          "OpenFile.open path");
      }
    }
    if (["writeAsString", "writeAsBytes", "writeAsStringSync",
         "writeAsBytesSync"].includes(callee)) {
      const dataVal = first;
      const dataText = firstNode ? dartExprText(firstNode) : "";
      const receiverPathText = receiverNode
        ? dartExprText(receiverNode) : "";
      if (/\.name\b/.test(receiverPathText) &&
          /entry|archive/i.test(receiverPathText) &&
          /archive/i.test(unitCode) &&
          !/canonicalize|startsWith\(.*(dest|target|base|dir)/i
            .test(unitCode)) {
        this.emit("DART-135", ctx.unit, node,
          "archive entry written to disk without canonical destination check (zip slip)",
          "POTENTIAL", 80);
      } else if (dataVal.secret ||
                 dtNamesIn(firstNode ?? node)
                   .some((n) => dtIsSensitiveName(n)) ||
                 /token|password|secret/i.test(dataText)) {
        this.emit("DART-142", ctx.unit, node,
          "sensitive value written to a plain file",
          "POTENTIAL", 80);
      }
    }
    if (callee === "extractFileToDisk" ||
        callee === "extractArchiveToDisk") {
      if (!/canonicalize|startsWith\(.*(dest|target|base|dir)/i
          .test(unitCode)) {
        this.emit("DART-135", ctx.unit, node,
          `${callee} without visible canonical destination check (zip slip, potential)`,
          "POTENTIAL", 65);
      }
    }

    /* ---- network ---- */
    const httpCallees = ["get", "post", "put", "patch", "delete",
      "head", "read", "request", "fetch"];
    const isHttpCall =
      (httpCallees.includes(callee) &&
       /^(http|dio|client|_dio|_client|api|httpClient)$/i
         .test(receiverText)) ||
      callee === "send" && /client/i.test(receiverText);
    if (isHttpCall) {
      const urlVal = first;
      // token in URL query
      const urlText = firstNode ? dartExprText(firstNode) : "";
      if (/[?&](token|password|api_key|access_token)=/i
          .test(urlVal.constStr ?? urlText)) {
        this.emit("DART-137", ctx.unit, node,
          "sensitive value in URL query string",
          "POTENTIAL", 80);
      }
      // Uri.https(host, path, {'access_token': token}) map arg
      if (firstNode) {
        const stack = [firstNode];
        while (stack.length) {
          const cur = stack.pop() as DtNode;
          if (cur.kind === "mapEntry") {
            const k = cur.children[0]?.kind === "literal"
              ? (cur.children[0].value ?? "") : "";
            if (/^(access_token|token|password|api_key|secret)$/i
                .test(k)) {
              this.emit("DART-137", ctx.unit, cur,
                `sensitive query parameter '${k}' sent in URL`,
                "POTENTIAL", 80);
            }
          }
          stack.push(...cur.children);
        }
      }
      const queryNode = labelNode("queryParameters");
      if (queryNode?.kind === "map") {
        for (const entry of queryNode.children) {
          if (entry.kind !== "mapEntry") continue;
          const key = entry.children[0]?.kind === "literal"
            ? (entry.children[0].value ?? "") : "";
          if (/token|password|api_key|secret/i.test(key)) {
            this.emit("DART-137", ctx.unit, entry,
              `sensitive query parameter '${key}' sent in URL`,
              "POTENTIAL", 80);
          }
        }
      }
      if (urlVal.tainted || urlVal.interpTainted) {
        this.taintSink("DART-104", ctx, node, urlVal,
          "HTTP request URL");
      }
      return { tainted: "network response", dynamic: true,
        fromSource: true };
    }
    if (callee === "launchUrl" || callee === "launch" ||
        callee === "canLaunchUrl") {
      if (first.tainted || first.interpTainted) {
        this.taintSink("DART-105", ctx, node, first,
          "launchUrl URL");
      }
    }
    if (callee === "LogInterceptor") {
      const bodyOn = ["requestBody", "responseBody",
        "requestHeader", "responseHeader"]
        .some((label) => labelVal(label)?.boolConst === true);
      if (bodyOn) {
        this.emit("DART-130", ctx.unit, node,
          "Dio LogInterceptor configured to log bodies/headers (may include Authorization/tokens)",
          "POTENTIAL", 80);
      }
    }
    if (callee === "Cookie" && !receiverText) {
      // assignments handled in assign; constructor only
      return { dynamic: true, typeName: "Cookie" };
    }

    /* ---- storage ---- */
    if (["setString", "setBool", "setInt", "setDouble",
         "setStringList"].includes(callee) &&
        /prefs|sharedPreferences|preferences/i.test(receiverText)) {
      const key = first.constStr ?? "";
      const valueVal = posVals[1] ?? {};
      const valueText = posNodes[1]
        ? dartExprText(posNodes[1]) : "";
      if (/token|password|passwd|secret|auth|credential|encryptionKey|hiveKey|privateKey/i
            .test(key) ||
          valueVal.secret ||
          dtNamesIn(posNodes[1] ?? node)
            .some((n) => dtIsSensitiveName(n)) ||
          /token|password|secret/i.test(valueText)) {
        this.emit("DART-112", ctx.unit, node,
          `sensitive value stored in SharedPreferences under key '${key || "(dynamic)"}' (plaintext)`,
          "CONFIRMED", 85);
      }
    }
    if (callee === "put" && /box|hive/i.test(receiverText)) {
      const key = first.constStr ?? "";
      const valueText = posNodes[1]
        ? dartExprText(posNodes[1]) : "";
      if ((/token|password|passwd|secret|auth|credential/i
             .test(key) ||
           /token|password|secret/i.test(valueText)) &&
          !/encryptionCipher|HiveAesCipher/.test(unitCode)) {
        this.emit("DART-113", ctx.unit, node,
          `sensitive value stored in Hive box under key '${key || "(dynamic)"}' without encryptionCipher in supplied code`,
          "POTENTIAL", 75);
      }
    }
    if (callee === "AndroidOptions") {
      if (labelVal("encryptedSharedPreferences")?.boolConst === false) {
        this.emit("FLUTTER-218", ctx.unit, node,
          "flutter_secure_storage AndroidOptions encryptedSharedPreferences: false",
          "CONFIRMED", 85);
      }
    }
    if (callee === "read" &&
        /secureStorage|FlutterSecureStorage/i.test(receiverText)) {
      const key = labelVal("key")?.constStr ?? first.constStr ?? "";
      return { dynamic: true,
        secret: /token|password|secret|auth|key/i.test(key) };
    }
    if (callee === "getString" &&
        /prefs|sharedPreferences/i.test(receiverText)) {
      const key = first.constStr ?? "";
      return { dynamic: true,
        secret: /token|password|secret|auth/i.test(key) };
    }

    /* ---- logging / clipboard / share ---- */
    if (["print", "debugPrint", "log"].includes(callee) &&
        (!receiverText || /developer/.test(receiverText))) {
      const argText = argNodes.map(dartExprText).join(" ");
      const sensitive = argVals.some((v) => v.secret) ||
        argNodes.some((a) =>
          dtNamesIn(a).some((n) => dtIsSensitiveName(n))) ||
        /token|password|passwd|secret|api[_-]?key|authorization/i
          .test(argText);
      if (sensitive && !ctx.debugGuarded) {
        this.emit("DART-115", ctx.unit, node,
          `sensitive data passed to ${callee}() without kDebugMode guard`,
          "POTENTIAL", 80);
      } else if (callee === "print" && !ctx.debugGuarded &&
                 !ctx.summaryMode) {
        this.emit("DART-143", ctx.unit, node,
          "print() left in code (observation; guard with kDebugMode or remove)",
          "OBSERVATION", 50);
      }
    }
    if (callee === "setData" && /Clipboard/.test(receiverText)) {
      const argText = allText;
      if (argVals.some((v) => v.secret) ||
          /token|password|secret/i.test(argText)) {
        this.emit("DART-116", ctx.unit, node,
          "sensitive data copied to the shared clipboard",
          "POTENTIAL", 80);
      }
    }
    if ((callee === "share" || callee === "shareFiles" ||
         callee === "shareXFiles") &&
        /Share/.test(receiverText)) {
      if (argVals.some((v) => v.secret) ||
          /token|password|secret/i.test(allText)) {
        this.emit("DART-116", ctx.unit, node,
          "sensitive data sent to the share sheet",
          "POTENTIAL", 75);
      }
    }

    /* ---- deserialization / dynamic ---- */
    if (callee === "jsonDecode" && !receiverText) {
      if (first.tainted || (first.dynamic &&
          first.constStr === undefined)) {
        this.emit("DART-117", ctx.unit, node,
          `jsonDecode of ${first.tainted ?? "dynamic data"} without visible structure validation`,
          "POTENTIAL", 60);
      }
      return { tainted: first.tainted, dynamic: true };
    }
    if (callee === "reflect" && !receiverText) {
      this.emit("DART-118", ctx.unit, node,
        "dart:mirrors reflect() dynamic invocation",
        "POTENTIAL", 80);
    }
    if (callee === "apply" && receiverText === "Function") {
      const fnNode = posNodes[0];
      if (first.tainted ||
          (fnNode && ["cast", "index", "member"].includes(fnNode.kind) &&
           first.dynamic)) {
        this.taintSink("DART-119", ctx, node,
          { ...first, dynamic: true }, "Function.apply");
      }
    }
    if (callee === "spawnUri" && receiverText === "Isolate") {
      if (first.tainted || (first.dynamic &&
          first.constStr === undefined)) {
        this.taintSink("DART-120", ctx, node,
          { ...first, dynamic: true }, "Isolate.spawnUri URI");
      }
    }
    if (callee === "open" && receiverText === "DynamicLibrary") {
      if (first.tainted || (first.dynamic &&
          first.constStr === undefined)) {
        this.taintSink("DART-121", ctx, node,
          { ...first, dynamic: true }, "DynamicLibrary.open path");
      }
    }
    if (callee === "fromAddress" && /Pointer/.test(receiverText)) {
      this.emit("DART-122", ctx.unit, node,
        "Pointer.fromAddress raw pointer construction (validate address/length/lifetime)",
        "POTENTIAL", 65);
    }
    if (callee === "parse" && receiverText === "XmlDocument") {
      if (first.tainted || (first.dynamic &&
          first.constStr === undefined)) {
        this.emit("DART-134", ctx.unit, node,
          `XmlDocument.parse of ${first.tainted ?? "dynamic XML"} (entity-expansion risk)`,
          "POTENTIAL", 60);
      }
    }

    /* ---- auth ---- */
    if ((callee === "decode" &&
         /JwtDecoder|JWT/.test(receiverText)) ||
        callee === "decodeJwt") {
      this.emit("DART-125", ctx.unit, node,
        "JWT decoded without signature verification (display-only; verify server-side)",
        "POTENTIAL", 80);
    }
    if (callee === "verify" && /JWT/.test(receiverText)) {
      const secretText = posNodes[1]
        ? dartExprText(posNodes[1]) : "";
      const secretVal = posVals[1] ?? {};
      const innerConst = posNodes[1]
        ? dtSubtreeHas(posNodes[1], (n) =>
            n.kind === "literal" &&
            n.extra?.literalKind === "str" &&
            (n.value ?? "").length < 16)
        : false;
      if (innerConst || (secretVal.constStr !== undefined &&
          secretVal.constStr.length < 16)) {
        this.emit("DART-126", ctx.unit, node,
          `JWT verified with empty/short hardcoded secret (${secretText.slice(0, 50)})`,
          "CONFIRMED", 90);
      }
    }
    if (callee === "authenticate" &&
        /localAuth|LocalAuthentication|auth/i.test(receiverText)) {
      const optionsNode = labelNode("options");
      const optionsText = optionsNode
        ? dartExprText(optionsNode) : "";
      const biometricOnly = labelVal("biometricOnly");
      if (biometricOnly?.boolConst === false ||
          /biometricOnly\s*:\s*false/.test(optionsText) ||
          /biometricOnly\s*:\s*false/.test(allText)) {
        this.emit("FLUTTER-219", ctx.unit, node,
          "local_auth authenticate with biometricOnly: false (device credential fallback)",
          "POTENTIAL", 70);
      }
    }

    /* ---- UI exception leak ---- */
    if (["Text", "SelectableText", "SnackBar", "AlertDialog"]
        .includes(callee) && ctx.inCatch.length) {
      const names = argNodes.flatMap((a) => dtNamesIn(a));
      if (names.some((n) => ctx.inCatch.includes(n))) {
        this.emit("DART-124", ctx.unit, node,
          "catch variable interpolated into UI (exception details leak)",
          "POTENTIAL", 70);
      }
    }

    /* ---- WebView ---- */
    if (callee === "addJavaScriptChannel") {
      this.emit("FLUTTER-214", ctx.unit, node,
        "JavaScript channel bridge exposed to WebView page content (validate origin/message shape)",
        "POTENTIAL", 70);
    }
    if (["loadRequest", "loadUrl", "load"].includes(callee) &&
        /webView|controller|inAppWebView/i.test(receiverText)) {
      if (first.constStr?.startsWith("javascript:")) {
        this.emit("FLUTTER-231", ctx.unit, node,
          "WebView loads a javascript: URL",
          "CONFIRMED", 90);
      } else if (first.tainted || first.interpTainted) {
        this.taintSink("FLUTTER-215", ctx, node, first,
          "WebView URL");
      }
    }
    if (["runJavaScript", "evaluateJavascript",
         "runJavaScriptReturningResult"].includes(callee)) {
      if (first.tainted || first.interpTainted ||
          (first.constStr ?? "").includes("${}")) {
        this.taintSink("FLUTTER-217", ctx, node,
          { ...first, dynamic: true }, "WebView JavaScript");
      }
    }
    {
      const trustNode = labelNode("onReceivedServerTrustAuthRequest");
      if (trustNode &&
          /PROCEED/.test(dartExprText(trustNode) +
            ctx.unit.lines.slice(trustNode.line - 1,
              trustNode.line + 6).join("\n"))) {
        this.emit("FLUTTER-216", ctx.unit, node,
          "onReceivedServerTrustAuthRequest returns PROCEED (certificate errors accepted)",
          "CONFIRMED", 90);
      }
      const navNode = labelNode("onNavigationRequest");
      if (navNode && /NavigationDecision\.navigate/
          .test(ctx.unit.lines.slice(navNode.line - 1,
            navNode.line + 8).join("\n")) &&
          !/host|startsWith|contains|allow/i
            .test(ctx.unit.lines.slice(navNode.line - 1,
              navNode.line + 8).join("\n"))) {
        this.emit("FLUTTER-215", ctx.unit, node,
          "onNavigationRequest always navigates without URL validation (potential)",
          "POTENTIAL", 55);
      }
    }
    if (callee === "InAppWebViewSettings" ||
        callee === "InAppWebView") {
      if (labelVal("allowFileAccess")?.boolConst === true ||
          labelVal("allowUniversalAccessFromFileURLs")
            ?.boolConst === true ||
          labelVal("allowFileAccessFromFileURLs")
            ?.boolConst === true) {
        this.emit("FLUTTER-232", ctx.unit, node,
          "InAppWebView file-access / universal file-URL access enabled",
          "POTENTIAL", 80);
      }
      const mixedNode = labelNode("mixedContentMode");
      if (mixedNode &&
          /MIXED_CONTENT_ALWAYS_ALLOW/.test(dartExprText(mixedNode))) {
        this.emit("FLUTTER-233", ctx.unit, node,
          "InAppWebView mixedContentMode always allows HTTP subresources",
          "POTENTIAL", 80);
      }
      const initialUrl = labelVal("initialUrlRequest") ??
        labelVal("initialUrl");
      if (initialUrl?.tainted) {
        this.taintSink("FLUTTER-215", ctx, node, initialUrl,
          "WebView initial URL");
      }
    }
    if (callee === "WebView" || callee === "WebViewWidget") {
      const initialUrl = labelVal("initialUrl");
      if (initialUrl?.constStr?.startsWith("javascript:")) {
        this.emit("FLUTTER-231", ctx.unit, node,
          "WebView initialUrl is a javascript: URL",
          "CONFIRMED", 90);
      } else if (initialUrl?.tainted) {
        this.taintSink("FLUTTER-215", ctx, node, initialUrl,
          "WebView initialUrl");
      }
    }

    /* ---- Flutter navigation / channels / platform ---- */
    if (["pushNamed", "pushReplacementNamed", "pushNamedAndRemoveUntil",
         "go", "goNamed", "push"].includes(callee) &&
        /Navigator|context|router/i.test(receiverText)) {
      const routeVal = callee === "push" ? (posVals[1] ?? first)
        : first;
      const argsVal = labelVal("arguments") ?? labelVal("extra");
      const argsText = labelNode("arguments")
        ? dartExprText(labelNode("arguments")!) : "";
      if (routeVal.tainted?.includes("deep link")) {
        this.taintSink("FLUTTER-229", ctx, node, routeVal,
          "deep-link navigation route");
      } else if (routeVal.tainted) {
        this.taintSink("FLUTTER-224", ctx, node, routeVal,
          "navigation route name");
      }
      if (argsVal && (argsVal.secret ||
          /token|password|secret/i.test(argsText))) {
        this.emit("FLUTTER-224", ctx.unit, node,
          "sensitive value passed in route arguments",
          "POTENTIAL", 75);
      }
    }
    if (callee === "GoRouter") {
      const redirectNode = labelNode("redirect");
      const routesText = labelNode("routes")
        ? dartExprText(labelNode("routes")!) : allText;
      const protectedRoute =
        /\/(admin|profile|settings|dashboard|account|wallet)/i
          .test(routesText) ||
        /\/(admin|profile|settings|dashboard)/i.test(unitCode);
      if (redirectNode && protectedRoute) {
        const redirectText = ctx.unit.lines
          .slice(redirectNode.line - 1, redirectNode.line + 10)
          .join("\n");
        if (!/auth|loggedIn|isAuthenticated|token|session/i
            .test(redirectText)) {
          this.emit("FLUTTER-225", ctx.unit, node,
            "go_router redirect has no visible auth check while protected routes exist (potential)",
            "POTENTIAL", 60);
        }
      }
    }
    if (callee === "MaterialApp" || callee === "CupertinoApp") {
      const routeNode = labelNode("onGenerateRoute");
      if (routeNode) {
        const routeText = ctx.unit.lines
          .slice(routeNode.line - 1, routeNode.line + 20)
          .join("\n");
        if (/\/(admin|profile|settings|dashboard|account)/i
              .test(routeText) &&
            !/auth|loggedIn|isAuthenticated|token|session/i
              .test(routeText)) {
          this.emit("FLUTTER-230", ctx.unit, node,
            "onGenerateRoute serves protected routes without a visible auth check (potential)",
            "POTENTIAL", 60);
        }
      }
    }
    if (callee === "request" &&
        /^Permission\./.test(receiverText)) {
      const perm = receiverText.replace("Permission.", "");
      if (/locationAlways|sms|microphone|storage|manageExternalStorage|contacts|phone|calendar/i
          .test(perm)) {
        this.emit("FLUTTER-226", ctx.unit, node,
          `sensitive permission Permission.${perm} requested (least-privilege review)`,
          "OBSERVATION", 60);
      }
    }
    if (callee === "setMethodCallHandler") {
      const handlerText = firstNode
        ? ctx.unit.lines.slice(firstNode.line - 1,
            firstNode.line + 15).join("\n") : "";
      if (!/call\.method|method\s*==|switch\s*\(/.test(handlerText)) {
        this.emit("FLUTTER-227", ctx.unit, node,
          "MethodChannel handler without visible method-name validation (potential)",
          "POTENTIAL", 60);
      }
    }
    if (callee === "invokeMethod" || callee === "invokeListMethod" ||
        callee === "invokeMapMethod") {
      const argText = argNodes.map(dartExprText).join(" ");
      if (argVals.some((v) => v.secret || v.tainted) ||
          /token|password|secret/i.test(argText)) {
        this.emit("FLUTTER-228", ctx.unit, node,
          "sensitive/tainted data sent over MethodChannel (observation)",
          "OBSERVATION", 60);
      }
    }
    if (callee === "AndroidIntent") {
      const actionVal = labelVal("action");
      const dataVal = labelVal("data");
      if (actionVal?.tainted || dataVal?.tainted) {
        this.taintSink("FLUTTER-228", ctx, node,
          actionVal?.tainted ? actionVal : (dataVal ?? {}),
          "AndroidIntent action/data");
      }
    }
    if (callee === "pickFiles" && /FilePicker/.test(receiverText)) {
      if (labelNode("allowedExtensions") &&
          /upload|multipart|http\.|dio\.|post\(/i.test(unitCode) &&
          !/lookupMimeType|magic|contentType|mimeType/i
            .test(unitCode)) {
        this.emit("FLUTTER-220", ctx.unit, node,
          "file_picker allowedExtensions is the only visible upload validation (potential; validate content server-side)",
          "POTENTIAL", 60);
      }
    }
    if (["useAuthEmulator", "useFirestoreEmulator",
         "useFunctionsEmulator", "useStorageEmulator"]
        .includes(callee) && !ctx.debugGuarded) {
      this.emit("FLUTTER-235", ctx.unit, node,
        `${callee} used without kDebugMode guard (potential release leak)`,
        "POTENTIAL", 70);
    }
    if ((callee === "doc" || callee === "collection") &&
        /firestore|collection|doc/i.test(receiverText)) {
      if (first.tainted) {
        this.taintSink("FLUTTER-236", ctx, node, first,
          `Firestore ${callee} path`);
      }
    }
    if (["registerOneOffTask", "registerPeriodicTask"]
        .includes(callee) && /Workmanager/i.test(receiverText)) {
      const inputNode = labelNode("inputData");
      if (inputNode) {
        const inputText = dartExprText(inputNode);
        if (/token|password|secret/i.test(inputText)) {
          this.emit("FLUTTER-238", ctx.unit, node,
            "sensitive value in WorkManager inputData (persisted plaintext)",
            "POTENTIAL", 75);
        }
      }
    }
    if (callee === "listen" &&
        /uriLinkStream|linkStream|initialLinkStream/i
          .test(receiverText)) {
      const handlerText = firstNode
        ? ctx.unit.lines.slice(firstNode.line - 1,
            firstNode.line + 15).join("\n") : "";
      if (/pushNamed|context\.go|launchUrl|Navigator/.test(handlerText) &&
          !/host|startsWith|contains|allowlist|scheme/i
            .test(handlerText)) {
        this.emit("FLUTTER-229", ctx.unit, node,
          "deep-link stream navigates without visible host/path validation (potential)",
          "POTENTIAL", 70);
      }
    }

    /* ---- named-arg TLS / pinning ---- */
    {
      const validateNode = labelNode("validateStatus");
      if (validateNode && this.closureReturnsTrue(validateNode)) {
        this.emit("SRC-034", ctx.unit, node,
          "Dio validateStatus returns true for every status (auth/error responses accepted)",
          "POTENTIAL", 80);
      }
      const badCertNode = labelNode("onBadCertificate");
      if (badCertNode && this.closureReturnsTrue(badCertNode)) {
        this.emit("SRC-034", ctx.unit, node,
          "onBadCertificate accepts every certificate",
          "CONFIRMED", 90);
      }
      for (const arg of node.children.slice(1)) {
        const label = String(arg.extra?.label ?? "");
        if (/pinning/i.test(label)) {
          const v = argVals[argNodes.indexOf(arg.children[0])];
          if (v?.boolConst === false) {
            this.emit("SRC-034", ctx.unit, node,
              `certificate pinning disabled via '${label}: false'`,
              "POTENTIAL", 75);
          }
        }
      }
    }

    /* ---- interprocedural summaries ---- */
    const summary = this.summaries.get(callee);
    if (summary && !ctx.summaryMode) {
      for (const sink of summary.sinkParams) {
        const argVal = posVals[sink.index] ??
          argVals[sink.index];
        if (argVal?.tainted && !argVal.sanitized) {
          this.emit(sink.ruleId, ctx.unit, node,
            `source-to-sink: ${argVal.tainted} -> ${callee}() parameter #${sink.index} reaches sink at ${sink.file}:${sink.line}`,
            this.classificationFor(argVal));
        }
      }
    }
    if (summary) {
      for (const idx of summary.returnsParamTaint) {
        const argVal = posVals[idx] ?? argVals[idx];
        if (argVal?.tainted) {
          return { tainted: argVal.tainted, dynamic: true,
            secret: argVal.secret };
        }
      }
      if (summary.returnsSourceTaint) {
        return { tainted: `return value of ${callee}()`,
          dynamic: true };
      }
    }
    // unknown call: taint propagates through arguments
    const merged = this.mergeVals(argVals);
    return {
      tainted: merged.tainted,
      dynamic: true,
      secret: merged.secret,
      interpTainted: merged.interpTainted,
    };
  }
}

export function analyzeDartSpecs(
  files: DartFileInput[], options: DartOptions = {},
): { specs: FindingSpec[]; units: DtUnit[]; frameworks: string[] } {
  const units = files.map((f) => parseDart(f.code, f.filename));
  const frameworks = detectDartFrameworks(units, options.deps ?? []);
  const analyzer = new DartAnalyzer(units, options, frameworks);
  const specs = analyzer.analyze();
  const secretOwners = new Map<string, Set<string>>();
  for (const f of files) {
    for (const m of f.code.matchAll(
      /\b(?:password|secret|api[_-]?key|token)\b\s*[:=]\s*['"]([^'"]{8,})['"]/gi)) {
      if (/^AIza[0-9A-Za-z_-]{10,}$/.test(m[1])) continue;
      if (!secretOwners.has(m[1])) secretOwners.set(m[1], new Set());
      secretOwners.get(m[1])!.add(f.filename);
    }
  }
  for (const owners of secretOwners.values()) {
    if (owners.size > 1) {
      const list = [...owners];
      specs.push({
        id: "SRC-XFILE", ruleId: "SRC-XFILE", category: "cross-file",
        severity: "HIGH", confidence: 85, language: "dart",
        analyzerVersion: DART_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: dtLs(
          "একাধিক Dart ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple Dart files."),
        remediation: dtLs(
          "Secret backend/secret manager-এ রাখুন ও rotate করুন।",
          "Centralize the secret (backend/secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units, frameworks };
}

export function dartSourceDetails(
  code: string, filename = "input.dart", options: DartOptions = {},
): Record<string, string> {
  const unit = parseDart(code, filename);
  const frameworks = detectDartFrameworks([unit], options.deps ?? []);
  return {
    dartFrameworks: frameworks.join(", ") || "none detected",
    flutter: frameworks.includes("Flutter")
      ? "detected" : "not detected",
    platforms: unit.platforms.join(", ") ||
      "not detected from imports",
    languageVersion: unit.languageHints.length
      ? `syntax hints: ${unit.languageHints.join("; ")}`
      : "no version-specific syntax detected (pubspec SDK constraint wins when supplied)",
    types: String(unit.types.length),
    functions: String(unit.functions.length),
    imports: unit.imports.join(", ") || "none",
    dartAnalyzerPackage:
      "not used (needs Dart SDK runtime; own TypeScript parser, no semantic/element proof claim)",
  };
}

const DT_LIMITATIONS =
  "Own TypeScript Dart parser, NOT the Dart Analyzer package/" +
  "Analysis Server: no semantic/element/type proof, name-based " +
  "resolution within supplied files, generated code (build_runner) " +
  "is analyzed only if supplied, configuration inspection does " +
  "not prove runtime exploitation (absence findings are " +
  "POTENTIAL/OBSERVATION), and advisory correlation uses " +
  "imported intel only (shipped dataset is empty; no CVE/" +
  "advisory is fabricated). Scanned Dart/Flutter code is never " +
  "executed, pub get/flutter build/project scripts never run, " +
  "and packages are never installed. Firebase public client " +
  "configuration (apiKey/projectId/appId) is public by design " +
  "and is reported as INFO only, never as a secret.";

export function analyzeDart(
  code: string, filename = "input.dart",
  options: DartOptions = {},
): AnalysisResult {
  const { specs, units, frameworks } = analyzeDartSpecs(
    [{ filename, code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename },
    specs, {
      language: "dart",
      method: "Dart lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow with interprocedural summaries (own TypeScript parser, NOT Dart Analyzer/Analysis Server — no semantic/element proof) + Flutter platform config (AndroidManifest/network config/Info.plist/entitlements/WebView/channels/Firebase) + pub/Gradle/CocoaPods static analysis (Phase 52); scanned code never executed, pub get/flutter build never run, packages never installed, no Dart/Flutter SDK bundled",
      dartRules: String(DART_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      ...dartSourceDetails(code, filename, options),
      parseDiagnostics: unit?.diagnostics.length
        ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`)
            .join("; ").slice(0, 500)
        : "none",
      lineCount: String(code.split(/\r?\n/).length),
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; OBSERVATION = configuration hardening note, not a proven vulnerability; config inspection does not prove runtime exploitation",
    });
}

/* ============ dependency / project / config ============ */
export interface DartDependency {
  name: string; version: string; line: number; file: string;
  kind: "pub" | "gradle" | "cocoapods";
  source: string;
  purl: string;
  constraint?: string;
  direct?: boolean;
}
export interface DartDependencyParse {
  dependencies: DartDependency[];
  sdkConstraint: string;
  hasPubspec: boolean;
  hasLockfile: boolean;
  hasPodfile: boolean;
  hasPodfileLock: boolean;
  flutterDetected: boolean;
}
export function isDartManifest(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return ["pubspec.yaml", "pubspec.lock", "podfile",
    "podfile.lock"].includes(base) ||
    /(^|\/)android\/.*build\.gradle(\.kts)?$/i.test(name) ||
    /build\.gradle(\.kts)?$/i.test(base) &&
      /android|flutter/i.test(name);
}
export function isDartConfigFile(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return base === "androidmanifest.xml" ||
    /network[_-]?security[^/]*\.xml$/i.test(base) ||
    base === "info.plist" ||
    base.endsWith(".entitlements") ||
    base === "privacyinfo.xcprivacy" ||
    base === "firestore.rules" || base === "storage.rules" ||
    base === "google-services.json" ||
    base === "googleservice-info.plist" ||
    base === ".env";
}

function dtLineOf(lines: string[], needle: string | RegExp): number {
  const idx = lines.findIndex((l) =>
    typeof needle === "string" ? l.includes(needle)
      : needle.test(l));
  return Math.max(1, idx + 1);
}
function dtEmitSpec(
  specs: FindingSpec[], ruleId: string, file: string, line: number,
  evidence: string, note: string,
  classification: DartClassification = "POTENTIAL",
  options: DartOptions = {},
): void {
  if (options.disabledRules?.includes(ruleId)) return;
  if (options.enabledOnly && !options.enabledOnly.includes(ruleId)) {
    return;
  }
  if (options.suppressions?.some((s) => s.ruleId === ruleId &&
      (!s.file || s.file === file) &&
      (s.line === undefined || s.line === line))) return;
  const meta = DART_RULE_MAP.get(ruleId);
  if (!meta) return;
  specs.push({
    id: ruleId, ruleId, category: meta.category,
    severity: meta.severity,
    confidence: classification === "CONFIRMED" ? 90
      : classification === "POTENTIAL" ? 65 : 50,
    language: "dart", analyzerVersion: DART_ANALYZER_VERSION,
    referenceValue: file, line, column: 1,
    evidence: redact(`${evidence} — ${note}`).slice(0, 400),
    explanation: dtLs(
      `${meta.description.bn} [${classification}] ${note}`,
      `${meta.description.en} [${classification}] ${note}`),
    remediation: meta.remediation,
    verification: classification === "CONFIRMED"
      ? "CONFIRMED" : "POTENTIAL",
    cwe: meta.cwe,
  });
}

interface PubspecDep {
  name: string; constraint: string; line: number;
  section: string; gitUrl?: string; gitRef?: string;
  path?: string; hostedUrl?: string;
}
function parsePubspec(text: string): {
  deps: PubspecDep[]; sdkConstraint: string;
  assets: { value: string; line: number }[];
  flutterDetected: boolean;
} {
  const lines = text.split(/\r?\n/);
  const deps: PubspecDep[] = [];
  const assets: { value: string; line: number }[] = [];
  let section = "";
  let inEnvironment = false;
  let inFlutter = false;
  let inAssets = false;
  let sdkConstraint = "";
  let flutterDetected = false;
  let current: PubspecDep | null = null;
  let currentIndent = 0;
  const flush = () => {
    if (current) deps.push(current);
    current = null;
  };
  lines.forEach((raw, idx) => {
    const line = raw.replace(/\t/g, "  ");
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) return;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      flush();
      const key = trimmed.split(":")[0].trim();
      section = ["dependencies", "dev_dependencies",
        "dependency_overrides"].includes(key) ? key : "";
      inEnvironment = key === "environment";
      inFlutter = key === "flutter";
      inAssets = false;
      if (key === "flutter") flutterDetected = true;
      return;
    }
    if (inEnvironment && /^\s*sdk\s*:/.test(line)) {
      sdkConstraint = trimmed.replace(/^sdk\s*:\s*/, "")
        .replace(/^['"]|['"]$/g, "");
      return;
    }
    if (inFlutter) {
      if (/^\s*assets\s*:/.test(line)) { inAssets = true; return; }
      if (inAssets) {
        const m = trimmed.match(/^-\s*['"]?([^'"]+)['"]?\s*$/);
        if (m) {
          assets.push({ value: m[1].trim(), line: idx + 1 });
          return;
        }
        if (/^\w/.test(trimmed)) inAssets = false;
      }
      if (/sdk\s*:\s*flutter/.test(line)) flutterDetected = true;
    }
    if (!section) return;
    // dependency entry at indent 2 (or first level under section)
    const entryMatch = line.match(/^(\s+)([\w-]+)\s*:\s*(.*)$/);
    if (!entryMatch) return;
    const entryIndent = entryMatch[1].length;
    const key = entryMatch[2];
    const rest = entryMatch[3].trim();
    if (!current || entryIndent <= currentIndent) {
      flush();
      current = {
        name: key,
        constraint: rest.replace(/^['"]|['"]$/g, ""),
        line: idx + 1, section,
      };
      currentIndent = entryIndent;
      if (/sdk\s*:\s*flutter/.test(rest)) flutterDetected = true;
      return;
    }
    // nested keys of current dependency
    if (key === "git") {
      if (rest && !rest.startsWith("{")) {
        current.gitUrl = rest.replace(/^['"]|['"]$/g, "");
      } else {
        const urlM = rest.match(/url\s*:\s*['"]?([^'",}]+)/);
        const refM = rest.match(/ref\s*:\s*['"]?([^'",}]+)/);
        if (urlM) current.gitUrl = urlM[1].trim();
        if (refM) current.gitRef = refM[1].trim();
      }
    } else if (key === "url" && current.gitUrl === undefined &&
               indent > currentIndent) {
      // could be git url or hosted url; decide by nearby context
      const prev = lines.slice(Math.max(0, idx - 3), idx).join("\n");
      if (/hosted\s*:/.test(prev) && !/git\s*:/.test(prev)) {
        current.hostedUrl = rest.replace(/^['"]|['"]$/g, "");
      } else {
        current.gitUrl = rest.replace(/^['"]|['"]$/g, "");
      }
    } else if (key === "ref") {
      current.gitRef = rest.replace(/^['"]|['"]$/g, "");
    } else if (key === "path") {
      current.path = rest.replace(/^['"]|['"]$/g, "");
    } else if (key === "hosted") {
      if (rest && !rest.startsWith("{")) {
        current.hostedUrl = rest.replace(/^['"]|['"]$/g, "");
      } else {
        const urlM = rest.match(/url\s*:\s*['"]?([^'",}]+)/);
        if (urlM) current.hostedUrl = urlM[1].trim();
      }
    } else if (key === "version") {
      current.constraint = rest.replace(/^['"]|['"]$/g, "");
    } else if (key === "sdk" && rest === "flutter") {
      flutterDetected = true;
      current.constraint = "sdk:flutter";
    }
  });
  flush();
  return { deps, sdkConstraint, assets, flutterDetected };
}

interface LockDep {
  name: string; version: string; line: number;
  source: string; url?: string; sha256?: string;
  ref?: string; direct: boolean;
}
function parsePubspecLock(text: string): LockDep[] {
  const lines = text.split(/\r?\n/);
  const deps: LockDep[] = [];
  let inPackages = false;
  let current: LockDep | null = null;
  const flush = () => {
    if (current) deps.push(current);
    current = null;
  };
  lines.forEach((raw, idx) => {
    const line = raw.replace(/\t/g, "  ");
    const trimmed = line.trim();
    if (/^packages\s*:/.test(trimmed)) { inPackages = true; return; }
    if (/^sdks\s*:/.test(trimmed)) { flush(); inPackages = false; return; }
    if (!inPackages || !trimmed) return;
    const indent = line.length - line.trimStart().length;
    const entry = line.match(/^(\s+)([\w-]+)\s*:\s*$/);
    if (entry && indent === 2) {
      flush();
      current = { name: entry[2], version: "", line: idx + 1,
        source: "", direct: false };
      return;
    }
    if (!current) return;
    const kv = trimmed.match(/^([\w-]+)\s*:\s*(.*)$/);
    if (!kv) return;
    const [, key, restRaw] = kv;
    const rest = restRaw.replace(/^['"]|['"]$/g, "").trim();
    if (key === "version") current.version = rest;
    else if (key === "source") current.source = rest;
    else if (key === "url") current.url = rest;
    else if (key === "sha256") current.sha256 = rest;
    else if (key === "ref" || key === "resolved-ref") {
      current.ref = rest;
    } else if (key === "dependency") {
      current.direct = /direct/.test(rest);
    }
  });
  flush();
  return deps;
}

export function parseDartDependencies(
  files: DartFileInput[],
): DartDependencyParse {
  const dependencies: DartDependency[] = [];
  let sdkConstraint = "";
  let hasPubspec = false;
  let hasLockfile = false;
  let hasPodfile = false;
  let hasPodfileLock = false;
  let flutterDetected = false;
  for (const file of files) {
    const base = (file.filename.split("/").pop() ?? "")
      .toLowerCase();
    if (base === "pubspec.yaml") {
      hasPubspec = true;
      const parsed = parsePubspec(file.code);
      sdkConstraint = parsed.sdkConstraint || sdkConstraint;
      flutterDetected = flutterDetected || parsed.flutterDetected;
      for (const dep of parsed.deps) {
        if (dep.constraint === "sdk:flutter" ||
            dep.name === "flutter" || dep.name === "flutter_test") {
          flutterDetected = true;
          continue;
        }
        dependencies.push({
          name: dep.name,
          version: dep.constraint,
          constraint: dep.constraint,
          line: dep.line, file: file.filename, kind: "pub",
          source: dep.gitUrl ? `git:${dep.gitUrl}`
            : dep.path ? `path:${dep.path}`
            : dep.hostedUrl ? `hosted:${dep.hostedUrl}`
            : "hosted:pub.dev",
          purl: `pkg:pub/${dep.name}@${dep.constraint.replace(/^[^\d]*/, "")}`,
          direct: dep.section !== "dependency_overrides",
        });
      }
    } else if (base === "pubspec.lock") {
      hasLockfile = true;
      for (const dep of parsePubspecLock(file.code)) {
        dependencies.push({
          name: dep.name, version: dep.version,
          line: dep.line, file: file.filename, kind: "pub",
          source: dep.source === "hosted"
            ? `hosted:${dep.url ?? "pub.dev"}`
            : dep.source,
          purl: `pkg:pub/${dep.name}@${dep.version}`,
          direct: dep.direct,
        });
      }
    } else if (/build\.gradle(\.kts)?$/.test(base)) {
      const lines = file.code.split(/\r?\n/);
      lines.forEach((line, idx) => {
        const m = line.match(
          /(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([\w.-]+:[\w.-]+):([^'"]+)['"]/);
        if (m) {
          dependencies.push({
            name: m[1], version: m[2], line: idx + 1,
            file: file.filename, kind: "gradle",
            source: "maven",
            purl: `pkg:maven/${m[1].replace(":", "/")}@${m[2]}`,
            direct: true,
          });
        }
      });
    } else if (base === "podfile") {
      hasPodfile = true;
      const lines = file.code.split(/\r?\n/);
      lines.forEach((line, idx) => {
        const m = line.match(/^\s*pod\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/);
        if (m) {
          dependencies.push({
            name: m[1], version: m[2] ?? "", line: idx + 1,
            file: file.filename, kind: "cocoapods",
            source: /:git\s*=>/.test(line) ? "git" : "cocoapods",
            purl: `pkg:cocoapods/${m[1]}@${m[2] ?? ""}`,
            direct: true,
          });
        }
      });
    } else if (base === "podfile.lock") {
      hasPodfileLock = true;
    }
  }
  return { dependencies, sdkConstraint, hasPubspec, hasLockfile,
    hasPodfile, hasPodfileLock, flutterDetected };
}

function dtCmpVersion(a: string, b: string): number {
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
export function dartVersionAffected(version: string,
                                    affected: string): boolean {
  const clean = version.replace(/^[^\d]*/, "");
  if (!clean) return false;
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = dtCmpVersion(clean, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      default: return cmp === 0;
    }
  });
}
function dtSatisfiesConstraint(version: string,
                               constraint: string): boolean {
  const c = constraint.trim();
  if (!c || c === "any" || c.startsWith("sdk:")) return true;
  const v = version.replace(/^[^\d]*/, "");
  if (!v) return true;
  if (c.startsWith("^")) {
    const base = c.slice(1);
    const major = parseInt(base.split(".")[0], 10) || 0;
    return dtCmpVersion(v, base) >= 0 &&
      dtCmpVersion(v, `${major + 1}.0.0`) < 0;
  }
  if (/[<>=]/.test(c)) {
    return c.split(/\s+/).filter(Boolean).every((part) => {
      const m = part.match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
      if (!m) return true;
      const cmp = dtCmpVersion(v, m[2]);
      switch (m[1] ?? "=") {
        case "<": return cmp < 0;
        case "<=": return cmp <= 0;
        case ">": return cmp > 0;
        case ">=": return cmp >= 0;
        default: return cmp === 0;
      }
    });
  }
  return dtCmpVersion(v, c.replace(/^[^\d]*/, "")) === 0;
}

export function analyzeDartDependencySpecs(
  files: DartFileInput[], options: DartOptions = {},
): { specs: FindingSpec[]; dependencies: number;
     parse: DartDependencyParse } {
  const specs: FindingSpec[] = [];
  const parse = parseDartDependencies(files);
  const pubspecFile = files.find((f) =>
    (f.filename.split("/").pop() ?? "").toLowerCase() ===
    "pubspec.yaml");
  const lockFile = files.find((f) =>
    (f.filename.split("/").pop() ?? "").toLowerCase() ===
    "pubspec.lock");
  const podfile = files.find((f) =>
    (f.filename.split("/").pop() ?? "").toLowerCase() === "podfile");

  if (pubspecFile) {
    const parsed = parsePubspec(pubspecFile.code);
    const lines = pubspecFile.code.split(/\r?\n/);
    for (const dep of parsed.deps) {
      if (dep.constraint === "sdk:flutter") continue;
      const evidence = (lines[dep.line - 1] ?? dep.name).trim();
      if (dep.section === "dependency_overrides") {
        dtEmitSpec(specs, "DEP-303", pubspecFile.filename, dep.line,
          evidence,
          `dependency_overrides forces '${dep.name}' ${dep.constraint || dep.gitUrl || dep.path || ""}`,
          "OBSERVATION", options);
      }
      if (dep.gitUrl) {
        if (/^http:\/\//i.test(dep.gitUrl)) {
          dtEmitSpec(specs, "DEP-315", pubspecFile.filename, dep.line,
            evidence,
            `git dependency '${dep.name}' fetched over cleartext http`,
            "CONFIRMED", options);
        }
        const pinned = dep.gitRef &&
          /^[0-9a-f]{40}$/i.test(dep.gitRef.trim());
        if (!pinned) {
          dtEmitSpec(specs, "DEP-301", pubspecFile.filename, dep.line,
            evidence,
            `git dependency '${dep.name}' ref '${dep.gitRef ?? "(none)"}' is not a pinned commit SHA`,
            "POTENTIAL", options);
        }
      }
      if (dep.path) {
        dtEmitSpec(specs, "DEP-302", pubspecFile.filename, dep.line,
          evidence,
          `path dependency '${dep.name}' -> ${dep.path}`,
          "OBSERVATION", options);
      }
      if (dep.hostedUrl &&
          !/pub\.dev/i.test(dep.hostedUrl)) {
        dtEmitSpec(specs, "DEP-304", pubspecFile.filename, dep.line,
          evidence,
          `hosted dependency '${dep.name}' from custom server ${dep.hostedUrl}`,
          "POTENTIAL", options);
      }
      const constraint = dep.constraint.trim();
      if (constraint === "any" ||
          (/^>=/.test(constraint) && !constraint.includes("<"))) {
        dtEmitSpec(specs, "DEP-305", pubspecFile.filename, dep.line,
          evidence,
          `dependency '${dep.name}' constraint '${constraint}' is unbounded`,
          "POTENTIAL", options);
      }
      if (/-(dev|beta|alpha|rc)\b/i.test(constraint)) {
        dtEmitSpec(specs, "DEP-319", pubspecFile.filename, dep.line,
          evidence,
          `dependency '${dep.name}' uses pre-release constraint '${constraint}'`,
          "OBSERVATION", options);
      }
    }
    for (const asset of parsed.assets) {
      if (/(^|\/)\.env(\.|$)/.test(asset.value) ||
          asset.value === ".env") {
        dtEmitSpec(specs, "DEP-317", pubspecFile.filename,
          asset.line, `- ${asset.value}`,
          ".env bundled as a Flutter asset ships secrets inside the app",
          "CONFIRMED", options);
      }
    }
    if (parsed.sdkConstraint) {
      const lower = parsed.sdkConstraint
        .match(/>=\s*([\d.]+)/)?.[1] ??
        parsed.sdkConstraint.match(/\^\s*([\d.]+)/)?.[1];
      if (lower && dtCmpVersion(lower, "2.12.0") < 0) {
        dtEmitSpec(specs, "DEP-309", pubspecFile.filename,
          dtLineOf(lines, /^\s*sdk\s*:/),
          `sdk: ${parsed.sdkConstraint}`,
          `Dart SDK constraint '${parsed.sdkConstraint}' allows pre-null-safety versions (<2.12)`,
          "POTENTIAL", options);
      }
    }
    if (!parse.hasLockfile) {
      dtEmitSpec(specs, "DEP-306", pubspecFile.filename, 1,
        "pubspec.yaml",
        "pubspec.yaml supplied without pubspec.lock (resolution not reproducible from supplied files)",
        "OBSERVATION", options);
    }
  }
  if (lockFile) {
    const lockDeps = parsePubspecLock(lockFile.code);
    const lines = lockFile.code.split(/\r?\n/);
    const pubspecDeps = pubspecFile
      ? parsePubspec(pubspecFile.code).deps : [];
    for (const dep of lockDeps) {
      const evidence = (lines[dep.line - 1] ?? dep.name).trim();
      if (dep.source === "hosted" && !dep.sha256) {
        dtEmitSpec(specs, "DEP-307", lockFile.filename, dep.line,
          evidence,
          `hosted package '${dep.name}' ${dep.version} has no sha256 in lockfile`,
          "OBSERVATION", options);
      }
      if (dep.source === "git" || dep.source === "path") {
        dtEmitSpec(specs, "DEP-308", lockFile.filename, dep.line,
          evidence,
          `package '${dep.name}' ${dep.version} resolved from ${dep.source} source`,
          "OBSERVATION", options);
      }
      if (dep.source === "hosted" && dep.url &&
          !/pub\.dev/i.test(dep.url)) {
        dtEmitSpec(specs, "DEP-320", lockFile.filename, dep.line,
          evidence,
          `package '${dep.name}' resolved from non-pub.dev host ${dep.url}`,
          "POTENTIAL", options);
      }
      const declared = pubspecDeps.find((d) =>
        d.name === dep.name && d.constraint &&
        !d.gitUrl && !d.path);
      if (declared && dep.version &&
          !dtSatisfiesConstraint(dep.version, declared.constraint)) {
        dtEmitSpec(specs, "DEP-314", lockFile.filename, dep.line,
          evidence,
          `locked '${dep.name}' ${dep.version} does not satisfy pubspec constraint '${declared.constraint}'`,
          "POTENTIAL", options);
      }
    }
  }
  for (const file of files) {
    const base = (file.filename.split("/").pop() ?? "")
      .toLowerCase();
    if (/build\.gradle(\.kts)?$/.test(base)) {
      const lines = file.code.split(/\r?\n/);
      lines.forEach((line, idx) => {
        const depM = line.match(
          /(?:implementation|api|compileOnly|runtimeOnly)\s*\(?\s*['"]([\w.-]+:[\w.-]+):([^'"]+)['"]/);
        if (depM && (/\+$/.test(depM[2]) ||
            /latest/i.test(depM[2]) || depM[2].includes("+"))) {
          dtEmitSpec(specs, "DEP-310", file.filename, idx + 1,
            line.trim(),
            `Gradle dependency '${depM[1]}' uses dynamic version '${depM[2]}'`,
            "POTENTIAL", options);
        }
        if (/url\s*\(?\s*['"]http:\/\//i.test(line) ||
            /maven\s*\{[^}]*http:\/\//i.test(line)) {
          dtEmitSpec(specs, "DEP-316", file.filename, idx + 1,
            line.trim(),
            "Maven repository over cleartext http",
            "CONFIRMED", options);
        }
      });
    }
  }
  if (podfile) {
    const lines = podfile.code.split(/\r?\n/);
    lines.forEach((line, idx) => {
      const m = line.match(/^\s*pod\s+['"]([^'"]+)['"]/);
      if (m && /:git\s*=>/.test(line) &&
          !/:commit\s*=>/.test(line)) {
        dtEmitSpec(specs, "DEP-311", podfile.filename, idx + 1,
          line.trim(),
          `git pod '${m[1]}' without a pinned :commit`,
          "POTENTIAL", options);
      }
    });
    if (!parse.hasPodfileLock) {
      dtEmitSpec(specs, "DEP-318", podfile.filename, 1,
        "Podfile",
        "Podfile supplied without Podfile.lock (pod resolution not reproducible from supplied files)",
        "OBSERVATION", options);
    }
  }
  // advisory / outdated from imported intel only
  const intel = options.intel ?? [];
  if (intel.length) {
    const byName = new Map<string, DartDependency>();
    for (const dep of parse.dependencies) {
      const existing = byName.get(dep.name.toLowerCase());
      // prefer locked exact versions over constraints
      if (!existing || /^\d/.test(dep.version)) {
        byName.set(dep.name.toLowerCase(), dep);
      }
    }
    for (const entry of intel) {
      const dep = byName.get(entry.package.toLowerCase());
      if (!dep) continue;
      const version = dep.version.replace(/^[^\d]*/, "");
      if (entry.affected && version &&
          dartVersionAffected(version, entry.affected)) {
        dtEmitSpec(specs, "DEP-312", dep.file, dep.line,
          `${dep.name} ${dep.version}`,
          `${dep.name} ${version} matches imported advisory ${entry.id ?? "(no id)"} (affected ${entry.affected}` +
          `${entry.fixedVersion ? `, fixed ${entry.fixedVersion}` : ""}` +
          `; source ${entry.source ?? "imported intel"}` +
          `${entry.published ? `, published ${entry.published}` : ""})`,
          "CONFIRMED", options);
        const spec = specs[specs.length - 1];
        if (spec && entry.severity) spec.severity = entry.severity;
      } else if (entry.latestVersion && version &&
                 dtCmpVersion(version, entry.latestVersion) < 0) {
        dtEmitSpec(specs, "DEP-313", dep.file, dep.line,
          `${dep.name} ${dep.version}`,
          `${dep.name} ${version} is older than imported latest ${entry.latestVersion} (source ${entry.source ?? "imported intel"}${entry.published ? `, ${entry.published}` : ""})`,
          "OBSERVATION", options);
      }
    }
  }
  return { specs, dependencies: parse.dependencies.length, parse };
}

export function analyzeDartConfigSpecs(
  files: DartFileInput[], options: DartOptions = {},
  units: DtUnit[] = [],
): FindingSpec[] {
  const specs: FindingSpec[] = [];
  const unitCode = units.map((u) => u.code).join("\n");
  for (const file of files) {
    const base = (file.filename.split("/").pop() ?? "")
      .toLowerCase();
    const text = file.code;
    const lines = text.split(/\r?\n/);
    const emitAt = (ruleId: string, needle: string | RegExp,
                    note: string,
                    classification: DartClassification = "POTENTIAL") => {
      const line = dtLineOf(lines, needle);
      dtEmitSpec(specs, ruleId, file.filename, line,
        (lines[line - 1] ?? "").trim(), note, classification,
        options);
    };
    if (base === "androidmanifest.xml") {
      if (/usesCleartextTraffic\s*=\s*"true"/.test(text)) {
        emitAt("FLUTTER-201", /usesCleartextTraffic/,
          "android:usesCleartextTraffic=\"true\" allows cleartext HTTP app-wide",
          "CONFIRMED");
      }
      if (/android:debuggable\s*=\s*"true"/.test(text)) {
        emitAt("FLUTTER-202", /debuggable/,
          "android:debuggable=\"true\" in manifest",
          "CONFIRMED");
      }
      if (/android:allowBackup\s*=\s*"true"/.test(text)) {
        emitAt("FLUTTER-203", /allowBackup/,
          "android:allowBackup=\"true\" exposes app data to backups",
          "POTENTIAL");
      }
      if (/requestLegacyExternalStorage\s*=\s*"true"/.test(text)) {
        emitAt("FLUTTER-240", /requestLegacyExternalStorage/,
          "android:requestLegacyExternalStorage=\"true\" (broad file access)",
          "POTENTIAL");
      }
      // exported components with non-launcher intent filters
      const componentRe =
        /<(activity|service|receiver|provider)\b[^>]*android:exported\s*=\s*"true"[^>]*>([\s\S]*?)<\/\1>/g;
      for (const m of text.matchAll(componentRe)) {
        const body = m[2];
        if (!/intent-filter/.test(body)) continue;
        const actions = [...body.matchAll(
          /android:name\s*=\s*"([^"]+)"/g)].map((x) => x[1]);
        const filters = [...body.matchAll(
          /<intent-filter([^>]*)>([\s\S]*?)<\/intent-filter>/g)];
        const intendedOnly = filters.length > 0 &&
          filters.every((f) =>
            /android\.intent\.action\.MAIN/.test(f[2]) ||
            (/autoVerify\s*=\s*"true"/.test(f[1]) &&
             /android:scheme\s*=\s*"https"/.test(f[2])));
        if (!intendedOnly) {
          emitAt("FLUTTER-204", /android:exported\s*=\s*"true"/,
            `exported ${m[1]} with intent-filter actions ${actions.slice(0, 3).join(", ")} (validate intent data)`,
            "POTENTIAL");
          break;
        }
      }
      // deep-link intent filters
      const filterRe = /<intent-filter([^>]*)>([\s\S]*?)<\/intent-filter>/g;
      for (const m of text.matchAll(filterRe)) {
        const attrs = m[1];
        const body = m[2];
        if (!/android\.intent\.action\.VIEW/.test(body) ||
            !/BROWSABLE/.test(body)) continue;
        const schemes = [...body.matchAll(
          /android:scheme\s*=\s*"([^"]+)"/g)].map((x) => x[1]);
        const autoVerify = /autoVerify\s*=\s*"true"/.test(attrs);
        const customScheme = schemes.some((s) =>
          s !== "http" && s !== "https");
        if (customScheme || !autoVerify) {
          emitAt("FLUTTER-205", /intent-filter/,
            `deep-link intent-filter schemes [${schemes.join(", ") || "none"}] autoVerify=${autoVerify} (hijacking risk; validate link data)`,
            "POTENTIAL");
          break;
        }
      }
      const dangerous = [
        "READ_SMS", "RECEIVE_SMS", "RECORD_AUDIO",
        "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
        "READ_CONTACTS", "READ_CALL_LOG", "CAMERA",
        "MANAGE_EXTERNAL_STORAGE", "QUERY_ALL_PACKAGES",
        "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
      ];
      for (const perm of dangerous) {
        if (text.includes(`android.permission.${perm}`)) {
          emitAt("FLUTTER-206", perm,
            `dangerous permission android.permission.${perm} declared (least-privilege review)`,
            "OBSERVATION");
        }
      }
    } else if (/network[_-]?security/.test(base) ||
               /<network-security-config/.test(text)) {
      if (/cleartextTrafficPermitted\s*=\s*"true"/.test(text)) {
        emitAt("FLUTTER-207", /cleartextTrafficPermitted/,
          "network security config permits cleartext traffic",
          "CONFIRMED");
      }
      if (/<certificates[^>]*src\s*=\s*"user"/.test(text)) {
        emitAt("FLUTTER-208", /src\s*=\s*"user"/,
          "network security config trusts user-added CA certificates",
          "CONFIRMED");
      }
    } else if (base === "info.plist") {
      const plistTrue = (key: string) =>
        new RegExp(`<key>${key}</key>\\s*<true\\s*/>`).test(text);
      if (plistTrue("NSAllowsArbitraryLoads") ||
          plistTrue("NSAllowsArbitraryLoadsInWebContent") ||
          plistTrue("NSAllowsArbitraryLoadsForMedia")) {
        emitAt("FLUTTER-209", /NSAllowsArbitraryLoads/,
          "ATS NSAllowsArbitraryLoads enabled (cleartext/arbitrary loads)",
          "CONFIRMED");
      }
      const schemeSection = text.match(
        /CFBundleURLSchemes<\/key>\s*<array>([\s\S]*?)<\/array>/);
      if (schemeSection) {
        const schemes = [...schemeSection[1].matchAll(
          /<string>([^<]+)<\/string>/g)].map((x) => x[1]);
        const custom = schemes.filter((s) =>
          s !== "http" && s !== "https");
        if (custom.length) {
          emitAt("FLUTTER-210", /CFBundleURLSchemes/,
            `custom URL scheme(s) ${custom.join(", ")} registered (hijacking risk; validate link data)`,
            "OBSERVATION");
        }
      }
      // usage descriptions vs code/plugin usage
      if (units.length) {
        const checks: [RegExp, string, string][] = [
          [/ImageSource\.camera|CameraController|Permission\.camera/,
            "NSCameraUsageDescription", "camera"],
          [/Geolocator|permission_handler.*location|Permission\.location|location/i,
            "NSLocationWhenInUseUsageDescription", "location"],
          [/Permission\.photos|photo_manager|ImageSource\.gallery/,
            "NSPhotoLibraryUsageDescription", "photo library"],
          [/Permission\.microphone|record|audio/i,
            "NSMicrophoneUsageDescription", "microphone"],
        ];
        for (const [usageRe, key, label] of checks) {
          if (usageRe.test(unitCode) && !text.includes(key)) {
            // location check is broad; require a location API
            if (label === "location" &&
                !/Geolocator|Permission\.location|getCurrentPosition|locationSettings/i
                  .test(unitCode)) continue;
            if (label === "microphone" &&
                !/Permission\.microphone|AudioRecorder|record\(/i
                  .test(unitCode)) continue;
            emitAt("FLUTTER-212", /<dict>/,
              `${label} API/plugin used in supplied Dart code but ${key} missing from Info.plist`,
              "POTENTIAL");
          }
        }
      }
    } else if (base.endsWith(".entitlements")) {
      if (/<key>get-task-allow<\/key>\s*<true\s*\/>/.test(text)) {
        emitAt("FLUTTER-211", /get-task-allow/,
          "get-task-allow=true allows debugger attach",
          "CONFIRMED");
      }
      if (/applinks:\*/.test(text)) {
        emitAt("FLUTTER-239", /applinks:\*/,
          "associated-domains wildcard applinks:*",
          "POTENTIAL");
      }
    } else if (base === "privacyinfo.xcprivacy") {
      if (units.length &&
          /shared_preferences|SharedPreferences|UserDefaults/
            .test(unitCode) &&
          !/NSPrivacyAccessedAPICategoryUserDefaults/.test(text)) {
        emitAt("FLUTTER-234", /NSPrivacy/,
          "UserDefaults/SharedPreferences used but privacy manifest lacks NSPrivacyAccessedAPICategoryUserDefaults declaration",
          "POTENTIAL");
      }
    } else if (base === "firestore.rules" ||
               base === "storage.rules") {
      if (/allow\s+[^:;]*:\s*if\s+true\s*;/.test(text)) {
        emitAt("FLUTTER-222", /allow\s+[^:;]*:\s*if\s+true/,
          "security rules allow access if true (public database/storage)",
          "CONFIRMED");
      }
    } else if (base === "google-services.json" ||
               base === "googleservice-info.plist") {
      if (DT_KEY_MATERIAL.test(text) ||
          /"private_key"\s*:|service_account|server[_-]?key/i
            .test(text)) {
        emitAt("FLUTTER-221", /private_key|service_account|server/i,
          "Firebase service-account/private-key/server-key material in config (redacted)",
          "CONFIRMED");
      } else if (/api_key|API_KEY|mobilesdk_app_id|GOOGLE_APP_ID|AIza[0-9A-Za-z_-]{10,}/
                 .test(text)) {
        emitAt("FLUTTER-223", /api_key|API_KEY|mobilesdk_app_id|GOOGLE_APP_ID/,
          "Firebase public client configuration present (public by design, not a secret; protect with rules/App Check/API-key restrictions)",
          "OBSERVATION");
      }
    } else if (base === ".env") {
      lines.forEach((line, idx) => {
        const m = line.match(
          /^\s*([A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|PRIVATE_KEY|API_KEY)[A-Z0-9_]*)\s*=\s*(\S+)/i);
        if (m && m[2].length >= 8 &&
            !DT_PLACEHOLDER.test(m[2]) &&
            !/^AIza[0-9A-Za-z_-]{10,}$/.test(m[2])) {
          dtEmitSpec(specs, "SRC-001", file.filename, idx + 1,
            `${m[1]}=[redacted]`,
            `secret '${m[1]}' in supplied .env (value redacted; never bundle .env in the app)`,
            "POTENTIAL", options);
        }
      });
    }
  }
  return specs;
}

export function analyzeDartProject(
  files: DartFileInput[], options: DartOptions = {},
): AnalysisResult {
  const sourceFiles = files.filter((f) =>
    isDartSourceFile(f.filename));
  const manifestFiles = files.filter((f) =>
    isDartManifest(f.filename));
  const configFiles = files.filter((f) =>
    isDartConfigFile(f.filename));
  const depParse = parseDartDependencies(manifestFiles);
  const opts: DartOptions = {
    ...options,
    deps: options.deps ??
      depParse.dependencies.map((d) => d.name),
  };
  const { specs, units, frameworks } = analyzeDartSpecs(
    sourceFiles, opts);
  const dep = analyzeDartDependencySpecs(manifestFiles, opts);
  const configSpecs = analyzeDartConfigSpecs(
    configFiles, opts, units);
  const allSpecs = [...specs, ...dep.specs, ...configSpecs];
  const platforms = [...new Set([
    ...units.flatMap((u) => u.platforms),
    ...(depParse.flutterDetected ? ["Flutter"] : []),
    ...(configFiles.some((f) =>
      /androidmanifest/i.test(f.filename)) ? ["Android"] : []),
    ...(configFiles.some((f) =>
      /info\.plist|entitlements/i.test(f.filename)) ? ["iOS"] : []),
  ])];
  const hints = [...new Set(units.flatMap((u) => u.languageHints))];
  return makeResult("web-source",
    { kind: "source", value: files[0]?.filename ?? "dart-project" },
    allSpecs, {
      language: "dart",
      method: "Dart AST + flow-sensitive AST data-flow + Flutter platform config (AndroidManifest/network config/Info.plist/entitlements/privacy manifest/Firestore rules/Firebase) + pub/Gradle/CocoaPods static analysis (Phase 52, own parser not Dart Analyzer); scanned code never executed, pub get/flutter build never run, packages never installed; config inspection does not prove runtime exploitation",
      dartRules: String(DART_RULES.length),
      dartFiles: String(sourceFiles.length),
      frameworks: frameworks.join(", ") || "none detected",
      platforms: platforms.join(", ") || "not detected",
      languageVersion: hints.length
        ? `syntax hints: ${hints.join("; ")}`
        : depParse.sdkConstraint
          ? `pubspec SDK constraint ${depParse.sdkConstraint}`
          : "no version-specific syntax detected",
      dependencies: String(dep.dependencies),
      dependencyPurls: depParse.dependencies
        .map((d) => d.purl).slice(0, 20).join(", ") || "none",
      configFiles: configFiles.map((f) => f.filename)
        .join(", ") || "none supplied",
      advisorySources: (options.intel?.length
        ? `imported intel (${options.intel.length} entries; source/freshness cited per finding)`
        : "built-in advisory dataset is empty (no invented entries); import OSV/NVD/GitHub Advisory intel to match"),
      limitations: DT_LIMITATIONS,
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; OBSERVATION = hardening note; Firebase public client config is INFO only, never a secret",
    });
}

/* ============================ reports ============================ */
function dtSeveritySummary(result: AnalysisResult): string {
  const counts: Record<string, number> = {};
  for (const f of result.findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .filter((s) => counts[s])
    .map((s) => `${s} ${counts[s]}`).join(", ") || "no findings";
}
export function dartReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD Dart & Flutter Security Report",
    analyzerVersion: DART_ANALYZER_VERSION,
    ruleVersion: DART_RULE_VERSION,
    dartAnalyzerPackageVersion: DART_ANALYZER_PACKAGE_VERSION,
    generatedAt: new Date().toISOString(),
    summary: dtSeveritySummary(result),
    limitations: DT_LIMITATIONS,
    result,
  }, null, 2);
}
export function dartReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) =>
    [f.ruleId ?? f.findingId, f])).entries()]
    .map(([id, f]) => {
      const meta = DART_RULE_MAP.get(id);
      return {
        id,
        name: id.replace(/[^A-Za-z0-9]/g, ""),
        shortDescription: { text: (meta?.name.en ?? f.explanation.en)
          .slice(0, 200) },
        fullDescription: { text: meta?.description.en ??
          f.explanation.en },
        help: { text: f.remediation.en },
        properties: { cwe: f.cwe ?? meta?.cwe ?? "",
          severity: f.severity,
          tags: ["security", "dart", "flutter"] },
      };
    });
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "SafePhone BD Dart & Flutter Analyzer",
        version: DART_ANALYZER_VERSION,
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
export function dartReportCsv(result: AnalysisResult): string {
  const esc = (s: string) => `"${s.replace(/"/g, '""')}"`;
  const rows = [["ruleId", "severity", "cwe", "verification", "file",
    "line", "column", "evidence", "explanation", "remediation"]
    .join(",")];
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
export function dartReportHtml(result: AnalysisResult): string {
  const esc = (s: string) => s.replace(/&/g, "&amp;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = result.findings.map((f) =>
    `<tr><td>${esc(f.ruleId ?? f.findingId)}</td><td>${f.severity}</td>` +
    `<td>${esc(f.cwe ?? "")}</td><td>${esc(f.reference.value)}:${f.reference.line ?? 1}</td>` +
    `<td><code>${esc(f.evidence)}</code></td>` +
    `<td>${esc(f.explanation.en)}</td><td>${esc(f.remediation.en)}</td></tr>`)
    .join("\n");
  const details = Object.entries(result.details ?? {})
    .map(([k, v]) => `<li><b>${esc(k)}</b>: ${esc(v)}</li>`)
    .join("\n");
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">` +
    `<title>SafePhone BD Dart &amp; Flutter Report</title></head><body>` +
    `<h1>SafePhone BD — Dart &amp; Flutter Security Report</h1>` +
    `<h2>Executive summary</h2>` +
    `<p>Analyzer ${DART_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} findings ` +
    `(${dtSeveritySummary(result)}). Scanned code was never ` +
    `executed or uploaded; pub get/flutter build never ran and ` +
    `packages were never installed. Known limitations: ` +
    `${esc(DT_LIMITATIONS)}</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6"><thead><tr>` +
    `<th>Rule</th><th>Severity</th><th>CWE</th><th>Location</th>` +
    `<th>Evidence</th><th>Explanation</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table></body></html>`;
}
/** Real zero-dependency PDF 1.4 generation (same engine as
 * Phase 45-51, paginated text report with computed xref table). */
export function dartReportPdf(result: AnalysisResult): Uint8Array {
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
    "SafePhone BD - Dart & Flutter Security Report",
    `Analyzer ${DART_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${dtSeveritySummary(result)})`,
    "Scanned code was never executed; pub get/flutter build never ran.",
    "Own TypeScript parser, NOT Dart Analyzer (no semantic claim).",
    "Firebase public client config is INFO only, never a secret.",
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
export function benchmarkDart(files: DartFileInput[]): {
  files: number; loc: number; parseMs: number; analyzeMs: number;
  dependencyMs: number; findings: number;
} {
  const loc = files.reduce(
    (n, f) => n + f.code.split(/\r?\n/).length, 0);
  const t0 = performance.now();
  for (const f of files) {
    if (isDartSourceFile(f.filename)) parseDart(f.code, f.filename);
  }
  const t1 = performance.now();
  const projectResult = analyzeDartProject(files);
  const t2 = performance.now();
  analyzeDartDependencySpecs(
    files.filter((f) => isDartManifest(f.filename)));
  const t3 = performance.now();
  return {
    files: files.length, loc,
    parseMs: Math.round((t1 - t0) * 10) / 10,
    analyzeMs: Math.round((t2 - t1) * 10) / 10,
    dependencyMs: Math.round((t3 - t2) * 10) / 10,
    findings: projectResult.findings.length,
  };
}
