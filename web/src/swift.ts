/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 51 — Professional Swift Source Code Security Analyzer.
 *
 * Genuine Swift lexer + recursive-descent/Pratt parser in
 * TypeScript producing a real AST (classes/structs/enums with
 * associated values/protocols/extensions/actors, generics with
 * some/any opaque types, closures with capture lists, property
 * wrappers, async/await, throws/do-catch, optionals, unsafe
 * pointer operations, imports/access control, attributes,
 * result-builder bodies, string interpolation, key paths),
 * practical flow-sensitive AST data-flow with interprocedural/
 * cross-file summaries, iOS/macOS configuration analysis
 * (Info.plist ATS, entitlements, privacy manifests, Keychain,
 * WKWebView, LocalAuthentication, pasteboard, deep links) and
 * static SPM/CocoaPods/Carthage/Xcode project analysis. Runs
 * fully offline (browser PWA + CLI on ARM64); scanned code,
 * Package.swift, build scripts and CocoaPods hooks are NEVER
 * executed, dependencies are never installed, source is never
 * uploaded, and no Swift compiler/Xcode is bundled into
 * Android/Web. No LLM, no paid APIs/cloud. Evidence secrets
 * are always redacted.
 *
 * Honest limits: SwiftSyntax, the Swift compiler AST and
 * SourceKit need the Swift toolchain (SourceKit effectively
 * Apple platforms), unavailable in the offline browser PWA on
 * the phone — so none of them is used and no full semantic
 * analysis or Swift 6 concurrency-checking proof is claimed
 * from syntax parsing. Resolution is name-based with
 * declared-type tracking within supplied files. Macros are
 * parsed as invocation syntax only, never expanded/executed;
 * macro-generated code can be missed. A desktop/optional
 * remote SwiftSyntax service is a possible future option only
 * (it would need a separate hosting decision); none is built.
 * Syntax fixtures cover Swift 5.9 (macro declarations/
 * invocations, parameter packs, ~Copyable), 5.10 and Swift 6
 * language-mode syntax (sending/isolated parameters,
 * @preconcurrency, nonisolated(unsafe), typed throws) as
 * genuinely parsed. Confirmed weaknesses are distinguished
 * from suspicious patterns (POTENTIAL/OBSERVATION). */

export const SWIFT_ANALYZER_VERSION = "2.0.0";
export const SWIFT_RULE_VERSION = "1.0.0";
/** SwiftSyntax/SourceKit are not used (need Swift toolchain). */
export const SWIFT_SYNTAX_VERSION = "not used";

const swLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface SwToken {
  type: "id" | "str" | "num" | "sym" | "eof";
  value: string; line: number; col: number;
  /** decoded string literal value when type==="str" */
  decoded?: string;
  /** interpolated string: literal parts + raw hole sources */
  interp?: { parts: string[]; holes: string[] };
}
export interface SwDiagnostic { line: number; col: number; message: string }
export interface SwComment { line: number; endLine: number; text: string }

const SW_MAX_TOKENS = 800000;
const SW_OPS = [
  "...", "..<", "===", "!==", "<<=", ">>=", "&+=", "&-=", "&*=",
  "->", "=>", "??", "?.", "==", "!=", "<=", ">=", "&&", "||",
  "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>",
  "&+", "&-", "&*", "~>", "..", "+", "-", "*", "/", "%", "&",
  "|", "^", "!", "=", "<", ">", "(", ")", "[", "]", "{", "}",
  ",", ":", ".", "?", "~", "@", "#", "\\", ";",
];

export function lexSwift(code: string): {
  tokens: SwToken[]; diagnostics: SwDiagnostic[];
  comments: SwComment[];
} {
  const tokens: SwToken[] = [];
  const diagnostics: SwDiagnostic[] = [];
  const comments: SwComment[] = [];
  const src = code.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  const isIdStart = (c: string) =>
    /[A-Za-z_\u0080-\uffff]/.test(c);
  const isIdChar = (c: string) =>
    /[A-Za-z0-9_\u0080-\uffff]/.test(c);

  // Read a string body; hashes = raw-string # count (0 = normal),
  // quotes = 1 or 3 (multiline). Interpolation is \(...) normally
  // and \#(...) with one extra # per raw level.
  const readString = (
    hashes: number, quotes: number,
    startLine: number, startCol: number,
  ): SwToken => {
    adv(hashes + quotes);
    const parts: string[] = [];
    const holes: string[] = [];
    let cur = "";
    const holeMark = "\\" + "#".repeat(hashes) + "(";
    const endMark = "\"".repeat(quotes) + "#".repeat(hashes);
    while (i < src.length) {
      if (src.startsWith(endMark, i) &&
          !(quotes === 1 && hashes === 0 && src[i - 1] === "\\")) {
        adv(endMark.length);
        break;
      }
      if (src.startsWith(holeMark, i)) {
        parts.push(cur); cur = "";
        adv(holeMark.length);
        let depth = 1;
        let hole = "";
        while (i < src.length && depth > 0) {
          const c = src[i];
          if (c === "\"") {
            // nested string inside hole: copy verbatim
            hole += c; adv(1);
            while (i < src.length && src[i] !== "\"") {
              if (src[i] === "\\") { hole += src.slice(i, i + 2); adv(2); }
              else { hole += src[i]; adv(1); }
            }
            if (i < src.length) { hole += "\""; adv(1); }
            continue;
          }
          if (c === "(") depth++;
          if (c === ")") {
            depth--;
            if (depth === 0) { adv(1); break; }
          }
          hole += c; adv(1);
        }
        holes.push(hole);
        continue;
      }
      const c = src[i];
      if (c === "\n" && quotes === 1) {
        diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated string literal" });
        break;
      }
      if (c === "\\" && hashes === 0) {
        const esc = src[i + 1] ?? "";
        const map: Record<string, string> = {
          n: "\n", t: "\t", r: "\r", "\\": "\\", "\"": "\"",
          "'": "'", "0": "\0",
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
    // comments (block comments nest in Swift)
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
    // raw / normal / multiline strings
    {
      let hashes = 0;
      while (src[i + hashes] === "#") hashes++;
      if (src[i + hashes] === "\"") {
        const quotes = src.startsWith("\"\"\"", i + hashes) ? 3 : 1;
        tokens.push(readString(hashes, quotes, startLine, startCol));
        if (tokens.length > SW_MAX_TOKENS) break;
        continue;
      }
    }
    // $0 / $name closure & projected-value identifiers
    if (c === "$" && /[A-Za-z0-9_]/.test(src[i + 1] ?? "")) {
      let j = i + 1;
      while (j < src.length && isIdChar(src[j])) j++;
      tokens.push({ type: "id", value: src.slice(i, j),
        line: startLine, col: startCol });
      adv(j - i);
      continue;
    }
    // `backtick` identifiers
    if (c === "`") {
      const end = src.indexOf("`", i + 1);
      if (end > i) {
        tokens.push({ type: "id", value: src.slice(i + 1, end),
          line: startLine, col: startCol });
        adv(end - i + 1);
        continue;
      }
    }
    if (isIdStart(c)) {
      let j = i;
      while (j < src.length && isIdChar(src[j])) j++;
      tokens.push({ type: "id", value: src.slice(i, j),
        line: startLine, col: startCol });
      adv(j - i);
      continue;
    }
    if (/[0-9]/.test(c)) {
      const m = src.slice(i).match(
        /^(?:0[xX][0-9a-fA-F_]+(?:\.[0-9a-fA-F_]+)?(?:[pP][+-]?[0-9_]+)?|0[bB][01_]+|0[oO][0-7_]+|[0-9][0-9_]*(?:\.[0-9_]+)?(?:[eE][+-]?[0-9_]+)?)/);
      const text = m ? m[0] : c;
      tokens.push({ type: "num", value: text,
        line: startLine, col: startCol });
      adv(text.length);
      continue;
    }
    let matched = "";
    for (const op of SW_OPS) {
      if (src.startsWith(op, i)) { matched = op; break; }
    }
    if (matched) {
      tokens.push({ type: "sym", value: matched,
        line: startLine, col: startCol });
      adv(matched.length);
      continue;
    }
    diagnostics.push({ line: startLine, col: startCol,
      message: `unexpected character ${JSON.stringify(c)}` });
    adv(1);
    if (tokens.length > SW_MAX_TOKENS) break;
  }
  tokens.push({ type: "eof", value: "", line, col: col() });
  return { tokens, diagnostics, comments };
}

/* ============================ AST ============================ */
export interface SwNode {
  kind: string; name?: string; value?: string;
  line: number; col: number; children: SwNode[];
  extra?: Record<string, unknown>;
}
export interface SwParam {
  label: string; name: string; type: string;
  attrs: string[]; line: number;
}
export interface SwUnit {
  filename: string; code: string; lines: string[];
  imports: string[]; types: SwNode[]; functions: SwNode[];
  properties: SwNode[]; topLevel: SwNode;
  diagnostics: SwDiagnostic[]; comments: SwComment[];
  declarations: number; languageHints: string[];
  platforms: string[];
}
function node(
  kind: string, tok: SwToken, children: SwNode[] = [],
  extra?: Record<string, unknown>, name?: string, value?: string,
): SwNode {
  return { kind, line: tok.line, col: tok.col, children,
    ...(extra ? { extra } : {}),
    ...(name !== undefined ? { name } : {}),
    ...(value !== undefined ? { value } : {}) };
}
export function walkSwift(n: SwNode, visit: (n: SwNode) => void): void {
  visit(n);
  for (const c of n.children) walkSwift(c, visit);
}

/* ============================ parser ============================ */
const SW_MODIFIERS = new Set([
  "public", "private", "fileprivate", "internal", "open", "final",
  "static", "class", "override", "required", "convenience", "lazy",
  "weak", "unowned", "mutating", "nonmutating", "optional",
  "indirect", "isolated", "nonisolated", "sending", "borrowing",
  "consuming", "async", "throws", "rethrows", "prefix", "postfix",
  "infix", "distributed", "package",
]);
const SW_TYPE_KEYWORDS = new Set([
  "class", "struct", "enum", "protocol", "extension", "actor",
]);
const SW_ACCESS = new Set([
  "public", "private", "fileprivate", "internal", "open", "package",
]);

interface SwAttr { name: string; args: SwNode[]; line: number }

class SwParser {
  pos = 0;
  diagnostics: SwDiagnostic[] = [];
  hints = new Set<string>();
  imports: string[] = [];
  types: SwNode[] = [];
  functions: SwNode[] = [];
  properties: SwNode[] = [];
  declarations = 0;
  readonly toks: SwToken[];
  readonly filename: string;
  constructor(toks: SwToken[], filename: string) {
    this.toks = toks;
    this.filename = filename;
  }
  peek(k = 0): SwToken {
    return this.toks[Math.min(this.pos + k, this.toks.length - 1)];
  }
  next(): SwToken { return this.toks[this.pos++]; }
  at(value: string): boolean { return this.peek().value === value; }
  atEof(): boolean { return this.peek().type === "eof"; }
  eat(value: string): boolean {
    if (this.at(value)) { this.pos++; return true; }
    return false;
  }
  expect(value: string): boolean {
    if (this.eat(value)) return true;
    const t = this.peek();
    this.diagnostics.push({ line: t.line, col: t.col,
      message: `parser recovery: expected '${value}', found '${t.value || "EOF"}'` });
    return false;
  }
  /** Skip a balanced <...> generic argument/parameter list. */
  skipAngles(): string {
    if (!this.at("<")) return "";
    let depth = 0;
    const parts: string[] = [];
    while (!this.atEof()) {
      const t = this.next();
      if (t.value === "<") depth++;
      if (t.value === ">") { depth--; if (depth === 0) break; }
      if (t.value === ">>") {
        depth -= 2; if (depth <= 0) break;
      }
      parts.push(t.value);
      if (parts.length > 400) break;
    }
    if (parts.includes("each") || parts.includes("repeat")) {
      this.hints.add("parameter packs (Swift 5.9)");
    }
    return parts.join(" ");
  }
  /** Capture type text until a delimiter at nesting depth 0. */
  captureType(stops: string[]): string {
    const parts: string[] = [];
    let depth = 0;
    while (!this.atEof()) {
      const t = this.peek();
      if (depth === 0 && stops.includes(t.value)) break;
      if (depth === 0 && t.value === "where") break;
      if (depth === 0 && t.value === "}") break;
      // A type never continues into the next declaration:
      // `let db: Database` then `func find...` on the next line.
      if (depth === 0 && parts.length &&
          ["func", "var", "let", "class", "struct", "enum",
           "protocol", "extension", "actor", "init", "deinit",
           "subscript", "case", "import", "typealias",
           "associatedtype"].includes(t.value) &&
          ![".", ":", "<", ",", "->", "&", "?", "some", "any"]
            .includes(parts[parts.length - 1])) break;
      if (["(", "[", "<"].includes(t.value)) depth++;
      if ([")", "]", ">"].includes(t.value)) {
        if (depth === 0) break;
        depth--;
      }
      if (t.value === ">>") depth = Math.max(0, depth - 2);
      parts.push(this.next().value);
      if (parts.length > 300) break;
    }
    return parts.join(" ").replace(/\s+([?.!,<>\[\]()])/g, "$1")
      .replace(/([<(\[])\s+/g, "$1").trim();
  }
  parseAttributes(): SwAttr[] {
    const attrs: SwAttr[] = [];
    while (this.at("@") && this.peek(1).type === "id") {
      const at = this.next();
      let name = this.next().value;
      while (this.at(".") && this.peek(1).type === "id") {
        this.next();
        name += "." + this.next().value;
      }
      const args: SwNode[] = [];
      const noArgAttrs = new Set([
        "escaping", "autoclosure", "Sendable", "MainActor",
        "discardableResult", "frozen", "resultBuilder",
        "propertyWrapper", "Observable", "preconcurrency",
        "inlinable", "usableFromInline", "retroactive",
      ]);
      if (this.at("(") && !noArgAttrs.has(name)) {
        this.next();
        while (!this.at(")") && !this.atEof()) {
          args.push(this.parseArgument());
          if (!this.eat(",")) break;
        }
        this.expect(")");
      }
      if (name === "preconcurrency") {
        this.hints.add("@preconcurrency (Swift 6 language mode)");
      }
      attrs.push({ name, args, line: at.line });
    }
    return attrs;
  }
  parseModifiers(): string[] {
    const mods: string[] = [];
    for (;;) {
      const t = this.peek();
      if (t.type !== "id" || !SW_MODIFIERS.has(t.value)) break;
      // `class func/var` is a modifier; `class Name` is a decl.
      if (t.value === "class" &&
          !["func", "var"].includes(this.peek(1).value)) break;
      if (t.value === "nonisolated" && this.peek(1).value === "(") {
        mods.push(this.next().value);
        this.next(); // (
        const inner = this.peek().value;
        if (inner === "unsafe") {
          this.hints.add("nonisolated(unsafe) (Swift 6 language mode)");
        }
        while (!this.at(")") && !this.atEof()) this.next();
        this.eat(")");
        continue;
      }
      if (t.value === "sending" || t.value === "isolated") {
        this.hints.add(`${t.value} parameter (Swift 6 language mode)`);
      }
      mods.push(this.next().value);
      // private(set) / fileprivate(set) etc.
      if (SW_ACCESS.has(t.value) && this.at("(")) {
        this.next();
        while (!this.at(")") && !this.atEof()) this.next();
        this.eat(")");
      }
    }
    return mods;
  }

  parseUnit(): { topLevel: SwNode } {
    const start = this.peek();
    const children: SwNode[] = [];
    while (!this.atEof()) {
      const before = this.pos;
      const decl = this.parseTopLevel();
      if (decl) children.push(decl);
      if (this.pos === before) {
        const t = this.next();
        this.diagnostics.push({ line: t.line, col: t.col,
          message: `parser recovery: skipped '${t.value}'` });
      }
      this.eat(";");
    }
    return { topLevel: node("unit", start, children) };
  }

  parseTopLevel(): SwNode | null {
    const attrs = this.parseAttributes();
    const mods = this.parseModifiers();
    const t = this.peek();
    if (t.value === "import") return this.parseImport(attrs);
    if (SW_TYPE_KEYWORDS.has(t.value)) {
      return this.parseTypeDecl(attrs, mods, "");
    }
    if (t.value === "func" || t.value === "macro") {
      return this.parseFunc(attrs, mods, "");
    }
    if (t.value === "var" || t.value === "let") {
      return this.parseProperty(attrs, mods, "");
    }
    if (t.value === "typealias" || t.value === "associatedtype") {
      return this.parseTypealias(attrs, mods);
    }
    if (t.value === "operator" || t.value === "precedencegroup") {
      // declaration without a body we model; skip to block end
      const start = this.next();
      while (!this.at("{") && !this.atEof() &&
             this.peek().line === start.line) this.next();
      if (this.at("{")) this.skipBlock();
      this.declarations++;
      return node("operatorDecl", start, [], {}, start.value);
    }
    if (attrs.length || mods.length) {
      // stray attribute/modifier before a statement: keep going
      const stmt = this.parseStatement();
      if (stmt) {
        stmt.extra = { ...(stmt.extra ?? {}),
          attrs: attrs.map((a) => a.name), modifiers: mods };
      }
      return stmt;
    }
    return this.parseStatement();
  }

  parseImport(attrs: SwAttr[]): SwNode {
    const start = this.next(); // import
    // @testable import, import struct Foundation.Data, etc.
    let kind = "";
    if (["struct", "class", "enum", "protocol", "func", "var",
         "typealias"].includes(this.peek().value) &&
        this.peek(1).type === "id") {
      kind = this.next().value;
    }
    let name = "";
    if (this.peek().type === "id") {
      name = this.next().value;
      while (this.at(".") && this.peek(1).type === "id") {
        this.next();
        name += "." + this.next().value;
      }
    }
    if (name) this.imports.push(name.split(".")[0]);
    this.declarations++;
    return node("import", start, [],
      { attrs: attrs.map((a) => a.name), importKind: kind }, name);
  }

  parseTypeDecl(
    attrs: SwAttr[], mods: string[], enclosing: string,
  ): SwNode {
    const start = this.next();
    const kind = start.value;
    let name = "";
    if (this.peek().type === "id") name = this.next().value;
    // extension Array<Int> / extension String: Constraint
    let genericText = "";
    if (this.at("<")) genericText = this.skipAngles();
    let bases: string[] = [];
    if (this.eat(":")) {
      const text = this.captureType(["{"]);
      bases = text.split(",").map((s) => s.trim()).filter(Boolean);
    }
    if (this.at("where")) {
      this.next();
      this.captureType(["{"]);
    }
    const fullName = enclosing ? `${enclosing}.${name}` : name;
    const members: SwNode[] = [];
    const decl = node("typeDecl", start, members, {
      declKind: kind, bases, modifiers: mods,
      attrs: attrs.map((a) => a.name),
      attrArgs: attrs.flatMap((a) => a.args),
      genericText, enclosing,
    }, name);
    this.types.push(decl);
    this.declarations++;
    if (this.eat("{")) {
      while (!this.at("}") && !this.atEof()) {
        const before = this.pos;
        const member = this.parseMember(fullName, kind);
        if (member) members.push(member);
        if (this.pos === before) {
          const bad = this.next();
          this.diagnostics.push({ line: bad.line, col: bad.col,
            message: `parser recovery: skipped '${bad.value}' in ${kind} ${name}` });
        }
        this.eat(";");
      }
      this.expect("}");
    }
    return decl;
  }

  parseMember(enclosing: string, enclosingKind: string): SwNode | null {
    const attrs = this.parseAttributes();
    const mods = this.parseModifiers();
    const t = this.peek();
    if (SW_TYPE_KEYWORDS.has(t.value)) {
      return this.parseTypeDecl(attrs, mods, enclosing);
    }
    if (t.value === "func" || t.value === "macro") {
      return this.parseFunc(attrs, mods, enclosing);
    }
    if (t.value === "init" || t.value === "deinit" ||
        t.value === "subscript") {
      return this.parseFunc(attrs, mods, enclosing, t.value);
    }
    if (t.value === "var" || t.value === "let") {
      return this.parseProperty(attrs, mods, enclosing);
    }
    if (t.value === "case" && enclosingKind === "enum") {
      return this.parseEnumCases(attrs, mods);
    }
    if (t.value === "typealias" || t.value === "associatedtype") {
      return this.parseTypealias(attrs, mods);
    }
    if (t.value === "import") return this.parseImport(attrs);
    // macro-generated member placeholder: #macroName(...)
    if (t.value === "#") {
      const expr = this.parseExpression();
      return node("macroMember", t, expr ? [expr] : [],
        { attrs: attrs.map((a) => a.name) });
    }
    return null;
  }

  parseEnumCases(attrs: SwAttr[], mods: string[]): SwNode {
    const start = this.next(); // case
    const cases: SwNode[] = [];
    for (;;) {
      const nameTok = this.peek();
      let name = "";
      if (nameTok.type === "id") name = this.next().value;
      let assoc = "";
      if (this.at("(")) {
        // associated values: capture raw until matching )
        let depth = 0;
        const parts: string[] = [];
        while (!this.atEof()) {
          const tk = this.next();
          if (tk.value === "(") depth++;
          if (tk.value === ")") { depth--; if (depth === 0) break; }
          parts.push(tk.value);
        }
        assoc = parts.join(" ");
      }
      let raw: SwNode | null = null;
      if (this.eat("=")) raw = this.parseExpression();
      cases.push(node("enumCase", nameTok, raw ? [raw] : [],
        { associated: assoc }, name));
      this.declarations++;
      if (!this.eat(",")) break;
      if (this.peek().type !== "id") break;
    }
    return node("enumCases", start, cases,
      { attrs: attrs.map((a) => a.name), modifiers: mods });
  }

  parseTypealias(attrs: SwAttr[], mods: string[]): SwNode {
    const start = this.next();
    let name = "";
    if (this.peek().type === "id") name = this.next().value;
    if (this.at("<")) this.skipAngles();
    let target = "";
    if (this.eat(":")) target = this.captureType(["{", "="]);
    if (this.eat("=")) target = this.captureType([";", "}"]);
    if (this.at("where")) { this.next(); this.captureType(["{", ";"]); }
    this.declarations++;
    return node("typealias", start, [],
      { target, attrs: attrs.map((a) => a.name), modifiers: mods },
      name);
  }

  parseParams(): SwParam[] {
    const params: SwParam[] = [];
    if (!this.eat("(")) return params;
    while (!this.at(")") && !this.atEof()) {
      const attrs = this.parseAttributes().map((a) => a.name);
      const mods = this.parseModifiers();
      const startTok = this.peek();
      // parameter pack: each T / repeat
      if (this.at("each") || this.at("repeat")) {
        this.hints.add("parameter packs (Swift 5.9)");
        this.next();
      }
      let label = "";
      let name = "";
      if (this.peek().type === "id") {
        const first = this.next().value;
        if (this.peek().type === "id" || this.at("_")) {
          label = first;
          name = this.next().value;
        } else {
          name = first;
          label = first;
        }
      } else if (this.at("_")) {
        this.next();
        label = "_";
        if (this.peek().type === "id") name = this.next().value;
      }
      let type = "";
      if (this.eat(":")) {
        const paramAttrs = this.parseAttributes().map((a) => a.name);
        attrs.push(...paramAttrs);
        const typeMods = this.parseModifiers();
        type = this.captureType([",", ")", "="]);
        if (typeMods.length) type = `${typeMods.join(" ")} ${type}`;
      }
      if (this.eat("=")) this.parseExpression();
      if (name || label) {
        params.push({ label, name: name || label, type,
          attrs: [...attrs, ...mods], line: startTok.line });
      }
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return params;
  }

  parseFunc(
    attrs: SwAttr[], mods: string[], enclosing: string,
    forcedKind = "",
  ): SwNode {
    const start = this.next(); // func/macro/init/deinit/subscript
    const declKind = forcedKind || start.value;
    if (declKind === "macro") {
      this.hints.add("macro declaration (Swift 5.9)");
    }
    let name = declKind;
    if (declKind === "func" || declKind === "macro") {
      const t = this.peek();
      if (t.type === "id") name = this.next().value;
      else if (t.type === "sym") name = this.next().value; // operator
    }
    // init? / init!
    if (declKind === "init" && (this.at("?") || this.at("!"))) {
      name += this.next().value;
    }
    let genericText = "";
    if (this.at("<")) genericText = this.skipAngles();
    const params = declKind === "deinit" ? [] : this.parseParams();
    // async / throws / rethrows / throws(ErrorType)
    const effects: string[] = [];
    for (;;) {
      const t = this.peek();
      if (t.value === "async" || t.value === "rethrows") {
        effects.push(this.next().value);
      } else if (t.value === "throws") {
        effects.push(this.next().value);
        if (this.at("(")) {
          this.hints.add("typed throws (Swift 6)");
          let depth = 0;
          while (!this.atEof()) {
            const tk = this.next();
            if (tk.value === "(") depth++;
            if (tk.value === ")") { depth--; if (depth === 0) break; }
          }
        }
      } else break;
    }
    let returnType = "";
    if (this.eat("->")) {
      returnType = this.captureType(["{", ";", "="]);
    }
    if (this.at("where")) {
      this.next();
      this.captureType(["{", ";"]);
    }
    const children: SwNode[] = attrs.flatMap((a) => a.args);
    const decl = node("funcDecl", start, children, {
      declKind, params, returnType, effects, genericText,
      modifiers: mods, attrs: attrs.map((a) => a.name),
      enclosing,
    }, name);
    this.functions.push(decl);
    this.declarations++;
    if (this.at("{")) {
      children.push(this.parseBlock());
    } else if (this.eat("=")) {
      // macro definition: = #externalMacro(module:type:)
      const def = this.parseExpression();
      if (def) children.push(def);
    }
    return decl;
  }

  parseProperty(
    attrs: SwAttr[], mods: string[], enclosing: string,
  ): SwNode {
    const start = this.next(); // var/let
    const isLet = start.value === "let";
    const bindings: SwNode[] = [];
    for (;;) {
      const nameTok = this.peek();
      let name = "";
      let pattern: SwNode | null = null;
      if (this.at("(")) {
        // tuple destructuring pattern
        pattern = this.parsePrimary();
        name = pattern ? swiftExprText(pattern) : "";
      } else if (nameTok.type === "id" || nameTok.value === "_") {
        name = this.next().value;
      }
      let type = "";
      if (this.eat(":")) {
        this.parseAttributes();
        type = this.captureType(["=", ",", "{", ";", "}"]);
      }
      const children: SwNode[] = pattern ? [pattern] : [];
      let hasInit = false;
      if (this.eat("=")) {
        hasInit = true;
        const init = this.parseExpression();
        if (init) children.push(init);
      }
      // accessor / observer block: { get { } set { } didSet { } }
      // or a computed property body { statements }
      if (this.at("{") && !hasInit) {
        children.push(this.parseAccessorBlock());
      } else if (this.at("{") && hasInit &&
                 ["willSet", "didSet"].includes(this.peek(1).value)) {
        children.push(this.parseAccessorBlock());
      }
      const binding = node("binding", nameTok, children, {
        type, isLet, attrs: attrs.map((a) => a.name),
        modifiers: mods, enclosing,
      }, name);
      bindings.push(binding);
      this.properties.push(binding);
      this.declarations++;
      if (!this.eat(",")) break;
      if (this.peek().type !== "id" && !this.at("(")) break;
    }
    return node("propertyDecl", start, bindings, {
      isLet, attrs: attrs.map((a) => a.name),
      modifiers: mods, enclosing,
    });
  }

  parseAccessorBlock(): SwNode {
    const start = this.next(); // {
    const children: SwNode[] = [];
    while (!this.at("}") && !this.atEof()) {
      const before = this.pos;
      const t = this.peek();
      if (["get", "set", "willSet", "didSet", "_read", "_modify"]
          .includes(t.value) &&
          (this.peek(1).value === "{" ||
           this.peek(1).value === "(")) {
        const accTok = this.next();
        if (this.at("(")) this.parseParams();
        // async/throws on getter
        while (["async", "throws"].includes(this.peek().value)) {
          this.next();
        }
        const body = this.at("{") ? this.parseBlock() : null;
        children.push(node("accessor", accTok,
          body ? [body] : [], {}, accTok.value));
      } else {
        const stmt = this.parseStatement();
        if (stmt) children.push(stmt);
      }
      if (this.pos === before) this.next();
      this.eat(";");
    }
    this.expect("}");
    return node("accessorBlock", start, children);
  }

  skipBlock(): void {
    if (!this.at("{")) return;
    let depth = 0;
    while (!this.atEof()) {
      const t = this.next();
      if (t.value === "{") depth++;
      if (t.value === "}") { depth--; if (depth === 0) break; }
    }
  }

  parseBlock(): SwNode {
    const start = this.next(); // {
    const children: SwNode[] = [];
    while (!this.at("}") && !this.atEof()) {
      const before = this.pos;
      const stmt = this.parseStatement();
      if (stmt) children.push(stmt);
      if (this.pos === before) {
        const bad = this.next();
        this.diagnostics.push({ line: bad.line, col: bad.col,
          message: `parser recovery: skipped '${bad.value}'` });
      }
      this.eat(";");
    }
    this.expect("}");
    return node("block", start, children);
  }

  parseStatement(): SwNode | null {
    const t = this.peek();
    // local declarations inside bodies
    if (t.value === "@" || SW_MODIFIERS.has(t.value)) {
      const save = this.pos;
      const attrs = this.parseAttributes();
      const mods = this.parseModifiers();
      const kw = this.peek().value;
      if (SW_TYPE_KEYWORDS.has(kw)) {
        return this.parseTypeDecl(attrs, mods, "");
      }
      if (kw === "func" || kw === "macro") {
        return this.parseFunc(attrs, mods, "");
      }
      if (kw === "var" || kw === "let") {
        return this.parseProperty(attrs, mods, "");
      }
      if (kw === "import") return this.parseImport(attrs);
      this.pos = save;
    }
    switch (t.value) {
      case "if": return this.parseIf();
      case "guard": return this.parseGuard();
      case "for": return this.parseFor();
      case "while": return this.parseWhile();
      case "repeat": {
        const start = this.next();
        const body = this.at("{") ? this.parseBlock() : null;
        const children: SwNode[] = body ? [body] : [];
        if (this.eat("while")) {
          const cond = this.parseExpression();
          if (cond) children.push(cond);
        }
        return node("repeatWhile", start, children);
      }
      case "switch": return this.parseSwitch();
      case "do": return this.parseDo();
      case "defer": {
        const start = this.next();
        const body = this.at("{") ? this.parseBlock() : null;
        return node("defer", start, body ? [body] : []);
      }
      case "return": case "throw": {
        const start = this.next();
        const children: SwNode[] = [];
        // return value only when on the same line (Swift rule of
        // thumb for our tolerant parser)
        if (!this.at("}") && !this.at(";") && !this.atEof() &&
            this.peek().line === start.line) {
          const expr = this.parseExpression();
          if (expr) children.push(expr);
        }
        return node(t.value, start, children);
      }
      case "break": case "continue": case "fallthrough": {
        const start = this.next();
        let label = "";
        if (this.peek().type === "id" &&
            this.peek().line === start.line) {
          label = this.next().value;
        }
        return node(t.value, start, [], {}, label);
      }
      case "var": case "let":
        return this.parseProperty([], [], "");
      case "func": case "macro":
        return this.parseFunc([], [], "");
      case "import":
        return this.parseImport([]);
      default: {
        if (SW_TYPE_KEYWORDS.has(t.value)) {
          return this.parseTypeDecl([], [], "");
        }
        // labeled statement: label: for/while/switch/do/if
        if (t.type === "id" && this.peek(1).value === ":" &&
            ["for", "while", "switch", "do", "if", "repeat"]
              .includes(this.peek(2).value)) {
          const labelTok = this.next();
          this.next(); // :
          const inner = this.parseStatement();
          return node("labeled", labelTok, inner ? [inner] : [],
            {}, labelTok.value);
        }
        const expr = this.parseExpression();
        if (!expr) return null;
        return node("exprStmt", expr as unknown as SwToken,
          [expr]);
      }
    }
  }

  /** Condition list: let/guard bindings, #available, expressions. */
  parseConditions(): SwNode[] {
    const conds: SwNode[] = [];
    for (;;) {
      const t = this.peek();
      if ((t.value === "let" || t.value === "var") &&
          this.peek(1).type === "id") {
        const start = this.next();
        const nameTok = this.next();
        let init: SwNode | null = null;
        if (this.eat("=")) init = this.parseExpression(true);
        conds.push(node("binding", start, init ? [init] : [],
          { type: "", isLet: t.value === "let", conditional: true },
          nameTok.value));
      } else if (t.value === "case") {
        const start = this.next();
        const pattern = this.parseExpression(true);
        let scrutinee: SwNode | null = null;
        if (this.eat("=")) scrutinee = this.parseExpression(true);
        conds.push(node("caseCondition", start,
          [pattern, scrutinee].filter(Boolean) as SwNode[]));
      } else {
        const expr = this.parseExpression(true);
        if (expr) conds.push(expr);
        else break;
      }
      if (!this.eat(",")) break;
      if (this.at("{")) break;
    }
    return conds;
  }

  parseIf(): SwNode {
    const start = this.next();
    const conds = this.parseConditions();
    const then = this.at("{") ? this.parseBlock() : null;
    const children: SwNode[] = [...conds];
    if (then) children.push(then);
    if (this.eat("else")) {
      if (this.at("if")) children.push(this.parseIf());
      else if (this.at("{")) children.push(this.parseBlock());
    }
    return node("if", start, children);
  }

  parseGuard(): SwNode {
    const start = this.next();
    const conds = this.parseConditions();
    const children: SwNode[] = [...conds];
    if (this.eat("else") && this.at("{")) {
      children.push(this.parseBlock());
    }
    return node("guard", start, children);
  }

  parseFor(): SwNode {
    const start = this.next();
    if (this.at("case")) this.next();
    if (this.at("try")) this.next();
    if (this.at("await")) this.next();
    // pattern: name / (a, b) / _ 
    let pattern = "";
    if (this.at("(")) {
      const p = this.parsePrimary();
      pattern = p ? swiftExprText(p) : "";
    } else if (this.peek().type === "id" || this.at("_")) {
      pattern = this.next().value;
    }
    const children: SwNode[] = [];
    if (this.eat("in")) {
      const seq = this.parseExpression(true);
      if (seq) children.push(seq);
    }
    if (this.eat("where")) {
      const cond = this.parseExpression(true);
      if (cond) children.push(cond);
    }
    if (this.at("{")) children.push(this.parseBlock());
    return node("for", start, children, { pattern });
  }

  parseWhile(): SwNode {
    const start = this.next();
    const conds = this.parseConditions();
    const children: SwNode[] = [...conds];
    if (this.at("{")) children.push(this.parseBlock());
    return node("while", start, children);
  }

  parseSwitch(): SwNode {
    const start = this.next();
    const scrutinee = this.parseExpression(true);
    const children: SwNode[] = scrutinee ? [scrutinee] : [];
    if (this.eat("{")) {
      while (!this.at("}") && !this.atEof()) {
        const before = this.pos;
        if (this.at("case") || this.at("default")) {
          const caseTok = this.next();
          const patterns: SwNode[] = [];
          if (caseTok.value === "case") {
            for (;;) {
              if (this.at("let") || this.at("var")) this.next();
              const p = this.parseExpression(true);
              if (p) patterns.push(p);
              if (!this.eat(",")) break;
              if (this.at(":")) break;
            }
            if (this.eat("where")) {
              const cond = this.parseExpression(true);
              if (cond) patterns.push(cond);
            }
          }
          this.expect(":");
          const body: SwNode[] = [];
          while (!this.at("case") && !this.at("default") &&
                 !this.at("}") && !this.atEof()) {
            const b2 = this.pos;
            const stmt = this.parseStatement();
            if (stmt) body.push(stmt);
            if (this.pos === b2) this.next();
            this.eat(";");
          }
          children.push(node("switchCase", caseTok,
            [...patterns, node("block", caseTok, body)],
            { isDefault: caseTok.value === "default" }));
        } else {
          const stmt = this.parseStatement();
          if (stmt) children.push(stmt);
        }
        if (this.pos === before) this.next();
      }
      this.expect("}");
    }
    return node("switch", start, children);
  }

  parseDo(): SwNode {
    const start = this.next();
    // do throws(E) { } — Swift 6 typed throws on do
    if (this.at("throws")) {
      this.next();
      this.hints.add("typed throws (Swift 6)");
      if (this.at("(")) {
        let depth = 0;
        while (!this.atEof()) {
          const tk = this.next();
          if (tk.value === "(") depth++;
          if (tk.value === ")") { depth--; if (depth === 0) break; }
        }
      }
    }
    const children: SwNode[] = [];
    if (this.at("{")) children.push(this.parseBlock());
    while (this.at("catch")) {
      const catchTok = this.next();
      const patterns: SwNode[] = [];
      if (!this.at("{")) {
        if (this.at("let") || this.at("var")) this.next();
        const p = this.parseExpression(true);
        if (p) patterns.push(p);
        if (this.eat("where")) {
          const cond = this.parseExpression(true);
          if (cond) patterns.push(cond);
        }
      }
      const body = this.at("{") ? this.parseBlock() : null;
      children.push(node("catch", catchTok,
        [...patterns, ...(body ? [body] : [])]));
    }
    return node("do", start, children);
  }

  /* ---------------- expressions (Pratt) ---------------- */
  parseArgument(): SwNode {
    const start = this.peek();
    // pattern binding in enum-case patterns: .user(let id)
    if ((start.value === "let" || start.value === "var") &&
        this.peek(1).type === "id") {
      this.next();
      const nameTok = this.next();
      return node("arg", start,
        [node("binding", start, [],
          { type: "", isLet: start.value === "let",
            conditional: true }, nameTok.value)],
        { label: "" });
    }
    let label = "";
    if (start.type === "id" && this.peek(1).value === ":") {
      label = this.next().value;
      this.next(); // :
    }
    const expr = this.parseExpression() ??
      node("literal", start, [], { literalKind: "nil" }, "", "nil");
    return node("arg", start, [expr], { label });
  }

  parseExpression(noTrailingClosure = false): SwNode | null {
    return this.parseAssign(noTrailingClosure);
  }

  parseAssign(noTrailingClosure: boolean): SwNode | null {
    const left = this.parseTernary(noTrailingClosure);
    if (!left) return null;
    const t = this.peek();
    if (["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
         "<<=", ">>=", "&+=", "&-=", "&*="].includes(t.value)) {
      const op = this.next();
      const right = this.parseAssign(noTrailingClosure);
      return node("assign", op,
        [left, ...(right ? [right] : [])], { op: op.value });
    }
    return left;
  }

  parseTernary(noTrailingClosure: boolean): SwNode | null {
    const cond = this.parseBinary(0, noTrailingClosure);
    if (!cond) return null;
    if (this.at("?") && this.peek(1).value !== "." &&
        this.peek(1).line === this.peek().line) {
      // Distinguish ternary from optional chaining remnants:
      // `a ? b : c` — require a ':' later on the same nesting.
      const save = this.pos;
      const q = this.next();
      const then = this.parseExpression(true);
      if (then && this.eat(":")) {
        const els = this.parseTernary(noTrailingClosure);
        return node("ternary", q,
          [cond, then, ...(els ? [els] : [])]);
      }
      this.pos = save;
    }
    return cond;
  }

  parseBinary(minPrec: number, noTrailingClosure: boolean): SwNode | null {
    let left = this.parseUnary(noTrailingClosure);
    if (!left) return null;
    const prec: Record<string, number> = {
      "??": 1, "||": 2, "&&": 3,
      "==": 4, "!=": 4, "===": 4, "!==": 4, "<": 4, ">": 4,
      "<=": 4, ">=": 4, "~=": 4, "is": 4, "as": 4,
      "..<": 5, "...": 5,
      "+": 6, "-": 6, "|": 6, "^": 6, "&+": 6, "&-": 6,
      "*": 7, "/": 7, "%": 7, "&": 7, "&*": 7,
      "<<": 8, ">>": 8,
    };
    for (;;) {
      const t = this.peek();
      let op = t.value;
      if (op === "as" && (this.peek(1).value === "?" ||
                          this.peek(1).value === "!")) {
        op = "as" + this.peek(1).value;
      }
      const p = prec[op];
      if (p === undefined || p < minPrec) break;
      // `a < b` vs generic: handled in postfix for capitalized
      // names; here `<` after a value is comparison.
      const opTok = this.next();
      if (op.startsWith("as") && op.length > 2) this.next();
      let right: SwNode | null;
      if (op === "is" || op.startsWith("as")) {
        const typeText = this.captureType(
          [",", ")", "]", "}", "{", ":", ";"]);
        right = node("typeRef", opTok, [], {}, typeText);
      } else {
        right = this.parseBinary(p + 1, noTrailingClosure);
      }
      if (!right) break;
      left = node("binary", opTok, [left, right], { op });
    }
    return left;
  }

  parseUnary(noTrailingClosure: boolean): SwNode | null {
    const t = this.peek();
    if (["!", "-", "+", "~", "&"].includes(t.value)) {
      const op = this.next();
      const inner = this.parseUnary(noTrailingClosure);
      if (!inner) return null;
      return node("unary", op, [inner], { op: op.value });
    }
    if (t.value === "try" || t.value === "await") {
      const op = this.next();
      let suffix = "";
      if (op.value === "try" &&
          (this.at("?") || this.at("!"))) {
        suffix = this.next().value;
      }
      const inner = this.parseUnary(noTrailingClosure);
      if (!inner) return null;
      return node(op.value, op, [inner], { suffix });
    }
    if (t.value === "repeat" || t.value === "each") {
      this.hints.add("parameter packs (Swift 5.9)");
      const op = this.next();
      const inner = this.parseUnary(noTrailingClosure);
      return inner
        ? node("unary", op, [inner], { op: op.value }) : null;
    }
    return this.parsePostfix(noTrailingClosure);
  }

  parsePostfix(noTrailingClosure: boolean): SwNode | null {
    let expr = this.parsePrimary();
    if (!expr) return null;
    for (;;) {
      const t = this.peek();
      if ((t.value === "." || t.value === "?.") &&
          this.peek(1).type === "id") {
        const dot = this.next();
        const member = this.next();
        expr = node("member", dot, [expr],
          { optional: dot.value === "?." }, member.value);
        continue;
      }
      if (t.value === "." && this.peek(1).type === "num") {
        const dot = this.next();
        const member = this.next();
        expr = node("member", dot, [expr], {}, member.value);
        continue;
      }
      // generic arguments after a capitalized type name: Foo<Int>()
      if (t.value === "<" && expr.kind === "name" &&
          /^[A-Z]/.test(expr.name ?? "")) {
        const save = this.pos;
        const text = this.skipAngles();
        if (this.at("(") || this.at(".") || this.at("{")) {
          expr = node("generic", t, [expr], { genericText: text },
            expr.name);
          continue;
        }
        this.pos = save;
      }
      if (t.value === "(") {
        const open = this.next();
        const args: SwNode[] = [];
        while (!this.at(")") && !this.atEof()) {
          args.push(this.parseArgument());
          if (!this.eat(",")) break;
        }
        this.expect(")");
        expr = node("call", open, [expr, ...args]);
        // trailing closures after a call: foo() { } label: { }
        if (!noTrailingClosure) {
          expr = this.maybeTrailingClosures(expr);
        }
        continue;
      }
      if (t.value === "[") {
        const open = this.next();
        const args: SwNode[] = [];
        while (!this.at("]") && !this.atEof()) {
          const arg = this.parseExpression();
          if (arg) args.push(arg);
          if (!this.eat(",")) break;
        }
        this.expect("]");
        expr = node("index", open, [expr, ...args]);
        continue;
      }
      if (t.value === "!" && this.peek(1).value !== "=") {
        const bang = this.next();
        expr = node("forceUnwrap", bang, [expr]);
        continue;
      }
      if (t.value === "{" && !noTrailingClosure &&
          (expr.kind === "name" || expr.kind === "member" ||
           expr.kind === "generic")) {
        // trailing closure without parentheses: foo { ... }
        // Only when the brace is on the same line as the callee
        // end or the callee is a known trailing-closure shape.
        const closure = this.parseClosure();
        expr = node("call", t, [expr,
          node("arg", t, [closure], { label: "" })]);
        expr = this.maybeTrailingClosures(expr);
        continue;
      }
      break;
    }
    return expr;
  }

  maybeTrailingClosures(call: SwNode): SwNode {
    let expr = call;
    for (;;) {
      if (this.at("{")) {
        const t = this.peek();
        const closure = this.parseClosure();
        expr.children.push(
          node("arg", t, [closure], { label: "" }));
        continue;
      }
      // labeled trailing closure: onError: { ... }
      if (this.peek().type === "id" &&
          this.peek(1).value === ":" &&
          this.peek(2).value === "{") {
        const labelTok = this.next();
        this.next(); // :
        const closure = this.parseClosure();
        expr.children.push(node("arg", labelTok, [closure],
          { label: labelTok.value }));
        continue;
      }
      break;
    }
    return expr;
  }

  parseClosure(): SwNode {
    const start = this.next(); // {
    const captures: string[] = [];
    const children: SwNode[] = [];
    let params: string[] = [];
    // capture list [weak self, unowned x, y = expr]
    if (this.at("[")) {
      const save = this.pos;
      this.next();
      const caps: string[] = [];
      let ok = true;
      while (!this.at("]") && !this.atEof()) {
        const parts: string[] = [];
        while (!this.at(",") && !this.at("]") && !this.at("=") &&
               !this.atEof()) {
          parts.push(this.next().value);
        }
        if (this.eat("=")) {
          const init = this.parseExpression(true);
          if (init) children.push(init);
        }
        if (parts.length) caps.push(parts.join(" "));
        if (!this.eat(",")) break;
        if (caps.length > 20) { ok = false; break; }
      }
      if (ok && this.eat("]")) captures.push(...caps);
      else { this.pos = save; children.length = 0; }
    }
    // parameters: (a, b) in / a, b in / a in
    {
      const save = this.pos;
      const found: string[] = [];
      let isParams = false;
      if (this.at("(")) {
        // scan to matching ) and check for `in`
        let depth = 0;
        let j = this.pos;
        const inner: string[] = [];
        while (j < this.toks.length) {
          const tk = this.toks[j];
          if (tk.value === "(") depth++;
          if (tk.value === ")") {
            depth--;
            if (depth === 0) break;
          }
          if (depth >= 1 && tk.type === "id") inner.push(tk.value);
          j++;
        }
        if (this.toks[j + 1]?.value === "in" ||
            this.toks[j + 1]?.value === "->") {
          isParams = true;
          found.push(...inner.filter((w) =>
            !["inout", "escaping", "Sendable"].includes(w)));
          this.pos = j + 1;
          if (this.at("->")) {
            this.next();
            this.captureType(["in", "{"]);
          }
          this.eat("in");
        }
      } else if (this.peek().type === "id") {
        // a in / a, b in — look ahead
        let j = this.pos;
        const names: string[] = [];
        while (this.toks[j]?.type === "id") {
          names.push(this.toks[j].value);
          j++;
          if (this.toks[j]?.value === ",") { j++; continue; }
          break;
        }
        if (this.toks[j]?.value === "in" && names.length) {
          isParams = true;
          found.push(...names);
          this.pos = j + 1;
        }
      }
      if (isParams) params = found;
      else this.pos = save;
    }
    const body: SwNode[] = [];
    while (!this.at("}") && !this.atEof()) {
      const before = this.pos;
      const stmt = this.parseStatement();
      if (stmt) body.push(stmt);
      if (this.pos === before) this.next();
      this.eat(";");
    }
    this.expect("}");
    return node("closure", start,
      [...children, node("block", start, body)],
      { captures, params });
  }

  parsePrimary(): SwNode | null {
    const t = this.peek();
    if (t.type === "str") {
      this.next();
      const children: SwNode[] = [];
      for (const hole of t.interp?.holes ?? []) {
        const sub = new SwParser(lexSwift(hole).tokens, this.filename);
        const expr = sub.parseExpression();
        if (expr) {
          // hole line numbers are relative; anchor to string line
          const fix = (n: SwNode) => {
            n.line = t.line;
            n.children.forEach(fix);
          };
          fix(expr);
          children.push(expr);
        }
      }
      return node("literal", t, children, {
        literalKind: "str",
        interpParts: t.interp?.parts ?? [t.decoded ?? ""],
        hasInterp: !!t.interp,
      }, "", t.decoded ?? "");
    }
    if (t.type === "num") {
      this.next();
      return node("literal", t, [], { literalKind: "num" },
        "", t.value);
    }
    if (t.value === "(") {
      const open = this.next();
      const elements: SwNode[] = [];
      while (!this.at(")") && !this.atEof()) {
        elements.push(this.parseArgument());
        if (!this.eat(",")) break;
      }
      this.expect(")");
      if (elements.length === 1 &&
          !(elements[0].extra?.label)) {
        return node("paren", open, elements[0].children);
      }
      return node("tuple", open, elements);
    }
    if (t.value === "[") {
      const open = this.next();
      const elements: SwNode[] = [];
      let isDict = false;
      while (!this.at("]") && !this.atEof()) {
        const first = this.parseExpression();
        if (this.eat(":")) {
          isDict = true;
          const second = this.parseExpression();
          elements.push(node("dictEntry", open,
            [first, second].filter(Boolean) as SwNode[]));
        } else if (first) {
          elements.push(first);
        }
        if (!this.eat(",")) break;
      }
      this.expect("]");
      return node(isDict ? "dict" : "array", open, elements);
    }
    if (t.value === "{") return this.parseClosure();
    if (t.value === "#") {
      // macro invocation #name(args) / #name { } / #available(...)
      const hash = this.next();
      let name = "";
      if (this.peek().type === "id") name = this.next().value;
      this.hints.add("macro invocation syntax (Swift 5.9)");
      const children: SwNode[] = [];
      if (this.at("(")) {
        this.next();
        while (!this.at(")") && !this.atEof()) {
          children.push(this.parseArgument());
          if (!this.eat(",")) break;
        }
        this.expect(")");
      }
      if (this.at("{")) children.push(this.parseClosure());
      return node("macroCall", hash, children, {}, name);
    }
    if (t.value === "@") {
      // attached macro / attribute in expression position
      const attrs = this.parseAttributes();
      const inner = this.parsePrimary();
      if (inner) {
        inner.extra = { ...(inner.extra ?? {}),
          attrs: attrs.map((a) => a.name) };
      }
      return inner;
    }
    if (t.value === "\\") {
      // key path \Type.property / \.property
      const slash = this.next();
      const parts: string[] = [];
      if (this.peek().type === "id") parts.push(this.next().value);
      while (this.at(".") && this.peek(1).type === "id") {
        this.next();
        parts.push(this.next().value);
      }
      return node("keyPath", slash, [], {}, parts.join("."));
    }
    if (t.value === ".") {
      // implicit member .case / .member(args)
      const dot = this.next();
      if (this.peek().type === "id") {
        const member = this.next();
        return node("implicitMember", dot, [], {}, member.value);
      }
      return null;
    }
    if (t.type === "id") {
      this.next();
      if (["true", "false"].includes(t.value)) {
        return node("literal", t, [], { literalKind: "bool" },
          "", t.value);
      }
      if (t.value === "nil") {
        return node("literal", t, [], { literalKind: "nil" },
          "", "nil");
      }
      return node("name", t, [], {}, t.value);
    }
    return null;
  }
}

export function parseSwift(code: string, filename = "input.swift"): SwUnit {
  const lexed = lexSwift(code);
  const parser = new SwParser(lexed.tokens, filename);
  const { topLevel } = parser.parseUnit();
  if (/~Copyable|~Escapable/.test(code)) {
    parser.hints.add("~Copyable/~Escapable (Swift 5.9)");
  }
  if (/@Observable\b/.test(code)) {
    parser.hints.add("@Observable macro (Swift 5.9)");
  }
  const platforms: string[] = [];
  const imports = parser.imports;
  if (imports.some((m) => ["UIKit", "SwiftUI"].includes(m)) ||
      /\bUIViewController\b|\bUIApplication\b/.test(code)) {
    platforms.push("iOS");
  }
  if (imports.includes("AppKit") ||
      /\bNSApplication\b|\bNSWindow\b/.test(code)) {
    platforms.push("macOS");
  }
  if (imports.includes("SwiftUI") && !platforms.length) {
    platforms.push("iOS/macOS (SwiftUI)");
  }
  return {
    filename, code, lines: code.split("\n"),
    imports, types: parser.types, functions: parser.functions,
    properties: parser.properties, topLevel,
    diagnostics: [...lexed.diagnostics, ...parser.diagnostics],
    comments: lexed.comments,
    declarations: parser.declarations,
    languageHints: [...parser.hints],
    platforms,
  };
}
export function isSwiftSourceFile(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return base.endsWith(".swift") && base !== "package.swift";
}
export function detectSwiftFrameworks(
  units: SwUnit[], deps: string[] = [],
): string[] {
  const text = units.map((u) =>
    u.imports.join("\n") + "\n" + u.code.slice(0, 200000)).join("\n");
  const depText = deps.join("\n");
  const found: string[] = [];
  const has = (re: RegExp) => re.test(text) || re.test(depText);
  if (has(/\bSwiftUI\b/)) found.push("SwiftUI");
  if (has(/\bUIKit\b/)) found.push("UIKit");
  if (has(/\bAppKit\b/)) found.push("AppKit");
  if (has(/\bWebKit\b|WKWebView/)) found.push("WKWebView");
  if (has(/\bCryptoKit\b/)) found.push("CryptoKit");
  if (has(/\bCommonCrypto\b|CCCrypt|CC_MD5/)) found.push("CommonCrypto");
  if (has(/\bLocalAuthentication\b|LAContext/)) {
    found.push("LocalAuthentication");
  }
  if (has(/\bGRDB\b/)) found.push("GRDB");
  if (has(/\bFMDB\b|FMDatabase/)) found.push("FMDB");
  if (has(/\bSQLite3?\b|sqlite3_/)) found.push("SQLite");
  if (has(/\bAlamofire\b/)) found.push("Alamofire");
  if (has(/\bURLSession\b/)) found.push("URLSession");
  if (has(/\bCombine\b/)) found.push("Combine");
  return found;
}
export function swiftExprText(n: SwNode | undefined): string {
  if (!n) return "";
  switch (n.kind) {
    case "literal":
      return n.extra?.literalKind === "str"
        ? JSON.stringify(n.value ?? "") : (n.value ?? "");
    case "name": return n.name ?? "";
    case "implicitMember": return `.${n.name ?? ""}`;
    case "member":
      return `${swiftExprText(n.children[0])}${n.extra?.optional ? "?." : "."}${n.name}`;
    case "generic": return swiftExprText(n.children[0]);
    case "call":
      return `${swiftExprText(n.children[0])}(${n.children.slice(1)
        .map((a) => `${a.extra?.label ? `${a.extra.label}: ` : ""}${swiftExprText(a.children[0])}`)
        .join(", ")})`;
    case "arg": return swiftExprText(n.children[0]);
    case "binary": case "assign":
      return `${swiftExprText(n.children[0])} ${String(n.extra?.op ?? "")} ${swiftExprText(n.children[1])}`;
    case "index":
      return `${swiftExprText(n.children[0])}[${n.children.slice(1).map(swiftExprText).join(", ")}]`;
    case "forceUnwrap": return `${swiftExprText(n.children[0])}!`;
    case "unary": return `${String(n.extra?.op ?? "")}${swiftExprText(n.children[0])}`;
    case "try": return `try${String(n.extra?.suffix ?? "")} ${swiftExprText(n.children[0])}`;
    case "await": return `await ${swiftExprText(n.children[0])}`;
    case "paren": return `(${swiftExprText(n.children[0])})`;
    case "tuple":
      return `(${n.children.map(swiftExprText).join(", ")})`;
    case "array":
      return `[${n.children.map(swiftExprText).join(", ")}]`;
    case "dict":
      return `[${n.children.map((e) =>
        `${swiftExprText(e.children[0])}: ${swiftExprText(e.children[1])}`).join(", ")}]`;
    case "closure": return "{ closure }";
    case "macroCall": return `#${n.name ?? ""}(...)`;
    case "keyPath": return `\\${n.name ?? ""}`;
    case "typeRef": return n.name ?? "";
    case "ternary":
      return `${swiftExprText(n.children[0])} ? ${swiftExprText(n.children[1])} : ${swiftExprText(n.children[2])}`;
    default:
      return n.name ?? n.kind;
  }
}

/* ============================ rules ============================ */
export interface SwiftRuleMeta {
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
const MV_RESILIENCE = "OWASP MASVS-RESILIENCE";
const MV_PRIVACY = "OWASP MASVS-PRIVACY";

type SwRuleRow = [string, string, Severity, string, string,
  string, string, string, string];
const SWIFT_RULE_ROWS: SwRuleRow[] = [
  ["SRC-001", "core", "CRITICAL", "CWE-798", MV_STORAGE,
    "Hardcoded secret in Swift source (value redacted)",
    "Swift source-এ hardcoded secret (মান লুকানো)",
    "Load secrets from Keychain/remote config at runtime; rotate the exposed value.",
    "Secret runtime-এ Keychain/remote config থেকে load করুন; প্রকাশিত মান rotate করুন।"],
  ["SRC-002", "core", "CRITICAL", "CWE-798", MV_STORAGE,
    "Private key / cloud credential material in Swift source (redacted)",
    "Swift source-এ private key / cloud credential (লুকানো)",
    "Remove key material from source, rotate it, and store keys in Keychain/Secure Enclave.",
    "Source থেকে key সরান, rotate করুন, Keychain/Secure Enclave-এ রাখুন।"],
  ["SRC-013", "crypto", "MEDIUM", "CWE-327", MV_CRYPTO,
    "MD5/SHA1 hash usage (CC_MD5/CC_SHA1/Insecure.MD5/Insecure.SHA1)",
    "MD5/SHA1 hash ব্যবহার (CC_MD5/CC_SHA1/Insecure.MD5/Insecure.SHA1)",
    "Use SHA-256+ (CryptoKit SHA256) for integrity and a KDF (PBKDF2/scrypt) for passwords.",
    "Integrity-তে SHA-256+ (CryptoKit SHA256), password-এ KDF (PBKDF2/scrypt) ব্যবহার করুন।"],
  ["SRC-034", "network", "HIGH", "CWE-295", MV_NETWORK,
    "TLS certificate validation disabled / any-certificate trust accepted",
    "TLS certificate validation বন্ধ / যেকোনো certificate গ্রহণ",
    "Keep system TLS validation; pin or trust the private CA instead of accepting every certificate.",
    "System TLS validation রাখুন; সব গ্রহণ না করে pin/private CA trust করুন।"],
  ["SRC-120", "network", "MEDIUM", "CWE-295", MV_NETWORK,
    "Custom TLS challenge handling (didReceive challenge / SecTrustEvaluate) — manual review",
    "Custom TLS challenge handling (didReceive challenge / SecTrustEvaluate) — হাতে যাচাই করুন",
    "Evaluate the server trust with SecTrustEvaluateWithError and only proceed on success; consider pinning.",
    "SecTrustEvaluateWithError দিয়ে যাচাই করে সফল হলেই এগোন; pinning বিবেচনা করুন।"],
  ["SRC-121", "webview", "HIGH", "CWE-79", MV_PLATFORM,
    "WKWebView evaluateJavaScript with interpolated/tainted script",
    "Interpolated/tainted script দিয়ে WKWebView evaluateJavaScript",
    "Pass data via WKScriptMessageHandler/callAsyncJavaScript arguments, never string interpolation.",
    "Data WKScriptMessageHandler/callAsyncJavaScript argument দিয়ে পাঠান, interpolation নয়।"],
  ["SRC-122", "core", "HIGH", "CWE-502", MV_CODE,
    "NSKeyedUnarchiver without secure coding (unarchiveObject / requiringSecureCoding off)",
    "Secure coding ছাড়া NSKeyedUnarchiver (unarchiveObject / requiringSecureCoding বন্ধ)",
    "Use unarchivedObject(ofClass:from:) with NSSecureCoding classes and requiringSecureCoding = true.",
    "NSSecureCoding classসহ unarchivedObject(ofClass:from:) ও requiringSecureCoding = true ব্যবহার করুন।"],
  ["SRC-123", "crypto", "MEDIUM", "CWE-338", MV_CRYPTO,
    "Weak hash/random for a security value (CC_MD5/CC_SHA1/arc4random token)",
    "Security মানে দুর্বল hash/random (CC_MD5/CC_SHA1/arc4random token)",
    "Use SecRandomCopyBytes/SystemRandomNumberGenerator for tokens and SHA-256+ for hashing.",
    "Token-এ SecRandomCopyBytes/SystemRandomNumberGenerator, hash-এ SHA-256+ ব্যবহার করুন।"],
  ["SRC-124", "ios-config", "HIGH", "CWE-319", MV_NETWORK,
    "App Transport Security disabled (NSAllowsArbitraryLoads)",
    "App Transport Security বন্ধ (NSAllowsArbitraryLoads)",
    "Remove NSAllowsArbitraryLoads; add narrow NSExceptionDomains only where a legacy server requires it.",
    "NSAllowsArbitraryLoads সরান; দরকার হলে শুধু নির্দিষ্ট NSExceptionDomains রাখুন।"],
  ["SW-101", "core", "HIGH", "CWE-89", MV_CODE,
    "SQL injection: interpolated/tainted SQL passed to SQLite/GRDB/FMDB execution",
    "SQL injection: interpolated/tainted SQL SQLite/GRDB/FMDB execution-এ গেছে",
    "Use bound parameters (sqlite3_bind_*, GRDB arguments, FMDB values) for every value.",
    "প্রতিটা মানের জন্য bound parameter (sqlite3_bind_*, GRDB arguments, FMDB values) ব্যবহার করুন।"],
  ["SW-102", "core", "HIGH", "CWE-78", MV_CODE,
    "Command injection: tainted value reaches Process launchPath/arguments (macOS)",
    "Command injection: tainted মান Process launchPath/arguments-এ পৌঁছেছে (macOS)",
    "Launch a fixed executable and allowlist-validate every argument; never build a shell string.",
    "Fixed executable চালান, প্রতিটা argument allowlist যাচাই করুন; shell string বানাবেন না।"],
  ["SW-103", "core", "HIGH", "CWE-22", MV_PLATFORM,
    "Path traversal: tainted value used as a file path without canonical prefix check",
    "Path traversal: canonical prefix check ছাড়া tainted মান file path হিসেবে ব্যবহৃত",
    "Canonicalize the path (standardizedFileURL) and verify it stays under the intended directory.",
    "Path canonicalize (standardizedFileURL) করে নির্দিষ্ট directory-র ভিতরে আছে কিনা যাচাই করুন।"],
  ["SW-104", "core", "MEDIUM", "CWE-601", MV_PLATFORM,
    "URL injection / open redirect: tainted URL opened via openURL/UIApplication.open",
    "URL injection / open redirect: tainted URL openURL/UIApplication.open দিয়ে খোলা",
    "Allowlist scheme + host (URLComponents) before opening externally supplied URLs.",
    "বাইরের URL খোলার আগে scheme + host allowlist (URLComponents) যাচাই করুন।"],
  ["SW-105", "network", "MEDIUM", "CWE-918", MV_NETWORK,
    "SSRF-shaped request: tainted URL fetched with URLSession without host allowlist",
    "SSRF-আকৃতির request: host allowlist ছাড়া tainted URL URLSession দিয়ে fetch",
    "Allowlist scheme/host and reject private/link-local destinations before fetching user URLs.",
    "User URL fetch-এর আগে scheme/host allowlist করুন, private/link-local গন্তব্য বাতিল করুন।"],
  ["SW-106", "network", "MEDIUM", "CWE-319", MV_NETWORK,
    "Cleartext HTTP URL literal in network code",
    "Network code-এ cleartext HTTP URL literal",
    "Use https:// endpoints; keep ATS enabled.",
    "https:// endpoint ব্যবহার করুন; ATS চালু রাখুন।"],
  ["SW-107", "network", "MEDIUM", "CWE-319", MV_NETWORK,
    "Redirect handling allows downgrade to cleartext HTTP",
    "Redirect handling cleartext HTTP-তে downgrade হতে দেয়",
    "Reject redirects whose scheme is not https in willPerformHTTPRedirection.",
    "willPerformHTTPRedirection-এ https নয় এমন scheme-এর redirect বাতিল করুন।"],
  ["SW-108", "network", "MEDIUM", "CWE-20", MV_NETWORK,
    "Host validation by string prefix (hasPrefix) is bypassable — potential",
    "String prefix (hasPrefix) দিয়ে host validation bypass করা যায় — সম্ভাব্য",
    "Parse with URLComponents and compare the host exactly against an allowlist.",
    "URLComponents দিয়ে parse করে host ঠিক allowlist-এর সঙ্গে মেলান।"],
  ["SW-109", "core", "MEDIUM", "CWE-532", MV_STORAGE,
    "Sensitive value written to logs (print/NSLog/os_log, or privacy: .public)",
    "Sensitive মান log-এ লেখা (print/NSLog/os_log, বা privacy: .public)",
    "Never log tokens/passwords; use os_log privacy: .private for user data.",
    "Token/password কখনো log নয়; user data-তে os_log privacy: .private ব্যবহার করুন।"],
  ["SW-110", "crypto", "MEDIUM", "CWE-338", MV_CRYPTO,
    "Non-cryptographic random (Int.random/Double.random/arc4random_uniform) for a security value",
    "Security মানে non-cryptographic random (Int.random/Double.random/arc4random_uniform)",
    "Generate tokens/keys with SecRandomCopyBytes or SystemRandomNumberGenerator.",
    "Token/key SecRandomCopyBytes বা SystemRandomNumberGenerator দিয়ে তৈরি করুন।"],
  ["SW-111", "crypto", "HIGH", "CWE-327", MV_CRYPTO,
    "Weak cipher/mode in CommonCrypto (DES/RC4/ECB)",
    "CommonCrypto-তে দুর্বল cipher/mode (DES/RC4/ECB)",
    "Use AES-GCM or ChaCha20-Poly1305 (CryptoKit) with a random nonce per message.",
    "প্রতি message-এ random nonceসহ AES-GCM বা ChaCha20-Poly1305 (CryptoKit) ব্যবহার করুন।"],
  ["SW-112", "crypto", "HIGH", "CWE-329", MV_CRYPTO,
    "Static/zero IV used for CBC encryption",
    "CBC encryption-এ static/zero IV",
    "Generate a fresh random IV per message and store it with the ciphertext.",
    "প্রতি message-এ নতুন random IV তৈরি করে ciphertext-এর সঙ্গে রাখুন।"],
  ["SW-113", "crypto", "HIGH", "CWE-323", MV_CRYPTO,
    "AES-GCM/ChaChaPoly nonce is static or reused",
    "AES-GCM/ChaChaPoly nonce static বা পুনঃব্যবহৃত",
    "Let CryptoKit generate a random nonce per seal; never reuse a nonce with the same key.",
    "প্রতি seal-এ CryptoKit-কে random nonce বানাতে দিন; একই key-তে nonce পুনঃব্যবহার নয়।"],
  ["SW-114", "crypto", "CRITICAL", "CWE-321", MV_CRYPTO,
    "Hardcoded encryption key (SymmetricKey/data literal)",
    "Hardcoded encryption key (SymmetricKey/data literal)",
    "Generate keys at runtime and store them in Keychain/Secure Enclave; rotate exposed keys.",
    "Key runtime-এ তৈরি করে Keychain/Secure Enclave-এ রাখুন; প্রকাশিত key rotate করুন।"],
  ["SW-115", "crypto", "MEDIUM", "CWE-916", MV_CRYPTO,
    "Password hashed with a plain fast hash (SHA-256/MD5) without salt/KDF",
    "Salt/KDF ছাড়া plain fast hash (SHA-256/MD5) দিয়ে password hash",
    "Hash passwords with PBKDF2/scrypt/Argon2 and a unique random salt (or verify server-side).",
    "Unique random saltসহ PBKDF2/scrypt/Argon2 দিয়ে password hash করুন (বা server-side যাচাই)।"],
  ["SW-116", "crypto", "MEDIUM", "CWE-916", MV_CRYPTO,
    "PBKDF2 iteration count is too low",
    "PBKDF2 iteration count খুব কম",
    "Use at least 600,000 PBKDF2-HMAC-SHA256 iterations (OWASP) or a memory-hard KDF.",
    "কমপক্ষে 600,000 PBKDF2-HMAC-SHA256 iteration (OWASP) বা memory-hard KDF ব্যবহার করুন।"],
  ["SW-117", "crypto", "HIGH", "CWE-347", MV_CRYPTO,
    "Signature verification result ignored (SecKeyVerifySignature / isValidSignature)",
    "Signature verification-এর ফল উপেক্ষিত (SecKeyVerifySignature / isValidSignature)",
    "Branch on the verification result and reject data when verification fails or errors.",
    "Verification ফলের ওপর branch করুন; ব্যর্থ/error হলে data বাতিল করুন।"],
  ["SW-118", "unsafe", "MEDIUM", "CWE-401", MV_CODE,
    "Unsafe pointer allocate without a matching deallocate in the same function — potential leak",
    "একই function-এ matching deallocate ছাড়া unsafe pointer allocate — সম্ভাব্য leak",
    "Pair allocate with deallocate (defer) or use withUnsafeMutableBufferPointer scoped access.",
    "allocate-এর সঙ্গে deallocate (defer) জুড়ুন বা scoped withUnsafeMutableBufferPointer ব্যবহার করুন।"],
  ["SW-119", "memory", "HIGH", "CWE-787", MV_CODE,
    "Unsafe buffer copy with tainted/unchecked count (withUnsafeBytes/memcpy/Data copy)",
    "Tainted/unchecked count দিয়ে unsafe buffer copy (withUnsafeBytes/memcpy/Data copy)",
    "Clamp the count to the destination capacity and validate lengths before copying.",
    "Copy-র আগে count destination capacity-তে সীমাবদ্ধ করুন ও length যাচাই করুন।"],
  ["SW-120", "lifetime", "MEDIUM", "CWE-416", MV_CODE,
    "Unmanaged passUnretained/takeUnretainedValue lifetime risk — potential use-after-free",
    "Unmanaged passUnretained/takeUnretainedValue lifetime ঝুঁকি — সম্ভাব্য use-after-free",
    "Use passRetained/takeRetainedValue with balanced ownership, or document the lifetime guarantee.",
    "Balanced ownershipসহ passRetained/takeRetainedValue ব্যবহার করুন, বা lifetime guarantee লিখে রাখুন।"],
  ["SW-121", "core", "MEDIUM", "CWE-476", MV_CODE,
    "Force unwrap of an externally derived optional (crash on hostile input) — potential",
    "বাইরের data থেকে আসা optional force unwrap (hostile input-এ crash) — সম্ভাব্য",
    "Use guard let / if let and handle the nil case for values derived from external input.",
    "বাইরের input থেকে আসা মানে guard let / if let ব্যবহার করে nil case সামলান।"],
  ["SW-122", "core", "MEDIUM", "CWE-502", MV_CODE,
    "PropertyListSerialization / untyped deserialization of external data",
    "বাইরের data-র PropertyListSerialization / untyped deserialization",
    "Decode into typed Codable models with JSONDecoder/PropertyListDecoder and validate fields.",
    "Typed Codable model-এ JSONDecoder/PropertyListDecoder দিয়ে decode করে field যাচাই করুন।"],
  ["SW-123", "lifetime", "MEDIUM", "CWE-401", MV_CODE,
    "Retain cycle: stored/escaping closure captures self strongly without [weak self] — potential",
    "Retain cycle: stored/escaping closure [weak self] ছাড়া self strongly ধরে — সম্ভাব্য",
    "Capture [weak self] (or [unowned self] only with a proven lifetime) in stored/escaping closures.",
    "Stored/escaping closure-এ [weak self] ধরুন ([unowned self] শুধু প্রমাণিত lifetime-এ)।"],
  ["SW-124", "lifetime", "MEDIUM", "CWE-416", MV_CODE,
    "unowned reference whose lifetime cannot be proven from the supplied code — potential crash",
    "unowned reference-এর lifetime supplied code থেকে প্রমাণ করা যায় না — সম্ভাব্য crash",
    "Prefer weak references unless the referenced object's lifetime strictly contains this one.",
    "Referenced object-এর lifetime নিশ্চিতভাবে বড় না হলে weak reference ব্যবহার করুন।"],
  ["SW-125", "core", "MEDIUM", "CWE-377", MV_PLATFORM,
    "Predictable temporary file name (fixed name in temporary directory)",
    "অনুমেয় temporary file নাম (temporary directory-তে fixed নাম)",
    "Use FileManager.temporaryDirectory with a UUID name and complete file protection.",
    "UUID নামসহ FileManager.temporaryDirectory ও complete file protection ব্যবহার করুন।"],
  ["SW-126", "storage", "MEDIUM", "CWE-311", MV_STORAGE,
    "File written without data protection (NSFileProtectionNone / no protection attribute)",
    "Data protection ছাড়া file লেখা (NSFileProtectionNone / protection attribute নেই)",
    "Write sensitive files with .completeFileProtection (or completeUnlessOpen where needed).",
    "Sensitive file .completeFileProtection দিয়ে লিখুন (দরকারে completeUnlessOpen)।"],
  ["SW-127", "storage", "HIGH", "CWE-312", MV_STORAGE,
    "Secret stored in UserDefaults/@AppStorage (plaintext plist)",
    "UserDefaults/@AppStorage-এ secret (plaintext plist)",
    "Store tokens/passwords in Keychain with WhenUnlockedThisDeviceOnly + access control.",
    "Token/password Keychain-এ WhenUnlockedThisDeviceOnly + access controlসহ রাখুন।"],
  ["SW-128", "storage", "MEDIUM", "CWE-311", MV_STORAGE,
    "Keychain item accessible always (kSecAttrAccessibleAlways*)",
    "Keychain item সবসময় accessible (kSecAttrAccessibleAlways*)",
    "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or stricter) for credentials.",
    "Credential-এ kSecAttrAccessibleWhenUnlockedThisDeviceOnly (বা কঠোরতর) ব্যবহার করুন।"],
  ["SW-129", "storage", "LOW", "CWE-862", MV_STORAGE,
    "Keychain credential stored without access control (biometry/user-presence) — observation",
    "Access control (biometry/user-presence) ছাড়া Keychain credential — পর্যবেক্ষণ",
    "Add SecAccessControl with .userPresence/.biometryCurrentSet for high-value credentials.",
    "High-value credential-এ .userPresence/.biometryCurrentSetসহ SecAccessControl যোগ করুন।"],
  ["SW-130", "storage", "LOW", "CWE-252", MV_CODE,
    "SecItemAdd/SecItemUpdate status ignored — potential silent storage failure",
    "SecItemAdd/SecItemUpdate status উপেক্ষিত — সম্ভাব্য নীরব storage ব্যর্থতা",
    "Check the OSStatus result and handle errSecDuplicateItem/failures explicitly.",
    "OSStatus ফল যাচাই করুন, errSecDuplicateItem/ব্যর্থতা স্পষ্টভাবে সামলান।"],
  ["SW-131", "core", "MEDIUM", "CWE-287", MV_AUTH,
    "Biometric check allows device-passcode fallback for a sensitive action — potential",
    "Sensitive action-এ biometric check device-passcode fallback দেয় — সম্ভাব্য",
    "Use .deviceOwnerAuthenticationWithBiometrics for sensitive actions, or justify the fallback.",
    "Sensitive action-এ .deviceOwnerAuthenticationWithBiometrics ব্যবহার করুন, বা fallback-এর যুক্তি লিখুন।"],
  ["SW-132", "core", "LOW", "CWE-613", MV_AUTH,
    "LAContext reuse window is long (touchIDAuthenticationAllowableReuseDuration) — observation",
    "LAContext reuse window লম্বা (touchIDAuthenticationAllowableReuseDuration) — পর্যবেক্ষণ",
    "Keep the reuse duration at 0 for sensitive actions; create a fresh LAContext per check.",
    "Sensitive action-এ reuse duration 0 রাখুন; প্রতি check-এ নতুন LAContext বানান।"],
  ["SW-133", "storage", "MEDIUM", "CWE-200", MV_PRIVACY,
    "Sensitive value copied to the general pasteboard",
    "Sensitive মান general pasteboard-এ copy",
    "Avoid copying secrets to UIPasteboard.general; if required, set an expiration and localOnly.",
    "Secret UIPasteboard.general-এ copy এড়ান; দরকার হলে expiration ও localOnly দিন।"],
  ["SW-134", "core", "MEDIUM", "CWE-20", MV_PLATFORM,
    "Deep-link URL handled without host/path validation — potential",
    "Host/path validation ছাড়া deep-link URL সামলানো — সম্ভাব্য",
    "Validate scheme/host/path components against an allowlist before acting on deep links.",
    "Deep link-এ কাজ করার আগে scheme/host/path component allowlist যাচাই করুন।"],
  ["SW-135", "webview", "MEDIUM", "CWE-862", MV_PLATFORM,
    "WKScriptMessageHandler without message-origin (frame/security origin) check — potential",
    "Message-origin (frame/security origin) check ছাড়া WKScriptMessageHandler — সম্ভাব্য",
    "Verify message.frameInfo.isMainFrame and the security origin host before handling messages.",
    "Message সামলানোর আগে message.frameInfo.isMainFrame ও security origin host যাচাই করুন।"],
  ["SW-136", "webview", "HIGH", "CWE-79", MV_PLATFORM,
    "WKWebView loadHTMLString with tainted HTML/baseURL",
    "Tainted HTML/baseURL দিয়ে WKWebView loadHTMLString",
    "Load bundled HTML with a nil/bundle baseURL and escape injected values.",
    "Bundled HTML nil/bundle baseURL দিয়ে load করুন, injected মান escape করুন।"],
  ["SW-137", "network", "MEDIUM", "CWE-326", MV_NETWORK,
    "URLSession minimum TLS version below TLS 1.2",
    "URLSession minimum TLS version TLS 1.2-এর নিচে",
    "Set tlsMinimumSupportedProtocolVersion to .TLSv12 or higher.",
    "tlsMinimumSupportedProtocolVersion .TLSv12 বা বেশি রাখুন।"],
  ["SW-138", "network", "HIGH", "CWE-295", MV_NETWORK,
    "SecTrustEvaluate result ignored / trust always proceeded with",
    "SecTrustEvaluate ফল উপেক্ষিত / trust সবসময় এগিয়ে নেওয়া",
    "Proceed only when SecTrustEvaluateWithError succeeds for the expected host.",
    "প্রত্যাশিত host-এর জন্য SecTrustEvaluateWithError সফল হলেই এগোন।"],
  ["SW-139", "crypto", "LOW", "CWE-338", MV_CRYPTO,
    "UUID used as a session/security token — observation",
    "Session/security token হিসেবে UUID — পর্যবেক্ষণ",
    "Generate session tokens from SecRandomCopyBytes (128+ bits) instead of UUID.",
    "UUID-এর বদলে SecRandomCopyBytes (128+ bit) থেকে session token বানান।"],
  ["SW-140", "storage", "HIGH", "CWE-312", MV_STORAGE,
    "Encryption key stored in UserDefaults/plain file",
    "Encryption key UserDefaults/plain file-এ রাখা",
    "Keep keys in Keychain/Secure Enclave; never persist raw key bytes in plist/files.",
    "Key Keychain/Secure Enclave-এ রাখুন; raw key byte plist/file-এ নয়।"],
  ["SW-141", "concurrency", "MEDIUM", "CWE-362", MV_CODE,
    "nonisolated(unsafe) shared mutable state — potential data race",
    "nonisolated(unsafe) shared mutable state — সম্ভাব্য data race",
    "Protect shared state with an actor/lock, or make it immutable (let + Sendable).",
    "Shared state actor/lock দিয়ে সুরক্ষিত করুন, বা immutable (let + Sendable) করুন।"],
  ["SW-142", "concurrency", "MEDIUM", "CWE-362", MV_CODE,
    "@unchecked Sendable conformance on a type with mutable state — potential",
    "Mutable state-ওয়ালা type-এ @unchecked Sendable — সম্ভাব্য",
    "Make the type genuinely thread-safe (actor/lock/immutable) instead of @unchecked Sendable.",
    "@unchecked Sendable-এর বদলে type-কে সত্যিই thread-safe (actor/lock/immutable) করুন।"],
  ["SW-143", "concurrency", "MEDIUM", "CWE-833", MV_CODE,
    "DispatchSemaphore.wait() on the main thread/actor — potential deadlock",
    "Main thread/actor-এ DispatchSemaphore.wait() — সম্ভাব্য deadlock",
    "Use async/await instead of blocking the main thread with a semaphore.",
    "Main thread semaphore দিয়ে block না করে async/await ব্যবহার করুন।"],
  ["SW-144", "core", "MEDIUM", "CWE-248", MV_CODE,
    "try! on decoding/parsing external data (crash on hostile input) — potential",
    "বাইরের data decode/parse-এ try! (hostile input-এ crash) — সম্ভাব্য",
    "Use do/catch and handle malformed external data without crashing.",
    "do/catch ব্যবহার করে malformed বাইরের data crash ছাড়া সামলান।"],
  ["SW-145", "memory", "MEDIUM", "CWE-129", MV_CODE,
    "Array subscript with tainted index and no bounds check — potential crash/OOB",
    "Bounds check ছাড়া tainted index দিয়ে array subscript — সম্ভাব্য crash/OOB",
    "Guard indices.contains(index) before subscripting with external values.",
    "বাইরের মান দিয়ে subscript-এর আগে indices.contains(index) guard করুন।"],
  ["SW-146", "memory", "MEDIUM", "CWE-770", MV_CODE,
    "Allocation size from tainted value without an upper bound — potential memory exhaustion",
    "Upper bound ছাড়া tainted মান থেকে allocation size — সম্ভাব্য memory exhaustion",
    "Clamp allocation counts to a sane maximum before allocating.",
    "Allocate-এর আগে count যুক্তিসংগত সর্বোচ্চে সীমাবদ্ধ করুন।"],
  ["SW-147", "unsafe", "HIGH", "CWE-120", MV_CODE,
    "Unsafe C string function (strcpy/strcat/sprintf/gets) via Darwin/Glibc interop",
    "Darwin/Glibc interop-এ unsafe C string function (strcpy/strcat/sprintf/gets)",
    "Use Swift String/Data APIs with bounds; avoid unbounded C string functions.",
    "Boundsসহ Swift String/Data API ব্যবহার করুন; unbounded C string function এড়ান।"],
  ["SW-148", "core", "HIGH", "CWE-470", MV_CODE,
    "Dynamic code/class loading from a tainted name/path (dlopen/NSClassFromString)",
    "Tainted নাম/path থেকে dynamic code/class loading (dlopen/NSClassFromString)",
    "Allowlist class/library names; never load code named by external input.",
    "Class/library নাম allowlist করুন; বাইরের input-এর নামে code load নয়।"],
  ["SW-149", "core", "HIGH", "CWE-611", MV_CODE,
    "XMLParser resolves external entities (XXE)",
    "XMLParser external entity resolve করে (XXE)",
    "Set shouldResolveExternalEntities = false and shouldProcessNamespaces as needed.",
    "shouldResolveExternalEntities = false রাখুন।"],
  ["SW-150", "core", "MEDIUM", "CWE-943", MV_CODE,
    "NSPredicate format built from tainted input (predicate injection)",
    "Tainted input দিয়ে NSPredicate format (predicate injection)",
    "Use predicate argument substitution (%@) with constant format strings.",
    "Constant format string-এর সঙ্গে predicate argument substitution (%@) ব্যবহার করুন।"],
  ["SW-151", "webview", "HIGH", "CWE-95", MV_PLATFORM,
    "JavaScriptCore evaluateScript with tainted script",
    "Tainted script দিয়ে JavaScriptCore evaluateScript",
    "Expose typed native functions to JSContext instead of evaluating external script text.",
    "বাইরের script text evaluate না করে JSContext-এ typed native function দিন।"],
  ["SW-152", "network", "MEDIUM", "CWE-598", MV_NETWORK,
    "Secret/token placed in a URL query string",
    "URL query string-এ secret/token",
    "Send secrets in the Authorization header/body over TLS, never in the URL.",
    "Secret TLS-এ Authorization header/body-তে পাঠান, URL-এ কখনো নয়।"],
  ["SW-153", "storage", "MEDIUM", "CWE-311", MV_STORAGE,
    "Secure Enclave key created with always-accessible protection",
    "Always-accessible protectionসহ Secure Enclave key",
    "Create Secure Enclave keys with WhenUnlockedThisDeviceOnly + user-presence access control.",
    "Secure Enclave key WhenUnlockedThisDeviceOnly + user-presence access controlসহ বানান।"],
  ["SW-154", "webview", "MEDIUM", "CWE-319", MV_NETWORK,
    "WKWebView loads a cleartext HTTP page",
    "WKWebView cleartext HTTP page load করে",
    "Load https pages in WKWebView and keep ATS enabled for web content.",
    "WKWebView-তে https page load করুন, web content-এ ATS চালু রাখুন।"],
  ["SW-155", "core", "MEDIUM", "CWE-208", MV_AUTH,
    "Plaintext password/token comparison with == (timing + storage risk) — potential",
    "== দিয়ে plaintext password/token তুলনা (timing + storage ঝুঁকি) — সম্ভাব্য",
    "Compare digests with a constant-time compare and store only salted hashes server-side.",
    "Constant-time compare দিয়ে digest মেলান, server-side শুধু salted hash রাখুন।"],
  ["SW-156", "network", "MEDIUM", "CWE-614", MV_NETWORK,
    "Cookie created without the Secure attribute for a session/auth cookie",
    "Session/auth cookie-তে Secure attribute ছাড়া cookie তৈরি",
    "Set HTTPCookiePropertyKey.secure = true (and HttpOnly server-side) for auth cookies.",
    "Auth cookie-তে HTTPCookiePropertyKey.secure = true (server-side HttpOnly) রাখুন।"],
  ["SW-157", "core", "HIGH", "CWE-73", MV_PLATFORM,
    "Destructive file operation (remove/move) on a tainted path",
    "Tainted path-এ ধ্বংসাত্মক file operation (remove/move)",
    "Canonicalize and prefix-check paths before remove/move operations.",
    "Remove/move-এর আগে path canonicalize ও prefix-check করুন।"],
  ["SW-158", "network", "HIGH", "CWE-798", MV_NETWORK,
    "Credentials embedded in a URL literal (user:password@host)",
    "URL literal-এ credential (user:password@host)",
    "Remove credentials from URLs; use Authorization headers with Keychain-stored secrets.",
    "URL থেকে credential সরান; Keychain-এ রাখা secret দিয়ে Authorization header ব্যবহার করুন।"],
];
const SWIFT_RULE_ROWS_2: SwRuleRow[] = [
  ["IOS-201", "ios-config", "MEDIUM", "CWE-319", MV_NETWORK,
    "ATS exception domain allows insecure HTTP loads (Info.plist)",
    "ATS exception domain insecure HTTP load দেয় (Info.plist)",
    "Remove NSExceptionAllowsInsecureHTTPLoads or scope it to one legacy host with a justification.",
    "NSExceptionAllowsInsecureHTTPLoads সরান বা যুক্তিসহ একটি legacy host-এ সীমাবদ্ধ করুন।"],
  ["IOS-202", "ios-config", "MEDIUM", "CWE-200", MV_PLATFORM,
    "UIFileSharingEnabled exposes the app Documents directory (Info.plist)",
    "UIFileSharingEnabled app-এর Documents directory প্রকাশ করে (Info.plist)",
    "Disable file sharing unless users must export documents; keep sensitive files outside Documents.",
    "User-কে document export দিতে না হলে file sharing বন্ধ করুন; sensitive file Documents-এর বাইরে রাখুন।"],
  ["IOS-203", "ios-config", "LOW", "CWE-200", MV_PLATFORM,
    "LSSupportsOpeningDocumentsInPlace with file sharing — observation",
    "File sharingসহ LSSupportsOpeningDocumentsInPlace — পর্যবেক্ষণ",
    "Confirm in-place document opening is required; validate opened files as untrusted input.",
    "In-place document খোলা দরকার কিনা নিশ্চিত করুন; খোলা file অবিশ্বস্ত input হিসেবে যাচাই করুন।"],
  ["IOS-204", "ios-config", "LOW", "CWE-862", MV_PLATFORM,
    "Custom URL scheme registered (CFBundleURLSchemes) — scheme-hijack observation",
    "Custom URL scheme registered (CFBundleURLSchemes) — scheme-hijack পর্যবেক্ষণ",
    "Prefer Universal Links (associated domains); validate every custom-scheme deep link as untrusted.",
    "Universal Links (associated domains) পছন্দ করুন; প্রতিটা custom-scheme deep link অবিশ্বস্ত ধরে যাচাই করুন।"],
  ["IOS-205", "ios-config", "HIGH", "CWE-489", MV_RESILIENCE,
    "get-task-allow entitlement enabled (debugger attach in release builds)",
    "get-task-allow entitlement চালু (release build-এ debugger attach)",
    "Remove get-task-allow from release entitlements.",
    "Release entitlements থেকে get-task-allow সরান।"],
  ["IOS-206", "ios-config", "MEDIUM", "CWE-862", MV_PLATFORM,
    "macOS App Sandbox disabled/absent in entitlements",
    "Entitlements-এ macOS App Sandbox বন্ধ/অনুপস্থিত",
    "Enable com.apple.security.app-sandbox and grant only the entitlements the app needs.",
    "com.apple.security.app-sandbox চালু করুন, শুধু দরকারি entitlement দিন।"],
  ["IOS-207", "ios-config", "MEDIUM", "CWE-862", MV_RESILIENCE,
    "Hardened Runtime disabled (ENABLE_HARDENED_RUNTIME = NO)",
    "Hardened Runtime বন্ধ (ENABLE_HARDENED_RUNTIME = NO)",
    "Enable the Hardened Runtime for macOS release builds.",
    "macOS release build-এ Hardened Runtime চালু করুন।"],
  ["IOS-208", "ios-config", "LOW", "CWE-200", MV_STORAGE,
    "Keychain access group shared/wildcard (keychain-access-groups) — observation",
    "Keychain access group shared/wildcard (keychain-access-groups) — পর্যবেক্ষণ",
    "Scope keychain-access-groups to your own app group; never use a wildcard group.",
    "keychain-access-groups নিজের app group-এ সীমাবদ্ধ করুন; wildcard নয়।"],
  ["IOS-209", "ios-config", "MEDIUM", "CWE-862", MV_PRIVACY,
    "Privacy-sensitive API used but its Info.plist usage description is missing",
    "Privacy-sensitive API ব্যবহৃত কিন্তু Info.plist usage description নেই",
    "Add the matching NS*UsageDescription key with a clear purpose string.",
    "স্পষ্ট উদ্দেশ্যসহ মিলিয়ে NS*UsageDescription key যোগ করুন।"],
  ["IOS-210", "ios-config", "LOW", "CWE-862", MV_PRIVACY,
    "Required-reason API used but not declared in PrivacyInfo.xcprivacy — observation",
    "Required-reason API ব্যবহৃত কিন্তু PrivacyInfo.xcprivacy-তে declared নয় — পর্যবেক্ষণ",
    "Declare NSPrivacyAccessedAPITypes with approved reason codes in the privacy manifest.",
    "Privacy manifest-এ অনুমোদিত reason codeসহ NSPrivacyAccessedAPITypes declare করুন।"],
  ["IOS-211", "ios-config", "MEDIUM", "CWE-311", MV_STORAGE,
    "Default data protection is NSFileProtectionNone (entitlements)",
    "Default data protection NSFileProtectionNone (entitlements)",
    "Set com.apple.developer.default-data-protection to NSFileProtectionComplete (or stricter fit).",
    "com.apple.developer.default-data-protection NSFileProtectionComplete রাখুন।"],
  ["IOS-212", "ios-config", "MEDIUM", "CWE-862", MV_PLATFORM,
    "Associated-domains applinks entry uses a wildcard — potential",
    "Associated-domains applinks entry-তে wildcard — সম্ভাব্য",
    "List exact applinks domains you control; avoid wildcard subdomain claims.",
    "নিজের নিয়ন্ত্রণের নির্দিষ্ট applinks domain লিখুন; wildcard subdomain এড়ান।"],
  ["IOS-213", "ios-config", "LOW", "CWE-1104", MV_PLATFORM,
    "Very old deployment target (IPHONEOS/MACOSX_DEPLOYMENT_TARGET) — observation",
    "খুব পুরনো deployment target (IPHONEOS/MACOSX_DEPLOYMENT_TARGET) — পর্যবেক্ষণ",
    "Raise the deployment target to a still-supported OS version to get current platform protections.",
    "বর্তমান platform সুরক্ষা পেতে deployment target সমর্থিত OS version-এ তুলুন।"],
  ["IOS-214", "ios-config", "LOW", "CWE-1104", MV_CODE,
    "Old SWIFT_VERSION in Xcode project — observation",
    "Xcode project-এ পুরনো SWIFT_VERSION — পর্যবেক্ষণ",
    "Build with a current Swift language version (5.9+/Swift 6 mode) for concurrency checking.",
    "Concurrency checking পেতে বর্তমান Swift language version (5.9+/Swift 6 mode) দিয়ে build করুন।"],
  ["IOS-215", "ios-config", "LOW", "CWE-862", MV_RESILIENCE,
    "Xcode shell-script build phase present (static observation; never executed here)",
    "Xcode shell-script build phase আছে (static পর্যবেক্ষণ; এখানে কখনো execute হয় না)",
    "Review script phases for network/download/exec behaviour; pin any fetched tools by checksum.",
    "Script phase-এ network/download/exec আচরণ যাচাই করুন; fetched tool checksum দিয়ে pin করুন।"],
  ["IOS-216", "ios-config", "LOW", "CWE-862", MV_RESILIENCE,
    "ENABLE_BITCODE legacy setting present — observation",
    "ENABLE_BITCODE legacy setting আছে — পর্যবেক্ষণ",
    "Remove legacy bitcode settings; current Xcode no longer uses bitcode.",
    "Legacy bitcode setting সরান; বর্তমান Xcode bitcode ব্যবহার করে না।"],
  ["IOS-217", "ios-config", "MEDIUM", "CWE-319", MV_NETWORK,
    "ATS allows arbitrary loads in web content (NSAllowsArbitraryLoadsInWebContent)",
    "ATS web content-এ arbitrary load দেয় (NSAllowsArbitraryLoadsInWebContent)",
    "Remove NSAllowsArbitraryLoadsInWebContent; load only https content in WKWebView.",
    "NSAllowsArbitraryLoadsInWebContent সরান; WKWebView-তে শুধু https content load করুন।"],
  ["IOS-218", "ios-config", "LOW", "CWE-862", MV_PLATFORM,
    "ITSAppUsesNonExemptEncryption=false while crypto APIs are used — potential mismatch",
    "Crypto API ব্যবহৃত অথচ ITSAppUsesNonExemptEncryption=false — সম্ভাব্য অমিল",
    "Declare export-compliance encryption use accurately in Info.plist/App Store Connect.",
    "Info.plist/App Store Connect-এ export-compliance encryption ব্যবহার সঠিকভাবে declare করুন।"],
  ["IOS-219", "ios-config", "MEDIUM", "CWE-862", MV_RESILIENCE,
    "Hardened-runtime exception entitlement (allow-jit / disable-library-validation / allow-unsigned-executable-memory)",
    "Hardened-runtime exception entitlement (allow-jit / disable-library-validation / allow-unsigned-executable-memory)",
    "Remove hardened-runtime exceptions unless a documented feature requires one.",
    "নথিভুক্ত feature-এ দরকার না হলে hardened-runtime exception সরান।"],
  ["IOS-220", "ios-config", "LOW", "CWE-862", MV_PLATFORM,
    "Universal-link handling code present but no associated-domains entitlement — observation",
    "Universal-link handling code আছে কিন্তু associated-domains entitlement নেই — পর্যবেক্ষণ",
    "Add com.apple.developer.associated-domains applinks entries and host the AASA file over https.",
    "com.apple.developer.associated-domains applinks entry যোগ করুন, AASA file https-এ রাখুন।"],
  ["DEP-301", "dependency", "MEDIUM", "CWE-829", MV_CODE,
    "SwiftPM dependency tracks a branch instead of a version (unpinned)",
    "SwiftPM dependency version-এর বদলে branch track করে (unpinned)",
    "Pin dependencies to exact/from versions and commit Package.resolved.",
    "Dependency exact/from version-এ pin করুন, Package.resolved commit করুন।"],
  ["DEP-302", "dependency", "MEDIUM", "CWE-829", MV_CODE,
    "SwiftPM dependency without a version requirement",
    "Version requirement ছাড়া SwiftPM dependency",
    "Add an explicit from:/exact: version requirement to every .package dependency.",
    "প্রতিটা .package dependency-তে স্পষ্ট from:/exact: version requirement দিন।"],
  ["DEP-303", "dependency", "HIGH", "CWE-319", MV_CODE,
    "Dependency fetched over cleartext HTTP (SPM/Podfile/Cartfile source)",
    "Cleartext HTTP দিয়ে dependency আনা (SPM/Podfile/Cartfile source)",
    "Use https (or ssh with pinned host keys) for every dependency source.",
    "প্রতিটা dependency source-এ https (বা pinned host keyসহ ssh) ব্যবহার করুন।"],
  ["DEP-304", "dependency", "HIGH", "CWE-494", MV_CODE,
    "SwiftPM binary target URL without a checksum",
    "Checksum ছাড়া SwiftPM binary target URL",
    "Add the sha256 checksum: to .binaryTarget(url:checksum:) and verify it out of band.",
    ".binaryTarget(url:checksum:)-এ sha256 checksum যোগ করে আলাদাভাবে যাচাই করুন।"],
  ["DEP-305", "dependency", "LOW", "CWE-829", MV_CODE,
    "CocoaPods pod from a git/path source — observation",
    "Git/path source থেকে CocoaPods pod — পর্যবেক্ষণ",
    "Prefer released pod versions; pin git pods to a commit and review the source.",
    "Released pod version পছন্দ করুন; git pod commit-এ pin করে source যাচাই করুন।"],
  ["DEP-306", "dependency", "LOW", "CWE-862", MV_CODE,
    "Podfile post_install hook present (static observation; never executed here)",
    "Podfile post_install hook আছে (static পর্যবেক্ষণ; এখানে কখনো execute হয় না)",
    "Review post_install hooks; they run arbitrary Ruby at install time on developer machines.",
    "post_install hook যাচাই করুন; install-এর সময় developer machine-এ arbitrary Ruby চলে।"],
  ["DEP-307", "dependency", "LOW", "CWE-829", MV_CODE,
    "Package.swift dependencies without a supplied Package.resolved lockfile — observation",
    "Supplied Package.resolved lockfile ছাড়া Package.swift dependency — পর্যবেক্ষণ",
    "Commit Package.resolved so every build resolves identical dependency revisions.",
    "প্রতি build-এ একই dependency revision পেতে Package.resolved commit করুন।"],
  ["DEP-308", "dependency", "MEDIUM", "CWE-829", MV_CODE,
    "Carthage dependency tracks a branch/unpinned version",
    "Carthage dependency branch/unpinned version track করে",
    "Pin Cartfile entries to released versions and commit Cartfile.resolved.",
    "Cartfile entry released version-এ pin করুন, Cartfile.resolved commit করুন।"],
  ["DEP-309", "dependency", "HIGH", "CWE-1395", MV_CODE,
    "Dependency version matches an imported advisory (OSV/NVD/GitHub Advisory intel)",
    "Dependency version imported advisory-র সঙ্গে মিলেছে (OSV/NVD/GitHub Advisory intel)",
    "Upgrade to the fixed version named in the advisory; verify against the advisory source.",
    "Advisory-তে বলা fixed version-এ upgrade করুন; advisory source মিলিয়ে যাচাই করুন।"],
  ["DEP-310", "dependency", "LOW", "CWE-1104", MV_CODE,
    "Dependency is outdated per imported metadata (latest version known)",
    "Imported metadata অনুযায়ী dependency পুরনো (latest version জানা)",
    "Update the dependency after reviewing its changelog; no version data is invented here.",
    "Changelog দেখে dependency update করুন; এখানে কোনো version data বানানো হয় না।"],
  ["DEP-311", "dependency", "MEDIUM", "CWE-829", MV_CODE,
    "Podfile uses a non-default/private spec source — observation",
    "Podfile non-default/private spec source ব্যবহার করে — পর্যবেক্ষণ",
    "Verify private spec repos over https and pin pods; watch for dependency-confusion names.",
    "Private spec repo https-এ যাচাই করুন, pod pin করুন; dependency-confusion নামে সতর্ক থাকুন।"],
  ["DEP-312", "dependency", "LOW", "CWE-829", MV_CODE,
    "Package.resolved pins a branch/revision without a release version — observation",
    "Package.resolved release version ছাড়া branch/revision pin করে — পর্যবেক্ষণ",
    "Move branch-pinned dependencies to released versions where possible.",
    "সম্ভব হলে branch-pinned dependency released version-এ নিন।"],
];

function swiftRule(row: SwRuleRow): SwiftRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: swLs(bn, en),
    description: swLs(
      `${bn} — AST/data-flow প্রমাণসহ চিহ্নিত; শুধু sensitive API থাকলেই vulnerability বলা হয় না, input-এর উৎস ও validation দেখা হয়।`,
      `${en} — flagged with AST/data-flow evidence; a sensitive API alone is not reported without input-origin/validation context.`),
    remediation: swLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (Keychain " +
      "WhenUnlockedThisDeviceOnly + access control, strict ATS, " +
      "default URLSession TLS validation, bound SQL parameters, " +
      "[weak self] captures, SecRandomCopyBytes, AES-GCM random " +
      "nonce, NSKeyedUnarchiver secure coding, WKWebView origin " +
      "checks, canonical path prefix checks, host allowlists) " +
      "are not flagged. This is a syntax-AST analyzer, not " +
      "SwiftSyntax/SourceKit: no semantic model or Swift 6 " +
      "concurrency-checking proof, name-based resolution within " +
      "supplied files, macros parsed as invocation syntax only " +
      "(never expanded), and configuration-absence findings are " +
      "POTENTIAL/OBSERVATION where the effective configuration " +
      "cannot be proven from the supplied files.",
    evidenceRequirement:
      "AST node + line/column + redacted source evidence; " +
      "taint findings carry source-to-sink evidence; " +
      "configuration/dependency findings cite the static file " +
      "and key/package with secret values redacted; advisory " +
      "findings cite the imported intel source/date/freshness.",
    references:
      "Apple Developer Documentation (App Transport Security, " +
      "Keychain Services, CryptoKit, WKWebView, privacy " +
      "manifests); OWASP MASVS + iOS Security Cheat Sheet; CWE " +
      "database; Swift.org package manager documentation; " +
      "OSV/NVD/GitHub Advisory data (imported intel only).",
    version: SWIFT_RULE_VERSION,
  };
}
export const SWIFT_RULES: SwiftRuleMeta[] =
  [...SWIFT_RULE_ROWS, ...SWIFT_RULE_ROWS_2].map(swiftRule);
export const SWIFT_RULE_MAP =
  new Map(SWIFT_RULES.map((r) => [r.id, r]));

/* ============================ analyzer ============================ */
export type SwiftClassification =
  "CONFIRMED" | "POTENTIAL" | "OBSERVATION";
export interface SwiftIntelEntry {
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
export interface SwiftCustomRule {
  id: string; name?: string; severity?: Severity; cwe?: string;
  pattern: string; message?: string;
}
export interface SwiftOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: SwiftCustomRule[];
  intel?: SwiftIntelEntry[];
  deps?: string[];
  suppressions?: { ruleId: string; file?: string; line?: number;
    justification: string }[];
  shouldCancel?: () => boolean;
}
export interface SwiftFileInput { filename: string; code: string }

interface ValInfo {
  tainted?: string;
  constStr?: string;
  dynamic?: boolean;
  sanitized?: boolean;
  canonical?: boolean;
  typeName?: string;
  secret?: boolean;
  weakRandom?: boolean;
  numeric?: boolean;
  fromSource?: boolean;
}
type Env = Map<string, ValInfo>;
interface MethodSummary {
  name: string;
  returnsParamTaint: Set<number>;
  returnsSourceTaint: boolean;
  sinkParams: { index: number; ruleId: string; line: number;
    file: string }[];
}
const SW_SECRET_NAME =
  /pass(word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token(?![a-z])|private[_-]?key|client[_-]?secret|signing[_-]?key|credential/i;
const SW_PLACEHOLDER =
  /^(example|test|dummy|sample|changeme|placeholder|your[-_ ]|xxx+|\*+|redacted|none|null|todo|development|localhost)/i;
const SW_SQL_TEXT =
  /\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|CREATE\s+TABLE)\b/i;
const SW_KEY_MATERIAL =
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/;

interface SwCtx {
  unit: SwUnit;
  funcName: string;
  enclosingType: string;
  attrs: string[];
  modifiers: string[];
  params: SwParam[];
  returnVals: ValInfo[];
  summaryMode: boolean;
  summary?: MethodSummary;
  hostValidated: boolean;
  boundsGuarded: boolean;
  statementCall?: SwNode;
  closureDepth: number;
}

function swMaxLine(n: SwNode): number {
  let max = n.line;
  for (const c of n.children) max = Math.max(max, swMaxLine(c));
  return max;
}
function swCalleeName(n: SwNode | undefined): string {
  if (!n) return "";
  if (n.kind === "name") return n.name ?? "";
  if (n.kind === "member") return n.name ?? "";
  if (n.kind === "generic") return swCalleeName(n.children[0]);
  if (n.kind === "implicitMember") return n.name ?? "";
  return "";
}
function swReceiverText(n: SwNode | undefined): string {
  if (!n) return "";
  if (n.kind === "member") return swiftExprText(n.children[0]);
  return "";
}
function swArg(call: SwNode, label: string): SwNode | undefined {
  return call.children.slice(1).find(
    (a) => a.extra?.label === label)?.children[0];
}
function swArgs(call: SwNode): SwNode[] {
  return call.children.slice(1).map((a) => a.children[0]);
}
function swSubtreeHas(n: SwNode, pred: (n: SwNode) => boolean): boolean {
  if (pred(n)) return true;
  return n.children.some((c) => swSubtreeHas(c, pred));
}
function swNamesIn(n: SwNode): string[] {
  const names: string[] = [];
  walkSwift(n, (x) => {
    if (x.kind === "name" && x.name) names.push(x.name);
    if (x.kind === "member" && x.name) names.push(x.name);
  });
  return names;
}

class SwiftAnalyzer {
  specs: FindingSpec[] = [];
  summaries = new Map<string, MethodSummary>();
  globalEnv: Env = new Map();
  storedProps = new Map<string, SwNode[]>();
  units: SwUnit[];
  options: SwiftOptions;
  frameworks: string[];
  constructor(units: SwUnit[], options: SwiftOptions,
              frameworks: string[]) {
    this.units = units;
    this.options = options;
    this.frameworks = frameworks;
    for (const unit of units) {
      for (const prop of unit.properties) {
        const enc = String(prop.extra?.enclosing ?? "");
        if (enc) {
          if (!this.storedProps.has(enc)) {
            this.storedProps.set(enc, []);
          }
          this.storedProps.get(enc)!.push(prop);
        }
      }
    }
  }

  emit(
    ruleId: string, unit: SwUnit, node: SwNode, note: string,
    classification: SwiftClassification = "POTENTIAL",
    confidence?: number,
  ): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly &&
        !this.options.enabledOnly.includes(ruleId)) return;
    if (this.options.suppressions?.some((s) =>
      s.ruleId === ruleId &&
      (!s.file || s.file === unit.filename) &&
      (s.line === undefined || s.line === node.line))) return;
    const meta = SWIFT_RULE_MAP.get(ruleId);
    if (!meta) return;
    const evidence = redact(
      (unit.lines[node.line - 1] ?? swiftExprText(node)).trim())
      .slice(0, 300);
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: meta.severity,
      confidence: confidence ??
        (classification === "CONFIRMED" ? 90
          : classification === "POTENTIAL" ? 65 : 50),
      language: "swift", analyzerVersion: SWIFT_ANALYZER_VERSION,
      referenceValue: unit.filename, line: node.line,
      column: node.col,
      evidence: `${evidence} — ${note}`.slice(0, 400),
      explanation: swLs(
        `${meta.description.bn} [${classification}] ${note}`,
        `${meta.description.en} [${classification}] ${note}`),
      remediation: meta.remediation,
      verification: classification === "CONFIRMED"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }

  classificationFor(val: ValInfo): SwiftClassification {
    if (!val.tainted) return "POTENTIAL";
    return /parameter|deep link|pasteboard|network|WKWebView|environment|command line|file input/i
      .test(val.tainted) ? "CONFIRMED" : "POTENTIAL";
  }
  /** Record a taint sink; returns true when the value is risky. */
  taintSink(
    ruleId: string, ctx: SwCtx, node: SwNode, val: ValInfo,
    sinkName: string,
  ): boolean {
    const risky = !val.sanitized &&
      (!!val.tainted || (!!val.dynamic && val.constStr === undefined));
    if (!risky) return false;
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
    // Pass 1: interprocedural summaries (return taint + sink params)
    for (const unit of this.units) {
      for (const fn of unit.functions) {
        const summary: MethodSummary = {
          name: fn.name ?? "",
          returnsParamTaint: new Set(),
          returnsSourceTaint: false,
          sinkParams: [],
        };
        if (summary.name) {
          const existing = this.summaries.get(summary.name);
          if (!existing) this.summaries.set(summary.name, summary);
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
    // Pass 2: real findings
    for (const unit of this.units) {
      if (this.options.shouldCancel?.()) break;
      this.analyzeUnit(unit);
    }
    this.applyCustomRules();
    // dedupe identical rule/file/line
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
            language: "swift",
            analyzerVersion: SWIFT_ANALYZER_VERSION,
            referenceValue: unit.filename, line: idx + 1, column: 1,
            evidence: redact(line.trim()).slice(0, 300),
            explanation: swLs(
              rule.message ?? rule.name ?? "Custom rule match",
              rule.message ?? rule.name ?? "Custom rule match"),
            remediation: swLs(
              "Custom rule অনুযায়ী যাচাই করুন।",
              "Review against the custom rule."),
            verification: "POTENTIAL",
            cwe: rule.cwe ?? "CWE-20",
          });
        });
      }
    }
  }

  funcCtx(
    unit: SwUnit, fn: SwNode, summaryMode: boolean,
    summary?: MethodSummary,
  ): SwCtx {
    return {
      unit,
      funcName: fn.name ?? "",
      enclosingType: String(fn.extra?.enclosing ?? ""),
      attrs: (fn.extra?.attrs as string[] | undefined) ?? [],
      modifiers: (fn.extra?.modifiers as string[] | undefined) ?? [],
      params: (fn.extra?.params as SwParam[] | undefined) ?? [],
      returnVals: [],
      summaryMode,
      summary,
      hostValidated: false,
      boundsGuarded: false,
      closureDepth: 0,
    };
  }

  paramEnv(fn: SwNode, summaryMode: boolean): Env {
    const env: Env = new Map(this.globalEnv);
    const params = (fn.extra?.params as SwParam[] | undefined) ?? [];
    params.forEach((p, idx) => {
      const numeric = /^(Int|UInt|Double|Float|Bool|CGFloat|Int32|Int64|UInt32|UInt64|TimeInterval)\??$/
        .test(p.type.trim());
      env.set(p.name, {
        tainted: summaryMode
          ? `param#${idx}`
          : `parameter '${p.name}' (user-controlled boundary)`,
        dynamic: !numeric,
        numeric,
        typeName: p.type,
        secret: SW_SECRET_NAME.test(p.name),
      });
    });
    return env;
  }

  analyzeUnit(unit: SwUnit): void {
    const topCtx: SwCtx = {
      unit, funcName: "", enclosingType: "", attrs: [],
      modifiers: [], params: [], returnVals: [],
      summaryMode: false, hostValidated: false,
      boundsGuarded: false, closureDepth: 0,
    };
    // type-level checks
    for (const type of unit.types) {
      const bases = ((type.extra?.bases as string[] | undefined) ?? [])
        .join(", ");
      if (/@\s*unchecked\s+Sendable/.test(bases)) {
        const props = this.storedProps.get(type.name ?? "") ?? [];
        const hasMutable = props.some((p) => !p.extra?.isLet);
        if (hasMutable) {
          this.emit("SW-142", unit, type,
            `${type.name} conforms to @unchecked Sendable with mutable stored properties`,
            "POTENTIAL", 65);
        }
      }
    }
    // property initializers + property-level checks
    for (const prop of unit.properties) {
      const enc = String(prop.extra?.enclosing ?? "");
      const ctx: SwCtx = { ...topCtx, enclosingType: enc,
        attrs: (prop.extra?.attrs as string[] | undefined) ?? [],
        modifiers: (prop.extra?.modifiers as string[] | undefined) ?? [] };
      const mods = ctx.modifiers;
      if (mods.includes("unowned")) {
        this.emit("SW-124", unit, prop,
          `unowned property '${prop.name}' — lifetime not provable from supplied code`,
          "POTENTIAL", 55);
      }
      if (mods.includes("static") && !prop.extra?.isLet &&
          unit.code.slice(0, 400000).includes("nonisolated(unsafe)") &&
          this.lineNear(unit, prop.line, "nonisolated(unsafe)")) {
        this.emit("SW-141", unit, prop,
          `nonisolated(unsafe) static var '${prop.name}' is shared mutable state`,
          "POTENTIAL", 65);
      }
      if (ctx.attrs.includes("AppStorage") &&
          SW_SECRET_NAME.test(prop.name ?? "")) {
        this.emit("SW-127", unit, prop,
          `@AppStorage property '${prop.name}' stores a secret in UserDefaults`,
          "CONFIRMED", 85);
      }
      const init = prop.children.find((c) =>
        !["accessorBlock"].includes(c.kind));
      if (init && prop.name) {
        const env: Env = new Map(this.globalEnv);
        const val = this.evalExpr(init, env, ctx);
        this.checkSecretAssignment(ctx, prop, prop.name, val, init);
        if (SW_SECRET_NAME.test(prop.name) &&
            /UUID\s*\(\s*\)/.test(swiftExprText(init))) {
          this.emit("SW-139", unit, prop,
            `'${prop.name}' is a UUID used as a security token`,
            "OBSERVATION", 55);
        }
        if (init.kind === "closure") {
          this.checkRetainCycle(ctx, prop, init, true);
        }
        this.globalEnv.set(prop.name, {
          ...val, typeName: String(prop.extra?.type ?? "") });
      }
      const accessor = prop.children.find(
        (c) => c.kind === "accessorBlock");
      if (accessor) {
        const env: Env = new Map(this.globalEnv);
        this.walkStatement(accessor, env, ctx);
      }
    }
    // functions
    for (const fn of unit.functions) {
      const ctx = this.funcCtx(unit, fn, false);
      const env = this.paramEnv(fn, false);
      this.functionLevelChecks(unit, fn, ctx);
      const body = fn.children.find((c) => c.kind === "block");
      if (body) this.walkStatement(body, env, ctx);
    }
    // top-level statements (scripts / SwiftUI App bodies are
    // functions; loose top-level code still gets analyzed)
    const topEnv: Env = new Map(this.globalEnv);
    for (const child of unit.topLevel.children) {
      if (["typeDecl", "funcDecl", "propertyDecl", "import",
           "typealias", "operatorDecl"].includes(child.kind)) {
        continue;
      }
      this.walkStatement(child, topEnv, topCtx);
    }
    // literal-level checks (http URLs, credential URLs, key
    // material, token-in-query) anywhere in the unit
    walkSwift(unit.topLevel, (n) => {
      if (n.kind !== "literal" ||
          n.extra?.literalKind !== "str") return;
      const value = n.value ?? "";
      const parts = (n.extra?.interpParts as string[] | undefined) ??
        [value];
      const joined = parts.join("\u0001");
      if (SW_KEY_MATERIAL.test(value)) {
        this.emit("SRC-002", unit, n,
          "private key / cloud credential material in string literal (redacted)",
          "CONFIRMED", 95);
      }
      if (/^[a-z][a-z0-9+.-]*:\/\/[^/@\s]+:[^/@\s]+@/i.test(value)) {
        this.emit("SW-158", unit, n,
          "URL literal embeds user:password credentials (redacted)",
          "CONFIRMED", 90);
      }
      if (/[?&](access_token|api_key|apikey|token|password|secret)=/i
          .test(joined)) {
        this.emit("SW-152", unit, n,
          "secret/token parameter in URL query string",
          "POTENTIAL", 70);
      }
      if (/^http:\/\//i.test(value) &&
          !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(value)) {
        this.emit("SW-106", unit, n,
          `cleartext HTTP URL literal: ${value.slice(0, 80)}`,
          "POTENTIAL", 70);
      }
    });
  }

  lineNear(unit: SwUnit, line: number, needle: string): boolean {
    for (let l = Math.max(1, line - 2);
         l <= Math.min(unit.lines.length, line + 1); l++) {
      if ((unit.lines[l - 1] ?? "").includes(needle)) return true;
    }
    return false;
  }

  functionText(unit: SwUnit, fn: SwNode): string {
    const end = Math.min(unit.lines.length, swMaxLine(fn));
    return unit.lines.slice(Math.max(0, fn.line - 3), end).join("\n");
  }

  functionLevelChecks(unit: SwUnit, fn: SwNode, ctx: SwCtx): void {
    const text = this.functionText(unit, fn);
    const name = fn.name ?? "";
    const params = ctx.params;
    const isChallenge =
      /didReceive/.test(name) &&
      params.some((p) => /URLAuthenticationChallenge/.test(p.type)) ||
      /didReceive\s+challenge|URLAuthenticationChallenge/.test(text) &&
      /completionHandler/.test(text);
    if (isChallenge) {
      const acceptsAny =
        /\.useCredential/.test(text) &&
        /URLCredential\s*\(\s*trust\s*:/.test(text) &&
        !/SecTrustEvaluate/.test(text);
      const evaluates = /SecTrustEvaluateWithError|SecTrustEvaluate\s*\(/
        .test(text);
      if (acceptsAny) {
        this.emit("SRC-034", unit, fn,
          "URLSession challenge handler trusts any server certificate (useCredential with serverTrust, no evaluation)",
          "CONFIRMED", 90);
      } else if (!evaluates) {
        this.emit("SRC-120", unit, fn,
          "custom TLS challenge handling without visible SecTrust evaluation — manual review",
          "POTENTIAL", 60);
      }
    }
    if (/willPerformHTTPRedirection/.test(name + text.slice(0, 400))) {
      if (/completionHandler\s*\(\s*(request|newRequest)\s*\)/.test(text) &&
          !/scheme\s*==\s*"https"|hasPrefix\s*\(\s*"https/.test(text)) {
        this.emit("SW-107", unit, fn,
          "redirect handler forwards the new request without an https scheme check",
          "POTENTIAL", 60);
      }
    }
    const isDeepLink =
      ["onOpenURL"].includes(name) ||
      (params.some((p) => p.type === "URL") &&
       /openURL|handleDeepLink|deepLink/i.test(name)) ||
      (name === "application" &&
       params.some((p) => /open/.test(p.label)));
    if (isDeepLink) {
      const validated =
        /\.host\s*==|\.scheme\s*==|allowlist|allowedHosts|pathComponents\.first\s*==/
          .test(text);
      const usesUrl = params.some((p) =>
        new RegExp(`\\b${p.name}\\b`).test(text.split("\n").slice(1).join("\n")));
      if (!validated && usesUrl) {
        this.emit("SW-134", unit, fn,
          `deep-link handler '${name}' uses the URL without host/path validation`,
          "POTENTIAL", 60);
      }
    }
    if (/userContentController/.test(name) &&
        params.some((p) => /WKScriptMessage/.test(p.type))) {
      const originChecked =
        /frameInfo|securityOrigin|isMainFrame/.test(text);
      if (!originChecked) {
        this.emit("SW-135", unit, fn,
          "WKScriptMessageHandler does not verify frameInfo/security origin",
          "POTENTIAL", 60);
      }
    }
    // allocate without deallocate in the same function
    if (/\.allocate\s*\(\s*capacity\s*:/.test(text) &&
        !/\.deallocate\s*\(/.test(text)) {
      this.emit("SW-118", unit, fn,
        `UnsafeMutablePointer.allocate in '${name}' has no matching deallocate in the same function`,
        "POTENTIAL", 60);
    }
  }

  checkRetainCycle(
    ctx: SwCtx, at: SwNode, closure: SwNode, stored: boolean,
  ): void {
    if (!stored || ctx.summaryMode) return;
    const captures = (closure.extra?.captures as string[] | undefined) ??
      [];
    if (captures.some((c) => /weak\s+self|unowned\s+self/.test(c))) {
      if (captures.some((c) => /unowned\s+self/.test(c))) {
        this.emit("SW-124", ctx.unit, at,
          "closure captures [unowned self] — lifetime not provable from supplied code",
          "POTENTIAL", 55);
      }
      return;
    }
    const usesSelf = swSubtreeHas(closure, (n) =>
      n.kind === "name" && n.name === "self");
    if (usesSelf && ctx.enclosingType) {
      this.emit("SW-123", ctx.unit, at,
        "stored/escaping closure captures self strongly without [weak self] — potential retain cycle",
        "POTENTIAL", 60);
    }
  }

  checkSecretAssignment(
    ctx: SwCtx, node: SwNode, name: string, val: ValInfo,
    initNode: SwNode | undefined,
  ): void {
    if (ctx.summaryMode || !initNode) return;
    if (initNode.kind === "literal" &&
        initNode.extra?.literalKind === "str" &&
        !initNode.extra?.hasInterp) {
      const literal = initNode.value ?? "";
      if (SW_SECRET_NAME.test(name) && literal.length >= 6 &&
          !SW_PLACEHOLDER.test(literal)) {
        this.emit("SRC-001", ctx.unit, node,
          `hardcoded secret assigned to '${name}' (value redacted)`,
          "CONFIRMED", 90);
      }
    }
    if (SW_SECRET_NAME.test(name) &&
        /UUID\s*\(\s*\)/.test(swiftExprText(initNode))) {
      this.emit("SW-139", ctx.unit, node,
        `'${name}' is a UUID used as a security token`,
        "OBSERVATION", 55);
    }
    void val;
  }

  cloneEnv(env: Env): Env { return new Map(env); }
  mergeInto(env: Env, branch: Env): void {
    for (const [k, v] of branch) {
      const existing = env.get(k);
      if (!existing || (v.tainted && !existing.tainted)) {
        env.set(k, v);
      }
    }
  }

  walkChildren(n: SwNode, env: Env, ctx: SwCtx): void {
    for (const child of n.children) {
      this.walkStatement(child, env, ctx);
    }
  }

  walkStatement(n: SwNode, env: Env, ctx: SwCtx): void {
    if (!n) return;
    switch (n.kind) {
      case "block": case "accessorBlock": case "unit": {
        for (const child of n.children) {
          this.walkStatement(child, env, ctx);
        }
        return;
      }
      case "accessor": {
        const accEnv = this.cloneEnv(env);
        this.walkChildren(n, accEnv, ctx);
        this.mergeInto(env, accEnv);
        return;
      }
      case "exprStmt": {
        const inner = n.children[0];
        const prev = ctx.statementCall;
        if (inner?.kind === "call") ctx.statementCall = inner;
        if (inner) this.evalExpr(inner, env, ctx);
        ctx.statementCall = prev;
        return;
      }
      case "propertyDecl": {
        for (const binding of n.children) {
          this.walkBinding(binding, env, ctx);
        }
        return;
      }
      case "binding": {
        this.walkBinding(n, env, ctx);
        return;
      }
      case "if": case "guard": case "while": {
        const branchEnv = this.cloneEnv(env);
        for (const child of n.children) {
          if (child.kind === "block") {
            const inner = this.cloneEnv(branchEnv);
            this.walkStatement(child, inner, ctx);
            this.mergeInto(env, inner);
          } else if (child.kind === "if") {
            this.walkStatement(child, branchEnv, ctx);
          } else if (child.kind === "binding") {
            this.walkBinding(child, branchEnv, ctx);
            this.mergeInto(env, branchEnv);
          } else {
            // condition: host/bounds validation recognition
            const condText = swiftExprText(child);
            if (/\.host\s*==|allowedHosts|allowlist/i.test(condText)) {
              ctx.hostValidated = true;
            }
            if (/indices\.contains|\.count\s*>/.test(condText)) {
              ctx.boundsGuarded = true;
            }
            this.evalExpr(child, branchEnv, ctx);
          }
        }
        return;
      }
      case "for": {
        const seq = n.children.find((c) => c.kind !== "block");
        const seqVal = seq ? this.evalExpr(seq, env, ctx) : {};
        const loopEnv = this.cloneEnv(env);
        const pattern = String(n.extra?.pattern ?? "");
        for (const name of pattern.split(/[(),\s]+/).filter(Boolean)) {
          loopEnv.set(name, { ...seqVal });
        }
        for (const child of n.children) {
          if (child.kind === "block") {
            this.walkStatement(child, loopEnv, ctx);
          }
        }
        this.mergeInto(env, loopEnv);
        return;
      }
      case "switch": {
        const scrutinee = n.children[0];
        if (scrutinee) this.evalExpr(scrutinee, env, ctx);
        for (const child of n.children.slice(1)) {
          const caseEnv = this.cloneEnv(env);
          for (const part of child.children) {
            if (part.kind === "block") {
              this.walkStatement(part, caseEnv, ctx);
            } else {
              this.evalExpr(part, caseEnv, ctx);
            }
          }
          this.mergeInto(env, caseEnv);
        }
        return;
      }
      case "do": {
        for (const child of n.children) {
          if (child.kind === "catch") {
            const catchEnv = this.cloneEnv(env);
            catchEnv.set("error", {
              dynamic: true, typeName: "Error",
              tainted: "thrown error (external data possible)",
            });
            this.walkChildren(child, catchEnv, ctx);
            this.mergeInto(env, catchEnv);
          } else {
            this.walkStatement(child, env, ctx);
          }
        }
        return;
      }
      case "return": case "throw": {
        if (n.children[0]) {
          const val = this.evalExpr(n.children[0], env, ctx);
          if (n.kind === "return") ctx.returnVals.push(val);
        }
        return;
      }
      case "defer": case "labeled": case "repeatWhile": {
        this.walkChildren(n, env, ctx);
        return;
      }
      case "funcDecl": {
        // nested function: analyze with its own params
        const fnCtx = this.funcCtx(ctx.unit, n, ctx.summaryMode,
          ctx.summary);
        fnCtx.enclosingType = ctx.enclosingType;
        const fnEnv = this.paramEnv(n, ctx.summaryMode);
        for (const [k, v] of env) {
          if (!fnEnv.has(k)) fnEnv.set(k, v);
        }
        const body = n.children.find((c) => c.kind === "block");
        if (body) this.walkStatement(body, fnEnv, fnCtx);
        return;
      }
      case "typeDecl": {
        // members are analyzed via unit.functions/properties
        return;
      }
      default: {
        for (const child of n.children) {
          if (["block", "exprStmt", "propertyDecl", "if", "guard",
               "for", "while", "switch", "do", "return", "throw",
               "defer", "binding"].includes(child.kind)) {
            this.walkStatement(child, env, ctx);
          } else {
            this.evalExpr(child, env, ctx);
          }
        }
        return;
      }
    }
  }

  walkBinding(n: SwNode, env: Env, ctx: SwCtx): void {
    const init = n.children.find((c) => c.kind !== "accessorBlock");
    const name = n.name ?? "";
    if (init) {
      const val = this.evalExpr(init, env, ctx);
      if (name) {
        this.checkSecretAssignment(ctx, n, name, val, init);
        if (init.kind === "closure" && ctx.enclosingType) {
          // local closure is not stored unless it escapes later;
          // property bindings are handled in analyzeUnit.
        }
        env.set(name, {
          ...val,
          typeName: String(n.extra?.type ?? val.typeName ?? ""),
          secret: SW_SECRET_NAME.test(name) || val.secret,
        });
      }
    }
    const accessor = n.children.find(
      (c) => c.kind === "accessorBlock");
    if (accessor) this.walkStatement(accessor, env, ctx);
  }

  evalExpr(n: SwNode, env: Env, ctx: SwCtx): ValInfo {
    if (!n) return {};
    switch (n.kind) {
      case "literal": {
        if (n.extra?.literalKind === "str") {
          const holes = n.children;
          let tainted: string | undefined;
          let dynamic = false;
          for (const hole of holes) {
            const hv = this.evalExpr(hole, env, ctx);
            if (hv.tainted) tainted = hv.tainted;
            if (hv.dynamic || hv.tainted) dynamic = true;
          }
          const parts = (n.extra?.interpParts as string[]) ?? [];
          return {
            constStr: holes.length ? undefined : (n.value ?? ""),
            dynamic: dynamic || holes.length > 0,
            tainted,
            typeName: "String",
            secret: SW_SECRET_NAME.test(parts.join(" ")),
          };
        }
        if (n.extra?.literalKind === "num") {
          return { constStr: n.value, numeric: true,
            typeName: "Int" };
        }
        return { constStr: n.value };
      }
      case "name": {
        const name = n.name ?? "";
        const known = env.get(name) ?? this.globalEnv.get(name);
        if (known) return { ...known };
        return {
          dynamic: false,
          secret: SW_SECRET_NAME.test(name),
          typeName: /^[A-Z]/.test(name) ? name : "",
        };
      }
      case "implicitMember":
        return { constStr: `.${n.name ?? ""}` };
      case "member": {
        const recv = n.children[0];
        const recvVal = recv ? this.evalExpr(recv, env, ctx) : {};
        const text = swiftExprText(n);
        const member = n.name ?? "";
        // taint sources
        if (/UIPasteboard\.general\.(string|strings|data|items)/.test(text) ||
            /NSPasteboard\.general/.test(text)) {
          return { tainted: "pasteboard contents", dynamic: true,
            fromSource: true, typeName: "String" };
        }
        if (/ProcessInfo\.processInfo\.environment/.test(text)) {
          return { tainted: "environment variable", dynamic: true,
            fromSource: true };
        }
        if (/CommandLine\.arguments/.test(text)) {
          return { tainted: "command line arguments", dynamic: true,
            fromSource: true };
        }
        if (member === "body" &&
            /WKScriptMessage|message/.test(swiftExprText(recv))) {
          return { tainted: "WKWebView script message", dynamic: true,
            fromSource: true };
        }
        if (["standardizedFileURL", "resolvingSymlinksInPath",
             "canonicalized"].includes(member)) {
          return { ...recvVal, canonical: true, sanitized: true,
            tainted: undefined };
        }
        if (member === "lastPathComponent") {
          return { ...recvVal, sanitized: true,
            tainted: undefined, typeName: "String" };
        }
        if (SW_SECRET_NAME.test(member)) {
          return { ...recvVal, secret: true };
        }
        return { ...recvVal };
      }
      case "index": {
        const base = this.evalExpr(n.children[0], env, ctx);
        for (const argNode of n.children.slice(1)) {
          const argVal = this.evalExpr(argNode, env, ctx);
          if (argVal.tainted && argVal.numeric &&
              !ctx.boundsGuarded && !ctx.summaryMode) {
            this.emit("SW-145", ctx.unit, n,
              `subscript index from ${argVal.tainted} without a bounds check`,
              "POTENTIAL", 55);
          }
          if (argVal.tainted && !argVal.numeric) {
            return { ...base, tainted: argVal.tainted,
              dynamic: true };
          }
        }
        return { ...base };
      }
      case "forceUnwrap": {
        const inner = this.evalExpr(n.children[0], env, ctx);
        const innerText = swiftExprText(n.children[0]);
        if (!ctx.summaryMode &&
            (inner.tainted || inner.fromSource ||
             (/URL\s*\(\s*string\s*:/.test(innerText) &&
              inner.dynamic))) {
          this.emit("SW-121", ctx.unit, n,
            `force unwrap of externally derived optional (${innerText.slice(0, 80)})`,
            "POTENTIAL", 60);
        }
        return { ...inner };
      }
      case "unary": {
        const inner = this.evalExpr(n.children[0], env, ctx);
        return { ...inner };
      }
      case "try": {
        const innerNode = n.children[0];
        const inner = this.evalExpr(innerNode, env, ctx);
        if (n.extra?.suffix === "!" && !ctx.summaryMode &&
            (inner.tainted || inner.fromSource ||
             /decode|propertyList|unarchivedObject|JSONSerialization/
               .test(swiftExprText(innerNode)))) {
          this.emit("SW-144", ctx.unit, n,
            "try! on decoding/parsing external data — crash on hostile input",
            "POTENTIAL", 60);
        }
        return { ...inner };
      }
      case "await": {
        return this.evalExpr(n.children[0], env, ctx);
      }
      case "paren": {
        return this.evalExpr(n.children[0], env, ctx);
      }
      case "tuple": case "array": case "dict": {
        let tainted: string | undefined;
        let dynamic = false;
        for (const child of n.children) {
          const v = this.evalExpr(
            child.kind === "arg" || child.kind === "dictEntry"
              ? child.children[child.children.length - 1]
              : child, env, ctx);
          if (v.tainted) tainted = v.tainted;
          if (v.dynamic) dynamic = true;
          if (child.kind === "dictEntry" && child.children[0]) {
            this.evalExpr(child.children[0], env, ctx);
          }
        }
        return { tainted, dynamic,
          typeName: n.kind === "array" ? "Array" : "Dictionary" };
      }
      case "binary": {
        const op = String(n.extra?.op ?? "");
        const left = this.evalExpr(n.children[0], env, ctx);
        const right = this.evalExpr(n.children[1], env, ctx);
        if (op === "==" || op === "!=") {
          const leftText = swiftExprText(n.children[0]);
          const rightText = swiftExprText(n.children[1]);
          const secretSide =
            (SW_SECRET_NAME.test(leftText) &&
             !/hash|digest/i.test(leftText)) ||
            (SW_SECRET_NAME.test(rightText) &&
             !/hash|digest/i.test(rightText));
          const dynamicSide = left.dynamic || right.dynamic ||
            left.tainted || right.tainted;
          if (secretSide && dynamicSide && !ctx.summaryMode &&
              left.constStr === undefined &&
              right.constStr === undefined) {
            this.emit("SW-155", ctx.unit, n,
              "plaintext secret compared with == (timing/storage risk)",
              "POTENTIAL", 55);
          }
          return { typeName: "Bool" };
        }
        if (op === "+" ) {
          const constStr =
            left.constStr !== undefined &&
            right.constStr !== undefined
              ? left.constStr + right.constStr : undefined;
          return {
            constStr,
            dynamic: constStr === undefined &&
              (left.dynamic || right.dynamic ||
               !!left.tainted || !!right.tainted ||
               left.constStr === undefined ||
               right.constStr === undefined),
            tainted: left.tainted ?? right.tainted,
            secret: left.secret || right.secret,
            typeName: "String",
          };
        }
        if (op === "??") {
          return {
            ...left,
            tainted: left.tainted ?? right.tainted,
            dynamic: left.dynamic || right.dynamic,
          };
        }
        return {
          tainted: left.tainted ?? right.tainted,
          dynamic: left.dynamic || right.dynamic,
          numeric: left.numeric && right.numeric,
          secret: left.secret || right.secret,
        };
      }
      case "ternary": {
        this.evalExpr(n.children[0], env, ctx);
        const a = this.evalExpr(n.children[1], env, ctx);
        const b = n.children[2]
          ? this.evalExpr(n.children[2], env, ctx) : {};
        return { ...a, tainted: a.tainted ?? b.tainted,
          dynamic: a.dynamic || b.dynamic };
      }
      case "assign": {
        return this.evalAssign(n, env, ctx);
      }
      case "closure": {
        return this.evalClosure(n, env, ctx, false);
      }
      case "call": {
        return this.checkCall(n, env, ctx);
      }
      case "macroCall": {
        for (const arg of n.children) {
          if (arg.kind === "arg") {
            this.evalExpr(arg.children[0], env, ctx);
          } else if (arg.kind === "closure") {
            this.evalClosure(arg, env, ctx, false);
          }
        }
        return { dynamic: true };
      }
      case "generic": {
        return this.evalExpr(n.children[0], env, ctx);
      }
      case "keyPath": case "typeRef": {
        return { constStr: n.name ?? "" };
      }
      default: {
        let result: ValInfo = {};
        for (const child of n.children) {
          const v = this.evalExpr(child, env, ctx);
          if (v.tainted) result = { ...result, tainted: v.tainted,
            dynamic: true };
        }
        return result;
      }
    }
  }

  evalClosure(
    n: SwNode, env: Env, ctx: SwCtx, escaping: boolean,
    paramTaint?: string,
  ): ValInfo {
    const closureEnv = this.cloneEnv(env);
    const params = (n.extra?.params as string[] | undefined) ?? [];
    for (const p of params) {
      closureEnv.set(p, paramTaint
        ? { tainted: paramTaint, dynamic: true, fromSource: true }
        : { dynamic: true });
    }
    if (escaping) this.checkRetainCycle(ctx, n, n, true);
    const body = n.children.find((c) => c.kind === "block");
    const closureCtx: SwCtx = {
      ...ctx, closureDepth: ctx.closureDepth + 1,
      returnVals: [],
    };
    // captured inits
    for (const child of n.children) {
      if (child.kind !== "block") this.evalExpr(child, env, ctx);
    }
    if (body) this.walkStatement(body, closureEnv, closureCtx);
    const rv = closureCtx.returnVals[0];
    return rv ? { ...rv } : { dynamic: true };
  }

  evalAssign(n: SwNode, env: Env, ctx: SwCtx): ValInfo {
    const target = n.children[0];
    const valueNode = n.children[1];
    if (!valueNode) return {};
    const val = this.evalExpr(valueNode, env, ctx);
    const targetText = swiftExprText(target);
    const memberName = target.kind === "member"
      ? (target.name ?? "") : "";
    const targetName = target.kind === "name"
      ? (target.name ?? "") : memberName;
    if (!ctx.summaryMode) {
      // pasteboard secret copy
      if (/UIPasteboard\.general\.(string|strings|data|items|image|url)/
            .test(targetText) &&
          (val.secret || SW_SECRET_NAME.test(swiftExprText(valueNode)))) {
        this.emit("SW-133", ctx.unit, n,
          "sensitive value assigned to UIPasteboard.general",
          "POTENTIAL", 65);
      }
      // XMLParser external entities
      if (memberName === "shouldResolveExternalEntities" &&
          valueNode.value === "true") {
        this.emit("SW-149", ctx.unit, n,
          "XMLParser.shouldResolveExternalEntities = true (XXE)",
          "CONFIRMED", 85);
      }
      // TLS minimum version
      if (memberName === "tlsMinimumSupportedProtocolVersion" &&
          /\.TLSv1[01]\b|\.SSLv3\b|TLSv10|TLSv11/.test(
            swiftExprText(valueNode))) {
        this.emit("SW-137", ctx.unit, n,
          `tlsMinimumSupportedProtocolVersion set below TLS 1.2 (${swiftExprText(valueNode)})`,
          "CONFIRMED", 85);
      }
      // ATS arbitrary loads in code
      if (/allowsArbitraryLoads/.test(targetText) &&
          valueNode.value === "true") {
        this.emit("SRC-124", ctx.unit, n,
          "allowsArbitraryLoads = true disables ATS",
          "CONFIRMED", 85);
      }
      // LAContext reuse duration
      if (memberName ===
            "touchIDAuthenticationAllowableReuseDuration") {
        const num = Number(valueNode.value);
        if (Number.isFinite(num) && num > 30) {
          this.emit("SW-132", ctx.unit, n,
            `touchIDAuthenticationAllowableReuseDuration = ${num}s`,
            "OBSERVATION", 55);
        }
      }
      // Process launchPath / executableURL / arguments
      const recvText = target.kind === "member"
        ? swiftExprText(target.children[0]) : "";
      const recvVal = recvText
        ? env.get(recvText.split(".").pop() ?? "") : undefined;
      if (["launchPath", "executableURL"].includes(memberName) &&
          (recvVal?.typeName === "Process" ||
           /process|task/i.test(recvText))) {
        this.taintSink("SW-102", ctx, n, val,
          `Process.${memberName}`);
      }
      if (memberName === "arguments" &&
          (recvVal?.typeName === "Process" ||
           /process|task/i.test(recvText))) {
        if (val.tainted && !val.sanitized) {
          this.taintSink("SW-102", ctx, n, val,
            "Process.arguments");
        }
      }
      // stored closure retain cycle: self.handler = { self... }
      if (valueNode.kind === "closure" &&
          (target.kind === "member" ||
           this.storedProps.get(ctx.enclosingType)
             ?.some((p) => p.name === targetName))) {
        this.checkRetainCycle(ctx, n, valueNode, true);
      }
      this.checkSecretAssignment(ctx, n, targetName, val, valueNode);
    }
    if (target.kind === "name" && targetName) {
      env.set(targetName, {
        ...val,
        secret: SW_SECRET_NAME.test(targetName) || val.secret,
      });
    }
    return val;
  }

  checkCall(n: SwNode, env: Env, ctx: SwCtx): ValInfo {
    const callee = n.children[0];
    const name = swCalleeName(callee);
    const receiver = swReceiverText(callee);
    const calleeText = swiftExprText(callee);
    const argNodes = swArgs(n);
    const labels = n.children.slice(1).map(
      (a) => String(a.extra?.label ?? ""));
    const isNetworkCompletion =
      ["dataTask", "downloadTask", "uploadTask", "data", "download"]
        .includes(name) && /URLSession|session/i.test(receiver + name);
    const argVals: ValInfo[] = argNodes.map((arg, idx) => {
      if (!arg) return {};
      if (arg.kind === "closure") {
        const escaping = ["async", "sync", "addObserver", "sink",
          "store", "animate", "dataTask", "downloadTask",
          "uploadTask", "onOpenURL", "task", "detached"]
          .includes(name) || labels[idx] === "perform" ||
          /completion|handler/i.test(labels[idx]);
        return this.evalClosure(arg, env, ctx, escaping,
          isNetworkCompletion ? "network response" : undefined);
      }
      return this.evalExpr(arg, env, ctx);
    });
    const arg0 = argVals[0] ?? {};
    const arg0Node = argNodes[0];
    const emit = (
      ruleId: string, note: string,
      classification: SwiftClassification = "POTENTIAL",
      confidence?: number,
    ) => {
      if (!ctx.summaryMode) {
        this.emit(ruleId, ctx.unit, n, note, classification,
          confidence);
      }
    };
    const lineText = ctx.unit.lines[n.line - 1] ?? "";

    /* ---- sources / sanitizers / constructors ---- */
    if (name === "string" && /UserDefaults/.test(receiver) ||
        name === "object" && /UserDefaults/.test(receiver) ||
        name === "data" && /UserDefaults/.test(receiver)) {
      return { tainted: "UserDefaults value (external state)",
        dynamic: true, fromSource: true };
    }
    if (/^(sanitize|validate|escape|encode|percentEncode|addingPercentEncoding|htmlEscape|sqlEscape)$/i
          .test(name) ||
        name === "addingPercentEncoding") {
      return { ...arg0, sanitized: true, tainted: undefined };
    }
    if (["Int", "UInt", "Double", "Float", "Bool"].includes(name) &&
        callee.kind === "name") {
      return { numeric: true, dynamic: false, typeName: name };
    }
    if (name === "URL" && labels[0] === "string") {
      return { ...arg0, typeName: "URL",
        constStr: arg0.constStr };
    }
    if (name === "URL" && labels[0] === "fileURLWithPath") {
      this.taintSink("SW-103", ctx, n, arg0,
        "URL(fileURLWithPath:)");
      return { ...arg0, typeName: "URL" };
    }
    if (name === "standardizedFileURL" ||
        name === "resolvingSymlinksInPath" ||
        name === "canonicalized") {
      return { ...this.evalExpr(callee.children[0], env, ctx),
        canonical: true, sanitized: true, tainted: undefined };
    }
    if (name === "appendingPathComponent") {
      const recvVal = callee.kind === "member"
        ? this.evalExpr(callee.children[0], env, ctx) : {};
      const recvText = receiver;
      if (/temporaryDirectory|NSTemporaryDirectory/.test(recvText) &&
          arg0.constStr !== undefined &&
          !/UUID/.test(swiftExprText(arg0Node))) {
        emit("SW-125",
          `predictable temporary file name '${arg0.constStr}'`,
          "POTENTIAL", 65);
      }
      if (arg0.tainted && !arg0.sanitized &&
          !recvVal.canonical) {
        // path component from input: traversal if it can contain /
        if (!/lastPathComponent/.test(swiftExprText(arg0Node))) {
          this.taintSink("SW-103", ctx, n, arg0,
            "appendingPathComponent");
        }
      }
      return { ...recvVal,
        tainted: arg0.sanitized ? recvVal.tainted
          : (arg0.tainted ?? recvVal.tainted),
        sanitized: arg0.sanitized && !recvVal.tainted,
        dynamic: true, typeName: "URL" };
    }

    /* ---- secrets / crypto ---- */
    if (["CC_MD5", "CC_SHA1"].includes(name) ||
        (name === "hash" &&
         /Insecure\.(MD5|SHA1)/.test(receiver))) {
      emit("SRC-013", `${calleeText} weak hash`, "CONFIRMED", 85);
      if (arg0.secret || SW_SECRET_NAME.test(
            swiftExprText(arg0Node))) {
        emit("SRC-123",
          "weak hash applied to a password/secret value",
          "CONFIRMED", 85);
        emit("SW-115",
          "password hashed with a plain fast hash, no salt/KDF",
          "POTENTIAL", 70);
      }
      return { dynamic: true };
    }
    if (name === "hash" && /SHA256|SHA384|SHA512/.test(receiver)) {
      if (arg0.secret || SW_SECRET_NAME.test(
            swiftExprText(arg0Node))) {
        emit("SW-115",
          "password hashed with plain SHA-256, no salt/KDF",
          "POTENTIAL", 70);
      }
      return { dynamic: true };
    }
    if (["arc4random", "arc4random_uniform", "arc4random_buf"]
          .includes(name)) {
      // context: assigned to / used as a token — checked via the
      // surrounding line + argument names
      if (/token|password|otp|secret|session|key/i.test(lineText)) {
        emit("SRC-123",
          `${name} used for a security value`, "CONFIRMED", 80);
        emit("SW-110",
          `${name} is not a CSPRNG for tokens`, "POTENTIAL", 70);
      }
      return { weakRandom: true, numeric: true, dynamic: true };
    }
    if (name === "random" &&
        /^(Int|UInt|Double|Float|Bool|CGFloat)$/.test(receiver)) {
      if (/token|password|otp|secret|session|key|code/i
            .test(lineText)) {
        emit("SW-110",
          `${receiver}.random used for a security value`,
          "POTENTIAL", 70);
      }
      return { weakRandom: true, numeric: true, dynamic: true };
    }
    if (name === "CCCrypt" || name === "CCCryptorCreate") {
      const text = swiftExprText(n) + lineText;
      if (/kCCAlgorithmDES|kCCAlgorithmRC4|kCCOptionECBMode/
            .test(text)) {
        emit("SW-111",
          "CommonCrypto DES/RC4/ECB weak cipher/mode",
          "CONFIRMED", 85);
      }
      const ivNode = argNodes.find((a, i) =>
        labels[i] === "iv") ?? argNodes[5];
      const ivText = swiftExprText(ivNode);
      if (/Data\s*\(\s*repeating\s*:\s*0|\"[^\"]*\"\.data|zeroIV|staticIV|fixedIV/
            .test(ivText + lineText)) {
        emit("SW-112", "static/zero IV for CBC encryption",
          "CONFIRMED", 80);
      }
      return { dynamic: true };
    }
    if (name === "seal" && /AES\.GCM|ChaChaPoly/.test(receiver)) {
      const nonceNode = swArg(n, "nonce");
      if (nonceNode) {
        const nonceText = this.queryText(nonceNode, env, ctx);
        if (/Nonce\s*\(\s*data\s*:\s*Data\s*\(\s*repeating|Nonce\s*\(\s*data\s*:\s*\"|staticNonce|fixedNonce|reusedNonce/
              .test(nonceText)) {
          emit("SW-113",
            "AES-GCM/ChaChaPoly sealed with a static nonce",
            "CONFIRMED", 85);
        }
      }
      return { dynamic: true };
    }
    if (name === "SymmetricKey" && labels[0] === "data") {
      const text = swiftExprText(arg0Node);
      if (arg0.constStr !== undefined ||
          /Data\s*\(\s*base64Encoded\s*:\s*\"|\"[^\"]+\"\.data|Array\s*\(\s*\"/.test(text)) {
        emit("SW-114",
          "SymmetricKey built from hardcoded key data (redacted)",
          "CONFIRMED", 90);
      }
      return { secret: true, typeName: "SymmetricKey" };
    }
    if (name === "CCKeyDerivationPBKDF" ||
        /PBKDF2|pbkdf2/.test(name)) {
      const roundsNode = argNodes.find((a, i) =>
        /rounds|iterations/i.test(labels[i])) ??
        argNodes.filter((a) =>
          a?.kind === "literal" &&
          a.extra?.literalKind === "num" &&
          Number(a.value) >= 100)
          .sort((a, b) => Number(b.value) - Number(a.value))[0] ??
        argNodes[argNodes.length - 1];
      const rounds = Number(roundsNode?.value);
      if (Number.isFinite(rounds) && rounds > 0 &&
          rounds < 100000) {
        emit("SW-116",
          `PBKDF2 rounds = ${rounds} (below 100,000)`,
          "CONFIRMED", 80);
      }
      return { dynamic: true };
    }
    if (["SecKeyVerifySignature", "isValidSignature",
         "verifySignature"].includes(name)) {
      if (ctx.statementCall === n) {
        emit("SW-117",
          "signature verification result is discarded",
          "CONFIRMED", 80);
      }
      return { typeName: "Bool" };
    }
    if (name === "SecTrustEvaluate" ||
        name === "SecTrustEvaluateWithError") {
      if (ctx.statementCall === n) {
        emit("SW-138",
          "SecTrustEvaluate result is discarded",
          "CONFIRMED", 80);
      }
      return { typeName: "Bool" };
    }

    /* ---- injection sinks ---- */
    const sqlSinkNames = [
      "executeQuery", "executeUpdate", "executeStatements",
      "sqlite3_prepare_v2", "sqlite3_prepare", "sqlite3_exec",
      "fetchAll", "fetchOne", "execute", "run",
    ];
    if (sqlSinkNames.includes(name)) {
      const sqlNode = swArg(n, "sql") ?? arg0Node;
      const sqlVal = swArg(n, "sql")
        ? argVals[labels.indexOf("sql")] : arg0;
      const sqlText = swiftExprText(sqlNode);
      const looksSql = SW_SQL_TEXT.test(sqlText) ||
        SW_SQL_TEXT.test(sqlVal?.constStr ?? "") ||
        /db|database|sqlite|queue/i.test(receiver);
      const hasBoundArgs = labels.some((l) =>
        ["arguments", "values", "parameters"].includes(l));
      if (looksSql && sqlVal &&
          (sqlVal.tainted || sqlVal.dynamic) &&
          sqlVal.constStr === undefined && !hasBoundArgs) {
        this.taintSink("SW-101", ctx, n, sqlVal,
          `${name} SQL execution`);
      }
      return { dynamic: true };
    }
    if (name === "Process" && callee.kind === "name") {
      return { typeName: "Process" };
    }
    if (["launch", "run"].includes(name) &&
        /process|task/i.test(receiver)) {
      return {};
    }
    if (["strcpy", "strcat", "sprintf", "vsprintf", "gets"]
          .includes(name)) {
      emit("SW-147", `unsafe C string function ${name}()`,
        "CONFIRMED", 85);
      return {};
    }
    if (["dlopen", "NSClassFromString", "NSSelectorFromString"]
          .includes(name)) {
      this.taintSink("SW-148", ctx, n, arg0, `${name} dynamic load`);
      return { dynamic: true };
    }
    if (name === "NSPredicate" && labels[0] === "format") {
      if ((arg0.tainted || arg0.dynamic) &&
          arg0.constStr === undefined) {
        this.taintSink("SW-150", ctx, n, arg0,
          "NSPredicate(format:)");
      }
      return { dynamic: true };
    }
    if (name === "evaluateScript") {
      this.taintSink("SW-151", ctx, n, arg0,
        "JSContext.evaluateScript");
      return { dynamic: true };
    }
    if (name === "evaluateJavaScript") {
      if ((arg0.tainted || arg0.dynamic) &&
          arg0.constStr === undefined) {
        this.taintSink("SRC-121", ctx, n, arg0,
          "WKWebView.evaluateJavaScript");
      }
      return { dynamic: true };
    }
    if (name === "loadHTMLString") {
      const baseVal = argVals[labels.indexOf("baseURL")] ?? {};
      if ((arg0.tainted || arg0.dynamic) &&
          arg0.constStr === undefined) {
        this.taintSink("SW-136", ctx, n, arg0,
          "WKWebView.loadHTMLString HTML");
      } else if (baseVal.tainted) {
        this.taintSink("SW-136", ctx, n, baseVal,
          "WKWebView.loadHTMLString baseURL");
      }
      return {};
    }
    if (name === "load" && /webView|wkWebView/i.test(receiver)) {
      const text = swiftExprText(arg0Node);
      if (/http:\/\//.test(text) ||
          (arg0.constStr ?? "").startsWith("http://")) {
        emit("SW-154", "WKWebView loads a cleartext HTTP page",
          "POTENTIAL", 70);
      }
      return {};
    }
    if (name === "addScriptMessageHandler" ||
        (name === "add" && /userContentController/i.test(receiver))) {
      const handlerType = swiftExprText(arg0Node);
      const handlerUnit = this.units.find((u) =>
        u.functions.some((f) =>
          /userContentController/.test(f.name ?? "") &&
          f.extra?.enclosing));
      const handlerFn = handlerUnit?.functions.find((f) =>
        /userContentController/.test(f.name ?? ""));
      if (handlerFn && handlerUnit) {
        const text = this.functionText(handlerUnit, handlerFn);
        if (!/frameInfo|securityOrigin|isMainFrame/.test(text)) {
          emit("SW-135",
            `script message handler (${handlerType.slice(0, 40)}) does not verify message origin`,
            "POTENTIAL", 60);
        }
      }
      return {};
    }
    if (name === "onOpenURL") {
      const closure = argNodes.find((a) => a?.kind === "closure");
      if (closure) {
        const text = ctx.unit.lines.slice(
          Math.max(0, n.line - 1),
          Math.min(ctx.unit.lines.length, swMaxLine(closure)))
          .join("\n");
        if (!/\.host\s*==|\.scheme\s*==|allowlist|allowedHosts/
              .test(text)) {
          emit("SW-134",
            "onOpenURL handler uses the deep-link URL without host/path validation",
            "POTENTIAL", 60);
        }
      }
      return {};
    }

    /* ---- network ---- */
    if (["data", "dataTask", "download", "downloadTask",
         "upload", "uploadTask"].includes(name) &&
        /URLSession|session/i.test(receiver)) {
      const urlNode = swArg(n, "from") ?? swArg(n, "with") ??
        arg0Node;
      const urlVal = argVals[labels.indexOf(
        labels.includes("from") ? "from" : "with")] ?? arg0;
      const urlText = swiftExprText(urlNode);
      if (!ctx.hostValidated &&
          urlVal.constStr === undefined &&
          !/^URL\s*\(\s*string\s*:\s*"https:\/\//.test(urlText)) {
        this.taintSink("SW-105", ctx, n, urlVal,
          "URLSession fetch");
      }
      return { tainted: "network response", dynamic: true,
        fromSource: true };
    }
    if (name === "open" &&
        /UIApplication\.shared|NSWorkspace\.shared|openURL/.test(
          receiver + calleeText) ||
        name === "openURL") {
      if (!ctx.hostValidated && arg0.constStr === undefined &&
          !/^URL\s*\(\s*string\s*:\s*"https:\/\//.test(
            swiftExprText(arg0Node))) {
        this.taintSink("SW-104", ctx, n, arg0, "openURL");
      }
      return {};
    }

    if (name === "hasPrefix") {
      const recvVal = callee.kind === "member"
        ? this.evalExpr(callee.children[0], env, ctx) : {};
      if ((recvVal.tainted || recvVal.dynamic) &&
          /^https?:\/\//.test(arg0.constStr ?? "")) {
        emit("SW-108",
          "URL/host validated by hasPrefix string check (bypassable)",
          "POTENTIAL", 60);
      }
      return { typeName: "Bool" };
    }

    /* ---- filesystem ---- */
    if (["contents", "createFile", "removeItem", "moveItem",
         "copyItem"].includes(name) &&
        /FileManager/.test(receiver)) {
      const pathVal = argVals[labels.findIndex((l) =>
        ["atPath", "at", "to", "toPath"].includes(l))] ?? arg0;
      const destructive = ["removeItem", "moveItem"].includes(name);
      if (pathVal.tainted && !pathVal.canonical &&
          !pathVal.sanitized) {
        this.taintSink(destructive ? "SW-157" : "SW-103",
          ctx, n, pathVal, `FileManager.${name}`);
      }
      if (name === "createFile") {
        const text = swiftExprText(n);
        if (/NSFileProtectionNone|\.protectionKey\s*:\s*\.none|FileProtectionType\.none/
              .test(text)) {
          emit("SW-126",
            "createFile with NSFileProtectionNone",
            "CONFIRMED", 80);
        }
      }
      return { dynamic: true };
    }
    if ((name === "Data" && labels[0] === "contentsOf") ||
        (name === "String" && labels[0] === "contentsOfFile") ||
        (name === "FileHandle" &&
         labels.some((l) => /forReadingAtPath|forUpdatingAtPath/
           .test(l)))) {
      if (arg0.tainted && !arg0.canonical && !arg0.sanitized) {
        this.taintSink("SW-103", ctx, n, arg0,
          `${name} file read`);
      }
      return { tainted: "file input", dynamic: true,
        fromSource: true };
    }
    if (name === "write" && labels[0] === "to") {
      const recvVal = callee.kind === "member"
        ? this.evalExpr(callee.children[0], env, ctx) : {};
      const optionsText = swiftExprText(swArg(n, "options"));
      if ((recvVal.secret || arg0.tainted) &&
          !/completeFileProtection|completeUnlessOpen|completeUntilFirstUserAuthentication/
            .test(optionsText)) {
        // only when the receiver looks like secret data
        if (recvVal.secret ||
            SW_SECRET_NAME.test(receiver)) {
          emit("SW-126",
            "sensitive data written without complete file protection",
            "POTENTIAL", 60);
        }
      }
      return {};
    }
    if (name === "NSTemporaryDirectory") {
      return { constStr: "/tmp/", typeName: "String" };
    }

    /* ---- storage ---- */
    if (name === "set" && /UserDefaults|defaults/i.test(receiver)) {
      const keyNode = swArg(n, "forKey");
      const keyText = keyNode?.value ?? swiftExprText(keyNode);
      const valueText = swiftExprText(arg0Node);
      const isKeyData = /key/i.test(keyText) &&
        (/key/i.test(valueText) || arg0.secret);
      if (isKeyData && /encryption|signing|private|symmetric/i
            .test(keyText + valueText)) {
        emit("SW-140",
          `encryption key stored in UserDefaults forKey '${keyText}'`,
          "CONFIRMED", 85);
      } else if (SW_SECRET_NAME.test(keyText) ||
                 arg0.secret ||
                 SW_SECRET_NAME.test(valueText)) {
        emit("SW-127",
          `secret stored in UserDefaults forKey '${keyText}'`,
          "CONFIRMED", 85);
      }
      return {};
    }
    if (["SecItemAdd", "SecItemUpdate"].includes(name)) {
      const queryNode = arg0Node;
      const queryVal = arg0;
      const queryText = this.queryText(queryNode, env, ctx);
      if (/kSecAttrAccessibleAlways/.test(queryText)) {
        emit("SW-128",
          "Keychain item uses kSecAttrAccessibleAlways*",
          "CONFIRMED", 85);
      }
      const credentialQuery =
        /kSecClassGenericPassword|kSecClassInternetPassword|kSecAttrAccount/.test(queryText) ||
        SW_SECRET_NAME.test(queryText);
      if (credentialQuery &&
          !/kSecAttrAccessControl|SecAccessControl/.test(queryText)) {
        emit("SW-129",
          "Keychain credential stored without SecAccessControl (biometry/user-presence)",
          "OBSERVATION", 50);
      }
      if (ctx.statementCall === n) {
        emit("SW-130",
          `${name} OSStatus result is discarded`,
          "POTENTIAL", 60);
      }
      void queryVal;
      return { typeName: "OSStatus" };
    }
    if (name === "SecKeyCreateRandomKey") {
      const text = this.queryText(arg0Node, env, ctx);
      if (/kSecAttrTokenIDSecureEnclave/.test(text) &&
          /kSecAttrAccessibleAlways/.test(text)) {
        emit("SW-153",
          "Secure Enclave key with kSecAttrAccessibleAlways protection",
          "CONFIRMED", 80);
      }
      return { dynamic: true };
    }
    if (name === "setItems" || name === "setData" ||
        name === "setValue") {
      if (/pasteboard/i.test(receiver) &&
          (arg0.secret ||
           SW_SECRET_NAME.test(swiftExprText(arg0Node)))) {
        emit("SW-133",
          "sensitive value copied to the general pasteboard",
          "POTENTIAL", 65);
      }
      return {};
    }
    if (name === "HTTPCookie" && labels[0] === "properties") {
      const text = this.queryText(arg0Node, env, ctx);
      const authCookie = /session|auth|token/i.test(text);
      if (authCookie && !/\.secure\s*:\s*true|HTTPCookiePropertyKey\.secure/.test(text)) {
        emit("SW-156",
          "session/auth cookie created without the Secure attribute",
          "POTENTIAL", 65);
      }
      return { dynamic: true };
    }

    /* ---- auth / biometrics ---- */
    if (name === "evaluatePolicy") {
      const policyText = swiftExprText(arg0Node);
      const reasonText = swiftExprText(swArg(n, "localizedReason"));
      const sensitiveContext =
        /pay|transfer|auth|login| sensitive|confirm/i.test(
          ctx.funcName + " " + reasonText);
      if (/\.deviceOwnerAuthentication\b/.test(policyText) &&
          !/WithBiometrics/.test(policyText) &&
          sensitiveContext) {
        emit("SW-131",
          "evaluatePolicy(.deviceOwnerAuthentication) allows passcode fallback for a sensitive action",
          "POTENTIAL", 60);
      }
      return {};
    }

    /* ---- deserialization ---- */
    if (["unarchiveObject", "unarchivedObject"].includes(name) &&
        /NSKeyedUnarchiver/.test(receiver + calleeText)) {
      const secure = labels.some((l) =>
        ["ofClass", "ofClasses"].includes(l)) ||
        /requiringSecureCoding\s*=\s*true/.test(ctx.unit.code);
      if (!secure) {
        emit("SRC-122",
          "NSKeyedUnarchiver without secure coding",
          "CONFIRMED", 85);
      }
      return { dynamic: true };
    }
    if (name === "propertyList" &&
        /PropertyListSerialization/.test(receiver)) {
      if (arg0.tainted || arg0.fromSource || arg0.dynamic) {
        this.taintSink("SW-122", ctx, n,
          arg0.tainted ? arg0
            : { ...arg0, tainted: "external data" },
          "PropertyListSerialization.propertyList");
      }
      return { dynamic: true };
    }
    if (name === "decode" && /JSONDecoder|PropertyListDecoder/
          .test(receiver)) {
      return { dynamic: true };
    }

    /* ---- logging ---- */
    if (["print", "NSLog", "os_log", "debugPrint"].includes(name) ||
        (["debug", "info", "notice", "error", "fault", "log",
          "warning"].includes(name) &&
         /logger|Logger|os_log/i.test(receiver))) {
      const text = swiftExprText(n);
      const secretArg = argVals.some((v) => v.secret) ||
        SW_SECRET_NAME.test(text);
      const publicPrivacy = /privacy:\s*\.public/.test(lineText);
      const privatePrivacy = /privacy:\s*\.private/.test(lineText);
      if ((secretArg && !privatePrivacy) ||
          (publicPrivacy && argVals.some((v) =>
            v.tainted || v.dynamic))) {
        emit("SW-109",
          `sensitive value written via ${name} log`,
          "POTENTIAL", 65);
      }
      return {};
    }

    /* ---- unsafe / memory ---- */
    if (name === "allocate" &&
        /UnsafeMutablePointer|UnsafeMutableRawPointer/.test(
          receiver + calleeText)) {
      const capVal = argVals[labels.indexOf("capacity")] ?? arg0;
      if (capVal.tainted && !/min\s*\(/.test(lineText)) {
        this.taintSink("SW-146", ctx, n, capVal,
          "UnsafeMutablePointer.allocate(capacity:)");
      }
      return { dynamic: true };
    }
    if ((name === "Data" && labels[0] === "count") ||
        (name === "Array" && labels.includes("count"))) {
      const countVal = argVals[labels.indexOf("count")] ?? arg0;
      if (countVal.tainted && !/min\s*\(/.test(lineText)) {
        this.taintSink("SW-146", ctx, n, countVal,
          `${name}(count:) allocation`);
      }
      return { dynamic: true };
    }
    if (["memcpy", "memmove", "strncpy"].includes(name)) {
      const countVal = argVals[2] ?? {};
      if (countVal.tainted || countVal.dynamic &&
          countVal.constStr === undefined) {
        this.taintSink("SW-119", ctx, n,
          countVal.tainted ? countVal
            : { ...countVal, tainted: "dynamic count" },
          `${name} count`);
      }
      return {};
    }
    if (["withUnsafeBytes", "withUnsafeMutableBytes",
         "withUnsafeBufferPointer",
         "withUnsafeMutableBufferPointer"].includes(name)) {
      // closure body already evaluated; copyBytes count check is
      // handled by the copyBytes branch below
      return { dynamic: true };
    }
    if (name === "copyBytes" || name === "copyMemory") {
      const countVal = argVals[labels.indexOf("count")] ??
        argVals[1] ?? {};
      if (countVal.tainted) {
        this.taintSink("SW-119", ctx, n, countVal,
          `${name} count`);
      }
      return {};
    }
    if (["passUnretained", "takeUnretainedValue"].includes(name)) {
      emit("SW-120",
        `Unmanaged.${name} — ownership/lifetime not balanced in supplied code`,
        "POTENTIAL", 55);
      return { dynamic: true };
    }
    if (name === "wait" && /semaphore/i.test(receiver)) {
      const mainContext = ctx.attrs.includes("MainActor") ||
        /DispatchQueue\.main/.test(
          this.functionText(ctx.unit,
            { kind: "block", line: Math.max(1, n.line - 5),
              col: 1, children: [] })) ||
        ctx.unit.lines.slice(Math.max(0, n.line - 6), n.line)
          .join("\n").includes("DispatchQueue.main") ||
        ctx.unit.lines.slice(Math.max(0, n.line - 6), n.line)
          .join("\n").includes("@MainActor");
      if (mainContext) {
        emit("SW-143",
          "DispatchSemaphore.wait() blocks the main thread/actor",
          "POTENTIAL", 65);
      }
      return {};
    }

    /* ---- interprocedural summary propagation ---- */
    const summary = this.summaries.get(name);
    if (summary && callee.kind === "name") {
      let tainted: string | undefined;
      if (summary.returnsSourceTaint) {
        tainted = `return value of ${name}() (external source)`;
      }
      for (const idx of summary.returnsParamTaint) {
        if (argVals[idx]?.tainted) {
          tainted = argVals[idx].tainted;
        }
      }
      if (!ctx.summaryMode) {
        for (const sink of summary.sinkParams) {
          const v = argVals[sink.index];
          if (v?.tainted && !v.sanitized) {
            this.emit(sink.ruleId, ctx.unit, n,
              `source-to-sink: ${v.tainted} -> ${name}() parameter ${sink.index + 1} -> sink at ${sink.file}:${sink.line}`,
              this.classificationFor(v));
          }
        }
      } else if (ctx.summary) {
        for (const sink of summary.sinkParams) {
          const v = argVals[sink.index];
          const m = v?.tainted?.match(/param#(\d+)/);
          if (m) {
            ctx.summary.sinkParams.push({
              index: Number(m[1]), ruleId: sink.ruleId,
              line: sink.line, file: sink.file,
            });
          }
        }
      }
      return { tainted, dynamic: true };
    }

    // generic call: propagate taint/dynamic from receiver + args
    const recvVal = callee.kind === "member"
      ? this.evalExpr(callee.children[0], env, ctx) : {};
    const tainted = argVals.find((v) => v.tainted)?.tainted ??
      recvVal.tainted;
    return {
      tainted,
      dynamic: argVals.some((v) => v.dynamic) || recvVal.dynamic,
      secret: argVals.some((v) => v.secret) || recvVal.secret,
      typeName: /^[A-Z]/.test(name) ? name : recvVal.typeName,
    };
  }

  /** Text of a query/dict argument, resolving a local variable
   * to its initializer where the env tracked it. */
  queryText(
    node: SwNode | undefined, env: Env, ctx: SwCtx,
  ): string {
    if (!node) return "";
    let text = swiftExprText(node);
    let inner: SwNode = node;
    while ((inner.kind === "binary" &&
            String(inner.extra?.op ?? "").startsWith("as")) ||
           inner.kind === "paren") {
      inner = inner.children[0];
      if (!inner) break;
    }
    if (inner?.kind === "name") {
      const node = inner;
      // find the binding initializer in the unit by name
      for (const unit of this.units) {
        let found = "";
        walkSwift(unit.topLevel, (x) => {
          if (found) return;
          if (x.kind === "binding" && x.name === node.name &&
              x.children[0]) {
            found = swiftExprText(x.children[0]) +
              " " + (unit.lines[x.line - 1] ?? "");
          }
          if (x.kind === "assign" &&
              swiftExprText(x.children[0]) === node.name) {
            found = swiftExprText(x.children[1]) +
              " " + (unit.lines[x.line - 1] ?? "");
          }
        });
        if (found) { text += " " + found; break; }
      }
      // also scan nearby lines for dictionary entries assigned
      // via subscript: query[kSecAttr...] = ...
      const near = ctx.unit.lines.slice(
        Math.max(0, node.line - 25), node.line + 2).join("\n");
      if (near.includes(node.name ?? "")) text += " " + near;
    }
    void env;
    return text;
  }
}

export function analyzeSwiftSpecs(
  files: SwiftFileInput[], options: SwiftOptions = {},
): { specs: FindingSpec[]; units: SwUnit[]; frameworks: string[] } {
  const units = files.map((f) => parseSwift(f.code, f.filename));
  const frameworks = detectSwiftFrameworks(units, options.deps ?? []);
  const analyzer = new SwiftAnalyzer(units, options, frameworks);
  const specs = analyzer.analyze();
  // same hardcoded secret in multiple files (value never shown)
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
        severity: "HIGH", confidence: 85, language: "swift",
        analyzerVersion: SWIFT_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: swLs(
          "একাধিক Swift ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple Swift files."),
        remediation: swLs(
          "Secret এক জায়গায় (Keychain/secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (Keychain/secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units, frameworks };
}

export function swiftSourceDetails(
  code: string, filename = "input.swift", options: SwiftOptions = {},
): Record<string, string> {
  const unit = parseSwift(code, filename);
  const frameworks = detectSwiftFrameworks([unit], options.deps ?? []);
  return {
    swiftFrameworks: frameworks.join(", ") || "none detected",
    swiftUI: frameworks.includes("SwiftUI")
      ? "detected" : "not detected",
    uiKit: frameworks.includes("UIKit")
      ? "detected" : "not detected",
    platforms: unit.platforms.join(", ") ||
      "not detected from imports",
    languageVersion: unit.languageHints.length
      ? `syntax hints: ${unit.languageHints.join("; ")}`
      : "no version-specific syntax detected (SWIFT_VERSION from the Xcode project wins when supplied)",
    types: String(unit.types.length),
    functions: String(unit.functions.length),
    imports: unit.imports.join(", ") || "none",
    swiftSyntax: "not used (needs Swift toolchain/SourceKit; own TypeScript parser, no semantic/concurrency proof claim)",
  };
}

const SW_LIMITATIONS =
  "Own TypeScript Swift parser, NOT SwiftSyntax/SourceKit: no " +
  "semantic model or Swift 6 concurrency-checking proof, " +
  "name-based resolution within supplied files, macros parsed " +
  "as invocation syntax only (never expanded/executed, " +
  "macro-generated code can be missed), configuration-absence " +
  "findings are POTENTIAL/OBSERVATION where the effective " +
  "configuration cannot be proven from supplied files, and " +
  "advisory correlation uses imported intel only (shipped " +
  "dataset is empty; no CVE/advisory is fabricated). Scanned " +
  "code, Package.swift, build scripts and CocoaPods hooks are " +
  "never executed and dependencies are never installed.";

export function analyzeSwift(
  code: string, filename = "input.swift",
  options: SwiftOptions = {},
): AnalysisResult {
  const { specs, units, frameworks } = analyzeSwiftSpecs(
    [{ filename, code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename },
    specs, {
      language: "swift",
      method: "Swift lexer + recursive-descent/Pratt AST + flow-sensitive AST data-flow with interprocedural summaries (own TypeScript parser, NOT SwiftSyntax/SourceKit — no semantic/concurrency proof) + iOS/macOS config (ATS/Keychain/WKWebView/LocalAuthentication) + SPM/CocoaPods/Carthage/Xcode static analysis (Phase 51); scanned code/Package.swift/build scripts/CocoaPods hooks never executed, dependencies never installed, no Swift compiler/Xcode bundled",
      swiftRules: String(SWIFT_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      ...swiftSourceDetails(code, filename, options),
      parseDiagnostics: unit?.diagnostics.length
        ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`)
            .join("; ").slice(0, 500)
        : "none",
      lineCount: String(code.split(/\r?\n/).length),
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; OBSERVATION = configuration hardening note, not a proven vulnerability",
    });
}

/* ============ dependency / project / config ============ */
export interface SwiftDependency {
  name: string; version: string; line: number; file: string;
  kind: "spm" | "cocoapods" | "carthage";
  source: string;
  purl: string;
}
export interface SwiftDependencyParse {
  dependencies: SwiftDependency[];
  toolsVersion: string;
  hasResolvedLockfile: boolean;
}
export function isSwiftManifest(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return ["package.swift", "package.resolved", "podfile",
    "podfile.lock", "cartfile", "cartfile.resolved"].includes(base);
}
export function isSwiftConfigFile(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return base === "info.plist" || base.endsWith(".entitlements") ||
    base === "privacyinfo.xcprivacy" ||
    base === "project.pbxproj" ||
    base === "contents.xcworkspacedata";
}

function swiftPurl(source: string, version: string): string {
  const m = source.match(
    /^(?:https?|git|ssh):\/\/(?:git@)?([^/]+)\/(.+?)(?:\.git)?$/i) ||
    source.match(/^git@([^:]+):(.+?)(?:\.git)?$/i);
  if (m) {
    const path = m[2].toLowerCase();
    return `pkg:swift/${m[1].toLowerCase()}/${path}` +
      (version ? `@${version}` : "");
  }
  const name = source.split("/").pop()?.replace(/\.git$/, "") ??
    source;
  return `pkg:swift/${name.toLowerCase()}` +
    (version ? `@${version}` : "");
}

export function parseSwiftDependencies(
  files: SwiftFileInput[],
): SwiftDependencyParse {
  const dependencies: SwiftDependency[] = [];
  let toolsVersion = "";
  let hasResolvedLockfile = false;
  for (const file of files) {
    const base = (file.filename.split("/").pop() ?? "").toLowerCase();
    const lines = file.code.split(/\r?\n/);
    if (base === "package.swift") {
      const tv = file.code.match(/swift-tools-version:\s*([\d.]+)/);
      if (tv) toolsVersion = tv[1];
      lines.forEach((line, idx) => {
        const pkg = line.match(
          /\.package\(\s*(?:name:\s*"[^"]+"\s*,\s*)?url:\s*"([^"]+)"([^)]*)\)/);
        if (pkg) {
          const rest = pkg[2];
          const version =
            rest.match(/(?:from|exact):\s*"([^"]+)"/)?.[1] ??
            rest.match(/branch:\s*"([^"]+)"/)?.[1] ??
            rest.match(/revision:\s*"([^"]+)"/)?.[1] ?? "";
          dependencies.push({
            name: pkg[1].split("/").pop()?.replace(/\.git$/, "") ??
              pkg[1],
            version, line: idx + 1, file: file.filename,
            kind: "spm", source: pkg[1],
            purl: swiftPurl(pkg[1], version),
          });
        }
        const bin = line.match(
          /\.binaryTarget\(\s*name:\s*"([^"]+)"\s*,\s*url:\s*"([^"]+)"([^)]*)\)/);
        if (bin) {
          dependencies.push({
            name: bin[1], version: "", line: idx + 1,
            file: file.filename, kind: "spm", source: bin[2],
            purl: swiftPurl(bin[2], ""),
          });
        }
      });
    } else if (base === "package.resolved") {
      hasResolvedLockfile = true;
      try {
        const json = JSON.parse(file.code) as {
          pins?: { identity?: string; location?: string;
            state?: { version?: string; branch?: string;
              revision?: string } }[];
          object?: { pins?: { package?: string;
            repositoryURL?: string;
            state?: { version?: string; branch?: string;
              revision?: string } }[] };
        };
        const pins = (json.pins ?? json.object?.pins ?? []) as {
          identity?: string; location?: string; package?: string;
          repositoryURL?: string;
          state?: { version?: string; branch?: string;
            revision?: string };
        }[];
        for (const pin of pins) {
          const identity = pin.identity ?? pin.package ?? "";
          const location = pin.location ?? pin.repositoryURL ?? "";
          const version = pin.state?.version ?? "";
          const line = Math.max(1, lines.findIndex((l) =>
            l.includes(`"${identity}"`)) + 1);
          dependencies.push({
            name: identity, version, line,
            file: file.filename, kind: "spm", source: location,
            purl: swiftPurl(location || identity, version),
          });
        }
      } catch { /* malformed lockfile: no deps, config rule notes */ }
    } else if (base === "podfile") {
      lines.forEach((line, idx) => {
        const pod = line.match(
          /^\s*pod\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?(.*)$/);
        if (pod) {
          dependencies.push({
            name: pod[1].split("/")[0],
            version: (pod[2] ?? "").replace(/^[~>=< ]+/, ""),
            line: idx + 1, file: file.filename,
            kind: "cocoapods",
            source: pod[3]?.trim() ?? "",
            purl: `pkg:cocoapods/${pod[1].split("/")[0]}` +
              (pod[2] ? `@${pod[2].replace(/^[~>=< ]+/, "")}` : ""),
          });
        }
      });
    } else if (base === "podfile.lock") {
      hasResolvedLockfile = true;
      let inPods = false;
      lines.forEach((line, idx) => {
        if (/^PODS:/.test(line)) inPods = true;
        else if (/^[A-Z][A-Z ]+:/.test(line)) inPods = false;
        if (!inPods) return;
        const m = line.match(/^\s+-\s+([\w.+-]+)(?:\/[\w.+-]+)?\s+\(([^)]+)\)/);
        if (m && !dependencies.some((d) =>
          d.kind === "cocoapods" && d.name === m[1] &&
          d.file === file.filename)) {
          dependencies.push({
            name: m[1], version: m[2], line: idx + 1,
            file: file.filename, kind: "cocoapods", source: "",
            purl: `pkg:cocoapods/${m[1]}@${m[2]}`,
          });
        }
      });
    } else if (base === "cartfile" ||
               base === "cartfile.resolved") {
      if (base === "cartfile.resolved") hasResolvedLockfile = true;
      lines.forEach((line, idx) => {
        const m = line.match(
          /^\s*(github|git|binary)\s+"([^"]+)"\s*(.*)$/);
        if (m) {
          const rest = m[3].trim();
          const version = rest.replace(/^[~>=<"]+|"$/g, "").trim();
          const source = m[1] === "github"
            ? `https://github.com/${m[2]}` : m[2];
          dependencies.push({
            name: m[2].split("/").pop() ?? m[2],
            version: /^[\d]/.test(version) ? version : "",
            line: idx + 1, file: file.filename,
            kind: "carthage", source,
            purl: swiftPurl(source,
              /^[\d]/.test(version) ? version : ""),
          });
        }
      });
    }
  }
  const deduped = new Map<string, SwiftDependency>();
  for (const dep of dependencies) {
    const key = `${dep.kind}|${dep.name.toLowerCase()}`;
    const existing = deduped.get(key);
    if (!existing) {
      deduped.set(key, dep);
    } else {
      // prefer the lockfile pin (version + resolved source)
      const lockfile = /resolved|\.lock$/i.test(dep.file);
      deduped.set(key, {
        ...existing,
        version: dep.version || existing.version,
        source: dep.source || existing.source,
        purl: dep.version ? dep.purl : existing.purl,
        file: lockfile ? dep.file : existing.file,
        line: lockfile ? dep.line : existing.line,
      });
    }
  }
  return { dependencies: [...deduped.values()], toolsVersion,
    hasResolvedLockfile };
}

function swCmpVersion(a: string, b: string): number {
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
export function swiftVersionAffected(
  version: string, affected: string,
): boolean {
  const clean = version.replace(/^[~^=<> ]+/, "");
  if (!clean || !/^[\d]/.test(clean)) return false;
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = swCmpVersion(clean, m[2]);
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
  note: string, classification: SwiftClassification = "POTENTIAL",
): FindingSpec {
  const meta = SWIFT_RULE_MAP.get(ruleId)!;
  return {
    id: ruleId, ruleId, category: meta.category,
    severity: meta.severity,
    confidence: classification === "CONFIRMED" ? 90
      : classification === "POTENTIAL" ? 65 : 50,
    language: "swift", analyzerVersion: SWIFT_ANALYZER_VERSION,
    referenceValue: file, line, column: 1,
    evidence: redact(evidence).slice(0, 400),
    explanation: swLs(
      `${meta.description.bn} [${classification}] ${note}`,
      `${meta.description.en} [${classification}] ${note}`),
    remediation: meta.remediation,
    verification: classification === "CONFIRMED"
      ? "CONFIRMED" : "POTENTIAL",
    cwe: meta.cwe,
  };
}

export function analyzeSwiftDependencySpecs(
  files: SwiftFileInput[], options: SwiftOptions = {},
): { specs: FindingSpec[]; dependencies: number;
     parse: SwiftDependencyParse } {
  const parse = parseSwiftDependencies(files);
  const specs: FindingSpec[] = [];
  const push = (
    ruleId: string, file: string, line: number,
    evidence: string, note: string,
    classification: SwiftClassification = "POTENTIAL",
  ) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly &&
        !options.enabledOnly.includes(ruleId)) return;
    specs.push(depSpec(ruleId, file, line, evidence, note,
      classification));
  };
  let hasPackageSwiftDeps = false;
  for (const file of files) {
    const base = (file.filename.split("/").pop() ?? "").toLowerCase();
    const lines = file.code.split(/\r?\n/);
    lines.forEach((line, idx) => {
      const at = idx + 1;
      if (base === "package.swift") {
        const pkg = line.match(
          /\.package\(\s*(?:name:\s*"[^"]+"\s*,\s*)?url:\s*"([^"]+)"([^)]*)\)/);
        if (pkg) {
          hasPackageSwiftDeps = true;
          if (/^http:\/\//i.test(pkg[1])) {
            push("DEP-303", file.filename, at, line.trim(),
              `SPM dependency fetched over http: ${pkg[1]}`,
              "CONFIRMED");
          }
          if (/branch\s*:/.test(pkg[2])) {
            push("DEP-301", file.filename, at, line.trim(),
              "SPM dependency tracks a branch, not a version");
          } else if (!/(?:from|exact|revision)\s*:/.test(pkg[2])) {
            push("DEP-302", file.filename, at, line.trim(),
              "SPM dependency has no version requirement");
          }
        }
        const bin = line.match(
          /\.binaryTarget\(\s*name:\s*"([^"]+)"\s*,\s*url:\s*"([^"]+)"([^)]*)\)/);
        if (bin) {
          if (/^http:\/\//i.test(bin[2])) {
            push("DEP-303", file.filename, at, line.trim(),
              `binary target fetched over http: ${bin[2]}`,
              "CONFIRMED");
          }
          if (!/checksum\s*:/.test(bin[3])) {
            push("DEP-304", file.filename, at, line.trim(),
              `binary target '${bin[1]}' has no checksum`,
              "CONFIRMED");
          }
        }
      } else if (base === "podfile") {
        if (/^\s*source\s+['"]http:\/\//.test(line)) {
          push("DEP-303", file.filename, at, line.trim(),
            "CocoaPods spec source over http", "CONFIRMED");
        } else if (/^\s*source\s+['"]https:\/\//.test(line) &&
                   !/CocoaPods\/Specs|cdn\.cocoapods\.org/.test(line)) {
          push("DEP-311", file.filename, at, line.trim(),
            "non-default CocoaPods spec source", "OBSERVATION");
        }
        if (/^\s*post_install\s+do/.test(line)) {
          push("DEP-306", file.filename, at, line.trim(),
            "Podfile post_install hook (never executed by this analyzer)",
            "OBSERVATION");
        }
        const pod = line.match(/^\s*pod\s+['"]([^'"]+)['"](.*)$/);
        if (pod && /:(git|path)\s*=>/.test(pod[2])) {
          push("DEP-305", file.filename, at, line.trim(),
            `pod '${pod[1]}' from a git/path source`,
            "OBSERVATION");
          if (/:git\s*=>\s*['"]http:\/\//.test(pod[2])) {
            push("DEP-303", file.filename, at, line.trim(),
              `pod '${pod[1]}' fetched over http`, "CONFIRMED");
          }
        }
      } else if (base === "cartfile") {
        const m = line.match(
          /^\s*(github|git|binary)\s+"([^"]+)"\s*(.*)$/);
        if (m) {
          if (/^http:\/\//i.test(m[2])) {
            push("DEP-303", file.filename, at, line.trim(),
              `Carthage dependency over http: ${m[2]}`,
              "CONFIRMED");
          }
          const rest = m[3].trim();
          if (!rest || /^"[^"]+"$/.test(rest) &&
              !/^"[\d]/.test(rest)) {
            push("DEP-308", file.filename, at, line.trim(),
              `Carthage dependency '${m[2]}' tracks a branch/unpinned version`);
          }
        }
      } else if (base === "package.resolved") {
        if (/"branch"\s*:/.test(line)) {
          push("DEP-312", file.filename, at, line.trim(),
            "Package.resolved pin tracks a branch",
            "OBSERVATION");
        }
      }
    });
  }
  if (hasPackageSwiftDeps && !parse.hasResolvedLockfile &&
      !files.some((f) =>
        (f.filename.split("/").pop() ?? "").toLowerCase() ===
          "package.resolved")) {
    const manifest = files.find((f) =>
      (f.filename.split("/").pop() ?? "").toLowerCase() ===
        "package.swift");
    if (manifest) {
      push("DEP-307", manifest.filename, 1,
        "Package.swift declares dependencies; no Package.resolved supplied",
        "commit Package.resolved for reproducible resolution",
        "OBSERVATION");
    }
  }
  // advisory correlation: imported intel only, never fabricated
  for (const dep of parse.dependencies) {
    for (const entry of options.intel ?? []) {
      const entryName = entry.package.split("/").pop()
        ?.replace(/\.git$/, "").toLowerCase() ?? "";
      if (entryName !== dep.name.toLowerCase()) continue;
      if (entry.affected && dep.version &&
          swiftVersionAffected(dep.version, entry.affected)) {
        push("DEP-309", dep.file, dep.line,
          `${dep.name} ${dep.version} (${dep.purl}) matches imported advisory ${entry.id ?? "(no id)"} affected ${entry.affected}` +
          (entry.fixedVersion
            ? `; fixed in ${entry.fixedVersion}` : "") +
          `; source: ${entry.source ?? "imported intel"}` +
          (entry.published ? `, published ${entry.published}` : "") +
          `; dataset freshness: ${entry.published ?? "unknown"}`,
          entry.title ?? "imported advisory match",
          "CONFIRMED");
      } else if (entry.latestVersion && dep.version &&
                 swCmpVersion(dep.version, entry.latestVersion) < 0 &&
                 !entry.affected) {
        push("DEP-310", dep.file, dep.line,
          `${dep.name} ${dep.version} (${dep.purl}); latest per imported metadata: ${entry.latestVersion}; source: ${entry.source ?? "imported intel"}`,
          "outdated per imported metadata", "OBSERVATION");
      }
    }
  }
  return { specs, dependencies: parse.dependencies.length, parse };
}

/* ---- plist (Info.plist / entitlements / privacy manifest) ---- */
interface PlistEntry {
  key: string; value: unknown; line: number;
  children?: PlistEntry[];
}
function parsePlist(code: string): PlistEntry[] {
  const lines = code.split(/\r?\n/);
  const lineOf = (index: number) =>
    code.slice(0, index).split("\n").length;
  void lines;
  // tokenize tags/text
  interface Tok { tag: string; text: string; index: number }
  const toks: Tok[] = [];
  const re = /<(\/?)([A-Za-z][\w-]*)[^>]*>([^<]*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    toks.push({ tag: (m[1] ? "/" : "") + m[2].toLowerCase(),
      text: m[3].trim(), index: m.index });
  }
  let pos = 0;
  const parseValue = (): { value: unknown;
      children?: PlistEntry[]; line: number } => {
    const tok = toks[pos];
    if (!tok) return { value: null, line: 1 };
    const line = lineOf(tok.index);
    if (tok.tag === "dict") {
      pos++;
      const children: PlistEntry[] = [];
      while (pos < toks.length && toks[pos].tag !== "/dict") {
        if (toks[pos].tag === "key") {
          const keyTok = toks[pos++];
          // key text is in the following text chunk of the
          // </key> token stream: our regex puts text after the
          // opening tag, so keyTok.text holds the key name.
          const key = keyTok.text;
          if (toks[pos]?.tag === "/key") pos++;
          const v = parseValue();
          children.push({ key, value: v.value,
            children: v.children, line: lineOf(keyTok.index) });
        } else pos++;
      }
      pos++; // /dict
      const obj: Record<string, unknown> = {};
      for (const c of children) obj[c.key] = c.value;
      return { value: obj, children, line };
    }
    if (tok.tag === "array") {
      pos++;
      const items: unknown[] = [];
      const children: PlistEntry[] = [];
      while (pos < toks.length && toks[pos].tag !== "/array") {
        const v = parseValue();
        items.push(v.value);
        children.push({ key: String(items.length - 1),
          value: v.value, children: v.children, line: v.line });
      }
      pos++;
      return { value: items, children, line };
    }
    pos++;
    if (toks[pos]?.tag === "/" + tok.tag) pos++;
    if (tok.tag === "true") return { value: true, line };
    if (tok.tag === "false") return { value: false, line };
    if (tok.tag === "integer" || tok.tag === "real") {
      return { value: Number(tok.text), line };
    }
    return { value: tok.text, line };
  };
  // find root dict
  while (pos < toks.length && toks[pos].tag !== "dict") pos++;
  if (pos >= toks.length) return [];
  return parseValue().children ?? [];
}
function plistFind(
  entries: PlistEntry[], key: string,
): PlistEntry | undefined {
  for (const e of entries) {
    if (e.key === key) return e;
    if (e.children) {
      const found = plistFind(e.children, key);
      if (found) return found;
    }
  }
  return undefined;
}

export function analyzeSwiftConfigSpecs(
  files: SwiftFileInput[], options: SwiftOptions = {},
  units: SwUnit[] = [],
): FindingSpec[] {
  const specs: FindingSpec[] = [];
  const push = (
    ruleId: string, file: string, line: number,
    evidence: string, note: string,
    classification: SwiftClassification = "POTENTIAL",
  ) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly &&
        !options.enabledOnly.includes(ruleId)) return;
    specs.push(depSpec(ruleId, file, line, evidence, note,
      classification));
  };
  const codeText = units.map((u) => u.code).join("\n");
  let plistEntries: PlistEntry[] = [];
  let plistFile = "";
  let entitlementsText = "";
  let privacyEntries: PlistEntry[] = [];
  let privacyFile = "";

  for (const file of files) {
    const base = (file.filename.split("/").pop() ?? "").toLowerCase();
    const lines = file.code.split(/\r?\n/);
    if (base === "info.plist" || base.endsWith(".entitlements") ||
        base === "privacyinfo.xcprivacy") {
      const entries = parsePlist(file.code);
      if (base === "info.plist") {
        plistEntries = entries;
        plistFile = file.filename;
        const ats = plistFind(entries, "NSAppTransportSecurity");
        if (ats?.children) {
          const arbitrary = ats.children.find(
            (c) => c.key === "NSAllowsArbitraryLoads");
          if (arbitrary?.value === true) {
            push("SRC-124", file.filename, arbitrary.line,
              "NSAppTransportSecurity.NSAllowsArbitraryLoads = true",
              "ATS disabled for all loads", "CONFIRMED");
          }
          const webContent = ats.children.find(
            (c) => c.key === "NSAllowsArbitraryLoadsInWebContent");
          if (webContent?.value === true) {
            push("IOS-217", file.filename, webContent.line,
              "NSAllowsArbitraryLoadsInWebContent = true",
              "ATS disabled for web content", "CONFIRMED");
          }
          const exceptions = ats.children.find(
            (c) => c.key === "NSExceptionDomains");
          for (const domain of exceptions?.children ?? []) {
            const insecure = domain.children?.find((c) =>
              c.key === "NSExceptionAllowsInsecureHTTPLoads" ||
              c.key ===
                "NSTemporaryExceptionAllowsInsecureHTTPLoads");
            if (insecure?.value === true) {
              push("IOS-201", file.filename, insecure.line,
                `NSExceptionDomains.${domain.key} allows insecure HTTP loads`,
                "ATS exception permits cleartext HTTP",
                "CONFIRMED");
            }
          }
        }
        const sharing = plistFind(entries, "UIFileSharingEnabled");
        if (sharing?.value === true) {
          push("IOS-202", file.filename, sharing.line,
            "UIFileSharingEnabled = true",
            "Documents directory exposed via file sharing");
          const inPlace = plistFind(entries,
            "LSSupportsOpeningDocumentsInPlace");
          if (inPlace?.value === true) {
            push("IOS-203", file.filename, inPlace.line,
              "LSSupportsOpeningDocumentsInPlace = true with file sharing",
              "in-place document opening enabled", "OBSERVATION");
          }
        }
        const urlTypes = plistFind(entries, "CFBundleURLTypes");
        const schemes: string[] = [];
        const collectSchemes = (list: PlistEntry[]) => {
          for (const e of list) {
            if (e.key === "CFBundleURLSchemes" &&
                Array.isArray(e.value)) {
              schemes.push(...e.value.map(String));
            }
            if (e.children) collectSchemes(e.children);
          }
        };
        if (urlTypes?.children) collectSchemes(urlTypes.children);
        if (schemes.length) {
          push("IOS-204", file.filename, urlTypes?.line ?? 1,
            `CFBundleURLSchemes: ${schemes.join(", ")}`,
            "custom URL scheme can be claimed by another app; validate deep links",
            "OBSERVATION");
        }
        const encryption = plistFind(entries,
          "ITSAppUsesNonExemptEncryption");
        if (encryption?.value === false &&
            /CryptoKit|CCCrypt|SecKeyCreate|AES\.GCM/.test(codeText)) {
          push("IOS-218", file.filename, encryption.line,
            "ITSAppUsesNonExemptEncryption = false but crypto APIs are used in supplied Swift code",
            "export-compliance declaration may mismatch crypto use");
        }
      }
      if (base.endsWith(".entitlements")) {
        entitlementsText += "\n" + file.code;
        const getTask = plistFind(entries, "get-task-allow");
        if (getTask?.value === true) {
          push("IOS-205", file.filename, getTask.line,
            "get-task-allow = true",
            "debugger attach allowed (release risk)", "CONFIRMED");
        }
        const sandbox = plistFind(entries,
          "com.apple.security.app-sandbox");
        const macContext = /com\.apple\.security\.|macOS|NSApplication/
          .test(file.code + codeText) ||
          units.some((u) => u.platforms.includes("macOS"));
        if (macContext && sandbox?.value !== true) {
          push("IOS-206", file.filename, sandbox?.line ?? 1,
            sandbox
              ? "com.apple.security.app-sandbox = false"
              : "com.apple.security.app-sandbox absent from entitlements",
            "macOS App Sandbox not enabled");
        }
        const keychainGroups = plistFind(entries,
          "keychain-access-groups");
        if (keychainGroups && Array.isArray(keychainGroups.value) &&
            keychainGroups.value.some((g) =>
              String(g).includes("*"))) {
          push("IOS-208", file.filename, keychainGroups.line,
            `keychain-access-groups: ${keychainGroups.value.join(", ")}`,
            "wildcard keychain access group", "OBSERVATION");
        }
        const dataProtection = plistFind(entries,
          "com.apple.developer.default-data-protection");
        if (dataProtection?.value === "NSFileProtectionNone") {
          push("IOS-211", file.filename, dataProtection.line,
            "com.apple.developer.default-data-protection = NSFileProtectionNone",
            "default file protection disabled", "CONFIRMED");
        }
        const assoc = plistFind(entries,
          "com.apple.developer.associated-domains");
        if (assoc && Array.isArray(assoc.value)) {
          for (const domain of assoc.value.map(String)) {
            if (/applinks:\*/.test(domain) ||
                /applinks:[^/]*\*\./.test(domain)) {
              push("IOS-212", file.filename, assoc.line,
                `associated-domains: ${domain}`,
                "wildcard applinks domain");
            }
          }
        }
        for (const exceptionKey of [
          "com.apple.security.cs.allow-jit",
          "com.apple.security.cs.disable-library-validation",
          "com.apple.security.cs.allow-unsigned-executable-memory",
        ]) {
          const entry = plistFind(entries, exceptionKey);
          if (entry?.value === true) {
            push("IOS-219", file.filename, entry.line,
              `${exceptionKey} = true`,
              "hardened-runtime exception enabled");
          }
        }
      }
      if (base === "privacyinfo.xcprivacy") {
        privacyEntries = entries;
        privacyFile = file.filename;
      }
    } else if (base === "project.pbxproj") {
      lines.forEach((line, idx) => {
        const at = idx + 1;
        let m = line.match(
          /ENABLE_HARDENED_RUNTIME\s*=\s*(NO|YES)/);
        if (m && m[1] === "NO") {
          push("IOS-207", file.filename, at, line.trim(),
            "Hardened Runtime disabled", "CONFIRMED");
        }
        m = line.match(
          /(IPHONEOS|MACOSX)_DEPLOYMENT_TARGET\s*=\s*([\d.]+)/);
        if (m) {
          const version = parseFloat(m[2]);
          const floor = m[1] === "IPHONEOS" ? 13 : 10.15;
          if (version < floor) {
            push("IOS-213", file.filename, at, line.trim(),
              `${m[1]} deployment target ${m[2]} is below ${floor}`,
              "OBSERVATION");
          }
        }
        m = line.match(/SWIFT_VERSION\s*=\s*([\d.]+)/);
        if (m && parseFloat(m[1]) < 5) {
          push("IOS-214", file.filename, at, line.trim(),
            `SWIFT_VERSION ${m[1]} predates Swift 5`,
            "OBSERVATION");
        }
        if (/PBXShellScriptBuildPhase|shellScript\s*=/.test(line)) {
          push("IOS-215", file.filename, at, line.trim().slice(0, 160),
            "shell-script build phase (static observation; never executed here)",
            "OBSERVATION");
        }
        if (/ENABLE_BITCODE\s*=/.test(line)) {
          push("IOS-216", file.filename, at, line.trim(),
            "legacy ENABLE_BITCODE setting", "OBSERVATION");
        }
      });
    }
  }

  /* correlations between supplied code and config */
  if (units.length && plistFile) {
    const usageChecks: [RegExp, string, string][] = [
      [/AVCaptureDevice|UIImagePickerController.*camera|captureDevice/,
        "NSCameraUsageDescription", "camera"],
      [/CLLocationManager|requestWhenInUseAuthorization|requestAlwaysAuthorization/,
        "NSLocationWhenInUseUsageDescription", "location"],
      [/PHPhotoLibrary|PhotosPicker|PHPickerViewController/,
        "NSPhotoLibraryUsageDescription", "photo library"],
      [/CBCentralManager|CBPeripheralManager/,
        "NSBluetoothAlwaysUsageDescription", "Bluetooth"],
      [/CNContactStore/, "NSContactsUsageDescription", "contacts"],
      [/EKEventStore/, "NSCalendarsUsageDescription", "calendars"],
      [/SFSpeechRecognizer/,
        "NSSpeechRecognitionUsageDescription", "speech recognition"],
      [/AVAudioSession.*record|AVAudioRecorder/,
        "NSMicrophoneUsageDescription", "microphone"],
    ];
    for (const [pattern, key, label] of usageChecks) {
      if (pattern.test(codeText) &&
          !plistFind(plistEntries, key) &&
          !(key === "NSLocationWhenInUseUsageDescription" &&
            plistFind(plistEntries,
              "NSLocationAlwaysAndWhenInUseUsageDescription"))) {
        push("IOS-209", plistFile, 1,
          `${label} API used in supplied Swift code; ${key} missing from Info.plist`,
          `add ${key} with a purpose string`);
      }
    }
  }
  if (units.length && privacyFile) {
    const requiredReasonApis: [RegExp, string][] = [
      [/UserDefaults|@AppStorage/, "NSPrivacyAccessedAPICategoryUserDefaults"],
      [/systemUptime|mach_absolute_time|ProcessInfo\.processInfo\.systemUptime/,
        "NSPrivacyAccessedAPICategorySystemBootTime"],
      [/volumeAvailableCapacity|attributesOfFileSystem/,
        "NSPrivacyAccessedAPICategoryDiskSpace"],
      [/creationDate|modificationDate|contentModificationDate/,
        "NSPrivacyAccessedAPICategoryFileTimestamp"],
    ];
    const declared = JSON.stringify(privacyEntries);
    for (const [pattern, category] of requiredReasonApis) {
      if (pattern.test(codeText) && !declared.includes(category)) {
        push("IOS-210", privacyFile, 1,
          `${category} API used in supplied Swift code; category not declared in PrivacyInfo.xcprivacy`,
          "declare the required-reason API category with an approved reason",
          "OBSERVATION");
      }
    }
  }
  if (units.length &&
      /onOpenURL|NSUserActivity|continueUserActivity|webpageURL/
        .test(codeText) &&
      !/associated-domains/.test(entitlementsText) &&
      files.some((f) => f.filename.endsWith(".entitlements"))) {
    const entFile = files.find((f) =>
      f.filename.endsWith(".entitlements"))!;
    push("IOS-220", entFile.filename, 1,
      "universal-link handling code supplied; no associated-domains entitlement in supplied entitlements",
      "add applinks associated domains or remove the handler",
      "OBSERVATION");
  }
  return specs;
}

export function analyzeSwiftProject(
  files: SwiftFileInput[], options: SwiftOptions = {},
): AnalysisResult {
  const sourceFiles = files.filter((f) =>
    isSwiftSourceFile(f.filename));
  const manifestFiles = files.filter((f) =>
    isSwiftManifest(f.filename));
  const configFiles = files.filter((f) =>
    isSwiftConfigFile(f.filename));
  const depParse = parseSwiftDependencies(manifestFiles);
  const opts: SwiftOptions = {
    ...options,
    deps: options.deps ??
      depParse.dependencies.map((d) => d.name),
  };
  const { specs, units, frameworks } = analyzeSwiftSpecs(
    sourceFiles, opts);
  const dep = analyzeSwiftDependencySpecs(manifestFiles, opts);
  const configSpecs = analyzeSwiftConfigSpecs(
    configFiles, opts, units);
  const allSpecs = [...specs, ...dep.specs, ...configSpecs];
  const platforms = [...new Set(units.flatMap((u) => u.platforms))];
  const hints = [...new Set(units.flatMap((u) => u.languageHints))];
  return makeResult("web-source",
    { kind: "source", value: files[0]?.filename ?? "swift-project" },
    allSpecs, {
      language: "swift",
      method: "Swift AST + flow-sensitive AST data-flow + iOS/macOS config + SPM/CocoaPods/Carthage/Xcode static analysis (Phase 51, own parser not SwiftSyntax/SourceKit); Package.swift/build scripts/CocoaPods hooks never executed, dependencies never installed",
      swiftRules: String(SWIFT_RULES.length),
      swiftFiles: String(sourceFiles.length),
      frameworks: frameworks.join(", ") || "none detected",
      platforms: platforms.join(", ") || "not detected",
      languageVersion: hints.length
        ? `syntax hints: ${hints.join("; ")}`
        : depParse.toolsVersion
          ? `swift-tools-version ${depParse.toolsVersion} (Package.swift)`
          : "no version-specific syntax detected",
      dependencies: String(dep.dependencies),
      dependencyPurls: depParse.dependencies
        .map((d) => d.purl).slice(0, 20).join(", ") || "none",
      configFiles: configFiles.map((f) => f.filename)
        .join(", ") || "none supplied",
      advisorySources: (options.intel?.length
        ? `imported intel (${options.intel.length} entries; source/freshness cited per finding)`
        : "built-in advisory dataset is empty (no invented entries); import OSV/NVD/GitHub Advisory intel to match"),
      limitations: SW_LIMITATIONS,
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review; OBSERVATION = hardening note",
    });
}

/* ============================ reports ============================ */
function swSeveritySummary(result: AnalysisResult): string {
  const counts: Record<string, number> = {};
  for (const f of result.findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .filter((s) => counts[s])
    .map((s) => `${s} ${counts[s]}`).join(", ") || "no findings";
}
export function swiftReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD Swift Security Report",
    analyzerVersion: SWIFT_ANALYZER_VERSION,
    ruleVersion: SWIFT_RULE_VERSION,
    swiftSyntaxVersion: SWIFT_SYNTAX_VERSION,
    generatedAt: new Date().toISOString(),
    summary: swSeveritySummary(result),
    limitations: SW_LIMITATIONS,
    result,
  }, null, 2);
}
export function swiftReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) =>
    [f.ruleId ?? f.findingId, f])).entries()]
    .map(([id, f]) => {
      const meta = SWIFT_RULE_MAP.get(id);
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
          tags: ["security", "swift", "ios", "macos"] },
      };
    });
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "SafePhone BD Swift Analyzer",
        version: SWIFT_ANALYZER_VERSION,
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
export function swiftReportCsv(result: AnalysisResult): string {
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
export function swiftReportHtml(result: AnalysisResult): string {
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
    `<title>SafePhone BD Swift Report</title></head><body>` +
    `<h1>SafePhone BD — Swift Security Report</h1>` +
    `<h2>Executive summary</h2>` +
    `<p>Analyzer ${SWIFT_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} findings ` +
    `(${swSeveritySummary(result)}). Scanned code, Package.swift, ` +
    `build scripts and CocoaPods hooks were never executed or ` +
    `uploaded; dependencies were never installed. Known ` +
    `limitations: ${esc(SW_LIMITATIONS)}</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6"><thead><tr>` +
    `<th>Rule</th><th>Severity</th><th>CWE</th><th>Location</th>` +
    `<th>Evidence</th><th>Explanation</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table></body></html>`;
}
/** Real zero-dependency PDF 1.4 generation (same engine as
 * Phase 45-50, paginated text report with computed xref table). */
export function swiftReportPdf(result: AnalysisResult): Uint8Array {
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
    "SafePhone BD - Swift Security Report",
    `Analyzer ${SWIFT_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${swSeveritySummary(result)})`,
    "Scanned code/Package.swift/build scripts/CocoaPods hooks were never executed.",
    "Own TypeScript parser, NOT SwiftSyntax/SourceKit (no semantic claim).",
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
export function benchmarkSwift(files: SwiftFileInput[]): {
  files: number; loc: number; parseMs: number; analyzeMs: number;
  dependencyMs: number; findings: number;
} {
  const loc = files.reduce(
    (n, f) => n + f.code.split(/\r?\n/).length, 0);
  const t0 = performance.now();
  for (const f of files) {
    if (isSwiftSourceFile(f.filename)) {
      parseSwift(f.code, f.filename);
    }
  }
  const t1 = performance.now();
  const projectResult = analyzeSwiftProject(files);
  const t2 = performance.now();
  analyzeSwiftDependencySpecs(
    files.filter((f) => isSwiftManifest(f.filename)));
  const t3 = performance.now();
  return {
    files: files.length, loc,
    parseMs: Math.round((t1 - t0) * 10) / 10,
    analyzeMs: Math.round((t2 - t1) * 10) / 10,
    dependencyMs: Math.round((t3 - t2) * 10) / 10,
    findings: projectResult.findings.length,
  };
}
