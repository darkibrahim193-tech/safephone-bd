/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 48 — Professional C & C++ Source Code Security Analyzer.
 *
 * Genuine C/C++ lexer + bounded preprocessor (object/function-like
 * macro expansion, #include tracking within supplied files, #define
 * constants, conditional directives evaluated where determinable;
 * unknown conditions keep both branches — documented) +
 * recursive-descent/Pratt parser in TypeScript producing a real
 * AST (declarations, functions/methods, classes/structs/unions/
 * enums, inheritance/virtual, templates parsed with basic
 * instantiation awareness, namespaces, lambdas, exceptions,
 * pointers/references, casts, new/delete, smart pointers, STL
 * containers, concurrency primitives), control-flow-aware
 * intraprocedural memory-lifecycle + data-flow/taint analysis
 * with interprocedural/cross-file summaries, build-system +
 * compiler-hardening static analysis and Android NDK/JNI rules.
 * Runs fully offline (browser PWA + CLI); scanned source,
 * binaries and build scripts (CMake/Makefile/configure/Conan)
 * are NEVER executed, dependencies are never installed, source
 * is never uploaded, and no LLVM/Clang toolchain is bundled
 * into Android/Web (unjustified size). No LLM, no paid APIs.
 * Evidence secrets are always redacted.
 *
 * Honest limits: Clang LibTooling/AST/Static Analyzer/clang-tidy
 * and tree-sitter native binaries cannot run in the offline
 * browser PWA on the phone — this is a clearly labelled
 * supported analysis mode, NOT compiler-grade semantic analysis:
 * no complete type checking, no full points-to/alias analysis,
 * no proven data-race detection (concurrency findings are
 * potential/manual-review), template instantiation is not
 * performed, and macro expansion is bounded. The existing Rust
 * core and C++ binary-inspection engine (cpp-engine/, Phase 5.5)
 * are separate native modules; this analyzer deliberately adds
 * no new JNI/FFI boundary to them (measured benefit: none for
 * offline source analysis; integration is via the shared
 * finding schema only).
 *
 * Syntax fixtures actually tested: C99 (designated initializers,
 * _Bool, restrict), C11 (_Generic, _Static_assert, anonymous
 * struct/union shape), C17 (same grammar), C23 (typeof, nullptr,
 * constexpr shape); C++11 (lambda, nullptr, range-for, enum
 * class, override), C++14 (generic lambda shape, digit
 * separators), C++17 (structured bindings, if-init, string_view),
 * C++20 (concepts/requires shape, spaceship <=>, consteval),
 * C++23 (if consteval shape, deducing-this shape tolerated).
 * Standards are reported as "syntax fixtures tested", never as
 * full standard conformance. */

export const CXX_ANALYZER_VERSION = "2.0.0";
export const CXX_RULE_VERSION = "1.0.0";

const cxxLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ preprocessor ============================ */
export interface CxxDiagnostic { line: number; col: number; message: string }
export interface CxxMacro {
  name: string; params: string[] | null; body: string; line: number;
}
export interface CxxPreprocess {
  /** code with directive lines blanked (line numbers preserved) */
  code: string;
  includes: { path: string; system: boolean; line: number }[];
  macros: Map<string, CxxMacro>;
  defines: Map<string, string>;
  diagnostics: CxxDiagnostic[];
  conditionalBranchesKept: number;
}

function evalPreprocExpr(expr: string, defines: Map<string, string>): boolean | null {
  let e = expr.trim();
  e = e.replace(/defined\s*\(\s*([A-Za-z_]\w*)\s*\)/g,
    (_m, n: string) => (defines.has(n) ? "1" : "0"));
  e = e.replace(/defined\s+([A-Za-z_]\w*)/g,
    (_m, n: string) => (defines.has(n) ? "1" : "0"));
  e = e.replace(/\b([A-Za-z_]\w*)\b/g, (m, n: string) => {
    const v = defines.get(n);
    if (v !== undefined && /^-?\d+$/.test(v.trim())) return v.trim();
    return m === "true" ? "1" : m === "false" ? "0" : "0";
  });
  if (!/^[\d\s()!&|<>+\-*/%=]+$/.test(e)) return null;
  // Tiny recursive-descent evaluator — no code execution, ever.
  const toks = e.match(/\d+|&&|\|\||==|!=|<=|>=|[()!<>+\-*/%]/g) ?? [];
  let pos = 0;
  const peek = () => toks[pos];
  const parsePrimary = (): number | null => {
    const t = toks[pos++];
    if (t === undefined) return null;
    if (t === "(") {
      const v = parseOr();
      if (toks[pos++] !== ")") return null;
      return v;
    }
    if (t === "!") { const v = parsePrimary(); return v === null ? null : (v ? 0 : 1); }
    if (t === "-") { const v = parsePrimary(); return v === null ? null : -v; }
    if (t === "+") return parsePrimary();
    return /^\d+$/.test(t) ? parseInt(t, 10) : null;
  };
  const parseMul = (): number | null => {
    let v = parsePrimary();
    while (v !== null && ["*", "/", "%"].includes(peek() ?? "")) {
      const op = toks[pos++];
      const r = parsePrimary();
      if (r === null) return null;
      v = op === "*" ? v * r : op === "/" ? (r === 0 ? 0 : Math.trunc(v / r)) : (r === 0 ? 0 : v % r);
    }
    return v;
  };
  const parseAdd = (): number | null => {
    let v = parseMul();
    while (v !== null && (peek() === "+" || peek() === "-")) {
      const op = toks[pos++];
      const r = parseMul();
      if (r === null) return null;
      v = op === "+" ? v + r : v - r;
    }
    return v;
  };
  const parseCmp = (): number | null => {
    let v = parseAdd();
    while (v !== null && ["==", "!=", "<=", ">=", "<", ">"].includes(peek() ?? "")) {
      const op = toks[pos++];
      const r = parseAdd();
      if (r === null) return null;
      v = op === "==" ? (v === r ? 1 : 0)
        : op === "!=" ? (v !== r ? 1 : 0)
        : op === "<=" ? (v <= r ? 1 : 0)
        : op === ">=" ? (v >= r ? 1 : 0)
        : op === "<" ? (v < r ? 1 : 0) : (v > r ? 1 : 0);
    }
    return v;
  };
  const parseAnd = (): number | null => {
    let v = parseCmp();
    while (v !== null && peek() === "&&") {
      pos++;
      const r = parseCmp();
      if (r === null) return null;
      v = v && r ? 1 : 0;
    }
    return v;
  };
  const parseOr = (): number | null => {
    let v = parseAnd();
    while (v !== null && peek() === "||") {
      pos++;
      const r = parseAnd();
      if (r === null) return null;
      v = v || r ? 1 : 0;
    }
    return v;
  };
  const value = parseOr();
  return value === null || pos !== toks.length ? null : value !== 0;
}

export function preprocessCxx(code: string): CxxPreprocess {
  const src = code.replace(/\\\r?\n/g, " ").replace(/\r\n?/g, "\n");
  const lines = src.split("\n");
  const out: string[] = [];
  const includes: CxxPreprocess["includes"] = [];
  const macros = new Map<string, CxxMacro>();
  const defines = new Map<string, string>();
  const diagnostics: CxxDiagnostic[] = [];
  let conditionalBranchesKept = 0;
  // stack frames: parentActive, branchTaken, active, unknown
  interface Frame { parent: boolean; taken: boolean; active: boolean; unknown: boolean }
  const stack: Frame[] = [];
  const active = () => stack.every((f) => f.active);
  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const m = raw.match(/^\s*#\s*([A-Za-z_]\w*)?\s*(.*)$/);
    if (!m) { out.push(active() ? raw : ""); return; }
    out.push("");
    const directive = m[1] ?? "";
    const rest = (m[2] ?? "").replace(/\/\/.*$/, "").trim();
    switch (directive) {
      case "include": {
        if (!active()) break;
        const inc = rest.match(/^(<([^>]+)>|"([^"]+)")/);
        if (inc) includes.push({
          path: inc[2] ?? inc[3] ?? "", system: !!inc[2], line: lineNo,
        });
        break;
      }
      case "define": {
        if (!active()) break;
        const dm = rest.match(/^([A-Za-z_]\w*)(\(([^)]*)\))?\s*(.*)$/);
        if (dm) {
          const isFunc = dm[2] !== undefined &&
            rest[dm[1].length] === "(";
          const params = isFunc
            ? (dm[3].trim() ? dm[3].split(",").map((p) => p.trim()) : [])
            : null;
          macros.set(dm[1], {
            name: dm[1], params, body: dm[4] ?? "", line: lineNo,
          });
          if (!isFunc) defines.set(dm[1], (dm[4] ?? "").trim());
        }
        break;
      }
      case "undef":
        if (active()) { macros.delete(rest); defines.delete(rest); }
        break;
      case "ifdef": case "ifndef": {
        const parent = active();
        const known = defines.has(rest.split(/\s/)[0]) ||
          macros.has(rest.split(/\s/)[0]);
        // Unknown symbols (compiler/platform macros) keep both
        // branches: a header guard is determinable only when the
        // symbol was defined in this file.
        const guardLike = /(_H|_HPP|_GUARD|_INCLUDED)$/.test(rest);
        let cond: boolean | null;
        if (known) cond = directive === "ifdef";
        else if (guardLike && directive === "ifndef") cond = true;
        else cond = null;
        if (cond === null) conditionalBranchesKept++;
        stack.push({
          parent, unknown: cond === null,
          taken: cond === true,
          active: parent && cond !== false,
        });
        break;
      }
      case "if": {
        const parent = active();
        const cond = evalPreprocExpr(rest, defines);
        if (cond === null) conditionalBranchesKept++;
        stack.push({
          parent, unknown: cond === null, taken: cond === true,
          active: parent && cond !== false,
        });
        break;
      }
      case "elif": {
        const frame = stack[stack.length - 1];
        if (!frame) {
          diagnostics.push({ line: lineNo, col: 1, message: "#elif without #if (parser recovery)" });
          break;
        }
        if (frame.taken && !frame.unknown) { frame.active = false; break; }
        const cond = evalPreprocExpr(rest, defines);
        if (cond === null) { frame.unknown = true; frame.active = frame.parent; conditionalBranchesKept++; }
        else { frame.active = frame.parent && cond; frame.taken = cond; }
        break;
      }
      case "else": {
        const frame = stack[stack.length - 1];
        if (!frame) {
          diagnostics.push({ line: lineNo, col: 1, message: "#else without #if (parser recovery)" });
          break;
        }
        frame.active = frame.parent && (frame.unknown || !frame.taken);
        frame.taken = true;
        break;
      }
      case "endif":
        if (!stack.pop()) {
          diagnostics.push({ line: lineNo, col: 1, message: "#endif without #if (parser recovery)" });
        }
        break;
      case "error":
        if (active()) diagnostics.push({
          line: lineNo, col: 1, message: `#error ${rest}`.slice(0, 120),
        });
        break;
      default:
        break; // pragma/line/ident: recorded nowhere, never executed
    }
  });
  if (stack.length) {
    diagnostics.push({
      line: lines.length, col: 1,
      message: "unterminated conditional directive (parser recovery)",
    });
  }
  return {
    code: out.join("\n"), includes, macros, defines, diagnostics,
    conditionalBranchesKept,
  };
}

/* ============================ lexer ============================ */
export interface CxxToken {
  type: "id" | "str" | "char" | "num" | "sym" | "eof";
  value: string; line: number; col: number;
}
const CXX_MAX_TOKENS = 800000;
const CXX_OPS = [
  "<=>", "...", "->*", "<<=", ">>=", "++", "--", "->", ".*", "::",
  "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=",
  "&=", "|=", "^=", "<<", ">>", "##",
  "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "=", "<", ">",
  "(", ")", "[", "]", "{", "}", ",", ";", ":", ".", "?", "#",
];

function decodeCString(raw: string): string {
  return raw.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|[0-7]{1,3}|.)/g,
    (_m, esc: string) => {
      switch (esc) {
        case "n": return "\n"; case "t": return "\t";
        case "r": return "\r"; case "0": return "\0";
        case "\\": return "\\"; case '"': return '"';
        case "'": return "'";
        default:
          if (esc.startsWith("x") || esc.startsWith("u")) {
            return String.fromCharCode(parseInt(esc.slice(1), 16));
          }
          if (/^[0-7]+$/.test(esc)) {
            return String.fromCharCode(parseInt(esc, 8));
          }
          return esc;
      }
    });
}

export function lexCxx(code: string): {
  tokens: CxxToken[]; diagnostics: CxxDiagnostic[];
} {
  const tokens: CxxToken[] = [];
  const diagnostics: CxxDiagnostic[] = [];
  const src = code;
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  while (i < src.length && tokens.length < CXX_MAX_TOKENS) {
    const ch = src[i];
    if (ch === "\n" || ch === " " || ch === "\t" || ch === "\f" ||
        ch === "\v" || ch === "\r") { adv(1); continue; }
    if (src.startsWith("//", i)) {
      while (i < src.length && src[i] !== "\n") adv(1);
      continue;
    }
    if (src.startsWith("/*", i)) {
      const startLine = line;
      adv(2);
      while (i < src.length && !src.startsWith("*/", i)) adv(1);
      if (i >= src.length) {
        diagnostics.push({ line: startLine, col: 1,
          message: "unterminated block comment" });
      } else adv(2);
      continue;
    }
    const startLine = line, startCol = col();
    // string/char literal with optional encoding prefix + raw string
    const prefix = src.slice(i).match(/^(?:u8|u|U|L)?(R)?(["'])/);
    if (prefix && (ch === '"' || ch === "'" ||
        /^(?:u8|u|U|L)["']/.test(src.slice(i)) ||
        /^(?:u8|u|U|L)?R"/.test(src.slice(i)))) {
      const isRaw = !!prefix[1];
      const quote = prefix[2];
      adv(prefix[0].length);
      let raw = "";
      let closed = false;
      if (isRaw) {
        const delimMatch = src.slice(i).match(/^([^()\s\\]{0,16})\(/);
        const delim = delimMatch?.[1] ?? "";
        adv(delim.length + 1);
        const end = `)${delim}"`;
        const at = src.indexOf(end, i);
        if (at >= 0) {
          raw = src.slice(i, at);
          adv(at - i + end.length);
          closed = true;
        } else { raw = src.slice(i); adv(src.length - i); }
      } else {
        while (i < src.length) {
          const c = src[i];
          if (c === "\\") { raw += src.slice(i, i + 2); adv(2); continue; }
          if (c === quote) { adv(1); closed = true; break; }
          if (c === "\n") break;
          raw += c; adv(1);
        }
      }
      if (!closed) {
        diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated string/char literal" });
      }
      tokens.push({
        type: quote === "'" ? "char" : "str",
        value: isRaw ? raw : decodeCString(raw),
        line: startLine, col: startCol,
      });
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      let raw = "";
      while (i < src.length && /[0-9a-fA-FxXbBoOeEpP._'uUlLfF+-]/.test(src[i])) {
        if ((src[i] === "+" || src[i] === "-") && !/[eEpP]$/.test(raw)) break;
        if (src[i] === "." && src[i + 1] === ".") break;
        raw += src[i]; adv(1);
      }
      tokens.push({ type: "num", value: raw, line: startLine, col: startCol });
      continue;
    }
    if (/[A-Za-z_$]/.test(ch) || src.charCodeAt(i) >= 0x80) {
      let raw = "";
      while (i < src.length &&
          (/[A-Za-z0-9_$]/.test(src[i]) || src.charCodeAt(i) >= 0x80)) {
        raw += src[i]; adv(1);
      }
      tokens.push({ type: "id", value: raw, line: startLine, col: startCol });
      continue;
    }
    let matched = "";
    for (const op of CXX_OPS) {
      if (src.startsWith(op, i)) { matched = op; break; }
    }
    if (matched) {
      tokens.push({ type: "sym", value: matched, line: startLine, col: startCol });
      adv(matched.length);
      continue;
    }
    diagnostics.push({ line: startLine, col: startCol,
      message: `unexpected character ${JSON.stringify(ch)}` });
    adv(1);
  }
  tokens.push({ type: "eof", value: "", line, col: col() });
  return { tokens, diagnostics };
}

/** Bounded macro expansion over the token stream. Object-like and
 * function-like macros expand with the invocation's line/col;
 * recursion and total expansions are capped (documented limit). */
export function expandMacros(
  tokens: CxxToken[], macros: Map<string, CxxMacro>,
): { tokens: CxxToken[]; expansions: number } {
  let expansions = 0;
  const MAX_EXPANSIONS = 20000;
  const expandOnce = (input: CxxToken[], depth: number): CxxToken[] => {
    if (depth > 8 || expansions > MAX_EXPANSIONS) return input;
    const out: CxxToken[] = [];
    let changed = false;
    for (let i = 0; i < input.length; i++) {
      const tok = input[i];
      const macro = tok.type === "id" ? macros.get(tok.value) : undefined;
      if (!macro || !macro.body.trim()) { out.push(tok); continue; }
      if (macro.params === null) {
        // Do not expand a macro into its own name (self-reference)
        const body = lexCxx(macro.body).tokens.slice(0, -1)
          .filter((t) => !(t.type === "id" && t.value === macro.name));
        if (!body.length) { out.push(tok); continue; }
        expansions++; changed = true;
        out.push(...body.map((t) => ({ ...t, line: tok.line, col: tok.col })));
        continue;
      }
      if (input[i + 1]?.value !== "(") { out.push(tok); continue; }
      // collect arguments
      const args: CxxToken[][] = [];
      let cur: CxxToken[] = [];
      let nest = 0;
      let j = i + 1;
      for (; j < input.length; j++) {
        const t = input[j];
        if (t.value === "(" || t.value === "[" || t.value === "{") nest++;
        if (t.value === ")" || t.value === "]" || t.value === "}") {
          nest--;
          if (nest === 0) break;
        }
        if (nest === 1 && t.value === ",") { args.push(cur); cur = []; continue; }
        if (j > i + 1) cur.push(t);
      }
      if (j >= input.length) { out.push(tok); continue; }
      if (cur.length || args.length) args.push(cur);
      const bodyToks = lexCxx(macro.body).tokens.slice(0, -1);
      const substituted: CxxToken[] = [];
      for (const bt of bodyToks) {
        const pIdx = bt.type === "id" ? macro.params.indexOf(bt.value) : -1;
        if (pIdx >= 0 && args[pIdx]) {
          substituted.push(...args[pIdx].map((t) =>
            ({ ...t, line: tok.line, col: tok.col })));
        } else if (bt.value !== "##" && bt.value !== "#") {
          substituted.push({ ...bt, line: tok.line, col: tok.col });
        }
      }
      expansions++; changed = true;
      out.push(...substituted);
      i = j;
    }
    return changed ? expandOnce(out, depth + 1) : out;
  };
  const expanded = expandOnce(tokens.slice(0, -1), 0);
  expanded.push(tokens[tokens.length - 1]);
  return { tokens: expanded, expansions };
}

/* ============================ AST ============================ */
export interface CxxNode {
  kind: string; name?: string; value?: string;
  line: number; col: number; endLine?: number;
  children: CxxNode[];
  extra?: Record<string, unknown>;
}
export interface CxxUnit {
  filename: string;
  language: "c" | "cpp";
  program: CxxNode;
  diagnostics: CxxDiagnostic[];
  declarations: number;
  includes: { path: string; system: boolean; line: number }[];
  defines: Map<string, string>;
  conditionalBranchesKept: number;
  macroExpansions: number;
  classes: CxxClassInfo[];
  functions: CxxNode[];
  globals: CxxNode[];
}
export interface CxxClassInfo {
  name: string; line: number; bases: string[];
  hasVirtual: boolean; hasVirtualDtor: boolean; hasDtor: boolean;
  isStruct: boolean; file: string;
}

const TYPE_WORDS = new Set([
  "void", "bool", "char", "short", "int", "long", "float", "double",
  "signed", "unsigned", "size_t", "ssize_t", "ptrdiff_t", "int8_t",
  "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t",
  "uint64_t", "intptr_t", "uintptr_t", "wchar_t", "char8_t",
  "char16_t", "char32_t", "auto", "_Bool", "FILE", "va_list",
  "jint", "jlong", "jboolean", "jbyte", "jchar", "jshort", "jfloat",
  "jdouble", "jstring", "jobject", "jclass", "jbyteArray", "jintArray",
  "jobjectArray", "jarray", "JNIEnv", "JavaVM",
]);
const QUALIFIERS = new Set([
  "const", "volatile", "static", "extern", "inline", "virtual",
  "explicit", "friend", "constexpr", "consteval", "constinit",
  "mutable", "register", "restrict", "_Atomic", "thread_local",
  "noexcept", "override", "final", "public", "private", "protected",
  "typedef", "using", "typename", "class", "struct", "union", "enum",
  "template", "concept", "requires", "export", "asm", "__inline",
  "__inline__", "__forceinline", "JNIEXPORT", "JNICALL", "APIENTRY",
  "WINAPI", "__stdcall", "__cdecl", "__fastcall", "__declspec",
  "_Noreturn", "noreturn",
]);
const KEYWORDS = new Set([
  ...QUALIFIERS, ...TYPE_WORDS,
  "if", "else", "for", "while", "do", "switch", "case", "default",
  "break", "continue", "return", "goto", "sizeof", "alignof",
  "alignas", "decltype", "noexcept", "static_cast", "dynamic_cast",
  "reinterpret_cast", "const_cast", "new", "delete", "this",
  "nullptr", "NULL", "true", "false", "try", "catch", "throw",
  "namespace", "template", "operator", "co_await", "co_yield",
  "co_return", "concept", "requires", "asm", "_Generic",
  "_Static_assert", "static_assert", "typeof", "__typeof__",
]);

class CxxParser {
  private pos = 0;
  diagnostics: CxxDiagnostic[] = [];
  declarations = 0;
  classes: CxxClassInfo[] = [];
  functions: CxxNode[] = [];
  globals: CxxNode[] = [];
  private typeNames = new Set<string>(TYPE_WORDS);
  private filename: string;
  private language: "c" | "cpp";
  private toks: CxxToken[];

  constructor(toks: CxxToken[], filename: string,
    language: "c" | "cpp") {
    this.toks = toks;
    this.filename = filename;
    this.language = language;
    // Pre-scan user type names for declaration disambiguation.
    for (let i = 0; i < toks.length - 1; i++) {
      const t = toks[i];
      if (["class", "struct", "union", "enum"].includes(t.value) &&
          toks[i + 1].type === "id") {
        this.typeNames.add(toks[i + 1].value);
      }
      if (t.value === "typedef") {
        // last identifier before ';' is the alias
        let last = "";
        for (let j = i + 1; j < toks.length && toks[j].value !== ";"; j++) {
          if (toks[j].type === "id") last = toks[j].value;
        }
        if (last) this.typeNames.add(last);
      }
      if (t.value === "using" && toks[i + 1].type === "id" &&
          toks[i + 2]?.value === "=") {
        this.typeNames.add(toks[i + 1].value);
      }
    }
  }

  private peek(off = 0): CxxToken {
    return this.toks[Math.min(this.pos + off, this.toks.length - 1)];
  }
  private next(): CxxToken {
    const t = this.toks[this.pos];
    if (this.pos < this.toks.length - 1) this.pos++;
    return t;
  }
  private at(value: string): boolean { return this.peek().value === value; }
  private eat(value: string): boolean {
    if (this.at(value)) { this.next(); return true; }
    return false;
  }
  private node(kind: string, tok: CxxToken, name?: string,
    children: CxxNode[] = [], extra?: Record<string, unknown>): CxxNode {
    return { kind, name, line: tok.line, col: tok.col, children, extra };
  }
  private recover(): void {
    let depth = 0;
    while (this.peek().type !== "eof") {
      const v = this.peek().value;
      if (v === "{" || v === "(" || v === "[") depth++;
      if (v === "}" || v === ")" || v === "]") {
        if (depth === 0) return;
        depth--;
      }
      this.next();
      if (depth === 0 && v === ";") return;
    }
  }
  private skipBalanced(open: string, close: string): void {
    if (!this.eat(open)) return;
    let depth = 1;
    while (this.peek().type !== "eof" && depth > 0) {
      const v = this.next().value;
      if (v === open) depth++;
      else if (v === close) depth--;
    }
  }
  private skipTemplateArgs(): boolean {
    if (!this.at("<")) return false;
    let depth = 0;
    let save = this.pos;
    while (this.peek().type !== "eof") {
      const v = this.next().value;
      if (v === "<" || v === "<<") depth += v.length;
      else if (v === ">" || v === ">>" || v === ">>>") {
        depth -= v.length;
        if (depth <= 0) return true;
      } else if (v === ";" || v === "{" || v === "}") break;
      if (this.pos - save > 200) break;
    }
    this.pos = save;
    return false;
  }
  private skipAttributes(): void {
    while (this.at("[") && this.peek(1).value === "[") {
      this.next();
      this.skipBalanced("[", "]");
      this.eat("]");
    }
    while (this.at("__attribute__") || this.at("__declspec")) {
      this.next();
      this.skipBalanced("(", ")");
    }
  }

  parseProgram(): CxxNode {
    const start = this.peek();
    const children: CxxNode[] = [];
    let guard = 0;
    while (this.peek().type !== "eof" && guard++ < 100000) {
      const before = this.pos;
      try {
        const decl = this.parseExternal();
        if (decl) children.push(decl);
      } catch {
        this.diagnostics.push({
          line: this.peek().line, col: this.peek().col,
          message: "parser recovery at declaration",
        });
        this.recover();
      }
      if (this.pos === before) this.next();
    }
    return this.node("program", start, this.filename, children);
  }

  private parseExternal(): CxxNode | null {
    this.skipAttributes();
    if (this.eat(";")) return null;
    const tok = this.peek();
    if (tok.value === "namespace") {
      this.next();
      let name = "";
      while (this.peek().type === "id" || this.at("::")) {
        name += this.next().value;
      }
      if (this.eat("=")) { this.recover(); return null; }
      const children: CxxNode[] = [];
      if (this.eat("{")) {
        while (!this.at("}") && this.peek().type !== "eof") {
          const before = this.pos;
          const d = this.parseExternal();
          if (d) children.push(d);
          if (this.pos === before) this.next();
        }
        this.eat("}");
      }
      return this.node("namespace", tok, name, children);
    }
    if (tok.value === "extern" && this.peek(1).type === "str") {
      this.next(); this.next();
      if (this.eat("{")) {
        const children: CxxNode[] = [];
        while (!this.at("}") && this.peek().type !== "eof") {
          const before = this.pos;
          const d = this.parseExternal();
          if (d) children.push(d);
          if (this.pos === before) this.next();
        }
        this.eat("}");
        return this.node("externBlock", tok, undefined, children);
      }
      return this.parseExternal();
    }
    if (tok.value === "template") {
      this.next();
      this.skipBalanced("<", ">");
      // requires clause (C++20): skip until declaration start heuristically
      if (this.at("requires")) {
        this.next();
        let depth = 0;
        while (this.peek().type !== "eof") {
          const v = this.peek().value;
          if (v === "(" || v === "<") depth++;
          if (v === ")" || v === ">") depth--;
          if (depth <= 0 && (this.typeNames.has(v) ||
              QUALIFIERS.has(v) || v === "class" || v === "struct")) break;
          if (v === ";" || v === "{") break;
          this.next();
        }
      }
      const inner = this.parseExternal();
      if (inner) inner.extra = { ...(inner.extra ?? {}), template: true };
      return inner;
    }
    if (tok.value === "concept") { this.recover(); return null; }
    if (tok.value === "static_assert" || tok.value === "_Static_assert") {
      this.next(); this.skipBalanced("(", ")"); this.eat(";");
      return null;
    }
    if (tok.value === "using" && this.peek(1).value === "namespace") {
      this.recover(); return null;
    }
    return this.parseDeclaration(true);
  }

  /** Parse a type specifier sequence; returns type text or "". */
  private parseTypeSpec(): string {
    const parts: string[] = [];
    let guard = 0;
    while (guard++ < 40) {
      const t = this.peek();
      if (t.value === "const" || t.value === "volatile" ||
          t.value === "restrict" || t.value === "_Atomic" ||
          t.value === "typename" || t.value === "mutable") {
        parts.push(this.next().value);
        if (t.value === "_Atomic" && this.at("(")) {
          this.skipBalanced("(", ")");
        }
        continue;
      }
      if (t.value === "struct" || t.value === "class" ||
          t.value === "union" || t.value === "enum") {
        // Elaborated type or definition handled by caller when '{' follows name
        const save = this.pos;
        const kw = this.next().value;
        if (this.at("class") || this.at("struct")) this.next(); // enum class
        let name = "";
        if (this.peek().type === "id") name = this.next().value;
        if (this.at("{") || this.at(":") && kw === "enum") {
          this.pos = save;
          return parts.join(" ");
        }
        parts.push(kw, name);
        continue;
      }
      if (t.value === "decltype") {
        this.next(); this.skipBalanced("(", ")");
        parts.push("decltype");
        continue;
      }
      if (t.value === "typeof" || t.value === "__typeof__") {
        this.next(); this.skipBalanced("(", ")");
        parts.push("typeof");
        continue;
      }
      if (t.type === "id" && (this.typeNames.has(t.value) ||
          TYPE_WORDS.has(t.value) ||
          (this.peek(1).value === "::" &&
           this.peek(2).type === "id"))) {
        parts.push(this.next().value);
        // qualified / template type: std::vector<int>, ns::Type
        while (this.at("::") || this.at("<")) {
          if (this.at("::")) {
            this.next();
            if (this.peek().type === "id") parts.push("::" + this.next().value);
            else if (this.at("~")) { this.next(); parts.push("::~" + this.next().value); }
            else break;
          } else if (!this.skipTemplateArgs()) break;
          else parts.push("<...>");
        }
        continue;
      }
      if (t.value === "::" && this.peek(1).type === "id") {
        this.next();
        parts.push("::" + this.next().value);
        continue;
      }
      break;
    }
    return parts.join(" ").trim();
  }

  private isTypeStart(): boolean {
    const t = this.peek();
    if (TYPE_WORDS.has(t.value) || QUALIFIERS.has(t.value)) return true;
    if (t.value === "::") return true;
    if (t.type === "id" && this.typeNames.has(t.value)) {
      // Type name followed by identifier/*/&/<name> => declaration;
      // followed by '(' or '.' or '->' or operator => expression.
      const n = this.peek(1);
      if (n.type === "id" || n.value === "*" || n.value === "&" ||
          n.value === "&&" || n.value === "<" || n.value === "::") return true;
      return false;
    }
    if (t.type === "id" && this.peek(1).value === "::") {
      // Qualified name: std::string s / app::Box<int> box = declaration;
      // std::system(...) / std::move(x) = expression ( '(' after chain).
      let i = 1;
      while (this.peek(i).value === "::" &&
             this.peek(i + 1).type === "id") i += 2;
      if (this.peek(i).value === "<") {
        let depth = 0;
        while (this.peek(i).type !== "eof") {
          const w = this.peek(i).value;
          if (w === "<") depth++;
          if (w === ">") { depth--; if (depth === 0) { i++; break; } }
          if (w === ">>") { depth -= 2; if (depth <= 0) { i++; break; } }
          i++;
        }
      }
      const n = this.peek(i);
      return n.type === "id" || n.value === "*" || n.value === "&" ||
        n.value === "&&";
    }
    return false;
  }

  private parseDeclarator(): {
    name: string; pointers: number; isRef: boolean;
    arraySize?: CxxNode; tok: CxxToken;
  } {
    let pointers = 0;
    let isRef = false;
    while (this.at("*") || this.at("&") || this.at("&&") ||
        this.at("const") || this.at("restrict") || this.at("volatile")) {
      const v = this.next().value;
      if (v === "*") pointers++;
      if (v === "&" || v === "&&") isRef = true;
    }
    let name = "";
    let tok = this.peek();
    // qualified name A::B::name, destructor ~Name, operator overload
    const nameParts: string[] = [];
    while (true) {
      if (this.at("~")) { this.next(); nameParts.push("~"); continue; }
      if (this.at("operator")) {
        this.next();
        let op = "operator";
        while (!this.at("(") && this.peek().type !== "eof" &&
            this.peek().value !== ";") op += this.next().value;
        nameParts.push(op);
        break;
      }
      if (this.peek().type === "id") {
        tok = this.peek();
        nameParts.push(this.next().value);
        this.skipTemplateArgs();
        if (this.at("::")) { this.next(); nameParts.push("::"); continue; }
        break;
      }
      break;
    }
    name = nameParts.join("");
    let arraySize: CxxNode | undefined;
    while (this.at("[")) {
      this.next();
      if (!this.at("]")) arraySize = this.parseExpression();
      this.eat("]");
    }
    // bitfield
    if (this.at(":") && this.peek(1).type === "num") {
      this.next(); this.next();
    }
    return { name, pointers, isRef, arraySize, tok };
  }

  private parseParams(): CxxNode[] {
    const params: CxxNode[] = [];
    if (!this.eat("(")) return params;
    if (this.eat(")")) return params;
    let guard = 0;
    while (this.peek().type !== "eof" && guard++ < 200) {
      if (this.at("...")) {
        const t = this.next();
        params.push(this.node("param", t, "..."));
      } else if (this.at("void") && this.peek(1).value === ")") {
        this.next();
      } else {
        const start = this.peek();
        // function-pointer parameter: ret (*name)(args)
        const type = this.parseTypeSpec();
        let pointers = 0;
        let isRef = false;
        let name = "";
        if (this.at("(") && (this.peek(1).value === "*" ||
            this.peek(1).value === "&")) {
          this.next();
          while (this.at("*") || this.at("&")) {
            if (this.next().value === "*") pointers++;
          }
          if (this.peek().type === "id") name = this.next().value;
          this.eat(")");
          this.skipBalanced("(", ")");
        } else {
          const d = this.parseDeclarator();
          name = d.name; pointers = d.pointers; isRef = d.isRef;
          if (this.at("(")) this.skipBalanced("(", ")"); // function param
        }
        const children: CxxNode[] = [];
        if (this.eat("=")) children.push(this.parseExpression());
        params.push(this.node("param", start, name, children, {
          type, pointers, isRef,
        }));
      }
      if (this.eat(",")) continue;
      break;
    }
    this.eat(")");
    return params;
  }

  private parseClassBody(kindTok: CxxToken, kw: string,
    name: string, bases: string[]): CxxNode {
    const info: CxxClassInfo = {
      name, line: kindTok.line, bases, hasVirtual: false,
      hasVirtualDtor: false, hasDtor: false,
      isStruct: kw === "struct", file: this.filename,
    };
    if (name) this.classes.push(info);
    const members: CxxNode[] = [];
    this.eat("{");
    let guard = 0;
    while (!this.at("}") && this.peek().type !== "eof" && guard++ < 5000) {
      const before = this.pos;
      this.skipAttributes();
      if ((this.at("public") || this.at("private") ||
          this.at("protected")) && this.peek(1).value === ":") {
        this.next(); this.next(); continue;
      }
      if (this.eat(";")) continue;
      try {
        const member = this.parseDeclaration(false, info);
        if (member) members.push(member);
      } catch {
        this.diagnostics.push({
          line: this.peek().line, col: this.peek().col,
          message: "parser recovery in class body",
        });
        this.recover();
      }
      if (this.pos === before) this.next();
    }
    this.eat("}");
    return this.node("class", kindTok, name, members, {
      kw, bases, info,
    });
  }

  private parseDeclaration(external: boolean,
    owner?: CxxClassInfo): CxxNode | null {
    this.skipAttributes();
    const start = this.peek();
    let isTypedef = false;
    let isVirtual = false;
    let isStatic = false;
    let guard = 0;
    while (guard++ < 30) {
      const v = this.peek().value;
      if (v === "typedef") { isTypedef = true; this.next(); continue; }
      if (v === "virtual") { isVirtual = true; this.next(); continue; }
      if (v === "static") { isStatic = true; this.next(); continue; }
      if (["extern", "inline", "explicit", "friend", "constexpr",
        "consteval", "constinit", "mutable", "register", "thread_local",
        "export", "__inline", "__inline__", "JNIEXPORT", "JNICALL",
        "APIENTRY", "WINAPI", "__stdcall", "__cdecl", "__fastcall",
        "_Noreturn"].includes(v)) { this.next(); continue; }
      if (v === "__declspec" || v === "__attribute__") {
        this.next(); this.skipBalanced("(", ")"); continue;
      }
      break;
    }
    // using alias / using declaration
    if (this.at("using")) {
      this.next();
      if (this.peek().type === "id" && this.peek(1).value === "=") {
        const alias = this.next().value;
        this.typeNames.add(alias);
        this.next();
        this.parseTypeSpec();
        while (this.at("*") || this.at("&")) this.next();
        this.eat(";");
        this.declarations++;
        return this.node("typedef", start, alias);
      }
      this.recover();
      return null;
    }
    // class/struct/union/enum definition
    const kwTok = this.peek();
    if (["class", "struct", "union", "enum"].includes(kwTok.value)) {
      const save = this.pos;
      const kw = this.next().value;
      if (kw === "enum" && (this.at("class") || this.at("struct"))) this.next();
      let name = "";
      if (this.peek().type === "id") name = this.next().value;
      this.skipAttributes();
      if (kw === "enum" && this.at(":")) {
        this.next(); this.parseTypeSpec();
      }
      const bases: string[] = [];
      if (kw !== "enum" && this.at(":")) {
        this.next();
        let bguard = 0;
        while (!this.at("{") && this.peek().type !== "eof" && bguard++ < 100) {
          const t = this.peek();
          if (t.type === "id" &&
              !["public", "private", "protected", "virtual"].includes(t.value)) {
            bases.push(t.value);
          }
          this.next();
          if (this.at("<")) this.skipTemplateArgs();
        }
      }
      if (this.at("{")) {
        if (kw === "enum") {
          this.skipBalanced("{", "}");
          // optional declarators after enum definition
          const decls = this.parseDeclaratorList(start, kw, external);
          this.declarations++;
          return decls ?? this.node("enum", kwTok, name);
        }
        const cls = this.parseClassBody(kwTok, kw, name, bases);
        this.declarations++;
        // declarators after class definition: struct S {..} var;
        if (!this.at(";") && !this.at("}") &&
            this.peek().type !== "eof") {
          const decls = this.parseDeclaratorList(start, name || kw, external);
          if (decls) cls.children.push(decls);
        } else this.eat(";");
        return cls;
      }
      this.pos = save; // elaborated type declaration, fall through
    }
    // constructor/destructor without return type (inside class or qualified)
    if (owner && (this.peek().value === owner.name ||
        (this.at("~") && this.peek(1).value === owner.name)) &&
        (this.peek(1).value === "(" || this.peek(2).value === "(")) {
      return this.parseFunctionRest(start, "", owner, isVirtual);
    }
    const type = this.parseTypeSpec();
    if (!type && !this.at("~")) {
      // Not a declaration: expression statement or stray token.
      if (external) {
        // Function definition with omitted/unknown return type, or
        // macro-generated declaration: try name '(' params ')' body.
        if (this.peek().type === "id" && this.peek(1).value === "(") {
          return this.parseFunctionRest(start, "", owner, isVirtual);
        }
        this.diagnostics.push({
          line: start.line, col: start.col,
          message: "parser recovery at declaration",
        });
        this.recover();
        return null;
      }
      const expr = this.parseExpression();
      this.eat(";");
      return this.node("exprStmt", start, undefined, expr ? [expr] : []);
    }
    // structured binding: auto [a, b] = expr;
    if (this.at("[")) {
      this.next();
      const names: string[] = [];
      while (!this.at("]") && this.peek().type !== "eof") {
        if (this.peek().type === "id") names.push(this.next().value);
        else this.next();
      }
      this.eat("]");
      const children: CxxNode[] = [];
      if (this.eat("=")) children.push(this.parseExpression());
      else if (this.at("{") || this.at("(")) {
        children.push(this.parsePrimary());
      }
      this.eat(";");
      this.declarations++;
      return this.node("decl", start, names.join(","), children, {
        type, structuredBinding: true, names,
      });
    }
    return this.parseDeclaratorList(start, type, external, owner,
      isVirtual, isTypedef, isStatic);
  }

  private isParenInit(type: string): boolean {
    const classLike = type.includes("::") || /^[A-Z]/.test(type) ||
      /^(string|thread|jthread|mutex|lock_guard|unique_lock|scoped_lock|unique_ptr|shared_ptr|vector|map|set|array|ifstream|ofstream|fstream)$/
        .test(type.trim());
    if (!classLike) return false;
    // peek inside '(' ... : param-like content means function decl
    const first = this.peek(1);
    if (first.value === ")") return true; // Type var(); value-init
    if (first.type === "str" || first.type === "num" ||
        first.type === "char") return true;
    if (first.type === "id") {
      const second = this.peek(2);
      // single identifier argument: Type var(arg);
      if (second.value === ")" || second.value === ",") return true;
      // qualified type param: Type fn(std::string name)
      if (second.value === "::") return false;
      // Type fn(Other name) is a function; Type var(expr...) init
      if (second.type === "id" || second.value === "*" ||
          second.value === "&") return false;
      return true;
    }
    if (TYPE_WORDS.has(first.value) || QUALIFIERS.has(first.value)) {
      return false;
    }
    return true;
  }

  private parseDeclaratorList(start: CxxToken, type: string,
    external: boolean, owner?: CxxClassInfo, isVirtual = false,
    isTypedef = false, isStatic = false): CxxNode | null {
    const decls: CxxNode[] = [];
    let guard = 0;
    while (guard++ < 50) {
      const d = this.parseDeclarator();
      if (!d.name && !this.at("(")) {
        if (this.eat(";")) break;
        this.recover();
        break;
      }
      // function declaration/definition (but class-like type with
      // a non-parameter parenthesized initializer is a variable:
      // std::thread t(worker); std::lock_guard<...> guard(m);)
      if (this.at("(") && d.name && this.isParenInit(type)) {
        // fall through to paren initializer handling below
      } else if (this.at("(") && d.name) {
        const fn = this.parseFunctionTail(start, type, d.name, owner,
          isVirtual, d.pointers);
        if (fn) return fn;
        break;
      }
      const children: CxxNode[] = [];
      if (d.arraySize) children.push(d.arraySize);
      let initKind = "";
      if (this.eat("=")) {
        initKind = "assign";
        children.push(this.parseExpression());
      } else if (this.at("{")) {
        initKind = "brace";
        children.push(this.parseInitList());
      } else if (this.at("(")) {
        initKind = "paren";
        this.next();
        if (!this.at(")")) {
          children.push(this.parseExpression());
          while (this.eat(",")) children.push(this.parseExpression());
        }
        this.eat(")");
      }
      if (isTypedef && d.name) this.typeNames.add(d.name);
      const decl = this.node("decl", d.tok, d.name, children, {
        type, pointers: d.pointers, isRef: d.isRef,
        hasArray: !!d.arraySize, initKind, isStatic,
        external, ownerClass: owner?.name,
      });
      decls.push(decl);
      if (external && !owner) this.globals.push(decl);
      this.declarations++;
      if (this.eat(",")) continue;
      break;
    }
    this.eat(";");
    if (decls.length === 1) return decls[0];
    return decls.length
      ? this.node("declList", start, undefined, decls) : null;
  }

  private parseFunctionRest(start: CxxToken, type: string,
    owner: CxxClassInfo | undefined, isVirtual: boolean): CxxNode | null {
    const d = this.parseDeclarator();
    return this.parseFunctionTail(start, type, d.name, owner, isVirtual,
      d.pointers);
  }

  private parseFunctionTail(start: CxxToken, type: string, name: string,
    owner: CxxClassInfo | undefined, isVirtual: boolean,
    pointers: number): CxxNode | null {
    const params = this.parseParams();
    // trailing specifiers: const/noexcept/override/final/->type/requires
    let guard = 0;
    while (guard++ < 30) {
      const v = this.peek().value;
      if (["const", "noexcept", "override", "final", "volatile",
        "&", "&&"].includes(v)) {
        this.next();
        if (v === "noexcept" && this.at("(")) this.skipBalanced("(", ")");
        continue;
      }
      if (v === "->") { this.next(); this.parseTypeSpec();
        while (this.at("*") || this.at("&")) this.next(); continue; }
      if (v === "requires") {
        this.next();
        let depth = 0;
        while (this.peek().type !== "eof") {
          const w = this.peek().value;
          if (w === "(" || w === "<") depth++;
          if (w === ")" || w === ">") depth--;
          if (depth <= 0 && (w === "{" || w === ";")) break;
          this.next();
        }
        continue;
      }
      break;
    }
    // constructor initializer list
    const initChildren: CxxNode[] = [];
    if (this.at(":")) {
      this.next();
      let iguard = 0;
      while (!this.at("{") && this.peek().type !== "eof" && iguard++ < 200) {
        if (this.peek().type === "id") {
          const memberTok = this.next();
          const args: CxxNode[] = [];
          if (this.at("(") || this.at("{")) {
            const open = this.next().value;
            const close = open === "(" ? ")" : "}";
            if (!this.at(close)) {
              args.push(this.parseExpression());
              while (this.eat(",")) args.push(this.parseExpression());
            }
            this.eat(close);
          }
          initChildren.push(this.node("memberInit", memberTok,
            memberTok.value, args));
        } else this.next();
        if (!this.eat(",")) break;
      }
    }
    let body: CxxNode | undefined;
    if (this.at("{")) body = this.parseBlock();
    else if (this.eat("=")) {
      // = default / = delete / = 0
      while (!this.at(";") && this.peek().type !== "eof") this.next();
      this.eat(";");
    } else this.eat(";");
    const shortName = name.split("::").pop() ?? name;
    const isDtor = shortName.startsWith("~");
    if (owner) {
      if (isVirtual) owner.hasVirtual = true;
      if (isDtor) {
        owner.hasDtor = true;
        if (isVirtual) owner.hasVirtualDtor = true;
      }
    }
    const fn = this.node("func", start, name,
      [...params, ...initChildren, ...(body ? [body] : [])], {
        returnType: type, pointers, isVirtual,
        ownerClass: owner?.name, isDtor,
        hasBody: !!body,
      });
    if (body) this.functions.push(fn);
    this.declarations++;
    return fn;
  }

  private parseInitList(): CxxNode {
    const tok = this.peek();
    this.eat("{");
    const children: CxxNode[] = [];
    let guard = 0;
    while (!this.at("}") && this.peek().type !== "eof" && guard++ < 500) {
      if (this.at(".") && this.peek(1).type === "id" &&
          this.peek(2).value === "=") {
        this.next(); this.next(); this.next(); // designated initializer
      }
      if (this.at("{")) children.push(this.parseInitList());
      else children.push(this.parseExpression());
      if (!this.eat(",")) break;
      if (this.at("}")) break;
    }
    this.eat("}");
    return this.node("initList", tok, undefined, children);
  }

  private parseBlock(): CxxNode {
    const tok = this.peek();
    this.eat("{");
    const children: CxxNode[] = [];
    let guard = 0;
    while (!this.at("}") && this.peek().type !== "eof" && guard++ < 10000) {
      const before = this.pos;
      try {
        const stmt = this.parseStatement();
        if (stmt) children.push(stmt);
      } catch {
        this.diagnostics.push({
          line: this.peek().line, col: this.peek().col,
          message: "parser recovery in block",
        });
        this.recover();
      }
      if (this.pos === before) this.next();
    }
    const end = this.peek();
    this.eat("}");
    const block = this.node("block", tok, undefined, children);
    block.endLine = end.line;
    return block;
  }

  private parseStatement(): CxxNode | null {
    this.skipAttributes();
    const tok = this.peek();
    const v = tok.value;
    if (v === "{") return this.parseBlock();
    if (v === ";") { this.next(); return null; }
    if (v === "if") {
      this.next();
      if (this.at("constexpr") || this.at("consteval")) this.next();
      this.eat("(");
      const condChildren: CxxNode[] = [];
      // if-init: if (auto x = f(); cond)
      const save = this.pos;
      if (this.isTypeStart()) {
        const decl = this.parseDeclaration(false);
        if (decl && this.peek().value !== ")") {
          condChildren.push(decl);
          condChildren.push(this.parseExpression());
        } else if (decl) condChildren.push(decl);
        else { this.pos = save; condChildren.push(this.parseExpression()); }
      } else condChildren.push(this.parseExpression());
      this.eat(")");
      const thenBranch = this.parseStatement();
      const children = [...condChildren,
        ...(thenBranch ? [thenBranch] : [])];
      if (this.eat("else")) {
        const elseBranch = this.parseStatement();
        if (elseBranch) children.push(
          this.node("else", tok, undefined, [elseBranch]));
      }
      return this.node("if", tok, undefined, children);
    }
    if (v === "for") {
      this.next();
      this.eat("(");
      const children: CxxNode[] = [];
      // range-for detection: decl : expr
      const save = this.pos;
      let isRange = false;
      if (this.isTypeStart()) {
        const decl = this.parseDeclaration(false);
        if (decl) {
          children.push(decl);
          // parseDeclaration consumed ';' or stopped at ':'? It eats
          // ';' only; range-for ':' remains if decl had no init semi.
          if (this.at(":")) {
            isRange = true;
            this.next();
            children.push(this.parseExpression());
          }
        }
      }
      if (!children.length) {
        this.pos = save;
        if (!this.at(";")) children.push(this.parseExpression());
        this.eat(";");
      }
      if (!isRange) {
        if (!this.at(";") && !this.at(")")) {
          children.push(this.node("forCond", tok, undefined,
            [this.parseExpression()]));
        }
        this.eat(";");
        if (!this.at(")")) {
          children.push(this.node("forStep", tok, undefined,
            [this.parseExpression()]));
          while (this.eat(",")) {
            children.push(this.node("forStep", tok, undefined,
              [this.parseExpression()]));
          }
        }
      }
      this.eat(")");
      const body = this.parseStatement();
      if (body) children.push(body);
      return this.node("for", tok, undefined, children, { range: isRange });
    }
    if (v === "while") {
      this.next();
      this.eat("(");
      const children: CxxNode[] = [];
      if (this.isTypeStart()) {
        const decl = this.parseDeclaration(false);
        if (decl) children.push(decl);
      } else children.push(this.parseExpression());
      this.eat(")");
      const body = this.parseStatement();
      if (body) children.push(body);
      return this.node("while", tok, undefined, children);
    }
    if (v === "do") {
      this.next();
      const body = this.parseStatement();
      this.eat("while");
      this.eat("(");
      const cond = this.parseExpression();
      this.eat(")"); this.eat(";");
      return this.node("do", tok, undefined,
        [...(body ? [body] : []), cond]);
    }
    if (v === "switch") {
      this.next();
      this.eat("(");
      const children: CxxNode[] = [];
      if (this.isTypeStart()) {
        const decl = this.parseDeclaration(false);
        if (decl) children.push(decl);
        if (!this.at(")")) children.push(this.parseExpression());
      } else children.push(this.parseExpression());
      this.eat(")");
      const body = this.parseStatement();
      if (body) children.push(body);
      return this.node("switch", tok, undefined, children);
    }
    if (v === "case") {
      this.next();
      const expr = this.parseExpression();
      this.eat(":");
      return this.node("case", tok, undefined, [expr]);
    }
    if (v === "default" && this.peek(1).value === ":") {
      this.next(); this.next();
      return this.node("case", tok, "default");
    }
    if (v === "return" || v === "co_return" || v === "co_yield" ||
        v === "throw") {
      this.next();
      const children: CxxNode[] = [];
      if (!this.at(";")) children.push(this.parseExpression());
      this.eat(";");
      return this.node(v === "throw" ? "throw" : "return", tok,
        undefined, children);
    }
    if (v === "break" || v === "continue" || v === "goto") {
      this.next();
      let name = "";
      if (this.peek().type === "id") name = this.next().value;
      this.eat(";");
      return this.node(v, tok, name);
    }
    if (v === "try") {
      this.next();
      const children: CxxNode[] = [];
      const body = this.parseStatement();
      if (body) children.push(body);
      while (this.at("catch")) {
        const catchTok = this.next();
        const params = this.parseParams();
        const catchBody = this.parseStatement();
        children.push(this.node("catch", catchTok, undefined,
          [...params, ...(catchBody ? [catchBody] : [])]));
      }
      return this.node("try", tok, undefined, children);
    }
    if (v === "static_assert" || v === "_Static_assert") {
      this.next(); this.skipBalanced("(", ")"); this.eat(";");
      return null;
    }
    if (v === "asm" || v === "__asm__" || v === "__asm") {
      this.next();
      if (this.at("volatile")) this.next();
      this.skipBalanced("(", ")");
      this.eat(";");
      return this.node("asm", tok);
    }
    // label
    if (tok.type === "id" && this.peek(1).value === ":" &&
        !KEYWORDS.has(v)) {
      this.next(); this.next();
      return this.node("label", tok, v);
    }
    if (this.isTypeStart() || v === "typedef" || v === "using" ||
        v === "template") {
      if (v === "template") {
        this.next(); this.skipBalanced("<", ">");
      }
      return this.parseDeclaration(false);
    }
    const expr = this.parseExpression();
    this.eat(";");
    return this.node("exprStmt", tok, undefined, expr ? [expr] : []);
  }

  /* ---------------- expressions (Pratt) ---------------- */
  private static BIN_PREC: Record<string, number> = {
    ",": 1, "=": 2, "+=": 2, "-=": 2, "*=": 2, "/=": 2, "%=": 2,
    "&=": 2, "|=": 2, "^=": 2, "<<=": 2, ">>=": 2,
    "||": 3, "&&": 4, "|": 5, "^": 6, "&": 7,
    "==": 8, "!=": 8, "<": 9, ">": 9, "<=": 9, ">=": 9, "<=>": 9,
    "<<": 10, ">>": 10, "+": 11, "-": 11, "*": 12, "/": 12, "%": 12,
    ".*": 13, "->*": 13,
  };

  parseExpression(minPrec = 0): CxxNode {
    let left = this.parseUnary();
    let guard = 0;
    while (guard++ < 500) {
      const tok = this.peek();
      if (tok.value === "?" && minPrec <= 2) {
        this.next();
        const thenE = this.at(":") ? left : this.parseExpression(0);
        this.eat(":");
        const elseE = this.parseExpression(2);
        left = this.node("ternary", tok, undefined, [left, thenE, elseE]);
        continue;
      }
      const prec = CxxParser.BIN_PREC[tok.value];
      if (prec === undefined || prec < minPrec) break;
      // '<' may be template args after a name: handled in primary;
      // here treat as comparison.
      this.next();
      const rightAssoc = prec === 2;
      const right = this.parseExpression(rightAssoc ? prec : prec + 1);
      const kind = prec === 2 && tok.value !== ","
        ? "assign" : "binary";
      left = this.node(kind, tok, undefined, [left, right],
        { op: tok.value });
    }
    return left;
  }

  private parseUnary(): CxxNode {
    const tok = this.peek();
    const v = tok.value;
    if (["!", "~", "-", "+", "*", "&", "++", "--", "co_await"].includes(v)) {
      this.next();
      const operand = this.parseUnary();
      return this.node("unary", tok, undefined, [operand], { op: v });
    }
    if (v === "sizeof" || v === "alignof" || v === "noexcept" ||
        v === "decltype") {
      this.next();
      if (this.at("(")) {
        // sizeof(type) vs sizeof(expr): try type first
        const save = this.pos;
        this.next();
        const type = this.parseTypeSpec();
        let pointers = 0;
        while (this.at("*")) { this.next(); pointers++; }
        if (type && this.at(")")) {
          this.next();
          return this.node("sizeof", tok, type, [], { pointers });
        }
        this.pos = save;
      }
      const operand = this.parseUnary();
      return this.node("sizeof", tok, undefined, [operand]);
    }
    if (["static_cast", "dynamic_cast", "reinterpret_cast",
      "const_cast"].includes(v)) {
      this.next();
      let target = "";
      if (this.at("<")) {
        const save = this.pos;
        this.next();
        target = this.parseTypeSpec();
        while (this.at("*") || this.at("&") || this.at("&&") ||
            this.at("const")) target += this.next().value;
        if (!this.eat(">")) { this.pos = save; }
      }
      this.eat("(");
      const operand = this.parseExpression();
      this.eat(")");
      return this.node("cast", tok, target, [operand], { castKind: v });
    }
    if (v === "new") {
      this.next();
      if (this.at("(")) {
        // placement new: new (ptr) Type(...) — only when followed by type
        const save = this.pos;
        this.next();
        const placement = this.parseExpression();
        if (this.eat(")")) {
          const type = this.parseTypeSpec();
          if (type) {
            return this.finishNew(tok, type, [placement]);
          }
        }
        this.pos = save;
      }
      const type = this.parseTypeSpec();
      return this.finishNew(tok, type, []);
    }
    if (v === "delete") {
      this.next();
      let isArray = false;
      if (this.eat("[")) { this.eat("]"); isArray = true; }
      const operand = this.parseUnary();
      return this.node("delete", tok, undefined, [operand],
        { isArray });
    }
    // C-style cast: (Type)expr / (Type*)expr
    if (v === "(") {
      const save = this.pos;
      this.next();
      const type = this.parseTypeSpec();
      let pointers = 0;
      let isRef = false;
      while (this.at("*") || this.at("&") || this.at("const")) {
        const w = this.next().value;
        if (w === "*") pointers++;
        if (w === "&") isRef = true;
      }
      if (type && this.at(")") &&
          !["(", "{", ";", ",", "?", ":"].includes(this.peek(1).value) &&
          this.peek(1).value !== "}") {
        // Heuristic: cast only when type is a known type name or
        // pointer/ref cast; otherwise parenthesized expression.
        const baseType = type.split(" ").pop() ?? "";
        if (pointers > 0 || isRef || TYPE_WORDS.has(baseType) ||
            this.typeNames.has(baseType)) {
          this.next();
          const operand = this.parseUnary();
          return this.node("cast", tok, type, [operand],
            { castKind: "c-style", pointers });
        }
      }
      this.pos = save;
    }
    return this.parsePostfix(this.parsePrimary());
  }

  private finishNew(tok: CxxToken, type: string,
    placement: CxxNode[]): CxxNode {
    const children: CxxNode[] = [...placement];
    let isArray = false;
    if (this.at("[")) {
      this.next();
      isArray = true;
      if (!this.at("]")) children.push(this.parseExpression());
      this.eat("]");
    }
    if (this.at("(")) {
      this.next();
      if (!this.at(")")) {
        children.push(this.parseExpression());
        while (this.eat(",")) children.push(this.parseExpression());
      }
      this.eat(")");
    } else if (this.at("{")) {
      children.push(this.parseInitList());
    }
    return this.node("new", tok, type, children, { isArray });
  }

  private parsePostfix(left: CxxNode): CxxNode {
    let guard = 0;
    while (guard++ < 200) {
      const tok = this.peek();
      if (tok.value === "(") {
        this.next();
        const args: CxxNode[] = [];
        if (!this.at(")")) {
          args.push(this.parseExpression(2));
          while (this.eat(",")) args.push(this.parseExpression(2));
        }
        this.eat(")");
        left = this.node("call", tok, undefined, [left, ...args]);
        continue;
      }
      if (tok.value === "[") {
        this.next();
        const idx = this.at("]") ? null : this.parseExpression();
        this.eat("]");
        left = this.node("index", tok, undefined,
          idx ? [left, idx] : [left]);
        continue;
      }
      if (tok.value === "." || tok.value === "->") {
        this.next();
        if (this.at("template")) this.next();
        let name = "";
        if (this.at("~")) { this.next(); name = "~"; }
        if (this.peek().type === "id") name += this.next().value;
        this.skipTemplateArgs();
        left = this.node("member", tok, name, [left],
          { arrow: tok.value === "->" });
        continue;
      }
      if (tok.value === "++" || tok.value === "--") {
        this.next();
        left = this.node("unary", tok, undefined, [left],
          { op: "post" + tok.value });
        continue;
      }
      break;
    }
    return left;
  }

  parsePrimary(): CxxNode {
    const tok = this.peek();
    if (tok.type === "str") {
      // adjacent string literal concatenation
      let value = "";
      while (this.peek().type === "str") value += this.next().value;
      const n = this.node("const", tok, undefined, [],
        { constType: "str" });
      n.value = value;
      return n;
    }
    if (tok.type === "char") {
      this.next();
      const n = this.node("const", tok, undefined, [],
        { constType: "char" });
      n.value = tok.value;
      return n;
    }
    if (tok.type === "num") {
      this.next();
      const n = this.node("const", tok, undefined, [],
        { constType: "num" });
      n.value = tok.value;
      return n;
    }
    if (tok.value === "(") {
      this.next();
      const inner = this.parseExpression();
      this.eat(")");
      return inner;
    }
    if (tok.value === "{") return this.parseInitList();
    if (tok.value === "[") {
      // lambda: [capture](params) specifiers { body } / -> type { }
      const save = this.pos;
      this.skipBalanced("[", "]");
      if (this.at("(") || this.at("{") || this.at("mutable") ||
          this.at("constexpr") || this.at("noexcept") ||
          this.at("->") || this.at("template")) {
        let params: CxxNode[] = [];
        if (this.at("<")) this.skipBalanced("<", ">");
        if (this.at("(")) params = this.parseParams();
        let guard = 0;
        while (guard++ < 20 && ["mutable", "constexpr", "consteval",
          "noexcept", "const"].includes(this.peek().value)) {
          this.next();
          if (this.at("(")) this.skipBalanced("(", ")");
        }
        if (this.at("->")) {
          this.next(); this.parseTypeSpec();
          while (this.at("*") || this.at("&")) this.next();
        }
        if (this.at("{")) {
          const body = this.parseBlock();
          const lambda = this.node("lambda", tok, undefined,
            [...params, body]);
          this.functions.push(
            this.node("func", tok, "<lambda>", [...params, body],
              { returnType: "auto", hasBody: true, lambda: true }));
          return lambda;
        }
      }
      this.pos = save;
      // subscript handled by postfix; bare [ is recovery
      this.next();
      const inner = this.parseExpression();
      this.eat("]");
      return inner;
    }
    if (tok.value === "_Generic") {
      this.next();
      this.skipBalanced("(", ")");
      return this.node("generic", tok);
    }
    if (tok.type === "id") {
      // qualified name / template-id
      let name = this.next().value;
      this.skipTemplateArgs();
      while (this.at("::")) {
        this.next();
        if (this.at("~")) { this.next(); name += "::~"; }
        else name += "::";
        if (this.peek().type === "id") name += this.next().value;
        this.skipTemplateArgs();
      }
      if (["nullptr", "NULL", "true", "false"].includes(name)) {
        const n = this.node("const", tok, name, [],
          { constType: name === "true" || name === "false"
            ? "bool" : "null" });
        n.value = name;
        return n;
      }
      // functional cast / construction Type(args) handled as call
      return this.node("name", tok, name);
    }
    if (tok.value === "::") {
      this.next();
      const inner = this.parsePrimary();
      if (inner.kind === "name") inner.name = "::" + (inner.name ?? "");
      return inner;
    }
    // recovery: consume one token
    this.next();
    this.diagnostics.push({
      line: tok.line, col: tok.col,
      message: `parser recovery at '${tok.value}'`,
    });
    return this.node("name", tok, tok.value);
  }
}

export function detectCxxLanguage(filename: string, code: string): "c" | "cpp" {
  const base = filename.toLowerCase();
  if (/\.(cpp|cc|cxx|c\+\+|hpp|hh|hxx|ipp|tpp)$/.test(base)) return "cpp";
  if (/\.c$/.test(base)) return "c";
  if (/\bnamespace\s+\w+\s*\{|std::|class\s+\w+\s*[:{]|template\s*</.test(code)) {
    return "cpp";
  }
  return "c";
}

export function parseCxx(code: string, filename = "input.cpp",
  language?: "c" | "cpp"): CxxUnit {
  const lang = language ?? detectCxxLanguage(filename, code);
  const pre = preprocessCxx(code);
  const lexed = lexCxx(pre.code);
  const expanded = expandMacros(lexed.tokens, pre.macros);
  const parser = new CxxParser(expanded.tokens, filename, lang);
  const program = parser.parseProgram();
  return {
    filename, language: lang, program,
    diagnostics: [...pre.diagnostics, ...lexed.diagnostics,
      ...parser.diagnostics],
    declarations: parser.declarations,
    includes: pre.includes,
    defines: pre.defines,
    conditionalBranchesKept: pre.conditionalBranchesKept,
    macroExpansions: expanded.expansions,
    classes: parser.classes,
    functions: parser.functions,
    globals: parser.globals,
  };
}

export function walkCxx(n: CxxNode, visit: (n: CxxNode) => void): void {
  visit(n);
  for (const c of n.children) walkCxx(c, visit);
}

/* ============================ rule registry ============================ */
export type CxxClassification =
  "confirmed" | "potential" | "informational" | "manual-review";

export interface CxxRuleMeta {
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

type CxxRuleRow = [string, string, Severity, string, string, string, string, string, string];
function cxxRule(row: CxxRuleRow): CxxRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: cxxLs(bn, en),
    description: cxxLs(
      `${bn} — AST/memory/data-flow প্রমাণসহ চিহ্নিত; নিশ্চিত বনাম সম্ভাব্য আলাদা করে দেখানো হয়।`,
      `${en} — flagged with AST/memory/data-flow evidence; confirmed vs potential is distinguished.`),
    remediation: cxxLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (bounded snprintf/" +
      "strncpy with termination, checked malloc + single free, " +
      "unique_ptr ownership, bounds-checked indexing, printf(\"%s\", " +
      "tainted), fixed command without shell, RAND_bytes/getrandom, " +
      "TLS peer verification on, mutex-protected shared state, JNI " +
      "release pairing, hardening flags present) are not flagged; " +
      "aliasing through unscanned code can still matter — no full " +
      "points-to analysis is claimed.",
    evidenceRequirement:
      "AST declaration/call/assignment node with capacity, " +
      "lifetime, taint or configuration evidence at the reported " +
      "line (secrets redacted, source->sink path recorded where " +
      "applicable). A dangerous function name alone is never a " +
      "confirmed finding.",
    references: `${cwe} · ${owasp}`,
    version: CXX_RULE_VERSION,
  };
}

const CXX_RULE_ROWS: CxxRuleRow[] = [
  // upgraded existing SRC IDs (stable): C=7, C++=9 incl. shared
  ["SRC-001", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "Hardcoded credential/secret", "Hardcoded credential/secret",
    "Load secrets from environment/secret manager; rotate the exposed value.",
    "Secret environment/secret manager থেকে নিন; ফাঁস হওয়া মান rotate করুন।"],
  ["SRC-002", "hardcoded-secret", "CRITICAL", "CWE-798", A07,
    "Private/cloud key material in code", "Code-এ private/cloud key",
    "Remove and rotate the key immediately; never commit key material.",
    "Key এখনই সরিয়ে rotate করুন; key material কখনো commit করবেন না।"],
  ["SRC-070", "buffer", "HIGH", "CWE-120", A04,
    "Unbounded string function (strcpy/strcat/sprintf/gets) with dynamic or tainted source",
    "Dynamic/tainted source সহ unbounded string function (strcpy/strcat/sprintf/gets)",
    "Use snprintf/strlcpy with destination capacity; gets() must never be used — use fgets with size.",
    "Destination capacity সহ snprintf/strlcpy ব্যবহার করুন; gets() কখনো নয় — size সহ fgets ব্যবহার করুন।"],
  ["SRC-071", "injection", "HIGH", "CWE-78", A03,
    "system()/popen() with external data (command injection)",
    "বাইরের data সহ system()/popen() (command injection)",
    "Avoid the shell: fork/execve or posix_spawn with a fixed program and argument array; allowlist-validate input.",
    "Shell এড়ান: fixed program ও argument array সহ fork/execve বা posix_spawn; input allowlist যাচাই করুন।"],
  ["SRC-072", "buffer", "HIGH", "CWE-120", A04,
    "scanf %s without field width into a buffer",
    "Buffer-এ field width ছাড়া scanf %s",
    "Give a width one less than the buffer size (e.g. %63s for char[64]) or use fgets.",
    "Buffer size-এর এক কম width দিন (char[64]-এর জন্য %63s) অথবা fgets ব্যবহার করুন।"],
  ["SRC-073", "crypto", "MEDIUM", "CWE-338", A02,
    "rand() used for a security value (token/password/key/otp)",
    "Security মানে rand() (token/password/key/otp)",
    "Use RAND_bytes/getrandom/arc4random_buf for security values.",
    "Security মানে RAND_bytes/getrandom/arc4random_buf ব্যবহার করুন।"],
  ["SRC-074", "filesystem", "MEDIUM", "CWE-732", A05,
    "chmod 0777 or unsafe temp file (mktemp/tmpnam race)",
    "chmod 0777 বা unsafe temp file (mktemp/tmpnam race)",
    "Use least-privilege modes (0600/0644) and mkstemp/O_CREAT|O_EXCL for temp files.",
    "সর্বনিম্ন ক্ষমতার mode (0600/0644) ও temp file-এ mkstemp/O_CREAT|O_EXCL ব্যবহার করুন।"],
  ["SRC-075", "injection", "HIGH", "CWE-78", A03,
    "std::system() with external data (command injection)",
    "বাইরের data সহ std::system() (command injection)",
    "Avoid the shell: execve/posix_spawn with a fixed program and argument array.",
    "Shell এড়ান: fixed program ও argument array সহ execve/posix_spawn ব্যবহার করুন।"],
  ["SRC-076", "buffer", "MEDIUM", "CWE-131", A04,
    "memcpy size derived from strlen/sizeof pointer (incorrect buffer-size calculation)",
    "memcpy size strlen/sizeof pointer থেকে (ভুল buffer-size হিসাব)",
    "Copy min(destination capacity, source length) and always reserve space for the terminator.",
    "Min(destination capacity, source length) copy করুন, terminator-এর জায়গা সবসময় রাখুন।"],
  // memory / buffer / pointer / integer
  ["C-101", "buffer", "CRITICAL", "CWE-121", A04,
    "Stack buffer overflow: copy exceeds known destination capacity",
    "Stack buffer overflow: copy পরিচিত destination capacity ছাড়িয়ে যায়",
    "Bound the copy by destination capacity (snprintf/strlcpy) or enlarge/heap-allocate with checked size.",
    "Copy destination capacity দিয়ে সীমিত করুন (snprintf/strlcpy) অথবা যাচাই করা size-এ বড়/heap allocate করুন।"],
  ["C-102", "buffer", "CRITICAL", "CWE-122", A04,
    "Heap buffer overflow: memcpy/memmove size exceeds known allocation/array capacity",
    "Heap buffer overflow: memcpy/memmove size পরিচিত allocation/array capacity ছাড়িয়ে যায়",
    "Clamp the copy length to the destination allocation size and validate lengths from input.",
    "Copy length destination allocation size-এ সীমিত করুন, input-এর length যাচাই করুন।"],
  ["C-103", "buffer", "HIGH", "CWE-125", A04,
    "Out-of-bounds access: constant index outside known array bounds",
    "Out-of-bounds access: constant index পরিচিত array সীমার বাইরে",
    "Keep indexes within [0, size); use std::array/vector .at() or explicit checks.",
    "Index [0, size)-এর ভিতরে রাখুন; std::array/vector .at() বা স্পষ্ট check ব্যবহার করুন।"],
  ["C-104", "buffer", "HIGH", "CWE-129", A04,
    "Unchecked index from input into a known-size array",
    "পরিচিত size-এর array-তে input থেকে unchecked index",
    "Validate 0 <= index < size before access; reject out-of-range input.",
    "Access-এর আগে 0 <= index < size যাচাই করুন; সীমার বাইরের input বাতিল করুন।"],
  ["C-105", "memory", "CRITICAL", "CWE-416", A04,
    "Use-after-free: pointer used after free/delete on the same path",
    "Use-after-free: একই পথে free/delete-এর পর pointer ব্যবহার",
    "Set the pointer to nullptr after freeing and never use it afterwards; prefer unique_ptr.",
    "Free-এর পর pointer nullptr করুন, পরে আর ব্যবহার করবেন না; unique_ptr পছন্দ করুন।"],
  ["C-106", "memory", "CRITICAL", "CWE-415", A04,
    "Double free: same allocation freed twice without reassignment",
    "Double free: একই allocation reassignment ছাড়া দুইবার free",
    "Free exactly once and null the pointer; single-owner smart pointers prevent this.",
    "ঠিক একবার free করে pointer null করুন; single-owner smart pointer এটি ঠেকায়।"],
  ["C-107", "memory", "MEDIUM", "CWE-401", A04,
    "Memory leak: local allocation never freed, returned or stored (potential)",
    "Memory leak: local allocation কখনো free/return/store হয়নি (সম্ভাব্য)",
    "Free on every path or transfer ownership explicitly; prefer RAII/unique_ptr.",
    "সব পথে free করুন বা ownership স্পষ্টভাবে হস্তান্তর করুন; RAII/unique_ptr পছন্দ করুন।"],
  ["C-108", "memory", "HIGH", "CWE-562", A04,
    "Dangling pointer: returning address of a local variable",
    "Dangling pointer: local variable-এর address return",
    "Return by value, or heap-allocate with clear ownership, or write into a caller buffer.",
    "Value দিয়ে return করুন, অথবা স্পষ্ট ownership-এ heap allocate করুন, অথবা caller buffer-এ লিখুন।"],
  ["C-109", "pointer", "HIGH", "CWE-476", A04,
    "NULL dereference risk: allocation/file return used without a null check",
    "NULL dereference ঝুঁকি: null check ছাড়া allocation/file return ব্যবহার",
    "Check malloc/calloc/fopen results for NULL before dereferencing and handle failure.",
    "Dereference-এর আগে malloc/calloc/fopen-এর ফল NULL কিনা যাচাই করে failure সামলান।"],
  ["C-110", "memory", "MEDIUM", "CWE-457", A04,
    "Use of uninitialized variable (potential)",
    "Uninitialized variable ব্যবহার (সম্ভাব্য)",
    "Initialize at declaration (= {} / = 0 / = nullptr) so every path has a value.",
    "Declaration-এই initialize করুন (= {} / = 0 / = nullptr) যাতে সব পথে মান থাকে।"],
  ["C-111", "memory", "HIGH", "CWE-590", A04,
    "Invalid/mismatched free: free of stack memory or new/delete mismatch",
    "Invalid/mismatched free: stack memory free বা new/delete অমিল",
    "Match allocators: malloc<->free, new<->delete, new[]<->delete[]; never free stack/static memory.",
    "Allocator মেলান: malloc<->free, new<->delete, new[]<->delete[]; stack/static memory কখনো free নয়।"],
  ["C-112", "integer", "HIGH", "CWE-190", A04,
    "Allocation size integer overflow: unchecked count * sizeof in malloc/new",
    "Allocation size integer overflow: malloc/new-এ unchecked count * sizeof",
    "Check count <= SIZE_MAX/sizeof(T) before multiplying, or use calloc(count, sizeof(T)) which checks.",
    "গুণের আগে count <= SIZE_MAX/sizeof(T) যাচাই করুন, অথবা যাচাই করা calloc(count, sizeof(T)) ব্যবহার করুন।"],
  ["C-113", "integer", "MEDIUM", "CWE-197", A04,
    "Integer truncation/signedness: size_t length narrowed to int",
    "Integer truncation/signedness: size_t length int-এ সংকুচিত",
    "Keep lengths in size_t; if narrowing is required, range-check first.",
    "Length size_t-তেই রাখুন; সংকোচন লাগলে আগে range-check করুন।"],
  ["C-114", "pointer", "MEDIUM", "CWE-704", A04,
    "Unsafe pointer cast (reinterpret_cast / const_cast write / unrelated C-style cast)",
    "Unsafe pointer cast (reinterpret_cast / const_cast write / অসম্পর্কিত C-style cast)",
    "Avoid reinterpretation; use memcpy for type punning and never write through const_cast of a const object.",
    "Reinterpretation এড়ান; type punning-এ memcpy ব্যবহার করুন, const object-এর const_cast দিয়ে কখনো লিখবেন না।"],
  ["CPP-115", "memory", "MEDIUM", "CWE-416", A04,
    "Use-after-move: object used after std::move (potential)",
    "Use-after-move: std::move-এর পর object ব্যবহার (সম্ভাব্য)",
    "Treat a moved-from object as valid-but-unspecified: reassign before use or check empty state.",
    "Moved-from object-কে valid-but-unspecified ধরুন: ব্যবহারের আগে reassign করুন বা empty অবস্থা যাচাই করুন।"],
  ["CPP-116", "memory", "HIGH", "CWE-825", A04,
    "Dangling reference/view: reference or string_view bound to a temporary/local",
    "Dangling reference/view: temporary/local-এ বাঁধা reference বা string_view",
    "Own the data (std::string) or extend the source lifetime beyond the view.",
    "Data own করুন (std::string) অথবা source-এর lifetime view-এর চেয়ে লম্বা রাখুন।"],
  ["CPP-117", "memory", "MEDIUM", "CWE-1035", A04,
    "Polymorphic base class without a virtual destructor (potential)",
    "Virtual destructor ছাড়া polymorphic base class (সম্ভাব্য)",
    "Give polymorphic bases a virtual destructor (or protected non-virtual) so derived cleanup runs.",
    "Polymorphic base-এ virtual destructor দিন (অথবা protected non-virtual) যাতে derived cleanup চলে।"],
  ["CPP-118", "pointer", "MEDIUM", "CWE-704", A04,
    "Unsafe downcast: static_cast to derived without dynamic_cast check (potential)",
    "Unsafe downcast: dynamic_cast check ছাড়া derived-এ static_cast (সম্ভাব্য)",
    "Use dynamic_cast and check for nullptr, or redesign to avoid downcasting.",
    "Dynamic_cast ব্যবহার করে nullptr যাচাই করুন, অথবা downcast এড়াতে redesign করুন।"],
  ["C-119", "buffer", "HIGH", "CWE-770", A04,
    "alloca() with dynamic/tainted size (stack exhaustion)",
    "Dynamic/tainted size সহ alloca() (stack exhaustion)",
    "Heap-allocate with a checked size cap instead of alloca on input-controlled sizes.",
    "Input-নিয়ন্ত্রিত size-এ alloca-র বদলে যাচাই করা cap সহ heap allocate করুন।"],
  ["C-120", "memory", "MEDIUM", "CWE-401", A04,
    "realloc() assigned back to the same pointer (leak on failure)",
    "realloc() একই pointer-এ assign (failure-এ leak)",
    "Use a temporary: void* tmp = realloc(p, n); if (!tmp) { /* keep p */ } else p = tmp;",
    "Temporary ব্যবহার করুন: void* tmp = realloc(p, n); if (!tmp) { /* p রাখুন */ } else p = tmp;"],
  // injection / input
  ["C-121", "injection", "HIGH", "CWE-78", A03,
    "Command injection: exec-family call with tainted program/arguments",
    "Command injection: tainted program/argument সহ exec-family call",
    "Fixed program path + argument array; never build a shell string from input.",
    "Fixed program পথ + argument array; input দিয়ে shell string কখনো বানাবেন না।"],
  ["C-122", "injection", "HIGH", "CWE-89", A03,
    "SQL injection: query string built from input (sqlite3/mysql/PQ)",
    "SQL injection: input দিয়ে বানানো query string (sqlite3/mysql/PQ)",
    "Use prepared statements with bound parameters (sqlite3_prepare + bind, PQexecParams).",
    "Bound parameter সহ prepared statement ব্যবহার করুন (sqlite3_prepare + bind, PQexecParams)।"],
  ["C-123", "injection", "HIGH", "CWE-134", A03,
    "Format string vulnerability: user input used as printf-family format",
    "Format string vulnerability: printf-family format হিসেবে user input",
    "Use a fixed format: printf(\"%s\", input); never printf(input).",
    "Fixed format ব্যবহার করুন: printf(\"%s\", input); কখনো printf(input) নয়।"],
  ["C-124", "input", "HIGH", "CWE-22", A01,
    "Path traversal: file path from user input without validation",
    "Path traversal: যাচাই ছাড়া user input থেকে ফাইলের পথ",
    "Canonicalize (realpath) and verify the allowed-directory prefix; reject .. components.",
    "Canonicalize (realpath) করে অনুমোদিত folder-এর prefix যাচাই করুন; .. অংশ বাতিল করুন।"],
  ["C-125", "injection", "HIGH", "CWE-90", A03,
    "LDAP injection: filter built from input",
    "LDAP injection: input দিয়ে বানানো filter",
    "Escape filter values per RFC 4515 or use parameterized LDAP APIs.",
    "RFC 4515 অনুযায়ী filter মান escape করুন বা parameterized LDAP API ব্যবহার করুন।"],
  ["C-126", "input", "MEDIUM", "CWE-20", A04,
    "Unvalidated IPC/network length used as size/index (potential)",
    "Size/index হিসেবে unvalidated IPC/network length (সম্ভাব্য)",
    "Validate received lengths against buffer capacity before using them as sizes or indexes.",
    "Size/index হিসেবে ব্যবহারের আগে received length buffer capacity-র সঙ্গে যাচাই করুন।"],
  // crypto
  ["C-127", "crypto", "MEDIUM", "CWE-327", A02,
    "Weak cryptographic algorithm (MD5/SHA1/DES/RC4/ECB)",
    "দুর্বল cryptographic algorithm (MD5/SHA1/DES/RC4/ECB)",
    "Use SHA-256+ for hashing, AES-GCM/ChaCha20-Poly1305 for encryption; passwords need bcrypt/argon2.",
    "Hashing-এ SHA-256+, encryption-এ AES-GCM/ChaCha20-Poly1305; password-এ bcrypt/argon2 লাগে।"],
  ["C-128", "crypto", "MEDIUM", "CWE-338", A02,
    "Predictable RNG seeding: srand(time(...)) for security values",
    "অনুমানযোগ্য RNG seeding: security মানে srand(time(...))",
    "Use RAND_bytes/getrandom; time-seeded rand() is predictable to an attacker.",
    "RAND_bytes/getrandom ব্যবহার করুন; time-seeded rand() আক্রমণকারীর কাছে অনুমানযোগ্য।"],
  ["C-129", "crypto", "HIGH", "CWE-321", A02,
    "Hardcoded cryptographic key/IV material",
    "Hardcoded cryptographic key/IV material",
    "Load keys from a secret manager/HSM, generate IVs randomly per message, rotate exposed keys.",
    "Key secret manager/HSM থেকে নিন, প্রতি message-এ random IV বানান, ফাঁস হওয়া key rotate করুন।"],
  ["C-130", "crypto", "MEDIUM", "CWE-326", A02,
    "Weak key size (RSA below 2048 bits)",
    "দুর্বল key size (2048 bit-এর নিচে RSA)",
    "Use at least 2048-bit RSA (3072 preferred) or ECDSA P-256+.",
    "কমপক্ষে 2048-bit RSA (3072 পছন্দনীয়) বা ECDSA P-256+ ব্যবহার করুন।"],
  ["C-131", "crypto", "HIGH", "CWE-295", A02,
    "TLS certificate verification disabled (SSL_VERIFY_NONE / VERIFYPEER off / authmode none)",
    "TLS certificate যাচাই বন্ধ (SSL_VERIFY_NONE / VERIFYPEER off / authmode none)",
    "Enable peer verification with proper CA roots and hostname checking.",
    "সঠিক CA root ও hostname check সহ peer verification চালু করুন।"],
  ["C-132", "crypto", "MEDIUM", "CWE-252", A02,
    "Unchecked cryptographic API return value (potential)",
    "Unchecked cryptographic API return value (সম্ভাব্য)",
    "Check every EVP/RAND return value and fail closed on error.",
    "প্রতিটা EVP/RAND return value যাচাই করুন, error-এ fail closed করুন।"],
  // concurrency
  ["CPP-133", "concurrency", "MEDIUM", "CWE-362", A04,
    "Shared global/static state accessed from thread code without mutex/atomic (potential)",
    "Mutex/atomic ছাড়া thread code থেকে shared global/static state access (সম্ভাব্য)",
    "Protect shared state with std::mutex/lock_guard or std::atomic; this is a potential race, not proven.",
    "Shared state std::mutex/lock_guard বা std::atomic দিয়ে রক্ষা করুন; এটি সম্ভাব্য race, প্রমাণিত নয়।"],
  ["CPP-134", "concurrency", "MEDIUM", "CWE-667", A04,
    "Manual lock/unlock imbalance or early return while holding a lock (potential)",
    "Manual lock/unlock অমিল বা lock ধরে early return (সম্ভাব্য)",
    "Use std::lock_guard/std::unique_lock RAII so every path unlocks.",
    "Std::lock_guard/std::unique_lock RAII ব্যবহার করুন যাতে সব পথে unlock হয়।"],
  ["CPP-135", "concurrency", "MEDIUM", "CWE-833", A04,
    "Same mutex locked twice without unlock in between (deadlock risk)",
    "মাঝে unlock ছাড়া একই mutex দুইবার lock (deadlock ঝুঁকি)",
    "Use std::recursive_mutex only if re-entry is intended; otherwise restructure locking.",
    "Re-entry উদ্দেশ্য হলেই std::recursive_mutex ব্যবহার করুন; নাহলে locking restructure করুন।"],
  ["CPP-136", "concurrency", "HIGH", "CWE-401", A04,
    "std::thread destroyed without join/detach (std::terminate risk)",
    "Join/detach ছাড়া std::thread ধ্বংস (std::terminate ঝুঁকি)",
    "join() or detach() every thread before its object leaves scope (or use std::jthread).",
    "Object scope ছাড়ার আগে প্রতিটা thread join() বা detach() করুন (অথবা std::jthread ব্যবহার করুন)।"],
  ["CPP-137", "concurrency", "MEDIUM", "CWE-833", A04,
    "Inconsistent lock ordering across functions (deadlock risk, potential)",
    "Function জুড়ে অসঙ্গত lock ordering (deadlock ঝুঁকি, সম্ভাব্য)",
    "Acquire multiple mutexes in one global order, or use std::scoped_lock for both.",
    "একাধিক mutex একই global order-এ নিন, অথবা দুটোর জন্য std::scoped_lock ব্যবহার করুন।"],
  // native API / filesystem
  ["C-138", "filesystem", "MEDIUM", "CWE-377", A05,
    "Predictable temp file opened without O_EXCL (symlink race)",
    "O_EXCL ছাড়া অনুমানযোগ্য temp file খোলা (symlink race)",
    "Use mkstemp/O_TMPFILE or open with O_CREAT|O_EXCL and 0600.",
    "Mkstemp/O_TMPFILE ব্যবহার করুন বা O_CREAT|O_EXCL ও 0600 দিয়ে খুলুন।"],
  ["C-139", "filesystem", "HIGH", "CWE-22", A01,
    "Archive extraction path traversal (zip-slip): entry name joined to output path unchecked",
    "Archive extraction path traversal (zip-slip): entry নাম যাচাই ছাড়া output পথে জোড়া",
    "Reject entry names with .. or absolute paths; canonicalize and prefix-check the destination.",
    ".. বা absolute পথসহ entry নাম বাতিল করুন; destination canonicalize করে prefix যাচাই করুন।"],
  ["C-140", "filesystem", "MEDIUM", "CWE-367", A04,
    "TOCTOU: access()/stat() check followed by open of the same path (potential)",
    "TOCTOU: একই পথে access()/stat() check-এর পর open (সম্ভাব্য)",
    "Open once with O_NOFOLLOW and fstat the descriptor instead of checking by name.",
    "নাম দিয়ে check না করে O_NOFOLLOW দিয়ে একবার খুলে descriptor fstat করুন।"],
  ["C-141", "integer", "MEDIUM", "CWE-191", A04,
    "Undefined-behavior shift/overflow: shift count at or beyond type width",
    "Undefined-behavior shift/overflow: type width-এর সমান বা বেশি shift count",
    "Validate shift counts (0 <= n < width) and use unsigned arithmetic for bit work.",
    "Shift count যাচাই করুন (0 <= n < width), bit কাজে unsigned arithmetic ব্যবহার করুন।"],
  ["C-142", "pointer", "HIGH", "CWE-476", A04,
    "Unchecked dynamic_cast result dereferenced",
    "Unchecked dynamic_cast ফল dereference",
    "Check the dynamic_cast result for nullptr before use.",
    "ব্যবহারের আগে dynamic_cast ফল nullptr কিনা যাচাই করুন।"],
  // Android NDK / JNI
  ["JNI-201", "jni", "MEDIUM", "CWE-401", A04,
    "JNI string/array elements obtained without matching Release in the function",
    "Function-এ matching Release ছাড়া JNI string/array elements নেওয়া",
    "Pair every GetStringUTFChars/Get*ArrayElements with its Release on all paths (RAII wrapper).",
    "প্রতিটা GetStringUTFChars/Get*ArrayElements-এর সঙ্গে সব পথে Release জোড়া দিন (RAII wrapper)।"],
  ["JNI-202", "jni", "MEDIUM", "CWE-401", A04,
    "JNI local/global reference created without Delete in the function (potential leak)",
    "Function-এ Delete ছাড়া JNI local/global reference তৈরি (সম্ভাব্য leak)",
    "DeleteLocalRef/DeleteGlobalRef when done; local refs in loops overflow the local ref table.",
    "কাজ শেষে DeleteLocalRef/DeleteGlobalRef করুন; loop-এ local ref table উপচে পড়ে।"],
  ["JNI-203", "jni", "MEDIUM", "CWE-252", A04,
    "JNI call that can throw used without ExceptionCheck (potential)",
    "ExceptionCheck ছাড়া throw করতে পারে এমন JNI call ব্যবহার (সম্ভাব্য)",
    "Check ExceptionCheck/ExceptionOccurred after FindClass/Get*ID/Call*Method before further JNI use.",
    "আরও JNI ব্যবহারের আগে FindClass/Get*ID/Call*Method-এর পর ExceptionCheck/ExceptionOccurred যাচাই করুন।"],
  ["JNI-204", "jni", "HIGH", "CWE-125", A04,
    "JNI array/direct-buffer access indexed by caller value without length validation",
    "Length যাচাই ছাড়া caller মান দিয়ে JNI array/direct-buffer access",
    "Validate against GetArrayLength/GetDirectBufferCapacity before indexing native buffers.",
    "Native buffer index করার আগে GetArrayLength/GetDirectBufferCapacity দিয়ে যাচাই করুন।"],
  ["JNI-205", "jni", "MEDIUM", "CWE-532", A09,
    "Sensitive data written to Android native log",
    "Android native log-এ sensitive data লেখা",
    "Never log secrets/tokens; strip verbose native logging from release builds.",
    "Secret/token কখনো log করবেন না; release build থেকে verbose native logging বাদ দিন।"],
  ["JNI-206", "jni", "HIGH", "CWE-427", A08,
    "dlopen/System.loadLibrary with a tainted or writable path (library injection)",
    "Tainted বা writable পথ সহ dlopen/System.loadLibrary (library injection)",
    "Load only fixed library names from the app library directory; never from user-controlled paths.",
    "শুধু app library directory থেকে fixed library নাম load করুন; user-নিয়ন্ত্রিত পথ থেকে কখনো নয়।"],
  // build / hardening / dependency
  ["BUILD-301", "build", "LOW", "CWE-693", A05,
    "Compiler hardening: stack protector not present in build flags (observation)",
    "Compiler hardening: build flag-এ stack protector নেই (observation)",
    "Add -fstack-protector-strong to compile flags. Flag presence is config evidence, not binary proof.",
    "Compile flag-এ -fstack-protector-strong যোগ করুন। Flag থাকা config প্রমাণ, binary প্রমাণ নয়।"],
  ["BUILD-302", "build", "MEDIUM", "CWE-693", A05,
    "Compiler hardening: PIE/ASLR disabled or not enabled (-no-pie / missing -fPIE)",
    "Compiler hardening: PIE/ASLR বন্ধ বা চালু নেই (-no-pie / -fPIE নেই)",
    "Compile with -fPIE and link with -pie so ASLR can randomize the executable base.",
    "-fPIE দিয়ে compile ও -pie দিয়ে link করুন যাতে ASLR executable base randomize করতে পারে।"],
  ["BUILD-303", "build", "LOW", "CWE-693", A05,
    "Compiler hardening: full RELRO not configured (-Wl,-z,relro,-z,now missing/partial)",
    "Compiler hardening: full RELRO configure করা নেই (-Wl,-z,relro,-z,now নেই/আংশিক)",
    "Link with -Wl,-z,relro,-z,now for full RELRO. Config evidence only, not binary verification.",
    "Full RELRO-র জন্য -Wl,-z,relro,-z,now দিয়ে link করুন। শুধু config প্রমাণ, binary যাচাই নয়।"],
  ["BUILD-304", "build", "LOW", "CWE-693", A05,
    "Compiler hardening: _FORTIFY_SOURCE missing, disabled, or without optimization",
    "Compiler hardening: _FORTIFY_SOURCE নেই, বন্ধ, বা optimization ছাড়া",
    "Define _FORTIFY_SOURCE=2 (or 3) together with -O1 or higher.",
    "-O1 বা বেশি সহ _FORTIFY_SOURCE=2 (বা 3) define করুন।"],
  ["BUILD-305", "build", "HIGH", "CWE-693", A05,
    "Unsafe compiler/linker flag (-fno-stack-protector / -z execstack / -fno-stack-clash-protection)",
    "Unsafe compiler/linker flag (-fno-stack-protector / -z execstack / -fno-stack-clash-protection)",
    "Remove flags that disable stack/executable protections; keep the stack non-executable.",
    "Stack/executable সুরক্ষা বন্ধ করা flag বাদ দিন; stack non-executable রাখুন।"],
  ["BUILD-306", "build", "LOW", "CWE-489", A05,
    "Debug symbols or sanitizers present in a release configuration (observation)",
    "Release configuration-এ debug symbol বা sanitizer আছে (observation)",
    "Strip debug symbols for release; keep ASan/UBSan in debug/CI builds, not shipped release.",
    "Release-এ debug symbol strip করুন; ASan/UBSan debug/CI build-এ রাখুন, shipped release-এ নয়।"],
  ["BUILD-307", "build", "LOW", "CWE-1127", A05,
    "Compiler warnings suppressed (-w / /W0) hiding defect signals",
    "Compiler warning suppress করা (-w / /W0) ত্রুটির signal লুকায়",
    "Build with -Wall -Wextra and fix warnings; suppress only specific, reviewed warnings.",
    "-Wall -Wextra দিয়ে build করে warning ঠিক করুন; শুধু নির্দিষ্ট, reviewed warning suppress করুন।"],
  ["BUILD-308", "dependency", "HIGH", "CWE-1395", A06,
    "Dependency matches an imported vulnerability advisory",
    "Dependency আমদানি করা vulnerability advisory-র সঙ্গে মেলে",
    "Upgrade to a fixed version from the advisory; verify provenance before updating.",
    "Advisory-র fixed version-এ upgrade করুন; update-এর আগে উৎস যাচাই করুন।"],
  ["BUILD-309", "dependency", "MEDIUM", "CWE-1104", A06,
    "Unpinned dependency (branch/main/latest or open version range)",
    "Unpinned dependency (branch/main/latest বা খোলা version range)",
    "Pin exact versions/tags with hashes and keep a lockfile so builds are reproducible.",
    "Hash সহ exact version/tag pin করুন ও lockfile রাখুন যাতে build reproducible হয়।"],
  ["BUILD-310", "dependency", "MEDIUM", "CWE-1357", A08,
    "Dependency redirected to a local path / overlay / editable source (provenance observation)",
    "Dependency local পথ / overlay / editable source-এ পাঠানো (provenance observation)",
    "Review the local/overlay source provenance; prefer pinned registry releases for shipped builds.",
    "Local/overlay source-এর উৎস review করুন; shipped build-এ pinned registry release পছন্দ করুন।"],
  ["C-143", "authentication", "HIGH", "CWE-347", A07,
    "JWT verification misuse: token decoded without signature verification",
    "JWT যাচাইয়ের ভুল: signature যাচাই ছাড়া token decode",
    "Verify signature and claims with the expected algorithm/key before trusting token contents.",
    "Token-এর বিষয় বিশ্বাসের আগে expected algorithm/key দিয়ে signature ও claim যাচাই করুন।"],
  ["C-144", "authentication", "HIGH", "CWE-916", A02,
    "Weak password hashing (MD5/SHA1/plain comparison for passwords)",
    "দুর্বল password hashing (password-এ MD5/SHA1/plain তুলনা)",
    "Hash passwords with bcrypt/argon2/scrypt and compare in constant time.",
    "Bcrypt/argon2/scrypt দিয়ে password hash করুন, constant time-এ তুলনা করুন।"],
  ["C-145", "network", "HIGH", "CWE-918", A10,
    "SSRF: HTTP request to a user-supplied URL (libcurl)",
    "SSRF: user-এর দেওয়া URL-এ HTTP request (libcurl)",
    "Allowlist hosts/schemes, block private/metadata IPs, limit redirects and set timeouts.",
    "Host/scheme allowlist করুন, private/metadata IP block করুন, redirect সীমা ও timeout রাখুন।"],
  ["BUILD-311", "build", "LOW", "CWE-693", A05,
    "Compiler hardening: control-flow/stack-clash protection not present in flags (observation)",
    "Compiler hardening: flag-এ control-flow/stack-clash সুরক্ষা নেই (observation)",
    "Where the target supports it, add -fcf-protection and -fstack-clash-protection.",
    "Target সমর্থন করলে -fcf-protection ও -fstack-clash-protection যোগ করুন।"],
];

export const CXX_RULES: CxxRuleMeta[] = CXX_RULE_ROWS.map(cxxRule);
export const CXX_RULE_MAP = new Map(CXX_RULES.map((r) => [r.id, r]));

export interface CxxIntelEntry {
  name: string; affected: string; id: string; severity?: Severity;
  source?: string; dataset?: string; updatedAt?: string;
  deprecated?: boolean;
}
export interface CxxCustomRule {
  id: string;
  /** Declarative only — matched against AST call names. No code runs. */
  sinkMethod?: string;
  stringContains?: string;
  severity?: Severity;
  message?: string;
}
export interface CxxOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: CxxCustomRule[];
  intelEntries?: CxxIntelEntry[];
  datasetFreshness?: string;
  shouldCancel?: () => boolean;
  onProgress?: (done: number, total: number) => void;
  maxFiles?: number;
  suppressions?: { key: string; justification: string }[];
  includeVendor?: boolean;
  language?: "c" | "cpp";
}

/* ============================ analysis ============================ */
const SECRET_NAME =
  /(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|credential|signing[_-]?key|jwt[_-]?secret)/i;
const KEY_NAME = /(^|_)(key|iv|nonce|salt)($|_)|encryption[_-]?key|cipher[_-]?key/i;
const PLACEHOLDER =
  /^(example|changeme|placeholder|test|dummy|sample|your[-_ ]|xxx+|\*+|null|none|empty|redacted|put your)/i;

function chainOf(n: CxxNode | undefined): string {
  if (!n) return "";
  if (n.kind === "name") return n.name ?? "";
  if (n.kind === "member") {
    const base = chainOf(n.children[0]);
    return base ? `${base}.${n.name ?? ""}` : (n.name ?? "");
  }
  if (n.kind === "call" || n.kind === "index") return chainOf(n.children[0]);
  if (n.kind === "unary" || n.kind === "cast") return chainOf(n.children[0]);
  return "";
}
function lastOf(chain: string): string {
  return chain.split(/::|\./).pop() ?? "";
}
function maskEvidence(line: string): string {
  let out = line;
  if (SECRET_NAME.test(out) || KEY_NAME.test(out)) {
    out = out.replace(/(['"])[^'"]{4,}\1/g, "$1[redacted]$1");
  }
  return redact(out).slice(0, 300);
}

interface AllocState {
  id: number; kind: string; line: number; size?: number;
  freed: boolean; freedMaybe: boolean; escaped: boolean;
  smart: boolean; reportedLeak: boolean;
}
interface VarInfo {
  type: string; pointers: number; isRef: boolean;
  arraySize?: number; alloc?: AllocState;
  initialized: boolean; isParam: boolean; isGlobal: boolean;
  taintedSrc?: string; taintConfirmed?: boolean;
  constStr?: string; constNum?: number;
  needsNullCheck?: boolean; nullChecked?: boolean;
  moved?: boolean; sanitized?: boolean; recvLen?: boolean;
  fromDynamicCast?: boolean; isThread?: boolean;
  jniAcquired?: string; jniRef?: string;
  declLine: number;
}
type Env = Map<string, VarInfo>;
interface ExprInfo {
  tainted: boolean; src?: string; confirmed?: boolean;
  constStr?: string; constNum?: number; varName?: string;
  alloc?: AllocState; dynamic?: boolean;
}
const CLEAN: ExprInfo = { tainted: false };
interface Summary {
  paramToReturn: boolean[]; returnsAlloc: boolean;
  returnsTainted: boolean; freesParam: boolean[];
}
interface SharedState {
  summaries: Map<string, Summary>;
  classes: CxxClassInfo[];
  globals: Map<string, { type: string; line: number; file: string;
    isConst: boolean; isAtomic: boolean }>;
  threadEntries: Set<string>;
  lockOrders: { first: string; second: string; file: string;
    line: number; func: string }[];
  allocSeq: number;
}

const SANITIZER_CALLS = new Set([
  "atoi", "atol", "atoll", "strtol", "strtoll", "strtoul", "strtod",
  "escape_html", "html_escape", "sanitize", "sanitize_input",
  "validate", "validate_input", "realpath", "basename",
  "ldap_escape", "mysql_real_escape_string", "PQescapeString",
  "sqlite3_mprintf", "shlex_quote",
]);
const NON_ESCAPING_CALLS = new Set([
  "strcpy", "strcat", "strncpy", "strlcpy", "sprintf", "snprintf",
  "vsprintf", "vsnprintf", "memcpy", "memmove", "memset", "memcmp",
  "strlen", "strcmp", "strncmp", "printf", "fprintf", "puts",
  "fputs", "fwrite", "free", "fclose", "close", "strlen",
]);
const ALLOC_CALLS: Record<string, string> = {
  malloc: "malloc", calloc: "calloc", realloc: "realloc",
  aligned_alloc: "malloc", posix_memalign: "malloc",
  strdup: "malloc", strndup: "malloc", asprintf: "malloc",
  vasprintf: "malloc", getline: "malloc",
};

class CxxAnalyzer {
  private specs: FindingSpec[] = [];
  private seen = new Set<string>();
  private lines: string[];
  private funcName = "";
  private returnType = "";
  private conditionalDepth = 0;
  private checkedIndexes = new Set<string>();
  private checkedPaths = new Set<string>();
  private heldLocks: string[] = [];
  private lockSequence: string[] = [];
  private pendingJniThrow = false;
  private jniThrowReported = false;
  private hasArrayLengthCheck = false;
  private inThreadEntry = false;
  private reportedShared = new Set<string>();
  private toctouPaths = new Set<string>();
  private pendingJni = new Map<string, { acquired?: string; ref?: string }>();
  private leakExempt = new Set<string>();
  private reportedNull = new Set<string>();
  private reportedUninit = new Set<string>();

  private unit: CxxUnit;
  private options: CxxOptions;
  private shared: SharedState;
  constructor(
    unit: CxxUnit,
    options: CxxOptions,
    shared: SharedState,
    sourceText: string,
  ) {
    this.unit = unit;
    this.options = options;
    this.shared = shared;
    this.lines = sourceText.split(/\r?\n/);
  }

  emit(ruleId: string, node: CxxNode,
    classification: CxxClassification, confidence: number,
    detail = ""): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly?.length &&
        !this.options.enabledOnly.includes(ruleId)) return;
    const key = `${ruleId}|${this.unit.filename}|${node.line}|${node.col}`;
    if (this.seen.has(key)) return;
    const suppressionKey = `${ruleId}:${this.unit.filename}:${node.line}`;
    if (this.options.suppressions?.some((s) =>
      s.key === suppressionKey && s.justification.trim())) return;
    const meta = CXX_RULE_MAP.get(ruleId);
    if (!meta) return;
    this.seen.add(key);
    const evidenceLine = (this.lines[node.line - 1] ?? "").trim();
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: meta.severity, confidence,
      language: this.unit.language,
      analyzerVersion: CXX_ANALYZER_VERSION,
      referenceValue: this.unit.filename,
      line: node.line, column: node.col,
      evidence: maskEvidence(
        detail ? `${evidenceLine}  [${detail}]` : evidenceLine),
      explanation: cxxLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}]${detail ? ` প্রমাণ: ${detail}` : ""}`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}]${detail ? ` Evidence: ${detail}` : ""}`),
      remediation: meta.remediation,
      verification: classification === "confirmed"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }

  analyze(): FindingSpec[] {
    // Global initializer expressions (secrets, crypto, TLS config).
    const genv = this.globalEnv();
    for (const g of this.unit.globals) {
      this.funcName = "<global>";
      this.checkDecl(g, genv, true);
    }
    for (const fn of this.unit.functions) {
      if (this.options.shouldCancel?.()) break;
      this.analyzeFunction(fn);
    }
    // Polymorphic base without virtual destructor (needs derived
    // evidence in supplied files to avoid noise).
    for (const cls of this.unit.classes) {
      if (!cls.hasVirtual || cls.hasVirtualDtor || !cls.name) continue;
      const derived = this.shared.classes.some((c) =>
        c.bases.includes(cls.name));
      if (derived) {
        this.emit("CPP-117",
          { kind: "class", line: cls.line, col: 1, children: [] },
          "potential", 70,
          `class ${cls.name} has virtual methods, derived class present, no virtual destructor`);
      }
    }
    return this.specs;
  }

  private globalEnv(): Env {
    const env: Env = new Map();
    for (const [name, g] of this.shared.globals) {
      env.set(name, {
        type: g.type, pointers: 0, isRef: false, initialized: true,
        isParam: false, isGlobal: true, declLine: g.line,
      });
    }
    for (const g of this.unit.globals) {
      if (!g.name) continue;
      env.set(g.name, {
        type: String(g.extra?.type ?? ""), pointers: Number(g.extra?.pointers ?? 0),
        isRef: !!g.extra?.isRef,
        arraySize: this.arraySizeOf(g, env),
        initialized: true, isParam: false, isGlobal: true,
        declLine: g.line,
      });
    }
    return env;
  }

  private arraySizeOf(decl: CxxNode, env: Env): number | undefined {
    if (!decl.extra?.hasArray) return undefined;
    const sizeNode = decl.children.find((c) =>
      c.kind === "const" || c.kind === "name" || c.kind === "binary");
    // First child is the size expression when hasArray (parser puts
    // arraySize first), unless init came first in children order —
    // parser pushes arraySize before init, so children[0] is size
    // when it is not an initList/assign target.
    const first = decl.children[0];
    if (first && first.kind !== "initList") {
      const n = this.constNum(first, env);
      if (n !== undefined) return n;
    }
    void sizeNode;
    // char buf[] = "hello" -> size from initializer
    const init = decl.children.find((c) =>
      c.kind === "const" && c.extra?.constType === "str");
    if (init?.value !== undefined) return init.value.length + 1;
    const list = decl.children.find((c) => c.kind === "initList");
    if (list) return list.children.length;
    return undefined;
  }

  private analyzeFunction(fn: CxxNode): void {
    this.funcName = fn.name ?? "";
    this.returnType = String(fn.extra?.returnType ?? "");
    this.conditionalDepth = 0;
    this.checkedIndexes = new Set();
    this.checkedPaths = new Set();
    this.heldLocks = [];
    this.lockSequence = [];
    this.pendingJniThrow = false;
    this.jniThrowReported = false;
    this.hasArrayLengthCheck = false;
    this.reportedShared = new Set();
    this.reportedNull = new Set();
    this.reportedUninit = new Set();
    this.toctouPaths = new Set();
    this.pendingJni = new Map();
    const shortName = lastOf(this.funcName);
    this.inThreadEntry = this.shared.threadEntries.has(shortName) ||
      this.shared.threadEntries.has(this.funcName);
    const env = this.globalEnv();
    const isJni = /^Java_/.test(shortName) ||
      fn.children.some((c) => c.kind === "param" &&
        /JNIEnv/.test(String(c.extra?.type ?? "")));
    const isMain = shortName === "main";
    for (const param of fn.children.filter((c) => c.kind === "param")) {
      if (!param.name || param.name === "...") continue;
      const type = String(param.extra?.type ?? "");
      const pointers = Number(param.extra?.pointers ?? 0);
      const isArgv = isMain && /char/.test(type) && pointers >= 1;
      env.set(param.name, {
        type, pointers, isRef: !!param.extra?.isRef,
        initialized: true, isParam: true, isGlobal: false,
        declLine: param.line,
        taintedSrc: isArgv
          ? `argv (line ${param.line})`
          : isJni && !/JNIEnv|JavaVM|jobject|jclass/.test(type)
            ? `JNI parameter ${param.name} (line ${param.line})`
            : `parameter ${param.name} (line ${param.line})`,
        taintConfirmed: isArgv || isJni,
      });
    }
    // member initializer list
    for (const init of fn.children.filter((c) => c.kind === "memberInit")) {
      for (const arg of init.children) this.evalExpr(arg, env);
    }
    const body = fn.children.find((c) => c.kind === "block");
    if (body) this.execBlock(body, env);
    this.checkLeaks(env, fn);
    this.checkJniEnd(env, fn);
    this.checkThreadVars(env, fn);
    const manualHeld = this.heldLocks.filter(
      (l) => !l.startsWith("raii:"));
    if (manualHeld.length) {
      this.emit("CPP-134", fn, "potential", 65,
        `mutex ${manualHeld.join(", ")} still locked at function end`);
    }
    // record lock ordering pairs
    for (let i = 0; i < this.lockSequence.length; i++) {
      for (let j = i + 1; j < this.lockSequence.length; j++) {
        if (this.lockSequence[i] !== this.lockSequence[j]) {
          this.shared.lockOrders.push({
            first: this.lockSequence[i], second: this.lockSequence[j],
            file: this.unit.filename, line: fn.line, func: this.funcName,
          });
        }
      }
    }
  }

  private cloneEnv(env: Env): Env {
    const out: Env = new Map();
    for (const [k, v] of env) out.set(k, { ...v });
    return out;
  }
  private mergeEnv(target: Env, branch: Env): void {
    for (const [k, v] of branch) {
      const cur = target.get(k);
      if (!cur) { target.set(k, v); continue; }
      if (v.taintedSrc && !cur.taintedSrc) {
        cur.taintedSrc = v.taintedSrc;
        cur.taintConfirmed = v.taintConfirmed;
      }
      if (v.alloc && !cur.alloc) cur.alloc = v.alloc;
      if (v.moved) cur.moved = true;
      if (v.nullChecked) cur.nullChecked = true;
      if (v.initialized && !cur.initialized && v.isParam === cur.isParam) {
        // initialized in one branch only: keep uninitialized unless
        // it was already initialized before the branch
      }
      cur.constStr = cur.constStr === v.constStr ? cur.constStr : undefined;
      cur.constNum = cur.constNum === v.constNum ? cur.constNum : undefined;
    }
  }

  private execBlock(block: CxxNode, env: Env): void {
    for (const stmt of block.children) this.execStmt(stmt, env);
  }

  private execStmt(node: CxxNode, env: Env): void {
    switch (node.kind) {
      case "block": {
        const inner = this.cloneEnv(env);
        const locksBefore = [...this.heldLocks];
        this.execBlock(node, inner);
        this.heldLocks = this.heldLocks.filter((l) =>
          !l.startsWith("raii:") || locksBefore.includes(l));
        this.mergeEnv(env, inner);
        return;
      }
      case "decl": case "declList": {
        const decls = node.kind === "declList" ? node.children : [node];
        for (const d of decls) this.checkDecl(d, env, false);
        return;
      }
      case "exprStmt": {
        for (const c of node.children) this.evalExpr(c, env, "stmt");
        return;
      }
      case "if": {
        const cond = node.children[0];
        const thenNode = node.children[1];
        const elseNode = node.children.find((c) => c.kind === "else");
        if (cond) this.evalExpr(cond, env);
        const thenEnv = this.cloneEnv(env);
        this.applyGuards(cond, thenEnv, true);
        const nullGuardVar = this.nullGuardVar(cond);
        if (nullGuardVar) this.leakExempt.add(nullGuardVar);
        this.conditionalDepth++;
        if (thenNode) this.execStmt(thenNode, thenEnv);
        this.conditionalDepth--;
        if (nullGuardVar) this.leakExempt.delete(nullGuardVar);
        const elseEnv = this.cloneEnv(env);
        this.applyGuards(cond, elseEnv, false);
        if (elseNode) {
          this.conditionalDepth++;
          for (const c of elseNode.children) this.execStmt(c, elseEnv);
          this.conditionalDepth--;
          this.mergeEnv(env, thenEnv);
          this.mergeEnv(env, elseEnv);
        } else {
          // if (guard) { return/exit; } => guard holds afterwards
          if (thenNode && this.alwaysExits(thenNode)) {
            this.applyGuards(cond, env, false);
          } else {
            this.mergeEnv(env, thenEnv);
          }
        }
        return;
      }
      case "for": case "while": case "do": {
        const body = node.children[node.children.length - 1];
        const head = node.children.slice(0, -1);
        for (const h of head) {
          if (h.kind === "decl" || h.kind === "declList") {
            const decls = h.kind === "declList" ? h.children : [h];
            for (const d of decls) {
              this.checkDecl(d, env, false);
              if (node.extra?.range) {
                const names: string[] = d.extra?.structuredBinding
                  ? (d.extra.names as string[])
                  : d.name ? [d.name] : [];
                for (const n of names) {
                  const v = env.get(n);
                  if (v) v.initialized = true;
                }
              }
            }
          } else if (h.kind === "forCond" || h.kind === "forStep") {
            for (const c of h.children) this.evalExpr(c, env);
            if (h.kind === "forCond") this.applyLoopBound(h.children[0], env);
          } else this.evalExpr(h, env);
        }
        if (body && body.kind !== "forCond" && body.kind !== "forStep") {
          const loopEnv = this.cloneEnv(env);
          this.conditionalDepth++;
          this.execStmt(body, loopEnv);
          this.conditionalDepth--;
          this.mergeEnv(env, loopEnv);
        }
        return;
      }
      case "switch": {
        for (const c of node.children.slice(0, -1)) this.evalExpr(c, env);
        const body = node.children[node.children.length - 1];
        if (body) {
          const switchEnv = this.cloneEnv(env);
          this.conditionalDepth++;
          this.execStmt(body, switchEnv);
          this.conditionalDepth--;
          this.mergeEnv(env, switchEnv);
        }
        return;
      }
      case "case": {
        for (const c of node.children) this.evalExpr(c, env);
        return;
      }
      case "return": {
        const expr = node.children[0];
        if (expr) {
          const info = this.evalExpr(expr, env);
          this.checkReturn(node, expr, info, env);
          // returned allocation escapes
          const root = this.rootVar(expr);
          if (root && env.get(root)?.alloc) {
            env.get(root)!.alloc!.escaped = true;
          }
          if (info.alloc) info.alloc.escaped = true;
        }
        this.checkLeaks(env, node);
        this.checkThreadVars(env, node);
        const manualHeld = this.heldLocks.filter(
          (l) => !l.startsWith("raii:"));
        if (manualHeld.length) {
          this.emit("CPP-134", node, "potential", 70,
            `return while holding mutex ${manualHeld.join(", ")}`);
        }
        return;
      }
      case "throw": {
        for (const c of node.children) this.evalExpr(c, env);
        return;
      }
      case "try": {
        for (const c of node.children) {
          if (c.kind === "catch") {
            const catchEnv = this.cloneEnv(env);
            for (const p of c.children.filter((x) => x.kind === "param")) {
              if (p.name) catchEnv.set(p.name, {
                type: String(p.extra?.type ?? ""), pointers: 0,
                isRef: false, initialized: true, isParam: true,
                isGlobal: false, declLine: p.line,
              });
            }
            for (const b of c.children.filter((x) => x.kind !== "param")) {
              this.execStmt(b, catchEnv);
            }
            this.mergeEnv(env, catchEnv);
          } else this.execStmt(c, env);
        }
        return;
      }
      case "class": case "namespace": case "externBlock": {
        for (const c of node.children) {
          if (c.kind === "func") continue; // analyzed separately
          this.execStmt(c, env);
        }
        return;
      }
      default: {
        for (const c of node.children) {
          if (c.kind === "block" || c.kind === "decl" ||
              c.kind === "exprStmt" || c.kind === "if" ||
              c.kind === "for" || c.kind === "while") {
            this.execStmt(c, env);
          } else this.evalExpr(c, env);
        }
      }
    }
  }

  private alwaysExits(node: CxxNode): boolean {
    if (node.kind === "return" || node.kind === "throw") return true;
    if (node.kind === "block") {
      return node.children.some((c) => this.alwaysExits(c));
    }
    if (node.kind === "exprStmt") {
      const call = node.children[0];
      return !!call && call.kind === "call" &&
        ["exit", "_exit", "abort", "quick_exit"].includes(
          lastOf(chainOf(call.children[0])));
    }
    return false;
  }

  /** Guards from a condition: null checks, index bounds, path checks. */
  private applyGuards(cond: CxxNode | undefined, env: Env,
    positive: boolean): void {
    if (!cond) return;
    if (cond.kind === "binary" && cond.extra?.op === "&&" && positive) {
      this.applyGuards(cond.children[0], env, true);
      this.applyGuards(cond.children[1], env, true);
      return;
    }
    if (cond.kind === "binary" && cond.extra?.op === "||" && !positive) {
      this.applyGuards(cond.children[0], env, false);
      this.applyGuards(cond.children[1], env, false);
      return;
    }
    if (cond.kind === "unary" && cond.extra?.op === "!") {
      this.applyGuards(cond.children[0], env, !positive);
      return;
    }
    // null check: p / p != NULL / p != nullptr (positive), == (negative)
    const nullCmp = cond.kind === "binary" &&
      (cond.extra?.op === "!=" || cond.extra?.op === "==");
    if (nullCmp) {
      const [a, b] = cond.children;
      const isNull = (n: CxxNode) => n.kind === "const" &&
        n.extra?.constType === "null" || n.name === "NULL";
      const varNode = isNull(a) ? b : isNull(b) ? a : undefined;
      const name = varNode ? this.rootVar(varNode) : undefined;
      const nonNullWhenTrue = cond.extra?.op === "!=";
      if (name && env.get(name) && positive === nonNullWhenTrue) {
        env.get(name)!.nullChecked = true;
      }
      return;
    }
    if (cond.kind === "name" && positive) {
      const v = env.get(cond.name ?? "");
      if (v) v.nullChecked = true;
      return;
    }
    // index bound: i < N / i <= N / i >= 0
    if (cond.kind === "binary" &&
        ["<", "<=", ">=", ">"].includes(String(cond.extra?.op)) &&
        positive) {
      const name = this.rootVar(cond.children[0]);
      if (name) {
        this.checkedIndexes.add(name);
        const v = env.get(name);
        if (v?.recvLen &&
            (cond.extra?.op === "<" || cond.extra?.op === "<=")) {
          v.recvLen = false;
        }
      }
    }
    // assert(p) handled as call in eval; here condition call form
    if (cond.kind === "call" &&
        lastOf(chainOf(cond.children[0])) === "assert") {
      this.applyGuards(cond.children[1], env, true);
    }
  }
  private applyLoopBound(cond: CxxNode | undefined, env: Env): void {
    if (!cond) return;
    if (cond.kind === "binary" && cond.extra?.op === "&&") {
      this.applyLoopBound(cond.children[0], env);
      this.applyLoopBound(cond.children[1], env);
      return;
    }
    if (cond.kind === "binary" &&
        ["<", "<=", "!="].includes(String(cond.extra?.op))) {
      const name = this.rootVar(cond.children[0]);
      if (name) this.checkedIndexes.add(name);
      void env;
    }
  }

  private rootVar(n: CxxNode | undefined): string | undefined {
    if (!n) return undefined;
    if (n.kind === "name") return n.name;
    if (n.kind === "member" || n.kind === "index" || n.kind === "cast") {
      return this.rootVar(n.children[0]);
    }
    if (n.kind === "unary") return this.rootVar(n.children[0]);
    return undefined;
  }

  private constNum(n: CxxNode | undefined, env: Env): number | undefined {
    if (!n) return undefined;
    if (n.kind === "const" && n.extra?.constType === "num") {
      const raw = (n.value ?? "").replace(/['uUlLfF]+$/g, "")
        .replace(/'/g, "");
      const v = /^0[xX]/.test(raw) ? parseInt(raw, 16)
        : /^0[bB]/.test(raw) ? parseInt(raw.slice(2), 2)
        : /^0[0-7]+$/.test(raw) ? parseInt(raw, 8)
        : parseFloat(raw);
      return Number.isNaN(v) ? undefined : v;
    }
    if (n.kind === "name") {
      const v = env.get(n.name ?? "");
      if (v?.constNum !== undefined) return v.constNum;
      const define = this.unit.defines.get(n.name ?? "");
      if (define !== undefined && /^-?\d+$/.test(define.trim())) {
        return parseInt(define.trim(), 10);
      }
      return undefined;
    }
    if (n.kind === "unary" && n.extra?.op === "-") {
      const v = this.constNum(n.children[0], env);
      return v === undefined ? undefined : -v;
    }
    if (n.kind === "binary") {
      const a = this.constNum(n.children[0], env);
      const b = this.constNum(n.children[1], env);
      if (a === undefined || b === undefined) return undefined;
      switch (n.extra?.op) {
        case "+": return a + b;
        case "-": return a - b;
        case "*": return a * b;
        case "/": return b === 0 ? undefined : Math.trunc(a / b);
        case "<<": return a << b;
        case ">>": return a >> b;
        default: return undefined;
      }
    }
    if (n.kind === "sizeof") {
      const type = n.name ?? "";
      const sizes: Record<string, number> = {
        char: 1, bool: 1, short: 2, int: 4, float: 4, long: 8,
        double: 8, size_t: 8, "long long": 8,
      };
      if (n.extra?.pointers) return 8;
      for (const [k, v] of Object.entries(sizes)) {
        if (type.includes(k)) return v;
      }
      const varName = this.rootVar(n.children[0]);
      if (varName) {
        const v = env.get(varName);
        if (v?.arraySize !== undefined) return v.arraySize;
        if (v && v.pointers > 0) return 8;
      }
      return undefined;
    }
    if (n.kind === "cast") return this.constNum(n.children[0], env);
    return undefined;
  }
  private constStr(n: CxxNode | undefined, env: Env): string | undefined {
    if (!n) return undefined;
    if (n.kind === "const" && n.extra?.constType === "str") return n.value ?? "";
    if (n.kind === "name") return env.get(n.name ?? "")?.constStr;
    if (n.kind === "cast") return this.constStr(n.children[0], env);
    return undefined;
  }

  private checkDecl(decl: CxxNode, env: Env, isGlobal: boolean): void {
    const type = String(decl.extra?.type ?? "");
    const pointers = Number(decl.extra?.pointers ?? 0);
    const names: string[] = decl.extra?.structuredBinding
      ? (decl.extra.names as string[]) : decl.name ? [decl.name] : [];
    const arraySize = this.arraySizeOf(decl, env);
    const initNodes = decl.children.filter((c) =>
      !(decl.extra?.hasArray && c === decl.children[0] &&
        c.kind !== "initList" && arraySize !== undefined &&
        this.constNum(c, env) === arraySize));
    let info: ExprInfo = CLEAN;
    for (const init of initNodes) {
      if (init.kind === "initList") {
        for (const c of init.children) this.evalExpr(c, env);
        const firstStr = init.children.find((c) =>
          c.kind === "const" && c.extra?.constType === "str");
        if (firstStr) info = { tainted: false, constStr: firstStr.value };
        // byte-array key material: unsigned char key[] = {0x01,...}
        if (names.some((n) => KEY_NAME.test(n)) &&
            init.children.length >= 8 &&
            init.children.every((c) => c.kind === "const")) {
          this.emit("C-129", decl, "confirmed", 85,
            `hardcoded key/IV byte array ${names[0]} (${init.children.length} bytes, value redacted)`);
        }
      } else {
        info = this.evalExpr(init, env, "read", names[0]);
      }
    }
    const hasInit = initNodes.length > 0;
    for (const name of names) {
      const smart = /unique_ptr|shared_ptr|weak_ptr/.test(type);
      const alloc = info.alloc;
      if (alloc && smart) alloc.smart = true;
      if (alloc && isGlobal) alloc.escaped = true;
      const varInfo: VarInfo = {
        type, pointers, isRef: !!decl.extra?.isRef, arraySize,
        alloc, initialized: hasInit || arraySize !== undefined ||
          /string|vector|array|map|set|unique_ptr|shared_ptr/.test(type),
        isParam: false, isGlobal, declLine: decl.line,
        taintedSrc: info.tainted ? info.src : undefined,
        taintConfirmed: info.confirmed,
        constStr: info.constStr ??
          (initNodes.length === 1 ? this.constStr(initNodes[0], env) : undefined),
        constNum: info.constNum ??
          (initNodes.length === 1 ? this.constNum(initNodes[0], env) : undefined),
        needsNullCheck: !!alloc && !smart && !alloc.smart,
        isThread: /(^|::)thread$/.test(type.trim()) ||
          type.trim() === "std::thread",
        jniAcquired: this.pendingJni.get(name)?.acquired,
        jniRef: this.pendingJni.get(name)?.ref,
        fromDynamicCast: initNodes.length === 1 &&
          initNodes[0].kind === "cast" &&
          initNodes[0].extra?.castKind === "dynamic_cast",
        recvLen: initNodes.length === 1 && initNodes[0].kind === "call" &&
          ["recv", "read", "recvfrom", "readv"].includes(
            lastOf(chainOf(initNodes[0].children[0]))),
        sanitized: initNodes.length === 1 && initNodes[0].kind === "call" &&
          SANITIZER_CALLS.has(lastOf(chainOf(initNodes[0].children[0]))),
      };
      this.pendingJni.delete(name);
      env.set(name, varInfo);
      // secret / key declarations
      const constValue = varInfo.constStr;
      if (constValue !== undefined && constValue.length >= 6 &&
          !PLACEHOLDER.test(constValue)) {
        if (/BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}/.test(constValue)) {
          this.emit("SRC-002", decl, "confirmed", 95,
            "private/cloud key material in string literal (redacted)");
        } else if (SECRET_NAME.test(name)) {
          this.emit("SRC-001", decl, "confirmed", 85,
            `hardcoded secret assigned to ${name} (value redacted)`);
        } else if (KEY_NAME.test(name) && constValue.length >= 8) {
          this.emit("C-129", decl, "confirmed", 85,
            `hardcoded key/IV assigned to ${name} (value redacted)`);
        }
      }
      // truncation: int len = strlen(...) / vec.size()
      if (/^(int|short|long)$/.test(type.trim()) && pointers === 0 &&
          initNodes.length === 1) {
        const init = initNodes[0];
        const chain = init.kind === "call"
          ? chainOf(init.children[0]) : "";
        if (["strlen", "wcslen", "size", "length", "capacity"]
            .includes(lastOf(chain))) {
          this.emit("C-113", decl, "potential", 70,
            `size_t result of ${lastOf(chain)}() narrowed to ${type.trim()}`);
        }
      }
      // dangling view/reference to temporary
      if (/(string_view|span|basic_string_view)/.test(type) &&
          initNodes.length === 1) {
        const init = initNodes[0];
        const initChain = init.kind === "call"
          ? chainOf(init.children[0]) : "";
        if ((init.kind === "call" &&
            /(^|::|\.)string$|to_string|format$/.test(initChain)) ||
            (init.kind === "name" &&
             env.get(init.name ?? "")?.isParam === false &&
             this.conditionalDepth > 0)) {
          this.emit("CPP-116", decl, "potential", 75,
            `${type} bound to a temporary string that dies at end of full expression`);
        }
      }
      if (/(lock_guard|unique_lock|scoped_lock)/.test(type) &&
          initNodes.length >= 1) {
        const mutex = this.rootVar(initNodes[0]);
        if (mutex) {
          this.lockSequence.push(mutex);
          this.heldLocks.push(`raii:${mutex}`);
        }
      }
      // thread variable tracking handled via isThread flag
    }
  }

  private checkReturn(node: CxxNode, expr: CxxNode, info: ExprInfo,
    env: Env): void {
    void info;
    // return &local / return localArray / return string_view(local)
    if (expr.kind === "unary" && expr.extra?.op === "&") {
      const name = this.rootVar(expr.children[0]);
      const v = name ? env.get(name) : undefined;
      if (name && v && !v.isGlobal && !v.isParam && !v.alloc) {
        this.emit("C-108", node, "confirmed", 90,
          `returning address of local variable ${name} (declared line ${v.declLine})`);
        return;
      }
    }
    if (expr.kind === "name") {
      const v = env.get(expr.name ?? "");
      if (v && !v.isGlobal && !v.isParam && v.arraySize !== undefined &&
          /char/.test(v.type)) {
        this.emit("C-108", node, "confirmed", 85,
          `returning local array ${expr.name} which decays to a dangling pointer`);
        return;
      }
      if (v && !v.isGlobal && !v.isParam &&
          /&/.test(this.returnType) && !v.alloc) {
        this.emit("C-108", node, "confirmed", 85,
          `returning reference to local variable ${expr.name}`);
        return;
      }
    }
    if (expr.kind === "call" &&
        /(string_view|span)/.test(chainOf(expr.children[0]))) {
      const argName = this.rootVar(expr.children[1]);
      const v = argName ? env.get(argName) : undefined;
      if (argName && v && !v.isGlobal && !v.isParam) {
        this.emit("CPP-116", node, "confirmed", 85,
          `returning view of local ${argName} which dies on return`);
      }
    }
  }

  private nullGuardVar(cond: CxxNode | undefined): string | undefined {
    if (!cond) return undefined;
    if (cond.kind === "unary" && cond.extra?.op === "!") {
      return this.rootVar(cond.children[0]);
    }
    if (cond.kind === "binary" && cond.extra?.op === "==") {
      const [a, b] = cond.children;
      const isNull = (n: CxxNode) => n.kind === "const" &&
        n.extra?.constType === "null" || n.name === "NULL";
      if (isNull(a)) return this.rootVar(b);
      if (isNull(b)) return this.rootVar(a);
    }
    return undefined;
  }
  private checkLeaks(env: Env, at: CxxNode): void {
    for (const [name, v] of env) {
      if (this.leakExempt.has(name)) continue;
      const alloc = v.alloc;
      if (!alloc || alloc.freed || alloc.freedMaybe || alloc.escaped ||
          alloc.smart || alloc.reportedLeak) continue;
      if (v.isGlobal || v.isParam) continue;
      // Only report when this variable is the (an) owner in scope:
      // allocation created in this function (line within function
      // is approximated by declLine of the variable).
      alloc.reportedLeak = true;
      this.emit("C-107", at, "potential", 60,
        `${name} allocated at line ${alloc.line} (${alloc.kind}) is not freed, returned or stored on this path`);
    }
  }
  private checkJniEnd(env: Env, at: CxxNode): void {
    for (const [name, v] of env) {
      if (v.jniAcquired && v.jniAcquired !== "GetDirectBufferAddress") {
        this.emit("JNI-201", at, "potential", 75,
          `${name} from ${v.jniAcquired} has no matching Release in this function`);
        v.jniAcquired = undefined;
      }
      if (v.jniRef) {
        this.emit("JNI-202", at, "potential", 65,
          `${name} (${v.jniRef}) has no DeleteLocalRef/DeleteGlobalRef in this function`);
        v.jniRef = undefined;
      }
    }
  }
  private checkThreadVars(env: Env, at: CxxNode): void {
    for (const [name, v] of env) {
      if (v.isThread && !v.isGlobal) {
        this.emit("CPP-136", at, "potential", 75,
          `std::thread ${name} leaves scope without join()/detach()`);
        v.isThread = false; // report once
      }
    }
  }

  private useVar(name: string, node: CxxNode, env: Env,
    mode: string): VarInfo | undefined {
    const v = env.get(name);
    if (!v) return undefined;
    if (mode === "read") {
      if (v.alloc?.freed) {
        this.emit("C-105", node, "confirmed", 90,
          `${name} used after free/delete (allocated line ${v.alloc.line})`);
      } else if (v.alloc?.freedMaybe) {
        this.emit("C-105", node, "potential", 70,
          `${name} may be used after free/delete on some path (allocated line ${v.alloc.line})`);
      }
      if (v.moved) {
        this.emit("CPP-115", node, "potential", 65,
          `${name} used after std::move without reassignment`);
      }
      if (!v.initialized && !v.isParam && !v.isGlobal &&
          v.arraySize === undefined && v.pointers === 0 &&
          !/string|vector|array|map|set|struct|class/.test(v.type) &&
          !this.reportedUninit.has(name)) {
        this.reportedUninit.add(name);
        this.emit("C-110", node, "potential", 65,
          `${name} declared at line ${v.declLine} without initializer and read before assignment`);
      }
      if (this.inThreadEntry && v.isGlobal &&
          !this.shared.globals.get(name)?.isConst &&
          !this.shared.globals.get(name)?.isAtomic &&
          !/mutex|atomic|lock|condition_variable|semaphore/
            .test(this.shared.globals.get(name)?.type ?? v.type) &&
          !this.heldLocks.length &&
          !this.reportedShared.has(name)) {
        this.reportedShared.add(name);
        this.emit("CPP-133", node, "potential", 60,
          `shared global ${name} accessed in thread entry ${this.funcName} without mutex/atomic in this function`);
      }
    }
    return v;
  }

  private derefCheck(name: string | undefined, node: CxxNode,
    env: Env): void {
    if (!name) return;
    const v = env.get(name);
    if (!v) return;
    if (v.fromDynamicCast && !v.nullChecked) {
      this.emit("C-142", node, "potential", 75,
        `dynamic_cast result ${name} dereferenced without nullptr check`);
      v.nullChecked = true;
      return;
    }
    if (v.needsNullCheck && !v.nullChecked &&
        !this.reportedNull.has(name)) {
      this.reportedNull.add(name);
      this.emit("C-109", node, "potential", 70,
        `${name} from allocation/file open dereferenced without a NULL check`);
    }
  }

  evalExpr(node: CxxNode | undefined, env: Env,
    mode = "read", assignTarget = ""): ExprInfo {
    if (!node) return CLEAN;
    // Statement position still reads operands (counter++; p->run(););
    // only call nodes keep "stmt" for ignored-return checks.
    if (mode === "stmt" && node.kind !== "call") mode = "read";
    switch (node.kind) {
      case "const": {
        if (node.extra?.constType === "str") {
          const value = node.value ?? "";
          if (/BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}/.test(value)) {
            this.emit("SRC-002", node, "confirmed", 95,
              "private/cloud key material in string literal (redacted)");
          }
          return { tainted: false, constStr: value };
        }
        if (node.extra?.constType === "num") {
          return { tainted: false, constNum: this.constNum(node, env) };
        }
        return CLEAN;
      }
      case "name": {
        const name = node.name ?? "";
        const v = this.useVar(name, node, env, mode);
        if (!v) {
          // Unbound identifier: unknown value (snippet/other file).
          return { tainted: false, varName: name, dynamic: true };
        }
        return {
          tainted: !!v.taintedSrc, src: v.taintedSrc,
          confirmed: v.taintConfirmed, constStr: v.constStr,
          constNum: v.constNum, varName: name, alloc: v.alloc,
          dynamic: v.constStr === undefined && v.constNum === undefined,
        };
      }
      case "member": {
        const baseInfo = this.evalExpr(node.children[0], env,
          mode === "write" ? "read" : mode);
        const chain = chainOf(node);
        if (/\.(body|query_string|url_params|headers)$/.test(chain) &&
            /(req|request|ctx|context)/i.test(chain)) {
          return { tainted: true, confirmed: true,
            src: `${chain} (line ${node.line})` };
        }
        if (/(filename|path)$/.test(node.name ?? "") &&
            /(entry|archive|zip|tar)/i.test(chain)) {
          return { tainted: true, confirmed: true,
            src: `archive entry name ${chain} (line ${node.line})` };
        }
        if (node.extra?.arrow) {
          this.derefCheck(this.rootVar(node.children[0]), node, env);
        }
        return baseInfo;
      }
      case "index": {
        const base = node.children[0];
        const baseInfo = this.evalExpr(base, env,
          mode === "write" ? "read" : mode);
        const idxNode = node.children[1];
        const idxInfo = idxNode ? this.evalExpr(idxNode, env) : CLEAN;
        const baseName = this.rootVar(base);
        const baseVar = baseName ? env.get(baseName) : undefined;
        this.derefCheck(baseName, node, env);
        const capacity = baseVar?.arraySize ?? baseVar?.alloc?.size;
        const idxConst = idxNode ? this.constNum(idxNode, env) : undefined;
        if (capacity !== undefined && idxConst !== undefined &&
            (idxConst >= capacity || idxConst < 0)) {
          this.emit("C-103", node, "confirmed", 90,
            `index ${idxConst} outside ${baseName}[${capacity}]`);
        } else if (capacity !== undefined && idxNode &&
            (idxInfo.tainted || idxInfo.dynamic) &&
            idxConst === undefined) {
          const idxName = this.rootVar(idxNode);
          if (!idxName || !this.checkedIndexes.has(idxName)) {
            this.emit("C-104", node,
              idxInfo.tainted && idxInfo.confirmed
                ? "confirmed" : "potential",
              idxInfo.tainted ? 80 : 60,
              `unchecked index ${idxName ?? "expression"} into ${baseName}[${capacity}]${idxInfo.src ? ` from ${idxInfo.src}` : ""}`);
          }
        }
        // JNI array indexing by caller value without length check
        if (baseVar?.jniAcquired && idxInfo.tainted &&
            !this.hasArrayLengthCheck) {
          this.emit("JNI-204", node, "potential", 75,
            `JNI buffer ${baseName} indexed by caller value without GetArrayLength/GetDirectBufferCapacity validation`);
        }
        return baseInfo.tainted ? baseInfo : idxInfo.tainted
          ? { tainted: true, src: idxInfo.src, confirmed: idxInfo.confirmed }
          : { tainted: false, varName: baseName, alloc: baseVar?.alloc };
      }
      case "unary": {
        const op = String(node.extra?.op ?? "");
        const operand = node.children[0];
        if (op === "&") {
          // address-of: not a read; array decay keeps capacity info
          const name = this.rootVar(operand);
          if (operand?.kind === "index") this.evalExpr(operand, env, "addr");
          const v = name ? env.get(name) : undefined;
          return { tainted: false, varName: name, alloc: v?.alloc };
        }
        if (op === "*") {
          const info = this.evalExpr(operand, env, mode);
          this.derefCheck(this.rootVar(operand), node, env);
          return info;
        }
        const info = this.evalExpr(operand, env, mode);
        if ((op === "++" || op === "--" || op === "post++" ||
            op === "post--") && operand?.kind === "name") {
          const v = env.get(operand.name ?? "");
          if (v) { v.initialized = true; v.constNum = undefined; }
        }
        if (op === "-") {
          const n = this.constNum(node, env);
          return { ...info, constNum: n };
        }
        return info;
      }
      case "binary": {
        const op = String(node.extra?.op ?? "");
        // stream input: cin >> x
        if (op === ">>" && /cin|scanf|sscanf/.test(chainOf(node.children[0]))) {
          const target = this.rootVar(node.children[1]);
          if (target && env.get(target)) {
            const v = env.get(target)!;
            v.taintedSrc = `std::cin (line ${node.line})`;
            v.taintConfirmed = true;
            v.initialized = true;
          }
          return { tainted: true, confirmed: true,
            src: `std::cin (line ${node.line})` };
        }
        const left = this.evalExpr(node.children[0], env, mode);
        const right = this.evalExpr(node.children[1], env, mode);
        if (op === "<<" || op === ">>") {
          const shift = this.constNum(node.children[1], env);
          const leftType = env.get(this.rootVar(node.children[0]) ?? "")?.type ?? "";
          const width = /long long|int64|uint64|size_t/.test(leftType) ? 64 : 32;
          if (shift !== undefined && (shift >= width || shift < 0)) {
            this.emit("C-141", node, "confirmed", 85,
              `shift count ${shift} at/beyond ${width}-bit type width (undefined behavior)`);
          } else if (right.tainted) {
            this.emit("C-141", node, "potential", 65,
              `shift count from ${right.src ?? "input"} without range validation`);
          }
          if (op === "<<" && /cout|cerr|clog|log|stream|ss|oss/.test(
              chainOf(node.children[0]))) {
            return left;
          }
        }
        const constNum = this.constNum(node, env);
        const constStr = op === "+" && left.constStr !== undefined &&
          right.constStr !== undefined
          ? left.constStr + right.constStr : undefined;
        const tainted = left.tainted || right.tainted;
        return {
          tainted,
          src: left.tainted ? left.src : right.src,
          confirmed: left.tainted ? left.confirmed : right.confirmed,
          constStr, constNum,
          dynamic: constStr === undefined && constNum === undefined &&
            (left.dynamic || right.dynamic || tainted),
        };
      }
      case "ternary": {
        this.evalExpr(node.children[0], env);
        const a = this.evalExpr(node.children[1], env, mode);
        const b = this.evalExpr(node.children[2], env, mode);
        return a.tainted ? a : b;
      }
      case "assign": return this.evalAssign(node, env);
      case "cast": {
        const info = this.evalExpr(node.children[0], env, mode);
        const castKind = String(node.extra?.castKind ?? "");
        const target = node.name ?? "";
        if (castKind === "reinterpret_cast" &&
            !/uintptr_t|intptr_t|char|byte|void/.test(target)) {
          this.emit("C-114", node, "potential", 60,
            `reinterpret_cast<${target}> reinterprets object representation`);
        }
        if (castKind === "const_cast" && /\*/.test(target)) {
          this.emit("C-114", node, "potential", 65,
            `const_cast<${target}> removes constness; writing through it is undefined if the object is const`);
        }
        if (castKind === "c-style" && Number(node.extra?.pointers ?? 0) > 0 &&
            !/void|char|byte/.test(target)) {
          const srcType = env.get(this.rootVar(node.children[0]) ?? "")?.type ?? "";
          if (srcType && !target.includes(srcType.split(" ").pop() ?? "\0")) {
            this.emit("C-114", node, "potential", 55,
              `C-style cast (${target}*) from ${srcType}* bypasses type checking`);
          }
        }
        if (castKind === "static_cast" && /\*/.test(target)) {
          const targetBase = target.replace(/[*&\s]/g, "")
            .split("::").pop() ?? "";
          const srcType = (env.get(this.rootVar(node.children[0]) ?? "")
            ?.type ?? "").replace(/[*&\s]/g, "").split("::").pop() ?? "";
          const isDowncast = this.shared.classes.some((c) =>
            c.name === targetBase && c.bases.includes(srcType));
          if (isDowncast) {
            this.emit("CPP-118", node, "potential", 65,
              `static_cast<${target}> downcasts ${srcType} without a dynamic_cast check`);
          }
        }
        if (/^(int|short)$/.test(target.trim())) {
          const chain = node.children[0]?.kind === "call"
            ? chainOf(node.children[0].children[0]) : "";
          if (["strlen", "size", "length"].includes(lastOf(chain))) {
            this.emit("C-113", node, "potential", 70,
              `size_t result of ${lastOf(chain)}() narrowed by (${target}) cast`);
          }
        }
        return { ...info, dynamic: info.dynamic };
      }
      case "new": {
        for (const c of node.children) this.evalExpr(c, env);
        const alloc: AllocState = {
          id: ++this.shared.allocSeq,
          kind: node.extra?.isArray ? "new[]" : "new",
          line: node.line, freed: false, freedMaybe: false,
          escaped: false, smart: false, reportedLeak: false,
          size: node.extra?.isArray
            ? this.constNum(node.children[0], env) : undefined,
        };
        return { tainted: false, alloc };
      }
      case "delete": {
        const operand = node.children[0];
        const name = this.rootVar(operand);
        this.evalExpr(operand, env, "addr");
        if (name) this.freeVar(name, node, env,
          node.extra?.isArray ? "delete[]" : "delete");
        return CLEAN;
      }
      case "initList": {
        let info: ExprInfo = CLEAN;
        for (const c of node.children) {
          const ci = this.evalExpr(c, env, mode);
          if (ci.tainted) info = ci;
        }
        return info;
      }
      case "lambda": {
        // Lambda body analyzed as its own function (registered in
        // unit.functions by the parser); captures evaluated here.
        return CLEAN;
      }
      case "call": return this.evalCall(node, env, mode, assignTarget);
      case "sizeof": {
        return { tainted: false, constNum: this.constNum(node, env) };
      }
      default: {
        let info: ExprInfo = CLEAN;
        for (const c of node.children) {
          const ci = this.evalExpr(c, env, mode);
          if (ci.tainted) info = ci;
        }
        return info;
      }
    }
  }

  private evalAssign(node: CxxNode, env: Env): ExprInfo {
    const op = String(node.extra?.op ?? "=");
    const lhs = node.children[0];
    const rhs = node.children[1];
    const lhsName = lhs?.kind === "name" ? lhs.name : undefined;
    const info = this.evalExpr(rhs, env, "read", lhsName ?? "");
    if (lhs?.kind === "index" || lhs?.kind === "member") {
      this.evalExpr(lhs, env, "write");
      const root = this.rootVar(lhs);
      if (root && env.get(root)?.alloc) {
        // storing into heap object: allocation escapes into it
      }
      return info;
    }
    if (!lhsName) {
      if (lhs) this.evalExpr(lhs, env, "write");
      return info;
    }
    let v = env.get(lhsName);
    if (!v) {
      v = {
        type: "", pointers: 0, isRef: false, initialized: true,
        isParam: false, isGlobal: false, declLine: node.line,
      };
      env.set(lhsName, v);
    }
    if (op === "=") {
      const rhsName = rhs?.kind === "name" ? rhs.name : undefined;
      const rhsVar = rhsName ? env.get(rhsName) : undefined;
      v.alloc = info.alloc ?? rhsVar?.alloc;
      v.taintedSrc = info.tainted ? info.src : undefined;
      v.taintConfirmed = info.confirmed;
      v.constStr = info.constStr ?? this.constStr(rhs, env);
      v.constNum = info.constNum ?? this.constNum(rhs, env);
      v.initialized = true;
      v.moved = false;
      v.needsNullCheck = !!v.alloc && !v.alloc.smart;
      v.nullChecked = false;
      v.recvLen = rhs?.kind === "call" &&
        ["recv", "read", "recvfrom", "readv"].includes(
          lastOf(chainOf(rhs.children[0])));
      v.fromDynamicCast = rhs?.kind === "cast" &&
        rhs.extra?.castKind === "dynamic_cast";
      v.sanitized = rhs?.kind === "call" &&
        SANITIZER_CALLS.has(lastOf(chainOf(rhs.children[0])));
      if (SECRET_NAME.test(lhsName) && v.constStr &&
          v.constStr.length >= 6 && !PLACEHOLDER.test(v.constStr)) {
        this.emit("SRC-001", node, "confirmed", 85,
          `hardcoded secret assigned to ${lhsName} (value redacted)`);
      }
      if (/^(int|short|long)$/.test(v.type.trim()) && rhs?.kind === "call" &&
          ["strlen", "size", "length"].includes(
            lastOf(chainOf(rhs.children[0])))) {
        this.emit("C-113", node, "potential", 70,
          `size_t result narrowed to ${v.type.trim()} ${lhsName}`);
      }
    } else {
      // compound assignment reads the variable
      this.useVar(lhsName, node, env, "read");
      if (info.tainted) {
        v.taintedSrc = info.src;
        v.taintConfirmed = info.confirmed;
      }
      v.initialized = true;
      v.constStr = undefined;
      v.constNum = undefined;
    }
    return info;
  }

  private freeVar(name: string, node: CxxNode, env: Env,
    how: string): void {
    const v = env.get(name);
    if (!v) return;
    if (!v.alloc) {
      if (!v.isParam && (v.arraySize !== undefined || v.pointers === 0) &&
          !v.isGlobal) {
        this.emit("C-111", node, "confirmed", 85,
          `${how}(${name}) frees stack/static memory (declared line ${v.declLine}), not a heap allocation`);
      } else if (v.isGlobal) {
        this.emit("C-111", node, "potential", 65,
          `${how}(${name}) frees global/static memory`);
      }
      return;
    }
    const alloc = v.alloc;
    const expected = alloc.kind === "new" ? "delete"
      : alloc.kind === "new[]" ? "delete[]" : "free";
    if (how !== expected) {
      this.emit("C-111", node, "confirmed", 90,
        `${name} allocated with ${alloc.kind} (line ${alloc.line}) but released with ${how}; expected ${expected}`);
    }
    if (alloc.freed) {
      this.emit("C-106", node, "confirmed", 90,
        `${name} freed again; allocation from line ${alloc.line} was already freed`);
      return;
    }
    if (alloc.freedMaybe) {
      this.emit("C-106", node, "potential", 70,
        `${name} may be freed twice on some path (allocation line ${alloc.line})`);
    }
    if (this.conditionalDepth > 0) alloc.freedMaybe = true;
    else alloc.freed = true;
    v.needsNullCheck = false;
  }

  private capacityOf(node: CxxNode | undefined, env: Env): number | undefined {
    if (!node) return undefined;
    const name = this.rootVar(node);
    if (!name) return undefined;
    const v = env.get(name);
    if (!v) return undefined;
    if (v.arraySize !== undefined) {
      return /char/.test(v.type) || v.pointers === 0
        ? v.arraySize : v.arraySize;
    }
    return v.alloc?.size;
  }
  private argInfo(node: CxxNode, env: Env,
    args: CxxNode[]): ExprInfo[] {
    void node;
    return args.map((a) => this.evalExpr(a, env, "read"));
  }

  private evalCall(node: CxxNode, env: Env, mode: string,
    assignTarget: string): ExprInfo {
    const callee = node.children[0];
    if (callee?.kind === "member" || callee?.kind === "index") {
      this.evalExpr(callee, env, "read");
    }
    const chain = chainOf(callee);
    const fn = lastOf(chain);
    const args = node.children.slice(1);
    // Object construction: std::string("x"), std::thread(fn),
    // std::lock_guard<std::mutex> g(m) arrives as decl init call.
    const isTypeCall = callee?.kind === "name" &&
      (/^(std::)?(string|thread|jthread|unique_ptr|shared_ptr|vector|lock_guard|unique_lock|scoped_lock|ifstream|ofstream|fstream|regex)$/.test(chain) ||
       /^[A-Z]/.test(fn));

    // --- allocation ---
    if (ALLOC_CALLS[fn] || fn === "alloca") {
      const infos = this.argInfo(node, env, args);
      void infos;
      // integer overflow in allocation size: malloc(n * sizeof(T))
      const sizeArg = fn === "calloc" ? args[1] : args[0];
      if (fn === "malloc" && sizeArg?.kind === "binary" &&
          sizeArg.extra?.op === "*") {
        const hasSizeof = sizeArg.children.some((c) => c.kind === "sizeof");
        const other = sizeArg.children.find((c) => c.kind !== "sizeof");
        const otherInfo = other ? this.evalExpr(other, env) : CLEAN;
        if (hasSizeof && (otherInfo.tainted || otherInfo.dynamic)) {
          this.emit("C-112", node, "potential", 70,
            `allocation size multiplies ${otherInfo.src ?? "a variable count"} by sizeof without an overflow check; calloc(count, size) checks internally`);
        }
      }
      if (fn === "alloca") {
        const sizeInfo = args[0] ? this.evalExpr(args[0], env) : CLEAN;
        const sizeConst = args[0] ? this.constNum(args[0], env) : undefined;
        if (sizeConst === undefined &&
            (sizeInfo.tainted || sizeInfo.dynamic)) {
          this.emit("C-119", node,
            sizeInfo.tainted && sizeInfo.confirmed
              ? "confirmed" : "potential", 75,
            `alloca size from ${sizeInfo.src ?? "a variable"} can overflow the stack`);
        }
      }
      if (fn === "realloc" && assignTarget) {
        const srcName = this.rootVar(args[0]);
        if (srcName && srcName === assignTarget) {
          this.emit("C-120", node, "potential", 70,
            `realloc result assigned back to ${assignTarget}; on failure the original block leaks`);
        }
      }
      const alloc: AllocState = {
        id: ++this.shared.allocSeq, kind: ALLOC_CALLS[fn] ?? "alloca",
        line: node.line, freed: false, freedMaybe: false,
        escaped: fn === "alloca", smart: false, reportedLeak: false,
        size: fn === "malloc" || fn === "alloca"
          ? this.constNum(args[0], env)
          : fn === "calloc"
            ? (() => { const a = this.constNum(args[0], env);
                const b = this.constNum(args[1], env);
                return a !== undefined && b !== undefined ? a * b : undefined; })()
            : undefined,
      };
      return { tainted: false, alloc };
    }
    if (fn === "make_unique" || fn === "make_shared") {
      this.argInfo(node, env, args);
      return { tainted: false, alloc: {
        id: ++this.shared.allocSeq, kind: "new", line: node.line,
        freed: false, freedMaybe: false, escaped: false, smart: true,
        reportedLeak: false,
      } };
    }
    if (fn === "free" || fn === "cfree") {
      const name = this.rootVar(args[0]);
      if (args[0]) this.evalExpr(args[0], env, "addr");
      if (name) this.freeVar(name, node, env, "free");
      return CLEAN;
    }
    if (fn === "move" && chain.includes("std")) {
      const name = this.rootVar(args[0]);
      if (args[0]) this.evalExpr(args[0], env, "addr");
      if (name && env.get(name)) env.get(name)!.moved = true;
      return { tainted: false, varName: name };
    }
    if (fn === "assert" || fn === "static_assert") {
      if (args[0]) this.applyGuards(args[0], env, true);
      return CLEAN;
    }

    const infos = this.argInfo(node, env, args);
    const anyTainted = infos.find((i) => i.tainted);

    // --- input sources that write into buffers ---
    if (["scanf", "fscanf", "sscanf", "vscanf"].includes(fn)) {
      const fmtIdx = fn === "fscanf" || fn === "sscanf" ? 1 : 0;
      const fmt = args[fmtIdx] ? this.constStr(args[fmtIdx], env) : undefined;
      const targets = args.slice(fmtIdx + 1);
      if (fmt !== undefined) {
        const specs = [...fmt.matchAll(/%(\d*)\s*([a-zA-Z%])/g)]
          .filter((m) => m[2] !== "%");
        specs.forEach((m, i) => {
          const target = targets[i];
          if (!target) return;
          const targetName = this.rootVar(target);
          const targetVar = targetName ? env.get(targetName) : undefined;
          if ((m[2] === "s" || m[2] === "[") && !m[1]) {
            this.emit("SRC-072", node, "confirmed", 90,
              `${fn} %${m[2]} without a field width writes unbounded input into ${targetName ?? "buffer"}`);
          } else if (m[2] === "s" && m[1] &&
              targetVar?.arraySize !== undefined &&
              parseInt(m[1], 10) >= targetVar.arraySize) {
            this.emit("SRC-072", node, "confirmed", 85,
              `${fn} width ${m[1]} does not fit ${targetName}[${targetVar.arraySize}] plus terminator`);
          }
          if (targetVar) {
            targetVar.taintedSrc = `${fn} input (line ${node.line})`;
            targetVar.taintConfirmed = true;
            targetVar.initialized = true;
          }
        });
      }
      return { tainted: false };
    }
    if (fn === "gets") {
      this.emit("SRC-070", node, "confirmed", 95,
        "gets() has no length parameter and cannot be used safely");
      const targetName = this.rootVar(args[0]);
      if (targetName && env.get(targetName)) {
        env.get(targetName)!.taintedSrc = `gets input (line ${node.line})`;
        env.get(targetName)!.taintConfirmed = true;
        env.get(targetName)!.initialized = true;
      }
      return { tainted: true, confirmed: true, src: `gets (line ${node.line})` };
    }
    if (["fgets", "getline", "read", "recv", "recvfrom", "readv",
         "fread"].includes(fn)) {
      const bufIdx = fn === "fread" ? 0 : fn === "getline" ? 0 : 1;
      const bufName = fn === "fgets" ? this.rootVar(args[0])
        : this.rootVar(args[bufIdx]);
      // std::getline(cin, s)
      const streamName = fn === "getline" && args.length >= 2
        ? this.rootVar(args[1]) : undefined;
      const targetName = streamName ?? bufName;
      if (targetName && env.get(targetName)) {
        const v = env.get(targetName)!;
        v.taintedSrc = `${fn} input (line ${node.line})`;
        v.taintConfirmed = true;
        v.initialized = true;
      }
      if (fn === "fgets" && args[1]) {
        const size = this.constNum(args[1], env);
        const cap = this.capacityOf(args[0], env);
        if (size !== undefined && cap !== undefined && size > cap) {
          this.emit("C-101", node, "confirmed", 85,
            `fgets size ${size} exceeds destination capacity ${cap}`);
        }
      }
      return { tainted: true, confirmed: true,
        src: `${fn} input (line ${node.line})` };
    }
    if (fn === "getenv" || fn === "secure_getenv") {
      return { tainted: true, confirmed: true,
        src: `getenv (line ${node.line})` };
    }

    this.checkCallSinks(node, chain, fn, args, infos, env, mode);

    // JNI bookkeeping
    this.checkJniCall(node, chain, fn, args, infos, env, assignTarget);

    // escape: unknown function receiving an allocation may own it
    if (!NON_ESCAPING_CALLS.has(fn) && !isTypeCall) {
      args.forEach((arg, i) => {
        const name = this.rootVar(arg);
        const v = name ? env.get(name) : undefined;
        if (v?.alloc && arg.kind === "name") {
          const summary = this.shared.summaries.get(fn);
          if (summary?.freesParam[i]) {
            v.alloc.freed = true;
          } else if (!summary) {
            v.alloc.escaped = true;
          }
        }
      });
    }
    if ((fn === "rand" || fn === "random" || fn === "lrand48") &&
        assignTarget &&
        /token|password|passwd|secret|key|otp|session|nonce|salt/i
          .test(assignTarget)) {
      this.emit("SRC-073", node, "confirmed", 85,
        `${fn}() used for security value ${assignTarget}; use RAND_bytes/getrandom`);
    }
    if (fn === "fopen" || fn === "freopen" || fn === "tmpfile") {
      return { tainted: false, alloc: {
        id: ++this.shared.allocSeq, kind: "file", line: node.line,
        freed: false, freedMaybe: false, escaped: false,
        smart: false, reportedLeak: false,
      } };
    }
    // summary-based taint/alloc return
    const summary = this.shared.summaries.get(fn);
    if (summary) {
      const flows = infos.some((info, i) =>
        info.tainted && summary.paramToReturn[i]);
      if (flows || summary.returnsTainted) {
        return { tainted: true,
          src: anyTainted?.src ?? `${fn}() return (line ${node.line})`,
          confirmed: anyTainted?.confirmed,
          alloc: summary.returnsAlloc ? {
            id: ++this.shared.allocSeq, kind: "malloc", line: node.line,
            freed: false, freedMaybe: false, escaped: false,
            smart: false, reportedLeak: false,
          } : undefined };
      }
      if (summary.returnsAlloc) {
        return { tainted: false, alloc: {
          id: ++this.shared.allocSeq, kind: "malloc", line: node.line,
          freed: false, freedMaybe: false, escaped: false,
          smart: false, reportedLeak: false,
        } };
      }
    }
    if (SANITIZER_CALLS.has(fn)) {
      return { tainted: false, dynamic: true };
    }
    if (anyTainted && !["strlen", "strcmp", "strncmp", "memcmp",
        "printf", "fprintf", "puts", "fputs", "fwrite", "memset"]
        .includes(fn)) {
      return { tainted: true, src: anyTainted.src,
        confirmed: anyTainted.confirmed, dynamic: true };
    }
    return { tainted: false, dynamic: true };
  }

  private destRule(dest: CxxNode | undefined, env: Env): string {
    const name = this.rootVar(dest);
    const v = name ? env.get(name) : undefined;
    return v?.alloc && v.arraySize === undefined ? "C-102" : "C-101";
  }
  private argText(arg: CxxNode | undefined): string {
    if (!arg) return "";
    return arg.name ?? arg.value ?? chainOf(arg);
  }

  private checkCallSinks(node: CxxNode, chain: string, fn: string,
    args: CxxNode[], infos: ExprInfo[], env: Env, mode: string): void {
    const cap = this.capacityOf(args[0], env);
    const destName = this.rootVar(args[0]) ?? "destination";
    if (["strcpy", "strcat", "strncpy", "strlcpy", "sprintf",
         "snprintf", "vsprintf", "vsnprintf", "memcpy", "memmove"]
        .includes(fn)) {
      const srcTaint = infos.slice(1).find((i) => i.tainted);
      const destVar = env.get(destName);
      if (srcTaint && destVar) {
        destVar.taintedSrc = srcTaint.src;
        destVar.taintConfirmed = srcTaint.confirmed;
        destVar.constStr = undefined;
        destVar.initialized = true;
      }
    }

    // ---- buffer functions ----
    if (["strcpy", "strcat", "wcscpy", "wcscat"].includes(fn)) {
      const src = infos[1];
      if (src?.constStr !== undefined && cap !== undefined &&
          src.constStr.length >= cap) {
        this.emit("C-101", node, "confirmed", 90,
          `${fn} copies a ${src.constStr.length}-char literal into ${destName}[${cap}]`);
      } else if (src?.tainted) {
        this.emit("SRC-070", node,
          src.confirmed ? "confirmed" : "potential",
          src.confirmed ? 85 : 65,
          `${fn} into ${destName}${cap ? `[${cap}]` : ""} from ${src.src} with no length limit`);
      } else if (src?.dynamic && cap !== undefined) {
        this.emit("SRC-070", node, "potential", 55,
          `${fn} into fixed ${destName}[${cap}] from a dynamic source with no length limit`);
      }
    }
    if (["sprintf", "vsprintf"].includes(fn)) {
      const fmt = infos[1];
      const rest = infos.slice(2);
      const taintedArg = rest.find((i) => i.tainted);
      if (fmt?.tainted) {
        this.emit("C-123", node, fmt.confirmed ? "confirmed" : "potential",
          85, `${fn} format string from ${fmt.src}`);
      } else if (taintedArg && cap !== undefined) {
        this.emit("SRC-070", node,
          taintedArg.confirmed ? "confirmed" : "potential", 80,
          `${fn} writes ${taintedArg.src} into ${destName}[${cap}] with no size limit; use snprintf`);
      } else if (fmt?.constStr !== undefined && cap !== undefined &&
          fmt.constStr.length >= cap && !fmt.constStr.includes("%")) {
        this.emit("C-101", node, "confirmed", 85,
          `${fn} literal output exceeds ${destName}[${cap}]`);
      } else if (taintedArg) {
        this.emit("SRC-070", node, "potential", 65,
          `${fn} writes ${taintedArg.src} with no size limit; use snprintf`);
      }
    }
    if (["snprintf", "vsnprintf"].includes(fn)) {
      const size = args[1] ? this.constNum(args[1], env) : undefined;
      if (size !== undefined && cap !== undefined && size > cap) {
        this.emit("C-101", node, "confirmed", 90,
          `${fn} size ${size} exceeds ${destName}[${cap}]`);
      }
      const fmt = infos[2];
      if (fmt?.tainted) {
        this.emit("C-123", node, fmt.confirmed ? "confirmed" : "potential",
          85, `${fn} format string from ${fmt.src}`);
      }
    }
    if (fn === "strncpy" || fn === "strncat") {
      const n = args[2] ? this.constNum(args[2], env) : undefined;
      if (n !== undefined && cap !== undefined && n > cap) {
        this.emit("C-101", node, "confirmed", 90,
          `${fn} bound ${n} exceeds ${destName}[${cap}]`);
      } else if (n !== undefined && cap !== undefined && n === cap &&
          fn === "strncpy") {
        this.emit("SRC-070", node, "potential", 60,
          `strncpy bound equals ${destName}[${cap}]; result may lack a NUL terminator`);
      } else if (n === undefined && infos[2]?.tainted && cap !== undefined) {
        this.emit("C-101", node, "potential", 70,
          `${fn} bound from ${infos[2].src} into ${destName}[${cap}] without validation`);
      }
    }
    if (["memcpy", "memmove", "memset", "wmemcpy"].includes(fn)) {
      const sizeNode = args[2];
      const size = sizeNode ? this.constNum(sizeNode, env) : undefined;
      const sizeChain = sizeNode?.kind === "call"
        ? lastOf(chainOf(sizeNode.children[0])) : "";
      const sizeVar = sizeNode ? env.get(this.rootVar(sizeNode) ?? "") : undefined;
      if (sizeChain === "strlen" || sizeChain === "wcslen") {
        this.emit("SRC-076", node, "potential", 75,
          `${fn} size is ${sizeChain}(source), not the destination capacity${cap ? ` ${destName}[${cap}]` : ""}`);
      } else if (sizeNode?.kind === "sizeof") {
        const sizeofVar = this.rootVar(sizeNode.children[0]);
        const sv = sizeofVar ? env.get(sizeofVar) : undefined;
        if (sv && sv.pointers > 0 && sv.arraySize === undefined) {
          this.emit("SRC-076", node, "confirmed", 85,
            `${fn} size is sizeof(${sizeofVar}) where ${sizeofVar} is a pointer (${sv.type}*), giving pointer size not buffer capacity`);
        } else if (size !== undefined && cap !== undefined && size > cap) {
          this.emit(this.destRule(args[0], env), node, "confirmed", 90,
            `${fn} size ${size} exceeds ${destName} capacity ${cap}`);
        }
      } else if (size !== undefined && cap !== undefined && size > cap) {
        this.emit(this.destRule(args[0], env), node, "confirmed", 90,
          `${fn} size ${size} exceeds ${destName} capacity ${cap}`);
      } else if (sizeVar?.recvLen) {
        this.emit("C-126", node, "potential", 75,
          `${fn} size is a recv/read return value used without capacity validation${cap ? ` against ${destName}[${cap}]` : ""}`);
      } else if (infos[2]?.tainted && cap !== undefined) {
        this.emit(this.destRule(args[0], env), node, "potential", 70,
          `${fn} size from ${infos[2].src} into ${destName}[${cap}] without a bounds check`);
      }
    }

    // ---- command execution ----
    if (fn === "system" || fn === "popen") {
      const info = infos[0];
      const rule = chain.includes("std") ? "SRC-075" : "SRC-071";
      if (info?.tainted) {
        this.emit(rule, node, info.confirmed ? "confirmed" : "potential",
          85, `${chain} command built from ${info.src} reaches a shell`);
      } else if (info?.dynamic && info.constStr === undefined) {
        this.emit(rule, node, "potential", 55,
          `${chain} command is a dynamic string; verify it cannot contain shell input`);
      }
    }
    if (["execl", "execlp", "execv", "execvp", "execve", "execle",
         "posix_spawn", "posix_spawnp"].includes(fn)) {
      const tainted = infos.find((i) => i.tainted);
      if (tainted) {
        this.emit("C-121", node,
          tainted.confirmed ? "confirmed" : "potential", 80,
          `${fn} program/arguments from ${tainted.src}`);
      }
    }

    // ---- SQL ----
    const sqlArgIdx: Record<string, number> = {
      sqlite3_exec: 1, mysql_query: 1, mysql_real_query: 1,
      PQexec: 1, sqlite3_prepare_v2: 1, sqlite3_prepare: 1,
      PQexecParams: 1,
    };
    if (fn in sqlArgIdx) {
      const info = infos[sqlArgIdx[fn]];
      if (info?.tainted) {
        this.emit("C-122", node, info.confirmed ? "confirmed" : "potential",
          85, `${fn} query built from ${info.src} instead of bound parameters`);
      }
    }

    // ---- format string ----
    const fmtIdx: Record<string, number> = {
      printf: 0, vprintf: 0, fprintf: 1, vfprintf: 1, dprintf: 1,
      syslog: 1, vsyslog: 1, err: 1, warn: 1,
    };
    if (fn in fmtIdx) {
      const info = infos[fmtIdx[fn]];
      if (info?.tainted) {
        this.emit("C-123", node, info.confirmed ? "confirmed" : "potential",
          90, `${fn} format argument from ${info.src}; use ${fn}("%s", value)`);
      }
    }

    // ---- filesystem / path ----
    if (["access", "stat", "lstat", "faccessat"].includes(fn)) {
      const p = this.argText(args[0]);
      if (p) this.toctouPaths.add(p);
    }
    const pathFns = ["fopen", "freopen", "open", "openat", "ifstream",
      "ofstream", "fstream", "remove", "unlink", "mkdir", "rmdir",
      "rename", "chmod", "chown", "truncate"];
    if (pathFns.includes(fn)) {
      const pathIdx = fn === "openat" ? 1 : 0;
      const info = infos[pathIdx];
      const pathVar = env.get(this.rootVar(args[pathIdx]) ?? "");
      const pathText = this.argText(args[pathIdx]);
      if (pathText && this.toctouPaths.has(pathText) &&
          ["fopen", "open", "openat"].includes(fn)) {
        this.emit("C-140", node, "potential", 60,
          `${pathText} checked with access/stat then opened by name (TOCTOU); open once and fstat the descriptor`);
      }
      if (info?.tainted && !pathVar?.sanitized) {
        if (/archive entry/.test(info.src ?? "")) {
          this.emit("C-139", node, "confirmed", 85,
            `archive entry path from ${info.src} opened for writing without .. / destination-prefix validation (zip-slip)`);
        } else {
          this.emit("C-124", node,
            info.confirmed ? "confirmed" : "potential", 75,
            `${fn} path from ${info.src} without canonicalization/allowlist validation`);
        }
      }
      // predictable temp file
      const constPath = info?.constStr;
      const modeText = args.map((a) => this.argText(a)).join(" ");
      const flagsText = args.map((a) => chainOf(a) || this.argText(a)).join(" ");
      if (constPath && /^\/tmp\//.test(constPath) &&
          (fn === "fopen" && /[wa]/.test(infos[1]?.constStr ?? "") ||
           fn === "open")) {
        if (!/O_EXCL|O_TMPFILE/.test(flagsText)) {
          this.emit("C-138", node, "potential", 70,
            `predictable temp path ${constPath} opened without O_EXCL; use mkstemp/O_TMPFILE`);
        }
      } else if (fn === "open" && /O_CREAT/.test(flagsText) &&
          !/O_EXCL/.test(flagsText) && info?.tainted) {
        this.emit("C-138", node, "potential", 60,
          "O_CREAT without O_EXCL on an input-influenced path (symlink race)");
      }
      void modeText;
      if (fn === "chmod") {
        const mode = args[1] ? this.constNum(args[1], env) : undefined;
        const modeTextRaw = this.argText(args[1]);
        if ((mode !== undefined && (mode & 0o777) === 0o777) ||
            /0777|777/.test(modeTextRaw)) {
          this.emit("SRC-074", node, "confirmed", 80,
            "chmod grants world-writable 0777 permissions");
        }
      }
    }
    if (fn === "tmpnam" || fn === "mktemp" || fn === "tempnam") {
      this.emit("SRC-074", node, "confirmed", 85,
        `${fn} returns a predictable temp name (race); use mkstemp`);
    }

    // ---- LDAP ----
    if (/^ldap_search/.test(fn)) {
      const info = infos[3] ?? infos.find((i) => i.tainted);
      if (info?.tainted) {
        this.emit("C-125", node, info.confirmed ? "confirmed" : "potential",
          80, `LDAP search filter built from ${info.src} without escaping`);
      }
    }

    // ---- crypto ----
    if (/^(MD5|SHA1|DES_|RC4|EVP_md5|EVP_sha1|EVP_des|EVP_rc4|EVP_aes_\d+_ecb|EVP_bf_|EVP_cast5)/.test(fn) ||
        /EVP_(md5|sha1|des|rc4)/.test(chain)) {
      this.emit("C-127", node, "confirmed", 80,
        `weak algorithm via ${fn} (MD5/SHA1/DES/RC4/ECB class)`);
      const pwArg = args.find((a) => /pass|pwd/i.test(this.argText(a)));
      if (pwArg && /^(MD5|SHA1|EVP_md5|EVP_sha1)/.test(fn)) {
        this.emit("C-144", node, "confirmed", 85,
          `password hashed with fast ${fn}; use Argon2id/bcrypt/scrypt`);
      }
    }
    if (fn === "srand") {
      const argChain = args[0]?.kind === "call"
        ? lastOf(chainOf(args[0].children[0])) : "";
      if (argChain === "time" || /time/.test(this.argText(args[0]))) {
        this.emit("C-128", node, "confirmed", 85,
          "srand(time(...)) seed is predictable");
      }
    }
    if (["RSA_generate_key", "RSA_generate_key_ex"].includes(fn)) {
      const bits = args[0] ? this.constNum(args[0], env) : undefined;
      if (bits !== undefined && bits < 2048) {
        this.emit("C-130", node, "confirmed", 90,
          `RSA key size ${bits} bits is below 2048`);
      }
    }
    if (fn === "EVP_PKEY_CTX_ctrl" || /set_rsa_keygen_bits/.test(chain)) {
      const bits = args.map((a) => this.constNum(a, env))
        .find((n) => n !== undefined && n >= 512 && n < 2048);
      if (bits !== undefined) {
        this.emit("C-130", node, "confirmed", 90,
          `RSA key size ${bits} bits is below 2048`);
      }
    }
    const argsText = args.map((a) => `${chainOf(a)} ${this.argText(a)}`).join(" ");
    if (/SSL_VERIFY_NONE|MBEDTLS_SSL_VERIFY_NONE/.test(argsText) ||
        (fn === "curl_easy_setopt" &&
         /CURLOPT_SSL_VERIFYPEER|CURLOPT_SSL_VERIFYHOST/.test(argsText) &&
         (this.constNum(args[2], env) === 0 ||
          /false/i.test(this.argText(args[2]))))) {
      this.emit("C-131", node, "confirmed", 90,
        `TLS peer verification disabled via ${fn}`);
    }
    if (fn === "curl_easy_setopt" && /CURLOPT_URL/.test(argsText)) {
      const info = infos[2];
      if (info?.tainted) {
        this.emit("C-145", node, info.confirmed ? "confirmed" : "potential",
          75, `libcurl URL from ${info.src} without host allowlist (SSRF)`);
      }
    }
    if (mode === "stmt" &&
        (/^EVP_(Encrypt|Decrypt|Digest|Sign|Verify|PKEY)/.test(fn) ||
         fn === "RAND_bytes" || fn === "RAND_priv_bytes")) {
      this.emit("C-132", node, "potential", 65,
        `${fn} return value ignored; crypto failure would go unnoticed`);
    }
    if (/jwt/i.test(chain) && /decode/.test(fn) && !/verify/.test(chain)) {
      this.emit("C-143", node, "potential", 75,
        `${chain} decodes a JWT without signature verification in this call`);
    }
    if ((fn === "strcmp" || fn === "strncmp" || fn === "memcmp") &&
        args.some((a) => /pass|pwd/i.test(this.argText(a))) &&
        !args.some((a) => /hash|digest|bcrypt|argon/i.test(this.argText(a)))) {
      this.emit("C-144", node, "potential", 65,
        "password compared in plaintext with strcmp/memcmp instead of a password hash verification");
    }
    if (["EVP_EncryptInit_ex", "EVP_DecryptInit_ex",
         "AES_set_encrypt_key", "AES_set_decrypt_key"].includes(fn)) {
      const keyArgs = fn.startsWith("AES") ? [infos[0]]
        : [infos[3], infos[4]];
      for (const info of keyArgs) {
        if (info?.constStr !== undefined && info.constStr.length >= 8) {
          this.emit("C-129", node, "confirmed", 85,
            `hardcoded key/IV literal passed to ${fn} (value redacted)`);
        }
      }
    }
    if (fn === "dlopen" || /loadLibrary|System\.load/.test(chain)) {
      const info = infos[0];
      if (info?.tainted) {
        this.emit("JNI-206", node,
          info.confirmed ? "confirmed" : "potential", 80,
          `${fn} loads a native library from ${info.src}`);
      }
    }
    if (/__android_log_print|__android_log_write/.test(fn)) {
      const secretArg = args.find((a) =>
        SECRET_NAME.test(this.argText(a)) || KEY_NAME.test(this.argText(a)));
      const tainted = infos.find((i) => i.tainted);
      if (secretArg || tainted) {
        this.emit("JNI-205", node, "potential", 75,
          `native Android log includes ${secretArg ? "a secret-named value" : `data from ${tainted?.src}`}`);
      }
    }

    // ---- concurrency ----
    const mutexName = this.rootVar(node.children[0]);
    if (fn === "lock" || fn === "pthread_mutex_lock" ||
        fn === "lock_guard" || fn === "unique_lock" ||
        fn === "scoped_lock") {
      const target = fn.startsWith("pthread")
        ? this.rootVar(args[0]) : fn === "lock" ? mutexName
        : this.rootVar(args[0]);
      if (target) {
        if (fn === "lock" || fn === "pthread_mutex_lock") {
          if (this.heldLocks.includes(target)) {
            this.emit("CPP-135", node, "potential", 75,
              `mutex ${target} locked again while already held in ${this.funcName} (self-deadlock for non-recursive mutex)`);
          } else this.heldLocks.push(target);
        }
        this.lockSequence.push(target);
      }
    }
    if (fn === "unlock" || fn === "pthread_mutex_unlock") {
      const target = fn.startsWith("pthread")
        ? this.rootVar(args[0]) : mutexName;
      if (target) {
        this.heldLocks = this.heldLocks.filter((l) => l !== target);
      }
    }
    if ((fn === "join" || fn === "detach") && mutexName &&
        env.get(mutexName)?.isThread) {
      env.get(mutexName)!.isThread = false;
    }
    if (fn === "fclose" || fn === "close") {
      const name = this.rootVar(args[0]);
      const v = name ? env.get(name) : undefined;
      if (v?.alloc?.kind === "file") v.alloc.freed = true;
    }
  }

  private checkJniCall(node: CxxNode, chain: string, fn: string,
    args: CxxNode[], infos: ExprInfo[], env: Env,
    assignTarget: string): void {
    void infos;
    const isJni = /^(Get|Release|New|Delete|Find|Call|Exception|IsSame|Push|Pop|Register|Unregister|Throw|Monitor|Alloc|Define|FromReflected|ToReflected|Ensure|GetObject|GetField|GetMethod|GetStatic|SetField|SetStatic)/.test(fn) &&
      (chain.includes("env") || chain.includes("->") ||
       /^(GetString|ReleaseString|NewGlobalRef|NewLocalRef|DeleteLocalRef|DeleteGlobalRef|FindClass|GetArrayLength|GetByteArray|GetDirectBuffer|ExceptionCheck|ExceptionOccurred)/.test(fn));
    if (!isJni) return;
    const exempt = /^(Release|Delete|Exception)/.test(fn);
    if (this.pendingJniThrow && !exempt && !this.jniThrowReported) {
      this.jniThrowReported = true;
      this.emit("JNI-203", node, "potential", 65,
        `JNI call ${fn} made while a previous JNI call may have a pending exception, with no ExceptionCheck between`);
    }
    if (/^Exception(Check|Occurred|Clear|Describe)$/.test(fn)) {
      this.pendingJniThrow = false;
      this.jniThrowReported = false;
      return;
    }
    if (/^(FindClass|GetMethodID|GetFieldID|GetStaticMethodID|GetStaticFieldID|NewObject|Call.*Method|GetStringUTFChars|GetStringChars|NewStringUTF|AllocObject)$/.test(fn)) {
      this.pendingJniThrow = true;
    }
    const target = assignTarget ? env.get(assignTarget) : undefined;
    if (/^Get(StringUTFChars|StringChars|.*ArrayElements|PrimitiveArrayCritical|DirectBufferAddress)$/.test(fn)) {
      if (target) target.jniAcquired = fn;
      else if (assignTarget) {
        this.pendingJni.set(assignTarget,
          { ...this.pendingJni.get(assignTarget), acquired: fn });
      }
    }
    if (/^Release(StringUTFChars|StringChars|.*ArrayElements|PrimitiveArrayCritical)$/.test(fn)) {
      for (const arg of args) {
        const v = env.get(this.rootVar(arg) ?? "");
        if (v) v.jniAcquired = undefined;
      }
    }
    if (/^(NewGlobalRef|NewLocalRef|FindClass)$/.test(fn)) {
      if (target) target.jniRef = fn;
      else if (assignTarget) {
        this.pendingJni.set(assignTarget,
          { ...this.pendingJni.get(assignTarget), ref: fn });
      }
    }
    if (/^(DeleteLocalRef|DeleteGlobalRef)$/.test(fn)) {
      for (const arg of args) {
        const v = env.get(this.rootVar(arg) ?? "");
        if (v) v.jniRef = undefined;
      }
    }
    if (/^(GetArrayLength|GetDirectBufferCapacity)$/.test(fn)) {
      this.hasArrayLengthCheck = true;
    }
  }
}

export interface CxxFileInput { name: string; text: string }

function makeCxxSpec(ruleId: string, file: string, line: number,
  column: number, classification: CxxClassification, confidence: number,
  evidence: string, language: "c" | "cpp"): FindingSpec {
  const meta = CXX_RULE_MAP.get(ruleId)!;
  return {
    id: ruleId, ruleId, category: meta.category, severity: meta.severity,
    confidence, language, analyzerVersion: CXX_ANALYZER_VERSION,
    referenceValue: file, line, column,
    evidence: maskEvidence(evidence),
    explanation: cxxLs(
      `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}]`,
      `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}]`),
    remediation: meta.remediation,
    verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
    cwe: meta.cwe,
  };
}

function cxxSummaries(units: CxxUnit[]): Map<string, Summary> {
  const summaries = new Map<string, Summary>();
  for (const unit of units) {
    for (const fn of unit.functions) {
      const params = fn.children.filter((c) => c.kind === "param")
        .map((p) => p.name ?? "");
      const summary: Summary = {
        paramToReturn: params.map(() => false),
        returnsAlloc: false, returnsTainted: false,
        freesParam: params.map(() => false),
      };
      const body = fn.children.find((c) => c.kind === "block");
      if (body) {
        walkCxx(body, (n) => {
          if (n.kind === "return" && n.children[0]) {
            const names = new Set<string>();
            walkCxx(n.children[0], (x) => {
              if (x.kind === "name" && x.name) names.add(x.name);
              if (x.kind === "call" &&
                  (ALLOC_CALLS[lastOf(chainOf(x.children[0]))] ||
                   lastOf(chainOf(x.children[0])) === "getenv")) {
                if (lastOf(chainOf(x.children[0])) === "getenv") {
                  summary.returnsTainted = true;
                } else summary.returnsAlloc = true;
              }
              if (x.kind === "new") summary.returnsAlloc = true;
            });
            params.forEach((p, i) => {
              if (p && names.has(p)) summary.paramToReturn[i] = true;
            });
          }
          if (n.kind === "call" &&
              lastOf(chainOf(n.children[0])) === "free") {
            const argName = n.children[1]?.name;
            params.forEach((p, i) => {
              if (p && p === argName) summary.freesParam[i] = true;
            });
          }
        });
      }
      const short = lastOf(fn.name ?? "");
      if (short && !summaries.has(short)) summaries.set(short, summary);
      if (fn.name && !summaries.has(fn.name)) {
        summaries.set(fn.name, summary);
      }
    }
  }
  return summaries;
}

export function analyzeCxxSpecs(
  files: CxxFileInput[], options: CxxOptions = {},
): { specs: FindingSpec[]; units: CxxUnit[] } {
  const units = files.map((f) => parseCxx(f.text, f.name,
    options.language));
  const shared: SharedState = {
    summaries: cxxSummaries(units),
    classes: units.flatMap((u) => u.classes),
    globals: new Map(),
    threadEntries: new Set(),
    lockOrders: [],
    allocSeq: 0,
  };
  for (const unit of units) {
    for (const g of unit.globals) {
      if (!g.name) continue;
      const type = String(g.extra?.type ?? "");
      shared.globals.set(g.name, {
        type, line: g.line, file: unit.filename,
        isConst: /\bconst\b/.test(type) || !!g.extra?.isConst,
        isAtomic: /atomic/.test(type),
      });
    }
    for (const fn of unit.functions) {
      const body = fn.children.find((c) => c.kind === "block");
      if (!body) continue;
      walkCxx(body, (n) => {
        if (n.kind === "decl" &&
            /(^|::)(thread|jthread)$/.test(String(n.extra?.type ?? "").trim())) {
          for (const arg of n.children) {
            if (arg.kind === "name" && arg.name) {
              shared.threadEntries.add(lastOf(arg.name));
            }
            if (arg.kind === "lambda") {
              shared.threadEntries.add(`<lambda@${arg.line}>`);
            }
          }
        }
        if (n.kind !== "call") return;
        const chain = chainOf(n.children[0]);
        const fnName = lastOf(chain);
        if (fnName === "thread" || fnName === "jthread" ||
            fnName === "async" || fnName === "pthread_create") {
          for (const arg of n.children.slice(1)) {
            if (arg.kind === "name" && arg.name) {
              shared.threadEntries.add(lastOf(arg.name));
            }
            if (arg.kind === "unary" && arg.children[0]?.name) {
              shared.threadEntries.add(lastOf(arg.children[0].name));
            }
            if (arg.kind === "lambda") {
              shared.threadEntries.add(`<lambda@${arg.line}>`);
            }
          }
        }
      });
    }
  }
  const specs: FindingSpec[] = [];
  units.forEach((unit, i) => {
    if (options.shouldCancel?.()) return;
    const analyzer = new CxxAnalyzer(unit, options, shared, files[i].text);
    specs.push(...analyzer.analyze());
    options.onProgress?.(i + 1, files.length);
  });
  // inconsistent lock ordering across functions
  const orderSeen = new Set<string>();
  for (const a of shared.lockOrders) {
    for (const b of shared.lockOrders) {
      if (a.first === b.second && a.second === b.first &&
          a.func !== b.func) {
        const key = [a.first, a.second].sort().join("|");
        if (orderSeen.has(key)) continue;
        orderSeen.add(key);
        if (!options.disabledRules?.includes("CPP-137")) {
          specs.push(makeCxxSpec("CPP-137", b.file, b.line, 1,
            "potential", 60,
            `${a.func} locks ${a.first} then ${a.second}; ${b.func} locks ${b.first} then ${b.second} (inconsistent order, deadlock risk)`,
            "cpp"));
        }
      }
    }
  }
  // declarative custom rules (AST call names / constant strings only)
  for (const rule of options.customRules ?? []) {
    units.forEach((unit) => {
      for (const fn of unit.functions) {
        const body = fn.children.find((c) => c.kind === "block");
        if (!body) continue;
        walkCxx(body, (n) => {
          const hit = (rule.sinkMethod && n.kind === "call" &&
              lastOf(chainOf(n.children[0])) === rule.sinkMethod) ||
            (rule.stringContains && n.kind === "const" &&
              (n.value ?? "").includes(rule.stringContains));
          if (hit) {
            specs.push({
              id: rule.id, ruleId: rule.id, category: "custom",
              severity: rule.severity ?? "MEDIUM", confidence: 70,
              language: unit.language,
              analyzerVersion: CXX_ANALYZER_VERSION,
              referenceValue: unit.filename, line: n.line,
              column: n.col,
              evidence: maskEvidence(
                `custom rule ${rule.id} matched ${rule.sinkMethod ?? rule.stringContains}`),
              explanation: cxxLs(
                `কাস্টম রুল ${rule.id} মিলেছে।`,
                `Custom rule ${rule.id} matched.`),
              remediation: cxxLs(
                "কাস্টম রুল অনুযায়ী যাচাই করুন।",
                "Review according to the custom rule."),
              verification: "POTENTIAL", cwe: "CWE-710",
            });
          }
        });
      }
    });
  }
  // same hardcoded secret in multiple files
  const secretFiles = new Map<string, Set<string>>();
  for (const file of files) {
    for (const m of file.text.matchAll(
        /(?:password|secret|api[_-]?key)\w*\s*=\s*"([^"]{8,})"/gi)) {
      if (!secretFiles.has(m[1])) secretFiles.set(m[1], new Set());
      secretFiles.get(m[1])!.add(file.name);
    }
  }
  for (const [, fileSet] of secretFiles) {
    if (fileSet.size > 1) {
      specs.push({
        id: "SRC-XFILE", ruleId: "SRC-XFILE", category: "secrets",
        severity: "HIGH", confidence: 85, language: "cpp",
        analyzerVersion: CXX_ANALYZER_VERSION,
        referenceValue: [...fileSet][0], line: 1, column: 1,
        evidence: `same hardcoded secret value in ${[...fileSet].join(", ")} (value redacted)`,
        explanation: cxxLs(
          "একই হার্ডকোড সিক্রেট একাধিক ফাইলে আছে। [confirmed; CWE-798]",
          "The same hardcoded secret appears in multiple files. [confirmed; CWE-798]"),
        remediation: cxxLs(
          "সিক্রেট সরিয়ে secret manager/environment থেকে নিন এবং rotate করুন।",
          "Remove the secret, load it from a secret manager/environment and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units };
}

const CXX_METHOD =
  "C/C++ lexer + bounded preprocessor (macro expansion, conditional directives) + recursive-descent/Pratt AST + memory-lifecycle/buffer-capacity/taint data-flow + concurrency/JNI/build-hardening analysis (Phase 48); own parser, not Clang LibTooling, no complete type checking or points-to analysis, code never executed";

export function analyzeCxx(
  code: string, filename = "input.cpp", options: CxxOptions = {},
): AnalysisResult {
  const { specs, units } = analyzeCxxSpecs(
    [{ name: filename, text: code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename },
    specs, {
      language: unit?.language ?? "cpp",
      method: CXX_METHOD,
      cxxRules: String(CXX_RULES.length),
      includes: unit?.includes.map((i) => i.path).join(", ") || "none",
      functions: String(unit?.functions.length ?? 0),
      classes: String(unit?.classes.length ?? 0),
      parserDiagnostics: String(unit?.diagnostics.length ?? 0),
      conditionalBranchesKept: String(
        unit?.conditionalBranchesKept ?? 0),
    });
}

/* ===================== build / dependency / hardening ===================== */
export interface CxxDependency {
  name: string; version: string; line: number; file: string;
  source: string;
}
export function isCxxBuildFile(name: string): boolean {
  const base = name.replace(/\\/g, "/").split("/").pop() ?? "";
  return [
    "CMakeLists.txt", "CMakePresets.json", "Makefile", "GNUmakefile",
    "makefile", "meson.build", "meson_options.txt", "configure.ac",
    "vcpkg.json", "vcpkg-configuration.json", "conanfile.py",
    "conanfile.txt", "conan.lock", "compile_commands.json",
    "Android.mk", "Application.mk",
  ].includes(base) || /\.cmake$/i.test(base);
}
export function isCxxSourceFile(name: string): boolean {
  return /\.(c|h|cpp|cc|cxx|hpp|hh|hxx|ipp|tpp|inl)$/i.test(name);
}

function versionAffected(version: string, affected: string): boolean {
  const parse = (v: string) => v.replace(/^v/, "").split(/[.\-+]/)
    .map((p) => parseInt(p, 10) || 0);
  const cmp = (a: number[], b: number[]) => {
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0);
    }
    return 0;
  };
  const v = parse(version);
  const parts = [...affected.matchAll(/(<=|>=|<|>|=)?\s*v?([\w.+-]+)/g)]
    .map((m) => `${m[1] ?? "="}${m[2]}`);
  for (const part of parts) {
    const m = part.match(/^(<=|>=|<|>|=)?(.+)$/);
    if (!m) continue;
    const c = cmp(v, parse(m[2]));
    const op = m[1] ?? "=";
    if (op === "<" && !(c < 0)) return false;
    if (op === "<=" && !(c <= 0)) return false;
    if (op === ">" && !(c > 0)) return false;
    if (op === ">=" && !(c >= 0)) return false;
    if (op === "=" && c !== 0) return false;
  }
  return true;
}

export function parseCxxDependencies(files: CxxFileInput[]): {
  dependencies: CxxDependency[]; flags: string[];
  flagLines: { flag: string; file: string; line: number }[];
  buildSystems: string[]; releaseContext: boolean;
  abiFilters: string[];
} {
  const dependencies: CxxDependency[] = [];
  const flags: string[] = [];
  const flagLines: { flag: string; file: string; line: number }[] = [];
  const buildSystems = new Set<string>();
  const abiFilters: string[] = [];
  let releaseContext = false;
  const addFlag = (flag: string, file: string, line: number) => {
    flags.push(flag);
    flagLines.push({ flag, file, line });
  };
  for (const file of files) {
    const base = file.name.replace(/\\/g, "/").split("/").pop() ?? "";
    const lines = file.text.split(/\r?\n/);
    const lineOf = (idx: number) =>
      file.text.slice(0, idx).split(/\r?\n/).length;
    if (/release|RelWithDebInfo|MinSizeRel/i.test(file.text) &&
        /CMAKE_BUILD_TYPE|buildType|configuration/i.test(file.text)) {
      releaseContext = true;
    }
    // compiler/linker flags anywhere in build text
    lines.forEach((lineText, i) => {
      for (const m of lineText.matchAll(
          /(-f[\w-]+(?:=[\w.,-]+)?|-D_FORTIFY_SOURCE=\d|-Wl,-z,[\w-]+|-z\s+[\w-]+|-pie\b|-no-pie\b|-O[0-3sg]\b|-g[0-3]?\b|-w\b|\/W[0-4]\b|-fsanitize=[\w,]+|-fcf-protection(?:=[\w-]+)?)/g)) {
        addFlag(m[1].replace(/\s+/, " "), file.name, i + 1);
      }
      const abi = lineText.match(/APP_ABI\s*[:+]?=\s*(.+)/) ||
        lineText.match(/abiFilters?\s*[:=]?\s*["']?([\w\- ,"]+)/);
      if (abi) abiFilters.push(abi[1].trim());
    });
    if (base === "CMakeLists.txt" || /\.cmake$/i.test(base)) {
      buildSystems.add("CMake");
      for (const m of file.text.matchAll(
          /FetchContent_Declare\s*\(\s*([\w-]+)([\s\S]*?)\)/g)) {
        const body = m[2];
        const tag = body.match(/GIT_TAG\s+([\w.\-+]+)/)?.[1] ?? "";
        const url = body.match(/URL\s+(\S+)/)?.[1] ?? "";
        dependencies.push({
          name: m[1], version: tag || url, line: lineOf(m.index ?? 0),
          file: file.name, source: "CMake FetchContent",
        });
      }
      for (const m of file.text.matchAll(
          /find_package\s*\(\s*([\w-]+)(?:\s+([\d.]+))?/g)) {
        dependencies.push({
          name: m[1], version: m[2] ?? "", line: lineOf(m.index ?? 0),
          file: file.name, source: "CMake find_package",
        });
      }
      for (const m of file.text.matchAll(
          /add_compile_options\s*\(([^)]*)\)|target_compile_options\s*\([^)]*?((?:-[\w=.,-]+\s*)+)\)/g)) {
        const opts = (m[1] ?? m[2] ?? "").split(/\s+/).filter(Boolean);
        for (const opt of opts) {
          if (opt.startsWith("-")) addFlag(opt, file.name, lineOf(m.index ?? 0));
        }
      }
      if (/CMAKE_POSITION_INDEPENDENT_CODE\s+ON/i.test(file.text)) {
        addFlag("-fPIE", file.name, 1);
      }
      if (/CMAKE_BUILD_TYPE\s+Release/i.test(file.text)) {
        releaseContext = true;
      }
    } else if (/makefile$/i.test(base) || base === "Android.mk" ||
        base === "Application.mk") {
      buildSystems.add(base.endsWith(".mk") ? "NDK make" : "Make");
      for (const m of file.text.matchAll(
          /(?:LOCAL_STATIC_LIBRARIES|LOCAL_SHARED_LIBRARIES)\s*[:+]?=\s*(.+)/g)) {
        for (const lib of m[1].trim().split(/\s+/)) {
          dependencies.push({
            name: lib, version: "", line: lineOf(m.index ?? 0),
            file: file.name, source: base,
          });
        }
      }
    } else if (base === "meson.build") {
      buildSystems.add("Meson");
      for (const m of file.text.matchAll(
          /dependency\s*\(\s*'([\w-]+)'(?:[^)]*version\s*:\s*'([^']+)')?/g)) {
        dependencies.push({
          name: m[1], version: m[2] ?? "", line: lineOf(m.index ?? 0),
          file: file.name, source: "Meson dependency",
        });
      }
      if (/b_pie\s*:\s*true|pie\s*:\s*true/.test(file.text)) {
        addFlag("-fPIE", file.name, 1);
      }
      if (/buildtype\s*:\s*'release'|buildtype=release/.test(file.text)) {
        releaseContext = true;
      }
    } else if (base === "vcpkg.json") {
      buildSystems.add("vcpkg");
      try {
        const parsed = JSON.parse(file.text) as {
          dependencies?: (string | { name: string;
            "version>="?: string; version?: string })[];
          overrides?: { name: string; version: string }[];
        };
        for (const dep of parsed.dependencies ?? []) {
          if (typeof dep === "string") {
            dependencies.push({ name: dep, version: "", line: 1,
              file: file.name, source: "vcpkg" });
          } else {
            dependencies.push({
              name: dep.name,
              version: dep.version ?? dep["version>="] ?? "",
              line: 1, file: file.name, source: "vcpkg",
            });
          }
        }
        for (const o of parsed.overrides ?? []) {
          dependencies.push({ name: o.name, version: o.version, line: 1,
            file: file.name, source: "vcpkg override" });
        }
      } catch { /* malformed JSON: no deps, no crash */ }
    } else if (base === "vcpkg-configuration.json") {
      buildSystems.add("vcpkg");
      if (/overlay-ports|overlay-triplets/.test(file.text)) {
        dependencies.push({ name: "vcpkg overlay", version: "local",
          line: 1, file: file.name, source: "vcpkg overlay" });
      }
    } else if (base === "conanfile.py" || base === "conanfile.txt" ||
        base === "conan.lock") {
      buildSystems.add("Conan");
      // Static text parse only — conanfile.py is never executed.
      for (const m of file.text.matchAll(
          /["']?([\w][\w.-]*)\/([\w][\w.+\-]*)(?:@[\w./-]+)?["']?/g)) {
        if (/^(http|https|www)$/i.test(m[1])) continue;
        dependencies.push({
          name: m[1], version: m[2], line: lineOf(m.index ?? 0),
          file: file.name, source: "Conan",
        });
      }
      if (/editable/i.test(file.text)) {
        dependencies.push({ name: "conan editable", version: "local",
          line: 1, file: file.name, source: "Conan editable" });
      }
    } else if (base === "compile_commands.json") {
      buildSystems.add("compile_commands");
      try {
        const entries = JSON.parse(file.text) as
          { command?: string; arguments?: string[] }[];
        for (const entry of entries) {
          const cmd = entry.command ?? (entry.arguments ?? []).join(" ");
          for (const m of cmd.matchAll(
              /(-f[\w-]+(?:=[\w.,-]+)?|-D_FORTIFY_SOURCE=\d|-O[0-3sg]\b|-g[0-3]?\b)/g)) {
            addFlag(m[1], file.name, 1);
          }
        }
      } catch { /* malformed */ }
    } else if (base === "CMakePresets.json") {
      buildSystems.add("CMake presets");
      if (/"Release"|RelWithDebInfo/.test(file.text)) {
        releaseContext = true;
      }
    } else if (base === "configure.ac") {
      buildSystems.add("Autotools");
      for (const m of file.text.matchAll(
          /PKG_CHECK_MODULES\s*\(\s*\w+\s*,\s*([\w-]+)(?:\s*>=\s*([\d.]+))?/g)) {
        dependencies.push({
          name: m[1], version: m[2] ?? "", line: lineOf(m.index ?? 0),
          file: file.name, source: "Autotools pkg-config",
        });
      }
    }
  }
  return {
    dependencies, flags, flagLines,
    buildSystems: [...buildSystems], releaseContext, abiFilters,
  };
}

export function analyzeCxxBuildSpecs(
  files: CxxFileInput[], options: CxxOptions = {},
): { specs: FindingSpec[]; dependencies: CxxDependency[];
     buildSystems: string[]; hardening: string } {
  const parsed = parseCxxDependencies(files);
  const specs: FindingSpec[] = [];
  const emit = (ruleId: string, file: string, line: number,
    classification: CxxClassification, confidence: number,
    evidence: string) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly?.length &&
        !options.enabledOnly.includes(ruleId)) return;
    const key = `${ruleId}:${file}:${line}`;
    if (options.suppressions?.some((s) =>
      s.key === key && s.justification.trim())) return;
    specs.push(makeCxxSpec(ruleId, file, line, 1, classification,
      confidence, evidence, "cpp"));
  };
  const flagsText = parsed.flags.join(" ");
  const hasFlags = parsed.flags.length > 0;
  const firstFile = files[0]?.name ?? "build";
  const flagAt = (pattern: RegExp) =>
    parsed.flagLines.find((f) => pattern.test(f.flag));

  // explicit unsafe flags
  for (const f of parsed.flagLines) {
    if (/^-fno-stack-protector/.test(f.flag) ||
        /execstack/.test(f.flag) ||
        /^-fno-stack-clash-protection/.test(f.flag) ||
        /^-fno-pie/.test(f.flag)) {
      emit("BUILD-305", f.file, f.line, "confirmed", 90,
        `unsafe flag ${f.flag} in build configuration (binary property not verified)`);
    }
    if (f.flag === "-w" || f.flag === "/W0") {
      emit("BUILD-307", f.file, f.line, "potential", 70,
        `compiler warnings suppressed with ${f.flag}`);
    }
    if (f.flag === "-no-pie" || f.flag === "-fno-PIE") {
      emit("BUILD-302", f.file, f.line, "confirmed", 85,
        `PIE disabled with ${f.flag}; ASLR for the executable is weakened`);
    }
  }
  if (hasFlags) {
    if (!/-fstack-protector/.test(flagsText) &&
        !flagAt(/fno-stack-protector/)) {
      emit("BUILD-301", firstFile, 1, "potential", 55,
        "no -fstack-protector flag found in supplied build configuration (observation; final binary not verified)");
    }
    if (!/-fPIE|-fpie|-pie\b/.test(flagsText) &&
        !flagAt(/no-pie|fno-PIE/)) {
      emit("BUILD-302", firstFile, 1, "potential", 55,
        "no PIE flag (-fPIE/-pie) found in supplied build configuration (observation; final binary not verified)");
    }
    const hasRelro = /relro/.test(flagsText);
    const hasNow = /-z[ ,]now|,-z,now/.test(flagsText) ||
      parsed.flags.some((f) => f.includes("now"));
    if (!hasRelro || !hasNow) {
      emit("BUILD-303", firstFile, 1, "potential", 55,
        hasRelro
          ? "partial RELRO: -z relro without -z now in supplied build configuration"
          : "no -Wl,-z,relro -Wl,-z,now (full RELRO) in supplied build configuration (observation; final binary not verified)");
    }
    const fortify = flagsText.match(/_FORTIFY_SOURCE=(\d)/);
    const optimized = /-O[123s]\b/.test(flagsText);
    if (!fortify || fortify[1] === "0" || !optimized) {
      emit("BUILD-304", firstFile, 1, "potential", 55,
        !fortify
          ? "no -D_FORTIFY_SOURCE=2/3 in supplied build configuration (observation)"
          : fortify[1] === "0"
            ? "_FORTIFY_SOURCE=0 disables fortification"
            : "_FORTIFY_SOURCE set without optimization (-O1+), so fortification is inactive");
    }
    if (!/-fcf-protection|-fstack-clash-protection|-mbranch-protection/.test(flagsText)) {
      emit("BUILD-311", firstFile, 1, "potential", 45,
        "no CFI (-fcf-protection) or stack-clash protection flag in supplied build configuration (observation)");
    }
    if (parsed.releaseContext &&
        (/(^|\s)-g[0-3]?(\s|$)/.test(flagsText) ||
         /-fsanitize/.test(flagsText))) {
      emit("BUILD-306", firstFile, 1, "potential", 60,
        "release configuration includes debug symbols (-g) and/or sanitizers (observation; sanitizers are good in debug/CI)");
    }
  }
  // dependencies: unpinned / local / advisory correlation
  const intel = options.intelEntries ?? [];
  for (const dep of parsed.dependencies) {
    if (/^(main|master|latest|HEAD|develop)$/i.test(dep.version) ||
        /[<>]=?\s*$/.test(dep.version) || dep.version === "*") {
      emit("BUILD-309", dep.file, dep.line, "potential", 70,
        `${dep.name} dependency is unpinned (${dep.version || "no version"}) via ${dep.source}`);
    } else if (!dep.version && dep.source === "CMake FetchContent") {
      emit("BUILD-309", dep.file, dep.line, "potential", 65,
        `${dep.name} FetchContent dependency has no GIT_TAG/version pin`);
    }
    if (/local|overlay|editable/i.test(dep.version) ||
        /overlay|editable/.test(dep.source)) {
      emit("BUILD-310", dep.file, dep.line, "potential", 60,
        `${dep.name} comes from a local path/overlay/editable source (${dep.source}); verify provenance`);
    }
    for (const entry of intel) {
      if (entry.name.toLowerCase() === dep.name.toLowerCase() &&
          dep.version && versionAffected(dep.version, entry.affected)) {
        emit("BUILD-308", dep.file, dep.line, "confirmed", 85,
          `${dep.name} ${dep.version} matches imported advisory ${entry.id} (${entry.source}${entry.updatedAt ? `, ${entry.updatedAt}` : ""}); affected ${entry.affected}`);
      }
    }
  }
  const hardening = [
    `stack-protector:${/-fstack-protector/.test(flagsText) ? "flag present" : "not in config"}`,
    `PIE:${/-fPIE|-fpie|-pie\b/.test(flagsText) ? "flag present" : "not in config"}`,
    `RELRO:${/relro/.test(flagsText) && parsed.flags.some((f) => f.includes("now")) ? "full (flags)" : /relro/.test(flagsText) ? "partial (flags)" : "not in config"}`,
    `fortify:${/_FORTIFY_SOURCE=[23]/.test(flagsText) ? "flag present" : "not in config"}`,
    "binary: not verified (configuration only)",
  ].join("; ");
  return {
    specs, dependencies: parsed.dependencies,
    buildSystems: parsed.buildSystems, hardening,
  };
}

export function analyzeCxxProject(
  files: CxxFileInput[], options: CxxOptions = {},
): AnalysisResult {
  const kept = options.includeVendor
    ? files
    : files.filter((f) => !/(^|\/)(vendor|third_party|external|deps)\//
        .test(f.name.replace(/\\/g, "/")));
  const sourceFiles = kept.filter((f) => isCxxSourceFile(f.name));
  const buildFiles = kept.filter((f) => isCxxBuildFile(f.name));
  const { specs, units } = analyzeCxxSpecs(sourceFiles, options);
  const build = analyzeCxxBuildSpecs(buildFiles, options);
  const allSpecs = [...specs, ...build.specs];
  const includes = [...new Set(units.flatMap((u) =>
    u.includes.map((i) => i.path)))];
  const frameworks = includes.filter((i) =>
    /openssl|sqlite|mysql|pqxx|curl|ldap|jni|android|boost|qt/i.test(i));
  return makeResult("web-source",
    { kind: "source", value: `${sourceFiles.length} C/C++ files` },
    allSpecs, {
      language: units.some((u) => u.language === "cpp") ? "cpp" : "c",
      method: CXX_METHOD,
      cxxRules: String(CXX_RULES.length),
      cxxFiles: String(sourceFiles.length),
      buildFiles: String(buildFiles.length),
      buildSystems: build.buildSystems.join(", ") || "none supplied",
      dependencies: String(build.dependencies.length),
      hardening: build.hardening,
      frameworks: frameworks.join(", ") || "none detected",
      functions: String(units.reduce((n, u) => n + u.functions.length, 0)),
      classes: String(units.reduce((n, u) => n + u.classes.length, 0)),
      dependencyInventory: build.dependencies
        .map((d) => `${d.name}@${d.version || "unpinned"} (${d.source})`)
        .join("; ") || "none",
    });
}

/* ============================ reports ============================ */
export function cxxReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    tool: "SafePhone BD C/C++ Source Code Security Analyzer",
    analyzerVersion: CXX_ANALYZER_VERSION,
    ruleVersion: CXX_RULE_VERSION,
    generatedAt: new Date().toISOString(),
    summary: result.summary,
    details: result.details,
    limitations: [
      "Own TypeScript parser, not Clang LibTooling; no complete type checking.",
      "No full points-to/alias analysis; concurrency findings are potential, not proven races.",
      "Build hardening is configuration analysis only; final binary properties are not verified.",
      "Dependency advisories come only from imported intel; shipped dataset is empty.",
    ],
    findings: result.findings.map((f) => ({
      ruleId: f.ruleId, severity: f.severity, confidence: f.confidence,
      cwe: f.cwe, file: f.reference.value, line: f.reference.line,
      column: f.reference.column, evidence: f.evidence,
      explanation: f.explanation, remediation: f.remediation,
      verification: f.verification,
    })),
  }, null, 2);
}
export function cxxReportSarif(result: AnalysisResult): string {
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
        name: "SafePhone BD C/C++ Analyzer",
        version: CXX_ANALYZER_VERSION,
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
            startLine: Math.max(1, f.reference.line ?? 1),
            startColumn: Math.max(1, f.reference.column ?? 1),
            snippet: { text: f.evidence },
          },
        } }],
        properties: {
          confidence: f.confidence, cwe: f.cwe ?? "",
          verification: f.verification ?? "",
        },
      })),
    }],
  }, null, 2);
}
export function cxxReportCsv(result: AnalysisResult): string {
  const esc = (v: string) => `"${v.replace(/"/g, '""')}"`;
  const rows = [["ruleId", "severity", "confidence", "cwe", "file",
    "line", "column", "evidence", "remediation_en"].join(",")];
  for (const f of result.findings) {
    rows.push([
      f.ruleId ?? "", f.severity, String(f.confidence), f.cwe ?? "",
      f.reference.value, String(f.reference.line ?? ""),
      String(f.reference.column ?? ""), f.evidence, f.remediation.en,
    ].map((v) => esc(String(v))).join(","));
  }
  return rows.join("\n");
}
export function cxxReportHtml(result: AnalysisResult): string {
  const esc = (v: string) => v.replace(/&/g, "&amp;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = result.findings.map((f) => `<tr>
    <td>${esc(f.ruleId ?? "")}</td><td>${esc(f.severity)}</td>
    <td>${f.confidence}</td><td>${esc(f.cwe ?? "")}</td>
    <td>${esc(f.reference.value)}:${f.reference.line ?? ""}</td>
    <td><code>${esc(f.evidence)}</code></td>
    <td>${esc(f.remediation.en)}</td></tr>`).join("\n");
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>SafePhone BD C/C++ Security Report</title>
<style>body{font-family:system-ui,sans-serif;margin:24px;color:#1a1a2e}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;
padding:6px;text-align:left;vertical-align:top}code{word-break:break-all}
</style></head><body>
<h1>SafePhone BD C/C++ Source Code Security Report</h1>
<p>Analyzer ${CXX_ANALYZER_VERSION} · Generated ${new Date().toISOString()} ·
${result.findings.length} findings. Own parser (not Clang); build
hardening is configuration analysis only, binary not verified.
Dependency advisories only from imported intel (shipped dataset empty).</p>
<table><thead><tr><th>Rule</th><th>Severity</th><th>Confidence</th>
<th>CWE</th><th>Location</th><th>Evidence (redacted)</th>
<th>Remediation</th></tr></thead><tbody>
${rows}
</tbody></table></body></html>`;
}
export function cxxReportPdf(result: AnalysisResult): Uint8Array {
  const lines = [
    "SafePhone BD C/C++ Source Code Security Report",
    `Analyzer ${CXX_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}`,
    "Own parser (not Clang). Hardening = build configuration only;",
    "final binary properties not verified. Intel: imported only.",
    "",
  ];
  for (const f of result.findings) {
    lines.push(
      `[${f.severity}] ${f.ruleId ?? ""} ${f.cwe ?? ""} ` +
      `${f.reference.value}:${f.reference.line ?? ""} ` +
      `confidence ${f.confidence}`);
    lines.push(`  ${f.explanation.en.slice(0, 150)}`);
    lines.push(`  Evidence: ${f.evidence.slice(0, 130)}`);
    lines.push(`  Fix: ${f.remediation.en.slice(0, 150)}`);
    lines.push("");
  }
  const clean = lines.map((l) => l.replace(/[^\x20-\x7E]/g, "?")
    .slice(0, 110));
  const perPage = 46;
  const pages: string[][] = [];
  for (let i = 0; i < clean.length; i += perPage) {
    pages.push(clean.slice(i, i + perPage));
  }
  if (!pages.length) pages.push(["No findings."]);
  const escPdf = (t: string) =>
    t.replace(/\\/g, "\\\\").replace(/\(/g, "\\(")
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
export function benchmarkCxx(files: CxxFileInput[]): {
  files: number; loc: number; parseMs: number; analysisMs: number;
  findings: number;
} {
  const loc = files.reduce((n, f) => n + f.text.split(/\r?\n/).length, 0);
  const t0 = performance.now();
  const units = files.map((f) => parseCxx(f.text, f.name));
  const t1 = performance.now();
  void units;
  const { specs } = analyzeCxxSpecs(files);
  const t2 = performance.now();
  return {
    files: files.length, loc,
    parseMs: Math.round((t1 - t0) * 10) / 10,
    analysisMs: Math.round((t2 - t1) * 10) / 10,
    findings: specs.length,
  };
}
