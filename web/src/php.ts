/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 46 — Professional PHP Source Code Security Analyzer.
 *
 * Genuine PHP lexer (mixed HTML/PHP, superglobals, string
 * interpolation, heredoc/nowdoc) + recursive-descent/Pratt parser
 * in TypeScript producing a real AST (namespaces/use, classes/
 * interfaces/traits/enums, closures/arrow functions, anonymous
 * classes, attributes, union/intersection/nullable types, promoted
 * constructor properties, match, named arguments, nullsafe calls,
 * exceptions, include/require, dynamic calls, variable variables),
 * source-to-sink taint with sanitizers, basic interprocedural/
 * cross-file summaries, framework-context rules (Laravel, Symfony,
 * WordPress), Blade/Twig template handling and Composer dependency
 * analysis. Runs fully offline (browser PWA + CLI); scanned PHP
 * code and Composer scripts are NEVER executed, dependencies are
 * never installed, source is never uploaded. No LLM, no paid APIs.
 * Evidence secrets are always redacted (Phase 07 lesson).
 *
 * Honest limits: nikic/PHP-Parser and PHP language servers need a
 * PHP runtime, unavailable in the offline browser PWA on the
 * phone, and a server would violate local-first privacy — so they
 * are intentionally not used. This is not the full Zend grammar:
 * name-based resolution, documented syntax recovery for malformed
 * files with labelled token fallback. Syntax fixtures cover PHP
 * 7.4 (typed properties, arrow functions), 8.0 (match, named
 * arguments, attributes, nullsafe, union types, constructor
 * promotion), 8.1 (enums, readonly, intersection types) and
 * 8.2/8.3 constructs (readonly classes, dynamic properties notes)
 * as genuinely parsed. */

export const PHP_ANALYZER_VERSION = "2.0.0";
export const PHP_RULE_VERSION = "1.0.0";

const phpLs = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ============================ lexer ============================ */
export interface PhpToken {
  type: "var" | "id" | "str" | "num" | "sym" | "html" | "echo" | "eof";
  value: string; line: number; col: number;
  /** variables interpolated into a double-quoted/heredoc string */
  vars?: string[];
}
export interface PhpDiagnostic { line: number; col: number; message: string }

const PHP_MAX_TOKENS = 600000;
const OPS = [
  "?->", "===", "!==", "...", "**=", "<<=", ">>=", "??=", "->", "::",
  "=>", "==", "!=", "<>", "<=", ">=", "&&", "||", "??", "**", "<<",
  ">>", "+=", "-=", "*=", "/=", ".=", "%=", "&=", "|=", "^=", "++",
  "--", "<=>", "?", ":", ";", ",", ".", "(", ")", "[", "]", "{", "}",
  "=", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!",
  "@", "\\", "$",
];

function interpVars(raw: string): string[] {
  const vars: string[] = [];
  for (const m of raw.matchAll(/\{\$([A-Za-z_]\w*)|\$([A-Za-z_]\w*)/g)) {
    vars.push(m[1] ?? m[2]);
  }
  return vars;
}

export function lexPhp(code: string): {
  tokens: PhpToken[]; diagnostics: PhpDiagnostic[];
} {
  const tokens: PhpToken[] = [];
  const diagnostics: PhpDiagnostic[] = [];
  const src = code.replace(/\r\n?/g, "\n");
  let i = 0, line = 1, lineStart = 0;
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  const push = (type: PhpToken["type"], value: string, l: number,
    c: number, vars?: string[]) =>
    tokens.push({ type, value, line: l, col: c, vars });
  // A file with no <?php tag is treated as PHP code (pasted snippet);
  // a file with HTML before the first tag keeps inline-HTML segments.
  let inPhp = !src.includes("<?");
  while (i < src.length && tokens.length < PHP_MAX_TOKENS) {
    if (!inPhp) {
      const start = i, startLine = line, startCol = col();
      const next = src.indexOf("<?", i);
      const end = next === -1 ? src.length : next;
      const html = src.slice(i, end);
      adv(end - i);
      if (html.trim()) push("html", html.slice(0, 200), startLine, startCol);
      if (next === -1) break;
      if (src.startsWith("<?=", i)) {
        push("echo", "<?=", line, col());
        adv(3);
      } else if (/^<\?php\b/i.test(src.slice(i, i + 6))) {
        adv(5);
      } else {
        adv(2);
      }
      inPhp = true;
      void start;
      continue;
    }
    const ch = src[i];
    if (src.startsWith("?>", i)) { adv(2); inPhp = false; continue; }
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\f") {
      adv(1); continue;
    }
    if (src.startsWith("//", i) || ch === "#") {
      // #[ is an attribute in PHP 8, not a comment
      if (ch === "#" && src[i + 1] === "[") {
        push("sym", "#[", line, col()); adv(2); continue;
      }
      while (i < src.length && src[i] !== "\n" &&
          !src.startsWith("?>", i)) adv(1);
      continue;
    }
    if (src.startsWith("/*", i)) {
      const end = src.indexOf("*/", i + 2);
      if (end === -1) {
        diagnostics.push({ line, col: col(),
          message: "unterminated comment (parser recovery)" });
        adv(src.length - i);
      } else adv(end + 2 - i);
      continue;
    }
    const startLine = line, startCol = col();
    // heredoc / nowdoc
    if (src.startsWith("<<<", i)) {
      const m = src.slice(i).match(/^<<<[ \t]*(['"]?)([A-Za-z_]\w*)\1[ \t]*\n/);
      if (m) {
        const label = m[2];
        const bodyStart = i + m[0].length;
        const endRe = new RegExp(`^\\s*${label}\\b`, "m");
        const rest = src.slice(bodyStart);
        const em = rest.match(endRe);
        const body = em ? rest.slice(0, em.index) : rest;
        const vars = m[1] === "'" ? [] : interpVars(body);
        adv((em ? bodyStart + (em.index ?? 0) + em[0].length : src.length) - i);
        push("str", body, startLine, startCol, vars);
        continue;
      }
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      adv(1);
      let value = "";
      let closed = false;
      while (i < src.length) {
        const c = src[i];
        if (c === "\\" && i + 1 < src.length) {
          value += src[i + 1]; adv(2); continue;
        }
        if (c === quote) { adv(1); closed = true; break; }
        value += c; adv(1);
      }
      if (!closed) diagnostics.push({ line: startLine, col: startCol,
        message: "unterminated string (parser recovery)" });
      push("str", value, startLine, startCol,
        quote === '"' ? interpVars(value) : []);
      continue;
    }
    if (ch === "`") { // backtick shell execution string
      adv(1);
      let value = "";
      while (i < src.length && src[i] !== "`") { value += src[i]; adv(1); }
      if (i < src.length) adv(1);
      push("str", value, startLine, startCol, interpVars(value));
      tokens[tokens.length - 1].value = "`" + value;
      continue;
    }
    if (ch === "$") {
      let dollars = 0;
      while (src[i] === "$") { dollars++; adv(1); }
      const m = src.slice(i).match(/^[A-Za-z_\x80-\xff][\w\x80-\xff]*/);
      if (m) {
        adv(m[0].length);
        push("var", "$".repeat(dollars) + m[0], startLine, startCol);
      } else {
        push("sym", "$".repeat(dollars), startLine, startCol);
      }
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      const m = src.slice(i).match(/^(0[xX][0-9a-fA-F_]+|0[bB][01_]+|[\d_]+(?:\.[\d_]+)?(?:[eE][+-]?\d+)?)/);
      const v = m ? m[0] : ch;
      adv(v.length);
      push("num", v, startLine, startCol);
      continue;
    }
    if (/[A-Za-z_\x80-\xff]/.test(ch)) {
      const m = src.slice(i).match(/^[A-Za-z_\x80-\xff][\w\x80-\xff]*/);
      const v = m ? m[0] : ch;
      adv(v.length);
      push("id", v, startLine, startCol);
      continue;
    }
    let matched = "";
    for (const op of OPS) {
      if (src.startsWith(op, i)) { matched = op; break; }
    }
    if (matched) {
      push("sym", matched, startLine, startCol);
      adv(matched.length);
      continue;
    }
    diagnostics.push({ line, col: col(),
      message: `unexpected character ${JSON.stringify(ch)} (parser recovery)` });
    adv(1);
  }
  push("eof", "", line, col());
  return { tokens, diagnostics };
}

/* ============================ AST ============================ */
export interface PhpNode {
  kind: string; name?: string; value?: string;
  line: number; col: number; endLine?: number;
  children: PhpNode[];
  extra?: Record<string, unknown>;
}
export interface PhpUnit {
  filename: string;
  program: PhpNode;
  diagnostics: PhpDiagnostic[];
  declarations: number;
  imports: string[];
  namespace: string;
  frameworks: string[];
  frameworkVersion?: string;
}
function node(kind: string, line: number, col: number,
  children: PhpNode[] = [], extra?: Record<string, unknown>): PhpNode {
  return { kind, line, col, children, extra };
}

const MODIFIERS = new Set([
  "public", "private", "protected", "static", "abstract", "final",
  "readonly", "var", "async",
]);
const TYPE_WORDS = new Set([
  "int", "float", "string", "bool", "array", "object", "mixed",
  "void", "never", "callable", "iterable", "self", "static", "parent",
  "false", "true", "null", "resource",
]);

class PhpParser {
  private toks: PhpToken[];
  private pos = 0;
  diagnostics: PhpDiagnostic[] = [];
  declarations = 0;
  imports: string[] = [];
  namespace = "";
  constructor(tokens: PhpToken[], diagnostics: PhpDiagnostic[]) {
    this.toks = tokens;
    this.diagnostics = diagnostics;
  }
  private peek(off = 0): PhpToken {
    return this.toks[Math.min(this.pos + off, this.toks.length - 1)];
  }
  private next(): PhpToken { return this.toks[this.pos++]; }
  private at(value: string): boolean {
    const t = this.peek();
    return (t.type === "sym" || t.type === "id") &&
      t.value.toLowerCase() === value.toLowerCase();
  }
  private eat(value: string): boolean {
    if (this.at(value)) { this.pos++; return true; }
    return false;
  }
  private expect(value: string): void {
    if (!this.eat(value)) {
      const t = this.peek();
      this.diagnostics.push({ line: t.line, col: t.col,
        message: `expected ${value}, found ${t.value || t.type} (parser recovery)` });
    }
  }
  private recover(): void {
    // skip to a statement boundary
    let depth = 0;
    while (this.peek().type !== "eof") {
      const v = this.peek().value;
      if (v === "{" || v === "(" || v === "[") depth++;
      if (v === "}" || v === ")" || v === "]") {
        if (depth === 0) return;
        depth--;
      }
      this.pos++;
      if (depth === 0 && v === ";") return;
    }
  }

  parseProgram(): PhpNode {
    const children: PhpNode[] = [];
    while (this.peek().type !== "eof") {
      const before = this.pos;
      try {
        const s = this.parseStatement();
        if (s) children.push(s);
      } catch {
        this.recover();
      }
      if (this.pos === before) this.pos++; // guarantee progress
    }
    return node("program", 1, 1, children);
  }

  private parseAttributes(): string[] {
    const attrs: string[] = [];
    while (this.at("#[")) {
      this.next();
      let depth = 1;
      const parts: string[] = [];
      while (this.peek().type !== "eof" && depth > 0) {
        const t = this.next();
        if (t.value === "[" || t.value === "(") depth++;
        if (t.value === "]" || t.value === ")") depth--;
        if (depth > 0) parts.push(t.value);
      }
      attrs.push(parts.join(" "));
    }
    return attrs;
  }

  private parseBlock(): PhpNode[] {
    const body: PhpNode[] = [];
    if (this.eat("{")) {
      while (!this.at("}") && this.peek().type !== "eof") {
        const before = this.pos;
        try {
          const s = this.parseStatement();
          if (s) body.push(s);
        } catch { this.recover(); }
        if (this.pos === before) this.pos++;
      }
      this.expect("}");
    } else if (this.eat(":")) {
      // alternative syntax if:/foreach: ... endX — parse until end*
      while (this.peek().type !== "eof" &&
          !/^end(if|while|for|foreach|switch|declare)$/i.test(this.peek().value)) {
        const before = this.pos;
        try {
          const s = this.parseStatement();
          if (s) body.push(s);
        } catch { this.recover(); }
        if (this.pos === before) this.pos++;
      }
      if (this.peek().type === "id") this.next();
      this.eat(";");
    } else {
      const s = this.parseStatement();
      if (s) body.push(s);
    }
    return body;
  }

  private parseStatement(): PhpNode | null {
    const t = this.peek();
    if (t.type === "html") {
      this.next();
      return node("html", t.line, t.col, [], { text: t.value });
    }
    if (t.type === "echo") {
      this.next();
      const expr = this.parseExpr();
      this.eat(";");
      return node("echo", t.line, t.col, [expr]);
    }
    if (this.at(";")) { this.next(); return null; }
    if (this.at("{")) {
      return node("block", t.line, t.col, this.parseBlock());
    }
    const attrs = this.parseAttributes();
    const kw = this.peek().type === "id"
      ? this.peek().value.toLowerCase() : "";
    // modifiers before class/function/property
    if (MODIFIERS.has(kw) || attrs.length) {
      const mods: string[] = [];
      while (MODIFIERS.has(this.peek().value.toLowerCase()) &&
          this.peek().type === "id") {
        mods.push(this.next().value.toLowerCase());
      }
      const after = this.peek().value.toLowerCase();
      if (["class", "interface", "trait", "enum"].includes(after)) {
        return this.parseClassDecl(mods, attrs);
      }
      if (after === "function") {
        return this.parseFunctionDecl(mods, attrs);
      }
      if (after === "const") return this.parseConstDecl(mods);
      if (this.peek().type === "var" || this.at("?") ||
          TYPE_WORDS.has(after) || this.peek().type === "id") {
        // typed property at top level (rare) / promoted — treat as decl
        const prop = this.tryParseProperty(mods, attrs);
        if (prop) return prop;
      }
      // fall through as expression statement starting with modifier
      // (e.g. static $x = ...; static::foo();)
      if (mods.includes("static") && this.peek().type === "var") {
        const decls: PhpNode[] = [];
        while (this.peek().type === "var") {
          const v = this.next();
          const children = [node("var", v.line, v.col, [],
            { name: v.value })];
          children[0].name = v.value;
          if (this.eat("=")) children.push(this.parseExpr());
          decls.push(node("static-var", v.line, v.col, children));
          if (!this.eat(",")) break;
        }
        this.eat(";");
        return node("block", t.line, t.col, decls);
      }
      if (mods.length && !this.at("::")) {
        // unknown modifier context: rewind not possible; continue expr
      }
    }
    switch (kw) {
      case "namespace": {
        this.next();
        const name = this.parseQualifiedName();
        this.namespace = name;
        if (this.at("{")) {
          const body = this.parseBlock();
          return node("namespace", t.line, t.col, body, { name });
        }
        this.eat(";");
        return node("namespace", t.line, t.col, [], { name });
      }
      case "use": {
        // use Foo\Bar; use function foo; use const X; (closure use is
        // handled in closure parsing, trait use in class parsing)
        this.next();
        this.eat("function"); this.eat("const");
        const names: string[] = [];
        while (this.peek().type !== "eof" && !this.at(";")) {
          const name = this.parseQualifiedName();
          if (name) names.push(name);
          if (this.eat("{")) {
            while (!this.at("}") && this.peek().type !== "eof") {
              this.eat("function"); this.eat("const");
              const inner = this.parseQualifiedName();
              if (inner) names.push(`${name}\\${inner}`);
              if (this.at("as")) { this.next(); this.next(); }
              if (!this.eat(",")) break;
            }
            this.expect("}");
          }
          if (this.at("as")) { this.next(); this.next(); }
          if (!this.eat(",")) break;
        }
        this.eat(";");
        this.imports.push(...names);
        return node("use", t.line, t.col, [], { names });
      }
      case "class": case "interface": case "trait": case "enum":
        return this.parseClassDecl([], attrs);
      case "function":
        return this.parseFunctionDecl([], attrs);
      case "const":
        return this.parseConstDecl([]);
      case "if": {
        this.next();
        this.expect("(");
        const cond = this.parseExpr();
        this.expect(")");
        const body = this.parseBlock();
        const children = [cond, node("block", t.line, t.col, body)];
        while (this.at("elseif")) {
          this.next();
          this.expect("(");
          const c = this.parseExpr();
          this.expect(")");
          children.push(node("elseif", t.line, t.col,
            [c, node("block", t.line, t.col, this.parseBlock())]));
        }
        if (this.at("else")) {
          this.next();
          children.push(node("else", t.line, t.col, this.parseBlock()));
        }
        return node("if", t.line, t.col, children);
      }
      case "while": {
        this.next();
        this.expect("(");
        const cond = this.parseExpr();
        this.expect(")");
        return node("while", t.line, t.col,
          [cond, node("block", t.line, t.col, this.parseBlock())]);
      }
      case "do": {
        this.next();
        const body = this.parseBlock();
        let cond = node("const", t.line, t.col);
        if (this.eat("while")) {
          this.expect("(");
          cond = this.parseExpr();
          this.expect(")");
        }
        this.eat(";");
        return node("while", t.line, t.col,
          [cond, node("block", t.line, t.col, body)]);
      }
      case "for": {
        this.next();
        this.expect("(");
        const parts: PhpNode[] = [];
        for (let s = 0; s < 3; s++) {
          while (!this.at(";") && !this.at(")") &&
              this.peek().type !== "eof") {
            parts.push(this.parseExpr());
            if (!this.eat(",")) break;
          }
          if (s < 2) this.eat(";");
        }
        this.expect(")");
        parts.push(node("block", t.line, t.col, this.parseBlock()));
        return node("for", t.line, t.col, parts);
      }
      case "foreach": {
        this.next();
        this.expect("(");
        const iterable = this.parseExpr();
        this.eat("as");
        const targets: PhpNode[] = [];
        targets.push(this.parseExpr());
        if (this.eat("=>")) targets.push(this.parseExpr());
        this.expect(")");
        const body = this.parseBlock();
        return node("foreach", t.line, t.col,
          [iterable, ...targets, node("block", t.line, t.col, body)]);
      }
      case "switch": {
        this.next();
        this.expect("(");
        const subj = this.parseExpr();
        this.expect(")");
        const children = [subj];
        if (this.eat("{") || this.eat(":")) {
          while (!this.at("}") && this.peek().type !== "eof" &&
              !this.at("endswitch")) {
            if (this.at("case")) {
              this.next();
              children.push(this.parseExpr());
              this.eat(":"); this.eat(";");
            } else if (this.at("default")) {
              this.next(); this.eat(":"); this.eat(";");
            } else {
              const s = this.parseStatement();
              if (s) children.push(s);
            }
          }
          this.eat("}"); this.eat("endswitch"); this.eat(";");
        }
        return node("switch", t.line, t.col, children);
      }
      case "try": {
        this.next();
        const children = [node("block", t.line, t.col, this.parseBlock())];
        while (this.at("catch")) {
          this.next();
          this.expect("(");
          // catch (A|B $e) / catch (A)
          while (!this.at(")") && this.peek().type !== "eof") this.next();
          this.expect(")");
          children.push(node("catch", t.line, t.col, this.parseBlock()));
        }
        if (this.at("finally")) {
          this.next();
          children.push(node("finally", t.line, t.col, this.parseBlock()));
        }
        return node("try", t.line, t.col, children);
      }
      case "return": case "throw": {
        this.next();
        const children: PhpNode[] = [];
        if (!this.at(";") && !this.at("}")) children.push(this.parseExpr());
        this.eat(";");
        return node(kw, t.line, t.col, children);
      }
      case "echo": {
        this.next();
        const children = [this.parseExpr()];
        while (this.eat(",")) children.push(this.parseExpr());
        this.eat(";");
        return node("echo", t.line, t.col, children);
      }
      case "global": {
        this.next();
        const children: PhpNode[] = [];
        while (this.peek().type === "var") {
          const v = this.next();
          const vn = node("var", v.line, v.col); vn.name = v.value;
          children.push(vn);
          if (!this.eat(",")) break;
        }
        this.eat(";");
        return node("global", t.line, t.col, children);
      }
      case "unset": {
        this.next();
        this.expect("(");
        const children: PhpNode[] = [];
        while (!this.at(")") && this.peek().type !== "eof") {
          children.push(this.parseExpr());
          if (!this.eat(",")) break;
        }
        this.expect(")"); this.eat(";");
        return node("unset", t.line, t.col, children);
      }
      case "declare": {
        this.next();
        if (this.at("(")) this.skipBalanced("(", ")");
        if (this.at("{")) return node("block", t.line, t.col, this.parseBlock());
        this.eat(";");
        return node("declare", t.line, t.col);
      }
      case "goto": {
        this.next(); this.next(); this.eat(";");
        return node("goto", t.line, t.col);
      }
      case "break": case "continue": {
        this.next();
        if (this.peek().type === "num") this.next();
        this.eat(";");
        return node(kw, t.line, t.col);
      }
      default: {
        // label:
        if (t.type === "id" && this.peek(1).value === ":" &&
            this.peek(1).type === "sym") {
          this.next(); this.next();
          return node("label", t.line, t.col, [], { name: t.value });
        }
        const expr = this.parseExpr();
        this.eat(";");
        return node("expr", t.line, t.col, [expr]);
      }
    }
  }

  private skipBalanced(open: string, close: string): void {
    if (!this.eat(open)) return;
    let depth = 1;
    while (this.peek().type !== "eof" && depth > 0) {
      const v = this.next().value;
      if (v === open) depth++;
      if (v === close) depth--;
    }
  }

  private parseQualifiedName(): string {
    let name = "";
    if (this.at("\\")) { this.next(); name = "\\"; }
    while (this.peek().type === "id") {
      name += this.next().value;
      if (this.at("\\")) { this.next(); name += "\\"; continue; }
      break;
    }
    return name;
  }

  private parseConstDecl(mods: string[]): PhpNode {
    const t = this.peek();
    this.next(); // const
    const children: PhpNode[] = [];
    while (this.peek().type !== "eof") {
      const nameTok = this.next();
      const decl = node("const-decl", nameTok.line, nameTok.col, [],
        { modifiers: mods });
      decl.name = nameTok.value;
      if (this.eat("=")) decl.children.push(this.parseExpr());
      children.push(decl);
      this.declarations++;
      if (!this.eat(",")) break;
    }
    this.eat(";");
    return node("const", t.line, t.col, children);
  }

  /** Skip a type declaration if present; returns type text. */
  private tryParseType(): string {
    const save = this.pos;
    let text = "";
    if (this.eat("?")) text += "?";
    let parts = 0;
    while (true) {
      const t = this.peek();
      if (t.type === "id" || t.value === "\\") {
        const name = this.parseQualifiedName();
        if (!name) break;
        text += name; parts++;
      } else break;
      if (this.at("|") || this.at("&")) {
        // union/intersection — but & could be reference before $var
        const after = this.peek(1);
        if (after.type === "var") break;
        text += this.next().value;
        continue;
      }
      break;
    }
    if (!parts) { this.pos = save; return ""; }
    return text;
  }

  private parseParams(): { params: PhpNode[]; promoted: PhpNode[] } {
    const params: PhpNode[] = [];
    const promoted: PhpNode[] = [];
    this.expect("(");
    while (!this.at(")") && this.peek().type !== "eof") {
      const start = this.peek();
      const attrs = this.parseAttributes();
      const mods: string[] = [];
      while (MODIFIERS.has(this.peek().value.toLowerCase()) &&
          this.peek().type === "id") {
        mods.push(this.next().value.toLowerCase());
      }
      const type = this.tryParseType();
      this.eat("&");
      this.eat("...");
      const v = this.peek();
      if (v.type === "var") {
        this.next();
        const param = node("param", v.line, v.col, [],
          { type, modifiers: mods, attributes: attrs });
        param.name = v.value;
        if (this.eat("=")) param.children.push(this.parseExpr());
        params.push(param);
        if (mods.length) promoted.push(param);
      } else {
        // recovery: skip to , or )
        this.diagnostics.push({ line: start.line, col: start.col,
          message: "unrecognized parameter (parser recovery)" });
        while (!this.at(",") && !this.at(")") &&
            this.peek().type !== "eof") this.next();
      }
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return { params, promoted };
  }

  private parseFunctionDecl(mods: string[], attrs: string[]): PhpNode {
    const t = this.peek();
    this.next(); // function
    this.eat("&");
    const nameTok = this.peek();
    let name = "";
    if (nameTok.type === "id") { name = this.next().value; }
    const { params } = this.parseParams();
    // closure use (...)
    const useVars: string[] = [];
    if (this.at("use")) {
      this.next();
      this.expect("(");
      while (!this.at(")") && this.peek().type !== "eof") {
        const v = this.next();
        if (v.type === "var") useVars.push(v.value);
      }
      this.expect(")");
    }
    let returnType = "";
    if (this.eat(":")) returnType = this.tryParseType();
    let body: PhpNode[] = [];
    if (this.at("{")) body = this.parseBlock();
    else this.eat(";");
    this.declarations++;
    const fn = node("function", t.line, t.col,
      [...params, node("block", t.line, t.col, body)],
      { modifiers: mods, attributes: attrs, returnType, useVars });
    fn.name = name;
    return fn;
  }

  private tryParseProperty(mods: string[], attrs: string[]): PhpNode | null {
    const save = this.pos;
    const t = this.peek();
    const type = this.tryParseType();
    if (this.peek().type !== "var") { this.pos = save; return null; }
    const children: PhpNode[] = [];
    while (this.peek().type === "var") {
      const v = this.next();
      const prop = node("property", v.line, v.col, [],
        { type, modifiers: mods, attributes: attrs });
      prop.name = v.value;
      if (this.eat("=")) prop.children.push(this.parseExpr());
      children.push(prop);
      this.declarations++;
      if (!this.eat(",")) break;
    }
    this.eat(";");
    return node("properties", t.line, t.col, children);
  }

  private parseClassDecl(mods: string[], attrs: string[]): PhpNode {
    const t = this.peek();
    const kindWord = this.next().value.toLowerCase(); // class/interface/trait/enum
    let name = "";
    if (this.peek().type === "id" &&
        !["extends", "implements"].includes(this.peek().value.toLowerCase())) {
      name = this.next().value;
    }
    // enum backed type: enum Suit: string
    if (kindWord === "enum" && this.eat(":")) this.tryParseType();
    // anonymous class constructor args
    const ctorArgs: PhpNode[] = [];
    if (this.at("(")) {
      ctorArgs.push(...this.parseArgList());
    }
    let extendsName = "";
    const implementsNames: string[] = [];
    while (this.at("extends") || this.at("implements")) {
      const kw = this.next().value.toLowerCase();
      const n = this.parseQualifiedName();
      if (kw === "extends") extendsName = n;
      else if (n) implementsNames.push(n);
      while (this.eat(",")) {
        const extra = this.parseQualifiedName();
        if (extra) implementsNames.push(extra);
      }
    }
    const members: PhpNode[] = [];
    if (this.eat("{")) {
      while (!this.at("}") && this.peek().type !== "eof") {
        const before = this.pos;
        try {
          const m = this.parseMember();
          if (m) members.push(m);
        } catch { this.recover(); }
        if (this.pos === before) this.pos++;
      }
      this.expect("}");
    }
    this.declarations++;
    const cls = node("class", t.line, t.col, [...ctorArgs, ...members],
      { classKind: kindWord, modifiers: mods, attributes: attrs,
        extends: extendsName, implements: implementsNames });
    cls.name = name;
    return cls;
  }

  private parseMember(): PhpNode | null {
    const t = this.peek();
    if (this.at(";")) { this.next(); return null; }
    const attrs = this.parseAttributes();
    // trait use inside class: use TraitA, TraitB { ... }
    if (this.at("use")) {
      this.next();
      const names: string[] = [];
      while (this.peek().type !== "eof" && !this.at(";") && !this.at("{")) {
        const n = this.parseQualifiedName();
        if (n) names.push(n);
        if (!this.eat(",")) break;
      }
      if (this.at("{")) this.skipBalanced("{", "}");
      else this.eat(";");
      return node("trait-use", t.line, t.col, [], { names });
    }
    if (this.at("case")) { // enum case
      this.next();
      const nameTok = this.next();
      const c = node("enum-case", t.line, t.col);
      c.name = nameTok.value;
      if (this.eat("=")) c.children.push(this.parseExpr());
      this.eat(";");
      return c;
    }
    const mods: string[] = [];
    while (MODIFIERS.has(this.peek().value.toLowerCase()) &&
        this.peek().type === "id") {
      mods.push(this.next().value.toLowerCase());
    }
    if (this.at("function")) return this.parseFunctionDecl(mods, attrs);
    if (this.at("const")) return this.parseConstDecl(mods);
    const prop = this.tryParseProperty(mods, attrs);
    if (prop) return prop;
    // unknown member: recover
    this.diagnostics.push({ line: t.line, col: t.col,
      message: "unrecognized class member (parser recovery)" });
    this.recover();
    return null;
  }

  private parseArgList(): PhpNode[] {
    const args: PhpNode[] = [];
    this.expect("(");
    while (!this.at(")") && this.peek().type !== "eof") {
      const start = this.peek();
      // named argument: name: expr (but not ternary / ::)
      if (start.type === "id" && this.peek(1).value === ":" &&
          this.peek(1).type === "sym") {
        const nameTok = this.next();
        this.next(); // :
        const value = this.parseExpr();
        const arg = node("named-arg", nameTok.line, nameTok.col, [value]);
        arg.name = nameTok.value;
        args.push(arg);
      } else if (this.at("...")) {
        this.next();
        args.push(node("spread", start.line, start.col,
          [this.parseExpr()]));
      } else {
        args.push(this.parseExpr());
      }
      if (!this.eat(",")) break;
    }
    this.expect(")");
    return args;
  }

  /* -------- expressions (Pratt) -------- */
  parseExpr(minPrec = 0): PhpNode {
    let left = this.parseUnary();
    while (true) {
      const t = this.peek();
      const op = t.type === "id" ? t.value.toLowerCase() : t.value;
      // assignment (right associative, low precedence)
      if (["=", "+=", "-=", "*=", "/=", ".=", "%=", "&=", "|=", "^=",
          "<<=", ">>=", "**=", "??="].includes(op) && minPrec <= 1) {
        this.next();
        const value = this.parseExpr(1);
        const assign = node("assign", t.line, t.col, [left, value],
          { op });
        left = assign;
        continue;
      }
      if (op === "?" && minPrec <= 2) {
        this.next();
        let thenNode: PhpNode;
        if (this.at(":")) thenNode = left; // short ternary ?:
        else thenNode = this.parseExpr();
        this.expect(":");
        const elseNode = this.parseExpr(2);
        left = node("ternary", t.line, t.col, [left, thenNode, elseNode]);
        continue;
      }
      const prec = this.binaryPrec(op);
      if (prec === 0 || prec < minPrec) break;
      this.next();
      const right = this.parseExpr(prec + 1);
      left = node("binary", t.line, t.col, [left, right], { op });
    }
    return left;
  }

  private binaryPrec(op: string): number {
    switch (op) {
      case "or": return 2;
      case "xor": return 3;
      case "and": return 4;
      case "||": return 5;
      case "&&": return 6;
      case "|": return 7;
      case "^": return 8;
      case "&": return 9;
      case "==": case "!=": case "<>": case "===": case "!==":
      case "<=>": return 10;
      case "<": case ">": case "<=": case ">=":
      case "instanceof": return 11;
      case "<<": case ">>": return 12;
      case ".": case "+": case "-": return 13;
      case "*": case "/": case "%": return 14;
      case "??": return 5;
      case "**": return 15;
      default: return 0;
    }
  }

  private parseUnary(): PhpNode {
    const t = this.peek();
    const kw = t.type === "id" ? t.value.toLowerCase() : "";
    if (["!", "-", "+", "~", "@", "++", "--"].includes(t.value) &&
        t.type === "sym") {
      this.next();
      return node("unary", t.line, t.col, [this.parseUnary()],
        { op: t.value });
    }
    // cast (int)$x
    if (t.value === "(" && this.peek(1).type === "id" &&
        TYPE_WORDS.has(this.peek(1).value.toLowerCase()) &&
        this.peek(2).value === ")") {
      this.next();
      const typeTok = this.next();
      this.next(); // )
      return node("cast", t.line, t.col, [this.parseUnary()],
        { type: typeTok.value.toLowerCase() });
    }
    if (kw === "new") {
      this.next();
      if (this.at("class")) {
        return this.parseClassDecl([], []);
      }
      // new Foo(...), new $cls, new static, new namespace\Foo
      let target: PhpNode;
      if (this.peek().type === "var") {
        const v = this.next();
        target = node("var", v.line, v.col); target.name = v.value;
        target = this.parsePostfix(target);
      } else {
        const name = this.parseQualifiedName();
        target = node("name", t.line, t.col); target.name = name;
      }
      const args = this.at("(") ? this.parseArgList() : [];
      const created = node("new", t.line, t.col, [target, ...args]);
      return this.parsePostfix(created);
    }
    if (kw === "clone") {
      this.next();
      return node("clone", t.line, t.col, [this.parseUnary()]);
    }
    if (["include", "include_once", "require", "require_once",
        "print", "throw", "yield", "eval", "exit", "die", "isset",
        "empty", "list", "array", "unset"].includes(kw)) {
      this.next();
      const children: PhpNode[] = [];
      if (this.at("(")) {
        // isset($a,$b) / list(...) / array(...) / eval(...)
        if (kw === "array" || kw === "list") {
          children.push(...this.parseArrayItems());
          const arr = node("array", t.line, t.col, children);
          return this.parsePostfix(arr);
        }
        children.push(...this.parseArgList());
      } else if (!this.at(";") && !this.at(")") && !this.at(",") &&
          !this.at("]") && !this.at("}")) {
        children.push(this.parseExpr(3));
      }
      const construct = node("construct", t.line, t.col, children,
        { name: kw });
      construct.name = kw;
      return this.parsePostfix(construct);
    }
    if (kw === "fn" || kw === "static" &&
        this.peek(1).value.toLowerCase() === "fn") {
      if (kw === "static") this.next();
      const fnTok = this.next(); // fn
      this.eat("&");
      const { params } = this.parseParams();
      let returnType = "";
      if (this.eat(":")) returnType = this.tryParseType();
      this.expect("=>");
      const bodyExpr = this.parseExpr();
      const fn = node("arrow", fnTok.line, fnTok.col,
        [...params, node("return", fnTok.line, fnTok.col, [bodyExpr])],
        { returnType });
      return this.parsePostfix(fn);
    }
    if (kw === "function" || kw === "static" &&
        this.peek(1).value.toLowerCase() === "function") {
      const mods = kw === "static" ? ["static"] : [];
      if (kw === "static") this.next();
      const fn = this.parseFunctionDecl(mods, []);
      fn.kind = "closure";
      return this.parsePostfix(fn);
    }
    if (kw === "match") {
      this.next();
      this.expect("(");
      const subj = this.parseExpr();
      this.expect(")");
      const children = [subj];
      if (this.eat("{")) {
        while (!this.at("}") && this.peek().type !== "eof") {
          if (this.at("default")) { this.next(); }
          else {
            children.push(this.parseExpr());
            while (this.eat(",")) {
              if (this.at("=>")) break;
              children.push(this.parseExpr());
            }
          }
          this.expect("=>");
          children.push(this.parseExpr());
          this.eat(",");
        }
        this.expect("}");
      }
      return this.parsePostfix(node("match", t.line, t.col, children));
    }
    return this.parsePostfix(this.parsePrimary());
  }

  private parseArrayItems(): PhpNode[] {
    // assumes current token is "(" for array(...) or "[" handled by caller
    const items: PhpNode[] = [];
    const close = this.at("[") ? "]" : ")";
    this.next();
    while (!this.at(close) && this.peek().type !== "eof") {
      const start = this.peek();
      if (this.at("...")) {
        this.next();
        items.push(node("spread", start.line, start.col,
          [this.parseExpr()]));
      } else if (this.at("&")) {
        this.next();
        items.push(this.parseExpr());
      } else {
        const first = this.parseExpr();
        if (this.eat("=>")) {
          const value = this.at("&") ? (this.next(), this.parseExpr())
            : this.parseExpr();
          items.push(node("pair", start.line, start.col, [first, value]));
        } else items.push(first);
      }
      if (!this.eat(",")) break;
    }
    this.expect(close);
    return items;
  }

  private parsePrimary(): PhpNode {
    const t = this.peek();
    if (t.type === "num") {
      this.next();
      const n = node("const", t.line, t.col, [],
        { constType: "num" });
      n.value = t.value;
      return n;
    }
    if (t.type === "str") {
      this.next();
      const n = node("const", t.line, t.col, [],
        { constType: "str", vars: t.vars ?? [] });
      n.value = t.value;
      return n;
    }
    if (t.type === "var") {
      this.next();
      const n = node("var", t.line, t.col);
      n.name = t.value;
      return n;
    }
    if (t.value === "$" && t.type === "sym") {
      // ${expr} variable variable
      this.next();
      if (this.eat("{")) {
        const inner = this.parseExpr();
        this.expect("}");
        return node("varvar", t.line, t.col, [inner]);
      }
      const inner = this.parsePrimary();
      return node("varvar", t.line, t.col, [inner]);
    }
    if (t.value === "[") {
      return node("array", t.line, t.col, this.parseArrayItems());
    }
    if (t.value === "(") {
      this.next();
      const inner = this.parseExpr();
      this.expect(")");
      return inner;
    }
    if (t.type === "id" || t.value === "\\") {
      const name = this.parseQualifiedName();
      const n = node("name", t.line, t.col);
      n.name = name;
      return n;
    }
    // recovery: consume one token as unknown
    this.diagnostics.push({ line: t.line, col: t.col,
      message: `unexpected ${t.value || t.type} (parser recovery)` });
    this.next();
    return node("unknown", t.line, t.col);
  }

  private parsePostfix(expr: PhpNode): PhpNode {
    let left = expr;
    while (true) {
      const t = this.peek();
      if (t.value === "(" && t.type === "sym") {
        const args = this.parseArgList();
        left = node("call", t.line, t.col, [left, ...args]);
        continue;
      }
      if (t.value === "[" && t.type === "sym") {
        this.next();
        const index = this.at("]") ? node("const", t.line, t.col)
          : this.parseExpr();
        this.expect("]");
        left = node("index", t.line, t.col, [left, index]);
        continue;
      }
      if ((t.value === "->" || t.value === "?->") && t.type === "sym") {
        this.next();
        const memberTok = this.peek();
        let member = "";
        const memberChildren: PhpNode[] = [];
        if (memberTok.type === "id" || memberTok.type === "var") {
          member = this.next().value;
        } else if (memberTok.value === "{") {
          this.next();
          memberChildren.push(this.parseExpr());
          this.expect("}");
          member = "{dynamic}";
        }
        const access = node("member", t.line, t.col,
          [left, ...memberChildren],
          { nullsafe: t.value === "?->" });
        access.name = member;
        left = access;
        continue;
      }
      if (t.value === "::" && t.type === "sym") {
        this.next();
        const memberTok = this.peek();
        let member = "";
        if (memberTok.type === "id" || memberTok.type === "var") {
          member = this.next().value;
        } else if (memberTok.value === "{") {
          this.next();
          this.parseExpr();
          this.expect("}");
          member = "{dynamic}";
        }
        const access = node("static-member", t.line, t.col, [left]);
        access.name = member;
        left = access;
        continue;
      }
      if ((t.value === "++" || t.value === "--") && t.type === "sym") {
        this.next();
        left = node("unary", t.line, t.col, [left],
          { op: "post" + t.value });
        continue;
      }
      break;
    }
    return left;
  }
}

export function detectPhpFrameworks(filename: string, text: string): string[] {
  const found = new Set<string>();
  const name = filename.replace(/\\/g, "/").toLowerCase();
  if (/Illuminate\\|Route::|DB::|Storage::|Blade|artisan|laravel/i.test(text) ||
      /(^|\/)routes\/(web|api)\.php$/.test(name) ||
      name.endsWith(".blade.php")) found.add("Laravel");
  if (/Symfony\\|Doctrine\\|#\[Route|security\.yaml|framework\.yaml/i.test(text) ||
      /(^|\/)config\/packages\//.test(name) ||
      name.endsWith(".twig")) found.add("Symfony");
  if (/add_action|add_filter|add_shortcode|wp_enqueue|wp_redirect|wp_handle_upload|register_rest_route|\$wpdb|Plugin Name:|Theme Name:|current_user_can|wp_verify_nonce/i.test(text) ||
      /(^|\/)wp-content\//.test(name) || name.endsWith("wp-config.php")) {
    found.add("WordPress");
  }
  return [...found];
}

export function parsePhp(code: string, filename = "input.php"): PhpUnit {
  const { tokens, diagnostics } = lexPhp(code);
  const parser = new PhpParser(tokens, diagnostics);
  const program = parser.parseProgram();
  return {
    filename,
    program,
    diagnostics: parser.diagnostics,
    declarations: parser.declarations,
    imports: parser.imports,
    namespace: parser.namespace,
    frameworks: detectPhpFrameworks(filename, code),
  };
}

export function walkPhp(n: PhpNode, visit: (n: PhpNode) => void): void {
  visit(n);
  for (const c of n.children) walkPhp(c, visit);
}

/* ============================ rule registry ============================ */
export type PhpClassification =
  "confirmed" | "potential" | "informational" | "manual-review";

export interface PhpRuleMeta {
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

type PhpRuleRow = [string, string, Severity, string, string, string, string, string, string];
function phpRule(row: PhpRuleRow): PhpRuleMeta {
  const [id, category, severity, cwe, owasp, en, bn, fixEn, fixBn] = row;
  return {
    id, category, severity, cwe, owasp,
    name: phpLs(bn, en),
    description: phpLs(
      `${bn} — AST/taint প্রমাণসহ চিহ্নিত; নিশ্চিত বনাম সম্ভাব্য আলাদা করে দেখানো হয়।`,
      `${en} — flagged with AST/taint evidence; confirmed vs potential is distinguished.`),
    remediation: phpLs(fixBn, fixEn),
    falsePositives:
      "Safe patterns named in the rule tests (PDO/mysqli prepared " +
      "statements with binding, htmlspecialchars/esc_html/esc_url in " +
      "context, escapeshellarg, unserialize allowed_classes=false, " +
      "Laravel auth middleware + $fillable, Blade {{ }}, Symfony " +
      "access_control, WordPress $wpdb->prepare + nonce + capability " +
      "checks, validated uploads) are not flagged; context in " +
      "unscanned files can still matter.",
    evidenceRequirement:
      "AST call/assignment/config node with tainted, constant or " +
      "configuration evidence at the reported line (secrets redacted, " +
      "taint source->sink path recorded where applicable).",
    references: `${cwe} · ${owasp}`,
    version: PHP_RULE_VERSION,
  };
}

const PHP_RULE_ROWS: PhpRuleRow[] = [
  // upgraded existing SRC IDs (stable)
  ["SRC-001", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "Hardcoded credential/secret", "Hardcoded credential/secret",
    "Load secrets from environment/secret manager; rotate the exposed value.",
    "Secret environment/secret manager থেকে নিন; ফাঁস হওয়া মান rotate করুন।"],
  ["SRC-002", "hardcoded-secret", "CRITICAL", "CWE-798", A07,
    "Private/cloud key material in code", "Code-এ private/cloud key",
    "Remove and rotate the key immediately; never commit key material.",
    "Key এখনই সরিয়ে rotate করুন; key material কখনো commit করবেন না।"],
  ["SRC-010", "sql-injection", "HIGH", "CWE-89", A03,
    "SQL injection via string construction", "String বানিয়ে SQL injection",
    "Use prepared statements (PDO/mysqli prepare + bind); never concatenate input into SQL.",
    "Prepared statement (PDO/mysqli prepare + bind) ব্যবহার করুন; input SQL-এ জোড়া দেবেন না।"],
  ["SRC-011", "command-injection", "HIGH", "CWE-78", A03,
    "OS command execution with input", "Input সহ OS command চালানো",
    "Avoid the shell; if unavoidable use escapeshellarg and an allowlist of commands/arguments.",
    "Shell এড়ান; বাধ্য হলে escapeshellarg ও command/argument allowlist ব্যবহার করুন।"],
  ["SRC-012", "code-injection", "CRITICAL", "CWE-95", A03,
    "eval/assert of untrusted input", "অবিশ্বস্ত input eval/assert",
    "Remove eval/assert(string); parse data with json_decode and explicit logic.",
    "Eval/assert(string) বাদ দিন; json_decode ও স্পষ্ট logic দিয়ে data পড়ুন।"],
  ["SRC-013", "weak-crypto", "MEDIUM", "CWE-327", A02,
    "Weak hash algorithm (MD5/SHA-1)", "দুর্বল hash algorithm (MD5/SHA-1)",
    "Use hash('sha256') for integrity and password_hash() for passwords.",
    "Integrity-তে hash('sha256'), password-এ password_hash() ব্যবহার করুন।"],
  ["SRC-014", "unsafe-deserialization", "HIGH", "CWE-502", A08,
    "unserialize() of untrusted input", "অবিশ্বস্ত input unserialize()",
    "Use json_decode; if unserialize is unavoidable pass allowed_classes=false and sign the data.",
    "Json_decode ব্যবহার করুন; বাধ্য হলে allowed_classes=false দিন ও data sign করুন।"],
  ["SRC-015", "xss", "HIGH", "CWE-79", A03,
    "Unescaped echo of user input (XSS)", "Escape ছাড়া user input echo (XSS)",
    "Escape with htmlspecialchars($v, ENT_QUOTES, 'UTF-8') for HTML context.",
    "HTML context-এ htmlspecialchars($v, ENT_QUOTES, 'UTF-8') দিয়ে escape করুন।"],
  ["SRC-016", "file-upload", "HIGH", "CWE-434", A04,
    "File upload without validation", "Validation ছাড়া file upload",
    "Validate extension/MIME/size, generate a random name, store outside webroot.",
    "Extension/MIME/size যাচাই করুন, random নাম দিন, webroot-এর বাইরে রাখুন।"],
  ["SRC-017", "path-traversal", "HIGH", "CWE-22", A01,
    "File inclusion/path from user input (LFI/traversal)",
    "User input থেকে file inclusion/পথ (LFI/traversal)",
    "Allowlist file names; basename + realpath containment check inside the allowed directory.",
    "ফাইলের নাম allowlist করুন; basename + realpath দিয়ে অনুমোদিত folder-এর ভিতরে যাচাই করুন।"],
  ["SRC-018", "ssrf", "HIGH", "CWE-918", A10,
    "SSRF: server request to user-controlled URL",
    "SSRF: user-নিয়ন্ত্রিত URL-এ server request",
    "Allowlist hosts/schemes, block private IPs, limit redirects and timeouts.",
    "Host/scheme allowlist করুন, private IP block করুন, redirect ও timeout সীমিত রাখুন।"],
  ["SRC-034", "tls-verification", "MEDIUM", "CWE-295", A02,
    "TLS verification disabled (CURLOPT_SSL_VERIFYPEER/verify_peer)",
    "TLS যাচাই বন্ধ (CURLOPT_SSL_VERIFYPEER/verify_peer)",
    "Keep peer/host verification on; pass a proper CA bundle for internal services.",
    "Peer/host যাচাই চালু রাখুন; internal service-এ সঠিক CA bundle দিন।"],
  // PHP language + web appsec
  ["PHP-101", "ldap-injection", "HIGH", "CWE-90", A03,
    "LDAP injection", "LDAP injection",
    "Escape with ldap_escape($v, '', LDAP_ESCAPE_FILTER) before building filters.",
    "Filter বানানোর আগে ldap_escape($v, '', LDAP_ESCAPE_FILTER) দিয়ে escape করুন।"],
  ["PHP-102", "xpath-injection", "HIGH", "CWE-643", A03,
    "XPath injection", "XPath injection",
    "Use XPath variables / DOMXPath::registerPhpFunctions-free parameterized queries instead of formatting input.",
    "Input format না করে XPath variable ব্যবহার করুন।"],
  ["PHP-103", "template-injection", "HIGH", "CWE-1336", A03,
    "Server-side template injection (template from input)",
    "Server-side template injection (input থেকে template)",
    "Render fixed templates with data bindings; never compile user input as a template.",
    "Data binding সহ নির্দিষ্ট template render করুন; user input template হিসেবে compile করবেন না।"],
  ["PHP-104", "header-injection", "MEDIUM", "CWE-113", A03,
    "Header/CRLF injection via header()", "header() দিয়ে header/CRLF injection",
    "Validate/allowlist header values; strip CR/LF from user data.",
    "Header মান যাচাই/allowlist করুন; user data থেকে CR/LF সরান।"],
  ["PHP-105", "open-redirect", "MEDIUM", "CWE-601", A01,
    "Open redirect to user-controlled URL", "User-নিয়ন্ত্রিত URL-এ open redirect",
    "Allowlist redirect destinations (relative paths / known hosts).",
    "Redirect গন্তব্য allowlist করুন (relative path / জানা host)।"],
  ["PHP-106", "weak-auth", "MEDIUM", "CWE-352", A01,
    "State-changing handler without visible CSRF token check — potential",
    "দৃশ্যমান CSRF token check ছাড়া state-changing handler — সম্ভাব্য",
    "Verify a per-session CSRF token (hash_equals) or framework CSRF protection on state-changing requests.",
    "State-changing request-এ per-session CSRF token (hash_equals) বা framework CSRF সুরক্ষা যাচাই করুন।"],
  ["PHP-107", "weak-config", "MEDIUM", "CWE-614", A05,
    "Insecure session cookie configuration", "অনিরাপদ session cookie configuration",
    "Set session.cookie_httponly=1, cookie_secure=1 (HTTPS), cookie_samesite=Lax.",
    "Session.cookie_httponly=1, cookie_secure=1 (HTTPS), cookie_samesite=Lax রাখুন।"],
  ["PHP-108", "weak-auth", "HIGH", "CWE-916", A07,
    "Weak password hashing / plaintext password comparison",
    "দুর্বল password hashing / plaintext password তুলনা",
    "Hash with password_hash(PASSWORD_DEFAULT), verify with password_verify().",
    "Password_hash(PASSWORD_DEFAULT) দিয়ে hash করুন, password_verify() দিয়ে যাচাই করুন।"],
  ["PHP-109", "weak-auth", "HIGH", "CWE-347", A07,
    "Weak JWT validation (verify off / alg none / weak secret)",
    "দুর্বল JWT যাচাই (verify বন্ধ / alg none / দুর্বল secret)",
    "Verify signature with a strong key and an algorithms allowlist; never accept alg=none.",
    "শক্তিশালী key ও algorithms allowlist দিয়ে signature যাচাই করুন; alg=none কখনো নয়।"],
  ["PHP-110", "weak-auth", "HIGH", "CWE-697", A07,
    "Loose == comparison of hash/password/token (type juggling)",
    "Hash/password/token-এর loose == তুলনা (type juggling)",
    "Compare with hash_equals() or ===; loose == enables magic-hash bypasses.",
    "Hash_equals() বা === দিয়ে তুলনা করুন; loose ==-তে magic-hash bypass হয়।"],
  ["PHP-111", "weak-crypto", "MEDIUM", "CWE-338", A02,
    "rand()/mt_rand() used for a security value",
    "Security মানে rand()/mt_rand() ব্যবহার",
    "Use random_bytes()/random_int() for tokens, OTPs and passwords.",
    "Token/OTP/password-এ random_bytes()/random_int() ব্যবহার করুন।"],
  ["PHP-112", "weak-crypto", "HIGH", "CWE-321", A02,
    "Hardcoded cryptographic key/IV", "Hardcoded cryptographic key/IV",
    "Load keys from env/KMS; generate a random IV/nonce per message.",
    "Key env/KMS থেকে নিন; প্রতি message-এ random IV/nonce বানান।"],
  ["PHP-113", "weak-crypto", "HIGH", "CWE-327", A02,
    "Weak cipher (DES/ECB/mcrypt)", "দুর্বল cipher (DES/ECB/mcrypt)",
    "Use AES-256-GCM or sodium_crypto_secretbox with random nonces; mcrypt is removed/unsafe.",
    "Random nonce সহ AES-256-GCM বা sodium_crypto_secretbox ব্যবহার করুন; mcrypt অনিরাপদ।"],
  ["PHP-114", "weak-config", "MEDIUM", "CWE-614", A05,
    "Insecure cookie (setcookie without secure/httponly/samesite)",
    "অনিরাপদ cookie (secure/httponly/samesite ছাড়া setcookie)",
    "Pass ['secure'=>true,'httponly'=>true,'samesite'=>'Lax'] options to setcookie().",
    "Setcookie()-তে ['secure'=>true,'httponly'=>true,'samesite'=>'Lax'] option দিন।"],
  ["PHP-115", "info-exposure", "MEDIUM", "CWE-200", A05,
    "phpinfo()/debug output exposed", "phpinfo()/debug output উন্মুক্ত",
    "Remove phpinfo()/var_dump debug output from production code.",
    "Production code থেকে phpinfo()/var_dump debug output সরান।"],
  ["PHP-116", "code-injection", "HIGH", "CWE-470", A08,
    "extract()/parse_str() on user input (variable overwrite)",
    "User input-এ extract()/parse_str() (variable overwrite)",
    "Read named keys explicitly; never extract request data into scope.",
    "নির্দিষ্ট key স্পষ্টভাবে পড়ুন; request data scope-এ extract করবেন না।"],
  ["PHP-117", "code-injection", "HIGH", "CWE-470", A08,
    "Variable variables ($$) from user input", "User input থেকে variable variable ($$)",
    "Use an allowlisted map/array lookup instead of $$ variable variables.",
    "$$-এর বদলে allowlisted map/array lookup ব্যবহার করুন।"],
  ["PHP-118", "code-injection", "HIGH", "CWE-95", A03,
    "Legacy code execution (create_function / preg_replace /e / assert string)",
    "Legacy code execution (create_function / preg_replace /e / assert string)",
    "Replace with closures and preg_replace_callback; assert() must never take strings.",
    "Closure ও preg_replace_callback ব্যবহার করুন; assert()-এ string কখনো নয়।"],
  ["PHP-119", "weak-config", "MEDIUM", "CWE-732", A05,
    "World-writable permissions / insecure temp file",
    "World-writable permission / অনিরাপদ temp ফাইল",
    "Use least-privilege modes (0600/0700) and tempnam() in a private directory.",
    "সর্বনিম্ন ক্ষমতার mode (0600/0700) ও private folder-এ tempnam() ব্যবহার করুন।"],
  ["PHP-120", "path-traversal", "HIGH", "CWE-22", A01,
    "Unsafe archive extraction (ZipArchive/Phar extractTo)",
    "Unsafe archive extraction (ZipArchive/Phar extractTo)",
    "Validate every entry path stays inside the destination before extracting (zip-slip).",
    "Extract-এর আগে প্রতিটা entry পথ গন্তব্যের ভিতরে যাচাই করুন (zip-slip)।"],
  ["PHP-121", "path-traversal", "HIGH", "CWE-22", A01,
    "Unsafe file download from user-controlled path",
    "User-নিয়ন্ত্রিত পথ থেকে unsafe file download",
    "Map download IDs to allowlisted files; never readfile() a user-supplied path.",
    "Download ID allowlisted ফাইলে map করুন; user-দেওয়া পথ readfile() করবেন না।"],
  ["PHP-122", "weak-config", "MEDIUM", "CWE-319", A02,
    "Cleartext HTTP communication", "Cleartext HTTP যোগাযোগ",
    "Use https:// for external communication and API endpoints.",
    "বাইরের যোগাযোগ ও API endpoint-এ https:// ব্যবহার করুন।"],
  ["PHP-123", "info-exposure", "MEDIUM", "CWE-209", A05,
    "Error display enabled / exception leaked to client",
    "Error display চালু / client-এর কাছে exception ফাঁস",
    "Set display_errors=Off in production; log details server-side only.",
    "Production-এ display_errors=Off রাখুন; বিবরণ শুধু server-side log করুন।"],
  ["PHP-124", "info-exposure", "MEDIUM", "CWE-532", A09,
    "Sensitive data in logs/output", "Log/output-এ sensitive data",
    "Never log passwords/tokens/PII; redact before logging.",
    "Password/token/PII কখনো log করবেন না; log-এর আগে redact করুন।"],
  ["PHP-125", "weak-auth", "MEDIUM", "CWE-384", A07,
    "Session not regenerated after login — potential",
    "Login-এর পর session regenerate হয়নি — সম্ভাব্য",
    "Call session_regenerate_id(true) after authentication/privilege change.",
    "Authentication/ক্ষমতা বদলের পর session_regenerate_id(true) ডাকুন।"],
  ["PHP-126", "unsafe-deserialization", "MEDIUM", "CWE-502", A08,
    "unserialize() without allowed_classes restriction — potential",
    "Allowed_classes সীমা ছাড়া unserialize() — সম্ভাব্য",
    "Pass ['allowed_classes' => false] or an explicit class allowlist; prefer json_decode.",
    "['allowed_classes' => false] বা নির্দিষ্ট class allowlist দিন; json_decode ভালো।"],
  ["PHP-127", "path-traversal", "CRITICAL", "CWE-98", A03,
    "Remote file inclusion / allow_url_include enabled",
    "Remote file inclusion / allow_url_include চালু",
    "Never include remote/user URLs; keep allow_url_include=Off.",
    "Remote/user URL কখনো include করবেন না; allow_url_include=Off রাখুন।"],
  ["PHP-128", "weak-config", "MEDIUM", "CWE-732", A05,
    "World-writable file/directory creation (0777)",
    "World-writable ফাইল/folder তৈরি (0777)",
    "Create files/directories with least-privilege modes (0600/0700, umask).",
    "সর্বনিম্ন ক্ষমতার mode-এ (0600/0700, umask) ফাইল/folder বানান।"],
  ["PHP-129", "xxe", "HIGH", "CWE-611", A05,
    "XXE: XML parser with external entities enabled",
    "XXE: external entity চালু XML parser",
    "Disable external entities (libxml_disable_entity_loader on old PHP; LIBXML_NONET, no LIBXML_NOENT/DTDLOAD).",
    "External entity বন্ধ করুন (LIBXML_NONET; LIBXML_NOENT/DTDLOAD নয়)।"],
  ["PHP-130", "weak-config", "HIGH", "CWE-942", A05,
    "Insecure CORS (wildcard origin with credentials)",
    "অনিরাপদ CORS (credentials সহ wildcard origin)",
    "Allowlist exact origins; never Access-Control-Allow-Origin: * with credentials.",
    "নির্দিষ্ট origin allowlist করুন; credentials সহ Access-Control-Allow-Origin: * কখনো নয়।"],
  // Laravel
  ["LV-201", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Laravel sensitive route without auth middleware — potential",
    "Auth middleware ছাড়া Laravel sensitive route — সম্ভাব্য",
    "Add ->middleware('auth') (and authorization) to sensitive routes.",
    "Sensitive route-এ ->middleware('auth') (ও authorization) যোগ করুন।"],
  ["LV-202", "weak-auth", "HIGH", "CWE-915", A04,
    "Laravel mass assignment (guarded=[] / request->all() into model)",
    "Laravel mass assignment (guarded=[] / model-এ request->all())",
    "Define $fillable and pass $request->validated() only.",
    "$fillable ঠিক করুন, শুধু $request->validated() পাঠান।"],
  ["LV-203", "sql-injection", "HIGH", "CWE-89", A03,
    "Laravel raw SQL with formatted input (DB::raw/whereRaw)",
    "Formatted input সহ Laravel raw SQL (DB::raw/whereRaw)",
    "Use query bindings (whereRaw('... ?', [$v])) or Eloquent parameter binding.",
    "Query binding (whereRaw('... ?', [$v])) বা Eloquent binding ব্যবহার করুন।"],
  ["LV-204", "xss", "HIGH", "CWE-79", A03,
    "Blade unescaped output {!! !!} of data", "Blade-এ escape ছাড়া {!! !!} output",
    "Use {{ }} escaping; {!! !!} only for trusted, sanitized HTML.",
    "{{ }} escaping ব্যবহার করুন; {!! !!} শুধু বিশ্বস্ত sanitized HTML-এ।"],
  ["LV-205", "weak-auth", "MEDIUM", "CWE-352", A01,
    "Laravel CSRF protection exempted", "Laravel CSRF সুরক্ষা exempt",
    "Remove routes from VerifyCsrfToken $except unless they are token APIs.",
    "Token API না হলে VerifyCsrfToken $except থেকে route সরান।"],
  ["LV-206", "file-upload", "HIGH", "CWE-434", A04,
    "Laravel upload stored without validation", "Validation ছাড়া Laravel upload সংরক্ষণ",
    "Validate with 'file|mimes:...|max:...' rules; store on a private disk.",
    "'file|mimes:...|max:...' rule দিয়ে যাচাই করুন; private disk-এ রাখুন।"],
  ["LV-207", "weak-config", "HIGH", "CWE-489", A05,
    "Laravel APP_DEBUG enabled", "Laravel APP_DEBUG চালু",
    "Set APP_DEBUG=false in production .env.",
    "Production .env-এ APP_DEBUG=false রাখুন।"],
  ["LV-208", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "Laravel APP_KEY / secret exposed in supplied config",
    "সরবরাহ করা config-এ Laravel APP_KEY/secret উন্মুক্ত",
    "Keep .env out of version control; rotate APP_KEY if exposed (php artisan key:generate).",
    ".env version control-এর বাইরে রাখুন; ফাঁস হলে APP_KEY rotate করুন।"],
  ["LV-209", "weak-config", "MEDIUM", "CWE-614", A05,
    "Laravel session/cookie not secure", "Laravel session/cookie secure নয়",
    "Set session secure/http_only/same_site correctly behind HTTPS.",
    "HTTPS-এর পেছনে session secure/http_only/same_site ঠিক রাখুন।"],
  ["LV-210", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Laravel controller action without visible Gate/Policy check — potential",
    "দৃশ্যমান Gate/Policy check ছাড়া Laravel controller action — সম্ভাব্য",
    "Add $this->authorize()/Gate checks or policy middleware to sensitive actions.",
    "Sensitive action-এ $this->authorize()/Gate check বা policy middleware যোগ করুন।"],
  ["LV-211", "info-exposure", "MEDIUM", "CWE-359", A04,
    "Sensitive file stored on Laravel public disk — potential",
    "Laravel public disk-এ sensitive ফাইল — সম্ভাব্য",
    "Store sensitive files on a private disk and serve via authorized controllers.",
    "Sensitive ফাইল private disk-এ রাখুন, authorized controller দিয়ে serve করুন।"],
  ["LV-212", "open-redirect", "MEDIUM", "CWE-601", A01,
    "Laravel redirect to user-controlled URL", "User-নিয়ন্ত্রিত URL-এ Laravel redirect",
    "Redirect to named routes/relative paths; allowlist external destinations.",
    "Named route/relative path-এ redirect করুন; বাইরের গন্তব্য allowlist করুন।"],
  // Symfony
  ["SF-213", "weak-config", "HIGH", "CWE-862", A01,
    "Symfony access_control allows public access to sensitive path",
    "Symfony access_control sensitive পথে public access দেয়",
    "Require ROLE_USER/ROLE_ADMIN in access_control for sensitive paths.",
    "Sensitive পথে access_control-এ ROLE_USER/ROLE_ADMIN বাধ্যতামূলক করুন।"],
  ["SF-214", "weak-auth", "MEDIUM", "CWE-862", A01,
    "Symfony sensitive route without IsGranted/voter — potential",
    "IsGranted/voter ছাড়া Symfony sensitive route — সম্ভাব্য",
    "Add #[IsGranted('ROLE_ADMIN')] or a voter check to sensitive actions.",
    "Sensitive action-এ #[IsGranted('ROLE_ADMIN')] বা voter check যোগ করুন।"],
  ["SF-215", "sql-injection", "HIGH", "CWE-89", A03,
    "Doctrine DQL/raw SQL with formatted input",
    "Formatted input সহ Doctrine DQL/raw SQL",
    "Bind parameters (setParameter) in DQL/native SQL; never concatenate input.",
    "DQL/native SQL-এ parameter bind করুন (setParameter); input জোড়া দেবেন না।"],
  ["SF-216", "xss", "HIGH", "CWE-79", A03,
    "Twig raw output / autoescape disabled", "Twig raw output / autoescape বন্ধ",
    "Keep Twig autoescaping on; |raw only for trusted sanitized HTML.",
    "Twig autoescaping চালু রাখুন; |raw শুধু বিশ্বস্ত sanitized HTML-এ।"],
  ["SF-217", "weak-auth", "MEDIUM", "CWE-352", A01,
    "Symfony form CSRF protection disabled", "Symfony form CSRF সুরক্ষা বন্ধ",
    "Keep csrf_protection enabled on state-changing forms.",
    "State-changing form-এ csrf_protection চালু রাখুন।"],
  ["SF-218", "file-upload", "HIGH", "CWE-434", A04,
    "Symfony upload moved without validation", "Validation ছাড়া Symfony upload সরানো",
    "Validate with File/Image constraints and guessExtension; store outside webroot.",
    "File/Image constraint ও guessExtension দিয়ে যাচাই করুন; webroot-এর বাইরে রাখুন।"],
  ["SF-219", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "Symfony APP_SECRET / session secret exposed in supplied config",
    "সরবরাহ করা config-এ Symfony APP_SECRET/session secret উন্মুক্ত",
    "Keep .env.local out of version control; rotate APP_SECRET if exposed.",
    ".env.local version control-এর বাইরে রাখুন; ফাঁস হলে APP_SECRET rotate করুন।"],
  ["SF-220", "unsafe-deserialization", "HIGH", "CWE-502", A08,
    "Symfony serializer/deserialization of untrusted data",
    "অবিশ্বস্ত data Symfony serializer/deserialization",
    "Deserialize into typed DTOs with validation; never unserialize untrusted payloads.",
    "Validation সহ typed DTO-তে deserialize করুন; অবিশ্বস্ত payload unserialize করবেন না।"],
  // WordPress
  ["WP-221", "sql-injection", "HIGH", "CWE-89", A03,
    "WordPress $wpdb query without prepare()", "Prepare() ছাড়া WordPress $wpdb query",
    "Use $wpdb->prepare() with %s/%d placeholders for every value.",
    "প্রতিটা মানের জন্য %s/%d placeholder সহ $wpdb->prepare() ব্যবহার করুন।"],
  ["WP-222", "weak-auth", "HIGH", "CWE-352", A01,
    "WordPress handler without nonce verification",
    "Nonce যাচাই ছাড়া WordPress handler",
    "Verify check_admin_referer()/wp_verify_nonce() in state-changing handlers.",
    "State-changing handler-এ check_admin_referer()/wp_verify_nonce() যাচাই করুন।"],
  ["WP-223", "weak-auth", "HIGH", "CWE-862", A01,
    "WordPress handler without capability check",
    "Capability check ছাড়া WordPress handler",
    "Check current_user_can() with the least capability required.",
    "সর্বনিম্ন প্রয়োজনীয় capability দিয়ে current_user_can() যাচাই করুন।"],
  ["WP-224", "weak-auth", "HIGH", "CWE-862", A01,
    "WordPress wp_ajax_nopriv_ handler exposes action to guests",
    "WordPress wp_ajax_nopriv_ handler guest-দের action খুলে দেয়",
    "Remove nopriv_ for sensitive actions; require authentication + nonce + capability.",
    "Sensitive action-এ nopriv_ সরান; authentication + nonce + capability বাধ্যতামূলক করুন।"],
  ["WP-225", "weak-auth", "HIGH", "CWE-862", A01,
    "WordPress REST route permission_callback __return_true",
    "WordPress REST route permission_callback __return_true",
    "Use a permission_callback that checks current_user_can() for sensitive routes.",
    "Sensitive route-এ current_user_can() যাচাই করা permission_callback ব্যবহার করুন।"],
  ["WP-226", "xss", "HIGH", "CWE-79", A03,
    "WordPress shortcode attribute output without escaping",
    "Escape ছাড়া WordPress shortcode attribute output",
    "Escape shortcode attributes with esc_html/esc_attr/esc_url by context.",
    "Context অনুযায়ী esc_html/esc_attr/esc_url দিয়ে shortcode attribute escape করুন।"],
  ["WP-227", "xss", "HIGH", "CWE-79", A03,
    "WordPress template output without escaping",
    "Escape ছাড়া WordPress template output",
    "Escape with esc_html()/esc_attr()/esc_url()/wp_kses_post() by context.",
    "Context অনুযায়ী esc_html()/esc_attr()/esc_url()/wp_kses_post() দিয়ে escape করুন।"],
  ["WP-228", "file-upload", "HIGH", "CWE-434", A04,
    "WordPress upload handling without type validation",
    "Type validation ছাড়া WordPress upload handling",
    "Validate with wp_check_filetype_and_ext()/allowed mimes, nonce and capability checks.",
    "Wp_check_filetype_and_ext()/allowed mime, nonce ও capability দিয়ে যাচাই করুন।"],
  ["WP-229", "hardcoded-secret", "HIGH", "CWE-798", A07,
    "WordPress credentials/salts hardcoded in supplied config",
    "সরবরাহ করা config-এ WordPress credential/salt hardcoded",
    "Keep wp-config.php out of version control; rotate salts/passwords if exposed.",
    "Wp-config.php version control-এর বাইরে রাখুন; ফাঁস হলে salt/password rotate করুন।"],
  ["WP-230", "weak-auth", "HIGH", "CWE-862", A01,
    "WordPress option/metadata updated from user input without checks",
    "Check ছাড়া user input থেকে WordPress option/metadata update",
    "Fix option keys, sanitize values, and require nonce + capability checks.",
    "Option key নির্দিষ্ট রাখুন, মান sanitize করুন, nonce + capability বাধ্যতামূলক করুন।"],
  ["WP-231", "open-redirect", "MEDIUM", "CWE-601", A01,
    "WordPress wp_redirect() to user-controlled URL",
    "User-নিয়ন্ত্রিত URL-এ WordPress wp_redirect()",
    "Use wp_safe_redirect() with allowlisted/local destinations.",
    "Allowlisted/local গন্তব্য সহ wp_safe_redirect() ব্যবহার করুন।"],
  ["WP-232", "xss", "MEDIUM", "CWE-79", A03,
    "WordPress escaping used in wrong context (esc_html for URL/attribute)",
    "ভুল context-এ WordPress escaping (URL/attribute-এ esc_html)",
    "Use esc_url() for href/src, esc_attr() for attributes, esc_html() for text.",
    "Href/src-এ esc_url(), attribute-এ esc_attr(), text-এ esc_html() ব্যবহার করুন।"],
  // Composer dependencies
  ["PHP-301", "dependency", "MEDIUM", "CWE-1104", A06,
    "Unpinned Composer dependency (* constraint)",
    "Unpinned Composer dependency (* constraint)",
    "Pin versions with caret constraints and commit composer.lock.",
    "Caret constraint দিয়ে version pin করুন, composer.lock commit করুন।"],
  ["PHP-302", "dependency", "LOW", "CWE-1104", A06,
    "Open-ended/dev Composer constraint (dev-main, >= without bound)",
    "Open-ended/dev Composer constraint (dev-main, সীমা ছাড়া >=)",
    "Depend on stable tagged releases with bounded constraints.",
    "সীমিত constraint সহ stable tagged release ব্যবহার করুন।"],
  ["PHP-303", "dependency", "HIGH", "CWE-1104", A06,
    "Known-vulnerable Composer dependency (imported intel)",
    "পরিচিত দুর্বল Composer dependency (imported intel)",
    "Upgrade to a fixed version named in the advisory.",
    "Advisory-তে বলা fixed version-এ upgrade করুন।"],
  ["PHP-304", "dependency", "MEDIUM", "CWE-829", A08,
    "Risky Composer source (VCS/http repository)",
    "ঝুঁকিপূর্ণ Composer source (VCS/http repository)",
    "Depend on Packagist releases over HTTPS; avoid unpinned VCS/http repositories.",
    "HTTPS-এ Packagist release ব্যবহার করুন; unpinned VCS/http repository এড়ান।"],
  ["PHP-305", "dependency", "LOW", "CWE-1104", A06,
    "Composer lockfile inconsistency (composer.json vs composer.lock)",
    "Composer lockfile অসঙ্গতি (composer.json বনাম composer.lock)",
    "Run composer update (yourself, outside scanning) and commit the refreshed lockfile.",
    "নিজে composer update চালিয়ে (scan-এর বাইরে) নতুন lockfile commit করুন।"],
  ["PHP-306", "dependency", "LOW", "CWE-1104", A06,
    "Deprecated Composer dependency / missing license metadata (imported intel)",
    "Deprecated Composer dependency / license metadata নেই (imported intel)",
    "Replace deprecated packages; record license metadata for compliance review.",
    "Deprecated package বদলান; compliance review-এর জন্য license metadata রাখুন।"],
];

export const PHP_RULES: PhpRuleMeta[] = PHP_RULE_ROWS.map(phpRule);
export const PHP_RULE_MAP = new Map(PHP_RULES.map((r) => [r.id, r]));

export interface PhpIntelEntry {
  name: string; affected: string; id: string; severity?: Severity;
  source?: string; dataset?: string; updatedAt?: string;
  deprecated?: boolean;
}
export interface PhpCustomRule {
  id: string;
  /** Declarative only — matched against AST call names. No code runs. */
  sinkMethod?: string;
  stringContains?: string;
  severity?: Severity;
  message?: string;
}
export interface PhpOptions {
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: PhpCustomRule[];
  intelEntries?: PhpIntelEntry[];
  datasetFreshness?: string;
  shouldCancel?: () => boolean;
  maxFiles?: number;
  suppressions?: { key: string; justification: string }[];
  /** exclude vendor/ by default in project scans (documented) */
  includeVendor?: boolean;
}

/* ============================ analysis helpers ============================ */
const SECRET_NAME =
  /(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|credential|app_key|app_secret|db_pass)/i;
const PLACEHOLDER =
  /^(example|changeme|placeholder|test|dummy|sample|your[-_ ]|xxx+|\*+|null|none|empty|redacted|base64:your|put your)/i;
const SUPERGLOBALS = new Set([
  "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES", "$_SERVER",
  "$_ENV", "$GLOBALS",
]);
const SANITIZERS = new Set([
  "htmlspecialchars", "htmlentities", "esc_html", "esc_attr",
  "esc_url", "esc_textarea", "wp_kses", "wp_kses_post",
  "sanitize_text_field", "sanitize_textarea_field", "sanitize_email",
  "sanitize_key", "sanitize_title", "sanitize_file_name",
  "intval", "floatval", "doubleval", "absint", "escapeshellarg",
  "escapeshellcmd", "basename", "realpath", "filter_var",
  "password_hash", "hash_equals", "ldap_escape", "addslashes",
  "mysqli_real_escape_string", "pg_escape_string", "quote",
  "clean", "e", "encode", "number_format",
]);
interface Binding {
  tainted: boolean; src?: string; confirmed?: boolean;
  constStr?: string; dynamic?: boolean; sanitized?: boolean;
}
type Env = Map<string, Binding>;
interface Summary { paramToReturn: boolean[]; returnsTainted: boolean }
interface TaintInfo { tainted: boolean; src?: string; confirmed?: boolean }
const CLEAN: TaintInfo = { tainted: false };

function chainOf(n: PhpNode | undefined): string {
  if (!n) return "";
  if (n.kind === "name") return n.name ?? "";
  if (n.kind === "var") return n.name ?? "";
  if (n.kind === "member") {
    const base = chainOf(n.children[0]);
    return base ? `${base}->${n.name ?? ""}` : (n.name ?? "");
  }
  if (n.kind === "static-member") {
    const base = chainOf(n.children[0]);
    return base ? `${base}::${n.name ?? ""}` : (n.name ?? "");
  }
  if (n.kind === "call") return chainOf(n.children[0]);
  if (n.kind === "index") return chainOf(n.children[0]);
  if (n.kind === "new") return chainOf(n.children[0]);
  return "";
}
function lastOf(chain: string): string {
  return chain.split(/->|::|\\/).pop() ?? "";
}
function maskEvidence(line: string): string {
  let out = line;
  // never echo secret values (Phase 07 lesson): mask quoted values
  // on secret-looking lines and .env-style KEY=value lines
  if (SECRET_NAME.test(out) || /^[A-Z][A-Z0-9_]*\s*=/.test(out.trim())) {
    out = out.replace(/(['"])[^'"]{4,}\1/g, "$1[redacted]$1");
    out = out.replace(/(=\s*)[^\s;]{8,}/, "$1[redacted]");
  }
  return redact(out).slice(0, 300);
}

class PhpAnalyzer {
  specs: FindingSpec[] = [];
  private seen = new Set<string>();
  private lines: string[];
  private frameworks: Set<string>;
  private unit: PhpUnit;
  private options: PhpOptions;
  private summaries: Map<string, Summary>;
  private text: string;
  constructor(
    unit: PhpUnit,
    options: PhpOptions,
    summaries: Map<string, Summary>,
    text: string,
    projectFrameworks: string[] = [],
  ) {
    this.unit = unit; this.options = options;
    this.summaries = summaries; this.text = text;
    this.lines = text.split(/\r?\n/);
    this.frameworks = new Set([...unit.frameworks, ...projectFrameworks]);
  }
  emit(ruleId: string, line: number, col: number,
    classification: PhpClassification, confidence: number,
    extraEvidence = "", taintSrc?: string, severity?: Severity): void {
    if (this.options.disabledRules?.includes(ruleId)) return;
    if (this.options.enabledOnly?.length &&
        !this.options.enabledOnly.includes(ruleId)) return;
    const meta = PHP_RULE_MAP.get(ruleId);
    if (!meta) return;
    const key = `${ruleId}|${this.unit.filename}|${line}|${col}`;
    if (this.seen.has(key)) return;
    if (this.options.suppressions?.some((s) =>
      s.key === `${ruleId}|${this.unit.filename}|${line}` &&
      s.justification.trim())) return;
    this.seen.add(key);
    const evidence = maskEvidence(
      (this.lines[line - 1] ?? "").trim() + extraEvidence);
    const flow = taintSrc
      ? ` Taint flow: ${taintSrc} -> sink line ${line}.` : "";
    const flowBn = taintSrc
      ? ` Taint flow: ${taintSrc} -> sink লাইন ${line}।` : "";
    this.specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence,
      language: "php", analyzerVersion: PHP_ANALYZER_VERSION,
      referenceValue: this.unit.filename, line, column: col,
      evidence,
      explanation: phpLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}; ${meta.owasp}]${flowBn}`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}; ${meta.owasp}]${flow}`),
      remediation: meta.remediation,
      verification: classification === "confirmed" ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  }
  private emitNode(ruleId: string, n: PhpNode,
    classification: PhpClassification, confidence: number,
    taintSrc?: string, severity?: Severity): void {
    this.emit(ruleId, n.line, n.col, classification, confidence,
      "", taintSrc, severity);
  }

  /* ---------- expression helpers ---------- */
  private constStr(n: PhpNode | undefined, env: Env): string | undefined {
    if (!n) return undefined;
    if (n.kind === "const" && n.extra?.constType === "str") {
      const vars = (n.extra?.vars as string[] | undefined) ?? [];
      return vars.length ? undefined : (n.value ?? "");
    }
    if (n.kind === "var") return env.get(n.name ?? "")?.constStr;
    if (n.kind === "binary" && n.extra?.op === ".") {
      const a = this.constStr(n.children[0], env);
      const b = this.constStr(n.children[1], env);
      if (a !== undefined && b !== undefined) return a + b;
    }
    return undefined;
  }
  private isDynamic(n: PhpNode | undefined, env: Env): boolean {
    if (!n) return false;
    if (n.kind === "const" && n.extra?.constType === "str") {
      return ((n.extra?.vars as string[] | undefined)?.length ?? 0) > 0;
    }
    if (n.kind === "var") {
      const b = env.get(n.name ?? "");
      if (b?.sanitized) return false;
      return b ? !!b.dynamic : true;
    }
    if (n.kind === "binary" && n.extra?.op === ".") {
      if (this.constStr(n, env) !== undefined) return false;
      const parts = [n.children[0], n.children[1]];
      const allSafe = parts.every((part) =>
        this.constStr(part, env) !== undefined ||
        (part.kind === "var" && env.get(part.name ?? "")?.sanitized));
      return !allSafe;
    }
    if (n.kind === "call") {
      const last = lastOf(chainOf(n.children[0])).toLowerCase();
      if (["sprintf", "implode", "join", "str_replace"].includes(last)) {
        return n.children.slice(1).some((a) =>
          this.constStr(a, env) === undefined);
      }
    }
    return false;
  }
  private taint(n: PhpNode | undefined, env: Env): TaintInfo {
    if (!n) return CLEAN;
    switch (n.kind) {
      case "const": {
        const vars = (n.extra?.vars as string[] | undefined) ?? [];
        for (const v of vars) {
          if (SUPERGLOBALS.has("$" + v)) {
            return { tainted: true, confirmed: true,
              src: `$${v} (line ${n.line})` };
          }
          const b = env.get("$" + v);
          if (b?.tainted) return { tainted: true, src: b.src ?? "$" + v,
            confirmed: b.confirmed };
        }
        return CLEAN;
      }
      case "var": {
        if (SUPERGLOBALS.has(n.name ?? "")) {
          return { tainted: true, confirmed: true,
            src: `${n.name} (line ${n.line})` };
        }
        const b = env.get(n.name ?? "");
        return b?.tainted
          ? { tainted: true, src: b.src ?? n.name, confirmed: b.confirmed }
          : CLEAN;
      }
      case "index": {
        const base = n.children[0];
        if (base.kind === "var" && SUPERGLOBALS.has(base.name ?? "")) {
          return { tainted: true, confirmed: true,
            src: `${base.name} (line ${n.line})` };
        }
        const bt = this.taint(base, env);
        if (bt.tainted) return bt;
        return this.taint(n.children[1], env);
      }
      case "member": {
        const chain = chainOf(n);
        if (/\$request->(input|all|query|post|get|file|header|cookie)/i.test(chain) ||
            /->(input|all|query|post|file)$/.test(chain) &&
            /request/i.test(chain)) {
          return { tainted: true, confirmed: true,
            src: `${chain} (line ${n.line})` };
        }
        return this.taint(n.children[0], env);
      }
      case "call": {
        const chain = chainOf(n.children[0]);
        const last = lastOf(chain).toLowerCase();
        if (SANITIZERS.has(last)) return CLEAN;
        if (last === "file_get_contents" &&
            this.constStr(n.children[1], env) === "php://input") {
          return { tainted: true, confirmed: true,
            src: `php://input (line ${n.line})` };
        }
        if (/(^|::|->)(input|all|query|post|file|header|cookie)$/i.test(chain) &&
            /request/i.test(chain)) {
          return { tainted: true, confirmed: true,
            src: `${chain}() (line ${n.line})` };
        }
        const summary = this.summaries.get(last);
        if (summary) {
          if (summary.returnsTainted) {
            return { tainted: true, confirmed: true,
              src: `${last}() returns source data` };
          }
          const args = n.children.slice(1);
          for (let i = 0; i < args.length; i++) {
            if (summary.paramToReturn[i]) {
              const argNode = args[i].kind === "named-arg"
                ? args[i].children[0] : args[i];
              const t = this.taint(argNode, env);
              if (t.tainted) return t;
            }
          }
          return CLEAN;
        }
        const baseTaint = (n.children[0].kind === "member" ||
            n.children[0].kind === "static-member")
          ? this.taint(n.children[0].children[0], env) : CLEAN;
        if (baseTaint.tainted) return baseTaint;
        for (const a of n.children.slice(1)) {
          const t = this.taint(
            a.kind === "named-arg" ? a.children[0] : a, env);
          if (t.tainted) return t;
        }
        return CLEAN;
      }
      case "cast": {
        const type = String(n.extra?.type ?? "");
        if (["int", "float", "bool"].includes(type)) return CLEAN;
        return this.taint(n.children[0], env);
      }
      case "binary": {
        const op = String(n.extra?.op ?? "");
        if (["==", "===", "!=", "!==", "<", ">", "<=", ">=",
            "&&", "||", "and", "or", "instanceof"].includes(op)) {
          return CLEAN;
        }
        const a = this.taint(n.children[0], env);
        return a.tainted ? a : this.taint(n.children[1], env);
      }
      case "closure": case "arrow": case "function": case "class":
        return CLEAN;
      default: {
        for (const c of n.children) {
          const t = this.taint(c, env);
          if (t.tainted) return t;
        }
        return CLEAN;
      }
    }
  }
  private args(n: PhpNode): PhpNode[] {
    return n.children.slice(1).map((a) =>
      a.kind === "named-arg" ? a.children[0] : a);
  }
  private isConstTrue(n: PhpNode | undefined): boolean {
    return n?.kind === "name" &&
      (n.name ?? "").toLowerCase() === "true";
  }
  private isConstFalse(n: PhpNode | undefined): boolean {
    return n?.kind === "name" &&
      (n.name ?? "").toLowerCase() === "false";
  }
  private classOf(t: TaintInfo): PhpClassification {
    return t.confirmed ? "confirmed" : "potential";
  }

  analyze(): FindingSpec[] {
    const env: Env = new Map();
    this.execBlock(this.unit.program.children, env);
    this.unitLevelChecks();
    return this.specs;
  }

  private unitLevelChecks(): void {
    const text = this.text;
    // CORS wildcard + credentials across header() calls
    if (/Access-Control-Allow-Origin:\s*\*/i.test(text) &&
        /Access-Control-Allow-Credentials:\s*true/i.test(text)) {
      const line = this.lines.findIndex((l) =>
        /Access-Control-Allow-Credentials/i.test(l)) + 1;
      this.emit("PHP-130", Math.max(1, line), 1, "confirmed", 85);
    }
    // CSRF: state-changing POST handler without token evidence
    const stateChanging =
      /(INSERT INTO|UPDATE\s+\w+\s+SET|DELETE FROM|->delete\(|->update\(|file_put_contents|unlink\()/i
        .test(text);
    const postHandler = /\$_POST|\$request->(post|input|all)|Request::post/i
      .test(text);
    const csrfEvidence =
      /(csrf|_token|wp_verify_nonce|check_admin_referer|hash_equals)/i
        .test(text);
    if (stateChanging && postHandler && !csrfEvidence &&
        !this.frameworks.has("WordPress") &&
        !this.frameworks.has("Laravel")) {
      const line = this.lines.findIndex((l) =>
        /\$_POST|request->(post|input|all)/i.test(l)) + 1;
      this.emit("PHP-106", Math.max(1, line), 1, "potential", 55);
    }
    if (this.frameworks.has("Laravel")) {
      if (/\$except\s*=\s*\[\s*['"]/.test(text)) {
        const line = this.lines.findIndex((l) => /\$except/.test(l)) + 1;
        this.emit("LV-205", Math.max(1, line), 1, "potential", 70);
      }
      if (/['"](secure|http_only)['"]\s*=>\s*false/.test(text) &&
          /session|cookie/i.test(this.unit.filename + text.slice(0, 500))) {
        const line = this.lines.findIndex((l) =>
          /['"](secure|http_only)['"]\s*=>\s*false/.test(l)) + 1;
        this.emit("LV-209", Math.max(1, line), 1, "confirmed", 80);
      }
    }
    // session fixation: auth session set without regenerate
    if (/\$_SESSION\[['"](user|auth|uid|user_id|logged)/i.test(text) &&
        !/session_regenerate_id/.test(text)) {
      const line = this.lines.findIndex((l) =>
        /\$_SESSION\[['"](user|auth|uid|user_id|logged)/i.test(l)) + 1;
      this.emit("PHP-125", Math.max(1, line), 1, "potential", 55);
    }
  }

  private bindTarget(target: PhpNode, value: PhpNode, env: Env): void {
    const t = this.taint(value, env);
    const sanitized =
      (value.kind === "call" &&
        SANITIZERS.has(lastOf(chainOf(value.children[0])).toLowerCase())) ||
      (value.kind === "cast" &&
        ["int", "float", "bool"].includes(String(value.extra?.type ?? "")));
    const binding: Binding = {
      tainted: t.tainted, src: t.src, confirmed: t.confirmed,
      constStr: this.constStr(value, env),
      dynamic: sanitized ? false : this.isDynamic(value, env),
      sanitized,
    };
    if (target.kind === "var" && target.name &&
        !SUPERGLOBALS.has(target.name)) {
      env.set(target.name, binding);
    } else if (target.kind === "array") {
      for (const item of target.children) {
        const inner = item.kind === "pair" ? item.children[1] : item;
        this.bindTarget(inner, value, env);
      }
    } else if (target.kind === "index" &&
        target.children[0].kind === "var") {
      const name = target.children[0].name ?? "";
      const cur = env.get(name);
      env.set(name, {
        tainted: (cur?.tainted ?? false) || binding.tainted,
        src: cur?.src ?? binding.src,
        confirmed: cur?.confirmed ?? binding.confirmed,
        dynamic: (cur?.dynamic ?? false) || binding.dynamic,
      });
    }
  }

  private execBlock(stmts: PhpNode[], env: Env): void {
    for (const stmt of stmts) this.exec(stmt, env);
  }

  private execFunctionBody(fn: PhpNode, outerEnv: Env): void {
    const env: Env = new Map(outerEnv);
    const params = fn.children.filter((c) => c.kind === "param");
    for (const p of params) {
      if (p.name) {
        env.set(p.name, { tainted: true, confirmed: false,
          src: `parameter ${p.name} (line ${p.line})` });
      }
      for (const d of p.children) this.checkExpr(d, env);
    }
    const useVars = (fn.extra?.useVars as string[] | undefined) ?? [];
    for (const u of useVars) {
      const b = outerEnv.get(u);
      if (b) env.set(u, b);
    }
    const body = fn.children.find((c) => c.kind === "block");
    if (body) this.execBlock(body.children, env);
    // Laravel controller authorization absence (potential)
    if (this.frameworks.has("Laravel") && fn.name &&
        /^(destroy|update|store|delete|edit)$/i.test(fn.name)) {
      const bodyText = this.lines.slice(fn.line - 1, fn.line + 40).join("\n");
      if (!/(authorize|Gate::|->can\(|policy)/i.test(bodyText) &&
          /\$request|Request/.test(bodyText)) {
        this.emitNode("LV-210", fn, "potential", 50);
      }
    }
    // Symfony route without IsGranted (potential)
    const attrs = (fn.extra?.attributes as string[] | undefined) ?? [];
    if (this.frameworks.has("Symfony") &&
        attrs.some((a) => /Route\s*\(/.test(a) &&
          /(admin|delete|edit|settings)/i.test(a)) &&
        !attrs.some((a) => /IsGranted|Security/.test(a))) {
      this.emitNode("SF-214", fn, "potential", 50);
    }
  }

  private exec(stmt: PhpNode, env: Env): void {
    switch (stmt.kind) {
      case "block": case "namespace":
        this.execBlock(stmt.children, env);
        return;
      case "function": case "closure": case "arrow":
        this.execFunctionBody(stmt, env);
        return;
      case "class": {
        const extendsName = String(stmt.extra?.extends ?? "");
        for (const member of stmt.children) {
          if (member.kind === "function") {
            this.execFunctionBody(member, env);
          } else if (member.kind === "properties") {
            for (const prop of member.children) {
              for (const v of prop.children) this.checkExpr(v, env);
              const value = prop.children[0];
              // Laravel mass assignment: protected $guarded = [];
              if (this.frameworks.has("Laravel") &&
                  prop.name === "$guarded" && value?.kind === "array" &&
                  value.children.length === 0) {
                this.emitNode("LV-202", prop, "confirmed", 85);
              }
              if (prop.name && SECRET_NAME.test(prop.name) && value) {
                const cs = this.constStr(value, env);
                if (cs && cs.length >= 6 && !PLACEHOLDER.test(cs)) {
                  this.emitNode("SRC-001", prop, "confirmed", 85);
                }
              }
            }
          } else if (member.kind === "const") {
            this.exec(member, env);
          }
        }
        void extendsName;
        return;
      }
      case "const": {
        for (const decl of stmt.children) {
          const value = decl.children[0];
          if (!value) continue;
          this.checkExpr(value, env);
          const cs = this.constStr(value, env);
          const name = decl.name ?? "";
          if (cs && cs.length >= 6 && !PLACEHOLDER.test(cs) &&
              SECRET_NAME.test(name)) {
            if (this.frameworks.has("WordPress") &&
                /DB_PASSWORD|_KEY|_SALT/.test(name)) {
              this.emitNode("WP-229", decl, "confirmed", 85);
            } else {
              this.emitNode("SRC-001", decl, "confirmed", 85);
            }
          }
        }
        return;
      }
      case "echo": {
        for (const child of stmt.children) {
          this.checkExpr(child, env);
          const t = this.taint(child, env);
          if (t.tainted) {
            if (this.frameworks.has("WordPress")) {
              this.emitNode("WP-227", stmt, this.classOf(t), 80, t.src);
            } else {
              this.emitNode("SRC-015", stmt, this.classOf(t), 80, t.src);
            }
          }
          // wrong-context WP escaping: esc_html inside href
          if (this.frameworks.has("WordPress")) {
            const lineText = this.lines[stmt.line - 1] ?? "";
            if (/href\s*=/.test(lineText) && /esc_html\s*\(/.test(lineText)) {
              this.emitNode("WP-232", stmt, "potential", 65);
            }
          }
        }
        return;
      }
      case "foreach": {
        const iterable = stmt.children[0];
        this.checkExpr(iterable, env);
        const t = this.taint(iterable, env);
        const body = stmt.children[stmt.children.length - 1];
        for (const target of stmt.children.slice(1, -1)) {
          if (target.kind === "var" && target.name) {
            env.set(target.name, { tainted: t.tainted, src: t.src,
              confirmed: t.confirmed, dynamic: t.tainted });
          }
        }
        if (body?.kind === "block") this.execBlock(body.children, env);
        return;
      }
      case "if": case "while": case "for": case "switch": case "try": {
        for (const child of stmt.children) {
          if (child.kind === "block" || child.kind === "elseif" ||
              child.kind === "else" || child.kind === "catch" ||
              child.kind === "finally") {
            this.execBlock(child.children, env);
          } else this.checkExpr(child, env);
        }
        return;
      }
      case "return": case "throw": case "expr": {
        for (const child of stmt.children) this.checkExpr(child, env);
        return;
      }
      case "global": case "static-var": {
        for (const child of stmt.children) this.checkExpr(child, env);
        return;
      }
      default: {
        for (const child of stmt.children) {
          if (child.kind === "block") this.execBlock(child.children, env);
          else this.checkExpr(child, env);
        }
        return;
      }
    }
  }

  /* ---------- expression checking ---------- */
  private checkExpr(n: PhpNode | undefined, env: Env): void {
    if (!n) return;
    switch (n.kind) {
      case "assign": {
        const [target, value] = n.children;
        if (target.kind === "var" &&
            (target.name ?? "").startsWith("$$")) {
          this.checkExpr(target, env);
        }
        this.checkExpr(value, env);
        // hardcoded secret assignment
        const targetName = target.kind === "var" ? (target.name ?? "")
          : target.kind === "index"
            ? this.constStr(target.children[1], env) ?? ""
            : target.kind === "member" ? (target.name ?? "") : "";
        const cs = this.constStr(value, env);
        if (cs && cs.length >= 6 && !PLACEHOLDER.test(cs) &&
            SECRET_NAME.test(targetName)) {
          this.emitNode("SRC-001", n, "confirmed", 85);
        }
        if (cs && /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}/.test(cs)) {
          this.emitNode("SRC-002", n, "confirmed", 95);
        }
        // session fixation handled at unit level; cookie flags below
        this.bindTarget(target, value, env);
        // compound assignment keeps taint
        if (String(n.extra?.op ?? "=") !== "=" &&
            target.kind === "var" && target.name) {
          const t = this.taint(value, env);
          const cur = env.get(target.name);
          env.set(target.name, {
            tainted: (cur?.tainted ?? false) || t.tainted,
            src: cur?.src ?? t.src,
            confirmed: cur?.confirmed ?? t.confirmed,
            dynamic: true,
          });
        }
        return;
      }
      case "closure": case "arrow": case "function":
        this.execFunctionBody(n, env);
        return;
      case "class":
        this.exec(n, env);
        return;
      case "construct": {
        const name = String(n.extra?.name ?? n.name ?? "");
        const arg = n.children[0];
        for (const c of n.children) this.checkExpr(c, env);
        if (!arg) return;
        const t = this.taint(arg, env);
        const cs = this.constStr(arg, env);
        if (["include", "include_once", "require", "require_once"]
            .includes(name)) {
          if (cs && /^https?:\/\//i.test(cs)) {
            this.emitNode("PHP-127", n, "confirmed", 90);
          } else if (t.tainted) {
            this.emitNode("SRC-017", n, this.classOf(t), 85, t.src);
            if (/url|remote/i.test(t.src ?? "")) {
              this.emitNode("PHP-127", n, this.classOf(t), 80, t.src);
            }
          } else if (this.isDynamic(arg, env)) {
            this.emitNode("SRC-017", n, "potential", 60);
          }
        } else if (name === "eval") {
          if (t.tainted || this.isDynamic(arg, env)) {
            this.emitNode("SRC-012", n,
              t.tainted ? this.classOf(t) : "potential", 90, t.src);
          }
        } else if (name === "print") {
          if (t.tainted) {
            this.emitNode(this.frameworks.has("WordPress")
              ? "WP-227" : "SRC-015", n, this.classOf(t), 80, t.src);
          }
        }
        return;
      }
      case "binary": {
        const op = String(n.extra?.op ?? "");
        for (const c of n.children) this.checkExpr(c, env);
        if (op === "==" || op === "!=") {
          const text = this.lines[n.line - 1] ?? "";
          if (/(password|passwd|hash|token|secret)/i.test(text) &&
              !/hash_equals/.test(text)) {
            this.emitNode("PHP-110", n, "potential", 70);
          }
        }
        return;
      }
      case "call":
        this.checkCall(n, env);
        return;
      case "new": {
        for (const c of n.children.slice(1)) this.checkExpr(c, env);
        const className = lastOf(chainOf(n.children[0]));
        if (/^(ZipArchive|Phar|PharData)$/i.test(className)) {
          // extraction checked at extractTo call site
        }
        return;
      }
      case "var": {
        if ((n.name ?? "").startsWith("$$")) {
          const inner = env.get("$" + (n.name ?? "").slice(2));
          if (inner?.tainted) {
            this.emitNode("PHP-117", n,
              inner.confirmed ? "confirmed" : "potential", 80, inner.src);
          }
        }
        return;
      }
      case "varvar": {
        for (const c of n.children) this.checkExpr(c, env);
        const t = this.taint(n.children[0], env);
        if (t.tainted) {
          this.emitNode("PHP-117", n, this.classOf(t), 80, t.src);
        }
        return;
      }
      default: {
        // hardcoded key material in any string constant
        if (n.kind === "const" && n.extra?.constType === "str" &&
            /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}/.test(n.value ?? "")) {
          this.emitNode("SRC-002", n, "confirmed", 95);
        }
        for (const c of n.children) this.checkExpr(c, env);
        return;
      }
    }
  }

  private checkCall(n: PhpNode, env: Env): void {
    const callee = n.children[0];
    const chain = chainOf(callee);
    const last = lastOf(chain).toLowerCase();
    const args = this.args(n);
    // recurse into arguments first (nested calls, closures)
    for (const a of args) this.checkExpr(a, env);
    if (callee.kind === "member" || callee.kind === "static-member") {
      this.checkExpr(callee.children[0], env);
    }
    const argTaint = (i: number): TaintInfo =>
      args[i] ? this.taint(args[i], env) : CLEAN;
    const anyTaint = (): TaintInfo => {
      for (const a of args) {
        const t = this.taint(a, env);
        if (t.tainted) return t;
      }
      return CLEAN;
    };
    const dynamic = (i: number): boolean =>
      args[i] ? this.isDynamic(args[i], env) : false;
    const constArg = (i: number): string | undefined =>
      args[i] ? this.constStr(args[i], env) : undefined;
    const text = this.lines[n.line - 1] ?? "";
    const fileText = this.text;

    /* ----- custom declarative rules ----- */
    for (const custom of this.options.customRules ?? []) {
      if (custom.sinkMethod && last === custom.sinkMethod.toLowerCase()) {
        this.emit(custom.id, n.line, n.col, "potential", 60);
      }
    }

    /* ----- SQL injection ----- */
    const sqlMethods = ["query", "exec", "prepare", "multi_query",
      "real_query", "executequery", "executeupdate"];
    const sqlFunctions = ["mysqli_query", "mysql_query", "pg_query",
      "sqlite_query", "mysqli_prepare"];
    const isWpdb = /\$wpdb->/.test(chain) || chain.includes("wpdb");
    const isLaravelRaw = /^(DB::(raw|select|statement|unprepared)|.*->(whereRaw|selectRaw|orderByRaw|havingRaw|fromRaw))$/i
      .test(chain);
    const isDoctrine = /(createQuery|createNativeQuery|executeQuery|executeStatement)$/i
      .test(last) && this.frameworks.has("Symfony");
    if (isWpdb && ["query", "get_results", "get_row", "get_var",
        "get_col"].includes(last)) {
      const t = argTaint(0);
      if (t.tainted || dynamic(0)) {
        if (!/->prepare\s*\(/.test(text)) {
          this.emitNode("WP-221", n,
            t.tainted ? this.classOf(t) : "potential", 85, t.src);
        }
      }
      return;
    }
    if (isLaravelRaw) {
      const t = anyTaint();
      if (t.tainted || dynamic(0)) {
        // whereRaw('... ?', [$v]) with placeholders is safe
        const cs = constArg(0);
        if (!(cs && cs.includes("?"))) {
          this.emitNode("LV-203", n,
            t.tainted ? this.classOf(t) : "potential", 85, t.src);
        }
      }
      return;
    }
    if (isDoctrine) {
      const t = argTaint(0);
      if (t.tainted || dynamic(0)) {
        this.emitNode("SF-215", n,
          t.tainted ? this.classOf(t) : "potential", 85, t.src);
      }
      return;
    }
    if ((sqlMethods.includes(last) || sqlFunctions.includes(last)) &&
        !/xpath/i.test(chain)) {
      const sqlIndex = sqlFunctions.includes(last) && args.length > 1
        ? 1 : 0;
      const t = argTaint(sqlIndex);
      const cs = constArg(sqlIndex);
      const hasPlaceholder = !!cs && /(\?|:[a-zA-Z_]\w*)/.test(cs);
      if ((t.tainted || dynamic(sqlIndex)) && !hasPlaceholder) {
        this.emitNode("SRC-010", n,
          t.tainted ? this.classOf(t) : "potential", 85, t.src);
      }
      return;
    }

    /* ----- command injection ----- */
    if (["exec", "shell_exec", "system", "passthru", "popen",
        "proc_open", "pcntl_exec"].includes(last) &&
        callee.kind === "name") {
      const t = argTaint(0);
      if (t.tainted || dynamic(0)) {
        this.emitNode("SRC-011", n,
          t.tainted ? this.classOf(t) : "potential", 85, t.src);
      }
      return;
    }
    /* ----- code injection legacy ----- */
    if (last === "create_function") {
      this.emitNode("PHP-118", n, "confirmed", 85);
      return;
    }
    if (last === "assert" && callee.kind === "name") {
      const t = argTaint(0);
      if (args[0]?.kind === "const" || t.tainted) {
        this.emitNode(t.tainted ? "SRC-012" : "PHP-118", n,
          t.tainted ? this.classOf(t) : "potential", 80, t.src);
      }
      return;
    }
    if (last === "preg_replace") {
      const pattern = constArg(0) ?? "";
      if (/\/[a-z]*e[a-z]*$/.test(pattern)) {
        this.emitNode("PHP-118", n, "confirmed", 85);
      }
      return;
    }
    /* ----- deserialization ----- */
    if (last === "unserialize" && callee.kind === "name") {
      const t = argTaint(0);
      const optsText = args[1] ? (this.lines[args[1].line - 1] ?? "") : "";
      const restricted = /allowed_classes/.test(optsText) ||
        /allowed_classes/.test(text);
      if (t.tainted) {
        this.emitNode("SRC-014", n, this.classOf(t), 90, t.src);
      } else if (!restricted) {
        this.emitNode("PHP-126", n, "potential", 60);
      }
      return;
    }
    if (last === "deserialize" && this.frameworks.has("Symfony")) {
      const t = anyTaint();
      if (t.tainted) {
        this.emitNode("SF-220", n, this.classOf(t), 80, t.src);
      }
      return;
    }
    /* ----- upload ----- */
    if (last === "move_uploaded_file") {
      const validated =
        /(pathinfo|mime_content_type|finfo_|getimagesize|wp_check_filetype|in_array\s*\([^)]*extension|allowed)/i
          .test(fileText);
      if (!validated) {
        const t = anyTaint();
        this.emitNode("SRC-016", n, "potential", 75, t.src);
      }
      return;
    }
    /* ----- file / SSRF / download ----- */
    if (["file_get_contents", "fopen", "readfile", "file_put_contents",
        "unlink", "file", "fwrite"].includes(last) &&
        callee.kind === "name") {
      const t = argTaint(0);
      const cs = constArg(0);
      if (cs && /^http:\/\//i.test(cs)) {
        this.emitNode("PHP-122", n, "confirmed", 70);
      }
      if (t.tainted) {
        const isUrl = /url|http/i.test(t.src ?? "") ||
          last === "file_get_contents";
        if (last === "readfile") {
          this.emitNode("PHP-121", n, this.classOf(t), 85, t.src);
        } else if (isUrl && last === "file_get_contents") {
          this.emitNode("SRC-018", n, this.classOf(t), 80, t.src);
        } else {
          this.emitNode("SRC-017", n, this.classOf(t), 85, t.src);
        }
      }
      return;
    }
    if (last === "curl_setopt" || last === "curl_setopt_array") {
      if (/CURLOPT_SSL_VERIFYPEER/.test(text) &&
          /(false|0)\s*\)/.test(text)) {
        this.emitNode("SRC-034", n, "confirmed", 90);
      }
      if (/CURLOPT_SSL_VERIFYHOST/.test(text) && /,\s*0\s*\)/.test(text)) {
        this.emitNode("SRC-034", n, "confirmed", 90);
      }
      if (/CURLOPT_URL/.test(text)) {
        const t = anyTaint();
        if (t.tainted) {
          this.emitNode("SRC-018", n, this.classOf(t), 80, t.src);
        }
      }
      return;
    }
    if (last === "stream_context_create" &&
        /verify_peer['"]?\s*=>\s*false/.test(fileText.slice(
          Math.max(0, fileText.indexOf(text))))) {
      this.emitNode("SRC-034", n, "confirmed", 90);
      return;
    }
    /* ----- header / redirect ----- */
    if (last === "header" && callee.kind === "name") {
      const cs = constArg(0) ?? "";
      const t = argTaint(0);
      if (/^Location:/i.test(cs) || /Location:/i.test(text)) {
        if (t.tainted || dynamic(0)) {
          this.emitNode("PHP-105", n,
            t.tainted ? this.classOf(t) : "potential", 80, t.src);
        }
      } else if (t.tainted) {
        this.emitNode("PHP-104", n, this.classOf(t), 80, t.src);
      }
      if (/Access-Control-Allow-Origin:\s*\*/i.test(cs) &&
          /Access-Control-Allow-Credentials:\s*true/i.test(fileText)) {
        this.emitNode("PHP-130", n, "confirmed", 85);
      }
      return;
    }
    if (last === "wp_redirect" && this.frameworks.has("WordPress")) {
      const t = argTaint(0);
      if (t.tainted || dynamic(0)) {
        this.emitNode("WP-231", n,
          t.tainted ? this.classOf(t) : "potential", 80, t.src);
      }
      return;
    }
    if (last === "redirect" && this.frameworks.has("Laravel")) {
      const t = argTaint(0);
      if (t.tainted) {
        this.emitNode("LV-212", n, this.classOf(t), 80, t.src);
      }
      return;
    }
    /* ----- LDAP / XPath / template / XXE ----- */
    if (["ldap_search", "ldap_list", "ldap_read"].includes(last)) {
      const t = anyTaint();
      if (t.tainted || dynamic(2)) {
        this.emitNode("PHP-101", n,
          t.tainted ? this.classOf(t) : "potential", 80, t.src);
      }
      return;
    }
    if (["query", "evaluate"].includes(last) &&
        /xpath/i.test(chain)) {
      const t = argTaint(0);
      if (t.tainted || dynamic(0)) {
        this.emitNode("PHP-102", n,
          t.tainted ? this.classOf(t) : "potential", 80, t.src);
      }
      return;
    }
    if (["simplexml_load_string", "simplexml_load_file"].includes(last)) {
      if (/LIBXML_NOENT|LIBXML_DTDLOAD/.test(text)) {
        this.emitNode("PHP-129", n, "confirmed", 85);
      } else {
        const t = argTaint(0);
        if (t.tainted) {
          this.emitNode("PHP-129", n, "potential", 60, t.src);
        }
      }
      return;
    }
    if (["render", "display", "fetch"].includes(last) &&
        /(twig|smarty|blade)/i.test(chain + fileText.slice(0, 2000))) {
      const t = argTaint(0);
      if (t.tainted) {
        this.emitNode("PHP-103", n, this.classOf(t), 80, t.src);
      }
      return;
    }
    if (last === "createTemplate" || last === "from_string" ||
        last === "compile") {
      const t = argTaint(0);
      if (t.tainted) {
        this.emitNode("PHP-103", n, this.classOf(t), 85, t.src);
      }
      return;
    }
    /* ----- extract / parse_str / variable overwrite ----- */
    if (["extract", "parse_str", "mb_parse_str"].includes(last) &&
        callee.kind === "name") {
      const t = argTaint(0);
      if (t.tainted) {
        this.emitNode("PHP-116", n, this.classOf(t), 85, t.src);
      }
      return;
    }
    /* ----- crypto / random / password ----- */
    if (["md5", "sha1"].includes(last) && callee.kind === "name") {
      const isPassword = /password|passwd|pwd/i.test(text);
      this.emitNode("SRC-013", n, "confirmed", isPassword ? 90 : 75);
      if (isPassword) this.emitNode("PHP-108", n, "confirmed", 90);
      return;
    }
    if (["rand", "mt_rand", "lcg_value", "uniqid"].includes(last) &&
        callee.kind === "name") {
      if (/token|otp|password|secret|session|code/i.test(text)) {
        this.emitNode("PHP-111", n, "potential", 75);
      }
      return;
    }
    if (["openssl_encrypt", "openssl_decrypt"].includes(last)) {
      const method = constArg(1) ?? "";
      if (/(des|rc4|ecb)/i.test(method)) {
        this.emitNode("PHP-113", n, "confirmed", 85);
      }
      const keyConst = constArg(2);
      const ivConst = constArg(4);
      if ((keyConst && keyConst.length >= 4) ||
          (ivConst && ivConst.length >= 4)) {
        this.emitNode("PHP-112", n, "confirmed", 85);
      }
      return;
    }
    if (last.startsWith("mcrypt_")) {
      this.emitNode("PHP-113", n, "confirmed", 90);
      return;
    }
    if (last === "hash" && callee.kind === "name") {
      const algo = (constArg(0) ?? "").toLowerCase();
      if (["md5", "sha1"].includes(algo)) {
        this.emitNode("SRC-013", n, "confirmed", 85);
      }
      return;
    }
    /* ----- JWT ----- */
    if (last === "decode" && /jwt/i.test(chain)) {
      if (/verify['"]?\s*=>\s*false|['"]none['"]|null\s*\)/.test(text) ||
          args.length < 2) {
        this.emitNode("PHP-109", n, "potential", 75);
      }
      return;
    }
    /* ----- session / cookie / config ----- */
    if (last === "setcookie" && callee.kind === "name") {
      const opts = text;
      const secure = /secure/i.test(opts) && !/secure['"]?\s*=>\s*false/i.test(opts);
      const httpOnly = /httponly/i.test(opts) &&
        !/httponly['"]?\s*=>\s*false/i.test(opts);
      if (!secure || !httpOnly) {
        this.emitNode("PHP-114", n, "potential", 65);
      }
      return;
    }
    if (last === "ini_set" && callee.kind === "name") {
      const key = (constArg(0) ?? "").toLowerCase();
      const val = constArg(1) ?? (args[1]?.kind === "const"
        ? args[1].value ?? "" : "");
      if (key.startsWith("session.cookie_") &&
          ["0", "false", ""].includes(val.toLowerCase())) {
        this.emitNode("PHP-107", n, "confirmed", 80);
      }
      if (key === "display_errors" &&
          ["1", "true", "on"].includes(val.toLowerCase())) {
        this.emitNode("PHP-123", n, "confirmed", 75);
      }
      if (key === "allow_url_include" &&
          ["1", "true", "on"].includes(val.toLowerCase())) {
        this.emitNode("PHP-127", n, "confirmed", 85);
      }
      return;
    }
    if (last === "phpinfo") {
      this.emitNode("PHP-115", n, "confirmed", 85);
      return;
    }
    if (["var_dump", "print_r", "error_log"].includes(last)) {
      if (/(password|passwd|token|secret|\$_POST|\$_REQUEST|\$_COOKIE)/i
          .test(text)) {
        this.emitNode("PHP-124", n, "potential", 70);
      } else if (last === "var_dump") {
        this.emitNode("PHP-115", n, "potential", 55);
      }
      return;
    }
    if (last === "chmod" || last === "mkdir") {
      if (/0?777/.test(text)) {
        this.emitNode(last === "chmod" ? "PHP-119" : "PHP-128", n,
          "confirmed", 80);
      }
      return;
    }
    if (last === "extractto" || last === "extract") {
      const t = argTaint(0);
      const validated = /(realpath|basename|strpos.*\.\.|str_starts_with)/i
        .test(fileText);
      if (!validated) {
        this.emitNode("PHP-120", n, "potential", 65, t.src);
      }
      return;
    }
    /* ----- Laravel ----- */
    if (this.frameworks.has("Laravel")) {
      if (/^Route::(get|post|put|patch|delete|any|match)$/i.test(chain)) {
        const path = constArg(0) ?? "";
        const sensitive = /(admin|dashboard|settings|users|delete|edit|profile)/i
          .test(path);
        const chainText = this.lines.slice(n.line - 1, n.line + 3).join(" ");
        if (sensitive && !/middleware\s*\(\s*['"][^'"]*auth/i.test(chainText) &&
            !/middleware\s*\(\s*\[.*auth/i.test(fileText)) {
          this.emitNode("LV-201", n, "potential", 55);
        }
        return;
      }
      if (["create", "update", "fill", "forcefill"].includes(last) &&
          /->(all|input)\s*\(\s*\)/.test(text)) {
        this.emitNode("LV-202", n, "potential", 70);
        return;
      }
      if (["store", "storeAs", "move"].includes(last) &&
          /(file|upload)/i.test(chain + text)) {
        const validated = /(validate|mimes|image|max:)/i.test(fileText);
        if (!validated) {
          this.emitNode("LV-206", n, "potential", 65);
        }
        return;
      }
      if (/Storage::disk\s*\(\s*['"]public['"]\)/.test(text) &&
          /(put|store|upload)/i.test(text) &&
          /(private|secret|document|invoice|passport|nid)/i.test(text)) {
        this.emitNode("LV-211", n, "potential", 60);
        return;
      }
    }
    /* ----- Symfony upload ----- */
    if (this.frameworks.has("Symfony") && last === "move" &&
        /(uploaded|file)/i.test(chain + text)) {
      const validated =
        /(guessExtension|getMimeType|File\(|Image\(|validate)/i.test(fileText);
      if (!validated) {
        this.emitNode("SF-218", n, "potential", 65);
      }
      return;
    }
    /* ----- WordPress ----- */
    if (this.frameworks.has("WordPress")) {
      if (["add_action", "add_filter"].includes(last)) {
        const hook = constArg(0) ?? "";
        const callbackText = fileText;
        const hasNonce = /(wp_verify_nonce|check_admin_referer|check_ajax_referer)/.test(callbackText);
        const hasCap = /current_user_can/.test(callbackText);
        const stateChangingHook =
          /(admin_post|wp_ajax|save_post|admin_init|rest_api)/.test(hook);
        if (hook.startsWith("wp_ajax_nopriv_")) {
          this.emitNode("WP-224", n, "potential", 70);
        } else if (stateChangingHook) {
          if (!hasNonce) this.emitNode("WP-222", n, "potential", 65);
          if (!hasCap) this.emitNode("WP-223", n, "potential", 65);
        }
        if (/shortcode|add_shortcode/.test(hook)) {
          // handled by add_shortcode below
        }
        return;
      }
      if (last === "add_shortcode") {
        const t = anyTaint();
        if (/(echo|print|return)[^;]*\$atts/.test(fileText) &&
            !/esc_(html|attr|url)/.test(fileText)) {
          this.emitNode("WP-226", n, "potential", 65, t.src);
        }
        return;
      }
      if (last === "register_rest_route") {
        if (/permission_callback['"]?\s*=>\s*['"]__return_true['"]/.test(fileText) ||
            /__return_true/.test(text)) {
          this.emitNode("WP-225", n, "potential", 75);
        }
        return;
      }
      if (["wp_handle_upload", "media_handle_upload",
          "wp_handle_sideload"].includes(last)) {
        const validated =
          /(wp_check_filetype|allowed_mimes|wp_verify_nonce|current_user_can)/.test(fileText);
        if (!validated) {
          this.emitNode("WP-228", n, "potential", 65);
        }
        return;
      }
      if (["update_option", "add_option", "update_post_meta",
          "update_user_meta"].includes(last)) {
        const t = anyTaint();
        const keyConst = constArg(0);
        const checked = /(wp_verify_nonce|check_admin_referer)/.test(fileText) &&
          /current_user_can/.test(fileText);
        if (t.tainted && !checked) {
          this.emitNode("WP-230", n, this.classOf(t), 75, t.src);
        } else if (!keyConst && t.tainted) {
          this.emitNode("WP-230", n, this.classOf(t), 75, t.src);
        }
        return;
      }
    }
    if (last === "define" && callee.kind === "name") {
      const constName = constArg(0) ?? "";
      const cs = constArg(1);
      if (cs && cs.length >= 6 && !PLACEHOLDER.test(cs) &&
          SECRET_NAME.test(constName)) {
        if (this.frameworks.has("WordPress") &&
            /DB_PASSWORD|_KEY|_SALT/.test(constName)) {
          this.emitNode("WP-229", n, "confirmed", 85);
        } else {
          this.emitNode("SRC-001", n, "confirmed", 85);
        }
      }
      return;
    }
    /* ----- generic secret-in-call / cleartext ----- */
    for (const a of args) {
      const cs = this.constStr(a, env);
      if (cs && /^http:\/\//i.test(cs) &&
          !/localhost|127\.0\.0\.1/.test(cs) &&
          ["file_get_contents", "fopen", "curl_init"].includes(last)) {
        this.emitNode("PHP-122", n, "confirmed", 70);
      }
    }
  }
}

/* ============================ summaries ============================ */
function phpSummaries(units: PhpUnit[]): Map<string, Summary> {
  const out = new Map<string, Summary>();
  const mentions = (n: PhpNode, names: Set<string>): boolean => {
    if (n.kind === "var" && names.has(n.name ?? "")) return true;
    if (n.kind === "const") {
      const vars = (n.extra?.vars as string[] | undefined) ?? [];
      if (vars.some((v) => names.has("$" + v))) return true;
    }
    return n.children.some((c) => mentions(c, names));
  };
  for (const unit of units) {
    walkPhp(unit.program, (n) => {
      if (!["function", "closure", "arrow"].includes(n.kind) || !n.name) {
        return;
      }
      const params = n.children.filter((c) => c.kind === "param");
      const returns: PhpNode[] = [];
      walkPhp(n, (inner) => {
        if (inner.kind === "return" && inner.children[0]) {
          returns.push(inner.children[0]);
        }
      });
      const paramToReturn = params.map((p) =>
        returns.some((r) => mentions(r, new Set([p.name ?? ""]))));
      const sourceNames = new Set(SUPERGLOBALS);
      const returnsTainted = returns.some((r) => mentions(r, sourceNames));
      out.set(n.name.toLowerCase(), { paramToReturn, returnsTainted });
    });
  }
  return out;
}

/* ============================ config / template files ============================ */
export interface PhpFileInput { name: string; text: string }

export function isPhpConfigFile(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return base === ".env" || base.startsWith(".env.") ||
    base === "php.ini" || base === "security.yaml" ||
    base === "security.yml" || base === "framework.yaml" ||
    name.toLowerCase().endsWith(".blade.php") ||
    name.toLowerCase().endsWith(".twig");
}

function configSpecs(file: PhpFileInput, options: PhpOptions): FindingSpec[] {
  const specs: FindingSpec[] = [];
  const lines = file.text.split(/\r?\n/);
  const lower = file.name.toLowerCase();
  const frameworks = detectPhpFrameworks(file.name, file.text);
  const emit = (ruleId: string, line: number,
    classification: PhpClassification, confidence: number) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly?.length &&
        !options.enabledOnly.includes(ruleId)) return;
    const meta = PHP_RULE_MAP.get(ruleId);
    if (!meta) return;
    if (specs.some((s) => s.ruleId === ruleId && s.line === line)) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: meta.severity, confidence, language: "php",
      analyzerVersion: PHP_ANALYZER_VERSION,
      referenceValue: file.name, line, column: 1,
      evidence: maskEvidence((lines[line - 1] ?? "").trim()),
      explanation: phpLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  lines.forEach((raw, idx) => {
    const line = idx + 1;
    const t = raw.trim();
    if (lower.endsWith(".blade.php")) {
      if (/\{!!/.test(t)) emit("LV-204", line, "potential", 75);
      return;
    }
    if (lower.endsWith(".twig")) {
      if (/\|\s*raw\b/.test(t)) emit("SF-216", line, "potential", 75);
      return;
    }
    if (/^APP_DEBUG\s*=\s*true/i.test(t)) emit("LV-207", line, "confirmed", 90);
    if (/^APP_KEY\s*=\s*base64:[A-Za-z0-9+/=]{20,}/.test(t)) {
      emit("LV-208", line, "potential", 80);
    }
    if (/^APP_SECRET\s*=\s*\S{16,}/.test(t) &&
        !PLACEHOLDER.test(t.split("=")[1]?.trim() ?? "")) {
      emit("SF-219", line, "potential", 80);
    }
    if (/^(DB_PASSWORD|DATABASE_PASSWORD)\s*=\s*\S+/.test(t) &&
        !PLACEHOLDER.test(t.split("=")[1]?.trim() ?? "")) {
      emit("SRC-001", line, "potential", 80);
    }
    if (/^display_errors\s*=\s*(On|1|true)/i.test(t)) {
      emit("PHP-123", line, "confirmed", 80);
    }
    if (/^allow_url_include\s*=\s*(On|1|true)/i.test(t)) {
      emit("PHP-127", line, "confirmed", 90);
    }
    if (/^session\.cookie_(httponly|secure)\s*=\s*(0|Off|false)/i.test(t)) {
      emit("PHP-107", line, "confirmed", 85);
    }
    if (/^expose_php\s*=\s*(On|1|true)/i.test(t)) {
      emit("PHP-115", line, "informational", 60);
    }
    // Symfony security.yaml
    if (/access_control/.test(t) ||
        (/path:\s*\^?\/(admin|settings|dashboard)/.test(t) &&
         /PUBLIC_ACCESS|IS_AUTHENTICATED_ANONYMOUSLY/.test(
           lines.slice(idx, idx + 3).join(" ")))) {
      if (/PUBLIC_ACCESS/.test(lines.slice(idx, idx + 3).join(" "))) {
        emit("SF-213", line, "confirmed", 85);
      }
    }
    if (/security:\s*false/.test(t) && /firewall/.test(
        lines.slice(Math.max(0, idx - 3), idx + 1).join(" "))) {
      emit("SF-213", line, "potential", 70);
    }
    if (/cookie_secure:\s*false/.test(t)) {
      emit("PHP-107", line, "confirmed", 80);
    }
    if (/csrf_protection:\s*false/.test(t)) {
      emit("SF-217", line, "confirmed", 80);
    }
    if (/autoescape:\s*false/.test(t)) {
      emit("SF-216", line, "confirmed", 85);
    }
  });
  void frameworks;
  return specs;
}

/* ============================ main entry ============================ */
export function analyzePhpSpecs(
  files: PhpFileInput[], options: PhpOptions = {},
): { specs: FindingSpec[]; units: PhpUnit[]; frameworks: string[] } {
  const phpFiles = files.filter((f) => !isPhpConfigFile(f.name));
  const configFiles = files.filter((f) => isPhpConfigFile(f.name));
  const units = phpFiles.map((f) => parsePhp(f.text, f.name));
  const frameworks = [...new Set([
    ...units.flatMap((u) => u.frameworks),
    ...configFiles.flatMap((f) => detectPhpFrameworks(f.name, f.text)),
  ])];
  const summaries = phpSummaries(units);
  const specs: FindingSpec[] = [];
  units.forEach((unit, i) => {
    if (options.shouldCancel?.()) return;
    specs.push(...new PhpAnalyzer(
      unit, options, summaries, phpFiles[i].text, frameworks).analyze());
  });
  for (const file of configFiles) {
    if (options.shouldCancel?.()) break;
    specs.push(...configSpecs(file, options));
  }
  // cross-file shared secret (value never included in evidence)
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
        severity: "HIGH", confidence: 85, language: "php",
        analyzerVersion: PHP_ANALYZER_VERSION,
        referenceValue: list[0], line: 1, column: 1,
        evidence: `Same hardcoded secret value in: ${list.join(", ")} (value redacted)`,
        explanation: phpLs(
          "একাধিক PHP ফাইলে একই hardcoded secret আছে।",
          "The same hardcoded secret appears in multiple PHP files."),
        remediation: phpLs(
          "Secret এক জায়গায় (secret manager) রাখুন ও rotate করুন।",
          "Centralize the secret (secret manager) and rotate it."),
        verification: "CONFIRMED", cwe: "CWE-798",
      });
    }
  }
  return { specs, units, frameworks };
}

export function analyzePhp(
  code: string, filename = "input.php", options: PhpOptions = {},
): AnalysisResult {
  const { specs, units, frameworks } = analyzePhpSpecs(
    [{ name: filename, text: code }], options);
  const unit = units[0];
  return makeResult("web-source", { kind: "source", value: filename }, specs, {
    language: "php",
    method: "PHP lexer + recursive-descent/Pratt AST + taint + Laravel/Symfony/WordPress analysis (Phase 46); no PHP-Parser runtime, code never executed",
    phpRules: String(PHP_RULES.length),
    frameworks: frameworks.join(", ") || "none detected",
    parseDiagnostics: unit?.diagnostics.length
      ? unit.diagnostics.map((d) => `${d.line}:${d.col} ${d.message}`).join("; ").slice(0, 500)
      : "none",
    imports: String(unit?.imports.length ?? 0),
    lineCount: String(code.split(/\r?\n/).length),
    note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
  });
}

/* ============================ Composer dependencies ============================ */
export interface PhpDependency {
  name: string; version: string; line: number; file: string;
  direct: boolean; license?: string; source?: string;
}
export function isPhpManifest(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  return base === "composer.json" || base === "composer.lock";
}
function cmpPhpVersion(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.-]/)
    .map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[.-]/)
    .map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}
export function phpVersionAffected(version: string, affected: string): boolean {
  const clean = version.replace(/^[\^~=<> ]+/, "").split(",")[0].trim();
  if (!clean || /[*]/.test(clean) || /^dev-/.test(clean)) return false;
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = cmpPhpVersion(clean, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      default: return cmp === 0;
    }
  });
}

export function parsePhpDependencies(files: PhpFileInput[]): {
  dependencies: PhpDependency[];
  manifestNames: Set<string>; lockNames: Set<string>;
  frameworkVersion?: string;
  riskySources: { file: string; line: number; evidence: string }[];
} {
  const dependencies: PhpDependency[] = [];
  const manifestNames = new Set<string>();
  const lockNames = new Set<string>();
  const riskySources: { file: string; line: number; evidence: string }[] = [];
  let frameworkVersion: string | undefined;
  for (const file of files) {
    const base = (file.name.split("/").pop() ?? "").toLowerCase();
    const lines = file.text.split(/\r?\n/);
    const lineOf = (needle: string) =>
      Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    let json: Record<string, unknown>;
    try {
      json = JSON.parse(file.text) as Record<string, unknown>;
    } catch {
      continue;
    }
    if (base === "composer.json") {
      for (const section of ["require", "require-dev"]) {
        const obj = json[section] as Record<string, string> | undefined;
        if (!obj || typeof obj !== "object") continue;
        for (const [name, version] of Object.entries(obj)) {
          if (name === "php" || name.startsWith("ext-")) continue;
          dependencies.push({
            name: name.toLowerCase(), version: String(version),
            line: lineOf(`"${name}"`), file: file.name, direct: true,
          });
          manifestNames.add(name.toLowerCase());
          if (name === "laravel/framework") {
            frameworkVersion = `Laravel ${version}`;
          }
          if (name.startsWith("symfony/") && !frameworkVersion) {
            frameworkVersion = `Symfony ${version}`;
          }
        }
      }
      const repos = json.repositories as
        { type?: string; url?: string }[] | undefined;
      if (Array.isArray(repos)) {
        for (const repo of repos) {
          if (repo.type === "vcs" || /^http:\/\//.test(repo.url ?? "")) {
            riskySources.push({ file: file.name,
              line: lineOf(repo.url ?? "repositories"),
              evidence: `risky Composer repository: ${repo.type ?? ""} ${repo.url ?? ""}` });
          }
        }
      }
    } else if (base === "composer.lock") {
      for (const section of ["packages", "packages-dev"]) {
        const pkgs = json[section] as {
          name?: string; version?: string; license?: string[];
          source?: { type?: string; url?: string };
        }[] | undefined;
        if (!Array.isArray(pkgs)) continue;
        for (const pkg of pkgs) {
          if (!pkg.name) continue;
          const direct = manifestNames.has(pkg.name.toLowerCase());
          dependencies.push({
            name: pkg.name.toLowerCase(),
            version: pkg.version ?? "",
            line: lineOf(`"${pkg.name}"`), file: file.name,
            direct,
            license: pkg.license?.join(", "),
            source: pkg.source?.url,
          });
          lockNames.add(pkg.name.toLowerCase());
          if (pkg.source?.url && /^http:\/\//.test(pkg.source.url)) {
            riskySources.push({ file: file.name,
              line: lineOf(pkg.name),
              evidence: `plain-HTTP package source: ${pkg.name}` });
          }
        }
      }
    }
  }
  // direct flag needs manifest parsed first regardless of order
  for (const dep of dependencies) {
    if (manifestNames.has(dep.name)) dep.direct = true;
  }
  return { dependencies, manifestNames, lockNames, frameworkVersion,
    riskySources };
}

export function analyzePhpDependencySpecs(
  files: PhpFileInput[], options: PhpOptions = {},
): { specs: FindingSpec[]; dependencies: number;
     frameworkVersion?: string } {
  const parsed = parsePhpDependencies(files);
  const specs: FindingSpec[] = [];
  const emit = (ruleId: string, dep: PhpDependency,
    classification: PhpClassification, confidence: number,
    evidence: string, severity?: Severity) => {
    if (options.disabledRules?.includes(ruleId)) return;
    if (options.enabledOnly?.length &&
        !options.enabledOnly.includes(ruleId)) return;
    const meta = PHP_RULE_MAP.get(ruleId);
    if (!meta) return;
    specs.push({
      id: ruleId, ruleId, category: meta.category,
      severity: severity ?? meta.severity, confidence,
      language: "php", analyzerVersion: PHP_ANALYZER_VERSION,
      referenceValue: dep.file, line: dep.line, column: 1,
      evidence: maskEvidence(evidence),
      explanation: phpLs(
        `${meta.name.bn}। ${meta.description.bn} [${classification}; ${meta.cwe}]`,
        `${meta.name.en}. ${meta.description.en} [${classification}; ${meta.cwe}]`),
      remediation: meta.remediation,
      verification: classification === "confirmed"
        ? "CONFIRMED" : "POTENTIAL",
      cwe: meta.cwe,
    });
  };
  const seen = new Set<string>();
  for (const dep of parsed.dependencies) {
    const key = `${dep.name}|${dep.file}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const v = dep.version.trim();
    const isLock = dep.file.toLowerCase().endsWith("composer.lock");
    if (!isLock && (v === "*" || v === "")) {
      emit("PHP-301", dep, "confirmed", 85,
        `${dep.name} ${v || "(no constraint)"}`);
    } else if (!isLock && (/^dev-/.test(v) || /-dev$/.test(v) ||
        (/^>=/.test(v) && !v.includes("<")))) {
      emit("PHP-302", dep, "potential", 70, `${dep.name} ${v}`);
    }
    if (isLock && !dep.license) {
      emit("PHP-306", dep, "informational", 55,
        `${dep.name} ${v} (no license metadata in lockfile)`);
    }
    for (const entry of options.intelEntries ?? []) {
      if (entry.name.toLowerCase() === dep.name &&
          phpVersionAffected(v, entry.affected)) {
        if (entry.deprecated) {
          emit("PHP-306", dep, "confirmed", 85,
            `${dep.name} ${v} deprecated per imported intel ${entry.id} (source ${entry.source ?? entry.dataset ?? "imported"}, updated ${entry.updatedAt ?? options.datasetFreshness ?? "unknown"})`);
        } else {
          emit("PHP-303", dep, "confirmed", 90,
            `${dep.name} ${v} matches imported advisory ${entry.id} (affected ${entry.affected}, source ${entry.source ?? entry.dataset ?? "imported"}, updated ${entry.updatedAt ?? options.datasetFreshness ?? "unknown"})`,
            entry.severity);
        }
      }
    }
  }
  for (const risky of parsed.riskySources) {
    emit("PHP-304",
      { name: "repository", version: "", line: risky.line,
        file: risky.file, direct: true },
      "potential", 75, risky.evidence);
  }
  // lockfile inconsistency: manifest package missing from lock
  if (parsed.lockNames.size && parsed.manifestNames.size) {
    for (const name of parsed.manifestNames) {
      if (!parsed.lockNames.has(name)) {
        const dep = parsed.dependencies.find((d) => d.name === name);
        if (dep) {
          emit("PHP-305", dep, "potential", 70,
            `${name} in composer.json but missing from composer.lock`);
        }
      }
    }
  }
  return { specs, dependencies: parsed.dependencies.length,
    frameworkVersion: parsed.frameworkVersion };
}

export function analyzePhpProject(
  files: PhpFileInput[], options: PhpOptions = {},
): AnalysisResult {
  const kept = options.includeVendor
    ? files
    : files.filter((f) => !/(^|\/)vendor\//.test(f.name.replace(/\\/g, "/")));
  const sourceFiles = kept.filter((f) =>
    /\.(php|blade\.php|twig)$/i.test(f.name) || isPhpConfigFile(f.name));
  const depFiles = kept.filter((f) => isPhpManifest(f.name));
  const { specs, frameworks } = analyzePhpSpecs(sourceFiles, options);
  let depCount = 0;
  let frameworkVersion: string | undefined;
  if (depFiles.length) {
    const dep = analyzePhpDependencySpecs(depFiles, options);
    specs.push(...dep.specs);
    depCount = dep.dependencies;
    frameworkVersion = dep.frameworkVersion;
  }
  return makeResult("web-source",
    { kind: "source", value: files[0]?.name ?? "project" }, specs, {
      language: "php",
      method: "PHP AST + taint + Laravel/Symfony/WordPress + Composer analysis (Phase 46); code/Composer scripts never executed; vendor/ excluded by default",
      phpRules: String(PHP_RULES.length),
      frameworks: frameworks.join(", ") || "none detected",
      ...(frameworkVersion ? { frameworkVersion } : {}),
      files: String(kept.length),
      dependencies: String(depCount),
      intel: (options.intelEntries?.length)
        ? `imported, ${options.intelEntries.length} entries, dataset ${options.datasetFreshness ?? "unknown"}`
        : "shipped dataset empty; import OSV/intel data to match advisories (none invented)",
      note: "CONFIRMED = tainted/constant evidence; POTENTIAL = manual review",
    });
}

/* ============================ reports ============================ */
export function phpReportSarif(result: AnalysisResult): string {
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
        name: "SafePhone BD PHP Analyzer",
        version: PHP_ANALYZER_VERSION,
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
export function phpReportCsv(result: AnalysisResult): string {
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
function phpSeveritySummary(result: AnalysisResult): string {
  const counts = new Map<string, number>();
  for (const f of result.findings) {
    counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .map((s) => `${s}: ${counts.get(s) ?? 0}`).join(" · ");
}
export function phpReportHtml(result: AnalysisResult): string {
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
    `<title>SafePhone BD PHP Report</title></head><body>` +
    `<h1>SafePhone BD — PHP Security Report</h1>` +
    `<h2>Executive summary</h2>` +
    `<p>Analyzer ${PHP_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} findings ` +
    `(${phpSeveritySummary(result)}). Analyzed code was never executed ` +
    `or uploaded. Known limitations: name-based resolution, no full ` +
    `Zend grammar, shipped intel dataset empty.</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6"><thead><tr>` +
    `<th>Rule</th><th>Severity</th><th>CWE</th><th>Location</th>` +
    `<th>Evidence</th><th>Explanation</th><th>Remediation</th></tr></thead>` +
    `<tbody>${rows}</tbody></table></body></html>`;
}
export function phpReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD PHP Security Report",
    analyzerVersion: PHP_ANALYZER_VERSION,
    generatedAt: new Date().toISOString(),
    summary: phpSeveritySummary(result),
    result,
  }, null, 2);
}
/** Real zero-dependency PDF 1.4 generation (same engine as Phase 45,
 * paginated text report with computed xref table). */
export function phpReportPdf(result: AnalysisResult): Uint8Array {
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
    "SafePhone BD - PHP Security Report",
    `Analyzer ${PHP_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${phpSeveritySummary(result)})`,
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
export function benchmarkPhp(files: PhpFileInput[]): {
  files: number; loc: number; ms: number; findings: number;
} {
  const loc = files.reduce((n, f) => n + f.text.split(/\r?\n/).length, 0);
  const start = performance.now();
  const { specs } = analyzePhpSpecs(files);
  const ms = performance.now() - start;
  return { files: files.length, loc, ms: Math.round(ms * 10) / 10,
    findings: specs.length };
}
