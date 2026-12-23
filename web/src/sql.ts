/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 54 — Professional SQL & Database Security Analyzer.
 *
 * Genuine SQL lexer + recursive-descent/Pratt parser in
 * TypeScript producing a real AST with dialect modes
 * (PostgreSQL, MySQL, MariaDB-compatible subset, SQLite,
 * SQL Server T-SQL, Oracle PL/SQL — each only as fixture-
 * verified; see docs/SQL-DATABASE-ANALYZER.md), privilege/
 * grant review, database configuration analysis
 * (postgresql.conf, pg_hba.conf, my.cnf, connection strings,
 * ORM config, Docker Compose, Kubernetes), migration and
 * backup-script static analysis, and ORM correlation that
 * reuses the existing language engines' CWE-89 findings
 * instead of duplicating them. Runs fully offline (browser
 * PWA + CLI on ARM64). Scanned SQL is NEVER executed, no
 * live/production database is ever connected to, database
 * files are never modified, and migration/backup scripts
 * are never run or restored. No LLM, no paid APIs.
 * Evidence credentials are always redacted.
 *
 * Honest limits: external parsers (libpg_query, sqlglot,
 * JSqlParser) need native/Python/JVM runtimes or new
 * dependencies and cannot run in the offline phone PWA, so
 * none is used. This is a dialect-aware syntax AST with
 * structured statement/clause/expression nodes, not a
 * database catalog/semantic model: object existence, types
 * and effective runtime privileges cannot be proven from
 * supplied files, so a static indicator is labelled
 * POTENTIAL/OBSERVATION unless the supplied text itself is
 * the dangerous configuration (CONFIRMED). Unsupported
 * syntax is reported as a labelled partial-parse
 * observation, never silently misinterpreted. MariaDB is
 * the MySQL-compatible subset plus SEQUENCE/RETURNING
 * fixtures — not a claim of distinct full MariaDB support.
 * Advisory correlation uses imported intel only (shipped
 * dataset empty; no CVE/version fabricated). */

export const SQL_ANALYZER_VERSION = "2.0.0";
export const SQL_RULE_VERSION = "1.0.0";
/** libpg_query/sqlglot/JSqlParser are not used. */
export const SQL_PARSER_VERSION = "not used";

const sqLs = (bn: string, en: string): LocalizedText => ({ bn, en });

export type SqlDialect =
  | "postgresql" | "mysql" | "mariadb" | "sqlite"
  | "sqlserver" | "oracle" | "generic";

/** Stronger redaction for SQL/config evidence: connection
 * strings, IDENTIFIED BY, PASSWORD '…', mysqldump -p<pass>. */
export function sqlRedact(text: string): string {
  return redact(text)
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)[^@\s/]+@/gi,
      "$1[redacted]@")
    .replace(/\b(IDENTIFIED\s+(?:WITH\s+\w+\s+)?BY\s+)(?:PASSWORD\s+)?'[^']*'/gi,
      "$1'[redacted]'")
    .replace(/\b(PASSWORD\s*=?\s*)'[^']*'/gi, "$1'[redacted]'")
    .replace(/\b(PGPASSWORD\s*=\s*)\S+/gi, "$1[redacted]")
    .replace(/(--password=)\S+/gi, "$1[redacted]")
    .replace(/(\s-p)(?=[^\s-])\S+/g, "$1[redacted]")
    .replace(/((?:password|passwd|pwd)\s*[:=]\s*['"]?)[^;\s'"]{3,}/gi,
      "$1[redacted]")
    .slice(0, 400);
}

/* ============================ lexer ============================ */
export interface SqlToken {
  type: "word" | "qident" | "string" | "number" | "param"
    | "op" | "semi" | "eof";
  value: string;       // normalized (words upper-cased in upper)
  upper: string;
  line: number; col: number;
  /** decoded string literal content (string tokens) */
  decoded?: string;
  /** dollar-quoted body (PostgreSQL function bodies) */
  dollarBody?: boolean;
}
export interface SqlDiagnostic {
  line: number; col: number; message: string;
}
export interface SqlComment { line: number; text: string }

const SQ_MAX_TOKENS = 800000;
const SQ_OPS = [
  "->>", "#>>", "::", ":=", "||", "<=", ">=", "<>", "!=", "=>",
  "->", "#>", "@>", "<@", "~*", "!~*", "!~", ".*",
  "=", "<", ">", "+", "-", "*", "/", "%", "(", ")", ",", ".",
  ":", "~", "^", "&", "|", "!", "?", "[", "]", "@",
];

export function lexSql(code: string): {
  tokens: SqlToken[]; diagnostics: SqlDiagnostic[];
  comments: SqlComment[];
} {
  const tokens: SqlToken[] = [];
  const diagnostics: SqlDiagnostic[] = [];
  const comments: SqlComment[] = [];
  const src = code.replace(/^﻿/, "").replace(/\r\n?/g, "\n");
  let i = 0, line = 1, lineStart = 0;
  let delimiter = ";";
  const col = () => i - lineStart + 1;
  const adv = (n: number) => {
    for (let k = 0; k < n && i < src.length; k++) {
      if (src[i] === "\n") { line++; lineStart = i + 1; }
      i++;
    }
  };
  const push = (type: SqlToken["type"], value: string,
    startLine: number, startCol: number,
    extra?: Partial<SqlToken>) => {
    tokens.push({
      type, value, upper: value.toUpperCase(),
      line: startLine, col: startCol, ...extra,
    });
  };

  while (i < src.length) {
    if (tokens.length > SQ_MAX_TOKENS) {
      diagnostics.push({ line, col: col(),
        message: "token limit reached (oversized file)" });
      break;
    }
    const c = src[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\f") {
      adv(1); continue;
    }
    const startLine = line, startCol = col();
    const rest = src.slice(i);
    // MySQL DELIMITER directive (client command, static only)
    if ((i === 0 || src[i - 1] === "\n") &&
        /^DELIMITER[ \t]+(\S+)[ \t]*\n/i.test(rest)) {
      const m = rest.match(/^DELIMITER[ \t]+(\S+)[ \t]*\n/i)!;
      delimiter = m[1];
      adv(m[0].length);
      continue;
    }
    if (delimiter !== ";" && rest.startsWith(delimiter)) {
      push("semi", delimiter, startLine, startCol);
      adv(delimiter.length);
      continue;
    }
    // comments
    if (rest.startsWith("--") &&
        (src[i + 2] === " " || src[i + 2] === "\n" ||
         src[i + 2] === "\t" || src[i + 2] === undefined)) {
      const end = src.indexOf("\n", i);
      const text = src.slice(i, end < 0 ? src.length : end);
      comments.push({ line: startLine, text });
      adv(text.length);
      continue;
    }
    if (c === "#" && delimiter === ";" &&
        !/^#(?:>>|>)/.test(rest)) {
      // MySQL # comment (only when not a PG JSON operator)
      const prev = tokens[tokens.length - 1];
      if (!prev || prev.type === "semi") {
        const end = src.indexOf("\n", i);
        const text = src.slice(i, end < 0 ? src.length : end);
        comments.push({ line: startLine, text });
        adv(text.length);
        continue;
      }
    }
    if (rest.startsWith("/*")) {
      let depth = 1;
      adv(2);
      const textStart = i;
      while (i < src.length && depth > 0) {
        if (src.startsWith("/*", i)) { depth++; adv(2); }
        else if (src.startsWith("*/", i)) { depth--; adv(2); }
        else adv(1);
      }
      comments.push({ line: startLine,
        text: src.slice(textStart, Math.max(textStart, i - 2)) });
      if (depth > 0) {
        diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated block comment" });
      }
      continue;
    }
    if (c === ";") { push("semi", ";", startLine, startCol); adv(1); continue; }
    // PostgreSQL dollar-quoted string $tag$...$tag$
    const dollar = rest.match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
    if (dollar && !/^\$\d/.test(rest)) {
      const tag = dollar[0];
      const end = src.indexOf(tag, i + tag.length);
      if (end >= 0) {
        const body = src.slice(i + tag.length, end);
        push("string", tag + body + tag, startLine, startCol,
          { decoded: body, dollarBody: true });
        adv(end + tag.length - i);
        continue;
      }
      diagnostics.push({ line: startLine, col: startCol,
        message: "unterminated dollar-quoted string" });
    }
    // placeholders: $1, ?NNN, ?, :name, @name, @@name, %s/%d
    let m = rest.match(/^\$\d+/);
    if (m) { push("param", m[0], startLine, startCol); adv(m[0].length); continue; }
    m = rest.match(/^\?\d*/);
    if (m && (m[0].length > 1 || !/[A-Za-z]/.test(src[i + 1] ?? ""))) {
      // bare ? is a placeholder in value position; the parser
      // treats a lone ? between expressions as placeholder too
      push("param", m[0], startLine, startCol);
      adv(m[0].length); continue;
    }
    m = rest.match(/^:[A-Za-z_][A-Za-z0-9_]*/);
    if (m && !rest.startsWith("::") && !rest.startsWith(":=")) {
      push("param", m[0], startLine, startCol); adv(m[0].length); continue;
    }
    m = rest.match(/^@@?[A-Za-z_][A-Za-z0-9_]*/);
    if (m) { push("param", m[0], startLine, startCol); adv(m[0].length); continue; }
    // strings: '...' ('' escape), E'...', N'...', B'...', X'...'
    if (c === "'" ||
        (/^[ENBX]'/i.test(rest) &&
         !(tokens.length &&
           /[A-Za-z0-9_]$/.test(tokens[tokens.length - 1].value) &&
           tokens[tokens.length - 1].type === "word"))) {
      const prefix = c === "'" ? "" : c.toUpperCase();
      adv(prefix ? 2 : 1);
      let decoded = "";
      let closed = false;
      while (i < src.length) {
        const ch = src[i];
        if (ch === "'") {
          if (src[i + 1] === "'") { decoded += "'"; adv(2); continue; }
          adv(1); closed = true; break;
        }
        if (ch === "\\" && (prefix === "E" || prefix === "")) {
          const n = src[i + 1] ?? "";
          if (n === "'" || n === "\\") { decoded += n; adv(2); continue; }
          if (prefix === "E") {
            decoded += n === "n" ? "\n" : n === "t" ? "\t" : n;
            adv(2); continue;
          }
        }
        decoded += ch; adv(1);
      }
      if (!closed) {
        diagnostics.push({ line: startLine, col: startCol,
          message: "unterminated string literal" });
      }
      push("string", decoded, startLine, startCol, { decoded });
      continue;
    }
    // quoted identifiers: "…", `…`, […]
    if (c === '"' || c === "`" || c === "[") {
      const close = c === "[" ? "]" : c;
      adv(1);
      let name = "";
      while (i < src.length && src[i] !== close) {
        if (src[i] === close && src[i + 1] === close) {
          name += close; adv(2); continue;
        }
        name += src[i]; adv(1);
      }
      if (i < src.length) adv(1);
      else diagnostics.push({ line: startLine, col: startCol,
        message: "unterminated quoted identifier" });
      push("qident", name, startLine, startCol);
      continue;
    }
    // numbers
    m = rest.match(/^(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?/);
    if (m && /[0-9]/.test(c)) {
      push("number", m[0], startLine, startCol);
      adv(m[0].length); continue;
    }
    // words (incl. unicode identifiers)
    m = rest.match(/^[A-Za-z_\u0080-\uFFFF][A-Za-z0-9_$\u0080-\uFFFF]*/);
    if (m) {
      push("word", m[0], startLine, startCol);
      adv(m[0].length); continue;
    }
    let matched = "";
    for (const op of SQ_OPS) {
      if (rest.startsWith(op)) { matched = op; break; }
    }
    if (matched) {
      push("op", matched, startLine, startCol);
      adv(matched.length); continue;
    }
    diagnostics.push({ line: startLine, col: startCol,
      message: `unexpected character ${JSON.stringify(c)}` });
    adv(1);
  }
  push("eof", "", line, col());
  return { tokens, diagnostics, comments };
}

/* ============================ AST ============================ */
export interface SqlNode {
  kind: string;
  name?: string;
  line: number; col: number;
  children: SqlNode[];
  extra?: Record<string, unknown>;
}
export interface SqlStatement extends SqlNode {
  tokens: SqlToken[];
}
export interface SqlUnit {
  filename: string;
  code: string;
  dialect: SqlDialect;
  dialectEvidence: string[];
  statements: SqlStatement[];
  diagnostics: SqlDiagnostic[];
  comments: SqlComment[];
  declarations: number;
  tables: string[];
  placeholders: string[];
  isMigration: boolean;
  isDump: boolean;
}

const node = (kind: string, tok: SqlToken,
  extra?: Record<string, unknown>): SqlNode => ({
  kind, line: tok.line, col: tok.col, children: [], extra,
});

const CLAUSE_WORDS = new Set([
  "FROM", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET",
  "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "OUTER",
  "ON", "USING", "UNION", "INTERSECT", "EXCEPT", "RETURNING",
  "VALUES", "SET", "INTO", "WHEN", "THEN", "ELSE", "END",
  "CONNECT", "START", "FETCH", "FOR", "WINDOW", "QUALIFY",
  "PIVOT", "TABLESAMPLE", "LATERAL", "NATURAL",
]);
const EXPR_STOP = new Set([
  ...CLAUSE_WORDS, "AND", "OR", "AS", "ASC", "DESC", "NULLS",
  "FIRST", "LAST", "IN", "IS", "LIKE", "ILIKE", "BETWEEN",
  "EXISTS", "CASE", "DISTINCT", "ALL", "ANY", "SOME",
]);

class SqlParser {
  private pos = 0;
  diagnostics: SqlDiagnostic[] = [];
  private toks: SqlToken[];
  private filename: string;
  constructor(toks: SqlToken[], filename: string) {
    this.toks = toks;
    this.filename = filename;
  }
  private peek(k = 0): SqlToken {
    return this.toks[Math.min(this.pos + k, this.toks.length - 1)];
  }
  private next(): SqlToken {
    const t = this.peek();
    if (this.pos < this.toks.length - 1) this.pos++;
    return t;
  }
  private atEof(): boolean { return this.peek().type === "eof"; }
  private isWord(w: string, k = 0): boolean {
    const t = this.peek(k);
    return t.type === "word" && t.upper === w;
  }
  private eatWord(w: string): SqlToken | undefined {
    if (this.isWord(w)) return this.next();
    return undefined;
  }
  private isOp(o: string): boolean {
    const t = this.peek();
    return t.type === "op" && t.value === o;
  }
  private eatOp(o: string): SqlToken | undefined {
    if (this.isOp(o)) return this.next();
    return undefined;
  }

  parseProgram(): SqlStatement[] {
    const out: SqlStatement[] = [];
    while (!this.atEof()) {
      if (this.peek().type === "semi") { this.next(); continue; }
      // T-SQL GO batch separator
      if (this.isWord("GO") &&
          (this.peek(1).type === "semi" ||
           this.peek(1).type === "eof" ||
           this.peek(1).type === "number")) {
        this.next();
        if (this.peek().type === "number") this.next();
        continue;
      }
      const start = this.pos;
      const stmt = this.parseStatement();
      stmt.tokens = this.toks.slice(start, this.pos)
        .filter((t) => t.type !== "eof");
      out.push(stmt);
      if (this.peek().type === "semi") this.next();
      if (this.pos === start) this.next(); // progress guarantee
    }
    return out;
  }

  /** Consume tokens until statement end at paren depth 0,
   * parsing expressions/subqueries into AST children. */
  private consumeRest(stmt: SqlStatement,
    stopWords: string[] = []): void {
    let depth = 0;
    while (!this.atEof()) {
      const t = this.peek();
      if (depth === 0 && t.type === "semi") return;
      if (depth === 0 && t.type === "word" &&
          stopWords.includes(t.upper)) return;
      if (t.type === "op" && t.value === "(") {
        // subquery or parenthesized expression
        const open = this.next();
        if (this.isWord("SELECT") || this.isWord("WITH") ||
            this.isWord("VALUES")) {
          const sub = this.parseStatement(true);
          stmt.children.push(sub);
        } else {
          const inner = this.parseExpr();
          const paren = node("paren", open);
          if (inner) paren.children.push(inner);
          // comma list inside parens (IN lists, VALUES rows)
          while (this.eatOp(",")) {
            const e = this.parseExpr();
            if (e) paren.children.push(e);
            else break;
          }
          stmt.children.push(paren);
        }
        if (!this.eatOp(")")) {
          // unbalanced: consume to matching close
          let d = 1;
          while (!this.atEof() && d > 0) {
            const x = this.next();
            if (x.type === "op" && x.value === "(") d++;
            if (x.type === "op" && x.value === ")") d--;
            if (x.type === "semi" && d === 1) { this.pos--; break; }
          }
        }
        continue;
      }
      if (t.type === "op" && t.value === ")") {
        if (depth === 0) return;
        depth--; this.next(); continue;
      }
      if (t.type === "word" && CLAUSE_WORDS.has(t.upper)) {
        const clause = node("clause", t, { word: t.upper });
        stmt.children.push(clause);
        this.next();
        // clause introducers with following keyword
        if (t.upper === "GROUP" || t.upper === "ORDER") {
          this.eatWord("BY");
        }
        if (t.upper === "CONNECT") this.eatWord("BY");
        if (t.upper === "START") this.eatWord("WITH");
        continue;
      }
      const before = this.pos;
      const expr = this.parseExpr();
      if (expr) { stmt.children.push(expr); continue; }
      if (this.pos === before) this.next();
    }
  }

  private parseStatement(inner = false): SqlStatement {
    const t = this.peek();
    const mk = (kind: string, extra?: Record<string, unknown>):
      SqlStatement => ({
      kind, line: t.line, col: t.col, children: [], extra,
      tokens: [],
    });
    if (t.type !== "word") {
      const s = mk("unsupported",
        { reason: "statement does not start with a keyword" });
      this.diagnostics.push({ line: t.line, col: t.col,
        message: "unsupported syntax: statement does not start " +
          "with a keyword (partial parse)" });
      this.consumeRest(s);
      return s;
    }
    const kw = t.upper;
    switch (kw) {
      case "SELECT": case "TABLE": case "VALUES": {
        const s = mk("select");
        this.next();
        this.eatWord("DISTINCT"); this.eatWord("ALL");
        if (this.eatWord("TOP")) {
          s.extra = { ...(s.extra ?? {}), top: true };
          const e = this.parseExpr();
          if (e) s.children.push(e);
          this.eatWord("PERCENT");
          if (this.eatWord("WITH")) this.eatWord("TIES");
        }
        this.consumeRest(s);
        return s;
      }
      case "WITH": {
        const s = mk("with");
        this.next();
        this.eatWord("RECURSIVE");
        // CTE definitions: name [(cols)] AS (stmt) [, ...]
        for (;;) {
          const nameTok = this.next();
          const cte = node("cte", nameTok, { name: nameTok.value });
          if (this.isOp("(")) {
            let d = 0;
            do {
              const x = this.next();
              if (x.type === "op" && x.value === "(") d++;
              if (x.type === "op" && x.value === ")") d--;
            } while (!this.atEof() && d > 0);
          }
          this.eatWord("AS");
          this.eatWord("MATERIALIZED");
          if (this.isWord("NOT")) { this.next(); this.eatWord("MATERIALIZED"); }
          if (this.eatOp("(")) {
            const sub = this.parseStatement(true);
            cte.children.push(sub);
            this.eatOp(")");
          }
          s.children.push(cte);
          if (!this.eatOp(",")) break;
          if (!(this.peek().type === "word" ||
                this.peek().type === "qident")) break;
        }
        const main = this.parseStatement(true);
        s.children.push(main);
        s.extra = { mainKind: main.kind };
        return s;
      }
      case "INSERT": case "REPLACE": {
        const s = mk("insert");
        this.next();
        this.eatWord("IGNORE"); this.eatWord("INTO");
        s.extra = { table: this.parseQualifiedName() };
        this.consumeRest(s);
        return s;
      }
      case "UPDATE": {
        const s = mk("update");
        this.next();
        this.eatWord("IGNORE"); this.eatWord("ONLY");
        s.extra = { table: this.parseQualifiedName() };
        this.consumeRest(s);
        return s;
      }
      case "DELETE": {
        const s = mk("delete");
        this.next();
        this.eatWord("FROM"); this.eatWord("ONLY");
        s.extra = { table: this.parseQualifiedName() };
        this.consumeRest(s);
        return s;
      }
      case "MERGE": {
        const s = mk("merge");
        this.next(); this.eatWord("INTO");
        s.extra = { table: this.parseQualifiedName() };
        this.consumeRest(s);
        return s;
      }
      case "CREATE": return this.parseCreate(mk);
      case "ALTER": return this.parseAlter(mk);
      case "DROP": {
        const s = mk("drop");
        this.next();
        const obj = this.next();
        s.extra = { object: obj.upper };
        if (this.eatWord("IF")) this.eatWord("EXISTS");
        s.extra.name = this.parseQualifiedName();
        this.consumeRest(s);
        return s;
      }
      case "TRUNCATE": {
        const s = mk("truncate");
        this.next(); this.eatWord("TABLE");
        s.extra = { table: this.parseQualifiedName() };
        this.consumeRest(s);
        return s;
      }
      case "GRANT": case "REVOKE": return this.parseGrant(mk, kw);
      case "BEGIN": case "COMMIT": case "ROLLBACK":
      case "SAVEPOINT": case "START": case "END": {
        // PL/SQL / PL/pgSQL block BEGIN ... END as a statement
        if (kw === "BEGIN" && !inner &&
            (this.isWord("DECLARE", 0) === false) &&
            this.peek(1).type === "word" &&
            !["TRANSACTION", "WORK", "TRY", "CATCH"]
              .includes(this.peek(1).upper) &&
            this.peek(1).type !== "semi") {
          // could be anonymous block; treat as block if a
          // matching END exists before EOF at depth tracking
          const s = mk("block");
          this.next();
          this.parseBlockBody(s);
          return s;
        }
        const s = mk("transaction", { action: kw });
        this.next();
        this.consumeRest(s);
        return s;
      }
      case "DECLARE": {
        const s = mk("block");
        // declarations until BEGIN, then body
        while (!this.atEof() && !this.isWord("BEGIN") &&
               this.peek().type !== "semi") {
          const e = this.parseExpr();
          if (e) s.children.push(e);
          else this.next();
          if (this.peek().type === "semi") this.next();
        }
        if (this.eatWord("BEGIN")) this.parseBlockBody(s);
        return s;
      }
      case "EXEC": case "EXECUTE": case "CALL": {
        const s = mk("dynamic", { verb: kw });
        this.next();
        this.consumeRest(s);
        return s;
      }
      case "PREPARE": {
        const s = mk("prepare");
        this.next();
        const nameTok = this.next();
        s.extra = { name: nameTok.value };
        this.eatWord("FROM");
        const e = this.parseExpr();
        if (e) s.children.push(e);
        this.consumeRest(s);
        return s;
      }
      case "DEALLOCATE": case "SET": case "USE": case "SHOW":
      case "DESCRIBE": case "DESC": case "EXPLAIN":
      case "ANALYZE": case "VACUUM": case "LOCK": case "UNLOCK":
      case "CHECKPOINT": case "REINDEX": case "CLUSTER":
      case "COMMENT": case "LISTEN": case "NOTIFY":
      case "DISCARD": case "RESET": case "FLUSH": case "KILL":
      case "RENAME": case "HANDLER": case "LOAD": {
        const s = mk(kw === "SET" ? "set" : "utility",
          { verb: kw });
        this.next();
        this.consumeRest(s);
        return s;
      }
      case "PRAGMA": {
        const s = mk("pragma");
        this.next();
        const nameTok = this.next();
        s.extra = { name: nameTok.value.toLowerCase() };
        if (this.eatOp("=") || this.isOp("(")) {
          const e = this.parseExpr();
          if (e) s.children.push(e);
        }
        this.consumeRest(s);
        return s;
      }
      case "ATTACH": case "DETACH": {
        const s = mk("attach", { verb: kw });
        this.next(); this.eatWord("DATABASE");
        const e = this.parseExpr();
        if (e) s.children.push(e);
        this.consumeRest(s);
        return s;
      }
      case "COPY": {
        const s = mk("copy");
        this.next();
        s.extra = { table: this.parseQualifiedName() };
        this.consumeRest(s);
        return s;
      }
      case "IF": case "WHILE": case "LOOP": case "FOR":
      case "RETURN": case "RAISE": case "PERFORM": {
        // procedural statement inside a function body that was
        // supplied as top-level SQL
        const s = mk("procedural", { verb: kw });
        this.next();
        this.consumeRest(s, ["END", "ELSE", "ELSIF", "EXCEPTION"]);
        return s;
      }
      default: {
        const s = mk("unsupported",
          { reason: `unsupported statement keyword ${kw}` });
        this.diagnostics.push({ line: t.line, col: t.col,
          message: `unsupported syntax: ${kw} statement ` +
            "(partial parse, not silently interpreted)" });
        this.consumeRest(s);
        return s;
      }
    }
  }

  private parseBlockBody(s: SqlStatement): void {
    // statements until matching END [;]
    let guard = 0;
    while (!this.atEof() && guard++ < 10000) {
      if (this.peek().type === "semi") { this.next(); continue; }
      if (this.isWord("END")) {
        this.next();
        // END IF / END LOOP / END CASE / END <name>
        if (this.peek().type === "word") this.next();
        return;
      }
      if (this.isWord("EXCEPTION")) {
        this.next();
        this.consumeRest(s, ["END"]);
        continue;
      }
      const sub = this.parseStatement(true);
      const start = 0;
      void start;
      s.children.push(sub);
      if (this.peek().type === "semi") this.next();
    }
  }

  private parseQualifiedName(): string {
    const parts: string[] = [];
    for (;;) {
      const t = this.peek();
      if (t.type === "word" || t.type === "qident") {
        parts.push(t.value);
        this.next();
      } else if (t.type === "param") {
        parts.push(t.value);
        this.next();
      } else break;
      if (this.isOp(".")) { this.next(); continue; }
      break;
    }
    return parts.join(".");
  }

  private parseCreate(
    mk: (kind: string, extra?: Record<string, unknown>) =>
      SqlStatement,
  ): SqlStatement {
    const s = mk("create");
    this.next(); // CREATE
    const flags: string[] = [];
    for (;;) {
      const t = this.peek();
      if (t.type === "word" && t.upper === "SQL" &&
          this.peek(1).upper === "SECURITY" &&
          ["DEFINER", "INVOKER"].includes(this.peek(2).upper)) {
        flags.push("SQL SECURITY " + this.peek(2).upper);
        this.next(); this.next(); this.next();
        continue;
      }
      if (t.type === "word" &&
          ["OR", "REPLACE", "TEMP", "TEMPORARY", "UNLOGGED",
           "GLOBAL", "LOCAL", "UNIQUE", "MATERIALIZED",
           "RECURSIVE", "DEFINER"].includes(t.upper)) {
        if (t.upper === "DEFINER") {
          this.next();
          if (this.eatOp("=")) {
            // DEFINER = user | 'user'@'host' | CURRENT_USER
            let definer = this.peek().type === "string"
              ? "'" + String(this.next().decoded ?? "") + "'"
              : this.parseQualifiedName();
            if (this.eatOp("@")) {
              definer += "@" + (this.peek().type === "string"
                ? "'" + String(this.next().decoded ?? "") + "'"
                : this.parseQualifiedName());
            }
            flags.push("DEFINER=" + definer);
          }
          continue;
        }
        flags.push(t.upper);
        this.next();
        continue;
      }
      break;
    }
    const objTok = this.next();
    const object = objTok.upper;
    s.extra = { object, flags };
    if (object === "TABLE") {
      if (this.eatWord("IF")) { this.eatWord("NOT"); this.eatWord("EXISTS"); }
      s.extra.name = this.parseQualifiedName();
      if (this.isOp("(")) {
        this.next();
        s.children.push(...this.parseColumnDefs());
        this.eatOp(")");
      }
      this.consumeRest(s);
      return s;
    }
    if (object === "USER" || object === "ROLE" ||
        object === "LOGIN") {
      if (object === "USER" && this.isWord("MAPPING")) {
        this.next();
        s.extra.object = "USER MAPPING";
        this.consumeRest(s);
        return s;
      }
      if (this.eatWord("IF")) { this.eatWord("NOT"); this.eatWord("EXISTS"); }
      s.extra.name = this.peek().type === "string"
        ? String(this.next().decoded ?? "")
        : this.parseQualifiedName();
      if (this.eatOp("@")) {
        s.extra.host = this.peek().type === "string"
          ? String(this.next().decoded ?? "")
          : this.parseQualifiedName();
      }
      this.consumeRest(s);
      return s;
    }
    if (object === "FUNCTION" || object === "PROCEDURE" ||
        object === "TRIGGER") {
      if (this.eatWord("IF")) { this.eatWord("NOT"); this.eatWord("EXISTS"); }
      s.extra.name = this.parseQualifiedName();
      this.consumeRest(s);
      return s;
    }
    if (object === "VIEW") {
      if (this.eatWord("IF")) { this.eatWord("NOT"); this.eatWord("EXISTS"); }
      s.extra.name = this.parseQualifiedName();
      this.consumeRest(s);
      return s;
    }
    if (object === "POLICY") {
      s.extra.name = this.parseQualifiedName();
      this.eatWord("ON");
      s.extra.table = this.parseQualifiedName();
      this.consumeRest(s);
      return s;
    }
    if (object === "INDEX" || object === "EXTENSION" ||
        object === "SCHEMA" || object === "DATABASE" ||
        object === "SERVER" || object === "TYPE" ||
        object === "DOMAIN" || object === "SEQUENCE" ||
        object === "EVENT" || object === "PUBLICATION" ||
        object === "SUBSCRIPTION" || object === "CAST" ||
        object === "AGGREGATE" || object === "OPERATOR" ||
        object === "COLLATION" || object === "CONVERSION" ||
        object === "PROFILE" || object === "PACKAGE" ||
        object === "TEXT" || object === "FOREIGN") {
      if (this.eatWord("IF")) { this.eatWord("NOT"); this.eatWord("EXISTS"); }
      if (object === "FOREIGN") this.eatWord("TABLE");
      if (object === "TEXT") { this.next(); this.next(); }
      s.extra.name = this.parseQualifiedName();
      this.consumeRest(s);
      return s;
    }
    s.extra.unsupportedObject = object;
    this.diagnostics.push({ line: objTok.line, col: objTok.col,
      message: `unsupported syntax: CREATE ${object} ` +
        "(partial parse)" });
    this.consumeRest(s);
    return s;
  }

  private parseColumnDefs(): SqlNode[] {
    const cols: SqlNode[] = [];
    let guard = 0;
    while (!this.atEof() && !this.isOp(")") && guard++ < 2000) {
      const t = this.peek();
      if (t.type === "word" &&
          ["PRIMARY", "FOREIGN", "UNIQUE", "CHECK",
           "CONSTRAINT", "KEY", "INDEX", "EXCLUDE",
           "LIKE"].includes(t.upper)) {
        const c = node("constraint", t, { word: t.upper });
        // consume to comma at depth 0
        let d = 0;
        while (!this.atEof()) {
          const x = this.peek();
          if (d === 0 && (this.isOp(",") || this.isOp(")"))) break;
          if (x.type === "op" && x.value === "(") d++;
          if (x.type === "op" && x.value === ")") d--;
          const e = this.parseExpr();
          if (e) c.children.push(e);
          else this.next();
        }
        cols.push(c);
      } else if (t.type === "word" || t.type === "qident") {
        const nameTok = this.next();
        const col = node("column", nameTok,
          { name: nameTok.value });
        col.name = nameTok.value;
        // type name(s)
        const typeParts: string[] = [];
        while (this.peek().type === "word" &&
               !["PRIMARY", "NOT", "NULL", "DEFAULT", "UNIQUE",
                 "CHECK", "REFERENCES", "GENERATED", "COLLATE",
                 "CONSTRAINT", "AUTO_INCREMENT", "AUTOINCREMENT",
                 "COMMENT", "ON", "ENCRYPTED"]
                 .includes(this.peek().upper)) {
          typeParts.push(this.next().value);
          if (this.isOp("(")) {
            let d = 0;
            const inner: string[] = [];
            do {
              const x = this.next();
              if (x.type === "op" && x.value === "(") d++;
              if (x.type === "op" && x.value === ")") d--;
              inner.push(x.value);
            } while (!this.atEof() && d > 0);
            typeParts.push(inner.join(""));
          }
          if (this.isOp("[")) {
            this.next(); this.eatOp("]");
            typeParts.push("[]");
          }
          if (typeParts.length >= 3) break;
        }
        col.extra = { name: nameTok.value,
          type: typeParts.join(" ") };
        // column constraints until comma / close
        let d = 0;
        while (!this.atEof()) {
          const x = this.peek();
          if (d === 0 && (this.isOp(",") || this.isOp(")"))) break;
          if (x.type === "op" && x.value === "(") d++;
          if (x.type === "op" && x.value === ")") d--;
          const e = this.parseExpr();
          if (e) col.children.push(e);
          else this.next();
        }
        cols.push(col);
      } else {
        this.next();
      }
      if (!this.eatOp(",")) break;
    }
    return cols;
  }

  private parseAlter(
    mk: (kind: string, extra?: Record<string, unknown>) =>
      SqlStatement,
  ): SqlStatement {
    const s = mk("alter");
    this.next(); // ALTER
    const objTok = this.next();
    s.extra = { object: objTok.upper };
    if (this.eatWord("IF")) this.eatWord("EXISTS");
    if (objTok.upper === "DEFAULT") {
      this.eatWord("PRIVILEGES");
      s.extra.object = "DEFAULT PRIVILEGES";
    }
    s.extra.name = this.parseQualifiedName();
    if (this.eatOp("@")) {
      s.extra.host = this.peek().type === "string"
        ? String(this.next().decoded ?? "")
        : this.parseQualifiedName();
    }
    this.consumeRest(s);
    return s;
  }

  private parseGrant(
    mk: (kind: string, extra?: Record<string, unknown>) =>
      SqlStatement,
    verb: string,
  ): SqlStatement {
    const s = mk(verb === "GRANT" ? "grant" : "revoke",
      { verb });
    this.next();
    const privileges: string[] = [];
    let guard = 0;
    // privileges until ON / TO / FROM at depth 0
    while (!this.atEof() && guard++ < 500) {
      const t = this.peek();
      if (t.type === "word" &&
          ["ON", "TO", "FROM"].includes(t.upper)) break;
      if (t.type === "semi") break;
      if (t.type === "op" && t.value === "(") {
        // column list for a privilege
        let d = 0;
        do {
          const x = this.next();
          if (x.type === "op" && x.value === "(") d++;
          if (x.type === "op" && x.value === ")") d--;
        } while (!this.atEof() && d > 0);
        continue;
      }
      if (t.type === "word" || t.type === "op") {
        if (t.value !== ",") privileges.push(t.upper);
        this.next();
        continue;
      }
      this.next();
    }
    s.extra = { ...(s.extra ?? {}), privileges };
    if (this.eatWord("ON")) {
      // object type words then name: TABLE t / DATABASE d /
      // SCHEMA s / FUNCTION f / *.* / ALL TABLES IN SCHEMA s
      const objWords: string[] = [];
      while (this.peek().type === "word" &&
             ["TABLE", "DATABASE", "SCHEMA", "FUNCTION",
              "PROCEDURE", "SEQUENCE", "TYPE", "DOMAIN",
              "LANGUAGE", "ALL", "TABLES", "SEQUENCES",
              "FUNCTIONS", "IN", "VIEW", "INDEX", "TRIGGER",
              "EVENT", "SERVER", "FOREIGN", "DATA", "WRAPPER",
              "LARGE", "OBJECT", "PARAMETER", "ROLE", "USER"]
               .includes(this.peek().upper)) {
        objWords.push(this.next().upper);
        if (objWords.length > 6) break;
      }
      s.extra.objectType = objWords.join(" ");
      if (this.isOp("*")) {
        this.next();
        let scope = "*";
        if (this.eatOp(".")) {
          scope += "." + (this.isOp("*")
            ? (this.next(), "*") : this.parseQualifiedName());
        }
        s.extra.object = scope;
      } else {
        s.extra.object = this.parseQualifiedName();
        if (this.isOp("(")) {
          let d = 0;
          do {
            const x = this.next();
            if (x.type === "op" && x.value === "(") d++;
            if (x.type === "op" && x.value === ")") d--;
          } while (!this.atEof() && d > 0);
        }
      }
    }
    const grantees: string[] = [];
    if (this.eatWord("TO") || this.eatWord("FROM")) {
      guard = 0;
      while (!this.atEof() && guard++ < 500) {
        const t = this.peek();
        if (t.type === "semi") break;
        if (t.type === "word" &&
            ["WITH", "CASCADE", "RESTRICT", "GRANTED", "AS"]
              .includes(t.upper)) break;
        if (t.type === "string") {
          grantees.push("'" + String(t.decoded ?? "") + "'");
          this.next();
          continue;
        }
        if (t.type === "word" || t.type === "qident" ||
            t.type === "param") {
          let g = t.value;
          this.next();
          if (this.eatOp("@")) {
            g += "@" + (this.peek().type === "string"
              ? "'" + String(this.next().decoded ?? "") + "'"
              : this.parseQualifiedName());
          } else if (this.isOp(".")) {
            this.next();
            g += "." + this.parseQualifiedName();
          }
          grantees.push(g);
          continue;
        }
        this.next();
      }
    }
    s.extra.grantees = grantees;
    this.consumeRest(s);
    return s;
  }

  /* ---- Pratt expression parser ---- */
  parseExpr(minPrec = 0): SqlNode | undefined {
    let left = this.parseUnary();
    if (!left) return undefined;
    for (;;) {
      const t = this.peek();
      // postfix ::cast, [index], .member handled in primary;
      // IS [NOT] NULL/TRUE/FALSE/DISTINCT FROM
      if (t.type === "word" && t.upper === "IS" && minPrec <= 4) {
        this.next();
        const neg = !!this.eatWord("NOT");
        const rhsTok = this.next();
        if (rhsTok.upper === "DISTINCT") {
          this.eatWord("FROM");
          const rhs = this.parseExpr(5);
          const n = node("binary", t,
            { op: neg ? "IS NOT DISTINCT FROM" : "IS DISTINCT FROM" });
          n.children = rhs ? [left, rhs] : [left];
          left = n;
          continue;
        }
        const n = node("binary", t,
          { op: neg ? "IS NOT" : "IS" });
        n.children = [left,
          node("literal", rhsTok, { value: rhsTok.upper })];
        left = n;
        continue;
      }
      if (t.type === "word" &&
          ["AND", "OR"].includes(t.upper)) {
        const prec = t.upper === "OR" ? 1 : 2;
        if (prec < minPrec) break;
        this.next();
        const rhs = this.parseExpr(prec + 1);
        const n = node("binary", t, { op: t.upper });
        n.children = rhs ? [left, rhs] : [left];
        left = n;
        continue;
      }
      if (t.type === "word" &&
          ["LIKE", "ILIKE", "RLIKE", "REGEXP", "SIMILAR"]
            .includes(t.upper) && minPrec <= 4) {
        this.next();
        if (t.upper === "SIMILAR") this.eatWord("TO");
        const rhs = this.parseExpr(5);
        const n = node("binary", t, { op: t.upper });
        n.children = rhs ? [left, rhs] : [left];
        left = n;
        continue;
      }
      if (t.type === "word" && t.upper === "IN" &&
          minPrec <= 4) {
        this.next();
        const n = node("binary", t, { op: "IN" });
        n.children = [left];
        if (this.eatOp("(")) {
          if (this.isWord("SELECT") || this.isWord("WITH")) {
            n.children.push(this.parseStatement(true));
          } else {
            for (;;) {
              const e = this.parseExpr();
              if (e) n.children.push(e);
              if (!this.eatOp(",")) break;
            }
          }
          this.eatOp(")");
        }
        left = n;
        continue;
      }
      if (t.type === "word" && t.upper === "BETWEEN" &&
          minPrec <= 4) {
        this.next();
        const lo = this.parseExpr(5);
        this.eatWord("AND");
        const hi = this.parseExpr(5);
        const n = node("binary", t, { op: "BETWEEN" });
        n.children = [left, ...(lo ? [lo] : []),
          ...(hi ? [hi] : [])];
        left = n;
        continue;
      }
      if (t.type === "word" && t.upper === "NOT" &&
          ["IN", "LIKE", "ILIKE", "BETWEEN"]
            .includes(this.peek(1).upper) && minPrec <= 4) {
        this.next();
        const opTok = this.next();
        const rhs = this.parseExpr(5);
        const n = node("binary", t, { op: "NOT " + opTok.upper });
        n.children = rhs ? [left, rhs] : [left];
        left = n;
        continue;
      }
      if (t.type !== "op") break;
      const prec: Record<string, number> = {
        "||": 6, "=": 4, "<": 4, ">": 4, "<=": 4, ">=": 4,
        "<>": 4, "!=": 4, "+": 7, "-": 7, "*": 8, "/": 8,
        "%": 8, "^": 9, "&": 6, "|": 6, "~": 4, "~*": 4,
        "!~": 4, "!~*": 4, "@>": 5, "<@": 5, "->": 10,
        "->>": 10, "#>": 10, "#>>": 10, ":=": 3,
      };
      const p = prec[t.value];
      if (p === undefined || p < minPrec) break;
      this.next();
      const rhs = this.parseExpr(p + 1);
      const n = node("binary", t, { op: t.value });
      n.children = rhs ? [left, rhs] : [left];
      left = n;
    }
    return left;
  }

  private parseUnary(): SqlNode | undefined {
    const t = this.peek();
    if (t.type === "op" && ["-", "+", "~", "!"].includes(t.value)) {
      this.next();
      const inner = this.parseUnary();
      const n = node("unary", t, { op: t.value });
      if (inner) n.children.push(inner);
      return n;
    }
    if (t.type === "word" && t.upper === "NOT") {
      this.next();
      const inner = this.parseExpr(3);
      const n = node("unary", t, { op: "NOT" });
      if (inner) n.children.push(inner);
      return n;
    }
    if (t.type === "word" && t.upper === "EXISTS") {
      this.next();
      const n = node("exists", t);
      if (this.eatOp("(")) {
        n.children.push(this.parseStatement(true));
        this.eatOp(")");
      }
      return n;
    }
    if (t.type === "word" && t.upper === "CASE") {
      this.next();
      const n = node("case", t);
      // optional operand, WHEN..THEN.., ELSE.., END
      let guard = 0;
      while (!this.atEof() && !this.isWord("END") &&
             guard++ < 500) {
        if (this.isWord("WHEN") || this.isWord("THEN") ||
            this.isWord("ELSE")) {
          const w = this.next();
          const part = node("clause", w, { word: w.upper });
          const e = this.parseExpr();
          if (e) part.children.push(e);
          n.children.push(part);
        } else {
          const e = this.parseExpr();
          if (e) n.children.push(e);
          else this.next();
        }
      }
      this.eatWord("END");
      return n;
    }
    return this.parsePrimary();
  }

  private parsePrimary(): SqlNode | undefined {
    const t = this.peek();
    if (t.type === "string") {
      this.next();
      const n = node("literal", t, {
        value: t.decoded ?? "", literalKind: "string",
        dollarBody: !!t.dollarBody,
      });
      return this.postfix(n);
    }
    if (t.type === "number") {
      this.next();
      return this.postfix(node("literal", t,
        { value: t.value, literalKind: "number" }));
    }
    if (t.type === "param") {
      this.next();
      return this.postfix(node("param", t, { name: t.value }));
    }
    if (t.type === "op" && t.value === "(") {
      const open = this.next();
      if (this.isWord("SELECT") || this.isWord("WITH") ||
          this.isWord("VALUES")) {
        const sub = this.parseStatement(true);
        this.eatOp(")");
        return this.postfix(sub);
      }
      const inner = this.parseExpr();
      const n = node("paren", open);
      if (inner) n.children.push(inner);
      while (this.eatOp(",")) {
        const e = this.parseExpr();
        if (e) n.children.push(e);
        else break;
      }
      this.eatOp(")");
      return this.postfix(n);
    }
    if (t.type === "op" && t.value === "*") {
      this.next();
      return node("star", t);
    }
    if (t.type === "word" || t.type === "qident") {
      if (t.type === "word" && EXPR_STOP.has(t.upper) &&
          !["TRUE", "FALSE", "NULL", "CURRENT_DATE",
            "CURRENT_TIMESTAMP", "CURRENT_USER", "SESSION_USER",
            "USER", "DISTINCT"].includes(t.upper)) {
        return undefined;
      }
      // qualified name / function call
      const nameTok = this.next();
      let name = nameTok.value;
      while (this.isOp(".") &&
             (this.peek(1).type === "word" ||
              this.peek(1).type === "qident" ||
              (this.peek(1).type === "op" &&
               this.peek(1).value === "*"))) {
        this.next();
        const part = this.next();
        name += "." + part.value;
        if (part.value === "*") break;
      }
      if (this.isOp("(")) {
        this.next();
        const fn = node("call", nameTok, { name });
        fn.name = name;
        this.eatWord("DISTINCT");
        let guard = 0;
        while (!this.atEof() && !this.isOp(")") &&
               guard++ < 1000) {
          if (this.isWord("SELECT") || this.isWord("WITH")) {
            fn.children.push(this.parseStatement(true));
          } else {
            const arg = this.parseExpr();
            if (arg) fn.children.push(arg);
            else if (!this.isOp(")") && !this.isOp(",")) {
              // named notation a => b / a := b handled by
              // binary ops; skip stray token
              this.next();
            }
          }
          // interval/keyword args inside calls
          while (this.peek().type === "word" &&
                 ["AS", "IN", "USING", "ORDER", "BY", "ASC",
                  "DESC", "SEPARATOR"].includes(
                    this.peek().upper)) {
            this.next();
            const e = this.parseExpr();
            if (e) fn.children.push(e);
          }
          if (!this.eatOp(",")) break;
        }
        this.eatOp(")");
        // FILTER / OVER window clause
        if (this.eatWord("FILTER")) {
          if (this.eatOp("(")) {
            this.eatWord("WHERE");
            const e = this.parseExpr();
            if (e) fn.children.push(e);
            this.eatOp(")");
          }
        }
        if (this.eatWord("OVER")) {
          if (this.eatOp("(")) {
            let d = 1;
            while (!this.atEof() && d > 0) {
              const x = this.next();
              if (x.type === "op" && x.value === "(") d++;
              if (x.type === "op" && x.value === ")") d--;
            }
          } else if (this.peek().type === "word") {
            this.next();
          }
        }
        return this.postfix(fn);
      }
      const upper = name.toUpperCase();
      if (["TRUE", "FALSE", "NULL"].includes(upper) &&
          !name.includes(".")) {
        return this.postfix(node("literal", nameTok,
          { value: upper, literalKind: "keyword" }));
      }
      const id = node("identifier", nameTok, { name });
      id.name = name;
      return this.postfix(id);
    }
    return undefined;
  }

  private postfix(n: SqlNode): SqlNode {
    for (;;) {
      if (this.isOp("::")) {
        const op = this.next();
        const typeName = this.parseQualifiedName();
        if (this.isOp("(")) {
          let d = 0;
          do {
            const x = this.next();
            if (x.type === "op" && x.value === "(") d++;
            if (x.type === "op" && x.value === ")") d--;
          } while (!this.atEof() && d > 0);
        }
        if (this.isOp("[")) { this.next(); this.eatOp("]"); }
        const cast = node("cast", op, { type: typeName });
        cast.children = [n];
        n = cast;
        continue;
      }
      if (this.isOp("[")) {
        const open = this.next();
        const idx = this.parseExpr();
        this.eatOp("]");
        const sub = node("index", open);
        sub.children = idx ? [n, idx] : [n];
        n = sub;
        continue;
      }
      if (this.peek().type === "word" &&
          ["COLLATE"].includes(this.peek().upper)) {
        this.next();
        this.parseQualifiedName();
        continue;
      }
      break;
    }
    return n;
  }
}

export function walkSql(n: SqlNode,
  visit: (n: SqlNode) => void): void {
  visit(n);
  for (const c of n.children) walkSql(c, visit);
}

const DIALECT_SIGNALS: [SqlDialect, RegExp, string][] = [
  ["postgresql", /\$\d+|::\w|ILIKE|RETURNING|PLPGSQL|CREATE\s+POLICY|ROW\s+LEVEL\s+SECURITY|\$\$|SERIAL\b|JSONB|PG_/i, "PostgreSQL syntax ($n/::/ILIKE/RETURNING/RLS)"],
  ["sqlserver", /\bTOP\s+\(?\d|@\w+\s*(?:=|,|\))|SP_EXECUTESQL|XP_CMDSHELL|\bNVARCHAR\b|\bIDENTITY\s*\(|\[[A-Za-z_][\w ]*\]|\bGO\b/i, "T-SQL syntax (TOP/@var/brackets/sp_executesql)"],
  ["oracle", /\bFROM\s+DUAL\b|CONNECT\s+BY|EXECUTE\s+IMMEDIATE|DBMS_|UTL_|VARCHAR2|NUMBER\s*\(|:\w+\b.*\bINTO\b|CREATE\s+OR\s+REPLACE\s+(?:PROCEDURE|FUNCTION|PACKAGE)/i, "Oracle syntax (DUAL/CONNECT BY/PL-SQL)"],
  ["sqlite", /\bPRAGMA\b|ATTACH\s+DATABASE|WITHOUT\s+ROWID|AUTOINCREMENT|SQLITE_/i, "SQLite syntax (PRAGMA/ATTACH/WITHOUT ROWID)"],
  ["mariadb", /\bMARIADB\b|CREATE\s+(?:OR\s+REPLACE\s+)?SEQUENCE|RETURNING\b[^;]*\bINTO\b/i, "MariaDB markers"],
  ["mysql", /`[^`]+`|ON\s+DUPLICATE\s+KEY|LIMIT\s+\d+\s*,\s*\d+|AUTO_INCREMENT|DELIMITER|ENGINE\s*=|LOAD\s+DATA|INTO\s+OUTFILE/i, "MySQL syntax (backticks/ON DUPLICATE KEY/ENGINE)"],
];

export function detectSqlDialect(code: string,
  filename = ""): { dialect: SqlDialect; evidence: string[] } {
  const base = filename.toLowerCase();
  const evidence: string[] = [];
  const scores = new Map<SqlDialect, number>();
  for (const [dialect, re, label] of DIALECT_SIGNALS) {
    const hits = code.match(new RegExp(re.source, "gi"))?.length ?? 0;
    if (hits) {
      scores.set(dialect, (scores.get(dialect) ?? 0) + hits);
      evidence.push(`${dialect}: ${label} x${hits}`);
    }
  }
  if (/postgres|pgsql|pg_/.test(base)) {
    scores.set("postgresql", (scores.get("postgresql") ?? 0) + 3);
    evidence.push("postgresql: filename hint");
  }
  if (/mysql|mariadb/.test(base)) {
    const d = /mariadb/.test(base) ? "mariadb" : "mysql";
    scores.set(d, (scores.get(d) ?? 0) + 3);
    evidence.push(`${d}: filename hint`);
  }
  if (/sqlite/.test(base)) {
    scores.set("sqlite", (scores.get("sqlite") ?? 0) + 3);
    evidence.push("sqlite: filename hint");
  }
  if (/mssql|sqlserver|tsql/.test(base)) {
    scores.set("sqlserver", (scores.get("sqlserver") ?? 0) + 3);
    evidence.push("sqlserver: filename hint");
  }
  if (/oracle|plsql/.test(base)) {
    scores.set("oracle", (scores.get("oracle") ?? 0) + 3);
    evidence.push("oracle: filename hint");
  }
  let best: SqlDialect = "generic";
  let bestScore = 0;
  for (const [d, s] of scores) {
    if (s > bestScore) { best = d; bestScore = s; }
  }
  // MariaDB without a distinct marker stays MySQL-compatible
  // subset; only claim mariadb on explicit evidence.
  return { dialect: best, evidence };
}

export function isSqlSourceFile(name: string): boolean {
  return /\.(sql|ddl|dml|pgsql|plsql|tsql)$/i.test(name);
}
export function isSqlMigrationFile(name: string): boolean {
  const p = name.replace(/\\/g, "/").toLowerCase();
  const base = p.split("/").pop() ?? "";
  return /(^|\/)(migrations?|db\/migrate|alembic\/versions|prisma\/migrations|flyway|liquibase|changelog)(\/|$)/.test(p) ||
    /^v\d+(?:[._]\d+)*__.*\.sql$/i.test(base) ||
    /^\d{14}_.*\.(rb|py)$/i.test(base) ||
    /(^|\/)migration\.sql$/i.test(p);
}
export function isSqlConfigFile(name: string): boolean {
  const base = (name.split("/").pop() ?? "").toLowerCase();
  const p = name.replace(/\\/g, "/").toLowerCase();
  return [
    "postgresql.conf", "pg_hba.conf", "pg_ident.conf",
    "my.cnf", "mariadb.cnf", "mysql.cnf", "mysqld.cnf",
    "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml",
    "hibernate.cfg.xml", "hibernate.properties",
    "flyway.conf", "liquibase.properties",
    "database.yml", "database.yaml", ".env",
    "settings.py", "schema.prisma", "prisma.schema",
    "appsettings.json", "web.config", "connectionstrings.config",
  ].includes(base) ||
    /(^|\/)(k8s|kubernetes|manifests|deploy)\/.*\.ya?ml$/i.test(p) ||
    /\.env(\.|$)/i.test(base) ||
    /(^|\/)backup[^/]*\.(sh|bash)$/i.test(p) ||
    /(^|\/)[^/]*(backup|dump)[^/]*\.sh$/i.test(p);
}
export function isSqlManifest(name: string): boolean {
  return isSqlConfigFile(name);
}

export function parseSql(code: string, filename = "input.sql",
  dialectHint?: SqlDialect): SqlUnit {
  const { tokens, diagnostics, comments } = lexSql(code);
  const parser = new SqlParser(tokens, filename);
  const statements = parser.parseProgram();
  const detected = detectSqlDialect(code, filename);
  const tables = new Set<string>();
  const placeholders = new Set<string>();
  for (const s of statements) {
    const extra = s.extra ?? {};
    if (typeof extra.table === "string" && extra.table) {
      tables.add(extra.table);
    }
    // CREATE/DROP/ALTER TABLE|VIEW name is a table; other
    // statement names (users, functions) and object keywords
    // are not.
    if ((s.kind === "create" || s.kind === "drop" ||
         s.kind === "alter") &&
        (extra.object === "TABLE" || extra.object === "VIEW") &&
        typeof extra.name === "string" && extra.name) {
      tables.add(extra.name);
    }
    if (s.kind === "grant" || s.kind === "revoke") {
      const obj = String(extra.object ?? "");
      if (/^[\w"]+(\.[\w"*]+)?$/.test(obj) &&
          !/^(TABLE|DATABASE|SCHEMA|FUNCTION|PROCEDURE)$/i
            .test(obj)) {
        tables.add(obj);
      }
    }
    walkSql(s, (n) => {
      if (n.kind === "param") {
        placeholders.add(String(n.extra?.name ?? ""));
      }
    });
    // tables after FROM/JOIN in token stream (AST clause nodes
    // carry the following identifier expression)
    const toks = s.tokens;
    for (let i = 0; i < toks.length - 1; i++) {
      if (toks[i].type === "word" &&
          ["FROM", "JOIN", "INTO", "UPDATE"].includes(toks[i].upper) &&
          (toks[i + 1].type === "word" ||
           toks[i + 1].type === "qident")) {
        tables.add(toks[i + 1].value);
      }
    }
  }
  const isDump = comments.some((c) =>
    /mysqldump|mysql dump|mariadb dump|pg_dump|postgresql database dump|sqlite3.*\.dump|dump completed|host:.*database:/i
      .test(c.text)) ||
    /--\s*(?:mysqldump|mysql dump|mariadb dump|pg_dump)/i
      .test(code.slice(0, 4096)) ||
    /(^|[-_./])dump([-_.]|$)/i.test(filename);
  return {
    filename, code,
    dialect: dialectHint ?? detected.dialect,
    dialectEvidence: detected.evidence,
    statements,
    diagnostics: [...diagnostics, ...parser.diagnostics],
    comments,
    declarations: statements.filter(
      (s) => s.kind !== "unsupported").length,
    tables: [...tables],
    placeholders: [...placeholders],
    isMigration: isSqlMigrationFile(filename),
    isDump,
  };
}

/* ============================ rules ============================ */
export interface SqlRuleMeta {
  id: string; name: LocalizedText; description: LocalizedText;
  severity: Severity; cwe: string; owasp: string; category: string;
  remediation: LocalizedText; falsePositives: string;
  evidenceRequirement: string; references: string; version: string;
}
const OA01 = "OWASP A01:2021 Broken Access Control";
const OA02 = "OWASP A02:2021 Cryptographic Failures";
const OA03 = "OWASP A03:2021 Injection";
const OA04 = "OWASP A04:2021 Insecure Design";
const OA05 = "OWASP A05:2021 Security Misconfiguration";
const OA06 = "OWASP A06:2021 Vulnerable and Outdated Components";
const OA07 = "OWASP A07:2021 Identification and Authentication Failures";
const OA09 = "OWASP A09:2021 Security Logging and Monitoring Failures";

const SQ_FIX: Record<string, LocalizedText> = {
  injection: sqLs("Dynamic SQL-এ মান জোড়া দেবেন না; bind parameter ($1/?/:name/@name) ও identifier-এর জন্য allowlist/format %I ব্যবহার করুন।",
    "Never concatenate values into dynamic SQL; use bind parameters ($1/?/:name/@name) and allowlists/format %I for identifiers."),
  "dynamic-sql": sqLs("Dynamic SQL যতটা সম্ভব এড়িয়ে চলুন; দরকার হলে parameterized EXECUTE/sp_executesql/PREPARE ব্যবহার করুন।",
    "Avoid dynamic SQL where possible; when needed use parameterized EXECUTE/sp_executesql/PREPARE with bound values."),
  privilege: sqLs("সর্বনিম্ন ক্ষমতার নীতি মানুন: নির্দিষ্ট table/column-এ নির্দিষ্ট privilege দিন, PUBLIC/GRANT OPTION/admin role এড়িয়ে চলুন।",
    "Apply least privilege: grant specific privileges on specific objects; avoid PUBLIC, GRANT OPTION and admin roles for app accounts."),
  "auth-config": sqLs("শক্তিশালী password SCRAM/caching_sha2 দিয়ে, secret manager থেকে দিন; literal/weak/default credential রাখবেন না এবং প্রকাশিত মান rotate করুন।",
    "Use strong passwords via SCRAM/caching_sha2 from a secret manager; never keep literal/weak/default credentials and rotate exposed values."),
  config: sqLs("Database config কঠোর করুন: TLS চালু, bind সীমিত interface-এ, trust/skip-grant বন্ধ, secret environment/secret manager-এ।",
    "Harden database config: enable TLS, bind to limited interfaces, disable trust/skip-grant, keep secrets in env/secret manager."),
  "network-exposure": sqLs("Database port public interface-এ প্রকাশ করবেন না; private network/VPN ও host allowlist ব্যবহার করুন।",
    "Do not publish database ports on public interfaces; use private networking/VPN and host allowlists."),
  encryption: sqLs("TLS/at-rest encryption চালু করুন, দুর্বল hash (MD5/SHA1) বাদ দিয়ে bcrypt/Argon2 ও আধুনিক cipher ব্যবহার করুন, key literal রাখবেন না।",
    "Enable TLS/at-rest encryption, replace weak hashes (MD5/SHA1) with bcrypt/Argon2 and modern ciphers, never hardcode keys."),
  migration: sqLs("Migration reversible ও নিরাপদ রাখুন: destructive change-এর আগে backup, raw SQL-এ parameter, FK/RLS check আবার চালু করুন।",
    "Keep migrations reversible and safe: back up before destructive changes, parameterize raw SQL, re-enable FK/RLS checks."),
  backup: sqLs("Backup encrypt করুন, password command line-এ দেবেন না, private path-এ রাখুন এবং retention/rotation রাখুন।",
    "Encrypt backups, never put passwords on the command line, store them on private paths and keep retention/rotation."),
  core: sqLs("Secret code/SQL/config থেকে সরিয়ে environment/secret manager-এ রাখুন এবং প্রকাশিত মান rotate করুন।",
    "Move secrets out of code/SQL/config into environment/secret manager and rotate exposed values."),
  destructive: sqLs("Destructive statement production-এ চালানোর আগে backup ও WHERE/শর্ত যাচাই করুন; সম্ভব হলে soft-delete/rename ব্যবহার করুন।",
    "Verify backup and WHERE/conditions before destructive statements in production; prefer soft-delete/rename where possible."),
  exposure: sqLs("Sensitive column/table-এর access সীমিত করুন, password hash আকারে রাখুন, view/grant-এ sensitive field প্রকাশ করবেন না।",
    "Limit access to sensitive columns/tables, store passwords hashed, and never expose sensitive fields through views/grants."),
  dependency: sqLs("Database product version হালনাগাদ রাখুন এবং imported advisory অনুযায়ী patch করুন; version config-এ স্পষ্ট pin করুন।",
    "Keep the database product updated and patch per imported advisories; pin versions explicitly in config."),
};
const SQ_OWASP: Record<string, string> = {
  injection: OA03, "dynamic-sql": OA03, privilege: OA01,
  "auth-config": OA07, config: OA05, "network-exposure": OA05,
  encryption: OA02, migration: OA04, backup: OA05, core: OA02,
  destructive: OA04, exposure: OA01, dependency: OA06,
};

type SqRuleRow = [string, string, Severity, string, string, string];
const SQL_RULE_ROWS: SqRuleRow[] = [
  ["SRC-001", "core", "HIGH", "CWE-798",
    "Hardcoded secret assigned in SQL/config text (value redacted)",
    "SQL/config text-এ hardcoded secret বসানো (মান লুকানো)"],
  ["SRC-002", "core", "CRITICAL", "CWE-798",
    "Private key / cloud key material in SQL/config text (redacted)",
    "SQL/config text-এ private/cloud key (লুকানো)"],
  ["SRC-040", "destructive", "HIGH", "CWE-693",
    "DROP TABLE/DATABASE or TRUNCATE TABLE statement",
    "DROP TABLE/DATABASE বা TRUNCATE TABLE statement"],
  ["SRC-041", "privilege", "HIGH", "CWE-250",
    "GRANT ALL privileges or xp_cmdshell use",
    "GRANT ALL privilege বা xp_cmdshell ব্যবহার"],
  ["SRC-042", "injection", "MEDIUM", "CWE-89",
    "Injection-style SQL pattern (tautology / UNION SELECT literal)",
    "Injection-জাতীয় SQL pattern (tautology / UNION SELECT literal)"],
  ["SRC-043", "destructive", "HIGH", "CWE-693",
    "DELETE/UPDATE without a WHERE clause",
    "WHERE clause ছাড়া DELETE/UPDATE"],
  ["SQL-101", "dynamic-sql", "HIGH", "CWE-89",
    "PL/pgSQL EXECUTE with concatenated/format %s dynamic SQL",
    "Concatenated/format %s dynamic SQL দিয়ে PL/pgSQL EXECUTE"],
  ["SQL-102", "dynamic-sql", "HIGH", "CWE-89",
    "MySQL PREPARE from concatenated/built string",
    "Concatenated/বানানো string থেকে MySQL PREPARE"],
  ["SQL-103", "dynamic-sql", "HIGH", "CWE-89",
    "sp_executesql / EXEC with concatenated T-SQL string",
    "Concatenated T-SQL string দিয়ে sp_executesql / EXEC"],
  ["SQL-104", "dynamic-sql", "HIGH", "CWE-89",
    "Oracle EXECUTE IMMEDIATE / DBMS_SQL with concatenated SQL",
    "Concatenated SQL দিয়ে Oracle EXECUTE IMMEDIATE / DBMS_SQL"],
  ["SQL-105", "dynamic-sql", "HIGH", "CWE-89",
    "SQL string built by concatenation into a variable (dynamic SQL)",
    "Variable-এ concatenation দিয়ে বানানো SQL string (dynamic SQL)"],
  ["SQL-106", "privilege", "CRITICAL", "CWE-78",
    "xp_cmdshell enabled via sp_configure",
    "sp_configure দিয়ে xp_cmdshell চালু করা"],
  ["SQL-107", "exposure", "HIGH", "CWE-22",
    "LOAD_FILE reads a server file into a query result",
    "LOAD_FILE server file query result-এ পড়ে"],
  ["SQL-108", "exposure", "HIGH", "CWE-73",
    "SELECT ... INTO OUTFILE/DUMPFILE writes a server file",
    "SELECT ... INTO OUTFILE/DUMPFILE server file লেখে"],
  ["SQL-109", "privilege", "CRITICAL", "CWE-78",
    "COPY ... TO/FROM PROGRAM runs an operating-system command",
    "COPY ... TO/FROM PROGRAM operating-system command চালায়"],
  ["SQL-110", "exposure", "HIGH", "CWE-22",
    "PostgreSQL file-access function (pg_read_file/lo_export/dblink)",
    "PostgreSQL file-access function (pg_read_file/lo_export/dblink)"],
  ["SQL-111", "privilege", "HIGH", "CWE-78",
    "Oracle UTL_FILE / DBMS_SCHEDULER / UTL_TCP dangerous package use",
    "Oracle UTL_FILE / DBMS_SCHEDULER / UTL_TCP বিপজ্জনক package ব্যবহার"],
  ["SQL-112", "exposure", "MEDIUM", "CWE-22",
    "SQLite ATTACH DATABASE with a filesystem path",
    "Filesystem path দিয়ে SQLite ATTACH DATABASE"],
  ["SQL-113", "config", "HIGH", "CWE-693",
    "SQLite PRAGMA writable_schema=ON allows schema tampering",
    "SQLite PRAGMA writable_schema=ON schema tampering অনুমোদন করে"],
  ["SQL-114", "exposure", "HIGH", "CWE-22",
    "LOAD DATA INFILE reads a file into a table (LOCAL variant noted)",
    "LOAD DATA INFILE file table-এ পড়ে (LOCAL variant উল্লেখসহ)"],
  ["SQL-115", "auth-config", "HIGH", "CWE-798",
    "Literal credential comparison in WHERE (password = '…', redacted)",
    "WHERE-এ literal credential তুলনা (password = '…', লুকানো)"],
  ["SQL-116", "exposure", "LOW", "CWE-359",
    "SELECT * from a sensitive table (users/accounts/payments) — observation",
    "Sensitive table (users/accounts/payments) থেকে SELECT * — observation"],
  ["SQL-117", "exposure", "MEDIUM", "CWE-256",
    "Sensitive column stored as plaintext type (password/credit_card/ssn text)",
    "Sensitive column plaintext type-এ সংরক্ষিত (password/credit_card/ssn text)"],
  ["SQL-118", "exposure", "LOW", "CWE-359",
    "Temporary table with sensitive name/columns and no ON COMMIT DROP — observation",
    "ON COMMIT DROP ছাড়া sensitive নাম/column-এর temporary table — observation"],
  ["SQL-119", "privilege", "HIGH", "CWE-426",
    "SECURITY DEFINER function without SET search_path (privilege escalation)",
    "SET search_path ছাড়া SECURITY DEFINER function (privilege escalation)"],
  ["SQL-120", "auth-config", "HIGH", "CWE-798",
    "Database user/role/login created with a literal password (redacted)",
    "Literal password দিয়ে database user/role/login তৈরি (লুকানো)"],
  ["SQL-121", "privilege", "HIGH", "CWE-250",
    "Role granted SUPERUSER/CREATEDB/CREATEROLE/BYPASSRLS/REPLICATION",
    "Role-কে SUPERUSER/CREATEDB/CREATEROLE/BYPASSRLS/REPLICATION দেওয়া"],
  ["SQL-122", "privilege", "HIGH", "CWE-250",
    "GRANT ... WITH GRANT OPTION / WITH ADMIN OPTION (re-grantable)",
    "GRANT ... WITH GRANT OPTION / WITH ADMIN OPTION (আবার grant করা যায়)"],
  ["SQL-123", "privilege", "HIGH", "CWE-732",
    "Privileges granted TO PUBLIC beyond plain SELECT on a non-sensitive object",
    "Non-sensitive object-এ plain SELECT-এর বেশি privilege TO PUBLIC grant"],
  ["SQL-124", "privilege", "HIGH", "CWE-250",
    "MySQL dangerous privilege granted (SUPER/FILE/PROCESS/SHUTDOWN)",
    "MySQL বিপজ্জনক privilege grant (SUPER/FILE/PROCESS/SHUTDOWN)"],
  ["SQL-125", "privilege", "HIGH", "CWE-250",
    "SQL Server sysadmin/db_owner/serveradmin role membership granted",
    "SQL Server sysadmin/db_owner/serveradmin role membership grant"],
  ["SQL-126", "privilege", "HIGH", "CWE-250",
    "Oracle DBA / SYSDBA / SYSOPER granted",
    "Oracle DBA / SYSDBA / SYSOPER grant"],
  ["SQL-127", "privilege", "HIGH", "CWE-732",
    "CREATE granted on public schema to PUBLIC (object-creation abuse)",
    "Public schema-তে PUBLIC-কে CREATE grant (object-creation abuse)"],
  ["SQL-128", "privilege", "MEDIUM", "CWE-732",
    "Object ownership assigned to a superuser/admin account (postgres/root/sa/sys)",
    "Superuser/admin account-কে (postgres/root/sa/sys) object ownership দেওয়া"],
  ["SQL-129", "privilege", "MEDIUM", "CWE-284",
    "Row Level Security disabled, or enabled with no policy in supplied files",
    "Row Level Security বন্ধ, অথবা সরবরাহ করা ফাইলে policy ছাড়া চালু"],
  ["SQL-130", "encryption", "HIGH", "CWE-916",
    "Weak hash for passwords (MD5()/SHA1()/PASSWORD()/OLD_PASSWORD())",
    "Password-এর জন্য দুর্বল hash (MD5()/SHA1()/PASSWORD()/OLD_PASSWORD())"],
  ["SQL-131", "encryption", "MEDIUM", "CWE-338",
    "RAND()/DBMS_RANDOM used for a token/security value",
    "Token/security মানের জন্য RAND()/DBMS_RANDOM ব্যবহার"],
  ["SQL-132", "config", "LOW", "CWE-400",
    "SLEEP/BENCHMARK/PG_SLEEP/WAITFOR delay function in SQL — observation",
    "SQL-এ SLEEP/BENCHMARK/PG_SLEEP/WAITFOR delay function — observation"],
  ["SQL-133", "dynamic-sql", "HIGH", "CWE-89",
    "Dynamic ORDER BY / identifier built by concatenation or format %s",
    "Concatenation বা format %s দিয়ে বানানো dynamic ORDER BY / identifier"],
  ["SQL-134", "exposure", "HIGH", "CWE-359",
    "View exposes sensitive columns (password/token/secret) from a user table",
    "View user table থেকে sensitive column (password/token/secret) প্রকাশ করে"],
  ["SQL-135", "privilege", "HIGH", "CWE-250",
    "MySQL DEFINER is root/wildcard host with SQL SECURITY DEFINER",
    "SQL SECURITY DEFINER-সহ MySQL DEFINER root/wildcard host"],
  ["SQL-136", "auth-config", "MEDIUM", "CWE-284",
    "Database account with wildcard host ('user'@'%')",
    "Wildcard host-সহ database account ('user'@'%')"],
  ["SQL-137", "auth-config", "HIGH", "CWE-798",
    "Default admin login enabled/password set (sa/root/SYSTEM)",
    "Default admin login চালু/password সেট (sa/root/SYSTEM)"],
  ["SQL-138", "auth-config", "MEDIUM", "CWE-284",
    "Locked/default account unlocked or enabled (ACCOUNT UNLOCK / ENABLE)",
    "Locked/default account unlock বা enable করা (ACCOUNT UNLOCK / ENABLE)"],
  ["SQL-139", "encryption", "MEDIUM", "CWE-327",
    "pgcrypto crypt() with md5 salt / weak algorithm",
    "md5 salt / দুর্বল algorithm দিয়ে pgcrypto crypt()"],
  ["SQL-140", "encryption", "HIGH", "CWE-321",
    "Hardcoded encryption key literal in AES_ENCRYPT/ENCRYPT-style call",
    "AES_ENCRYPT/ENCRYPT-জাতীয় call-এ hardcoded encryption key literal"],
  ["SQL-141", "exposure", "HIGH", "CWE-359",
    "Plaintext-looking password literal inserted into a user/credential table",
    "User/credential table-এ plaintext-জাতীয় password literal insert"],
  ["SQL-142", "destructive", "CRITICAL", "CWE-693",
    "DROP DATABASE/SCHEMA (CASCADE noted) destructive statement",
    "DROP DATABASE/SCHEMA (CASCADE উল্লেখসহ) destructive statement"],
  ["SQL-143", "destructive", "MEDIUM", "CWE-693",
    "ALTER TABLE ... DROP COLUMN (data-loss; migration context escalates)",
    "ALTER TABLE ... DROP COLUMN (data-loss; migration context-এ গুরুতর)"],
  ["SQL-144", "destructive", "HIGH", "CWE-693",
    "DELETE/UPDATE with tautology WHERE (1=1 / TRUE) affects every row",
    "Tautology WHERE (1=1 / TRUE) দিয়ে DELETE/UPDATE সব row-তে প্রভাব ফেলে"],
  ["SQL-145", "privilege", "HIGH", "CWE-78",
    "Untrusted procedural language extension (plpythonu/plperlu/plsh)",
    "Untrusted procedural language extension (plpythonu/plperlu/plsh)"],
  ["SQL-146", "config", "HIGH", "CWE-319",
    "Server setting weakened in SQL (ssl=off / local_infile=1 / secure_file_priv='')",
    "SQL-এ server setting দুর্বল করা (ssl=off / local_infile=1 / secure_file_priv='')"],
  ["SQL-147", "config", "LOW", "CWE-693",
    "Strict SQL mode disabled (sql_mode='' / ANSI_QUOTES-only) — observation",
    "Strict SQL mode বন্ধ (sql_mode='' / শুধু ANSI_QUOTES) — observation"],
  ["SQL-148", "auth-config", "CRITICAL", "CWE-521",
    "Database user created with an empty password",
    "খালি password দিয়ে database user তৈরি"],
  ["SQL-149", "auth-config", "MEDIUM", "CWE-521",
    "Oracle profile with unlimited password lifetime / failed-login attempts",
    "Unlimited password lifetime / failed-login attempts-সহ Oracle profile"],
  ["SQL-150", "auth-config", "HIGH", "CWE-521",
    "SQL Server login with CHECK_POLICY=OFF or CHECK_EXPIRATION=OFF",
    "CHECK_POLICY=OFF বা CHECK_EXPIRATION=OFF-সহ SQL Server login"],
  ["SQL-151", "auth-config", "MEDIUM", "CWE-327",
    "password_encryption set to md5 (weak password hashing)",
    "password_encryption md5 সেট করা (দুর্বল password hashing)"],
  ["SQL-152", "config", "LOW", "CWE-693",
    "SQLite durability/integrity pragma weakened (journal_mode/synchronous/foreign_keys OFF)",
    "SQLite durability/integrity pragma দুর্বল করা (journal_mode/synchronous/foreign_keys OFF)"],
  ["SQL-153", "config", "INFO", "CWE-20",
    "Unsupported SQL syntax — labelled partial parse, not silently interpreted",
    "Unsupported SQL syntax — labelled partial parse, নীরবে ব্যাখ্যা করা হয়নি"],
  ["SQL-154", "privilege", "MEDIUM", "CWE-732",
    "Write privilege (INSERT/UPDATE/DELETE) granted on audit/log table",
    "Audit/log table-এ write privilege (INSERT/UPDATE/DELETE) grant"],
  ["SQL-155", "privilege", "HIGH", "CWE-693",
    "Triggers/constraints bypassed (DISABLE TRIGGER ALL / session_replication_role)",
    "Trigger/constraint bypass (DISABLE TRIGGER ALL / session_replication_role)"],
  ["SQL-156", "privilege", "HIGH", "CWE-284",
    "SET row_security = off bypasses Row Level Security",
    "SET row_security = off Row Level Security bypass করে"],
  ["SQL-157", "privilege", "HIGH", "CWE-250",
    "Stored procedure EXECUTE AS OWNER/dbo (privilege elevation surface)",
    "Stored procedure EXECUTE AS OWNER/dbo (privilege elevation surface)"],
  ["SQL-158", "privilege", "HIGH", "CWE-732",
    "EXECUTE on dangerous Oracle package granted to PUBLIC (UTL_FILE/DBMS_*)",
    "বিপজ্জনক Oracle package-এ PUBLIC-কে EXECUTE grant (UTL_FILE/DBMS_*)"],
  ["SQL-159", "core", "HIGH", "CWE-798",
    "Foreign server / FDW options contain a literal password (redacted)",
    "Foreign server / FDW option-এ literal password (লুকানো)"],
  ["SQL-160", "core", "HIGH", "CWE-798",
    "dblink connection string with literal password (redacted)",
    "Literal password-সহ dblink connection string (লুকানো)"],
  ["DBCFG-201", "network-exposure", "HIGH", "CWE-668",
    "PostgreSQL listen_addresses='*' binds every interface",
    "PostgreSQL listen_addresses='*' সব interface-এ bind করে"],
  ["DBCFG-202", "encryption", "HIGH", "CWE-319",
    "PostgreSQL ssl=off disables TLS",
    "PostgreSQL ssl=off TLS বন্ধ করে"],
  ["DBCFG-203", "auth-config", "MEDIUM", "CWE-327",
    "PostgreSQL password_encryption=md5 in config",
    "Config-এ PostgreSQL password_encryption=md5"],
  ["DBCFG-204", "config", "LOW", "CWE-532",
    "PostgreSQL log_statement=all may log sensitive values — observation",
    "PostgreSQL log_statement=all sensitive মান log করতে পারে — observation"],
  ["DBCFG-205", "auth-config", "CRITICAL", "CWE-287",
    "pg_hba.conf trust authentication (no password required)",
    "pg_hba.conf trust authentication (password লাগে না)"],
  ["DBCFG-206", "network-exposure", "HIGH", "CWE-668",
    "pg_hba.conf allows host connections from 0.0.0.0/0 or ::0/0",
    "pg_hba.conf 0.0.0.0/0 বা ::0/0 থেকে host connection অনুমোদন করে"],
  ["DBCFG-207", "auth-config", "MEDIUM", "CWE-327",
    "pg_hba.conf md5 password authentication (prefer scram-sha-256)",
    "pg_hba.conf md5 password authentication (scram-sha-256 ভালো)"],
  ["DBCFG-208", "auth-config", "MEDIUM", "CWE-287",
    "pg_hba.conf host ident authentication (spoofable identity)",
    "pg_hba.conf host ident authentication (spoof করা যায় এমন identity)"],
  ["DBCFG-209", "network-exposure", "HIGH", "CWE-668",
    "MySQL/MariaDB bind-address=0.0.0.0/:: binds every interface",
    "MySQL/MariaDB bind-address=0.0.0.0/:: সব interface-এ bind করে"],
  ["DBCFG-210", "auth-config", "CRITICAL", "CWE-287",
    "MySQL skip-grant-tables disables authentication entirely",
    "MySQL skip-grant-tables authentication সম্পূর্ণ বন্ধ করে"],
  ["DBCFG-211", "config", "HIGH", "CWE-22",
    "MySQL secure_file_priv empty/root allows server file read/write",
    "MySQL secure_file_priv খালি/root server file read/write অনুমোদন করে"],
  ["DBCFG-212", "config", "MEDIUM", "CWE-22",
    "MySQL local_infile=1 enables LOAD DATA LOCAL file disclosure",
    "MySQL local_infile=1 LOAD DATA LOCAL file disclosure চালু করে"],
  ["DBCFG-213", "encryption", "HIGH", "CWE-319",
    "MySQL TLS not required (require_secure_transport=OFF / ssl=0)",
    "MySQL TLS বাধ্যতামূলক নয় (require_secure_transport=OFF / ssl=0)"],
  ["DBCFG-214", "config", "LOW", "CWE-532",
    "MySQL general_log enabled may record sensitive queries — observation",
    "MySQL general_log চালু sensitive query record করতে পারে — observation"],
  ["DBCFG-215", "auth-config", "LOW", "CWE-327",
    "mysql_native_password default authentication plugin — observation",
    "mysql_native_password default authentication plugin — observation"],
  ["DBCFG-216", "core", "HIGH", "CWE-798",
    "Database connection string embeds a literal password (redacted)",
    "Database connection string-এ literal password বসানো (লুকানো)"],
  ["DBCFG-217", "encryption", "HIGH", "CWE-319",
    "Database connection disables TLS/certificate verification",
    "Database connection TLS/certificate verification বন্ধ করে"],
  ["DBCFG-218", "auth-config", "MEDIUM", "CWE-250",
    "Application connects as database admin (postgres/root/sa/SYSTEM)",
    "Application database admin হিসেবে connect করে (postgres/root/sa/SYSTEM)"],
  ["DBCFG-219", "config", "MEDIUM", "CWE-693",
    "Hibernate hbm2ddl auto create/create-drop/update (schema destruction risk)",
    "Hibernate hbm2ddl auto create/create-drop/update (schema destruction ঝুঁকি)"],
  ["DBCFG-220", "config", "LOW", "CWE-532",
    "ORM SQL logging enabled (show_sql/logging) may leak sensitive values",
    "ORM SQL logging চালু (show_sql/logging) sensitive মান ফাঁস করতে পারে"],
  ["DBCFG-221", "core", "HIGH", "CWE-798",
    "Django DATABASES password literal in settings (redacted)",
    "Settings-এ Django DATABASES password literal (লুকানো)"],
  ["DBCFG-222", "core", "MEDIUM", "CWE-798",
    ".env file contains a literal database password (ensure not committed, redacted)",
    ".env ফাইলে literal database password আছে (commit না করা নিশ্চিত করুন, লুকানো)"],
  ["DBCFG-223", "core", "HIGH", "CWE-798",
    "Rails database.yml password literal (redacted)",
    "Rails database.yml password literal (লুকানো)"],
  ["DBCFG-224", "core", "HIGH", "CWE-798",
    "Prisma datasource url contains a literal password (redacted)",
    "Prisma datasource url-এ literal password আছে (লুকানো)"],
  ["DBCFG-225", "config", "HIGH", "CWE-693",
    "TypeORM synchronize:true auto-alters schema (production data-loss risk)",
    "TypeORM synchronize:true নিজে schema বদলায় (production data-loss ঝুঁকি)"],
  ["DBCFG-226", "encryption", "HIGH", "CWE-295",
    "ORM/driver TLS rejectUnauthorized:false accepts any certificate",
    "ORM/driver TLS rejectUnauthorized:false যেকোনো certificate গ্রহণ করে"],
  ["DBCFG-227", "network-exposure", "HIGH", "CWE-668",
    "Docker Compose publishes a database port on all interfaces",
    "Docker Compose সব interface-এ database port publish করে"],
  ["DBCFG-228", "core", "HIGH", "CWE-798",
    "Docker Compose database password literal (POSTGRES/MYSQL_*, redacted)",
    "Docker Compose database password literal (POSTGRES/MYSQL_*, লুকানো)"],
  ["DBCFG-229", "config", "HIGH", "CWE-250",
    "Docker Compose database service runs privileged / SYS_ADMIN",
    "Docker Compose database service privileged / SYS_ADMIN-এ চলে"],
  ["DBCFG-230", "dependency", "LOW", "CWE-1104",
    "Docker Compose database image unpinned (latest/no tag) — observation",
    "Docker Compose database image unpinned (latest/tag নেই) — observation"],
  ["DBCFG-231", "core", "HIGH", "CWE-798",
    "Kubernetes Secret stringData contains a literal password (redacted)",
    "Kubernetes Secret stringData-তে literal password আছে (লুকানো)"],
  ["DBCFG-232", "network-exposure", "HIGH", "CWE-668",
    "Kubernetes database Service exposed as LoadBalancer/NodePort",
    "Kubernetes database Service LoadBalancer/NodePort হিসেবে প্রকাশিত"],
  ["DBCFG-233", "core", "HIGH", "CWE-798",
    "Kubernetes env value contains a literal database password (redacted)",
    "Kubernetes env value-তে literal database password আছে (লুকানো)"],
  ["DBCFG-234", "config", "HIGH", "CWE-250",
    "Kubernetes database container privileged / runAsUser 0",
    "Kubernetes database container privileged / runAsUser 0"],
  ["DBCFG-235", "exposure", "MEDIUM", "CWE-359",
    "SQLite database file under a public/webroot/static path",
    "Public/webroot/static path-এর নিচে SQLite database file"],
  ["DBCFG-236", "auth-config", "MEDIUM", "CWE-287",
    "MongoDB connection string without credentials — observation (out of SQL scope)",
    "Credentials ছাড়া MongoDB connection string — observation (SQL scope-এর বাইরে)"],
  ["DBCFG-237", "backup", "MEDIUM", "CWE-359",
    "Database backup path under a public/webroot directory",
    "Public/webroot directory-র নিচে database backup path"],
  ["DBCFG-238", "core", "HIGH", "CWE-798",
    "Hardcoded fallback database password for env lookup (redacted)",
    "Env lookup-এর জন্য hardcoded fallback database password (লুকানো)"],
  ["DBCFG-239", "config", "LOW", "CWE-693",
    "SQLite journal/synchronous OFF in config (durability) — observation",
    "Config-এ SQLite journal/synchronous OFF (durability) — observation"],
  ["DBCFG-240", "dependency", "HIGH", "CWE-1035",
    "Database product version in config matches imported advisory intel",
    "Config-এর database product version imported advisory intel-এর সাথে মেলে"],
  ["MIG-301", "migration", "HIGH", "CWE-693",
    "Migration drops a column (destructive; verify backup/reversibility)",
    "Migration column drop করে (destructive; backup/reversibility যাচাই করুন)"],
  ["MIG-302", "migration", "CRITICAL", "CWE-693",
    "Migration drops a table (destructive)",
    "Migration table drop করে (destructive)"],
  ["MIG-303", "migration", "HIGH", "CWE-693",
    "Migration truncates a table (destructive)",
    "Migration table truncate করে (destructive)"],
  ["MIG-304", "migration", "HIGH", "CWE-693",
    "Migration DELETE/UPDATE without WHERE (all rows)",
    "WHERE ছাড়া migration DELETE/UPDATE (সব row)"],
  ["MIG-305", "migration", "HIGH", "CWE-89",
    "Migration raw SQL built with interpolation/concatenation",
    "Interpolation/concatenation দিয়ে বানানো migration raw SQL"],
  ["MIG-306", "migration", "LOW", "CWE-693",
    "Migration appears irreversible (no down/reverse for destructive change)",
    "Migration irreversible মনে হচ্ছে (destructive change-এর down/reverse নেই)"],
  ["MIG-307", "backup", "HIGH", "CWE-798",
    "Backup script puts a database password on the command line (redacted)",
    "Backup script command line-এ database password দেয় (লুকানো)"],
  ["MIG-308", "backup", "HIGH", "CWE-359",
    "Backup dump written to a public/webroot path",
    "Backup dump public/webroot path-এ লেখা"],
  ["MIG-309", "backup", "MEDIUM", "CWE-311",
    "Database dump produced without encryption in backup script — observation",
    "Backup script-এ encryption ছাড়া database dump তৈরি — observation"],
  ["MIG-310", "backup", "HIGH", "CWE-359",
    "Dump file contains sensitive INSERTs (user/password table, values redacted)",
    "Dump ফাইলে sensitive INSERT আছে (user/password table, মান লুকানো)"],
  ["MIG-311", "backup", "HIGH", "CWE-359",
    "Dump contains database account/credential table data (mysql.user/pg_authid)",
    "Dump-এ database account/credential table data আছে (mysql.user/pg_authid)"],
  ["MIG-312", "backup", "LOW", "CWE-693",
    "Backup script has no retention/rotation cleanup — observation",
    "Backup script-এ retention/rotation cleanup নেই — observation"],
  ["MIG-313", "migration", "MEDIUM", "CWE-693",
    "Migration disables FK/constraint checks without re-enabling in the file",
    "ফাইলে আবার চালু না করে migration FK/constraint check বন্ধ করে"],
  ["MIG-314", "migration", "MEDIUM", "CWE-256",
    "Migration adds a sensitive plaintext column (password/token/secret text)",
    "Migration sensitive plaintext column যোগ করে (password/token/secret text)"],
  ["MIG-315", "backup", "MEDIUM", "CWE-732",
    "Backup dump made world-readable (chmod 644/777 or umask 0)",
    "Backup dump সবার পড়ার মতো করা (chmod 644/777 বা umask 0)"],
  ["MIG-316", "backup", "MEDIUM", "CWE-250",
    "Backup/restore script connects as database superuser (root/postgres/sa)",
    "Backup/restore script database superuser হিসেবে connect করে (root/postgres/sa)"],
  ["MIG-317", "migration", "HIGH", "CWE-284",
    "Migration disables Row Level Security / drops audit structures",
    "Migration Row Level Security বন্ধ করে / audit structure drop করে"],
  ["MIG-318", "migration", "HIGH", "CWE-256",
    "Data migration sets a plaintext password literal (redacted)",
    "Data migration plaintext password literal সেট করে (লুকানো)"],
  ["MIG-319", "core", "HIGH", "CWE-798",
    "Flyway/Liquibase config contains a literal database password (redacted)",
    "Flyway/Liquibase config-এ literal database password আছে (লুকানো)"],
  ["MIG-320", "migration", "CRITICAL", "CWE-693",
    "Flyway clean enabled / cleanOnValidationError (drops all objects)",
    "Flyway clean চালু / cleanOnValidationError (সব object drop করে)"],
];

function sqRule(row: SqRuleRow): SqlRuleMeta {
  const [id, category, severity, cwe, en, bn] = row;
  return {
    id,
    name: sqLs(bn, en),
    description: sqLs(bn, en),
    severity, cwe,
    owasp: SQ_OWASP[category] ?? OA05,
    category,
    remediation: SQ_FIX[category] ?? SQ_FIX.config,
    falsePositives:
      "Evidence-based: dialect, statement structure, literal/" +
      "placeholder and config context are required; a SQL file " +
      "alone rarely proves exploitability, so absence/context " +
      "findings are POTENTIAL/OBSERVATION and parameterized " +
      "queries ($1/?/:name/@name), bound EXECUTE ... USING, " +
      "sp_executesql parameters, scram-sha-256, ssl=on and " +
      "env/secret references are recognized as safe.",
    evidenceRequirement:
      "File, line, column, redacted SQL/config evidence and " +
      "the detected dialect; credentials are never shown.",
    references:
      "OWASP SQL Injection Prevention Cheat Sheet; PostgreSQL/" +
      "MySQL/MariaDB/SQLite/SQL Server/Oracle security docs; " +
      "CWE database; NVD/OSV/GitHub Advisory data (imported " +
      "intel only).",
    version: SQL_RULE_VERSION,
  };
}
export const SQL_RULES: SqlRuleMeta[] = SQL_RULE_ROWS.map(sqRule);
export const SQL_RULE_MAP =
  new Map(SQL_RULES.map((r) => [r.id, r]));

/** ORM/application SQL-injection audit of the existing
 * language engines (verified against rule registries and
 * their phase test suites). SQL Phase 54 correlates these
 * CWE-89 findings; it does not duplicate them. */
export interface OrmAuditEntry {
  orm: string; engine: string; ruleIds: string[];
  tested: boolean; note: string;
}
export const ORM_AUDIT: OrmAuditEntry[] = [
  { orm: "JDBC / JPA / Hibernate (Java)", engine: "java.ts (Phase 42)",
    ruleIds: ["SRC-050", "SRC-058"], tested: true,
    note: "Concatenated/tainted query detection; no dedicated Hibernate HQL rule — covered by generic taint sink." },
  { orm: "Room / SQLite (Kotlin)", engine: "kotlin.ts (Phase 43)",
    ruleIds: ["SRC-058", "SRC-060", "KOTLIN-104"], tested: true,
    note: "rawQuery/execSQL interpolation and dynamic Room query." },
  { orm: "JS/TS clients (pg/mysql/Sequelize/Knex/TypeORM/Prisma)",
    engine: "jsts.ts (Phase 44)", ruleIds: ["SRC-022"], tested: true,
    note: "Generic query/execute interpolation; prisma.$queryRaw tagged template recognized parameterized-safe. No dedicated TypeORM/Knex/Sequelize rule claimed." },
  { orm: "SQLAlchemy / Django ORM / DB-API (Python)",
    engine: "python.ts (Phase 45)", ruleIds: ["SRC-030", "DJ-205"],
    tested: true,
    note: "execute() string construction + Django raw/extra; SQLAlchemy text() covered by generic sink, no dedicated rule claimed." },
  { orm: "PDO / Eloquent / Doctrine (PHP)", engine: "php.ts (Phase 46)",
    ruleIds: ["SRC-010", "LV-203", "SF-215", "WP-221"], tested: true,
    note: "PDO/query interpolation, Laravel/Symfony/WordPress raw SQL rules." },
  { orm: "database/sql (Go)", engine: "go.ts (Phase 47)",
    ruleIds: ["SRC-090"], tested: true,
    note: "fmt.Sprintf/concatenated SQL into Query/Exec; GORM/sqlx not separately claimed (generic sink only)." },
  { orm: "sqlite3/mysql/PQ (C/C++)", engine: "cxx.ts (Phase 48)",
    ruleIds: ["C-122"], tested: true,
    note: "Query string built from input vs prepared+bind." },
  { orm: "SQLx / Diesel (Rust)", engine: "rust.ts (Phase 49)",
    ruleIds: ["SRC-084", "RS-147"], tested: true,
    note: "format!-built and tainted SQL without bind parameters." },
  { orm: "ADO.NET / Entity Framework / Dapper (C#)",
    engine: "csharp.ts (Phase 50)",
    ruleIds: ["SRC-058", "SRC-110", "EF-301", "EF-302", "EF-303",
      "EF-304", "EF-307", "EF-308"], tested: true,
    note: "SqlCommand concat, FromSqlRaw/ExecuteSqlRaw interpolation, Dapper interpolation; parameterized forms recognized safe." },
  { orm: "SQLite / GRDB / FMDB (Swift)", engine: "swift.ts (Phase 51)",
    ruleIds: ["SW-101"], tested: true,
    note: "Interpolated/tainted SQL into SQLite/GRDB/FMDB execution." },
  { orm: "sqflite / drift (Dart/Flutter)", engine: "dart.ts (Phase 52)",
    ruleIds: ["SRC-131", "DART-101"], tested: true,
    note: "rawQuery interpolation; bound whereArgs recognized safe." },
  { orm: "Active Record (Ruby/Rails)", engine: "ruby.ts (Phase 53)",
    ruleIds: ["SRC-102", "RAILS-204", "RAILS-205", "RAILS-206",
      "RAILS-238", "RAILS-239"], tested: true,
    note: "where/find_by_sql interpolation, order/Arel/raw SQL, scope and hash-key manipulation." },
];

/* ============================ analyzer ============================ */
export type SqlClassification =
  "CONFIRMED" | "POTENTIAL" | "OBSERVATION";
export interface SqlIntelEntry {
  /** database product, e.g. "postgresql" / "mysql" */
  product: string;
  affected?: string;
  id?: string;
  title?: string;
  severity?: Severity;
  source?: string;
  published?: string;
  fixedVersion?: string;
}
export interface SqlCustomRule {
  id: string; name?: string; severity?: Severity; cwe?: string;
  pattern: string; message?: string;
}
export interface SqlOptions {
  dialect?: SqlDialect;
  disabledRules?: string[];
  enabledOnly?: string[];
  customRules?: SqlCustomRule[];
  intel?: SqlIntelEntry[];
  suppressions?: { ruleId: string; file?: string; line?: number;
    justification: string }[];
  shouldCancel?: () => boolean;
}
export interface SqlFileInput { filename: string; code: string }

const SQ_PLACEHOLDER =
  /^(example|test|dummy|sample|changeme|placeholder|your[-_ ]|xxx+|\*+|redacted|none|null|todo|insert|replace|\$\{|<%|env|process\.env|os\.environ|getenv|secret|vault)/i;
const SQ_KEY_MATERIAL =
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{20,}\b/;
const SQ_SENSITIVE_TABLE =
  /(^|[._])(users?|accounts?|customers?|credentials?|passwords?|payments?|cards?|tokens?|sessions?|auth|admins?|employees?|patients?)([._]|$)/i;
const SQ_SENSITIVE_COL =
  /^(password|passwd|pwd|pass_hash|password_hash|hashed_password|credit_card|card_number|cc_number|ssn|social_security|secret|api_key|access_token|refresh_token|private_key|otp|pin)$/i;
const SQ_WEAK_PASSWORD =
  /^(password|passw0rd|123456|12345678|123456789|qwerty|letmein|admin|root|postgres|mysql|oracle|sa|changeme|secret|test|demo|welcome|p@ssw0rd|1234|111111|abc123)$/i;

function stmtText(s: SqlStatement): string {
  return s.tokens.map((t) => t.type === "string"
    ? `'${String(t.decoded ?? "").slice(0, 80)}'` : t.value)
    .join(" ");
}
function stmtUpper(s: SqlStatement): string {
  return s.tokens.map((t) => t.upper).join(" ");
}
function hasWord(s: SqlStatement, ...words: string[]): boolean {
  const set = new Set(s.tokens.filter((t) => t.type === "word")
    .map((t) => t.upper));
  return words.every((w) => set.has(w));
}
function wordSeq(s: SqlStatement, seq: string[]): boolean {
  const ups = s.tokens.map((t) => t.upper);
  outer: for (let i = 0; i + seq.length <= ups.length; i++) {
    for (let j = 0; j < seq.length; j++) {
      if (ups[i + j] !== seq[j]) continue outer;
    }
    return true;
  }
  return false;
}
function callsIn(s: SqlNode): SqlNode[] {
  const out: SqlNode[] = [];
  walkSql(s, (n) => { if (n.kind === "call") out.push(n); });
  return out;
}
function callName(n: SqlNode): string {
  return String(n.extra?.name ?? n.name ?? "").toLowerCase()
    .split(".").pop() ?? "";
}
function isConcatExpr(n: SqlNode | undefined): boolean {
  if (!n) return false;
  if (n.kind === "binary" &&
      ["||", "+"].includes(String(n.extra?.op))) {
    // string literal or identifier/param involved
    let hasStr = false, hasDyn = false;
    walkSql(n, (x) => {
      if (x.kind === "literal" &&
          x.extra?.literalKind === "string") hasStr = true;
      if (x.kind === "identifier" || x.kind === "param" ||
          x.kind === "call") hasDyn = true;
    });
    return hasStr && hasDyn;
  }
  if (n.kind === "call" &&
      ["concat", "format", "concat_ws"].includes(callName(n))) {
    const args = n.children;
    const hasStr = args.some((a) => a.kind === "literal");
    const hasDyn = args.some((a) => a.kind !== "literal");
    if (callName(n) === "format" && args[0]?.kind === "literal") {
      const fmt = String(args[0].extra?.value ?? "");
      // %I identifier / %L literal are the safe format forms;
      // %s with a dynamic argument is the unsafe form.
      if (/%s/.test(fmt) && hasDyn) return true;
      if (!/%[sIL]/.test(fmt)) return false;
      return /%s/.test(fmt);
    }
    return hasStr && hasDyn;
  }
  return false;
}
function exprHasConcat(n: SqlNode): boolean {
  let found = false;
  walkSql(n, (x) => { if (isConcatExpr(x)) found = true; });
  return found;
}
function stringLiterals(s: SqlNode): SqlNode[] {
  const out: SqlNode[] = [];
  walkSql(s, (n) => {
    if (n.kind === "literal" &&
        n.extra?.literalKind === "string") out.push(n);
  });
  return out;
}

interface SqEmitCtx {
  specs: FindingSpec[];
  options: SqlOptions;
  lines: string[];
  filename: string;
}
function sqEmit(ctx: SqEmitCtx, ruleId: string, line: number,
  col: number, note: string,
  classification: SqlClassification = "POTENTIAL",
  evidenceOverride?: string): void {
  const { options } = ctx;
  if (options.disabledRules?.includes(ruleId)) return;
  if (options.enabledOnly && !options.enabledOnly.includes(ruleId)) {
    return;
  }
  if (options.suppressions?.some((s) => s.ruleId === ruleId &&
      (!s.file || s.file === ctx.filename) &&
      (s.line === undefined || s.line === line))) return;
  const meta = SQL_RULE_MAP.get(ruleId);
  if (!meta) return;
  // dedupe same rule+line
  if (ctx.specs.some((s) => s.ruleId === ruleId &&
      s.referenceValue === ctx.filename && s.line === line)) return;
  const evidence = evidenceOverride ??
    (ctx.lines[line - 1] ?? "").trim();
  ctx.specs.push({
    id: ruleId, ruleId, category: meta.category,
    severity: meta.severity,
    confidence: classification === "CONFIRMED" ? 90 :
      classification === "POTENTIAL" ? 70 : 55,
    language: "sql", analyzerVersion: SQL_ANALYZER_VERSION,
    referenceValue: ctx.filename, line, column: col,
    evidence: sqlRedact(evidence),
    explanation: sqLs(
      `${meta.description.bn} [${classification}] ${note}`,
      `${meta.description.en} [${classification}] ${note}`),
    remediation: meta.remediation,
    verification: classification === "CONFIRMED"
      ? "CONFIRMED" : "POTENTIAL",
    cwe: meta.cwe,
  });
}

interface SqUnitState {
  concatVars: Map<string, number>;
  policies: Set<string>;
  rlsEnabled: { table: string; line: number; col: number }[];
}

function analyzeSqlUnit(unit: SqlUnit, options: SqlOptions,
  specs: FindingSpec[]): void {
  const ctx: SqEmitCtx = {
    specs, options,
    lines: unit.code.split(/\r?\n/),
    filename: unit.filename,
  };
  const state: SqUnitState = {
    concatVars: new Map(), policies: new Set(), rlsEnabled: [],
  };
  for (const s of unit.statements) {
    if (s.kind === "create" &&
        s.extra?.object === "POLICY") {
      state.policies.add(
        String(s.extra.table ?? "").toLowerCase());
    }
  }
  // key material / secret assignment anywhere (comments too)
  unit.code.split(/\r?\n/).forEach((lineText, idx) => {
    if (SQ_KEY_MATERIAL.test(lineText)) {
      sqEmit(ctx, "SRC-002", idx + 1, 1,
        "Key material must never be stored in SQL/config text.",
        "CONFIRMED", "[redacted key material]");
    }
  });
  for (const s of unit.statements) {
    analyzeSqlStatement(ctx, unit, s, state, false);
  }
  for (const r of state.rlsEnabled) {
    if (!state.policies.has(r.table.toLowerCase())) {
      sqEmit(ctx, "SQL-129", r.line, r.col,
        `ROW LEVEL SECURITY is enabled on ${r.table} but no ` +
        "CREATE POLICY for it was supplied — with no policy, " +
        "access is denied to non-owners or RLS may be " +
        "incomplete; verify policies exist (manual review).",
        "OBSERVATION");
    }
  }
  for (const d of unit.diagnostics) {
    if (/unsupported syntax/.test(d.message)) {
      sqEmit(ctx, "SQL-153", d.line, d.col,
        `${d.message}. Dialect detected: ${unit.dialect}. ` +
        "The statement was not silently interpreted; review " +
        "it manually.",
        "OBSERVATION");
    }
  }
  // custom declarative rules (pattern only, never executed)
  for (const rule of options.customRules ?? []) {
    let re: RegExp;
    try { re = new RegExp(rule.pattern, "i"); }
    catch { continue; }
    unit.code.split(/\r?\n/).forEach((lineText, idx) => {
      if (re.test(lineText)) {
        specs.push({
          id: rule.id, ruleId: rule.id, category: "custom",
          severity: rule.severity ?? "MEDIUM", confidence: 60,
          language: "sql", analyzerVersion: SQL_ANALYZER_VERSION,
          referenceValue: unit.filename, line: idx + 1, column: 1,
          evidence: sqlRedact(lineText.trim()),
          explanation: sqLs(
            rule.message ?? rule.name ?? "Custom SQL rule matched.",
            rule.message ?? rule.name ?? "Custom SQL rule matched."),
          remediation: SQ_FIX.config,
          verification: "POTENTIAL", cwe: rule.cwe ?? "CWE-20",
        });
      }
    });
  }
}

function analyzeSqlStatement(ctx: SqEmitCtx, unit: SqlUnit,
  s: SqlStatement, state: SqUnitState,
  inFunction: boolean): void {
  const extra = s.extra ?? {};
  const upper = stmtUpper(s);
  const text = stmtText(s);
  const emit = (id: string, note: string,
    cls: SqlClassification = "POTENTIAL",
    line = s.line, col = s.col) =>
    sqEmit(ctx, id, line, col, note, cls);

  // recurse into nested statements (CTE/subquery/block/with)
  for (const child of s.children) {
    if (["select", "insert", "update", "delete", "merge",
         "create", "alter", "drop", "grant", "revoke",
         "dynamic", "prepare", "block", "with", "truncate",
         "copy", "pragma", "attach", "set", "procedural",
         "transaction", "utility", "unsupported"]
        .includes(child.kind)) {
      analyzeSqlStatement(ctx, unit, child as SqlStatement,
        state, inFunction || s.kind === "block");
    } else if (child.kind === "cte") {
      for (const sub of child.children) {
        analyzeSqlStatement(ctx, unit, sub as SqlStatement,
          state, inFunction);
      }
    }
  }

  // track concatenated SQL variables (SET @q = '...' + @x,
  // q := '...' || x, DECLARE q := ...)
  walkSql(s, (n) => {
    if (n.kind === "binary" &&
        ["=", ":="].includes(String(n.extra?.op))) {
      const [lhs, rhs] = n.children;
      if (lhs && rhs &&
          (lhs.kind === "identifier" || lhs.kind === "param") &&
          isConcatExpr(rhs)) {
        const name = String(lhs.extra?.name ?? lhs.name ?? "")
          .toLowerCase();
        if (name) state.concatVars.set(name, n.line);
        const litText = stringLiterals(rhs)
          .map((l) => String(l.extra?.value ?? "")).join(" ");
        if (/\b(SELECT|INSERT|UPDATE|DELETE|DROP|GRANT|CREATE|ALTER|TRUNCATE)\b/i
              .test(litText) ||
            /(^|_)(q|sql|query|stmt|statement|cmd)($|_)/i
              .test(name.replace(/^@+/, ""))) {
          sqEmit(ctx, "SQL-105", n.line, n.col,
            "A SQL string is built by concatenation; if any " +
            "part is user-controlled this is SQL injection. " +
            "Use bind parameters instead.",
            "POTENTIAL");
        }
        if (/\bORDER\s+BY\b/i.test(litText)) {
          sqEmit(ctx, "SQL-133", n.line, n.col,
            "ORDER BY identifier/direction is concatenated; " +
            "identifiers cannot be bound — use an allowlist.",
            "POTENTIAL");
        }
      }
    }
  });

  const calls = callsIn(s);
  const callNames = calls.map(callName);

  // ---- generic dangerous functions / patterns ----
  for (const call of calls) {
    const name = callName(call);
    const argText = call.children.map((a) =>
      a.kind === "literal" ? String(a.extra?.value ?? "") :
      String(a.extra?.name ?? a.name ?? "")).join(" ");
    if (name === "load_file") {
      sqEmit(ctx, "SQL-107", call.line, call.col,
        "LOAD_FILE() reads server files (requires FILE " +
        "privilege); remove it from application SQL.",
        "POTENTIAL");
    }
    if (["pg_read_file", "pg_read_binary_file", "pg_ls_dir",
         "lo_export", "lo_import", "dblink",
         "pg_logdir_ls"].includes(name)) {
      sqEmit(ctx, name === "dblink" ? "SQL-110" : "SQL-110",
        call.line, call.col,
        `${name}() accesses server files/other databases; ` +
        "restrict to superuser maintenance only.",
        "POTENTIAL");
    }
    if (["utl_file", "dbms_scheduler", "utl_tcp", "utl_http",
         "dbms_pipe"].some((p) =>
          String(call.extra?.name ?? "").toLowerCase()
            .includes(p))) {
      sqEmit(ctx, "SQL-111", call.line, call.col,
        "Dangerous Oracle package use (file/scheduler/network); " +
        "verify EXECUTE is not granted broadly.",
        "POTENTIAL");
    }
    if ((name === "md5" || name === "sha1" ||
         name === "password" || name === "old_password") &&
        /pass|pwd|credential/i.test(argText + " " + text)) {
      sqEmit(ctx, "SQL-130", call.line, call.col,
        `${name.toUpperCase()}() is a fast/weak hash and must ` +
        "not store passwords; use bcrypt/Argon2 in the app.",
        "POTENTIAL");
    }
    if ((name === "rand" || name === "random" ||
         String(call.extra?.name ?? "").toLowerCase()
           .includes("dbms_random")) &&
        /token|otp|secret|session|reset|verification/i
          .test(text)) {
      sqEmit(ctx, "SQL-131", call.line, call.col,
        "Predictable randomness for a token/security value; " +
        "use a CSPRNG (gen_random_uuid/pgcrypto or app-side).",
        "POTENTIAL");
    }
    if (["sleep", "benchmark", "pg_sleep", "waitfor"]
        .includes(name)) {
      sqEmit(ctx, "SQL-132", call.line, call.col,
        "Delay function in SQL can be abused for DoS/time-" +
        "based probing; remove from application queries.",
        "OBSERVATION");
    }
    if (name === "crypt" &&
        call.children.some((a) => a.kind === "literal" &&
          /md5/i.test(String(a.extra?.value ?? ""))) ||
        name === "gen_salt" &&
        call.children.some((a) => a.kind === "literal" &&
          /^(md5|des|xdes)$/i
            .test(String(a.extra?.value ?? "")))) {
      sqEmit(ctx, "SQL-139", call.line, call.col,
        "pgcrypto crypt()/gen_salt() with md5/des is weak; " +
        "use gen_salt('bf') or app-side Argon2/bcrypt.",
        "POTENTIAL");
    }
    if (["aes_encrypt", "aes_decrypt", "encrypt", "des_encrypt"]
        .includes(name) &&
        call.children.length >= 2 &&
        call.children[1].kind === "literal" &&
        String(call.children[1].extra?.value ?? "").length >= 4 &&
        !SQ_PLACEHOLDER.test(
          String(call.children[1].extra?.value ?? ""))) {
      sqEmit(ctx, "SQL-140", call.line, call.col,
        "Encryption key is a literal in SQL (value redacted); " +
        "load keys from a secret manager/KMS.",
        "CONFIRMED");
    }
    if (name === "dblink_connect" || name === "dblink") {
      const lit = call.children.find((a) =>
        a.kind === "literal" &&
        /password\s*=/i.test(String(a.extra?.value ?? "")));
      if (lit) {
        sqEmit(ctx, "SQL-160", call.line, call.col,
          "dblink connection string embeds a password " +
          "(redacted); use a user mapping / secret store.",
          "CONFIRMED");
      }
    }
    if (name === "parse" &&
        String(call.extra?.name ?? "").toLowerCase()
          .includes("dbms_sql") &&
        call.children.some((a) => exprHasConcat(a))) {
      sqEmit(ctx, "SQL-104", call.line, call.col,
        "DBMS_SQL.PARSE receives concatenated SQL; use bind " +
        "variables (DBMS_SQL.BIND_VARIABLE).",
        "POTENTIAL");
    }
  }
  if (/\bWAITFOR\s+DELAY\b/i.test(text)) {
    emit("SQL-132",
      "WAITFOR DELAY in SQL can be abused for DoS/time-based " +
      "probing; remove from application queries.",
      "OBSERVATION");
  }
  if (/\bXP_CMDSHELL\b/i.test(upper)) {
    if (/SP_CONFIGURE/i.test(upper)) {
      // sp_configure 'xp_cmdshell', 0 disables it — safe.
      if (!/xp_cmdshell['"]?\s*,\s*['"]?0\b/i.test(text)) {
        emit("SQL-106",
          "Enabling xp_cmdshell gives SQL logins OS command " +
          "execution; keep it disabled.",
          "CONFIRMED");
      }
    } else {
      emit("SRC-041",
        "xp_cmdshell executes operating-system commands from " +
        "SQL; remove it and keep the feature disabled.",
        "POTENTIAL");
    }
  }
  if (/\bINTO\s+(?:OUTFILE|DUMPFILE)\b/i.test(upper)) {
    emit("SQL-108",
      "INTO OUTFILE/DUMPFILE writes query results to a server " +
      "file (webshell/data exfiltration surface).",
      "POTENTIAL");
  }
  if (/\bLOAD\s+DATA\s+(?:LOCAL\s+)?INFILE\b/i.test(upper)) {
    emit("SQL-114",
      "LOAD DATA INFILE reads files into tables" +
      (/\bLOCAL\b/i.test(upper)
        ? " (LOCAL: client file disclosure surface)" : "") +
      "; restrict FILE privilege and local_infile.",
      "POTENTIAL");
  }
  // injection-style literal tautology / union
  if (/'\s*(?:OR|AND)\s+'?\d+'?\s*=\s*'?\d+/i.test(unit.code
        .split(/\r?\n/)[s.line - 1] ?? "") ||
      /\bOR\s+1\s*=\s*1\b/i.test(upper) ||
      /\bUNION\s+(?:ALL\s+)?SELECT\b[^;]*\bFROM\s+(?:information_schema|mysql\.user|pg_shadow|sys\.)/i
        .test(text)) {
    emit("SRC-042",
      "Injection-style pattern in SQL text; if this came " +
      "from user input it indicates an injection attempt/" +
      "vulnerable construction (static indicator, not proof).",
      "POTENTIAL");
  }
  // literal credential comparison
  walkSql(s, (n) => {
    if (n.kind === "binary" && n.extra?.op === "=") {
      const [a, b] = n.children;
      const idSide = [a, b].find((x) => x?.kind === "identifier");
      const litSide = [a, b].find((x) => x?.kind === "literal" &&
        x.extra?.literalKind === "string");
      if (idSide && litSide &&
          /(pass(word|wd)?|pwd|secret|token)$/i.test(
            String(idSide.extra?.name ?? "").split(".").pop() ?? "") &&
          String(litSide.extra?.value ?? "").length >= 3 &&
          !SQ_PLACEHOLDER.test(
            String(litSide.extra?.value ?? "")) &&
          s.kind === "select") {
        sqEmit(ctx, "SQL-115", n.line, n.col,
          "Password/secret compared to a literal in WHERE " +
          "(value redacted) suggests plaintext credential " +
          "storage/comparison; store a slow hash and compare " +
          "in the application.",
          "POTENTIAL");
      }
    }
  });

  switch (s.kind) {
    case "select": {
      const fromTables = [...unit.tables];
      void fromTables;
      const starSelect = /\bSELECT\s+(?:DISTINCT\s+)?(?:\w+\.)?\*/i
        .test(text);
      const tableMatch = text.match(
        /\bFROM\s+["`\[]?([\w.]+)/i);
      if (starSelect && tableMatch &&
          SQ_SENSITIVE_TABLE.test(tableMatch[1])) {
        emit("SQL-116",
          `SELECT * from sensitive table ${tableMatch[1]} ` +
          "exposes every column (incl. hashes/tokens) to the " +
          "caller; select explicit columns.",
          "OBSERVATION");
      }
      break;
    }
    case "insert": {
      const table = String(extra.table ?? "");
      const colsMatch = text.match(
        /\(([^)]*)\)\s*(?:VALUES|SELECT)/i);
      const cols = colsMatch
        ? colsMatch[1].split(",").map((c) =>
            c.trim().replace(/["`[\]]/g, "").toLowerCase())
        : [];
      const pwIdx = cols.findIndex((c) =>
        /^(password|passwd|pwd)$/.test(c));
      if (SQ_SENSITIVE_TABLE.test(table) && pwIdx >= 0) {
        const lits = stringLiterals(s)
          .map((l) => String(l.extra?.value ?? ""));
        const plain = lits.find((v) =>
          v.length >= 4 && !SQ_PLACEHOLDER.test(v) &&
          !/^\$2[aby]\$|^\$argon2|^\{?(?:SSHA|SHA256|PBKDF2)|^scram-sha-256\$/i
            .test(v));
        if (plain) {
          if (unit.isDump) {
            emit("MIG-310",
              "Dump INSERT into a user/credential table " +
              "contains password values (redacted); treat " +
              "dumps as secrets and encrypt them.",
              "CONFIRMED");
          } else {
            emit("SQL-141",
              "Plaintext-looking password literal inserted " +
              "into a credential table (value redacted); " +
              "store only a bcrypt/Argon2 hash.",
              "POTENTIAL");
          }
        }
      }
      if (unit.isDump &&
          /(mysql\.user|pg_authid|sys\.sql_logins|dba_users)/i
            .test(table)) {
        emit("MIG-311",
          "Dump contains database account/credential table " +
          "data (password hashes); encrypt and restrict dumps.",
          "CONFIRMED");
      }
      break;
    }
    case "update": case "delete": {
      const hasWhere = hasWord(s, "WHERE");
      const tautology = /\bWHERE\s+(?:1\s*=\s*1|TRUE\b|'1'\s*=\s*'1')/i
        .test(text);
      if (tautology) {
        emit(unit.isMigration ? "MIG-304" : "SQL-144",
          "WHERE is a tautology, so every row is affected; " +
          "add a real condition.",
          "POTENTIAL");
      } else if (!hasWhere) {
        emit(unit.isMigration ? "MIG-304" : "SRC-043",
          `${s.kind.toUpperCase()} without WHERE affects ` +
          "every row; verify this is intended and backed up.",
          "POTENTIAL");
      }
      if (s.kind === "update" &&
          /\bSET\b[^;]*\bpassword\s*=\s*'[^']{4,}'/i.test(text) &&
          !/\$2[aby]\$|argon2/i.test(text)) {
        emit(unit.isMigration ? "MIG-318" : "SQL-141",
          "Password set to a plaintext literal (redacted); " +
          "store only a bcrypt/Argon2 hash.",
          "POTENTIAL");
      }
      break;
    }
    case "drop": {
      const obj = String(extra.object ?? "");
      if (obj === "DATABASE" || obj === "SCHEMA") {
        emit("SQL-142",
          `DROP ${obj}${/\bCASCADE\b/i.test(upper)
            ? " CASCADE" : ""} destroys every object inside; ` +
          "verify backup and authorization.",
          "POTENTIAL");
      } else if (unit.isMigration && obj === "TABLE") {
        emit("MIG-302",
          "Migration drops a table; ensure a backup and a " +
          "reversible down migration exist.",
          "POTENTIAL");
      } else {
        emit("SRC-040",
          `DROP ${obj || "object"} is destructive; verify ` +
          "backup and authorization before running.",
          "POTENTIAL");
      }
      if (unit.isMigration &&
          /(audit|log|history)/i.test(String(extra.name ?? ""))) {
        emit("MIG-317",
          "Migration drops an audit/log structure; preserve " +
          "audit history or archive it first.",
          "POTENTIAL");
      }
      break;
    }
    case "truncate": {
      emit(unit.isMigration ? "MIG-303" : "SRC-040",
        "TRUNCATE removes every row and is hard to roll back; " +
        "verify backup first.",
        "POTENTIAL");
      break;
    }
    case "create": {
      const object = String(extra.object ?? "");
      const flags = (extra.flags as string[] | undefined) ?? [];
      if (object === "TABLE") {
        for (const col of s.children) {
          if (col.kind !== "column") continue;
          const colName = String(col.extra?.name ?? "");
          const colType = String(col.extra?.type ?? "");
          if (SQ_SENSITIVE_COL.test(colName) &&
              /\b(varchar|char|text|nvarchar|string)\b/i
                .test(colType) &&
              !/(hash|digest|encrypted)/i.test(colName)) {
            emit(unit.isMigration ? "MIG-314" : "SQL-117",
              `Column ${colName} (${colType}) looks like ` +
              "plaintext sensitive storage; store a slow " +
              "hash (password) or encrypted value with a " +
              "clearly named column.",
              "OBSERVATION", col.line, col.col);
          }
        }
        const isTemp = flags.includes("TEMP") ||
          flags.includes("TEMPORARY");
        const tableName = String(extra.name ?? "");
        const sensitiveCols = s.children.some((c) =>
          c.kind === "column" &&
          SQ_SENSITIVE_COL.test(String(c.extra?.name ?? "")));
        if (isTemp &&
            (SQ_SENSITIVE_TABLE.test(tableName) || sensitiveCols) &&
            !wordSeq(s, ["ON", "COMMIT", "DROP"])) {
          emit("SQL-118",
            "Temporary table holds sensitive data without " +
            "ON COMMIT DROP; it may outlive the transaction " +
            "in pooled sessions.",
            "OBSERVATION");
        }
      }
      if (object === "USER" || object === "ROLE" ||
          object === "LOGIN") {
        analyzeCreateUser(ctx, unit, s);
      }
      if (object === "FUNCTION" || object === "PROCEDURE" ||
          object === "TRIGGER") {
        analyzeCreateRoutine(ctx, unit, s, state);
      }
      if (object === "VIEW") {
        const sensitive = /\bSELECT\b[^;]*\b(password|passwd|password_hash|secret|api_key|access_token|refresh_token|private_key)\b/i
          .test(text) &&
          /\bFROM\s+["`\[]?[\w.]*(user|account|credential)/i
            .test(text);
        if (sensitive) {
          emit("SQL-134",
            "View selects sensitive credential columns from " +
            "a user table; anyone granted the view reads " +
            "them. Remove credential columns from the view.",
            "POTENTIAL");
        }
        if (flags.some((f) => f.startsWith("DEFINER=") &&
              /(root|admin|sa|sys|postgres|%)/i.test(f))) {
          emit("SQL-135",
            "View/routine runs as a privileged DEFINER; use " +
            "SQL SECURITY INVOKER or a least-privilege definer.",
            "POTENTIAL");
        }
      }
      if (object === "PROFILE") {
        analyzeServerSetting(ctx, s, upper, text);
      }
      if (object === "EXTENSION") {
        const name = String(extra.name ?? "").toLowerCase();
        if (["plpythonu", "plperlu", "plsh", "plpython3u",
             "plperl"].includes(name) ||
            /\bUNTRUSTED\b/i.test(upper)) {
          emit("SQL-145",
            `Extension ${name || ""} provides an untrusted ` +
            "procedural language (OS access from SQL); " +
            "restrict to superuser-only maintenance.",
            "POTENTIAL");
        }
      }
      if (object === "SERVER" || object === "FOREIGN" ||
          object === "USER MAPPING") {
        if (/\bpassword\s+'[^']+'/i.test(text) ||
            /\bpassword\s*=\s*'[^']+'/i.test(text)) {
          emit("SQL-159",
            "Foreign server/FDW options embed a password " +
            "(redacted); use a user mapping with secret storage.",
            "CONFIRMED");
        }
      }
      break;
    }
    case "alter": {
      const object = String(extra.object ?? "");
      // ALTER SERVER ROLE sysadmin ADD MEMBER x /
      // ALTER ROLE db_owner ADD MEMBER x (T-SQL)
      if (/\bROLE\b/i.test(upper) &&
          /\b(SYSADMIN|SERVERADMIN|SECURITYADMIN|DB_OWNER|DB_SECURITYADMIN)\b/
            .test(upper) &&
          /\bADD\s+MEMBER\b/i.test(upper)) {
        emit("SQL-125",
          "SQL Server administrative role membership granted " +
          "(sysadmin/db_owner); application logins must not " +
          "hold these.",
          "POTENTIAL");
      }
      if (object === "TABLE") {
        if (wordSeq(s, ["DROP", "COLUMN"]) ||
            /\bDROP\s+COLUMN\b/i.test(upper)) {
          emit(unit.isMigration ? "MIG-301" : "SQL-143",
            "Dropping a column destroys its data; verify " +
            "backup, app compatibility and reversibility.",
            "POTENTIAL");
        }
        if (wordSeq(s, ["ADD", "COLUMN"]) ||
            /\bADD\s+(?:COLUMN\s+)?["`\[]?(password|token|secret|api_key)["`\]]?\s+(?:varchar|text|char|nvarchar)/i
              .test(text)) {
          const m = text.match(
            /\bADD\s+(?:COLUMN\s+)?["`\[]?(\w+)["`\]]?\s+(\w+)/i);
          if (m && SQ_SENSITIVE_COL.test(m[1]) &&
              !/(hash|digest|encrypted)/i.test(m[1]) &&
              /\b(varchar|char|text|nvarchar|string)\b/i
                .test(m[2])) {
            emit(unit.isMigration ? "MIG-314" : "SQL-117",
              `Column ${m[1]} (${m[2]}) looks like plaintext ` +
              "sensitive storage; store a hash/encrypted value.",
              "OBSERVATION");
          }
        }
        if (wordSeq(s, ["DISABLE", "ROW", "LEVEL", "SECURITY"]) ||
            /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(upper)) {
          emit(unit.isMigration ? "MIG-317" : "SQL-129",
            "Row Level Security is disabled on this table; " +
            "tenant isolation must be enforced elsewhere.",
            "POTENTIAL");
        }
        if (wordSeq(s, ["ENABLE", "ROW", "LEVEL", "SECURITY"]) ||
            /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(upper)) {
          state.rlsEnabled.push({
            table: String(extra.name ?? ""),
            line: s.line, col: s.col,
          });
        }
        if (/\bDISABLE\s+TRIGGER\s+ALL\b/i.test(upper)) {
          emit("SQL-155",
            "DISABLE TRIGGER ALL bypasses audit/constraint " +
            "triggers; re-enable immediately after maintenance.",
            "POTENTIAL");
        }
        if (/\bOWNER\s+TO\s+["`\[]?(postgres|root|sa|sys|admin)\b/i
            .test(text)) {
          emit("SQL-128",
            "Table ownership assigned to a superuser/admin " +
            "account; use a least-privilege owner role.",
            "OBSERVATION");
        }
      }
      if (object === "USER" || object === "ROLE" ||
          object === "LOGIN") {
        analyzeCreateUser(ctx, unit, s);
        if (/\bACCOUNT\s+UNLOCK\b/i.test(upper) ||
            /\bENABLE\b/i.test(upper) &&
            /(^|[._])(sa|root|system|sys|postgres)$/i
              .test(String(extra.name ?? ""))) {
          emit("SQL-138",
            "Default/locked admin account is unlocked/enabled; " +
            "keep default accounts locked and use named admins.",
            "POTENTIAL");
        }
        if (/\bCHECK_POLICY\s*=\s*OFF\b/i.test(upper) ||
            /\bCHECK_EXPIRATION\s*=\s*OFF\b/i.test(upper)) {
          emit("SQL-150",
            "Login password policy/expiration checks are off; " +
            "enable CHECK_POLICY and CHECK_EXPIRATION.",
            "POTENTIAL");
        }
      }
      if (object === "SYSTEM" || object === "DATABASE" ||
          object === "SESSION") {
        analyzeServerSetting(ctx, s, upper, text);
      }
      if (object === "DEFAULT") {
        if (/\bGRANT\b/i.test(upper) &&
            /\bTO\s+PUBLIC\b/i.test(upper)) {
          emit("SQL-123",
            "Default privileges grant to PUBLIC; future " +
            "objects become world-accessible by default.",
            "POTENTIAL");
        }
      }
      break;
    }
    case "grant": {
      analyzeGrant(ctx, unit, s);
      break;
    }
    case "dynamic": case "prepare": case "procedural": {
      analyzeDynamic(ctx, unit, s, state, upper, text);
      break;
    }
    case "pragma": {
      const name = String(extra.name ?? "");
      const val = s.children[0];
      const valText = val?.kind === "literal"
        ? String(val.extra?.value ?? "") :
        val?.kind === "identifier"
          ? String(val.extra?.name ?? "") :
        val?.kind === "clause"
          ? String(val.extra?.word ?? "") : text;
      if (name === "writable_schema" &&
          /^(on|1|true)$/i.test(valText.trim())) {
        emit("SQL-113",
          "PRAGMA writable_schema=ON lets SQL rewrite the " +
          "schema directly (corruption/injection surface).",
          "POTENTIAL");
      }
      if (["journal_mode", "synchronous", "foreign_keys"]
            .includes(name) &&
          /^(off|0|none|memory)$/i.test(valText.trim())) {
        emit("SQL-152",
          `PRAGMA ${name}=${valText.trim()} weakens ` +
          "durability/integrity; keep WAL/FULL/foreign_keys=ON " +
          "outside bulk-load maintenance.",
          "OBSERVATION");
      }
      break;
    }
    case "attach": {
      if (extra.verb === "ATTACH") {
        emit("SQL-112",
          "ATTACH DATABASE opens another database file; if " +
          "the path is user-controlled this is file disclosure/" +
          "tampering. Allowlist paths.",
          "OBSERVATION");
      }
      break;
    }
    case "copy": {
      if (wordSeq(s, ["TO", "PROGRAM"]) ||
          wordSeq(s, ["FROM", "PROGRAM"]) ||
          /\b(?:TO|FROM)\s+PROGRAM\b/i.test(upper)) {
        emit("SQL-109",
          "COPY ... PROGRAM executes an OS command as the " +
          "database server user; remove from application SQL.",
          "CONFIRMED");
      }
      break;
    }
    case "set": {
      analyzeServerSetting(ctx, s, upper, text);
      if (/\bROW_SECURITY\s*=\s*(?:OFF|FALSE|0)\b/i.test(upper)) {
        emit("SQL-156",
          "SET row_security=off bypasses RLS for this " +
          "session; restrict to superuser maintenance.",
          "POTENTIAL");
      }
      if (/\bSESSION_REPLICATION_ROLE\s*=\s*'?REPLICA/i
          .test(upper)) {
        emit("SQL-155",
          "session_replication_role=replica disables triggers/" +
          "FK checks; reset to origin after maintenance.",
          "POTENTIAL");
      }
      if (/\bFOREIGN_KEY_CHECKS\s*=\s*0\b/i.test(upper) &&
          unit.isMigration) {
        // handled at file level in migration analysis
      }
      break;
    }
    case "utility": {
      if (extra.verb === "LOAD" &&
          /\bLOAD\s+DATA\b/i.test(upper)) {
        // covered by LOAD DATA check above
      }
      analyzeServerSetting(ctx, s, upper, text);
      break;
    }
    default:
      break;
  }

  // function-body strings (dollar-quoted) analyzed as nested SQL
  for (const lit of stringLiterals(s)) {
    if (lit.extra?.dollarBody) {
      const body = String(lit.extra.value ?? "");
      if (/\b(SELECT|INSERT|UPDATE|DELETE|EXECUTE|GRANT|DROP|CREATE|ALTER)\b/i
          .test(body)) {
        const subUnit = parseSql(body, unit.filename,
          unit.dialect);
        const subCtx: SqEmitCtx = {
          ...ctx,
          lines: unit.code.split(/\r?\n/),
        };
        for (const sub of subUnit.statements) {
          // report at the body literal line (evidence stays
          // on the CREATE statement line in the real file)
          const before = specsLength(ctx);
          analyzeSqlStatement(subCtx, unit, sub, state, true);
          for (let i = before; i < ctx.specs.length; i++) {
            const spec = ctx.specs[i];
            if (spec && (spec.line === undefined ||
                spec.line < s.line ||
                spec.line > s.line + 200)) {
              spec.line = lit.line;
            }
          }
        }
      }
    }
  }
  void inFunction;
}
function specsLength(ctx: SqEmitCtx): number {
  return ctx.specs.length;
}

function analyzeCreateUser(ctx: SqEmitCtx, unit: SqlUnit,
  s: SqlStatement): void {
  const extra = s.extra ?? {};
  const upper = stmtUpper(s);
  const text = stmtText(s);
  const name = String(extra.name ?? "");
  const host = String(extra.host ?? "");
  const emit = (id: string, note: string,
    cls: SqlClassification = "POTENTIAL") =>
    sqEmit(ctx, id, s.line, s.col, note, cls);
  // empty password
  if (/\bIDENTIFIED\s+(?:WITH\s+\w+\s+)?BY\s+''/i.test(text) ||
      /\bPASSWORD\s*=?\s*''/i.test(text)) {
    emit("SQL-148",
      "Account created with an empty password; set a strong " +
      "password from a secret manager.",
      "CONFIRMED");
    return;
  }
  const pwLiteral = text.match(
    /\bIDENTIFIED\s+(?:WITH\s+\w+\s+)?BY\s+(?:PASSWORD\s+)?'([^']+)'/i) ??
    text.match(/\bWITH\s+PASSWORD\s*=\s*'([^']+)'/i) ??
    text.match(/\bPASSWORD\s+'([^']+)'/i) ??
    text.match(/\bIDENTIFIED\s+BY\s+([A-Za-z0-9_!@#$%^&*.-]+)/i);
  if (pwLiteral) {
    const value = pwLiteral[1];
    const isHash = /^\*?[0-9A-Fa-f]{40,}$/.test(value) ||
      /^SCRAM-SHA-256\$/i.test(value) ||
      /^\$2[aby]\$/.test(value) ||
      /\bHASHED\b/i.test(upper);
    if (!isHash && !SQ_PLACEHOLDER.test(value)) {
      const weak = value.length < 12 ||
        SQ_WEAK_PASSWORD.test(value);
      emit("SQL-120",
        `Literal password in ${s.kind === "alter" ? "ALTER" : "CREATE"} ` +
        `${String(extra.object ?? "USER")} (value redacted` +
        `${weak ? ", weak/short" : ""}); inject passwords ` +
        "from a secret manager and rotate this one.",
        "CONFIRMED");
    }
  }
  if (/\b(SUPERUSER|CREATEDB|CREATEROLE|BYPASSRLS|REPLICATION)\b/i
      .test(upper) &&
      !/\bNO(?:SUPERUSER|CREATEDB|CREATEROLE|BYPASSRLS|REPLICATION)\b/i
        .test(upper.replace(
          /\bNO(SUPERUSER|CREATEDB|CREATEROLE|BYPASSRLS|REPLICATION)\b/gi,
          ""))) {
    emit("SQL-121",
      "Role receives administrative attributes " +
      "(SUPERUSER/CREATEDB/CREATEROLE/BYPASSRLS/REPLICATION); " +
      "application roles must not hold these.",
      "POTENTIAL");
  }
  if (host === "%" || /@'%'/.test(text) || /@%/.test(text)) {
    emit("SQL-136",
      "Account host is the wildcard '%', so it can connect " +
      "from any host; restrict to app hosts/subnets.",
      "POTENTIAL");
  }
  if (/(^|[._])(sa|root|system|sys)$/i.test(name) &&
      (/\bPASSWORD\b/i.test(upper) || /\bENABLE\b/i.test(upper) ||
       s.kind === "create")) {
    emit("SQL-137",
      `Default admin account ${name} is created/enabled or ` +
      "given a password in SQL; keep default admins disabled " +
      "and use named least-privilege admins.",
      "POTENTIAL");
  }
  if (/\bCHECK_POLICY\s*=\s*OFF\b/i.test(upper) ||
      /\bCHECK_EXPIRATION\s*=\s*OFF\b/i.test(upper)) {
    emit("SQL-150",
      "Login password policy/expiration checks are off; " +
      "enable CHECK_POLICY and CHECK_EXPIRATION.",
      "POTENTIAL");
  }
  void unit;
}

function analyzeCreateRoutine(ctx: SqEmitCtx, unit: SqlUnit,
  s: SqlStatement, state: SqUnitState): void {
  const upper = stmtUpper(s);
  const text = stmtText(s);
  const flags = (s.extra?.flags as string[] | undefined) ?? [];
  const emit = (id: string, note: string,
    cls: SqlClassification = "POTENTIAL") =>
    sqEmit(ctx, id, s.line, s.col, note, cls);
  if (/\bSECURITY\s+DEFINER\b/i.test(upper) &&
      !/\bSET\s+search_path\b/i.test(text)) {
    emit("SQL-119",
      "SECURITY DEFINER routine without SET search_path can " +
      "be hijacked via a caller-controlled search_path; add " +
      "SET search_path = pg_catalog, public (or schema-qualify).",
      "POTENTIAL");
  }
  if (flags.some((f) => f.startsWith("DEFINER=") &&
        /(root|admin|sa|sys|postgres|%)/i.test(f)) &&
      /\bSQL\s+SECURITY\s+DEFINER\b/i.test(upper)) {
    emit("SQL-135",
      "Routine DEFINER is a privileged/wildcard account with " +
      "SQL SECURITY DEFINER; use INVOKER or a least-" +
      "privilege definer.",
      "POTENTIAL");
  }
  if (/\bEXECUTE\s+AS\s+(?:OWNER|'dbo'|"dbo"|dbo)\b/i.test(text)) {
    emit("SQL-157",
      "Procedure EXECUTE AS OWNER/dbo elevates every caller " +
      "to owner rights; use EXECUTE AS CALLER or a scoped " +
      "execution context.",
      "POTENTIAL");
  }
  // dynamic SQL inside non-dollar-quoted bodies (MySQL/T-SQL/
  // Oracle): expressions were parsed into children
  if (/\bEXECUTE\s+IMMEDIATE\b/i.test(upper) &&
      s.children.some((c) => exprHasConcat(c))) {
    emit("SQL-104",
      "EXECUTE IMMEDIATE receives concatenated SQL; use " +
      "bind variables (USING clause).",
      "POTENTIAL");
  }
  if (/\bPREPARE\b/i.test(upper) &&
      s.children.some((c) => exprHasConcat(c))) {
    emit("SQL-102",
      "PREPARE receives concatenated SQL; prepare a fixed " +
      "statement with ? placeholders instead.",
      "POTENTIAL");
  }
  void unit; void state;
}

function analyzeGrant(ctx: SqEmitCtx, unit: SqlUnit,
  s: SqlStatement): void {
  const extra = s.extra ?? {};
  const privileges = (extra.privileges as string[] | undefined)
    ?? [];
  const grantees = (extra.grantees as string[] | undefined) ?? [];
  const object = String(extra.object ?? "");
  const objectType = String(extra.objectType ?? "");
  const upper = stmtUpper(s);
  const emit = (id: string, note: string,
    cls: SqlClassification = "POTENTIAL") =>
    sqEmit(ctx, id, s.line, s.col, note, cls);
  const privText = privileges.join(" ");
  const isAll = /\bALL\b/.test(privText);
  if (isAll) {
    emit("SRC-041",
      `GRANT ALL${object ? ` on ${object}` : ""} gives far ` +
      "more than an application needs; grant specific " +
      "privileges on specific objects.",
      "POTENTIAL");
  }
  if (wordSeq(s, ["WITH", "GRANT", "OPTION"]) ||
      wordSeq(s, ["WITH", "ADMIN", "OPTION"]) ||
      /\bWITH\s+(?:GRANT|ADMIN)\s+OPTION\b/i.test(upper)) {
    emit("SQL-122",
      "WITH GRANT/ADMIN OPTION lets the grantee re-grant " +
      "privileges to others; remove it for app accounts.",
      "POTENTIAL");
  }
  const toPublic = grantees.some((g) =>
    g.toUpperCase() === "PUBLIC");
  if (toPublic) {
    const onlySelect = privileges.length > 0 &&
      privileges.every((p) =>
        ["SELECT", ","].includes(p));
    if (!onlySelect || SQ_SENSITIVE_TABLE.test(object)) {
      emit("SQL-123",
        `Privileges (${privText || "?"}) granted TO PUBLIC` +
        `${object ? ` on ${object}` : ""}; every login ` +
        "inherits them. Grant to named roles instead.",
        "POTENTIAL");
    }
    if (/CREATE/.test(privText) &&
        (/SCHEMA/.test(objectType) ||
         object.toLowerCase() === "public")) {
      emit("SQL-127",
        "CREATE on the public schema granted TO PUBLIC " +
        "enables object-creation/search_path attacks; " +
        "revoke it (PostgreSQL 15+ default).",
        "POTENTIAL");
    }
    if (/\bEXECUTE\b/.test(privText) &&
        /(UTL_FILE|UTL_TCP|UTL_HTTP|DBMS_SCHEDULER|DBMS_PIPE|DBMS_LOB)/i
          .test(object)) {
      emit("SQL-158",
        `EXECUTE on ${object} granted TO PUBLIC exposes a ` +
        "dangerous Oracle package to every user.",
        "POTENTIAL");
    }
  }
  if (/\b(SUPER|FILE|PROCESS|SHUTDOWN|RELOAD|CREATE\s+USER)\b/
        .test(privText) && !isAll) {
    emit("SQL-124",
      `Dangerous MySQL privilege granted (${privText}); ` +
      "SUPER/FILE/PROCESS enable server compromise/file access.",
      "POTENTIAL");
  }
  if (/\b(SYSADMIN|SERVERADMIN|SECURITYADMIN|DB_OWNER|DB_SECURITYADMIN)\b/
        .test(privText + " " + upper) &&
      (/\bROLE\b/.test(upper) || isAll ||
       privileges.some((p) =>
         /SYSADMIN|DB_OWNER/.test(p)))) {
    emit("SQL-125",
      "SQL Server administrative role membership granted " +
      "(sysadmin/db_owner); application logins must not " +
      "hold these.",
      "POTENTIAL");
  }
  if (privileges.some((p) =>
        ["DBA", "SYSDBA", "SYSOPER", "SYSASM"].includes(p))) {
    emit("SQL-126",
      "Oracle DBA/SYSDBA/SYSOPER granted; reserve for named " +
      "DBAs with strong authentication.",
      "POTENTIAL");
  }
  if (grantees.some((g) => /@'%'$/.test(g) || /@%$/.test(g))) {
    emit("SQL-136",
      "Grantee host is the wildcard '%'; restrict accounts " +
      "to application hosts/subnets.",
      "POTENTIAL");
  }
  if (/(audit|audit_log|logs?|history)/i.test(object) &&
      /\b(INSERT|UPDATE|DELETE|ALL)\b/.test(privText)) {
    emit("SQL-154",
      `Write privilege on audit/log object ${object} lets ` +
      "the grantee tamper with audit history; grant INSERT " +
      "only to the writer and SELECT to auditors.",
      "OBSERVATION");
  }
  void unit;
}

function analyzeDynamic(ctx: SqEmitCtx, unit: SqlUnit,
  s: SqlStatement, state: SqUnitState,
  upper: string, text: string): void {
  const emit = (id: string, note: string,
    cls: SqlClassification = "POTENTIAL") =>
    sqEmit(ctx, id, s.line, s.col, note, cls);
  const hasConcat = s.children.some((c) => exprHasConcat(c));
  const concatVar = [...state.concatVars.keys()].find((v) =>
    new RegExp(`(^|[^\\w@])${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i")
      .test(text.toLowerCase()));
  const verb = String(s.extra?.verb ?? "");
  const childWords = s.children.map((c) =>
    String(c.extra?.name ?? c.name ??
      (c.kind === "literal" ? c.extra?.value ?? "" : "")))
    .join(" ");
  const upperEff = `${upper} ${verb} ${childWords}`.toUpperCase();
  const litText = stringLiterals(s)
    .map((l) => String(l.extra?.value ?? "")).join(" ");
  if (hasConcat && /\bORDER\s+BY\b/i.test(litText)) {
    emit("SQL-133",
      "ORDER BY identifier/direction is concatenated into " +
      "dynamic SQL; identifiers cannot be bound — use an " +
      "allowlist or format %I.",
      "POTENTIAL");
  }
  if (s.kind === "prepare") {
    if (hasConcat || concatVar) {
      emit("SQL-102",
        "PREPARE is built from a concatenated string" +
        (concatVar ? ` (${concatVar} assigned by concatenation)` : "") +
        "; prepare fixed SQL with ? placeholders.",
        "POTENTIAL");
    }
    return;
  }
  if (/\bSP_EXECUTESQL\b/i.test(upperEff)) {
    if (hasConcat || concatVar) {
      emit("SQL-103",
        "sp_executesql receives concatenated SQL; pass a " +
        "fixed statement with @parameters instead.",
        "POTENTIAL");
    }
    return;
  }
  if (/\bEXECUTE\s+IMMEDIATE\b/i.test(upperEff)) {
    if (hasConcat || concatVar) {
      emit("SQL-104",
        "EXECUTE IMMEDIATE receives concatenated SQL; use " +
        "bind variables with the USING clause.",
        "POTENTIAL");
    }
    return;
  }
  if (verb === "EXEC" || verb === "EXECUTE") {
    // EXEC(@sql) / EXEC('...' + @x) / EXECUTE format(...)
    const first = s.children[0];
    const parenString = /^\s*EXEC(?:UTE)?\s*\(/i.test(text);
    if (hasConcat || concatVar) {
      const id = unit.dialect === "sqlserver" || verb === "EXEC"
        ? "SQL-103" : "SQL-101";
      emit(id,
        `${verb} runs concatenated dynamic SQL` +
        (concatVar ? ` via ${concatVar}` : "") +
        "; use bound parameters (USING / sp_executesql @params).",
        "POTENTIAL");
      return;
    }
    if (parenString && first &&
        (first.kind === "identifier" || first.kind === "param" ||
         (first.kind === "paren" && first.children[0] &&
          ["identifier", "param"].includes(
            first.children[0].kind)))) {
      emit(unit.dialect === "sqlserver" ? "SQL-103" : "SQL-101",
        `${verb} runs a SQL string held in a variable whose ` +
        "construction was not supplied; verify it is fixed " +
        "text with bound parameters (manual review).",
        "OBSERVATION");
      return;
    }
    if (first?.kind === "call" &&
        callName(first) === "format" &&
        isConcatExpr(first)) {
      emit("SQL-101",
        "EXECUTE format(...) with %s interpolation is " +
        "injectable; use %I for identifiers, %L for literals, " +
        "or EXECUTE ... USING for values.",
        "POTENTIAL");
      return;
    }
    if (first?.kind === "identifier" &&
        !/\bUSING\b/i.test(upper) &&
        unit.dialect === "postgresql") {
      emit("SQL-101",
        "EXECUTE of a variable without USING; verify the " +
        "string is fixed and values are bound (manual review).",
        "OBSERVATION");
    }
    return;
  }
  if (s.kind === "procedural" && hasConcat &&
      /\bEXECUTE\b/i.test(upperEff)) {
    emit("SQL-101",
      "Procedural EXECUTE with concatenated SQL; use bound " +
      "parameters (USING).",
      "POTENTIAL");
  }
}

function analyzeServerSetting(ctx: SqEmitCtx, s: SqlStatement,
  upper: string, text: string): void {
  const emit = (id: string, note: string,
    cls: SqlClassification = "POTENTIAL") =>
    sqEmit(ctx, id, s.line, s.col, note, cls);
  if (/\bSSL\s*=\s*(?:OFF|FALSE|0)\b/i.test(upper) ||
      /\bLOCAL_INFILE\s*=\s*(?:1|ON|TRUE)\b/i.test(upper) ||
      /\bSECURE_FILE_PRIV\s*=\s*''/i.test(text)) {
    emit("SQL-146",
      "Server setting weakened from SQL (ssl=off / " +
      "local_infile=1 / secure_file_priv=''); restore TLS " +
      "and file restrictions in server config.",
      "POTENTIAL");
  }
  if (/\bPASSWORD_ENCRYPTION\s*=\s*'?MD5\b/i.test(upper)) {
    emit("SQL-151",
      "password_encryption=md5 stores weak password hashes; " +
      "use scram-sha-256 and reset passwords.",
      "POTENTIAL");
  }
  if (/\bSQL_MODE\s*=\s*''/i.test(text) ||
      /\bSQL_MODE\s*=\s*'ANSI_QUOTES'\s*$/i.test(text.trim())) {
    emit("SQL-147",
      "Strict SQL mode disabled; invalid/truncated data is " +
      "silently accepted. Keep STRICT_TRANS_TABLES.",
      "OBSERVATION");
  }
  if (/\bPROFILE\b/i.test(upper) &&
      (/\bPASSWORD_LIFE_TIME\s+UNLIMITED\b/i.test(upper) ||
       /\bFAILED_LOGIN_ATTEMPTS\s+UNLIMITED\b/i.test(upper))) {
    emit("SQL-149",
      "Oracle profile allows unlimited password lifetime/" +
      "failed logins; set finite limits and lockout.",
      "POTENTIAL");
  }
}

export function analyzeSqlSpecs(
  files: SqlFileInput[], options: SqlOptions = {},
): { specs: FindingSpec[]; units: SqlUnit[] } {
  const specs: FindingSpec[] = [];
  const units: SqlUnit[] = [];
  for (const f of files) {
    if (options.shouldCancel?.()) break;
    const unit = parseSql(f.code, f.filename, options.dialect);
    units.push(unit);
    analyzeSqlUnit(unit, options, specs);
    analyzeHardcodedSecrets(f, options, specs);
    // migration-file level checks that need whole-file context
    if (unit.isMigration) {
      analyzeMigrationText(f, options, specs, unit);
    }
  }
  return { specs, units };
}

/** SRC-001: hardcoded secret assignment in SQL/config text.
 * Skips lines already covered by a more specific secret rule
 * (SQL-120/DBCFG-216/...), placeholders, env references,
 * hashed values, column definitions and WHERE comparisons
 * (literal credential comparison is its own rule). */
const SQ_SECRET_LINE_RULES = new Set([
  "SRC-002", "SQL-120", "SQL-121", "SQL-122", "SQL-138",
  "SQL-141", "SQL-142", "DBCFG-216", "DBCFG-221", "DBCFG-222",
  "DBCFG-223", "DBCFG-224", "DBCFG-228", "DBCFG-231",
  "DBCFG-233", "DBCFG-238", "MIG-307", "MIG-318", "MIG-319",
]);
function analyzeHardcodedSecrets(f: SqlFileInput,
  options: SqlOptions, specs: FindingSpec[]): void {
  const ctx: SqEmitCtx = {
    specs, options, lines: f.code.split(/\r?\n/),
    filename: f.filename,
  };
  const assign = new RegExp(
    "(?:^|[\\s;,(])@?" +
    "(?:[A-Za-z0-9_]*(?:password|passwd|pwd|secret|api[_-]?key|" +
    "access[_-]?token|auth[_-]?token|private[_-]?key)" +
    "[A-Za-z0-9_]*)\\s*(?::=|=|:)\\s*" +
    "['\"]([^'\"]{6,})['\"]", "i");
  ctx.lines.forEach((lineText, idx) => {
    const line = idx + 1;
    const m = lineText.match(assign);
    if (!m) return;
    const value = m[1];
    if (SQ_PLACEHOLDER.test(value)) return;
    if (/^\$2[aby]\$|^scram-sha-256\$|^\{(?:SSHA|SHA256|CRYPT)\}|^[0-9a-f]{40,}$/i
        .test(value)) return; // hashed value
    if (/\bWHERE\b|\bCREATE\s+(?:USER|ROLE|LOGIN|TABLE)\b|\bALTER\s+(?:USER|ROLE|LOGIN)\b|\bIDENTIFIED\s+BY\b|:\/\//i
        .test(lineText)) return;
    if (specs.some((s) => s.referenceValue === f.filename &&
        s.line === line &&
        SQ_SECRET_LINE_RULES.has(s.ruleId ?? s.id))) return;
    sqEmit(ctx, "SRC-001", line, 1,
      "Hardcoded secret assigned in supplied SQL/config " +
      "text (value redacted); move it to environment/secret " +
      "manager and rotate the exposed value.",
      "CONFIRMED",
      lineText.trim().replace(/(['"])[^'"]{4,}\1/g,
        "$1[redacted]$1"));
  });
}

function analyzeMigrationText(f: SqlFileInput,
  options: SqlOptions, specs: FindingSpec[],
  unit?: SqlUnit): void {
  const ctx: SqEmitCtx = {
    specs, options, lines: f.code.split(/\r?\n/),
    filename: f.filename,
  };
  const code = f.code;
  const lines = code.split(/\r?\n/);
  const findLine = (re: RegExp) =>
    lines.findIndex((l) => re.test(l)) + 1;
  // FK checks disabled without re-enable
  if (/FOREIGN_KEY_CHECKS\s*=\s*0|session_replication_role\s*=\s*'?replica|PRAGMA\s+foreign_keys\s*=\s*(?:OFF|0)/i
        .test(code) &&
      !/FOREIGN_KEY_CHECKS\s*=\s*1|session_replication_role\s*=\s*'?origin|PRAGMA\s+foreign_keys\s*=\s*(?:ON|1)/i
        .test(code)) {
    sqEmit(ctx, "MIG-313",
      Math.max(1, findLine(/FOREIGN_KEY_CHECKS|session_replication_role|foreign_keys/i)),
      1,
      "Migration disables FK/constraint checks and never " +
      "re-enables them in the file; re-enable and validate " +
      "after the data change.",
      "POTENTIAL");
  }
  // raw SQL interpolation in app-language migrations
  lines.forEach((lineText, idx) => {
    if (/\b(?:execute|exec_query|RunSQL|op\.execute|raw|query)\b[^;\n]*(?:#\{|f['"]|%\(|\.format\(|\+|\$\{)/i
          .test(lineText) &&
        /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b/i
          .test(lineText)) {
      sqEmit(ctx, "MIG-305", idx + 1, 1,
        "Migration raw SQL is built with interpolation/" +
        "concatenation; use bound parameters or fixed DDL.",
        "POTENTIAL");
    }
    if (/\$executeRawUnsafe\s*\(/.test(lineText)) {
      sqEmit(ctx, "MIG-305", idx + 1, 1,
        "Prisma $executeRawUnsafe in a migration/script " +
        "bypasses parameterization; use $executeRaw with " +
        "bound values.",
        "POTENTIAL");
    }
  });
  // irreversible destructive migration
  const destructive =
    /\b(?:DROP\s+(?:TABLE|COLUMN)|TRUNCATE|remove_column|drop_table)\b/i
      .test(code);
  const hasReverse =
    /\bdef\s+down\b|\breverse_sql\b|\bdef\s+downgrade\b|undo|reversible\s+do/i
      .test(code) ||
    (unit?.statements.some((s) =>
      s.kind === "create" && s.extra?.object === "TABLE") &&
     /\bDROP\s+TABLE\b/i.test(code) === false);
  if (destructive && !hasReverse &&
      /\.(rb|py)$/i.test(f.filename)) {
    sqEmit(ctx, "MIG-306",
      Math.max(1, findLine(/DROP|TRUNCATE|remove_column|drop_table/i)),
      1,
      "Destructive migration has no down/reverse step in " +
      "the supplied file; add a reversible path or document " +
      "the backup/restore plan.",
      "OBSERVATION");
  }
}

/* ============ config / migration / backup analysis ============ */
export interface SqlConfigInventory {
  products: { product: string; version: string; line: number;
    file: string }[];
  connectionTargets: string[];
}
function sqCmpVersion(a: string, b: string): number {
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
export function sqlVersionAffected(version: string,
  affected: string): boolean {
  const clean = version.replace(/^[~>=< ]+/, "");
  if (!clean) return false;
  return affected.split(",").every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w.+-]+)$/);
    if (!m) return false;
    const cmp = sqCmpVersion(clean, m[2]);
    switch (m[1] ?? "=") {
      case "<": return cmp < 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case ">=": return cmp >= 0;
      default: return cmp === 0;
    }
  });
}

export function parseSqlConfigInventory(
  files: SqlFileInput[]): SqlConfigInventory {
  const products: SqlConfigInventory["products"] = [];
  const targets = new Set<string>();
  for (const f of files) {
    f.code.split(/\r?\n/).forEach((lineText, idx) => {
      const img = lineText.match(
        /\b(postgres(?:ql)?|mysql|mariadb|mongo(?:db)?|redis|mssql|sqlserver|oracle)(?::|-)([\d]+(?:\.[\d]+){0,2})\b/i);
      if (img && /image|version|FROM/i.test(lineText)) {
        products.push({
          product: img[1].toLowerCase().replace("postgresql",
            "postgres"),
          version: img[2], line: idx + 1, file: f.filename,
        });
      }
      const url = lineText.match(
        /\b(postgres(?:ql)?|mysql|mariadb|sqlserver|mssql|oracle|mongodb):\/\/([^/\s:@]+)(?::[^@\s/]*)?@([^/\s:]+)/i);
      if (url) {
        targets.add(`${url[1].toLowerCase()}://${url[3]} ` +
          `(user ${url[2]}, password redacted)`);
      }
    });
  }
  return { products, connectionTargets: [...targets] };
}

const SQ_DB_PORTS = [5432, 3306, 1433, 1521, 27017, 6379, 9200];
const SQ_DB_CONTEXT =
  /\b(postgres(?:ql)?|mysql|mariadb|mongo(?:db)?|redis|mssql|sqlserver|oracle|database|db)\b/i;

export function analyzeSqlConfigSpecs(
  files: SqlFileInput[], options: SqlOptions = {},
): FindingSpec[] {
  const specs: FindingSpec[] = [];
  for (const f of files) {
    if (options.shouldCancel?.()) break;
    const base = (f.filename.split("/").pop() ?? "")
      .toLowerCase();
    const lines = f.code.split(/\r?\n/);
    const ctx: SqEmitCtx = {
      specs, options, lines, filename: f.filename,
    };
    const emit = (id: string, line: number, note: string,
      cls: SqlClassification = "POTENTIAL",
      evidence?: string) =>
      sqEmit(ctx, id, line, 1, note, cls, evidence);
    const isCompose = /^(docker-)?compose\.ya?ml$/.test(base) ||
      (/\.ya?ml$/.test(base) && /^\s*services\s*:/m.test(f.code));
    const isK8s = /\.ya?ml$/.test(base) &&
      /^\s*apiVersion\s*:/m.test(f.code) &&
      /^\s*kind\s*:/m.test(f.code);
    const dbContext = SQ_DB_CONTEXT.test(f.code);

    lines.forEach((lineText, idx) => {
      const line = idx + 1;
      const t = lineText.trim();
      if (!t || t.startsWith("#")) return;
      // --- PostgreSQL config ---
      if (/^listen_addresses\s*=\s*['"]?\*['"]?/i.test(t)) {
        emit("DBCFG-201", line,
          "listen_addresses='*' exposes PostgreSQL on every " +
          "interface; bind to localhost/private interfaces " +
          "and restrict pg_hba.conf.",
          "CONFIRMED");
      }
      if (/^ssl\s*=\s*(?:off|false|0)\b/i.test(t) &&
          (base.includes("postgres") || base.endsWith(".conf"))) {
        emit("DBCFG-202", line,
          "ssl=off disables PostgreSQL TLS; enable ssl with " +
          "a valid certificate and require hostssl in pg_hba.",
          "CONFIRMED");
      }
      if (/^password_encryption\s*=\s*['"]?md5\b/i.test(t)) {
        emit("DBCFG-203", line,
          "password_encryption=md5 stores weak hashes; use " +
          "scram-sha-256 and reset passwords.",
          "CONFIRMED");
      }
      if (/^log_statement\s*=\s*['"]?all\b/i.test(t)) {
        emit("DBCFG-204", line,
          "log_statement=all records every query including " +
          "literal secrets/PII; use ddl/mod or none in " +
          "production and protect logs.",
          "OBSERVATION");
      }
      // --- pg_hba.conf ---
      if (base === "pg_hba.conf" ||
          /^(?:host|hostssl|hostnossl|local)\s+\S+\s+\S+/.test(t)) {
        const parts = t.split(/\s+/);
        const method = parts[parts.length - 1]?.toLowerCase();
        const address = parts.find((p) =>
          /^(?:\d{1,3}\.){3}\d{1,3}\/\d+$/.test(p) ||
          p === "::0/0" || p === "0.0.0.0/0");
        if (method === "trust") {
          emit("DBCFG-205", line,
            "pg_hba trust authentication requires no password; " +
            "use scram-sha-256 (hostssl) or peer for local " +
            "admin only.",
            "CONFIRMED");
        }
        if (address === "0.0.0.0/0" || address === "::0/0") {
          emit("DBCFG-206", line,
            "pg_hba allows connections from the whole " +
            "internet (0.0.0.0/0); restrict to app subnets " +
            "and require hostssl + scram-sha-256.",
            "CONFIRMED");
        }
        if (method === "md5") {
          emit("DBCFG-207", line,
            "pg_hba md5 authentication is weak (offline " +
            "cracking/pass-the-hash); migrate to scram-sha-256.",
            "POTENTIAL");
        }
        if (method === "ident" && parts[0] !== "local") {
          emit("DBCFG-208", line,
            "pg_hba host ident trusts a spoofable ident " +
            "response; use scram-sha-256 or certificates.",
            "POTENTIAL");
        }
      }
      // --- MySQL/MariaDB config ---
      if (/^bind-address\s*=\s*(?:0\.0\.0\.0|::|\*)\s*$/i
          .test(t)) {
        emit("DBCFG-209", line,
          "bind-address exposes MySQL on every interface; " +
          "bind to 127.0.0.1/private interface and firewall " +
          "3306.",
          "CONFIRMED");
      }
      if (/^skip-grant-tables\b/i.test(t)) {
        emit("DBCFG-210", line,
          "skip-grant-tables disables MySQL authentication " +
          "entirely; remove it outside offline recovery.",
          "CONFIRMED");
      }
      if (/^secure[-_]file[-_]priv\s*=\s*(?:""|'')?\s*$/i
            .test(t) ||
          /^secure[-_]file[-_]priv\s*=\s*\/\s*$/i.test(t)) {
        emit("DBCFG-211", line,
          "secure_file_priv empty/root lets SQL read/write " +
          "server files; set it to a dedicated directory or " +
          "NULL to disable.",
          "CONFIRMED");
      }
      if (/^local[-_]infile\s*=\s*(?:1|on|true)\b/i.test(t)) {
        emit("DBCFG-212", line,
          "local_infile=1 enables LOAD DATA LOCAL client-file " +
          "disclosure by rogue servers; disable unless needed.",
          "POTENTIAL");
      }
      if (/^require_secure_transport\s*=\s*(?:off|false|0)\b/i
            .test(t) ||
          (/^ssl\s*=\s*(?:0|off|false)\b/i.test(t) &&
           /(?:my|mysql|mariadb)/.test(base))) {
        emit("DBCFG-213", line,
          "MySQL does not require secure transport; set " +
          "require_secure_transport=ON with valid certificates.",
          "CONFIRMED");
      }
      if (/^general[-_]log\s*=\s*(?:1|on|true)\b/i.test(t)) {
        emit("DBCFG-214", line,
          "general_log records every query including literal " +
          "secrets; disable in production or protect/rotate " +
          "the log.",
          "OBSERVATION");
      }
      if (/default[-_]authentication[-_]plugin\s*=\s*mysql_native_password/i
          .test(t)) {
        emit("DBCFG-215", line,
          "mysql_native_password is the legacy SHA1-based " +
          "plugin; prefer caching_sha2_password.",
          "OBSERVATION");
      }
      // --- connection strings anywhere in config ---
      const connUrl = lineText.match(
        /\b(postgres(?:ql)?|mysql|mariadb|sqlserver|mssql|oracle|mongodb(?:\+srv)?):\/\/([^/\s:@]+):([^@\s/]+)@/i);
      if (connUrl && !SQ_PLACEHOLDER.test(connUrl[3]) &&
          !/\$\{|<%|ENV|process\.env/i.test(connUrl[3])) {
        emit("DBCFG-216", line,
          `${connUrl[1]} connection string embeds a literal ` +
          "password (redacted); inject it from a secret " +
          "manager/environment and rotate it.",
          "CONFIRMED",
          `${connUrl[1]}://${connUrl[2]}:[redacted]@…`);
        if (/^(postgres|root|sa|system|sys|admin)$/i
            .test(connUrl[2])) {
          emit("DBCFG-218", line,
            `Application connects as database admin ` +
            `'${connUrl[2]}'; create a least-privilege app role.`,
            "POTENTIAL");
        }
      }
      const connKv = lineText.match(
        /\b(?:Server|Data Source|Host)\s*=[^"\n]*?\b(?:Password|Pwd)\s*=\s*([^;\s"']+)/i) ??
        lineText.match(
          /\bjdbc:[^;\s"']*[?&;]password=([^&;\s"']+)/i);
      if (connKv && !SQ_PLACEHOLDER.test(connKv[1]) &&
          !/\$\{|<%/.test(connKv[1])) {
        emit("DBCFG-216", line,
          "Connection string embeds a literal password " +
          "(redacted); inject it from a secret manager.",
          "CONFIRMED", "Server=…;Password=[redacted]");
      }
      if (/\b(?:User Id|Uid|User)\s*=\s*(sa|root|postgres|system)\b/i
          .test(lineText) &&
          /(?:Server|Data Source|Host|jdbc|connection)/i
            .test(lineText)) {
        emit("DBCFG-218", line,
          "Application connects as a database admin account; " +
          "create a least-privilege app role.",
          "POTENTIAL");
      }
      if (/\bsslmode\s*=\s*disable\b/i.test(lineText) ||
          /\bTrustServerCertificate\s*=\s*true\b/i
            .test(lineText) ||
          /\bEncrypt\s*=\s*(?:false|no)\b/i.test(lineText) &&
            /(?:Server|Data Source)/i.test(lineText) ||
          /\bssl-mode\s*=\s*DISABLED\b/i.test(lineText) ||
          /\buseSSL\s*=\s*false\b/i.test(lineText)) {
        emit("DBCFG-217", line,
          "Database connection disables TLS or certificate " +
          "verification (MITM surface); require TLS with a " +
          "verified certificate.",
          "CONFIRMED");
      }
      if (/\brejectUnauthorized\s*:\s*false\b/.test(lineText)) {
        emit("DBCFG-226", line,
          "rejectUnauthorized:false accepts any TLS " +
          "certificate for the database connection; provide " +
          "the CA certificate instead.",
          "CONFIRMED");
      }
      const mongoNoAuth = lineText.match(
        /\bmongodb(?:\+srv)?:\/\/([^/\s:@]+)(?::\d+)?(?:\/|\s|"|'|$)/i);
      if (mongoNoAuth && !connUrl) {
        emit("DBCFG-236", line,
          "MongoDB connection string has no credentials " +
          "(noted as observation; MongoDB is outside SQL " +
          "scope) — verify authentication is enabled.",
          "OBSERVATION");
      }
      // --- ORM config ---
      if (/hbm2ddl\.auto\s*[=:]\s*(?:create-drop|create|update)\b/i
            .test(lineText) ||
          /hbm2ddl\.auto["']?\s*>\s*(?:create-drop|create|update)\s*</i
            .test(lineText)) {
        emit("DBCFG-219", line,
          "Hibernate hbm2ddl auto create/create-drop/update " +
          "can destroy/alter production schema; use validate " +
          "plus migrations.",
          "POTENTIAL");
      }
      if (/(?:show_sql|show-sql)\s*[=:]\s*true\b/i.test(lineText) ||
          /["']?logging["']?\s*:\s*(?:true|console\.log)\b/
            .test(lineText) && dbContext) {
        emit("DBCFG-220", line,
          "ORM SQL logging can record literal secrets/PII; " +
          "disable in production or mask parameters.",
          "OBSERVATION");
      }
      if (base === "settings.py" &&
          /["']PASSWORD["']\s*:\s*["']([^"']{4,})["']/
            .test(lineText)) {
        const m = lineText.match(
          /["']PASSWORD["']\s*:\s*["']([^"']+)["']/);
        if (m && !SQ_PLACEHOLDER.test(m[1])) {
          emit("DBCFG-221", line,
            "Django DATABASES password is a literal in " +
            "settings.py (redacted); read it from the " +
            "environment/secret manager.",
            "CONFIRMED", "'PASSWORD': '[redacted]'");
        }
      }
      if ((base === "database.yml" || base === "database.yaml") &&
          /^\s*password\s*:\s*['"]?([^\s'"]{4,})/i
            .test(lineText)) {
        const m = lineText.match(
          /password\s*:\s*['"]?([^\s'"]+)/i);
        if (m && !/<%|ENV|credentials/i.test(m[1]) &&
            !SQ_PLACEHOLDER.test(m[1])) {
          emit("DBCFG-223", line,
            "Rails database.yml password is a literal " +
            "(redacted); use ENV/Rails credentials.",
            "CONFIRMED", "password: [redacted]");
        }
      }
      if (/\.env/.test(base) &&
          /^[A-Z0-9_]*(?:DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD)=(.{4,})$/i
            .test(t)) {
        const m = t.match(/=([^=]+)$/);
        if (m && !SQ_PLACEHOLDER.test(m[1]) &&
            !/^\$\{/.test(m[1])) {
          emit("DBCFG-222", line,
            ".env contains a literal database password " +
            "(redacted); ensure the file is never committed " +
            "and rotate if exposed.",
            "POTENTIAL",
            t.replace(/=.*$/, "=[redacted]"));
        }
      }
      if (base === "schema.prisma" || base === "prisma.schema") {
        if (/\burl\s*=\s*"(?:postgres(?:ql)?|mysql|sqlserver):\/\/[^"]*:[^"@]+@/i
            .test(lineText)) {
          emit("DBCFG-224", line,
            "Prisma datasource url embeds a literal password " +
            "(redacted); use env(\"DATABASE_URL\").",
            "CONFIRMED", "url = \"[redacted]\"");
        }
      }
      if (/\bsynchronize\s*:\s*true\b/.test(lineText) &&
          /(typeorm|dataSource|DataSource|createConnection)/i
            .test(f.code)) {
        emit("DBCFG-225", line,
          "TypeORM synchronize:true auto-alters/drops schema " +
          "on boot; disable in production and use migrations.",
          "POTENTIAL");
      }
      // fallback default passwords
      if (/\$\{(?:DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD):-([^}]{3,})\}/i
            .test(lineText) ||
          /(?:os\.environ\.get|ENV\.fetch|getenv)\s*\(\s*["'](?:DB_PASSWORD|DATABASE_PASSWORD)["']\s*,\s*["']([^"']{3,})["']/i
            .test(lineText) ||
          /process\.env\.(?:DB_PASSWORD|DATABASE_PASSWORD)\s*\|\|\s*["']([^"']{3,})["']/
            .test(lineText)) {
        emit("DBCFG-238", line,
          "Hardcoded fallback database password is used when " +
          "the env var is missing (redacted); fail fast " +
          "instead of defaulting to a known password.",
          "CONFIRMED");
      }
      // SQLite public path
      if (/sqlite3?:\/\/\/[^\s"']*(?:public|static|www|htdocs|webroot)\//i
            .test(lineText) ||
          /(?:DATABASE|DB)(?:_PATH|_FILE)?\s*[=:]\s*['"]?[^\s"']*(?:public|static|www|htdocs|webroot)\/[^\s"']*\.db/i
            .test(lineText)) {
        emit("DBCFG-235", line,
          "SQLite database file sits under a public/webroot " +
          "path and may be downloadable; move it outside " +
          "the document root.",
          "POTENTIAL");
      }
      if (/(?:BACKUP_DIR|BACKUP_PATH|DUMP_DIR)\s*[=:]\s*['"]?[^\s"']*(?:public|www|htdocs|webroot)\//i
          .test(lineText)) {
        emit("DBCFG-237", line,
          "Database backup path is under a public/webroot " +
          "directory; store backups privately with encryption.",
          "POTENTIAL");
      }
      if (/(?:journal_mode|synchronous)\s*[=:]\s*['"]?(?:OFF|NONE|MEMORY)\b/i
          .test(lineText)) {
        emit("DBCFG-239", line,
          "SQLite journal/synchronous OFF risks corruption " +
          "on crash; keep WAL + synchronous=FULL/NORMAL.",
          "OBSERVATION");
      }
      // Flyway / Liquibase
      if (/^(?:flyway\.password|liquibase\.command\.password|password)\s*=\s*(\S{4,})/i
            .test(t) &&
          /(flyway|liquibase)/.test(base)) {
        const m = t.match(/=\s*(\S+)/);
        if (m && !SQ_PLACEHOLDER.test(m[1]) &&
            !/^\$\{/.test(m[1])) {
          emit("MIG-319", line,
            "Migration tool config contains a literal " +
            "database password (redacted); inject it from " +
            "the environment/secret manager.",
            "CONFIRMED", t.replace(/=.*$/, "=[redacted]"));
        }
      }
      if (/flyway\.cleanDisabled\s*=\s*false/i.test(t) ||
          /cleanOnValidationError\s*[:=]\s*true/i.test(t)) {
        emit("MIG-320", line,
          "Flyway clean is enabled: it drops every object " +
          "in the schema; set flyway.cleanDisabled=true " +
          "outside disposable dev databases.",
          "CONFIRMED");
      }
    });

    // --- Docker Compose (whole-file context) ---
    if (isCompose) {
      lines.forEach((lineText, idx) => {
        const line = idx + 1;
        const port = lineText.match(
          /-\s*["']?(?:(\d{1,3}(?:\.\d{1,3}){3}):)?(\d{2,5}):(\d{2,5})["']?/);
        if (port && dbContext &&
            SQ_DB_PORTS.includes(parseInt(port[3], 10)) &&
            port[1] !== "127.0.0.1") {
          emit("DBCFG-227", line,
            `Database port ${port[3]} is published on all ` +
            "interfaces; bind 127.0.0.1 or keep it on the " +
            "private compose network only.",
            "CONFIRMED");
        }
        const pw = lineText.match(
          /\b(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MARIADB_ROOT_PASSWORD|MONGO_INITDB_ROOT_PASSWORD)\s*[:=]\s*["']?([^\s"']{4,})/);
        if (pw && !/^\$\{/.test(pw[2]) &&
            !SQ_PLACEHOLDER.test(pw[2])) {
          emit("DBCFG-228", line,
            `${pw[1]} is a literal in compose (redacted); ` +
            "use a Docker secret / env file outside the repo.",
            "CONFIRMED", `${pw[1]}: [redacted]`);
        }
        if (/^\s*privileged\s*:\s*true\b/.test(lineText) &&
            dbContext) {
          emit("DBCFG-229", line,
            "Database service runs privileged; databases do " +
            "not need host-level privilege. Remove it.",
            "POTENTIAL");
        }
        if (/cap_add\s*:/.test(lineText) && dbContext &&
            /SYS_ADMIN/.test(f.code)) {
          emit("DBCFG-229", line,
            "Database service adds SYS_ADMIN capability; " +
            "remove unnecessary capabilities.",
            "POTENTIAL");
        }
        const img = lineText.match(
          /image\s*:\s*["']?(postgres|mysql|mariadb|mongo|redis|mssql\/server)(?::([^\s"']+))?/i);
        if (img && (!img[2] || img[2] === "latest")) {
          emit("DBCFG-230", line,
            `Database image ${img[1]} is unpinned ` +
            "(latest/no tag); pin a tested version for " +
            "reproducible, patchable deployments.",
            "OBSERVATION");
        }
      });
    }
    // --- Kubernetes (whole-file context) ---
    if (isK8s) {
      const isSecret = /kind\s*:\s*Secret\b/.test(f.code);
      const isService = /kind\s*:\s*Service\b/.test(f.code);
      lines.forEach((lineText, idx) => {
        const line = idx + 1;
        if (isSecret &&
            /^\s*(?:password|db-password|database-password|postgres-password|mysql-password)\s*:\s*["']?([^\s"']{4,})/i
              .test(lineText) &&
            /stringData\s*:/.test(f.code)) {
          const m = lineText.match(/:\s*["']?([^\s"']+)/);
          if (m && !SQ_PLACEHOLDER.test(m[1])) {
            emit("DBCFG-231", line,
              "Kubernetes Secret stringData holds a literal " +
              "password in the manifest (redacted); create " +
              "secrets out-of-band / via external-secrets.",
              "CONFIRMED",
              lineText.replace(/:\s*.*$/, ": [redacted]"));
          }
        }
        if (isService && dbContext &&
            /^\s*type\s*:\s*(?:LoadBalancer|NodePort)\b/
              .test(lineText)) {
          emit("DBCFG-232", line,
            "Database Service is exposed outside the cluster " +
            "(LoadBalancer/NodePort); keep it ClusterIP and " +
            "reach it through the application tier.",
            "POTENTIAL");
        }
        if (/name\s*:\s*["']?[A-Z0-9_]*(?:DB_PASSWORD|DATABASE_PASSWORD|POSTGRES_PASSWORD|MYSQL_PASSWORD)/i
              .test(lineText)) {
          const next = lines[idx + 1] ?? "";
          const vm = next.match(/^\s*value\s*:\s*["']?([^\s"']{4,})/);
          if (vm && !SQ_PLACEHOLDER.test(vm[1])) {
            emit("DBCFG-233", idx + 2,
              "Kubernetes env value is a literal database " +
              "password (redacted); use valueFrom.secretKeyRef.",
              "CONFIRMED", "value: [redacted]");
          }
        }
        if (dbContext &&
            (/^\s*privileged\s*:\s*true\b/.test(lineText) ||
             /^\s*runAsUser\s*:\s*0\s*$/.test(lineText))) {
          emit("DBCFG-234", line,
            "Database container runs privileged/as root; " +
            "use the image's non-root user and drop " +
            "capabilities.",
            "POTENTIAL");
        }
      });
    }
    // --- backup scripts (static text only) ---
    const isBackupScript = /\.(sh|bash)$/i.test(base) &&
      /\b(pg_dump|pg_dumpall|mysqldump|mariadb-dump|sqlite3|xtrabackup|mongodump)\b/
        .test(f.code);
    if (isBackupScript) {
      analyzeBackupScript(f, ctx);
    }
    analyzeHardcodedSecrets(f, options, specs);
    // --- imported advisory intel (product version in config) ---
    if (options.intel?.length) {
      const inv = parseSqlConfigInventory([f]);
      for (const prod of inv.products) {
        for (const entry of options.intel) {
          const ep = entry.product.toLowerCase()
            .replace("postgresql", "postgres");
          if (ep !== prod.product) continue;
          if (entry.affected &&
              sqlVersionAffected(prod.version, entry.affected)) {
            emit("DBCFG-240", prod.line,
              `${prod.product} ${prod.version} matches ` +
              `imported advisory ${entry.id ?? "(no id)"}` +
              `${entry.title ? ` — ${entry.title}` : ""} ` +
              `(source: ${entry.source ?? "imported intel"}` +
              `${entry.published
                ? `, published ${entry.published}` : ""}` +
              `${entry.fixedVersion
                ? `; fixed in ${entry.fixedVersion}` : ""}).`,
              "CONFIRMED");
          }
        }
      }
    }
  }
  const seen = new Set<string>();
  return specs.filter((s) => {
    const key = `${s.ruleId}|${s.referenceValue}|${s.line}|${s.column}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function analyzeBackupScript(f: SqlFileInput,
  ctx: SqEmitCtx): void {
  const lines = f.code.split(/\r?\n/);
  const emit = (id: string, line: number, note: string,
    cls: SqlClassification = "POTENTIAL",
    evidence?: string) =>
    sqEmit(ctx, id, line, 1, note, cls, evidence);
  let dumpLine = 0;
  lines.forEach((lineText, idx) => {
    const line = idx + 1;
    const isDump = /\b(pg_dump|pg_dumpall|mysqldump|mariadb-dump|mongodump|xtrabackup)\b/
        .test(lineText) ||
      /\bsqlite3\b[^;\n]*\.backup\b/.test(lineText);
    if (isDump && !dumpLine) dumpLine = line;
    if (/\b(?:mysqldump|mariadb-dump|mysql)\b[^;\n]*(?:\s-p(?=[^\s-])\S+|--password=\S+)/.test(lineText) ||
        /\bPGPASSWORD\s*=\s*(?!\$)[^\s;]{3,}/.test(lineText)) {
      emit("MIG-307", line,
        "Database password on the backup command line is " +
        "visible in process lists/history (redacted); use " +
        ".pgpass/.my.cnf with 0600 or a secret manager.",
        "CONFIRMED", sqlRedact(lineText.trim()));
    }
    if (isDump &&
        /(?:>|--result-file=|-f\s+|--file=)\s*["']?[^\s"']*(?:public|www|htdocs|webroot|static)\//i
          .test(lineText)) {
      emit("MIG-308", line,
        "Backup dump is written under a public/webroot " +
        "path where it may be downloadable; write to a " +
        "private directory.",
        "CONFIRMED");
    }
    if (/\bchmod\s+(?:-R\s+)?0?(?:644|664|666|777)\b/
          .test(lineText) &&
        /(dump|backup|\.sql)/i.test(lineText + f.code)) {
      emit("MIG-315", line,
        "Backup dump is made world-readable; chmod 600 and " +
        "store it privately.",
        "POTENTIAL");
    }
    if (/^\s*umask\s+0{3,4}\s*$/.test(lineText.trim())) {
      emit("MIG-315", line,
        "umask 000 makes backup files world-readable; use " +
        "umask 077 in backup scripts.",
        "POTENTIAL");
    }
    if (/\b(?:pg_dump|pg_restore)\b[^;\n]*\s-U\s+(?:postgres|root)\b/
          .test(lineText) ||
        /\b(?:mysqldump|mysql)\b[^;\n]*\s-u\s*(?:root)\b/
          .test(lineText) ||
        /\b(?:sqlcmd|bcp)\b[^;\n]*-U\s*sa\b/.test(lineText)) {
      emit("MIG-316", line,
        "Backup/restore connects as the database superuser; " +
        "use a dedicated backup role with only the needed " +
        "read/lock privileges.",
        "POTENTIAL");
    }
  });
  if (dumpLine) {
    if (!/\b(gpg|age|openssl\s+enc|restic|borg|duplicity|7z\s+a\s+-p|zip\s+-e)\b/
        .test(f.code)) {
      emit("MIG-309", dumpLine,
        "Dump is produced without encryption; pipe it " +
        "through gpg/age or use an encrypted backup tool " +
        "before it leaves the host.",
        "OBSERVATION");
    }
    if (!/(find\b[^;\n]*-mtime|retention|rotate|logrotate|keep[-_ ]?days|--keep)/i
        .test(f.code)) {
      emit("MIG-312", dumpLine,
        "No retention/rotation cleanup found in the backup " +
        "script; old dumps accumulate sensitive data. Add " +
        "a bounded retention policy.",
        "OBSERVATION");
    }
  }
}

/* ============ correlation / project / reports ============ */
/** Group database findings (SQL file + config + ORM CWE-89
 * findings from language engines) without duplicating them:
 * exact duplicates (rule+file+line) are removed, groups are
 * by CWE with rule/file inventories. */
export function correlateDatabaseFindings(
  specs: FindingSpec[],
): {
  deduped: FindingSpec[];
  groups: { cwe: string; count: number; ruleIds: string[];
    files: string[] }[];
  ormFindings: number;
} {
  const seen = new Set<string>();
  const deduped: FindingSpec[] = [];
  for (const s of specs) {
    const key = `${s.ruleId ?? s.id}|${s.referenceValue}|${s.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(s);
  }
  const byCwe = new Map<string, FindingSpec[]>();
  for (const s of deduped) {
    const cwe = s.cwe ?? "CWE-20";
    if (!byCwe.has(cwe)) byCwe.set(cwe, []);
    byCwe.get(cwe)!.push(s);
  }
  const ormRuleIds = new Set(
    ORM_AUDIT.flatMap((o) => o.ruleIds));
  return {
    deduped,
    groups: [...byCwe.entries()].map(([cwe, list]) => ({
      cwe,
      count: list.length,
      ruleIds: [...new Set(list.map((s) => s.ruleId ?? s.id))],
      files: [...new Set(list.map((s) =>
        String(s.referenceValue ?? "")))],
    })).sort((a, b) => b.count - a.count),
    ormFindings: deduped.filter((s) =>
      ormRuleIds.has(s.ruleId ?? s.id) &&
      s.language !== "sql").length,
  };
}

const SQ_LIMITATIONS =
  "Own TypeScript SQL parser, NOT libpg_query/sqlglot/" +
  "JSqlParser: dialect-aware syntax AST for PostgreSQL, " +
  "MySQL, MariaDB-compatible subset (plus SEQUENCE/RETURNING " +
  "fixtures), SQLite, SQL Server T-SQL and Oracle PL/SQL as " +
  "fixture-verified; no database catalog/semantic model, so " +
  "object existence and effective runtime privileges cannot " +
  "be proven from supplied files. A SQL file alone rarely " +
  "proves exploitability — indicators are POTENTIAL/" +
  "OBSERVATION unless the supplied text is itself the " +
  "dangerous configuration. Unsupported syntax is labelled " +
  "partial-parse. Advisory correlation uses imported intel " +
  "only (shipped dataset empty; no CVE/version fabricated). " +
  "Scanned SQL is never executed, no live/production " +
  "database is connected to, database files are never " +
  "modified, and migration/backup scripts never run.";

export function sqlSourceDetails(code: string,
  filename = "input.sql", options: SqlOptions = {},
): Record<string, string> {
  const unit = parseSql(code, filename, options.dialect);
  return {
    sqlDialect: unit.dialect,
    dialectEvidence: unit.dialectEvidence.join("; ") ||
      "no dialect-specific syntax detected (generic SQL)",
    sqlRules: String(SQL_RULES.length),
    statements: String(unit.statements.length),
    tables: unit.tables.slice(0, 20).join(", ") || "none",
    placeholders: unit.placeholders.join(", ") || "none",
    migration: unit.isMigration ? "yes" : "no",
    dump: unit.isDump ? "yes (dump header detected)" : "no",
    sqlParser:
      "not used (libpg_query/sqlglot/JSqlParser need native/" +
      "Python/JVM runtimes; own TypeScript parser, no " +
      "catalog/semantic proof claim)",
  };
}

export function analyzeSql(code: string,
  filename = "input.sql", options: SqlOptions = {},
): AnalysisResult {
  const { specs, units } = analyzeSqlSpecs(
    [{ filename, code }], options);
  const unit = units[0];
  return makeResult("web-source",
    { kind: "source", value: filename }, specs, {
      language: "sql",
      method: "SQL lexer + recursive-descent/Pratt dialect-aware AST (PostgreSQL/MySQL/MariaDB-subset/SQLite/T-SQL/Oracle) + privilege/config/migration analysis (Phase 54, own parser not libpg_query/sqlglot/JSqlParser); scanned SQL never executed, no database connection",
      ...sqlSourceDetails(code, filename, options),
      parseDiagnostics: unit?.diagnostics.length
        ? unit.diagnostics.map((d) =>
            `${d.line}:${d.col} ${d.message}`).join("; ")
            .slice(0, 500)
        : "none",
      lineCount: String(code.split(/\r?\n/).length),
      note: "CONFIRMED = dangerous configuration/literal in supplied text; POTENTIAL = static indicator, manual review; OBSERVATION = hardening note, not a proven vulnerability",
    });
}

export interface SqlProjectOptions extends SqlOptions {
  /** CWE-89/ORM findings from language engines to correlate
   * (reused, deduplicated — never regenerated here). */
  externalSpecs?: FindingSpec[];
}
export function analyzeSqlProject(files: SqlFileInput[],
  options: SqlProjectOptions = {}): AnalysisResult {
  const sqlFiles = files.filter((f) =>
    isSqlSourceFile(f.filename));
  const migrationFiles = files.filter((f) =>
    isSqlMigrationFile(f.filename) &&
    !isSqlSourceFile(f.filename));
  const configFiles = files.filter((f) =>
    isSqlConfigFile(f.filename) &&
    !sqlFiles.includes(f) && !migrationFiles.includes(f));
  const { specs, units } = analyzeSqlSpecs(sqlFiles, options);
  const configSpecs = analyzeSqlConfigSpecs(
    [...configFiles, ...migrationFiles.filter((f) =>
      /\.(sh|bash|conf|properties|ya?ml|json|prisma)$/i
        .test(f.filename))], options);
  const migrationSpecs: FindingSpec[] = [];
  for (const f of migrationFiles) {
    analyzeMigrationText(f, options, migrationSpecs);
  }
  const all = [...specs, ...configSpecs, ...migrationSpecs,
    ...(options.externalSpecs ?? [])];
  const correlation = correlateDatabaseFindings(all);
  const inventory = parseSqlConfigInventory(
    [...configFiles, ...sqlFiles]);
  const dialects = [...new Set(units.map((u) => u.dialect))];
  return makeResult("web-source",
    { kind: "source", value: files[0]?.filename ?? "sql-project" },
    correlation.deduped, {
      language: "sql",
      method: "SQL dialect-aware AST + privilege review + database config (postgresql.conf/pg_hba/my.cnf/connection strings/ORM/compose/k8s) + migration/backup static analysis + ORM CWE-89 correlation (Phase 54, own parser); SQL never executed, no database connection, scripts never run",
      sqlRules: String(SQL_RULES.length),
      sqlFiles: String(sqlFiles.length),
      configFiles: configFiles.map((f) => f.filename)
        .join(", ") || "none supplied",
      migrationFiles: String(
        sqlFiles.filter((f) => isSqlMigrationFile(f.filename))
          .length + migrationFiles.length),
      dialects: dialects.join(", ") || "none detected",
      privilegeFindings: String(correlation.deduped.filter(
        (s) => s.category === "privilege").length),
      configFindings: String(configSpecs.length),
      migrationFindings: String(correlation.deduped.filter(
        (s) => s.category === "migration" ||
          s.category === "backup").length),
      ormFindings: String(correlation.ormFindings),
      databaseGroups: correlation.groups.map((g) =>
        `${g.cwe} x${g.count} [${g.ruleIds.join(",")}]`)
        .join("; ") || "none",
      ormAudit: ORM_AUDIT.map((o) =>
        `${o.orm}: ${o.ruleIds.join(",")} (tested)`).join("; "),
      products: inventory.products.map((p) =>
        `${p.product} ${p.version}`).join(", ") ||
        "no product version stated in config evidence",
      connectionTargets: inventory.connectionTargets
        .join("; ") || "none",
      advisorySources: options.intel?.length
        ? `imported intel (${options.intel.length} entries; source/freshness cited per finding)`
        : "built-in advisory dataset is empty (no invented entries); import NVD/OSV/GitHub Advisory intel to match",
      limitations: SQ_LIMITATIONS,
      note: "CONFIRMED = dangerous configuration/literal in supplied text; POTENTIAL = static indicator; OBSERVATION = hardening note",
    });
}

function sqSeveritySummary(result: AnalysisResult): string {
  const counts: Record<string, number> = {};
  for (const f of result.findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .filter((s) => counts[s])
    .map((s) => `${s} ${counts[s]}`).join(", ") || "no findings";
}
export function sqlReportJson(result: AnalysisResult): string {
  return JSON.stringify({
    report: "SafePhone BD SQL & Database Security Report",
    analyzerVersion: SQL_ANALYZER_VERSION,
    ruleVersion: SQL_RULE_VERSION,
    sqlParserVersion: SQL_PARSER_VERSION,
    generatedAt: new Date().toISOString(),
    summary: sqSeveritySummary(result),
    limitations: SQ_LIMITATIONS,
    ormAudit: ORM_AUDIT,
    result,
  }, null, 2);
}
export function sqlReportSarif(result: AnalysisResult): string {
  const rules = [...new Map(result.findings.map((f) =>
    [f.ruleId ?? f.findingId, f])).entries()]
    .map(([id, f]) => {
      const meta = SQL_RULE_MAP.get(id);
      return {
        id,
        name: id.replace(/[^A-Za-z0-9]/g, ""),
        shortDescription: { text: (meta?.name.en ??
          f.explanation.en).slice(0, 200) },
        fullDescription: { text: meta?.description.en ??
          f.explanation.en },
        help: { text: f.remediation.en },
        properties: { cwe: f.cwe ?? meta?.cwe ?? "",
          severity: f.severity,
          tags: ["security", "sql", "database"] },
      };
    });
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "SafePhone BD SQL & Database Analyzer",
        version: SQL_ANALYZER_VERSION,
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
export function sqlReportCsv(result: AnalysisResult): string {
  const esc = (s: string) => `"${s.replace(/"/g, '""')}"`;
  const rows = [["ruleId", "severity", "cwe", "verification",
    "file", "line", "column", "evidence", "explanation",
    "remediation"].join(",")];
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
export function sqlReportHtml(result: AnalysisResult): string {
  const esc = (s: string) => s.replace(/&/g, "&amp;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = result.findings.map((f) =>
    `<tr><td>${esc(f.ruleId ?? f.findingId)}</td>` +
    `<td>${f.severity}</td><td>${esc(f.cwe ?? "")}</td>` +
    `<td>${esc(f.reference.value)}:${f.reference.line ?? 1}</td>` +
    `<td><code>${esc(f.evidence)}</code></td>` +
    `<td>${esc(f.explanation.en)}</td>` +
    `<td>${esc(f.remediation.en)}</td></tr>`).join("\n");
  const details = Object.entries(result.details ?? {})
    .map(([k, v]) => `<li><b>${esc(k)}</b>: ${esc(v)}</li>`)
    .join("\n");
  return `<!DOCTYPE html><html lang="en"><head>` +
    `<meta charset="utf-8"><title>SafePhone BD SQL &amp; ` +
    `Database Report</title></head><body>` +
    `<h1>SafePhone BD — SQL &amp; Database Security Report</h1>` +
    `<h2>Executive summary</h2><p>Analyzer ` +
    `${SQL_ANALYZER_VERSION} · generated ` +
    `${new Date().toISOString()} · ${result.findings.length} ` +
    `findings (${sqSeveritySummary(result)}). Scanned SQL ` +
    `was never executed, no database was connected to, and ` +
    `migration/backup scripts never ran. Known limitations: ` +
    `${esc(SQ_LIMITATIONS)}</p><ul>${details}</ul>` +
    `<table border="1" cellspacing="0" cellpadding="6">` +
    `<thead><tr><th>Rule</th><th>Severity</th><th>CWE</th>` +
    `<th>Location</th><th>Evidence</th><th>Explanation</th>` +
    `<th>Remediation</th></tr></thead><tbody>${rows}</tbody>` +
    `</table></body></html>`;
}
/** Real zero-dependency PDF 1.4 generation (same engine as
 * Phase 45-53, paginated text report with computed xref). */
export function sqlReportPdf(result: AnalysisResult): Uint8Array {
  const wrap = (text: string, width = 96): string[] => {
    const words = text.replace(/[^\x20-\x7E]/g, "?")
      .split(/\s+/);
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
    "SafePhone BD - SQL & Database Security Report",
    `Analyzer ${SQL_ANALYZER_VERSION}  Generated ${new Date().toISOString()}`,
    `Findings: ${result.findings.length}  (${sqSeveritySummary(result)})`,
    "Scanned SQL was never executed; no database connection was made.",
    "Own TypeScript parser, NOT libpg_query/sqlglot/JSqlParser.",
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
export function benchmarkSql(files: SqlFileInput[]): {
  files: number; loc: number; parseMs: number;
  analyzeMs: number; configMs: number; findings: number;
} {
  const loc = files.reduce(
    (n, f) => n + f.code.split(/\r?\n/).length, 0);
  const t0 = performance.now();
  for (const f of files) {
    if (isSqlSourceFile(f.filename)) parseSql(f.code, f.filename);
  }
  const t1 = performance.now();
  const projectResult = analyzeSqlProject(files);
  const t2 = performance.now();
  analyzeSqlConfigSpecs(
    files.filter((f) => isSqlConfigFile(f.filename)));
  const t3 = performance.now();
  return {
    files: files.length, loc,
    parseMs: Math.round((t1 - t0) * 10) / 10,
    analyzeMs: Math.round((t2 - t1) * 10) / 10,
    configMs: Math.round((t3 - t2) * 10) / 10,
    findings: projectResult.findings.length,
  };
}
