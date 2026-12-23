# SQL & Database Security Analyzer (Phase 54)

SafePhone BD v2.0.0 · Developer: DARK IBRAHIM · Local only.

## What it is

A genuine SQL lexer + recursive-descent/Pratt parser in
TypeScript (`web/src/sql.ts`, ~4,500 lines) producing a real
dialect-aware AST, plus database configuration, privilege,
migration and backup-script static analysis, and ORM
correlation that reuses the existing language engines' CWE-89
findings instead of duplicating them.

**Scanned SQL is never executed, no live/production database
is ever connected to, database files are never modified, and
migration/backup scripts are never run or restored.** No LLM,
no paid APIs, no mandatory cloud. Evidence credentials are
always redacted. Runs fully offline in the PWA (ARM64 phone
included); phone test still pending.

## Parser decision (honest)

External parsers (libpg_query, sqlglot, JSqlParser) need
native/Python/JVM runtimes or new dependencies and cannot run
in the offline phone PWA, so none is used
(`SQL_PARSER_VERSION = "not used"`). This is a dialect-aware
syntax AST with structured statement/clause/expression nodes,
not a database catalog/semantic model: object existence,
types and effective runtime privileges cannot be proven from
supplied files. A SQL file alone rarely proves exploitability,
so findings are labelled CONFIRMED (the supplied text itself
is the dangerous configuration/literal), POTENTIAL (static
indicator, manual review) or OBSERVATION (hardening note).
Unsupported syntax is reported as a labelled partial-parse
observation (SQL-153), never silently misinterpreted.

## Dialects (only as fixture-verified)

- **PostgreSQL:** `$1` params, `::` casts, RETURNING, ILIKE,
  dollar-quoting `$$…$$`, PL/pgSQL bodies parsed as nested SQL
  (EXECUTE/USING/format %I/%L/%s), RLS policies, SECURITY
  DEFINER + search_path.
- **MySQL:** backticks, `?` params, ON DUPLICATE KEY,
  `LIMIT x,y`, DELIMITER procedures, DEFINER views/routines,
  `user@host` accounts.
- **MariaDB:** MySQL-compatible subset plus SEQUENCE /
  RETURNING … INTO fixtures and explicit MariaDB markers.
  This is **not** a claim of distinct full MariaDB support;
  without a distinct marker a file is reported as the
  MySQL-compatible subset.
- **SQLite:** PRAGMA, ATTACH DATABASE, WITHOUT ROWID,
  AUTOINCREMENT, `?NNN` params.
- **SQL Server T-SQL:** `[brackets]`, `@params`, TOP,
  `EXEC sp_executesql` (parameterized form recognized safe),
  GO batches, xp_cmdshell, server/database roles.
- **Oracle:** PL/SQL blocks, `:bind` variables, DUAL,
  CONNECT BY, EXECUTE IMMEDIATE … USING, DBMS_SQL, UTL_*
  packages, profiles.

Statements: SELECT/INSERT/UPDATE/DELETE/MERGE (joins,
subqueries, CTEs, UNION, window functions, CASE),
CREATE/ALTER/DROP (table/view/index/trigger/procedure/
function/user/role/login/schema/database/extension/policy/
profile/user mapping), GRANT/REVOKE, transactions,
constraints/indexes, PREPARE/EXECUTE dynamic SQL per dialect.
Placeholder styles recognized: `?`, `?NNN`, `$1`, `:name`,
`@name`, `@@name`.

## Rules

126 rules, 27 CWE, 13 categories; every rule has BN+EN name/
description/remediation, severity, OWASP mapping, references,
false-positive note and a positive + safe fixture:

- Preserved token-era IDs upgraded to the AST engine:
  SRC-001, SRC-002, SRC-040…SRC-043 (6).
- SQL-101…SQL-160 (60): dynamic SQL per dialect, dangerous
  procedures/functions (xp_cmdshell, LOAD_FILE, INTO OUTFILE,
  COPY … PROGRAM, pg file functions, UTL_*, ATTACH,
  writable_schema, LOAD DATA INFILE), excessive privileges
  (GRANT ALL/GRANT OPTION/PUBLIC, SUPER/FILE/PROCESS,
  SUPERUSER family, sysadmin/db_owner, DBA/SYSDBA, public
  schema CREATE, ownership, RLS disabled/policy-less, audit
  table write grants), weak auth in DDL (literal/empty
  passwords, wildcard host, default admin, CHECK_POLICY off,
  md5 password_encryption, unlimited Oracle profile),
  exposure (literal credential comparison, SELECT * sensitive
  table observation, plaintext sensitive columns, temp
  sensitive tables, sensitive views, plaintext password
  inserts, MD5/SHA1/PASSWORD(), RAND() tokens, hardcoded AES
  keys, FDW/dblink passwords), destructive statements.
- DBCFG-201…DBCFG-240 (40): postgresql.conf
  (listen_addresses, ssl, password_encryption, log_statement),
  pg_hba.conf (trust, 0.0.0.0/0, md5, ident), my.cnf
  (bind-address, skip-grant-tables, secure_file_priv,
  local_infile, require_secure_transport, general_log,
  mysql_native_password), connection strings everywhere
  (URL/JDBC/Server=…;Password=, TLS-disable flags, admin
  users, MongoDB no-auth observation), ORM config (Hibernate
  hbm2ddl/show_sql, Django settings, Laravel .env, Rails
  database.yml, Prisma url, TypeORM synchronize,
  rejectUnauthorized), Docker Compose DB services (public
  port binding, literal password, privileged/SYS_ADMIN,
  unpinned image), Kubernetes (Secret stringData, DB Service
  LoadBalancer/NodePort, env literal password vs
  secretKeyRef, privileged/runAsUser 0), SQLite public path,
  public backup path, env fallback passwords, and DBCFG-240
  imported-advisory matching.
- MIG-301…MIG-320 (20): destructive migration changes
  (drop column/table, truncate, no-WHERE/tautology), raw SQL
  interpolation in app-language migrations, irreversible
  migrations, FK checks left disabled, sensitive plaintext
  columns, RLS/audit removal, plaintext password data
  migrations, dump exposure (sensitive/credential-table
  INSERTs in mysqldump/pg_dump files), backup scripts as
  static text (password on CLI, public path, unencrypted
  dump, no retention, world-readable chmod/umask, superuser
  backup), Flyway/Liquibase literal password and Flyway
  clean enabled.

Rule options: enable/disable lists, suppressions with
justification, declarative custom pattern rules (pattern
only, never executed), dialect override, cancellation.

## ORM / application correlation

Existing language engines already detect SQL injection in
application code; Phase 54 catalogs and correlates those
findings (grouped by CWE, exact duplicates removed) instead
of regenerating them. Verified audit (engine, rule IDs,
tested): Java JDBC/JPA/Hibernate SRC-050/SRC-058; Kotlin
Room/SQLite SRC-058/SRC-060/KOTLIN-104; JS/TS clients
SRC-022 (Prisma `$queryRaw` tagged template recognized
parameterized-safe; no dedicated TypeORM/Knex/Sequelize rule
claimed); Python SQLAlchemy/Django SRC-030/DJ-205; PHP
PDO/Eloquent/Doctrine SRC-010/LV-203/SF-215/WP-221; Go
database/sql SRC-090 (GORM/sqlx not separately claimed);
C/C++ sqlite3/mysql/PQ C-122; Rust SQLx/Diesel
SRC-084/RS-147; C# ADO.NET/EF/Dapper SRC-058/SRC-110/
EF-301…308; Swift SQLite/GRDB/FMDB SW-101; Dart sqflite/
drift SRC-131/DART-101; Ruby Active Record SRC-102/
RAILS-204…239. In a mixed project scan, SQL files + database
config + these ORM findings appear in one result with a
`databaseGroups` CWE summary. Files already owned by other
engines in a mixed scan (database.yml/.env → Ruby/PHP,
settings.py → Python, appsettings.json/web.config → C#) stay
with those engines; standalone `analyzeSqlProject` covers
their database-config fixtures.

## Intel

Advisory correlation uses **imported genuine intel only**
(NVD/OSV/GitHub Advisory entries supplied by the user). The
shipped dataset is empty; no CVE, advisory ID or database
version is ever fabricated. DBCFG-240 fires only when config
evidence states a product version (e.g. a pinned Compose
image) that matches an imported entry's affected range, and
cites source/freshness/fixed version from that entry.

## Reports

JSON, SARIF 2.1.0 (structurally validated in tests; the
official SARIF validator is unavailable offline), CSV, HTML
and a real zero-dependency PDF. Reports carry dialect
detection with evidence, privilege/config/migration counts,
ORM correlation groups, the ORM audit table, severity
summary, evidence with line numbers (secrets redacted) and
the limitations statement.

## Tests

`web/test-phase54.mjs` — 317 checks: per-rule positive+safe
fixture matrix (SQL 66/66+66/66, config 39/39+39/39,
migration/backup 20/20+20/20, DBCFG-240 intel
positive/fixed-version/no-intel), six dialect fixtures,
nine parameterized forms that must not flag dynamic-SQL
rules, secure project with zero findings, vulnerable project
with redaction proof, ORM correlation dedupe/grouping,
malformed SQL labelled partial-parse, oversized rejection,
report structure, count-surface sync (registry/research/
i18n), architecture assert (no fetch/WebSocket/DB/exec APIs
in the engine), measured benchmark. Fixtures are never
executed and no database connection is made.

## Limitations

Own parser, dialect subsets only as fixture-tested; no
catalog/semantic/runtime-privilege proof; no live database
verification (by design); MariaDB is the MySQL-compatible
subset plus named fixtures; shipped advisory intel empty;
Android APK rebuild, Redmi 14C phone test, release keystore
and hosting decision still pending. Version stays 2.0.0,
local only — nothing uploaded/pushed/hosted/published.
