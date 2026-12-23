# Python Source Code Security Analyzer (Phase 45)

SafePhone BD v2.0.0 — `web/src/python.ts`, integrated into the
Universal Multi-Language Source Code Security Analyzer
(`web/src/source.ts`), the CLI (compiled-engine reuse) and the
research rule catalog (PYTHON family, 66 rules).

## Parser decision

CPython's built-in `ast` module and LibCST need a Python runtime,
which is unavailable in the offline browser PWA on the phone; a
server-side parser would require uploading source code and break
local-first privacy. Phase 45 therefore ships a genuine Python
lexer + recursive-descent/Pratt parser written in TypeScript:

- Indentation-aware lexing (INDENT/DEDENT), string prefixes,
  f-strings with interpolated expressions, line continuations
- Modules/packages, imports (incl. dynamic `__import__` /
  `importlib`), classes/functions (async, decorators,
  annotations, defaults), comprehensions, `with` / `try` /
  `except` / `finally`, lambda, walrus, `match`, type annotations
- Scope/symbol tracking, call analysis, line/column + end line
- Syntax-error diagnostics with recovery; malformed files never
  crash; unparseable fragments fall back to clearly-labelled
  token rules

Syntax fixtures cover Python 3.8 (walrus, positional-only), 3.10
(`match`, `X | Y` annotations), 3.11 (`except*`) and 3.12 (type
parameters, nested-quote f-strings).

**Not claimed:** full CPython grammar/type system, complete module
resolution (name-based summaries), or type checking.

## Taint analysis

Sources: `request.args/form/json/headers/cookies/files` (Flask),
`request.GET/POST/FILES/body` (Django), FastAPI route parameters
and `UploadFile`, `input()`, `sys.argv`, `os.environ`.
Propagation: assignments, f-string/`format`/`%`/concatenation,
containers, comprehensions, function returns via intra- +
inter-file summaries. Sanitizers: parameterized queries,
`shlex.quote`, `html.escape`/`markupsafe.escape`,
`secure_filename`, `int()`/`float()` casts, allowlist validators.
Findings record the source→sink taint path. Cross-file analysis
is name-based summary taint, not full program analysis.

## Rules — 66

12 upgraded SRC IDs (SRC-001/002/013/030–038) plus PY-101…128
(injection, SSRF, path traversal, crypto, JWT, CSRF, cookies,
deserialization, XXE, TLS, logging), DJ-201…210 (Django
settings/middleware/raw SQL/uploads/permissions), FL-211…215
(Flask secret/session/SSTI/uploads/route auth), FA-216…220
(FastAPI auth dependency/CORS/UploadFile/response exposure/docs)
and PY-301…306 (dependencies). Every rule has CWE + OWASP
mapping, BN+EN remediation, false-positive notes, a positive and
a safe fixture. Framework rules are context-detected; plain
Python receives no framework findings. CONFIRMED = tainted/
constant evidence, POTENTIAL = manual review; a dangerous
function name alone is not a finding.

## Dependencies

Static parsing of `requirements*.txt`, `pyproject.toml` (PEP 621 +
Poetry), `poetry.lock`, `Pipfile`, `Pipfile.lock`, `uv.lock`,
`setup.py` (AST only — **never executed**) and `setup.cfg`.
Direct vs transitive where lockfiles permit; inventory feeds the
shared dependency audit/SBOM. Advisory matches come **only** from
user-imported OSV/NVD/KEV-format intel with source and
last-updated shown; the shipped dataset is empty and no CVE is
ever invented. Unknown versions are distinguished from confirmed
vulnerable ones.

## Reports

JSON, SARIF 2.1.0 (structurally validated; official validator
unavailable offline), CSV, HTML with executive summary, and a
real zero-dependency PDF 1.4 generator (`pythonReportPdf`,
paginated, computed xref). Analyzed code is never executed or
uploaded; packages are never installed.
