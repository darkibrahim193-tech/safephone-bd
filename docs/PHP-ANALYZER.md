# PHP Source Code Security Analyzer (Phase 46)

SafePhone BD v2.0.0 — `web/src/php.ts`, integrated into the
Universal Multi-Language Source Code Security Analyzer
(`web/src/source.ts`), the CLI (compiled-engine reuse) and the
research rule catalog (PHP family, 80 rules).

## Parser decision

nikic/PHP-Parser and PHP language-server parsers need a PHP
runtime, which is unavailable in the offline browser PWA on the
phone; a server-side parser would require uploading source code
and break local-first privacy. Phase 46 therefore ships a genuine
PHP lexer + recursive-descent/Pratt parser written in TypeScript:

- Mixed HTML/PHP (`<?php`, `<?=`, inline HTML segments), comments,
  heredoc/nowdoc, string interpolation, backtick shell strings
- Namespaces/use imports, classes/interfaces/traits/enums,
  abstract/final/readonly, promoted constructor properties,
  closures/arrow functions, anonymous classes, attributes
  `#[...]`, union/intersection/nullable types, match, named
  arguments, nullsafe `?->`, try/catch/finally, include/require,
  dynamic method/static calls, variable variables `$$`,
  superglobals, global/static vars, goto/labels, alternative
  syntax (`if: ... endif`)
- Syntax-error diagnostics with recovery; malformed files never
  crash; unparseable fragments fall back to clearly-labelled
  token rules

Syntax fixtures cover PHP 7.4 (typed properties, arrow
functions), 8.0 (match, named arguments, attributes, nullsafe,
union types, constructor promotion), 8.1 (enums, readonly,
intersection types) and 8.2/8.3 constructs as genuinely parsed
(readonly classes).

**Not claimed:** full Zend grammar, complete name/type
resolution (name-based summaries), or type checking.

## Taint analysis

Sources: `$_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES/$_SERVER`,
`php://input`, framework request objects (`$request->input/all/
query/...`), function parameters (potential). Propagation:
assignments, concatenation/interpolation, arrays, foreach,
function returns via intra-file + cross-file summaries.
Sanitizers: prepared-statement binding (placeholders),
`intval`/`floatval`/casts, `htmlspecialchars`/`htmlentities`,
WordPress `esc_html`/`esc_attr`/`esc_url`/`wp_kses` and
`sanitize_*` (context-appropriate; a sanitizer call does not
automatically make the surrounding operation safe), `basename`/
`realpath`, `escapeshellarg`, `filter_var`, `password_hash`,
`hash_equals`, `ldap_escape`, SQL escape functions.
Findings carry CONFIRMED/POTENTIAL classification and
source-to-sink taint-flow evidence. Secret values in evidence
are always redacted.

**Not claimed:** complete interprocedural analysis — summaries
are name-based and flow is sequential per scope.

## Rules (80, 39 CWE)

- 12 upgraded stable SRC IDs (SRC-001/002/010-018/034)
- PHP-101..130 general PHP (LDAP/XPath/template/header
  injection, open redirect, CSRF potential, session cookies,
  password hashing, JWT, type juggling, weak random/crypto,
  phpinfo, extract/parse_str, variable variables, legacy code
  execution, chmod/temp, archive extraction, unsafe download,
  cleartext HTTP, error display, sensitive logging, session
  fixation, unserialize allowed_classes, RFI, world-writable,
  XXE, CORS)
- LV-201..212 Laravel (route auth potential, mass assignment,
  raw SQL, Blade `{!! !!}`, CSRF exempt, upload validation,
  public Storage, APP_DEBUG/APP_KEY in supplied `.env`,
  session/cookie config, Gate/Policy absence potential,
  env() secret fallback, redirect)
- SF-213..220 Symfony (security.yaml access_control/firewall,
  IsGranted absence potential, Doctrine DQL/raw SQL, Twig
  `|raw`/autoescape off, CSRF off, upload, APP_SECRET,
  serializer)
- WP-221..232 WordPress ($wpdb without prepare, nonce,
  capability, wp_ajax nopriv, REST permission_callback,
  shortcode XSS, template echo, upload, wp-config credentials,
  option/metadata, wp_redirect, escape-context misuse)
- PHP-301..306 Composer (unpinned, dev constraints, imported
  intel match, risky repositories/sources, manifest/lock
  mismatch, deprecated/missing license metadata)

Every rule: severity, evidence-based confidence, CWE, OWASP,
Bengali+English name/description/remediation, false-positive
note, evidence requirement, references, version. Rules can be
disabled, restricted to an enabled-only set, suppressed with
justification, and extended with declarative custom rules
(AST call-name matching, no code execution).

Blade (`.blade.php` `{!! !!}` vs `{{ }}`) and Twig (`.twig`
`|raw`) templates are analyzed as template files where supplied.
`.env`, `php.ini`, `security.yaml`/`framework.yaml` config
references are checked with secret values redacted.

## Composer / dependency intelligence

`composer.json`/`composer.lock` are parsed statically — Composer
is never run, packages/scripts are never installed or executed.
Inventory covers direct vs transitive packages, constraints,
license metadata, source URLs and Laravel/Symfony framework
version detection from metadata. Advisory correlation happens
only against imported genuine intel entries (source/freshness
shown); the shipped dataset is empty, so no CVE is ever
fabricated. Project scans exclude `vendor/` by default.

## Reports

JSON, SARIF 2.1.0 (structural validation in tests; the official
validator is unavailable offline), CSV, HTML and a real
zero-dependency PDF 1.4 — executive summary, framework
detection, severity counts, evidence, dependency results,
remediation, timestamp, analyzer version, limitations.

## Privacy / safety

Scanned PHP and Composer scripts are never executed, source
never leaves the device, no LLM, no paid APIs, no new Android
runtime dependencies.
