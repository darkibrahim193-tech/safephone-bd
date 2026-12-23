# Versioning Policy

Single source of truth: `release/versions.json`. Semantic
Versioning for every component. Application/Android/Web/CLI share
the application version (2.0.0, set by the developer 2026-12-23,
unchanged until he states a new one). SDK, developer API, plugin
SDK and result schema are independent 1.0.0 contracts; database
schema is an integer (1).

Android versionCode: base 2, arm64-v8a 1002, x86_64 2002
(per-ABI offsets keep updates monotonic). Downgrades are never
allowed. SDK major must match API major; plugin SDK major must
match result schema major. `safephone release check` enforces all
of this against the actual files. Release notes are generated
from `CHANGELOG.md` with `safephone release notes`.
