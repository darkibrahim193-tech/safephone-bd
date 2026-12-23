# APK Security Analysis (Phase 28)

APK analysis reuses the Phase 18 bounded AXML manifest parser
(package, version, SDK, permissions, explicit debuggable/
allowBackup/exported components) and adds: permission risk
tiers (a single high-risk permission is an observation only;
three or more become a finding), accessibility+overlay
combination, exported-component count, DEX header parsing for
up to 4 `classes*.dex` files, sensitive API indicator strings
(dynamic code loading, process execution, SMS, accessibility),
hardcoded IP/URL extraction from DEX strings, native library
inventory, and v1/v2-v3 signature presence. APKs are never
installed or run. Manifest attributes not explicitly present
are never inferred.
