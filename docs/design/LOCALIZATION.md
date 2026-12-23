# Localization Guidelines

Bengali (default) and English, switch persisted in localStorage.
Strings live in web/src/i18n.ts and web/src/i18n-ui.ts (centralized
dictionaries, t()/t2()); Phase 38 nav/dashboard/search/dialog/toast
strings were added there. Honest coverage note: some module-internal
status lines are still composed in main.ts with English technical
labels (ids, severities, counts) — technical identifiers are never
translated; full string extraction of all 31 modules is not claimed.

Rules: user-facing prose through the dictionaries; CVE/rule IDs,
hashes, API names and code stay literal; check Bengali text expansion
in phone screenshots (headings wrap, buttons keep 44px height);
line-height 1.65 protects Bengali marks from clipping.
