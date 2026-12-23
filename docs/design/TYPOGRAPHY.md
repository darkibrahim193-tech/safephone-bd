# Typography

Stacks (tokens): sans = system-ui, "Noto Sans Bengali", "Hind Siliguri",
Roboto, sans-serif. Mono = ui-monospace, "Cascadia Mono", Consolas,
"Noto Sans Mono", monospace — used for code, evidence, finding IDs and
security output.

Scale: caption 13px, small 14px, body 16px, large 18px, title 22px,
display 28px. Weights 400/500/600/700. Body line-height 1.65 (Bengali
vowel signs and conjuncts need the extra leading; verified in phone
screenshots, no clipped glyphs), headings 1.3.

Rules: never shrink body text below 14px for content; long technical
strings wrap or scroll inside their container; technical identifiers
(CVE, rule IDs, hashes) are never translated or restyled as prose.
Android uses the same scale via DesignTokens sp values in the
Material 3 Typography.
