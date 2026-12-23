# Container SBOM & Vulnerability Correlation (Phase 29)

CycloneDX and SPDX SBOMs are parsed with the Phase 19 importer and
correlated against threat-intelligence datasets the user imported
(Phase 16; shipped intel is empty, no CVE is ever invented).
Ecosystem+name+version matches are CONFIRMED; name-only matches are
POTENTIAL. Dataset name, version and update time are shown with each
match. Components without pinned versions are reported because they
cannot be matched. Strong-copyleft licenses are flagged for manual
review (indicator, not a legal verdict).

No vulnerability found does NOT mean the image is secure.
