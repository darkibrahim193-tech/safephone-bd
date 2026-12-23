# Navigation Architecture

Product areas (Phase 38 grouping of the 31 tools):
1. Security overview & reports — Risk Prioritization Queue, Report
2. Web & network security — URL, Headers, Certificate, DNS, API,
   Network Defense, Cloud/Container/Kubernetes
3. Source code & developer — Source Analyzer, Supply Chain, Plugins,
   Developer Workspace
4. Files, malware & forensics — Hash, File Metadata, Forensics, Malware
5. Threat intelligence & research — Threat Intel, Research, SecIntel
6. SOC, automation & lab — Risk & Compliance, SOC/IR, Automation, Lab
7. Enterprise & infrastructure — Release, Enterprise, Fleet, DR
8. Identity & cryptography — Password, Identity, Cryptography

Status badges are honest: "Ready" for complete local tools, "Partial"
for platform/data-limited ones (intel data empty, no Android workspace,
server not deployed, etc. — see phase reports). No planned-module fake
screens exist.

Journeys: dashboard quick actions (URL check, source scan, fix-first
queue, report) are one tap; tool search filters by English/Bengali name
or id; breadcrumbs (Back / Area / Tool) preserve the panel state —
going back never clears entered work; language switch persists
(localStorage sp-lang) and re-renders in place.

## Premium shell navigation

Desktop (>=1024px): persistent sidebar with Dashboard, Tools (31) and
the 8 product areas with real tool counts; collapse persists in
localStorage and shows icon tooltips. Mobile (<1024px): topbar menu
opens the sidebar as a drawer; bottom navigation offers Dashboard,
Tools, Priority and Report. Global search (topbar) matches tool names
in Bengali/English and session finding IDs/explanations; Enter opens
the first hit, Escape closes menus/drawer/search.
