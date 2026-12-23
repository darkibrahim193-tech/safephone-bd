# Database Schema (local stores)

No SQL database is used by the Web/PWA; state is versioned JSON.
Enterprise store schema v1 (`sp-enterprise` localStorage /
CLI `--state` file): organizations, workspaces, teams, projects,
members, teamMembers, projectMembers, invitations (token hashes
only), records, reviews, approvals, tempGrants, audit (hash
chain), membershipHistory, shared, platformAdmins, counters.
Android uses its existing local storage unchanged; enterprise
workspaces are not ported to Android in this phase. Migration is
non-destructive: legacy/partial shapes load valid fields and fill
policy defaults; corrupt state yields an empty enterprise store
without touching personal-mode data in other stores.
