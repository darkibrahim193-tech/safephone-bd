# Database Migration Policy

Local stores carry an integer schema version (currently 1,
`release/versions.json`). Migrations are stepwise functions with
a pre-migration backup; any failure restores the backup, an
interrupted migration recovers from its journal backup, and a
store newer than the supported schema is refused untouched.
User data is never deleted during an upgrade. Migration,
rollback, downgrade-refusal and recovery are covered by
automated tests on fixtures (`tools/release/test-release.mjs`).
