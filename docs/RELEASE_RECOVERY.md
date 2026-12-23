# Release Recovery

Rollback: stop distribution, redeploy/reinstall the last
verified known-good artifact (web: previous `web/dist`; Android:
previous signed APK under the same signing identity — downgrade
installs are refused, so recovery uses a higher versionCode
rebuild of the known-good code). Emergency withdrawal: remove
the artifact and update manifest from the distribution location,
publish a signed advisory manifest if a signing key exists, and
record the incident in the changelog. No device telemetry is
collected; release health comes only from user reports. Update
failures are reported by users, never silently collected.
