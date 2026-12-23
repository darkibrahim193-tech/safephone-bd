# CI/CD Integration (Phase 33)

Templates in `ci-templates/`: `github-actions.yml`,
`gitlab-ci.yml`, `Jenkinsfile`. Each builds the engines
(`node web/build.mjs`), scans the project, writes SARIF, and
fails the job through the CLI quality gate (exit code 1 when
findings at or above `--fail-on` exist). Gates use real scan
results only.

Status: templates are **not executed on those platforms** in
this environment; the gate logic itself is unit-tested locally
(`evaluateGate` + CLI exit-code tests). Existing repository
workflows were not modified.

Tune the gate with `safephone.config.json` (`failOn`,
`maxFindings`, `exclude`) or `--fail-on`.
