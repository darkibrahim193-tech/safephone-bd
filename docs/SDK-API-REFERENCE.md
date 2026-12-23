# SafePhone BD SDK API Reference (v1.0.0)

## SafePhoneSdk (TypeScript)

- `version`, `toolVersion` — version strings.
- `analyzeFile({name, text}) -> Finding[]` — routes to the
  matching engine (source/manifest/docker/kubernetes/cloud/api/
  network) by file classification.
- `analyzeProject({project, files, rules?, config?}) ->
  {sdkVersion, project, findings, summary, gate, report}`.
- `validateRule(input) -> {ok, errors, rule?}` — declarative
  rule validation; code/script/command fields are rejected.
- `testRule(rule) -> {passed, failed, failures}` — fixture run.
- `validateConfig(input) -> {ok, errors, config}`.
- `report(response, "json"|"csv"|"sarif"|"html"|"markdown")`.

Finding shape = shared schema (`schema/result.schema.json`):
`findingId, ruleId, severity, confidence, reference{kind,value,
line,column}, evidence (redacted), explanation, remediation`.

## SafePhoneClient (Python)

- `version() -> dict`
- `scan(path, fail_on=None, rules=None) -> ScanResult`
  (`findings: list[Finding]`, `summary`, `gate_passed`,
  `exit_code`, `raw`)
- `validate_rule(path) -> bool`, `validate_config(path) -> bool`

Errors raise `SafePhoneError` (CLI missing, usage/runtime
failure). Gate failure is not an exception: `gate_passed=False`.
