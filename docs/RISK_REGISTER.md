# Risk Register (Phase 37)

The structured register (14 scenarios: server failure, database
corruption, storage failure, network/API/auth outage, worker
failure, power interruption, deployment failure, configuration
corruption, credential compromise, ransomware, accidental deletion,
update failure) lives in `RISK_REGISTER` in `web/src/dr.ts` with
severity, likelihood, impact, mitigation and recovery procedure per
scenario. It is served by `GET /api/admin/bcdr` so the dashboard
and this document cannot drift apart. Recovery procedures are the
runbooks in `docs/runbooks/`.
