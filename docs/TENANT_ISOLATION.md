# Tenant Isolation

Isolated per tenant: findings, assets, evidence references,
reports, scan results, credential references, private policies,
audit records, search results, cache entries, exports, job
contexts. Shared read-only resources: imported global threat
intelligence, built-in rule catalog, framework standards — tenants
cannot write them; only a platform administrator can update the
shared catalog locally. Secrets in record data are redacted on
write; audit entries never contain passwords, tokens or keys
(test-asserted). Isolation is application-layer over local
storage — see MULTI_TENANT_ARCHITECTURE.md for the honest limit.
