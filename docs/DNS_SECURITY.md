# DNS Security

Offline analysis of supplied records (zone lines or JSON):
SPF (+all/?all), DMARC (missing/p=none), DKIM presence when MX
exists, CAA absence, dangling-CNAME takeover indicators (labelled
POTENTIAL, never proof), wildcard records, very low TTL, private IPs
in public records, single nameserver, apex CNAME. DNSSEC is reported
as **record presence only** (`records-present-not-validated`);
validation requires a validating resolver and is not performed
offline. Resolver configuration analysis flags plain DNS, http DoH
endpoints and disabled DNSSEC validation in supplied config; the
resolver comparison table documents published properties, not live
measurements. Encrypted DNS is never claimed active on the device.
