# Security Policy — SafePhone BD

Developer: DARK IBRAHIM.

## Supported version

SafePhone BD is developed locally and has not been publicly
released. The only version that receives security fixes is the
current local development version, **2.0.0**. There are no older
supported releases.

## Reporting a vulnerability

Please report suspected vulnerabilities privately, not in a public
issue:

- If this repository is published on GitHub with **private
  vulnerability reporting** enabled (Security tab → "Report a
  vulnerability"), use that channel. Whether it is enabled depends
  on the repository settings chosen by the developer at publication
  time; it cannot be confirmed from the source tree alone.
- Otherwise, contact the developer on Telegram:
  [@Hunter_1B4H14](https://t.me/Hunter_1B4H14).

Please include: affected component (Web/PWA, Android, analyzer,
server, native engine), version/commit if known, steps to reproduce
with a minimal fixture, and the impact you observed. **Do not include
real secrets, personal data, or other people's code** in a report —
use synthetic fixtures. Never test against third-party systems
without their owner's permission; SafePhone BD itself is designed to
analyze only files and targets the user supplies and is authorized
to check.

## Scope notes

- Analyzers are static and local: scanned code, scripts, containers
  and infrastructure definitions are never executed, deployed or
  connected to. A finding is evidence from static analysis, labelled
  CONFIRMED / POTENTIAL / OBSERVATION — it is not proof of
  exploitation.
- Evidence secrets are redacted by design. A report showing a real
  secret value in evidence, a report export, logs or the DOM is a
  security bug — please report it privately as above.
- The shipped threat-intelligence dataset is empty; the app does not
  download advisories automatically.
- No security guarantee is claimed. Known limitations are documented
  in [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md).

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
