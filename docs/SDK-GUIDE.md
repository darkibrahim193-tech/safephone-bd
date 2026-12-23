# SafePhone BD SDK Guide (Phase 33)

SDK version **1.0.0** (tool v2.0.0). Breaking changes bump the
major version; additive changes bump minor.

## TypeScript SDK (`sdk/typescript/`)

```ts
import { SafePhoneSdk } from "./sdk/typescript/index.mjs";
const sdk = new SafePhoneSdk();
const result = sdk.analyzeProject({
  project: "my-app",
  files: [{ name: "app.js", text: "eval(userInput);" }],
  config: { failOn: "HIGH" },
});
console.log(result.findings, result.gate);
const sarif = sdk.report(result, "sarif");
```

Requires Node.js >= 22.13 and `node web/build.mjs` (the SDK
re-exports the compiled engines; types in `index.d.ts`, source of
truth `web/src/devws.ts`).

## Python SDK (`sdk/python/`)

```python
from safephone_sdk import SafePhoneClient
client = SafePhoneClient()
result = client.scan("path/to/project", fail_on="HIGH")
for finding in result.findings:
    print(finding.severity, finding.rule_id, finding.file, finding.line)
print("gate passed:", result.gate_passed)
```

The Python SDK invokes the CLI with an argument list (never a
shell) and returns typed dataclasses. Requires Node.js >= 22.13.

## Not implemented

Rust and Kotlin SDKs are **not** implemented: the Rust core
exposes URL/hash analysis to Android/WASM only, and wrapping it
as a developer SDK without a real API surface would be an empty
wrapper. Android integration remains the app itself.
