# Local Developer API (Phase 33)

The local API is an **in-process SDK** (`SafePhoneSdk`) plus an
OpenAPI 3.0 contract document (`localApiOpenApi()` in
`web/src/devws.ts`) mapping operations 1:1 to SDK methods and
CLI commands: `/analyze/file`, `/analyze/project`,
`/rules/validate`, `/config/validate`, `/report`.

There is **no bundled HTTP server**, so there is no live
endpoint, authentication, authorization or rate limiting to
claim. Input validation is enforced by the SDK (invalid requests
throw) and rule/config validators. All analysis is local; no
data leaves the device and no backend is required.

If you embed the SDK in your own service, you own transport
authentication/authorization/rate limiting for that service.
