# CLI & SDK Distribution

Packages are prepared locally by `prepare-release.mjs` as
deterministic `.tar.gz` files with SHA-256 checksums: CLI 2.0.0,
TypeScript SDK 1.0.0, Python SDK 1.0.0. Nothing is published to
npm/PyPI or any registry.

Tested platform: Linux x86_64 with Node.js >= 22.13 (CLI and
TypeScript SDK) and Python 3 (Python SDK wrapper). Android ARM64,
Linux ARM64, Windows and macOS packages are NOT advertised:
they have not been built or tested. The CLI is a Node source
package, not a native binary.
