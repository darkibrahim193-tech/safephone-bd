# IDE & LSP Integration (Phase 33)

## Language Server

`node tools/lsp/safephone-lsp.mjs` — standard LSP over stdio
(JSON-RPC, Content-Length framing). Supported:
`initialize`, `initialized`, `shutdown`, `exit`,
`textDocument/didOpen|didChange|didClose` (full sync),
`textDocument/publishDiagnostics`, and custom request
`safephone/scanWorkspace {project, files:[{name,text}]}`.

Diagnostics reuse the existing engines; severity mapping:
CRITICAL/HIGH→Error, MEDIUM→Warning, LOW→Information,
INFO→Hint. Analysis uses own-parser AST engines for all 16 languages (Phase 42-55).

Verified only with the scripted LSP client in
`tools/safephone-cli/test-cli.mjs`. No specific editor
compatibility is claimed.

Generic editor configuration (any LSP client): command
`node`, args `["<project>/tools/lsp/safephone-lsp.mjs"]`,
file types: the 16 analyzer languages plus Dockerfile/YAML/JSON.

## VS Code

`tools/vscode-extension/` is a scaffold using stable VS Code API
(commands + diagnostics, CLI invoked with an argument array).
It was **not tested inside VS Code** in the build environment.
Commands: Scan Current File, Scan Workspace. Settings:
`safephone.cliPath`, `safephone.failOn`.

IntelliJ/Android Studio: use the LSP server through an LSP
client plugin; no native plugin is provided or claimed.
Vim/Neovim: point your LSP client at the command above.
