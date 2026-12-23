# SafePhone BD VS Code Extension (scaffold)

Status: **not tested inside VS Code** in the build environment.
It uses only stable VS Code API (commands, diagnostics,
configuration) and runs the CLI with an argument array — never a
shell. Commands: `SafePhone BD: Scan Current File`,
`SafePhone BD: Scan Workspace`. Settings: `safephone.cliPath`,
`safephone.failOn`.

For live diagnostics in any LSP-capable editor (VS Code with an
LSP client, Neovim, Emacs, IntelliJ with LSP support), run the
standard Language Server: `node tools/lsp/safephone-lsp.mjs`
(stdio). No editor compatibility beyond the scripted LSP test
client is claimed.
