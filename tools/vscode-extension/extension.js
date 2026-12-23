/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** SafePhone BD VS Code extension scaffold (Phase 33).
 *
 * Honest status: NOT tested inside VS Code in this environment.
 * It uses only the stable VS Code API surface (commands,
 * diagnostics collection, configuration) and invokes the CLI with
 * an argument array via child_process.execFile — never a shell.
 * For live diagnostics in any LSP-capable editor, run
 * tools/lsp/safephone-lsp.mjs (standard LSP over stdio). */
const vscode = require("vscode");
const { execFile } = require("node:child_process");
const path = require("node:path");

function cliPath() {
  const configured = vscode.workspace
    .getConfiguration("safephone").get("cliPath");
  if (configured) return configured;
  const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? "";
  return path.join(folder, "tools", "safephone-cli", "safephone.mjs");
}

function runCli(args) {
  return new Promise((resolvePromise, reject) => {
    execFile(process.execPath, [cliPath(), ...args],
      { timeout: 120000, maxBuffer: 16 * 1024 * 1024 },
      (error, stdout, stderr) => {
        // Exit 1 = quality gate failed; stdout still holds the report.
        if (error && error.code !== 1) {
          reject(new Error(stderr || error.message));
        } else resolvePromise(stdout);
      });
  });
}

async function scan(target, diagnostics) {
  const failOn = vscode.workspace
    .getConfiguration("safephone").get("failOn") || "HIGH";
  const stdout = await runCli(
    ["analyze", target, "--format", "json", "--quiet",
     "--fail-on", failOn]);
  const report = JSON.parse(stdout);
  const byFile = new Map();
  const severity = {
    CRITICAL: vscode.DiagnosticSeverity.Error,
    HIGH: vscode.DiagnosticSeverity.Error,
    MEDIUM: vscode.DiagnosticSeverity.Warning,
    LOW: vscode.DiagnosticSeverity.Information,
    INFO: vscode.DiagnosticSeverity.Hint,
  };
  for (const finding of report.findings) {
    const line = Math.max(0, (finding.reference.line ?? 1) - 1);
    const diagnostic = new vscode.Diagnostic(
      new vscode.Range(line, 0, line, 1),
      `${finding.ruleId ?? finding.findingId}: `
        + `${finding.explanation.en} Remediation: ${finding.remediation.en}`,
      severity[finding.severity] ?? vscode.DiagnosticSeverity.Warning);
    diagnostic.source = "SafePhone BD";
    diagnostic.code = finding.ruleId ?? finding.findingId;
    const key = finding.reference.value;
    if (!byFile.has(key)) byFile.set(key, []);
    byFile.get(key).push(diagnostic);
  }
  diagnostics.clear();
  for (const [file, list] of byFile) {
    diagnostics.set(vscode.Uri.file(path.resolve(
      path.dirname(target), file)), list);
  }
  vscode.window.showInformationMessage(
    `SafePhone BD: ${report.summary.findings} findings `
    + `(${report.summary.files} files)`);
}

function activate(context) {
  const diagnostics = vscode.languages
    .createDiagnosticCollection("safephone-bd");
  context.subscriptions.push(diagnostics);
  context.subscriptions.push(vscode.commands.registerCommand(
    "safephone.scanFile", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) return;
      await editor.document.save();
      await scan(editor.document.uri.fsPath, diagnostics);
    }));
  context.subscriptions.push(vscode.commands.registerCommand(
    "safephone.scanWorkspace", async () => {
      const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
      if (folder) await scan(folder, diagnostics);
    }));
}

function deactivate() {}
module.exports = { activate, deactivate };
