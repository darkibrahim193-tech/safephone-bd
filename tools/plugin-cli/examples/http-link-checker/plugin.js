"use strict";
/**
 * Example SafePhone BD plugin.
 * Contract: define async function run(input, host) and return
 * { findings: [...], details: {...} } using the shared finding
 * schema. You only receive input your manifest permissions allow.
 * Network APIs are unavailable inside the sandbox.
 */
async function run(input, host) {
  const text = input.text || "";
  const findings = [];
  if (/http:\/\//i.test(text)) {
    findings.push({
      id: "EX-001",
      category: "transport-security",
      severity: "MEDIUM",
      confidence: 90,
      evidence: "input contains a plain http:// URL",
      explanation: {
        bn: "Input-এ plain http:// link আছে — তথ্য encrypt হয় না।",
        en: "The input contains a plain http:// URL — traffic is not encrypted.",
      },
      remediation: {
        bn: "https:// ব্যবহার করুন।",
        en: "Use https:// instead.",
      },
    });
  }
  if (host && host.log) host.log("checked " + text.length + " characters");
  return { findings, details: { characters: String(text.length) } };
}
