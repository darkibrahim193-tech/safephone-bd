// Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
// Project: SafePhone BD.
// License: Proprietary - See LICENSE.
// Unauthorized redistribution and commercial use are prohibited.

package main

import (
	"fmt"
	"strconv"
	"strings"
)

// analyzeDNSRecords checks pasted SPF / DMARC / DKIM record text for
// syntax and policy weaknesses. This is NOT a live DNS query: records
// are pasted by the user (the app's INTERNET permission is reserved
// for the separate user-triggered live check in live.go).
func analyzeDNSRecords(input string) Result {
	res := Result{OK: true, Kind: "dns", Findings: []Finding{},
		Meta: map[string]string{"mode": "pasted_record_text_no_live_query"}}
	add := func(id, code, sev, evidence string) {
		res.Findings = append(res.Findings, Finding{
			ID: id, Code: code, Severity: sev,
			Evidence: truncate(evidence, 200), Confidence: 95,
		})
	}
	seen := map[string]bool{}
	for _, raw := range strings.Split(input, "\n") {
		line := strings.TrimSpace(strings.Trim(raw, "\""))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		// Allow "name TXT v=spf1 ..." style pastes: start at the v= tag.
		if idx := strings.Index(lower, "v="); idx > 0 {
			line = line[idx:]
			lower = lower[idx:]
		}
		switch {
		case strings.HasPrefix(lower, "v=spf1"):
			seen["spf"] = true
			checkSPF(line, add)
		case strings.HasPrefix(lower, "v=dmarc1"):
			seen["dmarc"] = true
			checkDMARC(line, add)
		case strings.HasPrefix(lower, "v=dkim1"):
			seen["dkim"] = true
			checkDKIM(line, add)
		default:
			add("DNS-000", "dns_unknown_record", "INFO", line)
		}
	}
	if len(seen) == 0 && len(res.Findings) == 0 {
		return errResult("dns", "no_known_record")
	}
	types := []string{}
	for t := range seen {
		types = append(types, t)
	}
	res.Meta["recordTypes"] = strings.Join(types, ",")
	if len(res.Findings) == 0 {
		add("DNS-001", "dns_no_weakness_found", "INFO",
			"no weakness in the pasted record text")
	}
	return res
}

type addFunc func(id, code, sev, evidence string)

func checkSPF(line string, add addFunc) {
	fields := strings.Fields(line)
	lookups := 0
	hasAll := false
	for _, f := range fields[1:] {
		lf := strings.ToLower(f)
		mechanism := strings.TrimLeft(lf, "+-~?")
		switch {
		case mechanism == "all":
			hasAll = true
			switch {
			case strings.HasPrefix(lf, "+") || lf == "all":
				add("DNS-101", "spf_plus_all", "CRITICAL",
					"+all allows any server to send as this domain")
			case strings.HasPrefix(lf, "?"):
				add("DNS-102", "spf_neutral_all", "MEDIUM", "?all gives no protection")
			case strings.HasPrefix(lf, "~"):
				add("DNS-103", "spf_softfail", "LOW", "~all softfail; -all is stronger")
			}
		case strings.HasPrefix(mechanism, "include:"),
			strings.HasPrefix(mechanism, "exists:"),
			strings.HasPrefix(mechanism, "redirect="):
			lookups++
		case mechanism == "a" || strings.HasPrefix(mechanism, "a:") ||
			mechanism == "mx" || strings.HasPrefix(mechanism, "mx:"):
			lookups++
		case mechanism == "ptr" || strings.HasPrefix(mechanism, "ptr:"):
			lookups++
			add("DNS-104", "spf_ptr", "MEDIUM", "ptr mechanism is slow and discouraged")
		}
	}
	if lookups > 10 {
		add("DNS-105", "spf_too_many_lookups", "HIGH",
			fmt.Sprintf("%d DNS-lookup mechanisms (limit 10)", lookups))
	}
	if !hasAll && !strings.Contains(strings.ToLower(line), "redirect=") {
		add("DNS-106", "spf_no_all", "MEDIUM",
			"no all mechanism and no redirect")
	}
}

func parseTags(line string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(line, ";") {
		part = strings.TrimSpace(part)
		if idx := strings.Index(part, "="); idx > 0 {
			tags[strings.ToLower(strings.TrimSpace(part[:idx]))] =
				strings.TrimSpace(part[idx+1:])
		}
	}
	return tags
}

func checkDMARC(line string, add addFunc) {
	tags := parseTags(line)
	policy := strings.ToLower(tags["p"])
	switch policy {
	case "":
		add("DNS-201", "dmarc_no_policy", "HIGH", "p= tag missing")
	case "none":
		add("DNS-202", "dmarc_policy_none", "MEDIUM",
			"p=none only monitors; spoofed mail is not rejected")
	case "quarantine":
		add("DNS-203", "dmarc_policy_quarantine", "LOW",
			"p=quarantine; p=reject is stronger")
	case "reject":
	default:
		add("DNS-201", "dmarc_no_policy", "HIGH", "unknown p="+policy)
	}
	if pct, ok := tags["pct"]; ok {
		if n, err := strconv.Atoi(pct); err == nil && n < 100 {
			add("DNS-204", "dmarc_partial_pct", "MEDIUM",
				fmt.Sprintf("pct=%d applies policy to only part of mail", n))
		}
	}
	if _, ok := tags["rua"]; !ok {
		add("DNS-205", "dmarc_no_rua", "INFO",
			"no rua= aggregate report address")
	}
	if sp, ok := tags["sp"]; ok && strings.ToLower(sp) == "none" && policy != "none" {
		add("DNS-206", "dmarc_subdomain_none", "MEDIUM",
			"sp=none leaves subdomains unprotected")
	}
}

func checkDKIM(line string, add addFunc) {
	tags := parseTags(line)
	key, hasKey := tags["p"]
	if !hasKey || key == "" {
		add("DNS-301", "dkim_key_revoked", "HIGH",
			"p= is empty: key revoked or missing")
		return
	}
	compact := strings.Join(strings.Fields(key), "")
	// Rough RSA size estimate from base64 length of the SubjectPublicKeyInfo.
	approxBytes := len(compact) * 3 / 4
	if approxBytes < 200 {
		add("DNS-302", "dkim_weak_key", "HIGH",
			fmt.Sprintf("public key about %d bytes; likely under 2048-bit RSA", approxBytes))
	}
	if strings.ToLower(tags["t"]) == "y" {
		add("DNS-303", "dkim_testing_mode", "LOW", "t=y testing mode")
	}
}
