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

// analyzeHeaders parses pasted HTTP response headers (optionally with
// the status line) and checks the standard security headers and
// cookie flags. Offline text analysis only — nothing is fetched.
// Finding IDs are canonical per schema/hdr-rules.json: one HDR ID means
// the same thing in this engine, the web tool and Android. Go-only
// meanings live at HDR-000 and HDR-032..036 (unified 2026-12-23).
func analyzeHeaders(input string) Result {
	headers := map[string][]string{}
	statusLine := ""
	for _, raw := range strings.Split(input, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if statusLine == "" && strings.HasPrefix(strings.ToUpper(line), "HTTP/") {
			statusLine = strings.TrimSpace(line)
			continue
		}
		// Folded continuation lines are treated as part of previous value.
		if (line[0] == ' ' || line[0] == '\t') && len(headers) > 0 {
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(line[:idx]))
		value := strings.TrimSpace(line[idx+1:])
		headers[name] = append(headers[name], value)
	}
	if len(headers) == 0 {
		return errResult("headers", "no_headers_found")
	}
	res := Result{OK: true, Kind: "headers", Findings: []Finding{},
		Meta: map[string]string{"headerCount": fmt.Sprint(len(headers))}}
	if statusLine != "" {
		res.Meta["statusLine"] = truncate(statusLine, 80)
	}
	add := func(id, code, sev, evidence string) {
		res.Findings = append(res.Findings, Finding{
			ID: id, Code: code, Severity: sev,
			Evidence: truncate(evidence, 200), Confidence: 95,
		})
	}
	get := func(name string) (string, bool) {
		v, ok := headers[name]
		if !ok || len(v) == 0 {
			return "", false
		}
		return strings.Join(v, ", "), true
	}

	if hsts, ok := get("strict-transport-security"); !ok {
		add("HDR-001", "hsts_missing", "MEDIUM", "Strict-Transport-Security absent")
	} else {
		maxAge := -1
		for _, part := range strings.Split(hsts, ";") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(strings.ToLower(part), "max-age=") {
				maxAge, _ = strconv.Atoi(strings.TrimSpace(part[len("max-age="):]))
			}
		}
		if maxAge >= 0 && maxAge < 15552000 {
			add("HDR-002", "hsts_short", "LOW",
				fmt.Sprintf("max-age=%d (<180 days)", maxAge))
		}
		if !strings.Contains(strings.ToLower(hsts), "includesubdomains") {
			add("HDR-032", "hsts_no_subdomains", "LOW", hsts)
		}
	}
	if csp, ok := get("content-security-policy"); !ok {
		add("HDR-003", "csp_missing", "MEDIUM", "Content-Security-Policy absent")
	} else {
		lower := strings.ToLower(csp)
		if strings.Contains(lower, "unsafe-inline") {
			add("HDR-004", "csp_unsafe_inline", "MEDIUM", "script-src/style-src allows 'unsafe-inline'")
		}
		if strings.Contains(lower, "unsafe-eval") {
			add("HDR-005", "csp_unsafe_eval", "MEDIUM", "allows 'unsafe-eval'")
		}
		if strings.Contains(lower, "default-src *") || strings.Contains(lower, "script-src *") {
			add("HDR-006", "csp_wildcard", "HIGH", "wildcard source in CSP")
		}
	}
	if xfo, ok := get("x-frame-options"); !ok {
		if csp, hasCSP := get("content-security-policy"); !hasCSP ||
			!strings.Contains(strings.ToLower(csp), "frame-ancestors") {
			add("HDR-007", "clickjacking_unprotected", "MEDIUM",
				"no X-Frame-Options and no CSP frame-ancestors")
		}
	} else if strings.HasPrefix(strings.ToUpper(xfo), "ALLOW") {
		add("HDR-033", "xfo_allow", "LOW", xfo)
	}
	if xcto, ok := get("x-content-type-options"); !ok ||
		!strings.EqualFold(strings.TrimSpace(xcto), "nosniff") {
		add("HDR-008", "xcto_missing", "LOW", "X-Content-Type-Options: nosniff absent")
	}
	if _, ok := get("referrer-policy"); !ok {
		add("HDR-009", "referrer_policy_missing", "LOW", "Referrer-Policy absent")
	}
	if _, ok := get("permissions-policy"); !ok {
		add("HDR-010", "permissions_policy_missing", "INFO", "Permissions-Policy absent")
	}
	for _, cookie := range headers["set-cookie"] {
		name := strings.SplitN(cookie, "=", 2)[0]
		lower := strings.ToLower(cookie)
		if !strings.Contains(lower, "; secure") && !strings.HasSuffix(lower, ";secure") {
			add("HDR-034", "cookie_no_secure", "MEDIUM", "cookie "+truncate(name, 40))
		}
		if !strings.Contains(lower, "httponly") {
			add("HDR-035", "cookie_no_httponly", "LOW", "cookie "+truncate(name, 40))
		}
		if !strings.Contains(lower, "samesite") {
			add("HDR-036", "cookie_no_samesite", "LOW", "cookie "+truncate(name, 40))
		}
	}
	if server, ok := get("server"); ok && server != "" {
		add("HDR-013", "server_disclosure", "INFO", "Server: "+server)
	}
	if powered, ok := get("x-powered-by"); ok && powered != "" {
		add("HDR-014", "powered_by_disclosure", "INFO", "X-Powered-By: "+powered)
	}
	if len(res.Findings) == 0 {
		add("HDR-000", "headers_no_weakness_found", "INFO",
			"checked security headers present")
	}
	return res
}
