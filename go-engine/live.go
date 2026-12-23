// Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
// Project: SafePhone BD.
// License: Proprietary - See LICENSE.
// Unauthorized redistribution and commercial use are prohibited.

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Live network analysis (Phase 06.5, developer decision 2026-12-22:
// INTERNET permission added). Safety rules enforced here:
//   - runs only when the user explicitly taps the check button
//     (Kotlin side); no background/polling/auto checks anywhere
//   - only http/https targets; URLs with credentials are rejected
//   - private/loopback/link-local/unspecified IPs are refused at
//     dial time (Control hook), which also limits DNS-rebinding
//   - every step has a timeout; response body read is capped;
//     redirects are capped and re-validated
//   - no tracking, no analytics, nothing is stored by this engine
const (
	liveDNSTimeout   = 5 * time.Second
	liveTLSTimeout   = 7 * time.Second
	liveHTTPTimeout  = 12 * time.Second
	liveMaxRedirects = 5
	liveMaxBodyBytes = 64 * 1024
)

// resolver is replaceable in tests.
var resolver = net.DefaultResolver

func isBlockedIP(ip net.IP) bool {
	return ip == nil || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified()
}

// safeDialer refuses connections to non-public IPs at connect time.
func safeDialer() *net.Dialer {
	return &net.Dialer{
		Timeout: liveTLSTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if isBlockedIP(ip) {
				return fmt.Errorf("blocked non-public address %s", host)
			}
			return nil
		},
	}
}

// parseLiveTarget accepts a bare domain or an http/https URL and
// returns the normalized URL. Credentials and other schemes reject.
func parseLiveTarget(input string) (*url.URL, error) {
	text := strings.TrimSpace(input)
	if text == "" || strings.ContainsAny(text, " \t\n") {
		return nil, errors.New("invalid_target")
	}
	if !strings.Contains(text, "://") {
		text = "https://" + text
	}
	u, err := url.Parse(text)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid_target")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("only_http_https")
	}
	if u.User != nil {
		return nil, errors.New("credentials_in_url_rejected")
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && isBlockedIP(ip) {
		return nil, errors.New("private_address_blocked")
	}
	if !strings.Contains(host, ".") && net.ParseIP(host) == nil {
		return nil, errors.New("invalid_target")
	}
	return u, nil
}

// AnalyzeLive runs DNS + TLS + HTTP checks against the user-entered
// host. Partial failures are reported as findings, not hidden.
func AnalyzeLive(input string) Result {
	u, err := parseLiveTarget(input)
	if err != nil {
		return errResult("live", err.Error())
	}
	host := u.Hostname()
	res := Result{OK: true, Kind: "live", Findings: []Finding{},
		Meta: map[string]string{"host": host, "scheme": u.Scheme}}
	add := func(id, code, sev, evidence string) {
		res.Findings = append(res.Findings, Finding{
			ID: id, Code: code, Severity: sev,
			Evidence: truncate(evidence, 200), Confidence: 95,
		})
	}
	if u.Scheme == "http" {
		add("NET-001", "http_plain_scheme", "MEDIUM",
			"target uses plain http (unencrypted)")
	}

	// --- DNS ---
	ctx, cancel := context.WithTimeout(context.Background(), liveDNSTimeout)
	ips, dnsErr := resolver.LookupIPAddr(ctx, host)
	cancel()
	if dnsErr != nil || len(ips) == 0 {
		add("NET-002", "dns_resolve_failed", "HIGH",
			"host did not resolve: "+truncate(fmt.Sprint(dnsErr), 120))
		return res
	}
	ipTexts := []string{}
	blocked := 0
	for _, ipa := range ips {
		ipTexts = append(ipTexts, ipa.IP.String())
		if isBlockedIP(ipa.IP) {
			blocked++
		}
	}
	res.Meta["resolvedIPs"] = truncate(strings.Join(ipTexts, ", "), 200)
	if blocked == len(ips) {
		add("NET-003", "private_address_blocked", "HIGH",
			"host resolves only to non-public addresses; connection refused")
		return res
	}
	if blocked > 0 {
		add("NET-004", "dns_mixed_private", "MEDIUM",
			"some resolved addresses are non-public and will be refused")
	}
	checkLiveDNSRecords(host, add, res.Meta)

	// --- TLS (for https targets, and probe 443 for http targets) ---
	port := u.Port()
	tlsPort := "443"
	if u.Scheme == "https" && port != "" {
		tlsPort = port
	}
	checkLiveTLS(host, tlsPort, add, res.Meta)

	// --- HTTP(S) headers ---
	checkLiveHTTP(u, add, res.Meta, safeDialer(), false)
	return res
}

func checkLiveDNSRecords(host string, add addFunc, meta map[string]string) {
	ctx, cancel := context.WithTimeout(context.Background(), liveDNSTimeout)
	defer cancel()
	if mxs, err := resolver.LookupMX(ctx, host); err == nil && len(mxs) > 0 {
		names := []string{}
		for _, mx := range mxs {
			names = append(names, fmt.Sprintf("%s(%d)", mx.Host, mx.Pref))
		}
		meta["mx"] = truncate(strings.Join(names, ", "), 200)
	}
	spfFound := false
	if txts, err := resolver.LookupTXT(ctx, host); err == nil {
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(txt), "v=spf1") {
				spfFound = true
				meta["spf"] = truncate(txt, 200)
				checkSPF(txt, add)
			}
		}
	}
	if !spfFound {
		add("DNS-107", "spf_missing", "MEDIUM",
			"no SPF record found for this domain")
	}
	dmarcFound := false
	if txts, err := resolver.LookupTXT(ctx, "_dmarc."+host); err == nil {
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(txt), "v=dmarc1") {
				dmarcFound = true
				meta["dmarc"] = truncate(txt, 200)
				checkDMARC(txt, add)
			}
		}
	}
	if !dmarcFound {
		add("DNS-207", "dmarc_missing", "MEDIUM",
			"no DMARC record found at _dmarc."+host)
	}
}

func checkLiveTLS(host, port string, add addFunc, meta map[string]string) {
	dialer := safeDialer()
	addr := net.JoinHostPort(host, port)
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: host, MinVersion: tls.VersionTLS10,
	})
	verifyFailed := false
	if err != nil {
		// Retry without verification only to inspect the certificate
		// and report why verification failed; no data is trusted.
		conn2, err2 := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName: host, MinVersion: tls.VersionTLS10,
			InsecureSkipVerify: true, // inspection only, reported below
		})
		if err2 != nil {
			add("NET-010", "tls_handshake_failed", "HIGH",
				truncate(err.Error(), 160))
			return
		}
		verifyFailed = true
		conn = conn2
		add("NET-011", "tls_verify_failed", "HIGH",
			truncate(err.Error(), 160))
	}
	defer conn.Close()
	state := conn.ConnectionState()
	meta["tlsVersion"] = tls.VersionName(state.Version)
	meta["tlsCipher"] = tls.CipherSuiteName(state.CipherSuite)
	if state.Version < tls.VersionTLS12 {
		add("NET-012", "tls_old_version", "HIGH", tls.VersionName(state.Version))
	}
	if len(state.PeerCertificates) > 0 {
		certRes := analyzeCertObject(state.PeerCertificates[0],
			len(state.PeerCertificates))
		for k, v := range certRes.Meta {
			meta["cert_"+k] = v
		}
		for _, f := range certRes.Findings {
			if f.Code == "cert_no_weakness_found" && verifyFailed {
				continue
			}
			add(f.ID, f.Code, f.Severity, f.Evidence)
		}
		if err := state.PeerCertificates[0].VerifyHostname(host); err != nil {
			add("NET-013", "tls_hostname_mismatch", "HIGH",
				truncate(err.Error(), 160))
		}
	}
	_ = x509.Certificate{}
}

// allowPrivateRedirects is true only in tests against a local test
// server; production always passes false.
func checkLiveHTTP(u *url.URL, add addFunc, meta map[string]string,
	dialer *net.Dialer, allowPrivateRedirects bool) {
	redirects := []string{}
	errTooManyRedirects := errors.New("too many redirects")
	client := &http.Client{
		Timeout: liveHTTPTimeout,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: liveTLSTimeout,
			MaxIdleConns:        2,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= liveMaxRedirects {
				return errTooManyRedirects
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to non-http scheme")
			}
			if req.URL.User != nil {
				return fmt.Errorf("redirect with credentials")
			}
			if ip := net.ParseIP(req.URL.Hostname()); ip != nil &&
				isBlockedIP(ip) && !allowPrivateRedirects {
				return fmt.Errorf("redirect to non-public address")
			}
			redirects = append(redirects, req.URL.String())
			return nil
		},
	}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		add("NET-020", "http_request_failed", "MEDIUM", truncate(err.Error(), 140))
		return
	}
	req.Header.Set("User-Agent", "SafePhoneBD/1.0 (security check)")
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errTooManyRedirects) || strings.Contains(err.Error(), "too many redirects") {
			add("NET-021", "too_many_redirects", "MEDIUM",
				fmt.Sprintf("more than %d redirects", liveMaxRedirects))
		} else {
			add("NET-020", "http_request_failed", "MEDIUM",
				truncate(err.Error(), 160))
		}
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, liveMaxBodyBytes))
	meta["httpStatus"] = fmt.Sprint(resp.StatusCode)
	meta["finalURL"] = truncate(resp.Request.URL.String(), 200)
	meta["redirects"] = fmt.Sprint(len(redirects))
	if u.Scheme == "http" && resp.Request.URL.Scheme == "https" {
		add("NET-022", "http_redirects_to_https", "INFO",
			"http target redirects to https")
	}
	if resp.StatusCode >= 400 {
		add("NET-023", "http_error_status", "LOW",
			fmt.Sprintf("HTTP %d", resp.StatusCode))
	}
	// Reuse the offline header analysis on the real response headers.
	var sb strings.Builder
	fmt.Fprintf(&sb, "HTTP %d\n", resp.StatusCode)
	for name, values := range resp.Header {
		for _, v := range values {
			fmt.Fprintf(&sb, "%s: %s\n", name, v)
		}
	}
	headerRes := analyzeHeaders(sb.String())
	for _, f := range headerRes.Findings {
		add(f.ID, f.Code, f.Severity, f.Evidence)
	}
}
