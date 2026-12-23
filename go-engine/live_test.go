// Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
// Project: SafePhone BD.
// License: Proprietary - See LICENSE.
// Unauthorized redistribution and commercial use are prohibited.

package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseLiveTarget(t *testing.T) {
	ok := []string{"example.com", "https://example.com/path", "http://sub.example.co.uk"}
	for _, in := range ok {
		if _, err := parseLiveTarget(in); err != nil {
			t.Errorf("%q rejected: %v", in, err)
		}
	}
	bad := map[string]string{
		"ftp://example.com":             "only_http_https",
		"https://user:pass@example.com": "credentials_in_url_rejected",
		"127.0.0.1":                     "private_address_blocked",
		"https://192.168.1.1/admin":     "private_address_blocked",
		"https://[::1]/":                "private_address_blocked",
		"not a host":                    "invalid_target",
		"localhost":                     "invalid_target",
	}
	for in, want := range bad {
		_, err := parseLiveTarget(in)
		if err == nil || err.Error() != want {
			t.Errorf("%q err=%v want %s", in, err, want)
		}
	}
}

func TestBlockedIPs(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.5", "172.16.0.1",
		"192.168.0.1", "169.254.1.1", "::1", "fe80::1", "0.0.0.0"} {
		if !isBlockedIP(net.ParseIP(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if isBlockedIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestSafeDialerBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := safeDialer().Dial("tcp", addr)
	if err == nil {
		conn.Close()
		t.Fatal("loopback dial was not blocked")
	}
	if !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// Positive HTTP path against a local test server, using a plain dialer
// injected for the test only; production always passes safeDialer().
func TestLiveHTTPHeadersAndRedirectCap(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/redir", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "test-server")
		w.Header().Set("Set-Cookie", "s=1; Path=/")
		fmt.Fprint(w, strings.Repeat("x", 200*1024)) // body cap exercised
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	plain := &net.Dialer{Timeout: 3 * time.Second}

	u, _ := url.Parse(srv.URL + "/")
	meta := map[string]string{}
	found := map[string]bool{}
	checkLiveHTTP(u, func(id, code, sev, ev string) { found[code] = true }, meta, plain, true)
	if meta["httpStatus"] != "200" {
		t.Fatalf("status meta: %v", meta)
	}
	for _, want := range []string{"hsts_missing", "cookie_no_secure", "server_disclosure"} {
		if !found[want] {
			t.Errorf("missing %s", want)
		}
	}
	u2, _ := url.Parse(srv.URL + "/redir")
	found2 := map[string]bool{}
	checkLiveHTTP(u2, func(id, code, sev, ev string) { found2[code] = true },
		map[string]string{}, plain, true)
	if !found2["too_many_redirects"] {
		t.Errorf("redirect cap not enforced: %v", found2)
	}
}

func TestAnalyzeLiveRejectsPrivate(t *testing.T) {
	r := Analyze(KindLive, "https://127.0.0.1/admin")
	if r.OK || r.Error != "private_address_blocked" {
		t.Fatalf("private target: %+v", r)
	}
}

// Real-internet check, opt-in only: SAFEPHONE_LIVE_TEST=1 go test -run TestRealLive
// Target is example.com (IANA reserved example domain).
func TestRealLiveExampleCom(t *testing.T) {
	if os.Getenv("SAFEPHONE_LIVE_TEST") != "1" {
		t.Skip("set SAFEPHONE_LIVE_TEST=1 to run against example.com")
	}
	r := Analyze(KindLive, "example.com")
	t.Logf("meta=%v", r.Meta)
	for _, f := range r.Findings {
		t.Logf("%s %s %s %s", f.ID, f.Severity, f.Code, f.Evidence)
	}
	// Note: in sandboxed CI the egress proxy may block direct TLS;
	// the check must still return a structured result, never crash.
	if !r.OK {
		t.Fatalf("live check failed: %+v", r)
	}
}
