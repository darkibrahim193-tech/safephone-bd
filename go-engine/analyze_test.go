// Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
// Project: SafePhone BD.
// License: Proprietary - See LICENSE.
// Unauthorized redistribution and commercial use are prohibited.

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

func codes(r Result) map[string]bool {
	m := map[string]bool{}
	for _, f := range r.Findings {
		m[f.Code] = true
	}
	return m
}

func makeCert(t *testing.T, bits int, notBefore, notAfter time.Time,
	dns []string, isCA bool) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "example.com", Organization: []string{"Test"}},
		NotBefore:    notBefore, NotAfter: notAfter,
		DNSNames: dns, IsCA: isCA, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestCertExpiredSelfSignedWeak(t *testing.T) {
	pemText := makeCert(t, 1024,
		time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour),
		[]string{"*.example.com"}, false)
	r := Analyze(KindCertificate, pemText)
	if !r.OK {
		t.Fatalf("not ok: %+v", r)
	}
	c := codes(r)
	for _, want := range []string{"cert_expired", "cert_self_signed", "cert_weak_key", "cert_wildcard"} {
		if !c[want] {
			t.Errorf("missing %s in %+v", want, r.Findings)
		}
	}
	if r.Meta["trustNote"] != "offline_no_chain_verification" {
		t.Errorf("trust note missing: %v", r.Meta)
	}
}

func TestCertHealthy(t *testing.T) {
	pemText := makeCert(t, 2048,
		time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour),
		[]string{"example.com"}, false)
	r := Analyze(KindCertificate, pemText)
	c := codes(r)
	if c["cert_expired"] || c["cert_weak_key"] || c["cert_no_san"] {
		t.Errorf("unexpected weakness: %+v", r.Findings)
	}
}

func TestCertMalformed(t *testing.T) {
	for _, in := range []string{"hello", "-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----", "aGVsbG8="} {
		r := Analyze(KindCertificate, in)
		if r.OK {
			t.Errorf("malformed %q accepted", in)
		}
	}
}

func TestHeadersWeakAndStrong(t *testing.T) {
	weak := "HTTP/1.1 200 OK\nServer: Apache/2.4\nSet-Cookie: session=abc; Path=/\n"
	r := Analyze(KindHeaders, weak)
	c := codes(r)
	for _, want := range []string{"hsts_missing", "csp_missing",
		"clickjacking_unprotected", "cookie_no_secure",
		"cookie_no_httponly", "cookie_no_samesite", "server_disclosure"} {
		if !c[want] {
			t.Errorf("missing %s in %+v", want, r.Findings)
		}
	}
	// Canonical HDR IDs (schema/hdr-rules.json): same ID = same meaning
	// as the web tool. cookie_no_secure is HDR-034, NOT HDR-013 (that is
	// server_disclosure in both engines since the 2026-12-23 unification).
	wantIDs := map[string]string{
		"hsts_missing": "HDR-001", "csp_missing": "HDR-003",
		"clickjacking_unprotected": "HDR-007", "cookie_no_secure": "HDR-034",
		"cookie_no_httponly": "HDR-035", "cookie_no_samesite": "HDR-036",
		"server_disclosure": "HDR-013",
	}
	for _, f := range r.Findings {
		if want, ok := wantIDs[f.Code]; ok && f.ID != want {
			t.Errorf("%s id = %s, want canonical %s", f.Code, f.ID, want)
		}
	}
	strong := strings.Join([]string{
		"HTTP/2 200",
		"Strict-Transport-Security: max-age=31536000; includeSubDomains",
		"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
		"X-Content-Type-Options: nosniff",
		"Referrer-Policy: no-referrer",
		"Permissions-Policy: camera=()",
		"Set-Cookie: s=1; Secure; HttpOnly; SameSite=Lax",
	}, "\n")
	r2 := Analyze(KindHeaders, strong)
	if len(r2.Findings) != 1 || r2.Findings[0].Code != "headers_no_weakness_found" {
		t.Errorf("strong headers findings: %+v", r2.Findings)
	}
	if Analyze(KindHeaders, "not headers at all").OK {
		t.Error("garbage accepted as headers")
	}
}

func TestDNSRecords(t *testing.T) {
	r := Analyze(KindDNSRecords,
		"v=spf1 include:_spf.example.com +all\nv=DMARC1; p=none; pct=50\nv=DKIM1; k=rsa; p=")
	c := codes(r)
	for _, want := range []string{"spf_plus_all", "dmarc_policy_none",
		"dmarc_partial_pct", "dmarc_no_rua", "dkim_key_revoked"} {
		if !c[want] {
			t.Errorf("missing %s in %+v", want, r.Findings)
		}
	}
	good := Analyze(KindDNSRecords,
		"v=spf1 include:_spf.example.com -all\nv=DMARC1; p=reject; rua=mailto:dmarc@example.com")
	if len(good.Findings) != 1 || good.Findings[0].Code != "dns_no_weakness_found" {
		t.Errorf("good records: %+v", good.Findings)
	}
	many := "v=spf1 " + strings.Repeat("include:a.example.com ", 11) + "-all"
	if !codes(Analyze(KindDNSRecords, many))["spf_too_many_lookups"] {
		t.Error("lookup limit not flagged")
	}
}

func TestBatchConcurrentMatchesSequential(t *testing.T) {
	items := make([]string, 32)
	for i := range items {
		items[i] = fmt.Sprintf("HTTP/1.1 200\nServer: x%d\nSet-Cookie: a=%d\n", i, i)
	}
	seq := runBatch(KindHeaders, items, 1)
	par := runBatch(KindHeaders, items, BatchWorkers)
	for i := range items {
		if len(seq[i].Findings) != len(par[i].Findings) {
			t.Fatalf("item %d differs", i)
		}
	}
	batch := Analyze(KindBatch, `{"kind":2,"items":["Server: a","Server: b"]}`)
	if !batch.OK || batch.Meta["items"] != "2" {
		t.Errorf("batch: %+v", batch)
	}
	if Analyze(KindBatch, `{"kind":4,"items":["x"]}`).OK {
		t.Error("nested batch accepted")
	}
}

func TestBoundsAndMalformed(t *testing.T) {
	if Analyze(KindHeaders, strings.Repeat("A", MaxInputBytes+1)).OK {
		t.Error("oversized input accepted")
	}
	if Analyze(99, "x").OK || Analyze(KindHeaders, "  ").OK {
		t.Error("invalid input accepted")
	}
	// Random-ish malformed inputs must never panic.
	for i := 0; i < 2000; i++ {
		s := fmt.Sprintf("\x00\xff%d;;;;====\n v=spf1 %d", i, i*i)
		_ = Analyze(1+i%3, s)
	}
}

const sampleHeaders = "HTTP/2 200\nStrict-Transport-Security: max-age=31536000; includeSubDomains\n" +
	"Content-Security-Policy: default-src 'self'\nX-Frame-Options: DENY\n" +
	"X-Content-Type-Options: nosniff\nSet-Cookie: s=1; Secure; HttpOnly; SameSite=Lax\n"

func BenchmarkHeaders(b *testing.B) {
	for i := 0; i < b.N; i++ {
		Analyze(KindHeaders, sampleHeaders)
	}
}

func BenchmarkBatchSequential(b *testing.B) {
	items := make([]string, 64)
	for i := range items {
		items[i] = sampleHeaders
	}
	for i := 0; i < b.N; i++ {
		runBatch(KindHeaders, items, 1)
	}
}

func BenchmarkBatchConcurrent(b *testing.B) {
	items := make([]string, 64)
	for i := range items {
		items[i] = sampleHeaders
	}
	for i := 0; i < b.N; i++ {
		runBatch(KindHeaders, items, BatchWorkers)
	}
}

func BenchmarkBatchCertSequential(b *testing.B) {
	pemText := makeCert(&testing.T{}, 2048,
		time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour),
		[]string{"example.com"}, false)
	items := make([]string, 32)
	for i := range items {
		items[i] = pemText
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		runBatch(KindCertificate, items, 1)
	}
}

func BenchmarkBatchCertConcurrent(b *testing.B) {
	pemText := makeCert(&testing.T{}, 2048,
		time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour),
		[]string{"example.com"}, false)
	items := make([]string, 32)
	for i := range items {
		items[i] = pemText
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		runBatch(KindCertificate, items, BatchWorkers)
	}
}
