// Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
// Project: SafePhone BD.
// License: Proprietary - See LICENSE.
// Unauthorized redistribution and commercial use are prohibited.

package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// analyzeCertificate parses a pasted PEM certificate (or base64 DER,
// which is how a picked .crt/.der file arrives from Kotlin) with
// crypto/x509. It reports metadata and weaknesses. It does NOT claim
// chain trust: offline there is no root-store verification here.
func analyzeCertificate(input string) Result {
	der, chainCount, err := decodeCertInput(input)
	if err != nil {
		return errResult("certificate", "unparseable_certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return errResult("certificate", "unparseable_certificate")
	}
	return analyzeCertObject(cert, chainCount)
}

// analyzeCertObject is shared by pasted-certificate analysis and the
// live TLS check. Chain trust is never claimed from this alone.
func analyzeCertObject(cert *x509.Certificate, chainCount int) Result {
	now := time.Now()
	res := Result{OK: true, Kind: "certificate", Findings: []Finding{}}
	keyType, keyBits := publicKeyInfo(cert)
	res.Meta = map[string]string{
		"subject":      truncate(cert.Subject.String(), 160),
		"issuer":       truncate(cert.Issuer.String(), 160),
		"dnsNames":     truncate(strings.Join(cert.DNSNames, ", "), 200),
		"notBefore":    cert.NotBefore.UTC().Format("2006-01-02"),
		"notAfter":     cert.NotAfter.UTC().Format("2006-01-02"),
		"serial":       truncate(cert.SerialNumber.Text(16), 64),
		"signatureAlg": cert.SignatureAlgorithm.String(),
		"publicKey":    fmt.Sprintf("%s %d-bit", keyType, keyBits),
		"isCA":         fmt.Sprint(cert.IsCA),
		"chainCerts":   fmt.Sprint(chainCount),
		"trustNote":    "offline_no_chain_verification",
	}
	add := func(id, code, sev, evidence string, conf int) {
		res.Findings = append(res.Findings, Finding{
			ID: id, Code: code, Severity: sev,
			Evidence: truncate(evidence, 200), Confidence: conf,
		})
	}
	if now.After(cert.NotAfter) {
		add("CERT-001", "cert_expired", "HIGH",
			"expired "+cert.NotAfter.UTC().Format("2006-01-02"), 100)
	} else if now.Before(cert.NotBefore) {
		add("CERT-002", "cert_not_yet_valid", "HIGH",
			"valid from "+cert.NotBefore.UTC().Format("2006-01-02"), 100)
	} else if time.Until(cert.NotAfter) < 30*24*time.Hour {
		add("CERT-003", "cert_expiring_soon", "MEDIUM",
			"expires "+cert.NotAfter.UTC().Format("2006-01-02"), 100)
	}
	selfSigned := cert.Subject.String() == cert.Issuer.String() &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
	if selfSigned {
		add("CERT-004", "cert_self_signed", "MEDIUM",
			"subject equals issuer and signature verifies with its own key", 95)
	}
	switch cert.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA:
		add("CERT-005", "cert_weak_signature", "HIGH",
			cert.SignatureAlgorithm.String(), 100)
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		add("CERT-005", "cert_weak_signature", "MEDIUM",
			cert.SignatureAlgorithm.String(), 100)
	}
	if keyType == "RSA" && keyBits > 0 && keyBits < 2048 {
		add("CERT-006", "cert_weak_key", "HIGH",
			fmt.Sprintf("RSA %d-bit", keyBits), 100)
	}
	if keyType == "ECDSA" && keyBits > 0 && keyBits < 224 {
		add("CERT-006", "cert_weak_key", "HIGH",
			fmt.Sprintf("ECDSA %d-bit", keyBits), 100)
	}
	if len(cert.DNSNames) == 0 && len(cert.IPAddresses) == 0 {
		add("CERT-007", "cert_no_san", "MEDIUM",
			"no subjectAltName DNS/IP entries", 100)
	}
	for _, name := range cert.DNSNames {
		if strings.HasPrefix(name, "*.") {
			add("CERT-008", "cert_wildcard", "LOW", name, 100)
			break
		}
	}
	validityDays := int(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24)
	if validityDays > 825 && !cert.IsCA {
		add("CERT-009", "cert_long_validity", "LOW",
			fmt.Sprintf("%d days", validityDays), 100)
	}
	if cert.IsCA {
		add("CERT-010", "cert_is_ca", "INFO",
			"basicConstraints CA:TRUE", 100)
	}
	if len(res.Findings) == 0 {
		add("CERT-000", "cert_no_weakness_found", "INFO",
			"no weakness in the checked properties; chain trust not verified offline", 80)
	}
	return res
}

func decodeCertInput(input string) (der []byte, chainCount int, err error) {
	rest := []byte(strings.TrimSpace(input))
	if strings.Contains(input, "-----BEGIN") {
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" {
				chainCount++
				if der == nil {
					der = block.Bytes
				}
			}
		}
		if der == nil {
			return nil, 0, fmt.Errorf("no certificate block")
		}
		return der, chainCount, nil
	}
	// Base64 DER (picked file) — whitespace tolerant.
	compact := strings.Join(strings.Fields(input), "")
	der, err = base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, 0, err
	}
	return der, 1, nil
}

func publicKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return fmt.Sprintf("%T", cert.PublicKey), 0
	}
}
