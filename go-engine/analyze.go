// Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
// Project: SafePhone BD.
// License: Proprietary - See LICENSE.
// Unauthorized redistribution and commercial use are prohibited.

// Package main is the SafePhone BD Go network-analysis engine
// (Phase 06.5). Offline modes analyse text the user pastes or a
// certificate file the user picks. The live mode (KindLive) performs
// DNS/TLS/HTTP checks against a host the user explicitly entered and
// confirmed; it is never run in the background. The app therefore
// declares the INTERNET permission (added 2026-12-22 by the
// developer's decision), used only for that user-triggered check.
//
// Division of work: Kotlin = UI/Android, Rust = URL analysis, scoring,
// hashing; C++ = binary file inspection; Go = offline network-artifact
// analysis (crypto/x509 and text protocol parsing) with a bounded
// goroutine worker pool for batch input.
package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

const (
	EngineVersion   = 1
	MaxInputBytes   = 256 * 1024
	MaxBatchItems   = 64
	BatchWorkers    = 4
	KindCertificate = 1
	KindHeaders     = 2
	KindDNSRecords  = 3
	KindBatch       = 4
	KindLive        = 5
)

type Finding struct {
	ID         string `json:"id"`
	Code       string `json:"code"`
	Severity   string `json:"severity"` // INFO LOW MEDIUM HIGH CRITICAL
	Evidence   string `json:"evidence"`
	Confidence int    `json:"confidence"`
}

type Result struct {
	OK       bool              `json:"ok"`
	Kind     string            `json:"kind"`
	Error    string            `json:"error,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
	Findings []Finding         `json:"findings"`
}

func errResult(kind, msg string) Result {
	return Result{OK: false, Kind: kind, Error: msg, Findings: []Finding{}}
}

func kindName(kind int) string {
	switch kind {
	case KindCertificate:
		return "certificate"
	case KindHeaders:
		return "headers"
	case KindDNSRecords:
		return "dns"
	case KindBatch:
		return "batch"
	case KindLive:
		return "live"
	default:
		return "unknown"
	}
}

// Analyze is the single entry point. It never panics on malformed
// input and never touches the network.
func Analyze(kind int, input string) (res Result) {
	defer func() {
		if r := recover(); r != nil {
			res = errResult(kindName(kind), "internal_error")
		}
	}()
	if len(input) > MaxInputBytes {
		return errResult(kindName(kind), "input_too_large")
	}
	if strings.TrimSpace(input) == "" {
		return errResult(kindName(kind), "empty_input")
	}
	switch kind {
	case KindCertificate:
		return analyzeCertificate(input)
	case KindHeaders:
		return analyzeHeaders(input)
	case KindDNSRecords:
		return analyzeDNSRecords(input)
	case KindBatch:
		return analyzeBatch(input)
	case KindLive:
		return AnalyzeLive(input)
	default:
		return errResult("unknown", "unknown_kind")
	}
}

type batchRequest struct {
	Kind  int      `json:"kind"`
	Items []string `json:"items"`
}

// analyzeBatch runs the same single-item analysis over many items with
// a bounded worker pool (BatchWorkers goroutines). Input is JSON:
// {"kind":2,"items":["...","..."]}. Results keep input order.
func analyzeBatch(input string) Result {
	var req batchRequest
	if err := json.Unmarshal([]byte(input), &req); err != nil {
		return errResult("batch", "invalid_batch_json")
	}
	if req.Kind == KindBatch || kindName(req.Kind) == "unknown" {
		return errResult("batch", "invalid_batch_kind")
	}
	if len(req.Items) == 0 {
		return errResult("batch", "empty_batch")
	}
	if len(req.Items) > MaxBatchItems {
		return errResult("batch", "too_many_items")
	}
	results := runBatch(req.Kind, req.Items, BatchWorkers)
	merged := Result{
		OK:   true,
		Kind: "batch",
		Meta: map[string]string{
			"items":   fmt.Sprint(len(req.Items)),
			"workers": fmt.Sprint(BatchWorkers),
			"ofKind":  kindName(req.Kind),
		},
		Findings: []Finding{},
	}
	for i, r := range results {
		if !r.OK {
			merged.Findings = append(merged.Findings, Finding{
				ID: "GEN-001", Code: "batch_item_error", Severity: "LOW",
				Evidence:   fmt.Sprintf("item %d: %s", i+1, r.Error),
				Confidence: 100,
			})
			continue
		}
		for _, f := range r.Findings {
			f.Evidence = fmt.Sprintf("[%d] %s", i+1, f.Evidence)
			merged.Findings = append(merged.Findings, f)
		}
	}
	return merged
}

func runBatch(kind int, items []string, workers int) []Result {
	results := make([]Result, len(items))
	if workers <= 1 {
		for i, item := range items {
			results[i] = Analyze(kind, item)
		}
		return results
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = Analyze(kind, items[i])
			}
		}()
	}
	for i := range items {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

// AnalyzeJSON returns the result as a JSON string for the JNI bridge.
func AnalyzeJSON(kind int, input string) string {
	out, err := json.Marshal(Analyze(kind, input))
	if err != nil {
		return `{"ok":false,"kind":"unknown","error":"encode_error","findings":[]}`
	}
	return string(out)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func main() {}
