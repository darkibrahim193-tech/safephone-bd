/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Host benchmark: `cargo run --release --example bench`
//! Numbers are for the build host, NOT the phone; on-device latency is
//! shown in the app's About screen after a link check.

use std::time::Instant;

fn main() {
    let samples = [
        "https://www.bkash.com",
        "http://bkash-offer.xyz/login এখনই OTP দিন, অ্যাকাউন্ট বন্ধ হয়ে যাবে",
        "আপনি লটারি জিতেছেন! পুরস্কার পেতে bit.ly/abc123 এ যান",
        "https://secure-login.example-bank.top@evil-site.click:8080/update.apk",
        "সাধারণ মেসেজ, কোনো লিংক নেই। কাল দেখা হবে।",
    ];

    // Cold first call (includes any lazy initialisation; there is none
    // beyond normal code paths).
    let t0 = Instant::now();
    let first = safephone_engine::analyze_json(samples[1]).unwrap();
    let cold = t0.elapsed();
    println!("cold first analysis: {:?} ({} bytes JSON)", cold, first.len());

    let iterations = 20_000u32;
    let t1 = Instant::now();
    let mut total_score = 0i64;
    for i in 0..iterations {
        let text = samples[(i as usize) % samples.len()];
        let verdict = safephone_engine::phishing_detection::analyze(text);
        total_score += verdict.score as i64;
    }
    let elapsed = t1.elapsed();
    println!(
        "{} analyses in {:?} -> {:.2} us/analysis (checksum {})",
        iterations,
        elapsed,
        elapsed.as_secs_f64() * 1e6 / iterations as f64,
        total_score
    );

    let t2 = Instant::now();
    for _ in 0..iterations {
        let _ = safephone_engine::analyze_json(samples[1]).unwrap();
    }
    let elapsed2 = t2.elapsed();
    println!(
        "{} analyses+JSON in {:?} -> {:.2} us/analysis",
        iterations,
        elapsed2,
        elapsed2.as_secs_f64() * 1e6 / iterations as f64
    );

    // Phase 09: shared-schema serialization, SHA-512 throughput,
    // large-input handling. Host numbers only.
    let t3 = Instant::now();
    for _ in 0..iterations {
        let _ = safephone_engine::analyze_schema_json(samples[1]).unwrap();
    }
    let e3 = t3.elapsed();
    println!(
        "{} analyses+schema JSON in {:?} -> {:.2} us/analysis",
        iterations, e3, e3.as_secs_f64() * 1e6 / iterations as f64
    );

    let big = vec![0xA5u8; 64 * 1024 * 1024];
    for (name, f) in [
        ("sha256", 0u8),
        ("sha512", 1u8),
    ] {
        let t = Instant::now();
        let digest_len = if f == 0 {
            safephone_engine::hashing::sha256(&big).len()
        } else {
            safephone_engine::hashing::sha512(&big).len()
        };
        let e = t.elapsed();
        println!(
            "{} 64MiB in {:?} -> {:.0} MiB/s ({} byte digest)",
            name, e, 64.0 / e.as_secs_f64(), digest_len
        );
    }

    let large_text = format!("http://bkash-offer.xyz/login {}", "x".repeat(60_000));
    let t4 = Instant::now();
    for _ in 0..200 {
        let _ = safephone_engine::analyze_json(&large_text).unwrap();
    }
    let e4 = t4.elapsed();
    println!(
        "200 large-input (60KiB) analyses in {:?} -> {:.2} us/analysis",
        e4, e4.as_secs_f64() * 1e6 / 200.0
    );
}
