/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Print the shared-schema JSON for a URL (default: fake bKash link),
//! so CI can validate Rust output with schema/validate.py.
fn main() {
    let input = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "http://bkash-offer.xyz/login".to_string());
    match safephone_engine::analyze_schema_json(&input) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
