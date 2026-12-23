/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Explainable scoring: every point comes from a named finding, duplicate
//! findings are never double-counted, and classification distinguishes
//! confirmed signs from mere suspicion. Keywords alone can never reach
//! the "confirmed" tier.

use crate::models::{Classification, Finding, RiskLevel};

/// Finding codes that are verifiable evidence on their own: an exact local
/// blocklist match, a dangerous scheme, or brand impersonation where the
/// registrable domain provably is not the brand's official domain.
const CONFIRMED_CODES: &[&str] = &[
    "blocklist_match",
    "threat_blocklist_match",
    "user_blocklist_match",
    "dangerous_scheme",
    "fake_brand_domain",
    "brand_in_subdomain",
];

pub fn total_score(findings: &[Finding]) -> i32 {
    findings.iter().map(|f| f.points).sum::<i32>().clamp(0, 100)
}

pub fn level_for(score: i32) -> RiskLevel {
    if score >= 40 {
        RiskLevel::High
    } else if score >= 20 {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    }
}

pub fn classify(findings: &[Finding], score: i32) -> Classification {
    if findings
        .iter()
        .any(|f| CONFIRMED_CODES.contains(&f.code.as_str()))
    {
        Classification::ConfirmedRiskSigns
    } else if score >= 40 {
        Classification::ProbablyDangerous
    } else if score >= 20 {
        Classification::Suspicious
    } else {
        Classification::FewSigns
    }
}

/// Collects findings, de-duplicating on (code, detail) so the same sign
/// found in several links is only penalised once.
#[derive(Default)]
pub struct FindingCollector {
    pub findings: Vec<Finding>,
}

impl FindingCollector {
    pub fn add(&mut self, finding: Finding) {
        if !self
            .findings
            .iter()
            .any(|f| f.code == finding.code && f.detail == finding.detail)
        {
            self.findings.push(finding);
        }
    }

    pub fn add_simple(
        &mut self,
        code: &str,
        points: i32,
        certainty: crate::models::Certainty,
        detail: &str,
    ) {
        self.add(Finding {
            code: code.to_string(),
            points,
            certainty,
            detail: detail.to_string(),
        });
    }

    /// Findings sorted by points descending (stable for equal points, so
    /// output order is deterministic).
    pub fn sorted(mut self) -> Vec<Finding> {
        self.findings.sort_by(|a, b| b.points.cmp(&a.points));
        self.findings
    }
}
