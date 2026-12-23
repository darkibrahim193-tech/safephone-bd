/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Error type for the native engine. Analysis itself is total (any input
//! produces a verdict); errors only surface at the JNI boundary.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// Input exceeded the hard size cap and was rejected before analysis.
    InputTooLarge(usize),
    /// The JNI layer could not read the Java string.
    JniStringRead,
    /// A panic was caught at the JNI boundary; Kotlin must fall back.
    PanicCaught,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::InputTooLarge(n) => write!(f, "input too large: {n} bytes"),
            EngineError::JniStringRead => write!(f, "could not read Java string"),
            EngineError::PanicCaught => write!(f, "panic caught at JNI boundary"),
        }
    }
}

impl std::error::Error for EngineError {}

pub type EngineResult<T> = Result<T, EngineError>;

/// Hard cap on analysed text. Messages/links beyond this are truncated by
/// the Kotlin caller; the engine rejects them so memory stays bounded on
/// low-end devices.
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
