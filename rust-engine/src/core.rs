/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Shared core identity (Phase 09). One place for the version constants
//! every platform binding (Android JNI, WebAssembly) reports, so the
//! Android app, the web app and reports can never disagree about which
//! engine produced a result.

/// ABI/handshake version. Kotlin and the web loader refuse the engine
/// unless this matches what they were built against. Bump only when the
/// binding contract changes, not for rule updates.
pub const ENGINE_VERSION: i32 = 2;

/// Human/product version of the shared core (matches app version 2.0.0).
pub const ENGINE_VERSION_STR: &str = "2.0.0";

/// Shared result schema version (schema/result.schema.json).
pub const SCHEMA_VERSION: &str = "1.0.0";

/// Scanner id stamped on every finding this core produces for URLs.
pub const SCANNER_ID_URL: &str = "rust-url";

/// Scanner id for file-integrity findings produced by this core.
pub const SCANNER_ID_FILE: &str = "rust-file";
