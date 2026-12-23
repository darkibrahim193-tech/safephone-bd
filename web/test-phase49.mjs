/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 49 — Professional Rust Analyzer tests.
// Every rule gets a positive fixture (must flag) and a safe
// fixture (must NOT flag that rule). Samples are analyzed
// statically and never executed; build.rs/proc-macros never run.
import {
  RUST_RULES, parseRust, analyzeRust, analyzeRustProject,
  analyzeRustSpecs, analyzeRustDependencySpecs, parseRustDependencies,
  isRustManifest, isRustSourceFile, rustVersionAffected,
  rustReportSarif, rustReportCsv, rustReportHtml, rustReportJson,
  rustReportPdf, benchmarkRust, detectRustFrameworks,
} from "./dist/rust.js";
import {
  analyzeSource, analyzeProject, analyzeDependencies,
  ANALYZER_REGISTRY,
} from "./dist/source.js";
import { builtinRuleCatalog } from "./dist/research.js";
import { buildPurl } from "./dist/sbom.js";

let pass = 0;
let fail = 0;
const failures = [];
function check(name, condition, detail = "") {
  if (condition) { pass++; }
  else { fail++; failures.push(`${name}${detail ? ` — ${detail}` : ""}`); }
}
const ids = (code, name = "input.rs", options) =>
  analyzeRust(code, name, options).findings.map((f) => f.ruleId);
const has = (code, rule, name) => ids(code, name).includes(rule);
const lacks = (code, rule, name) => !ids(code, name).includes(rule);
const depIds = (files, options) =>
  analyzeRustDependencySpecs(files, options).specs.map((f) => f.ruleId);
const ENV = 'let input = std::env::var("INPUT").unwrap_or_default();';
const NUM = `${ENV} let n: usize = input.parse().unwrap_or(0);`;
const HANDLER = "use axum::extract::{Json, Query};\n";

/* ---- per-rule source fixtures: [rule, vulnerable, safe] ---- */
const FIXTURES = [
  ["SRC-001",
    'const API_KEY: &str = "supersecret123";',
    'fn f() { let password = std::env::var("APP_PASSWORD").unwrap_or_default(); }'],
  ["SRC-002",
    'fn f() { let material = "-----BEGIN PRIVATE KEY-----abc123"; }',
    'fn f() { let label = "public key identifier"; }'],
  ["SRC-080",
    "fn f(p: *const u8) { unsafe { core::ptr::read(p); } }",
    "fn f(p: *const u8) {\n  // SAFETY: p is valid for reads, caller guarantees it\n  unsafe { core::ptr::read(p); }\n}"],
  ["SRC-081",
    'fn main(){ let c = Command::new("sh").arg("-c").arg(cmd); }',
    'fn f(dir: &str) { Command::new("ls").arg(dir); }'],
  ["SRC-082",
    "fn f(x: u32) -> f32 { unsafe { std::mem::transmute::<u32, f32>(x) } }",
    "fn f(x: u32) -> f32 {\n  // SAFETY: u32 and f32 have the same size and alignment\n  unsafe { std::mem::transmute::<u32, f32>(x) }\n}"],
  ["SRC-083",
    "fn f() { let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build(); }",
    "fn f() { let c = reqwest::Client::builder().danger_accept_invalid_certs(false).build(); }"],
  ["SRC-084",
    'fn f(id: u64) { let q = format!("SELECT * FROM users WHERE id = {}", id); }',
    'fn f() { let q = "SELECT * FROM users WHERE id = $1"; }'],
  ["SRC-085",
    HANDLER + "async fn handler(Json(payload): Json<Req>) { let first = payload.items.first().unwrap(); }",
    'fn main() { let v: u64 = "42".parse().unwrap(); }'],
  ["RS-101",
    "fn f(p: *const u8) -> u8 { unsafe { *p } }",
    "fn f(p: *const u8) -> u8 {\n  if p.is_null() { return 0; }\n  // SAFETY: p checked non-null above\n  unsafe { *p }\n}"],
  ["RS-102",
    `fn f(p: *const u8) { ${NUM} unsafe { let q = p.add(n); } }`,
    "fn f(p: *const u8) {\n  // SAFETY: p points into a 4-byte allocation\n  unsafe { let q = p.add(1); }\n}"],
  ["RS-103",
    `fn f(v: &[u8]) { ${NUM} unsafe { let x = v.get_unchecked(n); } }`,
    "fn f(v: &[u8], i: usize) { let x = v.get(i); }"],
  ["RS-104",
    `fn f() { ${ENV} let s = unsafe { std::str::from_utf8_unchecked(input.as_bytes()) }; }`,
    `fn f() { ${ENV} let s = std::str::from_utf8(input.as_bytes()); }`],
  ["RS-105",
    `fn f(v: &mut Vec<u8>) { ${NUM} unsafe { v.set_len(n); } }`,
    "fn f(v: &mut Vec<u8>) {\n  // SAFETY: truncating to zero initialized elements\n  unsafe { v.set_len(0); }\n}"],
  ["RS-106",
    "fn f() { let x = MaybeUninit::<u32>::uninit(); let v = unsafe { x.assume_init() }; }",
    "fn f() { let mut x = MaybeUninit::<u32>::uninit(); x.write(42); let v = unsafe { x.assume_init() }; }"],
  ["RS-107",
    "fn f(p: *mut u8) { unsafe { let b1 = Box::from_raw(p); let b2 = Box::from_raw(p); } }",
    "fn f(p: *mut u8) { unsafe { let b = Box::from_raw(p); drop(b); } }"],
  ["RS-108",
    "fn f(p: *mut u8) { unsafe { libc::free(p as *mut core::ffi::c_void); let x = *p; } }",
    "fn f(p: *mut core::ffi::c_void) { unsafe { libc::free(p); } }"],
  ["RS-109",
    `fn f() { ${NUM} let v: Vec<u8> = Vec::with_capacity(n * 16); }`,
    `fn f() { ${NUM} let cap = n.checked_mul(16).unwrap_or(0); let v: Vec<u8> = Vec::with_capacity(cap); }`],
  ["RS-110",
    `fn f(ptr: *const u8) { ${NUM} let s = unsafe { std::slice::from_raw_parts(ptr, n) }; }`,
    "fn f(ptr: *const u8) {\n  // SAFETY: ptr is valid for 4 bytes\n  let s = unsafe { std::slice::from_raw_parts(ptr, 4) };\n}"],
  ["RS-111",
    "fn f(r: &u8) -> &'static u8 {\n  // SAFETY: claimed by author\n  unsafe { std::mem::transmute::<&u8, &'static u8>(r) }\n}",
    "fn f(x: u32) -> f32 {\n  // SAFETY: same size primitive conversion\n  unsafe { std::mem::transmute::<u32, f32>(x) }\n}"],
  ["RS-112",
    "struct W { ptr: *mut u8 }\nunsafe impl Send for W {}",
    "struct W { data: std::sync::Arc<std::sync::Mutex<u8>> }\nunsafe impl Send for W {}"],
  ["RS-113",
    "static mut COUNTER: u32 = 0;\nfn f() { unsafe { COUNTER += 1; } }",
    "static COUNTER: AtomicU32 = AtomicU32::new(0);\nfn f() { COUNTER.fetch_add(1, Ordering::SeqCst); }"],
  ["RS-114",
    "fn f(cell: &RefCell<u8>) { let a = cell.borrow(); let b = cell.borrow_mut(); println!(\"{}\", *a); }",
    "fn f(cell: &RefCell<u8>) { { let a = cell.borrow(); println!(\"{}\", *a); } let b = cell.borrow_mut(); }"],
  ["RS-115",
    "fn f(x: &mut u8) { let p = unsafe { Pin::new_unchecked(x) }; }",
    "fn f(x: &mut u8) {\n  // SAFETY: x is never moved after pinning\n  let p = unsafe { Pin::new_unchecked(x) };\n}"],
  ["RS-116",
    "struct A;\nunsafe impl GlobalAlloc for A { unsafe fn alloc(&self, layout: Layout) -> *mut u8 { std::ptr::null_mut() } }",
    "// SAFETY: allocator forwards to System with matching layout\nstruct A;\nunsafe impl GlobalAlloc for A { unsafe fn alloc(&self, layout: Layout) -> *mut u8 { std::ptr::null_mut() } }"],
  ["FFI-201",
    'pub extern "C" fn cb() { let v = risky().unwrap(); }',
    'pub extern "C" fn cb() { let r = std::panic::catch_unwind(|| risky().unwrap()); }'],
  ["FFI-202",
    "fn f(name: &str) { let c = CString::new(name).unwrap(); }",
    "fn f(name: &str) -> Result<(), E> { let c = CString::new(name)?; Ok(()) }"],
  ["FFI-203",
    "fn f(b: Box<u8>) -> *mut u8 { Box::into_raw(b) }",
    "fn f(b: Box<u8>) -> *mut u8 { Box::into_raw(b) }\nfn g(p: *mut u8) { unsafe { drop(Box::from_raw(p)); } }"],
  ["FFI-204",
    "fn f(raw: *mut JNIEnv) { let env = unsafe { JNIEnv::from_raw(raw) }; }",
    "fn f(env: &JNIEnv, s: &JString) { let v = env.get_string(s); }"],
  ["RS-121",
    "async fn handler(state: Arc<Mutex<u8>>) { let guard = state.lock().unwrap(); fetch().await; }",
    "async fn handler(state: Arc<Mutex<u8>>) { { let guard = state.lock().unwrap(); println!(\"{}\", *guard); } fetch().await; }"],
  ["RS-122",
    "async fn f() { std::thread::sleep(Duration::from_secs(1)); }",
    "async fn f() { tokio::time::sleep(Duration::from_secs(1)).await; }"],
  ["RS-123",
    "async fn handler(state: Arc<Mutex<u8>>) { let guard = state.lock().unwrap(); }",
    "fn f(state: &Mutex<u8>) { let guard = state.lock().unwrap_or_else(|e| e.into_inner()); }"],
  ["RS-124",
    "fn f(ready: &AtomicBool) { ready.store(true, Ordering::Relaxed); }",
    "fn f(ready: &AtomicBool) { ready.store(true, Ordering::Release); }"],
  ["RS-125",
    "fn f() { tokio::spawn(async move { work().await; }); }",
    "async fn f() { let handle = tokio::spawn(async move { work().await; }); let _ = handle.await; }"],
  ["RS-126",
    "async fn f(s: &mut TcpStream, buf: &mut [u8]) { tokio::select! { _ = s.read_exact(buf) => {} } }",
    "async fn f() { tokio::select! { _ = tokio::time::sleep(Duration::from_secs(1)) => {} } }"],
  ["RS-127",
    "fn a() { let x = alpha.lock().unwrap(); let y = beta.lock().unwrap(); }\nfn b() { let y = beta.lock().unwrap(); let x = alpha.lock().unwrap(); }",
    "fn a() { let x = alpha.lock().unwrap(); let y = beta.lock().unwrap(); }\nfn b() { let x = alpha.lock().unwrap(); let y = beta.lock().unwrap(); }"],
  ["RS-128",
    "fn f() { let (tx, rx) = tokio::sync::mpsc::unbounded_channel(); }",
    "fn f() { let (tx, rx) = tokio::sync::mpsc::channel(100); }"],
  ["RS-129",
    HANDLER + "async fn handler(Query(q): Query<Params>, client: reqwest::Client) { let r = client.get(&q.url).send().await; }",
    "async fn f(client: reqwest::Client) { let r = client.get(\"https://api.example.com/data\").send().await; }"],
  ["RS-130",
    'fn f() { let url = "http://api.example.com/data"; }',
    'fn f() { let url = "https://api.example.com/data"; let dev = "http://localhost:8080"; }'],
  ["RS-131",
    HANDLER + "async fn handler(Query(q): Query<Params>) { let r = Redirect::to(&q.next); }",
    'fn f() { let r = Redirect::to("/home"); }'],
  ["RS-132",
    "fn f() { let cors = CorsLayer::new().allow_any_origin().allow_credentials(true); }",
    'fn f() { let cors = CorsLayer::new().allow_origin("https://app.example.com").allow_credentials(true); }'],
  ["RS-133",
    "use axum::{Router, routing::get};\nfn app() -> Router { Router::new().route(\"/items\", get(list_items)) }",
    "use axum::{Router, routing::get, extract::DefaultBodyLimit};\nfn app() -> Router { Router::new().route(\"/items\", get(list_items)).layer(DefaultBodyLimit::max(1024)) }"],
  ["RS-134",
    "use axum::extract::Multipart;\nasync fn upload(mut multipart: Multipart) { let field = multipart.next_field().await.unwrap().unwrap(); std::fs::write(field.file_name().unwrap(), b\"x\"); }",
    'fn f(data: &[u8]) { std::fs::write("/tmp/upload.bin", data); }'],
  ["RS-135",
    'fn f(value: String) { let c = Cookie::build(("session", value)).finish(); }',
    'fn f(value: String) { let c = Cookie::build(("session", value)).http_only(true).secure(true).finish(); }'],
  ["RS-136",
    'fn f(password: &str) { println!("login password={}", password); }',
    'fn f(username: &str) { println!("login user={}", username); }'],
  ["RS-137",
    HANDLER + "async fn handler(Query(q): Query<Params>) { let r = Response::builder().header(\"x-custom\", &q.value); }",
    'fn f() { let r = Response::builder().header("x-custom", "fixed"); }'],
  ["RS-138",
    "use axum::{Router, routing::get};\nfn app() -> Router { Router::new().route(\"/admin/users\", get(admin_users)) }",
    "use axum::{Router, routing::get};\nfn app() -> Router { Router::new().route(\"/admin/users\", get(admin_users)).layer(axum::middleware::from_fn(require_auth)) }"],
  ["RS-139",
    "fn sign_token(token: &[u8]) { let h = Sha1::digest(token); }",
    "fn etag_checksum(data: &[u8]) { let h = Md5::digest(data); }"],
  ["RS-140",
    "fn make_otp() -> u32 { let otp = rand::thread_rng().gen_range(100000..999999); otp }",
    "fn make_token() -> u64 { let mut rng = OsRng; let token = rng.gen::<u64>(); token }"],
  ["RS-141",
    "fn hash_password(password: &[u8]) { let h = Sha256::digest(password); }",
    "fn hash_password(password: &str) { let h = bcrypt::hash(password, 12); }"],
  ["RS-142",
    "fn f(v: &Verifier, sig: &[u8], msg: &[u8]) { v.verify(sig, msg); }",
    "fn f(v: &Verifier, sig: &[u8], msg: &[u8]) -> Result<(), E> { v.verify(sig, msg)?; Ok(()) }"],
  ["RS-143",
    "fn f(token: &str) { let data = jsonwebtoken::dangerous_unsafe_decode::<Claims>(token); }",
    "fn f(token: &str, key: &DecodingKey) { let data = jsonwebtoken::decode::<Claims>(token, key, &Validation::new(Algorithm::HS256)); }"],
  ["RS-144",
    "fn check(provided_token: &str, expected_token: &str) -> bool { provided_token == expected_token }",
    "fn check(provided: &[u8], expected: &[u8]) -> bool { bool::from(provided.ct_eq(expected)) }"],
  ["RS-145",
    "fn f() { let mut builder = SslConnector::builder(SslMethod::tls()).unwrap(); builder.set_verify(SslVerifyMode::NONE); }",
    "fn f() { let mut builder = SslConnector::builder(SslMethod::tls()).unwrap(); builder.set_verify(SslVerifyMode::PEER); }"],
  ["RS-146",
    "const ENCRYPTION_KEY: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];",
    'fn f() { let key = std::env::var("ENCRYPTION_KEY").unwrap_or_default(); }'],
  ["RS-147",
    HANDLER + "async fn handler(Query(q): Query<Params>, pool: PgPool) { sqlx::query(&q.sql).execute(&pool).await; }",
    "async fn f(pool: &PgPool, id: i64) { sqlx::query(\"SELECT * FROM users WHERE id = $1\").bind(id).execute(pool).await; }"],
  ["RS-148",
    `fn f() { ${ENV} Command::new(&input).output(); }`,
    'fn f(dir: &str) { Command::new("ls").arg(dir).output(); }'],
  ["RS-149",
    `fn f() { ${ENV} let data = std::fs::read(&input); }`,
    `fn f() { ${ENV} let base = std::fs::canonicalize("/srv/files").unwrap(); let full = base.join(&input); if full.starts_with(&base) { let data = std::fs::read(&full); } }`],
  ["RS-150",
    `fn f() { ${ENV} let page = Html(format!("<p>{}</p>", input)); }`,
    `fn f() { ${ENV} let page = Html(format!("<p>{}</p>", escape_html(&input))); }`],
  ["RS-151",
    `fn f() { ${ENV} let v: Config = bincode::deserialize(input.as_bytes()).unwrap_or_default(); }`,
    "fn f(trusted_bytes: &[u8]) { let v: Config = bincode::deserialize(trusted_bytes).unwrap_or_default(); }"],
  ["RS-152",
    `fn f() { ${ENV} let lib = unsafe { libloading::Library::new(&input) }; }`,
    'fn f() { let lib = unsafe { libloading::Library::new("libplugin.so") }; }'],
  ["RS-153",
    `fn f() { ${ENV} let filter = format!("(&(uid={})(objectClass=person))", input); }`,
    `fn f() { ${ENV} let filter = format!("(&(uid={})(objectClass=person))", ldap_escape(&input)); }`],
  ["RS-154",
    `fn f() { ${NUM} let small = n as u8; }`,
    `fn f() { ${NUM} let small = u8::try_from(n).unwrap_or(0); }`],
  ["RS-155",
    `fn f(items: &[u8]) { ${NUM} let v = items[n]; }`,
    `fn f(items: &[u8]) { ${NUM} let v = items.get(n); }`],
  ["RS-156",
    HANDLER + 'async fn handler(Json(p): Json<Req>) { panic!("boom"); }',
    HANDLER + "async fn handler(Json(p): Json<Req>) -> Result<(), E> { Err(E::new()) }"],
  ["RS-157",
    "#[derive(Debug)]\nstruct User { name: String, password: String }",
    "#[derive(Debug)]\nstruct User { name: String, email: String }"],
  ["RS-158",
    "fn f(password: &str) { dbg!(password); }",
    "fn f(count: u32) { dbg!(count); }"],
  ["RS-159",
    "fn f(file: File) { std::mem::forget(file); }",
    "fn f(file: File) { drop(file); }"],
];

let positivesDetected = 0;
let safeClean = 0;
for (const [rule, vuln, safe] of FIXTURES) {
  const hit = has(vuln, rule);
  const clean = lacks(safe, rule);
  if (hit) positivesDetected++;
  if (clean) safeClean++;
  check(`rule ${rule} positive flags`, hit,
    `got ${ids(vuln).join(",")}`);
  check(`rule ${rule} safe fixture clean`, clean,
    `got ${ids(safe).join(",")}`);
}
console.log(`FP/FN fixture matrix: positives detected ` +
  `${positivesDetected}/${FIXTURES.length}, safe fixtures clean ` +
  `${safeClean}/${FIXTURES.length} (known fixtures only, not a ` +
  `real-world rate)`);

/* ---- Cargo fixtures ---- */
const TOML_HEAD = '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n';
const CARGO_FIXTURES = [
  ["CARGO-301",
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'foo = { git = "https://github.com/example/foo" }\n' }],
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'foo = { git = "https://github.com/example/foo", rev = "abc123def456" }\n' }]],
  ["CARGO-302",
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'foo = { path = "/opt/foo" }\n' }],
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'foo = { path = "crates/foo" }\n' }]],
  ["CARGO-303",
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'serde = "*"\n' }],
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'serde = "1.0"\n' }]],
  ["CARGO-304",
    [{ filename: "build.rs", code: 'fn main() { std::process::Command::new("curl").arg("https://example.com/x").output(); }' }],
    [{ filename: "build.rs", code: 'fn main() { println!("cargo:rerun-if-changed=build.rs"); }' }]],
  ["CARGO-305",
    [{ filename: ".cargo/config.toml", code: '[source.crates-io]\nreplace-with = "vendored-sources"\n' }],
    [{ filename: ".cargo/config.toml", code: "[net]\nretry = 3\n" }]],
  ["CARGO-306",
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'serde = "1.0"\n\n[profile.release]\noverflow-checks = false\n' }],
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'serde = "1.0"\n\n[profile.release]\noverflow-checks = true\n' }]],
  ["CARGO-308",
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'serde = "1"\n' },
     { filename: "Cargo.lock", code: 'version = 3\n\n[[package]]\nname = "other"\nversion = "0.1.0"\n' }],
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'serde = "1"\n' },
     { filename: "Cargo.lock", code: 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "abc"\n' }]],
  ["CARGO-309",
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'foo = "1.0"\n\n[patch.crates-io]\nfoo = { git = "https://github.com/example/foo" }\n' }],
    [{ filename: "Cargo.toml", code: TOML_HEAD + 'foo = "1.0"\n' }]],
  ["CARGO-310",
    [{ filename: "Cargo.toml", code: '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2015"\n' }],
    [{ filename: "Cargo.toml", code: TOML_HEAD }]],
];
let cargoPos = 0;
let cargoSafe = 0;
for (const [rule, vuln, safe] of CARGO_FIXTURES) {
  const hit = depIds(vuln).includes(rule);
  const clean = !depIds(safe).includes(rule);
  if (hit) cargoPos++;
  if (clean) cargoSafe++;
  check(`cargo ${rule} positive flags`, hit, `got ${depIds(vuln).join(",")}`);
  check(`cargo ${rule} safe fixture clean`, clean,
    `got ${depIds(safe).join(",")}`);
}
console.log(`Cargo fixture matrix: positives ${cargoPos}/` +
  `${CARGO_FIXTURES.length}, safe clean ${cargoSafe}/` +
  `${CARGO_FIXTURES.length}`);

/* ---- CARGO-307: imported intel only (labelled test fixture) ---- */
{
  const files = [{ filename: "Cargo.toml",
    code: TOML_HEAD + 'serde = "1.0.100"\n' }];
  const intel = [{ crate: "serde", affected: "< 1.0.200",
    id: "RUSTSEC-TEST-0001", severity: "HIGH",
    source: "labelled test fixture (not real advisory data)",
    fixedVersion: "1.0.200" }];
  check("CARGO-307 imported intel matches",
    depIds(files, { intel }).includes("CARGO-307"));
  check("CARGO-307 no intel -> no fabricated advisory",
    !depIds(files).includes("CARGO-307"));
  check("CARGO-307 fixed version not affected",
    !depIds([{ filename: "Cargo.toml",
      code: TOML_HEAD + 'serde = "1.0.210"\n' }], { intel })
      .includes("CARGO-307"));
  check("semver ranges",
    rustVersionAffected("1.0.100", "< 1.0.200") &&
    !rustVersionAffected("1.0.200", "< 1.0.200") &&
    rustVersionAffected("1.5.0", ">= 1.0, < 2.0") &&
    rustVersionAffected("1.2.9", "~1.2.0") &&
    !rustVersionAffected("1.3.0", "~1.2.0") &&
    rustVersionAffected("2.1.0", "^2.0.0") &&
    rustVersionAffected("1.9.9", "1.x"));
}

/* ---- registry / catalog / counts ---- */
{
  check("77 rules", RUST_RULES.length === 77, String(RUST_RULES.length));
  const cwes = new Set(RUST_RULES.map((r) => r.cwe));
  check("45 distinct CWE", cwes.size === 45, String(cwes.size));
  check("every rule has BN+EN name/remediation + CWE + OWASP",
    RUST_RULES.every((r) => r.name.bn && r.name.en &&
      r.remediation.bn && r.remediation.en && r.cwe.startsWith("CWE-") &&
      r.owasp && r.falsePositives && r.evidenceRequirement));
  const reg = ANALYZER_REGISTRY.find((r) => r.languageId === "rust");
  check("registry rust AST method + count",
    reg.ruleCount === 77 && /Phase 49/.test(reg.method) &&
    /not rustc/.test(reg.method));
  const catalog = builtinRuleCatalog();
  check("research catalog RUST family live count",
    catalog.find((f) => f.family === "RUST")?.count === 77);
  check("research SRC note all 16 AST (Bash Phase 55)",
    /all 16 languages AST-based/.test(catalog.find((f) => f.family === "SRC").note));
}

/* ---- parser / AST / editions ---- */
{
  const code = `
use std::collections::HashMap;
pub mod inner { pub fn helper() -> u8 { 1 } }
pub struct Store<T: Clone> where T: Send { items: Vec<T>, name: String }
pub enum Shape { Circle(f64), Rect { w: f64, h: f64 }, Unit }
pub trait Repo<'a> { type Item; fn get(&'a self, id: u64) -> Option<Self::Item>; }
impl<T: Clone> Store<T> { pub fn new() -> Self { todo!() } }
impl<T: Clone> Repo<'_> for Store<T> {
  type Item = T;
  fn get(&self, id: u64) -> Option<T> { None }
}
fn takes_dyn(x: &dyn Repo<Item = u8>) {}
fn takes_impl(x: impl Iterator<Item = u8>) {}
async fn fetch() -> Result<(), E> { let v = load().await?; Ok(()) }
fn patterns(opt: Option<u8>) -> u8 {
  let Some(x) = opt else { return 0 };
  if let Some(y) = opt { return y; }
  match opt { Some(v) if v > 0 => v, _ => x }
}
macro_rules! make { () => { 42 } }
#[cfg(target_os = "linux")]
fn linux_only() {}
#[derive(Debug, Clone)]
struct Point { x: i32, y: i32 }
`;
  const unit = parseRust(code, "lib.rs");
  check("AST declarations parsed", unit.declarations >= 10,
    String(unit.declarations));
  check("AST imports/modules/structs/traits/impls",
    unit.imports.some((i) => i.path.includes("HashMap")) &&
    unit.modules.includes("inner") &&
    unit.structs.some((s) => s.name === "Store") &&
    unit.traits.some((t) => t.name === "Repo") &&
    unit.impls.length >= 2);
  check("AST no parser recovery on valid code",
    !unit.diagnostics.some((d) => d.message.includes("parser recovery")),
    JSON.stringify(unit.diagnostics));

  const ed2018 = parseRust(
    "async fn f(x: &dyn Trait) { g().await; }", "a.rs");
  check("edition 2018 async/dyn parsed",
    ed2018.functions.length === 1 &&
    ed2018.editionHints.some((h) => h.includes("2018")));
  const ed2021 = parseRust(
    'fn f() { let mut v = vec![1]; let c = move || v.push(2); panic!("payload {}", 1); }',
    "a.rs");
  check("edition 2021 closure/panic payload parsed",
    ed2021.functions.length === 1 && ed2021.diagnostics.length === 0);
  const ed2024 = parseRust(
    "fn f(x: &u8) { let p = &raw const *x; }\n" +
    "unsafe extern \"C\" { fn abs(i: i32) -> i32; }\n" +
    "fn g(a: Option<u8>, b: Option<u8>) { if let Some(x) = a && let Some(y) = b { use_it(x, y); } }\n" +
    "fn h() { let it = gen move { yield 1; }; }",
    "a.rs");
  check("edition 2024 gen/unsafe extern/let chains/&raw parsed",
    ed2024.functions.length >= 3 &&
    ed2024.unsafeSites.some((s) => s.kind === "extern-block") &&
    ed2024.editionHints.some((h) => h.includes("2024")),
    JSON.stringify(ed2024.editionHints));
  const malformed = parseRust("fn main( {{{ ", "bad.rs");
  check("malformed source: diagnostics, no crash",
    malformed.declarations === 0 && malformed.diagnostics.length > 0);
  const viaSource = analyzeSource("fn main( {{{ ", "rust", "bad.rs");
  check("malformed via analyzeSource labelled fallback or diagnostics",
    viaSource.findings.every((f) =>
      /fallback/i.test(f.explanation.en) || f.ruleId.startsWith("SRC-")));
}

/* ---- unsafe inventory semantics ---- */
{
  const code = `
fn a(p: *const u8) -> u8 {
  // SAFETY: caller guarantees p is valid
  unsafe { *p }
}
fn b(p: *const u8) -> u8 { unsafe { *p } }
unsafe fn c() {}
`;
  const result = analyzeRust(code, "u.rs");
  const inventory = result.findings.filter((f) => f.ruleId === "SRC-080");
  check("unsafe presence = INFO inventory only",
    inventory.length === 2 &&
    inventory.every((f) => f.severity === "INFO"));
  check("unsafe inventory detail with SAFETY count",
    /3 site\(s\)/.test(result.details.unsafeInventory) &&
    /SAFETY comment 1\/3/.test(result.details.unsafeInventory),
    result.details.unsafeInventory);
  check("clean Phase 10 fixture zero findings",
    ids('fn main(){ let v = vec![1,2,3]; println!("{}", v.len());}')
      .length === 0);
  const p10 = ids(
    'fn main(){ let c = Command::new("sh").arg("-c").arg(cmd); unsafe { std::mem::transmute(x)}}');
  check("Phase 10 vulnerable fixture SRC-080/081/082",
    ["SRC-080", "SRC-081", "SRC-082"].every((r) => p10.includes(r)),
    p10.join(","));
}

/* ---- frameworks ---- */
{
  check("actix sensitive attr route without auth",
    has('use actix_web::{get, HttpResponse};\n#[get("/admin")]\nasync fn admin() -> HttpResponse { HttpResponse::Ok().finish() }',
      "RS-138"));
  check("rocket sensitive route with guard is safe",
    lacks('use rocket::get;\n#[get("/admin")]\nfn admin(user: AdminUser) -> String { String::new() }',
      "RS-138"));
  check("warp sensitive path without auth filter",
    has('use warp::Filter;\nfn routes() { let r = warp::path("admin").map(|| "x"); }',
      "RS-138"));
  check("poem sensitive route without auth",
    has('use poem::{Route, get};\nfn app() { let a = Route::new().at("/admin", get(handler)); }',
      "RS-138"));
  check("plain Rust gets no framework findings",
    lacks('fn app() { router.route("/admin", handler); }', "RS-138") &&
    lacks('fn app() { router.route("/admin", handler); }', "RS-133"));
  const units = [parseRust("use actix_web::App;", "a.rs"),
    parseRust("use axum::Router;", "b.rs")];
  check("framework detection from imports",
    detectRustFrameworks(units).includes("actix-web") &&
    detectRustFrameworks(units, ["rocket"]).includes("rocket"));
}

/* ---- interprocedural / cross-file ---- */
{
  const files = [
    { filename: "db.rs", code:
      "pub fn run_query(pool: &PgPool, q: &str) { sqlx::query(q).execute(pool); }" },
    { filename: "handler.rs", code:
      HANDLER + "async fn handler(Query(params): Query<Params>, pool: PgPool) { run_query(&pool, &params.sql); }" },
  ];
  const result = analyzeRustProject(files);
  check("cross-file sink summary RS-147 at call site",
    result.findings.some((f) => f.ruleId === "RS-147" &&
      f.reference.value === "handler.rs"),
    result.findings.map((f) => f.ruleId).join(","));
  const ret = analyzeRustProject([
    { filename: "util.rs", code:
      "pub fn passthrough(x: String) -> String { x }" },
    { filename: "h.rs", code:
      HANDLER + "async fn handler(Query(p): Query<Params>) { let y = passthrough(p.sql); sqlx::query(&y); }" },
  ]);
  check("return-taint summary propagates",
    ret.findings.some((f) => f.ruleId === "RS-147"));
}

/* ---- secure + vulnerable sample projects ---- */
{
  const secure = [
    { filename: "Cargo.toml", code:
      '[package]\nname = "secure-demo"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\naxum = "0.7"\nsqlx = "0.8"\n\n[lints.rust]\nunsafe_code = "deny"\n' },
    { filename: "Cargo.lock", code:
      'version = 3\n\n[[package]]\nname = "axum"\nversion = "0.7.5"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "a"\n\n[[package]]\nname = "sqlx"\nversion = "0.8.2"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "b"\n' },
    { filename: "src/main.rs", code: `
use axum::{Router, routing::get, extract::{Query, DefaultBodyLimit}};
fn app() -> Router {
  Router::new().route("/admin/users", get(admin_users))
    .layer(axum::middleware::from_fn(require_auth))
    .layer(DefaultBodyLimit::max(16384))
}
async fn admin_users(Query(p): Query<Params>, pool: PgPool) {
  let rows = sqlx::query("SELECT id FROM users WHERE id = $1")
    .bind(p.id).fetch_all(&pool).await;
  let mut rng = OsRng;
  let token = rng.gen::<u64>();
  let hash = bcrypt::hash(&p.password, 12);
  let cors = CorsLayer::new()
    .allow_origin("https://app.example.com")
    .allow_credentials(true);
  let cookie = Cookie::build(("session", token.to_string()))
    .http_only(true).secure(true).finish();
  let first = p.items.get(0);
  Command::new("ls").arg(&p.dir);
  let url = "https://api.example.com/data";
}
fn read_first(p: *const u8) -> u8 {
  if p.is_null() { return 0; }
  // SAFETY: p checked non-null; caller guarantees validity
  unsafe { *p }
}
` },
  ];
  const secureResult = analyzeRustProject(secure);
  check("secure sample project zero findings",
    secureResult.findings.length === 0,
    secureResult.findings.map((f) =>
      `${f.ruleId}@${f.reference.value}:${f.reference.line}`).join(","));
  check("secure project edition/lint details",
    secureResult.details.edition === "2021" &&
    /deny/.test(secureResult.details.unsafeCodeLint));

  const vuln = analyzeRust(`
const API_KEY: &str = "supersecret123";
async fn handler(Query(p): Query<Params>) {
  sqlx::query(&p.sql);
  Command::new("sh").arg("-c").arg(&p.cmd);
  let c = reqwest::Client::builder()
    .danger_accept_invalid_certs(true).build();
}
`, "vuln.rs");
  check("vulnerable sample flags SRC-001/081/083 + RS-147",
    ["SRC-001", "SRC-081", "SRC-083", "RS-147"].every((r) =>
      vuln.findings.some((f) => f.ruleId === r)),
    vuln.findings.map((f) => f.ruleId).join(","));
  check("secret value redacted from all evidence",
    vuln.findings.every((f) => !f.evidence.includes("supersecret123")));
}

/* ---- Cargo parse details ---- */
{
  const parse = parseRustDependencies([
    { filename: "Cargo.toml", code:
      '[package]\nname = "demo"\nversion = "0.2.0"\nedition = "2024"\n\n[workspace]\nmembers = ["crates/a", "crates/b"]\n\n[dependencies]\nserde = { version = "1.0", features = ["derive"], optional = true }\ntokio = { version = "1", features = ["full"] }\n\n[dev-dependencies]\ncriterion = "0.5"\n\n[build-dependencies]\ncc = "1.0"\n\n[lib]\nproc-macro = true\n' },
    { filename: "rust-toolchain.toml", code:
      '[toolchain]\nchannel = "1.82.0"\n' },
  ]);
  check("Cargo parse package/edition/workspace/deps",
    parse.packageName === "demo" && parse.edition === "2024" &&
    parse.workspaceMembers.length === 2 &&
    parse.dependencies.length === 4 &&
    parse.dependencies.find((d) => d.name === "serde")?.optional === true &&
    parse.dependencies.find((d) => d.name === "cc")?.kind === "build" &&
    parse.procMacro === true && parse.toolchain === "1.82.0");
  check("isRustManifest / isRustSourceFile",
    isRustManifest("Cargo.toml") && isRustManifest(".cargo/config.toml") &&
    isRustManifest("rust-toolchain.toml") &&
    isRustSourceFile("src/main.rs") && !isRustManifest("src/main.rs"));
  check("SBOM cargo purl integration",
    buildPurl("crates.io", "serde", "1.0.200") ===
      "pkg:cargo/serde@1.0.200");
}

/* ---- options: disable / custom / suppression ---- */
{
  const code = 'fn f() { Command::new("sh").arg("-c").arg(x); }';
  check("disabledRules respected",
    !ids(code, "a.rs", { disabledRules: ["SRC-081"] }).includes("SRC-081"));
  check("enabledOnly respected",
    ids(code, "a.rs", { enabledOnly: ["SRC-001"] }).length === 0);
  check("declarative custom rule (pattern only)",
    ids("fn f() { let x = TODO_MARKER; }", "a.rs", {
      customRules: [{ id: "CUSTOM-RS-1", pattern: "TODO_MARKER",
        severity: "LOW", message: "marker found" }],
    }).includes("CUSTOM-RS-1"));
  check("suppression with justification respected",
    !ids(code, "a.rs", { suppressions: [{
      ruleId: "SRC-081", file: "a.rs", line: 1,
      justification: "reviewed lab fixture" }] }).includes("SRC-081"));
  check("suppression without justification ignored",
    ids(code, "a.rs", { suppressions: [{
      ruleId: "SRC-081", file: "a.rs", line: 1, justification: "" }] })
      .includes("SRC-081"));
}

/* ---- reports ---- */
{
  const result = analyzeRust(
    'fn f() { Command::new("sh").arg("-c").arg(x); }', "r.rs");
  const sarif = JSON.parse(rustReportSarif(result));
  check("SARIF 2.1.0 structure",
    sarif.version === "2.1.0" && sarif.runs[0].tool.driver.name
      .includes("Rust") && sarif.runs[0].results.length >= 1 &&
    sarif.runs[0].results[0].locations[0].physicalLocation.region
      .startLine >= 1);
  check("CSV report header + row",
    rustReportCsv(result).startsWith("ruleId,severity") &&
    rustReportCsv(result).includes("SRC-081"));
  check("HTML report contains finding + limitations",
    rustReportHtml(result).includes("SRC-081") &&
    /not rustc/.test(rustReportHtml(result)));
  const json = JSON.parse(rustReportJson(result));
  check("JSON report summary + limitations",
    json.analyzerVersion === "2.0.0" && /never executed/.test(
      json.limitations));
  const pdf = rustReportPdf(result);
  check("PDF report real PDF 1.4 bytes",
    new TextDecoder().decode(pdf.slice(0, 8)) === "%PDF-1.4" &&
    pdf.length > 500);
}

/* ---- integration through source.ts ---- */
{
  const single = analyzeSource(
    'fn main(){ let c = Command::new("sh").arg("-c").arg(cmd); }',
    "rust", "main.rs");
  check("analyzeSource rust routing + count detail",
    single.findings.some((f) => f.ruleId === "SRC-081") &&
    single.details.rustRules === "77" &&
    /Phase 49/.test(single.details.method));
  const dep = analyzeDependencies([
    { name: "Cargo.toml", text: TOML_HEAD + 'serde = "*"\n' }]);
  check("analyzeDependencies Cargo routing CARGO-303",
    dep.findings.some((f) => f.ruleId === "CARGO-303"));
  const project = await analyzeProject([
    { name: "Cargo.toml", text: TOML_HEAD + 'axum = "0.7"\n' },
    { name: "src/main.rs", text:
      'fn main() { unsafe { core::ptr::read(p); } }' },
    { name: "build.rs", text:
      'fn main() { std::process::Command::new("curl").output(); }' },
  ], { mode: "deep" });
  check("analyzeProject rust files + unsafe inventory + build.rs",
    project.details.rustFiles === "2" &&
    project.details.rustRules === "77" &&
    /site\(s\)/.test(project.details.unsafeInventory ?? "") &&
    project.findings.some((f) => f.ruleId === "CARGO-304"),
    JSON.stringify(project.details));
}

/* ---- benchmark (measured, printed) ---- */
{
  const big = Array.from({ length: 40 }, (_, i) => ({
    filename: `src/mod${i}.rs`,
    code: `pub fn f${i}(x: u64) -> u64 {\n` +
      Array.from({ length: 50 }, (_, j) =>
        `  let v${j} = x + ${j};`).join("\n") +
      `\n  v49\n}\n`,
  }));
  const bench = benchmarkRust(big);
  console.log(`benchmark: ${bench.files} files, ${bench.loc} LOC, ` +
    `parse ${bench.parseMs}ms, analyze ${bench.analyzeMs}ms, ` +
    `dependency ${bench.dependencyMs}ms, findings ${bench.findings}`);
  check("benchmark large project completes",
    bench.files === 40 && bench.loc > 2000 && bench.analyzeMs >= 0);
}

console.log(`\nPhase 49 Rust: ${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log("FAILURES:\n" + failures.map((f) => ` - ${f}`).join("\n"));
  process.exit(1);
}
