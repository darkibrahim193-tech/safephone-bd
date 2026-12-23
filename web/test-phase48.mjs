/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 48 — Professional C & C++ Analyzer tests.
// Every rule gets a positive fixture (must flag) and a safe
// fixture (must NOT flag that rule). Samples are analyzed
// statically and never executed.
import {
  CXX_RULES, parseCxx, analyzeCxx, analyzeCxxProject,
  analyzeCxxBuildSpecs, parseCxxDependencies, isCxxBuildFile,
  cxxReportSarif, cxxReportCsv, cxxReportHtml, cxxReportJson,
  cxxReportPdf, benchmarkCxx,
} from "./dist/cxx.js";
import {
  analyzeSource, analyzeProject, analyzeDependencies,
  ANALYZER_REGISTRY,
} from "./dist/source.js";
import { builtinRuleCatalog } from "./dist/research.js";

let pass = 0;
let fail = 0;
const failures = [];
function check(name, condition, detail = "") {
  if (condition) { pass++; }
  else { fail++; failures.push(`${name}${detail ? ` — ${detail}` : ""}`); }
}
const ids = (code, name = "input.cpp", options) =>
  analyzeCxx(code, name, options).findings.map((f) => f.ruleId);
const has = (code, rule, name) => ids(code, name).includes(rule);
const lacks = (code, rule, name) => !ids(code, name).includes(rule);
const buildIds = (files, options) =>
  analyzeCxxBuildSpecs(files, options).specs.map((f) => f.ruleId);

/* ---- per-rule source fixtures: [rule, file, vulnerable, safe] ---- */
const FIXTURES = [
  ["SRC-001", "a.c",
    'const char* password = "supersecret123";',
    'const char* password = getenv("APP_PASSWORD");'],
  ["SRC-002", "a.c",
    'const char* material = "-----BEGIN PRIVATE KEY-----abc123";',
    'const char* label = "public key identifier";'],
  ["SRC-070", "a.c",
    "void f(void){ char buf[16]; gets(buf); }",
    "void f(char* s){ char buf[16]; strncpy(buf, s, sizeof(buf)-1); }"],
  ["SRC-071", "a.c",
    "int main(int argc, char** argv){ system(argv[1]); return 0; }",
    'int main(void){ system("ls -la"); return 0; }'],
  ["SRC-072", "a.c",
    'void f(void){ char buf[16]; scanf("%s", buf); }',
    'void f(void){ char buf[16]; scanf("%15s", buf); }'],
  ["SRC-073", "a.c",
    "int f(void){ int token = rand(); return token; }",
    "int f(void){ int dice = rand() % 6; return dice; }"],
  ["SRC-074", "a.c",
    'void f(void){ chmod("/tmp/data", 0777); }',
    'void f(void){ chmod("/tmp/data", 0600); }'],
  ["SRC-075", "a.cpp",
    "int main(int argc, char** argv){ std::system(argv[1]); return 0; }",
    'int main(){ std::system("ls"); return 0; }'],
  ["SRC-076", "a.c",
    "void f(char* src){ char dst[16]; memcpy(dst, src, strlen(src)); }",
    "void f(char* src){ char dst[16]; memcpy(dst, src, sizeof(dst)); }"],
  ["C-101", "a.c",
    'void f(void){ char b[4]; strcpy(b, "hello world"); }',
    'void f(void){ char b[64]; strcpy(b, "hi"); }'],
  ["C-102", "a.c",
    "void f(char* src){ char* p = malloc(8); if (!p) return; memcpy(p, src, 64); free(p); }",
    "void f(char* src){ char* p = malloc(64); if (!p) return; memcpy(p, src, 8); free(p); }"],
  ["C-103", "a.c",
    "int f(void){ int a[4] = {1,2,3,4}; return a[10]; }",
    "int f(void){ int a[4] = {1,2,3,4}; return a[2]; }"],
  ["C-104", "a.c",
    "void f(int i){ char b[16]; b[i] = 1; }",
    "void f(int i){ char b[16]; if (i >= 0 && i < 16) b[i] = 1; }"],
  ["C-105", "a.c",
    "void f(void){ char* p = malloc(16); if (!p) return; free(p); p[0] = 1; }",
    "void f(void){ char* p = malloc(16); if (!p) return; p[0] = 1; free(p); }"],
  ["C-106", "a.c",
    "void f(void){ char* p = malloc(16); if (!p) return; free(p); free(p); }",
    "void f(void){ char* p = malloc(16); if (!p) return; free(p); p = 0; }"],
  ["C-107", "a.c",
    "void f(void){ char* p = malloc(16); if (!p) return; p[0] = 1; }",
    "void f(void){ char* p = malloc(16); if (!p) return; p[0] = 1; free(p); }"],
  ["C-108", "a.c",
    "char* f(void){ char buf[16]; buf[0] = 0; return buf; }",
    'char* f(void){ return strdup("hi"); }'],
  ["C-109", "a.c",
    "void f(void){ char* p = malloc(16); p[0] = 1; free(p); }",
    "void f(void){ char* p = malloc(16); if (!p) return; p[0] = 1; free(p); }"],
  ["C-110", "a.c",
    "int f(void){ int x; return x; }",
    "int f(void){ int x = 0; return x; }"],
  ["C-111", "a.cpp",
    "void f(){ int* p = new int; free(p); }",
    "void f(){ int* p = new int; delete p; }"],
  ["C-112", "a.c",
    "void f(int n){ char* p = malloc(n * sizeof(int)); if (!p) return; free(p); }",
    "void f(int n){ char* p = calloc(n, sizeof(int)); if (!p) return; free(p); }"],
  ["C-113", "a.c",
    "int f(char* s){ int len = strlen(s); return len; }",
    "size_t f(char* s){ size_t len = strlen(s); return len; }"],
  ["C-114", "a.cpp",
    "struct Widget { int x; }; void f(void* ptr){ Widget* w = reinterpret_cast<Widget*>(ptr); (void)w; }",
    "void f(void* ptr){ char* c = reinterpret_cast<char*>(ptr); (void)c; }"],
  ["CPP-115", "a.cpp",
    'int f(){ std::string s = "hi"; std::string t = std::move(s); return (int)s.size() + (int)t.size(); }',
    'int f(){ std::string s = "hi"; std::string t = std::move(s); s = "bye"; return (int)s.size() + (int)t.size(); }'],
  ["CPP-116", "a.cpp",
    'int f(){ std::string_view sv = std::string("hello"); return (int)sv.size(); }',
    'int f(){ std::string s = "hello"; std::string_view sv = s; return (int)sv.size(); }'],
  ["CPP-117", "a.cpp",
    "class Base { public: virtual void run(); }; class Derived : public Base { public: void run() override; };",
    "class Base { public: virtual void run(); virtual ~Base() = default; }; class Derived : public Base { public: void run() override; };"],
  ["CPP-118", "a.cpp",
    "class Base {}; class Derived : public Base {}; void f(Base* b){ Derived* d = static_cast<Derived*>(b); (void)d; }",
    "class Base {}; class Derived : public Base {}; void f(Derived* d){ Base* b = static_cast<Base*>(d); (void)b; }"],
  ["C-119", "a.c",
    "void f(int n){ char* p = alloca(n); p[0] = 1; }",
    "void f(void){ char* p = alloca(64); p[0] = 1; }"],
  ["C-120", "a.c",
    "void f(void){ char* p = malloc(16); if (!p) return; p = realloc(p, 32); free(p); }",
    "void f(void){ char* p = malloc(16); if (!p) return; char* q = realloc(p, 32); if (q) p = q; free(p); }"],
  ["C-121", "a.c",
    "int main(int argc, char** argv){ execl(argv[1], argv[1], (char*)0); return 0; }",
    'int main(void){ execl("/bin/ls", "ls", (char*)0); return 0; }'],
  ["C-122", "a.c",
    'int main(int argc, char** argv){ char sql[128]; sprintf(sql, "SELECT * FROM t WHERE id=%s", argv[1]); sqlite3_exec(db, sql, 0, 0, 0); return 0; }',
    'void f(void){ sqlite3_prepare_v2(db, "SELECT * FROM t WHERE id=?", -1, &stmt, 0); }'],
  ["C-123", "a.c",
    "void f(char* s){ printf(s); }",
    'void f(char* s){ printf("%s", s); }'],
  ["C-124", "a.c",
    'void f(char* path){ FILE* fp = fopen(path, "r"); if (fp) fclose(fp); }',
    'void f(void){ FILE* fp = fopen("/etc/hosts", "r"); if (fp) fclose(fp); }'],
  ["C-125", "a.c",
    "void f(char* filter){ ldap_search_s(ld, base, 0, filter, 0, 0); }",
    'void f(void){ ldap_search_s(ld, base, 0, "(uid=alice)", 0, 0); }'],
  ["C-126", "a.c",
    "void f(int fd){ char buf[64]; char dst[64]; int n = recv(fd, buf, sizeof(buf), 0); memcpy(dst, buf, n); }",
    "void f(int fd){ char buf[64]; char dst[64]; int n = recv(fd, buf, sizeof(buf), 0); if (n > 0 && n <= 64) memcpy(dst, buf, n); }"],
  ["C-127", "a.c",
    "void f(unsigned char* data, int len, unsigned char* out){ MD5(data, len, out); }",
    "const void* f(void){ return EVP_sha256(); }"],
  ["C-128", "a.c",
    "void f(void){ srand(time(0)); }",
    "int f(void){ unsigned char buf[16]; if (RAND_bytes(buf, sizeof(buf)) != 1) return -1; return buf[0]; }"],
  ["C-129", "a.c",
    'const char* key = "0123456789abcdef";',
    'const char* key = getenv("ENCRYPTION_KEY");'],
  ["C-130", "a.c",
    "void f(void){ RSA_generate_key(1024, 65537, 0, 0); }",
    "void f(void){ RSA_generate_key(2048, 65537, 0, 0); }"],
  ["C-131", "a.c",
    "void f(void){ SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0); }",
    "void f(void){ SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, 0); }"],
  ["C-132", "a.c",
    "void f(unsigned char* key, unsigned char* iv){ EVP_EncryptInit_ex(ctx, cipher, 0, key, iv); }",
    "int f(unsigned char* key, unsigned char* iv){ if (EVP_EncryptInit_ex(ctx, cipher, 0, key, iv) != 1) return -1; return 0; }"],
  ["CPP-133", "a.cpp",
    "int counter; void worker(){ counter++; } int main(){ std::thread t(worker); t.join(); return counter; }",
    "std::atomic<int> counter; void worker(){ counter++; } int main(){ std::thread t(worker); t.join(); return counter.load(); }"],
  ["CPP-134", "a.cpp",
    "std::mutex m; void f(int x){ m.lock(); if (x) return; m.unlock(); }",
    "std::mutex m; void f(int x){ std::lock_guard<std::mutex> guard(m); if (x) return; }"],
  ["CPP-135", "a.cpp",
    "std::mutex m; void f(){ m.lock(); m.lock(); m.unlock(); }",
    "std::mutex m; void f(){ m.lock(); m.unlock(); }"],
  ["CPP-136", "a.cpp",
    "void worker(){} int main(){ std::thread t(worker); return 0; }",
    "void worker(){} int main(){ std::thread t(worker); t.join(); return 0; }"],
  ["CPP-137", "a.cpp",
    "std::mutex a; std::mutex b; void f(){ a.lock(); b.lock(); b.unlock(); a.unlock(); } void g(){ b.lock(); a.lock(); a.unlock(); b.unlock(); }",
    "std::mutex a; std::mutex b; void f(){ a.lock(); b.lock(); b.unlock(); a.unlock(); } void g(){ a.lock(); b.lock(); b.unlock(); a.unlock(); }"],
  ["C-138", "a.c",
    'void f(void){ FILE* fp = fopen("/tmp/myapp.tmp", "w"); if (fp) fclose(fp); }',
    'void f(void){ char tmpl[] = "/tmp/myappXXXXXX"; int fd = mkstemp(tmpl); close(fd); }'],
  ["C-139", "a.c",
    'void f(struct ZipEntry* entry){ char out[256]; sprintf(out, "/tmp/out/%s", entry->filename); FILE* fp = fopen(out, "w"); if (fp) fclose(fp); }',
    'void f(void){ FILE* fp = fopen("/tmp/out/report.txt", "w"); if (fp) fclose(fp); }'],
  ["C-140", "a.c",
    'void f(const char* path){ if (access(path, 0) == 0){ FILE* fp = fopen(path, "r"); if (fp) fclose(fp); } }',
    'void f(void){ FILE* fp = fopen("/etc/hosts", "r"); if (fp) fclose(fp); }'],
  ["C-141", "a.c",
    "int f(void){ return 1 << 40; }",
    "int f(void){ return 1 << 4; }"],
  ["C-142", "a.cpp",
    "class Base { public: virtual ~Base() = default; }; class Derived : public Base { public: void run(); }; void f(Base* b){ Derived* d = dynamic_cast<Derived*>(b); d->run(); }",
    "class Base { public: virtual ~Base() = default; }; class Derived : public Base { public: void run(); }; void f(Base* b){ Derived* d = dynamic_cast<Derived*>(b); if (d) d->run(); }"],
  ["C-143", "a.c",
    "void f(const char* token, const char* key){ jwt_decode(token, key); }",
    "void f(const char* token, const char* key){ jwt_verify(token, key); }"],
  ["C-144", "a.c",
    "void f(unsigned char* password, int len, unsigned char* out){ MD5(password, len, out); }",
    "void f(const char* password, const char* salt, char* out){ bcrypt_hashpw(password, salt, out); }"],
  ["C-145", "a.c",
    "void f(const char* url){ curl_easy_setopt(curl, CURLOPT_URL, url); }",
    'void f(void){ curl_easy_setopt(curl, CURLOPT_URL, "https://example.com"); }'],
  ["JNI-201", "a.cpp",
    'extern "C" void Java_com_x_Native_run(JNIEnv* env, jobject thiz, jstring s){ const char* p = env->GetStringUTFChars(s, nullptr); (void)p; }',
    'extern "C" void Java_com_x_Native_run(JNIEnv* env, jobject thiz, jstring s){ const char* p = env->GetStringUTFChars(s, nullptr); env->ReleaseStringUTFChars(s, p); }'],
  ["JNI-202", "a.cpp",
    'extern "C" void Java_com_x_Native_run(JNIEnv* env, jobject thiz){ jclass cls = env->FindClass("com/x/Native"); (void)cls; }',
    'extern "C" void Java_com_x_Native_run(JNIEnv* env, jobject thiz){ jclass cls = env->FindClass("com/x/Native"); if (env->ExceptionCheck()) return; env->DeleteLocalRef(cls); }'],
  ["JNI-203", "a.cpp",
    'extern "C" void Java_com_x_Native_run(JNIEnv* env, jobject thiz){ jclass cls = env->FindClass("com/x/Native"); jmethodID m = env->GetMethodID(cls, "run", "()V"); (void)m; env->DeleteLocalRef(cls); }',
    'extern "C" void Java_com_x_Native_run(JNIEnv* env, jobject thiz){ jclass cls = env->FindClass("com/x/Native"); if (env->ExceptionCheck()) return; jmethodID m = env->GetMethodID(cls, "run", "()V"); (void)m; env->DeleteLocalRef(cls); }'],
  ["JNI-204", "a.cpp",
    "extern \"C\" void Java_com_x_Native_run(JNIEnv* env, jobject thiz, jbyteArray arr, jint index){ jbyte* data = env->GetByteArrayElements(arr, nullptr); data[index] = 1; env->ReleaseByteArrayElements(arr, data, 0); }",
    "extern \"C\" void Java_com_x_Native_run(JNIEnv* env, jobject thiz, jbyteArray arr, jint index){ jbyte* data = env->GetByteArrayElements(arr, nullptr); jsize len = env->GetArrayLength(arr); if (index >= 0 && index < len) data[index] = 1; env->ReleaseByteArrayElements(arr, data, 0); }"],
  ["JNI-205", "a.cpp",
    'extern "C" void Java_com_x_Native_run(JNIEnv* env, jobject thiz, jstring token){ __android_log_print(3, "TAG", "token=%s", token); }',
    'extern "C" void Java_com_x_Native_run(JNIEnv* env, jobject thiz){ __android_log_print(3, "TAG", "started"); }'],
  ["JNI-206", "a.c",
    "void f(const char* path){ dlopen(path, 1); }",
    'void f(void){ dlopen("libnative.so", 1); }'],
];

let fpCount = 0;
let fnCount = 0;
for (const [rule, file, vuln, safe] of FIXTURES) {
  const hit = has(vuln, rule, file);
  if (!hit) fnCount++;
  check(`${rule} positive fixture flags`, hit,
    `got ${ids(vuln, file).join(",") || "none"}`);
  const clean = lacks(safe, rule, file);
  if (!clean) fpCount++;
  check(`${rule} safe fixture does not flag`, clean,
    `got ${ids(safe, file).join(",") || "none"}`);
}

/* ---- build/hardening fixtures ---- */
const FULL_FLAGS = [
  "cmake_minimum_required(VERSION 3.20)",
  "project(app C CXX)",
  "set(CMAKE_BUILD_TYPE Release)",
  "add_executable(app main.cpp)",
  "target_compile_options(app PRIVATE -O2 -fstack-protector-strong -fPIE -D_FORTIFY_SOURCE=2 -fcf-protection -fstack-clash-protection -Wall)",
  "target_link_options(app PRIVATE -pie -Wl,-z,relro -Wl,-z,now)",
].join("\n");
const cmake = (text) => [{ name: "CMakeLists.txt", text }];
const BUILD_FIXTURES = [
  ["BUILD-301",
    cmake("project(app)\nadd_compile_options(-O2)\n"),
    cmake(FULL_FLAGS)],
  ["BUILD-302",
    cmake("project(app)\nadd_compile_options(-O2)\ntarget_link_options(app PRIVATE -no-pie)\n"),
    cmake(FULL_FLAGS)],
  ["BUILD-303",
    cmake("project(app)\nadd_compile_options(-O2 -fstack-protector-strong -fPIE)\ntarget_link_options(app PRIVATE -Wl,-z,relro)\n"),
    cmake(FULL_FLAGS)],
  ["BUILD-304",
    cmake("project(app)\nadd_compile_options(-D_FORTIFY_SOURCE=2)\n"),
    cmake(FULL_FLAGS)],
  ["BUILD-305",
    cmake("project(app)\nadd_compile_options(-O2 -fno-stack-protector)\n"),
    cmake(FULL_FLAGS)],
  ["BUILD-306",
    cmake("project(app)\nset(CMAKE_BUILD_TYPE Release)\nadd_compile_options(-O2 -g)\n"),
    cmake(FULL_FLAGS)],
  ["BUILD-307",
    cmake("project(app)\nadd_compile_options(-O2 -w)\n"),
    cmake(FULL_FLAGS)],
  ["BUILD-311",
    cmake("project(app)\nadd_compile_options(-O2)\n"),
    cmake(FULL_FLAGS)],
  ["BUILD-309",
    cmake("include(FetchContent)\nFetchContent_Declare(fmt GIT_REPOSITORY https://example.com/fmt.git GIT_TAG main)\n"),
    cmake("include(FetchContent)\nFetchContent_Declare(fmt GIT_REPOSITORY https://example.com/fmt.git GIT_TAG v10.2.1)\n")],
  ["BUILD-310",
    [{ name: "vcpkg-configuration.json",
       text: '{"overlay-ports": ["./local-ports"]}' }],
    [{ name: "vcpkg.json",
       text: '{"dependencies": ["openssl"], "overrides": [{"name": "openssl", "version": "3.2.0"}]}' }]],
];
for (const [rule, vulnFiles, safeFiles] of BUILD_FIXTURES) {
  const hit = buildIds(vulnFiles).includes(rule);
  if (!hit) fnCount++;
  check(`${rule} positive fixture flags`, hit,
    `got ${buildIds(vulnFiles).join(",") || "none"}`);
  const clean = !buildIds(safeFiles).includes(rule);
  if (!clean) fpCount++;
  check(`${rule} safe fixture does not flag`, clean,
    `got ${buildIds(safeFiles).join(",") || "none"}`);
}
// BUILD-308 needs imported intel (shipped dataset stays empty)
{
  const files = [{ name: "vcpkg.json",
    text: '{"dependencies": [{"name": "openssl", "version": "1.1.1"}]}' }];
  const withIntel = buildIds(files, { intelEntries: [{
    name: "openssl", affected: "< 1.1.2", id: "TEST-ADVISORY-1",
    source: "imported test intel", updatedAt: "2026-12-23",
  }] });
  const hit = withIntel.includes("BUILD-308");
  if (!hit) fnCount++;
  check("BUILD-308 positive fixture flags (imported intel)", hit,
    `got ${withIntel.join(",") || "none"}`);
  const noIntel = buildIds(files);
  const clean = !noIntel.includes("BUILD-308");
  if (!clean) fpCount++;
  check("BUILD-308 safe fixture does not flag (no intel, none invented)",
    clean, `got ${noIntel.join(",") || "none"}`);
}
check("every registry rule has a fixture pair",
  FIXTURES.length + BUILD_FIXTURES.length + 1 === CXX_RULES.length,
  `${FIXTURES.length}+${BUILD_FIXTURES.length}+1 vs ${CXX_RULES.length}`);
console.log(`FP/FN fixture matrix: positives detected ` +
  `${CXX_RULES.length - fnCount}/${CXX_RULES.length}, ` +
  `safe fixtures incorrectly flagged ${fpCount}/${CXX_RULES.length}`);

/* ---- parser standards fixtures (syntax genuinely parsed) ---- */
const STANDARDS = [
  ["C99 designated initializer + restrict", "a.c",
    "struct Point { int x; int y; }; int f(int* restrict p){ struct Point pt = { .x = 1, .y = 2 }; return pt.x + *p; }"],
  ["C11 _Generic + _Static_assert", "a.c",
    '_Static_assert(sizeof(int) >= 2, "int size"); int f(int x){ return _Generic(x, int: 1, default: 0); }'],
  ["C17 _Alignas + atomics header shape", "a.c",
    "_Alignas(16) int buffer[4]; int f(void){ return buffer[0]; }"],
  ["C23 typeof + nullptr + constexpr", "a.c",
    "constexpr int limit = 42; int f(void){ int* p = nullptr; typeof(limit) value = limit; return p ? 0 : value; }"],
  ["C++11 lambda/nullptr/range-for/enum class/override", "a.cpp",
    "enum class Color { Red, Green }; struct Base { virtual int run(); virtual ~Base() = default; }; struct Derived : Base { int run() override { return 1; } }; int f(){ int* p = nullptr; auto add = [](int a, int b){ return a + b; }; int values[3] = {1,2,3}; int sum = 0; for (int v : values) sum += v; return p ? 0 : add(sum, 1); }"],
  ["C++14 generic lambda + digit separators", "a.cpp",
    "int f(){ auto identity = [](auto value){ return value; }; int big = 1'000'000; return identity(big); }"],
  ["C++17 structured bindings + if-init + string_view", "a.cpp",
    '#include <map>\n#include <string_view>\nint f(){ std::map<int,int> values; values[1] = 2; if (auto it = values.find(1); it != values.end()) return it->second; std::string_view label = "ok"; return (int)label.size(); }'],
  ["C++20 concepts/requires/spaceship/consteval", "a.cpp",
    "template <typename T> concept Number = requires(T value) { value + value; }; consteval int twice(int x){ return x * 2; } int f(){ auto cmp = 1 <=> 2; return twice(3); }"],
  ["C++23 if consteval shape", "a.cpp",
    "constexpr int f(){ if consteval { return 1; } else { return 2; } } int g(){ return f(); }"],
  ["templates + namespaces + exceptions", "a.cpp",
    "namespace app { template <typename T> class Box { T value; public: explicit Box(T v) : value(v) {} T get() const { return value; } }; } int f(){ try { app::Box<int> box(7); return box.get(); } catch (...) { return -1; } }"],
  ["preprocessor conditionals + macros", "a.c",
    "#define LIMIT 16\n#if LIMIT > 8\nint f(void){ return LIMIT; }\n#else\nint f(void){ return 0; }\n#endif"],
  ["unknown preprocessor branch kept both ways", "a.c",
    "#ifdef FEATURE_X\nint f(void){ return 1; }\n#else\nint g(void){ return 2; }\n#endif"],
];
for (const [label, file, code] of STANDARDS) {
  const unit = parseCxx(code, file);
  check(`parse ${label}`, unit.functions.length >= 1,
    `functions=${unit.functions.length} diag=${JSON.stringify(unit.diagnostics)}`);
}
{
  const unit = parseCxx(STANDARDS[11][2], "a.c");
  check("unknown conditional counted as both-branch",
    unit.conditionalBranchesKept >= 1,
    `kept=${unit.conditionalBranchesKept}`);
  const inc = parseCxx('#include <stdio.h>\n#include "local.h"\nint f(void){ return 0; }', "a.c");
  check("include tracking system vs local",
    inc.includes.length === 2 && inc.includes[0].system === true &&
    inc.includes[1].system === false,
    JSON.stringify(inc.includes));
}

/* ---- integration through analyzeSource / registry / research ---- */
{
  const cResult = analyzeSource(
    "#include <string.h>\nvoid f(char *s){ char buf[16]; strcpy(buf, s); gets(buf);}",
    "c", "input.c");
  check("analyzeSource C routes to Phase 48 AST",
    cResult.findings.some((f) => f.ruleId === "SRC-070") &&
    cResult.findings.every((f) => f.language === "c") &&
    cResult.details.cxxRules === String(CXX_RULES.length),
    JSON.stringify(cResult.details));
  const cppClean = analyzeSource(
    '#include <cstdio>\nint main(){ char b[8]; snprintf(b, sizeof(b), "hi");}',
    "cpp", "input.cpp");
  check("analyzeSource C++ clean fixture has 0 findings",
    cppClean.findings.length === 0,
    cppClean.findings.map((f) => f.ruleId).join(","));
  const registry = ANALYZER_REGISTRY.filter((r) =>
    r.languageId === "c" || r.languageId === "cpp");
  check("registry C/C++ rule counts synced",
    registry.length === 2 &&
    registry.every((r) => r.ruleCount === CXX_RULES.length &&
      /Phase 48/.test(r.method)),
    JSON.stringify(registry));
  const catalog = builtinRuleCatalog();
  const cxxFamily = catalog.find((f) => f.family === "CXX");
  check("research catalog CXX family synced",
    !!cxxFamily && cxxFamily.count === CXX_RULES.length,
    JSON.stringify(cxxFamily));
  const srcFamily = catalog.find((f) => f.family === "SRC");
  check("research SRC note says all 16 AST (Bash Phase 55)",
    !!srcFamily && /all 16 languages AST-based/.test(srcFamily.note),
    srcFamily?.note);
}

/* ---- project scan + dependency audit ---- */
{
  const secure = analyzeCxxProject([
    { name: "main.cpp", text: [
      "#include <memory>", "#include <mutex>", "#include <thread>",
      "#include <cstdio>",
      "std::mutex m; int counter;",
      "void worker(){ std::lock_guard<std::mutex> guard(m); counter++; }",
      "int main(){ auto p = std::make_unique<int>(42);",
      '  char buf[32]; snprintf(buf, sizeof(buf), "value=%d", *p);',
      "  std::thread t(worker); t.join(); return counter; }",
    ].join("\n") },
    { name: "CMakeLists.txt", text: FULL_FLAGS },
  ]);
  check("secure C++ project has 0 findings",
    secure.findings.length === 0,
    secure.findings.map((f) => `${f.ruleId}@${f.reference.value}:${f.reference.line}`).join(","));
  const vuln = analyzeCxxProject([
    { name: "main.c", text:
      "#include <string.h>\n#include <stdlib.h>\n" +
      "int main(int argc, char** argv){ char buf[16]; strcpy(buf, argv[1]);" +
      " system(argv[1]); char* p = malloc(16); if (!p) return 1; p[0] = 1;" +
      " return 0; }" },
    { name: "CMakeLists.txt",
      text: "project(app)\nadd_compile_options(-O2 -fno-stack-protector)\n" },
  ]);
  const vulnIds = vuln.findings.map((f) => f.ruleId);
  check("vulnerable C project flags buffer+command+leak+hardening",
    vulnIds.includes("SRC-070") && vulnIds.includes("SRC-071") &&
    vulnIds.includes("C-107") && vulnIds.includes("BUILD-305"),
    vulnIds.join(","));
  check("project details carry build/hardening inventory",
    /stack-protector/.test(vuln.details.hardening ?? "") &&
    vuln.details.cxxRules === String(CXX_RULES.length),
    JSON.stringify(vuln.details));
  const viaProject = await analyzeProject([
    { name: "src/main.cpp",
      text: "int main(int argc, char** argv){ std::system(argv[1]); return 0; }" },
    { name: "CMakeLists.txt", text: FULL_FLAGS },
  ], { mode: "deep" });
  check("analyzeProject collects C++ + CMake",
    viaProject.findings.some((f) => f.ruleId === "SRC-075") &&
    viaProject.details.cxxFiles === "1",
    JSON.stringify(viaProject.details));
  const dep = analyzeDependencies([
    { name: "vcpkg.json",
      text: '{"dependencies": [{"name": "openssl", "version": "3.2.0"}]}' },
    { name: "conanfile.txt", text: "[requires]\nfmt/10.2.1\n" },
  ]);
  check("dependency audit inventories vcpkg + Conan",
    dep.details.dependencies === "2",
    JSON.stringify(dep.details));
  const parsed = parseCxxDependencies([
    { name: "meson.build",
      text: "project('app', 'cpp')\nopenssl = dependency('openssl', version: '>=3.0')\n" },
    { name: "compile_commands.json",
      text: JSON.stringify([{ command: "c++ -O2 -fstack-protector-strong -c main.cpp" }]) },
    { name: "Android.mk",
      text: "LOCAL_MODULE := native\nLOCAL_STATIC_LIBRARIES := ssl crypto\n" },
    { name: "Application.mk", text: "APP_ABI := arm64-v8a armeabi-v7a\n" },
  ]);
  check("Meson/compile_commands/Android.mk parsing + ABI filter",
    parsed.dependencies.some((d) => d.name === "openssl") &&
    parsed.flags.includes("-fstack-protector-strong") &&
    parsed.abiFilters.some((a) => a.includes("arm64-v8a")),
    JSON.stringify(parsed));
  check("isCxxBuildFile covers build systems",
    ["CMakeLists.txt", "Makefile", "meson.build", "vcpkg.json",
     "conanfile.py", "compile_commands.json", "Android.mk"]
      .every((n) => isCxxBuildFile(n)));
}

/* ---- reports, malformed, custom rules, suppression ---- */
{
  const result = analyzeCxx(
    'const char* password = "supersecret123";\nvoid f(char* s){ printf(s); }',
    "a.c");
  const json = JSON.parse(cxxReportJson(result));
  check("JSON report structure + secret redacted",
    json.findings.length >= 2 &&
    !cxxReportJson(result).includes("supersecret123"));
  const sarif = JSON.parse(cxxReportSarif(result));
  check("SARIF 2.1.0 structure",
    sarif.version === "2.1.0" &&
    sarif.runs[0].tool.driver.name.includes("C/C++") &&
    sarif.runs[0].results.length === result.findings.length &&
    sarif.runs[0].results.every((r) =>
      r.locations[0].physicalLocation.region.startLine >= 1));
  check("CSV report rows", cxxReportCsv(result).split("\n").length ===
    result.findings.length + 1);
  check("HTML report escaped + redacted",
    cxxReportHtml(result).includes("<table") &&
    !cxxReportHtml(result).includes("supersecret123"));
  const pdf = cxxReportPdf(result);
  check("PDF report magic bytes",
    new TextDecoder().decode(pdf.slice(0, 5)) === "%PDF-" &&
    pdf.length > 500);
  const malformed = analyzeSource(
    "void f( { char buf[16]; strcpy(buf, x); ", "c", "broken.c");
  check("malformed C does not crash (labelled fallback or AST)",
    Array.isArray(malformed.findings));
  const custom = analyzeCxx("void f(){ dangerous_api(1); }", "a.cpp", {
    customRules: [{ id: "CUSTOM-1", sinkMethod: "dangerous_api",
      severity: "HIGH" }],
  });
  check("declarative custom rule matches AST call",
    custom.findings.some((f) => f.ruleId === "CUSTOM-1"));
  const suppressed = analyzeCxx("void f(char* s){ printf(s); }", "a.c", {
    suppressions: [{ key: "C-123:a.c:1",
      justification: "format is a fixed internal string" }],
  });
  check("suppression with justification applies",
    !suppressed.findings.some((f) => f.ruleId === "C-123"));
  const disabled = analyzeCxx("void f(char* s){ printf(s); }", "a.c", {
    disabledRules: ["C-123"],
  });
  check("disabled rule does not flag",
    !disabled.findings.some((f) => f.ruleId === "C-123"));
  const finding = result.findings[0];
  check("finding schema BN+EN + CWE + location",
    !!finding.ruleId && !!finding.cwe &&
    finding.reference.line >= 1 && finding.reference.column >= 1 &&
    finding.explanation.bn.length > 0 &&
    finding.explanation.en.length > 0 &&
    finding.remediation.bn.length > 0 &&
    finding.remediation.en.length > 0,
    JSON.stringify(finding));
}

/* ---- benchmark (measured) ---- */
{
  const files = Array.from({ length: 50 }, (_, i) => ({
    name: `file${i}.cpp`,
    text: "#include <string>\n" + Array.from({ length: 40 }, (_, j) =>
      `int fn${i}_${j}(int x){ int y = x + ${j}; if (y > 10) return y; return y * 2; }`)
      .join("\n"),
  }));
  const bench = benchmarkCxx(files);
  check("benchmark 50 files completes", bench.files === 50 &&
    bench.loc >= 2000 && bench.analysisMs >= 0);
  console.log(`BENCH 50 files/${bench.loc} LOC: parse ${bench.parseMs} ms, ` +
    `analysis ${bench.analysisMs} ms, ${bench.findings} findings`);
  const large = benchmarkCxx([{
    name: "large.cpp",
    text: Array.from({ length: 1000 }, (_, i) =>
      `int fn${i}(int x){\n  int y = x + ${i};\n  return y;\n}`).join("\n"),
  }]);
  check("large file benchmark completes (>=3000 LOC)",
    large.loc >= 3000 && large.analysisMs >= 0);
  console.log(`BENCH large file/${large.loc} LOC: parse ${large.parseMs} ms, ` +
    `analysis ${large.analysisMs} ms, ${large.findings} findings`);
}
const cwes = new Set(CXX_RULES.map((r) => r.cwe));
console.log(`RULES ${CXX_RULES.length}, distinct CWE ${cwes.size}`);

console.log(`\nPhase 48 C/C++ analyzer: ${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log("FAILURES:");
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
