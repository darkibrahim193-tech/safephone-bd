/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 42 — Java AST analyzer tests: every rule has a positive
// fixture and a safe (negative) fixture, plus parser compatibility
// (Java 8/11/17/21 syntax), multi-file, Spring, dependencies,
// malformed/large input, reports and benchmark.
import {
  analyzeJava, analyzeJavaProject, parseJava, JAVA_RULES,
  javaReportSarif, javaReportCsv, javaReportHtml, benchmarkJava,
} from "./dist/java.js";
import { analyzeSource, analyzeProject, ANALYZER_REGISTRY } from "./dist/source.js";

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log(`OK   ${name}`); }
  else { failed++; console.log(`FAIL ${name}`); }
}
const ids = (r) => r.findings.map((f) => f.findingId);
const wrap = (body, cls = "C") =>
  `public class ${cls} { void m() throws Exception { ${body} } }`;
const ctrl = (body) =>
  `@RestController public class C { void m(@RequestParam String input) throws Exception { ${body} } }`;

/* [ruleId, vulnerableCode, safeCode] — safe must NOT emit ruleId */
const FIXTURES = [
  ["SRC-050", ctrl(`stmt.executeQuery("SELECT * FROM u WHERE id=" + input);`),
    wrap(`PreparedStatement ps = c.prepareStatement("SELECT * FROM u WHERE id=?"); ps.setString(1, input);`)],
  ["SRC-058", wrap(`String q = "SELECT * FROM u WHERE id=" + id;`),
    wrap(`String q = "SELECT * FROM u WHERE id=?";`)],
  ["SRC-051", ctrl(`Runtime.getRuntime().exec("ls " + input);`),
    wrap(`new ProcessBuilder("ls", "-la").start();`)],
  ["SRC-052", wrap(`ObjectInputStream ois = new ObjectInputStream(in); Object o = ois.readObject();`),
    wrap(`ObjectMapper mapper = new ObjectMapper(); User u = mapper.readValue(json, User.class);`)],
  ["SRC-053", wrap(`DocumentBuilderFactory f = DocumentBuilderFactory.newInstance(); DocumentBuilder b = f.newDocumentBuilder();`),
    wrap(`DocumentBuilderFactory f = DocumentBuilderFactory.newInstance(); f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);`)],
  ["SRC-054", wrap(`Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");`),
    wrap(`Cipher c = Cipher.getInstance("AES/GCM/NoPadding");`)],
  ["SRC-055", `public class C { TrustManager[] t = new TrustManager[]{ new X509TrustManager() {
      public void checkClientTrusted(X509Certificate[] c, String a) {}
      public void checkServerTrusted(X509Certificate[] c, String a) {}
      public X509Certificate[] getAcceptedIssuers() { return null; } } }; }`,
    wrap(`SSLContext ctx = SSLContext.getInstance("TLSv1.3"); ctx.init(null, null, null);`)],
  ["SRC-056", ctrl(`byte[] data = Files.readAllBytes(Paths.get(input));`),
    ctrl(`Path p = base.resolve(input).normalize(); if (!p.startsWith(base)) throw new SecurityException(); byte[] d = Files.readAllBytes(p);`)],
  ["SRC-057", ctrl(`response.getWriter().print(input);`),
    ctrl(`response.getWriter().print(Encode.forHtml(input)); response.getWriter().print(encodeForHTML(input));`)],
  ["SRC-001", `public class C { String password = "supersecret123"; }`,
    `public class C { String password = System.getenv("DB_PASSWORD"); }`],
  ["SRC-002", `public class C { String k = "-----BEGIN PRIVATE KEY----- abc"; }`,
    `public class C { String k = System.getenv("KEY"); }`],
  ["SRC-013", wrap(`MessageDigest md = MessageDigest.getInstance("MD5");`),
    wrap(`MessageDigest md = MessageDigest.getInstance("SHA-256");`)],
  ["JAVA-101", ctrl(`ctx.search(base, "(uid=" + input + ")", controls); DirContext ctx2 = null;`),
    wrap(`ctx.search(base, "(uid=admin)", controls);`)],
  ["JAVA-102", ctrl(`XPath xpath = factory.newXPath(); xpath.compile("//user[name='" + input + "']");`),
    wrap(`XPath xpath = factory.newXPath(); xpath.compile("//user[@id=$id]");`)],
  ["JAVA-103", ctrl(`ExpressionParser parser = new SpelExpressionParser(); parser.parseExpression(input);`),
    wrap(`ExpressionParser parser = new SpelExpressionParser(); parser.parseExpression("1+1");`)],
  ["JAVA-104", ctrl(`TemplateEngine engine = null; engine.process(input, context);`),
    wrap(`TemplateEngine engine = null; engine.process("home", context);`)],
  ["JAVA-105", ctrl(`File f = new File("/tmp/" + input);`),
    wrap(`Path p = Files.createTempFile("app-", ".tmp");`)],
  ["JAVA-106", wrap(`boolean ok = password.equals(inputPassword);`),
    wrap(`boolean ok = encoder.matches(rawPassword, storedHash);`)],
  ["JAVA-107", wrap(`cookie.setSecure(false); session.setMaxInactiveInterval(-1);`),
    wrap(`cookie.setSecure(true); cookie.setHttpOnly(true); session.setMaxInactiveInterval(1800);`)],
  ["JAVA-108", ctrl(`user.setPassword(input); repo.save(user);`),
    ctrl(`user.setPassword(encoder.encode(input)); repo.save(user);`)],
  ["JAVA-109", wrap(`byte[] h = MessageDigest.getInstance("SHA-256").digest(password.getBytes());`),
    wrap(`String h = new BCryptPasswordEncoder().encode(password);`)],
  ["JAVA-110", wrap(`SecretKeySpec key = new SecretKeySpec("0123456789abcdef".getBytes(), "AES");`),
    wrap(`KeyGenerator gen = KeyGenerator.getInstance("AES"); SecretKey key = gen.generateKey();`)],
  ["JAVA-111", wrap(`String token = String.valueOf(new Random().nextInt(999999));`),
    wrap(`SecureRandom random = new SecureRandom(); String token = String.valueOf(random.nextInt(999999));`)],
  ["JAVA-112", wrap(`SSLContext ctx = SSLContext.getInstance("TLSv1");`),
    wrap(`SSLContext ctx = SSLContext.getInstance("TLSv1.3");`)],
  ["JAVA-113", ctrl(`Class<?> c = Class.forName(input);`),
    wrap(`Class<?> c = Class.forName("com.example.Plugin");`)],
  ["JAVA-114", ctrl(`URLClassLoader loader = new URLClassLoader(new URL[]{ new URL(input) });`),
    wrap(`URLClassLoader loader = new URLClassLoader(new URL[]{ new URL("https://repo.example.com/lib.jar") });`)],
  ["JAVA-115", ctrl(`InitialContext ctx = new InitialContext(); Object o = ctx.lookup(input);`),
    wrap(`InitialContext ctx = new InitialContext(); Object o = ctx.lookup("java:comp/env/jdbc/db");`)],
  ["JAVA-116", `public class C implements Serializable { String password; String name; }`,
    `public class C implements Serializable { transient String password; String name; }`],
  ["JAVA-117", ctrl(`response.sendRedirect(input);`),
    wrap(`response.sendRedirect("/home");`)],
  ["JAVA-118", ctrl(`URL url = new URL(input); url.openConnection();`),
    wrap(`URL url = new URL("https://api.example.com/data"); url.openConnection();`)],
  ["JAVA-119", wrap(`try { work(); } catch (Exception e) { e.printStackTrace(response.getWriter()); }`),
    wrap(`try { work(); } catch (Exception e) { log.error("failed", e); }`)],
  ["JAVA-120", wrap(`log.info("login password=" + password);`),
    wrap(`log.info("login attempt for user {}", userId);`)],
  ["JAVA-121", wrap(`RestTemplate rest = new RestTemplate(); rest.getForObject("http://api.example.com/users", String.class);`),
    wrap(`RestTemplate rest = new RestTemplate(); rest.getForObject("https://api.example.com/users", String.class);`)],
  ["JAVA-122", wrap(`field.setAccessible(true);`),
    wrap(`field.setAccessible(false);`)],
  ["JAVA-124", wrap(`ZipInputStream zis = new ZipInputStream(in); ZipEntry entry = zis.getNextEntry();
      File out = new File(dir, entry.getName()); Files.copy(zis, out.toPath());`),
    wrap(`ZipInputStream zis = new ZipInputStream(in); ZipEntry entry = zis.getNextEntry();
      Path out = dir.resolve(entry.getName()).normalize();
      if (!out.startsWith(dir)) throw new SecurityException(); Files.copy(zis, out);`)],
  ["JAVA-125", ctrl(`Yaml yaml = new Yaml(); Object o = yaml.load(input);`),
    ctrl(`Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions())); Object o = yaml.load(input);`)],
  ["JAVA-126", wrap(`Claims claims = Jwts.parser().parseClaimsJwt(token).getBody();`),
    wrap(`Claims claims = Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();`)],
  ["JAVA-201", `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests(a -> a.requestMatchers("/admin/**").permitAll().anyRequest().authenticated());
      return http.build(); } }`,
    `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests(a -> a.requestMatchers("/public/**").permitAll().anyRequest().authenticated());
      return http.build(); } }`],
  ["JAVA-202", `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.csrf(c -> c.disable()).formLogin(f -> {}); return http.build(); } }`,
    `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.csrf(c -> {}).formLogin(f -> {}); return http.build(); } }`],
  ["JAVA-203", wrap(`CorsConfiguration config = new CorsConfiguration();
      config.setAllowedOrigins(List.of("*")); config.setAllowCredentials(true);`),
    wrap(`CorsConfiguration config = new CorsConfiguration();
      config.setAllowedOrigins(List.of("https://app.example.com")); config.setAllowCredentials(true);`)],
  ["JAVA-204", `@Configuration public class S { PasswordEncoder e() { return NoOpPasswordEncoder.getInstance(); } }`,
    `@Configuration public class S { PasswordEncoder e() { return new BCryptPasswordEncoder(); } }`],
  ["JAVA-206", `@RestController public class C {
      @DeleteMapping("/admin/users/{id}") void delete(@PathVariable String id) {} }`,
    `@RestController public class C {
      @PreAuthorize("hasRole('ADMIN')") @DeleteMapping("/admin/users/{id}") void delete(@PathVariable String id) {} }`],
  ["JAVA-207", `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests(a -> a.anyRequest().permitAll()); return http.build(); } }`,
    `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); return http.build(); } }`],
  ["JAVA-208", `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.headers(h -> h.frameOptions(f -> f.disable())); return http.build(); } }`,
    `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.headers(h -> h.frameOptions(f -> f.sameOrigin())); return http.build(); } }`],
  ["JAVA-209", `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.rememberMe(r -> r.key("hardcoded-remember-key")); return http.build(); } }`,
    `@Configuration public class S { SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.rememberMe(r -> r.key(System.getenv("REMEMBER_KEY"))); return http.build(); } }`],
];

const fixtureIds = new Set(FIXTURES.map((f) => f[0]));
for (const [id, vuln, safe] of FIXTURES) {
  check(`rule ${id} positive`, ids(analyzeJava(vuln, "C.java")).includes(id));
  check(`rule ${id} safe-code no FP`, !ids(analyzeJava(safe, "C.java")).includes(id));
}

/* Dependency + config rules (JAVA-205, 301-305) via project scan */
const depProject = (files, options) => analyzeJavaProject(files, options);
check("rule JAVA-205 positive (actuator *)", ids(depProject([
  { name: "application.properties", text: "management.endpoints.web.exposure.include=*\n" },
])).includes("JAVA-205"));
check("rule JAVA-205 safe (health only)", !ids(depProject([
  { name: "application.properties", text: "management.endpoints.web.exposure.include=health,info\n" },
])).includes("JAVA-205"));
check("config secret flagged, env placeholder safe",
  ids(depProject([{ name: "application.properties", text: "spring.datasource.password=hunter2secret\n" }])).includes("SRC-001") &&
  !ids(depProject([{ name: "application.properties", text: "spring.datasource.password=${DB_PASSWORD}\n" }])).includes("SRC-001"));

const pom = (deps, extra = "") => `<project><modelVersion>4.0.0</modelVersion>
<groupId>com.example</groupId><artifactId>app</artifactId><version>1.0</version>
${extra}<dependencies>${deps}</dependencies></project>`;
const dep = (g, a, v, scope = "") =>
  `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId>` +
  (v ? `<version>${v}</version>` : "") +
  (scope ? `<scope>${scope}</scope>` : "") + `</dependency>`;

check("rule JAVA-301 positive (dynamic +)", ids(depProject([
  { name: "pom.xml", text: pom(dep("org.example", "lib", "1.+")) },
])).includes("JAVA-301"));
check("rule JAVA-301 safe (pinned)", !ids(depProject([
  { name: "pom.xml", text: pom(dep("org.example", "lib", "1.2.3")) },
])).includes("JAVA-301"));
check("pom property version resolved", !ids(depProject([
  { name: "pom.xml", text: pom(dep("org.example", "lib", "${lib.version}"),
    "<properties><lib.version>2.0.0</lib.version></properties>") },
])).includes("JAVA-304"));
check("rule JAVA-302 positive (http repo)", ids(depProject([
  { name: "build.gradle", text: `repositories { maven { url "http://repo.example.com/maven" } }
    dependencies { implementation "org.example:lib:1.0" }` },
])).includes("JAVA-302"));
check("rule JAVA-302 safe (https repo)", !ids(depProject([
  { name: "build.gradle.kts", text: `repositories { maven { url = uri("https://repo.example.com/maven") } }
    dependencies { implementation("org.example:lib:1.0") }` },
])).includes("JAVA-302"));
check("rule JAVA-304 positive (no version, no BOM)", ids(depProject([
  { name: "pom.xml", text: pom(dep("org.example", "lib", "")) },
])).includes("JAVA-304"));
check("rule JAVA-304 safe (parent BOM)", !ids(depProject([
  { name: "pom.xml", text: pom(dep("org.example", "lib", ""),
    "<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.2.0</version></parent>") },
])).includes("JAVA-304"));
check("rule JAVA-305 positive (system scope)", ids(depProject([
  { name: "pom.xml", text: pom(dep("org.example", "lib", "1.0", "system")) },
])).includes("JAVA-305"));
check("rule JAVA-305 safe (compile scope)", !ids(depProject([
  { name: "pom.xml", text: pom(dep("org.example", "lib", "1.0")) },
])).includes("JAVA-305"));
check("rule JAVA-303 imported intel match only", (() => {
  const files = [{ name: "pom.xml", text: pom(dep("org.example", "lib", "1.0")) }];
  const noIntel = ids(depProject(files)).includes("JAVA-303");
  const withIntel = depProject(files, {
    intelEntries: [{ name: "org.example:lib", affected: "<1.1", id: "CVE-TEST-0001",
      severity: "CRITICAL", source: "test-fixture", updatedAt: "2026-12-23" }],
  });
  return !noIntel && ids(withIntel).includes("JAVA-303") &&
    withIntel.findings.find((f) => f.findingId === "JAVA-303")
      .evidence.includes("CVE-TEST-0001");
})());
check("gradle version catalog resolved", (() => {
  const r = depProject([
    { name: "libs.versions.toml", text: `[versions]\nlib = "3.1.0"\n[libraries]\nlib = { module = "org.example:lib", version.ref = "lib" }\n` },
    { name: "build.gradle.kts", text: `dependencies { implementation(libs.lib) }` },
  ]);
  return r.details.dependencies === "1" && !ids(r).includes("JAVA-304");
})());
for (const id of ["JAVA-205", "JAVA-301", "JAVA-302", "JAVA-303", "JAVA-304", "JAVA-305"]) {
  fixtureIds.add(id);
}
check("every JAVA rule has pos+neg fixture",
  JAVA_RULES.every((r) => fixtureIds.has(r.id)));
check("rule registry metadata complete", JAVA_RULES.every((r) =>
  r.cwe.startsWith("CWE-") && r.owasp && r.remediation.bn && r.remediation.en &&
  r.falsePositives && r.evidenceRequirement && r.version));
check("registry java ruleCount synced",
  ANALYZER_REGISTRY.find((a) => a.languageId === "java").ruleCount === JAVA_RULES.length);

/* Spring CSRF context: stateless = informational, not vulnerable */
{
  const stateless = analyzeJava(`@Configuration public class S {
    SecurityFilterChain f(HttpSecurity http) throws Exception {
      http.csrf(c -> c.disable())
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .oauth2ResourceServer(o -> o.jwt(j -> {}));
      return http.build(); } }`, "S.java");
  const f = stateless.findings.find((x) => x.findingId === "JAVA-202");
  check("CSRF stateless API = INFO manual-review, not vulnerable",
    !!f && f.severity === "INFO" && f.verification === "POTENTIAL");
}

/* Parser compatibility fixtures */
const parserCases = [
  ["Java 8 lambda/stream/generics", `import java.util.*;
    public class C { List<String> m(List<String> in) {
      return in.stream().filter(s -> s.length() > 1).map(String::trim).toList(); } }`],
  ["Java 11 var + nested class", `public class C { static class Inner { int x; }
    void m() { var list = new java.util.ArrayList<String>(); var n = 42; } }`],
  ["Java 17 record/sealed/text block/pattern", `
    public sealed interface Shape permits Circle {}
    record Circle(double r) implements Shape {}
    public class C { String m(Object o) {
      String json = """
        {"a": 1}
        """;
      if (o instanceof String s) return s + json;
      return switch (o) { case Circle c -> "circle"; default -> "other"; };
    } }`],
  ["Java 21 switch pattern + record pattern", `
    record Point(int x, int y) {}
    public class C { String m(Object o) {
      return switch (o) {
        case Point(int x, int y) -> x + "," + y;
        case String s -> s;
        case null -> "null";
        default -> "other";
      }; } }`],
  ["annotations/generics/interface", `
    @Service public class C implements Repo<String, Long> {
      @Override public Map<String, List<Long>> find(@RequestParam String q) { return null; } }`],
];
for (const [name, code] of parserCases) {
  const unit = parseJava(code, "C.java");
  check(`parser: ${name}`, unit.types.length >= 1 &&
    !unit.diagnostics.some((d) => d.message.includes("parser recovery")));
}

/* Malformed + fragment + large */
check("malformed code does not crash", (() => {
  const r = analyzeJava("public class { void m( { String x = ;;; }}}", "Bad.java");
  return Array.isArray(r.findings);
})());
check("pasted fragment analyzed", ids(analyzeSource(
  `String q = "SELECT * FROM u WHERE id=" + id;\nstmt.executeQuery(q);\nObjectInputStream ois = new ObjectInputStream(in);`,
  "java", "pasted-code", "deep")).includes("SRC-052"));
check("clean PreparedStatement via analyzeSource",
  analyzeSource(`PreparedStatement ps = c.prepareStatement("SELECT * FROM u WHERE id=?"); ps.setInt(1, id);`,
    "java", "pasted-code", "deep").findings.length === 0);
{
  const big = "public class Big {\n" +
    Array.from({ length: 3000 }, (_, i) =>
      `  int method${i}(int x) { return x + ${i}; }`).join("\n") + "\n}";
  const bench = benchmarkJava([{ name: "Big.java", text: big }]);
  console.log(`benchmark large-file: ${bench.loc} LOC in ${bench.ms} ms, findings=${bench.findings}`);
  check("large file (3000 methods) analyzed", bench.loc > 3000 && bench.ms < 10000);
}

/* Multi-file: inter-file taint summary + shared secret */
{
  const r = analyzeJavaProject([
    { name: "Helper.java", text: `public class Helper {
        static String pass(String s) { return s; } }` },
    { name: "Web.java", text: `@RestController public class Web {
        void m(@RequestParam String input) throws Exception {
          stmt.executeQuery("SELECT * FROM u WHERE id=" + Helper.pass(input)); } }` },
  ]);
  check("multi-file taint through helper summary", ids(r).includes("SRC-050"));
  const shared = analyzeJavaProject([
    { name: "A.java", text: `public class A { String password = "sharedsecret99"; }` },
    { name: "B.java", text: `public class B { String password = "sharedsecret99"; }` },
  ]);
  check("cross-file shared secret", ids(shared).includes("SRC-XFILE"));
}

/* Options: disable / custom declarative rule / cancellation */
check("disabledRules respected", !ids(analyzeJava(
  ctrl(`stmt.executeQuery("SELECT * FROM u WHERE id=" + input);`), "C.java",
  { disabledRules: ["SRC-050"] })).includes("SRC-050"));
check("custom declarative rule (no code execution)", ids(analyzeJava(
  wrap(`dangerousCall(x);`), "C.java",
  { customRules: [{ id: "CUSTOM-1", sinkMethod: "dangerousCall", severity: "HIGH" }] },
)).includes("CUSTOM-1"));
check("cancellation stops analysis", analyzeJava(
  ctrl(`stmt.executeQuery("SELECT * FROM u WHERE id=" + input);`), "C.java",
  { shouldCancel: () => true }).findings.length === 0);

/* Evidence: line/column + redaction + classification */
{
  const r = analyzeJava(`public class C {\n  String password = "supersecret123";\n}`, "C.java");
  const f = r.findings.find((x) => x.findingId === "SRC-001");
  check("finding has line/column/CWE, secret redacted",
    !!f && f.reference.line === 2 && f.reference.column >= 1 &&
    f.cwe === "CWE-798" && !f.evidence.includes("supersecret123") &&
    f.verification === "CONFIRMED");
}

/* Reports */
{
  const r = analyzeJava(ctrl(
    `stmt.executeQuery("SELECT * FROM u WHERE id=" + input);`), "C.java");
  const sarif = JSON.parse(javaReportSarif(r));
  check("SARIF 2.1.0 structure (structural validation; official validator offline-unavailable)",
    sarif.version === "2.1.0" && sarif.runs[0].tool.driver.rules.length >= 1 &&
    sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine >= 1);
  check("CSV report", javaReportCsv(r).startsWith("ruleId,severity") &&
    javaReportCsv(r).includes("SRC-050"));
  check("HTML report escapes evidence", javaReportHtml(r).includes("<table") &&
    !javaReportHtml(r).includes("<script>alert"));
}

/* Project integration through analyzeProject (CLI/UI path) */
{
  const r = await analyzeProject([
    { name: "Web.java", text: ctrl(`Runtime.getRuntime().exec("ls " + input);`) },
    { name: "pom.xml", text: pom(dep("org.example", "lib", "1.+")) },
    { name: "application.properties", text: "management.endpoints.web.exposure.include=*\n" },
    { name: "app.py", text: "import os\nos.system('ls ' + name)" },
  ], { mode: "deep" });
  const got = ids(r);
  check("analyzeProject: Java+deps+config+other language together",
    got.includes("SRC-051") && got.includes("JAVA-301") &&
    got.includes("JAVA-205") && got.includes("SRC-031"));
}

/* Benchmark (measured, printed for report) */
{
  const files = Array.from({ length: 50 }, (_, i) => ({
    name: `Service${i}.java`,
    text: `package com.example;\n@RestController public class Service${i} {\n` +
      Array.from({ length: 40 }, (_, j) =>
        `  @GetMapping("/x${j}") String m${j}(@RequestParam String q) { return q.trim(); }`)
        .join("\n") + "\n}",
  }));
  const bench = benchmarkJava(files);
  console.log(`benchmark project: ${bench.files} files, ${bench.loc} LOC, ${bench.ms} ms, findings=${bench.findings}`);
  check("benchmark 50-file project completes", bench.files === 50 && bench.ms < 10000);
}

console.log(`\nPhase 42 Java tests: ${passed} passed, ${failed} failed (${JAVA_RULES.length} Java rules)`);
process.exit(failed ? 1 : 0);
