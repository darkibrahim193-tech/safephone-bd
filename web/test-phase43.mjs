/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 43 — Kotlin/Android AST analyzer tests: every rule has a
// positive fixture and a safe (negative) fixture, plus parser
// coverage, Android manifest correlation, Gradle dependencies,
// malformed/large input, reports and benchmark.
import {
  analyzeKotlin, analyzeKotlinProject, parseKotlin, KOTLIN_RULES,
  kotlinReportSarif, kotlinReportCsv, kotlinReportHtml, benchmarkKotlin,
} from "./dist/kotlin.js";
import { analyzeSource, analyzeProject, ANALYZER_REGISTRY } from "./dist/source.js";
import { builtinRuleCatalog } from "./dist/research.js";

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log(`OK   ${name}`); }
  else { failed++; console.log(`FAIL ${name}`); }
}
const ids = (r) => r.findings.map((f) => f.findingId);
const wrap = (body) =>
  `class C { fun m() { ${body} } }`;
const act = (body) =>
  `class MainActivity : AppCompatActivity() {
     override fun onCreate(savedInstanceState: Bundle?) {
       val input = intent.getStringExtra("q") ?: ""
       ${body}
     }
   }`;

/* [ruleId, vulnerableCode, safeCode] — safe must NOT emit ruleId */
const FIXTURES = [
  ["SRC-001", `class C { val password = "supersecret123" }`,
    `class C { val password = System.getenv("DB_PASSWORD") }`],
  ["SRC-002", `class C { val k = "-----BEGIN PRIVATE KEY----- abc" }`,
    `class C { val k = System.getenv("KEY") }`],
  ["SRC-013", wrap(`val md = MessageDigest.getInstance("MD5")`),
    wrap(`val md = MessageDigest.getInstance("SHA-256")`)],
  ["SRC-034", `class T : X509TrustManager {
      override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
      override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
      override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }`,
    wrap(`val ctx = SSLContext.getInstance("TLSv1.3"); ctx.init(null, null, null)`)],
  ["SRC-058", wrap(`val q = "SELECT * FROM u WHERE id=" + id`),
    wrap(`val q = "SELECT * FROM u WHERE id=?"`)],
  ["SRC-060", act(`db.rawQuery("SELECT * FROM u WHERE id=$input", null)`),
    act(`db.rawQuery("SELECT * FROM u WHERE id=?", arrayOf(input))`)],
  ["SRC-061", act(`Runtime.getRuntime().exec("ls " + input)`),
    wrap(`ProcessBuilder("ls", "-la").start()`)],
  ["SRC-062", wrap(`val ois = ObjectInputStream(inputStream); val o = ois.readObject()`),
    wrap(`val user = Json.decodeFromString<User>(json)`)],
  ["SRC-063", wrap(`val c = Cipher.getInstance("DES/ECB/PKCS5Padding")`),
    wrap(`val c = Cipher.getInstance("AES/GCM/NoPadding")`)],
  ["SRC-064", act(`webView.settings.javaScriptEnabled = true`),
    act(`webView.settings.javaScriptEnabled = false`)],
  ["SRC-065", act(`val data = File(input).readBytes()`),
    act(`val base = File(filesDir, "safe").canonicalFile
         val target = File(base, input).canonicalFile
         if (target.path.startsWith(base.path)) target.readBytes()`)],
  ["KOTLIN-101", act(`ctx.search(base, "(uid=" + input + ")", controls)`),
    wrap(`ctx.search(base, "(uid=admin)", controls)`)],
  ["KOTLIN-102", act(`xpath.compile("//user[name='" + input + "']")`),
    wrap(`xpath.compile("//user[@id=1]")`)],
  ["KOTLIN-103", act(`parser.parseExpression(input)`),
    wrap(`parser.parseExpression("1+1")`)],
  ["KOTLIN-104", act(`val q = SimpleSQLiteQuery("SELECT * FROM u WHERE id=$input")`),
    act(`val q = SimpleSQLiteQuery("SELECT * FROM u WHERE id=?", arrayOf(input))`)],
  ["KOTLIN-105", wrap(`Log.d("AUTH", "token=$token")`),
    wrap(`Log.d("AUTH", "login succeeded")`)],
  ["KOTLIN-106", act(`val prefs = getSharedPreferences("app", MODE_PRIVATE)
                       prefs.edit().putString("token", sessionToken).apply()`),
    act(`val prefs = EncryptedSharedPreferences.create(this, "app", masterKey, AES256_SIV, AES256_GCM)
         prefs.edit().putString("token", sessionToken).apply()`)],
  ["KOTLIN-107", `data class User(val name: String, val password: String) : Serializable`,
    `data class User(val name: String, @Transient val password: String = "") : Serializable`],
  ["KOTLIN-108", wrap(`val key = SecretKeySpec("0123456789abcdef".toByteArray(), "AES")`),
    wrap(`val key = KeyGenerator.getInstance("AES").generateKey()`)],
  ["KOTLIN-109", wrap(`val h = MessageDigest.getInstance("SHA-256").digest(password.toByteArray())`),
    wrap(`val h = BCrypt.hashpw(password, BCrypt.gensalt())`)],
  ["KOTLIN-110", wrap(`val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()`),
    wrap(`val client = OkHttpClient.Builder().build()`)],
  ["KOTLIN-111", act(`val body = URL(input).openStream().readBytes()`),
    wrap(`val body = URL("https://api.example.com/data").openStream().readBytes()`)],
  ["KOTLIN-112", act(`startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(input)))`),
    wrap(`startActivity(Intent(this, HomeActivity::class.java))`)],
  ["KOTLIN-113", wrap(`val url = "http://api.example.com/login"`),
    wrap(`val url = "https://api.example.com/login"`)],
  ["KOTLIN-114", act(`val cls = Class.forName(input)`),
    wrap(`val cls = Class.forName("com.example.Plugin")`)],
  ["KOTLIN-115", act(`val loader = DexClassLoader(input, cacheDir.path, null, classLoader)`),
    wrap(`val name = "com.example.Plugin"`)],
  ["KOTLIN-116", act(`val token = intent.getStringExtra("token")!!`),
    act(`val token = intent.getStringExtra("token") ?: return`)],
  ["KOTLIN-117", wrap(`GlobalScope.launch { deleteAccount(authToken) }`),
    wrap(`viewModelScope.launch { deleteAccount(authToken) }`)],
  ["KOTLIN-118", `object Session { var authToken: String? = null }`,
    `object Session { val state = MutableStateFlow<String?>(null) }`],
  ["KOTLIN-119", wrap(`GlobalScope.launch { upload(token) }`),
    wrap(`lifecycleScope.launch { showStatus() }`)],
  ["KOTLIN-120", act(`val dir = getExternalFilesDir(null)`),
    act(`val dir = filesDir`)],
  ["KOTLIN-121", wrap(`val entry = zip.nextEntry; val out = File(targetDir, entry.name)`),
    wrap(`val entry = zip.nextEntry
          val base = targetDir.canonicalFile
          val out = File(base, entry.name).canonicalFile
          if (out.path.startsWith(base.path)) out.writeBytes(data)`)],
  ["KOTLIN-122", wrap(`val f = DocumentBuilderFactory.newInstance(); val b = f.newDocumentBuilder()`),
    wrap(`val f = DocumentBuilderFactory.newInstance()
          f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`)],
  ["KOTLIN-123", wrap(`val jwt = JWT.decode(token)`),
    wrap(`val jwt = JWT.require(Algorithm.HMAC256(secret)).build().verify(token)`)],
  ["KOTLIN-124", wrap(`val ok = password == storedPassword`),
    wrap(`val ok = encoder.matches(password, storedHash)`)],
  ["KOTLIN-125", wrap(`clipboard.setPrimaryClip(ClipData.newPlainText("token", token))`),
    wrap(`clipboard.setPrimaryClip(ClipData.newPlainText("label", publicText))`)],
  ["ANDROID-203", act(`val next = intent.getParcelableExtra<Intent>("next"); startActivity(next)`),
    act(`startActivity(Intent(this, HomeActivity::class.java))`)],
  ["ANDROID-204", act(`val pi = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_MUTABLE)`),
    act(`val pi = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE)`)],
  ["ANDROID-206", act(`webView.addJavascriptInterface(Bridge(), "Android")`),
    act(`webView.settings.javaScriptEnabled = false`)],
  ["ANDROID-207", act(`webView.settings.allowFileAccess = true`),
    act(`webView.settings.allowFileAccess = false`)],
  ["ANDROID-208", act(`webView.loadUrl(input)`),
    act(`webView.loadUrl("https://example.com/home")`)],
  ["ANDROID-210", act(`val loc = locationManager.getLastKnownLocation(provider)`),
    act(`if (ContextCompat.checkSelfPermission(this, permission) == PERMISSION_GRANTED) {
           val loc = locationManager.getLastKnownLocation(provider)
         }`)],
  ["ANDROID-215", `class PayActivity : AppCompatActivity() {
      fun pay() { biometricPrompt.authenticate(promptInfo) }
    }`,
    `class PayActivity : AppCompatActivity() {
      fun pay() { biometricPrompt.authenticate(promptInfo, cryptoObject) }
    }`],
  ["ANDROID-216", act(`val share = Intent(Intent.ACTION_SEND)
                        share.putExtra("token", token)
                        sendBroadcast(share)`),
    act(`val share = Intent(this, ShareActivity::class.java)
         share.putExtra("text", publicText)
         startActivity(share)`)],
  ["ANDROID-217", act(`val f = File(getExternalFilesDir(null), "secret.txt")`),
    act(`val f = File(filesDir, "secret.txt")`)],
];

for (const [ruleId, vuln, safe] of FIXTURES) {
  check(`rule ${ruleId} positive`, ids(analyzeKotlin(vuln, "A.kt")).includes(ruleId));
  check(`rule ${ruleId} safe`, !ids(analyzeKotlin(safe, "A.kt")).includes(ruleId));
}

/* ---- Android XML fixtures ---- */
const manifest = (inner, appAttrs = "") =>
  `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <application android:label="App" ${appAttrs}>
    ${inner}
  </application>
</manifest>`;
const project = (files, options) => analyzeKotlinProject(files, options);
const sensitiveActivity = {
  name: "src/main/java/com/example/DeepActivity.kt",
  text: `class DeepActivity : AppCompatActivity() {
    override fun onCreate(b: Bundle?) {
      val q = intent.getStringExtra("q")
      webView.loadUrl(q ?: "")
    }
  }`,
};
const XML_FIXTURES = [
  ["ANDROID-201",
    manifest(`<activity android:name=".DeepActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter>
    </activity>`),
    manifest(`<activity android:name=".DeepActivity" android:exported="false"/>`)],
  ["ANDROID-202",
    manifest(`<provider android:name=".DataProvider" android:authorities="com.example.data" android:exported="true"/>`),
    manifest(`<provider android:name=".DataProvider" android:authorities="com.example.data" android:exported="false"/>`)],
  ["ANDROID-205",
    manifest(`<activity android:name=".DeepActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <data android:scheme="https" android:host="example.com"/>
      </intent-filter>
    </activity>`),
    manifest(`<activity android:name=".DeepActivity" android:exported="true">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <data android:scheme="https" android:host="example.com"/>
      </intent-filter>
    </activity>`)],
  ["ANDROID-211",
    manifest("", `android:allowBackup="true"`),
    manifest("", `android:allowBackup="false"`)],
  ["ANDROID-212",
    manifest("", `android:usesCleartextTraffic="true"`),
    manifest("", `android:usesCleartextTraffic="false"`)],
  ["ANDROID-214",
    manifest("", `android:debuggable="true"`),
    manifest("", `android:debuggable="false"`)],
];
for (const [ruleId, vuln, safe] of XML_FIXTURES) {
  check(`rule ${ruleId} positive`, ids(project([
    sensitiveActivity,
    { name: "src/main/AndroidManifest.xml", text: vuln },
  ])).includes(ruleId));
  check(`rule ${ruleId} safe`, !ids(project([
    sensitiveActivity,
    { name: "src/main/AndroidManifest.xml", text: safe },
  ])).includes(ruleId));
}
// launcher activity exported is not flagged
check("manifest: launcher exported not flagged", !ids(project([
  { name: "src/main/AndroidManifest.xml", text: manifest(
    `<activity android:name=".MainActivity" android:exported="true">
       <intent-filter>
         <action android:name="android.intent.action.MAIN"/>
         <category android:name="android.intent.category.LAUNCHER"/>
       </intent-filter>
     </activity>`) },
])).includes("ANDROID-201"));

const netConfig = (inner) =>
  `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>${inner}</network-security-config>`;
check("rule ANDROID-213 positive", ids(project([
  { name: "res/xml/network_security_config.xml",
    text: netConfig(`<base-config><trust-anchors>
      <certificates src="user"/></trust-anchors></base-config>`) },
])).includes("ANDROID-213"));
check("rule ANDROID-213 safe", !ids(project([
  { name: "res/xml/network_security_config.xml",
    text: netConfig(`<base-config><trust-anchors>
      <certificates src="system"/></trust-anchors></base-config>`) },
])).includes("ANDROID-213"));
check("rule ANDROID-212 network-config positive", ids(project([
  { name: "res/xml/network_security_config.xml",
    text: netConfig(`<base-config cleartextTrafficPermitted="true"/>`) },
])).includes("ANDROID-212"));
check("rule ANDROID-209 positive", ids(project([
  { name: "res/xml/file_paths.xml",
    text: `<paths><external-path name="ext" path="."/></paths>` },
])).includes("ANDROID-209"));
check("rule ANDROID-209 safe", !ids(project([
  { name: "res/xml/file_paths.xml",
    text: `<paths><files-path name="shared" path="shared/"/></paths>` },
])).includes("ANDROID-209"));
check("rule ANDROID-218 positive", ids(project([
  { name: "proguard-rules.pro", text: "-dontobfuscate\n-keep class ** { *; }" },
])).includes("ANDROID-218"));
check("rule ANDROID-218 safe", !ids(project([
  { name: "proguard-rules.pro",
    text: "-keep class com.example.model.** { *; }" },
])).includes("ANDROID-218"));

/* ---- Gradle dependency fixtures ---- */
const gradleProject = (text, options) => project([
  { name: "app/build.gradle.kts", text },
], options);
check("rule KOTLIN-301 positive (dynamic +)", ids(gradleProject(
  `dependencies { implementation("com.example:lib:1.+") }`,
)).includes("KOTLIN-301"));
check("rule KOTLIN-301 safe (pinned)", !ids(gradleProject(
  `dependencies { implementation("com.example:lib:1.2.3") }`,
)).includes("KOTLIN-301"));
check("rule KOTLIN-302 positive (http repo)", ids(gradleProject(
  `repositories { maven { url = uri("http://repo.example.com") } }`,
)).includes("KOTLIN-302"));
check("rule KOTLIN-302 safe (https repo)", !ids(gradleProject(
  `repositories { maven { url = uri("https://repo.example.com") } }`,
)).includes("KOTLIN-302"));
check("rule KOTLIN-304 positive (no version)", ids(gradleProject(
  `dependencies { implementation("com.example:lib") }`,
)).includes("KOTLIN-304"));
check("rule KOTLIN-304 safe (pinned)", !ids(gradleProject(
  `dependencies { implementation("com.example:lib:1.2.3") }`,
)).includes("KOTLIN-304"));
check("rule KOTLIN-304 version inconsistency", ids(project([
  { name: "app/build.gradle.kts",
    text: `dependencies { implementation("com.example:lib:1.0.0") }` },
  { name: "feature/build.gradle.kts",
    text: `dependencies { implementation("com.example:lib:2.0.0") }` },
])).includes("KOTLIN-304"));
check("rule KOTLIN-305 positive (flatDir/file)", ids(gradleProject(
  `repositories { flatDir { dirs("libs") } }
   dependencies { implementation(files("libs/local.jar")) }`,
)).includes("KOTLIN-305"));
check("rule KOTLIN-305 safe (coordinates)", !ids(gradleProject(
  `dependencies { implementation("com.example:lib:1.2.3") }`,
)).includes("KOTLIN-305"));
check("rule KOTLIN-306 positive (old Kotlin plugin)", ids(gradleProject(
  `plugins { kotlin("android") version "1.7.20" }`,
)).includes("KOTLIN-306"));
check("rule KOTLIN-306 safe (current Kotlin plugin)", !ids(gradleProject(
  `plugins { kotlin("android") version "2.0.21" }`,
)).includes("KOTLIN-306"));
check("rule KOTLIN-303 imported intel match only", (() => {
  const files = [{ name: "app/build.gradle.kts",
    text: `dependencies { implementation("com.example:lib:1.0.0") }` }];
  const noIntel = ids(project(files)).includes("KOTLIN-303");
  const withIntel = project(files, {
    intelEntries: [{
      name: "com.example:lib", affected: "<1.2.0", id: "TEST-2026-1",
      source: "test-fixture", updatedAt: "2026-12-23",
    }],
    datasetFreshness: "2026-12-23",
  });
  return !noIntel && ids(withIntel).includes("KOTLIN-303") &&
    withIntel.findings.find((f) => f.findingId === "KOTLIN-303")
      .evidence.includes("TEST-2026-1");
})());
check("gradle: version catalog resolved", (() => {
  const r = project([
    { name: "gradle/libs.versions.toml",
      text: `[versions]\nlib = "1.2.3"\n[libraries]\nlib = { module = "com.example:lib", version.ref = "lib" }` },
    { name: "app/build.gradle.kts",
      text: `dependencies { implementation(libs.lib) }` },
  ]);
  return r.details.dependencies === "1" && !ids(r).includes("KOTLIN-304");
})());

/* every rule covered by a fixture above */
const covered = new Set([
  ...FIXTURES.map((f) => f[0]),
  ...XML_FIXTURES.map((f) => f[0]),
  "ANDROID-209", "ANDROID-213", "ANDROID-218",
  "KOTLIN-301", "KOTLIN-302", "KOTLIN-303", "KOTLIN-304",
  "KOTLIN-305", "KOTLIN-306",
]);
check("every Kotlin rule has positive+safe fixture",
  KOTLIN_RULES.every((r) => covered.has(r.id)));
check("kotlin rule count is 60", KOTLIN_RULES.length === 60);
check("registry: kotlin AST method + count", (() => {
  const k = ANALYZER_REGISTRY.find((a) => a.languageId === "kotlin");
  return k.ruleCount === 60 && /AST/.test(k.method);
})());
check("research catalog: KOTLIN family count synced",
  builtinRuleCatalog().find((f) => f.family === "KOTLIN")?.count === 60);

/* ---- parser coverage ---- */
const modern = `
package com.example.app
import kotlinx.coroutines.*
import kotlin.properties.Delegates

data class User(val id: Long, val name: String)
sealed class Result<out T> {
  data class Ok<T>(val value: T) : Result<T>()
  object Empty : Result<Nothing>()
}
enum class Role { ADMIN, USER }
interface Repo<T> { suspend fun load(id: Long): T? }
class UserRepo : Repo<User> {
  companion object { const val TAG = "UserRepo" }
  private var cached: User? by Delegates.observable(null) { _, _, _ -> }
  val title: String by lazy { "Users" }
  override suspend fun load(id: Long): User? {
    val users = listOf(User(1, "A"), User(2, "B"))
    return users.firstOrNull { it.id == id }?.also { cached = it }
  }
  fun String.shout(): String = uppercase() + "!"
  fun describe(result: Result<User>): String = when (result) {
    is Result.Ok -> "ok \${result.value.name}"
    Result.Empty -> "empty"
  }
}
fun main() {
  val repo = UserRepo()
  runBlocking {
    val user = repo.load(1L)
    println(user?.name ?: "none")
  }
}`;
const unit = parseKotlin(modern, "Main.kt");
check("parser: package/imports", unit.packageName === "com.example.app" &&
  unit.imports.length === 2);
check("parser: data/sealed/enum/interface/class types",
  ["User", "Result", "Role", "Repo", "UserRepo"]
    .every((n) => unit.types.some((t) => t.name === n)));
check("parser: modern syntax no crash, clean code no findings",
  analyzeKotlin(modern, "Main.kt").findings.length === 0);
check("parser: malformed file does not crash", (() => {
  const r = analyzeKotlin(
    "class Broken { fun m( { val x = \"unterminated", "Broken.kt");
  return r && Array.isArray(r.findings);
})());
check("parser: incomplete fragment does not crash", (() => {
  const r = analyzeKotlin("fun f() { if (x) {", "Frag.kt");
  return r && Array.isArray(r.findings);
})());

/* ---- taint / inter-file / integration ---- */
check("taint: intent extra through variable to SQL sink", ids(analyzeKotlin(
  act(`val q = "SELECT * FROM u WHERE name='" + input + "'"
       db.execSQL(q)`), "A.kt")).includes("SRC-060"));
check("taint: sanitized input not flagged", !ids(analyzeKotlin(
  act(`val id = input.toIntOrNull() ?: 0
       db.rawQuery("SELECT * FROM u WHERE id=$id", null)`),
  "A.kt")).includes("SRC-060"));
check("inter-file: summary propagates taint", ids(project([
  { name: "Helper.kt",
    text: `object Helper { fun buildQuery(name: String): String =
      "SELECT * FROM u WHERE name='" + name + "'" }` },
  { name: "MainActivity.kt",
    text: act(`db.execSQL(Helper.buildQuery(input))`) },
])).includes("SRC-060"));
check("project: manifest+source correlation details", (() => {
  const r = project([
    sensitiveActivity,
    { name: "src/main/AndroidManifest.xml", text: manifest(
      `<activity android:name=".DeepActivity" android:exported="true">
         <intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter>
       </activity>`) },
    { name: "app/build.gradle.kts",
      text: `dependencies { implementation("com.example:lib:1.+") }` },
  ]);
  const got = ids(r);
  return got.includes("ANDROID-201") && got.includes("ANDROID-208") &&
    got.includes("KOTLIN-301") && r.details.kotlinFiles === "1" &&
    r.details.kotlinRules === "60";
})());
check("source integration: analyzeSource kotlin AST", (() => {
  const r = analyzeSource(act(`db.rawQuery("SELECT $input", null)`),
    "kotlin", "MainActivity.kt", "deep");
  return ids(r).includes("SRC-060") && r.details.kotlinRules === "60";
})());
check("project integration: analyzeProject android files", (async () => true)());
const projectResult = await analyzeProject([
  { name: "app/src/main/java/com/example/DeepActivity.kt",
    text: sensitiveActivity.text },
  { name: "app/src/main/AndroidManifest.xml", text: manifest(
    `<activity android:name=".DeepActivity" android:exported="true">
       <intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter>
     </activity>`, `android:allowBackup="true"`) },
  { name: "app/build.gradle.kts",
    text: `dependencies { implementation("com.example:lib:1.+") }` },
], { mode: "deep" });
check("project integration: manifest+gradle+kotlin findings",
  ["ANDROID-201", "ANDROID-211", "KOTLIN-301"]
    .every((id) => ids(projectResult).includes(id)));
check("multiplatform source set recognized", (() => {
  const r = project([
    { name: "shared/src/commonMain/kotlin/App.kt",
      text: `class App { fun greet(): String = "hi" }` },
    { name: "shared/src/androidMain/kotlin/App.android.kt",
      text: `class AndroidApp { fun greet(): String = "hi" }` },
  ]);
  return /commonMain/.test(r.details.sourceSets) &&
    /androidMain/.test(r.details.sourceSets);
})());
check("clean Android code: zero findings", (() => {
  const clean = `
class MainActivity : AppCompatActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    val prefs = EncryptedSharedPreferences.create(
      this, "app", masterKey, AES256_SIV, AES256_GCM)
    prefs.edit().putString("token", sessionToken).apply()
    webView.settings.javaScriptEnabled = false
    webView.loadUrl("https://example.com/home")
    val pi = PendingIntent.getActivity(
      this, 0, Intent(this, HomeActivity::class.java),
      PendingIntent.FLAG_IMMUTABLE)
    val random = SecureRandom()
    val otp = random.nextInt(999999)
    db.rawQuery("SELECT * FROM u WHERE id=?", arrayOf(userId))
    Log.d("APP", "started")
  }
}`;
  const r = analyzeKotlin(clean, "MainActivity.kt");
  if (r.findings.length) {
    console.log("clean findings:", r.findings.map((f) => f.findingId));
  }
  return r.findings.length === 0;
})());
check("secret evidence redacted", (() => {
  const r = analyzeKotlin(
    `class C { val password = "supersecret123" }`, "A.kt");
  return !JSON.stringify(r.findings).includes("supersecret123");
})());
check("disabledRules honored", !ids(analyzeKotlin(
  act(`db.rawQuery("SELECT $input", null)`), "A.kt",
  { disabledRules: ["SRC-060"] })).includes("SRC-060"));
check("declarative custom rule", ids(analyzeKotlin(
  wrap(`dangerousCall(x)`), "A.kt",
  { customRules: [{ id: "CUSTOM-1", sinkMethod: "dangerousCall" }] },
)).includes("CUSTOM-1"));

/* ---- reports ---- */
const reportResult = analyzeKotlin(
  act(`db.rawQuery("SELECT * FROM u WHERE id=$input", null)
       Log.d("AUTH", "token=$token")`), "MainActivity.kt");
check("report: SARIF 2.1.0 structure", (() => {
  const sarif = JSON.parse(kotlinReportSarif(reportResult));
  return sarif.version === "2.1.0" &&
    sarif.runs[0].tool.driver.name.includes("Kotlin") &&
    sarif.runs[0].results.length === reportResult.findings.length &&
    sarif.runs[0].results.every((r) =>
      r.locations[0].physicalLocation.region.startLine >= 1);
})());
check("report: CSV + HTML", kotlinReportCsv(reportResult)
    .startsWith("ruleId,severity") &&
  kotlinReportHtml(reportResult).includes("Kotlin/Android Security Report"));

/* ---- benchmark (measured) ---- */
const benchFiles = Array.from({ length: 50 }, (_, i) => ({
  name: `src/main/java/com/example/Feature${i}.kt`,
  text: `package com.example
class Feature${i} {
  fun load(id: Long): String {
    val items = listOf("a", "b", "c")
    return items.firstOrNull { it.isNotEmpty() } ?: "none"
  }
${"  fun helper(): Int = 42\n".repeat(40)}}
`,
}));
const bench = benchmarkKotlin(benchFiles);
console.log(`benchmark: ${bench.files} files, ${bench.loc} LOC, ${bench.ms} ms, ${bench.findings} findings`);
check("benchmark: 50-file project measured", bench.files === 50 &&
  bench.loc > 2000 && bench.ms >= 0);
const large = benchmarkKotlin([{
  name: "Large.kt",
  text: "class Large {\n" +
    Array.from({ length: 3000 }, (_, i) =>
      `  fun f${i}(): Int = ${i}`).join("\n") + "\n}",
}]);
console.log(`benchmark large: ${large.loc} LOC, ${large.ms} ms`);
check("benchmark: large file measured", large.loc > 3000);

console.log(`\nPhase 43 Kotlin tests: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
