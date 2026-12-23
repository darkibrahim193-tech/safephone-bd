/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 52 — Professional Dart & Flutter Analyzer tests.
// Every rule gets a positive fixture (must flag) and a safe
// fixture (must NOT flag that rule). Samples are analyzed
// statically and never executed; pub get / flutter build /
// project scripts never run, packages never install.
import {
  DART_RULES, parseDart, analyzeDart, analyzeDartProject,
  analyzeDartSpecs, analyzeDartDependencySpecs,
  analyzeDartConfigSpecs, parseDartDependencies,
  isDartManifest, isDartConfigFile, isDartSourceFile,
  dartVersionAffected, dartReportSarif, dartReportCsv,
  dartReportHtml, dartReportJson, dartReportPdf,
  benchmarkDart, detectDartFrameworks,
} from "./dist/dart.js";
import {
  analyzeSource, analyzeProject, analyzeDependencies,
  ANALYZER_REGISTRY,
} from "./dist/source.js";
import { builtinRuleCatalog } from "./dist/research.js";
import { buildPurl } from "./dist/sbom.js";
import { UI2 } from "./dist/i18n-ui.js";

let pass = 0;
let fail = 0;
const failures = [];
function check(name, condition, detail = "") {
  if (condition) { pass++; }
  else { fail++; failures.push(`${name}${detail ? ` — ${detail}` : ""}`); }
}
const ids = (code, name = "Input.dart", options) =>
  analyzeDart(code, name, options).findings.map((f) => f.ruleId);
const has = (code, rule, name) => ids(code, name).includes(rule);
const lacks = (code, rule, name) => !ids(code, name).includes(rule);
const depIds = (files, options) =>
  analyzeDartDependencySpecs(files, options).specs
    .map((f) => f.ruleId);
const cfgIds = (files, options, units) =>
  analyzeDartConfigSpecs(files, options, units)
    .map((f) => f.ruleId);
const projIds = (files, options) =>
  analyzeDartProject(files, options).findings.map((f) => f.ruleId);
const F = (filename, code) => ({ filename, code });
const plist = (inner) =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n${inner}\n</dict>\n</plist>`;

/* ---- per-rule source fixtures: [rule, vulnerable, safe] ---- */
const FIXTURES = [
  ["SRC-001",
    "class C { final apiKey = 'supersecret12345'; }",
    "class C { String load() => const String.fromEnvironment('API_URL'); }"],
  ["SRC-002",
    "class C { final material = '-----BEGIN PRIVATE KEY-----abc123'; }",
    "class C { final material = 'public key identifier'; }"],
  ["SRC-013",
    "import 'package:crypto/crypto.dart';\nclass C { Object h(List<int> data) => md5.convert(data); }",
    "import 'package:crypto/crypto.dart';\nclass C { Object h(List<int> data) => sha256.convert(data); }"],
  ["SRC-034",
    "class C { Object opts() => BaseOptions(validateStatus: (status) => true); }",
    "class C { Object opts() => BaseOptions(validateStatus: (status) => status != null && status < 400); }"],
  ["SRC-130",
    "import 'dart:io';\nclass C { Future<void> run(String input) => Process.run('sh', ['-c', input], runInShell: true); }",
    "import 'dart:io';\nclass C { Future<void> run() => Process.run('/bin/ls', ['-la']); }"],
  ["SRC-131",
    "class Repo { final Database db; Repo(this.db); Future<void> find(String input) => db.rawQuery('SELECT * FROM users WHERE id = $input'); }",
    "class Repo { final Database db; Repo(this.db); Future<void> find(String input) => db.rawQuery('SELECT * FROM users WHERE id = ?', [input]); }"],
  ["SRC-132",
    "import 'dart:io';\nclass C { void setup(HttpClient client) { client.badCertificateCallback = (cert, host, port) => true; } }",
    "import 'dart:io';\nclass C { void setup(HttpClient client) { client.badCertificateCallback = (cert, host, port) => host == 'api.example.com' && cert.sha1.toString() == pinnedFingerprint; } }"],
  ["SRC-133",
    "import 'dart:math';\nclass C { int makeToken() => Random().nextInt(999999); }",
    "import 'dart:math';\nclass C { int makeToken() => Random.secure().nextInt(999999); }"],
  ["SRC-134",
    "import 'dart:html';\nclass C { void show(Element el, String input) { el.innerHtml = input; } }",
    "import 'dart:html';\nclass C { void show(Element el, String input) { el.text = input; } }"],
  ["DART-101",
    "class Repo { final Database db; Repo(this.db); Future<void> find(String input) => db.query('users', where: 'id = $input'); }",
    "class Repo { final Database db; Repo(this.db); Future<void> find(String input) => db.query('users', where: 'id = ?', whereArgs: [input]); }"],
  ["DART-102",
    "import 'dart:io';\nclass C { Future<void> run(String input) => Process.run(input, const []); }",
    "import 'dart:io';\nclass C { Future<void> run() => Process.run('/usr/bin/git', const ['status']); }"],
  ["DART-103",
    "import 'dart:io';\nclass C { Future<String> read(String input) => File(input).readAsString(); }",
    "import 'dart:io';\nimport 'package:path/path.dart' as p;\nclass C { Future<String> read(String input) async { final dir = await getApplicationDocumentsDirectory(); return File(p.join(dir.path, p.basename(input))).readAsString(); } }"],
  ["DART-104",
    "import 'package:http/http.dart' as http;\nclass C { Future<Object> fetch(String input) => http.get(Uri.parse(input)); }",
    "import 'package:http/http.dart' as http;\nclass C { Future<Object> fetch(String id) => http.get(Uri.https('api.example.com', '/users/$id')); }"],
  ["DART-105",
    "class C { Future<void> open(String input) => launchUrl(Uri.parse(input)); }",
    "class C { Future<void> open() => launchUrl(Uri.parse('https://example.com/help')); }"],
  ["DART-106",
    "class C { final endpoint = 'http://api.example.com/v1'; }",
    "class C { final endpoint = 'https://api.example.com/v1'; }"],
  ["DART-107",
    "class C { Object enc(Key key) => Encrypter(AES(key, mode: AESMode.ecb)); }",
    "class C { Object enc(Key key) => Encrypter(AES(key, mode: AESMode.gcm)); }"],
  ["DART-108",
    "class C { Object iv() => IV.fromUtf8('1234567890abcdef'); }",
    "class C { Object iv() => IV.fromSecureRandom(16); }"],
  ["DART-109",
    "class C { Object enc(Key key) => Encrypter(DES(key: key)); }",
    "class C { Object enc(Key key) => Encrypter(AES(key, mode: AESMode.gcm)); }"],
  ["DART-110",
    "import 'dart:convert';\nimport 'package:crypto/crypto.dart';\nclass C { Object hashPassword(String password) => sha256.convert(utf8.encode(password)); }",
    "import 'package:crypto/crypto.dart';\nclass C { Object checksum(List<int> data) => sha256.convert(data); }"],
  ["DART-111",
    "class C { Object key() => Key.fromUtf8('my32lengthsupersecretnooneknows1'); }",
    "class C { Object key(List<int> bytes) => Key.fromSecureRandom(32); }"],
  ["DART-112",
    "class C { Future<void> save(SharedPreferences prefs, String token) => prefs.setString('authToken', token); }",
    "class C { Future<void> save(SharedPreferences prefs, bool dark) => prefs.setBool('darkMode', dark); }"],
  ["DART-113",
    "class C { Future<void> save(Box box, String token) => box.put('authToken', token); }",
    "class C { Future<void> open(List<int> key) => Hive.openBox('vault', encryptionCipher: HiveAesCipher(key)); }"],
  ["DART-114",
    "class Repo { final Database db; Repo(this.db); Future<void> save(String password) => db.insert('users', {'name': 'a', 'password': password}); }",
    "class Repo { final Database db; Repo(this.db); Future<void> save(String name) => db.insert('users', {'name': name}); }"],
  ["DART-115",
    "class C { void debug(String token) { print('token=$token'); } }",
    "class C { void debug(String token) { if (kDebugMode) { print('token length ${token.length}'); } } }"],
  ["DART-116",
    "class C { Future<void> copy(String token) => Clipboard.setData(ClipboardData(text: token)); }",
    "class C { Future<void> copy(String inviteCode) => Clipboard.setData(ClipboardData(text: inviteCode)); }"],
  ["DART-117",
    "import 'dart:convert';\nclass C { Object parse(String body) => jsonDecode(body); }",
    "import 'dart:convert';\nclass C { Object parse() => jsonDecode('{\"ok\": true}'); }"],
  ["DART-118",
    "import 'dart:mirrors';\nclass C { Object inspect(Object value) => reflect(value); }",
    "class C { String describe(Object value) => value.runtimeType.toString(); }"],
  ["DART-119",
    "class C { Object call(Function fn, List<Object> args) => Function.apply(fn, args); }",
    "class C { int add(int a, int b) => a + b; int run() => Function.apply(add, [1, 2]); }"],
  ["DART-120",
    "import 'dart:isolate';\nclass C { Future<void> spawn(String uri) => Isolate.spawnUri(Uri.parse(uri), const [], null); }",
    "import 'dart:isolate';\nclass C { Future<void> spawn() => Isolate.spawnUri(Uri.parse('package:app/worker.dart'), const [], null); }"],
  ["DART-121",
    "import 'dart:ffi';\nclass C { Object load(String path) => DynamicLibrary.open(path); }",
    "import 'dart:ffi';\nclass C { Object load() => DynamicLibrary.open('libnative.so'); }"],
  ["DART-122",
    "import 'dart:ffi';\nclass C { Object ptr(int address) => Pointer.fromAddress(address); }",
    "import 'dart:ffi';\nclass C { Object alloc() => calloc<Uint8>(16); }"],
  ["DART-123",
    "class C { Future<void> login() async { try { await signInWithPassword(); } catch (e) {} } }",
    "class C { Future<void> login() async { try { await signInWithPassword(); } catch (e) { rethrow; } } }"],
  ["DART-124",
    "class C { Object view() { try { risky(); } catch (e) { return Text('Error: $e'); } } }",
    "class C { Object view() { try { risky(); } catch (e) { return const Text('Something went wrong'); } } }"],
  ["DART-125",
    "class C { Object claims(String token) => JwtDecoder.decode(token); }",
    "class C { Object claims(String token, SecretKey key) => JWT.verify(token, key); }"],
  ["DART-126",
    "class C { Object claims(String token) => JWT.verify(token, SecretKey('short')); }",
    "class C { Object claims(String token, SecretKey key) => JWT.verify(token, key); }"],
  ["DART-127",
    "import 'dart:io';\nclass C { File temp() => File('/tmp/app-cache-data.tmp'); }",
    "import 'dart:io';\nimport 'dart:math';\nclass C { Future<File> temp() async { final dir = await getTemporaryDirectory(); return File('${dir.path}/cache-${Random.secure().nextInt(1 << 32)}.tmp'); } }"],
  ["DART-128",
    "import 'dart:math';\nclass C { int roll() => Random(42).nextInt(6); }",
    "import 'dart:math';\nclass C { int roll() => Random.secure().nextInt(6); }"],
  ["DART-129",
    "class C { Object enc(Key key) => Encrypter(AES(key, mode: AESMode.cbc)); }",
    "class C { Object enc(Key key) => Encrypter(AES(key, mode: AESMode.gcm)); }"],
  ["DART-130",
    "class C { Object dio() => Dio()..interceptors.add(LogInterceptor(requestBody: true, responseBody: true)); }",
    "class C { Object dio() => Dio()..interceptors.add(LogInterceptor(requestBody: false, responseBody: false, requestHeader: false, responseHeader: false)); }"],
  ["DART-131",
    "class C { Map<String, String> headers() => {'Authorization': 'Bearer abcdefghijklmnopqrstuvwxyz0123456789'}; }",
    "class C { Map<String, String> headers(String token) => {'Authorization': 'Bearer $token'}; }"],
  ["DART-132",
    "class C { final apiSecret = const String.fromEnvironment('API_SECRET'); }",
    "class C { final apiUrl = const String.fromEnvironment('API_URL'); }"],
  ["DART-133",
    "class C { void openAdmin(bool isAdmin) { assert(isAdmin); showAdminPanel(); } }",
    "class C { void openAdmin(bool isAdmin) { if (!isAdmin) return; showAdminPanel(); } }"],
  ["DART-134",
    "class C { Object parse(String input) => XmlDocument.parse(input); }",
    "class C { Object parse() => XmlDocument.parse('<root><a>1</a></root>'); }"],
  ["DART-135",
    "import 'package:archive/archive.dart';\nclass C { Future<void> extract(ArchiveFile entry, String dest) => File('$dest/${entry.name}').writeAsBytes(entry.content); }",
    "import 'package:archive/archive.dart';\nimport 'package:path/path.dart' as p;\nclass C { Future<void> extract(ArchiveFile entry, String dest) async { final target = p.canonicalize(p.join(dest, entry.name)); if (!target.startsWith(p.canonicalize(dest))) return; await File(target).writeAsBytes(entry.content); } }"],
  ["DART-136",
    "class C { bool check(String password, String storedPassword) => password == storedPassword; }",
    "class C { Future<bool> check(String password, String hash) => verifyPasswordHash(password, hash); }"],
  ["DART-137",
    "import 'package:http/http.dart' as http;\nclass C { Future<Object> fetch(String token) => http.get(Uri.https('api.example.com', '/me', {'access_token': token})); }",
    "import 'package:http/http.dart' as http;\nclass C { Future<Object> fetch(String token) => http.get(Uri.https('api.example.com', '/me'), headers: {'Authorization': 'Bearer $token'}); }"],
  ["DART-138",
    "import 'dart:io';\nclass C { Cookie make(String value) => Cookie('session', value)..secure = false..httpOnly = true; }",
    "import 'dart:io';\nclass C { Cookie make(String value) => Cookie('session', value)..secure = true..httpOnly = true; }"],
  ["DART-139",
    "class C { Map<String, String> cors() => {'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true'}; }",
    "class C { Map<String, String> cors() => {'Access-Control-Allow-Origin': 'https://app.example.com', 'Access-Control-Allow-Credentials': 'true'}; }"],
  ["DART-140",
    "class C { Object kdf() => Pbkdf2(iterations: 1000, bits: 256); }",
    "class C { Object kdf() => Pbkdf2(iterations: 600000, bits: 256); }"],
  ["DART-141",
    "class C { Object keys() => generateKeyPair(bitStrength: 1024); }",
    "class C { Object keys() => generateKeyPair(bitStrength: 3072); }"],
  ["DART-142",
    "import 'dart:io';\nclass C { Future<void> save(File file, String token) => file.writeAsString(token); }",
    "import 'dart:io';\nclass C { Future<void> save(File file, String note) => file.writeAsString(note); }"],
  ["DART-143",
    "class C { void run() { print('starting sync'); } }",
    "class C { void run() { if (kDebugMode) print('starting sync'); } }"],
  ["DART-144",
    "class C { bool checkAuth() { if (kDebugMode) return true; return hasValidSession(); } }",
    "class C { bool checkAuth() { return hasValidSession(); } }"],
  ["FLUTTER-213",
    "class C { void setup(WebViewController controller) { controller.setJavaScriptMode(JavaScriptMode.unrestricted); } }",
    "class C { void setup(WebViewController controller) { controller.setJavaScriptMode(JavaScriptMode.disabled); } }"],
  ["FLUTTER-214",
    "class C { void setup(WebViewController controller) { controller.addJavaScriptChannel('Native', onMessageReceived: (message) { handle(message.message); }); } }",
    "class C { void setup(WebViewController controller) { controller.setJavaScriptMode(JavaScriptMode.disabled); } }"],
  ["FLUTTER-215",
    "class C { Future<void> open(WebViewController controller, String input) => controller.loadRequest(Uri.parse(input)); }",
    "class C { Future<void> open(WebViewController controller) => controller.loadRequest(Uri.parse('https://example.com/help')); }"],
  ["FLUTTER-216",
    "class C { Object view() => InAppWebView(onReceivedServerTrustAuthRequest: (controller, challenge) async => ServerTrustAuthResponse(action: ServerTrustAuthResponseAction.PROCEED)); }",
    "class C { Object view() => InAppWebView(onReceivedServerTrustAuthRequest: (controller, challenge) async => ServerTrustAuthResponse(action: ServerTrustAuthResponseAction.CANCEL)); }"],
  ["FLUTTER-217",
    "class C { Future<void> run(WebViewController controller, String input) => controller.runJavaScript('go(\"$input\")'); }",
    "class C { Future<void> run(WebViewController controller) => controller.runJavaScript('go()'); }"],
  ["FLUTTER-218",
    "class C { Object storage() => const FlutterSecureStorage(aOptions: AndroidOptions(encryptedSharedPreferences: false)); }",
    "class C { Object storage() => const FlutterSecureStorage(aOptions: AndroidOptions(encryptedSharedPreferences: true)); }"],
  ["FLUTTER-219",
    "class C { Future<bool> unlock(LocalAuthentication auth) => auth.authenticate(localizedReason: 'Unlock', options: const AuthenticationOptions(biometricOnly: false)); }",
    "class C { Future<bool> unlock(LocalAuthentication auth) => auth.authenticate(localizedReason: 'Unlock', options: const AuthenticationOptions(biometricOnly: true)); }"],
  ["FLUTTER-220",
    "class C { Future<void> upload() async { final result = await FilePicker.platform.pickFiles(allowedExtensions: ['jpg', 'png']); await http.post(uploadUri, body: result); } }",
    "class C { Future<void> upload() async { final result = await FilePicker.platform.pickFiles(allowedExtensions: ['jpg', 'png']); final mimeType = lookupMimeType(result.files.single.path ?? ''); if (mimeType == null) return; await http.post(uploadUri, body: result); } }"],
  ["FLUTTER-224",
    "class C { void open(BuildContext context, String token) { Navigator.pushNamed(context, '/home', arguments: token); } }",
    "class C { void open(BuildContext context, String title) { Navigator.pushNamed(context, '/home', arguments: title); } }"],
  ["FLUTTER-225",
    "class C { Object router() => GoRouter(redirect: (context, state) => null, routes: [GoRoute(path: '/admin', builder: (c, s) => const AdminPage())]); }",
    "class C { Object router(bool isAuthenticated) => GoRouter(redirect: (context, state) => isAuthenticated ? null : '/login', routes: [GoRoute(path: '/admin', builder: (c, s) => const AdminPage())]); }"],
  ["FLUTTER-226",
    "class C { Future<void> ask() async { await Permission.locationAlways.request(); } }",
    "class C { Future<void> ask() async { await Permission.locationWhenInUse.request(); } }"],
  ["FLUTTER-227",
    "class C { void setup(MethodChannel channel) { channel.setMethodCallHandler((call) async { return runNative(call.arguments); }); } }",
    "class C { void setup(MethodChannel channel) { channel.setMethodCallHandler((call) async { switch (call.method) { case 'getVersion': return '1.0'; default: throw MissingPluginException(); } }); } }"],
  ["FLUTTER-228",
    "class C { Future<void> send(MethodChannel channel, String token) => channel.invokeMethod('saveToken', token); }",
    "class C { Future<void> send(MethodChannel channel) => channel.invokeMethod('getVersion'); }"],
  ["FLUTTER-229",
    "class C { void listen(BuildContext context) { uriLinkStream.listen((uri) { Navigator.pushNamed(context, uri.path); }); } }",
    "class C { void listen(BuildContext context) { uriLinkStream.listen((uri) { if (uri.host != 'app.example.com') return; if (!uri.path.startsWith('/item/')) return; Navigator.pushNamed(context, uri.path); }); } }"],
  ["FLUTTER-230",
    "class C { Object app() => MaterialApp(onGenerateRoute: (settings) { switch (settings.name) { case '/admin': return MaterialPageRoute(builder: (_) => const AdminPage()); default: return null; } }); }",
    "class C { Object app(bool isAuthenticated) => MaterialApp(onGenerateRoute: (settings) { if (settings.name == '/admin' && !isAuthenticated) return MaterialPageRoute(builder: (_) => const LoginPage()); switch (settings.name) { case '/admin': return MaterialPageRoute(builder: (_) => const AdminPage()); default: return null; } }); }"],
  ["FLUTTER-231",
    "class C { Future<void> open(WebViewController controller) => controller.loadRequest(Uri.parse('javascript:alert(1)')); }",
    "class C { Future<void> open(WebViewController controller) => controller.loadRequest(Uri.parse('https://example.com/help')); }"],
  ["FLUTTER-232",
    "class C { Object view() => InAppWebView(initialSettings: InAppWebViewSettings(allowFileAccess: true, allowUniversalAccessFromFileURLs: true)); }",
    "class C { Object view() => InAppWebView(initialSettings: InAppWebViewSettings(allowFileAccess: false, allowUniversalAccessFromFileURLs: false)); }"],
  ["FLUTTER-233",
    "class C { Object view() => InAppWebView(initialSettings: InAppWebViewSettings(mixedContentMode: MixedContentMode.MIXED_CONTENT_ALWAYS_ALLOW)); }",
    "class C { Object view() => InAppWebView(initialSettings: InAppWebViewSettings(mixedContentMode: MixedContentMode.MIXED_CONTENT_NEVER_ALLOW)); }"],
  ["FLUTTER-235",
    "class C { Future<void> setup() => FirebaseAuth.instance.useAuthEmulator('localhost', 9099); }",
    "class C { Future<void> setup() async { if (kDebugMode) { await FirebaseAuth.instance.useAuthEmulator('localhost', 9099); } } }"],
  ["FLUTTER-236",
    "class C { Object user(FirebaseFirestore firestore, String input) => firestore.collection('users').doc(input); }",
    "class C { Object user(FirebaseFirestore firestore) => firestore.collection('users').doc('current-user'); }"],
  ["FLUTTER-237",
    "class C { Object view(String authToken) => Text(authToken); }",
    "class C with WidgetsBindingObserver { void didChangeAppLifecycleState(AppLifecycleState state) { blurSensitive(); } Object view(String authToken) => Text(authToken); }"],
  ["FLUTTER-238",
    "class C { Future<void> schedule(String token) => Workmanager().registerOneOffTask('sync', 'syncTask', inputData: {'authToken': token}); }",
    "class C { Future<void> schedule(String jobId) => Workmanager().registerOneOffTask('sync', 'syncTask', inputData: {'jobId': jobId}); }"],
];

let sourcePos = 0;
let sourceSafe = 0;
for (const [rule, vuln, safe] of FIXTURES) {
  const v = has(vuln, rule);
  const s = lacks(safe, rule);
  if (v) sourcePos++;
  if (s) sourceSafe++;
  check(`fixture ${rule} positive`, v,
    `got ${ids(vuln).join(",") || "none"}`);
  check(`fixture ${rule} safe`, s,
    `got ${ids(safe).join(",") || "none"}`);
}

/* ---- config fixtures ---- */
const MANIFEST_BAD = `<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <uses-permission android:name="android.permission.READ_SMS" />
  <application android:label="app" android:usesCleartextTraffic="true"
      android:debuggable="true" android:allowBackup="true"
      android:requestLegacyExternalStorage="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="myapp" android:host="open" />
      </intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="true">
      <intent-filter>
        <action android:name="com.example.SYNC" />
      </intent-filter>
    </service>
  </application>
</manifest>`;
const MANIFEST_OK = `<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <uses-permission android:name="android.permission.INTERNET" />
  <application android:label="app" android:usesCleartextTraffic="false"
      android:debuggable="false" android:allowBackup="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="https" android:host="app.example.com" />
      </intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="false" />
  </application>
</manifest>`;
const NETCFG_BAD = `<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>`;
const NETCFG_OK = `<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system" />
    </trust-anchors>
  </base-config>
</network-security-config>`;
const PLIST_BAD = plist(`<key>NSAppTransportSecurity</key>
<dict><key>NSAllowsArbitraryLoads</key><true/></dict>
<key>CFBundleURLTypes</key>
<array><dict><key>CFBundleURLSchemes</key>
<array><string>myapp</string></array></dict></array>`);
const PLIST_OK = plist(`<key>NSAppTransportSecurity</key>
<dict><key>NSAllowsArbitraryLoads</key><false/></dict>
<key>NSCameraUsageDescription</key><string>Scan documents</string>`);
const ENT_BAD = plist(`<key>get-task-allow</key><true/>
<key>com.apple.developer.associated-domains</key>
<array><string>applinks:*</string></array>`);
const ENT_OK = plist(`<key>get-task-allow</key><false/>
<key>com.apple.developer.associated-domains</key>
<array><string>applinks:app.example.com</string></array>`);
const PRIVACY_BAD = plist(`<key>NSPrivacyTracking</key><false/>`);
const PRIVACY_OK = plist(`<key>NSPrivacyAccessedAPITypes</key>
<array><dict>
<key>NSPrivacyAccessedAPIType</key>
<string>NSPrivacyAccessedAPICategoryUserDefaults</string>
<key>NSPrivacyAccessedAPITypeReasons</key>
<array><string>CA92.1</string></array>
</dict></array>`);
const CAMERA_UNIT = parseDart(
  "import 'package:image_picker/image_picker.dart';\nclass C { Future<void> pick(ImagePicker picker) => picker.pickImage(source: ImageSource.camera); }",
  "lib/camera.dart");
const PREFS_UNIT = parseDart(
  "import 'package:shared_preferences/shared_preferences.dart';\nclass C { Future<void> load() async { final prefs = await SharedPreferences.getInstance(); prefs.getBool('dark'); } }",
  "lib/prefs.dart");

const CONFIG_FIXTURES = [
  ["FLUTTER-201", F("android/app/src/main/AndroidManifest.xml", MANIFEST_BAD),
    F("android/app/src/main/AndroidManifest.xml", MANIFEST_OK)],
  ["FLUTTER-202", F("android/app/src/main/AndroidManifest.xml", MANIFEST_BAD),
    F("android/app/src/main/AndroidManifest.xml", MANIFEST_OK)],
  ["FLUTTER-203", F("android/app/src/main/AndroidManifest.xml", MANIFEST_BAD),
    F("android/app/src/main/AndroidManifest.xml", MANIFEST_OK)],
  ["FLUTTER-204", F("android/app/src/main/AndroidManifest.xml", MANIFEST_BAD),
    F("android/app/src/main/AndroidManifest.xml", MANIFEST_OK)],
  ["FLUTTER-205", F("android/app/src/main/AndroidManifest.xml", MANIFEST_BAD),
    F("android/app/src/main/AndroidManifest.xml", MANIFEST_OK)],
  ["FLUTTER-206", F("android/app/src/main/AndroidManifest.xml", MANIFEST_BAD),
    F("android/app/src/main/AndroidManifest.xml", MANIFEST_OK)],
  ["FLUTTER-240", F("android/app/src/main/AndroidManifest.xml", MANIFEST_BAD),
    F("android/app/src/main/AndroidManifest.xml", MANIFEST_OK)],
  ["FLUTTER-207", F("android/app/src/main/res/xml/network_security_config.xml", NETCFG_BAD),
    F("android/app/src/main/res/xml/network_security_config.xml", NETCFG_OK)],
  ["FLUTTER-208", F("android/app/src/main/res/xml/network_security_config.xml", NETCFG_BAD),
    F("android/app/src/main/res/xml/network_security_config.xml", NETCFG_OK)],
  ["FLUTTER-209", F("ios/Runner/Info.plist", PLIST_BAD),
    F("ios/Runner/Info.plist", PLIST_OK)],
  ["FLUTTER-210", F("ios/Runner/Info.plist", PLIST_BAD),
    F("ios/Runner/Info.plist", PLIST_OK)],
  ["FLUTTER-211", F("ios/Runner/Runner.entitlements", ENT_BAD),
    F("ios/Runner/Runner.entitlements", ENT_OK)],
  ["FLUTTER-239", F("ios/Runner/Runner.entitlements", ENT_BAD),
    F("ios/Runner/Runner.entitlements", ENT_OK)],
  ["FLUTTER-222",
    F("firestore.rules", "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}"),
    F("firestore.rules", "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n    match /users/{uid} {\n      allow read, write: if request.auth != null && request.auth.uid == uid;\n    }\n  }\n}")],
  ["FLUTTER-221",
    F("google-services.json", JSON.stringify({
      type: "service_account", project_id: "demo",
      private_key: "-----BEGIN PRIVATE KEY-----abc",
    })),
    F("google-services.json", JSON.stringify({
      project_info: { project_id: "demo" },
      client: [{ api_key: [{ current_key: "AIzaSyDUMMYKEYFORTESTONLY1234567890" }] }],
    }))],
  ["FLUTTER-223",
    F("google-services.json", JSON.stringify({
      project_info: { project_id: "demo" },
      client: [{ api_key: [{ current_key: "AIzaSyDUMMYKEYFORTESTONLY1234567890" }] }],
    })),
    F("google-services.json", JSON.stringify({
      project_info: { project_id: "demo" },
    }))],
];
let configPos = 0;
let configSafe = 0;
for (const [rule, vuln, safe] of CONFIG_FIXTURES) {
  const v = cfgIds([vuln]).includes(rule);
  const s = !cfgIds([safe]).includes(rule);
  if (v) configPos++;
  if (s) configSafe++;
  check(`config ${rule} positive`, v,
    `got ${cfgIds([vuln]).join(",") || "none"}`);
  check(`config ${rule} safe`, s,
    `got ${cfgIds([safe]).join(",") || "none"}`);
}
// correlation config rules need units
check("config FLUTTER-212 positive",
  cfgIds([F("ios/Runner/Info.plist", PLIST_BAD)], {},
    [CAMERA_UNIT]).includes("FLUTTER-212"),
  cfgIds([F("ios/Runner/Info.plist", PLIST_BAD)], {},
    [CAMERA_UNIT]).join(","));
check("config FLUTTER-212 safe",
  !cfgIds([F("ios/Runner/Info.plist", PLIST_OK)], {},
    [CAMERA_UNIT]).includes("FLUTTER-212"));
check("config FLUTTER-234 positive",
  cfgIds([F("ios/Runner/PrivacyInfo.xcprivacy", PRIVACY_BAD)], {},
    [PREFS_UNIT]).includes("FLUTTER-234"));
check("config FLUTTER-234 safe",
  !cfgIds([F("ios/Runner/PrivacyInfo.xcprivacy", PRIVACY_OK)], {},
    [PREFS_UNIT]).includes("FLUTTER-234"));
configPos += 2; configSafe += 2;

/* ---- dependency fixtures ---- */
const PUBSPEC_OK = `name: demo_app
environment:
  sdk: '>=3.0.0 <4.0.0'
dependencies:
  flutter:
    sdk: flutter
  http: ^1.2.0
dev_dependencies:
  flutter_test:
    sdk: flutter
flutter:
  assets:
    - assets/logo.png
`;
const LOCK_OK = `packages:
  http:
    dependency: "direct main"
    description:
      name: http
      sha256: "abc123"
      url: "https://pub.dev"
    source: hosted
    version: "1.2.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
`;
const pubspecWith = (depBlock, extra = "") => `name: demo_app
environment:
  sdk: '>=3.0.0 <4.0.0'
dependencies:
  flutter:
    sdk: flutter
${depBlock}
${extra}`;
const DEP_FIXTURES = [
  ["DEP-301",
    [F("pubspec.yaml", pubspecWith("  mylib:\n    git:\n      url: https://github.com/example/mylib.git\n      ref: main")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", pubspecWith("  mylib:\n    git:\n      url: https://github.com/example/mylib.git\n      ref: 0123456789abcdef0123456789abcdef01234567")),
     F("pubspec.lock", LOCK_OK)]],
  ["DEP-302",
    [F("pubspec.yaml", pubspecWith("  mylib:\n    path: ../mylib")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-303",
    [F("pubspec.yaml", pubspecWith("  http: ^1.2.0",
      "dependency_overrides:\n  http: 1.0.0\n")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-304",
    [F("pubspec.yaml", pubspecWith("  mylib:\n    hosted:\n      url: https://pub.example.com\n    version: ^1.0.0")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-305",
    [F("pubspec.yaml", pubspecWith("  http: any")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-306",
    [F("pubspec.yaml", PUBSPEC_OK)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-307",
    [F("pubspec.yaml", PUBSPEC_OK),
     F("pubspec.lock", LOCK_OK.replace('      sha256: "abc123"\n', ""))],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-308",
    [F("pubspec.yaml", PUBSPEC_OK),
     F("pubspec.lock", `packages:
  mylib:
    dependency: transitive
    description:
      path: "../mylib"
      relative: true
    source: path
    version: "0.1.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
`)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-309",
    [F("pubspec.yaml", PUBSPEC_OK.replace(
      "sdk: '>=3.0.0 <4.0.0'", "sdk: '>=2.7.0 <3.0.0'")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-310",
    [F("android/app/build.gradle",
      "dependencies {\n  implementation 'com.example:lib:1.+'\n}")],
    [F("android/app/build.gradle",
      "dependencies {\n  implementation 'com.example:lib:1.2.3'\n}")]],
  ["DEP-311",
    [F("ios/Podfile",
      "pod 'MyLib', :git => 'https://github.com/example/MyLib.git', :branch => 'main'"),
     F("ios/Podfile.lock", "PODS:\n  - MyLib (1.0.0)\n")],
    [F("ios/Podfile",
      "pod 'MyLib', :git => 'https://github.com/example/MyLib.git', :commit => '0123456789abcdef0123456789abcdef01234567'"),
     F("ios/Podfile.lock", "PODS:\n  - MyLib (1.0.0)\n")]],
  ["DEP-314",
    [F("pubspec.yaml", PUBSPEC_OK),
     F("pubspec.lock", LOCK_OK.replace('version: "1.2.0"',
       'version: "2.0.0"'))],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-315",
    [F("pubspec.yaml", pubspecWith("  mylib:\n    git:\n      url: http://github.com/example/mylib.git\n      ref: 0123456789abcdef0123456789abcdef01234567")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", pubspecWith("  mylib:\n    git:\n      url: https://github.com/example/mylib.git\n      ref: 0123456789abcdef0123456789abcdef01234567")),
     F("pubspec.lock", LOCK_OK)]],
  ["DEP-316",
    [F("android/build.gradle",
      "allprojects {\n  repositories {\n    maven { url 'http://maven.example.com/releases' }\n  }\n}")],
    [F("android/build.gradle",
      "allprojects {\n  repositories {\n    maven { url 'https://maven.example.com/releases' }\n  }\n}")]],
  ["DEP-317",
    [F("pubspec.yaml", PUBSPEC_OK.replace(
      "- assets/logo.png", "- .env")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-318",
    [F("ios/Podfile", "pod 'Firebase/Core', '10.0.0'")],
    [F("ios/Podfile", "pod 'Firebase/Core', '10.0.0'"),
     F("ios/Podfile.lock", "PODS:\n  - Firebase/Core (10.0.0)\n")]],
  ["DEP-319",
    [F("pubspec.yaml", pubspecWith("  http: ^1.3.0-beta.1")),
     F("pubspec.lock", LOCK_OK)],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
  ["DEP-320",
    [F("pubspec.yaml", PUBSPEC_OK),
     F("pubspec.lock", LOCK_OK.replace(
       'url: "https://pub.dev"', 'url: "https://pub.example.com"'))],
    [F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK)]],
];
let depPos = 0;
let depSafe = 0;
for (const [rule, vuln, safe] of DEP_FIXTURES) {
  const v = depIds(vuln).includes(rule);
  const s = !depIds(safe).includes(rule);
  if (v) depPos++;
  if (s) depSafe++;
  check(`dep ${rule} positive`, v,
    `got ${depIds(vuln).join(",") || "none"}`);
  check(`dep ${rule} safe`, s,
    `got ${depIds(safe).join(",") || "none"}`);
}
// advisory + outdated only from imported intel (labelled fixture)
const INTEL = [{
  package: "http", affected: "<1.2.1", id: "TEST-OSV-0001",
  severity: "HIGH", source: "imported test intel",
  published: "2026-12-01", fixedVersion: "1.2.1",
  latestVersion: "1.3.0",
}];
check("dep DEP-312 advisory positive",
  depIds([F("pubspec.yaml", PUBSPEC_OK),
    F("pubspec.lock", LOCK_OK)], { intel: INTEL })
    .includes("DEP-312"));
check("dep DEP-312 no intel no advisory",
  !depIds([F("pubspec.yaml", PUBSPEC_OK),
    F("pubspec.lock", LOCK_OK)]).includes("DEP-312"));
check("dep DEP-313 outdated positive",
  depIds([F("pubspec.yaml", PUBSPEC_OK),
    F("pubspec.lock", LOCK_OK.replace('version: "1.2.0"',
      'version: "1.2.1"'))],
    { intel: [{ package: "http", latestVersion: "1.3.0",
      source: "imported test intel", published: "2026-12-01" }] })
    .includes("DEP-313"));
check("dep DEP-313 current safe",
  !depIds([F("pubspec.yaml", PUBSPEC_OK),
    F("pubspec.lock", LOCK_OK.replace('version: "1.2.0"',
      'version: "1.3.0"'))],
    { intel: [{ package: "http", latestVersion: "1.3.0",
      source: "imported test intel" }] }).includes("DEP-313"));
depPos += 2; depSafe += 2;

/* ---- Firebase distinction (critical) ---- */
const FIREBASE_OPTIONS = `class DefaultFirebaseOptions {
  static const FirebaseOptions android = FirebaseOptions(
    apiKey: 'AIzaSyDUMMYKEYFORTESTONLY1234567890',
    appId: '1:1234567890:android:abcdef',
    messagingSenderId: '1234567890',
    projectId: 'demo-app',
    storageBucket: 'demo-app.appspot.com',
  );
}`;
check("firebase public apiKey NOT hardcoded secret",
  lacks(FIREBASE_OPTIONS, "SRC-001", "lib/firebase_options.dart"),
  ids(FIREBASE_OPTIONS, "lib/firebase_options.dart").join(","));
check("firebase public config INFO observation",
  has(FIREBASE_OPTIONS, "FLUTTER-223", "lib/firebase_options.dart"));
check("firebase service account IS secret",
  has("class C { final creds = '{\"type\": \"service_account\", \"private_key\": \"-----BEGIN PRIVATE KEY-----xyz\"}'; }",
    "SRC-002"));

/* ---- parser / syntax ---- */
const MODERN = `
import 'dart:async';
import 'package:flutter/material.dart' show Widget, BuildContext;
export 'src/api.dart' hide internalHelper;
sealed class Shape { const Shape(); }
final class Circle extends Shape { final double radius; const Circle(this.radius); }
base class Base { void greet() {} }
mixin class Walker { void walk() {} }
enum Status { active(1), paused(2); final int code; const Status(this.code); }
extension StringX on String { String get shout => toUpperCase(); }
typedef JsonMap = Map<String, Object?>;
class Repo<T extends Object> {
  late final T value;
  final StreamController<T> _controller = StreamController<T>.broadcast();
  Stream<T> get stream => _controller.stream;
  Future<(int, String)> load({required String id, int retries = 3}) async {
    final (count, label) = (retries, id);
    final items = [for (var i = 0; i < count; i++) i, if (count > 0) 99, ...[1, 2]];
    final text = switch (count) { 0 => 'none', 1 => 'one', _ => 'many' };
    await for (final item in stream) { break; }
    return (items.length, '$label:$text');
  }
  void cascadeDemo(StringBuffer buffer) {
    buffer..write('a')..write('b');
  }
}
void main() async {
  final repo = Repo<String>();
  final result = await repo.load(id: 'x');
  final (n, s) = result;
}
`;
const modernUnit = parseDart(MODERN, "lib/modern.dart");
check("parser modern Dart declarations",
  modernUnit.declarations >= 8,
  `decl=${modernUnit.declarations}`);
check("parser modern Dart no recovery diagnostics",
  !modernUnit.diagnostics.some((d) =>
    d.message.includes("parser recovery")),
  JSON.stringify(modernUnit.diagnostics.slice(0, 3)));
check("parser Dart 3 hints",
  modernUnit.languageHints.some((h) => h.includes("records")) &&
  modernUnit.languageHints.some((h) => h.includes("sealed")),
  modernUnit.languageHints.join(";"));
check("parser imports show/hide",
  modernUnit.imports.includes("package:flutter/material.dart") &&
  modernUnit.imports.includes("src/api.dart"),
  modernUnit.imports.join(","));
const nullSafety = parseDart(
  "class C { late final String name; String? maybe; int f({required int x}) => x; }",
  "lib/ns.dart");
check("parser null safety hints",
  nullSafety.languageHints.some((h) => h.includes("null safety")),
  nullSafety.languageHints.join(";"));
const superParam = parseDart(
  "class A { A({required this.name}); final String name; }\nclass B extends A { B({required super.name}); }",
  "lib/sp.dart");
check("parser super parameters hint",
  superParam.languageHints.some((h) => h.includes("super")),
  superParam.languageHints.join(";"));
check("isDartSourceFile/isDartManifest/isDartConfigFile",
  isDartSourceFile("lib/main.dart") &&
  isDartManifest("pubspec.yaml") &&
  isDartManifest("pubspec.lock") &&
  isDartConfigFile("android/app/src/main/AndroidManifest.xml") &&
  isDartConfigFile("firestore.rules"));
check("dartVersionAffected",
  dartVersionAffected("1.2.0", "<1.2.1") &&
  !dartVersionAffected("1.2.1", "<1.2.1") &&
  dartVersionAffected("1.0.0", ">=0.9.0,<1.1.0"));

/* ---- secure sample: zero findings ---- */
const SECURE_APP = `
import 'dart:convert';
import 'dart:math';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

class UserRepository {
  final Database db;
  final FlutterSecureStorage storage;
  UserRepository(this.db, this.storage);

  Future<List<Map<String, Object?>>> findUser(String id) {
    return db.query('users', where: 'id = ?', whereArgs: [id]);
  }

  Future<void> saveSession(String token) {
    return storage.write(key: 'sessionToken', value: token);
  }

  String makeNonce() {
    final random = Random.secure();
    return List.generate(16, (_) => random.nextInt(256)).join('-');
  }

  Future<String> fetchProfile(String id) async {
    final response = await http.get(
      Uri.https('api.example.com', '/users/$id'),
    );
    if (response.statusCode != 200) {
      throw StateError('profile request failed');
    }
    final decoded = jsonDecode('{"ok": true}') as Map<String, Object?>;
    return decoded['ok'].toString();
  }
}

class HomePage extends StatelessWidget {
  const HomePage({super.key});
  @override
  Widget build(BuildContext context) {
    return const Scaffold(body: Center(child: Text('Welcome')));
  }
}
`;
const secureResult = analyzeDart(SECURE_APP, "lib/secure.dart");
check("secure sample zero findings",
  secureResult.findings.length === 0,
  secureResult.findings.map((f) =>
    `${f.ruleId}@${f.reference.line}`).join(","));

/* ---- taint / interprocedural / cross-file ---- */
const TAINT = `
import 'dart:io';
String buildPath(String name) => '/data/' + name;
class C {
  Future<String> read(String input) => File(buildPath(input)).readAsString();
  Future<void> openDeepLink(Uri uri) async {
    final target = uri.queryParameters['next'] ?? '';
    await launchUrl(Uri.parse(target));
  }
}
`;
check("taint interprocedural return + sink",
  has(TAINT, "DART-103"), ids(TAINT).join(","));
check("taint deep link source to launchUrl",
  has(TAINT, "DART-105"), ids(TAINT).join(","));
const sinkHelper = analyzeDartSpecs([
  F("lib/a.dart", `
import 'dart:io';
Future<String> readFile(String path) => File(path).readAsString();
class C {
  Future<String> load(String input) => readFile(input);
}`),
]);
check("taint sink-param summary",
  sinkHelper.specs.some((s) => s.ruleId === "DART-103"),
  sinkHelper.specs.map((s) => s.ruleId).join(","));
const crossFile = analyzeDartSpecs([
  F("lib/a.dart", "class A { final apiKey = 'sharedsecret12345'; }"),
  F("lib/b.dart", "class B { final apiKey = 'sharedsecret12345'; }"),
]);
check("cross-file shared secret",
  crossFile.specs.some((s) => s.ruleId === "SRC-XFILE"));
check("custom rule + suppression + disabled",
  (() => {
    const custom = analyzeDart("class C { void f() { dangerousCall(); } }",
      "lib/c.dart", { customRules: [{ id: "CUSTOM-1",
        pattern: "dangerousCall", severity: "HIGH" }] });
    const suppressed = analyzeDart(
      "class C { final apiKey = 'supersecret12345'; }",
      "lib/c.dart", { suppressions: [{ ruleId: "SRC-001",
        justification: "test fixture" }] });
    const disabled = analyzeDart(
      "class C { final apiKey = 'supersecret12345'; }",
      "lib/c.dart", { disabledRules: ["SRC-001"] });
    return custom.findings.some((f) => f.ruleId === "CUSTOM-1") &&
      !suppressed.findings.some((f) => f.ruleId === "SRC-001") &&
      !disabled.findings.some((f) => f.ruleId === "SRC-001");
  })());
check("secret evidence redacted",
  (() => {
    const r = analyzeDart(
      "class C { final apiKey = 'supersecret12345'; }", "lib/c.dart");
    return r.findings.every((f) =>
      !f.evidence.includes("supersecret12345") &&
      !f.explanation.en.includes("supersecret12345"));
  })());
check("malformed source labelled fallback path",
  (() => {
    const unit = parseDart("class {{{ broken !!!", "lib/bad.dart");
    return unit.diagnostics.length > 0;
  })());
check("oversized input caps tokens",
  (() => {
    const big = "class C { void f() { " + "x(); ".repeat(50000) + "} }";
    const unit = parseDart(big, "lib/big.dart");
    return unit.declarations >= 1;
  })());

/* ---- project integration ---- */
const projectFiles = [
  F("lib/main.dart", `
import 'package:flutter/material.dart';
class C {
  final apiKey = 'supersecret12345';
  Future<void> save(SharedPreferences prefs, String token) =>
      prefs.setString('authToken', token);
}`),
  F("pubspec.yaml", PUBSPEC_OK),
  F("pubspec.lock", LOCK_OK),
  F("android/app/src/main/AndroidManifest.xml", MANIFEST_BAD),
  F("ios/Runner/Info.plist", PLIST_BAD),
  F("firestore.rules",
    "service cloud.firestore { match /{document=**} { allow read, write: if true; } }"),
];
const project = analyzeDartProject(projectFiles);
const projectRuleIds = project.findings.map((f) => f.ruleId);
check("project source+config+dep findings",
  projectRuleIds.includes("SRC-001") &&
  projectRuleIds.includes("DART-112") &&
  projectRuleIds.includes("FLUTTER-201") &&
  projectRuleIds.includes("FLUTTER-209") &&
  projectRuleIds.includes("FLUTTER-222"),
  projectRuleIds.join(","));
check("project details platforms/frameworks",
  /Flutter/.test(project.details?.platforms ?? "") &&
  /Android/.test(project.details?.platforms ?? "") &&
  project.details?.dartRules === String(DART_RULES.length),
  JSON.stringify(project.details));
check("analyzeSource dart integration",
  (() => {
    const r = analyzeSource(
      "class C { final apiKey = 'supersecret12345'; }",
      "dart", "lib/c.dart");
    return r.findings.some((f) => f.ruleId === "SRC-001") &&
      r.details?.dartRules === String(DART_RULES.length) &&
      /Dart AST/.test(r.details?.method ?? "");
  })());
check("analyzeProject flutter integration",
  await (async () => {
    const r = await analyzeProject(
      projectFiles.map((f) => ({ name: f.filename, text: f.code })),
      { mode: "deep" });
    const got = r.findings.map((f) => f.ruleId);
    return got.includes("SRC-001") && got.includes("FLUTTER-201") &&
      r.details?.dartRules === String(DART_RULES.length);
  })());
check("analyzeDependencies pubspec integration",
  (() => {
    const r = analyzeDependencies([
      { name: "pubspec.yaml", text: pubspecWith("  http: any") },
      { name: "pubspec.lock", text: LOCK_OK },
    ]);
    return r.findings.some((f) => f.ruleId === "DEP-305");
  })());
check("registry dart rule count + method",
  (() => {
    const entry = ANALYZER_REGISTRY.find(
      (e) => e.languageId === "dart");
    return entry?.ruleCount === DART_RULES.length &&
      /Phase 52/.test(entry?.method ?? "") &&
      /not Dart Analyzer/.test(entry?.method ?? "");
  })());
check("research catalog dart family",
  builtinRuleCatalog().some((f) =>
    f.family === "DART" && f.count === DART_RULES.length));
check("i18n 16 AST languages BN+EN",
  UI2.toolSourceDesc.bn.includes("১৬") &&
  UI2.toolSourceDesc.en.includes("all 16 languages") &&
  UI2.toolSourceDesc.en.includes("Dart"));
check("sbom purl pub",
  buildPurl("Pub", "http", "1.2.0") === "pkg:pub/http@1.2.0");
check("dependency parse purls + flutter detection",
  (() => {
    const parsed = parseDartDependencies([
      F("pubspec.yaml", PUBSPEC_OK), F("pubspec.lock", LOCK_OK),
    ]);
    return parsed.flutterDetected &&
      parsed.dependencies.some((d) =>
        d.purl === "pkg:pub/http@1.2.0");
  })());
check("framework detection",
  detectDartFrameworks([parseDart(
    "import 'package:flutter/material.dart';\nimport 'package:dio/dio.dart';\nclass C { Dio dio = Dio(); }",
    "lib/f.dart")]).includes("Flutter"));

/* ---- reports ---- */
const reportResult = analyzeDartProject(projectFiles);
const sarif = JSON.parse(dartReportSarif(reportResult));
check("SARIF 2.1.0 structure",
  sarif.version === "2.1.0" &&
  sarif.runs[0].tool.driver.name.includes("Dart") &&
  sarif.runs[0].results.length === reportResult.findings.length &&
  sarif.runs[0].results.every((r) =>
    r.locations[0].physicalLocation.region.startLine >= 1));
check("JSON report",
  JSON.parse(dartReportJson(reportResult))
    .dartAnalyzerPackageVersion === "not used");
check("CSV report",
  dartReportCsv(reportResult).startsWith("ruleId,severity"));
check("HTML report",
  dartReportHtml(reportResult).includes("Dart &amp; Flutter"));
check("PDF report magic + xref",
  (() => {
    const pdf = dartReportPdf(reportResult);
    const text = new TextDecoder().decode(pdf);
    return text.startsWith("%PDF-1.4") &&
      text.includes("startxref") && text.includes("%%EOF");
  })());
check("report evidence redacted",
  !dartReportJson(reportResult).includes("supersecret12345") &&
  !dartReportHtml(reportResult).includes("supersecret12345"));

/* ---- benchmark / large project ---- */
const benchFiles = [];
for (let i = 0; i < 40; i++) {
  benchFiles.push(F(`lib/file${i}.dart`, `
import 'package:flutter/material.dart';
class Widget${i} extends StatelessWidget {
  const Widget${i}({super.key});
  Future<String> load(String id) async {
    final response = await http.get(Uri.https('api.example.com', '/items/$id'));
    return response.body;
  }
  @override
  Widget build(BuildContext context) => const Text('item ${i}');
}`));
}
benchFiles.push(F("pubspec.yaml", PUBSPEC_OK));
benchFiles.push(F("pubspec.lock", LOCK_OK));
const bench = benchmarkDart(benchFiles);
check("benchmark measured",
  bench.files === 42 && bench.loc > 400 &&
  bench.parseMs >= 0 && bench.analyzeMs >= 0 &&
  bench.dependencyMs >= 0,
  JSON.stringify(bench));
console.log(`benchmark: ${JSON.stringify(bench)}`);
console.log(
  `FP matrix: source ${sourcePos}/${FIXTURES.length} positive, ` +
  `${sourceSafe}/${FIXTURES.length} safe clean; ` +
  `config ${configPos}/${CONFIG_FIXTURES.length + 2} positive, ` +
  `${configSafe}/${CONFIG_FIXTURES.length + 2} safe clean; ` +
  `dependency ${depPos}/${DEP_FIXTURES.length + 2} positive, ` +
  `${depSafe}/${DEP_FIXTURES.length + 2} safe clean`);
console.log(
  `rules=${DART_RULES.length} cwe=${new Set(DART_RULES.map((r) => r.cwe)).size} ` +
  `categories=${new Set(DART_RULES.map((r) => r.category)).size}`);
check("every rule has fixture coverage",
  (() => {
    const covered = new Set([
      ...FIXTURES.map((f) => f[0]),
      ...CONFIG_FIXTURES.map((f) => f[0]),
      "FLUTTER-212", "FLUTTER-234",
      ...DEP_FIXTURES.map((f) => f[0]),
      "DEP-312", "DEP-313",
    ]);
    const missing = DART_RULES.map((r) => r.id)
      .filter((id) => !covered.has(id));
    if (missing.length) console.log("missing fixtures:", missing);
    return missing.length === 0;
  })());
check("rule metadata complete BN+EN",
  DART_RULES.every((r) => r.name.bn && r.name.en &&
    r.description.bn && r.description.en &&
    r.remediation.bn && r.remediation.en &&
    r.cwe.startsWith("CWE-") && r.owasp && r.version));

console.log(`\nPhase 52 Dart/Flutter: ${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log("FAILURES:");
  for (const f of failures) console.log(" -", f);
  process.exit(1);
}
