/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 51 — Professional Swift Analyzer tests.
// Every rule gets a positive fixture (must flag) and a safe
// fixture (must NOT flag that rule). Samples are analyzed
// statically and never executed; Package.swift, build scripts
// and CocoaPods hooks never run, dependencies never install.
import {
  SWIFT_RULES, parseSwift, analyzeSwift, analyzeSwiftProject,
  analyzeSwiftSpecs, analyzeSwiftDependencySpecs,
  analyzeSwiftConfigSpecs, parseSwiftDependencies,
  isSwiftManifest, isSwiftConfigFile, isSwiftSourceFile,
  swiftVersionAffected, swiftReportSarif, swiftReportCsv,
  swiftReportHtml, swiftReportJson, swiftReportPdf,
  benchmarkSwift, detectSwiftFrameworks,
} from "./dist/swift.js";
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
const ids = (code, name = "Input.swift", options) =>
  analyzeSwift(code, name, options).findings.map((f) => f.ruleId);
const has = (code, rule, name) => ids(code, name).includes(rule);
const lacks = (code, rule, name) => !ids(code, name).includes(rule);
const depIds = (files, options) =>
  analyzeSwiftDependencySpecs(files, options).specs
    .map((f) => f.ruleId);
const cfgIds = (files, options, units) =>
  analyzeSwiftConfigSpecs(files, options, units)
    .map((f) => f.ruleId);
const projIds = (files, options) =>
  analyzeSwiftProject(files, options).findings.map((f) => f.ruleId);
const plist = (inner) =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n${inner}\n</dict>\n</plist>`;
const F = (filename, code) => ({ filename, code });

const CHALLENGE_BAD = `import Foundation
class Delegate: NSObject, URLSessionDelegate {
  func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
  }
}`;
const CHALLENGE_OK = `import Foundation
class Delegate: NSObject, URLSessionDelegate {
  func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    var error: CFError?
    if let trust = challenge.protectionSpace.serverTrust,
       SecTrustEvaluateWithError(trust, &error) {
      completionHandler(.performDefaultHandling, nil)
    } else {
      completionHandler(.cancelAuthenticationChallenge, nil)
    }
  }
}`;
const CHALLENGE_REVIEW = `import Foundation
class Delegate: NSObject, URLSessionDelegate {
  func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    completionHandler(.performDefaultHandling, nil)
  }
}`;
const KEYCHAIN_QUERY = (accessible, accessControl) =>
  `import Foundation
struct Store {
  func save(token: String) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrAccount as String: "authToken",
      kSecAttrAccessible as String: ${accessible},${accessControl ? `
      kSecAttrAccessControl as String: accessControl,` : ""}
      kSecValueData as String: Data(token.utf8),
    ]
    let status = SecItemAdd(query as CFDictionary, nil)
    print(status)
  }
}`;

/* ---- per-rule source fixtures: [rule, vulnerable, safe] ---- */
const FIXTURES = [
  ["SRC-001",
    'struct C { let apiKey = "supersecret12345" }',
    'import Foundation\nstruct C { func load() -> String { ProcessInfo.processInfo.environment["API_KEY"] ?? "" } }'],
  ["SRC-002",
    'struct C { let material = "-----BEGIN PRIVATE KEY-----abc123" }',
    'struct C { let material = "public key identifier" }'],
  ["SRC-013",
    "import CryptoKit\nstruct C { func h(data: Data) -> Data { Data(Insecure.MD5.hash(data: data)) } }",
    "import CryptoKit\nstruct C { func h(data: Data) -> Data { Data(SHA256.hash(data: data)) } }"],
  ["SRC-034", CHALLENGE_BAD, CHALLENGE_OK],
  ["SRC-120", CHALLENGE_REVIEW, CHALLENGE_OK],
  ["SRC-121",
    'import WebKit\nstruct C { func f(webView: WKWebView, input: String) { webView.evaluateJavaScript("go(\'\\(input)\')") } }',
    'import WebKit\nstruct C { func f(webView: WKWebView) { webView.evaluateJavaScript("go()") } }'],
  ["SRC-122",
    "import Foundation\nstruct C { func f(data: Data) -> Any? { NSKeyedUnarchiver.unarchiveObject(with: data) } }",
    "import Foundation\nstruct C { func f(data: Data) throws -> NSString? { try NSKeyedUnarchiver.unarchivedObject(ofClass: NSString.self, from: data) } }"],
  ["SRC-123",
    "struct C { func make() -> UInt32 { let token = arc4random(); return token } }",
    "import Foundation\nstruct C { func make() -> [UInt8] { var bytes = [UInt8](repeating: 0, count: 32); SecRandomCopyBytes(kSecRandomDefault, 32, &bytes); return bytes } }"],
  ["SW-101",
    'struct Repo { let db: Database; func find(input: String) { db.execute(sql: "SELECT * FROM users WHERE id = \\(input)") } }',
    'struct Repo { let db: Database; func find(input: String) { db.execute(sql: "SELECT * FROM users WHERE id = ?", arguments: [input]) } }'],
  ["SW-102",
    "import Foundation\nstruct C { func run(input: String) { let process = Process(); process.launchPath = input; process.launch() } }",
    'import Foundation\nstruct C { func run() { let process = Process(); process.executableURL = URL(fileURLWithPath: "/bin/ls"); process.arguments = ["-la"]; try? process.run() } }'],
  ["SW-103",
    "import Foundation\nstruct C { func read(input: String) throws -> String { try String(contentsOfFile: input) } }",
    'import Foundation\nstruct C { func read(input: String) throws -> String { let url = URL(fileURLWithPath: "/tmp/base").appendingPathComponent(input.lastPathComponent); return try String(contentsOf: url) } }'],
  ["SW-104",
    "import UIKit\nstruct C { func open(input: String) { UIApplication.shared.open(URL(string: input)!) } }",
    'import UIKit\nstruct C { func open() { UIApplication.shared.open(URL(string: "https://example.com")!) } }'],
  ["SW-105",
    "import Foundation\nstruct C { func fetch(input: String) async throws -> Data { try await URLSession.shared.data(from: URL(string: input)!).0 } }",
    'import Foundation\nstruct C { func fetch() async throws -> Data { try await URLSession.shared.data(from: URL(string: "https://api.example.com")!).0 } }'],
  ["SW-106",
    'struct C { let endpoint = "http://api.example.com/v1" }',
    'struct C { let endpoint = "https://api.example.com/v1" }'],
  ["SW-107",
    `import Foundation
class D: NSObject, URLSessionTaskDelegate {
  func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
    completionHandler(request)
  }
}`,
    `import Foundation
class D: NSObject, URLSessionTaskDelegate {
  func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
    guard request.url?.scheme == "https" else { completionHandler(nil); return }
    completionHandler(request)
  }
}`],
  ["SW-108",
    'struct C { func check(input: String) -> Bool { input.hasPrefix("https://api.example.com") } }',
    'import Foundation\nstruct C { func check(input: String) -> Bool { URLComponents(string: input)?.host == "api.example.com" } }'],
  ["SW-109",
    'struct C { func f(token: String) { print("auth token \\(token)") } }',
    'struct C { func f() { print("hello") } }'],
  ["SW-110",
    "struct C { func make() -> Int { let otpCode = Int.random(in: 100000...999999); return otpCode } }",
    "struct C { func roll() -> Int { let dice = Int.random(in: 1...6); return dice } }"],
  ["SW-111",
    "import CommonCrypto\nstruct C { func enc(data: Data, key: Data) { var out = [UInt8](repeating: 0, count: 64); var moved = 0; CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionECBMode, [UInt8](key), key.count, nil, [UInt8](data), data.count, &out, out.count, &moved) } }",
    "import CryptoKit\nstruct C { func enc(data: Data, key: SymmetricKey) throws -> Data { try AES.GCM.seal(data, using: key).combined! } }"],
  ["SW-112",
    "import CommonCrypto\nstruct C { func enc(data: Data, key: Data) { var out = [UInt8](repeating: 0, count: 64); var moved = 0; CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, [UInt8](key), key.count, iv: Data(repeating: 0, count: 16), [UInt8](data), data.count, &out, out.count, &moved) } }",
    "import CommonCrypto\nstruct C { func enc(data: Data, key: Data, iv: Data) { var out = [UInt8](repeating: 0, count: 64); var moved = 0; CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, [UInt8](key), key.count, iv: iv, [UInt8](data), data.count, &out, out.count, &moved) } }"],
  ["SW-113",
    "import CryptoKit\nstruct C { func enc(data: Data, key: SymmetricKey) throws -> Data { let nonce = try AES.GCM.Nonce(data: Data(repeating: 0, count: 12)); return try AES.GCM.seal(data, using: key, nonce: nonce).combined! } }",
    "import CryptoKit\nstruct C { func enc(data: Data, key: SymmetricKey) throws -> Data { try AES.GCM.seal(data, using: key).combined! } }"],
  ["SW-114",
    'import CryptoKit\nstruct C { let key = SymmetricKey(data: Data(base64Encoded: "aGVsbG8td29ybGQta2V5LW1hdGVyaWFs")!) }',
    "import CryptoKit\nstruct C { let key = SymmetricKey(size: .bits256) }"],
  ["SW-115",
    "import CryptoKit\nstruct C { func hash(password: String) -> Data { Data(SHA256.hash(data: Data(password.utf8))) } }",
    "import CommonCrypto\nstruct C { func hash(password: String, salt: Data) { var key = [UInt8](repeating: 0, count: 32); CCKeyDerivationPBKDF(kCCPBKDF2, password, password.count, [UInt8](salt), salt.count, kCCPRFHmacAlgSHA256, 600000, &key, key.count) } }"],
  ["SW-116",
    "import CommonCrypto\nstruct C { func hash(password: String, salt: Data) { var key = [UInt8](repeating: 0, count: 32); CCKeyDerivationPBKDF(kCCPBKDF2, password, password.count, [UInt8](salt), salt.count, kCCPRFHmacAlgSHA256, 1000, &key, key.count) } }",
    "import CommonCrypto\nstruct C { func hash(password: String, salt: Data) { var key = [UInt8](repeating: 0, count: 32); CCKeyDerivationPBKDF(kCCPBKDF2, password, password.count, [UInt8](salt), salt.count, kCCPRFHmacAlgSHA256, 600000, &key, key.count) } }"],
  ["SW-117",
    "import Foundation\nstruct C { func verify(key: SecKey, data: Data, signature: Data) { SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, signature as CFData, nil); grant() } func grant() {} }",
    "import Foundation\nstruct C { func verify(key: SecKey, data: Data, signature: Data) { if SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, signature as CFData, nil) { grant() } } func grant() {} }"],
  ["SW-118",
    "struct C { func f() { let p = UnsafeMutablePointer<Int>.allocate(capacity: 4); p.initialize(to: 1); print(p.pointee) } }",
    "struct C { func f() { let p = UnsafeMutablePointer<Int>.allocate(capacity: 4); defer { p.deallocate() }; p.initialize(to: 1); print(p.pointee) } }"],
  ["SW-119",
    "import Foundation\nstruct C { func copy(dst: UnsafeMutableRawPointer, src: UnsafeRawPointer, input: Int) { memcpy(dst, src, input) } }",
    "import Foundation\nstruct C { func copy(dst: UnsafeMutableRawPointer, src: UnsafeRawPointer) { memcpy(dst, src, 16) } }"],
  ["SW-120",
    "struct C { func f(obj: AnyObject) -> UnsafeMutableRawPointer { Unmanaged.passUnretained(obj).toOpaque() } }",
    "struct C { func f(obj: AnyObject) -> UnsafeMutableRawPointer { Unmanaged.passRetained(obj).toOpaque() } }"],
  ["SW-121",
    "import Foundation\nstruct C { func f(input: String) -> URL { URL(string: input)! } }",
    'import Foundation\nstruct C { func f() -> URL { URL(string: "https://example.com")! } }'],
  ["SW-122",
    "import Foundation\nstruct C { func f(data: Data) throws -> Any { try PropertyListSerialization.propertyList(from: data, options: [], format: nil) } }",
    "import Foundation\nstruct Model: Decodable { let name: String }\nstruct C { func f(data: Data) throws -> Model { try JSONDecoder().decode(Model.self, from: data) } }"],
  ["SW-123",
    `class VC { var onDone: (() -> Void)?; var title = ""
  func setup() { onDone = { self.title = "x" } } }`,
    `class VC { var onDone: (() -> Void)?; var title = ""
  func setup() { onDone = { [weak self] in self?.title = "x" } } }`],
  ["SW-124",
    "protocol Delegate: AnyObject {}\nclass VC { unowned var delegate: Delegate? }",
    "protocol Delegate: AnyObject {}\nclass VC { weak var delegate: Delegate? }"],
  ["SW-125",
    'import Foundation\nstruct C { func f() -> URL { URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("cache.tmp") } }',
    'import Foundation\nstruct C { func f() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".tmp") } }'],
  ["SW-126",
    "import Foundation\nstruct C { func f(data: Data) { FileManager.default.createFile(atPath: \"/tmp/secret.txt\", contents: data, attributes: [.protectionKey: FileProtectionType.none]) } }",
    "import Foundation\nstruct C { func f(data: Data) { FileManager.default.createFile(atPath: \"/tmp/secret.txt\", contents: data, attributes: [.protectionKey: FileProtectionType.complete]) } }"],
  ["SW-127",
    'import Foundation\nstruct C { func save(token: String) { UserDefaults.standard.set(token, forKey: "authToken") } }',
    'import Foundation\nstruct C { func save(theme: String) { UserDefaults.standard.set(theme, forKey: "theme") } }'],
  ["SW-128",
    KEYCHAIN_QUERY("kSecAttrAccessibleAlways", true),
    KEYCHAIN_QUERY("kSecAttrAccessibleWhenUnlockedThisDeviceOnly", true)],
  ["SW-129",
    KEYCHAIN_QUERY("kSecAttrAccessibleWhenUnlockedThisDeviceOnly", false),
    KEYCHAIN_QUERY("kSecAttrAccessibleWhenUnlockedThisDeviceOnly", true)],
  ["SW-130",
    `import Foundation
struct Store { func save(query: [String: Any]) { SecItemAdd(query as CFDictionary, nil) } }`,
    `import Foundation
struct Store { func save(query: [String: Any]) { let status = SecItemAdd(query as CFDictionary, nil); guard status == errSecSuccess else { return }; print("saved") } }`],
  ["SW-131",
    'import LocalAuthentication\nstruct C { func pay() { let context = LAContext(); context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Confirm payment") { ok, _ in print(ok) } } }',
    'import LocalAuthentication\nstruct C { func pay() { let context = LAContext(); context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Confirm payment") { ok, _ in print(ok) } } }'],
  ["SW-132",
    "import LocalAuthentication\nstruct C { func f() { let context = LAContext(); context.touchIDAuthenticationAllowableReuseDuration = 300 } }",
    "import LocalAuthentication\nstruct C { func f() { let context = LAContext(); context.touchIDAuthenticationAllowableReuseDuration = 0 } }"],
  ["SW-133",
    "import UIKit\nstruct C { func copy(token: String) { UIPasteboard.general.string = token } }",
    'import UIKit\nstruct C { func copy() { UIPasteboard.general.string = "hello" } }'],
  ["SW-134",
    `import SwiftUI
struct V: View { var body: some View { Text("x").onOpenURL { url in handle(url) } }
  func handle(_ url: URL) { print(url) } }`,
    `import SwiftUI
struct V: View { var body: some View { Text("x").onOpenURL { url in guard url.host == "example.com" else { return }; handle(url) } }
  func handle(_ url: URL) { print(url) } }`],
  ["SW-135",
    `import WebKit
class H: NSObject, WKScriptMessageHandler {
  func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) { print(message.body) }
}`,
    `import WebKit
class H: NSObject, WKScriptMessageHandler {
  func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
    guard message.frameInfo.isMainFrame else { return }
    print(message.body)
  }
}`],
  ["SW-136",
    "import WebKit\nstruct C { func f(webView: WKWebView, input: String) { webView.loadHTMLString(input, baseURL: nil) } }",
    'import WebKit\nstruct C { func f(webView: WKWebView) { webView.loadHTMLString("<b>hi</b>", baseURL: nil) } }'],
  ["SW-137",
    "import Foundation\nstruct C { func f() { let config = URLSessionConfiguration.default; config.tlsMinimumSupportedProtocolVersion = .TLSv11 } }",
    "import Foundation\nstruct C { func f() { let config = URLSessionConfiguration.default; config.tlsMinimumSupportedProtocolVersion = .TLSv12 } }"],
  ["SW-138",
    "import Foundation\nstruct C { func f(trust: SecTrust) { SecTrustEvaluate(trust, nil); proceed() } func proceed() {} }",
    "import Foundation\nstruct C { func f(trust: SecTrust) { if SecTrustEvaluate(trust, nil) { proceed() } } func proceed() {} }"],
  ["SW-139",
    "import Foundation\nstruct C { let sessionToken = UUID().uuidString }",
    "import Foundation\nstruct C { let sessionToken = TokenFactory.make() }\nstruct TokenFactory { static func make() -> String { \"x\" } }"],
  ["SW-140",
    'import Foundation\nstruct C { func save(keyData: Data) { UserDefaults.standard.set(keyData, forKey: "encryptionKey") } }',
    'import Foundation\nstruct C { func save(theme: String) { UserDefaults.standard.set(theme, forKey: "theme") } }'],
  ["SW-141",
    "struct Cache { nonisolated(unsafe) static var store: [String: String] = [:] }",
    "struct Cache { static let store: [String: String] = [:] }"],
  ["SW-142",
    "final class Cache: @unchecked Sendable { var store: [String: String] = [:] }",
    "final class Cache: Sendable { let store: [String: String] = [:] }"],
  ["SW-143",
    "import Foundation\n@MainActor struct C { func wait(semaphore: DispatchSemaphore) { semaphore.wait() } }",
    "import Foundation\nstruct C { func wait(semaphore: DispatchSemaphore) { semaphore.wait() } }"],
  ["SW-144",
    "import Foundation\nstruct Model: Decodable { let name: String }\nstruct C { func f(data: Data) -> Model { try! JSONDecoder().decode(Model.self, from: data) } }",
    "import Foundation\nstruct Model: Decodable { let name: String }\nstruct C { func f(data: Data) throws -> Model { try JSONDecoder().decode(Model.self, from: data) } }"],
  ["SW-145",
    "struct C { func f(index: Int, items: [String]) -> String { items[index] } }",
    'struct C { func f(index: Int, items: [String]) -> String { guard items.indices.contains(index) else { return "" }; return items[index] } }'],
  ["SW-146",
    "struct C { func f(count: Int) { let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: count); defer { buffer.deallocate() }; print(buffer) } }",
    "struct C { func f(count: Int) { let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: min(count, 4096)); defer { buffer.deallocate() }; print(buffer) } }"],
  ["SW-147",
    "import Foundation\nstruct C { func f(dst: UnsafeMutablePointer<CChar>, src: UnsafePointer<CChar>) { strcpy(dst, src) } }",
    "import Foundation\nstruct C { func f(src: UnsafePointer<CChar>) -> String { String(cString: src) } }"],
  ["SW-148",
    "import Foundation\nstruct C { func f(input: String) -> AnyClass? { NSClassFromString(input) } }",
    'import Foundation\nstruct C { func f() -> AnyClass? { NSClassFromString("MyApp.MyClass") } }'],
  ["SW-149",
    "import Foundation\nstruct C { func f(parser: XMLParser) { parser.shouldResolveExternalEntities = true } }",
    "import Foundation\nstruct C { func f(parser: XMLParser) { parser.shouldResolveExternalEntities = false } }"],
  ["SW-150",
    'import Foundation\nstruct C { func f(input: String) -> NSPredicate { NSPredicate(format: "name == \'\\(input)\'") } }',
    'import Foundation\nstruct C { func f(input: String) -> NSPredicate { NSPredicate(format: "name == %@", argumentArray: [input]) } }'],
  ["SW-151",
    "import JavaScriptCore\nstruct C { func f(context: JSContext, input: String) { context.evaluateScript(input) } }",
    'import JavaScriptCore\nstruct C { func f(context: JSContext) { context.evaluateScript("1 + 1") } }'],
  ["SW-152",
    'struct C { func f(token: String) -> String { "https://api.example.com/me?access_token=\\(token)" } }',
    'import Foundation\nstruct C { func f(token: String, url: URL) -> URLRequest { var request = URLRequest(url: url); request.setValue("Bearer \\(token)", forHTTPHeaderField: "Authorization"); return request } }'],
  ["SW-153",
    "import Foundation\nstruct C { func make() { let attrs: [String: Any] = [kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave, kSecAttrAccessible as String: kSecAttrAccessibleAlways]; var error: Unmanaged<CFError>?; SecKeyCreateRandomKey(attrs as CFDictionary, &error) } }",
    "import Foundation\nstruct C { func make() { let attrs: [String: Any] = [kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave, kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]; var error: Unmanaged<CFError>?; SecKeyCreateRandomKey(attrs as CFDictionary, &error) } }"],
  ["SW-154",
    'import WebKit\nstruct C { func f(webView: WKWebView) { webView.load(URLRequest(url: URL(string: "http://example.com")!)) } }',
    'import WebKit\nstruct C { func f(webView: WKWebView) { webView.load(URLRequest(url: URL(string: "https://example.com")!)) } }'],
  ["SW-155",
    "struct C { func check(password: String, input: String) -> Bool { password == input } }",
    "struct C { func check(passwordHash: String, inputHash: String) -> Bool { constantTimeEqual(passwordHash, inputHash) } func constantTimeEqual(_ a: String, _ b: String) -> Bool { a.count == b.count } }"],
  ["SW-156",
    'import Foundation\nstruct C { func make(token: String) -> HTTPCookie? { HTTPCookie(properties: [.name: "session", .value: token, .domain: "example.com", .path: "/"]) } }',
    'import Foundation\nstruct C { func make(token: String) -> HTTPCookie? { HTTPCookie(properties: [.name: "session", .value: token, .domain: "example.com", .path: "/", .secure: true]) } }'],
  ["SW-157",
    "import Foundation\nstruct C { func f(input: String) throws { try FileManager.default.removeItem(at: URL(fileURLWithPath: input)) } }",
    'import Foundation\nstruct C { func f() throws { try FileManager.default.removeItem(at: URL(fileURLWithPath: "/tmp/cache.txt")) } }'],
  ["SW-158",
    'struct C { let endpoint = "https://admin:secretpass@api.example.com" }',
    'struct C { let endpoint = "https://api.example.com" }'],
];

let sourcePos = 0;
let sourceSafeClean = 0;
for (const [rule, vuln, safe] of FIXTURES) {
  const flagged = has(vuln, rule);
  const clean = lacks(safe, rule);
  if (flagged) sourcePos++;
  if (clean) sourceSafeClean++;
  check(`fixture ${rule} positive flags`, flagged,
    JSON.stringify(ids(vuln)));
  check(`fixture ${rule} safe clean`, clean,
    JSON.stringify(ids(safe)));
}

/* ---- config fixtures: [rule, vulnerableFiles, safeFiles] ---- */
const ATS = (inner) =>
  `<key>NSAppTransportSecurity</key><dict>${inner}</dict>`;
const CFG_FIXTURES = [
  ["SRC-124",
    [F("Info.plist", plist(ATS(
      "<key>NSAllowsArbitraryLoads</key><true/>")))],
    [F("Info.plist", plist(ATS(
      "<key>NSAllowsArbitraryLoads</key><false/>")) )]],
  ["IOS-201",
    [F("Info.plist", plist(ATS(
      "<key>NSExceptionDomains</key><dict><key>legacy.example.com</key><dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict></dict>")))],
    [F("Info.plist", plist(ATS(
      "<key>NSExceptionDomains</key><dict><key>legacy.example.com</key><dict><key>NSIncludesSubdomains</key><true/></dict></dict>")) )]],
  ["IOS-202",
    [F("Info.plist", plist(
      "<key>UIFileSharingEnabled</key><true/>"))],
    [F("Info.plist", plist(
      "<key>UIFileSharingEnabled</key><false/>"))]],
  ["IOS-203",
    [F("Info.plist", plist(
      "<key>UIFileSharingEnabled</key><true/>" +
      "<key>LSSupportsOpeningDocumentsInPlace</key><true/>"))],
    [F("Info.plist", plist(
      "<key>UIFileSharingEnabled</key><true/>" +
      "<key>LSSupportsOpeningDocumentsInPlace</key><false/>"))]],
  ["IOS-204",
    [F("Info.plist", plist(
      "<key>CFBundleURLTypes</key><array><dict>" +
      "<key>CFBundleURLSchemes</key><array><string>myapp</string></array>" +
      "</dict></array>"))],
    [F("Info.plist", plist(
      "<key>CFBundleName</key><string>MyApp</string>"))]],
  ["IOS-205",
    [F("App.entitlements", plist(
      "<key>get-task-allow</key><true/>"))],
    [F("App.entitlements", plist(
      "<key>get-task-allow</key><false/>"))]],
  ["IOS-206",
    [F("App.entitlements", plist(
      "<key>com.apple.security.app-sandbox</key><false/>"))],
    [F("App.entitlements", plist(
      "<key>com.apple.security.app-sandbox</key><true/>"))]],
  ["IOS-207",
    [F("project.pbxproj",
      "buildSettings = { ENABLE_HARDENED_RUNTIME = NO; };")],
    [F("project.pbxproj",
      "buildSettings = { ENABLE_HARDENED_RUNTIME = YES; };")]],
  ["IOS-208",
    [F("App.entitlements", plist(
      "<key>keychain-access-groups</key><array>" +
      "<string>$(AppIdentifierPrefix)*</string></array>"))],
    [F("App.entitlements", plist(
      "<key>keychain-access-groups</key><array>" +
      "<string>$(AppIdentifierPrefix)com.example.app</string></array>"))]],
  ["IOS-211",
    [F("App.entitlements", plist(
      "<key>com.apple.developer.default-data-protection</key>" +
      "<string>NSFileProtectionNone</string>"))],
    [F("App.entitlements", plist(
      "<key>com.apple.developer.default-data-protection</key>" +
      "<string>NSFileProtectionComplete</string>"))]],
  ["IOS-212",
    [F("App.entitlements", plist(
      "<key>com.apple.developer.associated-domains</key><array>" +
      "<string>applinks:*.example.com</string></array>"))],
    [F("App.entitlements", plist(
      "<key>com.apple.developer.associated-domains</key><array>" +
      "<string>applinks:example.com</string></array>"))]],
  ["IOS-213",
    [F("project.pbxproj",
      "IPHONEOS_DEPLOYMENT_TARGET = 12.0;")],
    [F("project.pbxproj",
      "IPHONEOS_DEPLOYMENT_TARGET = 16.0;")]],
  ["IOS-214",
    [F("project.pbxproj", "SWIFT_VERSION = 4.2;")],
    [F("project.pbxproj", "SWIFT_VERSION = 5.9;")]],
  ["IOS-215",
    [F("project.pbxproj",
      'shellScript = "curl https://example.com/tool | sh";')],
    [F("project.pbxproj",
      "buildSettings = { SWIFT_VERSION = 5.9; };")]],
  ["IOS-216",
    [F("project.pbxproj", "ENABLE_BITCODE = YES;")],
    [F("project.pbxproj", "SWIFT_VERSION = 5.9;")]],
  ["IOS-217",
    [F("Info.plist", plist(ATS(
      "<key>NSAllowsArbitraryLoadsInWebContent</key><true/>")))],
    [F("Info.plist", plist(ATS(
      "<key>NSAllowsArbitraryLoadsInWebContent</key><false/>")) )]],
  ["IOS-219",
    [F("App.entitlements", plist(
      "<key>com.apple.security.cs.allow-jit</key><true/>"))],
    [F("App.entitlements", plist(
      "<key>com.apple.security.cs.allow-jit</key><false/>"))]],
];
let cfgPos = 0;
let cfgSafeClean = 0;
for (const [rule, vuln, safe] of CFG_FIXTURES) {
  const flagged = cfgIds(vuln).includes(rule);
  const clean = !cfgIds(safe).includes(rule);
  if (flagged) cfgPos++;
  if (clean) cfgSafeClean++;
  check(`config fixture ${rule} positive flags`, flagged,
    JSON.stringify(cfgIds(vuln)));
  check(`config fixture ${rule} safe clean`, clean,
    JSON.stringify(cfgIds(safe)));
}

/* ---- code/config correlation fixtures (project level) ---- */
const CORR_FIXTURES = [
  ["IOS-209",
    [F("App.swift",
       "import CoreLocation\nstruct C { let manager = CLLocationManager() }"),
     F("Info.plist", plist(
       "<key>CFBundleName</key><string>App</string>"))],
    [F("App.swift",
       "import CoreLocation\nstruct C { let manager = CLLocationManager() }"),
     F("Info.plist", plist(
       "<key>NSLocationWhenInUseUsageDescription</key>" +
       "<string>Show nearby places</string>"))]],
  ["IOS-210",
    [F("App.swift",
       'import Foundation\nstruct C { func f() { UserDefaults.standard.set("dark", forKey: "theme") } }'),
     F("PrivacyInfo.xcprivacy", plist(
       "<key>NSPrivacyTracking</key><false/>"))],
    [F("App.swift",
       'import Foundation\nstruct C { func f() { UserDefaults.standard.set("dark", forKey: "theme") } }'),
     F("PrivacyInfo.xcprivacy", plist(
       "<key>NSPrivacyAccessedAPITypes</key><array><dict>" +
       "<key>NSPrivacyAccessedAPIType</key>" +
       "<string>NSPrivacyAccessedAPICategoryUserDefaults</string>" +
       "<key>NSPrivacyAccessedAPITypeReasons</key>" +
       "<array><string>CA92.1</string></array></dict></array>"))]],
  ["IOS-218",
    [F("App.swift",
       "import CryptoKit\nstruct C { func h(data: Data) -> Data { Data(SHA256.hash(data: data)) } }"),
     F("Info.plist", plist(
       "<key>ITSAppUsesNonExemptEncryption</key><false/>"))],
    [F("App.swift",
       "import CryptoKit\nstruct C { func h(data: Data) -> Data { Data(SHA256.hash(data: data)) } }"),
     F("Info.plist", plist(
       "<key>ITSAppUsesNonExemptEncryption</key><true/>"))]],
  ["IOS-220",
    [F("App.swift",
       `import SwiftUI
struct V: View { var body: some View { Text("x").onOpenURL { url in guard url.host == "example.com" else { return }; print(url) } } }`),
     F("App.entitlements", plist(
       "<key>com.apple.security.app-sandbox</key><true/>"))],
    [F("App.swift",
       `import SwiftUI
struct V: View { var body: some View { Text("x").onOpenURL { url in guard url.host == "example.com" else { return }; print(url) } } }`),
     F("App.entitlements", plist(
       "<key>com.apple.developer.associated-domains</key><array>" +
       "<string>applinks:example.com</string></array>"))]],
];
for (const [rule, vuln, safe] of CORR_FIXTURES) {
  const flagged = projIds(vuln).includes(rule);
  const clean = !projIds(safe).includes(rule);
  if (flagged) cfgPos++;
  if (clean) cfgSafeClean++;
  check(`correlation fixture ${rule} positive flags`, flagged,
    JSON.stringify(projIds(vuln)));
  check(`correlation fixture ${rule} safe clean`, clean,
    JSON.stringify(projIds(safe)));
}

/* ---- dependency fixtures ---- */
const PKG = (dep) =>
  `// swift-tools-version: 5.9\nimport PackageDescription\n` +
  `let package = Package(name: "App", dependencies: [${dep}])`;
const LOCK = (version) =>
  `PODS:\n  - Alamofire (${version})\n\nDEPENDENCIES:\n  - Alamofire (~> 5.8)\n`;
const DEP_FIXTURES = [
  ["DEP-301",
    [F("Package.swift", PKG(
      '.package(url: "https://github.com/apple/swift-argument-parser", branch: "main")'))],
    [F("Package.swift", PKG(
      '.package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.0")')),
     F("Package.resolved", '{"pins":[]}')],
    undefined],
  ["DEP-302",
    [F("Package.swift", PKG(
      '.package(url: "https://github.com/apple/swift-argument-parser")'))],
    [F("Package.swift", PKG(
      '.package(url: "https://github.com/apple/swift-argument-parser", exact: "1.2.0")')),
     F("Package.resolved", '{"pins":[]}')],
    undefined],
  ["DEP-303",
    [F("Package.swift", PKG(
      '.package(url: "http://github.com/apple/swift-argument-parser", from: "1.2.0")'))],
    [F("Package.swift", PKG(
      '.package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.0")')),
     F("Package.resolved", '{"pins":[]}')],
    undefined],
  ["DEP-304",
    [F("Package.swift",
       '// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: "App", targets: [.binaryTarget(name: "Lib", url: "https://example.com/lib.zip")])')],
    [F("Package.swift",
       '// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: "App", targets: [.binaryTarget(name: "Lib", url: "https://example.com/lib.zip", checksum: "abc123")])')],
    undefined],
  ["DEP-305",
    [F("Podfile",
       "pod 'LocalLib', :git => 'https://github.com/example/LocalLib.git'")],
    [F("Podfile", "pod 'Alamofire', '~> 5.8'")],
    undefined],
  ["DEP-306",
    [F("Podfile",
       "pod 'Alamofire', '~> 5.8'\npost_install do |installer|\nend")],
    [F("Podfile", "pod 'Alamofire', '~> 5.8'")],
    undefined],
  ["DEP-307",
    [F("Package.swift", PKG(
      '.package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.0")'))],
    [F("Package.swift", PKG(
      '.package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.0")')),
     F("Package.resolved", '{"pins":[]}')],
    undefined],
  ["DEP-308",
    [F("Cartfile", 'github "Alamofire/Alamofire" "main"')],
    [F("Cartfile", 'github "Alamofire/Alamofire" ~> 5.8')],
    undefined],
  ["DEP-309",
    [F("Podfile.lock", LOCK("5.8.0"))],
    [F("Podfile.lock", LOCK("5.9.1"))],
    { intel: [{ package: "Alamofire", affected: "<5.9.0",
      id: "GHSA-TEST-0001", title: "labelled test advisory",
      severity: "HIGH", source: "imported test intel",
      published: "2026-12-01", fixedVersion: "5.9.0" }] }],
  ["DEP-310",
    [F("Podfile.lock", LOCK("5.8.0"))],
    [F("Podfile.lock", LOCK("5.9.1"))],
    { intel: [{ package: "Alamofire", latestVersion: "5.9.1",
      source: "imported test metadata" }] }],
  ["DEP-311",
    [F("Podfile",
       "source 'https://specs.example.com/'\npod 'Alamofire', '~> 5.8'")],
    [F("Podfile",
       "source 'https://cdn.cocoapods.org/'\npod 'Alamofire', '~> 5.8'")],
    undefined],
  ["DEP-312",
    [F("Package.resolved", JSON.stringify({ pins: [{
      identity: "swift-argument-parser",
      location: "https://github.com/apple/swift-argument-parser",
      state: { branch: "main", revision: "abc123" } }] }))],
    [F("Package.resolved", JSON.stringify({ pins: [{
      identity: "swift-argument-parser",
      location: "https://github.com/apple/swift-argument-parser",
      state: { version: "1.2.0", revision: "abc123" } }] }))],
    undefined],
];
let depPos = 0;
let depSafeClean = 0;
for (const [rule, vuln, safe, options] of DEP_FIXTURES) {
  const flagged = depIds(vuln, options).includes(rule);
  const clean = !depIds(safe, options).includes(rule);
  if (flagged) depPos++;
  if (clean) depSafeClean++;
  check(`dependency fixture ${rule} positive flags`, flagged,
    JSON.stringify(depIds(vuln, options)));
  check(`dependency fixture ${rule} safe clean`, clean,
    JSON.stringify(depIds(safe, options)));
}

/* ---- rule coverage: every rule has a fixture ---- */
{
  const covered = new Set([
    ...FIXTURES.map((f) => f[0]),
    ...CFG_FIXTURES.map((f) => f[0]),
    ...CORR_FIXTURES.map((f) => f[0]),
    ...DEP_FIXTURES.map((f) => f[0]),
  ]);
  check("every Swift rule has positive+safe fixtures",
    SWIFT_RULES.every((r) => covered.has(r.id)),
    SWIFT_RULES.filter((r) => !covered.has(r.id))
      .map((r) => r.id).join(","));
  check("Swift rule count is 99", SWIFT_RULES.length === 99,
    String(SWIFT_RULES.length));
  check("Swift CWE count is 51",
    new Set(SWIFT_RULES.map((r) => r.cwe)).size === 51,
    String(new Set(SWIFT_RULES.map((r) => r.cwe)).size));
  check("all rules have BN+EN name/remediation + CWE + OWASP",
    SWIFT_RULES.every((r) => r.name.bn && r.name.en &&
      r.remediation.bn && r.remediation.en &&
      /^CWE-\d+$/.test(r.cwe) && /MASVS/.test(r.owasp)));
}

/* ---- parser: modern syntax, editions, malformed ---- */
{
  const code = `
import Foundation
import SwiftUI
protocol Repository { associatedtype Item; func fetch(id: String) async throws -> Item }
enum Route { case user(id: String); case settings; case home = "home" }
struct Box<T: Equatable>: Repository { typealias Item = T
  var value: T
  func fetch(id: String) async throws -> T { value } }
extension String { var trimmed: String { trimmingCharacters(in: .whitespaces) } }
@propertyWrapper struct Clamped { var wrappedValue: Int }
actor Counter { var value = 0; func inc() { value += 1 } }
final class ViewModel: ObservableObject {
  @Published var items: [String] = []
  @AppStorage("theme") var theme = "dark"
  private(set) var count = 0
  func load(url: URL) async {
    do { let (data, _) = try await URLSession.shared.data(from: url)
         items = try JSONDecoder().decode([String].self, from: data)
    } catch { print("failed") }
  }
  func classify(_ route: Route) -> String {
    switch route { case .user(let id): return id; case .settings: return "s"; case .home: return "h" }
  }
}
macro Stringify<T>(_ value: T) -> (T, String) = #externalMacro(module: "M", type: "S")
func pack<each T>(_ values: repeat each T) {}
func send(_ value: sending Data) {}
func typed() throws(AppError) {}
enum AppError: Error { case bad }
struct NonCopyable: ~Copyable {}
let raw = #"path \\#(1 + 2) end"#
let keyPath = \\ViewModel.count
`;
  const unit = parseSwift(code, "App.swift");
  check("parser: types incl protocol/enum/extension/actor",
    ["Repository", "Route", "Box", "String", "Clamped",
     "Counter", "ViewModel", "AppError"]
      .every((n) => unit.types.some((t) => t.name === n)),
    JSON.stringify(unit.types.map((t) => t.name)));
  check("parser: functions incl macro/pack/sending/typed-throws",
    ["fetch", "load", "classify", "Stringify", "pack", "send",
     "typed"].every((n) =>
      unit.functions.some((f) => f.name === n)),
    JSON.stringify(unit.functions.map((f) => f.name)));
  check("parser: no diagnostics on modern syntax fixture",
    unit.diagnostics.length === 0,
    JSON.stringify(unit.diagnostics));
  check("parser: Swift 5.9/6 syntax hints recorded",
    unit.languageHints.some((h) => /macro/.test(h)) &&
    unit.languageHints.some((h) => /parameter packs/.test(h)) &&
    unit.languageHints.some((h) => /sending/.test(h)) &&
    unit.languageHints.some((h) => /typed throws/.test(h)),
    JSON.stringify(unit.languageHints));
  check("parser: platforms detected (SwiftUI)",
    unit.platforms.length > 0, JSON.stringify(unit.platforms));
  check("frameworks detected",
    detectSwiftFrameworks([unit]).includes("SwiftUI"));
  const malformed = parseSwift("class { func ( let x = ", "Bad.swift");
  check("parser: malformed input yields diagnostics, no crash",
    malformed.diagnostics.length > 0);
  const oversized = "let x = 1\n".repeat(60000);
  const bigUnit = parseSwift(oversized, "Big.swift");
  check("parser: oversized file handled with token cap",
    bigUnit.declarations > 0);
}

/* ---- secure sample project: zero findings ---- */
const SECURE_PROJECT = [
  F("App.swift", `import Foundation
import SwiftUI
import CryptoKit

struct Item: Decodable { let id: Int; let name: String }

@MainActor
final class ViewModel: ObservableObject {
  @Published var items: [Item] = []
  private let session: URLSession

  init(session: URLSession = .shared) { self.session = session }

  func load() async {
    guard let url = URL(string: "https://api.example.com/items") else { return }
    do {
      let (data, _) = try await session.data(from: url)
      items = try JSONDecoder().decode([Item].self, from: data)
    } catch {
      print("load failed")
    }
  }

  func saveToken(_ token: String) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrAccount as String: "authToken",
      kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      kSecAttrAccessControl as String: accessControl,
      kSecValueData as String: Data(token.utf8),
    ]
    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else { return }
    print("saved")
  }

  func encrypt(_ data: Data, key: SymmetricKey) throws -> Data {
    try AES.GCM.seal(data, using: key).combined ?? Data()
  }

  func find(db: Database, id: String) {
    db.execute(sql: "SELECT * FROM items WHERE id = ?", arguments: [id])
  }
}

struct ContentView: View {
  @StateObject private var model = ViewModel()
  var body: some View {
    List(model.items, id: \\.id) { item in Text(item.name) }
      .task { await model.load() }
      .onOpenURL { url in
        guard url.host == "example.com" else { return }
        print(url.path)
      }
  }
}`),
  F("Info.plist", plist(
    "<key>NSAppTransportSecurity</key><dict>" +
    "<key>NSAllowsArbitraryLoads</key><false/></dict>" +
    "<key>ITSAppUsesNonExemptEncryption</key><true/>")),
  F("App.entitlements", plist(
    "<key>com.apple.developer.associated-domains</key><array>" +
    "<string>applinks:example.com</string></array>" +
    "<key>get-task-allow</key><false/>")),
  F("Package.swift", PKG(
    '.package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.0")')),
  F("Package.resolved", JSON.stringify({ pins: [{
    identity: "swift-argument-parser",
    location: "https://github.com/apple/swift-argument-parser",
    state: { version: "1.2.0", revision: "abc123" } }] })),
];
{
  const result = analyzeSwiftProject(SECURE_PROJECT);
  check("secure sample project has zero findings",
    result.findings.length === 0,
    JSON.stringify(result.findings.map((f) =>
      `${f.ruleId}@${f.reference.value}:${f.reference.line} ${f.evidence}`)));
  check("project details carry rules/frameworks/platforms",
    result.details.swiftRules === "99" &&
    /SwiftUI/.test(result.details.frameworks) &&
    result.details.dependencies === "1",
    JSON.stringify(result.details));
}

/* ---- taint: interprocedural + secret redaction ---- */
{
  const code = `import Foundation
struct Helper {
  func runQuery(db: Database, value: String) {
    db.execute(sql: "SELECT * FROM users WHERE name = '\\(value)'")
  }
  func caller(db: Database, input: String) {
    runQuery(db: db, value: input)
  }
}`;
  const found = ids(code).filter((id) => id === "SW-101");
  check("interprocedural taint reaches callee sink",
    found.length >= 2, JSON.stringify(ids(code)));
  const secretCode =
    'struct C { let apiKey = "supersecret12345" }';
  const result = analyzeSwift(secretCode, "Secret.swift");
  check("secret evidence is redacted",
    result.findings.length > 0 &&
    !JSON.stringify(result.findings).includes("supersecret12345"));
  const disabled = analyzeSwift(secretCode, "Secret.swift",
    { disabledRules: ["SRC-001"] });
  check("disabledRules respected",
    !disabled.findings.some((f) => f.ruleId === "SRC-001"));
  const custom = analyzeSwift("struct C { func f() { legacyCall() } }",
    "Custom.swift",
    { customRules: [{ id: "CUSTOM-1", pattern: "legacyCall",
      severity: "LOW", cwe: "CWE-20" }] });
  check("declarative custom rule fires",
    custom.findings.some((f) => f.ruleId === "CUSTOM-1"));
  const suppressed = analyzeSwift(secretCode, "Secret.swift",
    { suppressions: [{ ruleId: "SRC-001", line: 1,
      justification: "test" }] });
  check("suppression respected",
    !suppressed.findings.some((f) => f.ruleId === "SRC-001"));
}

/* ---- dependency parsing + SBOM purls + intel honesty ---- */
{
  const parse = parseSwiftDependencies([
    F("Package.swift", PKG(
      '.package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.0")')),
    F("Podfile", "pod 'Alamofire', '~> 5.8'"),
    F("Cartfile", 'github "Alamofire/Alamofire" ~> 5.8'),
  ]);
  check("dependency parse finds SPM + CocoaPods + Carthage",
    parse.dependencies.length === 3,
    JSON.stringify(parse.dependencies));
  check("SPM purl shape",
    parse.dependencies[0].purl ===
      "pkg:swift/github.com/apple/swift-argument-parser@1.2.0",
    parse.dependencies[0].purl);
  check("CocoaPods purl shape",
    parse.dependencies[1].purl === "pkg:cocoapods/Alamofire@5.8",
    parse.dependencies[1].purl);
  check("sbom buildPurl agrees for swift + cocoapods",
    buildPurl("SwiftURL",
      "https://github.com/apple/swift-argument-parser", "1.2.0") ===
      "pkg:swift/github.com/apple/swift-argument-parser@1.2.0" &&
    buildPurl("CocoaPods", "Alamofire", "5.8.0") ===
      "pkg:cocoapods/Alamofire@5.8.0",
    String(buildPurl("SwiftURL",
      "https://github.com/apple/swift-argument-parser", "1.2.0")));
  check("tools version parsed", parse.toolsVersion === "5.9");
  check("versionAffected range logic",
    swiftVersionAffected("5.8.0", "<5.9.0") &&
    !swiftVersionAffected("5.9.1", "<5.9.0") &&
    swiftVersionAffected("1.0.0", ">=0.9,<1.1"));
  check("isSwiftManifest/isSwiftConfigFile/isSwiftSourceFile",
    isSwiftManifest("Package.swift") &&
    isSwiftManifest("Podfile.lock") &&
    isSwiftConfigFile("Info.plist") &&
    isSwiftConfigFile("App.entitlements") &&
    isSwiftConfigFile("PrivacyInfo.xcprivacy") &&
    isSwiftSourceFile("App.swift") &&
    !isSwiftSourceFile("Package.swift"));
  const noIntel = analyzeSwiftDependencySpecs(
    [F("Podfile.lock", LOCK("5.8.0"))]);
  check("no advisory finding without imported intel (empty dataset)",
    !noIntel.specs.some((s) => s.ruleId === "DEP-309"));
}

/* ---- reports ---- */
{
  const result = analyzeSwiftProject([
    F("App.swift",
      'import Foundation\nstruct C { let apiKey = "supersecret12345"\n  func f(input: String) { print("token \\(input)") } }'),
    F("Info.plist", plist(ATS(
      "<key>NSAllowsArbitraryLoads</key><true/>"))),
  ]);
  const json = JSON.parse(swiftReportJson(result));
  check("JSON report shape + limitations",
    json.report.includes("Swift") &&
    json.swiftSyntaxVersion === "not used" &&
    /NOT SwiftSyntax/.test(json.limitations));
  const sarif = JSON.parse(swiftReportSarif(result));
  check("SARIF 2.1.0 structural shape",
    sarif.version === "2.1.0" &&
    sarif.runs[0].tool.driver.name.includes("Swift") &&
    sarif.runs[0].results.length === result.findings.length &&
    sarif.runs[0].results.every((r) =>
      r.locations[0].physicalLocation.region.startLine >= 1));
  check("CSV report rows",
    swiftReportCsv(result).split("\n").length ===
      result.findings.length + 1);
  check("HTML report contains findings + limitations",
    swiftReportHtml(result).includes("SRC-001") &&
    swiftReportHtml(result).includes("never executed"));
  const pdf = swiftReportPdf(result);
  const pdfText = new TextDecoder().decode(pdf);
  check("PDF report is a real PDF 1.4 with xref",
    pdfText.startsWith("%PDF-1.4") &&
    pdfText.includes("xref") && pdfText.includes("%%EOF"));
  check("reports never leak the secret",
    ![swiftReportJson(result), swiftReportSarif(result),
      swiftReportCsv(result), swiftReportHtml(result), pdfText]
      .some((t) => t.includes("supersecret12345")));
}

/* ---- platform integration: source.ts / research / i18n ---- */
{
  const single = analyzeSource(
    'import Foundation\nstruct C { func f(input: String) { print("token \\(input)") } }',
    "swift", "App.swift");
  check("analyzeSource swift AST path + details",
    single.findings.some((f) => f.ruleId === "SW-109") &&
    single.details.swiftRules === "99" &&
    /not SwiftSyntax/.test(single.details.method),
    JSON.stringify(single.details));
  const registry = ANALYZER_REGISTRY.find(
    (a) => a.languageId === "swift");
  check("analyzer registry swift 99 rules AST method",
    registry.ruleCount === 99 && /Phase 51/.test(registry.method));
  const catalog = builtinRuleCatalog();
  check("research catalog SWIFT family 99",
    catalog.find((f) => f.family === "SWIFT")?.count === 99);
  check("research SRC note says all 16 AST languages",
    /all 16 languages AST-based/.test(
      catalog.find((f) => f.family === "SRC").note));
  const uiText = JSON.stringify(UI2);
  check("i18n UI counts sync BN ৯৯ / EN 99",
    uiText.includes("৯৯ rule") && uiText.includes("(99 rules)"));
  const project = await analyzeProject([
    { name: "App.swift",
      text: 'import UIKit\nclass VC: UIViewController { func f(token: String) { UserDefaults.standard.set(token, forKey: "authToken") } }' },
    { name: "Info.plist",
      text: plist(ATS("<key>NSAllowsArbitraryLoads</key><true/>")) },
    { name: "Package.swift",
      text: PKG('.package(url: "https://github.com/apple/swift-argument-parser", branch: "main")') },
  ], { mode: "deep" });
  check("analyzeProject swift + config + dependency together",
    ["SW-127", "SRC-124", "DEP-301"]
      .every((id) => project.findings.some((f) => f.ruleId === id)),
    JSON.stringify(project.findings.map((f) => f.ruleId)));
  check("analyzeProject swift details",
    project.details.swiftRules === "99" &&
    project.details.swiftFiles === "1",
    JSON.stringify(project.details));
  const deps = analyzeDependencies([
    { name: "Podfile",
      text: "source 'https://cdn.cocoapods.org/'\npod 'Alamofire', '~> 5.8'\npost_install do |installer|\nend" },
  ]);
  check("analyzeDependencies Podfile via Swift engine",
    deps.findings.some((f) => f.ruleId === "DEP-306"),
    JSON.stringify(deps.findings.map((f) => f.ruleId)));
}

/* ---- benchmark / large project (measured, printed) ---- */
{
  const files = [];
  for (let i = 0; i < 40; i++) {
    files.push(F(`Module${i}.swift`, `import Foundation
struct Module${i} {
  let id: Int
  func load(input: String) -> String {
    let trimmed = input.trimmingCharacters(in: .whitespaces)
    return trimmed.uppercased()
  }
  func save(token: String) {
    UserDefaults.standard.set(token, forKey: "authToken${i}")
  }
}`));
  }
  files.push(F("Package.swift", PKG(
    '.package(url: "https://github.com/apple/swift-argument-parser", from: "1.2.0")')));
  const bench = benchmarkSwift(files);
  console.log("benchmark:", JSON.stringify(bench));
  check("benchmark completes on 41-file project",
    bench.files === 41 && bench.loc > 400 &&
    bench.findings >= 40,
    JSON.stringify(bench));
}

console.log(
  `FP matrix: source positives ${sourcePos}/${FIXTURES.length}, ` +
  `safe clean ${sourceSafeClean}/${FIXTURES.length}; ` +
  `config positives ${cfgPos}/${CFG_FIXTURES.length + CORR_FIXTURES.length}, ` +
  `safe clean ${cfgSafeClean}/${CFG_FIXTURES.length + CORR_FIXTURES.length}; ` +
  `dependency positives ${depPos}/${DEP_FIXTURES.length}, ` +
  `safe clean ${depSafeClean}/${DEP_FIXTURES.length}`);
console.log(`Phase 51 Swift tests: ${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log("FAILURES:\n" + failures.join("\n"));
  process.exit(1);
}
