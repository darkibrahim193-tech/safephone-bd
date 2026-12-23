/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 50 — Professional C# / .NET Analyzer tests.
// Every rule gets a positive fixture (must flag) and a safe
// fixture (must NOT flag that rule). Samples are analyzed
// statically and never executed; MSBuild/source generators/
// NuGet scripts never run, packages never restored.
import {
  CSHARP_RULES, parseCsharp, analyzeCsharp, analyzeCsharpProject,
  analyzeCsharpSpecs, analyzeCsharpDependencySpecs,
  analyzeCsharpConfigSpecs, parseCsharpDependencies,
  isCsharpManifest, isCsharpConfigFile, isCsharpSourceFile,
  csharpVersionAffected, csharpReportSarif, csharpReportCsv,
  csharpReportHtml, csharpReportJson, csharpReportPdf,
  benchmarkCsharp, detectCsharpFrameworks,
} from "./dist/csharp.js";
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
const ids = (code, name = "Input.cs", options) =>
  analyzeCsharp(code, name, options).findings.map((f) => f.ruleId);
const has = (code, rule, name) => ids(code, name).includes(rule);
const lacks = (code, rule, name) => !ids(code, name).includes(rule);
const depIds = (files, options) =>
  analyzeCsharpDependencySpecs(files, options).specs.map((f) => f.ruleId);
const cfgIds = (files, options) =>
  analyzeCsharpConfigSpecs(files, options).map((f) => f.ruleId);

const ASP = "using System;\nusing Microsoft.AspNetCore.Mvc;\n";
const CTRL = ASP +
  "[Authorize]\npublic class C : ControllerBase {\n";
const MVC = ASP +
  "[Authorize]\npublic class C : Controller {\n";
const PROG = "using Microsoft.AspNetCore.Builder;\n" +
  "using Microsoft.Extensions.DependencyInjection;\n" +
  "var builder = WebApplication.CreateBuilder(args);\n" +
  "builder.Services.AddControllers();\n";
const PROG_SAFE_TAIL =
  "app.UseHttpsRedirection();\napp.UseHsts();\n" +
  "app.Use(async (ctx, next) => { ctx.Response.Headers.Append(" +
  "\"X-Content-Type-Options\", \"nosniff\"); await next(); });\n" +
  "app.UseAuthentication();\napp.UseAuthorization();\n" +
  "app.MapControllers();\napp.Run();\n";

/* ---- per-rule source fixtures: [rule, vulnerable, safe] ---- */
const FIXTURES = [
  ["SRC-001",
    'public class C { private const string ApiKey = "supersecret123"; }',
    'using System; public class C { string Load() => Environment.GetEnvironmentVariable("API_KEY"); }'],
  ["SRC-002",
    'public class C { string M = "-----BEGIN PRIVATE KEY-----abc123"; }',
    'public class C { string M = "public key identifier"; }'],
  ["SRC-013",
    "using System.Security.Cryptography; public class C { byte[] H(byte[] data) { using var md5 = MD5.Create(); return md5.ComputeHash(data); } }",
    "using System.Security.Cryptography; public class C { byte[] H(byte[] data) => SHA256.HashData(data); }"],
  ["SRC-034",
    "using System.Net; using System.Net.Security; public class C { void F() { ServicePointManager.ServerCertificateValidationCallback = (s, c, ch, e) => true; } }",
    "using System.Net; using System.Net.Security; public class C { void F() { ServicePointManager.ServerCertificateValidationCallback = (s, c, ch, e) => e == SslPolicyErrors.None; } }"],
  ["SRC-058",
    'public class C { string Q(string input) => "SELECT * FROM Users WHERE Id = " + input; }',
    'public class C { string Q() => "SELECT * FROM Users WHERE Id = @id"; }'],
  ["SRC-110",
    'using System.Data.SqlClient; public class C { void F(string input) { var cmd = new SqlCommand("SELECT * FROM U WHERE Id=" + input); } }',
    'using System.Data.SqlClient; public class C { void F(string input) { var cmd = new SqlCommand("SELECT * FROM U WHERE Id=@id"); cmd.Parameters.AddWithValue("@id", input); } }'],
  ["SRC-111",
    "using System.Diagnostics; public class C { void F(string input) { Process.Start(input); } }",
    'using System.Diagnostics; public class C { void F() { Process.Start("notepad.exe"); } }'],
  ["SRC-112",
    "using System.Runtime.Serialization.Formatters.Binary; using System.IO; public class C { object F(Stream s) => new BinaryFormatter().Deserialize(s); }",
    "using System.Text.Json; public class UserDto { public string Name { get; set; } } public class C { UserDto F(string json) => JsonSerializer.Deserialize<UserDto>(json); }"],
  ["SRC-113",
    "using System.Security.Cryptography; public class C { object F() => MD5.Create(); }",
    "using System.Security.Cryptography; public class C { object F() => Aes.Create(); }"],
  ["SRC-114",
    CTRL + "public IActionResult Get(string input) => Content(Html.Raw(input).ToString(), \"text/html\"); }",
    CTRL + "public IActionResult Get() => Content(Html.Raw(\"<b>hi</b>\").ToString(), \"text/html\"); }"],
  ["SRC-115",
    "using System.Xml; public class C { void F(string input) { var doc = new XmlDocument(); doc.Load(input); } }",
    "using System.Xml; using System.IO; public class C { XmlReader F(Stream s) { var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }; return XmlReader.Create(s, settings); } }"],
  ["CS-101",
    'using System.Diagnostics; public class C { void F(string input) { Process.Start("git", input); } }',
    'using System.Diagnostics; public class C { void F(string input) { var psi = new ProcessStartInfo { FileName = "git", UseShellExecute = false }; psi.ArgumentList.Add(input); Process.Start(psi); } }'],
  ["CS-102",
    'using System.DirectoryServices; public class C { void F(string input) { var searcher = new DirectorySearcher(); searcher.Filter = "(uid=" + input + ")"; } }',
    'using System.DirectoryServices; public class C { void F(string input) { var searcher = new DirectorySearcher(); searcher.Filter = "(uid=" + EscapeLdap(input) + ")"; } string EscapeLdap(string s) => s; }'],
  ["CS-103",
    "using System.Xml; public class C { void F(XmlDocument doc, string input) { doc.SelectNodes(\"//user[@name='\" + input + \"']\"); } }",
    "using System.Xml; public class C { void F(XmlDocument doc) { doc.SelectNodes(\"//user[@name=$name]\"); } }"],
  ["CS-104",
    "using MongoDB.Bson; public class C { object F(string input) => BsonDocument.Parse(input); }",
    "using MongoDB.Driver; public class User { public string Name { get; set; } } public class C { void F(IMongoCollection<User> collection, string input) { var filter = Builders<User>.Filter.Eq(u => u.Name, input); collection.Find(filter); } }"],
  ["CS-105",
    "using Scriban; public class C { object F(string input) => Template.Parse(input); }",
    "using Scriban; public class C { object F() => Template.Parse(\"Hello {{name}}\"); }"],
  ["CS-106",
    "using System.Linq.Dynamic.Core; using System.Linq; public class C { object F(IQueryable<User> query, string input) => query.Where(input); } public class User { public string Name { get; set; } }",
    "using System.Linq; public class C { object F(IQueryable<User> query, string input) => query.Where(x => x.Name == input); } public class User { public string Name { get; set; } }"],
  ["CS-107",
    CTRL + "public IActionResult Get(string input) { Response.Headers.Add(\"X-Custom\", input); return Ok(); } }",
    CTRL + "public IActionResult Get() { Response.Headers.Add(\"X-Frame-Options\", \"DENY\"); return Ok(); } }"],
  ["CS-108",
    "using Microsoft.Extensions.Logging; public class C { private readonly ILogger _logger; void F(string input) { _logger.LogInformation(\"User \" + input); } }",
    "using Microsoft.Extensions.Logging; public class C { private readonly ILogger _logger; void F(string input) { _logger.LogInformation(\"User {Name}\", input); } }"],
  ["CS-109",
    "using System.Net.Http; using System.Threading.Tasks; public class C { private readonly HttpClient client; async Task F(string input) { await client.GetAsync(input); } }",
    "using System.Net.Http; using System.Threading.Tasks; public class C { private readonly HttpClient client; async Task F() { await client.GetAsync(\"https://api.example.com/data\"); } }"],
  ["CS-110",
    CTRL + "public IActionResult Get(string input) => Redirect(input); }",
    CTRL + "public IActionResult Get(string input) => LocalRedirect(input); }"],
  ["CS-111",
    "using System.IO; public class C { string F(string input) => File.ReadAllText(input); }",
    "using System.IO; " + CTRL.replace("using System;\n", "") +
    "public IActionResult Get(string input) { var root = \"/var/app/files\"; var full = Path.GetFullPath(Path.Combine(root, input)); if (!full.StartsWith(root)) return BadRequest(); return Content(File.ReadAllText(full)); } }"],
  ["CS-112",
    ASP + "using System.IO; using Microsoft.AspNetCore.Http; using System.Threading.Tasks;\n[Authorize] public class C : ControllerBase { public async Task<IActionResult> Upload(IFormFile file) { var path = Path.Combine(\"/var/app/uploads\", file.FileName); using var stream = new FileStream(path, FileMode.Create); await file.CopyToAsync(stream); return Ok(); } }",
    ASP + "using System; using System.IO; using Microsoft.AspNetCore.Http; using System.Threading.Tasks;\n[Authorize] public class C : ControllerBase { public async Task<IActionResult> Upload(IFormFile file) { if (file.Length > 1048576) return BadRequest(); var ext = Path.GetExtension(file.FileName).ToLowerInvariant(); var allowed = new[] { \".png\", \".jpg\" }; if (!allowed.Contains(ext)) return BadRequest(); var name = Guid.NewGuid().ToString() + ext; var path = Path.Combine(\"/var/app/uploads\", name); using var stream = new FileStream(path, FileMode.Create); await file.CopyToAsync(stream); return Ok(); } }"],
  ["CS-113",
    CTRL + "public IActionResult Get(string input) => PhysicalFile(input, \"text/plain\"); }",
    "using System.IO;\n" + CTRL +
    "public IActionResult Get(string input) { var root = \"/var/app/downloads\"; var full = Path.GetFullPath(Path.Combine(root, input)); if (!full.StartsWith(root)) return BadRequest(); return PhysicalFile(full, \"text/plain\"); } }"],
  ["CS-114",
    "using Newtonsoft.Json; public class C { object F() => new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }; }",
    "using Newtonsoft.Json; public class C { object F() => new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None }; }"],
  ["CS-115",
    "using System.Text.Json; public class C { object F(string input) => JsonSerializer.Deserialize<dynamic>(input); }",
    "using System.Text.Json; public class UserDto { public string Name { get; set; } } public class C { UserDto F(string input) => JsonSerializer.Deserialize<UserDto>(input); }"],
  ["CS-116",
    "using System.Xml.Serialization;\n" + CTRL +
    "public IActionResult Post() { var serializer = new XmlSerializer(typeof(UserDto)); var user = serializer.Deserialize(Request.Body); return Ok(user); } } public class UserDto { public string Name { get; set; } }",
    "using System.Text.Json; public class UserDto { public string Name { get; set; } } public class C { UserDto F(string json) => JsonSerializer.Deserialize<UserDto>(json); }"],
  ["CS-117",
    "using System.Web.Script.Serialization; public class UserDto { public string Name { get; set; } } public class C { UserDto F(string input) => new JavaScriptSerializer().Deserialize<UserDto>(input); }",
    "using System.Text.Json; public class UserDto { public string Name { get; set; } } public class C { UserDto F(string input) => JsonSerializer.Deserialize<UserDto>(input); }"],
  ["CS-118",
    "using System.Xml; public class C { object F() => new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = new XmlUrlResolver() }; }",
    "using System.Xml; public class C { object F() => new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }; }"],
  ["CS-119",
    "using System.Security.Cryptography; public class C { object F() => TripleDES.Create(); }",
    "using System.Security.Cryptography; public class C { object F() => Aes.Create(); }"],
  ["CS-120",
    "using System.Security.Cryptography; public class C { void F() { using var aes = Aes.Create(); aes.Mode = CipherMode.ECB; } }",
    "using System.Security.Cryptography; public class C { void F() { using var aes = Aes.Create(); aes.Mode = CipherMode.CBC; aes.IV = RandomNumberGenerator.GetBytes(16); } }"],
  ["CS-121",
    "using System; public class C { int F() { var otp = new Random().Next(100000, 999999); return otp; } }",
    "using System.Security.Cryptography; public class C { int F() { var otp = RandomNumberGenerator.GetInt32(100000, 999999); return otp; } }"],
  ["CS-122",
    "using System; using System.Security.Cryptography; using System.Text; public class C { byte[] F(string password) => SHA256.HashData(Encoding.UTF8.GetBytes(password)); }",
    "using System.Security.Cryptography; public class C { byte[] F(string password, byte[] salt) => Rfc2898DeriveBytes.Pbkdf2(password, salt, 100000, HashAlgorithmName.SHA256, 32); }"],
  ["CS-123",
    "using System.Net.Http; public class C { object F() => new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator }; }",
    "using System.Net.Http; using System.Net.Security; public class C { object F() => new HttpClientHandler { ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => errors == SslPolicyErrors.None }; }"],
  ["CS-124",
    "using System.Security.Cryptography; public class C { void F(RSA rsa, byte[] data, byte[] sig) { rsa.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); } }",
    "using System.Security.Cryptography; public class C { bool F(RSA rsa, byte[] data, byte[] sig) { if (!rsa.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)) return false; return true; } }"],
  ["CS-125",
    "using System.Security.Cryptography; using System.Text; public class C { void F() { using var aes = Aes.Create(); aes.Key = Encoding.UTF8.GetBytes(\"0123456789abcdef0123456789abcdef\"); } }",
    "using System; using System.Security.Cryptography; using Microsoft.Extensions.Configuration; public class C { void F(IConfiguration config) { using var aes = Aes.Create(); aes.Key = Convert.FromBase64String(config[\"Encryption:Key\"]); } }"],
  ["CS-126",
    "using System.Reflection; public class C { object F(string input) => Assembly.Load(input); }",
    "using System.Reflection; public class C { object F() => Assembly.Load(\"MyPlugin\"); }"],
  ["CS-127",
    "using Microsoft.CodeAnalysis.CSharp.Scripting; using System.Threading.Tasks; public class C { async Task F(string input) { await CSharpScript.EvaluateAsync(input); } }",
    "using Microsoft.CodeAnalysis.CSharp.Scripting; using System.Threading.Tasks; public class C { async Task F() { await CSharpScript.EvaluateAsync(\"1 + 1\"); } }"],
  ["CS-128",
    "using System.IO; public class C { string F() => Path.GetTempFileName(); }",
    "using System.IO; public class C { string F() => Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()); }"],
  ["CS-129",
    "using System.Diagnostics; public class C { void F(string input) { var psi = new ProcessStartInfo { FileName = \"tool\", Arguments = input, UseShellExecute = true }; Process.Start(psi); } }",
    "using System.Diagnostics; public class C { void F(string input) { var psi = new ProcessStartInfo { FileName = \"git\", UseShellExecute = false }; psi.ArgumentList.Add(input); Process.Start(psi); } }"],
  ["CS-130",
    CTRL + "public IActionResult Get() { try { throw new System.Exception(\"x\"); } catch (System.Exception ex) { return BadRequest(ex.Message); } } }",
    CTRL + "public IActionResult Get() { try { return Ok(); } catch (System.Exception ex) { return BadRequest(\"Invalid request\"); } } }"],
  ["CS-131",
    "using System.IO; using System.Threading.Tasks;\n" + CTRL +
    "public async Task<IActionResult> Post() { using var reader = new StreamReader(Request.Body); var text = await reader.ReadToEndAsync(); return Ok(text.Length); } }",
    ASP + "using System.IO; using Microsoft.AspNetCore.Http; using System.Threading.Tasks;\n[Authorize] public class C : ControllerBase { public async Task<IActionResult> Upload(IFormFile file) { if (file.Length > 1048576) return BadRequest(); using var stream = new MemoryStream(); await file.CopyToAsync(stream); return Ok(); } }"],
  ["CS-132",
    "public class C { bool Login(string user, string password) { try { return Authenticate(user, password); } catch { } return false; } bool Authenticate(string u, string p) => true; }",
    "using Microsoft.Extensions.Logging; public class C { private readonly ILogger _logger; bool Login(string user, string password) { try { return Authenticate(user, password); } catch (System.Exception ex) { _logger.LogError(ex, \"login failed\"); return false; } } bool Authenticate(string u, string p) => true; }"],
  ["CS-133",
    'public class C { string F() { var conn = "Server=db;Database=app;User Id=sa;Password=Str0ngPass;"; return conn; } }',
    'public class C { string F() { var conn = "Server=db;Database=app;Integrated Security=True;"; return conn; } }'],
  ["CS-134",
    "using System.Text; using Microsoft.IdentityModel.Tokens; public class C { object F() => new SymmetricSecurityKey(Encoding.UTF8.GetBytes(\"short-secret\")); }",
    "using System.Text; using Microsoft.IdentityModel.Tokens; using Microsoft.Extensions.Configuration; public class C { object F(IConfiguration config) => new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config[\"Jwt:Key\"])); }"],
  ["CS-135",
    "using Microsoft.IdentityModel.Tokens; public class C { object F() => new TokenValidationParameters { ValidateIssuer = false, ValidateAudience = false, ValidateLifetime = false }; }",
    "using Microsoft.IdentityModel.Tokens; public class C { object F() => new TokenValidationParameters { ValidateIssuer = true, ValidateAudience = true, ValidateLifetime = true, ValidateIssuerSigningKey = true }; }"],
  ["CS-136",
    "using Microsoft.AspNetCore.Http; public class C { object F() => new CookieOptions { HttpOnly = false, Secure = false }; }",
    "using Microsoft.AspNetCore.Http; public class C { object F() => new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax }; }"],
  ["CS-137",
    PROG + "builder.Services.AddSession(options => { options.IdleTimeout = System.TimeSpan.FromDays(30); });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL,
    PROG + "builder.Services.AddSession(options => { options.IdleTimeout = System.TimeSpan.FromMinutes(20); options.Cookie.HttpOnly = true; options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.Always; });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["CS-138",
    CTRL + "public IActionResult Get(string input) { if (User.IsInRole(input)) return Ok(); return Forbid(); } }",
    CTRL + "public IActionResult Get() { if (User.IsInRole(\"Admin\")) return Ok(); return Forbid(); } }"],
  ["CS-139",
    "public class User { public string Password { get; set; } } public class C { bool F(string input, User user) => input == user.Password; }",
    "using Microsoft.AspNetCore.Identity; public class User { public string PasswordHash { get; set; } } public class C { bool F(string input, User user) { var hasher = new PasswordHasher<User>(); return hasher.VerifyHashedPassword(user, user.PasswordHash, input) == PasswordVerificationResult.Success; } }"],
  ["CS-140",
    "using Microsoft.Extensions.Logging; public class C { private readonly ILogger _logger; void F(string token) { _logger.LogInformation(\"Token {Token}\", token); } }",
    "using Microsoft.Extensions.Logging; public class C { private readonly ILogger _logger; void F(string userId) { _logger.LogInformation(\"User {UserId} logged in\", userId); } }"],
];

const FIXTURES_2 = [
  ["ASP-201",
    ASP + "public class C : ControllerBase { [HttpGet] public IActionResult GetUsers() => Ok(); }",
    CTRL + "[HttpGet] public IActionResult GetUsers() => Ok(); }"],
  ["ASP-202",
    ASP + "public class C : ControllerBase { [AllowAnonymous] [HttpDelete] public IActionResult DeleteUser(int id) => Ok(); }",
    ASP + "public class C : ControllerBase { [AllowAnonymous] [HttpPost] public IActionResult Login() => Ok(); }"],
  ["ASP-203",
    PROG + "builder.Services.AddCors(options => options.AddPolicy(\"x\", policy => policy.AllowAnyOrigin().AllowCredentials()));\nvar app = builder.Build();\n" + PROG_SAFE_TAIL,
    PROG + "builder.Services.AddCors(options => options.AddPolicy(\"x\", policy => policy.WithOrigins(\"https://app.example.com\").AllowCredentials()));\nvar app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["ASP-204",
    PROG + "builder.Services.AddCors(options => options.AddPolicy(\"x\", policy => policy.AllowAnyOrigin()));\nvar app = builder.Build();\n" + PROG_SAFE_TAIL,
    PROG + "builder.Services.AddCors(options => options.AddPolicy(\"x\", policy => policy.WithOrigins(\"https://app.example.com\")));\nvar app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["ASP-205",
    MVC + "[HttpPost] public IActionResult Transfer(decimal amount) => Ok(); }",
    MVC + "[HttpPost] [ValidateAntiForgeryToken] public IActionResult Transfer(decimal amount) => Ok(); }"],
  ["ASP-206",
    PROG + "var app = builder.Build();\napp.UseHttpsRedirection();\napp.Use(async (ctx, next) => { ctx.Response.Headers.Append(\"X-Content-Type-Options\", \"nosniff\"); await next(); });\napp.UseAuthorization();\napp.UseAuthentication();\napp.MapControllers();\napp.Run();\n",
    PROG + "var app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["ASP-207",
    PROG + "var app = builder.Build();\napp.Use(async (ctx, next) => { ctx.Response.Headers.Append(\"X-Content-Type-Options\", \"nosniff\"); await next(); });\napp.UseAuthentication();\napp.UseAuthorization();\napp.MapControllers();\napp.Run();\n",
    PROG + "var app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["ASP-208",
    PROG + "var app = builder.Build();\napp.UseHttpsRedirection();\napp.UseHsts();\napp.UseAuthentication();\napp.UseAuthorization();\napp.MapControllers();\napp.Run();\n",
    PROG + "var app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["ASP-209",
    PROG + "var app = builder.Build();\napp.UseHttpsRedirection();\napp.Use(async (ctx, next) => { ctx.Response.Headers.Append(\"X-Content-Type-Options\", \"nosniff\"); await next(); });\napp.MapPost(\"/login\", (string user) => user);\napp.Run();\n",
    PROG + "builder.Services.AddRateLimiter(options => { });\nvar app = builder.Build();\napp.UseHttpsRedirection();\napp.Use(async (ctx, next) => { ctx.Response.Headers.Append(\"X-Content-Type-Options\", \"nosniff\"); await next(); });\napp.MapPost(\"/login\", (string user) => user).RequireRateLimiting(\"auth\");\napp.Run();\n"],
  ["ASP-210",
    CTRL + "[HttpPost] [DisableRequestSizeLimit] public IActionResult Upload() => Ok(); }",
    CTRL + "[HttpPost] [RequestSizeLimit(1048576)] public IActionResult Upload() => Ok(); }"],
  ["ASP-211",
    PROG + "var app = builder.Build();\napp.UseHttpsRedirection();\napp.Use(async (ctx, next) => { ctx.Response.Headers.Append(\"X-Content-Type-Options\", \"nosniff\"); await next(); });\napp.MapGet(\"/admin/users\", () => \"users\");\napp.Run();\n",
    PROG + "var app = builder.Build();\napp.UseHttpsRedirection();\napp.Use(async (ctx, next) => { ctx.Response.Headers.Append(\"X-Content-Type-Options\", \"nosniff\"); await next(); });\napp.MapGet(\"/admin/users\", () => \"users\").RequireAuthorization(\"AdminOnly\");\napp.Run();\n"],
  ["ASP-212",
    PROG + "builder.Services.AddAuthentication().AddOpenIdConnect(options => { options.Authority = \"http://idp.example.com\"; options.RequireHttpsMetadata = false; });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL,
    PROG + "builder.Services.AddAuthentication().AddOpenIdConnect(options => { options.Authority = \"https://idp.example.com\"; options.RequireHttpsMetadata = true; });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["ASP-213",
    PROG + "builder.Services.AddAuthentication().AddCookie(options => { options.ExpireTimeSpan = System.TimeSpan.FromDays(90); });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL,
    PROG + "builder.Services.AddAuthentication().AddCookie(options => { options.ExpireTimeSpan = System.TimeSpan.FromDays(14); });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["ASP-214",
    PROG + "builder.Services.AddAuthentication().AddJwtBearer(options => { options.Authority = \"http://idp.example.com\"; options.RequireHttpsMetadata = false; });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL,
    PROG + "builder.Services.AddAuthentication().AddJwtBearer(options => { options.Authority = \"https://idp.example.com\"; options.RequireHttpsMetadata = true; });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL],
  ["EF-301",
    "using Microsoft.EntityFrameworkCore; public class AppDb : DbContext { public DbSet<User> Users { get; set; } } public class User { public int Id { get; set; } } public class C { object F(AppDb db, string input) => db.Users.FromSqlRaw($\"SELECT * FROM Users WHERE Id = {input}\"); }",
    "using Microsoft.EntityFrameworkCore; public class AppDb : DbContext { public DbSet<User> Users { get; set; } } public class User { public int Id { get; set; } } public class C { object F(AppDb db, int id) => db.Users.FromSqlInterpolated($\"SELECT * FROM Users WHERE Id = {id}\"); }"],
  ["EF-302",
    "using Microsoft.EntityFrameworkCore; public class AppDb : DbContext { } public class C { void F(AppDb db, string input) { db.Database.ExecuteSqlRaw($\"DELETE FROM Users WHERE Id = {input}\"); } }",
    "using Microsoft.EntityFrameworkCore; public class AppDb : DbContext { } public class C { void F(AppDb db, int id) { db.Database.ExecuteSqlInterpolated($\"DELETE FROM Users WHERE Id = {id}\"); } }"],
  ["EF-303",
    'using System.Data.SqlClient; public class C { void F(SqlConnection conn, string input) { var adapter = new SqlDataAdapter("SELECT * FROM U WHERE Id=" + input, conn); } }',
    'using System.Data.SqlClient; public class C { void F(SqlConnection conn, string input) { var adapter = new SqlDataAdapter("SELECT * FROM U WHERE Id=@id", conn); adapter.SelectCommand.Parameters.AddWithValue("@id", input); } }'],
  ["EF-304",
    "using Dapper; using System.Data; public class User { public int Id { get; set; } } public class C { object F(IDbConnection conn, string input) => conn.Query<User>($\"SELECT * FROM Users WHERE Id = {input}\"); }",
    "using Dapper; using System.Data; public class User { public int Id { get; set; } } public class C { object F(IDbConnection conn, int id) => conn.Query<User>(\"SELECT * FROM Users WHERE Id = @Id\", new { Id = id }); }"],
  ["EF-305",
    'using Microsoft.EntityFrameworkCore; public class C { void F(DbContextOptionsBuilder options) { options.UseSqlServer("Server=db;Database=app;User Id=sa;Password=Str0ngPass;"); } }',
    'using Microsoft.EntityFrameworkCore; using Microsoft.Extensions.Configuration; public class C { void F(DbContextOptionsBuilder options, IConfiguration config) { options.UseSqlServer(config.GetConnectionString("Default")); } }'],
  ["EF-306",
    "using Microsoft.EntityFrameworkCore; public class C { void F(DbContextOptionsBuilder optionsBuilder) { optionsBuilder.EnableSensitiveDataLogging(); } }",
    "using Microsoft.AspNetCore.Builder; using Microsoft.EntityFrameworkCore; using Microsoft.Extensions.Hosting; public class C { void F(WebApplicationBuilder builder, DbContextOptionsBuilder optionsBuilder) { if (builder.Environment.IsDevelopment()) { optionsBuilder.EnableSensitiveDataLogging(); } } }"],
  ["EF-307",
    'using System.Data; using System.Data.SqlClient; public class C { void F(string input) { var cmd = new SqlCommand(); cmd.CommandText = "EXEC GetUser " + input; cmd.CommandType = CommandType.StoredProcedure; } }',
    'using System.Data; using System.Data.SqlClient; public class C { void F(string input) { var cmd = new SqlCommand(); cmd.CommandText = "GetUser"; cmd.CommandType = CommandType.StoredProcedure; cmd.Parameters.AddWithValue("@id", input); } }'],
  ["EF-308",
    'using Microsoft.EntityFrameworkCore; public class AppDb : DbContext { } public class C { void F(AppDb db, string input) { db.Database.ExecuteSqlCommand("DELETE FROM Users WHERE Id=" + input); } }',
    'using Microsoft.EntityFrameworkCore; public class AppDb : DbContext { } public class C { void F(AppDb db, int id) { db.Database.ExecuteSqlCommand("DELETE FROM Users WHERE Id={0}", id); } }'],
  ["EF-309",
    'using Microsoft.EntityFrameworkCore; public class C { void F(DbContextOptionsBuilder options) { options.UseSqlServer("Server=db;Database=app;Encrypt=True;TrustServerCertificate=True;Integrated Security=True;"); } }',
    'using Microsoft.EntityFrameworkCore; public class C { void F(DbContextOptionsBuilder options) { options.UseSqlServer("Server=db;Database=app;Encrypt=True;TrustServerCertificate=False;Integrated Security=True;"); } }'],
  ["CS-601",
    'using System.IO.Pipes; using System.Windows.Forms; public class C { object F() => new NamedPipeServerStream("mypipe"); }',
    'using System.IO.Pipes; using System.Windows.Forms; public class C { object F(PipeSecurity pipeSecurity) => new NamedPipeServerStream("mypipe", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.None, 0, 0, pipeSecurity); }'],
  ["CS-602",
    "using System.IO; using System.Windows.Forms; public class C { void F(string path, string password) { File.WriteAllText(path, password); } }",
    "using System.IO; using System.Security.Cryptography; using System.Text; using System.Windows.Forms; public class C { void F(string path, string password) { var bytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(password), null, DataProtectionScope.CurrentUser); File.WriteAllBytes(path, bytes); } }"],
  ["CS-603",
    'using Microsoft.Maui.Storage; public class C { void F(string token) { Preferences.Set("auth_token", token); } }',
    'using Microsoft.Maui.Storage; using System.Threading.Tasks; public class C { async Task F(string token) { await SecureStorage.SetAsync("auth_token", token); } }'],
  ["CS-604",
    "using System; using Microsoft.Maui.Controls; public class App : Application { protected override void OnAppLinkRequestReceived(Uri uri) { Shell.Current.GoToAsync(uri.PathAndQuery); } }",
    "using System; using Microsoft.Maui.Controls; public class App : Application { protected override void OnAppLinkRequestReceived(Uri uri) { if (uri.Host != \"example.com\") return; Shell.Current.GoToAsync(uri.PathAndQuery); } }"],
  ["CS-605",
    "using Microsoft.Maui.Controls; public class C { private WebView webView; void F(string input) { webView.Source = new UrlWebViewSource { Url = input }; } }",
    "using Microsoft.Maui.Controls; public class C { private WebView webView; void F() { webView.Source = new UrlWebViewSource { Url = \"https://example.com\" }; } }"],
  ["CS-607",
    "using System.ServiceModel; public class C { void F(BasicHttpBinding binding) { binding.Security.Mode = BasicHttpSecurityMode.None; } }",
    "using System.ServiceModel; public class C { void F(BasicHttpBinding binding) { binding.Security.Mode = BasicHttpSecurityMode.Transport; } }"],
  ["CS-608",
    "using System.Windows.Forms; public class C { void F(string password) { Clipboard.SetText(password); } }",
    "using System.Windows.Forms; public class C { void F() { Clipboard.SetText(\"hello\"); } }"],
];

let sourcePositives = 0;
let sourceSafeClean = 0;
for (const [rule, vuln, safe] of [...FIXTURES, ...FIXTURES_2]) {
  const v = has(vuln, rule);
  const s = lacks(safe, rule);
  if (v) sourcePositives++;
  if (s) sourceSafeClean++;
  check(`fixture ${rule} vulnerable flags`, v,
    `got ${ids(vuln).join(",")}`);
  check(`fixture ${rule} safe does not flag`, s,
    `got ${ids(safe).join(",")}`);
}

/* ---- dependency / config fixtures ---- */
const CSPROJ = (inner) =>
  `<Project Sdk="Microsoft.NET.Sdk.Web">\n<PropertyGroup>` +
  `<TargetFramework>net8.0</TargetFramework></PropertyGroup>\n` +
  `<ItemGroup>${inner}</ItemGroup>\n</Project>`;
const DEP_FIXTURES = [
  ["NUGET-401",
    [{ filename: "App.csproj", code: CSPROJ('<PackageReference Include="Newtonsoft.Json" Version="13.*" />') }],
    [{ filename: "App.csproj", code: CSPROJ('<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />') }]],
  ["NUGET-402",
    [{ filename: "NuGet.config", code: '<configuration><packageSources><add key="local" value="http://nuget.example.com/v3/index.json" /></packageSources></configuration>' }],
    [{ filename: "NuGet.config", code: '<configuration><packageSources><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>' }]],
  ["NUGET-403",
    [{ filename: "NuGet.config", code: '<configuration><packageSources><add key="corp" value="https://nuget.corp.example/v3/index.json" /></packageSources></configuration>' }],
    [{ filename: "NuGet.config", code: '<configuration><packageSources><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>' }]],
  ["NUGET-404",
    [{ filename: "NuGet.config", code: '<configuration><packageSources><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /><add key="corp" value="https://nuget.corp.example/v3/index.json" /></packageSources></configuration>' }],
    [{ filename: "NuGet.config", code: '<configuration><packageSources><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /><add key="corp" value="https://nuget.corp.example/v3/index.json" /></packageSources><packageSourceMapping><packageSource key="corp"><package pattern="Corp.*" /></packageSource></packageSourceMapping></configuration>' }]],
  ["NUGET-405",
    [{ filename: "App.csproj", code: CSPROJ('<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />') },
     { filename: "packages.lock.json", code: JSON.stringify({ version: 1, dependencies: { "net8.0": { "Serilog": { type: "Direct", resolved: "3.1.1" } } } }) }],
    [{ filename: "App.csproj", code: CSPROJ('<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />') },
     { filename: "packages.lock.json", code: JSON.stringify({ version: 1, dependencies: { "net8.0": { "Newtonsoft.Json": { type: "Direct", resolved: "13.0.3" } } } }) }]],
  ["NUGET-407",
    [{ filename: "packages.config", code: '<packages><package id="Newtonsoft.Json" version="13.0.3" /></packages>' }],
    [{ filename: "App.csproj", code: CSPROJ('<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />') }]],
  ["NUGET-408",
    [{ filename: "Directory.Packages.props", code: '<Project><ItemGroup><PackageVersion Include="Serilog" Version="*" /></ItemGroup></Project>' }],
    [{ filename: "Directory.Packages.props", code: '<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.1.1" /></ItemGroup></Project>' }]],
  ["NUGET-409",
    [{ filename: "NuGet.config", code: '<configuration><packageSourceCredentials><corp><add key="Username" value="ci" /><add key="ClearTextPassword" value="hunter2secret" /></corp></packageSourceCredentials></configuration>' }],
    [{ filename: "NuGet.config", code: '<configuration><packageSources><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>' }]],
  ["NUGET-410",
    [{ filename: "App.csproj", code: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><RestoreSources>http://nuget.example.com/v3/index.json</RestoreSources></PropertyGroup></Project>' }],
    [{ filename: "App.csproj", code: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><RestoreSources>https://api.nuget.org/v3/index.json</RestoreSources></PropertyGroup></Project>' }]],
  ["NUGET-411",
    [{ filename: "App.csproj", code: CSPROJ('<PackageReference Include="Serilog" />') }],
    [{ filename: "App.csproj", code: CSPROJ('<PackageReference Include="Serilog" Version="3.1.1" />') }]],
  ["NUGET-412",
    [{ filename: "Directory.Build.targets", code: '<Project><Target Name="CustomStep" AfterTargets="Build"><Exec Command="echo hi" /></Target></Project>' }],
    [{ filename: "Directory.Build.props", code: '<Project><PropertyGroup><LangVersion>12</LangVersion></PropertyGroup></Project>' }]],
];
let depPositives = 0;
let depSafeClean = 0;
for (const [rule, vuln, safe] of DEP_FIXTURES) {
  const v = depIds(vuln).includes(rule);
  const s = !depIds(safe).includes(rule);
  if (v) depPositives++;
  if (s) depSafeClean++;
  check(`dep fixture ${rule} vulnerable flags`, v,
    `got ${depIds(vuln).join(",")}`);
  check(`dep fixture ${rule} safe does not flag`, s,
    `got ${depIds(safe).join(",")}`);
}
// advisory correlation: labelled test-fixture intel only, never a
// fabricated real advisory
const testIntel = [{
  package: "Newtonsoft.Json", affected: "<13.0.1",
  id: "TEST-FIXTURE-OSV-1", severity: "HIGH",
  source: "labelled test fixture", fixedVersion: "13.0.1",
}];
check("NUGET-406 imported intel match flags",
  depIds([{ filename: "App.csproj",
    code: CSPROJ('<PackageReference Include="Newtonsoft.Json" Version="12.0.3" />') }],
    { intel: testIntel }).includes("NUGET-406"));
check("NUGET-406 fixed version does not flag",
  !depIds([{ filename: "App.csproj",
    code: CSPROJ('<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />') }],
    { intel: testIntel }).includes("NUGET-406"));
check("NUGET-406 empty shipped intel flags nothing",
  !depIds([{ filename: "App.csproj",
    code: CSPROJ('<PackageReference Include="Newtonsoft.Json" Version="12.0.3" />') }])
    .includes("NUGET-406"));
const outdatedIntel = [{
  package: "Serilog", latestVersion: "4.0.0",
  source: "labelled test fixture",
}];
check("NUGET-413 imported outdated metadata flags",
  depIds([{ filename: "App.csproj",
    code: CSPROJ('<PackageReference Include="Serilog" Version="3.1.1" />') }],
    { intel: outdatedIntel }).includes("NUGET-413"));
check("NUGET-413 current version does not flag",
  !depIds([{ filename: "App.csproj",
    code: CSPROJ('<PackageReference Include="Serilog" Version="4.0.0" />') }],
    { intel: outdatedIntel }).includes("NUGET-413"));
depPositives += 2;
depSafeClean += 2;

const CFG_FIXTURES = [
  ["CFG-501",
    [{ filename: "appsettings.json", code: JSON.stringify({ ApiKey: "supersecret123456" }) }],
    [{ filename: "appsettings.json", code: JSON.stringify({ ApiKey: "changeme" }) }]],
  ["CFG-502",
    [{ filename: "appsettings.json", code: JSON.stringify({ ConnectionStrings: { Default: "Server=db;Database=app;User Id=sa;Password=Str0ngPass;" } }) }],
    [{ filename: "appsettings.json", code: JSON.stringify({ ConnectionStrings: { Default: "Server=db;Database=app;Integrated Security=True;" } }) }]],
  ["CFG-503",
    [{ filename: "appsettings.json", code: JSON.stringify({ DetailedErrors: true }) }],
    [{ filename: "appsettings.Development.json", code: JSON.stringify({ DetailedErrors: true }) }]],
  ["CFG-504",
    [{ filename: "web.config", code: '<configuration><system.web><compilation debug="true" targetFramework="4.8" /></system.web></configuration>' }],
    [{ filename: "web.config", code: '<configuration><system.web><compilation debug="false" targetFramework="4.8" /></system.web></configuration>' }]],
  ["CFG-505",
    [{ filename: "web.config", code: '<configuration><system.web><customErrors mode="Off" /><trace enabled="true" /></system.web></configuration>' }],
    [{ filename: "web.config", code: '<configuration><system.web><customErrors mode="On" /><trace enabled="false" /></system.web></configuration>' }]],
  ["CFG-506",
    [{ filename: "appsettings.json", code: JSON.stringify({ Logging: { LogLevel: { Default: "Debug" } } }) }],
    [{ filename: "appsettings.json", code: JSON.stringify({ Logging: { LogLevel: { Default: "Information" } } }) }]],
  ["CFG-507",
    [{ filename: "appsettings.json", code: JSON.stringify({ AllowedHosts: "*" }) }],
    [{ filename: "appsettings.json", code: JSON.stringify({ AllowedHosts: "app.example.com" }) }]],
  ["CFG-508",
    [{ filename: "launchSettings.json", code: JSON.stringify({ profiles: { http: { applicationUrl: "http://localhost:5000" } } }) }],
    [{ filename: "launchSettings.json", code: JSON.stringify({ profiles: { https: { applicationUrl: "https://localhost:5001" } } }) }]],
  ["CFG-509",
    [{ filename: "appsettings.json", code: JSON.stringify({ Jwt: { SigningKey: "short-key" } }) }],
    [{ filename: "appsettings.json", code: JSON.stringify({ Jwt: { SigningKey: "a-very-long-signing-key-value-0123456789abcdef" } }) }]],
  ["CFG-510",
    [{ filename: "appsettings.json", code: JSON.stringify({ Http: { ValidateCertificate: false } }) }],
    [{ filename: "appsettings.json", code: JSON.stringify({ Http: { ValidateCertificate: true } }) }]],
  ["CS-606",
    [{ filename: "AndroidManifest.xml", code: '<manifest><application android:usesCleartextTraffic="true"><activity android:name=".MainActivity" android:exported="true" /></application></manifest>' }],
    [{ filename: "AndroidManifest.xml", code: '<manifest><application android:usesCleartextTraffic="false"><activity android:name=".MainActivity" android:exported="false" /></application></manifest>' }]],
];
let cfgPositives = 0;
let cfgSafeClean = 0;
for (const [rule, vuln, safe] of CFG_FIXTURES) {
  const v = cfgIds(vuln).includes(rule);
  const s = !cfgIds(safe).includes(rule);
  if (v) cfgPositives++;
  if (s) cfgSafeClean++;
  check(`config fixture ${rule} vulnerable flags`, v,
    `got ${cfgIds(vuln).join(",")}`);
  check(`config fixture ${rule} safe does not flag`, s,
    `got ${cfgIds(safe).join(",")}`);
}

/* ---- rule registry / counts ---- */
check("105 rules", CSHARP_RULES.length === 105,
  String(CSHARP_RULES.length));
const cweSet = new Set(CSHARP_RULES.map((r) => r.cwe));
check("48 distinct CWE", cweSet.size === 48, String(cweSet.size));
const catSet = new Set(CSHARP_RULES.map((r) => r.category));
check("16 rule categories", catSet.size === 16,
  [...catSet].join(","));
check("every rule has BN+EN name/description/remediation + version",
  CSHARP_RULES.every((r) => r.name.bn && r.name.en &&
    r.description.bn && r.description.en &&
    r.remediation.bn && r.remediation.en &&
    r.cwe.startsWith("CWE-") && r.owasp && r.version &&
    r.falsePositives && r.references));
check("preserved SRC IDs present",
  ["SRC-001", "SRC-002", "SRC-013", "SRC-034", "SRC-058",
   "SRC-110", "SRC-111", "SRC-112", "SRC-113", "SRC-114", "SRC-115"]
    .every((id) => CSHARP_RULES.some((r) => r.id === id)));
check("rule IDs unique",
  new Set(CSHARP_RULES.map((r) => r.id)).size === CSHARP_RULES.length);
const registryEntry = ANALYZER_REGISTRY.find(
  (a) => a.languageId === "csharp");
check("registry csharp ruleCount + Phase 50 method",
  registryEntry?.ruleCount === 105 &&
  /Phase 50/.test(registryEntry.method) &&
  /not Roslyn/.test(registryEntry.method),
  JSON.stringify(registryEntry));
const catalog = builtinRuleCatalog();
check("research catalog CSHARP family 105",
  catalog.find((f) => f.family === "CSHARP")?.count === 105);
check("i18n unsupported note carries C# 105 rules BN+EN",
  UI2.unsupportedNote.en.includes("C#/.NET") &&
  UI2.unsupportedNote.en.includes("105 rules") &&
  UI2.unsupportedNote.bn.includes("১০৫"));
check("i18n tool desc 16 AST languages",
  UI2.toolSourceDesc.en.includes("all 16 languages") &&
  UI2.toolSourceDesc.en.includes("C#"));
check("SBOM purl nuget",
  buildPurl("NuGet", "Newtonsoft.Json", "13.0.3") ===
    "pkg:nuget/Newtonsoft.Json@13.0.3");

/* ---- parser: modern C# syntax ---- */
const modern = `
global using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
namespace Demo.App;
public record UserDto(string Name, int Age);
public readonly record struct Point(int X, int Y);
public class Service(string connectionString) : IService
{
    public required string Name { get; init; }
    private readonly List<int> _values = [1, 2, 3];
    public async Task<string?> GetAsync(int id)
    {
        var raw = """
            SELECT Name FROM Users WHERE Id = @id
            """;
        var label = id switch
        {
            < 0 => "negative",
            0 => "zero",
            _ => "positive",
        };
        var items = new List<int> { 1, 2, 3 };
        if (items is [1, 2, .. var rest]) { label += rest.Count; }
        var query = from u in items where u > 0 select u * 2;
        var doubled = items.Where(x => x > 0).Select(x => x * 2).ToList();
        await Task.Delay(1);
        return label + raw.Length + query.Count() + doubled.Count;
    }
    public string Describe(object value) => value switch
    {
        string s => s,
        int n and > 0 => "positive",
        UserDto { Name: var name } => name,
        null => "none",
        _ => "other",
    };
}
public interface IService { }
public static class Extensions
{
    public static string Shout(this string value) => value.ToUpperInvariant();
}
#if DEBUG
public class DebugOnly { }
#else
public class ReleaseOnly { }
#endif
`;
const modernUnit = parseCsharp(modern, "Modern.cs");
check("modern syntax parses without recovery diagnostics",
  !modernUnit.diagnostics.some((d) =>
    d.message.includes("parser recovery")),
  JSON.stringify(modernUnit.diagnostics));
check("modern syntax declarations found",
  modernUnit.declarations >= 8, String(modernUnit.declarations));
check("language hints cover records/primary ctor/collection/raw",
  ["records (C# 9)", "primary constructors (C# 12)",
   "collection expressions (C# 12)", "raw string literals (C# 11)",
   "file-scoped namespace (C# 10)", "global usings (C# 10)"]
    .every((h) => modernUnit.languageHints.includes(h)),
  modernUnit.languageHints.join("; "));
check("preprocessor directives recorded",
  modernUnit.directives.some((d) => d.text.startsWith("#if")));
check("modern sample has no security findings",
  analyzeCsharp(modern, "Modern.cs").findings.length === 0,
  ids(modern).join(","));
const topLevel = `
using Microsoft.AspNetCore.Builder;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/health", () => "ok");
app.Run();
`;
check("top-level statements parse as a method",
  parseCsharp(topLevel, "Program.cs").topLevel !== null);
check("framework detection ASP.NET Core + EF",
  detectCsharpFrameworks([parseCsharp(
    "using Microsoft.AspNetCore.Mvc; using Microsoft.EntityFrameworkCore; public class C : ControllerBase { }",
    "C.cs")]).join(",").includes("ASP.NET Core"));
check("isCsharpSourceFile excludes obj/bin",
  isCsharpSourceFile("src/App.cs") &&
  !isCsharpSourceFile("obj/Debug/App.g.cs") &&
  !isCsharpSourceFile("bin/App.cs"));
check("isCsharpManifest / config detection",
  isCsharpManifest("App.csproj") && isCsharpManifest("App.slnx") &&
  isCsharpManifest("Directory.Packages.props") &&
  isCsharpConfigFile("appsettings.Production.json") &&
  isCsharpConfigFile("web.config"));

/* ---- taint: sources, guards, interprocedural ---- */
const fromQuery = ASP + `[Authorize]
public class C : ControllerBase {
  public IActionResult Get([FromQuery] string next) => Redirect(next);
}`;
const fqResult = analyzeCsharp(fromQuery, "C.cs");
check("FromQuery taint is CONFIRMED",
  fqResult.findings.some((f) => f.ruleId === "CS-110" &&
    f.verification === "CONFIRMED"));
check("evidence carries source-to-sink",
  fqResult.findings.some((f) =>
    f.evidence.includes("source-to-sink")));
const guardedRedirect = CTRL +
  "public IActionResult Get(string next) { if (!Url.IsLocalUrl(next)) return BadRequest(); return Redirect(next); } }";
check("IsLocalUrl guard sanitizes redirect",
  lacks(guardedRedirect, "CS-110"), ids(guardedRedirect).join(","));
const helperProject = [
  { filename: "Helper.cs", code:
    "using System.Diagnostics; public static class Helper { public static void Run(string cmd) { Process.Start(cmd); } }" },
  { filename: "Api.cs", code: ASP +
    "[Authorize] public class C : ControllerBase { public IActionResult Get([FromQuery] string cmd) { Helper.Run(cmd); return Ok(); } }" },
];
const helperResult = analyzeCsharpProject(helperProject);
check("interprocedural sink summary flags caller",
  helperResult.findings.some((f) => f.ruleId === "CS-101" &&
    f.evidence.includes("interprocedural")),
  helperResult.findings.map((f) => f.ruleId).join(","));
const returnTaint = [
  { filename: "Helper.cs", code:
    "public static class Helper { public static string Echo(string value) => value; }" },
  { filename: "Api.cs", code: ASP +
    "[Authorize] public class C : ControllerBase { public IActionResult Get([FromQuery] string next) => Redirect(Helper.Echo(next)); }" },
];
check("interprocedural return taint reaches sink",
  analyzeCsharpProject(returnTaint).findings
    .some((f) => f.ruleId === "CS-110"));
const partialProject = [
  { filename: "Part1.cs", code: ASP +
    "[Authorize] public partial class C : ControllerBase { }" },
  { filename: "Part2.cs", code: ASP +
    "public partial class C { [HttpGet] public IActionResult GetUsers() => Ok(); }" },
];
check("partial class [Authorize] merges across files",
  !analyzeCsharpProject(partialProject).findings
    .some((f) => f.ruleId === "ASP-201"),
  analyzeCsharpProject(partialProject).findings
    .map((f) => f.ruleId).join(","));
const globalFallback = [
  { filename: "Program.cs", code: PROG +
    "builder.Services.AddAuthorization(options => { options.FallbackPolicy = new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); });\nvar app = builder.Build();\n" + PROG_SAFE_TAIL },
  { filename: "Api.cs", code: ASP +
    "public class C : ControllerBase { [HttpGet] public IActionResult GetUsers() => Ok(); }" },
];
check("global fallback policy satisfies authorization",
  !analyzeCsharpProject(globalFallback).findings
    .some((f) => f.ruleId === "ASP-201"),
  analyzeCsharpProject(globalFallback).findings
    .map((f) => f.ruleId).join(","));

/* ---- secure sample project: zero findings ---- */
const secureProject = [
  { filename: "Program.cs", code: PROG +
    "builder.Services.AddAuthentication().AddJwtBearer(options => { options.Authority = \"https://idp.example.com\"; options.RequireHttpsMetadata = true; });\n" +
    "builder.Services.AddCors(options => options.AddPolicy(\"x\", policy => policy.WithOrigins(\"https://app.example.com\").AllowCredentials()));\n" +
    "builder.Services.AddRateLimiter(options => { });\n" +
    "var app = builder.Build();\n" + PROG_SAFE_TAIL },
  { filename: "UsersController.cs", code:
    "using System.Threading.Tasks;\nusing Microsoft.AspNetCore.Mvc;\nusing Microsoft.EntityFrameworkCore;\n" +
    "public class AppDb : DbContext { public DbSet<User> Users { get; set; } }\n" +
    "public class User { public int Id { get; set; } public string Name { get; set; } }\n" +
    "[Authorize] [ApiController] [Route(\"api/users\")]\n" +
    "public class UsersController : ControllerBase {\n" +
    "  private readonly AppDb _db;\n" +
    "  [HttpGet(\"{id}\")] public async Task<IActionResult> Get(int id) {\n" +
    "    var users = await _db.Users.FromSqlInterpolated($\"SELECT * FROM Users WHERE Id = {id}\").ToListAsync();\n" +
    "    return Ok(users);\n  }\n}" },
  { filename: "App.csproj", code: CSPROJ(
    '<PackageReference Include="Microsoft.EntityFrameworkCore.SqlServer" Version="8.0.0" />' +
    '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />') },
  { filename: "appsettings.json", code: JSON.stringify({
      Logging: { LogLevel: { Default: "Information" } },
      AllowedHosts: "app.example.com",
      ConnectionStrings: { Default: "Server=db;Database=app;Integrated Security=True;Encrypt=True;" },
    }) },
];
const secureResult = analyzeCsharpProject(secureProject);
check("secure sample project has zero findings",
  secureResult.findings.length === 0,
  secureResult.findings.map((f) =>
    `${f.ruleId}@${f.reference.value}:${f.reference.line}`).join(", "));
check("secure project details: TFM + frameworks + purls",
  secureResult.details.targetFrameworks.includes("net8.0") &&
  secureResult.details.frameworks.includes("ASP.NET Core") &&
  secureResult.details.sbomPurls.includes("pkg:nuget/Newtonsoft.Json@13.0.3"),
  JSON.stringify(secureResult.details));

/* ---- secret redaction ---- */
const secretResult = analyzeCsharp(
  'public class C { private const string ApiKey = "supersecret123"; string conn = "Server=db;Password=Str0ngPass;Database=app;"; }',
  "C.cs");
check("secret values never appear in evidence",
  secretResult.findings.length > 0 &&
  !JSON.stringify(secretResult.findings).includes("supersecret123") &&
  !JSON.stringify(secretResult.findings).includes("Str0ngPass"));

/* ---- options: disable / custom / suppression ---- */
check("disabledRules respected",
  !ids(FIXTURES[0][1], "Input.cs", { disabledRules: ["SRC-001"] })
    .includes("SRC-001"));
check("custom declarative rule",
  ids("public class C { void F() { DangerousCall(); } }", "Input.cs",
    { customRules: [{ id: "CUSTOM-1", pattern: "DangerousCall",
        message: "DangerousCall is banned" }] }).includes("CUSTOM-1"));
check("comment suppression with justification",
  lacks("public class C {\n  // safephone:suppress SRC-001 test fixture only\n  private const string ApiKey = \"supersecret123\";\n}",
    "SRC-001"));
check("options suppression",
  !analyzeCsharp(FIXTURES[0][1], "Input.cs",
    { suppressions: [{ ruleId: "SRC-001",
        justification: "fixture" }] })
    .findings.some((f) => f.ruleId === "SRC-001"));

/* ---- dependency parse details ---- */
const depParse = parseCsharpDependencies([
  { filename: "App.slnx", code: '<Solution><Project Path="src/App/App.csproj" /></Solution>' },
  { filename: "global.json", code: JSON.stringify({ sdk: { version: "8.0.100" } }) },
  { filename: "Directory.Packages.props", code: '<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.1.1" /></ItemGroup></Project>' },
  { filename: "App.csproj", code: '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFrameworks>net8.0;netstandard2.0</TargetFrameworks><LangVersion>12</LangVersion><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Serilog" /><PackageReference Include="StyleCop.Analyzers" Version="1.1.118" OutputItemType="Analyzer" /><ProjectReference Include="../Lib/Lib.csproj" /></ItemGroup></Project>' },
]);
check("csproj parse: TFM/LangVersion/Nullable/SDK/refs",
  depParse.projects[0].targetFrameworks.join(",") ===
    "net8.0,netstandard2.0" &&
  depParse.projects[0].langVersion === "12" &&
  depParse.projects[0].nullable === "enable" &&
  depParse.projects[0].sdk === "Microsoft.NET.Sdk.Web" &&
  depParse.projects[0].projectReferences.length === 1 &&
  depParse.projects[0].analyzerReferences.includes("StyleCop.Analyzers"));
check("central version resolves PackageReference without Version",
  depParse.dependencies.some((d) => d.name === "Serilog" &&
    d.version === "3.1.1" && d.kind === "direct"));
check("slnx + global.json parse",
  depParse.solutionProjects.includes("src/App/App.csproj") &&
  depParse.sdkVersion === "8.0.100");
check("version affected interval + range",
  csharpVersionAffected("12.0.3", "<13.0.1") &&
  !csharpVersionAffected("13.0.3", "<13.0.1") &&
  csharpVersionAffected("1.5.0", "[1.0,2.0)") &&
  !csharpVersionAffected("2.0.0", "[1.0,2.0)"));

/* ---- reports ---- */
const reportResult = analyzeCsharpProject([
  { filename: "Api.cs", code: ASP +
    "public class C : ControllerBase { [HttpGet] public IActionResult Get(string input) => Redirect(input); }" },
  { filename: "App.csproj", code: CSPROJ(
    '<PackageReference Include="Newtonsoft.Json" Version="13.*" />') },
]);
const sarif = JSON.parse(csharpReportSarif(reportResult));
check("SARIF 2.1.0 structural shape",
  sarif.version === "2.1.0" &&
  sarif.runs[0].tool.driver.name.includes("C#") &&
  sarif.runs[0].results.length === reportResult.findings.length &&
  sarif.runs[0].results.every((r) => r.ruleId && r.locations[0]
    .physicalLocation.region.startLine >= 1));
const jsonReport = JSON.parse(csharpReportJson(reportResult));
check("JSON report carries Roslyn-not-used + limitations",
  jsonReport.roslynVersion === "not used" &&
  /NOT Roslyn/.test(jsonReport.limitations));
check("CSV report header + rows",
  csharpReportCsv(reportResult).startsWith("ruleId,severity,cwe") &&
  csharpReportCsv(reportResult).split("\n").length ===
    reportResult.findings.length + 1);
check("HTML report contains findings + limitations",
  csharpReportHtml(reportResult).includes("C# / .NET Security Report") &&
  csharpReportHtml(reportResult).includes("NOT Roslyn"));
const pdf = csharpReportPdf(reportResult);
const pdfText = new TextDecoder().decode(pdf);
check("PDF report is a real PDF 1.4 document",
  pdfText.startsWith("%PDF-1.4") && pdfText.includes("%%EOF") &&
  pdfText.includes("xref"));

/* ---- source.ts integration ---- */
const single = analyzeSource(
  ASP + "public class C : ControllerBase { [HttpGet] public IActionResult Get(string input) => Redirect(input); }",
  "csharp", "Api.cs", "deep");
check("analyzeSource csharp AST details",
  single.details.csharpRules === "105" &&
  /Phase 50/.test(single.details.method) &&
  /not Roslyn/i.test(single.details.method) &&
  single.findings.some((f) => f.ruleId === "CS-110"));
const project = await analyzeProject([
  { name: "Api.cs", text: ASP +
    "[Authorize] public class C : ControllerBase { [HttpGet] public IActionResult Get(string input) => Redirect(input); }" },
  { name: "App.csproj", text: CSPROJ(
    '<PackageReference Include="Serilog" Version="*" />') },
  { name: "appsettings.json", text: JSON.stringify({ ApiKey: "supersecret123456" }) },
  { name: "obj/Debug/Generated.g.cs", text:
    'public class G { private const string ApiKey = "supersecret123"; }' },
], { mode: "deep" });
check("analyzeProject csharp + NuGet + config, obj/ skipped",
  project.details.csharpRules === "105" &&
  project.findings.some((f) => f.ruleId === "CS-110") &&
  project.findings.some((f) => f.ruleId === "NUGET-401") &&
  project.findings.some((f) => f.ruleId === "CFG-501") &&
  !project.findings.some((f) =>
    f.reference.value.includes("Generated.g.cs")),
  project.findings.map((f) => f.ruleId).join(","));
const depResult = analyzeDependencies([
  { name: "App.csproj", text: CSPROJ(
    '<PackageReference Include="Serilog" Version="*" />') },
]);
check("analyzeDependencies routes csproj to NuGet engine",
  depResult.findings.some((f) => f.ruleId === "NUGET-401"));
const malformed = analyzeSource(
  "public class { void ((( broken", "csharp", "Broken.cs", "deep");
check("malformed C# does not throw (labelled fallback path)",
  malformed && Array.isArray(malformed.findings));

/* ---- benchmark / large project ---- */
const benchFiles = [];
for (let i = 0; i < 40; i++) {
  benchFiles.push({ filename: `Service${i}.cs`, code:
    "using System;\nusing System.Collections.Generic;\n" +
    `public class Service${i} {\n` +
    Array.from({ length: 12 }, (_, j) =>
      `  public int Method${j}(int value) { var total = value + ${j}; ` +
      `if (total > 100) total = 100; return total; }`).join("\n") +
    "\n}\n" });
}
benchFiles.push({ filename: "App.csproj", code: CSPROJ(
  '<PackageReference Include="Serilog" Version="3.1.1" />') });
const bench = benchmarkCsharp(benchFiles);
check("benchmark measured (40 files)",
  bench.files === 41 && bench.loc > 500 &&
  bench.parseMs >= 0 && bench.analyzeMs >= 0 &&
  bench.dependencyMs >= 0,
  JSON.stringify(bench));
console.log(`benchmark: ${JSON.stringify(bench)}`);
console.log(`FP matrix: source positives ${sourcePositives}/${
  FIXTURES.length + FIXTURES_2.length}, source safe clean ${
  sourceSafeClean}/${FIXTURES.length + FIXTURES_2.length}, ` +
  `dep positives ${depPositives}, dep safe clean ${depSafeClean}, ` +
  `config positives ${cfgPositives}/${CFG_FIXTURES.length}, ` +
  `config safe clean ${cfgSafeClean}/${CFG_FIXTURES.length}`);

console.log(`\nPhase 50 C# tests: ${pass} passed, ${fail} failed`);
if (fail) {
  for (const f of failures) console.log(`FAIL: ${f}`);
  process.exit(1);
}
