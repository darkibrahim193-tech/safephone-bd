/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 47 — Professional Go Analyzer tests.
// Every rule gets a positive fixture (must flag) and a safe
// fixture (must NOT flag). Samples are analyzed statically and
// never executed.
import {
  GO_RULES, parseGo, analyzeGo, analyzeGoProject,
  analyzeGoDependencySpecs, parseGoDependencies, goVersionAffected,
  goReportSarif, goReportCsv, goReportHtml, goReportJson,
  goReportPdf, benchmarkGo,
} from "./dist/go.js";
import { analyzeSource, analyzeProject, ANALYZER_REGISTRY }
  from "./dist/source.js";
import { builtinRuleCatalog } from "./dist/research.js";

let pass = 0;
let fail = 0;
const failures = [];
function check(name, condition, detail = "") {
  if (condition) { pass++; }
  else { fail++; failures.push(`${name}${detail ? ` — ${detail}` : ""}`); }
}
const ids = (code, name = "main.go", options) =>
  analyzeGo(code, name, options).findings.map((f) => f.ruleId);
const has = (code, rule, name) => ids(code, name).includes(rule);
const lacks = (code, rule, name) => !ids(code, name).includes(rule);

const HTTP = `package main
import "net/http"
`;
const GIN = `package main
import "github.com/gin-gonic/gin"
`;
const ECHO = `package main
import "github.com/labstack/echo/v4"
`;
const FIBER = `package main
import "github.com/gofiber/fiber/v2"
`;

/* ---- per-rule fixtures: [rule, vulnerable, safe] ---- */
const FIXTURES = [
  ["SRC-001",
    `package main
func main() { password := "supersecret123"; _ = password }`,
    `package main
import "os"
func main() { password := os.Getenv("DB_PASSWORD"); _ = password }`],
  ["SRC-002",
    `package main
const k = "-----BEGIN PRIVATE KEY----- MIIBVwIBADANBg"
func main() { _ = k }`,
    `package main
import "os"
func main() { k := os.Getenv("SIGNING_KEY"); _ = k }`],
  ["SRC-013",
    `package main
import "crypto/md5"
func main() { sum := md5.Sum([]byte("password")); _ = sum }`,
    `package main
import "crypto/sha256"
func main() { sum := sha256.Sum256([]byte("data")); _ = sum }`],
  ["SRC-034",
    `package main
import "crypto/tls"
func main() { cfg := &tls.Config{InsecureSkipVerify: true}; _ = cfg }`,
    `package main
import "crypto/tls"
func main() { cfg := &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}; _ = cfg }`],
  ["SRC-090",
    `package main
import "fmt"
func find(db DB, id string) { rows, _ := db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id)); _ = rows }`,
    `package main
func find(db DB, id string) { rows, _ := db.Query("SELECT * FROM users WHERE id = ?", id); _ = rows }`],
  ["SRC-091",
    `package main
import "os/exec"
func run(dir string) { cmd := exec.Command("sh", "-c", "ls "+dir); _ = cmd }`,
    `package main
import "os/exec"
func run(dir string) { cmd := exec.Command("ls", "-la", dir); _ = cmd }`],
  ["SRC-092",
    `package main
import "math/rand"
func main() { token := rand.Intn(1000000); _ = token }`,
    `package main
import "crypto/rand"
func main() { token := make([]byte, 32); rand.Read(token); _ = token }`],
  ["SRC-093",
    `package main
import ("net/http"; "text/template")
var tmpl = template.Must(template.New("p").Parse("<p>{{.}}</p>"))
func h(w http.ResponseWriter, r *http.Request) { tmpl.Execute(w, r.FormValue("name")) }`,
    `package main
import ("net/http"; "html/template")
var tmpl = template.Must(template.New("p").Parse("<p>{{.}}</p>"))
func h(w http.ResponseWriter, r *http.Request) { tmpl.Execute(w, r.FormValue("name")) }`],
  ["SRC-094",
    HTTP + `import "os"
func h(w http.ResponseWriter, r *http.Request) { data, _ := os.ReadFile(r.FormValue("f")); _ = data }`,
    HTTP + `import "os"
func h(w http.ResponseWriter, r *http.Request) { data, _ := os.ReadFile("/var/app/manual.pdf"); _ = data }`],
  ["SRC-095",
    HTTP + `import "encoding/gob"
func h(w http.ResponseWriter, r *http.Request) { var v interface{}; gob.NewDecoder(r.Body).Decode(&v) }`,
    HTTP + `import "encoding/json"
func h(w http.ResponseWriter, r *http.Request) { var v interface{}; json.NewDecoder(r.Body).Decode(&v) }`],
  ["GO-101",
    `package main
import ("fmt"; "github.com/go-ldap/ldap/v3")
func find(conn *ldap.Conn, user string) {
  req := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uid=%s)", user), nil, nil)
  conn.Search(req)
}`,
    `package main
import ("fmt"; "github.com/go-ldap/ldap/v3")
func find(conn *ldap.Conn, user string) {
  req := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(user)), nil, nil)
  conn.Search(req)
}`],
  ["GO-102",
    `package main
import ("fmt"; "github.com/antchfx/xmlquery")
func find(doc *xmlquery.Node, name string) { _ = xpath.Query(doc, fmt.Sprintf("//user[name='%s']", name)) }`,
    `package main
import "github.com/antchfx/xmlquery"
func find(doc *xmlquery.Node) { _ = xpath.Query(doc, "//user[@id=1]") }`],
  ["GO-103",
    `package main
import "html/template"
func render(userTemplate string) { t, _ := template.New("p").Parse(userTemplate); _ = t }`,
    `package main
import "html/template"
func render() { t, _ := template.New("p").Parse("<h1>{{.Title}}</h1>"); _ = t }`],
  ["GO-104",
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Custom", r.FormValue("v")) }`,
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Custom", "fixed") }`],
  ["GO-105",
    HTTP + `import "log"
func h(w http.ResponseWriter, r *http.Request) { log.Printf("login attempt %s", r.FormValue("u")) }`,
    HTTP + `import "log"
func h(w http.ResponseWriter, r *http.Request) { log.Printf("login attempt started") }`],
  ["GO-106",
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { resp, _ := http.Get(r.FormValue("url")); defer resp.Body.Close() }`,
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { resp, _ := http.Get("https://api.example.com/status"); defer resp.Body.Close() }`],
  ["GO-107",
    `package main
import "net/http"
func main() { resp, _ := http.Get("http://api.example.com/data"); defer resp.Body.Close() }`,
    `package main
import "net/http"
func main() { resp, _ := http.Get("https://api.example.com/data"); defer resp.Body.Close() }`],
  ["GO-108",
    `package main
import "crypto/tls"
func main() { cfg := &tls.Config{MinVersion: tls.VersionTLS10}; _ = cfg }`,
    `package main
import "crypto/tls"
func main() { cfg := &tls.Config{MinVersion: tls.VersionTLS13}; _ = cfg }`],
  ["GO-109",
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.FormValue("next"), 302) }`,
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/home", 302) }`],
  ["GO-110",
    `package main
import "github.com/rs/cors"
func main() { opts := cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true}; _ = opts }`,
    `package main
import "github.com/rs/cors"
func main() { opts := cors.Options{AllowedOrigins: []string{"https://app.example.com"}, AllowCredentials: true}; _ = opts }`],
  ["GO-111",
    `package main
import "github.com/golang-jwt/jwt/v5"
func parse(token string) { parsed, _ := jwt.ParseUnverified(token, &jwt.MapClaims{}); _ = parsed }`,
    `package main
import ("fmt"; "github.com/golang-jwt/jwt/v5")
func parse(token string, key []byte) {
  parsed, _ := jwt.Parse(token, func(t *jwt.Token) (interface{}, error) {
    if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok { return nil, fmt.Errorf("bad method") }
    return key, nil
  })
  _ = parsed
}`],
  ["GO-112",
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"}) }`,
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}) }`],
  ["GO-113",
    `package main
import "golang.org/x/crypto/bcrypt"
func main() { hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4); _ = hash }`,
    `package main
import "golang.org/x/crypto/bcrypt"
func main() { hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 12); _ = hash }`],
  ["GO-114",
    `package main
func check(token string, provided string) bool { return token == provided }`,
    `package main
import "crypto/subtle"
func check(token string, provided string) bool { return subtle.ConstantTimeCompare([]byte(token), []byte(provided)) == 1 }`],
  ["GO-115",
    `package main
import "crypto/aes"
func main() { block, _ := aes.NewCipher([]byte("hardcodedkey1234")); _ = block }`,
    `package main
import "crypto/aes"
func main(key []byte) { block, _ := aes.NewCipher(key); _ = block }`],
  ["GO-116",
    `package main
func seal(gcm GCM, data []byte) []byte { nonce := []byte("1234567890ab"); return gcm.Seal(nil, nonce, data, nil) }`,
    `package main
import ("crypto/rand"; "io")
func seal(gcm GCM, data []byte) []byte { nonce := make([]byte, 12); io.ReadFull(rand.Reader, nonce); return gcm.Seal(nil, nonce, data, nil) }`],
  ["GO-117",
    `package main
import "crypto/des"
func main(key []byte) { block, _ := des.NewCipher(key); _ = block }`,
    `package main
import "crypto/aes"
func main(key []byte) { block, _ := aes.NewCipher(key); _ = block }`],
  ["GO-118",
    `package main
import "os"
func save(data []byte) { os.WriteFile("report.txt", data, 0777) }`,
    `package main
import "os"
func save(data []byte) { os.WriteFile("report.txt", data, 0600) }`],
  ["GO-119",
    `package main
import ("fmt"; "os")
func save(id int, data []byte) { f, _ := os.Create(fmt.Sprintf("/tmp/report-%d.txt", id)); defer f.Close() }`,
    `package main
import "os"
func save(data []byte) { f, _ := os.CreateTemp("", "report-*.txt"); defer f.Close() }`],
  ["GO-120",
    `package main
import ("archive/zip"; "os"; "path/filepath")
func extract(reader *zip.Reader, dest string, data []byte) {
  for _, f := range reader.File {
    path := filepath.Join(dest, f.Name)
    os.WriteFile(path, data, 0600)
  }
}`,
    `package main
import ("archive/zip"; "os"; "path/filepath"; "strings")
func extract(reader *zip.Reader, dest string, data []byte) {
  for _, f := range reader.File {
    path := filepath.Join(dest, f.Name)
    if !strings.HasPrefix(path, dest) { continue }
    os.WriteFile(path, data, 0600)
  }
}`],
  ["GO-121",
    `package main
var cache = map[string]int{}
func main() { go func() { cache["x"] = 1 }() }`,
    `package main
import "sync"
var cache = map[string]int{}
var mu sync.Mutex
func main() { go func() { mu.Lock(); cache["x"] = 1; mu.Unlock() }() }`],
  ["GO-122",
    `package main
import "context"
func run() { ctx, _ := context.WithCancel(context.Background()); _ = ctx }`,
    `package main
import "context"
func run() { ctx, cancel := context.WithCancel(context.Background()); defer cancel(); _ = ctx }`],
  ["GO-123",
    `package main
import ("fmt"; "net/http")
func main() { resp, _ := http.Get("https://api.example.com"); fmt.Println(resp.Status) }`,
    `package main
import ("fmt"; "net/http")
func main() { resp, _ := http.Get("https://api.example.com"); defer resp.Body.Close(); fmt.Println(resp.Status) }`],
  ["GO-124",
    `package main
import "unsafe"
func main(ptr unsafe.Pointer) { p := unsafe.Pointer(uintptr(ptr) + uintptr(8)); _ = p }`,
    `package main
import "unsafe"
func main() { x := 1; p := unsafe.Pointer(&x); _ = p }`],
  ["GO-125",
    HTTP + `import "reflect"
func h(w http.ResponseWriter, r *http.Request) { reflect.ValueOf(svc).MethodByName(r.FormValue("m")).Call(nil) }`,
    `package main
import "reflect"
func main() { reflect.ValueOf(svc).MethodByName("Status").Call(nil) }`],
  ["GO-126",
    HTTP + `import "plugin"
func h(w http.ResponseWriter, r *http.Request) { p, _ := plugin.Open(r.FormValue("p")); _ = p }`,
    `package main
import "plugin"
func main() { p, _ := plugin.Open("/opt/app/plugin.so"); _ = p }`],
  ["GO-127",
    HTTP + `import "encoding/xml"
func h(w http.ResponseWriter, r *http.Request) { decoder := xml.NewDecoder(r.Body); decoder.Strict = false; _ = decoder }`,
    HTTP + `import "encoding/xml"
func h(w http.ResponseWriter, r *http.Request) { decoder := xml.NewDecoder(r.Body); decoder.Strict = true; _ = decoder }`],
  ["GO-128",
    `package main
import _ "net/http/pprof"
func main() {}`,
    `package main
import "net/http"
func main() { _ = http.MethodGet }`],
  ["GO-129",
    HTTP + `import "time"
func main(mux *http.ServeMux) { srv := &http.Server{Addr: ":8080", Handler: mux}; _ = srv; _ = time.Second }`,
    HTTP + `import "time"
func main(mux *http.ServeMux) { srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 5 * time.Second}; _ = srv }`],
  ["GO-130",
    HTTP + `import "io"
func h(w http.ResponseWriter, r *http.Request) { body, _ := io.ReadAll(r.Body); _ = body }`,
    HTTP + `import "io"
func h(w http.ResponseWriter, r *http.Request) { body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1048576)); _ = body }`],
  ["HTTP-201",
    HTTP + `func main() { http.HandleFunc("/admin/users", listUsers) }`,
    HTTP + `func main() { http.HandleFunc("/admin/users", authMiddleware(listUsers)) }`],
  ["HTTP-202",
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }
func main() { http.HandleFunc("/status", h) }`,
    HTTP + `func h(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Content-Type-Options", "nosniff"); w.Write([]byte("ok")) }
func main() { http.HandleFunc("/status", h) }`],
  ["HTTP-203",
    HTTP + `func h(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("Access-Control-Allow-Origin", "*")
  w.Header().Set("Access-Control-Allow-Credentials", "true")
}`,
    HTTP + `func h(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
  w.Header().Set("Access-Control-Allow-Credentials", "true")
}`],
  ["HTTP-204",
    HTTP + `import "os"
func h(w http.ResponseWriter, r *http.Request) {
  _, header, _ := r.FormFile("f")
  out, _ := os.Create(header.Filename)
  defer out.Close()
}`,
    HTTP + `import ("os"; "path/filepath")
func h(w http.ResponseWriter, r *http.Request) {
  _, header, _ := r.FormFile("f")
  if filepath.Ext(header.Filename) == ".png" {
    out, _ := os.Create(filepath.Join("uploads", "avatar.png"))
    defer out.Close()
  }
}`],
  ["GIN-211",
    GIN + `func main() { r := gin.Default(); r.GET("/admin/users", listUsers) }`,
    GIN + `func main() { r := gin.Default(); r.GET("/admin/users", authMiddleware(), listUsers) }`],
  ["GIN-212",
    GIN + `import "github.com/gin-contrib/cors"
func main() { cfg := cors.Config{AllowAllOrigins: true, AllowCredentials: true}; _ = cfg }`,
    GIN + `import "github.com/gin-contrib/cors"
func main() { cfg := cors.Config{AllowOrigins: []string{"https://app.example.com"}, AllowCredentials: true}; _ = cfg }`],
  ["GIN-213",
    GIN + `func h(c *gin.Context) { file, _ := c.FormFile("f"); c.SaveUploadedFile(file, c.PostForm("path")) }`,
    GIN + `import "path/filepath"
func h(c *gin.Context) {
  file, _ := c.FormFile("f")
  if filepath.Ext(file.Filename) == ".png" { c.SaveUploadedFile(file, "uploads/avatar.png") }
}`],
  ["GIN-214",
    GIN + `func h(c *gin.Context) { c.Redirect(302, c.Query("next")) }`,
    GIN + `func h(c *gin.Context) { c.Redirect(302, "/home") }`],
  ["GIN-215",
    GIN + "type Req struct { Name string }\nfunc h(c *gin.Context) { var req Req; c.ShouldBindJSON(&req) }",
    GIN + "type Req struct { Name string `binding:\"required\"` }\nfunc h(c *gin.Context) { var req Req; c.ShouldBindJSON(&req) }"],
  ["ECHO-221",
    ECHO + `func main() { e := echo.New(); e.GET("/admin/users", listUsers) }`,
    ECHO + `func main() { e := echo.New(); e.GET("/admin/users", listUsers, authMiddleware()) }`],
  ["ECHO-222",
    ECHO + `import "github.com/labstack/echo/v4/middleware"
func main() { cfg := middleware.CORSConfig{AllowOrigins: []string{"*"}, AllowCredentials: true}; _ = cfg }`,
    ECHO + `import "github.com/labstack/echo/v4/middleware"
func main() { cfg := middleware.CORSConfig{AllowOrigins: []string{"https://app.example.com"}, AllowCredentials: true}; _ = cfg }`],
  ["ECHO-223",
    ECHO + `import "os"
func h(c echo.Context) error { file, _ := c.FormFile("f"); out, _ := os.Create(file.Filename); defer out.Close(); return nil }`,
    ECHO + `import ("os"; "path/filepath")
func h(c echo.Context) error {
  file, _ := c.FormFile("f")
  if filepath.Ext(file.Filename) == ".png" {
    out, _ := os.Create(filepath.Join("uploads", "avatar.png"))
    defer out.Close()
  }
  return nil
}`],
  ["ECHO-224",
    ECHO + `func h(c echo.Context) error { return c.Redirect(302, c.QueryParam("next")) }`,
    ECHO + `func h(c echo.Context) error { return c.Redirect(302, "/home") }`],
  ["ECHO-225",
    ECHO + `func main() { e := echo.New(); e.GET("/status", status) }`,
    ECHO + `import "github.com/labstack/echo/v4/middleware"
func main() { e := echo.New(); e.Use(middleware.Secure()); e.GET("/status", status) }`],
  ["FIBER-231",
    FIBER + `func main() { app := fiber.New(); app.Get("/admin/users", listUsers) }`,
    FIBER + `func main() { app := fiber.New(); app.Get("/admin/users", authMiddleware(), listUsers) }`],
  ["FIBER-232",
    FIBER + `import "github.com/gofiber/fiber/v2/middleware/cors"
func main() { cfg := cors.Config{AllowOrigins: "*", AllowCredentials: true}; _ = cfg }`,
    FIBER + `import "github.com/gofiber/fiber/v2/middleware/cors"
func main() { cfg := cors.Config{AllowOrigins: "https://app.example.com", AllowCredentials: true}; _ = cfg }`],
  ["FIBER-233",
    FIBER + `func h(c *fiber.Ctx) error { c.Cookie(&fiber.Cookie{Name: "session", Value: "abc"}); return nil }`,
    FIBER + `func h(c *fiber.Ctx) error { c.Cookie(&fiber.Cookie{Name: "session", Value: "abc", HTTPOnly: true, Secure: true}); return nil }`],
  ["FIBER-234",
    FIBER + `func h(c *fiber.Ctx) error { file, _ := c.FormFile("f"); return c.SaveFile(file, file.Filename) }`,
    FIBER + `import "path/filepath"
func h(c *fiber.Ctx) error {
  file, _ := c.FormFile("f")
  if filepath.Ext(file.Filename) == ".png" { return c.SaveFile(file, "uploads/avatar.png") }
  return nil
}`],
  ["FIBER-235",
    FIBER + `func h(c *fiber.Ctx) error { return c.Redirect(c.Query("next")) }`,
    FIBER + `func h(c *fiber.Ctx) error { return c.Redirect("/home") }`],
];

for (const [rule, vuln, safe] of FIXTURES) {
  check(`${rule} positive`, has(vuln, rule), JSON.stringify(ids(vuln)));
  check(`${rule} safe negative`, lacks(safe, rule),
    JSON.stringify(ids(safe)));
}
check("fixture count = 59 code rules", FIXTURES.length === 59,
  String(FIXTURES.length));
check("registry has 66 rules", GO_RULES.length === 66,
  String(GO_RULES.length));
check("registry ids unique",
  new Set(GO_RULES.map((r) => r.id)).size === GO_RULES.length);
check("every fixture rule exists in registry",
  FIXTURES.every(([rule]) => GO_RULES.some((r) => r.id === rule)));

/* ---- dependency rules GO-301..307 ---- */
const depIds = (files, options) =>
  analyzeGoDependencySpecs(files, options).specs.map((s) => s.ruleId);
const mod = (body) => [{ name: "go.mod", text:
  `module example.com/app\n\ngo 1.22\n\n${body}\n` }];
check("GO-301 local replace positive",
  depIds(mod("replace example.com/a => ./local/a")).includes("GO-301"));
check("GO-301 safe negative",
  !depIds(mod("require example.com/a v1.2.3")).includes("GO-301"));
check("GO-302 missing go.sum hash positive",
  depIds([...mod("require example.com/a v1.2.3"),
    { name: "go.sum", text: "example.com/b v1.0.0 h1:abc=\n" }])
    .includes("GO-302"));
check("GO-302 safe negative",
  !depIds([...mod("require example.com/a v1.2.3"),
    { name: "go.sum", text: "example.com/a v1.2.3 h1:abc=\nexample.com/a v1.2.3/go.mod h1:def=\n" }])
    .includes("GO-302"));
const intel = [{ id: "GO-2099-0001", name: "example.com/a",
  affected: "<v1.2.4", source: "labelled test fixture",
  updatedAt: "2026-12-23" }];
check("GO-303 imported intel positive",
  depIds(mod("require example.com/a v1.2.3"),
    { intelEntries: intel }).includes("GO-303"));
check("GO-303 fixed version safe",
  !depIds(mod("require example.com/a v1.2.4"),
    { intelEntries: intel }).includes("GO-303"));
check("GO-303 empty intel never fabricates",
  !depIds(mod("require example.com/a v1.2.3")).includes("GO-303"));
check("GO-304 pseudo-version positive",
  depIds(mod("require example.com/a v0.0.0-20230101000000-abcdef123456"))
    .includes("GO-304"));
check("GO-304 safe negative",
  !depIds(mod("require example.com/a v1.2.3")).includes("GO-304"));
check("GO-305 retracted positive",
  depIds(mod("require example.com/a v1.2.3\n\nretract v1.2.3"))
    .includes("GO-305"));
check("GO-305 safe negative",
  !depIds(mod("require example.com/a v1.2.3\n\nretract v1.2.2"))
    .includes("GO-305"));
check("GO-306 fork replace positive",
  depIds(mod("replace example.com/a => example.com/fork v1.2.3"))
    .includes("GO-306"));
check("GO-306 same-module replace safe",
  !depIds(mod("replace example.com/a => example.com/a v1.2.4"))
    .includes("GO-306"));
check("GO-307 old go directive positive",
  depIds([{ name: "go.mod",
    text: "module example.com/app\n\ngo 1.18\n" }]).includes("GO-307"));
check("GO-307 current go safe",
  !depIds(mod("")).includes("GO-307"));
const parsedMod = parseGoDependencies([
  { name: "go.mod", text: `module example.com/app

go 1.22

require (
	example.com/a v1.2.3
	example.com/b v2.0.0 // indirect
)

replace example.com/a => ./local

retract v1.0.0
` },
  { name: "go.work", text: "go 1.22\n\nuse (\n\t.\n\t./sub\n)\n" },
]);
check("go.mod module + go version parsed",
  parsedMod.moduleName === "example.com/app" &&
  parsedMod.goVersion === "1.22");
check("go.mod direct/indirect parsed",
  parsedMod.dependencies.length === 2 &&
  parsedMod.dependencies[0].direct &&
  parsedMod.dependencies[1].indirect);
check("go.work use parsed", parsedMod.workspaceUses.length === 2);
check("version range matching",
  goVersionAffected("v1.2.3", ">=v1.0.0,<v1.2.4") &&
  !goVersionAffected("v1.2.4", "<v1.2.4") &&
  goVersionAffected("v1.2.3", "v1.2.3"));

/* ---- parser: modern Go, generics, build tags, malformed ---- */
const modern = `//go:build linux && amd64

package main

import (
	"fmt"
	"sync"
)

type Pair[T comparable, U any] struct {
	First  T \`json:"first"\`
	Second U
}

type Handler interface {
	Handle(id int) error
	~int | ~string
}

func (p Pair[T, U]) String() string { return fmt.Sprint(p.First) }

func Map[T any, U any](in []T, fn func(T) U) []U {
	out := make([]U, 0, len(in))
	for _, v := range in { out = append(out, fn(v)) }
	return out
}

func main() {
	var mu sync.Mutex
	ch := make(chan int, 1)
	go func() { ch <- 42 }()
	defer mu.Unlock()
	select {
	case v := <-ch:
		fmt.Println(v)
	default:
	}
	for i := range 10 { fmt.Println(i) }
	nums := []int{3, 1, 2}
	m := min(nums[0], nums[1])
	clear(nums)
	var x interface{} = "text"
	switch v := x.(type) {
	case string:
		fmt.Println(v, m)
	default:
		fmt.Println("other")
	}
	pair := Pair[int, string]{First: 1, Second: "a"}
	fmt.Println(pair.String(), Map(nums, func(n int) int { return n * 2 }))
}
`;
const modernUnit = parseGo(modern, "main.go");
check("modern Go parses without diagnostics",
  modernUnit.diagnostics.length === 0,
  JSON.stringify(modernUnit.diagnostics));
check("build tag captured",
  modernUnit.buildTags.join(" ").includes("linux"));
check("package + imports parsed",
  modernUnit.packageName === "main" && modernUnit.imports.length === 2);
const malformed = parseGo("package main\nfunc broken( { x := ; }",
  "broken.go");
check("malformed Go gives diagnostics, no crash",
  malformed.diagnostics.length > 0);
const rangeFunc = parseGo(`package main
func main() {
  seq := func(yield func(int) bool) { yield(1) }
  for v := range seq { println(v) }
}`, "seq.go");
check("range-over-func shape parses",
  rangeFunc.diagnostics.length === 0,
  JSON.stringify(rangeFunc.diagnostics));

/* ---- taint: sanitizer, cross-file summary, evidence ---- */
const sanitized = HTTP + `import ("os"; "path/filepath"; "strings")
func h(w http.ResponseWriter, r *http.Request) {
  base := "/var/app/files"
  path := filepath.Clean(filepath.Join(base, r.FormValue("f")))
  if !strings.HasPrefix(path, base) { http.Error(w, "bad", 400); return }
  data, _ := os.ReadFile(path)
  _ = data
}`;
check("Clean+prefix check sanitizes path", lacks(sanitized, "SRC-094"),
  JSON.stringify(ids(sanitized)));
const crossFile = analyzeGoProject([
  { name: "input.go", text: `package app
import "net/http"
func userInput(r *http.Request) string { return r.FormValue("q") }
` },
  { name: "db.go", text: `package app
import ("fmt"; "net/http")
func search(db DB, r *http.Request) {
  q := userInput(r)
  rows, _ := db.Query(fmt.Sprintf("SELECT * FROM t WHERE name = '%s'", q))
  _ = rows
}` },
]);
check("cross-file summary taint reaches SQL sink",
  crossFile.findings.some((f) => f.ruleId === "SRC-090"));
check("taint flow evidence recorded",
  crossFile.findings.some((f) =>
    f.evidence.includes("taint") ||
    f.explanation.en.includes("taint") ||
    JSON.stringify(f).includes("userInput") ||
    JSON.stringify(f).includes("FormValue")),
  JSON.stringify(crossFile.findings.map((f) => f.ruleId)));
const secretResult = analyzeGo(
  'package main\nfunc main() { password := "supersecret123"; _ = password }');
check("secret value redacted from evidence",
  secretResult.findings.every((f) =>
    !f.evidence.includes("supersecret123") &&
    !f.explanation.en.includes("supersecret123")));
check("disable rule option works",
  !ids(FIXTURES[0][1], "main.go", { disabledRules: ["SRC-001"] })
    .includes("SRC-001"));
check("custom declarative rule works",
  ids('package main\nfunc main() { dangerousCall() }', "main.go", {
    customRules: [{ id: "CUSTOM-1", sinkMethod: "dangerousCall",
      message: "Dangerous call", severity: "HIGH" }],
  }).includes("CUSTOM-1"));
check("plain Go gets no framework findings",
  !ids(`package main
func main() { app := New(); app.Get("/admin/users", handler) }`)
    .some((id) => /^(GIN|ECHO|FIBER|HTTP)-/.test(id)));

/* ---- secure + vulnerable sample projects ---- */
const secureProject = analyzeGoProject([
  { name: "main.go", text: `package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"html/template"
	"io"
	"net/http"
	"os/exec"
	"time"
)

var page = template.Must(template.New("p").Parse("<h1>{{.}}</h1>"))

func handler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1048576))
		_ = body
		rows, _ := db.Query("SELECT name FROM users WHERE id = ?", r.URL.Query().Get("id"))
		defer rows.Close()
		cmd := exec.Command("ls", "-la", "/var/app")
		_ = cmd.Run()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		page.Execute(w, "hello")
	}
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = ctx
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	_ = cfg
	srv := &http.Server{Addr: ":8443", ReadHeaderTimeout: 5 * time.Second}
	_ = srv
}
` },
  { name: "go.mod", text: "module example.com/secure\n\ngo 1.22\n" },
]);
check("secure sample project has 0 findings",
  secureProject.findings.length === 0,
  JSON.stringify(secureProject.findings.map(
    (f) => `${f.ruleId}@${f.reference.line}`)));
const vulnProject = analyzeGoProject([
  { name: "main.go", text: GIN + `import ("fmt"; "os/exec")
func main() {
  r := gin.Default()
  r.GET("/admin/delete", func(c *gin.Context) {
    db.Query(fmt.Sprintf("DELETE FROM users WHERE id = %s", c.Query("id")))
    exec.Command("sh", "-c", "rm "+c.Query("file")).Run()
    c.Redirect(302, c.Query("next"))
  })
}` },
  { name: "vendor/example.com/lib/lib.go", text: `package lib
func main() { password := "vendorsecret123"; _ = password }` },
  { name: "go.mod", text: `module example.com/vuln

go 1.22

require github.com/gin-gonic/gin v1.9.1

replace example.com/local => ./local
` },
]);
check("vulnerable project flags Gin + SQLi + command + redirect",
  ["GIN-211", "SRC-090", "SRC-091", "GIN-214"].every((rule) =>
    vulnProject.findings.some((f) => f.ruleId === rule)),
  JSON.stringify(vulnProject.findings.map((f) => f.ruleId)));
check("vendor/ excluded by default",
  !vulnProject.findings.some((f) =>
    f.reference.value.includes("vendor/")));
check("project details carry go version + frameworks",
  vulnProject.details.goVersion === "1.22" &&
  vulnProject.details.frameworks.includes("Gin"));

/* ---- integration: source registry, research, project scan ---- */
const viaSource = analyzeSource(
  'package main\nfunc main() { password := "supersecret123"; _ = password }',
  "go", "main.go");
check("analyzeSource routes Go to AST engine",
  viaSource.findings.some((f) => f.ruleId === "SRC-001") &&
  viaSource.details.goRules === "66",
  JSON.stringify(viaSource.details));
const registryGo = ANALYZER_REGISTRY.find((l) => l.languageId === "go");
check("registry Go rule count + method synced",
  registryGo?.ruleCount === 66 &&
  /Phase 47/.test(registryGo?.method ?? ""),
  JSON.stringify(registryGo));
const researchGo = builtinRuleCatalog().find((c) => c.family === "GO");
check("research catalog GO family count synced",
  researchGo?.count === 66, JSON.stringify(researchGo));
const viaProject = await analyzeProject([
  { name: "main.go", text: 'package main\nfunc main() { password := "supersecret123"; _ = password }' },
  { name: "go.mod", text: "module example.com/app\n\ngo 1.22\n\nreplace example.com/a => ./local\n" },
], { mode: "deep" });
check("analyzeProject Go source + dependency findings",
  viaProject.findings.some((f) => f.ruleId === "SRC-001") &&
  viaProject.findings.some((f) => f.ruleId === "GO-301") &&
  viaProject.details.goFiles === "1",
  JSON.stringify(viaProject.details));

/* ---- reports ---- */
const reportResult = analyzeGo(FIXTURES[4][1], "db.go");
const sarif = JSON.parse(goReportSarif(reportResult));
check("SARIF 2.1.0 structure",
  sarif.version === "2.1.0" &&
  sarif.runs[0].tool.driver.name.includes("Go") &&
  sarif.runs[0].results.some((r) => r.ruleId === "SRC-090" &&
    r.locations[0].physicalLocation.region.startLine >= 1));
check("CSV report", goReportCsv(reportResult).includes("SRC-090"));
check("HTML report",
  goReportHtml(reportResult).includes("SRC-090") &&
  goReportHtml(reportResult).includes("Executive summary"));
check("JSON report",
  JSON.parse(goReportJson(reportResult)).analyzerVersion
    === "2.0.0");
const pdf = goReportPdf(reportResult);
const pdfText = new TextDecoder().decode(pdf);
check("real PDF 1.4 report",
  pdfText.startsWith("%PDF-1.4") && pdfText.includes("%%EOF") &&
  pdfText.includes("startxref") && pdf.length > 500,
  `len=${pdf.length}`);

/* ---- benchmarks (measured, completion asserted only) ---- */
const manyFiles = Array.from({ length: 50 }, (_, i) => ({
  name: `pkg${i}/main.go`,
  text: `package pkg${i}\n` + Array.from({ length: 48 }, (_, j) =>
    `func f${j}(x int) int { y := x + ${j}; if y > 10 { return y }; return y * 2 }`)
    .join("\n") + "\n",
}));
const bench50 = benchmarkGo(manyFiles);
check("50-file benchmark completes",
  bench50.files === 50 && bench50.loc >= 2400 && bench50.ms >= 0);
const largeFile = [{
  name: "large.go",
  text: "package main\n" + Array.from({ length: 1000 }, (_, i) =>
    `func fn${i}(x int) int {\n\ty := x + ${i}\n\treturn y\n}`).join("\n"),
}];
const benchLarge = benchmarkGo(largeFile);
check("large file benchmark completes (>=3000 LOC)",
  benchLarge.loc >= 3000 && benchLarge.ms >= 0);
console.log(`BENCH 50 files/${bench50.loc} LOC: ${bench50.ms} ms, ` +
  `${bench50.findings} findings`);
console.log(`BENCH large file/${benchLarge.loc} LOC: ` +
  `${benchLarge.ms} ms, ${benchLarge.findings} findings`);
const cwes = new Set(GO_RULES.map((r) => r.cwe));
console.log(`RULES ${GO_RULES.length}, distinct CWE ${cwes.size}`);

console.log(`\nPhase 47 Go analyzer: ${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log("FAILURES:");
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
