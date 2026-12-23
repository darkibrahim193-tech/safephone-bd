/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 45 — Python AST analyzer tests: every rule has a positive
// fixture and a safe (negative) fixture, plus parser coverage
// (3.8–3.12 syntax), framework context, dependencies, taint,
// multi-file, malformed/large input, reports (incl. real PDF)
// and benchmark. Sample code is never executed.
import {
  analyzePython, analyzePythonProject, analyzePythonDependencySpecs,
  parsePython, PYTHON_RULES, pythonReportSarif, pythonReportCsv,
  pythonReportHtml, pythonReportJson, pythonReportPdf, benchmarkPython,
} from "./dist/python.js";
import { analyzeSource, analyzeProject, ANALYZER_REGISTRY } from "./dist/source.js";
import { builtinRuleCatalog } from "./dist/research.js";

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log(`OK   ${name}`); }
  else { failed++; console.log(`FAIL ${name}`); }
}
const ids = (r) => r.findings.map((f) => f.findingId);

/* [ruleId, vulnerableCode, safeCode, filename?] */
const FIXTURES = [
  ["SRC-001", `password = "supersecret123"`,
    `password = os.environ["DB_PASSWORD"]`],
  ["SRC-002", `k = "-----BEGIN PRIVATE KEY----- abc"`,
    `k = os.environ["KEY"]`],
  ["SRC-013", `import hashlib\nh = hashlib.md5(data).hexdigest()`,
    `import hashlib\nh = hashlib.sha256(data).hexdigest()`],
  ["SRC-030", `cursor.execute(f"SELECT * FROM u WHERE id={uid}")`,
    `cursor.execute("SELECT * FROM u WHERE id=%s", (uid,))`],
  ["SRC-031", `import os\nname = request.args.get("n")\nos.system("ls " + name)`,
    `import subprocess\nsubprocess.run(["ls", "-la"], shell=False)`],
  ["SRC-032", `import pickle\ndata = pickle.loads(blob)`,
    `import json\ndata = json.loads(blob)`],
  ["SRC-033", `eval(request.args.get("x"))`,
    `import ast\nvalue = ast.literal_eval(text)`],
  ["SRC-034", `import requests\nrequests.get(url, verify=False, timeout=5)`,
    `import requests\nrequests.get("https://api.example.com", verify=True, timeout=5)`],
  ["SRC-035", `DEBUG = True`, `DEBUG = False`, "settings.py"],
  ["SRC-036", `import requests\nrequests.get(request.args.get("url"), timeout=5)`,
    `import requests\nrequests.get("https://api.example.com/data", timeout=5)`],
  ["SRC-037", `data = open(request.args.get("p")).read()`,
    `data = open("data.txt").read()`],
  ["SRC-038", `from markupsafe import Markup\nhtml = Markup(request.args.get("n"))`,
    `from markupsafe import Markup, escape\nhtml = Markup(escape(name))`],
  ["PY-101", `import ldap\nconn.search_s("dc=x", ldap.SCOPE_SUBTREE, f"(uid={request.args.get('u')})")`,
    `import ldap\nconn.search_s("dc=x", ldap.SCOPE_SUBTREE, "(uid=admin)")`],
  ["PY-102", `tree.xpath(f"//user[name='{request.args.get('n')}']")`,
    `tree.xpath("//user[@id=1]")`],
  ["PY-103", `from jinja2 import Template\nt = Template(request.args.get("t"))`,
    `from jinja2 import Template\nt = Template("<h1>{{ name }}</h1>")`],
  ["PY-104", `import importlib\nm = importlib.import_module(request.args.get("m"))`,
    `import importlib\nm = importlib.import_module("json")`],
  ["PY-105", `import requests\nrequests.get("http://api.example.com/login", timeout=5)`,
    `import requests\nrequests.get("https://api.example.com/login", timeout=5)`],
  ["PY-106", `return redirect(request.args.get("next"))`,
    `return redirect("/home")`],
  ["PY-107", `from flask_cors import CORS\nCORS(app, origins="*", supports_credentials=True)`,
    `from flask_cors import CORS\nCORS(app, origins=["https://app.example.com"], supports_credentials=True)`],
  ["PY-108", `from flask import Flask\napp = Flask(__name__)`,
    `from flask import Flask\nfrom flask_talisman import Talisman\napp = Flask(__name__)\nTalisman(app)`],
  ["PY-109", `import tempfile\npath = tempfile.mktemp()`,
    `import tempfile\nf = tempfile.NamedTemporaryFile(delete=False)`],
  ["PY-110", `import os\nos.chmod(path, 0o777)`,
    `import os\nos.chmod(path, 0o600)`],
  ["PY-111", `tar.extractall("/tmp/x")`,
    `tar.extractall("/tmp/x", filter="data")`],
  ["PY-112", `import random\ntoken = "".join(random.choice(chars) for _ in range(16))`,
    `import secrets\ntoken = secrets.token_urlsafe(32)`],
  ["PY-113", `key = b"0123456789abcdef"`,
    `key = os.environ["KEY"].encode()`],
  ["PY-114", `from Crypto.Cipher import DES\ncipher = DES.new(key, DES.MODE_ECB)`,
    `from Crypto.Cipher import AES\ncipher = AES.new(key, AES.MODE_GCM)`],
  ["PY-115", `if password == stored_password:\n    login()`,
    `import bcrypt\nok = bcrypt.checkpw(password.encode(), stored_hash)`],
  ["PY-116", `logger.info("login token %s", token)`,
    `logger.info("login succeeded")`],
  ["PY-117", `import jwt\nuser = jwt.decode(token, options={"verify_signature": False})`,
    `import jwt\nuser = jwt.decode(token, key, algorithms=["HS256"])`],
  ["PY-118", `from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef transfer(request):\n    do_transfer()`,
    `from django.contrib.auth.decorators import login_required\n@login_required\ndef transfer(request):\n    do_transfer()`],
  ["PY-119", `response.set_cookie("session", token)`,
    `response.set_cookie("session", token, secure=True, httponly=True, samesite="Lax")`],
  ["PY-120", `SESSION_COOKIE_SECURE = False`,
    `SESSION_COOKIE_SECURE = True`],
  ["PY-121", `import marshal\ndata = marshal.loads(blob)`,
    `import json\ndata = json.loads(blob)`],
  ["PY-122", `import subprocess\nsubprocess.run(["ping", request.args.get("host")])`,
    `import subprocess\nsubprocess.run(["ping", "--", request.args.get("host")])`],
  ["PY-123", `from lxml import etree\nparser = etree.XMLParser(resolve_entities=True)`,
    `from lxml import etree\nparser = etree.XMLParser(resolve_entities=False, no_network=True)`],
  ["PY-124", `assert request.user.is_authenticated`,
    `if not request.user.is_authenticated:\n    raise PermissionDenied()`],
  ["PY-125", `import ssl\nctx = ssl._create_unverified_context()`,
    `import ssl\nctx = ssl.create_default_context()`],
  ["PY-126", `import traceback\nreturn jsonify(error=traceback.format_exc())`,
    `return jsonify(error="failed")`],
  ["PY-127", `import requests\nrequests.get("https://api.example.com/data")`,
    `import requests\nrequests.get("https://api.example.com/data", timeout=5)`],
  ["PY-128", `import os\nos.symlink(request.args.get("src"), "/tmp/link")`,
    `import os\nos.symlink("/etc/hosts", "/tmp/link")`],
  ["DJ-201", `ALLOWED_HOSTS = ["*"]`,
    `ALLOWED_HOSTS = ["app.example.com"]`, "settings.py"],
  ["DJ-202", `SECRET_KEY = "x9f8e7d6c5b4a39281706f5e4d3c2b1a"`,
    `SECRET_KEY = os.environ["SECRET_KEY"]`, "settings.py"],
  ["DJ-203", `CSRF_COOKIE_SECURE = False`,
    `CSRF_COOKIE_SECURE = True`, "settings.py"],
  ["DJ-204", `SESSION_COOKIE_SECURE = False`,
    `SESSION_COOKIE_SECURE = True`, "settings.py"],
  ["DJ-205", `from django.db import models\nusers = User.objects.raw(f"SELECT * FROM u WHERE id={uid}")`,
    `from django.db import models\nusers = User.objects.raw("SELECT * FROM u WHERE id=%s", [uid])`],
  ["DJ-206", `from django.utils.safestring import mark_safe\nhtml = mark_safe(request.GET.get("n"))`,
    `from django.utils.safestring import mark_safe\nfrom django.utils.html import escape\nhtml = mark_safe(escape(name))`],
  ["DJ-207", `from django.core.files.storage import default_storage\ndefault_storage.save(request.FILES["f"].name, f)`,
    `from django.core.files.storage import default_storage\nfrom werkzeug.utils import secure_filename\ndefault_storage.save("uploads/" + secure_filename(name), f)`],
  ["DJ-208", `from django.http import HttpResponse\ndef delete_user(request):\n    delete()`,
    `from django.contrib.auth.decorators import permission_required\n@permission_required("auth.delete_user")\ndef delete_user(request):\n    delete()`],
  ["DJ-209", `MIDDLEWARE = ["django.middleware.csrf.CsrfViewMiddleware"]`,
    `MIDDLEWARE = ["django.middleware.security.SecurityMiddleware", "django.middleware.csrf.CsrfViewMiddleware"]`,
    "settings.py"],
  ["DJ-210", `SECURE_SSL_REDIRECT = False`,
    `SECURE_SSL_REDIRECT = True`, "settings.py"],
  ["FL-211", `from flask import Flask\nfrom flask_talisman import Talisman\napp = Flask(__name__)\nTalisman(app)\napp.secret_key = "supersecret123"`,
    `from flask import Flask\nfrom flask_talisman import Talisman\napp = Flask(__name__)\nTalisman(app)\napp.secret_key = os.environ["SECRET_KEY"]`],
  ["FL-212", `from flask import Flask\nfrom flask_talisman import Talisman\napp = Flask(__name__)\nTalisman(app)\napp.config["SESSION_COOKIE_SECURE"] = False`,
    `from flask import Flask\nfrom flask_talisman import Talisman\napp = Flask(__name__)\nTalisman(app)\napp.config["SESSION_COOKIE_SECURE"] = True`],
  ["FL-213", `from flask import Flask, render_template_string, request\nhtml = render_template_string(request.args.get("t"))`,
    `from flask import Flask, render_template_string\nhtml = render_template_string("<h1>{{ name }}</h1>", name=name)`],
  ["FL-214", `from flask import Flask, request\ndef upload():\n    uploaded = request.files["f"]\n    uploaded.save(uploaded.filename)`,
    `from flask import Flask, request\nfrom werkzeug.utils import secure_filename\ndef upload():\n    uploaded = request.files["f"]\n    uploaded.save("uploads/" + secure_filename(uploaded.filename))`],
  ["FL-215", `from flask import Flask\nfrom flask_talisman import Talisman\napp = Flask(__name__)\nTalisman(app)\n@app.route("/admin/users")\ndef list_users():\n    return "users"`,
    `from flask import Flask\nfrom flask_talisman import Talisman\nfrom flask_login import login_required\napp = Flask(__name__)\nTalisman(app)\n@app.route("/admin/users")\n@login_required\ndef list_users():\n    return "users"`],
  ["FA-216", `from fastapi import FastAPI\napp = FastAPI()\n@app.post("/admin/delete")\ndef delete():\n    do_delete()`,
    `from fastapi import FastAPI, Depends\napp = FastAPI()\n@app.post("/admin/delete")\ndef delete(user=Depends(get_current_user)):\n    do_delete()`],
  ["FA-217", `from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)`,
    `from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)`],
  ["FA-218", `from fastapi import FastAPI, UploadFile\napp = FastAPI()\n@app.post("/upload")\ndef upload(file: UploadFile):\n    data = open(file.filename, "wb")`,
    `from fastapi import FastAPI, UploadFile\nimport uuid\napp = FastAPI()\n@app.post("/upload")\ndef upload(file: UploadFile):\n    data = open("uploads/" + uuid.uuid4().hex, "wb")`],
  ["FA-219", `from fastapi import FastAPI\napp = FastAPI()\n@app.get("/me")\ndef me():\n    return {"username": u.name, "password_hash": u.password_hash}`,
    `from fastapi import FastAPI\napp = FastAPI()\n@app.get("/me")\ndef me():\n    return {"username": u.name}`],
  ["FA-220", `from fastapi import FastAPI\napp = FastAPI(debug=True)`,
    `from fastapi import FastAPI\napp = FastAPI(docs_url=None)`],
];

for (const [ruleId, vuln, safe, filename] of FIXTURES) {
  const v = analyzePython(vuln, filename ?? "app.py");
  check(`rule ${ruleId} positive`, ids(v).includes(ruleId));
  const s = analyzePython(safe, filename ?? "app.py");
  check(`rule ${ruleId} safe fixture clean`, !ids(s).includes(ruleId));
}
check("registry: 66 rules", PYTHON_RULES.length === 66);
check("registry: every rule has CWE + BN/EN remediation",
  PYTHON_RULES.every((r) => r.cwe.startsWith("CWE-") &&
    r.remediation.bn.length > 5 && r.remediation.en.length > 5));
check("registry: CWE coverage >= 35",
  new Set(PYTHON_RULES.map((r) => r.cwe)).size >= 35);

/* dependency rules */
const depIds = (files, opts) =>
  analyzePythonDependencySpecs(files, opts).specs.map((s) => s.ruleId);
check("dep PY-301 unpinned",
  depIds([{ name: "requirements.txt", text: "requests\n" }]).includes("PY-301") &&
  !depIds([{ name: "requirements.txt", text: "requests==2.31.0\n" }]).includes("PY-301"));
check("dep PY-302 open range",
  depIds([{ name: "requirements.txt", text: "requests>=2.0\n" }]).includes("PY-302") &&
  !depIds([{ name: "requirements.txt", text: "requests>=2.0,<3\n" }]).includes("PY-302"));
const intelFixture = [{ name: "requests", affected: "<2.20.0",
  id: "CVE-0000-TESTFIXTURE", severity: "HIGH",
  source: "labelled test fixture intel", updatedAt: "2026-01-01" }];
check("dep PY-303 imported intel only",
  depIds([{ name: "requirements.txt", text: "requests==2.19.0\n" }],
    { intelEntries: intelFixture, datasetFreshness: "2026-01-01" })
    .includes("PY-303") &&
  !depIds([{ name: "requirements.txt", text: "requests==2.19.0\n" }])
    .includes("PY-303") &&
  !depIds([{ name: "requirements.txt", text: "requests==2.31.0\n" }],
    { intelEntries: intelFixture }).includes("PY-303"));
check("dep PY-304 risky source",
  depIds([{ name: "requirements.txt",
    text: "pkg @ git+https://github.com/example/pkg\n" }]).includes("PY-304") &&
  depIds([{ name: "requirements.txt",
    text: "--index-url http://pypi.example.com/simple\nrequests==2.31.0\n" }])
    .includes("PY-304") &&
  !depIds([{ name: "requirements.txt", text: "requests==2.31.0\n" }])
    .includes("PY-304"));
check("dep PY-305 lockfile inconsistency",
  depIds([
    { name: "requirements.txt", text: "requests==2.31.0\n" },
    { name: "poetry.lock",
      text: '[[package]]\nname = "flask"\nversion = "3.0.0"\n' },
  ]).includes("PY-305") &&
  !depIds([
    { name: "requirements.txt", text: "requests==2.31.0\n" },
    { name: "poetry.lock",
      text: '[[package]]\nname = "requests"\nversion = "2.31.0"\n' },
  ]).includes("PY-305"));
check("dep PY-306 deprecated intel",
  depIds([{ name: "requirements.txt", text: "oldpkg==1.0.0\n" }],
    { intelEntries: [{ name: "oldpkg", affected: "*", id: "DEP-TEST",
      deprecated: true, source: "labelled test fixture" }] })
    .includes("PY-306"));

/* dependency formats */
const formats = analyzePythonProject([
  { name: "pyproject.toml",
    text: '[project]\nname = "x"\ndependencies = ["flask>=3.0,<4", "requests==2.31.0"]\n' },
  { name: "uv.lock",
    text: '[[package]]\nname = "flask"\nversion = "3.0.3"\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n' },
  { name: "Pipfile.lock",
    text: JSON.stringify({ default: { django: { version: "==5.0.0" } } }) },
  { name: "setup.py",
    text: 'from setuptools import setup\nsetup(name="x", install_requires=["click==8.1.7"])\n' },
  { name: "setup.cfg",
    text: "[options]\ninstall_requires =\n    pyyaml==6.0.1\n" },
  { name: "app.py", text: "x = 1\n" },
]);
check("dep formats: pyproject/uv/Pipfile.lock/setup.py/setup.cfg parsed",
  formats.details.dependencies === "7");
check("dep formats: setup.py never executed (no side-effect finding)",
  !ids(formats).includes("SRC-031"));

/* parser coverage: 3.8–3.12 syntax */
const modern = `
import asyncio
from dataclasses import dataclass

@dataclass
class User:
    name: str
    tags: list[str]

async def fetch(url: str) -> dict[str, int]:
    async with session.get(url) as resp:
        data = await resp.json()
    squares = [x * x for x in range(10) if x % 2]
    mapping = {k: v for k, v in data.items()}
    if (n := len(squares)) > 3:
        print(f"count {n} {'big' if n > 5 else 'small'}")
    match data:
        case {"type": "ok", "value": value}:
            return {"value": value}
        case _:
            return {}
    try:
        risky()
    except* ValueError as eg:
        handle(eg)
    finally:
        cleanup()
    return mapping

def first[T](items: list[T]) -> T:
    return items[0]
`;
const modernUnit = parsePython(modern, "modern.py");
check("parser: 3.8 walrus + 3.10 match + 3.11 except* + 3.12 type params",
  modernUnit.diagnostics.filter((d) =>
    d.message.includes("parser recovery")).length === 0 &&
  modernUnit.declarations >= 3);
const malformed = analyzePython("def broken(:\n    x = \nif True print(1)\n", "bad.py");
check("parser: malformed file recovers without crash",
  malformed.details.parseDiagnostics !== "none");
check("parser: imports + frameworks detected",
  analyzePython("from fastapi import FastAPI\napp = FastAPI()\n", "main.py")
    .details.frameworks.includes("FastAPI"));

/* taint: sanitizer + inter-file summary */
const sanitized = analyzePython(
  `import html\nname = request.args.get("n")\npage = "<h1>" + html.escape(name) + "</h1>"\n` +
  `from markupsafe import Markup\nout = Markup(html.escape(name))`, "app.py");
check("taint: html.escape sanitizer respected",
  !ids(sanitized).includes("SRC-038"));
const crossFile = analyzePythonProject([
  { name: "helpers.py",
    text: "def get_name(request):\n    return request.args.get('n')\n" },
  { name: "app.py",
    text: "import os\nfrom helpers import get_name\nos.system('ls ' + get_name(request))\n" },
]);
check("taint: cross-file summary source->sink",
  ids(crossFile).includes("SRC-031"));
const taintEvidence = analyzePython(
  "name = request.args.get('n')\nimport os\nos.system('ls ' + name)", "app.py");
check("taint: flow evidence recorded",
  taintEvidence.findings.some((f) =>
    f.explanation.en.includes("Taint flow:")));
check("secret evidence redacted",
  !JSON.stringify(analyzePython('password = "supersecret123"', "app.py"))
    .includes("supersecret123"));

/* secure + vulnerable sample projects */
const secureProject = analyzePythonProject([
  { name: "app.py", text: `
import os, secrets, subprocess, json
import requests
password = os.environ["DB_PASSWORD"]
token = secrets.token_urlsafe(32)
cursor.execute("SELECT * FROM u WHERE id=%s", (uid,))
subprocess.run(["ls", "-la"], shell=False)
data = json.loads(blob)
requests.get("https://api.example.com", verify=True, timeout=5)
` },
  { name: "requirements.txt", text: "requests==2.31.0\nflask==3.0.3\n" },
]);
check("secure sample project: 0 findings",
  secureProject.findings.length === 0);
const vulnProject = analyzePythonProject([
  { name: "settings.py",
    text: 'DEBUG = True\nSECRET_KEY = "x9f8e7d6c5b4a39281706f5e4d3c2b1a"\nALLOWED_HOSTS = ["*"]\n' },
  { name: "views.py",
    text: "import pickle\ndef load(request):\n    return pickle.loads(request.body)\n" },
]);
check("vulnerable sample project: settings + pickle flagged",
  ["SRC-035", "DJ-202", "DJ-201", "SRC-032"]
    .every((id) => ids(vulnProject).includes(id)));

/* integration with unified engine */
const viaSource = analyzeSource(
  "import os, pickle\nos.system('ls ' + name)\ndata = pickle.loads(blob)\n" +
  "cursor.execute(f\"SELECT * FROM t WHERE id={uid}\")",
  "python", "a.py");
check("integration: analyzeSource python AST",
  ["SRC-031", "SRC-032", "SRC-030"].every((id) => ids(viaSource).includes(id)) &&
  viaSource.details.pythonRules === "66");
check("integration: registry python rule count + method",
  ANALYZER_REGISTRY.find((a) => a.languageId === "python").ruleCount === 66 &&
  ANALYZER_REGISTRY.find((a) => a.languageId === "python")
    .method.includes("Phase 45"));
check("integration: research catalog PYTHON family",
  builtinRuleCatalog().find((f) => f.family === "PYTHON")?.count === 66);
const viaProject = await analyzeProject([
  { name: "app.py", text: "import os\nos.system('ls ' + request.args.get('n'))\n" },
  { name: "requirements.txt", text: "requests\n" },
], { mode: "deep" });
check("integration: analyzeProject python + manifest",
  ids(viaProject).includes("SRC-031") && ids(viaProject).includes("PY-301") &&
  viaProject.details.pythonFiles === "1");

/* reports */
const reportResult = analyzePython(
  "import os\nos.system('ls ' + request.args.get('n'))", "app.py");
const sarif = JSON.parse(pythonReportSarif(reportResult));
check("report: SARIF 2.1.0 structure",
  sarif.version === "2.1.0" &&
  sarif.runs[0].tool.driver.name.includes("Python") &&
  sarif.runs[0].results[0].ruleId === "SRC-031" &&
  sarif.runs[0].results[0].locations[0].physicalLocation
    .region.startLine === 2);
check("report: CSV/HTML/JSON",
  pythonReportCsv(reportResult).includes("SRC-031") &&
  pythonReportHtml(reportResult).includes("Executive summary") &&
  JSON.parse(pythonReportJson(reportResult)).analyzerVersion === "2.0.0");
const pdf = pythonReportPdf(reportResult);
const pdfText = new TextDecoder().decode(pdf);
check("report: real PDF bytes with xref",
  pdfText.startsWith("%PDF-1.4") && pdfText.includes("%%EOF") &&
  pdfText.includes("startxref") && pdf.length > 500);

/* benchmark: 50 files + large file (measured, printed) */
const benchFiles = Array.from({ length: 50 }, (_, i) => ({
  name: `mod${i}.py`,
  text: Array.from({ length: 16 }, (_, j) =>
    `def handler_${i}_${j}(request):\n    value = request.args.get("q")\n` +
    `    return {"value": value}`).join("\n") + "\n",
}));
const bench = benchmarkPython(benchFiles);
console.log(`BENCH 50 files/${bench.loc} LOC: ${bench.ms} ms, ` +
  `${bench.findings} findings`);
check("benchmark: 50-file project completes", bench.files === 50 && bench.ms > 0);
const large = benchmarkPython([{
  name: "large.py",
  text: Array.from({ length: 1000 }, (_, i) =>
    `def f${i}(x):\n    y = x + ${i}\n    return y`).join("\n") + "\n",
}]);
console.log(`BENCH large file/${large.loc} LOC: ${large.ms} ms`);
check("benchmark: large file completes", large.loc >= 3000);

console.log(`\nPhase 45 Python: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
